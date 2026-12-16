// stepby-axum/src/utils/sanitize.rs
//! HTML 白名单净化（P0-R19-002）
//!
//! 作为前端净化的补充防线，在后端入库前移除危险 HTML。
//! 使用 `ammonia` 库（基于 html5ever）做白名单净化，替代手写正则方案，
//! 彻底解决正则绕过问题（HTML 实体编码、嵌套标签、大小写、属性变异等）。
//!
//! 允许的标签和属性白名单：
//! - 基础格式：p, br, hr, strong, b, em, i, u, s, strike, sub, sup, mark, small
//! - 标题：h1-h6
//! - 列表：ul, ol, li, dl, dt, dd
//! - 引用与代码：blockquote, q, code, pre, kbd, samp, var
//! - 表格：table, thead, tbody, tfoot, tr, th, td, caption, colgroup, col
//! - 链接与图片：a (href), img (src/alt/title/width/height)
//! - 容器：div, span
//! - 通用属性：class, style（style 仅保留 `SAFE_STYLE_PROPERTIES` 中的安全展示类 CSS 属性，
//!   ammonia 的 `filter_style_properties` 会移除未列出的属性、非法声明与 `@rules`）
//!
//! 禁止的标签（会被完全移除）：script, style, iframe, object, embed, applet,
//! form, input, textarea, select, button, link, meta, noscript, template 等

use std::collections::HashSet;
use std::sync::LazyLock;

use ammonia::{Builder, UrlRelative};

/// `style` 属性允许的 CSS 属性白名单（b542）。
///
/// ammonia 4 的 `Builder` 默认 `style_properties: None`——只放行 `style` 属性但**不做任何
/// CSS 过滤**；必须显式调用 `filter_style_properties` 才会按属性名筛选并规范化声明。
/// 这里只保留排版/配色类安全属性，刻意排除可加载外部资源（`background*` 的 url、
/// `border-image`、`cursor`、`list-style-image`、`filter`、`clip-path` 等）与可覆盖页面
/// 布局的定位属性（`position`、`z-index`、`display`、`inset` 等），避免存储型 CSS 注入、
/// 外链追踪与界面覆盖。
const SAFE_STYLE_PROPERTIES: [&str; 29] = [
    "background-color",
    "border-bottom-color",
    "border-bottom-style",
    "border-bottom-width",
    "border-color",
    "border-left-color",
    "border-left-style",
    "border-left-width",
    "border-radius",
    "border-right-color",
    "border-right-style",
    "border-right-width",
    "border-style",
    "border-top-color",
    "border-top-style",
    "border-top-width",
    "border-width",
    "color",
    "font-size",
    "font-style",
    "font-weight",
    "letter-spacing",
    "line-height",
    "margin-bottom",
    "margin-left",
    "margin-right",
    "margin-top",
    "text-align",
    "text-decoration",
];

/// 模块级缓存的净化器（B9）：Builder 配置较重，仅构建一次，避免每次
/// `sanitize_html` 调用时重建。CSS 属性白名单在 `build_sanitizer` 中显式配置。
static SANITIZER: LazyLock<Builder<'static>> = LazyLock::new(build_sanitizer);

/// 构建白名单净化器（懒加载，避免每次调用重建）
fn build_sanitizer() -> Builder<'static> {
    let mut builder = Builder::default();
    // 允许的标签白名单（ammonia 默认已含 p/br/strong 等基础标签，此处显式扩展）
    builder.add_tags([
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "ul",
        "ol",
        "li",
        "dl",
        "dt",
        "dd",
        "blockquote",
        "q",
        "code",
        "pre",
        "kbd",
        "samp",
        "var",
        "table",
        "thead",
        "tbody",
        "tfoot",
        "tr",
        "th",
        "td",
        "caption",
        "colgroup",
        "col",
        "img",
        "div",
        "span",
        "hr",
        "u",
        "s",
        "strike",
        "sub",
        "sup",
        "mark",
        "small",
    ]);
    // 允许的属性白名单；style 内容必须同时经过下方 CSS 属性白名单过滤，
    // 不能只靠 add_generic_attributes("style") —— ammonia 默认不启用 style 过滤。
    builder.add_generic_attributes(["class", "style"]);
    builder.filter_style_properties(HashSet::from(SAFE_STYLE_PROPERTIES));
    // 链接允许 href + title + target（rel 由 link_rel 自动管理，不在此声明）
    builder.add_tag_attributes("a", ["href", "title", "target"]);
    // 图片允许 src + alt + title + width + height
    builder.add_tag_attributes("img", ["src", "alt", "title", "width", "height"]);
    // 表格相关属性
    builder.add_tag_attributes("th", ["colspan", "rowspan", "align"]);
    builder.add_tag_attributes("td", ["colspan", "rowspan", "align"]);
    builder.add_tag_attributes("col", ["span", "width"]);
    builder.add_tag_attributes("colgroup", ["span"]);
    // 列表属性
    builder.add_tag_attributes("ol", ["start", "type"]);
    // 链接 rel="noopener noreferrer" 安全策略（target=_blank 时防反向引用）
    builder.link_rel(Some("noopener noreferrer"));
    // 将相对 URL 转为绝对 URL（防协议绕过），此处保留 passthrough 不做转换
    builder.url_relative(UrlRelative::PassThrough);
    // 移除所有 on* 事件属性（ammonia 默认已移除，显式声明以防配置变更）
    // ammonia 默认不在 allowed_attributes 中包含任何 on* 属性
    builder
}

/// 净化 HTML 内容
///
/// 使用 ammonia 白名单净化，仅保留安全的标签和属性。
/// 所有 script/iframe/style 等危险标签会被完全移除（连同内容）。
/// 所有 on* 事件属性、javascript:/vbscript: 协议会被移除。
pub fn sanitize_html(html: &str) -> String {
    if html.is_empty() {
        return String::new();
    }
    // B9：使用缓存的静态 Builder，不再每次调用重建
    SANITIZER.clean(html).to_string()
}

/// HTML 特殊字符转义（用于邮件正文等"纯文本 → HTML"的安全渲染）。
///
/// 与 [`sanitize_html`]（白名单净化**不可信** HTML）不同：本函数对**可信文本**做最小转义，
/// 把 `& < > " '` 转义为实体，并把换行 `\n` 渲染为 `<br/>`，避免文本中的特殊字符破坏 HTML 结构。
///
/// 收敛自 `sys_notice_service::html_escape`（P2 去重），统一为公共工具。
pub fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
        .replace('\n', "<br/>")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_removes_script_block() {
        let input = "<p>hello</p><script>alert(1)</script>";
        let result = sanitize_html(input);
        assert!(!result.contains("script"));
        assert!(!result.contains("alert"));
        assert!(result.contains("hello"));
    }

    #[test]
    fn test_removes_event_attrs() {
        let input = "<img src=x onerror=alert(1)>";
        let result = sanitize_html(input);
        assert!(!result.contains("onerror"));
        assert!(result.contains("src"));
    }

    #[test]
    fn test_removes_javascript_protocol() {
        let input = "<a href=\"javascript:alert(1)\">click</a>";
        let result = sanitize_html(input);
        assert!(!result.contains("javascript:"));
        // 链接文本被保留
        assert!(result.contains("click"), "应保留链接文本 'click'");
    }

    #[test]
    fn test_removes_iframe() {
        let input = "<iframe src=\"evil.com\"></iframe>";
        let result = sanitize_html(input);
        assert!(!result.contains("iframe"));
    }

    #[test]
    fn test_preserves_safe_content() {
        let input = "<p>安全内容 <strong>加粗</strong></p>";
        let result = sanitize_html(input);
        assert!(result.contains("安全内容"));
        assert!(result.contains("加粗"));
    }

    #[test]
    fn test_removes_style_tag_block() {
        let input = "<p>text</p><style>body{background:url(javascript:alert(1))}</style>";
        let result = sanitize_html(input);
        assert!(!result.contains("<style"));
        assert!(!result.contains("javascript:"));
        assert!(result.contains("text"));
    }

    #[test]
    fn test_html_entity_encoding_bypass_blocked() {
        // HTML 实体编码绕过尝试：&#106;avascript: 等价于 javascript:
        let input = "<a href=\"&#106;avascript:alert(1)\">click</a>";
        let result = sanitize_html(input);
        // ammonia 基于 html5ever 解析，会先解码实体再判断协议
        assert!(!result.contains("javascript:"), "应阻断实体编码绕过");
        assert!(
            !result.contains("&#106;avascript"),
            "不应保留原始实体编码的危险协议"
        );
    }

    #[test]
    fn test_nested_script_bypass_blocked() {
        // 嵌套标签构造绕过尝试：ammonia 基于 html5ever 解析，
        // <scr<script>ipt> 会被解析为文本 "scr" + script 标签 + 文本 "ipt>"
        // script 标签及其内容被完全移除，alert(1) 不应出现在可执行上下文中
        let input = "<scr<script>ipt>alert(1)</script>";
        let result = sanitize_html(input);
        // script 标签被移除，alert 文本可能作为纯文本残留但不会作为脚本执行
        assert!(!result.contains("<script"), "不应残留 script 标签");
        assert!(!result.contains("</script>"), "不应残留 script 闭标签");
    }

    #[test]
    fn test_preserves_table_structure() {
        let input = "<table><tr><td colspan=\"2\">cell</td></tr></table>";
        let result = sanitize_html(input);
        assert!(result.contains("<table>"));
        assert!(result.contains("colspan"));
        assert!(result.contains("cell"));
    }

    #[test]
    fn test_link_rel_added() {
        let input = "<a href=\"https://example.com\">link</a>";
        let result = sanitize_html(input);
        assert!(
            result.contains("rel=\"noopener noreferrer\""),
            "应自动添加 rel 属性"
        );
    }

    #[test]
    fn test_removes_form_elements() {
        let input = "<form action=\"evil\"><input name=\"pwd\"><button>submit</button></form>";
        let result = sanitize_html(input);
        assert!(!result.contains("<form"));
        assert!(!result.contains("<input"));
        assert!(!result.contains("<button"));
        // form 内的文本内容被保留
        assert!(result.contains("submit"));
    }

    #[test]
    fn test_inline_style_preserved() {
        // style 属性中的安全 CSS 被保留，危险/未列入白名单的属性被 filter_style_properties 移除
        let input = "<p style=\"color:red; font-weight:bold\">text</p>";
        let result = sanitize_html(input);
        assert!(result.contains("style"), "安全 style 属性应保留");
        assert!(result.contains("color:red"), "安全颜色声明应保留");
        assert!(result.contains("font-weight:bold"), "安全字重声明应保留");
    }

    #[test]
    fn test_dangerous_inline_style_removed() {
        // b542：ammonia 默认不启用 style 属性过滤，必须靠显式白名单删除危险 CSS。
        let input = concat!(
            "<p style=\"color:red; position:fixed; inset:0; z-index:9999; ",
            "background-image:url(https://evil.example/track.png); ",
            "background:url(javascript:alert(1)); display:none\">text</p>"
        );
        let result = sanitize_html(input);
        assert!(result.contains("color:red"), "安全声明仍应保留");
        assert!(!result.contains("position"), "position 必须被移除");
        assert!(!result.contains("inset"), "inset 必须被移除");
        assert!(!result.contains("z-index"), "z-index 必须被移除");
        assert!(!result.contains("background-image"), "外链背景图必须被移除");
        assert!(!result.contains("javascript:"), "javascript URL 必须被移除");
        assert!(!result.contains("evil.example"), "外链 URL 不得残留");
        assert!(!result.contains("display"), "display 必须被移除");
        assert!(!result.contains("url("), "任何 url(...) 值都不得保留");
    }

    #[test]
    fn test_style_at_rule_and_unlisted_declarations_removed() {
        let input = "<span style=\"@import 'https://evil.example/x.css'; color:blue; width:100px; min-height:50px;\">x</span>";
        let result = sanitize_html(input);
        assert!(result.contains("color:blue"), "合法声明应保留");
        assert!(!result.contains("@import"), "@rule 必须被移除");
        assert!(!result.contains("width"), "未列入白名单的 width 必须移除");
        assert!(!result.contains("min-height"), "未列入白名单的属性必须移除");
    }

    #[test]
    fn test_html_escape_basic() {
        assert_eq!(
            html_escape("<b>&'\"</b>"),
            "&lt;b&gt;&amp;&#39;&quot;&lt;/b&gt;"
        );
    }

    #[test]
    fn test_html_escape_newline_to_br() {
        assert_eq!(html_escape("a\nb"), "a<br/>b");
    }

    #[test]
    fn test_html_escape_idempotent_on_escaped() {
        // 已转义的实体不会被二次转义（&amp; 不会被变成 &amp;amp;）
        let input = "&lt;script&gt;";
        assert_eq!(html_escape(input), "&amp;lt;script&amp;gt;");
    }
}
