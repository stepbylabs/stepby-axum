// stepby-axum/src/common/url_check.rs
//! 绝对 HTTP(S) URL 与 WebAuthn origin 的**语法校验单一事实源**（b524）。
//!
//! # 立案
//!
//! 多处配置/协议入口只做 `starts_with("http://")` / `starts_with("https://")` 或手写
//! `split("://")` 后取非空 authority：
//!
//! - `common::webhook::url_is_http` 会放行 `http://@/hook`、`http://host:99999`、
//!   `http://[::1` 等连 `url::Url` 都解析不了的目标，配置保存成功但每次投递都在网关守卫
//!   处失败；
//! - SSO 客户端 `redirect_uris` / `sector_identifier_uri` 只判前缀，`https://`、
//!   `https://exa mple.com/cb` 都会被写库，真实授权时无法回调或违反 OIDC 约束；
//! - `SSO_ISSUER` 的本地例外用 `starts_with("http://localhost")`，`http://localhost.evil.com`
//!   也会被误当成本地地址而绕过 HTTPS 要求；
//! - WebAuthn `origin` 只判 `Url::parse().is_ok()`，带路径/查询/凭据的串也通过，且未做
//!   规范化（`https://example.com:443/` 与浏览器发送的 `https://example.com` 不相等）。
//!
//! 统一收在本模块后，所有入口共享同一套"可解析 + 协议白名单 + 非空 host + 无空白/控制符 +
//! 端口非 0"判据；origin 额外要求无凭据/路径/查询/片段并输出浏览器同口径的规范化字符串。

use url::Url;

/// URL 文本中是否含空白或控制字符（`Url::parse` 会按 WHATWG 规则吞掉 Tab/换行，
/// 必须在解析前先拒绝，避免 `http://exa\nmple.com` 被静默归一成另一个合法目标）。
fn has_blank_or_control(raw: &str) -> bool {
    raw.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// 原始文本是否具备 `http(s)://<authority>` 形态。
///
/// WHATWG 解析器会把 `http:///path` 归一成 `http://path/`，把 `http:example.com`
/// 归一成 `http://example.com/`；配置/协议入口必须要求显式 authority，不能把这类
/// 畸形写法当成合法目标（b524 单测与 SSO/Webhook 入口均已锁定拒绝）。
fn has_explicit_authority(raw: &str) -> bool {
    let Some(colon) = raw.find(':') else {
        return false;
    };
    let scheme = &raw[..colon];
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    let Some(rest) = raw[colon + 1..].strip_prefix("//") else {
        return false;
    };
    !rest.is_empty() && !rest.starts_with(['/', '?', '#'])
}

/// 解析绝对 HTTP(S) URL：仅 `http` / `https`、显式 `//authority`、host 非空、
/// 端口非 0、无空白/控制符、无反斜杠。
///
/// 反斜杠在 WHATWG 特殊协议解析里等价于 `/`：`http://\\evil.com` 会被归一成
/// `http://evil.com/`，绕过 `has_explicit_authority` 的显式 authority 约束；
/// `http://evil.com\\@attacker.com` 则会把 authority 截在 `evil.com` 而把
/// `@attacker.com` 变成路径。HTTP(S) URL 的合法分隔符只能是 `/`，字面反斜杠
/// 必须经 `%5C` 百分号编码，故整串任何位置出现裸反斜杠都直接拒绝。
pub(crate) fn parse_http_url(raw: &str) -> Option<Url> {
    let raw = raw.trim();
    if raw.is_empty()
        || has_blank_or_control(raw)
        || raw.contains('\\')
        || !has_explicit_authority(raw)
    {
        return None;
    }
    let parsed = Url::parse(raw).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    if parsed.port() == Some(0) {
        return None;
    }
    let host = parsed.host_str()?;
    if host.is_empty() {
        return None;
    }
    Some(parsed)
}

/// 是否为可解析、带非空 host 的绝对 HTTP(S) URL（协议名大小写不敏感，两端空白裁剪）。
pub fn is_http_url(raw: &str) -> bool {
    parse_http_url(raw).is_some()
}

/// 同 [`is_http_url`]，但协议必须为 `https`（OIDC sector_identifier_uri 等场景）。
pub fn is_https_url(raw: &str) -> bool {
    parse_http_url(raw).is_some_and(|parsed| parsed.scheme() == "https")
}

/// 同 [`is_http_url`]，且不得带 fragment（OAuth 2.0 `redirect_uri` 规范约束）。
pub fn is_http_url_without_fragment(raw: &str) -> bool {
    parse_http_url(raw).is_some_and(|parsed| parsed.fragment().is_none())
}

/// 规范化 WebAuthn origin（浏览器 `clientDataJSON.origin` 同口径）：
/// 必须是 http(s) 绝对地址、host 非空、无凭据/路径/查询/片段；输出
/// `scheme://host[:port]`（去掉默认端口与尾斜杠）。
///
/// 原实现直接把配置串原样交给 WebAuthn 校验：`https://example.com/` 或
/// `https://example.com:443` 与浏览器实际发送的 `https://example.com` 字符串不等，
/// 表现为"配置看着合法、Passkey 恒失败"。这里统一归一成浏览器 origin 序列化。
pub fn normalized_origin(raw: &str) -> Option<String> {
    let parsed = parse_http_url(raw)?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    if parsed.path() != "/" || parsed.query().is_some() || parsed.fragment().is_some() {
        return None;
    }
    Some(parsed.origin().ascii_serialization())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_well_formed_http_urls() {
        for good in [
            "https://ops.example.com/hook",
            "  http://10.0.0.1:9000/hook  ",
            "HTTPS://ops.example.com/hook",
            "HtTp://ops.example.com",
            "http://[::1]:8080/hook",
            "https://user:pass@hook.example.com/notify?x=1",
            "https://example.com/%E4%B8%AD%E6%96%87",
        ] {
            assert!(is_http_url(good), "{good:?} 应被接受为 HTTP(S) URL");
        }
    }

    #[test]
    fn rejects_malformed_or_non_http_urls() {
        for bad in [
            "file:///etc/passwd",
            "ftp://x/y",
            "ops.example.com",
            "/relative/path",
            "",
            "   ",
            "https://",
            "http:///path",
            "https:///sector",
            "http:example.com",
            "http://?query=1",
            "http://#frag",
            "http://@/hook",
            "http://\\evil.com",
            "http://\\@evil.com/hook",
            "https://\\evil.com/path",
            "http://evil.com\\@attacker.com",
            "http://:9000/hook",
            "http://exa mple.com",
            "http://exa\nmple.com",
            "http://exa\tmple.com",
            "http://host:abc/hook",
            "http://host:99999/hook",
            "http://host:0/hook",
            "http://[::1/hook",
            "httpx://ops.example.com/hook",
            "https://example.com/a b",
        ] {
            assert!(!is_http_url(bad), "{bad:?} 不应被接受为 HTTP(S) URL");
        }
    }

    #[test]
    fn https_and_fragment_checks_are_exact() {
        assert!(is_https_url("https://corp.example/sector"));
        assert!(is_https_url("HTTPS://CORP.EXAMPLE/sector"));
        assert!(!is_https_url("http://corp.example/sector"));
        assert!(!is_https_url("https://"));
        assert!(is_http_url_without_fragment(
            "https://app.example.com/cb?x=1"
        ));
        assert!(!is_http_url_without_fragment(
            "https://app.example.com/cb#frag"
        ));
        assert!(!is_http_url_without_fragment("http://@/cb"));
    }

    #[test]
    fn normalized_origin_produces_browser_serialization() {
        assert_eq!(
            normalized_origin("http://localhost:5173").as_deref(),
            Some("http://localhost:5173")
        );
        assert_eq!(
            normalized_origin("https://example.com:443/").as_deref(),
            Some("https://example.com")
        );
        assert_eq!(
            normalized_origin("HTTPS://Example.COM").as_deref(),
            Some("https://example.com")
        );
        assert_eq!(
            normalized_origin("http://[::1]:8080/").as_deref(),
            Some("http://[::1]:8080")
        );
    }

    #[test]
    fn normalized_origin_rejects_credentials_path_query_fragment_and_non_origin() {
        for bad in [
            "https://example.com/app",
            "https://example.com/?x=1",
            "https://example.com/#frag",
            "https://user@example.com",
            "https://user:pass@example.com",
            "https://example.com:0",
            "https://",
            "ftp://example.com",
            "http://exa mple.com",
            "https://\\evil.com",
        ] {
            assert!(normalized_origin(bad).is_none(), "{bad:?} 不是合法 origin");
        }
    }
}
