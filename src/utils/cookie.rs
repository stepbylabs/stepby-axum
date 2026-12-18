// stepby-axum/src/utils/cookie.rs
//
//! 共享 Cookie 读写工具（b626）
//!
//! 之前 `cookie_value` 只在 `sso_handler` 内部私有实现，OAuth 登录流程需要读
//! 自有的 HttpOnly 防 CSRF Cookie 时没有可复用的解析器。这里把解析与序列化
//! 收敛到单一实现：
//! - 读取：兼容多行 `Cookie` 头与标准 `name=value; name2=value2` 分段；
//! - 写入：统一 `HttpOnly; SameSite=Lax; Path=/`，`https` 下追加 `Secure`；
//! - 清除：`Max-Age=0` 并由调用方按同一属性重放（浏览器要求同 Path/域名才覆盖）。

use axum::http::HeaderMap;
use axum::http::header::COOKIE;

/// 从请求头解析指定 Cookie 的值。
///
/// 返回 `Option<String>`：同名 Cookie 重复出现时取第一个；空值返回 `Some("")`
/// （调用方按“未携带有效 nonce”处理），不携带时返回 `None`。多行 `Cookie`
/// 头逐行查找，兼容 HTTP/1.1 与 HTTP/2 合并行为。
pub fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    if name.is_empty() {
        return None;
    }
    for header in headers.get_all(COOKIE) {
        let Ok(raw) = header.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            let pair = pair.trim();
            if let Some((key, value)) = pair.split_once('=') {
                if key.trim() != name {
                    continue;
                }
                let value = value.trim();
                // 兼容 RFC 6265 允许的可选双引号包裹
                let value = value
                    .strip_prefix('"')
                    .and_then(|v| v.strip_suffix('"'))
                    .unwrap_or(value);
                return Some(value.to_string());
            }
        }
    }
    None
}

/// 序列化写入用的 `Set-Cookie` 值。
///
/// 固定属性：`HttpOnly`（禁止脚本读取）、`SameSite=Lax`（跨站顶级 GET 回调仍能
/// 携带，阻断跨站子请求/表单伪造）、`Path=/`（覆盖 `/prod-api`、`/dev-api` 等
/// 所有前缀挂载点）。`secure=true` 时追加 `Secure`（仅 https 链路）。
pub fn build_cookie(name: &str, value: &str, max_age_secs: u64, secure: bool) -> String {
    let mut cookie =
        format!("{name}={value}; Path=/; Max-Age={max_age_secs}; HttpOnly; SameSite=Lax");
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

/// 序列化清除 Cookie 的 `Set-Cookie` 值（与 [`build_cookie`] 同 Path/属性）。
pub fn build_clear_cookie(name: &str, secure: bool) -> String {
    let mut cookie = format!("{name}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax");
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn cookie_value_parses_single_and_multiple_headers() {
        let mut headers = HeaderMap::new();
        headers.insert(COOKIE, HeaderValue::from_static("Admin-Token=abc; other=1"));
        assert_eq!(
            cookie_value(&headers, "Admin-Token").as_deref(),
            Some("abc")
        );
        assert_eq!(cookie_value(&headers, "other").as_deref(), Some("1"));
        assert_eq!(cookie_value(&headers, "missing"), None);

        headers.append(COOKIE, HeaderValue::from_static("oauth_state=\"xyz\""));
        assert_eq!(
            cookie_value(&headers, "oauth_state").as_deref(),
            Some("xyz")
        );
    }

    #[test]
    fn cookie_value_handles_empty_and_malformed_pairs() {
        let mut headers = HeaderMap::new();
        headers.insert(COOKIE, HeaderValue::from_static("a=;=broken;b=2"));
        assert_eq!(cookie_value(&headers, "a").as_deref(), Some(""));
        assert_eq!(cookie_value(&headers, "b").as_deref(), Some("2"));
        assert_eq!(cookie_value(&headers, "broken"), None);
        assert_eq!(cookie_value(&headers, ""), None);
    }

    #[test]
    fn build_cookie_uses_httponly_lax_and_conditional_secure() {
        assert_eq!(
            build_cookie("stepby_oauth_state", "nonce", 600, false),
            "stepby_oauth_state=nonce; Path=/; Max-Age=600; HttpOnly; SameSite=Lax"
        );
        assert_eq!(
            build_cookie("stepby_oauth_handoff", "nonce", 600, true),
            "stepby_oauth_handoff=nonce; Path=/; Max-Age=600; HttpOnly; SameSite=Lax; Secure"
        );
        assert_eq!(
            build_clear_cookie("stepby_oauth_handoff", true),
            "stepby_oauth_handoff=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax; Secure"
        );
    }
}
