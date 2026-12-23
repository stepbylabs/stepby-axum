//! 服务器对服务器 Bearer 凭据校验的单一实现（b662）。
//!
//! SCIM 2.0 与 Alertmanager 入站 receiver 都是「免平台 JWT、handler 内自校验
//! 独立 Bearer」的公开通道：关闭态先于凭据校验短路（不暴露端点存在性），
//! 开启态用 `token_hash` + 常量时间比较，避免按字节提前返回造成哈希前缀时序侧信道。
//! 此前 SCIM 单独实现了一份，Alertmanager 若再抄一份就是第二套严格度。

use axum::http::{HeaderMap, header};

use crate::utils::crypto::{constant_time_eq, token_hash};

/// 校验 `Authorization: Bearer <token>` 是否与期望凭据一致。
///
/// 空期望值或空/缺失凭据一律返回 `false`（fail-closed）；比较对象是两侧
/// 的 SHA-256 哈希，固定长度比较不会泄露令牌长度之外的信息。
pub fn bearer_token_matches(headers: &HeaderMap, expected: &str) -> bool {
    let expected = expected.trim();
    if expected.is_empty() {
        return false;
    }
    let presented = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or_default();
    if presented.is_empty() {
        return false;
    }
    constant_time_eq(
        token_hash(presented).as_bytes(),
        token_hash(expected).as_bytes(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn headers_with(auth: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::AUTHORIZATION, HeaderValue::from_str(auth).unwrap());
        h
    }

    #[test]
    fn matches_only_exact_bearer_token_and_fails_closed_on_empty() {
        let token = "a".repeat(40);
        assert!(bearer_token_matches(
            &headers_with(&format!("Bearer {token}")),
            &format!(" {token} ")
        ));
        assert!(!bearer_token_matches(&headers_with("Bearer wrong"), &token));
        assert!(!bearer_token_matches(&headers_with("bearer wrong"), &token));
        assert!(!bearer_token_matches(&HeaderMap::new(), &token));
        assert!(!bearer_token_matches(
            &headers_with(&format!("Bearer {token}")),
            ""
        ));
        assert!(!bearer_token_matches(&headers_with("Bearer "), &token));
    }
}
