// stepby-axum/src/common/webhook.rs
//! 出站 webhook 的**共用内核**。
//!
//! [`crate::config::settings::AcmeConfig`]（证书需求输出）与
//! [`crate::config::settings::EventsConfig`]（领域事件输出）都遵循同一套出站契约
//! （`off | webhook` + http(s) 目标 + 可选 HMAC-SHA256 签名），故把"地址合法性判定"
//! 与"签名算法"收敛到本模块——**单一事实源**，避免两处各写一套后口径漂移。

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

/// 出站目标地址合法性：仅接受可解析的 `http://` / `https://` 绝对 URL（协议名大小写
/// 不敏感，两端空白自动裁剪），且 host 非空、端口非 0、无空白/控制字符。
///
/// b524：旧实现只切出 `://` 后的非空 authority 文本，`http://@/hook`、`http://host:abc`、
/// `http://[::1` 这类 `url::Url` 解析不了的目标也会被当成合法配置保存，每次投递才在
/// 网关守卫处失败。现委托 [`crate::common::url_check::is_http_url`] 做完整语法解析，
/// 配置保存与真实投递使用同一判据。
///
/// 刻意拒绝 `file:` / `ftp:` / 相对路径等——出站契约只面向"运维自己声明的 HTTP 端点"，
/// 非 HTTP scheme 一律视为**未配置**（fail-safe，不会把本地文件当推送目标）。
pub fn url_is_http(url: &str) -> bool {
    crate::common::url_check::is_http_url(url)
}

/// HMAC-SHA256 签名（hex 小写）。未配置 `secret` 时调用方不应调用本函数。
pub fn sign_hmac_sha256(secret: &str, body: &[u8]) -> String {
    // Hmac::<Sha256>::new_from_slice 对任意长度密钥都成功（HMAC 规范允许）；此处退化为不可达
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret.as_bytes())
        .expect("HMAC 接受任意长度密钥，构造不会失败");
    mac.update(body);
    hex::encode(mac.finalize().into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 签名对齐**外部已知测试向量**（RFC 2104 常见用例），非自证
    #[test]
    fn test_sign_matches_known_vector() {
        assert_eq!(
            sign_hmac_sha256("key", b"The quick brown fox jumps over the lazy dog"),
            "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"
        );
        // 确定性 + 密钥敏感
        assert_eq!(
            sign_hmac_sha256("k", b"body"),
            sign_hmac_sha256("k", b"body")
        );
        assert_ne!(
            sign_hmac_sha256("k1", b"body"),
            sign_hmac_sha256("k2", b"body")
        );
    }

    /// 地址判定：仅 http(s) 且必须有主机；协议名大小写不敏感、裁剪两端空白；
    /// 其余 scheme / 相对路径 / 空串 / 无 authority 目标一律拒绝
    #[test]
    fn test_url_is_http() {
        assert!(url_is_http("https://ops.example.com/hook"));
        assert!(url_is_http("  http://10.0.0.1:9000/hook  "));
        assert!(url_is_http("HTTPS://ops.example.com/hook"));
        assert!(url_is_http("HtTp://ops.example.com"));
        for bad in [
            "file:///etc/passwd",
            "ftp://x/y",
            "ops.example.com",
            "/relative/path",
            "",
            "https://",
            "http:///path",
            "http://?query=1",
            "http://#frag",
            "http://exa mple.com",
            "httpx://ops.example.com/hook",
            // b524：旧 authority 判据放行的伪 URL，现在必须在配置校验期拒绝
            "http://@/hook",
            "http://:9000/hook",
            "http://host:abc/hook",
            "http://host:99999/hook",
            "http://host:0/hook",
            "http://[::1/hook",
            "http://exa\nmple.com",
        ] {
            assert!(!url_is_http(bad), "{bad} 不应被接受为出站目标");
        }
        assert!(
            url_is_http("http://[::1]:9000/hook"),
            "合法 IPv6 字面量目标必须接受"
        );
    }
}
