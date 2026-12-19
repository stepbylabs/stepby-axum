// stepby-axum/src/middleware/https_enforcement.rs
//! 入站 HTTPS 强约束（b647，`[security].require_https`）。
//!
//! # 为什么需要它
//!
//! 本进程只监听 HTTP（TLS 由反向代理/国密网关终止）。在等保/密评场景里，"反代配了
//! TLS" 并不等于"应用只走 HTTPS"：若后端端口在集群内/宿主上仍可达，攻击者或误配置
//! 的探针可直接以明文 HTTP 调用登录、导出、下载等接口，安全响应头里的 HSTS 也只对
//! 浏览器生效、拦不住 API 直连。本中间件在应用层补上最后一道 fail-closed 闸门：
//!
//! - `require_https = false`（默认）：零行为变化，等价于改造前；
//! - `require_https = true`：
//!   - 放行 `/health`、`/ready`（仅探活布尔/版本摘要，不含业务数据；K8s/Compose
//!     直连探针不携带 `X-Forwarded-Proto`，若一并拒绝会导致 Pod 永久 NotReady）；
//!   - 其余请求必须来自 `[server].trusted_proxies` 且 `X-Forwarded-Proto` 链**末段**为
//!     `https`（复用 `crate::utils::ip::trusted_forwarded_proto` 同一判据，
//!     紧邻后端的可信代理追加值优先，不可信来源伪造头无效、同名多行非法值整链 fail-closed）；
//!   - 否则返回 403（`AppError::forbidden` + `error.security.https_required`），
//!     响应仍穿过外层 `security_headers`（带 HSTS 等安全头）与 `locale`（本地化文案）。
//!
//! # 与反向代理的信任边界
//!
//! `trusted_proxies` 里的代理必须**覆盖**而不是透传客户端自带的 `X-Forwarded-Proto`
//! （Nginx 用 `proxy_set_header X-Forwarded-Proto $scheme;` 覆盖；仅当 TLS 在该
//! Nginx 上终止时 `$scheme=https`）。若代理只是 forward 客户端头，客户端可直接伪造
//! `X-Forwarded-Proto: https` 绕过——这是部署契约，写在 `docs/deployment.md` 与
//! `deploy/README.md` 的 TLS/TLCP 矩阵里。

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{ConnectInfo, Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

/// 中间件状态：从 `Settings` 在 `build_app` 时克隆出的最小配置快照
/// （避免把整个 `Arc<AppState>` 作为 layer state，便于单测独立构造）。
#[derive(Debug, Clone)]
pub struct HttpsGuardConfig {
    pub require_https: bool,
    pub trusted_proxies: Vec<String>,
}

impl HttpsGuardConfig {
    /// 测试/构造便捷：关闭闸门
    pub fn disabled() -> Self {
        Self {
            require_https: false,
            trusted_proxies: Vec::new(),
        }
    }
}

/// 探活端点豁免列表（仅无业务数据的健康检查；其余一律受 `require_https` 约束）
pub const HTTPS_EXEMPT_PATHS: [&str; 2] = ["/health", "/ready"];

/// 纯判定：当前请求是否满足 HTTPS 约束（不含短路配置开关）
///
/// - 豁免路径直接放行；
/// - 无可信对端 `ConnectInfo`（例如单测 oneshot 未注入）视为不可信 ⇒ 拒绝；
/// - 对端为可信代理且 `trusted_forwarded_proto == "https"` ⇒ 放行；其余拒绝。
pub fn is_secure_request(
    path: &str,
    headers: &axum::http::HeaderMap,
    peer: Option<std::net::IpAddr>,
    trusted_proxies: &[String],
) -> bool {
    if HTTPS_EXEMPT_PATHS.contains(&path) {
        return true;
    }
    match peer {
        Some(peer_ip) => {
            crate::utils::ip::trusted_forwarded_proto(headers, peer_ip, trusted_proxies) == "https"
        }
        None => false,
    }
}

/// Axum 中间件入口：挂载在 `locale` 之内、`monitoring` 之外（见 `router::build_app`）。
pub async fn https_enforcement_middleware(
    State(cfg): State<Arc<HttpsGuardConfig>>,
    req: Request,
    next: Next,
) -> Response {
    if !cfg.require_https {
        return next.run(req).await;
    }
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip());
    if is_secure_request(req.uri().path(), req.headers(), peer, &cfg.trusted_proxies) {
        return next.run(req).await;
    }
    // b648：拒绝事实写入进程内指标（Prometheus 累计 + 告警指标 https_rejected_5m 的 5 分钟窗口）。
    crate::observability::metrics::MetricsRegistry::global().record_https_rejection();
    tracing::debug!(
        path = %req.uri().path(),
        "入站 HTTPS 强约束拒绝明文/不可信协议请求（require_https=true）；累计与近期窗口已计入指标"
    );
    let mut response =
        crate::common::error::AppError::forbidden(&crate::tr!("error.security.https_required"))
            .into_response();
    // 明文请求被拒时明确要求客户端/代理不要复用连接（避免中间设备把明文连接当 keep-alive 复用）
    response.headers_mut().insert(
        axum::http::header::CONNECTION,
        axum::http::HeaderValue::from_static("close"),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::body::Body;
    use axum::http::{HeaderMap, Request, StatusCode};
    use axum::routing::get;
    use tower::ServiceExt;

    fn test_router(require_https: bool) -> Router {
        let cfg = Arc::new(HttpsGuardConfig {
            require_https,
            trusted_proxies: vec!["10.0.0.0/8".to_string(), "127.0.0.1".to_string()],
        });
        Router::new()
            .route("/health", get(|| async { (StatusCode::OK, "ok") }))
            .route("/ready", get(|| async { (StatusCode::OK, "ready") }))
            .route("/api/ping", get(|| async { (StatusCode::OK, "pong") }))
            .layer(axum::middleware::from_fn_with_state(
                cfg,
                https_enforcement_middleware,
            ))
            // 外层安全头：被拒响应也必须带 HSTS 等安全头（验证层序契约）
            .layer(axum::middleware::from_fn(
                crate::middleware::security_headers,
            ))
    }

    fn req_with_peer(uri: &str, xfp: Option<&str>, peer: Option<&str>) -> Request<Body> {
        let mut builder = Request::builder().uri(uri);
        if let Some(v) = xfp {
            builder = builder.header("x-forwarded-proto", v);
        }
        let mut req = builder.body(Body::empty()).unwrap();
        if let Some(ip) = peer {
            req.extensions_mut()
                .insert(ConnectInfo(ip.parse::<SocketAddr>().unwrap()));
        }
        req
    }

    #[tokio::test]
    async fn disabled_keeps_plain_http_behaviour() {
        let resp = test_router(false)
            .oneshot(req_with_peer("/api/ping", None, Some("203.0.113.9:1234")))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn enabled_rejects_plain_http_and_untrusted_spoof_with_json_403() {
        let app = test_router(true);
        let registry = crate::observability::metrics::MetricsRegistry::global();
        let before_total = registry.https_rejections_total();
        let before_recent = registry.count_recent_event(
            crate::observability::metrics::RECENT_EVENT_HTTPS_REJECTED,
            std::time::Duration::from_secs(300),
        );
        let mut rejected = 0u64;
        for req in [
            // 直连不可信对端：即使伪造 XFP https 也必须拒绝
            req_with_peer("/api/ping", None, Some("203.0.113.9:1234")),
            req_with_peer("/api/ping", Some("https"), Some("203.0.113.9:1234")),
            // 可信反代但转发协议为 http
            req_with_peer("/api/ping", Some("http"), Some("10.0.0.5:8080")),
            // 可信反代但缺 XFP
            req_with_peer("/api/ping", None, Some("10.0.0.5:8080")),
            // 没有 ConnectInfo（不可信）
            req_with_peer("/api/ping", Some("https"), None),
            // 非法协议值
            req_with_peer("/api/ping", Some("ftp"), Some("10.0.0.5:8080")),
            // 伪造首段 https、最近一跳代理追加 http：取链末段必须拒绝
            req_with_peer("/api/ping", Some("HTTPS, http"), Some("10.0.0.5:8080")),
        ] {
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);
            rejected += 1;
            assert_eq!(
                resp.headers().get("strict-transport-security").unwrap(),
                "max-age=31536000; includeSubDomains",
                "被拒响应也必须带安全头（security_headers 在最外层）"
            );
            assert_eq!(resp.headers().get("connection").unwrap(), "close");
            let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
                .await
                .unwrap();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(json["code"], 403);
            assert!(
                json["msg"].as_str().unwrap_or("").contains("HTTPS"),
                "403 文案应说明需要 HTTPS: {json}"
            );
        }
        // b648：每个被拒请求都必须进入累计 counter 与近期窗口（告警指标 https_rejected_5m 数据源）。
        // 使用 >= 防止同进程并行测试同时递增；同时验证确实有增量（不可恒为 0）。
        assert!(
            registry.https_rejections_total() >= before_total + rejected,
            "HTTPS 拒绝累计数应至少增加 {rejected}"
        );
        assert!(
            registry.count_recent_event(
                crate::observability::metrics::RECENT_EVENT_HTTPS_REJECTED,
                std::time::Duration::from_secs(300),
            ) >= before_recent + rejected,
            "HTTPS 拒绝近期窗口应至少增加 {rejected}"
        );
    }

    #[tokio::test]
    async fn enabled_allows_trusted_proxy_https_and_probe_exemptions() {
        let app = test_router(true);
        for (uri, xfp, peer) in [
            ("/api/ping", Some("https"), Some("10.0.0.5:8080")),
            ("/api/ping", Some("http, HTTPS"), Some("10.0.0.5:8080")),
            ("/api/ping", Some("https"), Some("127.0.0.1:5000")),
            // 探活端点：直连 HTTP 豁免（K8s/Compose 探针）
            ("/health", None, Some("203.0.113.9:1234")),
            ("/ready", None, None),
        ] {
            let resp = app
                .clone()
                .oneshot(req_with_peer(uri, xfp, peer))
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::OK,
                "应放行: {uri} {xfp:?} {peer:?}"
            );
        }
    }

    #[test]
    fn pure_decision_does_not_exempt_prefix_spoof_paths() {
        let headers = HeaderMap::new();
        let peer = Some("127.0.0.1".parse().unwrap());
        let trusted = vec!["127.0.0.1".to_string()];
        assert!(is_secure_request("/health", &headers, peer, &trusted));
        assert!(is_secure_request("/ready", &headers, peer, &trusted));
        assert!(!is_secure_request("/healthz", &headers, peer, &trusted));
        assert!(!is_secure_request(
            "/prod-api/health",
            &headers,
            peer,
            &trusted
        ));
    }
}
