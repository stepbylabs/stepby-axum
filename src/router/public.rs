// stepby-axum/src/router/public.rs

use crate::handler;
use crate::handler::ws_handler;
use crate::router::auth_router;
use crate::state::AppState;
use axum::Router;
use axum::routing::get;
use std::sync::Arc;

/// 构建公开路由（免鉴权）
/// 含：/health、/ready、/metrics、/captchaImage、/login、/ws（WebSocket，query 参数鉴权）
pub fn public_routes(state: Arc<AppState>) -> Router<Arc<AppState>> {
    Router::new()
        .route("/health", get(handler::health))
        // b278 AI-2：就绪探针（DB/共享态 DOWN ⇒ 503，供 K8s readinessProbe 摘流）；
        // 免鉴权（探针不带 token），实时探测不读 /health 的 5s 缓存
        .route("/ready", get(handler::ready))
        .route("/metrics", get(handler::metrics))
        // WebSocket 升级握手：通过 query 参数 token 鉴权（WS 无法使用 layer 中间件）
        .route("/ws", get(ws_handler::ws_handler))
        .merge(auth_router::public_auth_routes(state.clone()))
        // WebAuthn / Passkey 公开登录端点（免鉴权 + 限流；能力位 auth.webauthn 关闭时 404）
        .merge(crate::router::webauthn_router::public_webauthn_routes(
            state.clone(),
        ))
        .merge(crate::router::sys_oauth_router::public_oauth_routes(
            state.clone(),
        ))
        .merge(crate::router::sso_router::public_sso_routes(state.clone()))
        // b645：公开分享链接下载（免鉴权 + 独立限流档 + 出站审计）
        .merge(crate::router::download_share_router::public_download_share_routes(state.clone()))
        // v5-D12：SCIM 2.0（Bearer 自校验，禁用时 404）
        .merge(crate::router::scim_router::public_scim_routes(
            state.clone(),
        ))
        // b662：Alertmanager 入站 receiver（Bearer 自校验，禁用时 404）
        .merge(crate::router::alertmanager_router::public_alertmanager_routes(state))
}
