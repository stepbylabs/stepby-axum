// stepby-axum/src/router/alertmanager_router.rs
//! b662：Prometheus Alertmanager 入站 webhook 公开路由。
//!
//! 免平台 JWT（Alertmanager 服务器对服务器调用），handler 内自校验独立 Bearer；
//! 挂公开段 IP 限流中间件（配置沿用 `[rate_limit]` 全局档）防凭据枚举与资源耗尽。

use std::sync::Arc;

use axum::Router;
use axum::routing::post;

use crate::handler::alertmanager_handler;
use crate::middleware::rate_limit_middleware;
use crate::state::AppState;

/// POST /public/alertmanager/webhook（关闭态 404 + Bearer 自校验 + IP 限流）
pub fn public_alertmanager_routes(state: Arc<AppState>) -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/public/alertmanager/webhook",
            post(alertmanager_handler::webhook),
        )
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            rate_limit_middleware,
        ))
        .with_state(state)
}
