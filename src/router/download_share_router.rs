// stepby-axum/src/router/download_share_router.rs
//! 公开下载分享链接路由（b645）。
//!
//! 公开面（免鉴权，挂限流中间件；令牌自校验 + 服务端状态校验）：
//! - GET /public/async-download/{token} 凭分享令牌下载异步导出产物 / 导入失败行报告
//!
//! 管理面（仅登录）在 `sys_user_pref_router.rs` 的 `/system/profile/download-shares*`。

use std::sync::Arc;

use axum::Router;
use axum::routing::get;

use crate::handler;
use crate::state::AppState;

/// 公开分享下载端点（免鉴权，独立限流档；失败统一 404 不泄露链接状态）。
pub fn public_download_share_routes(state: Arc<AppState>) -> Router<Arc<AppState>> {
    Router::new()
        // 路由模板字面量与 `PUBLIC_DOWNLOAD_ROUTE` / 限流档位 / EgressKind 逐字一致
        // （unit test `public_download_route_template_is_single_sourced` 对账）。
        .route(
            "/public/async-download/{token}",
            get(handler::download_share_handler::public_download),
        )
        // 限流：防匿名暴力枚举令牌/高频拉取（敏感档位矩阵为本路由登记独立桶）
        .route_layer(axum::middleware::from_fn_with_state(
            state,
            crate::middleware::rate_limit::rate_limit_middleware,
        ))
}

#[cfg(test)]
mod tests {
    use crate::service::download_share_service::PUBLIC_DOWNLOAD_ROUTE;

    #[test]
    fn public_download_route_template_is_single_sourced() {
        assert_eq!(
            PUBLIC_DOWNLOAD_ROUTE, "/public/async-download/{token}",
            "服务常量、路由注册字面量、限流档位与 EgressKind 必须逐字一致"
        );
    }
}
