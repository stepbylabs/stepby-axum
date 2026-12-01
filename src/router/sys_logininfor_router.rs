//! 登录日志路由注册
//!
//! 路由结构：
//! - /monitor/logininfor/* — 登录日志（6 个管理员接口）
//! - /monitor/my-login/list — 本人登录记录（自助，仅登录；属主校验在 service）

use axum::Router;
use axum::routing::{delete, get, post};
use std::sync::Arc;

use crate::handler::sys_logininfor_handler;
use crate::state::AppState;

/// 登录日志路由
pub fn logininfor_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/monitor/logininfor/list",
            get(sys_logininfor_handler::list),
        )
        // b426：自助入口（与 /monitor/my-session/list 对称）。无需 RBAC，属主恒为登录态，
        // 白名单见 `middleware/permission.rs::is_login_only_path`。
        .route(
            "/monitor/my-login/list",
            get(sys_logininfor_handler::my_login_list),
        )
        .route(
            "/monitor/logininfor/stats",
            get(sys_logininfor_handler::stats),
        )
        .route(
            "/monitor/logininfor/unlock/{userName}",
            post(sys_logininfor_handler::unlock),
        )
        .route(
            "/monitor/logininfor/{infoIds}",
            delete(sys_logininfor_handler::remove),
        )
        .route(
            "/monitor/logininfor/clean",
            delete(sys_logininfor_handler::clean),
        )
        .route(
            "/monitor/logininfor/export",
            post(sys_logininfor_handler::export),
        )
}
