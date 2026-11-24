// stepby-axum/src/router/recording_command_router.rs
//! 录制快捷命令路由注册
//!
//! 静态段 `list` 只注册 GET，参数段 `{commandId}` 注册 PUT/DELETE，`{commandId}/execute`
//! 注册 POST——方法集与静态段不相交，无 axum 路由歧义（同 op_recording_router 的判据）。
//! 全部挂在鉴权子树下；CRUD 为个人数据白名单，execute 在 handler 内另做回放权限校验。

use axum::Router;
use axum::routing::{get, post, put};
use std::sync::Arc;

use crate::handler::recording_command_handler;
use crate::state::AppState;

pub fn recording_command_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/tool/recording-command/list",
            get(recording_command_handler::list),
        )
        .route(
            "/tool/recording-command",
            post(recording_command_handler::create),
        )
        .route(
            "/tool/recording-command/{commandId}",
            put(recording_command_handler::update).delete(recording_command_handler::remove),
        )
        .route(
            "/tool/recording-command/{commandId}/execute",
            post(recording_command_handler::execute),
        )
}
