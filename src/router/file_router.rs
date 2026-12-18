//! 文件管理路由

use axum::Router;
use axum::routing::{delete, get, post};
use std::sync::Arc;

use crate::handler::file_handler;
use crate::state::AppState;

pub fn file_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/system/file/list", get(file_handler::list))
        .route("/system/file/upload", post(file_handler::upload))
        .route("/system/file/delete", delete(file_handler::delete))
        .route("/system/file/preview", get(file_handler::preview))
        .route(
            "/system/file/batch-download",
            post(file_handler::batch_download),
        )
}
