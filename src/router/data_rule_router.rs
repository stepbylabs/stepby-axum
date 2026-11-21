// stepby-axum/src/router/data_rule_router.rs
//! DP-01 数据权限规则管理路由（system 域）

use axum::Router;
use axum::routing::{get, post, put};
use std::sync::Arc;

use crate::handler::data_rule_handler;
use crate::state::AppState;

pub fn data_rule_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/system/dataRule/list", get(data_rule_handler::list))
        .route("/system/dataRule", post(data_rule_handler::save))
        .route(
            "/system/dataRule/{id}",
            // b239：编辑拆出 PUT（权限键 `system:dataRule:edit` 与前端按钮判据同源），
            // DELETE 保持原地。合并写法显式列出，避免后续新增方法时漏挂权限映射。
            put(data_rule_handler::update).delete(data_rule_handler::remove),
        )
}
