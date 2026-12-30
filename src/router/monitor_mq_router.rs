// stepby-axum/src/router/monitor_mq_router.rs
//! MQ 管理面路由（b684 / 路线图 M5）—— 平台专属（租户操作者一律 403）。
//!
//! - `/monitor/mq/overview`       GET   provider 状态与 outbox 计数 → `monitor:mq:list`
//! - `/monitor/mq/outbox/list`    GET   outbox 只读分页列表（无 payload）→ `monitor:mq:list`
//! - `/monitor/mq/outbox/replay`  POST  死信人工重放 → `monitor:mq:replay`
//!
//! 权限键登记在 `middleware::permission::PERM_ROUTE_TABLE`，前缀 `monitor:mq:` 在
//! `common::tenant::PLATFORM_ONLY_PERM_PREFIXES` 内（启动治理会剔除任何租户授权），
//! 路由组再套 `platform_only_guard`（第二道防线），handler/service 内 `tid==0`
//! 判定为第三道防线。

use axum::Router;
use axum::routing::{get, post};
use std::sync::Arc;

use crate::handler::monitor_mq_handler;
use crate::middleware::platform_guard::platform_only_guard;
use crate::state::AppState;

/// MQ 管理面路由（平台专属）。
pub fn monitor_mq_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/monitor/mq/overview", get(monitor_mq_handler::overview))
        .route("/monitor/mq/outbox/list", get(monitor_mq_handler::list))
        .route(
            "/monitor/mq/outbox/replay",
            post(monitor_mq_handler::replay),
        )
        .route_layer(axum::middleware::from_fn(platform_only_guard))
}
