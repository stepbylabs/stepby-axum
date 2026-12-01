//! 回收站路由注册（b433）。
//!
//! - `/system/recycle/tables`   GET   当前视角可用的分类
//! - `/system/recycle/policy`   GET   自动彻底删除的策略快照（档位 / 保留天数）
//! - `/system/recycle/list`     GET   软删行分页列表
//! - `/system/recycle/restore`  POST  批量恢复
//! - `/system/recycle/purge`    POST  批量彻底删除
//!
//! 五条全部落在 `PERM_ROUTE_TABLE` 的 `system:recycle:*` 上（`permission` 中间件按
//! "方法 + 路径"精确匹配，路径必须与这里**逐字一致**——写成 `/system/recycle/list/`
//! 会静默落入"仅需登录"分支）。

use axum::Router;
use axum::routing::{get, post};
use std::sync::Arc;

use crate::handler::recycle_handler;
use crate::state::AppState;

/// 回收站路由
pub fn recycle_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/system/recycle/tables", get(recycle_handler::tables))
        .route("/system/recycle/policy", get(recycle_handler::policy))
        .route("/system/recycle/list", get(recycle_handler::list))
        .route("/system/recycle/restore", post(recycle_handler::restore))
        .route("/system/recycle/purge", post(recycle_handler::purge))
}
