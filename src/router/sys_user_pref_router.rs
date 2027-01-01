// stepby-axum/src/router/sys_user_pref_router.rs
//! 用户消息偏好 / 免打扰路由注册
//!
//! 受保护路由（需 auth_middleware + permission_middleware，但按 is_login_only_path
//! 白名单放行哪种操作都仅针对当前登录用户本人，无需 RBAC）：
//! - GET  /system/profile/pref   查询当前用户消息偏好
//! - PUT  /system/profile/pref   更新当前用户消息偏好 / 免打扰
//! - GET  /system/profile/filter-schemes              查询筛选方案
//! - POST /system/profile/filter-schemes              保存筛选方案
//! - GET  /system/profile/filter-schemes/share-options 自定义共享目标候选
//! - POST /system/profile/filter-schemes/transfer     转移筛选方案所有权
//! - DELETE /system/profile/filter-schemes/{schemeId} 删除筛选方案
//!
//! b678：站内信收件人收件箱（仅当前登录用户本人）：
//! - GET  /system/profile/messages                我的站内信分页
//! - GET  /system/profile/messages/unread-count   我的未读站内信数
//! - POST /system/profile/messages/read/{logIds}  标记本人指定记录已读
//! - POST /system/profile/messages/read-all       标记本人全部记录已读
//!
//! b701：AI 问数常用问题收藏（仅当前登录用户本人，落 `sys_user_pref.extra.aiFavorites`）：
//! - GET    /system/profile/ai-favorites                 查询本人收藏
//! - POST   /system/profile/ai-favorites                 收藏当前问题（幂等）
//! - DELETE /system/profile/ai-favorites/{favoriteId}    删除本人一条收藏

use axum::Router;
use axum::routing::{delete, get, post};
use std::sync::Arc;

use crate::handler::{sys_msg_handler, sys_user_pref_handler};
use crate::state::AppState;

/// 用户消息偏好与个人筛选方案路由（需挂在鉴权中间件下）
pub fn user_pref_routes() -> Router<Arc<AppState>> {
    Router::new()
        // GET 查询 / PUT 更新当前用户消息偏好
        .route(
            "/system/profile/pref",
            get(sys_user_pref_handler::get_pref).put(sys_user_pref_handler::update_pref),
        )
        // 列表筛选方案：仅操作当前登录用户本人的 extra 存档
        .route(
            "/system/profile/filter-schemes",
            get(sys_user_pref_handler::list_filter_schemes)
                .post(sys_user_pref_handler::save_filter_scheme),
        )
        // b630：同租户其他成员共享到指定页面的筛选方案（仅登录，租户隔离）
        .route(
            "/system/profile/filter-schemes/shared",
            get(sys_user_pref_handler::list_shared_filter_schemes),
        )
        // b635：自定义共享目标候选与所有权转移（仅登录，作用域限同租户）
        .route(
            "/system/profile/filter-schemes/share-options",
            get(sys_user_pref_handler::list_filter_scheme_share_options),
        )
        .route(
            "/system/profile/filter-schemes/transfer",
            axum::routing::post(sys_user_pref_handler::transfer_filter_scheme),
        )
        .route(
            "/system/profile/filter-schemes/{schemeId}",
            delete(sys_user_pref_handler::delete_filter_scheme),
        )
        // b641：各导入模块模板字段偏好（仅当前登录用户本人）
        .route(
            "/system/profile/import-template-prefs",
            get(sys_user_pref_handler::get_import_template_prefs),
        )
        .route(
            "/system/profile/import-template-prefs/{module}",
            axum::routing::put(sys_user_pref_handler::save_import_template_pref),
        )
        // b642：导出模板与定时导出订阅（仅当前登录用户本人；模块权限在服务层复核）
        // b644：共享列表与自定义共享候选（仅登录，同租户可见性在服务层判定）
        .route(
            "/system/profile/export-templates",
            get(sys_user_pref_handler::list_export_templates)
                .post(sys_user_pref_handler::save_export_template),
        )
        .route(
            "/system/profile/export-templates/shared",
            get(sys_user_pref_handler::list_shared_export_templates),
        )
        .route(
            "/system/profile/export-presets/share-options",
            get(sys_user_pref_handler::list_export_preset_share_options),
        )
        .route(
            "/system/profile/export-templates/{templateId}",
            delete(sys_user_pref_handler::delete_export_template),
        )
        .route(
            "/system/profile/export-subscriptions",
            get(sys_user_pref_handler::list_export_subscriptions)
                .post(sys_user_pref_handler::save_export_subscription),
        )
        .route(
            "/system/profile/export-subscriptions/shared",
            get(sys_user_pref_handler::list_shared_export_subscriptions),
        )
        .route(
            "/system/profile/export-subscriptions/{subId}",
            delete(sys_user_pref_handler::delete_export_subscription),
        )
        .route(
            "/system/profile/export-subscriptions/{subId}/run",
            axum::routing::post(sys_user_pref_handler::run_export_subscription),
        )
        // b645：异步任务产物的公开下载分享链接（仅当前登录用户本人；PAT 禁用；任务归属/超管在服务层复核）
        .route(
            "/system/profile/download-shares",
            get(crate::handler::download_share_handler::list_download_shares)
                .post(crate::handler::download_share_handler::create_download_share),
        )
        .route(
            "/system/profile/download-shares/{shareId}",
            delete(crate::handler::download_share_handler::revoke_download_share),
        )
        // b678：站内信收件人收件箱（仅当前登录用户本人；收件人由登录态决定）
        .route(
            "/system/profile/messages",
            get(sys_msg_handler::my_message_list),
        )
        .route(
            "/system/profile/messages/unread-count",
            get(sys_msg_handler::my_message_unread_count),
        )
        .route(
            "/system/profile/messages/read-all",
            post(sys_msg_handler::my_message_mark_all_read),
        )
        .route(
            "/system/profile/messages/read/{logIds}",
            post(sys_msg_handler::my_message_mark_read),
        )
        // b701（R6-X1）：AI 问数常用问题收藏（仅当前登录用户本人，落 sys_user_pref.extra）
        .route(
            "/system/profile/ai-favorites",
            get(sys_user_pref_handler::list_ai_favorites)
                .post(sys_user_pref_handler::save_ai_favorite),
        )
        .route(
            "/system/profile/ai-favorites/{favoriteId}",
            delete(sys_user_pref_handler::delete_ai_favorite),
        )
}
