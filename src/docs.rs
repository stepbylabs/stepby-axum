//! OpenAPI 文档定义（基于 utoipa）
//!
//! 通过 `#[derive(OpenApi)]` 自动生成 OpenAPI 3.0 规范，
//! 并提供 Swagger UI 可视化界面。
//!
//! 访问路径：
//! - Swagger UI: `/swagger-ui`
//! - OpenAPI JSON: `/api-docs/openapi.json`
//! - Swagger UI 静态资源: `/swagger-ui-static/*`（本地自托管，无 CDN 依赖）

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use rust_embed::RustEmbed;
use std::sync::OnceLock;
use utoipa::OpenApi;
use utoipa::openapi::security::{HttpAuthScheme, HttpBuilder, SecurityRequirement, SecurityScheme};
use utoipa::openapi::{
    OpenApi as UtoipaOpenApi, RefOr, Schema,
    path::{Operation, Parameter},
};

/// 嵌入的 Swagger UI 静态资源（本地自托管，替代 unpkg CDN）
///
/// 优点：
/// - 无需外网访问，中国大陆用户不再受 unpkg.com CDN 慢速影响
/// - 资源随二进制分发，单可执行文件部署一致
/// - 完整性由编译期保证，无需 SRI 校验
#[derive(RustEmbed)]
#[folder = "static/swagger-ui/"]
struct SwaggerAssets;

#[derive(OpenApi)]
#[openapi(
    info(
        title = "Stepby Axum Backend API",
        version = "1.0.0",
        description = "基于 Axum 0.8 + SeaORM 1.1 的 Stepby 后端 API",
        license(name = "MIT", identifier = "MIT"),
    ),
    paths(
        // ==================== 认证模块 ====================
        crate::handler::auth_handler::login,
        crate::handler::auth_handler::logout,
        crate::handler::auth_handler::get_info,
        crate::handler::auth_handler::captcha,
        // WebAuthn / Passkey 登录（能力位 auth.webauthn，默认 off ⇒ 404）
        crate::handler::webauthn_handler::login_start,
        crate::handler::webauthn_handler::login_finish,
        // ==================== 用户管理 ====================
        crate::handler::sys_user_handler::list,
        crate::handler::sys_user_handler::get_info_by_id,
        crate::handler::sys_user_handler::add,
        crate::handler::sys_user_handler::edit,
        crate::handler::sys_user_handler::remove,
        crate::handler::sys_user_handler::import_template,
        crate::handler::sys_user_handler::import_data,
        crate::handler::sys_user_handler::anonymize_precheck,
        crate::handler::sys_user_handler::anonymize_user,
        // WebAuthn / Passkey 自助（绑定 / 凭据管理；能力位 auth.webauthn 门控）
        crate::handler::webauthn_handler::register_start,
        crate::handler::webauthn_handler::register_finish,
        crate::handler::webauthn_handler::list_credentials,
        crate::handler::webauthn_handler::delete_credential,
        // ==================== SCIM 组管理（v5-D12 Group） ====================
        crate::handler::sys_scim_group_handler::list,
        crate::handler::sys_scim_group_handler::get_info,
        crate::handler::sys_scim_group_handler::edit,
        crate::handler::sys_scim_group_handler::remove,
        // ==================== 角色管理 ====================
        crate::handler::sys_role_handler::list,
        crate::handler::sys_role_handler::get_info_by_id,
        crate::handler::sys_role_handler::add,
        crate::handler::sys_role_handler::edit,
        crate::handler::sys_role_handler::remove,
        crate::handler::sys_role_handler::change_status,
        crate::handler::sys_role_handler::data_scope,
        crate::handler::sys_role_handler::dept_tree_select,
        crate::handler::sys_role_handler::export,
        // 字段级权限 M2：角色字段权限矩阵
        crate::handler::sys_role_field_perm_handler::get_matrix,
        crate::handler::sys_role_field_perm_handler::save_matrix,
        // ==================== 菜单管理 ====================
        crate::handler::sys_menu_handler::list,
        crate::handler::sys_menu_handler::treeselect,
        crate::handler::sys_menu_handler::role_menu_treeselect,
        crate::handler::sys_menu_handler::get_info_by_id,
        crate::handler::sys_menu_handler::add,
        crate::handler::sys_menu_handler::edit,
        crate::handler::sys_menu_handler::update_sort,
        crate::handler::sys_menu_handler::remove,
        // ==================== 部门管理 ====================
        crate::handler::sys_dept_handler::list,
        crate::handler::sys_dept_handler::list_exclude,
        crate::handler::sys_dept_handler::treeselect,
        crate::handler::sys_dept_handler::get_info,
        crate::handler::sys_dept_handler::add,
        crate::handler::sys_dept_handler::edit,
        crate::handler::sys_dept_handler::update_sort,
        crate::handler::sys_dept_handler::remove,
        // ==================== 岗位管理 ====================
        crate::handler::sys_post_handler::list,
        crate::handler::sys_post_handler::optionselect,
        crate::handler::sys_post_handler::get_info,
        crate::handler::sys_post_handler::add,
        crate::handler::sys_post_handler::edit,
        crate::handler::sys_post_handler::remove,
        crate::handler::sys_post_handler::export,
        // ==================== 回收站（软删恢复，b433） ====================
        crate::handler::recycle_handler::tables,
        crate::handler::recycle_handler::policy,
        crate::handler::recycle_handler::list,
        crate::handler::recycle_handler::restore,
        crate::handler::recycle_handler::purge,
        // ==================== 参数配置 ====================
        crate::handler::sys_config_handler::list,
        crate::handler::sys_config_handler::get_config_by_key,
        crate::handler::sys_config_handler::get_info,
        crate::handler::sys_config_handler::add,
        crate::handler::sys_config_handler::edit,
        crate::handler::sys_config_handler::remove,
        crate::handler::sys_config_handler::refresh_cache,
        crate::handler::sys_config_handler::export,
        // ==================== 通知公告 ====================
        crate::handler::sys_notice_handler::list,
        crate::handler::sys_notice_handler::get_info,
        crate::handler::sys_notice_handler::add,
        crate::handler::sys_notice_handler::edit,
        crate::handler::sys_notice_handler::remove,
        // ==================== 字典管理 ====================
        crate::handler::sys_dict_handler::dict_type_list,
        crate::handler::sys_dict_handler::dict_type_optionselect,
        crate::handler::sys_dict_handler::dict_type_refresh_cache,
        crate::handler::sys_dict_handler::dict_type_export,
        crate::handler::sys_dict_handler::dict_type_get_info,
        crate::handler::sys_dict_handler::dict_type_add,
        crate::handler::sys_dict_handler::dict_type_edit,
        crate::handler::sys_dict_handler::dict_type_remove,
        crate::handler::sys_dict_handler::dict_data_list,
        crate::handler::sys_dict_handler::dict_data_by_type,
        crate::handler::sys_dict_handler::dict_data_get_info,
        crate::handler::sys_dict_handler::dict_data_add,
        crate::handler::sys_dict_handler::dict_data_edit,
        crate::handler::sys_dict_handler::dict_data_remove,
        // ==================== 定时任务 ====================
        crate::handler::sys_job_handler::list,
        crate::handler::sys_job_handler::get_info_by_id,
        crate::handler::sys_job_handler::add,
        crate::handler::sys_job_handler::edit,
        crate::handler::sys_job_handler::remove,
        crate::handler::sys_job_handler::change_status,
        crate::handler::sys_job_handler::run,
        crate::handler::sys_job_handler::export,
        // ==================== 任务日志 ====================
        crate::handler::sys_job_log_handler::list,
        crate::handler::sys_job_log_handler::remove,
        crate::handler::sys_job_log_handler::clean,
        crate::handler::sys_job_log_handler::export,
        // ==================== 登录日志 ====================
        crate::handler::sys_logininfor_handler::list,
        // b426：自助入口（本人登录记录，仅登录）——与 my-session/list 对称
        crate::handler::sys_logininfor_handler::my_login_list,
        crate::handler::sys_logininfor_handler::remove,
        crate::handler::sys_logininfor_handler::unlock,
        crate::handler::sys_logininfor_handler::clean,
        crate::handler::sys_logininfor_handler::export,
        // ==================== 操作日志 ====================
        crate::handler::sys_oper_log_handler::list,
        crate::handler::sys_oper_log_handler::remove,
        crate::handler::sys_oper_log_handler::clean,
        crate::handler::sys_oper_log_handler::export,
        crate::handler::sys_oper_log_handler::stats,
        crate::handler::sys_oper_log_handler::stats_by_type,
        crate::handler::sys_oper_log_handler::alarm_status,
        crate::handler::sys_oper_log_handler::compliance_report,
        crate::handler::sys_oper_log_handler::verify_chain,
        // ==================== 审计合规域（变更留痕）====================
        crate::audit::handler::list,
        crate::audit::handler::get_info,
        crate::audit::handler::export,
        // ==================== 前端异常监控（Tier-S #1）====================
        crate::handler::sys_frontend_error_handler::report,
        crate::handler::sys_frontend_error_handler::list,
        crate::handler::sys_frontend_error_handler::info,
        crate::handler::sys_frontend_error_handler::remove,
        crate::handler::sys_frontend_error_handler::clean,
        crate::handler::sys_frontend_error_handler::stats,
        // ==================== 缓存监控 ====================
        crate::handler::monitor_cache_handler::get_cache,
        crate::handler::monitor_cache_handler::get_names,
        crate::handler::monitor_cache_handler::get_keys,
        crate::handler::monitor_cache_handler::get_value,
        crate::handler::monitor_cache_handler::clear_cache_name,
        crate::handler::monitor_cache_handler::clear_cache_key,
        // b426：`clear_cache_all` 不再注册——端点已按 FLUSHDB 风险从路由移除（见
        // `router/monitor_cache_router.rs` 与 `middleware/permission.rs`），本清单却是
        // 独立的第二处出口，残留声明会让 OpenAPI 给出一个必 404 的 DELETE 端点。
        // 已在 `openapi_route_audit`（scripts/）里按「文档 path 必须存在于运行路由表」钉住。
        // ==================== 在线用户 ====================
        crate::handler::monitor_online_handler::list,
        crate::handler::monitor_online_handler::force_logout,
        // b426：自助入口（本人会话，仅登录）。此前只有声明注解、没有文档出口 ⇒
        // `/monitor/my-session/list` 在运行面存在但 OpenAPI 里看不到，
        // 与新增的 `/monitor/my-login/list` 不对称。
        crate::handler::monitor_online_handler::my_session_list,
        crate::handler::monitor_online_handler::my_session_logout,
        // ==================== 服务器监控 ====================
        crate::handler::monitor_server_handler::get_server,
        crate::handler::monitor_server_handler::get_db_pool,
        // ==================== 通用接口 ====================
        crate::handler::common_handler::upload,
        crate::handler::common_handler::download,
        crate::handler::common_handler::download_resource,
        crate::handler::upload_chunk_handler::chunk_init,
        crate::handler::upload_chunk_handler::chunk_part,
        crate::handler::upload_chunk_handler::chunk_session,
        crate::handler::upload_chunk_handler::chunk_complete,
        crate::handler::upload_chunk_handler::chunk_abort,
        crate::handler::common_search_handler::global_search,
        // ==================== 代码生成（补充） ====================
        crate::handler::tool_gen_handler::batch_gen_code,
        // ==================== 报表中心 + 定时订阅推送 ====================
        crate::handler::sys_report_handler::report_list,
        crate::handler::sys_report_handler::report_info,
        crate::handler::sys_report_handler::report_add,
        crate::handler::sys_report_handler::report_edit,
        crate::handler::sys_report_handler::report_remove,
        crate::handler::sys_report_handler::report_status,
        crate::handler::sys_report_handler::report_preview,
        crate::handler::sys_report_handler::sub_list,
        crate::handler::sys_report_handler::sub_info,
        crate::handler::sys_report_handler::sub_add,
        crate::handler::sys_report_handler::sub_edit,
        crate::handler::sys_report_handler::sub_remove,
        crate::handler::sys_report_handler::sub_status,
        crate::handler::sys_report_handler::sub_run,
        // ==================== 报表看板（配置化只读报表 v1）====================
        crate::handler::sys_report_board_handler::board_list,
        crate::handler::sys_report_board_handler::board_add,
        crate::handler::sys_report_board_handler::board_info,
        crate::handler::sys_report_board_handler::board_edit,
        crate::handler::sys_report_board_handler::board_remove,
        crate::handler::sys_report_board_handler::source_list,
        crate::handler::sys_report_board_handler::source_data,
        // ==================== 个人访问令牌（PAT，Tier-S #3）====================
        crate::handler::sys_pat_handler::list_mine,
        crate::handler::sys_pat_handler::scope_options,
        crate::handler::sys_pat_handler::policy,
        crate::handler::sys_pat_handler::create,
        crate::handler::sys_pat_handler::revoke_mine,
        crate::handler::sys_pat_handler::list_all,
        crate::handler::sys_pat_handler::revoke_by_admin,
        // ==================== 租户域名管理（多租户 Phase 3 域名链路）====================
        crate::handler::sys_tenant_domain_handler::list,
        crate::handler::sys_tenant_domain_handler::add,
        crate::handler::sys_tenant_domain_handler::verify,
        crate::handler::sys_tenant_domain_handler::set_primary,
        crate::handler::sys_tenant_domain_handler::change_status,
        crate::handler::sys_tenant_domain_handler::remove,
        // ==================== 任务中心（已补 utoipa 标注的端点）====================
        crate::handler::sys_task_handler::list,
        crate::handler::sys_task_handler::get_info,
        crate::handler::sys_task_handler::remove,
        crate::handler::sys_task_handler::cancel_async_task,
        crate::handler::sys_task_handler::retry_async_task,
        crate::handler::sys_task_handler::submit_async_export,
        crate::handler::sys_task_handler::download_async_export,
        crate::handler::async_import_handler::template,
        crate::handler::async_import_handler::template_fields,
        crate::handler::async_import_handler::precheck,
        crate::handler::async_import_handler::submit,
        crate::handler::async_import_handler::download_report,
        // ==================== 消息中心（W-16 批量补齐）====================
        crate::handler::sys_msg_handler::channel_list,
        crate::handler::sys_msg_handler::channel_info,
        crate::handler::sys_msg_handler::channel_add,
        crate::handler::sys_msg_handler::channel_edit,
        crate::handler::sys_msg_handler::channel_remove,
        crate::handler::sys_msg_handler::channel_test,
        crate::handler::sys_msg_handler::template_list,
        crate::handler::sys_msg_handler::template_info,
        crate::handler::sys_msg_handler::template_add,
        crate::handler::sys_msg_handler::template_edit,
        crate::handler::sys_msg_handler::template_remove,
        crate::handler::sys_msg_handler::send_log_list,
        crate::handler::sys_msg_handler::send_log_export,
        crate::handler::sys_msg_handler::send_log_remove,
        crate::handler::sys_msg_handler::send_log_clean,
        crate::handler::sys_msg_handler::send,
        crate::handler::sys_msg_handler::retry_logs,
        crate::handler::sys_msg_handler::retry_pending,
        crate::handler::sys_msg_handler::mark_pending_retry,
        // b678：站内信收件人收件箱（仅登录自助接口）
        crate::handler::sys_msg_handler::my_message_list,
        crate::handler::sys_msg_handler::my_message_unread_count,
        crate::handler::sys_msg_handler::my_message_mark_read,
        crate::handler::sys_msg_handler::my_message_mark_all_read,
        // ==================== WebHook 订阅（W-16 批量补齐）====================
        crate::handler::sys_web_hook_handler::list,
        crate::handler::sys_web_hook_handler::get_info,
        crate::handler::sys_web_hook_handler::add,
        crate::handler::sys_web_hook_handler::edit,
        crate::handler::sys_web_hook_handler::remove,
        crate::handler::sys_web_hook_handler::change_status,
        crate::handler::sys_web_hook_handler::test_hook,
        crate::handler::sys_web_hook_handler::export,
        crate::handler::sys_web_hook_handler::log_list,
        crate::handler::sys_web_hook_handler::log_info,
        crate::handler::sys_web_hook_handler::log_remove,
        crate::handler::sys_web_hook_handler::log_clean,
        crate::handler::sys_web_hook_handler::log_retry,
        crate::handler::sys_web_hook_handler::log_replay_dead_letters,
        crate::handler::sys_web_hook_handler::log_export,
        // ==================== 审批工作流（方案 B′，W-16）====================
        crate::handler::flow_handler::todo,
        crate::handler::flow_handler::pending_count,
        crate::handler::flow_handler::mine,
        crate::handler::flow_handler::done,
        crate::handler::flow_handler::list,
        crate::handler::flow_handler::export,
        crate::handler::flow_handler::task_detail,
        crate::handler::flow_handler::submit_demo,
        crate::handler::flow_handler::resubmit_demo,
        crate::handler::flow_handler::withdraw_demo,
        crate::handler::flow_handler::countersign_add,
        crate::handler::flow_handler::act,
        // ==================== 认证（补充）====================
        crate::handler::auth_handler::register,
        crate::handler::auth_handler::get_routers,
        crate::handler::auth_handler::unlock_screen,
        // ==================== TOTP 多因子认证 ====================
        crate::handler::totp_handler::setup,
        crate::handler::totp_handler::verify,
        crate::handler::totp_handler::status,
        crate::handler::totp_handler::disable,
        // ==================== 健康检查 / 指标 ====================
        crate::handler::health::health,
        crate::handler::health::metrics,
        // 管理端指标摘要（b138）：与 /metrics 同源，但走用户 JWT + monitor:health:list
        crate::handler::health::metrics_summary,
        // ==================== 实时日志监控 ====================
        crate::handler::monitor_log_handler::files,
        crate::handler::monitor_log_handler::tail,
        // ==================== 用户消息偏好 / 筛选方案 ====================
        crate::handler::sys_user_pref_handler::get_pref,
        crate::handler::sys_user_pref_handler::update_pref,
        crate::handler::sys_user_pref_handler::list_filter_schemes,
        crate::handler::sys_user_pref_handler::list_shared_filter_schemes,
        crate::handler::sys_user_pref_handler::save_filter_scheme,
        crate::handler::sys_user_pref_handler::list_filter_scheme_share_options,
        crate::handler::sys_user_pref_handler::transfer_filter_scheme,
        crate::handler::sys_user_pref_handler::delete_filter_scheme,
        // b701（R6-X1）：AI 问数常用问题收藏（仅当前登录用户本人）
        crate::handler::sys_user_pref_handler::list_ai_favorites,
        crate::handler::sys_user_pref_handler::save_ai_favorite,
        crate::handler::sys_user_pref_handler::delete_ai_favorite,
        crate::handler::sys_user_pref_handler::get_import_template_prefs,
        crate::handler::sys_user_pref_handler::save_import_template_pref,
        // b642：导出模板与定时导出订阅；b644：共享列表与共享候选
        crate::handler::sys_user_pref_handler::list_export_templates,
        crate::handler::sys_user_pref_handler::list_shared_export_templates,
        crate::handler::sys_user_pref_handler::list_export_preset_share_options,
        crate::handler::sys_user_pref_handler::save_export_template,
        crate::handler::sys_user_pref_handler::delete_export_template,
        crate::handler::sys_user_pref_handler::list_export_subscriptions,
        crate::handler::sys_user_pref_handler::list_shared_export_subscriptions,
        crate::handler::sys_user_pref_handler::save_export_subscription,
        crate::handler::sys_user_pref_handler::delete_export_subscription,
        crate::handler::sys_user_pref_handler::run_export_subscription,
        // b645：异步任务产物公开下载分享链接（管理面仅登录，公开面免鉴权）
        crate::handler::download_share_handler::list_download_shares,
        crate::handler::download_share_handler::create_download_share,
        crate::handler::download_share_handler::revoke_download_share,
        crate::handler::download_share_handler::public_download,
        // ==================== WebSocket 实时通知 ====================
        crate::handler::ws_handler::ws_handler,
        // ==================== 文件管理 ====================
        crate::handler::file_handler::list,
        crate::handler::file_handler::upload,
        crate::handler::file_handler::delete,
        crate::handler::file_handler::preview,
        crate::handler::file_handler::batch_download,
        // ==================== 在线 HTTP 调试器 ====================
        crate::handler::sys_http_debug_handler::execute,
        // ==================== SCIM 2.0（v5-D12）====================
        crate::handler::scim_handler::list_users,
        crate::handler::scim_handler::get_user,
        crate::handler::scim_handler::create_user,
        crate::handler::scim_handler::put_user,
        crate::handler::scim_handler::patch_user,
        crate::handler::scim_handler::delete_user,
        crate::handler::scim_handler::list_groups,
        crate::handler::scim_handler::get_group,
        crate::handler::scim_handler::create_group,
        crate::handler::scim_handler::put_group,
        crate::handler::scim_handler::patch_group,
        crate::handler::scim_handler::delete_group,
        // ==================== Alertmanager 入站 receiver（b662）====================
        crate::handler::alertmanager_handler::webhook,
        // ==================== 第三方登录 / OAuth2 ====================
        crate::handler::sys_oauth_handler::list_providers,
        crate::handler::sys_oauth_handler::begin_oauth,
        crate::handler::sys_oauth_handler::callback,
        crate::handler::sys_oauth_handler::provider_list,
        crate::handler::sys_oauth_handler::provider_info,
        crate::handler::sys_oauth_handler::provider_add,
        crate::handler::sys_oauth_handler::provider_edit,
        crate::handler::sys_oauth_handler::provider_delete,
        crate::handler::sys_oauth_handler::provider_toggle,
        crate::handler::sys_oauth_handler::my_bindings,
        crate::handler::sys_oauth_handler::bind_oauth,
        crate::handler::sys_oauth_handler::unbind_oauth,
        // ==================== 单点登录 / OIDC Provider ====================
        crate::handler::sso_handler::discovery,
        crate::handler::sso_handler::jwks,
        crate::handler::sso_handler::authorize,
        crate::handler::sso_handler::token,
        crate::handler::sso_handler::revoke,
        crate::handler::sso_handler::introspect,
        crate::handler::sso_handler::client_logo,
        crate::handler::sso_handler::userinfo,
        crate::handler::sso_handler::logout,
        crate::handler::sso_handler::consent,
        crate::handler::sso_handler::client_list,
        crate::handler::sso_handler::client_info,
        crate::handler::sso_handler::client_add,
        crate::handler::sso_handler::client_edit,
        crate::handler::sso_handler::client_delete,
        crate::handler::sso_handler::client_toggle,
        crate::handler::sso_handler::client_rotate_secret,
        crate::handler::sso_handler::client_clear_previous_secret,
        crate::handler::sso_handler::grant_list,
        crate::handler::sso_handler::grant_revoke,
        // ==================== 代码生成（补充）====================
        crate::handler::tool_gen_handler::list,
        crate::handler::tool_gen_handler::db_list,
        crate::handler::tool_gen_handler::get_table,
        crate::handler::tool_gen_handler::import_table,
        crate::handler::tool_gen_handler::create_table,
        crate::handler::tool_gen_handler::update_table,
        crate::handler::tool_gen_handler::delete_table,
        crate::handler::tool_gen_handler::preview,
        crate::handler::tool_gen_handler::gen_code,
        // ==================== 通知公告（补充）====================
        crate::handler::sys_notice_handler::list_top,
        crate::handler::sys_notice_handler::mark_read,
        crate::handler::sys_notice_handler::mark_read_all,
        crate::handler::sys_notice_handler::mark_all_unread_read,
        crate::handler::sys_notice_handler::list_read_users,
        // ==================== 角色（补充：授权用户管理）====================
        crate::handler::sys_role_handler::allocated_user_list,
        crate::handler::sys_role_handler::unallocated_user_list,
        crate::handler::sys_role_handler::auth_user_cancel,
        crate::handler::sys_role_handler::auth_user_cancel_all,
        crate::handler::sys_role_handler::auth_user_select_all,
        // ==================== 用户（补充）====================
        crate::handler::sys_user_handler::export,
        crate::handler::sys_user_handler::change_status,
        crate::handler::sys_user_handler::reset_pwd,
        crate::handler::sys_user_handler::update_profile_pwd,
        crate::handler::sys_user_handler::get_profile,
        crate::handler::sys_user_handler::update_profile,
        crate::handler::sys_user_handler::get_roles_for_user_form,
        crate::handler::sys_user_handler::auth_role,
        crate::handler::sys_user_handler::dept_tree_select,
        crate::handler::sys_user_handler::auth_role_get,
        crate::handler::sys_user_handler::avatar_upload,
        // ==================== 字典（补充）====================
        crate::handler::sys_dict_handler::dict_data_export,
        // ==================== 监控增强（告警规则）====================
        crate::handler::monitor_alert_handler::list,
        crate::handler::monitor_alert_handler::get_info,
        crate::handler::monitor_alert_handler::add,
        crate::handler::monitor_alert_handler::edit,
        crate::handler::monitor_alert_handler::change_enabled,
        crate::handler::monitor_alert_handler::remove,
        crate::handler::monitor_alert_handler::evaluate,
        crate::handler::monitor_alert_handler::export,
        // ==================== MQ 管理面（b684 / 路线图 M5）====================
        crate::handler::monitor_mq_handler::overview,
        crate::handler::monitor_mq_handler::list,
        crate::handler::monitor_mq_handler::replay,
        // ==================== 可观测性（链路追踪 b631）====================
        crate::handler::monitor_observability_handler::trace_list,
        crate::handler::monitor_observability_handler::trace_detail,
        crate::handler::monitor_observability_handler::trace_clear,
        // ==================== 集成开放域（WebHook 事件目录）====================
        crate::handler::sys_webhook_event_handler::event_list,
        crate::handler::sys_webhook_event_handler::test_send,
        // ==================== 个人访问令牌（PAT：开放 API AK/SK 域）====================
        crate::handler::sys_pat_handler::rotate_ak,
        crate::handler::sys_pat_handler::revoke_ak,
        // AK/SK 开放 API（签名保护，见 middleware/ak_sign.rs）
        crate::middleware::ak_sign::open_profile,
        // ==================== b660：OpenAPI 历史欠账全部补全（93 条无文档路径 / 113 个 handler） ====================
        // AI 问数、配置与历史（10）
        crate::ai::handler::chat,
        crate::ai::handler::chat_stream,
        crate::ai::handler::tables,
        crate::ai::handler::get_config,
        crate::ai::handler::update_config,
        crate::ai::handler::test_config,
        crate::ai::handler::list_my_history,
        crate::ai::handler::list_admin_history,
        crate::ai::handler::export_admin_history,
        crate::ai::handler::remove_my_history,
        crate::ai::handler::replay,
        // 数据权限规则（4）
        crate::handler::data_rule_handler::list,
        crate::handler::data_rule_handler::save,
        crate::handler::data_rule_handler::update,
        crate::handler::data_rule_handler::remove,
        // OSS 存储配置（4）
        crate::handler::upload_config_handler::get_config,
        crate::handler::upload_config_handler::update_config,
        crate::handler::upload_config_handler::test_config,
        crate::handler::upload_config_handler::switch_backend,
        // 仪表盘统计（2）
        crate::handler::common_handler::dashboard_stats,
        crate::handler::common_handler::user_stats,
        // 流程定义与流程任务（8）
        crate::handler::flow_definition_handler::definition_list,
        crate::handler::flow_definition_handler::definition_publish,
        crate::handler::flow_definition_handler::definition_remove,
        crate::handler::flow_definition_handler::definition_info,
        crate::handler::flow_definition_handler::definition_add,
        crate::handler::flow_definition_handler::definition_edit,
        crate::handler::flow_handler::submit_graph,
        crate::handler::flow_handler::countersign_del,
        // IP 归属地（6）
        crate::handler::ip_location_handler::status,
        crate::handler::ip_location_handler::get_config,
        crate::handler::ip_location_handler::save_config,
        crate::handler::ip_location_handler::update_now,
        crate::handler::ip_location_handler::reload,
        crate::handler::ip_location_handler::reload_xdb,
        // 缓存监控补充（2）
        crate::handler::monitor_cache_handler::get_hot_keys,
        crate::handler::monitor_cache_handler::get_prefix_stats,
        // 可观测性（慢 SQL / 错误日志 / Redis，7）
        crate::handler::monitor_observability_handler::slow_sql_list,
        crate::handler::monitor_observability_handler::slow_sql_stats,
        crate::handler::monitor_observability_handler::slow_sql_clear,
        crate::handler::monitor_observability_handler::error_log_list,
        crate::handler::monitor_observability_handler::error_log_stats,
        crate::handler::monitor_observability_handler::error_log_clear,
        crate::handler::monitor_observability_handler::redis_stats,
        // 在线用户批量下线（1）
        crate::handler::monitor_online_handler::batch_logout,
        // 操作录制（14）
        crate::handler::op_recording_handler::list,
        crate::handler::op_recording_handler::import_script,
        crate::handler::op_recording_handler::create,
        crate::handler::op_recording_handler::update,
        crate::handler::op_recording_handler::detail,
        crate::handler::op_recording_handler::remove,
        crate::handler::op_recording_handler::append_step,
        crate::handler::op_recording_handler::clear_steps,
        crate::handler::op_recording_handler::update_step,
        crate::handler::op_recording_handler::remove_step,
        crate::handler::op_recording_handler::export,
        crate::handler::op_recording_handler::replay,
        crate::handler::op_recording_handler::list_runs,
        crate::handler::op_recording_handler::run_detail,
        // 录制命令（5）
        crate::handler::recording_command_handler::create,
        crate::handler::recording_command_handler::update,
        crate::handler::recording_command_handler::remove,
        crate::handler::recording_command_handler::execute,
        crate::handler::recording_command_handler::list,
        // 报表数据集与看板（11）
        crate::handler::report_dataset_handler::dataset_list,
        crate::handler::report_dataset_handler::dataset_preview,
        crate::handler::report_dataset_handler::dataset_remove,
        crate::handler::report_dataset_handler::dataset_info,
        crate::handler::report_dataset_handler::dataset_sql,
        crate::handler::report_dataset_handler::dataset_add,
        crate::handler::report_dataset_handler::dataset_edit,
        crate::handler::report_dataset_handler::dashboard_list,
        crate::handler::report_dataset_handler::dashboard_remove,
        crate::handler::report_dataset_handler::dashboard_info,
        crate::handler::report_dataset_handler::dashboard_save,
        // 数据库备份与租户导出（8）
        crate::handler::sys_backup_handler::list,
        crate::handler::sys_backup_handler::get_info,
        crate::handler::sys_backup_handler::remove,
        crate::handler::sys_backup_handler::create,
        crate::handler::sys_backup_handler::restore,
        crate::handler::sys_backup_handler::download,
        crate::handler::sys_backup_handler::export_tenant,
        crate::handler::sys_backup_handler::self_export,
        // 治理锁定键 / 任务日志统计 / 登录日志统计 / 操作日志归档（5）
        crate::handler::sys_config_handler::governance_locked_keys,
        crate::handler::sys_job_log_handler::stats,
        crate::handler::sys_logininfor_handler::stats,
        crate::handler::sys_oper_log_handler::archive_anchors,
        crate::handler::sys_oper_log_handler::archive_download,
        // 限流规则（6）
        crate::handler::sys_rate_limit_handler::list,
        crate::handler::sys_rate_limit_handler::export,
        crate::handler::sys_rate_limit_handler::add,
        crate::handler::sys_rate_limit_handler::edit,
        crate::handler::sys_rate_limit_handler::get_info,
        crate::handler::sys_rate_limit_handler::remove,
        // 字段隐藏 / 角色选项 / 任务重放引用（3）
        crate::handler::sys_role_field_perm_handler::get_field_hidden,
        crate::handler::sys_role_handler::optionselect,
        crate::handler::sys_task_handler::replay_ref,
        // 租户导航（5）
        crate::handler::sys_tenant_nav_handler::list,
        crate::handler::sys_tenant_nav_handler::options,
        crate::handler::sys_tenant_nav_handler::add,
        crate::handler::sys_tenant_nav_handler::edit,
        crate::handler::sys_tenant_nav_handler::remove,
        // 租户管理（10）
        crate::handler::sys_tenant_handler::list,
        crate::handler::sys_tenant_handler::package_options,
        crate::handler::sys_tenant_handler::set_package_features,
        crate::handler::sys_tenant_handler::package_features,
        crate::handler::sys_tenant_handler::add,
        crate::handler::sys_tenant_handler::edit,
        crate::handler::sys_tenant_handler::change_status,
        crate::handler::sys_tenant_handler::restore,
        crate::handler::sys_tenant_handler::remove,
        crate::handler::sys_tenant_handler::get_info,
        // WebHook 事件启停（1）
        crate::handler::sys_webhook_event_handler::change_event_enabled,
        // 代码生成表结构同步（1）
        crate::handler::tool_gen_handler::synch_db,
        // 上传文件预览（最后一个仅有注解但未导出的 handler，补齐后 480 声明 / 480 出口）
        crate::handler::common_handler::serve_upload,
    ),
    components(
        schemas(
            // ==================== 站内信收件箱（b678） ====================
            crate::service::sys_msg_service::MyMessageQueryDto,
            crate::service::sys_msg_service::MyMessageVo,
            crate::service::sys_msg_service::MyMessageUnreadVo,
            // ==================== 报表看板（配置化只读报表 v1） ====================
            crate::entity::sys_report_board::Model,
            crate::service::sys_report_board_service::BoardVo,
            crate::service::sys_report_board_service::ReportBoardConfig,
            crate::service::sys_report_board_service::SourceMetaVo,
            crate::service::sys_report_board_service::SourceDataVo,
            // ==================== 实体 ====================
            crate::entity::sys_user::Model,
            crate::entity::sys_role::Model,
            crate::entity::sys_menu::Model,
            crate::entity::sys_dept::Model,
            crate::entity::sys_post::Model,
            // 回收站（b433）：四个端点的出入参结构，缺一个就是"文档里有接口、schema 里没形状"
            crate::service::recycle_service::RecycleRow,
            crate::service::recycle_service::RecycleCategory,
            crate::service::recycle_service::RecyclePolicy,
            crate::service::recycle_service::RestoreReport,
            crate::service::recycle_service::SkippedRow,
            crate::service::recycle_service::RenamedCell,
            crate::handler::recycle_handler::RecycleListQuery,
            crate::handler::recycle_handler::RecycleIdBody,
            crate::entity::sys_config::Model,
            crate::entity::sys_dict_data::Model,
            crate::entity::sys_dict_type::Model,
            crate::entity::sys_job::Model,
            crate::entity::sys_job_log::Model,
            crate::entity::sys_logininfor::Model,
            crate::entity::sys_notice::Model,
            crate::entity::sys_oper_log::Model,
            crate::entity::sys_frontend_error::Model,
            // ==================== SCIM Group（v5-D12 Group） ====================
            crate::service::scim_group_service::ScimGroupAdminRow,
            crate::service::scim_group_service::ScimGroupAdminDetail,
            crate::service::scim_group_service::ScimGroupAdminMember,
            crate::handler::sys_scim_group_handler::ScimGroupAdminUpsertDto,
            // ==================== Alertmanager 入站 receiver（b662） ====================
            crate::service::alertmanager_service::AlertmanagerWebhookPayload,
            crate::service::alertmanager_service::AlertmanagerAlert,
            crate::service::alertmanager_service::AlertmanagerWebhookResult,
            // ==================== DTO ====================
            // 认证
            crate::service::auth_service::LoginDto,
            // WebAuthn / Passkey（能力位 auth.webauthn）
            crate::service::webauthn_service::WebauthnRegisterFinishDto,
            crate::service::webauthn_service::AttestationResponseDto,
            crate::service::webauthn_service::WebauthnLoginStartDto,
            crate::service::webauthn_service::WebauthnLoginFinishDto,
            crate::service::webauthn_service::AssertionResponseDto,
            crate::service::webauthn_service::WebauthnCredentialVo,
            crate::service::webauthn_service::WebauthnCreationOptionsVo,
            crate::service::webauthn_service::WebauthnRequestOptionsVo,
            crate::service::webauthn_service::WebauthnRpEntityVo,
            crate::service::webauthn_service::WebauthnUserEntityVo,
            crate::service::webauthn_service::WebauthnPubKeyCredParamVo,
            crate::service::webauthn_service::WebauthnCredentialDescriptorVo,
            crate::service::webauthn_service::WebauthnAuthenticatorSelectionVo,
            // 用户
            crate::service::sys_user_service::UserAddDto,
            crate::service::sys_user_service::UserEditDto,
            crate::service::sys_user_service::UserQueryDto,
            // 角色
            crate::service::sys_role_service::RoleAddDto,
            crate::service::sys_role_service::RoleEditDto,
            crate::service::sys_role_service::DataScopeDto,
            crate::handler::sys_role_handler::RoleStatusDto,
            // 菜单
            crate::service::sys_menu_service::MenuAddDto,
            crate::service::sys_menu_service::MenuEditDto,
            crate::service::sys_menu_service::MenuSortDto,
            // 部门
            crate::service::sys_dept_service::DeptAddDto,
            crate::service::sys_tenant_service::TenantVo,
            crate::service::sys_tenant_service::TenantQueryDto,
            crate::service::sys_tenant_service::TenantAddDto,
            crate::service::sys_tenant_service::TenantEditDto,
            crate::service::sys_tenant_service::TenantStatusDto,
            // 租户域名（多租户 Phase 3 域名链路）
            crate::service::sys_tenant_domain_service::TenantDomainVo,
            crate::service::sys_tenant_domain_service::TenantDomainVerifyVo,
            crate::service::sys_tenant_domain_service::TenantDomainAddDto,
            crate::service::sys_tenant_domain_service::TenantDomainStatusDto,
            crate::service::sys_tenant_domain_service::TenantDomainIdDto,
            crate::handler::sys_tenant_domain_handler::TenantDomainQueryDto,
            crate::service::sys_dept_service::DeptEditDto,
            // 岗位
            crate::service::sys_post_service::PostAddDto,
            crate::service::sys_post_service::PostEditDto,
            // 参数配置
            crate::service::sys_config_service::ConfigAddDto,
            crate::service::sys_config_service::ConfigEditDto,
            // 通知公告
            crate::service::sys_notice_service::NoticeAddDto,
            crate::service::sys_notice_service::NoticeEditDto,
            // 字典
            crate::service::sys_dict_service::DictTypeAddDto,
            crate::service::sys_dict_service::DictTypeEditDto,
            crate::service::sys_dict_service::DictDataAddDto,
            crate::service::sys_dict_service::DictDataEditDto,
            // 定时任务
            crate::service::sys_job_service::JobAddDto,
            crate::service::sys_job_service::JobEditDto,
            crate::service::sys_job_service::JobStatusDto,
            crate::service::sys_job_service::JobRunDto,
            // ==================== Vo ====================
            crate::service::sys_user_service::UserVo,
            crate::service::sys_role_service::RoleVo,
            crate::service::sys_job_service::JobVo,
            // WebHook 回调配置出参 VO（脱敏：不含 secret 原文，仅 hasSecret）
            crate::service::sys_web_hook_service::WebHookVo,
            crate::service::sys_web_hook_service::DeliveryResult,
            crate::service::sys_web_hook_service::WebHookDeadLetterReplayDto,
            crate::service::sys_web_hook_service::WebHookStatusDto,
            crate::service::sys_web_hook_service::DeadLetterReplayResult,
            // 审计合规报告
            crate::service::sys_oper_log_service::AuditStatsVo,
            crate::service::sys_oper_log_service::AuditSummary,
            crate::service::sys_oper_log_service::AuditBusinessTypeStat,
            crate::service::sys_oper_log_service::AuditOperatorStat,
            crate::service::sys_oper_log_service::AuditDailyStat,
            crate::service::sys_oper_log_service::ComplianceReportVo,
            crate::service::sys_oper_log_service::OperLogAnomaly,
            // 前端异常监控（Tier-S #1）
            crate::service::sys_frontend_error_service::FrontendErrorItem,
            crate::service::sys_frontend_error_service::FrontendReportDto,
            crate::service::sys_frontend_error_service::FrontendErrorQueryDto,
            crate::service::sys_frontend_error_service::FrontendErrorStatsVo,
            crate::service::sys_frontend_error_service::SourceCount,
            crate::service::sys_frontend_error_service::DailyErrorCount,
            // ==================== Handler 响应类型 ====================
            // 认证
            crate::handler::auth_handler::CaptchaResult,
            crate::handler::auth_handler::LoginResult,
            crate::handler::auth_handler::GetInfoResult,
            // 用户
            crate::handler::sys_user_handler::UserFormResult,
            crate::handler::sys_user_handler::ProfileResult,
            crate::handler::sys_user_handler::AuthRoleResult,
            crate::handler::sys_user_handler::AvatarUploadResult,
            // 用户（GDPR 匿名化报告）
            crate::service::user_erasure_service::UserErasureReport,
            // 角色
            crate::handler::sys_role_handler::RoleDeptTreeResult,
            // 菜单
            crate::handler::sys_menu_handler::RoleMenuTreeResult,
            // 缓存监控
            crate::handler::monitor_cache_handler::CacheOverview,
            crate::handler::monitor_cache_handler::CommandStat,
            crate::handler::monitor_cache_handler::SysCache,
            // 在线用户
            crate::handler::monitor_online_handler::SysUserOnline,
            // 服务器监控
            crate::handler::monitor_server_handler::ServerInfo,
            crate::handler::monitor_server_handler::CpuInfo,
            crate::handler::monitor_server_handler::MemInfo,
            crate::handler::monitor_server_handler::JvmInfo,
            crate::handler::monitor_server_handler::SysInfo,
            crate::handler::monitor_server_handler::SysFileInfo,
            // 数据库连接池监控
            crate::handler::monitor_server_handler::DbPoolInfo,
            // 管理端指标摘要（b138，与 /metrics 同源）
            crate::handler::health::MetricsSummary,
            // ==================== 通用响应包装 ====================
            crate::common::TreeSelectVo,
            // ==================== 通用接口 ====================
            crate::handler::common_handler::CommonUploadResult,
            crate::handler::upload_chunk_handler::ChunkInitDto,
            crate::handler::upload_chunk_handler::ChunkInitVo,
            crate::handler::upload_chunk_handler::ChunkProgressVo,
            crate::handler::upload_chunk_handler::ChunkCompleteDto,
            // 全局搜索
            crate::service::global_search_service::GlobalSearchItem,
            // ==================== 个人访问令牌（PAT） ====================
            crate::service::sys_pat_service::PatVo,
            crate::service::sys_pat_service::CreatePatDto,
            crate::service::sys_pat_service::CreatePatResult,
            crate::service::sys_pat_service::PatPolicyVo,
            // ==================== 审批工作流（W-16）====================
            crate::entity::flow_demo_doc::Model,
            crate::entity::sys_flow_task::Model,
            crate::entity::sys_flow_log::Model,
            crate::service::sys_flow_service::FlowSubmitDto,
            crate::service::sys_flow_service::FlowActionDto,
            crate::service::sys_flow_service::FlowCountersignDto,
            crate::service::sys_flow_service::FlowDoneVo,
            crate::service::sys_flow_service::FlowTaskDetailVo,
            crate::handler::flow_handler::FlowExportDto,
            // ==================== 通用异步大导出（b632）====================
            crate::service::async_export_service::AsyncExportModule,
            crate::service::async_export_service::AsyncExportSubmitDto,
            crate::service::async_export_service::AsyncExportSubmitVo,
            // ==================== 通用异步导入（b636）====================
            crate::service::async_import_service::AsyncImportModule,
            crate::service::async_import_service::AsyncImportPrecheckVo,
            crate::service::async_import_service::AsyncImportSubmitVo,
            // ==================== 导入模板字段自定义与脱敏（b641）====================
            crate::handler::async_import_handler::AsyncImportTemplateDto,
            crate::service::import_template::ImportTemplateFieldVo,
            crate::service::import_template::ImportTemplateFieldsVo,
            crate::service::sys_user_pref_service::ImportTemplatePrefUpdateDto,
            crate::service::sys_user_pref_service::ImportTemplatePrefsVo,
            // ==================== AI 常用问题收藏（b701）====================
            crate::service::sys_user_pref_service::AiFavorite,
            crate::service::sys_user_pref_service::AiFavoriteSaveDto,
            // ==================== 导出模板与定时订阅（b642 / b644 共享）====================
            crate::service::export_preset_service::ExportTemplate,
            crate::service::export_preset_service::ExportTemplateSaveDto,
            crate::service::export_preset_service::ExportSubscription,
            crate::service::export_preset_service::ExportSubscriptionSaveDto,
            crate::service::export_preset_service::ExportSubscriptionRunVo,
            crate::service::sys_user_pref_service::FilterSchemeShareOptionsVo,
            crate::service::sys_user_pref_service::FilterSchemeShareUserVo,
            crate::service::sys_user_pref_service::FilterSchemeShareRoleVo,
            // ==================== 公开下载分享链接（b645）====================
            crate::service::download_share_service::DownloadShareVo,
            crate::service::download_share_service::CreateDownloadShareDto,
            crate::service::download_share_service::CreateDownloadShareVo,
            // ==================== 异步任务人工控制（b640）====================
            crate::service::async_task_control::AsyncTaskActionVo,
            crate::service::sys_user_service::ImportErrorItem,
            // ==================== 监控增强（告警规则）====================
            crate::entity::sys_alert_rule::Model,
            crate::service::sys_alert_service::AlertRuleQueryDto,
            crate::service::sys_alert_service::AlertRuleAddDto,
            crate::service::sys_alert_service::AlertRuleEditDto,
            crate::service::sys_alert_service::AlertRuleEnabledDto,
            crate::service::sys_alert_service::AlertEvaluateResult,
            // ==================== MQ 管理面（b684 / 路线图 M5）====================
            crate::service::mq_admin_service::MqOverviewVo,
            crate::service::mq_admin_service::MqOutboxRowVo,
            crate::service::mq_admin_service::MqOutboxListQuery,
            crate::service::mq_admin_service::MqReplayItem,
            crate::service::mq_admin_service::MqReplayReport,
            crate::handler::monitor_mq_handler::MqReplayBody,
            // ==================== 字段级权限 M2（角色字段权限矩阵）====================
            crate::service::sys_role_field_perm_service::FieldPermItem,
            crate::service::sys_role_field_perm_service::FieldPermSaveDto,
            // ==================== 集成开放域（WebHook 事件目录）====================
            crate::service::sys_web_hook_service::WebhookEventVo,
            crate::service::sys_web_hook_service::WebhookTestSendDto,
            // ==================== 个人访问令牌（PAT：开放 API AK/SK 域）====================
            crate::service::sys_pat_service::RotateAkResult,
            crate::service::sys_pat_service::OpenProfileVo,
            // ==================== 可观测性链路追踪（b631）====================
            crate::observability::trace::TraceRecord,
            crate::observability::trace::TraceSpanRecord,
            // ==================== b660：历史欠账补全的请求/响应类型 ====================
            crate::ai::handler::AiChatDto,
            crate::ai::handler::AiHistoryPageDto,
            crate::ai::handler::AiReplayDto,
            crate::ai::handler::AiChatVo,
            crate::ai::handler::AiReplayVo,
            crate::ai::handler::AiHistoryPageVo,
            crate::ai::handler::AiDeletedVo,
            crate::ai::handler::AiTableSchemaVo,
            crate::ai::handler::AiTableColumnVo,
            crate::ai::provider::TokenUsage,
            crate::ai::config_service::AiConfigMaskedVo,
            crate::ai::config_service::AiConfigUpdateDto,
            crate::entity::sys_data_rule::Model,
            crate::service::data_rule_service::DataRuleDto,
            crate::service::data_rule_service::DataRuleVo,
            crate::handler::data_rule_handler::DataRuleSavedVo,
            crate::service::upload_config_service::UploadConfigMaskedVo,
            crate::service::upload_config_service::UploadConfigUpdateDto,
            crate::handler::upload_config_handler::SwitchBackendDto,
            crate::handler::upload_config_handler::SwitchBackendResultVo,
            // ==================== b665：响应 VO 化（消除裸 Value 响应）====================
            crate::common::response::NoData,
            crate::common::response::ClearedVo,
            crate::common::response::AffectedVo,
            crate::common::response::CountVo,
            crate::common::response::ReportedVo,
            crate::common::response::EmptyVo,
            crate::handler::monitor_online_handler::BatchLogoutResultVo,
            crate::handler::monitor_online_handler::BatchLogoutItem,
            crate::service::report_dataset_service::DatasetPreviewVo,
            crate::handler::sso_handler::SsoConsentVo,
            crate::handler::sys_oauth_handler::BindOAuthVo,
            crate::handler::sys_web_hook_handler::WebHookLogCleanVo,
            // ==================== b675：OpenAPI 契约二期收官（2xx 响应补全）====================
            crate::service::flow_definition_service::FlowDefPublishVo,
            crate::service::report_dataset_service::DatasetVo,
            crate::service::report_dataset_service::DashboardVo,
            crate::service::op_recording::RecordingDetailVo,
            crate::service::op_recording_replay::ReplayStartVo,
            crate::service::op_recording_replay::StepPreview,
            crate::service::op_recording_replay::RunDetailVo,
            crate::service::op_recording_replay::StepOutcome,
            crate::service::recording_command_service::CommandVo,
            crate::entity::sys_op_recording::Model,
            crate::entity::sys_op_recording_step::Model,
            crate::entity::sys_op_recording_run::Model,
        ),
    ),
    tags(
        (name = "auth", description = "认证管理"),
        (name = "system-user", description = "用户管理"),
        (name = "system-role", description = "角色管理"),
        (name = "system-menu", description = "菜单管理"),
        (name = "system-dept", description = "部门管理"),
        (name = "system-flow", description = "审批工作流"),
        (name = "system-post", description = "岗位管理"),
        (name = "system-config", description = "参数配置"),
        (name = "system-notice", description = "通知公告"),
        (name = "system-dict", description = "字典管理"),
        (name = "monitor-job", description = "定时任务"),
        (name = "monitor-joblog", description = "任务日志"),
        (name = "monitor-logininfor", description = "登录日志"),
        (name = "monitor-operlog", description = "操作日志"),
        (name = "monitor-cache", description = "缓存监控"),
        (name = "monitor-online", description = "在线用户"),
        (name = "monitor-server", description = "服务器监控"),
        (name = "monitor-alert", description = "告警规则（监控增强）"),
        (name = "monitor-observability", description = "运行监控（可观测性/链路追踪）"),
        (name = "monitor-webhook", description = "WebHook 事件目录（集成开放域）"),
        (name = "common", description = "通用接口"),
        (name = "tool-gen", description = "代码生成"),
        (name = "pat", description = "个人访问令牌（PAT）"),
        (name = "system-tenant-domain", description = "租户域名管理（多租户 Phase 3 域名链路）"),
        (name = "monitor-health", description = "健康检查与指标"),
        (name = "monitor-log", description = "实时日志监控"),
        (name = "tool-http-debug", description = "在线 HTTP 调试器"),
        (name = "system-file", description = "文件管理"),
        (name = "ws", description = "WebSocket 实时通知"),
        (name = "scim", description = "SCIM 2.0 用户/组同步"),
        (name = "alertmanager", description = "Alertmanager 入站 webhook receiver（b662）"),
        (name = "oauth", description = "第三方登录 / OAuth2"),
        (name = "sso", description = "单点登录 / OIDC Provider"),
        (name = "ai", description = "AI 问数与配置管理"),
        (name = "system-data-rule", description = "数据权限规则（结构化行级权限）"),
        (name = "system-upload-config", description = "OSS 存储配置（平台专属）"),
        (name = "dashboard", description = "工作台仪表盘统计"),
        (name = "report", description = "报表看板"),
        (name = "system-report", description = "配置化报表管理"),
        (name = "tool-report-board", description = "报表看板设计工具"),
        (name = "monitor-frontend-error", description = "前端错误上报与查询"),
        (name = "system-audit-change", description = "审计变更记录"),
        (name = "system-backup", description = "数据库备份与租户导出"),
        (name = "system-ip-location", description = "IP 归属地配置与更新"),
        (name = "system-msg", description = "站内消息与通知"),
        (name = "system-rate-limit", description = "路由限流规则"),
        (name = "system-recycle", description = "回收站与软删恢复"),
        (name = "system-role-field-perm", description = "角色字段级权限"),
        (name = "system-scim-group", description = "SCIM 组管理"),
        (name = "system-task", description = "通用异步任务与重放"),
        (name = "system-tenant", description = "租户与套餐能力管理"),
        (name = "system-tenant-nav", description = "租户导航菜单管理"),
        (name = "tool-recording", description = "操作录制回放"),
        (name = "tool-recording-command", description = "录制命令模板与执行"),
    ),
)]
pub struct ApiDoc;

/// 导出端点不消费分页参数，OpenAPI 也不得把它们列出来。
///
/// 导出族（`export_*`）的查询 DTO 与列表共用，`LenientForm` 会忽略 `pageNum/pageSize`，
/// 服务端只拿 `PageDomain` 的排序字段。此前 13 个 POST 导出端点在 Swagger 里把过滤器
/// 声明成 **query 参数**，而运行时读的是**表单体**（b489 修）；把 DTO 改成内联请求体后，
/// DTO 自带的分页字段又会随 schema 出现，所以参数侧与请求体侧必须用同一判据一起裁掉。
/// 只动 `/export` 路径，列表端点与共享 components 保持原样。
fn strip_export_pagination_params(doc: &mut UtoipaOpenApi) {
    for (path, item) in doc.paths.paths.iter_mut() {
        if !path.ends_with("/export") {
            continue;
        }
        if let Some(parameters) = item.parameters.as_mut() {
            parameters.retain(|parameter| !is_pagination_parameter(parameter));
        }
        for operation in [
            &mut item.get,
            &mut item.put,
            &mut item.post,
            &mut item.delete,
            &mut item.options,
            &mut item.head,
            &mut item.patch,
            &mut item.trace,
        ] {
            strip_pagination_parameters_from_operation(operation);
            if let Some(operation) = operation {
                strip_pagination_from_request_body(operation);
            }
        }
    }
}

fn strip_pagination_parameters_from_operation(operation: &mut Option<Operation>) {
    if let Some(operation) = operation
        && let Some(parameters) = operation.parameters.as_mut()
    {
        parameters.retain(|parameter| !is_pagination_parameter(parameter));
    }
}

fn is_pagination_parameter(parameter: &RefOr<Parameter>) -> bool {
    matches!(
        parameter,
        RefOr::T(Parameter { name, .. }) if is_pagination_name(name)
    )
}

/// 分页字段名（查询参数与表单体共用同一份判据）。
///
/// 导出端点的 DTO 与列表共用，字段在 serde 下是 camelCase；snake_case 一并认，
/// 是为了 DTO 若改成 `rename_all = "snake_case"` 时裁剪不会静默失效。
fn is_pagination_name(name: &str) -> bool {
    matches!(name, "pageNum" | "pageSize" | "page_num" | "page_size")
}

/// 导出请求体（表单）里的分页字段同样要裁掉。
///
/// b489：13 个 POST 导出原先在 OpenAPI 里把它们声明成 **query 参数**（`params(Dto)`），
/// 而运行时用 `LenientForm` 读 **表单体**；Swagger UI 按 query 发送时提取器直接 415。
/// 改为 `request_body(content = inline(Dto), content_type = form)` 后，DTO 的
/// `pageNum/pageSize` 会随内联 schema 一起出现——但导出从不消费它们，必须一并裁掉。
/// 这里只处理**内联对象**：flow 导出已有专用 `FlowExportDto`（无分页字段），
/// 共享 components 里的列表 DTO 不能被改动，否则列表端点会被误伤。
fn strip_pagination_from_request_body(operation: &mut Operation) {
    let Some(RefOr::T(request_body)) = operation.request_body.as_mut() else {
        return;
    };
    for content in request_body.content.values_mut() {
        let RefOr::T(content) = content else {
            continue;
        };
        let Some(RefOr::T(Schema::Object(object))) = content.schema.as_mut() else {
            continue;
        };
        object
            .properties
            .retain(|name, _| !is_pagination_name(name));
        object.required.retain(|name| !is_pagination_name(name));
    }
}

// operationId 消歧逻辑已抽到独立 crate `openapi-ids`（b488）：
// 它只依赖 utoipa 数据模型，可脱离本体量巨大的主 crate 独立编译测试。
// 规则与判据见 `openapi-ids/src/lib.rs`；此处只保留调用点。

/// 构建完整 OpenAPI 规范：在 `ApiDoc::openapi()` 基础上注入全局 bearer 认证方案。
///
/// utoipa 的 derive 未声明任何 securityScheme，导致 Swagger UI 的 "Authorize" 按钮无效。
/// 这里以编程方式注册名为 `bearerAuth` 的 HTTP Bearer(JWT) 方案，并设为全局默认要求，
/// 使所有业务接口默认需要 `Authorization: Bearer <JWT 或 PAT>`；
/// 公开接口（/login、/captchaImage）通过各自 `#[utoipa::path(security(()))]` 覆盖为免鉴权。
/// PAT 与 JWT 走同一 bearer 头，故文档描述同时注明两种令牌。
fn openapi_spec() -> utoipa::openapi::OpenApi {
    let mut doc = ApiDoc::openapi();
    let components = doc.components.get_or_insert_with(Default::default);
    components.add_security_scheme(
        "bearerAuth",
        SecurityScheme::Http(
            HttpBuilder::new()
                .scheme(HttpAuthScheme::Bearer)
                .bearer_format("JWT")
                .description(Some(
                    "登录后签发的 JWT，或个人访问令牌（PAT，前缀 ybt_）。填入裸令牌字符串即可，无需 \"Bearer \" 前缀。",
                ))
                .build(),
        ),
    );
    doc.security = Some(vec![SecurityRequirement::new(
        "bearerAuth",
        Vec::<String>::new(),
    )]);
    inject_permission_metadata(&mut doc);
    strip_export_pagination_params(&mut doc);
    openapi_ids::disambiguate_operation_ids(&mut doc);
    doc
}

/// 租户可见性分类枚举值（b675，`x-stepby-tenant-scope`）：
/// - `platform`：平台专属权限（`is_platform_only_perm=true`，租户角色不可授予）；
/// - `tenant`：租户可授予的 RBAC 权限（租户管理员可按角色授权，数据面受租户隔离）；
/// - `login`：仅登录路由（任意已登录用户可访问，归属/本人范围由 handler 校验）；
/// - `public`：无 RBAC 映射且非仅登录路由（公开/协议端点，如登录、OAuth/OIDC、SCIM 等）。
const TENANT_SCOPE_PLATFORM: &str = "platform";
const TENANT_SCOPE_TENANT: &str = "tenant";
const TENANT_SCOPE_LOGIN: &str = "login";
const TENANT_SCOPE_PUBLIC: &str = "public";

/// 从运行时单一事实源推导某 operation 的租户可见性分类（b675）。
fn tenant_scope_label(method: &str, path: &str) -> &'static str {
    use crate::common::tenant::is_platform_only_perm;
    use crate::middleware::permission::{get_required_perm, is_login_only_path};

    match get_required_perm(method, path) {
        Some(perm) if is_platform_only_perm(perm) => TENANT_SCOPE_PLATFORM,
        Some(_) => TENANT_SCOPE_TENANT,
        None if is_login_only_path(method, path) => TENANT_SCOPE_LOGIN,
        None => TENANT_SCOPE_PUBLIC,
    }
}

/// 将 RBAC 路由权限表的元数据注入每个 OpenAPI Operation（b665 / b675）。
///
/// 单一事实源就是运行时权限中间件消费的 [`crate::middleware::permission::get_required_perm`]
/// 与仅登录白名单 [`crate::middleware::permission::is_login_only_path`]；
/// `x-stepby-platform-only` 复用 [`crate::common::tenant::is_platform_only_perm`]，
/// 不在文档侧另维护一份权限/平台归属表。这样 Swagger 消费者看到的就是服务端实际执行的授权口径。
///
/// b675：每个 operation 额外注入 `x-stepby-tenant-scope`（`platform` / `tenant` / `login` /
/// `public`，由 [`tenant_scope_label`] 同源推导），供生成式客户端按租户可见性分层。
fn inject_permission_metadata(doc: &mut UtoipaOpenApi) {
    use crate::common::tenant::is_platform_only_perm;
    use crate::middleware::permission::{get_required_perm, is_login_only_path};

    for (path, item) in doc.paths.paths.iter_mut() {
        let operations = [
            ("GET", item.get.as_mut()),
            ("POST", item.post.as_mut()),
            ("PUT", item.put.as_mut()),
            ("DELETE", item.delete.as_mut()),
            ("PATCH", item.patch.as_mut()),
            ("HEAD", item.head.as_mut()),
            ("OPTIONS", item.options.as_mut()),
            ("TRACE", item.trace.as_mut()),
        ];
        for (method, op) in operations {
            let Some(op) = op else { continue };
            let ext = op.extensions.get_or_insert_with(Default::default);
            ext.insert(
                "x-stepby-tenant-scope".to_string(),
                serde_json::Value::String(tenant_scope_label(method, path).to_string()),
            );
            if let Some(perm) = get_required_perm(method, path) {
                ext.insert(
                    "x-stepby-perm".to_string(),
                    serde_json::Value::String(perm.to_string()),
                );
                ext.insert(
                    "x-stepby-platform-only".to_string(),
                    serde_json::Value::Bool(is_platform_only_perm(perm)),
                );
            } else if is_login_only_path(method, path) {
                ext.insert(
                    "x-stepby-auth".to_string(),
                    serde_json::Value::String("login-only".to_string()),
                );
            }
        }
    }
}

/// 缓存的 OpenAPI JSON（首次访问时生成，后续直接返回）
///
/// `ApiDoc::openapi()` 需要遍历所有 #[derive(OpenApi)] 标注的 handlers/schemas，
/// 生成完整的 OpenAPI 3.0 规范，开销较大（~10ms）。使用 OnceLock 缓存避免重复计算。
static OPENAPI_JSON_CACHE: OnceLock<String> = OnceLock::new();
/// OpenAPI 序列化失败标记（P2：失败不缓存，避免持续返回 500 内容；下次请求重试）
static OPENAPI_SERIALIZE_FAILED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// GET /api-docs/openapi.json
/// 返回 OpenAPI 3.0 JSON 规范
///
/// 递归类型（TreeSelectVo、sys_menu::Model）通过 `#[schema(no_recursion)]` 属性
/// 让 utoipa 生成 `$ref` 自引用打破递归，`ApiDoc::openapi()` 可正常生成完整文档。
///
/// 性能优化：使用 OnceLock 缓存序列化结果，避免每次请求都重新生成 + 序列化。
pub async fn openapi_json() -> impl IntoResponse {
    // P2 修复：序列化失败时置失败标记且不缓存结果；已缓存过则直接复用，
    // 失败路径下次请求重试（OnceLock 无法回滚，用 AtomicBool 标记 + 请求级兜底）
    if !OPENAPI_SERIALIZE_FAILED.load(std::sync::atomic::Ordering::Relaxed) {
        let json =
            OPENAPI_JSON_CACHE.get_or_init(|| match serde_json::to_string(&openapi_spec()) {
                Ok(json) => json,
                Err(e) => {
                    tracing::error!(
                        "OpenAPI 序列化失败（不缓存错误结果，后续请求将重试）: {}",
                        e
                    );
                    OPENAPI_SERIALIZE_FAILED.store(true, std::sync::atomic::Ordering::Relaxed);
                    "{\"error\":\"Failed to serialize OpenAPI\"}".to_string()
                }
            });
        // 克隆 String 转为 Vec<u8> 以构建响应（OnceLock 持有引用，需克隆数据）
        return (
            [
                (
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                ),
                (
                    header::CACHE_CONTROL,
                    HeaderValue::from_static(crate::common::constants::CACHE_SWAGGER_SECS),
                ),
            ],
            json.clone(),
        );
    }
    // 上次序列化失败：本次重试生成（不再返回缓存错误串）
    match serde_json::to_string(&openapi_spec()) {
        Ok(json) => (
            [
                (
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                ),
                (
                    header::CACHE_CONTROL,
                    HeaderValue::from_static(crate::common::constants::CACHE_SWAGGER_SECS),
                ),
            ],
            json,
        ),
        Err(e) => {
            tracing::error!("OpenAPI 序列化重试失败: {}", e);
            (
                [
                    (
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("application/json"),
                    ),
                    (
                        header::CACHE_CONTROL,
                        HeaderValue::from_static(crate::common::constants::CACHE_SWAGGER_SECS),
                    ),
                ],
                "{\"error\":\"Failed to serialize OpenAPI\"}".to_string(),
            )
        }
    }
}

/// GET /swagger-ui
/// 返回 Swagger UI HTML 页面（本地自托管资源，无 CDN 依赖）
pub async fn swagger_ui() -> Html<&'static str> {
    Html(SWAGGER_UI_HTML)
}

/// GET /swagger-ui-static/:filename
/// 服务 Swagger UI 静态资源（CSS/JS），从 rust-embed 嵌入资源读取
///
/// 路径参数 `filename` 应为 `swagger-ui.css`、`swagger-ui-bundle.js` 等
pub async fn swagger_assets(
    axum::extract::Path(filename): axum::extract::Path<String>,
) -> Response {
    // 安全校验：拒绝路径穿越攻击（如 ../../../etc/passwd）
    if filename.contains('/') || filename.contains('\\') || filename.contains("..") {
        return (StatusCode::BAD_REQUEST, "Invalid filename").into_response();
    }

    match SwaggerAssets::get(&filename) {
        Some(file) => {
            let mime = mime_guess::from_path(&filename)
                .first_or_octet_stream()
                .essence_str()
                .to_string();
            (
                StatusCode::OK,
                [
                    (
                        header::CONTENT_TYPE,
                        HeaderValue::from_str(&mime)
                            .unwrap_or(HeaderValue::from_static("application/octet-stream")),
                    ),
                    // 静态资源 immutable 缓存（文件名含版本号，更新时路径变化）
                    (
                        header::CACHE_CONTROL,
                        HeaderValue::from_static(crate::common::constants::CACHE_IMMUTABLE_SECS),
                    ),
                ],
                file.data,
            )
                .into_response()
        }
        None => (StatusCode::NOT_FOUND, "Asset not found").into_response(),
    }
}

/// Swagger UI HTML 模板（本地自托管 swagger-ui-dist@5.32.8 资源）
///
/// 资源通过 `/swagger-ui-static/*` 路径从后端嵌入资源读取，
/// 不再依赖 unpkg.com CDN，彻底解决中国大陆 CDN 慢速问题。
///
/// 路径说明：
/// - iframe 加载 `/dev-api/swagger-ui/index.html`（前端 vite 代理到后端 `/swagger-ui`）
/// - 静态资源使用 `../swagger-ui-static/xxx`（相对路径上一级），
///   解析为 `/dev-api/swagger-ui-static/xxx`（vite 代理到后端 `/swagger-ui-static/xxx`）
/// - OpenAPI JSON 使用 `../api-docs/openapi.json`（同理）
const SWAGGER_UI_HTML: &str = r#"<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <title>Stepby Axum Backend API - Swagger UI</title>
    <link rel="stylesheet" href="../swagger-ui-static/swagger-ui.css">
    <style>
        body { margin: 0; }
    </style>
</head>
<body>
    <div id="swagger-ui"></div>
    <script src="../swagger-ui-static/swagger-ui-bundle.js"></script>
    <script>
        window.onload = function () {
            window.ui = SwaggerUIBundle({
                url: '../api-docs/openapi.json',
                dom_id: '#swagger-ui',
                deepLinking: true,
                presets: [SwaggerUIBundle.presets.apis],
                layout: 'BaseLayout',
            });
        };
    </script>
</body>
</html>"#;

#[cfg(test)]
mod tests {
    use super::{
        ApiDoc, TENANT_SCOPE_LOGIN, TENANT_SCOPE_PLATFORM, TENANT_SCOPE_PUBLIC,
        TENANT_SCOPE_TENANT, openapi_spec, tenant_scope_label,
    };
    use utoipa::OpenApi;
    use utoipa::openapi::path::{Operation, PathItem};

    /// PathItem 上是否存在至少一个 HTTP 操作（get/put/post/delete/patch/head/options/trace）
    fn has_operation(item: &PathItem) -> bool {
        item.get.is_some()
            || item.put.is_some()
            || item.post.is_some()
            || item.delete.is_some()
            || item.patch.is_some()
            || item.head.is_some()
            || item.options.is_some()
            || item.trace.is_some()
    }

    /// 可证伪证据：本次补齐 `#[utoipa::path]` 的路由必须真实出现在 `ApiDoc::openapi()` 的
    /// `paths` 中，且每条路径至少登记了一个 HTTP 操作。
    ///
    /// 路径取自 `src/router/**` 的真实注册（非按 handler 名臆测），覆盖每个本次改动的文件至少 1 条。
    #[test]
    fn registered_paths_contain_operations() {
        let doc = ApiDoc::openapi();
        let expected = [
            // sys_http_debug_handler
            "/tool/http-debug/execute",
            // health
            "/health",
            "/metrics",
            // monitor_log_handler
            "/monitor/log/files",
            "/monitor/log/tail",
            // sys_user_pref_handler
            "/system/profile/pref",
            "/system/profile/filter-schemes",
            "/system/profile/filter-schemes/shared",
            "/system/profile/filter-schemes/share-options",
            "/system/profile/filter-schemes/transfer",
            "/system/profile/filter-schemes/{schemeId}",
            "/system/profile/ai-favorites",
            "/system/profile/ai-favorites/{favoriteId}",
            "/system/profile/export-templates",
            "/system/profile/export-templates/shared",
            "/system/profile/export-presets/share-options",
            "/system/profile/export-templates/{templateId}",
            "/system/profile/export-subscriptions",
            "/system/profile/export-subscriptions/shared",
            "/system/profile/export-subscriptions/{subId}",
            "/system/profile/export-subscriptions/{subId}/run",
            // ws_handler
            "/ws",
            // file_handler
            "/system/file/list",
            "/system/file/upload",
            "/system/file/delete",
            "/system/file/preview",
            "/system/file/batch-download",
            // totp_handler
            "/system/user/totp/setup",
            "/system/user/totp/status",
            // scim_handler
            "/scim/v2/Users",
            "/scim/v2/Groups",
            // alertmanager_handler（b662）
            "/public/alertmanager/webhook",
            // sys_oauth_handler
            "/oauth2/providers",
            "/oauth2/authorize",
            "/system/oauth/provider/list",
            // sso_handler
            "/.well-known/openid-configuration",
            "/sso/authorize",
            "/sso/token",
            "/system/oauth/client/list",
            // tool_gen_handler
            "/tool/gen/list",
            "/tool/gen/{tableId}",
            // sys_notice_handler
            "/system/notice/listTop",
            "/system/notice/markRead",
            // sys_role_handler
            "/system/role/authUser/allocatedList",
            "/system/role/authUser/cancel",
            // sys_user_handler
            "/system/user/export",
            "/system/user/profile",
            // auth_handler
            "/getRouters",
            "/register",
            // sys_dict_handler
            "/system/dict/data/export",
            // monitor_alert_handler（监控增强：告警规则）
            "/monitor/alert/list",
            "/monitor/alert/{id}",
            "/monitor/alert",
            "/monitor/alert/changeEnabled",
            "/monitor/alert/{id}",
            "/monitor/alert/{id}/evaluate",
            "/monitor/alert/export",
            // monitor_observability_handler（链路追踪 b631）
            "/monitor/trace/list",
            "/monitor/trace/{traceId}",
            "/monitor/trace/clear",
            // sys_task_handler（通用异步大导出 b632）
            "/system/async-task/submit",
            "/system/async-task/{taskId}/download",
            // async_import_handler（通用异步导入 b636）
            "/system/async-import/{module}/template",
            "/system/async-import/{module}/precheck",
            "/system/async-import/{module}/submit",
            "/system/async-import/report/{taskId}",
            // sys_webhook_event_handler（集成开放域：WebHook 事件目录）
            "/system/webhook/event/list",
            "/system/webhook/{id}/test-send",
            // sys_pat_handler（开放 API AK/SK 域）
            "/system/pat/{patId}/rotate-ak",
            "/system/pat/{patId}/revoke-ak",
        ];
        for path in expected {
            let item = doc
                .paths
                .paths
                .get(path)
                .unwrap_or_else(|| panic!("OpenAPI 文档缺少路径: {path}"));
            assert!(has_operation(item), "路径 {path} 未登记任何 HTTP 操作");
        }
    }

    fn all_operations(item: &PathItem) -> Vec<&Operation> {
        [
            item.get.as_ref(),
            item.put.as_ref(),
            item.post.as_ref(),
            item.delete.as_ref(),
            item.patch.as_ref(),
            item.head.as_ref(),
            item.options.as_ref(),
            item.trace.as_ref(),
        ]
        .into_iter()
        .flatten()
        .collect()
    }

    /// b660：93 条历史无文档路径（现全部导出）必须真实出现在运行时 OpenAPI 规范中，
    /// 且每个方法都有对应操作（不只判路径存在）。
    #[test]
    fn b660_debt_paths_and_methods_are_documented() {
        let doc = openapi_spec();
        let expected: &[&str] = &[
            "/ai/chat",
            "/ai/chat/stream",
            "/ai/replay",
            "/ai/tables",
            "/dashboard/stats",
            "/dashboard/user-stats",
            "/monitor/cache/hotKeys",
            "/monitor/cache/prefixStats",
            "/monitor/error-log/clear",
            "/monitor/error-log/list",
            "/monitor/error-log/stats",
            "/monitor/jobLog/stats",
            "/monitor/logininfor/stats",
            "/monitor/online/batchLogout",
            "/monitor/operlog/archive-anchors",
            "/monitor/operlog/archive/{anchorId}",
            "/monitor/redis/stats",
            "/monitor/slow-sql/clear",
            "/monitor/slow-sql/list",
            "/monitor/slow-sql/stats",
            "/report/dashboard",
            "/report/dashboard/{dashboardId}",
            "/report/dashboard/list",
            "/report/dataset",
            "/report/dataset/{datasetId}",
            "/report/dataset/{datasetId}/sql",
            "/report/dataset/list",
            "/report/dataset/preview",
            "/system/ai/history",
            "/system/ai/history/{id}",
            "/system/ai/history/admin",
            "/system/ai/history/admin/export",
            "/system/aiConfig",
            "/system/aiConfig/test",
            "/system/backup",
            "/system/backup/{backupId}",
            "/system/backup/download/{backupId}",
            "/system/backup/list",
            "/system/backup/restore/{backupId}",
            "/system/backup/self-export",
            "/system/backup/tenant-export/{tenantId}",
            "/system/config/governance-locked",
            "/system/dataRule",
            "/system/dataRule/{id}",
            "/system/dataRule/list",
            "/system/flow/definition",
            "/system/flow/definition/{flowId}",
            "/system/flow/definition/list",
            "/system/flow/definition/publish/{flowId}",
            "/system/flow/graph/submit",
            "/system/flow/task/{taskId}/countersign-del",
            "/system/ipLocation/config",
            "/system/ipLocation/reload",
            "/system/ipLocation/reloadXdb",
            "/system/ipLocation/status",
            "/system/ipLocation/update",
            "/system/rateLimit",
            "/system/rateLimit/{id}",
            "/system/rateLimit/export",
            "/system/rateLimit/list",
            "/system/role/optionselect",
            "/system/task/{taskId}/replay-ref",
            "/system/tenant",
            "/system/tenant/{tenantId}",
            "/system/tenant/changeStatus",
            "/system/tenant/list",
            "/system/tenant/menu",
            "/system/tenant/menu/{l3Id}",
            "/system/tenant/menu/list",
            "/system/tenant/menu/options",
            "/system/tenant/package/{packageId}/features",
            "/system/tenant/package/features",
            "/system/tenant/package/options",
            "/system/tenant/restore/{tenantId}",
            "/system/uploadConfig",
            "/system/uploadConfig/switchBackend",
            "/system/uploadConfig/test",
            "/system/user/field-hidden",
            "/system/webhook/event/{id}/enabled",
            "/tool/gen/synchDb/{tableName}",
            "/tool/recording",
            "/tool/recording-command",
            "/tool/recording-command/{commandId}",
            "/tool/recording-command/{commandId}/execute",
            "/tool/recording-command/list",
            "/tool/recording/{recordingId}",
            "/tool/recording/{recordingId}/export",
            "/tool/recording/{recordingId}/replay",
            "/tool/recording/{recordingId}/runs",
            "/tool/recording/{recordingId}/runs/{runId}",
            "/tool/recording/{recordingId}/steps",
            "/tool/recording/{recordingId}/steps/{stepId}",
            "/tool/recording/import",
            "/tool/recording/list",
        ];
        for path in expected {
            let item = doc
                .paths
                .paths
                .get(*path)
                .unwrap_or_else(|| panic!("OpenAPI 规范缺少既定路径: {path}"));
            assert!(
                !all_operations(item).is_empty(),
                "路径 {path} 未登记任何 HTTP 操作"
            );
        }
        // b660 前基线 93 条无文档路径清零后，运行面非豁免 409 条全部入文档；
        // 通配段按 OpenAPI 命名参数展开后规范内 path 数为 406（含 serve_upload）。
        // b665 将 DELETE 批量路由注解占位符统一为运行时/权限表的单数形式（{id}/{datasetId} 等），
        // 原先「同一路径的 GET 与 DELETE 拆成两个 path 项」的 19 个伪重复合并，故由 425 降为 406；
        // 方法+路径组合仍为 487 条不得回退（见下方 exact 断言）。
        assert!(
            doc.paths.paths.len() >= 406,
            "OpenAPI 规范 path 数不得回退（b665 占位符归一后应为 406，实际 {}）",
            doc.paths.paths.len()
        );
    }

    /// b660：规范里任何 `$ref` 都必须能在 components.schemas 找到，避免 Swagger UI
    /// 渲染时才暴露 missing schema（历史上仅导出部分 handler 时无人校验引用完整性）。
    #[test]
    fn openapi_spec_has_no_dangling_schema_refs() {
        let doc = openapi_spec();
        let value = serde_json::to_value(&doc).expect("OpenAPI 规范应可序列化");
        let schemas = value
            .get("components")
            .and_then(|c| c.get("schemas"))
            .and_then(|s| s.as_object())
            .expect("OpenAPI 规范应包含 components.schemas");
        let mut refs = Vec::new();
        collect_refs(&value, &mut refs);
        let mut dangling = Vec::new();
        for r in refs {
            let Some(name) = r.strip_prefix("#/components/schemas/") else {
                dangling.push(format!("非 schema 引用: {r}"));
                continue;
            };
            if !schemas.contains_key(name) {
                dangling.push(format!("缺失 schema: {name}"));
            }
        }
        dangling.sort();
        dangling.dedup();
        assert!(
            dangling.is_empty(),
            "OpenAPI 规范存在无法解析的 $ref：{}",
            dangling.join("; ")
        );
    }

    fn collect_refs(value: &serde_json::Value, out: &mut Vec<String>) {
        match value {
            serde_json::Value::Object(map) => {
                if let Some(serde_json::Value::String(r)) = map.get("$ref") {
                    out.push(r.clone());
                }
                for v in map.values() {
                    collect_refs(v, out);
                }
            }
            serde_json::Value::Array(items) => {
                for v in items {
                    collect_refs(v, out);
                }
            }
            _ => {}
        }
    }

    /// b660：operationId 消歧后仍须全局唯一（OpenAPI 生成器与客户端 SDK 的硬要求）。
    /// b665：OpenAPI Operation 必须携带与运行时同源的 RBAC/平台专属/仅登录元数据。
    /// 断言不是只查一个样例——遍历规范里的全部 operation，逐条与 `get_required_perm` /
    /// `is_login_only_path` 对账；同时反查权限表路由确实在文档中且带上了 perm，防止
    /// "注入函数没被调用"或"采集面塌陷"导致恒绿。
    #[test]
    fn openapi_spec_injects_rbac_metadata_from_permission_source() {
        use crate::common::tenant::is_platform_only_perm;
        use crate::middleware::permission::{
            PERM_ROUTE_TABLE, get_required_perm, is_login_only_path,
        };

        let doc = openapi_spec();
        let mut checked_ops = 0usize;
        let mut perm_ops = 0usize;
        let mut scope_counts = std::collections::BTreeMap::<&'static str, usize>::new();
        for (path, item) in &doc.paths.paths {
            let ops = [
                ("GET", item.get.as_ref()),
                ("POST", item.post.as_ref()),
                ("PUT", item.put.as_ref()),
                ("DELETE", item.delete.as_ref()),
                ("PATCH", item.patch.as_ref()),
                ("HEAD", item.head.as_ref()),
                ("OPTIONS", item.options.as_ref()),
                ("TRACE", item.trace.as_ref()),
            ];
            for (method, op) in ops {
                let Some(op) = op else { continue };
                checked_ops += 1;
                let ext = op.extensions.as_ref().unwrap_or_else(|| {
                    panic!("{method} {path} 缺少扩展元数据（x-stepby-tenant-scope 等）")
                });
                let expected_scope = tenant_scope_label(method, path);
                assert_eq!(
                    ext.get("x-stepby-tenant-scope").and_then(|v| v.as_str()),
                    Some(expected_scope),
                    "{method} {path} 的 x-stepby-tenant-scope 与运行时单一事实源不一致"
                );
                *scope_counts.entry(expected_scope).or_default() += 1;
                match get_required_perm(method, path) {
                    Some(perm) => {
                        perm_ops += 1;
                        assert_eq!(
                            ext.get("x-stepby-perm").and_then(|v| v.as_str()),
                            Some(perm),
                            "{method} {path} 的 x-stepby-perm 与运行时权限表不一致"
                        );
                        assert_eq!(
                            ext.get("x-stepby-platform-only").and_then(|v| v.as_bool()),
                            Some(is_platform_only_perm(perm)),
                            "{method} {path} 的 x-stepby-platform-only 与单一事实源不一致"
                        );
                    }
                    None if is_login_only_path(method, path) => {
                        assert_eq!(
                            ext.get("x-stepby-auth").and_then(|v| v.as_str()),
                            Some("login-only"),
                            "{method} {path} 的 x-stepby-auth 标记错误"
                        );
                    }
                    None => {
                        assert!(
                            ext.get("x-stepby-perm").is_none(),
                            "{method} {path} 无 RBAC 映射却带 x-stepby-perm"
                        );
                        assert!(
                            ext.get("x-stepby-auth").is_none(),
                            "{method} {path} 非仅登录路由却带 x-stepby-auth"
                        );
                    }
                }
            }
        }
        assert!(
            checked_ops >= 400,
            "OpenAPI 操作采集面塌陷：仅 {checked_ops} 条"
        );
        assert!(
            perm_ops >= 200,
            "带 RBAC 权限的 OpenAPI 操作过少：{perm_ops} 条"
        );
        for scope in [
            TENANT_SCOPE_PLATFORM,
            TENANT_SCOPE_TENANT,
            TENANT_SCOPE_LOGIN,
            TENANT_SCOPE_PUBLIC,
        ] {
            assert!(
                scope_counts.get(scope).copied().unwrap_or(0) > 0,
                "x-stepby-tenant-scope 分类 {scope} 在规范中缺失（实际计数：{scope_counts:?}）"
            );
        }

        let user_export = doc
            .paths
            .paths
            .get("/system/user/export")
            .and_then(|item| item.post.as_ref())
            .and_then(|op| op.extensions.as_ref())
            .expect("POST /system/user/export 应带权限元数据");
        assert_eq!(
            user_export.get("x-stepby-perm").and_then(|v| v.as_str()),
            Some("system:user:export")
        );
        let cache = doc
            .paths
            .paths
            .get("/monitor/cache")
            .and_then(|item| item.get.as_ref())
            .and_then(|op| op.extensions.as_ref())
            .expect("GET /monitor/cache 应带权限元数据");
        assert_eq!(
            cache
                .get("x-stepby-platform-only")
                .and_then(|v| v.as_bool()),
            Some(true),
            "monitor:cache 应标记为平台专属"
        );

        // 反向对账：权限表中的每条路由方法都必须在规范中有对应 operation 且带同一 perm。
        for (method, path, perm) in PERM_ROUTE_TABLE {
            let item =
                doc.paths.paths.get(*path).unwrap_or_else(|| {
                    panic!("权限表路由 {method} {path} 未出现在 OpenAPI 文档中")
                });
            let op = match *method {
                "GET" => item.get.as_ref(),
                "POST" => item.post.as_ref(),
                "PUT" => item.put.as_ref(),
                "DELETE" => item.delete.as_ref(),
                "PATCH" => item.patch.as_ref(),
                other => panic!("权限表出现未处理的方法 {other}"),
            }
            .unwrap_or_else(|| panic!("权限表路由 {method} {path} 缺少对应 operation"));
            let ext = op
                .extensions
                .as_ref()
                .unwrap_or_else(|| panic!("权限表路由 {method} {path} 缺少扩展"));
            assert_eq!(
                ext.get("x-stepby-perm").and_then(|v| v.as_str()),
                Some(*perm),
                "权限表路由 {method} {path} 的 perm 元数据不一致"
            );
        }
    }

    /// b675：生成式客户端契约测试。
    ///
    /// 客户端 SDK 生成器依赖的最小契约集合逐项校验（fail-closed）：
    /// 1. 每个 operation 有非空 `operationId` 与非空 `tags`；
    /// 2. 每个 operation 携带合法 `x-stepby-tenant-scope`，且与权限扩展自洽
    ///    （`platform` ↔ `platform-only=true`、`tenant` ↔ `platform-only=false`、
    ///    `login` ↔ `x-stepby-auth=login-only`、`public` ↔ 无权限/仅登录扩展）；
    /// 3. 路径模板中的每个 `{param}` 都在 Path 参数中声明且 `required=true`；
    /// 4. 每个 2xx JSON 响应都有非空 schema（OIDC/SCIM 等协议自由 JSON 端点除外）；
    /// 5. 每个请求体媒体类型都有 schema（同上协议豁免）。
    #[test]
    fn openapi_spec_meets_generated_client_contract() {
        let doc = openapi_spec();
        let value = serde_json::to_value(&doc).expect("OpenAPI 规范应可序列化");
        let paths = value
            .get("paths")
            .and_then(|p| p.as_object())
            .expect("OpenAPI 规范应包含 paths");
        let methods = [
            "get", "post", "put", "delete", "patch", "head", "options", "trace",
        ];
        let mut checked_ops = 0usize;
        let mut json_ok_schemas = 0usize;
        let mut redirect_ops = 0usize;
        let mut issues: Vec<String> = Vec::new();
        for (path, item) in paths {
            let Some(item_obj) = item.as_object() else {
                issues.push(format!("{path} 的 path item 不是对象"));
                continue;
            };
            let placeholders = path_param_placeholders(path);
            let protocol_free = ["/oauth2/", "/sso/", "/scim/", "/.well-known/"]
                .iter()
                .any(|prefix| path.starts_with(prefix));
            for method in methods {
                let Some(op) = item_obj.get(method).and_then(|v| v.as_object()) else {
                    continue;
                };
                let key = format!("{method} {path}");
                checked_ops += 1;
                match op.get("operationId").and_then(|v| v.as_str()) {
                    Some(id) if !id.trim().is_empty() => {}
                    _ => issues.push(format!("{key} 缺少非空 operationId")),
                }
                match op.get("tags").and_then(|v| v.as_array()) {
                    Some(tags) if !tags.is_empty() => {}
                    _ => issues.push(format!("{key} 缺少非空 tags（客户端分组依赖）")),
                }
                let scope = op.get("x-stepby-tenant-scope").and_then(|v| v.as_str());
                let perm = op.get("x-stepby-perm").and_then(|v| v.as_str());
                let platform_only = op.get("x-stepby-platform-only").and_then(|v| v.as_bool());
                let auth = op.get("x-stepby-auth").and_then(|v| v.as_str());
                match scope {
                    Some(TENANT_SCOPE_PLATFORM) => {
                        if perm.is_none() || platform_only != Some(true) {
                            issues.push(format!(
                                "{key} platform 扩展不一致：perm={perm:?} platform_only={platform_only:?}"
                            ));
                        }
                    }
                    Some(TENANT_SCOPE_TENANT) => {
                        if perm.is_none() || platform_only != Some(false) {
                            issues.push(format!(
                                "{key} tenant 扩展不一致：perm={perm:?} platform_only={platform_only:?}"
                            ));
                        }
                    }
                    Some(TENANT_SCOPE_LOGIN) => {
                        if perm.is_some() || auth != Some("login-only") {
                            issues.push(format!(
                                "{key} login 扩展不一致：perm={perm:?} auth={auth:?}"
                            ));
                        }
                    }
                    Some(TENANT_SCOPE_PUBLIC) => {
                        if perm.is_some() || auth.is_some() {
                            issues.push(format!(
                                "{key} public 扩展不一致：perm={perm:?} auth={auth:?}"
                            ));
                        }
                    }
                    other => {
                        issues.push(format!("{key} 缺少/未知 x-stepby-tenant-scope={other:?}"))
                    }
                }

                // 3. 路径参数声明完整且 required=true（path 级 + operation 级共享参数合并）。
                if !placeholders.is_empty() {
                    let mut declared = std::collections::BTreeSet::<String>::new();
                    for params in [item_obj.get("parameters"), op.get("parameters")] {
                        let Some(list) = params.and_then(|v| v.as_array()) else {
                            continue;
                        };
                        for p in list {
                            if p.get("in").and_then(|v| v.as_str()) == Some("path") {
                                let Some(name) = p.get("name").and_then(|v| v.as_str()) else {
                                    issues.push(format!("{key} 的 Path 参数缺 name"));
                                    continue;
                                };
                                if p.get("required").and_then(|v| v.as_bool()) != Some(true) {
                                    issues.push(format!(
                                        "{key} 的 Path 参数 {name} 必须 required=true"
                                    ));
                                }
                                declared.insert(name.to_string());
                            }
                        }
                    }
                    for ph in &placeholders {
                        if !declared.contains(ph) {
                            issues.push(format!(
                                "{key} 的路径占位符 {{{ph}}} 未声明为 Path 参数（实际：{declared:?}）"
                            ));
                        }
                    }
                }

                // 4/5. 请求体与 2xx 响应 schema 可被客户端生成器解析。
                if let Some(rb) = op.get("requestBody") {
                    match rb.get("content").and_then(|v| v.as_object()) {
                        Some(content) if !content.is_empty() => {
                            for (media_type, media) in content {
                                let schema = media.get("schema").and_then(|v| v.as_object());
                                if !protocol_free {
                                    match schema {
                                        Some(s) if !s.is_empty() => {}
                                        Some(_) => issues.push(format!(
                                            "{key} 请求体 {media_type} 为匿名空 schema"
                                        )),
                                        None => issues
                                            .push(format!("{key} 请求体 {media_type} 缺少 schema")),
                                    }
                                }
                            }
                        }
                        _ => issues.push(format!("{key} requestBody 缺少非空 content")),
                    }
                }
                let Some(responses) = op.get("responses").and_then(|v| v.as_object()) else {
                    issues.push(format!("{key} 缺少 responses"));
                    continue;
                };
                if responses.is_empty() {
                    issues.push(format!("{key} 的 responses 为空"));
                    continue;
                }
                let ok = responses.iter().find(|(status, _)| status.starts_with('2'));
                let Some((_ok_status, ok_resp)) = ok else {
                    if responses.keys().any(|s| s.starts_with('3') || s == "101") {
                        // 浏览器重定向流程（OAuth2 callback 302）或 WebSocket 协议升级（101）
                        // 无 JSON 响应体，允许。
                        redirect_ops += 1;
                    } else {
                        issues.push(format!("{key} 缺少 2xx/3xx/101 响应"));
                    }
                    continue;
                };
                let Some(content) = ok_resp.get("content").and_then(|v| v.as_object()) else {
                    // OIDC/SCIM 协议中的 204/空体 200 允许不带 content；业务端点必须声明响应体。
                    if !protocol_free {
                        issues.push(format!("{key} 的 2xx 响应缺少 content"));
                    }
                    continue;
                };
                if content.is_empty() {
                    if !protocol_free {
                        issues.push(format!("{key} 的 2xx 响应 content 为空"));
                    }
                    continue;
                }
                for (media_type, media) in content {
                    let schema = media.get("schema").and_then(|v| v.as_object());
                    if media_type.starts_with("application/json") && !protocol_free {
                        match schema {
                            Some(s) if !s.is_empty() => json_ok_schemas += 1,
                            Some(_) => {
                                issues.push(format!("{key} 响应 {media_type} 为匿名空 schema"))
                            }
                            None => issues.push(format!("{key} 响应 {media_type} 缺少 schema")),
                        }
                    }
                }
            }
        }
        if !issues.is_empty() {
            panic!(
                "生成式客户端契约存在 {} 项缺口：\n{}",
                issues.len(),
                issues
                    .iter()
                    .take(120)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("\n")
            );
        }
        assert!(
            checked_ops >= 480,
            "生成式客户端契约采集面塌陷：仅 {checked_ops} 个 operation"
        );
        assert!(
            json_ok_schemas >= 400,
            "JSON 2xx schema 校验面过小：仅 {json_ok_schemas} 个"
        );
        assert!(
            redirect_ops >= 2,
            "重定向/协议升级流程识别面塌陷：redirect_ops={redirect_ops}"
        );
    }

    fn path_param_placeholders(path: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut rest = path;
        while let Some(start) = rest.find('{') {
            let after = &rest[start + 1..];
            let Some(end) = after.find('}') else { break };
            let name = &after[..end];
            if !name.is_empty() && !out.iter().any(|n| n == name) {
                out.push(name.to_string());
            }
            rest = &after[end + 1..];
        }
        out
    }

    /// b675：已具名化的三个原 `AjaxResult<Value>` 响应在 components.schemas 中必须有
    /// 与历史 JSON 字段一致的结构（不是空壳对象），防止"为过门禁造空 schema"。
    #[test]
    fn openapi_named_response_vos_keep_legacy_json_shapes() {
        let doc = openapi_spec();
        let value = serde_json::to_value(&doc).expect("OpenAPI 规范应可序列化");
        let schemas = value
            .get("components")
            .and_then(|v| v.get("schemas"))
            .and_then(|v| v.as_object())
            .expect("OpenAPI 规范应包含 components.schemas");

        let detail_props = schemas
            .get("FlowTaskDetailVo")
            .and_then(|s| s.get("properties"))
            .and_then(|p| p.as_object())
            .expect("FlowTaskDetailVo 应包含 properties");
        let mut detail_keys: Vec<&str> = detail_props.keys().map(String::as_str).collect();
        detail_keys.sort_unstable();
        assert_eq!(
            detail_keys,
            vec!["doc", "task", "timeline"],
            "FlowTaskDetailVo 字段名必须与历史 json!({{task,doc,timeline}}) 一致"
        );

        let creation_props = schemas
            .get("WebauthnCreationOptionsVo")
            .and_then(|s| s.get("properties"))
            .and_then(|p| p.as_object())
            .expect("WebauthnCreationOptionsVo 应包含 properties");
        for key in [
            "rp",
            "user",
            "challenge",
            "pubKeyCredParams",
            "excludeCredentials",
            "authenticatorSelection",
        ] {
            assert!(
                creation_props.contains_key(key),
                "WebauthnCreationOptionsVo 缺少协议字段 {key}"
            );
        }
        let request_props = schemas
            .get("WebauthnRequestOptionsVo")
            .and_then(|s| s.get("properties"))
            .and_then(|p| p.as_object())
            .expect("WebauthnRequestOptionsVo 应包含 properties");
        for key in ["challenge", "rpId", "allowCredentials", "userVerification"] {
            assert!(
                request_props.contains_key(key),
                "WebauthnRequestOptionsVo 缺少协议字段 {key}"
            );
        }
    }

    #[test]
    fn openapi_spec_operation_ids_are_unique() {
        let doc = openapi_spec();
        let mut ids = std::collections::BTreeMap::<String, String>::new();
        for (path, item) in &doc.paths.paths {
            for (method, op) in [
                ("get", item.get.as_ref()),
                ("put", item.put.as_ref()),
                ("post", item.post.as_ref()),
                ("delete", item.delete.as_ref()),
                ("patch", item.patch.as_ref()),
                ("head", item.head.as_ref()),
                ("options", item.options.as_ref()),
                ("trace", item.trace.as_ref()),
            ] {
                let Some(op) = op else { continue };
                let id = op
                    .operation_id
                    .clone()
                    .unwrap_or_else(|| panic!("{method} {path} 缺少 operationId"));
                if let Some(prev) = ids.insert(id.clone(), format!("{method} {path}")) {
                    panic!("operationId 重复: {id}（{prev} 与 {method} {path}）");
                }
            }
        }
    }
}
