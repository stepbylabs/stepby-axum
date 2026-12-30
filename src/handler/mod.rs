// stepby-axum/src/handler/mod.rs

pub mod alertmanager_handler;
/// API 出口契约总锁（批七十四 轮 27）：错误契约 / 用户表列投影 / 绝对路径折叠单源
#[cfg(test)]
pub mod api_contract_guard;
pub mod async_import_handler;
pub mod auth_handler;
pub mod common_handler;
pub mod common_search_handler;
/// 联系方式判据接线锁（b375）：邮箱/手机号判据定义单源 + 写入口接线计数
#[cfg(test)]
pub mod contact_format_guard;
pub mod data_rule_handler;
/// 死面与假跳板总锁（批七十四）：零调用者符号必须删除或接线，不得挂抑制静默
#[cfg(test)]
pub mod dead_face_guard;
pub mod download_share_handler;
/// DTO 长度上限的计数口径锁（b368）：上限按字符（= 列宽/前端 maxlength/文案的 N）
#[cfg(test)]
pub mod dto_length_chars_guard;
/// 安全/一致性守卫的读取失败不得静默放行总锁（批七十一）
#[cfg(test)]
pub mod fail_closed_guard;
pub mod file_handler;
pub mod flow_definition_handler;
pub mod flow_handler;
pub mod health;
pub mod health_probes;
/// 身份字段归一化的接线锁（b370）：写入/登录入口必须接 `utils::text_norm`
#[cfg(test)]
pub mod identity_trim_guard;
pub mod ip_location_handler;
/// JSON 数组 id 入口的上限对等锁（b366）：请求体里的 id 数组必须与逗号列表同界
#[cfg(test)]
pub mod json_id_list_cap_guard;
pub mod monitor_alert_handler;
pub mod monitor_cache_handler;
pub mod monitor_log_handler;
pub mod monitor_mq_handler;
pub mod monitor_observability_handler;
pub mod monitor_online_handler;
pub mod monitor_server_handler;
/// 生产代码防 panic 守卫（批六十六）：handler 不得 `.unwrap()`
#[cfg(test)]
pub mod no_panic_guard;
pub mod op_recording_handler;
/// 出站组件指标覆盖总锁（批七十四）：每个 `reqwest::Client` 构造点必须有可验证的结局归属
#[cfg(test)]
pub mod outbound_metrics_guard;
pub mod query_dto_filter_guard;
pub mod recording_command_handler;
pub mod recycle_handler;
pub mod report_dataset_handler;
pub mod scim_handler;
/// 排序号边界单源锁（b374）：排序号家族字段的判据盘点闭合 + 手动校验接线
#[cfg(test)]
pub mod sort_range_guard;
pub mod sso_handler;
/// 手写长度校验的单位锁（b369）：文本按字符、字节预算须登记
#[cfg(test)]
pub mod status_enum_guard;
pub mod sys_backup_handler;
pub mod sys_config_handler;
pub mod sys_dept_handler;
pub mod sys_dict_handler;
pub mod sys_frontend_error_handler;
pub mod sys_http_debug_handler;
pub mod sys_job_handler;
pub mod sys_job_log_handler;
pub mod sys_logininfor_handler;
pub mod sys_menu_handler;
pub mod sys_msg_handler;
pub mod sys_notice_handler;
pub mod sys_oauth_handler;
pub mod sys_oper_log_handler;
pub mod sys_pat_handler;
pub mod sys_post_handler;
pub mod sys_rate_limit_handler;
pub mod sys_report_board_handler;
pub mod sys_report_handler;
pub mod sys_role_field_perm_handler;
pub mod sys_role_handler;
pub mod sys_scim_group_handler;
pub mod sys_task_handler;
pub mod sys_tenant_domain_handler;
pub mod sys_tenant_handler;
pub mod sys_tenant_nav_handler;
pub mod sys_user_handler;
pub mod sys_user_pref_handler;
pub mod sys_web_hook_handler;
pub mod sys_webhook_event_handler;
pub mod text_length_unit_guard;
pub mod tool_gen_handler;
pub mod totp_handler;
pub mod upload_chunk_handler;
pub mod upload_config_handler;
/// 用户可见 4xx 文案必须本地化（b359）：裸中文字面量不得进 bad_request/not_found/… 的 message
#[cfg(test)]
pub mod url_format_guard;
pub mod user_facing_error_i18n_guard;
pub mod webauthn_handler;
pub mod ws_handler;

pub use health::{health, metrics, ready};
