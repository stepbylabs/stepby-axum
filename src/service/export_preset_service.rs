// stepby-axum/src/service/export_preset_service.rs
//! 导出模板与个人定时导出订阅（b642）。
//!
//! ## 存放位置选择（为什么复用 `sys_user_pref.extra` 而不是新表）
//!
//! 导出模板与定时导出订阅都是**当前登录用户本人**的私有配置：不跨用户共享、不改变任何
//! 人的权限，也没有跨行外键关系。与 b628 筛选方案、b641 导入模板偏好同属一类，放进
//! `sys_user_pref.extra` 的 `exportTemplates` / `exportSubscriptions` 两个键：
//! - 零迁移、零新表、零新权限键（沿用「仅登录 + 服务层按模块重新校验导出权限」）；
//! - 与消息偏好、筛选方案、导入模板偏好共用 `user_pref_key` 写闸，读-改-写整窗互斥，
//!   合并时保留 `tourSeenVersion` / `filterSchemes` / 未知键，不互相覆盖。
//!
//! ## 定时执行语义
//!
//! - 调度器每分钟扫描 `extra` 含 `exportSubscriptions` 的用户行（仓库 LIKE 粗筛 + 服务层
//!   反序列化精确过滤），按订阅自身 6 字段 cron 在 `[scheduler].timezone` 墙钟下判断到期；
//! - 首次到期基准是 `updatedAt`（创建/最近编辑时刻），因此新建订阅不会在保存后立即
//!   意外导出，而是等到下一次 cron 触发点；
//! - 每条订阅执行前按归属人的**当前**权限重新判定模块导出权限（保存时的授权快照不作数），
//!   且必须是存活、启用、同租户账号；失败写入 `lastStatus=lastError` 并推进 `lastRunAt`，
//!   不在每分钟调度轮里重复轰炸；
//! - 手动「立即运行」与调度器共用 `export_sub_run_key` 单条互斥闸（同一条订阅并发只生成
//!   一个导出任务），并共用 `async_export_service::submit_for_owner` 建任务/写元数据/spawn。
//!
//! ## 结果通知（b643）
//!
//! - 每条订阅可配置 `notifyChannels`（`site` 站内信 / `email` 账号邮箱），默认空 = 保持 b642
//!   行为（不向个人渠道投递）；租户级 WebHook 事件 `export.subscription.completed/failed`
//!   始终派发，由既有 WebHook 订阅按事件键过滤，无需逐订阅配置。
//! - 触发路径：任务 worker 落终态后立即调用 `notify_export_task_terminal`；调度器
//!   `export_sub_due` 每分钟再做一次补偿扫描（覆盖进程崩溃/任务被回收器等 worker 未能
//!   通知的场景）。两条路径共用 `export_sub_notify_key(user, sub, task)` 闸 + 订阅内
//!   `lastNotifyTaskId` 幂等标记，保证同一任务只通知一次。
//! - 站内信/邮件走既有 `SysMsgService::send`（平台模板 `export_sub_notify`）：尊重用户消息
//!   偏好/免打扰，发送失败进消息重试链；邮件发往归属账号当前有效邮箱（保存时预约校验，
//!   发送前重读账号并复核租户/启用/邮箱格式，防保存后账号被禁用或邮箱被清空）。

use std::sync::Arc;

use chrono::{TimeZone, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;

use crate::common::error::{AppError, ServiceError};
use crate::middleware::Operator;
use crate::repository::sys_user::SysUserRepository;
use crate::service::async_export_service::AsyncExportModule;
use crate::service::sys_user_pref_service::{FilterSchemeShareScope, deserialize_share_scope};
use crate::state::AppState;

/// `sys_user_pref.extra` 中导出模板键名。
pub const EXTRA_EXPORT_TEMPLATES_KEY: &str = "exportTemplates";
/// `sys_user_pref.extra` 中导出定时订阅键名。
pub const EXTRA_EXPORT_SUBSCRIPTIONS_KEY: &str = "exportSubscriptions";

/// 单用户最多保存的导出模板数。
pub const MAX_EXPORT_TEMPLATES: usize = 20;
/// 单用户最多保存的导出定时订阅数。
pub const MAX_EXPORT_SUBSCRIPTIONS: usize = 10;
/// 模板/订阅名称最大字符数。
pub const MAX_EXPORT_PRESET_NAME_CHARS: usize = 30;
/// cron 表达式最大字符数。
pub const MAX_EXPORT_CRON_CHARS: usize = 100;
/// 单条订阅执行互斥闸 TTL（秒）：临界区仅建任务 + 写元数据文件，秒级。
const EXPORT_SUB_RUN_LOCK_TTL_SECS: u64 = 60;
/// 单轮调度最多触发的到期订阅数（防瞬时大量到期把任务队列/导出闸打爆，剩余的下一分钟继续）。
pub const MAX_DUE_PER_ROUND: usize = 20;
/// 单轮补偿扫描最多处理的待通知订阅数（终态任务通知失败/漏发时每分钟续扫）。
pub const MAX_NOTIFY_PER_ROUND: usize = 50;
/// 通知渠道：站内信。
pub const EXPORT_NOTIFY_CHANNEL_SITE: &str = "site";
/// 通知渠道：账号邮箱邮件。
pub const EXPORT_NOTIFY_CHANNEL_EMAIL: &str = "email";
/// 导出订阅结果通知模板编码（站内信/邮件共用；平台默认种子可管理端修改）。
pub const EXPORT_SUB_NOTIFY_TEMPLATE_CODE: &str = "export_sub_notify";
/// WebHook 事件键：订阅任务成功完成。
pub const EXPORT_SUB_EVENT_COMPLETED: &str = "export.subscription.completed";
/// WebHook 事件键：订阅任务失败或被取消。
pub const EXPORT_SUB_EVENT_FAILED: &str = "export.subscription.failed";
/// 单条订阅结果通知闸 TTL（秒）：覆盖站内信/邮件投递（SMTP 超时上限内）+ 写回。
const EXPORT_SUB_NOTIFY_LOCK_TTL_SECS: u64 = 120;

/// 已保存的导出模板（`extra.exportTemplates[]`）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ExportTemplate {
    pub id: String,
    pub name: String,
    pub module: AsyncExportModule,
    #[schema(value_type = Object)]
    pub filters: Value,
    pub fields: Option<Vec<String>>,
    /// 创建时间（Unix 毫秒）
    pub created_at: i64,
    /// 最近更新时间（Unix 毫秒）
    pub updated_at: i64,
    /// b644：是否共享；旧数据缺省 false（个人模板行为不变）
    #[serde(default)]
    pub shared: bool,
    /// b644：共享范围（沿用 `FilterSchemeShareScope`：tenant/department/custom；仅 shared 时有意义）
    #[serde(default, deserialize_with = "deserialize_share_scope")]
    pub share_scope: FilterSchemeShareScope,
    /// b644：department 范围是否包含子部门
    #[serde(default)]
    pub include_sub_depts: bool,
    /// b644：custom 范围指定用户 ID（升序去重）
    #[serde(default)]
    pub shared_user_ids: Vec<i64>,
    /// b644：custom 范围指定角色 ID（升序去重）
    #[serde(default)]
    pub shared_role_ids: Vec<i64>,
    /// b644：共享模板的分享者显示名快照（仅共享列表下发）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_name: Option<String>,
    /// b644：共享模板的分享者用户 ID（仅共享列表下发；个人列表为 None）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_user_id: Option<i64>,
}

/// 导出模板保存 DTO：`id` 为空按「同模块同名覆盖」幂等保存，提供 `id` 则按 id 更新。
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ExportTemplateSaveDto {
    pub id: Option<String>,
    pub name: String,
    pub module: AsyncExportModule,
    #[serde(default)]
    pub filters: Option<Value>,
    pub fields: Option<Vec<String>>,
    /// b644：共享开关；省略=新建默认 false / 更新沿用原值
    #[serde(default)]
    pub shared: Option<bool>,
    /// b644：共享范围；省略=沿用原范围（新建/原未共享默认 tenant）
    #[serde(default)]
    pub share_scope: Option<FilterSchemeShareScope>,
    /// b644：department 范围是否含子部门；省略=沿用原值
    #[serde(default)]
    pub include_sub_depts: Option<bool>,
    /// b644：custom 范围用户 ID；省略=沿用原列表
    #[serde(default)]
    pub shared_user_ids: Option<Vec<i64>>,
    /// b644：custom 范围角色 ID；省略=沿用原列表
    #[serde(default)]
    pub shared_role_ids: Option<Vec<i64>>,
}

/// 已保存的个人定时导出订阅（`extra.exportSubscriptions[]`）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ExportSubscription {
    pub id: String,
    pub name: String,
    pub module: AsyncExportModule,
    #[schema(value_type = Object)]
    pub filters: Value,
    pub fields: Option<Vec<String>>,
    /// 6 字段 cron（含秒；字段求值时区 = `[scheduler].timezone`）
    pub cron: String,
    pub enabled: bool,
    pub created_at: i64,
    pub updated_at: i64,
    /// 最近一次触发时间（Unix 毫秒；手动运行与定时触发都会推进）
    pub last_run_at: Option<i64>,
    /// 最近一次触发创建的异步导出任务 ID（失败时为空）
    pub last_task_id: Option<i64>,
    /// 最近一次触发结局：`submitted` / `failed`
    pub last_status: Option<String>,
    /// 最近一次失败原因（已脱敏并截断）
    pub last_error: Option<String>,
    /// 结果通知渠道（b643）：`site` / `email`；空 = 不投递个人渠道（默认，兼容 b642 存量）
    #[serde(default)]
    pub notify_channels: Vec<String>,
    /// 最近一次已通知结果的导出任务 ID（与 `last_task_id` 对齐，用于幂等去重）
    #[serde(default)]
    pub last_notify_task_id: Option<i64>,
    /// 最近一次通知结局：`sent` / `partial` / `queued` / `failed` / `skipped`
    #[serde(default)]
    pub last_notify_status: Option<String>,
    /// 最近一次通知失败/排队原因（已脱敏并截断）
    #[serde(default)]
    pub last_notify_error: Option<String>,
    /// 最近一次通知处理时间（Unix 毫秒）
    #[serde(default)]
    pub last_notify_at: Option<i64>,
    /// b644：是否共享（旧数据缺省 false）
    #[serde(default)]
    pub shared: bool,
    /// b644：共享范围
    #[serde(default, deserialize_with = "deserialize_share_scope")]
    pub share_scope: FilterSchemeShareScope,
    /// b644：department 范围是否包含子部门
    #[serde(default)]
    pub include_sub_depts: bool,
    /// b644：custom 范围指定用户 ID（升序去重）
    #[serde(default)]
    pub shared_user_ids: Vec<i64>,
    /// b644：custom 范围指定角色 ID（升序去重）
    #[serde(default)]
    pub shared_role_ids: Vec<i64>,
    /// b644：共享订阅的分享者显示名快照（仅共享列表下发）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_name: Option<String>,
    /// b644：共享订阅的分享者用户 ID（仅共享列表下发；个人列表为 None）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_user_id: Option<i64>,
}

fn default_enabled() -> bool {
    true
}

/// 定时导出订阅保存 DTO。
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ExportSubscriptionSaveDto {
    pub id: Option<String>,
    pub name: String,
    pub module: AsyncExportModule,
    #[serde(default)]
    pub filters: Option<Value>,
    pub fields: Option<Vec<String>>,
    pub cron: String,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    /// 结果通知渠道（b643）：缺省/`null` = 更新时保留原配置、新建时为空；`[]` = 显式关闭
    #[serde(default)]
    pub notify_channels: Option<Vec<String>>,
    /// b644：共享开关；省略=新建默认 false / 更新沿用原值
    #[serde(default)]
    pub shared: Option<bool>,
    /// b644：共享范围；省略=沿用原范围（新建/原未共享默认 tenant）
    #[serde(default)]
    pub share_scope: Option<FilterSchemeShareScope>,
    /// b644：department 范围是否含子部门；省略=沿用原值
    #[serde(default)]
    pub include_sub_depts: Option<bool>,
    /// b644：custom 范围用户 ID；省略=沿用原列表
    #[serde(default)]
    pub shared_user_ids: Option<Vec<i64>>,
    /// b644：custom 范围角色 ID；省略=沿用原列表
    #[serde(default)]
    pub shared_role_ids: Option<Vec<i64>>,
}

/// 手动「立即运行」结果（返回新任务 ID 与更新后的订阅状态）。
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ExportSubscriptionRunVo {
    pub task_id: i64,
    pub subscription: ExportSubscription,
}

/// b644：导出模板/订阅共享入参（与筛选方案同语义的 Option 覆盖模型）。
#[derive(Debug, Clone, Default)]
pub struct ExportShareInput {
    pub shared: Option<bool>,
    pub share_scope: Option<FilterSchemeShareScope>,
    pub include_sub_depts: Option<bool>,
    pub shared_user_ids: Option<Vec<i64>>,
    pub shared_role_ids: Option<Vec<i64>>,
}

/// 已通过名称/定义校验的模板草稿（供 `SysUserPrefService` 落 extra 用）。
#[derive(Debug, Clone)]
pub struct ValidatedExportTemplate {
    pub id: Option<String>,
    pub name: String,
    pub module: AsyncExportModule,
    pub filters: Value,
    pub fields: Option<Vec<String>>,
    pub share: ExportShareInput,
}

/// 已通过名称/cron/定义校验的订阅草稿。
#[derive(Debug, Clone)]
pub struct ValidatedExportSubscription {
    pub id: Option<String>,
    pub name: String,
    pub module: AsyncExportModule,
    pub filters: Value,
    pub fields: Option<Vec<String>>,
    pub cron: String,
    pub enabled: bool,
    /// 已归一的通知渠道；`None` = 沿用原配置（新建时为空）。
    pub notify_channels: Option<Vec<String>>,
    pub share: ExportShareInput,
}

/// 一次订阅触发后需要回写的运行态字段。
#[derive(Debug, Clone)]
pub struct ExportSubscriptionRunUpdate {
    pub last_run_at: i64,
    pub last_task_id: Option<i64>,
    pub last_status: String,
    pub last_error: Option<String>,
}

/// 一次订阅结果通知处理后需要回写的通知态字段（b643）。
#[derive(Debug, Clone)]
pub struct ExportSubscriptionNotifyUpdate {
    pub task_id: i64,
    pub status: String,
    pub error: Option<String>,
    pub notified_at: i64,
}

fn service_err(err: AppError) -> ServiceError {
    let mut out = ServiceError::new(err.code, err.message);
    out.retry_after = err.retry_after;
    out.source = err.source;
    out
}

fn now_ms() -> i64 {
    Utc::now().timestamp_millis()
}

/// 校验并规范化模板/订阅名称。
pub fn validate_preset_name(raw: &str) -> Result<String, ServiceError> {
    let name = raw.trim();
    if name.is_empty()
        || name.chars().count() > MAX_EXPORT_PRESET_NAME_CHARS
        || name.chars().any(|c| c.is_control())
    {
        return Err(ServiceError::bad_request(&crate::tr!(
            "error.export_preset.name_invalid"
        )));
    }
    Ok(name.to_string())
}

fn validate_preset_id(raw: &str) -> Result<String, ServiceError> {
    let id = raw.trim();
    if id.is_empty() || id.chars().count() > 80 || id.chars().any(|c| c.is_control()) {
        return Err(ServiceError::bad_request(&crate::tr!(
            "error.export_preset.id_invalid"
        )));
    }
    Ok(id.to_string())
}

/// 校验 cron 表达式（6 字段含秒，复用 scheduler 的 `cron_compat::parse_cron`）。
pub fn validate_cron_expr(raw: &str) -> Result<String, ServiceError> {
    let cron = raw.trim();
    if cron.is_empty() || cron.chars().count() > MAX_EXPORT_CRON_CHARS {
        return Err(ServiceError::bad_request(&crate::tr!(
            "error.export_preset.cron_invalid"
        )));
    }
    crate::common::cron_compat::parse_cron(cron)
        .map_err(|_| ServiceError::bad_request(&crate::tr!("error.export_preset.cron_invalid")))?;
    Ok(cron.to_string())
}

/// 归一结果通知渠道（b643）：只接受 `site` / `email`，去空白、去重、固定顺序
/// `site` → `email`；未知值 400（不静默丢弃，避免用户以为已开启通知）。
pub fn normalize_notify_channels(raw: &[String]) -> Result<Vec<String>, ServiceError> {
    let mut site = false;
    let mut email = false;
    for item in raw {
        match item.trim().to_ascii_lowercase().as_str() {
            EXPORT_NOTIFY_CHANNEL_SITE => site = true,
            EXPORT_NOTIFY_CHANNEL_EMAIL => email = true,
            _ => {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.export_preset.notify_channel_invalid"
                )));
            }
        }
    }
    let mut out = Vec::new();
    if site {
        out.push(EXPORT_NOTIFY_CHANNEL_SITE.to_string());
    }
    if email {
        out.push(EXPORT_NOTIFY_CHANNEL_EMAIL.to_string());
    }
    Ok(out)
}

/// 订阅任务终态对应的 WebHook 事件键（成功 → completed；失败/取消 → failed）。
pub fn export_subscription_event_key(task_status: &str) -> &'static str {
    if task_status == "success" {
        EXPORT_SUB_EVENT_COMPLETED
    } else {
        EXPORT_SUB_EVENT_FAILED
    }
}

/// 汇总通知结局：无渠道 = skipped；全投递 = sent；有已投递但存在失败/排队 = partial；
/// 未投递但已进重试链 = queued；全部失败 = failed。
pub fn summarize_notify_outcome(
    configured: usize,
    sent: usize,
    queued: usize,
    failed: usize,
) -> &'static str {
    if configured == 0 {
        "skipped"
    } else if failed == 0 && queued == 0 {
        "sent"
    } else if sent > 0 {
        "partial"
    } else if queued > 0 {
        "queued"
    } else {
        "failed"
    }
}

/// 预约校验：选择邮件通知时必须存在同租户、启用且邮箱格式有效的归属账号。
async fn ensure_operator_email_available(
    state: &AppState,
    operator: &Operator,
    user_id: i64,
) -> Result<(), ServiceError> {
    let user = SysUserRepository::new(state.db.clone())
        .find_active_by_user_id(user_id)
        .await?;
    let valid = user
        .filter(|u| u.tenant_id == operator.tenant_id() && u.status.as_deref() == Some("0"))
        .and_then(|u| u.email)
        .map(|e| crate::common::contact::is_valid_email(e.trim()))
        .unwrap_or(false);
    if !valid {
        return Err(ServiceError::bad_request(&crate::tr!(
            "error.export_preset.email_unavailable"
        )));
    }
    Ok(())
}

/// 解析 `extra.exportTemplates`：单条损坏只跳过该条，不拖垮其余模板。
pub(crate) fn extra_export_templates(extra: Option<&str>) -> Vec<ExportTemplate> {
    let Some(arr) = crate::service::sys_user_pref_service::extra_object(extra)
        .get(EXTRA_EXPORT_TEMPLATES_KEY)
        .and_then(|v| v.as_array())
        .cloned()
    else {
        return Vec::new();
    };
    arr.into_iter()
        .filter_map(|item| serde_json::from_value::<ExportTemplate>(item).ok())
        .collect()
}

/// 写回 `extra.exportTemplates`（保留其它键；空列表移除键）。
pub(crate) fn extra_with_export_templates(
    extra: Option<&str>,
    list: &[ExportTemplate],
) -> Result<Option<String>, ServiceError> {
    let value = if list.is_empty() {
        None
    } else {
        Some(serde_json::to_value(list)?)
    };
    Ok(crate::service::sys_user_pref_service::extra_with_json_key(
        extra,
        EXTRA_EXPORT_TEMPLATES_KEY,
        value,
    ))
}

/// 解析 `extra.exportSubscriptions`：单条损坏只跳过该条。
pub(crate) fn extra_export_subscriptions(extra: Option<&str>) -> Vec<ExportSubscription> {
    let Some(arr) = crate::service::sys_user_pref_service::extra_object(extra)
        .get(EXTRA_EXPORT_SUBSCRIPTIONS_KEY)
        .and_then(|v| v.as_array())
        .cloned()
    else {
        return Vec::new();
    };
    arr.into_iter()
        .filter_map(|item| serde_json::from_value::<ExportSubscription>(item).ok())
        .collect()
}

/// 写回 `extra.exportSubscriptions`（保留其它键；空列表移除键）。
pub(crate) fn extra_with_export_subscriptions(
    extra: Option<&str>,
    list: &[ExportSubscription],
) -> Result<Option<String>, ServiceError> {
    let value = if list.is_empty() {
        None
    } else {
        Some(serde_json::to_value(list)?)
    };
    Ok(crate::service::sys_user_pref_service::extra_with_json_key(
        extra,
        EXTRA_EXPORT_SUBSCRIPTIONS_KEY,
        value,
    ))
}

/// 判断 cron 是否到期（b642）：`last_run_at` 为 Unix 毫秒；缺失时以 `anchor_ms`（创建/
/// 最近编辑时间）为基准，保证新订阅等到下一次 cron 触发点而不是保存即跑。
///
/// 时区口径：`cron` 字段按 `tz` 墙钟求值；`now` 与 `last_run_at` 都是 UTC 瞬间，
/// 先转 `tz` 再交给 croner，避免把 UTC 瞬间当墙钟解释造成整小时偏移。
pub fn cron_is_due(
    cron_str: &str,
    last_run_at_ms: Option<i64>,
    anchor_ms: i64,
    now: chrono::DateTime<Utc>,
    tz: chrono_tz::Tz,
) -> Result<bool, String> {
    let cron = crate::common::cron_compat::parse_cron(cron_str)?;
    let baseline_ms = last_run_at_ms.unwrap_or(anchor_ms);
    let baseline_utc = Utc
        .timestamp_millis_opt(baseline_ms)
        .single()
        .ok_or_else(|| {
            crate::common::i18n::pick("订阅时间戳非法", "Invalid subscription timestamp")
                .to_string()
        })?;
    let baseline_local = baseline_utc.with_timezone(&tz);
    let now_local = now.with_timezone(&tz);
    let next = cron
        .find_next_occurrence(&baseline_local, false)
        .map_err(|e| e.to_string())?;
    Ok(next <= now_local)
}

/// 列出当前用户的导出模板（最近更新优先）。
pub async fn list_export_templates(
    state: &AppState,
    operator: &Operator,
) -> Result<Vec<ExportTemplate>, ServiceError> {
    let user_id = operator.user_id_i64().map_err(service_err)?;
    state.user_pref_service.list_export_templates(user_id).await
}

/// b654：共享导出模板按调用者**当前有效导出权限**过滤（单一事实源 = 模块权限键 +
/// `effective_perm_allows`，PAT 仍需用户权限与 scope 同时覆盖）。
///
/// 共享列表会下发「立即导出 / 复制为我的」入口；若只按分享范围可见、不按模块导出权限
/// 过滤，会形成菜单层可见但提交必 403 的假入口（租户标准角色默认没有任何导出权限）。
fn filter_shared_templates_by_permission(
    pat_scopes: Option<&[String]>,
    permissions: &[String],
    items: Vec<ExportTemplate>,
) -> Vec<ExportTemplate> {
    items
        .into_iter()
        .filter(|item| {
            crate::middleware::permission::effective_perm_allows(
                pat_scopes,
                permissions,
                item.module.permission(),
            )
        })
        .collect()
}

/// b654：共享导出订阅按调用者当前有效导出权限过滤（与模板同口径）。
fn filter_shared_subscriptions_by_permission(
    pat_scopes: Option<&[String]>,
    permissions: &[String],
    items: Vec<ExportSubscription>,
) -> Vec<ExportSubscription> {
    items
        .into_iter()
        .filter(|item| {
            crate::middleware::permission::effective_perm_allows(
                pat_scopes,
                permissions,
                item.module.permission(),
            )
        })
        .collect()
}

/// b644：查询当前租户其他成员共享给调用者的导出模板（排除本人、失效分享人不下发；
/// b654：再按调用者当前有效模块导出权限过滤，读不出权限一律失败而非放行）。
pub async fn list_shared_export_templates(
    state: &AppState,
    operator: &Operator,
) -> Result<Vec<ExportTemplate>, ServiceError> {
    let user_id = operator.user_id_i64().map_err(service_err)?;
    let permissions = state
        .menu_service
        .get_permissions_by_user_id(user_id)
        .await?;
    let items = state
        .user_pref_service
        .list_shared_export_templates(user_id, operator.tenant_id())
        .await?;
    Ok(filter_shared_templates_by_permission(
        operator.pat_scopes(),
        &permissions,
        items,
    ))
}

/// b644：自定义共享目标候选（复用筛选方案的租户用户/角色候选口径）。
pub async fn list_export_preset_share_options(
    state: &AppState,
    operator: &Operator,
) -> Result<crate::service::sys_user_pref_service::FilterSchemeShareOptionsVo, ServiceError> {
    let user_id = operator.user_id_i64().map_err(service_err)?;
    state
        .user_pref_service
        .list_filter_scheme_share_options(user_id, operator.tenant_id())
        .await
}

/// 保存导出模板（按模块权限校验 + 字段白名单/筛选 DTO 校验 + 写闸合并写入 extra）。
pub async fn save_export_template(
    state: &Arc<AppState>,
    operator: &Operator,
    dto: ExportTemplateSaveDto,
) -> Result<Vec<ExportTemplate>, ServiceError> {
    let user_id = operator.user_id_i64().map_err(service_err)?;
    let share = ExportShareInput {
        shared: dto.shared,
        share_scope: dto.share_scope,
        include_sub_depts: dto.include_sub_depts,
        shared_user_ids: dto.shared_user_ids,
        shared_role_ids: dto.shared_role_ids,
    };
    let name = validate_preset_name(&dto.name)?;
    let id = match dto.id.as_deref() {
        Some(raw) => Some(validate_preset_id(raw)?),
        None => None,
    };
    let (fields, filters) =
        crate::service::async_export_service::validate_export_definition_for_operator(
            state,
            operator,
            dto.module,
            dto.filters,
            dto.fields,
        )
        .await
        .map_err(service_err)?;
    state
        .user_pref_service
        .save_export_template(
            user_id,
            operator.tenant_id(),
            operator.username(),
            ValidatedExportTemplate {
                id,
                name,
                module: dto.module,
                filters,
                fields,
                share,
            },
        )
        .await
}

/// 删除导出模板。
pub async fn delete_export_template(
    state: &AppState,
    operator: &Operator,
    template_id: &str,
) -> Result<Vec<ExportTemplate>, ServiceError> {
    let user_id = operator.user_id_i64().map_err(service_err)?;
    let template_id = validate_preset_id(template_id)?;
    state
        .user_pref_service
        .delete_export_template(
            user_id,
            operator.tenant_id(),
            operator.username(),
            &template_id,
        )
        .await
}

/// 列出当前用户的导出定时订阅（最近更新优先）。
pub async fn list_export_subscriptions(
    state: &AppState,
    operator: &Operator,
) -> Result<Vec<ExportSubscription>, ServiceError> {
    let user_id = operator.user_id_i64().map_err(service_err)?;
    state
        .user_pref_service
        .list_export_subscriptions(user_id)
        .await
}

/// b644：查询当前租户其他成员共享给调用者的导出订阅（排除本人、失效分享人不下发；
/// b654：再按调用者当前有效模块导出权限过滤，读不出权限一律失败而非放行）。
pub async fn list_shared_export_subscriptions(
    state: &AppState,
    operator: &Operator,
) -> Result<Vec<ExportSubscription>, ServiceError> {
    let user_id = operator.user_id_i64().map_err(service_err)?;
    let permissions = state
        .menu_service
        .get_permissions_by_user_id(user_id)
        .await?;
    let items = state
        .user_pref_service
        .list_shared_export_subscriptions(user_id, operator.tenant_id())
        .await?;
    Ok(filter_shared_subscriptions_by_permission(
        operator.pat_scopes(),
        &permissions,
        items,
    ))
}

/// 保存导出定时订阅（cron/定义/权限校验 + 写闸合并写入 extra）。
pub async fn save_export_subscription(
    state: &Arc<AppState>,
    operator: &Operator,
    dto: ExportSubscriptionSaveDto,
) -> Result<Vec<ExportSubscription>, ServiceError> {
    let user_id = operator.user_id_i64().map_err(service_err)?;
    let share = ExportShareInput {
        shared: dto.shared,
        share_scope: dto.share_scope,
        include_sub_depts: dto.include_sub_depts,
        shared_user_ids: dto.shared_user_ids,
        shared_role_ids: dto.shared_role_ids,
    };
    let name = validate_preset_name(&dto.name)?;
    let id = match dto.id.as_deref() {
        Some(raw) => Some(validate_preset_id(raw)?),
        None => None,
    };
    let cron = validate_cron_expr(&dto.cron)?;
    let notify_channels = match dto.notify_channels {
        Some(raw) => {
            let normalized = normalize_notify_channels(&raw)?;
            if normalized.iter().any(|c| c == EXPORT_NOTIFY_CHANNEL_EMAIL) {
                ensure_operator_email_available(state, operator, user_id).await?;
            }
            Some(normalized)
        }
        None => None,
    };
    let (fields, filters) =
        crate::service::async_export_service::validate_export_definition_for_operator(
            state,
            operator,
            dto.module,
            dto.filters,
            dto.fields,
        )
        .await
        .map_err(service_err)?;
    state
        .user_pref_service
        .save_export_subscription(
            user_id,
            operator.tenant_id(),
            operator.username(),
            ValidatedExportSubscription {
                id,
                name,
                module: dto.module,
                filters,
                fields,
                cron,
                enabled: dto.enabled,
                notify_channels,
                share,
            },
        )
        .await
}

/// 删除导出定时订阅。
pub async fn delete_export_subscription(
    state: &AppState,
    operator: &Operator,
    sub_id: &str,
) -> Result<Vec<ExportSubscription>, ServiceError> {
    let user_id = operator.user_id_i64().map_err(service_err)?;
    let sub_id = validate_preset_id(sub_id)?;
    state
        .user_pref_service
        .delete_export_subscription(user_id, operator.tenant_id(), operator.username(), &sub_id)
        .await
}

/// 手动立即运行一条导出订阅（按当前登录用户权限重新校验；与调度器共用单条互斥闸）。
///
/// 手动运行通过 HTTP 触发，若请求携带 PAT（受限 scope），必须沿用该 PAT 的 scope
/// 约束（与 `async_export_service::submit` 同口径），不能借「订阅执行」绕开 PAT 限制。
pub async fn run_export_subscription_now(
    state: &Arc<AppState>,
    operator: &Operator,
    sub_id: &str,
) -> Result<ExportSubscriptionRunVo, ServiceError> {
    let user_id = operator.user_id_i64().map_err(service_err)?;
    let sub_id = validate_preset_id(sub_id)?;
    let mode = RunMode::Manual {
        pat_scopes: operator.pat_scopes().map(|s| s.to_vec()),
    };
    run_subscription_for_user(state, user_id, operator.tenant_id(), &sub_id, mode)
        .await?
        .ok_or_else(|| {
            ServiceError::not_found(&crate::tr!("error.export_preset.subscription_not_found"))
        })
}

/// 单条订阅执行模式：手动运行（携带当前请求的 PAT scope）或调度扫描（按用户全量权限）。
#[derive(Debug, Clone)]
enum RunMode {
    Manual { pat_scopes: Option<Vec<String>> },
    Scheduled { now: chrono::DateTime<Utc> },
}

impl RunMode {
    fn pat_scopes(&self) -> Option<&[String]> {
        match self {
            RunMode::Manual { pat_scopes } => pat_scopes.as_deref(),
            RunMode::Scheduled { .. } => None,
        }
    }
}

fn sanitize_failure_message(message: &str) -> String {
    let folded = crate::common::redact::fold_abs_paths(message);
    let trimmed = folded.trim();
    let truncated: String = trimmed.chars().take(300).collect();
    if truncated.is_empty() {
        crate::common::i18n::pick("执行失败", "Execution failed").to_string()
    } else {
        truncated
    }
}

/// 执行单条订阅（手动与调度器共用）：
/// 单条写闸 → 重读偏好行与订阅 → 调度模式重判启用/到期 → 校验账号/租户 → 重新判模块权限
/// → 建任务 → 回写运行态。
///
/// 返回 `Ok(None)` 表示调度扫描在拿到写闸后重读到「已停用/已不再到期」而主动跳过
/// （例如扫描后被手动运行推进了 `lastRunAt`，或用户刚停用订阅）。
async fn run_subscription_for_user(
    state: &Arc<AppState>,
    user_id: i64,
    tenant_id: i64,
    sub_id: &str,
    mode: RunMode,
) -> Result<Option<ExportSubscriptionRunVo>, ServiceError> {
    let lock_key = crate::common::write_guard::export_sub_run_key(user_id, sub_id);
    crate::common::write_guard::with_write_guard(
        &state.store,
        &lock_key,
        EXPORT_SUB_RUN_LOCK_TTL_SECS,
        || ServiceError::new(429, crate::tr!("error.common.concurrent_conflict")),
        async {
            let Some(pref) = state.user_pref_service.find_pref_model(user_id).await? else {
                return Err(ServiceError::not_found(&crate::tr!(
                    "error.export_preset.subscription_not_found"
                )));
            };
            if pref.tenant_id != tenant_id {
                return Err(ServiceError::not_found(&crate::tr!(
                    "error.export_preset.subscription_not_found"
                )));
            }
            let Some(sub) = extra_export_subscriptions(pref.extra.as_deref())
                .into_iter()
                .find(|s| s.id == sub_id)
            else {
                return Err(ServiceError::not_found(&crate::tr!(
                    "error.export_preset.subscription_not_found"
                )));
            };

            // 调度模式：拿到写闸后重读订阅，确认仍启用且仍到期（防与手动运行/停用/改 cron 竞态）。
            if let RunMode::Scheduled { now } = &mode {
                if !sub.enabled {
                    return Ok(None);
                }
                let tz =
                    crate::common::cron_compat::parse_timezone(&state.config.scheduler.timezone);
                match cron_is_due(&sub.cron, sub.last_run_at, sub.updated_at, *now, tz) {
                    Ok(true) => {}
                    Ok(false) => return Ok(None),
                    Err(e) => {
                        tracing::warn!(
                            "export_sub_due: 订阅 cron 或时间戳非法已跳过 sub_id={} user_id={}: {}",
                            sub.id,
                            user_id,
                            e
                        );
                        return Ok(None);
                    }
                }
                // b655：调度器不经 HTTP 鉴权，必须在此补租户运行时门禁——停用/到期（含宽限期
                // 只读）租户不再自动建导出任务；不写 lastRunAt，恢复后下一轮到点继续执行。
                if tenant_id != 0 {
                    match state
                        .tenant_service
                        .resolve_runtime_state_observed(
                            crate::common::tenant::TenantGateChannel::ExportPreset,
                            crate::common::tenant::TenantGateDecision::Skipped,
                            false,
                            tenant_id,
                        )
                        .await
                    {
                        Ok(crate::common::tenant::TenantRuntimeState::Active) => {}
                        Ok(
                            crate::common::tenant::TenantRuntimeState::Grace
                            | crate::common::tenant::TenantRuntimeState::Disabled,
                        ) => return Ok(None),
                        Err(err) if err.code == 403 => return Ok(None),
                        Err(err) => return Err(err),
                    }
                }
            } else if tenant_id != 0 {
                // 手动运行虽经 HTTP 鉴权，但服务层被内部调用时也需同一门禁（单一事实源）。
                state
                    .tenant_service
                    .ensure_tenant_active_observed(
                        crate::common::tenant::TenantGateChannel::ExportPreset,
                        crate::common::tenant::TenantGateDecision::Rejected,
                        tenant_id,
                    )
                    .await?;
            }

            let now = now_ms();
            let user_repo = SysUserRepository::new(state.db.clone());
            let user = user_repo.find_active_by_user_id(user_id).await?;
            let Some(user) =
                user.filter(|u| u.tenant_id == tenant_id && u.status.as_deref() == Some("0"))
            else {
                let message = crate::tr!("error.export_preset.owner_unavailable").to_string();
                let _ = state
                    .user_pref_service
                    .record_export_subscription_run(
                        user_id,
                        tenant_id,
                        sub_id,
                        ExportSubscriptionRunUpdate {
                            last_run_at: now,
                            last_task_id: None,
                            last_status: "failed".to_string(),
                            last_error: Some(sanitize_failure_message(&message)),
                        },
                    )
                    .await;
                return Err(ServiceError::bad_request(&message));
            };

            // 重新按归属人当前权限与定义校验提交；保存时的授权快照不作数。
            match crate::service::async_export_service::submit_for_owner(
                state,
                user_id,
                tenant_id,
                &user.user_name,
                mode.pat_scopes(),
                sub.module,
                Some(sub.filters.clone()),
                sub.fields.clone(),
            )
            .await
            {
                Ok(vo) => {
                    let updated = state
                        .user_pref_service
                        .record_export_subscription_run(
                            user_id,
                            tenant_id,
                            sub_id,
                            ExportSubscriptionRunUpdate {
                                last_run_at: now,
                                last_task_id: Some(vo.task_id),
                                last_status: "submitted".to_string(),
                                last_error: None,
                            },
                        )
                        .await?
                        .ok_or_else(|| {
                            ServiceError::not_found(&crate::tr!(
                                "error.export_preset.subscription_not_found"
                            ))
                        })?;
                    Ok(Some(ExportSubscriptionRunVo {
                        task_id: vo.task_id,
                        subscription: updated,
                    }))
                }
                Err(err) => {
                    let message = sanitize_failure_message(&err.message);
                    let _ = state
                        .user_pref_service
                        .record_export_subscription_run(
                            user_id,
                            tenant_id,
                            sub_id,
                            ExportSubscriptionRunUpdate {
                                last_run_at: now,
                                last_task_id: None,
                                last_status: "failed".to_string(),
                                last_error: Some(message),
                            },
                        )
                        .await;
                    Err(service_err(err))
                }
            }
        },
    )
    .await
}

/// 截断并折叠敏感路径（结果摘要/错误文案统一口径）。
fn sanitize_result_text(raw: Option<&str>, fallback: &str) -> String {
    let folded = crate::common::redact::fold_abs_paths(raw.unwrap_or(""));
    let trimmed = folded.trim();
    let truncated: String = trimmed.chars().take(300).collect();
    if truncated.is_empty() {
        fallback.to_string()
    } else {
        truncated
    }
}

async fn send_subscription_notify_channel(
    state: &AppState,
    channel: &str,
    to_addr: &str,
    params: &std::collections::HashMap<String, String>,
) -> Result<crate::entity::sys_msg_send_log::Model, ServiceError> {
    let dto = crate::service::sys_msg_service::SendDto {
        template_code: EXPORT_SUB_NOTIFY_TEMPLATE_CODE.to_string(),
        channel_code: Some(channel.to_string()),
        to_addr: to_addr.to_string(),
        params: params.clone(),
    };
    // 平台模板 tenant_id=0：operator_tid 传 0（与 report_push / flow 站内提醒同口径）。
    state.msg_service.send(dto, "system", 0).await
}

/// 对一条订阅的某个终态任务投递结果通知（幂等：闸 + `last_notify_task_id` 双重去重）。
///
/// 返回 `Ok(None)` 表示已被另一路通知、订阅已变更/删除或任务已非当前 `lastTaskId`。
async fn notify_one_subscription(
    state: &Arc<AppState>,
    user_id: i64,
    tenant_id: i64,
    sub_id: &str,
    task: &crate::entity::sys_task::Model,
) -> Result<Option<ExportSubscription>, ServiceError> {
    let task_id = task.task_id;
    let lock_key = crate::common::write_guard::export_sub_notify_key(user_id, sub_id, task_id);
    crate::common::write_guard::with_write_guard(
        &state.store,
        &lock_key,
        EXPORT_SUB_NOTIFY_LOCK_TTL_SECS,
        || ServiceError::new(429, crate::tr!("error.common.concurrent_conflict")),
        async {
            let Some(pref) = state.user_pref_service.find_pref_model(user_id).await? else {
                return Ok(None);
            };
            if pref.tenant_id != tenant_id {
                return Ok(None);
            }
            let Some(sub) = extra_export_subscriptions(pref.extra.as_deref())
                .into_iter()
                .find(|s| s.id == sub_id)
            else {
                return Ok(None);
            };
            if sub.last_task_id != Some(task_id) || sub.last_notify_task_id == Some(task_id) {
                return Ok(None);
            }

            // b655：租户运行时门禁——停用/到期（含宽限期只读）租户不再外发站内信/邮件或
            // 租户 WebHook 事件，并把该任务记为已处理（failed/skipped），避免每分钟 sweep 重试。
            let blocked_reason = if tenant_id == 0 {
                None
            } else {
                match state
                    .tenant_service
                    .resolve_runtime_state_observed(
                        crate::common::tenant::TenantGateChannel::ExportNotify,
                        crate::common::tenant::TenantGateDecision::Skipped,
                        false,
                        tenant_id,
                    )
                    .await
                {
                    Ok(crate::common::tenant::TenantRuntimeState::Active) => None,
                    Ok(crate::common::tenant::TenantRuntimeState::Grace) => Some(
                        crate::common::i18n::pick(
                            "租户已到期（宽限期只读），未投递订阅通知",
                            "Tenant is in read-only grace period; subscription notification was not delivered",
                        )
                        .to_string(),
                    ),
                    Ok(crate::common::tenant::TenantRuntimeState::Disabled) => Some(
                        crate::common::i18n::pick(
                            "租户已停用或已到期，未投递订阅通知",
                            "Tenant is disabled or expired; subscription notification was not delivered",
                        )
                        .to_string(),
                    ),
                    Err(err) if err.code == 403 => Some(
                        crate::common::i18n::pick(
                            "租户已停用或已到期，未投递订阅通知",
                            "Tenant is disabled or expired; subscription notification was not delivered",
                        )
                        .to_string(),
                    ),
                    Err(err) => return Err(err),
                }
            };
            if let Some(reason) = blocked_reason {
                let configured = sub.notify_channels.len();
                let outcome = summarize_notify_outcome(configured, 0, 0, configured);
                let error = if configured > 0 {
                    Some(sanitize_failure_message(&reason))
                } else {
                    None
                };
                let updated = state
                    .user_pref_service
                    .record_export_subscription_notify(
                        user_id,
                        tenant_id,
                        sub_id,
                        ExportSubscriptionNotifyUpdate {
                            task_id,
                            status: outcome.to_string(),
                            error: error.clone(),
                            notified_at: now_ms(),
                        },
                    )
                    .await?;
                tracing::warn!(
                    "export_sub_notify: 租户受限跳过订阅通知 sub_id={} tenant_id={} task_id={} notify={} err={}",
                    sub_id,
                    tenant_id,
                    task_id,
                    outcome,
                    error.as_deref().unwrap_or("")
                );
                return Ok(updated);
            }

            let status = task.status.as_str();
            let (status_label, fallback_result) = match status {
                "success" => (
                    crate::common::i18n::pick("成功", "succeeded"),
                    crate::common::i18n::pick(
                        "导出文件已生成，请前往任务中心查看并下载。",
                        "The export file is ready; view and download it in Task Center.",
                    ),
                ),
                "cancelled" => (
                    crate::common::i18n::pick("已取消", "cancelled"),
                    crate::common::i18n::pick("任务已取消。", "The task was cancelled."),
                ),
                _ => (
                    crate::common::i18n::pick("失败", "failed"),
                    crate::common::i18n::pick("导出任务执行失败。", "The export task failed."),
                ),
            };
            let result_text = sanitize_result_text(task.result_msg.as_deref(), fallback_result);
            let module_code = sub.module.code();

            // 租户级 WebHook 事件：与个人渠道开关解耦（无匹配订阅即空操作）。
            let payload = serde_json::json!({
                "subscriptionId": sub.id,
                "subscriptionName": sub.name,
                "module": module_code,
                "taskId": task_id,
                "taskName": task.task_name,
                "status": status,
                "result": result_text,
                "ownerUserId": user_id,
                "tenantId": tenant_id,
            });
            crate::service::sys_web_hook_service::emit_event(
                state.as_ref(),
                export_subscription_event_key(status),
                payload,
                tenant_id,
            )
            .await;

            let mut sent = 0usize;
            let mut queued = 0usize;
            let mut failed = 0usize;
            let mut errors: Vec<String> = Vec::new();
            let configured = sub.notify_channels.len();
            if configured > 0 {
                let user_repo = SysUserRepository::new(state.db.clone());
                let active_user = user_repo
                    .find_active_by_user_id(user_id)
                    .await?
                    .filter(|u| u.tenant_id == tenant_id && u.status.as_deref() == Some("0"));
                if active_user.is_none() {
                    failed = configured;
                    errors.push(crate::common::i18n::pick(
                        "归属账号不可用（已停用/已删除或租户不符）",
                        "Owner account is unavailable (disabled/deleted or tenant mismatch)",
                    )
                    .to_string());
                } else {
                    let params = std::collections::HashMap::from([
                        ("sub_name".to_string(), sub.name.clone()),
                        ("task_id".to_string(), task_id.to_string()),
                        ("task_name".to_string(), task.task_name.clone()),
                        ("module".to_string(), module_code.to_string()),
                        ("status".to_string(), status.to_string()),
                        ("status_label".to_string(), status_label.to_string()),
                        ("result".to_string(), result_text.clone()),
                    ]);
                    for channel in &sub.notify_channels {
                        let to_addr = match channel.as_str() {
                            EXPORT_NOTIFY_CHANNEL_SITE => user_id.to_string(),
                            EXPORT_NOTIFY_CHANNEL_EMAIL => {
                                let email = active_user
                                    .as_ref()
                                    .and_then(|u| u.email.as_deref())
                                    .map(str::trim)
                                    .filter(|e| crate::common::contact::is_valid_email(e))
                                    .map(str::to_string);
                                match email {
                                    Some(addr) => addr,
                                    None => {
                                        failed += 1;
                                        errors.push(format!(
                                            "{}: {}",
                                            channel,
                                            crate::common::i18n::pick(
                                                "账号邮箱未配置或格式无效",
                                                "Account email is missing or invalid"
                                            )
                                        ));
                                        continue;
                                    }
                                }
                            }
                            _ => {
                                failed += 1;
                                errors.push(format!(
                                    "{}: {}",
                                    channel,
                                    crate::common::i18n::pick(
                                        "不支持的通知渠道",
                                        "Unsupported notification channel"
                                    )
                                ));
                                continue;
                            }
                        };
                        match send_subscription_notify_channel(state, channel, &to_addr, &params)
                            .await
                        {
                            Ok(log) => match log.status.as_deref() {
                                Some("0") => sent += 1,
                                Some("2") => {
                                    queued += 1;
                                    if let Some(err) = log.last_error.as_deref() {
                                        errors.push(format!(
                                            "{channel}: {}",
                                            sanitize_failure_message(err)
                                        ));
                                    }
                                }
                                _ => {
                                    failed += 1;
                                    errors.push(format!(
                                        "{channel}: {}",
                                        sanitize_failure_message(
                                            log.last_error.as_deref().unwrap_or("")
                                        )
                                    ));
                                }
                            },
                            Err(err) => {
                                failed += 1;
                                errors.push(format!(
                                    "{channel}: {}",
                                    sanitize_failure_message(&err.message)
                                ));
                            }
                        }
                    }
                }
            }
            let outcome = summarize_notify_outcome(configured, sent, queued, failed);
            let error = if errors.is_empty() {
                None
            } else {
                Some(sanitize_failure_message(&errors.join("; ")))
            };
            let updated = state
                .user_pref_service
                .record_export_subscription_notify(
                    user_id,
                    tenant_id,
                    sub_id,
                    ExportSubscriptionNotifyUpdate {
                        task_id,
                        status: outcome.to_string(),
                        error: error.clone(),
                        notified_at: now_ms(),
                    },
                )
                .await?;
            if outcome == "sent" || outcome == "skipped" || outcome == "queued" {
                tracing::info!(
                    "export_sub_notify: 订阅结果通知完成 sub_id={} user_id={} task_id={} status={} triggered={}",
                    sub_id,
                    user_id,
                    task_id,
                    task.status,
                    outcome
                );
            } else {
                tracing::warn!(
                    "export_sub_notify: 订阅结果通知异常 sub_id={} user_id={} task_id={} status={} notify={} err={}",
                    sub_id,
                    user_id,
                    task_id,
                    task.status,
                    outcome,
                    error.as_deref().unwrap_or("")
                );
            }
            Ok(updated)
        },
    )
    .await
}

/// 任务 worker 终态钩子（b643）：对所有把该任务作为 `lastTaskId` 的订阅投递结果通知。
///
/// 无匹配订阅（普通异步导出）时立即返回；任何通知异常只记日志，不影响任务终态。
pub async fn notify_export_task_terminal(state: &Arc<AppState>, task_id: i64) {
    let task = match state.task_service.get_task_by_id(task_id, None).await {
        Ok(task) => task,
        Err(err) => {
            tracing::debug!(
                task_id = task_id,
                code = err.code,
                "export_sub_notify: 任务查询跳过"
            );
            return;
        }
    };
    if !matches!(task.status.as_str(), "success" | "failed" | "cancelled") {
        return;
    }
    let rows = match state
        .user_pref_service
        .list_export_subscription_pref_rows()
        .await
    {
        Ok(rows) => rows,
        Err(err) => {
            tracing::warn!(
                task_id = task_id,
                error = %err.message,
                "export_sub_notify: 订阅偏好扫描失败（由调度补偿扫描兜底）"
            );
            return;
        }
    };
    for (user_id, tenant_id, extra) in rows {
        if task.tenant_id != tenant_id || task.operator_id != Some(user_id) {
            continue;
        }
        for sub in extra_export_subscriptions(extra.as_deref()) {
            if sub.last_task_id != Some(task_id) || sub.last_notify_task_id == Some(task_id) {
                continue;
            }
            match notify_one_subscription(state, user_id, tenant_id, &sub.id, &task).await {
                Ok(_) => {}
                Err(err) if err.code == 429 => {
                    tracing::debug!(
                        task_id = task_id,
                        sub_id = sub.id,
                        "export_sub_notify: 另一路正在通知，跳过"
                    );
                }
                Err(err) => {
                    tracing::warn!(
                        task_id = task_id,
                        sub_id = sub.id,
                        code = err.code,
                        error = %sanitize_failure_message(&err.message),
                        "export_sub_notify: 任务终态通知失败（由调度补偿扫描重试）"
                    );
                }
            }
        }
    }
}

/// 调度补偿扫描（b643）：每分钟由 `export_sub_due` 调用，补齐 worker 未能通知的终态任务。
async fn sweep_export_subscription_notifications(state: &Arc<AppState>, limit: usize) -> u64 {
    let rows = match state
        .user_pref_service
        .list_export_subscription_pref_rows()
        .await
    {
        Ok(rows) => rows,
        Err(err) => {
            tracing::warn!(
                error = %err.message,
                "export_sub_notify: 补偿扫描读取订阅失败"
            );
            return 0;
        }
    };
    let mut processed = 0u64;
    'outer: for (user_id, tenant_id, extra) in rows {
        for sub in extra_export_subscriptions(extra.as_deref()) {
            let Some(task_id) = sub.last_task_id else {
                continue;
            };
            if sub.last_notify_task_id == Some(task_id) {
                continue;
            }
            if processed as usize >= limit {
                tracing::warn!(
                    "export_sub_notify: 单轮补偿达到上限 {} 条，剩余留待下一分钟继续",
                    limit
                );
                break 'outer;
            }
            let task = match state.task_service.get_task_by_id(task_id, None).await {
                Ok(task) => task,
                Err(err) if err.code == 404 => {
                    let _ = state
                        .user_pref_service
                        .record_export_subscription_notify(
                            user_id,
                            tenant_id,
                            &sub.id,
                            ExportSubscriptionNotifyUpdate {
                                task_id,
                                status: "skipped".to_string(),
                                error: Some(
                                    crate::common::i18n::pick(
                                        "任务已不存在或已删除",
                                        "Task no longer exists or was deleted",
                                    )
                                    .to_string(),
                                ),
                                notified_at: now_ms(),
                            },
                        )
                        .await;
                    processed += 1;
                    continue;
                }
                Err(err) => {
                    tracing::warn!(
                        task_id = task_id,
                        sub_id = sub.id,
                        code = err.code,
                        "export_sub_notify: 补偿扫描读取任务失败"
                    );
                    continue;
                }
            };
            if !matches!(task.status.as_str(), "success" | "failed" | "cancelled") {
                continue;
            }
            if task.tenant_id != tenant_id || task.operator_id != Some(user_id) {
                continue;
            }
            match notify_one_subscription(state, user_id, tenant_id, &sub.id, &task).await {
                Ok(Some(_)) => processed += 1,
                Ok(None) => {}
                Err(err) if err.code == 429 => {
                    tracing::debug!(
                        task_id = task_id,
                        sub_id = sub.id,
                        "export_sub_notify: 补偿扫描撞闸，下一轮继续"
                    );
                }
                Err(err) => {
                    processed += 1;
                    tracing::warn!(
                        task_id = task_id,
                        sub_id = sub.id,
                        code = err.code,
                        error = %sanitize_failure_message(&err.message),
                        "export_sub_notify: 补偿通知失败"
                    );
                }
            }
        }
    }
    processed
}

/// 调度器每分钟调用：扫描到期启用订阅并触发异步导出任务，返回本轮成功触发的订阅数。
pub async fn run_due_subscriptions(state: &Arc<AppState>) -> Result<u64, ServiceError> {
    let rows = state
        .user_pref_service
        .list_export_subscription_pref_rows()
        .await?;
    let now = Utc::now();
    let tz = crate::common::cron_compat::parse_timezone(&state.config.scheduler.timezone);
    let mut triggered = 0u64;
    'outer: for (user_id, tenant_id, extra) in rows {
        for sub in extra_export_subscriptions(extra.as_deref()) {
            if !sub.enabled {
                continue;
            }
            match cron_is_due(&sub.cron, sub.last_run_at, sub.updated_at, now, tz) {
                Ok(true) => {
                    if triggered as usize >= MAX_DUE_PER_ROUND {
                        tracing::warn!(
                            "export_sub_due: 单轮达到上限 {} 条，剩余到期订阅留待下一分钟继续",
                            MAX_DUE_PER_ROUND
                        );
                        break 'outer;
                    }
                    match run_subscription_for_user(
                        state,
                        user_id,
                        tenant_id,
                        &sub.id,
                        RunMode::Scheduled { now },
                    )
                    .await
                    {
                        Ok(Some(vo)) => {
                            triggered += 1;
                            tracing::info!(
                                "export_sub_due: 订阅触发成功 sub_id={} user_id={} task_id={}",
                                sub.id,
                                user_id,
                                vo.task_id
                            );
                        }
                        Ok(None) => {
                            // 拿到写闸后重读发现已停用/已不再到期：正常跳过，不告警。
                        }
                        Err(e) if e.code == 429 => {
                            // 与手动「立即运行」撞闸：本轮跳过，下一轮仍到期会继续。
                            tracing::info!(
                                "export_sub_due: 订阅正被另一路触发 sub_id={} user_id={}",
                                sub.id,
                                user_id
                            );
                        }
                        Err(e) if e.code == 404 => {
                            // 扫描后被删除：正常跳过。
                            tracing::info!(
                                "export_sub_due: 订阅已不存在 sub_id={} user_id={}",
                                sub.id,
                                user_id
                            );
                        }
                        Err(e) => {
                            tracing::warn!(
                                "export_sub_due: 订阅触发失败 sub_id={} user_id={} code={} err={}",
                                sub.id,
                                user_id,
                                e.code,
                                crate::common::redact::fold_abs_paths(&e.message)
                            );
                        }
                    }
                }
                Ok(false) => {}
                Err(e) => {
                    tracing::warn!(
                        "export_sub_due: 订阅 cron 或时间戳非法已跳过 sub_id={} user_id={}: {}",
                        sub.id,
                        user_id,
                        e
                    );
                }
            }
        }
    }
    // b643：同一轮顺带补偿扫描终态任务结果通知（与订阅触发互不依赖）。
    let notified = sweep_export_subscription_notifications(state, MAX_NOTIFY_PER_ROUND).await;
    if notified > 0 {
        tracing::info!("export_sub_due: 本轮补偿处理订阅结果通知 {} 条", notified);
    }
    Ok(triggered)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use serde_json::json;

    fn ts(y: i32, mo: u32, d: u32, h: u32, mi: u32) -> chrono::DateTime<Utc> {
        Utc.with_ymd_and_hms(y, mo, d, h, mi, 0).unwrap()
    }

    #[test]
    fn cron_is_due_waits_for_next_occurrence_after_anchor() {
        let tz = chrono_tz::UTC;
        let created = ts(2026, 12, 19, 10, 0);
        // 每天 9:00：10:00 创建，当天 9:00 已过 ⇒ 下一次是次日 9:00
        assert!(
            !cron_is_due(
                "0 0 9 * * *",
                None,
                created.timestamp_millis(),
                ts(2026, 12, 20, 8, 59),
                tz
            )
            .unwrap()
        );
        assert!(
            cron_is_due(
                "0 0 9 * * *",
                None,
                created.timestamp_millis(),
                ts(2026, 12, 20, 9, 0),
                tz
            )
            .unwrap()
        );
    }

    #[test]
    fn cron_is_due_respects_scheduler_timezone() {
        let tz: chrono_tz::Tz = "Asia/Shanghai".parse().unwrap();
        // 上海 09:00 = UTC 01:00；UTC 00:59（上海 08:59）未到期，UTC 01:01（上海 09:01）到期
        let anchor = ts(2026, 12, 18, 2, 0); // 上海 10:00
        assert!(
            !cron_is_due(
                "0 0 9 * * *",
                None,
                anchor.timestamp_millis(),
                ts(2026, 12, 19, 0, 59),
                tz
            )
            .unwrap()
        );
        assert!(
            cron_is_due(
                "0 0 9 * * *",
                None,
                anchor.timestamp_millis(),
                ts(2026, 12, 19, 1, 1),
                tz
            )
            .unwrap()
        );
    }

    #[test]
    fn cron_is_due_uses_last_run_when_present() {
        let tz = chrono_tz::UTC;
        let last = ts(2026, 12, 19, 9, 0);
        assert!(
            !cron_is_due(
                "0 0 9 * * *",
                Some(last.timestamp_millis()),
                last.timestamp_millis(),
                ts(2026, 12, 19, 23, 0),
                tz
            )
            .unwrap()
        );
        assert!(
            cron_is_due(
                "0 0 9 * * *",
                Some(last.timestamp_millis()),
                last.timestamp_millis(),
                ts(2026, 12, 20, 9, 0),
                tz
            )
            .unwrap()
        );
    }

    #[test]
    fn cron_is_due_rejects_invalid_cron() {
        assert!(
            cron_is_due(
                "not a cron",
                None,
                0,
                ts(2026, 12, 19, 9, 0),
                chrono_tz::UTC
            )
            .is_err()
        );
    }

    #[test]
    fn name_and_cron_validation_trims_and_rejects_bad_values() {
        assert_eq!(validate_preset_name("  用户导出  ").unwrap(), "用户导出");
        assert!(validate_preset_name("   ").is_err());
        assert!(validate_preset_name(&"a".repeat(31)).is_err());
        assert!(validate_preset_name("bad\nname").is_err());
        assert_eq!(validate_cron_expr(" 0 0 9 * * * ").unwrap(), "0 0 9 * * *");
        assert!(validate_cron_expr("").is_err());
        assert!(validate_cron_expr("bogus").is_err());
    }

    #[test]
    fn extra_roundtrip_preserves_unknown_keys_and_skips_corrupt_entries() {
        let template = ExportTemplate {
            id: "et_1".into(),
            name: "日志模板".into(),
            module: AsyncExportModule::OperLog,
            filters: json!({"status": "0"}),
            fields: Some(vec!["operId".into(), "title".into()]),
            created_at: 1,
            updated_at: 2,
            shared: false,
            share_scope: FilterSchemeShareScope::Tenant,
            include_sub_depts: false,
            shared_user_ids: Vec::new(),
            shared_role_ids: Vec::new(),
            owner_name: None,
            owner_user_id: None,
        };
        let base = r#"{"tourSeenVersion":"1","future":{"x":1}}"#;
        let written =
            extra_with_export_templates(Some(base), std::slice::from_ref(&template)).unwrap();
        let obj: Value = serde_json::from_str(written.as_deref().unwrap()).unwrap();
        assert_eq!(obj["tourSeenVersion"], "1");
        assert_eq!(obj["future"]["x"], 1);
        assert_eq!(
            extra_export_templates(Some(&written.unwrap())),
            vec![template]
        );

        let corrupt = r#"{"exportTemplates":[{"id":"bad","name":123},{"id":"et_2","name":"ok","module":"user","filters":{},"fields":null,"createdAt":1,"updatedAt":2}]}"#;
        let list = extra_export_templates(Some(corrupt));
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, "et_2");

        let cleared = extra_with_export_templates(Some(base), &[])
            .unwrap()
            .unwrap();
        assert!(!cleared.contains("exportTemplates"));
        assert!(cleared.contains("tourSeenVersion"));
    }

    #[test]
    fn extra_subscriptions_roundtrip_and_clear() {
        let sub = ExportSubscription {
            id: "es_1".into(),
            name: "每日用户".into(),
            module: AsyncExportModule::User,
            filters: json!({"status": "0"}),
            fields: None,
            cron: "0 0 9 * * *".into(),
            enabled: true,
            created_at: 1,
            updated_at: 2,
            last_run_at: None,
            last_task_id: None,
            last_status: None,
            last_error: None,
            notify_channels: vec!["site".into(), "email".into()],
            last_notify_task_id: Some(9),
            last_notify_status: Some("sent".into()),
            last_notify_error: None,
            last_notify_at: Some(3),
            shared: false,
            share_scope: FilterSchemeShareScope::Tenant,
            include_sub_depts: false,
            shared_user_ids: Vec::new(),
            shared_role_ids: Vec::new(),
            owner_name: None,
            owner_user_id: None,
        };
        let written = extra_with_export_subscriptions(None, std::slice::from_ref(&sub)).unwrap();
        assert_eq!(extra_export_subscriptions(written.as_deref()), vec![sub]);
        assert_eq!(
            extra_with_export_subscriptions(written.as_deref(), &[]).unwrap(),
            None
        );
    }

    #[test]
    fn legacy_subscription_json_missing_notify_fields_defaults() {
        // b642 写入的存量 JSON（无 notifyChannels / lastNotify*）必须仍可解析，不能静默丢订阅。
        let legacy = r#"{"id":"es_legacy","name":"旧订阅","module":"user","filters":{},"fields":null,"cron":"0 0 9 * * *","enabled":true,"createdAt":1,"updatedAt":2,"lastRunAt":null,"lastTaskId":10,"lastStatus":"submitted","lastError":null}"#;
        let parsed =
            extra_export_subscriptions(Some(&format!(r#"{{"exportSubscriptions":[{legacy}]}}"#)));
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].id, "es_legacy");
        assert!(parsed[0].notify_channels.is_empty());
        assert_eq!(parsed[0].last_notify_task_id, None);
        assert_eq!(parsed[0].last_notify_status, None);
        assert_eq!(parsed[0].last_notify_error, None);
        assert_eq!(parsed[0].last_notify_at, None);
        // b644：旧数据没有共享字段 → 默认私有、范围 tenant，不改变可见性。
        assert!(!parsed[0].shared);
        assert_eq!(parsed[0].share_scope, FilterSchemeShareScope::Tenant);
        assert!(parsed[0].shared_user_ids.is_empty());
        assert!(parsed[0].owner_name.is_none());
        assert!(parsed[0].owner_user_id.is_none());
    }

    #[test]
    fn b644_share_scope_unknown_and_missing_fall_back_to_tenant() {
        let template = |scope: Option<&str>| {
            let scope_part = scope
                .map(|s| format!(r#","shareScope":"{s}""#))
                .unwrap_or_default();
            format!(
                r#"{{"id":"et_s","name":"共享模板","module":"user","filters":{{}},"fields":null,"createdAt":1,"updatedAt":2,"shared":true{scope_part}}}"#
            )
        };
        // 缺字段 / 未知值 / 非字符串都回退 Tenant；共享标记保留
        for raw in [
            template(None),
            template(Some("bogus")),
            template(Some("TENANT")),
        ] {
            let list = extra_export_templates(Some(&format!(r#"{{"exportTemplates":[{raw}]}}"#)));
            assert_eq!(list.len(), 1, "脏范围不得拖垮模板: {raw}");
            assert!(list[0].shared);
            assert_eq!(list[0].share_scope, FilterSchemeShareScope::Tenant);
        }
        let parsed = extra_export_templates(Some(
            r#"{"exportTemplates":[{"id":"et_d","name":"部门","module":"user","filters":{},"fields":null,"createdAt":1,"updatedAt":2,"shared":true,"shareScope":"department","includeSubDepts":true,"sharedUserIds":[7,7,8],"sharedRoleIds":[3]}]}"#,
        ));
        assert_eq!(parsed[0].share_scope, FilterSchemeShareScope::Department);
        assert!(parsed[0].include_sub_depts);
        assert_eq!(parsed[0].shared_user_ids, vec![7, 7, 8]);
        assert_eq!(parsed[0].shared_role_ids, vec![3]);
    }

    #[test]
    fn notify_channels_normalize_canonical_order_and_reject_unknown() {
        assert_eq!(
            normalize_notify_channels(&[
                " Email ".to_string(),
                "site".to_string(),
                "email".to_string()
            ])
            .unwrap(),
            vec!["site".to_string(), "email".to_string()]
        );
        assert_eq!(
            normalize_notify_channels(&[]).unwrap(),
            Vec::<String>::new()
        );
        assert!(normalize_notify_channels(&["sms".to_string()]).is_err());
        assert!(normalize_notify_channels(&["".to_string()]).is_err());
    }

    #[test]
    fn notify_outcome_and_event_key_are_stable() {
        assert_eq!(summarize_notify_outcome(0, 0, 0, 0), "skipped");
        assert_eq!(summarize_notify_outcome(2, 2, 0, 0), "sent");
        assert_eq!(summarize_notify_outcome(2, 1, 1, 0), "partial");
        assert_eq!(summarize_notify_outcome(1, 0, 1, 0), "queued");
        assert_eq!(summarize_notify_outcome(1, 0, 0, 1), "failed");
        assert_eq!(
            export_subscription_event_key("success"),
            "export.subscription.completed"
        );
        assert_eq!(
            export_subscription_event_key("failed"),
            "export.subscription.failed"
        );
        assert_eq!(
            export_subscription_event_key("cancelled"),
            "export.subscription.failed"
        );
    }

    fn sample_template(id: &str, module: AsyncExportModule) -> ExportTemplate {
        ExportTemplate {
            id: id.to_string(),
            name: format!("模板-{id}"),
            module,
            filters: json!({}),
            fields: None,
            created_at: 1,
            updated_at: 2,
            shared: true,
            share_scope: FilterSchemeShareScope::Tenant,
            include_sub_depts: false,
            shared_user_ids: Vec::new(),
            shared_role_ids: Vec::new(),
            owner_name: Some("alice".to_string()),
            owner_user_id: Some(7),
        }
    }

    fn sample_subscription(id: &str, module: AsyncExportModule) -> ExportSubscription {
        ExportSubscription {
            id: id.to_string(),
            name: format!("订阅-{id}"),
            module,
            filters: json!({}),
            fields: None,
            cron: "0 0 9 * * *".to_string(),
            enabled: true,
            created_at: 1,
            updated_at: 2,
            last_run_at: None,
            last_task_id: None,
            last_status: None,
            last_error: None,
            notify_channels: Vec::new(),
            last_notify_task_id: None,
            last_notify_status: None,
            last_notify_error: None,
            last_notify_at: None,
            shared: true,
            share_scope: FilterSchemeShareScope::Tenant,
            include_sub_depts: false,
            shared_user_ids: Vec::new(),
            shared_role_ids: Vec::new(),
            owner_name: Some("alice".to_string()),
            owner_user_id: Some(7),
        }
    }

    #[test]
    fn b654_shared_export_templates_filtered_by_effective_module_permission() {
        let items = vec![
            sample_template("et_oper", AsyncExportModule::OperLog),
            sample_template("et_user", AsyncExportModule::User),
        ];
        // 无导出权限：共享入口不得下发（否则“立即导出/复制为我的”必 403）。
        assert!(filter_shared_templates_by_permission(None, &[], items.clone()).is_empty());
        // 仅具操作日志导出权限：只保留 operlog 模板。
        let got = filter_shared_templates_by_permission(
            None,
            &["monitor:operlog:export".to_string()],
            items.clone(),
        );
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].id, "et_oper");
        // 非 PAT 超管短路：全部可见。
        let all =
            filter_shared_templates_by_permission(None, &["*:*:*".to_string()], items.clone());
        assert_eq!(all.len(), 2);
        // PAT 仍需用户权限与 scope 同时覆盖：monitor:* 只能看操作日志模板。
        let pat_scopes = vec!["monitor:*".to_string()];
        let pat =
            filter_shared_templates_by_permission(Some(&pat_scopes), &["*:*:*".to_string()], items);
        assert_eq!(pat.len(), 1);
        assert_eq!(pat[0].id, "et_oper");
    }

    #[test]
    fn b654_shared_export_subscriptions_filtered_by_effective_module_permission() {
        let items = vec![
            sample_subscription("es_login", AsyncExportModule::Logininfor),
            sample_subscription("es_user", AsyncExportModule::User),
        ];
        assert!(filter_shared_subscriptions_by_permission(None, &[], items.clone()).is_empty());
        let got = filter_shared_subscriptions_by_permission(
            None,
            &["system:user:export".to_string()],
            items.clone(),
        );
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].id, "es_user");
        let all =
            filter_shared_subscriptions_by_permission(None, &["*:*:*".to_string()], items.clone());
        assert_eq!(all.len(), 2);
        let pat_scopes = vec!["system:user:*".to_string()];
        let pat = filter_shared_subscriptions_by_permission(
            Some(&pat_scopes),
            &["*:*:*".to_string()],
            items,
        );
        assert_eq!(pat.len(), 1);
        assert_eq!(pat[0].id, "es_user");
    }
}
