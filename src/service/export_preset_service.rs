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

use std::sync::Arc;

use chrono::{TimeZone, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;

use crate::common::error::{AppError, ServiceError};
use crate::middleware::Operator;
use crate::repository::sys_user::SysUserRepository;
use crate::service::async_export_service::AsyncExportModule;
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
}

/// 手动「立即运行」结果（返回新任务 ID 与更新后的订阅状态）。
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ExportSubscriptionRunVo {
    pub task_id: i64,
    pub subscription: ExportSubscription,
}

/// 已通过名称/定义校验的模板草稿（供 `SysUserPrefService` 落 extra 用）。
#[derive(Debug, Clone)]
pub struct ValidatedExportTemplate {
    pub id: Option<String>,
    pub name: String,
    pub module: AsyncExportModule,
    pub filters: Value,
    pub fields: Option<Vec<String>>,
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
}

/// 一次订阅触发后需要回写的运行态字段。
#[derive(Debug, Clone)]
pub struct ExportSubscriptionRunUpdate {
    pub last_run_at: i64,
    pub last_task_id: Option<i64>,
    pub last_status: String,
    pub last_error: Option<String>,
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

/// 保存导出模板（按模块权限校验 + 字段白名单/筛选 DTO 校验 + 写闸合并写入 extra）。
pub async fn save_export_template(
    state: &Arc<AppState>,
    operator: &Operator,
    dto: ExportTemplateSaveDto,
) -> Result<Vec<ExportTemplate>, ServiceError> {
    let user_id = operator.user_id_i64().map_err(service_err)?;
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
            ValidatedExportTemplate {
                id,
                name,
                module: dto.module,
                filters,
                fields,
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
        .delete_export_template(user_id, operator.tenant_id(), &template_id)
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

/// 保存导出定时订阅（cron/定义/权限校验 + 写闸合并写入 extra）。
pub async fn save_export_subscription(
    state: &Arc<AppState>,
    operator: &Operator,
    dto: ExportSubscriptionSaveDto,
) -> Result<Vec<ExportSubscription>, ServiceError> {
    let user_id = operator.user_id_i64().map_err(service_err)?;
    let name = validate_preset_name(&dto.name)?;
    let id = match dto.id.as_deref() {
        Some(raw) => Some(validate_preset_id(raw)?),
        None => None,
    };
    let cron = validate_cron_expr(&dto.cron)?;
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
            ValidatedExportSubscription {
                id,
                name,
                module: dto.module,
                filters,
                fields,
                cron,
                enabled: dto.enabled,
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
        .delete_export_subscription(user_id, operator.tenant_id(), &sub_id)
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
        };
        let written = extra_with_export_subscriptions(None, std::slice::from_ref(&sub)).unwrap();
        assert_eq!(extra_export_subscriptions(written.as_deref()), vec![sub]);
        assert_eq!(
            extra_with_export_subscriptions(written.as_deref(), &[]).unwrap(),
            None
        );
    }
}
