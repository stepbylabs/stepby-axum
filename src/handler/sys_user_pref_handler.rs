//! 用户消息偏好 / 免打扰 / 列表筛选方案 Handler（Axum 原生实现）
//!
//! 接口路径（受保护，仅需登录即可，操作对象恒为当前登录用户，无需 RBAC）：
//! - GET    /system/profile/pref                        查询当前用户消息偏好
//! - PUT    /system/profile/pref                        更新当前用户消息偏好 / 免打扰
//! - GET    /system/profile/filter-schemes              查询当前用户已保存筛选方案
//! - POST   /system/profile/filter-schemes              保存 / 覆盖筛选方案
//! - GET    /system/profile/filter-schemes/share-options 自定义共享目标候选（用户/角色）
//! - POST   /system/profile/filter-schemes/transfer     把本人筛选方案所有权转移给同租户用户
//! - DELETE /system/profile/filter-schemes/{schemeId}   删除筛选方案

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};

use crate::common::{AjaxResult, AppError};
use crate::middleware::Operator;
use crate::service::export_preset_service::{
    ExportSubscription, ExportSubscriptionRunVo, ExportSubscriptionSaveDto, ExportTemplate,
    ExportTemplateSaveDto,
};
use crate::service::sys_user_pref_service::{
    AiFavorite, AiFavoriteSaveDto, FilterSchemeSaveDto, FilterSchemeShareOptionsVo,
    FilterSchemeTransferDto, ImportTemplatePrefUpdateDto, ImportTemplatePrefsVo, PrefUpdateDto,
    PrefVo, SavedFilterScheme, SharedFilterSchemeQuery,
};
use crate::state::AppState;

/// GET /system/profile/pref — 查询当前用户消息偏好
#[utoipa::path(
    get,
    path = "/system/profile/pref",
    responses(
        (status = 200, description = "当前用户消息偏好", body = AjaxResult<PrefVo>),
        (status = 401, description = "未授权"),
    ),
    tag = "system-user"
)]
pub async fn get_pref(
    State(state): State<Arc<AppState>>,
    operator: Operator,
) -> Result<AjaxResult<PrefVo>, AppError> {
    let user_id = operator.user_id_i64()?;
    let vo = state.user_pref_service.get(user_id).await?;
    Ok(AjaxResult::success(vo))
}

/// PUT /system/profile/pref — 更新当前用户消息偏好 / 免打扰
#[utoipa::path(
    put,
    path = "/system/profile/pref",
    request_body = PrefUpdateDto,
    responses(
        (status = 200, description = "更新后的消息偏好", body = AjaxResult<PrefVo>),
        (status = 400, description = "参数错误（取值非 '0'/'1' 或时间格式非法）"),
        (status = 401, description = "未授权"),
    ),
    tag = "system-user"
)]
pub async fn update_pref(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Json(dto): Json<PrefUpdateDto>,
) -> Result<AjaxResult<PrefVo>, AppError> {
    let user_id = operator.user_id_i64()?;
    let vo = state
        .user_pref_service
        .update(user_id, operator.tenant_id(), dto)
        .await?;
    Ok(AjaxResult::success(vo))
}

/// GET /system/profile/filter-schemes — 查询当前用户已保存的列表筛选方案
#[utoipa::path(
    get,
    path = "/system/profile/filter-schemes",
    responses(
        (status = 200, description = "当前用户筛选方案列表", body = AjaxResult<Vec<SavedFilterScheme>>),
        (status = 401, description = "未授权"),
    ),
    tag = "system-user"
)]
pub async fn list_filter_schemes(
    State(state): State<Arc<AppState>>,
    operator: Operator,
) -> Result<AjaxResult<Vec<SavedFilterScheme>>, AppError> {
    let user_id = operator.user_id_i64()?;
    let list = state.user_pref_service.list_filter_schemes(user_id).await?;
    Ok(AjaxResult::success(list))
}

/// GET /system/profile/filter-schemes/shared — 查询同租户其他成员共享的列表筛选方案
#[utoipa::path(
    get,
    path = "/system/profile/filter-schemes/shared",
    params(
        ("pageKey" = String, Query, description = "页面路由 path，例如 /system/user")
    ),
    responses(
        (status = 200, description = "当前页面团队共享筛选方案列表", body = AjaxResult<Vec<SavedFilterScheme>>),
        (status = 400, description = "页面标识非法"),
        (status = 401, description = "未授权"),
    ),
    tag = "system-user"
)]
pub async fn list_shared_filter_schemes(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Query(query): Query<SharedFilterSchemeQuery>,
) -> Result<AjaxResult<Vec<SavedFilterScheme>>, AppError> {
    let user_id = operator.user_id_i64()?;
    let list = state
        .user_pref_service
        .list_shared_filter_schemes(user_id, operator.tenant_id(), &query.page_key)
        .await?;
    Ok(AjaxResult::success(list))
}

/// POST /system/profile/filter-schemes — 保存 / 覆盖当前用户筛选方案
#[utoipa::path(
    post,
    path = "/system/profile/filter-schemes",
    request_body = FilterSchemeSaveDto,
    responses(
        (status = 200, description = "保存后当前用户筛选方案列表", body = AjaxResult<Vec<SavedFilterScheme>>),
        (status = 400, description = "参数错误（名称/页面标识/条件不合法或超出上限）"),
        (status = 401, description = "未授权"),
        (status = 404, description = "按 id 更新时方案不存在"),
        (status = 429, description = "并发写入冲突，可重试"),
    ),
    tag = "system-user"
)]
pub async fn save_filter_scheme(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Json(dto): Json<FilterSchemeSaveDto>,
) -> Result<AjaxResult<Vec<SavedFilterScheme>>, AppError> {
    let user_id = operator.user_id_i64()?;
    let list = state
        .user_pref_service
        .save_filter_scheme(user_id, operator.tenant_id(), operator.username(), dto)
        .await?;
    Ok(AjaxResult::success(list))
}

/// GET /system/profile/filter-schemes/share-options — 查询自定义共享目标候选（同租户启用用户/角色）
#[utoipa::path(
    get,
    path = "/system/profile/filter-schemes/share-options",
    responses(
        (status = 200, description = "当前租户可共享的用户与角色候选（用户侧排除当前登录人）", body = AjaxResult<FilterSchemeShareOptionsVo>),
        (status = 401, description = "未授权"),
    ),
    tag = "system-user"
)]
pub async fn list_filter_scheme_share_options(
    State(state): State<Arc<AppState>>,
    operator: Operator,
) -> Result<AjaxResult<FilterSchemeShareOptionsVo>, AppError> {
    let user_id = operator.user_id_i64()?;
    let vo = state
        .user_pref_service
        .list_filter_scheme_share_options(user_id, operator.tenant_id())
        .await?;
    Ok(AjaxResult::success(vo))
}

/// POST /system/profile/filter-schemes/transfer — 将本人一条筛选方案所有权转移给同租户启用用户
#[utoipa::path(
    post,
    path = "/system/profile/filter-schemes/transfer",
    request_body = FilterSchemeTransferDto,
    responses(
        (status = 200, description = "转移后当前用户筛选方案列表", body = AjaxResult<Vec<SavedFilterScheme>>),
        (status = 400, description = "参数非法/目标用户不可用/目标容量或共享态不兼容"),
        (status = 401, description = "未授权"),
        (status = 404, description = "筛选方案不存在"),
        (status = 409, description = "目标用户已存在同名筛选方案"),
        (status = 429, description = "并发写入冲突，可重试"),
    ),
    tag = "system-user"
)]
pub async fn transfer_filter_scheme(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Json(dto): Json<FilterSchemeTransferDto>,
) -> Result<AjaxResult<Vec<SavedFilterScheme>>, AppError> {
    let user_id = operator.user_id_i64()?;
    let list = state
        .user_pref_service
        .transfer_filter_scheme(user_id, operator.tenant_id(), operator.username(), dto)
        .await?;
    Ok(AjaxResult::success(list))
}

/// DELETE /system/profile/filter-schemes/{schemeId} — 删除当前用户筛选方案
#[utoipa::path(
    delete,
    path = "/system/profile/filter-schemes/{schemeId}",
    params(
        ("schemeId" = String, Path, description = "筛选方案 ID")
    ),
    responses(
        (status = 200, description = "删除后当前用户筛选方案列表", body = AjaxResult<Vec<SavedFilterScheme>>),
        (status = 400, description = "方案标识非法"),
        (status = 401, description = "未授权"),
        (status = 404, description = "筛选方案不存在"),
        (status = 429, description = "并发写入冲突，可重试"),
    ),
    tag = "system-user"
)]
pub async fn delete_filter_scheme(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(scheme_id): Path<String>,
) -> Result<AjaxResult<Vec<SavedFilterScheme>>, AppError> {
    let user_id = operator.user_id_i64()?;
    let list = state
        .user_pref_service
        .delete_filter_scheme(
            user_id,
            operator.tenant_id(),
            operator.username(),
            &scheme_id,
        )
        .await?;
    Ok(AjaxResult::success(list))
}

/// GET /system/profile/import-template-prefs — 查询当前用户各导入模块的模板字段偏好（b641）
#[utoipa::path(
    get,
    path = "/system/profile/import-template-prefs",
    responses(
        (status = 200, description = "当前用户导入模板字段偏好", body = AjaxResult<ImportTemplatePrefsVo>),
        (status = 401, description = "未授权"),
    ),
    tag = "system-user"
)]
pub async fn get_import_template_prefs(
    State(state): State<Arc<AppState>>,
    operator: Operator,
) -> Result<AjaxResult<ImportTemplatePrefsVo>, AppError> {
    let user_id = operator.user_id_i64()?;
    let vo = state
        .user_pref_service
        .get_import_template_prefs(user_id)
        .await?;
    Ok(AjaxResult::success(vo))
}

/// PUT /system/profile/import-template-prefs/{module} — 保存/清除当前用户某模块模板字段偏好（b641）
#[utoipa::path(
    put,
    path = "/system/profile/import-template-prefs/{module}",
    params(("module" = String, Path, description = "导入模块代码（user/post/dict_type/dict_data/dept/role/config）")),
    request_body = ImportTemplatePrefUpdateDto,
    responses(
        (status = 200, description = "保存后的导入模板字段偏好", body = AjaxResult<ImportTemplatePrefsVo>),
        (status = 400, description = "模块不支持/未知字段/缺少必填列"),
        (status = 401, description = "未授权"),
        (status = 429, description = "并发写入冲突，可重试"),
    ),
    tag = "system-user"
)]
pub async fn save_import_template_pref(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(module_code): Path<String>,
    Json(dto): Json<ImportTemplatePrefUpdateDto>,
) -> Result<AjaxResult<ImportTemplatePrefsVo>, AppError> {
    let user_id = operator.user_id_i64()?;
    let vo = state
        .user_pref_service
        .save_import_template_pref(user_id, operator.tenant_id(), &module_code, dto.fields)
        .await?;
    Ok(AjaxResult::success(vo))
}

/// GET /system/profile/export-templates — 查询当前用户导出模板（b642）
#[utoipa::path(
    get,
    path = "/system/profile/export-templates",
    responses(
        (status = 200, description = "当前用户导出模板列表", body = AjaxResult<Vec<ExportTemplate>>),
        (status = 401, description = "未授权"),
    ),
    tag = "system-user"
)]
pub async fn list_export_templates(
    State(state): State<Arc<AppState>>,
    operator: Operator,
) -> Result<AjaxResult<Vec<ExportTemplate>>, AppError> {
    let list =
        crate::service::export_preset_service::list_export_templates(&state, &operator).await?;
    Ok(AjaxResult::success(list))
}

/// GET /system/profile/export-templates/shared — 查询同租户其他成员共享的导出模板（b644）
#[utoipa::path(
    get,
    path = "/system/profile/export-templates/shared",
    responses(
        (status = 200, description = "共享导出模板列表", body = AjaxResult<Vec<ExportTemplate>>),
        (status = 401, description = "未授权"),
    ),
    tag = "system-user"
)]
pub async fn list_shared_export_templates(
    State(state): State<Arc<AppState>>,
    operator: Operator,
) -> Result<AjaxResult<Vec<ExportTemplate>>, AppError> {
    let list =
        crate::service::export_preset_service::list_shared_export_templates(&state, &operator)
            .await?;
    Ok(AjaxResult::success(list))
}

/// GET /system/profile/export-presets/share-options — 查询导出预设自定义共享候选用户/角色（b644）
#[utoipa::path(
    get,
    path = "/system/profile/export-presets/share-options",
    responses(
        (status = 200, description = "自定义共享目标候选（同租户启用用户/角色）", body = AjaxResult<crate::service::sys_user_pref_service::FilterSchemeShareOptionsVo>),
        (status = 401, description = "未授权"),
    ),
    tag = "system-user"
)]
pub async fn list_export_preset_share_options(
    State(state): State<Arc<AppState>>,
    operator: Operator,
) -> Result<AjaxResult<crate::service::sys_user_pref_service::FilterSchemeShareOptionsVo>, AppError>
{
    let vo =
        crate::service::export_preset_service::list_export_preset_share_options(&state, &operator)
            .await?;
    Ok(AjaxResult::success(vo))
}

/// POST /system/profile/export-templates — 保存/覆盖当前用户导出模板（b642）
#[utoipa::path(
    post,
    path = "/system/profile/export-templates",
    request_body = ExportTemplateSaveDto,
    responses(
        (status = 200, description = "保存后的导出模板列表", body = AjaxResult<Vec<ExportTemplate>>),
        (status = 400, description = "名称/定义/数量非法或缺少对应模块导出权限"),
        (status = 401, description = "未授权"),
        (status = 404, description = "指定 id 的模板不存在"),
        (status = 429, description = "并发写入冲突，可重试"),
    ),
    tag = "system-user"
)]
pub async fn save_export_template(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Json(dto): Json<ExportTemplateSaveDto>,
) -> Result<AjaxResult<Vec<ExportTemplate>>, AppError> {
    let list =
        crate::service::export_preset_service::save_export_template(&state, &operator, dto).await?;
    Ok(AjaxResult::success(list))
}

/// DELETE /system/profile/export-templates/{templateId} — 删除当前用户导出模板（b642）
#[utoipa::path(
    delete,
    path = "/system/profile/export-templates/{templateId}",
    params(("templateId" = String, Path, description = "导出模板 ID（et_ 前缀）")),
    responses(
        (status = 200, description = "删除后的导出模板列表", body = AjaxResult<Vec<ExportTemplate>>),
        (status = 401, description = "未授权"),
        (status = 404, description = "模板不存在"),
        (status = 429, description = "并发写入冲突，可重试"),
    ),
    tag = "system-user"
)]
pub async fn delete_export_template(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(template_id): Path<String>,
) -> Result<AjaxResult<Vec<ExportTemplate>>, AppError> {
    let list = crate::service::export_preset_service::delete_export_template(
        &state,
        &operator,
        &template_id,
    )
    .await?;
    Ok(AjaxResult::success(list))
}

/// GET /system/profile/export-subscriptions — 查询当前用户定时导出订阅（b642）
#[utoipa::path(
    get,
    path = "/system/profile/export-subscriptions",
    responses(
        (status = 200, description = "当前用户导出定时订阅列表", body = AjaxResult<Vec<ExportSubscription>>),
        (status = 401, description = "未授权"),
    ),
    tag = "system-user"
)]
pub async fn list_export_subscriptions(
    State(state): State<Arc<AppState>>,
    operator: Operator,
) -> Result<AjaxResult<Vec<ExportSubscription>>, AppError> {
    let list =
        crate::service::export_preset_service::list_export_subscriptions(&state, &operator).await?;
    Ok(AjaxResult::success(list))
}

/// GET /system/profile/export-subscriptions/shared — 查询同租户其他成员共享的导出订阅（b644）
#[utoipa::path(
    get,
    path = "/system/profile/export-subscriptions/shared",
    responses(
        (status = 200, description = "共享导出定时订阅列表", body = AjaxResult<Vec<ExportSubscription>>),
        (status = 401, description = "未授权"),
    ),
    tag = "system-user"
)]
pub async fn list_shared_export_subscriptions(
    State(state): State<Arc<AppState>>,
    operator: Operator,
) -> Result<AjaxResult<Vec<ExportSubscription>>, AppError> {
    let list =
        crate::service::export_preset_service::list_shared_export_subscriptions(&state, &operator)
            .await?;
    Ok(AjaxResult::success(list))
}

/// POST /system/profile/export-subscriptions — 保存/覆盖当前用户定时导出订阅（b642）
#[utoipa::path(
    post,
    path = "/system/profile/export-subscriptions",
    request_body = ExportSubscriptionSaveDto,
    responses(
        (status = 200, description = "保存后的订阅列表", body = AjaxResult<Vec<ExportSubscription>>),
        (status = 400, description = "名称/cron/定义/数量非法或缺少对应模块导出权限"),
        (status = 401, description = "未授权"),
        (status = 404, description = "指定 id 的订阅不存在"),
        (status = 429, description = "并发写入冲突，可重试"),
    ),
    tag = "system-user"
)]
pub async fn save_export_subscription(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Json(dto): Json<ExportSubscriptionSaveDto>,
) -> Result<AjaxResult<Vec<ExportSubscription>>, AppError> {
    let list =
        crate::service::export_preset_service::save_export_subscription(&state, &operator, dto)
            .await?;
    Ok(AjaxResult::success(list))
}

/// DELETE /system/profile/export-subscriptions/{subId} — 删除当前用户定时导出订阅（b642）
#[utoipa::path(
    delete,
    path = "/system/profile/export-subscriptions/{subId}",
    params(("subId" = String, Path, description = "导出定时订阅 ID（es_ 前缀）")),
    responses(
        (status = 200, description = "删除后的订阅列表", body = AjaxResult<Vec<ExportSubscription>>),
        (status = 401, description = "未授权"),
        (status = 404, description = "订阅不存在"),
        (status = 429, description = "并发写入冲突，可重试"),
    ),
    tag = "system-user"
)]
pub async fn delete_export_subscription(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(sub_id): Path<String>,
) -> Result<AjaxResult<Vec<ExportSubscription>>, AppError> {
    let list = crate::service::export_preset_service::delete_export_subscription(
        &state, &operator, &sub_id,
    )
    .await?;
    Ok(AjaxResult::success(list))
}

/// POST /system/profile/export-subscriptions/{subId}/run — 立即运行一条导出定时订阅（b642）
#[utoipa::path(
    post,
    path = "/system/profile/export-subscriptions/{subId}/run",
    params(("subId" = String, Path, description = "导出定时订阅 ID（es_ 前缀）")),
    responses(
        (status = 200, description = "已创建导出任务与更新后的订阅", body = AjaxResult<ExportSubscriptionRunVo>),
        (status = 400, description = "归属账号不可用或已无对应模块导出权限"),
        (status = 401, description = "未授权"),
        (status = 404, description = "订阅不存在"),
        (status = 429, description = "该订阅正在运行或偏好并发写入冲突"),
    ),
    tag = "system-user"
)]
pub async fn run_export_subscription(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(sub_id): Path<String>,
) -> Result<AjaxResult<ExportSubscriptionRunVo>, AppError> {
    let vo = crate::service::export_preset_service::run_export_subscription_now(
        &state, &operator, &sub_id,
    )
    .await?;
    Ok(AjaxResult::success(vo))
}

/// b701（R6-X1）：GET `/system/profile/ai-favorites` — 查询当前用户 AI 常用问题收藏
#[utoipa::path(
    get,
    path = "/system/profile/ai-favorites",
    responses(
        (status = 200, description = "当前用户 AI 常用问题列表（按收藏时间倒序）", body = AjaxResult<Vec<AiFavorite>>),
        (status = 401, description = "未授权"),
    ),
    tag = "system-user"
)]
pub async fn list_ai_favorites(
    State(state): State<Arc<AppState>>,
    operator: Operator,
) -> Result<AjaxResult<Vec<AiFavorite>>, AppError> {
    let user_id = operator.user_id_i64()?;
    let list = state.user_pref_service.list_ai_favorites(user_id).await?;
    Ok(AjaxResult::success(list))
}

/// b701（R6-X1）：POST `/system/profile/ai-favorites` — 收藏一条 AI 问题（幂等）
#[utoipa::path(
    post,
    path = "/system/profile/ai-favorites",
    request_body = AiFavoriteSaveDto,
    responses(
        (status = 200, description = "收藏后的当前用户 AI 常用问题列表", body = AjaxResult<Vec<AiFavorite>>),
        (status = 400, description = "问题为空、超长、含控制字符或收藏数量已达上限"),
        (status = 401, description = "未授权"),
        (status = 429, description = "并发写入冲突，可重试"),
    ),
    tag = "system-user"
)]
pub async fn save_ai_favorite(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Json(dto): Json<AiFavoriteSaveDto>,
) -> Result<AjaxResult<Vec<AiFavorite>>, AppError> {
    let user_id = operator.user_id_i64()?;
    let list = state
        .user_pref_service
        .save_ai_favorite(user_id, operator.tenant_id(), dto)
        .await?;
    Ok(AjaxResult::success(list))
}

/// b701（R6-X1）：DELETE `/system/profile/ai-favorites/{favoriteId}` — 删除一条 AI 收藏
#[utoipa::path(
    delete,
    path = "/system/profile/ai-favorites/{favoriteId}",
    params(
        ("favoriteId" = String, Path, description = "AI 常用问题收藏 ID（fav_ 前缀）")
    ),
    responses(
        (status = 200, description = "删除后的当前用户 AI 常用问题列表", body = AjaxResult<Vec<AiFavorite>>),
        (status = 400, description = "收藏标识非法"),
        (status = 401, description = "未授权"),
        (status = 404, description = "常用问题收藏不存在"),
        (status = 429, description = "并发写入冲突，可重试"),
    ),
    tag = "system-user"
)]
pub async fn delete_ai_favorite(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(favorite_id): Path<String>,
) -> Result<AjaxResult<Vec<AiFavorite>>, AppError> {
    let user_id = operator.user_id_i64()?;
    let list = state
        .user_pref_service
        .delete_ai_favorite(user_id, operator.tenant_id(), &favorite_id)
        .await?;
    Ok(AjaxResult::success(list))
}
