// stepby-axum/src/handler/async_import_handler.rs
//! 通用异步导入 Handler（b636）。
//!
//! 接口：
//! - POST /system/async-import/{module}/template        下载模块导入模板（可选 fields 字段子集）
//! - GET  /system/async-import/{module}/template-fields 查询模板字段元数据（b641）
//! - POST /system/async-import/{module}/precheck        上传文件做结构预检（同步返回，不落库）
//! - POST /system/async-import/{module}/submit          上传文件并提交后台导入任务（返回 taskId）
//! - GET  /system/async-import/report/{taskId}          下载已完成任务的失败行报告（出站审计，b641 敏感列脱敏）

use axum::extract::{ConnectInfo, Multipart, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::Arc;
use utoipa::ToSchema;

use crate::common::excel::MAX_IMPORT_SIZE;
use crate::common::extract::OptionalLenientForm;
use crate::common::{AjaxResult, AppError};
use crate::middleware::Operator;
use crate::service::async_import_service::{
    self, ASYNC_IMPORT_TASK_TYPE, AsyncImportModule, AsyncImportPrecheckVo, AsyncImportSubmitVo,
};
use crate::service::import_template::ImportTemplateFieldsVo;
use crate::state::AppState;
use crate::utils::ip::extract_client_ip;

/// 模板下载表单体（b641）：`fields` 为逗号分隔的字段 key 列表；缺省/空白 = 全部字段。
#[derive(Debug, Default, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AsyncImportTemplateDto {
    #[serde(default)]
    pub fields: Option<String>,
}

fn parse_module(code: &str) -> Result<AsyncImportModule, AppError> {
    AsyncImportModule::parse(code).ok_or_else(|| {
        AppError::bad_request(&crate::tr!(
            "error.task.async_import_module_unsupported",
            module = code
        ))
    })
}

/// 从 multipart 读取导入文件与 updateSupport 字段（文件字段名固定 `file`，大小有界）。
async fn read_import_multipart(
    multipart: &mut Multipart,
) -> Result<(Option<String>, bool, Vec<u8>), AppError> {
    let mut file_bytes: Option<Vec<u8>> = None;
    let mut file_name: Option<String> = None;
    let mut update_support = false;
    while let Some(mut field) = multipart.next_field().await.map_err(|e| {
        AppError::bad_request(&crate::tr!("error.file.multipart_parse_failed", e = e))
    })? {
        match field.name() {
            Some("file") => {
                let (bytes, _, original) =
                    crate::common::upload::read_field_limited(&mut field, MAX_IMPORT_SIZE).await?;
                file_name = original;
                file_bytes = Some(bytes);
            }
            Some("updateSupport") | Some("update_support") => {
                let raw = field.text().await.map_err(|e| {
                    AppError::bad_request(&crate::tr!("error.file.multipart_parse_failed", e = e))
                })?;
                update_support = matches!(
                    raw.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "on"
                );
            }
            _ => {}
        }
    }
    let bytes = file_bytes.ok_or_else(|| {
        AppError::bad_request(&crate::tr!("error.common_handler.field_not_found_file"))
    })?;
    Ok((file_name, update_support, bytes))
}

/// POST /system/async-import/{module}/template
/// 下载模块导入模板 xlsx（各模块与同步模板端点共用列定义；可传 `fields` 指定字段子集与顺序）。
#[utoipa::path(
    post,
    path = "/system/async-import/{module}/template",
    params(("module" = String, Path, description = "导入模块代码（user/post/dict_type/dict_data/dept/role/config）")),
    request_body(content = AsyncImportTemplateDto, content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 200, description = "导入模板 xlsx", content_type = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
        (status = 400, description = "不支持的导入模块或模板字段非法（未知字段/缺少必填列）"),
        (status = 403, description = "缺少模块导入权限"),
    ),
    tag = "system-task"
)]
pub async fn template(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(module_code): Path<String>,
    OptionalLenientForm(dto): OptionalLenientForm<AsyncImportTemplateDto>,
) -> Result<Response, AppError> {
    let module = parse_module(&module_code)?;
    let fields = async_import_service::parse_template_fields(dto.fields.as_deref());
    async_import_service::template(&state, &operator, module, fields).await
}

/// GET /system/async-import/{module}/template-fields
/// 查询模块导入模板的字段元数据（key/双语标签/必填/是否敏感），供前端自定义模板列。
#[utoipa::path(
    get,
    path = "/system/async-import/{module}/template-fields",
    params(("module" = String, Path, description = "导入模块代码（user/post/dict_type/dict_data/dept/role/config）")),
    responses(
        (status = 200, description = "模板字段元数据", body = AjaxResult<ImportTemplateFieldsVo>),
        (status = 400, description = "不支持的导入模块"),
        (status = 403, description = "缺少模块导入权限"),
    ),
    tag = "system-task"
)]
pub async fn template_fields(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(module_code): Path<String>,
) -> Result<AjaxResult<ImportTemplateFieldsVo>, AppError> {
    let module = parse_module(&module_code)?;
    let vo = async_import_service::template_fields(&state, &operator, module).await?;
    Ok(AjaxResult::success(vo))
}

/// POST /system/async-import/{module}/precheck
/// 上传文件做结构预检（解析 + 行级校验 + 批内重复），不落库、不创建任务。
#[utoipa::path(
    post,
    path = "/system/async-import/{module}/precheck",
    params(("module" = String, Path, description = "导入模块代码（user/post/dict_type/dict_data/dept/role/config）")),
    responses(
        (status = 200, description = "预检结果（总行数/通过行数/失败行明细）", body = AjaxResult<AsyncImportPrecheckVo>),
        (status = 400, description = "模块不支持/文件缺失/格式或表头错误"),
        (status = 403, description = "缺少模块导入权限或覆盖更新编辑权限"),
        (status = 429, description = "导入并发已满，请稍后重试"),
    ),
    tag = "system-task"
)]
pub async fn precheck(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(module_code): Path<String>,
    mut multipart: Multipart,
) -> Result<AjaxResult<AsyncImportPrecheckVo>, AppError> {
    let module = parse_module(&module_code)?;
    // 解析/校验属于 CPU + 内存重活：与同步用户导入共用同一把 4 路许可，闸满立即 429。
    let _gate = crate::common::resource_gate::try_enter(
        crate::common::resource_gate::HeavyEntry::UserImport,
    )?;
    let (file_name, update_support, bytes) = read_import_multipart(&mut multipart).await?;
    let vo = async_import_service::precheck(
        &state,
        &operator,
        module,
        update_support,
        file_name.as_deref(),
        &bytes,
    )
    .await?;
    Ok(AjaxResult::success(vo))
}

/// POST /system/async-import/{module}/submit
/// 上传文件并提交后台异步导入任务（multipart：file / updateSupport）。
///
/// 成功后返回 `taskId`，前端引导到任务中心查看进度并下载失败行报告；
/// 逐行错误不阻塞任务成功终态，而是完整写入报告文件。
#[utoipa::path(
    post,
    path = "/system/async-import/{module}/submit",
    params(("module" = String, Path, description = "导入模块代码（user/post/dict_type/dict_data/dept/role/config）")),
    responses(
        (status = 200, description = "任务已提交", body = AjaxResult<AsyncImportSubmitVo>),
        (status = 400, description = "模块不支持/文件缺失/格式错误/空文件"),
        (status = 403, description = "缺少模块导入权限或覆盖更新编辑权限"),
        (status = 429, description = "导入并发已满，请稍后重试"),
        (status = 503, description = "初始口令配置读取失败（仅用户模块，未创建任务）"),
    ),
    tag = "system-task"
)]
pub async fn submit(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(module_code): Path<String>,
    mut multipart: Multipart,
) -> Result<AjaxResult<AsyncImportSubmitVo>, AppError> {
    let module = parse_module(&module_code)?;
    // 提交入口需要读 multipart 并立即做结构预检；取闸排在解析之前（闸满不白读 5 MiB）。
    // 许可在本函数返回前释放，真正的后台导入由 worker 重新排队取同一把闸。
    let _gate = crate::common::resource_gate::try_enter(
        crate::common::resource_gate::HeavyEntry::UserImport,
    )?;
    let (file_name, update_support, bytes) = read_import_multipart(&mut multipart).await?;
    let vo = async_import_service::submit(
        &state,
        &operator,
        module,
        update_support,
        file_name.as_deref(),
        bytes,
    )
    .await?;
    Ok(AjaxResult::success(vo))
}

/// GET /system/async-import/report/{taskId}
/// 下载异步导入任务的失败行报告（全部成功时为空报告，仅含表头）。
///
/// 归属模型与异步导出下载一致：仅任务创建者可下载；平台超管（非 PAT、具备 `*:*:*`）
/// 可下载所有租户任务。文件读取成功后再落出站审计（`EgressKind::AsyncImportReport`）。
#[utoipa::path(
    get,
    path = "/system/async-import/report/{taskId}",
    params(("taskId" = i64, Path, description = "异步导入任务 ID")),
    responses(
        (status = 200, description = "失败行报告 xlsx（带 download-filename 响应头）", content_type = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
        (status = 400, description = "任务尚未成功完成"),
        (status = 403, description = "非任务创建者无权下载"),
        (status = 404, description = "任务不存在、非异步导入任务或报告文件已不存在"),
    ),
    tag = "system-task"
)]
pub async fn download_report(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(task_id): Path<i64>,
) -> Result<Response, AppError> {
    let scope = crate::common::tenant::tenant_scope(operator.tenant_id());
    let task = state.task_service.get_task_by_id(task_id, scope).await?;
    if task.task_type != ASYNC_IMPORT_TASK_TYPE {
        return Err(AppError::new(
            StatusCode::NOT_FOUND.as_u16() as i32,
            crate::tr!("error.task.async_import_not_found"),
        ));
    }

    let user_id = operator.user_id_i64()?;
    if task.operator_id != Some(user_id) {
        let perms = state
            .menu_service
            .get_permissions_by_user_id(user_id)
            .await?;
        let is_superadmin =
            crate::middleware::permission::is_platform_superadmin(operator.pat_scopes(), &perms);
        if !is_superadmin {
            return Err(AppError::new(
                403,
                crate::tr!("error.task.async_import_download_forbidden"),
            ));
        }
    }

    let download = async_import_service::load_import_report(&state, &task)
        .await?
        .ok_or_else(|| {
            AppError::new(
                StatusCode::NOT_FOUND.as_u16() as i32,
                crate::tr!("error.task.async_import_file_missing"),
            )
        })?;
    let size = download.bytes.len();
    let filename = download.filename.clone();
    let response = async_import_service::build_report_response(download);

    let client_ip = extract_client_ip(
        &headers,
        peer_addr.ip(),
        &state.config.server.trusted_proxies,
    );
    crate::common::egress_audit::record_egress(
        &state,
        &operator,
        &client_ip,
        crate::common::egress_audit::EgressEvent {
            kind: crate::common::egress_audit::EgressKind::AsyncImportReport,
            oper_url: format!("/system/async-import/report/{}", task_id),
            oper_param: serde_json::json!({ "taskId": task_id, "taskName": task.task_name }),
            detail: serde_json::json!({ "size": size, "filename": filename }),
            target_tenant_id: (task.tenant_id != operator.tenant_id()).then_some(task.tenant_id),
        },
    );

    Ok(response)
}
