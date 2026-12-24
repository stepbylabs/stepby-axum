//! 任务进度中心 Handler（Axum 原生实现）
//!
//! 接口路径对齐 stepby-vue 前端：
//! - GET    /system/task/list                分页查询任务
//! - GET    /system/task/{taskId}            查询任务详情
//! - DELETE /system/task/{taskIds}           批量删除任务
//! - GET    /system/task/{taskId}/replay-ref 回放任务的来源引用（b172 跨链）
//!
//! 任务创建/进度更新由其他业务模块（如 oper_log export >1000 行时）调用 SysTaskService。
//!
//! b632 通用异步大导出：
//! - POST /system/async-task/submit            提交后台导出任务（模块级权限在 service 内判）
//! - GET  /system/async-task/{taskId}/download 下载已完成任务的导出文件（归属/租户 + 出站审计）

use axum::Json;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use std::net::SocketAddr;
use std::sync::Arc;

use crate::common::constants::MAX_BATCH_DELETE_SIZE;
use crate::common::{AjaxResult, AppError, TableDataInfo};
use crate::entity::sys_task::Model as SysTaskModel;
use crate::middleware::Operator;
use crate::service::async_export_service::{
    self, ASYNC_EXPORT_TASK_TYPE, AsyncExportSubmitDto, AsyncExportSubmitVo,
};
use crate::service::async_import_service::{self, ASYNC_IMPORT_TASK_TYPE};
use crate::service::sys_task_service::TaskQueryDto;
use crate::state::AppState;
use crate::utils::ip::extract_client_ip;
use crate::utils::parse_id_list;

/// GET /system/task/list
/// 分页查询任务
#[utoipa::path(
    get,
    path = "/system/task/list",
    params(TaskQueryDto),
    responses(
        (status = 200, description = "查询成功", body = TableDataInfo<SysTaskModel>),
        (status = 500, description = "服务器错误"),
    ),
    tag = "system-task"
)]
pub async fn list(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Query(query): Query<TaskQueryDto>,
) -> Result<TableDataInfo<SysTaskModel>, AppError> {
    let (rows, total) = state
        .task_service
        .get_task_page(
            query,
            crate::common::tenant::tenant_scope(operator.tenant_id()),
        )
        .await?;
    Ok(TableDataInfo::new(total, rows))
}

/// GET /system/task/{taskId}
/// 查询任务详情
#[utoipa::path(
    get,
    path = "/system/task/{taskId}",
    params(
        ("taskId" = i64, Path, description = "任务 ID")
    ),
    responses(
        (status = 200, description = "查询成功", body = AjaxResult<SysTaskModel>),
        (status = 404, description = "任务不存在"),
    ),
    tag = "system-task"
)]
pub async fn get_info(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(task_id): Path<i64>,
) -> Result<AjaxResult<SysTaskModel>, AppError> {
    let model = state
        .task_service
        .get_task_by_id(
            task_id,
            crate::common::tenant::tenant_scope(operator.tenant_id()),
        )
        .await?;
    Ok(AjaxResult::success(model))
}

/// DELETE /system/task/{taskIds}
/// 批量删除任务（逗号分隔的 ID 字符串）
#[utoipa::path(
    delete,
    path = "/system/task/{taskId}",
    params(
        ("taskId" = String, Path, description = "任务 ID 列表（逗号分隔）")
    ),
    responses(
        (status = 200, description = "删除成功", body = AjaxResult<crate::common::NoData>),
        (status = 400, description = "ID 不合法"),
    ),
    tag = "system-task"
)]
pub async fn remove(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(task_ids): Path<String>,
) -> Result<AjaxResult<crate::common::NoData>, AppError> {
    let ids: Vec<i64> = parse_id_list::<i64>(&task_ids)?;

    if ids.is_empty() {
        return Err(AppError::bad_request(&crate::tr!("error.task.id_invalid")));
    }
    if ids.len() > MAX_BATCH_DELETE_SIZE {
        return Err(AppError::bad_request(&crate::tr!(
            "error.common.batch_size_exceeded",
            max = MAX_BATCH_DELETE_SIZE
        )));
    }

    // b632/b636：删除任务行前先抄出异步导出/导入任务，删除成功后一并清掉存储里的产物/原件/报告，
    // 避免大文件孤儿；读取失败（不存在）不提前报错，仍由 delete_tasks 维持原有 404 语义。
    let scope = crate::common::tenant::tenant_scope(operator.tenant_id());
    let mut export_tasks = Vec::new();
    let mut import_tasks = Vec::new();
    for id in &ids {
        match state.task_service.get_task_by_id(*id, scope).await {
            Ok(task) => {
                if task.task_type == ASYNC_EXPORT_TASK_TYPE {
                    export_tasks.push(task);
                } else if task.task_type == ASYNC_IMPORT_TASK_TYPE {
                    import_tasks.push(task);
                }
            }
            // 404 属"不存在/跨租户"的正常业务分支，仍由 delete_tasks 维持既有错误语义。
            Err(err) if err.code == 404 => {}
            Err(err) => {
                tracing::warn!(
                    task_id = *id,
                    action = "delete_tasks_prefetch",
                    error = %crate::common::redact::fold_abs_paths(&err.to_string()),
                    "删除任务前预读任务失败（无法识别异步任务类型，产物清理可能遗漏）"
                );
            }
        }
    }

    state
        .task_service
        .delete_tasks(ids, operator.tenant_id())
        .await?;
    if !export_tasks.is_empty() {
        async_export_service::cleanup_job_files(&state, &export_tasks).await;
    }
    if !import_tasks.is_empty() {
        async_import_service::cleanup_job_files(&state, &import_tasks).await;
    }
    Ok(AjaxResult::success_msg(&crate::tr!("msg.success.delete")))
}

/// GET /system/task/{taskId}/replay-ref
/// 回放任务的来源引用（b172：任务页「查看录制」跨链）。
///
/// 权限模型：复用任务列表的可见性（能看见这行任务的人就能拿到引用），引用本身
/// 只含 recordingId/runId/名称——真正的步骤明细仍由录制侧接口按 `tool:recording`
/// 权限族另行把关；前端按钮再挂 `tool:recording:list` 做纵深防御。
#[utoipa::path(
    get,
    path = "/system/task/{taskId}/replay-ref",
    responses(
        (status = 200, description = "查询成功", body = AjaxResult<crate::service::op_recording_replay::ReplayRefVo>),
        (status = 404, description = "该任务没有关联的回放记录（或引用对当前租户不可见）"),
    ),
    tag = "system-task"
)]
pub async fn replay_ref(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(task_id): Path<i64>,
) -> Result<AjaxResult<crate::service::op_recording_replay::ReplayRefVo>, AppError> {
    let vo = state
        .op_recording_replay_service
        .replay_ref_by_task(
            task_id,
            crate::common::tenant::tenant_scope(operator.tenant_id()),
        )
        .await?;
    Ok(AjaxResult::success(vo))
}

/// POST /system/task/{taskId}/cancel
/// 取消仍在排队中的异步导入/导出任务（b640）。
///
/// 路由权限挂 `system:task:remove`（任务管理写面）；服务层校验任务创建者或非 PAT 平台超管归属，
/// 仅 `pending` 任务可取消（`running` 返回 409），终态 `cancelled` 幂等返回。
#[utoipa::path(
    post,
    path = "/system/task/{taskId}/cancel",
    params(("taskId" = i64, Path, description = "异步任务 ID")),
    responses(
        (status = 200, description = "已取消", body = AjaxResult<crate::service::async_task_control::AsyncTaskActionVo>),
        (status = 403, description = "非任务创建者/超管无权操作"),
        (status = 404, description = "任务不存在"),
        (status = 409, description = "任务已开始执行或已结束，无法取消"),
    ),
    tag = "system-task"
)]
pub async fn cancel_async_task(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(task_id): Path<i64>,
) -> Result<AjaxResult<crate::service::async_task_control::AsyncTaskActionVo>, AppError> {
    let vo = crate::service::async_task_control::cancel(&state, &operator, task_id).await?;
    Ok(AjaxResult::success(vo))
}

/// POST /system/task/{taskId}/retry
/// 重试失败/已取消的异步导入/导出任务（b640，新建一条任务并返回新 taskId）。
///
/// 幂等：同一源任务的重复请求返回同一个子任务；重试前按当前操作者重新校验模块权限。
#[utoipa::path(
    post,
    path = "/system/task/{taskId}/retry",
    params(("taskId" = i64, Path, description = "源异步任务 ID")),
    responses(
        (status = 200, description = "已创建重试任务（返回新 taskId 或幂等命中的子任务）", body = AjaxResult<crate::service::async_task_control::AsyncTaskActionVo>),
        (status = 403, description = "非任务创建者/超管或缺少模块权限"),
        (status = 404, description = "任务不存在"),
        (status = 409, description = "任务状态或源元数据不满足重试条件"),
        (status = 503, description = "共享态存储不可用"),
    ),
    tag = "system-task"
)]
pub async fn retry_async_task(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(task_id): Path<i64>,
) -> Result<AjaxResult<crate::service::async_task_control::AsyncTaskActionVo>, AppError> {
    let vo = crate::service::async_task_control::retry(&state, &operator, task_id).await?;
    Ok(AjaxResult::success(vo))
}

/// POST /system/async-task/submit
/// 提交通用异步大导出任务（b632）。
///
/// 路由权限挂 `system:task:list`（任务中心可见性），真正的业务模块导出权限
/// （如 `monitor:operlog:export`）在 service 内按模块键走 `effective_perm_allows` 判定；
/// 数据隔离沿用各模块同步导出的 `tenant_scope(operator.tenant_id())`。
#[utoipa::path(
    post,
    path = "/system/async-task/submit",
    request_body = AsyncExportSubmitDto,
    responses(
        (status = 200, description = "任务已提交（返回 taskId，前端引导至任务中心查看/下载）", body = AjaxResult<AsyncExportSubmitVo>),
        (status = 400, description = "筛选参数或字段选择不合法"),
        (status = 403, description = "缺少对应模块的导出权限"),
        (status = 500, description = "服务器错误"),
    ),
    tag = "system-task"
)]
pub async fn submit_async_export(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Json(dto): Json<AsyncExportSubmitDto>,
) -> Result<AjaxResult<AsyncExportSubmitVo>, AppError> {
    let vo = async_export_service::submit(&state, &operator, dto).await?;
    Ok(AjaxResult::success(vo))
}

/// GET /system/async-task/{taskId}/download
/// 下载异步导出任务产物（b632）。
///
/// 归属模型：仅任务创建者可下载；平台超管（非 PAT、具备 `*:*:*`）可下载所有租户任务。
/// 文件读取成功后再落出站审计（`EgressKind::AsyncExportDownload`），失败路径不写审计。
#[utoipa::path(
    get,
    path = "/system/async-task/{taskId}/download",
    params(
        ("taskId" = i64, Path, description = "异步导出任务 ID")
    ),
    responses(
        (status = 200, description = "导出文件二进制流（xlsx 或 csv，带 download-filename 响应头）", content_type = "application/octet-stream"),
        (status = 403, description = "非任务创建者无权下载"),
        (status = 404, description = "任务不存在、非异步导出任务或产物文件已不存在"),
    ),
    tag = "system-task"
)]
pub async fn download_async_export(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(task_id): Path<i64>,
) -> Result<Response, AppError> {
    let scope = crate::common::tenant::tenant_scope(operator.tenant_id());
    let task = state.task_service.get_task_by_id(task_id, scope).await?;
    if task.task_type != ASYNC_EXPORT_TASK_TYPE {
        return Err(AppError::new(
            StatusCode::NOT_FOUND.as_u16() as i32,
            crate::tr!("error.task.async_export_not_found"),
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
                crate::tr!("error.task.async_export_download_forbidden"),
            ));
        }
    }

    let download = async_export_service::load_export_file(&state, &task)
        .await?
        .ok_or_else(|| {
            AppError::new(
                StatusCode::NOT_FOUND.as_u16() as i32,
                crate::tr!("error.task.async_export_file_missing"),
            )
        })?;
    let size = download.bytes.len();
    let filename = download.filename.clone();
    let response = async_export_service::build_download_response(download);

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
            kind: crate::common::egress_audit::EgressKind::AsyncExportDownload,
            oper_url: format!("/system/async-task/{}/download", task_id),
            oper_param: serde_json::json!({ "taskId": task_id, "taskName": task.task_name }),
            detail: serde_json::json!({ "size": size, "filename": filename }),
            target_tenant_id: (task.tenant_id != operator.tenant_id()).then_some(task.tenant_id),
        },
    );

    Ok(response)
}
