// stepby-axum/src/handler/recording_command_handler.rs
//! 录制快捷命令 Handler（Axum 原生实现）
//!
//! 接口路径：
//! - GET    /tool/recording-command/list     列出当前用户的命令
//! - POST   /tool/recording-command          新增命令
//! - PUT    /tool/recording-command/{id}     编辑命令
//! - DELETE /tool/recording-command/{id}     删除命令
//! - POST   /tool/recording-command/{id}/execute  执行命令（= 触发一次回放）
//!
//! 前四条是纯个人数据（仅本人可见/可管），走 is_login_only_path 白名单。
//! **execute 是唯一带副作用的重活端点**：它已在 PERM_ROUTE_TABLE 登记
//! `tool:recording:replay`，与直接回放共用同一套 middleware 判定（非 PAT 超管短路 +
//! PAT scope 交集）。配置命令不授予任何权限——执行权始终按当前登录令牌判定，
//! 避免 PAT 借"仅登录"白名单绕过自身 scope（b320）。

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::HeaderMap;

use crate::common::i18n::pick;
use crate::common::{AjaxResult, AppError, EmptyVo};
use crate::middleware::Operator;
use crate::service::recording_command_service::{CommandVo, CommandWriteDto};
use crate::state::AppState;

/// GET /tool/recording-command/list
#[utoipa::path(
    get,
    path = "/tool/recording-command/list",
    responses((status = 200, description = "当前用户的命令列表", body = AjaxResult<Vec<CommandVo>>)),
    tag = "tool-recording-command"
)]
pub async fn list(
    State(state): State<Arc<AppState>>,
    operator: Operator,
) -> Result<AjaxResult<Vec<CommandVo>>, AppError> {
    let rows = state
        .recording_command_service
        .list(operator.tenant_id(), operator.user_id_i64()?)
        .await?;
    Ok(AjaxResult::success(rows))
}

/// POST /tool/recording-command
#[utoipa::path(
    post,
    path = "/tool/recording-command",
    request_body = CommandWriteDto,
    responses((status = 200, description = "新建的命令", body = AjaxResult<CommandVo>)),
    tag = "tool-recording-command"
)]
pub async fn create(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Json(dto): Json<CommandWriteDto>,
) -> Result<AjaxResult<CommandVo>, AppError> {
    let vo = state
        .recording_command_service
        .create(dto, operator.tenant_id(), operator.user_id_i64()?)
        .await?;
    Ok(AjaxResult::success(vo))
}

/// PUT /tool/recording-command/{commandId}
#[utoipa::path(
    put,
    path = "/tool/recording-command/{commandId}",
    params(("commandId" = i64, Path, description = "命令 ID")),
    request_body = CommandWriteDto,
    responses((status = 200, description = "更新后的命令", body = AjaxResult<CommandVo>), (status = 404, description = "命令不存在")),
    tag = "tool-recording-command"
)]
pub async fn update(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(command_id): Path<i64>,
    Json(dto): Json<CommandWriteDto>,
) -> Result<AjaxResult<CommandVo>, AppError> {
    let vo = state
        .recording_command_service
        .update(
            command_id,
            dto,
            operator.tenant_id(),
            operator.user_id_i64()?,
        )
        .await?
        .ok_or_else(|| AppError::not_found(pick("命令不存在", "Command not found")))?;
    Ok(AjaxResult::success(vo))
}

/// DELETE /tool/recording-command/{commandId}
#[utoipa::path(
    delete,
    path = "/tool/recording-command/{commandId}",
    params(("commandId" = i64, Path, description = "命令 ID")),
    responses((status = 200, description = "删除成功", body = AjaxResult<EmptyVo>)),
    tag = "tool-recording-command"
)]
pub async fn remove(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(command_id): Path<i64>,
) -> Result<AjaxResult<EmptyVo>, AppError> {
    let removed = state
        .recording_command_service
        .remove(command_id, operator.tenant_id(), operator.user_id_i64()?)
        .await?;
    if !removed {
        return Err(AppError::not_found(pick("命令不存在", "Command not found")));
    }
    Ok(AjaxResult::success(EmptyVo {}))
}

/// POST /tool/recording-command/{commandId}/execute
///
/// 执行 = 触发一次回放：命令归属校验 → 回放权限校验 → 委托 replay service。
/// 回放 service 内部按 tenant_scope 校验目标录制可见，命令无法引用他租录制。
#[utoipa::path(
    post,
    path = "/tool/recording-command/{commandId}/execute",
    params(("commandId" = i64, Path, description = "命令 ID")),
    responses(
        (status = 200, description = "已启动回放", body = AjaxResult<crate::service::op_recording_replay::ReplayStartVo>),
        (status = 403, description = "缺少回放权限"),
        (status = 429, description = "闸满"),
    ),
    tag = "tool-recording-command"
)]
pub async fn execute(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(command_id): Path<i64>,
    headers: HeaderMap,
) -> Result<AjaxResult<crate::service::op_recording_replay::ReplayStartVo>, AppError> {
    let user_id = operator.user_id_i64()?;
    let tenant_id = operator.tenant_id();

    // 回放权限由 middleware 统一判定（PERM_ROUTE_TABLE 的 tool:recording:replay）：
    // execute 已移出仅登录白名单，与直接回放走同一套 PAT scope 交集 + 非 PAT 超管短路
    // 口径（b320 PAT 绕过修复）。配置命令本身不授予任何权限。

    // 1) 命令归属 + 启用 + 选项解析（service 内再做一次 tenant+owner 双谓词）
    let (command, options) = state
        .recording_command_service
        .load_for_execute(command_id, tenant_id, user_id)
        .await?;

    // 2) 委托回放（内部再校验录制可见性 + 逐步执行 + 任务进度推送）。
    //    重活闸由 replay_service::start 统一获取并持至执行结束（b320）：
    //    命令执行与直接回放同一把闸、同一释放时机，不另开后门。
    let token = crate::middleware::auth::extract_bearer_token(&headers)?;
    let vo = state
        .op_recording_replay_service
        .start(
            state.clone(),
            command.recording_id,
            tenant_id,
            crate::common::tenant::tenant_scope(tenant_id),
            operator.username(),
            Some(user_id),
            token,
            &self_base_url(&state)?,
            options.into_replay_options(),
        )
        .await?;
    Ok(AjaxResult::success(vo))
}

/// 取本站 base url（与录制回放 handler 同源）
fn self_base_url(state: &AppState) -> Result<String, AppError> {
    crate::handler::op_recording_handler::self_base_url(state)
}
