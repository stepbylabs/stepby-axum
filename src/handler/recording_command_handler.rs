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
//! **execute 是唯一带副作用的重活端点**：它虽也挂在白名单路径下，但 handler 内
//! 强制重新校验 `tool:recording:replay` 权限（超管 `*:*:*` 放行，除此之外必须
//! 显式持有该键）——配置命令不等于获得回放授权，权限始终按当前登录用户判定。

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::HeaderMap;

use crate::common::{AjaxResult, AppError};
use crate::middleware::Operator;
use crate::service::recording_command_service::{CommandVo, CommandWriteDto};
use crate::state::AppState;

/// 判定用户是否持有回放权限（纯函数，便于可证伪单测）。
/// 口径与 middleware/permission.rs 一致：`*:*:*` 超管短路，否则命中精确键。
pub(crate) fn may_replay(permissions: &[String]) -> bool {
    permissions
        .iter()
        .any(|p| p == "*:*:*" || p == "tool:recording:replay")
}

/// GET /tool/recording-command/list
#[utoipa::path(
    get,
    path = "/tool/recording-command/list",
    responses((status = 200, description = "当前用户的命令列表")),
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
    responses((status = 200, description = "新建的命令")),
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
    responses((status = 200, description = "更新后的命令"), (status = 404, description = "命令不存在")),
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
        .ok_or_else(|| AppError::not_found("命令不存在"))?;
    Ok(AjaxResult::success(vo))
}

/// DELETE /tool/recording-command/{commandId}
#[utoipa::path(
    delete,
    path = "/tool/recording-command/{commandId}",
    params(("commandId" = i64, Path, description = "命令 ID")),
    responses((status = 200, description = "删除成功")),
    tag = "tool-recording-command"
)]
pub async fn remove(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(command_id): Path<i64>,
) -> Result<AjaxResult<serde_json::Value>, AppError> {
    let removed = state
        .recording_command_service
        .remove(command_id, operator.tenant_id(), operator.user_id_i64()?)
        .await?;
    if !removed {
        return Err(AppError::not_found("命令不存在"));
    }
    Ok(AjaxResult::success(serde_json::json!({})))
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
        (status = 200, description = "已启动回放"),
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

    // 1) 命令归属 + 启用 + 选项解析（service 内再做一次 tenant+owner 双谓词）
    let (command, options) = state
        .recording_command_service
        .load_for_execute(command_id, tenant_id, user_id)
        .await?;

    // 2) 回放权限：配置命令不授予回放权，按当前登录用户重新判定（fail-closed）
    let permissions = state
        .menu_service
        .get_permissions_by_user_id(user_id)
        .await?;
    if !may_replay(&permissions) {
        return Err(AppError::forbidden("缺少操作录制回放权限"));
    }

    // 3) 重活闸：与直接回放同一把闸，命令执行不另开后门
    let _permit = crate::common::resource_gate::try_enter(
        crate::common::resource_gate::HeavyEntry::RecordingReplay,
    )?;

    // 4) 委托回放（内部再校验录制可见性 + 逐步执行 + 任务进度推送）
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn may_replay_accepts_exact_key() {
        assert!(may_replay(&["tool:recording:replay".to_string()]));
    }

    #[test]
    fn may_replay_accepts_superadmin_wildcard() {
        assert!(may_replay(&["*:*:*".to_string()]));
    }

    #[test]
    fn may_replay_rejects_other_perms() {
        assert!(!may_replay(&["tool:recording:list".to_string()]));
        assert!(!may_replay(&[]));
        assert!(!may_replay(&["tool:recording:replay:extra".to_string()]));
    }
}
