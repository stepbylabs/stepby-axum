//! 任务进度中心 Handler（Axum 原生实现）
//!
//! 接口路径对齐 stepby-vue 前端：
//! - GET    /system/task/list                分页查询任务
//! - GET    /system/task/{taskId}            查询任务详情
//! - DELETE /system/task/{taskIds}           批量删除任务
//! - GET    /system/task/{taskId}/replay-ref 回放任务的来源引用（b172 跨链）
//!
//! 任务创建/进度更新由其他业务模块（如 oper_log export >1000 行时）调用 SysTaskService。

use axum::extract::{Path, Query, State};
use std::sync::Arc;

use crate::common::constants::MAX_BATCH_DELETE_SIZE;
use crate::common::{AjaxResult, AppError, TableDataInfo};
use crate::entity::sys_task::Model as SysTaskModel;
use crate::middleware::Operator;
use crate::service::sys_task_service::TaskQueryDto;
use crate::state::AppState;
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
    path = "/system/task/{taskIds}",
    params(
        ("taskIds" = String, Path, description = "任务 ID 列表（逗号分隔）")
    ),
    responses(
        (status = 200, description = "删除成功", body = AjaxResult<serde_json::Value>),
        (status = 400, description = "ID 不合法"),
    ),
    tag = "system-task"
)]
pub async fn remove(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(task_ids): Path<String>,
) -> Result<AjaxResult<()>, AppError> {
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

    state
        .task_service
        .delete_tasks(ids, operator.tenant_id())
        .await?;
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
