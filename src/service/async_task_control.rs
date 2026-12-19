// stepby-axum/src/service/async_task_control.rs
//! 异步导入/导出任务的人工控制（b640）：取消排队任务、重试失败/取消任务。
//!
//! ## 状态机语义（与 worker 共享同一行做原子 CAS）
//!
//! - 取消只允许 `pending → cancelled`：worker 排队等资源闸时保持 `pending`，取闸后才以
//!   `update_progress`（`pending → running`）认领。两条 UPDATE 都带状态谓词，同一条任务
//!   只有一个能改到行 ⇒ 不会出现"数据已写入/产物已保存却显示已取消"的假终态。
//!   已在 `running` 的任务返回 409（导入事务与导出渲染无法安全硬中断）。
//! - 重试只允许 `failed` / `cancelled`，**新建一条任务**而不是复活旧行：终态历史不被
//!   改写，任务中心可见"原任务 + 重试任务"成对记录。
//! - 重试幂等槽：`SharedStore` 键 `async_task:retry:{sourceTaskId} → 新 taskId`，
//!   与按源任务分片的 `write_guard` 锁配合：并发/重复点击拿到同一个新任务，不会重复导入。
//! - 源输入/元数据缺失（原件已清理/无侧车）明确 409 拒绝，不伪造成功。
//!
//! ## 权限
//!
//! 路由挂 `system:task:remove`（任务管理写面，只读观察者不可操作）；服务层再验：
//! 仅任务创建者或非 PAT 平台超管可操作；重试时还必须在 `prepare_retry_job` 中按
//! **当前操作者**重新校验模块权限（导入基础/编辑权限、导出模块导出权限与字段白名单）。

use std::sync::Arc;

use serde::Serialize;
use utoipa::ToSchema;

use crate::common::async_task_cancel;
use crate::common::error::AppError;
use crate::common::write_guard::acquire_named_lock;
use crate::entity::sys_task::Model as SysTaskModel;
use crate::middleware::Operator;
use crate::service::async_export_service::{self, ASYNC_EXPORT_TASK_TYPE};
use crate::service::async_import_service::{self, ASYNC_IMPORT_TASK_TYPE};
use crate::service::sys_task_service::TASK_STATUS_CANCELLED;
use crate::state::AppState;

/// 重试临界区锁 TTL（秒）：只覆盖读侧车 + 建任务 + 写幂等槽，毫秒级；崩溃时最多占用该时长。
pub const ASYNC_TASK_RETRY_LOCK_TTL_SECS: u64 = 30;

/// 重试幂等槽 TTL（秒，30 天）：与任务保留期同量级；到期后源任务若仍存在可再次发起重试。
pub const ASYNC_TASK_RETRY_LINK_TTL_SECS: u64 = 30 * 24 * 60 * 60;

/// 重试响应：取消返回原任务 ID + 新状态；重试返回新建任务 ID + pending。
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AsyncTaskActionVo {
    pub task_id: i64,
    pub status: String,
}

/// 按源任务分片的重试写锁键（与幂等槽一起闭合并发/重复点击窗口）。
pub fn retry_lock_key(source_task_id: i64) -> String {
    format!("lock:async_task:retry:{source_task_id}")
}

/// 源任务 → 重试子任务 ID 的幂等槽键。
pub fn retry_link_key(source_task_id: i64) -> String {
    format!("async_task:retry:{source_task_id}")
}

fn is_async_task(task: &SysTaskModel) -> bool {
    matches!(
        task.task_type.as_str(),
        ASYNC_EXPORT_TASK_TYPE | ASYNC_IMPORT_TASK_TYPE
    )
}

fn ensure_async_type(task: &SysTaskModel) -> Result<(), AppError> {
    if is_async_task(task) {
        Ok(())
    } else {
        Err(AppError::bad_request(&crate::tr!(
            "error.task.async_task_control_unsupported"
        )))
    }
}

/// 仅任务创建者或非 PAT 平台超管可操作（与异步导出下载同一归属模型）。
async fn ensure_action_allowed(
    state: &AppState,
    operator: &Operator,
    task: &SysTaskModel,
) -> Result<(), AppError> {
    let user_id = operator.user_id_i64()?;
    if task.operator_id == Some(user_id) {
        return Ok(());
    }
    let perms = state
        .menu_service
        .get_permissions_by_user_id(user_id)
        .await?;
    let is_superadmin =
        crate::middleware::permission::is_platform_superadmin(operator.pat_scopes(), &perms);
    if is_superadmin {
        Ok(())
    } else {
        Err(AppError::new(
            403,
            crate::tr!("error.task.async_task_action_forbidden"),
        ))
    }
}

fn store_unavailable(err: &dyn std::fmt::Display) -> AppError {
    tracing::warn!(error = %err, "异步任务重试幂等槽读写失败（fail-closed 503）");
    AppError::new(503, crate::tr!("error.task.async_task_store_unavailable"))
}

/// 取消排队中的异步任务（`pending → cancelled`，幂等）。
pub async fn cancel(
    state: &Arc<AppState>,
    operator: &Operator,
    task_id: i64,
) -> Result<AsyncTaskActionVo, AppError> {
    let scope = crate::common::tenant::tenant_scope(operator.tenant_id());
    let task = state.task_service.get_task_by_id(task_id, scope).await?;
    ensure_async_type(&task)?;
    ensure_action_allowed(state, operator, &task).await?;
    if task.status == TASK_STATUS_CANCELLED {
        return Ok(AsyncTaskActionVo {
            task_id,
            status: TASK_STATUS_CANCELLED.to_string(),
        });
    }
    if task.status != "pending" {
        return Err(AppError::conflict(&crate::tr!(
            "error.task.async_task_cancel_not_pending"
        )));
    }

    let reason = crate::tr!("msg.task.async_cancelled_by_user").to_string();
    if let Some(done) = state
        .task_service
        .cancel_pending_task(task_id, reason, state)
        .await?
    {
        // 本地 worker 若正在等闸会被立即唤醒；跨实例由 worker 的周期 DB 回查收敛。
        async_task_cancel::notify(task_id);
        return Ok(AsyncTaskActionVo {
            task_id,
            status: done.status,
        });
    }

    // CAS 落败：重读区分"并发者已取消（幂等）"与"已进入 running/终态（409）"。
    let current = state.task_service.get_task_by_id(task_id, scope).await?;
    if current.status == TASK_STATUS_CANCELLED {
        return Ok(AsyncTaskActionVo {
            task_id,
            status: current.status,
        });
    }
    Err(AppError::conflict(&crate::tr!(
        "error.task.async_task_cancel_not_pending"
    )))
}

enum RetryJob {
    Export(Box<async_export_service::PreparedJob>),
    Import(async_import_service::PreparedJob),
}

/// 幂等槽写入失败时清理尚未 spawn 的新任务（无 worker 并发，可安全删除行与文件）。
async fn abort_unspawned_retry(
    state: &AppState,
    source: &SysTaskModel,
    new_task_id: i64,
    reason: &str,
) {
    let msg = crate::common::redact::fold_abs_paths(reason);
    if let Err(err) = state.task_service.fail_task(new_task_id, msg, state).await {
        tracing::warn!(
            task_id = new_task_id,
            error = %crate::common::redact::fold_abs_paths(&err.to_string()),
            "重试幂等槽写入失败清理：failed 终态未落库，保留任务行"
        );
        return;
    }
    match state.resolve_storage().await {
        Ok(storage) => {
            if source.task_type == ASYNC_EXPORT_TASK_TYPE {
                async_export_service::delete_job_files_with_storage(
                    storage.as_ref(),
                    new_task_id,
                    source.tenant_id,
                )
                .await;
            } else {
                async_import_service::delete_job_files_with_storage(
                    storage.as_ref(),
                    new_task_id,
                    source.tenant_id,
                )
                .await;
            }
        }
        Err(err) => {
            tracing::warn!(
                task_id = new_task_id,
                action = "abort_unspawned_retry",
                error = %crate::common::redact::fold_abs_paths(&err.to_string()),
                "重试幂等槽写入失败清理：解析存储后端失败，跳过文件清理（文件可能残留）"
            );
        }
    }
    if let Err(err) = state
        .task_service
        .delete_tasks(vec![new_task_id], source.tenant_id)
        .await
    {
        tracing::warn!(
            task_id = new_task_id,
            error = %crate::common::redact::fold_abs_paths(&err.to_string()),
            "重试幂等槽写入失败清理：删除新任务行失败"
        );
    }
}

/// 重试失败/取消的异步任务：返回新建任务 ID（重复请求幂等返回同一个子任务）。
pub async fn retry(
    state: &Arc<AppState>,
    operator: &Operator,
    task_id: i64,
) -> Result<AsyncTaskActionVo, AppError> {
    let scope = crate::common::tenant::tenant_scope(operator.tenant_id());
    let source = state.task_service.get_task_by_id(task_id, scope).await?;
    ensure_async_type(&source)?;
    ensure_action_allowed(state, operator, &source).await?;
    if !matches!(source.status.as_str(), "failed" | "cancelled") {
        return Err(AppError::conflict(&crate::tr!(
            "error.task.async_task_retry_not_terminal"
        )));
    }

    // 源任务分片写锁：串行化"查幂等槽 → 读侧车/建行 → 写幂等槽 → spawn"整段临界区。
    let _guard = acquire_named_lock(
        &state.store,
        &retry_lock_key(task_id),
        ASYNC_TASK_RETRY_LOCK_TTL_SECS,
        "异步任务重试",
    )
    .await?;

    // 锁内重读：源任务可能已被并发删除（仍要求具备操作归属）。
    let source = state.task_service.get_task_by_id(task_id, scope).await?;
    ensure_async_type(&source)?;
    ensure_action_allowed(state, operator, &source).await?;
    if !matches!(source.status.as_str(), "failed" | "cancelled") {
        return Err(AppError::conflict(&crate::tr!(
            "error.task.async_task_retry_not_terminal"
        )));
    }

    let link_key = retry_link_key(task_id);
    match state.store.get(&link_key).await {
        Ok(Some(raw)) => {
            if let Ok(child_id) = raw.trim().parse::<i64>() {
                match state.task_service.get_task_by_id(child_id, scope).await {
                    Ok(child)
                        if child.task_type == source.task_type
                            && child.tenant_id == source.tenant_id =>
                    {
                        // 幂等命中：重复点击/并发重放返回同一个已创建子任务及其当前状态。
                        return Ok(AsyncTaskActionVo {
                            task_id: child.task_id,
                            status: child.status,
                        });
                    }
                    Ok(_) | Err(_) => {
                        // 指向已删除/不匹配任务：清理陈旧槽位后允许重新创建。
                        if let Err(err) = state.store.del(std::slice::from_ref(&link_key)).await {
                            tracing::warn!(error = %err, "清理陈旧任务重试幂等槽失败");
                        }
                    }
                }
            } else if let Err(err) = state.store.del(std::slice::from_ref(&link_key)).await {
                tracing::warn!(error = %err, "清理损坏任务重试幂等槽失败");
            }
        }
        Ok(None) => {}
        Err(err) => return Err(store_unavailable(&err)),
    }

    let (new_task_id, job) = if source.task_type == ASYNC_EXPORT_TASK_TYPE {
        let (id, job) = async_export_service::prepare_retry_job(state, operator, &source).await?;
        (id, RetryJob::Export(Box::new(job)))
    } else {
        let (id, job) = async_import_service::prepare_retry_job(state, operator, &source).await?;
        (id, RetryJob::Import(job))
    };

    // 幂等槽必须在 spawn 之前写成：槽写失败时新任务尚未启动，可整体清理。
    if let Err(err) = state
        .store
        .set_ex(
            &link_key,
            &new_task_id.to_string(),
            ASYNC_TASK_RETRY_LINK_TTL_SECS,
        )
        .await
    {
        let reason = err.to_string();
        abort_unspawned_retry(state, &source, new_task_id, &reason).await;
        return Err(store_unavailable(&err));
    }

    match job {
        RetryJob::Export(job) => async_export_service::spawn_prepared_job(state.clone(), *job),
        RetryJob::Import(job) => async_import_service::spawn_prepared_job(state.clone(), job),
    }

    Ok(AsyncTaskActionVo {
        task_id: new_task_id,
        status: "pending".to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_keys_are_namespaced_and_scoped_by_source_task() {
        assert_eq!(retry_lock_key(42), "lock:async_task:retry:42");
        assert_eq!(retry_link_key(42), "async_task:retry:42");
        assert_ne!(retry_lock_key(42), retry_lock_key(43));
        assert_ne!(retry_lock_key(42), retry_link_key(42));
        const {
            assert!(ASYNC_TASK_RETRY_LINK_TTL_SECS >= 24 * 60 * 60);
            assert!(ASYNC_TASK_RETRY_LOCK_TTL_SECS < ASYNC_TASK_RETRY_LINK_TTL_SECS);
        }
    }
}
