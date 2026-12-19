//! 任务进度中心路由注册
//!
//! 路由结构：
//! - /system/task/* — 任务进度（4 个接口；b172 起新增 `{taskId}/replay-ref` 跨链引用）
//! - /system/async-task/* — 通用异步大导出（b632：submit 提交任务 / download 下载产物）

use axum::Router;
use axum::routing::{get, post};
use std::sync::Arc;

use crate::handler::{async_import_handler, sys_task_handler};
use crate::state::AppState;

/// 任务进度路由
pub fn task_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/system/task/list", get(sys_task_handler::list))
        // b71 契约审计：GET 详情零前端调用（同路径 DELETE 在用），保留 REST 完整性 → router/mod.rs 清单 ①
        .route(
            "/system/task/{taskId}",
            get(sys_task_handler::get_info).delete(sys_task_handler::remove),
        )
        // b172：回放任务的来源引用（任务页「查看录制」跨链）。
        // 比同级 `{taskId}` 深一段、方法集只有 GET，与上面两级不产生静态/参数歧义。
        .route(
            "/system/task/{taskId}/replay-ref",
            get(sys_task_handler::replay_ref),
        )
        // b640：异步导入/导出任务控制（仅页面可见任务 + service 归属/模块权限；
        // 取消只允许排队态 pending，重试只允许 failed/cancelled 并新建任务）。
        .route(
            "/system/task/{taskId}/cancel",
            post(sys_task_handler::cancel_async_task),
        )
        .route(
            "/system/task/{taskId}/retry",
            post(sys_task_handler::retry_async_task),
        )
        // b632：通用异步大导出。路径刻意不含 "export" 子串也不以 /export 结尾：
        // 提交只入队不执行重导出，不应被 export_gate 的同步导出 precheck 429 拦下；
        // 下载是 GET 外带面，独立限流档 + EgressKind::AsyncExportDownload 出站审计。
        .route(
            "/system/async-task/submit",
            post(sys_task_handler::submit_async_export),
        )
        .route(
            "/system/async-task/{taskId}/download",
            get(sys_task_handler::download_async_export),
        )
        // b636：通用异步导入（模板 / 结构预检 / 后台任务提交 / 失败行报告下载）。
        // 不注册 `/export` 端点，不会被同步导出 precheck 误拦；提交/预检内部自取
        // HeavyEntry::UserImport 闸。报告下载是 GET 外带面，独立限流档 +
        // EgressKind::AsyncImportReport 出站审计。
        .route(
            "/system/async-import/{module}/template",
            post(async_import_handler::template),
        )
        // b641：模板字段元数据（供前端自定义列集合与顺序）
        .route(
            "/system/async-import/{module}/template-fields",
            get(async_import_handler::template_fields),
        )
        .route(
            "/system/async-import/{module}/precheck",
            post(async_import_handler::precheck),
        )
        .route(
            "/system/async-import/{module}/submit",
            post(async_import_handler::submit),
        )
        .route(
            "/system/async-import/report/{taskId}",
            get(async_import_handler::download_report),
        )
}
