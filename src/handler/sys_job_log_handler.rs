// stepby-axum/src/handler/sys_job_log_handler.rs
//! 定时任务日志 Handler（Axum 原生实现）
//!
//! 接口路径对齐前端调用规范：
//! - GET    /monitor/jobLog/list           分页查询任务日志
//! - DELETE /monitor/jobLog/{jobLogIds}    批量删除任务日志
//! - DELETE /monitor/jobLog/clean          清空任务日志
//! - POST   /monitor/jobLog/export         导出任务日志列表

use crate::common::extract::LenientForm;
use axum::extract::{Path, Query, State};
use axum::response::Response;
use std::sync::Arc;

use crate::common::constants::MAX_BATCH_DELETE_SIZE;
use crate::common::excel::export_to_excel;
use crate::common::{AjaxResult, AppError, TableDataInfo};
use crate::entity::sys_job_log::Model as SysJobLogModel;
use crate::middleware::Operator;
use crate::service::sys_job_service::{JobLogQueryDto, JobLogStatsVo};
use crate::state::AppState;
use crate::utils::parse_id_list;

/// GET /monitor/jobLog/stats
/// 定时任务运行统计报表（G-09：成功率趋势 / 耗时分布 / 失败 TOP）
#[utoipa::path(
    get,
    path = "/monitor/jobLog/stats",
    params(
        ("days" = Option<u32>, Query, description = "统计窗口天数（默认 7，上限 30）")
    ),
    responses(
        (status = 200, description = "查询成功", body = AjaxResult<JobLogStatsVo>),
        (status = 500, description = "服务器错误"),
    ),
    tag = "monitor-joblog"
)]
pub async fn stats(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Query(days): Query<JobStatsQueryDto>,
) -> Result<AjaxResult<JobLogStatsVo>, AppError> {
    let vo = state
        .job_service
        .get_job_log_stats(
            days.days,
            crate::common::tenant::tenant_scope(operator.tenant_id()),
        )
        .await?;
    Ok(AjaxResult::success(vo))
}

/// 报表窗口查询参数
#[derive(Debug, Clone, serde::Deserialize, utoipa::IntoParams)]
pub struct JobStatsQueryDto {
    /// 统计窗口天数（默认 7，上限 30）
    pub days: Option<u32>,
}

/// GET /monitor/jobLog/list
/// 分页查询任务日志
#[utoipa::path(
    get,
    path = "/monitor/jobLog/list",
    params(JobLogQueryDto),
    responses(
        (status = 200, description = "查询成功", body = TableDataInfo<SysJobLogModel>),
        (status = 500, description = "服务器错误"),
    ),
    tag = "monitor-joblog"
)]
pub async fn list(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Query(query): Query<JobLogQueryDto>,
) -> Result<TableDataInfo<SysJobLogModel>, AppError> {
    let (rows, total) = state
        .job_service
        .get_job_log_page(
            query,
            crate::common::tenant::tenant_scope(operator.tenant_id()),
        )
        .await?;
    Ok(TableDataInfo::new(total, rows))
}

/// DELETE /monitor/jobLog/{jobLogIds}
/// 批量删除任务日志（jobLogIds 为逗号分隔的 ID 字符串）
#[utoipa::path(
    delete,
    path = "/monitor/jobLog/{jobLogIds}",
    params(
        ("jobLogIds" = String, Path, description = "任务日志 ID 列表（逗号分隔）")
    ),
    responses(
        (status = 200, description = "删除成功", body = AjaxResult<crate::common::NoData>),
        (status = 400, description = "日志 ID 不合法"),
    ),
    tag = "monitor-joblog"
)]
pub async fn remove(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(job_log_ids): Path<String>,
) -> Result<AjaxResult<crate::common::NoData>, AppError> {
    let ids: Vec<i64> = parse_id_list::<i64>(&job_log_ids)?;

    if ids.is_empty() {
        return Err(AppError::bad_request(&crate::tr!(
            "error.job_log.id_invalid"
        )));
    }
    if ids.len() > MAX_BATCH_DELETE_SIZE {
        return Err(AppError::bad_request(&crate::tr!(
            "error.common.batch_size_exceeded",
            max = MAX_BATCH_DELETE_SIZE
        )));
    }

    state
        .job_service
        .delete_job_logs(ids, operator.tenant_id())
        .await?;
    Ok(AjaxResult::success_msg(&crate::tr!("msg.success.delete")))
}

/// DELETE /monitor/jobLog/clean
/// 清空全部任务日志
#[utoipa::path(
    delete,
    path = "/monitor/jobLog/clean",
    responses(
        (status = 200, description = "清空成功", body = AjaxResult<crate::common::NoData>),
        (status = 500, description = "服务器错误"),
    ),
    tag = "monitor-joblog"
)]
pub async fn clean(
    State(state): State<Arc<AppState>>,
    operator: Operator,
) -> Result<AjaxResult<crate::common::NoData>, AppError> {
    let _gate = crate::common::resource_gate::try_enter(
        crate::common::resource_gate::HeavyEntry::BulkDelete,
    )?;
    state
        .job_service
        .clean_job_logs(operator.tenant_id())
        .await?;
    Ok(AjaxResult::success_msg(&crate::tr!("msg.success.clear")))
}

/// POST /monitor/jobLog/export
/// 导出任务日志列表为 Excel（返回二进制 xlsx 流，对齐前端 proxy.download 的 blob 期望）
///
/// 前端 download() 发送 application/x-www-form-urlencoded，使用 Form 提取器
#[utoipa::path(
    post,
    path = "/monitor/jobLog/export",
    request_body(content = inline(JobLogQueryDto), content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 200, description = "导出成功", content_type = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
        (status = 500, description = "服务器错误"),
    ),
    tag = "monitor-joblog"
)]
pub async fn export(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    LenientForm(query): LenientForm<JobLogQueryDto>,
) -> Result<Response, AppError> {
    let rows = state
        .job_service
        .export_job_logs(
            query,
            crate::common::tenant::tenant_scope(operator.tenant_id()),
        )
        .await?;

    // b440：与 `sys_job_handler::export` 同族——`jobGroup` 界面走 `sys_job_group` 字典，
    // 导出却写原始 code。两处必须同尺，否则同一份数据在"任务列表导出"与
    // "调度日志导出"里给出两套词。
    //
    // b444：`status` 同一形状。界面 `views/monitor/job/log.vue:157` 用
    // `<dict-tag :options="sys_common_status" :value="scope.row.status">`，
    // 而本列原先手写 `status == "0" ? 成功 : 失败` —— 二元分支把**未知值**也说成
    // 「失败」（字典版未命中显示原 code，至少可诊断），且管理员把字典词改成
    // 「执行成功/执行失败」后列表变了、导出不变。改为导出前一次性读字典改写行数据
    // （`getter` 是 `for<'a> fn` 函数指针，捕获不到环境，不能在闭包里查字典）。
    let group_map = crate::common::excel::dict_label_map(
        &state.dict_service,
        "sys_job_group",
        crate::common::tenant::tenant_scope(operator.tenant_id()),
    )
    .await;
    let status_map = crate::common::excel::dict_label_map(
        &state.dict_service,
        "sys_common_status",
        crate::common::tenant::tenant_scope(operator.tenant_id()),
    )
    .await;
    let rows: Vec<SysJobLogModel> = rows
        .into_iter()
        .map(|mut r| {
            r.job_group = crate::common::excel::dict_label_or_code(&group_map, &r.job_group);
            if let Some(s) = r.status.as_deref() {
                r.status = Some(crate::common::excel::dict_label_or_code(&status_map, s));
            }
            r
        })
        .collect();

    let columns = crate::service::export_columns::job_log_columns();

    export_to_excel(
        &crate::tr!("excel.sheet.job_log"),
        &crate::tr!("excel.sheet.job_log"),
        &columns,
        &rows,
    )
    .await
}
