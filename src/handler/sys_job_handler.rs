// stepby-axum/src/handler/sys_job_handler.rs
//! 定时任务管理 Handler（Axum 原生实现）
//!
//! 接口路径对齐前端调用规范：
//! - GET    /monitor/job/list           分页查询任务
//! - GET    /monitor/job/{jobId}        查询任务详情
//! - POST   /monitor/job                新增任务
//! - PUT    /monitor/job                修改任务
//! - DELETE /monitor/job/{jobIds}       批量删除任务
//! - PUT    /monitor/job/changeStatus   切换任务状态
//! - PUT    /monitor/job/run            手动执行一次
//! - POST   /monitor/job/export         导出任务列表

use crate::common::extract::LenientForm;
use axum::extract::{Path, Query, State};
use axum::response::Response;
use std::sync::Arc;

use crate::common::ValidatedJson;
use crate::common::constants::MAX_BATCH_DELETE_SIZE;
use crate::common::excel::{CellValue, ExcelColumn, export_to_excel};
use crate::common::{AjaxResult, AppError, TableDataInfo};
use crate::middleware::Operator;
use crate::service::sys_job_service::{
    JobAddDto, JobEditDto, JobQueryDto, JobRunDto, JobStatusDto, JobVo,
};
use crate::state::AppState;
use crate::utils::parse_id_list;

/// GET /monitor/job/list
/// 分页查询任务
#[utoipa::path(
    get,
    path = "/monitor/job/list",
    params(JobQueryDto),
    responses(
        (status = 200, description = "查询成功", body = TableDataInfo<JobVo>),
        (status = 500, description = "服务器错误"),
    ),
    tag = "monitor-job"
)]
pub async fn list(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Query(query): Query<JobQueryDto>,
) -> Result<TableDataInfo<JobVo>, AppError> {
    let (rows, total) = state
        .job_service
        .get_job_page(
            query,
            crate::common::tenant::tenant_scope(operator.tenant_id()),
        )
        .await?;
    Ok(TableDataInfo::new(total, rows))
}

/// GET /monitor/job/{jobId}
/// 查询任务详情
#[utoipa::path(
    get,
    path = "/monitor/job/{jobId}",
    params(
        ("jobId" = i64, Path, description = "任务 ID")
    ),
    responses(
        (status = 200, description = "查询成功", body = AjaxResult<JobVo>),
        (status = 404, description = "任务不存在"),
    ),
    tag = "monitor-job"
)]
pub async fn get_info_by_id(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(job_id): Path<i64>,
) -> Result<AjaxResult<JobVo>, AppError> {
    let vo = state
        .job_service
        .get_job_by_id_scoped(
            job_id,
            crate::common::tenant::tenant_scope(operator.tenant_id()),
        )
        .await?;
    Ok(AjaxResult::success(vo))
}

/// POST /monitor/job
/// 新增任务
#[utoipa::path(
    post,
    path = "/monitor/job",
    request_body = JobAddDto,
    responses(
        (status = 200, description = "新增成功", body = AjaxResult<crate::common::NoData>),
        (status = 400, description = "参数错误或 cron 表达式不合法"),
    ),
    tag = "monitor-job"
)]
pub async fn add(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    ValidatedJson(dto): ValidatedJson<JobAddDto>,
) -> Result<AjaxResult<crate::common::NoData>, AppError> {
    state
        .job_service
        .add_job(dto, operator.username(), operator.tenant_id())
        .await?;
    Ok(AjaxResult::success_msg(&crate::tr!("msg.success.add")))
}

/// PUT /monitor/job
/// 修改任务
#[utoipa::path(
    put,
    path = "/monitor/job",
    request_body = JobEditDto,
    responses(
        (status = 200, description = "修改成功", body = AjaxResult<crate::common::NoData>),
        (status = 400, description = "参数错误"),
        (status = 404, description = "任务不存在"),
    ),
    tag = "monitor-job"
)]
pub async fn edit(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    ValidatedJson(dto): ValidatedJson<JobEditDto>,
) -> Result<AjaxResult<crate::common::NoData>, AppError> {
    state
        .job_service
        .edit_job(dto, operator.username(), operator.tenant_id())
        .await?;
    Ok(AjaxResult::success_msg(&crate::tr!("msg.success.edit")))
}

/// DELETE /monitor/job/{jobIds}
/// 批量删除任务（jobIds 为逗号分隔的 ID 字符串）
#[utoipa::path(
    delete,
    path = "/monitor/job/{jobId}",
    params(
        ("jobId" = String, Path, description = "任务 ID 列表（逗号分隔）")
    ),
    responses(
        (status = 200, description = "删除成功", body = AjaxResult<crate::common::NoData>),
        (status = 400, description = "任务 ID 不合法"),
    ),
    tag = "monitor-job"
)]
pub async fn remove(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(job_ids): Path<String>,
) -> Result<AjaxResult<crate::common::NoData>, AppError> {
    let ids: Vec<i64> = parse_id_list::<i64>(&job_ids)?;

    if ids.is_empty() {
        return Err(AppError::bad_request(&crate::tr!("error.job.id_invalid")));
    }
    if ids.len() > MAX_BATCH_DELETE_SIZE {
        return Err(AppError::bad_request(&crate::tr!(
            "error.common.batch_size_exceeded",
            max = MAX_BATCH_DELETE_SIZE
        )));
    }

    state
        .job_service
        .delete_jobs(ids, operator.username(), operator.tenant_id())
        .await?;
    Ok(AjaxResult::success_msg(&crate::tr!("msg.success.delete")))
}

/// PUT /monitor/job/changeStatus
/// 切换任务状态
#[utoipa::path(
    put,
    path = "/monitor/job/changeStatus",
    request_body = JobStatusDto,
    responses(
        (status = 200, description = "状态修改成功", body = AjaxResult<crate::common::NoData>),
        (status = 400, description = "参数错误"),
    ),
    tag = "monitor-job"
)]
pub async fn change_status(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    ValidatedJson(dto): ValidatedJson<JobStatusDto>,
) -> Result<AjaxResult<crate::common::NoData>, AppError> {
    state
        .job_service
        .change_status(dto, operator.tenant_id())
        .await?;
    Ok(AjaxResult::success_msg(&crate::tr!(
        "msg.success.status_change"
    )))
}

/// PUT /monitor/job/run
/// 手动执行一次
#[utoipa::path(
    put,
    path = "/monitor/job/run",
    request_body = JobRunDto,
    responses(
        (status = 200, description = "执行成功", body = AjaxResult<crate::service::sys_job_service::JobRunReportVo>),
        (status = 400, description = "参数错误"),
        (status = 404, description = "任务不存在"),
    ),
    tag = "monitor-job"
)]
pub async fn run(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    ValidatedJson(dto): ValidatedJson<JobRunDto>,
) -> Result<AjaxResult<crate::service::sys_job_service::JobRunReportVo>, AppError> {
    // b415：返回**执行结局**而不是"已派发"。失败结局由 service 以 4xx + 原因返回
    // （request 层统一弹错），成功时带上与 job_log 同源的说明（含耗时）。
    let report = state
        .job_service
        .run_job_once(dto, operator.tenant_id())
        .await?;
    Ok(AjaxResult::success(report))
}

/// POST /monitor/job/export
/// 导出任务列表为 Excel（返回二进制 xlsx 流，对齐前端 proxy.download 的 blob 期望）
///
/// 前端 download() 发送 application/x-www-form-urlencoded，使用 Form 提取器
#[utoipa::path(
    post,
    path = "/monitor/job/export",
    request_body(content = inline(JobQueryDto), content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 200, description = "导出成功", content_type = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
        (status = 500, description = "服务器错误"),
    ),
    tag = "monitor-job"
)]
pub async fn export(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    LenientForm(query): LenientForm<JobQueryDto>,
) -> Result<Response, AppError> {
    let rows = state
        .job_service
        .export_jobs(
            query,
            crate::common::tenant::tenant_scope(operator.tenant_id()),
        )
        .await?;

    // b440：`jobGroup` 在界面上走 `sys_job_group` 字典（DEFAULT→默认、SYSTEM→系统），
    // 而本列原先只写 `r.job.job_group.clone()` ⇒ 导出文件与界面不是同一套词
    // （同文件的 `misfirePolicy` / `concurrent` 都有 tr! 翻译，只有这一列漏了，
    // 说明是遗漏而不是设计选择）。这里在导出前把 code 换成标签。
    let group_map = crate::common::excel::dict_label_map(
        &state.dict_service,
        "sys_job_group",
        crate::common::tenant::tenant_scope(operator.tenant_id()),
    )
    .await;
    let rows: Vec<JobVo> = rows
        .into_iter()
        .map(|mut r| {
            r.job.job_group =
                crate::common::excel::dict_label_or_code(&group_map, &r.job.job_group);
            r
        })
        .collect();

    let columns = [
        ExcelColumn {
            key: "jobId",
            header: ("任务编号", "Job ID"),
            getter: |r: &JobVo| CellValue::Number(r.job.job_id as f64),
        },
        ExcelColumn {
            key: "jobName",
            header: ("任务名称", "Job Name"),
            getter: |r: &JobVo| CellValue::Text(r.job.job_name.clone().into()),
        },
        ExcelColumn {
            key: "jobGroup",
            header: ("任务组名", "Job Group"),
            getter: |r: &JobVo| CellValue::Text(r.job.job_group.clone().into()),
        },
        ExcelColumn {
            key: "invokeTarget",
            header: ("调用目标字符串", "Invoke Target"),
            getter: |r: &JobVo| CellValue::Text(r.job.invoke_target.clone().into()),
        },
        ExcelColumn {
            key: "cronExpression",
            header: ("cron表达式", "Cron Expression"),
            getter: |r: &JobVo| {
                CellValue::Text(r.job.cron_expression.clone().unwrap_or_default().into())
            },
        },
        ExcelColumn {
            key: "misfirePolicy",
            header: ("错误策略", "Misfire Policy"),
            getter: |r: &JobVo| {
                CellValue::Text(
                    match r.job.misfire_policy.as_deref() {
                        Some("0") => crate::tr!("common.job.misfire_default"),
                        Some("1") => crate::tr!("common.job.misfire_immediate"),
                        Some("2") => crate::tr!("common.job.misfire_once"),
                        Some("3") => crate::tr!("common.job.misfire_give_up"),
                        _ => String::new(),
                    }
                    .into(),
                )
            },
        },
        ExcelColumn {
            key: "concurrent",
            header: ("并发执行", "Concurrent"),
            getter: |r: &JobVo| {
                CellValue::Text(
                    match r.job.concurrent.as_deref() {
                        Some("0") => crate::tr!("common.job.concurrent_allow"),
                        Some("1") => crate::tr!("common.job.concurrent_forbid"),
                        _ => String::new(),
                    }
                    .into(),
                )
            },
        },
        ExcelColumn {
            key: "status",
            header: ("状态", "Status"),
            getter: |r: &JobVo| {
                CellValue::Text(
                    if r.job.status.as_deref() == Some("0") {
                        crate::tr!("common.status.normal")
                    } else {
                        crate::tr!("common.status.disabled")
                    }
                    .into(),
                )
            },
        },
        ExcelColumn {
            key: "nextValidTime",
            header: ("下次执行时间", "Next Run Time"),
            getter: |r: &JobVo| {
                CellValue::Text(r.next_valid_time.clone().unwrap_or_default().into())
            },
        },
        ExcelColumn {
            key: "remark",
            header: ("备注", "Remark"),
            getter: |r: &JobVo| CellValue::Text(r.job.remark.clone().unwrap_or_default().into()),
        },
    ];

    export_to_excel(
        &crate::tr!("excel.sheet.job"),
        &crate::tr!("excel.sheet.job"),
        &columns,
        &rows,
    )
    .await
}

#[cfg(test)]
mod b440_dict_export_tests {
    //! 导出口径形状锁（b440）。
    //!
    //! 缺陷本体：界面上的"任务组名"走 `sys_job_group` 字典（`DEFAULT`→默认、
    //! `SYSTEM`→系统），而两处导出（任务列表 / 调度日志）的列只写了
    //! `r.job_group.clone()` ⇒ 导出 Excel 与界面不是同一套词。
    //! 同文件的 `misfirePolicy` / `concurrent` 都有 `tr!` 翻译，只有这一列漏了
    //! ⇒ 是遗漏而不是设计选择。
    //!
    //! 为什么用源码判据：`ExcelColumn::getter` 是函数指针，真正的取值发生在
    //! 导出整条链（DB → xlsx → 解析回来）末端；为一条"列定义里少了翻译"的判据
    //! 拖 DB + 权限 + 文件 IO 不划算。这里观测的是**声明面**，与缺陷形态严格对应。

    use crate::common::excel;

    #[test]
    fn job_group_is_translated_before_export_in_both_handlers() {
        // 两个 handler 各自的导出函数里，`job_group` 列必须经过字典翻译。
        for (file, src, fn_name) in [
            (
                "sys_job_handler.rs",
                include_str!("sys_job_handler.rs"),
                "export",
            ),
            (
                "sys_job_log_handler.rs",
                include_str!("sys_job_log_handler.rs"),
                "export",
            ),
        ] {
            let body = fn_body(src, fn_name);
            assert!(
                body.contains("dict_label_map"),
                "{file}::export 未调用 dict_label_map —— jobGroup 会导出成原始 code \
                 DEFAULT/SYSTEM，与界面上的「默认/系统」不是同一套词"
            );
            assert!(
                body.contains("sys_job_group"),
                "{file}::export 未按 sys_job_group 字典翻译 —— 翻译了别的字段等于没修"
            );
            assert!(
                body.contains("dict_label_or_code"),
                "{file}::export 未走 dict_label_or_code —— 未命中时的语义必须只定义一次"
            );
        }
    }

    /// 反向控制组：`fn_body` 确实切到了导出函数（否则上面三条在切片失败时也会绿）。
    #[test]
    fn fn_body_really_slices_the_export_function() {
        let src = include_str!("sys_job_handler.rs");
        let body = fn_body(src, "export");
        assert!(
            body.contains("ExcelColumn"),
            "切片没拿到列清单 —— 上面的判据不可信"
        );
        assert!(body.contains("export_to_excel"), "切片没覆盖到导出调用");
    }

    /// `dict_label_or_code` 的语义：命中给标签、未命中给原值（**不是空串**）。
    ///
    /// 未命中回退成空串会让"字典里没有这一档"在导出文件里表现为空白单元格，
    /// 比显示 code 更不可诊断——这是本判据存在的原因。
    #[test]
    fn unmatched_code_falls_back_to_the_code_not_empty() {
        let mut map = std::collections::HashMap::new();
        map.insert("DEFAULT".to_string(), "默认".to_string());

        assert_eq!(excel::dict_label_or_code(&map, "DEFAULT"), "默认");
        assert_eq!(
            excel::dict_label_or_code(&map, "UNKNOWN_GROUP"),
            "UNKNOWN_GROUP",
            "未命中的 code 必须原样返回，不得变成空串"
        );
        assert_eq!(excel::dict_label_or_code(&map, ""), "", "空值原样返回");
    }

    /// 取某个 `pub async fn <name>` 的函数体（大括号配平）。
    fn fn_body<'a>(src: &'a str, name: &str) -> &'a str {
        let anchor = format!("pub async fn {name}(");
        let start = src
            .find(&anchor)
            .unwrap_or_else(|| panic!("找不到函数 {name} —— 名称变了要同步本判据"));
        let rest = &src[start..];
        let open = rest.find('{').expect("函数体缺 {");
        let mut depth = 0usize;
        let mut end = None;
        for (i, c) in rest.char_indices().skip(open) {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(i);
                        break;
                    }
                }
                _ => {}
            }
        }
        &rest[..end.expect("函数体括号不配平") + 1]
    }
}
