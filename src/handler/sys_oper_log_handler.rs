//! 操作日志 Handler（Axum 原生实现）
//!
//! 接口路径对齐前端调用规范：
//! - GET    /monitor/operlog/list          分页查询操作日志
//! - DELETE /monitor/operlog/{operIds}     批量删除操作日志
//! - DELETE /monitor/operlog/clean         清空操作日志
//! - POST   /monitor/operlog/export        导出操作日志列表

use crate::common::extract::LenientForm;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::Response;
use std::net::SocketAddr;
use std::sync::Arc;

use crate::common::config_policy::{self, PolicySlot};
use crate::common::constants::MAX_BATCH_DELETE_SIZE;
use crate::common::error::ServiceError;
use crate::common::excel::{CellValue, ExcelColumn, export_to_excel_with_fields};
use crate::common::{AjaxResult, AppError, TableDataInfo};
use crate::entity::sys_oper_log::Model as SysOperLogModel;
use crate::middleware::Operator;
use crate::service::sys_config_service::SysConfigService;
use crate::service::sys_oper_log_service::{
    AlarmStatusVo, AuditStatsVo, ComplianceReportVo, OperLogQueryDto, OperLogTypeStatsVo,
};
use crate::state::AppState;
use crate::utils::ip::extract_client_ip;
use crate::utils::parse_id_list;
/// 三个告警阈值的键名与默认值：唯一事实源在迁移文件里（种子体与读点共用，杜绝两处手抄）。
use migration::migrations::m20260818_000003_audit_alarm_config::{
    ALARM_FAIL_RATE_THRESHOLD_CONFIG_DEFAULT, ALARM_FAIL_RATE_THRESHOLD_CONFIG_KEY,
    ALARM_FAIL_THRESHOLD_CONFIG_DEFAULT, ALARM_FAIL_THRESHOLD_CONFIG_KEY,
    ALARM_WINDOW_MINUTES_CONFIG_DEFAULT, ALARM_WINDOW_MINUTES_CONFIG_KEY,
};
use utoipa::IntoParams;

/// GET /monitor/operlog/list
/// 分页查询操作日志
#[utoipa::path(
    get,
    path = "/monitor/operlog/list",
    params(OperLogQueryDto),
    responses(
        (status = 200, description = "查询成功", body = TableDataInfo<SysOperLogModel>),
        (status = 500, description = "服务器错误"),
    ),
    tag = "monitor-operlog"
)]
pub async fn list(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Query(query): Query<OperLogQueryDto>,
) -> Result<TableDataInfo<SysOperLogModel>, AppError> {
    let (rows, total) = state
        .oper_log_service
        .get_oper_log_page(
            query,
            crate::common::tenant::tenant_scope(operator.tenant_id()),
        )
        .await?;
    Ok(TableDataInfo::new(total, rows))
}

/// DELETE /monitor/operlog/{operIds}
/// 批量删除操作日志（operIds 为逗号分隔的 ID 字符串）
#[utoipa::path(
    delete,
    path = "/monitor/operlog/{operIds}",
    params(
        ("operIds" = String, Path, description = "操作日志 ID 列表（逗号分隔）")
    ),
    responses(
        (status = 200, description = "删除成功", body = AjaxResult<serde_json::Value>),
        (status = 400, description = "日志 ID 不合法"),
    ),
    tag = "monitor-operlog"
)]
pub async fn remove(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(oper_ids): Path<String>,
) -> Result<AjaxResult<()>, AppError> {
    let ids: Vec<i64> = parse_id_list::<i64>(&oper_ids)?;

    if ids.is_empty() {
        return Err(AppError::bad_request(&crate::tr!(
            "error.oper_log.id_invalid"
        )));
    }
    if ids.len() > MAX_BATCH_DELETE_SIZE {
        return Err(AppError::bad_request(&crate::tr!(
            "error.common.batch_size_exceeded",
            max = MAX_BATCH_DELETE_SIZE
        )));
    }

    // 多租户：租户操作者仅能删除本租户日志；平台（tenant_id=0）全量
    state
        .oper_log_service
        .delete_oper_logs(
            ids,
            crate::common::tenant::tenant_scope(operator.tenant_id()),
        )
        .await?;
    Ok(AjaxResult::success_msg(&crate::tr!("msg.success.delete")))
}

/// 操作日志清理保留最近 N 天（仅删除早于该天数的日志，保证审计合规）
const OPER_LOG_CLEAN_RETAIN_DAYS: i64 = 30;

/// 操作日志清理查询参数（兼容前端 addDateRange 嵌套格式 `params[beginTime]`/`params[endTime]`）
#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
#[serde(rename_all = "camelCase")]
pub struct OperLogCleanQuery {
    /// 清理时间范围起点（`%Y-%m-%d`），与 endTime 同时提供时执行按时间范围清理
    #[serde(alias = "params[beginTime]", default)]
    pub begin_time: Option<String>,
    /// 清理时间范围终点（`%Y-%m-%d`），与 beginTime 同时提供时执行按时间范围清理
    #[serde(alias = "params[endTime]", default)]
    pub end_time: Option<String>,
}

/// DELETE /monitor/operlog/clean
/// 清空操作日志（可选按时间范围清理）
///
/// - 不传时间参数：仅删除 OPER_LOG_CLEAN_RETAIN_DAYS（30）天前的日志，保留最近同天数用于审计
///   （修复 P0-R81-010：原端点物理删除全部日志，违反审计合规）。
/// - 同时传入 `params[beginTime]`/`params[endTime]`（`%Y-%m-%d`，两端均必填）：
///   按时间范围清理 `[begin, end]` 区间日志（`end` 含当日）。只给一侧 ⇒ 400。
/// - 两个参数都为空串视同"未提供"，走上面的保留期清理（前端表单未选日期时会这样回传）。
#[utoipa::path(
    delete,
    path = "/monitor/operlog/clean",
    params(OperLogCleanQuery),
    responses(
        (status = 200, description = "清空成功", body = AjaxResult<serde_json::Value>),
        (status = 400, description = "时间范围参数不完整"),
        (status = 500, description = "服务器错误"),
    ),
    tag = "monitor-operlog"
)]
pub async fn clean(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Query(query): Query<OperLogCleanQuery>,
) -> Result<AjaxResult<serde_json::Value>, AppError> {
    let _gate = crate::common::resource_gate::try_enter(
        crate::common::resource_gate::HeavyEntry::BulkDelete,
    )?;
    // 多租户：租户操作者仅清理本租户日志；平台（tenant_id=0）全量
    let tenant_scope = crate::common::tenant::tenant_scope(operator.tenant_id());
    // 参数判定与 service 侧同一口径（b419 收敛到 `common::cleanup_range` 单一事实源）：
    // 空白串不算"提供"；恰好一侧提供 ⇒ 400（旧实现会按单侧开区间删，物理删除不可逆）。
    let has_range = crate::common::cleanup_range::parse_cleanup_range(
        query.begin_time.as_deref(),
        query.end_time.as_deref(),
    )?
    .is_some();
    // 传入时间范围时执行按时间清理，否则回退保留期清理（保留最近 30 天）
    let affected = if has_range {
        tracing::warn!(
            "操作日志清理（按时间范围）：begin={:?} end={:?}，操作者 = {}",
            query.begin_time,
            query.end_time,
            operator.username()
        );
        state
            .oper_log_service
            .clean_oper_logs_by_range(
                query.begin_time.clone(),
                query.end_time.clone(),
                tenant_scope,
            )
            .await?
    } else {
        // 仅删除 OPER_LOG_CLEAN_RETAIN_DAYS 天前的日志，保留最近同天数用于审计
        let days = OPER_LOG_CLEAN_RETAIN_DAYS;
        tracing::warn!(
            "操作日志清理：仅删除 {} 天前日志，操作者 = {}",
            days,
            operator.username()
        );
        state
            .oper_log_service
            .clean_oper_logs(days, tenant_scope)
            .await?
    };
    Ok(AjaxResult::success(
        serde_json::json!({ "affected": affected }),
    ))
}

/// POST /monitor/operlog/export
/// 导出操作日志列表为 Excel
///
/// 前端 download() 发送 application/x-www-form-urlencoded，使用 Form 提取器
/// 支持可选 `fields` 参数（逗号分隔的表头名称），仅导出指定字段
#[utoipa::path(
    post,
    path = "/monitor/operlog/export",
    request_body(
        content = inline(OperLogExportDto),
        content_type = "application/x-www-form-urlencoded"
    ),
    responses(
        (status = 200, description = "导出成功", content_type = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
        (status = 500, description = "服务器错误"),
    ),
    tag = "monitor-operlog"
)]
pub async fn export(
    State(state): State<Arc<AppState>>,
    // P0-2：提取操作人，用于 taskProgress 定向推送（此前 operator 写死 "system" 且广播全局）
    operator: Operator,
    LenientForm(dto): LenientForm<OperLogExportDto>,
) -> Result<Response, AppError> {
    // 解析可选 fields（逗号分隔）
    let fields: Option<Vec<String>> =
        dto.fields
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|s| {
                s.split(',')
                    .map(|f| f.trim().to_string())
                    .filter(|f| !f.is_empty())
                    .collect::<Vec<_>>()
            });

    let query = OperLogQueryDto {
        // 导出不走分页：`export_oper_logs` 以 `EXPORT_MAX_ROWS` 为取数上限，行数超过时
        // 由 `export_is_truncated` 置 `X-Export-Truncated`。这里给分页字段填常量，
        // 不再把请求里的 `pageSize` 做一遍**从未被 service 读取**的 clamp（b451 记为
        // 死计算，b484 清理）——那会让读代码的人以为导出受请求页大小限制。
        page_num: 1,
        page_size: crate::common::page::EXPORT_MAX_ROWS,
        // 导出 DTO 未暴露排序参数：走默认排序（oper_time DESC）
        order_by_column: None,
        is_asc: None,
        title: dto.title,
        business_type: dto.business_type,
        oper_name: dto.oper_name,
        status: dto.status,
        begin_time: dto.begin_time,
        end_time: dto.end_time,
        last_id: None,
        // 导出 DTO 未暴露租户筛选（导出天然按当前操作者 tenant_scope 隔离）
        tenant_id: None,
    };

    // 长任务进度跟踪：行数较大时创建 sys_task 记录（P0-2：记录操作人 user_id 用于定向推送）
    let operator_id = Some(operator.user_id_i64()?);
    let task_id = if fields.is_some() {
        // 字段选择导出场景才走任务进度（普通全量导出走原有同步路径）
        let dto = crate::service::sys_task_service::TaskCreateDto {
            task_type: "operlog_export".to_string(),
            task_name: crate::tr!("msg.export.oper_log_task"),
            total: 100,
            operator_id,
        };
        // b96：任务记录创建失败不再静默 `.ok()`——导出仍走同步路径，但"任务中心没有
        // 这条导出"必须有痕可查（b90 §4：失败之后谁能看见什么）。只记任务类型与错误，
        // 不落操作人/筛选条件（可能含 PII）。
        match state
            .task_service
            // b417：操作人必须写**真实用户名**（此前硬编码 "system"）。任务中心的
            // "操作人"列与筛选框都读这一列：写成 "system" 后，用户按自己的用户名
            // 筛不到自己发起的导出，列表里还会把用户动作显示成系统任务（归因错误）。
            // 回放路径（`op_recording_replay::start`）一直传的是真实 operator，两条
            // 任务创建链路此前因此不一致。
            .create_task(dto, operator.username(), operator.tenant_id(), &state)
            .await
        {
            Ok(task) => Some(task.task_id),
            Err(e) => {
                tracing::warn!(
                    task_type = "operlog_export",
                    error = %e,
                    "操作日志导出任务记录创建失败，本次导出继续走同步路径（任务中心无进度条目）"
                );
                None
            }
        }
    } else {
        None
    };

    // b74（死面接线，同 §一.8）：任务一旦创建就必须落**终态**。此前查询失败直接 `?` 上抛，
    // sys_task 行永远停在 status="running"（任务中心显示"进行中"、db_state_audit 的
    // 状态机卡死判据长期报 WARN）；`fail_task` / `update_progress` 两个方法因此也零调用者。
    let rows = match state
        .oper_log_service
        .export_oper_logs(
            query,
            crate::common::tenant::tenant_scope(operator.tenant_id()),
        )
        .await
    {
        Ok(rows) => rows,
        Err(e) => {
            if let Some(tid) = task_id
                && let Err(err) = state
                    .task_service
                    .fail_task(
                        tid,
                        crate::common::redact::fold_abs_paths(&e.to_string()),
                        &state,
                    )
                    .await
            {
                // b91：终态更新本身失败必须留痕——否则任务中心永远停在 running，
                // 而 db_state_audit 的卡死判据只能看到症状、看不到成因。
                tracing::warn!(
                    task_id = tid,
                    action = "fail_task",
                    error = %crate::common::redact::fold_abs_paths(&err.to_string()),
                    "导出失败终态未能落库（任务会停在 running）"
                );
            }
            return Err(AppError::from(e));
        }
    };

    // b444：`status` 在界面走 `sys_common_status` 字典
    // （`views/monitor/operlog/index.vue:228` `<dict-tag :options="sys_common_status">`），
    // 导出却手写 `if status == "0" { 正常 } else { 异常 }`——**同一字段第三套词**
    // （界面「成功/失败」、导出「正常/异常」）。b439/b440 立过案的同一族。
    // 导出前一次性读字典改写行数据（`getter` 是函数指针，捕获不到环境）。
    let status_map = crate::common::excel::dict_label_map(
        &state.dict_service,
        "sys_common_status",
        crate::common::tenant::tenant_scope(operator.tenant_id()),
    )
    .await;
    let rows: Vec<SysOperLogModel> = rows
        .into_iter()
        .map(|mut r| {
            if let Some(s) = r.status.as_deref() {
                r.status = Some(crate::common::excel::dict_label_or_code(&status_map, s));
            }
            r
        })
        .collect();

    // 取数完成 = 半程（建任务时 total 取 100，即百分比口径）：此前进度只有 0 → 100 一跳，
    // 大导出期间任务中心与 WS 都看不到中间态
    if let Some(tid) = task_id
        && let Err(err) = state
            .task_service
            .update_progress(tid, 50, Some(100), &state)
            .await
    {
        tracing::warn!(
            task_id = tid,
            action = "update_progress",
            error = %crate::common::redact::fold_abs_paths(&err.to_string()),
            "导出进度更新失败（任务中心不会显示中间态）"
        );
    }

    let columns = [
        ExcelColumn {
            key: "operId",
            header: ("日志编号", "Log ID"),
            getter: |r: &SysOperLogModel| CellValue::Number(r.oper_id as f64),
        },
        ExcelColumn {
            key: "title",
            header: ("模块标题", "Module Title"),
            getter: |r: &SysOperLogModel| {
                CellValue::Text(
                    crate::common::i18n::module_title(r.title.as_deref().unwrap_or_default())
                        .into_owned()
                        .into(),
                )
            },
        },
        ExcelColumn {
            key: "businessType",
            header: ("业务类型", "Business Type"),
            getter: |r: &SysOperLogModel| {
                // b437：此前原样输出数字码（1/2/3/5…），同一张表里"状态"列却是
                // "正常/异常"——审计报告要给人读，数字码要读者自己去查字典。
                // 未登记的码回退成数字串（不得被吞成空串）。
                CellValue::Text(
                    r.business_type
                        .map(|b| crate::common::i18n::oper_business_type(b).into_owned())
                        .unwrap_or_default()
                        .into(),
                )
            },
        },
        ExcelColumn {
            key: "requestMethod",
            header: ("请求方式", "Request Method"),
            getter: |r: &SysOperLogModel| {
                CellValue::Text(r.request_method.clone().unwrap_or_default().into())
            },
        },
        ExcelColumn {
            key: "operName",
            header: ("操作人员", "Operator"),
            getter: |r: &SysOperLogModel| {
                CellValue::Text(r.oper_name.clone().unwrap_or_default().into())
            },
        },
        ExcelColumn {
            key: "operUrl",
            header: ("请求URL", "Request URL"),
            getter: |r: &SysOperLogModel| {
                CellValue::Text(r.oper_url.clone().unwrap_or_default().into())
            },
        },
        ExcelColumn {
            key: "operIp",
            header: ("主机地址", "Host Address"),
            getter: |r: &SysOperLogModel| {
                CellValue::Text(r.oper_ip.clone().unwrap_or_default().into())
            },
        },
        ExcelColumn {
            key: "status",
            header: ("操作状态", "Status"),
            // b444：值已在上方 per-row 翻译成 `sys_common_status` 的标签
            getter: |r: &SysOperLogModel| {
                CellValue::Text(r.status.clone().unwrap_or_default().into())
            },
        },
        ExcelColumn {
            key: "errorMsg",
            header: ("错误消息", "Error Message"),
            getter: |r: &SysOperLogModel| {
                CellValue::Text(r.error_msg.clone().unwrap_or_default().into())
            },
        },
        ExcelColumn {
            key: "operTime",
            header: ("操作时间", "Operation Time"),
            getter: |r: &SysOperLogModel| CellValue::from_opt_datetime(r.oper_time),
        },
        ExcelColumn {
            key: "costTime",
            header: ("消耗时间(ms)", "Cost Time (ms)"),
            getter: |r: &SysOperLogModel| {
                CellValue::Number(r.cost_time.map(|c| c as f64).unwrap_or(0.0))
            },
        },
    ];

    // b441：此前这里硬编码 `false` —— `export_oper_logs` 取数上限是
    // `EXPORT_MAX_ROWS`（5 万），超过就砍断，而截断标记恒 false ⇒ 前端
    // `plugins/download.ts`（b226 已实现消费 `X-Export-Truncated`）永远弹不出
    // 「仅导出部分记录」的警告，用户按残缺数据决策。判据取共享函数，别手写比较式。
    let truncated = crate::common::excel::export_is_truncated(rows.len());
    let resp = match export_to_excel_with_fields(
        &crate::tr!("excel.sheet.oper_log"),
        &crate::tr!("excel.sheet.oper_log"),
        &columns,
        &rows,
        fields.as_deref(),
        truncated,
    )
    .await
    {
        Ok(resp) => resp,
        Err(e) => {
            if let Some(tid) = task_id
                && let Err(err) = state
                    .task_service
                    .fail_task(
                        tid,
                        crate::common::redact::fold_abs_paths(&e.to_string()),
                        &state,
                    )
                    .await
            {
                tracing::warn!(
                    task_id = tid,
                    action = "fail_task",
                    error = %crate::common::redact::fold_abs_paths(&err.to_string()),
                    "导出失败终态未能落库（任务会停在 running）"
                );
            }
            // 该失败已经是 AppError，不再二次 `AppError::from`（clippy 判为无转换的恒等包装）
            return Err(e);
        }
    };

    // 终态改在**工作簿真的生成之后**落：原实现取数完就置 success，生成失败时任务显示
    // "成功"而用户拿不到文件（终态与事实相反）
    if let Some(tid) = task_id
        && let Err(err) = state
            .task_service
            .complete_task(
                tid,
                Some(crate::tr!("msg.export.progress", count = rows.len())),
                &state,
            )
            .await
    {
        tracing::warn!(
            task_id = tid,
            action = "complete_task",
            error = %crate::common::redact::fold_abs_paths(&err.to_string()),
            "导出成功终态未能落库（任务中心会停在 running）"
        );
    }
    Ok(resp)
}

/// 操作日志导出 DTO（筛选项 + fields 字段选择）。
///
/// **不含分页参数**：导出是一次取全量（上限 `EXPORT_MAX_ROWS`），请求里的
/// `pageNum/pageSize` 即使还被旧前端发来也会被 serde 忽略——不把它们写进 DTO，
/// 是为了让 OpenAPI 契约与真实行为一致（b484 清理 b451 登记的死 clamp）。
#[derive(Debug, serde::Deserialize, utoipa::IntoParams, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OperLogExportDto {
    pub title: Option<String>,
    pub business_type: Option<i32>,
    pub oper_name: Option<String>,
    pub status: Option<String>,
    #[serde(alias = "params[beginTime]", default)]
    pub begin_time: Option<String>,
    #[serde(alias = "params[endTime]", default)]
    pub end_time: Option<String>,
    /// 导出字段列表（逗号分隔的表头名称），为空时导出全部字段
    pub fields: Option<String>,
}

/// GET /monitor/operlog/stats
/// 审计大屏综合统计（汇总数据 + 业务类型分布 + 操作人 Top10 + 最近 N 天趋势）
///
/// 查询参数 `days` 同时控制全部分类的统计窗口，默认 7 天（批次十九 P2：与前端
/// 大屏 7/14/30 选择器对齐；此前仅 daily 有窗、其余全历史聚合，口径割裂且随
/// oper_log 总量线性变慢）
#[utoipa::path(
    get,
    path = "/monitor/operlog/stats",
    params(
        ("days" = Option<i64>, Query, description = "统计窗口天数（默认 7）")
    ),
    responses(
        (status = 200, description = "查询成功", body = AjaxResult<AuditStatsVo>),
        (status = 500, description = "服务器错误"),
    ),
    tag = "monitor-operlog"
)]
pub async fn stats(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Query(params): Query<AuditStatsQuery>,
) -> Result<AjaxResult<AuditStatsVo>, AppError> {
    let days = params.days.unwrap_or(7).clamp(1, 365);
    let tenant_scope = crate::common::tenant::tenant_scope(operator.tenant_id());
    let vo = state
        .oper_log_service
        .get_audit_stats(days, tenant_scope)
        .await?;
    Ok(AjaxResult::success(vo))
}

/// GET /monitor/operlog/stats-by-type
/// 操作日志业务类型分布（仪表盘饼图专用聚合接口，G5）
///
/// 替代前端拉取 pageSize=1000 全量明细后在客户端分组的低效做法，
/// 改为后端 GROUP BY business_type 一次性返回各档计数（b437：由四桶扩到
/// `sys_oper_type` 全档——导出/导入/强退/生成代码/清空此前全折进 other）。
///
/// `days`：与 `/monitor/operlog/stats` **同一个窗口语义**（缺省 = 全历史）。
/// 大屏六张图共用一个 7/14/30 选择器，唯独这张不传窗口时它是"上线以来"的数——
/// 与旁边那张"近 7 天"的图并列，读数的人会得出相反结论。
#[utoipa::path(
    get,
    path = "/monitor/operlog/stats-by-type",
    params(
        ("days" = Option<i64>, Query, description = "统计窗口天数（缺省 = 全历史）")
    ),
    responses(
        (status = 200, description = "查询成功", body = AjaxResult<OperLogTypeStatsVo>),
        (status = 500, description = "服务器错误"),
    ),
    tag = "monitor-operlog"
)]
pub async fn stats_by_type(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Query(params): Query<AuditStatsQuery>,
) -> Result<AjaxResult<OperLogTypeStatsVo>, AppError> {
    let tenant_scope = crate::common::tenant::tenant_scope(operator.tenant_id());
    let days = params.days.map(|d| d.clamp(1, 365));
    let vo = state
        .oper_log_service
        .oper_log_type_stats(tenant_scope, days)
        .await?;
    Ok(AjaxResult::success(vo))
}

/// 审计大屏统计查询参数
#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditStatsQuery {
    /// 每日趋势统计天数（默认 30，范围 1-365）
    pub days: Option<i64>,
}

/// GET /monitor/operlog/compliance-report
/// 审计合规报告数据（比 stats 更详细，包含异常事件列表与报告周期元数据）
///
/// 供前端"导出合规报告 PDF"功能调用，一次性返回报告所需的全部数据。
#[utoipa::path(
    get,
    path = "/monitor/operlog/compliance-report",
    params(
        ("days" = Option<i64>, Query, description = "报告周期天数（默认 30，范围 1-365）")
    ),
    responses(
        (status = 200, description = "查询成功", body = AjaxResult<ComplianceReportVo>),
        (status = 500, description = "服务器错误"),
    ),
    tag = "monitor-operlog"
)]
pub async fn compliance_report(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Query(params): Query<AuditStatsQuery>,
) -> Result<AjaxResult<ComplianceReportVo>, AppError> {
    // 全局并发上限（AGENTS A-2 背压）：合规报表按窗口全量读 + 逐条脱敏，
    // 成本随天数线性放大且由调用方选窗口 ⇒ 闸满立即 429，不排队（人类可重来）。
    let _gate = crate::common::resource_gate::try_enter(
        crate::common::resource_gate::HeavyEntry::ComplianceReport,
    )?;
    let days = params.days.unwrap_or(30).clamp(1, 365);
    let tenant_scope = crate::common::tenant::tenant_scope(operator.tenant_id());
    let vo = state
        .oper_log_service
        .get_compliance_report(days, tenant_scope)
        .await?;
    Ok(AjaxResult::success(vo))
}

/// 异常操作告警查询参数
///
/// 阈值优先级：显式参数 > 系统配置(sys_config) > 内置默认值。
/// 系统配置键：
/// - sys.audit.alarm.window_minutes      窗口分钟数（默认 5）
/// - sys.audit.alarm.fail_threshold      同一对象失败次数阈值（默认 5）
/// - sys.audit.alarm.fail_rate_threshold 失败率百分比阈值（默认 30）
///
/// 「读不出来」不走默认值：三个阈值都经 `common::config_policy` 的槽位读取，读不出来沿用
/// 本进程最后一次成功读取的那一档，只有从未读过才落回种子默认（口径见该模块说明；
/// 槽位本身是本文件私有的 `ALARM_WINDOW_SLOT` 等三个 `PolicySlot`，不对外链）。
#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlarmStatusQuery {
    /// 时间窗口（分钟，1-1440）
    pub window_minutes: Option<i64>,
    /// 失败次数阈值
    pub fail_threshold: Option<i64>,
    /// 失败率（百分比）阈值
    pub fail_rate_threshold: Option<i64>,
}

/// 三个告警阈值各自的快照槽位（b157 项 1：都是平台层键，作用域恒为 `platform`）。
///
/// 阈值本身是"这次查询用哪一档灵敏度"的事实。读不出来时折成内置默认，等于把管理员调过的
/// 灵敏度悄悄换成出厂值，而界面、日志、`/metrics` 三层同时看不出灵敏度变了——沿用上一次的
/// 值才是"那档灵敏度仍在执行"。三个键各一份槽位：一份槽位装三个键就没有"哪个键的快照"可言。
static ALARM_WINDOW_SLOT: PolicySlot<i64> = PolicySlot::new();
static ALARM_FAIL_SLOT: PolicySlot<i64> = PolicySlot::new();
static ALARM_FAIL_RATE_SLOT: PolicySlot<i64> = PolicySlot::new();

/// 种子默认档 → `i64`：解析不出来取**区间下界**。
///
/// 下界是"最灵敏的那一档"（窗口 1 分钟 / 阈值 1 次 / 失败率 0%）——种子文本坏了属于
/// 配置侧事故，此时宁可多报不可漏报；取上界则等于把告警静默关掉（方向必须是"向报错倾斜"）。
fn alarm_seed_default(seed: &str, range: (i64, i64)) -> i64 {
    seed.trim()
        .parse::<i64>()
        .unwrap_or(range.0)
        .clamp(range.0, range.1)
}

/// 一次读 → 生效阈值：缺失 / 非数字 ⇒ 默认档；越界 ⇒ 夹进合法区间。
///
/// 抽成纯函数是因为"管理员填了个 `30s` 进去"这种形状只有直接喂进来才判得动，
/// 而它必须与生产解析闭包**同源**（两份实现必漂）。
fn alarm_value(raw: Option<&str>, parsed_default: i64, range: (i64, i64)) -> i64 {
    raw.and_then(|v| v.trim().parse::<i64>().ok())
        .unwrap_or(parsed_default)
        .clamp(range.0, range.1)
}

/// 读一个告警阈值：解析失败（非数字 / 空）按文档默认档，并夹到合法区间。
///
/// `default` 取自迁移种子体（`{KEY, DEFAULT}` 常量对），不在此另写字面量；夹取区间是
/// 展示层的护栏（越界值不得把整屏统计带偏），因此放在通道之后而不是 `parse` 之前。
async fn alarm_threshold(
    slot: &PolicySlot<i64>,
    config_key: &'static str,
    seed_default: &'static str,
    service: &SysConfigService,
    range: (i64, i64),
) -> i64 {
    let parsed_default = alarm_seed_default(seed_default, range);
    config_policy::read(
        slot,
        config_key,
        service,
        None,
        parsed_default,
        move |raw| alarm_value(raw, parsed_default, range),
    )
    .await
    .value
}

/// GET /monitor/operlog/alarm-status
/// 异常操作告警状态检测（失败率 + 操作人/模块失败 Burst）
#[utoipa::path(
    get,
    path = "/monitor/operlog/alarm-status",
    responses(
        (status = 200, description = "查询成功", body = AjaxResult<AlarmStatusVo>),
        (status = 500, description = "服务器错误"),
    ),
    tag = "monitor-operlog"
)]
pub async fn alarm_status(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Query(params): Query<AlarmStatusQuery>,
) -> Result<AjaxResult<AlarmStatusVo>, AppError> {
    // 读系统配置（带默认值）：显式参数优先；未给参数时取配置值，读不出来沿用本进程
    // 上一次成功读取的那一档（见 `alarm_threshold`），只有从未读过才落回种子默认。
    let window_minutes = match params.window_minutes {
        Some(v) => v.clamp(1, 1440),
        None => {
            // 多租户 Phase 3：告警阈值为 platform_only 安全底线，无操作人上下文，按平台默认层读取（None）
            alarm_threshold(
                &ALARM_WINDOW_SLOT,
                ALARM_WINDOW_MINUTES_CONFIG_KEY,
                ALARM_WINDOW_MINUTES_CONFIG_DEFAULT,
                &state.config_service,
                (1, 1440),
            )
            .await
        }
    };
    let fail_threshold = match params.fail_threshold {
        Some(v) => v.max(1),
        None => {
            // 多租户 Phase 3：告警阈值为 platform_only 安全底线，无操作人上下文，按平台默认层读取（None）
            alarm_threshold(
                &ALARM_FAIL_SLOT,
                ALARM_FAIL_THRESHOLD_CONFIG_KEY,
                ALARM_FAIL_THRESHOLD_CONFIG_DEFAULT,
                &state.config_service,
                (1, i64::MAX),
            )
            .await
        }
    };
    let fail_rate_threshold = match params.fail_rate_threshold {
        Some(v) => v.clamp(0, 100),
        None => {
            // 多租户 Phase 3：告警阈值为 platform_only 安全底线，无操作人上下文，按平台默认层读取（None）
            alarm_threshold(
                &ALARM_FAIL_RATE_SLOT,
                ALARM_FAIL_RATE_THRESHOLD_CONFIG_KEY,
                ALARM_FAIL_RATE_THRESHOLD_CONFIG_DEFAULT,
                &state.config_service,
                (0, 100),
            )
            .await
        }
    };

    let tenant_scope = crate::common::tenant::tenant_scope(operator.tenant_id());
    let vo = state
        .oper_log_service
        .get_alarm_status(
            window_minutes,
            fail_threshold,
            fail_rate_threshold,
            tenant_scope,
        )
        .await?;
    Ok(AjaxResult::success(vo))
}

/// GET /monitor/operlog/verify-chain
/// 校验操作日志防篡改 HMAC 链完整性（全量，跨租户）
///
/// 批次十九（链感知保留）：从链首逐节点重算 HMAC-SHA256 并与库内 chain_hash 比对，
/// 首个不匹配即报断裂位置；被保留期清理 / 手动清理物理删除的区间由锚点
/// （sys_log_archive_anchor）登记的被删尾行 hash 续接校验——`gap_count > 0` 且
/// `valid = true` 表示存在清理缺口但整体校验通过，仅真篡改报 `valid = false`。
#[utoipa::path(
    get,
    path = "/monitor/operlog/verify-chain",
    responses(
        (status = 200, description = "校验完成（valid=false 时携带断裂位置；gap_count>0 表示含清理缺口）", body = crate::common::AjaxResult<crate::service::sys_oper_log_service::ChainVerifyVo>),
        (status = 400, description = "链能力未启用"),
        (status = 500, description = "服务器错误"),
    ),
    tag = "monitor-operlog"
)]
pub async fn verify_chain(
    State(state): State<Arc<AppState>>,
    operator: Operator,
) -> Result<AjaxResult<crate::service::sys_oper_log_service::ChainVerifyVo>, AppError> {
    // 批次十九收尾：verify-chain 收紧为平台专属——链哈希跨租户全局串联，校验结果
    // （checked 全平台链节点数）对租户即泄漏面。路由已挂平台专属前缀 perm
    // （monitor:operlogArchive:verify，租户授权剔除自动收口），handler 内 tenant_id=0
    // 双保险；前端按钮按 perms 显示，无"菜单可见请求 403"假入口。
    if operator.tenant_id() != 0 {
        return Err(AppError::from(ServiceError::forbidden(&crate::tr!(
            "error.oper_log.verify_platform_only"
        ))));
    }
    // b240：全表读 + 逐条 HMAC 重算，成本线性于日志量——b89 立资源闸时漏了这一条。
    // 按 A.2「人类可重来的动作 ⇒ 取拒绝」：闸满立即 429，不排队。
    let _gate = crate::common::resource_gate::try_enter(
        crate::common::resource_gate::HeavyEntry::ChainVerify,
    )?;
    let vo = state.oper_log_service.verify_chain().await?;
    Ok(AjaxResult::success(vo))
}

/// GET /monitor/operlog/archive-anchors
/// 归档锚点分页列表（批次十九收尾：归档下载 UI 的数据源）
///
/// 平台专属（同归档下载：全租户混合合规数据 + handler 内 tenant_id=0 双保险）。
#[utoipa::path(
    get,
    path = "/monitor/operlog/archive-anchors",
    params(
        ("pageNum" = Option<u64>, Query, description = "页码（默认 1）"),
        ("pageSize" = Option<u64>, Query, description = "页大小（默认 20，上限 100）")
    ),
    responses(
        (status = 200, description = "查询成功", body = TableDataInfo<crate::entity::sys_log_archive_anchor::Model>),
        (status = 403, description = "非平台管理员"),
        (status = 500, description = "服务器错误"),
    ),
    tag = "monitor-operlog"
)]
pub async fn archive_anchors(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Query(params): Query<AnchorListQuery>,
) -> Result<TableDataInfo<crate::entity::sys_log_archive_anchor::Model>, AppError> {
    if operator.tenant_id() != 0 {
        return Err(AppError::from(ServiceError::forbidden(&crate::tr!(
            "error.oper_log.archive_platform_only"
        ))));
    }
    let page_num = params.page_num.unwrap_or(1);
    let page_size = params.page_size.unwrap_or(20);
    let (rows, total) = state
        .oper_log_service
        .list_archive_anchors(page_num, page_size)
        .await?;
    Ok(TableDataInfo::new(total, rows))
}

/// 归档锚点列表查询参数
///
/// b425：平台查询参数统一 camelCase（`pageNum` / `pageSize`），本 DTO 此前只认
/// `page_num` / `page_size`——按约定拼参数的调用方会被 axum 的 Query 拒绝成
/// **400「请求参数解析失败」（不点名缺哪个字段）**。`alias` 保留旧名 ⇒ 现有调用零改动。
#[derive(Debug, Clone, serde::Deserialize, IntoParams)]
#[serde(rename_all = "camelCase")]
pub struct AnchorListQuery {
    /// 页码（默认 1）
    #[serde(alias = "page_num")]
    pub page_num: Option<u64>,
    /// 页大小（默认 20，上限 100）
    #[serde(alias = "page_size")]
    pub page_size: Option<u64>,
}

/// GET /monitor/operlog/archive/{anchorId}
/// 下载清理锚点关联的归档对象（JSONL，批次十九链感知保留）
///
/// 多租户与权限（全局铁律）：
/// - 归档数据是**全租户混合**的平台合规资产（cleanup 平台视角删除），仅平台管理员
///   （tenant_id = 0）可下载，租户操作者一律 403；
/// - perms `monitor:operlogArchive:download` 已登记 `PLATFORM_ONLY_PERM_PREFIXES`
///   （租户角色授权剔除机制自动收口），路由由 PERM_ROUTE_TABLE 门控。
#[utoipa::path(
    get,
    path = "/monitor/operlog/archive/{anchorId}",
    params(
        ("anchorId" = i64, Path, description = "清理锚点 ID")
    ),
    responses(
        (status = 200, description = "下载成功", content_type = "application/octet-stream"),
        (status = 400, description = "该锚点未关联归档对象（delete 模式清理）"),
        (status = 403, description = "非平台管理员"),
        (status = 404, description = "锚点或归档对象不存在"),
    ),
    tag = "monitor-operlog"
)]
pub async fn archive_download(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(anchor_id): Path<i64>,
) -> Result<Response, AppError> {
    // 归档下载单卷上限 512 MB（`ARCHIVE_MAX_BYTES`），但"上限"只封单次体积、
    // 不封并发：多路同时读盘会互相把吞吐吃光。A-2 要求的是另一半——全局并发闸。
    let _gate = crate::common::resource_gate::try_enter(
        crate::common::resource_gate::HeavyEntry::ArchiveDownload,
    )?;
    if operator.tenant_id() != 0 {
        return Err(AppError::from(ServiceError::forbidden(&crate::tr!(
            "error.oper_log.archive_platform_only"
        ))));
    }
    let storage = state.resolve_storage().await?;
    let (key, bytes) = state
        .oper_log_service
        .read_archive_object(anchor_id, &storage)
        .await?;

    // b137：合规归档（全租户混合的审计数据）下载同样是 GET 外带面，而 oper_log 中间件
    // 只记写方法。对象已读出、响应即将返回时才留痕（失败路径不落审计）。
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
            kind: crate::common::egress_audit::EgressKind::OperLogArchive,
            oper_url: format!("/monitor/operlog/archive/{anchor_id}"),
            oper_param: serde_json::json!({ "anchorId": anchor_id }),
            detail: serde_json::json!({ "objectKey": key, "size": bytes.len() }),
            target_tenant_id: None,
        },
    );

    // b139：走单一实现。`key` 是对象存储键（可能含非 ASCII 前缀），此前失败会静默
    // 回落到固定名 `oper-log-archive.jsonl`。
    let mut response = Response::new(bytes.into());
    *response.status_mut() = StatusCode::OK;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    // b365：下载响应头对（归档 JSONL 的保存名此前只有 Content-Disposition，SPA 读不到）
    crate::common::http_download::apply_download_headers(
        response.headers_mut(),
        &key,
        "oper-log-archive.jsonl",
    );
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::{alarm_seed_default, alarm_value};
    use crate::common::prod_scan::{Scan, prod_file};

    /// 生产码视图里"任务状态被 `let _ =` 静默吞掉"的行号（缺陷形状，b90 之前四处）。
    fn silent_state_drop_lines(text: &str) -> Vec<usize> {
        text.lines()
            .enumerate()
            .filter(|(_, line)| line.contains("let _ = state"))
            .map(|(i, _)| i + 1)
            .collect()
    }

    /// b91：导出任务一旦创建就必须落终态。`fail_task` / `complete_task` / `update_progress`
    /// 的 Err 此前被 `let _ =` 吞掉 ⇒ 任务停在 running，而 db_state_audit 只能看到卡死症状。
    /// 本锁同时钉"不得回到静默形状"与"四处调用仍在采集面里"（否则 0 处静默是空集算术）。
    #[test]
    fn task_transitions_must_not_be_silently_ignored() {
        let text = prod_file("src/handler/sys_oper_log_handler.rs", &Scan::default()).text();
        let hits = silent_state_drop_lines(&text);
        assert!(
            hits.is_empty(),
            "任务状态更新不得再用 `let _ =` 吞掉，命中行: {hits:?}"
        );
        assert!(
            text.matches(".task_service").count() >= 5,
            "采集面里必须能看到创建 + 四处终态调用（少了就是判据读错了文件）"
        );
        assert_eq!(
            text.matches("action = \"fail_task\"").count(),
            2,
            "两条失败出口都必须留痕"
        );
        assert_eq!(
            text.matches("action = \"update_progress\"").count(),
            1,
            "进度更新失败必须留痕"
        );
        assert_eq!(
            text.matches("action = \"complete_task\"").count(),
            1,
            "成功终态失败必须留痕"
        );

        // 合成双向：缺陷形状必须被抓、合规写法必须不报（否则"真实树 0 处"可能只是判据失灵）
        assert_eq!(
            silent_state_drop_lines("let _ = state\n    .task_service"),
            vec![1]
        );
        assert!(
            silent_state_drop_lines("if let Err(err) = state\n    .task_service").is_empty(),
            "合规写法不得误报"
        );
    }

    /// b417：导出任务的**操作人**必须是真实用户，不得再写死 `"system"`。
    ///
    /// 立案证据（真机）：`POST /monitor/operlog/export`（带 fields）后
    /// `GET /system/task/list?taskType=operlog_export` 返回
    /// `operator="system"` + `operatorId=1`——同一行里"操作人是系统"与"操作人 id 是
    /// 当前用户"自相矛盾。后果：任务中心的"操作人"列把用户动作显示成系统任务，
    /// 按操作人筛选（`TaskQueryDto.operator` 走 like）永远搜不到自己的导出；
    /// 回放路径（`op_recording_replay::start`）一直传真实 operator，两条链路不一致。
    ///
    /// 本锁读生产视图并**双向**断言：合规写法必须在、缺陷写法必须不在
    /// （只判前者时，把两种写法都留着也照样绿）。
    #[test]
    fn export_task_operator_is_the_real_username() {
        let text = prod_file("src/handler/sys_oper_log_handler.rs", &Scan::default()).text();
        assert!(
            text.contains(".create_task(dto, operator.username(), operator.tenant_id(), &state)"),
            "导出任务必须把真实用户名写进 sys_task.operator"
        );
        assert!(
            !text.contains(".create_task(dto, \"system\""),
            "任务操作人不得硬编码 system（任务中心按该列筛选/展示）"
        );
    }

    /// b157 项 1：告警阈值的三种读结局必须给出**可区分**的档位。
    ///
    /// 判据取"值"而不是"有没有值"：`Some("30s")`（管理员手滑）与 `None`（没这一行）
    /// 在旧形状 `_ => 默认` 下同形；夹取方向也必须钉住——种子文本坏了取下界（最灵敏档，
    /// 宁可多报），而不是上界（那等于把告警静默关掉）。
    #[test]
    fn alarm_threshold_parsing_clamps_and_fails_toward_reporting() {
        let range = (1i64, 1440i64);
        // 合法值原样生效（两端空白清掉）
        assert_eq!(alarm_value(Some(" 30 "), 5, range), 30);
        // 非数字 / 空 ⇒ 默认档：不得把垃圾值当 0 用（0 会被夹成下界 = 每 1 分钟告警）
        assert_eq!(alarm_value(Some("30s"), 5, range), 5);
        assert_eq!(alarm_value(Some(""), 5, range), 5);
        // 越界 ⇒ 夹进合法区间（上限方向）
        assert_eq!(alarm_value(Some("99999"), 5, range), 1440);
        // 下界方向的负值同样夹住，不得把窗口变成负数
        assert_eq!(alarm_value(Some("-5"), 5, range), 1);
        // 种子默认文本本身坏了 ⇒ 取区间下界（最灵敏），而不是上界或 0
        assert_eq!(alarm_seed_default("abc", range), 1);
        assert_eq!(alarm_seed_default(" 8 ", range), 8);
        assert_eq!(alarm_seed_default("99999", range), 1440);
        // 失败率档的区间含 0 ⇒ 0 是合法值，不得被"非零才生效"的写法吞掉
        let rate = (0i64, 100i64);
        assert_eq!(alarm_value(Some("0"), 30, rate), 0, "0% 阈值必须能配出来");
        assert_eq!(alarm_value(Some("150"), 30, rate), 100);
    }
}
