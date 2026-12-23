// stepby-axum/src/service/async_export_service.rs
//! 通用异步大导出（b632）。
//!
//! ## 为什么需要它
//!
//! 现有 17 条导出端点全部是**请求内同步**：取全量（上限 `EXPORT_MAX_ROWS` = 5 万行）
//! → 构建 xlsx/csv → 响应。操作日志、登录日志、变更留痕这类审计数据在高频写入后
//! 接近上限，浏览器连接、请求超时、反向代理缓冲都会让同步导出变成一次长赌注；
//! 而 `sys_task` 已经具备任务状态机、定向进度推送、终态回收与保留期清理。
//!
//! 本模块把"重导出"从请求链路搬到后台任务：
//! - 提交 `POST /system/async-task/submit` 只做权限/参数校验 + 创建 `sys_task`
//!   （`task_type = "async_export"`）并返回 `taskId`，不占用同步导出的 8 路许可；
//! - worker 通过 `resource_gate::enter_waiting(HeavyEntry::ExcelExport)` 排队取同一把
//!   `export:excel` 闸（后台任务排队等待，不把合法任务直接 429）；
//! - 产物写入 `StorageBackend`（本地/S3 同一抽象，租户物理隔离），任务页下载
//!   `GET /system/async-task/{taskId}/download` 校验归属与租户后回传；
//! - 任务删除与保留期清理同时删除导出文件，不留孤儿大文件。
//!
//! ## 模块注册表
//!
//! 首批 3 个高量审计模块：`operlog`（xlsx，支持字段选择）、`logininfor`（xlsx）、
//! `audit_change`（csv）；b634 第二批接入 4 个业务/日志模块：`user`（xlsx）、
//! `job_log`（xlsx）、`web_hook_log`（xlsx）、`flow_doc`（xlsx，支持字段选择）。
//! 每个模块在 [`AsyncExportModule`] 声明**各自的导出权限键**，
//! 提交接口路由权限只挂 `system:task:list`，真正判定按模块键走
//! `permission::effective_perm_allows`（PAT 不可绕过 scope，超管语义只在函数内）——
//! 避免"一个通用提交键越权导出所有模块"。
//!
//! 新增模块时：扩展枚举 + 权限键 + `PreparedFilters` + `render_export` 分支，
//! 列定义统一收在 `service::export_columns` 与同步导出共用；前端在对应页面调用
//! `submitAsyncExport({ module, filters, fields })` 即可。

use std::sync::Arc;

use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;

use crate::common::async_task_cancel;
use crate::common::error::AppError;
use crate::common::resource_gate::{self, HeavyEntry};
use crate::entity::sys_job_log::Model as SysJobLogModel;
use crate::entity::sys_logininfor::Model as SysLogininforModel;
use crate::entity::sys_oper_log::Model as SysOperLogModel;
use crate::entity::sys_task::Model as SysTaskModel;
use crate::entity::sys_web_hook_log::Model as SysWebHookLogModel;
use crate::middleware::Operator;
use crate::service::sys_audit_change_service::AuditChangeQueryDto;
use crate::service::sys_job_service::JobLogQueryDto;
use crate::service::sys_logininfor_service::LogininforQueryDto;
use crate::service::sys_oper_log_service::OperLogQueryDto;
use crate::service::sys_task_service::TaskCreateDto;
use crate::service::sys_user_service::{UserQueryDto, UserVo};
use crate::service::sys_web_hook_service::WebHookLogQueryDto;
use crate::state::AppState;
use crate::storage::StorageBackend;

/// 单个异步导出任务执行超时（秒）；超时主动把任务落 failed（b636 与异步导入同口径）。
pub const ASYNC_EXPORT_JOB_TIMEOUT_SECS: u64 = 1800;

/// `sys_task.task_type` 白名单成员（同步于 `TASK_TYPES` 常量、前端任务类型筛选项、实体注释）。
pub const ASYNC_EXPORT_TASK_TYPE: &str = "async_export";

/// 异步导出产物在存储后端中的目录（租户维度由 `StorageBackend` 自动插入 `{tid}` 段）。
///
/// 刻意不放进 `uploads/file` / `uploads/avatar`：`/uploads/*` 受鉴权预览路由只认
/// `resolve_kind_dir` 白名单内的 kind，本目录不在预览面内，只能经任务下载端点取回。
pub const ASYNC_EXPORT_DIR: &str = "uploads/async_exports";

pub const XLSX_CONTENT_TYPE: &str =
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";
pub const CSV_CONTENT_TYPE: &str = "text/csv; charset=utf-8";

/// 异步导出支持的业务模块（与 `AsyncExportSubmitDto.module` 一一对应）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub enum AsyncExportModule {
    /// 操作日志（xlsx，支持字段选择）
    #[serde(rename = "operlog")]
    OperLog,
    /// 登录日志（xlsx）
    #[serde(rename = "logininfor")]
    Logininfor,
    /// 数据变更留痕（csv）
    #[serde(rename = "audit_change")]
    AuditChange,
    /// 用户数据（xlsx，受数据权限与字段级权限裁剪）
    #[serde(rename = "user")]
    User,
    /// 定时任务调度日志（xlsx）
    #[serde(rename = "job_log")]
    JobLog,
    /// WebHook 推送记录（xlsx）
    #[serde(rename = "web_hook_log")]
    WebHookLog,
    /// 审批单据（xlsx，支持字段选择，受单据数据范围约束）
    #[serde(rename = "flow_doc")]
    FlowDoc,
}

impl AsyncExportModule {
    /// 模块编码（持久化无关，仅用于日志/文档与测试断言）。
    pub fn code(self) -> &'static str {
        match self {
            AsyncExportModule::OperLog => "operlog",
            AsyncExportModule::Logininfor => "logininfor",
            AsyncExportModule::AuditChange => "audit_change",
            AsyncExportModule::User => "user",
            AsyncExportModule::JobLog => "job_log",
            AsyncExportModule::WebHookLog => "web_hook_log",
            AsyncExportModule::FlowDoc => "flow_doc",
        }
    }

    /// 各模块**自己的导出权限键**——不得用通用任务权限绕过模块权限。
    pub fn permission(self) -> &'static str {
        match self {
            AsyncExportModule::OperLog => "monitor:operlog:export",
            AsyncExportModule::Logininfor => "monitor:logininfor:export",
            AsyncExportModule::AuditChange => "system:audit-change:export",
            AsyncExportModule::User => "system:user:export",
            AsyncExportModule::JobLog => "monitor:job:export",
            AsyncExportModule::WebHookLog => "system:webHook:log:query",
            AsyncExportModule::FlowDoc => "system:flow:list",
        }
    }

    pub fn format(self) -> ExportFormat {
        match self {
            AsyncExportModule::AuditChange => ExportFormat::Csv,
            AsyncExportModule::OperLog
            | AsyncExportModule::Logininfor
            | AsyncExportModule::User
            | AsyncExportModule::JobLog
            | AsyncExportModule::WebHookLog
            | AsyncExportModule::FlowDoc => ExportFormat::Xlsx,
        }
    }

    /// 是否支持字段选择（与同步导出 `fields` 契约一致：操作日志、审批单据）。
    pub fn supports_fields(self) -> bool {
        matches!(
            self,
            AsyncExportModule::OperLog | AsyncExportModule::FlowDoc
        )
    }
}

/// 产物格式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    Xlsx,
    Csv,
}

impl ExportFormat {
    pub fn ext(self) -> &'static str {
        match self {
            ExportFormat::Xlsx => "xlsx",
            ExportFormat::Csv => "csv",
        }
    }

    pub fn content_type(self) -> &'static str {
        match self {
            ExportFormat::Xlsx => XLSX_CONTENT_TYPE,
            ExportFormat::Csv => CSV_CONTENT_TYPE,
        }
    }
}

/// 提交异步导出请求。
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AsyncExportSubmitDto {
    /// 业务模块：`operlog` / `logininfor` / `audit_change` / `user` / `job_log` /
    /// `web_hook_log` / `flow_doc`
    pub module: AsyncExportModule,
    /// 模块筛选条件（原列表查询参数；`params.beginTime/endTime` 嵌套日期会归一为顶层）
    #[schema(value_type = Option<Object>)]
    pub filters: Option<Value>,
    /// 字段选择（仅 `operlog`、`flow_doc` 支持；key 与同步导出列 key 一致）
    pub fields: Option<Vec<String>>,
}

/// 提交结果（只返回任务 ID，前端引导用户到任务中心查看进度并下载）。
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AsyncExportSubmitVo {
    pub task_id: i64,
}

/// 模块专属筛选 DTO（提交时反序列化校验，避免 worker 内才失败）。
enum PreparedFilters {
    OperLog(crate::handler::sys_oper_log_handler::OperLogExportDto),
    Logininfor(LogininforQueryDto),
    AuditChange(AuditChangeQueryDto),
    User(UserQueryDto),
    JobLog(JobLogQueryDto),
    WebHookLog(WebHookLogQueryDto),
    FlowDoc(crate::handler::flow_handler::FlowExportDto),
}

/// 异步导出元数据版本（侧车 JSON，供失败/取消任务重试；成功任务会清理该文件）。
pub const ASYNC_EXPORT_META_VERSION: u32 = 1;

/// 一次后台导出的完整输入。
pub(crate) struct PreparedJob {
    task_id: i64,
    module: AsyncExportModule,
    tenant_scope: Option<i64>,
    /// 任务所属租户（与 `sys_task.tenant_id` 同源，用于存储路径租户隔离）
    tenant_id: i64,
    /// 提交者用户 ID：数据权限（用户/审批单据）与字段级权限裁剪必须沿用提交者身份，
    /// 不能在 worker 中退化成服务账号或少数特权视角。
    operator_user_id: i64,
    filters: PreparedFilters,
    fields: Option<Vec<String>>,
    locale: String,
}

/// 重试所需的持久化元数据（b640）：模块、已归一筛选值、字段选择与 locale。
///
/// 筛选 DTO 在重试时由 `validate_and_prepare_submission` 重新反序列化并按当前操作者
/// 重新校验模块权限，不信任侧车内容本身具有授权效力。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AsyncExportMeta {
    pub version: u32,
    pub module: AsyncExportModule,
    pub filters: Value,
    pub fields: Option<Vec<String>>,
    pub locale: String,
}

/// 渲染产物。
struct ExportOutput {
    bytes: Vec<u8>,
    format: ExportFormat,
    row_count: usize,
    truncated: bool,
}

/// 可下载产物。
pub struct ExportDownload {
    pub bytes: Vec<u8>,
    pub filename: String,
    pub content_type: &'static str,
}

/// 把 `sys_task` 里记录的异步导出任务转换为存储 key。
///
/// 只依赖 `task_id`：任务行是唯一事实源（不需要额外导出元数据表），扩展名由实际
/// 尝试读到的格式决定；同一 task_id 的 xlsx/csv 不可能同时存在。
pub fn storage_key(task_id: i64, ext: &str) -> String {
    format!("task-{task_id}.{ext}")
}

/// 重试元数据侧车存储键（b640）；成功任务清理，失败/取消任务保留供重试。
pub fn meta_storage_key(task_id: i64) -> String {
    format!("meta-{task_id}.json")
}

/// 把提交/重试的筛选入参归一为可持久化、可反序列化的 JSON 对象（null/缺省 → `{}`）。
fn normalize_filter_input(value: Option<Value>) -> Value {
    match value {
        None | Some(Value::Null) => Value::Object(Default::default()),
        Some(value) => normalize_filters(value),
    }
}

/// 归一前端查询参数中的日期嵌套：`{ params: { beginTime, endTime } }` → 顶层
/// `beginTime` / `endTime`。
///
/// 原因：同步导出走 `application/x-www-form-urlencoded`，`addDateRange` 生成的
/// `params[beginTime]` 恰好命中各 DTO 的 `#[serde(alias = "params[beginTime]")]`；
/// 异步提交走 JSON，嵌套对象不会展开成带括号的键，不归一就会静默丢掉日期过滤。
fn normalize_filters(mut value: Value) -> Value {
    if let Some(obj) = value.as_object_mut() {
        let mut begin: Option<Value> = None;
        let mut end: Option<Value> = None;
        if let Some(params) = obj.get("params").and_then(|v| v.as_object()) {
            begin = params
                .get("beginTime")
                .or_else(|| params.get("begin_time"))
                .cloned();
            end = params
                .get("endTime")
                .or_else(|| params.get("end_time"))
                .cloned();
        }
        if begin.is_some() || end.is_some() {
            obj.remove("params");
            if let Some(b) = begin {
                obj.entry("beginTime".to_string()).or_insert(b);
            }
            if let Some(e) = end {
                obj.entry("endTime".to_string()).or_insert(e);
            }
        }
    }
    value
}

/// 字段列表归一：trim、去空、去重保序；全空视为 `None`（全列）。
fn normalize_fields(fields: Option<Vec<String>>) -> Option<Vec<String>> {
    let raw = fields?;
    let mut seen = std::collections::HashSet::new();
    let cleaned: Vec<String> = raw
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && seen.insert(s.clone()))
        .collect();
    (!cleaned.is_empty()).then_some(cleaned)
}

/// 按模块反序列化筛选 DTO（错误在提交时即 400，不创建注定失败的任务行）。
fn deserialize_filters(
    module: AsyncExportModule,
    value: Value,
) -> Result<PreparedFilters, AppError> {
    let value = if value.is_null() {
        Value::Object(Default::default())
    } else {
        normalize_filters(value)
    };
    let invalid = |err: serde_json::Error| {
        AppError::bad_request(&crate::tr!(
            "error.task.async_export_filter_invalid",
            reason = err
        ))
    };
    Ok(match module {
        AsyncExportModule::OperLog => PreparedFilters::OperLog(
            serde_json::from_value::<crate::handler::sys_oper_log_handler::OperLogExportDto>(value)
                .map_err(invalid)?,
        ),
        AsyncExportModule::Logininfor => PreparedFilters::Logininfor(
            serde_json::from_value::<LogininforQueryDto>(value).map_err(invalid)?,
        ),
        AsyncExportModule::AuditChange => PreparedFilters::AuditChange(
            serde_json::from_value::<AuditChangeQueryDto>(value).map_err(invalid)?,
        ),
        AsyncExportModule::User => {
            PreparedFilters::User(serde_json::from_value::<UserQueryDto>(value).map_err(invalid)?)
        }
        AsyncExportModule::JobLog => PreparedFilters::JobLog(
            serde_json::from_value::<JobLogQueryDto>(value).map_err(invalid)?,
        ),
        AsyncExportModule::WebHookLog => PreparedFilters::WebHookLog(
            serde_json::from_value::<WebHookLogQueryDto>(value).map_err(invalid)?,
        ),
        AsyncExportModule::FlowDoc => PreparedFilters::FlowDoc(
            serde_json::from_value::<crate::handler::flow_handler::FlowExportDto>(value)
                .map_err(invalid)?,
        ),
    })
}

/// 任务名称（同时作为下载文件名基名；`tr!` 只接受字面量 key，故按模块分支）。
fn module_task_name(module: AsyncExportModule) -> String {
    match module {
        AsyncExportModule::OperLog => crate::tr!("msg.export.async_task_oper_log").to_string(),
        AsyncExportModule::Logininfor => crate::tr!("msg.export.async_task_logininfor").to_string(),
        AsyncExportModule::AuditChange => {
            crate::tr!("msg.export.async_task_audit_change").to_string()
        }
        AsyncExportModule::User => crate::tr!("msg.export.async_task_user").to_string(),
        AsyncExportModule::JobLog => crate::tr!("msg.export.async_task_job_log").to_string(),
        AsyncExportModule::WebHookLog => {
            crate::tr!("msg.export.async_task_web_hook_log").to_string()
        }
        AsyncExportModule::FlowDoc => crate::tr!("msg.export.async_task_flow_doc").to_string(),
    }
}

/// 工作簿 sheet 名（与同步导出同一套 i18n key，保持文件名/页签一致）。
fn module_sheet_name(module: AsyncExportModule) -> String {
    match module {
        AsyncExportModule::OperLog => crate::tr!("excel.sheet.oper_log").to_string(),
        AsyncExportModule::Logininfor => crate::tr!("excel.sheet.logininfor").to_string(),
        AsyncExportModule::AuditChange => crate::tr!("excel.sheet.audit_change").to_string(),
        AsyncExportModule::User => crate::tr!("excel.sheet.user").to_string(),
        AsyncExportModule::JobLog => crate::tr!("excel.sheet.job_log").to_string(),
        AsyncExportModule::WebHookLog => crate::tr!("excel.sheet.web_hook_log").to_string(),
        AsyncExportModule::FlowDoc => crate::tr!("excel.sheet.flow_doc").to_string(),
    }
}

/// 模块级导出权限判定（提交/重试/模板保存/定时订阅共用的单一事实源）。
///
/// 权限键与同步导出一致，经 `effective_perm_allows` 判定（PAT 需要用户权限 + scope
/// 同时覆盖；超管短路只在该函数内部发生）。定时订阅执行时传 `pat_scopes=None`，
/// 按订阅归属人的**当前**权限重新判定——保存时通过、后来被回收权限的订阅不会继续导出。
pub async fn authorize_export_module(
    state: &AppState,
    user_id: i64,
    pat_scopes: Option<&[String]>,
    module: AsyncExportModule,
) -> Result<(), AppError> {
    let permissions = state
        .menu_service
        .get_permissions_by_user_id(user_id)
        .await?;
    if !crate::middleware::permission::effective_perm_allows(
        pat_scopes,
        &permissions,
        module.permission(),
    ) {
        return Err(AppError::new(
            403,
            crate::tr!("error.task.async_export_forbidden"),
        ));
    }
    Ok(())
}

/// 导出定义校验 + 归一（字段白名单 + 筛选 DTO 反序列化，不含权限判定）。
///
/// b642：抽出为纯函数单一事实源，供提交/重试与「导出模板/定时订阅」保存共用——
/// 保存时就拒绝未知字段/非法筛选，不把注定失败的配置留到任务执行时才炸。
fn normalize_export_definition_internal(
    module: AsyncExportModule,
    raw_filters: Option<Value>,
    raw_fields: Option<Vec<String>>,
) -> Result<(PreparedFilters, Option<Vec<String>>, Value), AppError> {
    // 字段选择校验（与真实构建同一判据；异步入队前就拒未知 key/不支持字段的模块）
    let fields = normalize_fields(raw_fields);
    if let Some(list) = fields.as_deref() {
        if list.len() > 64 || list.iter().any(|f| f.chars().count() > 100) {
            return Err(AppError::bad_request(&crate::tr!(
                "error.task.async_export_fields_too_many"
            )));
        }
        if !module.supports_fields() {
            return Err(AppError::bad_request(&crate::tr!(
                "error.task.async_export_fields_unsupported"
            )));
        }
        // 字段白名单必须按模块各自的共享列定义校验（b634：flow_doc 也支持字段选择，
        // 此前统一拿 oper_log_columns 校验会把 flow_doc 合法字段误拒、且无法横向复用）。
        match module {
            AsyncExportModule::OperLog => crate::common::excel::validate_export_fields(
                &crate::service::export_columns::oper_log_columns(),
                fields.as_deref(),
            )?,
            AsyncExportModule::FlowDoc => crate::common::excel::validate_export_fields(
                &crate::service::export_columns::flow_doc_columns(),
                fields.as_deref(),
            )?,
            _ => {
                return Err(AppError::bad_request(&crate::tr!(
                    "error.task.async_export_fields_unsupported"
                )));
            }
        }
    }

    // 筛选 DTO 反序列化校验（JSON null/嵌套日期归一）
    let filters_value = normalize_filter_input(raw_filters);
    let filters = deserialize_filters(module, filters_value.clone())?;
    Ok((filters, fields, filters_value))
}

/// 只做定义归一/校验并返回「归一字段 + 归一筛选 JSON」（b642：模板/订阅保存用）。
pub fn normalize_export_preset_definition(
    module: AsyncExportModule,
    raw_filters: Option<Value>,
    raw_fields: Option<Vec<String>>,
) -> Result<(Option<Vec<String>>, Value), AppError> {
    let (_filters, fields, filters_value) =
        normalize_export_definition_internal(module, raw_filters, raw_fields)?;
    Ok((fields, filters_value))
}

/// 按当前操作者做模块权限 + 定义校验（b642：模板/订阅保存入口用；PAT scope 同口径）。
pub async fn validate_export_definition_for_operator(
    state: &AppState,
    operator: &Operator,
    module: AsyncExportModule,
    raw_filters: Option<Value>,
    raw_fields: Option<Vec<String>>,
) -> Result<(Option<Vec<String>>, Value), AppError> {
    let user_id = operator.user_id_i64()?;
    authorize_export_module(state, user_id, operator.pat_scopes(), module).await?;
    normalize_export_preset_definition(module, raw_filters, raw_fields)
}

/// 提交与重试共用的权限/字段/筛选校验（单一事实源，避免两条入口严格度漂移）。
///
/// 返回 `(反序列化筛选, 归一字段, 归一筛选 JSON)`；权限按传入的当前操作者判定。
async fn validate_and_prepare_submission(
    state: &AppState,
    operator: &Operator,
    module: AsyncExportModule,
    raw_filters: Option<Value>,
    raw_fields: Option<Vec<String>>,
) -> Result<(PreparedFilters, Option<Vec<String>>, Value), AppError> {
    let user_id = operator.user_id_i64()?;
    authorize_export_module(state, user_id, operator.pat_scopes(), module).await?;
    normalize_export_definition_internal(module, raw_filters, raw_fields)
}

async fn persist_export_meta(
    storage: &dyn StorageBackend,
    tenant_id: i64,
    task_id: i64,
    meta: &AsyncExportMeta,
) -> Result<(), AppError> {
    let bytes = serde_json::to_vec(meta).map_err(|err| {
        tracing::warn!(task_id = task_id, error = %err, "异步导出元数据序列化失败");
        AppError::internal(&crate::tr!("error.task.async_task_meta_invalid"))
    })?;
    storage
        .save(
            ASYNC_EXPORT_DIR,
            tenant_id,
            &meta_storage_key(task_id),
            "",
            &bytes,
        )
        .await?;
    Ok(())
}

/// 任务行已建但元数据持久化失败时的事务性清理（b640）：先 failed 再删行/文件。
async fn cleanup_created_export_task(state: &AppState, task_id: i64, tenant_id: i64, reason: &str) {
    let msg = crate::common::redact::fold_abs_paths(reason);
    if let Err(err) = state.task_service.fail_task(task_id, msg, state).await {
        tracing::warn!(
            task_id = task_id,
            error = %crate::common::redact::fold_abs_paths(&err.to_string()),
            "异步导出创建失败清理：failed 终态未落库，保留任务行"
        );
        return;
    }
    match state.resolve_storage().await {
        Ok(storage) => {
            delete_job_files_with_storage(storage.as_ref(), task_id, tenant_id).await;
        }
        Err(err) => {
            tracing::warn!(
                task_id = task_id,
                action = "cleanup_created_export_task",
                error = %crate::common::redact::fold_abs_paths(&err.to_string()),
                "异步导出创建失败清理：解析存储后端失败，跳过文件清理（文件可能残留）"
            );
        }
    }
    if let Err(err) = state
        .task_service
        .delete_tasks(vec![task_id], tenant_id)
        .await
    {
        tracing::warn!(
            task_id = task_id,
            error = %crate::common::redact::fold_abs_paths(&err.to_string()),
            "异步导出创建失败清理：删除任务行失败（行已 failed，可由用户手动删除）"
        );
    }
}

/// 启动已准备好的异步导出 worker（submit 与 retry 共用同一入口）。
pub(crate) fn spawn_prepared_job(state: Arc<AppState>, job: PreparedJob) {
    let worker_state = state;
    crate::common::background::spawn_tracked(
        "asyncExport",
        std::time::Duration::from_secs(ASYNC_EXPORT_JOB_TIMEOUT_SECS + 30),
        Some(crate::observability::metrics::MetricsRegistry::global()),
        async move {
            run_job(worker_state, job).await;
        },
    );
}

/// 提交异步导出（权限校验 → 参数校验 → 建任务 → 持久化元数据 → 启动后台 worker）。
pub async fn submit(
    state: &Arc<AppState>,
    operator: &Operator,
    dto: AsyncExportSubmitDto,
) -> Result<AsyncExportSubmitVo, AppError> {
    let user_id = operator.user_id_i64()?;
    submit_for_owner(
        state,
        user_id,
        operator.tenant_id(),
        operator.username(),
        operator.pat_scopes(),
        dto.module,
        dto.filters,
        dto.fields,
    )
    .await
}

/// b642：按归属用户提交异步导出（HTTP 提交与定时导出订阅共用同一实现）。
///
/// 调用方负责确认归属人仍是存活启用账号且租户一致；权限仍在此处按归属人的
/// **当前**权限重新校验（`pat_scopes` 对定时任务传 `None`），不信任保存时的授权快照。
pub(crate) async fn submit_for_owner(
    state: &Arc<AppState>,
    user_id: i64,
    tenant_id: i64,
    username: &str,
    pat_scopes: Option<&[String]>,
    module: AsyncExportModule,
    raw_filters: Option<Value>,
    raw_fields: Option<Vec<String>>,
) -> Result<AsyncExportSubmitVo, AppError> {
    authorize_export_module(state, user_id, pat_scopes, module).await?;
    let (filters, fields, filters_value) =
        normalize_export_definition_internal(module, raw_filters, raw_fields)?;

    // 建任务：task_name 即用户可见名称，也作为下载文件名基名（任务行是唯一事实源）。
    let task = state
        .task_service
        .create_task(
            TaskCreateDto {
                task_type: ASYNC_EXPORT_TASK_TYPE.to_string(),
                task_name: module_task_name(module),
                total: 100,
                operator_id: Some(user_id),
            },
            username,
            tenant_id,
            state,
        )
        .await?;

    let locale = crate::common::i18n::current_locale().to_string();
    let meta = AsyncExportMeta {
        version: ASYNC_EXPORT_META_VERSION,
        module,
        filters: filters_value,
        fields: fields.clone(),
        locale: locale.clone(),
    };
    let storage = match state.resolve_storage().await {
        Ok(storage) => storage,
        Err(err) => {
            cleanup_created_export_task(state, task.task_id, tenant_id, &err.to_string()).await;
            return Err(err.into());
        }
    };
    if let Err(err) = persist_export_meta(storage.as_ref(), tenant_id, task.task_id, &meta).await {
        cleanup_created_export_task(state, task.task_id, tenant_id, &err.to_string()).await;
        return Err(err);
    }

    let job = PreparedJob {
        task_id: task.task_id,
        module,
        tenant_scope: crate::common::tenant::tenant_scope(tenant_id),
        tenant_id,
        operator_user_id: user_id,
        filters,
        fields,
        locale,
    };
    spawn_prepared_job(state.clone(), job);

    Ok(AsyncExportSubmitVo {
        task_id: task.task_id,
    })
}

/// 由失败/取消的异步导出任务构造新任务（b640，不 spawn；幂等槽与 spawn 由控制服务编排）。
pub(crate) async fn prepare_retry_job(
    state: &Arc<AppState>,
    operator: &Operator,
    source: &SysTaskModel,
) -> Result<(i64, PreparedJob), AppError> {
    if source.task_type != ASYNC_EXPORT_TASK_TYPE {
        return Err(AppError::bad_request(&crate::tr!(
            "error.task.async_task_retry_unsupported"
        )));
    }
    if !matches!(source.status.as_str(), "failed" | "cancelled") {
        return Err(AppError::conflict(&crate::tr!(
            "error.task.async_task_retry_not_terminal"
        )));
    }
    let storage = state.resolve_storage().await?;
    let Some(meta_bytes) = storage
        .read(
            ASYNC_EXPORT_DIR,
            source.tenant_id,
            &meta_storage_key(source.task_id),
        )
        .await?
    else {
        return Err(AppError::conflict(&crate::tr!(
            "error.task.async_task_retry_source_missing"
        )));
    };
    let meta: AsyncExportMeta = serde_json::from_slice(&meta_bytes).map_err(|err| {
        tracing::warn!(task_id = source.task_id, error = %err, "异步导出重试元数据损坏");
        AppError::conflict(&crate::tr!("error.task.async_task_meta_invalid"))
    })?;
    if meta.version != ASYNC_EXPORT_META_VERSION {
        return Err(AppError::conflict(&crate::tr!(
            "error.task.async_task_meta_invalid"
        )));
    }
    // 重新按当前操作者权限/字段白名单/筛选反序列化校验，失败则拒绝重试。
    let (filters, fields, filters_value) = validate_and_prepare_submission(
        state,
        operator,
        meta.module,
        Some(meta.filters),
        meta.fields,
    )
    .await?;
    let user_id = operator.user_id_i64()?;
    let locale = if meta.locale.trim().is_empty() {
        "zh-CN".to_string()
    } else {
        meta.locale
    };
    let task = state
        .task_service
        .create_task(
            TaskCreateDto {
                task_type: ASYNC_EXPORT_TASK_TYPE.to_string(),
                task_name: source.task_name.clone(),
                total: 100,
                operator_id: Some(user_id),
            },
            operator.username(),
            source.tenant_id,
            state,
        )
        .await?;
    let new_meta = AsyncExportMeta {
        version: ASYNC_EXPORT_META_VERSION,
        module: meta.module,
        filters: filters_value,
        fields: fields.clone(),
        locale: locale.clone(),
    };
    if let Err(err) =
        persist_export_meta(storage.as_ref(), source.tenant_id, task.task_id, &new_meta).await
    {
        cleanup_created_export_task(state, task.task_id, source.tenant_id, &err.to_string()).await;
        return Err(err);
    }
    let job = PreparedJob {
        task_id: task.task_id,
        module: meta.module,
        tenant_scope: crate::common::tenant::tenant_scope(source.tenant_id),
        tenant_id: source.tenant_id,
        operator_user_id: user_id,
        filters,
        fields,
        locale,
    };
    Ok((task.task_id, job))
}

/// 后台 worker 外壳：注入提交时 locale（`tokio::spawn` 逃逸 task-local），
/// 任何错误必须把任务落 failed（不得停在 running）。
async fn run_job(state: Arc<AppState>, job: PreparedJob) {
    let task_id = job.task_id;
    let tenant_id = job.tenant_id;
    let locale = job.locale.clone();
    // b640：注册本地取消通道（低延迟唤醒等闸；权威状态仍是 sys_task）。
    let (_cancel_guard, cancel_rx) = async_task_cancel::register(task_id);
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(ASYNC_EXPORT_JOB_TIMEOUT_SECS),
        crate::common::i18n::LOCALE.scope(locale, execute_job(state.clone(), job, cancel_rx)),
    )
    .await;
    let failure = match &result {
        Ok(Ok(())) => None,
        Ok(Err(err)) => Some(crate::common::redact::fold_abs_paths(&err.to_string())),
        Err(_) => Some(crate::tr!("error.task.async_export_timeout").to_string()),
    };
    if let Some(msg) = failure {
        match state
            .task_service
            .fail_task(task_id, msg.clone(), &state)
            .await
        {
            Ok(row) if row.status == crate::service::sys_task_service::TASK_STATUS_CANCELLED => {
                tracing::info!(task_id = task_id, "异步导出已取消（保留元数据供重试）");
            }
            Ok(_) => {
                tracing::warn!(task_id = task_id, error = %msg, "异步导出失败（保留元数据供重试）")
            }
            Err(e) => tracing::warn!(
                task_id = task_id,
                action = "fail_task",
                error = %crate::common::redact::fold_abs_paths(&e.to_string()),
                "异步导出失败终态未能落库（任务会停在 running）"
            ),
        }
    }
    // b640：成功任务清理元数据（不可重试）；失败/取消保留到任务删除/保留期清理。
    if result.as_ref().is_ok_and(|inner| inner.is_ok()) {
        match state.resolve_storage().await {
            Ok(storage) => {
                if let Err(err) = storage
                    .delete(ASYNC_EXPORT_DIR, tenant_id, &meta_storage_key(task_id))
                    .await
                {
                    tracing::warn!(
                        task_id = task_id,
                        error = %crate::common::redact::fold_abs_paths(&err.to_string()),
                        "异步导出成功后元数据清理失败（文件可能残留）"
                    );
                }
            }
            Err(err) => {
                tracing::warn!(
                    task_id = task_id,
                    action = "cleanup_export_meta",
                    error = %crate::common::redact::fold_abs_paths(&err.to_string()),
                    "异步导出成功后元数据清理：解析存储后端失败（文件可能残留）"
                );
            }
        }
    }
    // b643：若本任务是导出订阅的 lastTaskId，终态落库后立即投递结果通知
    // （站内信/邮件 + WebHook 事件）；失败时调度补偿扫描兜底，不阻断任务终态。
    crate::service::export_preset_service::notify_export_task_terminal(&state, task_id).await;
}

/// 上报进度（静默失败只记 WARN：进度缺失不影响产物与终态）。
async fn report_progress(state: &AppState, task_id: i64, current: i64) {
    if let Err(err) = state
        .task_service
        .update_progress(task_id, current, Some(100), state)
        .await
    {
        tracing::warn!(
            task_id = task_id,
            action = "update_progress",
            error = %crate::common::redact::fold_abs_paths(&err.to_string()),
            "异步导出进度更新失败（任务中心不会显示中间态）"
        );
    }
}

async fn execute_job(
    state: Arc<AppState>,
    job: PreparedJob,
    mut cancel_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<(), AppError> {
    let task_id = job.task_id;

    // 租户运行时门禁（b655）：入队后租户被停用/到期（含宽限期只读）时不得继续生成并落盘
    // 导出产物；放在取资源闸之前，失败由 run_job 落 failed 并保留元数据/原件供恢复后重试。
    if job.tenant_id != 0 {
        state
            .tenant_service
            .ensure_tenant_active_observed(
                crate::common::tenant::TenantGateChannel::AsyncExport,
                crate::common::tenant::TenantGateDecision::Skipped,
                job.tenant_id,
            )
            .await?;
    }

    // 与同步导出共用 export:excel 8 路许可：后台任务排队等待，不把合法任务 429 判死；
    // b640：排队阶段保持 pending，可被取消（本地通知 + 周期回查 DB，跨实例也收敛）。
    let gate = {
        let wait_state = state.clone();
        resource_gate::enter_waiting_cancellable(HeavyEntry::ExcelExport, async move {
            async_task_cancel::wait_until_cancelled(
                &wait_state,
                task_id,
                &mut cancel_rx,
                std::time::Duration::from_secs(1),
            )
            .await;
        })
        .await
    };
    let Some(_gate) = gate else {
        return Err(AppError::new(
            409,
            crate::tr!("error.task.async_export_cancelled"),
        ));
    };

    // 原子认领 pending→running（若取消 CAS 先赢，这里返回 cancelled 行 → 中止、不渲染）。
    let claimed = state
        .task_service
        .update_progress(task_id, 10, Some(100), &state)
        .await?;
    if claimed.status != "running" {
        return Err(AppError::new(
            409,
            crate::tr!("error.task.async_export_aborted_terminal"),
        ));
    }
    report_progress(&state, task_id, 20).await;

    let output = render_export(&state, &job).await?;
    report_progress(&state, task_id, 80).await;

    // 极端排队超过孤儿陈旧线时回收器可能已把任务判 failed；此时不得再落产物
    // （否则任务行终态 failed 而存储里多出无主大文件，任务删除也不会再清它）。
    let current = state.task_service.get_task_by_id(task_id, None).await?;
    if !matches!(current.status.as_str(), "pending" | "running") {
        return Err(AppError::new(
            409,
            crate::tr!("error.task.async_export_aborted_terminal"),
        ));
    }

    let storage = state.resolve_storage().await?;
    let key = storage_key(task_id, output.format.ext());
    storage
        .save(ASYNC_EXPORT_DIR, job.tenant_id, &key, "", &output.bytes)
        .await?;
    report_progress(&state, task_id, 95).await;

    let mut result_msg = crate::tr!("msg.export.progress", count = output.row_count);
    if output.truncated {
        result_msg.push(' ');
        result_msg.push_str(&crate::tr!(
            "msg.export.truncated_suffix",
            max = crate::common::page::EXPORT_MAX_ROWS
        ));
    }
    let done = state
        .task_service
        .complete_task(task_id, Some(result_msg), &state)
        .await?;
    if done.status != "success" {
        // 终态竞争失败（极端超时被回收器判 failed/取消）：清掉刚落盘的无主导出文件。
        if let Err(err) = storage.delete(ASYNC_EXPORT_DIR, job.tenant_id, &key).await {
            tracing::warn!(
                task_id = task_id,
                error = %crate::common::redact::fold_abs_paths(&err.to_string()),
                "异步导出终态竞争失败后的无主产物清理失败（文件可能残留）"
            );
        }
        return Err(AppError::new(
            409,
            crate::tr!("error.task.async_export_aborted_terminal"),
        ));
    }
    Ok(())
}

/// 按模块渲染产物（取数 → 字典翻译 → 构建字节；不改库、不写存储）。
async fn render_export(state: &AppState, job: &PreparedJob) -> Result<ExportOutput, AppError> {
    match (&job.module, &job.filters) {
        (AsyncExportModule::OperLog, PreparedFilters::OperLog(dto)) => {
            render_oper_log(state, job, dto).await
        }
        (AsyncExportModule::Logininfor, PreparedFilters::Logininfor(dto)) => {
            render_logininfor(state, job, dto).await
        }
        (AsyncExportModule::AuditChange, PreparedFilters::AuditChange(dto)) => {
            render_audit_change(state, job, dto).await
        }
        (AsyncExportModule::User, PreparedFilters::User(dto)) => render_user(state, job, dto).await,
        (AsyncExportModule::JobLog, PreparedFilters::JobLog(dto)) => {
            render_job_log(state, job, dto).await
        }
        (AsyncExportModule::WebHookLog, PreparedFilters::WebHookLog(dto)) => {
            render_web_hook_log(state, job, dto).await
        }
        (AsyncExportModule::FlowDoc, PreparedFilters::FlowDoc(dto)) => {
            render_flow_doc(state, job, dto).await
        }
        _ => Err(AppError::internal(&crate::tr!(
            "error.task.async_export_module_mismatch"
        ))),
    }
}

async fn render_oper_log(
    state: &AppState,
    job: &PreparedJob,
    dto: &crate::handler::sys_oper_log_handler::OperLogExportDto,
) -> Result<ExportOutput, AppError> {
    let query = OperLogQueryDto {
        page_num: 1,
        page_size: crate::common::page::EXPORT_MAX_ROWS,
        order_by_column: None,
        is_asc: None,
        title: dto.title.clone(),
        business_type: dto.business_type,
        oper_name: dto.oper_name.clone(),
        status: dto.status.clone(),
        begin_time: dto.begin_time.clone(),
        end_time: dto.end_time.clone(),
        last_id: None,
        tenant_id: None,
    };
    let rows = state
        .oper_log_service
        .export_oper_logs(query, job.tenant_scope)
        .await?;

    // b444 同口径：状态走 sys_common_status 字典标签，导出与列表同一套词
    let status_map = crate::common::excel::dict_label_map(
        &state.dict_service,
        "sys_common_status",
        job.tenant_scope,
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
    report_progress(state, job.task_id, 45).await;

    let columns = crate::service::export_columns::oper_log_columns();
    let sheet = module_sheet_name(job.module);
    let bytes = crate::common::excel::export_xlsx_bytes(
        &sheet,
        &columns,
        &rows,
        job.fields.as_deref(),
        crate::common::i18n::current_locale(),
    )
    .await?;
    let truncated = crate::common::excel::export_is_truncated(rows.len());
    Ok(ExportOutput {
        bytes,
        format: ExportFormat::Xlsx,
        row_count: rows.len(),
        truncated,
    })
}

async fn render_logininfor(
    state: &AppState,
    job: &PreparedJob,
    dto: &LogininforQueryDto,
) -> Result<ExportOutput, AppError> {
    let query = clone_logininfor_query(dto);
    let rows = state
        .logininfor_service
        .export_logininfors(query, job.tenant_scope)
        .await?;

    let status_map = crate::common::excel::dict_label_map(
        &state.dict_service,
        "sys_common_status",
        job.tenant_scope,
    )
    .await;
    let rows: Vec<SysLogininforModel> = rows
        .into_iter()
        .map(|mut r| {
            if let Some(s) = r.status.as_deref() {
                r.status = Some(crate::common::excel::dict_label_or_code(&status_map, s));
            }
            r
        })
        .collect();
    report_progress(state, job.task_id, 45).await;

    let columns = crate::service::export_columns::logininfor_columns();
    let sheet = module_sheet_name(job.module);
    let bytes = crate::common::excel::export_xlsx_bytes(
        &sheet,
        &columns,
        &rows,
        None,
        crate::common::i18n::current_locale(),
    )
    .await?;
    let truncated = crate::common::excel::export_is_truncated(rows.len());
    Ok(ExportOutput {
        bytes,
        format: ExportFormat::Xlsx,
        row_count: rows.len(),
        truncated,
    })
}

/// 复制登录日志查询 DTO（DTO 未实现 Clone；逐字段复制避免为导出额外暴露 Clone 派生）。
fn clone_logininfor_query(dto: &LogininforQueryDto) -> LogininforQueryDto {
    LogininforQueryDto {
        page_num: 1,
        page_size: crate::common::page::EXPORT_MAX_ROWS,
        order_by_column: dto.order_by_column.clone(),
        is_asc: dto.is_asc.clone(),
        ipaddr: dto.ipaddr.clone(),
        user_name: dto.user_name.clone(),
        status: dto.status.clone(),
        begin_time: dto.begin_time.clone(),
        end_time: dto.end_time.clone(),
        last_id: None,
        tenant_id: dto.tenant_id,
    }
}

async fn render_audit_change(
    state: &AppState,
    job: &PreparedJob,
    dto: &AuditChangeQueryDto,
) -> Result<ExportOutput, AppError> {
    let query = AuditChangeQueryDto {
        page_num: 1,
        page_size: crate::common::page::EXPORT_MAX_ROWS,
        order_by_column: dto.order_by_column.clone(),
        is_asc: dto.is_asc.clone(),
        table_name: dto.table_name.clone(),
        row_pk: dto.row_pk.clone(),
        action: dto.action.clone(),
        operator_name: dto.operator_name.clone(),
        begin_time: dto.begin_time.clone(),
        end_time: dto.end_time.clone(),
    };
    let rows = state
        .audit_change_service
        .export_changes(query, job.tenant_scope)
        .await?;
    report_progress(state, job.task_id, 45).await;

    let csv = crate::audit::handler::build_csv(&rows);
    let mut bytes = Vec::with_capacity(csv.len() + 3);
    // UTF-8 BOM：Excel 识别中文表头（与同步 CSV 导出一致）
    bytes.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
    bytes.extend_from_slice(csv.as_bytes());
    let truncated = crate::common::excel::export_is_truncated(rows.len());
    Ok(ExportOutput {
        bytes,
        format: ExportFormat::Csv,
        row_count: rows.len(),
        truncated,
    })
}

/// 用户数据异步导出（b634）：数据权限、字段级隐藏与字典翻译全部沿用同步导出同口径。
async fn render_user(
    state: &AppState,
    job: &PreparedJob,
    dto: &UserQueryDto,
) -> Result<ExportOutput, AppError> {
    // 字段级权限（M2）：必须按提交者与提交租户判定，隐藏列在 SQL 投影阶段就省略。
    let hidden_user_fields = state
        .field_perm_service
        .hidden_fields(Some(job.operator_user_id), job.tenant_id, "sys_user")
        .await?;
    let mut query = dto.clone();
    query.page_num = 1;
    query.page_size = crate::common::page::EXPORT_MAX_ROWS;
    query.last_id = None;
    let rows = state
        .user_service
        .export_users(
            query,
            Some(job.operator_user_id),
            job.tenant_scope,
            &hidden_user_fields,
        )
        .await?;

    let sex_map =
        crate::common::excel::dict_label_map(&state.dict_service, "sys_user_sex", job.tenant_scope)
            .await;
    let status_map = crate::common::excel::dict_label_map(
        &state.dict_service,
        "sys_normal_disable",
        job.tenant_scope,
    )
    .await;
    let rows: Vec<UserVo> = rows
        .into_iter()
        .map(|mut r| {
            r.user.sex = r
                .user
                .sex
                .as_deref()
                .map(|s| crate::common::excel::dict_label_or_code(&sex_map, s));
            r.user.status = r
                .user
                .status
                .as_deref()
                .map(|s| crate::common::excel::dict_label_or_code(&status_map, s));
            r
        })
        .collect();
    report_progress(state, job.task_id, 45).await;

    let columns = crate::service::export_columns::user_columns();
    let sheet = module_sheet_name(job.module);
    let bytes = crate::common::excel::export_xlsx_bytes(
        &sheet,
        &columns,
        &rows,
        None,
        crate::common::i18n::current_locale(),
    )
    .await?;
    let truncated = crate::common::excel::export_is_truncated(rows.len());
    Ok(ExportOutput {
        bytes,
        format: ExportFormat::Xlsx,
        row_count: rows.len(),
        truncated,
    })
}

/// 调度日志异步导出（b634）：租户范围、筛选、动态排序与字典翻译同同步导出。
async fn render_job_log(
    state: &AppState,
    job: &PreparedJob,
    dto: &JobLogQueryDto,
) -> Result<ExportOutput, AppError> {
    let mut query = dto.clone();
    query.page_num = 1;
    query.page_size = crate::common::page::EXPORT_MAX_ROWS;
    let rows = state
        .job_service
        .export_job_logs(query, job.tenant_scope)
        .await?;

    let group_map = crate::common::excel::dict_label_map(
        &state.dict_service,
        "sys_job_group",
        job.tenant_scope,
    )
    .await;
    let status_map = crate::common::excel::dict_label_map(
        &state.dict_service,
        "sys_common_status",
        job.tenant_scope,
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
    report_progress(state, job.task_id, 45).await;

    let columns = crate::service::export_columns::job_log_columns();
    let sheet = module_sheet_name(job.module);
    let bytes = crate::common::excel::export_xlsx_bytes(
        &sheet,
        &columns,
        &rows,
        None,
        crate::common::i18n::current_locale(),
    )
    .await?;
    let truncated = crate::common::excel::export_is_truncated(rows.len());
    Ok(ExportOutput {
        bytes,
        format: ExportFormat::Xlsx,
        row_count: rows.len(),
        truncated,
    })
}

/// WebHook 推送记录异步导出（b634）：租户范围、筛选、动态排序与字典翻译同同步导出。
async fn render_web_hook_log(
    state: &AppState,
    job: &PreparedJob,
    dto: &WebHookLogQueryDto,
) -> Result<ExportOutput, AppError> {
    let mut query = dto.clone();
    query.page_num = 1;
    query.page_size = crate::common::page::EXPORT_MAX_ROWS;
    let rows = state
        .web_hook_service
        .export_logs(query, job.tenant_id)
        .await?;

    let status_map = crate::common::excel::dict_label_map(
        &state.dict_service,
        "sys_common_status",
        job.tenant_scope,
    )
    .await;
    let rows: Vec<SysWebHookLogModel> = rows
        .into_iter()
        .map(|mut r| {
            r.status = crate::common::excel::dict_label_or_code(&status_map, &r.status);
            r
        })
        .collect();
    report_progress(state, job.task_id, 45).await;

    let columns = crate::service::export_columns::web_hook_log_columns();
    let sheet = module_sheet_name(job.module);
    let bytes = crate::common::excel::export_xlsx_bytes(
        &sheet,
        &columns,
        &rows,
        None,
        crate::common::i18n::current_locale(),
    )
    .await?;
    let truncated = crate::common::excel::export_is_truncated(rows.len());
    Ok(ExportOutput {
        bytes,
        format: ExportFormat::Xlsx,
        row_count: rows.len(),
        truncated,
    })
}

/// 审批单据异步导出（b634）：数据范围按提交者解析，支持与同步导出同契约的字段选择。
async fn render_flow_doc(
    state: &AppState,
    job: &PreparedJob,
    dto: &crate::handler::flow_handler::FlowExportDto,
) -> Result<ExportOutput, AppError> {
    let doc_scope = state
        .flow_service
        .resolve_doc_scope(job.operator_user_id)
        .await?;
    let query = crate::service::sys_flow_service::FlowPageQuery {
        page_num: None,
        page_size: None,
        status: dto.status.clone(),
    };
    let (rows, truncated) = state
        .flow_service
        .export_docs(query, job.tenant_scope, &doc_scope)
        .await?;
    report_progress(state, job.task_id, 45).await;

    let columns = crate::service::export_columns::flow_doc_columns();
    let sheet = module_sheet_name(job.module);
    let bytes = crate::common::excel::export_xlsx_bytes(
        &sheet,
        &columns,
        &rows,
        job.fields.as_deref(),
        crate::common::i18n::current_locale(),
    )
    .await?;
    Ok(ExportOutput {
        bytes,
        format: ExportFormat::Xlsx,
        row_count: rows.len(),
        truncated,
    })
}

/// 读取已完成异步导出任务的产物（先试 xlsx，再试 csv；均不存在返回 `None`）。
pub async fn load_export_file(
    state: &AppState,
    task: &SysTaskModel,
) -> Result<Option<ExportDownload>, AppError> {
    if task.status != "success" {
        return Err(AppError::bad_request(&crate::tr!(
            "error.task.async_export_not_success"
        )));
    }
    let storage = state.resolve_storage().await?;
    for (format, ext) in [(ExportFormat::Xlsx, "xlsx"), (ExportFormat::Csv, "csv")] {
        let key = storage_key(task.task_id, ext);
        if let Some(bytes) = storage.read(ASYNC_EXPORT_DIR, task.tenant_id, &key).await? {
            let safe_task_name = crate::common::http_download::sanitize_filename(&task.task_name);
            let base = if safe_task_name.is_empty() {
                format!("export_{}", task.task_id)
            } else {
                format!("{}_{}", safe_task_name, task.task_id)
            };
            return Ok(Some(ExportDownload {
                bytes,
                filename: format!("{}.{}", base, ext),
                content_type: format.content_type(),
            }));
        }
    }
    Ok(None)
}

/// 删除导出文件（幂等；用于任务删除与保留期清理）。
///
/// 失败只记 WARN：任务行已经删除/即将删除，不能因为存储抖动把删除接口回滚成失败
/// （文件残留由运维磁盘巡检兜底，但日志必须留痕）。
pub async fn delete_job_files_with_storage(
    storage: &dyn StorageBackend,
    task_id: i64,
    tenant_id: i64,
) {
    let mut targets: Vec<(String, String)> = ["xlsx", "csv"]
        .into_iter()
        .map(|ext| (ext.to_string(), storage_key(task_id, ext)))
        .collect();
    targets.push(("meta".to_string(), meta_storage_key(task_id)));
    for (label, key) in targets {
        if let Err(err) = storage.delete(ASYNC_EXPORT_DIR, tenant_id, &key).await {
            tracing::warn!(
                task_id = task_id,
                file = %label,
                error = %crate::common::redact::fold_abs_paths(&err.to_string()),
                "异步导出文件清理失败（文件可能残留）"
            );
        }
    }
}

/// 批量删除若干任务对应的异步导出产物（仅处理 `task_type = async_export` 的任务）。
pub async fn cleanup_job_files(state: &AppState, tasks: &[SysTaskModel]) {
    if !tasks.iter().any(|t| t.task_type == ASYNC_EXPORT_TASK_TYPE) {
        return;
    }
    let storage = match state.resolve_storage().await {
        Ok(s) => s,
        Err(err) => {
            tracing::warn!(
                error = %crate::common::redact::fold_abs_paths(&err.to_string()),
                "解析存储后端失败：跳过异步导出文件清理"
            );
            return;
        }
    };
    for task in tasks
        .iter()
        .filter(|t| t.task_type == ASYNC_EXPORT_TASK_TYPE)
    {
        delete_job_files_with_storage(storage.as_ref(), task.task_id, task.tenant_id).await;
    }
}

/// 供 handler 返回下载响应用的响应构造（集中在此避免 handler 重复拼 content-type / 响应头对）。
pub fn build_download_response(download: ExportDownload) -> Response {
    use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
    let len = download.bytes.len();
    let mut headers = HeaderMap::new();
    if let Ok(v) = HeaderValue::from_str(download.content_type) {
        headers.insert(header::CONTENT_TYPE, v);
    }
    if let Ok(v) = HeaderValue::from_str(&len.to_string()) {
        headers.insert(header::CONTENT_LENGTH, v);
    }
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    crate::common::http_download::apply_download_headers(
        &mut headers,
        &download.filename,
        "export.xlsx",
    );
    (StatusCode::OK, headers, download.bytes).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn normalize_filters_flattens_nested_params_dates() {
        let normalized = normalize_filters(json!({
            "operName": "alice",
            "pageNum": 1,
            "params": { "beginTime": "2026-12-01", "endTime": "2026-12-18" }
        }));
        assert_eq!(normalized["beginTime"], "2026-12-01");
        assert_eq!(normalized["endTime"], "2026-12-18");
        assert!(normalized.get("params").is_none());
        assert_eq!(normalized["operName"], "alice");
    }

    #[test]
    fn normalize_filters_keeps_explicit_top_level_dates() {
        let normalized = normalize_filters(json!({
            "beginTime": "2026-01-01",
            "params": { "beginTime": "2026-12-01" }
        }));
        assert_eq!(normalized["beginTime"], "2026-01-01");
    }

    #[test]
    fn normalize_fields_trims_dedupes_and_drops_empty() {
        let out = normalize_fields(Some(vec![
            " operId ".into(),
            "title".into(),
            "".into(),
            "operId".into(),
        ]));
        assert_eq!(out, Some(vec!["operId".to_string(), "title".to_string()]));
        assert_eq!(normalize_fields(Some(vec!["  ".into()])), None);
        assert_eq!(normalize_fields(None), None);
    }

    #[test]
    fn module_permissions_are_module_specific() {
        assert_eq!(
            AsyncExportModule::OperLog.permission(),
            "monitor:operlog:export"
        );
        assert_eq!(
            AsyncExportModule::Logininfor.permission(),
            "monitor:logininfor:export"
        );
        assert_eq!(
            AsyncExportModule::AuditChange.permission(),
            "system:audit-change:export"
        );
        assert_eq!(AsyncExportModule::User.permission(), "system:user:export");
        assert_eq!(AsyncExportModule::JobLog.permission(), "monitor:job:export");
        assert_eq!(
            AsyncExportModule::WebHookLog.permission(),
            "system:webHook:log:query"
        );
        assert_eq!(AsyncExportModule::FlowDoc.permission(), "system:flow:list");
    }

    #[test]
    fn module_codes_formats_and_field_support_are_stable() {
        assert_eq!(AsyncExportModule::User.code(), "user");
        assert_eq!(AsyncExportModule::JobLog.code(), "job_log");
        assert_eq!(AsyncExportModule::WebHookLog.code(), "web_hook_log");
        assert_eq!(AsyncExportModule::FlowDoc.code(), "flow_doc");
        assert_eq!(AsyncExportModule::User.format(), ExportFormat::Xlsx);
        assert_eq!(AsyncExportModule::JobLog.format(), ExportFormat::Xlsx);
        assert_eq!(AsyncExportModule::WebHookLog.format(), ExportFormat::Xlsx);
        assert_eq!(AsyncExportModule::FlowDoc.format(), ExportFormat::Xlsx);
        assert_eq!(AsyncExportModule::AuditChange.format(), ExportFormat::Csv);
        assert!(AsyncExportModule::OperLog.supports_fields());
        assert!(AsyncExportModule::FlowDoc.supports_fields());
        assert!(!AsyncExportModule::User.supports_fields());
        assert!(!AsyncExportModule::JobLog.supports_fields());
        assert!(!AsyncExportModule::WebHookLog.supports_fields());
        assert!(!AsyncExportModule::Logininfor.supports_fields());
        assert!(!AsyncExportModule::AuditChange.supports_fields());
    }

    #[test]
    fn deserialize_filters_supports_b634_modules() {
        let filters = deserialize_filters(
            AsyncExportModule::User,
            json!({ "userName": "alice", "deptId": 5, "params": { "beginTime": "2026-12-01" } }),
        )
        .expect("用户筛选应可反序列化");
        match filters {
            PreparedFilters::User(dto) => {
                assert_eq!(dto.user_name.as_deref(), Some("alice"));
                assert_eq!(dto.dept_id, Some(5));
                assert_eq!(dto.begin_time.as_deref(), Some("2026-12-01"));
            }
            _ => panic!("用户模块匹配错误"),
        }

        let filters = deserialize_filters(
            AsyncExportModule::JobLog,
            json!({ "jobName": "demo", "status": "0", "params": { "endTime": "2026-12-31" } }),
        )
        .expect("调度日志筛选应可反序列化");
        match filters {
            PreparedFilters::JobLog(dto) => {
                assert_eq!(dto.job_name.as_deref(), Some("demo"));
                assert_eq!(dto.status.as_deref(), Some("0"));
                assert_eq!(dto.end_time.as_deref(), Some("2026-12-31"));
            }
            _ => panic!("调度日志模块匹配错误"),
        }

        let filters = deserialize_filters(
            AsyncExportModule::WebHookLog,
            json!({ "hookId": 7, "eventType": "login.success", "status": "1", "deadLetter": true }),
        )
        .expect("推送记录筛选应可反序列化");
        match filters {
            PreparedFilters::WebHookLog(dto) => {
                assert_eq!(dto.hook_id, Some(7));
                assert_eq!(dto.event_type.as_deref(), Some("login.success"));
                assert_eq!(dto.status.as_deref(), Some("1"));
                assert_eq!(
                    dto.dead_letter,
                    Some(true),
                    "b661：异步导出必须保留死信筛选"
                );
            }
            _ => panic!("推送记录模块匹配错误"),
        }

        let filters =
            deserialize_filters(AsyncExportModule::FlowDoc, json!({ "status": "submitted" }))
                .expect("审批单据筛选应可反序列化");
        match filters {
            PreparedFilters::FlowDoc(dto) => {
                assert_eq!(dto.status.as_deref(), Some("submitted"));
                assert!(dto.fields.is_none());
            }
            _ => panic!("审批单据模块匹配错误"),
        }
    }

    #[test]
    fn flow_doc_fields_are_validated_against_flow_columns() {
        let flow_cols = crate::service::export_columns::flow_doc_columns();
        assert!(
            crate::common::excel::validate_export_fields(
                &flow_cols,
                Some(&["docId".to_string(), "title".to_string()])
            )
            .is_ok()
        );
        assert!(
            crate::common::excel::validate_export_fields(&flow_cols, Some(&["operId".to_string()]))
                .is_err()
        );
    }

    #[test]
    fn deserialize_filters_uses_flattened_dates() {
        let filters = deserialize_filters(
            AsyncExportModule::Logininfor,
            json!({ "userName": "bob", "params": { "beginTime": "2026-12-01", "endTime": "2026-12-02" } }),
        )
        .expect("合法筛选应可反序列化");
        match filters {
            PreparedFilters::Logininfor(dto) => {
                assert_eq!(dto.user_name.as_deref(), Some("bob"));
                assert_eq!(dto.begin_time.as_deref(), Some("2026-12-01"));
                assert_eq!(dto.end_time.as_deref(), Some("2026-12-02"));
            }
            _ => panic!("模块匹配错误"),
        }
    }

    #[test]
    fn storage_key_is_deterministic_and_traversal_free() {
        let key = storage_key(42, "xlsx");
        assert_eq!(key, "task-42.xlsx");
        assert_eq!(meta_storage_key(42), "meta-42.json");
        assert!(!key.contains('/') && !key.contains(".."));
        assert!(!meta_storage_key(42).contains('/') && !meta_storage_key(42).contains(".."));
    }

    #[test]
    fn export_retry_meta_roundtrip_normalizes_filters_and_keeps_fields() {
        let raw = normalize_filter_input(Some(json!({
            "userName": "alice",
            "params": { "beginTime": "2026-12-01" }
        })));
        let meta = AsyncExportMeta {
            version: ASYNC_EXPORT_META_VERSION,
            module: AsyncExportModule::OperLog,
            filters: raw,
            fields: Some(vec!["operId".to_string()]),
            locale: "zh-CN".to_string(),
        };
        let bytes = serde_json::to_vec(&meta).unwrap();
        let back: AsyncExportMeta = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(back, meta);
        assert_eq!(back.filters["beginTime"], "2026-12-01");
        assert!(back.filters.get("params").is_none());
        assert_eq!(normalize_filter_input(None), json!({}));
    }

    #[test]
    fn preset_definition_normalizes_fields_and_filters_without_db() {
        let (fields, filters) = normalize_export_preset_definition(
            AsyncExportModule::OperLog,
            Some(json!({
                "operName": " alice ",
                "status": "0",
                "params": { "beginTime": "2026-12-01", "endTime": "2026-12-18" },
                "pageNum": 99
            })),
            Some(vec![
                " title ".into(),
                "operId".into(),
                "title".into(),
                " ".into(),
            ]),
        )
        .expect("合法模板定义应通过归一");
        assert_eq!(
            fields,
            Some(vec!["title".to_string(), "operId".to_string()])
        );
        assert_eq!(filters["beginTime"], "2026-12-01");
        assert_eq!(filters["endTime"], "2026-12-18");
        assert!(filters.get("params").is_none());

        let (fields, filters) =
            normalize_export_preset_definition(AsyncExportModule::User, None, None)
                .expect("无字段无筛选应按默认空对象");
        assert!(fields.is_none());
        assert_eq!(filters, json!({}));
    }

    #[test]
    fn preset_definition_rejects_unknown_fields_and_unsupported_modules() {
        let err = normalize_export_preset_definition(
            AsyncExportModule::OperLog,
            None,
            Some(vec!["noSuchField".into()]),
        )
        .expect_err("未知字段应拒绝");
        assert_eq!(err.code, 400);

        let err = normalize_export_preset_definition(
            AsyncExportModule::User,
            None,
            Some(vec!["userName".into()]),
        )
        .expect_err("不支持字段的模块应拒绝");
        assert_eq!(err.code, 400);

        let err = normalize_export_preset_definition(
            AsyncExportModule::FlowDoc,
            Some(json!({"bogusField": 1})),
            Some(vec!["operId".into()]),
        )
        .expect_err("审批模块字段不属于 flow 列应拒绝");
        assert_eq!(err.code, 400);
    }
}
