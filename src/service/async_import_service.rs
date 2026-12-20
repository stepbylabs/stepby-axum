// stepby-axum/src/service/async_import_service.rs
//! 通用异步导入（b636）。
//!
//! 定位：复用现有同步导入的解析/校验/落库语义，把「上传 → 结构预检 → 后台执行 →
//! 失败行报告 → 任务中心进度/结果下载」做成可复用的模块化框架。b638 已接入用户、岗位、
//! 字典类型、字典数据、部门、角色、参数配置七个模块；后续模块只需扩展 [`AsyncImportModule`] 并在
//! `precheck` / `execute_job` 中接入同一套任务/存储/清理/权限基础设施。
//!
//! 数据不变量：
//! - 任务类型 `async_import` 已登记到 `sys_task_service::TASK_TYPES`；任务行是进度与
//!   归属的唯一事实源（`operator_id` + `tenant_id`）。
//! - 上传原件与失败行报告均落在存储后端 `uploads/async_imports` 下，按
//!   `input-{task_id}.xlsx` / `report-{task_id}.xlsx` 命名；任务删除、保留期清理与
//!   执行结束都会清理上传原件，报告随任务保留供下载。
//! - 权限：提交/预检/模板按模块权限（用户模块 = `system:user:import`）经
//!   `effective_perm_allows` 判定（PAT scope 同口径）；报告下载仅任务创建者或平台超管。
//! - 并发：worker 与同步导入共用 `HeavyEntry::UserImport` 4 路许可（`enter_waiting`
//!   排队等待，不把合法异步任务 429 判死）；提交/预检入口用 `try_enter` 早拒。
//! - 失败可观测：worker 外层使用 `background::spawn_tracked`（超时 + panic 隔离 + 指标），
//!   超时/错误都会把任务落 `failed`，不会停在 `running`。

use std::sync::Arc;
use std::time::Duration;

use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::common::AppError;
use crate::common::async_task_cancel;
use crate::common::background::spawn_tracked;
use crate::common::resource_gate::HeavyEntry;
use crate::entity::sys_task::Model as SysTaskModel;
use crate::middleware::Operator;
use crate::service::async_export_service::{ExportDownload, build_download_response};
use crate::service::import_parse::ImportErrorItem;
use crate::service::sys_task_service::TaskCreateDto;
use crate::state::AppState;
use crate::storage::StorageBackend;

/// `sys_task.task_type` 白名单成员（同步于 `sys_task_service::TASK_TYPES` 与前端筛选项）。
pub const ASYNC_IMPORT_TASK_TYPE: &str = "async_import";

/// 异步导入文件存储目录（上传原件 + 失败行报告）。
pub const ASYNC_IMPORT_DIR: &str = "uploads/async_imports";

/// 单个异步导入任务的执行超时（秒）。超时后 worker 主动把任务落 failed。
pub const ASYNC_IMPORT_JOB_TIMEOUT_SECS: u64 = 1800;

/// 后台任务外壳预算：比业务超时多留 30s 让超时分支完成 `fail_task` 落库与原件清理。
const ASYNC_IMPORT_SPAWN_BUDGET: Duration = Duration::from_secs(ASYNC_IMPORT_JOB_TIMEOUT_SECS + 30);

/// 预检/提交允许的模块。b637 扩员岗位/字典；b638 扩员部门/角色；b639 扩员参数配置。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum AsyncImportModule {
    User,
    Post,
    #[serde(rename = "dict_type")]
    DictType,
    #[serde(rename = "dict_data")]
    DictData,
    Dept,
    Role,
    Config,
}

impl AsyncImportModule {
    /// 解析路径中的模块代码；未登记模块返回 `None`（调用方 400）。
    pub fn parse(code: &str) -> Option<Self> {
        match code.trim().to_ascii_lowercase().as_str() {
            "user" => Some(Self::User),
            "post" => Some(Self::Post),
            "dict_type" => Some(Self::DictType),
            "dict_data" => Some(Self::DictData),
            "dept" => Some(Self::Dept),
            "role" => Some(Self::Role),
            "config" => Some(Self::Config),
            _ => None,
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Post => "post",
            Self::DictType => "dict_type",
            Self::DictData => "dict_data",
            Self::Dept => "dept",
            Self::Role => "role",
            Self::Config => "config",
        }
    }

    /// 模块基础权限（模板/预检/提交共用；经 `effective_perm_allows` 单一事实源判定）。
    pub fn permission(self) -> &'static str {
        match self {
            Self::User => "system:user:import",
            Self::Post => "system:post:add",
            Self::DictType | Self::DictData => "system:dict:add",
            Self::Dept => "system:dept:add",
            Self::Role => "system:role:add",
            Self::Config => "system:config:add",
        }
    }

    /// 覆盖更新（`updateSupport=true`）所需的额外编辑权限；`None` 表示基础权限已覆盖。
    pub fn update_permission(self) -> Option<&'static str> {
        match self {
            Self::User => Some("system:user:edit"),
            Self::Post => Some("system:post:edit"),
            Self::DictType | Self::DictData => Some("system:dict:edit"),
            Self::Dept => Some("system:dept:edit"),
            Self::Role => Some("system:role:edit"),
            Self::Config => Some("system:config:edit"),
        }
    }

    /// 路由层 any-of 权限集合：`{module}` 在 `MatchedPath` 中是模板而非真实值，
    /// 中间件只能按模块族放行；精确模块权限与更新权限由 service 判定。
    pub fn route_permissions() -> &'static [&'static str] {
        &[
            "system:user:import",
            "system:post:add",
            "system:dict:add",
            "system:dept:add",
            "system:role:add",
            "system:config:add",
        ]
    }

    /// 任务中心展示用任务名（同时作为报告文件名基名）。
    pub fn task_name(self) -> String {
        match self {
            Self::User => crate::tr!("msg.import.async_task_user").to_string(),
            Self::Post => crate::tr!("msg.import.async_task_post").to_string(),
            Self::DictType => crate::tr!("msg.import.async_task_dict_type").to_string(),
            Self::DictData => crate::tr!("msg.import.async_task_dict_data").to_string(),
            Self::Dept => crate::tr!("msg.import.async_task_dept").to_string(),
            Self::Role => crate::tr!("msg.import.async_task_role").to_string(),
            Self::Config => crate::tr!("msg.import.async_task_config").to_string(),
        }
    }

    /// 模板下载文件名基名（不含 `.xlsx`）。
    pub fn template_file_name(self) -> &'static str {
        match self {
            Self::User => "user_import_template",
            Self::Post => "post_import_template",
            Self::DictType => "dict_type_import_template",
            Self::DictData => "dict_data_import_template",
            Self::Dept => "dept_import_template",
            Self::Role => "role_import_template",
            Self::Config => "config_import_template",
        }
    }
}

/// 异步导入预检结果（不落库、不写任务）。
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AsyncImportPrecheckVo {
    /// 模块代码
    pub module: String,
    /// 数据行总数（不含表头/空行）
    pub total_rows: u32,
    /// 结构校验通过行数
    pub valid_rows: u32,
    /// 结构校验失败行数
    pub invalid_rows: u32,
    /// 失败行明细（按物理行号升序）
    pub error_list: Vec<ImportErrorItem>,
}

/// 异步导入提交结果。
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AsyncImportSubmitVo {
    /// 任务中心任务 ID
    pub task_id: i64,
}

/// 异步导入元数据版本（侧车 JSON，供失败/取消任务重试；成功任务会清理该文件）。
pub const ASYNC_IMPORT_META_VERSION: u32 = 1;

/// 后台任务参数（在请求 task-local 内捕获 locale 与默认口令，spawn 后显式注入）。
pub(crate) struct PreparedJob {
    task_id: i64,
    module: AsyncImportModule,
    tenant_id: i64,
    operator_username: String,
    operator_user_id: i64,
    update_support: bool,
    default_password: Option<String>,
    locale: String,
}

/// 重试所需的持久化元数据（b640）：只保存执行必需的非敏感参数，不落任何口令。
///
/// 失败/取消任务保留原上传文件 + 本元数据侧车，直到任务被删除或保留期清理；
/// 重试时由当前操作者权限重新校验，用户模块的初始口令按重试时租户配置重新解析。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AsyncImportMeta {
    pub version: u32,
    pub module: AsyncImportModule,
    pub update_support: bool,
    pub locale: String,
}

/// 上传原件存储键。任务行删除后由 [`delete_job_files_with_storage`] 幂等清理。
pub fn input_storage_key(task_id: i64) -> String {
    format!("input-{task_id}.xlsx")
}

/// 失败行报告存储键（始终生成；全部成功时为仅含表头的空报告，下载入口无特殊情况）。
pub fn report_storage_key(task_id: i64) -> String {
    format!("report-{task_id}.xlsx")
}

/// 重试元数据侧车存储键（b640）；成功任务清理，失败/取消任务保留供重试。
pub fn meta_storage_key(task_id: i64) -> String {
    format!("meta-{task_id}.json")
}

/// 校验模块级权限（模板/预检/提交共用；PAT 需用户权限 + scope 同时覆盖）。
///
/// `require_update=true` 时再校验覆盖更新所需的编辑权限（全部模块统一 `:edit`，
/// 用户模块为 `system:user:edit`——b655 起与同步导入、其它模块同一判据）。
pub(crate) async fn ensure_module_permission(
    state: &AppState,
    operator: &Operator,
    module: AsyncImportModule,
    require_update: bool,
) -> Result<(), AppError> {
    let user_id = operator.user_id_i64()?;
    let permissions = state
        .menu_service
        .get_permissions_by_user_id(user_id)
        .await?;
    if !crate::middleware::permission::effective_perm_allows(
        operator.pat_scopes(),
        &permissions,
        module.permission(),
    ) {
        return Err(AppError::new(
            403,
            crate::tr!("error.task.async_import_forbidden"),
        ));
    }
    if require_update
        && let Some(edit_perm) = module.update_permission()
        && !crate::middleware::permission::effective_perm_allows(
            operator.pat_scopes(),
            &permissions,
            edit_perm,
        )
    {
        return Err(AppError::new(
            403,
            crate::tr!("error.task.async_import_update_forbidden"),
        ));
    }
    Ok(())
}

/// 覆盖更新权限校验（同步导入与异步导入共用同一判据）：
/// 同时要求模块基础权限与模块编辑权限，且 PAT 需用户权限与 scope 双覆盖。
pub(crate) async fn ensure_module_update_permission(
    state: &AppState,
    operator: &Operator,
    module: AsyncImportModule,
) -> Result<(), AppError> {
    ensure_module_permission(state, operator, module, true).await
}

/// 校验上传文件名/大小（同步导入与异步导入同一口径：仅 xlsx、≤5 MiB）。
pub fn validate_import_upload(file_name: Option<&str>, size: usize) -> Result<(), AppError> {
    if let Some(name) = file_name
        && !name.to_lowercase().ends_with(".xlsx")
    {
        return Err(AppError::bad_request(&crate::tr!("excel.tip_import_xlsx")));
    }
    if size == 0 {
        return Err(AppError::bad_request(&crate::tr!(
            "error.common_handler.field_not_found_file"
        )));
    }
    if size > crate::common::excel::MAX_IMPORT_SIZE {
        return Err(AppError::bad_request(&crate::tr!(
            "error.task.async_import_file_too_large",
            max = crate::common::excel::MAX_IMPORT_SIZE
        )));
    }
    Ok(())
}

/// 模板下载响应（xlsx + 双语下载文件名响应头）。
pub fn build_xlsx_download_response(bytes: Vec<u8>, filename: &str) -> Result<Response, AppError> {
    use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
    let len = bytes.len();
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        ),
    );
    if let Ok(v) = HeaderValue::from_str(&len.to_string()) {
        headers.insert(header::CONTENT_LENGTH, v);
    }
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    crate::common::http_download::apply_download_headers(&mut headers, filename, filename);
    Ok((StatusCode::OK, headers, bytes).into_response())
}

/// 生成模块导入模板（各模块复用同一份列定义，默认全部字段）。
pub fn template_bytes(module: AsyncImportModule, locale_zh: bool) -> Result<Vec<u8>, AppError> {
    crate::service::import_template::build_template(module, locale_zh, None)
}

/// 按用户选中的字段子集/顺序生成模块导入模板（b641）。
pub fn template_bytes_with_fields(
    module: AsyncImportModule,
    locale_zh: bool,
    fields: Option<&[String]>,
) -> Result<Vec<u8>, AppError> {
    crate::service::import_template::build_template(module, locale_zh, fields)
}

/// 解析模板下载表单中的 `fields`（逗号/中文逗号分隔；缺省或全空白 = 全部字段）。
pub fn parse_template_fields(raw: Option<&str>) -> Option<Vec<String>> {
    let raw = raw?;
    let items: Vec<String> = raw
        .split([',', '，'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if items.is_empty() { None } else { Some(items) }
}

/// 模块模板字段元数据（供前端自定义模板列）。
pub async fn template_fields(
    state: &AppState,
    operator: &Operator,
    module: AsyncImportModule,
) -> Result<crate::service::import_template::ImportTemplateFieldsVo, AppError> {
    ensure_module_permission(state, operator, module, false).await?;
    Ok(crate::service::import_template::template_fields(module))
}

/// 模块结构预检统一分派（预检端点与提交前置校验共用同一路径，避免两份 match 漂移）。
fn precheck_module_bytes(
    module: AsyncImportModule,
    bytes: &[u8],
) -> Result<crate::service::import_parse::ImportPrecheckVo, crate::common::error::ServiceError> {
    match module {
        AsyncImportModule::User => crate::service::sys_user_service::precheck_import_xlsx(bytes),
        AsyncImportModule::Post => {
            crate::service::sys_post_service::precheck_post_import_xlsx(bytes)
        }
        AsyncImportModule::DictType => {
            crate::service::sys_dict_service::precheck_dict_type_import_xlsx(bytes)
        }
        AsyncImportModule::DictData => {
            crate::service::sys_dict_service::precheck_dict_data_import_xlsx(bytes)
        }
        AsyncImportModule::Dept => {
            crate::service::sys_dept_service::precheck_dept_import_xlsx(bytes)
        }
        AsyncImportModule::Role => {
            crate::service::sys_role_service::precheck_role_import_xlsx(bytes)
        }
        AsyncImportModule::Config => {
            crate::service::sys_config_service::precheck_config_import_xlsx(bytes)
        }
    }
}

/// 模板端点：模块权限校验后按可选字段子集/顺序返回 xlsx 响应。
pub async fn template(
    state: &AppState,
    operator: &Operator,
    module: AsyncImportModule,
    fields: Option<Vec<String>>,
) -> Result<Response, AppError> {
    ensure_module_permission(state, operator, module, false).await?;
    let locale_zh = crate::common::i18n::is_zh();
    let bytes = template_bytes_with_fields(module, locale_zh, fields.as_deref())?;
    build_xlsx_download_response(bytes, &format!("{}.xlsx", module.template_file_name()))
}

/// 结构预检（不落库）：解析 + 行级校验 + 批内重复检查。
///
/// `update_support=true` 时要求调用者具备模块编辑权限（与提交阶段同一判据）。
pub async fn precheck(
    state: &AppState,
    operator: &Operator,
    module: AsyncImportModule,
    update_support: bool,
    file_name: Option<&str>,
    bytes: &[u8],
) -> Result<AsyncImportPrecheckVo, AppError> {
    ensure_module_permission(state, operator, module, update_support).await?;
    validate_import_upload(file_name, bytes.len())?;
    let checked = precheck_module_bytes(module, bytes)?;
    Ok(AsyncImportPrecheckVo {
        module: module.code().to_string(),
        total_rows: checked.total_rows,
        valid_rows: checked.valid_rows,
        invalid_rows: checked.invalid_rows,
        error_list: checked.error_list,
    })
}

/// 用户模块初始口令在入队前解析（读取失败按 503 且不创建任务；重试时按源任务租户重解析）。
async fn resolve_default_password(
    state: &AppState,
    module: AsyncImportModule,
    tenant_id: i64,
) -> Result<Option<String>, AppError> {
    match module {
        AsyncImportModule::User => Ok(Some(
            crate::handler::sys_user_handler::resolve_import_default_password(
                state
                    .config_service
                    .get_config_value_by_key_cached("sys.user.initPassword", Some(tenant_id))
                    .await,
            )?,
        )),
        AsyncImportModule::Post
        | AsyncImportModule::DictType
        | AsyncImportModule::DictData
        | AsyncImportModule::Dept
        | AsyncImportModule::Role
        | AsyncImportModule::Config => Ok(None),
    }
}

async fn persist_import_meta(
    storage: &dyn StorageBackend,
    tenant_id: i64,
    task_id: i64,
    meta: &AsyncImportMeta,
) -> Result<(), AppError> {
    let bytes = serde_json::to_vec(meta).map_err(|err| {
        tracing::warn!(task_id = task_id, error = %err, "异步导入元数据序列化失败");
        AppError::internal(&crate::tr!("error.task.async_task_meta_invalid"))
    })?;
    storage
        .save(
            ASYNC_IMPORT_DIR,
            tenant_id,
            &meta_storage_key(task_id),
            "",
            &bytes,
        )
        .await?;
    Ok(())
}

/// 任务行已建但输入/元数据持久化失败时的事务性清理（b640）：
/// 先落 failed 再删除任务行与可能残留的文件，避免用户收到提交失败却在任务中心看到幽灵行。
async fn cleanup_created_import_task(state: &AppState, task_id: i64, tenant_id: i64, reason: &str) {
    let msg = crate::common::redact::fold_abs_paths(reason);
    match state.task_service.fail_task(task_id, msg, state).await {
        Ok(_) => {}
        Err(err) => {
            tracing::warn!(
                task_id = task_id,
                error = %crate::common::redact::fold_abs_paths(&err.to_string()),
                "异步导入创建失败清理：failed 终态未落库，保留任务行"
            );
            return;
        }
    }
    match state.resolve_storage().await {
        Ok(storage) => {
            delete_job_files_with_storage(storage.as_ref(), task_id, tenant_id).await;
        }
        Err(err) => {
            tracing::warn!(
                task_id = task_id,
                action = "cleanup_created_import_task",
                error = %crate::common::redact::fold_abs_paths(&err.to_string()),
                "异步导入创建失败清理：解析存储后端失败，跳过文件清理（文件可能残留）"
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
            "异步导入创建失败清理：删除任务行失败（行已 failed，可由用户手动删除）"
        );
    }
}

/// 启动已准备好的异步导入 worker（submit 与 retry 共用同一入口，避免两套 spawn 参数漂移）。
pub(crate) fn spawn_prepared_job(state: Arc<AppState>, job: PreparedJob) {
    spawn_tracked(
        "asyncImport",
        ASYNC_IMPORT_SPAWN_BUDGET,
        Some(crate::observability::metrics::MetricsRegistry::global()),
        async move {
            run_job(state, job).await;
        },
    );
}

/// 提交异步导入：权限校验 → 文件/结构预检 → 解析初始口令 → 建任务 → 持久化原件/元数据 → 启动 worker。
#[allow(clippy::too_many_arguments)]
pub async fn submit(
    state: &Arc<AppState>,
    operator: &Operator,
    module: AsyncImportModule,
    update_support: bool,
    file_name: Option<&str>,
    bytes: Vec<u8>,
) -> Result<AsyncImportSubmitVo, AppError> {
    let user_id = operator.user_id_i64()?;
    ensure_module_permission(state, operator, module, update_support).await?;
    validate_import_upload(file_name, bytes.len())?;

    // 提交前做一次结构预检：损坏文件/缺表头/超行数直接 400，不产生无意义任务；
    // 行级错误不拦截（会进入失败行报告），但完全没有数据行时拒绝空导入。
    let checked = precheck_module_bytes(module, &bytes)?;
    if checked.total_rows == 0 {
        return Err(AppError::bad_request(&crate::tr!(
            "error.task.async_import_empty"
        )));
    }

    // 初始口令只在用户导入入队前解析：读取失败按既有口径 503 且不创建任务
    // （避免任务先成功建行再失败）；其他模块不需要该配置。
    let default_password = resolve_default_password(state, module, operator.tenant_id()).await?;

    let task = state
        .task_service
        .create_task(
            TaskCreateDto {
                task_type: ASYNC_IMPORT_TASK_TYPE.to_string(),
                task_name: module.task_name(),
                total: 100,
                operator_id: Some(user_id),
            },
            operator.username(),
            operator.tenant_id(),
            state,
        )
        .await?;

    // 上传原件落存储：worker 通过任务 ID 读回，避免长任务把 5 MiB 文件常驻内存队列。
    let storage = match state.resolve_storage().await {
        Ok(s) => s,
        Err(err) => {
            cleanup_created_import_task(
                state,
                task.task_id,
                operator.tenant_id(),
                &err.to_string(),
            )
            .await;
            return Err(err.into());
        }
    };
    if let Err(err) = storage
        .save(
            ASYNC_IMPORT_DIR,
            operator.tenant_id(),
            &input_storage_key(task.task_id),
            "",
            &bytes,
        )
        .await
    {
        cleanup_created_import_task(state, task.task_id, operator.tenant_id(), &err.to_string())
            .await;
        return Err(err);
    }

    let locale = crate::common::i18n::current_locale().to_string();
    let meta = AsyncImportMeta {
        version: ASYNC_IMPORT_META_VERSION,
        module,
        update_support,
        locale: locale.clone(),
    };
    if let Err(err) =
        persist_import_meta(storage.as_ref(), operator.tenant_id(), task.task_id, &meta).await
    {
        cleanup_created_import_task(state, task.task_id, operator.tenant_id(), &err.to_string())
            .await;
        return Err(err);
    }

    let job = PreparedJob {
        task_id: task.task_id,
        module,
        tenant_id: operator.tenant_id(),
        operator_username: operator.username().to_string(),
        operator_user_id: user_id,
        update_support,
        default_password,
        locale,
    };
    spawn_prepared_job(state.clone(), job);

    Ok(AsyncImportSubmitVo {
        task_id: task.task_id,
    })
}

/// 由失败/取消的异步导入任务构造新任务（b640，不 spawn）。
///
/// 仅校验/读取与建行落盘；重试幂等槽由 `async_task_control` 在新任务落盘后、
/// spawn 之前写入，保证槽写入失败时不会留下已启动的孤儿 worker。
pub(crate) async fn prepare_retry_job(
    state: &Arc<AppState>,
    operator: &Operator,
    source: &SysTaskModel,
) -> Result<(i64, PreparedJob), AppError> {
    if source.task_type != ASYNC_IMPORT_TASK_TYPE {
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
    let Some(input_bytes) = storage
        .read(
            ASYNC_IMPORT_DIR,
            source.tenant_id,
            &input_storage_key(source.task_id),
        )
        .await?
    else {
        return Err(AppError::conflict(&crate::tr!(
            "error.task.async_task_retry_source_missing"
        )));
    };
    let Some(meta_bytes) = storage
        .read(
            ASYNC_IMPORT_DIR,
            source.tenant_id,
            &meta_storage_key(source.task_id),
        )
        .await?
    else {
        return Err(AppError::conflict(&crate::tr!(
            "error.task.async_task_retry_source_missing"
        )));
    };
    let meta: AsyncImportMeta = serde_json::from_slice(&meta_bytes).map_err(|err| {
        tracing::warn!(task_id = source.task_id, error = %err, "异步导入重试元数据损坏");
        AppError::conflict(&crate::tr!("error.task.async_task_meta_invalid"))
    })?;
    if meta.version != ASYNC_IMPORT_META_VERSION {
        return Err(AppError::conflict(&crate::tr!(
            "error.task.async_task_meta_invalid"
        )));
    }
    // 权限按**当前重试操作者**重新校验（不能沿用源任务创建时权限——可能已被回收）。
    ensure_module_permission(state, operator, meta.module, meta.update_support).await?;
    validate_import_upload(Some("retry.xlsx"), input_bytes.len())?;
    let checked = precheck_module_bytes(meta.module, &input_bytes)?;
    if checked.total_rows == 0 {
        return Err(AppError::bad_request(&crate::tr!(
            "error.task.async_import_empty"
        )));
    }
    let user_id = operator.user_id_i64()?;
    let default_password = resolve_default_password(state, meta.module, source.tenant_id).await?;

    let task = state
        .task_service
        .create_task(
            TaskCreateDto {
                task_type: ASYNC_IMPORT_TASK_TYPE.to_string(),
                // 沿用源任务名称，保持任务中心可追溯（同一业务对象的重试记录成对出现）
                task_name: source.task_name.clone(),
                total: 100,
                operator_id: Some(user_id),
            },
            operator.username(),
            source.tenant_id,
            state,
        )
        .await?;

    if let Err(err) = storage
        .save(
            ASYNC_IMPORT_DIR,
            source.tenant_id,
            &input_storage_key(task.task_id),
            "",
            &input_bytes,
        )
        .await
    {
        cleanup_created_import_task(state, task.task_id, source.tenant_id, &err.to_string()).await;
        return Err(err);
    }
    let new_meta = AsyncImportMeta {
        version: ASYNC_IMPORT_META_VERSION,
        module: meta.module,
        update_support: meta.update_support,
        locale: if meta.locale.trim().is_empty() {
            "zh-CN".to_string()
        } else {
            meta.locale
        },
    };
    if let Err(err) =
        persist_import_meta(storage.as_ref(), source.tenant_id, task.task_id, &new_meta).await
    {
        cleanup_created_import_task(state, task.task_id, source.tenant_id, &err.to_string()).await;
        return Err(err);
    }

    let job = PreparedJob {
        task_id: task.task_id,
        module: new_meta.module,
        tenant_id: source.tenant_id,
        operator_username: operator.username().to_string(),
        operator_user_id: user_id,
        update_support: new_meta.update_support,
        default_password,
        locale: new_meta.locale,
    };
    Ok((task.task_id, job))
}

/// 后台 worker 外壳：注入 locale、统一超时兜底（超时主动落 failed）、按结局保留/清理文件。
async fn run_job(state: Arc<AppState>, job: PreparedJob) {
    let task_id = job.task_id;
    let tenant_id = job.tenant_id;
    let locale = job.locale.clone();
    // b640：注册本地取消通道（仅用于低延迟唤醒等闸；权威状态仍是 sys_task）。
    let (_cancel_guard, cancel_rx) = async_task_cancel::register(task_id);
    let result = tokio::time::timeout(
        Duration::from_secs(ASYNC_IMPORT_JOB_TIMEOUT_SECS),
        crate::common::i18n::LOCALE.scope(locale, execute_job(state.clone(), job, cancel_rx)),
    )
    .await;
    let failure = match &result {
        Ok(Ok(())) => None,
        Ok(Err(err)) => Some(crate::common::redact::fold_abs_paths(&err.to_string())),
        Err(_) => Some(crate::tr!("error.task.async_import_timeout").to_string()),
    };
    if let Some(msg) = failure {
        match state
            .task_service
            .fail_task(task_id, msg.clone(), &state)
            .await
        {
            Ok(row) if row.status == crate::service::sys_task_service::TASK_STATUS_CANCELLED => {
                tracing::info!(
                    task_id = task_id,
                    "异步导入已取消（保留原件与元数据供重试）"
                );
            }
            Ok(_) => {
                tracing::warn!(task_id = task_id, error = %msg, "异步导入失败（保留原件与元数据供重试）")
            }
            Err(e) => tracing::warn!(
                task_id = task_id,
                action = "fail_task",
                error = %crate::common::redact::fold_abs_paths(&e.to_string()),
                "异步导入失败终态未能落库（任务会停在 running）"
            ),
        }
    }
    // b640：成功任务清理原件与元数据（不可重试）；失败/取消保留原件与元数据直到任务删除
    // 或保留期清理，供任务中心重试。清理幂等，任务删除清理仍保留兜底。
    if result.as_ref().is_ok_and(|inner| inner.is_ok()) {
        match state.resolve_storage().await {
            Ok(storage) => {
                for (label, key) in [
                    ("input", input_storage_key(task_id)),
                    ("meta", meta_storage_key(task_id)),
                ] {
                    if let Err(err) = storage.delete(ASYNC_IMPORT_DIR, tenant_id, &key).await {
                        tracing::warn!(
                            task_id = task_id,
                            file = label,
                            error = %crate::common::redact::fold_abs_paths(&err.to_string()),
                            "异步导入成功后文件清理失败（文件可能残留）"
                        );
                    }
                }
            }
            Err(err) => {
                tracing::warn!(
                    task_id = task_id,
                    action = "cleanup_import_files",
                    error = %crate::common::redact::fold_abs_paths(&err.to_string()),
                    "异步导入成功后文件清理：解析存储后端失败（文件可能残留）"
                );
            }
        }
    }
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
            "异步导入进度更新失败（任务中心不会显示中间态）"
        );
    }
}

/// 执行导入：等用户导入闸（可取消）→ 确认 pending→running → 读原件 → 按模块复用对应
/// 导入校验/落库 → 生成失败行报告 → 完成任务。
///
/// b640 取消语义：任务在排队阶段保持 `pending`，只有取到许可后才由
/// `update_progress` 原子推进为 `running`；取消接口只 CAS `pending → cancelled`，
/// 二者在同一行上互斥 ⇒ 不会出现"数据已写入却显示已取消"的假终态。
async fn execute_job(
    state: Arc<AppState>,
    job: PreparedJob,
    mut cancel_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<(), AppError> {
    let task_id = job.task_id;

    // 租户运行时门禁（b655）：入队后租户被停用/到期（含宽限期只读）时不得再执行写导入。
    // 放在取资源闸之前：受限租户不占用全局并发许可；失败走 run_job 落 failed 并保留原件/元数据，
    // 续费或恢复后可重试。
    if job.tenant_id != 0 {
        state
            .tenant_service
            .ensure_tenant_active_observed(
                crate::common::tenant::TenantGateChannel::AsyncImport,
                crate::common::tenant::TenantGateDecision::Skipped,
                job.tenant_id,
            )
            .await?;
    }

    // 与同步用户导入共用同一把 4 路许可：后台任务排队等待，不把合法任务 429 判死；
    // 排队期间监听取消通知 + 周期回查 DB（跨实例取消也能在等闸时收敛）。
    let gate = {
        let wait_state = state.clone();
        crate::common::resource_gate::enter_waiting_cancellable(
            HeavyEntry::UserImport,
            async move {
                async_task_cancel::wait_until_cancelled(
                    &wait_state,
                    task_id,
                    &mut cancel_rx,
                    Duration::from_secs(1),
                )
                .await;
            },
        )
        .await
    };
    let Some(_gate) = gate else {
        return Err(AppError::new(
            409,
            crate::tr!("error.task.async_import_cancelled"),
        ));
    };

    // 原子认领 pending→running（若取消 CAS 先赢，这里返回 cancelled 行 → 中止且不读文件）。
    let claimed = state
        .task_service
        .update_progress(task_id, 10, Some(100), &state)
        .await?;
    if claimed.status != "running" {
        return Err(AppError::new(
            409,
            crate::tr!("error.task.async_import_aborted_terminal"),
        ));
    }
    report_progress(&state, task_id, 20).await;

    let storage = state.resolve_storage().await?;
    let bytes = storage
        .read(ASYNC_IMPORT_DIR, job.tenant_id, &input_storage_key(task_id))
        .await?
        .ok_or_else(|| {
            AppError::bad_request(&crate::tr!("error.task.async_import_input_missing"))
        })?;

    let result = match job.module {
        AsyncImportModule::User => {
            let default_password = job.default_password.as_deref().ok_or_else(|| {
                AppError::internal(&crate::tr!("error.task.async_import_password_missing"))
            })?;
            state
                .user_service
                .import_users(
                    bytes.clone(),
                    job.update_support,
                    &job.operator_username,
                    job.operator_user_id,
                    job.tenant_id,
                    default_password,
                )
                .await?
        }
        AsyncImportModule::Post => {
            state
                .post_service
                .import_posts(
                    &bytes,
                    job.update_support,
                    &job.operator_username,
                    job.operator_user_id,
                    job.tenant_id,
                )
                .await?
        }
        AsyncImportModule::DictType => {
            state
                .dict_service
                .import_dict_types(
                    &bytes,
                    job.update_support,
                    &job.operator_username,
                    job.operator_user_id,
                    job.tenant_id,
                )
                .await?
        }
        AsyncImportModule::DictData => {
            state
                .dict_service
                .import_dict_data(
                    &bytes,
                    job.update_support,
                    &job.operator_username,
                    job.operator_user_id,
                    job.tenant_id,
                )
                .await?
        }
        AsyncImportModule::Dept => {
            state
                .dept_service
                .import_depts(
                    &bytes,
                    job.update_support,
                    &job.operator_username,
                    job.operator_user_id,
                    job.tenant_id,
                )
                .await?
        }
        AsyncImportModule::Role => {
            state
                .role_service
                .import_roles(
                    &bytes,
                    job.update_support,
                    &job.operator_username,
                    job.operator_user_id,
                    job.tenant_id,
                )
                .await?
        }
        AsyncImportModule::Config => {
            state
                .config_service
                .import_configs(
                    &bytes,
                    job.update_support,
                    &job.operator_username,
                    job.operator_user_id,
                    job.tenant_id,
                )
                .await?
        }
    };
    report_progress(&state, task_id, 70).await;

    // 极端排队/执行超过孤儿陈旧线时回收器可能已把任务判 failed；此时不得再落报告
    // （否则任务行终态 failed 而存储里多出无主文件，任务删除也不会再清它）。
    let current = state.task_service.get_task_by_id(task_id, None).await?;
    if !matches!(current.status.as_str(), "pending" | "running") {
        return Err(AppError::new(
            409,
            crate::tr!("error.task.async_import_aborted_terminal"),
        ));
    }

    let locale_zh = crate::common::i18n::is_zh();
    let (report_headers, report_rows) =
        build_failure_report_table(job.module, &bytes, &result.error_list, locale_zh);
    let report_bytes = crate::common::excel::export_table_xlsx_bytes(
        crate::tr!("excel.sheet.import_failures").to_string(),
        report_headers,
        report_rows,
    )
    .await?;
    report_progress(&state, task_id, 85).await;

    storage
        .save(
            ASYNC_IMPORT_DIR,
            job.tenant_id,
            &report_storage_key(task_id),
            "",
            &report_bytes,
        )
        .await?;
    report_progress(&state, task_id, 95).await;

    let msg = crate::tr!(
        "msg.import.async_result",
        success = result.success,
        failed = result.error_list.len()
    );
    let done = state
        .task_service
        .complete_task(task_id, Some(msg.to_string()), &state)
        .await?;
    if done.status != "success" {
        // 终态竞争失败（极端超时被回收器判 failed/取消）：清掉刚落盘的无主报告。
        let report_key = report_storage_key(task_id);
        if let Err(err) = storage
            .delete(ASYNC_IMPORT_DIR, job.tenant_id, &report_key)
            .await
        {
            tracing::warn!(
                task_id = task_id,
                error = %crate::common::redact::fold_abs_paths(&err.to_string()),
                "异步导入终态竞争失败后的无主报告清理失败（文件可能残留）"
            );
        }
        return Err(AppError::new(
            409,
            crate::tr!("error.task.async_import_aborted_terminal"),
        ));
    }
    Ok(())
}

/// 通用失败行报告（b637；b641 增加敏感列脱敏）：表头 = 原上传表头（保持原列序与全部列）+
/// 行号/错误原因，数据行 = 原上传行（敏感列按模块+表头自动脱敏）+ 错误原因。
/// 不依赖任何模块的固定列定义，未知表头原样保留。
fn build_failure_report_table(
    module: AsyncImportModule,
    xlsx_bytes: &[u8],
    errors: &[ImportErrorItem],
    locale_zh: bool,
) -> (Vec<String>, Vec<Vec<String>>) {
    let raw_rows = crate::common::excel::read_xlsx_rows_limited(
        xlsx_bytes,
        crate::common::excel::MAX_IMPORT_ROWS,
    )
    .unwrap_or_default();
    let original_headers: Vec<String> = raw_rows.first().cloned().unwrap_or_default();
    let col_count = original_headers.len();
    let row_label = if locale_zh { "行号" } else { "Row" };
    let err_label = if locale_zh {
        "错误原因"
    } else {
        "Error Reason"
    };
    let mut headers = Vec::with_capacity(col_count + 2);
    headers.push(row_label.to_string());
    headers.extend(original_headers.iter().cloned());
    headers.push(err_label.to_string());

    let mut rows = Vec::with_capacity(errors.len());
    for item in errors {
        // 行号是 1-based；row_num=0 视为无对应原始行（走下方空白补齐），不用 saturating_sub 蒙混成第 1 行。
        let idx = item
            .row_num
            .checked_sub(1)
            .and_then(|n| usize::try_from(n).ok());
        let mut out_row = Vec::with_capacity(col_count + 2);
        out_row.push(item.row_num.to_string());
        if let Some(raw) = idx.and_then(|i| raw_rows.get(i)) {
            for c in 0..col_count {
                let header = original_headers.get(c).map(String::as_str).unwrap_or("");
                let value = raw.get(c).map(String::as_str).unwrap_or("");
                out_row.push(crate::service::import_template::mask_report_cell(
                    module, header, value,
                ));
            }
        } else {
            out_row.extend(std::iter::repeat_n(String::new(), col_count));
        }
        out_row.push(item.error.clone());
        rows.push(out_row);
    }
    (headers, rows)
}

/// 读取已完成异步导入任务的失败行报告（任务未成功或文件缺失分别给出明确错误）。
pub async fn load_import_report(
    state: &AppState,
    task: &SysTaskModel,
) -> Result<Option<ExportDownload>, AppError> {
    if task.status != "success" {
        return Err(AppError::bad_request(&crate::tr!(
            "error.task.async_import_not_success"
        )));
    }
    let storage = state.resolve_storage().await?;
    let key = report_storage_key(task.task_id);
    let Some(bytes) = storage.read(ASYNC_IMPORT_DIR, task.tenant_id, &key).await? else {
        return Ok(None);
    };
    let safe_name = crate::common::http_download::sanitize_filename(&task.task_name);
    let base = if safe_name.is_empty() {
        format!("import_report_{}", task.task_id)
    } else {
        format!("{}_{}_report", safe_name, task.task_id)
    };
    Ok(Some(ExportDownload {
        bytes,
        filename: format!("{base}.xlsx"),
        content_type: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    }))
}

/// 删除异步导入任务的文件（上传原件 + 失败行报告；幂等）。失败只记 WARN，不回滚任务删除。
pub async fn delete_job_files_with_storage(
    storage: &dyn crate::storage::StorageBackend,
    task_id: i64,
    tenant_id: i64,
) {
    for (label, key) in [
        ("input", input_storage_key(task_id)),
        ("report", report_storage_key(task_id)),
        ("meta", meta_storage_key(task_id)),
    ] {
        if let Err(err) = storage.delete(ASYNC_IMPORT_DIR, tenant_id, &key).await {
            tracing::warn!(
                task_id = task_id,
                file = label,
                error = %crate::common::redact::fold_abs_paths(&err.to_string()),
                "异步导入文件清理失败（文件可能残留）"
            );
        }
    }
}

/// 批量清理若干任务对应的异步导入文件（仅处理 `task_type = async_import` 的任务）。
pub async fn cleanup_job_files(state: &AppState, tasks: &[SysTaskModel]) {
    if !tasks.iter().any(|t| t.task_type == ASYNC_IMPORT_TASK_TYPE) {
        return;
    }
    let storage = match state.resolve_storage().await {
        Ok(s) => s,
        Err(err) => {
            tracing::warn!(
                error = %crate::common::redact::fold_abs_paths(&err.to_string()),
                "解析存储后端失败：跳过异步导入文件清理"
            );
            return;
        }
    };
    for task in tasks
        .iter()
        .filter(|t| t.task_type == ASYNC_IMPORT_TASK_TYPE)
    {
        delete_job_files_with_storage(storage.as_ref(), task.task_id, task.tenant_id).await;
    }
}

/// 报告下载响应（与异步导出下载同一构造，统一 content-type / 下载头 / no-store）。
pub fn build_report_response(download: ExportDownload) -> Response {
    build_download_response(download)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_workbook() -> Vec<u8> {
        let mut wb = rust_xlsxwriter::Workbook::new();
        let ws = wb.add_worksheet();
        ws.set_name("users").unwrap();
        let headers = [
            "登录名称",
            "用户姓名",
            "部门名称",
            "手机号码",
            "邮箱",
            "性别",
            "状态",
        ];
        for (c, h) in headers.iter().enumerate() {
            ws.write_string(0, c as u16, *h).unwrap();
        }
        let rows: [[&str; 7]; 3] = [
            [
                "alice_async",
                "爱丽丝",
                "",
                "13800138001",
                "alice_async@example.com",
                "女",
                "正常",
            ],
            [
                "bob_async",
                "鲍勃",
                "",
                "13800138002",
                "bob_async@example.com",
                "?? ",
                "正常",
            ],
            // 与第 2 行登录名批内重复（邮箱不同，确保命中登录名重复分支）
            [
                "alice_async",
                "爱丽丝二号",
                "",
                "13800138003",
                "alice_async2@example.com",
                "男",
                "正常",
            ],
        ];
        for (r, row) in rows.iter().enumerate() {
            for (c, v) in row.iter().enumerate() {
                ws.write_string((r + 1) as u32, c as u16, *v).unwrap();
            }
        }
        wb.save_to_buffer().unwrap()
    }

    #[test]
    fn module_parse_permission_and_code_single_source() {
        assert_eq!(
            AsyncImportModule::parse("user"),
            Some(AsyncImportModule::User)
        );
        assert_eq!(
            AsyncImportModule::parse(" USER "),
            Some(AsyncImportModule::User)
        );
        assert_eq!(
            AsyncImportModule::parse("post"),
            Some(AsyncImportModule::Post)
        );
        assert_eq!(
            AsyncImportModule::parse("dict_type"),
            Some(AsyncImportModule::DictType)
        );
        assert_eq!(
            AsyncImportModule::parse("dict_data"),
            Some(AsyncImportModule::DictData)
        );
        assert_eq!(
            AsyncImportModule::parse("dept"),
            Some(AsyncImportModule::Dept)
        );
        assert_eq!(
            AsyncImportModule::parse("role"),
            Some(AsyncImportModule::Role)
        );
        assert_eq!(
            AsyncImportModule::parse("config"),
            Some(AsyncImportModule::Config)
        );
        assert_eq!(AsyncImportModule::parse("unknown"), None);
        assert_eq!(AsyncImportModule::User.code(), "user");
        assert_eq!(AsyncImportModule::Post.code(), "post");
        assert_eq!(AsyncImportModule::DictType.code(), "dict_type");
        assert_eq!(AsyncImportModule::DictData.code(), "dict_data");
        assert_eq!(AsyncImportModule::Dept.code(), "dept");
        assert_eq!(AsyncImportModule::Role.code(), "role");
        assert_eq!(AsyncImportModule::Config.code(), "config");
        assert_eq!(AsyncImportModule::User.permission(), "system:user:import");
        assert_eq!(AsyncImportModule::Post.permission(), "system:post:add");
        assert_eq!(
            AsyncImportModule::Post.update_permission(),
            Some("system:post:edit")
        );
        assert_eq!(AsyncImportModule::DictType.permission(), "system:dict:add");
        assert_eq!(AsyncImportModule::DictData.permission(), "system:dict:add");
        assert_eq!(
            AsyncImportModule::DictType.update_permission(),
            Some("system:dict:edit")
        );
        assert_eq!(AsyncImportModule::Dept.permission(), "system:dept:add");
        assert_eq!(
            AsyncImportModule::Dept.update_permission(),
            Some("system:dept:edit")
        );
        assert_eq!(AsyncImportModule::Role.permission(), "system:role:add");
        assert_eq!(
            AsyncImportModule::Role.update_permission(),
            Some("system:role:edit")
        );
        assert_eq!(AsyncImportModule::Config.permission(), "system:config:add");
        assert_eq!(
            AsyncImportModule::Config.update_permission(),
            Some("system:config:edit")
        );
        assert_eq!(
            AsyncImportModule::User.update_permission(),
            Some("system:user:edit"),
            "b655：用户覆盖导入必须要求 system:user:edit（同步/异步同一判据）"
        );
        for module in [
            AsyncImportModule::User,
            AsyncImportModule::Post,
            AsyncImportModule::DictType,
            AsyncImportModule::DictData,
            AsyncImportModule::Dept,
            AsyncImportModule::Role,
            AsyncImportModule::Config,
        ] {
            assert!(
                AsyncImportModule::route_permissions().contains(&module.permission()),
                "route_permissions 必须包含模块 {} 的基础权限",
                module.code()
            );
        }
        assert_eq!(ASYNC_IMPORT_TASK_TYPE, "async_import");
    }

    #[test]
    fn validate_upload_enforces_xlsx_and_size_limit() {
        assert!(validate_import_upload(Some("users.xlsx"), 10).is_ok());
        assert!(validate_import_upload(Some("USERS.XLSX"), 10).is_ok());
        assert_eq!(
            validate_import_upload(Some("users.xls"), 10)
                .unwrap_err()
                .code,
            400
        );
        assert_eq!(
            validate_import_upload(Some("users.xlsx"), 0)
                .unwrap_err()
                .code,
            400
        );
        assert_eq!(
            validate_import_upload(
                Some("users.xlsx"),
                crate::common::excel::MAX_IMPORT_SIZE + 1
            )
            .unwrap_err()
            .code,
            400
        );
    }

    #[test]
    fn precheck_counts_valid_invalid_and_duplicates() {
        let bytes = sample_workbook();
        let checked = crate::service::sys_user_service::precheck_import_xlsx(&bytes).unwrap();
        assert_eq!(checked.total_rows, 3);
        assert_eq!(checked.valid_rows, 1);
        assert_eq!(checked.invalid_rows, 2);
        let rows: Vec<u32> = checked.error_list.iter().map(|e| e.row_num).collect();
        assert_eq!(
            rows,
            vec![3, 4],
            "失败行号必须按物理行号升序且与导入阶段一致"
        );
        assert!(
            checked.error_list[1]
                .error
                .contains(&crate::tr!("error.user.import_duplicate_in_file")),
            "第 4 行必须报告批内登录名重复"
        );
    }

    #[test]
    fn failure_report_keeps_original_row_values_and_error() {
        let bytes = sample_workbook();
        let checked = crate::service::sys_user_service::precheck_import_xlsx(&bytes).unwrap();
        let (headers, rows) =
            build_failure_report_table(AsyncImportModule::User, &bytes, &checked.error_list, true);
        assert_eq!(rows.len(), 2);
        // 行号 + 原上传 7 列（原列序）+ 错误原因
        assert_eq!(headers.len(), 9);
        assert_eq!(headers[0], "行号");
        assert_eq!(headers[1], "登录名称");
        assert_eq!(headers[7], "状态");
        assert_eq!(headers[8], "错误原因");
        assert_eq!(rows[0][0], "3");
        assert_eq!(rows[0][1], "bob_async");
        assert_eq!(rows[0][2], "鲍勃");
        // b641：失败报告不再明文落库手机号/邮箱，手机号按展示口径脱敏
        assert_eq!(rows[0][4], "138****8002");
        assert!(!rows[0][8].is_empty());
        assert_eq!(rows[1][0], "4");
        assert_eq!(rows[1][1], "alice_async");
    }

    #[test]
    fn failure_report_headers_follow_original_columns_and_locale() {
        let bytes = sample_workbook();
        let checked = crate::service::sys_user_service::precheck_import_xlsx(&bytes).unwrap();
        let (headers_en, _) =
            build_failure_report_table(AsyncImportModule::User, &bytes, &checked.error_list, false);
        assert_eq!(headers_en[0], "Row");
        assert_eq!(headers_en[1], "登录名称", "原上传表头按原样保留");
        assert_eq!(headers_en[8], "Error Reason");
        let (headers_empty, rows) =
            build_failure_report_table(AsyncImportModule::User, &bytes, &[], true);
        assert_eq!(headers_empty.len(), 9);
        assert!(rows.is_empty(), "全部成功时报告只有表头");
    }

    #[test]
    fn storage_keys_are_task_scoped() {
        assert_eq!(input_storage_key(42), "input-42.xlsx");
        assert_eq!(report_storage_key(42), "report-42.xlsx");
        assert_eq!(meta_storage_key(42), "meta-42.json");
        assert_ne!(input_storage_key(42), report_storage_key(42));
        assert_ne!(report_storage_key(42), meta_storage_key(42));
    }

    #[test]
    fn retry_meta_roundtrip_keeps_module_update_and_locale() {
        let meta = AsyncImportMeta {
            version: ASYNC_IMPORT_META_VERSION,
            module: AsyncImportModule::Config,
            update_support: true,
            locale: "en-US".to_string(),
        };
        let raw = serde_json::to_vec(&meta).unwrap();
        let back: AsyncImportMeta = serde_json::from_slice(&raw).unwrap();
        assert_eq!(back, meta);
        assert!(raw.windows(15).any(|w| w == b"\"updateSupport\""));
        assert!(!String::from_utf8_lossy(&raw).contains("password"));
    }
}
