//! 文件管理 Handler（OSS 集成抽象）
//!
//! 设计要点：
//! - 抽象 StorageBackend trait，支持本地存储 + S3 兼容存储
//! - 当前默认实现为 LocalStorage（复用 common_dir）
//! - 提供 list / upload / delete 三个接口
//! - 文件列表支持按扩展名、文件名前缀、时间范围筛选

use std::collections::HashSet;
use std::io::{Cursor, Write};
use std::sync::Arc;

use axum::Json;
use axum::extract::{Multipart, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use garde::Validate;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use crate::common::disk_space::human_bytes;
use crate::common::{AjaxResult, AppError, ValidatedJson};
use crate::middleware::Operator;
use crate::state::AppState;

/// 批量打包下载的文件数上限（与列表页 pageSize 上限 100 对齐，避免"全选当前页"被拒）
pub(crate) const MAX_BATCH_DOWNLOAD_FILES: usize = 100;
/// 批量打包下载解压后总字节上限，防止大文件集合把进程内存打满
pub(crate) const MAX_BATCH_DOWNLOAD_TOTAL_BYTES: usize = 64 * 1024 * 1024;

// ==================== DTO ====================

#[derive(Debug, Deserialize, IntoParams)]
#[serde(rename_all = "camelCase")]
pub struct FileListQuery {
    /// 文件名（模糊查询）
    pub file_name: Option<String>,
    /// 扩展名（如 jpg/png/pdf）
    pub ext: Option<String>,
    /// 排序字段（支持 fileName / fileSize / lastModified；未命中回退 modifiedTime DESC）
    #[serde(default)]
    pub order_by_column: Option<String>,
    /// 排序方向 asc / ascending / desc / descending（缺省 desc）
    #[serde(default)]
    pub is_asc: Option<String>,
    /// 开始时间（兼容前端 addDateRange 嵌套格式 `params[beginTime]`）
    #[serde(alias = "params[beginTime]", default)]
    pub begin_time: Option<String>,
    /// 结束时间（兼容前端 addDateRange 嵌套格式 `params[endTime]`）
    #[serde(alias = "params[endTime]", default)]
    pub end_time: Option<String>,
    /// 页码
    #[serde(default = "default_page")]
    pub page_num: u64,
    /// 每页条数
    #[serde(default = "default_size")]
    pub page_size: u64,
}

fn default_page() -> u64 {
    1
}
fn default_size() -> u64 {
    20
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FileInfo {
    pub file_name: String,
    pub file_size: u64,
    /// 文件大小（人类可读，如 1.5MB）
    pub file_size_str: String,
    pub ext: String,
    /// 可访问 URL
    pub url: String,
    pub last_modified: String,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FileListResponse {
    pub rows: Vec<FileInfo>,
    pub total: u64,
    /// 存储层枚举是否触达硬上限（true ⇒ `rows`/`total` 与其后的筛选都不是全量；b373）
    pub truncated: bool,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FileUploadResponse {
    pub url: String,
    pub file_name: String,
    pub file_size: u64,
    pub ext: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FileDeleteRequest {
    pub file_name: String,
}

/// 批量打包下载请求
///
/// 文件名数量在提取期由 garde 拒绝为空或超过 100 个；逐项路径穿越与长度校验
/// 复用同一 `validate_common_file_name`，与删除接口保持单一判据。
#[derive(Debug, Deserialize, ToSchema, Validate)]
#[serde(rename_all = "camelCase")]
pub struct FileBatchDownloadRequest {
    #[garde(length(min = 1, max = 100))]
    pub file_names: Vec<String>,
}

/// Office 文档在线预览查询参数
#[derive(Debug, Deserialize, IntoParams)]
#[serde(rename_all = "camelCase")]
pub struct FilePreviewQuery {
    /// 服务器端文件名（如 `uuid.docx`）
    pub file_name: String,
}

/// 公共存储目录文件名校验（列表展示名 → 单文件下载/删除/批量打包共用）。
///
/// 拒绝空串、路径分隔符、`..`、NUL 与超长名称；历史删除与下载各自写了一份判据，
/// 新增批量入口必须沿用同一路径，避免某一入口漏掉穿越面。
fn validate_common_file_name(raw: &str) -> Result<&str, AppError> {
    let file_name = raw.trim();
    if file_name.is_empty()
        || file_name.chars().count() > 255
        || file_name.contains('/')
        || file_name.contains('\\')
        || file_name.contains("..")
        || file_name.contains('\0')
    {
        return Err(AppError::bad_request(&crate::tr!(
            "error.file.invalid_name"
        )));
    }
    Ok(file_name)
}

/// 在阻塞线程里把已读取的文件内容压成 ZIP（Deflated，时间戳钉死保证可复现）。
fn build_zip_archive(entries: Vec<(String, Vec<u8>)>) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    {
        let mut zip = zip::ZipWriter::new(Cursor::new(&mut buf));
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .last_modified_time(zip::DateTime::DEFAULT);
        for (file_name, bytes) in entries {
            zip.start_file(file_name, options)
                .map_err(|e| e.to_string())?;
            zip.write_all(&bytes).map_err(|e| e.to_string())?;
        }
        zip.finish().map_err(|e| e.to_string())?;
    }
    Ok(buf)
}

/// 文件列表允许排序的字段白名单。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileSortField {
    ModifiedTime,
    FileName,
    FileSize,
}

/// 解析文件列表排序：列名走 `common::sort::camel_to_snake` 归一后命中白名单，
/// 未命中或缺失时整组回退默认 `modifiedTime DESC`（不会保留前端单边 isAsc）。
fn resolve_file_sort(order_by_column: Option<&str>, is_asc: Option<&str>) -> (FileSortField, bool) {
    let field = order_by_column.and_then(|prop| {
        match crate::common::sort::camel_to_snake(prop.trim()).as_str() {
            "file_name" => Some(FileSortField::FileName),
            "file_size" => Some(FileSortField::FileSize),
            "last_modified" | "modified_time" | "modified" => Some(FileSortField::ModifiedTime),
            _ => None,
        }
    });
    match field {
        Some(field) => {
            let ascending = matches!(
                crate::common::sort::parse_direction(is_asc),
                sea_orm::Order::Asc
            );
            (field, ascending)
        }
        None => (FileSortField::ModifiedTime, false),
    }
}

/// 修改时间区间判定：列表按秒级 epoch 比较；未知时间（None）在启用时间筛选时
/// 不冒充任意区间命中，未启用筛选时正常保留。
fn file_matches_time_range(
    modified_secs: Option<i64>,
    begin_ts: Option<i64>,
    end_ts: Option<i64>,
) -> bool {
    if begin_ts.is_none() && end_ts.is_none() {
        return true;
    }
    let Some(secs) = modified_secs else {
        return false;
    };
    begin_ts.is_none_or(|begin| secs >= begin) && end_ts.is_none_or(|end| secs <= end)
}

/// 文件名筛选归一化：去首尾空白后为空视为未指定；有值统一小写做大小写不敏感包含匹配。
fn normalize_file_name_filter(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase)
}

/// 扩展名筛选归一化：去首尾空白、去掉调用方可能携带的前导 `.`，统一小写；
/// 空串（含只输入 `.` 或空白）视为未指定，避免形成永远无命中的假筛选。
fn normalize_ext_filter(raw: Option<&str>) -> Option<String> {
    raw.map(|s| s.trim().trim_start_matches('.').to_lowercase())
        .filter(|s| !s.is_empty())
}

/// 文件名次级排序：大小写不敏感优先、原文兜底，保证同值行跨请求稳定。
fn compare_file_name(a: &str, b: &str) -> std::cmp::Ordering {
    a.to_lowercase()
        .cmp(&b.to_lowercase())
        .then_with(|| a.cmp(b))
}

/// 在内存中对文件列表排序（与 `sort.rs` 同一白名单/方向约定）。
///
/// - 修改时间排序时 None 恒排最后，不因升序/降序翻转；
/// - 主排序键相同后按文件名升序兜底，稳定分页边界。
fn sort_files(files: &mut [(Option<i64>, FileInfo)], field: FileSortField, ascending: bool) {
    files.sort_by(|(modified_a, a), (modified_b, b)| {
        let primary = match field {
            FileSortField::ModifiedTime => match (modified_a, modified_b) {
                (Some(x), Some(y)) => {
                    if ascending {
                        x.cmp(y)
                    } else {
                        y.cmp(x)
                    }
                }
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => std::cmp::Ordering::Equal,
            },
            FileSortField::FileName => {
                let ord = compare_file_name(&a.file_name, &b.file_name);
                if ascending { ord } else { ord.reverse() }
            }
            FileSortField::FileSize => {
                let ord = a.file_size.cmp(&b.file_size);
                if ascending { ord } else { ord.reverse() }
            }
        };
        primary.then_with(|| compare_file_name(&a.file_name, &b.file_name))
    });
}

// ==================== Handler ====================

/// GET /system/file/list
/// 文件列表（分页）
#[utoipa::path(
    get,
    path = "/system/file/list",
    params(FileListQuery),
    responses(
        (status = 200, description = "文件列表（分页）", body = AjaxResult<FileListResponse>),
        (status = 401, description = "未授权"),
    ),
    tag = "system-file"
)]
pub async fn list(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Query(params): Query<FileListQuery>,
) -> Result<AjaxResult<FileListResponse>, AppError> {
    let upload_cfg = &state.config.upload;
    // 分页点位统一走 `page::page_args`（offset 与 limit 成对推导，溢出与封顶由单一事实源
    // 负责）：此前本处用 `clamp(1, 10_000)` 手挡 `(page_num-1)*page_size` 的 u64 乘法溢出，
    // 那只是把同一条不变式复制了一份到这里。
    let (offset, page_size) = crate::common::page::page_args(params.page_num, params.page_size);

    // 时间区间统一走 common::datetime::parse_query_range：空白当缺省，格式非法/区间倒置 400。
    let time_range = crate::common::datetime::parse_query_range(
        params.begin_time.as_deref(),
        params.end_time.as_deref(),
    )?;
    let begin_ts = time_range.begin.map(|dt| dt.and_utc().timestamp());
    let end_ts = time_range.end.map(|dt| dt.and_utc().timestamp());
    let (sort_field, sort_ascending) =
        resolve_file_sort(params.order_by_column.as_deref(), params.is_asc.as_deref());
    let name_filter = normalize_file_name_filter(params.file_name.as_deref());
    let ext_filter = normalize_ext_filter(params.ext.as_deref());

    // 统一走存储后端列举（local 读目录 / s3 ListObjectsV2），URL 由后端生成；
    // 目录带操作者租户维度，仅可见本租户文件。
    // b373：`truncated` 必须随响应回传——本地后端有 1 万条枚举硬顶，而筛选发生在
    // 截断之后；页面若把"前 1 万条"当全量，用户既看不到也搜不到剩余文件且无从得知。
    let listing = state
        .resolve_storage()
        .await?
        .list(
            &upload_cfg.common_dir,
            operator.tenant_id(),
            &upload_cfg.common_url_prefix,
        )
        .await?;
    let truncated = listing.truncated;

    // 排序键与展示串一起收集：`None`（存储后端不提供时间）必须排在最后，
    // 不能靠字符串 "-" 参与字典序比较（b284）
    let mut files: Vec<(Option<i64>, FileInfo)> = Vec::new();
    for obj in listing.objects {
        let ext = std::path::Path::new(&obj.name)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_lowercase();

        // 筛选：文件名关键字（去首尾空白、大小写不敏感包含匹配）
        if let Some(keyword) = &name_filter
            && !obj.name.to_lowercase().contains(keyword)
        {
            continue;
        }
        // 筛选：扩展名（去空白与前导点、大小写不敏感精确匹配）
        if let Some(target_ext) = &ext_filter
            && ext != *target_ext
        {
            continue;
        }
        // 筛选：修改时间区间（未知时间在启用时间筛选时不命中）
        if !file_matches_time_range(obj.modified_secs, begin_ts, end_ts) {
            continue;
        }

        // b284：`modified_secs` 为 `None`（S3 兼容存储未给 LastModified）时显示 `-`，
        // 旧实现写死 0 ⇒ 全部显示 `1970-01-01`，用户以为文件是 1970 年上传的
        let modified = obj
            .modified_secs
            .map(|secs| {
                chrono::DateTime::<chrono::Local>::from(
                    std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs.max(0) as u64),
                )
                .format("%Y-%m-%d %H:%M:%S")
                .to_string()
            })
            .unwrap_or_else(|| "-".to_string());

        files.push((
            obj.modified_secs,
            FileInfo {
                file_name: obj.name.clone(),
                file_size: obj.size,
                file_size_str: human_bytes(obj.size),
                ext,
                url: obj.url,
                last_modified: modified,
            },
        ));
    }

    // 表头排序：白名单列 + 方向；默认修改时间倒序、未知时间排最后
    sort_files(&mut files, sort_field, sort_ascending);
    let total = files.len() as u64;
    // 内存切片：`offset` 已由单一事实源饱和到 `i64::MAX`，这里只需保证区间合法
    // （深到不存在的页 ⇒ start==end==len ⇒ drain 返回空集，与 DB 分页语义一致）
    let start = (offset as usize).min(files.len());
    let end = start.saturating_add(page_size as usize).min(files.len());
    let rows = files.drain(start..end).map(|(_, info)| info).collect();

    Ok(AjaxResult::success(FileListResponse {
        rows,
        total,
        truncated,
    }))
}

/// POST /system/file/upload
/// 文件上传（复用 common_upload 的安全策略，P0-3 统一走 save_upload_bytes）
#[utoipa::path(
    post,
    path = "/system/file/upload",
    responses(
        (status = 200, description = "上传成功（返回可访问 URL）", body = AjaxResult<FileUploadResponse>),
        (status = 400, description = "缺少 file 字段或文件类型/大小非法"),
        (status = 401, description = "未授权"),
    ),
    tag = "system-file"
)]
pub async fn upload(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    mut multipart: Multipart,
) -> Result<AjaxResult<FileUploadResponse>, AppError> {
    let upload_cfg = &state.config.upload;
    let mut file_bytes: Option<Vec<u8>> = None;
    let mut original_filename: Option<String> = None;
    let mut file_ext: Option<String> = None;

    // P0-3 OOM 修复：流式限长读取，不再整读内存后校验大小
    while let Some(mut field) = multipart.next_field().await.map_err(|e| {
        // 与 `common_handler`/`sys_user_handler` 同口径：错误原因进响应体（multer 的
        // Display 只有边界/字段形态，不含路径与凭据），同时留 WARN 便于排障。
        // 原先本处 `|_|` 把错误丢掉、而文案写着 `%{e}` ⇒ 用户原样看到 "%{e}"
        // （批七十五 i18n 占位符对账锁抓回）
        tracing::warn!("解析 multipart 失败: {e}");
        AppError::bad_request(&crate::tr!("error.file.multipart_parse_failed", e = e))
    })? {
        if field.name() == Some("file") {
            let (bytes, ext, original) =
                crate::common::upload::read_field_limited(&mut field, upload_cfg.common_max_size)
                    .await?;
            file_ext = ext;
            original_filename = original;
            file_bytes = Some(bytes);
        }
    }

    // 上传扫描集成点（`[upload_scan]`，默认 off ⇒ **零出站**、逐字节等价于改造前）
    if let Some(bytes) = file_bytes.as_deref() {
        crate::common::upload_scan::ensure_clean(
            &state.config.upload_scan,
            original_filename.as_deref().unwrap_or_default(),
            bytes,
        )
        .await?;
    }

    // P0-3：统一校验 + 保存（扩展名白名单、危险类型拒绝、magic bytes 严格化、UUID 文件名、写盘）
    let saved = crate::common::upload::save_upload_bytes(
        // G-11：运行时解析存储后端（s3 档 + sys.upload.s3.* 覆盖生效时用运行时后端）
        state.resolve_storage().await?.as_ref(),
        file_bytes
            .as_deref()
            .ok_or_else(|| AppError::bad_request(&crate::tr!("error.file.field_not_found")))?,
        file_ext.as_deref(),
        original_filename.as_deref(),
        upload_cfg,
        operator.tenant_id(),
        crate::common::upload::UploadKind::Common,
    )
    .await?;

    tracing::info!(
        original = ?saved.original_filename,
        new = %saved.new_filename,
        size = saved.size,
        "文件上传成功"
    );

    Ok(AjaxResult::success(FileUploadResponse {
        url: saved.url,
        file_name: saved.new_filename,
        file_size: saved.size,
        ext: saved.ext,
    }))
}

/// DELETE /system/file/delete
/// 删除文件（按服务器端文件名）
#[utoipa::path(
    delete,
    path = "/system/file/delete",
    request_body = FileDeleteRequest,
    responses(
        (status = 200, description = "删除成功", body = AjaxResult<crate::common::NoData>),
        (status = 400, description = "文件名非法（路径穿越等）"),
        (status = 401, description = "未授权"),
    ),
    tag = "system-file"
)]
pub async fn delete(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Json(req): Json<FileDeleteRequest>,
) -> Result<AjaxResult<crate::common::NoData>, AppError> {
    let file_name = validate_common_file_name(&req.file_name)?;

    let upload_cfg = &state.config.upload;
    // 统一走存储后端删除（local 本地删盘带根目录前缀校验 / s3 DeleteObject，幂等）；
    // 目录带操作者租户维度，无法删除其它租户文件
    state
        .resolve_storage()
        .await?
        .delete(&upload_cfg.common_dir, operator.tenant_id(), file_name)
        .await?;

    tracing::info!(file_name = %file_name, "文件已删除");

    Ok(AjaxResult::success(crate::common::NoData))
}

/// POST /system/file/batch-download
/// 批量打包下载所选文件（ZIP）
///
/// 逐文件按当前操作者租户从存储后端读取，拒绝跨租户/路径穿越；总解压体积超过
/// 64MB 返回 413，空集合或超过 100 个文件由 DTO 校验返回 400，任一文件缺失返回 404。
#[utoipa::path(
    post,
    path = "/system/file/batch-download",
    request_body = FileBatchDownloadRequest,
    responses(
        (status = 200, description = "ZIP 压缩包", content_type = "application/zip"),
        (status = 400, description = "文件名列表非法"),
        (status = 401, description = "未授权"),
        (status = 404, description = "文件不存在"),
        (status = 413, description = "所选文件总大小超过上限"),
        (status = 429, description = "并发批量打包任务过多，请稍后重试"),
    ),
    tag = "system-file"
)]
pub async fn batch_download(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    ValidatedJson(req): ValidatedJson<FileBatchDownloadRequest>,
) -> Result<Response, AppError> {
    // garde 已在提取期限制 1–100 个，这里再按单一常量兜底，防止其它调用路径绕过提取器
    if req.file_names.len() > MAX_BATCH_DOWNLOAD_FILES {
        return Err(AppError::bad_request(&crate::tr!(
            "error.file.invalid_name"
        )));
    }
    let upload_cfg = &state.config.upload;
    let tenant_id = operator.tenant_id();
    let store = state.resolve_storage().await?;

    let mut seen = HashSet::with_capacity(req.file_names.len());
    let mut names = Vec::with_capacity(req.file_names.len());
    for raw_name in &req.file_names {
        let file_name = validate_common_file_name(raw_name)?;
        if seen.insert(file_name.to_string()) {
            names.push(file_name.to_string());
        }
    }
    if names.is_empty() {
        return Err(AppError::bad_request(&crate::tr!(
            "error.file.invalid_name"
        )));
    }

    // b603：64 MB 级内存读 + 阻塞线程池 ZIP 压缩的全局并发上限（闸满 429 + Retry-After）。
    // 取闸必须在请求校验之后、存储读取与 spawn_blocking 之前，许可持至响应构造完成。
    let _gate_permit = crate::common::resource_gate::try_enter(
        crate::common::resource_gate::HeavyEntry::FileBatchDownload,
    )?;

    let mut entries: Vec<(String, Vec<u8>)> = Vec::with_capacity(names.len());
    let mut total_bytes = 0usize;
    for file_name in names {
        let bytes = store
            .read(&upload_cfg.common_dir, tenant_id, &file_name)
            .await?
            .ok_or_else(|| AppError::not_found(&crate::tr!("error.file.not_found")))?;
        total_bytes = total_bytes.checked_add(bytes.len()).ok_or_else(|| {
            AppError::new(
                413,
                crate::tr!(
                    "error.file.batch_too_large",
                    max = MAX_BATCH_DOWNLOAD_TOTAL_BYTES / (1024 * 1024)
                ),
            )
        })?;
        if total_bytes > MAX_BATCH_DOWNLOAD_TOTAL_BYTES {
            return Err(AppError::new(
                413,
                crate::tr!(
                    "error.file.batch_too_large",
                    max = MAX_BATCH_DOWNLOAD_TOTAL_BYTES / (1024 * 1024)
                ),
            ));
        }
        entries.push((file_name, bytes));
    }

    // ZIP 压缩是同步 CPU 计算，放到阻塞线程池避免卡住请求异步执行器。
    let file_count = entries.len();
    let bytes = tokio::task::spawn_blocking(move || build_zip_archive(entries))
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "文件批量打包任务执行失败");
            AppError::internal(&crate::tr!("error.file.zip_failed"))
        })?
        .map_err(|e| {
            tracing::error!(error = %e, "文件批量打包写入 ZIP 失败");
            AppError::internal(&crate::tr!("error.file.zip_failed"))
        })?;

    tracing::info!(file_count, total_bytes, "文件批量打包下载");
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/zip"),
    );
    if let Ok(value) = HeaderValue::from_str(&bytes.len().to_string()) {
        headers.insert(header::CONTENT_LENGTH, value);
    }
    crate::common::http_download::apply_download_headers(&mut headers, "files.zip", "files.zip");
    Ok((StatusCode::OK, headers, bytes).into_response())
}

/// GET /system/file/preview
/// Office 文档在线预览（支持 docx / xlsx / pptx；legacy doc/xls 仅下载）
#[utoipa::path(
    get,
    path = "/system/file/preview",
    params(FilePreviewQuery),
    responses(
        (status = 200, description = "Office 文档结构化预览内容", body = AjaxResult<crate::common::office_preview::OfficePreviewResult>),
        (status = 400, description = "文件名非法、格式不支持或文档损坏"),
        (status = 401, description = "未授权"),
        (status = 404, description = "文件不存在"),
        (status = 413, description = "文件超过预览大小上限或内部数据体量过大"),
        (status = 429, description = "并发预览解析任务过多，请稍后重试"),
    ),
    tag = "system-file"
)]
pub async fn preview(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Query(params): Query<FilePreviewQuery>,
) -> Result<AjaxResult<crate::common::office_preview::OfficePreviewResult>, AppError> {
    let file_name = validate_common_file_name(&params.file_name)?;
    let ext = std::path::Path::new(file_name)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if !matches!(ext.as_str(), "docx" | "xlsx" | "pptx") {
        return Err(AppError::bad_request(&crate::tr!(
            "error.file.preview_unsupported"
        )));
    }

    // 单次预览最多 16MB 读取 + 解压预检 + 解析（阻塞线程池）：纳入重资源入口并发闸，
    // 取闸必须在存储读取与 spawn_blocking 之前，许可持至响应构造完成。
    let _gate_permit = crate::common::resource_gate::try_enter(
        crate::common::resource_gate::HeavyEntry::FileOfficePreview,
    )?;

    let upload_cfg = &state.config.upload;
    let store = state.resolve_storage().await?;
    let bytes = store
        .read_limited(
            &upload_cfg.common_dir,
            operator.tenant_id(),
            file_name,
            crate::common::office_preview::MAX_OFFICE_PREVIEW_BYTES,
        )
        .await?
        .ok_or_else(|| AppError::not_found(&crate::tr!("error.file.not_found")))?;
    let byte_len = bytes.len();
    let preview_ext = ext.clone();
    let preview = tokio::task::spawn_blocking(move || {
        crate::common::office_preview::parse_office_preview(&bytes, &preview_ext)
    })
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "Office 文档预览解析任务执行失败");
        AppError::internal(&crate::tr!("error.file.preview_failed"))
    })??;

    tracing::info!(file_name = %file_name, ext = %ext, byte_len, truncated = preview.truncated, "Office 文档在线预览");
    Ok(AjaxResult::success(preview))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_common_file_name_accepts_normal_and_rejects_unsafe() {
        assert_eq!(
            validate_common_file_name("  report 2026.txt  ").expect("普通文件名应通过"),
            "report 2026.txt"
        );
        assert_eq!(
            validate_common_file_name("用户清单-01.pdf").expect("中文文件名应通过"),
            "用户清单-01.pdf"
        );
        for bad in [
            "",
            "   ",
            "../etc/passwd",
            "a/b.txt",
            "a\\b.txt",
            "a..b.txt",
            "bad\0name.txt",
            &"x".repeat(256),
        ] {
            assert!(
                validate_common_file_name(bad).is_err(),
                "危险/超长文件名应被拒绝: {bad:?}"
            );
        }
    }

    #[test]
    fn batch_download_request_validates_count_bounds() {
        use garde::Validate as _;
        let one = FileBatchDownloadRequest {
            file_names: vec!["a.txt".to_string()],
        };
        assert!(one.validate().is_ok(), "1 个文件名应通过 garde 校验");

        let empty = FileBatchDownloadRequest {
            file_names: Vec::new(),
        };
        assert!(empty.validate().is_err(), "空列表应被 garde 拒绝");

        let max = FileBatchDownloadRequest {
            file_names: vec!["a.txt".to_string(); MAX_BATCH_DOWNLOAD_FILES],
        };
        assert!(max.validate().is_ok(), "恰好 100 个文件名应通过");

        let over = FileBatchDownloadRequest {
            file_names: vec!["a.txt".to_string(); MAX_BATCH_DOWNLOAD_FILES + 1],
        };
        assert!(over.validate().is_err(), "超过 100 个文件名应被拒绝");
    }

    #[test]
    fn resolve_file_sort_hits_whitelist_and_falls_back() {
        assert_eq!(
            resolve_file_sort(Some("fileSize"), Some("asc")),
            (FileSortField::FileSize, true)
        );
        assert_eq!(
            resolve_file_sort(Some("fileName"), Some("descending")),
            (FileSortField::FileName, false)
        );
        assert_eq!(
            resolve_file_sort(Some("lastModified"), Some("ASCENDING")),
            (FileSortField::ModifiedTime, true)
        );
        // 未命中白名单：列与方向整组回退默认 modifiedTime DESC
        assert_eq!(
            resolve_file_sort(Some("createdAt"), Some("asc")),
            (FileSortField::ModifiedTime, false)
        );
        assert_eq!(
            resolve_file_sort(None, Some("asc")),
            (FileSortField::ModifiedTime, false)
        );
    }

    #[test]
    fn normalize_file_filters_trims_and_normalizes_ext_dot() {
        assert_eq!(normalize_file_name_filter(None), None);
        assert_eq!(normalize_file_name_filter(Some("   ")), None);
        assert_eq!(
            normalize_file_name_filter(Some("  RePort.PDF ")),
            Some("report.pdf".to_string())
        );
        assert_eq!(normalize_ext_filter(None), None);
        assert_eq!(normalize_ext_filter(Some("  ")), None);
        assert_eq!(normalize_ext_filter(Some(".")), None);
        assert_eq!(
            normalize_ext_filter(Some(" .PDF ")),
            Some("pdf".to_string())
        );
        assert_eq!(normalize_ext_filter(Some(" Pdf ")), Some("pdf".to_string()));
    }

    #[test]
    fn file_matches_time_range_handles_unknown_and_bounds() {
        assert!(file_matches_time_range(None, None, None));
        assert!(file_matches_time_range(Some(150), None, None));
        assert!(file_matches_time_range(Some(100), Some(100), Some(200)));
        assert!(file_matches_time_range(Some(150), Some(100), Some(200)));
        assert!(file_matches_time_range(Some(200), Some(100), Some(200)));
        assert!(!file_matches_time_range(Some(99), Some(100), Some(200)));
        assert!(!file_matches_time_range(Some(201), Some(100), Some(200)));
        // 启用时间筛选时未知修改时间不冒充命中；只有下界/只有上界各自生效
        assert!(!file_matches_time_range(None, Some(100), None));
        assert!(!file_matches_time_range(None, None, Some(200)));
        assert!(file_matches_time_range(Some(250), Some(200), None));
        assert!(file_matches_time_range(Some(50), None, Some(100)));
    }

    fn test_entry(name: &str, size: u64, modified: Option<i64>) -> (Option<i64>, FileInfo) {
        (
            modified,
            FileInfo {
                file_name: name.to_string(),
                file_size: size,
                file_size_str: human_bytes(size),
                ext: "txt".to_string(),
                url: format!("/files/{name}"),
                last_modified: modified
                    .map(|secs| secs.to_string())
                    .unwrap_or_else(|| "-".to_string()),
            },
        )
    }

    fn names_of(files: &[(Option<i64>, FileInfo)]) -> Vec<&str> {
        files
            .iter()
            .map(|(_, info)| info.file_name.as_str())
            .collect()
    }

    #[test]
    fn sort_files_orders_by_whitelist_fields_with_stable_tie_break() {
        let mut by_time = vec![
            test_entry("b.txt", 20, Some(100)),
            test_entry("a.txt", 10, Some(100)),
            test_entry("unknown.txt", 30, None),
            test_entry("new.txt", 40, Some(300)),
            test_entry("old.txt", 5, Some(50)),
        ];
        sort_files(&mut by_time, FileSortField::ModifiedTime, false);
        assert_eq!(
            names_of(&by_time),
            vec!["new.txt", "a.txt", "b.txt", "old.txt", "unknown.txt"]
        );
        sort_files(&mut by_time, FileSortField::ModifiedTime, true);
        assert_eq!(
            names_of(&by_time),
            vec!["old.txt", "a.txt", "b.txt", "new.txt", "unknown.txt"]
        );

        let mut by_size = vec![
            test_entry("b.txt", 20, Some(1)),
            test_entry("a.txt", 20, Some(2)),
            test_entry("small.txt", 10, Some(3)),
            test_entry("large.txt", 30, Some(4)),
        ];
        sort_files(&mut by_size, FileSortField::FileSize, true);
        assert_eq!(
            names_of(&by_size),
            vec!["small.txt", "a.txt", "b.txt", "large.txt"]
        );
        sort_files(&mut by_size, FileSortField::FileSize, false);
        assert_eq!(
            names_of(&by_size),
            vec!["large.txt", "a.txt", "b.txt", "small.txt"]
        );

        let mut by_name = vec![
            test_entry("Beta.txt", 1, Some(1)),
            test_entry("alpha.txt", 1, Some(1)),
            test_entry("Gamma.txt", 1, Some(1)),
        ];
        sort_files(&mut by_name, FileSortField::FileName, true);
        assert_eq!(
            names_of(&by_name),
            vec!["alpha.txt", "Beta.txt", "Gamma.txt"]
        );
        sort_files(&mut by_name, FileSortField::FileName, false);
        assert_eq!(
            names_of(&by_name),
            vec!["Gamma.txt", "Beta.txt", "alpha.txt"]
        );
    }

    #[test]
    fn build_zip_archive_preserves_order_and_contents() {
        use std::io::Read as _;
        let entries = vec![
            ("first.txt".to_string(), b"alpha".to_vec()),
            ("second.txt".to_string(), b"beta".to_vec()),
        ];
        let bytes = build_zip_archive(entries).expect("ZIP 构建应成功");
        let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).expect("应可解析为 ZIP");
        assert_eq!(archive.len(), 2);
        {
            let mut entry = archive.by_index(0).expect("读取 first");
            assert_eq!(entry.name().expect("读取条目名"), "first.txt");
            let mut body = String::new();
            entry.read_to_string(&mut body).expect("读取 first 内容");
            assert_eq!(body, "alpha");
        }
        {
            let mut entry = archive.by_index(1).expect("读取 second");
            assert_eq!(entry.name().expect("读取条目名"), "second.txt");
            let mut body = String::new();
            entry.read_to_string(&mut body).expect("读取 second 内容");
            assert_eq!(body, "beta");
        }
    }
}
