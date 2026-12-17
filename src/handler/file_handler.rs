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
    /// 文件名前缀（模糊查询）
    pub file_name: Option<String>,
    /// 扩展名（如 jpg/png/pdf）
    pub ext: Option<String>,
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

        // 筛选：文件名前缀
        if let Some(prefix) = &params.file_name
            && !prefix.is_empty()
            && !obj.name.contains(prefix)
        {
            continue;
        }
        // 筛选：扩展名
        if let Some(target_ext) = &params.ext
            && !target_ext.is_empty()
            && ext != target_ext.to_lowercase()
        {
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

    // 按修改时间倒序；未知时间排最后（`None` 与任何 `Some` 比较都判为"更旧"）
    files.sort_by(|a, b| match (a.0, b.0) {
        (Some(x), Some(y)) => y.cmp(&x),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => std::cmp::Ordering::Equal,
    });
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
        (status = 200, description = "删除成功", body = AjaxResult<serde_json::Value>),
        (status = 400, description = "文件名非法（路径穿越等）"),
        (status = 401, description = "未授权"),
    ),
    tag = "system-file"
)]
pub async fn delete(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Json(req): Json<FileDeleteRequest>,
) -> Result<AjaxResult<()>, AppError> {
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

    Ok(AjaxResult::success(()))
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
