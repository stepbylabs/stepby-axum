// stepby-axum/src/handler/upload_chunk_handler.rs
//! 分片上传/断点续传 Handler（G-10，方案深审 2026-10-06）
//!
//! 链路：`init`（校验+建会话）→ `part`×N（逐片落暂存区，断点续传可查已收索引）
//! → `complete`（Semaphore 占位 → 拼接 → 整对象校验 → ensure_clean 扫描 →
//! StorageBackend.save → 清理暂存）。三约束见 [`crate::common::upload_chunk`] 模块注释。
//!
//! 安全：session_id UUID 形态校验（防路径穿越/键注入）；会话键含租户维度
//! （防跨租户操作）；扩展名 init 冻结（防中途换名绕过白名单）；
//! part 字段流式限长（复用 `read_field_limited`，防 OOM）。

use std::sync::Arc;

use axum::extract::multipart::Field;
use axum::extract::{Multipart, Path as AxumPath, State};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::common::upload::{read_field_limited, resolve_upload_root_async};
use crate::common::upload_chunk::{
    ChunkSession, CompletedUpload, chunk_dir, cleanup_chunk_dir, complete_semaphore, merge_parts,
    part_file_name, part_size_limit, validate_init, validate_session_id,
};
use crate::common::{AjaxResult, AppError, ServiceError};
use crate::handler::common_handler::CommonUploadResult;
use crate::middleware::auth::Operator;
use crate::state::AppState;

/// init 请求体
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ChunkInitDto {
    /// 原始文件名（取扩展名做白名单校验；complete 后回显）
    pub file_name: String,
    /// 分片总数
    pub total_parts: u32,
    /// 文件总字节数
    pub total_size: u64,
    /// 客户端单片大小提示（可选，一致性校验用）
    #[serde(default)]
    pub part_size: u64,
}

/// init 响应
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ChunkInitVo {
    /// 会话 ID（UUID，后续 part/complete/session/abort 均凭此操作）
    pub session_id: String,
    /// 服务端推导的单片期望大小（客户端可据此切分校验）
    pub chunk_size: u64,
    /// 会话 TTL（秒）
    pub ttl_secs: u64,
}

/// part/complete 响应（已收分片状态）
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ChunkProgressVo {
    pub session_id: String,
    /// 已收分片数
    pub received: u32,
    /// 分片总数
    pub total_parts: u32,
    /// 是否全部收齐（true = 可 complete）
    pub complete: bool,
    /// 已收分片索引列表（仅 session 断点续传查询端点返回——客户端据此只补传缺失片；
    /// 批次十八修复：此前仅返回数量，"仅补传缺失"的续传承诺无法落地）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub received_indexes: Option<Vec<u32>>,
}

/// POST /common/upload/chunk/init —— 创建分片会话
#[utoipa::path(
    post,
    path = "/common/upload/chunk/init",
    request_body = ChunkInitDto,
    responses(
        (status = 200, description = "分片会话创建成功", body = AjaxResult<ChunkInitVo>),
        (status = 400, description = "参数非法或文件类型/大小被拒绝"),
    ),
    tag = "common"
)]
pub async fn chunk_init(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    axum::Json(dto): axum::Json<ChunkInitDto>,
) -> Result<AjaxResult<ChunkInitVo>, AppError> {
    let cfg = &state.config.upload;
    let body_limit = crate::router::DEFAULT_BODY_LIMIT_BYTES;
    let ext = validate_init(
        &dto.file_name,
        dto.total_parts,
        dto.total_size,
        dto.part_size,
        body_limit,
        cfg,
    )?;

    let session_id = uuid::Uuid::new_v4().to_string();
    let session = ChunkSession {
        file_name: dto.file_name.clone(),
        ext,
        total_parts: dto.total_parts,
        // 批次十八：记录总大小——merge 预分配容量来源（防 1GB 级多次 realloc）
        total_size: dto.total_size,
        // b256：记录客户端声明片长——逐片上限取 max(推导下界, 声明片长) 的依据
        part_size: dto.part_size,
        received: Default::default(),
        tenant_id: operator.tenant_id(),
    };
    state
        .store
        .set_ex(
            &ChunkSession::store_key(operator.tenant_id(), &session_id),
            &session.serialize(),
            cfg.chunk_session_ttl_secs,
        )
        .await
        .map_err(|e| {
            tracing::error!("分片会话创建失败（共享态存储不可用，fail-closed）: {e}");
            AppError::internal(&crate::tr!("error.common_handler.chunk_store_unavailable"))
        })?;

    // b256：回执给客户端的是**真实单片上限**（max(推导下界, 声明片长)），
    // 与 part 阶段校验同源；旧口径回 expected 会让客户端误以为 4.5MiB 片被接受。
    let chunk_size = part_size_limit(dto.total_size, dto.total_parts, dto.part_size, body_limit);
    Ok(AjaxResult::success(ChunkInitVo {
        session_id,
        chunk_size,
        ttl_secs: cfg.chunk_session_ttl_secs,
    }))
}

/// multipart 读点失败 → 客户端可见文本的**唯一**折算（b145）。
///
/// 两件事一起做，各有各的理由：
/// 1. 三个读点（`next_field` / `sessionId` / `partIndex`）共用同一条键与同一份折算，
///    不在每个 `map_err` 里再手写一遍（㉘：同一句纪律写几遍就有几个严格度——改造前三处
///    字面相同，任何一处想"顺手改文案"都会让另两处悄悄跟不上）；
/// 2. 回显的细节先折叠文件系统绝对路径（C.9）。判据不是"这算不算敏感字段"，而是
///    **"未认证者能从这条字符串推断出什么"**：`field.text()` 底下是临时文件写入，
///    它的 `io::Error` 文本可以带 `D:\...\uploads\tmp\part-3.bin`，而那是部署目录
///    （b73 那条 `/health` 泄漏路径的同族，只是这次走的是 400 响应体）。
fn multipart_reject_detail(e: impl std::fmt::Display) -> String {
    crate::common::redact::fold_abs_paths(&e.to_string())
}

/// [`multipart_reject_detail`] 的 400 包装（三处读点唯一出口）。
fn multipart_rejected(e: impl std::fmt::Display) -> AppError {
    AppError::bad_request(&crate::tr!(
        "error.file.multipart_parse_failed",
        e = multipart_reject_detail(e)
    ))
}

/// 分片 part 中文本字段的独立字节上限：sessionId 合法形态固定 36 字节，
/// partIndex 是 u32 十进制（含空白余量）；两者都不应读入整个 10 MiB body。
const CHUNK_SESSION_ID_FIELD_MAX_BYTES: usize = 64;
const CHUNK_PART_INDEX_FIELD_MAX_BYTES: usize = 16;

/// multipart 文本字段流式限长错误（由 [`multipart_rejected`] 统一折算为 400）。
#[derive(Debug)]
enum LimitedTextFieldError {
    TooLarge {
        field: &'static str,
        max_bytes: usize,
    },
    Read {
        field: &'static str,
        reason: String,
    },
    InvalidUtf8 {
        field: &'static str,
    },
}

impl std::fmt::Display for LimitedTextFieldError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge { field, max_bytes } => {
                write!(f, "字段 {field} 超过长度上限 {max_bytes} 字节")
            }
            Self::Read { field, reason } => write!(f, "读取字段 {field} 失败: {reason}"),
            Self::InvalidUtf8 { field } => write!(f, "字段 {field} 不是有效 UTF-8"),
        }
    }
}

/// 流式读取 multipart 文本字段并限长，避免 `field.text()` 把整个字段读入内存。
///
/// 超限立即返回错误且不继续累积；读取错误保留原文由 `multipart_rejected` 折叠绝对路径。
async fn read_text_field_limited(
    field: &mut Field<'_>,
    field_name: &'static str,
    max_bytes: usize,
) -> Result<String, LimitedTextFieldError> {
    let mut bytes: Vec<u8> = Vec::new();
    while let Some(chunk) = field
        .chunk()
        .await
        .map_err(|e| LimitedTextFieldError::Read {
            field: field_name,
            reason: e.to_string(),
        })?
    {
        if chunk.len() > max_bytes.saturating_sub(bytes.len()) {
            return Err(LimitedTextFieldError::TooLarge {
                field: field_name,
                max_bytes,
            });
        }
        bytes.extend_from_slice(&chunk);
    }
    String::from_utf8(bytes).map_err(|_| LimitedTextFieldError::InvalidUtf8 { field: field_name })
}

/// POST /common/upload/chunk/part —— 上传单片
///
/// multipart 字段：`sessionId` / `partIndex` / `file`（流式限长 ≤ 单请求 body 上限）。
#[utoipa::path(
    post,
    path = "/common/upload/chunk/part",
    responses(
        (status = 200, description = "分片上传成功", body = AjaxResult<ChunkProgressVo>),
        (status = 400, description = "会话/序号/分片不合法"),
    ),
    tag = "common"
)]
pub async fn chunk_part(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    mut multipart: Multipart,
) -> Result<AjaxResult<ChunkProgressVo>, AppError> {
    let cfg = &state.config.upload;
    let mut session_id = String::new();
    let mut part_index: Option<u32> = None;
    let mut part_bytes: Option<Vec<u8>> = None;

    while let Some(mut field) = multipart.next_field().await.map_err(multipart_rejected)? {
        match field.name() {
            Some("sessionId") => {
                // b145：读失败不得折成空串。旧写法让一个传输层故障走进 `validate_session_id`
                // 的"格式非法"分支 ⇒ 客户端被告知"sessionId 非法"，而它明明给了合法的那个，
                // 照着提示重试永远失败（"失败"被写成"用户的错"，同㊷那一族在入站侧的断面）。
                session_id = read_text_field_limited(
                    &mut field,
                    "sessionId",
                    CHUNK_SESSION_ID_FIELD_MAX_BYTES,
                )
                .await
                .map_err(multipart_rejected)?;
            }
            Some("partIndex") => {
                // 同一族的第二处：读失败 ≠ "没带 partIndex"。旧写法把二者都折成 None，
                // 于是连接中断被报成客户端漏字段；解析不出来才真的算缺失/非法。
                let raw = read_text_field_limited(
                    &mut field,
                    "partIndex",
                    CHUNK_PART_INDEX_FIELD_MAX_BYTES,
                )
                .await
                .map_err(multipart_rejected)?;
                part_index = raw.trim().parse().ok();
            }
            Some("file") => {
                // 单片 ≤ 全局 body limit；流式限长读取防 OOM
                let (bytes, _, _) =
                    read_field_limited(&mut field, crate::router::DEFAULT_BODY_LIMIT_BYTES).await?;
                part_bytes = Some(bytes);
            }
            _ => {}
        }
    }

    validate_session_id(&session_id)?;
    let index = part_index.ok_or_else(|| {
        AppError::bad_request(&crate::tr!("error.common_handler.chunk_index_missing"))
    })?;
    let bytes = part_bytes.ok_or_else(|| {
        AppError::bad_request(&crate::tr!("error.common_handler.field_not_found_file"))
    })?;

    // 会话读取（TTL 过期/不存在 → 400 要求重新 init）
    let key = ChunkSession::store_key(operator.tenant_id(), &session_id);
    let raw = state
        .store
        .get(&key)
        .await
        .map_err(|e| {
            tracing::error!("分片会话读取失败（共享态存储不可用）: {e}");
            AppError::internal(&crate::tr!("error.common_handler.chunk_store_unavailable"))
        })?
        .ok_or_else(|| {
            AppError::bad_request(&crate::tr!("error.common_handler.chunk_session_missing"))
        })?;
    let session = ChunkSession::parse(&raw)?;

    // 序号必须落在会话声明的 [0, total_parts) 内（批七十五 B2）。
    // 越界序号会照常写盘并塞进 `received`，于是 `received.len()` 与"0..total_parts 是否齐"
    // 不再对应：merge 的"已收 N/M"判据永久无法满足（会话在 TTL 内不可完成，客户端只能
    // 从头再传），而任何已认证用户都能用递增序号无限占盘——这是资源上限缺失，不只是脏数据。
    if index >= session.total_parts {
        return Err(AppError::bad_request(&crate::tr!(
            "error.common_handler.chunk_index_out_of_range",
            index = index,
            max = session.total_parts.saturating_sub(1)
        )));
    }

    // b255/b256：实际分片字节数必须 ≤ 单片上限。
    // 只靠 body limit（单片 ≤ 全局上限）挡不住"声明 1MB/10000 片、每片写 body_limit"
    // 的放大：落盘累计可达 total_parts × body_limit（远超 total_size），merge 时再把
    // 所有片读进内存 ⇒ 磁盘耗尽 + OOM，且发生在 save_upload_bytes 的总大小校验之前。
    // 上限与 init 共用 part_size_limit 单一事实源（= max(推导下界, min(声明片长, body))）：
    // 旧口径直接拿 expected 当上限，会误拒真实客户端 9MiB/2 片的 5MiB 首片（b256 回归）；
    // 放大面由 init 的"声明片长×片数 ≤ 总大小 + body"容量闸钳住，总落盘有界。
    let part_limit = part_size_limit(
        session.total_size,
        session.total_parts,
        session.part_size,
        crate::router::DEFAULT_BODY_LIMIT_BYTES,
    );
    if bytes.len() as u64 > part_limit {
        return Err(AppError::bad_request(&crate::tr!(
            "error.common_handler.chunk_parts_invalid"
        )));
    }

    // 分片落暂存区（本地盘；目录不存在则创建）
    let root = resolve_upload_root_async(&state.config.upload).await;
    let dir = chunk_dir(&root, operator.tenant_id(), &session_id);
    let path = dir.join(part_file_name(index));
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| AppError::internal("分片暂存目录创建失败").with_source(e))?;
    }
    tokio::fs::write(&path, &bytes)
        .await
        .map_err(|e| AppError::internal("分片写入失败").with_source(e))?;

    // b194：不再读改写 session.received（3 路并发会互相覆盖 ⇒ 永久少片）。分片落盘本身就是
    // 事实源；这里只滑动续期会话键（TTL 防长期上传中途过期），进度从磁盘实际分片扫描得出。
    state
        .store
        .set_ex(&key, &session.serialize(), cfg.chunk_session_ttl_secs)
        .await
        .map_err(|e| {
            tracing::error!("分片会话续期失败（共享态存储不可用）: {e}");
            AppError::internal(&crate::tr!("error.common_handler.chunk_store_unavailable"))
        })?;
    let on_disk = crate::common::upload_chunk::received_from_disk_async(&dir, session.total_parts)
        .await
        .ok_or_else(|| {
            tracing::error!("分片目录读取失败（上传进度判据不可得）");
            AppError::internal(&crate::tr!("error.common_handler.chunk_store_unavailable"))
        })?;

    Ok(AjaxResult::success(ChunkProgressVo {
        session_id,
        received: on_disk.len() as u32,
        total_parts: session.total_parts,
        complete: on_disk.len() as u32 == session.total_parts,
        received_indexes: None,
    }))
}

/// GET /common/upload/chunk/session/{sessionId} —— 断点续传查询（已收分片索引）
#[utoipa::path(
    get,
    path = "/common/upload/chunk/session/{sessionId}",
    params(("sessionId" = String, Path, description = "分片会话 ID")),
    responses(
        (status = 200, description = "已收分片状态与索引", body = AjaxResult<ChunkProgressVo>),
        (status = 400, description = "会话 ID 非法或会话不存在"),
    ),
    tag = "common"
)]
pub async fn chunk_session(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    AxumPath(session_id): AxumPath<String>,
) -> Result<AjaxResult<ChunkProgressVo>, AppError> {
    validate_session_id(&session_id)?;
    let raw = state
        .store
        .get(&ChunkSession::store_key(operator.tenant_id(), &session_id))
        .await
        .map_err(|e| {
            tracing::error!("分片会话查询失败（共享态存储不可用）: {e}");
            AppError::internal(&crate::tr!("error.common_handler.chunk_store_unavailable"))
        })?
        .ok_or_else(|| {
            AppError::bad_request(&crate::tr!("error.common_handler.chunk_session_missing"))
        })?;
    let session = ChunkSession::parse(&raw)?;
    // b194：断点续传的权威索引来自磁盘实际分片（与 chunk_part/merge 同源），不再读
    // 并发读改写会丢片的 session.received。目录读不出来 fail-closed，不读成"没有分片"。
    let root = resolve_upload_root_async(&state.config.upload).await;
    let dir = chunk_dir(&root, operator.tenant_id(), &session_id);
    let received_idx =
        crate::common::upload_chunk::received_from_disk_async(&dir, session.total_parts)
            .await
            .ok_or_else(|| {
                tracing::error!("分片目录读取失败（断点续传判据不可得）");
                AppError::internal(&crate::tr!("error.common_handler.chunk_store_unavailable"))
            })?;
    Ok(AjaxResult::success(ChunkProgressVo {
        session_id,
        received: received_idx.len() as u32,
        total_parts: session.total_parts,
        complete: received_idx.len() as u32 == session.total_parts,
        // 断点续传核心：返回已收索引列表，客户端据此只补传缺失片
        received_indexes: Some(received_idx),
    }))
}

/// POST /common/upload/chunk/complete —— 拼接 + 整对象校验/扫描 + 落最终存储
///
/// 校验链与单文件上传完全一致（`save_upload_bytes`：白名单/magic bytes/UUID 命名）
/// + `ensure_clean` 扫描闸门（分片阶段不扫描，**merge 后整对象扫描**——深审约束 1）。
#[utoipa::path(
    post,
    path = "/common/upload/chunk/complete",
    request_body = ChunkCompleteDto,
    responses(
        (status = 200, description = "分片合并并落库成功（幂等回放同一结果）", body = AjaxResult<CommonUploadResult>),
        (status = 400, description = "会话不存在/分片不齐/校验失败"),
        (status = 429, description = "分片合并并发已满"),
    ),
    tag = "common"
)]
pub async fn chunk_complete(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    axum::Json(dto): axum::Json<ChunkCompleteDto>,
) -> Result<AjaxResult<CommonUploadResult>, AppError> {
    validate_session_id(&dto.session_id)?;
    let cfg = &state.config.upload;
    let tenant_id = operator.tenant_id();

    // G-10 约束 3：并发硬上限（fail-closed 快速失败，不排队占连接）
    let _permit = complete_semaphore()
        .try_acquire()
        .map_err(|_| AppError::new(429, crate::tr!("error.common_handler.chunk_busy")))?;

    let key = ChunkSession::store_key(tenant_id, &dto.session_id);
    let result_key = CompletedUpload::result_key(tenant_id, &dto.session_id);

    // b197 幂等回放（快路径，闸外）：此前已完整成功的会话，直接返回同一结果，不再二次落盘。
    // 覆盖两种迟到：① 前端 390s 超时后的重试；② 用户双击 complete。两者都拿同一 URL，
    // 既无"成功/失败反馈分裂"，也无第二份孤儿文件。结果键读失败一律 fail-closed（不得当 miss）。
    match state.store.get(&result_key).await {
        Ok(Some(raw)) => {
            let done = CompletedUpload::parse(&raw)?;
            return Ok(AjaxResult::success(CommonUploadResult {
                code: 200,
                msg: crate::tr!("error.common_handler.upload_success").to_string(),
                url: done.url.clone(),
                file_name: done.file_name,
                new_file_name: done.new_file_name,
                original_filename: done.original_filename,
            }));
        }
        Ok(None) => {}
        Err(e) => {
            tracing::error!(key = %result_key, error = %e, "分片完成结果读取失败（共享态存储不可用）");
            return Err(AppError::internal(&crate::tr!(
                "error.common_handler.chunk_store_unavailable"
            )));
        }
    }

    // b197 互斥闸（AGENTS b129「读-判断-写」必须走 write_guard）：
    // 把"判首次 → 读会话 → 拼接 → 扫描 → 落盘 → 删会话键 → 写结果键"收进同一原子窗口。
    // 闸按会话分片：同一 session 的并发/重复 complete 落同一把锁；不同会话互不阻塞。
    // 关键顺序：**先写结果键、后删会话键**——删键失败时结果键仍在，迟到请求命中回放而非二次落盘。
    let guard_key = crate::common::write_guard::chunk_complete_key(tenant_id, &dto.session_id);
    let done = crate::common::write_guard::with_write_guard(
        &state.store,
        &guard_key,
        cfg.chunk_session_ttl_secs,
        || ServiceError::new(429, crate::tr!("error.common_handler.chunk_busy")),
        async {
            // 双检：等闸期间另一请求可能已完成并写了结果键 → 直接回放，绝不二次落盘。
            if let Some(raw) = state.store.get(&result_key).await.map_err(|e| {
                tracing::error!(key = %result_key, error = %e, "分片完成结果读取失败");
                ServiceError::internal(&crate::tr!("error.common_handler.chunk_store_unavailable"))
            })? {
                return CompletedUpload::parse(&raw).map_err(|e| ServiceError::new(e.code, e.message));
            }

            let raw = state
                .store
                .get(&key)
                .await
                .map_err(|e| {
                    tracing::error!("分片会话读取失败（共享态存储不可用）: {e}");
                    ServiceError::internal(&crate::tr!("error.common_handler.chunk_store_unavailable"))
                })?
                .ok_or_else(|| {
                    ServiceError::bad_request(&crate::tr!("error.common_handler.chunk_session_missing"))
                })?;
            let session = ChunkSession::parse(&raw).map_err(|e| ServiceError::new(e.code, e.message))?;

            let root = resolve_upload_root_async(&state.config.upload).await;
            let dir = chunk_dir(&root, tenant_id, &dto.session_id);
            // 拼接（内存语义：总上限 × 并发许可；见 upload_chunk 模块注释）
            let bytes = merge_parts(&dir, &session)
                .await
                .map_err(|e| ServiceError::new(e.code, e.message))?;

            // 整对象扫描（merge 后唯一有效扫描点；分片阶段刻意不扫）
            crate::common::upload_scan::ensure_clean(&state.config.upload_scan, &session.file_name, &bytes)
                .await
                .map_err(|e| ServiceError::new(e.code, e.message))?;

            // 统一校验链 + 落最终存储（批次十八：CommonChunked 走 1GB 上限）
            let storage = state.resolve_storage().await?;
            let saved = crate::common::upload::save_upload_bytes(
                storage.as_ref(),
                &bytes,
                Some(&session.ext),
                Some(&session.file_name),
                cfg,
                tenant_id,
                crate::common::upload::UploadKind::CommonChunked,
            )
            .await
            .map_err(|e| ServiceError::new(e.code, e.message))?;

            let done = CompletedUpload {
                url: saved.url.clone(),
                file_name: saved.url,
                new_file_name: saved.new_filename,
                original_filename: saved.original_filename.unwrap_or_default(),
            };

            // 先写结果键（幂等回放凭据），再删会话键与暂存分片。
            // 结果键写失败 ⇒ fail-closed 返回错误：此时文件已落但会话键还在，重试会走双检
            // 再次尝试写结果键；只有在结果键真正落库后才删会话键，杜绝"无回放凭据的重复落盘"。
            if let Err(e) = state.store.set_ex(&result_key, &done.serialize(), cfg.chunk_session_ttl_secs).await {
                tracing::error!(key = %result_key, error = %e, "分片完成结果写入失败（幂等凭据不可得）");
                return Err(ServiceError::internal(&crate::tr!("error.common_handler.chunk_store_unavailable")));
            }
            if let Err(e) = state.store.del(std::slice::from_ref(&key)).await {
                tracing::warn!(key = %key, error = %e, "分片上传会话键删除失败（结果键已落，回放仍有效）")
            }
            cleanup_chunk_dir(&dir).await;

            tracing::info!(
                tenant_id,
                file = %session.file_name,
                size = bytes.len(),
                "分片上传完成"
            );
            Ok(done)
        },
    )
    .await?;

    Ok(AjaxResult::success(CommonUploadResult {
        code: 200,
        msg: crate::tr!("error.common_handler.upload_success").to_string(),
        url: done.url.clone(),
        file_name: done.file_name,
        new_file_name: done.new_file_name,
        original_filename: done.original_filename,
    }))
}

/// complete 请求体
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ChunkCompleteDto {
    pub session_id: String,
}

/// DELETE /common/upload/chunk/{sessionId} —— 主动放弃（清理会话与暂存分片）
#[utoipa::path(
    delete,
    path = "/common/upload/chunk/{sessionId}",
    params(("sessionId" = String, Path, description = "分片会话 ID")),
    responses(
        (status = 200, description = "已放弃并清理暂存分片", body = AjaxResult<crate::common::NoData>),
        (status = 400, description = "会话 ID 非法"),
    ),
    tag = "common"
)]
pub async fn chunk_abort(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    AxumPath(session_id): AxumPath<String>,
) -> Result<AjaxResult<crate::common::NoData>, AppError> {
    validate_session_id(&session_id)?;
    // b140：失效结果必须可见。此前是裸 `let _ =`——分片目录随后被清掉，而会话键残留到 TTL，
    // 于是"键在、分片没了"的不一致态整段无人知晓：用户重新发起同一会话的 complete 会得到
    // 一个无法归因的失败，而日志里连一条痕迹都没有（b90 §4 同族第三面：判据不是"这算不算
    // 错误"，而是"失败之后谁能看见什么"）。方向取 WARN 而非 500：放弃动作的**主要**意图
    // （不再占用暂存分片）已经达成，把它报成失败会让人以为还得再点一次"放弃"。
    // 键名不进日志（可能含会话标识，C.9）。
    if let Err(e) = state
        .store
        .del(&[ChunkSession::store_key(operator.tenant_id(), &session_id)])
        .await
    {
        tracing::warn!(
            error = %e,
            tenant_id = operator.tenant_id(),
            "分片会话键失效失败：暂存分片已清理，会话键将保留到 TTL 自然过期"
        );
    }
    let root = resolve_upload_root_async(&state.config.upload).await;
    cleanup_chunk_dir(&chunk_dir(&root, operator.tenant_id(), &session_id)).await;
    Ok(AjaxResult::success_msg(&crate::tr!("msg.success.default")))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ① C.9：客户端可见文本不得带文件系统绝对路径（合成违规形状 = 真实 io::Error 文本）。
    #[test]
    fn reject_detail_folds_windows_and_posix_paths() {
        let win = multipart_reject_detail(
            "failed to write the whole buffer: D:\\Projects\\stepby\\data\\uploads\\tmp\\part-3.bin: os error 28",
        );
        assert!(!win.contains("D:\\"), "Windows 绝对路径漏折叠：{win}");
        assert!(!win.contains("Projects\\stepby"), "目录结构外流：{win}");
        let posix = multipart_reject_detail(
            "write /var/lib/stepby/uploads/tmp/part-1.bin failed: No space",
        );
        assert!(!posix.contains("/var/lib"), "POSIX 绝对路径漏折叠：{posix}");
        // 折叠后仍可诊断：失败原因本体必须留着（不得退化成一句"出错了"）
        assert!(win.contains("os error 28"), "把可诊断信息一起折掉了：{win}");
        assert!(
            posix.contains("No space"),
            "把可诊断信息一起折掉了：{posix}"
        );
    }

    /// ② 对照组（防"过度遮蔽"）：不含路径的普通文本必须逐字保留，
    ///    否则这条折叠会把排障信息一起洗掉（与 b73 那条"同时钉住不误伤排障必需信息"同源）。
    #[test]
    fn reject_detail_keeps_plain_text_untouched() {
        let plain = "field name is invalid or not present";
        assert_eq!(multipart_reject_detail(plain), plain, "无路径文本被改写了");
        let with_port = "connection reset while reading body (peer 10.0.0.7:8321)";
        assert_eq!(
            multipart_reject_detail(with_port),
            with_port,
            "端口/地址片段被误伤：部署与排障都需要它"
        );
    }

    /// ③ 接线反查（计数，不是"出现过一次"）：三个 multipart 读点都必须走唯一出口。
    ///    摘掉任意一处 ⇒ 那一处退回手写 `tr!(...)`，本条点名少了几处。
    #[test]
    fn every_multipart_read_site_goes_through_the_single_outlet() {
        let cfg = crate::common::prod_scan::Scan::default();
        let text =
            crate::common::prod_scan::prod_file("src/handler/upload_chunk_handler.rs", &cfg).text();
        let wired = text.matches("map_err(multipart_rejected)").count();
        assert!(
            wired >= 3,
            "multipart 读点应至少 3 处走唯一出口，实测 {wired} ⇒ 有站点退回手写折算\
             （路径折叠与文案口径会各自漂移）"
        );
        // 反向：生产码里不得再有绕过出口的内联折算
        assert_eq!(
            text.matches("error.file.multipart_parse_failed").count(),
            1,
            "键名出现次数应为 1（只在唯一出口里），实测更多 ⇒ 并行通道回来了"
        );
    }

    /// b545：multipart 文本字段流式限长——恰好上限放行，上限 + 1 拒绝且点名字段，
    /// 不再让 10 MiB sessionId/partIndex 整段进入 `field.text()` 缓冲。
    #[tokio::test]
    async fn text_field_limited_enforces_boundary_and_rejects_oversize() {
        use axum::body::Body;
        use axum::extract::FromRequest;
        use axum::extract::multipart::Multipart;
        use axum::http::Request;
        async fn read_field(payload: &str, max_bytes: usize) -> Result<String, String> {
            let boundary = "XBOUND";
            let body = format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"sessionId\"\r\n\r\n{payload}\r\n--{boundary}--\r\n"
            );
            let req = Request::builder()
                .header(
                    "content-type",
                    format!("multipart/form-data; boundary={boundary}"),
                )
                .body(Body::from(body))
                .expect("构造 multipart 请求失败");
            let mut mp = Multipart::from_request(req, &())
                .await
                .expect("解析 multipart 失败");
            let mut field = mp
                .next_field()
                .await
                .expect("读取字段失败")
                .expect("应存在字段");
            read_text_field_limited(&mut field, "sessionId", max_bytes)
                .await
                .map_err(|e| e.to_string())
        }

        let uuid = "550e8400-e29b-41d4-a716-446655440000";
        assert_eq!(read_field(uuid, 64).await.expect("合法 sessionId"), uuid);
        let exact = "a".repeat(64);
        assert_eq!(read_field(&exact, 64).await.expect("恰好上限放行"), exact);
        let err = read_field(&"a".repeat(65), 64)
            .await
            .expect_err("上限 + 1 字节必须拒绝");
        assert!(err.contains("sessionId"), "应点名字段: {err}");
        assert!(err.contains("64"), "应说明上限: {err}");
        // 中文非 ASCII：按字节限长而不是字符数
        let err = read_field(&"中".repeat(22), 64)
            .await
            .expect_err("66 字节必须拒绝");
        assert!(err.contains("64"), "实际: {err}");
    }

    /// b255/b256 形状锁：chunk_part 落盘前必须有单片字节数校验，且上限必须经
    /// `part_size_limit`（推导下界与声明片长取大）而非裸 `expected_part_size`。
    /// 前者防磁盘/OOM 放大 DoS；后者防 b256 回归——只按 `ceil(total/parts)` 判，
    /// 真实客户端 9MiB/2 片的 5MiB 首片必被误拒（集成用例覆盖行为面，本锁覆盖接线面）。
    #[test]
    fn chunk_part_checks_actual_bytes_before_writing() {
        let cfg = crate::common::prod_scan::Scan::default();
        let text =
            crate::common::prod_scan::prod_file("src/handler/upload_chunk_handler.rs", &cfg).text();
        let body = text
            .split("pub async fn chunk_part(")
            .nth(1)
            .expect("chunk_part 必须存在")
            .split("\npub async fn ")
            .next()
            .expect("函数体边界");
        // 锚点只取函数名：rustfmt 会把长实参列表逐行折开，带实参的字面量必然失配（b153 教训）
        let check = body
            .find("part_size_limit(")
            .expect("单片上限校验必须存在且经 part_size_limit（max(下界, 声明片长)）");
        let write = body.find("tokio::fs::write").expect("落盘点必须存在");
        assert!(
            check < write,
            "单片字节数校验必须排在落盘之前，否则超限分片已写进暂存盘（DoS 窗口）"
        );
        // 上限必须真的把会话里的声明片长当输入（折叠成多行后仍可在两者之间取证）
        assert!(
            body[check..write].contains("session.part_size"),
            "单片上限必须纳入 session.part_size（否则退回 b256 的误拒形态）"
        );
        // 反向：不得退回裸推导当上限（旧缺陷形状在 handler 生产体必须 0 处）
        assert!(
            !body.contains("expected_part_size("),
            "chunk_part 不得再拿 expected_part_size 当上限（b256 回归形态）"
        );
    }
}
