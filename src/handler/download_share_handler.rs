// stepby-axum/src/handler/download_share_handler.rs
//! 异步任务产物的公开下载分享链接（b645）。
//!
//! 管理面（仅登录，路由前缀 `/system/profile/download-shares`，PAT 禁调用）：
//! - GET    /system/profile/download-shares          列出本人签发的分享链接（可按 taskId 过滤）
//! - POST   /system/profile/download-shares          为已完成异步任务创建分享链接（令牌仅返回一次）
//! - DELETE /system/profile/download-shares/{shareId} 撤销本人签发的分享链接
//!
//! 公开面（免鉴权，独立限流档 + 出站审计）：
//! - GET    /public/async-download/{token}           凭随机票据下载导出产物/失败行报告
//!
//! 公开面不区分"不存在/过期/撤销/次数用尽/任务失效"等失败原因，统一 404 通用文案；
//! 令牌只出现在请求路径与创建响应，不进审计 `oper_url`/`oper_param`，也不写日志。

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Json;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, header};
use axum::response::Response;

use crate::common::egress_audit::{EgressEvent, EgressKind};
use crate::common::{AjaxResult, AppError};
use crate::middleware::Operator;
use crate::service::download_share_service::{
    self, CreateDownloadShareDto, CreateDownloadShareVo, DownloadShareListQuery, DownloadShareVo,
    PUBLIC_DOWNLOAD_ROUTE,
};
use crate::state::AppState;
use crate::utils::ip::extract_client_ip;

/// GET /system/profile/download-shares — 列出当前用户签发的公开下载分享链接（b645）
#[utoipa::path(
    get,
    path = "/system/profile/download-shares",
    params(
        ("taskId" = Option<i64>, Query, description = "可选：仅返回指定任务的分享链接"),
    ),
    responses(
        (status = 200, description = "当前用户签发的分享链接列表（不含令牌明文）", body = AjaxResult<Vec<DownloadShareVo>>),
        (status = 400, description = "taskId 非法"),
        (status = 401, description = "未授权"),
    ),
    tag = "system-user"
)]
pub async fn list_download_shares(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Query(query): Query<DownloadShareListQuery>,
) -> Result<AjaxResult<Vec<DownloadShareVo>>, AppError> {
    let list = download_share_service::list_shares(&state, &operator, &query).await?;
    Ok(AjaxResult::success(list))
}

/// POST /system/profile/download-shares — 为已完成异步导出/导入任务创建公开分享链接（b645）
#[utoipa::path(
    post,
    path = "/system/profile/download-shares",
    request_body = CreateDownloadShareDto,
    responses(
        (status = 200, description = "创建成功；令牌明文仅在本响应返回一次", body = AjaxResult<CreateDownloadShareVo>),
        (status = 400, description = "有效期/次数/任务状态非法或分享链接数量达到上限"),
        (status = 401, description = "未授权"),
        (status = 403, description = "非任务创建者且非平台超管"),
        (status = 404, description = "任务不存在"),
        (status = 429, description = "偏好并发写入冲突，可重试"),
    ),
    tag = "system-user"
)]
pub async fn create_download_share(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Json(dto): Json<CreateDownloadShareDto>,
) -> Result<AjaxResult<CreateDownloadShareVo>, AppError> {
    let vo = download_share_service::create_share(&state, &operator, dto).await?;
    Ok(AjaxResult::success(vo))
}

/// DELETE /system/profile/download-shares/{shareId} — 撤销本人签发的公开下载分享链接（b645）
#[utoipa::path(
    delete,
    path = "/system/profile/download-shares/{shareId}",
    params(("shareId" = String, Path, description = "分享链接 ID（dl_ 前缀）")),
    responses(
        (status = 200, description = "撤销后的本人分享链接列表", body = AjaxResult<Vec<DownloadShareVo>>),
        (status = 401, description = "未授权"),
        (status = 404, description = "分享链接不存在"),
        (status = 429, description = "偏好并发写入冲突，可重试"),
    ),
    tag = "system-user"
)]
pub async fn revoke_download_share(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(share_id): Path<String>,
) -> Result<AjaxResult<Vec<DownloadShareVo>>, AppError> {
    let list = download_share_service::revoke_share(&state, &operator, &share_id).await?;
    Ok(AjaxResult::success(list))
}

/// GET /public/async-download/{token} — 凭公开分享令牌下载任务产物（免鉴权；b645）
///
/// 成功响应写 `sys_oper_log` 出站审计（操作人 `public-share`，目标租户为任务租户，
/// 记录分享链接 ID/任务 ID/下载次数与文件体积；绝不记录令牌明文或哈希）。
#[utoipa::path(
    get,
    path = "/public/async-download/{token}",
    params(("token" = String, Path, description = "公开下载令牌（创建分享链接时一次性返回）")),
    responses(
        (status = 200, description = "任务产物文件流（xlsx / csv，带 download-filename 响应头）", content_type = "application/octet-stream"),
        (status = 404, description = "链接无效、已过期、已撤销或任务产物已不存在（统一文案，不区分原因）"),
        (status = 429, description = "公开下载触发限流，请稍后重试"),
    ),
    security(()),
    tag = "system-task"
)]
pub async fn public_download(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(token): Path<String>,
) -> Result<Response, AppError> {
    let client_ip = extract_client_ip(
        &headers,
        peer_addr.ip(),
        &state.config.server.trusted_proxies,
    );
    let resolved = download_share_service::resolve_public_download(&state, &token).await?;
    let size = resolved.download.bytes.len();
    let filename = resolved.download.filename.clone();
    let share = resolved.share;
    let mut response =
        crate::service::async_export_service::build_download_response(resolved.download);
    // 令牌在 URL 路径中：禁止搜索引擎收录，且跨站跳转不携带 Referer 泄露链接
    response.headers_mut().insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
    response.headers_mut().insert(
        HeaderName::from_static("x-robots-tag"),
        HeaderValue::from_static("noindex, nofollow"),
    );
    // 下载响应本身即私有内容：确保缓存策略不因后续包装被放宽
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );

    let oper_url = format!(
        "{}#share={}&task={}",
        PUBLIC_DOWNLOAD_ROUTE, share.id, share.task_id
    );
    crate::common::egress_audit::record_public_egress(
        &state,
        "public-share",
        share.task_tenant_id,
        &client_ip,
        EgressEvent {
            kind: EgressKind::AsyncTaskPublicDownload,
            oper_url,
            oper_param: serde_json::json!({
                "shareId": share.id,
                "taskId": share.task_id,
                "taskType": share.task_type,
                "taskName": share.task_name,
                "ownerUserId": resolved.owner_user_id,
                "downloadCount": share.download_count,
                "maxDownloads": share.max_downloads,
                "via": "publicLink",
            }),
            detail: serde_json::json!({
                "size": size,
                "filename": filename,
            }),
            target_tenant_id: None,
        },
    );
    Ok(response)
}
