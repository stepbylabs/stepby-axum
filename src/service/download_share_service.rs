// stepby-axum/src/service/download_share_service.rs
//! 异步任务产物的公开下载分享链接（b645）。
//!
//! ## 方案取舍：服务端随机票据，而不是 HMAC 签名令牌
//!
//! 本仓既有「服务端真相」票据范式（见 `config/settings.rs` 的票据注释）：随机 256-bit
//! 不可猜测凭证 + 服务端状态（哈希、过期、撤销、次数）。对公开分享链接而言，仅靠 HMAC
//! 签名只能证明"链接由本服务签发"，**撤销/次数限制仍要落服务端状态**；再引入签名密钥
//! 只会多出一套密钥轮换与旧密钥回退风险。这里直接采用：
//!
//! - 令牌格式 `sbdl.{ownerUserId}.{linkId}.{secret}`；`linkId` 便于按 id 定位条目，
//!   `secret` 为 32 字节 OS 随机数（base64url 无填充）；服务端只保存整串令牌的
//!   SHA-256，数据库泄漏也拿不到可用链接；
//! - 链接元数据存放在分享人自己的 `sys_user_pref.extra.downloadShares`（与 b642/b644
//!   导出模板/订阅同一承载列、同一每用户写闸），不新增表/迁移，不引入新签名密钥；
//! - 公开端点每次下载都在写闸内重新校验撤销/过期/次数并原子递增 `downloadCount`，
//!   并发下 `maxDownloads=1` 也只会有一个请求拿到文件；
//! - 公开端点不返回区分"不存在/已过期/已撤销/无权限"的细节，统一 404 通用文案，
//!   避免借错误信息探测链接或任务；`oper_url` 不回显令牌（只写模板 + 链接 id/任务 id），
//!   请求遥测路径也会把令牌段折叠为 `{token}`。
//!
//! ## 归属模型
//!
//! 与异步导出下载 / 导入报告下载完全一致：仅任务创建者或非 PAT 平台超管可签发，
//! 任务类型必须是 `async_export` / `async_import` 且已成功；撤销只能撤销本人签发的
//! 链接。链接条目快照 `taskTenantId / taskType / taskOperatorId`，公开领取时逐项比对，
//! 防止任务被删除后主键复用指向别的任务。

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::http::StatusCode;
use base64::Engine;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use utoipa::ToSchema;

use crate::common::error::AppError;
use crate::middleware::Operator;
use crate::repository::sys_user::SysUserRepository;
use crate::service::async_export_service::{self, ASYNC_EXPORT_TASK_TYPE, ExportDownload};
use crate::service::async_import_service::{self, ASYNC_IMPORT_TASK_TYPE};
use crate::state::AppState;

/// `sys_user_pref.extra` 里承载下载分享链接的键名。
pub const EXTRA_DOWNLOAD_SHARES_KEY: &str = "downloadShares";
/// 单用户最多保留的分享链接条数（含近期过期/撤销；更早的历史在建链时自动清理）。
pub const MAX_DOWNLOAD_SHARES_PER_USER: usize = 50;
/// 单个任务最多同时有效的分享链接条数。
pub const MAX_ACTIVE_DOWNLOAD_SHARES_PER_TASK: usize = 20;
/// 过期/撤销条目的历史保留窗口（之后在建链时清理，避免 `extra` 无界膨胀）。
pub const DOWNLOAD_SHARE_HISTORY_RETENTION_MS: i64 = 7 * 24 * 60 * 60 * 1000;
/// 默认有效期：24 小时。
pub const DOWNLOAD_SHARE_DEFAULT_EXPIRE_MINUTES: i64 = 24 * 60;
/// 最短有效期：5 分钟（防误设过短；仍可由用户撤销）。
pub const DOWNLOAD_SHARE_MIN_EXPIRE_MINUTES: i64 = 5;
/// 最长有效期：7 天（公开匿名外带面不宜长期有效）。
pub const DOWNLOAD_SHARE_MAX_EXPIRE_MINUTES: i64 = 7 * 24 * 60;
/// 单链接最大下载次数上限（`0` 表示不限次数，直到过期/撤销）。
pub const DOWNLOAD_SHARE_MAX_DOWNLOAD_LIMIT: i64 = 1000;
/// 公开下载令牌前缀与公开路由模板（限流/外带审计单一事实源）。
pub const PUBLIC_DOWNLOAD_TOKEN_PREFIX: &str = "sbdl";
pub const PUBLIC_DOWNLOAD_ROUTE: &str = "/public/async-download/{token}";

const TASK_STATUS_SUCCESS: &str = "success";

/// 持久化在 `sys_user_pref.extra.downloadShares` 的分享链接条目（不含明文令牌）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DownloadShareLink {
    /// 链接 id（`dl_` + 16 hex）
    pub id: String,
    pub task_id: i64,
    pub task_type: String,
    pub task_name: String,
    /// 创建链接时的任务租户/创建者快照：公开领取时逐项比对，防任务 id 复用指向别的任务
    pub task_tenant_id: i64,
    pub task_operator_id: Option<i64>,
    /// 整串令牌的 SHA-256（hex）；明文令牌只在创建响应里返回一次
    pub token_hash: String,
    pub created_at: i64,
    pub expires_at: i64,
    /// `0` = 不限次数
    pub max_downloads: i64,
    pub download_count: i64,
    pub last_download_at: Option<i64>,
    pub revoked_at: Option<i64>,
}

/// 对外展示的分享链接视图（**不含** `tokenHash` 与令牌明文）。
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DownloadShareVo {
    pub id: String,
    pub task_id: i64,
    pub task_type: String,
    pub task_name: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub max_downloads: i64,
    pub download_count: i64,
    pub last_download_at: Option<i64>,
    pub revoked_at: Option<i64>,
    /// `active` / `expired` / `exhausted` / `revoked` / `taskUnavailable`
    pub status: String,
}

/// 查询参数：可按任务过滤。
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DownloadShareListQuery {
    pub task_id: Option<i64>,
}

/// 创建公开分享链接请求体。
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateDownloadShareDto {
    pub task_id: i64,
    /// 有效分钟数；缺省 1440（24 小时），允许 5 ~ 10080
    #[serde(default)]
    pub expire_minutes: Option<i64>,
    /// 最大下载次数；缺省/0 表示不限，允许 1 ~ 1000
    #[serde(default)]
    pub max_downloads: Option<i64>,
}

/// 创建响应：令牌明文仅在本响应返回一次。
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateDownloadShareVo {
    pub share: DownloadShareVo,
    pub token: String,
    /// 相对 API 根路径的公开下载路径（前端拼接站点 Origin + API base）
    pub share_path: String,
}

/// 解析后的有效公开令牌（仅存在于请求内，不落库、不进日志）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedDownloadToken {
    pub owner_user_id: i64,
    pub link_id: String,
    pub token_hash: String,
}

/// 公开下载解析结果（handler 据此写外带审计并回传文件）。
pub struct PublicDownloadResolution {
    pub download: ExportDownload,
    pub share: DownloadShareLink,
    /// 链接签发人（分享人）用户 ID：只用于外带审计归属，不对外泄露
    pub owner_user_id: i64,
}

/// 解析 `extra.downloadShares`：单条损坏只跳过该条，不拖垮其余链接。
pub(crate) fn extra_download_shares(extra: Option<&str>) -> Vec<DownloadShareLink> {
    let Some(arr) = crate::service::sys_user_pref_service::extra_object(extra)
        .get(EXTRA_DOWNLOAD_SHARES_KEY)
        .and_then(|v| v.as_array())
        .cloned()
    else {
        return Vec::new();
    };
    arr.into_iter()
        .filter_map(|item| serde_json::from_value::<DownloadShareLink>(item).ok())
        .collect()
}

/// 写回 `extra.downloadShares`（保留其它键；空列表移除键）。
pub(crate) fn extra_with_download_shares(
    extra: Option<&str>,
    list: &[DownloadShareLink],
) -> Result<Option<String>, crate::common::error::ServiceError> {
    let value = if list.is_empty() {
        None
    } else {
        Some(serde_json::to_value(list)?)
    };
    Ok(crate::service::sys_user_pref_service::extra_with_json_key(
        extra,
        EXTRA_DOWNLOAD_SHARES_KEY,
        value,
    ))
}

/// 常量时间比较的共享实现（保留本模块导出路径供既有调用方使用；b662 单源化）。
pub(crate) use crate::utils::crypto::constant_time_eq;

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    buf
}

/// 生成 `(linkId, token, tokenHash)`：linkId 16 hex，secret 32 字节 OS 随机。
pub(crate) fn generate_download_token(owner_user_id: i64) -> (String, String, String) {
    let link_id = format!("dl_{}", hex::encode(random_bytes::<8>()));
    let secret = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(random_bytes::<32>());
    let token = format!(
        "{}.{}.{}.{}",
        PUBLIC_DOWNLOAD_TOKEN_PREFIX, owner_user_id, link_id, secret
    );
    let token_hash = sha256_hex(token.as_bytes());
    (link_id, token, token_hash)
}

/// 解析并轻量校验令牌形状（不做任何数据库/权限判断）。
///
/// 严格校验各段长度与字符集，畸形令牌直接拒绝，避免异常长的用户输入进入 DB 查询。
pub(crate) fn parse_download_token(token: &str) -> Option<ParsedDownloadToken> {
    // 令牌总长上限：前缀 4 + 用户 id ≤20 + linkId 19 + secret 43 + 3 个点 ≈ 89
    if token.is_empty() || token.len() > 96 {
        return None;
    }
    let mut parts = token.split('.');
    let prefix = parts.next()?;
    let user_id_raw = parts.next()?;
    let link_id = parts.next()?;
    let secret = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if prefix != PUBLIC_DOWNLOAD_TOKEN_PREFIX {
        return None;
    }
    if user_id_raw.is_empty()
        || user_id_raw.len() > 20
        || !user_id_raw.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let owner_user_id = user_id_raw.parse::<i64>().ok()?;
    if owner_user_id <= 0 {
        return None;
    }
    if link_id.len() != 19
        || !link_id.starts_with("dl_")
        || !link_id[3..].bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    if secret.len() != 43
        || !secret
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    Some(ParsedDownloadToken {
        owner_user_id,
        link_id: link_id.to_string(),
        token_hash: sha256_hex(token.as_bytes()),
    })
}

/// 当前 Unix 毫秒时间戳。
pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_else(|_| Duration::from_secs(0))
        .as_millis() as i64
}

/// 链接状态判定（纯函数，供列表与单测共用）。
pub fn share_status(link: &DownloadShareLink, now_ms: i64, task_available: bool) -> &'static str {
    if link.revoked_at.is_some() {
        return "revoked";
    }
    if now_ms >= link.expires_at {
        return "expired";
    }
    if link.max_downloads > 0 && link.download_count >= link.max_downloads {
        return "exhausted";
    }
    if !task_available {
        return "taskUnavailable";
    }
    "active"
}

/// 把持久化条目转为对外视图（调用方已核实任务可用性）。
pub fn link_to_vo(link: &DownloadShareLink, now_ms: i64, task_available: bool) -> DownloadShareVo {
    DownloadShareVo {
        id: link.id.clone(),
        task_id: link.task_id,
        task_type: link.task_type.clone(),
        task_name: link.task_name.clone(),
        created_at: link.created_at,
        expires_at: link.expires_at,
        max_downloads: link.max_downloads,
        download_count: link.download_count,
        last_download_at: link.last_download_at,
        revoked_at: link.revoked_at,
        status: share_status(link, now_ms, task_available).to_string(),
    }
}

fn link_invalid() -> AppError {
    AppError::new(
        StatusCode::NOT_FOUND.as_u16() as i32,
        crate::tr!("error.download_share.link_invalid"),
    )
}

/// 公开链接归属模型：任务创建者或非 PAT 平台超管。
async fn ensure_share_allowed(
    state: &AppState,
    operator: &Operator,
    task: &crate::entity::sys_task::Model,
) -> Result<(), AppError> {
    let user_id = operator.user_id_i64()?;
    if task.operator_id == Some(user_id) {
        return Ok(());
    }
    let perms = state
        .menu_service
        .get_permissions_by_user_id(user_id)
        .await?;
    let is_superadmin =
        crate::middleware::permission::is_platform_superadmin(operator.pat_scopes(), &perms);
    if is_superadmin {
        Ok(())
    } else {
        Err(AppError::new(
            403,
            crate::tr!("error.download_share.forbidden"),
        ))
    }
}

fn validate_create_dto(dto: &CreateDownloadShareDto) -> Result<(i64, i64), AppError> {
    if dto.task_id <= 0 {
        return Err(AppError::bad_request(&crate::tr!("error.task.id_invalid")));
    }
    let expire_minutes = dto
        .expire_minutes
        .unwrap_or(DOWNLOAD_SHARE_DEFAULT_EXPIRE_MINUTES);
    if !(DOWNLOAD_SHARE_MIN_EXPIRE_MINUTES..=DOWNLOAD_SHARE_MAX_EXPIRE_MINUTES)
        .contains(&expire_minutes)
    {
        return Err(AppError::bad_request(&crate::tr!(
            "error.download_share.invalid_expire"
        )));
    }
    let max_downloads = dto.max_downloads.unwrap_or(0);
    if !(0..=DOWNLOAD_SHARE_MAX_DOWNLOAD_LIMIT).contains(&max_downloads) {
        return Err(AppError::bad_request(&crate::tr!(
            "error.download_share.invalid_max_downloads"
        )));
    }
    Ok((expire_minutes, max_downloads))
}

async fn task_available_for_link(state: &AppState, link: &DownloadShareLink) -> bool {
    match state.task_service.get_task_by_id(link.task_id, None).await {
        Ok(task) => {
            task.tenant_id == link.task_tenant_id
                && task.task_type == link.task_type
                && task.operator_id == link.task_operator_id
                && task.status == TASK_STATUS_SUCCESS
        }
        Err(_) => false,
    }
}

async fn build_share_vos(
    state: &AppState,
    links: &[DownloadShareLink],
    now_ms: i64,
) -> Vec<DownloadShareVo> {
    // 同一任务只查一次可用性（弹窗列表通常聚焦单个任务）
    let mut cache: std::collections::HashMap<i64, bool> = std::collections::HashMap::new();
    let mut out = Vec::with_capacity(links.len());
    for link in links {
        let available = if let Some(v) = cache.get(&link.task_id) {
            *v
        } else {
            let v = task_available_for_link(state, link).await;
            cache.insert(link.task_id, v);
            v
        };
        out.push(link_to_vo(link, now_ms, available));
    }
    out.sort_by(|a, b| {
        b.created_at
            .cmp(&a.created_at)
            .then_with(|| a.id.cmp(&b.id))
    });
    out
}

/// 列出当前登录用户签发的分享链接（可按 `taskId` 过滤）。
pub async fn list_shares(
    state: &AppState,
    operator: &Operator,
    query: &DownloadShareListQuery,
) -> Result<Vec<DownloadShareVo>, AppError> {
    let user_id = operator.user_id_i64()?;
    if let Some(task_id) = query.task_id
        && task_id <= 0
    {
        return Err(AppError::bad_request(&crate::tr!("error.task.id_invalid")));
    }
    let links: Vec<DownloadShareLink> = state
        .user_pref_service
        .list_download_shares(user_id)
        .await?
        .into_iter()
        .filter(|l| query.task_id.is_none_or(|tid| l.task_id == tid))
        .collect();
    Ok(build_share_vos(state, &links, now_ms()).await)
}

/// 为已完成异步任务创建公开分享链接；明文令牌只在创建响应返回一次。
pub async fn create_share(
    state: &AppState,
    operator: &Operator,
    dto: CreateDownloadShareDto,
) -> Result<CreateDownloadShareVo, AppError> {
    let (expire_minutes, max_downloads) = validate_create_dto(&dto)?;
    let scope = crate::common::tenant::tenant_scope(operator.tenant_id());
    let task = state
        .task_service
        .get_task_by_id(dto.task_id, scope)
        .await?;
    // 先判定签发归属再暴露任务类型/状态差异：非所有者不能借 400 文案探测他人任务状态
    ensure_share_allowed(state, operator, &task).await?;
    if !matches!(
        task.task_type.as_str(),
        ASYNC_EXPORT_TASK_TYPE | ASYNC_IMPORT_TASK_TYPE
    ) {
        return Err(AppError::bad_request(&crate::tr!(
            "error.download_share.task_unsupported"
        )));
    }
    if task.status != TASK_STATUS_SUCCESS {
        return Err(AppError::bad_request(&crate::tr!(
            "error.download_share.task_not_ready"
        )));
    }

    let user_id = operator.user_id_i64()?;
    let now = now_ms();
    let (link_id, token, token_hash) = generate_download_token(user_id);
    let link = DownloadShareLink {
        id: link_id,
        task_id: task.task_id,
        task_type: task.task_type.clone(),
        task_name: task.task_name.clone(),
        task_tenant_id: task.tenant_id,
        task_operator_id: task.operator_id,
        token_hash,
        created_at: now,
        expires_at: now + expire_minutes * 60_000,
        max_downloads,
        download_count: 0,
        last_download_at: None,
        revoked_at: None,
    };
    state
        .user_pref_service
        .create_download_share(
            user_id,
            operator.tenant_id(),
            operator.username(),
            link.clone(),
        )
        .await?;
    let share_path = format!("/public/async-download/{token}");
    Ok(CreateDownloadShareVo {
        share: link_to_vo(&link, now, true),
        token,
        share_path,
    })
}

/// 撤销本人签发的分享链接（幂等：已撤销重复调用仍返回当前列表）。
pub async fn revoke_share(
    state: &AppState,
    operator: &Operator,
    share_id: &str,
) -> Result<Vec<DownloadShareVo>, AppError> {
    if share_id.is_empty() || share_id.len() > 64 {
        return Err(AppError::new(
            StatusCode::NOT_FOUND.as_u16() as i32,
            crate::tr!("error.download_share.share_not_found"),
        ));
    }
    let user_id = operator.user_id_i64()?;
    let now = now_ms();
    let links = state
        .user_pref_service
        .revoke_download_share(
            user_id,
            operator.tenant_id(),
            operator.username(),
            share_id,
            now,
        )
        .await?;
    Ok(build_share_vos(state, &links, now).await)
}

/// 公开领取：校验令牌/分享人/任务快照/链接状态，加载文件并在写闸内原子消耗一次额度。
///
/// 所有"链接不可用"的分支统一返回 404 通用文案（不区分未找到/过期/撤销/次数用尽/任务失效），
/// 避免匿名探测者借错误差异枚举有效链接或任务。
pub async fn resolve_public_download(
    state: &AppState,
    token: &str,
) -> Result<PublicDownloadResolution, AppError> {
    let parsed = parse_download_token(token).ok_or_else(link_invalid)?;
    let Some(link) = state
        .user_pref_service
        .find_download_share(parsed.owner_user_id, &parsed.link_id)
        .await?
    else {
        return Err(link_invalid());
    };
    if !constant_time_eq(link.token_hash.as_bytes(), parsed.token_hash.as_bytes()) {
        return Err(link_invalid());
    }
    let now = now_ms();
    if link.revoked_at.is_some() || now >= link.expires_at {
        return Err(link_invalid());
    }
    if link.max_downloads > 0 && link.download_count >= link.max_downloads {
        return Err(link_invalid());
    }

    // 分享人必须仍是启用且存活用户：停用/软删账号不能继续外带数据
    let owner = SysUserRepository::new(state.db.clone())
        .find_active_by_user_id(parsed.owner_user_id)
        .await?
        .ok_or_else(link_invalid)?;
    if owner.status.as_deref() != Some("0") {
        return Err(link_invalid());
    }
    // 租户运行时门禁（b655）：分享人所属租户停用/到期后公开链接不得继续外带数据，
    // 统一 404 不暴露租户状态；宽限期只读允许领取（与登录闸门一致），数据库故障传播 5xx。
    if owner.tenant_id != 0 {
        match state
            .tenant_service
            .resolve_runtime_state_observed(
                crate::common::tenant::TenantGateChannel::PublicDownload,
                crate::common::tenant::TenantGateDecision::Rejected,
                true,
                owner.tenant_id,
            )
            .await
        {
            Ok(
                crate::common::tenant::TenantRuntimeState::Active
                | crate::common::tenant::TenantRuntimeState::Grace,
            ) => {}
            Ok(crate::common::tenant::TenantRuntimeState::Disabled) => {
                return Err(link_invalid());
            }
            Err(err) if err.code == 403 => return Err(link_invalid()),
            Err(err) => {
                tracing::warn!(
                    tenant_id = owner.tenant_id,
                    error = %err,
                    "公开分享下载：租户运行时状态查询失败"
                );
                return Err(err.into());
            }
        }
    }

    // 任务必须仍存在且与签链时快照一致（防任务删除后 id 复用指向别的任务）
    let task = state
        .task_service
        .get_task_by_id(link.task_id, None)
        .await
        .map_err(|_| link_invalid())?;
    if task.tenant_id != link.task_tenant_id
        || task.task_type != link.task_type
        || task.operator_id != link.task_operator_id
        || task.status != TASK_STATUS_SUCCESS
    {
        return Err(link_invalid());
    }

    let download = match task.task_type.as_str() {
        ASYNC_EXPORT_TASK_TYPE => async_export_service::load_export_file(state, &task)
            .await
            .map_err(|_| link_invalid())?
            .ok_or_else(link_invalid)?,
        ASYNC_IMPORT_TASK_TYPE => async_import_service::load_import_report(state, &task)
            .await
            .map_err(|_| link_invalid())?
            .ok_or_else(link_invalid)?,
        _ => return Err(link_invalid()),
    };

    // 写闸内复核并递增：并发下载在 maxDownloads 限制下只有一个能通过
    let Some(updated) = state
        .user_pref_service
        .consume_download_share(
            parsed.owner_user_id,
            &parsed.link_id,
            &parsed.token_hash,
            now,
        )
        .await?
    else {
        return Err(link_invalid());
    };
    Ok(PublicDownloadResolution {
        download,
        share: updated,
        owner_user_id: parsed.owner_user_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_link(now: i64) -> DownloadShareLink {
        DownloadShareLink {
            id: "dl_0123456789abcdef".to_string(),
            task_id: 42,
            task_type: ASYNC_EXPORT_TASK_TYPE.to_string(),
            task_name: "操作日志导出".to_string(),
            task_tenant_id: 7,
            task_operator_id: Some(9),
            token_hash: "0".repeat(64),
            created_at: now,
            expires_at: now + 60_000,
            max_downloads: 1,
            download_count: 0,
            last_download_at: None,
            revoked_at: None,
        }
    }

    #[test]
    fn token_roundtrip_and_tamper_rejection() {
        let (link_id, token, token_hash) = generate_download_token(12345);
        assert!(link_id.starts_with("dl_") && link_id.len() == 19);
        assert!(token.starts_with("sbdl.12345."));
        let parsed = parse_download_token(&token).expect("生成的令牌必须可解析");
        assert_eq!(parsed.owner_user_id, 12345);
        assert_eq!(parsed.link_id, link_id);
        assert_eq!(parsed.token_hash, token_hash);
        assert_eq!(token_hash.len(), 64);
        // 换一个形状合法的 linkId 仍能过形状校验，但哈希已变、按新 id 查不到条目 → 链接无效
        let swapped = token.replace(&link_id, "dl_ffffffffffffffff");
        assert_ne!(
            parse_download_token(&swapped).unwrap().token_hash,
            token_hash
        );
        // 任一段篡改/截断/换前缀/多为一段都必须拒绝
        for bad in [
            token.replacen("sbdl.", "sbdl2.", 1),
            token.replace(&link_id, "dl_zzzzzzzzzzzzzzzz"),
            token.replace(&link_id, "dl_1234"),
            format!("{token}.extra"),
            token[..token.len() - 1].to_string(),
            format!("sbdl.0.{link_id}.{}", "A".repeat(43)),
            format!("sbdl.-1.{link_id}.{}", "A".repeat(43)),
            String::new(),
        ] {
            assert!(
                parse_download_token(&bad).is_none(),
                "畸形令牌必须被拒绝: {bad}"
            );
        }
    }

    #[test]
    fn token_hash_is_deterministic_and_distinct_per_generation() {
        let (_, token_a, hash_a) = generate_download_token(1);
        let (_, token_b, _) = generate_download_token(1);
        assert_ne!(token_a, token_b, "随机 secret 每次生成必须不同");
        let parsed_a = parse_download_token(&token_a).unwrap();
        assert_eq!(parsed_a.token_hash, hash_a);
        assert_eq!(
            sha256_hex(token_a.as_bytes()),
            hash_a,
            "服务端校验哈希必须与签发时同源"
        );
        assert!(constant_time_eq(
            hash_a.as_bytes(),
            parsed_a.token_hash.as_bytes()
        ));
        let mut tampered = parsed_a.clone();
        // 确定性翻转首个十六进制位：旧写法 `hash_a.replace('0', "1")` 在哈希恰好
        // 不含 '0' 时返回原串（约 1.6% 概率随随机 token 偶发失败），不是时间比较缺陷。
        let mut flipped: Vec<char> = hash_a.chars().collect();
        flipped[0] = if flipped[0] == '0' { '1' } else { '0' };
        tampered.token_hash = flipped.into_iter().collect();
        assert_ne!(tampered.token_hash, hash_a);
        assert!(!constant_time_eq(
            hash_a.as_bytes(),
            tampered.token_hash.as_bytes()
        ));
    }

    #[test]
    fn share_status_precedence_is_stable() {
        let now = 1_000_000;
        let mut link = sample_link(now);
        assert_eq!(share_status(&link, now + 1, true), "active");
        assert_eq!(share_status(&link, now + 1, false), "taskUnavailable");
        link.download_count = 1;
        assert_eq!(share_status(&link, now + 1, true), "exhausted");
        link.max_downloads = 0;
        assert_eq!(share_status(&link, now + 1, true), "active");
        assert_eq!(share_status(&link, link.expires_at, true), "expired");
        link.revoked_at = Some(now + 5);
        assert_eq!(share_status(&link, now + 1, true), "revoked");
    }

    #[test]
    fn extra_roundtrip_preserves_other_keys_and_skips_broken_entries() {
        let base = Some(
            serde_json::json!({
                "tourSeenVersion": "3",
                "exportTemplates": [{ "id": "et_1" }]
            })
            .to_string(),
        );
        let link = sample_link(10);
        let with = extra_with_download_shares(base.as_deref(), std::slice::from_ref(&link))
            .unwrap()
            .unwrap();
        let obj = crate::service::sys_user_pref_service::extra_object(Some(&with));
        assert_eq!(
            obj.get("tourSeenVersion").and_then(|v| v.as_str()),
            Some("3")
        );
        assert!(obj.contains_key("exportTemplates"));
        let parsed = extra_download_shares(Some(&with));
        assert_eq!(parsed, vec![link.clone()]);
        // 脏数组里一条损坏条目只跳过自身
        let dirty = serde_json::json!({ "downloadShares": [link, { "id": "broken" }] }).to_string();
        assert_eq!(extra_download_shares(Some(&dirty)).len(), 1);
        // 空列表移除键且保留其它键
        let without = extra_with_download_shares(Some(&with), &[])
            .unwrap()
            .unwrap();
        let obj2 = crate::service::sys_user_pref_service::extra_object(Some(&without));
        assert!(!obj2.contains_key(EXTRA_DOWNLOAD_SHARES_KEY));
        assert!(obj2.contains_key("exportTemplates"));
    }

    #[test]
    fn create_dto_bounds() {
        let base = CreateDownloadShareDto {
            task_id: 1,
            expire_minutes: None,
            max_downloads: None,
        };
        assert_eq!(
            validate_create_dto(&base).unwrap(),
            (DOWNLOAD_SHARE_DEFAULT_EXPIRE_MINUTES, 0)
        );
        assert!(
            validate_create_dto(&CreateDownloadShareDto {
                task_id: 0,
                ..base.clone()
            })
            .is_err()
        );
        assert!(
            validate_create_dto(&CreateDownloadShareDto {
                expire_minutes: Some(DOWNLOAD_SHARE_MIN_EXPIRE_MINUTES - 1),
                ..base.clone()
            })
            .is_err()
        );
        assert!(
            validate_create_dto(&CreateDownloadShareDto {
                expire_minutes: Some(DOWNLOAD_SHARE_MAX_EXPIRE_MINUTES + 1),
                ..base.clone()
            })
            .is_err()
        );
        assert!(
            validate_create_dto(&CreateDownloadShareDto {
                max_downloads: Some(-1),
                ..base.clone()
            })
            .is_err()
        );
        assert!(
            validate_create_dto(&CreateDownloadShareDto {
                max_downloads: Some(DOWNLOAD_SHARE_MAX_DOWNLOAD_LIMIT + 1),
                ..base.clone()
            })
            .is_err()
        );
        assert_eq!(
            validate_create_dto(&CreateDownloadShareDto {
                max_downloads: Some(DOWNLOAD_SHARE_MAX_DOWNLOAD_LIMIT),
                expire_minutes: Some(DOWNLOAD_SHARE_MIN_EXPIRE_MINUTES),
                ..base
            })
            .unwrap(),
            (
                DOWNLOAD_SHARE_MIN_EXPIRE_MINUTES,
                DOWNLOAD_SHARE_MAX_DOWNLOAD_LIMIT
            )
        );
    }
}
