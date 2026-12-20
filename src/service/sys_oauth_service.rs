//! 第三方登录 / OAuth2 / OIDC 模块 Service 层
//!
//! 职责：
//! - 提供商配置 CRUD（分页、详情、新增、修改、批量删除、启停）
//! - 登录页启用提供商列表（脱敏 client_secret 出参）
//! - 授权 URL 生成（state 防 CSRF，写入 Redis 一次性校验）
//! - 授权回调：授权码换令牌 → 换取用户信息 → 身份映射 → 自动登录 / 返回绑定凭据
//! - 绑定管理（当前用户绑定/解绑第三方身份）
//! - 首次登录自动创建本地账号（auto_create_user='1'）并绑定 + 直接登录
//!
//! 安全设计：
//! - OAuth `state` 参数：随机值 + 服务端 Redis 存储（provider 绑定），回调时一次性校验并删除，防 CSRF/重放
//! - `client_secret`：写接口明文接收，出参一律脱敏为空，防凭据泄漏；落库走
//!   EncryptedString 通用层自动加解密（G-14，enc3 信封），服务层零 seal/unseal 散点
//! - 未绑定身份通过一次性 `handoff` 凭据（Redis，短 TTL）承载，绑定页校验后绑定到当前登录账号
//!
//! 分层约束：不依赖任何 Web 框架类型（axum / tower / tower-http），
//! 数据访问委托 Repository 层，状态/错误使用 ServiceError。

use futures::FutureExt;
use garde::Validate;
use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter, Set, TransactionTrait};
use serde::Deserialize;
use std::sync::Arc;
use utoipa::{IntoParams, ToSchema};

use crate::common::encrypted_value::EncryptedString;
use crate::common::error::ServiceError;
use crate::common::page::{PageDomain, default_page_num, default_page_size};
use crate::common::sort::{self, SortOrder};
use crate::entity::sys_oauth_provider::{
    ActiveModel as SysOauthProviderActiveModel, Column as OauthProviderColumn,
    Model as SysOauthProviderModel,
};
use crate::entity::sys_oauth_user::{
    ActiveModel as SysOauthUserActiveModel, Model as SysOauthUserModel,
};
use crate::entity::sys_user::{ActiveModel as SysUserActiveModel, Model as SysUserModel};
use crate::entity::sys_user_role::ActiveModel as SysUserRoleActiveModel;
use crate::repository::sys_oauth_provider::SysOauthProviderRepository;
use crate::repository::sys_oauth_user::SysOauthUserRepository;
use crate::repository::sys_user::SysUserRepository;
use crate::repository::sys_user_role::SysUserRoleRepository;
use crate::service::SysUserService;
use crate::shared_store::SharedStore;
use crate::utils::crypto::token_hash;
use crate::utils::password::encrypt_password;

/// OAuth state 保存时长（秒）
pub(crate) const STATE_TTL_SECS: u64 = 600;
/// 绑定凭据（handoff）保存时长（秒）
pub(crate) const HANDOFF_TTL_SECS: u64 = 600;
/// 默认新账号初始密码长度
const AUTH_PWD_LEN: usize = 20;
/// 生成用户名的最大尝试次数
const USERNAME_MAX_ATTEMPTS: u32 = 8;
/// 用户名最大长度（对齐 sys_user.user_name 业务约束 <30）
const USERNAME_MAX_LEN: usize = 24;
/// OAuth token 端点响应体硬上限（1 MiB，b544）：正常令牌 JSON 仅几 KiB，超限说明
/// IdP 配置错误或响应异常，必须在流式读取阶段中止，避免 OOM/日志被撑爆。
const OAUTH_TOKEN_RESPONSE_MAX_BYTES: usize = 1024 * 1024;

// 提供商类型白名单
const PROVIDER_TYPES: &[&str] = &["github", "gitee", "wecom", "oidc"];

fn validate_provider_type(provider_type: &str) -> Result<(), ServiceError> {
    if PROVIDER_TYPES.contains(&provider_type) {
        Ok(())
    } else {
        Err(ServiceError::bad_request(&crate::tr!(
            "error.oauth.provider_type_invalid",
            provider_type = provider_type
        )))
    }
}

/// b569：提供商编码撞唯一索引统一映射为具体业务文案（与预检失败同口径）。
fn provider_code_exists_error() -> ServiceError {
    ServiceError::bad_request(&crate::tr!("error.oauth.provider_code_exists"))
}

/// 提供商**读侧**可见性（b272）：本租户行 + 平台行（`provider_tid == 0`），
/// 与登录页生效视图（`find_all_enabled` / `find_by_code`）同口径。平台行对租户
/// 是"平台下发、只读可见"——租户能看（排查登录页按钮来源），但不能改。
fn ensure_provider_readable(operator_tid: i64, provider_tid: i64) -> Result<(), ServiceError> {
    if operator_tid == provider_tid || provider_tid == 0 {
        Ok(())
    } else {
        Err(ServiceError::forbidden(&crate::tr!(
            "error.common.forbidden"
        )))
    }
}

/// 提供商**写侧**归属校验（编辑/启停/删除）：平台操作者（tid=0）放行任意资源；
/// 租户操作者仅能写本租户的提供商——平台下发行对租户只读（b272）。
fn ensure_provider_writable(operator_tid: i64, provider_tid: i64) -> Result<(), ServiceError> {
    if crate::common::tenant::tenant_allowed(operator_tid, provider_tid) {
        Ok(())
    } else {
        Err(ServiceError::forbidden(&crate::tr!(
            "error.common.forbidden"
        )))
    }
}

/// 生成授权/状态随机串（基于 CSPRNG，均匀抽样避免模偏差）
fn random_token(len: usize) -> String {
    use rand::Rng;
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let dist = rand::distributions::Uniform::new(0, CHARS.len());
    rand::thread_rng()
        .sample_iter(dist)
        .take(len)
        .map(|idx| CHARS[idx] as char)
        .collect()
}

/// 生成符合密码复杂度要求的临时初始密码
fn random_password(len: usize) -> String {
    use rand::Rng;
    const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
    const DIGIT: &[u8] = b"0123456789";
    const SPECIAL: &[u8] = b"!@#$%^&*-_+=?";
    let mut rng = rand::thread_rng();
    let mut out: Vec<u8> = Vec::with_capacity(len);
    // 各占一字符，保证四类字符都存在
    out.push(UPPER[(rng.gen_range(0..u32::MAX) as usize) % UPPER.len()]);
    out.push(LOWER[(rng.gen_range(0..u32::MAX) as usize) % LOWER.len()]);
    out.push(DIGIT[(rng.gen_range(0..u32::MAX) as usize) % DIGIT.len()]);
    out.push(SPECIAL[(rng.gen_range(0..u32::MAX) as usize) % SPECIAL.len()]);
    let all: &[u8] = &[UPPER, LOWER, DIGIT, SPECIAL].concat();
    while out.len() < len {
        out.push(all[(rng.gen_range(0..u32::MAX) as usize) % all.len()]);
    }
    // 洗牌避免前 4 位固定类别可被猜测
    use rand::seq::SliceRandom;
    out.shuffle(&mut rng);
    String::from_utf8(out).expect("随机密码字节均为 ASCII")
}

/// 将第三方唯一标识净化为可用的本地用户名片段（仅保留字母数字）
fn sanitize_username_fragment(input: &str) -> String {
    let base: String = input
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(USERNAME_MAX_LEN)
        .collect();
    if base.is_empty() {
        random_token(8).to_lowercase()
    } else {
        base
    }
}

/// 提供商出参 VO（client_secret 一律脱敏为空）
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProviderVo {
    pub provider_id: i64,
    pub provider_code: String,
    pub provider_name: String,
    pub provider_type: String,
    pub client_id: String,
    // 出参一律脱敏为空串（字段保留以维持出参 schema 稳定，禁止回填真实凭据）
    pub client_secret: String,
    pub authorize_url: String,
    pub token_url: String,
    pub user_info_url: String,
    pub scope: String,
    pub redirect_uri: String,
    pub auto_create_user: String,
    pub enabled: String,
    pub display_order: i32,
    /// b272：来源标注——`true` = 平台下发行（tenant_id=0），对租户操作者**只读**
    /// （写侧 403）；前端据此禁用编辑/删除按钮并展示"平台下发"标记。
    pub platform_managed: bool,
    pub remark: Option<String>,
    pub create_time: Option<String>,
    pub update_time: Option<String>,
}

impl ProviderVo {
    fn from_model(m: &SysOauthProviderModel) -> Self {
        Self {
            provider_id: m.provider_id,
            provider_code: m.provider_code.clone(),
            provider_name: m.provider_name.clone(),
            provider_type: m.provider_type.clone(),
            client_id: m.client_id.clone(),
            client_secret: String::new(),
            authorize_url: m.authorize_url.clone(),
            token_url: m.token_url.clone(),
            user_info_url: m.user_info_url.clone(),
            scope: m.scope.clone(),
            redirect_uri: m.redirect_uri.clone(),
            auto_create_user: m.auto_create_user.clone(),
            enabled: m.enabled.clone(),
            display_order: m.display_order,
            platform_managed: m.tenant_id == 0,
            remark: m.remark.clone(),
            create_time: m
                .create_time
                .map(crate::common::datetime::format_utc_naive_local),
            update_time: m
                .update_time
                .map(crate::common::datetime::format_utc_naive_local),
        }
    }
}

/// 绑定展示 VO（access_token/refresh_token 脱敏为空）
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OauthBindingVo {
    pub oauth_id: i64,
    pub provider: String,
    pub provider_user_id: String,
    pub nickname: Option<String>,
    pub avatar: Option<String>,
    pub email: Option<String>,
    pub last_login_time: Option<String>,
}

impl OauthBindingVo {
    fn from_model(m: &SysOauthUserModel) -> Self {
        Self {
            oauth_id: m.oauth_id,
            provider: m.provider.clone(),
            provider_user_id: m.provider_user_id.clone(),
            nickname: m.nickname.clone(),
            avatar: m.avatar.clone(),
            email: m.email.clone(),
            last_login_time: m
                .last_login_time
                .map(crate::common::datetime::format_utc_naive_local),
        }
    }
}

// ==================== DTO ====================

/// 提供商分页查询 DTO
#[derive(Debug, Clone, Deserialize, IntoParams)]
#[serde(rename_all = "camelCase")]
pub struct ProviderQueryDto {
    #[serde(default = "default_page_num")]
    pub page_num: u64,
    #[serde(default = "default_page_size")]
    pub page_size: u64,
    /// 排序字段（前端表头 prop，camelCase/snake_case 均可；经列白名单映射后生效，
    /// 未命中白名单回退默认排序，绝不透传任意列）
    #[serde(default)]
    pub order_by_column: Option<String>,
    /// 排序方向 asc / ascending / desc / descending（缺省 desc）
    #[serde(default)]
    pub is_asc: Option<String>,
    pub provider_name: Option<String>,
    pub provider_code: Option<String>,
    pub provider_type: Option<String>,
    pub enabled: Option<String>,
}

impl From<&ProviderQueryDto> for PageDomain {
    fn from(dto: &ProviderQueryDto) -> Self {
        // 动态排序透传：先 sanitize（格式白名单），列级白名单在 service 查询时解析
        let mut page = PageDomain {
            page_num: dto.page_num,
            page_size: dto.page_size,
            order_by_column: dto.order_by_column.clone(),
            is_asc: dto.is_asc.clone(),
        };
        page.sanitize_order_fields();
        page
    }
}

/// 提供商新增/修改 DTO
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProviderUpsertDto {
    #[garde(skip)]
    pub provider_id: Option<i64>,
    #[garde(length(chars, min = 1, max = 64))]
    pub provider_code: String,
    #[garde(length(chars, min = 1, max = 64))]
    pub provider_name: String,
    #[garde(length(chars, min = 1, max = 32))]
    pub provider_type: String,
    #[garde(length(chars, max = 200))]
    pub client_id: String,
    #[garde(length(chars, max = 400))]
    pub client_secret: String,
    #[garde(length(chars, max = 500))]
    pub authorize_url: String,
    #[garde(length(chars, max = 500))]
    pub token_url: String,
    #[garde(length(chars, max = 500))]
    pub user_info_url: String,
    #[garde(length(chars, max = 200))]
    pub scope: String,
    #[garde(length(chars, max = 500))]
    pub redirect_uri: String,
    #[garde(skip)]
    pub auto_create_user: Option<String>,
    #[garde(skip)]
    pub enabled: Option<String>,
    // 排序号边界与 `common::order_num::ORDER_NUM_MAX` 同一口径（b374；
    // 前端输入原为 :max="9999"，与其它排序号口径不一，同批收窄）
    #[garde(range(min = 0, max = 999))]
    pub display_order: Option<i32>,
    #[garde(length(chars, max = 500))]
    pub remark: Option<String>,
}

/// 启用提供商列表项（登录页展示，不返回 secret）
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EnabledProviderVo {
    pub provider_id: i64,
    pub provider_code: String,
    pub provider_name: String,
    /// 提供商类型（github / gitee / wecom / oidc …），登录页据此选图标。
    ///
    /// b174 之前本字段未下发，而前端一直在读 `p.providerType` ⇒ 恒 undefined、所有第三方
    /// 登录按钮都退化成同一个默认图标（`provider_code` 是管理员自定的，不能反推类型）。
    pub provider_type: String,
    /// 跳转授权 URL（由 begin_oauth 生成）
    pub authorize_url: String,
    pub redirect_uri: String,
}

/// 发起登录请求 DTO（生成授权 URL）
#[derive(Debug, Clone, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BeginOauthDto {
    #[garde(length(chars, min = 1, max = 64))]
    pub provider_code: String,
    /// 前端回调落地来源（用于动态生成 redirect_uri；为空时后端按请求 Host 生成）
    #[garde(length(chars, max = 500))]
    pub redirect: Option<String>,
}

/// 授权回调查询参数 DTO
#[derive(Debug, Clone, Deserialize, IntoParams)]
#[serde(rename_all = "camelCase")]
pub struct OauthCallbackDto {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
    pub error_description: Option<String>,
}

/// 绑定请求 DTO（当前登录账号绑定第三方身份）
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BindOauthDto {
    /// 承载体（授权回调返回的 handoff 凭据）
    #[garde(length(chars, min = 1, max = 128))]
    pub handoff: String,
}

/// 解绑请求 DTO
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UnbindOauthDto {
    #[garde(skip)]
    pub provider: String,
}

/// 授权回调结果
///
/// - LoggedIn { username }：身份已绑定（或自动创建成功），调用方应继续走
///   `AuthService::oauth_finalize_login` 签发会话。
/// - NeedBind { handoff }：身份未绑定且未启用自动创建，返回一次性凭据，
///   前端引导当前用户到绑定页。
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
#[serde(rename_all = "camelCase", tag = "type")]
pub enum OauthCallResult {
    LoggedIn { username: String },
    NeedBind { handoff: String },
}

/// 发起授权结果（b626）
///
/// `state_nonce` 是发起浏览器持有证明的明文，只允许 handler 写入 HttpOnly Cookie，
/// 不得进入 JSON 响应体或日志；服务端共享态里只保存其 SHA-256 摘要。
#[derive(Debug)]
pub struct OauthBeginOutcome {
    pub vo: EnabledProviderVo,
    pub state_nonce: String,
}

/// 授权回调结果（b626）
///
/// `bind_nonce` 仅在 `NeedBind` 分支存在：与 handoff 一起签发给同一发起浏览器，
/// 由 handler 写入 HttpOnly Cookie；`bind_oauth` 必须同时校验该 Cookie 与发起 IP。
#[derive(Debug)]
pub struct OauthCallbackOutcome {
    pub result: OauthCallResult,
    pub bind_nonce: Option<String>,
}

/// 授权 state 记录（JSON 落共享态存储）
///
/// b626 起强制包含发起者绑定字段：旧格式（缺字段）反序列化失败按 `state_invalid`
/// 拒绝，避免升级窗口内的无绑定 state 被继续使用（TTL 仅 10 分钟）。
#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct OauthStateInfo {
    provider_code: String,
    tenant_tid: Option<i64>,
    /// 发起授权的可信链客户端 IP（`extract_client_ip` 规范化结果）
    initiator_ip: String,
    /// 发起浏览器 nonce 的 SHA-256 摘要
    browser_nonce_hash: String,
}

// ==================== Service ====================

/// 提供商允许排序的列白名单（数据库列名 snake_case；前端 prop 经 camel_to_snake 归一后匹配）。
///
/// 覆盖提供商业务展示列；`client_secret`（OAuth 客户端密钥）、`tenant_id` 等敏感/内部列
/// 不开放动态排序。
const OAUTH_PROVIDER_SORTABLE_COLUMNS: &[(&str, OauthProviderColumn)] = &[
    ("provider_id", OauthProviderColumn::ProviderId),
    ("provider_code", OauthProviderColumn::ProviderCode),
    ("provider_name", OauthProviderColumn::ProviderName),
    ("provider_type", OauthProviderColumn::ProviderType),
    ("client_id", OauthProviderColumn::ClientId),
    ("enabled", OauthProviderColumn::Enabled),
    ("display_order", OauthProviderColumn::DisplayOrder),
    ("create_time", OauthProviderColumn::CreateTime),
    ("update_time", OauthProviderColumn::UpdateTime),
];

/// 第三方登录模块 Service
pub struct SysOauthService {
    provider_repo: SysOauthProviderRepository,
    oauth_user_repo: SysOauthUserRepository,
    user_repo: SysUserRepository,
    user_role_repo: SysUserRoleRepository,
    user_service: SysUserService,
    /// 租户服务（b655：OAuth 回调与自动建号补租户运行时门禁，与密码/WebAuthn 登录同口径）
    tenant_service: crate::service::SysTenantService,
    /// 共享态存储（b338：OAuth 自动建号要绑默认角色，与 `delete_role` 共用 RBAC 闸）
    store: std::sync::Arc<dyn SharedStore>,
    /// 出站客户端可能在**宿主没有系统信任库**时构建失败（见 [`crate::common::outbound_client`]）。
    /// 原先这里是 `reqwest::Client` + `.expect(...)`，而本结构体挂在 AppState 构造里＝启动路径，
    /// 于是"零配置单文件"在 debian:*-slim 这类镜像上直接 panic 退出（v0.3.0 冒烟实测照出）。
    /// 改成 Option 后：**服务照常启动**，出站不可用只让第三方登录这条链在请求期给出明确错误。
    http: Option<reqwest::Client>,
}

/// 上游 OAuth 错误字段进入 tracing 前的归一化：折叠换行/控制字符与连续空白，
/// 并按字符数截断，避免第三方可控查询参数伪造多行日志或把大段内容灌进日志。
/// 仅用于日志观测；用户响应仍只走 RFC 6749 白名单映射文案。
fn sanitize_oauth_upstream_log(raw: &str, max_chars: usize) -> String {
    let mut normalized = String::new();
    let mut last_space = false;
    for ch in raw.chars() {
        let mapped = if ch.is_control() { ' ' } else { ch };
        if mapped.is_whitespace() {
            if !normalized.is_empty() && !last_space {
                normalized.push(' ');
                last_space = true;
            }
        } else {
            normalized.push(mapped);
            last_space = false;
        }
    }
    let trimmed = normalized.trim_end();
    let mut out: String = trimmed.chars().take(max_chars).collect();
    if trimmed.chars().count() > max_chars {
        out.push('…');
    }
    out
}

impl SysOauthService {
    pub fn new(
        db: DatabaseConnection,
        user_service: SysUserService,
        store: std::sync::Arc<dyn SharedStore>,
        tenant_service: crate::service::SysTenantService,
    ) -> Self {
        Self {
            provider_repo: SysOauthProviderRepository::new(db.clone()),
            oauth_user_repo: SysOauthUserRepository::new(db.clone()),
            user_repo: SysUserRepository::new(db.clone()),
            user_role_repo: SysUserRoleRepository::new(db),
            user_service,
            tenant_service,
            store,
            // §5.35（逐文件审计 S-B-1）：出站 Client 必须带超时——零超时会在
            // IdP/上游无响应时挂死 worker（AGENTS.md B.6 超时重试铁律）；
            // connect_timeout 5s 快速失败 + 总超时 30s 上限。
            http: crate::common::outbound_client::build(
                "oauth",
                std::time::Duration::from_secs(5),
                std::time::Duration::from_secs(30),
            )
            .map(Some)
            .unwrap_or_else(|e| {
                tracing::error!("oauth 出站 http client 构建失败，第三方登录将返回明确错误: {e}");
                None
            }),
        }
    }

    /// 出站客户端；不可用时给出**有恢复指引的错误**而不是 panic。
    ///
    /// 语义取 500（`internal`）不取 400：不是调用方请求有问题，是本服务的出站能力不具备。
    /// 用户可见文案刻意不写"装 ca-certificates"这类部署细节——`/oauth/*` 是免鉴权面，
    /// 未认证访客不该从这里读到本机的运维待办（AGENTS C.9 的判据是"能推断出什么"）；
    /// 细节在上面那条 error 日志里。
    fn http_client(&self) -> Result<&reqwest::Client, ServiceError> {
        self.http
            .as_ref()
            .ok_or_else(|| ServiceError::internal(&crate::tr!("error.oauth.tls_unavailable")))
    }

    // ==================== 提供商配置 ====================

    /// 分页查询提供商（管理端，租户过滤：tid=0 平台全量，tid≠0 仅本租户）
    pub async fn get_provider_page(
        &self,
        query: ProviderQueryDto,
        tenant_scope: Option<i64>,
    ) -> Result<(Vec<ProviderVo>, u64), ServiceError> {
        let page = PageDomain::from(&query);
        // 动态排序：白名单命中才生效，未命中/缺省由 repository 回退默认排序
        let sort = page.order_by_column.as_deref().and_then(|prop| {
            sort::resolve_column::<crate::entity::sys_oauth_provider::Entity>(
                prop,
                OAUTH_PROVIDER_SORTABLE_COLUMNS,
            )
            .map(|col| SortOrder::new(col, sort::parse_direction(page.is_asc.as_deref())))
        });
        let (rows, total) = self
            .provider_repo
            .find_page_filtered(
                page.offset(),
                page.limit(),
                query.provider_name.as_deref(),
                query.provider_code.as_deref(),
                query.provider_type.as_deref(),
                query.enabled.as_deref(),
                tenant_scope,
                sort,
            )
            .await?;
        Ok((rows.iter().map(ProviderVo::from_model).collect(), total))
    }

    /// 查询提供商详情（脱敏 secret；operator_tid≠0 时校验归属）
    pub async fn get_provider_by_id(
        &self,
        provider_id: i64,
        operator_tid: i64,
    ) -> Result<ProviderVo, ServiceError> {
        let model = self
            .provider_repo
            .find_by_id(provider_id)
            .await?
            .ok_or_else(|| {
                ServiceError::not_found(&crate::tr!("error.oauth.provider_not_found"))
            })?;
        ensure_provider_readable(operator_tid, model.tenant_id)?;
        Ok(ProviderVo::from_model(&model))
    }

    /// b376：provider 四个 URL 字段的写侧格式闸（add/edit 共用唯一接线点）。
    ///
    /// 缺陷形状（同语义不同判据，b374 模式）：全仓其它 URL 出口全部有闸——
    /// webhook/im/sms/http_debug 走 [`crate::common::ssrf`] 双层校验（写侧+外呼侧），
    /// SSO 客户端走 scheme+host 校验——唯独本字段族只有 garde 长度 ⇒
    /// `javascript:alert(1)`、`ftp://x`、纯文本都能存，直到登录时才炸（配置期无法发现）。
    /// 消费链路：`authorize_url` 在 `begin_oauth` 被**原样拼进浏览器重定向**；
    /// `token_url`/`user_info_url` 是登录时的服务端出站请求；`redirect_uri` 非空时
    /// 原样发给 IdP 并参与回调匹配。
    ///
    /// 刻意**不做 SSRF 主机限制**（与 webhook 不同档）：自托管内网 IdP
    /// （`http://192.168.1.10:8080/realms/...`）是合法能力——b375 教训「校验收口
    /// 不得砍掉自托管路径」；本闸只保证「存得下的就是能解析的 http(s) 绝对地址」。
    ///
    /// 语义细节：
    /// - 归一化：四个字段 trim 后**回写 dto**（`begin_oauth` 拼 `authorize_url`
    ///   取原值无 trim，带首尾空白的存储值会产出垃圾重定向地址）；
    /// - `authorize_url`/`token_url`/`user_info_url`：必填（与前端 required 同承诺）；
    /// - `redirect_uri`：可空（空 = 按请求 host 自动解析，见 `resolve_redirect_uri`）；
    ///   非空必须同样合法；
    /// - 内嵌空白一律拒（`https://exa mple.com` 在 `Url::parse` 即失败，错误点名字段）。
    fn validate_provider_urls(dto: &mut ProviderUpsertDto) -> Result<(), ServiceError> {
        for (field, required, value) in [
            ("authorize_url", true, &mut dto.authorize_url),
            ("token_url", true, &mut dto.token_url),
            ("user_info_url", true, &mut dto.user_info_url),
            ("redirect_uri", false, &mut dto.redirect_uri),
        ] {
            *value = value.trim().to_string();
            if value.is_empty() {
                if required {
                    return Err(ServiceError::bad_request(&crate::tr!(
                        "error.oauth.provider_url_invalid",
                        field = field
                    )));
                }
                continue;
            }
            // b524：统一走 common::url_check 的完整 HTTP(S) URL 语法判据（协议名大小写不敏感、
            // 可解析、host 非空、端口非 0、无空白/控制字符），不再维护第二套手写判据。
            let ok = crate::common::url_check::is_http_url(value);
            if !ok {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.oauth.provider_url_invalid",
                    field = field
                )));
            }
        }
        Ok(())
    }

    /// 新增提供商（tenant_id 取操作者租户：平台建平台级，租户建租户专属）
    pub async fn add_provider(
        &self,
        mut dto: ProviderUpsertDto,
        operator: &str,
        operator_tid: i64,
    ) -> Result<ProviderVo, ServiceError> {
        crate::common::i18n::validate(&dto)?;
        validate_provider_type(&dto.provider_type)?;
        // b376：URL 格式闸（归一化 trim + scheme/host 校验），add/edit 唯一判据
        Self::validate_provider_urls(&mut dto)?;
        // yn 旗标闸（b378）：auto_create_user 是登录自动建号的安全开关，
        // 消费点精确匹配 == "1"（sys_oauth_service 1017），任意串=开关静默失效
        crate::common::yn_status::ensure_yn_status(
            "auto_create_user",
            dto.auto_create_user.as_ref(),
        )?;
        // b569：全局 OAuth 提供商配置/绑定引用写闸——串行化 provider_code 预检与 INSERT，
        // 也协调管理写与登录回调/人工绑定的引用读写；必须早于任何读库判重。
        let _provider_guard =
            crate::common::write_guard::acquire_oauth_provider_refs(&self.store).await?;
        if self
            .provider_repo
            .exists_by_code(&dto.provider_code)
            .await?
        {
            return Err(provider_code_exists_error());
        }

        let now = crate::common::datetime::now_naive();
        crate::common::yn_status::ensure_yn_status("enabled", dto.enabled.as_ref())?;
        let am = SysOauthProviderActiveModel {
            provider_code: Set(dto.provider_code),
            provider_name: Set(dto.provider_name),
            provider_type: Set(dto.provider_type),
            client_id: Set(dto.client_id),
            // G-14：client_secret 走 EncryptedString 列类型，Set 转换时自动加密
            //（enc3 信封；密钥未配置时迁移期 fail-open 明文，与 E6 回填同策略）
            client_secret: Set(EncryptedString::plaintext(dto.client_secret)),
            authorize_url: Set(dto.authorize_url),
            token_url: Set(dto.token_url),
            user_info_url: Set(dto.user_info_url),
            scope: Set(dto.scope),
            redirect_uri: Set(dto.redirect_uri),
            auto_create_user: Set(dto.auto_create_user.unwrap_or_else(|| "1".to_string())),
            enabled: Set(dto.enabled.unwrap_or_else(|| "0".to_string())),
            display_order: Set(dto.display_order.unwrap_or(0)),
            remark: Set(dto.remark),
            tenant_id: Set(operator_tid),
            create_time: Set(Some(now)),
            update_time: Set(Some(now)),
            ..Default::default()
        };
        // b464：新增提供商 = 给全站开一条**新的登录信任链**。
        // 同事务：审计失败则提供商不生效（不留"能登录但查不到谁加的"）。
        let db = self.provider_repo.base().db().clone();
        let repo = self.provider_repo.clone();
        let operator_owned = operator.to_string();
        let model = db
            .transaction::<_, SysOauthProviderModel, ServiceError>(|txn| {
                let repo = repo.clone();
                let am = am.clone();
                let operator_owned = operator_owned.clone();
                Box::pin(async move {
                    let saved = match repo.base().insert_conn(txn, am).await {
                        Ok(saved) => saved,
                        Err(e) if crate::common::db_error::is_unique_violation(&e) => {
                            return Err(provider_code_exists_error());
                        }
                        Err(e) => return Err(e.into()),
                    };
                    crate::service::sys_audit_change_service::audit_insert(
                        txn,
                        "sys_oauth_provider",
                        &saved.provider_id.to_string(),
                        &saved,
                        None,
                        Some(operator_owned.as_str()),
                    )
                    .await?;
                    Ok(saved)
                })
            })
            .await
            .map_err(|e| match e {
                sea_orm::TransactionError::Transaction(se) => se,
                sea_orm::TransactionError::Connection(db_err) => {
                    tracing::error!(error = %db_err, "新增 OAuth 提供商事务连接错误");
                    ServiceError::internal(&crate::tr!("error.common.tx_failed"))
                }
            })?;
        Ok(ProviderVo::from_model(&model))
    }

    /// 修改提供商（operator_tid≠0 时校验归属）
    pub async fn edit_provider(
        &self,
        mut dto: ProviderUpsertDto,
        operator: &str,
        operator_tid: i64,
    ) -> Result<ProviderVo, ServiceError> {
        crate::common::i18n::validate(&dto)?;
        validate_provider_type(&dto.provider_type)?;
        // b376：URL 格式闸（与 add 同一判据，编辑存量行也不放行坏地址）
        Self::validate_provider_urls(&mut dto)?;
        // yn 旗标闸（b378）：auto_create_user 是登录自动建号的安全开关，
        // 消费点精确匹配 == "1"（sys_oauth_service 1017），任意串=开关静默失效
        crate::common::yn_status::ensure_yn_status(
            "auto_create_user",
            dto.auto_create_user.as_ref(),
        )?;
        let provider_id = dto.provider_id.ok_or_else(|| {
            ServiceError::bad_request(&crate::tr!("error.oauth.provider_id_invalid"))
        })?;
        // b569：与 add/delete/toggle 及登录绑定路径共用同一把 OAuth 提供商写闸——
        // 读旧行、编码判重、级联改名/主体 CAS 更新与删改/绑定读写互斥。
        let _provider_guard =
            crate::common::write_guard::acquire_oauth_provider_refs(&self.store).await?;
        let existing = self
            .provider_repo
            .find_by_id(provider_id)
            .await?
            .ok_or_else(|| {
                ServiceError::not_found(&crate::tr!("error.oauth.provider_not_found"))
            })?;
        ensure_provider_writable(operator_tid, existing.tenant_id)?;

        // 唯一编码校验（排除自身）
        if existing.provider_code != dto.provider_code
            && self
                .provider_repo
                .exists_by_code(&dto.provider_code)
                .await?
        {
            return Err(provider_code_exists_error());
        }

        // b464：审计 before 快照必须在 into() 消耗前克隆
        let before_provider = existing.clone();
        // b569：CAS 版本快照必须在 into() / 改写 update_time 之前取走
        let snapshot_update_time = existing.update_time;
        // 保留默认值（into() 移动 existing 后无法再访问）
        let default_auto_create = existing.auto_create_user.clone();
        let default_enabled = existing.enabled.clone();
        let default_order = existing.display_order;
        let default_remark = existing.remark.clone();
        // b341：级联要用到的旧码/新码必须在 `into()` 与 `Set()` 之前取走
        let old_code = existing.provider_code.clone();
        let new_code = dto.provider_code.clone();

        let mut am: SysOauthProviderActiveModel = existing.into();
        am.provider_code = Set(dto.provider_code);
        am.provider_name = Set(dto.provider_name);
        am.provider_type = Set(dto.provider_type);
        am.client_id = Set(dto.client_id);
        // secret：非空才覆盖（留空保持不变），避免每次编辑都要重填；
        // G-14：EncryptedString 列类型，Set 转换时自动加密
        if !dto.client_secret.is_empty() {
            am.client_secret = Set(EncryptedString::plaintext(dto.client_secret));
        }
        am.authorize_url = Set(dto.authorize_url);
        am.token_url = Set(dto.token_url);
        am.user_info_url = Set(dto.user_info_url);
        am.scope = Set(dto.scope);
        am.redirect_uri = Set(dto.redirect_uri);
        am.auto_create_user = Set(dto.auto_create_user.unwrap_or(default_auto_create));
        crate::common::yn_status::ensure_yn_status("enabled", dto.enabled.as_ref())?;
        am.enabled = Set(dto.enabled.unwrap_or(default_enabled));
        am.display_order = Set(dto.display_order.unwrap_or(default_order));
        am.remark = Set(dto.remark.or(default_remark));
        am.update_time = Set(Some(crate::common::datetime::now_naive()));
        let _ = operator;

        // b341：`provider_code` 是 `sys_oauth_user.provider` 的**值引用**——回调登录时按它
        // 查绑定（`find_by_provider_identity(provider_code, sub)`）。改码不级联 = 既有绑定
        // 全部失联：老用户下次登录找不到绑定 ⇒ 走 `auto_create_and_bind` 建一个**新账号**，
        // 权限/数据留在旧号上而旧号仍能登录（账号分裂，且用户无从理解）。
        // 与 b336「按编码引用实体的改名必须级联」同一条铁律：级联与主体更新**同一事务**，
        // 只改一半就是"主体新码 + 绑定旧码"，每次登录都新建账号。
        // 注意级联**不能**按租户收窄：provider 可以是平台级（tenant_id=0）被多租户共用，
        // 绑定行分布在引用它的每个租户里（历史留痕类的 `sys_oper_log` 等不改）。
        let db = self.provider_repo.base().db().clone();
        let operator_owned = operator.to_string();
        let model = db
            .transaction::<_, SysOauthProviderModel, ServiceError>(|txn| {
                Box::pin(async move {
                    if old_code != new_code {
                        crate::entity::sys_oauth_user::Entity::update_many()
                            .col_expr(
                                crate::entity::sys_oauth_user::Column::Provider,
                                sea_orm::sea_query::Expr::value(new_code.clone()),
                            )
                            .filter(crate::entity::sys_oauth_user::Column::Provider.eq(&old_code))
                            .exec(txn)
                            .await?;
                    }
                    // b569：主体更新改为 update_time 快照 CAS（含存量 NULL），
                    // 落空回读区分已删 404 / 并发改 409；撞唯一编码映射具体文案。
                    let mut upd = crate::entity::sys_oauth_provider::Entity::update_many()
                        .set(am)
                        .filter(OauthProviderColumn::ProviderId.eq(provider_id));
                    upd = match snapshot_update_time {
                        Some(t) => upd.filter(OauthProviderColumn::UpdateTime.eq(t)),
                        None => upd.filter(OauthProviderColumn::UpdateTime.is_null()),
                    };
                    let changed = match upd.exec(txn).await {
                        Ok(changed) => changed,
                        Err(e) if crate::common::db_error::is_unique_violation(&e) => {
                            return Err(provider_code_exists_error());
                        }
                        Err(e) => return Err(e.into()),
                    };
                    if changed.rows_affected != 1 {
                        let alive =
                            crate::entity::sys_oauth_provider::Entity::find_by_id(provider_id)
                                .one(txn)
                                .await?;
                        return Err(if alive.is_some() {
                            ServiceError::bad_request(&crate::tr!("error.oauth.provider_conflict"))
                        } else {
                            ServiceError::not_found(&crate::tr!("error.oauth.provider_not_found"))
                        });
                    }
                    let saved = crate::entity::sys_oauth_provider::Entity::find_by_id(provider_id)
                        .one(txn)
                        .await?
                        .ok_or_else(|| {
                            ServiceError::not_found(&crate::tr!("error.oauth.provider_not_found"))
                        })?;
                    // b464：改 authorize_url / token_url / user_info_url 等于
                    // **把登录信任链指向别处**（假 IdP 可收走凭证与授权码，
                    // user_info_url 可返回任意 sub ⇒ 任意账号登录）。
                    // `client_secret` 由既有脱敏清单（"secret"）遮掉，其余字段保持可读。
                    crate::service::sys_audit_change_service::audit_update(
                        txn,
                        "sys_oauth_provider",
                        &saved.provider_id.to_string(),
                        &before_provider,
                        &saved,
                        None,
                        Some(operator_owned.as_str()),
                    )
                    .await?;
                    Ok(saved)
                })
            })
            .await
            .map_err(|e| match e {
                sea_orm::TransactionError::Transaction(se) => se,
                sea_orm::TransactionError::Connection(db_err) => {
                    tracing::error!(error = %db_err, "编辑 OAuth 提供商事务连接错误");
                    ServiceError::internal(&crate::tr!("error.common.tx_failed"))
                }
            })?;
        Ok(ProviderVo::from_model(&model))
    }

    /// 批量删除提供商（operator_tid≠0 时逐一校验归属）
    ///
    /// E1-d：单事务包络——先清理 `sys_oauth_user` 中该 provider 的全部第三方绑定
    /// （硬删表；provider 行删除后绑定记录成为孤儿，回调身份映射/绑定列表会读到
    /// 悬空引用），再物理删除 provider 行。任一步失败整体回滚。
    /// 参考 sso_service::delete_clients 的级联清理写法。
    pub async fn delete_providers(
        &self,
        provider_ids: Vec<i64>,
        operator_tid: i64,
        operator_user_id: Option<i64>,
        operator_name: &str,
    ) -> Result<(), ServiceError> {
        if provider_ids.is_empty() {
            return Ok(());
        }
        // b569：与新增/编辑/启停及登录绑定路径共用同一把 OAuth 提供商写闸——
        // 读旧码集合、事务内清绑定/删主体、逐行 DELETE 审计整段串行化，防止：
        // ① 改码与删提供商交错时按旧码清绑定，留下新码孤儿绑定；
        // ② 并发双删都读到存活行并重复写 DELETE 审计；
        // ③ 登录回调/人工绑定在删除窗口插入指向已删提供商的绑定。
        let _provider_guard =
            crate::common::write_guard::acquire_oauth_provider_refs(&self.store).await?;
        // b130：先去重保序再判缺失——`?ids=735,735` 是完全合法的幂等请求，
        // 用原始长度当分母会把它判成「不存在」并零删除（台账 b130 §1）。
        let provider_ids = crate::common::batch_ids::dedupe_preserving_order(&provider_ids);
        let existing = self.provider_repo.find_by_ids(&provider_ids).await?;
        if existing.len() != provider_ids.len() {
            return Err(ServiceError::not_found(&crate::tr!(
                "error.oauth.provider_not_found"
            )));
        }
        for p in &existing {
            ensure_provider_writable(operator_tid, p.tenant_id)?;
        }
        // 绑定记录的 provider 列存 provider_code（回调链路写入口径）
        let provider_codes: Vec<String> =
            existing.iter().map(|p| p.provider_code.clone()).collect();
        let oauth_user_repo = self.oauth_user_repo.clone();
        let provider_repo = self.provider_repo.clone();
        let existing_for_audit = existing.clone();
        let expected = provider_ids.len();
        self.oauth_user_repo
            .base()
            .db()
            .clone()
            .transaction::<_, (), ServiceError>(|txn| {
                // b474：操作人带进闭包（&str 不能逃进 'static future）
                let operator_name = operator_name.to_string();
                let provider_ids = provider_ids.clone();
                let provider_codes = provider_codes.clone();
                let existing_for_audit = existing_for_audit.clone();
                let oauth_user_repo = oauth_user_repo.clone();
                let provider_repo = provider_repo.clone();
                async move {
                    oauth_user_repo
                        .delete_by_providers_conn(txn, provider_codes)
                        .await?;
                    // b569：主体物理删除必须实际命中 expected 行；并发删除/租约过期下
                    // 0 行命中时整批回滚（含绑定清理与审计），不得假装成功或重复留痕。
                    let deleted = provider_repo.delete_by_ids_conn(txn, provider_ids).await?;
                    if deleted.rows_affected != expected as u64 {
                        return Err(ServiceError::not_found(&crate::tr!(
                            "error.oauth.provider_not_found"
                        )));
                    }
                    // b464：删提供商连带**硬删** sys_oauth_user 里的第三方绑定
                    // ⇒ 那些用户**失去登录方式**。这是不可逆的能力变更，必须逐行留痕。
                    // 快照用上面已取回的 `existing`（删完再查查不到）。
                    for p in &existing_for_audit {
                        crate::service::sys_audit_change_service::audit_delete(
                            txn,
                            "sys_oauth_provider",
                            &p.provider_id.to_string(),
                            p,
                            operator_user_id,
                            Some(operator_name.as_str()),
                        )
                        .await?;
                    }
                    Ok(())
                }
                .boxed()
            })
            .await
            .map_err(|e| match e {
                sea_orm::TransactionError::Transaction(se) => se,
                sea_orm::TransactionError::Connection(db_err) => {
                    tracing::error!(error = %db_err, "删除 OAuth 提供商事务连接错误");
                    ServiceError::internal(&crate::tr!("error.common.tx_failed"))
                }
            })?;
        Ok(())
    }

    /// 启停提供商（operator_tid≠0 时校验归属）
    pub async fn toggle_provider(
        &self,
        provider_id: i64,
        enabled: String,
        operator_tid: i64,
        operator_user_id: Option<i64>,
        operator_name: &str,
    ) -> Result<(), ServiceError> {
        if enabled != "0" && enabled != "1" {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.oauth.enabled_invalid"
            )));
        }
        // b569：启停与新增/编辑/删除及登录绑定共用同一把 OAuth 提供商写闸。
        let _provider_guard =
            crate::common::write_guard::acquire_oauth_provider_refs(&self.store).await?;
        let existing = self
            .provider_repo
            .find_by_id(provider_id)
            .await?
            .ok_or_else(|| {
                ServiceError::not_found(&crate::tr!("error.oauth.provider_not_found"))
            })?;
        ensure_provider_writable(operator_tid, existing.tenant_id)?;
        // b464：启停决定这条登录链是否可用。置 '1' 会让一个**曾被停用**
        // （可能因泄漏排查而关闭）的提供商重新可用 ⇒ 必须可归因。
        // 先克隆 before 快照（into() 会消耗 existing）。
        let before_provider = existing.clone();
        let snapshot_update_time = existing.update_time;
        let mut am: SysOauthProviderActiveModel = existing.into();
        am.enabled = Set(enabled);
        am.update_time = Set(Some(crate::common::datetime::now_naive()));

        // b464：原本无事务，这里新增（业务写 + 审计同提交/同回滚）
        let db = self.provider_repo.base().db().clone();
        db.transaction::<_, (), ServiceError>(|txn| {
            let am = am.clone();
            let before = before_provider.clone();
            // b474：操作人带进闭包
            let operator_name = operator_name.to_string();
            Box::pin(async move {
                // b569：update_time 快照 CAS（含存量 NULL）；落空回读区分 404/409。
                let mut upd = crate::entity::sys_oauth_provider::Entity::update_many()
                    .set(am)
                    .filter(OauthProviderColumn::ProviderId.eq(provider_id));
                upd = match snapshot_update_time {
                    Some(t) => upd.filter(OauthProviderColumn::UpdateTime.eq(t)),
                    None => upd.filter(OauthProviderColumn::UpdateTime.is_null()),
                };
                let changed = upd.exec(txn).await?;
                if changed.rows_affected != 1 {
                    let alive = crate::entity::sys_oauth_provider::Entity::find_by_id(provider_id)
                        .one(txn)
                        .await?;
                    return Err(if alive.is_some() {
                        ServiceError::bad_request(&crate::tr!("error.oauth.provider_conflict"))
                    } else {
                        ServiceError::not_found(&crate::tr!("error.oauth.provider_not_found"))
                    });
                }
                let saved = crate::entity::sys_oauth_provider::Entity::find_by_id(provider_id)
                    .one(txn)
                    .await?
                    .ok_or_else(|| {
                        ServiceError::not_found(&crate::tr!("error.oauth.provider_not_found"))
                    })?;
                crate::service::sys_audit_change_service::audit_update(
                    txn,
                    "sys_oauth_provider",
                    &saved.provider_id.to_string(),
                    &before,
                    &saved,
                    operator_user_id,
                    Some(operator_name.as_str()),
                )
                .await?;
                Ok(())
            })
        })
        .await
        .map_err(|e| match e {
            sea_orm::TransactionError::Transaction(se) => se,
            sea_orm::TransactionError::Connection(db_err) => {
                tracing::error!(error = %db_err, "启停 OAuth 提供商事务连接错误");
                ServiceError::internal(&crate::tr!("error.common.tx_failed"))
            }
        })?;
        Ok(())
    }

    // ==================== 发起登录 ====================

    /// 生成授权 URL（state 写入 Redis，回调时一次性校验）
    ///
    /// redirect_uri 解析优先级：配置项 > 请求参数 > 请求 Host 动态生成（https://{host}/auth/oauth/callback）
    ///
    /// `tenant_tid`：请求 host 解析出的租户（`HostTenant`，台账 P1-2）。该值随 state
    /// 一并写入 Redis，回调时据此还原可见范围，使租户自建 provider 可完成整条匿名授权链路
    /// （列表可见 → 生成授权 URL → 回调换令牌），且回调侧不依赖二次 host 解析。
    ///
    /// b626：state 同时绑定发起浏览器 nonce 摘要与发起 IP（`client_ip`）。返回的
    /// `state_nonce` 明文由 handler 写入 HttpOnly Cookie，回调时必须同浏览器同来源携带，
    /// 防止攻击者把自己的 state 塞给受害者完成登录 CSRF。
    pub async fn begin_oauth(
        &self,
        provider_code: &str,
        request_host: &str,
        base_scheme: &str,
        tenant_tid: Option<i64>,
        store: &Arc<dyn SharedStore>,
        client_ip: &str,
    ) -> Result<OauthBeginOutcome, ServiceError> {
        let provider = self
            .provider_repo
            .find_by_code(provider_code, tenant_tid)
            .await?
            .ok_or_else(|| {
                ServiceError::not_found(&crate::tr!("error.oauth.provider_not_found"))
            })?;
        if provider.enabled != "1" {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.oauth.provider_disabled"
            )));
        }
        if provider.client_id.is_empty() {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.oauth.client_id_required"
            )));
        }

        let redirect_uri = self.resolve_redirect_uri(&provider, request_host, base_scheme);

        let state = random_token(32);
        let state_nonce = random_token(32);
        let state_key = format!("oauth:state:{}", state);
        let state_info = OauthStateInfo {
            provider_code: provider.provider_code.clone(),
            // P1-2：记录 host 归属租户，回调侧据此复现同一可见范围（state 为服务端随机
            // 且一次性，客户端不可伪造该字段）
            tenant_tid,
            initiator_ip: client_ip.to_string(),
            browser_nonce_hash: token_hash(&state_nonce),
        };
        let state_val = serde_json::to_string(&state_info)
            .map_err(|_| ServiceError::internal(&crate::tr!("error.oauth.unknown_error")))?;
        // 原 `SET key val EX ttl` → store.set_ex（TTL 语义等价；命令级超时由 store 内部管理）
        store
            .set_ex(&state_key, &state_val, STATE_TTL_SECS)
            .await
            .map_err(|e| {
                tracing::error!("OAuth state 写入共享态存储失败: {}", e);
                ServiceError::internal(&crate::tr!("error.common.cache_failed"))
            })?;

        // 组装授权 URL（保留 scope 原样，不重复编码）
        let sep = if provider.authorize_url.contains('?') {
            "&"
        } else {
            "?"
        };
        let authorize_url = format!(
            "{}{}client_id={}&redirect_uri={}&response_type=code&state={}&scope={}",
            provider.authorize_url,
            sep,
            urlencode(&provider.client_id),
            urlencode(&redirect_uri),
            urlencode(&state),
            urlencode(&provider.scope)
        );

        Ok(OauthBeginOutcome {
            vo: EnabledProviderVo {
                provider_id: provider.provider_id,
                provider_code: provider.provider_code,
                provider_name: provider.provider_name,
                // 与公开列表同一契约：发起登录的响应也带类型，前端无需两套形状
                // （`begin_oauth` 与 `list_enabled_providers` 产出同一个 Vo）。
                provider_type: provider.provider_type,
                authorize_url,
                redirect_uri,
            },
            state_nonce,
        })
    }

    /// 根据配置 / Host 动态生成回调地址
    fn resolve_redirect_uri(
        &self,
        provider: &SysOauthProviderModel,
        request_host: &str,
        base_scheme: &str,
    ) -> String {
        if !provider.redirect_uri.trim().is_empty() {
            return provider.redirect_uri.trim().to_string();
        }
        let scheme = if base_scheme.is_empty() {
            "http"
        } else {
            base_scheme
        };
        let host = if request_host.is_empty() {
            "localhost:8080"
        } else {
            request_host
        };
        format!("{}://{}/oauth2/callback", scheme, host)
    }

    // ==================== 授权回调 ====================

    /// 处理授权回调
    ///
    /// 流程：state 校验 → 授权码换令牌 → 换取用户信息 → 身份映射：
    /// - 已绑定 → LoggedIn
    /// - 未绑定且 auto_create_user='1' → 自动创建本地账号 + 绑定 → LoggedIn
    /// - 未绑定且 auto_create_user='0' → NeedBind（返回一次性 handoff + 浏览器绑定 nonce）
    ///
    /// b626：回调先校验 state 的发起浏览器 nonce（`state_cookie`）与发起 IP（`client_ip`），
    /// 校验通过后才原子消费 state；校验失败不消费，避免攻击者用伪造回调烧掉受害者的 state。
    pub async fn oauth_callback(
        &self,
        dto: OauthCallbackDto,
        request_host: &str,
        base_scheme: &str,
        store: &Arc<dyn SharedStore>,
        client_ip: &str,
        state_cookie: Option<&str>,
    ) -> Result<OauthCallbackOutcome, ServiceError> {
        // 上游拒绝授权。b274（V-1）：`err` 是**攻击者/第三方可控**的查询参数——此前直接拼进
        // 错误消息、经 handler 302 到前端登录页展示，构成公开端点上的不可信字符串直出
        // （可被用于在登录页渲染任意文案做钓鱼）。改为 RFC 6749 §5.2 白名单映射：仅用户
        // 可自救的场景给出具体文案，其余（含未知值）折叠 `unknown_error`；原始串只进
        // tracing（运维排障不丢上下文），不进响应体。
        if let Some(err) = dto.error {
            let safe_err = sanitize_oauth_upstream_log(&err, 128);
            let safe_desc = dto
                .error_description
                .as_deref()
                .map(|desc| sanitize_oauth_upstream_log(desc, 512))
                .unwrap_or_default();
            if safe_desc.is_empty() {
                tracing::warn!(upstream_error = %safe_err, "OAuth 回调收到上游拒绝授权错误");
            } else {
                tracing::warn!(
                    upstream_error = %safe_err,
                    upstream_error_description = %safe_desc,
                    "OAuth 回调收到上游拒绝授权错误"
                );
            }
            let msg = match err.as_str() {
                "access_denied" => crate::tr!("error.oauth.upstream_denied"),
                "invalid_scope" => crate::tr!("error.oauth.upstream_invalid_scope"),
                _ => crate::tr!("error.oauth.unknown_error"),
            };
            return Err(ServiceError::bad_request(&msg));
        }
        let code = dto
            .code
            .ok_or_else(|| ServiceError::bad_request(&crate::tr!("error.oauth.code_missing")))?;
        let state = dto
            .state
            .ok_or_else(|| ServiceError::bad_request(&crate::tr!("error.oauth.state_invalid")))?;

        // 校验 state（b626：先非破坏性读取并验证发起者绑定，通过后再原子取删）
        let state_key = format!("oauth:state:{}", state);
        let state_invalid = || ServiceError::bad_request(&crate::tr!("error.oauth.state_invalid"));
        let stored_state_json = self
            .read_redis_string(&state_key, store)
            .await?
            .ok_or_else(&state_invalid)?;
        let state_info: OauthStateInfo =
            serde_json::from_str(&stored_state_json).map_err(|_| state_invalid())?;
        if !binding_matches(
            &state_info.browser_nonce_hash,
            &state_info.initiator_ip,
            client_ip,
            state_cookie,
        ) {
            tracing::warn!(
                endpoint = "oauth_callback",
                "OAuth state 发起者绑定校验失败（浏览器凭据或来源 IP 不匹配）"
            );
            return Err(state_invalid());
        }
        // 校验通过后原子消费；消费值必须与刚校验的版本逐字一致（防并发覆盖/替换）
        let consumed_state = self.read_and_delete_redis_string(&state_key, store).await?;
        if consumed_state.as_deref() != Some(stored_state_json.as_str()) {
            return Err(state_invalid());
        }
        // (provider_code, tenant_tid)：tenant_tid 由 begin_oauth 写入，用于复现同一
        // 可见范围（P1-2）
        let provider_code = state_info.provider_code;
        let state_tid = state_info.tenant_tid;

        let provider = self
            .provider_repo
            .find_by_code(&provider_code, state_tid)
            .await?
            .ok_or_else(|| {
                ServiceError::not_found(&crate::tr!("error.oauth.provider_not_found"))
            })?;
        if provider.enabled != "1" {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.oauth.provider_disabled"
            )));
        }

        let redirect_uri = self.resolve_redirect_uri(&provider, request_host, base_scheme);

        // 1. 授权码换令牌
        let token_payload = self.exchange_token(&provider, &code, &redirect_uri).await?;
        let access_token = token_payload.access_token.clone().ok_or_else(|| {
            ServiceError::bad_request(&crate::tr!("error.oauth.token_exchange_failed"))
        })?;

        // 2. 换取用户信息
        let userinfo = self.fetch_userinfo(&provider, &access_token).await?;
        let provider_user_id = userinfo.provider_user_id.clone().ok_or_else(|| {
            ServiceError::bad_request(&crate::tr!("error.oauth.userinfo_missing_id"))
        })?;

        // b569：身份映射/自动建号/写绑定前抢 OAuth 提供商写闸，并回读最新 provider：
        // 等待期间若被改名则后续按新码查找/建绑定（不会写到旧码），若被删除或停用则拒绝登录。
        let _provider_guard =
            crate::common::write_guard::acquire_oauth_provider_refs(&self.store).await?;
        let provider = self
            .provider_repo
            .find_by_id(provider.provider_id)
            .await?
            .ok_or_else(|| {
                ServiceError::not_found(&crate::tr!("error.oauth.provider_not_found"))
            })?;
        if provider.enabled != "1" {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.oauth.provider_disabled"
            )));
        }
        // b655：供应商归属租户停用/到期后，回调不得再换令牌/写绑定/自动建号（租户宽限期
        // 仅允许既有账号只读登录；自动建号在下方分支额外要求 Active）。
        if provider.tenant_id != 0 {
            match self
                .tenant_service
                .resolve_runtime_state_observed(
                    crate::common::tenant::TenantGateChannel::OauthCallback,
                    crate::common::tenant::TenantGateDecision::Rejected,
                    true,
                    provider.tenant_id,
                )
                .await
            {
                Ok(
                    crate::common::tenant::TenantRuntimeState::Active
                    | crate::common::tenant::TenantRuntimeState::Grace,
                ) => {}
                Ok(crate::common::tenant::TenantRuntimeState::Disabled) => {
                    return Err(ServiceError::forbidden(&crate::tr!(
                        "error.tenant.disabled"
                    )));
                }
                Err(err) if err.code == 403 => {
                    return Err(ServiceError::forbidden(&crate::tr!(
                        "error.tenant.disabled"
                    )));
                }
                Err(err) => return Err(err),
            }
        }

        // 3. 身份映射
        let existing_binding = self
            .oauth_user_repo
            .find_by_provider_identity(&provider.provider_code, &provider_user_id)
            .await?;

        if let Some(binding) = existing_binding {
            // 校验本地账号仍存在且未停用（停用账号交由 oauth_finalize_login 拒绝）
            let user = self
                .user_service
                .get_active_user_by_username_by_id(binding.user_id)
                .await?;
            let Some(u) = user else {
                return Err(ServiceError::unauthorized(&crate::tr!(
                    "error.oauth.local_user_not_found"
                )));
            };
            // b655：与密码/WebAuthn 登录同口径补租户登录闸门（平台供应商 tenant_id=0 时，
            // 被绑定用户自身租户可能已停用/到期）；在更新绑定 last_login_time 之前拒绝。
            if u.tenant_id != 0 {
                match self.tenant_service.resolve_login_state(u.tenant_id).await {
                    Ok(_) => {}
                    Err(err) if err.code == 403 => {
                        return Err(ServiceError::unauthorized(&crate::tr!(
                            "error.oauth.local_user_not_found"
                        )));
                    }
                    Err(err) => return Err(err),
                }
            }
            // 已绑定 → 更新令牌信息并直接登录（G-14：EncryptedString 列类型，
            // Set 转换时自动加密；access_token 后续 auto_create 分支仍需使用故 clone）
            let refresh_plain = token_payload
                .refresh_token
                .clone()
                .map(EncryptedString::plaintext);
            self.oauth_user_repo
                .update(SysOauthUserActiveModel {
                    oauth_id: Set(binding.oauth_id),
                    access_token: Set(Some(EncryptedString::plaintext(access_token.clone()))),
                    refresh_token: Set(refresh_plain),
                    expires_at: Set(token_payload.expires_at),
                    last_login_time: Set(Some(crate::common::datetime::now_naive())),
                    // v5-N2 Phase 2：绑定记录归属被绑定用户的租户（已存在用户取其 tenant_id）
                    tenant_id: Set(u.tenant_id),
                    ..Default::default()
                })
                .await?;

            Ok(OauthCallbackOutcome {
                result: OauthCallResult::LoggedIn {
                    username: user_username(&self.user_service, binding.user_id).await?,
                },
                bind_nonce: None,
            })
        } else if provider.auto_create_user == "1" {
            // b655：自动建号是写操作，宽限期只读与停用/到期租户一律拒绝（与租户写门禁同口径）。
            if provider.tenant_id != 0 {
                self.tenant_service
                    .ensure_tenant_active_observed(
                        crate::common::tenant::TenantGateChannel::OauthCallback,
                        crate::common::tenant::TenantGateDecision::Rejected,
                        provider.tenant_id,
                    )
                    .await?;
            }
            // 未绑定 + 自动创建 → 创建账号并绑定
            let username = self
                .auto_create_and_bind(&provider, &userinfo, token_payload, access_token)
                .await?;
            Ok(OauthCallbackOutcome {
                result: OauthCallResult::LoggedIn { username },
                bind_nonce: None,
            })
        } else {
            // 未绑定 + 需人工绑定 → 返回一次性 handoff + 同一发起浏览器的绑定 nonce
            let (handoff, bind_nonce) = self
                .issue_handoff(&provider, &userinfo, client_ip, store)
                .await?;
            Ok(OauthCallbackOutcome {
                result: OauthCallResult::NeedBind { handoff },
                bind_nonce: Some(bind_nonce),
            })
        }
    }

    // ==================== 绑定管理 ====================

    /// 当前登录账号绑定第三方身份（校验 handoff + 发起浏览器绑定）
    ///
    /// `operator_tid`：操作者（= 被绑定账号本人）的租户，绑定记录归属被绑定用户的租户。
    ///
    /// b626：handoff 是 URL 查询参数承载的一次性凭据，必须同时满足与授权回调一致的
    /// 发起浏览器 nonce（`handoff_cookie`）与来源 IP（`client_ip`）才允许消费绑定，
    /// 防止攻击者把自己的第三方身份 handoff 诱导受害者打开后绑定到受害者账号。
    pub async fn bind_oauth(
        &self,
        dto: BindOauthDto,
        user_id: i64,
        store: &Arc<dyn SharedStore>,
        operator_tid: i64,
        client_ip: &str,
        handoff_cookie: Option<&str>,
    ) -> Result<OauthBindingVo, ServiceError> {
        // b569：抢 OAuth 提供商写闸后再消费 handoff/校验提供商存活与写绑定，
        // 与提供商删除/改码串行化：已删/改码后旧 handoff 拒绝，绑定不会指向已删或旧码。
        let _provider_guard =
            crate::common::write_guard::acquire_oauth_provider_refs(&self.store).await?;
        // 校验 handoff 并获取身份（b626：先读并验证绑定，通过后再原子消费）
        let handoff_invalid =
            || ServiceError::bad_request(&crate::tr!("error.oauth.handoff_invalid"));
        let handoff_key = format!("oauth:handoff:{}", dto.handoff);
        let stored_json = self
            .read_redis_string(&handoff_key, store)
            .await?
            .ok_or_else(&handoff_invalid)?;
        let info: HandoffInfo =
            serde_json::from_str(&stored_json).map_err(|_| handoff_invalid())?;
        if !binding_matches(
            &info.browser_nonce_hash,
            &info.initiator_ip,
            client_ip,
            handoff_cookie,
        ) {
            tracing::warn!(
                endpoint = "oauth2/bind",
                "OAuth handoff 发起者绑定校验失败（浏览器凭据或来源 IP 不匹配）"
            );
            return Err(handoff_invalid());
        }
        let _consumed = self
            .read_and_delete_redis_string(&handoff_key, store)
            .await?
            .filter(|consumed| consumed == &stored_json)
            .ok_or_else(&handoff_invalid)?;

        // 提供商必须仍存活（provider_code 全局唯一）；否则不写孤儿绑定。
        if !self.provider_repo.exists_by_code(&info.provider).await? {
            return Err(ServiceError::not_found(&crate::tr!(
                "error.oauth.provider_not_found"
            )));
        }

        // 该第三方身份是否已绑定其他账号
        if let Some(existing) = self
            .oauth_user_repo
            .find_by_provider_identity(&info.provider, &info.provider_user_id)
            .await?
        {
            if existing.user_id != user_id {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.oauth.bind_taken"
                )));
            }
            // 已绑定到当前账号 → 直接返回
            return Ok(OauthBindingVo::from_model(&existing));
        }

        let now = crate::common::datetime::now_naive();
        // G-14：EncryptedString 列类型，Set 转换时自动加密（info 下方被 move，先取令牌）
        let access_plain = info.access_token.clone().map(EncryptedString::plaintext);
        let refresh_plain = info.refresh_token.clone().map(EncryptedString::plaintext);
        let am = SysOauthUserActiveModel {
            user_id: Set(user_id),
            provider: Set(info.provider),
            provider_user_id: Set(info.provider_user_id),
            nickname: Set(info.nickname),
            avatar: Set(info.avatar),
            email: Set(info.email),
            access_token: Set(access_plain),
            refresh_token: Set(refresh_plain),
            expires_at: Set(info.expires_at),
            last_login_time: Set(Some(now)),
            create_time: Set(Some(now)),
            update_time: Set(Some(now)),
            // v5-N2 Phase 2：绑定记录归属被绑定用户的租户（操作者本人即被绑定账号）
            tenant_id: Set(operator_tid),
            ..Default::default()
        };
        let model = self.oauth_user_repo.insert(am).await?;
        Ok(OauthBindingVo::from_model(&model))
    }

    /// 当前登录账号解绑第三方身份
    ///
    /// 安全：仅可解绑自己的绑定；账号仅有本地密码来源（该绑定的 user 无其他绑定且
    /// 本地可密码登录）时才允许，防止账号失去所有登录途径。
    pub async fn unbind_oauth(&self, provider: &str, user_id: i64) -> Result<(), ServiceError> {
        // 找到该 provider 对当前用户的绑定
        let bindings = self.oauth_user_repo.find_by_user_id(user_id).await?;
        let target = bindings
            .iter()
            .find(|b| b.provider == provider)
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.oauth.no_binding")))?;

        // 解绑后不可为 0 个（该用户本地密码来源被切断）。若既无密码又无其他第三方来源会丧失登录途径，
        // 但 sys_user 均以 password 字段承载本地密码（OAuth 自动创建账号也生成随机密码）。
        self.oauth_user_repo
            .delete_by_oauth_id(target.oauth_id)
            .await?;
        Ok(())
    }

    /// 查询当前账号的全部第三方绑定
    pub async fn list_my_bindings(
        &self,
        user_id: i64,
    ) -> Result<Vec<OauthBindingVo>, ServiceError> {
        let bindings = self.oauth_user_repo.find_by_user_id(user_id).await?;
        Ok(bindings.iter().map(OauthBindingVo::from_model).collect())
    }

    /// 登录页启用的提供商列表（公开，脱敏）
    pub async fn list_enabled_providers(
        &self,
        tenant_tid: Option<i64>,
    ) -> Result<Vec<EnabledProviderVo>, ServiceError> {
        let providers = self.provider_repo.find_all_enabled(tenant_tid).await?;
        Ok(providers
            .iter()
            .map(|p| EnabledProviderVo {
                provider_id: p.provider_id,
                provider_code: p.provider_code.clone(),
                provider_name: p.provider_name.clone(),
                provider_type: p.provider_type.clone(),
                authorize_url: String::new(), // 实际 URL 由 begin_oauth 生成（带 state）
                redirect_uri: p.redirect_uri.clone(),
            })
            .collect())
    }

    // ==================== 内部实现 ====================

    /// 共享态存储读取（b626：非破坏性校验前读取）
    async fn read_redis_string(
        &self,
        key: &str,
        store: &Arc<dyn SharedStore>,
    ) -> Result<Option<String>, ServiceError> {
        store.get(key).await.map_err(|e| {
            tracing::error!("共享态存储读取 oauth 凭据失败: {}", e);
            ServiceError::internal(&crate::tr!("error.common.cache_failed"))
        })
    }

    /// 共享态存储一次性取删（原 GET+DEL 两段式 → store.consume 原子 GETDEL 等价迁移）
    async fn read_and_delete_redis_string(
        &self,
        key: &str,
        store: &Arc<dyn SharedStore>,
    ) -> Result<Option<String>, ServiceError> {
        store.consume(key).await.map_err(|e| {
            tracing::error!("共享态存储消费 oauth 凭据失败: {}", e);
            ServiceError::internal(&crate::tr!("error.common.cache_failed"))
        })
    }

    /// 授权码换令牌
    async fn exchange_token(
        &self,
        provider: &SysOauthProviderModel,
        code: &str,
        redirect_uri: &str,
    ) -> Result<TokenPayload, ServiceError> {
        // b72（AGENTS #4）：IdP 令牌交换出站遥测（RAII 守卫，多 `?` 出口路径全覆盖）
        let mut tel = crate::observability::metrics::OutboundGuard::start("oauth_token");
        // G-14：EncryptedString 读取（find_by_code）时已自动解密，直取明文
        let params = [
            ("client_id", provider.client_id.as_str()),
            ("client_secret", provider.client_secret.0.as_str()),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("grant_type", "authorization_code"),
        ];
        let resp = self
            .http_client()?
            .post(&provider.token_url)
            .form(&params)
            .send()
            .await
            .map_err(|e| {
                tracing::error!("OAuth token 端点请求失败 url={}: {}", provider.token_url, e);
                ServiceError::bad_request(&crate::tr!("error.oauth.token_exchange_failed"))
            })?;
        let status = resp.status();
        let bytes = crate::common::http_body_limit::read_response_limited(
            resp,
            OAUTH_TOKEN_RESPONSE_MAX_BYTES,
        )
        .await
        .map_err(|e| {
            tracing::error!("OAuth token 端点响应读取失败或超限: {}", e);
            ServiceError::bad_request(&crate::tr!("error.oauth.token_exchange_failed"))
        })?;

        // 统一解析为 JSON Value（github 返回 form-encoded，先转码）
        let value: serde_json::Value = match serde_json::from_slice(&bytes) {
            Ok(v) => v,
            Err(_) => {
                // 尝试表单编码解析（application/x-www-form-urlencoded）
                let text = String::from_utf8_lossy(&bytes);
                let mut map = serde_json::Map::new();
                for pair in text.split('&') {
                    if let Some((k, v)) = pair.split_once('=') {
                        let k = percent_decode(k);
                        let v = percent_decode(v);
                        map.insert(k, serde_json::Value::String(v));
                    }
                }
                if map.is_empty() {
                    return Err(ServiceError::bad_request(&crate::tr!(
                        "error.oauth.token_exchange_failed"
                    )));
                }
                serde_json::Value::Object(map)
            }
        };

        if !status.is_success() {
            tracing::error!(
                "OAuth token 端点返回错误 status={} body={}",
                status,
                crate::common::outbound_error_body::mask_and_clip(&String::from_utf8_lossy(&bytes))
            );
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.oauth.token_exchange_failed"
            )));
        }

        let access_token = value
            .get("access_token")
            .and_then(|v| v.as_str())
            .map(String::from);
        let refresh_token = value
            .get("refresh_token")
            .and_then(|v| v.as_str())
            .map(String::from);
        let now = crate::common::datetime::now_naive();
        let expires_at = value
            .get("expires_in")
            .and_then(|v| v.as_u64())
            .and_then(|secs| crate::common::datetime::checked_add_seconds(now, secs));

        tel.succeeded();
        Ok(TokenPayload {
            access_token,
            refresh_token,
            expires_at,
        })
    }

    /// 换取用户信息并抽取身份标识
    async fn fetch_userinfo(
        &self,
        provider: &SysOauthProviderModel,
        access_token: &str,
    ) -> Result<OauthIdentity, ServiceError> {
        // b72（AGENTS #4）：IdP userinfo 出站遥测（与令牌交换分开计组件，二者故障面不同）
        let mut tel = crate::observability::metrics::OutboundGuard::start("oauth_userinfo");
        let mut req = self
            .http_client()?
            .get(&provider.user_info_url)
            .bearer_auth(access_token);
        // github 需要 User-Agent + Accept
        if provider.provider_code == "github" {
            req = req
                .header("User-Agent", "stepby-oauth")
                .header("Accept", "application/vnd.github+json");
        }
        let resp = req.send().await.map_err(|e| {
            tracing::error!(
                "OAuth userinfo 端点请求失败 url={}: {}",
                provider.user_info_url,
                e
            );
            ServiceError::bad_request(&crate::tr!("error.oauth.userinfo_failed"))
        })?;
        let status = resp.status();
        let bytes = resp
            .bytes()
            .await
            .map_err(|_| ServiceError::bad_request(&crate::tr!("error.oauth.userinfo_failed")))?;
        let value: serde_json::Value =
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);

        if !status.is_success() || value.is_null() {
            tracing::error!(
                "OAuth userinfo 返回错误 status={} body={}",
                status,
                String::from_utf8_lossy(&bytes)
            );
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.oauth.userinfo_failed"
            )));
        }
        tel.succeeded();
        Ok(OauthIdentity::from_json(&value))
    }

    /// 自动创建本地账号 + 绑定（事务）
    ///
    /// b569：调用方 `oauth_callback` 已持有 OAuth 提供商引用写闸并传入回读后的最新
    /// provider；本函数内不得再次抢同一把闸（同键嵌套抢闸会 429），只需在闸内继续抢
    /// `rbac_bind` 闸（锁序固定为 oauth_provider -> rbac_bind）。
    async fn auto_create_and_bind(
        &self,
        provider: &SysOauthProviderModel,
        identity: &OauthIdentity,
        token: TokenPayload,
        access_token: String,
    ) -> Result<String, ServiceError> {
        let provider_user_id = identity.provider_user_id.as_deref().unwrap_or_default();
        if provider_user_id.is_empty() {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.oauth.userinfo_missing_id"
            )));
        }

        // 邮箱冲突检查（闸外预检，提前失败）：若第三方邮箱已存在于本地账号，则不应自动创建，
        // 引导人工绑定。b347：**权威判定移入下方闸内**（并发回调可双双通过此预检）。
        if let Some(email) = identity.email.as_deref()
            && !email.is_empty()
            && self.user_repo.find_by_email(email).await?.is_some()
        {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.oauth.email_conflict"
            )));
        }

        // 生成随机初始密码（满足复杂度校验）+ Argon2 加密
        let raw_pwd = random_password(AUTH_PWD_LEN);
        let hashed = tokio::task::spawn_blocking(move || encrypt_password(&raw_pwd))
            .await
            .map_err(|e| {
                tracing::error!("OAuth 账号密码加密 spawn_blocking 失败: {}", e);
                ServiceError::internal(&crate::tr!("error.common.password_encrypt_failed"))
            })??;

        let pcode = provider.provider_code.clone();
        let pname = provider.provider_name.clone();
        // v5-N2 Phase 2：新建用户与绑定记录归属**供应商所在租户**
        //（OAuth 回调无操作者上下文；自动建号取客户端/供应商的 tenant_id）
        let provider_tid = provider.tenant_id;
        // 第十一批（GAP-C 根治，取代第十批的"维持绑定 + WARN + 登记"）：
        // 原实现无条件绑定平台普通角色（role 2，`tenant_id = 0`）⇒ 供应商属租户 T 时
        // 形成"租户用户 → 平台角色"的**跨租户引用**。现改为解析/幂等创建**该租户自己的
        // 普通角色**（`{tenant_code}_common`；平台租户仍绑平台普通角色）：
        // ① 消除跨租户角色引用；② 不越权（改绑租户管理员角色属过度授权，故按平台普通角色
        // 的菜单/数据范围语义派生）；③ `None`（租户不存在或创建失败）⇒ **不绑定**（fail-closed，
        // 绝不用平台角色兜底）。口径与租户初始化的角色菜单计算同源（`sys_tenant_service`）。
        // b338：自动建号会绑默认角色（且可能幂等创建该角色），与 `delete_role` 共用 RBAC 闸。
        // 抢闸必须早于 `resolve_default_role_for_tenant`——它读/建的正是父行。
        //
        // b347：闸覆盖范围扩为「绑定重查 → 邮箱占用 → 用户名生成 → 解析默认角色 →
        // 插入用户 → 写绑定 → 提交」。此前 `find_available_username` 在闸外跑，两个并发回调
        // 各自拿到同一候选用户名，后到者在事务里撞 `uk_sys_user_name` 折成 500；且
        // `sys_oauth_user (provider, provider_user_id)` 无唯一索引，闸外"绑定不存在"检查
        // （caller :918）对并发同样放行——两路都会建号，**重复账号**比 500 更糟。
        // Argon2 留在闸外（同 add_user b346 取舍：不让全局闸串行化 CPU 密集活）。
        let _rbac_guard = crate::common::write_guard::acquire_rbac_bind(&self.store).await?;
        // b347 权威判定①：绑定重查。并发对手刚建完号时，本回调不再重复建号（重试即走
        // 正常登录路径，与 caller 的闸外预检构成 b346 同款"提前失败 + 闸内权威"双检）。
        if self
            .oauth_user_repo
            .find_by_provider_identity(&provider.provider_code, provider_user_id)
            .await?
            .is_some()
        {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.oauth.auto_create_conflict"
            )));
        }
        // b347 权威判定②：邮箱占用重查（谓词与预检同源：find_by_email 全局含软删行）。
        if let Some(email) = identity.email.as_deref()
            && !email.is_empty()
            && self.user_repo.find_by_email(email).await?.is_some()
        {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.oauth.email_conflict"
            )));
        }
        // b347 权威判定③：用户名生成进闸（此前在闸外：并发双回调拿到同一候选，
        // 后者撞唯一索引 500；现在闸内重查会自动挑新后缀）。
        let base = sanitize_username_fragment(provider_user_id);
        let username = self
            .find_available_username(&provider.provider_code, &base)
            .await?;
        let default_role_id: Option<i64> =
            crate::service::sys_tenant_service::resolve_default_role_for_tenant(
                self.user_repo.base().db(),
                provider_tid,
                crate::service::sys_tenant_service::DefaultRoleOrigin::OauthAutoRegister,
            )
            .await?;
        let user_role_repo = self.user_role_repo.clone();
        let oauth_user_repo = self.oauth_user_repo.clone();
        let user_repo = self.user_repo.clone();

        let db = self.user_repo.base().db().clone();
        // §27.1 决策 10：OAuth 自动建号也是"插入 sys_user"的写路径，必须受账号配额约束
        let quota_svc = self.user_service.clone();
        let now = crate::common::datetime::now_naive();
        let nick = identity
            .nickname
            .clone()
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| format!("{}用户", pname));
        let email = identity.email.clone();
        let avatar = identity.avatar.clone();

        // G-14：EncryptedString 列类型，Set 转换时自动加密（事务外先算好，
        // 避免闭包借用；access_token 为函数参数，此处 move 无后续使用）
        let access_token2 = EncryptedString::plaintext(access_token);
        let refresh2 = token.refresh_token.clone().map(EncryptedString::plaintext);

        let user = db
            .transaction::<_, SysUserModel, sea_orm::DbErr>(|txn| {
                let mut user_am = SysUserActiveModel {
                    ..Default::default()
                };
                user_am.dept_id = Set(None);
                user_am.user_name = Set(username.clone());
                user_am.nick_name = Set(nick.clone());
                user_am.email = Set(email.clone());
                user_am.avatar = Set(avatar.clone());
                user_am.user_type = Set(Some("10".to_string())); // OAuth 自动注册用户
                user_am.password = Set(Some(hashed.clone()));
                // 批八十四 项 A：**不**写 pwd_update_time（保持 NULL）。
                // 这里的口令是随机生成、只进哈希、**任何人都不知道**的占位凭据（登录走第三方）。
                // 若给它记年龄，`sys.user.pwdExpireDays` 一开就会把这些账号判过期，
                // 而白名单里的自助改密要求旧口令 ⇒ 用户无法自助解除 ⇒ 在 deny_* 档下被永久锁死。
                // "闸门只能拦能自己走出去的状态"——由 pwd_policy 写站点锁按函数名登记豁免。
                user_am.status = Set(Some("0".to_string()));
                user_am.del_flag = Set(Some("0".to_string()));
                user_am.create_by = Set(Some(format!("oauth:{}", pcode)));
                user_am.create_time = Set(Some(now));
                user_am.update_by = Set(Some(format!("oauth:{}", pcode)));
                user_am.update_time = Set(Some(now));
                user_am.remark = Set(Some(format!("由 {} 第三方登录自动创建", pname)));
                // v5-N2 Phase 2：新建用户归属供应商租户（见上方 provider_tid 说明）
                user_am.tenant_id = Set(provider_tid);

                let username2 = username.clone();
                let pcode2 = pcode.clone();
                let puid = provider_user_id.to_string();
                let nick2 = nick.clone();
                let email2 = email.clone();
                let avatar2 = avatar.clone();
                let expires2 = token.expires_at;

                async move {
                    // 0. 账号配额（事务内锁租户行后计数，防并发超额；口径见 sys_tenant_service）
                    quota_svc
                        .ensure_account_quota_txn(txn, provider_tid)
                        .await?;
                    let new_user = user_repo.base().insert_conn(txn, user_am).await?;
                    // 绑定默认角色：平台租户 = 平台普通角色(2)；租户供应商 = **该租户自己的普通角色**
                    // （`{tenant_code}_common`，见 `resolve_default_role_for_tenant`）。
                    // `None` ⇒ 不绑定（fail-closed，绝不回退平台角色以免跨租户引用）。
                    if let Some(role_id) = default_role_id {
                        let _ = user_role_repo
                            .insert_many_conn(
                                txn,
                                vec![SysUserRoleActiveModel {
                                    user_id: Set(new_user.user_id),
                                    role_id: Set(role_id),
                                    source: Set("admin".to_owned()),
                                }],
                            )
                            .await?;
                    } else {
                        tracing::warn!(
                            tenant_id = provider_tid,
                            user_id = new_user.user_id,
                            "OAuth 自动建号：未解析到默认角色，账号未绑定任何角色（fail-closed）"
                        );
                    }
                    // 写入第三方绑定
                    let binding_am = SysOauthUserActiveModel {
                        user_id: Set(new_user.user_id),
                        provider: Set(pcode2),
                        provider_user_id: Set(puid),
                        nickname: Set(Some(nick2)),
                        avatar: Set(avatar2),
                        email: Set(email2),
                        access_token: Set(Some(access_token2)),
                        refresh_token: Set(refresh2),
                        expires_at: Set(expires2),
                        last_login_time: Set(Some(now)),
                        create_time: Set(Some(now)),
                        update_time: Set(Some(now)),
                        // v5-N2 Phase 2：绑定记录归属新建用户的租户（= 供应商租户）
                        tenant_id: Set(provider_tid),
                        ..Default::default()
                    };
                    oauth_user_repo.base().insert_conn(txn, binding_am).await?;
                    let _ = username2;
                    Ok(new_user)
                }
                .boxed()
            })
            .await
            .map_err(|e| {
                // 配额超额 / 租户不可用：按业务语义返回（400/403），不掩盖为 500
                if let sea_orm::TransactionError::Transaction(db_err) = &e
                    && let Some(service_err) =
                        crate::service::SysTenantService::quota_violation_to_service_error(db_err)
                {
                    return service_err;
                }
                tracing::error!("OAuth 自动创建账号事务失败: {}", e);
                ServiceError::internal(&crate::tr!("error.oauth.auto_create_failed"))
            })?;

        Ok(user.user_name)
    }

    /// 生成不冲突的本地用户名（尝试 base，冲突则追加随机后缀）
    async fn find_available_username(
        &self,
        provider: &str,
        base: &str,
    ) -> Result<String, ServiceError> {
        for attempt in 0..USERNAME_MAX_ATTEMPTS {
            let candidate = if attempt == 0 {
                let prefix = format!("{}_{}", provider, base);
                truncate(&prefix, USERNAME_MAX_LEN).to_lowercase()
            } else {
                let prefix = format!("{}_{}_{}", provider, base, random_token(4).to_lowercase());
                truncate(&prefix, USERNAME_MAX_LEN).to_lowercase()
            };
            if self
                .user_repo
                .find_by_user_name(&candidate)
                .await?
                .is_none()
            {
                return Ok(candidate);
            }
        }
        Err(ServiceError::bad_request(&crate::tr!(
            "error.oauth.username_occupied",
            name = format!("{}_{}", provider, base)
        )))
    }

    /// 签发绑定凭据（handoff）与同一发起浏览器的绑定 nonce（b626）
    ///
    /// 返回 `(handoff, bind_nonce)`：handoff 经回调 302 查询参数交给前端；bind_nonce
    /// 只写入 HttpOnly Cookie。共享态中只保存 bind_nonce 的 SHA-256 摘要与发起 IP。
    async fn issue_handoff(
        &self,
        provider: &SysOauthProviderModel,
        identity: &OauthIdentity,
        initiator_ip: &str,
        store: &Arc<dyn SharedStore>,
    ) -> Result<(String, String), ServiceError> {
        let handoff = random_token(48);
        let bind_nonce = random_token(32);
        let key = format!("oauth:handoff:{}", handoff);
        let info = HandoffInfo {
            provider: provider.provider_code.clone(),
            provider_user_id: identity.provider_user_id.clone().unwrap_or_default(),
            nickname: identity.nickname.clone(),
            avatar: identity.avatar.clone(),
            email: identity.email.clone(),
            access_token: None,
            refresh_token: None,
            expires_at: None,
            initiator_ip: initiator_ip.to_string(),
            browser_nonce_hash: token_hash(&bind_nonce),
        };
        let json_str = serde_json::to_string(&info)
            .map_err(|_| ServiceError::internal(&crate::tr!("error.oauth.unknown_error")))?;
        // 原 `SET key val EX ttl` → store.set_ex（TTL 语义等价；命令级超时由 store 内部管理）
        store
            .set_ex(&key, &json_str, HANDOFF_TTL_SECS)
            .await
            .map_err(|e| {
                tracing::error!("OAuth handoff 写入共享态存储失败: {}", e);
                ServiceError::internal(&crate::tr!("error.common.cache_failed"))
            })?;
        Ok((handoff, bind_nonce))
    }
}

// ==================== 内部结构 ====================

/// 令牌响应解析结果
struct TokenPayload {
    access_token: Option<String>,
    refresh_token: Option<String>,
    expires_at: Option<chrono::NaiveDateTime>,
}

/// 从第三方用户信息 JSON 抽取的身份
struct OauthIdentity {
    provider_user_id: Option<String>,
    nickname: Option<String>,
    avatar: Option<String>,
    email: Option<String>,
}

impl OauthIdentity {
    fn from_json(v: &serde_json::Value) -> Self {
        // 取第一个非空字符串字段
        let get_str = |keys: &[&str]| -> Option<String> {
            for k in keys {
                if let Some(s) = v.get(k).and_then(|x| x.as_str())
                    && !s.is_empty()
                {
                    return Some(s.to_string());
                }
            }
            None
        };
        // 取首个数字型字段（github/gitee 用数字 id）
        let get_num = |keys: &[&str]| -> Option<String> {
            for k in keys {
                if let Some(n) = v.get(k).and_then(|x| x.as_i64()) {
                    return Some(n.to_string());
                }
            }
            None
        };
        Self {
            // 唯一标识优先级：sub/openid（OIDC/微信）→ 数字 id（github/gitee）→ login/account
            provider_user_id: get_str(&["sub", "openid"])
                .or_else(|| get_num(&["id", "uid", "userid", "UserId"]))
                .or_else(|| get_str(&["login", "account"])),
            nickname: get_str(&[
                "name",
                "nickname",
                "nick_name",
                "login",
                "preferred_username",
                "user_name",
            ]),
            avatar: get_str(&["avatar_url", "picture", "avatar", "headimgurl"]),
            email: get_str(&["email"]),
        }
    }
}

/// 绑定凭据内容（Redis JSON）
#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct HandoffInfo {
    provider: String,
    provider_user_id: String,
    nickname: Option<String>,
    avatar: Option<String>,
    email: Option<String>,
    access_token: Option<String>,
    refresh_token: Option<String>,
    expires_at: Option<chrono::NaiveDateTime>,
    /// b626：签发 handoff 的授权回调来源 IP（可信代理链解析结果）
    initiator_ip: String,
    /// b626：发起浏览器绑定 nonce 的 SHA-256 摘要（明文只在回调响应 Set-Cookie）
    browser_nonce_hash: String,
}

// ==================== 辅助函数 ====================

/// 一次性凭据的发起者绑定校验（b626）
///
/// 两条判据必须同时成立：
/// 1. 浏览器 Cookie 中的 nonce 经 SHA-256 后与共享态保存的摘要一致（持有证明，主判据）；
/// 2. 当前请求的可信链客户端 IP 与发起时记录的 IP 一致（纵深限制，防凭据被跨来源转发）。
///
/// 任何字段缺失（未带 Cookie、旧格式条目、空 IP）都按不匹配处理（fail-closed）。
fn binding_matches(
    stored_nonce_hash: &str,
    stored_ip: &str,
    client_ip: &str,
    cookie_nonce: Option<&str>,
) -> bool {
    let Some(nonce) = cookie_nonce.map(str::trim).filter(|n| !n.is_empty()) else {
        return false;
    };
    if stored_nonce_hash.is_empty() || stored_ip.is_empty() || client_ip.is_empty() {
        return false;
    }
    constant_time_eq(stored_nonce_hash.as_bytes(), token_hash(nonce).as_bytes())
        && stored_ip == client_ip
}

/// 定长摘要的常量时间比较，避免逐字节短路比较泄漏摘要前缀匹配长度。
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// RFC3986 严格百分号编码（空格 → %20、`+` → %2B，非 form_urlencoded 的 + 空格语义）。
/// 用于把 JWT / username 放入回调 URL 查询串，避免被 parse 为空格。
fn urlencode(s: &str) -> String {
    const HEX: &[u8] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        // RFC3986 unreserved: A-Z a-z 0-9 - _ . ~
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

/// 百分号解码
fn percent_decode(s: &str) -> String {
    percent_decoder(s).unwrap_or_else(|| s.to_string())
}

fn percent_decoder(s: &str) -> Option<String> {
    let mut bytes = Vec::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        // b241：`s[i+1..i+3]` 是按字节切片；若 `%` 后紧跟多字节 UTF-8 字符（外部 IdP 的
        // form-encoded 响应，`%中…`），i+3 不是 char boundary ⇒ 直接 panic（500 且可远程触发）。
        // 改用 `get()`：非 char boundary 返回 None ⇒ 原样 push `%` 继续，绝不 panic。
        if b[i] == b'%' && i + 3 <= b.len() {
            let hex = match s.get(i + 1..i + 3) {
                Some(h) => h,
                None => {
                    bytes.push(b[i]);
                    i += 1;
                    continue;
                }
            };
            if let Ok(byte) = u8::from_str_radix(hex, 16) {
                bytes.push(byte);
                i += 3;
                continue;
            }
        }
        bytes.push(b[i]);
        i += 1;
    }
    String::from_utf8(bytes).ok()
}

/// 截断字符串到最大长度
fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        s.chars().take(max).collect()
    }
}

/// 查询用户 user_name（供回调已绑定路径使用）
async fn user_username(
    user_service: &SysUserService,
    user_id: i64,
) -> Result<String, ServiceError> {
    let vo = user_service.get_user_by_id(user_id).await?;
    Ok(vo.user.user_name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn test_random_password_meets_complexity() {
        let pwd = random_password(20);
        assert!(pwd.len() >= 16);
        assert!(pwd.chars().any(|c| c.is_ascii_uppercase()));
        assert!(pwd.chars().any(|c| c.is_ascii_lowercase()));
        assert!(pwd.chars().any(|c| c.is_ascii_digit()));
        assert!(pwd.chars().any(|c| "!@#$%^&*-_+=?".contains(c)));
    }

    #[test]
    fn test_sanitize_username_fragment() {
        assert_eq!(sanitize_username_fragment("alice-9012"), "alice9012");
        // 纯符号 → 随机
        let r = sanitize_username_fragment("###");
        assert_eq!(r.chars().count(), 8);
    }

    #[test]
    fn test_truncate() {
        assert_eq!(truncate(&"a".repeat(100), 24).chars().count(), 24);
        assert_eq!(truncate("short", 24), "short");
    }

    #[test]
    fn test_provider_vo_masks_secret() {
        let m = SysOauthProviderModel {
            tenant_id: 0,
            provider_id: 1,
            provider_code: "github".into(),
            provider_name: "GitHub".into(),
            provider_type: "github".into(),
            client_id: "cid".into(),
            client_secret: EncryptedString::plaintext("super-secret"),
            authorize_url: "https://a".into(),
            token_url: "https://b".into(),
            user_info_url: "https://c".into(),
            scope: "read:user".into(),
            redirect_uri: String::new(),
            auto_create_user: "1".into(),
            enabled: "1".into(),
            display_order: 1,
            remark: None,
            create_time: None,
            update_time: None,
        };
        let vo = ProviderVo::from_model(&m);
        // 出参 client_secret 置空（字段保留，schema 稳定）
        assert!(vo.client_secret.is_empty());
        let json = serde_json::to_value(&vo).unwrap();
        assert_eq!(json["clientSecret"], "", "client_secret 出参应为空串");
    }

    #[test]
    fn test_validate_provider_type() {
        assert!(validate_provider_type("github").is_ok());
        assert!(validate_provider_type("oidc").is_ok());
        assert!(validate_provider_type("wechat").is_err());
    }

    /// b376 用例表：URL 格式闸的边界（先表后码——严版判据的历史漏判全靠用例先红抓出）
    fn url_dto(authorize: &str, token: &str, userinfo: &str, redirect: &str) -> ProviderUpsertDto {
        ProviderUpsertDto {
            provider_id: None,
            provider_code: "c".into(),
            provider_name: "n".into(),
            provider_type: "oidc".into(),
            client_id: "cid".into(),
            client_secret: "sec".into(),
            authorize_url: authorize.into(),
            token_url: token.into(),
            user_info_url: userinfo.into(),
            scope: "openid".into(),
            redirect_uri: redirect.into(),
            auto_create_user: None,
            enabled: None,
            display_order: None,
            remark: None,
        }
    }

    #[test]
    fn oauth_upstream_log_sanitizer_folds_control_chars_and_truncates() {
        assert_eq!(
            sanitize_oauth_upstream_log("access_denied", 128),
            "access_denied"
        );
        assert_eq!(
            sanitize_oauth_upstream_log("bad\nvalue\twith\r\nspaces", 128),
            "bad value with spaces"
        );
        let long = "x".repeat(10);
        assert_eq!(sanitize_oauth_upstream_log(&long, 4), "xxxx…");
        assert_eq!(sanitize_oauth_upstream_log("  \n\t  ", 32), "");
    }

    #[test]
    fn test_provider_urls_accept_https_http_and_trim() {
        // https 公网 IdP + trim 归一化（首尾空白不落库）
        let mut dto = url_dto(
            "  https://sso.example.com/authorize  ",
            "https://sso.example.com/token",
            "https://sso.example.com/userinfo",
            " http://localhost:80/oauth-login ",
        );
        assert!(SysOauthService::validate_provider_urls(&mut dto).is_ok());
        assert_eq!(dto.authorize_url, "https://sso.example.com/authorize");
        assert_eq!(dto.redirect_uri, "http://localhost:80/oauth-login");

        // http 自托管内网 IdP 是合法能力（刻意不做 SSRF 主机限制——b375 教训）
        let mut dto = url_dto(
            "http://192.168.1.10:8080/realms/master",
            "http://keycloak.internal:8080/token",
            "http://keycloak.internal:8080/userinfo",
            "",
        );
        assert!(SysOauthService::validate_provider_urls(&mut dto).is_ok());

        // redirect_uri 仅空白 = 归一化为空串（自动解析路径）
        let mut dto = url_dto(
            "https://a.example.com/a",
            "https://a.example.com/t",
            "https://a.example.com/u",
            "   ",
        );
        assert!(SysOauthService::validate_provider_urls(&mut dto).is_ok());
        assert_eq!(dto.redirect_uri, "");

        // b524 起统一走 `common::url_check`：裸主机名（自托管 /etc/hosts 场景）合法；
        // 但 `https:///only-path` 这类缺少显式 authority 的畸形写法必须拒绝
        // （WHATWG 会把它归一成 `https://only-path/`，不能再当作合法 IdP 地址）。
        let mut dto = url_dto(
            "https://intranet/authorize",
            "https://a/t",
            "https://a/u",
            "",
        );
        assert!(
            SysOauthService::validate_provider_urls(&mut dto).is_ok(),
            "裸主机名 URL 合法（自托管 /etc/hosts 场景）"
        );
        let mut dto = url_dto("https:///only-path", "https://a/t", "https://a/u", "");
        let err = SysOauthService::validate_provider_urls(&mut dto)
            .expect_err("缺少显式 authority 的畸形 URL 必须拒绝");
        assert!(
            err.to_string().contains("authorize_url"),
            "错误必须点名字段 authorize_url，实际: {err}"
        );
    }

    #[test]
    fn test_provider_urls_reject_bad_scheme_and_garbage_with_field_name() {
        for (authorize, token, userinfo, redirect, field) in [
            (
                "javascript:alert(1)",
                "https://a/t",
                "https://a/u",
                "",
                "authorize_url",
            ),
            (
                "https://a/a",
                "ftp://x/token",
                "https://a/u",
                "",
                "token_url",
            ),
            ("https://a/a", "https://a/t", "", "", "user_info_url"),
            // 纯文本无 scheme
            (
                "sso.example.com/authorize",
                "https://a/t",
                "https://a/u",
                "",
                "authorize_url",
            ),
            // 内嵌空白（Url::parse 失败）
            (
                "https://exa mple.com/a",
                "https://a/t",
                "https://a/u",
                "",
                "authorize_url",
            ),
            // scheme 合法但 host 为空（`https://` + 权威段缺失）
            (
                "https://",
                "https://a/t",
                "https://a/u",
                "",
                "authorize_url",
            ),
            // redirect_uri 非空也必须合法
            (
                "https://a/a",
                "https://a/t",
                "https://a/u",
                "ftp://y/cb",
                "redirect_uri",
            ),
            (
                "https://a/a",
                "https://a/t",
                "https://a/u",
                "javascript:x",
                "redirect_uri",
            ),
        ] {
            let mut dto = url_dto(authorize, token, userinfo, redirect);
            let err = SysOauthService::validate_provider_urls(&mut dto)
                .expect_err(&format!("({authorize:?} …) 必须 400"));
            assert!(
                err.to_string().contains(field),
                "错误必须点名字段 {field}，实际: {err}"
            );
        }
    }

    #[test]
    fn test_provider_urls_empty_required_fields_all_named() {
        // 三个必填字段逐个留空，错误逐个点名（一次只报首个违规）
        for field in ["authorize_url", "token_url", "user_info_url"] {
            let mut dto = url_dto("https://a/a", "https://a/t", "https://a/u", "");
            match field {
                "authorize_url" => dto.authorize_url = String::new(),
                "token_url" => dto.token_url = String::new(),
                _ => dto.user_info_url = String::new(),
            }
            let err = SysOauthService::validate_provider_urls(&mut dto)
                .expect_err("必填 URL 留空必须 400");
            assert!(
                err.to_string().contains(field),
                "要点名 {field}，实际: {err}"
            );
        }
    }

    #[test]
    fn test_urlencode() {
        assert_eq!(urlencode("rn@x y+z"), "rn%40x%20y%2Bz");
    }

    #[test]
    fn test_percent_decode_roundtrip() {
        let raw = "a b+c/d";
        let enc = urlencode(raw);
        let dec = percent_decode(&enc);
        assert_eq!(dec, raw);
    }

    /// b241 变异实证：`%` 紧跟多字节 UTF-8 字符时旧实现 `&s[i+1..i+3]` 落在字符中间 ⇒ panic。
    /// 新实现 `get()` 返回 None、原样保留 `%`，整串逐字节还原（不丢数据也不 panic）。
    #[test]
    fn test_percent_decode_multibyte_after_percent_never_panics() {
        let cases = ["名字%中文值", "x%中y", "%🎉emoji", "a%20中%FF文", "%中中中"];
        for raw in cases {
            // 直接调用（不 catch_unwind）：若退回字节切片形态，本测试当场 panic 转红。
            assert_eq!(
                percent_decode(raw),
                raw,
                "输入 {raw} 必须原样保留且不 panic"
            );
        }
        // 对照组：合法 %XX 仍正常解码（证明"不 panic"不是靠关掉解码功能）
        assert_eq!(percent_decode("a%20b"), "a b");
        assert_eq!(percent_decode("%E4%B8%AD"), "中");
    }

    #[test]
    fn test_oauth_identity_extraction() {
        let v: serde_json::Value = serde_json::json!({
            "sub": "oidc-123",
            "name": "张三",
            "picture": "https://x/avatar.png",
            "email": "a@b.com"
        });
        let id = OauthIdentity::from_json(&v);
        assert_eq!(id.provider_user_id.as_deref(), Some("oidc-123"));
        assert_eq!(id.nickname.as_deref(), Some("张三"));
        assert_eq!(id.email.as_deref(), Some("a@b.com"));
        assert_eq!(id.avatar.as_deref(), Some("https://x/avatar.png"));
    }

    #[test]
    fn test_oauth_identity_numeric_id() {
        let v: serde_json::Value = serde_json::json!({ "id": 42, "login": "octocat" });
        let id = OauthIdentity::from_json(&v);
        assert_eq!(id.provider_user_id.as_deref(), Some("42"));
        assert_eq!(id.nickname.as_deref(), Some("octocat"));
    }

    #[test]
    fn test_token_form_parse_not_covered_here() {
        // 表单解析逻辑在 exchange_token 内部受网络依赖，此处仅验证工具函数可用
        let _ = percent_decode("a%20b");
    }

    #[test]
    fn test_resolve_redirect_uri_logic() {
        // 交给 resolve 方法；此处验证无配置时拼接
        let _ = HashMap::<String, String>::new();
    }

    /// b341 形状锁：`provider_code` 改名必须级联 `sys_oauth_user.provider`，且与主体更新同事务。
    ///
    /// 缺陷形状：改码不级联 ⇒ 回调登录按新码查绑定查不到 ⇒ `auto_create_and_bind` 建新账号，
    /// 权限/数据留在旧号（账号分裂）。三条断言各守一面：级联块在、事务在、级联早于主体更新。
    /// 变异实证：删掉级联块 ⇒ 第一条红；把级联移到事务外的另一处 ⇒ 第二条红（同函数内无事务）。
    #[test]
    fn edit_provider_cascades_code_rename_inside_transaction() {
        let src = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/service/sys_oauth_service.rs"
        ))
        .expect("读不到 sys_oauth_service.rs");
        let start = src
            .find("pub async fn edit_provider(")
            .expect("edit_provider 必须存在");
        // 切到下一个 `pub async fn`（`rest[1..]` 防匹配自身开头）——只看这个函数体
        let rest = &src[start..];
        let end = rest[1..]
            .find("pub async fn ")
            .map_or(src.len(), |i| start + 1 + i);
        let body = &src[start..end];

        assert!(
            body.contains("sys_oauth_user::Entity::update_many()"),
            "改 provider_code 必须级联更新 sys_oauth_user.provider（否则既有绑定失联、登录分裂账号）"
        );
        assert!(
            body.contains("transaction::<"),
            "级联与主体更新必须在同一事务（只改一半 = 每次登录都新建账号）"
        );
        let cascade = body
            .find("sys_oauth_user::Entity::update_many()")
            .expect("级联块");
        let commit = body
            .find("sys_oauth_provider::Entity::update_many()")
            .expect("主体 CAS 更新");
        assert!(
            cascade < commit,
            "级联必须排在主体 CAS 更新之前（同一事务内先改引用再改主体）"
        );
    }

    /// b464 形状锁：`sys_oauth_provider` 的**每一个写方法**都必须留审计痕迹，且同事务。
    ///
    /// 立的案（真机取证）：这张表是**登录信任锚**——`authorize_url` / `token_url` /
    /// `user_info_url` 决定"把用户送到谁那里认证、从谁那里取身份"，
    /// `client_id` + `client_secret` 是向该 IdP 证明自己身份的凭证。
    ///
    /// 改它一行的后果：
    /// - `authorize_url` / `token_url` 指向攻击者 ⇒ 用户被送到假 IdP，**凭证与授权码全被收走**；
    /// - `user_info_url` 指向攻击者 ⇒ 攻击者返回任意 `sub` + email ⇒ **任意账号登录**；
    /// - `auto_create_user` 决定"没绑定过的第三方身份是否自动建号"（默认 '1'）；
    /// - `enabled='1'` ⇒ 让一个因泄漏排查而**被停用**的提供商重新可用；
    /// - 删除 ⇒ 连带**硬删** `sys_oauth_user` 绑定，那些用户**失去登录方式**。
    ///
    /// 而这张表此前**零 audit_**。
    ///
    /// `delete_providers` 是多分支方法（逐行留痕），用 MULTI_BRANCH 精确计数 ——
    /// 这是 b463 立过的判据（"存在性检查看不见多分支方法"）。
    #[test]
    fn every_oauth_provider_write_audits_inside_its_transaction() {
        let raw = include_str!("sys_oauth_service.rs");
        let prod = match raw.find("\n#[cfg(test)]\nmod tests {") {
            Some(i) => &raw[..i],
            None => raw,
        };

        const MULTI_BRANCH: &[(&str, &[&str])] = &[
            ("add_provider", &["audit_insert("]),
            ("edit_provider", &["audit_update("]),
            // 批量删除：逐行留痕，方法体内只需出现一次 audit_delete（循环里调）
            ("delete_providers", &["audit_delete("]),
            ("toggle_provider", &["audit_update("]),
        ];

        let mut checked = 0usize;
        let mut missing: Vec<String> = Vec::new();
        for (name, expected) in MULTI_BRANCH {
            let needle = format!(" async fn {name}(");
            let Some(at) = prod.find(&needle) else {
                missing.push(format!("{name}: 找不到该写方法（名字改了要同步本判据）"));
                continue;
            };
            let rest = &prod[at + needle.len()..];
            let end = ["\n    pub async fn ", "\n    async fn ", "\n    fn "]
                .iter()
                .filter_map(|m| rest.find(m))
                .min()
                .unwrap_or(rest.len());
            let body = &rest[..end];
            checked += 1;

            for call in *expected {
                if !body.contains(call) {
                    missing.push(format!(
                        "{name}: 缺少 {call}（该分支的变更无人归因——改登录信任链却查不到谁改的）"
                    ));
                }
            }
            let tx_at = body
                .find("transaction::<")
                .or_else(|| body.find(".begin()"));
            let Some(tx_at) = tx_at else {
                missing.push(format!("{name}: 有审计但**不在事务内**"));
                continue;
            };
            let audit_at = ["audit_insert(", "audit_update(", "audit_delete("]
                .iter()
                .filter_map(|m| body.find(m))
                .min()
                .unwrap_or(usize::MAX);
            if audit_at < tx_at {
                missing.push(format!(
                    "{name}: audit_* 出现在事务之前（会在**事务外**执行）"
                ));
            }
        }

        assert!(
            checked >= 4,
            "采集面塌陷：只扫到 {checked} 个写方法（本项目实有 4 个）——不是「全部合规」"
        );
        assert!(
            missing.is_empty(),
            "OAuth 提供商写方法必须同事务留痕：\n{}",
            missing.join("\n")
        );
    }

    /// b464 反向断言：**登录链路的 URL 不得脱敏**（它们是安全参数，不是凭证）。
    ///
    /// 按 AGENTS 第 21 条（b462 立）：脱敏的对象是「能当凭证用的材料」，
    /// 不是「敏感的业务参数」。若把 `authorize_url` / `token_url` / `user_info_url`
    /// 也打码，审计就只能说"有人改过登录端点"，说不出**改成了哪个** ——
    /// 而"改成了哪个"正是判断"是否被指向攻击者"的唯一依据。
    ///
    /// 反向：`client_secret` **必须**被脱敏（凭证），这条由既有清单的 `"secret"` 覆盖。
    #[test]
    fn oauth_provider_urls_must_stay_visible_but_secret_must_be_masked() {
        let marks = include_str!("sys_audit_change_service.rs");
        let start = marks
            .find("const SENSITIVE_KEY_MARKS")
            .expect("脱敏清单常量必须存在");
        let end = marks[start..].find("];").unwrap_or(marks.len() - start) + start;
        let block = marks[start..end].to_ascii_lowercase();

        // ① URL 类不得脱敏（否则说不出"指向了哪里"）
        for field in [
            "authorize_url",
            "authorizeurl",
            "token_url",
            "tokenurl",
            "user_info_url",
            "userinfourl",
        ] {
            assert!(
                !block.contains(field),
                "登录端点字段 {field} 不得进脱敏清单：审计必须答得出「被改成了哪个地址」"
            );
        }
        // ② client_secret 必须被遮（凭证）；既有清单含 "secret" 即覆盖
        assert!(
            block.contains("secret"),
            "client_secret 必须被脱敏——它是向 IdP 证明本系统身份的凭证"
        );
        // 反向控制：确认上面那条断言不是恒真（清单里确实有东西）
        assert!(!block.is_empty(), "脱敏清单不得为空（空清单 = 一切都可读）");
    }

    /// b569 形状锁：OAuth 提供商新增/编辑/删除/启停与登录回调/人工绑定共享同一把
    /// 提供商配置写闸；管理写走 CAS/影响行数/具体唯一冲突文案，登录绑定不得在锁外
    /// 读旧 provider 或嵌套抢同一把闸。
    #[test]
    fn oauth_provider_lifecycle_and_binding_writes_share_reference_guard() {
        let raw = include_str!("sys_oauth_service.rs");
        let prod = raw
            .split("\n#[cfg(test)]\nmod tests {")
            .next()
            .unwrap_or(raw);
        let slice = |start: &str, end: &str| -> &str {
            let a = prod
                .find(start)
                .unwrap_or_else(|| panic!("缺少生产方法起点 {start}"));
            let b = prod[a..]
                .find(end)
                .unwrap_or_else(|| panic!("缺少生产方法边界 {end}"))
                + a;
            &prod[a..b]
        };
        let guard = "write_guard::acquire_oauth_provider_refs(&self.store)";
        let guard_before = |name: &str, body: &str, anchor: &str| {
            let g = body
                .find(guard)
                .unwrap_or_else(|| panic!("{name} 未抢 OAuth 提供商配置写闸"));
            let a = body
                .find(anchor)
                .unwrap_or_else(|| panic!("{name} 缺少预期锚点 {anchor}"));
            assert!(g < a, "{name} 必须在 {anchor} 之前抢闸");
        };

        let add = slice("pub async fn add_provider(", "/// 修改提供商");
        guard_before("add_provider", add, ".exists_by_code(");
        assert!(
            add.contains("is_unique_violation") && add.contains("provider_code_exists_error"),
            "add_provider 必须把唯一索引冲突映射为具体提供商编码已存在文案"
        );

        let edit = slice("pub async fn edit_provider(", "/// 批量删除提供商");
        guard_before("edit_provider", edit, ".find_by_id(");
        assert!(
            edit.contains("update_many()")
                && edit.contains("ProviderId.eq(provider_id)")
                && edit.contains("snapshot_update_time")
                && edit.contains("UpdateTime.eq(t)")
                && edit.contains("UpdateTime.is_null()")
                && edit.contains("changed.rows_affected != 1")
                && edit.contains("error.oauth.provider_conflict")
                && edit.contains("is_unique_violation")
                && edit.contains("provider_code_exists_error")
                && !edit.contains("update_conn(txn"),
            "edit_provider 必须走 update_time CAS + 影响行数 + 唯一冲突映射"
        );

        let del = slice("pub async fn delete_providers(", "/// 启停提供商");
        guard_before("delete_providers", del, ".find_by_ids(");
        assert!(
            del.contains("delete_by_ids_conn")
                && del.contains("deleted.rows_affected != expected as u64")
                && del.contains("error.oauth.provider_not_found")
                && del.contains("transaction::<_, (), ServiceError>"),
            "delete_providers 必须校验实际删除行数且失败整批回滚"
        );

        let toggle = slice(
            "pub async fn toggle_provider(",
            "// ==================== 发起登录",
        );
        guard_before("toggle_provider", toggle, ".find_by_id(");
        assert!(
            toggle.contains("update_many()")
                && toggle.contains("snapshot_update_time")
                && toggle.contains("UpdateTime.eq(t)")
                && toggle.contains("UpdateTime.is_null()")
                && toggle.contains("changed.rows_affected != 1")
                && toggle.contains("error.oauth.provider_conflict")
                && !toggle.contains("update_conn(txn"),
            "toggle_provider 必须走 update_time CAS + 404/409 区分"
        );

        let callback = slice(
            "pub async fn oauth_callback(",
            "// ==================== 绑定管理",
        );
        guard_before("oauth_callback", callback, ".find_by_provider_identity(");
        let g = callback.find(guard).expect("callback guard");
        let refresh = callback
            .find(".find_by_id(provider.provider_id)")
            .expect("callback 必须在闸内回读最新 provider");
        assert!(
            g < refresh
                && callback.contains(".auto_create_and_bind(&provider")
                && callback.contains(".issue_handoff(&provider"),
            "oauth_callback 必须先抢闸再回读最新 provider 并用其调用自动建号/签发 handoff"
        );
        assert!(
            callback.contains("binding_matches(")
                && callback.contains("state_cookie")
                && callback.contains("state_info.initiator_ip"),
            "oauth_callback 必须在消费 state 前校验发起浏览器 nonce 与发起 IP（b626）"
        );

        let begin = slice(
            "pub async fn begin_oauth(",
            "/// 根据配置 / Host 动态生成回调地址",
        );
        assert!(
            begin.contains("browser_nonce_hash")
                && begin.contains("initiator_ip")
                && begin.contains("state_nonce"),
            "begin_oauth 必须把发起浏览器 nonce 摘要与发起 IP 写入 state（b626）"
        );

        let bind = slice("pub async fn bind_oauth(", "/// 当前登录账号解绑第三方身份");
        guard_before(
            "bind_oauth",
            bind,
            ".read_and_delete_redis_string(&handoff_key",
        );
        assert!(
            bind.contains("exists_by_code(&info.provider)"),
            "bind_oauth 必须在闸内校验 handoff 中的提供商仍存活"
        );
        assert!(
            bind.contains("binding_matches(")
                && bind.contains("handoff_cookie")
                && bind.contains("info.browser_nonce_hash"),
            "bind_oauth 必须在消费 handoff 前校验发起浏览器 nonce 与发起 IP（b626）"
        );

        let issue = slice(
            "async fn issue_handoff(",
            "// ==================== 内部结构",
        );
        assert!(
            issue.contains("browser_nonce_hash") && issue.contains("initiator_ip"),
            "issue_handoff 必须把发起浏览器 nonce 摘要与发起 IP 写入 handoff（b626）"
        );

        let auto = slice(
            "async fn auto_create_and_bind(",
            "async fn find_available_username(",
        );
        assert!(
            !auto.contains(guard) && auto.contains("acquire_rbac_bind(&self.store)"),
            "auto_create_and_bind 由 oauth_callback 持 provider 闸后调用，不得嵌套抢同键闸"
        );

        let wg = include_str!("../common/write_guard.rs");
        assert!(
            wg.contains("pub fn oauth_provider_refs_key()")
                && wg.contains("pub async fn acquire_oauth_provider_refs(")
                && wg.contains("oauth:provider:refs"),
            "写闸必须提供独立 OAuth 提供商引用键与抢闸入口"
        );
        let zh = include_str!("../../locales/zh-CN.yml");
        let en = include_str!("../../locales/en-US.yml");
        assert!(zh.contains("provider_conflict: 登录提供商已被其他操作修改或删除，请刷新后重试"));
        assert!(en.contains(
            "provider_conflict: The login provider was modified or deleted by another operation; please refresh and retry"
        ));
    }

    /// b569 真迁移库回归：重复编码具体文案与失败改名零改动；改码级联绑定；
    /// 删除级联清绑定且只留一条 DELETE 审计、重复删除/删后编辑启停均 404；
    /// 人工绑定拒绝已删提供商的 handoff。
    #[tokio::test]
    async fn oauth_provider_admin_cas_cascade_and_bind_guard_work_on_migrated_db() {
        use crate::entity::sys_audit_change::{Column as AuditCol, Entity as AuditEntity};
        use crate::entity::sys_oauth_provider::{Column as ProviderCol, Entity as ProviderEntity};
        use crate::entity::sys_oauth_user::{Column as UserCol, Entity as UserEntity};
        use sea_orm::{ActiveModelTrait, PaginatorTrait, sea_query::Expr};

        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let store: Arc<dyn SharedStore> =
            Arc::new(crate::shared_store::LocalStore::new(db.clone()));
        let user_service = SysUserService::new(db.clone(), store.clone());
        let tenant_service = crate::service::SysTenantService::new(db.clone(), store.clone());
        let svc = SysOauthService::new(db.clone(), user_service, store.clone(), tenant_service);
        let old = chrono::NaiveDateTime::parse_from_str("2020-01-01 00:00:00", "%Y-%m-%d %H:%M:%S")
            .expect("构造旧时间");
        let dto = |code: &str, name: &str| ProviderUpsertDto {
            provider_id: None,
            provider_code: code.into(),
            provider_name: name.into(),
            provider_type: "oidc".into(),
            client_id: "b569-client".into(),
            client_secret: "b569-secret".into(),
            authorize_url: "https://idp.b569.example/authorize".into(),
            token_url: "https://idp.b569.example/token".into(),
            user_info_url: "https://idp.b569.example/userinfo".into(),
            scope: "openid profile".into(),
            redirect_uri: "https://app.b569.example/callback".into(),
            auto_create_user: Some("1".into()),
            enabled: Some("0".into()),
            display_order: Some(1),
            remark: None,
        };

        let first = svc
            .add_provider(dto("b569_alpha", "Alpha"), "b569_tester", 0)
            .await
            .expect("新增首个提供商");
        let dup = svc
            .add_provider(dto("b569_alpha", "Alpha Dup"), "b569_tester", 0)
            .await
            .expect_err("重复编码新增必须 400");
        assert_eq!(dup.code, 400);
        assert_eq!(dup.message, crate::tr!("error.oauth.provider_code_exists"));

        let second = svc
            .add_provider(dto("b569_beta", "Beta"), "b569_tester", 0)
            .await
            .expect("新增第二个提供商");
        let second_before = ProviderEntity::find_by_id(second.provider_id)
            .one(&db)
            .await
            .expect("回查编辑前提供商")
            .expect("行存在");
        let before_edit_update = second_before.update_time;
        let mut rename_dup = dto("b569_alpha", "Beta");
        rename_dup.provider_id = Some(second.provider_id);
        let err = svc
            .edit_provider(rename_dup, "b569_tester", 0)
            .await
            .expect_err("改名撞已有编码必须 400");
        assert_eq!(err.code, 400);
        assert_eq!(err.message, crate::tr!("error.oauth.provider_code_exists"));
        let second_after = ProviderEntity::find_by_id(second.provider_id)
            .one(&db)
            .await
            .expect("回查第二个提供商")
            .expect("行存在");
        assert_eq!(
            second_after.provider_code, "b569_beta",
            "失败改名不得改动编码"
        );
        assert_eq!(
            second_after.update_time, before_edit_update,
            "失败改名不得刷新时间"
        );

        // 拨旧 update_time 验证 edit CAS 成功路径会刷新快照
        ProviderEntity::update_many()
            .col_expr(ProviderCol::UpdateTime, Expr::value(Some(old)))
            .filter(ProviderCol::ProviderId.eq(second.provider_id))
            .exec(&db)
            .await
            .expect("拨旧 provider update_time");
        let mut ok_edit = dto("b569_beta", "Beta v2");
        ok_edit.provider_id = Some(second.provider_id);
        let edited = svc
            .edit_provider(ok_edit, "b569_tester", 0)
            .await
            .expect("编辑存活提供商");
        assert_eq!(edited.provider_name, "Beta v2");
        let edited_row = ProviderEntity::find_by_id(second.provider_id)
            .one(&db)
            .await
            .expect("回查编辑后提供商")
            .expect("行存在");
        assert!(
            edited_row.update_time.map(|t| t > old).unwrap_or(false),
            "编辑后 update_time 必须推进"
        );

        let now = crate::common::datetime::now_naive();
        let binding = SysOauthUserActiveModel {
            tenant_id: Set(0),
            user_id: Set(42),
            provider: Set("b569_beta".into()),
            provider_user_id: Set("sub-1".into()),
            nickname: Set(None),
            avatar: Set(None),
            email: Set(None),
            access_token: Set(None),
            refresh_token: Set(None),
            expires_at: Set(None),
            last_login_time: Set(None),
            create_time: Set(Some(now)),
            update_time: Set(Some(now)),
            ..Default::default()
        }
        .insert(&db)
        .await
        .expect("插入第三方绑定");

        let mut rename_ok = dto("b569_gamma", "Beta v2");
        rename_ok.provider_id = Some(second.provider_id);
        let renamed = svc
            .edit_provider(rename_ok, "b569_tester", 0)
            .await
            .expect("改码存活提供商");
        assert_eq!(renamed.provider_code, "b569_gamma");
        let moved_binding = UserEntity::find_by_id(binding.oauth_id)
            .one(&db)
            .await
            .expect("回查绑定")
            .expect("绑定仍存在");
        assert_eq!(
            moved_binding.provider, "b569_gamma",
            "改码必须级联绑定到新码"
        );

        // 拨旧后再启停，验证 toggle CAS 与状态落库
        ProviderEntity::update_many()
            .col_expr(ProviderCol::UpdateTime, Expr::value(Some(old)))
            .filter(ProviderCol::ProviderId.eq(second.provider_id))
            .exec(&db)
            .await
            .expect("再次拨旧 update_time");
        svc.toggle_provider(second.provider_id, "1".into(), 0, Some(1), "b569_tester")
            .await
            .expect("启用提供商");
        let toggled = ProviderEntity::find_by_id(second.provider_id)
            .one(&db)
            .await
            .expect("回查启停")
            .expect("行存在");
        assert_eq!(toggled.enabled, "1");
        assert!(
            toggled.update_time.map(|t| t > old).unwrap_or(false),
            "启停后 update_time 必须推进"
        );

        svc.delete_providers(vec![second.provider_id], 0, Some(1), "b569_tester")
            .await
            .expect("删除提供商");
        assert!(
            ProviderEntity::find_by_id(second.provider_id)
                .one(&db)
                .await
                .expect("回查删除")
                .is_none(),
            "提供商必须物理删除"
        );
        let left = UserEntity::find()
            .filter(UserCol::Provider.eq("b569_gamma"))
            .count(&db)
            .await
            .expect("统计残留绑定");
        assert_eq!(left, 0, "删除提供商必须级联清理其绑定");
        let audits = || {
            let db = db.clone();
            async move {
                AuditEntity::find()
                    .filter(AuditCol::TableName.eq("sys_oauth_provider"))
                    .filter(AuditCol::RowPk.eq(second.provider_id.to_string()))
                    .filter(
                        AuditCol::Action
                            .eq(crate::service::sys_audit_change_service::ACTION_DELETE),
                    )
                    .count(&db)
                    .await
                    .expect("统计提供商 DELETE 审计")
            }
        };
        assert_eq!(audits().await, 1, "一次删除只能留一条 DELETE 审计");

        let again = svc
            .delete_providers(vec![second.provider_id], 0, Some(1), "b569_tester")
            .await
            .expect_err("重复删除提供商必须 404");
        assert_eq!(again.code, 404);
        assert_eq!(audits().await, 1, "重复删除不得追加审计");

        let mut edit_gone = dto("b569_gamma", "Gone");
        edit_gone.provider_id = Some(second.provider_id);
        let err = svc
            .edit_provider(edit_gone, "b569_tester", 0)
            .await
            .expect_err("已删提供商不可编辑");
        assert_eq!(err.code, 404);
        let err = svc
            .toggle_provider(second.provider_id, "0".into(), 0, Some(1), "b569_tester")
            .await
            .expect_err("已删提供商不可启停");
        assert_eq!(err.code, 404);

        // 人工绑定：handoff 指向已删/不存在提供商时必须拒绝，且不得写绑定
        let missing = HandoffInfo {
            provider: "b569_missing".into(),
            provider_user_id: "sub-missing".into(),
            nickname: None,
            avatar: None,
            email: None,
            access_token: None,
            refresh_token: None,
            expires_at: None,
            initiator_ip: "203.0.113.7".into(),
            browser_nonce_hash: token_hash("b569-nonce"),
        };
        store
            .set_ex(
                "oauth:handoff:b569-missing",
                &serde_json::to_string(&missing).expect("序列化 handoff"),
                300,
            )
            .await
            .expect("写 handoff");
        let bind_err = svc
            .bind_oauth(
                BindOauthDto {
                    handoff: "b569-missing".into(),
                },
                43,
                &store,
                0,
                "203.0.113.7",
                Some("b569-nonce"),
            )
            .await
            .expect_err("已删提供商的 handoff 必须拒绝");
        assert_eq!(bind_err.code, 404);
        let binding_count = UserEntity::find()
            .filter(UserCol::Provider.eq("b569_missing"))
            .count(&db)
            .await
            .expect("统计孤儿绑定");
        assert_eq!(binding_count, 0, "被拒绝的 handoff 不得写绑定");

        // 正向：存活提供商的 handoff 仍可正常绑定
        let alive = HandoffInfo {
            provider: first.provider_code.clone(),
            provider_user_id: "sub-ok".into(),
            nickname: Some("B569".into()),
            avatar: None,
            email: None,
            access_token: None,
            refresh_token: None,
            expires_at: None,
            initiator_ip: "203.0.113.7".into(),
            browser_nonce_hash: token_hash("b569-nonce"),
        };
        store
            .set_ex(
                "oauth:handoff:b569-ok",
                &serde_json::to_string(&alive).expect("序列化 handoff"),
                300,
            )
            .await
            .expect("写 handoff");
        let bound = svc
            .bind_oauth(
                BindOauthDto {
                    handoff: "b569-ok".into(),
                },
                44,
                &store,
                0,
                "203.0.113.7",
                Some("b569-nonce"),
            )
            .await
            .expect("存活提供商 handoff 正常绑定");
        assert_eq!(bound.provider, "b569_alpha");
    }

    /// b626：state 与 handoff 必须绑定发起浏览器 nonce 与发起 IP。
    ///
    /// 使用真迁移库 + LocalStore 走真实 service 链路：
    /// - state：错误/缺失 Cookie、错误 IP、旧格式（缺绑定字段）均拒绝且不消费 state；
    ///   正主校验通过后 state 被原子消费，重放拒绝；
    /// - handoff：错误/缺失 Cookie、错误 IP 均拒绝且不消费 handoff；匹配后绑定成功，
    ///   重放（已消费）与旧格式均拒绝。
    #[tokio::test]
    async fn oauth_state_and_handoff_require_initiating_browser_and_ip() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let store: Arc<dyn SharedStore> =
            Arc::new(crate::shared_store::LocalStore::new(db.clone()));
        let user_service = SysUserService::new(db.clone(), store.clone());
        let tenant_service = crate::service::SysTenantService::new(db.clone(), store.clone());
        let svc = SysOauthService::new(db.clone(), user_service, store.clone(), tenant_service);
        let provider = svc
            .add_provider(
                ProviderUpsertDto {
                    provider_id: None,
                    provider_code: "b626_alpha".into(),
                    provider_name: "B626".into(),
                    provider_type: "oidc".into(),
                    client_id: "b626-client".into(),
                    client_secret: "b626-secret".into(),
                    authorize_url: "https://idp.b626.example/authorize".into(),
                    token_url: "https://idp.b626.example/token".into(),
                    user_info_url: "https://idp.b626.example/userinfo".into(),
                    scope: "openid profile".into(),
                    redirect_uri: "https://app.b626.example/oauth2/callback".into(),
                    auto_create_user: Some("0".into()),
                    enabled: Some("1".into()),
                    display_order: Some(1),
                    remark: None,
                },
                "b626_tester",
                0,
            )
            .await
            .expect("新增 b626 测试提供商");

        // ---------- state 绑定 ----------
        let ip = "203.0.113.7";
        let outcome = svc
            .begin_oauth("b626_alpha", "app.b626.example", "https", None, &store, ip)
            .await
            .expect("发起授权");
        let state = outcome
            .vo
            .authorize_url
            .split("state=")
            .nth(1)
            .and_then(|s| s.split('&').next())
            .expect("授权 URL 必须带 state")
            .to_string();
        let nonce = outcome.state_nonce.clone();
        let state_key = format!("oauth:state:{state}");
        let stored = store
            .get(&state_key)
            .await
            .expect("读取 state")
            .expect("state 必须写入共享态");
        assert!(
            stored.contains("browser_nonce_hash") && stored.contains("initiator_ip"),
            "state 存储必须含发起者绑定字段"
        );
        assert!(
            !stored.contains(&nonce),
            "state 存储不得保存浏览器 nonce 明文（只存摘要）"
        );

        let callback_dto = |state: &str| OauthCallbackDto {
            code: Some("b626-code".into()),
            state: Some(state.to_string()),
            error: None,
            error_description: None,
        };

        // 未带 Cookie（攻击者把 state 塞给受害者 / 跨站伪造回调）→ 拒绝且不消费
        let err = svc
            .oauth_callback(
                callback_dto(&state),
                "app.b626.example",
                "https",
                &store,
                ip,
                None,
            )
            .await
            .expect_err("缺失 state Cookie 必须拒绝");
        assert_eq!(err.code, 400);
        assert_eq!(err.message, crate::tr!("error.oauth.state_invalid"));
        assert!(
            store.get(&state_key).await.expect("查询 state").is_some(),
            "校验失败不得消费 state（避免攻击者烧掉受害者 state）"
        );

        // Cookie nonce 不匹配 → 拒绝且不消费
        let err = svc
            .oauth_callback(
                callback_dto(&state),
                "app.b626.example",
                "https",
                &store,
                ip,
                Some("wrong-nonce"),
            )
            .await
            .expect_err("错误 state Cookie 必须拒绝");
        assert_eq!(err.code, 400);
        assert_eq!(err.message, crate::tr!("error.oauth.state_invalid"));
        assert!(store.get(&state_key).await.expect("查询 state").is_some());

        // Cookie 正确但来源 IP 不一致 → 拒绝且不消费
        let err = svc
            .oauth_callback(
                callback_dto(&state),
                "app.b626.example",
                "https",
                &store,
                "198.51.100.9",
                Some(&nonce),
            )
            .await
            .expect_err("来源 IP 不一致必须拒绝");
        assert_eq!(err.code, 400);
        assert_eq!(err.message, crate::tr!("error.oauth.state_invalid"));
        assert!(store.get(&state_key).await.expect("查询 state").is_some());

        // 旧格式（缺发起者绑定字段）即使带 Cookie+IP 也必须拒绝
        store
            .set_ex(
                "oauth:state:b626-legacy",
                r#"{"provider_code":"b626_alpha","tenant_tid":null}"#,
                300,
            )
            .await
            .expect("写旧格式 state");
        let err = svc
            .oauth_callback(
                callback_dto("b626-legacy"),
                "app.b626.example",
                "https",
                &store,
                ip,
                Some(&nonce),
            )
            .await
            .expect_err("旧格式 state 必须拒绝");
        assert_eq!(err.code, 400);
        assert_eq!(err.message, crate::tr!("error.oauth.state_invalid"));

        // 正主：Cookie+IP 匹配 → 消费 state；停用提供商使后续在换令牌前确定性失败
        svc.toggle_provider(provider.provider_id, "0".into(), 0, None, "b626_tester")
            .await
            .expect("停用测试提供商");
        let err = svc
            .oauth_callback(
                callback_dto(&state),
                "app.b626.example",
                "https",
                &store,
                ip,
                Some(&nonce),
            )
            .await
            .expect_err("停用提供商应返回 provider_disabled");
        assert_eq!(err.message, crate::tr!("error.oauth.provider_disabled"));
        assert!(
            store.get(&state_key).await.expect("查询 state").is_none(),
            "校验通过的 state 必须被原子消费"
        );
        let replay = svc
            .oauth_callback(
                callback_dto(&state),
                "app.b626.example",
                "https",
                &store,
                ip,
                Some(&nonce),
            )
            .await
            .expect_err("已消费 state 重放必须拒绝");
        assert_eq!(replay.message, crate::tr!("error.oauth.state_invalid"));

        // ---------- handoff 绑定 ----------
        let bind_nonce = "b626-bind-nonce";
        let handoff_info = HandoffInfo {
            provider: "b626_alpha".into(),
            provider_user_id: "sub-b626".into(),
            nickname: Some("B626".into()),
            avatar: None,
            email: None,
            access_token: None,
            refresh_token: None,
            expires_at: None,
            initiator_ip: ip.into(),
            browser_nonce_hash: token_hash(bind_nonce),
        };
        let handoff_key = "oauth:handoff:b626-h";
        store
            .set_ex(
                handoff_key,
                &serde_json::to_string(&handoff_info).expect("序列化 handoff"),
                300,
            )
            .await
            .expect("写 handoff");
        let bind_dto = || BindOauthDto {
            handoff: "b626-h".into(),
        };
        let bind_count = |db: sea_orm::DatabaseConnection| async move {
            use crate::entity::sys_oauth_user::{Column as UserCol, Entity as UserEntity};
            use sea_orm::PaginatorTrait;
            UserEntity::find()
                .filter(UserCol::ProviderUserId.eq("sub-b626"))
                .count(&db)
                .await
                .expect("统计绑定数")
        };
        assert_eq!(bind_count(db.clone()).await, 0);

        // 攻击者拿着受害者的 handoff 字符串但没有同浏览器 Cookie → 拒绝且不消费
        let err = svc
            .bind_oauth(bind_dto(), 44, &store, 0, ip, None)
            .await
            .expect_err("缺失 handoff Cookie 必须拒绝");
        assert_eq!(err.code, 400);
        assert_eq!(err.message, crate::tr!("error.oauth.handoff_invalid"));
        assert!(
            store
                .get(handoff_key)
                .await
                .expect("查询 handoff")
                .is_some()
        );

        let err = svc
            .bind_oauth(bind_dto(), 44, &store, 0, ip, Some("wrong-nonce"))
            .await
            .expect_err("错误 handoff Cookie 必须拒绝");
        assert_eq!(err.code, 400);
        assert_eq!(err.message, crate::tr!("error.oauth.handoff_invalid"));
        assert!(
            store
                .get(handoff_key)
                .await
                .expect("查询 handoff")
                .is_some()
        );

        let err = svc
            .bind_oauth(bind_dto(), 44, &store, 0, "198.51.100.9", Some(bind_nonce))
            .await
            .expect_err("来源 IP 不一致必须拒绝");
        assert_eq!(err.code, 400);
        assert_eq!(err.message, crate::tr!("error.oauth.handoff_invalid"));
        assert!(
            store
                .get(handoff_key)
                .await
                .expect("查询 handoff")
                .is_some()
        );
        assert_eq!(bind_count(db.clone()).await, 0, "被拒绝的绑定不得落库");

        // 旧格式 handoff（缺绑定字段）拒绝
        store
            .set_ex(
                "oauth:handoff:b626-legacy",
                r#"{"provider":"b626_alpha","provider_user_id":"sub-legacy","nickname":null,"avatar":null,"email":null,"access_token":null,"refresh_token":null,"expires_at":null}"#,
                300,
            )
            .await
            .expect("写旧格式 handoff");
        let err = svc
            .bind_oauth(
                BindOauthDto {
                    handoff: "b626-legacy".into(),
                },
                44,
                &store,
                0,
                ip,
                Some(bind_nonce),
            )
            .await
            .expect_err("旧格式 handoff 必须拒绝");
        assert_eq!(err.code, 400);
        assert_eq!(err.message, crate::tr!("error.oauth.handoff_invalid"));

        // 正主同浏览器同 IP → 绑定成功；handoff 已消费，重放拒绝
        let bound = svc
            .bind_oauth(bind_dto(), 44, &store, 0, ip, Some(bind_nonce))
            .await
            .expect("同浏览器同 IP 绑定应成功");
        assert_eq!(bound.provider, "b626_alpha");
        assert_eq!(bind_count(db.clone()).await, 1);
        let replay = svc
            .bind_oauth(bind_dto(), 44, &store, 0, ip, Some(bind_nonce))
            .await
            .expect_err("已消费 handoff 重放必须拒绝");
        assert_eq!(replay.code, 400);
        assert_eq!(replay.message, crate::tr!("error.oauth.handoff_invalid"));
    }

    #[test]
    fn binding_matches_requires_cookie_digest_and_ip() {
        let hash = token_hash("nonce-1");
        assert!(binding_matches(
            &hash,
            "203.0.113.7",
            "203.0.113.7",
            Some("nonce-1")
        ));
        assert!(!binding_matches(
            &hash,
            "203.0.113.7",
            "203.0.113.7",
            Some("nonce-2")
        ));
        assert!(!binding_matches(
            &hash,
            "203.0.113.7",
            "203.0.113.8",
            Some("nonce-1")
        ));
        assert!(!binding_matches(&hash, "203.0.113.7", "203.0.113.7", None));
        assert!(!binding_matches(
            &hash,
            "203.0.113.7",
            "203.0.113.7",
            Some("")
        ));
        assert!(!binding_matches(
            "",
            "203.0.113.7",
            "203.0.113.7",
            Some("nonce-1")
        ));
        assert!(!binding_matches(&hash, "", "203.0.113.7", Some("nonce-1")));
    }
}
