//! 单点登录 / OIDC Provider（SSO server 角色）Service 层
//!
//! 本系统作为**授权服务器**，向企业内部已注册应用（sys_oauth_client）签发令牌。
//! 采用 OAuth2.1 风格的授权码流程 + **强制 PKCE(S256)**，ID Token 以 **HS256 对称密钥**
//! （每客户端独立 `id_token_secret`）签发，无 JWKS。
//!
//! 端点：
//! - `discovery(base)`            → OIDC 发现文档（bare JSON）
//! - `authorize(params, ...)`     → 解析会话 Cookie → 校验 client/redirect_uri/PKCE/scope →
//!   需要同意则引导至同意页，否则签发一次性授权码 → 302 回跳
//! - `token(params, ...)`         → 校验 client_secret + 一次性授权码 + PKCE → 签发 access/id token
//! - `userinfo(bearer, ...)`      → 校验 access_token（须为本模块签发）→ 按 scope 返回身份声明
//! - `consent_redirect(user, ...)`→ 同意页批准：记录授权 + 签发授权码 → 回跳
//! - 客户端 CRUD：分页 / 详情 / 新增 / 修改 / 批量删除 / 启停
//!
//! 安全红线：
//! - 明文 client_secret 仅创建时返回一次，落库只存 SHA-256 摘要；id_token_secret 永不外泄；
//! - 授权码一次性（共享态原子 GETDEL + 短 TTL），绑定 client_id + redirect_uri + code_challenge；
//! - PKCE 强制 S256（拒绝 plain / 缺失）；redirect_uri **精确匹配**白名单（防开放重定向）；
//! - token / userinfo 错误按 RFC 6749/7591 返回 `{"error","error_description"}`（bare JSON，非信封）。
//!
//! 分层约束：不依赖 axum/tower；SharedStore / JwtConfig / SsoConfig 由调用方注入。

use async_trait::async_trait;
use base64::Engine as _;
use sea_orm::DatabaseConnection;
use sea_orm::Set;
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
// B-1：delete_clients 需在单事务内完成级联（begin/commit），故引入 TransactionTrait
use sea_orm::TransactionTrait;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use ts_rs::TS;
use utoipa::{IntoParams, ToSchema};

use crate::common::datetime;
use crate::common::error::ServiceError;
use crate::common::i18n::pick;
// 令牌绑定归属判定的结局通道（五档不得互相同形；计数 + 首告 + `/metrics` 同源）
use crate::common::token_binding::{self, RevokeTally, Site, Verdict};
use crate::config::settings::SsoConsentTicketMode;
use crate::config::{JwtConfig, SsoConfig};
use crate::entity::sys_oauth_client::{ActiveModel as ClientActiveModel, Model as ClientModel};
use crate::jwt::claims::JwtUtils;
use crate::repository::sys_oauth_client::SysOauthClientRepository;
use crate::repository::sys_oauth_consent::SysOauthConsentRepository;
use crate::shared_store::{SharedStore, StoreError};

/// 授权码 Redis key 前缀
const CODE_KEY_PREFIX: &str = "sso:code:";
/// access_token（不透明令牌，v4-P0-A）Redis key 前缀：key = `sso:at:{sha256(token)}`
const AT_KEY_PREFIX: &str = "sso:at:";
/// 用户 → 已签发 SSO access_token 集合（v4-F2）：登出/强退/改密时按用户全量吊销
const USER_AT_KEY_PREFIX: &str = "sso:user_at:";
/// 登录会话索引（v3-P0-B）：`sso:sess:{uid}` = Set(token_hash)，end_session 时定位该用户全部登录会话
const SESS_KEY_PREFIX: &str = "sso:sess:";
/// 在线会话键前缀：`online:{token_hash}` → `OnlineSession` JSON（含 user_id，供丢索引兜底扫描）
const ONLINE_KEY_PREFIX: &str = "online:";
/// v5-D3：refresh_token（不透明令牌）Redis key 前缀：key = `sso:rt:{sha256(token)}`
const RT_KEY_PREFIX: &str = "sso:rt:";
/// v5-D3：用户 → 已签发 refresh_token 集合：登出/强退/改密时按用户全量吊销
const USER_RT_KEY_PREFIX: &str = "sso:user_rt:";
/// v5-D9：同意票据 Redis key 前缀（`key = sso:consent_ticket:{ticketId}`）。
///
/// 票据是**服务端真相**（随机 id + 票面 JSON + TTL），不引入新的签名密钥——
/// 与 webauthn 挑战态"SETEX + TTL"同法，避免"多一把密钥要轮换/要保管"的额外负担。
const CONSENT_TICKET_KEY_PREFIX: &str = "sso:consent_ticket:";
/// client_id 保留字（v4 §1.3）：禁止与协议自身命名空间/常见系统字冲突。
/// 注意：与平台 jwt.audience / jwt.issuer 的碰撞校验是**动态比对配置**（见 add_client），
/// 静态表只兜底通用保留字，不兜底可配置值。
const RESERVED_CLIENT_IDS: &[&str] = &[
    "sso", "oidc", "oauth", "oauth2", "admin", "system", "api", "internal", "stepby",
];

// ==================== 对外 DTO / VO ====================

/// 客户端出参 VO（脱敏：不含 client_secret / client_secret_hash / id_token_secret）
///
/// 属「应用私有 API」（我方 SPA 消费）→ camelCase + ts-rs 导出，前端复用生成类型。
#[derive(Debug, Clone, Serialize, ToSchema, TS)]
#[serde(rename_all = "camelCase")]
#[ts(export, export_to = "SsoClientVo.ts", rename_all = "camelCase")]
#[schema(as = SsoClientVo)]
pub struct SsoClientVo {
    pub sso_client_id: i64,
    pub client_id: String,
    pub client_name: String,
    pub logo_uri: String,
    pub redirect_uris: Vec<String>,
    pub scopes: Vec<String>,
    pub grant_types: Vec<String>,
    /// v5-D2：ID Token 签名算法（RS256/HS256）
    pub id_token_alg: String,
    /// v5-D5：subject 标识类型（public/pairwise）
    pub subject_type: String,
    /// v5-D5：sector 聚合标识（https URL；NULL = 以 client_id 为 salt）
    pub sector_identifier_uri: Option<String>,
    pub consent_required: String,
    pub enabled: String,
    pub remark: Option<String>,
    pub create_time: Option<String>,
}

/// 客户端分页查询条件
#[derive(Debug, Clone, Deserialize, ToSchema, TS, IntoParams)]
#[serde(rename_all = "camelCase")]
#[ts(export, export_to = "SsoClientQueryDto.ts", rename_all = "camelCase")]
#[schema(as = SsoClientQueryDto)]
pub struct SsoClientQueryDto {
    #[serde(default)]
    #[ts(optional)]
    pub page_num: Option<u64>,
    #[serde(default)]
    #[ts(optional)]
    pub page_size: Option<u64>,
    #[serde(default)]
    #[ts(optional)]
    pub client_name: Option<String>,
    #[serde(default)]
    #[ts(optional)]
    pub client_id: Option<String>,
    #[serde(default)]
    #[ts(optional)]
    pub enabled: Option<String>,
}

/// 客户端新增/修改入参
#[derive(Debug, Clone, Deserialize, ToSchema, TS)]
#[serde(rename_all = "camelCase")]
#[ts(export, export_to = "SsoClientUpsertDto.ts", rename_all = "camelCase")]
#[schema(as = SsoClientUpsertDto)]
pub struct SsoClientUpsertDto {
    /// 修改时必填（内部主键）；新增时忽略
    #[serde(default)]
    pub sso_client_id: i64,
    /// 公开标识：新增可留空自动生成；修改必填且不可改
    #[serde(default)]
    #[ts(optional)]
    pub client_id: Option<String>,
    pub client_name: String,
    #[serde(default)]
    #[ts(optional)]
    pub logo_uri: Option<String>,
    pub redirect_uris: Vec<String>,
    pub scopes: Vec<String>,
    #[serde(default)]
    #[ts(optional)]
    pub grant_types: Option<Vec<String>>,
    /// v5-D2：ID Token 签名算法（RS256/HS256，默认 RS256；改回 HS256 用 id_token_secret 对称验签）
    #[serde(default)]
    #[ts(optional)]
    pub id_token_alg: Option<String>,
    /// v5-D5：subject 标识类型（public/pairwise，默认 public；**切换会使已发令牌的
    /// sub 变化，RP 侧视为新用户**——修改时后端强制确认提示由前端承担）
    #[serde(default)]
    #[ts(optional)]
    pub subject_type: Option<String>,
    /// v5-D5：sector 聚合标识（https URL；pairwise 下同 sector 的多个 RP 获得相同
    /// sub；留空 = 以 client_id 为 salt）
    #[serde(default)]
    #[ts(optional)]
    pub sector_identifier_uri: Option<String>,
    #[serde(default)]
    #[ts(optional)]
    pub consent_required: Option<String>,
    #[serde(default)]
    #[ts(optional)]
    pub enabled: Option<String>,
    #[serde(default)]
    #[ts(optional)]
    pub remark: Option<String>,
}

/// 新增结果：明文 client_secret 仅此一次返回
#[derive(Debug, Clone, Serialize, ToSchema, TS)]
#[serde(rename_all = "camelCase")]
#[ts(
    export,
    export_to = "SsoClientCreateResult.ts",
    rename_all = "camelCase"
)]
#[schema(as = SsoClientCreateResult)]
pub struct SsoClientCreateResult {
    pub client_id: String,
    pub client_secret: String,
    pub client: SsoClientVo,
}

/// SSO D9：`client_secret` 轮换结果（**新密钥明文仅此一次返回**，不落库）。
///
/// 与 [`SsoClientCreateResult`] 刻意分开：轮换**不**回带 client 详情（避免与
/// `edit` 语义混淆），调用方拿到明文后应立即写入 RP 配置。
#[derive(Debug, Clone, Serialize, ToSchema, TS)]
#[serde(rename_all = "camelCase")]
#[ts(
    export,
    export_to = "SsoClientRotateResult.ts",
    rename_all = "camelCase"
)]
#[schema(as = SsoClientRotateResult)]
pub struct SsoClientRotateResult {
    pub client_id: String,
    pub client_secret: String,
}

// ==================== OIDC 端点内部结构 ====================

/// 授权码 Redis 绑定（一次性，绑定 client + redirect_uri + PKCE challenge）
#[derive(Debug, Clone, Serialize, Deserialize)]
struct CodeBinding {
    client_id: String,
    user_id: i64,
    username: String,
    /// 昵称（v4 §6，issue_code_redirect 时查 sys_user 填充；旧绑定 JSON 缺省空串）
    #[serde(default)]
    nick_name: String,
    /// 邮箱（v4 §6，email scope 数据链路）
    #[serde(default)]
    email: String,
    /// access_token 的 SHA-256 哈希（v4 C7：ID Token 的 at_hash 计算用；兑换时写入）
    #[serde(default)]
    access_token_hash: String,
    /// v5-E5：用户是否启用 TOTP（authorize 时点快照 → ID Token acr/amr claim；
    /// 旧绑定 JSON 缺省 false）
    #[serde(default)]
    totp_enabled: bool,
    /// v5-N2 Phase 1：租户 ID（会话用户所属租户，当前恒 0；Phase 2 隔离过滤键）
    #[serde(default)]
    tid: i64,
    redirect_uri: String,
    scope: Vec<String>,
    code_challenge: String,
    nonce: Option<String>,
    auth_time: i64,
}

/// access_token 绑定（v4-P0-A：access_token 为**不透明令牌**，本结构是其唯一载体，
/// 存于 `sso:at:{sha256(token)}`；平台业务路由对不透明串在 JWT 解码阶段即 401，天然隔离）
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct AccessBinding {
    client_id: String,
    /// 租户维度定向吊销需要读它（b282 T1：`revoke_tenant_sessions` 按 tid 扫描 AT 绑定）
    pub(crate) user_id: i64,
    username: String,
    /// 昵称（v4 §6：name claim 用昵称而非登录名，避免向 RP 泄漏工号/内部登录名）
    #[serde(default)]
    nick_name: String,
    /// 邮箱（v4 §6：email scope 的真实数据链路，token 签发时查 sys_user 写入）
    #[serde(default)]
    email: String,
    scope: Vec<String>,
    /// 用户认证时刻（UTC 秒，v3 P1'-1：取登录 JWT 的 iat，而非授权时刻）
    #[serde(default)]
    auth_time: i64,
    /// v5-N2 Phase 1：租户 ID（随码继承；旧绑定 JSON 缺省 0）
    /// b282 T1：`revoke_tenant_sessions` 按 tid 扫描 AT 绑定时需要读它
    #[serde(default)]
    pub(crate) tid: i64,
    /// 绝对过期时刻（UTC 秒；SharedStore trait 无 TTL 读取语义，内省/exp 判定改由
    /// 绑定值自带：issue_access_token 写入 now + at_ttl）。旧绑定 JSON 缺省 None——
    /// 内省按 fail-safe 返回 inactive（RFC 7662 允许保守不报告），RT 校验放行
    /// （底层键 TTL / expire_at 列仍在物理过期该键，兜底不缺失）。
    #[serde(default)]
    exp_at: Option<i64>,
}

/// v5-D3：refresh_token 绑定（不透明令牌，存于 `sso:rt:{sha256(token)}`）。
/// 与 AccessBinding 同构（scope/身份快照），轮换式使用：每次刷新旧 RT 原子作废、签发新 RT。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct RefreshBinding {
    client_id: String,
    /// 用户 ID（租户踢线按 legacy 回查 `sys_user.tenant_id` 时需要）
    pub(crate) user_id: i64,
    username: String,
    #[serde(default)]
    nick_name: String,
    #[serde(default)]
    email: String,
    scope: Vec<String>,
    /// 用户认证时刻（继承授权码绑定的 auth_time，id_token 重签保持一致）
    #[serde(default)]
    auth_time: i64,
    /// 租户 ID（租户踢线按此精确匹配；旧绑定缺省 0 时回退用户归属查询）
    #[serde(default)]
    pub(crate) tid: i64,
    /// 绝对过期时刻（UTC 秒；issue_refresh_token 写入 now + rt_ttl）。RT 轮换消费时
    /// 与 now 比对即可判定过期（原 Redis TTL 自动过期的等价承载）。旧绑定缺省 None
    /// 时放行——redis 档键 TTL 与 local 档 expire_at 列仍负责物理过期，兜底不缺失。
    #[serde(default)]
    exp_at: Option<i64>,
    /// 认证强度快照（批八十五 项 E）：**必须随绑定持久化**，不得在刷新重建时补一个常量。
    ///
    /// 立项原因是实测的缺陷：本结构原先没有这一位，`refresh` 用 `RefreshBinding` 重建
    /// `CodeBinding` 时把 `totp_enabled` 写死 `false`，而 id_token 的 `acr`/`amr`（v5-E5，
    /// 见本文件下方签发处）正是按那一位派生的 ⇒ **TOTP 用户在第一次静默刷新后，认证强度
    /// 声明从 `mfa`/`[pwd,totp]` 静默降为 `pwd`/`[pwd]`**——按 acr 判定强度的 RP 会拿到
    /// 一个"更弱但其实没变"的错误事实（要么误放行弱认证，要么误拒强认证用户）。
    ///
    /// `#[serde(default)]` = false 是**存量绑定的现状**且方向诚实：旧绑定里我们不知道
    /// 有没有 TOTP，宁可不声明 mfa，也不得凭空造一个强认证声明出来。
    #[serde(default)]
    totp_enabled: bool,
}

/// id_token 的认证强度声明（v5-E5，RFC 8176 `acr` / OIDC `amr`）——单点事实源。
///
/// 抽成函数的原因不是复用，而是**判据要能真判到这一支**：逻辑写在 `if/else` 里时，测试只能
/// 复刻同一份 `if/else` 自证（恒等式当证据）。批八十五 项 E 的缺陷正落在这条链的上游
/// （快照没随 RT 走），所以 acr/amr 的取值必须由生产码自己给出、由单测直接驱动。
fn auth_strength(totp_enabled: bool) -> (&'static str, &'static [&'static str]) {
    if totp_enabled {
        ("mfa", &["pwd", "totp"])
    } else {
        ("pwd", &["pwd"])
    }
}

/// authorize 请求参数（由 handler 从 query 解出后传入）
#[derive(Debug, Clone)]
pub struct AuthorizeParams {
    pub client_id: String,
    pub redirect_uri: Option<String>,
    pub response_type: String,
    pub scope: String,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    /// v5-D4：OIDC Core §3.1.2.1 prompt（空格分隔；`login`=强制重认证，
    /// `none`=纯静默模式——任何交互需求都以 error 回跳，绝不出现登录/同意页）
    pub prompt: Option<String>,
    /// v5-D4：重认证阈值（秒）——auth_time 距今超过该值须重新认证（RFC 6749 扩展）
    pub max_age: Option<i64>,
    /// v5-D4：期望认证强度（宽松语义：acr 满足度以 id_token.acr 真实声明为准——v5-E5
    /// 已按用户 TOTP 启用状态真实签发 acr/amr；不满足时 RP 可依 claims essential 拒绝）
    pub acr_values: Option<String>,
}

/// consent 批准入参（同意页回传，属「应用私有 API」→ camelCase + ts-rs 导出；
/// 其字段值最终须与 authorize 的 OIDC 参数对齐，故在 service 内以 snake_case 落库）
#[derive(Debug, Clone, Deserialize, ToSchema, TS)]
#[serde(rename_all = "camelCase")]
#[ts(export, export_to = "SsoConsentDto.ts", rename_all = "camelCase")]
#[schema(as = SsoConsentDto)]
pub struct ConsentDto {
    pub client_id: String,
    #[serde(default)]
    #[ts(optional)]
    pub redirect_uri: Option<String>,
    pub scope: String,
    #[serde(default)]
    #[ts(optional)]
    pub state: Option<String>,
    #[serde(default)]
    #[ts(optional)]
    pub nonce: Option<String>,
    #[serde(default)]
    #[ts(optional)]
    pub code_challenge: Option<String>,
    #[serde(default)]
    #[ts(optional)]
    pub code_challenge_method: Option<String>,
    pub approved: bool,
    /// 用户认证时刻（登录 JWT 的 iat，v3 P1'-1）：由前端从 Operator 身份透传；
    /// 缺省回退为当前时间（仅影响存量旧前端的 auth_time 精度，不阻断流程）
    #[serde(default)]
    #[ts(optional)]
    pub auth_time: Option<i64>,
    /// v5-D9：同意票据（`[sso].consent_ticket = required` 时必填；`off` 档被完全忽略）。
    ///
    /// 由 `authorize` 在判定需同意时签发、经 `/sso-consent?ticket=...` 交前端回传；
    /// 服务端据此比对"回显参数是否与票面逐字一致"，从而封堵"同意参数被中间人篡改"。
    #[serde(default)]
    #[ts(optional)]
    pub ticket: Option<String>,
}

/// v5-D9 同意票据的**票面**（存 Redis；`off` 档不产生）。
///
/// 只放"需要与提交值逐字比对"的参数 + 发起用户：票据**不携带**任何可被外部推导的密钥材料，
/// 校验完全在服务端完成（`redirect_uri` 存**已解析**值，`scope` 存**规范化**串）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsentTicket {
    /// 发起 authorize 的用户（防"拿别人的票"）
    user_id: i64,
    client_id: String,
    /// **已解析**的回调地址（经白名单精确匹配后的服务端权威值）
    redirect_uri: String,
    /// **规范化**的 scope（空格连接的已授予集合）
    scope: String,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    nonce: Option<String>,
    code_challenge: String,
    code_challenge_method: String,
}

/// 票面与本次提交参数的**逐字比对**（纯函数，便于不依赖 Redis 直接单测）。
///
/// 归一规则仅有"`None` 与空串等价"（前端 `q()` 对缺失 query 返回空串/undefined，二者语义相同）；
/// **不做**大小写/顺序/子集等模糊等价——任何实质差异都必须拒绝（可证伪"改了参数即 400"）。
#[allow(clippy::too_many_arguments)]
fn consent_ticket_matches(
    ticket: &ConsentTicket,
    user_id: i64,
    client_id: &str,
    redirect_uri: &str,
    scope: &str,
    state: Option<&str>,
    nonce: Option<&str>,
    code_challenge: &str,
    code_challenge_method: &str,
) -> bool {
    let norm = |v: Option<&str>| v.unwrap_or_default().to_string();
    ticket.user_id == user_id
        && ticket.client_id == client_id
        && ticket.redirect_uri == redirect_uri
        && ticket.scope == scope
        && norm(ticket.state.as_deref()) == norm(state)
        && norm(ticket.nonce.as_deref()) == norm(nonce)
        && ticket.code_challenge == code_challenge
        && ticket.code_challenge_method == code_challenge_method
}

/// /sso/token 请求参数 —— **OAuth2/OIDC 协议面**（外部 RP 用标准客户端库调用），
/// 参数名由 RFC 6749 强制固定为 snake_case，不参与 camelCase / ts-rs 转换。
#[derive(Debug, Clone, Deserialize, Default, ToSchema)]
pub struct TokenParams {
    /// grant_type：token 端点必填；revoke 端点无此字段（serde default 兼容共用结构）
    #[serde(default)]
    pub grant_type: String,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub redirect_uri: Option<String>,
    /// client_id / client_secret 支持两种认证方式（RFC 6749 §2.3）：
    /// `client_secret_post`（表单字段）与 `client_secret_basic`（Authorization: Basic 头，
    /// 由 handler 解析合并进本结构，v3 P1'-5）。二者均可能为 None，由 token() 统一校验。
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub client_secret: Option<String>,
    #[serde(default)]
    pub code_verifier: Option<String>,
    /// v5-D3：refresh_token grant 的刷新令牌（grant_type=refresh_token 时必填）
    #[serde(default)]
    pub refresh_token: Option<String>,
    /// v5-D3：RFC 7009 吊销请求的 token 参数（/sso/revoke 用）
    #[serde(default)]
    pub token: Option<String>,
}

/// /sso/token 成功响应（bare JSON）—— **协议面**，字段名由 OIDC 规范固定为 snake_case。
#[derive(Debug, Clone, Serialize)]
pub struct TokenResult {
    pub access_token: String,
    pub token_type: &'static str,
    pub expires_in: u64,
    pub scope: String,
    pub id_token: String,
    /// v5-E2：授权用户名（审计用，登录日志记录"SSO 令牌签发"事件的主体；
    /// 多一个响应字段对标准 RP 客户端无害）
    pub user_name: String,
    /// v5-N2 Phase 2：授权用户的租户 ID（**仅服务端审计使用**，写入 sys_logininfor；
    /// `skip_serializing` 保证不改变 /sso/token 协议响应体）
    #[serde(skip_serializing)]
    pub tenant_id: i64,
    /// 台账 F-8：授权用户主键（**仅服务端审计使用**，写入 sys_logininfor.user_id 做不可变强关联；
    /// `skip_serializing` 保证不改变 /sso/token 协议响应体）
    #[serde(skip_serializing)]
    pub user_id: i64,
    /// v5-D3：刷新令牌（不透明串；仅 grant_types 含 refresh_token 的客户端签发时出现）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    /// v5-D3：refresh_token 有效期（秒；与 refresh_token 成对出现）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_expires_in: Option<u64>,
}

/// OAuth/OIDC 错误（bare JSON：`{"error","error_description"}`），非信封、非 ServiceError
#[derive(Debug, Clone)]
pub struct OidcError {
    pub code: &'static str,
    pub description: String,
}

impl OidcError {
    pub(crate) fn new(code: &'static str, description: impl Into<String>) -> Self {
        Self {
            code,
            description: description.into(),
        }
    }
}

/// 令牌吊销所需的共享态能力（`revoke_token` 只依赖这两件事）。
///
/// 单独抽 trait 是为了让"删除失败必须上抛"能被**注入式**判据证伪：`SharedStore` 有
/// 三十余个方法，为测两条失败分支实现整张 trait，写出来的桩与生产行为没有关系，
/// 还会随 trait 增长长期腐化。
#[async_trait]
trait TokenRevokeOps: Send + Sync {
    async fn del(&self, keys: &[String]) -> Result<u64, StoreError>;
    async fn set_rem(&self, key: &str, member: &str) -> Result<(), StoreError>;
}

#[async_trait]
impl TokenRevokeOps for dyn SharedStore {
    async fn del(&self, keys: &[String]) -> Result<u64, StoreError> {
        SharedStore::del(self, keys).await
    }
    async fn set_rem(&self, key: &str, member: &str) -> Result<(), StoreError> {
        SharedStore::set_rem(self, key, member).await
    }
}

/// 吊销一个令牌：删除绑定键（AT 一并删在线会话），再从用户索引摘除。
///
/// **删除失败必须上抛**：调用方拿到 200 就会宣布"已吊销"，而绑定还在 = 令牌仍可用，
/// 比吊销本身失败更坏。RFC 7009 允许客户端重试，且重试幂等——绑定已删时下一次调用
/// 落到另一分支并因键不存在直接返回 Ok。
///
/// 索引摘除失败只留痕不上抛：绑定已删 ⇒ 该令牌确定失效，索引里留下的是悬空成员，
/// `revoke_all_for_user` 的 EXISTS 悬空自愈会清掉；与 `revoke_user_client_tokens`
/// 对 `set_rem` 失败的既有口径一致（两处若口径相反，运维只能按调用路径猜语义）。
async fn purge_token<S: TokenRevokeOps + ?Sized>(
    store: &S,
    binding_key: String,
    online_key: Option<String>,
    index_key: Option<String>,
    token_hash: &str,
) -> Result<(), OidcError> {
    let mut keys = vec![binding_key];
    if let Some(online) = online_key {
        keys.push(online);
    }
    store.del(&keys).await.map_err(|e| {
        tracing::error!(error = %e, "SSO 令牌吊销失败：绑定未删除（令牌仍然可用）");
        OidcError::new("server_error", crate::tr!("error.common.cache_failed"))
    })?;
    if let Some(index_key) = index_key
        && let Err(e) = store.set_rem(&index_key, token_hash).await
    {
        tracing::warn!(error = %e, "SSO 令牌索引移除失败（绑定已删，悬空成员由全量吊销自愈）");
    }
    Ok(())
}

/// authorize 处理结果（供 handler 决定跳转 / 报错）
#[derive(Debug)]
pub enum AuthorizeOutcome {
    /// 302 到给定绝对/相对 URL（携带 code 或 error 参数）
    Redirect(String),
    /// 未登录：302 到前端登录页（handler 负责拼 `/login?redirect=<相对 authorize 路径>`）
    NeedLogin,
    /// 需用户同意：携带同意页所需的回显参数（handler 拼前端 /sso-consent URL）
    NeedConsent(Box<ConsentEcho>),
    /// 不可回跳的硬错误（client_id 不存在 / redirect_uri 不在白名单等）
    HardError(ServiceError),
}

/// 同意页回显参数
#[derive(Debug, Clone)]
pub struct ConsentEcho {
    pub client_id: String,
    pub client_name: String,
    pub logo_uri: String,
    pub scopes: Vec<String>,
    pub redirect_uri: String,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: String,
    /// v5-D9：同意票据（仅 `[sso].consent_ticket = required` 时下发；`off` 恒 `None`
    /// ⇒ 关闭态同意页查询串与改造前逐字一致）。
    pub ticket: Option<String>,
}

/// 用户"已授权应用"条目（v4-R8 自助撤销授权页）。
/// client_name 取同意时的**快照**（客户端改名不追溯篡改用户已见的授权对象）。
#[derive(Debug, Clone, Serialize, ToSchema, TS)]
#[serde(rename_all = "camelCase")]
#[ts(export, export_to = "SsoGrantVo.ts", rename_all = "camelCase")]
pub struct SsoGrantVo {
    pub client_id: String,
    pub client_name: String,
    pub scopes: Vec<String>,
    /// 授权时刻（yyyy-MM-dd HH:mm:ss）；存量旧记录可能为空
    pub consented_at: Option<String>,
}

// ==================== Service ====================

/// SSO / OIDC Provider 服务。
///
/// `Clone`：仅由 `DatabaseConnection` + `String`/`Vec<String>` 组成（仓储与连接均已 `Clone`），
/// 克隆即共享同一连接池句柄，无状态复制语义 —— 供 `AppState` 同时注入多个消费方
/// （如 GDPR 匿名化服务复用其令牌吊销链路）使用。
#[derive(Clone)]
pub struct SsoService {
    client_repo: SysOauthClientRepository,
    consent_repo: SysOauthConsentRepository,
    /// 主密钥（CONFIG_ENC_KEY，v3-P1'-4：id_token_secret 以 enc2: 信封加密存储）
    enc_key: String,
    /// 动态保留字（v4 §1.3）：平台 jwt.audience / jwt.issuer 等可配置值，
    /// 构造时由调用方从配置注入，add_client 时与静态表一并比对。
    reserved_ids: Vec<String>,
    /// IdP 会话 JWT 的最长寿命（秒，`jwt.expire_hours` 经钳制后的派生值）。
    ///
    /// b478 立案：`blacklist_user_sessions` 原用**硬编码 86_400**（24h）给拉黑条目定 TTL，
    /// 理由是"索引与 JWT 同 TTL，24h 足以覆盖任何在途会话"。这个前提只在
    /// `expire_hours <= 24` 时成立；把它配成 72（配置允许 1..=8760）后，
    /// 用户登出 → 拉黑 24h → 25h 后黑名单键过期 → **原 JWT 仍有 47h 有效期 ⇒ 会话复活**。
    /// 同一仓 `auth_service::logout` 用的是 `claims.exp` 精确 TTL，两处口径相反，
    /// 且常量方向是"短于真实寿命"⇒ fail-open。改为注入真实上限后，拉黑 TTL 恒 ≥ 会话寿命。
    session_ttl_secs: i64,
}

impl SsoService {
    pub fn new(db: DatabaseConnection, enc_key: String, reserved_ids: Vec<String>) -> Self {
        Self {
            client_repo: SysOauthClientRepository::new(db.clone()),
            consent_repo: SysOauthConsentRepository::new(db),
            enc_key,
            reserved_ids,
            // 未注入时的保守默认：24h（与注入前的行为逐字节等价，避免测试/工具构造点行为漂移）
            session_ttl_secs: 24 * 3600,
        }
    }

    /// 注入 IdP 会话 JWT 的真实寿命上限（秒），供跨端拉黑定 TTL。
    ///
    /// 调用点：`state::AppState::new`（值来自 `config.jwt.effective_expire_secs()`，
    /// 与 `auth_service` 的 online 键 TTL 同一派生函数，不手算）。
    /// 用 builder 而非改构造签名：`SsoService::new` 有测试与工具侧的既有调用点，
    /// 改签名会让"忘记注入"变成编译错误——这里刻意选择"漏注入时退化为旧行为"，
    /// 因为旧行为（24h）在默认配置（24h）下是对的，退化不产生新的安全倒退。
    pub fn with_session_ttl_secs(mut self, secs: u64) -> Self {
        // 0 表示"未配置/读失败"：保持默认而不是把 TTL 定成 0（那会让拉黑立即过期 = 完全不拉黑）
        if secs > 0 {
            self.session_ttl_secs = i64::try_from(secs).unwrap_or(24 * 3600);
        }
        self
    }

    /// 查询用户资料（昵称/邮箱，v4 §6 email scope 数据链路）。
    ///
    /// b478：**三态必须分开**——「用户真的没有邮箱」与「读库失败」不能同形。
    /// 原实现 `_ => (String::new(), String::new())` 把 `Err` 与 `None` 折叠成同一结果，
    /// 于是 DB 抖动时签发的 id_token 里 `email:""` + `email_verified:false`，
    /// RP 侧用户邮箱被清空，而日志里一行都没有——与"该用户没填邮箱"逐字节相同，
    /// 事后无法归因。现在读失败**上抛**（授权流程 503 可重试），
    /// 只有"查到了但没邮箱"才产出空串。
    async fn lookup_user_profile(&self, user_id: i64) -> Result<(String, String), ServiceError> {
        use sea_orm::EntityTrait;
        let found = crate::entity::sys_user::Entity::find_by_id(user_id)
            .one(self.client_repo.base().db())
            .await
            .map_err(|e| {
                tracing::error!(user_id, error = %e, "SSO 授权码阶段查用户资料失败（上抛而非空资料）");
                ServiceError::new(503, crate::tr!("error.common.cache_failed")).with_source(e)
            })?;
        Ok(match found {
            Some(u) => (u.nick_name.clone(), u.email.clone().unwrap_or_default()),
            // 用户被并发删除：授权码不该继续签发（否则 RP 拿到一个不存在的身份）
            None => {
                tracing::warn!(user_id, "SSO 授权码阶段用户已不存在，拒绝签发");
                return Err(ServiceError::unauthorized(&crate::tr!(
                    "error.auth.login_info_missing"
                )));
            }
        })
    }

    /// 解密客户端 id_token_secret（v3-P1'-4）。
    /// - `enc2:` 前缀 → AES-256-GCM 解密（主密钥 CONFIG_ENC_KEY）；
    /// - 明文（迁移期存量）→ 直接返回并记 warn，等待启动回填任务加密；
    /// - 主密钥未配置且存量明文 → 明文返回（与 config_enc_key 的 fail-open 策略一致）。
    fn decrypt_client_secret(&self, stored: &str) -> String {
        if crate::utils::crypto::is_encrypted(stored) {
            match crate::utils::crypto::decrypt_config_value(stored, &self.enc_key) {
                Ok(v) => return v,
                Err(e) => {
                    tracing::error!("id_token_secret 解密失败（主密钥错误或数据损坏）: {}", e)
                }
            }
        } else if !self.enc_key.is_empty() {
            tracing::warn!("检测到未加密的存量 id_token_secret，等待启动回填任务处理");
            return stored.to_string();
        }
        stored.to_string()
    }

    // -------------------- 发现文档 --------------------

    /// 构造 OIDC 发现文档（bare JSON）
    ///
    /// v4 §5：本函数仅在 SSO enabled 时被调用（handler 层已拦截 disabled → 404），
    /// 非标准字段 `sso_enabled` 已移除（不再向匿名调用者暴露内部开关状态）。
    pub fn discovery(&self, issuer: &str, config: &SsoConfig) -> serde_json::Value {
        let issuer = issuer.trim_end_matches('/');
        let mut doc = serde_json::json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{}/sso/authorize", issuer),
            "token_endpoint": format!("{}/sso/token", issuer),
            "userinfo_endpoint": format!("{}/sso/userinfo", issuer),
            "end_session_endpoint": format!("{}/sso/logout", issuer),
            // v5-D2：RS256 客户端公钥经 /sso/jwks 真实发布（kid=client_id）；
            // HS256 客户端仍按规范不发布公钥（对称密钥经注册通道分发）。
            "jwks_uri": format!("{}/sso/jwks", issuer),
            "response_types_supported": ["code"],
            "response_modes_supported": ["query"],
            // v5-D3：refresh_token grant 与 RFC 7009 吊销端点声明
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "revocation_endpoint": format!("{}/sso/revoke", issuer),
            "revocation_endpoint_auth_methods_supported": [
                "client_secret_basic", "client_secret_post"
            ],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256", "HS256"],
            "scopes_supported": ["openid", "profile", "email"],
            // v3-P1-7：同时声明 client_secret_basic（大量 RP 客户端库默认 Basic）
            "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic"],
            "code_challenge_methods_supported": ["S256"],
            // v4 §6：claims_supported 与 scopes_supported 自洽（email scope 有对应 claim）
            "claims_supported": [
                "sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "at_hash",
                "acr", "amr", "tid", "preferred_username", "name", "email", "email_verified"
            ],
        });
        // v5-D3 尾项（批次 4）：内省端点仅在开启时广告（RFC 8414 要求"广告了的端点必须真实可用"，
        // 故关闭态不出现——与端点本身 404 保持一致）。
        if config.introspection_enabled {
            doc["introspection_endpoint"] = serde_json::json!(format!("{}/sso/introspect", issuer));
            doc["introspection_endpoint_auth_methods_supported"] =
                serde_json::json!(["client_secret_basic", "client_secret_post"]);
        }
        doc
    }

    /// 解析 issuer：配置优先，回退请求 base_url
    pub fn resolve_issuer(&self, config: &SsoConfig, base_url: &str) -> String {
        if !config.issuer.trim().is_empty() {
            config.issuer.trim().to_string()
        } else {
            base_url.trim_end_matches('/').to_string()
        }
    }

    // -------------------- 授权端点 --------------------

    /// 处理 GET /sso/authorize
    ///
    /// `session_token` 为浏览器 `Admin-Token` Cookie 中的 JWT（未登录时为 None）。
    pub async fn authorize(
        &self,
        params: AuthorizeParams,
        session_token: Option<&str>,
        store: &Arc<dyn SharedStore>,
        jwt: &JwtConfig,
        config: &SsoConfig,
    ) -> Result<AuthorizeOutcome, ServiceError> {
        if !config.enabled {
            return Err(ServiceError::bad_request(&crate::tr!("error.sso.disabled")));
        }

        // 1. 解析会话（JWT 校验 + 黑名单）；未登录 → 引导登录。
        //    v5-D4：prompt=none 时改为向 RP 回跳 login_required（redirect_uri 可信前提下）。
        let identity = match self.resolve_session(session_token, store, jwt).await? {
            Some(id) => id,
            None => {
                if prompt_contains(&params, "none") {
                    // 回跳 error 前必须先确保 redirect_uri 可信（防开放重定向）
                    if let Some(ru) = self.validate_client_redirect_quiet(&params).await? {
                        return Ok(AuthorizeOutcome::Redirect(redirect_error_url(
                            Some(&ru),
                            &params.state,
                            "login_required",
                            &crate::tr!("error.sso.login_required"),
                        )));
                    }
                }
                return Ok(AuthorizeOutcome::NeedLogin);
            }
        };

        // 2. 校验客户端存在且启用
        let client = self
            .client_repo
            .find_by_client_id(&params.client_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.sso.client_not_found")))?;
        if client.enabled != "1" {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.sso.client_disabled"
            )));
        }
        // 2.1 租户归属（b478）：client 是**租户私有资源**（`sys_oauth_client.tenant_id`
        //     已参与集合读过滤，单条读写走 `tenant_allowed`；平台创建的为 0，对租户不可见）。
        //
        //     病根：协议面（authorize/consent/userinfo）此前完全不校验 client 的租户，
        //     与写侧 404 隔离口径**相反**——租户 A 建的 `client_id=x`，租户 B 的用户
        //     访问 `/sso/authorize?client_id=x` 能成功拿到授权码，A 的 RP 收到的是
        //     B 租户用户的身份（`CodeBinding.tid=B`），同时 B 用户能读到 A 的应用名/logo。
        //     写侧强隔离、读侧不设限 = 同一判据两套严格度。
        //
        //     语义：`tenant_allowed(identity.tid, client.tenant_id)` —— 平台操作者（tid=0）
        //     可授权任意客户端；租户用户只能授权**本租户**的客户端。平台级客户端
        //     （`tenant_id = 0`）对租户用户**不可用**：与"平台资源对租户不可见"一致，
        //     否则等于所有租户共用同一个 client_secret 边界。
        //
        //     对外口径：与"客户端不存在"**同一错误**（不泄露"这个 client 存在但属于别人"）。
        if !crate::common::tenant::tenant_allowed(identity.tid, client.tenant_id) {
            tracing::warn!(
                user_id = identity.user_id,
                user_tid = identity.tid,
                client_tid = client.tenant_id,
                client_id = %params.client_id,
                "SSO 授权请求跨租户（拒绝，与客户端不存在同一口径）"
            );
            return Err(ServiceError::not_found(&crate::tr!(
                "error.sso.client_not_found"
            )));
        }

        let whitelist: Vec<String> =
            decode_authz_list(&client.redirect_uris, "redirect_uris", &client.client_id);
        let client_scopes: Vec<String> =
            decode_authz_list(&client.scopes, "scopes", &client.client_id);

        // 3. redirect_uri 解析（精确匹配白名单）；缺失/不匹配均不可信 → 硬错误，
        //    遵循 RFC 6749 §4.1.2.1：redirect_uri 缺失或不匹配时 MUST NOT 自动回跳。
        let redirect_uri =
            match self.resolve_redirect_uri(params.redirect_uri.as_deref(), &whitelist) {
                Some(u) => u,
                None => {
                    return Ok(AuthorizeOutcome::HardError(ServiceError::bad_request(
                        &crate::tr!("error.sso.redirect_uri_not_allowed"),
                    )));
                }
            };

        // 4. response_type / PKCE / scope 校验（此时 redirect_uri 已可信，错误回跳给 RP）
        if params.response_type != "code" {
            return Ok(AuthorizeOutcome::Redirect(redirect_error_url(
                Some(&redirect_uri),
                &params.state,
                "unsupported_response_type",
                &crate::tr!("error.sso.response_type_unsupported"),
            )));
        }
        let code_challenge = match params.code_challenge.as_deref() {
            Some(c) if !c.is_empty() => c.to_string(),
            _ => {
                return Ok(AuthorizeOutcome::Redirect(redirect_error_url(
                    Some(&redirect_uri),
                    &params.state,
                    "invalid_request",
                    &crate::tr!("error.sso.pkce_required"),
                )));
            }
        };
        if params.code_challenge_method.as_deref() != Some("S256") {
            return Ok(AuthorizeOutcome::Redirect(redirect_error_url(
                Some(&redirect_uri),
                &params.state,
                "invalid_request",
                &crate::tr!("error.sso.pkce_method_unsupported"),
            )));
        }
        let requested_all: Vec<String> = split_scope(&params.scope);
        if !requested_all.iter().any(|s| s == "openid") {
            return Ok(AuthorizeOutcome::Redirect(redirect_error_url(
                Some(&redirect_uri),
                &params.state,
                "invalid_scope",
                &crate::tr!("error.sso.openid_scope_required"),
            )));
        }
        // v3-P1'-6（互操作）：未注册/未知 scope **忽略**而非整体拒绝——主流 OIDC 客户端库
        // 默认请求 offline_access/address/phone 等，严格子集校验会让授权莫名失败。
        // 仅当忽略后没有任何有效 scope 时才报 invalid_scope。实际授予集合必须与
        // 同意页展示、code 绑定、token 响应三处一致（v4 §R4）。
        let requested: Vec<String> = requested_all
            .into_iter()
            .filter(|r| client_scopes.iter().any(|a| a == r))
            .collect();
        if requested.is_empty() {
            return Ok(AuthorizeOutcome::Redirect(redirect_error_url(
                Some(&redirect_uri),
                &params.state,
                "invalid_scope",
                &crate::tr!("error.sso.scope_invalid"),
            )));
        }

        // 4.5 v5-D4：重认证判定（prompt=login 强制；max_age 超龄强制）——
        //     prompt=none 回跳 login_required，否则引导重新登录。
        //     acr_values 宽松语义：本系统恒按用户 TOTP 状态签发真实 acr（v5-E5），
        //     RP 依 id_token.acr 自行判断满足度，此处不做硬拒绝。
        let needs_reauth = prompt_contains(&params, "login")
            || params
                .max_age
                .map(|ma| chrono::Utc::now().timestamp() - identity.auth_time > ma)
                .unwrap_or(false);
        if needs_reauth {
            if prompt_contains(&params, "none") {
                return Ok(AuthorizeOutcome::Redirect(redirect_error_url(
                    Some(&redirect_uri),
                    &params.state,
                    "login_required",
                    &crate::tr!("error.sso.login_required"),
                )));
            }
            return Ok(AuthorizeOutcome::NeedLogin);
        }

        // 5. 同意判定
        if client.consent_required == "1" {
            let granted = self
                .consent_repo
                .find_by_user_client(identity.user_id, &client.client_id)
                .await?;
            let need = match granted {
                None => true,
                Some(row) => {
                    let gv: Vec<String> =
                        decode_authz_list(&row.scopes, "consent.scopes", &client.client_id);
                    !scopes_subset(&requested, &gv)
                }
            };
            if need {
                // v5-D4：prompt=none 需要用户同意 → 回跳 consent_required（不出同意页）
                if prompt_contains(&params, "none") {
                    return Ok(AuthorizeOutcome::Redirect(redirect_error_url(
                        Some(&redirect_uri),
                        &params.state,
                        "consent_required",
                        &crate::tr!("error.sso.consent_required"),
                    )));
                }
                // v5-D9：同意票（`required` 才签发；`off` 恒 None ⇒ 关闭态零行为变更）
                let ticket = if config.consent_ticket_mode() == SsoConsentTicketMode::Required {
                    Some(
                        self.issue_consent_ticket(
                            store,
                            config,
                            identity.user_id,
                            &client.client_id,
                            &redirect_uri,
                            &requested,
                            params.state.as_deref(),
                            params.nonce.as_deref(),
                            &code_challenge,
                        )
                        .await?,
                    )
                } else {
                    None
                };
                return Ok(AuthorizeOutcome::NeedConsent(Box::new(ConsentEcho {
                    client_id: client.client_id.clone(),
                    client_name: client.client_name.clone(),
                    logo_uri: client.logo_uri.clone(),
                    scopes: requested.clone(),
                    redirect_uri,
                    state: params.state.clone(),
                    nonce: params.nonce.clone(),
                    code_challenge,
                    ticket,
                })));
            }
        }

        // 6. 直接签发授权码并回跳（auth_time 取登录会话的认证时刻，v3 P1'-1）
        let url = self
            .issue_code_redirect(
                identity.auth_time,
                identity.user_id,
                &identity.username,
                identity.tid,
                &client.client_id,
                &redirect_uri,
                &requested,
                &code_challenge,
                params.nonce.as_deref(),
                params.state.as_deref(),
                store,
                config,
            )
            .await?;
        Ok(AuthorizeOutcome::Redirect(url))
    }

    /// v5-D4：prompt=none 无会话时的静默校验——client 存在/启用 + redirect_uri 命中白名单
    /// 才允许向 RP 回跳 error（防开放重定向）。返回可信的 redirect_uri；校验不过返回 None。
    async fn validate_client_redirect_quiet(
        &self,
        params: &AuthorizeParams,
    ) -> Result<Option<String>, ServiceError> {
        let Some(client) = self
            .client_repo
            .find_by_client_id(&params.client_id)
            .await?
            .filter(|c| c.enabled == "1")
        else {
            return Ok(None);
        };
        let whitelist: Vec<String> =
            decode_authz_list(&client.redirect_uris, "redirect_uris", &client.client_id);
        Ok(self.resolve_redirect_uri(params.redirect_uri.as_deref(), &whitelist))
    }

    /// v5-D9：签发**一次性同意票据**（随机 id 落 Redis，票面 = 回显参数 + 发起用户）。
    ///
    /// 只在 `[sso].consent_ticket = required` 时被调用；Redis 写入失败按内部错误返回
    /// （**fail-closed**：宁可让用户重来，也不能降级成"无票也放行"）。
    #[allow(clippy::too_many_arguments)]
    async fn issue_consent_ticket(
        &self,
        store: &Arc<dyn SharedStore>,
        config: &SsoConfig,
        user_id: i64,
        client_id: &str,
        redirect_uri: &str,
        requested: &[String],
        state: Option<&str>,
        nonce: Option<&str>,
        code_challenge: &str,
    ) -> Result<String, ServiceError> {
        let id = uuid::Uuid::new_v4().simple().to_string();
        let ticket = ConsentTicket {
            user_id,
            client_id: client_id.to_string(),
            redirect_uri: redirect_uri.to_string(),
            scope: requested.join(" "),
            state: state.map(str::to_string),
            nonce: nonce.map(str::to_string),
            code_challenge: code_challenge.to_string(),
            // authorize 已强校验 code_challenge_method == S256（见上文第 4 步），此处随之固化
            code_challenge_method: "S256".to_string(),
        };
        let json = serde_json::to_string(&ticket)
            .map_err(|_| ServiceError::internal(&crate::tr!("error.sso.token_failed")))?;
        let key = format!("{CONSENT_TICKET_KEY_PREFIX}{id}");
        store
            .set_ex(&key, &json, config.consent_ticket_ttl())
            .await
            .map_err(|_| ServiceError::internal(&crate::tr!("error.sso.token_failed")))?;
        Ok(id)
    }

    /// 同意页批准 / 拒绝（受保护接口，用户身份来自登录态 Operator）
    pub async fn consent(
        &self,
        user_id: i64,
        username: &str,
        tid: i64,
        dto: ConsentDto,
        store: &Arc<dyn SharedStore>,
        config: &SsoConfig,
    ) -> Result<String, ServiceError> {
        if !config.enabled {
            return Err(ServiceError::bad_request(&crate::tr!("error.sso.disabled")));
        }
        let client = self
            .client_repo
            .find_by_client_id(&dto.client_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.sso.client_not_found")))?;
        if client.enabled != "1" {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.sso.client_disabled"
            )));
        }
        let whitelist: Vec<String> =
            decode_authz_list(&client.redirect_uris, "redirect_uris", &client.client_id);
        let client_scopes: Vec<String> =
            decode_authz_list(&client.scopes, "scopes", &client.client_id);
        let redirect_uri = self
            .resolve_redirect_uri(dto.redirect_uri.as_deref(), &whitelist)
            .ok_or_else(|| {
                ServiceError::bad_request(&crate::tr!("error.sso.redirect_uri_not_allowed"))
            })?;
        let requested: Vec<String> = split_scope(&dto.scope);
        if !scopes_subset(&requested, &client_scopes) {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.sso.scope_invalid"
            )));
        }

        // v5-D9：同意票校验（`required` 档才生效；`off` 档**完全跳过** = 改造前行为）。
        // 位置在"白名单/scopes 已收敛"之后、"批准/拒绝分流"之前 ⇒ **批准与拒绝都必须带票**。
        // 校验顺序刻意与错误文案解耦：所有失败一律返回同一条通用文案（不泄漏"票不存在"
        // 与"参数不符"的区别，避免成为票据探测侧信道）。
        if config.consent_ticket_mode() == SsoConsentTicketMode::Required {
            let invalid =
                || ServiceError::bad_request(&crate::tr!("error.sso.consent_ticket_invalid"));
            let ticket_id = dto.ticket.as_deref().unwrap_or_default().trim();
            if ticket_id.is_empty() {
                return Err(invalid());
            }
            let key = format!("{CONSENT_TICKET_KEY_PREFIX}{ticket_id}");
            // b274（W-1）：原子取删（GETDEL / 事务取删）。此前 GET→校验→DEL 三步分离，
            // 并发两个同票请求可在对方 DEL 前双双通过校验 ⇒ 同一票据签发两张授权码，
            // 破坏本段自述的"一次性消费"不变式（自愈失败仅降级 WARN）。对齐 RT 链路
            // （consume_authorization_code / RT 轮换）的原子范式：并发双用只有第一次
            // 能取到。副作用说明：校验不匹配时票也已被消费——这是**更紧**的方向
            // （原实现"不匹配不烧票"反而留出了拿票无限试参数的探测旁路）。
            let raw: Option<String> = store.consume(&key).await.map_err(|e| {
                // b478：存储异常必须与"票据无效"分开。原实现把 Err 折成 400
                // （`consent_ticket_invalid` = 参数错误语义、客户端不应重试），而真实原因
                // 是后端共享态不可用 ⇒ 应 503 + 可重试。同文件 `resolve_session` 对同类
                // 存储失败就是 503 fail-closed；两处口径相反时，运维在日志里看到的是
                // 一片"用户参数错误"，真实故障（Redis/DB 抖动）被伪装成客户端问题。
                tracing::error!(error = %e, "同意票据原子消费失败（存储异常，按 503 返回）");
                ServiceError::new(503, crate::tr!("error.common.cache_failed")).with_source(e)
            })?;
            let Some(ticket) = raw.and_then(|s| serde_json::from_str::<ConsentTicket>(&s).ok())
            else {
                return Err(invalid());
            };
            // 逐字比对（scope / redirect_uri 均用**服务端已解析/规范化**的值，
            // 从而同时封堵"改 redirectUri 到另一条白名单地址"与"改 scope"）
            if !consent_ticket_matches(
                &ticket,
                user_id,
                &dto.client_id,
                &redirect_uri,
                &requested.join(" "),
                dto.state.as_deref(),
                dto.nonce.as_deref(),
                dto.code_challenge.as_deref().unwrap_or_default(),
                dto.code_challenge_method.as_deref().unwrap_or_default(),
            ) {
                return Err(invalid());
            }
            // 校验通过 ⇒ 票已在上面的 consume 中被原子消费（批准与拒绝都消费；重放必然失败）。
        }

        // 拒绝：回跳携带 access_denied（v3-P2'-3：错误描述不得误用"未登录"文案）
        if !dto.approved {
            return Ok(redirect_error_url(
                Some(&redirect_uri),
                &dto.state,
                "access_denied",
                &crate::tr!("error.sso.access_denied"),
            ));
        }

        let code_challenge = dto.code_challenge.clone().unwrap_or_default();
        if code_challenge.is_empty() || dto.code_challenge_method.as_deref() != Some("S256") {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.sso.pkce_required"
            )));
        }

        // 记录同意（consented_at = 批准时刻；client_name 快照供"已授权应用"展示，v4-R6）
        let now = datetime::now_naive();
        self.consent_repo
            .upsert(
                user_id,
                tid,
                &client.client_id,
                &client.client_name,
                &serde_json::to_string(&requested)
                    .map_err(|_| ServiceError::internal(&crate::tr!("error.sso.token_failed")))?,
                now,
            )
            .await?;

        // auth_time：同意页批准路径的身份来自登录态 Operator，其认证时刻由 handler 从
        // Claims.iat 传入（v3 P1'-1）；tid 随会话携带（v5-N2 Phase 1）
        self.issue_code_redirect(
            dto.auth_time
                .unwrap_or_else(|| chrono::Utc::now().timestamp()),
            user_id,
            username,
            tid,
            &client.client_id,
            &redirect_uri,
            &requested,
            &code_challenge,
            dto.nonce.as_deref(),
            dto.state.as_deref(),
            store,
            config,
        )
        .await
    }

    /// 解析一次性授权码并签发回跳 URL（供 authorize 直发与 consent 批准复用）
    ///
    /// `auth_time`：用户认证时刻（登录 JWT 的 iat，v3 P1'-1），随码绑定写入 ID Token。
    #[allow(clippy::too_many_arguments)]
    async fn issue_code_redirect(
        &self,
        auth_time: i64,
        user_id: i64,
        username: &str,
        tid: i64,
        client_id: &str,
        redirect_uri: &str,
        scope: &[String],
        code_challenge: &str,
        nonce: Option<&str>,
        state: Option<&str>,
        store: &Arc<dyn SharedStore>,
        config: &SsoConfig,
    ) -> Result<String, ServiceError> {
        let code = random_urlsafe(32);
        // v4 §6：查一次用户资料填充 email/nick_name（email scope 的真实数据链路；
        // 绑定随码缓存，token 兑换与 userinfo 无需再查库）
        // b478：读失败上抛（503），不再折成空资料静默污染 id_token
        let (nick_name, email) = self.lookup_user_profile(user_id).await?;
        // v5-E5：TOTP 启用状态快照（totp:enabled:{uid}；fail-open 查询失败视为未启用，
        // 与登录链路 fail-closed 不同——此处仅影响 acr 声明强度，不涉放行决策）。
        // 原实现为 EXISTS：等价改写为 GET 命中即存在（键值不被消费）。
        let totp_enabled: bool = store
            .get(&format!("totp:enabled:{}", user_id))
            .await
            .map(|v| v.is_some())
            .unwrap_or(false);
        let binding = CodeBinding {
            client_id: client_id.to_string(),
            user_id,
            username: username.to_string(),
            nick_name,
            email,
            totp_enabled,
            tid,
            redirect_uri: redirect_uri.to_string(),
            scope: scope.to_vec(),
            code_challenge: code_challenge.to_string(),
            nonce: nonce.map(|s| s.to_string()),
            // v3 P1'-1：认证时刻（登录时点）而非授权时点
            auth_time,
            // v4 C7：授权码阶段尚未签发 AT，占位空串；token 端点签发后回填
            access_token_hash: String::new(),
        };
        let json = serde_json::to_string(&binding)
            .map_err(|_| ServiceError::internal(&crate::tr!("error.sso.token_failed")))?;
        let key = format!("{}{}", CODE_KEY_PREFIX, code);
        store
            .set_ex(&key, &json, config.code_ttl_secs.max(1))
            .await
            .map_err(|e| {
                tracing::error!("SSO 授权码写入共享态存储失败: {}", e);
                ServiceError::internal(&crate::tr!("error.common.cache_failed"))
            })?;

        let sep = if redirect_uri.contains('?') { "&" } else { "?" };
        let mut url = format!("{}{}code={}", redirect_uri, sep, url_encode(&code));
        if let Some(st) = state
            && !st.is_empty()
        {
            url.push_str(&format!("&state={}", url_encode(st)));
        }
        Ok(url)
    }

    // -------------------- 令牌端点 --------------------

    /// 处理 POST /sso/token（authorization_code 交换 / refresh_token 刷新）
    ///
    /// v4-P0-A：`jwt` 参数已移除——access_token 不再是平台 JWT，无需平台签名密钥。
    /// v5-D3：新增 refresh_token grant（RFC 6749 §6）——RT 轮换式使用，
    /// 每次刷新旧 RT 原子作废（GETDEL 防并发双用）、签发新 AT + 新 RT + 重签 id_token。
    pub async fn token(
        &self,
        params: TokenParams,
        store: &Arc<dyn SharedStore>,
        config: &SsoConfig,
        base_url: &str,
    ) -> Result<TokenResult, OidcError> {
        if !config.enabled {
            return Err(OidcError::new(
                "invalid_request",
                crate::tr!("error.sso.disabled"),
            ));
        }
        match params.grant_type.as_str() {
            "authorization_code" => {
                self.token_authorization_code(params, store, config, base_url)
                    .await
            }
            "refresh_token" => self.token_refresh(params, store, config, base_url).await,
            _ => Err(OidcError::new(
                "unsupported_grant_type",
                crate::tr!("error.sso.grant_type_unsupported"),
            )),
        }
    }

    /// 客户端凭据校验（token/revoke 共用）：client_id/secret 来自表单或 Basic 头
    /// （handler 已合并），缺失/错误按 RFC 6749 §5.2 返回 invalid_client（401）。
    async fn verify_token_client(&self, params: &TokenParams) -> Result<ClientModel, OidcError> {
        let client_id = params
            .client_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                OidcError::new("invalid_client", crate::tr!("error.sso.client_not_found"))
            })?;
        let client = self
            .client_repo
            .find_by_client_id(client_id)
            .await
            .map_err(|_| {
                // v5 核查：DB 故障不是 invalid_grant（误导 RP 重试语义），按 server_error
                OidcError::new("server_error", crate::tr!("error.sso.client_auth_failed"))
            })?
            .ok_or_else(|| {
                OidcError::new("invalid_client", crate::tr!("error.sso.client_not_found"))
            })?;
        if client.enabled != "1" {
            return Err(OidcError::new(
                "invalid_client",
                crate::tr!("error.sso.client_disabled"),
            ));
        }
        let client_secret = params
            .client_secret
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                OidcError::new("invalid_client", crate::tr!("error.sso.client_auth_failed"))
            })?;
        let expected_hash = crate::utils::crypto::token_hash(client_secret);
        // D9 双密钥读取期：轮换后**新密钥立即生效**，旧密钥摘要暂存 `previous_client_secret_hash`，
        // 过渡期内两把均可通过客户端鉴权（RP 换配置期间不断服）；过渡期结束清空该列即失效。
        // 两把均走等时比较，且**不短路**为"先比当前再比旧"的分支差异（两次比较恒发生）。
        let matches_current = secret_eq(&expected_hash, &client.client_secret_hash);
        let matches_previous = client
            .previous_client_secret_hash
            .as_deref()
            .map(|prev| secret_eq(&expected_hash, prev))
            .unwrap_or(false);
        if !matches_current && !matches_previous {
            return Err(OidcError::new(
                "invalid_client",
                crate::tr!("error.sso.client_auth_failed"),
            ));
        }
        if matches_previous {
            // 可观测信号：该 RP 仍在用旧密钥 ⇒ 提示运维"过渡期尚未结束"。
            tracing::warn!(
                client_id = %client.client_id,
                "SSO 客户端使用轮换前的旧 client_secret 完成鉴权（双密钥读取期内），请尽快为 RP 换配新密钥并结束过渡期"
            );
        }
        Ok(client)
    }

    /// v5-D3：签发 refresh_token（grant_types 含 refresh_token 的客户端才签发）。
    /// 返回 `Some((refresh_token, refresh_expires_in))`；不支持刷新的客户端返回 None。
    async fn issue_refresh_token(
        &self,
        client: &ClientModel,
        binding: &CodeBinding,
        store: &Arc<dyn SharedStore>,
        config: &SsoConfig,
    ) -> Result<Option<(String, u64)>, OidcError> {
        let grant_types: Vec<String> =
            decode_authz_list(&client.grant_types, "grant_types", &client.client_id);
        if !grant_types.iter().any(|g| g == "refresh_token") {
            return Ok(None);
        }
        let rt = random_urlsafe(32);
        let rt_hash = crate::utils::crypto::token_hash(&rt);
        let rt_ttl = config.refresh_token_ttl_secs.max(1);
        let rt_binding = RefreshBinding {
            client_id: client.client_id.clone(),
            user_id: binding.user_id,
            username: binding.username.clone(),
            nick_name: binding.nick_name.clone(),
            email: binding.email.clone(),
            scope: binding.scope.clone(),
            auth_time: binding.auth_time,
            tid: binding.tid,
            // 绝对过期时刻随绑定写入：RT 轮换消费时比对即得「原 TTL 自动过期」等价语义
            exp_at: Some(chrono::Utc::now().timestamp() + rt_ttl as i64),
            // 认证强度快照必须一路带着走（批八十五 项 E，见 RefreshBinding::totp_enabled 注释）
            totp_enabled: binding.totp_enabled,
        };
        let json = serde_json::to_string(&rt_binding)
            .map_err(|_| OidcError::new("server_error", crate::tr!("error.sso.token_failed")))?;
        let rt_key = format!("{}{}", RT_KEY_PREFIX, rt_hash);
        store
            .set_ex(&rt_key, &json, rt_ttl)
            .await
            .map_err(|_| OidcError::new("server_error", crate::tr!("error.sso.token_failed")))?;
        // 登记「用户 → RT」集合（登出/强退/改密全量吊销用），TTL 稍大于 RT TTL
        let user_rt_key = format!("{}{}", USER_RT_KEY_PREFIX, binding.user_id);
        store
            .set_add(&user_rt_key, &rt_hash, rt_ttl + 60)
            .await
            .map_err(|_| OidcError::new("server_error", crate::tr!("error.sso.token_failed")))?;
        Ok(Some((rt, rt_ttl)))
    }

    /// v5-D3：签发 access_token（AT 绑定 + 在线会话 + 用户集合），authorization_code
    /// 与 refresh_token 两条 grant 共用。`binding.access_token_hash` 必须已由调用方回填。
    async fn issue_access_token(
        &self,
        client: &ClientModel,
        binding: &CodeBinding,
        store: &Arc<dyn SharedStore>,
        at_ttl: u64,
    ) -> Result<(), OidcError> {
        let at_binding = AccessBinding {
            client_id: client.client_id.clone(),
            user_id: binding.user_id,
            username: binding.username.clone(),
            nick_name: binding.nick_name.clone(),
            email: binding.email.clone(),
            scope: binding.scope.clone(),
            auth_time: binding.auth_time,
            tid: binding.tid,
            // 绝对过期时刻随绑定写入：内省据此计算 exp（trait 无 TTL 读取语义）
            exp_at: Some(chrono::Utc::now().timestamp() + at_ttl as i64),
        };
        let at_json = serde_json::to_string(&at_binding)
            .map_err(|_| OidcError::new("server_error", crate::tr!("error.sso.token_failed")))?;
        let at_key = format!("{}{}", AT_KEY_PREFIX, binding.access_token_hash);
        store
            .set_ex(&at_key, &at_json, at_ttl)
            .await
            .map_err(|_| OidcError::new("server_error", crate::tr!("error.sso.token_failed")))?;
        // v4-F2：登记「用户 → 已签发 SSO AT」集合（登出/强退/改密全量吊销用）+ 在线可见。
        // 读路径有 EXISTS 悬空自愈（见 revoke_all_for_user），集合 TTL 稍大于 AT TTL。
        let user_at_key = format!("{}{}", USER_AT_KEY_PREFIX, binding.user_id);
        store
            .set_add(&user_at_key, &binding.access_token_hash, at_ttl + 60)
            .await
            .map_err(|_| OidcError::new("server_error", crate::tr!("error.sso.token_failed")))?;
        // F2：写 online:{hash}（source=sso）→ 在线用户列表可见、管理员可强退
        let online = crate::utils::crypto::OnlineSession {
            user_id: binding.user_id,
            username: binding.username.clone(),
            ip: "sso".to_string(),
            login_time: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            browser: "SSO".to_string(),
            os: "-".to_string(),
            jti: format!("sso-at-{}", client.client_id),
            dept_name: String::new(),
            exp: chrono::Utc::now().timestamp() + at_ttl as i64,
            source: "sso".to_string(),
            // Phase 3：SSO 在线会话携带租户 ID（随授权码绑定继承，供租户分层展示/定向踢线）
            tenant_id: binding.tid,
        };
        // 失败 ⇒ 这一支整个跳过（不写在线键），但**必须留痕**：此前 `if let Ok(..)` 只在
        // Ok 臂里做事，结局是"令牌已发出而在线会话不存在"，界面上看不到任何不一致。
        if let Some(json) =
            crate::common::json_text::to_json_text_opt(&online, "sso_online_session_write")
        {
            let online_key = format!("online:{}", binding.access_token_hash);
            store
                .set_ex(&online_key, &json, at_ttl)
                .await
                .map_err(|_| {
                    OidcError::new("server_error", crate::tr!("error.sso.token_failed"))
                })?;
        }
        Ok(())
    }

    /// grant_type=authorization_code（RFC 6749 §4.1.3）
    async fn token_authorization_code(
        &self,
        params: TokenParams,
        store: &Arc<dyn SharedStore>,
        config: &SsoConfig,
        base_url: &str,
    ) -> Result<TokenResult, OidcError> {
        let code = params
            .code
            .as_deref()
            .filter(|c| !c.is_empty())
            .ok_or_else(|| {
                OidcError::new("invalid_request", crate::tr!("error.sso.code_invalid"))
            })?;

        let client = self.verify_token_client(&params).await?;
        let client_id = client.client_id.clone();

        // 一次性取码（原子 GETDEL，防重放）
        let key = format!("{}{}", CODE_KEY_PREFIX, code);
        let binding_json = self
            .getdel_code(&key, store)
            .await?
            .ok_or_else(|| OidcError::new("invalid_grant", crate::tr!("error.sso.code_invalid")))?;
        let binding: CodeBinding = serde_json::from_str(&binding_json)
            .map_err(|_| OidcError::new("invalid_grant", crate::tr!("error.sso.code_invalid")))?;

        // 绑定一致性：client_id / redirect_uri。
        // v4 §7：authorize 携带了 redirect_uri 时，token 请求**必须**携带完全相同的值
        // （RFC 6749 §10.6），不留"未提供即通过"的口子——否则多回调地址的 RP 在 token
        // 阶段失去 redirect_uri 绑定防线。
        if binding.client_id != client_id {
            return Err(OidcError::new(
                "invalid_grant",
                crate::tr!("error.sso.code_invalid"),
            ));
        }
        match params.redirect_uri.as_deref().filter(|s| !s.is_empty()) {
            None => {
                return Err(OidcError::new(
                    "invalid_grant",
                    "redirect_uri required".to_string(),
                ));
            }
            Some(ru) if ru != binding.redirect_uri => {
                return Err(OidcError::new(
                    "invalid_grant",
                    crate::tr!("error.sso.redirect_uri_not_allowed"),
                ));
            }
            _ => {}
        }

        // PKCE 校验
        let verifier = params.code_verifier.as_deref().unwrap_or_default();
        if !pkce_verify(verifier, &binding.code_challenge) {
            return Err(OidcError::new(
                "invalid_grant",
                crate::tr!("error.sso.pkce_verify_failed"),
            ));
        }
        let mut binding = binding;
        // v4 C7：为 ID Token 的 at_hash 记录 access_token 哈希（在下方生成令牌后写入）

        // v4-P0-A：access_token 改为**不透明令牌**（random 32B，base64url）。
        // 旧实现复用平台 JWT（iss/aud 与登录令牌同构），可被用于横扫全站受保护 API（越权）；
        // 不透明令牌：① 平台路由在 JWT 解码阶段即 401（天然隔离，零中间件改动）；
        // ② DEL 绑定即即时吊销；③ 泄漏不暴露 claims。RP 一律通过 /sso/userinfo 消费。
        let access_token = random_urlsafe(32);
        let at_ttl = config.access_token_ttl_secs.max(1);
        let at_hash = crate::utils::crypto::token_hash(&access_token);
        binding.access_token_hash = at_hash.clone();
        // v5-D3：AT 签发（绑定 + 在线会话 + 用户集合）抽公共 helper 与 refresh grant 共用
        self.issue_access_token(&client, &binding, store, at_ttl)
            .await?;

        // 签发 id_token（v5-D2：按客户端声明算法 RS256/HS256）
        let id_token = self
            .build_id_token(&client, &binding, config, base_url)
            .map_err(|_| OidcError::new("server_error", crate::tr!("error.sso.token_failed")))?;

        // v5-D3：grant_types 含 refresh_token 的客户端签发 RT（轮换式）
        let (refresh_token, refresh_expires_in) = self
            .issue_refresh_token(&client, &binding, store, config)
            .await?
            .unzip();

        Ok(TokenResult {
            access_token,
            token_type: "Bearer",
            // v4-P0-A：expires_in 必须等于 access_token 的真实生命周期
            //（旧实现错用 id_token_ttl_secs，而 JWT exp 由 jwt.expire_hours 决定，两者严重不一致）
            expires_in: at_ttl,
            scope: binding.scope.join(" "),
            id_token,
            user_name: binding.username.clone(),
            // v5-N2 Phase 2：登录用户租户（写入登录日志用，不参与响应序列化）
            tenant_id: binding.tid,
            // 台账 F-8：登录用户主键（写入登录日志做不可变强关联，不参与响应序列化）
            user_id: binding.user_id,
            refresh_token,
            refresh_expires_in,
        })
    }

    /// grant_type=refresh_token（RFC 6749 §6 + v5-D3 轮换语义）
    ///
    /// 流程：客户端认证 → RT 原子取删（GETDEL，防并发双用/重放）→ 绑定校验
    /// → 签发新 AT + 新 RT（轮换）+ 重签 id_token。旧 RT 一经使用立即作废。
    async fn token_refresh(
        &self,
        params: TokenParams,
        store: &Arc<dyn SharedStore>,
        config: &SsoConfig,
        base_url: &str,
    ) -> Result<TokenResult, OidcError> {
        let rt = params
            .refresh_token
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| OidcError::new("invalid_request", crate::tr!("error.sso.rt_invalid")))?;

        let client = self.verify_token_client(&params).await?;

        // RT 原子取删：并发双用/重放场景下只有第一次能取到（invalid_grant）
        let rt_hash = crate::utils::crypto::token_hash(rt);
        let rt_key = format!("{}{}", RT_KEY_PREFIX, rt_hash);
        let binding_json: Option<String> = store
            .consume(&rt_key)
            .await
            .map_err(|_| OidcError::new("server_error", crate::tr!("error.common.cache_failed")))?;
        let binding_json = binding_json
            .ok_or_else(|| OidcError::new("invalid_grant", crate::tr!("error.sso.rt_invalid")))?;
        let rt_binding: RefreshBinding = serde_json::from_str(&binding_json)
            .map_err(|_| OidcError::new("invalid_grant", crate::tr!("error.sso.rt_invalid")))?;

        // RT 过期校验（原 Redis TTL 自动过期的等价承载）：绑定 JSON 携带绝对过期时刻
        // exp_at（issue_refresh_token 写入 now + rt_ttl），已过即拒绝。exp_at 缺失
        // （迁移期存量绑定）放行——redis 档键 TTL / local 档 expire_at 列仍在物理
        // 过期该键，兜底不缺失。
        if let Some(exp_at) = rt_binding.exp_at
            && exp_at <= chrono::Utc::now().timestamp()
        {
            return Err(OidcError::new(
                "invalid_grant",
                crate::tr!("error.sso.rt_invalid"),
            ));
        }

        // RT 与请求客户端必须一致（防跨客户端盗用刷新）
        if rt_binding.client_id != client.client_id {
            return Err(OidcError::new(
                "invalid_grant",
                crate::tr!("error.sso.rt_invalid"),
            ));
        }

        // P0-1-c：租户运行时态闸门——RT 虽绑定租户，但停用/超期后存量 RT 不一定已清除
        // （会话踢线为 best-effort）。此处与鉴权中间件同口径复检（核对刚才即时的踢线结果）；
        // Redis 异常 **fail-closed**：宁可拒绝刷新，也绝不放行已停用租户的身份续期。
        // 宽限（Grace）**放行**：只读约束由业务中间件按写方法拦截，刷新端点不自创写拦截。
        if rt_binding.tid != 0 {
            let state_key = crate::common::tenant::tenant_state_key(rt_binding.tid);
            let exp_key = crate::common::tenant::tenant_expire_key(rt_binding.tid);
            let vals: Vec<Option<String>> =
                store.get_many(&[state_key, exp_key]).await.map_err(|_| {
                    OidcError::new("server_error", crate::tr!("error.common.cache_failed"))
                })?;
            let expire_epoch = vals
                .get(1)
                .and_then(|v| v.as_deref())
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(0);
            let runtime = crate::common::tenant::eval_tenant_runtime_state(
                vals.first().and_then(|v| v.as_deref()),
                expire_epoch,
                chrono::Utc::now().timestamp(),
            );
            if runtime == crate::common::tenant::TenantRuntimeState::Disabled {
                return Err(OidcError::new(
                    "invalid_grant",
                    crate::tr!("error.tenant.disabled"),
                ));
            }
        }

        // 由 RT 绑定还原 CodeBinding（id_token/AT 签发复用同一身份快照）
        let binding = CodeBinding {
            client_id: rt_binding.client_id.clone(),
            user_id: rt_binding.user_id,
            username: rt_binding.username.clone(),
            nick_name: rt_binding.nick_name.clone(),
            email: rt_binding.email.clone(),
            access_token_hash: String::new(),
            // 认证强度**从绑定里取**，不是写死 false（批八十五 项 E）。写死时 refresh 后的
            // id_token 恒 `acr=pwd`，TOTP 用户的 mfa 声明在第一次静默刷新即丢失。
            totp_enabled: rt_binding.totp_enabled,
            tid: rt_binding.tid,
            redirect_uri: String::new(),
            scope: rt_binding.scope.clone(),
            code_challenge: String::new(),
            nonce: None,
            auth_time: rt_binding.auth_time,
        };

        // 签发新 AT（绑定 + 在线会话 + 用户集合）
        let access_token = random_urlsafe(32);
        let at_ttl = config.access_token_ttl_secs.max(1);
        let mut new_binding = binding;
        new_binding.access_token_hash = crate::utils::crypto::token_hash(&access_token);
        self.issue_access_token(&client, &new_binding, store, at_ttl)
            .await?;

        // 签发新 id_token
        let id_token = self
            .build_id_token(&client, &new_binding, config, base_url)
            .map_err(|_| OidcError::new("server_error", crate::tr!("error.sso.token_failed")))?;

        // RT 轮换：签发新 RT（旧 RT 已 GETDEL 作废）
        let (refresh_token, refresh_expires_in) = self
            .issue_refresh_token(&client, &new_binding, store, config)
            .await?
            .unzip();

        Ok(TokenResult {
            access_token,
            token_type: "Bearer",
            expires_in: at_ttl,
            scope: new_binding.scope.join(" "),
            id_token,
            user_name: new_binding.username.clone(),
            // v5-N2 Phase 2：登录用户租户（写入登录日志用，不参与响应序列化）
            tenant_id: new_binding.tid,
            // 台账 F-8：登录用户主键（写入登录日志做不可变强关联，不参与响应序列化）
            user_id: new_binding.user_id,
            refresh_token,
            refresh_expires_in,
        })
    }

    /// v5-D3：RFC 7009 令牌吊销（token/revoke 端点内部实现）。
    /// 吊销成功、token 无效、已吊销一律返回 Ok（规范 §2.2：防 token 枚举）；
    /// 客户端认证失败由调用方映射 401。
    pub async fn revoke_token(
        &self,
        params: &TokenParams,
        store: &Arc<dyn SharedStore>,
    ) -> Result<(), OidcError> {
        // 客户端认证（失败 → invalid_client 401，由 handler 映射）
        let client = self.verify_token_client(params).await?;
        let Some(token) = params.token.as_deref().filter(|s| !s.is_empty()) else {
            // 缺 token 参数：按规范返回 200（不泄漏存在性）
            return Ok(());
        };
        let token_hash = crate::utils::crypto::token_hash(token);

        // AT 吊销：读绑定拿 user_id → 删绑定 + 在线会话 + 用户集合成员
        let at_key = format!("{}{}", AT_KEY_PREFIX, token_hash);
        let at_json: Option<String> = store
            .get(&at_key)
            .await
            .map_err(|_| OidcError::new("server_error", crate::tr!("error.common.cache_failed")))?;
        if let Some(json) = at_json {
            let binding = serde_json::from_str::<AccessBinding>(&json).ok();
            let user_id = binding.as_ref().map(|b| b.user_id).unwrap_or(0);
            // b478：**只能吊销自己签发的令牌**（RFC 7009 §2.1）。
            //
            // 病根：原实现拿到 token 就直接 DEL，不校验归属。已认证的 client A 用自己
            // 凭据把 client B 的 AT/RT 传进 `/sso/revoke` 就能删掉它（前置条件是需要
            // 知道对方令牌明文，故不是任意攻击，但这是"同一判据两套严格度"：
            // `introspect` 明确比对 `binding.client_id`，`revoke` 不比对）。
            //
            // 语义按 RFC 7009：不属于本客户端的令牌**不执行吊销**，但**仍返回 200**
            // （规范要求不泄漏令牌是否存在/属于谁）。因此这里 return Ok(()) 而非报错。
            if let Some(b) = binding.as_ref()
                && b.client_id != client.client_id
            {
                tracing::warn!(
                    asked_by = %client.client_id,
                    issued_to = %b.client_id,
                    "吊销请求的令牌并非本客户端签发（按 RFC 7009 忽略且返回 200）"
                );
                return Ok(());
            }
            // b126：删除失败必须上抛——此前 `let _: Result` 把它吞掉，客户端收到 200
            // 而令牌仍然可用（与 `revoke_user_sso_tokens` 的 fail-closed 口径相反）。
            purge_token(
                store.as_ref(),
                at_key,
                Some(format!("online:{}", token_hash)),
                (user_id > 0).then(|| format!("{}{}", USER_AT_KEY_PREFIX, user_id)),
                &token_hash,
            )
            .await?;
            return Ok(());
        }

        // RT 吊销：删绑定 + 用户集合成员（轮换链终止）
        let rt_key = format!("{}{}", RT_KEY_PREFIX, token_hash);
        let rt_json: Option<String> = store
            .get(&rt_key)
            .await
            .map_err(|_| OidcError::new("server_error", crate::tr!("error.common.cache_failed")))?;
        if let Some(json) = rt_json {
            let binding = serde_json::from_str::<RefreshBinding>(&json).ok();
            let user_id = binding.as_ref().map(|b| b.user_id).unwrap_or(0);
            // b478：同上——RT 同样只能由签发它的客户端吊销
            if let Some(b) = binding.as_ref()
                && b.client_id != client.client_id
            {
                tracing::warn!(
                    asked_by = %client.client_id,
                    issued_to = %b.client_id,
                    "吊销请求的 RT 并非本客户端签发（按 RFC 7009 忽略且返回 200）"
                );
                return Ok(());
            }
            purge_token(
                store.as_ref(),
                rt_key,
                None,
                (user_id > 0).then(|| format!("{}{}", USER_RT_KEY_PREFIX, user_id)),
                &token_hash,
            )
            .await?;
        }
        Ok(())
    }

    /// **RFC 7662 令牌内省**（批次 4，`[sso].introspection_enabled`）。
    ///
    /// 语义与安全要点：
    /// - 先做**客户端认证**（`verify_token_client`，失败 → `invalid_client` 401），
    ///   避免匿名探测；
    /// - 未知 / 已过期 / 非本客户端签发的令牌一律返回 `{"active": false}`——
    ///   **不区分原因**（RFC 7662 §2.2：不泄漏令牌是否存在，防枚举）；
    /// - 命中时按 **AT 绑定**（`sso:at:{sha256}`）返回声明，`exp` 取绑定自带的绝对过期
    ///   时刻 `exp_at`（签发时写入 now + at_ttl）
    ///   （`/sso/revoke` 是物理 DEL ⇒ 吊销即时反映为 `active: false`，与"停用即断链"一致）；
    /// - 只报告 **access_token**：`refresh_token` 传进来恒 `active: false`（不暴露 RT 链）。
    pub async fn introspect(
        &self,
        params: &TokenParams,
        store: &Arc<dyn SharedStore>,
        config: &SsoConfig,
        issuer: &str,
    ) -> Result<serde_json::Value, OidcError> {
        let client = self.verify_token_client(params).await?;
        let inactive = serde_json::json!({ "active": false });

        if !config.introspection_enabled {
            // 端点未启用（handler 已按 404 拦截，此处为纵深防御）
            return Ok(inactive);
        }
        let Some(token) = params.token.as_deref().filter(|s| !s.is_empty()) else {
            return Ok(inactive);
        };

        let token_hash = crate::utils::crypto::token_hash(token);
        let at_key = format!("{}{}", AT_KEY_PREFIX, token_hash);
        let at_json: Option<String> = store
            .get(&at_key)
            .await
            .map_err(|_| OidcError::new("server_error", crate::tr!("error.common.cache_failed")))?;
        let Some(at_json) = at_json else {
            return Ok(inactive);
        };
        let Ok(binding) = serde_json::from_str::<AccessBinding>(&at_json) else {
            return Ok(inactive);
        };
        // 只能内省**自己**的令牌：他客户端查询恒 inactive（否则任意已认证客户端都能窥探
        // 别家令牌的 subject/scope）
        if binding.client_id != client.client_id {
            tracing::warn!(
                asked_by = %client.client_id,
                issued_to = %binding.client_id,
                "内省请求的令牌并非本客户端签发，按 inactive 返回"
            );
            return Ok(inactive);
        }
        // exp 计算不再读 TTL（trait 无 TTL 语义）：绑定 JSON 携带绝对过期时刻 exp_at
        // （issue_access_token 写入 now + at_ttl，与原 `exp = now + 剩余 TTL` 恒等）。
        // exp_at 缺失（迁移期存量绑定）按 fail-safe 返回 inactive 并 WARN——RFC 7662
        // 允许对不确定令牌保守不报告；存量 AT 最长一个 TTL 周期（默认 1h）后自然消亡。
        let Some(exp_at) = binding.exp_at else {
            // 归因取"哪个客户端 / 哪个租户的存量绑定"，**不点令牌**：哈希不可逆却是
            // 稳定的会话标识，落进日志就能把同一条会话跨批次串起来（AGENTS C.9，
            // 与 `common::token_binding` 的"永不报键名 / 令牌哈希"同一口径）。
            // 缺 `exp_at` 集中在迁移期某条签发链上，按客户端定位已经够动作。
            tracing::warn!(
                client_id = %binding.client_id,
                tenant_id = binding.tid,
                "内省绑定缺 exp_at（迁移期存量），按 inactive 返回（fail-safe）"
            );
            return Ok(inactive);
        };
        let now = chrono::Utc::now().timestamp();
        if exp_at <= now {
            // 绑定存在但已到期（无过期键 / 已过期）⇒ 视为失效，不报告剩余寿命
            return Ok(inactive);
        }
        Ok(serde_json::json!({
            "active": true,
            "scope": binding.scope.join(" "),
            "client_id": binding.client_id,
            "username": binding.username,
            "token_type": "Bearer",
            "exp": exp_at,
            "iat": binding.auth_time,
            "sub": binding.user_id.to_string(),
            "aud": binding.client_id,
            "iss": issuer.trim_end_matches('/'),
            "tenant_id": binding.tid,
        }))
    }

    /// 解析同意页 `logo_uri` 的**代理源**（批次 4，`[sso].proxy_logo_uri`）。
    ///
    /// 返回 `Some(url)` 的前提：客户端存在且启用、`logo_uri` 非空、且通过 SSRF 校验
    /// （协议/主机解析）。任何一步不满足一律 `None`（宁可不显示 logo，也不去拉不可信地址）。
    pub async fn client_logo_source(&self, client_id: &str) -> Option<String> {
        // b71 吞错治理：档位语义保持不变（logo 是装饰性元素，任何不满足一律不外链），
        // 但**数据库故障**必须与"客户端不存在/未启用"可区分——原 `.ok()??` 把读库失败
        // 折叠成"无 logo"，故障期间运维在日志里看不到任何信号。
        let client = match self.client_repo.find_by_client_id(client_id).await {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(
                    client_id,
                    error = %e,
                    "同意页 logo 代理：读取 SSO 客户端失败（本次不外链 logo，非配置问题）"
                );
                return None;
            }
        }?;
        if client.enabled != "1" {
            return None;
        }
        let logo = client.logo_uri.trim();
        if logo.is_empty() {
            return None;
        }
        let parsed = crate::common::ssrf::validate_url(logo).ok()?;
        let host = parsed.host_str()?.to_string();
        let port = parsed.port_or_known_default()?;
        if crate::common::ssrf::validate_host_resolution(&host, port)
            .await
            .is_err()
        {
            tracing::warn!(logo_uri = %logo, "同意页 logo 代理：目标地址未通过 SSRF 校验，回落到不外链");
            return None;
        }
        Some(logo.to_string())
    }

    /// 原子读取并删除授权码（GETDEL 语义），命中返回 Some(JSON 字符串)
    async fn getdel_code(
        &self,
        key: &str,
        store: &Arc<dyn SharedStore>,
    ) -> Result<Option<String>, OidcError> {
        let val: Option<String> = store
            .consume(key)
            .await
            .map_err(|_| OidcError::new("server_error", crate::tr!("error.common.cache_failed")))?;
        Ok(val)
    }

    /// 构造 ID Token（HS256，per-client 密钥）
    ///
    /// `base_url` 为请求推导出的服务基址，与 discovery 端点同源，用于 `resolve_issuer`：
    /// 保证 **id_token 的 `iss` 与发现文档 `issuer` 恒等**（否则合规 RP 校验 iss 必然拒绝）。
    fn build_id_token(
        &self,
        client: &ClientModel,
        binding: &CodeBinding,
        config: &SsoConfig,
        base_url: &str,
    ) -> Result<String, ServiceError> {
        use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
        let now = chrono::Utc::now().timestamp();
        let exp = now + config.id_token_ttl_secs.max(1) as i64;
        // 与 discovery 共用 resolve_issuer：config.issuer 优先，回退请求 base_url（不再回退 jwt.issuer，
        // 否则发现文档 advertised issuer 与 id_token iss 会不一致）。
        let issuer = self.resolve_issuer(config, base_url);
        let mut claims = serde_json::Map::new();
        claims.insert("iss".into(), serde_json::json!(issuer));
        claims.insert("aud".into(), serde_json::json!(client.client_id));
        // v5-D5：pairwise 客户端呈现 per-client 稳定假名 sub
        claims.insert(
            "sub".into(),
            serde_json::json!(resolve_subject(client, binding.user_id)),
        );
        claims.insert("iat".into(), serde_json::json!(now));
        claims.insert("exp".into(), serde_json::json!(exp));
        claims.insert("auth_time".into(), serde_json::json!(binding.auth_time));
        if let Some(n) = &binding.nonce {
            claims.insert("nonce".into(), serde_json::json!(n));
        }
        // v4 §6：profile 声明（name 用昵称而非登录名，避免向 RP 泄漏工号/内部登录名）
        if binding.scope.iter().any(|s| s == "profile") {
            claims.insert(
                "preferred_username".into(),
                serde_json::json!(binding.username),
            );
            let display = if binding.nick_name.is_empty() {
                &binding.username
            } else {
                &binding.nick_name
            };
            claims.insert("name".into(), serde_json::json!(display));
        }
        // v4 §6：email 声明（数据链路：issue_code_redirect 时查 sys_user 写入绑定）。
        // 本系统无邮箱验证流程，email_verified 恒 false（规范要求 claim 存在时必须携带）。
        if binding.scope.iter().any(|s| s == "email") {
            claims.insert("email".into(), serde_json::json!(binding.email));
            claims.insert("email_verified".into(), serde_json::json!(false));
        }
        // v4 C7：at_hash = base64url(SHA256(access_token) 左半 128bit)。
        // access_token 与 ID Token 同时返回时建议携带，防令牌替换攻击。
        {
            use sha2::{Digest, Sha256};
            let mut hasher = Sha256::new();
            hasher.update(binding.access_token_hash.as_bytes());
            let digest = hasher.finalize();
            let at_hash = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(&digest[..digest.len() / 2]);
            claims.insert("at_hash".into(), serde_json::json!(at_hash));
        }
        // v5-E5：认证强度声明（RFC 8176 acr / OIDC amr）——authorize 时点快照
        // 用户 TOTP 启用状态：启用 → acr="mfa"、amr=["pwd","totp"]；否则 acr="pwd"、
        // amr=["pwd"]。RP 据此判断认证强度（如要求 mfa 才放行敏感操作）。
        // 取值由 [`auth_strength`] 单点给出（批八十五）：判据要能真判到这一支，
        // 而不是在测试里复刻一份 if/else 再自证。
        let (acr, amr) = auth_strength(binding.totp_enabled);
        claims.insert("acr".into(), serde_json::json!(acr));
        claims.insert("amr".into(), serde_json::json!(amr));
        // v5-N2 Phase 1：租户 ID（tid）——多租户立项后 RP 可按租户区分用户主体
        claims.insert("tid".into(), serde_json::json!(binding.tid));
        let payload = serde_json::Value::Object(claims);
        let mut header = Header::new(Algorithm::HS256);
        header.typ = Some("JWT".to_string());
        // v3-P1'-4：id_token_secret 以 enc2: 信封加密存储，签名前解密（明文兼容迁移期旧数据）
        let secret = self.decrypt_client_secret(&client.id_token_secret);
        // v5-D2：按客户端声明的算法签发——RS256（默认）用信封加密的 RSA 私钥（PKCS#8 PEM），
        // header.kid = client_id（JWKS 端点聚合公钥的键）；存量无 RSA 私钥的客户端回落 HS256。
        let token = if client.id_token_alg == "RS256" {
            let Some(pem_enc) = &client.rsa_private_key else {
                tracing::error!(
                    "RS256 客户端 {} 缺少 RSA 私钥，回落 HS256",
                    client.client_id
                );
                return self.sign_hs256(&payload, &secret, &client.client_id);
            };
            let pem = crate::utils::crypto::unseal_sensitive_value(pem_enc, &self.enc_key);
            header.alg = Algorithm::RS256;
            header.kid = Some(client.client_id.clone());
            let key = EncodingKey::from_rsa_pem(pem.as_bytes())
                .map_err(|_| ServiceError::internal(&crate::tr!("error.sso.token_failed")))?;
            encode(&header, &payload, &key)
                .map_err(|_| ServiceError::internal(&crate::tr!("error.sso.token_failed")))?
        } else {
            self.sign_hs256(&payload, &secret, &client.client_id)?
        };
        Ok(token)
    }

    /// HS256 签发（per-client 对称密钥；v5-D2 前 RS256 客户端的回落路径）
    fn sign_hs256(
        &self,
        payload: &serde_json::Value,
        secret: &str,
        _client_id: &str,
    ) -> Result<String, ServiceError> {
        use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
        let mut header = Header::new(Algorithm::HS256);
        header.typ = Some("JWT".to_string());
        encode(
            &header,
            payload,
            &EncodingKey::from_secret(secret.as_bytes()),
        )
        .map_err(|_| ServiceError::internal(&crate::tr!("error.sso.token_failed")))
    }

    /// v5-D2：JWKS 文档——聚合全部启用客户端的 RS256 公钥（kid = client_id）。
    /// HS256 客户端不发布公钥（对称密钥经注册通道分发），本端点仅含 RS256 条目；
    /// 全部为 HS256 时返回空 keys（与 jwks_uri OPTIONAL 语义一致，不影响 RP）。
    ///
    /// b71 吞错治理：原实现 `if let Ok(clients) = …await` 把**数据库故障**折叠成"无客户端"，
    /// 于是故障期间对外发布 `{"keys":[]}` 这份**语法合法但内容错误**的 JWKS——RP 会用它
    /// 校验 RS256 id_token 并全部拒签（且因文档合法而可能缓存一段时间），比直接 5xx 让 RP
    /// 沿用缓存更危险。现改为错误上抛（5xx ⇒ RP 保留上一份 JWKS）。
    pub async fn jwks(&self) -> Result<serde_json::Value, ServiceError> {
        let mut keys: Vec<serde_json::Value> = Vec::new();
        let clients = self.client_repo.find_all_enabled().await.map_err(|e| {
            tracing::warn!("JWKS 聚合读取客户端失败: {e}");
            ServiceError::internal(&crate::tr!("error.sso.jwks_unavailable"))
        })?;
        for c in clients {
            if c.id_token_alg != "RS256" {
                continue;
            }
            let Some(pem_enc) = &c.rsa_private_key else {
                continue;
            };
            let pem = crate::utils::crypto::unseal_sensitive_value(pem_enc, &self.enc_key);
            // D9：kid 优先取登记密钥指纹，为空回退 client_id（存量行为不变）
            let kid = c
                .key_id
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or(c.client_id.as_str());
            // b71：单个客户端密钥解析失败只跳过该 kid（不因一处脏数据让整份 JWKS 5xx），
            // 但必须留痕——静默跳过会让 RP 拿到缺 kid 的文档，排障时无从下手。
            match rsa_public_jwk(&pem, kid) {
                Ok(jwk) => keys.push(jwk),
                Err(e) => {
                    tracing::warn!(client_id = %c.client_id, kid = %kid, error = %e, "JWKS 跳过无法解析的客户端公钥")
                }
            }
        }
        Ok(serde_json::json!({ "keys": keys }))
    }

    // -------------------- userinfo --------------------

    /// 处理 GET|POST /sso/userinfo（Bearer access_token → 按 scope 返回身份声明）
    ///
    /// v4-P0-A：access_token 为不透明令牌——校验方式改为「SHA-256 → GET `sso:at:{hash}` 绑定」，
    /// 不再做任何 JWT 解码（平台 JWT 在此也无效：无绑定即 401）。绑定缺失/删除即吊销，天然即时生效。
    /// v3-K3：同时校验 client 仍存在且启用——禁用/删除客户端后旧令牌立即失效，不再放行到 TTL 过期。
    pub async fn userinfo(
        &self,
        bearer: &str,
        store: &Arc<dyn SharedStore>,
        config: &SsoConfig,
    ) -> Result<serde_json::Value, OidcError> {
        if !config.enabled {
            return Err(OidcError::new(
                "invalid_request",
                crate::tr!("error.sso.disabled"),
            ));
        }
        let invalid = || {
            OidcError::new(
                "invalid_token",
                crate::tr!("error.sso.access_token_invalid"),
            )
        };
        // 不透明令牌：哈希命中绑定才有效
        let at_key = format!(
            "{}{}",
            AT_KEY_PREFIX,
            crate::utils::crypto::token_hash(bearer)
        );
        let raw: Option<String> = store
            .get(&at_key)
            .await
            .map_err(|_| OidcError::new("server_error", crate::tr!("error.common.cache_failed")))?;
        let raw = raw.ok_or_else(invalid)?;
        let binding: AccessBinding = serde_json::from_str(&raw).map_err(|_| invalid())?;
        // v3-K3：client 存在且启用（软删/停用后即时失效）
        let client = self
            .client_repo
            .find_by_client_id(&binding.client_id)
            .await
            .map_err(|_| OidcError::new("server_error", crate::tr!("error.common.cache_failed")))?
            .ok_or_else(invalid)?;
        if client.enabled != "1" {
            return Err(invalid());
        }

        // b478：绑定里的租户与 client 的租户必须一致（同一判据在 authorize 已生效）。
        //
        // 只在校验 authorize 时拦是不够的：`sso:at:{hash}` 绑定是**授权码阶段**写入的
        // （含 `tid`），而 client 的 `tenant_id` 可以在之后被改（平台侧迁移/重挂）。
        // 两处不一致意味着"这个令牌是 A 租户身份签给 B 租户应用"——同一份数据
        // 被两个租户边界共用。按 `invalid_token` 拒绝（不泄露哪一侧不匹配）。
        if !crate::common::tenant::tenant_allowed(binding.tid, client.tenant_id) {
            tracing::warn!(
                user_id = binding.user_id,
                binding_tid = binding.tid,
                client_tid = client.tenant_id,
                client_id = %binding.client_id,
                "userinfo：令牌租户与客户端租户不一致（拒绝）"
            );
            return Err(invalid());
        }

        // b478：**租户运行时必须与 token_refresh 同口径复检**。
        // 病根：`token_refresh` 会 fail-closed 拒绝停用租户续期（见该函数里
        // `eval_tenant_runtime_state` 那段），但 `userinfo` 只查 client.enabled、
        // 不查租户状态 ⇒ 租户被停用后，存量 AT 在其 TTL 内仍能取到
        // `preferred_username`/`email`。同一道闸门两处只装了一处，
        // "停用租户 = 立即断供"这条承诺在 userinfo 上不成立。
        //
        // 口径与 token_refresh 完全一致：读失败 fail-closed（不能因为存储抖动
        // 就当成"租户正常"），宽限期放行（只读约束由业务中间件按写方法拦截，
        // userinfo 本身是只读端点）。
        if binding.tid != 0 {
            let state_key = crate::common::tenant::tenant_state_key(binding.tid);
            let exp_key = crate::common::tenant::tenant_expire_key(binding.tid);
            let vals: Vec<Option<String>> =
                store.get_many(&[state_key, exp_key]).await.map_err(|_| {
                    OidcError::new("server_error", crate::tr!("error.common.cache_failed"))
                })?;
            let expire_epoch = vals
                .get(1)
                .and_then(|v| v.as_deref())
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(0);
            let runtime = crate::common::tenant::eval_tenant_runtime_state(
                vals.first().and_then(|v| v.as_deref()),
                expire_epoch,
                chrono::Utc::now().timestamp(),
            );
            if runtime == crate::common::tenant::TenantRuntimeState::Disabled {
                return Err(OidcError::new(
                    "invalid_token",
                    crate::tr!("error.tenant.disabled"),
                ));
            }
        }

        // 按 scope 最小化下发（v2-I8/§6：profile→preferred_username/name；email→email/email_verified）
        let mut claims = serde_json::Map::new();
        // v5-D5：pairwise 客户端 sub 与 id_token 一致（per-client 稳定假名）
        claims.insert(
            "sub".into(),
            serde_json::json!(resolve_subject(&client, binding.user_id)),
        );
        if binding.scope.iter().any(|s| s == "profile") {
            claims.insert(
                "preferred_username".into(),
                serde_json::json!(binding.username),
            );
            claims.insert("name".into(), serde_json::json!(binding.nick_name));
        }
        if binding.scope.iter().any(|s| s == "email") {
            claims.insert("email".into(), serde_json::json!(binding.email));
            // 本系统无邮箱验证流程：规范要求 claim 存在时必须带 email_verified，恒 false
            claims.insert("email_verified".into(), serde_json::json!(false));
        }
        Ok(serde_json::Value::Object(claims))
    }

    // -------------------- 会话解析 --------------------

    /// 解析浏览器 Cookie 中的 JWT → 身份；无效 / 已登出（黑名单）→ None
    async fn resolve_session(
        &self,
        session_token: Option<&str>,
        store: &Arc<dyn SharedStore>,
        jwt: &JwtConfig,
    ) -> Result<Option<SessionIdentity>, ServiceError> {
        let Some(token) = session_token.filter(|t| !t.is_empty()) else {
            return Ok(None);
        };
        // PAT 前缀令牌不作为登录会话
        let claims = match JwtUtils::verify_token(token, jwt) {
            Ok(c) => c,
            Err(_) => return Ok(None),
        };
        let user_id: i64 = match claims.sub.parse() {
            Ok(v) => v,
            Err(_) => return Ok(None),
        };
        // 会话闸门：黑名单 / 历史 SSO AT 阻断 / 口令版本 / 租户运行时，与 auth 中间件
        // **同一事实源**（`auth_gate_check`）。b102：原实现直接 `get("blacklist:...")`，
        // 在 local 档读的是 `sys_shared_kv` 而吊销权威层在 `sys_token_revocation`
        // ⇒ SSO 授权对普通登出的拉黑完全失明；redis 档读失败又被 `unwrap_or(None)`
        // 当成"未拉黑"（fail-open）。两档统一走语义方法，失败 fail-closed。
        let token_hash = crate::utils::crypto::token_hash(token);
        let uid = user_id.to_string();
        let gate = tokio::time::timeout(
            std::time::Duration::from_secs(crate::db::redis::redis_cmd_timeout_secs()),
            store.auth_gate_check(&token_hash, &uid, claims.tid),
        )
        .await
        .map_err(|_| {
            tracing::error!(user_id, "SSO 会话闸门查询超时（fail-closed）");
            ServiceError::new(503, crate::tr!("error.auth.auth_unavailable"))
        })?
        .map_err(|e| {
            tracing::error!(user_id, error = %e, "SSO 会话闸门查询失败（fail-closed）");
            ServiceError::new(503, crate::tr!("error.auth.auth_unavailable"))
        })?;
        if gate.blacklisted || gate.sso_at_bound {
            return Ok(None);
        }
        if let Some(current_ver) = gate.pwd_ver
            && current_ver > claims.pwd_ver
        {
            return Ok(None);
        }
        if claims.tid != 0
            && crate::common::tenant::eval_tenant_runtime_state(
                gate.tenant_state.as_deref(),
                gate.tenant_expire.unwrap_or(0),
                chrono::Utc::now().timestamp(),
            ) == crate::common::tenant::TenantRuntimeState::Disabled
        {
            return Ok(None);
        }
        // v3-P0-B：登记登录会话索引（`sso:sess:{uid}` = hash 集合），
        // end_session 可按用户跨端拉黑全部 IdP 会话；TTL = JWT 剩余寿命。
        let remaining = (claims.exp as i64)
            .saturating_sub(chrono::Utc::now().timestamp())
            .max(60);
        let sess_key = format!("{}{}", SESS_KEY_PREFIX, user_id);
        // SADD + EXPIRE 合并走 trait 集合方法。b102：失败必须留痕——索引缺成员会让
        // `end_session` 的跨端拉黑漏掉这条会话（登录本身不因此失败，但静默失败不可接受）。
        if let Err(e) = store
            .set_add(&sess_key, &token_hash, remaining as u64)
            .await
        {
            tracing::warn!(
                user_id,
                error = %e,
                "登记 SSO 登录会话索引失败（跨端拉黑将漏掉本会话）"
            );
        }
        Ok(Some(SessionIdentity {
            user_id,
            username: claims.username,
            // v3 P1'-1：登录 JWT 的 iat 即用户认证时刻（claims.rs:123 签发时写入）
            auth_time: claims.iat as i64,
            // v5-N2 Phase 1：租户 ID 随会话携带
            tid: claims.tid,
        }))
    }

    // -------------------- 客户端 CRUD --------------------

    /// 查询某客户端登记的回调地址白名单（供 RP-initiated logout 校验 post_logout_redirect_uri）
    pub async fn client_redirect_uris(&self, client_id: &str) -> Result<Vec<String>, ServiceError> {
        let Some(c) = self.client_repo.find_by_client_id(client_id).await? else {
            return Ok(Vec::new());
        };
        // b181：post_logout_redirect_uri 校验也是授权边界，解码失败必须留痕（fail-closed 不变）
        Ok(decode_authz_list(
            &c.redirect_uris,
            "redirect_uris",
            &c.client_id,
        ))
    }

    // -------------------- 自助授权管理（v4-R8） --------------------

    /// 当前用户"已授权应用"列表（client_name 用同意时快照，v4-R6）
    pub async fn list_user_grants(&self, user_id: i64) -> Result<Vec<SsoGrantVo>, ServiceError> {
        let rows = self.consent_repo.find_by_user(user_id).await?;
        Ok(rows
            .into_iter()
            .map(|m| SsoGrantVo {
                client_id: m.client_id,
                client_name: m.client_name_snapshot,
                scopes: serde_json::from_str(&m.scopes).unwrap_or_default(),
                consented_at: crate::common::datetime::format_utc_naive_local_opt(m.consented_at),
            })
            .collect())
    }

    /// 用户撤销对某 client 的授权：物理删除同意记录 + 级联吊销该客户端名下的 SSO access_token。
    /// 返回是否确实存在有效授权（不存在时幂等成功，前端提示已撤销）。
    pub async fn revoke_user_grant(
        &self,
        user_id: i64,
        client_id: &str,
        store: &Arc<dyn SharedStore>,
    ) -> Result<bool, ServiceError> {
        let revoked = self.consent_repo.revoke(user_id, client_id).await?;
        if revoked {
            let tally = self
                .revoke_user_client_tokens(store, user_id, client_id)
                .await;
            log_revoke_tally("用户撤销 SSO 授权", &tally);
        }
        Ok(revoked)
    }

    pub async fn get_client_page(
        &self,
        q: SsoClientQueryDto,
        operator_tid: i64,
    ) -> Result<(Vec<SsoClientVo>, u64), ServiceError> {
        // b483：页码/条数的钳制必须由 `page_args` 同源上报（旧实现先各自 clamp
        // 再调 offset_of：`pageSize=500` 被静默换成 100、`pageNum=2000` 被静默换成
        // 1000，响应里两个提示头都不会出现）。
        let (offset, page_size) =
            crate::common::page::page_args(q.page_num.unwrap_or(1), q.page_size.unwrap_or(10));
        let (rows, total) = self
            .client_repo
            .find_page_filtered(
                offset,
                page_size,
                q.client_name.as_deref(),
                q.client_id.as_deref(),
                q.enabled.as_deref(),
                // v5-N2 Phase 2：租户过滤（平台管理员 tid=0 全量；租户用户本租户隔离）
                crate::common::tenant::tenant_scope(operator_tid),
            )
            .await?;
        Ok((rows.into_iter().map(client_to_vo).collect(), total))
    }

    pub async fn get_client_by_pk(
        &self,
        pk: i64,
        operator_tid: i64,
    ) -> Result<SsoClientVo, ServiceError> {
        let m =
            self.client_repo.find_by_pk(pk).await?.ok_or_else(|| {
                ServiceError::not_found(&crate::tr!("error.sso.client_not_found"))
            })?;
        // v5-N2 Phase 2：读归属校验（跨租户资源按 404 语义隐藏存在性）
        if !crate::common::tenant::tenant_allowed(operator_tid, m.tenant_id) {
            return Err(ServiceError::not_found(&crate::tr!(
                "error.sso.client_not_found"
            )));
        }
        Ok(client_to_vo(m))
    }

    pub async fn add_client(
        &self,
        dto: SsoClientUpsertDto,
        create_by: &str,
        operator_tid: i64,
    ) -> Result<SsoClientCreateResult, ServiceError> {
        validate_client_name(&dto.client_name)?;
        let redirect_uris = validate_redirect_uris(&dto.redirect_uris)?;
        let scopes = validate_scopes(&dto.scopes)?;
        let grant_types = normalize_grant_types(dto.grant_types.as_deref());
        // v3 P1'-3：logo_uri 同意页渲染前必须服务端校验
        let logo_uri = validate_logo_uri(&dto.logo_uri)?;
        validate_client_remark(&dto.remark)?;

        // client_id：留空自动生成，否则校验格式 + 唯一
        let client_id = match dto.client_id.as_deref().map(str::trim) {
            Some(cid) if !cid.is_empty() => {
                if !is_valid_client_id(cid) {
                    return Err(ServiceError::bad_request(&crate::tr!(
                        "error.sso.client_id_required"
                    )));
                }
                if self.client_repo.exists_by_client_id(cid).await? {
                    return Err(ServiceError::bad_request(&crate::tr!(
                        "error.sso.client_id_exists"
                    )));
                }
                // v4 §1.3：保留字双校验——静态通用表 + 动态配置值（jwt.audience/issuer 等），
                // 防止 client_id 与平台自身命名空间/受众标识撞名造成令牌语义混淆。
                if RESERVED_CLIENT_IDS.contains(&cid) || self.reserved_ids.iter().any(|r| r == cid)
                {
                    return Err(ServiceError::bad_request(&crate::tr!(
                        "error.sso.client_id_reserved"
                    )));
                }
                cid.to_string()
            }
            _ => loop {
                let cid = format!("app_{}", random_urlsafe(12));
                if !self.client_repo.exists_by_client_id(&cid).await? {
                    break cid;
                }
            },
        };

        // 密钥：明文 client_secret 返回一次；id_token_secret 仅服务端持有。
        // v3-P1'-4：主密钥已配置时必须加密成功才落库（fail-closed，拒绝明文入库）；
        // 主密钥未配置（迁移期 fail-open 策略）才允许明文。
        let client_secret = random_urlsafe(32);
        let client_secret_hash = crate::utils::crypto::token_hash(&client_secret);
        let id_token_secret = random_urlsafe(32);
        let id_token_secret_stored = if self.enc_key.is_empty() {
            tracing::warn!("CONFIG_ENC_KEY 未配置：id_token_secret 以明文落库（迁移期 fail-open）");
            id_token_secret
        } else {
            crate::utils::crypto::encrypt_config_value(&id_token_secret, &self.enc_key).map_err(
                |e| {
                    tracing::error!(
                        "id_token_secret 加密失败，拒绝创建客户端（fail-closed）: {}",
                        e
                    );
                    ServiceError::internal(&crate::tr!("error.sso.secret_encrypt_failed"))
                },
            )?
        };

        // v5-D2：RS256 私钥（PKCS#8 PEM）——新增客户端默认 RS256 签名；
        // 私钥信封加密落库（key 未配置时明文，迁移期策略），公钥经 /sso/jwks 发布。
        // keygen 为 CPU 密集大栈操作：spawn_blocking 避免阻塞 tokio worker
        //（v5-D2 修正：真实运行发现 tokio 栈上 keygen stack overflow 硬崩）
        let rsa_private_pem = tokio::task::spawn_blocking(generate_rsa_private_pem)
            .await
            .map_err(|e| ServiceError::internal("RSA keygen 任务失败").with_source(e))?
            .map_err(|e| ServiceError::internal("RSA 密钥生成失败").with_source(e))?;
        // D9：登记密钥指纹（kid）——必须在私钥被信封加密/移出前由明文 PEM 计算
        let key_id = rsa_key_thumbprint(&rsa_private_pem)
            .map_err(|e| ServiceError::internal("RSA thumbprint 计算失败").with_source(e))?;
        let rsa_private_stored = if self.enc_key.is_empty() {
            tracing::warn!("CONFIG_ENC_KEY 未配置：rsa_private_key 以明文落库（迁移期 fail-open）");
            rsa_private_pem
        } else {
            crate::utils::crypto::encrypt_config_value(&rsa_private_pem, &self.enc_key).map_err(
                |e| {
                    tracing::error!("RSA 私钥加密失败，拒绝创建客户端（fail-closed）: {}", e);
                    ServiceError::internal(&crate::tr!("error.sso.secret_encrypt_failed"))
                },
            )?
        };

        let now = datetime::now_naive();
        let am = ClientActiveModel {
            client_id: Set(client_id.clone()),
            client_secret_hash: Set(client_secret_hash),
            id_token_secret: Set(id_token_secret_stored),
            id_token_alg: Set(normalize_id_token_alg(dto.id_token_alg.as_deref())),
            rsa_private_key: Set(Some(rsa_private_stored)),
            key_id: Set(Some(key_id)),
            subject_type: Set(normalize_subject_type(dto.subject_type.as_deref())),
            sector_identifier_uri: Set(validate_sector_identifier(
                dto.sector_identifier_uri.as_deref(),
            )?),
            client_name: Set(dto.client_name.trim().to_string()),
            logo_uri: Set(logo_uri),
            redirect_uris: Set(to_json_array(&redirect_uris)?),
            scopes: Set(to_json_array(&scopes)?),
            grant_types: Set(to_json_array(&grant_types)?),
            consent_required: Set(normalize_flag(dto.consent_required.as_deref(), "1")),
            enabled: Set(normalize_flag(dto.enabled.as_deref(), "1")),
            remark: Set(dto.remark),
            // v5-N2 Phase 2：归属写入（平台管理员 tid=0 → 平台资源；租户管理员 → 本租户）
            tenant_id: Set(operator_tid),
            create_by: Set(create_by.to_string()),
            update_by: Set(create_by.to_string()),
            create_time: Set(Some(now)),
            update_time: Set(Some(now)),
            ..Default::default()
        };
        // b460：签发 client 凭据必须留痕（同事务）。谁新建了哪个 client、
        // 带什么 redirect_uris，是"授权码可能被引导到哪"的唯一归因线索。
        let db_owned = self.client_repo.base().db().clone();
        let repo = self.client_repo.clone();
        let audit_am = am.clone();
        let operator_owned = create_by.to_string();
        let saved = db_owned
            .transaction::<_, crate::entity::sys_oauth_client::Model, ServiceError>(|txn| {
                let repo = repo.clone();
                let audit_am = audit_am.clone();
                let operator_owned = operator_owned.clone();
                Box::pin(async move {
                    let saved = repo.base().insert_conn(txn, audit_am).await?;
                    crate::service::sys_audit_change_service::audit_insert(
                        txn,
                        "sys_oauth_client",
                        &saved.sso_client_id.to_string(),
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
                    tracing::error!("SSO 客户端创建事务连接错误: {}", db_err);
                    ServiceError::internal("创建客户端失败").with_source(db_err)
                }
            })?;
        Ok(SsoClientCreateResult {
            client_id,
            client_secret,
            client: client_to_vo(saved),
        })
    }

    pub async fn edit_client(
        &self,
        dto: SsoClientUpsertDto,
        update_by: &str,
        operator_tid: i64,
        store: &Arc<dyn SharedStore>,
    ) -> Result<SsoClientVo, ServiceError> {
        if dto.sso_client_id <= 0 {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.sso.batch_id_invalid"
            )));
        }
        validate_client_name(&dto.client_name)?;
        let redirect_uris = validate_redirect_uris(&dto.redirect_uris)?;
        let scopes = validate_scopes(&dto.scopes)?;
        // b559：所有可选字段区分“未传（None=保持现值）”与“显式传入（空串=清空）”。
        // 旧实现把 None 直接交给 normalize/validate，未传字段会被重置成默认值——
        // 与本函数下方“未回传保留原值”的契约相反。
        let grant_types_patch = match dto.grant_types.as_deref() {
            Some(list) => Some(to_json_array(&normalize_grant_types(Some(list)))?),
            None => None,
        };
        // v3 P1'-3：logo_uri 同意页渲染前必须服务端校验
        let logo_uri_patch = match dto.logo_uri.as_ref() {
            Some(raw) => Some(validate_logo_uri(&Some(raw.clone()))?),
            None => None,
        };
        let sector_identifier_patch = match dto.sector_identifier_uri.as_deref() {
            Some(raw) => Some(validate_sector_identifier(Some(raw))?),
            None => None,
        };
        validate_client_remark(&dto.remark)?;

        let m = self
            .client_repo
            .find_by_pk(dto.sso_client_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.sso.client_not_found")))?;
        // v5-N2 Phase 2：写归属校验（跨租户资源按 404 语义拒绝）
        if !crate::common::tenant::tenant_allowed(operator_tid, m.tenant_id) {
            return Err(ServiceError::not_found(&crate::tr!(
                "error.sso.client_not_found"
            )));
        }

        let logo_uri = logo_uri_patch.unwrap_or_else(|| m.logo_uri.clone());
        let grant_types = grant_types_patch.unwrap_or_else(|| m.grant_types.clone());
        let sector_identifier_uri =
            sector_identifier_patch.unwrap_or_else(|| m.sector_identifier_uri.clone());
        let existing_remark = m.remark.clone();
        // 未回传时保留原值（consent_required / enabled 可选）
        let consent_required = normalize_flag(dto.consent_required.as_deref(), &m.consent_required);
        let enabled = normalize_flag(dto.enabled.as_deref(), &m.enabled);
        // v5-D2/D5：算法与 subject 类型可选更新（未回传保留原值）。
        // 注意：pairwise 切换会使已发令牌的 sub 变化（RP 视为新用户），前端承担确认提示；
        // HS256 切换不删除 RSA 私钥（切回 RS256 立即恢复非对称签名）。
        let id_token_alg = match dto.id_token_alg.as_deref() {
            Some(v) => normalize_id_token_alg(Some(v)),
            None => m.id_token_alg.clone(),
        };
        let subject_type = match dto.subject_type.as_deref() {
            Some(v) => normalize_subject_type(Some(v)),
            None => m.subject_type.clone(),
        };

        // v5-D2 修正：显式切到 RS256 且当前无 RSA 私钥时**当场生成**——启动 ensure
        // 只覆盖"启动时点已声明 RS256"的客户端，存量 HS256 客户端中途切换会留下
        // key NULL 窗口（签发回落 HS256，与 RP 预期的 JWKS 验签不符）。生成后信封
        // 加密落库（同 add_client；CONFIG_ENC_KEY 未配置时明文，迁移期策略）。
        let mut new_rsa_key: Option<String> = None;
        let mut new_key_id: Option<String> = None;
        if id_token_alg == "RS256" && dto.id_token_alg.is_some() && m.rsa_private_key.is_none() {
            let pem = tokio::task::spawn_blocking(generate_rsa_private_pem)
                .await
                .map_err(|e| ServiceError::internal("RSA keygen 任务失败").with_source(e))?
                .map_err(|e| ServiceError::internal("RSA 密钥生成失败").with_source(e))?;
            // D9：同步登记新密钥指纹（kid），保证 JWKS 与库内私钥重新对齐
            new_key_id =
                Some(rsa_key_thumbprint(&pem).map_err(|e| {
                    ServiceError::internal("RSA thumbprint 计算失败").with_source(e)
                })?);
            let sealed = if self.enc_key.is_empty() {
                tracing::warn!(
                    "CONFIG_ENC_KEY 未配置：rsa_private_key 以明文落库（迁移期 fail-open）"
                );
                pem
            } else {
                crate::utils::crypto::encrypt_config_value(&pem, &self.enc_key).map_err(|e| {
                    tracing::error!("RSA 私钥加密失败（fail-closed）: {}", e);
                    ServiceError::internal(&crate::tr!("error.sso.secret_encrypt_failed"))
                })?
            };
            new_rsa_key = Some(sealed);
        }

        // b577：仅显式 Set 可编辑列，杜绝密钥/创建列被覆盖；写入前记录
        // `update_time` 快照做 CAS，避免编辑/启停/删除/密钥轮换互相覆盖。
        let snapshot_update_time = m.update_time;
        let m_before = m.clone();
        let write_now = datetime::now_naive();
        let mut am = ClientActiveModel {
            client_name: Set(dto.client_name.trim().to_string()),
            logo_uri: Set(logo_uri),
            redirect_uris: Set(to_json_array(&redirect_uris)?),
            scopes: Set(to_json_array(&scopes)?),
            grant_types: Set(grant_types),
            id_token_alg: Set(id_token_alg),
            subject_type: Set(subject_type),
            sector_identifier_uri: Set(sector_identifier_uri),
            consent_required: Set(consent_required),
            enabled: Set(enabled),
            remark: Set(dto.remark.or(existing_remark)),
            update_by: Set(update_by.to_string()),
            update_time: Set(Some(write_now)),
            ..Default::default()
        };
        if let Some(sealed) = new_rsa_key {
            am.rsa_private_key = Set(Some(sealed));
        }
        if let Some(kid) = new_key_id {
            am.key_id = Set(Some(kid));
        }

        // b460：同上——改 redirect_uris / sector_identifier_uri / subject_type 都会
        // 改变"授权码往哪送、subject 怎么算"，必须可归因。
        // b577：CAS + 重读 + 审计同事务；落败区分「已删 404」与「被并发修改 409」。
        let db_owned = self.client_repo.base().db().clone();
        let repo = self.client_repo.clone();
        let audit_before = m_before.clone();
        let operator_owned = update_by.to_string();
        let pk = dto.sso_client_id;
        let saved = db_owned
            .transaction::<_, crate::entity::sys_oauth_client::Model, ServiceError>(|txn| {
                let repo = repo.clone();
                let am = am.clone();
                let audit_before = audit_before.clone();
                let operator_owned = operator_owned.clone();
                Box::pin(async move {
                    let changed = Self::update_client_if_snapshot_unchanged(
                        txn,
                        pk,
                        snapshot_update_time,
                        am,
                    )
                    .await?;
                    if changed != 1 {
                        let alive = repo.find_by_pk_conn(txn, pk).await?.is_some();
                        if alive {
                            return Err(ServiceError::conflict(&crate::tr!(
                                "error.sso.client_conflict"
                            )));
                        }
                        return Err(ServiceError::not_found(&crate::tr!(
                            "error.sso.client_not_found"
                        )));
                    }
                    let saved = repo.find_by_pk_conn(txn, pk).await?.ok_or_else(|| {
                        ServiceError::not_found(&crate::tr!("error.sso.client_not_found"))
                    })?;
                    crate::service::sys_audit_change_service::audit_update(
                        txn,
                        "sys_oauth_client",
                        &saved.sso_client_id.to_string(),
                        &audit_before,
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
                    tracing::error!("SSO 客户端更新事务连接错误: {}", db_err);
                    ServiceError::internal("更新客户端失败").with_source(db_err)
                }
            })?;

        // b478：**停用必须级联吊销存量 AT**，与 `toggle_client` 同口径。
        //
        // 病根：`enabled` 是 `SsoClientUpsertDto` 的可编辑列（`normalize_flag` 允许传 "0"），
        // 但本函数此前只落库、不吊销；而 `toggle_client`（另一个把 enabled 改 0 的入口）
        // 有 `revoke_user_client_tokens` 级联。同一语义两个写入口、两种严格度：
        // 管理员用"编辑"停用客户端 → 名下用户手里的 access_token 继续有效；
        // 之后再启用（编辑或开关）→ 那批本该被永久作废的令牌原样复活。
        // 反向也成立：只走编辑停用时，用户"停用即失效"的预期从未兑现。
        //
        // 位置在事务提交之后：吊销是共享态副作用，不得回滚业务写入（否则"库说停用了、
        // 令牌还在"，比不吊销更难排查）。`saved.enabled` 取的是**落库后的真实值**，
        // 而不是 dto 里的入参（`normalize_flag` 可能把它规整过）。
        if saved.enabled != "1" {
            let user_ids = self
                .consent_repo
                .user_ids_by_client(&saved.client_id)
                .await?;
            let mut cascade = RevokeTally::default();
            for uid in user_ids {
                cascade.merge(
                    &self
                        .revoke_user_client_tokens(store, uid, &saved.client_id)
                        .await,
                );
            }
            log_revoke_tally("编辑停用 SSO 客户端", &cascade);
        }
        Ok(client_to_vo(saved))
    }

    /// 批量删除客户端（v4-R9：**软删** + 级联清理）。
    ///
    /// 级联顺序（先吊销令牌再软删，避免竞态窗口内已删客户端仍可用旧令牌换身份）：
    /// 1. 逐个取有效客户端 → client_id；
    /// 2. 对每个 client 查出已授权用户 → 全量吊销其 SSO access_token（sso:at:* + online:*）；
    /// 3. 删除该 client 的全部同意记录；
    /// 4. 软删客户端（del_flag='2'，client_id 唯一约束不释放，防重建撞名，v2-K4）。
    pub async fn delete_clients(
        &self,
        ids: Vec<i64>,
        store: &Arc<dyn SharedStore>,
        operator_tid: i64,
        operator_user_id: Option<i64>,
        operator_name: &str,
    ) -> Result<(), ServiceError> {
        if ids.is_empty() {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.sso.batch_id_invalid"
            )));
        }

        // B-1：ORM 步骤（归属校验 / 取待吊销用户集 / 物理删同意记录 / 软删客户端）
        // 全部收敛进**单个事务**——中途失败不得留下"同意记录已清但客户端仍在"的
        // 半成品（原实现无事务，物理删同意记录后 soft_delete 失败即产生该不一致）。
        //
        // store（Redis/DB 共享态）侧的令牌吊销**不可回滚**，故必须推迟到事务提交
        // 之后执行：若事务失败则 store 不动（安全）；若提交后吊销失败，最坏是令牌
        // 多活至 TTL（可重试、可接受），绝不会出现"数据已回滚但令牌已被吊销"的镜像
        // 不一致。这里用事务内收集 + 提交后执行两阶段表达该顺序。
        let client_repo = self.client_repo.clone();
        let consent_repo = self.consent_repo.clone();

        // 事务提交后待吊销的 (user_id, client_id) 集合
        let mut pending_revocations: Vec<(i64, String)> = Vec::new();
        {
            let txn = client_repo
                .base()
                .db()
                .begin()
                .await
                .map_err(|e| ServiceError::internal("开启事务失败").with_source(e))?;

            // b351：N+1 收敛——批查存在性/归属 → 一次 IN 取回 (client_id, user_id) 对
            // → 一次 IN 删除。语义与逐行版逐字段一致：不存在的 id 幂等跳过、
            // 跨租户 404（事务未提交即回滚），删除集与吊销集严格一致。
            let found = client_repo.find_by_pks_conn(&txn, &ids).await?;
            for m in &found {
                // v5-N2 Phase 2：写归属校验（跨租户资源按 404 语义拒绝）
                if !crate::common::tenant::tenant_allowed(operator_tid, m.tenant_id) {
                    // txn 未提交，Drop 时自动回滚
                    return Err(ServiceError::not_found(&crate::tr!(
                        "error.sso.client_not_found"
                    )));
                }
            }
            // b567：逐行 update_time 快照 CAS + del_flag!='2' 条件认领软删，替代按主键集合
            // 无校验批量软删。并发双删时后到者影响行数 0 且回读已删 ⇒ 幂等跳过该行（不删同意、
            // 不加入待吊销、不写第二条 DELETE 审计）；若行仍存活（并发编辑改了 update_time）
            // 返回 409 并整批回滚，避免静默半成功。最后仅对本次真正认领成功的行做级联与审计。
            let now = crate::common::datetime::now_naive();
            let mut claimed = Vec::new();
            for m in found {
                let snapshot_update_time = m.update_time;
                let mut upd = crate::entity::sys_oauth_client::Entity::update_many()
                    .col_expr(
                        crate::entity::sys_oauth_client::Column::DelFlag,
                        sea_orm::sea_query::Expr::value("2"),
                    )
                    .col_expr(
                        crate::entity::sys_oauth_client::Column::UpdateTime,
                        sea_orm::sea_query::Expr::value(Some(now)),
                    )
                    .filter(
                        crate::entity::sys_oauth_client::Column::SsoClientId.eq(m.sso_client_id),
                    )
                    .filter(crate::entity::sys_oauth_client::Column::DelFlag.ne("2"));
                upd = match snapshot_update_time {
                    Some(t) => {
                        upd.filter(crate::entity::sys_oauth_client::Column::UpdateTime.eq(t))
                    }
                    None => {
                        upd.filter(crate::entity::sys_oauth_client::Column::UpdateTime.is_null())
                    }
                };
                let changed = upd.exec(&txn).await?;
                if changed.rows_affected != 1 {
                    let alive =
                        crate::entity::sys_oauth_client::Entity::find_by_id(m.sso_client_id)
                            .filter(crate::entity::sys_oauth_client::Column::DelFlag.ne("2"))
                            .one(&txn)
                            .await?
                            .is_some();
                    if alive {
                        return Err(ServiceError::conflict(&crate::tr!(
                            "error.sso.client_conflict"
                        )));
                    }
                    continue;
                }
                claimed.push(m);
            }
            let client_ids: Vec<String> = claimed.iter().map(|m| m.client_id.clone()).collect();
            if !client_ids.is_empty() {
                let pairs = consent_repo
                    .pairs_by_clients_conn(&txn, &client_ids)
                    .await?;
                // 事务内物理删同意记录（历史审计可走操作日志）
                consent_repo
                    .delete_by_clients_conn(&txn, &client_ids)
                    .await?;
                // 记录待吊销项（提交后执行）
                pending_revocations.extend(pairs.into_iter().map(|(cid, uid)| (uid, cid)));
            }

            // b460：批量删除逐行留痕（DELETE 快照必须是**删除前**的那一行，
            // 所以用上面 already 取回的 `claimed`，而不是删完再查——那时已查不到）。
            // 放 commit 之前：审计失败则整批回滚，不留"客户端已删但查不到是谁删的"。
            for m in &claimed {
                crate::service::sys_audit_change_service::audit_delete(
                    &txn,
                    "sys_oauth_client",
                    &m.sso_client_id.to_string(),
                    m,
                    operator_user_id,
                    Some(operator_name),
                )
                .await?;
            }

            txn.commit()
                .await
                .map_err(|e| ServiceError::internal("提交事务失败").with_source(e))?;
        }

        // ===== 事务已提交，以下为不可回滚的 store 侧级联吊销（best-effort 由实现内部保证）=====
        // v5 第九轮修正：原误用 revoke_user_sso_tokens（**全量**吊销该用户所有客户端的
        // AT）——删客户端 A 不应波及用户对客户端 B 的有效会话；
        // 现按 client 粒度（仅删 client_id 匹配的绑定与 online）。
        let mut cascade = RevokeTally::default();
        for (uid, client_id) in pending_revocations {
            cascade.merge(&self.revoke_user_client_tokens(store, uid, &client_id).await);
        }
        log_revoke_tally("删除 SSO 客户端", &cascade);

        Ok(())
    }

    /// 启停客户端（v5-S6：**停用即吊销**该 client 名下全部用户的 SSO AT——
    /// 否则重新启用后 TTL 内存量绑定复活；启用方向无需副作用）。
    /// 停用期间 userinfo 的 client.enabled 校验本就拒绝旧令牌，本步把语义做实。
    pub async fn toggle_client(
        &self,
        pk: i64,
        enabled: &str,
        store: &Arc<dyn SharedStore>,
        operator_tid: i64,
        operator_user_id: Option<i64>,
        operator_name: &str,
    ) -> Result<(), ServiceError> {
        let m =
            self.client_repo.find_by_pk(pk).await?.ok_or_else(|| {
                ServiceError::not_found(&crate::tr!("error.sso.client_not_found"))
            })?;
        // v5-N2 Phase 2：写归属校验（跨租户资源按 404 语义拒绝）
        if !crate::common::tenant::tenant_allowed(operator_tid, m.tenant_id) {
            return Err(ServiceError::not_found(&crate::tr!(
                "error.sso.client_not_found"
            )));
        }
        // 仅将 enabled/update_by/update_time 标记为 Set，配合快照 CAS。
        // b460：启停是治理动作（停用还级联吊销该 client 名下全部用户的 SSO AT），
        // 必须同事务留痕。
        let next_enabled = if enabled == "1" { "1" } else { "0" }.to_string();
        let snapshot_update_time = m.update_time;
        let m_before = m.clone();
        let am = ClientActiveModel {
            enabled: Set(next_enabled.clone()),
            update_by: Set(operator_name.to_string()),
            update_time: Set(Some(datetime::now_naive())),
            ..Default::default()
        };
        let db_owned = self.client_repo.base().db().clone();
        let repo = self.client_repo.clone();
        let saved = db_owned
            .transaction::<_, ClientModel, ServiceError>(|txn| {
                let repo = repo.clone();
                let am = am.clone();
                let before = m_before.clone();
                // b474：操作人必须带进闭包（`&str` 不能直接逃进 'static future）
                let operator_name = operator_name.to_string();
                Box::pin(async move {
                    let changed = Self::update_client_if_snapshot_unchanged(
                        txn,
                        pk,
                        snapshot_update_time,
                        am,
                    )
                    .await?;
                    if changed != 1 {
                        let alive = repo.find_by_pk_conn(txn, pk).await?.is_some();
                        if alive {
                            return Err(ServiceError::conflict(&crate::tr!(
                                "error.sso.client_conflict"
                            )));
                        }
                        return Err(ServiceError::not_found(&crate::tr!(
                            "error.sso.client_not_found"
                        )));
                    }
                    let saved = repo.find_by_pk_conn(txn, pk).await?.ok_or_else(|| {
                        ServiceError::not_found(&crate::tr!("error.sso.client_not_found"))
                    })?;
                    crate::service::sys_audit_change_service::audit_update(
                        txn,
                        "sys_oauth_client",
                        &saved.sso_client_id.to_string(),
                        &before,
                        &saved,
                        operator_user_id,
                        Some(operator_name.as_str()),
                    )
                    .await?;
                    Ok(saved)
                })
            })
            .await
            .map_err(|e| match e {
                sea_orm::TransactionError::Transaction(se) => se,
                sea_orm::TransactionError::Connection(db_err) => {
                    tracing::error!("SSO 客户端启停事务连接错误: {}", db_err);
                    ServiceError::internal("更新客户端状态失败").with_source(db_err)
                }
            })?;
        // v5-S6：停用 → 按 client 粒度吊销该客户端名下全部用户的 AT；
        // 以落库后的真实状态为准，避免并发启停按陈旧入参误吊销。
        if saved.enabled != "1" {
            let user_ids = self
                .consent_repo
                .user_ids_by_client(&saved.client_id)
                .await?;
            let mut cascade = RevokeTally::default();
            for uid in user_ids {
                cascade.merge(
                    &self
                        .revoke_user_client_tokens(store, uid, &saved.client_id)
                        .await,
                );
            }
            log_revoke_tally("停用 SSO 客户端", &cascade);
        }
        Ok(())
    }

    /// **SSO D9：轮换 `client_secret`（零停机「双密钥读取期」）**。
    ///
    /// 语义（与 JWT 多密钥轮换同构）：
    /// 1. 生成新 secret，明文**仅本次响应返回一次**（落库只存 SHA-256 摘要）；
    /// 2. 轮换前的摘要移入 `previous_client_secret_hash` ⇒ 过渡期内**新旧两把都能鉴权**
    ///    （RP 换配期间不断服）；旧密钥命中时打 WARN 便于运维收口；
    /// 3. RP 换配完成后调用 [`Self::clear_previous_client_secret`] 结束过渡期 ⇒ 旧密钥立即失效。
    ///
    /// 归属：非本租户客户端按 404 语义拒绝。返回 [`SsoClientRotateResult`]（含一次性明文）。
    pub async fn rotate_client_secret(
        &self,
        pk: i64,
        update_by: &str,
        operator_tid: i64,
    ) -> Result<SsoClientRotateResult, ServiceError> {
        let m =
            self.client_repo.find_by_pk(pk).await?.ok_or_else(|| {
                ServiceError::not_found(&crate::tr!("error.sso.client_not_found"))
            })?;
        if !crate::common::tenant::tenant_allowed(operator_tid, m.tenant_id) {
            return Err(ServiceError::not_found(&crate::tr!(
                "error.sso.client_not_found"
            )));
        }
        let client_id = m.client_id.clone();
        // b460：before 快照（rotate 之后 `m` 后面不再被消费，这里直接克隆）
        let m_before_rotate = m.clone();
        let previous_hash = m.client_secret_hash.clone();
        let new_secret = random_urlsafe(32);
        let new_hash = crate::utils::crypto::token_hash(&new_secret);
        // 审计的 after 需要"新摘要"——`new_hash` 会被 move 进 ActiveModel，先留一份
        let new_hash_for_audit = new_hash.clone();
        // b337：轮换用**期望旧摘要**做 CAS。原实现"读行 → 整行 update"在并发轮换时：
        // A、B 都读到 H0 → A 写 (current=H1, previous=H0) 返回明文 S1 → B 写
        // (current=H2, previous=H0) 返回明文 S2 ⇒ **S1 既不是当前密钥也不在双密钥
        // 读取期**（previous 被覆盖成 H0），A 的调用方立刻鉴权失败，而两个请求都回 200。
        // CAS 落败方拿 409 明确要求刷新，不会拿到一把"生下来就无效"的密钥。
        let rotate_now = datetime::now_naive();
        let am = ClientActiveModel {
            previous_client_secret_hash: Set(Some(previous_hash.clone())),
            client_secret_hash: Set(new_hash),
            update_by: Set(update_by.to_string()),
            update_time: Set(Some(rotate_now)),
            ..Default::default()
        };
        // b460：CAS + 审计**同事务**。轮换 = 换发凭据（旧密钥移入双密钥过渡期），
        // 属于凭据变更，必须可归因。
        let db_owned = self.client_repo.base().db().clone();
        let update_by_owned = update_by.to_string();
        let res = db_owned
            .transaction::<_, u64, ServiceError>(|txn| {
                let before = m_before_rotate.clone();
                let am = am.clone();
                let expected = previous_hash.clone();
                let operator = update_by_owned.clone();
                let after_hash = new_hash_for_audit.clone();
                Box::pin(async move {
                    let res =
                        Self::update_client_if_secret_unchanged(txn, pk, expected, am).await?;
                    if res > 0 {
                        // after 快照用**真值**：current=新摘要、previous=旧摘要。
                        // 摘要为 SHA-256（非明文），`audit_snapshot` 还会再脱敏一层。
                        let mut after = before.clone();
                        after.client_secret_hash = after_hash;
                        after.previous_client_secret_hash = Some(before.client_secret_hash.clone());
                        after.update_by = operator.clone();
                        after.update_time = Some(rotate_now);
                        crate::service::sys_audit_change_service::audit_update(
                            txn,
                            "sys_oauth_client",
                            &before.sso_client_id.to_string(),
                            &before,
                            &after,
                            None,
                            Some(operator.as_str()),
                        )
                        .await?;
                    }
                    // res == 0（并发落败）⇒ 什么都没改，不留痕
                    Ok(res)
                })
            })
            .await
            .map_err(|e| match e {
                sea_orm::TransactionError::Transaction(se) => se,
                sea_orm::TransactionError::Connection(db_err) => {
                    tracing::error!("SSO 客户端密钥轮换事务连接错误: {}", db_err);
                    ServiceError::internal("轮换客户端密钥失败").with_source(db_err)
                }
            })?;
        if res == 0 {
            return Err(ServiceError::new(
                409,
                crate::tr!("error.sso.secret_conflict"),
            ));
        }
        Ok(SsoClientRotateResult {
            client_id,
            client_secret: new_secret,
        })
    }

    /// 仅当 `client_secret_hash` 仍等于期望值时更新客户端行（CAS），返回影响行数。
    ///
    /// 为什么用条件更新而不是锁：这是**单行状态机**，`UPDATE … WHERE hash=?` 在三方言
    /// 同形且原子；引 `write_guard` 还要把 SSO 客户端读写与共享态存储耦合，
    /// 存储抖动会额外制造一类失败面（与任务启停 CAS 同一取舍，见 b337 台账）。
    ///
    /// 只会写 `ActiveValue::Set` 的列（SeaORM 2 `UpdateMany::set` 遍历列时跳过
    /// `Unchanged`/`NotSet`）——`ClientActiveModel::default()` 的其余字段保持库内现值，
    /// 不会把整行覆盖成默认值。
    async fn update_client_if_secret_unchanged<C: sea_orm::ConnectionTrait>(
        db: &C,
        pk: i64,
        expected_hash: String,
        am: ClientActiveModel,
    ) -> Result<u64, ServiceError> {
        use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
        let res = crate::entity::sys_oauth_client::Entity::update_many()
            .set(am)
            .filter(crate::entity::sys_oauth_client::Column::SsoClientId.eq(pk))
            .filter(crate::entity::sys_oauth_client::Column::DelFlag.ne("2"))
            .filter(crate::entity::sys_oauth_client::Column::ClientSecretHash.eq(expected_hash))
            .exec(db)
            .await?;
        Ok(res.rows_affected)
    }

    /// b577：仅当 `update_time` 快照仍一致且行存活时更新客户端（编辑/启停 CAS）。
    ///
    /// 只写 `Set` 列（`ClientActiveModel::default()` 其余字段为 NotSet）；落败由调用方
    /// 在事务内回读区分「已删除 404」与「被并发修改 409」，避免旧快照覆盖并发状态。
    async fn update_client_if_snapshot_unchanged<C: sea_orm::ConnectionTrait>(
        db: &C,
        pk: i64,
        snapshot_update_time: Option<chrono::NaiveDateTime>,
        am: ClientActiveModel,
    ) -> Result<u64, ServiceError> {
        use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
        let mut upd = crate::entity::sys_oauth_client::Entity::update_many()
            .set(am)
            .filter(crate::entity::sys_oauth_client::Column::SsoClientId.eq(pk))
            .filter(crate::entity::sys_oauth_client::Column::DelFlag.ne("2"));
        upd = match snapshot_update_time {
            Some(t) => upd.filter(crate::entity::sys_oauth_client::Column::UpdateTime.eq(t)),
            None => upd.filter(crate::entity::sys_oauth_client::Column::UpdateTime.is_null()),
        };
        let res = upd.exec(db).await?;
        Ok(res.rows_affected)
    }

    /// **SSO D9：结束双密钥读取期**（清空 `previous_client_secret_hash`）。
    ///
    /// 幂等：本无过渡期时同样返回成功（清空 = 现状）。本调用起旧 `client_secret` 立即失效。
    pub async fn clear_previous_client_secret(
        &self,
        pk: i64,
        update_by: &str,
        operator_tid: i64,
    ) -> Result<(), ServiceError> {
        let m =
            self.client_repo.find_by_pk(pk).await?.ok_or_else(|| {
                ServiceError::not_found(&crate::tr!("error.sso.client_not_found"))
            })?;
        if !crate::common::tenant::tenant_allowed(operator_tid, m.tenant_id) {
            return Err(ServiceError::not_found(&crate::tr!(
                "error.sso.client_not_found"
            )));
        }
        let clear_now = datetime::now_naive();
        let mut am: ClientActiveModel = m.clone().into();
        am.previous_client_secret_hash = Set(None);
        am.update_by = Set(update_by.to_string());
        am.update_time = Set(Some(clear_now));
        // b337：与轮换同一把 CAS——清空"过渡期旧密钥"时若客户端已被并发轮换
        // （`client_secret_hash` 已变），直接清空会把**新一轮刚写入的 previous** 抹掉
        // （旧密钥立刻失效、RP 断服）。落败方 409 要求刷新，由用户确认当前状态再操作。
        // b460：清空过渡期 = 旧 client_secret **立即失效**（RP 会断服），
        // 必须可归因——否则"谁把还在用的密钥停掉了"查不到。同事务 CAS。
        let db_owned = self.client_repo.base().db().clone();
        let before_clear = m.clone();
        let update_by_owned = update_by.to_string();
        let expected_clear = m.client_secret_hash.clone();
        let cleared = db_owned
            .transaction::<_, u64, ServiceError>(|txn| {
                let before = before_clear.clone();
                let am = am.clone();
                let expected = expected_clear.clone();
                let operator = update_by_owned.clone();
                Box::pin(async move {
                    let res =
                        Self::update_client_if_secret_unchanged(txn, pk, expected, am).await?;
                    if res > 0 {
                        let mut after = before.clone();
                        after.previous_client_secret_hash = None;
                        after.update_by = operator.clone();
                        after.update_time = Some(clear_now);
                        crate::service::sys_audit_change_service::audit_update(
                            txn,
                            "sys_oauth_client",
                            &before.sso_client_id.to_string(),
                            &before,
                            &after,
                            None,
                            Some(operator.as_str()),
                        )
                        .await?;
                    }
                    // res == 0（并发落败）⇒ 本次没改，不留痕
                    Ok(res)
                })
            })
            .await
            .map_err(|e| match e {
                sea_orm::TransactionError::Transaction(se) => se,
                sea_orm::TransactionError::Connection(db_err) => {
                    tracing::error!("SSO 客户端过渡期清空事务连接错误: {}", db_err);
                    ServiceError::internal("清空客户端过渡密钥失败").with_source(db_err)
                }
            })?;
        if cleared == 0 {
            return Err(ServiceError::new(
                409,
                crate::tr!("error.sso.secret_conflict"),
            ));
        }
        Ok(())
    }

    // -------------------- 令牌吊销（v4-F2 / P0-B） --------------------

    /// 全量吊销某用户的全部 SSO access_token + refresh_token（登出 / 强退 / 改密 /
    /// 停用/删除用户）：AT/RT 索引遍历、悬空自愈、online 同删等语义已封进
    /// [`SharedStore::revoke_all_for_user`] 实现（redis 档原样等价、local 档同库事务承载）。
    /// （v5 第九轮：客户端级联场景改用 revoke_user_client_tokens 按 client 粒度，
    /// 不再波及用户在其它客户端的有效会话。）
    ///
    /// b104：失败必须上抛——"登出成功但 RT/AT 仍然有效"与没登出同义；同一流程里
    /// 黑名单写入早已 fail-closed，两处口径不得相反。
    pub async fn revoke_user_sso_tokens(
        &self,
        store: &Arc<dyn SharedStore>,
        user_id: i64,
    ) -> Result<(), ServiceError> {
        store
            .revoke_all_for_user(&user_id.to_string())
            .await
            .map_err(|e| {
                tracing::error!("用户 SSO 令牌全量吊销失败 user_id={}: {}", user_id, e);
                ServiceError::internal(&crate::tr!("error.auth.logout_failed"))
            })?;
        Ok(())
    }

    /// 按客户端粒度吊销某用户的 SSO access_token（v4-R8 自助撤销授权的级联动作）：
    /// 读取每个 AT 的绑定 JSON，仅删除 `client_id` 匹配的令牌及其在线会话。
    ///
    /// **b156**：改造前本函数返回 `()`，绑定解不开时走
    /// `.and_then(…).ok().map(…).unwrap_or(false)` —— `false` 同时表示"键不在 /
    /// 别家客户端 / 解不开 / 读失败"四件事，于是**漏吊销既不进计数也不进日志**，
    /// 而三个调用点刚对用户说过"已撤销"。现在归属判定一律经
    /// [`token_binding::classify`]，返回 [`RevokeTally`] 由调用点汇总成一条留痕。
    /// 判不了的两支**不删也不报错**（理由与前提锁见 `common::token_binding` 模块文档）。
    pub async fn revoke_user_client_tokens(
        &self,
        store: &Arc<dyn SharedStore>,
        user_id: i64,
        client_id: &str,
    ) -> RevokeTally {
        let mut tally = RevokeTally::default();

        let user_at_key = format!("{}{}", USER_AT_KEY_PREFIX, user_id);
        // b102：索引读失败不再静默按空集继续——撤权会整段漏掉，必须留痕（fail-visible）。
        // b156：除了 ERROR 日志还进 `index_read_failed`：这一段**整条链**无从枚举，
        // 与"某一条判不了"是两种严重程度，并成一个数会让人查错方向（⑯(a)）。
        let mut hashes: Vec<String> = match store.set_members(&user_at_key).await {
            Ok(v) => v,
            Err(e) => {
                tally.index_read_failed += 1;
                tracing::error!(user_id, client_id, error = %e, "读取用户 SSO AT 索引失败（按客户端撤权不完整）");
                Vec::new()
            }
        };
        // b281 同类连带：索引是加速结构，local 档并发 set_add 会丢成员。按绑定 user_id
        // 全量扫描补回，否则"撤掉某客户端授权"后那枚 AT/RT 仍可 userinfo（索引里没有它）。
        // 读取失败仍按 b156 契约留痕不抛（与本函数其余索引读口径一致）。
        let uid = user_id.to_string();
        match crate::shared_store::binding_hashes_for_user(store.as_ref(), AT_KEY_PREFIX, &uid)
            .await
        {
            Ok(extra) => {
                for h in extra {
                    if !hashes.contains(&h) {
                        hashes.push(h);
                    }
                }
            }
            Err(e) => {
                tally.index_read_failed += 1;
                tracing::error!(user_id, client_id, error = %e, "扫描 SSO AT 绑定兜底失败（按客户端撤权不完整）");
            }
        }
        let mut at_unresolved = 0usize;
        let mut at_reason: Option<String> = None;
        for h in &hashes {
            let at_key = format!("{}{}", AT_KEY_PREFIX, h);
            let (verdict, reason) =
                token_binding::classify::<AccessBinding, _>(store.get(&at_key).await, |b| {
                    b.client_id == client_id
                });
            token_binding::record(Site::SsoRevokeAt, verdict);
            if verdict.is_unresolved() {
                at_unresolved += 1;
                if reason.is_some() {
                    tally.binding_read_failed += 1;
                    at_reason = reason;
                } else {
                    tally.unreadable += 1;
                }
                continue;
            }
            // `Absent`（键已不在，正常过期）与 `NotTarget`（属于别的客户端）都无事可做；
            // 二者与上面两支在计数里各占一档，不再共用一个 `false`。
            if verdict != Verdict::Target {
                continue;
            }
            match store.del(&[at_key, format!("online:{}", h)]).await {
                Ok(_) => tally.revoked += 1,
                Err(e) => {
                    tally.delete_failed += 1;
                    tracing::error!(user_id, client_id, error = %e, "删除 SSO AT 失败");
                }
            }
            if let Err(e) = store.set_rem(&user_at_key, h).await {
                tracing::warn!(user_id, client_id, error = %e, "移除 SSO AT 索引成员失败（悬空成员由下次全量吊销自愈）");
            }
        }
        if at_unresolved > 0 {
            token_binding::warn_once(
                Site::SsoRevokeAt,
                &token_binding::unresolved_detail("AT", at_unresolved, at_reason.as_deref()),
            );
        }

        // v5-D3 修正：按 client 粒度同步吊销 refresh_token（RT 轮换链终止）——
        // 否则撤权/删客户端/停用后 RT 仍可换出新 AT，级联吊销被架空
        let user_rt_key = format!("{}{}", USER_RT_KEY_PREFIX, user_id);
        let mut rt_hashes: Vec<String> = match store.set_members(&user_rt_key).await {
            Ok(v) => v,
            Err(e) => {
                tally.index_read_failed += 1;
                tracing::error!(user_id, client_id, error = %e, "读取用户 SSO RT 索引失败（按客户端撤权不完整）");
                Vec::new()
            }
        };
        // b281 同类连带：与 AT 侧同口径，索引丢成员时按绑定 user_id 扫描补回。
        match crate::shared_store::binding_hashes_for_user(store.as_ref(), RT_KEY_PREFIX, &uid)
            .await
        {
            Ok(extra) => {
                for h in extra {
                    if !rt_hashes.contains(&h) {
                        rt_hashes.push(h);
                    }
                }
            }
            Err(e) => {
                tally.index_read_failed += 1;
                tracing::error!(user_id, client_id, error = %e, "扫描 SSO RT 绑定兜底失败（按客户端撤权不完整）");
            }
        }
        let mut rt_unresolved = 0usize;
        let mut rt_reason: Option<String> = None;
        for h in &rt_hashes {
            let rt_key = format!("{}{}", RT_KEY_PREFIX, h);
            let (verdict, reason) =
                token_binding::classify::<RefreshBinding, _>(store.get(&rt_key).await, |b| {
                    b.client_id == client_id
                });
            token_binding::record(Site::SsoRevokeRt, verdict);
            if verdict.is_unresolved() {
                rt_unresolved += 1;
                if reason.is_some() {
                    tally.binding_read_failed += 1;
                    rt_reason = reason;
                } else {
                    tally.unreadable += 1;
                }
                continue;
            }
            if verdict != Verdict::Target {
                continue;
            }
            match store.del(&[rt_key]).await {
                Ok(_) => tally.revoked += 1,
                Err(e) => {
                    tally.delete_failed += 1;
                    tracing::error!(user_id, client_id, error = %e, "删除 SSO RT 失败");
                }
            }
            if let Err(e) = store.set_rem(&user_rt_key, h).await {
                tracing::warn!(user_id, client_id, error = %e, "移除 SSO RT 索引成员失败（悬空成员由下次全量吊销自愈）");
            }
        }
        if rt_unresolved > 0 {
            token_binding::warn_once(
                Site::SsoRevokeRt,
                &token_binding::unresolved_detail("RT", rt_unresolved, rt_reason.as_deref()),
            );
        }

        tally
    }

    /// v4-P0-B：end_session 真实登出（RP-initiated Single Logout）。
    ///
    /// 身份来源（二选一，均需通过验证才产生副作用）：
    /// - `id_token_hint`：用对应客户端的 id_token_secret 验签（HS256），`aud` 必须等于
    ///   该 client_id → `sub` 即目标用户；
    /// - 浏览器 `session_token`（Admin-Token Cookie）：平台 JWT 验签通过即本人会话。
    ///
    /// 副作用：① 全量吊销目标用户 SSO access_token；② 黑名单该浏览器会话 JWT（剩余寿命 TTL，
    /// 仅当 hint 用户与 Cookie 用户一致或无 hint 时）。
    ///
    /// 返回 `Some(redirect_uri)`：`post_logout_redirect_uri` 精确命中该客户端登记白名单且
    /// 身份验证通过时回跳；hint 无效时 fail-closed 不回跳（OIDC 安全 BCP）。
    /// `allow_cookie_logout`：CSRF 防护（v4-R5）——无 hint 时仅允许同源/同站发起的登出
    /// （Sec-Fetch-Site ∈ same-origin/same-site/none）；跨站且无 hint 一律不产生副作用。
    pub async fn end_session(
        &self,
        client_id: Option<&str>,
        id_token_hint: Option<&str>,
        post_logout_redirect_uri: Option<&str>,
        session_token: Option<&str>,
        allow_cookie_logout: bool,
        store: &Arc<dyn SharedStore>,
        jwt: &JwtConfig,
    ) -> Result<Option<String>, ServiceError> {
        // 1. 身份判定
        let mut hint_user: Option<i64> = None;
        let mut hint_client_id: Option<String> = None;
        if let Some(hint) = id_token_hint.filter(|h| !h.is_empty()) {
            match self.verify_id_token_hint(hint).await? {
                Some((cid, uid)) => {
                    hint_client_id = Some(cid);
                    hint_user = Some(uid);
                }
                // hint 携带但验签失败：fail-closed，不产生任何副作用、不回跳
                None => {
                    tracing::warn!("end_session：id_token_hint 验签失败，拒绝登出与回跳");
                    return Ok(None);
                }
            }
        }

        // 2. 副作用：吊销 SSO 令牌 + 跨端拉黑 IdP 登录会话
        if let Some(uid) = hint_user {
            self.revoke_user_sso_tokens(store, uid).await?;
            self.blacklist_user_sessions(store, uid).await;
        }

        // 3. 黑名单浏览器会话（仅无 hint 或 hint 用户与 Cookie 用户一致时）
        if let Some(token) = session_token.filter(|t| !t.is_empty())
            && let Ok(claims) = JwtUtils::verify_token(token, jwt)
        {
            let cookie_user: Option<i64> = claims.sub.parse().ok();
            let hint_allows = hint_user.is_none() || hint_user == cookie_user;
            if hint_allows && (hint_user.is_some() || allow_cookie_logout) {
                let token_hash = crate::utils::crypto::token_hash(token);
                // b102：改走 `revocation_add`（S1 语义：redis 档 SETEX + DB 权威层双写，
                // local 档直接写 `sys_token_revocation`）。原先的裸 `set_ex("blacklist:…")`
                // 在 local 档写进 `sys_shared_kv`，而 auth 闸门只读权威表 ⇒ 拉黑形同虚设；
                // 写失败必须 fail-closed（与 `auth_service::logout` 同一口径）。
                if let Err(e) = store
                    .revocation_add(&token_hash, claims.exp as i64, "sso_logout")
                    .await
                {
                    tracing::error!(user_id = ?cookie_user, error = %e, "SSO 登出黑名单写入失败（fail-closed）");
                    return Err(ServiceError::internal(&crate::tr!(
                        "error.auth.logout_failed"
                    )));
                }
                if let Some(uid) = cookie_user {
                    self.revoke_user_sso_tokens(store, uid).await?;
                }
            }
        }

        // 4. 回跳判定：post_logout_redirect_uri 必须精确命中客户端白名单（防开放重定向），
        //    且需通过身份验证（有效 hint 或同源 Cookie 登出），fail-closed
        let target_client = hint_client_id.or_else(|| client_id.map(str::to_string));
        if let (Some(cid), Some(ru)) = (target_client.as_deref(), post_logout_redirect_uri)
            && (hint_user.is_some() || allow_cookie_logout)
            && self
                .client_redirect_uris(cid)
                .await?
                .iter()
                .any(|w| w == ru)
        {
            return Ok(Some(ru.to_string()));
        }
        Ok(None)
    }

    /// 按用户拉黑其全部 IdP 登录会话（`sso:sess:{uid}` 索引 → 逐 hash 写 blacklist），
    /// 供 end_session 跨端登出；拉黑后清空索引。
    ///
    /// b102：逐条走 `revocation_add`（S1 双写，local 档写权威表而非 `sys_shared_kv`），
    /// 并**按实际成功数**记账——原实现忽略每条写入结果却打印 `count=hashes.len()`，
    /// 失败时留下"已拉黑 N 条"的假成功日志。
    async fn blacklist_user_sessions(&self, store: &Arc<dyn SharedStore>, user_id: i64) {
        let sess_key = format!("{}{}", SESS_KEY_PREFIX, user_id);
        let mut hashes: Vec<String> = match store.set_members(&sess_key).await {
            Ok(v) => v,
            Err(e) => {
                tracing::error!(
                    user_id,
                    error = %e,
                    "读取 SSO 登录会话索引失败（跨端拉黑不完整，索引保留以便下次重试）"
                );
                return;
            }
        };
        // b586：`sso:sess:{uid}` 索引是集合化的加速结构，历史并发读改写可能丢成员
        // （登录会话没有 sso:at/sso:rt 那样的绑定扫描入口，不能丢）。按在线会话
        // `online:{token_hash}` 的 `OnlineSession.user_id` 全量扫描兜底并合并去重；
        // 扫描失败只降级为索引成员并留痕，不阻断已确认成员的拉黑。
        let uid_text = user_id.to_string();
        match crate::shared_store::binding_hashes_for_user(
            store.as_ref(),
            ONLINE_KEY_PREFIX,
            &uid_text,
        )
        .await
        {
            Ok(extra) => {
                for hash in extra {
                    if !hashes.contains(&hash) {
                        hashes.push(hash);
                    }
                }
            }
            Err(e) => {
                tracing::error!(
                    user_id,
                    error = %e,
                    "扫描在线会话兜底失败（跨端拉黑仅覆盖索引成员）"
                );
            }
        }
        if hashes.is_empty() {
            return;
        }
        // b478：TTL 必须 ≥ 会话 JWT 的真实寿命上限，否则登出后的会话会"复活"。
        // 原实现硬编码 86_400（24h），在 `jwt.expire_hours > 24` 的配置下是 fail-open。
        // `session_ttl_secs` 由 `state` 从 `config.jwt.effective_expire_secs()` 注入，
        // 与 `auth_service` 的 online 键 TTL 同一派生函数（不在这里再手算一遍）。
        let exp_at = chrono::Utc::now().timestamp() + self.session_ttl_secs;
        let mut revoked = 0usize;
        let mut failed = 0usize;
        for h in &hashes {
            match store
                .revocation_add(h, exp_at, "sso_session_blacklist")
                .await
            {
                Ok(()) => revoked += 1,
                Err(e) => {
                    failed += 1;
                    tracing::error!(user_id, error = %e, "拉黑 IdP 会话失败");
                }
            }
        }
        // 索引只在全部成功时清空；有失败则保留，下次登出可重试（幂等）
        if failed == 0
            && let Err(e) = store.del(&[sess_key]).await
        {
            tracing::warn!(user_id, error = %e, "清理 SSO 登录会话索引失败（下次登出会重试）");
        }
        tracing::info!(
            user_id,
            count = revoked,
            failed,
            "已拉黑用户 IdP 会话（failed>0 时索引保留）"
        );
    }

    /// 验签 id_token_hint：
    /// 先**手动 base64url 解码** payload 取出 aud 定位客户端（不验签的 peek 仅用于路由，
    /// 随后立即用该客户端密钥完整验签，不信任 peek 结果），再完整验签。
    /// v5-D2：签名算法按客户端声明分支——RS256 用公钥组件验签（私钥推导公钥），
    /// HS256 用 id_token_secret；alg 缺省按 HS256 兼容旧客户端。
    /// 返回 `Some((client_id, sub))`；定位/验签任一失败返回 `None`。
    async fn verify_id_token_hint(
        &self,
        hint: &str,
    ) -> Result<Option<(String, i64)>, ServiceError> {
        use jsonwebtoken::{Algorithm, DecodingKey, Validation};
        let aud = peek_jwt_claims(hint).and_then(|claims| match claims.get("aud") {
            Some(serde_json::Value::String(s)) => Some(s.clone()),
            Some(serde_json::Value::Array(arr)) => {
                arr.first().and_then(|v| v.as_str()).map(str::to_string)
            }
            _ => None,
        });
        let Some(aud) = aud else {
            return Ok(None);
        };
        let Some(client) = self.client_repo.find_by_client_id(&aud).await? else {
            return Ok(None);
        };
        // v5-D2：按客户端声明算法构造验签密钥（RS256 公钥组件 / HS256 对称密钥）
        use base64::Engine as _;
        use rsa::traits::PublicKeyParts;
        let (alg, key) = match client.id_token_alg.as_str() {
            "RS256" => {
                use rsa::pkcs8::DecodePrivateKey;
                let Some(pem_enc) = &client.rsa_private_key else {
                    tracing::warn!(
                        "id_token_hint：RS256 客户端 {} 缺少私钥，验签失败",
                        client.client_id
                    );
                    return Ok(None);
                };
                let pem = crate::utils::crypto::unseal_sensitive_value(pem_enc, &self.enc_key);
                let private = rsa::RsaPrivateKey::from_pkcs8_pem(&pem).map_err(|e| {
                    tracing::error!("RSA 私钥解析失败 client_id={}: {}", aud, e);
                    ServiceError::internal(&crate::tr!("error.sso.client_auth_failed"))
                })?;
                let b64url = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
                let key = DecodingKey::from_rsa_components(
                    &b64url(&private.n().to_bytes_be()),
                    &b64url(&private.e().to_bytes_be()),
                )
                .map_err(|e| {
                    tracing::error!("RSA 公钥组件构造失败 client_id={}: {}", aud, e);
                    ServiceError::internal(&crate::tr!("error.sso.client_auth_failed"))
                })?;
                (Algorithm::RS256, key)
            }
            _ => (
                Algorithm::HS256,
                DecodingKey::from_secret(
                    self.decrypt_client_secret(&client.id_token_secret)
                        .as_bytes(),
                ),
            ),
        };
        let mut validation = Validation::new(alg);
        validation.set_audience(&[&aud]);
        validation.validate_exp = true;
        match jsonwebtoken::decode::<serde_json::Value>(hint, &key, &validation) {
            Ok(data) => {
                let sub = data
                    .claims
                    .get("sub")
                    .and_then(|s| s.as_str())
                    .and_then(|s| s.parse::<i64>().ok());
                Ok(sub.map(|uid| (aud, uid)))
            }
            Err(e) => {
                tracing::warn!("id_token_hint 验签失败 client_id={}: {}", aud, e);
                Ok(None)
            }
        }
    }

    // -------------------- 内部：redirect_uri --------------------

    /// 解析回调地址：给定则精确匹配白名单；未给定且白名单唯一则用之；否则 None
    fn resolve_redirect_uri(
        &self,
        requested: Option<&str>,
        whitelist: &[String],
    ) -> Option<String> {
        resolve_redirect_uri(requested, whitelist)
    }
}

/// 级联吊销结局的**唯一**留痕出口（三个调用点各打一条，不得各自发明措辞，㉘）。
///
/// 立项是"返回值不存在 ⇒ 判不了的条数无人知晓"：`revoke_user_client_tokens` 改造前返回
/// `()`，调用点连"有缺口"这件事都拿不到。现在结局由 [`RevokeTally`] 交出来，这里只做
/// 一件事——**有缺口就 WARN，做了动作就 INFO，什么都没发生就不打扰**（b69：日志面被
/// 无信号的行刷成流水，真正的失败就没人看见了）。
///
/// `detail` 只含计数，不含键名 / 哈希 / PII（C.9）；逐档的分布看
/// `/metrics` 的 `stepby_token_binding_total{site,verdict}`。
fn log_revoke_tally(action: &str, tally: &RevokeTally) {
    if tally.is_incomplete() {
        tracing::warn!(
            action,
            detail = %tally.detail(),
            "SSO 存量令牌处置不完整：授权面已收口（后续签发/内省都会被拒），\
             但有令牌没被处置——判不了的条数见 /metrics 的 stepby_token_binding_total"
        );
    } else if tally.revoked > 0 {
        tracing::info!(action, detail = %tally.detail(), "SSO 存量令牌按客户端吊销完成");
    }
}

/// 授权边界的 JSON 列表解码（b181）：解码失败**不能与"真的没配"同形且静默**。
///
/// 这些字段（redirect_uris / scopes / grant_types / 同意记录的 scopes）决定放行判据：
/// `unwrap_or_default()` 会把"库里的 JSON 坏了"折成空集合，与"本来就没配"逐字节同形且零日志，
/// 一旦授权整体失效，运维没有任何可行动线索（分不清是数据坏了还是没配）。
/// 本函数保持原有 fail-closed 语义（失败仍返回空，绝不放大授权），只补一条带 client_id
/// 与字段名的 WARN 留痕——把"配置损坏"与"未配置"从可观测面分开。不做 `.await`，不改变控制流。
fn decode_authz_list(raw: &str, field: &str, client_id: &str) -> Vec<String> {
    match serde_json::from_str::<Vec<String>>(raw) {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(
                client_id = %client_id,
                field = %field,
                error = %e,
                "SSO 授权边界 JSON 列表解码失败，按空集合 fail-closed 处理（请核对该客户端落库数据）"
            );
            Vec::new()
        }
    }
}

/// 解析授权请求携带的 redirect_uri：
/// - 显式给出则必须精确命中白名单；
/// - 缺省时仅当白名单唯一才回填（多值时不可猜测，判为非法）。
fn resolve_redirect_uri(requested: Option<&str>, whitelist: &[String]) -> Option<String> {
    match requested.map(str::trim).filter(|s| !s.is_empty()) {
        Some(ru) => {
            if whitelist.iter().any(|w| w == ru) {
                Some(ru.to_string())
            } else {
                None
            }
        }
        None => {
            if whitelist.len() == 1 {
                whitelist.first().cloned()
            } else {
                None
            }
        }
    }
}

struct SessionIdentity {
    user_id: i64,
    username: String,
    /// 用户认证时刻（UTC 秒，v3 P1'-1：登录 JWT 的 iat——ID Token 的 auth_time 语义应为
    /// "用户实际完成认证的时刻"，而非"授权发生时刻"，否则 RP 的 max_age 判断永久失效）
    auth_time: i64,
    /// v5-N2 Phase 1：租户 ID（登录 JWT tid；旧 token 缺省 0）
    tid: i64,
}

/// 手动解码 JWT payload（base64url，**不验签**）。
/// 仅用于 id_token_hint 的 aud 路由（先定位客户端再用其密钥完整验签），
/// 结果绝不作为信任依据。格式非法返回 None。
fn peek_jwt_claims(token: &str) -> Option<serde_json::Value> {
    let payload = token.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload.trim_end_matches('=').as_bytes())
        .ok()?;
    serde_json::from_slice(&bytes).ok()
}

// ==================== 纯函数辅助（可单测） ====================

/// v5-D4：prompt 参数是否包含指定指令（空格分隔，OIDC Core §3.1.2.1）
fn prompt_contains(params: &AuthorizeParams, directive: &str) -> bool {
    params
        .prompt
        .as_deref()
        .map(|p| p.split_whitespace().any(|w| w == directive))
        .unwrap_or(false)
}

/// v5-D5：pairwise subject 派生——`SHA-256("{sector}:{user_id}")` hex 截断 32 字符。
/// 同一用户对不同 sector 呈现不同的稳定假名 sub，防 RP 间串联画像；同 sector 内
/// 恒定（可关联登录）。salt 取 client.sector_identifier_uri（未声明时 fallback
/// client_id——既有行为，回归不变）。
fn pairwise_subject(salt: &str, user_id: i64) -> String {
    let digest = crate::utils::crypto::token_hash(&format!("{salt}:{user_id}"));
    digest[..32].to_string()
}

/// subject 解析：public → user_id 字符串；pairwise → per-sector 稳定假名
///（sector_identifier_uri 声明优先，未声明 fallback client_id）
fn resolve_subject(client: &ClientModel, user_id: i64) -> String {
    if client.subject_type == "pairwise" {
        let salt = client
            .sector_identifier_uri
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&client.client_id);
        pairwise_subject(salt.trim(), user_id)
    } else {
        user_id.to_string()
    }
}

/// v5-D2：生成 RSA-2048 私钥并输出 PKCS#8 PEM（client 级 RS256 签名密钥）。
///
/// v5-D2 修正（真实运行验证发现）：rsa 0.9 的 keygen 素性测试需要较大线程栈，
/// 在 tokio worker（默认 2MB 栈）上直接调用会 stack overflow（0xC0000005 硬崩、
/// 连接重置且无任何日志）。故固定在 **16MB 独立栈线程**同步执行——调用方处于
/// async 上下文时应配合 `tokio::task::spawn_blocking` 使用。
pub(crate) fn generate_rsa_private_pem() -> anyhow::Result<String> {
    use rsa::pkcs8::EncodePrivateKey;
    std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(|| {
            let mut rng = rand::thread_rng();
            let private = rsa::RsaPrivateKey::new(&mut rng, 2048)?;
            let pem = private.to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)?;
            Ok(pem.to_string())
        })?
        .join()
        .map_err(|_| anyhow::anyhow!("RSA keygen 线程异常终止"))?
}

/// v5-D2：从 RS256 私钥 PEM 构造该客户端的 JWK（公钥组件 n/e，base64url 无填充）。
/// kid = client_id（JWKS 聚合键）。私钥解析失败返回 Err（跳过该客户端，不影响整体）。
fn rsa_public_jwk(private_pem: &str, kid: &str) -> anyhow::Result<serde_json::Value> {
    use base64::Engine as _;
    use rsa::pkcs8::DecodePrivateKey;
    use rsa::traits::PublicKeyParts;
    let private = rsa::RsaPrivateKey::from_pkcs8_pem(private_pem)?;
    let n = private.n().to_bytes_be();
    let e = private.e().to_bytes_be();
    let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
    Ok(serde_json::json!({
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": kid,
        "n": b64(&n),
        "e": b64(&e),
    }))
}

/// D9：计算 RS256 私钥的 JWK Thumbprint（RFC 7638 §3）——规范化 JSON 成员顺序严格为
/// `e,kty,n`（无空白）→ SHA-256 → base64url 无填充。对同一 PEM 恒定、不同密钥互异，
/// 作为客户端密钥指纹登记于 `sys_oauth_client.key_id`（供 JWKS `kid` 使用）。
fn rsa_key_thumbprint(private_pem: &str) -> anyhow::Result<String> {
    use base64::Engine as _;
    use rsa::pkcs8::DecodePrivateKey;
    use rsa::traits::PublicKeyParts;
    use sha2::{Digest, Sha256};
    let private = rsa::RsaPrivateKey::from_pkcs8_pem(private_pem)?;
    let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
    let canon = format!(
        "{{\"e\":\"{}\",\"kty\":\"RSA\",\"n\":\"{}\"}}",
        b64(&private.e().to_bytes_be()),
        b64(&private.n().to_bytes_be())
    );
    let digest = Sha256::digest(canon.as_bytes());
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest))
}

/// PKCE：S256(code_verifier) == code_challenge（base64url 无填充）
pub fn pkce_verify(code_verifier: &str, code_challenge: &str) -> bool {
    use base64::Engine;
    if code_verifier.is_empty() || code_challenge.is_empty() {
        return false;
    }
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(code_verifier.as_bytes());
    let digest = hasher.finalize();
    let computed = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest);
    computed == code_challenge
}

/// 请求 scope 是否为客户端允许 scope 的子集
pub fn scopes_subset(requested: &[String], allowed: &[String]) -> bool {
    requested.iter().all(|r| allowed.iter().any(|a| a == r))
}

/// 拆分空格分隔的 scope 字符串
pub fn split_scope(s: &str) -> Vec<String> {
    s.split_whitespace().map(|x| x.to_string()).collect()
}

/// client_id 格式：1~64 位字母数字下划线连字符
pub fn is_valid_client_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// redirect_uri 校验：必须可解析 http(s) 绝对地址且不得带 fragment（RFC 6749 §3.1.2）；
/// 返回去空白后的列表（拒绝空/重复）
fn validate_redirect_uris(list: &[String]) -> Result<Vec<String>, ServiceError> {
    let mut out: Vec<String> = Vec::with_capacity(list.len());
    for raw in list {
        let u = raw.trim();
        if u.is_empty() {
            continue;
        }
        // b524：旧实现只看 `starts_with("http://")` / `starts_with("https://")`，
        // `https://`、`https://exa mple.com/cb`、带 fragment 的回调地址都能写库，
        // 真实授权时才会失败或违反 RFC 6749。统一走完整语法判据。
        if !crate::common::url_check::is_http_url_without_fragment(u) {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.sso.redirect_uri_invalid"
            )));
        }
        if out.iter().any(|e| e == u) {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.sso.redirect_uri_dup"
            )));
        }
        out.push(u.to_string());
    }
    if out.is_empty() {
        return Err(ServiceError::bad_request(&crate::tr!(
            "error.sso.redirect_uris_empty"
        )));
    }
    Ok(out)
}

fn validate_scopes(list: &[String]) -> Result<Vec<String>, ServiceError> {
    let mut out: Vec<String> = Vec::with_capacity(list.len());
    for raw in list {
        let s = raw.trim();
        if s.is_empty() {
            continue;
        }
        if !out.iter().any(|e| e == s) {
            out.push(s.to_string());
        }
    }
    // OIDC：客户端允许范围至少包含 openid
    if !out.iter().any(|s| s == "openid") {
        out.insert(0, "openid".to_string());
    }
    Ok(out)
}

fn validate_client_name(name: &str) -> Result<(), ServiceError> {
    let t = name.trim();
    if t.is_empty() || t.chars().count() > 128 {
        return Err(ServiceError::bad_request(&crate::tr!(
            "error.sso.client_name_required"
        )));
    }
    Ok(())
}

/// v3 P1'-3：`logo_uri` 服务端校验——同意页会直接渲染该 URL，不校验即允许管理员填入
/// 任意第三方地址（追踪像素泄漏用户 IP/行为）或超长字符串（DB 列宽溢出）。
/// 规则：空值合法（无 logo）；非空必须为 http(s) 绝对地址、host 非空、总长 ≤ 500。
fn validate_logo_uri(logo_uri: &Option<String>) -> Result<String, ServiceError> {
    let Some(raw) = logo_uri.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(String::new());
    };
    if raw.chars().count() > 500 {
        return Err(ServiceError::bad_request(&crate::tr!(
            "error.sso.logo_uri_invalid"
        )));
    }
    // b524：统一走完整 URL 语法判据（可解析 / host 非空 / 无空白控制符 / 端口非 0），
    // 与 webhook、redirect_uri 等入口同口径；不再依赖大小写敏感的前缀 + 二次解析。
    if !crate::common::url_check::is_http_url(raw) {
        return Err(ServiceError::bad_request(&crate::tr!(
            "error.sso.logo_uri_invalid"
        )));
    }
    Ok(raw.to_string())
}

/// b352：客户端备注列宽守卫（`sys_oauth_client.remark` VARCHAR(500)，migration
/// m20260922 三方言一致）。`SsoClientUpsertDto` 无 garde derive（整 DTO 走服务侧
/// 校验），此前 remark 裸放行——501 字在 MySQL STRICT 直接 500。字符数口径与
/// `validate_logo_uri` 一致。
fn validate_client_remark(remark: &Option<String>) -> Result<(), ServiceError> {
    let over = remark
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_some_and(|s| s.chars().count() > 500);
    if over {
        return Err(ServiceError::bad_request(&crate::tr!(
            "error.sso.client_remark_too_long"
        )));
    }
    Ok(())
}

fn normalize_grant_types(input: Option<&[String]>) -> Vec<String> {
    match input {
        None => vec!["authorization_code".to_string()],
        Some(list) => {
            let mut out: Vec<String> = list
                .iter()
                .map(|s| s.trim())
                .filter(|s| *s == "authorization_code" || *s == "refresh_token")
                .map(|s| s.to_string())
                .collect();
            if !out.iter().any(|s| s == "authorization_code") {
                out.insert(0, "authorization_code".to_string());
            }
            out.sort();
            out.dedup();
            out
        }
    }
}

/// v5-D2：ID Token 签名算法归一化（白名单 RS256/HS256，非法值回退 RS256）
fn normalize_id_token_alg(input: Option<&str>) -> String {
    match input.map(str::trim) {
        Some("HS256") => "HS256".to_string(),
        _ => "RS256".to_string(),
    }
}

/// v5-D5：subject 标识类型归一化（白名单 public/pairwise，非法值回退 public）
fn normalize_subject_type(input: Option<&str>) -> String {
    match input.map(str::trim) {
        Some("pairwise") => "pairwise".to_string(),
        _ => "public".to_string(),
    }
}

/// v5-D5：sector_identifier_uri 归一化（空 → None；非空必须 https URL，非法拒绝）
fn validate_sector_identifier(input: Option<&str>) -> Result<Option<String>, ServiceError> {
    match input.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(s) => {
            if s.len() > 255 {
                return Err(ServiceError::bad_request(pick(
                    "sector_identifier_uri 长度须 ≤255",
                    "sector_identifier_uri must be at most 255 characters",
                )));
            }
            // b524：旧实现只判 `starts_with("https://")`，`https://`、带空格/非法端口的
            // 串也能写库；改为完整 https URL 语法校验。
            if !crate::common::url_check::is_https_url(s) {
                return Err(ServiceError::bad_request(pick(
                    "sector_identifier_uri 必须为 https URL（OIDC 规范要求）",
                    "sector_identifier_uri must be an https URL (required by the OIDC spec)",
                )));
            }
            Ok(Some(s.to_string()))
        }
    }
}

fn normalize_flag(input: Option<&str>, default: &str) -> String {
    match input.map(str::trim) {
        Some("0") => "0".to_string(),
        Some("1") => "1".to_string(),
        _ => {
            if default == "0" || default == "1" {
                default.to_string()
            } else {
                "1".to_string()
            }
        }
    }
}

/// 客户端三张列表列（`redirect_uris` / `scopes` / `grant_types`）的编码。
///
/// 失败**上抛而不是交 `"[]"`**：这三列都是授权判定的输入——回调白名单为空 ⇒ 任何
/// `redirect_uri` 都不被接受，`grant_types` 为空 ⇒ 换令牌必失败。交出空数组会把
/// "编码坏了"写成一份**看起来像管理员故意这么配**的客户端，而保存接口回 200，
/// 下一次真实授权失败时没人怀疑到这一次保存上。留痕由通道给（站点 `sso_client_array`）。
fn to_json_array(list: &[String]) -> Result<String, ServiceError> {
    crate::common::json_text::to_json_text_opt(list, "sso_client_array")
        .ok_or_else(|| ServiceError::internal(&crate::tr!("error.common.process_failed")))
}

fn client_to_vo(m: ClientModel) -> SsoClientVo {
    SsoClientVo {
        sso_client_id: m.sso_client_id,
        client_id: m.client_id,
        client_name: m.client_name,
        logo_uri: m.logo_uri,
        redirect_uris: serde_json::from_str(&m.redirect_uris).unwrap_or_default(),
        scopes: serde_json::from_str(&m.scopes).unwrap_or_default(),
        grant_types: serde_json::from_str(&m.grant_types).unwrap_or_default(),
        id_token_alg: m.id_token_alg,
        subject_type: m.subject_type,
        sector_identifier_uri: m.sector_identifier_uri,
        consent_required: m.consent_required,
        enabled: m.enabled,
        remark: m.remark,
        create_time: crate::common::datetime::format_utc_naive_local_opt(m.create_time),
    }
}

/// 常量时间风格比较（避免凭据校验时序侧信道）
fn secret_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// URL 查询参数编码
fn url_encode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

/// 构造回跳错误 URL：redirect_uri 为 None 时返回空串（由上层处理硬错误）
fn redirect_error_url(
    redirect_uri: Option<&str>,
    state: &Option<String>,
    error: &str,
    description: &str,
) -> String {
    let Some(ru) = redirect_uri.filter(|s| !s.is_empty()) else {
        return String::new();
    };
    let sep = if ru.contains('?') { "&" } else { "?" };
    let mut url = format!(
        "{}{}error={}&error_description={}",
        ru,
        sep,
        url_encode(error),
        url_encode(description)
    );
    if let Some(st) = state
        && !st.is_empty()
    {
        url.push_str(&format!("&state={}", url_encode(st)));
    }
    url
}

/// 生成 URL-safe 随机串（base64url 无填充）
/// v5-D12：公开随机串生成（SCIM provision 随机密码用）
pub(crate) fn random_urlsafe_pub(bytes_len: usize) -> String {
    random_urlsafe(bytes_len)
}

fn random_urlsafe(bytes_len: usize) -> String {
    use base64::Engine;
    let mut buf = vec![0u8; bytes_len];
    {
        {
            use rand::RngCore;
            rand::rngs::OsRng.fill_bytes(&mut buf);
        }
    }
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// b337：并发轮换的 **CAS 落败判据**。
    ///
    /// 两个请求读到同一份旧摘要 H0（这就是并发时真实发生的"同一快照"）：A 先写
    /// (current=H1, previous=H0) 并返回 S1，B 随后拿着同一份 H0 也必须落败——否则 B 会把
    /// previous 覆盖成 H0，S1 变成"既不是当前密钥、也不在双密钥读取期"，配置了 S1 的 RP
    /// 立即断服，而两个请求都回 200（缺陷原形）。
    #[tokio::test]
    async fn stale_rotation_loses_the_cas_and_keeps_the_winner_secret_valid() {
        use sea_orm::ActiveModelTrait;
        use sea_orm::ConnectionTrait;

        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let h0 = crate::utils::crypto::token_hash("S0");
        let row = crate::entity::sys_oauth_client::ActiveModel {
            client_id: Set("b337-cas-client".into()),
            client_secret_hash: Set(h0.clone()),
            id_token_secret: Set("b337-id-token-secret".into()),
            id_token_alg: Set("HS256".into()),
            subject_type: Set("public".into()),
            client_name: Set("b337-cas".into()),
            logo_uri: Set(String::new()),
            redirect_uris: Set("https://rp.example/cb".into()),
            scopes: Set("openid".into()),
            grant_types: Set("authorization_code".into()),
            consent_required: Set("0".into()),
            enabled: Set("0".into()),
            tenant_id: Set(0),
            create_by: Set("seed".into()),
            update_by: Set("seed".into()),
            del_flag: Set("0".into()),
            ..Default::default()
        }
        .insert(&db)
        .await
        .expect("插入客户端");
        let pk = row.sso_client_id;

        let mk = |cur: &str, prev: &str, by: &str| ClientActiveModel {
            previous_client_secret_hash: Set(Some(prev.to_string())),
            client_secret_hash: Set(cur.to_string()),
            update_by: Set(by.to_string()),
            ..Default::default()
        };
        let h1 = crate::utils::crypto::token_hash("S1");
        let h2 = crate::utils::crypto::token_hash("S2");

        assert_eq!(
            SsoService::update_client_if_secret_unchanged(
                &db,
                pk,
                h0.clone(),
                mk(&h1, &h0, "alice")
            )
            .await
            .expect("CAS A"),
            1,
            "期望旧摘要匹配时应跃迁成功"
        );
        assert_eq!(
            SsoService::update_client_if_secret_unchanged(&db, pk, h0.clone(), mk(&h2, &h0, "bob"))
                .await
                .expect("CAS B"),
            0,
            "陈旧快照必须落败（否则胜者的新密钥会被挤出双密钥期）"
        );

        let after = db
            .query_one_raw(sea_orm::Statement::from_string(
                db.get_database_backend(),
                format!(
                    "SELECT client_secret_hash, previous_client_secret_hash, update_by                      FROM sys_oauth_client WHERE sso_client_id = {pk}"
                ),
            ))
            .await
            .expect("回查")
            .expect("行存在");
        assert_eq!(
            after.try_get::<String>("", "client_secret_hash").unwrap(),
            h1,
            "胜者写入的当前密钥必须保留"
        );
        assert_eq!(
            after
                .try_get::<Option<String>>("", "previous_client_secret_hash")
                .unwrap()
                .as_deref(),
            Some(h0.as_str()),
            "过渡期密钥必须是胜者读到的旧值（= S1 仍在双密钥读取期）"
        );
        assert_eq!(
            after.try_get::<String>("", "update_by").unwrap(),
            "alice",
            "落败方不得留下任何写入痕迹"
        );
    }

    #[test]
    fn pkce_s256_matches_known_vector() {
        // RFC 7636 附录 B 测试向量
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert!(pkce_verify(verifier, challenge));
        assert!(!pkce_verify("wrong-verifier", challenge));
        assert!(!pkce_verify("", challenge));
    }

    /// b559：edit_client 的 Option 字段未传必须保留现值，不能被默认值重置。
    /// 这里用真实迁移库跑完整圈：HS256 + pairwise + sector/logo/refresh_token/remark
    /// 在“只改名称”的 PUT 后必须逐项原样，随后显式传空才清空。
    #[tokio::test]
    async fn edit_client_preserves_omitted_optional_fields() {
        use sea_orm::ActiveModelTrait;

        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let row = crate::entity::sys_oauth_client::ActiveModel {
            client_id: Set("b559-client".into()),
            client_secret_hash: Set(crate::utils::crypto::token_hash("S0")),
            id_token_secret: Set("b559-id-token-secret".into()),
            id_token_alg: Set("HS256".into()),
            subject_type: Set("pairwise".into()),
            sector_identifier_uri: Set(Some("https://sector.example".into())),
            client_name: Set("before".into()),
            logo_uri: Set("https://cdn.example/logo.png".into()),
            redirect_uris: Set(r#"["https://rp.example/cb"]"#.into()),
            scopes: Set(r#"["openid","profile"]"#.into()),
            grant_types: Set(r#"["authorization_code","refresh_token"]"#.into()),
            consent_required: Set("0".into()),
            enabled: Set("1".into()),
            remark: Set(Some("keep-me".into())),
            tenant_id: Set(0),
            create_by: Set("seed".into()),
            update_by: Set("seed".into()),
            del_flag: Set("0".into()),
            ..Default::default()
        }
        .insert(&db)
        .await
        .expect("插入客户端");
        let pk = row.sso_client_id;
        let svc = SsoService::new(db.clone(), String::new(), vec![]);
        let store: std::sync::Arc<dyn crate::shared_store::SharedStore> =
            std::sync::Arc::new(crate::shared_store::LocalStore::new(db.clone()));

        let dto = SsoClientUpsertDto {
            sso_client_id: pk,
            client_id: None,
            client_name: "after".into(),
            logo_uri: None,
            redirect_uris: vec!["https://rp.example/cb".into()],
            scopes: vec!["openid".into(), "profile".into()],
            grant_types: None,
            id_token_alg: None,
            subject_type: None,
            sector_identifier_uri: None,
            consent_required: None,
            enabled: None,
            remark: None,
        };
        let vo = svc
            .edit_client(dto, "tester", 0, &store)
            .await
            .expect("只改名称");
        assert_eq!(vo.id_token_alg, "HS256", "未传算法不得重置成 RS256");
        assert_eq!(
            vo.subject_type, "pairwise",
            "未传 subject 不得重置成 public"
        );
        assert_eq!(
            vo.sector_identifier_uri.as_deref(),
            Some("https://sector.example"),
            "未传 sector 不得清空"
        );
        assert_eq!(
            vo.logo_uri, "https://cdn.example/logo.png",
            "未传 logo 不得清空"
        );
        assert_eq!(
            vo.grant_types,
            vec![
                "authorization_code".to_string(),
                "refresh_token".to_string()
            ],
            "未传 grant_types 不得丢掉 refresh_token"
        );
        assert_eq!(vo.remark.as_deref(), Some("keep-me"), "未传备注应保留");

        let cleared = svc
            .edit_client(
                SsoClientUpsertDto {
                    sso_client_id: pk,
                    client_id: None,
                    client_name: "after".into(),
                    logo_uri: Some(String::new()),
                    redirect_uris: vec!["https://rp.example/cb".into()],
                    scopes: vec!["openid".into()],
                    grant_types: None,
                    id_token_alg: None,
                    subject_type: None,
                    sector_identifier_uri: Some(String::new()),
                    consent_required: None,
                    enabled: None,
                    remark: Some(String::new()),
                },
                "tester",
                0,
                &store,
            )
            .await
            .expect("显式清空可选字段");
        assert_eq!(cleared.logo_uri, "", "显式空串应清空 logo");
        assert_eq!(cleared.sector_identifier_uri, None, "显式空串应清空 sector");
        assert_eq!(cleared.remark.as_deref(), Some(""), "显式空串应清空备注");
    }

    #[test]
    fn scopes_subset_logic() {
        let allowed = vec!["openid".to_string(), "profile".to_string()];
        assert!(scopes_subset(&["openid".to_string()], &allowed));
        assert!(scopes_subset(
            &["openid".to_string(), "profile".to_string()],
            &allowed
        ));
        assert!(!scopes_subset(
            &["openid".to_string(), "email".to_string()],
            &allowed
        ));
    }

    #[test]
    fn split_scope_handles_spaces() {
        assert_eq!(
            split_scope("openid profile  email"),
            vec!["openid", "profile", "email"]
        );
        assert!(split_scope("").is_empty());
    }

    /// 批八十五 项 E：认证强度快照必须能穿过"签发 RT → 序列化 → 刷新反序列化"这一整圈。
    ///
    /// 缺陷形状是 `RefreshBinding` 根本没有这一位，重建 `CodeBinding` 时写死 `false`，
    /// 而 `acr`/`amr` 就按那一位派生 ⇒ TOTP 用户第一次静默刷新后声明降为 `pwd`。
    /// 本判据把"序列化 → 反序列化 → 还原"三步真跑一遍，不测中间某个纯函数。
    #[test]
    fn refresh_binding_carries_totp_snapshot() {
        let mut rt = RefreshBinding {
            client_id: "client-a".into(),
            user_id: 42,
            username: "u".into(),
            nick_name: String::new(),
            email: String::new(),
            scope: vec!["openid".into()],
            auth_time: 1_700_000_000,
            tid: 7,
            exp_at: Some(1_700_003_600),
            totp_enabled: true,
        };
        let json = serde_json::to_string(&rt).expect("RT 绑定应可序列化");
        let back: RefreshBinding = serde_json::from_str(&json).expect("RT 绑定应可反序列化");
        assert!(back.totp_enabled, "mfa 快照不得在序列化一圈后丢失");

        // 对照组：未启用 TOTP 时必须**保持**未启用（不得为了"看起来强"而造声明）
        rt.totp_enabled = false;
        let back2: RefreshBinding =
            serde_json::from_str(&serde_json::to_string(&rt).expect("序列化")).expect("反序列化");
        assert!(!back2.totp_enabled, "非 mfa 用户不该被凭空升格");

        // 跨版本兼容：本字段之前的存量绑定 JSON 里没有这一位。
        // 用"解析后删键再序列化"造旧格式，而不是对 JSON 文本做 replace——后者会留下
        // `"…,,"` 这类语法残骸（本条反证的第一版就是这么坏的：`trailing comma` 让
        // 反序列化直接抛错，测的不再是"旧格式能不能读"，而是我自己的字符串算术）。
        let mut legacy: serde_json::Value = serde_json::from_str(&json).expect("夹具应可解析");
        let removed = legacy
            .as_object_mut()
            .expect("RT 绑定应为对象")
            .remove("totp_enabled");
        assert!(
            removed.is_some(),
            "夹具里必须真有这一位可删，否则反证是空的"
        );
        let legacy = serde_json::to_string(&legacy).expect("旧格式序列化");
        assert!(!legacy.contains("totp_enabled"), "旧格式必须确实没有这一位");
        let from_legacy: RefreshBinding = serde_json::from_str(&legacy)
            .expect("旧格式 RT 绑定必须还能反序列化（升级期不能整批失效）");
        assert!(
            !from_legacy.totp_enabled,
            "旧绑定缺省必须按现状 pwd 处理：宁可不声明 mfa，也不得凭空造强认证声明"
        );
    }

    /// 快照丢失的代价落在 `acr`/`amr` 上，所以这一条直接判"RP 看到的事实"：
    /// 声明由生产码 [`auth_strength`] 自己给出（不在测试里复刻 if/else，那是恒等式自证）。
    #[test]
    fn acr_claim_follows_restored_snapshot() {
        let restored = RefreshBinding {
            client_id: "c".into(),
            user_id: 1,
            username: "u".into(),
            nick_name: String::new(),
            email: String::new(),
            scope: vec![],
            auth_time: 0,
            tid: 0,
            exp_at: None,
            totp_enabled: true,
        };
        let (acr, amr) = auth_strength(restored.totp_enabled);
        assert_eq!((acr, amr), ("mfa", &["pwd", "totp"][..]));
        // 反证：旧实现等价于把快照硬编码成 false，这条必须能把两种事实区分开
        let (acr2, amr2) = auth_strength(false);
        assert_eq!((acr2, amr2), ("pwd", &["pwd"][..]));
        assert_ne!(
            acr, acr2,
            "mfa 与 pwd 必须可区分——若两者同值，上面两条断言都无意义"
        );
    }

    /// v5-D9：同意票逐字比对——**一致即通过**、**任何实质差异即拒绝**（可证伪）。
    #[test]
    fn consent_ticket_accepts_exact_match_only() {
        let ticket = ConsentTicket {
            user_id: 42,
            client_id: "app_x".to_string(),
            redirect_uri: "https://app.test/cb".to_string(),
            scope: "openid profile".to_string(),
            state: Some("st_1".to_string()),
            nonce: Some("n_1".to_string()),
            code_challenge: "CH".to_string(),
            code_challenge_method: "S256".to_string(),
        };
        // 基线：完全一致 ⇒ 通过
        assert!(consent_ticket_matches(
            &ticket,
            42,
            "app_x",
            "https://app.test/cb",
            "openid profile",
            Some("st_1"),
            Some("n_1"),
            "CH",
            "S256"
        ));
        // 逐项篡改 ⇒ 全部必须失败（少一项都可能放过中间人篡改）
        let cases: [(&str, bool); 8] = [
            (
                "改 scope",
                consent_ticket_matches(
                    &ticket,
                    42,
                    "app_x",
                    "https://app.test/cb",
                    "openid profile email",
                    Some("st_1"),
                    Some("n_1"),
                    "CH",
                    "S256",
                ),
            ),
            (
                "改 redirect_uri",
                consent_ticket_matches(
                    &ticket,
                    42,
                    "app_x",
                    "https://evil.test/cb",
                    "openid profile",
                    Some("st_1"),
                    Some("n_1"),
                    "CH",
                    "S256",
                ),
            ),
            (
                "改 state",
                consent_ticket_matches(
                    &ticket,
                    42,
                    "app_x",
                    "https://app.test/cb",
                    "openid profile",
                    Some("st_2"),
                    Some("n_1"),
                    "CH",
                    "S256",
                ),
            ),
            (
                "改 nonce",
                consent_ticket_matches(
                    &ticket,
                    42,
                    "app_x",
                    "https://app.test/cb",
                    "openid profile",
                    Some("st_1"),
                    Some("n_2"),
                    "CH",
                    "S256",
                ),
            ),
            (
                "改 code_challenge",
                consent_ticket_matches(
                    &ticket,
                    42,
                    "app_x",
                    "https://app.test/cb",
                    "openid profile",
                    Some("st_1"),
                    Some("n_1"),
                    "OTHER",
                    "S256",
                ),
            ),
            (
                "改 code_challenge_method",
                consent_ticket_matches(
                    &ticket,
                    42,
                    "app_x",
                    "https://app.test/cb",
                    "openid profile",
                    Some("st_1"),
                    Some("n_1"),
                    "CH",
                    "plain",
                ),
            ),
            (
                "改 client_id",
                consent_ticket_matches(
                    &ticket,
                    42,
                    "app_y",
                    "https://app.test/cb",
                    "openid profile",
                    Some("st_1"),
                    Some("n_1"),
                    "CH",
                    "S256",
                ),
            ),
            (
                "他人用户（拿别人的票）",
                consent_ticket_matches(
                    &ticket,
                    43,
                    "app_x",
                    "https://app.test/cb",
                    "openid profile",
                    Some("st_1"),
                    Some("n_1"),
                    "CH",
                    "S256",
                ),
            ),
        ];
        for (name, matched) in cases {
            assert!(!matched, "{name} 必须被拒绝（票面与提交值逐字比对）");
        }
    }

    /// v5-D9：`None` 与空串**等价**（前端 `q()` 缺失 query 时返回空串/undefined），
    /// 但"空 vs 非空"仍属实质差异（不得被归一放过）。
    #[test]
    fn consent_ticket_none_and_empty_are_equivalent() {
        let mut ticket = ConsentTicket {
            user_id: 7,
            client_id: "app_x".to_string(),
            redirect_uri: "https://app.test/cb".to_string(),
            scope: "openid".to_string(),
            state: None,
            nonce: Some(String::new()),
            code_challenge: "CH".to_string(),
            code_challenge_method: "S256".to_string(),
        };
        // None（票面） vs 空串（提交） ⇒ 通过
        assert!(consent_ticket_matches(
            &ticket,
            7,
            "app_x",
            "https://app.test/cb",
            "openid",
            Some(""),
            None,
            "CH",
            "S256"
        ));
        // 票面为空、提交非空 ⇒ 拒绝
        ticket.state = Some(String::new());
        assert!(!consent_ticket_matches(
            &ticket,
            7,
            "app_x",
            "https://app.test/cb",
            "openid",
            Some("st"),
            None,
            "CH",
            "S256"
        ));
    }

    #[test]
    fn prompt_contains_directives() {
        let base = |prompt: Option<&str>| AuthorizeParams {
            client_id: "app_x".to_string(),
            redirect_uri: None,
            response_type: "code".to_string(),
            scope: "openid".to_string(),
            state: None,
            nonce: None,
            code_challenge: None,
            code_challenge_method: None,
            prompt: prompt.map(str::to_string),
            max_age: None,
            acr_values: None,
        };
        assert!(prompt_contains(&base(Some("none")), "none"));
        assert!(prompt_contains(&base(Some("login none")), "none"));
        assert!(prompt_contains(&base(Some("login none")), "login"));
        assert!(!prompt_contains(&base(Some("login")), "none"));
        assert!(!prompt_contains(&base(None), "none"));
        assert!(!prompt_contains(&base(Some("nonexistent")), "none"));
    }

    #[test]
    fn pairwise_subject_stable_and_distinct() {
        // 同 RP 同用户恒定；不同 RP 假名互异；异用户假名互异
        let a1 = pairwise_subject("app_a", 1);
        assert_eq!(a1, pairwise_subject("app_a", 1), "同 RP 同用户应恒定");
        assert_ne!(a1, pairwise_subject("app_b", 1), "不同 RP 假名应互异");
        assert_ne!(a1, pairwise_subject("app_a", 2), "不同用户假名应互异");
        assert_eq!(a1.len(), 32, "假名应截断为 32 hex 字符");
        // sub 与 user_id 不应可逆关联（假名 ≠ user_id 字符串）
        assert_ne!(a1, "1");
    }

    #[test]
    fn pairwise_sector_aggregation() {
        // v5-D5：同 sector 的两个 RP → 相同 sub（组织内账号关联）
        let rp1 = pairwise_subject("https://corp.example/sector", 7);
        let rp2 = pairwise_subject("https://corp.example/sector", 7);
        assert_eq!(rp1, rp2, "同 sector 不同 RP 应同 sub");
        // 不同 sector → 互异
        assert_ne!(
            rp1,
            pairwise_subject("https://other.example/sector", 7),
            "不同 sector 假名应互异"
        );
        // sector 模式与 fallback（client_id 模式）互异
        assert_ne!(
            rp1,
            pairwise_subject("app_a", 7),
            "sector 与 client_id 盐应互异"
        );
    }

    #[test]
    fn sector_identifier_validation() {
        // https 合法；http/空超长非法
        assert!(
            validate_sector_identifier(Some("https://corp.example/sector"))
                .unwrap()
                .is_some()
        );
        assert!(validate_sector_identifier(Some("")).unwrap().is_none());
        assert!(validate_sector_identifier(None).unwrap().is_none());
        assert!(validate_sector_identifier(Some("http://corp.example")).is_err());
        assert!(validate_sector_identifier(Some(&"x".repeat(256))).is_err());
        // b524：前缀正确但根本不是可解析 https URL 的输入必须拒绝
        for bad in [
            "https://",
            "https:///sector",
            "https://corp example/sector",
            "https://corp.example:99999/sector",
            "https://corp.example:0/sector",
            "https://corp.example\n/sector",
        ] {
            assert!(
                validate_sector_identifier(Some(bad)).is_err(),
                "{bad:?} 必须被拒绝"
            );
        }
        assert!(
            validate_sector_identifier(Some("HTTPS://corp.example/sector"))
                .unwrap()
                .is_some(),
            "协议名大小写不敏感，合法 HTTPS URL 应接受"
        );
    }

    #[test]
    fn logo_uri_validation() {
        assert_eq!(validate_logo_uri(&None).unwrap(), "");
        assert_eq!(
            validate_logo_uri(&Some(" https://cdn.example.com/logo.png ".into())).unwrap(),
            "https://cdn.example.com/logo.png"
        );
        assert!(
            validate_logo_uri(&Some("HTTPS://cdn.example.com/logo.png".into())).is_ok(),
            "协议名大小写不敏感"
        );
        for bad in [
            "http://",
            "https://",
            "https:///logo.png",
            "https://cdn example.com/logo.png",
            "https://cdn.example.com:99999/logo.png",
            "javascript:alert(1)",
            "data:image/png;base64,AAAA",
            "ftp://cdn.example.com/logo.png",
        ] {
            assert!(
                validate_logo_uri(&Some(bad.into())).is_err(),
                "{bad:?} 必须被 logo_uri 校验拒绝"
            );
        }
        assert!(
            validate_logo_uri(&Some(format!(
                "https://cdn.example.com/{}",
                "a".repeat(500)
            )))
            .is_err()
        );
    }

    #[test]
    fn client_id_format() {
        assert!(is_valid_client_id("app_abc123"));
        assert!(is_valid_client_id("my-client"));
        assert!(!is_valid_client_id(""));
        assert!(!is_valid_client_id("bad id"));
        assert!(!is_valid_client_id(&"x".repeat(65)));
    }

    #[test]
    fn validate_redirect_uris_rules() {
        // 合法
        assert!(validate_redirect_uris(&["https://app.example.com/cb".to_string()]).is_ok());
        // 非 http(s)
        assert!(validate_redirect_uris(&["ftp://x".to_string()]).is_err());
        // 空列表
        assert!(validate_redirect_uris(&[]).is_err());
        // 重复
        assert!(
            validate_redirect_uris(&["https://a/cb".to_string(), "https://a/cb".to_string()])
                .is_err()
        );
        // b524：前缀正确但非法/带 fragment 的回调地址必须拒绝
        for bad in [
            "http://",
            "https://",
            "https:///cb",
            "https://exa mple.com/cb",
            "https://app.example.com:99999/cb",
            "https://app.example.com/cb#frag",
            "http://?x=1",
            "http://@/cb",
        ] {
            assert!(
                validate_redirect_uris(&[bad.to_string()]).is_err(),
                "{bad:?} 必须被 redirect_uri 校验拒绝"
            );
        }
        assert!(
            validate_redirect_uris(&["HTTPS://App.Example.com/cb?x=1".to_string()]).is_ok(),
            "协议名大小写不敏感、无 fragment 的合法回调应接受"
        );
    }

    #[test]
    fn validate_scopes_forces_openid() {
        let s = validate_scopes(&["profile".to_string()]).unwrap();
        assert_eq!(s[0], "openid");
        assert!(s.contains(&"profile".to_string()));
    }

    #[test]
    fn normalize_grant_types_always_has_code() {
        let g = normalize_grant_types(Some(&["refresh_token".to_string()]));
        assert!(g.contains(&"authorization_code".to_string()));
        assert!(g.contains(&"refresh_token".to_string()));
    }

    #[test]
    fn secret_eq_constant_time() {
        assert!(secret_eq("abcdef", "abcdef"));
        assert!(!secret_eq("abcdef", "abcdeg"));
        assert!(!secret_eq("abc", "abcdef"));
    }

    #[test]
    fn redirect_error_url_builds() {
        let u = redirect_error_url(
            Some("https://app/cb"),
            &Some("xyz".into()),
            "access_denied",
            "no",
        );
        assert!(u.starts_with("https://app/cb?error=access_denied"));
        assert!(u.contains("&state=xyz"));
        // 无 redirect_uri → 空串
        assert!(redirect_error_url(None, &None, "x", "y").is_empty());
    }

    #[test]
    fn resolve_redirect_uri_exact_match() {
        let wl = ["https://app/cb".to_string()];
        // 显式给出且命中 → 原样返回
        assert_eq!(
            resolve_redirect_uri(Some("https://app/cb"), &wl).as_deref(),
            Some("https://app/cb")
        );
        // 显式给出但未命中 → None（防开放重定向）
        assert_eq!(resolve_redirect_uri(Some("https://evil/cb"), &wl), None);
        // 未给出且白名单唯一 → 回填唯一值
        assert_eq!(
            resolve_redirect_uri(None, &wl).as_deref(),
            Some("https://app/cb")
        );
        // 未给出且白名单多值 → 不可猜测，None
        let multi = ["https://a/cb".to_string(), "https://b/cb".to_string()];
        assert_eq!(resolve_redirect_uri(None, &multi), None);
    }

    /// D9：RFC 7638 §3 JWK Thumbprint——字符集 / 长度 / 同 PEM 恒定 / 异密钥互异。
    #[test]
    fn rsa_key_thumbprint_rfc7638_properties() {
        let pem1 = generate_rsa_private_pem().expect("生成 PEM1 失败");
        let t1 = rsa_key_thumbprint(&pem1).expect("计算 thumbprint 失败");
        assert!(
            t1.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'),
            "thumbprint 应仅含 base64url 无填充字符集，实际: {t1}"
        );
        // SHA-256(32B) → base64url = 43 字符（容 43±1）
        assert!(
            (43usize).abs_diff(t1.len()) <= 1,
            "thumbprint 长度应 43±1，实际 {}",
            t1.len()
        );
        // 同 PEM 恒定（确定性）
        assert_eq!(t1, rsa_key_thumbprint(&pem1).unwrap(), "同 PEM 应恒定");
        // 两次独立生成互不相等
        let pem2 = generate_rsa_private_pem().expect("生成 PEM2 失败");
        assert_ne!(
            t1,
            rsa_key_thumbprint(&pem2).unwrap(),
            "不同密钥 thumbprint 应互异"
        );
    }

    /// 校验 error.sso.* 全部键在 zh-CN（默认）与 en-US 双语均存在真实翻译
    ///（rust-i18n 命中失败时回退返回键本身，故用 `!= 键` 判定缺失）。
    #[test]
    fn sso_error_keys_resolved_in_both_locales() {
        macro_rules! chk {
            ($($k:literal),+ $(,)?) => {
                $({
                    let s = crate::tr!($k);
                    assert_ne!(s, $k, "缺少翻译: {}", $k);
                    assert!(!s.is_empty(), "翻译为空: {}", $k);
                })+
            };
        }
        // zh-CN 为默认 locale
        chk!(
            "error.sso.disabled",
            "error.sso.client_not_found",
            "error.sso.client_disabled",
            "error.sso.client_id_required",
            "error.sso.client_id_exists",
            "error.sso.client_name_required",
            "error.sso.redirect_uris_empty",
            "error.sso.redirect_uri_invalid",
            "error.sso.redirect_uri_not_allowed",
            "error.sso.scope_invalid",
            "error.sso.response_type_unsupported",
            "error.sso.pkce_required",
            "error.sso.pkce_method_unsupported",
            "error.sso.openid_scope_required",
            "error.sso.not_login",
            "error.sso.code_invalid",
            "error.sso.client_auth_failed",
            "error.sso.grant_type_unsupported",
            "error.sso.pkce_verify_failed",
            "error.sso.token_failed",
            "error.sso.access_token_invalid",
            "error.sso.batch_id_invalid",
            "error.sso.redirect_uri_dup",
            "error.sso.client_id_reserved",
            "error.sso.secret_encrypt_failed",
        );
        // en-US 显式切换 locale
        crate::common::i18n::with_locale_sync("en-US", || {
            chk!(
                "error.sso.disabled",
                "error.sso.client_not_found",
                "error.sso.client_disabled",
                "error.sso.client_id_required",
                "error.sso.client_id_exists",
                "error.sso.client_name_required",
                "error.sso.redirect_uris_empty",
                "error.sso.redirect_uri_invalid",
                "error.sso.redirect_uri_not_allowed",
                "error.sso.scope_invalid",
                "error.sso.response_type_unsupported",
                "error.sso.pkce_required",
                "error.sso.pkce_method_unsupported",
                "error.sso.openid_scope_required",
                "error.sso.not_login",
                "error.sso.code_invalid",
                "error.sso.client_auth_failed",
                "error.sso.grant_type_unsupported",
                "error.sso.pkce_verify_failed",
                "error.sso.token_failed",
                "error.sso.access_token_invalid",
                "error.sso.batch_id_invalid",
                "error.sso.redirect_uri_dup",
                "error.sso.client_id_reserved",
                "error.sso.secret_encrypt_failed",
            );
        });
    }

    // ══ b126：吊销的删除失败不得假成功 ══

    /// 记录调用并按标志位注入失败的吊销能力桩。
    struct RecordingRevokeOps {
        fail_del: bool,
        fail_set_rem: bool,
        dels: std::sync::Mutex<Vec<Vec<String>>>,
        rems: std::sync::Mutex<Vec<(String, String)>>,
    }

    impl RecordingRevokeOps {
        fn new(fail_del: bool, fail_set_rem: bool) -> Self {
            Self {
                fail_del,
                fail_set_rem,
                dels: std::sync::Mutex::new(Vec::new()),
                rems: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn del_keys(&self) -> Vec<Vec<String>> {
            self.dels.lock().expect("记录锁可用").clone()
        }

        fn rems(&self) -> Vec<(String, String)> {
            self.rems.lock().expect("记录锁可用").clone()
        }
    }

    #[async_trait]
    impl TokenRevokeOps for RecordingRevokeOps {
        async fn del(&self, keys: &[String]) -> Result<u64, StoreError> {
            self.dels.lock().expect("记录锁可用").push(keys.to_vec());
            if self.fail_del {
                Err(StoreError::Backend("injected del failure".into()))
            } else {
                Ok(keys.len() as u64)
            }
        }

        async fn set_rem(&self, key: &str, member: &str) -> Result<(), StoreError> {
            self.rems
                .lock()
                .expect("记录锁可用")
                .push((key.to_string(), member.to_string()));
            if self.fail_set_rem {
                Err(StoreError::Backend("injected set_rem failure".into()))
            } else {
                Ok(())
            }
        }
    }

    /// 正控：AT 分支必须一次删掉绑定 + 在线会话两个键，并摘掉用户索引。
    #[tokio::test]
    async fn revoke_purge_deletes_binding_and_online_session_then_index() {
        let ops = RecordingRevokeOps::new(false, false);
        purge_token(
            &ops,
            "sso:at:h".into(),
            Some("online:h".into()),
            Some("sso:user_at:7".into()),
            "h",
        )
        .await
        .expect("正常路径必须成功");

        assert_eq!(
            ops.del_keys(),
            vec![vec!["sso:at:h".to_string(), "online:h".to_string()]],
            "AT 绑定与在线会话必须在同一次删除里一起清掉"
        );
        assert_eq!(
            ops.rems(),
            vec![("sso:user_at:7".to_string(), "h".to_string())]
        );
    }

    /// 失败注入：绑定删除失败 ⇒ 必须返回 server_error，且**不得**继续摘索引
    /// （继续摘等于把半程失败记录成"已完成"）。
    #[tokio::test]
    async fn revoke_purge_reports_error_when_binding_delete_fails() {
        let ops = RecordingRevokeOps::new(true, false);
        let err = purge_token(
            &ops,
            "sso:at:h".into(),
            Some("online:h".into()),
            Some("sso:user_at:7".into()),
            "h",
        )
        .await
        .expect_err("删除失败不得假成功");

        assert_eq!(err.code, "server_error");
        assert!(
            ops.rems().is_empty(),
            "绑定没删掉时不得继续摘索引，否则失败被半程掩盖"
        );
    }

    /// 索引摘除失败**不上抛**：绑定已删 ⇒ 令牌确定失效，悬空成员由全量吊销自愈
    /// （与 `revoke_user_client_tokens` 的既有口径一致）。
    #[tokio::test]
    async fn revoke_purge_tolerates_index_removal_failure_after_binding_deleted() {
        let ops = RecordingRevokeOps::new(false, true);
        purge_token(
            &ops,
            "sso:rt:h".into(),
            None,
            Some("sso:user_rt:7".into()),
            "h",
        )
        .await
        .expect("绑定已删 ⇒ 令牌已失效，索引失败不得改成 500");

        assert_eq!(ops.del_keys(), vec![vec!["sso:rt:h".to_string()]]);
        assert_eq!(ops.rems().len(), 1);
    }

    /// 形状锁：`revoke_token` 的 AT/RT 两条分支都必须走 `purge_token`，
    /// **且结果必须用 `?` 传播**——只数调用点个数会被 `let _ = purge_token(…).await;`
    /// 这种"调用但丢弃结局"的形态蒙过（本判据第一版实测如此，见台账 b126）。
    /// 函数体内同时不得再出现 `let _: Result` 这一族"接收 store 结果又丢掉"的写法。
    /// needle 一律分段拼装——判据自己的源码里出现连续字面量会让"文件里提到过"恒真。
    #[test]
    fn revoke_token_wires_both_branches_into_purge() {
        let src = include_str!("sso_service.rs");
        let start = src
            .find(concat!("pub async fn revoke_", "token("))
            .expect("revoke_token 必须存在");
        let rest = &src[start..];
        let end = rest
            .find(concat!("pub async fn intro", "spect("))
            .expect("introspect 必须紧随 revoke_token");
        let body = &rest[..end];
        let needle = concat!("purge_", "token(");

        let mut cursor = 0usize;
        let mut wired = 0usize;
        while let Some(pos) = body[cursor..].find(needle) {
            let abs = cursor + pos;
            let tail = &body[abs..];
            let semi = tail.find(';').expect("每个 purge_token 调用都应以分号收尾");
            assert!(
                tail[..semi].contains('?'),
                "purge_token 的结果必须用 `?` 传播（不得 `let _ = …await;` 丢弃结局）"
            );
            wired += 1;
            cursor = abs + needle.len();
        }
        assert_eq!(wired, 2, "AT/RT 两条分支都必须走 purge_token");
        assert!(
            !body.contains(concat!("let _: ", "Result<")),
            "吊销段不得再用 `let _: Result` 吞掉共享态失败"
        );
    }

    /// b181：授权边界的 JSON 列表解码失败必须与"没配"分开留痕，不得静默折叠。
    /// 生产码里决定放行判据的解码必须走 `decode_authz_list`（内含 WARN），
    /// 只有 `client_to_vo` 的展示解码容许 `unwrap_or_default`（不改任何判定，且 VO 只给人看）。
    #[test]
    fn authz_boundary_decoding_never_folds_errors_silently() {
        // 展示豁免区：这些函数只把字段拼进 VO/DTO 给人看，折空不改任何放行判定。
        // 每个豁免带理由，且签名必须仍在文本里存在（失效的豁免要报撤销）。
        const DISPLAY_FNS: &[(&str, &str)] = &[
            (
                "fn list_user_grants(",
                "已授权应用列表：仅展示 scope 快照，不参与放行判定",
            ),
            (
                "fn client_to_vo(",
                "客户端详情 VO：字段仅展示，判定另走 decode_authz_list",
            ),
        ];
        // 纯判据：文本里 `from_str(&...).unwrap_or_default()` 落在展示豁免区外 ⇒ 点名。
        // 真实树与合成夹具共用同一份实现（判据不得有两套口径）。
        fn silent_fold_violations(text: &str) -> Vec<String> {
            let mut exempt: Vec<(usize, usize)> = Vec::new();
            for (sig, why) in DISPLAY_FNS {
                assert!(!why.is_empty(), "展示豁免必须带理由");
                // 合成夹具里豁免函数可以不存在（此时没有豁免区）；真实树另用 must-hit 钉住。
                if let Some(at) = text.find(sig) {
                    let rest = &text[at..];
                    let end = at + rest.find("\nfn ").unwrap_or(rest.len());
                    exempt.push((at, end));
                }
            }
            let fold = concat!("from_str", "(", "&"); // 拆开，避免判据字面量被自己扫到
            let needle_default = "unwrap_or_default()";
            let mut out: Vec<String> = Vec::new();
            let mut cursor = 0usize;
            while let Some(p) = text[cursor..].find(fold) {
                let abs = cursor + p;
                let semi = text[abs..].find(';').map(|i| abs + i).unwrap_or(text.len());
                let stmt = &text[abs..semi];
                if stmt.contains(needle_default)
                    && !exempt.iter().any(|(s, e)| abs >= *s && abs < *e)
                {
                    let line = text[..abs].chars().filter(|c| *c == '\n').count() + 1;
                    out.push(format!("L{line}: {}", stmt.trim()));
                }
                cursor = abs + fold.len();
            }
            out
        }

        let cfg = crate::common::prod_scan::Scan {
            strip_test_code: true,
            comments: crate::common::prod_scan::Comments::Blank,
            include_integration_tests: false,
            exclude: &[],
            roots: &["src/service"],
        };
        let text = crate::common::prod_scan::prod_file("src/service/sso_service.rs", &cfg).text();
        // 采集面自证：helper 必须存在且调用点达到下限（防"整段删掉"恒绿）
        let call_sites = text.matches("decode_authz_list(").count();
        assert!(
            call_sites >= 8,
            "授权边界解码调用点应 >= 8（含 helper 定义 1 处），实测 {call_sites}——\
             采集面坏了或有人绕开了 helper，不得据此判无违规"
        );
        // must-hit：两个展示函数必须仍在真实文本里（删掉它们会让豁免静默失效）
        for (sig, _) in DISPLAY_FNS {
            assert!(
                text.contains(sig),
                "展示豁免函数 {sig} 从生产码消失（应同步撤销豁免）"
            );
        }
        let violations = silent_fold_violations(&text);
        assert!(
            violations.is_empty(),
            "授权边界解码失败被静默折成默认值（应走 decode_authz_list 留 WARN）：\n{}",
            violations.join("\n")
        );

        // 合成双向：① 展示区外的裸解码必须被点名；② 展示区内的同形状不得误报。
        let sfc = |sig: &str, body: &str| format!("{sig} {{\n  {body}\n}}\n\nfn next_fn() {{}}");
        let bad = sfc(
            "fn authorize()",
            "let whitelist: Vec<String> = serde_json::from_str(&client.redirect_uris).unwrap_or_default();",
        );
        let bad_out = silent_fold_violations(&bad);
        assert!(
            bad_out
                .iter()
                .any(|m| m.contains("authorize") || m.contains("from_str")),
            "合成坏形状（授权判定区的裸解码）必须被点名，实际：{bad_out:?}"
        );
        let good = sfc(
            DISPLAY_FNS[1].0,
            "let scopes: Vec<String> = serde_json::from_str(&m.scopes).unwrap_or_default();",
        );
        assert!(
            silent_fold_violations(&good).is_empty(),
            "展示区的同形状不得误报（否则为安全把合法值也挡掉）"
        );
    }

    /// b460 形状锁：`sys_oauth_client` 的**每一个写方法**都必须留审计痕迹，且同事务。
    ///
    /// 立的案（真机取证）：这张表是 **SSO 客户端凭据表**——`client_secret_hash` 用于
    /// OAuth client 鉴权，`id_token_secret` + `rsa_private_key` 用于签发 ID Token。
    /// 控制一行就能：
    /// - 新建客户端拿到 `client_secret` 明文 ⇒ 以该 client 身份向 IdP 换 token；
    /// - 轮换别人的 secret ⇒ 原 owner 立刻鉴权失败（拒绝服务）；
    /// - 改 `redirect_uris` ⇒ 把授权码引导到自己的回调地址（**授权码拦截**）；
    /// - 改 `sector_identifier_uri` / `subject_type` ⇒ 影响 subject 口径。
    ///
    /// 而这张表此前**零审计**。`delete_clients` 的旧注释写着"历史审计可走操作日志"
    /// ——那只是 oper_log 的请求级记录，答不出"这一行的哪个字段被谁改成了什么"。
    ///
    /// 口径与 b459 两条同：有 `audit_*`，且调用点在 `transaction::<` / `.begin()` 之后。
    #[test]
    fn every_oauth_client_write_audits_inside_its_transaction() {
        let raw = include_str!("sso_service.rs");
        let prod = match raw.find("\n#[cfg(test)]\nmod tests {") {
            Some(i) => &raw[..i],
            None => raw,
        };

        const WRITE_METHODS: &[&str] = &[
            "add_client",
            "edit_client",
            "delete_clients",
            "toggle_client",
            "rotate_client_secret",
            "clear_previous_client_secret",
        ];

        let mut checked = 0usize;
        let mut missing: Vec<String> = Vec::new();
        for name in WRITE_METHODS {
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

            if !body.contains("audit_insert(")
                && !body.contains("audit_update(")
                && !body.contains("audit_delete(")
            {
                missing.push(format!(
                    "{name}: SSO 客户端写方法没有调用 audit_*（凭据变更无人归因）"
                ));
                continue;
            }
            let tx_at = body
                .find("transaction::<")
                .or_else(|| body.find(".begin()"));
            let Some(tx_at) = tx_at else {
                missing.push(format!(
                    "{name}: 有审计但**不在事务内**（audit 失败时凭据变更已提交）"
                ));
                continue;
            };
            let audit_at = ["audit_insert(", "audit_update(", "audit_delete("]
                .iter()
                .filter_map(|m| body.find(m))
                .min()
                .unwrap_or(usize::MAX);
            if audit_at < tx_at {
                missing.push(format!(
                    "{name}: audit_* 出现在 transaction( 之前——它会在**事务外**执行"
                ));
            }
        }

        assert!(
            checked >= 6,
            "采集面塌陷：只扫到 {checked} 个写方法（本项目实有 6 个）——不是「全部合规」"
        );
        assert!(
            missing.is_empty(),
            "SSO 客户端写方法必须同事务留痕：\n{}",
            missing.join("\n")
        );
    }

    /// b479：**生产构造点必须注入真实会话寿命**，不得靠 builder 的默认值兜。
    ///
    /// 立案背景：b478 把 `blacklist_user_sessions` 从硬编码 86_400 改成
    /// `self.session_ttl_secs`，但注入走的是 builder（`with_session_ttl_secs`），
    /// 而 builder 的语义是"漏注入时**静默退化**成 24h"——那个退化在默认配置
    /// （`expire_hours = 24`）下等价，所以**测试永远不会红**；一旦有人把
    /// `expire_hours` 配成 72 而新构造点忘了调 builder，会话又会在 24h 后复活，
    /// 而这件事"碰巧没坏"不会体现在任何断言里。
    ///
    /// 形状锁：`state.rs`（唯一生产构造点）里 `SsoService::new(...)` 之后
    /// **必须**出现 `.with_session_ttl_secs(`，且实参来自
    /// `config.jwt.effective_expire_secs()`（与 online 键 TTL 同一派生函数——
    /// 手算 `expire_hours * 3600` 会漏掉钳制）。
    #[test]
    fn production_state_must_inject_the_real_session_ttl() {
        let src = include_str!("../state.rs");
        // 采集面自检：确认真的拿到了 state.rs（空串会让下面的断言全部落空）
        assert!(
            src.len() > 1000 && src.contains("SsoService::new"),
            "采集面塌陷：state.rs 里没找到 SsoService::new（判据会在空面上恒绿）"
        );
        assert!(
            src.contains(".with_session_ttl_secs("),
            "生产构造点必须调 `.with_session_ttl_secs(...)`：\
             不调用时 builder 会静默退化成 24h，而默认配置下这个退化等价 ⇒ \
             任何测试都不会红；一旦 jwt.expire_hours > 24，登出的会话会在 24h 后复活（b478 立案形态）"
        );
        assert!(
            src.contains("config.jwt.effective_expire_secs()"),
            "会话寿命必须取自 `config.jwt.effective_expire_secs()`（含钳制的唯一派生函数），\
             不得手算 `expire_hours * 3600` —— 后者会漏掉钳制，与 online 键 TTL 分成两套口径"
        );
    }

    /// b567 形状锁：批量删除客户端必须逐行 update_time 快照 CAS + 存活条件 +
    /// 影响行数校验，且 `find_by_pks_conn` 必须过滤已软删行；禁止回退无校验批量软删。
    #[test]
    fn delete_clients_and_client_lookup_use_alive_cas_guards() {
        let raw = include_str!("sso_service.rs");
        let prod = raw
            .split("\n#[cfg(test)]\nmod tests {")
            .next()
            .unwrap_or(raw);
        let start = prod
            .find("pub async fn delete_clients(")
            .expect("缺少 delete_clients 起点");
        let end = prod[start..]
            .find("/// 启停客户端")
            .expect("缺少 delete_clients 结束边界")
            + start;
        let delete_clients = &prod[start..end];
        assert!(
            delete_clients.contains("update_many()")
                && delete_clients.contains("Column::SsoClientId.eq(m.sso_client_id)")
                && delete_clients.contains("Column::DelFlag.ne(\"2\")")
                && delete_clients.contains("snapshot_update_time")
                && delete_clients.contains("UpdateTime.eq(t)")
                && delete_clients.contains("UpdateTime.is_null()")
                && delete_clients.contains("changed.rows_affected != 1")
                && delete_clients.contains("error.sso.client_conflict")
                && !delete_clients.contains("soft_delete_by_ids_conn"),
            "delete_clients 必须逐行 CAS 认领 + 存活条件 + 影响行数校验，禁回退批量无校验软删"
        );
        assert!(
            delete_clients.contains("let client_ids: Vec<String> = claimed")
                && delete_clients.contains("for m in &claimed"),
            "同意记录清理、待吊销集与 DELETE 审计只能作用于本次真正认领成功的 claimed 行"
        );

        let repo = include_str!("../repository/sys_oauth_client.rs");
        let repo_start = repo
            .find("pub async fn find_by_pks_conn")
            .expect("缺少 find_by_pks_conn");
        let repo_end = repo[repo_start + 1..]
            .find("\n    pub async fn ")
            .map(|i| repo_start + 1 + i)
            .unwrap_or(repo.len());
        let find_by_pks = &repo[repo_start..repo_end];
        assert!(
            find_by_pks.contains("Column::DelFlag.ne(\"2\")"),
            "find_by_pks_conn 必须排除已软删客户端，否则重复删除仍被当存活行并重复写审计"
        );

        let zh = include_str!("../../locales/zh-CN.yml");
        let en = include_str!("../../locales/en-US.yml");
        assert!(zh.contains("client_conflict: 客户端已被其他操作修改或删除，请刷新后重试"));
        assert!(en.contains(
            "client_conflict: The client was modified or deleted by another operation; please refresh and retry"
        ));
    }

    /// b567 真迁移库回归：重复删除客户端幂等且只留一条 DELETE 审计；
    /// 已删客户端不再被 find_by_pks_conn 当存活行；混合批删只处理仍存活的那条。
    #[tokio::test]
    async fn delete_clients_repeat_is_idempotent_and_single_audit() {
        use crate::entity::sys_audit_change::{Column as AuditCol, Entity as AuditEntity};
        use crate::entity::sys_oauth_client::{Column as ClientCol, Entity as ClientEntity};
        use sea_orm::{
            ActiveModelTrait, ColumnTrait, PaginatorTrait, QueryFilter, sea_query::Expr,
        };

        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let svc = SsoService::new(db.clone(), String::new(), vec![]);
        let store: Arc<dyn crate::shared_store::SharedStore> =
            Arc::new(crate::shared_store::LocalStore::new(db.clone()));
        let old = chrono::NaiveDateTime::parse_from_str("2020-01-01 00:00:00", "%Y-%m-%d %H:%M:%S")
            .expect("构造旧时间");

        let mut pks = Vec::new();
        for cid in ["b567-client-a", "b567-client-b"] {
            let row = ClientActiveModel {
                client_id: Set(cid.into()),
                client_secret_hash: Set(crate::utils::crypto::token_hash("S0")),
                id_token_secret: Set("b567-id-token-secret".into()),
                id_token_alg: Set("HS256".into()),
                subject_type: Set("public".into()),
                client_name: Set(cid.into()),
                logo_uri: Set(String::new()),
                redirect_uris: Set("https://rp.example/cb".into()),
                scopes: Set("openid".into()),
                grant_types: Set("authorization_code".into()),
                consent_required: Set("0".into()),
                enabled: Set("0".into()),
                tenant_id: Set(0),
                create_by: Set("seed".into()),
                update_by: Set("seed".into()),
                del_flag: Set("0".into()),
                ..Default::default()
            }
            .insert(&db)
            .await
            .expect("插入客户端");
            pks.push(row.sso_client_id);
        }
        let (pk1, pk2) = (pks[0], pks[1]);
        ClientEntity::update_many()
            .col_expr(ClientCol::UpdateTime, Expr::value(Some(old)))
            .filter(ClientCol::SsoClientId.is_in(vec![pk1, pk2]))
            .exec(&db)
            .await
            .expect("拨旧 update_time");

        let found = svc
            .client_repo
            .find_by_pks_conn(&db, &[pk1, pk2])
            .await
            .expect("批查存活客户端");
        assert_eq!(found.len(), 2, "存活客户端必须都能查到");

        svc.delete_clients(vec![pk1], &store, 0, Some(1), "b567_tester")
            .await
            .expect("首次删除客户端");
        let stored1 = ClientEntity::find_by_id(pk1)
            .one(&db)
            .await
            .expect("回查客户端")
            .expect("行仍存在（软删）");
        assert_eq!(stored1.del_flag, "2");
        assert!(
            stored1.update_time.map(|t| t > old).unwrap_or(false),
            "软删必须刷新 update_time 快照"
        );
        let found_after = svc
            .client_repo
            .find_by_pks_conn(&db, &[pk1])
            .await
            .expect("复查存活客户端");
        assert!(
            found_after.is_empty(),
            "已软删客户端不得被 find_by_pks_conn 当作存活行返回"
        );

        svc.delete_clients(vec![pk1], &store, 0, Some(1), "b567_tester")
            .await
            .expect("重复删除已删客户端应幂等成功");
        let count_audit = |pk: i64| {
            let db = db.clone();
            async move {
                AuditEntity::find()
                    .filter(AuditCol::TableName.eq("sys_oauth_client"))
                    .filter(AuditCol::RowPk.eq(pk.to_string()))
                    .filter(
                        AuditCol::Action
                            .eq(crate::service::sys_audit_change_service::ACTION_DELETE),
                    )
                    .count(&db)
                    .await
                    .expect("统计 DELETE 审计")
            }
        };
        assert_eq!(
            count_audit(pk1).await,
            1,
            "重复删除不得追加第二条 DELETE 审计"
        );

        svc.delete_clients(vec![pk1, pk2], &store, 0, Some(1), "b567_tester")
            .await
            .expect("已删 + 存活混合批删");
        let stored2 = ClientEntity::find_by_id(pk2)
            .one(&db)
            .await
            .expect("回查第二个客户端")
            .expect("行仍存在（软删）");
        assert_eq!(stored2.del_flag, "2");
        assert_eq!(
            count_audit(pk1).await,
            1,
            "混合批删不得给已删客户端再写审计"
        );
        assert_eq!(
            count_audit(pk2).await,
            1,
            "存活客户端只应留下一条 DELETE 审计"
        );
    }

    /// b577：edit_client / toggle_client 必须以 `update_time` 快照 CAS 落库，
    /// 陈旧快照与已软删行都不得写入；启停需以落库后的真实状态决定级联吊销。
    #[tokio::test]
    async fn b577_client_edit_and_toggle_use_snapshot_cas() {
        use sea_orm::ActiveModelTrait;

        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let row = ClientActiveModel {
            client_id: Set("b577-cas-client".into()),
            client_secret_hash: Set(crate::utils::crypto::token_hash("S0")),
            id_token_secret: Set("b577-id-token-secret".into()),
            id_token_alg: Set("HS256".into()),
            subject_type: Set("public".into()),
            client_name: Set("before".into()),
            logo_uri: Set(String::new()),
            redirect_uris: Set(r#"["https://rp.example/cb"]"#.into()),
            scopes: Set(r#"["openid"]"#.into()),
            grant_types: Set(r#"["authorization_code"]"#.into()),
            consent_required: Set("0".into()),
            enabled: Set("1".into()),
            tenant_id: Set(0),
            create_by: Set("seed".into()),
            update_by: Set("seed".into()),
            del_flag: Set("0".into()),
            ..Default::default()
        }
        .insert(&db)
        .await
        .expect("插入客户端");
        let pk = row.sso_client_id;
        let svc = SsoService::new(db.clone(), String::new(), vec![]);
        let store: std::sync::Arc<dyn crate::shared_store::SharedStore> =
            std::sync::Arc::new(crate::shared_store::LocalStore::new(db.clone()));

        let vo = svc
            .edit_client(
                SsoClientUpsertDto {
                    sso_client_id: pk,
                    client_id: None,
                    client_name: "after-edit".into(),
                    logo_uri: None,
                    redirect_uris: vec!["https://rp.example/cb".into()],
                    scopes: vec!["openid".into()],
                    grant_types: None,
                    id_token_alg: None,
                    subject_type: None,
                    sector_identifier_uri: None,
                    consent_required: None,
                    enabled: None,
                    remark: None,
                },
                "b577_editor",
                0,
                &store,
            )
            .await
            .expect("带 CAS 的编辑应成功");
        assert_eq!(vo.client_name, "after-edit");

        let after_edit = svc
            .client_repo
            .find_by_pk(pk)
            .await
            .expect("回查客户端")
            .expect("行存活");
        let edit_snapshot = after_edit.update_time;
        assert_eq!(after_edit.update_by, "b577_editor");

        svc.toggle_client(pk, "0", &store, 0, Some(7), "b577_toggler")
            .await
            .expect("启停应成功");
        let after_toggle = svc
            .client_repo
            .find_by_pk(pk)
            .await
            .expect("回查客户端")
            .expect("行存活");
        assert_eq!(after_toggle.enabled, "0");
        assert_eq!(after_toggle.update_by, "b577_toggler");
        assert!(
            after_toggle.update_time > edit_snapshot,
            "启停必须推进 update_time，供后续 CAS 感知"
        );

        let stale = ClientActiveModel {
            client_name: Set("stale-overwrite".into()),
            update_time: Set(Some(datetime::now_naive())),
            ..Default::default()
        };
        let changed =
            SsoService::update_client_if_snapshot_unchanged(&db, pk, edit_snapshot, stale)
                .await
                .expect("陈旧快照 CAS 查询");
        assert_eq!(changed, 0, "陈旧 update_time 快照必须落败");
        let still = svc
            .client_repo
            .find_by_pk(pk)
            .await
            .expect("回查客户端")
            .expect("行存活");
        assert_eq!(still.client_name, "after-edit", "落败写不得覆盖胜者字段");
        assert_eq!(still.enabled, "0", "落败写不得回滚并发启停结果");

        svc.delete_clients(vec![pk], &store, 0, Some(7), "b577_toggler")
            .await
            .expect("删除客户端");
        let after_delete = ClientActiveModel {
            client_name: Set("ghost-write".into()),
            update_time: Set(Some(datetime::now_naive())),
            ..Default::default()
        };
        let changed_deleted =
            SsoService::update_client_if_snapshot_unchanged(&db, pk, None, after_delete)
                .await
                .expect("已删行 CAS 查询");
        assert_eq!(changed_deleted, 0, "已软删行不得再被更新");
    }

    #[test]
    fn b577_client_edit_toggle_and_secret_writes_are_guarded() {
        let raw = include_str!("sso_service.rs");
        let prod = match raw.find("\n#[cfg(test)]\nmod tests {") {
            Some(i) => &raw[..i],
            None => raw,
        };
        let body_of = |name: &str| -> String {
            let needle = format!(" async fn {name}");
            let at = prod
                .find(&needle)
                .unwrap_or_else(|| panic!("找不到 {name}"));
            let rest = &prod[at + needle.len()..];
            let end = ["\n    pub async fn ", "\n    async fn ", "\n    /// "]
                .iter()
                .filter_map(|m| rest.find(m))
                .min()
                .unwrap_or(rest.len());
            rest[..end].to_string()
        };
        for name in ["edit_client", "toggle_client"] {
            let body = body_of(name);
            assert!(
                body.contains("update_client_if_snapshot_unchanged("),
                "{name} 必须走 update_time 快照 CAS"
            );
            assert!(
                body.contains("error.sso.client_conflict")
                    && body.contains("error.sso.client_not_found"),
                "{name} 落败必须区分 409 冲突与 404 已删"
            );
            assert!(
                !body.contains("update_conn(txn, am)"),
                "{name} 不得回退为按主键无条件整行更新"
            );
        }
        let helper = body_of("update_client_if_snapshot_unchanged");
        assert!(helper.contains("Column::DelFlag.ne(\"2\")"));
        assert!(helper.contains("Column::UpdateTime.eq(t)"));
        assert!(helper.contains("Column::UpdateTime.is_null()"));
        for name in ["rotate_client_secret", "clear_previous_client_secret"] {
            let body = body_of(name);
            assert!(
                body.contains("update_time = Set(Some(") || body.contains("update_time: Set(Some("),
                "{name} 必须同步推进 update_time，避免并发删除/编辑基于旧时间误判"
            );
        }
    }

    /// b586 形状锁：跨端拉黑会话必须按 `online:` 的 `user_id` 扫描兜底，
    /// 且在兜底合并之后才判空返回（不能在扫描前 `hashes.is_empty()` 早退）。
    #[test]
    fn b586_blacklist_user_sessions_scans_online_fallback() {
        let raw = include_str!("sso_service.rs");
        let prod = raw
            .split("\n#[cfg(test)]\nmod tests {")
            .next()
            .unwrap_or(raw);
        let body = crate::common::prod_scan::fn_body(prod, "async fn blacklist_user_sessions(")
            .expect("找不到 blacklist_user_sessions");
        let scan_at = body
            .find("binding_hashes_for_user(")
            .expect("blacklist_user_sessions 缺少 online 扫描兜底");
        let empty_at = body
            .find("if hashes.is_empty()")
            .expect("缺少空集合早退判定");
        assert!(
            scan_at < empty_at,
            "online 扫描兜底必须在 hashes.is_empty() 早退之前执行：{body}"
        );
        assert!(body.contains("ONLINE_KEY_PREFIX"));
        assert!(body.contains("hashes.contains(&hash)"));
    }

    /// b586 真库回归：`sso:sess:{uid}` 索引丢成员时，按 `online:*` 归属用户扫描兜底
    /// 仍能跨端拉黑全部登录会话，且不误伤其他用户。
    #[tokio::test]
    async fn b586_blacklist_user_sessions_covers_lost_index_members_via_online_scan() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        // auth_gate_check 会读 sys_user.password_version（启动时 initialize 幂等补列，
        // 迁移库本身不含该列，这里按生产同源补齐）
        crate::initialize::schema::ensure_user_password_version_column(&db)
            .await
            .expect("补建 sys_user.password_version 列失败");
        let svc = SsoService::new(db.clone(), String::new(), vec![]);
        let store: Arc<dyn crate::shared_store::SharedStore> =
            Arc::new(crate::shared_store::LocalStore::new(db.clone()));
        let online_json = |uid: i64| {
            serde_json::json!({
                "user_id": uid,
                "username": "u",
                "ip": "127.0.0.1",
                "login_time": "2026-01-01 00:00:00",
                "browser": "b",
                "os": "o",
                "jti": "j",
                "dept_name": "",
                "exp": 0,
                "source": "login",
                "tenant_id": 0
            })
            .to_string()
        };
        // 索引只剩 idx-only；lost 会话的 online 键存在但索引成员丢失
        store
            .set_add("sso:sess:77", "idx-only", 3600)
            .await
            .unwrap();
        store
            .set_ex("online:lost", &online_json(77), 3600)
            .await
            .unwrap();
        store
            .set_ex("online:other", &online_json(78), 3600)
            .await
            .unwrap();

        svc.blacklist_user_sessions(&store, 77).await;

        assert!(
            store
                .auth_gate_check("lost", "77", 0)
                .await
                .unwrap()
                .blacklisted,
            "索引外成员必须被 online 扫描兜底拉黑"
        );
        assert!(
            store
                .auth_gate_check("idx-only", "77", 0)
                .await
                .unwrap()
                .blacklisted,
            "索引内成员也必须拉黑"
        );
        assert!(
            !store
                .auth_gate_check("other", "78", 0)
                .await
                .unwrap()
                .blacklisted,
            "其他用户的在线会话不得被误拉黑"
        );
        assert_eq!(
            store.get("sso:sess:77").await.unwrap(),
            None,
            "全部成功拉黑后应清理登录会话索引"
        );
    }
}
