// stepby-axum/src/service/webauthn_service.rs
//! WebAuthn / Passkey 服务（能力位 `auth.webauthn`，默认 **off**）。
//!
//! # 定位
//!
//! 在既有账号体系上提供 **passkey（免密码）登录**与**自助绑定/管理**：
//! - 持久化实现 [`PasskeyStore`]（SeaORM 落库；挑战等临时态存共享态存储，带 TTL）；
//! - 封装注册 / 认证四条流程与凭据自助管理；
//! - 登录成功**复用既有登录完成链路**（`AuthService` 签发 JWT + 在线会话 + 登录日志）。
//!
//! # 守卫顺序（fail-closed）
//!
//! 1. **能力位非 `on` ⇒ 404**（与 `[sso].introspection_enabled` 同口径，不暴露"存在但被关"）；
//! 2. `rp_id` / `origin` 未配置且无法推导 ⇒ 503（服务器未就绪，拒绝静默失效）；
//! 3. 用户不存在 / 已停用 / 已删除 / 租户闸门拒绝 ⇒ 自助面 404/403、登录面统一 401；
//! 4. 归属校验：删除/重命名仅限本人凭据（Repository 以 `user_id` 收窄，0 行 ⇒ 404）。
//!
//! # 反用户名枚举（公开 `login/start` 的取舍）
//!
//! 公开 `login/start` 对"用户不存在 / 账号停用 / 租户停用 / 无凭据"一律返回**与密码登录
//! 失败同形**的 `401 error.auth.login_failed`（码 + 文案完全一致）。这牺牲了"精确提示
//! 无 passkey"的友好度，换来用户名不可枚举——与密码登录的既有策略（C-1）一致，属**有意**权衡。

use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, NaiveDateTime, Utc};
use passkey_server::error::{PasskeyError, Result as PasskeyResult};
use passkey_server::types::{
    CredentialDescriptor, LoginResponse, PasskeyState, PublicKeyCredentialCreationOptions,
    PublicKeyCredentialRequestOptions, RegistrationResponse, StoredPasskey,
};
use passkey_server::{
    PasskeyConfig, PasskeyStore, finish_login, finish_registration, start_login, start_registration,
};
use sea_orm::{DatabaseConnection, Set, TransactionTrait};
use serde::{Deserialize, Serialize};
use ts_rs::TS;
use utoipa::ToSchema;

use crate::common::ServiceError;
use crate::common::features::{FeatureSet, mode_reaches};
use crate::config::settings::{ResolvedWebauthn, ResolvedWebauthnEntry, Settings};
use crate::entity::sys_user::Model as SysUserModel;
use crate::entity::sys_user_credential::{
    ActiveModel as CredentialActiveModel, Model as CredentialModel,
};
use crate::repository::sys_user::SysUserRepository;
use crate::repository::sys_user_credential::SysUserCredentialRepository;
use crate::service::sys_tenant_service::{SysTenantService, TenantLoginState};

/// 能力位键（与 `governance::FEATURES` 登记项逐字一致）
pub const FEATURE_WEBAUTHN: &str = "auth.webauthn";

/// Redis 键前缀：WebAuthn 临时态（挑战 / 会话）
const STATE_KEY_PREFIX: &str = "webauthn:state:";

/// `create_passkey` 内部拒绝标记（同名 / 同凭据重复注册）。
///
/// 因 [`PasskeyStore`] 的 trait 签名只能返回 [`PasskeyError`]，用带标记的
/// `DatabaseError` 把"业务拒绝原因"透传到服务层的映射函数（非静默，非假实现）。
const DUP_CREDENTIAL_MARKER: &str = "webauthn:duplicate_credential";
const DUP_NAME_MARKER: &str = "webauthn:duplicate_name";

// ==================== DTO / VO ====================

/// Passkey 注册完成请求（对应 `navigator.credentials.create` 结果的 `toJSON()`）。
#[derive(Debug, Clone, Serialize, Deserialize, TS, ToSchema)]
#[serde(rename_all = "camelCase")]
#[ts(
    export,
    export_to = "WebauthnRegisterFinishDto.ts",
    rename_all = "camelCase"
)]
pub struct WebauthnRegisterFinishDto {
    pub id: String,
    pub raw_id: String,
    #[serde(rename = "type")]
    pub type_: String,
    pub response: AttestationResponseDto,
    /// 凭据名（可空；缺省由认证器 AAGUID 派生）
    #[serde(default)]
    pub name: Option<String>,
}

/// 注册响应内的证明对象（Base64url）
#[derive(Debug, Clone, Serialize, Deserialize, TS, ToSchema)]
#[serde(rename_all = "camelCase")]
#[ts(
    export,
    export_to = "WebauthnRegisterFinishDto.ts",
    rename_all = "camelCase"
)]
pub struct AttestationResponseDto {
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: String,
    pub attestation_object: String,
}

/// Passkey 登录开始请求
#[derive(Debug, Clone, Serialize, Deserialize, TS, ToSchema)]
#[serde(rename_all = "camelCase")]
#[ts(
    export,
    export_to = "WebauthnLoginStartDto.ts",
    rename_all = "camelCase"
)]
pub struct WebauthnLoginStartDto {
    pub username: String,
}

/// Passkey 登录完成请求（对应 `navigator.credentials.get` 结果的 `toJSON()`，
/// 另需回传 `login/start` 时使用的 `username` 以完成归属校验）。
#[derive(Debug, Clone, Serialize, Deserialize, TS, ToSchema)]
#[serde(rename_all = "camelCase")]
#[ts(
    export,
    export_to = "WebauthnLoginFinishDto.ts",
    rename_all = "camelCase"
)]
pub struct WebauthnLoginFinishDto {
    /// 与 `login/start` 一致的登录名
    pub username: String,
    pub id: String,
    pub raw_id: String,
    #[serde(rename = "type")]
    pub type_: String,
    pub response: AssertionResponseDto,
    /// TOTP 六位码（b478）。
    ///
    /// 为什么必须在这里：passkey 是**单因素**——断言校验通过即等于"持有该设备"，
    /// 而用户若另外启用了 TOTP（`totp:enabled:{uid}`），登录就必须同时满足两个因素。
    /// 此前 `finalize_webauthn_login` 直接签发令牌、从不查 TOTP 状态 ⇒
    /// 攻击者只要拿到 passkey（或把自己的 passkey 绑到受害者账号，见下）就能
    /// 完全绕过 TOTP。这与密码登录链路（第 5.5 步 `verify_totp_if_enabled`）口径不一致。
    ///
    /// `None` = 客户端未提交；服务端按"该用户是否启用 TOTP"决定是否需要（见 handler）。
    #[serde(default)]
    pub totp_code: Option<String>,
}

/// 登录响应内的断言对象（Base64url）
#[derive(Debug, Clone, Serialize, Deserialize, TS, ToSchema)]
#[serde(rename_all = "camelCase")]
#[ts(
    export,
    export_to = "WebauthnLoginFinishDto.ts",
    rename_all = "camelCase"
)]
pub struct AssertionResponseDto {
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: String,
    pub authenticator_data: String,
    pub signature: String,
    #[serde(default)]
    pub user_handle: Option<String>,
}

/// 凭据列表项（自助管理出参）
#[derive(Debug, Clone, Serialize, Deserialize, TS, ToSchema)]
#[serde(rename_all = "camelCase")]
#[ts(
    export,
    export_to = "WebauthnCredentialVo.ts",
    rename_all = "camelCase"
)]
pub struct WebauthnCredentialVo {
    /// 凭据主键（删除路径参数 `credId`）
    pub cred_id: i64,
    pub name: String,
    pub sign_count: i64,
    #[ts(as = "Option<String>")]
    pub last_used_at: Option<String>,
    #[ts(as = "Option<String>")]
    pub create_time: Option<String>,
}

impl From<CredentialModel> for WebauthnCredentialVo {
    fn from(m: CredentialModel) -> Self {
        Self {
            cred_id: m.cred_id,
            name: m.name,
            sign_count: m.sign_count,
            last_used_at: m.last_used_at.map(fmt_dt),
            create_time: m.create_time.map(fmt_dt),
        }
    }
}

/// WebAuthn RP 实体（`PublicKeyCredentialCreationOptions.rp`）。
#[derive(Debug, Clone, Serialize, PartialEq, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WebauthnRpEntityVo {
    pub name: String,
    pub id: String,
}

/// WebAuthn 用户实体（`PublicKeyCredentialCreationOptions.user`）。
#[derive(Debug, Clone, Serialize, PartialEq, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WebauthnUserEntityVo {
    pub id: String,
    pub name: String,
    pub display_name: String,
}

/// WebAuthn 公钥算法参数（`pubKeyCredParams` 项）。
#[derive(Debug, Clone, Serialize, PartialEq, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WebauthnPubKeyCredParamVo {
    #[serde(rename = "type")]
    pub type_: String,
    pub alg: i32,
}

/// WebAuthn 凭据描述符（`excludeCredentials` / `allowCredentials` 项）。
#[derive(Debug, Clone, Serialize, PartialEq, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WebauthnCredentialDescriptorVo {
    #[serde(rename = "type")]
    pub type_: String,
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transports: Option<Vec<String>>,
}

/// WebAuthn 认证器选择偏好（可选字段按标准省略 null）。
#[derive(Debug, Clone, Serialize, PartialEq, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WebauthnAuthenticatorSelectionVo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authenticator_attachment: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub require_resident_key: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resident_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_verification: Option<String>,
}

/// 注册选项响应（b675）：对应 `navigator.credentials.create().publicKey`。
///
/// 字段/序列化规则与 `passkey_server::types::PublicKeyCredentialCreationOptions`
/// 逐字镜像（同一 `camelCase`、`pubKeyCredParams`、`type` 重命名与 null 省略），
/// 仅用于把 OpenAPI 响应从裸 `Value` 收敛为具名 `ToSchema`；JSON 输出不变。
#[derive(Debug, Clone, Serialize, PartialEq, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WebauthnCreationOptionsVo {
    pub rp: WebauthnRpEntityVo,
    pub user: WebauthnUserEntityVo,
    pub challenge: String,
    pub pub_key_cred_params: Vec<WebauthnPubKeyCredParamVo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exclude_credentials: Option<Vec<WebauthnCredentialDescriptorVo>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authenticator_selection: Option<WebauthnAuthenticatorSelectionVo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attestation: Option<String>,
}

/// 登录选项响应（b675）：对应 `navigator.credentials.get().publicKey`。
///
/// 字段/序列化规则与 `passkey_server::types::PublicKeyCredentialRequestOptions`
/// 逐字镜像（`rpId`、可选 `allowCredentials`/`userVerification` 省略 null），
/// 仅用于 OpenAPI 具名 schema，JSON 输出不变。
#[derive(Debug, Clone, Serialize, PartialEq, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WebauthnRequestOptionsVo {
    pub challenge: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout: Option<u64>,
    pub rp_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_credentials: Option<Vec<WebauthnCredentialDescriptorVo>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_verification: Option<String>,
}

impl From<CredentialDescriptor> for WebauthnCredentialDescriptorVo {
    fn from(d: CredentialDescriptor) -> Self {
        Self {
            type_: d.type_,
            id: d.id,
            transports: d.transports,
        }
    }
}

impl From<PublicKeyCredentialCreationOptions> for WebauthnCreationOptionsVo {
    fn from(options: PublicKeyCredentialCreationOptions) -> Self {
        Self {
            rp: WebauthnRpEntityVo {
                name: options.rp.name,
                id: options.rp.id,
            },
            user: WebauthnUserEntityVo {
                id: options.user.id,
                name: options.user.name,
                display_name: options.user.display_name,
            },
            challenge: options.challenge,
            pub_key_cred_params: options
                .pub_key_cred_params
                .into_iter()
                .map(|p| WebauthnPubKeyCredParamVo {
                    type_: p.type_,
                    alg: p.alg,
                })
                .collect(),
            timeout: options.timeout,
            exclude_credentials: options.exclude_credentials.map(|list| {
                list.into_iter()
                    .map(WebauthnCredentialDescriptorVo::from)
                    .collect()
            }),
            authenticator_selection: options.authenticator_selection.map(|a| {
                WebauthnAuthenticatorSelectionVo {
                    authenticator_attachment: a.authenticator_attachment,
                    require_resident_key: a.require_resident_key,
                    resident_key: a.resident_key,
                    user_verification: a.user_verification,
                }
            }),
            attestation: options.attestation,
        }
    }
}

impl From<PublicKeyCredentialRequestOptions> for WebauthnRequestOptionsVo {
    fn from(options: PublicKeyCredentialRequestOptions) -> Self {
        Self {
            challenge: options.challenge,
            timeout: options.timeout,
            rp_id: options.rp_id,
            allow_credentials: options.allow_credentials.map(|list| {
                list.into_iter()
                    .map(WebauthnCredentialDescriptorVo::from)
                    .collect()
            }),
            user_verification: options.user_verification,
        }
    }
}

impl WebauthnRegisterFinishDto {
    fn into_lib(self) -> RegistrationResponse {
        RegistrationResponse {
            id: self.id,
            raw_id: self.raw_id,
            type_: self.type_,
            response: passkey_server::types::AttestationResponse {
                client_data_json: self.response.client_data_json,
                attestation_object: self.response.attestation_object,
            },
            client_extension_results: None,
            name: self.name,
        }
    }
}

impl WebauthnLoginFinishDto {
    fn into_lib(self) -> LoginResponse {
        LoginResponse {
            id: self.id,
            raw_id: self.raw_id,
            type_: self.type_,
            response: passkey_server::types::AssertionResponse {
                client_data_json: self.response.client_data_json,
                authenticator_data: self.response.authenticator_data,
                signature: self.response.signature,
                user_handle: self.response.user_handle,
            },
            client_extension_results: None,
        }
    }
}

// ==================== Service ====================

/// WebAuthn / Passkey Service（同时是 [`PasskeyStore`] 的持久化实现）。
#[derive(Clone)]
pub struct WebauthnService {
    store: Arc<dyn crate::shared_store::SharedStore>,
    user_repo: SysUserRepository,
    cred_repo: SysUserCredentialRepository,
    tenant_service: SysTenantService,
    /// 平台层能力集（按 `config.features` 净化解析；支持每实例/集成测试独立配置）
    features: FeatureSet,
    /// 解析后的有效 WebAuthn 信任锚；`None` = 未配置且无法推导（请求期 503）
    resolved: Option<ResolvedWebauthn>,
}

impl WebauthnService {
    pub fn new(
        db: DatabaseConnection,
        store: Arc<dyn crate::shared_store::SharedStore>,
        tenant_service: SysTenantService,
        config: Arc<Settings>,
    ) -> Self {
        let features = FeatureSet::sanitized(config.features.0.clone());
        let resolved = config.webauthn.resolved(&config.server);
        Self {
            user_repo: SysUserRepository::new(db.clone()),
            cred_repo: SysUserCredentialRepository::new(db),
            store,
            tenant_service,
            features,
            resolved,
        }
    }

    /// 守卫①：能力位非 `on` ⇒ 404（端点表现为"不存在"，与关闭态/无此功能等价）。
    ///
    /// `pub`：HTTP 层的 [`WebauthnEnabled`](crate::handler::webauthn_handler::WebauthnEnabled)
    /// 提取器需在请求体解析前调用它（保证关闭态统一 404）。
    pub fn ensure_enabled(&self) -> Result<(), ServiceError> {
        if mode_reaches(&self.features, FEATURE_WEBAUTHN, "on") {
            Ok(())
        } else {
            Err(ServiceError::not_found(&crate::tr!(
                "error.webauthn.disabled"
            )))
        }
    }

    /// 守卫②：RP 信任锚就绪（`rp_id` / `origin` 未配置且无法推导 ⇒ 503）。
    fn ensure_ready(&self) -> Result<&ResolvedWebauthn, ServiceError> {
        self.resolved
            .as_ref()
            .ok_or_else(|| ServiceError::new(503, crate::tr!("error.webauthn.config_missing")))
    }

    fn passkey_config(&self, r: &ResolvedWebauthn, entry: &ResolvedWebauthnEntry) -> PasskeyConfig {
        PasskeyConfig {
            rp_id: entry.rp_id.clone(),
            rp_name: r.rp_name.clone(),
            origin: entry.origin.clone(),
            state_ttl: i64::try_from(r.state_ttl_secs).unwrap_or(300),
        }
    }

    /// 守卫③（自助面）：加载本人用户，不存在 ⇒ 404、已停用 ⇒ 403。
    async fn load_active_user(&self, user_id: i64) -> Result<SysUserModel, ServiceError> {
        let user = self
            .user_repo
            .find_active_by_user_id(user_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.user.not_found")))?;
        if user.status.as_deref() == Some("1") {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.webauthn.user_unavailable"
            )));
        }
        Ok(user)
    }

    /// 守卫③（登录面）：按用户名加载可用用户；任一不满足统一返回与密码登录失败同形的 401。
    async fn load_login_user(&self, username: &str) -> Result<SysUserModel, ServiceError> {
        let user = self
            .user_repo
            .find_active_by_user_name(username)
            .await?
            .ok_or_else(login_failed)?;
        if user.status.as_deref() == Some("1") {
            return Err(login_failed());
        }
        // 多租户闸门：与密码登录同口径（停用/超期/已删除 ⇒ 拒绝）
        if user.tenant_id != 0 {
            match self
                .tenant_service
                .resolve_login_state(user.tenant_id)
                .await
            {
                Ok(TenantLoginState::Active) | Ok(TenantLoginState::Grace) => {}
                Err(_) => return Err(login_failed()),
            }
        }
        Ok(user)
    }

    // ---------- 自助：注册 / 管理 ----------

    /// 开始注册：返回发送给 `navigator.credentials.create` 的 options（JSON）。
    ///
    /// `origin_header`：浏览器 `Origin` 请求头（b671 多信任入口时用于选择 `rp.id`；
    /// 缺省/未知 ⇒ 回落主入口，保持单入口兼容）。
    pub async fn register_start(
        &self,
        user_id: i64,
        origin_header: Option<&str>,
    ) -> Result<WebauthnCreationOptionsVo, ServiceError> {
        self.ensure_enabled()?;
        let resolved = self.ensure_ready()?.clone();
        let entry = select_entry_for_origin_header(&resolved, origin_header);
        let user = self.load_active_user(user_id).await?;
        let config = self.passkey_config(&resolved, entry);
        let display_name = if user.nick_name.trim().is_empty() {
            user.user_name.clone()
        } else {
            user.nick_name.clone()
        };
        let options: PublicKeyCredentialCreationOptions = start_registration(
            self,
            &user.user_id.to_string(),
            &user.user_name,
            &display_name,
            &config,
            now_ms(),
        )
        .await
        .map_err(map_passkey_error)?;
        Ok(options.into())
    }

    /// 完成注册：校验证明对象后落库（同凭据/同名重复注册 ⇒ 400）。
    pub async fn register_finish(
        &self,
        user_id: i64,
        dto: WebauthnRegisterFinishDto,
    ) -> Result<(), ServiceError> {
        self.ensure_enabled()?;
        let resolved = self.ensure_ready()?.clone();
        let user = self.load_active_user(user_id).await?;
        // b671：按 clientDataJSON.origin 匹配信任入口，再以该入口的 rp_id 校验 rpIdHash。
        // 未知 origin 回落主入口（库返回 OriginMismatch，统一 400，不泄露允许列表）。
        let entry = select_entry_for_client_data(&resolved, &dto.response.client_data_json);
        let config = self.passkey_config(&resolved, entry);
        // b274（W-2）：指纹在 move 进 lib 前提取（见 claim_assertion_consumed）。
        let digest = assertion_digest(
            &dto.id,
            &dto.response.client_data_json,
            &dto.response.attestation_object,
        );
        finish_registration(
            self,
            &user.user_id.to_string(),
            &config,
            dto.into_lib(),
            now_ms(),
        )
        .await
        .map_err(map_passkey_error)?;
        // 证明校验通过后抢"本断言包已消费"闸：并发双成功只有首个放行。
        // b350：败者幂等完成——create_passkey 已把"同 user + 同 credential_id + 同公钥"
        // 判为幂等成功（凭据由断言负载唯一决定），此处闸被胜者占用即胜者已完整建成，
        // 按成功返回，避免"客户端收到报错但凭据已建成"的错位。串行重放到不了这里
        // （lib 的 delete_state 已删会话状态，重放先撞 RegistrationSessionExpired）。
        if self.claim_assertion_consumed(&digest).await.is_err() {
            tracing::info!(
                user_id = user.user_id,
                "passkey 注册断言已被并发提交消费（幂等完成）"
            );
        }
        Ok(())
    }

    /// 列出本人全部凭据（并列 `tenant_id` 收窄，纵深防御；见仓储层注释）。
    pub async fn list_credentials(
        &self,
        user_id: i64,
        tenant_id: i64,
    ) -> Result<Vec<WebauthnCredentialVo>, ServiceError> {
        self.ensure_enabled()?;
        let rows = self.cred_repo.list_by_user(user_id, tenant_id).await?;
        Ok(rows.into_iter().map(WebauthnCredentialVo::from).collect())
    }

    /// 删除本人凭据（仅限本人：0 行受影响 ⇒ 404，等价"不存在"）。
    /// 删除本人凭据（仅限本人：0 行受影响 ⇒ 404，等价"不存在"）。
    ///
    /// `tenant_id`：`Some(tid)` 只在该租户内查/删（租户操作者），`None` 不限制
    /// （平台操作者）。**必须传**——`cred_id` 是全局主键，缺这个谓词会把
    /// 别的租户的行读出来写进审计快照（`tenant` 门禁 R1 当场抓到过，b461）。
    pub async fn delete_credential(
        &self,
        user_id: i64,
        cred_id: i64,
        tenant_id: Option<i64>,
    ) -> Result<(), ServiceError> {
        self.ensure_enabled()?;
        // b461：删除 passkey = **那台设备再也登不进来**（拒绝服务；也是"清理现场"的
        // 常见动作）。必须留痕，且快照要能答出"删掉的是哪一把"。
        // 先读 before 快照——删除之后再也查不到。
        let before = self
            .cred_repo
            .find_by_cred_id(cred_id, user_id, tenant_id)
            .await?
            .ok_or_else(|| {
                ServiceError::not_found(&crate::tr!("error.webauthn.credential_not_found"))
            })?;

        let db_owned = self.cred_repo.base().db().clone();
        let repo = self.cred_repo.clone();
        db_owned
            .transaction::<_, (), ServiceError>(|txn| {
                let repo = repo.clone();
                let before = before.clone();
                Box::pin(async move {
                    let affected = repo
                        .delete_owned_conn(txn, cred_id, user_id, tenant_id)
                        .await?;
                    if affected == 0 {
                        // 快照读到但删除时已不存在 ⇒ 并发删掉了，本次没做事，
                        // 按"不存在"返回且不留痕（避免描述"无动作"的记录）。
                        return Err(ServiceError::not_found(&crate::tr!(
                            "error.webauthn.credential_not_found"
                        )));
                    }
                    crate::service::sys_audit_change_service::audit_delete(
                        txn,
                        "sys_user_credential",
                        &before.cred_id.to_string(),
                        &before,
                        Some(before.user_id),
                        None,
                    )
                    .await?;
                    Ok(())
                })
            })
            .await
            .map_err(|e| match e {
                sea_orm::TransactionError::Transaction(se) => se,
                sea_orm::TransactionError::Connection(db_err) => {
                    tracing::error!("passkey 删除事务连接错误: {}", db_err);
                    ServiceError::internal(&crate::tr!("error.webauthn.credential_not_found"))
                        .with_source(db_err)
                }
            })?;
        Ok(())
    }

    // ---------- 公开：登录 ----------

    /// 开始登录：返回发送给 `navigator.credentials.get` 的 options（JSON），
    /// `allowCredentials` 限定为**该用户已绑定的凭据**。
    ///
    /// 反枚举：用户不存在 / 停用 / 租户停用 / 无凭据 ⇒ 统一 401（与密码登录失败同形）。
    ///
    /// `origin_header`：浏览器 `Origin` 请求头（b671 多信任入口时选择入口的 `rp.id`；
    /// 缺省/未知 ⇒ 回落主入口）。
    pub async fn login_start(
        &self,
        username: &str,
        origin_header: Option<&str>,
    ) -> Result<WebauthnRequestOptionsVo, ServiceError> {
        self.ensure_enabled()?;
        let resolved = self.ensure_ready()?.clone();
        let entry = select_entry_for_origin_header(&resolved, origin_header);
        let config = self.passkey_config(&resolved, entry);
        let user = self.load_login_user(username).await?;
        let credentials = self
            .cred_repo
            .list_by_user(user.user_id, user.tenant_id)
            .await?;
        if credentials.is_empty() {
            return Err(login_failed());
        }
        let mut options: PublicKeyCredentialRequestOptions = start_login(self, &config, now_ms())
            .await
            .map_err(map_login_finish_error)?;
        options.allow_credentials = Some(
            credentials
                .into_iter()
                .map(|c| CredentialDescriptor {
                    type_: "public-key".into(),
                    id: c.credential_id,
                    transports: None,
                })
                .collect(),
        );
        Ok(options.into())
    }

    /// 完成登录：校验断言并返回**已认证用户**（令牌签发由既有登录完成链路承担）。
    pub async fn login_finish(
        &self,
        username: &str,
        dto: WebauthnLoginFinishDto,
    ) -> Result<SysUserModel, ServiceError> {
        self.ensure_enabled()?;
        let resolved = self.ensure_ready()?.clone();
        let user = self.load_login_user(username).await?;
        // b671：按 clientDataJSON.origin 匹配信任入口，再以该入口的 rp_id 校验 rpIdHash。
        // 未知 origin 回落主入口（库返回 OriginMismatch，统一 401，不泄露允许列表）。
        let entry = select_entry_for_client_data(&resolved, &dto.response.client_data_json);
        let config = self.passkey_config(&resolved, entry);
        // b274（W-2）：指纹在 move 进 lib 前提取（见 claim_assertion_consumed）。
        let digest = assertion_digest(
            &dto.id,
            &dto.response.client_data_json,
            &dto.response.authenticator_data,
        );
        let user_id = finish_login(self, &config, dto.into_lib(), now_ms())
            .await
            .map_err(map_login_finish_error)?;
        // 防错配：断言所用的凭据必须属于本次请求的用户（否则拒绝，绝不放行为他人身份）
        if user_id != user.user_id.to_string() {
            return Err(login_failed());
        }
        // 断言校验通过后抢"本断言包已消费"闸：并发重放的双成功只有首个放行。
        self.claim_assertion_consumed(&digest).await?;
        Ok(user)
    }
}

/// `clientDataJSON` Base64url 长度上限（真实负载通常 < 300B；超过即视为异常输入，
/// 不解码以避免大请求体造成额外内存放大）。
const CLIENT_DATA_MAX_B64_LEN: usize = 16 * 1024;

/// 开始阶段（options 生成）按浏览器 `Origin` 头选择信任入口。
///
/// 规则：`Origin` 头存在且经 [`normalized_origin`](crate::common::url_check::normalized_origin)
/// 归一后命中 `bindings` ⇒ 用命中入口（多 rp_id 时 `rp.id` 随之变化）；缺省 / `null` /
/// 未知来源 ⇒ 主入口（存量单入口行为逐字节不变）。未知来源不会在这里报错——完成阶段
/// 仍会按 `clientDataJSON.origin` 严格匹配，错误来源最终由库返回 `OriginMismatch`。
fn select_entry_for_origin_header<'a>(
    resolved: &'a ResolvedWebauthn,
    origin_header: Option<&str>,
) -> &'a ResolvedWebauthnEntry {
    origin_header
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(crate::common::url_check::normalized_origin)
        .and_then(|origin| resolved.find_by_origin(&origin))
        .unwrap_or_else(|| resolved.primary())
}

/// 从 Base64url `clientDataJSON` 解出归一化 `origin`（失败/超长/非字符串 ⇒ `None`）。
///
/// 与 `passkey-server` 同口径使用无填充 Base64url 解码；不校验 challenge/type（那是库的
/// 职责），这里只做"选哪一个信任入口"的只读判定，不改变库的密码学校验。
pub(crate) fn client_data_origin(client_data_json_b64: &str) -> Option<String> {
    let trimmed = client_data_json_b64.trim();
    if trimmed.is_empty() || trimmed.len() > CLIENT_DATA_MAX_B64_LEN {
        return None;
    }
    let bytes = URL_SAFE_NO_PAD.decode(trimmed).ok()?;
    let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let origin = value.get("origin")?.as_str()?;
    crate::common::url_check::normalized_origin(origin.trim())
}

/// 完成阶段按 `clientDataJSON.origin` 选择信任入口；未知来源回落主入口
/// （库随即返回 `OriginMismatch`，统一 400/401，不向客户端泄露允许入口列表）。
fn select_entry_for_client_data<'a>(
    resolved: &'a ResolvedWebauthn,
    client_data_json_b64: &str,
) -> &'a ResolvedWebauthnEntry {
    client_data_origin(client_data_json_b64)
        .and_then(|origin| resolved.find_by_origin(&origin))
        .unwrap_or_else(|| resolved.primary())
}

// ==================== PasskeyStore 实现（SeaORM 落库 + 共享态存储临时态） ====================

#[async_trait]
impl PasskeyStore for WebauthnService {
    async fn create_passkey(
        &self,
        user_id: String,
        cred_id: &str,
        public_key: &str,
        name: &str,
        counter: i64,
        created_at: i64,
    ) -> PasskeyResult<()> {
        let uid: i64 = user_id
            .parse()
            .map_err(|_| PasskeyError::DatabaseError("invalid user id".into()))?;

        // 先解析用户（重复注册的 `tenant_id` 收窄与落库归属都需要它）
        let user = self
            .user_repo
            .base()
            .find_by_id(uid)
            .await
            .map_err(db_err)?
            .ok_or_else(|| PasskeyError::DatabaseError("user not found".into()))?;

        // b350：幂等完成判据。同 user + 同 credential_id + 同公钥 = 同一次注册的并发
        // 双提交（胜者已落库）——按成功返回，避免"客户端收到报错但凭据已建成"的
        // 错位（lib 的 delete_state 在落库之后执行，同窗败者必然走到这里）。跨用户
        // 或公钥不一致仍按重复注册拒绝（DUP_CREDENTIAL_MARKER）。
        let is_idempotent_same_registration =
            |found: &crate::entity::sys_user_credential::Model| -> bool {
                found.user_id == uid && found.public_key == public_key
            };
        if let Some(found) = self
            .cred_repo
            .find_by_credential_id(cred_id)
            .await
            .map_err(db_err)?
        {
            if is_idempotent_same_registration(&found) {
                tracing::info!(user_id = uid, "同断言并发注册的胜者已落库（幂等完成）");
                return Ok(());
            }
            return Err(PasskeyError::DatabaseError(DUP_CREDENTIAL_MARKER.into()));
        }
        if self
            .cred_repo
            .exists_name(uid, user.tenant_id, name)
            .await
            .map_err(db_err)?
        {
            return Err(PasskeyError::DatabaseError(DUP_NAME_MARKER.into()));
        }

        let am = CredentialActiveModel {
            cred_id: sea_orm::NotSet,
            user_id: Set(uid),
            tenant_id: Set(user.tenant_id),
            credential_id: Set(cred_id.to_string()),
            public_key: Set(public_key.to_string()),
            name: Set(name.to_string()),
            sign_count: Set(counter),
            last_used_at: Set(None),
            create_time: Set(Some(ms_to_naive(created_at))),
            del_flag: Set(Some("0".to_string())),
        };
        // b461：passkey 注册 = **多一台设备能免密登录**。若攻击者能注册自己的认证器，
        // 等于给自己开了一个绕过密码的入口（且改密码也不影响它）⇒ 必须留痕。
        //
        // 事务形态说明：本方法是 `webauthn-rs` 的 `PasskeyStore` trait 实现，
        // 返回 `PasskeyResult`（不能在其内部构造 `ServiceError` 事务），所以这里用
        // 「`*_conn` + `DbErr` 事务」——审计与 insert 同提交/同回滚，
        // 事务错误按 `PasskeyError::DatabaseError` 传播（与原 insert 失败同一条出口）。
        let db_owned = self.cred_repo.base().db().clone();
        let repo = self.cred_repo.clone();
        let am_for_tx = am.clone();
        let audit_user = uid;
        let insert_result = db_owned
            .transaction::<_, crate::entity::sys_user_credential::Model, sea_orm::DbErr>(|txn| {
                let repo = repo.clone();
                let am = am_for_tx.clone();
                Box::pin(async move {
                    let saved = repo.insert_conn(txn, am).await?;
                    crate::service::sys_audit_change_service::audit_insert(
                        txn,
                        "sys_user_credential",
                        &saved.cred_id.to_string(),
                        &saved,
                        Some(audit_user),
                        None,
                    )
                    .await?;
                    Ok(saved)
                })
            })
            .await
            .map_err(|e| match e {
                sea_orm::TransactionError::Transaction(db_err) => db_err,
                sea_orm::TransactionError::Connection(db_err) => {
                    tracing::error!("passkey 注册事务连接错误: {}", db_err);
                    db_err
                }
            });
        if let Err(insert_err) = insert_result {
            // find-then-insert 与唯一索引兜底之间存在毫秒级窗口：并发胜者刚插入时本方
            // 插入撞唯一索引 ⇒ 复核后按幂等完成返回；其余错误原样传播。
            match self.cred_repo.find_by_credential_id(cred_id).await {
                Ok(Some(found)) if is_idempotent_same_registration(&found) => {
                    tracing::info!(user_id = uid, "唯一索引拦截的并发同注册（幂等完成）");
                }
                _ => return Err(db_err(insert_err)),
            }
        }
        Ok(())
    }

    async fn get_passkey(&self, cred_id: &str) -> PasskeyResult<Option<StoredPasskey>> {
        let found = self
            .cred_repo
            .find_by_credential_id(cred_id)
            .await
            .map_err(db_err)?;
        Ok(found.map(|m| StoredPasskey {
            user_id: m.user_id.to_string(),
            cred_id: m.credential_id.clone(),
            public_key: m.public_key.clone(),
            name: m.name.clone(),
            created_at: naive_to_ms(m.create_time).unwrap_or(0),
            last_used_at: naive_to_ms(m.last_used_at)
                .or_else(|| naive_to_ms(m.create_time))
                .unwrap_or(0),
            counter: m.sign_count,
        }))
    }

    async fn list_passkeys(&self, user_id: String) -> PasskeyResult<Vec<StoredPasskey>> {
        let uid: i64 = user_id
            .parse()
            .map_err(|_| PasskeyError::DatabaseError("invalid user id".into()))?;
        // 解析归属用户的租户，用于 `tenant_id` 收窄（纵深防御）
        let user = self
            .user_repo
            .base()
            .find_by_id(uid)
            .await
            .map_err(db_err)?
            .ok_or_else(|| PasskeyError::DatabaseError("user not found".into()))?;
        let rows = self
            .cred_repo
            .list_by_user(uid, user.tenant_id)
            .await
            .map_err(db_err)?;
        Ok(rows
            .into_iter()
            .map(|m| StoredPasskey {
                user_id: m.user_id.to_string(),
                cred_id: m.credential_id.clone(),
                public_key: m.public_key.clone(),
                name: m.name.clone(),
                created_at: naive_to_ms(m.create_time).unwrap_or(0),
                last_used_at: naive_to_ms(m.last_used_at)
                    .or_else(|| naive_to_ms(m.create_time))
                    .unwrap_or(0),
                counter: m.sign_count,
            })
            .collect())
    }

    async fn delete_passkey(&self, user_id: String, cred_id: &str) -> PasskeyResult<()> {
        let uid: i64 = user_id
            .parse()
            .map_err(|_| PasskeyError::DatabaseError("invalid user id".into()))?;
        let affected = self
            .cred_repo
            .delete_by_credential_id(uid, cred_id)
            .await
            .map_err(db_err)?;
        if affected == 0 {
            return Err(PasskeyError::PasskeyNotFound);
        }
        Ok(())
    }

    async fn update_passkey_counter(
        &self,
        cred_id: &str,
        new_counter: i64,
        last_used_at: i64,
    ) -> PasskeyResult<()> {
        self.cred_repo
            .update_counter(cred_id, new_counter, ms_to_naive(last_used_at))
            .await
            .map_err(db_err)
    }

    async fn update_passkey_name(&self, cred_id: &str, new_name: &str) -> PasskeyResult<()> {
        self.cred_repo
            .update_name(cred_id, new_name)
            .await
            .map_err(db_err)
    }

    async fn save_state(&self, id: &str, state_json: &str, expires_at: i64) -> PasskeyResult<()> {
        let now = now_ms();
        let ttl_ms = expires_at - now;
        if ttl_ms <= 0 {
            // 已过期：无需落库（get_state 将返回 None ⇒ 会话过期）
            return Ok(());
        }
        let ttl_secs = ((ttl_ms + 999) / 1000).max(1) as u64;
        let state = PasskeyState {
            id: id.to_string(),
            state_json: state_json.to_string(),
            expires_at,
        };
        let payload = serde_json::to_string(&state)
            .map_err(|e| PasskeyError::InternalError(format!("state serialize failed: {e}")))?;
        let key = format!("{STATE_KEY_PREFIX}{id}");
        self.store
            .set_ex(&key, &payload, ttl_secs)
            .await
            .map_err(|e| PasskeyError::DatabaseError(format!("shared store setex failed: {e}")))
    }

    async fn get_state(&self, id: &str) -> PasskeyResult<Option<PasskeyState>> {
        let key = format!("{STATE_KEY_PREFIX}{id}");
        let raw =
            self.store.get(&key).await.map_err(|e| {
                PasskeyError::DatabaseError(format!("shared store get failed: {e}"))
            })?;
        let Some(raw) = raw else {
            return Ok(None);
        };
        let state: PasskeyState = serde_json::from_str(&raw)
            .map_err(|e| PasskeyError::InternalError(format!("state parse failed: {e}")))?;
        if state.expires_at <= now_ms() {
            // 过期 state 的删除是 best-effort（键本身还有 TTL 兜底），但失败必须留痕：
            // 静默 `.ok()` 会让"存储侧一直删不掉"永远不可见（b97）。
            if let Err(e) = self.delete_state(id).await {
                tracing::warn!(error = %e, "WebAuthn 过期 state 清理失败（键将按 TTL 自然过期）");
            }
            return Ok(None);
        }
        Ok(Some(state))
    }

    async fn delete_state(&self, id: &str) -> PasskeyResult<()> {
        let key = format!("{STATE_KEY_PREFIX}{id}");
        self.store
            .del(std::slice::from_ref(&key))
            .await
            // del 返回删除条数（u64），本方法只关心成功与否 → 丢弃返回值（原 DEL 语义：键可能已过期，不存在不算失败）
            .map(|_| ())
            .map_err(|e| PasskeyError::DatabaseError(format!("shared store del failed: {e}")))
    }
}

// ==================== 工具 ====================

/// 断言包消费闸键前缀（b274 W-2：finish 成功后的"本断言包已消费"原子占用票）
const ASSERTION_CONSUMED_PREFIX: &str = "webauthn:assertion-consumed:";
/// 闸票 TTL：只需覆盖"同一断言包并发/快速重投"窗口（state 本身另有分钟级 TTL 兜底）
const ASSERTION_CONSUMED_TTL: u64 = 60;

/// 断言包指纹：`id || client_data_json || authenticator/attestation_data` 的 SHA-256。
///
/// 三段都是 base64url 的确定性字符串 ⇒ 同一断言包重投必得同指纹，正常重试
/// （新 challenge ⇒ 新 client_data）必得不同指纹——与 lib 内部 state_id 派生规则解耦。
fn assertion_digest(id: &str, client_data_json: &str, auth_data: &str) -> String {
    crate::utils::crypto::token_hash(&format!("{id}{client_data_json}{auth_data}"))
}

/// 与密码登录失败**同形**的通用错误（防用户名枚举；码与文案完全一致）。
fn login_failed() -> ServiceError {
    ServiceError::unauthorized(&crate::tr!("error.auth.login_failed"))
}

impl WebauthnService {
    /// b274（W-2）：断言包消费闸。
    ///
    /// 背景与缺口：`passkey-server` 0.1.4 的 finish 流程是 `get_state`（普通 GET）→
    /// 校验 → 末尾 `delete_state`（普通 DEL）——校验到删除之间存在窗口，同一断言包
    /// 并发重投可双双通过校验（登录 ⇒ 双会话；注册有凭据唯一索引兜底）。
    ///
    /// 修法：在**校验通过之后**（本仓的两个 finish 入口）对本断言包指纹做
    /// `SETNX+EX` 占用——首个成功的 finish 拿到闸继续签发；并发重放的第二次
    /// finish 即便也通过了 lib 校验，也会在闸上被拒。占用票失败重试不受影响
    /// （失败请求不设闸，重新发起必然是新 challenge 新指纹）。
    ///
    /// 存储故障 fail-closed：闸操作失败一律拒绝（宁可让用户重试一次，不可放过重放）。
    async fn claim_assertion_consumed(&self, digest: &str) -> Result<(), ServiceError> {
        let key = format!("{ASSERTION_CONSUMED_PREFIX}{digest}");
        let acquired = self
            .store
            .set_nx_ex(&key, "1", ASSERTION_CONSUMED_TTL)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "WebAuthn 断言消费闸存储异常（fail-closed）");
                ServiceError::internal(&crate::tr!("error.webauthn.session_expired"))
            })?;
        if !acquired {
            tracing::warn!("WebAuthn 断言包重放被消费闸拦截（同一断言的第二次成功 finish）");
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.webauthn.session_expired"
            )));
        }
        Ok(())
    }
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn ms_to_naive(ms: i64) -> NaiveDateTime {
    DateTime::<Utc>::from_timestamp_millis(ms)
        .map(|dt| dt.naive_utc())
        .unwrap_or_else(crate::common::datetime::now_naive)
}

fn naive_to_ms(dt: Option<NaiveDateTime>) -> Option<i64> {
    dt.map(|d| d.and_utc().timestamp_millis())
}

fn fmt_dt(dt: NaiveDateTime) -> String {
    // b352：库值 UTC naive（now_naive 单源），VO 展示串走本地墙钟单源换算。
    crate::common::datetime::format_utc_naive_local(dt)
}

fn db_err(e: sea_orm::DbErr) -> PasskeyError {
    PasskeyError::DatabaseError(e.to_string())
}

/// 注册 / 自助面错误映射：校验类 ⇒ 400；重复注册 ⇒ 400（区分原因）；内部 ⇒ 500；未找到 ⇒ 404。
fn map_passkey_error(e: PasskeyError) -> ServiceError {
    match &e {
        PasskeyError::DatabaseError(msg) if msg.contains(DUP_CREDENTIAL_MARKER) => {
            ServiceError::bad_request(&crate::tr!("error.webauthn.duplicate_credential"))
        }
        PasskeyError::DatabaseError(msg) if msg.contains(DUP_NAME_MARKER) => {
            ServiceError::bad_request(&crate::tr!("error.webauthn.duplicate_name"))
        }
        PasskeyError::RegistrationSessionExpired | PasskeyError::LoginSessionExpired => {
            ServiceError::bad_request(&crate::tr!("error.webauthn.session_expired"))
        }
        PasskeyError::PasskeyNotFound => {
            ServiceError::not_found(&crate::tr!("error.webauthn.credential_not_found"))
        }
        // 来源失配（WebAuthn 信任锚不一致）——**可运维诊断的关键分支**：
        // 浏览器 clientDataJSON.origin 与配置 origin 不符即到此（典型成因：E2E 由后端在
        // :8080 同源托管 SPA，而 [webauthn].origin 从 cors_origins 推导成了 Vite dev 源
        // :5173）。响应仍统一为 400「响应无效」（不向客户端泄露信任锚），但**服务端必须留痕**
        // 期望/实到来源 + 处置指引，否则运维只能看到无语境的 400（历史误判为"算法缺陷"即此因）。
        PasskeyError::OriginMismatch { expected, got } => {
            tracing::warn!(
                expected = %expected,
                got = %got,
                "WebAuthn 来源失配：页面服务源不在 [webauthn].origin 或 [[webauthn.bindings]] 允许列表内 —— \
                 请核对 [webauthn].origin / WEBAUTHN_ORIGIN 或 bindings / WEBAUTHN_BINDINGS 与前端页面真实来源"
            );
            ServiceError::bad_request(&crate::tr!("error.webauthn.invalid_response"))
        }
        PasskeyError::DatabaseError(_) | PasskeyError::InternalError(_) => {
            tracing::error!(error = %e, "WebAuthn 内部错误");
            ServiceError::internal(&crate::tr!("error.webauthn.internal"))
        }
        // 其余校验类失败（挑战失配 / rp_id 哈希 / 签名 / 操作类型…）统一 400；
        // 留一条 DEBUG 级上下文便于本地排障（响应不泄露细节）。
        other => {
            tracing::debug!(error = %other, "WebAuthn 响应校验失败（返回统一 400）");
            ServiceError::bad_request(&crate::tr!("error.webauthn.invalid_response"))
        }
    }
}

/// 登录面错误映射：校验类 ⇒ 401（与密码登录失败同形，防枚举）；内部 ⇒ 500。
fn map_login_finish_error(e: PasskeyError) -> ServiceError {
    match e {
        PasskeyError::DatabaseError(msg) => {
            tracing::error!(error = %msg, "WebAuthn 登录内部错误（数据库）");
            ServiceError::internal(&crate::tr!("error.webauthn.internal"))
        }
        PasskeyError::InternalError(msg) => {
            tracing::error!(error = %msg, "WebAuthn 登录内部错误");
            ServiceError::internal(&crate::tr!("error.webauthn.internal"))
        }
        _ => login_failed(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `map_passkey_error` 契约锁（可证伪）——重点是**来源失配**这一最易误判的分支。
    ///
    /// 背景：E2E 由后端在 :8080 同源托管 SPA，而 `[webauthn].origin` 若从 `cors_origins`
    /// 推导成了 Vite dev 源（:5173），浏览器 clientDataJSON.origin（:8080）与配置不符 ⇒
    /// 库返回 `OriginMismatch`。历史因该分支落入 `_` 兜底且**无日志**，被误判为
    /// "算法缺陷（缺 RS256）"。本测试钉死：来源失配 ⇒ 统一 400（不泄露信任锚），
    /// 且不会被误判为 500/401。
    #[test]
    fn origin_mismatch_maps_to_uniform_400() {
        let e = map_passkey_error(PasskeyError::OriginMismatch {
            expected: "http://localhost:5173".to_string(),
            got: "http://localhost:8080".to_string(),
        });
        assert_eq!(e.code, 400, "来源失配应返回统一 400（不泄露信任锚）");
    }

    /// 其余校验类失败（挑战失配 / rp_id 哈希 / 签名 / 操作类型）同样统一 400。
    /// b675：镜像 VO 的序列化输出必须与 passkey-server 协议类型逐字节一致。
    ///
    /// 前端 `navigator.credentials.create/get` 直接消费该 JSON；若本地 VO 的
    /// `camelCase`/`type` 重命名或 `skip_serializing_if` 漏掉字段，OpenAPI 看起来
    /// 正常但真实 WebAuthn 流程会断裂。这里用含可选字段的全量样本做值等价断言。
    #[test]
    fn webauthn_options_vo_mirror_passkey_server_json() {
        use passkey_server::types::{
            AuthenticatorSelection, PubKeyCredParam, RpEntity, UserEntity,
        };

        let creation = PublicKeyCredentialCreationOptions {
            rp: RpEntity {
                name: "Stepby".to_string(),
                id: "example.com".to_string(),
            },
            user: UserEntity {
                id: "42".to_string(),
                name: "alice".to_string(),
                display_name: "Alice".to_string(),
            },
            challenge: "challenge-b64".to_string(),
            pub_key_cred_params: vec![PubKeyCredParam {
                type_: "public-key".to_string(),
                alg: -7,
            }],
            timeout: Some(60_000),
            exclude_credentials: Some(vec![CredentialDescriptor {
                type_: "public-key".to_string(),
                id: "cred-1".to_string(),
                transports: Some(vec!["internal".to_string()]),
            }]),
            authenticator_selection: Some(AuthenticatorSelection {
                authenticator_attachment: Some("platform".to_string()),
                require_resident_key: Some(true),
                resident_key: Some("required".to_string()),
                user_verification: Some("preferred".to_string()),
            }),
            attestation: Some("none".to_string()),
        };
        let creation_mirror = WebauthnCreationOptionsVo::from(creation.clone());
        assert_eq!(
            serde_json::to_value(&creation_mirror).expect("镜像注册选项应可序列化"),
            serde_json::to_value(&creation).expect("协议注册选项应可序列化"),
            "注册选项镜像 VO 的 JSON 必须与 passkey-server 逐字段一致"
        );

        let request = PublicKeyCredentialRequestOptions {
            challenge: "challenge-b64".to_string(),
            timeout: Some(60_000),
            rp_id: "example.com".to_string(),
            allow_credentials: Some(vec![CredentialDescriptor {
                type_: "public-key".to_string(),
                id: "cred-1".to_string(),
                transports: None,
            }]),
            user_verification: Some("preferred".to_string()),
        };
        let request_mirror = WebauthnRequestOptionsVo::from(request.clone());
        assert_eq!(
            serde_json::to_value(&request_mirror).expect("镜像登录选项应可序列化"),
            serde_json::to_value(&request).expect("协议登录选项应可序列化"),
            "登录选项镜像 VO 的 JSON 必须与 passkey-server 逐字段一致"
        );
    }

    #[test]
    fn other_validation_failures_map_to_400() {
        for e in [
            PasskeyError::InvalidChallenge,
            PasskeyError::RpIdHashMismatch,
            PasskeyError::InvalidOperationType,
            PasskeyError::InvalidSignature("bad".to_string()),
            PasskeyError::UserPresentFlagNotSet,
        ] {
            assert_eq!(map_passkey_error(e).code, 400);
        }
    }

    /// 会话过期 ⇒ 400；凭据不存在 ⇒ 404；内部错误 ⇒ 500（错误分级不回归）。
    #[test]
    fn error_grading_is_stable() {
        assert_eq!(
            map_passkey_error(PasskeyError::RegistrationSessionExpired).code,
            400
        );
        assert_eq!(
            map_passkey_error(PasskeyError::LoginSessionExpired).code,
            400
        );
        assert_eq!(map_passkey_error(PasskeyError::PasskeyNotFound).code, 404);
        assert_eq!(
            map_passkey_error(PasskeyError::InternalError("x".to_string())).code,
            500
        );
    }

    /// b350 形状锁：register_finish 的并发败者必须幂等完成，而不是"报错但凭据已建成"。
    ///
    /// 立案：并发同断言双注册，胜者完整落库并消费闸；败者要么撞 create_passkey 的
    /// 重复预检/唯一索引、要么撞消费闸——两条路都必须按幂等成功返回（凭据由断言负载
    /// 唯一决定）。变异实证：把两处幂等处理改回 `?` 直传 ⇒ 本锁红。
    #[test]
    fn register_finish_treats_concurrent_loser_as_idempotent_success() {
        let src = include_str!("webauthn_service.rs");
        let start = src
            .find("pub async fn register_finish(")
            .expect("register_finish 必须存在");
        let end = src[start..]
            .find("/// 列出本人全部凭据")
            .expect("register_finish 的边界必须存在")
            + start;
        let body = &src[start..end];
        let claim = body
            .find("claim_assertion_consumed")
            .expect("必须保留消费闸调用");
        let idem = body
            .find(".is_err()")
            .expect("闸失败必须走幂等完成分支（不得 `?` 直传）");
        assert!(
            claim < idem,
            "消费闸失败必须是幂等完成（is_err 分支），不得让败者收到报错但凭据已建成"
        );
        // create_passkey 的幂等判据：同 user + 同 credential_id + 同公钥
        let cp_start = src
            .find("async fn create_passkey(")
            .expect("create_passkey 必须存在");
        let cp_body = &src[cp_start..];
        assert!(
            cp_body.contains("is_idempotent_same_registration"),
            "create_passkey 必须有幂等判据（同 user + 同 credential_id + 同公钥）"
        );
        assert!(
            cp_body.contains("唯一索引拦截的并发同注册"),
            "唯一索引冲突路径必须复核后幂等完成"
        );
    }

    /// b461 形状锁：passkey **凭据增删**必须留审计痕迹，且同事务。
    ///
    /// 立的案（真机取证）：`sys_user_credential` 存 WebAuthn 凭据（passkey），
    /// `public_key` + `credential_id` 就是"这台设备能登录这个账号"的凭据。
    /// 而这张表**零 audit_**：
    ///
    /// - **新增一行** ⇒ 多一台设备能免密登录。若攻击者能注册自己的认证器，
    ///   等于给自己开了一个**绕过密码的入口**（且改密码也不影响它）；
    /// - **删除一行** ⇒ 那台设备登不进来（拒绝服务；也是"清理现场"的常见动作）。
    ///
    /// 两条都改变"谁能登录"，按 AGENTS 第 21 条必须留痕。
    #[test]
    fn passkey_create_and_delete_audit_inside_their_transactions() {
        let raw = include_str!("webauthn_service.rs");
        let prod = match raw.find("\n#[cfg(test)]\nmod tests {") {
            Some(i) => &raw[..i],
            None => raw,
        };

        // 只看"凭据增删"，不含 update_counter（那是认证记账，属数据面）
        const WRITE_METHODS: &[&str] = &["create_passkey", "delete_credential"];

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

            if !body.contains("audit_insert(") && !body.contains("audit_delete(") {
                missing.push(format!(
                    "{name}: passkey 凭据增删没有调用 audit_*（登录要素变更无人归因）"
                ));
                continue;
            }
            let Some(tx_at) = body.find("transaction::<") else {
                missing.push(format!(
                    "{name}: 有审计但**不在事务内**（audit 失败时凭据变更已提交）"
                ));
                continue;
            };
            let audit_at = ["audit_insert(", "audit_delete("]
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
            checked >= 2,
            "采集面塌陷：只扫到 {checked} 个凭据写方法（本项目实有 2 个）——不是「全部合规」"
        );
        assert!(
            missing.is_empty(),
            "passkey 凭据增删必须同事务留痕：\n{}",
            missing.join("\n")
        );
    }

    /// b461 反向断言：`update_counter` **不得**加审计。
    ///
    /// 它是每次成功认证都会写的记账（sign_count / last_used_at），
    /// 按 AGENTS 第 21 条「这一行被改掉之后谁的能力变了」——**没人能力变**。
    /// 给它加审计的后果是审计面被登录流水刷满，真实信号被淹没。
    /// 这条锁住"将来有人心安理得地顺手加上"。
    #[test]
    fn auth_counter_updates_must_not_be_audited() {
        let raw = include_str!("../repository/sys_user_credential.rs");
        let at = raw
            .find("pub async fn update_counter(")
            .expect("update_counter 必须存在于仓储层");
        let end = raw[at..].find("\n    }").unwrap_or(raw.len() - at) + at;
        let body = &raw[at..end];
        assert!(
            !body.contains("audit_"),
            "update_counter 是认证记账（数据面），不得写审计——\n             每次登录都会写，加了就等于用登录流水淹没真实变更信号。\n             见 AGENTS 第 21 条：判定问法是「这一行被改掉之后谁的能力变了」。"
        );
    }

    /// b671：两份入口（同 rp_id 多 origin + 独立 rp_id），用于入口选择单测。
    fn multi_entry_resolved() -> ResolvedWebauthn {
        ResolvedWebauthn {
            rp_name: "Stepby".into(),
            state_ttl_secs: 300,
            entries: vec![
                ResolvedWebauthnEntry {
                    rp_id: "localhost".into(),
                    origin: "http://localhost:5173".into(),
                },
                ResolvedWebauthnEntry {
                    rp_id: "127.0.0.1".into(),
                    origin: "http://127.0.0.1:8080".into(),
                },
            ],
        }
    }

    fn b64_json(value: serde_json::Value) -> String {
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&value).expect("JSON 编码失败"))
    }

    /// b671：开始阶段按 `Origin` 头命中入口；缺省 / 归一化后命中 / 未知 / `null` 的行为。
    #[test]
    fn origin_header_selects_matching_entry_and_falls_back_to_primary() {
        let resolved = multi_entry_resolved();
        assert_eq!(
            select_entry_for_origin_header(&resolved, Some("http://127.0.0.1:8080")).rp_id,
            "127.0.0.1"
        );
        assert_eq!(
            select_entry_for_origin_header(&resolved, Some("HTTP://127.0.0.1:8080")).rp_id,
            "127.0.0.1",
            "Origin 头应经归一化后匹配"
        );
        assert_eq!(
            select_entry_for_origin_header(&resolved, Some("http://localhost:5173/")).rp_id,
            "localhost",
            "带尾斜杠的 Origin 应归一化后命中主入口"
        );
        for fallback in [
            None,
            Some(""),
            Some("   "),
            Some("null"),
            Some("https://evil.example"),
        ] {
            assert_eq!(
                select_entry_for_origin_header(&resolved, fallback).rp_id,
                "localhost",
                "未知/缺失 Origin 必须回落主入口: {fallback:?}"
            );
        }
    }

    /// b671：clientDataJSON.origin 提取的严格性（大小上限 / 非法编码 / 非法 origin 均 None）。
    #[test]
    fn client_data_origin_is_extracted_strictly() {
        let ok = b64_json(serde_json::json!({
            "type": "webauthn.get",
            "challenge": "x",
            "origin": "http://127.0.0.1:8080"
        }));
        assert_eq!(
            client_data_origin(&ok).as_deref(),
            Some("http://127.0.0.1:8080")
        );
        let upper = b64_json(serde_json::json!({
            "origin": "HTTP://LOCALHOST:5173"
        }));
        assert_eq!(
            client_data_origin(&upper).as_deref(),
            Some("http://localhost:5173")
        );

        assert!(client_data_origin("not-base64!!!").is_none());
        assert!(client_data_origin(&URL_SAFE_NO_PAD.encode(b"not-json")).is_none());
        assert!(
            client_data_origin(&b64_json(serde_json::json!({"type": "webauthn.get"}))).is_none(),
            "缺少 origin 必须 None"
        );
        assert!(
            client_data_origin(&b64_json(serde_json::json!({
                "origin": "https://example.com/path"
            })))
            .is_none(),
            "带路径的 origin 不是合法浏览器 origin"
        );
        assert!(
            client_data_origin(&"A".repeat(CLIENT_DATA_MAX_B64_LEN + 1)).is_none(),
            "超长 clientDataJSON 不得解码"
        );
    }

    /// b671：完成阶段按 clientDataJSON.origin 选入口（含 rp_id 成对）；未知/坏包回落主入口
    /// （由库返回 OriginMismatch / 校验失败，不在此处放宽）。
    #[test]
    fn client_data_selection_uses_origin_bound_entry_and_falls_back() {
        let resolved = multi_entry_resolved();
        let second = b64_json(serde_json::json!({
            "type": "webauthn.get",
            "challenge": "c",
            "origin": "http://127.0.0.1:8080"
        }));
        assert_eq!(
            select_entry_for_client_data(&resolved, &second).rp_id,
            "127.0.0.1",
            "命中的 origin 必须选用其成对 rp_id"
        );

        let unknown = b64_json(serde_json::json!({
            "type": "webauthn.get",
            "challenge": "c",
            "origin": "https://evil.example"
        }));
        assert_eq!(
            select_entry_for_client_data(&resolved, &unknown).rp_id,
            "localhost",
            "未知 origin 回落主入口（随后由库判 OriginMismatch）"
        );
        assert_eq!(
            select_entry_for_client_data(&resolved, "garbage").rp_id,
            "localhost",
            "无法解析的 clientDataJSON 回落主入口（随后由库判无效响应）"
        );
    }
}
