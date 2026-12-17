//! 个人访问令牌（PAT）模块 Service 层
//!
//! 职责：
//! - 签发令牌：生成 `ybt_` 前缀随机明文（仅此接口返回一次），落库存 SHA-256 摘要 + 展示前缀；
//! - 鉴权查库：`verify_token` 按摘要命中且 status='0' 且未过期时返回属主身份 + scopes；
//! - 自助/管理列表与吊销：出参统一走脱敏 `PatVo`，绝不返回 token_hash；
//! - scope 选项：`scope_options` 返回当前用户可授予的权限标识（来自 menu_service 权限集）。
//!
//! 安全红线：
//! - 明文不落库；
//! - 吊销即时生效（每请求查库，无缓存）；
//! - `scope_allows` 为鉴权作用域匹配的单一实现，供 permission 中间件复用。
//!
//! 分层约束：不依赖 axum/tower；错误用 ServiceError。

use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter, TransactionTrait};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use ts_rs::TS;
use utoipa::ToSchema;

use crate::common::datetime;
use crate::common::error::ServiceError;
use crate::config::PatConfig;
use crate::entity::sys_pat::Model as PatModel;
use crate::repository::sys_pat::SysPatRepository;
use crate::service::SysMenuService;
use crate::shared_store::SharedStore;

/// 签发闸的租约时长（秒）。签发路径最坏是几次 DB 往返，30s 远超正常耗时；
/// 这个数只用于「持锁进程崩溃」时止损，不是互斥窗口的长度依据（正常路径靠显式释放）。
const PAT_CREATE_LOCK_TTL_SECS: u64 = 30;

/// 令牌出参 VO（脱敏：不含 token_hash）
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, TS)]
#[serde(rename_all = "camelCase")]
#[ts(export, export_to = "SysPat.ts", rename_all = "camelCase")]
#[schema(as = SysPat)]
pub struct PatVo {
    pub pat_id: String,
    pub user_id: i64,
    /// 属主用户名（管理员列表展示；自助列表可空）
    #[serde(default)]
    pub user_name: String,
    pub name: String,
    pub token_prefix: String,
    pub scopes: Vec<String>,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub create_time: Option<String>,
    /// 是否已开通开放 API AK/SK 凭据（access_key 与 secret_key 均非空；
    /// 前端轮换/吊销按钮恒常显——后端操作幂等，本字段供后续优化展示态）
    #[serde(default)]
    pub has_ak: bool,
}

/// 新建令牌请求 DTO
#[derive(Debug, Clone, Deserialize, ToSchema, TS)]
#[serde(rename_all = "camelCase")]
#[ts(export, export_to = "PatCreateDto.ts", rename_all = "camelCase")]
#[schema(as = PatCreateDto)]
pub struct CreatePatDto {
    pub name: String,
    pub scopes: Vec<String>,
    /// 有效期（天）：省略 → 使用配置默认；0 → 永不过期；正数 → 按天（受上限裁剪）
    #[serde(default)]
    #[ts(optional)]
    pub expire_days: Option<i64>,
    /// 是否同时开通开放 API 的 AK/SK 凭据（true → 生成 access_key/secret_key；
    /// SK 明文仅创建响应返回一次，落库为信封密文）
    #[serde(default)]
    #[ts(optional)]
    pub with_ak: Option<bool>,
}

/// 新建令牌结果：明文 `token` 仅此一次返回
#[derive(Debug, Clone, Serialize, ToSchema, TS)]
#[serde(rename_all = "camelCase")]
#[ts(export, export_to = "PatCreateResult.ts", rename_all = "camelCase")]
#[schema(as = PatCreateResult)]
pub struct CreatePatResult {
    pub token: String,
    pub pat: PatVo,
    /// 开放 API access_key（"ak" + 24 位 hex；开通 AK 时返回）
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub access_key: Option<String>,
    /// 开放 API secret_key 明文（仅创建/轮换响应返回一次，绝不落库）
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub secret_key: Option<String>,
}

/// 轮换 AK/SK 结果：新 SK 明文仅此一次返回
#[derive(Debug, Clone, Serialize, ToSchema, TS)]
#[serde(rename_all = "camelCase")]
#[ts(export, export_to = "PatRotateAkResult.ts", rename_all = "camelCase")]
#[schema(as = PatRotateAkResult)]
pub struct RotateAkResult {
    pub access_key: String,
    pub secret_key: String,
}

/// 鉴权命中的令牌信息（供 auth 中间件合成 Claims）
#[derive(Debug, Clone)]
pub struct VerifiedPat {
    pub pat_id: String,
    pub user_id: i64,
    pub username: String,
    pub scopes: Vec<String>,
    /// Phase 3：令牌归属租户（随 token 行带出，供鉴权中间件合成 claims.tid 与
    /// 租户生命周期闸门判定；PAT 属用户级凭据，租户随用户）
    pub tenant_id: i64,
}

/// AK/SK 验签查库命中的凭据信息（供 ak_sign 中间件注入请求扩展）
#[derive(Debug, Clone)]
pub struct VerifiedAk {
    pub pat_id: String,
    pub user_id: i64,
    pub tenant_id: i64,
    pub access_key: String,
    /// 解密后的 SK 明文（仅进程内用于 HMAC 验签，绝不落日志/响应）
    pub secret_plain: String,
    /// PAT 名称（/open/v1/profile 展示用）
    pub pat_name: String,
    pub username: String,
    pub expires_at: Option<chrono::NaiveDateTime>,
}

/// AK 查库结果（区分失败原因，供中间件映射不同 401 i18n key；
/// 不区分"不存在"与"SK 损坏"等细节，避免存在性探测）
#[derive(Debug, Clone)]
pub enum AkLookup {
    /// 命中且有效（PAT 有效 + 属主存活 + SK 可解密）
    Valid(VerifiedAk),
    /// AK 不存在（含 revoke-ak 已清空的）
    NotFound,
    /// AK 所属 PAT 已吊销（status='1'）
    Revoked,
    /// AK 所属 PAT 已过期
    Expired,
    /// 属主账号已删除/停用（口径对齐 verify_token 的属主校验）
    OwnerDisabled,
}

/// 开放 API /open/v1/profile 出参
#[derive(Debug, Clone, Serialize, ToSchema, TS)]
#[serde(rename_all = "camelCase")]
#[ts(export, export_to = "OpenProfileVo.ts", rename_all = "camelCase")]
#[schema(as = OpenProfileVo)]
pub struct OpenProfileVo {
    /// PAT 名称
    pub pat_name: String,
    /// 属主用户名
    pub username: String,
    /// 归属租户 ID
    pub tenant_id: i64,
    /// PAT 过期时间（None = 永不过期）
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub expires_at: Option<String>,
}

/// 个人访问令牌 Service
#[derive(Clone)]
pub struct SysPatService {
    pat_repo: SysPatRepository,
    menu_service: SysMenuService,
    /// 签发闸的共享态（见 `create` 的注释：配额判断与插入必须互斥）。
    store: Arc<dyn SharedStore>,
}

impl SysPatService {
    pub fn new(
        db: DatabaseConnection,
        menu_service: SysMenuService,
        store: Arc<dyn SharedStore>,
    ) -> Self {
        Self {
            pat_repo: SysPatRepository::new(db),
            menu_service,
            store,
        }
    }

    /// 签发令牌，返回一次性明文 + 脱敏视图（tenant_id 随 operator 带出，PAT 归 operator 租户）
    ///
    /// `enc_key`：CONFIG_ENC_KEY 主密钥（SK 信封加密用，与 oauth client_secret 同机制）。
    /// `dto.with_ak = true` 时同时生成 AK/SK：SK 明文仅本响应返回一次。
    pub async fn create(
        &self,
        user_id: i64,
        tenant_id: i64,
        username: &str,
        dto: CreatePatDto,
        config: &PatConfig,
        enc_key: &str,
    ) -> Result<CreatePatResult, ServiceError> {
        // 「查当前有效数 → 与上限比较 → 插入」是三步一个决定：并发两次调用都读到 N-1 时
        // 会各自插入，有效令牌数突破 `max_per_user`（台账 b129 §1 A）。
        // 闸按 user_id 分片：不同用户互不阻塞；平台与租户路径对同一用户也落同一条键。
        let key = crate::common::write_guard::pat_create_key(user_id);
        crate::common::write_guard::with_write_guard(
            &self.store,
            &key,
            PAT_CREATE_LOCK_TTL_SECS,
            || ServiceError::new(429, crate::tr!("error.common.concurrent_conflict")),
            self.create_locked(user_id, tenant_id, username, dto, config, enc_key),
        )
        .await
    }

    /// `create` 的闸内实现。**只能**经 [`Self::create`] 调用——直接调用会绕过配额互斥。
    async fn create_locked(
        &self,
        user_id: i64,
        tenant_id: i64,
        username: &str,
        dto: CreatePatDto,
        config: &PatConfig,
        enc_key: &str,
    ) -> Result<CreatePatResult, ServiceError> {
        let name = dto.name.trim();
        if name.is_empty() {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.pat.name_required"
            )));
        }
        if name.chars().count() > 100 {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.pat.name_too_long"
            )));
        }
        if dto.scopes.is_empty() {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.pat.scopes_empty"
            )));
        }
        for s in &dto.scopes {
            if !is_valid_perm_key(s) {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.pat.scopes_invalid",
                    value = s
                )));
            }
        }

        // 每用户有效令牌数上限
        let active = self.pat_repo.count_active_by_user(user_id).await?;
        if active >= config.max_per_user.max(1) as u64 {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.pat.count_exceeded",
                max = config.max_per_user
            )));
        }

        let now = datetime::now_naive();
        let expires_at = resolve_expiry(now, dto.expire_days, config)?;

        // 生成明文令牌：prefix + 32 随机字节（hex，64 字符）
        let mut buf = [0u8; 32];
        {
            use rand_os::{Rng, SeedableRng, rngs::StdRng};
            let mut rng = StdRng::try_from_rng(&mut rand_os::rngs::SysRng).map_err(|_| {
                ServiceError::internal(&crate::tr!("error.common.secure_random_failed"))
            })?;
            rng.fill_bytes(&mut buf);
        }
        let secret = hex_encode(&buf);
        let token = format!("{}{}", config.prefix, secret);
        let token_hash = crate::utils::crypto::token_hash(&token);
        let token_prefix: String = token.chars().take(11).collect();

        let scopes_json = serde_json::to_string(&dto.scopes)
            .map_err(|_| ServiceError::internal(&crate::tr!("error.pat.create_failed")))?;

        // 开放 API AK/SK（with_ak=true 时开通）：SK 明文仅响应一次，落库为 v2 信封密文
        // （跟随 oauth client_secret 的 seal_sensitive_value 机制——SK 需原文做 HMAC 验签，
        // 故采用可逆的 AES-256-GCM 信封加密而非单向哈希）
        let mut ak_plain: Option<String> = None;
        let mut sk_plain_out: Option<String> = None;
        let mut ak_column: Option<String> = None;
        let mut sk_column: Option<String> = None;
        if dto.with_ak.unwrap_or(false) {
            let ak = generate_access_key()?;
            let sk = generate_secret_key()?;
            let sealed = crate::utils::crypto::seal_sensitive_value(&sk, enc_key)
                .map_err(|_| ServiceError::internal(&crate::tr!("error.pat.create_failed")))?;
            ak_column = Some(ak.clone());
            sk_column = Some(sealed);
            ak_plain = Some(ak);
            sk_plain_out = Some(sk);
        }

        let model = PatModel {
            pat_id: format!("{:x}", uuid::Uuid::new_v4().simple()),
            tenant_id,
            user_id,
            name: name.to_string(),
            token_hash,
            token_prefix,
            scopes: scopes_json,
            status: "0".to_string(),
            expires_at,
            access_key: ak_column,
            secret_key: sk_column,
            last_used_at: None,
            create_by: username.to_string(),
            create_time: Some(now),
            update_time: Some(now),
        };
        // b459：PAT 是**长期 API 凭证**（可直接以该用户身份调用任意接口），签发必须留痕。
        // 同事务：审计失败则令牌不生效，不产生"能用的令牌但查不到是谁签的"。
        let db_owned = self.pat_repo.base().db().clone();
        let repo = self.pat_repo.clone();
        let audit_model = model.clone();
        let operator_owned = username.to_string();
        db_owned
            .transaction::<_, (), ServiceError>(|txn| {
                let repo = repo.clone();
                let audit_model = audit_model.clone();
                let operator_owned = operator_owned.clone();
                Box::pin(async move {
                    repo.insert_conn(txn, audit_model.clone()).await?;
                    crate::service::sys_audit_change_service::audit_insert(
                        txn,
                        "sys_pat",
                        &audit_model.pat_id,
                        &audit_model,
                        Some(audit_model.user_id),
                        Some(operator_owned.as_str()),
                    )
                    .await?;
                    Ok(())
                })
            })
            .await
            .map_err(|e| match e {
                sea_orm::TransactionError::Transaction(se) => se,
                sea_orm::TransactionError::Connection(db_err) => {
                    tracing::error!("PAT 创建事务连接错误: {}", db_err);
                    ServiceError::internal(&crate::tr!("error.pat.create_failed"))
                }
            })?;

        Ok(CreatePatResult {
            token,
            pat: vo_from_model(model, String::new()),
            access_key: ak_plain,
            secret_key: sk_plain_out,
        })
    }

    /// 自助分页列表（仅本人令牌）
    pub async fn list_mine(
        &self,
        user_id: i64,
        page_num: u64,
        page_size: u64,
    ) -> Result<(Vec<PatVo>, u64), ServiceError> {
        let (offset, limit) = page_args(page_num, page_size);
        let (rows, total) = self
            .pat_repo
            .find_page_by_user(user_id, offset, limit)
            .await?;
        Ok((
            rows.into_iter()
                .map(|m| vo_from_model(m, String::new()))
                .collect(),
            total,
        ))
    }

    /// 管理员分页列表（可含全部，联属主用户名）
    ///
    /// `tenant_scope`：租户操作者 → `Some(tid)` 仅本租户令牌；平台 → `None` 全量。
    pub async fn list_all(
        &self,
        user_id: Option<i64>,
        page_num: u64,
        page_size: u64,
        tenant_scope: Option<i64>,
    ) -> Result<(Vec<PatVo>, u64), ServiceError> {
        let (offset, limit) = page_args(page_num, page_size);
        let (rows, total) = self
            .pat_repo
            .find_page_all(user_id, offset, limit, tenant_scope)
            .await?;
        let ids: Vec<i64> = rows.iter().map(|r| r.user_id).collect();
        let names: std::collections::HashMap<i64, String> = self
            .pat_repo
            .find_usernames(&ids)
            .await?
            .into_iter()
            .collect();
        let vos = rows
            .into_iter()
            .map(|m| {
                let uname = names.get(&m.user_id).cloned().unwrap_or_default();
                vo_from_model(m, uname)
            })
            .collect();
        Ok((vos, total))
    }

    /// 自助吊销（越权保护：仅本人令牌）
    pub async fn revoke_mine(&self, pat_id: &str, user_id: i64) -> Result<(), ServiceError> {
        self.revoke_with_audit(pat_id, Some(user_id), None).await
    }

    /// 管理员吊销（不限属主，但受租户归属收敛：仅本租户令牌）
    ///
    /// `operator_tid`：租户管理员只能吊销本租户令牌（跨租户统一按不存在处理，避免存在性泄露）；
    /// 平台（0）不限。
    pub async fn revoke_by_admin(
        &self,
        pat_id: &str,
        operator_tid: i64,
    ) -> Result<(), ServiceError> {
        let scope = crate::common::tenant::tenant_scope(operator_tid);
        self.revoke_with_audit(pat_id, None, scope).await
    }

    /// b576：同一条令牌上的全部凭据写共用一把分片闸，避免并发覆盖与凭据复活。
    async fn with_credential_guard<T, F>(&self, pat_id: &str, fut: F) -> Result<T, ServiceError>
    where
        F: std::future::Future<Output = Result<T, ServiceError>>,
    {
        let key = crate::common::write_guard::pat_credential_key(pat_id);
        crate::common::write_guard::with_write_guard(
            &self.store,
            &key,
            crate::common::write_guard::PAT_CREDENTIAL_LOCK_TTL_SECS,
            || ServiceError::new(429, crate::tr!("error.common.concurrent_conflict")),
            fut,
        )
        .await
    }

    /// 吊销的统一实现（b459/b576）：闸内重读 + 显式列 CAS + `audit_update` 同事务。
    ///
    /// 此前 before 在事务外读取、`revoke_conn` 不判当前状态与影响行数：并发重复吊销
    /// 仍成功并重复写审计，且与 rotate_ak/revoke_ak 交错时旧快照可能覆盖凭据列。
    /// 现在锁内事务重读，已吊销行统一按 404（无变更、不重复留痕）。
    async fn revoke_with_audit(
        &self,
        pat_id: &str,
        owner_user_id: Option<i64>,
        tenant_scope: Option<i64>,
    ) -> Result<(), ServiceError> {
        self.with_credential_guard(
            pat_id,
            self.revoke_with_audit_locked(pat_id, owner_user_id, tenant_scope),
        )
        .await
    }

    async fn revoke_with_audit_locked(
        &self,
        pat_id: &str,
        owner_user_id: Option<i64>,
        tenant_scope: Option<i64>,
    ) -> Result<(), ServiceError> {
        use crate::entity::sys_pat::{Column as PatColumn, Entity as SysPat};
        use sea_orm::sea_query::Expr;

        let db_owned = self.pat_repo.base().db().clone();
        let repo = self.pat_repo.clone();
        let pat_id_owned = pat_id.to_string();
        db_owned
            .transaction::<_, (), ServiceError>(|txn| {
                let repo = repo.clone();
                let pat_id_owned = pat_id_owned.clone();
                Box::pin(async move {
                    let Some(before) = repo
                        .find_by_id_scoped_conn(txn, &pat_id_owned, owner_user_id, tenant_scope)
                        .await?
                    else {
                        return Err(ServiceError::not_found(&crate::tr!("error.pat.not_found")));
                    };
                    if before.status == "1" {
                        return Err(ServiceError::not_found(&crate::tr!("error.pat.not_found")));
                    }
                    let now = datetime::now_naive();
                    let time_filter = match before.update_time {
                        Some(t) => PatColumn::UpdateTime.eq(t),
                        None => PatColumn::UpdateTime.is_null(),
                    };
                    let mut upd = SysPat::update_many()
                        .col_expr(PatColumn::Status, Expr::value("1"))
                        .col_expr(PatColumn::UpdateTime, Expr::value(now))
                        .filter(PatColumn::PatId.eq(&pat_id_owned))
                        .filter(PatColumn::Status.eq("0"))
                        .filter(time_filter);
                    if let Some(uid) = owner_user_id {
                        upd = upd.filter(PatColumn::UserId.eq(uid));
                    }
                    if let Some(t) = tenant_scope {
                        upd = upd.filter(PatColumn::TenantId.eq(t));
                    }
                    let affected = upd.exec(txn).await?.rows_affected;
                    if affected != 1 {
                        let still = repo
                            .find_by_id_scoped_conn(txn, &pat_id_owned, owner_user_id, tenant_scope)
                            .await?;
                        return match still {
                            None => {
                                Err(ServiceError::not_found(&crate::tr!("error.pat.not_found")))
                            }
                            Some(row) if row.status == "1" => {
                                Err(ServiceError::not_found(&crate::tr!("error.pat.not_found")))
                            }
                            Some(_) => {
                                Err(ServiceError::bad_request(&crate::tr!("error.pat.conflict")))
                            }
                        };
                    }
                    let mut after = before.clone();
                    after.status = "1".to_string();
                    after.update_time = Some(now);
                    crate::service::sys_audit_change_service::audit_update(
                        txn,
                        "sys_pat",
                        &pat_id_owned,
                        &before,
                        &after,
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
                    tracing::error!("PAT 吊销事务连接错误: {}", db_err);
                    ServiceError::internal(&crate::tr!("error.pat.revoke_failed"))
                }
            })?;
        Ok(())
    }

    /// 当前用户可授予的 scope 选项（其权限集；超管返回 `*:*:*` + 常见通配分组）
    pub async fn scope_options(&self, user_id: i64) -> Result<Vec<String>, ServiceError> {
        let perms = self
            .menu_service
            .get_permissions_by_user_id(user_id)
            .await?;
        let mut out: Vec<String> = perms.clone();
        // 超管权限集为 ["*:*:*"]，额外提供常用通配分组便于签发受限令牌
        if perms.iter().any(|p| p == "*:*:*") {
            for w in ["*:*:*", "system:*:*", "monitor:*:*", "tool:*:*"] {
                if !out.iter().any(|x| x == w) {
                    out.push(w.to_string());
                }
            }
        }
        out.sort();
        out.dedup();
        Ok(out)
    }

    /// 鉴权：按明文令牌摘要命中有效令牌则返回属主身份 + scopes
    ///
    /// 校验：enabled（由调用方 middleware 前置判断）→ 摘要命中 → status='0' → 未过期
    /// → 属主 sys_user 存活（E1-a：`del_flag != '2'` 且 `status = '0'`）。
    /// 属主已软删/停用时令牌立即失效（与 JWT 链路的租户停用闸门口径一致：
    /// 账号生命周期关闭则其全部凭据随之失效）。
    pub async fn verify_token(&self, token: &str) -> Result<Option<VerifiedPat>, ServiceError> {
        let hash = crate::utils::crypto::token_hash(token);
        let Some(row) = self.pat_repo.find_by_hash(&hash).await? else {
            return Ok(None);
        };
        if row.status != "0" {
            return Ok(None);
        }
        if let Some(exp) = row.expires_at
            && exp <= datetime::now_naive()
        {
            return Ok(None);
        }
        // E1-a：回查属主 sys_user，已删/停用账号的 PAT 一律拒绝（纵深防御：
        // delete_user 事务内会物理清理 PAT，此处再兜底覆盖历史遗留与任何旁路删除）
        let owner = crate::entity::sys_user::Entity::find_by_id(row.user_id)
            .one(self.pat_repo.base().db())
            .await?;
        let Some(owner) = owner else {
            return Ok(None);
        };
        if owner.del_flag.as_deref() == Some("2") || owner.status.as_deref() != Some("0") {
            return Ok(None);
        }
        let scopes: Vec<String> = serde_json::from_str(&row.scopes).unwrap_or_default();
        Ok(Some(VerifiedPat {
            pat_id: row.pat_id.clone(),
            user_id: row.user_id,
            username: row.create_by.clone(),
            scopes,
            tenant_id: row.tenant_id,
        }))
    }

    /// best-effort 更新最近使用时间（供中间件 spawn 调用，失败忽略）
    pub async fn touch_last_used(&self, pat_id: &str) {
        if let Err(e) = self.pat_repo.touch_last_used(pat_id).await {
            // b72：由 debug 升为 warn——last_used_at 是 PAT 生命周期与异常检测的输入
            // （"长期未用仍有效"的凭据靠它收敛），静默失败会让该字段悄悄说谎。
            // 本调用点已在受守卫后台任务内（`middleware/auth.rs` / `ak_sign.rs`），不影响请求线程。
            tracing::warn!(
                "更新 PAT last_used_at 失败（已忽略，字段将停留在上次值）: {}",
                e
            );
        }
    }

    // ══ 开放 API AK/SK 域 ══

    /// 轮换 AK/SK：重置 SK（AK 不变），新 SK 明文仅本次响应返回一次
    ///
    /// - 属主校验：仅本人 PAT 可轮换（越权按不存在处理，避免存在性泄露）；
    /// - 未开通 AK 的 PAT → 404 语义错误（error.ak.not_enabled）；
    /// - 旧 SK 轮换后立即失效（覆盖写信封密文）。
    pub async fn rotate_ak(
        &self,
        pat_id: &str,
        user_id: i64,
        enc_key: &str,
    ) -> Result<RotateAkResult, ServiceError> {
        let enc_key = enc_key.to_string();
        self.with_credential_guard(pat_id, self.rotate_ak_locked(pat_id, user_id, &enc_key))
            .await
    }

    /// `rotate_ak` 的闸内实现（b576）：锁内事务重读 + 显式列 CAS 更新。
    async fn rotate_ak_locked(
        &self,
        pat_id: &str,
        user_id: i64,
        enc_key: &str,
    ) -> Result<RotateAkResult, ServiceError> {
        use crate::entity::sys_pat::{Column as PatColumn, Entity as SysPat};
        use sea_orm::sea_query::Expr;

        let db_owned = self.pat_repo.base().db().clone();
        let repo = self.pat_repo.clone();
        let pat_id_owned = pat_id.to_string();
        let enc_key_owned = enc_key.to_string();
        db_owned
            .transaction::<_, RotateAkResult, ServiceError>(|txn| {
                let repo = repo.clone();
                let pat_id_owned = pat_id_owned.clone();
                let enc_key_owned = enc_key_owned.clone();
                Box::pin(async move {
                    let Some(row) = repo
                        .find_by_id_scoped_conn(txn, &pat_id_owned, Some(user_id), None)
                        .await?
                    else {
                        return Err(ServiceError::not_found(&crate::tr!("error.pat.not_found")));
                    };
                    if row.status != "0" {
                        return Err(ServiceError::bad_request(&crate::tr!(
                            "error.ak.ak_revoked"
                        )));
                    }
                    let now = datetime::now_naive();
                    if let Some(exp) = row.expires_at
                        && exp <= now
                    {
                        return Err(ServiceError::bad_request(&crate::tr!("error.ak.expired")));
                    }
                    let access_key = row
                        .access_key
                        .clone()
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            ServiceError::not_found(&crate::tr!("error.ak.not_enabled"))
                        })?;
                    let secret_plain = generate_secret_key()?;
                    let sealed =
                        crate::utils::crypto::seal_sensitive_value(&secret_plain, &enc_key_owned)
                            .map_err(|_| {
                            ServiceError::internal(&crate::tr!("error.pat.create_failed"))
                        })?;
                    let time_filter = match row.update_time {
                        Some(t) => PatColumn::UpdateTime.eq(t),
                        None => PatColumn::UpdateTime.is_null(),
                    };
                    let affected = SysPat::update_many()
                        .col_expr(PatColumn::SecretKey, Expr::value(Some(sealed.clone())))
                        .col_expr(PatColumn::UpdateTime, Expr::value(now))
                        .filter(PatColumn::PatId.eq(&pat_id_owned))
                        .filter(PatColumn::UserId.eq(user_id))
                        .filter(PatColumn::Status.eq("0"))
                        .filter(time_filter)
                        .exec(txn)
                        .await?
                        .rows_affected;
                    if affected != 1 {
                        let still = repo
                            .find_by_id_scoped_conn(txn, &pat_id_owned, Some(user_id), None)
                            .await?;
                        return match still {
                            None => {
                                Err(ServiceError::not_found(&crate::tr!("error.pat.not_found")))
                            }
                            Some(r) if r.status != "0" => Err(ServiceError::bad_request(
                                &crate::tr!("error.ak.ak_revoked"),
                            )),
                            Some(_) => {
                                Err(ServiceError::bad_request(&crate::tr!("error.pat.conflict")))
                            }
                        };
                    }
                    let mut after = row.clone();
                    after.secret_key = Some(sealed);
                    after.update_time = Some(now);
                    // 审计快照经敏感列脱敏，SK 密文不会以任何形态进入审计
                    crate::service::sys_audit_change_service::audit_update(
                        txn,
                        "sys_pat",
                        &pat_id_owned,
                        &row,
                        &after,
                        Some(row.user_id),
                        None,
                    )
                    .await?;
                    Ok(RotateAkResult {
                        access_key,
                        secret_key: secret_plain,
                    })
                })
            })
            .await
            .map_err(|e| match e {
                sea_orm::TransactionError::Transaction(se) => se,
                sea_orm::TransactionError::Connection(db_err) => {
                    tracing::error!("AK 轮换事务连接错误: {}", db_err);
                    ServiceError::internal(&crate::tr!("error.pat.create_failed"))
                }
            })
    }

    /// 吊销 AK/SK：清空两列（幂等；仅本人 PAT，越权按不存在处理）
    ///
    /// 清空后 AK 鉴权查库即 NotFound（即时生效，无缓存），SK 密文一并清除。
    /// b576：已清空再次调用直接成功且不重复写审计/不改 update_time（真幂等）。
    pub async fn revoke_ak(&self, pat_id: &str, user_id: i64) -> Result<(), ServiceError> {
        self.with_credential_guard(pat_id, self.revoke_ak_locked(pat_id, user_id))
            .await
    }

    /// `revoke_ak` 的闸内实现（b576）：锁内重读 + 显式列 CAS 清空。
    async fn revoke_ak_locked(&self, pat_id: &str, user_id: i64) -> Result<(), ServiceError> {
        use crate::entity::sys_pat::{Column as PatColumn, Entity as SysPat};
        use sea_orm::sea_query::Expr;

        let db_owned = self.pat_repo.base().db().clone();
        let repo = self.pat_repo.clone();
        let pat_id_owned = pat_id.to_string();
        db_owned
            .transaction::<_, (), ServiceError>(|txn| {
                let repo = repo.clone();
                let pat_id_owned = pat_id_owned.clone();
                Box::pin(async move {
                    let Some(row) = repo
                        .find_by_id_scoped_conn(txn, &pat_id_owned, Some(user_id), None)
                        .await?
                    else {
                        return Err(ServiceError::not_found(&crate::tr!("error.pat.not_found")));
                    };
                    let has_access = row.access_key.as_deref().is_some_and(|s| !s.is_empty());
                    let has_secret = row.secret_key.as_deref().is_some_and(|s| !s.is_empty());
                    if !has_access && !has_secret {
                        return Ok(());
                    }
                    let now = datetime::now_naive();
                    let time_filter = match row.update_time {
                        Some(t) => PatColumn::UpdateTime.eq(t),
                        None => PatColumn::UpdateTime.is_null(),
                    };
                    let affected = SysPat::update_many()
                        .col_expr(PatColumn::AccessKey, Expr::value(Option::<String>::None))
                        .col_expr(PatColumn::SecretKey, Expr::value(Option::<String>::None))
                        .col_expr(PatColumn::UpdateTime, Expr::value(now))
                        .filter(PatColumn::PatId.eq(&pat_id_owned))
                        .filter(PatColumn::UserId.eq(user_id))
                        .filter(time_filter)
                        .exec(txn)
                        .await?
                        .rows_affected;
                    if affected != 1 {
                        let still = repo
                            .find_by_id_scoped_conn(txn, &pat_id_owned, Some(user_id), None)
                            .await?;
                        return match still {
                            None => {
                                Err(ServiceError::not_found(&crate::tr!("error.pat.not_found")))
                            }
                            Some(_) => {
                                Err(ServiceError::bad_request(&crate::tr!("error.pat.conflict")))
                            }
                        };
                    }
                    let mut after = row.clone();
                    after.access_key = None;
                    after.secret_key = None;
                    after.update_time = Some(now);
                    crate::service::sys_audit_change_service::audit_update(
                        txn,
                        "sys_pat",
                        &pat_id_owned,
                        &row,
                        &after,
                        Some(row.user_id),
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
                    tracing::error!("AK 吊销事务连接错误: {}", db_err);
                    ServiceError::internal(&crate::tr!("error.pat.revoke_failed"))
                }
            })
    }

    /// AK 鉴权查库（ak_sign 中间件每请求调用；吊销/过期/属主停用即时生效）
    ///
    /// 校验链：access_key 唯一命中 → PAT status='0' → 未过期 → 属主 sys_user 存活
    /// （与 verify_token 的 E1-a 属主口径一致）→ SK 密文可解密。
    /// SK 解密失败按 NotFound 处理（fail-closed，不泄露区分信息）。
    pub async fn verify_ak(
        &self,
        access_key: &str,
        enc_key: &str,
    ) -> Result<AkLookup, ServiceError> {
        use crate::entity::sys_pat::{Column as PatColumn, Entity as SysPat};
        let db = self.pat_repo.base().db();
        let Some(row) = SysPat::find()
            .filter(PatColumn::AccessKey.eq(access_key))
            .one(db)
            .await?
        else {
            return Ok(AkLookup::NotFound);
        };
        if row.status != "0" {
            return Ok(AkLookup::Revoked);
        }
        if let Some(exp) = row.expires_at
            && exp <= datetime::now_naive()
        {
            return Ok(AkLookup::Expired);
        }
        // 属主存活校验（E1-a 同口径：del_flag != '2' 且 status = '0'）
        let owner = crate::entity::sys_user::Entity::find_by_id(row.user_id)
            .one(db)
            .await?;
        let Some(owner) = owner else {
            return Ok(AkLookup::OwnerDisabled);
        };
        if owner.del_flag.as_deref() == Some("2") || owner.status.as_deref() != Some("0") {
            return Ok(AkLookup::OwnerDisabled);
        }
        let Some(sealed) = row.secret_key.clone().filter(|s| !s.is_empty()) else {
            return Ok(AkLookup::NotFound);
        };
        // SK 需原文参与 HMAC-SHA256 验签 → 采用可逆信封加密存储；此处解密取回原文
        let secret_plain = match crate::utils::crypto::decrypt_config_value(&sealed, enc_key) {
            Ok(s) => s,
            Err(e) => {
                // 密钥不匹配/数据损坏：fail-closed 拒绝，日志只记根因不落任何密钥信息
                tracing::error!("PAT AK secret_key 解密失败（按不存在处理）: {}", e);
                return Ok(AkLookup::NotFound);
            }
        };
        Ok(AkLookup::Valid(VerifiedAk {
            pat_id: row.pat_id.clone(),
            user_id: row.user_id,
            tenant_id: row.tenant_id,
            access_key: row.access_key.clone().unwrap_or_default(),
            secret_plain,
            pat_name: row.name.clone(),
            username: owner.user_name,
            expires_at: row.expires_at,
        }))
    }

    /// 开放 API /open/v1/profile 数据源（真实查库；属主用户名优先取 sys_user，缺失回退 create_by）
    pub async fn open_profile(&self, pat_id: &str) -> Result<Option<OpenProfileVo>, ServiceError> {
        use crate::entity::sys_user;
        let db = self.pat_repo.base().db();
        let Some(row) = crate::entity::sys_pat::Entity::find_by_id(pat_id.to_string())
            .one(db)
            .await?
        else {
            return Ok(None);
        };
        let username = sys_user::Entity::find_by_id(row.user_id)
            .one(db)
            .await?
            .map(|u| u.user_name)
            .unwrap_or_else(|| row.create_by.clone());
        Ok(Some(OpenProfileVo {
            pat_name: row.name,
            username,
            tenant_id: row.tenant_id,
            expires_at: fmt_dt(row.expires_at),
        }))
    }
}

// ==================== 纯函数辅助 ====================

/// 生成开放 API access_key："ak" + 12 随机字节 hex（总长 26，满足列宽 VARCHAR(32)）
///
/// b475：系统随机源不可用是**可恢复的运行态故障**（熵池未就绪、syscall 失败），
/// 旧实现 `expect` 会把一次生成请求升级成进程 panic（连带整个 worker 线程与
/// 在途请求一起死）。改为返回 `ServiceError::internal`，让失败只结束本次请求。
fn generate_access_key() -> Result<String, ServiceError> {
    use rand_os::{Rng, SeedableRng, rngs::StdRng};
    let mut buf = [0u8; 12];
    let mut rng = StdRng::try_from_rng(&mut rand_os::rngs::SysRng)
        .map_err(|_| ServiceError::internal(&crate::tr!("error.common.secure_random_failed")))?;
    rng.fill_bytes(&mut buf);
    Ok(format!("ak{}", hex_encode(&buf)))
}

/// 生成开放 API secret_key：36 随机字节的 base64url（无填充，恰 48 字符）
///
/// base64url 字符集不含 '+' '/'，作为签名密钥/HTTP 头取值均安全。
/// 随机源失败的处置口径同 [`generate_access_key`]（b475：不 panic）。
fn generate_secret_key() -> Result<String, ServiceError> {
    use base64::Engine;
    use rand_os::{Rng, SeedableRng, rngs::StdRng};
    let mut buf = [0u8; 36];
    let mut rng = StdRng::try_from_rng(&mut rand_os::rngs::SysRng)
        .map_err(|_| ServiceError::internal(&crate::tr!("error.common.secure_random_failed")))?;
    rng.fill_bytes(&mut buf);
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf))
}

/// 权限标识格式校验：`*` 或 1~3 段以 ':' 分隔，每段为 `*` 或 `[A-Za-z0-9_-]+`
pub fn is_valid_perm_key(s: &str) -> bool {
    if s.is_empty() || s.len() > 128 {
        return false;
    }
    let segs: Vec<&str> = s.split(':').collect();
    if segs.is_empty() || segs.len() > 3 {
        return false;
    }
    segs.iter().all(|seg| {
        !seg.is_empty()
            && (*seg == "*"
                || seg
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.'))
    })
}

/// 作用域匹配：granted 集合中是否存在通配覆盖 required 的项（按 ':' 分段，`*` 匹配任一段）。
///
/// 与 permission 中间件的“用户是否具备权限”共同构成 PAT 请求的有效权限判定。
pub fn scope_allows(granted: &[String], required: &str) -> bool {
    let req: Vec<&str> = required.split(':').collect();
    granted.iter().any(|g| {
        let gs: Vec<&str> = g.split(':').collect();
        // 逐段比对：段数需一致（缺省段按 '*' 处理，便于 "*:*:*" / "system:*" 覆盖三段）
        (0..req.len()).all(|i| {
            let seg = gs.get(i).copied().unwrap_or("*");
            seg == "*" || seg == req[i]
        })
    })
}

/// PAT 生效策略快照（b473：前端据此设上限与实际默认值）。
///
/// 立案：前端 `patToken.vue` 把有效期上限**写死** 3650，而后端 `resolve_expiry` 用
/// `config.max_expire_days`（缺省 365）静默 `clamp`——用户填 3650、界面提示成功，令牌
/// 实际 365 天过期，且裁剪无任何回显。上限与服务端策略必须同源。
#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema, TS)]
#[serde(rename_all = "camelCase")]
#[ts(export, export_to = "PatPolicyVo.ts", rename_all = "camelCase")]
#[schema(as = PatPolicyVo)]
pub struct PatPolicyVo {
    /// 有效期上限（天）；`0` = 允许永不过期（前端应放开上限）
    pub max_expire_days: i64,
    /// 默认有效期（天）
    pub default_expire_days: i64,
}

/// 由启动期配置派生策略快照（纯函数，便于单测）。
pub fn policy_from_config(config: &PatConfig) -> PatPolicyVo {
    PatPolicyVo {
        max_expire_days: config.max_expire_days.max(0),
        default_expire_days: config.default_expire_days.max(1),
    }
}

/// 解析过期时间：None→默认；Some(0)→永不过期；Some(d>0)→按天（受 max 裁剪）。
///
/// `max_expire_days <= 0`（允许永不过期）时不再有上限裁剪，极大 `expire_days`
/// 必须在此返回 400，而不能直接进入 `chrono::Duration::days` / 日期加法触发 panic。
fn resolve_expiry(
    now: chrono::NaiveDateTime,
    expire_days: Option<i64>,
    config: &PatConfig,
) -> Result<Option<chrono::NaiveDateTime>, ServiceError> {
    let days = match expire_days {
        None => config.default_expire_days,
        Some(0) => return Ok(None), // 永不过期
        Some(d) if d < 0 => config.default_expire_days,
        Some(d) => d,
    };
    let days = if config.max_expire_days > 0 {
        days.clamp(1, config.max_expire_days)
    } else {
        days.max(1)
    };
    let delta = chrono::Duration::try_days(days)
        .ok_or_else(|| ServiceError::bad_request(&crate::tr!("error.pat.expire_days_too_large")))?;
    let expires_at = now
        .checked_add_signed(delta)
        .ok_or_else(|| ServiceError::bad_request(&crate::tr!("error.pat.expire_days_too_large")))?;
    Ok(Some(expires_at))
}

fn page_args(page_num: u64, page_size: u64) -> (u64, u64) {
    crate::common::page::page_args(page_num, page_size)
}

/// 库值（UTC naive）→ 本地墙钟显示串（b309 收编到公共助手）
fn fmt_dt(dt: Option<chrono::NaiveDateTime>) -> Option<String> {
    crate::common::datetime::format_utc_naive_local_opt(dt)
}

fn vo_from_model(m: PatModel, user_name: String) -> PatVo {
    PatVo {
        pat_id: m.pat_id,
        user_id: m.user_id,
        user_name,
        name: m.name,
        token_prefix: m.token_prefix,
        scopes: serde_json::from_str(&m.scopes).unwrap_or_default(),
        status: m.status,
        expires_at: fmt_dt(m.expires_at),
        last_used_at: fmt_dt(m.last_used_at),
        create_time: fmt_dt(m.create_time),
        // 仅 VO 组装判定：AK 与 SK 密文列均非空即视为已开通（不动其它逻辑）
        has_ak: m.access_key.is_some() && m.secret_key.is_some(),
    }
}

/// hex 编码（避免为此引入额外依赖）
fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_valid_perm_key() {
        assert!(is_valid_perm_key("system:notice:list"));
        assert!(is_valid_perm_key("*:*:*"));
        assert!(is_valid_perm_key("monitor:*:*"));
        assert!(is_valid_perm_key("system:user"));
        assert!(is_valid_perm_key("tool.gen"));
        assert!(!is_valid_perm_key(""));
        assert!(!is_valid_perm_key("a:b:c:d"));
        assert!(!is_valid_perm_key("a::b"));
        assert!(!is_valid_perm_key("a b"));
        assert!(!is_valid_perm_key("a:b!c"));
    }

    #[test]
    fn test_scope_allows_exact_and_wildcard() {
        let g = vec!["system:notice:list".to_string(), "monitor:*:*".to_string()];
        assert!(scope_allows(&g, "system:notice:list"));
        assert!(scope_allows(&g, "monitor:operlog:query"));
        assert!(!scope_allows(&g, "system:user:edit"));
        // 超管令牌 scope "*:*:*" 覆盖一切
        let all = vec!["*:*:*".to_string()];
        assert!(scope_allows(&all, "anything:goes:here"));
        // 缺省段按 '*' 处理："system:*" 覆盖三段
        let two = vec!["system:*".to_string()];
        assert!(scope_allows(&two, "system:user:edit"));
    }

    #[test]
    fn test_resolve_expiry() {
        let now = datetime::now_naive();
        let cfg = PatConfig {
            enabled: true,
            prefix: "sb_".to_string(),
            default_expire_days: 90,
            max_expire_days: 365,
            max_per_user: 20,
        };
        assert!(
            resolve_expiry(now, Some(0), &cfg)
                .expect("永不过期不应报错")
                .is_none()
        );
        let d30 = resolve_expiry(now, Some(30), &cfg)
            .expect("正常有效期")
            .expect("应有过期时间");
        assert_eq!((d30 - now).num_days(), 30);
        // 超上限裁剪到 365
        let big = resolve_expiry(now, Some(9999), &cfg)
            .expect("超上限应被裁剪")
            .expect("应有过期时间");
        assert_eq!((big - now).num_days(), 365);
        // None → 默认 90
        let def = resolve_expiry(now, None, &cfg)
            .expect("默认有效期")
            .expect("应有过期时间");
        assert_eq!((def - now).num_days(), 90);

        // 无上限配置（max_expire_days <= 0）下，极大 expire_days 必须返回 400，
        // 不能 panic；仍可接受正常范围值
        let unlimited = PatConfig {
            max_expire_days: 0,
            ..cfg.clone()
        };
        assert!(
            resolve_expiry(now, Some(10_000), &unlimited)
                .expect("正常大值")
                .is_some()
        );
        assert!(
            resolve_expiry(now, Some(i64::MAX), &unlimited).is_err(),
            "max_expire_days 无上限时 i64::MAX 天必须被拒绝"
        );
        let overflowing_days = (i64::MAX / 86_400_000) + 1;
        assert!(
            resolve_expiry(now, Some(overflowing_days), &unlimited).is_err(),
            "超出 chrono 可表示范围的 expire_days 必须被拒绝"
        );
    }

    /// b473：策略快照必须与服务端裁剪口径**同源**——前端上限读的就是这两个值。
    ///
    /// 立案：前端把上限写死 3650，后端按 `max_expire_days`（缺省 365）静默裁剪 ⇒
    /// 用户填 3650、界面提示成功、令牌实际 365 天过期。若 `policy` 与 `resolve_expiry`
    /// 各读一份配置（或前端再写死一次），两者必然漂移。
    #[test]
    fn b473_policy_snapshot_matches_clamp_ceiling() {
        let cfg = PatConfig {
            enabled: true,
            prefix: "sb_".to_string(),
            default_expire_days: 90,
            max_expire_days: 365,
            max_per_user: 20,
        };
        let p = policy_from_config(&cfg);
        assert_eq!(p.max_expire_days, 365);
        assert_eq!(p.default_expire_days, 90);

        // 前端拿到 365 后，输入框允许的上限与之相等；用该值请求，后端不应再裁剪。
        let now = datetime::now_naive();
        let at_ceiling = resolve_expiry(now, Some(p.max_expire_days), &cfg)
            .expect("上限值应被接受")
            .expect("应有过期时间");
        assert_eq!(
            (at_ceiling - now).num_days(),
            p.max_expire_days,
            "上限值本身不得被裁剪（否则前端显示的天数与实际到期日不符）"
        );

        // max_expire_days <= 0 表示允许永不过期 ⇒ 快照归一为 0（前端据此放开上限）
        let unlimited = PatConfig {
            max_expire_days: 0,
            ..cfg.clone()
        };
        assert_eq!(policy_from_config(&unlimited).max_expire_days, 0);
        let negative = PatConfig {
            max_expire_days: -5,
            ..cfg
        };
        assert_eq!(
            policy_from_config(&negative).max_expire_days,
            0,
            "负数上限是非法配置，快照必须归一为 0 而不是把负数下发给前端"
        );
    }

    #[test]
    fn test_page_args_clamps() {
        assert_eq!(page_args(0, 0), (0, 1));
        assert_eq!(page_args(2, 10), (10, 10));
        assert_eq!(page_args(3, 9999), (200, 100));
    }

    #[test]
    fn test_hex_encode() {
        assert_eq!(hex_encode(&[0x00, 0xff, 0x0a]), "00ff0a");
    }

    #[test]
    fn test_generate_access_key_shape() {
        let ak = generate_access_key().expect("系统随机源应可用");
        assert!(ak.starts_with("ak"), "AK 应以 ak 前缀开头: {ak}");
        assert_eq!(ak.len(), 26, "AK 应为 ak + 24 hex 字符");
        assert!(ak[2..].chars().all(|c| c.is_ascii_hexdigit()));
        // 随机性：两次生成不重复
        assert_ne!(
            generate_access_key().expect("系统随机源应可用"),
            generate_access_key().expect("系统随机源应可用")
        );
    }

    #[test]
    fn test_generate_secret_key_shape() {
        let sk = generate_secret_key().expect("系统随机源应可用");
        assert_eq!(sk.len(), 48, "SK 应为 48 字符 base64url，实际: {sk}");
        assert!(
            sk.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
            "SK 应为 base64url 字符集（无 + / =），实际: {sk}"
        );
        assert_ne!(
            generate_secret_key().expect("系统随机源应可用"),
            generate_secret_key().expect("系统随机源应可用")
        );
    }
    /// 生产码切片（剔除本测试模块）：needle 若按全文匹配会被测试源码自己喂饱（AGENTS ㊴）。
    fn production_src() -> &'static str {
        let src = include_str!("sys_pat_service.rs");
        let cut = src
            .find(
                "
#[cfg(test)]
mod tests {",
            )
            .expect("测试模块边界必须存在");
        &src[..cut]
    }

    /// 接线反查：`create` 必须是唯一进入配额互斥闸的入口。
    ///
    /// 缺陷形状（b129 §1 A）是「查有效数 → 比上限 → 插入」三步无互斥；闸必须包住整段，
    /// 而闸内实现只允许被 `create` 调用一次（多一处调用 = 多一条绕闸路径）。
    #[test]
    fn create_is_the_only_entry_into_the_quota_guard() {
        let src = production_src();
        assert_eq!(
            src.matches("create_locked(").count(),
            2,
            "闸内实现只允许定义 + create 一处调用"
        );
        assert_eq!(
            src.matches("with_write_guard(").count(),
            2,
            "仅 create 配额闸与 with_credential_guard 凭据闸两处直接调用底层写闸"
        );
        assert_eq!(
            src.matches("pat_create_key(").count(),
            1,
            "锁键必须由 pat_create_key 单点派生"
        );

        let start = src.find("pub async fn create(").expect("create 必须存在");
        let end = src[start..]
            .find("/// `create` 的闸内实现")
            .expect("create 与闸内实现的边界必须存在")
            + start;
        let body = &src[start..end];
        assert!(
            body.len() > 400,
            "create 函数体切片异常（长度 {}）",
            body.len()
        );
        assert!(
            body.contains("with_write_guard("),
            "抢锁必须发生在 create 内"
        );
        assert!(
            body.contains("pat_create_key(user_id)"),
            "锁键必须按属主用户分片"
        );
    }

    /// b459 形状锁：PAT 的**凭据类写方法**必须留审计痕迹，且与业务写同事务。
    ///
    /// 立的案（真机取证）：`sys_pat` 是**长期 API 凭证**——`create` 签发的 token
    /// 可直接以该用户身份调用任意接口，`rotate_ak` 换发的 AK/SK 用于签名认证，
    /// `revoke_ak` 让一条开放 API 凭据立即失效。而这张表此前**零审计**
    /// （`SELECT DISTINCT table_name FROM sys_audit_change` 里没有 `sys_pat`）。
    ///
    /// 后果不是"少一条记录"，而是**提权路径不可归因**：被盗会话可以给自己开一个新
    /// PAT（绕过密码/2FA），此后即便原会话被吊销，新 token 仍有效，而审计面上
    /// 看不到这枚 token 是谁开的。
    ///
    /// 口径与 `sys_tenant_domain` 同：有 `audit_*`，且在 `transaction::<` /
    /// `.begin()` 之后（在之前调用 = 事务外执行，业务已提交而审计可能失败）。
    #[test]
    fn every_credential_write_audits_inside_its_transaction() {
        let raw = include_str!("sys_pat_service.rs");
        let prod = match raw.find("\n#[cfg(test)]\nmod tests {") {
            Some(i) => &raw[..i],
            None => raw,
        };

        const WRITE_METHODS: &[&str] = &[
            "create_locked",
            "revoke_with_audit_locked",
            "rotate_ak_locked",
            "revoke_ak_locked",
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
                    "{name}: 凭据类写方法没有调用 audit_*（签发/轮换无人归因）"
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
            checked >= 4,
            "采集面塌陷：只扫到 {checked} 个凭据写方法（本项目实有 4 个）——不是「全部合规」"
        );
        assert!(
            missing.is_empty(),
            "PAT 凭据写方法必须同事务留痕：\n{}",
            missing.join("\n")
        );
    }

    /// b576 形状锁：rotate_ak / revoke_ak / 吊销令牌必须经由同一把按 pat_id 分片的
    /// 凭据写闸；锁键只允许 pat_credential_key 单点派生。
    #[test]
    fn credential_mutations_share_the_per_token_guard() {
        let src = production_src();
        assert_eq!(
            src.matches("pat_credential_key(").count(),
            1,
            "锁键必须由 pat_credential_key 单点派生"
        );
        assert_eq!(
            src.matches("with_credential_guard(").count(),
            3,
            "三个凭据写入口（吊销/轮换/吊销 AK）必须全部走同一闸"
        );
        for (name, needle) in [
            ("revoke_with_audit", " async fn revoke_with_audit("),
            ("rotate_ak", " pub async fn rotate_ak("),
            ("revoke_ak", " pub async fn revoke_ak("),
        ] {
            let start = src
                .find(needle)
                .unwrap_or_else(|| panic!("{name} 必须存在"));
            let rest = &src[start..];
            let end = rest[needle.len()..]
                .find("\n    pub async fn ")
                .or_else(|| rest[needle.len()..].find("\n    async fn "))
                .map(|i| i + needle.len())
                .unwrap_or(rest.len());
            let body = &rest[..end];
            assert!(
                body.contains("with_credential_guard("),
                "{name} 必须经按令牌分片的凭据写闸，禁止锁外读改写"
            );
        }
    }
}

#[cfg(test)]
mod b576_pat_write_tests {
    //! b576：PAT 凭据轮换/吊销/已清空幂等/并发闸的真实迁移库回归（零 mock）。
    use super::*;
    use crate::entity::sys_audit_change::{Column as AuditCol, Entity as AuditEntity};
    use crate::shared_store::LocalStore;
    use sea_orm::{ColumnTrait, EntityTrait, PaginatorTrait, QueryFilter};

    const ENC_KEY: &str = "test-master-key-0123456789abcdef";

    fn pat_config() -> PatConfig {
        PatConfig {
            enabled: true,
            prefix: "sb_".to_string(),
            default_expire_days: 90,
            max_expire_days: 365,
            max_per_user: 20,
        }
    }

    async fn audit_count(db: &DatabaseConnection, pat_id: &str, action: &str) -> u64 {
        AuditEntity::find()
            .filter(AuditCol::TableName.eq("sys_pat".to_string()))
            .filter(AuditCol::RowPk.eq(pat_id.to_string()))
            .filter(AuditCol::Action.eq(action.to_string()))
            .count(db)
            .await
            .unwrap()
    }

    async fn pat_row(db: &DatabaseConnection, pat_id: &str) -> PatModel {
        crate::entity::sys_pat::Entity::find_by_id(pat_id.to_string())
            .one(db)
            .await
            .unwrap()
            .expect("PAT 行必须存在")
    }

    #[tokio::test]
    async fn b576_pat_credential_rotate_revoke_idempotent_and_locked() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .unwrap();
        let store: Arc<dyn SharedStore> = Arc::new(LocalStore::new(db.clone()));
        let menu = SysMenuService::new(db.clone(), store.clone());
        let svc = SysPatService::new(db.clone(), menu, store.clone());
        let cfg = pat_config();

        // 1. 创建带 AK/SK 的令牌
        let created = svc
            .create(
                1,
                0,
                "b576_owner",
                CreatePatDto {
                    name: "b576-pat".to_string(),
                    scopes: vec!["system:config:list".to_string()],
                    expire_days: Some(30),
                    with_ak: Some(true),
                },
                &cfg,
                ENC_KEY,
            )
            .await
            .expect("创建 PAT");
        let pat_id = created.pat.pat_id.clone();
        let access_key = created.access_key.clone().expect("AK 存在");
        let old_secret = created.secret_key.clone().expect("SK 存在");
        let old_row = pat_row(&db, &pat_id).await;
        let old_time = old_row.update_time;

        // 2. 轮换 SK：只更新 secret_key/update_time，其他字段保持不变
        let rotated = svc.rotate_ak(&pat_id, 1, ENC_KEY).await.expect("轮换成功");
        assert_eq!(rotated.access_key, access_key);
        assert_ne!(rotated.secret_key, old_secret);
        let after_rotate = pat_row(&db, &pat_id).await;
        assert_eq!(
            after_rotate.access_key.as_deref(),
            Some(access_key.as_str())
        );
        assert_ne!(
            after_rotate.secret_key.as_deref(),
            Some(old_secret.as_str())
        );
        assert_eq!(after_rotate.status, "0", "轮换不得改动令牌状态");
        assert_eq!(after_rotate.name, old_row.name);
        assert_eq!(after_rotate.scopes, old_row.scopes);
        assert_ne!(after_rotate.update_time, old_time);
        let verified = svc.verify_ak(&access_key, ENC_KEY).await.expect("AK 校验");
        match verified {
            AkLookup::Valid(v) => assert_eq!(v.secret_plain, rotated.secret_key),
            other => panic!("轮换后的 AK 应有效: {other:?}"),
        }
        assert_eq!(audit_count(&db, &pat_id, "UPDATE").await, 1);

        // 3. 非属主按不存在处理，且不产生额外审计
        let denied = svc
            .rotate_ak(&pat_id, 999, ENC_KEY)
            .await
            .expect_err("越权");
        assert_eq!(denied.code, 404);
        assert_eq!(audit_count(&db, &pat_id, "UPDATE").await, 1);

        // 4. 闸被占用时拒绝（不读改写、不改行）
        let key = crate::common::write_guard::pat_credential_key(&pat_id);
        let held = store
            .lock_acquire(&key, 30)
            .await
            .unwrap()
            .expect("预占凭据闸");
        let blocked = svc.revoke_ak(&pat_id, 1).await.expect_err("闸被占用应拒绝");
        assert_eq!(blocked.code, 429);
        assert!(
            pat_row(&db, &pat_id).await.access_key.is_some(),
            "429 语义：本次一行未改"
        );
        store.lock_release(&held).await.unwrap();

        // 5. 吊销 AK：清空两列并留痕；重复吊销幂等成功且不重复审计/不推进时间
        svc.revoke_ak(&pat_id, 1).await.expect("吊销 AK");
        let after_revoke = pat_row(&db, &pat_id).await;
        assert!(after_revoke.access_key.is_none());
        assert!(after_revoke.secret_key.is_none());
        assert_eq!(after_revoke.status, "0", "吊销 AK 不应吊销令牌本身");
        assert_eq!(after_revoke.name, old_row.name);
        assert_eq!(audit_count(&db, &pat_id, "UPDATE").await, 2);
        let revoke_time = after_revoke.update_time;
        svc.revoke_ak(&pat_id, 1).await.expect("重复吊销 AK 幂等");
        let after_second = pat_row(&db, &pat_id).await;
        assert!(after_second.access_key.is_none());
        assert_eq!(
            after_second.update_time, revoke_time,
            "幂等重试不得推进 update_time"
        );
        assert_eq!(audit_count(&db, &pat_id, "UPDATE").await, 2);
        assert!(matches!(
            svc.verify_ak(&access_key, ENC_KEY).await.unwrap(),
            AkLookup::NotFound
        ));
        // 未开通 AK 的令牌轮换 → 404 语义错误
        let no_ak = svc.rotate_ak(&pat_id, 1, ENC_KEY).await.expect_err("无 AK");
        assert_eq!(no_ak.code, 404);

        // 6. 吊销令牌：闸内事务 + 状态 CAS；重复吊销 404 且只留一条审计
        let second = svc
            .create(
                2,
                0,
                "b576_owner2",
                CreatePatDto {
                    name: "b576-pat2".to_string(),
                    scopes: vec!["system:config:list".to_string()],
                    expire_days: Some(30),
                    with_ak: Some(false),
                },
                &cfg,
                ENC_KEY,
            )
            .await
            .expect("创建第二个 PAT");
        let pat2 = second.pat.pat_id.clone();
        svc.revoke_mine(&pat2, 2).await.expect("吊销自己的令牌");
        let revoked = pat_row(&db, &pat2).await;
        assert_eq!(revoked.status, "1");
        assert_eq!(audit_count(&db, &pat2, "UPDATE").await, 1);
        let dup = svc.revoke_mine(&pat2, 2).await.expect_err("重复吊销应 404");
        assert_eq!(dup.code, 404);
        assert_eq!(
            audit_count(&db, &pat2, "UPDATE").await,
            1,
            "重复吊销不得重复写审计"
        );
        let rotate_revoked = svc
            .rotate_ak(&pat_id, 1, ENC_KEY)
            .await
            .expect_err("无 AK 仍 404"); // 上一步已清空 AK，先验证 404 口径
        assert_eq!(rotate_revoked.code, 404);

        // 带 AK 的令牌被吊销后轮换 → 400 ak_revoked（不能换出不可用的新凭据）
        let third = svc
            .create(
                3,
                0,
                "b576_owner3",
                CreatePatDto {
                    name: "b576-pat3".to_string(),
                    scopes: vec!["system:config:list".to_string()],
                    expire_days: Some(30),
                    with_ak: Some(true),
                },
                &cfg,
                ENC_KEY,
            )
            .await
            .expect("创建第三个 PAT");
        let pat3 = third.pat.pat_id.clone();
        svc.revoke_by_admin(&pat3, 0).await.expect("管理员吊销");
        let err = svc
            .rotate_ak(&pat3, 3, ENC_KEY)
            .await
            .expect_err("已吊销令牌不得轮换");
        assert_eq!(err.code, 400);
    }
}
