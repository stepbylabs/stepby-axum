//! GDPR 被遗忘权 / 用户匿名化 Service 层。
//!
//! # 定位
//!
//! 平台级**数据治理动作**：把某个租户用户的个人身份信息（PII）不可逆地置换为匿名占位，
//! 释放其全局唯一登录键，并吊销其全部会话 / PAT / SSO 令牌，同时删除其派生的第三方
//! 登录绑定（`sys_oauth_user`）与 WebAuthn 通行密钥（`sys_user_credential`）。审计留痕
//! （`sys_oper_log` / `sys_logininfor`）**保留**——匿名化只处理 `sys_user` 主体与其
//! 派生的活跃凭据，不物理删除审计（否则被遗忘权会变成"抹掉操作痕迹"）。
//!
//! # 能力位（三层开关，单一事实源 = `governance::FEATURES`）
//!
//! 键 `privacy.user_erasure`，档位 `off | precheck | full`（默认 `off`）：
//! - `off`：端点表现为 **404**（与 `[sso].introspection_enabled` 同口径，不暴露"存在但被关"）；
//! - `precheck`：仅允许只读预检（dry-run）；执行端点仍 404；
//! - `full`：允许真正执行。
//!
//! 本能力位**不向租户解锁任何 perm**（注册表 `unlocked = &[]`）：匿名化是平台治理动作，
//! 只有平台管理员（`tenant_id == 0`）可触发；两条路由复用既有 `system:user:remove` perm。
//!
//! # 守卫顺序（任一不满足立即返回，fail-closed）
//!
//! ① 能力位档位不足 ⇒ `404`；② 非平台操作者（`operator_tid != 0`）⇒ `404`；
//! ③ 目标用户不存在 ⇒ `404`；④ 目标属平台租户（`tenant_id == 0`）或超管（`user_id == 1`）
//! ⇒ `400`（防止把平台管理员匿名化）。
//!
//! # 幂等
//!
//! 目标已是匿名化态（`user_name == "deleted_{user_id}"`）⇒ 直接返回报告，不重复写、不报错。

use std::sync::Arc;

use sea_orm::{
    ColumnTrait, DatabaseConnection, EntityTrait, PaginatorTrait, QueryFilter, Set,
    TransactionTrait,
};
use serde::Serialize;
use ts_rs::TS;
use utoipa::ToSchema;

use crate::common::constants::SUPER_ADMIN_USER_ID;
use crate::common::error::ServiceError;
use crate::common::features::{FeatureSet, mode_reaches};
use crate::config::Settings;
use crate::entity::sys_oauth_user::{Column as OAuthUserColumn, Entity as SysOauthUser};
use crate::entity::sys_pat::{Column as PatColumn, Entity as SysPat};
use crate::entity::sys_user::{ActiveModel as SysUserActiveModel, Model as SysUserModel};
use crate::entity::sys_user_credential::{
    Column as UserCredentialColumn, Entity as SysUserCredential,
};
use crate::repository::sys_user::SysUserRepository;
use crate::shared_store::SharedStore;

/// 能力位键（`governance::FEATURES` 单一事实源）。
pub const FEATURE_USER_ERASURE: &str = "privacy.user_erasure";
/// 预检所需最低档位。
pub const MODE_PRECHECK: &str = "precheck";
/// 执行所需最低档位。
pub const MODE_FULL: &str = "full";
/// 匿名化写闸租约（b204 P2-1）：整窗含 SSO token 全量吊销出站 + 字段置换事务，
/// 比 PAT 创建（30s）长；正常路径显式释放，TTL 只是持锁进程崩溃时的止损。
const ERASURE_LOCK_TTL_SECS: u64 = 60;

/// 将被匿名化的字段清单（预检与执行共用的**单一事实源**）。
///
/// 逐条枚举：只置换 PII / 凭据 / 状态字段，**不动** `user_id` / `dept_id` / `tenant_id`
/// / `create_by` / `create_time` / `user_type` 等非 PII 的结构与审计字段。
pub const ERASURE_FIELDS: &[&str] = &[
    "userName",
    "nickName",
    "email",
    "phonenumber",
    "sex",
    "avatar",
    "remark",
    "loginIp",
    // b328：**外部身份标识**必须一并清空。`scim_external_id` 是 IdP 侧的稳定标识，
    // 留着它等于给"已注销"的人留一把可重新关联的钥匙（SCIM 再同步时按 externalId
    // 匹配到该行即恢复身份），也是 GDPR 意义上的可再识别信息。
    "scimExternalId",
    // 最后登录时间与归属地区同属个人数据（与保留的审计流水是两件事：审计在 oper_log）。
    "loginDate",
    "countryCode",
    "password",
    "status",
    "delFlag",
    "updateBy",
    "updateTime",
];

/// 匿名化报告（预检与执行共用）。
#[derive(Debug, Clone, Serialize, TS, ToSchema)]
#[serde(rename_all = "camelCase")]
#[ts(
    export,
    rename = "UserErasureReport",
    export_to = "UserErasureReport.ts",
    rename_all = "camelCase"
)]
#[schema(as = UserErasureReport)]
pub struct UserErasureReport {
    /// 目标用户 ID
    pub user_id: i64,
    /// 目标用户当前登录名（预检 = 原值；执行后 = `deleted_{user_id}`）
    pub user_name: String,
    /// 目标是否已处于匿名化态（幂等命中时为 true）
    pub already_anonymized: bool,
    /// 将被 / 已被匿名化的字段清单（`ERASURE_FIELDS`）
    pub fields: Vec<String>,
    /// 受影响的有效 PAT 数（执行时将被吊销）
    pub pat_count: u64,
    /// 受影响的第三方登录绑定数（`sys_oauth_user`，执行时删除）
    pub sso_binding_count: u64,
    /// 受影响的 WebAuthn 通行密钥数（`sys_user_credential`，执行时删除）
    pub passkey_count: u64,
    /// 受影响的 Redis 在线会话数（best-effort；取不到按 0）
    pub online_session_count: u64,
    /// 上述计数是否**有不完整项**（b475）。
    ///
    /// 四个计数都是 best-effort（DB/共享态读失败按 0），但"0 个 PAT 将被吊销"与
    /// "PAT 数读不出来"在界面上长得一模一样——操作员会据此认为影响面很小而放行。
    /// 任一计数读取失败即置 `true`，前端必须在确认框里明示"计数不完整"。
    #[serde(default)]
    pub counts_incomplete: bool,
}

/// 用户匿名化 Service。
///
/// 依赖：`sys_user` 仓储、共享态存储（会话失效标记 + SSO 令牌全量吊销）、以及由
/// `config [features]` 净化解析出的**平台层能力集**（与启动注入同口径）。
///
/// b74 收口：原先还持有 `SsoService` 字段但**从不读取**（SSO 吊销早已收敛为
/// `store.revoke_all_for_user`），注释称"兼容既有构造方"而构造方只有 `state.rs` 一处
/// ⇒ 属假依赖，已删。
#[derive(Clone)]
pub struct UserErasureService {
    db: DatabaseConnection,
    store: Arc<dyn SharedStore>,
    user_repo: SysUserRepository,
    /// 平台层能力集（构造时按 `config.features` 净化解析；与 `initialize::init_feature_flags`
    /// 同源同口径，仅**不读进程级 OnceLock**，从而支持每实例（含集成测试）独立配置）。
    features: FeatureSet,
}

impl UserErasureService {
    pub fn new(db: DatabaseConnection, store: Arc<dyn SharedStore>, config: Arc<Settings>) -> Self {
        let features = FeatureSet::sanitized(config.features.0.clone());
        Self {
            user_repo: SysUserRepository::new(db.clone()),
            db,
            store,
            features,
        }
    }

    fn db(&self) -> &DatabaseConnection {
        &self.db
    }

    /// 守卫①：能力位档位不足 ⇒ 404（端点表现为"不存在"，与关闭态/无此功能等价）。
    fn ensure_mode(&self, mode: &str) -> Result<(), ServiceError> {
        if mode_reaches(&self.features, FEATURE_USER_ERASURE, mode) {
            Ok(())
        } else {
            Err(ServiceError::not_found(&crate::tr!(
                "error.user.erasure_disabled"
            )))
        }
    }

    /// 守卫②：平台专属（复刻 `SysTenantService::ensure_platform_operator` 语义，
    /// 但按本能力的口径统一以 **404** 隐藏端点存在性）。
    fn ensure_platform_operator(operator_tid: i64) -> Result<(), ServiceError> {
        if operator_tid == 0 {
            Ok(())
        } else {
            Err(ServiceError::not_found(&crate::tr!(
                "error.user.erasure_platform_only"
            )))
        }
    }

    /// 守卫③④：加载目标用户并拒绝平台用户 / 超管。
    async fn load_target(&self, user_id: i64) -> Result<SysUserModel, ServiceError> {
        let target = self
            .user_repo
            .base()
            .find_by_id(user_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.user.not_found")))?;
        // 平台用户（tenant_id == 0）或超管（user_id == 1）：拒绝（防止把平台管理员匿名化）
        if target.tenant_id == 0 || user_id == SUPER_ADMIN_USER_ID {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.user.erasure_forbidden"
            )));
        }
        Ok(target)
    }

    /// 目标是否已处于匿名化态（`user_name == "deleted_{id}"`）。
    fn is_anonymized(target: &SysUserModel) -> bool {
        target.user_name == Self::anonymized_user_name(target.user_id)
    }

    fn anonymized_user_name(user_id: i64) -> String {
        format!("deleted_{user_id}")
    }

    /// 受影响的有效 PAT 数（status='0'）。返回 `(计数, 是否读取失败)`。
    ///
    /// **同时按 `tenant_id` 收窄**（纵深防御）：`user_id` 已全局唯一、仅此一条件即无跨租户泄漏，
    /// 但按项目约定「按 biz_id 查询必须带 tenant_id 过滤」（审计器 R1 亦以此为准），
    /// 且显式过滤可防"未来 `user_id` 语义变化"时的静默放大。
    ///
    /// b475：读取失败不再只是 `warn` 后静默折 0——失败标记回传给报告（`counts_incomplete`），
    /// 否则"0 个 PAT 将被吊销"与"读不出来"在界面上不可区分。
    async fn count_active_pats(&self, user_id: i64, tenant_id: i64) -> (u64, bool) {
        SysPat::find()
            .filter(PatColumn::UserId.eq(user_id))
            .filter(PatColumn::TenantId.eq(tenant_id))
            .filter(PatColumn::Status.eq("0"))
            .count(self.db())
            .await
            .map(|n| (n, false))
            .unwrap_or_else(|e| {
                tracing::warn!(user_id, tenant_id, error = %e, "匿名化预检：统计 PAT 失败（计数不完整）");
                (0, true)
            })
    }

    /// 第三方登录绑定数（`sys_oauth_user`）。返回 `(计数, 是否读取失败)`。
    ///
    /// 同 [`Self::count_active_pats`]：并列 `tenant_id` 过滤（纵深防御 + 满足 R1 口径）。
    async fn count_sso_bindings(&self, user_id: i64, tenant_id: i64) -> (u64, bool) {
        SysOauthUser::find()
            .filter(OAuthUserColumn::UserId.eq(user_id))
            .filter(OAuthUserColumn::TenantId.eq(tenant_id))
            .count(self.db())
            .await
            .map(|n| (n, false))
            .unwrap_or_else(|e| {
                tracing::warn!(user_id, tenant_id, error = %e, "匿名化预检：统计第三方绑定失败（计数不完整）");
                (0, true)
            })
    }

    /// 通行密钥数（`sys_user_credential`）。返回 `(计数, 是否读取失败)`。
    ///
    /// 通行密钥是能绕过密码直接登录设备的活跃凭据，行内还含用户自定义名称 /
    /// 认证器公钥；擦除必须与 PAT、第三方绑定一起清理，不能只靠账号停用兜底。
    async fn count_passkeys(&self, user_id: i64, tenant_id: i64) -> (u64, bool) {
        SysUserCredential::find()
            .filter(UserCredentialColumn::UserId.eq(user_id))
            .filter(UserCredentialColumn::TenantId.eq(tenant_id))
            .count(self.db())
            .await
            .map(|n| (n, false))
            .unwrap_or_else(|e| {
                tracing::warn!(user_id, tenant_id, error = %e, "匿名化预检：统计通行密钥失败（计数不完整）");
                (0, true)
            })
    }

    /// 共享态存储在线会话数（SCAN `online:*` 全量 → 解析 `OnlineSession.user_id`）。
    /// 返回 `(计数, 是否读取失败)`。
    async fn count_online_sessions(&self, user_id: i64) -> (u64, bool) {
        let keys = match self.store.scan("online:*", None).await {
            Ok(k) => k,
            Err(e) => {
                tracing::warn!(user_id, error = %e, "匿名化预检：SCAN online:* 失败（计数不完整）");
                return (0, true);
            }
        };
        if keys.is_empty() {
            return (0, false);
        }
        let values: Vec<Option<String>> = match self.store.get_many(&keys).await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(user_id, error = %e, "匿名化预检：批量读取 online 失败（计数不完整）");
                return (0, true);
            }
        };
        let n = keys
            .iter()
            .zip(values.iter())
            .filter(|(_, v)| {
                v.as_deref()
                    .and_then(|j| {
                        serde_json::from_str::<crate::utils::crypto::OnlineSession>(j).ok()
                    })
                    .is_some_and(|s| s.user_id == user_id)
            })
            .count() as u64;
        (n, false)
    }

    /// 组装受影响关系计数。返回 `(pat, sso, passkey, online, counts_incomplete)`——
    /// 任一计数读取失败即 `counts_incomplete = true`（b475）。
    async fn collect_counts(&self, user_id: i64, tenant_id: i64) -> (u64, u64, u64, u64, bool) {
        let (pat, pat_incomplete) = self.count_active_pats(user_id, tenant_id).await;
        let (sso, sso_incomplete) = self.count_sso_bindings(user_id, tenant_id).await;
        let (passkeys, passkey_incomplete) = self.count_passkeys(user_id, tenant_id).await;
        let (online, online_incomplete) = self.count_online_sessions(user_id).await;
        (
            pat,
            sso,
            passkeys,
            online,
            pat_incomplete || sso_incomplete || passkey_incomplete || online_incomplete,
        )
    }

    fn fields() -> Vec<String> {
        ERASURE_FIELDS.iter().map(|s| (*s).to_string()).collect()
    }

    /// **只读预检**（dry-run）：返回将被匿名化的字段清单 + 受影响关系计数，**不产生任何写入**。
    ///
    /// 档位要求：≥ `precheck`。
    pub async fn anonymize_precheck(
        &self,
        user_id: i64,
        operator_tid: i64,
    ) -> Result<UserErasureReport, ServiceError> {
        self.ensure_mode(MODE_PRECHECK)?;
        Self::ensure_platform_operator(operator_tid)?;
        let target = self.load_target(user_id).await?;
        let (pat_count, sso_binding_count, passkey_count, online_session_count, counts_incomplete) =
            self.collect_counts(user_id, target.tenant_id).await;
        Ok(UserErasureReport {
            user_id,
            user_name: target.user_name.clone(),
            already_anonymized: Self::is_anonymized(&target),
            fields: Self::fields(),
            pat_count,
            sso_binding_count,
            passkey_count,
            online_session_count,
            counts_incomplete,
        })
    }

    /// **执行匿名化**（不可逆）。
    ///
    /// 档位要求：== `full`。字段置换严格限定在 [`ERASURE_FIELDS`]；关联凭据吊销复用既有
    /// 吊销机制（`pwd_ver` 会话失效标记 + `SsoService::revoke_user_sso_tokens` + `sys_pat` 吊销）；
    /// 审计表不物理删除。幂等：目标已匿名化态 ⇒ 直接返回报告。
    pub async fn anonymize_user(
        &self,
        user_id: i64,
        operator: &str,
        operator_tid: i64,
    ) -> Result<UserErasureReport, ServiceError> {
        // 守卫先于抢闸：能力位 / 平台专属是纯判定，快速失败，不必占用互斥键。
        self.ensure_mode(MODE_FULL)?;
        Self::ensure_platform_operator(operator_tid)?;
        // b204 P2-1：读目标 → 判幂等 → 撤权（全量 SSO token 吊销出站）→ 字段置换事务提交
        // 是一个"读-判断-写"决定。并发两次调用都读到"未匿名化"时会各自执行撤权与审计
        // （结果幂等但外部副作用重复）。按目标用户分片加原子闸覆盖整窗，释放置于提交之后，
        // 存储不可用 fail-closed（with_write_guard 内建）。
        let key = crate::common::write_guard::erasure_key(user_id);
        crate::common::write_guard::with_write_guard(
            &self.store,
            &key,
            ERASURE_LOCK_TTL_SECS,
            || ServiceError::new(429, crate::tr!("error.common.concurrent_conflict")),
            self.anonymize_user_locked(user_id, operator),
        )
        .await
    }

    /// `anonymize_user` 的闸内实现。**只能**经 [`Self::anonymize_user`] 调用——
    /// 直接调用会绕过写闸互斥（同 `SysPatService::create_locked` 纪律）。
    async fn anonymize_user_locked(
        &self,
        user_id: i64,
        operator: &str,
    ) -> Result<UserErasureReport, ServiceError> {
        let target = self.load_target(user_id).await?;

        // 幂等：已是匿名化态 ⇒ 不重复写、不报错
        if Self::is_anonymized(&target) {
            let (
                pat_count,
                sso_binding_count,
                passkey_count,
                online_session_count,
                counts_incomplete,
            ) = self.collect_counts(user_id, target.tenant_id).await;
            return Ok(UserErasureReport {
                user_id,
                user_name: target.user_name.clone(),
                already_anonymized: true,
                fields: Self::fields(),
                pat_count,
                sso_binding_count,
                passkey_count,
                online_session_count,
                counts_incomplete,
            });
        }

        let (pat_count, sso_binding_count, passkey_count, online_session_count, counts_incomplete) =
            self.collect_counts(user_id, target.tenant_id).await;

        // ① 会话失效（复用 delete_user / change_status 的同一出口）：
        //    `store.revoke_credentials` = 递增 `pwd_ver`（使已签发 JWT 在 auth 中间件被拒）
        //    + 全量吊销该用户 SSO 令牌（userinfo 只认绑定、不校验 pwd_ver）。
        //    fail-closed：写入失败则中止（不留"密码已清空但旧会话仍可用"的窗口）。
        //    b104：两条腿必须都在**破坏性写入之前**完成——匿名化后用户行已被改写，
        //    任何"先匿名化再撤权、失败只记日志"的顺序都无法重放，且旧 AT 在 TTL 内仍可
        //    换到身份（GDPR 语境下这是实质缺陷，不是理论窗口）。
        self.store
            .revoke_credentials(&user_id.to_string())
            .await
            .map_err(|e| {
                tracing::error!(user_id, error = %e, "匿名化前会话吊销失败（fail-closed 中止）");
                ServiceError::internal(&crate::tr!("error.user.erasure_revoke_failed"))
            })?;

        // ②+④ 字段置换与 PAT 吊销同事务（b102）：原实现两次独立提交，用户行匿名化成功而
        // PAT 更新失败时仍返回成功报告，匿名化用户的 PAT 继续可用（越权面）。两者同在
        // 一个 DB 上，没有任何理由分开提交；SSO 吊销（外部共享态）留在事务之后。
        let txn = self
            .db
            .begin()
            .await
            .map_err(|e| ServiceError::internal("开启事务失败").with_source(e))?;
        let now = crate::common::datetime::now_naive();
        // b579：快照版本先固化；匿名化只写显式擦除列 + 状态/审计列，不整行回写旁路列。
        let snapshot_update_time = target.update_time;
        let am: SysUserActiveModel = SysUserActiveModel {
            user_name: Set(Self::anonymized_user_name(user_id)),
            nick_name: Set("已注销用户".to_string()),
            email: Set(None),
            phonenumber: Set(None),
            sex: Set(None),
            avatar: Set(None),
            remark: Set(None),
            login_ip: Set(None),
            // b328：外部身份标识 / 最后登录时间 / 归属地区——与 ERASURE_FIELDS 同步
            scim_external_id: Set(None),
            login_date: Set(None),
            country_code: Set(None),
            password: Set(None),
            status: Set(Some("1".to_string())),
            del_flag: Set(Some("2".to_string())),
            update_by: Set(Some(operator.to_string())),
            update_time: Set(Some(now)),
            ..Default::default()
        };
        // b473：匿名化是不可逆的"擦除身份"动作，`sys_user` 台账 Governance 覆盖 UPDATE。
        // 此前只有 `tracing::warn!`——日志不是审计：谁在何时擦除了哪个账号，事后无法从
        // `sys_audit_change` 对账。快照只记主键与置位后的字段（record_change 内部对敏感列打码）。
        let before_snapshot =
            crate::common::audit_snapshot::snapshot_or_null(&target, "user_erasure_before");
        let changed = crate::service::sys_user_service::update_user_if_snapshot_unchanged(
            &txn,
            user_id,
            snapshot_update_time,
            am,
        )
        .await?;
        if changed != 1 {
            let miss =
                crate::service::sys_user_service::classify_user_write_miss(&txn, user_id).await?;
            return Err(match miss {
                crate::service::sys_user_service::UserWriteMiss::Conflict => {
                    ServiceError::conflict(&crate::tr!("error.user.conflict"))
                }
                crate::service::sys_user_service::UserWriteMiss::NotFound => {
                    ServiceError::not_found(&crate::tr!("error.user.not_found"))
                }
            });
        }
        let saved = crate::entity::sys_user::Entity::find_by_id(user_id)
            .one(&txn)
            .await?
            .ok_or_else(|| ServiceError::conflict(&crate::tr!("error.user.conflict")))?;
        let after_snapshot =
            crate::common::audit_snapshot::snapshot_or_null(&saved, "user_erasure_after");
        crate::service::sys_audit_change_service::record_change(
            &txn,
            "sys_user",
            &user_id.to_string(),
            crate::service::sys_audit_change_service::ACTION_UPDATE,
            Some(before_snapshot),
            Some(after_snapshot),
            crate::service::sys_audit_change_service::resolve_operator(&txn, None, Some(operator))
                .await,
        )
        .await?;

        // 立即吊销该用户全部 PAT（status '0' → '1'）。与计数同一口径：并列 tenant_id 过滤
        // （纵深防御，防"未来 user_id 语义变化"时放大撤销面）。
        let pat_revoked = SysPat::update_many()
            .col_expr(PatColumn::Status, sea_orm::sea_query::Expr::value("1"))
            .filter(PatColumn::UserId.eq(user_id))
            .filter(PatColumn::TenantId.eq(target.tenant_id))
            .filter(PatColumn::Status.eq("0"))
            .exec(&txn)
            .await?
            .rows_affected;
        // b535：第三方登录绑定与 WebAuthn 通行密钥都是**活跃登录凭据**，且行内带
        // provider_user_id / 认证器名称与公钥等可识别信息。旧实现只吊销 Redis SSO
        // 令牌，绑定行仍在：外部身份被永久占住（无法再绑定到新账号，回调报 bind_taken），
        // 通行密钥也能继续在登录页被枚举，与确认框"即时吊销全部凭据 / 第三方登录绑定"
        // 的承诺不符。与主体匿名化同事务物理删除，防"人已擦除、凭据行还在"。
        let sso_bindings_deleted = SysOauthUser::delete_many()
            .filter(OAuthUserColumn::UserId.eq(user_id))
            .filter(OAuthUserColumn::TenantId.eq(target.tenant_id))
            .exec(&txn)
            .await?
            .rows_affected;
        let passkeys_deleted = SysUserCredential::delete_many()
            .filter(UserCredentialColumn::UserId.eq(user_id))
            .filter(UserCredentialColumn::TenantId.eq(target.tenant_id))
            .exec(&txn)
            .await?
            .rows_affected;
        // ②.5 b400：提问原文与按其生成的 SQL 属**可识别内容**（常含人名/订单号/手机号），
        //      被遗忘权要求清掉。刻意**不**调 `user_private_data::purge`：擦除的既有契约是
        //      "身份匿名化 + 停用 + 审计留痕保留"，其中 PAT 的停用态（status='1' 且行仍在）
        //      由 `integration_tests::user_erasure` 里"匿名化应即时吊销该用户全部 PAT"的可证伪断言钉住，purge 会物理删行、把契约改成
        //      "凭据消失"。所以这里只清内容，不动其他关联与凭据。
        let ai_history_purged = crate::ai::service::purge_user_history(&txn, &[user_id]).await?;
        txn.commit()
            .await
            .map_err(|e| ServiceError::internal("提交事务失败").with_source(e))?;
        if pat_revoked > 0 {
            tracing::info!(user_id, pat_revoked, "匿名化：PAT 已吊销");
        }
        if sso_bindings_deleted > 0 {
            tracing::info!(
                user_id,
                sso_bindings_deleted,
                "匿名化：第三方登录绑定已清理"
            );
        }
        if passkeys_deleted > 0 {
            tracing::info!(user_id, passkeys_deleted, "匿名化：通行密钥已清理");
        }
        if ai_history_purged > 0 {
            tracing::info!(user_id, ai_history_purged, "匿名化：AI 查询历史已清理");
        }

        tracing::warn!(
            user_id,
            operator,
            pat_count,
            sso_binding_count,
            passkey_count,
            online_session_count,
            counts_incomplete,
            "用户已匿名化（GDPR 被遗忘权；审计留痕保留）"
        );

        Ok(UserErasureReport {
            user_id,
            user_name: Self::anonymized_user_name(user_id),
            already_anonymized: false,
            fields: Self::fields(),
            pat_count,
            sso_binding_count,
            passkey_count,
            online_session_count,
            counts_incomplete,
        })
    }
}

#[cfg(test)]
mod tests {
    /// b204 P2-1：匿名化的"读目标 → 判幂等 → 撤权 → 事务提交"整窗必须被写闸包住，
    /// 且闸内实现只允许被公开入口调用一次（多一处调用 = 多一条绕闸路径）。
    /// 形状锁针对的是源码结构本身——行为层由 write_guard 的 cancelled_future / 抢占测试覆盖。
    #[test]
    fn anonymize_user_is_the_only_entry_into_the_erasure_guard() {
        // 截到测试模块之前——否则下面测试里对 erasure_key 的调用会污染计数
        const FULL: &str = include_str!("user_erasure_service.rs");
        let src = FULL
            .split("#[cfg(test)]")
            .next()
            .expect("测试模块边界必须存在");
        assert_eq!(
            src.matches("anonymize_user_locked(").count(),
            2,
            "闸内实现只允许定义 + 公开入口一处调用"
        );
        assert_eq!(
            src.matches("with_write_guard(").count(),
            1,
            "匿名化写闸只允许抢一次"
        );
        assert_eq!(
            src.matches("erasure_key(").count(),
            1,
            "锁键必须由 erasure_key 单点派生"
        );

        let start = src
            .find("pub async fn anonymize_user(")
            .expect("公开入口必须存在");
        let boundary = src[start..]
            .find("`anonymize_user` 的闸内实现")
            .expect("公开入口与闸内实现的边界注释必须存在")
            + start;
        let body = &src[start..boundary];
        assert!(
            body.len() > 300,
            "公开入口函数体切片异常（长度 {}）",
            body.len()
        );
        assert!(
            body.contains("with_write_guard("),
            "抢锁必须发生在公开入口内"
        );
        assert!(
            body.contains("erasure_key(user_id)"),
            "锁键必须按目标用户分片"
        );
        assert!(
            body.find("with_write_guard(").unwrap() < body.find("anonymize_user_locked(").unwrap(),
            "必须先抢闸再调用闸内实现（顺序反了等于没闸）"
        );
        // 守卫必须先于抢闸（纯判定快速失败，不占锁）
        assert!(
            body.find("ensure_mode(").unwrap() < body.find("with_write_guard(").unwrap(),
            "能力位守卫必须早于抢闸"
        );
    }

    #[test]
    fn erasure_key_is_user_scoped() {
        assert_eq!(
            crate::common::write_guard::erasure_key(42),
            "lock:erasure:42",
            "锁键按目标用户分片，不同用户互不阻塞"
        );
        assert_ne!(
            crate::common::write_guard::erasure_key(42),
            crate::common::write_guard::erasure_key(43),
        );
    }

    /// b535：擦除必须清理第三方登录绑定与通行密钥（两者都是活跃凭据 + 可识别信息），
    /// 且删除语句必须在字段置换事务内并带 tenant_id 纵深过滤。
    #[test]
    fn erasure_purges_oauth_bindings_and_passkeys_inside_txn() {
        const FULL: &str = include_str!("user_erasure_service.rs");
        let src = FULL
            .split("#[cfg(test)]")
            .next()
            .expect("测试模块边界必须存在");
        let body = crate::common::prod_scan::fn_body(
            &crate::common::prod_scan::squeezed_prod_view("src/service/user_erasure_service.rs"),
            "async fn anonymize_user_locked",
        )
        .expect("必须存在闸内实现");
        let commit_at = body.find("txn.commit()").expect("事务提交点必须存在");
        let delete_oauth = body
            .find("SysOauthUser::delete_many()")
            .expect("擦除必须删除第三方登录绑定");
        let delete_passkey = body
            .find("SysUserCredential::delete_many()")
            .expect("擦除必须删除通行密钥");
        assert!(delete_oauth < commit_at && delete_passkey < commit_at);
        assert_eq!(
            body.matches("OAuthUserColumn::TenantId.eq(target.tenant_id)")
                .count(),
            1,
            "第三方绑定删除必须带 tenant_id 过滤"
        );
        assert_eq!(
            body.matches("UserCredentialColumn::TenantId.eq(target.tenant_id)")
                .count(),
            1,
            "通行密钥删除必须带 tenant_id 过滤"
        );
        assert!(
            src.contains("pub passkey_count: u64"),
            "字段名需保持 passkey_count 供 TS/serde 生成"
        );
    }

    /// b579：匿名化字段置换必须与平台用户写路径共用快照 CAS，且不得回退无条件 update。
    #[test]
    fn b579_anonymize_user_uses_snapshot_cas() {
        let full = include_str!("user_erasure_service.rs");
        let prod = full.split("#[cfg(test)]").next().unwrap_or("");
        assert!(!prod.contains("am.update(&txn)"));
        assert!(
            !prod.contains("target.clone().into()"),
            "匿名化不得整行 Model.into() 回写旁路列（登录信息等）"
        );
        assert!(prod.contains("update_user_if_snapshot_unchanged("));
        assert!(prod.contains("classify_user_write_miss("));
        assert!(prod.contains("let snapshot_update_time = target.update_time;"));
    }
}
