// stepby-axum/src/service/sys_tenant_domain_service.rs
//! 租户域名绑定服务（多租户 Phase 3 域名链路，文档 §27.7 / §29.6）
//!
//! 链路定位：TLS 与 host 路由交 Nginx/网关；网关解析域名后注入内部头
//! `X-Tenant-Code`，后端仅信任可信反代来源（见 `middleware::tenant_host`）。
//! 本服务负责域名绑定台账的读写、DNS TXT 校验、host→tid 解析回源与缓存失效。
//!
//! 关键语义：
//! - `domain` **全局唯一**（唯一索引不分软删，历史占用同样拦截）→ 占用探测用
//!   `find_by_domain_any`（含软删行）；
//! - 域名类型 `domain_type`：`'0'` 子域名（平台分配，免 DNS 验证）/ `'1'` 自定义域名
//!   （需 DNS TXT 验证 `_stepby-verify.{domain}` = verify_token）；
//! - **操作者范围由能力位 `tenant.domain_self_service` 决定**（见 `DomainScope`）：
//!   - 关闭态（默认 = 现状）：域名管理整体平台专属，租户操作者一律 **403**；
//!   - 开启态（平台 `[features]` ∩ 租户套餐两层均非 `off`）：**平台操作者**可管理全部租户域名；
//!     **租户操作者**仅可管理本租户域名，且只能**新增自定义域名**（子域名由平台分配，
//!     否则租户可无验证占用任意主机名 ⇒ host→tid 劫持）；
//! - 缓存：`tenant:host:{domain}`（域名→tid，TTL 300s），miss 回源后回填，
//!   未命中不缓存（负缓存缺失）。

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use chrono::NaiveDateTime;
use sea_orm::sea_query::Expr;
use sea_orm::*;
use serde::{Deserialize, Serialize};
use ts_rs::TS;
use utoipa::ToSchema;

use crate::common::datetime::{self, now_naive};
use crate::common::error::ServiceError;
use crate::common::tenant::tenant_allowed;
use crate::entity::sys_tenant_domain::{
    ActiveModel as DomainActiveModel, Column as DomainColumn, Entity as SysTenantDomain,
    Model as DomainModel,
};
use crate::repository::sys_tenant::SysTenantRepository;
use crate::repository::sys_tenant_domain::SysTenantDomainRepository;
use crate::shared_store::SharedStore;
use crate::utils::dns_txt::{self, DnsError};

/// 域名→tid 缓存 TTL（秒）
const DOMAIN_CACHE_TTL_SECS: i64 = 300;
/// DNS TXT 查询超时（秒）
const DNS_TXT_TIMEOUT_SECS: u64 = 5;
/// 子域名类型标记
const DOMAIN_TYPE_SUBDOMAIN: &str = "0";
/// 自定义域名类型标记
const DOMAIN_TYPE_CUSTOM: &str = "1";
/// 租户域名自助能力位键（注册表见 `common::features::KNOWN_FEATURES`）
pub const FEATURE_DOMAIN_SELF_SERVICE: &str = "tenant.domain_self_service";

/// `tenant:host:{domain}` 键名（域名 → tid）——单一事实源。
///
/// `pub(crate)`：b285 起 `SysTenantService::remove` 级联软删域名后也要按同一键名失效
/// host 缓存（否则已删租户的域名在 300s TTL 内仍解析到旧 tid）。键构造只允许此一处，
/// 复制 `"tenant:host:"` 前缀到第二处就是给未来漂移留口子。
pub(crate) fn domain_host_key(domain: &str) -> String {
    format!("tenant:host:{}", domain)
}

/// 域名管理的**操作者数据范围**（由能力位解析得出，是所有接口的唯一准入判据）。
///
/// 「关闭态即现状」：能力位 `off` 时租户操作者拿不到 [`DomainScope::Tenant`]，
/// 一律 403；平台操作者不受能力位影响（恒 [`DomainScope::Platform`]）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DomainScope {
    /// 平台操作者：可见/可写全部租户的域名
    Platform,
    /// 租户操作者（能力位开启）：**仅**本租户域名
    Tenant(i64),
}

impl DomainScope {
    /// 该范围是否允许触达 `resource_tid` 归属的资源（复用 `common::tenant::tenant_allowed`）
    fn allows(self, resource_tid: i64) -> bool {
        match self {
            DomainScope::Platform => true,
            DomainScope::Tenant(tid) => tenant_allowed(tid, resource_tid),
        }
    }
}

/// 跨租户越权（域名归属与操作者租户不一致）——显式 403，**禁止静默降级**
fn cross_tenant_denied() -> ServiceError {
    ServiceError::forbidden(&crate::tr!("error.tenant.domain_cross_tenant"))
}

/// 由能力集解析操作者范围（纯函数，便于单测；唯一准入判据，调用点 [`SysTenantDomainService::resolve_scope`]）
///
/// - `operator_tid == 0` ⇒ 平台（不受能力位影响）；
/// - 否则需 `tenant.domain_self_service` 非 `off`，否则 403（关闭态即现状）。
fn scope_from_features(
    operator_tid: i64,
    features: &crate::common::features::FeatureSet,
) -> Result<DomainScope, ServiceError> {
    if operator_tid == 0 {
        return Ok(DomainScope::Platform);
    }
    if features.is_on(FEATURE_DOMAIN_SELF_SERVICE) {
        Ok(DomainScope::Tenant(operator_tid))
    } else {
        Err(ServiceError::forbidden(&crate::tr!(
            "error.tenant.domain_platform_only"
        )))
    }
}

/// 由范围推导「列表实际过滤值」（纯函数，便于单测；调用点 [`SysTenantDomainService::list`]）
///
/// 租户范围内**显式传入他租户 id 一律 403**——不静默降级为"忽略参数"，
/// 否则越权尝试会被伪装成一次正常空列表（违反"禁止静默降级"硬约束）。
fn effective_list_filter(
    scope: DomainScope,
    requested: Option<i64>,
) -> Result<Option<i64>, ServiceError> {
    match scope {
        DomainScope::Platform => Ok(requested),
        DomainScope::Tenant(tid) => {
            if let Some(r) = requested
                && r != tid
            {
                return Err(cross_tenant_denied());
            }
            Ok(Some(tid))
        }
    }
}

/// 租户范围内的**写入归属守卫**（纯函数，便于单测；调用点 [`SysTenantDomainService::add`]）
///
/// 两条约束缺一不可：
/// ① 归属租户必须等于自身（`dto.tenant_id` 来自请求体，不可信）；
/// ② 只能是自定义域名（子域名免 DNS 验证，放给租户等于允许其无验证占用任意主机名）。
fn ensure_tenant_write_allowed(
    scope: DomainScope,
    dto_tenant_id: i64,
    domain_type: &str,
) -> Result<(), ServiceError> {
    let DomainScope::Tenant(tid) = scope else {
        return Ok(());
    };
    if dto_tenant_id != tid {
        return Err(cross_tenant_denied());
    }
    if domain_type != DOMAIN_TYPE_CUSTOM {
        return Err(ServiceError::bad_request(&crate::tr!(
            "error.tenant.domain_subdomain_platform_only"
        )));
    }
    Ok(())
}

// ==================== DTO / Vo ====================

/// 租户域名视图
#[derive(Debug, Clone, Serialize, TS, ToSchema)]
#[serde(rename_all = "camelCase")]
#[ts(export, rename = "TenantDomainVo", rename_all = "camelCase")]
#[schema(as = TenantDomainVo)]
pub struct TenantDomainVo {
    pub domain_id: i64,
    pub tenant_id: i64,
    /// 归属租户名（缺失为空）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_name: Option<String>,
    pub domain: String,
    /// '0' 子域名 / '1' 自定义域名
    pub domain_type: String,
    /// '0' 主域名 / '1' 附加域名
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_primary: Option<String>,
    /// '0' 待验证 / '1' 已验证 / '2' 验证失败
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verify_status: Option<String>,
    /// DNS TXT 校验 token（归属租户与平台可见——`list` 已按 `DomainScope` 行级收窄，
    /// 租户只会拿到本租户行，且租户需据它配置 TXT 记录）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verify_token: Option<String>,
    /// 验证通过时间
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "datetime::serialize_opt",
        deserialize_with = "datetime::deserialize_opt"
    )]
    pub verified_at: Option<NaiveDateTime>,
    /// '0' 启用 / '1' 停用
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub create_by: Option<String>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "datetime::serialize_opt",
        deserialize_with = "datetime::deserialize_opt"
    )]
    pub create_time: Option<NaiveDateTime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub update_by: Option<String>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "datetime::serialize_opt",
        deserialize_with = "datetime::deserialize_opt"
    )]
    pub update_time: Option<NaiveDateTime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remark: Option<String>,
}

/// DNS TXT 验证结果
#[derive(Debug, Clone, Serialize, TS, ToSchema)]
#[serde(rename_all = "camelCase")]
#[ts(export, rename = "TenantDomainVerifyVo", rename_all = "camelCase")]
#[schema(as = TenantDomainVerifyVo)]
pub struct TenantDomainVerifyVo {
    pub domain_id: i64,
    /// 归属租户 ID（审计 target_tenant_id 用）
    pub tenant_id: i64,
    pub domain: String,
    /// 是否验证通过
    pub verified: bool,
    /// 验证后状态：'1' 已验证 / '2' 验证失败
    pub verify_status: String,
    /// 需配置的 TXT 记录名
    pub txt_record: String,
    /// 需配置的 TXT 记录值（仅平台操作者可见）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub txt_value: Option<String>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "datetime::serialize_opt",
        deserialize_with = "datetime::deserialize_opt"
    )]
    pub verified_at: Option<NaiveDateTime>,
}

/// 新增域名 DTO
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TenantDomainAddDto)]
pub struct TenantDomainAddDto {
    /// 归属租户 ID
    pub tenant_id: i64,
    /// 绑定域名（小写、去端口）
    pub domain: String,
    /// '0' 子域名 / '1' 自定义域名
    pub domain_type: String,
    /// '0' 主域名 / '1' 附加域名（缺省：该租户首个域名自动为主域名）
    #[serde(default)]
    pub is_primary: Option<String>,
    #[serde(default)]
    pub remark: Option<String>,
}

/// 域名启停 DTO
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TenantDomainStatusDto)]
pub struct TenantDomainStatusDto {
    pub domain_id: i64,
    /// '0' 启用 / '1' 停用
    pub status: String,
}

/// 按域名 ID 定位 DTO（设为主域名）
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TenantDomainIdDto)]
pub struct TenantDomainIdDto {
    pub domain_id: i64,
}

// ==================== Service ====================

/// 租户域名服务
#[derive(Clone)]
pub struct SysTenantDomainService {
    db: DatabaseConnection,
    /// 共享态存储（host 缓存 `tenant:host:{domain}` 的 GET/SETEX/DEL 统一走此抽象）
    store: Arc<dyn SharedStore>,
    domain_repo: SysTenantDomainRepository,
    tenant_repo: SysTenantRepository,
    /// 全局配置（`[acme]` 证书需求输出集成点；默认 `off` ⇒ 不发任何出站请求）
    config: std::sync::Arc<crate::config::Settings>,
}

impl SysTenantDomainService {
    pub fn new(
        db: DatabaseConnection,
        store: Arc<dyn SharedStore>,
        config: std::sync::Arc<crate::config::Settings>,
    ) -> Self {
        Self {
            domain_repo: SysTenantDomainRepository::new(db.clone()),
            tenant_repo: SysTenantRepository::new(db.clone()),
            db,
            store,
            config,
        }
    }

    fn db(&self) -> &DatabaseConnection {
        &self.db
    }

    /// b576：事务错误统一映射——保留闭包内业务错误，连接层折 500 `tx_failed` 并保留 source。
    fn map_domain_tx_error(e: sea_orm::TransactionError<ServiceError>) -> ServiceError {
        match e {
            sea_orm::TransactionError::Transaction(se) => se,
            sea_orm::TransactionError::Connection(db_err) => {
                tracing::error!("租户域名事务连接错误: {}", db_err);
                ServiceError::internal(&crate::tr!("error.common.tx_failed")).with_source(db_err)
            }
        }
    }

    /// 推送「证书需求」事件（`[acme]` 集成点，默认 `off` = 不发）。
    ///
    /// 只在**状态迁移**处调用（验证通过 ⇒ `cert.issue`；已验证域名被删 ⇒ `cert.remove`），
    /// 因此天然幂等、无需缓存去重。推送失败只打 WARN，**绝不影响**域名业务本身。
    async fn emit_cert_event(&self, event: &'static str, model: &DomainModel) {
        // 快速路径：`off`（默认）时连租户查询都省掉
        if self.config.acme.effective_webhook().is_none() {
            return;
        }
        let tenant_code = self
            .tenant_repo
            .find_by_id_any(model.tenant_id)
            .await
            .ok()
            .flatten()
            .map(|t| t.tenant_code);
        crate::service::acme_service::spawn_emit(
            self.config.acme.clone(),
            event,
            model.domain.clone(),
            model.tenant_id,
            tenant_code,
            model.verify_status.clone().unwrap_or_default(),
        );
    }

    /// 解析操作者的数据范围（**域名管理的唯一准入判据**）。
    ///
    /// - `operator_tid == 0`：平台操作者恒放行（不受能力位影响）；
    /// - `operator_tid != 0`：需该租户**有效能力集**（平台 `[features]` 天花板 ∩ 套餐
    ///   `features`）中 `tenant.domain_self_service` 非 `off`；否则 403（= 关闭态即现状）。
    ///
    /// 平台层未开启时，租户侧无论套餐怎么写都不生效（见 `FeatureSet::narrowed_by`），
    /// 因此本函数不构成新的越权面。
    async fn resolve_scope(&self, operator_tid: i64) -> Result<DomainScope, ServiceError> {
        if operator_tid == 0 {
            return Ok(DomainScope::Platform);
        }
        let features =
            crate::service::sys_tenant_service::tenant_features_conn(self.db(), operator_tid)
                .await?;
        scope_from_features(operator_tid, &features)
    }

    // ---------- 查询 ----------

    /// 域名列表（范围见 `DomainScope`）：
    /// - 平台操作者（tid=0）：可按 `tenant_id` 过滤，不过滤则全量；
    /// - 租户操作者（tid≠0，能力位开启）：**仅本租户**；显式传入他租户 id 一律 **403**
    ///   （显式越权不静默降级为"忽略参数"）；
    /// - 能力位关闭：租户操作者 **403**（不降级为"只读本租户"，避免域名清单成为
    ///   无授权信息面）。
    pub async fn list(
        &self,
        tenant_id: Option<i64>,
        operator_tid: i64,
    ) -> Result<Vec<TenantDomainVo>, ServiceError> {
        let effective = effective_list_filter(self.resolve_scope(operator_tid).await?, tenant_id)?;
        let rows = self.domain_repo.list(effective).await?;
        let ids: Vec<i64> = {
            let mut v: Vec<i64> = rows.iter().map(|r| r.tenant_id).collect();
            v.sort_unstable();
            v.dedup();
            v
        };
        let name_map: HashMap<i64, String> = self
            .tenant_repo
            .find_name_map(&ids)
            .await?
            .into_iter()
            .collect();
        Ok(rows.into_iter().map(|m| to_vo(&m, &name_map)).collect())
    }

    // ---------- 写操作 ----------

    /// 新增域名绑定（范围见 `DomainScope`）
    ///
    /// 租户操作者额外两条守卫（缺一不可）：
    /// ① 归属租户必须等于自身（`dto.tenant_id` 由前端传入，不可信）；
    /// ② 只能新增**自定义域名**（`domain_type = '1'`）——子域名是平台分配的免验证类型，
    ///    放给租户等于允许其无验证占用任意主机名（host→tid 劫持）。
    pub async fn add(
        &self,
        dto: TenantDomainAddDto,
        operator: &str,
        operator_tid: i64,
    ) -> Result<TenantDomainVo, ServiceError> {
        // b451：`add` 是「读同租户主域名 → 判 is_primary 归属 → 插入」，而数据库侧
        // **没有任何约束**能表达"每租户至多一个主域名"（唯一索引只管 domain 全局唯一）。
        // 真机 8 线程实测：6 个请求同时成功，同一租户落下 6 个 `is_primary='0'` 行。
        //
        // 锁必须抢在**任何校验读之前**——否则"读到 None 就判我没主域名"的那份快照
        // 仍可能在锁外取得（write_guard 契约第 1 条：锁覆盖整个读-判断-写窗口）。
        // 按目标租户分片：互斥的是同一租户的主域名归属，跨租户互不相关。
        let key = crate::common::write_guard::tenant_domain_key(dto.tenant_id);
        crate::common::write_guard::with_write_guard(
            &self.store,
            &key,
            crate::common::write_guard::TENANT_DOMAIN_LOCK_TTL_SECS,
            || ServiceError::new(429, crate::tr!("error.common.concurrent_conflict")),
            self.add_locked(dto, operator, operator_tid),
        )
        .await
    }

    /// [`Self::add`] 的闸内实现。**只能**经 `add` 调用——直接调用会绕过
    /// 「主域名归属判定与插入」的互斥（b451 TOCTOU）。
    async fn add_locked(
        &self,
        dto: TenantDomainAddDto,
        operator: &str,
        operator_tid: i64,
    ) -> Result<TenantDomainVo, ServiceError> {
        let scope = self.resolve_scope(operator_tid).await?;

        let domain_type = dto.domain_type.trim();
        if domain_type != DOMAIN_TYPE_SUBDOMAIN && domain_type != DOMAIN_TYPE_CUSTOM {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.tenant.domain_invalid"
            )));
        }
        ensure_tenant_write_allowed(scope, dto.tenant_id, domain_type)?;

        // 归属租户必须存在且未删除
        let tenant = self
            .tenant_repo
            .find_active_by_id(dto.tenant_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.tenant.not_found")))?;

        let domain = normalize_domain(&dto.domain);
        validate_domain(&domain)?;

        // b352：remark 列宽 VARCHAR(500)，零长度已滤（b351 B3），上限此前裸放行——
        // 超长经 MySQL STRICT 折成 500，租户侧只剩一句笼统报错（对齐 sso validate_logo_uri
        // 的 chars().count() 口径，字符数而非字节数）。
        if dto
            .remark
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_some_and(|s| s.chars().count() > 500)
        {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.tenant.domain_remark_too_long"
            )));
        }

        // 同域名的既有行（唯一索引 `uk_sys_tenant_domain_domain` **不含 del_flag**，
        // 软删行同样占着键值）——三种情形三种结局，不能合并成一句"已占用"：
        //   ① 活跃行 ⇒ 400 冲突（真的被占着）；
        //   ② 软删行且**属于本租户** ⇒ 复活该行：否则"删错了就永久拿不回来"，
        //      而管理端已看不到那行，用户只能改库（b128 立项缺陷）；
        //   ③ 软删行属于**其他租户** ⇒ 仍 400：域名归属不因"上家删过"而释放
        //      （反劫持口径，与 OAuth client_id 的 v2-K4 同族，不得放宽）。
        let deleted_revivable = match self.domain_repo.find_by_domain_any(&domain).await? {
            None => None,
            Some(m) if m.del_flag.as_deref() != Some("2") => {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.tenant.domain_conflict"
                )));
            }
            Some(m) if m.tenant_id != dto.tenant_id => {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.tenant.domain_taken_by_other_tenant"
                )));
            }
            Some(m) => Some(m),
        };

        let existing_primary = self
            .domain_repo
            .find_primary_by_tenant(dto.tenant_id)
            .await?;
        let is_primary = match dto.is_primary.as_deref() {
            Some("0") => {
                if existing_primary.is_some() {
                    return Err(ServiceError::bad_request(&crate::tr!(
                        "error.tenant.domain_primary_forbidden"
                    )));
                }
                "0".to_string()
            }
            Some("1") => "1".to_string(),
            Some(_) => {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.tenant.domain_invalid"
                )));
            }
            None => {
                if existing_primary.is_none() {
                    "0".to_string()
                } else {
                    "1".to_string()
                }
            }
        };

        // 子域名由平台分配、免 DNS 验证；自定义域名需 TXT 验证
        let (verify_status, verify_token, verified_at) = if domain_type == DOMAIN_TYPE_SUBDOMAIN {
            ("1".to_string(), None, Some(now_naive()))
        } else {
            (
                "0".to_string(),
                Some(uuid::Uuid::new_v4().simple().to_string()),
                None,
            )
        };

        let now = now_naive();

        // ② 同租户软删行复活：重置验证态与主域名标记（DNS 记录可能已改，必须重新验证），
        // 保留原主键与 create_*（审计按主键归并到同一条绑定历史）。
        if let Some(existing) = deleted_revivable {
            // b576：显式列更新 + update_time 快照 CAS + del_flag='2' 过滤。
            // 不把 existing 整行转 ActiveModel 回写（跨服务租户恢复/并发状态写会覆盖字段）。
            let existing_snapshot = existing.clone();
            let snapshot_update_time = existing.update_time;
            let remark_value = dto.remark.filter(|s| !s.trim().is_empty());
            let db = self.domain_repo.base().db().clone();
            let operator_owned = operator.to_string();
            let domain_type_owned = domain_type.to_string();
            let verify_status_owned = verify_status.clone();
            let model = db
                .transaction::<_, DomainModel, ServiceError>(|txn| {
                    let audit_before = existing_snapshot.clone();
                    let operator_owned = operator_owned.clone();
                    let domain_type_owned = domain_type_owned.clone();
                    let verify_status_owned = verify_status_owned.clone();
                    let verify_token = verify_token.clone();
                    let is_primary = is_primary.clone();
                    let remark_value = remark_value.clone();
                    Box::pin(async move {
                        let time_filter = match snapshot_update_time {
                            Some(t) => DomainColumn::UpdateTime.eq(t),
                            None => DomainColumn::UpdateTime.is_null(),
                        };
                        let changed = SysTenantDomain::update_many()
                            .col_expr(DomainColumn::DomainType, Expr::value(domain_type_owned))
                            .col_expr(DomainColumn::IsPrimary, Expr::value(Some(is_primary)))
                            .col_expr(
                                DomainColumn::VerifyStatus,
                                Expr::value(Some(verify_status_owned)),
                            )
                            .col_expr(DomainColumn::VerifyToken, Expr::value(verify_token))
                            .col_expr(DomainColumn::VerifiedAt, Expr::value(verified_at))
                            .col_expr(DomainColumn::Status, Expr::value(Some("0".to_string())))
                            .col_expr(DomainColumn::DelFlag, Expr::value(Some("0".to_string())))
                            .col_expr(
                                DomainColumn::UpdateBy,
                                Expr::value(Some(operator_owned.clone())),
                            )
                            .col_expr(DomainColumn::UpdateTime, Expr::value(now))
                            .col_expr(DomainColumn::Remark, Expr::value(remark_value))
                            .filter(DomainColumn::DomainId.eq(audit_before.domain_id))
                            .filter(DomainColumn::TenantId.eq(audit_before.tenant_id))
                            .filter(DomainColumn::DelFlag.eq("2"))
                            .filter(time_filter)
                            .exec(txn)
                            .await?
                            .rows_affected;
                        if changed != 1 {
                            return Err(ServiceError::bad_request(&crate::tr!(
                                "error.tenant.domain_write_conflict"
                            )));
                        }
                        let model = SysTenantDomain::find()
                            .filter(DomainColumn::DomainId.eq(audit_before.domain_id))
                            .filter(DomainColumn::DelFlag.eq("0"))
                            .one(txn)
                            .await?
                            .ok_or_else(|| {
                                ServiceError::not_found(&crate::tr!(
                                    "error.tenant.domain_not_found"
                                ))
                            })?;
                        crate::service::sys_audit_change_service::audit_update(
                            txn,
                            "sys_tenant_domain",
                            &model.domain_id.to_string(),
                            &audit_before,
                            &model,
                            None,
                            Some(operator_owned.as_str()),
                        )
                        .await?;
                        Ok(model)
                    })
                })
                .await
                .map_err(Self::map_domain_tx_error)?;
            let mut name_map = HashMap::new();
            name_map.insert(tenant.tenant_id, tenant.tenant_name);
            tracing::info!(
                tenant_id = dto.tenant_id,
                domain = %domain,
                domain_type,
                "租户域名绑定已复活（同租户软删行）"
            );
            return Ok(to_vo(&model, &name_map));
        }

        let am = DomainActiveModel {
            domain_id: NotSet,
            tenant_id: Set(dto.tenant_id),
            domain: Set(domain.clone()),
            domain_type: Set(domain_type.to_string()),
            is_primary: Set(Some(is_primary)),
            verify_status: Set(Some(verify_status)),
            verify_token: Set(verify_token),
            verified_at: Set(verified_at),
            status: Set(Some("0".to_string())),
            del_flag: Set(Some("0".to_string())),
            create_by: Set(Some(operator.to_string())),
            create_time: Set(Some(now)),
            update_by: Set(Some(operator.to_string())),
            update_time: Set(Some(now)),
            remark: Set(dto.remark.filter(|s| !s.trim().is_empty())),
        };
        // b459：同事务写审计（理由见复活分支）
        let db = self.domain_repo.base().db().clone();
        let repo = self.domain_repo.clone();
        let operator_owned = operator.to_string();
        let model = db
            .transaction::<_, DomainModel, ServiceError>(|txn| {
                let repo = repo.clone();
                let am = am.clone();
                let operator_owned = operator_owned.clone();
                Box::pin(async move {
                    let model = repo.base().insert_conn(txn, am).await?;
                    crate::service::sys_audit_change_service::audit_insert(
                        txn,
                        "sys_tenant_domain",
                        &model.domain_id.to_string(),
                        &model,
                        None,
                        Some(operator_owned.as_str()),
                    )
                    .await?;
                    Ok(model)
                })
            })
            .await
            .map_err(|e| match e {
                sea_orm::TransactionError::Transaction(se) => se,
                sea_orm::TransactionError::Connection(db_err) => {
                    tracing::error!("租户域名创建事务连接错误: {}", db_err);
                    ServiceError::internal(&crate::tr!("error.common.tx_failed"))
                }
            })?;

        let mut name_map = HashMap::new();
        name_map.insert(tenant.tenant_id, tenant.tenant_name);
        tracing::info!(
            tenant_id = dto.tenant_id,
            domain = %domain,
            domain_type,
            "租户域名绑定已创建"
        );
        Ok(to_vo(&model, &name_map))
    }

    /// DNS TXT 验证自定义域名（子域名/已验证域名幂等返回成功）
    pub async fn verify(
        &self,
        domain_id: i64,
        operator: &str,
        operator_tid: i64,
    ) -> Result<TenantDomainVerifyVo, ServiceError> {
        let scope = self.resolve_scope(operator_tid).await?;
        let probe = self
            .domain_repo
            .find_by_id(domain_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.tenant.domain_not_found")))?;
        if !scope.allows(probe.tenant_id) {
            return Err(cross_tenant_denied());
        }
        let _guard =
            crate::common::write_guard::acquire_tenant_domain(&self.store, probe.tenant_id).await?;
        self.verify_locked(domain_id, operator, operator_tid).await
    }

    /// [`Self::verify`] 的闸内实现（b576）：锁内重读 + 存活过滤 CAS，防并发删除后误写/误发事件。
    async fn verify_locked(
        &self,
        domain_id: i64,
        operator: &str,
        operator_tid: i64,
    ) -> Result<TenantDomainVerifyVo, ServiceError> {
        let scope = self.resolve_scope(operator_tid).await?;

        let model = self
            .domain_repo
            .find_by_id(domain_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.tenant.domain_not_found")))?;
        if !scope.allows(model.tenant_id) {
            return Err(cross_tenant_denied());
        }

        let txt_record = format!("_stepby-verify.{}", model.domain);

        // 子域名由平台分配免验证；已验证域名幂等返回
        if model.domain_type == DOMAIN_TYPE_SUBDOMAIN || model.verify_status.as_deref() == Some("1")
        {
            return Ok(TenantDomainVerifyVo {
                domain_id,
                tenant_id: model.tenant_id,
                domain: model.domain.clone(),
                verified: true,
                verify_status: "1".to_string(),
                txt_record,
                txt_value: model.verify_token.clone(),
                verified_at: model.verified_at,
            });
        }

        let token = model.verify_token.clone().ok_or_else(|| {
            ServiceError::bad_request(&crate::tr!("error.tenant.domain_verify_failed"))
        })?;

        // 真实 DNS TXT 查询（超时 / IO / 协议错误 → 按验证失败返回 400）
        let txt_values =
            dns_txt::lookup_txt(&txt_record, Duration::from_secs(DNS_TXT_TIMEOUT_SECS))
                .await
                .map_err(|e| {
                    if !matches!(e, DnsError::Rcode(3)) {
                        tracing::warn!(
                            domain = %model.domain,
                            error = %e,
                            "DNS TXT 查询失败，域名验证未通过"
                        );
                    }
                    ServiceError::bad_request(&crate::tr!("error.tenant.domain_verify_failed"))
                })?;

        let matched = txt_values.iter().any(|v| v.trim() == token);
        let now = now_naive();
        let new_status = if matched { "1" } else { "2" };
        // b342：CAS——**失败分支不得回退"并发的验证成功"**。
        // 场景：用户连点两次"验证"，第一次 DNS 通过（置 '1' + 签发证书），第二次 DNS
        // 超时/未命中时读到的还是 '0'，无条件回写会把已验证域名打回 '2'（证书已签发、
        // 域名却不可用）。失败分支加 `verify_status <> '1'` 条件，影响 0 行说明并发已置
        // 成功 ⇒ 不打"验证失败"日志（避免误导排障方向）。
        //
        // b343：成功分支同样 CAS——acme_service 的幂等性**完全依赖"只在状态迁移时推送"**：
        // 两个并发成功请求都读到 `0/2 → '1'` 迁移、都推 `cert.issue` ⇒ 用户脚本收到两次
        // 签发请求（外部事实重复，与该模块文档承诺的幂等相悖）。两分支都带
        // `verify_status <> '1'`，用 affected 判定谁真正完成了迁移，只有迁移者发事件。
        let upd = SysTenantDomain::update_many()
            .col_expr(
                DomainColumn::VerifyStatus,
                Expr::value(new_status.to_string()),
            )
            .col_expr(
                DomainColumn::VerifiedAt,
                if matched {
                    Expr::value(Some(now))
                } else {
                    Expr::value(Option::<NaiveDateTime>::None)
                },
            )
            .col_expr(DomainColumn::UpdateBy, Expr::value(operator.to_string()))
            .col_expr(DomainColumn::UpdateTime, Expr::value(now))
            // b343：两分支都带 CAS——只有真正完成 `0/2 → '1'`（或 `0/2 → '2'`）迁移的
            // 那一次才写状态与发事件；并发后来者 affected=0 ⇒ 视为"已被别人处理"，跳过。
            .filter(DomainColumn::DomainId.eq(domain_id))
            .filter(DomainColumn::DelFlag.eq("0"))
            .filter(DomainColumn::VerifyStatus.ne("1"));
        // b459：CAS 更新 + 审计留痕**同事务**。审计只在 `affected > 0` 时写：
        // CAS 未命中意味着「并发者已完成迁移，本次什么都没改」，为它留一条
        // "变更"痕迹会让审计面出现描述"无动作"的记录（比没有更难排障）。
        let db = self.domain_repo.base().db().clone();
        let verified_before = model.clone();
        let operator_owned = operator.to_string();
        let new_status_owned = new_status.to_string();
        let affected = db
            .transaction::<_, u64, ServiceError>(|txn| {
                let upd = upd.clone();
                let before = verified_before.clone();
                let operator_owned = operator_owned.clone();
                let new_status_owned = new_status_owned.clone();
                Box::pin(async move {
                    let affected = upd.exec(txn).await?.rows_affected;
                    if affected > 0 {
                        let mut after = before.clone();
                        after.verify_status = Some(new_status_owned.clone());
                        after.verified_at = if matched { Some(now) } else { None };
                        after.update_by = Some(operator_owned.clone());
                        after.update_time = Some(now);
                        crate::service::sys_audit_change_service::audit_update(
                            txn,
                            "sys_tenant_domain",
                            &after.domain_id.to_string(),
                            &before,
                            &after,
                            None,
                            Some(operator_owned.as_str()),
                        )
                        .await?;
                    }
                    Ok(affected)
                })
            })
            .await
            .map_err(Self::map_domain_tx_error)?;

        // 验证通过后该域名才可被解析 → 失效 host 缓存
        self.invalidate_domain_cache(&model.domain).await;

        if !matched {
            if affected == 0 {
                tracing::info!(
                    domain = %model.domain,
                    "DNS TXT 未匹配，但该域名已被并发验证通过（不回退已验证状态）"
                );
            } else {
                tracing::info!(
                    domain = %model.domain,
                    "DNS TXT 记录未匹配，域名验证失败（记录已置为验证失败）"
                );
            }
        } else if affected > 0 {
            // b343：只有 CAS 抢到迁移（affected>0）才发 cert.issue——并发的第二个成功请求
            // affected=0，不能重复推外部事件（acme 幂等性只建立在"每次迁移推一次"上）。
            let mut verified = model.clone();
            verified.verify_status = Some(new_status.to_string());
            self.emit_cert_event(crate::service::acme_service::EVENT_CERT_ISSUE, &verified)
                .await;
        } else if matched {
            // CAS 未命中但 DNS 通过：并发者已完成验证，只留痕不发事件
            tracing::info!(
                domain = %model.domain,
                "DNS TXT 已匹配，但该域名已被并发验证通过（不重复签发证书）"
            );
        }
        // b562：并发 CAS 未命中时，本地 new_status 只是本次观察到的结果，库里真实状态
        // 已是并发赢家写入的 `'1'`。旧响应直接回传 new_status/now，出现"库里已验证、
        // 本次失败请求却告诉用户 verifyStatus=2 / verified=false"的自相矛盾结果。
        // 提交后重读实际行，响应以持久化状态为准；行被并发删除时回退到本次计算结果。
        let persisted = self.domain_repo.find_by_id(domain_id).await?;
        let fallback_verified_at = if matched { Some(now) } else { None };
        let (verified, verify_status, verified_at) = match persisted.as_ref() {
            Some(row) => verification_outcome(
                row.verify_status.as_deref(),
                row.verified_at,
                new_status,
                fallback_verified_at,
            ),
            None => verification_outcome(None, None, new_status, fallback_verified_at),
        };
        Ok(TenantDomainVerifyVo {
            domain_id,
            tenant_id: model.tenant_id,
            domain: model.domain.clone(),
            verified,
            verify_status,
            txt_record,
            txt_value: Some(token),
            verified_at,
        })
    }

    /// 设为主域名（同租户原主域名自动降级为附加域名）
    ///
    /// b476：与 [`Self::add`] 同族 TOCTOU —— "读同租户 domain_id → 全部降级 → 目标置主"
    /// 是一个读-判断-写窗口，数据库侧没有任何约束能表达"每租户至多一个主域名"
    /// （唯一索引只管 domain 全局唯一）。两个并发 set_primary（同租户不同域名）各自读到
    /// 旧集、各自提交 ⇒ 同租户出现 2 个 `is_primary='0'`；此后任一 set_primary 的降级语句
    /// 会把两者一起降级 ⇒ 租户默认入口整体消失（host→tid 随机或完全无入口）。
    /// 按目标租户分片抢同一把 `tenant_domain_key`（与 add 共用），锁覆盖整个读-判断-写窗口。
    pub async fn set_primary(
        &self,
        dto: TenantDomainIdDto,
        operator: &str,
        operator_tid: i64,
    ) -> Result<TenantDomainVo, ServiceError> {
        // 关闭态/越权必须在**回查资源之前**拒绝（不泄漏"该 id 是否存在"，与 verify 同口径）。
        // resolve_scope 在能力位关闭时直接 Err(403) ⇒ 不会走到下面的 find_by_id。
        let scope = self.resolve_scope(operator_tid).await?;
        // 锁键依赖目标域名的租户归属，必须先只读解析出 tenant_id 才能分片。
        // 这段读不参与"主域名归属判定"（判定在闸内重做），故放锁外不违反 write_guard 契约。
        let probe = self
            .domain_repo
            .find_by_id(dto.domain_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.tenant.domain_not_found")))?;
        if !scope.allows(probe.tenant_id) {
            return Err(cross_tenant_denied());
        }
        let key = crate::common::write_guard::tenant_domain_key(probe.tenant_id);
        crate::common::write_guard::with_write_guard(
            &self.store,
            &key,
            crate::common::write_guard::TENANT_DOMAIN_LOCK_TTL_SECS,
            || ServiceError::new(429, crate::tr!("error.common.concurrent_conflict")),
            self.set_primary_locked(dto, operator, operator_tid),
        )
        .await
    }

    /// [`Self::set_primary`] 的闸内实现。**只能**经 `set_primary` 调用——直接调用会绕过
    /// 「主域名归属判定与降级/置主」的互斥（b476 TOCTOU）。
    async fn set_primary_locked(
        &self,
        dto: TenantDomainIdDto,
        operator: &str,
        operator_tid: i64,
    ) -> Result<TenantDomainVo, ServiceError> {
        let scope = self.resolve_scope(operator_tid).await?;

        let model = self
            .domain_repo
            .find_by_id(dto.domain_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.tenant.domain_not_found")))?;
        if !scope.allows(model.tenant_id) {
            return Err(cross_tenant_denied());
        }

        // 只有已验证的域名才可作主域名（主域名承担租户默认入口）
        if model.verify_status.as_deref() != Some("1") {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.tenant.domain_not_verified"
            )));
        }

        let now = now_naive();
        let txn = self.db().begin().await?;

        // 同租户原主域名降级
        SysTenantDomain::update_many()
            .col_expr(DomainColumn::IsPrimary, Expr::value("1"))
            .col_expr(DomainColumn::UpdateBy, Expr::value(operator))
            .col_expr(DomainColumn::UpdateTime, Expr::value(now))
            .filter(DomainColumn::TenantId.eq(model.tenant_id))
            .filter(DomainColumn::IsPrimary.eq("0"))
            .filter(DomainColumn::DelFlag.eq("0"))
            .exec(&txn)
            .await?;

        // 目标域名设为主（b576：快照 CAS，目标在事务中途被删/改则回滚，不写虚假成功审计）
        let time_filter = match model.update_time {
            Some(t) => DomainColumn::UpdateTime.eq(t),
            None => DomainColumn::UpdateTime.is_null(),
        };
        let target_affected = SysTenantDomain::update_many()
            .col_expr(DomainColumn::IsPrimary, Expr::value("0"))
            .col_expr(DomainColumn::UpdateBy, Expr::value(operator))
            .col_expr(DomainColumn::UpdateTime, Expr::value(now))
            .filter(DomainColumn::DomainId.eq(model.domain_id))
            .filter(DomainColumn::DelFlag.eq("0"))
            .filter(time_filter)
            .exec(&txn)
            .await?
            .rows_affected;
        if target_affected != 1 {
            txn.rollback().await.ok();
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.tenant.domain_write_conflict"
            )));
        }

        // b459：主域名归属是**租户默认入口**的事实，必须在同事务内留痕
        // （"谁把哪个域名设成了主入口"是事后唯一的归因线索）。
        let mut after = model.clone();
        after.is_primary = Some("0".to_string());
        after.update_by = Some(operator.to_string());
        after.update_time = Some(now);
        crate::service::sys_audit_change_service::audit_update(
            &txn,
            "sys_tenant_domain",
            &model.domain_id.to_string(),
            &model,
            &after,
            None,
            Some(operator),
        )
        .await?;

        txn.commit().await?;

        let updated = self
            .domain_repo
            .find_by_id(model.domain_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.tenant.domain_not_found")))?;
        let name_map = self
            .tenant_repo
            .find_name_map(&[updated.tenant_id])
            .await?
            .into_iter()
            .collect();
        Ok(to_vo(&updated, &name_map))
    }

    /// 域名启停（停用后该域名不再参与 host→tid 解析）；返回目标租户 ID（审计）
    pub async fn change_status(
        &self,
        dto: TenantDomainStatusDto,
        operator: &str,
        operator_tid: i64,
    ) -> Result<i64, ServiceError> {
        let scope = self.resolve_scope(operator_tid).await?;

        let status = dto.status.trim();
        if status != "0" && status != "1" {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.tenant.status_invalid",
                value = status
            )));
        }

        let probe = self
            .domain_repo
            .find_by_id(dto.domain_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.tenant.domain_not_found")))?;
        if !scope.allows(probe.tenant_id) {
            return Err(cross_tenant_denied());
        }
        let _guard =
            crate::common::write_guard::acquire_tenant_domain(&self.store, probe.tenant_id).await?;
        self.change_status_locked(dto, operator, operator_tid).await
    }

    /// [`Self::change_status`] 的闸内实现（b576）：显式列更新 + update_time 快照 CAS + 存活过滤。
    async fn change_status_locked(
        &self,
        dto: TenantDomainStatusDto,
        operator: &str,
        operator_tid: i64,
    ) -> Result<i64, ServiceError> {
        let scope = self.resolve_scope(operator_tid).await?;
        let status = dto.status.trim();
        if status != "0" && status != "1" {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.tenant.status_invalid",
                value = status
            )));
        }
        let model = self
            .domain_repo
            .find_by_id(dto.domain_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.tenant.domain_not_found")))?;
        if !scope.allows(model.tenant_id) {
            return Err(cross_tenant_denied());
        }

        let now = now_naive();
        let domain_id = dto.domain_id;
        let next_status = status.to_string();
        let target_tid = model.tenant_id;
        let domain_for_cache = model.domain.clone();
        let operator_owned = operator.to_string();
        let db = self.domain_repo.base().db().clone();
        db.transaction::<_, (), ServiceError>(|txn| {
            let operator_owned = operator_owned.clone();
            let next_status = next_status.clone();
            Box::pin(async move {
                let before = SysTenantDomain::find()
                    .filter(DomainColumn::DomainId.eq(domain_id))
                    .filter(DomainColumn::DelFlag.eq("0"))
                    .one(txn)
                    .await?
                    .ok_or_else(|| {
                        ServiceError::not_found(&crate::tr!("error.tenant.domain_not_found"))
                    })?;
                let time_filter = match before.update_time {
                    Some(t) => DomainColumn::UpdateTime.eq(t),
                    None => DomainColumn::UpdateTime.is_null(),
                };
                let changed = SysTenantDomain::update_many()
                    .col_expr(DomainColumn::Status, Expr::value(Some(next_status.clone())))
                    .col_expr(
                        DomainColumn::UpdateBy,
                        Expr::value(Some(operator_owned.clone())),
                    )
                    .col_expr(DomainColumn::UpdateTime, Expr::value(now))
                    .filter(DomainColumn::DomainId.eq(domain_id))
                    .filter(DomainColumn::DelFlag.eq("0"))
                    .filter(time_filter)
                    .exec(txn)
                    .await?
                    .rows_affected;
                if changed != 1 {
                    let still = SysTenantDomain::find()
                        .filter(DomainColumn::DomainId.eq(domain_id))
                        .filter(DomainColumn::DelFlag.eq("0"))
                        .one(txn)
                        .await?;
                    return match still {
                        None => Err(ServiceError::not_found(&crate::tr!(
                            "error.tenant.domain_not_found"
                        ))),
                        Some(_) => Err(ServiceError::bad_request(&crate::tr!(
                            "error.tenant.domain_write_conflict"
                        ))),
                    };
                }
                let mut after = before.clone();
                after.status = Some(next_status);
                after.update_by = Some(operator_owned.clone());
                after.update_time = Some(now);
                crate::service::sys_audit_change_service::audit_update(
                    txn,
                    "sys_tenant_domain",
                    &after.domain_id.to_string(),
                    &before,
                    &after,
                    None,
                    Some(operator_owned.as_str()),
                )
                .await?;
                Ok(())
            })
        })
        .await
        .map_err(Self::map_domain_tx_error)?;

        self.invalidate_domain_cache(&domain_for_cache).await;
        Ok(target_tid)
    }

    /// 删除域名绑定（软删；host 缓存失效）；返回目标租户 ID（审计）
    pub async fn remove(
        &self,
        domain_id: i64,
        operator: &str,
        operator_tid: i64,
    ) -> Result<i64, ServiceError> {
        let scope = self.resolve_scope(operator_tid).await?;
        let probe = self
            .domain_repo
            .find_by_id(domain_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.tenant.domain_not_found")))?;
        if !scope.allows(probe.tenant_id) {
            return Err(cross_tenant_denied());
        }
        let _guard =
            crate::common::write_guard::acquire_tenant_domain(&self.store, probe.tenant_id).await?;
        self.remove_locked(domain_id, operator, operator_tid).await
    }

    /// [`Self::remove`] 的闸内实现（b576）：事务内权威重读 + update_time 快照 CAS 软删。
    async fn remove_locked(
        &self,
        domain_id: i64,
        operator: &str,
        operator_tid: i64,
    ) -> Result<i64, ServiceError> {
        let scope = self.resolve_scope(operator_tid).await?;
        let model = self
            .domain_repo
            .find_by_id(domain_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.tenant.domain_not_found")))?;
        if !scope.allows(model.tenant_id) {
            return Err(cross_tenant_denied());
        }

        // 改名释放 `uk_sys_tenant_domain_domain`（全局唯一、不含 del_flag）：手工删除即
        // "放弃这个域名"，否则任何租户（含本租户日后重新绑定）都会被一条不可见的软删行挡住。
        // 租户**级联软删**走 `sys_tenant_service::remove` 的批量语句，且刻意不改名——
        // 那是回收站语义（`restore` 会把域名一并恢复），两者不是同一种删除。
        let freed = crate::common::soft_delete_key::freed_key(&model.domain, domain_id, 255);

        // b459：删除域名绑定 = 拆掉一条登录入口，**必须**留痕（谁在什么时候放弃了这个域名）。
        // 软删 + DELETE 留痕同事务：审计失败则整条删除回滚，不产生"域名已解绑但查不到"的窗口。
        let db = self.domain_repo.base().db().clone();
        let repo = self.domain_repo.clone();
        let operator_owned = operator.to_string();
        let freed_owned = freed.clone();
        let before = db
            .transaction::<_, DomainModel, ServiceError>(|txn| {
                let repo = repo.clone();
                let operator_owned = operator_owned.clone();
                let freed_owned = freed_owned.clone();
                Box::pin(async move {
                    let before = SysTenantDomain::find()
                        .filter(DomainColumn::DomainId.eq(domain_id))
                        .filter(DomainColumn::DelFlag.eq("0"))
                        .one(txn)
                        .await?
                        .ok_or_else(|| {
                            ServiceError::not_found(&crate::tr!("error.tenant.domain_not_found"))
                        })?;
                    let affected = repo
                        .soft_delete_conn(
                            txn,
                            domain_id,
                            &operator_owned,
                            &freed_owned,
                            before.update_time,
                        )
                        .await?;
                    if affected == 0 {
                        let still = SysTenantDomain::find()
                            .filter(DomainColumn::DomainId.eq(domain_id))
                            .filter(DomainColumn::DelFlag.eq("0"))
                            .one(txn)
                            .await?;
                        return match still {
                            None => Err(ServiceError::not_found(&crate::tr!(
                                "error.tenant.domain_not_found"
                            ))),
                            Some(_) => Err(ServiceError::bad_request(&crate::tr!(
                                "error.tenant.domain_write_conflict"
                            ))),
                        };
                    }
                    crate::service::sys_audit_change_service::audit_delete(
                        txn,
                        "sys_tenant_domain",
                        &before.domain_id.to_string(),
                        &before,
                        None,
                        Some(operator_owned.as_str()),
                    )
                    .await?;
                    Ok(before)
                })
            })
            .await
            .map_err(Self::map_domain_tx_error)?;

        self.invalidate_domain_cache(&before.domain).await;
        // 状态迁移 `'1' → 已删`：该域名不再需要证书（接收端可据此吊销/清理）
        if before.verify_status.as_deref() == Some("1") {
            self.emit_cert_event(crate::service::acme_service::EVENT_CERT_REMOVE, &before)
                .await;
        }
        Ok(before.tenant_id)
    }

    // ---------- host→tid 解析（中间件复用） ----------

    /// 域名 → tid（cache-aside：`tenant:host:{domain}` TTL 300s，miss 回源后回填）
    ///
    /// 仅返回「未删除 + 启用 + 已验证」的绑定（见 `find_active_by_domain`）。
    /// Redis 异常降级为回源 DB（不阻断请求）。
    pub async fn resolve_tenant_id_by_domain(
        &self,
        domain: &str,
    ) -> Result<Option<i64>, ServiceError> {
        let domain = normalize_domain(domain);
        if domain.is_empty() {
            return Ok(None);
        }
        let key = domain_host_key(&domain);
        if let Some(raw) = self.redis_get(&key).await
            && let Ok(tid) = raw.parse::<i64>()
        {
            return Ok(Some(tid));
        }
        match self.domain_repo.find_active_by_domain(&domain).await? {
            Some(m) => {
                self.redis_setex(&key, DOMAIN_CACHE_TTL_SECS, &m.tenant_id.to_string())
                    .await;
                Ok(Some(m.tenant_id))
            }
            None => Ok(None),
        }
    }

    /// 失效域名 host 缓存（域名写路径调用）
    pub async fn invalidate_domain_cache(&self, domain: &str) {
        let domain = normalize_domain(domain);
        if domain.is_empty() {
            return;
        }
        self.redis_del(&domain_host_key(&domain)).await;
    }

    // ---------- 共享态存储工具（best-effort，异常降级） ----------
    //
    // SharedStore 迁移：`redis_get`/`redis_setex`/`redis_del` 保留原函数名与调用点，
    // 内部由裸 Redis 命令（GET/SETEX/DEL + cmd_timeout 包裹）改为 store 薄封装——
    // 超时保护与异常降级语义由 SharedStore 实现内部承载，调用方口径不变。

    async fn redis_get(&self, key: &str) -> Option<String> {
        match self.store.get(key).await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(key, error = %e, "域名缓存读取失败（降级回源 DB）");
                None
            }
        }
    }

    async fn redis_setex(&self, key: &str, ttl: i64, value: &str) {
        // 写失败不阻断主流程（cache-aside 回填，下次请求自然回源 DB），但**必须留痕**：
        // 改造前这里是 `let _ =`，存储故障时每次按域名解析租户都回源而没有任何信号
        // （b143：与同文件 redis_del / b90 LocalStore 过期键删除同一族）。
        if let Err(e) = self
            .store
            .set_ex(key, value, std::cmp::max(ttl, 0) as u64)
            .await
        {
            tracing::warn!(key, error = %e, "租户域名缓存回填失败（下次请求将回源 DB，不影响正确性）");
        }
    }

    async fn redis_del(&self, key: &str) {
        // 缓存失效 best-effort：失败不阻断主流程，但必须可观测（残留脏读直至 TTL 过期）
        if let Err(e) = self.store.del(&[key.to_string()]).await {
            tracing::warn!(cache_key = %key, error = %e, "租户域名缓存失效失败，可能产生脏读直至 TTL 过期")
        }
    }
}

/// Model → Vo
///
/// 调用点均已按 [`DomainScope`] 完成行级收窄（平台 = 全部 / 租户 = 仅本租户），
/// 故 `verify_token` 直接输出：租户拿到的是**本租户**域名的 token，正是其配置
/// `_stepby-verify.{domain}` TXT 记录所必需的信息。
fn to_vo(model: &DomainModel, name_map: &HashMap<i64, String>) -> TenantDomainVo {
    TenantDomainVo {
        domain_id: model.domain_id,
        tenant_id: model.tenant_id,
        tenant_name: name_map.get(&model.tenant_id).cloned(),
        domain: model.domain.clone(),
        domain_type: model.domain_type.clone(),
        is_primary: model.is_primary.clone(),
        verify_status: model.verify_status.clone(),
        verify_token: model.verify_token.clone(),
        verified_at: model.verified_at,
        status: model.status.clone(),
        create_by: model.create_by.clone(),
        create_time: model.create_time,
        update_by: model.update_by.clone(),
        update_time: model.update_time,
        remark: model.remark.clone(),
    }
}

/// 由持久化行推导验证响应三元组（b562）。
///
/// CAS 未命中（affected=0）说明并发赢家已经写入了最终状态：响应必须以重读到的
/// `verify_status`/`verified_at` 为准，不能回传本次请求计算出的 `fallback_*`。
/// 行已不存在时调用方传 `persisted_status=None`，回退到本次计算结果。
fn verification_outcome(
    persisted_status: Option<&str>,
    persisted_verified_at: Option<NaiveDateTime>,
    fallback_status: &str,
    fallback_verified_at: Option<NaiveDateTime>,
) -> (bool, String, Option<NaiveDateTime>) {
    let status = persisted_status.unwrap_or(fallback_status).to_string();
    let verified = status == "1";
    let verified_at = if verified {
        persisted_verified_at.or(fallback_verified_at)
    } else {
        None
    };
    (verified, status, verified_at)
}

/// 域名规范化：小写、去端口、去结尾点
pub fn normalize_domain(raw: &str) -> String {
    let mut s = raw.trim().to_ascii_lowercase();
    // IPv6 字面量 [::1]:8080 → ::1
    if s.starts_with('[') {
        if let Some(end) = s.find(']') {
            s = s[1..end].to_string();
        }
    } else if let Some((host, port)) = s.rsplit_once(':') {
        // 仅当冒号后为纯数字端口时剥离（域名不含冒号）
        if !host.is_empty() && !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) {
            s = host.to_string();
        }
    }
    while s.ends_with('.') {
        s.pop();
    }
    s
}

/// 域名格式校验：长度 ≤ 253，≥2 个标签，每标签 1-63 位 `a-z0-9-` 且不以 `-` 开头/结尾
fn validate_domain(domain: &str) -> Result<(), ServiceError> {
    let invalid = || ServiceError::bad_request(&crate::tr!("error.tenant.domain_invalid"));
    if domain.is_empty() || domain.len() > 253 {
        return Err(invalid());
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return Err(invalid());
    }
    for label in labels {
        if label.is_empty() || label.len() > 63 {
            return Err(invalid());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(invalid());
        }
        if !label
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            return Err(invalid());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::features::FeatureSet;

    /// 能力位关闭态（默认）⇒ 租户操作者拿不到任何范围（403）；平台操作者不受影响
    #[test]
    fn test_scope_from_features_closed_is_tenant_denied() {
        let off = FeatureSet::default();
        assert_eq!(
            scope_from_features(0, &off).expect("平台操作者恒放行"),
            DomainScope::Platform,
            "平台操作者恒放行，不受能力位影响"
        );
        let err = scope_from_features(9, &off).expect_err("关闭态下租户必须 403");
        assert_eq!(err.code, 403, "关闭态即现状：租户一律 403");

        // 显式 off 与"未配置"同效（都不得放行）
        let explicit_off = FeatureSet::from_json(Some(r#"{"tenant.domain_self_service":"off"}"#));
        assert!(scope_from_features(9, &explicit_off).is_err());

        // 开启后租户获得**自己**的范围
        let on = FeatureSet::from_json(Some(r#"{"tenant.domain_self_service":"full"}"#));
        assert_eq!(
            scope_from_features(9, &on).expect("开启态下租户应获得本租户范围"),
            DomainScope::Tenant(9)
        );
        // 其它能力位不得顺带放行（白名单逐条匹配）
        let other = FeatureSet::from_json(Some(r#"{"nav.l3":"full"}"#));
        assert!(scope_from_features(9, &other).is_err());
    }

    /// 范围 → 行级归属判定（跨租户一律拒绝）
    #[test]
    fn test_domain_scope_allows() {
        assert!(DomainScope::Platform.allows(0));
        assert!(DomainScope::Platform.allows(7));
        assert!(DomainScope::Tenant(5).allows(5));
        assert!(!DomainScope::Tenant(5).allows(7), "跨租户资源必须拒绝");
        assert!(
            !DomainScope::Tenant(5).allows(0),
            "平台租户资源亦不得被租户触达"
        );
    }

    /// 列表过滤值：平台可自由过滤；租户被强制收窄，显式越权 403（**不静默降级**）
    #[test]
    fn test_effective_list_filter() {
        assert_eq!(
            effective_list_filter(DomainScope::Platform, None).expect("平台不过滤应放行"),
            None
        );
        assert_eq!(
            effective_list_filter(DomainScope::Platform, Some(7)).expect("平台按 tid 过滤应放行"),
            Some(7)
        );
        assert_eq!(
            effective_list_filter(DomainScope::Tenant(5), None).expect("租户应被收窄"),
            Some(5),
            "租户不传过滤也必须收窄到本租户"
        );
        assert_eq!(
            effective_list_filter(DomainScope::Tenant(5), Some(5)).expect("租户传自身 tid 应放行"),
            Some(5)
        );
        let err = effective_list_filter(DomainScope::Tenant(5), Some(7))
            .expect_err("显式传他租户 id 必须 403，而不是忽略参数返回空列表");
        assert_eq!(err.code, 403);
    }

    /// 写入守卫：租户只能写本租户 + 只能自定义域名（子域名由平台分配）
    #[test]
    fn test_ensure_tenant_write_allowed() {
        // 平台范围不受限
        assert!(
            ensure_tenant_write_allowed(DomainScope::Platform, 7, DOMAIN_TYPE_SUBDOMAIN).is_ok()
        );
        // 租户：本租户 + 自定义域名 ⇒ 放行
        assert!(ensure_tenant_write_allowed(DomainScope::Tenant(5), 5, DOMAIN_TYPE_CUSTOM).is_ok());
        // 租户：写他租户 ⇒ 403
        let err = ensure_tenant_write_allowed(DomainScope::Tenant(5), 7, DOMAIN_TYPE_CUSTOM)
            .expect_err("租户不得给其他租户绑定域名");
        assert_eq!(err.code, 403);
        // 租户：子域名（免验证类型）⇒ 400（否则可无验证占用任意主机名）
        let err = ensure_tenant_write_allowed(DomainScope::Tenant(5), 5, DOMAIN_TYPE_SUBDOMAIN)
            .expect_err("租户自助不得新增子域名");
        assert_eq!(err.code, 400);
    }

    /// b562：CAS 未命中时响应必须回读持久化赢家状态，不能回传本次请求的过期结论。
    #[test]
    fn verification_outcome_prefers_persisted_state() {
        let winner_at = NaiveDateTime::parse_from_str("2026-12-17 08:00:00", "%Y-%m-%d %H:%M:%S")
            .expect("固定时间可解析");
        // 并发验证已成功：本次 DNS 失败（fallback_status='2'）仍应返回 1/已验证/原时间
        let (verified, status, at) = verification_outcome(Some("1"), Some(winner_at), "2", None);
        assert!(verified, "持久化状态为 1 时 verified 必须为 true");
        assert_eq!(status, "1");
        assert_eq!(
            at,
            Some(winner_at),
            "verifiedAt 必须用持久化时间而非本次时间"
        );
        // 持久化状态为验证失败：即使本次 DNS 通过（fallback='1'）也以库内为准
        let (verified, status, at) = verification_outcome(Some("2"), None, "1", Some(winner_at));
        assert!(!verified);
        assert_eq!(status, "2");
        assert_eq!(at, None);
        // 行被并发删除：回退到本次计算结果
        let (verified, status, at) = verification_outcome(None, None, "1", Some(winner_at));
        assert!(verified);
        assert_eq!(status, "1");
        assert_eq!(at, Some(winner_at));
    }

    /// b562：启停必须事务内重读 + 只写状态列（避免整行旧快照覆盖并发验证/设主结果）；
    /// 删除 affected=0 时不得写第二条审计。
    #[test]
    fn status_and_remove_guard_concurrent_writes() {
        let src = include_str!("sys_tenant_domain_service.rs");
        let prod = src.split("#[cfg(test)]").next().unwrap_or(src);
        let start = prod
            .find("async fn change_status_locked(")
            .expect("change_status_locked 必须存在");
        let remove_at = prod[start..]
            .find("pub async fn remove(")
            .expect("remove 必须存在")
            + start;
        let status_body = &prod[start..remove_at];
        assert!(
            status_body.contains("SysTenantDomain::update_many()")
                && status_body.contains("DomainColumn::UpdateTime")
                && status_body.contains("DomainColumn::DelFlag.eq(\"0\")"),
            "启停必须显式列 + update_time 快照 CAS + 存活过滤"
        );
        assert!(
            !status_body.contains("update_conn(") && !status_body.contains("model.clone().into()"),
            "启停不得整行回写旧快照"
        );
        assert!(
            status_body.contains("SysTenantDomain::find()"),
            "启停必须在事务内重读 before"
        );
        let remove_end = prod[remove_at..]
            .find("// ---------- host→tid 解析")
            .expect("remove 与解析段边界必须存在")
            + remove_at;
        let remove_body = &prod[remove_at..remove_end];
        assert!(
            remove_body.contains("if affected == 0"),
            "删除 affected=0 必须显式拦截，禁止重复写审计"
        );
        assert!(
            remove_body.contains("before.update_time"),
            "删除必须用事务内权威 before.update_time 做 CAS"
        );
    }

    #[test]
    fn test_normalize_domain() {
        assert_eq!(normalize_domain("  ACME.Stepby.COM  "), "acme.stepby.com");
        assert_eq!(
            normalize_domain("acme.example.com:8443"),
            "acme.example.com"
        );
        assert_eq!(normalize_domain("acme.example.com."), "acme.example.com");
        assert_eq!(normalize_domain("[::1]:8080"), "::1");
    }

    #[test]
    fn test_validate_domain() {
        assert!(validate_domain("acme.stepby.com").is_ok());
        assert!(validate_domain("a-b.example.io").is_ok());
        // 单标签拒绝
        assert!(validate_domain("localhost").is_err());
        // 非法字符拒绝
        assert!(validate_domain("acme_stepby.com").is_err());
        // 标签以 - 开头/结尾拒绝
        assert!(validate_domain("-acme.com").is_err());
        assert!(validate_domain("acme-.com").is_err());
        // 空标签拒绝
        assert!(validate_domain("acme..com").is_err());
    }

    /// b343：cert.issue 是外部事实（用户脚本调 certbot/acme.sh），ACME 幂等性只建立在
    /// "每次 0/2→'1' 状态迁移推一次"上。并发两次成功验证都读到迁移 ⇒ 都发事件 ⇒
    /// 重复签发。守卫钉住：CAS 谓词无条件挂在 UPDATE 上、事件发射受 affected>0 约束。
    #[test]
    fn cert_issue_is_emitted_only_by_the_cas_migration_winner() {
        let src = include_str!("sys_tenant_domain_service.rs");
        let prod = src.split("#[cfg(test)]").next().unwrap_or(src);
        let at = prod
            .find("async fn verify_locked(")
            .expect("verify_locked 必须存在");
        let body = &prod[at..];
        // 花括号配对取函数体（不按下一个 fn 猜边界——b324 形状锁取体陷阱）
        let open = body.find('{').expect("verify 函数体起点");
        let mut depth = 0usize;
        let mut end = open;
        for (i, ch) in body[open..].char_indices() {
            if ch == '{' {
                depth += 1;
            } else if ch == '}' {
                depth -= 1;
                if depth == 0 {
                    end = open + i + 1;
                    break;
                }
            }
        }
        let body = &body[..end];
        assert!(
            body.contains("DomainColumn::VerifyStatus.ne(\"1\")"),
            "验证 UPDATE 必须带 CAS 谓词（否则并发成功请求都推 cert.issue）"
        );
        let event_at = body
            .find("EVENT_CERT_ISSUE")
            .expect("verify_domain 必须在验证通过时推 cert.issue");
        let before = &body[..event_at];
        assert!(
            before.rfind("affected > 0").is_some(),
            "cert.issue 发射必须受 affected>0 约束（只有 CAS 迁移赢家发事件）"
        );
    }

    /// b459 形状锁：`sys_tenant_domain` 的**每一个写方法**都必须留审计痕迹，
    /// 且审计与业务写在**同一事务**内。
    ///
    /// 立的案（真机取证）：这张表决定「哪个域名能把请求路由进哪个租户」——
    /// `resolve_tenant_id_by_domain` 被中间件直接消费，绑一个域名等于开一条登录入口。
    /// 而它原有的 5 个写方法（add / verify / set_primary / change_status / remove）
    /// **一条 `sys_audit_change` 都没有**（`SELECT DISTINCT table_name` 里没有这张表）。
    /// 事后无法回答"这个域名是谁在什么时候绑上去的"，而这类变更正是最需要归因的。
    ///
    /// 为什么必须同事务：分开写时业务已提交、审计失败 ⇒ 有变更无留痕，
    /// 恰是"查不到"的成因。所以判据同时验两件事——有 `audit_*`，且在 `transaction(` 内。
    #[test]
    fn every_write_method_audits_inside_its_transaction() {
        let raw = include_str!("sys_tenant_domain_service.rs");
        // 只看生产段（`#[cfg(test)]` 之后是测试，那里也会出现 audit_ 字样）
        let prod = match raw.find("\n#[cfg(test)]\nmod tests {") {
            Some(i) => &raw[..i],
            None => raw,
        };

        // 写方法名（新增写方法时必须进这张表；漏登记 ⇒ 采集面塌陷断言会红）
        // b476：set_primary 拆成「公开入口抢闸」+「set_primary_locked 闸内写」——
        // 真正的写（audit + txn）在 _locked 里，入口只做租户分片与抢锁，故登记 _locked。
        const WRITE_METHODS: &[&str] = &[
            "add_locked",
            "verify_locked",
            "set_primary_locked",
            "change_status_locked",
            "remove_locked",
        ];

        let mut checked = 0usize;
        let mut missing: Vec<String> = Vec::new();
        for name in WRITE_METHODS {
            // 签名可能是 `    async fn X(` 或 `    pub async fn X(`
            let needle = format!(" async fn {name}(");
            let Some(at) = prod.find(&needle) else {
                missing.push(format!("{name}: 找不到该写方法（名字改了要同步本判据）"));
                continue;
            };
            // 函数体到下一个同级 `    pub async fn ` / `    async fn ` / 文件末尾
            let rest = &prod[at + needle.len()..];
            let end = ["\n    pub async fn ", "\n    async fn ", "\n    fn "]
                .iter()
                .filter_map(|m| rest.find(m))
                .min()
                .unwrap_or(rest.len());
            let body = &rest[..end];
            checked += 1;

            let has_audit = body.contains("audit_insert(")
                || body.contains("audit_update(")
                || body.contains("audit_delete(");
            if !has_audit {
                missing.push(format!("{name}: 写方法没有调用 audit_*（变更无人归因）"));
                continue;
            }
            // 审计必须在事务内。两种合法形态都认：
            //   `db.transaction(|txn| ...)`（闭包式）
            //   `let txn = self.db().begin().await?` + 末尾 `txn.commit()`（手动式，set_primary 用它）
            let tx_at = body
                .find("transaction::<")
                .or_else(|| body.find(".begin()"));
            let Some(tx_at) = tx_at else {
                missing.push(format!(
                    "{name}: 有审计但**不在事务内**（audit 失败时业务已提交 ⇒ 有变更无留痕）"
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
            checked >= 5,
            "采集面塌陷：只扫到 {checked} 个写方法（本项目实有 5 个）——不是「全部合规」"
        );
        assert!(
            missing.is_empty(),
            "租户域名写方法必须同事务留痕：\n{}",
            missing.join("\n")
        );
    }

    /// b576 形状锁：五个域名写入口必须统一走租户域名写闸，生产段禁止整行 `update_conn`。
    #[test]
    fn all_domain_writes_are_serialized_with_explicit_column_updates() {
        let src = include_str!("sys_tenant_domain_service.rs");
        let prod = src.split("#[cfg(test)]").next().unwrap_or(src);
        assert!(
            !prod.contains(".update_conn("),
            "租户域名生产写路径不得整行回写旧快照"
        );
        // 每个公开写入口都必须出现在 acquire_tenant_domain 或 with_write_guard 的同一函数里
        for (entry, locked) in [
            ("pub async fn verify(", "verify_locked"),
            ("pub async fn change_status(", "change_status_locked"),
            ("pub async fn remove(", "remove_locked"),
        ] {
            let start = prod
                .find(entry)
                .unwrap_or_else(|| panic!("{entry} 必须存在"));
            let end = prod[start + entry.len()..]
                .find("\n    ///")
                .map(|i| start + entry.len() + i)
                .unwrap_or(prod.len());
            let body = &prod[start..end];
            assert!(
                body.contains("acquire_tenant_domain("),
                "{entry} 必须在入口先抢租户域名写闸"
            );
            assert!(body.contains(locked), "{entry} 必须委派给闸内实现 {locked}");
        }
        // add/set_primary 保留原 with_write_guard 接入
        assert_eq!(
            prod.matches("with_write_guard(").count(),
            2,
            "add/set_primary 两处原写闸不得退化为无锁"
        );
    }
}

#[cfg(test)]
mod b576_tenant_domain_write_tests {
    //! b576：域名复活显式列 CAS、启停/删除写闸串行化与存活过滤的真实迁移库回归（零 mock）。
    use super::*;
    use crate::entity::sys_audit_change::{Column as AuditCol, Entity as AuditEntity};
    use crate::shared_store::LocalStore;
    use sea_orm::{ColumnTrait, EntityTrait, PaginatorTrait, QueryFilter, Set};

    fn old_time() -> NaiveDateTime {
        chrono::NaiveDate::from_ymd_opt(2026, 1, 1)
            .unwrap()
            .and_hms_opt(0, 0, 0)
            .unwrap()
    }

    async fn audit_count(db: &DatabaseConnection, domain_id: i64, action: &str) -> u64 {
        AuditEntity::find()
            .filter(AuditCol::TableName.eq("sys_tenant_domain".to_string()))
            .filter(AuditCol::RowPk.eq(domain_id.to_string()))
            .filter(AuditCol::Action.eq(action.to_string()))
            .count(db)
            .await
            .unwrap()
    }

    async fn active_row(db: &DatabaseConnection, domain_id: i64) -> Option<DomainModel> {
        SysTenantDomain::find()
            .filter(DomainColumn::DomainId.eq(domain_id))
            .filter(DomainColumn::DelFlag.eq("0"))
            .one(db)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn b576_domain_revive_cas_change_status_locked_and_remove_idempotent() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .unwrap();
        let store: Arc<dyn SharedStore> = Arc::new(LocalStore::new(db.clone()));
        let config: crate::config::Settings =
            toml::from_str(include_str!("../../config/config.toml.example"))
                .expect("示例配置必须可反序列化");
        let svc = SysTenantDomainService::new(db.clone(), store.clone(), Arc::new(config));

        // 1. 活跃租户
        crate::entity::sys_tenant::Entity::insert(crate::entity::sys_tenant::ActiveModel {
            tenant_id: Set(10),
            tenant_code: Set("b576t".to_string()),
            tenant_name: Set("b576租户".to_string()),
            dept_id: Set(None),
            package_id: Set(None),
            contact_name: Set(None),
            contact_phone: Set(None),
            contact_email: Set(None),
            domain: Set(None),
            expire_time: Set(None),
            account_count: Set(Some(0)),
            status: Set(Some("0".to_string())),
            del_flag: Set(Some("0".to_string())),
            create_by: Set(Some("seed".to_string())),
            create_time: Set(Some(old_time())),
            update_by: Set(None),
            update_time: Set(None),
            remark: Set(None),
        })
        .exec(&db)
        .await
        .unwrap();

        // 2. 历史软删行（租户级联语义：del_flag='2' 但保留原域名）→ add 复活走显式列 CAS
        crate::entity::sys_tenant_domain::Entity::insert(DomainActiveModel {
            domain_id: Set(500),
            tenant_id: Set(10),
            domain: Set("revive.example.com".to_string()),
            domain_type: Set("1".to_string()),
            is_primary: Set(Some("1".to_string())),
            verify_status: Set(Some("2".to_string())),
            verify_token: Set(Some("old-token".to_string())),
            verified_at: Set(None),
            status: Set(Some("1".to_string())),
            del_flag: Set(Some("2".to_string())),
            create_by: Set(Some("legacy".to_string())),
            create_time: Set(Some(old_time())),
            update_by: Set(Some("legacy".to_string())),
            update_time: Set(Some(old_time())),
            remark: Set(Some("old-remark".to_string())),
        })
        .exec(&db)
        .await
        .unwrap();

        let revived = svc
            .add(
                TenantDomainAddDto {
                    tenant_id: 10,
                    domain: "  REVIVE.example.com  ".to_string(),
                    domain_type: "1".to_string(),
                    is_primary: None,
                    remark: Some("reborn".to_string()),
                },
                "admin",
                0,
            )
            .await
            .expect("软删行应可复活");
        assert_eq!(revived.domain_id, 500, "复活保留原主键");
        let row = active_row(&db, 500).await.expect("复活后活跃");
        assert_eq!(row.domain, "revive.example.com");
        assert_eq!(row.del_flag.as_deref(), Some("0"));
        assert_eq!(row.status.as_deref(), Some("0"));
        assert_eq!(row.is_primary.as_deref(), Some("0"));
        assert_eq!(row.verify_status.as_deref(), Some("0"));
        assert_ne!(row.verify_token.as_deref(), Some("old-token"));
        assert_ne!(row.update_time, Some(old_time()));
        assert_eq!(
            row.create_by.as_deref(),
            Some("legacy"),
            "复活保留 create_*"
        );
        assert_eq!(row.create_time, Some(old_time()));
        assert_eq!(row.update_by.as_deref(), Some("admin"));
        assert_eq!(row.remark.as_deref(), Some("reborn"));
        assert_eq!(audit_count(&db, 500, "UPDATE").await, 1);

        // 3. 写闸被占用：change_status 429 且一行未改
        let key = crate::common::write_guard::tenant_domain_key(10);
        let held = store
            .lock_acquire(&key, 30)
            .await
            .unwrap()
            .expect("预占租户域名闸");
        let blocked = svc
            .change_status(
                TenantDomainStatusDto {
                    domain_id: 500,
                    status: "1".to_string(),
                },
                "admin",
                0,
            )
            .await
            .expect_err("闸被占用应拒绝");
        assert_eq!(blocked.code, 429);
        assert_eq!(
            active_row(&db, 500).await.unwrap().status.as_deref(),
            Some("0")
        );
        store.lock_release(&held).await.unwrap();

        // 4. 启停：显式列 CAS 只改 status/update_by/update_time，保留验证/备注字段
        let before_toggle = active_row(&db, 500).await.unwrap();
        let tid = svc
            .change_status(
                TenantDomainStatusDto {
                    domain_id: 500,
                    status: "1".to_string(),
                },
                "admin",
                0,
            )
            .await
            .expect("启停成功");
        assert_eq!(tid, 10);
        let after_toggle = active_row(&db, 500).await.unwrap();
        assert_eq!(after_toggle.status.as_deref(), Some("1"));
        assert_eq!(after_toggle.verify_status, before_toggle.verify_status);
        assert_eq!(after_toggle.verify_token, before_toggle.verify_token);
        assert_eq!(after_toggle.remark, before_toggle.remark);
        assert_eq!(after_toggle.domain_type, before_toggle.domain_type);
        assert_eq!(after_toggle.create_by, before_toggle.create_by);
        assert_ne!(after_toggle.update_time, before_toggle.update_time);
        assert_eq!(audit_count(&db, 500, "UPDATE").await, 2);

        // 5. 删除：快照 CAS 软删并改名释放唯一键；重复删除 404 且不重复审计
        assert_eq!(svc.remove(500, "admin", 0).await.unwrap(), 10);
        assert!(active_row(&db, 500).await.is_none());
        let deleted = SysTenantDomain::find()
            .filter(DomainColumn::DomainId.eq(500))
            .one(&db)
            .await
            .unwrap()
            .expect("软删行仍在");
        assert_eq!(deleted.del_flag.as_deref(), Some("2"));
        assert_ne!(
            deleted.domain, "revive.example.com",
            "手工删除必须改名释放唯一键"
        );
        assert_eq!(audit_count(&db, 500, "DELETE").await, 1);
        let dup = svc
            .remove(500, "admin", 0)
            .await
            .expect_err("重复删除应 404");
        assert_eq!(dup.code, 404);
        assert_eq!(
            audit_count(&db, 500, "DELETE").await,
            1,
            "重复删除不得重复写审计"
        );
    }
}
