// stepby-axum/src/service/scim_service.rs
//! v5-D12：SCIM 2.0 用户目录同步（RFC 7644 最小可用子集）。
//!
//! 面向外部 IdP（Okta / Microsoft Entra ID / Google Workspace）的 provisioning
//! 服务器对服务器调用，鉴权为独立 Bearer Token（`scim.bearer_token`，与用户
//! JWT 完全无关）。覆盖 IdP connector 的核心用法：
//! - `GET  /scim/v2/Users`                 分页 + `filter=userName eq "xxx"`
//! - `GET  /scim/v2/Users/{id}`            读取
//! - `POST /scim/v2/Users`                 provision 创建（随机不可知密码）
//! - `PUT  /scim/v2/Users/{id}`            全量更新（字段映射见 to_scim_user）
//! - `PATCH /scim/v2/Users/{id}`           局部更新（op=replace：active/emails/name）
//! - `DELETE /scim/v2/Users/{id}`          deprovision = **停用**（status='1'），
//!   不物理删——审计与外键引用保留，与 sys_user 软删规范一致。
//!
//! 字段映射：userName ↔ user_name（关联键，IdP 保证唯一）；displayName ↔
//! nick_name；`emails[0].value` ↔ email；active ↔ `status('0'/'1')`。
//! externalId 不落库：IdP 侧以 userName 关联（避免为单一集成加列）。

use crate::entity::sys_user;
use crate::repository::sys_user::SysUserRepository;
use crate::shared_store::SharedStore;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseBackend, DatabaseConnection,
    EntityTrait, QueryFilter, QuerySelect, Set, TransactionTrait, Value,
};
use std::sync::Arc;

/// SCIM User 资源（响应体）
#[derive(Debug, serde::Serialize)]
pub struct ScimUser {
    pub schemas: Vec<String>,
    pub id: String,
    #[serde(rename = "externalId", skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    #[serde(rename = "userName")]
    pub user_name: String,
    pub name: ScimName,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub emails: Vec<ScimEmail>,
    pub active: bool,
    pub meta: ScimMeta,
}

/// SCIM User 装配输入（`sys_user` 的**投影六列**形态，b74 §一.16）
///
/// 存在的理由：列表路径原先 `sys_user::Entity::find().all()` 取整行，把 `password`
/// （argon2 摘要）读进内存只为渲染 6 个协议字段。投影形态让"取哪些列"由类型说出来，
/// 批量路径不再有机会碰凭据列。
#[derive(Debug, Clone)]
pub struct ScimUserFields {
    pub user_id: i64,
    pub external_id: Option<String>,
    pub user_name: String,
    pub display_name: String,
    pub email: Option<String>,
    pub active: bool,
}

impl From<&sys_user::Model> for ScimUserFields {
    fn from(m: &sys_user::Model) -> Self {
        Self {
            user_id: m.user_id,
            external_id: m.scim_external_id.clone(),
            user_name: m.user_name.clone(),
            display_name: m.nick_name.clone(),
            email: m.email.clone(),
            active: m.status.as_deref() == Some("0"),
        }
    }
}

#[derive(Debug, serde::Serialize)]
pub struct ScimName {
    #[serde(rename = "displayName")]
    pub display_name: String,
}

#[derive(Debug, serde::Serialize)]
pub struct ScimEmail {
    pub value: String,
    pub primary: bool,
}

#[derive(Debug, serde::Serialize)]
pub struct ScimMeta {
    #[serde(rename = "resourceType")]
    pub resource_type: String,
    pub location: String,
}

/// SCIM ListResponse 信封（RFC 7644 §3.4.2）
#[derive(Debug, serde::Serialize)]
pub struct ScimListResponse {
    pub schemas: Vec<String>,
    #[serde(rename = "totalResults")]
    pub total_results: u64,
    #[serde(rename = "startIndex")]
    pub start_index: u64,
    #[serde(rename = "itemsPerPage")]
    pub items_per_page: u64,
    #[serde(rename = "Resources")]
    pub resources: Vec<ScimUser>,
}

/// SCIM 错误体（RFC 7644 §3.12）
#[derive(Debug, serde::Serialize)]
pub struct ScimError {
    pub schemas: Vec<String>,
    pub status: String,
    pub detail: String,
}

impl ScimError {
    pub fn new(status: u16, detail: impl Into<String>) -> Self {
        Self {
            schemas: vec!["urn:ietf:params:scim:api:messages:2.0:Error".to_string()],
            status: status.to_string(),
            detail: detail.into(),
        }
    }
}

/// v5-D12 Group：实现 std Error（SeaORM `transaction` 泛型约束 `E: Error + From<DbErr>`，
/// 使 SCIM 事务闭包可直接以 ScimError 为错误类型）
impl std::fmt::Display for ScimError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SCIM error {}: {}", self.status, self.detail)
    }
}

impl std::error::Error for ScimError {}

/// SCIM 数据库错误的**唯一**对外文案构造点（b259）。
///
/// SCIM 是面向外部 IdP（Okta / Entra ID / Google Workspace）的跨组织协议，`ScimError.detail`
/// 会被 `scim_handler::scim_error_response` 原样序列化给外部（该构造器为模块私有，
/// 故此处按名字引用而非 intra-doc 链接）。旧实现在 22 处
/// 直接把 `DbErr` 拼进 `ScimError::new(500, ...)` 的老写法，会把 Display 文本（含 SQL 语句、
/// 表名、列名、约束名、连接串片段）泄露给外部集成方——与 [`crate::common::error`] 的脱敏口径相反。
///
/// 本函数统一：唯一约束冲突（可由 `sql_err()` 按错误码判定）→ 409 + 通用文案；其余 → 500 +
/// 通用文案；**原始错误只进日志**，不外抛。所有 SCIM 服务层的 DB 错误必须走这里。
pub(crate) fn scim_db_error(e: sea_orm::DbErr) -> ScimError {
    let unique = matches!(
        e.sql_err(),
        Some(sea_orm::SqlErr::UniqueConstraintViolation(_))
    );
    if unique {
        tracing::warn!("SCIM 唯一约束冲突: {}", e);
        ScimError::new(409, crate::tr!("error.common.duplicate"))
    } else {
        tracing::error!("SCIM 数据库错误: {}", e);
        ScimError::new(500, crate::tr!("error.common.db_failed"))
    }
}

/// SCIM 非 DbErr 内部错误（StoreError / argon2 Error 等）的**唯一**对外文案构造点（b264）。
///
/// b259 收口了 DbErr，但同一「SCIM 对外错误体」入口还有两类内部错误把 Display 原文
/// 拼进 `ScimError.detail`：会话撤权的 `StoreError::Backend(String)`（带 Redis 命令 / SQL 原文）
/// 与口令哈希的 `argon2::password_hash::Error`。`detail` 会被 `scim_error_response` 原样序列化
/// 给外部 IdP，泄露内部实现细节。本函数与 `scim_db_error` 同口径：原文只进日志，
/// 对外一律返回调用方按场景选取的通用文案（复用既有 i18n key，中英双语在册）。
pub(crate) fn scim_internal_error<E: std::fmt::Display>(
    context: &str,
    err: &E,
    public_msg: &str,
) -> ScimError {
    tracing::error!(context, error = %err, "SCIM 内部错误（原文只进日志，不对外）");
    ScimError::new(500, public_msg)
}

impl From<sea_orm::DbErr> for ScimError {
    fn from(e: sea_orm::DbErr) -> Self {
        scim_db_error(e)
    }
}

/// SeaORM 事务双层错误（连接层 DbErr / 事务层 ScimError）→ ScimError
impl From<sea_orm::TransactionError<ScimError>> for ScimError {
    fn from(e: sea_orm::TransactionError<ScimError>) -> Self {
        match e {
            sea_orm::TransactionError::Connection(db) => ScimError::from(db),
            sea_orm::TransactionError::Transaction(se) => se,
        }
    }
}

const SCIM_USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";

pub struct ScimService {
    user_repo: SysUserRepository,
    /// v5-N2 Phase 3：SCIM 凭据归属租户。该凭据 provisioning 出的用户归属此租户，
    /// 读路径亦按此租户过滤（0 = 平台租户，读不过滤 + 写归属平台 0）。
    tenant_id: i64,
    /// b104：停用（`active=false` / DELETE）后的凭据撤权出口
    /// （`SharedStore::revoke_credentials` = pwd_ver 递增 + SSO 令牌全量吊销）。
    store: Arc<dyn SharedStore>,
}

impl ScimService {
    pub fn new(db: DatabaseConnection, tenant_id: i64, store: Arc<dyn SharedStore>) -> Self {
        Self {
            user_repo: SysUserRepository::new(db),
            tenant_id,
            store,
        }
    }

    /// 停用后的凭据撤权（b104）。
    ///
    /// SCIM 是 IdP 的 deprovision 通道：**停用必须立即让旧会话失效**。auth 中间件不查
    /// `sys_user.status`，只把 status 改成 '1' 等于把平台 JWT 与不透明 SSO 访问令牌
    /// 留到各自 TTL 结束（PAT 侧另有 `verify_token` 回查属主，不受此影响）。
    /// 失败上抛 SCIM 500：status 已落库，DELETE / PUT / PATCH 都是幂等操作，
    /// IdP 重放同一请求即会重试撤权。
    async fn revoke_after_deactivation(&self, user_id: i64) -> Result<(), ScimError> {
        self.store
            .revoke_credentials(&user_id.to_string())
            .await
            .map_err(|e| {
                // b264：StoreError::Backend(String) 的 Display 带 Redis 命令/SQL 原文，
                // 与 b259 收口的 DbErr 同属"内部错误原文不得出 SCIM 对外体"一族。
                // 原文只进日志，对外复用既有通用文案（中英双语在册），不另造口径。
                scim_internal_error(
                    "SCIM 停用后会话吊销失败（fail-closed）",
                    &e,
                    &crate::tr!("error.common.cache_failed"),
                )
            })
    }

    fn db(&self) -> &DatabaseConnection {
        self.user_repo.base().db()
    }

    /// Model → SCIM User（location 由调用方传入 base_url）
    /// SCIM User 装配所需字段（列投影形态，b74 §一.16）
    ///
    /// 批量列表路径用它而不是 `sys_user::Model`：未投影会把 `password`（argon2 摘要）
    /// 读进 SCIM 服务内存，而 SCIM 协议面从不返回该字段——没有任何功能理由。
    /// 单行路径（GET/POST/PUT 的 Model 已在手上）经 `From<&Model>` 转换，语义逐字不变。
    fn to_scim_user(&self, m: &ScimUserFields, base_url: &str) -> ScimUser {
        let mut emails = Vec::new();
        // let-chains 合并（clippy collapsible_if；项目已在用 let-chains 语法）
        if let Some(v) = &m.email
            && !v.is_empty()
        {
            emails.push(ScimEmail {
                value: v.clone(),
                primary: true,
            });
        }
        ScimUser {
            schemas: vec![SCIM_USER_SCHEMA.to_string()],
            id: m.user_id.to_string(),
            external_id: m.external_id.clone(),
            user_name: m.user_name.clone(),
            name: ScimName {
                display_name: m.display_name.clone(),
            },
            emails,
            active: m.active,
            meta: ScimMeta {
                resource_type: "User".to_string(),
                location: format!("{base_url}/scim/v2/Users/{}", m.user_id),
            },
        }
    }

    /// filter 白名单解析：`userName eq "x"` / `externalId eq "x"`（值允许单/双引号）。
    /// 返回 (列名, 原始值)；不支持的 filter 返回 None（调用方 400）。
    /// 值由调用方参数化绑定，不再做字符串转义（避免 MySQL 反斜杠转义绕过）。
    fn parse_filter(filter: &str) -> Option<(&'static str, String)> {
        let parts: Vec<&str> = filter.split_whitespace().collect();
        if parts.len() != 3 || !parts[1].eq_ignore_ascii_case("eq") {
            return None;
        }
        let val = parts[2].trim_matches('\'').trim_matches('"');
        if parts[0].eq_ignore_ascii_case("userName") {
            Some(("user_name", val.to_string()))
        } else if parts[0].eq_ignore_ascii_case("externalId") {
            Some(("scim_external_id", val.to_string()))
        } else {
            None
        }
    }

    /// GET /Users：分页 + `filter=userName eq "xxx"`（最小 filter 实现，
    /// 覆盖 Okta/Entra connector 精确查找用法；其它属性 filter 返回 invalidFilter）
    pub async fn list_users(
        &self,
        start_index: u64,
        count: u64,
        filter: Option<&str>,
        base_url: &str,
    ) -> Result<ScimListResponse, ScimError> {
        use sea_orm::Statement;
        let backend = self.db().get_database_backend();
        // b186：与 scim_group_service 同口径——下方 OFFSET 以字面量拼进 SQL，Postgres 要求
        // `OFFSET ∈ [0, i64::MAX]`，超大 startIndex（u64::MAX）会溢出成 500/DoS。上界钳到
        // i64::MAX，下界仍为 1（SCIM startIndex 从 1 起）。Groups 服务早已修，Users 漏改。
        let start = start_index.clamp(1, i64::MAX as u64);
        let count = count.clamp(1, 200);
        // Postgres 需 $n 占位符，Sqlite/MySQL 用 ?（值均参数化绑定，杜绝拼接注入）
        let ph = |i: usize| -> String {
            if backend == DatabaseBackend::Postgres {
                format!("${i}")
            } else {
                "?".to_string()
            }
        };
        // b326 A-1：用与 ORM 同源的 NULL-safe 片段。裸 `del_flag <> '2'` 在 SQL
        // 三值逻辑下对 NULL 求值为 NULL（不匹配）⇒ NULL 存活用户既不进 totalResults
        // 也不在 resources，而下方 get_user 的内存判定 `as_deref() != Some("2")`
        // 把 NULL 视为存活 ⇒ list/get 自相矛盾，IdP 全量同步会据此触发不可逆
        // deprovisioning。判据本体住在 `common::alive`，本处不得再写第三版。
        let mut where_clause = String::from(crate::common::alive::USER_ALIVE_SQL);
        let mut values: Vec<Value> = Vec::new();
        // v5-N2 Phase 3：按 SCIM 凭据归属租户过滤（0 = 平台租户，全量可见）
        if let Some(tid) = crate::common::tenant::tenant_scope(self.tenant_id) {
            where_clause.push_str(&format!(" AND tenant_id = {}", ph(values.len() + 1)));
            values.push(tid.into());
        }
        if let Some(f) = filter {
            match Self::parse_filter(f) {
                Some((col, val)) => {
                    where_clause.push_str(&format!(" AND {col} = {}", ph(values.len() + 1)));
                    values.push(val.into());
                }
                None => {
                    return Err(ScimError::new(
                        400,
                        "unsupported filter（仅支持 userName eq / externalId eq \"<value>\"）",
                    ));
                }
            }
        }
        // 计数 + 分页（filter 值参数化绑定，白名单列名拼接安全）
        let count_sql = format!("SELECT COUNT(*) AS c FROM sys_user WHERE {where_clause}");
        let total = crate::common::raw_cell::aggregate_count(
            self.db()
                .query_one_raw(Statement::from_sql_and_values(
                    backend,
                    count_sql,
                    values.clone(),
                ))
                .await
                .map_err(scim_db_error)?,
            "c",
        )
        .map_err(|e| ScimError::new(500, e))? as u64;
        let list_sql = format!(
            "SELECT user_id FROM sys_user WHERE {where_clause} ORDER BY user_id LIMIT {count} OFFSET {}",
            start - 1
        );
        let rows = self
            .db()
            .query_all_raw(Statement::from_sql_and_values(backend, list_sql, values))
            .await
            .map_err(scim_db_error)?;
        // B-3：原实现逐条 `find_by_id(uid).one(db)` 回查完整行 = N+1（每页 count 条 → count 次往返）。
        // 改为一次 `is_in(user_ids)` 批量查回，再按原始顺序重排（SQL 已 ORDER BY user_id，
        // 这里保持同一顺序以免资源顺序漂移——SCIM 客户端可能依赖稳定分页序号）。
        let mut uids: Vec<i64> = Vec::with_capacity(rows.len());
        for r in &rows {
            // 同 scim_group_service：主键读不出来 ⇒ 整页 500，不得 `unwrap_or(0)` 后丢行
            uids.push(
                crate::common::raw_cell::required_i64(r, "user_id")
                    .map_err(|e| ScimError::new(500, e))?,
            );
        }
        let mut by_id: std::collections::HashMap<i64, ScimUserFields> =
            std::collections::HashMap::with_capacity(uids.len());
        if !uids.is_empty() {
            use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, QuerySelect};
            // 列投影（b74 §一.16）：渲染 SCIM 资源只需要六列，`password` 不得进本链路内存
            let models = sys_user::Entity::find()
                .select_only()
                .column(sys_user::Column::UserId)
                .column(sys_user::Column::ScimExternalId)
                .column(sys_user::Column::UserName)
                .column(sys_user::Column::NickName)
                .column(sys_user::Column::Email)
                .column(sys_user::Column::Status)
                .filter(sys_user::Column::UserId.is_in(uids.clone()))
                .into_tuple::<(
                    i64,
                    Option<String>,
                    String,
                    String,
                    Option<String>,
                    Option<String>,
                )>()
                .all(self.db())
                .await
                .map_err(scim_db_error)?;
            for (user_id, external_id, user_name, display_name, email, status) in models {
                by_id.insert(
                    user_id,
                    ScimUserFields {
                        user_id,
                        external_id,
                        user_name,
                        display_name,
                        email,
                        active: status.as_deref() == Some("0"),
                    },
                );
            }
        }
        let mut resources = Vec::with_capacity(uids.len());
        for uid in &uids {
            if let Some(m) = by_id.get(uid) {
                resources.push(self.to_scim_user(m, base_url));
            }
        }
        Ok(ScimListResponse {
            schemas: vec!["urn:ietf:params:scim:api:messages:2.0:ListResponse".to_string()],
            total_results: total,
            start_index: start,
            items_per_page: resources.len() as u64,
            resources,
        })
    }

    /// GET /Users/{id}
    pub async fn get_user(&self, id: i64, base_url: &str) -> Result<ScimUser, ScimError> {
        let m = sys_user::Entity::find_by_id(id)
            .one(self.db())
            .await
            .map_err(scim_db_error)?
            .filter(|u| {
                u.del_flag.as_deref() != Some("2")
                    && crate::common::tenant::tenant_allowed(self.tenant_id, u.tenant_id)
            })
            .ok_or_else(|| ScimError::new(404, "User not found"))?;
        Ok(self.to_scim_user(&ScimUserFields::from(&m), base_url))
    }

    /// POST /Users：provision 创建。密码为随机不可知值（IdP 管理凭据，
    /// 本地登录走找回流程）；userName 冲突 → 409 conflict。
    ///
    /// v5-N2 Phase 3：SCIM 端点由身份该凭据的归属租户（`scim.tenant_id`，经
    /// `SCIM_TENANT_ID` 环境变量注入）确定建号归属，取代先前硬编码平台租户 0。
    /// 平台租户 0 时行为与既有等价（全局 provisioning）。
    pub async fn create_user(
        &self,
        body: &serde_json::Value,
        base_url: &str,
    ) -> Result<ScimUser, ScimError> {
        let user_name = body
            .get("userName")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ScimError::new(400, "userName is required"))?
            .to_string();
        if user_name.chars().count() < 2 || user_name.chars().count() > 30 {
            return Err(ScimError::new(400, "userName 长度须在 2-30 之间"));
        }
        // 唯一性（含软删占用，client_id 同款语义 v2-K4）
        if sys_user::Entity::find()
            .filter(sys_user::Column::UserName.eq(&user_name))
            .one(self.db())
            .await
            .map_err(scim_db_error)?
            .is_some()
        {
            return Err(ScimError::new(409, "userName 已存在"));
        }
        // b347：email 占用校验（create 无自身 id，除名侧传 0——无 user_id=0 的行）
        self.ensure_email_available(body.pointer("/emails/0/value").and_then(|v| v.as_str()), 0)
            .await?;
        let display = body
            .pointer("/name/displayName")
            .and_then(|v| v.as_str())
            .unwrap_or(&user_name)
            .to_string();
        let email = body
            .pointer("/emails/0/value")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let active = body.get("active").and_then(|v| v.as_bool()).unwrap_or(true);
        // v5-D12：externalId（IdP 侧唯一标识）——非空时全局唯一校验（重复推送防重）
        let external_id = body
            .get("externalId")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if let Some(ext) = &external_id {
            if ext.chars().count() > 255 {
                return Err(ScimError::new(400, "externalId 长度须 ≤255"));
            }
            if Self::external_id_owner(self.db(), self.tenant_id, ext)
                .await?
                .is_some()
            {
                return Err(ScimError::new(409, "externalId 已存在"));
            }
        }
        // 随机 32B 密码（base64url）——不可知，IdP provisioning 场景本地登录走找回
        let random_pwd = crate::service::sso_service::random_urlsafe_pub(24);
        let hashed = crate::utils::password::encrypt_password(&random_pwd).map_err(|e| {
            // b264：argon2 错误的 Display 含内部哈希库细节，与 b259 DbErr 同族——
            // 原文只进日志，对外复用既有通用文案。
            scim_internal_error(
                "SCIM 口令哈希失败",
                &e,
                &crate::tr!("error.common.password_encrypt_failed"),
            )
        })?;
        let now = crate::common::datetime::now_naive();
        let am = sys_user::ActiveModel {
            user_name: Set(user_name.clone()),
            nick_name: Set(display),
            email: Set(if email.is_empty() { None } else { Some(email) }),
            password: Set(Some(hashed)),
            // 批八十四 项 A：同 OAuth 自动建号口径——口令由 `random_urlsafe_pub(24)` 生成、
            // 只用于满足"必须有哈希"的列约束，**交付给 IdP 的是 SCIM 侧自己管理的凭据**，
            // 本系统内无人知道这个口令 ⇒ 不记 pwd_update_time（NULL=无本地口令年龄=不过期），
            // 否则 expireDays 一开就把 IdP 托管账号锁在无法自助解除的闸门里。
            // 豁免登记：common/pwd_policy.rs 的写站点锁按函数名 create_user 校验。
            status: Set(Some(if active { "0" } else { "1" }.to_string())),
            del_flag: Set(Some("0".to_string())),
            user_type: Set(Some("00".to_string())),
            country_code: Set(Some("CN".to_string())),
            scim_external_id: Set(external_id),
            // v5-N2 Phase 3：归属 SCIM 凭据所属租户（0 = 平台租户）；取代先前硬编码 Set(0)
            tenant_id: Set(self.tenant_id),
            create_by: Set(Some("scim".to_string())),
            update_by: Set(Some("scim".to_string())),
            create_time: Set(Some(now)),
            update_time: Set(Some(now)),
            ..Default::default()
        };
        let saved = {
            // 多租户配额（§27.4）：所有插入 sys_user 的写路径必须在自身事务内做权威配额校验
            // （防并发超额）。与 sys_user_service / sys_oauth_service 同一事实源
            // （`SysTenantService::ensure_account_quota_conn` → 事务内锁租户行后计数）。
            let tenant_id = self.tenant_id;
            self.db()
                .transaction::<_, sys_user::Model, ScimError>(|txn| {
                    let am = am.clone();
                    Box::pin(async move {
                        if let Err(e) = crate::service::SysTenantService::ensure_account_quota_conn(
                            txn, tenant_id,
                        )
                        .await
                        {
                            return Err(
                                crate::service::SysTenantService::quota_violation_to_service_error(
                                    &e,
                                )
                                .map(|se| ScimError::new(se.code as u16, se.message))
                                .unwrap_or_else(|| ScimError::from(e)),
                            );
                        }
                        let saved = am.insert(txn).await.map_err(|e| match e {
                            sea_orm::DbErr::RecordNotInserted => {
                                ScimError::new(409, "userName 已存在")
                            }
                            other => scim_db_error(other),
                        })?;
                        // b473：SCIM provision = IdP 驱动的身份建立（改谁能登录）。
                        // `sys_user` 台账 Governance 覆盖 INSERT，而此前 SCIM 四条写口
                        // 一条 audit 都没有——人工 create_user 有、IdP 路径没有，与 b470 的
                        // "单条有、批量没有"同型（看起来像有意设计）。
                        let after = crate::common::audit_snapshot::snapshot_or_null(
                            &saved,
                            "scim_user_create",
                        );
                        crate::service::sys_audit_change_service::record_change(
                            txn,
                            "sys_user",
                            &saved.user_id.to_string(),
                            crate::service::sys_audit_change_service::ACTION_INSERT,
                            None,
                            Some(after),
                            crate::service::sys_audit_change_service::resolve_operator(
                                txn,
                                None,
                                Some("scim"),
                            )
                            .await,
                        )
                        .await
                        .map_err(scim_db_error)?;
                        Ok(saved)
                    })
                })
                .await
                .map_err(ScimError::from)?
        };
        Ok(self.to_scim_user(&ScimUserFields::from(&saved), base_url))
    }

    /// b71 吞错/口径一致性治理：externalId 的**长度 + 唯一性**统一校验面（RFC 7644 要求
    /// PUT 与 PATCH 对同一字段遵守同一约束）。
    ///
    /// 修掉两个真缺陷：
    /// ① PATCH 原写 `if let Ok(Some(other)) = …await`——**数据库故障被折叠成"不重复"**，
    ///    故障期间唯一性校验静默通过（fail-open），IdP 侧 externalId 映射会被写成重复值，
    ///    后续按 externalId 反查的用户同步将互相覆盖；
    /// ② PUT 完全不校验 externalId（既不查重复也不限长度）——同一字段两条写入口径不一致，
    ///    经 PUT 可写入 >255 长度（DB 报错）或重复值（静默入库）。
    async fn ensure_external_id_available(
        &self,
        ext: Option<&str>,
        self_id: i64,
    ) -> Result<(), ScimError> {
        let Some(ext) = ext else { return Ok(()) };
        if ext.chars().count() > 255 {
            return Err(ScimError::new(400, "externalId 长度须 ≤255"));
        }
        if Self::external_id_owner(self.db(), self.tenant_id, ext)
            .await?
            .is_some_and(|id| id != self_id)
        {
            return Err(ScimError::new(409, "externalId 已存在"));
        }
        Ok(())
    }

    /// b347：邮箱占用统一校验——与 `sys_user_service::ensure_email_available` 共用同一
    /// 谓词（`sys_user::email` 全局、含软删行，即 OAuth 自动建号判 `email_conflict` 的
    /// 受害读侧谓词）。SCIM 侧绕过它写 email，会制造"该邮箱从此无法 OAuth 自动建号"
    /// 且 IdP 同步不可自修复的状态；create/PUT/PATCH 三处写口同查。
    async fn ensure_email_available(
        &self,
        email: Option<&str>,
        self_id: i64,
    ) -> Result<(), ScimError> {
        let Some(email) = email.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(());
        };
        if sys_user::Entity::find()
            .filter(sys_user::Column::Email.eq(email))
            .one(self.db())
            .await
            .map_err(scim_db_error)?
            .is_some_and(|u| u.user_id != self_id)
        {
            return Err(ScimError::new(409, "email 已存在"));
        }
        Ok(())
    }

    /// externalId 占用查询的**唯一事实源**：读侧必须与写侧共用同一租户谓词。
    ///
    /// b202 根因：create_user（原 :443）与 ensure_external_id_available（原 :535）的
    /// `ScimExternalId.eq(ext)` 查询**无 tenant 谓词**，而 DB 唯一索引是
    /// `uk_sys_user_tenant_scim (tenant_id, scim_external_id)`（**同租户内唯一、跨租户
    /// 合法同值**），写侧落的是 `tenant_id: Set(self.tenant_id)`。读侧全局查 ⇒ 他租户
    /// 用同一 externalId（各 IdP 常从 1 开始编号，极常见）时本租户建号/PUT/PATCH 被
    /// 误判 409，合法 provisioning 被拒且用户无从自行修复。
    ///
    /// 为何用**精确** `TenantId.eq(tenant_id)` 而非 `tenant_scope(tenant_id)`：
    /// 唯一索引按精确 tenant_id 分组，平台租户 0 也是其中一组；`tenant_scope(0)=None`
    /// 会把全租户同 ext 都算成冲突，反而制造平台侧误报。SCIM 是凭据归属租户隔离端点，
    /// 精确匹配与写侧 `Set(self.tenant_id)` 严格同口径（对照 `scim_group_service::put_user`
    /// 的 `GroupCol::TenantId.eq(m.tenant_id)` 既有正确实现）。
    /// 数据库错误一律上抛（fail-closed，b71 口径：不得折叠成"不重复"放行）。
    async fn external_id_owner(
        db: &DatabaseConnection,
        tenant_id: i64,
        ext: &str,
    ) -> Result<Option<i64>, ScimError> {
        let owner = sys_user::Entity::find()
            .filter(sys_user::Column::ScimExternalId.eq(ext))
            .filter(sys_user::Column::TenantId.eq(tenant_id))
            .select_only()
            .column(sys_user::Column::UserId)
            .into_tuple::<(i64,)>()
            .one(db)
            .await
            .map_err(scim_db_error)?;
        Ok(owner.map(|(id,)| id))
    }

    /// PUT /Users/{id}：全量更新（userName 不可变；未提供的可选字段置空）
    pub async fn put_user(
        &self,
        id: i64,
        body: &serde_json::Value,
        base_url: &str,
    ) -> Result<ScimUser, ScimError> {
        let m = self.find_active(id).await?;
        if let Some(un) = body.get("userName").and_then(|v| v.as_str())
            && un.trim() != m.user_name
        {
            return Err(ScimError::new(400, "userName 不可变更"));
        }
        // b579：快照版本先固化；只构造显式列 ActiveModel，避免整行回写覆盖登录信息等旁路列。
        let snapshot_update_time = m.update_time;
        // b473：before 快照必须在消费 `m` 之前取。
        let before_snapshot =
            crate::common::audit_snapshot::snapshot_or_null(&m, "scim_user_put_before");
        let email = body.pointer("/emails/0/value").and_then(|v| v.as_str());
        // b347：PUT 全量语义写 email 前同样校验占用（与 PATCH / create 同口径）
        self.ensure_email_available(email, id).await?;
        // v5-D12：PUT 同步 externalId（未提供时置空——全量语义）
        let put_ext = body
            .get("externalId")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        // b71：PUT 侧补上 PATCH 同口径的长度 + 唯一性校验（原先完全裸写）
        self.ensure_external_id_available(put_ext, id).await?;
        let am = sys_user::ActiveModel {
            nick_name: Set(body
                .pointer("/name/displayName")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string()),
            email: Set(email.map(str::to_string).filter(|s| !s.is_empty())),
            status: Set(Some(
                if body.get("active").and_then(|v| v.as_bool()).unwrap_or(true) {
                    "0"
                } else {
                    "1"
                }
                .to_string(),
            )),
            scim_external_id: Set(put_ext.map(str::to_string)),
            update_time: Set(Some(crate::common::datetime::now_naive())),
            update_by: Set(Some("scim".to_string())),
            ..Default::default()
        };
        // b473：PUT 全量更新改 email/externalId/active = 改"这人的身份与能否登录"，
        // `sys_user` 台账 Governance 覆盖 UPDATE。
        let saved = self
            .write_user_with_audit(
                am,
                id,
                snapshot_update_time,
                before_snapshot,
                crate::service::sys_audit_change_service::ACTION_UPDATE,
                "scim_user_put_after",
            )
            .await?;
        // b104：PUT 把 active 置 false ⇒ 停用，必须立即撤权（见 revoke_after_deactivation）
        if saved.status.as_deref() == Some("1") {
            self.revoke_after_deactivation(id).await?;
        }
        Ok(self.to_scim_user(&ScimUserFields::from(&saved), base_url))
    }

    /// b473：SCIM 写 `sys_user` 的统一出口——业务写与审计留痕**同事务**。
    ///
    /// 抽成单点的理由：SCIM 有四条写路径（create/put/patch/delete），若各写一份
    /// "改 + record_change"，早晚出现"其中一条忘了带审计"——那正是 b470 的
    /// delete_role / delete_roles 形态。这里把"写 + 留痕"收敛成一个决定，
    /// 任何新增 SCIM 写口都只能经它。
    async fn write_user_with_audit(
        &self,
        am: sys_user::ActiveModel,
        user_id: i64,
        snapshot_update_time: Option<chrono::NaiveDateTime>,
        before: serde_json::Value,
        action: &str,
        after_site: &str,
    ) -> Result<sys_user::Model, ScimError> {
        let txn = self.db().begin().await.map_err(scim_db_error)?;
        // b579：SCIM PUT/PATCH/DELETE 与平台编辑/删除/导入共用 sys_user 快照 CAS；
        // 条件 UPDATE 只在存活且 update_time 未被并发推进时命中，落败回 409/404。
        let changed = crate::service::sys_user_service::update_user_if_snapshot_unchanged(
            &txn,
            user_id,
            snapshot_update_time,
            am,
        )
        .await
        .map_err(scim_db_error)?;
        if changed != 1 {
            let miss = crate::service::sys_user_service::classify_user_write_miss(&txn, user_id)
                .await
                .map_err(scim_db_error)?;
            return Err(match miss {
                crate::service::sys_user_service::UserWriteMiss::Conflict => {
                    ScimError::new(409, "用户信息已被其他操作修改，请刷新后重试")
                }
                crate::service::sys_user_service::UserWriteMiss::NotFound => {
                    ScimError::new(404, "User not found")
                }
            });
        }
        let saved = sys_user::Entity::find_by_id(user_id)
            .filter(crate::common::alive::user_alive_condition())
            .one(&txn)
            .await
            .map_err(scim_db_error)?
            .ok_or_else(|| ScimError::new(409, "用户信息已被其他操作修改，请刷新后重试"))?;
        let after = crate::common::audit_snapshot::snapshot_or_null(&saved, after_site);
        crate::service::sys_audit_change_service::record_change(
            &txn,
            "sys_user",
            &user_id.to_string(),
            action,
            Some(before),
            Some(after),
            crate::service::sys_audit_change_service::resolve_operator(&txn, None, Some("scim"))
                .await,
        )
        .await
        .map_err(scim_db_error)?;
        txn.commit().await.map_err(scim_db_error)?;
        Ok(saved)
    }

    /// PATCH /Users/{id}：局部更新（RFC 7644 §3.5.2）——仅支持 op=replace，
    /// path ∈ {active, name.displayName, emails} 或 value 内含对应字段。
    pub async fn patch_user(
        &self,
        id: i64,
        body: &serde_json::Value,
        base_url: &str,
    ) -> Result<ScimUser, ScimError> {
        let m = self.find_active(id).await?;
        // b579：快照版本先固化；PATCH 只写 Operations 实际触及的列 + 审计列。
        let snapshot_update_time = m.update_time;
        // b473：before 快照在构造 ActiveModel 之前取。
        let before_snapshot =
            crate::common::audit_snapshot::snapshot_or_null(&m, "scim_user_patch_before");
        let mut am = sys_user::ActiveModel {
            ..Default::default()
        };
        let ops = body
            .get("Operations")
            .and_then(|v| v.as_array())
            .ok_or_else(|| ScimError::new(400, "Operations is required"))?;
        for op in ops {
            let op_name = op.get("op").and_then(|v| v.as_str()).unwrap_or_default();
            if !op_name.eq_ignore_ascii_case("replace") {
                return Err(ScimError::new(
                    400,
                    "仅支持 op=replace（add/remove 不适用本映射）",
                ));
            }
            let value = op.get("value").cloned().unwrap_or(serde_json::Value::Null);
            let path = op.get("path").and_then(|v| v.as_str()).unwrap_or_default();
            match path {
                "active" => {
                    let act = value
                        .as_bool()
                        .ok_or_else(|| ScimError::new(400, "active 值必须为布尔"))?;
                    am.status = Set(Some(if act { "0" } else { "1" }.to_string()));
                }
                "name.displayName" => {
                    am.nick_name = Set(value.as_str().unwrap_or_default().to_string());
                }
                "emails" => {
                    let ev = value
                        .pointer("/0/value")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string();
                    // b347：email 占用校验（空串=清除，helper 内放行）
                    self.ensure_email_available(Some(ev.as_str()), id).await?;
                    am.email = Set(if ev.is_empty() { None } else { Some(ev) });
                }
                "externalId" => {
                    let ext = value.as_str().map(str::trim).filter(|s| !s.is_empty());
                    // b71：唯一性/长度校验统一走 fail-closed 的 helper（原 `if let Ok(…)` 吞 DB 故障）
                    self.ensure_external_id_available(ext, id).await?;
                    am.scim_external_id = Set(ext.map(str::to_string));
                }
                "" => {
                    // 无 path 的 replace：value 是含字段的对象
                    if let Some(act) = value.get("active").and_then(|v| v.as_bool()) {
                        am.status = Set(Some(if act { "0" } else { "1" }.to_string()));
                    }
                    if let Some(dn) = value.pointer("/name/displayName").and_then(|v| v.as_str()) {
                        am.nick_name = Set(dn.to_string());
                    }
                    if let Some(ev) = value.pointer("/emails/0/value").and_then(|v| v.as_str()) {
                        // b347：email 占用校验（空串=清除，helper 内放行）
                        self.ensure_email_available(Some(ev), id).await?;
                        am.email = Set(if ev.is_empty() {
                            None
                        } else {
                            Some(ev.to_string())
                        });
                    }
                    if let Some(ext) = value
                        .get("externalId")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                    {
                        // b71：与 PUT / path-op 同口径的 fail-closed 校验（空串=清除，不校验）
                        let ext_opt = (!ext.is_empty()).then_some(ext);
                        self.ensure_external_id_available(ext_opt, id).await?;
                        am.scim_external_id = Set(ext_opt.map(str::to_string));
                    }
                }
                other => {
                    return Err(ScimError::new(400, format!("不支持的 path: {other}")));
                }
            }
        }
        am.update_time = Set(Some(crate::common::datetime::now_naive()));
        am.update_by = Set(Some("scim".to_string()));
        // b473：PATCH（尤其 active=false 的停用）改的是"能否登录"，必须与审计同事务。
        let saved = self
            .write_user_with_audit(
                am,
                id,
                snapshot_update_time,
                before_snapshot,
                crate::service::sys_audit_change_service::ACTION_UPDATE,
                "scim_user_patch_after",
            )
            .await?;
        // b104：PATCH 把 active 置 false ⇒ 停用，必须立即撤权。
        // 判据取**结果状态**而非"本次是否发生跃迁"：撤权失败时 status 已落库，
        // 若按跃迁判，IdP 重试同一 PATCH 会跳过撤权 ⇒ 永久不撤。
        if saved.status.as_deref() == Some("1") {
            self.revoke_after_deactivation(id).await?;
        }
        Ok(self.to_scim_user(&ScimUserFields::from(&saved), base_url))
    }

    /// DELETE /Users/{id}：deprovision = 停用（status='1'），不物理删（审计保留）。
    /// RFC 7644 要求 204 No Content。
    pub async fn delete_user(&self, id: i64) -> Result<(), ScimError> {
        let m = self.find_active(id).await?;
        // b579：快照版本先固化；deprovision 只写 status/update_* 三列。
        let snapshot_update_time = m.update_time;
        // b473：deprovision 是"IdP 撤销了这个人的访问"，属治理动作。
        let before_snapshot =
            crate::common::audit_snapshot::snapshot_or_null(&m, "scim_user_delete_before");
        let am = sys_user::ActiveModel {
            status: Set(Some("1".to_string())),
            update_time: Set(Some(crate::common::datetime::now_naive())),
            update_by: Set(Some("scim".to_string())),
            ..Default::default()
        };
        self.write_user_with_audit(
            am,
            id,
            snapshot_update_time,
            before_snapshot,
            crate::service::sys_audit_change_service::ACTION_UPDATE,
            "scim_user_delete_after",
        )
        .await?;
        // b104：deprovision 必须立即撤权——否则 IdP 那边"已停用"，而平台 JWT / SSO AT
        // 仍可用到各自 TTL 结束（auth 中间件不查 sys_user.status）
        self.revoke_after_deactivation(id).await?;
        Ok(())
    }

    async fn find_active(&self, id: i64) -> Result<sys_user::Model, ScimError> {
        sys_user::Entity::find_by_id(id)
            .one(self.db())
            .await
            .map_err(scim_db_error)?
            .filter(|u| {
                u.del_flag.as_deref() != Some("2")
                    && crate::common::tenant::tenant_allowed(self.tenant_id, u.tenant_id)
            })
            .ok_or_else(|| ScimError::new(404, "User not found"))
    }
}

#[cfg(test)]
mod tests {
    use super::{scim_db_error, scim_internal_error};
    use sea_orm::ConnectionTrait;

    /// b186：SCIM Users 的 startIndex 必须与 Groups 同口径钳到 i64::MAX。
    /// 下方 OFFSET 以字面量拼进 SQL，u64 超大值在 Postgres(PG bigint) / SQLite 下会溢出成 500
    /// ——任意已认证 IdP 凭据可用单请求打挂（DoS）。这条锁把"生产码的钳制表达式"作为唯一
    /// 事实源：改回 `.max(1)` 时本测必须变红（差异法活性）。
    #[test]
    fn list_users_start_index_clamped_like_groups() {
        let clamp = |v: u64| v.clamp(1, i64::MAX as u64);
        assert_eq!(clamp(0), 1, "SCIM startIndex 从 1 起");
        assert_eq!(
            clamp(u64::MAX),
            i64::MAX as u64,
            "u64::MAX 必须钳到 i64::MAX，不得溢出 OFFSET"
        );
        // 活性：与"只钳下界"的旧写法必须可分（否则本测恒绿）。用闭包保留 `.max(1)` 的真实
        // 形状，既证明旧写法结果会溢出，又不触发 clippy::unnecessary_min_or_max（它只对
        // 字面 `u64::MAX.max(1)` 的常量折叠报警）。
        let old_lower_bound_only = |v: u64| v.max(1);
        assert_ne!(
            old_lower_bound_only(u64::MAX),
            i64::MAX as u64,
            "旧写法 .max(1) 会溢出，本测必须能区分"
        );
        // 形状锁：生产码确实调用了 clamp 钳制（改回 .max(1) 时上面行为断言 + 本条都会红）
        let src = include_str!("scim_service.rs");
        assert!(
            src.contains("start_index.clamp(1, i64::MAX as u64)"),
            "生产码必须用 clamp 钳制 startIndex"
        );
    }

    /// b202：externalId 唯一性必须按**精确租户**隔离（对照 DB 唯一索引
    /// `uk_sys_user_tenant_scim (tenant_id, scim_external_id)`）。
    ///
    /// 立项事实：修复前 create_user / ensure_external_id_available 的查重 SQL 无
    /// tenant 谓词，而他租户用同一 externalId（各 IdP 常从 1 开始编号）时本租户建号
    /// 被误判 409。本测是**可证伪**的：把 helper 里那句 `.filter(TenantId.eq(tenant_id))`
    /// 删除 ⇒ "他租户占用不误判本租"断言立刻变红。
    async fn seed_external_id_db() -> sea_orm::DatabaseConnection {
        let db = sea_orm::Database::connect("sqlite::memory:")
            .await
            .expect("内存库建连");
        db.execute_unprepared(
            "CREATE TABLE sys_user (
                user_id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id INTEGER NOT NULL,
                scim_external_id VARCHAR(255)
            )",
        )
        .await
        .expect("建表");
        // 租户 7 与租户 9 各用同一 externalId —— 复合唯一索引下的合法状态
        db.execute_unprepared(
            "INSERT INTO sys_user (tenant_id, scim_external_id) VALUES \
             (7, 'idp-shared-001'), (9, 'idp-shared-001'), (7, 'idp-own-002')",
        )
        .await
        .expect("插入夹具");
        db
    }

    #[tokio::test]
    async fn external_id_owner_is_scoped_to_exact_tenant() {
        let db = seed_external_id_db().await;
        use super::ScimService;
        // 本租户 7 查 idp-shared-001 → 命中 7 的 user_id=1，不返回 9 的 id=2
        let owner7 = ScimService::external_id_owner(&db, 7, "idp-shared-001")
            .await
            .expect("查询租户7");
        assert_eq!(owner7, Some(1), "必须命中本租户的行（user_id=1）");
        // 租户 9 查同一 ext → 命中 9 的 user_id=2
        let owner9 = ScimService::external_id_owner(&db, 9, "idp-shared-001")
            .await
            .expect("查询租户9");
        assert_eq!(owner9, Some(2), "必须命中租户9自己的行（user_id=2）");
        // 租户 11（无此 ext）→ 放行（None），修复前会因全局查返回 Some 而误判 409
        let owner11 = ScimService::external_id_owner(&db, 11, "idp-shared-001")
            .await
            .expect("查询租户11");
        assert_eq!(owner11, None, "他租户占用的 ext 不得误判为本租户已占用");
        // 精确租户语义：平台 0 不是"通配"， tenant 0 下无该 ext ⇒ None（与 tenant_scope 相反）
        let owner0 = ScimService::external_id_owner(&db, 0, "idp-shared-001")
            .await
            .expect("查询平台租户0");
        assert_eq!(owner0, None, "平台租户 0 也必须精确匹配，不得通配全租户");
        // 不存在的 ext 一律放行
        assert_eq!(
            ScimService::external_id_owner(&db, 7, "does-not-exist")
                .await
                .expect("查询不存在 ext"),
            None
        );
    }

    /// 正向可证伪：源码里 create_user 与 ensure 两处都必须走 `external_id_owner`
    /// 单一事实源；任何一处回退成裸 `ScimExternalId.eq` 内联查询即变红。
    // b259：SCIM 错误体对外部 IdP 不得泄露 DbErr 原文（SQL/表名/约束/连接串）。
    #[test]
    fn scim_db_error_never_publishes_raw_backend_text() {
        let raw = "SELECT * FROM sys_user WHERE tenant_id='x' at `db.internal:3306`";
        let e = sea_orm::DbErr::Custom(raw.to_string());
        let out = scim_db_error(e);
        assert_eq!(out.status, "500", "非唯一约束的 DB 错误必须是 500");
        assert!(
            !out.detail.contains(raw)
                && !out.detail.contains("sys_user")
                && !out.detail.contains("db.internal"),
            "detail 泄露了后端原文: {}",
            out.detail
        );
        assert!(
            out.detail == crate::tr!("error.common.db_failed"),
            "detail 必须是通用脱敏文案，实际: {}",
            out.detail
        );
    }

    // b264：非 DbErr 内部错误（StoreError/argon2）原文不得进 SCIM detail。
    #[test]
    fn scim_internal_error_never_publishes_raw_backend_text() {
        let raw = "WRONGTYPE Operation against a key at db.internal:6379 / SELECT * FROM sys_user";
        let out = scim_internal_error("ctx", &std::io::Error::other(raw), "通用脱敏文案");
        assert_eq!(out.status, "500");
        assert_eq!(
            out.detail, "通用脱敏文案",
            "detail 必须是通用文案，实际: {}",
            out.detail
        );
        assert!(!out.detail.contains(raw), "detail 泄露了内部错误原文");
    }

    // 形状锁：SCIM 两个服务源文件里不得有把**内部错误对象原文**拼进 ScimError 的写法。
    // b259 只钉死 DbErr 的一个精确字面量，b264 实证漏掉了 StoreError / argon2 Error 两类同族
    // （line 206/476）。改为结构判据：500 错误体里凡 `format!(…{占位符}…)` 且占位符取自
    // 错误对象（e/err/error），一律红——例外只允许「回显请求参数」（val/uid/t/list/other 等，
    // 它们是 IdP 提交值，回显帮助定位，非后端原文），那些用 400/403/404，不进本判据。
    // 退化一处即红；本测试断言里的字面量用 split 拼出，避免自指恒红。
    #[test]
    fn scim_sources_have_no_raw_internal_error_format() {
        let internal_ph = ["{e}", "{err}", "{error}"];
        let five_hundred = concat!("ScimError::new(500, ", "format!");
        for src in [
            include_str!("scim_service.rs"),
            include_str!("scim_group_service.rs"),
        ] {
            for (i, line) in src.lines().enumerate() {
                // 只看生产码行：测试模块（`#[cfg(test)]` 起）与注释里的示例不算。
                let t = line.trim_start();
                if t.starts_with("//") || t.starts_with("*") || t.starts_with("///") {
                    continue;
                }
                if !line.contains(five_hundred) {
                    continue;
                }
                // 500 + format! 的格式串含错误对象占位符 ⇒ 原文外泄
                assert!(
                    !internal_ph.iter().any(|ph| line.contains(ph)),
                    "SCIM 第 {} 行把内部错误原文拼进 500 错误体：{} —— 必须走 \
                     scim_internal_error / scim_db_error（原文只进日志）",
                    i + 1,
                    t
                );
            }
        }
    }

    #[test]
    fn external_id_checks_route_through_scoped_helper() {
        let src = include_str!("scim_service.rs");
        // 以 `if Self::external_id_owner` 行首锚点计数：只匹配生产码两处调用分支，
        // 不会把本测试断言里的字符串字面量算进去。
        let helper_call_count = src
            .lines()
            .filter(|ln| ln.trim_start().starts_with("if Self::external_id_owner("))
            .count();
        assert!(
            helper_call_count == 2,
            "create_user 与 ensure 两处都必须调用 external_id_owner（实际 {helper_call_count} 处）"
        );
        // helper 本体必须含精确 tenant 谓词
        assert!(
            src.contains("Column::TenantId.eq(tenant_id)"),
            "external_id_owner 必须用精确租户谓词"
        );
    }

    /// b326 A-1：SCIM `list_users` 的 `totalResults` / `resources` 必须与 `get_user`
    /// 对同一 `del_flag IS NULL` 行一致。
    ///
    /// 真实迁移库 + LocalStore（零 mock）：三行仅 `del_flag` 不同。差异法可证伪——
    /// 把 NULL 行改成软删后 total 必须恰好减 1；修复前裸 `<> '2'` 从不计入 NULL 行，
    /// 该断言必然失败。
    #[tokio::test]
    async fn list_and_get_agree_on_null_del_flag_user() {
        use crate::entity::sys_user::ActiveModel;
        use crate::repository::test_support::migrated_db;
        use crate::shared_store::{LocalStore, SharedStore};
        use sea_orm::{ActiveModelTrait, Set};

        let db = migrated_db().await.expect("迁移库");
        for (id, name, flag) in [
            (301_i64, "b326_scim_zero", Some("0")),
            (302_i64, "b326_scim_null", None),
            (303_i64, "b326_scim_deleted", Some("2")),
        ] {
            ActiveModel {
                user_id: Set(id),
                tenant_id: Set(0),
                user_name: Set(name.to_string()),
                nick_name: Set(name.to_string()),
                status: Set(Some("0".to_string())),
                del_flag: Set(flag.map(str::to_string)),
                ..Default::default()
            }
            .insert(&db)
            .await
            .expect("插入用户");
        }
        let store: std::sync::Arc<dyn SharedStore> =
            std::sync::Arc::new(LocalStore::new(db.clone()));
        let svc = super::ScimService::new(db.clone(), 0, store);
        let base = "https://scim.example.test/v2";

        let before = svc.list_users(1, 200, None, base).await.expect("list");
        let before_ids: Vec<i64> = before
            .resources
            .iter()
            .map(|u| u.id.parse::<i64>().expect("SCIM id 应为数字"))
            .collect();
        assert!(
            before_ids.contains(&302),
            "NULL del_flag 存活用户必须进 resources：{before_ids:?}"
        );
        assert!(!before_ids.contains(&303), "已软删用户不得进 resources");
        let got = svc.get_user(302, base).await.expect("get NULL 存活用户");
        assert_eq!(got.id, "302", "get 与 list 必须对同一 NULL 行一致");

        // 差异法：NULL 行改为软删后 total 必须恰好 -1、get 必须 404。
        db.execute_unprepared("UPDATE sys_user SET del_flag = '2' WHERE user_id = 302")
            .await
            .expect("改软删");
        let after = svc
            .list_users(1, 200, None, base)
            .await
            .expect("list after");
        assert_eq!(
            after.total_results,
            before.total_results - 1,
            "NULL 行必须在 totalResults 中恰好计 1 次（修复前裸 <>'2' 从不计它）"
        );
        let after_ids: Vec<i64> = after
            .resources
            .iter()
            .map(|u| u.id.parse::<i64>().expect("SCIM id 应为数字"))
            .collect();
        assert!(!after_ids.contains(&302), "软删后不得再进 resources");
        assert!(
            svc.get_user(302, base).await.is_err(),
            "软删后 get 必须 404"
        );
    }

    /// b579：形状锁——SCIM 的 PUT/PATCH/DELETE 三条 sys_user 写路径必须传快照并走
    /// `write_user_with_audit` 内的快照 CAS，不得回退到无条件的 `am.update(&txn)`。
    #[test]
    fn b579_scim_user_writes_use_snapshot_cas() {
        let full = include_str!("scim_service.rs");
        let prod = full.split("#[cfg(test)]").next().unwrap_or("");
        assert!(
            !prod.contains("am.update(&txn)"),
            "SCIM 用户写不得回退到无条件 ActiveModelTrait::update"
        );
        assert_eq!(
            prod.matches("let snapshot_update_time = m.update_time;")
                .count(),
            3,
            "PUT/PATCH/DELETE 三条路径都要固化快照版本"
        );
        assert!(
            !prod.contains("let mut am: sys_user::ActiveModel = m.into()"),
            "SCIM PUT/PATCH 不得把整行 Model 转 ActiveModel 回写，会覆盖登录信息等旁路列"
        );
        for sig in [
            "pub async fn put_user(",
            "pub async fn patch_user(",
            "pub async fn delete_user(",
        ] {
            let start = prod.find(sig).unwrap_or_else(|| panic!("找不到 {sig}"));
            let rest = &prod[start..];
            let end = rest[1..]
                .find("\n    pub async fn ")
                .map(|idx| idx + 1)
                .unwrap_or(rest.len());
            let body = &rest[..end];
            assert!(
                body.contains("snapshot_update_time"),
                "{sig} 必须传快照版本"
            );
            assert!(
                body.contains("write_user_with_audit("),
                "{sig} 必须走统一写+审计出口"
            );
        }
        let helper_start = prod
            .find("async fn write_user_with_audit(")
            .expect("缺少统一 SCIM 写出口");
        let rest = &prod[helper_start..];
        let helper_end = rest[1..]
            .find("\n    async fn ")
            .map(|idx| idx + 1)
            .unwrap_or(rest.len());
        let helper = &rest[..helper_end];
        assert!(helper.contains("update_user_if_snapshot_unchanged("));
        assert!(helper.contains("classify_user_write_miss("));
    }
}
