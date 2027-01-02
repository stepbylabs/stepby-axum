// stepby-axum/src/service/sys_tenant_service.rs
//! 租户管理服务（多租户 Phase 3：**以 `sys_tenant` 为唯一事实源**）
//!
//! 决策（§27.1 / §29.7，2026-09-25 专项核查后修订，**推翻 Phase 2「dept 树根=租户」**）：
//! - `sys_tenant.tenant_id` 是**独立 id 空间**（不复用 `sys_dept.dept_id`）；
//!   `sys_tenant.dept_id` 仅是该租户组织树的挂载根部门，二者无相等关系；
//! - `tenant_id = 0` 保留为**平台租户**（跨租户运营，不落 `sys_tenant` 行）；
//! - 租户生命周期（状态/到期/配额）以本表列为准；组织树信息（负责人/电话/排序）
//!   仍落在根部门行，读写时与租户行同步（保持部门页与租户页一致）。
//!
//! 租户初始化（新建租户同事务，§27.4）：
//! 租户行 → 默认角色（菜单 = 套餐白名单 ∩ 平台"普通角色"菜单集）→ 根部门 →
//! 管理员用户 `{tenant_code}_admin`（随机初始密码，仅在创建响应中返回一次）。
//!
//! 会话吊销（§27.4）：租户停用/删除/到期不依赖 JWT 声明，而是
//! ① `tenant:state:{tid}` / `tenant:exp:{tid}` 运行时键（鉴权中间件逐请求校验，
//!   见 `common::tenant` 的三态求值）→ 存量 JWT 立即失效；
//! ② 定向扫描 `online:*` 踢掉该租户全部在线会话（黑名单 + 清 online/sso 绑定）。

use crate::common::like_contains;
use std::collections::{HashMap, HashSet};

use chrono::NaiveDateTime;
use futures::future::FutureExt;
use sea_orm::sea_query::Expr;
use sea_orm::*;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use ts_rs::TS;
use utoipa::ToSchema;

use crate::common::datetime::{self, now_naive};
use crate::common::double_opt;
use crate::common::error::ServiceError;
use crate::common::features::FeatureSet;
use crate::common::session_owner::{LegacyOwnerLookup, OwnerVerdict};
// 绑定/会话解码结局的判定通道（"解不开"不得折成"不是本租户的"；计数 + 首告 + `/metrics`）
use crate::common::tenant::{
    TENANT_STATE_ACTIVE, TENANT_STATE_DISABLED, TENANT_STATE_GRACE, TENANT_STATUS_DISABLED,
    TENANT_STATUS_NORMAL, TenantGateChannel, TenantGateDecision, TenantGateReason,
    TenantRuntimeState, project_runtime_state, tenant_expire_key, tenant_state_key,
};
use crate::common::token_binding::{self, Site, Verdict};
use crate::entity::sys_dept::{self, Column as DeptColumn, Entity as SysDept};
use crate::entity::sys_menu::{Column as MenuColumn, Entity as SysMenu};
use crate::entity::sys_pat::{Column as PatColumn, Entity as SysPat};
use crate::entity::sys_role::{
    ActiveModel as SysRoleActiveModel, Column as RoleColumn, Entity as SysRole,
};
use crate::entity::sys_role_menu::{
    ActiveModel as SysRoleMenuActiveModel, Column as RoleMenuColumn, Entity as SysRoleMenu,
};
use crate::entity::sys_tenant::{
    ActiveModel as TenantActiveModel, Column as TenantColumn, Entity as SysTenant,
    Model as SysTenantModel,
};
use crate::entity::sys_tenant_domain::{
    ActiveModel as TenantDomainActiveModel, Column as TenantDomainColumn, Entity as SysTenantDomain,
};
use crate::entity::sys_tenant_menu::{
    ActiveModel as TenantMenuActiveModel, Column as TenantMenuColumn, Entity as SysTenantMenu,
};
use crate::entity::sys_tenant_package::{
    ActiveModel as PkgActiveModel, Column as PkgColumn, Entity as SysTenantPackage,
};
use crate::entity::sys_user::{
    ActiveModel as SysUserActiveModel, Column as UserColumn, Entity as SysUser,
};
use crate::entity::sys_user_role::ActiveModel as SysUserRoleActiveModel;
use crate::observability::metrics::MetricsRegistry;
use crate::repository::sys_dept::SysDeptRepository;
use crate::repository::sys_role::SysRoleRepository;
use crate::repository::sys_role_menu::SysRoleMenuRepository;
use crate::repository::sys_tenant::SysTenantRepository;
use crate::repository::sys_user::SysUserRepository;
use crate::repository::sys_user_role::SysUserRoleRepository;
use crate::service::sso_service::RefreshBinding;
use crate::shared_store::SharedStore;

/// 平台组织种子部门 ID（m20250711 init 种子"Stepby科技"）：
/// 其下用户与部门 `tenant_id = 0`（平台租户），**仅为组织种子、不再承担租户身份**
/// （§27.1 决策 5：`dept_id = 100` 降级，删除 `ensure_not_platform_root` 一类特判）。
pub const PLATFORM_ROOT_DEPT_ID: i64 = 100;

/// 平台"普通角色"角色 ID（init 种子）：新建租户默认管理员角色的菜单上限来源。
///
/// **不在此处再定义一份值**：`governance::COMMON_ROLE_ID` 是本仓该事实的唯一来源
/// （角色默认授权判据 `governance::COMMON_ROLE_*` 同族），本地 `const = 2` 是它的
/// 第二份抄本——抄本不会报错，只会在下一次改种子时静默漂（前言 72(a)）。
use governance::COMMON_ROLE_ID;

/// 租户初始化时随默认管理员角色一并授予的"租户自助能力"按钮权限（§27.8 / §29）：
/// 平台普通角色（`COMMON_ROLE_ID`）只有 config/dict 的 list/query，缺 add/edit/remove
/// 按钮 perms，租户侧将无法自建字典类型、无法覆盖 `platform_default` 键或自建
/// `tenant_private` 键（链路断裂）。此处按 perms 精确补齐（仍受套餐白名单收敛），
/// 不整包放开其他平台按钮；治理边界由 `sys_config_service` 的服务层校验保证。
///
/// `pub(crate)`：`initialize::ensure_tenant_role_menu_governance` 存量回填复用同一清单。
pub(crate) const TENANT_SELF_SERVICE_PERMS: &[&str] = &[
    "system:config:add",
    "system:config:edit",
    "system:config:remove",
    "system:dict:add",
    "system:dict:edit",
    "system:dict:remove",
];

// 不下放给租户管理员角色的**平台专属 perms 前缀**清单统一收敛在
// [`crate::common::tenant::PLATFORM_ONLY_PERM_PREFIXES`]（台账 §3.1 原则 B）：
// 域名管理（`system:tenant:domain:`）、代码生成（`tool:gen:`）、缓存监控（`monitor:cache:`）
// 均经服务层守卫对租户一律 403，若随平台普通角色继承给租户管理员，会造成
// "菜单可见但请求一律 403"的假入口；租户初始化与存量回填均按该清单剔除菜单。

/// 踢线黑名单兜底 TTL（会话 JSON 无 exp 字段时的保守上界，24h）
const FALLBACK_BLACKLIST_TTL_SECS: i64 = 24 * 3600;

// ---------------------------------------------------------------- 租户角色菜单工具函数
//
// 下列三个函数是**模块级自由函数**（`&impl ConnectionTrait`），供"无 `SysTenantService`
// 实例"的路径复用（如 `sys_oauth_service` 的 OAuth 自动建号），目的是让
// **"平台普通角色菜单 ∩ 可授予 ∩ 套餐白名单"** 这一口径只有**一处实现**：
// 租户初始化（`add`，含自助按钮）与租户普通角色（OAuth 自动建号，不含自助按钮）共用，
// 避免"复制路径 / 授权路径"两处口径漂移。

/// 套餐白名单（`None` = 不限制 / 平台租户 / 租户不存在）。
///
/// 与 `SysTenantService::package_menu_whitelist` 同源（后者为本函数的薄包装）。
pub(crate) async fn package_menu_whitelist_conn(
    conn: &impl ConnectionTrait,
    tenant_id: i64,
) -> Result<Option<HashSet<i64>>, DbErr> {
    if tenant_id == 0 {
        return Ok(None);
    }
    let Some(tenant) = SysTenant::find()
        .filter(TenantColumn::TenantId.eq(tenant_id))
        .filter(TenantColumn::DelFlag.eq("0"))
        .one(conn)
        .await?
    else {
        return Ok(None);
    };
    let Some(package_id) = tenant.package_id else {
        return Ok(None);
    };
    let Some(package) = SysTenantPackage::find()
        .filter(PkgColumn::PackageId.eq(package_id))
        .filter(PkgColumn::DelFlag.eq("0"))
        .one(conn)
        .await?
    else {
        return Ok(None);
    };
    Ok(parse_menu_ids(&package.menu_ids).map(|v| v.into_iter().collect()))
}

/// 套餐行 → **租户请求的能力位**（套餐 `features` JSON 净化后的覆盖集）。
///
/// 注意：这只是"这个租户想开什么"；**平台层是天花板**，最终有效值由
/// [`effective_features_from_package`] / [`tenant_features_conn`] 取较保守者合成。
pub(crate) fn package_feature_overrides(
    package: Option<&crate::entity::sys_tenant_package::Model>,
) -> FeatureSet {
    FeatureSet::from_json(package.and_then(|p| p.features.as_deref()))
}

/// 有效能力集（**平台天花板 ∩ 套餐请求**）——由套餐行直接合成。
///
/// 供"租户尚未落库 / 尚未绑定套餐行"的初始化路径使用（无需回查租户行）。
/// 平台层未开启的能力位，无论套餐写什么，结果恒为 `off`（见 `FeatureSet::narrowed_by`）。
pub(crate) fn effective_features_from_package(
    package: Option<&crate::entity::sys_tenant_package::Model>,
) -> FeatureSet {
    crate::common::features::platform_features().narrowed_by(&package_feature_overrides(package))
}

/// 租户**有效能力集**（按 `tenant_id` 回查套餐行）。
///
/// - `tenant_id == 0`（平台租户）→ 仅平台层；
/// - 租户不存在 / 未绑定套餐 / 套餐已软删 → 仅平台层（未配置 = 跟随平台默认）；
/// - 套餐 `features` 为空 / 非法 JSON → 仅平台层（**fail-closed**）。
pub(crate) async fn tenant_features_conn(
    conn: &impl ConnectionTrait,
    tenant_id: i64,
) -> Result<FeatureSet, DbErr> {
    if tenant_id == 0 {
        return Ok(crate::common::features::platform_features().clone());
    }
    let Some(tenant) = SysTenant::find()
        .filter(TenantColumn::TenantId.eq(tenant_id))
        .filter(TenantColumn::DelFlag.eq("0"))
        .one(conn)
        .await?
    else {
        return Ok(crate::common::features::platform_features().clone());
    };
    let Some(package_id) = tenant.package_id else {
        return Ok(crate::common::features::platform_features().clone());
    };
    let package = SysTenantPackage::find()
        .filter(PkgColumn::PackageId.eq(package_id))
        .filter(PkgColumn::DelFlag.eq("0"))
        .one(conn)
        .await?;
    Ok(effective_features_from_package(package.as_ref()))
}

/// 租户角色的**菜单上限** = （平台普通角色菜单 ∪ 租户自助按钮）∩ **可授予** ∩ 套餐白名单。
///
/// - `include_self_service = true`：租户管理员角色用（`config`/`dict` 的 add/edit/remove
///   自助按钮需要，否则租户无法自建字典/覆盖 config）；
/// - `include_self_service = false`：租户**普通角色**用（OAuth 自动建号默认角色；
///   普通用户不应获得 config/dict 写权限）。
///
/// "可授予"判定与角色授权门禁同源，且**带能力位**（`is_grantable_perm_with_features`）：
/// 平台专属能力（域名管理等）仅在租户套餐对应能力位非 `off` 时才可随复制进入角色菜单，
/// 否则复制即造出"菜单可见但请求 403"的假入口。
pub(crate) async fn tenant_role_menu_ids(
    conn: &impl ConnectionTrait,
    whitelist: Option<&HashSet<i64>>,
    features: &FeatureSet,
    include_self_service: bool,
) -> Result<Vec<i64>, DbErr> {
    let mut base_menu_ids: Vec<i64> = SysRoleMenu::find()
        .filter(RoleMenuColumn::RoleId.eq(COMMON_ROLE_ID))
        .all(conn)
        .await?
        .into_iter()
        .map(|rm| rm.menu_id)
        .collect();
    if include_self_service {
        let self_service_menu_ids: Vec<i64> = SysMenu::find()
            .select_only()
            .column(MenuColumn::MenuId)
            .filter(MenuColumn::Perms.is_in(TENANT_SELF_SERVICE_PERMS.iter().copied()))
            .filter(MenuColumn::Status.eq("0"))
            .filter(crate::common::alive::del_flag_alive_condition(
                MenuColumn::DelFlag,
            ))
            .into_tuple::<i64>()
            .all(conn)
            .await?;
        base_menu_ids.extend(self_service_menu_ids);
    }
    // 剔除**不可授予**菜单（平台专属前缀 ∪ tier2 未接过滤表，能力位未开启时平台专属项仍在
    // 此列）——租户侧不出现假入口，也不带入"先授菜单后补过滤"的跨租户读窗口。
    let menu_perms: Vec<(i64, Option<String>)> = SysMenu::find()
        .select_only()
        .column(MenuColumn::MenuId)
        .column(MenuColumn::Perms)
        .filter(crate::common::alive::del_flag_alive_condition(
            MenuColumn::DelFlag,
        ))
        .into_tuple::<(i64, Option<String>)>()
        .all(conn)
        .await?;
    let excluded_menu_ids: HashSet<i64> = menu_perms
        .into_iter()
        .filter(|(_, perms)| {
            perms.as_deref().is_some_and(|p| {
                !p.is_empty()
                    && !crate::common::features::is_grantable_perm_with_features(p, features)
            })
        })
        .map(|(id, _)| id)
        .collect();
    base_menu_ids.retain(|id| !excluded_menu_ids.contains(id));
    base_menu_ids.sort_unstable();
    base_menu_ids.dedup();
    Ok(match whitelist {
        Some(white) => base_menu_ids
            .into_iter()
            .filter(|id| white.contains(id))
            .collect(),
        None => base_menu_ids,
    })
}

/// 按 `(tenant_id, role_key)` 查询启用中的角色 id（租户普通角色定位用）。
async fn find_role_id_by_key(
    conn: &impl ConnectionTrait,
    tenant_id: i64,
    role_key: &str,
) -> Result<Option<i64>, DbErr> {
    Ok(SysRole::find()
        .filter(RoleColumn::TenantId.eq(tenant_id))
        .filter(RoleColumn::RoleKey.eq(role_key))
        .filter(crate::common::alive::role_alive_condition())
        .one(conn)
        .await?
        .map(|r| r.role_id))
}

/// 租户普通角色的**创建来源**：只影响 `create_by` / `remark` 两个留痕字段，
/// 不影响角色语义（母版、菜单、数据范围一律同一条路径）。
///
/// 为什么必须有这个参数而不是让两条路径共用 `"oauth:auto-register"`：
/// 手工授权入口按需创建的租户普通角色若写成 OAuth 自动建号，`sys_role.create_by`
/// 就把**操作人身份**记成了另一个系统 ——「注释与事实相反」的数据版，
/// 且事后无法区分某角色由哪条通道产生（排障与治理回收都需要这个归属）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DefaultRoleOrigin {
    /// 供应商首次登录自动建号（`sys_oauth_service`）。
    OauthAutoRegister,
    /// 人工授权入口把平台普通角色收敛到该租户自己的普通角色（`sys_user_service`，b153 项 1）。
    UserGrant,
}

impl DefaultRoleOrigin {
    fn actor(self) -> &'static str {
        match self {
            Self::OauthAutoRegister => "oauth:auto-register",
            Self::UserGrant => "user:grant",
        }
    }

    fn remark(self) -> &'static str {
        match self {
            Self::OauthAutoRegister => {
                "OAuth 自动建号默认角色（租户普通角色；菜单 = 平台普通角色菜单 ∩ 可授予 ∩ 套餐白名单）"
            }
            Self::UserGrant => {
                "授权收敛创建的租户普通角色（原请求为平台普通角色；菜单 = 平台普通角色菜单 ∩ 可授予 ∩ 套餐白名单）"
            }
        }
    }

    /// 日志前缀：共用解析器不得把两条通道说成同一条（b153 项 1）。
    fn label(self) -> &'static str {
        match self {
            Self::OauthAutoRegister => "OAuth 自动建号",
            Self::UserGrant => "人工授权收敛",
        }
    }
}

/// **租户默认普通角色**解析（GAP-C 根治，第十一批；b153 项 1 起两条通道共用）。
///
/// 背景：原实现无条件绑定 `DEFAULT_ROLE_ID`(=2)——那是**平台**普通角色（`tenant_id = 0`）；
/// 当供应商属租户 T（`provider_tid != 0`）时，就形成"租户用户 → 平台角色"的**跨租户引用**
/// （第十批 MT-2 复核发现并登记；见 `docs/optimization/all-topics-open-items-2026-09-26.md`
/// 与 `scripts/tenant-audit-allow.json` 的 notes-R9）。改绑租户**管理员**角色则是**过度授权**，
/// 故正确解法是：让租户拥有**自己的**普通角色。
///
/// 语义：
/// - `tenant_id == 0` → 平台普通角色 `COMMON_ROLE_ID`（行为不变）；
/// - `tenant_id != 0` → 该租户的普通角色（`role_key = "{tenant_code}_common"`）；
///   不存在则**幂等创建**（角色字段以平台普通角色为语义母版；菜单 =
///   `tenant_role_menu_ids(.., include_self_service = false)`）；并发由唯一索引
///   `uk_sys_role_tenant_key` 兜底——插入冲突时**回读**已存在行；
/// - 租户不存在或创建失败 → `Ok(None)`：调用方**不绑定角色**（**fail-closed**：
///   宁可账号无角色，也绝不复用平台角色，从而不产生跨租户角色引用）。
pub(crate) async fn resolve_default_role_for_tenant(
    db: &DatabaseConnection,
    tenant_id: i64,
    origin: DefaultRoleOrigin,
) -> Result<Option<i64>, ServiceError> {
    if tenant_id == 0 {
        return Ok(Some(COMMON_ROLE_ID));
    }
    let Some(tenant) = SysTenant::find()
        .filter(TenantColumn::TenantId.eq(tenant_id))
        .filter(TenantColumn::DelFlag.eq("0"))
        .one(db)
        .await?
    else {
        tracing::warn!(
            tenant_id,
            origin = origin.label(),
            "解析租户默认普通角色：租户不存在，跳过默认角色绑定（fail-closed）"
        );
        return Ok(None);
    };
    let role_key = format!("{}_common", tenant.tenant_code);
    if let Some(role_id) = find_role_id_by_key(db, tenant_id, &role_key).await? {
        return Ok(Some(role_id));
    }

    // 语义母版：平台普通角色（data_scope / 严格校验开关 / 排序位与其对齐）
    let template = SysRole::find()
        .filter(RoleColumn::RoleId.eq(COMMON_ROLE_ID))
        .one(db)
        .await?;
    let whitelist = package_menu_whitelist_conn(db, tenant_id).await?;
    // 有效能力集（平台天花板 ∩ 套餐）；复制菜单时按它决定平台专属 perms 是否可进角色
    let features = tenant_features_conn(db, tenant_id).await?;
    let role_sort = template.as_ref().map(|r| r.role_sort).unwrap_or(2);
    let data_scope = template
        .as_ref()
        .and_then(|r| r.data_scope.clone())
        .or_else(|| Some("2".to_string()));
    let menu_check_strictly = template.as_ref().and_then(|r| r.menu_check_strictly);
    let dept_check_strictly = template.as_ref().and_then(|r| r.dept_check_strictly);
    let role_name = format!("{}-普通角色", tenant.tenant_name);
    let now = now_naive();

    let role_repo = SysRoleRepository::new(db.clone());
    let role_menu_repo = SysRoleMenuRepository::new(db.clone());
    let created = db
        .transaction::<_, i64, DbErr>(|txn| {
            let role_repo = role_repo.clone();
            let role_menu_repo = role_menu_repo.clone();
            let role_key = role_key.clone();
            let role_name = role_name.clone();
            let data_scope = data_scope.clone();
            let whitelist = whitelist.clone();
            let features = features.clone();
            Box::pin(async move {
                let menu_ids =
                    tenant_role_menu_ids(txn, whitelist.as_ref(), &features, false).await?;
                let am = SysRoleActiveModel {
                    role_id: NotSet,
                    tenant_id: Set(tenant_id),
                    role_name: Set(role_name),
                    role_key: Set(role_key),
                    role_sort: Set(role_sort),
                    data_scope: Set(data_scope),
                    custom_sql: Set(None),
                    menu_check_strictly: Set(menu_check_strictly),
                    dept_check_strictly: Set(dept_check_strictly),
                    status: Set("0".to_string()),
                    // 非系统角色：不享超管短路（与租户管理员角色一致）
                    is_system: Set(false),
                    del_flag: Set(Some("0".to_string())),
                    create_by: Set(Some(origin.actor().to_string())),
                    create_time: Set(Some(now)),
                    update_by: Set(Some(origin.actor().to_string())),
                    update_time: Set(Some(now)),
                    remark: Set(Some(origin.remark().to_string())),
                };
                let role = role_repo.base().insert_conn(txn, am).await?;
                if !menu_ids.is_empty() {
                    let rows: Vec<SysRoleMenuActiveModel> = menu_ids
                        .into_iter()
                        .map(|menu_id| SysRoleMenuActiveModel {
                            role_id: Set(role.role_id),
                            menu_id: Set(menu_id),
                        })
                        .collect();
                    role_menu_repo.insert_many_conn(txn, rows).await?;
                }
                Ok(role.role_id)
            })
        })
        .await;

    match created {
        Ok(role_id) => {
            tracing::info!(
                tenant_id,
                role_id,
                role_key = %role_key,
                origin = origin.label(),
                "已创建租户普通角色（跨租户角色引用已消除）"
            );
            Ok(Some(role_id))
        }
        Err(e) => {
            // 并发：另一请求已创建同名角色 ⇒ 回读（唯一索引 uk_sys_role_tenant_key 兜底）
            if let Some(role_id) = find_role_id_by_key(db, tenant_id, &role_key).await? {
                return Ok(Some(role_id));
            }
            tracing::warn!(
                tenant_id,
                error = %e,
                origin = origin.label(),
                "创建租户普通角色失败，跳过绑定（fail-closed，不使用平台角色兜底）"
            );
            Ok(None)
        }
    }
}

/// 运行时键 TTL（覆盖 JWT 有效期上界，续期靠每次登录重写）
const TENANT_RUNTIME_KEY_TTL_SECS: i64 = 30 * 24 * 3600;

/// b348：非 Active 态（宽限/停用）键的持久化 TTL（10 年，同 TOTP enabled 键口径）。
///
/// 中间件求值语义是"键缺失 ⇒ Active"：30 天 TTL 过期 = 停用/宽限租户**原地复活**——
/// `jwt.expire_hours` 配置超过 720（30 天）+ 停用后无人再触发任何登录/租户管理动作
/// 时，存量长寿命 JWT 在键自然过期后整体复活（PAT/SSO RT 已被 change_status 吊销，
/// 缺口只剩 JWT）。改回 Active（启用/恢复/续期）走既有 `sync_runtime_keys` 全量重写
/// 两条键（edit/change_status/remove/登录闸五处调用点均已在状态变更提交后调用），
/// Active 态保持原 TTL（键缺失 ⇒ Active 本就是 Active 的等价表达，TTL 只是缓存）。
const TENANT_NONACTIVE_KEY_TTL_SECS: i64 = 10 * 365 * 24 * 3600;

/// 一行 `sys_tenant` 的投影输入列：`Read` 包含"库里就是 NULL"，`Unreadable` 是
/// **解码失败**。两者必须分开——把后者读成 NULL，已停用租户会被写成 `Active`
/// 且永不过期（`tenant:exp = 0`），即"重建兜底"反过来制造了一个 TTL 内无人纠正的
/// 错误值，比什么都不写更坏（b150 实测形状）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TenantCell<T> {
    Read(Option<T>),
    Unreadable(&'static str),
}

impl<T> TenantCell<T> {
    /// 由 `try_get` 的结局构造：`Err` 不得折成 `None`。
    pub(crate) fn from_try(res: Result<Option<T>, sea_orm::DbErr>, column: &'static str) -> Self {
        match res {
            Ok(v) => Self::Read(v),
            Err(_) => Self::Unreadable(column),
        }
    }
}

/// 启动重建时一行记录的投影缺口（分项计数，不得折叠成一个"跳过数"）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TenantProjectionGap {
    /// `tenant_id` 读不出来（方言/列型不符）
    TenantIdUnreadable,
    /// `tenant_id` 是 NULL：主键不该为空，这行不可信
    TenantIdNull,
    /// `status` 读不出来
    StatusUnreadable,
    /// `expire_time` 读不出来
    ExpireUnreadable,
    /// 平台租户（tid=0）本就不写投影键
    PlatformTenant,
}

impl TenantProjectionGap {
    pub(crate) const ALL: [Self; 5] = [
        Self::TenantIdUnreadable,
        Self::TenantIdNull,
        Self::StatusUnreadable,
        Self::ExpireUnreadable,
        Self::PlatformTenant,
    ];

    /// 进日志的分组名。**标签只能由这里给**：原先 WARN 里写死五个字段名、`ALL` 里写死五个
    /// 变体、数组长度再写一个 `5`，同一件事三份 ⇒ 枚举换序或扩员时"某一类失败被记到另一类
    /// 头上"是必然结果（AGENTS ⑧"标签与计数同源"、㉘"两份实现必漂"）。
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::TenantIdUnreadable => "tenant_id_unreadable",
            Self::TenantIdNull => "tenant_id_null",
            Self::StatusUnreadable => "status_unreadable",
            Self::ExpireUnreadable => "expire_time_unreadable",
            Self::PlatformTenant => "platform_tenant",
        }
    }
}

/// `ALL` 的长度与"枚举当前的变体数"必须一致：忘了同步时**构建失败**，而不是让某一行
/// 的缺口在运行时静默落进 `unattributed`（那条兜底本身保留，是因为它换来的是诚实的读数，
/// 而不是把未知缺口折进第一类）。
const _: () = assert!(TenantProjectionGap::ALL.len() == 5);

/// tenant_code → tid 缓存 TTL（域名链路 host 头 `X-Tenant-Code` 解析，秒）
const CODE_CACHE_TTL_SECS: i64 = 300;

/// `tenant:code:{code}` 键名（租户短码 → tid）
fn code_cache_key(tenant_code: &str) -> String {
    format!("tenant:code:{}", tenant_code)
}

/// 配额校验业务标记（`DbErr::Custom`，见 `ensure_account_quota_txn`）：
/// 租户不可用（不存在/已删除）
const QUOTA_MARKER_DISABLED: &str = "tenant_quota_disabled";
/// 配额校验业务标记：已达上限（后接 `account_count` 数值）
const QUOTA_MARKER_PREFIX: &str = "tenant_quota_exceeded:";

/// 租户账号配额可用性（事务内锁定租户行后的判定结果）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TenantQuotaAvailability {
    /// 租户行缺失或已删除（不可写入）
    Unavailable,
    /// 不限量（tenant_id = 0 平台租户，或 `account_count <= 0`）
    Unlimited,
    /// 限量：`limit` 为总上限，`remaining` 为剩余可新增数
    Limited { limit: u64, remaining: u64 },
}

// ==================== DTO / Vo ====================

/// 租户视图（租户行 + 根部门展示字段 + 用户统计）
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TenantVo)]
pub struct TenantVo {
    /// 租户 ID（独立 id 空间；接口主键）
    pub tenant_id: i64,
    /// 租户短码（域名/展示/管理员用户名前缀）
    pub tenant_code: String,
    pub tenant_name: String,
    /// 组织树挂载根部门（可能为空：平台侧尚未建组织时）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dept_id: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package_id: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contact_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contact_phone: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contact_email: Option<String>,
    /// 主域名（冗余自 sys_tenant_domain，域名链路落地后由绑定接口维护）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// 到期时间（NULL = 永不过期；过期宽限期见 `TENANT_EXPIRE_GRACE_DAYS`）
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "datetime::serialize_opt",
        deserialize_with = "datetime::deserialize_opt"
    )]
    pub expire_time: Option<NaiveDateTime>,
    /// 账号数上限（0 = 不限）
    pub account_count: i32,
    /// '0' 正常 / '1' 停用
    pub status: Option<String>,
    /// '0' 存在 / '2' 已删除
    pub del_flag: Option<String>,
    /// 租户内用户数（sys_user.tenant_id = tenant_id 且未删除）
    pub user_count: u64,
    /// 根部门负责人（组织树展示字段，与部门页同步）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub leader: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phone: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub order_num: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remark: Option<String>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "datetime::serialize_opt",
        deserialize_with = "datetime::deserialize_opt"
    )]
    pub create_time: Option<NaiveDateTime>,
    /// 租户管理员用户名（仅新建租户响应返回）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admin_user_name: Option<String>,
    /// 租户管理员初始密码（**仅新建租户响应返回一次**，服务端只存哈希）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admin_init_password: Option<String>,
}

/// 套餐下拉项（租户表单选择套餐白名单用；仅平台可见）
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TenantPackageOptionVo)]
pub struct TenantPackageOptionVo {
    pub package_id: i64,
    pub package_name: String,
    /// 套餐默认账号数（NULL / 0 = 不限）
    pub default_account_count: i32,
}

/// 能力位注册项（管理面渲染用：能力位键 + 该套餐当前模式 + 注册表默认/允许模式）
///
/// 前端**不硬编码**能力位清单——一律由本 VO 渲染，保证与后端注册表单一事实源。
#[derive(Debug, Clone, Serialize, TS, ToSchema)]
#[serde(rename_all = "camelCase")]
#[ts(
    export,
    rename = "PackageFeatureItemVo",
    export_to = "PackageFeatureItemVo.ts",
    rename_all = "camelCase"
)]
#[schema(as = PackageFeatureItemVo)]
pub struct PackageFeatureItemVo {
    /// 能力位键（`common::features::KNOWN_FEATURES` 注册表）
    pub key: String,
    /// 该套餐当前**请求**的模式（未显式配置时 = `defaultMode`）
    pub mode: String,
    /// 注册表默认模式（恒为 `off`，即"关闭态即安全态"）
    pub default_mode: String,
    /// 允许的模式集合（首项恒为 `off`）
    pub modes: Vec<String>,
}

/// 套餐能力位配置视图（管理面；仅平台管理员）
#[derive(Debug, Clone, Serialize, TS, ToSchema)]
#[serde(rename_all = "camelCase")]
#[ts(
    export,
    rename = "PackageFeaturesVo",
    export_to = "PackageFeaturesVo.ts",
    rename_all = "camelCase"
)]
#[schema(as = PackageFeaturesVo)]
pub struct PackageFeaturesVo {
    pub package_id: i64,
    pub package_name: String,
    /// 该套餐**显式覆盖**的能力位（key → mode）；未出现的键 = 跟随注册表默认（`off`）
    pub overrides: std::collections::BTreeMap<String, String>,
    /// 全量注册表 + 该套餐的当前模式
    pub items: Vec<PackageFeatureItemVo>,
    /// 平台层（`config.toml [features]`）已开启的能力位——**天花板**：
    /// 未出现在此列表的能力位，套餐无法开启（开启即"假入口"，会被服务层拒绝）
    pub platform_enabled: Vec<String>,
}

/// 套餐能力位更新入参（仅平台管理员）
#[derive(Debug, Clone, Deserialize, TS, ToSchema)]
#[serde(rename_all = "camelCase")]
#[ts(
    export,
    rename = "PackageFeaturesUpdateDto",
    export_to = "PackageFeaturesUpdateDto.ts",
    rename_all = "camelCase"
)]
#[schema(as = PackageFeaturesUpdateDto)]
pub struct PackageFeaturesUpdateDto {
    pub package_id: i64,
    /// 显式覆盖（key → mode）；传空对象 = 全部回落默认（全关闭）。
    ///
    /// 未登记键 / 非法模式 / 平台未开启项一律 **400 拒绝**（不静默净化），
    /// 避免管理面出现"以为开了其实没开"的错觉。
    #[serde(default)]
    pub features: HashMap<String, String>,
}

/// 租户查询入参
#[derive(Debug, Clone, Deserialize, ToSchema, utoipa::IntoParams)]
#[serde(rename_all = "camelCase")]
#[into_params(parameter_in = Query)]
pub struct TenantQueryDto {
    /// 租户名称（模糊）
    #[serde(default)]
    pub tenant_name: Option<String>,
    /// 租户短码（精确）
    #[serde(default)]
    pub tenant_code: Option<String>,
    /// 生命周期过滤：'0' 在册（默认）/ '2' 回收站 / 其他值原样过滤
    #[serde(default)]
    pub del_flag: Option<String>,
}

/// 租户新增入参（仅平台管理员）
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TenantAddDto {
    pub tenant_name: String,
    /// 租户短码（可选；缺省按 `t{uuid前8位}` 生成，全局唯一）
    #[serde(default)]
    pub tenant_code: Option<String>,
    #[serde(default)]
    pub package_id: Option<i64>,
    #[serde(default)]
    pub contact_name: Option<String>,
    #[serde(default)]
    pub contact_phone: Option<String>,
    #[serde(default)]
    pub contact_email: Option<String>,
    /// 到期时间（可空 = 永不过期）
    #[serde(
        default,
        serialize_with = "datetime::serialize_opt",
        deserialize_with = "datetime::deserialize_opt"
    )]
    pub expire_time: Option<NaiveDateTime>,
    /// 账号数上限（0 = 不限；缺省取套餐 default_account_count）
    #[serde(default)]
    pub account_count: Option<i32>,
    /// '0' 正常 / '1' 停用
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub order_num: Option<i32>,
    /// 根部门负责人
    #[serde(default)]
    pub leader: Option<String>,
    #[serde(default)]
    pub phone: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub remark: Option<String>,
}

/// 租户修改入参（平台可改全部字段；租户仅可改名称/联系人/备注）
///
/// **平台分配项三态语义**（`package_id` / `account_count` / `expire_time`）：
/// - 字段缺省（不提交）→ **不修改**（避免"仅改名"的调用顺手清空套餐/配额/到期，属隐式数据丢失）；
/// - 显式 `null` → `package_id` 置空（不分配套餐）/ `account_count` 归零（0 = 不限）/
///   `expire_time` 置空（永不过期）；
/// - 提交值 → 设置为该值（`account_count` 负值按 0 处理；该列 NOT NULL，**绝不写入 NULL**）。
///
/// 说明：`account_count` 的显式 `null` 映射为 0 而非 NULL，是"清空配额 = 不限"的语义落地，
/// 与 `sys_tenant.account_count` 的 NOT NULL 约束一致。
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TenantEditDto {
    pub tenant_id: i64,
    pub tenant_name: String,
    #[serde(default, deserialize_with = "double_opt::deserialize_double_opt")]
    pub package_id: Option<Option<i64>>,
    #[serde(default)]
    pub contact_name: Option<String>,
    #[serde(default)]
    pub contact_phone: Option<String>,
    #[serde(default)]
    pub contact_email: Option<String>,
    #[serde(default, deserialize_with = "datetime::deserialize_double_opt")]
    pub expire_time: Option<Option<NaiveDateTime>>,
    #[serde(default, deserialize_with = "double_opt::deserialize_double_opt")]
    pub account_count: Option<Option<i32>>,
    #[serde(default)]
    pub order_num: Option<i32>,
    #[serde(default)]
    pub leader: Option<String>,
    #[serde(default)]
    pub phone: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub remark: Option<String>,
    /// 显式清空声明（批次 4）：列出的字段写 NULL；缺省 = 保持现值（见 `common::clear_fields`）
    #[serde(default)]
    pub clear_fields: Option<Vec<String>>,
}

/// 「显式清空」契约（批次 4）：联系人/负责人字段在"未传 = 保持现值"语义下无法清空。
///
/// 白名单**逐条枚举**：`contactName`/`contactPhone`/`contactEmail` 落 `sys_tenant` 行，
/// `leader`/`phone`/`email` 落该租户**根部门**行（`sys_tenant.dept_id` 指向的组织树挂载根）。
/// `remark` 不列入（其更新语义本就是"未传即写 NULL"）。
impl crate::common::clear_fields::ClearFieldsDto for TenantEditDto {
    const CLEARABLE_FIELDS: &'static [&'static str] = &[
        "contactName",
        "contactPhone",
        "contactEmail",
        "leader",
        "phone",
        "email",
    ];

    fn clear_fields(&self) -> Option<&[String]> {
        self.clear_fields.as_deref()
    }

    fn field_value_is_present(&self, field: &str) -> bool {
        let value = match field {
            "contactName" => self.contact_name.as_deref(),
            "contactPhone" => self.contact_phone.as_deref(),
            "contactEmail" => self.contact_email.as_deref(),
            "leader" => self.leader.as_deref(),
            "phone" => self.phone.as_deref(),
            "email" => self.email.as_deref(),
            _ => None,
        };
        crate::common::clear_fields::value_is_present(value)
    }
}

/// 租户启停入参
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TenantStatusDto {
    pub tenant_id: i64,
    /// '0' 正常 / '1' 停用（停用立即吊销该租户全部会话）
    pub status: String,
}

/// 租户运行时快照（三态 + 停用是否由到期日期导致）。
#[derive(Debug, Clone, Copy)]
struct TenantRuntimeSnapshot {
    state: TenantRuntimeState,
    expired_by_date: bool,
}

/// b657：租户事实探测结果。`state=None` 表示行不存在/已软删（与 Disabled 分开归类，
/// 供脱敏指标区分 `missing` 与 `disabled`，同时对外错误语义保持原样 403）。
#[derive(Debug, Clone, Copy)]
struct TenantRuntimeProbe {
    state: Option<TenantRuntimeState>,
    expired_by_date: bool,
}

/// b657：记录一次脱敏门禁判定（标签全部来自 `common::tenant` 固定枚举）。
fn record_tenant_gate(
    channel: TenantGateChannel,
    decision: TenantGateDecision,
    reason: TenantGateReason,
) {
    MetricsRegistry::global().record_tenant_runtime_gate(channel, decision, reason);
}

/// 登录态三态判定结果（到期三态：正常 / 宽限期只读 / 停用或超期）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TenantLoginState {
    /// 正常（未到期或永不过期）
    Active,
    /// 宽限期只读（已过期但在宽限期内：允许读与续费，拒绝写）
    Grace,
}

impl TenantLoginState {
    pub fn runtime_state_value(self) -> &'static str {
        match self {
            TenantLoginState::Active => TENANT_STATE_ACTIVE,
            TenantLoginState::Grace => TENANT_STATE_GRACE,
        }
    }
}

/// 新建租户事务产物
struct TenantInitOutcome {
    tenant_id: i64,
    dept_id: i64,
    admin_user_name: String,
}

// ==================== 服务 ====================

/// 租户管理服务
#[derive(Clone)]
pub struct SysTenantService {
    db: DatabaseConnection,
    /// 共享态存储（Redis / local 双档；运行时键、code 缓存、踢线吊销统一走此抽象）
    store: Arc<dyn SharedStore>,
    tenant_repo: SysTenantRepository,
    dept_repo: SysDeptRepository,
    user_repo: SysUserRepository,
    role_repo: SysRoleRepository,
    role_menu_repo: SysRoleMenuRepository,
    user_role_repo: SysUserRoleRepository,
    /// b682：可插拔 MQ 服务（None 或 provider=off ⇒ 事件入队显式 no-op）
    mq: Option<Arc<crate::service::mq_service::MqService>>,
}

impl SysTenantService {
    pub fn new(db: DatabaseConnection, store: Arc<dyn SharedStore>) -> Self {
        Self {
            tenant_repo: SysTenantRepository::new(db.clone()),
            dept_repo: SysDeptRepository::new(db.clone()),
            user_repo: SysUserRepository::new(db.clone()),
            role_repo: SysRoleRepository::new(db.clone()),
            role_menu_repo: SysRoleMenuRepository::new(db.clone()),
            user_role_repo: SysUserRoleRepository::new(db.clone()),
            db,
            store,
            mq: None,
        }
    }

    /// 注入 MQ 服务（b682）：租户生命周期事件在业务事务内写入 outbox。
    pub fn with_mq(mut self, mq: Arc<crate::service::mq_service::MqService>) -> Self {
        self.mq = Some(mq);
        self
    }

    // ---------- 归属/权限 ----------

    /// 租户归属校验：平台操作者（tid=0）放行；否则仅本租户
    fn ensure_tenant_access(operator_tid: i64, tenant_id: i64) -> Result<(), ServiceError> {
        if crate::common::tenant::tenant_allowed(operator_tid, tenant_id) {
            Ok(())
        } else {
            Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )))
        }
    }

    /// 平台专属操作校验（新建/启停/删除/恢复仅平台管理员）
    fn ensure_platform_operator(operator_tid: i64) -> Result<(), ServiceError> {
        if operator_tid == 0 {
            Ok(())
        } else {
            Err(ServiceError::forbidden(&crate::tr!(
                "error.tenant.platform_only"
            )))
        }
    }

    // ---------- 查询 ----------

    /// 租户列表（租户表为事实源；tenant_scope=Some(tid) 时仅返回本租户，
    /// 防止只读权限跨租户窥探租户名录）
    ///
    /// b453：本端点**不分页**（前端租户页没有分页器，租户数在管理端语义上是个短名单），
    /// 因此历史上直接 `.all()` ——全仓唯一一处"用户可见的全量列表且无任何上限"。
    ///
    /// 为什么必须补上限：`build_vos` 对每条租户都要做 3 次 `IN (…)` 批查 + 1 次
    /// `GROUP BY` 用户数，成本随行数线性涨。租户数一旦到千级，单次请求会把整表读进内存
    /// 并放大 4 倍查询量，而调用方连"被截断了"都无从得知（响应里没有 total，
    /// 前端也无从判断）。这与导出族的口径不一致——那里有 `EXPORT_MAX_ROWS` 兜底
    /// **且**回 `X-Export-Truncated` 让截断可见。
    ///
    /// 取 `EXPORT_MAX_ROWS`（50_000）而不是 `MAX_PAGE_SIZE`（100）：本端点语义是"看全量"，
    /// 与导出同族；拿分页上限来钳它等于把"租户超过 100 个就看不全"焊进业务。
    /// 超限时按主键升序截断（排序本就是 `tenant_id ASC`），保证**同一批**租户总是被返回，
    /// 不会因排序抖动让不同请求看到不同的子集。
    pub async fn list(
        &self,
        q: TenantQueryDto,
        tenant_scope_tid: Option<i64>,
    ) -> Result<Vec<TenantVo>, ServiceError> {
        let del_flag = q.del_flag.as_deref().unwrap_or("0");
        let mut query = SysTenant::find().filter(TenantColumn::DelFlag.eq(del_flag));
        if let Some(tid) = tenant_scope_tid {
            query = query.filter(TenantColumn::TenantId.eq(tid));
        }
        if let Some(name) = q.tenant_name.as_deref().filter(|s| !s.is_empty()) {
            query = query.filter(TenantColumn::TenantName.like(like_contains(name)));
        }
        if let Some(code) = q.tenant_code.as_deref().filter(|s| !s.is_empty()) {
            query = query.filter(TenantColumn::TenantCode.eq(code));
        }
        // b710：多取一条精确判定截断——原先 `limit(MAX)` + `len >= MAX` 把「恰好 50000 条」
        // 误报为截断（b708 同类边界族）；改成 MAX + 1 后只有真溢出才告警并裁回 MAX。
        let mut tenants = query
            .order_by_asc(TenantColumn::TenantId)
            .limit(crate::common::page::EXPORT_MAX_ROWS.saturating_add(1))
            .all(self.db())
            .await?;
        // 命中上限时留一条可归因的日志：这是"数据比预期多"的唯一信号
        // （响应体里没有 total，前端看不出被截断；不打日志就永远没人会知道）。
        let truncated = crate::common::capped_scan::truncate_to_cap(
            &mut tenants,
            crate::common::page::EXPORT_MAX_ROWS as usize,
        );
        if truncated {
            tracing::warn!(
                rows = tenants.len(),
                limit = crate::common::page::EXPORT_MAX_ROWS,
                "租户列表命中全量上限，已按 tenant_id 升序截断（其余租户需按名称/编码筛选后查看）"
            );
        }
        self.build_vos(tenants).await
    }

    /// 套餐下拉（仅平台：套餐是平台侧功能白名单上限，租户无权枚举平台套餐名录）
    pub async fn package_options(
        &self,
        operator_tid: i64,
    ) -> Result<Vec<TenantPackageOptionVo>, ServiceError> {
        Self::ensure_platform_operator(operator_tid)?;
        let rows = SysTenantPackage::find()
            .filter(PkgColumn::DelFlag.eq("0"))
            .filter(PkgColumn::Status.eq("0"))
            .order_by_asc(PkgColumn::PackageId)
            .all(self.db())
            .await?;
        Ok(rows
            .into_iter()
            .map(|p| TenantPackageOptionVo {
                package_id: p.package_id,
                package_name: p.package_name,
                default_account_count: p.default_account_count.unwrap_or(0),
            })
            .collect())
    }

    /// 读取租户**有效能力集**（平台天花板 ∩ 套餐 `features`）。
    ///
    /// 供"按能力位决定是否启用某功能"的加载期路径复用（如批次 3 的 `get_routers` L3 重组）：
    /// 关闭态必须完全等价于改造前行为，故调用方需先取能力集再决定是否叠加。
    pub async fn tenant_features(
        &self,
        tenant_id: i64,
    ) -> Result<crate::common::features::FeatureSet, ServiceError> {
        Ok(tenant_features_conn(self.db(), tenant_id).await?)
    }

    /// 读取套餐能力位配置（仅平台管理员）。
    ///
    /// 返回**全量注册表**（而非仅已配置项），使前端无需硬编码能力位清单；
    /// 同时返回平台层已开启项（天花板），前端可据此禁用"平台未开"的开关。
    pub async fn package_features(
        &self,
        package_id: i64,
        operator_tid: i64,
    ) -> Result<PackageFeaturesVo, ServiceError> {
        Self::ensure_platform_operator(operator_tid)?;
        let package = self.load_package(package_id).await?;
        Ok(Self::build_package_features_vo(&package))
    }

    /// 设置套餐能力位（仅平台管理员）。
    ///
    /// 三道校验（任一不过即 400，**不静默净化**——管理面配置必须"所见即所得"）：
    /// ① key 已在 `KNOWN_FEATURES` 登记；② mode 在该能力位的允许集合内；
    /// ③ 非 `off` 的项必须在平台层 `[features]` 已开启（否则形成"租户开了但平台没开"的假入口）。
    ///
    /// 写入后**立即收敛**该套餐下所有租户的角色菜单授权：关闭能力位必须同步回收原先随能力位
    /// 下放的平台专属菜单（否则残留授权形成"菜单可见但请求 403"）。套餐是跨租户共享的，
    /// 故收敛按"绑定该套餐的全部租户"逐个执行。
    pub async fn set_package_features(
        &self,
        dto: PackageFeaturesUpdateDto,
        operator: &str,
        operator_tid: i64,
    ) -> Result<PackageFeaturesVo, ServiceError> {
        use crate::common::features::{FEATURE_OFF, FeatureSet, is_valid_mode, platform_features};
        Self::ensure_platform_operator(operator_tid)?;
        let package = self.load_package(dto.package_id).await?;
        let package_id = dto.package_id;
        let snapshot_update_time = package.update_time;

        for (key, mode) in &dto.features {
            if !is_valid_mode(key, mode) {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.tenant.feature_invalid",
                    key = key,
                    mode = mode
                )));
            }
            if mode != FEATURE_OFF && !platform_features().is_on(key) {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.tenant.feature_platform_disabled",
                    key = key
                )));
            }
        }

        let platform = platform_features();
        // 与平台层**同一模式**的显式项是无信息量的（平台是天花板，"未配置 = 跟随平台"
        // 与"显式写成与平台相同"行为完全一致），剔除后保持最小显式集、便于 diff 审计。
        // 注意：与平台**不同**的项一律保留（含显式 `off`——它是租户主动收窄，必须落库）。
        let set = FeatureSet::sanitized(
            dto.features
                .iter()
                .filter(|(k, v)| platform.mode(k) != v.as_str())
                .map(|(k, v)| (k.clone(), v.clone())),
        );
        // 全默认（全关闭）时落 NULL：与存量行语义一致（`NULL` / `{}` 均 = 全默认）
        let features_value = if set.is_default() {
            None
        } else {
            Some(set.to_json())
        };
        let now = now_naive();
        // `operator: &str` 不能跨进 `'static` 闭包 ⇒ 转 owned。
        let operator_owned = operator.to_string();
        // 套餐行与"该套餐下全部租户的授权收敛"同一事务：逐个租户收敛时任何一次失败
        // 都必须整体回滚（旧实现先提交套餐再循环收敛，失败后前几个租户已被收窄、
        // 其余仍持越权菜单，管理端却只看到一条错误）。
        let (updated, removed_menus) = self
            .db()
            .transaction::<_, (crate::entity::sys_tenant_package::Model, u64), ServiceError>(
                |txn| {
                    let operator_owned = operator_owned.clone();
                    Box::pin(async move {
                        // b469：before 必须在 `update` **之前**读——改完再查拿到的是
                        // 新值，before/after 会变成同一个值（"改了但看不出来"）。
                        // b582：只认存活行（del_flag IS NULL/'0'），已软删套餐按不存在处理。
                        let before_snapshot = SysTenantPackage::find()
                            .filter(PkgColumn::PackageId.eq(package_id))
                            .filter(crate::common::alive::del_flag_alive_condition(
                                PkgColumn::DelFlag,
                            ))
                            .one(txn)
                            .await?
                            .ok_or_else(|| {
                                ServiceError::not_found(&crate::tr!(
                                    "error.tenant.package_not_found"
                                ))
                            })?;
                        // b582：只写本次要改的三列 + update_time 快照 CAS（含存量 NULL）+
                        // 存活过滤，禁止整行 ActiveModel 按主键覆盖并发写入或复活已删套餐。
                        let changed = update_package_if_snapshot_unchanged(
                            txn,
                            package_id,
                            snapshot_update_time,
                            PkgActiveModel {
                                features: Set(features_value.clone()),
                                update_by: Set(Some(operator_owned.clone())),
                                update_time: Set(Some(now)),
                                ..Default::default()
                            },
                        )
                        .await?;
                        if changed != 1 {
                            let alive = SysTenantPackage::find()
                                .filter(PkgColumn::PackageId.eq(package_id))
                                .filter(crate::common::alive::del_flag_alive_condition(
                                    PkgColumn::DelFlag,
                                ))
                                .one(txn)
                                .await?
                                .is_some();
                            return Err(if alive {
                                ServiceError::conflict(&crate::tr!("error.tenant.package_conflict"))
                            } else {
                                ServiceError::not_found(&crate::tr!(
                                    "error.tenant.package_not_found"
                                ))
                            });
                        }
                        let updated = SysTenantPackage::find()
                            .filter(PkgColumn::PackageId.eq(package_id))
                            .filter(crate::common::alive::del_flag_alive_condition(
                                PkgColumn::DelFlag,
                            ))
                            .one(txn)
                            .await?
                            .ok_or_else(|| {
                                ServiceError::not_found(&crate::tr!(
                                    "error.tenant.package_not_found"
                                ))
                            })?;
                        let tenant_ids: Vec<i64> = SysTenant::find()
                            .select_only()
                            .column(TenantColumn::TenantId)
                            .filter(TenantColumn::PackageId.eq(package_id))
                            .filter(TenantColumn::DelFlag.eq("0"))
                            .into_tuple::<i64>()
                            .all(txn)
                            .await?;
                        let mut removed = 0u64;
                        for tid in tenant_ids {
                            removed += converge_tenant_role_menus_conn(txn, tid, &updated).await?;
                        }
                        crate::service::sys_audit_change_service::audit_update(
                            txn,
                            "sys_tenant_package",
                            &package_id.to_string(),
                            &before_snapshot,
                            &updated,
                            None,
                            Some(operator_owned.as_str()),
                        )
                        .await?;
                        Ok((updated, removed))
                    })
                },
            )
            .await
            .map_err(|e| match e {
                sea_orm::TransactionError::Connection(db) => ServiceError::from(db),
                sea_orm::TransactionError::Transaction(se) => se,
            })?;
        if removed_menus > 0 {
            self.invalidate_all_perm_cache().await;
        }

        Ok(Self::build_package_features_vo(&updated))
    }

    /// 组装套餐能力位视图（注册表 + 当前模式 + 平台天花板）
    fn build_package_features_vo(
        package: &crate::entity::sys_tenant_package::Model,
    ) -> PackageFeaturesVo {
        use crate::common::features::{KNOWN_FEATURES, platform_features};
        let overrides = package_feature_overrides(Some(package));
        let platform = platform_features();
        PackageFeaturesVo {
            package_id: package.package_id,
            package_name: package.package_name.clone(),
            overrides: overrides.overrides().clone(),
            items: KNOWN_FEATURES
                .iter()
                .map(|def| PackageFeatureItemVo {
                    key: def.key.to_string(),
                    mode: overrides.mode(def.key).to_string(),
                    default_mode: def.default_mode.to_string(),
                    modes: def.modes.iter().map(|m| (*m).to_string()).collect(),
                })
                .collect(),
            platform_enabled: KNOWN_FEATURES
                .iter()
                .filter(|def| platform.is_on(def.key))
                .map(|def| def.key.to_string())
                .collect(),
        }
    }

    /// 加载套餐行（未找到 / 已软删 → 404，使用套餐专属文案而非"租户不存在"）
    async fn load_package(
        &self,
        package_id: i64,
    ) -> Result<crate::entity::sys_tenant_package::Model, ServiceError> {
        SysTenantPackage::find()
            .filter(PkgColumn::PackageId.eq(package_id))
            .filter(crate::common::alive::del_flag_alive_condition(
                PkgColumn::DelFlag,
            ))
            .one(self.db())
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.tenant.package_not_found")))
    }

    /// 租户详情（operator_tid≠0 时仅允许查本租户）
    pub async fn get_info(
        &self,
        tenant_id: i64,
        operator_tid: i64,
    ) -> Result<TenantVo, ServiceError> {
        Self::ensure_tenant_access(operator_tid, tenant_id)?;
        let tenant = self.load_tenant(tenant_id).await?;
        let mut vos = self.build_vos(vec![tenant]).await?;
        vos.pop()
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.tenant.not_found")))
    }
    /// 把租户行批量组装为 Vo（根部门展示字段 + 套餐名 + 用户数，批量查询避免 N+1）
    async fn build_vos(&self, tenants: Vec<SysTenantModel>) -> Result<Vec<TenantVo>, ServiceError> {
        if tenants.is_empty() {
            return Ok(Vec::new());
        }
        // 根部门批量
        let dept_ids: Vec<i64> = tenants.iter().filter_map(|t| t.dept_id).collect();
        let dept_map: HashMap<i64, sys_dept::Model> = if dept_ids.is_empty() {
            HashMap::new()
        } else {
            SysDept::find()
                .filter(DeptColumn::DeptId.is_in(dept_ids))
                .all(self.db())
                .await?
                .into_iter()
                .map(|d| (d.dept_id, d))
                .collect()
        };
        // 套餐名批量
        let pkg_ids: Vec<i64> = tenants.iter().filter_map(|t| t.package_id).collect();
        let pkg_map: HashMap<i64, String> = if pkg_ids.is_empty() {
            HashMap::new()
        } else {
            SysTenantPackage::find()
                .filter(PkgColumn::PackageId.is_in(pkg_ids))
                .all(self.db())
                .await?
                .into_iter()
                .map(|p| (p.package_id, p.package_name))
                .collect()
        };
        // 用户数批量（一次 GROUP BY，避免逐租户 count）
        let tid_list: Vec<i64> = tenants.iter().map(|t| t.tenant_id).collect();
        let counts = self.count_users_grouped(&tid_list).await?;

        Ok(tenants
            .into_iter()
            .map(|t| {
                let dept = t.dept_id.and_then(|id| dept_map.get(&id));
                TenantVo {
                    tenant_id: t.tenant_id,
                    tenant_code: t.tenant_code.clone(),
                    tenant_name: t.tenant_name.clone(),
                    dept_id: t.dept_id,
                    package_id: t.package_id,
                    package_name: t.package_id.and_then(|id| pkg_map.get(&id).cloned()),
                    contact_name: t.contact_name.clone(),
                    contact_phone: t.contact_phone.clone(),
                    contact_email: t.contact_email.clone(),
                    domain: t.domain.clone(),
                    expire_time: t.expire_time,
                    account_count: t.account_count.unwrap_or(0),
                    status: t.status.clone(),
                    del_flag: t.del_flag.clone(),
                    user_count: counts.get(&t.tenant_id).copied().unwrap_or(0),
                    leader: dept.and_then(|d| d.leader.clone()),
                    phone: dept.and_then(|d| d.phone.clone()),
                    email: dept.and_then(|d| d.email.clone()),
                    order_num: dept.and_then(|d| d.order_num),
                    remark: t.remark.clone(),
                    create_time: t.create_time,
                    admin_user_name: None,
                    admin_init_password: None,
                }
            })
            .collect())
    }

    /// 租户用户数分组统计（口径：含停用用户、不含软删、含管理员，§27.4）
    async fn count_users_grouped(
        &self,
        tenant_ids: &[i64],
    ) -> Result<HashMap<i64, u64>, ServiceError> {
        use sea_orm::FromQueryResult;

        #[derive(Debug, FromQueryResult)]
        struct CountRow {
            tenant_id: i64,
            cnt: i64,
        }

        let rows = SysUser::find()
            .select_only()
            .column(UserColumn::TenantId)
            .column_as(
                sea_orm::sea_query::Expr::col(UserColumn::UserId).count(),
                "cnt",
            )
            .filter(UserColumn::TenantId.is_in(tenant_ids.to_vec()))
            // b326 末轮：NULL del_flag 的存活用户必须计入容量/配额依据
            .filter(crate::common::alive::user_alive_condition())
            .group_by(UserColumn::TenantId)
            .into_model::<CountRow>()
            .all(self.db())
            .await?;
        Ok(rows
            .into_iter()
            .map(|r| (r.tenant_id, std::cmp::max(r.cnt, 0) as u64))
            .collect())
    }

    // ---------- 新建（含租户初始化） ----------

    /// 新建租户（仅平台管理员）。同事务完成：
    /// 租户行 → 根部门（parent_id=0 / ancestors='0' / tenant_id=新 tid）→
    /// 默认角色（菜单 = 套餐白名单 ∩ 平台普通角色菜单）→ 管理员用户 `{tenant_code}_admin`
    pub async fn add(
        &self,
        dto: TenantAddDto,
        operator: &str,
        operator_tid: i64,
    ) -> Result<TenantVo, ServiceError> {
        Self::ensure_platform_operator(operator_tid)?;
        // 排序号边界与全仓口径一致（b374）：TenantAddDto 未接 garde derive，
        // 服务层手动校验（常量单源 `common::order_num`）
        crate::common::order_num::ensure_order_num_in_range(dto.order_num)?;
        // 联系方式判据（b375）：contact_email 严版格式 + 列宽 64；contact_phone 只钳长度 20
        // （自由联系文本可座机——语义与账号手机号不同，见 common::contact 模块文档）。
        crate::common::contact::ensure_contact_email(dto.contact_email.as_ref(), 64)?;
        crate::common::contact::ensure_contact_phone_len(dto.contact_phone.as_ref(), 20)?;
        // b430：租户管理员账号的**手机号**是账号手机号语义（不是上面的自由联系文本），
        // 归一成「国内号码 + 地区码」再写库——旧实现两处都错：
        // ① `phonenumber` 原样写入（`+86…` 会撑破 varchar(11)）；
        // ② `country_code` 写死 `"86"`（**国际拨号前缀**，而该列是 ISO alpha-2）
        //    ⇒ `"86".parse::<country::Id>()` 失败、正则表也无此键 ⇒ 该管理员
        //    **此后带手机号保存个人资料必 400**（回归见 contact::tests）。
        let (admin_phone, admin_region) = match crate::common::contact::normalize_phone_update(
            dto.phone.as_deref(),
            Some(crate::common::contact::DEFAULT_PHONE_REGION),
        )? {
            crate::common::contact::PhoneUpdate::Set { national, region } => {
                (Some(national), Some(region))
            }
            _ => (
                None,
                Some(crate::common::contact::DEFAULT_PHONE_REGION.to_string()),
            ),
        };
        let name = dto.tenant_name.trim();
        if name.is_empty() {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.tenant.name_required"
            )));
        }
        if self.tenant_repo.find_active_by_name(name).await?.is_some() {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.tenant.name_duplicate"
            )));
        }

        // 租户短码：显式给定则校验格式与占用；缺省按 uuid 前 8 位生成（全局唯一）
        let tenant_code = match dto
            .tenant_code
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(code) => {
                let code = code.to_ascii_lowercase();
                validate_tenant_code(&code)?;
                if self.tenant_repo.find_by_code_any(&code).await?.is_some() {
                    return Err(ServiceError::bad_request(&crate::tr!(
                        "error.tenant.code_duplicate"
                    )));
                }
                code
            }
            None => {
                let mut candidate = String::new();
                for _ in 0..5 {
                    let c = format!("t{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
                    if self.tenant_repo.find_by_code_any(&c).await?.is_none() {
                        candidate = c;
                        break;
                    }
                }
                if candidate.is_empty() {
                    return Err(ServiceError::bad_request(&crate::tr!(
                        "error.tenant.code_duplicate"
                    )));
                }
                candidate
            }
        };

        // 套餐：显式指定必须存在且启用；缺省取平台第一个启用套餐
        let package = self.resolve_package_for_new(dto.package_id).await?;
        let account_count = dto
            .account_count
            .or_else(|| package.as_ref().and_then(|p| p.default_account_count))
            .unwrap_or(0);
        let package_whitelist = package.as_ref().and_then(|p| parse_menu_ids(&p.menu_ids));
        // 有效能力集（平台天花板 ∩ 套餐请求）：决定平台专属 perms 是否可随复制进入
        // 租户角色菜单（关闭态 = 现状 = 一律剔除，杜绝"菜单可见但请求 403"的假入口）。
        let tenant_features = effective_features_from_package(package.as_ref());

        // 管理员用户名全局唯一（决策 4：user_name 保持全局唯一）
        let admin_user_name = format!("{tenant_code}_admin");
        let dup_user = SysUser::find()
            .filter(UserColumn::UserName.eq(admin_user_name.as_str()))
            .one(self.db())
            .await?;
        if dup_user.is_some() {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.tenant.admin_user_conflict",
                user_name = admin_user_name
            )));
        }

        let status = dto
            .status
            .clone()
            .unwrap_or_else(|| TENANT_STATUS_NORMAL.to_string());
        if status != TENANT_STATUS_NORMAL && status != TENANT_STATUS_DISABLED {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.tenant.status_invalid",
                value = status
            )));
        }
        // b338：建租户会创建管理员角色并写 `sys_role_menu` / `sys_user_role`，
        // 与 `delete_menu` / `delete_role` 共用 RBAC 闸（否则"新角色授已删菜单"可落库）。
        let _rbac_guard = crate::common::write_guard::acquire_rbac_bind(&self.store).await?;
        let init_password = generate_init_password();
        let password_hash =
            crate::utils::password::encrypt_password(&init_password).map_err(|e| {
                tracing::error!(error = %e, "租户管理员初始密码哈希失败");
                ServiceError::internal(&crate::tr!("error.tenant.admin_init_failed"))
            })?;

        let status_for_txn = status.clone();
        let now = now_naive();
        let tenant_repo = self.tenant_repo.clone();
        let dept_repo = self.dept_repo.clone();
        let role_menu_repo = self.role_menu_repo.clone();
        let user_role_repo = self.user_role_repo.clone();
        let role_repo = self.role_repo.clone();
        let user_repo = self.user_repo.clone();
        let db = self.db.clone();
        let name_owned = name.to_string();
        let code_owned = tenant_code.clone();
        let admin_name_owned = admin_user_name.clone();
        let operator_owned = operator.to_string();
        let dto_leader = dto.leader.clone();
        let dto_phone = admin_phone.clone();
        let dto_phone_region = admin_region.clone();
        let dto_email = dto.email.clone();
        let dto_order = dto.order_num;
        let dto_remark = dto.remark.clone();
        let dto_contact_name = dto.contact_name.clone();
        let dto_contact_phone = dto.contact_phone.clone();
        let dto_contact_email = dto.contact_email.clone();
        let dto_expire = dto.expire_time;

        let mq_c = self.mq.clone();
        let outcome = db
            .transaction::<_, TenantInitOutcome, ServiceError>(move |txn| {
                async move {
                    // 1. 租户行（dept_id 待回填）
                    let tenant_am = TenantActiveModel {
                        tenant_id: sea_orm::NotSet,
                        tenant_code: Set(code_owned.clone()),
                        tenant_name: Set(name_owned.clone()),
                        dept_id: Set(None),
                        package_id: Set(package.as_ref().map(|p| p.package_id)),
                        contact_name: Set(dto_contact_name.clone()),
                        contact_phone: Set(dto_contact_phone.clone()),
                        contact_email: Set(dto_contact_email.clone()),
                        domain: Set(None),
                        expire_time: Set(dto_expire),
                        account_count: Set(Some(account_count)),
                        status: Set(Some(status_for_txn.clone())),
                        del_flag: Set(Some("0".to_string())),
                        create_by: Set(Some(operator_owned.clone())),
                        create_time: Set(Some(now)),
                        update_by: Set(Some(operator_owned.clone())),
                        update_time: Set(Some(now)),
                        remark: Set(dto_remark.clone()),
                    };
                    let tenant = tenant_repo.base().insert_conn(txn, tenant_am).await?;

                    // 2. 根部门（租户组织树挂载根；tenant_id = 新租户 id）
                    let dept_am = sys_dept::ActiveModel {
                        dept_id: sea_orm::NotSet,
                        parent_id: Set(Some(0)),
                        ancestors: Set(Some("0".to_string())),
                        dept_name: Set(name_owned.clone()),
                        order_num: Set(dto_order.or(Some(0))),
                        leader: Set(dto_leader.clone()),
                        phone: Set(dto_phone.clone()),
                        email: Set(dto_email.clone()),
                        status: Set(Some("0".to_string())),
                        del_flag: Set(Some("0".to_string())),
                        create_by: Set(Some(operator_owned.clone())),
                        create_time: Set(Some(now)),
                        update_by: Set(Some(operator_owned.clone())),
                        update_time: Set(Some(now)),
                        tenant_id: Set(tenant.tenant_id),
                        leader_user_id: Set(None),
                    };
                    let dept = dept_repo.base().insert_conn(txn, dept_am).await?;

                    // 3. 回填租户行 dept_id（b578：仅写目标列 + 新行快照 CAS + 影响行数校验，
                    //    不再用整行 ActiveModel 覆盖；新行在事务提交前不可见，CAS 仍保证写入命中自身）
                    let backfilled = update_tenant_if_snapshot_unchanged(
                        txn,
                        tenant.tenant_id,
                        tenant.update_time,
                        TenantActiveModel {
                            dept_id: Set(Some(dept.dept_id)),
                            ..Default::default()
                        },
                    )
                    .await?;
                    if backfilled != 1 {
                        return Err(ServiceError::internal(&crate::tr!(
                            "error.common.tx_failed"
                        )));
                    }
                    // 审计合规域：INSERT 变更留痕（同事务提交/回滚；after 取回填 dept_id 后的终态行）
                    let mut tenant_final: SysTenantModel = tenant.clone();
                    tenant_final.dept_id = Some(dept.dept_id);
                    crate::service::sys_audit_change_service::audit_insert(
                        txn,
                        "sys_tenant",
                        &tenant_final.tenant_id.to_string(),
                        &tenant_final,
                        None, // add 签名仅携带操作人用户名，ID 由回查补齐
                        Some(operator_owned.as_str()),
                    )
                    .await?;

                    // 4. 默认角色（菜单 = (平台普通角色菜单 ∪ 租户自助按钮) ∩ 可授予 ∩ 套餐白名单）
                    //    与 OAuth 自动建号的"租户普通角色"共用同一实现
                    //    （`tenant_role_menu_ids`，差异仅在是否含自助按钮）⇒ 口径单点、不漂移。
                    let role_menu_ids = {
                        let whitelist: Option<HashSet<i64>> = package_whitelist
                            .as_ref()
                            .map(|names| names.iter().copied().collect());
                        tenant_role_menu_ids(txn, whitelist.as_ref(), &tenant_features, true).await?
                    };
                    let role_am = SysRoleActiveModel {
                        role_id: sea_orm::NotSet,
                        tenant_id: Set(tenant.tenant_id),
                        role_name: Set(format!("{name_owned}-管理员")),
                        role_key: Set(format!("{code_owned}_admin")),
                        role_sort: Set(1),
                        data_scope: Set(Some("1".to_string())),
                        custom_sql: Set(None),
                        menu_check_strictly: Set(Some(true)),
                        dept_check_strictly: Set(Some(true)),
                        status: Set("0".to_string()),
                        // 台账 P0-2：租户默认管理员角色非系统角色（不享超管短路）
                        is_system: Set(false),
                        del_flag: Set(Some("0".to_string())),
                        create_by: Set(Some(operator_owned.clone())),
                        create_time: Set(Some(now)),
                        update_by: Set(Some(operator_owned.clone())),
                        update_time: Set(Some(now)),
                        remark: Set(Some(
                            "租户初始化自动创建（菜单 = 套餐白名单 ∩ （平台普通角色菜单 ∪ 租户自助按钮））"
                                .to_string(),
                        )),
                    };
                    let role = role_repo.base().insert_conn(txn, role_am).await?;
                    if !role_menu_ids.is_empty() {
                        let rows: Vec<SysRoleMenuActiveModel> = role_menu_ids
                            .into_iter()
                            .map(|menu_id| SysRoleMenuActiveModel {
                                role_id: Set(role.role_id),
                                menu_id: Set(menu_id),
                            })
                            .collect();
                        role_menu_repo.insert_many_conn(txn, rows).await?;
                    }

                    // 5. 管理员用户
                    let user_am = SysUserActiveModel {
                        user_id: sea_orm::NotSet,
                        dept_id: Set(Some(dept.dept_id)),
                        user_name: Set(admin_name_owned.clone()),
                        nick_name: Set(format!("{name_owned}管理员")),
                        user_type: Set(Some("0".to_string())),
                        email: Set(dto_email.clone()),
                        phonenumber: Set(dto_phone.clone()),
                        // b430：ISO alpha-2（旧值 `"86"` 是拨号前缀，非法区码）
                        country_code: Set(dto_phone_region.clone()),
                        sex: Set(Some("2".to_string())),
                        avatar: Set(None),
                        password: Set(Some(password_hash.clone())),
                        status: Set(Some("0".to_string())),
                        del_flag: Set(Some("0".to_string())),
                        // B4：租户管理员由创建流程分发密码（非系统初始密码），不标待改
                        must_change_pwd: Set(Some("0".to_string())),
                        // 批八十四 项 A：口令已作为知识交付（随租户初始化下发给租户管理员），
                        // 因此**要**记口令年龄——不记就等于这个账号永不过期。
                        pwd_update_time: Set(Some(now)),
                        login_ip: Set(None),
                        login_date: Set(None),
                        create_by: Set(Some(operator_owned.clone())),
                        create_time: Set(Some(now)),
                        update_by: Set(Some(operator_owned.clone())),
                        update_time: Set(Some(now)),
                        remark: Set(Some("租户管理员（租户初始化自动创建）".to_string())),
                        tenant_id: Set(tenant.tenant_id),
                        scim_external_id: Set(None),
                    };
                    let user = user_repo.base().insert_conn(txn, user_am).await?;
                    let ur_am = SysUserRoleActiveModel {
                        user_id: Set(user.user_id),
                        role_id: Set(role.role_id),
                        source: Set("admin".to_owned()),
                    };
                    user_role_repo.insert_many_conn(txn, vec![ur_am]).await?;

                    // b682：MQ 启用时，领域事件 outbox 与租户初始化同事务写入（回滚共沉）
                    if let Some(mq) = mq_c.as_ref() {
                        let data = serde_json::json!({
                            "tenantId": tenant.tenant_id,
                            "tenantCode": code_owned,
                            "tenantName": name_owned,
                            "operator": operator_owned,
                        });
                        mq.enqueue_envelope_conn(
                            txn,
                            tenant.tenant_id,
                            crate::service::event_outbox_service::EVENT_TENANT_CREATED,
                            data,
                            now,
                        )
                        .await
                        .map_err(ServiceError::from)?;
                    }

                    Ok(TenantInitOutcome {
                        tenant_id: tenant.tenant_id,
                        dept_id: dept.dept_id,
                        admin_user_name: admin_name_owned.clone(),
                    })
                }
                .boxed()
            })
            .await
            .map_err(|e| match e {
                sea_orm::TransactionError::Connection(db) => ServiceError::from(db),
                sea_orm::TransactionError::Transaction(se) => se,
            })?;

        // 运行时键（新建即写入，登录/鉴权链路逐请求判定）
        self.sync_runtime_keys(outcome.tenant_id, Some(status.as_str()), dto.expire_time)
            .await;

        let tenant = self.load_tenant(outcome.tenant_id).await?;
        let mut vo = self
            .build_vos(vec![tenant])
            .await?
            .pop()
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.tenant.not_found")))?;
        vo.admin_user_name = Some(outcome.admin_user_name);
        vo.admin_init_password = Some(init_password);
        tracing::info!(
            tenant_id = outcome.tenant_id,
            dept_id = outcome.dept_id,
            tenant_code = %tenant_code,
            "租户初始化完成（租户行 + 根部门 + 默认角色 + 管理员用户）"
        );
        Ok(vo)
    }

    /// 解析新建租户所用套餐（显式指定须存在且启用；缺省取平台第一个启用套餐）
    async fn resolve_package_for_new(
        &self,
        package_id: Option<i64>,
    ) -> Result<Option<crate::entity::sys_tenant_package::Model>, ServiceError> {
        let pkg = match package_id {
            Some(id) => SysTenantPackage::find()
                .filter(PkgColumn::PackageId.eq(id))
                .filter(PkgColumn::DelFlag.eq("0"))
                .one(self.db())
                .await?
                .filter(|p| p.status.as_deref() != Some("1")),
            None => {
                SysTenantPackage::find()
                    .filter(PkgColumn::DelFlag.eq("0"))
                    .filter(PkgColumn::Status.eq("0"))
                    .order_by_asc(PkgColumn::PackageId)
                    .one(self.db())
                    .await?
            }
        };
        if package_id.is_some() && pkg.is_none() {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.tenant.package_not_found"
            )));
        }
        Ok(pkg)
    }

    // ---------- 修改 ----------

    /// 修改租户：平台可改全部字段；租户操作者仅可改名称/联系人/备注
    /// （套餐/到期/配额属平台分配项，租户改这些字段直接 403）
    pub async fn edit(
        &self,
        dto: TenantEditDto,
        operator: &str,
        operator_tid: i64,
    ) -> Result<TenantVo, ServiceError> {
        Self::ensure_tenant_access(operator_tid, dto.tenant_id)?;
        // 排序号边界与全仓口径一致（b374）：TenantEditDto 未接 garde derive，
        // 服务层手动校验（常量单源 `common::order_num`）
        crate::common::order_num::ensure_order_num_in_range(dto.order_num)?;
        // 联系方式判据（b375）：None = 不修改/显式清空声明 => 放行；Some 逐条校验
        crate::common::contact::ensure_contact_email(dto.contact_email.as_ref(), 64)?;
        crate::common::contact::ensure_contact_phone_len(dto.contact_phone.as_ref(), 20)?;
        // 显式清空声明（批次 4）：白名单校验 + 与提交值冲突检测（400），缺省为空集
        let clears = crate::common::clear_fields::resolve(&dto)?;
        let tenant = self.load_tenant(dto.tenant_id).await?;
        let name = dto.tenant_name.trim();
        if name.is_empty() {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.tenant.name_required"
            )));
        }
        // 同名查重（排除自身）
        if let Some(dup) = self.tenant_repo.find_active_by_name(name).await?
            && dup.tenant_id != dto.tenant_id
        {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.tenant.name_duplicate"
            )));
        }

        // 平台分配项三态：None = 不修改；Some(None) = 清空；Some(Some(v)) = 设置
        let next_package: Option<Option<i64>> = dto.package_id;
        let next_expire: Option<Option<NaiveDateTime>> = dto.expire_time;
        let next_account: Option<Option<i32>> =
            dto.account_count.map(|v| v.map(|x| std::cmp::max(x, 0)));

        let tenant_self = operator_tid != 0;
        if tenant_self {
            let package_changed = matches!(next_package, Some(v) if v != tenant.package_id);
            let account_changed = matches!(next_account, Some(v) if v != tenant.account_count.map(|x| std::cmp::max(x, 0)));
            let expire_changed = matches!(next_expire, Some(v) if v != tenant.expire_time);
            if package_changed || account_changed || expire_changed {
                return Err(ServiceError::forbidden(&crate::tr!(
                    "error.tenant.platform_only"
                )));
            }
        }

        // 平台分配套餐变更：新套餐须存在且启用（显式清空套餐 = 不分配，不触发菜单收敛）
        let changed_package_id = match (next_package, tenant.package_id) {
            (Some(Some(pid)), current) if Some(pid) != current => Some(pid),
            _ => None,
        };
        let new_package = match changed_package_id {
            Some(pid) => self.resolve_package_for_new(Some(pid)).await?,
            None => None,
        };

        let now = now_naive();
        let tenant_update_time = tenant.update_time;
        use crate::common::clear_fields::is_cleared;
        // 部分更新语义（2026-09-26 缺陷修复）：联系信息未传时保持现值，而非置 NULL。
        // 批次 4 补"显式清空"：`clearFields` 声明的字段才写 NULL（否则这条路被永久堵死）。
        // b578：只显式写本次要改的列 + 快照 CAS，禁止整行 ActiveModel 覆盖并发写入。
        let tenant_am = TenantActiveModel {
            tenant_name: Set(name.to_string()),
            package_id: if !tenant_self {
                match next_package {
                    Some(pid) => Set(pid),
                    None => NotSet,
                }
            } else {
                NotSet
            },
            account_count: if !tenant_self {
                match next_account {
                    // 显式 null → 0（配额"不限"）；该列 NOT NULL，绝不写入 NULL
                    Some(v) => Set(Some(v.unwrap_or(0))),
                    None => NotSet,
                }
            } else {
                NotSet
            },
            expire_time: if !tenant_self {
                match next_expire {
                    Some(v) => Set(v),
                    None => NotSet,
                }
            } else {
                NotSet
            },
            contact_name: Set(if is_cleared(&clears, "contactName") {
                None
            } else {
                dto.contact_name
                    .clone()
                    .or_else(|| tenant.contact_name.clone())
            }),
            contact_phone: Set(if is_cleared(&clears, "contactPhone") {
                None
            } else {
                dto.contact_phone
                    .clone()
                    .or_else(|| tenant.contact_phone.clone())
            }),
            contact_email: Set(if is_cleared(&clears, "contactEmail") {
                None
            } else {
                dto.contact_email
                    .clone()
                    .or_else(|| tenant.contact_email.clone())
            }),
            remark: Set(dto.remark.clone()),
            update_by: Set(Some(operator.to_string())),
            update_time: Set(Some(now)),
            ..Default::default()
        };
        // 审计合规域：变更前快照（tenant 此前为 clone().into()，本行仍持有完整改前行）
        let before_snapshot = crate::common::audit_snapshot::snapshot_or_null(&tenant, "edit");
        // 事务：租户行更新 + 审计留痕 + 根部门同步原子化
        // （根部门同步原在事务外独立写，存在"租户行已提交、根部门同步失败"的
        //   不一致窗口——本轮一并修复并接入审计留痕）
        let dept_repo = self.dept_repo.clone();
        let operator_owned = operator.to_string();
        // 根部门同步预计算（事务外只读：查活跃部门 + before 快照 + 显式列 ActiveModel +
        // 取 update_time 快照；dept 不存在或租户未挂载根部门时为 None，跳过同步）。
        // b578：事务内以 update_time 快照 CAS + 存活过滤落笔，防并发改/删被陈旧快照覆盖。
        let dept_sync: Option<(
            i64,
            Option<NaiveDateTime>,
            serde_json::Value,
            sys_dept::ActiveModel,
        )> = match tenant.dept_id {
            Some(dept_id) => {
                let dept = self.dept_repo.find_active_by_id(dept_id).await?;
                dept.map(|dept| {
                    let before = crate::common::audit_snapshot::snapshot_or_null(&dept, "edit");
                    let (existing_leader, existing_phone, existing_email) =
                        (dept.leader.clone(), dept.phone.clone(), dept.email.clone());
                    let mut dam = sys_dept::ActiveModel {
                        dept_name: Set(name.to_string()),
                        // 同口径：未传保持现值；显式 `clearFields: ["leader"/"phone"/"email"]` 才写 NULL
                        leader: Set(if is_cleared(&clears, "leader") {
                            None
                        } else {
                            dto.leader.clone().or(existing_leader)
                        }),
                        phone: Set(if is_cleared(&clears, "phone") {
                            None
                        } else {
                            dto.phone.clone().or(existing_phone)
                        }),
                        email: Set(if is_cleared(&clears, "email") {
                            None
                        } else {
                            dto.email.clone().or(existing_email)
                        }),
                        update_by: Set(Some(operator.to_string())),
                        update_time: Set(Some(now)),
                        ..Default::default()
                    };
                    if let Some(order) = dto.order_num {
                        dam.order_num = Set(Some(order));
                    }
                    (dept_id, dept.update_time, before, dam)
                })
            }
            None => None,
        };

        // 套餐收敛与租户行改写同一事务：收敛失败时租户不得停在"套餐已改小、角色仍持旧菜单"
        // 的半应用态（旧实现先提交再收敛，收敛报错后管理端看到的是"编辑失败"但套餐已变）。
        let removed_menus = self
            .db()
            .transaction::<_, u64, ServiceError>(|txn| {
                let dept_repo = dept_repo.clone();
                let tenant_am = tenant_am;
                let before_snapshot = before_snapshot.clone();
                let operator = operator_owned.clone();
                let dept_sync = dept_sync;
                let new_package = new_package.clone();
                let tid = dto.tenant_id;
                Box::pin(async move {
                    // 租户行按 update_time 快照 CAS + 存活过滤落笔：并发编辑/启停/删除
                    // 只要已推进 update_time，陈旧请求必须落败并给出 409/404，绝不覆盖对方。
                    let changed = update_tenant_if_snapshot_unchanged(
                        txn,
                        tid,
                        tenant_update_time,
                        tenant_am,
                    )
                    .await?;
                    if changed != 1 {
                        let latest = SysTenant::find()
                            .filter(TenantColumn::TenantId.eq(tid))
                            .filter(TenantColumn::DelFlag.eq("0"))
                            .one(txn)
                            .await?;
                        return Err(if latest.is_some() {
                            ServiceError::conflict(&crate::tr!("error.tenant.conflict"))
                        } else {
                            ServiceError::not_found(&crate::tr!("error.tenant.not_found"))
                        });
                    }
                    let model = SysTenant::find()
                        .filter(TenantColumn::TenantId.eq(tid))
                        .filter(TenantColumn::DelFlag.eq("0"))
                        .one(txn)
                        .await?
                        .ok_or_else(|| {
                            ServiceError::not_found(&crate::tr!("error.tenant.not_found"))
                        })?;
                    // 审计合规域：UPDATE 变更留痕（同事务提交/回滚）
                    crate::service::sys_audit_change_service::audit_update(
                        txn,
                        "sys_tenant",
                        &model.tenant_id.to_string(),
                        &before_snapshot,
                        &model,
                        None, // edit 签名仅携带操作人用户名，ID 由回查补齐
                        Some(operator.as_str()),
                    )
                    .await?;
                    // 根部门同步（与租户行同提交/回滚）+ sys_dept 审计留痕
                    if let Some((dept_id, dept_update_time, dept_before, dam)) = dept_sync {
                        let changed =
                            update_dept_if_snapshot_unchanged(txn, dept_id, dept_update_time, dam)
                                .await?;
                        if changed != 1 {
                            let latest = dept_repo.find_active_by_id_conn(txn, dept_id).await?;
                            if latest.is_some() {
                                return Err(ServiceError::conflict(&crate::tr!(
                                    "error.tenant.dept_conflict"
                                )));
                            }
                            // 根部门已被并发删除：与预读时不存在一致，跳过同步且不留审计。
                        } else {
                            let updated_dept = dept_repo
                                .find_active_by_id_conn(txn, dept_id)
                                .await?
                                .ok_or_else(|| {
                                    ServiceError::conflict(&crate::tr!(
                                        "error.tenant.dept_conflict"
                                    ))
                                })?;
                            crate::service::sys_audit_change_service::audit_update(
                                txn,
                                "sys_dept",
                                &updated_dept.dept_id.to_string(),
                                &dept_before,
                                &updated_dept,
                                None,
                                Some(operator.as_str()),
                            )
                            .await?;
                        }
                    }
                    // 套餐收敛（改小套餐后必须收敛该租户角色授权，否则残留越权菜单，
                    // §27.6 生效点③）。审计口径不变：converge 为套餐变更从属动作，
                    // sys_tenant UPDATE 留痕已含 packageId 变更，授权明细不再重复留痕。
                    match new_package.as_ref() {
                        Some(pkg) => converge_tenant_role_menus_conn(txn, tid, pkg)
                            .await
                            .map_err(ServiceError::from),
                        None => Ok(0),
                    }
                })
            })
            .await
            .map_err(|e| match e {
                sea_orm::TransactionError::Connection(db) => ServiceError::from(db),
                sea_orm::TransactionError::Transaction(se) => se,
            })?;

        // 授权行被删 ⇒ `perm:user:*` 缓存必须在 TTL 之前失效，否则最多 5 分钟窗口内
        // 用户仍持旧 perms。放在提交之后：回滚时授权未变，不应提前清缓存。
        if removed_menus > 0 {
            self.invalidate_all_perm_cache().await;
        }

        // 运行时键：到期时间变化立即影响已登录会话（宽限/超期判定）
        // 三态语义：未提交 → 保持现值；提交（含显式清空）→ 用提交后的生效值
        // （租户自助路径不可能提交到期时间，其 403 防护见上）
        let effective_expire = next_expire.unwrap_or(tenant.expire_time);
        self.sync_runtime_keys(dto.tenant_id, tenant.status.as_deref(), effective_expire)
            .await;

        let tenant = self.load_tenant(dto.tenant_id).await?;
        self.build_vos(vec![tenant])
            .await?
            .pop()
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.tenant.not_found")))
    }

    /// 失效所有用户权限缓存（本服务收敛删除了 `sys_role_menu` 行 ⇒ perms 下发变化）。
    ///
    /// 委托 `common::perm_cache` 的**唯一实现**（菜单/角色/启动收敛三条路径同源）；
    /// 本函数原先自带一份 SCAN+DEL 并注释"对齐 `sys_menu_service` 同名语义"——
    /// 与被对齐的那两份**行为并不相同**（它们失败时一条日志都不打），立案见该模块文档。
    async fn invalidate_all_perm_cache(&self) {
        crate::common::perm_cache::invalidate_all_perm_cache(&self.store, "租户").await;
    }

    // ---------- 启停 / 删除 / 恢复 ----------

    /// 启停租户（仅平台管理员）。停用副作用（真实生效，非仅改状态）：
    /// ① 运行时键置停用 → 存量 JWT 下次请求即被鉴权中间件拒绝；
    /// ② 定向踢线该租户全部在线会话（黑名单 + 清 online/sso 绑定）。
    ///
    /// b475：状态跃迁用**期望旧态**做 CAS（`WHERE tenant_id=? AND status=?`，b337 同款）。
    /// 原实现是"读旧快照 → 无条件写新状态 → 按请求意图吊销/踢线"：两个并发请求
    /// （A 停用 0→1、B 启用 1→0）各自基于同一旧快照，DB 写序与"吊销 PAT + 踢线"的
    /// 动作序可以相反，终态出现"界面显示启用但该租户 PAT 已全部吊销、会话全被踢"。
    /// CAS 让**只有真正完成跃迁的那一次**拥有吊销/踢线动作权：落败方重读后——
    /// 读到与请求**相同**的终态（并发方已完成同一跃迁）⇒ 幂等成功；读到**相反**的
    /// 终态（并发方完成了相反跃迁）⇒ 409 让用户刷新（停用↔启用是相反方向，
    /// 不像 b337 的"同向重复"可以幂等吞掉）。
    pub async fn change_status(
        &self,
        dto: TenantStatusDto,
        operator: &str,
        operator_tid: i64,
    ) -> Result<(), ServiceError> {
        Self::ensure_platform_operator(operator_tid)?;
        if dto.status != TENANT_STATUS_NORMAL && dto.status != TENANT_STATUS_DISABLED {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.tenant.status_invalid",
                value = dto.status
            )));
        }
        let tenant = self.load_tenant(dto.tenant_id).await?;
        let old_status = tenant
            .status
            .clone()
            .unwrap_or_else(|| TENANT_STATUS_NORMAL.to_string());
        // CAS 只改 status 列；停用分支的 PAT 吊销与 MQ outbox 入队**同一事务**（b682）：
        // 跃迁没真正发生（CAS 落败）时事务里什么都不写 ⇒ 吊销与事件都不发生。
        let tid = dto.tenant_id;
        let from_c = old_status.clone();
        let to_c = dto.status.clone();
        let update_by_c = operator.to_string();
        let now = now_naive();
        let disabling = to_c == TENANT_STATUS_DISABLED;
        let mq_c = self.mq.clone();
        let tenant_repo = self.tenant_repo.clone();
        let to_c_closure = to_c.clone();
        let cas_won = self
            .db()
            .transaction::<_, bool, ServiceError>(move |txn| {
                Box::pin(async move {
                    let won = tenant_repo
                        .cas_update_status(txn, tid, &from_c, &to_c_closure, &update_by_c, now)
                        .await
                        .map_err(ServiceError::from)?;
                    if !won {
                        // 落败 ⇒ 陈旧快照或并发方已完成跃迁；重读裁决（无写入、无事件）
                        let latest = SysTenant::find()
                            .filter(TenantColumn::TenantId.eq(tid))
                            .one(txn)
                            .await
                            .map_err(ServiceError::from)?;
                        let now_status = latest
                            .and_then(|m| m.status)
                            .unwrap_or_else(|| TENANT_STATUS_NORMAL.to_string());
                        if now_status == to_c_closure {
                            return Ok(false);
                        }
                        return Err(ServiceError::new(
                            409,
                            crate::tr!("error.tenant.status_conflict"),
                        ));
                    }
                    if disabling {
                        revoke_tenant_pats_conn(txn, tid)
                            .await
                            .map_err(ServiceError::from)?;
                    }
                    if let Some(mq) = mq_c.as_ref() {
                        let data = serde_json::json!({
                            "tenantId": tid,
                            "status": to_c_closure,
                            "operator": update_by_c,
                        });
                        mq.enqueue_envelope_conn(
                            txn,
                            tid,
                            crate::service::event_outbox_service::EVENT_TENANT_STATUS_CHANGED,
                            data,
                            now,
                        )
                        .await
                        .map_err(ServiceError::from)?;
                    }
                    Ok(true)
                })
            })
            .await
            .map_err(|e| match e {
                sea_orm::TransactionError::Connection(db) => ServiceError::from(db),
                sea_orm::TransactionError::Transaction(se) => se,
            })?;
        if !cas_won {
            // 并发方已完成同一跃迁，幂等成功（事件仅由获胜方入队）
            return Ok(());
        }

        self.sync_runtime_keys(tid, Some(to_c.as_str()), tenant.expire_time)
            .await;
        if disabling {
            let kicked = self.revoke_tenant_sessions(tid).await;
            tracing::warn!(
                tenant_id = tid,
                kicked,
                "租户已停用：运行时键置停用并吊销该租户全部在线会话"
            );
        }
        Ok(())
    }

    /// 删除租户（软删，回收站语义；仅平台管理员）：
    /// ① 租户内仍有未删除用户 → 拒绝；
    /// ② 租户行 del_flag='2' 且 `tenant_code` 追加 `_del_{id}` 让位（唯一键不占坑）；
    /// ③ 该租户全部部门软删（避免组织树残留孤立树）；
    /// ④ 该租户全部角色软删（避免角色残留被平台误分配，`restore` 对称恢复）；
    /// ⑤ 会话吊销（同停用）。
    pub async fn remove(
        &self,
        tenant_id: i64,
        operator: &str,
        operator_tid: i64,
    ) -> Result<(), ServiceError> {
        Self::ensure_platform_operator(operator_tid)?;
        // b576：与域名管理写入口共用租户域名写闸——级联软删期间不允许同租户域名复活/改状态。
        let _domain_guard =
            crate::common::write_guard::acquire_tenant_domain(&self.store, tenant_id).await?;
        let tenant = self.load_tenant(tenant_id).await?;
        let user_count = self.count_users_for_tenant(tenant_id).await?;
        if user_count > 0 {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.tenant.has_users",
                count = user_count
            )));
        }
        // b285：事务④会级联软删该租户全部域名，但 host 缓存 `tenant:host:{domain}` 是
        // cache-aside（TTL 300s），软删行不会主动失效缓存——已删租户的域名在 TTL 内
        // 仍解析到旧 tid。事务前先采集未删域名（与事务④同谓词），提交后逐键失效。
        // 采集失败不阻断删除（缓存最坏是自然过期，比"删不掉租户"可接受）。
        let bound_domains: Vec<String> = match SysTenantDomain::find()
            .filter(TenantDomainColumn::TenantId.eq(tenant_id))
            .filter(TenantDomainColumn::DelFlag.eq("0"))
            .all(&self.db)
            .await
        {
            Ok(rows) => rows
                .into_iter()
                .map(|m| m.domain)
                .filter(|d| !d.trim().is_empty())
                .collect(),
            Err(e) => {
                tracing::warn!(tenant_id, error = %e, "采集待删租户域名失败：host 缓存将等 TTL 自然过期");
                Vec::new()
            }
        };
        if tenant.dept_id == Some(PLATFORM_ROOT_DEPT_ID) {
            // 平台组织种子不得作为租户被删除（dept 100 降级后仍有此保护，防误操作）
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.tenant.platform_protected"
            )));
        }
        let now = now_naive();
        let tenant_update_time = tenant.update_time;
        // b578：只写软删/让位/停用/审计列，事务内按 update_time 快照 CAS 认领。
        let tenant_am = TenantActiveModel {
            del_flag: Set(Some("2".to_string())),
            tenant_code: Set(crate::common::soft_delete_key::freed_key(
                &tenant.tenant_code,
                tenant.tenant_id,
                64,
            )),
            status: Set(Some(TENANT_STATUS_DISABLED.to_string())),
            update_by: Set(Some(operator.to_string())),
            update_time: Set(Some(now)),
            ..Default::default()
        };

        // 单事务包络（与 delete_user 原子事务模式一致）：租户行 + 部门树 + 角色 +
        // 域名 + 租户自建菜单，任一失败整体回滚，避免部分级联的部分成功状态。
        // 返回角色软删行数仅用于日志。
        // 审计合规域：变更前快照（tenant 此后仍被引用，快照独立持有改前行状态）
        let before_snapshot = crate::common::audit_snapshot::snapshot_or_null(&tenant, "remove");
        let tid = tenant_id;
        let operator_name = operator.to_string();
        let mq_c = self.mq.clone();
        let roles = self
            .db()
            .transaction::<_, sea_orm::UpdateResult, ServiceError>(move |txn| {
                async move {
                    // ⓪ b336：用户数复检**在事务内**（与 `delete_dept` 的 TOCTOU 修复同范式）。
                    //    事务外那次预检查只为快速失败并带出人数文案，不能当权威判据：
                    //    "预检 0 人"与"提交软删"之间并发建号会插进来，结果是租户被删而
                    //    其用户仍是 del_flag='0' 的活跃行——租户停用态挡住登录，数据成孤儿，
                    //    且事后没有任何记录能归因到这次竞态。
                    let live_users = SysUser::find()
                        .filter(UserColumn::TenantId.eq(tid))
                        // b326 末轮：NULL del_flag 存活用户必须阻止租户破坏性操作
                        .filter(crate::common::alive::user_alive_condition())
                        .count(txn)
                        .await?;
                    if live_users > 0 {
                        return Err(ServiceError::bad_request(&crate::tr!(
                            "error.tenant.has_users",
                            count = live_users
                        )));
                    }
                    // ① 租户行软删（回收站语义）：快照 CAS 认领；落败重读区分并发编辑/启停（409）
                    //    与已被其他删除请求删掉（404），避免覆盖他人刚提交的修改或双删双审计。
                    let changed = update_tenant_if_snapshot_unchanged(
                        txn,
                        tid,
                        tenant_update_time,
                        tenant_am,
                    )
                    .await?;
                    if changed != 1 {
                        let latest = SysTenant::find()
                            .filter(TenantColumn::TenantId.eq(tid))
                            .one(txn)
                            .await?;
                        return Err(match latest {
                            Some(row) if row.del_flag.as_deref() == Some("0") => {
                                ServiceError::conflict(&crate::tr!("error.tenant.conflict"))
                            }
                            _ => ServiceError::not_found(&crate::tr!("error.tenant.not_found")),
                        });
                    }
                    // 审计合规域：DELETE 变更留痕（同事务提交/回滚）
                    crate::service::sys_audit_change_service::audit_delete(
                        txn,
                        "sys_tenant",
                        &tid.to_string(),
                        &before_snapshot,
                        None, // remove 签名仅携带操作人用户名，ID 由回查补齐
                        Some(operator_name.as_str()),
                    )
                    .await?;

                    // ② 组织树软删（按租户维度，不依赖 dept 树结构）
                    let dam: sys_dept::ActiveModel = sys_dept::ActiveModel {
                        del_flag: Set(Some("2".to_string())),
                        update_by: Set(Some(operator_name.clone())),
                        update_time: Set(Some(now)),
                        ..Default::default()
                    };
                    SysDept::update_many()
                        .set(dam)
                        .filter(DeptColumn::TenantId.eq(tid))
                        .exec(txn)
                        .await?;

                    // ③ 角色软删（del_flag='2' 与租户/部门软删语义一致）：
                    //    避免已删租户的角色残留在平台角色列表（可被误分配、破坏数据卫生）
                    let ram: SysRoleActiveModel = SysRoleActiveModel {
                        del_flag: Set(Some("2".to_string())),
                        update_by: Set(Some(operator_name.clone())),
                        update_time: Set(Some(now)),
                        ..Default::default()
                    };
                    let roles = SysRole::update_many()
                        .set(ram)
                        .filter(RoleColumn::TenantId.eq(tid))
                        .filter(crate::common::alive::role_alive_condition())
                        .exec(txn)
                        .await?;

                    // ④ E1-c：域名级联软删。域名解析链路 `find_active_by_domain`
                    //    （repository/sys_tenant_domain.rs）按
                    //    `del_flag='0' AND status='0' AND verify_status='1'` 过滤，
                    //    软删行天然被排除——即使并发窗口内残留也不会被解析命中。
                    let dam2: TenantDomainActiveModel = TenantDomainActiveModel {
                        del_flag: Set(Some("2".to_string())),
                        update_by: Set(Some(operator_name.clone())),
                        update_time: Set(Some(now)),
                        ..Default::default()
                    };
                    SysTenantDomain::update_many()
                        .set(dam2)
                        .filter(TenantDomainColumn::TenantId.eq(tid))
                        .filter(TenantDomainColumn::DelFlag.eq("0"))
                        .exec(txn)
                        .await?;

                    // ⑤ E1-c：租户自建导航菜单级联软删（restore 对称恢复）
                    let mam: TenantMenuActiveModel = TenantMenuActiveModel {
                        del_flag: Set(Some("2".to_string())),
                        update_by: Set(Some(operator_name.clone())),
                        update_time: Set(Some(now)),
                        ..Default::default()
                    };
                    SysTenantMenu::update_many()
                        .set(mam)
                        .filter(TenantMenuColumn::TenantId.eq(tid))
                        .filter(TenantMenuColumn::DelFlag.eq("0"))
                        .exec(txn)
                        .await?;

                    // ⑥ PAT 即时吊销（同事务）：删掉的租户若在恢复后仍持有旧 PAT，
                    //    等于"删除"只删了名录——凭据撤不掉就不许提交删除。
                    revoke_tenant_pats_conn(txn, tid).await?;
                    // ⑦ b682：MQ 启用时领域事件 outbox 与软删级联同事务写入
                    if let Some(mq) = mq_c.as_ref() {
                        let data = serde_json::json!({
                            "tenantId": tid,
                            "operator": operator_name,
                        });
                        mq.enqueue_envelope_conn(
                            txn,
                            tid,
                            crate::service::event_outbox_service::EVENT_TENANT_DELETED,
                            data,
                            now_naive(),
                        )
                        .await
                        .map_err(ServiceError::from)?;
                    }
                    Ok(roles)
                }
                .boxed()
            })
            .await
            // 事务错误两档：连接/提交失败是 DbErr，业务拒绝是 ServiceError（用户数复检的 400）。
            // 不折叠成统一 500——否则"租户里还有人"会以内部错误的面目出现。
            .map_err(|e| match e {
                sea_orm::TransactionError::Connection(db) => ServiceError::from(db),
                sea_orm::TransactionError::Transaction(se) => se,
            })?;

        // 域名链路：旧短码让位（tenant_code 已改），失效 tenant:code 缓存（Redis，事务外）
        self.invalidate_code_cache(&tenant.tenant_code).await;
        // b285：级联软删的域名同步失效 host 缓存（与 code 缓存对称、键构造单源）。
        // 事务已提交后才删缓存——若事务回滚，域名行还在、缓存失效一次仅多回源一次，无害。
        if !bound_domains.is_empty() {
            let keys: Vec<String> = bound_domains
                .iter()
                .map(|d| {
                    crate::service::sys_tenant_domain_service::domain_host_key(
                        &crate::service::sys_tenant_domain_service::normalize_domain(d),
                    )
                })
                .collect();
            if let Err(e) = self.store.del(&keys).await {
                tracing::warn!(tenant_id, error = %e, "失效已删租户的 host 缓存失败：将等 TTL 自然过期");
            }
        }

        self.sync_runtime_keys(tenant_id, Some(TENANT_STATUS_DISABLED), tenant.expire_time)
            .await;
        let kicked = self.revoke_tenant_sessions(tenant_id).await;
        tracing::warn!(
            tenant_id,
            kicked,
            roles = roles.rows_affected,
            "租户已删除（回收站）：唯一键让位、组织树/角色/域名/自建菜单软删（单事务）、会话吊销"
        );
        Ok(())
    }

    /// 恢复租户（回收站 → 在册；仅平台管理员）：
    /// ① 唯一键冲突检测与改名（tenant_code 让位后仍可能被新租户占用 → 追加 `_r{id}`）；
    /// ② 恢复为**停用态**（status='1'），由平台显式启用，避免静默恢复访问；
    /// ③ 该租户名下软删部门一并恢复；
    /// ④ 该租户名下软删角色一并恢复（与 `remove` 对称）。
    pub async fn restore(
        &self,
        tenant_id: i64,
        operator: &str,
        operator_tid: i64,
    ) -> Result<TenantVo, ServiceError> {
        Self::ensure_platform_operator(operator_tid)?;
        // b576：与域名管理写入口共用租户域名写闸——恢复级联与域名新增/复活串行。
        let _domain_guard =
            crate::common::write_guard::acquire_tenant_domain(&self.store, tenant_id).await?;
        let tenant = self
            .tenant_repo
            .find_by_id_any(tenant_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.tenant.not_found")))?;
        if tenant.del_flag.as_deref() != Some("2") {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.tenant.not_deleted"
            )));
        }
        let restored_code = restore_tenant_code(&tenant.tenant_code, tenant_id);
        let final_code = match self.tenant_repo.find_by_code_any(&restored_code).await? {
            Some(other) if other.tenant_id != tenant_id => {
                truncate_code_with_suffix(&restored_code, "_r_", tenant_id)
            }
            _ => restored_code.clone(),
        };
        let now = now_naive();
        let tenant_update_time = tenant.update_time;
        // b578：只写恢复相关列；事务内仅命中仍处回收站且 update_time 未变的行。
        let tenant_am = TenantActiveModel {
            tenant_code: Set(final_code.clone()),
            del_flag: Set(Some("0".to_string())),
            status: Set(Some(TENANT_STATUS_DISABLED.to_string())),
            update_by: Set(Some(operator.to_string())),
            update_time: Set(Some(now)),
            ..Default::default()
        };
        // §5.35（S-A-1）：五步恢复操作（租户行/组织树/角色/域名/自建菜单）包进
        // 同一事务——此前非事务，部分失败会留"租户已恢复但其余仍软删"的半恢复态
        // 且无整体回滚。缓存失效与运行时键同步在事务提交后执行（失败回滚不污染缓存）。
        let operator_name = operator.to_string();
        let mq_c = self.mq.clone();
        let tenant_row = self
            .db()
            .transaction::<_, u64, ServiceError>(move |txn| {
                Box::pin(async move {
                    let changed = update_tenant_deleted_if_snapshot_unchanged(
                        txn,
                        tenant_id,
                        tenant_update_time,
                        tenant_am,
                    )
                    .await?;
                    if changed != 1 {
                        let latest = SysTenant::find()
                            .filter(TenantColumn::TenantId.eq(tenant_id))
                            .one(txn)
                            .await?;
                        return Err(match latest {
                            Some(row) if row.del_flag.as_deref() != Some("2") => {
                                ServiceError::bad_request(&crate::tr!("error.tenant.not_deleted"))
                            }
                            Some(_) => ServiceError::conflict(&crate::tr!("error.tenant.conflict")),
                            None => ServiceError::not_found(&crate::tr!("error.tenant.not_found")),
                        });
                    }

                    let dam: sys_dept::ActiveModel = sys_dept::ActiveModel {
                        del_flag: Set(Some("0".to_string())),
                        update_by: Set(Some(operator_name.clone())),
                        update_time: Set(Some(now)),
                        ..Default::default()
                    };
                    SysDept::update_many()
                        .set(dam)
                        .filter(DeptColumn::TenantId.eq(tenant_id))
                        .filter(sys_dept::Column::DelFlag.eq("2"))
                        .exec(txn)
                        .await?;

                    // 角色恢复（与 remove 的软删对称；仅恢复 del_flag='2' 的行，避免影响租户内其他状态）
                    let ram: SysRoleActiveModel = SysRoleActiveModel {
                        del_flag: Set(Some("0".to_string())),
                        update_by: Set(Some(operator_name.clone())),
                        update_time: Set(Some(now)),
                        ..Default::default()
                    };
                    let roles = SysRole::update_many()
                        .set(ram)
                        .filter(RoleColumn::TenantId.eq(tenant_id))
                        .filter(RoleColumn::DelFlag.eq("2"))
                        .exec(txn)
                        .await?;

                    // E1-c 对称恢复：域名与租户自建菜单随租户恢复（仅恢复 remove 级联软删的行，
                    // del_flag='2' → '0'；手工删除的域名/菜单已被让位/清理，不受影响）
                    let dam2: TenantDomainActiveModel = TenantDomainActiveModel {
                        del_flag: Set(Some("0".to_string())),
                        update_by: Set(Some(operator_name.clone())),
                        update_time: Set(Some(now)),
                        ..Default::default()
                    };
                    SysTenantDomain::update_many()
                        .set(dam2)
                        .filter(TenantDomainColumn::TenantId.eq(tenant_id))
                        .filter(TenantDomainColumn::DelFlag.eq("2"))
                        .exec(txn)
                        .await?;
                    let mam: TenantMenuActiveModel = TenantMenuActiveModel {
                        del_flag: Set(Some("0".to_string())),
                        update_by: Set(Some(operator_name.clone())),
                        update_time: Set(Some(now)),
                        ..Default::default()
                    };
                    SysTenantMenu::update_many()
                        .set(mam)
                        .filter(TenantMenuColumn::TenantId.eq(tenant_id))
                        .filter(TenantMenuColumn::DelFlag.eq("2"))
                        .exec(txn)
                        .await?;

                    // b682：MQ 启用时恢复事件 outbox 与恢复事务同事务写入
                    if let Some(mq) = mq_c.as_ref() {
                        let data = serde_json::json!({
                            "tenantId": tenant_id,
                            "operator": operator_name,
                        });
                        mq.enqueue_envelope_conn(
                            txn,
                            tenant_id,
                            crate::service::event_outbox_service::EVENT_TENANT_RESTORED,
                            data,
                            now_naive(),
                        )
                        .await
                        .map_err(ServiceError::from)?;
                    }
                    Ok(roles.rows_affected)
                })
            })
            .await
            .map_err(|e| match e {
                sea_orm::TransactionError::Connection(db) => ServiceError::from(db),
                sea_orm::TransactionError::Transaction(se) => se,
            })?;

        // 域名链路：短码变化，失效 tenant:code 缓存（旧码 / 恢复码 / 最终码）
        self.invalidate_code_cache(&tenant.tenant_code).await;
        self.invalidate_code_cache(&restored_code).await;
        self.invalidate_code_cache(&final_code).await;

        tracing::info!(
            tenant_id,
            roles = tenant_row,
            "租户已恢复（回收站 → 在册，停用态，单事务）：组织树/角色/域名/自建菜单一并恢复"
        );

        self.sync_runtime_keys(tenant_id, Some(TENANT_STATUS_DISABLED), tenant.expire_time)
            .await;
        let tenant = self.load_tenant(tenant_id).await?;
        self.build_vos(vec![tenant])
            .await?
            .pop()
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.tenant.not_found")))
    }

    // ---------- 登录/会话链路（供 auth_service 与鉴权中间件复用） ----------

    /// 非 HTTP 路径（公开下载、后台任务/调度/通知、SCIM、OAuth 回调）复用的租户运行时三态判定：
    /// 与登录闸门/鉴权中间件共用 `project_runtime_state` 唯一出口并同步投影键。
    /// 租户行不存在/已删除返回 403（fail-closed），平台租户恒 Active。
    pub async fn resolve_runtime_state(
        &self,
        tenant_id: i64,
    ) -> Result<TenantRuntimeState, ServiceError> {
        Ok(self.load_runtime_snapshot(tenant_id).await?.state)
    }

    /// 后台写链路/重新调度前门禁：仅 Active 放行；Grace 返回只读错误，Disabled 返回停用错误。
    pub async fn ensure_tenant_active(&self, tenant_id: i64) -> Result<(), ServiceError> {
        match self.resolve_runtime_state(tenant_id).await? {
            TenantRuntimeState::Active => Ok(()),
            TenantRuntimeState::Grace => Err(ServiceError::forbidden(&crate::tr!(
                "error.tenant.expired_readonly"
            ))),
            TenantRuntimeState::Disabled => Err(ServiceError::forbidden(&crate::tr!(
                "error.tenant.disabled"
            ))),
        }
    }

    /// b657：带脱敏指标观测的运行时三态判定。
    ///
    /// - `allow_grace=false`：Grace 记为 `denied_decision`（调用方按只读拒绝处理）；
    /// - `allow_grace=true`：Grace 记为 `allowed/grace`（读放行类旁路）；
    /// - 行不存在/已软删 → `denied_decision/missing` + 原 403（fail-closed 不变）；
    /// - 租户事实读取失败 → `denied_decision/read_error` + 原 Err（fail-closed 不变）。
    ///
    /// 返回值形状与 [`Self::resolve_runtime_state`] 一致（Disabled 仍以 `Ok(Disabled)` 返回，
    /// 由调用方按既有分支拒绝；指标已按门禁判定记录 `denied_decision/disabled`）。
    pub async fn resolve_runtime_state_observed(
        &self,
        channel: TenantGateChannel,
        denied_decision: TenantGateDecision,
        allow_grace: bool,
        tenant_id: i64,
    ) -> Result<TenantRuntimeState, ServiceError> {
        let probe = match self.probe_runtime_state(tenant_id).await {
            Ok(probe) => probe,
            Err(err) => {
                record_tenant_gate(channel, denied_decision, TenantGateReason::ReadError);
                return Err(err);
            }
        };
        match probe.state {
            None => {
                record_tenant_gate(channel, denied_decision, TenantGateReason::Missing);
                Err(ServiceError::forbidden(&crate::tr!(
                    "error.tenant.disabled"
                )))
            }
            Some(TenantRuntimeState::Active) => {
                record_tenant_gate(
                    channel,
                    TenantGateDecision::Allowed,
                    TenantGateReason::Active,
                );
                Ok(TenantRuntimeState::Active)
            }
            Some(TenantRuntimeState::Grace) => {
                if allow_grace {
                    record_tenant_gate(
                        channel,
                        TenantGateDecision::Allowed,
                        TenantGateReason::Grace,
                    );
                } else {
                    record_tenant_gate(channel, denied_decision, TenantGateReason::Grace);
                }
                Ok(TenantRuntimeState::Grace)
            }
            Some(TenantRuntimeState::Disabled) => {
                record_tenant_gate(channel, denied_decision, TenantGateReason::Disabled);
                Ok(TenantRuntimeState::Disabled)
            }
        }
    }

    /// b657：带脱敏指标观测的 Active-only 门禁（`ensure_tenant_active` 的可观测同语义入口）。
    /// 供所有后台通道/手动旁路使用：后台跳过传 `Skipped`，人工/HTTP 拒绝传 `Rejected`。
    pub async fn ensure_tenant_active_observed(
        &self,
        channel: TenantGateChannel,
        denied_decision: TenantGateDecision,
        tenant_id: i64,
    ) -> Result<(), ServiceError> {
        match self
            .resolve_runtime_state_observed(channel, denied_decision, false, tenant_id)
            .await?
        {
            TenantRuntimeState::Active => Ok(()),
            TenantRuntimeState::Grace => Err(ServiceError::forbidden(&crate::tr!(
                "error.tenant.expired_readonly"
            ))),
            TenantRuntimeState::Disabled => Err(ServiceError::forbidden(&crate::tr!(
                "error.tenant.disabled"
            ))),
        }
    }

    /// b656：当前处于 Active 的租户 ID（含平台租户 0）。
    ///
    /// 供后台批处理在**候选查询的 SQL 层**排除非 Active 租户：
    /// - 不能只加载一批后内存过滤：停用租户的积压行会占满 `limit`，活租户永久被饿死；
    /// - 不能回退成“读不到就不限制”：读租户事实失败一律 `Err` 上抛，由调用方 fail-closed；
    /// - 判定复用 `project_runtime_state` 唯一状态机（Grace/Disabled/脏状态/软删行均不在列表内）。
    pub async fn active_tenant_ids(&self) -> Result<Vec<i64>, ServiceError> {
        self.collect_active_tenant_ids(None).await
    }

    /// b657：带脱敏指标观测的 Active 租户清单（供 SQL 层过滤的后台通道）。
    ///
    /// 每个被评估的租户记一条判定：Active → `allowed/active`（含平台租户 0）；
    /// Grace/Disabled → `skipped/grace|disabled`。候选行在仓储查询已排除软删行
    /// （`missing` 在这条路径上不是候选，不会虚报跳过）。读取租户事实失败记
    /// `skipped/read_error` 并原样 `Err`（fail-closed，不回退成不限制）。
    pub async fn active_tenant_ids_observed(
        &self,
        channel: TenantGateChannel,
    ) -> Result<Vec<i64>, ServiceError> {
        self.collect_active_tenant_ids(Some(channel)).await
    }

    async fn collect_active_tenant_ids(
        &self,
        channel: Option<TenantGateChannel>,
    ) -> Result<Vec<i64>, ServiceError> {
        let now = now_naive();
        let mut ids = vec![0];
        if let Some(ch) = channel {
            record_tenant_gate(ch, TenantGateDecision::Allowed, TenantGateReason::Active);
        }
        let tenants = match self.tenant_repo.find_all_active().await {
            Ok(rows) => rows,
            Err(err) => {
                if let Some(ch) = channel {
                    record_tenant_gate(
                        ch,
                        TenantGateDecision::Skipped,
                        TenantGateReason::ReadError,
                    );
                }
                return Err(err.into());
            }
        };
        for tenant in tenants {
            let state = project_runtime_state(tenant.status.as_deref(), tenant.expire_time, now);
            if state == TENANT_STATE_ACTIVE {
                ids.push(tenant.tenant_id);
                if let Some(ch) = channel {
                    record_tenant_gate(ch, TenantGateDecision::Allowed, TenantGateReason::Active);
                }
            } else if let Some(ch) = channel {
                let reason = if state == TENANT_STATE_GRACE {
                    TenantGateReason::Grace
                } else {
                    TenantGateReason::Disabled
                };
                record_tenant_gate(ch, TenantGateDecision::Skipped, reason);
            }
        }
        Ok(ids)
    }

    /// 读一次租户事实并同步运行时键，返回运行时三态与“停用是否由到期日期导致”的提示分类。
    async fn load_runtime_snapshot(
        &self,
        tenant_id: i64,
    ) -> Result<TenantRuntimeSnapshot, ServiceError> {
        let probe = self.probe_runtime_state(tenant_id).await?;
        match probe.state {
            Some(state) => Ok(TenantRuntimeSnapshot {
                state,
                expired_by_date: probe.expired_by_date,
            }),
            None => Err(ServiceError::forbidden(&crate::tr!(
                "error.tenant.disabled"
            ))),
        }
    }

    /// b657：唯一租户事实探测（保留 `missing` 与 `disabled` 区分；同步运行时键行为不变）。
    async fn probe_runtime_state(
        &self,
        tenant_id: i64,
    ) -> Result<TenantRuntimeProbe, ServiceError> {
        if tenant_id == 0 {
            return Ok(TenantRuntimeProbe {
                state: Some(TenantRuntimeState::Active),
                expired_by_date: false,
            });
        }
        let Some(tenant) = self.tenant_repo.find_active_by_id(tenant_id).await? else {
            return Ok(TenantRuntimeProbe {
                state: None,
                expired_by_date: false,
            });
        };
        let status = tenant.status.as_deref();
        let projected = project_runtime_state(status, tenant.expire_time, now_naive());
        self.sync_runtime_keys(tenant_id, status, tenant.expire_time)
            .await;
        let state = match projected {
            TENANT_STATE_DISABLED => TenantRuntimeState::Disabled,
            TENANT_STATE_GRACE => TenantRuntimeState::Grace,
            _ => TenantRuntimeState::Active,
        };
        Ok(TenantRuntimeProbe {
            state: Some(state),
            expired_by_date: status.is_none() || status == Some(TENANT_STATUS_NORMAL),
        })
    }

    /// 登录闸门：租户行不存在/已删除/停用 → 403；到期三态 →
    /// 正常 / 宽限期只读（`TenantLoginState::Grace`）/ 超期拒绝。
    /// 同时把运行时键（state/exp）重置为最新，保证已登录会话的中间件判定与登录一致。
    ///
    /// 判定与写键**必须由同一个出口求值，且交给它的是库里的原始值**：此前这一支先自己做
    /// `status == Some("1")` 二分、再把字面 `"0"` / `"1"` 交给 `sync_runtime_keys`，于是值域外的
    /// status（脏值）在这条路上**结构上走不到 fail-closed 分支**，还会把别处刚判成停用的键
    /// 改回 Active（AGENTS 铁律「读侧与写侧必须共用同一租户谓词」的第三个断面）。
    pub async fn resolve_login_state(
        &self,
        tenant_id: i64,
    ) -> Result<TenantLoginState, ServiceError> {
        let snapshot = self.load_runtime_snapshot(tenant_id).await?;
        match snapshot.state {
            TenantRuntimeState::Disabled => {
                // 状态列本身是停用（或脏值）⇒ 报"停用"；只有状态正常而**日期超期**才报"已到期"。
                // 把未知状态说成"已到期"会让人去查一个并不存在的到期时间（前言 ⑨：错误提示
                // 不得把人支使去把事实签反）。
                if snapshot.expired_by_date {
                    Err(ServiceError::forbidden(&crate::tr!("error.tenant.expired")))
                } else {
                    Err(ServiceError::forbidden(&crate::tr!(
                        "error.tenant.disabled"
                    )))
                }
            }
            TenantRuntimeState::Grace => Ok(TenantLoginState::Grace),
            TenantRuntimeState::Active => Ok(TenantLoginState::Active),
        }
    }

    /// 写入租户运行时键（鉴权中间件逐请求读取）：
    /// - `tenant:state:{tid}`：'0' 正常 / '1' 宽限只读 / '2' 停用；
    /// - `tenant:exp:{tid}`：到期 UTC 时间戳（0 = 永不过期）。
    async fn sync_runtime_keys(
        &self,
        tenant_id: i64,
        status: Option<&str>,
        expire_time: Option<NaiveDateTime>,
    ) {
        if tenant_id == 0 {
            return;
        }
        let state = project_runtime_state(status, expire_time, now_naive());
        let expire_epoch = expire_time.map(|dt| dt.and_utc().timestamp()).unwrap_or(0);
        self.sync_runtime_keys_values(tenant_id, state, expire_epoch)
            .await;
    }

    /// 落两个投影键（值已求好）。写失败只 warn：DB 仍是事实源，登录闸门每次查库。
    async fn sync_runtime_keys_values(&self, tenant_id: i64, state: &str, expire_epoch: i64) {
        // b348：非 Active 态键持久化（见 TENANT_NONACTIVE_KEY_TTL_SECS 立案），Active 态保持 TTL
        let ttl_secs = if state == crate::common::tenant::TENANT_STATE_ACTIVE {
            std::cmp::max(TENANT_RUNTIME_KEY_TTL_SECS, 0) as u64
        } else {
            std::cmp::max(TENANT_NONACTIVE_KEY_TTL_SECS, 0) as u64
        };
        // 原实现为一条 pipe 双 SETEX（tenant:state / tenant:exp）→ 拆为两次 SharedStore 写入，
        // 值与 TTL 逐字节等价：state 取 TENANT_STATE_* 常量（'0' 正常 / '1' 宽限 / '2' 停用）；
        // expire 为 NULL → 写 "0"（永不过期），非 NULL → UTC 秒时间戳
        // 类型注解：async block 内 `?` 产出 StoreError，编译器无法推断 Ok(()) 的整体类型（E0282）
        let result: Result<(), crate::shared_store::StoreError> = async {
            self.store
                .set_ex(&tenant_state_key(tenant_id), state, ttl_secs)
                .await?;
            self.store
                .set_ex(
                    &tenant_expire_key(tenant_id),
                    &expire_epoch.to_string(),
                    ttl_secs,
                )
                .await?;
            Ok(())
        }
        .await;
        if let Err(e) = result {
            // 键写入失败不阻断业务（DB 仍为事实源，登录闸门每次查库；此处仅影响已登录会话的即时性）
            tracing::warn!(tenant_id, error = %e, "租户运行时键写入失败（Redis 异常）");
        }
    }

    /// 由三列求 `(tenant_id, tenant:state 取值, tenant:exp 秒)`；`Err(缺口)` ⇒ 这行不可信，
    /// **一个键都不写**（保持"键缺失 ⇒ 中间件查库求值"的既有语义，绝不用猜测值覆盖它）。
    pub(crate) fn tenant_runtime_projection(
        tenant_id: TenantCell<i64>,
        status: TenantCell<String>,
        expire_time: TenantCell<NaiveDateTime>,
        now: NaiveDateTime,
    ) -> Result<(i64, &'static str, i64), TenantProjectionGap> {
        let tid = match tenant_id {
            TenantCell::Unreadable(_) => return Err(TenantProjectionGap::TenantIdUnreadable),
            TenantCell::Read(None) => return Err(TenantProjectionGap::TenantIdNull),
            TenantCell::Read(Some(v)) => v,
        };
        if tid == 0 {
            return Err(TenantProjectionGap::PlatformTenant);
        }
        let status = match status {
            TenantCell::Unreadable(_) => return Err(TenantProjectionGap::StatusUnreadable),
            TenantCell::Read(v) => v,
        };
        let expire = match expire_time {
            TenantCell::Unreadable(_) => return Err(TenantProjectionGap::ExpireUnreadable),
            TenantCell::Read(v) => v,
        };
        let state = project_runtime_state(status.as_deref(), expire, now);
        Ok((
            tid,
            state,
            expire.map(|dt| dt.and_utc().timestamp()).unwrap_or(0),
        ))
    }

    /// 启动期**全量重建**租户运行时投影键（R1-redis 档兜底，R8-STARTUP-REBUILD）。
    ///
    /// 背景：redis 档下 `tenant:state:{tid}` / `tenant:exp:{tid}` 投影键的既有语义是
    /// 「键缺失 = Active，事实源 = 库表」（`common/tenant.rs::eval_tenant_runtime_state`），
    /// 但 Redis 清空 / 过期驱逐 / 重启后，**已停用租户的存量令牌会在「键重建前」复活**
    /// （窗口截止于该租户下次登录闸门重写或管理员变更）。本函数在启动时从 `sys_tenant`
    /// 表全量重建投影键，**消除该窗口**（local 档直接查库求值，天然不受影响，无需调用）。
    ///
    /// 逐租户复用 `Self::sync_runtime_keys`（状态/宽限/到期映射单点），幂等可重入；
    /// 单键写入失败仅 warn 不中断（与 sync 既有口径一致），返回处理的租户数。
    pub async fn rebuild_all_runtime_keys(&self) -> u64 {
        use sea_orm::{ConnectionTrait, Statement};
        let backend = self.db().get_database_backend();
        let sql = "SELECT tenant_id, status, expire_time FROM sys_tenant WHERE tenant_id != 0";
        let rows = match self
            .db()
            .query_all_raw(Statement::from_string(backend, sql.to_string()))
            .await
        {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(error = %e, "租户运行时键重建：读取 sys_tenant 失败（下次启动重试）");
                return 0;
            }
        };
        let mut rebuilt = 0u64;
        // 分项计数：把五种缺口折叠成一个"跳过数"就等于把"读不出来"与"平台租户"
        // 说成同一件事，运维看到的还是一句没有归因的话。
        // 计数键直接取 `label()` ⇒ 标签与计数同源，枚举换序/扩员都不会把一类记到另一类头上。
        let mut gaps: std::collections::BTreeMap<&'static str, u64> =
            std::collections::BTreeMap::new();
        for row in rows {
            let tid =
                TenantCell::from_try(row.try_get::<Option<i64>>("", "tenant_id"), "tenant_id");
            let status =
                TenantCell::from_try(row.try_get::<Option<String>>("", "status"), "status");
            let expire = TenantCell::from_try(
                row.try_get::<Option<chrono::NaiveDateTime>>("", "expire_time"),
                "expire_time",
            );
            let (tid, state, expire_epoch) =
                match Self::tenant_runtime_projection(tid, status, expire, now_naive()) {
                    Ok(v) => v,
                    Err(gap) => {
                        *gaps.entry(gap.label()).or_default() += 1;
                        continue;
                    }
                };
            self.sync_runtime_keys_values(tid, state, expire_epoch)
                .await;
            rebuilt += 1;
        }
        if rebuilt > 0 {
            tracing::info!(rebuilt, "租户运行时投影键已全量重建（R1 启动兜底）");
        }
        let skipped: u64 = gaps.values().sum();
        if skipped > 0 {
            let detail = gaps
                .iter()
                .map(|(label, count)| format!("{label}={count}"))
                .collect::<Vec<_>>()
                .join(" ");
            tracing::warn!(
                skipped,
                detail = %detail,
                "租户运行时投影键重建：这些行输入不可信 ⇒ 一个键都没写（保持『键缺失即查库求值』，由登录闸门兜底）"
            );
        }
        rebuilt
    }

    /// 吊销某租户全部在线会话（停用/删除/到期链路）：
    /// 扫描 `online:*` → 解析 `OnlineSession.tenant_id`（旧会话无该字段时按 user_id 回查
    /// `sys_user.tenant_id`）→ 原子 Lua「黑名单 + 清 online + 清 SSO AT 绑定」。
    /// 返回被吊销的会话数；Redis 异常返回 0（运行时键仍会拦截后续请求，不静默放行）。
    ///
    /// 旧会话（JSON 无 `tenant_id`）的归属回查**失败**时：这些条一律**不吊销**并计入
    /// `unproven_*` WARN（见 ⑥ 的去向理由）——宁可这次没踢全，也不在一次数据库抖动里
    /// 去踢归属从未被证明的、可能属于**别的租户**的会话。
    ///
    /// P0-1-a：同口径追加吊销该租户全部 SSO refresh_token（`sso:rt:*`）——停用后存量 RT
    /// 若不清理，可在 token_refresh 处续期身份（RT 绑定为权威结构 `RefreshBinding`）。
    /// P0-1-b（F-7）：即时吊销该租户全部 PAT（`sys_pat.status` '0'→'1'）。
    /// 以上两步为 best-effort：Redis/DB 异常一律 warn，不 panic、不阻断其它吊销。
    ///
    /// b156：两条扫描（`online:*` / `sso:rt:*`）的**绑定解码结局**一律走
    /// [`crate::common::token_binding`]——"键不在了 / 不是本租户 / 是本租户 /
    /// 解不开 / 读失败"五档各有一个数，其中"解不开"必须显形：改造前它和"不是本租户"
    /// 共用一个静默的 `continue`，运维侧的症状是"这个租户本来就没人在线"，而事实是
    /// 有一批归属不明的存量凭证根本没被处置。判不了时**不删也不报错**的理由与该模块文档。
    pub async fn revoke_tenant_sessions(&self, tenant_id: i64) -> u64 {
        if tenant_id == 0 {
            return 0;
        }
        // ① 在线会话扫描：失败仅告警（不得阻断后续 PAT=DB 与 RT 吊销；空结果亦不早退）
        // 第九批：改用 **不截断** 扫描 —— 原 `scan_keys(.., 5000)` 会在超限时静默截断，
        // 导致部分在线会话**未被踢线**（安全吊销必须完整）。
        // SharedStore 迁移：`scan(pattern, None)` 即全量版（扫到尾），与原 `scan_keys_all` 等价。
        let keys = match self.store.scan("online:*", None).await {
            Ok(k) => k,
            Err(e) => {
                token_binding::record_batch_read_failure(Site::TenantKickOnline);
                tracing::warn!(tenant_id, error = %e, "租户踢线：SCAN online:* 失败");
                Vec::new()
            }
        };
        let values: Vec<Option<String>> = if keys.is_empty() {
            Vec::new()
        } else {
            match self.store.get_many(&keys).await {
                Ok(v) => v,
                Err(e) => {
                    token_binding::record_batch_read_failure(Site::TenantKickOnline);
                    tracing::warn!(tenant_id, error = %e, "租户踢线：MGET online 失败");
                    Vec::new()
                }
            }
        };
        // 解析会话；旧会话（无 tenant_id）先收集 user_id 以便批量回查
        //
        // b156：改造前这一段是 `let Some(json) = value else { continue }` +
        // `let Ok(session) = serde_json::from_str(..) else { continue }` —— 两条"读不到/
        // 解不开"和"这一项本来就不存在"共用同一个静默 `continue`，于是**坏掉的在线会话既不
        // 计数也不留痕**：运维看到的表现是"这个租户本来就没人在线"（AGENTS 69(a) 的同一族，
        // 在踢线面上的断面）。现在解码层的三支结局各有一个数，批次层的读失败另记一档
        // （`common::token_binding`）—— 两支的严重度相反：前者是"这一条判不了归属"，
        // 后者是"这一段无从枚举"，合成一个数就说不清该查键的编码还是查存储。
        let mut sessions = Vec::new();
        let mut legacy_user_ids = Vec::new();
        let mut online_unreadable = 0usize;
        for (key, value) in keys.iter().zip(values.iter()) {
            match token_binding::decode_binding::<crate::utils::crypto::OnlineSession>(
                value.clone(),
            ) {
                // SCAN 与 MGET 之间键自己过期：无事可做，**不是**漏踢（记一笔就够）
                token_binding::BindingRead::Absent => {
                    token_binding::record(Site::TenantKickOnline, Verdict::Absent);
                }
                token_binding::BindingRead::Unreadable => {
                    token_binding::record(Site::TenantKickOnline, Verdict::Unreadable);
                    online_unreadable += 1;
                }
                token_binding::BindingRead::Binding(session) => {
                    let token_hash = key.strip_prefix("online:").unwrap_or(key).to_string();
                    if session.tenant_id == 0 && tenant_id != 0 {
                        legacy_user_ids.push(session.user_id);
                    }
                    sessions.push((token_hash, session));
                }
            }
        }
        // ② SSO 刷新令牌（sso:rt:*）：以权威结构 RefreshBinding 解析
        //   - tid == tenant_id → 直接命中；
        //   - tid == 0（旧绑定）→ 同 online 口径按 user_id 回查归属后判定
        //
        // 第九批：改用 **不截断** 扫描。原 `scan_keys(.., 5000)` 超限即静默截断 ⇒
        // 租户 RT 超过 5000 条时**漏清剩余 RT**，停用后仍可用其续期身份（P0-1 的目标口子）。
        // 关于 D6「索引化」的偏离登记：本处**不引入** `tenant:sso_rt:{tid}` 索引 ——
        // 变更前签发的 RT 不在索引内，吊销仍须保留本扫描兜底（RT TTL 窗口内），
        // 故索引只增"签发/吊销/轮换三处写入点 + TTL 索引键"的一致性负担而无净收益；
        // 正确性由「不截断扫描 + 权威结构按 tid 过滤」保证（详见台账 §5.1-D6 状态行）。
        let rt_keys = match self.store.scan("sso:rt:*", None).await {
            Ok(k) => k,
            Err(e) => {
                token_binding::record_batch_read_failure(Site::TenantKickRt);
                tracing::warn!(tenant_id, error = %e, "租户踢线：SCAN sso:rt:* 失败");
                Vec::new()
            }
        };
        let rt_values: Vec<Option<String>> = if rt_keys.is_empty() {
            Vec::new()
        } else {
            match self.store.get_many(&rt_keys).await {
                Ok(v) => v,
                Err(e) => {
                    token_binding::record_batch_read_failure(Site::TenantKickRt);
                    tracing::warn!(tenant_id, error = %e, "租户踢线：MGET sso:rt 失败");
                    Vec::new()
                }
            }
        };
        let mut rt_entries = Vec::new();
        let mut rt_unreadable = 0usize;
        for (key, value) in rt_keys.iter().zip(rt_values.iter()) {
            match token_binding::decode_binding::<RefreshBinding>(value.clone()) {
                token_binding::BindingRead::Absent => {
                    token_binding::record(Site::TenantKickRt, Verdict::Absent);
                }
                token_binding::BindingRead::Unreadable => {
                    token_binding::record(Site::TenantKickRt, Verdict::Unreadable);
                    rt_unreadable += 1;
                }
                token_binding::BindingRead::Binding(binding) => {
                    let rt_hash = key.strip_prefix("sso:rt:").unwrap_or(key).to_string();
                    if binding.tid == 0 {
                        legacy_user_ids.push(binding.user_id);
                    }
                    rt_entries.push((rt_hash, binding));
                }
            }
        }
        // ②b（b282 T1）扫描该租户全部 SSO access_token 绑定，收集待判定的条目。
        // 为什么不能只靠 ① 的 online 扫描：AT 签发确实写 `online:{hash}`（source=sso、
        // TTL 与 AT 相同），但三支明确不撤——online 写入失败跳过、归属回查失败 Unproven、
        // 绑定解不开；而 `/sso/userinfo` 是公开端点，只验绑定 + client.enabled，不查
        // tenant_state ⇒ 这三支里的 AT 在 TTL 内仍可取身份声明。`sso:user_at:*` 索引
        // 同样不可靠（b281 的并发丢成员），故按绑定归属全量扫描。
        // 扫描必须在 ③ 的归属回查**之前**：旧绑定 tid=0 的 user_id 要并进同一次回查，
        // 不能等回查做完再补（那会让这一批全部落成 Unproven 而"不踢"）。
        let at_keys = match self.store.scan("sso:at:*", None).await {
            Ok(k) => k,
            Err(e) => {
                token_binding::record_batch_read_failure(Site::TenantKickAt);
                tracing::warn!(tenant_id, error = %e, "租户踢线：SCAN sso:at:* 失败");
                Vec::new()
            }
        };
        let at_values: Vec<Option<String>> = if at_keys.is_empty() {
            Vec::new()
        } else {
            match self.store.get_many(&at_keys).await {
                Ok(v) => v,
                Err(e) => {
                    token_binding::record_batch_read_failure(Site::TenantKickAt);
                    tracing::warn!(tenant_id, error = %e, "租户踢线：MGET sso:at 失败");
                    Vec::new()
                }
            }
        };
        let mut at_entries = Vec::new();
        let mut at_unreadable = 0usize;
        for (key, value) in at_keys.iter().zip(at_values.iter()) {
            match token_binding::decode_binding::<crate::service::sso_service::AccessBinding>(
                value.clone(),
            ) {
                token_binding::BindingRead::Absent => {
                    token_binding::record(Site::TenantKickAt, Verdict::Absent);
                }
                token_binding::BindingRead::Unreadable => {
                    token_binding::record(Site::TenantKickAt, Verdict::Unreadable);
                    at_unreadable += 1;
                }
                token_binding::BindingRead::Binding(binding) => {
                    let at_hash = key.strip_prefix("sso:at:").unwrap_or(key).to_string();
                    if binding.tid == 0 {
                        legacy_user_ids.push(binding.user_id);
                    }
                    at_entries.push((at_hash, binding));
                }
            }
        }

        // ③ 一次批量回查同时覆盖 online、RT 与 AT 的 legacy user_id 集合
        //
        // b152：改造前这里是本文件手搓的一次 `SysUser::find().select_only()…into_tuple()`
        // 再 `.all(db).await.unwrap_or_default()` —— 两个问题叠在一处：
        //   · **查询失败被折成空表** ⇒ 下面每条旧会话都算成 `tenant_id = 0` ⇒ 不等于本租户
        //     ⇒ **一条都没踢**，而函数照常返回一个数（漏吊销既不进返回值也不进日志）；
        //     这是 AGENTS 69(a)「读不出来 ≠ 没有这件事」在吊销面上的第六个断面。
        //   · 手搓的那一份是 `sys_user` 归属回查的**第二份实现**（单一事实源在
        //     `SysUserRepository`），而形状锁（`common::session_owner` 的两条腿）按方法名
        //     取锚点 ⇒ 这一处**结构上不在任何判据的视野里**，所以它静默了三批。
        // 现在走仓储、并把结局装进 `LegacyOwnerLookup`：`Err` 与「查到了但没有这个用户」
        // 从此是两个值（后者仍按既有口径视为平台会话 = 现状）。
        // 取 `tenant_ids_by_user_ids`（**不过滤软删**）而不是 `find_tenant_ids_by_user_ids`：
        // 吊销的语义是"这个人的存量凭证必须失效"，软删用户的在线会话尤其该踢；
        // 换成带 `del_flag='0'` 的那一份会让软删行的旧会话永久踢不掉（方向必须相反的场景）。
        legacy_user_ids.sort_unstable();
        legacy_user_ids.dedup();
        let legacy_owner = LegacyOwnerLookup::from_outcome(
            &legacy_user_ids,
            self.user_repo
                .tenant_ids_by_user_ids(&legacy_user_ids)
                .await
                .map(|rows| rows.into_iter().collect())
                .map_err(|e| e.to_string()),
        );
        // 归属**证明不了**的条数（回查失败时全部旧会话都落在这一档）
        let mut unproven_sessions = 0usize;
        let mut unproven_rts = 0usize;
        let now_secs = chrono::Utc::now().timestamp();
        let mut revoked = 0u64;
        // 失败条数 + 一个原因样张。改造前这里是**逐条** `warn!(token_hash = %token_hash, …)`：
        // 令牌哈希不可逆，但它是**稳定的**会话标识（同一会话在任何一条日志里都是同一串），
        // 一次存储抖动就会把整批会话标识写进日志面 —— C.9 明令不得打印的字段，也与本批
        // `common::token_binding` 那句"永不报键名 / 令牌哈希"直接矛盾。
        // 现在与 ④ 的 RT 批量 DEL 同一形状：一次动作只留一条**不含标识符**的 WARN，
        // 数量与原因同源（"哪一条"对处置无增量：要么已被运行时键拦下，要么整批重试）。
        let mut revoke_failed = 0usize;
        let mut revoke_failure_sample: Option<String> = None;
        for (token_hash, session) in sessions {
            match kick_decision(&legacy_owner, session.tenant_id, session.user_id, tenant_id) {
                Kick::Revoke => token_binding::record(Site::TenantKickOnline, Verdict::Target),
                // `NotMine` **必须 continue**：归属已证明不属于本租户的会话，一次吊销都是
                // 对他租的不可逆动作（AGENTS 铁律「多租户」）。记一笔 NotTarget 只是观测，
                // 观测不得替控制流做决定——少了 continue 时计数与日志看着全对，行为已越界。
                Kick::NotMine => {
                    token_binding::record(Site::TenantKickOnline, Verdict::NotTarget);
                    continue;
                }
                // `Unproven` **刻意不记**：那是"归属回查"这一轴的缺口，已由 ⑥ 的
                // `unproven_sessions` WARN 带原因留痕；在这里再记一笔会把同一个缺口数两遍
                // （计数与日志必须同源，不能各自另立一份口径）。
                Kick::Unproven => {
                    unproven_sessions += 1;
                    continue;
                }
            }
            let ttl = if session.exp > 0 {
                std::cmp::max(session.exp.saturating_sub(now_secs), 1)
            } else {
                FALLBACK_BLACKLIST_TTL_SECS
            };
            // SharedStore 迁移：原逐 token 三键 Lua（blacklist SETEX + online DEL + sso:at DEL，
            // 原 REVOKE_SESSION_SCRIPT）→ `revoke_session`，三键同生共死的原子语义封进实现
            match self.store.revoke_session(&token_hash, ttl as u64).await {
                Ok(_) => revoked += 1,
                Err(e) => {
                    revoke_failed += 1;
                    revoke_failure_sample.get_or_insert_with(|| e.to_string());
                }
            }
        }

        if revoke_failed > 0 {
            // `None` 一支结构上打不中（`revoke_failed` 与样张在同一个 `Err` 臂里成对写入），
            // 但缺原因**不得**读成"没有原因"：给一个显式哨兵，而不是把空串当兜底——
            // 空串与"存储返回了一条空错误"在日志面上逐字节同形（AGENTS 70(a)）。
            let detail = match revoke_failure_sample.as_deref() {
                Some(sample) => crate::common::redact::fold_abs_paths(sample),
                None => String::from("（未取到原因样张）"),
            };
            tracing::warn!(
                tenant_id,
                revoke_failed,
                revoked,
                detail = %detail,
                "租户踢线：这些在线会话吊销失败 ⇒ 本轮未拉黑（运行时键仍会拦后续请求；\
                 请重试踢线或检查存储连通性）"
            );
        }

        // ④（P0-1-a）吊销该租户全部 SSO refresh_token（无需维护索引键，扫描即自愈）
        //   原实现：命中集合按 `DEL_BATCH_SIZE`(500) 分批 DEL（减少不截断扫描后的往返次数）
        //   → SharedStore 迁移后一次传整批即可（`del` 实现内部自行处理分批/单语句批量删除），
        //   外层不再保留 chunks 循环。
        let mut rt_hashes: Vec<String> = Vec::new();
        for (rt_hash, binding) in rt_entries {
            match kick_decision(&legacy_owner, binding.tid, binding.user_id, tenant_id) {
                Kick::Revoke => {
                    token_binding::record(Site::TenantKickRt, Verdict::Target);
                    rt_hashes.push(rt_hash);
                }
                Kick::NotMine => token_binding::record(Site::TenantKickRt, Verdict::NotTarget),
                // 同 online 一支：`Unproven` 由 ⑥ 的 WARN 负责，不在此重复计数
                Kick::Unproven => {
                    unproven_rts += 1;
                }
            }
        }
        let rt_del_keys: Vec<String> = rt_hashes.iter().map(|h| format!("sso:rt:{h}")).collect();
        let mut rt_revoked = 0u64;
        if !rt_del_keys.is_empty() {
            match self.store.del(&rt_del_keys).await {
                Ok(n) => rt_revoked = n,
                Err(e) => {
                    tracing::warn!(tenant_id, batch = rt_del_keys.len(), error = %e, "租户踢线：批量 DEL sso:rt 失败")
                }
            }
        }
        if rt_revoked > 0 {
            tracing::info!(tenant_id, rt_revoked, "租户踢线：SSO refresh_token 已吊销");
        }

        // ④b（b282 T1）按 ③ 的同一归属判定处置 AT：命中者删绑定 + online 键。
        // 与 `revoke_all_for_user` 同生共死口径：不透明 AT 的唯一失效路径是删绑定——
        // 只删 online 不够，`/sso/userinfo` 既不查 online 也不查租户状态。
        let mut at_hashes: Vec<String> = Vec::new();
        let mut unproven_ats = 0usize;
        for (at_hash, binding) in at_entries {
            match kick_decision(&legacy_owner, binding.tid, binding.user_id, tenant_id) {
                Kick::Revoke => {
                    token_binding::record(Site::TenantKickAt, Verdict::Target);
                    at_hashes.push(at_hash);
                }
                Kick::NotMine => {
                    token_binding::record(Site::TenantKickAt, Verdict::NotTarget);
                }
                Kick::Unproven => {
                    // 与 online/RT 同口径：归属证明不了就不动（跨租户动作不可逆），
                    // 由 ⑥ 的 WARN 留痕，不能猜一个归属然后删。
                    unproven_ats += 1;
                }
            }
        }
        let mut at_del_keys: Vec<String> = Vec::new();
        for h in &at_hashes {
            at_del_keys.push(format!("sso:at:{h}"));
            at_del_keys.push(format!("online:{h}"));
        }
        let mut at_revoked = 0u64;
        if !at_del_keys.is_empty() {
            match self.store.del(&at_del_keys).await {
                // 计数取 AT 命中数而非 DEL 返回值（一次命中删两键，返回数会翻倍）。
                Ok(n) if n > 0 => at_revoked = at_hashes.len() as u64,
                Ok(_) => {}
                Err(e) => {
                    tracing::warn!(tenant_id, batch = at_hashes.len(), error = %e, "租户踢线：批量 DEL sso:at 失败")
                }
            }
        }
        if at_revoked > 0 {
            tracing::info!(tenant_id, at_revoked, "租户踢线：SSO access_token 已吊销");
        }

        // ⑤（P0-1-b / F-7）即时吊销该租户全部 PAT：status '0' → '1'
        //
        // 这里的库内写是**兜底重试**：停用/删除两条主路径（`change_status` / `remove`）
        // 已在各自事务内调用同一函数，撤权与状态变更同生共死；本函数作为可独立调用的
        // 会话清扫入口保留一次幂等重试（已有 '1' 的行 update_many 命中 0 行）。
        match revoke_tenant_pats_conn(self.db(), tenant_id).await {
            Ok(n) if n > 0 => {
                tracing::info!(tenant_id, pat_revoked = n, "租户踢线：PAT 已吊销")
            }
            Ok(_) => {}
            Err(e) => {
                tracing::warn!(tenant_id, error = %e, "租户踢线：PAT 吊销失败（DB 异常）")
            }
        }
        // ⑥ 归属证明不了的存量凭证**必须留痕**（本批缺陷的另一半：改造前它连一条日志都没有）。
        //
        // 去向取"不踢"而不是"全踢"：`Err` 时把 `tenant_id = 0` 的旧会话一律按本租户处理，
        // 会在一次数据库抖动里踢掉**别的租户**的会话（跨租户动作不可逆，AGENTS 铁律「租户隔离
        // 边界」）。而漏踢的安全兜底已经由 ① 的运行时键承担——停用/删除在各自事务内已提交，
        // 后续每个请求都会在鉴权闸门处被拒，踢线只是让它**立刻**生效。
        // 所以正确的代价是"这次没踢全 + 让人知道没踢全"，而不是"猜一个归属然后动手"。
        if let Some(reason) = legacy_owner.failed()
            && unproven_sessions + unproven_rts + unproven_ats > 0
        {
            tracing::warn!(
                tenant_id,
                unproven_sessions,
                unproven_rts,
                unproven_ats,
                detail = %crate::common::redact::fold_abs_paths(reason),
                "租户踢线：这些存量会话/刷新令牌/访问令牌的租户归属无法证明 ⇒ 本轮未吊销\
                （运行时键仍会拦后续业务请求；请重试踢线或检查数据库连通性）"
            );
        }
        // ⑦ 解不开的绑定：与"归属回查失败"是**两个相反的动作方向**，所以各留各的话。
        //
        // ⑥ 那一支需要人去"重试踢线 / 查数据库"；这一支需要人去查**那条 JSON 为什么坏了**
        // （多半是主密钥换过、或旧版本格式没跟上），把它折进同一句 WARN 就没人会去查后者。
        // 处置一律取"不删"：解不开的会话/令牌归属不明，删它等于对**别的租户**做不可逆动作
        // （AGENTS 78(a)）；而这些绑定本来就不可用（`common::token_binding` 的前提锁钉住），
        // 所以代价只是"多活一个 TTL"，而"有几条判不了"必须由计数 + 首告到达能行动的人。
        if online_unreadable > 0 {
            token_binding::warn_once(
                Site::TenantKickOnline,
                &token_binding::unresolved_detail("在线会话", online_unreadable, None),
            );
        }
        if rt_unreadable > 0 {
            token_binding::warn_once(
                Site::TenantKickRt,
                &token_binding::unresolved_detail("刷新令牌", rt_unreadable, None),
            );
        }
        if at_unreadable > 0 {
            token_binding::warn_once(
                Site::TenantKickAt,
                &token_binding::unresolved_detail("访问令牌", at_unreadable, None),
            );
        }
        // b282 T1：返回值契约保持"踢掉的在线会话数"——调用方（change_status/remove 的
        // kicked 日志）与既有测试都依赖它。AT/RT 的撤销数由独立 metrics site
        // （TenantKickAt / TenantKickRt）与各自 INFO 日志观测，不混进这个计数。
        revoked
    }

    /// 账号配额预检（口径：含停用用户、不含软删、含管理员，§27.4）：
    /// `sys_tenant.account_count <= 0` 表示不限；超额返回 400。
    ///
    /// 注意：本方法为**事务外预检**（无锁），仅用于"提前失败"体验；
    /// 真正防并发超额的是事务内的 [`Self::ensure_account_quota_txn`]，
    /// 所有插入 `sys_user` 的写路径必须调用后者。
    pub async fn check_account_quota(&self, tenant_id: i64) -> Result<(), ServiceError> {
        if tenant_id == 0 {
            return Ok(());
        }
        let Some(tenant) = self.tenant_repo.find_active_by_id(tenant_id).await? else {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.tenant.disabled"
            )));
        };
        let limit = tenant.account_count.unwrap_or(0);
        if limit <= 0 {
            return Ok(());
        }
        let current = self.count_users_for_tenant(tenant_id).await? as i64;
        if current >= limit as i64 {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.tenant.account_quota_exceeded",
                max = limit
            )));
        }
        Ok(())
    }

    /// 账号配额校验（**事务内权威版本**，§27.1 决策 10 / §27.4）：
    /// 先在写事务内对租户行取 `FOR UPDATE` 行锁（SQLite 不支持行锁，按 sea-query
    /// 语义静默忽略——SQLite 写事务本身串行，效果等价），再统计租户内用户数，
    /// 从而杜绝并发创建用户导致的超额。
    ///
    /// 返回 `DbErr::Custom` 业务标记（调用方用 [`Self::quota_violation_to_service_error`]
    /// 映射为带状态的 ServiceError，避免与真实 DB 错误混淆）：
    /// - `QUOTA_MARKER_DISABLED`：租户不存在/已删除；
    /// - `QUOTA_MARKER_PREFIX + max`：已达 `account_count` 上限。
    pub async fn ensure_account_quota_txn<C: ConnectionTrait>(
        &self,
        txn: &C,
        tenant_id: i64,
    ) -> Result<(), DbErr> {
        Self::ensure_account_quota_conn(txn, tenant_id).await
    }

    /// 账号配额校验的**无状态实现**（不依赖服务实例，供 SCIM 等仅持有连接的调用方复用，
    /// 与实例方法共用同一实现，杜绝两套口径漂移）。语义同 [`Self::ensure_account_quota_txn`]。
    pub async fn ensure_account_quota_conn<C: ConnectionTrait>(
        txn: &C,
        tenant_id: i64,
    ) -> Result<(), DbErr> {
        match Self::lock_and_available_quota_conn(txn, tenant_id).await? {
            TenantQuotaAvailability::Unavailable => {
                Err(DbErr::Custom(QUOTA_MARKER_DISABLED.to_string()))
            }
            TenantQuotaAvailability::Unlimited => Ok(()),
            TenantQuotaAvailability::Limited { remaining, limit } => {
                if remaining == 0 {
                    Err(DbErr::Custom(format!("{}{}", QUOTA_MARKER_PREFIX, limit)))
                } else {
                    Ok(())
                }
            }
        }
    }

    /// 事务内锁定租户行并返回**剩余可新增账号数**（批量导入按行截断的依据）。
    ///
    /// 与 [`Self::ensure_account_quota_txn`] 共用同一把锁与同一计数口径（含停用用户、
    /// 不含软删、含管理员）：批量场景先锁一次，再按 `remaining` 逐行放行，
    /// 避免逐行加锁且保证同事务内新插入行被后续计数可见。
    pub async fn lock_and_available_quota_txn<C: ConnectionTrait>(
        &self,
        txn: &C,
        tenant_id: i64,
    ) -> Result<TenantQuotaAvailability, DbErr> {
        Self::lock_and_available_quota_conn(txn, tenant_id).await
    }

    /// [`Self::lock_and_available_quota_txn`] 的无状态实现（供仅有连接的调用方复用）
    pub async fn lock_and_available_quota_conn<C: ConnectionTrait>(
        txn: &C,
        tenant_id: i64,
    ) -> Result<TenantQuotaAvailability, DbErr> {
        // 平台租户（0）不落 sys_tenant 行，无配额语义
        if tenant_id == 0 {
            return Ok(TenantQuotaAvailability::Unlimited);
        }
        let tenant = SysTenant::find()
            .filter(TenantColumn::TenantId.eq(tenant_id))
            .filter(TenantColumn::DelFlag.eq("0"))
            .lock_exclusive()
            .one(txn)
            .await?;
        let Some(tenant) = tenant else {
            return Ok(TenantQuotaAvailability::Unavailable);
        };
        let limit = tenant.account_count.unwrap_or(0);
        if limit <= 0 {
            return Ok(TenantQuotaAvailability::Unlimited);
        }
        let current = SysUser::find()
            .filter(UserColumn::TenantId.eq(tenant_id))
            // b326 末轮：配额可用性必须计入 NULL del_flag 存活用户
            .filter(crate::common::alive::user_alive_condition())
            .count(txn)
            .await?;
        Ok(TenantQuotaAvailability::Limited {
            limit: limit as u64,
            remaining: (limit as u64).saturating_sub(current),
        })
    }

    /// 把 [`Self::ensure_account_quota_txn`] 抛出的业务标记映射为 ServiceError；
    /// 非业务标记（真实 DB 错误）返回 `None`，由调用方走通用错误转换。
    pub fn quota_violation_to_service_error(err: &DbErr) -> Option<ServiceError> {
        let DbErr::Custom(msg) = err else {
            return None;
        };
        if msg == QUOTA_MARKER_DISABLED {
            return Some(ServiceError::forbidden(&crate::tr!(
                "error.tenant.disabled"
            )));
        }
        if let Some(max) = msg.strip_prefix(QUOTA_MARKER_PREFIX) {
            return Some(ServiceError::bad_request(&crate::tr!(
                "error.tenant.account_quota_exceeded",
                max = max
            )));
        }
        None
    }

    /// 租户套餐白名单（`None` = 不限制）。菜单三层模型的 L2（§27.6），
    /// 供角色授权校验 / 菜单树求交 / L3 引用过滤复用。
    pub async fn package_menu_whitelist(
        &self,
        tenant_id: i64,
    ) -> Result<Option<HashSet<i64>>, ServiceError> {
        Ok(package_menu_whitelist_conn(self.db(), tenant_id).await?)
    }

    /// 校验菜单集合是否 ⊆ 套餐白名单（角色授权前置校验，§27.6 生效点①）
    pub async fn ensure_menus_in_package(
        &self,
        tenant_id: i64,
        menu_ids: &[i64],
    ) -> Result<(), ServiceError> {
        // 原则 B 前置门禁：平台专属能力（域名管理/代码生成/缓存监控）不进租户可授集合。
        // 必须置于套餐白名单早退（None=不限制）之前，避免"无套餐 ⇒ 全放开"绕过。
        if tenant_id != 0 {
            self.ensure_menus_not_platform_only(menu_ids).await?;
        }
        let Some(whitelist) = self.package_menu_whitelist(tenant_id).await? else {
            return Ok(());
        };
        if let Some(outside) = menu_ids.iter().find(|id| !whitelist.contains(id)) {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.tenant.menu_outside_package",
                menu_id = outside
            )));
        }
        Ok(())
    }

    /// 原则 B 门禁：菜单集合不得包含平台专属能力（域名管理/代码生成/缓存监控）——
    /// 租户角色授权（`add_role`/`edit_role`）的唯一入口校验，防止绕过菜单授予面
    /// 直接构造请求把平台能力授给租户管理员。
    async fn ensure_menus_not_platform_only(&self, menu_ids: &[i64]) -> Result<(), ServiceError> {
        if menu_ids.is_empty() {
            return Ok(());
        }
        let rows = SysMenu::find()
            .select_only()
            .column(MenuColumn::MenuId)
            .column(MenuColumn::Perms)
            .filter(MenuColumn::MenuId.is_in(menu_ids.to_vec()))
            .into_tuple::<(i64, Option<String>)>()
            .all(self.db())
            .await?;
        if let Some((menu_id, _)) = rows.into_iter().find(|(_, perms)| {
            perms
                .as_deref()
                .is_some_and(crate::common::tenant::is_platform_only_perm)
        }) {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.tenant.menu_platform_only",
                menu_id = menu_id
            )));
        }
        Ok(())
    }

    /// 租户 ID → 租户名（在线用户分层视图 / 审计展示；缺失/已删除 ID 不返回）
    pub async fn tenant_name_map(
        &self,
        tenant_ids: &[i64],
    ) -> Result<HashMap<i64, String>, ServiceError> {
        let rows = self.tenant_repo.find_name_map(tenant_ids).await?;
        Ok(rows.into_iter().collect())
    }

    // ---------- 域名链路：tenant_code → tid 解析（中间件复用） ----------

    /// tenant_code → tid（host 头 `X-Tenant-Code` 解析；cache-aside `tenant:code:{code}` TTL 300s）
    ///
    /// 仅返回**未删除**租户；**不按 status 过滤**——停用租户仍需保留 host 租户上下文，
    /// 由登录闸门（`resolve_login_state`）给出明确停用提示（fail-safe，避免静默降级为平台上下文）。
    /// Redis 异常降级为回源 DB，不阻断请求。
    pub async fn resolve_tenant_id_by_code(
        &self,
        tenant_code: &str,
    ) -> Result<Option<i64>, ServiceError> {
        let code = tenant_code.trim();
        if code.is_empty() {
            return Ok(None);
        }
        let key = code_cache_key(code);
        if let Some(raw) = self.redis_get(&key).await
            && let Ok(tid) = raw.parse::<i64>()
        {
            return Ok(Some(tid));
        }
        match self.tenant_repo.find_active_by_code(code).await? {
            Some(m) => {
                self.redis_setex(&key, CODE_CACHE_TTL_SECS, &m.tenant_id.to_string())
                    .await;
                Ok(Some(m.tenant_id))
            }
            None => Ok(None),
        }
    }

    /// 失效 tenant_code 缓存（remove/restore 改码后调用；旧码/新码均需失效）
    pub async fn invalidate_code_cache(&self, tenant_code: &str) {
        let code = tenant_code.trim();
        if code.is_empty() {
            return;
        }
        self.redis_del(&code_cache_key(code)).await;
    }

    // SharedStore 迁移：以下三个助手保留原函数名与调用点（`redis_get`/`redis_setex`/`redis_del`），
    // 内部由裸 Redis 命令（GET/SETEX/DEL + cmd_timeout 包裹）改为 store 薄封装——
    // 超时保护与异常降级语义由 SharedStore 实现内部承载，调用方口径不变（best-effort）。
    async fn redis_get(&self, key: &str) -> Option<String> {
        match self.store.get(key).await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(key, error = %e, "租户 code 缓存读取失败（降级回源 DB）");
                None
            }
        }
    }

    async fn redis_setex(&self, key: &str, ttl: i64, value: &str) {
        // 写失败不阻断主流程（cache-aside 回填，下次请求自然回源 DB），但**必须留痕**：
        // 改造前这里是 `let _ =`，存储故障时全站每次租户解析都回源而没有任何信号
        // （b143：与同文件 redis_del / b90 LocalStore 过期键删除同一族）。
        if let Err(e) = self
            .store
            .set_ex(key, value, std::cmp::max(ttl, 0) as u64)
            .await
        {
            tracing::warn!(key, error = %e, "租户 code 缓存回填失败（下次请求将回源 DB，不影响正确性）");
        }
    }

    async fn redis_del(&self, key: &str) {
        // 缓存失效 best-effort：失败不阻断主流程，但必须可观测（残留脏读直至 TTL 过期）
        if let Err(e) = self.store.del(&[key.to_string()]).await {
            tracing::warn!(cache_key = %key, error = %e, "租户缓存失效失败，可能产生脏读直至 TTL 过期")
        }
    }

    // ---------- 内部工具 ----------

    fn db(&self) -> &DatabaseConnection {
        &self.db
    }

    /// 载入在册租户（不存在/已删除 → 404）
    async fn load_tenant(&self, tenant_id: i64) -> Result<SysTenantModel, ServiceError> {
        self.tenant_repo
            .find_active_by_id(tenant_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.tenant.not_found")))
    }

    /// 租户内用户计数（含停用、不含软删）
    async fn count_users_for_tenant(&self, tenant_id: i64) -> Result<u64, ServiceError> {
        let count = SysUser::find()
            .filter(UserColumn::TenantId.eq(tenant_id))
            // b326 末轮：租户用户计数必须计入 NULL del_flag 存活用户
            .filter(crate::common::alive::user_alive_condition())
            .count(self.db())
            .await?;
        Ok(count)
    }
}

/// 一条存量凭证在"整租户清扫"里的三种去向。
///
/// 为什么不能只判"踢 / 不踢"：改造前 `NotMine` 与 `Unproven` 是同一条 `continue`
/// ——一次数据库抖动让每条旧会话都算成 `tenant_id = 0`，于是"确实不是这个租户的"
/// 与"根本没证明是谁的"在返回值、日志和界面上逐字节同形（AGENTS 69(a) 族）。
/// 把第三档做成一个**值**，才可能对它计数、留痕，也才有判据可钉。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kick {
    /// 归属已证明且等于本租户 ⇒ 吊销
    Revoke,
    /// 归属已证明属于他租户，或用户行确实不存在（孤儿按平台会话 = 现状）⇒ 不动
    NotMine,
    /// 归属**无法证明**（回查失败）⇒ 不动，但必须计数并 WARN
    Unproven,
}

/// 单条存量凭证的踢线判定（纯函数：三档各有自己的用例，也各有自己的盘上变异）。
///
/// `item_tid` 是凭证自己携带的 `tenant_id`（online 的 `tenant_id` / RT 的 `tid`），
/// `0` = 旧结构无该字段，归属只能由 `lookup` 回查证明。
///
/// 一条**承重**的不变式：`item_tid != 0` 时判定完全不看 `lookup`——否则一次数据库抖动
/// 会把 v2.13+ 的新会话一起拖成 `Unproven`，那是把故障放大成"整轮吊销全都不做"。
/// 这条由 [`LegacyOwnerLookup::owner_of`] 单点保证，本函数只补"等不等于本租户"这一维。
fn kick_decision(lookup: &LegacyOwnerLookup, item_tid: i64, user_id: i64, tenant_id: i64) -> Kick {
    match lookup.owner_of(item_tid, &user_id) {
        OwnerVerdict::Known(tid) if tid == tenant_id => Kick::Revoke,
        OwnerVerdict::Known(_) | OwnerVerdict::Orphan => Kick::NotMine,
        OwnerVerdict::Unknown => Kick::Unproven,
    }
}

/// 租户短码格式校验：2-32 位小写字母/数字/下划线/连字符，且以字母或数字开头
fn validate_tenant_code(code: &str) -> Result<(), ServiceError> {
    let ok_len = (2..=32).contains(&code.len());
    let first_ok = code
        .chars()
        .next()
        .map(|c| c.is_ascii_alphanumeric())
        .unwrap_or(false);
    let chars_ok = code
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-');
    if ok_len && first_ok && chars_ok {
        Ok(())
    } else {
        Err(ServiceError::bad_request(&crate::tr!(
            "error.tenant.code_invalid"
        )))
    }
}

/// 解析套餐菜单白名单（逗号分隔；空 / NULL = 不限制 → None）
///
/// `pub(crate)`：`initialize::ensure_tenant_self_service_perm_backfill` 回填时复用，
/// 保证"套餐白名单语义"单一事实源（避免两处解析口径漂移）。
pub(crate) fn parse_menu_ids(raw: &Option<String>) -> Option<Vec<i64>> {
    let s = raw.as_deref()?.trim();
    if s.is_empty() {
        return None;
    }
    let ids: Vec<i64> = s
        .split(',')
        .filter_map(|t| t.trim().parse::<i64>().ok())
        .collect();
    if ids.is_empty() { None } else { Some(ids) }
}

/// 唯一键让位：`{code}{suffix}{id}`，并截断到列上限 64（保留后缀与 id 的可读性）
fn truncate_code_with_suffix(code: &str, suffix: &str, id: i64) -> String {
    let tail = format!("{suffix}{id}");
    let max_base = 64usize.saturating_sub(tail.len());
    let base: String = code.chars().take(max_base).collect();
    format!("{base}{tail}")
}

/// 恢复 tenant_code：剥掉让位后缀。
///
/// 现行格式与全仓一致 = `common::soft_delete_key::freed_key` 的 `{原名}_deleted_{id}`；
/// `_del_{id}`（b128 之前 `remove` 写入）与 `_r_{id}`（恢复时二次冲突让位）是存量/另一语义，
/// 一并兼容——只认**本租户自己的 id**，防止把 `acme_deleted_42` 误剥成 `acme`。
fn restore_tenant_code(code: &str, tenant_id: i64) -> String {
    if let Some(original) = crate::common::soft_delete_key::original_key(code, tenant_id) {
        return original.to_string();
    }
    for suffix in ["_del_", "_r_"] {
        let tail = format!("{suffix}{tenant_id}");
        if let Some(stripped) = code.strip_suffix(&tail) {
            return stripped.to_string();
        }
    }
    code.to_string()
}

/// 生成租户管理员初始密码（12 位、四类字符，满足强度要求；仅返回一次明文）
fn generate_init_password() -> String {
    const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
    const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
    const DIGIT: &[u8] = b"23456789";
    const SYM: &[u8] = b"!@#$%^&*";
    let uuid = uuid::Uuid::new_v4();
    let bytes = uuid.as_bytes();
    let mut out = String::with_capacity(12);
    for i in 0..3 {
        out.push(UPPER[bytes[i] as usize % UPPER.len()] as char);
        out.push(LOWER[bytes[3 + i] as usize % LOWER.len()] as char);
        out.push(DIGIT[bytes[6 + i] as usize % DIGIT.len()] as char);
        out.push(SYM[bytes[9 + i] as usize % SYM.len()] as char);
    }
    out
}

/// b578：租户在册行快照 CAS —— 仅当 `del_flag='0'` 且 `update_time` 与读取时一致才落笔。
///
/// 用条件 UPDATE（显式列 + 影响行数）取代"读旧快照 → `update_conn` 整行覆盖"：
/// 并发编辑/启停/删除任一先提交都会推进 `update_time`（或改 `del_flag`），陈旧请求
/// 落败后由调用方重读区分 409 冲突 / 404 已删，避免静默覆盖或改写已删行。
async fn update_tenant_if_snapshot_unchanged(
    conn: &impl ConnectionTrait,
    tenant_id: i64,
    snapshot_update_time: Option<NaiveDateTime>,
    am: TenantActiveModel,
) -> Result<u64, DbErr> {
    let mut query = SysTenant::update_many()
        .set(am)
        .filter(TenantColumn::TenantId.eq(tenant_id))
        .filter(TenantColumn::DelFlag.eq("0"));
    query = match snapshot_update_time {
        Some(t) => query.filter(TenantColumn::UpdateTime.eq(t)),
        None => query.filter(TenantColumn::UpdateTime.is_null()),
    };
    Ok(query.exec(conn).await?.rows_affected)
}

/// b578：回收站租户行快照 CAS —— 仅命中原 `del_flag='2'` 且 `update_time` 未变的行。
///
/// 防止并发恢复/改写把陈旧快照覆盖到刚被其他请求恢复或修改的行；影响行数仍由调用方裁决。
async fn update_tenant_deleted_if_snapshot_unchanged(
    conn: &impl ConnectionTrait,
    tenant_id: i64,
    snapshot_update_time: Option<NaiveDateTime>,
    am: TenantActiveModel,
) -> Result<u64, DbErr> {
    let mut query = SysTenant::update_many()
        .set(am)
        .filter(TenantColumn::TenantId.eq(tenant_id))
        .filter(TenantColumn::DelFlag.eq("2"));
    query = match snapshot_update_time {
        Some(t) => query.filter(TenantColumn::UpdateTime.eq(t)),
        None => query.filter(TenantColumn::UpdateTime.is_null()),
    };
    Ok(query.exec(conn).await?.rows_affected)
}

/// b582：租户套餐能力位写快照 CAS —— 仅命中存活（`del_flag` NULL/'0'）且
/// `update_time` 与预读快照一致的套餐行。
///
/// 防止并发配置覆盖（后写者用陈旧整行快照覆盖先写者）与已软删套餐被写回复活；
/// 影响行数由调用方裁决 409 冲突 / 404 不存在。
async fn update_package_if_snapshot_unchanged(
    conn: &impl ConnectionTrait,
    package_id: i64,
    snapshot_update_time: Option<NaiveDateTime>,
    am: PkgActiveModel,
) -> Result<u64, DbErr> {
    let mut query = SysTenantPackage::update_many()
        .set(am)
        .filter(PkgColumn::PackageId.eq(package_id))
        .filter(crate::common::alive::del_flag_alive_condition(
            PkgColumn::DelFlag,
        ));
    query = match snapshot_update_time {
        Some(t) => query.filter(PkgColumn::UpdateTime.eq(t)),
        None => query.filter(PkgColumn::UpdateTime.is_null()),
    };
    Ok(query.exec(conn).await?.rows_affected)
}

/// b578：租户根部门同步快照 CAS —— 仅命中存活（`del_flag` NULL/'0'）且 `update_time`
/// 与预读快照一致的部门行，防编辑租户时用陈旧快照覆盖并发部门修改或改写已删行。
async fn update_dept_if_snapshot_unchanged(
    conn: &impl ConnectionTrait,
    dept_id: i64,
    snapshot_update_time: Option<NaiveDateTime>,
    am: sys_dept::ActiveModel,
) -> Result<u64, DbErr> {
    let mut query = SysDept::update_many()
        .set(am)
        .filter(DeptColumn::DeptId.eq(dept_id))
        .filter(crate::common::alive::del_flag_alive_condition(
            DeptColumn::DelFlag,
        ));
    query = match snapshot_update_time {
        Some(t) => query.filter(DeptColumn::UpdateTime.eq(t)),
        None => query.filter(DeptColumn::UpdateTime.is_null()),
    };
    Ok(query.exec(conn).await?.rows_affected)
}

/// 即时吊销某租户全部 PAT（`status '0' → '1'`）——**唯一实现**。
///
/// 停用/删除两条主路径在**各自事务内**调用（撤权与状态变更同生共死）；`revoke_tenant_sessions`
/// 作为可独立调用的会话清扫入口再调用一次（幂等：已吊销行不再命中）。凭据撤不掉意味着
/// 租户被重新启用后旧 PAT 复活，故主路径不得把失败降级成 warn 后照常返回成功。
pub(crate) async fn revoke_tenant_pats_conn(
    conn: &impl ConnectionTrait,
    tenant_id: i64,
) -> Result<u64, DbErr> {
    let res = SysPat::update_many()
        .col_expr(PatColumn::Status, Expr::value("1"))
        .filter(PatColumn::TenantId.eq(tenant_id))
        .filter(PatColumn::Status.eq("0"))
        .exec(conn)
        .await?;
    Ok(res.rows_affected)
}

/// **套餐授权收敛核心**（自由函数，单一事实源；方案 §5.17）。
///
/// 删除该租户所有角色中「不在套餐白名单内」或「已不可授予」的菜单授权，返回删除行数。
/// 两个收敛面（白名单改小 / 能力位关闭）语义见 `capability_features` 集成用例。
///
/// 三个调用方（**全部在写事务内**，收敛失败必须让套餐变更整体回滚）：
/// - `SysTenantService::edit`（改小套餐）；
/// - `SysTenantService::set_package_features`（能力位关闭）；
/// - `initialize::converge_tenant_grants_on_startup`（启动期兜底：平台层 `[features]`
///   on→off 改配置重启后，存量授权无回收触发点——此处补全；幂等：无收敛面时零删除）。
///
/// 命中删除时由调用方在**提交之后**失效 perm 缓存（回滚时授权未变，不应提前清缓存）。
/// 返回 `DbErr`（不映射 ServiceError）：启动兜底调用方按 anyhow 处理并 WARN continue。
pub(crate) async fn converge_tenant_role_menus_conn(
    conn: &impl ConnectionTrait,
    tenant_id: i64,
    package: &crate::entity::sys_tenant_package::Model,
) -> Result<u64, DbErr> {
    let whitelist = parse_menu_ids(&package.menu_ids);
    // 不可授予菜单（平台专属前缀 ∪ tier2 未接过滤表，**带能力位判定**）——与角色授权
    // 门禁同源，套餐变更时一并移除，不把"收敛"只做成白名单裁剪。
    let features = effective_features_from_package(Some(package));
    let menu_perms: Vec<(i64, Option<String>)> = SysMenu::find()
        .select_only()
        .column(MenuColumn::MenuId)
        .column(MenuColumn::Perms)
        .filter(crate::common::alive::del_flag_alive_condition(
            MenuColumn::DelFlag,
        ))
        .into_tuple::<(i64, Option<String>)>()
        .all(conn)
        .await?;
    let ungradable_ids: Vec<i64> = menu_perms
        .into_iter()
        .filter(|(_, perms)| {
            perms.as_deref().is_some_and(|p| {
                !p.is_empty()
                    && !crate::common::features::is_grantable_perm_with_features(p, &features)
            })
        })
        .map(|(id, _)| id)
        .collect();
    // 两个收敛面都为空 ⇒ 无需删任何东西（也避免空 `Condition::any()` 的语义歧义）
    if whitelist.is_none() && ungradable_ids.is_empty() {
        return Ok(0);
    }
    let role_ids: Vec<i64> = SysRole::find()
        .select_only()
        .column(RoleColumn::RoleId)
        .filter(RoleColumn::TenantId.eq(tenant_id))
        .filter(crate::common::alive::role_alive_condition())
        .into_tuple::<i64>()
        .all(conn)
        .await?;
    if role_ids.is_empty() {
        return Ok(0);
    }
    let mut predicate =
        sea_orm::Condition::any().add(RoleMenuColumn::MenuId.is_in(ungradable_ids.clone()));
    if let Some(ref wl) = whitelist {
        predicate = predicate.add(RoleMenuColumn::MenuId.is_not_in(wl.clone()));
    }
    let deleted = SysRoleMenu::delete_many()
        .filter(RoleMenuColumn::RoleId.is_in(role_ids.clone()))
        .filter(predicate)
        .exec(conn)
        .await?;
    tracing::info!(
        tenant_id,
        roles = role_ids.len(),
        removed = deleted.rows_affected,
        whitelist_trimmed = whitelist.is_some(),
        ungrantable = ungradable_ids.len(),
        "套餐授权收敛：已移除超出套餐白名单 / 已不可授予的角色菜单授权"
    );
    Ok(deleted.rows_affected)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// b453 全仓形状锁：**用户可见的无分页全量列表必须声明上限**。
    ///
    /// 立案：`SysTenantService::list` 是 `pub async fn list(..) -> Result<Vec<TenantVo>, _>`
    /// 且直接 `.all()` ——全仓唯一一处"返回全量 Vo 列表却无任何 limit"的端点。租户数
    /// 一旦到千级，`build_vos` 的 3 次 `IN` + 1 次 `GROUP BY` 会被放大到不可接受，
    /// 而响应里没有 total、前端也无从得知被截断（连"数据不全"这个事实都看不见）。
    ///
    /// 本锁扫**全部** service 文件：凡是返回 `Vec<XxxVo>` 的 `pub async fn`，其函数体
    /// 若出现 `.all(` 就必须同时出现 `.limit(` 或 `LIMIT `（或走分页 DTO 的 `page.limit()`）。
    /// 这样新增列表端点时不会因为"忘了这条纪律"再漏一次——不靠记性。
    ///
    /// 采集面自检：必须扫到足够多的文件且命中本文件，否则目录一错这条锁就恒绿。
    #[test]
    fn every_vo_list_endpoint_declares_a_row_cap() {
        use std::fs;
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/src/service");
        let mut offenders: Vec<String> = Vec::new();
        let mut scanned = 0usize;
        let mut saw_tenant = false;
        for entry in fs::read_dir(dir).expect("service 目录必须可读") {
            let path = entry.expect("目录项可读").path();
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            scanned += 1;
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name == "sys_tenant_service.rs" {
                saw_tenant = true;
            }
            let src = fs::read_to_string(&path).expect("源文件可读");
            // 只看生产段：`#[cfg(test)]` 之后的内容不是产品代码
            // b481：生产视图剥离收敛到 `prod_scan::cut_at_test_attr` 单一实现。
            // 裸 `find` 会把 item 级 `#[cfg(test)]` 之后的全部生产码一起切掉（b362/b368/b472）。
            let prod = crate::common::prod_scan::cut_at_test_attr(&src);
            // 逐个 `pub async fn` 取函数体（到下一个 `pub async fn` 或文件尾）
            // `cut_at_test_attr` 返回 `Cow`（零拷贝时 Borrowed），这里只读不拥有 ⇒ 取借用视图。
            let mut rest: &str = &prod;
            while let Some(pos) = rest.find("pub async fn ") {
                let after = &rest[pos..];
                let head_end = match after.find('{') {
                    Some(i) => i,
                    None => break,
                };
                let head = &after[..head_end];
                let is_vo_list = head.contains("Result<Vec<")
                    && head.contains("Vo")
                    && (head.contains("fn list") || head.contains("fn options"));
                if is_vo_list {
                    let body_end = after[1..]
                        .find("\n    pub async fn ")
                        .map(|i| i + 1)
                        .unwrap_or(after.len());
                    let body = &after[..body_end];
                    let has_all = body.contains(".all(");
                    let has_cap = body.contains(".limit(")
                        || body.contains("LIMIT ")
                        || body.contains("page.limit()");
                    if has_all && !has_cap {
                        let fname = head
                            .split("fn ")
                            .nth(1)
                            .and_then(|s| s.split('(').next())
                            .unwrap_or("?");
                        offenders.push(format!("{name}::{fname}"));
                    }
                }
                rest = &rest[pos + "pub async fn ".len()..];
            }
        }
        // 采集面自检：扫到足够多文件 + 命中本文件名（否则目录/后缀一错即恒绿）
        assert!(
            scanned >= 40,
            "采集面过窄（只扫到 {scanned} 个 service 文件）⇒ 路径或后缀写错了？"
        );
        assert!(saw_tenant, "采集面必须包含 sys_tenant_service.rs");
        assert!(
            offenders.is_empty(),
            "以下返回 Vo 列表的端点既无 limit 也无分页封顶（数据量增长即打爆内存）：{offenders:?}"
        );
    }

    // 只有用例需要它：生产码的到期判定已全部收进 `project_runtime_state` 唯一出口
    use crate::common::tenant::TENANT_EXPIRE_GRACE_DAYS;

    /// b326 末轮铁律3/4 形状锁：本 service 的生产码不得再用
    /// `UserColumn::DelFlag.eq("0")` 判租户用户数——`sys_user.del_flag` 可空，
    /// NULL 存活用户漏计会让容量/配额失真、并把"仍有用户"的租户误判为空而允许破坏性操作。
    /// 四处读点（:1236/:1938/:2897/:3086）已全接共享构造器；反例夹具必须判红。
    #[test]
    fn no_legacy_user_del_flag_eq_zero_in_production() {
        const NEEDLE: &str = "UserColumn::DelFlag.eq(\"0\")";
        let prod = crate::common::prod_scan::prod_file(
            "src/service/sys_tenant_service.rs",
            &crate::common::prod_scan::Scan::default(),
        )
        .text();
        assert_eq!(
            prod.matches(NEEDLE).count(),
            0,
            "生产码不得再用 {NEEDLE} 判存活（NULL del_flag 用户会让配额/容量失真）"
        );
        assert!(
            prod.matches("crate::common::alive::user_alive_condition()")
                .count()
                >= 4,
            "四处租户用户读点必须全接共享构造器"
        );
        // 反例夹具：判据必须能抓到旧字面串
        let bad = format!(".filter(UserColumn::TenantId.eq(tid)).filter({NEEDLE});");
        assert_eq!(
            bad.matches(NEEDLE).count(),
            1,
            "反例夹具必须恰好含一处旧判据"
        );
        assert!(!prod.contains(&bad), "真树不得含合成反例");
    }

    #[test]
    fn test_platform_root_constant() {
        // 平台组织种子固定 100（init 种子）；租户身份已与其解耦
        assert_eq!(PLATFORM_ROOT_DEPT_ID, 100);
    }

    /// b150 立的案：`rebuild_all_runtime_keys` 原先把**三种不同的事实**（"列里是 NULL"、
    /// "列解码失败"、"读到值"）全折成 `Option`，于是 Redis 被清空后的启动重建会把
    /// **已停用租户**写成 `Active` 且 `tenant:exp = 0`（永不过期）——"重建兜底"这件好事
    /// 反过来制造了一个 TTL 内无人纠正的错误值，存量令牌原地复活，比什么都不写更坏。
    /// 三态必须各有各的结局，而"一个键都不写"的方向必须可由单测驱动到每一支。
    #[test]
    fn tenant_runtime_projection_keeps_read_null_and_unreadable_apart() {
        let now = now_naive();
        let cell = |v: Option<i64>| TenantCell::Read(v);
        let text = |v: Option<&str>| TenantCell::Read(v.map(|s| s.to_string()));

        // ① 对照组（三列都可读）：证明后面五条不是"永远返回 Err"出来的绿
        assert_eq!(
            SysTenantService::tenant_runtime_projection(
                cell(Some(7)),
                text(Some("0")),
                TenantCell::Read(None),
                now
            ),
            Ok((7, TENANT_STATE_ACTIVE, 0)),
            "正常租户必须照常投影"
        );
        // ② status 解码失败 ⇒ Err，绝不写成 Active
        assert_eq!(
            SysTenantService::tenant_runtime_projection(
                cell(Some(7)),
                TenantCell::Unreadable("status"),
                TenantCell::Read(None),
                now
            )
            .unwrap_err(),
            TenantProjectionGap::StatusUnreadable
        );
        // ③④ tenant_id 的两种坏输入也分两类（读不出来 vs 主键为 NULL）
        assert_eq!(
            SysTenantService::tenant_runtime_projection(
                TenantCell::Unreadable("tenant_id"),
                text(Some("0")),
                TenantCell::Read(None),
                now
            )
            .unwrap_err(),
            TenantProjectionGap::TenantIdUnreadable
        );
        assert_eq!(
            SysTenantService::tenant_runtime_projection(
                cell(None),
                text(Some("0")),
                TenantCell::Read(None),
                now
            )
            .unwrap_err(),
            TenantProjectionGap::TenantIdNull
        );
        // ⑤ expire_time 读不出来：不得当成"永不过期"
        assert_eq!(
            SysTenantService::tenant_runtime_projection(
                cell(Some(7)),
                text(Some("0")),
                TenantCell::Unreadable("expire_time"),
                now
            )
            .unwrap_err(),
            TenantProjectionGap::ExpireUnreadable
        );
        // ⑥ 平台租户（tid=0）本就不写投影键，这是一条**设计内**缺口，不得与"读不出来"同数
        assert_eq!(
            SysTenantService::tenant_runtime_projection(
                cell(Some(0)),
                text(Some("0")),
                TenantCell::Read(None),
                now
            )
            .unwrap_err(),
            TenantProjectionGap::PlatformTenant
        );
        // ⑦ 到期三档仍由状态机给（证明投影没有退化成"一律 Active"）
        let expired = now - chrono::Duration::days(1);
        assert_eq!(
            SysTenantService::tenant_runtime_projection(
                cell(Some(7)),
                text(Some("0")),
                TenantCell::Read(Some(expired)),
                now
            )
            .unwrap()
            .1,
            TENANT_STATE_GRACE
        );
        let long_expired = now - chrono::Duration::days(TENANT_EXPIRE_GRACE_DAYS + 1);
        assert_eq!(
            SysTenantService::tenant_runtime_projection(
                cell(Some(7)),
                text(Some("0")),
                TenantCell::Read(Some(long_expired)),
                now
            )
            .unwrap()
            .1,
            TENANT_STATE_DISABLED
        );
        // ⑧ 已停用 + expire 为 NULL：必须仍是停用（这条是"存量令牌复活"的真实库形状）
        assert_eq!(
            SysTenantService::tenant_runtime_projection(
                cell(Some(7)),
                text(Some("1")),
                TenantCell::Read(None),
                now
            )
            .unwrap()
            .1,
            TENANT_STATE_DISABLED
        );
    }

    /// 缺口标签是日志里唯一的归因来源：两条共用一个标签 ⇒ 分项计数在观测面上合成一类
    /// （AGENTS ⑧"标签与计数同源"、㉗"分母要么来自承诺要么来自事实"）。
    #[test]
    fn tenant_projection_gap_labels_are_unique_per_variant() {
        let labels: Vec<&str> = TenantProjectionGap::ALL.iter().map(|g| g.label()).collect();
        assert_eq!(
            labels.len(),
            labels
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len(),
            "标签必须逐条唯一：{labels:?}"
        );
        for label in &labels {
            assert!(!label.is_empty(), "标签不得为空串");
            // C.9：日志字段名不得携带路径形状
            assert!(
                !label.contains('/') && !label.contains('\\'),
                "标签必须是纯标识符：{label}"
            );
        }
        // `ALL` 必须真的覆盖枚举：拿第一个变体与最后一个变体各查一次标签，
        // 二者不同 ⇒ 说明表里至少有两个不同成员（穷尽性由上面的 `const _: () = assert!` 钉）
        assert_ne!(
            TenantProjectionGap::ALL.first().map(|g| g.label()),
            TenantProjectionGap::ALL.last().map(|g| g.label())
        );
    }

    #[test]
    fn test_parse_menu_ids() {
        assert_eq!(parse_menu_ids(&None), None, "NULL = 不限制");
        assert_eq!(
            parse_menu_ids(&Some("   ".to_string())),
            None,
            "空串 = 不限制"
        );
        assert_eq!(
            parse_menu_ids(&Some("1,2, 3".to_string())),
            Some(vec![1, 2, 3])
        );
        assert_eq!(
            parse_menu_ids(&Some("abc".to_string())),
            None,
            "无有效 id = 不限制"
        );
    }

    #[test]
    fn test_validate_tenant_code() {
        assert!(validate_tenant_code("t100").is_ok());
        assert!(validate_tenant_code("acme_01").is_ok());
        assert!(validate_tenant_code("A1").is_err(), "大写非法");
        assert!(validate_tenant_code("x").is_err(), "过短");
        assert!(validate_tenant_code("_abc").is_err(), "首字符须字母数字");
        assert!(validate_tenant_code("中文").is_err());
    }

    #[test]
    fn test_code_suffix_roundtrip() {
        // 现行格式 = 全仓统一的 freed_key（`_deleted_{id}`）——删除与恢复必须往返无损
        let freed = crate::common::soft_delete_key::freed_key("acme", 42, 64);
        assert_eq!(freed, "acme_deleted_42");
        assert_eq!(restore_tenant_code(&freed, 42), "acme");
        // 存量库兼容：b128 之前 `remove` 写的是 `_del_{id}`
        let legacy = truncate_code_with_suffix("acme", "_del_", 42);
        assert_eq!(legacy, "acme_del_42");
        assert_eq!(restore_tenant_code(&legacy, 42), "acme");
        // `_r_{id}` 是恢复期二次冲突让位，反解一次即可回到原名（不无限剥离）
        let code2 = truncate_code_with_suffix("acme_del_42", "_r_", 42);
        assert_eq!(restore_tenant_code(&code2, 42), "acme_del_42");
        // 后缀里的 id 必须属于本租户，别的租户的尾巴不得剥掉
        assert_eq!(restore_tenant_code("acme_deleted_7", 42), "acme_deleted_7");
        // 超长短码截断到 64 列上限
        let long = "a".repeat(80);
        let truncated = truncate_code_with_suffix(&long, "_del_", 7);
        assert!(truncated.len() <= 64);
        assert!(crate::common::soft_delete_key::freed_key(&long, 7, 64).len() <= 64);
    }

    #[test]
    fn test_generate_init_password_strength() {
        let pwd = generate_init_password();
        assert_eq!(pwd.chars().count(), 12);
        assert!(
            crate::utils::password::password_strength_score(&pwd) >= 3,
            "初始密码须满足强度要求"
        );
    }

    /// 停用/删除/套餐变更三族的**写面原子性**形状锁。
    ///
    /// 为什么是形状锁而不是运行时用例：把调用点从"事务内"挪回"事务外"，
    /// 成功路径上的行为**逐字段一致**，任何不注故障的集成用例都照样全绿；
    /// 而这条纪律的价值只存在于失败路径（PAT 撤不掉 / 收敛失败）。
    /// 所以直接钉住调用点所在的上下文，并由 `revoke_tenant_sessions` 提供正控
    /// （它用 `self.db()` 是有意的兜底重试——证明抽取器确实读到了真实函数体）。
    #[test]
    fn tenant_write_paths_keep_credential_and_grant_changes_inside_the_transaction() {
        let src = include_str!("sys_tenant_service.rs");
        let body = |name: &str| -> &str {
            let needle = format!("async fn {name}(");
            let start = src
                .find(&needle)
                .unwrap_or_else(|| panic!("形状锁的输入坏了：找不到 {name}"));
            let rest = &src[start + needle.len()..];
            let end = [
                "\n    ///",
                "\n    pub ",
                "\n    pub(crate) ",
                "\n    async fn ",
                "\n    fn ",
            ]
            .iter()
            .filter_map(|m| rest.find(m))
            .min()
            .unwrap_or_else(|| panic!("形状锁的输入坏了：{name} 没有可识别的成员边界"));
            &rest[..end]
        };
        for (name, call) in [
            ("change_status", "revoke_tenant_pats_conn(txn"),
            ("remove", "revoke_tenant_pats_conn(txn"),
            ("edit", "converge_tenant_role_menus_conn(txn"),
            (
                "set_package_features",
                "converge_tenant_role_menus_conn(txn",
            ),
        ] {
            let b = body(name);
            assert!(
                b.len() > 200,
                "{name} 的函数体只有 {} 字节（抽取器失效）",
                b.len()
            );
            assert!(
                b.contains(call),
                "{name} 必须在写事务内调用 `{call}`（撤权/收敛挪到事务外 = 失败时半应用）"
            );
            assert!(
                !b.contains("revoke_tenant_pats_conn(self.db()")
                    && !b.contains("converge_tenant_role_menus_conn(self.db()"),
                "{name} 不得再有事务外版本（`self.db()`）的撤权/收敛调用"
            );
        }
        // 正控：兜底清扫入口用 `self.db()` 是刻意的（锁的抽取器必须真读到函数体）
        assert!(
            body("revoke_tenant_sessions").contains("revoke_tenant_pats_conn(self.db()"),
            "正控失败：`revoke_tenant_sessions` 的幂等重试调用点不见了（抽取器或代码形状变了）"
        );
    }

    /// 三档去向各自独立：`NotMine`（**数据事实**）与 `Unproven`（**存储故障**）必须是两个值。
    ///
    /// 立项形状（b152）：改造前这两档共用同一条 `continue`——`unwrap_or_default()` 把一次
    /// 数据库抖动变成"每条旧会话都算成 `tenant_id = 0`"，于是整租户踢线一条都不踢，
    /// 而返回值、日志、界面三处都读不出"没踢"和"不该踢"的区别（AGENTS 69(a) 族）。
    ///
    /// 承重的是**方向**：回查失败只拖得住"自己不携带 tid 的旧凭证"，绝不能把 v2.13+ 的
    /// 新会话一起判成不可证明——那会把一次抖动放大成"整轮吊销全都不做"。
    #[test]
    fn kick_decision_keeps_unprovable_and_absent_apart() {
        let mut owned = HashMap::new();
        owned.insert(7i64, 3i64);
        owned.insert(8i64, 9i64);
        let resolved = LegacyOwnerLookup::Resolved(owned);
        let empty = LegacyOwnerLookup::Resolved(HashMap::new());
        let failed = LegacyOwnerLookup::<i64>::Failed("no such table: sys_user".to_string());

        // 回查成功：命中本租户 / 命中他租户 / 用户行确实不存在（孤儿按平台会话 = 现状）
        assert_eq!(kick_decision(&resolved, 0, 7, 3), Kick::Revoke);
        assert_eq!(kick_decision(&resolved, 0, 8, 3), Kick::NotMine);
        assert_eq!(kick_decision(&empty, 0, 7, 3), Kick::NotMine);

        // 回查失败：旧凭证一律 Unproven —— 不得折成 0 再当作"NotMine"悄悄跳过
        assert_eq!(
            kick_decision(&failed, 0, 7, 3),
            Kick::Unproven,
            "读不出来不得被读成「不属于本租户」"
        );
        assert_eq!(kick_decision(&failed, 0, 8, 3), Kick::Unproven);

        // 方向相反的一对：自带归属的凭证由**自己**证明，回查失败拖不动它们
        assert_eq!(kick_decision(&failed, 3, 7, 3), Kick::Revoke);
        assert_eq!(kick_decision(&failed, 9, 7, 3), Kick::NotMine);

        // 没有旧凭证需要回查时，出现一条 `tid = 0` 的行按孤儿处理（不凭空判失败）
        assert_eq!(
            kick_decision(&LegacyOwnerLookup::<i64>::NotNeeded, 0, 7, 3),
            Kick::NotMine
        );
    }

    /// 取 `Kick::NotMine =>` 那一支的**臂文本**（到下一个 `Kick::` 或文件尾为止）。
    ///
    /// 只按臂取、不按整段区间取：区间里别处的 `continue`（`Unproven` 那一支就有）会把
    /// "NotMine 没 continue"洗成放行——与 AGENTS ㉔「正向 needle 的作用域比被测那一支大，
    /// 等于没测那一支」同一条。
    fn kick_notmine_arm(text: &str) -> Option<&str> {
        let at = text.find("Kick::NotMine =>")?;
        let rest = &text[at + "Kick::NotMine =>".len()..];
        let end = rest.find("Kick::").unwrap_or(rest.len());
        Some(rest[..end].trim())
    }

    /// 踢线的归属回查必须走**仓储单一事实源**，且**不得**过滤软删。
    ///
    /// 两件事都是"换个写法就静默失效"的形状，所以钉函数体而不是钉全文件：
    /// · 手搓一次 `SysUser::find()` 会让 `session_owner` 的三条锚点腿**结构上看不见**这一处
    ///   （本仓实测静默三批）；
    /// · 误用带 `del_flag = '0'` 的那一份（`find_tenant_ids_by_user_ids`，在线列表口径）
    ///   会让**软删用户**的旧会话永久踢不掉——吊销的语义恰恰相反，软删行的存量凭证更该失效。
    ///   这一条由 `integration_tests::tenant_kick_owner_lookup` 的行为用例同时兜住。
    #[test]
    fn revocation_owner_lookup_uses_the_repository_single_source() {
        let cfg = crate::common::prod_scan::Scan {
            comments: crate::common::prod_scan::Comments::Drop,
            ..Default::default()
        };
        let file = crate::common::prod_scan::prod_file("src/service/sys_tenant_service.rs", &cfg);
        let body =
            crate::common::prod_scan::fn_body(&file.text(), "async fn revoke_tenant_sessions")
                .expect("形状锁的输入坏了：找不到 revoke_tenant_sessions（改名必须同步改这里）");
        assert!(
            body.len() > 800,
            "函数体只有 {} 字节 ⇒ 抽取器失效，下面的断言都不成立",
            body.len()
        );
        for needle in [
            ".tenant_ids_by_user_ids(&legacy_user_ids)",
            "LegacyOwnerLookup::from_outcome(",
            "kick_decision(",
        ] {
            assert!(
                body.contains(needle),
                "踢线的归属回查缺少 `{needle}`（单一事实源 / 结局类型 / 三档去向接线）"
            );
        }
        assert!(
            !body.contains("find_tenant_ids_by_user_ids("),
            "踢线不得改用过滤软删的那一份归属查询（软删用户的存量凭证同样必须失效）"
        );
        assert!(
            !body.contains("unwrap_or_default()"),
            "归属回查的失败不得再被折成空值（读不出来 ≠ 没有这件事）"
        );

        //   online 一支的 `Kick::NotMine` **必须 continue**：吊销他租的在线会话是不可逆动作，
        //   而"记一笔观测"看着像处理过了。本批就丢过一次 `continue`（改 match 臂时保留了
        //   record 却忘了换控制流），由 `tenant_kick_owner_lookup` 的计数断言当场抓住。
        let online_at = body
            .find("for (token_hash, session) in sessions")
            .expect("形状锁的输入坏了：找不到 online 循环（改名/搬函数必须同步改这里）");
        let rt_at = body
            .find("for (rt_hash, binding) in rt_entries")
            .expect("形状锁的输入坏了：找不到 refresh_token 循环");
        assert!(
            online_at < rt_at,
            "online 必须排在 refresh_token 之前，否则下面取的是别人的区间"
        );
        let online_region = &body[online_at..rt_at];
        let arm = kick_notmine_arm(online_region)
            .expect("online 一支必须显式处理 `Kick::NotMine`（缺席即折回「什么都不做」）");
        assert!(
            arm.contains("continue"),
            "online 的 `Kick::NotMine` 臂没有 continue ⇒ 他租会话会被一起吊销：{arm}"
        );

        //   反证（合成双向，⑥）：邻居臂带着 `continue` 时，缺自己那一支的 continue 必须判否
        //   —— 这一条同时钉住 needle 的**作用域**（㉔），否则"取整段区间"的写法恒绿。
        let synth_missing = concat!(
            "for (token_hash, session) in sessions {\n",
            "    match kick_decision(..) {\n",
            "        Kick::Revoke => token_binding::record(Site::TenantKickOnline, Verdict::Target),\n",
            "        Kick::NotMine => token_binding::record(Site::TenantKickOnline, Verdict::NotTarget),\n",
            "        Kick::Unproven => { unproven_sessions += 1; continue; }\n",
            "    }\n",
            "    revoke_session(&token_hash, ttl).await;\n",
            "}\n",
        );
        let synth_arm = kick_notmine_arm(synth_missing).expect("合成夹具必须取得到 NotMine 臂");
        assert!(
            !synth_arm.contains("continue"),
            "合成夹具坏了：邻居臂的 continue 漏进了臂文本，判据的作用域不成立：{synth_arm}"
        );
        assert!(
            synth_arm.contains("record("),
            "反证夹具必须**带着**观测调用——否则测的是「臂整个没了」，不是「只少了控制流」"
        );
        let synth_ok = synth_missing.replace(
            "Kick::NotMine => token_binding::record(Site::TenantKickOnline, Verdict::NotTarget),",
            "Kick::NotMine => { token_binding::record(Site::TenantKickOnline, Verdict::NotTarget); continue; }",
        );
        assert_ne!(
            synth_ok, synth_missing,
            "合规夹具没换成功（续行/字面量写错），这条正控等于没跑"
        );
        assert!(
            kick_notmine_arm(&synth_ok)
                .expect("合规夹具取得到臂")
                .contains("continue"),
            "合规形状必须放行（否则本判据每轮必红、结局是被放宽，⑯(c)）"
        );
    }

    /// 治理一致性防线（2026-09-26）：租户自助能力清单**必须**全部可授予。
    ///
    /// 背景：`initialize::ensure_tenant_role_menu_governance` 的"差集回填"是**第 4 条**写
    /// `sys_role_menu` 的路径，它按本清单直接 INSERT（不调用 `ensure_menu_filter_coverage`）。
    /// 当前清单仅 `system:config|dict:add/edit/remove`（过滤矩阵中均为 `Covered`）⇒ 不可利用；
    /// 但若将来往清单里加平台专属（`PLATFORM_ONLY_PERM_PREFIXES`）或 tier2 的 perms，就会
    /// **无门禁地**把菜单授给租户角色。故用本断言把该风险**前移到测试期**（清单变更即失败），
    /// 比在启动链路做运行时过滤更早暴露、且零运行时开销。
    #[test]
    fn tenant_self_service_perms_all_grantable() {
        for p in TENANT_SELF_SERVICE_PERMS {
            assert!(
                crate::common::tenant::is_grantable_perm(p),
                "租户自助能力清单不得含不可授予的 perms（平台专属前缀 / tier2 表）：`{p}`"
            );
        }
    }

    /// `redis_setex` 的函数体：从声明处到下一个 `async fn`（两文件里紧跟 `redis_del`）。
    ///
    /// 采集面缺失必须响亮失败 —— 返回 `None` 让调用方 panic，而不是空串跳过判据
    /// （AGENTS ⑥：零捕获 ≠ 干净）。
    fn setex_body(text: &str) -> Option<&str> {
        let start = text.find("async fn redis_setex")?;
        let rest = &text[start + 1..];
        let end = rest.find("async fn redis_del")?;
        Some(&rest[..end])
    }

    /// 刀口只落在代码上：注释里为了解释缺陷而写的 `let _ =` 不是缺陷本身
    /// （AGENTS ⑬：判据的刀口不得被注释文本决定）。
    fn code_only(body: &str) -> String {
        body.lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join(
                "
",
            )
    }

    fn silent_backfill(text: &str) -> bool {
        match setex_body(text) {
            Some(body) => {
                let code = code_only(body);
                code.contains("let _ =") || !code.contains("tracing::warn!")
            }
            None => true,
        }
    }

    /// b143：租户 code / 域名 host 两个 cache-aside 回填此前是 `let _ = store.set_ex(…)`。
    ///
    /// 写失败不阻断业务是对的（下次请求自然回源 DB），但**静默**让存储故障不可见：
    /// 全站每次租户解析都回源、延迟上升，而日志与指标一个字都没有
    /// （与同文件 `redis_del` 的 WARN、b90 LocalStore 过期键删除同一族）。
    /// 判据按**函数体**读，避免"文件里提到过 warn"这种恒绿形状。
    #[test]
    fn tenant_cache_backfills_must_leave_a_trace() {
        let cases = [
            (
                "src/service/sys_tenant_service.rs",
                include_str!("sys_tenant_service.rs"),
            ),
            (
                "src/service/sys_tenant_domain_service.rs",
                include_str!("sys_tenant_domain_service.rs"),
            ),
        ];
        for (name, text) in cases {
            let raw = setex_body(text).unwrap_or_else(|| {
                panic!("{name}: 采集面里找不到 `async fn redis_setex … async fn redis_del` 区间（抽取器失效）")
            });
            let body = code_only(raw);
            assert!(
                body.contains("set_ex("),
                "{name}: redis_setex 必须真的回填缓存（采集面拿到的是别的函数？）"
            );
            assert!(
                !body.contains("let _ ="),
                "{name}: 缓存回填失败不得被 `let _ =` 静默吞掉"
            );
            assert!(
                body.contains("tracing::warn!"),
                "{name}: 缓存回填失败必须留 WARN 痕迹"
            );
        }

        // 合成双向：缺陷形状必判红，合规形状不得误报
        let bad = "async fn redis_setex(&self) {\n let _ = self.store.set_ex(k, v, 1).await;\n}\nasync fn redis_del() {}\n";
        let good = "async fn redis_setex(&self) {\n if let Err(e) = self.store.set_ex(k, v, 1).await { tracing::warn!(error = %e); }\n}\nasync fn redis_del() {}\n";
        assert!(silent_backfill(bad), "合成违规必须被抓");
        assert!(!silent_backfill(good), "合规形状不得误报");
        assert!(silent_backfill("fn unrelated() {}"), "采集面缺失必须判红");
    }

    /// b285：租户级联删除软删了域名行，但 host 缓存 `tenant:host:{domain}` 是
    /// cache-aside（TTL 300s）——不主动失效，已删租户的域名在 TTL 内仍解析到旧 tid。
    /// 形状锁钉住 remove() 函数体三件事：① 事务前采集未删域名（与事务④同谓词）；
    /// ② 事务后用 `domain_host_key` 单源构造键；③ `store.del` 批量失效。
    /// 合成双向：缺任一件必判红，合规形状不得误报。
    #[test]
    fn tenant_remove_invalidates_cascaded_domain_host_cache() {
        const SOURCE: &str = include_str!("sys_tenant_service.rs");
        fn has_host_invalidation(body: &str) -> bool {
            body.contains("SysTenantDomain::find()")
                && body.contains("TenantDomainColumn::DelFlag.eq(\"0\")")
                && body.contains("domain_host_key(")
                && body.contains("self.store.del(")
        }
        let body = crate::common::prod_scan::fn_body(SOURCE, "pub async fn remove(")
            .unwrap_or_else(|| panic!("remove 函数体采集失败：改名或抽取器失效"));
        assert!(
            has_host_invalidation(&body),
            "remove 必须采集未删域名并按单源键失效 host 缓存，否则已删租户域名在 TTL 内仍解析到旧 tid"
        );
        // 合成双向：三要素缺一即红，全齐不误报
        let good = "let d = SysTenantDomain::find().filter(TenantDomainColumn::DelFlag.eq(\"0\")).all(&self.db).await?;\nlet k = domain_host_key(&normalize_domain(&d[0]));\nself.store.del(&[k]).await?;";
        assert!(has_host_invalidation(good), "合规形状不得误报");
        for bad in [
            "let d = SysTenantDomain::find().filter(TenantDomainColumn::DelFlag.eq(\"0\")).all(&self.db).await?;",
            "let k = domain_host_key(d); self.store.del(&[k]).await?;",
            "self.store.del(&keys).await?;",
        ] {
            assert!(
                !has_host_invalidation(bad),
                "缺要素的坏形状必须判红：{bad:?}"
            );
        }
    }

    /// b282 T1：租户停用必须把 `sso:at:*` 纳入全量踢线，且走独立观测站点。
    /// 形状锁锚定"建立动作"（SCAN 调用 + 专属 Site + 权威结构解析），不用整段
    /// 字面量 needle（b280 教训：fmt/合法追加不能把锁打碎）；变异实证摘掉扫描即红。
    #[test]
    fn tenant_kick_scans_access_token_bindings_with_dedicated_site() {
        const SOURCE: &str = include_str!("sys_tenant_service.rs");

        fn scans_at_bindings(body: &str) -> bool {
            body.contains("scan(\"sso:at:*\", None)")
                && body.contains("Site::TenantKickAt")
                && body.contains("AccessBinding")
        }

        let start = SOURCE
            .find("pub async fn revoke_tenant_sessions")
            .expect("撤权函数改名后本锁必须同步");
        let open = SOURCE[start..]
            .find('{')
            .map(|i| start + i)
            .expect("函数体缺失");
        let mut depth = 0usize;
        let mut end = None;
        for (i, ch) in SOURCE[open..].char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(open + i);
                        break;
                    }
                }
                _ => {}
            }
        }
        let body = &SOURCE[open..=end.expect("函数体花括号不配平")];
        assert!(
            scans_at_bindings(body),
            "revoke_tenant_sessions 缺少 sso:at:* 扫描兜底：无 online 键的 AT 在租户停用后仍可 userinfo"
        );
        let mutated = body.replacen("sso:at:*", "sso:at:typo", 1);
        assert!(
            !scans_at_bindings(&mutated),
            "变异：摘掉 AT 扫描后判据仍绿 ⇒ 锁失效"
        );
    }

    /// b336 形状锁：`remove` 的用户数复检必须在**事务闭包内**，且排在租户行软删之前。
    ///
    /// 事务外那次预检查（带人数文案的快速失败）不能当权威判据：并发建号会落在
    /// "预检 0 人"与"提交软删"之间，租户被删而用户仍活跃（孤儿数据 + 无归因）。
    /// 本锁钉三件事：① 事务错误类型是 `ServiceError`（业务 400 能从闭包出来）；
    /// ② `live_users` 的 count 用 `txn` 连接；③ 复检在租户行快照 CAS 软删之前（b578 起
    /// 落笔点为 `update_tenant_if_snapshot_unchanged(`）。
    #[test]
    fn tenant_remove_rechecks_users_inside_transaction_before_soft_delete() {
        let src = include_str!("sys_tenant_service.rs");
        let at = src.find("pub async fn remove(").expect("remove");
        let body = &src[at..];
        let end = body.find("\n    /// 恢复租户").expect("remove 尾部");
        let body = &body[..end];
        assert!(
            body.contains(".transaction::<_, sea_orm::UpdateResult, ServiceError>("),
            "事务错误类型必须是 ServiceError（否则业务 400 无法从闭包带出）"
        );
        let count_at = body
            .find("let live_users = SysUser::find()")
            .expect("事务内复检");
        let txn_count_at = body[count_at..]
            .find(".count(txn)")
            .expect("复检必须用事务连接")
            + count_at;
        let del_at = body
            .find("update_tenant_if_snapshot_unchanged(")
            .expect("租户行快照 CAS 软删");
        assert!(
            count_at < txn_count_at && txn_count_at < del_at,
            "复检（count(txn)）必须排在租户行软删之前"
        );
        assert!(
            body.contains("\"error.tenant.has_users\""),
            "复检失败必须复用 has_users 文案（与事务外预检同一错误码）"
        );
    }

    /// b578 形状锁：租户生命周期四条写路径必须用显式列 + 快照 CAS 辅助，不得回退
    /// `update_conn` 整行覆盖；租户行/根部门落败必须带冲突裁决与对应错误文案。
    #[test]
    fn b578_tenant_lifecycle_writes_use_snapshot_cas_and_conflict_guards() {
        let src = include_str!("sys_tenant_service.rs");
        for (name, helper, conflict) in [
            (
                "pub async fn add",
                "update_tenant_if_snapshot_unchanged(",
                None,
            ),
            (
                "pub async fn edit",
                "update_tenant_if_snapshot_unchanged(",
                Some("error.tenant.conflict"),
            ),
            (
                "pub async fn remove",
                "update_tenant_if_snapshot_unchanged(",
                Some("error.tenant.conflict"),
            ),
            (
                "pub async fn restore",
                "update_tenant_deleted_if_snapshot_unchanged(",
                Some("error.tenant.conflict"),
            ),
        ] {
            let body = crate::common::prod_scan::fn_body(src, name)
                .unwrap_or_else(|| panic!("形状锁输入坏了：找不到 {name}"));
            assert!(
                body.contains(helper),
                "{name} 必须通过 `{helper}` 以快照 CAS 落笔"
            );
            assert!(
                !body.contains("update_conn("),
                "{name} 不得回退无条件 update_conn 整行覆盖"
            );
            if let Some(key) = conflict {
                assert!(body.contains(key), "{name} 落败必须给出 `{key}` 冲突裁决");
            }
        }
        let edit = crate::common::prod_scan::fn_body(src, "pub async fn edit").expect("edit");
        assert!(
            edit.contains("update_dept_if_snapshot_unchanged(")
                && edit.contains("error.tenant.dept_conflict"),
            "edit 根部门同步必须快照 CAS 且落败给 dept_conflict"
        );
        assert!(
            edit.contains(".transaction::<_, u64, ServiceError>(")
                && src.contains(".transaction::<_, u64, ServiceError>("),
            "edit/restore 事务必须携带 ServiceError 才能把 409/404/400 带出"
        );
        let helpers = [
            "async fn update_tenant_if_snapshot_unchanged",
            "async fn update_tenant_deleted_if_snapshot_unchanged",
            "async fn update_dept_if_snapshot_unchanged",
        ];
        for name in helpers {
            let body = crate::common::prod_scan::fn_body(src, name)
                .unwrap_or_else(|| panic!("找不到 CAS 辅助 {name}"));
            assert!(
                body.contains("UpdateTime.eq(") && body.contains("UpdateTime.is_null()"),
                "{name} 必须同时支持有值/null 两种 update_time 快照"
            );
            assert!(
                body.contains("rows_affected"),
                "{name} 必须回传影响行数供调用方裁决"
            );
        }
        let zh = include_str!("../../locales/zh-CN.yml");
        let en = include_str!("../../locales/en-US.yml");
        assert!(zh.contains("conflict: 租户信息已被其他操作修改，请刷新后重试"));
        assert!(zh.contains("dept_conflict: 租户根部门已被其他操作修改，请刷新后重试"));
        assert!(en.contains(
            "conflict: Tenant information has been modified by another operation; please refresh and retry"
        ));
        assert!(en.contains(
            "dept_conflict: The tenant root department has been modified by another operation; please refresh and retry"
        ));
    }

    /// b578 真库语义：租户行在册/回收站与根部门的 update_time 快照 CAS 只在匹配且
    /// 存活/删除态正确时命中；陈旧快照、错态、重复提交均落败；NULL 快照路径必须可用。
    #[tokio::test]
    async fn b578_tenant_lifecycle_snapshot_cas_only_hits_matching_row() {
        use sea_orm::ConnectionTrait;

        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let t0 = chrono::NaiveDateTime::parse_from_str("2026-12-05 00:00:00", "%Y-%m-%d %H:%M:%S")
            .unwrap();
        let stale =
            chrono::NaiveDateTime::parse_from_str("2026-12-05 00:00:01", "%Y-%m-%d %H:%M:%S")
                .unwrap();
        let t1 = chrono::NaiveDateTime::parse_from_str("2026-12-05 00:00:10", "%Y-%m-%d %H:%M:%S")
            .unwrap();

        db.execute_unprepared(
            "INSERT INTO sys_tenant (tenant_id, tenant_code, tenant_name, status, \
             create_by, create_time, update_by, update_time, remark, del_flag) \
             VALUES (9201, 'b578_t9201', 'b578 租户A', '0', 'seed', \
             '2026-12-05 00:00:00', 'seed', '2026-12-05 00:00:00', '', '0')",
        )
        .await
        .expect("插入在册租户");
        db.execute_unprepared(
            "INSERT INTO sys_tenant (tenant_id, tenant_code, tenant_name, status, \
             create_by, create_time, update_by, update_time, remark, del_flag) \
             VALUES (9202, 'b578_t9202_del_9202', 'b578 租户B', '1', 'seed', \
             '2026-12-05 00:00:00', 'seed', '2026-12-05 00:00:00', '', '2')",
        )
        .await
        .expect("插入回收站租户");
        db.execute_unprepared(
            "INSERT INTO sys_tenant (tenant_id, tenant_code, tenant_name, status, \
             create_by, create_time, update_by, update_time, remark, del_flag) \
             VALUES (9203, 'b578_t9203', 'b578 租户C', '0', 'seed', \
             '2026-12-05 00:00:00', 'seed', NULL, '', '0')",
        )
        .await
        .expect("插入 NULL update_time 租户");
        for (dept_id, del_flag, update_time) in [
            ("9201", "'0'", "'2026-12-05 00:00:00'"),
            ("9202", "'2'", "'2026-12-05 00:00:00'"),
            ("9203", "NULL", "'2026-12-05 00:00:00'"),
        ] {
            db.execute_unprepared(&format!(
                "INSERT INTO sys_dept (dept_id, parent_id, dept_name, del_flag, tenant_id, update_time) \
                 VALUES ({dept_id}, 0, 'b578 部门{dept_id}', {del_flag}, 0, {update_time})"
            ))
            .await
            .expect("插入部门");
        }

        // 在册租户：陈旧快照 / 已删行 / 错态均不得命中
        assert_eq!(
            update_tenant_if_snapshot_unchanged(
                &db,
                9201,
                Some(stale),
                TenantActiveModel {
                    tenant_name: Set("stale".to_string()),
                    ..Default::default()
                },
            )
            .await
            .expect("陈旧快照"),
            0,
            "陈旧 update_time 快照必须落败"
        );
        assert_eq!(
            update_tenant_if_snapshot_unchanged(
                &db,
                9202,
                Some(t0),
                TenantActiveModel {
                    tenant_name: Set("revive".to_string()),
                    ..Default::default()
                },
            )
            .await
            .expect("已删行"),
            0,
            "在册 CAS 不得改写已删租户"
        );
        assert_eq!(
            update_tenant_if_snapshot_unchanged(
                &db,
                9203,
                Some(t0),
                TenantActiveModel {
                    tenant_name: Set("wrong-snapshot".to_string()),
                    ..Default::default()
                },
            )
            .await
            .expect("NULL 错快照"),
            0,
            "NULL update_time 行不得被有值快照命中"
        );
        // 匹配快照命中且推进 update_time；旧快照重复提交落败
        assert_eq!(
            update_tenant_if_snapshot_unchanged(
                &db,
                9201,
                Some(t0),
                TenantActiveModel {
                    tenant_name: Set("b578 租户A改".to_string()),
                    update_time: Set(Some(t1)),
                    update_by: Set(Some("op".to_string())),
                    ..Default::default()
                },
            )
            .await
            .expect("匹配快照"),
            1,
            "匹配快照必须命中一次"
        );
        assert_eq!(
            update_tenant_if_snapshot_unchanged(
                &db,
                9201,
                Some(t0),
                TenantActiveModel {
                    tenant_name: Set("replayed".to_string()),
                    ..Default::default()
                },
            )
            .await
            .expect("重复提交"),
            0,
            "同一快照第二次提交必须落败"
        );
        assert_eq!(
            update_tenant_if_snapshot_unchanged(
                &db,
                9203,
                None,
                TenantActiveModel {
                    tenant_name: Set("b578 租户C改".to_string()),
                    update_time: Set(Some(t1)),
                    ..Default::default()
                },
            )
            .await
            .expect("NULL 快照"),
            1,
            "update_time IS NULL 快照必须可用"
        );

        // 回收站租户：只命中 del_flag='2' 且快照一致；恢复后重复恢复落败
        assert_eq!(
            update_tenant_deleted_if_snapshot_unchanged(
                &db,
                9201,
                Some(t1),
                TenantActiveModel {
                    del_flag: Set(Some("0".to_string())),
                    ..Default::default()
                },
            )
            .await
            .expect("在册行"),
            0,
            "回收站 CAS 不得命中在册租户"
        );
        assert_eq!(
            update_tenant_deleted_if_snapshot_unchanged(
                &db,
                9202,
                Some(stale),
                TenantActiveModel {
                    del_flag: Set(Some("0".to_string())),
                    ..Default::default()
                },
            )
            .await
            .expect("回收站陈旧快照"),
            0,
            "回收站陈旧快照必须落败"
        );
        assert_eq!(
            update_tenant_deleted_if_snapshot_unchanged(
                &db,
                9202,
                Some(t0),
                TenantActiveModel {
                    del_flag: Set(Some("0".to_string())),
                    update_time: Set(Some(t1)),
                    ..Default::default()
                },
            )
            .await
            .expect("回收站匹配快照"),
            1,
            "回收站匹配快照必须恢复一次"
        );
        assert_eq!(
            update_tenant_deleted_if_snapshot_unchanged(
                &db,
                9202,
                Some(t0),
                TenantActiveModel {
                    del_flag: Set(Some("0".to_string())),
                    ..Default::default()
                },
            )
            .await
            .expect("回收站重复恢复"),
            0,
            "已恢复行再次恢复必须落败"
        );

        // 根部门：陈旧快照 / 已删行 / NULL 存活行判定
        let dept_am = |name: &str| sys_dept::ActiveModel {
            dept_name: Set(name.to_string()),
            update_time: Set(Some(t1)),
            ..Default::default()
        };
        assert_eq!(
            update_dept_if_snapshot_unchanged(&db, 9201, Some(stale), dept_am("stale"))
                .await
                .expect("部门陈旧快照"),
            0,
            "部门陈旧快照必须落败"
        );
        assert_eq!(
            update_dept_if_snapshot_unchanged(&db, 9202, Some(t0), dept_am("deleted"))
                .await
                .expect("部门已删"),
            0,
            "已删部门不得被根部门同步改写"
        );
        assert_eq!(
            update_dept_if_snapshot_unchanged(&db, 9203, Some(t0), dept_am("null-alive"))
                .await
                .expect("部门 NULL del_flag"),
            1,
            "del_flag IS NULL 的存活部门必须视为存活"
        );
        assert_eq!(
            update_dept_if_snapshot_unchanged(&db, 9201, Some(t0), dept_am("ok"))
                .await
                .expect("部门匹配快照"),
            1,
            "部门匹配快照必须命中一次"
        );
        assert_eq!(
            update_dept_if_snapshot_unchanged(&db, 9201, Some(t0), dept_am("replay"))
                .await
                .expect("部门重复提交"),
            0,
            "部门同一快照第二次提交必须落败"
        );
        let row = db
            .query_one_raw(sea_orm::Statement::from_string(
                db.get_database_backend(),
                "SELECT tenant_name FROM sys_tenant WHERE tenant_id = 9201".to_string(),
            ))
            .await
            .expect("回查")
            .expect("行存在");
        assert_eq!(
            row.try_get::<String>("", "tenant_name").unwrap(),
            "b578 租户A改",
            "陈旧请求不得覆盖已提交的新值"
        );
    }

    /// b475：租户状态 CAS 的真库语义——只有"期望旧态"匹配才跃迁；陈旧快照必须落败，
    /// 已删除行不得被命中；同一跃迁重复执行第二次也落败（幂等判据由此成立）。
    /// 形态与 `sys_job_service::cas_job_status_only_wins_from_expected_state` 同源。
    #[tokio::test]
    async fn cas_tenant_status_only_wins_from_expected_state() {
        use sea_orm::ConnectionTrait;

        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let repo = crate::repository::sys_tenant::SysTenantRepository::new(db.clone());
        let now = now_naive();
        for (id, status) in [(9101i64, "0"), (9102i64, "1")] {
            let sql = format!(
                "INSERT INTO sys_tenant (tenant_id, tenant_code, tenant_name, status, \
                 create_by, create_time, update_by, update_time, remark, del_flag) \
                 VALUES ({id}, 'b475_t{id}', 'b475 租户 {id}', '{status}', 'seed', \
                 '2026-12-05 00:00:00', 'seed', '2026-12-05 00:00:00', '', '0')"
            );
            db.execute_unprepared(&sql).await.expect("插入租户行");
        }

        // 期望态不符（陈旧快照）⇒ 不写
        assert!(
            !repo
                .cas_update_status(&db, 9101, "1", "0", "op", now)
                .await
                .expect("cas"),
            "旧态为 0 时以 from=1 发起必须落败"
        );
        // 期望态相符 ⇒ 跃迁成功
        assert!(
            repo.cas_update_status(&db, 9101, "0", "1", "op", now)
                .await
                .expect("cas"),
            "旧态匹配时 CAS 必须成功"
        );
        // 同一跃迁再来一次 ⇒ 落败（并发双方只有一方拿到吊销/踢线动作权）
        assert!(
            !repo
                .cas_update_status(&db, 9101, "0", "1", "op", now)
                .await
                .expect("cas"),
            "同一 from→to 第二次必须落败（幂等由调用方的重读判据兜住）"
        );
        // 已删除行不得被 CAS 命中
        db.execute_unprepared("UPDATE sys_tenant SET del_flag='2' WHERE tenant_id=9102")
            .await
            .expect("软删");
        assert!(
            !repo
                .cas_update_status(&db, 9102, "1", "0", "op", now)
                .await
                .expect("cas"),
            "已软删的租户不得被状态 CAS 改回"
        );

        let row = db
            .query_one_raw(sea_orm::Statement::from_string(
                db.get_database_backend(),
                "SELECT status, update_by FROM sys_tenant WHERE tenant_id = 9101".to_string(),
            ))
            .await
            .expect("回查")
            .expect("行存在");
        assert_eq!(
            row.try_get::<String>("", "status").unwrap(),
            "1",
            "终态必须是 CAS 成功写下的值"
        );
        assert_eq!(
            row.try_get::<String>("", "update_by").unwrap(),
            "op",
            "CAS 落笔时必须同时写审计列"
        );
    }

    /// b475 形状锁：`change_status` 必须先 CAS 拿跃迁权，落败后重读裁决
    /// （同态幂等 / 异态 409），且 CAS 落败路径**不得**执行吊销/踢线。
    /// 判据按函数体读（AGENTS ⑥：零捕获 ≠ 干净）；变异 = 摘掉 CAS 分支即红。
    #[test]
    fn tenant_change_status_gates_side_effects_behind_cas() {
        let src = include_str!("sys_tenant_service.rs");
        let body = crate::common::prod_scan::fn_body(src, "pub async fn change_status")
            .unwrap_or_else(|| panic!("change_status 函数体采集失败：改名必须同步改这里"));
        for needle in [
            "cas_update_status(",
            "if !won",
            "error.tenant.status_conflict",
            "revoke_tenant_pats_conn(txn",
        ] {
            assert!(
                body.contains(needle),
                "change_status 缺少 `{needle}`（CAS 闸/落败裁决/事务内吊销三要素）"
            );
        }
        // b682：CAS、落败裁决、吊销与事件入队同处一个事务闭包；
        // 吊销必须在事务内 `if !won` 落败裁决之后（即只在 CAS 胜出后执行）
        let cas_fail_at = body.find("if !won").expect("CAS 落败分支");
        let revoke_at = body
            .find("revoke_tenant_pats_conn(txn")
            .expect("事务内吊销");
        assert!(
            cas_fail_at < revoke_at,
            "PAT 吊销必须排在 CAS 落败裁决之后（跃迁权先于不可逆副作用）"
        );
        let enqueue_at = body.find("enqueue_envelope_conn(").expect("事务内事件入队");
        assert!(
            cas_fail_at < enqueue_at,
            "MQ 事件入队必须排在 CAS 落败裁决之后（落败不写事件）"
        );
        // 旧形状不得复活：无条件 update_conn 全量写（绕过 CAS）
        assert!(
            !body.contains("update_conn("),
            "change_status 不得再用无条件 update_conn 写状态（读旧快照+全量写正是本批修的竞态）"
        );
    }

    async fn b582_seed_package(
        db: &DatabaseConnection,
        id: i64,
        name: &str,
        del_flag: Option<&str>,
        update_time: Option<NaiveDateTime>,
        features: Option<&str>,
    ) {
        let t0 = chrono::NaiveDateTime::parse_from_str("2026-12-05 00:00:00", "%Y-%m-%d %H:%M:%S")
            .unwrap();
        PkgActiveModel {
            package_id: Set(id),
            package_name: Set(name.to_string()),
            menu_ids: Set(Some("1,2,3".to_string())),
            features: Set(features.map(|s| s.to_string())),
            default_account_count: Set(Some(9)),
            status: Set(Some("0".to_string())),
            del_flag: Set(del_flag.map(|s| s.to_string())),
            create_by: Set(Some("seed".to_string())),
            create_time: Set(Some(t0)),
            update_by: Set(Some("seed".to_string())),
            update_time: Set(update_time),
            remark: Set(Some("b582".to_string())),
        }
        .insert(db)
        .await
        .expect("seed sys_tenant_package");
        // before_save 宏会强制覆盖 update_time，这里用原始 SQL 回写测试期望的快照值/NULL。
        let sql = match update_time {
            Some(t) => format!(
                "UPDATE sys_tenant_package SET update_time = '{}' WHERE package_id = {id}",
                t.format("%Y-%m-%d %H:%M:%S")
            ),
            None => {
                format!("UPDATE sys_tenant_package SET update_time = NULL WHERE package_id = {id}")
            }
        };
        db.execute_unprepared(&sql)
            .await
            .expect("rewrite seed update_time");
    }

    async fn b582_cas_package(
        db: &DatabaseConnection,
        id: i64,
        snap: Option<NaiveDateTime>,
        feature: &str,
        time: Option<NaiveDateTime>,
    ) -> u64 {
        update_package_if_snapshot_unchanged(
            db,
            id,
            snap,
            PkgActiveModel {
                features: Set(Some(feature.to_string())),
                update_by: Set(Some("op".to_string())),
                update_time: Set(time),
                ..Default::default()
            },
        )
        .await
        .expect("package cas")
    }

    /// b582 真库语义：套餐能力位 CAS 只命存活且 update_time 快照一致的行；
    /// 陈旧快照、已软删行、错快照均落败，NULL 快照路径可用，且只改动显式列。
    #[tokio::test]
    async fn b582_package_features_snapshot_cas_only_hits_matching_row() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let t0 = chrono::NaiveDateTime::parse_from_str("2026-12-05 00:00:00", "%Y-%m-%d %H:%M:%S")
            .unwrap();
        let stale =
            chrono::NaiveDateTime::parse_from_str("2026-12-05 00:00:01", "%Y-%m-%d %H:%M:%S")
                .unwrap();
        let t1 = chrono::NaiveDateTime::parse_from_str("2026-12-05 00:00:10", "%Y-%m-%d %H:%M:%S")
            .unwrap();
        b582_seed_package(&db, 9501, "b582 套餐A", Some("0"), Some(t0), None).await;
        b582_seed_package(&db, 9502, "b582 套餐B", Some("2"), Some(t0), None).await;
        b582_seed_package(&db, 9503, "b582 套餐C", Some("0"), None, None).await;

        assert_eq!(
            b582_cas_package(&db, 9501, Some(stale), "stale", Some(t1)).await,
            0,
            "陈旧快照必须落败"
        );
        assert_eq!(
            b582_cas_package(&db, 9502, Some(t0), "revive", Some(t1)).await,
            0,
            "已软删套餐不得复活"
        );
        assert_eq!(
            b582_cas_package(&db, 9503, Some(t0), "wrong-null", Some(t1)).await,
            0,
            "NULL 快照行不得被有值快照命中"
        );
        assert_eq!(
            b582_cas_package(&db, 9503, None, "null-ok", Some(t1)).await,
            1,
            "update_time IS NULL 的存活套餐必须可命中"
        );
        assert_eq!(
            b582_cas_package(&db, 9501, Some(t0), "ok-feature", Some(t1)).await,
            1,
            "匹配快照必须命中一次"
        );
        assert_eq!(
            b582_cas_package(&db, 9501, Some(t0), "replayed", Some(t1)).await,
            0,
            "同一快照第二次必须落败"
        );

        let row = SysTenantPackage::find_by_id(9501)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            row.features.as_deref(),
            Some("ok-feature"),
            "陈旧请求不得覆盖已提交值"
        );
        assert_eq!(row.update_by.as_deref(), Some("op"));
        assert_eq!(row.update_time, Some(t1));
        assert_eq!(
            row.package_name, "b582 套餐A",
            "仅显式列写入，不得整行覆盖身份列"
        );
        assert_eq!(row.menu_ids.as_deref(), Some("1,2,3"));
        assert_eq!(row.default_account_count, Some(9));
        assert_eq!(row.status.as_deref(), Some("0"));
        assert_eq!(row.remark.as_deref(), Some("b582"));
    }

    /// b582 真服务链路：set_package_features 成功仅更新能力位/审计列并保留套餐其它列；
    /// 已软删套餐按不存在 404 处理且不写回复活。
    #[tokio::test]
    async fn b582_set_package_features_updates_only_feature_columns_and_rejects_deleted() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let t0 = chrono::NaiveDateTime::parse_from_str("2026-12-05 00:00:00", "%Y-%m-%d %H:%M:%S")
            .unwrap();
        for (id, del_flag) in [(9511i64, "0"), (9512i64, "2")] {
            PkgActiveModel {
                package_id: Set(id),
                package_name: Set(format!("b582 服务套餐 {id}")),
                menu_ids: Set(Some("1,2,3".to_string())),
                features: Set(Some("{\"backup.visibility\":\"view_only\"}".to_string())),
                default_account_count: Set(Some(9)),
                status: Set(Some("0".to_string())),
                del_flag: Set(Some(del_flag.to_string())),
                create_by: Set(Some("seed".to_string())),
                create_time: Set(Some(t0)),
                update_by: Set(Some("seed".to_string())),
                update_time: Set(Some(t0)),
                remark: Set(Some("b582".to_string())),
            }
            .insert(&db)
            .await
            .expect("seed package");
        }
        let store: Arc<dyn SharedStore> =
            Arc::new(crate::shared_store::LocalStore::new(db.clone()));
        let svc = SysTenantService::new(db.clone(), store);

        let dto = PackageFeaturesUpdateDto {
            package_id: 9511,
            features: HashMap::new(),
        };
        let vo = svc
            .set_package_features(dto, "b582_admin", 0)
            .await
            .expect("设置能力位成功");
        assert_eq!(vo.package_id, 9511);
        let row = SysTenantPackage::find_by_id(9511)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.features, None, "全默认能力位应落 NULL");
        assert_eq!(row.update_by.as_deref(), Some("b582_admin"));
        assert!(row.update_time.expect("update_time 已推进") > t0);
        assert_eq!(row.package_name, "b582 服务套餐 9511");
        assert_eq!(row.menu_ids.as_deref(), Some("1,2,3"));
        assert_eq!(row.default_account_count, Some(9));
        assert_eq!(row.status.as_deref(), Some("0"));
        assert_eq!(row.del_flag.as_deref(), Some("0"));

        let deleted = SysTenantPackage::find_by_id(9512)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        let err = svc
            .set_package_features(
                PackageFeaturesUpdateDto {
                    package_id: 9512,
                    features: HashMap::new(),
                },
                "b582_admin",
                0,
            )
            .await
            .expect_err("已软删套餐必须 404");
        assert_eq!(err.code, 404);
        let after = SysTenantPackage::find_by_id(9512)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after, deleted, "已软删套餐不得被写回或改 update_time");

        let missing = svc
            .package_features(999_999, 0)
            .await
            .expect_err("缺套餐 404");
        assert_eq!(missing.code, 404);
    }

    /// b582 形状锁：套餐能力位写必须走快照 CAS + 存活过滤，禁止整行 update；
    /// 缺失套餐统一使用套餐专属文案。
    #[test]
    fn b582_package_features_write_uses_snapshot_cas_and_conflict_guard() {
        let src = include_str!("sys_tenant_service.rs");
        let body = crate::common::prod_scan::fn_body(src, "pub async fn set_package_features")
            .expect("set_package_features 函数体采集失败");
        for needle in [
            "snapshot_update_time",
            "update_package_if_snapshot_unchanged(",
            "error.tenant.package_conflict",
            "error.tenant.package_not_found",
            "del_flag_alive_condition(",
        ] {
            assert!(
                body.contains(needle),
                "set_package_features 缺少 `{needle}`"
            );
        }
        assert!(
            !body.contains("SysTenantPackage::update("),
            "禁止整行 update（按主键无条件覆盖并发写入并复活已删套餐）"
        );
        assert!(
            !body.contains("PkgActiveModel = package.into()"),
            "禁止从旧快照整行构造 ActiveModel"
        );
        let helper =
            crate::common::prod_scan::fn_body(src, "async fn update_package_if_snapshot_unchanged")
                .expect("update_package_if_snapshot_unchanged 函数体采集失败");
        for needle in [
            "SysTenantPackage::update_many()",
            "PkgColumn::UpdateTime.eq(t)",
            "PkgColumn::UpdateTime.is_null()",
            "del_flag_alive_condition(",
        ] {
            assert!(helper.contains(needle), "套餐 CAS 辅助缺少 `{needle}`");
        }
        let load = crate::common::prod_scan::fn_body(src, "async fn load_package")
            .expect("load_package 函数体采集失败");
        assert!(load.contains("error.tenant.package_not_found"));
        assert!(!load.contains("error.tenant.not_found"));
        let zh = include_str!("../../locales/zh-CN.yml");
        let en = include_str!("../../locales/en-US.yml");
        assert!(zh.contains("package_conflict: 套餐能力位配置已被其他操作修改，请刷新后重试"));
        assert!(zh.contains("package_not_found: 指定套餐不存在或已停用"));
        assert!(en.contains(
            "package_conflict: Package feature settings have been modified by another operation; please refresh and retry"
        ));
    }

    /// b655：非 HTTP 旁路门禁的运行时三态判定（Active / Grace / Disabled）与写门禁
    /// `ensure_tenant_active` 共用 `project_runtime_state`，覆盖正常、宽限期、停用、
    /// 超期、脏状态、已删除与不存在的租户，平台租户 0 恒 Active。
    #[tokio::test]
    async fn b655_runtime_state_gate_covers_three_states_and_fail_closed() {
        use sea_orm::ConnectionTrait;
        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let store: Arc<dyn crate::shared_store::SharedStore> =
            Arc::new(crate::shared_store::LocalStore::new(db.clone()));
        let svc = SysTenantService::new(db.clone(), store);
        let now = crate::common::datetime::now_naive();
        let fmt = |dt: chrono::NaiveDateTime| dt.format("%Y-%m-%d %H:%M:%S").to_string();
        let future = fmt(now + chrono::Duration::days(30));
        let grace_exp = fmt(now - chrono::Duration::days(1));
        let past = fmt(now - chrono::Duration::days(30));
        for (id, status, expire, del_flag) in [
            (9311, "'0'", format!("'{future}'"), "'0'"),
            (9312, "'0'", format!("'{grace_exp}'"), "'0'"),
            (9313, "'1'", "NULL".to_string(), "'0'"),
            (9314, "'0'", format!("'{past}'"), "'0'"),
            (9315, "'0'", "NULL".to_string(), "'2'"),
            (9317, "'9'", "NULL".to_string(), "'0'"),
        ] {
            db.execute_unprepared(&format!(
                "INSERT INTO sys_tenant (tenant_id, tenant_code, tenant_name, status, expire_time, \
                 create_by, create_time, update_by, update_time, remark, del_flag) \
                 VALUES ({id}, 'b655_t{id}', 'b655 租户{id}', {status}, {expire}, 'seed', \
                 '2026-12-05 00:00:00', 'seed', '2026-12-05 00:00:00', '', {del_flag})"
            ))
            .await
            .expect("插入测试租户");
        }
        assert_eq!(
            svc.resolve_runtime_state(9311).await.expect("正常租户"),
            TenantRuntimeState::Active
        );
        assert!(svc.ensure_tenant_active(9311).await.is_ok());
        assert_eq!(
            svc.resolve_runtime_state(9312).await.expect("宽限期租户"),
            TenantRuntimeState::Grace
        );
        assert_eq!(
            svc.ensure_tenant_active(9312)
                .await
                .expect_err("宽限期只读拒绝后台写")
                .code,
            403
        );
        for id in [9313, 9314, 9315, 9317, 999_999] {
            let state = match svc.resolve_runtime_state(id).await {
                Ok(state) => state,
                Err(err) => {
                    assert_eq!(err.code, 403, "租户 {id} 应 fail-closed 403");
                    continue;
                }
            };
            assert_eq!(
                state,
                TenantRuntimeState::Disabled,
                "租户 {id} 必须判为 Disabled"
            );
            assert_eq!(
                svc.ensure_tenant_active(id)
                    .await
                    .expect_err("停用租户拒绝后台写")
                    .code,
                403
            );
        }
        assert_eq!(
            svc.resolve_runtime_state(0).await.expect("平台租户"),
            TenantRuntimeState::Active
        );
        assert!(svc.ensure_tenant_active(0).await.is_ok());
    }

    /// b655 形状锁：所有绕过 HTTP 鉴权中间件的旁路入口（公开下载、异步导入/导出 worker、
    /// 订阅调度/通知、SCIM、OAuth 回调/登录完成）都必须调用租户运行时门禁，且同步用户导入
    /// 覆盖更新必须复用 `ensure_module_update_permission`（PAT scope 同口径）。
    /// 每个断言失败即点名对应旁路，防止新增同类通道漏接。
    #[test]
    fn b655_non_http_bypass_channels_call_tenant_runtime_gate() {
        let body = |src: &str, sig: &str| {
            crate::common::prod_scan::fn_body(src, sig)
                .unwrap_or_else(|| panic!("采集失败：找不到函数 {sig}"))
        };
        let auth = include_str!("auth_service.rs");
        assert!(
            body(auth, "pub async fn oauth_finalize_login")
                .contains("resolve_login_state(user.tenant_id)"),
            "OAuth 登录完成必须校验租户运行时状态"
        );
        let oauth = include_str!("sys_oauth_service.rs");
        let oauth_cb = body(oauth, "pub async fn oauth_callback");
        assert!(
            oauth_cb.contains("resolve_runtime_state_observed(")
                && oauth_cb.contains("TenantGateChannel::OauthCallback")
                && oauth_cb.contains("TenantGateDecision::Rejected"),
            "OAuth 回调必须校验供应商租户状态并记录脱敏门禁指标"
        );
        assert!(
            oauth_cb.contains("ensure_tenant_active_observed(")
                && oauth_cb.contains("TenantGateChannel::OauthCallback"),
            "OAuth 自动建号（写）必须要求租户 Active 并记录脱敏门禁指标"
        );
        let scim = include_str!("../handler/scim_handler.rs");
        let scim_check = body(scim, "async fn check_access");
        assert!(
            scim_check.contains("resolve_runtime_state_observed(")
                && scim_check.contains("TenantGateChannel::ScimAccess"),
            "SCIM 公开通道必须校验租户运行时状态并记录脱敏门禁指标"
        );
        let share = include_str!("download_share_service.rs");
        assert!(
            body(share, "pub async fn resolve_public_download")
                .contains("TenantGateChannel::PublicDownload")
                && body(share, "pub async fn resolve_public_download")
                    .contains("resolve_runtime_state_observed("),
            "公开下载必须校验分享人租户运行时状态并记录脱敏门禁指标"
        );
        let preset = include_str!("export_preset_service.rs");
        let sub_run = body(preset, "async fn run_subscription_for_user(");
        assert!(
            sub_run.contains("resolve_runtime_state_observed(")
                && sub_run.contains("ensure_tenant_active_observed(")
                && sub_run.contains("TenantGateChannel::ExportPreset"),
            "订阅调度/手动运行必须校验租户运行时状态并记录脱敏门禁指标"
        );
        assert!(
            body(preset, "async fn notify_one_subscription(")
                .contains("TenantGateChannel::ExportNotify"),
            "订阅通知必须校验租户运行时状态并记录脱敏门禁指标"
        );
        assert!(
            body(
                include_str!("async_import_service.rs"),
                "async fn execute_job("
            )
            .contains("TenantGateChannel::AsyncImport"),
            "异步导入 worker 必须校验租户运行时状态并记录脱敏门禁指标"
        );
        assert!(
            body(
                include_str!("async_export_service.rs"),
                "async fn execute_job("
            )
            .contains("TenantGateChannel::AsyncExport"),
            "异步导出 worker 必须校验租户运行时状态并记录脱敏门禁指标"
        );
        let user_handler = include_str!("../handler/sys_user_handler.rs");
        assert!(
            body(user_handler, "pub async fn import_data(")
                .contains("ensure_module_update_permission"),
            "同步用户导入覆盖更新必须复用异步导入同一权限判据"
        );
    }

    /// b656：后台批处理候选层使用的 Active 租户清单必须与运行时三态同一状态机：
    /// 只含平台 0 与 Active 租户；Grace/Disabled/超期/脏状态/软删租户一律不进清单，
    /// 防止停用租户的积压行占满批次配额（内存过滤会饿死活租户）。
    #[tokio::test]
    async fn b656_active_tenant_ids_excludes_non_active_tenants() {
        use sea_orm::ConnectionTrait;
        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let store: Arc<dyn crate::shared_store::SharedStore> =
            Arc::new(crate::shared_store::LocalStore::new(db.clone()));
        let svc = SysTenantService::new(db.clone(), store);
        let now = crate::common::datetime::now_naive();
        let fmt = |dt: chrono::NaiveDateTime| dt.format("%Y-%m-%d %H:%M:%S").to_string();
        let future = fmt(now + chrono::Duration::days(30));
        let grace_exp = fmt(now - chrono::Duration::days(1));
        for (id, status, expire, del_flag) in [
            (9421, "'0'", format!("'{future}'"), "'0'"),
            (9422, "'0'", format!("'{grace_exp}'"), "'0'"),
            (9423, "'1'", "NULL".to_string(), "'0'"),
            (9424, "'0'", "NULL".to_string(), "'2'"),
            (9425, "'9'", "NULL".to_string(), "'0'"),
        ] {
            db.execute_unprepared(&format!(
                "INSERT INTO sys_tenant (tenant_id, tenant_code, tenant_name, status, expire_time, \
                 create_by, create_time, update_by, update_time, remark, del_flag) \
                 VALUES ({id}, 'b656_t{id}', 'b656 租户{id}', {status}, {expire}, 'seed', \
                 '2026-12-05 00:00:00', 'seed', '2026-12-05 00:00:00', '', {del_flag})"
            ))
            .await
            .expect("插入测试租户");
        }
        let ids = svc.active_tenant_ids().await.expect("读取 Active 租户清单");
        assert!(ids.contains(&0), "平台租户 0 必须恒在 Active 清单内");
        assert!(ids.contains(&9421), "正常租户必须在 Active 清单内");
        for inactive in [9422, 9423, 9424, 9425] {
            assert!(
                !ids.contains(&inactive),
                "非 Active 租户 {inactive} 不得进入后台候选清单"
            );
        }
    }

    /// b656 形状锁：后台任务与平台代管旁路的租户运行态门禁不得回退——
    /// 报表订阅（定时/手动）、sys_job（定时/手动共用执行入口）、消息重试（定时/人工）、
    /// 流程超时扫描、WebHook 失败重试都必须过同一 `ensure_tenant_active` / `active_tenant_ids` 判据。
    #[test]
    fn b656_background_tenant_gates_cover_scheduler_report_msg_flow_webhook() {
        let body = |src: &str, sig: &str| {
            crate::common::prod_scan::fn_body(src, sig)
                .unwrap_or_else(|| panic!("采集失败：找不到函数 {sig}"))
        };
        let sched = include_str!("../scheduler/mod.rs");
        let helper = body(sched, "async fn ensure_job_tenant_active(");
        assert!(
            helper.contains("ensure_tenant_active_observed(")
                && helper.contains("TenantGateChannel::SchedulerJob"),
            "调度任务租户门禁辅助函数必须调用带脱敏指标的 ensure_tenant_active_observed"
        );
        let exec = body(sched, "async fn execute_with_logging(");
        assert!(
            exec.contains("ensure_job_tenant_active(")
                && exec.contains("TenantGateDecision::Rejected"),
            "execute_with_logging 必须在取锁/执行前统一校验任务所属租户并记录 Rejected"
        );
        let add = body(sched, "pub async fn add_job(");
        assert!(
            add.contains("ensure_job_tenant_active(")
                && add.contains("TenantGateDecision::Skipped"),
            "cron 触发闭包必须在派发前预检租户状态并记录 Skipped"
        );

        let report = include_str!("sys_report_service.rs");
        let due = body(report, "pub async fn run_due_subscriptions(");
        assert!(
            due.contains("ensure_tenant_active_observed(")
                && due.contains("TenantGateChannel::ReportSubscription")
                && due.contains("TenantGateDecision::Skipped"),
            "报表订阅定时推送必须按租户分组预检运行态并记录 Skipped"
        );
        let locked = body(report, "async fn run_subscription_locked(");
        assert!(
            locked.contains("ensure_tenant_active_observed(")
                && locked.contains("TenantGateChannel::ReportSubscription")
                && locked.contains("TenantGateDecision::Rejected"),
            "报表订阅执行体必须再判 Active（覆盖手动平台代管与调度竞态）并记录 Rejected"
        );

        let msg = include_str!("sys_msg_service.rs");
        let pending = body(msg, "pub async fn retry_pending(");
        assert!(
            pending.contains("active_tenant_ids_observed(")
                && pending.contains("TenantGateChannel::MsgRetry")
                && pending.contains("find_pending_retry(")
                && pending.contains("&active_tenant_ids"),
            "消息定时重试必须在候选查询层按 Active 租户清单过滤并记录跳过指标"
        );
        let msg_manual = body(msg, "pub async fn retry_logs(");
        assert!(
            msg_manual.contains("ensure_tenant_active_observed(")
                && msg_manual.contains("TenantGateChannel::MsgRetry")
                && msg_manual.contains("TenantGateDecision::Rejected"),
            "消息人工重试必须校验目标租户 Active 并记录 Rejected"
        );

        let hook = include_str!("sys_web_hook_service.rs");
        let hook_wrapper = body(hook, "pub async fn retry_logs(");
        // b658：人工重试的唯一实现沉到 retry_logs_report；retry_logs 只做计数委托。
        // 租户门禁必须在唯一实现内（并覆盖批量死信重放路径），而不是留在已变薄的包装层。
        assert!(
            hook_wrapper.contains("retry_logs_report("),
            "WebHook retry_logs 必须委托给唯一实现 retry_logs_report"
        );
        let hook_manual = body(hook, "pub async fn retry_logs_report(");
        assert!(
            hook_manual.contains("ensure_tenant_active_observed(")
                && hook_manual.contains("TenantGateChannel::WebhookRetry")
                && hook_manual.contains("TenantGateDecision::Rejected"),
            "WebHook 失败重试必须校验目标租户 Active 并记录 Rejected"
        );

        let flow = include_str!("sys_flow_service.rs");
        let flow_scan = body(flow, "pub async fn scan_timeouts_with_redis(");
        assert!(
            flow_scan.contains("active_tenant_ids_observed(")
                && flow_scan.contains("TenantGateChannel::FlowTimeoutScan")
                && flow_scan.contains(
                    "find_timeout_candidates(now, escalate_cutoff, limit, &active_tenant_ids)"
                ),
            "流程超时扫描必须在候选查询层按 Active 租户清单过滤并记录跳过指标"
        );
    }

    /// b657：带观测门禁的所有结局（allowed / skipped / rejected + active/grace/disabled/
    /// missing/read_error）都必须真实写入脱敏计数族，且错误码/状态投影与旧入口完全一致。
    #[tokio::test]
    async fn b657_observed_tenant_gates_record_sanitized_metric_outcomes() {
        use crate::common::tenant::{TenantGateChannel, TenantGateDecision, TenantGateReason};
        use crate::observability::metrics::MetricsRegistry;
        use sea_orm::ConnectionTrait;

        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let store: Arc<dyn crate::shared_store::SharedStore> =
            Arc::new(crate::shared_store::LocalStore::new(db.clone()));
        let svc = SysTenantService::new(db.clone(), store);
        let now = crate::common::datetime::now_naive();
        let fmt = |dt: chrono::NaiveDateTime| dt.format("%Y-%m-%d %H:%M:%S").to_string();
        let future = fmt(now + chrono::Duration::days(30));
        let grace_exp = fmt(now - chrono::Duration::days(1));
        for (id, status, expire, del_flag) in [
            (9501, "'0'", format!("'{future}'"), "'0'"),
            (9502, "'0'", format!("'{grace_exp}'"), "'0'"),
            (9503, "'1'", "NULL".to_string(), "'0'"),
            (9504, "'0'", "NULL".to_string(), "'2'"),
        ] {
            db.execute_unprepared(&format!(
                "INSERT INTO sys_tenant (tenant_id, tenant_code, tenant_name, status, expire_time, \
                 create_by, create_time, update_by, update_time, remark, del_flag) \
                 VALUES ({id}, 'b657_t{id}', 'b657 租户{id}', {status}, {expire}, 'seed', \
                 '2026-12-05 00:00:00', 'seed', '2026-12-05 00:00:00', '', {del_flag})"
            ))
            .await
            .expect("插入测试租户");
        }
        let reg = MetricsRegistry::global();

        let c = |ch, d, r| reg.tenant_gate_count(ch, d, r);
        let before_active = c(
            TenantGateChannel::AsyncExport,
            TenantGateDecision::Allowed,
            TenantGateReason::Active,
        );
        assert!(
            svc.ensure_tenant_active_observed(
                TenantGateChannel::AsyncExport,
                TenantGateDecision::Skipped,
                9501
            )
            .await
            .is_ok()
        );
        assert_eq!(
            c(
                TenantGateChannel::AsyncExport,
                TenantGateDecision::Allowed,
                TenantGateReason::Active
            ),
            before_active + 1,
            "Active 租户应记 allowed/active"
        );

        let before_grace = c(
            TenantGateChannel::AsyncImport,
            TenantGateDecision::Skipped,
            TenantGateReason::Grace,
        );
        let grace_err = svc
            .ensure_tenant_active_observed(
                TenantGateChannel::AsyncImport,
                TenantGateDecision::Skipped,
                9502,
            )
            .await
            .expect_err("Grace 租户拒绝后台写");
        assert_eq!(grace_err.code, 403);
        assert_eq!(
            c(
                TenantGateChannel::AsyncImport,
                TenantGateDecision::Skipped,
                TenantGateReason::Grace
            ),
            before_grace + 1,
            "Grace 租户应记 skipped/grace"
        );

        let before_disabled = c(
            TenantGateChannel::ExportPreset,
            TenantGateDecision::Skipped,
            TenantGateReason::Disabled,
        );
        let disabled_err = svc
            .ensure_tenant_active_observed(
                TenantGateChannel::ExportPreset,
                TenantGateDecision::Skipped,
                9503,
            )
            .await
            .expect_err("Disabled 租户拒绝后台写");
        assert_eq!(disabled_err.code, 403);
        assert_eq!(
            c(
                TenantGateChannel::ExportPreset,
                TenantGateDecision::Skipped,
                TenantGateReason::Disabled
            ),
            before_disabled + 1,
            "Disabled 租户应记 skipped/disabled"
        );

        let before_missing = c(
            TenantGateChannel::ExportNotify,
            TenantGateDecision::Skipped,
            TenantGateReason::Missing,
        );
        let missing_err = svc
            .ensure_tenant_active_observed(
                TenantGateChannel::ExportNotify,
                TenantGateDecision::Skipped,
                999_998,
            )
            .await
            .expect_err("不存在租户 fail-closed 403");
        assert_eq!(missing_err.code, 403);
        assert_eq!(
            c(
                TenantGateChannel::ExportNotify,
                TenantGateDecision::Skipped,
                TenantGateReason::Missing
            ),
            before_missing + 1,
            "不存在/软删租户应记 skipped/missing（不混入 disabled）"
        );

        let before_grace_allowed = c(
            TenantGateChannel::OauthCallback,
            TenantGateDecision::Allowed,
            TenantGateReason::Grace,
        );
        assert_eq!(
            svc.resolve_runtime_state_observed(
                TenantGateChannel::OauthCallback,
                TenantGateDecision::Rejected,
                true,
                9502,
            )
            .await
            .expect("读放行类旁路允许 Grace"),
            TenantRuntimeState::Grace
        );
        assert_eq!(
            c(
                TenantGateChannel::OauthCallback,
                TenantGateDecision::Allowed,
                TenantGateReason::Grace
            ),
            before_grace_allowed + 1,
            "allow_grace=true 时 Grace 应记 allowed/grace"
        );

        let before_list_active = c(
            TenantGateChannel::FlowTimeoutScan,
            TenantGateDecision::Allowed,
            TenantGateReason::Active,
        );
        let before_list_grace = c(
            TenantGateChannel::FlowTimeoutScan,
            TenantGateDecision::Skipped,
            TenantGateReason::Grace,
        );
        let before_list_disabled = c(
            TenantGateChannel::FlowTimeoutScan,
            TenantGateDecision::Skipped,
            TenantGateReason::Disabled,
        );
        let ids = svc
            .active_tenant_ids_observed(TenantGateChannel::FlowTimeoutScan)
            .await
            .expect("读取 Active 租户清单");
        assert!(ids.contains(&0) && ids.contains(&9501));
        assert!(!ids.contains(&9502) && !ids.contains(&9503) && !ids.contains(&9504));
        assert_eq!(
            c(
                TenantGateChannel::FlowTimeoutScan,
                TenantGateDecision::Allowed,
                TenantGateReason::Active
            ),
            before_list_active + ids.len() as u64,
            "清单过滤每个 Active（含平台 0）各记一条 allowed/active"
        );
        assert!(
            c(
                TenantGateChannel::FlowTimeoutScan,
                TenantGateDecision::Skipped,
                TenantGateReason::Grace
            ) > before_list_grace,
            "Grace 租户在清单过滤中记 skipped/grace"
        );
        assert!(
            c(
                TenantGateChannel::FlowTimeoutScan,
                TenantGateDecision::Skipped,
                TenantGateReason::Disabled
            ) > before_list_disabled,
            "Disabled 租户在清单过滤中记 skipped/disabled"
        );

        // 读取租户事实失败：记 read_error 并原样上抛（fail-closed，不得回退成放行）。
        let before_read_error = c(
            TenantGateChannel::ReportSubscription,
            TenantGateDecision::Skipped,
            TenantGateReason::ReadError,
        );
        db.close().await.expect("关闭测试库连接");
        assert!(
            svc.ensure_tenant_active_observed(
                TenantGateChannel::ReportSubscription,
                TenantGateDecision::Skipped,
                9501,
            )
            .await
            .is_err()
        );
        assert_eq!(
            c(
                TenantGateChannel::ReportSubscription,
                TenantGateDecision::Skipped,
                TenantGateReason::ReadError
            ),
            before_read_error + 1,
            "租户事实读失败应记 skipped/read_error"
        );
    }
}
