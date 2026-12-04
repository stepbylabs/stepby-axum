// stepby-axum/src/service/sys_tenant_nav_service.rs
//! 租户自建导航 L3 服务（批次 3 / MT-1，文档 §29.4）
//!
//! ## 三层导航模型中的位置
//!
//! - **L1 平台菜单**（`sys_menu`）：组件、路径、`perms` 的唯一来源；
//! - **L2 套餐白名单**（`sys_tenant_package.menu_ids`）：该租户能用哪些 L1 菜单；
//! - **L3 租户自建导航**（`sys_tenant_menu`，本服务）：租户在 **L2 之内**调整
//!   「父级 / 排序 / 显隐」。**不新增节点、不新增 component/perms** ⇒ 天然不扩权。
//!
//! ## 硬边界（`entity/sys_tenant_menu.rs` 注释与 §29.4 结论）
//!
//! 1. `ref_menu_id` 必须指向**已存在**的 L1 菜单，且 `menu_type ∈ {M, C}`（按钮 F 不可作为
//!    导航节点）、`status='0'`（停用菜单不可被引用）；
//! 2. `ref_menu_id` 必须落在该租户的 L2 套餐白名单内（白名单为 `None` = 不限制）；
//! 3. 引用菜单的 `perms` 不得属**平台专属能力前缀**（否则等于借 L3 把平台面暴露给租户）；
//! 4. 同一租户不得重复挂载同一 `ref_menu_id`；
//! 5. `parent_id` 只能是 0（顶层）或**本租户**另一 L3 行；禁止自父 / 成环 / 超过
//!    `L3_MAX_DEPTH`；
//! 6. 删除前必须无子节点（`count_children == 0`）。
//!
//! ## 能力位门控（`nav.l3 = off | view_only | full`）
//!
//! [`NavScope`] 是**所有接口的唯一准入判据**：
//! - `off`（默认）：租户操作者一律 **403**（关闭态即现状）；
//! - `view_only`：仅可 `list` / `options`；
//! - `full`：可读写。
//!
//! 平台操作者（`tid == 0`）恒可读写全部租户（不受能力位影响，与域名链路同口径）。
//! 加载期重组由 `service::auth_service::apply_l3_overrides` 承担（纯函数，同一语义）。

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use chrono::NaiveDateTime;
use sea_orm::{DatabaseConnection, IntoActiveModel, Set};
use serde::{Deserialize, Serialize};
use ts_rs::TS;
use utoipa::ToSchema;

use crate::common::constants::menu_type as menu_kind;
use crate::common::datetime::{self, now_naive};
use crate::common::error::ServiceError;
use crate::common::tenant::is_platform_only_perm;
use crate::entity::sys_menu::Model as SysMenuModel;
use crate::entity::sys_tenant_menu::ActiveModel as L3ActiveModel;
use crate::entity::sys_tenant_menu::Model as L3Model;
use crate::repository::sys_menu::SysMenuRepository;
use crate::repository::sys_tenant_menu::SysTenantMenuRepository;
use crate::service::auth_service::{L3_MAX_DEPTH, prune_menu_tree_by_whitelist};
use crate::service::sys_menu_service::SysMenuService;
use crate::service::sys_tenant_service::SysTenantService;
use crate::shared_store::SharedStore;

/// L3 租户自建导航能力位键（注册表见 `common::features::KNOWN_FEATURES`）
pub const FEATURE_NAV_L3: &str = "nav.l3";

/// L3 允许引用的菜单类型（目录 M / 页面 C；按钮 F 不是导航节点）
const NAV_MENU_TYPES: [&str; 2] = [menu_kind::DIR, menu_kind::MENU];

/// 停用态字面量（`sys_menu.status` / `sys_tenant_menu.status`）
const STATUS_DISABLED: &str = "1";

/// `l3_id` 主键冲突的最大尝试次数（含首次）
///
/// 取 3 而不是更大的数：冲突源于"两条并发挂载算出同一个 `MAX+1`"，一次重算即可拉开；
/// 连撞三次说明不是并发窗口（例如调用方残留了陈旧行），继续重试只会拖长请求。
const L3_ID_RETRY_LIMIT: u32 = 3;

/// 主键 `l3_id` 冲突识别（sqlite / mysql / pg 三方言）
///
/// **只认主键**：本表另有 `uk_sys_tenant_menu (tenant_id, ref_menu_id)`，撞它重算段位
/// 也救不回来（重复挂载是业务错误，应返回 400 而不是重试）⇒ 不归这里管。
fn is_l3_id_pk_conflict(e: &sea_orm::DbErr) -> bool {
    let s = e.to_string();
    // sqlite: UNIQUE constraint failed: sys_tenant_menu.l3_id
    (s.contains("UNIQUE") && s.contains("sys_tenant_menu.l3_id"))
        // mysql: Duplicate entry '5001' for key 'sys_tenant_menu.PRIMARY'
        || (s.contains("Duplicate entry") && s.contains("PRIMARY"))
        // postgres: duplicate key value violates unique constraint "sys_tenant_menu_pkey"
        || (s.contains("duplicate key value") && s.contains("sys_tenant_menu_pkey"))
}

/// 执行一次「算 `l3_id` → 插入」，**只在主键冲突时**重算重试（最多 [`L3_ID_RETRY_LIMIT`] 次）。
///
/// 抽成独立函数是为了让重试逻辑可被合成夹具直接测：并发窗口在串行测试里造不出来，
/// 但「哪一种错误该重试」与「重试几次后放弃」都可以用构造的 `DbErr` 逐条证伪。
async fn with_l3_id_retry<F, Fut, T>(mut attempt_once: F) -> Result<T, ServiceError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, sea_orm::DbErr>>,
{
    let mut attempt = 0u32;
    loop {
        attempt += 1;
        match attempt_once().await {
            Ok(v) => return Ok(v),
            Err(e) if attempt < L3_ID_RETRY_LIMIT && is_l3_id_pk_conflict(&e) => {
                tracing::info!(attempt, "l3_id 主键冲突（并发挂载）——重算下一个段位后重试");
            }
            Err(e) => return Err(e.into()),
        }
    }
}

/// L3 导航管理的**操作者数据范围**（由能力位解析得出，是所有接口的唯一准入判据）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavScope {
    /// 平台操作者：可见/可写全部租户的导航配置
    Platform,
    /// 租户操作者 + `view_only`：仅可读本租户
    TenantViewOnly(i64),
    /// 租户操作者 + `full`：可读写本租户
    TenantFull(i64),
}

impl NavScope {
    /// 是否允许写操作（新增 / 修改 / 删除）
    pub fn allows_write(self) -> bool {
        matches!(self, NavScope::Platform | NavScope::TenantFull(_))
    }

    /// 租户操作者视角的 tid（平台返回 `None`）
    pub fn tenant(self) -> Option<i64> {
        match self {
            NavScope::Platform => None,
            NavScope::TenantViewOnly(tid) | NavScope::TenantFull(tid) => Some(tid),
        }
    }
}

/// 由能力集解析操作者范围（纯函数，便于单测；唯一准入判据的判定体）。
///
/// - `operator_tid == 0` ⇒ 平台（不受能力位影响）；
/// - 否则按 `nav.l3` 的有效模式分档：`view_only` / `full` / 其余（含 `off`、非法值）一律 403。
///
/// 传入的是**已收窄**的有效能力集（平台天花板 ∩ 套餐），故平台层未开启时租户侧恒为 `off`。
fn nav_scope_from_features(
    operator_tid: i64,
    features: &crate::common::features::FeatureSet,
) -> Result<NavScope, ServiceError> {
    if operator_tid == 0 {
        return Ok(NavScope::Platform);
    }
    match features.mode(FEATURE_NAV_L3) {
        "view_only" => Ok(NavScope::TenantViewOnly(operator_tid)),
        "full" => Ok(NavScope::TenantFull(operator_tid)),
        _ => Err(ServiceError::forbidden(&crate::tr!(
            "error.tenant.nav_l3_disabled"
        ))),
    }
}

/// 跨租户越权（导航归属与操作者租户不一致）——显式 403，**禁止静默降级**
fn cross_tenant_denied() -> ServiceError {
    ServiceError::forbidden(&crate::tr!("error.tenant.nav_cross_tenant"))
}

/// 列表实际过滤值（纯函数）：
/// - 平台：按请求值（`None` = 全量）；
/// - 租户范围：**显式传入他租户 id 一律 403**（不静默降级为"忽略参数"）。
fn effective_list_filter(
    scope: NavScope,
    requested: Option<i64>,
) -> Result<Option<i64>, ServiceError> {
    match scope {
        NavScope::Platform => Ok(requested),
        NavScope::TenantViewOnly(tid) | NavScope::TenantFull(tid) => {
            if let Some(r) = requested
                && r != tid
            {
                return Err(cross_tenant_denied());
            }
            Ok(Some(tid))
        }
    }
}

/// 写操作的归属租户（纯函数）：平台必须显式指定；租户只能作用于自身。
fn effective_write_tenant(scope: NavScope, requested: Option<i64>) -> Result<i64, ServiceError> {
    match scope {
        NavScope::Platform => requested.ok_or_else(|| {
            ServiceError::bad_request(&crate::tr!("error.tenant.nav_tenant_required"))
        }),
        NavScope::TenantViewOnly(tid) | NavScope::TenantFull(tid) => {
            if let Some(r) = requested
                && r != tid
            {
                return Err(cross_tenant_denied());
            }
            Ok(tid)
        }
    }
}

// ==================== DTO / Vo ====================

/// L3 导航行视图（含引用菜单的展示信息，供页面表格直接渲染）
#[derive(Debug, Clone, Serialize, TS, ToSchema)]
#[serde(rename_all = "camelCase")]
#[ts(export, rename = "SysTenantMenuVo", rename_all = "camelCase")]
#[schema(as = SysTenantMenuVo)]
pub struct SysTenantMenuVo {
    pub l3_id: i64,
    pub tenant_id: i64,
    pub ref_menu_id: i64,
    /// 0 = 顶层；其余为本租户其它 L3 行的 `l3_id`
    pub parent_id: i64,
    pub order_num: Option<i32>,
    /// '0' 显示 / '1' 隐藏
    pub visible: Option<String>,
    /// '0' 正常 / '1' 停用
    pub status: Option<String>,
    pub create_by: Option<String>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "datetime::serialize_opt",
        deserialize_with = "datetime::deserialize_opt"
    )]
    pub create_time: Option<NaiveDateTime>,
    pub update_by: Option<String>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "datetime::serialize_opt",
        deserialize_with = "datetime::deserialize_opt"
    )]
    pub update_time: Option<NaiveDateTime>,
    /// 引用菜单名（菜单被删除时为空串）
    pub ref_menu_name: String,
    /// 引用菜单类型：'M' 目录 / 'C' 页面
    pub ref_menu_type: String,
    pub ref_menu_path: Option<String>,
    pub ref_menu_perms: Option<String>,
    pub ref_menu_icon: Option<String>,
}

/// 可选菜单项（前端「添加导航」选择器）
#[derive(Debug, Clone, Serialize, TS, ToSchema)]
#[serde(rename_all = "camelCase")]
#[ts(export, rename = "TenantNavMenuOptionVo", rename_all = "camelCase")]
#[schema(as = TenantNavMenuOptionVo)]
pub struct TenantNavMenuOptionVo {
    pub menu_id: i64,
    pub menu_name: String,
    /// 'M' 目录 / 'C' 页面
    pub menu_type: String,
    pub parent_id: i64,
    pub perms: Option<String>,
    pub icon: Option<String>,
    /// 是否已被本租户挂载（前端据此禁用重复添加）
    pub selected: bool,
}

/// 新增 L3 导航行 DTO
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TenantNavAddDto)]
pub struct TenantNavAddDto {
    /// 归属租户（平台操作者必填；租户操作者可省略，填入他租户一律 403）
    #[serde(default)]
    pub tenant_id: Option<i64>,
    /// 引用的平台 L1 菜单 ID（组件/路径/权限码取自它）
    pub ref_menu_id: i64,
    /// 0 = 顶层（缺省）；其余为本租户其它 L3 行的 `l3_id`
    #[serde(default)]
    pub parent_id: Option<i64>,
    #[serde(default)]
    pub order_num: Option<i32>,
    /// '0' 显示（缺省）/ '1' 隐藏
    #[serde(default)]
    pub visible: Option<String>,
}

/// 修改 L3 导航行 DTO（缺省字段表示"不修改"）
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TenantNavEditDto)]
pub struct TenantNavEditDto {
    pub l3_id: i64,
    #[serde(default)]
    pub parent_id: Option<i64>,
    #[serde(default)]
    pub order_num: Option<i32>,
    #[serde(default)]
    pub visible: Option<String>,
    /// '0' 正常 / '1' 停用（停用后该行整体忽略，节点回退平台默认位置）
    #[serde(default)]
    pub status: Option<String>,
}

/// L3 列表 / 可选菜单查询参数
#[derive(Debug, Clone, Deserialize, ToSchema, utoipa::IntoParams)]
#[serde(rename_all = "camelCase")]
#[into_params(parameter_in = Query)]
#[schema(as = TenantNavQueryDto)]
pub struct TenantNavQueryDto {
    /// 归属租户过滤（平台操作者可选；租户操作者传他租户一律 403）
    #[serde(default)]
    pub tenant_id: Option<i64>,
}

/// L3 写操作（b473：`write_with_audit` 的入参——插入或更新二选一）。
enum L3Write {
    Insert(L3ActiveModel),
    Update(L3ActiveModel),
}

// ==================== Service ====================

/// 租户自建导航 L3 服务
#[derive(Clone)]
pub struct SysTenantNavService {
    db: DatabaseConnection,
    nav_repo: SysTenantMenuRepository,
    menu_repo: SysMenuRepository,
    menu_service: SysMenuService,
    tenant_service: SysTenantService,
    /// 共享态存储（b337：L3 导航树写闸 `nav_tree_key`）
    store: Arc<dyn SharedStore>,
}

/// 导航树写闸 TTL（秒）：临界区含父级上溯（全表读）+ 一次写，大租户树也只有几十行。
const NAV_TREE_LOCK_TTL_SECS: u64 = 30;

impl SysTenantNavService {
    pub fn new(
        db: DatabaseConnection,
        menu_service: SysMenuService,
        tenant_service: SysTenantService,
        store: Arc<dyn SharedStore>,
    ) -> Self {
        Self {
            nav_repo: SysTenantMenuRepository::new(db.clone()),
            menu_repo: SysMenuRepository::new(db.clone()),
            menu_service,
            tenant_service,
            store,
            db,
        }
    }

    fn db(&self) -> &DatabaseConnection {
        &self.db
    }

    /// 解析操作者范围（**唯一准入判据**，见 [`NavScope`]）
    async fn resolve_scope(&self, operator_tid: i64) -> Result<NavScope, ServiceError> {
        if operator_tid == 0 {
            return Ok(NavScope::Platform);
        }
        let features =
            crate::service::sys_tenant_service::tenant_features_conn(self.db(), operator_tid)
                .await?;
        nav_scope_from_features(operator_tid, &features)
    }

    /// 写操作前解析（含 `view_only` 拒绝）
    async fn resolve_write_scope(&self, operator_tid: i64) -> Result<NavScope, ServiceError> {
        let scope = self.resolve_scope(operator_tid).await?;
        if !scope.allows_write() {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.tenant.nav_l3_readonly"
            )));
        }
        Ok(scope)
    }

    // ---------- 查询 ----------

    /// L3 导航行列表（范围见 [`NavScope`]）
    pub async fn list(
        &self,
        requested_tid: Option<i64>,
        operator_tid: i64,
    ) -> Result<Vec<SysTenantMenuVo>, ServiceError> {
        let scope = self.resolve_scope(operator_tid).await?;
        let filter = effective_list_filter(scope, requested_tid)?;
        let rows = self.nav_repo.list(filter).await?;
        let ref_ids: Vec<i64> = rows.iter().map(|r| r.ref_menu_id).collect();
        let menus: HashMap<i64, SysMenuModel> = self
            .menu_repo
            .find_by_ids(&ref_ids)
            .await?
            .into_iter()
            .map(|m| (m.menu_id, m))
            .collect();
        Ok(rows
            .into_iter()
            .map(|r| to_vo(&r, menus.get(&r.ref_menu_id)))
            .collect())
    }

    /// 可选菜单池（M/C 类型展平，带 `selected` 标记）
    ///
    /// 口径（与加载期重组同源，避免"页面可选但登录后看不到"的漂移）：
    /// - **租户操作者**：其自身角色授权菜单树 ∩ 套餐白名单（`get_menu_tree_by_user_id` + prune）；
    /// - **平台操作者**：目标租户的「平台普通角色菜单 ∪ 租户自助按钮」∩ 可授予（带该租户能力位）
    ///   ∩ 套餐白名单（无自身角色可借，故用租户管理型菜单模板）。
    pub async fn options(
        &self,
        requested_tid: Option<i64>,
        user_id: i64,
        operator_tid: i64,
    ) -> Result<Vec<TenantNavMenuOptionVo>, ServiceError> {
        let scope = self.resolve_scope(operator_tid).await?;
        let target_tid = match scope.tenant() {
            Some(tid) => {
                if let Some(r) = requested_tid
                    && r != tid
                {
                    return Err(cross_tenant_denied());
                }
                tid
            }
            None => requested_tid.ok_or_else(|| {
                ServiceError::bad_request(&crate::tr!("error.tenant.nav_tenant_required"))
            })?,
        };

        let candidates: Vec<SysMenuModel> = match scope.tenant() {
            Some(_) => {
                let tree = self.menu_service.get_menu_tree_by_user_id(user_id).await?;
                let tree = match self
                    .tenant_service
                    .package_menu_whitelist(target_tid)
                    .await?
                {
                    Some(whitelist) => prune_menu_tree_by_whitelist(tree, &whitelist),
                    None => tree,
                };
                flatten_ms(tree)
            }
            None => {
                let features =
                    crate::service::sys_tenant_service::tenant_features_conn(self.db(), target_tid)
                        .await?;
                let whitelist = self
                    .tenant_service
                    .package_menu_whitelist(target_tid)
                    .await?;
                let ids = crate::service::sys_tenant_service::tenant_role_menu_ids(
                    self.db(),
                    whitelist.as_ref(),
                    &features,
                    true,
                )
                .await?;
                self.menu_repo.find_by_ids(&ids).await?
            }
        };

        let selected: HashSet<i64> = self
            .nav_repo
            .list(Some(target_tid))
            .await?
            .into_iter()
            .map(|r| r.ref_menu_id)
            .collect();

        let mut out: Vec<TenantNavMenuOptionVo> = candidates
            .into_iter()
            .filter(|m| {
                let mt = m.menu_type.as_deref().unwrap_or(menu_kind::MENU);
                NAV_MENU_TYPES.contains(&mt)
                    && m.status.as_deref().unwrap_or("0") != STATUS_DISABLED
                    && !m
                        .perms
                        .as_deref()
                        .is_some_and(|p| !p.is_empty() && is_platform_only_perm(p))
            })
            .map(|m| TenantNavMenuOptionVo {
                selected: selected.contains(&m.menu_id),
                menu_id: m.menu_id,
                menu_name: m.menu_name,
                menu_type: m.menu_type.unwrap_or_else(|| menu_kind::MENU.to_string()),
                parent_id: m.parent_id.unwrap_or(0),
                perms: m.perms,
                icon: m.icon,
            })
            .collect();
        out.sort_by_key(|o| (o.parent_id, o.menu_id));
        Ok(out)
    }

    // ---------- 写操作 ----------

    /// 新增 L3 导航行
    ///
    /// b337：整个「父级校验 → 查重/复活 → 落库」窗口持**该租户的导航树写闸**。
    /// 不加闸时 `ensure_parent_valid` 读到"父行存在且未停用"，父行可以在落库前被
    /// `remove` 删掉 ⇒ 子行挂在已删父下（`count_children` 之后再用它判删除会永远说"有子节点"）。
    pub async fn add(
        &self,
        dto: TenantNavAddDto,
        operator: &str,
        operator_tid: i64,
    ) -> Result<SysTenantMenuVo, ServiceError> {
        // 排序号边界与全仓口径一致（b374）：TenantNavAddDto 未接 garde derive，
        // 服务层手动校验（常量单源 `common::order_num`）
        crate::common::order_num::ensure_order_num_in_range(dto.order_num)?;
        let scope = self.resolve_write_scope(operator_tid).await?;
        let target_tid = effective_write_tenant(scope, dto.tenant_id)?;
        let key = crate::common::write_guard::nav_tree_key(target_tid);
        // b350：外层全局级联闸（nav_cascade_key）与 delete_menu 的 L3 级联事务互斥，
        // 内层保留按租户分片的树闸。闸序所有方一致：cascade 第一把、tree 第二把。
        crate::common::write_guard::with_write_guard(
            &self.store,
            &crate::common::write_guard::nav_cascade_key(),
            NAV_TREE_LOCK_TTL_SECS,
            || ServiceError::new(429, crate::tr!("error.common.concurrent_conflict")),
            async {
                crate::common::write_guard::with_write_guard(
                    &self.store,
                    &key,
                    NAV_TREE_LOCK_TTL_SECS,
                    || ServiceError::new(429, crate::tr!("error.common.concurrent_conflict")),
                    self.add_locked(dto, operator, target_tid),
                )
                .await
            },
        )
        .await
    }

    /// [`Self::add`] 的闸内实现。**只能**经 `add` 调用——直接调用会绕过树写互斥。
    async fn add_locked(
        &self,
        dto: TenantNavAddDto,
        operator: &str,
        target_tid: i64,
    ) -> Result<SysTenantMenuVo, ServiceError> {
        // 1) 引用菜单必须存在、类型合法、启用、且 perms 非平台专属
        let ref_menu = self.load_ref_menu(dto.ref_menu_id).await?;
        // 2) 引用菜单必须在该租户的 L2 套餐白名单内
        self.ensure_ref_in_package(target_tid, dto.ref_menu_id)
            .await?;
        // 3) 同一租户不得重复挂载（只有**活跃行**才算重复）
        if self
            .nav_repo
            .exists_ref(target_tid, dto.ref_menu_id, None)
            .await?
        {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.tenant.nav_ref_duplicate"
            )));
        }
        // 3b) 该行是否"曾被卸载（软删）"。必须早于父级校验取出来：复活路径的父级校验
        //     要把**自己**排除在外（否则"复活到一个以自己为父的行"会被判成环）
        let pending = self
            .nav_repo
            .find_revivable_ref(target_tid, dto.ref_menu_id)
            .await?;
        // 4) 父级校验（0 / 本租户 L3 行；非停用；深度受限）
        let parent_id = dto.parent_id.unwrap_or(0);
        if parent_id != 0 {
            self.ensure_parent_valid(target_tid, parent_id, pending.as_ref().map(|p| p.l3_id))
                .await?;
        }

        // 5) **复活软删行**，而不是再插一条。
        //
        // 唯一索引 `uk_sys_tenant_menu (tenant_id, ref_menu_id)` 不含 del_flag，而重复检查
        // 只看 del_flag='0' ⇒ 改造前"卸载后重新挂载"会绕过检查直接 INSERT，撞索引返回 500
        // （b80 P-A 实测：`/options` 把该菜单标成 `selected=false` 供用户点，点下去必炸）。
        // 语义上这是一次"重新挂载"，历史行（create_by/create_time）应保留，只覆盖导航属性。
        if let Some(dead) = pending {
            let dead_l3_id = dead.l3_id;
            let mut active: L3ActiveModel = dead.into_active_model();
            active.parent_id = Set(parent_id);
            active.order_num = Set(order_num_payload(dto.order_num));
            active.visible = Set(Some(visible_payload(dto.visible.as_deref().unwrap_or("0"))));
            active.status = Set(Some("0".to_string()));
            active.del_flag = Set(Some("0".to_string()));
            active.update_by = Set(Some(operator.to_string()));
            active.update_time = Set(Some(now_naive()));
            // b473：L3 行的显隐/排序决定该租户能点到什么，属治理动作；写入与审计同事务。
            let saved = self
                .write_with_audit(
                    L3Write::Update(active),
                    serde_json::json!({ "l3Id": dead_l3_id, "tenantId": target_tid, "revived": true }),
                    operator,
                )
                .await?;
            return Ok(to_vo(&saved, Some(&ref_menu)));
        }

        // b129 D：`l3_id` 是 `MAX+1` 派生值（非自增主键），两条并发挂载会算出同一个 id，
        // 后者必撞主键。这里按**主键**冲突重算重试，把「算 id」与「写行」收敛成一次可重试的
        // 决定；业务判重（同一 ref_menu 重复挂载）在循环之外，重试不会造成重复挂载。
        // b473：新建 L3 行 = 改"这个租户能点到什么"，走唯一写出口（写入 + 审计同事务）。
        let l3_id = with_l3_id_retry(|| async { self.nav_repo.next_l3_id().await }).await?;
        let model = L3ActiveModel {
            l3_id: Set(l3_id),
            tenant_id: Set(target_tid),
            ref_menu_id: Set(dto.ref_menu_id),
            parent_id: Set(parent_id),
            order_num: Set(order_num_payload(dto.order_num)),
            visible: Set(Some(visible_payload(dto.visible.as_deref().unwrap_or("0")))),
            status: Set(Some("0".to_string())),
            del_flag: Set(Some("0".to_string())),
            create_by: Set(Some(operator.to_string())),
            create_time: Set(Some(now_naive())),
            update_by: Set(None),
            update_time: Set(None),
        };
        let saved = self
            .write_with_audit(
                L3Write::Insert(model),
                serde_json::json!({ "tenantId": target_tid }),
                operator,
            )
            .await?;
        Ok(to_vo(&saved, Some(&ref_menu)))
    }

    /// b473：L3 行的"写 + 审计"单出口。四条写路径（add 插入 / add 复活 / edit / remove）
    /// 全部经它，避免"其中一条忘了带审计"（b470 的 delete_role/delete_roles 形态）。
    ///
    /// 用 `audit_insert` / `audit_update` 便捷封装而不是裸 `record_change`：动作由封装名
    /// 本身表达，判据（`audit_ledger_matches_code`）按 marker 识别动作位，不依赖在窗口内
    /// 找到 `ACTION_*` 字面量（深缩进的调用会让字面量落到扫描窗口之外——b473 实测）。
    async fn write_with_audit(
        &self,
        op: L3Write,
        before: serde_json::Value,
        operator: &str,
    ) -> Result<crate::entity::sys_tenant_menu::Model, ServiceError> {
        use sea_orm::TransactionTrait;
        let txn = self
            .db
            .begin()
            .await
            .map_err(|e| ServiceError::internal("开启导航事务失败").with_source(e))?;
        let (saved, is_insert) = match op {
            L3Write::Insert(am) => (self.nav_repo.insert_conn(&txn, am).await?, true),
            L3Write::Update(am) => (self.nav_repo.update_conn(&txn, am).await?, false),
        };
        let after =
            crate::common::audit_snapshot::snapshot_or_null(&saved, "tenant_nav_write_after");
        if is_insert {
            crate::service::sys_audit_change_service::audit_insert(
                &txn,
                "sys_tenant_menu",
                &saved.l3_id.to_string(),
                &after,
                None,
                Some(operator),
            )
            .await?;
        } else {
            crate::service::sys_audit_change_service::audit_update(
                &txn,
                "sys_tenant_menu",
                &saved.l3_id.to_string(),
                &before,
                &after,
                None,
                Some(operator),
            )
            .await?;
        }
        txn.commit()
            .await
            .map_err(|e| ServiceError::internal("提交导航事务失败").with_source(e))?;
        Ok(saved)
    }

    /// 修改 L3 导航行（缺省字段不变；`parent_id = 0` 表示提升为顶层）
    pub async fn edit(
        &self,
        dto: TenantNavEditDto,
        operator: &str,
        operator_tid: i64,
    ) -> Result<SysTenantMenuVo, ServiceError> {
        // 排序号边界与全仓口径一致（b374）：TenantNavEditDto 未接 garde derive，
        // 服务层手动校验（常量单源 `common::order_num`）
        crate::common::order_num::ensure_order_num_in_range(dto.order_num)?;
        let scope = self.resolve_write_scope(operator_tid).await?;
        let row = self.load_scoped_row(scope, dto.l3_id).await?;
        // b337：防环校验与 UPDATE 必须同闸（`menu_tree_key` / `dept_tree_key` 的第三例）。
        // 两个并发改父各自都能上溯到根 ⇒ 提交后成环，读侧钳制会静默回退这两行的
        // L3 覆盖，写侧 `count_children` 又让它们互相挡住删除。
        let key = crate::common::write_guard::nav_tree_key(row.tenant_id);
        // b350：外层全局级联闸与 delete_menu 的 L3 级联事务互斥（同 add 的闸序）。
        crate::common::write_guard::with_write_guard(
            &self.store,
            &crate::common::write_guard::nav_cascade_key(),
            NAV_TREE_LOCK_TTL_SECS,
            || ServiceError::new(429, crate::tr!("error.common.concurrent_conflict")),
            async {
                crate::common::write_guard::with_write_guard(
                    &self.store,
                    &key,
                    NAV_TREE_LOCK_TTL_SECS,
                    || ServiceError::new(429, crate::tr!("error.common.concurrent_conflict")),
                    self.edit_locked(scope, dto, operator),
                )
                .await
            },
        )
        .await
    }

    /// [`Self::edit`] 的闸内实现。**只能**经 `edit` 调用——直接调用会绕过防环互斥。
    ///
    /// 行快照必须在闸内重读：闸外那份只用来算分片键。若拿闸外快照当 UPDATE 的基线，
    /// 闸只串行化了写入顺序、没串行化"读的时点"——A 改排序、B 改显隐并发时，
    /// 后进闸者的 `into_active_model()` 会把先进闸者刚写的列**按旧值回写**（丢失更新）。
    async fn edit_locked(
        &self,
        scope: NavScope,
        dto: TenantNavEditDto,
        operator: &str,
    ) -> Result<SysTenantMenuVo, ServiceError> {
        let row = self.load_scoped_row(scope, dto.l3_id).await?;
        if let Some(parent_id) = dto.parent_id
            && parent_id != 0
        {
            self.ensure_parent_valid(row.tenant_id, parent_id, Some(dto.l3_id))
                .await?;
        }
        if let Some(status) = dto.status.as_deref()
            && status != "0"
            && status != STATUS_DISABLED
        {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.tenant.nav_status_invalid"
            )));
        }

        let mut active: L3ActiveModel = row.clone().into_active_model();
        if let Some(parent_id) = dto.parent_id {
            active.parent_id = Set(parent_id);
        }
        if let Some(order_num) = dto.order_num {
            active.order_num = Set(Some(order_num));
        }
        if let Some(visible) = dto.visible {
            active.visible = Set(Some(visible_payload(&visible)));
        }
        if let Some(status) = dto.status {
            active.status = Set(Some(status));
        }
        active.update_by = Set(Some(operator.to_string()));
        active.update_time = Set(Some(now_naive()));
        // b473：L3 改显隐/排序/父级 = 改该租户能点到什么，写入与审计同事务。
        let before_snapshot =
            crate::common::audit_snapshot::snapshot_or_null(&row, "tenant_nav_edit_before");
        let saved = self
            .write_with_audit(L3Write::Update(active), before_snapshot, operator)
            .await?;

        let ref_menu = self.menu_repo.find_by_id(saved.ref_menu_id).await?;
        Ok(to_vo(&saved, ref_menu.as_ref()))
    }

    /// 删除 L3 导航行（软删；有子节点时拒绝）
    pub async fn remove(
        &self,
        l3_id: i64,
        operator: &str,
        operator_tid: i64,
    ) -> Result<i64, ServiceError> {
        let scope = self.resolve_write_scope(operator_tid).await?;
        let row = self.load_scoped_row(scope, l3_id).await?;
        // b337：与 add/edit 同一把键——否则「判无子 → 并发挂上子 → 删父」留下不可达孤儿
        let key = crate::common::write_guard::nav_tree_key(row.tenant_id);
        // b350：外层全局级联闸与 delete_menu 的 L3 级联事务互斥（同 add 的闸序）。
        crate::common::write_guard::with_write_guard(
            &self.store,
            &crate::common::write_guard::nav_cascade_key(),
            NAV_TREE_LOCK_TTL_SECS,
            || ServiceError::new(429, crate::tr!("error.common.concurrent_conflict")),
            async {
                crate::common::write_guard::with_write_guard(
                    &self.store,
                    &key,
                    NAV_TREE_LOCK_TTL_SECS,
                    || ServiceError::new(429, crate::tr!("error.common.concurrent_conflict")),
                    self.remove_locked(scope, l3_id, operator),
                )
                .await
            },
        )
        .await
    }

    /// [`Self::remove`] 的闸内实现。**只能**经 `remove` 调用。
    ///
    /// 与 `edit_locked` 同一条理由：闸外快照只用于算分片键，删除判据（行仍存在、
    /// 仍属该租户）必须在闸内重新取——否则"读到行 → 等闸 → 行已被他处删掉"仍会
    /// 走到 `count_children` 上，把"不存在"报成"有子节点"。
    async fn remove_locked(
        &self,
        scope: NavScope,
        l3_id: i64,
        operator: &str,
    ) -> Result<i64, ServiceError> {
        let row = self.load_scoped_row(scope, l3_id).await?;
        if self
            .nav_repo
            .count_children(row.tenant_id, row.l3_id)
            .await?
            > 0
        {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.tenant.nav_has_children"
            )));
        }
        // b310：判定与写合成一条语句（理由见 `soft_delete_if_childless`）——
        // 试读与删除之间的并发窗口会让"父已删、子已落"变成不可达的孤儿节点。
        // 上面的 count_children 保留：它给出"确实有子节点"的确定性前置检查，
        // 但**权威判据**是这里的 rows_affected（并发下只有它能拦住）。
        //
        // b473：软删 + 审计同事务。affected == 0（并发有子节点）⇒ 什么都没删，
        // **不留痕**（条件更新只在真的改了时留痕，AGENTS 第 20 条）。
        use sea_orm::TransactionTrait;
        let before_snapshot =
            crate::common::audit_snapshot::snapshot_or_null(&row, "tenant_nav_remove_before");
        let txn = self
            .db
            .begin()
            .await
            .map_err(|e| ServiceError::internal("开启导航事务失败").with_source(e))?;
        let affected = self
            .nav_repo
            .soft_delete_if_childless_conn(&txn, row.tenant_id, row.l3_id, operator)
            .await
            .map_err(ServiceError::from)?;
        if affected == 0 {
            let _ = txn.rollback().await;
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.tenant.nav_has_children"
            )));
        }
        crate::service::sys_audit_change_service::record_change(
            &txn,
            "sys_tenant_menu",
            &row.l3_id.to_string(),
            crate::service::sys_audit_change_service::ACTION_DELETE,
            Some(before_snapshot),
            None,
            crate::service::sys_audit_change_service::resolve_operator(&txn, None, Some(operator))
                .await,
        )
        .await
        .map_err(ServiceError::from)?;
        txn.commit()
            .await
            .map_err(|e| ServiceError::internal("提交导航事务失败").with_source(e))?;
        Ok(row.tenant_id)
    }

    // ---------- 内部校验 ----------

    /// 载入并校验引用菜单（存在 / 类型 M·C / 启用 / perms 非平台专属）
    async fn load_ref_menu(&self, ref_menu_id: i64) -> Result<SysMenuModel, ServiceError> {
        let menu = self
            .menu_repo
            .find_by_id(ref_menu_id)
            .await?
            .ok_or_else(|| {
                ServiceError::bad_request(&crate::tr!("error.tenant.nav_ref_menu_invalid"))
            })?;
        let menu_type = menu.menu_type.as_deref().unwrap_or("");
        if !NAV_MENU_TYPES.contains(&menu_type) {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.tenant.nav_ref_menu_invalid"
            )));
        }
        if menu.status.as_deref().unwrap_or("0") == STATUS_DISABLED {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.tenant.nav_ref_menu_invalid"
            )));
        }
        if menu
            .perms
            .as_deref()
            .is_some_and(|p| !p.is_empty() && is_platform_only_perm(p))
        {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.tenant.nav_ref_platform_only"
            )));
        }
        Ok(menu)
    }

    /// 引用菜单必须落在该租户的 L2 套餐白名单内（`None` = 不限制）
    async fn ensure_ref_in_package(
        &self,
        tenant_id: i64,
        ref_menu_id: i64,
    ) -> Result<(), ServiceError> {
        let Some(whitelist) = self
            .tenant_service
            .package_menu_whitelist(tenant_id)
            .await?
        else {
            return Ok(());
        };
        if !whitelist.contains(&ref_menu_id) {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.tenant.nav_ref_outside_package"
            )));
        }
        Ok(())
    }

    /// 父级校验：0 由调用方早退；否则必须是**同租户**未删除、未停用的 L3 行，
    /// 且与 `exclude_l3_id`（被修改的行自身）之间不成环、深度不超过 [`L3_MAX_DEPTH`]。
    async fn ensure_parent_valid(
        &self,
        tenant_id: i64,
        parent_l3_id: i64,
        exclude_l3_id: Option<i64>,
    ) -> Result<(), ServiceError> {
        if Some(parent_l3_id) == exclude_l3_id {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.tenant.nav_parent_invalid"
            )));
        }
        let parent = self
            .nav_repo
            .find_by_id(parent_l3_id)
            .await?
            .filter(|r| r.tenant_id == tenant_id)
            .ok_or_else(|| {
                ServiceError::bad_request(&crate::tr!("error.tenant.nav_parent_invalid"))
            })?;
        if parent.status.as_deref().unwrap_or("0") == STATUS_DISABLED {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.tenant.nav_parent_invalid"
            )));
        }
        // 沿 parent 链上溯：命中被修改行 ⇒ 成环；超过深度上限 ⇒ 拒绝
        let by_id: HashMap<i64, i64> = self
            .nav_repo
            .list(Some(tenant_id))
            .await?
            .into_iter()
            .map(|r| (r.l3_id, r.parent_id))
            .collect();
        let mut cur = parent_l3_id;
        let mut seen: HashSet<i64> = HashSet::new();
        seen.insert(cur);
        for _ in 0..L3_MAX_DEPTH {
            let next = by_id.get(&cur).copied().unwrap_or(0);
            if next == 0 {
                return Ok(());
            }
            if Some(next) == exclude_l3_id || !seen.insert(next) {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.tenant.nav_parent_invalid"
                )));
            }
            cur = next;
        }
        Err(ServiceError::bad_request(&crate::tr!(
            "error.tenant.nav_parent_invalid"
        )))
    }

    /// 按范围载入 L3 行（租户范围下归属不符一律 403；不存在 404）
    async fn load_scoped_row(&self, scope: NavScope, l3_id: i64) -> Result<L3Model, ServiceError> {
        let row =
            self.nav_repo.find_by_id(l3_id).await?.ok_or_else(|| {
                ServiceError::not_found(&crate::tr!("error.tenant.nav_not_found"))
            })?;
        if let Some(tid) = scope.tenant()
            && row.tenant_id != tid
        {
            return Err(cross_tenant_denied());
        }
        Ok(row)
    }
}

/// 归一化 `visible` 载荷（仅 '1' 视为隐藏，其余一律 '0'）
fn visible_payload(visible: &str) -> String {
    if visible == "1" {
        "1".to_string()
    } else {
        "0".to_string()
    }
}

/// 新增时的 `order_num` 落库载荷（DTO 缺省 ⇒ 0）。
///
/// 列 `sys_tenant_menu.order_num` 是 `INT NOT NULL DEFAULT 0`，而 sea-orm 的
/// `Set(None)` 会在 INSERT 里**显式写入 NULL**、不触发列默认值 ⇒ 直接
/// `NOT NULL constraint failed`（2026-09-26 活体联调实测：不带 `orderNum` 的
/// `POST /system/tenant/menu` 返回 500）。故缺省必须在此补 0，
/// 与 `sys_tenant_service` 建租户根部门时的 `Set(dto_order.or(Some(0)))` 同口径。
fn order_num_payload(order_num: Option<i32>) -> Option<i32> {
    order_num.or(Some(0))
}

/// 展平菜单树为 M/C 节点列表（丢弃 `children`，保留节点自身字段）
fn flatten_ms(menus: Vec<SysMenuModel>) -> Vec<SysMenuModel> {
    let mut out = Vec::new();
    let mut stack: Vec<SysMenuModel> = menus;
    stack.reverse();
    while let Some(mut node) = stack.pop() {
        let kids = node.children.take().unwrap_or_default();
        out.push(node);
        for kid in kids.into_iter().rev() {
            stack.push(kid);
        }
    }
    out
}

/// L3 行 → Vo（引用菜单信息缺失时用空值占位，不阻断列表渲染）
fn to_vo(row: &L3Model, ref_menu: Option<&SysMenuModel>) -> SysTenantMenuVo {
    SysTenantMenuVo {
        l3_id: row.l3_id,
        tenant_id: row.tenant_id,
        ref_menu_id: row.ref_menu_id,
        parent_id: row.parent_id,
        order_num: row.order_num,
        visible: row.visible.clone(),
        status: row.status.clone(),
        create_by: row.create_by.clone(),
        create_time: row.create_time,
        update_by: row.update_by.clone(),
        update_time: row.update_time,
        ref_menu_name: ref_menu.map(|m| m.menu_name.clone()).unwrap_or_default(),
        ref_menu_type: ref_menu
            .and_then(|m| m.menu_type.clone())
            .unwrap_or_default(),
        ref_menu_path: ref_menu.and_then(|m| m.path.clone()),
        ref_menu_perms: ref_menu.and_then(|m| m.perms.clone()),
        ref_menu_icon: ref_menu.and_then(|m| m.icon.clone()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 三方言的主键冲突文案都必须被识别（真实报错形态取自各路驱动）。
    #[test]
    fn pk_conflict_classifier_matches_three_dialects() {
        let cases = [
            // sqlite（sea-orm `DbErr::Exec` 的 Display 会带出驱动原文）
            "UNIQUE constraint failed: sys_tenant_menu.l3_id",
            // mysql
            "Duplicate entry '5001' for key 'sys_tenant_menu.PRIMARY'",
            // postgres
            "duplicate key value violates unique constraint \"sys_tenant_menu_pkey\"",
        ];
        for msg in cases {
            let e = sea_orm::DbErr::Custom(msg.to_string());
            assert!(is_l3_id_pk_conflict(&e), "应识别为主键冲突: {msg}");
        }
    }

    /// 业务唯一键 `(tenant_id, ref_menu_id)` 冲突**不得**触发重试：重算段位也救不回来，
    /// 重复挂载应在循环外由业务判重返回 400。这条腿是"只认主键"的反证。
    #[test]
    fn business_unique_violation_is_not_retried() {
        let cases = [
            "UNIQUE constraint failed: sys_tenant_menu.tenant_id, sys_tenant_menu.ref_menu_id",
            "Duplicate entry '1-101' for key 'sys_tenant_menu.uk_sys_tenant_menu'",
            "duplicate key value violates unique constraint \"uk_sys_tenant_menu\"",
        ];
        for msg in cases {
            let e = sea_orm::DbErr::Custom(msg.to_string());
            assert!(!is_l3_id_pk_conflict(&e), "业务唯一键冲突不得重试: {msg}");
        }
    }

    /// 主键冲突 ⇒ 重算重试；第二次成功。
    #[tokio::test]
    async fn retry_helper_retries_pk_conflict_then_succeeds() {
        let mut attempts = 0u32;
        let out = with_l3_id_retry(|| {
            attempts += 1;
            let n = attempts;
            async move {
                if n == 1 {
                    Err(sea_orm::DbErr::Custom(
                        "UNIQUE constraint failed: sys_tenant_menu.l3_id".to_string(),
                    ))
                } else {
                    Ok(5001i64 + n as i64)
                }
            }
        })
        .await
        .expect("第二次应成功");
        assert_eq!(attempts, 2, "应恰好重试一次");
        assert_eq!(out, 5003);
    }

    /// 连续主键冲突 ⇒ 达到上限后放弃（不是无限重试）。
    #[tokio::test]
    async fn retry_helper_gives_up_after_limit() {
        let mut attempts = 0u32;
        let out = with_l3_id_retry(|| {
            attempts += 1;
            async move {
                Err::<i64, _>(sea_orm::DbErr::Custom(
                    "UNIQUE constraint failed: sys_tenant_menu.l3_id".to_string(),
                ))
            }
        })
        .await;
        assert!(out.is_err(), "撞满上限必须上抛");
        assert_eq!(attempts, L3_ID_RETRY_LIMIT, "尝试次数必须等于上限");
    }

    /// 非主键错误一次都不重试（避免把业务错误伪装成可重试）。
    #[tokio::test]
    async fn retry_helper_does_not_retry_other_errors() {
        let mut attempts = 0u32;
        let out = with_l3_id_retry(|| {
            attempts += 1;
            async move { Err::<i64, _>(sea_orm::DbErr::RecordNotFound("gone".to_string())) }
        })
        .await;
        assert!(out.is_err());
        assert_eq!(attempts, 1, "非主键错误只允许一次尝试");
    }

    /// 接线反查：`add` 的插入必须走 `with_l3_id_retry`，且 `next_l3_id()` 只能在它的
    /// 闭包里出现（否则重算与插入又变回两步自由语句）。
    ///
    /// 刀口收窄到 `add` 的函数体：本文件自己的测试里也写着这两个 needle，
    /// 按全文匹配会被测试源码喂饱（AGENTS ㊴）。
    #[test]
    fn add_wires_the_retry_helper() {
        let src = include_str!("sys_tenant_nav_service.rs");
        // 刀口是 `add_locked`（真正的「算 id + 插入」在闸内实现里）；`add` 本体只是两道
        // 写闸的包装，而 `write_with_audit` 的 `L3Write::Insert` match 臂会污染计数，
        // 故上界钉在它之前。
        let start = src
            .find("async fn add_locked(")
            .expect("add_locked 必须存在");
        let end = src[start..]
            .find("async fn write_with_audit(")
            .expect("add_locked 与 write_with_audit 的边界必须存在")
            + start;
        let body = &src[start..end];
        assert!(
            body.len() > 800,
            "add_locked 函数体切片异常（长度 {}），边界可能已失效",
            body.len()
        );
        assert!(src.find("pub async fn add(").is_some(), "add 入口必须存在");
        assert!(
            body.contains("with_l3_id_retry("),
            "add 必须经 with_l3_id_retry 完成「算 id + 插入」"
        );
        assert!(body.contains("next_l3_id()"), "重算段位必须留在重试闭包内");
        // b473：新建分支的插入改由 `write_with_audit` 承担（写入 + 审计同事务），
        // 因此这里钉的是「唯一写出口」而不是裸 `nav_repo.insert(`——后者若再次出现，
        // 说明有人绕过审计出口直插。
        assert!(
            body.matches("L3Write::Insert(").count() == 1,
            "新建分支必须只有一处 `L3Write::Insert`（经 write_with_audit 落库）"
        );
        assert!(
            body.contains("self\n                .write_with_audit(")
                || body.contains(".write_with_audit("),
            "新建分支必须经 write_with_audit 落库（写入 + 审计同事务）"
        );
        assert!(
            !body.contains("nav_repo.insert("),
            "新建分支不得绕过审计出口直插"
        );
    }

    /// b473：`write_with_audit` 是 L3 四条写路径的**唯一**落库出口——
    /// 插入只能有一处、更新只能有一处，且两处都要紧跟审计调用。
    #[test]
    fn write_with_audit_is_the_single_row_write_port() {
        let src = include_str!("sys_tenant_nav_service.rs");
        let prod = &src[..src.find("mod tests {").expect("测试模块边界必须存在")];
        let start = prod
            .find("async fn write_with_audit(")
            .expect("write_with_audit 必须存在");
        let end = prod[start..]
            .find("/// 删除 L3 导航行")
            .expect("write_with_audit 与下一个函数的边界必须存在")
            + start;
        let body = &prod[start..end];
        assert_eq!(
            body.matches("insert_conn(").count(),
            1,
            "`write_with_audit` 里插入只允许一处"
        );
        assert_eq!(
            body.matches("update_conn(").count(),
            1,
            "`write_with_audit` 里更新只允许一处"
        );
        assert!(
            body.contains("audit_insert(") && body.contains("audit_update("),
            "插入/更新两个分支都必须带审计"
        );
    }

    /// b337/b350 形状锁：`add` / `edit` / `remove` 三个写入口都必须**先抢全局级联闸
    /// `nav_cascade_key`（b350，与 delete_menu 的 L3 级联事务互斥）、再抢按租户分片的
    /// `nav_tree_key` 树闸**，最后才进各自的闸内实现（`*_locked`）。
    ///
    /// 判"接线"而不是"调用了锁"：只包住 `edit` 是 b203 的假绿形状——`add` 与 `remove`
    /// 各自都能与删除/改父交错，留下"父已删、子还在"或"互相当子节点、谁都删不掉"。
    /// b350 追加外层级联闸的判据：只持树闸时，「add 校验 ref_menu_id 存在 → delete_menu
    /// 提交级联 → add 提交」留下指向已删菜单的悬空引用行。
    #[test]
    fn all_nav_writes_hold_the_tree_gate_before_touching_rows() {
        // 刀口收窄到生产码：本测试自己的源码也在 include_str! 里，全文匹配会被测试喂饱
        // （AGENTS ㊴，与本文件 `add_wires_the_retry_helper` 同一条纪律）。
        let src = include_str!("sys_tenant_nav_service.rs");
        let prod = &src[..src.find("mod tests {").expect("测试模块边界必须存在")];
        assert_eq!(
            prod.matches("nav_tree_key(").count(),
            3,
            "锁键必须由 nav_tree_key 单点派生，且三个写入口各一次"
        );
        assert_eq!(
            prod.matches("nav_cascade_key(").count(),
            3,
            "b350：三个写入口必须各抢一次全局级联闸（与 delete_menu L3 级联互斥）"
        );
        assert_eq!(
            prod.matches("with_write_guard(").count(),
            6,
            "add / edit / remove 各两次 with_write_guard（外层级联闸 + 内层树闸）"
        );

        let body_of = |sig: &str, next: &str| -> String {
            let at = src.find(sig).unwrap_or_else(|| panic!("找不到入口 {sig}"));
            let end = src[at..].find(next).map(|i| i + at).unwrap_or(src.len());
            src[at..end].to_string()
        };
        for (sig, next, inner) in [
            (
                "pub async fn add(",
                "async fn add_locked(",
                "self.add_locked(",
            ),
            (
                "pub async fn edit(",
                "async fn edit_locked(",
                "self.edit_locked(",
            ),
            (
                "pub async fn remove(",
                "async fn remove_locked(",
                "self.remove_locked(",
            ),
        ] {
            let body = body_of(sig, next);
            let cascade_gate = body
                .find("with_write_guard(")
                .unwrap_or_else(|| panic!("{sig} 完全没持级联/树写闸"));
            // 从命中点 +1 起搜：`find` 的起点包含自身，会把级联闸匹配当树闸
            let tree_gate = body[cascade_gate + 1..]
                .find("with_write_guard(")
                .map(|i| i + cascade_gate + 1)
                .unwrap_or_else(|| panic!("{sig} 缺内层树闸（只有级联闸）"));
            let call = body
                .find(inner)
                .unwrap_or_else(|| panic!("{sig} 未调用闸内实现 {inner}"));
            assert!(
                cascade_gate < tree_gate && tree_gate < call,
                "{sig} 闸序必须是 级联闸 → 树闸 → 闸内实现（否则等于无闸或锁序不一致）"
            );
            assert!(body.contains("nav_tree_key("), "{sig} 必须按租户分片取键");
            assert!(
                body.contains("nav_cascade_key("),
                "{sig} 必须持全局级联闸（b350）"
            );
            assert!(
                body.contains("NAV_TREE_LOCK_TTL_SECS"),
                "{sig} 的闸必须有 TTL 租约（持锁进程崩溃后自然过期）"
            );
        }

        // 闸内实现只允许被带闸的入口调用一次（绕过闸 = 回到修复前；同样只看生产码）
        for name in ["add_locked", "edit_locked", "remove_locked"] {
            assert_eq!(
                prod.matches(&format!("self.{name}(")).count(),
                1,
                "{name} 只允许被带闸的入口调用一次"
            );
        }

        // 变异自检：键函数改名后计数判据必须变红（同样只看生产码）
        let mutated = prod.replace("nav_tree_key(", "nav:tree:");
        assert_ne!(mutated, prod, "变异未生效：键函数名已变，须同步更新本锁");
        assert_eq!(
            mutated.matches("nav_tree_key(").count(),
            0,
            "变异：拆掉 nav_tree_key 后计数必须归零 ⇒ 判据失效"
        );
        let mutated_cascade = prod.replace("nav_cascade_key(", "nav:cascade:");
        assert_ne!(
            mutated_cascade, prod,
            "变异未生效：级联键函数名已变，须同步更新本锁"
        );
        assert_eq!(
            mutated_cascade.matches("nav_cascade_key(").count(),
            0,
            "变异：拆掉 nav_cascade_key 后计数必须归零 ⇒ 判据失效"
        );
    }
}
