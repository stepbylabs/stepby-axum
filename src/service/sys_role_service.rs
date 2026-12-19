//! 角色模块 Service 层
//!
//! 职责：
//! - 角色 CRUD、角色菜单绑定、数据权限配置、级联删除校验
//! - 不依赖任何 Web 框架类型（axum / tower / tower-http）
//! - 多表操作使用 SeaORM 事务保证一致性
//! - 参数校验使用 garde crate（经 common::i18n::validate 统一入口）
//! - 数据访问通过 Repository 层委托

use chrono::NaiveDateTime;
use futures::future::FutureExt;
use garde::Validate;
use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter, Set, TransactionTrait};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use ts_rs::TS;
use utoipa::{IntoParams, ToSchema};

use crate::common::TreeSelectVo;
use crate::common::constants::{SUPER_ADMIN_ROLE_ID, SUPER_ADMIN_USER_ID};
use crate::common::error::ServiceError;
use crate::common::page::{PageDomain, default_page_num, default_page_size};
use crate::common::sort::{self, SortOrder};
use crate::entity::sys_role::{
    ActiveModel as SysRoleActiveModel, Column as RoleColumn, Entity as SysRoleEntity,
    Model as SysRoleModel,
};
use crate::entity::sys_role_dept::ActiveModel as SysRoleDeptActiveModel;
use crate::entity::sys_role_menu::ActiveModel as SysRoleMenuActiveModel;
use crate::entity::sys_user::Column as UserColumn;
use crate::entity::sys_user::Model as SysUserModel;
use crate::entity::sys_user_role::ActiveModel as SysUserRoleActiveModel;
use crate::repository::sys_dept::SysDeptRepository;
use crate::repository::sys_menu::SysMenuRepository;
use crate::repository::sys_role::SysRoleRepository;
use crate::repository::sys_role_dept::SysRoleDeptRepository;
use crate::repository::sys_role_field_perm::SysRoleFieldPermRepository;
use crate::repository::sys_role_menu::SysRoleMenuRepository;
use crate::repository::sys_user::SysUserRepository;
use crate::repository::sys_user_role::SysUserRoleRepository;
use crate::service::import_parse::{ImportErrorItem, ImportPrecheckVo, ImportResultVo};
use crate::shared_store::SharedStore;
use crate::utils::parse_id_list;

// 部门树组装函数抽取至 service/mod.rs，避免与 sys_user_service 重复
use super::build_dept_tree_select;

// ==================== DTO 定义 ====================

/// 新增角色 DTO
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RoleAddDto {
    #[garde(length(chars, min = 2, max = 30))]
    pub role_name: String,
    #[garde(length(chars, min = 2, max = 100))]
    pub role_key: String,
    #[garde(range(min = 0, max = 999))]
    pub role_sort: i32,
    #[garde(skip)]
    pub data_scope: Option<String>,
    #[garde(skip)]
    pub menu_check_strictly: Option<bool>,
    #[garde(skip)]
    pub dept_check_strictly: Option<bool>,
    #[garde(length(chars, min = 1, max = 1))]
    pub status: String,
    /// 菜单 ID 列表（None 不绑定，Some(vec![]) 清空）
    #[garde(skip)]
    pub menu_ids: Option<Vec<i64>>,
    #[garde(length(chars, max = 500))]
    pub remark: Option<String>,
}

/// 修改角色 DTO
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RoleEditDto {
    #[garde(skip)]
    pub role_id: i64,
    #[garde(length(chars, min = 2, max = 30))]
    pub role_name: Option<String>,
    #[garde(length(chars, min = 2, max = 100))]
    pub role_key: Option<String>,
    #[garde(range(min = 0, max = 999))]
    pub role_sort: Option<i32>,
    #[garde(skip)]
    pub data_scope: Option<String>,
    #[garde(skip)]
    pub menu_check_strictly: Option<bool>,
    #[garde(skip)]
    pub dept_check_strictly: Option<bool>,
    #[garde(skip)]
    pub status: Option<String>,
    /// None 不修改菜单绑定，Some(vec![]) 清空
    #[garde(skip)]
    pub menu_ids: Option<Vec<i64>>,
    #[garde(length(chars, max = 500))]
    pub remark: Option<String>,
}

/// 角色分页查询 DTO
#[derive(Debug, Clone, Deserialize, IntoParams, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RoleQueryDto {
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
    pub role_name: Option<String>,
    pub role_key: Option<String>,
    pub status: Option<String>,
    /// 开始时间（兼容前端 addDateRange 嵌套格式 `params[beginTime]`）
    ///
    /// b372：角色页的「创建时间」区间筛选此前是**装饰性控件**——前端照常发送
    /// `params[beginTime]`/`params[endTime]`（`addDateRange`），而本 DTO 没有这两个字段，
    /// serde 默认忽略未知键 ⇒ 列表与导出都按全量返回，用户看到"筛了日期但结果没变"。
    /// 仓储 `find_page_with_data_scope` 早已支持 `begin_time`/`end_time`（此前调用点
    /// 硬编码 `None, None`），补齐 DTO 与调用点即可，口径与 config/dict 完全一致。
    #[serde(alias = "params[beginTime]", default)]
    pub begin_time: Option<String>,
    /// 结束时间（兼容前端 addDateRange 嵌套格式 `params[endTime]`）
    #[serde(alias = "params[endTime]", default)]
    pub end_time: Option<String>,
}

impl From<&RoleQueryDto> for PageDomain {
    fn from(dto: &RoleQueryDto) -> Self {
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

/// 角色查询的时间窗口解析（b372）。
///
/// 列表与导出两处调用点共用这一份：区间语义（纯日期 → 当天末尾、完整时刻 → 该秒末）
/// 由 [`crate::common::datetime`] 统一裁决，这里只做"空白 = 不限"的归一。
/// 两份副本会立刻漂移（b371 的教训：同一语义两条通道靠注释纪律必然对不齐）。
fn parse_role_window(
    query: &RoleQueryDto,
) -> Result<(Option<NaiveDateTime>, Option<NaiveDateTime>), ServiceError> {
    // b431：本函数的"trim + 空白即不限 + 两端口径"三条判据已收进
    // `datetime::parse_query_range`（全仓 25+ 个同类点位共用），这里只保留角色域
    // 的返回形状（元组），不再自带一份解析逻辑。
    let range = crate::common::datetime::parse_query_range(
        query.begin_time.as_deref(),
        query.end_time.as_deref(),
    )?;
    Ok((range.begin, range.end))
}

/// 角色视图对象（含已绑定菜单 ID 列表）
#[derive(Debug, Clone, serde::Serialize, TS, ToSchema)]
#[serde(rename_all = "camelCase")]
#[ts(export, rename_all = "camelCase")]
pub struct RoleVo {
    #[serde(flatten)]
    #[ts(flatten)]
    pub role: SysRoleModel,
    pub menu_ids: Vec<i64>,
}

/// 数据权限修改 DTO
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DataScopeDto {
    #[garde(skip)]
    pub role_id: i64,
    /// 数据范围（1全部 2自定义 3本部门 4本部门及以下 5仅本人）
    #[garde(length(chars, min = 1, max = 1))]
    pub data_scope: String,
    /// 自定义数据权限时勾选的部门 ID 列表（data_scope=2 时使用）
    #[serde(default)]
    #[garde(skip)]
    pub dept_ids: Vec<i64>,
    #[garde(skip)]
    pub dept_check_strictly: Option<bool>,
}

/// 角色已授权用户分页查询 DTO
#[derive(Debug, Clone, Deserialize, IntoParams)]
#[serde(rename_all = "camelCase")]
pub struct AuthUserQueryDto {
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
    pub role_id: i64,
    pub user_name: Option<String>,
    pub phonenumber: Option<String>,
}

impl From<&AuthUserQueryDto> for PageDomain {
    fn from(dto: &AuthUserQueryDto) -> Self {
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

/// 取消用户授权 DTO（单条）
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CancelAuthUserDto {
    pub user_id: i64,
    pub role_id: i64,
}

/// 批量授权用户查询参数（通过 URL query 传递）
#[derive(Debug, Deserialize, IntoParams)]
#[serde(rename_all = "camelCase")]
pub struct AuthUserSelectDto {
    pub role_id: i64,
    /// 逗号分隔的用户 ID 字符串（对齐前端 params: data）
    pub user_ids: String,
}

/// 角色部门树视图对象（对齐前端 RoleDeptTreeResult）
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RoleDeptTreeVo {
    pub checked_keys: Vec<i64>,
    pub depts: Vec<TreeSelectVo>,
}

// ==================== Service 实现 ====================

/// 角色列表允许排序的列白名单（数据库列名 snake_case；前端 prop 经 camel_to_snake 归一后匹配）。
///
/// 覆盖角色业务展示列；`custom_sql`、`tenant_id`、`del_flag` 等内部列不开放动态排序。
const SORTABLE_COLUMNS: &[(&str, RoleColumn)] = &[
    ("role_id", RoleColumn::RoleId),
    ("role_name", RoleColumn::RoleName),
    ("role_key", RoleColumn::RoleKey),
    ("role_sort", RoleColumn::RoleSort),
    ("status", RoleColumn::Status),
    ("create_time", RoleColumn::CreateTime),
];

/// 角色已授权/未授权用户列表允许排序的列白名单（查询目标为 sys_user 表）。
///
/// `password`（凭据哈希）、`login_ip`（审计）、`tenant_id` 等内部/敏感列不开放动态排序。
const AUTH_USER_SORTABLE_COLUMNS: &[(&str, UserColumn)] = &[
    ("user_id", UserColumn::UserId),
    ("user_name", UserColumn::UserName),
    ("nick_name", UserColumn::NickName),
    ("phonenumber", UserColumn::Phonenumber),
    ("status", UserColumn::Status),
    ("create_time", UserColumn::CreateTime),
];

/// 权限缓存 key 前缀（单一事实源 = `common::constants::PERM_CACHE_PREFIX`）
use crate::common::constants::PERM_CACHE_PREFIX;

/// 角色模块 Service
///
/// 数据访问通过 Repository 层委托：
/// - role_repo: sys_role 表 CRUD
/// - role_menu_repo: sys_role_menu 关联表 CRUD
/// - role_dept_repo: sys_role_dept 关联表 CRUD（数据权限）
/// - user_role_repo: sys_user_role 关联表 CRUD（级联清理 + 授权用户管理）
/// - dept_repo: sys_dept 表查询（部门树）
/// - store: 共享态存储（SharedStore），用于权限缓存失效
/// - 事务通过 role_repo.base().db() 获取连接
#[derive(Clone)]
pub struct SysRoleService {
    role_repo: SysRoleRepository,
    role_menu_repo: SysRoleMenuRepository,
    /// 字段权限矩阵（角色删除级联清理用；矩阵读写经 SysRoleFieldPermService 独立入口）
    role_field_perm_repo: SysRoleFieldPermRepository,
    role_dept_repo: SysRoleDeptRepository,
    user_role_repo: SysUserRoleRepository,
    user_repo: SysUserRepository,
    dept_repo: SysDeptRepository,
    /// 菜单表只读访问（§27.13.4 授予前门禁：按 menu_id 取 perms 做覆盖校验）
    menu_repo: SysMenuRepository,
    /// 租户套餐服务（§27.6 生效点①：角色授权 `menu_ids ⊆ 套餐白名单` 校验）
    tenant_service: crate::service::SysTenantService,
    /// 共享态存储（权限缓存失效）
    store: Arc<dyn SharedStore>,
}

impl SysRoleService {
    pub fn new(db: DatabaseConnection, store: Arc<dyn SharedStore>) -> Self {
        Self {
            role_repo: SysRoleRepository::new(db.clone()),
            role_menu_repo: SysRoleMenuRepository::new(db.clone()),
            role_field_perm_repo: SysRoleFieldPermRepository::new(db.clone()),
            role_dept_repo: SysRoleDeptRepository::new(db.clone()),
            user_role_repo: SysUserRoleRepository::new(db.clone()),
            user_repo: SysUserRepository::new(db.clone()),
            dept_repo: SysDeptRepository::new(db.clone()),
            menu_repo: SysMenuRepository::new(db.clone()),
            tenant_service: crate::service::SysTenantService::new(db, store.clone()),
            store,
        }
    }

    /// 获取数据库连接引用（用于事务）
    fn db(&self) -> &DatabaseConnection {
        self.role_repo.base().db()
    }

    /// b574：角色管理事务统一错误映射——保留闭包内已构造的业务错误，
    /// 仅把连接层错误折叠为 500 `tx_failed` 并保留 source。
    fn map_role_tx_error(e: sea_orm::TransactionError<ServiceError>) -> ServiceError {
        match e {
            sea_orm::TransactionError::Transaction(se) => se,
            sea_orm::TransactionError::Connection(db_err) => {
                tracing::error!("角色管理事务连接错误: {}", db_err);
                ServiceError::internal(&crate::tr!("error.common.tx_failed")).with_source(db_err)
            }
        }
    }

    /// §27.13.4 授予前门禁：待授予租户角色的菜单 perms 必须"可授予"。
    ///
    /// 不可授予的情况（见 `common::features::is_grantable_perm_with_features`）：
    /// ① 平台专属能力前缀（`is_platform_only_perm`，如 `system:backup:*` / `monitor:log:*`）
    ///    ——**除非**租户有效能力位（平台天花板 ∩ 套餐）已显式解锁该项；
    /// ② 命中 tier2 的 perms（表带 tenant_id 但集合读路径未接过滤）。
    ///
    /// `effective_tid == 0`（平台角色授权）不受限；目录 / 无 perms 的菜单天然通过。
    /// 授权菜单必须**全部**解析到未删除的菜单行（b284）
    ///
    /// 为什么单列一步：`ensure_menus_in_package` / `ensure_menus_filter_coverage` 都是
    /// "对**查到的那部分**判合规"，缺失/已软删的 id 在 `find_perms_by_ids`（`del_flag='0'`）
    /// 里根本没有行 ⇒ 两条判据都不会点名它。而写入侧 `sys_role_menu` 照插原样，
    /// 读侧菜单树按 `del_flag` 过滤后不显示 ⇒ 管理员以为已授权、实际没有
    /// （与 b284 W6 的 `unresolved_ids` 同一判据，这是它在菜单维度的副本）。
    ///
    /// 顺序契约与 `sys_user_service` 的从属 id 校验一致：**先存在（400）再归属（403）**。
    async fn ensure_menus_exist(&self, menu_ids: &[i64]) -> Result<(), ServiceError> {
        let rows = self.menu_repo.find_perms_by_ids(menu_ids).await?;
        let resolved: Vec<i64> = rows.iter().map(|(id, _)| *id).collect();
        let missing = crate::common::batch_ids::unresolved_ids(menu_ids, &resolved);
        if !missing.is_empty() {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.common.menu_missing_or_deleted",
                count = missing.len(),
                ids = crate::common::batch_ids::format_ids_for_error(&missing)
            )));
        }
        Ok(())
    }

    async fn ensure_menus_filter_coverage(
        &self,
        menu_ids: &[i64],
        effective_tid: i64,
    ) -> Result<(), ServiceError> {
        if effective_tid == 0 || menu_ids.is_empty() {
            return Ok(());
        }
        // 有效能力位：三层开关的中间层（平台 `[features]` 为天花板 ∩ 租户套餐
        // `sys_tenant_package.features`）。全 `off` 时与本门禁原语义逐条等价。
        let features =
            crate::service::sys_tenant_service::tenant_features_conn(self.db(), effective_tid)
                .await?;
        let rows = self.menu_repo.find_perms_by_ids(menu_ids).await?;
        let perms_list: Vec<&str> = rows
            .iter()
            .filter_map(|(_, perms)| perms.as_deref())
            .filter(|p| !p.is_empty())
            .collect();
        if let Err(offender) = crate::common::features::ensure_menu_filter_coverage_with_features(
            perms_list, &features,
        ) {
            tracing::warn!(
                tenant_id = effective_tid,
                perms = %offender,
                "拒绝向租户角色授予不可授予菜单（平台专属未解锁 / tier2 未过滤，§27.13.4）"
            );
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.tenant.menu_filter_uncovered",
                perms = offender
            )));
        }
        Ok(())
    }

    // ==================== 权限缓存失效 ====================

    /// 失效指定用户的权限缓存（best-effort，失败仅记日志不阻断业务）
    pub async fn invalidate_perm_cache(&self, user_id: i64) {
        let key = format!("{}{}", PERM_CACHE_PREFIX, user_id);
        if let Err(e) = self.store.del(std::slice::from_ref(&key)).await {
            tracing::warn!("失效权限缓存 {} 失败: {}", key, e);
        }
    }

    /// 失效所有用户权限缓存（角色变更时）。
    ///
    /// 委托 `common::perm_cache` 的**唯一实现**（菜单/租户/启动收敛三条路径同源）；
    /// 立案理由（原先四份实现里两份在 `scan` 失败时静默 return）见该模块文档。
    pub async fn invalidate_all_perm_cache(&self) {
        crate::common::perm_cache::invalidate_all_perm_cache(&self.store, "角色").await;
    }

    /// 分页查询角色（仅未删除）
    ///
    /// 数据权限（P0-R81-004 / REGRESS-004）：当传入 operator_user_id 时，按 operator 角色的 data_scope 过滤：
    /// - data_scope=1（全部）：不过滤
    /// - data_scope=5（仅本人）：仅返回 operator 已绑定的角色（role_id IN operator.role_ids）
    /// - data_scope=2/3/4（自定义/本部门/本部门及以下）：角色无 dept_id 概念，
    ///   安全失败策略：降级为"仅本人"，避免普通管理员看到所有角色
    ///
    /// 取 operator 所有角色中 data_scope 值最小者（最宽松）生效。
    /// 超管（user_id==1）短路：直接返回全部。
    /// 角色下拉选项（optionselect；启用 + 未删 + 租户行级过滤）
    ///
    /// 供数据权限规则页等"角色下拉"场景；不走 data_scope（下拉是身份枚举，
    /// 不是业务数据读取——与 get_role_page 的 P0-6 口径区分）。
    pub async fn list_role_options(
        &self,
        tenant_scope: Option<i64>,
    ) -> Result<Vec<RoleOptionVo>, ServiceError> {
        let rows = self.role_repo.find_all_enabled(tenant_scope).await?;
        Ok(rows
            .into_iter()
            .map(|r| RoleOptionVo {
                role_id: r.role_id,
                role_name: r.role_name,
                role_key: r.role_key,
            })
            .collect())
    }

    pub async fn get_role_page(
        &self,
        query: RoleQueryDto,
        operator_user_id: Option<i64>,
        tenant_scope: Option<i64>,
    ) -> Result<(Vec<SysRoleModel>, u64), ServiceError> {
        // b372：创建时间窗口（列表与导出共用 `parse_role_window`，禁止各写一份）
        let (begin, end) = parse_role_window(&query)?;
        let page = PageDomain::from(&query);
        let offset = page.offset();
        let limit = page.limit();
        // 动态排序：白名单命中才生效，未命中/缺省由 repository 回退默认排序
        let sort = page.order_by_column.as_deref().and_then(|prop| {
            sort::resolve_column::<crate::entity::sys_role::Entity>(prop, SORTABLE_COLUMNS)
                .map(|col| SortOrder::new(col, sort::parse_direction(page.is_asc.as_deref())))
        });

        // 数据权限过滤参数（P0-6 统一入口）
        let mut scope_role_ids: Option<Vec<i64>> = None;

        if let Some(op_uid) = operator_user_id {
            scope_role_ids = self.resolve_scope_role_ids(op_uid).await?;
        }

        let scope_ref = scope_role_ids.as_deref();
        // 通过 Repository 多条件分页查询（含 data_scope 过滤）
        let (rows, total) = self
            .role_repo
            .find_page_with_data_scope(
                offset,
                limit,
                query.role_name.as_deref(),
                query.role_key.as_deref(),
                query.status.as_deref(),
                scope_ref,
                begin,
                end,
                tenant_scope,
                sort,
            )
            .await?;
        Ok((rows, total))
    }

    /// 导出角色列表（受 EXPORT_MAX_ROWS 限制，避免无上限查询导致 OOM）
    pub async fn export_roles(
        &self,
        query: RoleQueryDto,
        operator_user_id: Option<i64>,
        tenant_scope: Option<i64>,
    ) -> Result<Vec<SysRoleModel>, ServiceError> {
        // P0-2 修复：导出接口需应用与 list 相同的数据权限过滤，防止越权导出（P0-6 统一入口）
        let scope_role_ids: Option<Vec<i64>> = match operator_user_id {
            Some(uid) => self.resolve_scope_role_ids(uid).await?,
            None => None,
        };

        // 导出与页面列表同序：动态排序白名单解析口径一致
        let page = PageDomain::from(&query);
        // b372：导出的时间窗口与列表同源（此前列表/导出都丢参数，导出侧尤其危险——
        // 用户以为"筛选后导出"，拿到的却是全量行）
        let (begin, end) = parse_role_window(&query)?;
        let sort = page.order_by_column.as_deref().and_then(|prop| {
            sort::resolve_column::<crate::entity::sys_role::Entity>(prop, SORTABLE_COLUMNS)
                .map(|col| SortOrder::new(col, sort::parse_direction(page.is_asc.as_deref())))
        });

        // 导出使用大分页，获取全部符合条件的记录（上限 EXPORT_MAX_ROWS + 数据权限过滤）
        let (rows, _) = self
            .role_repo
            .find_page_with_data_scope(
                0,
                crate::common::page::EXPORT_MAX_ROWS,
                query.role_name.as_deref(),
                query.role_key.as_deref(),
                query.status.as_deref(),
                scope_role_ids.as_deref(),
                begin,
                end,
                tenant_scope,
                sort,
            )
            .await?;
        Ok(rows)
    }

    /// 计算操作人的数据范围角色 ID 集合（P0-6 统一入口）
    ///
    /// 供 get_role_page / export_roles / get_role_by_id 等所有角色查询端点复用，
    /// 杜绝"list 有过滤、旁路端点裸奔"的 data_scope 不一致越权。
    ///
    /// - 超管（user_id==1）或 data_scope=1（全部）：返回 `None`（不过滤）
    /// - 其他（角色无 dept_id，data_scope 2/3/4/5 降级为"仅本人"）：返回 `Some(ids)`，
    ///   即 operator 已绑定的角色 ID 集合（可能为空）
    async fn resolve_scope_role_ids(
        &self,
        operator_user_id: i64,
    ) -> Result<Option<Vec<i64>>, ServiceError> {
        // 超管短路
        if operator_user_id == SUPER_ADMIN_USER_ID {
            return Ok(None);
        }
        let op_roles = self.role_repo.find_by_user_id(operator_user_id).await?;
        let min_scope = crate::common::data_scope::min_data_scope(&op_roles);
        let ids: Vec<i64> = op_roles.iter().map(|r| r.role_id).collect();
        match min_scope {
            Some(1) => Ok(None), // 全部数据：不追加过滤
            _ => Ok(Some(ids)),  // 2/3/4/5/未知/缺失：安全失败，仅本人角色
        }
    }

    /// 批量 role_id → tenant_id（仅取"存在且未软删"的行）。
    ///
    /// b71 N+1 治理：批量删除角色的**审计归属预解析**原先逐 ID 调 [`Self::get_role_by_id`]
    /// （每次还装配菜单/权限集合），而该处真正需要的只有租户列。改走仓储 `find_by_ids`
    /// 单条 `is_in` 查询。口径与 `get_role_by_id` 一致：`del_flag = '2'` 视为不存在。
    pub async fn tenant_ids_by_role_ids(
        &self,
        role_ids: &[i64],
    ) -> Result<std::collections::HashMap<i64, i64>, ServiceError> {
        Ok(self
            .role_repo
            .find_by_ids(role_ids)
            .await?
            .into_iter()
            .map(|r| (r.role_id, r.tenant_id))
            .collect())
    }

    /// 查询角色详情（含 menu_ids）
    ///
    /// P0-6：`operator_user_id` 传入时校验角色在数据范围内（不在则 404，避免暴露存在性）。
    pub async fn get_role_by_id(
        &self,
        role_id: i64,
        operator_user_id: Option<i64>,
    ) -> Result<RoleVo, ServiceError> {
        let role = self
            .role_repo
            .base()
            .find_by_id(role_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.role.not_found")))?;
        if role.del_flag.as_deref() == Some("2") {
            return Err(ServiceError::not_found(&crate::tr!("error.role.not_found")));
        }

        // P0-6 数据范围校验
        if let Some(uid) = operator_user_id {
            let scope_ids = self.resolve_scope_role_ids(uid).await?;
            if let Some(ref ids) = scope_ids
                && !ids.contains(&role_id)
            {
                return Err(ServiceError::not_found(&crate::tr!("error.role.not_found")));
            }
        }

        let menu_ids = self.get_menu_ids_by_role_id(role_id).await?;
        Ok(RoleVo { role, menu_ids })
    }

    /// 带**租户边界**的角色详情（b95）：数据范围只回答"这个人能看到哪些角色"，
    /// 不回答"这个角色属于哪个租户"。读面（角色详情 / 角色菜单树）都必须叠这条，
    /// 否则租户操作者用猜到的 role_id 就能读到他租角色的 menu_ids。
    ///
    /// 平台操作者（`tid=0`）经 `tenant_allowed` 放行全部租户（平台代管）。
    pub async fn get_role_by_id_scoped(
        &self,
        role_id: i64,
        operator_user_id: Option<i64>,
        operator_tid: i64,
    ) -> Result<RoleVo, ServiceError> {
        self.ensure_role_in_operator_tenant(operator_tid, role_id)
            .await?;
        self.get_role_by_id(role_id, operator_user_id).await
    }

    /// 新增角色（事务：插入角色 + 批量插入菜单关联）
    /// 写入侧数据范围档位守卫（`add_role` / `edit_role` / `update_data_scope` 三条路径共用）。
    ///
    /// 判据单一事实源 = [`crate::common::data_scope::is_valid_data_scope`]。读取侧的 `_ =>` 兜底
    /// 只保证"不越权"，不保证"显示与行为一致"：非法档位若允许落库，管理端显示 `9`、
    /// 实际过滤却是"本部门"，且 `min_data_scope` 取最小值会让 `0` 覆盖同用户其他角色的合法档。
    /// `None` = 新增缺省 / 编辑不改，由调用方回落 `"1"`，此处不判。
    fn ensure_data_scope(raw: Option<&String>) -> Result<(), ServiceError> {
        if let Some(v) = raw
            && !crate::common::data_scope::is_valid_data_scope(v)
        {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.role.data_scope_invalid"
            )));
        }
        Ok(())
    }

    pub async fn add_role(
        &self,
        mut dto: RoleAddDto,
        operator: &str,
        operator_tid: i64,
        operator_uid: Option<i64>,
    ) -> Result<SysRoleModel, ServiceError> {
        // b370：标识字段先归一化（去首尾空白与零宽字符），再进 garde 与唯一性判定——
        // 顺序反了等于按未归一化值判 `min`：`" "` 长度 1 会通过 `min = 1`
        // 建出"看起来空白"的键；带尾随空格的键会与同名键并存（肉眼不可分）。
        crate::utils::text_norm::trim_in_place(&mut dto.role_name);
        crate::utils::text_norm::trim_in_place(&mut dto.role_key);
        crate::common::i18n::validate(&dto)?;
        // yn 状态闸（b377）：闭包内不能落（? 类型不符），置于公开入口校验链
        crate::common::yn_status::ensure_yn_status("status", Some(&dto.status))?;
        Self::ensure_data_scope(dto.data_scope.as_ref())?;
        // b366：`menu_ids` 是 JSON 数组，绕过 `parse_id_list` 的解析期上限——超量时会一路进
        // `is_in(...)` 与逐条授权写入（SQLite 超绑定变量上限 ⇒ 500）。与逗号列表共用上限。
        crate::utils::ensure_id_list_len(dto.menu_ids.as_ref().map_or(0, Vec::len))?;
        // b574：同一次请求内重复 menu_id 会在 sys_role_menu 复合主键上撞唯一约束（500），
        // 先去重保序再入库（长度上限按原输入先判，避免超量请求借重复绕过）。
        if let Some(ids) = dto.menu_ids.as_mut() {
            *ids = crate::common::batch_ids::dedupe_preserving_order(ids);
        }

        // role_key 查重（**租户内唯一**，与唯一索引 uk_sys_role_tenant_key 语义对齐，台账 P0-3）：
        // 查重范围 = 角色归属租户（新角色归属操作者租户，见下方 am.tenant_id），
        // 而非全局——否则不同租户无法使用同名 role_key。
        //
        // b346：查重本身挪到闸内（见下），这里只保留"提前失败"的位置说明——原实现在
        // `acquire_rbac_bind` 之前，两个并发同名创建都能通过预检、后到者靠唯一索引兜底。
        // 角色创建没有 CPU 重活，闸内双检的成本可以忽略。

        // b338：角色-菜单/字段权限写入与「菜单删除」、角色本身与「用户角色绑定」共用一把闸。
        // 抢闸早于下面所有"菜单存在/套餐白名单/可授予"校验——校验读到的父行若在抢闸前
        // 已被并发删除，闸就白加了（b337 的"闸只串行化写、不串行化读的时点"同形）。
        let _rbac_guard = crate::common::write_guard::acquire_rbac_bind(&self.store).await?;
        // b346：闸内双检——唯一性最终由这里决定（与 add_user 同一修法，见其注释）
        if self
            .role_repo
            .find_by_role_key_in_tenant(&dto.role_key, operator_tid)
            .await?
            .is_some()
        {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.role.perm_key_exists"
            )));
        }

        // §27.6 生效点①：授权菜单必须 ⊆ 租户套餐白名单（无套餐/平台租户 → 不限制）
        if let Some(ids) = dto.menu_ids.as_deref()
            && !ids.is_empty()
        {
            // b284：先"存在且未删除"，再"套餐白名单"，最后"可授予"——缺失 id 不得静默跳过
            self.ensure_menus_exist(ids).await?;
            self.tenant_service
                .ensure_menus_in_package(operator_tid, ids)
                .await?;
            // §27.13.4 授予前门禁：不可授予 perms（平台专属 / tier2 未过滤）不得下放租户角色
            self.ensure_menus_filter_coverage(ids, operator_tid).await?;
        }

        let role_repo = self.role_repo.clone();
        let role_menu_repo = self.role_menu_repo.clone();
        let result = self
            .db()
            .transaction::<_, SysRoleModel, ServiceError>(|txn| {
                let now = crate::common::datetime::now_naive();
                let mut am = SysRoleActiveModel {
                    ..Default::default()
                };
                // 多租户 Phase 2：角色归属操作者租户（平台管理员=0）
                am.tenant_id = Set(operator_tid);
                am.role_name = Set(dto.role_name.clone());
                am.role_key = Set(dto.role_key.clone());
                am.role_sort = Set(dto.role_sort);
                // 新增角色 data_scope 默认 "1"（全部数据权限）
                am.data_scope = Set(dto.data_scope.clone().or_else(|| Some("1".to_string())));
                am.menu_check_strictly = Set(dto.menu_check_strictly);
                am.dept_check_strictly = Set(dto.dept_check_strictly);
                am.status = Set(dto.status.clone());
                am.del_flag = Set(Some("0".to_string()));
                am.create_by = Set(Some(operator.to_string()));
                am.create_time = Set(Some(now));
                am.update_by = Set(Some(operator.to_string()));
                am.update_time = Set(Some(now));
                am.remark = Set(dto.remark.clone());

                // 审计留痕块为 boxed()（需 'static），operator 为 &str 引用生命周期不足，
                // 克隆为 owned String 移入 async move 块
                let operator_owned = operator.to_string();
                let menu_ids = dto.menu_ids.clone();
                async move {
                    // 1. 插入 sys_role（通过 Repository）；b574：唯一索引兜底映射 400
                    let new_role = match role_repo.base().insert_conn(txn, am).await {
                        Ok(m) => m,
                        Err(e) if crate::common::db_error::is_unique_violation(&e) => {
                            return Err(ServiceError::bad_request(&crate::tr!(
                                "error.role.perm_key_exists"
                            )));
                        }
                        Err(e) => return Err(ServiceError::from(e)),
                    };

                    // 1.5 审计合规域：INSERT 变更留痕（同事务提交/回滚，失败令业务一并回滚）
                    let after =
                        crate::common::audit_snapshot::snapshot_or_null(&new_role, "add_role");
                    let audit_operator =
                        crate::service::sys_audit_change_service::resolve_operator(
                            txn,
                            operator_uid,
                            Some(operator_owned.as_str()),
                        )
                        .await;
                    crate::service::sys_audit_change_service::record_change(
                        txn,
                        "sys_role",
                        &new_role.role_id.to_string(),
                        crate::service::sys_audit_change_service::ACTION_INSERT,
                        None,
                        Some(after),
                        audit_operator,
                    )
                    .await?;

                    // 2. 若 menu_ids 非空，批量插入 sys_role_menu（通过 Repository）
                    if let Some(ids) = menu_ids
                        && !ids.is_empty()
                    {
                        let models: Vec<SysRoleMenuActiveModel> = ids
                            .into_iter()
                            .map(|mid| SysRoleMenuActiveModel {
                                role_id: Set(new_role.role_id),
                                menu_id: Set(mid),
                            })
                            .collect();
                        role_menu_repo.insert_many_conn(txn, models).await?;
                    }
                    Ok(new_role)
                }
                .boxed()
            })
            .await
            .map_err(Self::map_role_tx_error)?;

        Ok(result)
    }

    /// 修改角色（事务：更新角色 + 重分配菜单）
    pub async fn edit_role(
        &self,
        mut dto: RoleEditDto,
        operator: &str,
        operator_tid: i64,
        operator_uid: Option<i64>,
    ) -> Result<SysRoleModel, ServiceError> {
        // b370：标识字段先归一化（去首尾空白与零宽字符），再进 garde 与唯一性判定——
        // 顺序反了等于按未归一化值判 `min`：`" "` 长度 1 会通过 `min = 1`
        // 建出"看起来空白"的键；带尾随空格的键会与同名键并存（肉眼不可分）。
        crate::utils::text_norm::trim_opt_in_place(&mut dto.role_name);
        crate::utils::text_norm::trim_opt_in_place(&mut dto.role_key);
        crate::common::i18n::validate(&dto)?;
        // yn 状态闸（b377）：闭包内不能落（? 类型不符），置于公开入口校验链
        crate::common::yn_status::ensure_yn_status("status", dto.status.as_ref())?;
        Self::ensure_data_scope(dto.data_scope.as_ref())?;
        // b366：与 add_role 同一上限（JSON 数组入口，见其注释）
        crate::utils::ensure_id_list_len(dto.menu_ids.as_ref().map_or(0, Vec::len))?;
        if let Some(ids) = dto.menu_ids.as_mut() {
            *ids = crate::common::batch_ids::dedupe_preserving_order(ids);
        }

        // b574：RBAC 关联写闸提前到所有角色/唯一性读之前，避免预检读到旧快照后
        // 被并发角色绑定/删除改写；与 add_role/delete_role 保持同一锁序。
        let _rbac_guard = crate::common::write_guard::acquire_rbac_bind(&self.store).await?;

        // 查询角色是否存在（只认存活行）
        let existing = self
            .role_repo
            .find_active_by_id(dto.role_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.role.not_found")))?;
        // 多租户越权防护：只能修改本租户角色（平台操作者放行）
        if !crate::common::tenant::tenant_allowed(operator_tid, existing.tenant_id) {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }

        // 超管保护：SUPER_ADMIN_ROLE_ID 不允许修改 role_key
        if dto.role_id == SUPER_ADMIN_ROLE_ID
            && let Some(ref new_key) = dto.role_key
            && *new_key != existing.role_key
        {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.role.admin_perm_key_forbidden"
            )));
        }

        // role_key 查重：若 role_key 变更，校验新 role_key 是否已被**同租户内**其他角色占用
        // （与唯一索引 uk_sys_role_tenant_key 语义对齐，台账 P0-3；平台操作者代管租户角色时
        // 按**角色归属租户**校验）
        if let Some(ref new_key) = dto.role_key
            && *new_key != existing.role_key
        {
            let dup = self
                .role_repo
                .find_by_role_key_in_tenant(new_key, existing.tenant_id)
                .await?;
            if let Some(d) = &dup
                && d.role_id != dto.role_id
            {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.role.perm_key_exists"
                )));
            }
        }

        // §27.6 生效点①：授权菜单必须 ⊆ 角色所属租户的套餐白名单。
        // 平台操作者（tid=0）代管租户角色时，按**角色归属租户**校验（受影响的正是它）。
        if let Some(ids) = dto.menu_ids.as_deref()
            && !ids.is_empty()
        {
            let effective_tid = if operator_tid == 0 {
                existing.tenant_id
            } else {
                operator_tid
            };
            // b284：与 create 同一顺序契约（先存在再归属）
            self.ensure_menus_exist(ids).await?;
            self.tenant_service
                .ensure_menus_in_package(effective_tid, ids)
                .await?;
            // §27.13.4 授予前门禁：不可授予 perms（平台专属 / tier2 未过滤）不得下放租户角色
            self.ensure_menus_filter_coverage(ids, effective_tid)
                .await?;
        }

        // b574：显式列更新 + update_time 快照 CAS + 存活过滤。不把 existing 整行
        // 转 ActiveModel 回写，避免并发修改被旧快照覆盖、也避免把软删行复活。
        let before_snapshot =
            crate::common::audit_snapshot::snapshot_or_null(&existing, "edit_role");
        let snapshot_update_time = existing.update_time;
        let new_role_name = dto
            .role_name
            .clone()
            .unwrap_or_else(|| existing.role_name.clone());
        let new_role_key = dto
            .role_key
            .clone()
            .unwrap_or_else(|| existing.role_key.clone());
        let new_role_sort = dto.role_sort.unwrap_or(existing.role_sort);
        let new_data_scope = dto
            .data_scope
            .clone()
            .map(Some)
            .unwrap_or_else(|| existing.data_scope.clone());
        let new_menu_check_strictly = dto.menu_check_strictly.or(existing.menu_check_strictly);
        let new_dept_check_strictly = dto.dept_check_strictly.or(existing.dept_check_strictly);
        let new_status = dto
            .status
            .clone()
            .unwrap_or_else(|| existing.status.clone());
        let new_remark = dto.remark.clone().or_else(|| existing.remark.clone());
        let update_by = operator.to_string();
        let role_id = dto.role_id;
        let menu_ids = dto.menu_ids.clone();
        let role_repo = self.role_repo.clone();
        let role_menu_repo = self.role_menu_repo.clone();
        let result = self
            .db()
            .transaction::<_, SysRoleModel, ServiceError>(|txn| {
                let am = SysRoleActiveModel {
                    role_name: Set(new_role_name.clone()),
                    role_key: Set(new_role_key.clone()),
                    role_sort: Set(new_role_sort),
                    data_scope: Set(new_data_scope.clone()),
                    menu_check_strictly: Set(new_menu_check_strictly),
                    dept_check_strictly: Set(new_dept_check_strictly),
                    status: Set(new_status.clone()),
                    remark: Set(new_remark.clone()),
                    update_by: Set(Some(update_by.clone())),
                    update_time: Set(Some(crate::common::datetime::now_naive())),
                    ..Default::default()
                };
                let menu_ids = menu_ids.clone();
                let operator_owned = update_by.clone();
                async move {
                    let time_filter = match snapshot_update_time {
                        Some(t) => RoleColumn::UpdateTime.eq(t),
                        None => RoleColumn::UpdateTime.is_null(),
                    };
                    let changed = match SysRoleEntity::update_many()
                        .set(am)
                        .filter(RoleColumn::RoleId.eq(role_id))
                        .filter(time_filter)
                        .filter(crate::common::alive::role_alive_condition())
                        .exec(txn)
                        .await
                    {
                        Ok(c) => c,
                        Err(e) if crate::common::db_error::is_unique_violation(&e) => {
                            return Err(ServiceError::bad_request(&crate::tr!(
                                "error.role.perm_key_exists"
                            )));
                        }
                        Err(e) => return Err(ServiceError::from(e)),
                    };
                    if changed.rows_affected != 1 {
                        let alive = role_repo.find_active_by_id_conn(txn, role_id).await?;
                        return Err(if alive.is_some() {
                            ServiceError::bad_request(&crate::tr!("error.role.conflict"))
                        } else {
                            ServiceError::not_found(&crate::tr!("error.role.not_found"))
                        });
                    }
                    let updated = role_repo
                        .find_active_by_id_conn(txn, role_id)
                        .await?
                        .ok_or_else(|| {
                            ServiceError::not_found(&crate::tr!("error.role.not_found"))
                        })?;

                    // 2. 若 menu_ids 为 Some（非 None），重分配菜单（通过 Repository）
                    if let Some(ids) = menu_ids {
                        role_menu_repo.delete_by_role_id_conn(txn, role_id).await?;
                        if !ids.is_empty() {
                            let models: Vec<SysRoleMenuActiveModel> = ids
                                .into_iter()
                                .map(|mid| SysRoleMenuActiveModel {
                                    role_id: Set(role_id),
                                    menu_id: Set(mid),
                                })
                                .collect();
                            role_menu_repo.insert_many_conn(txn, models).await?;
                        }
                    }

                    // 3. 审计合规域：UPDATE 变更留痕（同事务提交/回滚，失败令业务一并回滚）
                    let after =
                        crate::common::audit_snapshot::snapshot_or_null(&updated, "edit_role");
                    let audit_operator =
                        crate::service::sys_audit_change_service::resolve_operator(
                            txn,
                            operator_uid,
                            Some(operator_owned.as_str()),
                        )
                        .await;
                    crate::service::sys_audit_change_service::record_change(
                        txn,
                        "sys_role",
                        &updated.role_id.to_string(),
                        crate::service::sys_audit_change_service::ACTION_UPDATE,
                        Some(before_snapshot),
                        Some(after),
                        audit_operator,
                    )
                    .await?;
                    Ok(updated)
                }
                .boxed()
            })
            .await
            .map_err(Self::map_role_tx_error)?;
        // 角色变更影响绑定该角色的用户权限，全量失效权限缓存
        self.invalidate_all_perm_cache().await;

        Ok(result)
    }

    /// 删除角色（事务：级联清理 + 软删除）
    ///
    /// M-1 Major TOCTOU 修复：用户关联检查移入事务内，避免事务外预检查后
    /// 被其他事务插入新关联（TOCTOU）导致数据不一致。
    pub async fn delete_role(
        &self,
        role_id: i64,
        operator: &str,
        operator_tid: i64,
        operator_uid: Option<i64>,
    ) -> Result<(), ServiceError> {
        // 超管保护
        if role_id == SUPER_ADMIN_ROLE_ID {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.role.admin_delete_forbidden"
            )));
        }

        // b574：RBAC 关联写闸提前到角色读取之前，与并发绑定/删除串行化
        let _rbac_guard = crate::common::write_guard::acquire_rbac_bind(&self.store).await?;

        let existing = self
            .role_repo
            .find_active_by_id(role_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.role.not_found")))?;
        // 多租户越权防护：只能删除本租户角色（平台操作者放行）
        if !crate::common::tenant::tenant_allowed(operator_tid, existing.tenant_id) {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }

        let role_repo = self.role_repo.clone();
        let role_menu_repo = self.role_menu_repo.clone();
        let role_field_perm_repo = self.role_field_perm_repo.clone();
        let role_dept_repo = self.role_dept_repo.clone();
        let user_role_repo = self.user_role_repo.clone();
        let operator_owned = operator.to_string();
        // b574：事务内重新读存活行 + 用户关联校验 + 显式列 CAS 软删，成功后才写
        // DELETE 审计与级联清理，避免旧快照覆盖并发修改或重复记账。
        self.db()
            .transaction::<_, (), ServiceError>(|txn| {
                let operator_owned = operator_owned.clone();
                async move {
                    let existing = role_repo
                        .find_active_by_id_conn(txn, role_id)
                        .await?
                        .ok_or_else(|| {
                            ServiceError::not_found(&crate::tr!("error.role.not_found"))
                        })?;
                    // 0. TOCTOU 防护：事务内重新检查用户关联
                    let user_count = user_role_repo.count_by_role_id_conn(txn, role_id).await?;
                    if user_count > 0 {
                        return Err(ServiceError::bad_request(&crate::tr!(
                            "error.role.assigned_to_user",
                            id = role_id
                        )));
                    }

                    // 释放唯一字段值，避免软删除后唯一索引冲突（uk_sys_role_key）
                    let deleted_role_key =
                        crate::common::soft_delete_key::freed_key(&existing.role_key, role_id, 100);
                    let before_snapshot =
                        crate::common::audit_snapshot::snapshot_or_null(&existing, "delete_role");
                    let snapshot_update_time = existing.update_time;
                    let am = SysRoleActiveModel {
                        del_flag: Set(Some("2".to_string())),
                        role_key: Set(deleted_role_key),
                        update_by: Set(Some(operator_owned.clone())),
                        update_time: Set(Some(crate::common::datetime::now_naive())),
                        ..Default::default()
                    };
                    let time_filter = match snapshot_update_time {
                        Some(t) => RoleColumn::UpdateTime.eq(t),
                        None => RoleColumn::UpdateTime.is_null(),
                    };
                    let changed = SysRoleEntity::update_many()
                        .set(am)
                        .filter(RoleColumn::RoleId.eq(role_id))
                        .filter(time_filter)
                        .filter(crate::common::alive::role_alive_condition())
                        .exec(txn)
                        .await?;
                    if changed.rows_affected != 1 {
                        let alive = role_repo.find_active_by_id_conn(txn, role_id).await?;
                        return Err(if alive.is_some() {
                            ServiceError::bad_request(&crate::tr!("error.role.conflict"))
                        } else {
                            ServiceError::not_found(&crate::tr!("error.role.not_found"))
                        });
                    }

                    // 1.5 审计合规域：DELETE 变更留痕（成功更新后写，同事务提交/回滚）
                    let audit_operator =
                        crate::service::sys_audit_change_service::resolve_operator(
                            txn,
                            operator_uid,
                            Some(operator_owned.as_str()),
                        )
                        .await;
                    crate::service::sys_audit_change_service::record_change(
                        txn,
                        "sys_role",
                        &role_id.to_string(),
                        crate::service::sys_audit_change_service::ACTION_DELETE,
                        Some(before_snapshot),
                        None,
                        audit_operator,
                    )
                    .await?;

                    // 2. 物理删除 sys_role_menu 关联（通过 Repository）
                    role_menu_repo.delete_by_role_id_conn(txn, role_id).await?;

                    // 2.5 物理删除 sys_role_field_perm 级联（对齐 role_menu 清理纪律）
                    role_field_perm_repo
                        .delete_by_role_ids_conn(txn, &[role_id])
                        .await?;

                    // 2.6 物理删除 sys_role_dept 级联（b270）
                    role_dept_repo.delete_by_role_id_conn(txn, role_id).await?;

                    // 3. 物理删除 sys_user_role 关联（冗余保护，正常应已被上面校验拦截）
                    user_role_repo.delete_by_role_id_conn(txn, role_id).await?;
                    Ok(())
                }
                .boxed()
            })
            .await
            .map_err(Self::map_role_tx_error)?;
        // 角色删除影响绑定该角色的用户权限，全量失效权限缓存
        self.invalidate_all_perm_cache().await;
        Ok(())
    }

    /// 批量删除角色（原子事务，R8-API-008）
    ///
    /// 所有角色删除操作包装在单个事务中，保证原子性：
    /// - 任一角色校验失败（超管保护/已分配用户/不存在）→ 整个事务回滚
    /// - 任一 DB 操作失败 → 整个事务回滚
    ///
    /// 对比 handler 层 for 循环调用 delete_role：
    /// - 旧方案：第 2 个角色删除失败时第 1 个已删，第 3 个未删，数据状态不一致
    /// - 新方案：全部成功才提交，部分失败回滚到操作前状态
    pub async fn delete_roles(
        &self,
        role_ids: Vec<i64>,
        operator: &str,
        operator_tid: i64,
        operator_uid: Option<i64>,
    ) -> Result<(), ServiceError> {
        // b131：重复 id 归一在循环之前——否则第二次读到上一轮刚软删的行，整批 404
        let role_ids = crate::common::batch_ids::dedupe_preserving_order(&role_ids);
        // 预校验：超管保护（事务外快速失败）
        if role_ids.contains(&SUPER_ADMIN_ROLE_ID) {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.role.admin_delete_forbidden"
            )));
        }

        // 单个 ID 直接走 delete_role（保持原有事务行为）
        if role_ids.len() == 1 {
            return self
                .delete_role(role_ids[0], operator, operator_tid, operator_uid)
                .await;
        }

        // b574：RBAC 关联写闸提前到批量目标读取之前，避免预检读被并发写穿透
        let _rbac_guard = crate::common::write_guard::acquire_rbac_bind(&self.store).await?;

        // 多租户越权防护（批量）：任一所选角色跨越操作者租户即整体拒绝（平台操作者放行）
        let targets = self.role_repo.find_by_ids(&role_ids).await?;
        if let Some(missing) = role_ids
            .iter()
            .find(|id| !targets.iter().any(|r| r.role_id == **id))
        {
            return Err(ServiceError::not_found(&crate::tr!(
                "error.role.not_found_by_id",
                id = *missing
            )));
        }
        if targets
            .iter()
            .any(|r| !crate::common::tenant::tenant_allowed(operator_tid, r.tenant_id))
        {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }

        let role_repo = self.role_repo.clone();
        let role_field_perm_repo = self.role_field_perm_repo.clone();
        let user_role_repo = self.user_role_repo.clone();
        let db = self.db().clone();
        let operator_owned = operator.to_string();

        db.transaction::<_, (), ServiceError>(|txn| {
            let operator_owned = operator_owned.clone();
            async move {
                let all_ids = role_ids.clone();
                // b574：只读取存活角色，后续逐条 CAS 软删并校验影响行数
                let mut found: std::collections::HashMap<i64, SysRoleModel> = role_repo
                    .find_active_by_ids_conn(txn, &role_ids)
                    .await?
                    .into_iter()
                    .map(|m| (m.role_id, m))
                    .collect();
                let user_counts: std::collections::HashMap<i64, i64> = user_role_repo
                    .count_by_role_ids_conn(txn, &all_ids)
                    .await?
                    .into_iter()
                    .collect();

                for role_id in role_ids {
                    let existing = found.remove(&role_id).ok_or_else(|| {
                        ServiceError::not_found(&crate::tr!(
                            "error.role.not_found_by_id",
                            id = role_id
                        ))
                    })?;

                    // 2. TOCTOU 防护：事务内重新检查用户关联（批查结果，缺失=0）
                    let user_count = user_counts.get(&role_id).copied().unwrap_or(0);
                    if user_count > 0 {
                        return Err(ServiceError::bad_request(&crate::tr!(
                            "error.role.assigned_to_user",
                            id = role_id
                        )));
                    }

                    // 3. 释放唯一字段值（避免软删除后唯一索引冲突）
                    let deleted_role_key =
                        crate::common::soft_delete_key::freed_key(&existing.role_key, role_id, 100);
                    let snapshot_update_time = existing.update_time;
                    let am = SysRoleActiveModel {
                        del_flag: Set(Some("2".to_string())),
                        role_key: Set(deleted_role_key),
                        update_by: Set(Some(operator_owned.clone())),
                        update_time: Set(Some(crate::common::datetime::now_naive())),
                        ..Default::default()
                    };
                    let time_filter = match snapshot_update_time {
                        Some(t) => RoleColumn::UpdateTime.eq(t),
                        None => RoleColumn::UpdateTime.is_null(),
                    };
                    let changed = SysRoleEntity::update_many()
                        .set(am)
                        .filter(RoleColumn::RoleId.eq(role_id))
                        .filter(time_filter)
                        .filter(crate::common::alive::role_alive_condition())
                        .exec(txn)
                        .await?;
                    if changed.rows_affected != 1 {
                        let alive = role_repo.find_active_by_id_conn(txn, role_id).await?;
                        return Err(if alive.is_some() {
                            ServiceError::bad_request(&crate::tr!("error.role.conflict"))
                        } else {
                            ServiceError::not_found(&crate::tr!(
                                "error.role.not_found_by_id",
                                id = role_id
                            ))
                        });
                    }

                    // 3.5 审计合规域：成功软删后写 DELETE 留痕（同事务）
                    crate::service::sys_audit_change_service::audit_delete(
                        txn,
                        "sys_role",
                        &role_id.to_string(),
                        &existing,
                        operator_uid,
                        Some(operator_owned.as_str()),
                    )
                    .await?;
                }

                // 5-6. 关联清理批量化：与逐角色删除完全同语义
                crate::entity::sys_role_menu::Entity::delete_many()
                    .filter(
                        crate::entity::sys_role_menu::Column::RoleId.is_in(all_ids.iter().copied()),
                    )
                    .exec(txn)
                    .await?;
                role_field_perm_repo
                    .delete_by_role_ids_conn(txn, &all_ids)
                    .await?;
                crate::entity::sys_role_dept::Entity::delete_many()
                    .filter(
                        crate::entity::sys_role_dept::Column::RoleId.is_in(all_ids.iter().copied()),
                    )
                    .exec(txn)
                    .await?;
                user_role_repo
                    .delete_by_role_ids_conn(txn, &all_ids)
                    .await?;
                Ok(())
            }
            .boxed()
        })
        .await
        .map_err(Self::map_role_tx_error)?;

        // 角色批量删除影响绑定这些角色的用户权限，全量失效权限缓存
        self.invalidate_all_perm_cache().await;
        Ok(())
    }

    /// 启停角色
    pub async fn update_role_status(
        &self,
        role_id: i64,
        status: &str,
        operator: &str,
        operator_tid: i64,
    ) -> Result<(), ServiceError> {
        crate::common::yn_status::ensure_yn_status("status", Some(&status.to_string()))?;
        // 超管保护：SUPER_ADMIN_ROLE_ID 不允许停用
        if role_id == SUPER_ADMIN_ROLE_ID && status == "1" {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.role.admin_disable_forbidden"
            )));
        }

        // b574：状态写入口补 RBAC 关联写闸，且抢闸早于角色读取
        let _rbac_guard = crate::common::write_guard::acquire_rbac_bind(&self.store).await?;

        let existing = self
            .role_repo
            .find_active_by_id(role_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.role.not_found")))?;
        // 多租户越权防护：只能启停本租户角色（平台操作者放行）
        if !crate::common::tenant::tenant_allowed(operator_tid, existing.tenant_id) {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }

        let now = crate::common::datetime::now_naive();
        let before_snapshot =
            crate::common::audit_snapshot::snapshot_or_null(&existing, "update_role_status_before");
        let snapshot_update_time = existing.update_time;
        let new_status = status.to_string();
        let operator_owned = operator.to_string();
        let role_repo = self.role_repo.clone();
        self.db()
            .transaction::<_, (), ServiceError>(|txn| {
                let operator_owned = operator_owned.clone();
                let new_status = new_status.clone();
                async move {
                    let am = SysRoleActiveModel {
                        status: Set(new_status),
                        update_by: Set(Some(operator_owned.clone())),
                        update_time: Set(Some(now)),
                        ..Default::default()
                    };
                    let time_filter = match snapshot_update_time {
                        Some(t) => RoleColumn::UpdateTime.eq(t),
                        None => RoleColumn::UpdateTime.is_null(),
                    };
                    let changed = SysRoleEntity::update_many()
                        .set(am)
                        .filter(RoleColumn::RoleId.eq(role_id))
                        .filter(time_filter)
                        .filter(crate::common::alive::role_alive_condition())
                        .exec(txn)
                        .await?;
                    if changed.rows_affected != 1 {
                        let alive = role_repo.find_active_by_id_conn(txn, role_id).await?;
                        return Err(if alive.is_some() {
                            ServiceError::bad_request(&crate::tr!("error.role.conflict"))
                        } else {
                            ServiceError::not_found(&crate::tr!("error.role.not_found"))
                        });
                    }
                    let saved = role_repo
                        .find_active_by_id_conn(txn, role_id)
                        .await?
                        .ok_or_else(|| {
                            ServiceError::not_found(&crate::tr!("error.role.not_found"))
                        })?;
                    let after = crate::common::audit_snapshot::snapshot_or_null(
                        &saved,
                        "update_role_status_after",
                    );
                    crate::service::sys_audit_change_service::record_change(
                        txn,
                        "sys_role",
                        &saved.role_id.to_string(),
                        crate::service::sys_audit_change_service::ACTION_UPDATE,
                        Some(before_snapshot),
                        Some(after),
                        crate::service::sys_audit_change_service::resolve_operator(
                            txn,
                            None,
                            Some(operator_owned.as_str()),
                        )
                        .await,
                    )
                    .await?;
                    Ok(())
                }
                .boxed()
            })
            .await
            .map_err(Self::map_role_tx_error)?;
        // 角色状态变更影响绑定该角色的用户权限，全量失效权限缓存
        self.invalidate_all_perm_cache().await;

        Ok(())
    }

    /// 查询用户角色列表（登录后获取角色列表注入 JWT）
    pub async fn get_roles_by_user_id(
        &self,
        user_id: i64,
    ) -> Result<Vec<SysRoleModel>, ServiceError> {
        let roles = self.role_repo.find_by_user_id(user_id).await?;
        Ok(roles)
    }

    /// 查询用户角色 key 列表（权限校验用）
    pub async fn get_role_keys_by_user_id(
        &self,
        user_id: i64,
    ) -> Result<Vec<String>, ServiceError> {
        let roles = self.get_roles_by_user_id(user_id).await?;
        let keys: Vec<String> = roles.into_iter().map(|r| r.role_key).collect();
        Ok(keys)
    }

    // ==================== 数据权限 ====================

    /// 修改角色数据权限（事务：更新 data_scope + 重分配 sys_role_dept）
    ///
    /// - data_scope = "2"（自定义）：保存 dept_ids 到 sys_role_dept
    /// - data_scope != "2"：清空 sys_role_dept
    /// - 超管角色（role_id=1）禁止修改数据权限
    pub async fn update_data_scope(
        &self,
        dto: DataScopeDto,
        operator: &str,
        operator_tid: i64,
    ) -> Result<(), ServiceError> {
        crate::common::i18n::validate(&dto)?;
        Self::ensure_data_scope(Some(&dto.data_scope))?;
        // b366：`dept_ids`（自定义数据权限）同样是 JSON 数组——超量时既会撑爆 `is_in(...)`，
        // 又会在 `sys_role_dept` 里插满行；与逗号列表共用上限。
        crate::utils::ensure_id_list_len(dto.dept_ids.len())?;

        // 超管保护
        if dto.role_id == SUPER_ADMIN_ROLE_ID {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.role.admin_data_scope_forbidden"
            )));
        }

        // b574：RBAC 关联写闸提前到所有角色/部门读取之前（与 delete/status 同锁序）
        let _rbac_guard = crate::common::write_guard::acquire_rbac_bind(&self.store).await?;

        let existing = self
            .role_repo
            .find_active_by_id(dto.role_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.role.not_found")))?;
        // 多租户越权防护：只能修改本租户角色的数据权限（平台操作者放行）
        if !crate::common::tenant::tenant_allowed(operator_tid, existing.tenant_id) {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }

        // b188：从属 id 列表归属校验——`sys_role_dept` 是无 tenant_id 的关联表，其"依赖父表
        // JOIN 安全"的前提是**写入时校验父资源归属**（与 sys_user_service 的岗位同口径）。
        // 旧实现只校验了主角色的归属，dept_ids（#[garde(skip)]）原样落库 ⇒ 租户操作者可把
        // 他租/平台部门塞进本租角色的自定义数据范围，污染数据范围运算、形成跨租引用。
        // 用与 ensure_depts_tenant_allowed 同源的批量查询：**不存在的 id 点名 400**
        // （b284 从"跳过"收紧——数据范围是限制，缺失 id 等于把限制抹掉），
        // 任一异租即 403（fail-closed）；顺带去重（DEDUPE_USAGE_SITES 登记）。
        let dept_ids = if dto.data_scope == "2" {
            let raw = dto.dept_ids.clone();
            let raw = crate::common::batch_ids::dedupe_preserving_order(&raw);
            let pairs = self.dept_repo.active_id_tenant_pairs(&raw).await?;
            // 存在性判据必须比**部门 id**（比 tenant_id 会把正常部门误判成缺失）
            let resolved: Vec<i64> = pairs.iter().map(|(id, _)| *id).collect();
            let tids: Vec<i64> = pairs.iter().map(|(_, tid)| *tid).collect();
            // b284：不存在的 id 不得静默跳过——数据范围是**限制**，一个不存在的部门
            // 等于把这条限制抹掉（fail-open 方向）；且写进 sys_role_dept 的绑定
            // 读侧同样看不见，管理员以为已限制、实际没有。
            let missing = crate::common::batch_ids::unresolved_ids(&raw, &resolved);
            if !missing.is_empty() {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.common.dept_missing_or_deleted",
                    count = missing.len(),
                    ids = crate::common::batch_ids::format_ids_for_error(&missing)
                )));
            }
            for tid in &tids {
                if !crate::common::tenant::tenant_allowed(operator_tid, *tid) {
                    return Err(ServiceError::forbidden(&crate::tr!(
                        "error.common.forbidden"
                    )));
                }
            }
            raw
        } else {
            Vec::new()
        };

        let now = crate::common::datetime::now_naive();
        let data_scope = dto.data_scope.clone();
        let role_id = dto.role_id;
        let dept_check_strictly = dto.dept_check_strictly;
        let operator = operator.to_string();
        let before_snapshot =
            crate::common::audit_snapshot::snapshot_or_null(&existing, "update_data_scope_before");
        let snapshot_update_time = existing.update_time;

        let role_repo = self.role_repo.clone();
        let role_dept_repo = self.role_dept_repo.clone();
        self.db()
            .transaction::<_, (), ServiceError>(|txn| {
                let operator = operator.clone();
                let data_scope = data_scope.clone();
                let dept_ids = dept_ids.clone();
                async move {
                    // 1. 显式列更新 sys_role.data_scope / dept_check_strictly + 快照 CAS
                    let mut am = SysRoleActiveModel {
                        data_scope: Set(Some(data_scope.clone())),
                        update_by: Set(Some(operator.clone())),
                        update_time: Set(Some(now)),
                        ..Default::default()
                    };
                    if let Some(strict) = dept_check_strictly {
                        am.dept_check_strictly = Set(Some(strict));
                    }
                    let time_filter = match snapshot_update_time {
                        Some(t) => RoleColumn::UpdateTime.eq(t),
                        None => RoleColumn::UpdateTime.is_null(),
                    };
                    let changed = SysRoleEntity::update_many()
                        .set(am)
                        .filter(RoleColumn::RoleId.eq(role_id))
                        .filter(time_filter)
                        .filter(crate::common::alive::role_alive_condition())
                        .exec(txn)
                        .await?;
                    if changed.rows_affected != 1 {
                        let alive = role_repo.find_active_by_id_conn(txn, role_id).await?;
                        return Err(if alive.is_some() {
                            ServiceError::bad_request(&crate::tr!("error.role.conflict"))
                        } else {
                            ServiceError::not_found(&crate::tr!("error.role.not_found"))
                        });
                    }
                    let saved = role_repo
                        .find_active_by_id_conn(txn, role_id)
                        .await?
                        .ok_or_else(|| {
                            ServiceError::not_found(&crate::tr!("error.role.not_found"))
                        })?;

                    // 2. 先删除旧的 sys_role_dept 关联（通过 Repository）
                    role_dept_repo.delete_by_role_id_conn(txn, role_id).await?;

                    // 3. 若 data_scope == "2" 且 dept_ids 非空，插入新关联（通过 Repository）
                    if data_scope == "2" && !dept_ids.is_empty() {
                        let models: Vec<SysRoleDeptActiveModel> = dept_ids
                            .into_iter()
                            .map(|did| SysRoleDeptActiveModel {
                                role_id: Set(role_id),
                                dept_id: Set(did),
                            })
                            .collect();
                        role_dept_repo.insert_many_conn(txn, models).await?;
                    }
                    // 4. 审计（同事务）：before/after 为数据范围变更前后角色行
                    let after = crate::common::audit_snapshot::snapshot_or_null(
                        &saved,
                        "update_data_scope_after",
                    );
                    crate::service::sys_audit_change_service::record_change(
                        txn,
                        "sys_role",
                        &saved.role_id.to_string(),
                        crate::service::sys_audit_change_service::ACTION_UPDATE,
                        Some(before_snapshot),
                        Some(after),
                        crate::service::sys_audit_change_service::resolve_operator(
                            txn,
                            None,
                            Some(operator.as_str()),
                        )
                        .await,
                    )
                    .await?;
                    Ok(())
                }
                .boxed()
            })
            .await
            .map_err(Self::map_role_tx_error)?;
        // R12：data_scope 变更影响绑定该角色的用户的数据权限，需失效权限缓存
        self.invalidate_all_perm_cache().await;

        Ok(())
    }

    // ==================== 角色授权用户管理 ====================

    /// 查询角色已授权用户列表（分页 + 可选 userName/phonenumber 过滤）
    ///
    /// SQL 语义：SELECT * FROM sys_user WHERE del_flag='0' AND user_id IN
    ///          (SELECT user_id FROM sys_user_role WHERE role_id=?)
    ///
    /// `tenant_scope`：租户操作者 → `Some(tid)` 仅本租户用户；平台 → `None` 全量。
    pub async fn get_allocated_users(
        &self,
        query: AuthUserQueryDto,
        operator_user_id: Option<i64>,
        tenant_scope: Option<i64>,
    ) -> Result<(Vec<SysUserModel>, u64), ServiceError> {
        let page = PageDomain::from(&query);
        let offset = page.offset();
        let limit = page.limit();
        // 动态排序：白名单命中才生效，未命中/缺省由 repository 回退默认排序（查询目标为 sys_user）
        let sort = page.order_by_column.as_deref().and_then(|prop| {
            sort::resolve_column::<crate::entity::sys_user::Entity>(
                prop,
                AUTH_USER_SORTABLE_COLUMNS,
            )
            .map(|col| SortOrder::new(col, sort::parse_direction(page.is_asc.as_deref())))
        });

        // P0-6：操作人数据范围（与 user list 一致），防止枚举全部用户
        let (scope_dept_ids, scope_user_id) =
            self.resolve_user_data_scope(operator_user_id).await?;

        // b283：成员过滤下推为子查询（`user_id IN (SELECT user_id FROM sys_user_role
        // WHERE role_id = ?)`）。旧实现先把全部成员 id 取回再 `IN (...)`，成员数超过
        // SQLite 绑定参数上限（32766）时整页 500，PG/MySQL 也会生成巨量 IN。
        let (rows, total) = self
            .user_repo
            .find_page_in_ids(
                offset,
                limit,
                query.role_id,
                query.user_name.as_deref(),
                query.phonenumber.as_deref(),
                scope_dept_ids.as_deref(),
                scope_user_id,
                tenant_scope,
                sort,
            )
            .await?;
        Ok((rows, total))
    }

    /// 查询角色未授权用户列表（分页 + 可选 userName/phonenumber 过滤）
    ///
    /// SQL 语义：SELECT * FROM sys_user WHERE del_flag='0' AND user_id NOT IN
    ///          (SELECT user_id FROM sys_user_role WHERE role_id=?)
    ///
    /// `tenant_scope`：租户操作者 → `Some(tid)` 仅本租户用户；平台 → `None` 全量。
    pub async fn get_unallocated_users(
        &self,
        query: AuthUserQueryDto,
        operator_user_id: Option<i64>,
        tenant_scope: Option<i64>,
    ) -> Result<(Vec<SysUserModel>, u64), ServiceError> {
        let page = PageDomain::from(&query);
        let offset = page.offset();
        let limit = page.limit();
        // 动态排序：白名单命中才生效，未命中/缺省由 repository 回退默认排序（查询目标为 sys_user）
        let sort = page.order_by_column.as_deref().and_then(|prop| {
            sort::resolve_column::<crate::entity::sys_user::Entity>(
                prop,
                AUTH_USER_SORTABLE_COLUMNS,
            )
            .map(|col| SortOrder::new(col, sort::parse_direction(page.is_asc.as_deref())))
        });

        // P0-6：操作人数据范围（与 user list 一致），防止枚举全部用户
        let (scope_dept_ids, scope_user_id) =
            self.resolve_user_data_scope(operator_user_id).await?;

        // b283：排除集合同样下推为 `NOT IN (SELECT …)` 子查询（理由见已授权列表）
        let (rows, total) = self
            .user_repo
            .find_page_not_in_ids(
                offset,
                limit,
                query.role_id,
                query.user_name.as_deref(),
                query.phonenumber.as_deref(),
                scope_dept_ids.as_deref(),
                scope_user_id,
                tenant_scope,
                sort,
            )
            .await?;
        Ok((rows, total))
    }

    /// 计算操作人的用户数据范围（P0-6，与 sys_user_service::resolve_data_scope 语义一致）
    ///
    /// 返回 `(scope_dept_ids, scope_user_id)`：None = 不过滤；仅本人 = scope_user_id。
    /// - 超管（user_id==1）短路，返回 (None, None)（全部数据）
    /// - data_scope=1 全部；2 自定义部门；3 本部门；4 本部门及以下；5 仅本人
    /// - 无角色 / data_scope 缺失 / 未知值：安全失败，限定为本人
    async fn resolve_user_data_scope(
        &self,
        op_uid: Option<i64>,
    ) -> Result<(Option<Vec<i64>>, Option<i64>), ServiceError> {
        let mut scope_dept_ids: Option<Vec<i64>> = None;
        let mut scope_user_id: Option<i64> = None;

        if let Some(op_uid) = op_uid {
            // 超管短路
            if op_uid != SUPER_ADMIN_USER_ID {
                let op_roles = self.role_repo.find_by_user_id(op_uid).await?;
                let min_scope = crate::common::data_scope::min_data_scope(&op_roles);

                if let Some(scope) = min_scope {
                    match scope {
                        1 => {}
                        2 => {
                            let role_ids: Vec<i64> = op_roles
                                .iter()
                                .filter(|r| r.data_scope.as_deref() == Some("2"))
                                .map(|r| r.role_id)
                                .collect();
                            let rids = self.role_dept_repo.find_by_role_ids(&role_ids).await?;
                            scope_dept_ids = Some(rids.into_iter().map(|rd| rd.dept_id).collect());
                        }
                        3 => {
                            let op_user = self.user_repo.base().find_by_id(op_uid).await?;
                            scope_dept_ids = Some(
                                op_user
                                    .and_then(|u| u.dept_id)
                                    .map(|d| vec![d])
                                    .unwrap_or_default(),
                            );
                        }
                        4 => {
                            let op_user = self.user_repo.base().find_by_id(op_uid).await?;
                            let op_dept_id = op_user.and_then(|u| u.dept_id).unwrap_or(0);
                            scope_dept_ids =
                                Some(self.dept_repo.find_descendant_ids(op_dept_id).await?);
                        }
                        5 => {
                            scope_user_id = Some(op_uid);
                        }
                        _ => {
                            // 未知 data_scope 值，安全失败：限定为本人
                            scope_user_id = Some(op_uid);
                        }
                    }
                } else {
                    // operator 无角色或 data_scope 缺失：安全失败，仅本人
                    scope_user_id = Some(op_uid);
                }
            }
        }

        Ok((scope_dept_ids, scope_user_id))
    }

    /// 取消单个用户授权（删除 sys_user_role 中 user_id+role_id 记录）
    ///
    /// 安全校验（P0-C2）：
    /// - 超管角色保护：禁止操作 SUPER_ADMIN_ROLE_ID 的授权
    /// - 超管用户保护：禁止取消 SUPER_ADMIN_USER_ID 的超管角色绑定
    /// - 垂直越权校验：operator 不得对高于自身角色的用户执行取消授权
    pub async fn cancel_auth_user(
        &self,
        dto: CancelAuthUserDto,
        operator_user_id: i64,
        operator_tid: i64,
    ) -> Result<(), ServiceError> {
        // 超管角色保护：禁止操作超管角色的授权绑定
        if dto.role_id == SUPER_ADMIN_ROLE_ID {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.user.admin_role_forbidden"
            )));
        }

        // b574：写 sys_user_role 的入口统一先抢 RBAC 关联写闸，且早于角色/用户读取
        let _rbac_guard = crate::common::write_guard::acquire_rbac_bind(&self.store).await?;

        // 横向越权：角色与目标用户都必须属于操作者租户（平台操作者 tid=0 放行全部）
        self.ensure_role_in_operator_tenant(operator_tid, dto.role_id)
            .await?;
        self.ensure_user_in_operator_tenant(operator_tid, dto.user_id)
            .await?;

        // 垂直越权校验：operator 不得对持有更高优先级角色的用户执行取消授权
        self.check_vertical_auth_by_user_id(operator_user_id, dto.user_id)
            .await?;

        // b473/b574：删除与留痕同事务；仅当确实移除了绑定才写 DELETE 审计与失效缓存，
        // 未绑定时保持幂等成功但不产生假审计。
        let user_role_repo = self.user_role_repo.clone();
        let role_id = dto.role_id;
        let user_id = dto.user_id;
        let changed = self
            .db()
            .transaction::<_, bool, ServiceError>(|txn| {
                let user_role_repo = user_role_repo.clone();
                async move {
                    let before_ids = user_role_repo
                        .find_role_ids_by_user_id_conn(txn, user_id)
                        .await?;
                    if !before_ids.contains(&role_id) {
                        return Ok(false);
                    }
                    let deleted = user_role_repo
                        .delete_by_user_and_role_conn(txn, user_id, role_id)
                        .await?;
                    if deleted.rows_affected != 1 {
                        return Err(ServiceError::bad_request(&crate::tr!(
                            "error.role.conflict"
                        )));
                    }
                    let after_ids = user_role_repo
                        .find_role_ids_by_user_id_conn(txn, user_id)
                        .await?;
                    let before_snapshot = crate::common::audit_snapshot::snapshot_with_list(
                        &serde_json::json!({ "userId": user_id, "roleId": role_id }),
                        "_roleIds",
                        &before_ids,
                        "cancel_auth_user_before",
                    );
                    let after_snapshot = crate::common::audit_snapshot::snapshot_with_list(
                        &serde_json::json!({ "userId": user_id, "roleId": role_id }),
                        "_roleIds",
                        &after_ids,
                        "cancel_auth_user_after",
                    );
                    crate::service::sys_audit_change_service::record_change(
                        txn,
                        "sys_user_role",
                        &user_id.to_string(),
                        crate::service::sys_audit_change_service::ACTION_DELETE,
                        Some(before_snapshot),
                        Some(after_snapshot),
                        crate::service::sys_audit_change_service::resolve_operator(
                            txn,
                            Some(operator_user_id),
                            None,
                        )
                        .await,
                    )
                    .await?;
                    Ok(true)
                }
                .boxed()
            })
            .await
            .map_err(Self::map_role_tx_error)?;
        if changed {
            // 用户角色绑定变更，失效该用户的权限缓存
            self.invalidate_perm_cache(user_id).await;
        }
        Ok(())
    }

    /// 批量取消用户授权（取消多个用户对某角色的授权）
    ///
    /// 前端通过 URL query 传递 roleId + userIds（逗号分隔）
    ///
    /// 安全校验（P0-C3）：
    /// - 超管角色保护：禁止操作 SUPER_ADMIN_ROLE_ID 的授权
    /// - 垂直越权校验：operator 不得对高于自身角色的用户执行取消授权
    ///
    /// b153 项 1 刻意**不**给这里加「角色租户 ↔ 用户租户」一致性腿：
    /// 本函数只删关联行，删除一条脏关联永远是安全的，而且它正是脏行的
    /// **清理通道**——把它判成 403 等于把"解除一次错误授权"变成不可能，
    /// 与项目定位（能力齐备、入口不能封死）相反。
    pub async fn cancel_all_auth_users(
        &self,
        dto: AuthUserSelectDto,
        operator_user_id: i64,
        operator_tid: i64,
    ) -> Result<(), ServiceError> {
        // 超管角色保护
        if dto.role_id == SUPER_ADMIN_ROLE_ID {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.user.admin_role_forbidden"
            )));
        }

        let user_ids: Vec<i64> = parse_id_list::<i64>(&dto.user_ids)?;
        if user_ids.is_empty() {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.role.user_id_empty"
            )));
        }
        // b131：`userIds=5,5` 是合法的幂等入参；不去重时逐条校验白打一遍，
        // 后续 delete_by_role_and_users 的 IN 展开也会重复。归一到校验之前。
        let user_ids = crate::common::batch_ids::dedupe_preserving_order(&user_ids);

        // b574：RBAC 关联写闸提前到角色读取之前（与批量授予/取消同锁序）
        let _rbac_guard = crate::common::write_guard::acquire_rbac_bind(&self.store).await?;

        // 横向越权：角色本身必须先属于操作者租户（否则租户可操作系统角色/他租角色）
        self.ensure_role_in_operator_tenant(operator_tid, dto.role_id)
            .await?;

        // 垂直越权校验（b323 批量化：原每用户 2 次点查——operator 侧还恒定重复；
        // 现 1 条 operator 档位 + 1 条目标档位聚合，与 M 无关）。
        // 语义与 check_vertical_auth_by_user_id 逐字同源：双方各有角色档位时
        // target_min < op_min ⇒ 403；任一方无有效角色（不在映射中）不比较。
        let op_min_sort = if operator_user_id == SUPER_ADMIN_USER_ID {
            None // 超管短路（与单条版同一出口）
        } else {
            self.role_repo
                .effective_roles_by_user_ids(std::slice::from_ref(&operator_user_id))
                .await?
                .remove(&operator_user_id)
                .and_then(|roles| roles.iter().map(|(_, s)| *s).min())
        };
        let target_sorts = self
            .role_repo
            .effective_roles_by_user_ids(&user_ids)
            .await?;
        let user_tids: std::collections::HashMap<i64, i64> = self
            .user_repo
            .tenant_ids_by_user_ids(&user_ids)
            .await?
            .into_iter()
            .collect();
        for target_user_id in &user_ids {
            // §5.35（S-A-2）：横向越权校验——跨租户 user_ids 一律拒绝
            // （平台操作者 tid=0 经 tenant_allowed 放行全租户）
            let target_tid = *user_tids
                .get(target_user_id)
                .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.user.not_found")))?;
            if !crate::common::tenant::tenant_allowed(operator_tid, target_tid) {
                return Err(ServiceError::forbidden(&crate::tr!(
                    "error.common.forbidden"
                )));
            }
            let target_min = target_sorts
                .get(target_user_id)
                .and_then(|roles| roles.iter().map(|(_, s)| *s).min());
            if let (Some(target_min), Some(op_min)) = (target_min, op_min_sort)
                && target_min < op_min
            {
                return Err(ServiceError::new(
                    403,
                    crate::tr!("error.user.higher_role_forbidden"),
                ));
            }
        }

        // b473/b574：仅对确实解绑成功的用户写 DELETE 审计并失效缓存；未绑定用户保持幂等成功
        let user_role_repo = self.user_role_repo.clone();
        let role_id = dto.role_id;
        let audit_user_ids = user_ids.clone();
        let changed = self
            .db()
            .transaction::<_, bool, ServiceError>(|txn| {
                let audit_user_ids = audit_user_ids.clone();
                let user_role_repo = user_role_repo.clone();
                async move {
                    let mut before_map = std::collections::HashMap::new();
                    for uid in &audit_user_ids {
                        before_map.insert(
                            *uid,
                            user_role_repo
                                .find_role_ids_by_user_id_conn(txn, *uid)
                                .await?,
                        );
                    }
                    let changed_ids: Vec<i64> = audit_user_ids
                        .iter()
                        .filter(|uid| {
                            before_map
                                .get(uid)
                                .is_some_and(|ids| ids.contains(&role_id))
                        })
                        .copied()
                        .collect();
                    if changed_ids.is_empty() {
                        return Ok(false);
                    }
                    let deleted = user_role_repo
                        .delete_by_role_and_users_conn(txn, role_id, &audit_user_ids)
                        .await?;
                    if deleted.rows_affected != changed_ids.len() as u64 {
                        return Err(ServiceError::bad_request(&crate::tr!(
                            "error.role.conflict"
                        )));
                    }
                    for uid in &changed_ids {
                        let before_ids = before_map.get(uid).cloned().unwrap_or_default();
                        let after_ids = user_role_repo
                            .find_role_ids_by_user_id_conn(txn, *uid)
                            .await?;
                        let before_snapshot = crate::common::audit_snapshot::snapshot_with_list(
                            &serde_json::json!({ "userId": uid, "roleId": role_id }),
                            "_roleIds",
                            &before_ids,
                            "cancel_all_auth_users_before",
                        );
                        let after_snapshot = crate::common::audit_snapshot::snapshot_with_list(
                            &serde_json::json!({ "userId": uid, "roleId": role_id }),
                            "_roleIds",
                            &after_ids,
                            "cancel_all_auth_users_after",
                        );
                        crate::service::sys_audit_change_service::record_change(
                            txn,
                            "sys_user_role",
                            &uid.to_string(),
                            crate::service::sys_audit_change_service::ACTION_DELETE,
                            Some(before_snapshot),
                            Some(after_snapshot),
                            crate::service::sys_audit_change_service::resolve_operator(
                                txn,
                                Some(operator_user_id),
                                None,
                            )
                            .await,
                        )
                        .await?;
                    }
                    Ok(true)
                }
                .boxed()
            })
            .await
            .map_err(Self::map_role_tx_error)?;
        if changed {
            // 批量用户角色绑定变更，全量失效权限缓存
            self.invalidate_all_perm_cache().await;
        }
        Ok(())
    }

    /// 校验目标角色与操作者同租户（横向越权防护）。
    /// 平台操作者（tid=0）经 `tenant_allowed` 放行全部租户。
    ///
    /// 只校验目标用户是不够的：`selectAll` 的语义是"把这个角色挂给这些人"，
    /// 角色若属平台层（`tenant_id=0`）或他租，租户操作者就能借授权把自己人
    /// 提升为平台角色的持有者——人没跨租，权限跨了。
    ///
    /// 返回值是**这次读到的角色归属**（b153 项 1 / N-152-C）：`select_all_auth_users`
    /// 还要拿它判「用户租户 ↔ 角色租户」一致性。刻意返回而不是让调用方再
    /// `find_by_id` 一次——同一份事实读两遍就是第二份实现，两遍之间没有锁，
    /// 而"第二次读到什么"没有任何判据约束（台账 b150 §4 补 2 同一条纪律）。
    /// 其余调用点只关心成败，忽略返回值即可（不改语义）。
    async fn ensure_role_in_operator_tenant(
        &self,
        operator_tid: i64,
        role_id: i64,
    ) -> Result<i64, ServiceError> {
        let role = self
            .role_repo
            .base()
            .find_by_id(role_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.role.not_found")))?;
        if !crate::common::tenant::tenant_allowed(operator_tid, role.tenant_id) {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }
        Ok(role.tenant_id)
    }

    /// §5.35（S-A-2）：校验目标用户与操作者同租户（横向越权防护）。
    /// 平台操作者（tid=0）经 `tenant_allowed` 放行全部租户。
    async fn ensure_user_in_operator_tenant(
        &self,
        operator_tid: i64,
        target_user_id: i64,
    ) -> Result<(), ServiceError> {
        let target = self
            .user_repo
            .base()
            .find_by_id(target_user_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.user.not_found")))?;
        if !crate::common::tenant::tenant_allowed(operator_tid, target.tenant_id) {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }
        Ok(())
    }

    /// 批量授权用户选择（为多个用户分配指定角色）
    ///
    /// 前端通过 URL query 传递 roleId + userIds（逗号分隔）
    ///
    /// 安全校验（P0-C1）：
    /// - 超管角色保护：禁止将 SUPER_ADMIN_ROLE_ID 分配给任何用户
    /// - 垂直越权校验：operator 不得对高于自身角色的用户执行授权
    pub async fn select_all_auth_users(
        &self,
        dto: AuthUserSelectDto,
        operator_user_id: i64,
        operator_tid: i64,
    ) -> Result<(), ServiceError> {
        // 超管角色保护：禁止分配超管角色
        if dto.role_id == SUPER_ADMIN_ROLE_ID {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.user.admin_role_forbidden"
            )));
        }

        let user_ids: Vec<i64> = parse_id_list::<i64>(&dto.user_ids)?;
        if user_ids.is_empty() {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.role.user_id_empty"
            )));
        }

        // b131：`userIds=5,5` 是合法幂等入参；不去重时逐条校验白打一遍，
        // 且 `existing.contains` 过滤后仍会落下两个相同 uid ⇒ 撞唯一约束。
        let user_ids = crate::common::batch_ids::dedupe_preserving_order(&user_ids);

        // b574：RBAC 关联写闸提前到角色读取之前；且授予路径只允许给存活角色授权
        // （cancel_* 仍保留对已删角色的清理容忍，见 ensure_role_in_operator_tenant 注释）
        let _rbac_guard = crate::common::write_guard::acquire_rbac_bind(&self.store).await?;
        let active_role = self
            .role_repo
            .find_active_by_id(dto.role_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.role.not_found")))?;
        if !crate::common::tenant::tenant_allowed(operator_tid, active_role.tenant_id) {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }
        let role_tid = active_role.tenant_id;

        // b153 项 1（N-152-C）：归属一致性还差第二条腿——**角色租户必须等于用户租户**。
        // 上一段那条判据对平台操作者（tid=0）恒放行（`tenant_allowed(0, x) == true`），
        // 于是"平台把租户角色挂到平台用户"或"把平台角色挂到租户用户"都不被拦；
        // 而读侧（`SysRoleRepository::find_by_user_id`）自本批起按
        // `role_grant_is_consistent` 收敛，这类行**不再参与档位与授权面**。
        // 只改读侧等于"写入成功但从未生效"（AGENTS「写了没接线=没写」的镜像：
        // **写侧继续造脏行、读侧静默丢弃**），所以入口必须响亮拒绝。
        // 一次 `is_in` 批取（`tenant_ids_by_user_ids` 不过滤软删 ⇒ 与原先逐条
        // `find_by_id` 的口径一致），替代循环里的 `ensure_user_in_operator_tenant`
        // 以免同一份事实读两遍。
        let user_tids: std::collections::HashMap<i64, i64> = self
            .user_repo
            .tenant_ids_by_user_ids(&user_ids)
            .await?
            .into_iter()
            .collect();

        // 垂直越权校验（b323 批量化：与 cancel_all 同款——operator 档位 1 条 +
        // 目标档位聚合 1 条，与 M 无关；语义与单条版逐字同源）
        let op_min_sort = if operator_user_id == SUPER_ADMIN_USER_ID {
            None
        } else {
            self.role_repo
                .effective_roles_by_user_ids(std::slice::from_ref(&operator_user_id))
                .await?
                .remove(&operator_user_id)
                .and_then(|roles| roles.iter().map(|(_, s)| *s).min())
        };
        let target_sorts = self
            .role_repo
            .effective_roles_by_user_ids(&user_ids)
            .await?;
        for target_user_id in &user_ids {
            let target_tid = *user_tids
                .get(target_user_id)
                .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.user.not_found")))?;
            // §5.35（S-A-2）：横向越权校验——跨租户 user_ids 一律拒绝
            if !crate::common::tenant::tenant_allowed(operator_tid, target_tid) {
                return Err(ServiceError::forbidden(&crate::tr!(
                    "error.common.forbidden"
                )));
            }
            // 授权一致性：角色与用户必须同租户（判据与读侧共用 `common::tenant`）
            if !crate::common::tenant::role_grant_is_consistent(role_tid, target_tid) {
                return Err(ServiceError::forbidden(&crate::tr!(
                    "error.user.role_tenant_mismatch"
                )));
            }
            let target_min = target_sorts
                .get(target_user_id)
                .and_then(|roles| roles.iter().map(|(_, s)| *s).min());
            if let (Some(target_min), Some(op_min)) = (target_min, op_min_sort)
                && target_min < op_min
            {
                return Err(ServiceError::new(
                    403,
                    crate::tr!("error.user.higher_role_forbidden"),
                ));
            }
        }

        // 先查已存在的关联，避免重复插入（通过 Repository）
        let existing: Vec<i64> = self
            .user_role_repo
            .find_by_role_and_users(dto.role_id, user_ids.clone())
            .await?
            .into_iter()
            .map(|ur| ur.user_id)
            .collect();

        let to_insert: Vec<i64> = user_ids
            .iter()
            .filter(|uid| !existing.contains(uid))
            .copied()
            .collect();

        if to_insert.is_empty() {
            return Ok(());
        }

        let models: Vec<SysUserRoleActiveModel> = to_insert
            .iter()
            .map(|&uid| SysUserRoleActiveModel {
                user_id: Set(uid),
                role_id: Set(dto.role_id),
                source: Set("admin".to_owned()),
            })
            .collect();
        // b473/b574：逐用户留痕只针对事务内真实新增的绑定，冲突忽略时不写假 INSERT
        let user_role_repo = self.user_role_repo.clone();
        let role_id = dto.role_id;
        let operator_uid = operator_user_id;
        let insert_user_ids = to_insert.clone();
        let changed = self
            .db()
            .transaction::<_, bool, ServiceError>(|txn| {
                let models = models.clone();
                let insert_user_ids = insert_user_ids.clone();
                let user_role_repo = user_role_repo.clone();
                async move {
                    // before 必须在插入之前读：插入后读到的就是终态，两侧同值。
                    let mut before_map = std::collections::HashMap::new();
                    for uid in &insert_user_ids {
                        before_map.insert(
                            *uid,
                            user_role_repo
                                .find_role_ids_by_user_id_conn(txn, *uid)
                                .await?,
                        );
                    }
                    let _ = user_role_repo
                        .insert_many_idempotent_conn(txn, models)
                        .await?;
                    let mut changed = false;
                    for uid in &insert_user_ids {
                        let before_ids = before_map.get(uid).cloned().unwrap_or_default();
                        let after_ids = user_role_repo
                            .find_role_ids_by_user_id_conn(txn, *uid)
                            .await?;
                        // 仅记录"本次之前没有、本次之后有"的真实新增
                        if before_ids.contains(&role_id) || !after_ids.contains(&role_id) {
                            continue;
                        }
                        changed = true;
                        let before_snapshot = crate::common::audit_snapshot::snapshot_with_list(
                            &serde_json::json!({ "userId": uid, "roleId": role_id }),
                            "_roleIds",
                            &before_ids,
                            "select_all_auth_users_before",
                        );
                        let after_snapshot = crate::common::audit_snapshot::snapshot_with_list(
                            &serde_json::json!({ "userId": uid, "roleId": role_id }),
                            "_roleIds",
                            &after_ids,
                            "select_all_auth_users_after",
                        );
                        crate::service::sys_audit_change_service::record_change(
                            txn,
                            "sys_user_role",
                            &uid.to_string(),
                            crate::service::sys_audit_change_service::ACTION_INSERT,
                            Some(before_snapshot),
                            Some(after_snapshot),
                            crate::service::sys_audit_change_service::resolve_operator(
                                txn,
                                Some(operator_uid),
                                None,
                            )
                            .await,
                        )
                        .await?;
                    }
                    Ok(changed)
                }
                .boxed()
            })
            .await
            .map_err(Self::map_role_tx_error)?;
        if changed {
            // 批量用户角色绑定变更，全量失效权限缓存
            self.invalidate_all_perm_cache().await;
        }
        Ok(())
    }

    /// 垂直越权校验：基于目标用户当前绑定的角色
    ///
    /// 复用 SysUserService.check_vertical_auth_by_user_id 的语义：
    /// - 超管（user_id==1）豁免
    /// - 其他 operator：取目标用户角色中最小 role_sort，若小于 operator 最小 role_sort 则拒绝
    async fn check_vertical_auth_by_user_id(
        &self,
        operator_user_id: i64,
        target_user_id: i64,
    ) -> Result<(), ServiceError> {
        if operator_user_id == SUPER_ADMIN_USER_ID {
            return Ok(());
        }
        let op_roles = self.role_repo.find_by_user_id(operator_user_id).await?;
        let op_min_sort = op_roles.iter().map(|r| r.role_sort).min();

        let target_roles = self.role_repo.find_by_user_id(target_user_id).await?;
        let target_min_sort = target_roles.iter().map(|r| r.role_sort).min();

        if let (Some(target_min), Some(op_min)) = (target_min_sort, op_min_sort)
            && target_min < op_min
        {
            return Err(ServiceError::new(
                403,
                crate::tr!("error.user.higher_role_forbidden"),
            ));
        }
        Ok(())
    }

    // ==================== 部门树 ====================

    /// 查询角色部门树（含已勾选部门 ID）
    ///
    /// 返回 RoleDeptTreeVo:
    /// - checked_keys: 该角色已勾选的部门 ID 列表（来自 sys_role_dept）
    /// - depts: 本租户全部部门的树形结构（TreeSelect 格式）
    ///
    /// 多租户加固：先做角色归属校验（不存在/已删除 → 404；跨租户 → 403），
    /// 再按操作者租户过滤部门树，避免传入任意 role_id 越权读取他租户部门/勾选结果。
    pub async fn get_dept_tree(
        &self,
        role_id: i64,
        operator_tid: i64,
    ) -> Result<RoleDeptTreeVo, ServiceError> {
        // 1. 加载角色并做归属校验（与 delete_role 一致的既有范式）
        let existing = self
            .role_repo
            .base()
            .find_by_id(role_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.role.not_found")))?;
        if existing.del_flag.as_deref() == Some("2") {
            return Err(ServiceError::not_found(&crate::tr!("error.role.not_found")));
        }
        // 多租户越权防护：只能查看本租户角色（平台操作者放行）
        if !crate::common::tenant::tenant_allowed(operator_tid, existing.tenant_id) {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }

        // 2. 查询本租户未删除部门（平台操作者 tenant_scope=None 不过滤）
        let depts = self
            .dept_repo
            .find_active_all(crate::common::tenant::tenant_scope(operator_tid))
            .await?;

        // 3. 查询该角色已勾选的部门 ID
        let checked_keys: Vec<i64> = self
            .role_dept_repo
            .find_by_role_id(role_id)
            .await?
            .into_iter()
            .map(|rd| rd.dept_id)
            .collect();

        // 4. 组装部门树（TreeSelect 格式）
        let tree = build_dept_tree_select(&depts, 0);

        Ok(RoleDeptTreeVo {
            checked_keys,
            depts: tree,
        })
    }

    // ==================== 异步导入（b638） ====================

    /// 角色异步导入（b638）：按 `role_key` 在操作者自身租户层定位角色。
    ///
    /// - 只操作操作者自身租户层（租户=本租户，平台=tenant_id=0），创建的角色不绑定任何
    ///   菜单/部门数据权限（新角色默认最小权限，菜单需在角色页显式分配）；
    /// - 系统内置角色（role_id=1 或 `is_system=true`）禁止通过导入修改，进入失败行；
    /// - 覆盖更新仅改名称/顺序/数据范围/状态/备注，保留 role_key、菜单绑定、严格开关；
    /// - 整批持有与 add/edit/delete 同一把 `rbac_bind` 写闸；逐行 CAS + 同事务审计；
    ///   有变更提交后失效权限缓存。
    pub async fn import_roles(
        &self,
        xlsx_bytes: &[u8],
        update_support: bool,
        operator: &str,
        operator_user_id: i64,
        operator_tid: i64,
    ) -> Result<ImportResultVo, ServiceError> {
        let raw_rows = crate::common::excel::read_xlsx_rows_limited(
            xlsx_bytes,
            crate::common::excel::MAX_IMPORT_ROWS,
        )
        .map_err(|e| ServiceError::bad_request(&e.message))?;
        let (rows, mut error_list) = parse_and_validate_role_import_rows(&raw_rows)
            .map_err(|msg| ServiceError::bad_request(&msg))?;
        let valid_rows = dedupe_role_rows(rows, &mut error_list);
        if valid_rows.is_empty() {
            error_list.sort_by_key(|e| e.row_num);
            return Ok(ImportResultVo {
                success: 0,
                error_list,
            });
        }
        let _guard = crate::common::write_guard::acquire_rbac_bind(&self.store).await?;
        let existing_rows = self.role_repo.find_active_all(Some(operator_tid)).await?;
        // b638：按 role_key 分组而不是「首条覆盖」——历史脏数据/并发写入若留下同层多条
        // 同键角色，静默取第一条会把更新落到不确定目标上；与部门导入同口径报歧义。
        let mut existing_by_key: HashMap<String, Vec<SysRoleModel>> = HashMap::new();
        for model in existing_rows {
            existing_by_key
                .entry(model.role_key.clone())
                .or_default()
                .push(model);
        }
        let mut plans: Vec<RoleImportPlan> = Vec::new();
        for row in valid_rows {
            match existing_by_key.get(&row.role_key).cloned() {
                None => plans.push(RoleImportPlan::Insert(row)),
                Some(targets) if targets.len() > 1 => {
                    error_list.push(ImportErrorItem {
                        row_num: row.row_num,
                        error: crate::tr!(
                            "error.task.import_duplicate_record_ambiguous",
                            field = crate::service::import_parse::field_label(
                                "角色权限字符",
                                "Role Key"
                            ),
                            value = row.role_key
                        )
                        .to_string(),
                    });
                }
                Some(targets) => {
                    let target = targets.into_iter().next().ok_or_else(|| {
                        ServiceError::internal(&crate::tr!("error.common.tx_failed"))
                    })?;
                    if target.role_id == SUPER_ADMIN_ROLE_ID || target.is_system {
                        error_list.push(ImportErrorItem {
                            row_num: row.row_num,
                            error: crate::tr!(
                                "error.task.import_protected_record",
                                value = row.role_key
                            )
                            .to_string(),
                        });
                    } else if !crate::common::tenant::tenant_allowed(operator_tid, target.tenant_id)
                    {
                        error_list.push(ImportErrorItem {
                            row_num: row.row_num,
                            error: crate::tr!(
                                "error.task.import_row_forbidden",
                                value = row.role_key
                            )
                            .to_string(),
                        });
                    } else if !update_support {
                        error_list.push(ImportErrorItem {
                            row_num: row.row_num,
                            error: crate::tr!(
                                "error.task.import_duplicate_record",
                                field = crate::service::import_parse::field_label(
                                    "角色权限字符",
                                    "Role Key"
                                ),
                                value = row.role_key
                            )
                            .to_string(),
                        });
                    } else {
                        plans.push(RoleImportPlan::Update(row, Box::new(target)));
                    }
                }
            }
        }

        let success = if plans.is_empty() {
            0
        } else {
            let role_repo = self.role_repo.clone();
            let role_dept_repo = self.role_dept_repo.clone();
            let operator_owned = operator.to_string();
            let plans_for_tx = plans.clone();
            self.db()
                .transaction::<_, u32, ServiceError>(move |txn| {
                    let role_repo = role_repo.clone();
                    let role_dept_repo = role_dept_repo.clone();
                    let plans_inner = plans_for_tx.clone();
                    let operator_owned = operator_owned.clone();
                    Box::pin(async move {
                        let mut success = 0u32;
                        for plan in plans_inner {
                            let now = crate::common::datetime::now_naive();
                            match plan {
                                RoleImportPlan::Insert(row) => {
                                    let am = SysRoleActiveModel {
                                        tenant_id: Set(operator_tid),
                                        role_name: Set(row.role_name),
                                        role_key: Set(row.role_key),
                                        role_sort: Set(row.role_sort),
                                        data_scope: Set(Some(row.data_scope)),
                                        menu_check_strictly: Set(None),
                                        dept_check_strictly: Set(None),
                                        status: Set(row.status),
                                        is_system: Set(false),
                                        del_flag: Set(Some("0".to_string())),
                                        create_by: Set(Some(operator_owned.clone())),
                                        create_time: Set(Some(now)),
                                        update_by: Set(Some(operator_owned.clone())),
                                        update_time: Set(Some(now)),
                                        remark: Set(row.remark),
                                        ..Default::default()
                                    };
                                    let model = match role_repo.base().insert_conn(txn, am).await {
                                        Ok(m) => m,
                                        Err(e)
                                            if crate::common::db_error::is_unique_violation(&e) =>
                                        {
                                            return Err(ServiceError::bad_request(&crate::tr!(
                                                "error.role.perm_key_exists"
                                            )));
                                        }
                                        Err(e) => return Err(e.into()),
                                    };
                                    crate::service::sys_audit_change_service::audit_insert(
                                        txn,
                                        "sys_role",
                                        &model.role_id.to_string(),
                                        &model,
                                        Some(operator_user_id),
                                        Some(operator_owned.as_str()),
                                    )
                                    .await?;
                                    success += 1;
                                }
                                RoleImportPlan::Update(row, existing) => {
                                    let before_snapshot =
                                        crate::common::audit_snapshot::snapshot_or_null(
                                            existing.as_ref(),
                                            "import_roles",
                                        );
                                    let snapshot_update_time = existing.update_time;
                                    let role_id = existing.role_id;
                                    // b638：模板不含部门清单，data_scope 被导入改写时不能静默沿用/复活旧的
                                    // sys_role_dept 绑定——离开自定义范围时清旧绑定；进入自定义范围(2)时也
                                    // 清一次旧残留（随后由管理员在数据权限弹窗显式配置）；仅原本就是 2 且
                                    // 本次仍为 2 时保留现状。
                                    let keep_scope_bindings = row.data_scope == "2"
                                        && existing.data_scope.as_deref() == Some("2");
                                    let am = SysRoleActiveModel {
                                        role_name: Set(row.role_name),
                                        role_sort: Set(row.role_sort),
                                        data_scope: Set(Some(row.data_scope)),
                                        status: Set(row.status),
                                        remark: Set(row.remark),
                                        update_by: Set(Some(operator_owned.clone())),
                                        update_time: Set(Some(now)),
                                        ..Default::default()
                                    };
                                    let time_filter = match snapshot_update_time {
                                        Some(t) => RoleColumn::UpdateTime.eq(t),
                                        None => RoleColumn::UpdateTime.is_null(),
                                    };
                                    let changed = match SysRoleEntity::update_many()
                                        .set(am)
                                        .filter(RoleColumn::RoleId.eq(role_id))
                                        .filter(time_filter)
                                        .filter(crate::common::alive::role_alive_condition())
                                        .exec(txn)
                                        .await
                                    {
                                        Ok(c) => c,
                                        Err(e)
                                            if crate::common::db_error::is_unique_violation(&e) =>
                                        {
                                            return Err(ServiceError::bad_request(&crate::tr!(
                                                "error.role.perm_key_exists"
                                            )));
                                        }
                                        Err(e) => return Err(e.into()),
                                    };
                                    if changed.rows_affected != 1 {
                                        let alive =
                                            role_repo.find_active_by_id_conn(txn, role_id).await?;
                                        return Err(if alive.is_some() {
                                            ServiceError::bad_request(&crate::tr!(
                                                "error.role.conflict"
                                            ))
                                        } else {
                                            ServiceError::not_found(&crate::tr!(
                                                "error.role.not_found"
                                            ))
                                        });
                                    }
                                    let saved = role_repo
                                        .find_active_by_id_conn(txn, role_id)
                                        .await?
                                        .ok_or_else(|| {
                                            ServiceError::not_found(&crate::tr!(
                                                "error.role.not_found"
                                            ))
                                        })?;
                                    if !keep_scope_bindings {
                                        role_dept_repo.delete_by_role_id_conn(txn, role_id).await?;
                                    }
                                    crate::service::sys_audit_change_service::audit_update(
                                        txn,
                                        "sys_role",
                                        &saved.role_id.to_string(),
                                        &before_snapshot,
                                        &saved,
                                        Some(operator_user_id),
                                        Some(operator_owned.as_str()),
                                    )
                                    .await?;
                                    success += 1;
                                }
                            }
                        }
                        Ok(success)
                    })
                })
                .await
                .map_err(|e| match e {
                    sea_orm::TransactionError::Transaction(se) => se,
                    sea_orm::TransactionError::Connection(db_err) => {
                        tracing::error!("角色导入事务连接错误: {}", db_err);
                        ServiceError::internal(&crate::tr!("error.common.tx_failed"))
                            .with_source(db_err)
                    }
                })?
        };
        if success > 0 {
            self.invalidate_all_perm_cache().await;
        }
        error_list.sort_by_key(|e| e.row_num);
        Ok(ImportResultVo {
            success,
            error_list,
        })
    }

    // ==================== 内部辅助方法 ====================

    /// 查询角色已绑定的菜单 ID 列表
    async fn get_menu_ids_by_role_id(&self, role_id: i64) -> Result<Vec<i64>, ServiceError> {
        let role_menus = self.role_menu_repo.find_by_role_id(role_id).await?;
        let menu_ids: Vec<i64> = role_menus.into_iter().map(|rm| rm.menu_id).collect();
        Ok(menu_ids)
    }
}

#[derive(Debug, Clone)]
enum RoleImportPlan {
    Insert(RoleImportRow),
    Update(RoleImportRow, Box<SysRoleModel>),
}

#[derive(Debug, Clone)]
struct RoleImportRow {
    row_num: u32,
    role_name: String,
    role_key: String,
    role_sort: i32,
    data_scope: String,
    status: String,
    remark: Option<String>,
}

fn role_import_col(header: &str) -> Option<&'static str> {
    match header {
        "角色名称" | "名称" => Some("role_name"),
        "角色权限字符" | "权限字符" | "角色编码" | "角色标识" => Some("role_key"),
        "显示顺序" | "排序" | "排序号" => Some("role_sort"),
        "数据范围" | "数据权限" => Some("data_scope"),
        "状态" => Some("status"),
        "备注" => Some("remark"),
        _ => match header.to_ascii_lowercase().as_str() {
            "role name" | "role_name" | "rolename" | "name" => Some("role_name"),
            "role key" | "role_key" | "rolekey" | "key" => Some("role_key"),
            "sort" | "role sort" | "role_sort" | "rolesort" | "order" => Some("role_sort"),
            "data scope" | "data_scope" | "datascope" => Some("data_scope"),
            "status" => Some("status"),
            "remark" | "remarks" | "note" => Some("remark"),
            _ => None,
        },
    }
}

/// 角色导入模板（双语表头 + 示例行）。
pub fn build_role_import_template(locale_zh: bool) -> Result<Vec<u8>, crate::common::AppError> {
    use crate::common::excel::{ImportColumn, build_import_template_bytes};
    let columns = [
        ImportColumn {
            header: ("角色名称", "Role Name"),
            sample: if locale_zh {
                "示例角色"
            } else {
                "Sample Role"
            },
            width: 20.0,
        },
        ImportColumn {
            header: ("角色权限字符", "Role Key"),
            sample: "sample_role",
            width: 20.0,
        },
        ImportColumn {
            header: ("显示顺序", "Sort"),
            sample: "1",
            width: 10.0,
        },
        ImportColumn {
            header: ("数据范围", "Data Scope"),
            sample: "1",
            width: 12.0,
        },
        ImportColumn {
            header: ("状态", "Status"),
            sample: if locale_zh { "正常" } else { "Enabled" },
            width: 10.0,
        },
        ImportColumn {
            header: ("备注", "Remark"),
            sample: if locale_zh {
                "示例角色"
            } else {
                "Sample role"
            },
            width: 28.0,
        },
    ];
    build_import_template_bytes(&crate::tr!("excel.sheet.role_import"), &columns, locale_zh)
}

fn parse_and_validate_role_import_rows(
    raw_rows: &[Vec<String>],
) -> Result<(Vec<RoleImportRow>, Vec<ImportErrorItem>), String> {
    let idx = crate::service::import_parse::resolve_headers(
        raw_rows,
        role_import_col,
        &[
            ("role_name", "角色名称", "Role Name"),
            ("role_key", "角色权限字符", "Role Key"),
        ],
    )?;
    let mut valid = Vec::new();
    let mut errors = Vec::new();
    for (i, row) in raw_rows.iter().enumerate().skip(1) {
        if row
            .iter()
            .all(|c| crate::utils::text_norm::trim_identity(c).is_empty())
        {
            continue;
        }
        let row_num = (i + 1) as u32;
        match validate_role_import_row(row_num, row, &idx) {
            Ok(r) => valid.push(r),
            Err(e) => errors.push(ImportErrorItem { row_num, error: e }),
        }
    }
    Ok((valid, errors))
}

fn validate_role_import_row(
    row_num: u32,
    row: &[String],
    idx: &HashMap<&'static str, usize>,
) -> Result<RoleImportRow, String> {
    use crate::service::import_parse as ip;
    let role_name = ip::required_text(
        ip::cell(row, idx.get("role_name").copied()),
        "角色名称",
        "Role Name",
    )?;
    ip::ensure_chars_range(&role_name, 2, 30, "角色名称", "Role Name")?;
    let role_key = ip::required_text(
        ip::cell(row, idx.get("role_key").copied()),
        "角色权限字符",
        "Role Key",
    )?;
    ip::ensure_chars_range(&role_key, 2, 100, "角色权限字符", "Role Key")?;
    let role_sort = ip::parse_sort(
        ip::cell(row, idx.get("role_sort").copied()),
        "显示顺序",
        "Sort",
    )?;
    let data_scope = match ip::cell(row, idx.get("data_scope").copied()) {
        None => "1".to_string(),
        Some(v) => {
            if crate::common::data_scope::is_valid_data_scope(&v) {
                v
            } else {
                return Err(crate::tr!(
                    "error.task.import_invalid_data_scope",
                    field = ip::field_label("数据范围", "Data Scope"),
                    value = v
                )
                .to_string());
            }
        }
    };
    let status = ip::parse_status(ip::cell(row, idx.get("status").copied()), "状态", "Status")?;
    let remark = ip::optional_text(ip::cell(row, idx.get("remark").copied()));
    if let Some(remark) = remark.as_deref() {
        ip::ensure_max_chars(remark, 500, "备注", "Remark")?;
    }
    Ok(RoleImportRow {
        row_num,
        role_name,
        role_key,
        role_sort,
        data_scope,
        status,
        remark,
    })
}

fn dedupe_role_rows(
    rows: Vec<RoleImportRow>,
    errors: &mut Vec<ImportErrorItem>,
) -> Vec<RoleImportRow> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for row in rows {
        if !seen.insert(row.role_key.clone()) {
            errors.push(ImportErrorItem {
                row_num: row.row_num,
                error: crate::tr!(
                    "error.task.import_duplicate_in_file",
                    field = crate::service::import_parse::field_label("角色权限字符", "Role Key"),
                    value = row.role_key
                )
                .to_string(),
            });
        } else {
            out.push(row);
        }
    }
    out
}

/// 预检（b638）：解析 + 行级校验 + 批内 role_key 重复检查（不触库）。
pub fn precheck_role_import_xlsx(xlsx_bytes: &[u8]) -> Result<ImportPrecheckVo, ServiceError> {
    let raw_rows = crate::common::excel::read_xlsx_rows_limited(
        xlsx_bytes,
        crate::common::excel::MAX_IMPORT_ROWS,
    )
    .map_err(|e| ServiceError::bad_request(&e.message))?;
    let (rows, mut error_list) = parse_and_validate_role_import_rows(&raw_rows)
        .map_err(|msg| ServiceError::bad_request(&msg))?;
    let total_rows = (rows.len() + error_list.len()) as u32;
    let valid_rows = dedupe_role_rows(rows, &mut error_list);
    error_list.sort_by_key(|e| e.row_num);
    Ok(ImportPrecheckVo {
        total_rows,
        valid_rows: valid_rows.len() as u32,
        invalid_rows: error_list.len() as u32,
        error_list,
    })
}

/// 角色下拉选项出参 VO（optionselect）
#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RoleOptionVo {
    pub role_id: i64,
    pub role_name: String,
    pub role_key: String,
}

#[cfg(test)]
mod role_window_tests {
    //! b372：角色「创建时间」筛选的判据自证。
    //!
    //! 立的案：前端角色页有 `role.search.createTime` 区间控件并照常发送
    //! `params[beginTime]`/`params[endTime]`，而 `RoleQueryDto` 没有这两个字段
    //! （serde 默认忽略未知键）⇒ 列表与导出都按全量返回。
    //! 这里钉住三件事：线上键名能被 DTO 接住、纯日期按"当天末尾"解释、空串 = 不限。

    use super::*;

    fn dto(begin: Option<&str>, end: Option<&str>) -> RoleQueryDto {
        RoleQueryDto {
            page_num: 1,
            page_size: 10,
            order_by_column: None,
            is_asc: None,
            role_name: None,
            role_key: None,
            status: None,
            begin_time: begin.map(str::to_string),
            end_time: end.map(str::to_string),
        }
    }

    /// 线上口径：axios 把 `addDateRange` 的嵌套键序列化成 `params[beginTime]`。
    /// 若把 alias 写错（或删掉字段），本断言立即红。
    #[test]
    fn wire_keys_are_accepted_by_the_dto() {
        let parsed: RoleQueryDto = serde_json::from_value(serde_json::json!({
            "pageNum": 2,
            "pageSize": 20,
            "params[beginTime]": "2026-11-01",
            "params[endTime]": "2026-11-02"
        }))
        .expect("嵌套日期键必须能被 DTO 反序列化");
        assert_eq!(parsed.page_num, 2);
        assert_eq!(parsed.page_size, 20);
        assert_eq!(parsed.begin_time.as_deref(), Some("2026-11-01"));
        assert_eq!(parsed.end_time.as_deref(), Some("2026-11-02"));
    }

    /// 纯日期上界必须扩到"当天末尾"：`2026-11-02` 不能把 11-02 当天创建的行排除掉。
    ///
    /// 断言只比较**同一解析入口**产出的三个瞬间（当天最后一秒 / 次日零点），
    /// 不硬编码 UTC 字面量——`parse_query_date` 按部署本地时区换算，写死
    /// `2026-11-02 23:59:59` 在非 +08 的 CI 上会红，而那是测试的错不是代码的错。
    #[test]
    fn pure_date_end_covers_the_whole_day() {
        let (begin, end) = parse_role_window(&dto(Some("2026-11-01"), Some("2026-11-02"))).unwrap();
        let begin = begin.expect("开始时间应解析成功");
        let end = end.expect("结束时间应解析成功");
        assert!(begin < end, "开始必须早于结束（实际 {begin} / {end}）");
        let last_second = crate::common::datetime::parse_query_date("2026-11-02 23:59:59").unwrap();
        let next_day_zero = crate::common::datetime::parse_query_date("2026-11-03").unwrap();
        assert!(
            end > last_second,
            "结束上界必须越过当天 23:59:59（实际 {end} vs {last_second}）"
        );
        assert!(
            end < next_day_zero,
            "结束上界不得跨到次日零点（实际 {end} vs {next_day_zero}）"
        );
    }

    /// 缺省/空串 = 不限（不把空区间解释成"排除了所有行"）。
    #[test]
    fn blank_window_means_unbounded() {
        for (b, e) in [
            (None, None),
            (Some(""), Some("")),
            (Some("   "), Some(" \t")),
        ] {
            let (begin, end) = parse_role_window(&dto(b, e)).unwrap();
            assert!(begin.is_none(), "开始时间 {b:?} 应视为不限");
            assert!(end.is_none(), "结束时间 {e:?} 应视为不限");
        }
    }

    /// 非法日期必须 400（与 config/dict 同口径），不得静默当成不限。
    #[test]
    fn invalid_date_is_rejected() {
        let err = parse_role_window(&dto(Some("2026-13-99"), None)).expect_err("非法日期必须拒绝");
        assert_eq!(err.code, 400, "应 400，实际 {err:?}");
    }
}

#[cfg(test)]
mod b574_role_write_tests {
    //! b574：角色管理写路径 CAS/存活过滤/唯一冲突/软删幂等与授权绑定真实 diff 审计。
    use super::*;
    use crate::entity::sys_audit_change::{Column as AuditCol, Entity as AuditEntity};
    use crate::shared_store::{LocalStore, SharedStore};
    use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, PaginatorTrait, QueryFilter};
    use std::sync::Arc;

    async fn audit_count(db: &DatabaseConnection, table: &str, row_pk: &str, action: &str) -> u64 {
        AuditEntity::find()
            .filter(AuditCol::TableName.eq(table.to_string()))
            .filter(AuditCol::RowPk.eq(row_pk.to_string()))
            .filter(AuditCol::Action.eq(action.to_string()))
            .count(db)
            .await
            .unwrap()
    }

    async fn insert_user(db: &DatabaseConnection, user_id: i64, user_name: &str) {
        let sql = format!(
            "INSERT INTO sys_user (user_id, user_name, nick_name, tenant_id, status, del_flag) \
             VALUES ({user_id}, '{user_name}', '{user_name}', 0, '0', '0')"
        );
        db.execute_unprepared(&sql).await.expect("插入测试用户");
    }

    fn add_dto(key: &str, name: &str) -> RoleAddDto {
        RoleAddDto {
            role_name: name.to_string(),
            role_key: key.to_string(),
            role_sort: 7,
            data_scope: Some("1".to_string()),
            menu_check_strictly: Some(false),
            dept_check_strictly: Some(true),
            status: "0".to_string(),
            menu_ids: None,
            remark: Some("keep-me".to_string()),
        }
    }

    #[tokio::test]
    async fn b574_role_writes_cas_delete_and_audit_on_migrated_db() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .unwrap();
        let store: Arc<dyn SharedStore> = Arc::new(LocalStore::new(db.clone()));
        let svc = SysRoleService::new(db.clone(), store);

        let a = svc
            .add_role(add_dto("b574_role_a", "回归角色A"), "tester", 0, Some(1))
            .await
            .expect("新增角色 A");
        let a_id = a.role_id;
        assert_eq!(a.tenant_id, 0);

        // 重复 role_key：业务 400，不得退化成 500
        let dup = svc
            .add_role(add_dto("b574_role_a", "重复角色"), "tester", 0, Some(1))
            .await
            .expect_err("重复 role_key 必须拒绝");
        assert_eq!(dup.code, 400, "重复角色应为 400: {dup:?}");

        let old_time =
            chrono::NaiveDateTime::parse_from_str("2020-01-01 00:00:00", "%Y-%m-%d %H:%M:%S")
                .unwrap();
        SysRoleEntity::update_many()
            .col_expr(
                RoleColumn::UpdateTime,
                sea_orm::sea_query::Expr::value(Some(old_time)),
            )
            .filter(RoleColumn::RoleId.eq(a_id))
            .exec(&db)
            .await
            .unwrap();

        // 只改名称：缺省字段必须保留，不能整行覆盖或丢字段
        let edited = svc
            .edit_role(
                RoleEditDto {
                    role_id: a_id,
                    role_name: Some("回归角色A改".to_string()),
                    role_key: None,
                    role_sort: None,
                    data_scope: None,
                    menu_check_strictly: None,
                    dept_check_strictly: None,
                    status: None,
                    menu_ids: None,
                    remark: None,
                },
                "editor",
                0,
                Some(1),
            )
            .await
            .expect("CAS 编辑成功");
        assert_eq!(edited.role_name, "回归角色A改");
        assert_eq!(edited.role_key, "b574_role_a");
        assert_eq!(edited.role_sort, 7, "未传排序应保留");
        assert_eq!(edited.data_scope.as_deref(), Some("1"));
        assert_eq!(edited.menu_check_strictly, Some(false));
        assert_eq!(edited.dept_check_strictly, Some(true));
        assert_eq!(edited.status, "0");
        assert_eq!(edited.remark.as_deref(), Some("keep-me"));
        assert_eq!(edited.create_by.as_deref(), Some("tester"));
        assert!(
            edited.update_time.unwrap() > old_time,
            "编辑必须推进 update_time"
        );

        // 同租户改 key 撞已有角色：400 且原行保持不变
        let b = svc
            .add_role(add_dto("b574_role_b", "回归角色B"), "tester", 0, Some(1))
            .await
            .expect("新增角色 B");
        let b_id = b.role_id;
        let clash = svc
            .edit_role(
                RoleEditDto {
                    role_id: a_id,
                    role_name: None,
                    role_key: Some("b574_role_b".to_string()),
                    role_sort: None,
                    data_scope: None,
                    menu_check_strictly: None,
                    dept_check_strictly: None,
                    status: None,
                    menu_ids: None,
                    remark: None,
                },
                "editor",
                0,
                Some(1),
            )
            .await
            .expect_err("撞 key 必须 400");
        assert_eq!(clash.code, 400, "撞 key 应业务 400: {clash:?}");
        let after_clash = svc
            .role_repo
            .find_active_by_id(a_id)
            .await
            .unwrap()
            .expect("角色 A 仍存活");
        assert_eq!(
            after_clash.role_key, "b574_role_a",
            "撞 key 失败不得改写原 key"
        );

        // 启停 + 数据权限写入成功并推进 update_time
        svc.update_role_status(a_id, "1", "editor", 0)
            .await
            .expect("停用角色");
        svc.update_data_scope(
            DataScopeDto {
                role_id: a_id,
                data_scope: "2".to_string(),
                dept_ids: vec![],
                dept_check_strictly: None,
            },
            "editor",
            0,
        )
        .await
        .expect("修改数据权限");
        let after_scope = svc
            .role_repo
            .find_active_by_id(a_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after_scope.status, "1");
        assert_eq!(after_scope.data_scope.as_deref(), Some("2"));

        // 已分配用户角色拒绝删除（400，不得删行）
        insert_user(&db, 950001, "b574_user_950001").await;
        db.execute_unprepared(&format!(
            "INSERT INTO sys_user_role (user_id, role_id, source) VALUES (950001, {a_id}, 'admin')"
        ))
        .await
        .unwrap();
        let assigned = svc
            .delete_role(a_id, "editor", 0, Some(1))
            .await
            .expect_err("已分配用户角色不得删除");
        assert_eq!(assigned.code, 400, "已分配用户应 400: {assigned:?}");
        assert!(
            svc.role_repo
                .find_active_by_id(a_id)
                .await
                .unwrap()
                .is_some(),
            "拒绝删除后角色必须仍存活"
        );
        db.execute_unprepared(&format!(
            "DELETE FROM sys_user_role WHERE user_id = 950001 AND role_id = {a_id}"
        ))
        .await
        .unwrap();

        // 单条软删成功；重复删除 404 且不重复写 DELETE 审计
        svc.delete_role(a_id, "editor", 0, Some(1))
            .await
            .expect("删除角色 A");
        let deleted = svc
            .role_repo
            .base()
            .find_by_id(a_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(deleted.del_flag.as_deref(), Some("2"), "必须软删");
        assert_ne!(deleted.role_key, "b574_role_a", "软删必须释放唯一 role_key");
        assert_eq!(
            await_audit(&db, "sys_role", &a_id.to_string(), "DELETE").await,
            1
        );
        let again = svc
            .delete_role(a_id, "editor", 0, Some(1))
            .await
            .expect_err("重复删除应 404");
        assert_eq!(again.code, 404, "已删角色再删应 404: {again:?}");
        assert_eq!(
            await_audit(&db, "sys_role", &a_id.to_string(), "DELETE").await,
            1
        );
        let status_deleted = svc
            .update_role_status(a_id, "0", "editor", 0)
            .await
            .expect_err("已删角色不可启停");
        assert_eq!(status_deleted.code, 404);
        let scope_deleted = svc
            .update_data_scope(
                DataScopeDto {
                    role_id: a_id,
                    data_scope: "1".to_string(),
                    dept_ids: vec![],
                    dept_check_strictly: None,
                },
                "editor",
                0,
            )
            .await
            .expect_err("已删角色不可改数据权限");
        assert_eq!(scope_deleted.code, 404);
        let edit_deleted = svc
            .edit_role(
                RoleEditDto {
                    role_id: a_id,
                    role_name: Some("复活尝试".to_string()),
                    role_key: None,
                    role_sort: None,
                    data_scope: None,
                    menu_check_strictly: None,
                    dept_check_strictly: None,
                    status: None,
                    menu_ids: None,
                    remark: None,
                },
                "editor",
                0,
                Some(1),
            )
            .await
            .expect_err("已删角色不可编辑");
        assert_eq!(edit_deleted.code, 404);

        // 批量删除：混入已删角色整体 404 且已存活角色不被动到
        let c = svc
            .add_role(add_dto("b574_role_c", "回归角色C"), "tester", 0, Some(1))
            .await
            .expect("新增角色 C");
        let c_id = c.role_id;
        svc.delete_role(c_id, "editor", 0, Some(1))
            .await
            .expect("先删除 C");
        let mixed = svc
            .delete_roles(vec![b_id, c_id], "editor", 0, Some(1))
            .await
            .expect_err("混入已删角色必须整体 404");
        assert_eq!(mixed.code, 404);
        assert!(
            svc.role_repo
                .find_active_by_id(b_id)
                .await
                .unwrap()
                .is_some(),
            "批量失败不得部分删除 B"
        );
        svc.delete_roles(vec![b_id, b_id], "editor", 0, Some(1))
            .await
            .expect("重复 ID 归一后批量删除 B");
        assert!(
            svc.role_repo
                .find_active_by_id(b_id)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            await_audit(&db, "sys_role", &b_id.to_string(), "DELETE").await,
            1
        );
    }

    async fn await_audit(db: &DatabaseConnection, table: &str, row_pk: &str, action: &str) -> u64 {
        audit_count(db, table, row_pk, action).await
    }

    #[tokio::test]
    async fn b574_role_auth_bindings_audit_only_real_changes_on_migrated_db() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .unwrap();
        let store: Arc<dyn SharedStore> = Arc::new(LocalStore::new(db.clone()));
        let svc = SysRoleService::new(db.clone(), store);

        insert_user(&db, 960001, "b574_user_960001").await;
        insert_user(&db, 960002, "b574_user_960002").await;
        let role = svc
            .add_role(add_dto("b574_role_grant", "授权角色"), "tester", 0, Some(1))
            .await
            .expect("新增角色");
        let role_id = role.role_id;

        // 批量授予（重复 ID 去重）：两个用户各写 1 条审计
        svc.select_all_auth_users(
            AuthUserSelectDto {
                role_id,
                user_ids: "960001,960002,960001".to_string(),
            },
            1,
            0,
        )
        .await
        .expect("批量授予");
        assert_eq!(
            await_audit(&db, "sys_user_role", "960001", "INSERT").await,
            1
        );
        assert_eq!(
            await_audit(&db, "sys_user_role", "960002", "INSERT").await,
            1
        );

        // 幂等重复授予：不得新增 INSERT 审计
        svc.select_all_auth_users(
            AuthUserSelectDto {
                role_id,
                user_ids: "960001,960002".to_string(),
            },
            1,
            0,
        )
        .await
        .expect("幂等重复授予");
        assert_eq!(
            await_audit(&db, "sys_user_role", "960001", "INSERT").await,
            1
        );
        assert_eq!(
            await_audit(&db, "sys_user_role", "960002", "INSERT").await,
            1
        );

        // 单条取消：真实解绑写 1 条 DELETE；重复取消不写假审计
        svc.cancel_auth_user(
            CancelAuthUserDto {
                user_id: 960001,
                role_id,
            },
            1,
            0,
        )
        .await
        .expect("取消单条授权");
        assert_eq!(
            await_audit(&db, "sys_user_role", "960001", "DELETE").await,
            1
        );
        svc.cancel_auth_user(
            CancelAuthUserDto {
                user_id: 960001,
                role_id,
            },
            1,
            0,
        )
        .await
        .expect("重复取消保持幂等成功");
        assert_eq!(
            await_audit(&db, "sys_user_role", "960001", "DELETE").await,
            1
        );

        // 批量取消：仅对已绑定的 960002 写 1 条 DELETE；未绑定 960001 不写审计
        svc.cancel_all_auth_users(
            AuthUserSelectDto {
                role_id,
                user_ids: "960001,960002,960002".to_string(),
            },
            1,
            0,
        )
        .await
        .expect("批量取消授权");
        assert_eq!(
            await_audit(&db, "sys_user_role", "960002", "DELETE").await,
            1
        );
        assert_eq!(
            await_audit(&db, "sys_user_role", "960001", "DELETE").await,
            1
        );
        svc.cancel_all_auth_users(
            AuthUserSelectDto {
                role_id,
                user_ids: "960002".to_string(),
            },
            1,
            0,
        )
        .await
        .expect("重复批量取消保持幂等成功");
        assert_eq!(
            await_audit(&db, "sys_user_role", "960002", "DELETE").await,
            1
        );

        // 已软删角色：不允许再授予，但允许清理历史脏绑定
        let dead = svc
            .add_role(add_dto("b574_role_dead", "已删角色"), "tester", 0, Some(1))
            .await
            .expect("新增待删角色");
        let dead_id = dead.role_id;
        svc.delete_role(dead_id, "tester", 0, Some(1))
            .await
            .expect("软删角色");
        let grant_dead = svc
            .select_all_auth_users(
                AuthUserSelectDto {
                    role_id: dead_id,
                    user_ids: "960001".to_string(),
                },
                1,
                0,
            )
            .await
            .expect_err("已删角色不得再授予");
        assert_eq!(grant_dead.code, 404, "已删角色授予应 404: {grant_dead:?}");
        db.execute_unprepared(&format!(
            "INSERT INTO sys_user_role (user_id, role_id, source) VALUES (960001, {dead_id}, 'admin')"
        ))
        .await
        .unwrap();
        svc.cancel_auth_user(
            CancelAuthUserDto {
                user_id: 960001,
                role_id: dead_id,
            },
            1,
            0,
        )
        .await
        .expect("已删角色的脏绑定仍可清理");
        let leftover = crate::entity::sys_user_role::Entity::find()
            .filter(crate::entity::sys_user_role::Column::UserId.eq(960001))
            .filter(crate::entity::sys_user_role::Column::RoleId.eq(dead_id))
            .count(&db)
            .await
            .unwrap();
        assert_eq!(leftover, 0, "脏绑定必须已删除");
    }
}

#[cfg(test)]
mod b638_tests {
    use super::*;
    use crate::repository::test_support::migrated_db;
    use sea_orm::{ConnectionTrait, Statement};

    fn workbook(headers: &[&str], rows: &[&[&str]]) -> Vec<u8> {
        let mut wb = rust_xlsxwriter::Workbook::new();
        let ws = wb.add_worksheet();
        ws.set_name("role_import").unwrap();
        for (c, h) in headers.iter().enumerate() {
            ws.write_string(0, c as u16, *h).unwrap();
        }
        for (r, row) in rows.iter().enumerate() {
            for (c, v) in row.iter().enumerate() {
                ws.write_string((r + 1) as u32, c as u16, *v).unwrap();
            }
        }
        wb.save_to_buffer().unwrap()
    }

    async fn scalar_count(db: &DatabaseConnection, sql: &str) -> i64 {
        let row = db
            .query_one_raw(Statement::from_string(
                db.get_database_backend(),
                sql.to_string(),
            ))
            .await
            .expect("query")
            .expect("row");
        row.try_get::<i64>("", "c").unwrap_or(0)
    }

    #[tokio::test]
    async fn role_import_inserts_updates_protects_system_and_audits() {
        let db = migrated_db().await.expect("迁移后的临时库");
        db.execute_unprepared(
            "INSERT INTO sys_role (role_id, tenant_id, role_name, role_key, role_sort, data_scope, status, is_system, del_flag) VALUES \
             (9801, 7, '旧角色', 'IMP_OLD', 1, '2', '0', 0, '0'), \
             (9802, 7, '系统角色', 'IMP_SYS', 1, '1', '0', 1, '0'), \
             (9803, 8, '跨租角色', 'IMP_X', 1, '1', '0', 0, '0')",
        )
        .await
        .expect("播种角色");
        let store: std::sync::Arc<dyn crate::shared_store::SharedStore> =
            std::sync::Arc::new(crate::shared_store::LocalStore::new(db.clone()));
        let svc = SysRoleService::new(db.clone(), store);

        let headers = [
            "角色名称",
            "角色权限字符",
            "显示顺序",
            "数据范围",
            "状态",
            "备注",
        ];
        let bytes = workbook(
            &headers,
            &[
                &["新角色", "IMP_NEW", "2", "3", "正常", "备注"],
                &["重复角色", "IMP_NEW", "3", "1", "正常", ""],
                &["短", "IMP_BAD", "1", "1", "正常", ""],
                &["改角色", "IMP_OLD", "5", "4", "停用", "新备注"],
                &["系统角色", "IMP_SYS", "5", "4", "停用", "尝试修改"],
                &["跨租同名", "IMP_X", "2", "1", "正常", ""],
                &["坏范围", "IMP_SCOPE", "1", "9", "正常", ""],
            ],
        );
        let checked = precheck_role_import_xlsx(&bytes).expect("预检应成功");
        assert_eq!(checked.total_rows, 7);
        assert_eq!(checked.invalid_rows, 3, "批内重复/名称过短/数据范围非法");
        let invalid_rows: Vec<u32> = checked.error_list.iter().map(|e| e.row_num).collect();
        assert_eq!(invalid_rows, vec![3, 4, 8]);

        let result = svc
            .import_roles(&bytes, true, "b638", 99, 7)
            .await
            .expect("角色导入应执行");
        assert_eq!(result.success, 3, "IMP_NEW/IMP_X 新增 + IMP_OLD 更新");
        let err_rows: Vec<u32> = result.error_list.iter().map(|e| e.row_num).collect();
        assert_eq!(err_rows, vec![3, 4, 6, 8]);

        let new_role = svc
            .role_repo
            .find_by_role_key_in_tenant("IMP_NEW", 7)
            .await
            .unwrap()
            .expect("新角色已入库");
        assert_eq!(new_role.role_name, "新角色");
        assert_eq!(new_role.tenant_id, 7);
        assert!(!new_role.is_system, "导入创建角色一律非系统角色");
        assert_eq!(new_role.data_scope.as_deref(), Some("3"));
        let new_menu_cnt = scalar_count(
            &db,
            &format!(
                "SELECT COUNT(*) AS c FROM sys_role_menu WHERE role_id = {}",
                new_role.role_id
            ),
        )
        .await;
        assert_eq!(new_menu_cnt, 0, "新角色默认无菜单授权");

        let old_role = svc
            .role_repo
            .find_active_by_id(9801)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(old_role.role_name, "改角色");
        assert_eq!(old_role.role_sort, 5);
        assert_eq!(old_role.data_scope.as_deref(), Some("4"));
        assert_eq!(old_role.status, "1");
        assert_eq!(old_role.remark.as_deref(), Some("新备注"));
        assert_eq!(old_role.role_key, "IMP_OLD", "覆盖更新不修改 role_key");

        let sys_role = svc
            .role_repo
            .find_active_by_id(9802)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sys_role.role_name, "系统角色");
        assert_eq!(sys_role.status, "0", "系统内置角色不得被导入修改");
        let cross = svc
            .role_repo
            .find_active_by_id(9803)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(cross.role_name, "跨租角色");
        assert_eq!(cross.tenant_id, 8);
        let tenant7_same_key = svc
            .role_repo
            .find_by_role_key_in_tenant("IMP_X", 7)
            .await
            .unwrap()
            .expect("同 key 在自身租户层创建独立角色");
        assert_eq!(tenant7_same_key.tenant_id, 7);

        let audit = scalar_count(
            &db,
            "SELECT COUNT(*) AS c FROM sys_audit_change WHERE table_name = 'sys_role' AND row_pk = '9801' AND action = 'UPDATE'",
        )
        .await;
        assert_eq!(audit, 1, "覆盖更新同事务写 UPDATE 审计");

        let again = workbook(
            &headers,
            &[&["旧角色被改", "IMP_OLD", "9", "1", "正常", ""]],
        );
        let denied = svc
            .import_roles(&again, false, "b638", 99, 7)
            .await
            .expect("导入应返回逐行错误");
        assert_eq!(denied.success, 0);
        assert_eq!(denied.error_list.len(), 1);
        let unchanged = svc
            .role_repo
            .find_active_by_id(9801)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(unchanged.role_name, "改角色");
        assert_eq!(unchanged.role_sort, 5);
    }

    #[tokio::test]
    async fn role_import_scope_change_clears_stale_role_dept_bindings() {
        let db = migrated_db().await.expect("迁移后的临时库");
        db.execute_unprepared(
            "INSERT INTO sys_dept (dept_id, tenant_id, parent_id, ancestors, dept_name, order_num, status, del_flag) VALUES \
             (9831, 7, 0, '0', '数据一部', 1, '0', '0'), \
             (9832, 7, 0, '0', '数据二部', 2, '0', '0'); \
             INSERT INTO sys_role (role_id, tenant_id, role_name, role_key, role_sort, data_scope, status, is_system, del_flag) VALUES \
             (9811, 7, '自定义改他范围', 'IMP_S2', 1, '2', '0', 0, '0'), \
             (9812, 7, '自定义保持', 'IMP_S2_KEEP', 1, '2', '0', 0, '0'), \
             (9813, 7, '非自定义转自定义', 'IMP_S3', 1, '1', '0', 0, '0'); \
             INSERT INTO sys_role_dept (role_id, dept_id) VALUES (9811, 9831), (9812, 9832), (9813, 9831);",
        )
        .await
        .expect("播种角色/部门/自定义数据权限");
        let store: std::sync::Arc<dyn crate::shared_store::SharedStore> =
            std::sync::Arc::new(crate::shared_store::LocalStore::new(db.clone()));
        let svc = SysRoleService::new(db.clone(), store);
        let bytes = workbook(
            &[
                "角色名称",
                "角色权限字符",
                "显示顺序",
                "数据范围",
                "状态",
                "备注",
            ],
            &[
                &["自定义改他范围", "IMP_S2", "1", "4", "正常", ""],
                &["自定义保持", "IMP_S2_KEEP", "2", "2", "正常", ""],
                &["非自定义转自定义", "IMP_S3", "3", "2", "正常", ""],
            ],
        );
        let result = svc
            .import_roles(&bytes, true, "b638", 99, 7)
            .await
            .expect("角色导入应执行");
        assert_eq!(result.success, 3, "三行均更新成功");
        assert!(result.error_list.is_empty());
        let cnt = |role_id: i64| {
            let db = db.clone();
            async move {
                scalar_count(
                    &db,
                    &format!("SELECT COUNT(*) AS c FROM sys_role_dept WHERE role_id = {role_id}"),
                )
                .await
            }
        };
        assert_eq!(cnt(9811).await, 0, "离开自定义范围必须清掉旧部门绑定");
        assert_eq!(
            cnt(9812).await,
            1,
            "原本自定义且仍为自定义时保留现有部门绑定"
        );
        assert_eq!(
            cnt(9813).await,
            0,
            "进入自定义范围时先清残留绑定，待管理员显式配置"
        );
        let s2 = svc
            .role_repo
            .find_active_by_id(9811)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(s2.data_scope.as_deref(), Some("4"));
    }

    #[test]
    fn role_import_precheck_rejects_missing_header_and_bad_scope() {
        let missing = workbook(&["角色名称"], &[&["缺键角色"]]);
        assert_eq!(
            precheck_role_import_xlsx(&missing)
                .expect_err("缺角色权限字符列必须 400")
                .code,
            400
        );
        let bad_scope = workbook(
            &["角色名称", "角色权限字符", "数据范围"],
            &[&["坏范围", "IMP_BAD_SCOPE", "7"]],
        );
        let checked = precheck_role_import_xlsx(&bad_scope).expect("预检应返回行级错误");
        assert_eq!(checked.invalid_rows, 1);
        let msg = &checked.error_list[0].error;
        assert!(
            msg.contains("import_invalid_data_scope") || msg.contains("7"),
            "预检必须报数据范围非法，实际: {msg}"
        );
    }
}
