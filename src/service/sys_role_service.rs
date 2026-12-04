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
use std::sync::Arc;
use ts_rs::TS;
use utoipa::{IntoParams, ToSchema};

use crate::common::TreeSelectVo;
use crate::common::constants::{SUPER_ADMIN_ROLE_ID, SUPER_ADMIN_USER_ID};
use crate::common::error::ServiceError;
use crate::common::page::{PageDomain, default_page_num, default_page_size};
use crate::common::sort::{self, SortOrder};
use crate::entity::sys_role::{
    ActiveModel as SysRoleActiveModel, Column as RoleColumn, Model as SysRoleModel,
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
            .transaction::<_, SysRoleModel, sea_orm::DbErr>(|txn| {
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
                    // 1. 插入 sys_role（通过 Repository）
                    let new_role = role_repo.base().insert_conn(txn, am).await?;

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
            .await?;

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

        // 查询角色是否存在
        let existing = self
            .role_repo
            .base()
            .find_by_id(dto.role_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.role.not_found")))?;
        if existing.del_flag.as_deref() == Some("2") {
            return Err(ServiceError::not_found(&crate::tr!("error.role.not_found")));
        }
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

        // b338：角色-菜单/字段权限写入与「菜单删除」、角色本身与「用户角色绑定」共用一把闸。
        // 抢闸早于下面所有"菜单存在/套餐白名单/可授予"校验——校验读到的父行若在抢闸前
        // 已被并发删除，闸就白加了（b337 的"闸只串行化写、不串行化读的时点"同形）。
        let _rbac_guard = crate::common::write_guard::acquire_rbac_bind(&self.store).await?;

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

        // 审计合规域：变更前快照（必须在 existing 被 move 进事务闭包之前计算）
        let before_snapshot =
            crate::common::audit_snapshot::snapshot_or_null(&existing, "edit_role");
        let role_repo = self.role_repo.clone();
        let role_menu_repo = self.role_menu_repo.clone();
        let result = self
            .db()
            .transaction::<_, SysRoleModel, sea_orm::DbErr>(|txn| {
                let now = crate::common::datetime::now_naive();
                let mut am: SysRoleActiveModel = existing.into();
                if let Some(ref name) = dto.role_name {
                    am.role_name = Set(name.clone());
                }
                if let Some(ref key) = dto.role_key {
                    am.role_key = Set(key.clone());
                }
                if let Some(sort) = dto.role_sort {
                    am.role_sort = Set(sort);
                }
                if let Some(ref scope) = dto.data_scope {
                    am.data_scope = Set(Some(scope.clone()));
                }
                if let Some(strict) = dto.menu_check_strictly {
                    am.menu_check_strictly = Set(Some(strict));
                }
                if let Some(strict) = dto.dept_check_strictly {
                    am.dept_check_strictly = Set(Some(strict));
                }
                if let Some(ref status) = dto.status {
                    am.status = Set(status.clone());
                }
                if let Some(ref remark) = dto.remark {
                    am.remark = Set(Some(remark.clone()));
                }
                am.update_by = Set(Some(operator.to_string()));
                am.update_time = Set(Some(now));

                // 审计留痕块为 boxed()（需 'static），operator 为 &str 引用生命周期不足，
                // 克隆为 owned String 移入 async move 块
                let operator_owned = operator.to_string();
                let menu_ids = dto.menu_ids.clone();
                let role_id = dto.role_id;
                async move {
                    // 1. 更新 sys_role（通过 Repository）
                    let updated = role_repo.base().update_conn(txn, am).await?;

                    // 2. 若 menu_ids 为 Some（非 None），重分配菜单（通过 Repository）
                    if let Some(ids) = menu_ids {
                        // 先删除旧关联
                        role_menu_repo.delete_by_role_id_conn(txn, role_id).await?;
                        // 若非空，再插入新关联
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
            .await?;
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

        let existing = self
            .role_repo
            .base()
            .find_by_id(role_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.role.not_found")))?;
        if existing.del_flag.as_deref() == Some("2") {
            return Err(ServiceError::not_found(&crate::tr!("error.role.not_found")));
        }
        // 多租户越权防护：只能删除本租户角色（平台操作者放行）
        if !crate::common::tenant::tenant_allowed(operator_tid, existing.tenant_id) {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }

        // b338：角色-菜单/字段权限写入与「菜单删除」、角色本身与「用户角色绑定」共用一把闸。
        // 抢闸早于下面所有"菜单存在/套餐白名单/可授予"校验——校验读到的父行若在抢闸前
        // 已被并发删除，闸就白加了（b337 的"闸只串行化写、不串行化读的时点"同形）。
        let _rbac_guard = crate::common::write_guard::acquire_rbac_bind(&self.store).await?;

        // 释放唯一字段值，避免软删除后唯一索引冲突（uk_sys_role_key）
        // 软删除记录仍占用 role_key 唯一索引，导致无法重新创建同 key 角色
        let deleted_role_key =
            crate::common::soft_delete_key::freed_key(&existing.role_key, role_id, 100);

        // 审计合规域：变更前快照（必须在 existing 被 move 进事务闭包之前计算）
        let before_snapshot =
            crate::common::audit_snapshot::snapshot_or_null(&existing, "delete_role");
        let role_repo = self.role_repo.clone();
        let role_menu_repo = self.role_menu_repo.clone();
        let role_field_perm_repo = self.role_field_perm_repo.clone();
        let role_dept_repo = self.role_dept_repo.clone();
        let user_role_repo = self.user_role_repo.clone();
        // b131：审计操作人改为真实署名（原实现传 None/None，删除留痕无法归因到人）
        let operator_owned = operator.to_string();
        // M-1 Major TOCTOU 修复：将 count_by_role_id 检查移入事务内，
        // 使用 _conn 变体在事务上下文中重新检查，确保检查与删除原子执行。
        // 使用 DbErr::Custom 携带业务消息，事务返回后映射回 ServiceError::bad_request。
        let txn_result = self
            .db()
            .transaction::<_, (), sea_orm::DbErr>(|txn| {
                async move {
                    // 0. TOCTOU 防护：事务内重新检查用户关联（原检查在事务外，存在竞态）
                    let user_count = user_role_repo.count_by_role_id_conn(txn, role_id).await?;
                    if user_count > 0 {
                        return Err(sea_orm::DbErr::Custom(crate::tr!(
                            "error.role.assigned_to_user",
                            id = role_id
                        )));
                    }

                    // 1. 软删除 sys_role（通过 Repository）
                    let mut am: SysRoleActiveModel = existing.into();
                    am.del_flag = Set(Some("2".to_string()));
                    am.role_key = Set(deleted_role_key);
                    // b456：软删必须同时落「删除时刻」，否则回收站/到期清理只能拿
                    // create_time 顶替 ⇒ 保留期形同虚设（见 common::soft_delete_time）
                    am.update_time = Set(Some(crate::common::datetime::now_naive()));
                    role_repo.base().update_conn(txn, am).await?;

                    // 1.5 审计合规域：DELETE 变更留痕（同事务提交/回滚，失败令业务一并回滚；
                    //     b131 起按操作人用户名回查补齐署名）
                    // b470：由调用方透传真实 user_id，不再只靠用户名回查
                    // （回查在批量路径上会失败 ⇒ 真机 295 条 DELETE 无操作人）。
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

                    // 2.6 物理删除 sys_role_dept 级联（b270）：自定义数据权限的部门关联
                    //     与角色同生命周期。此前漏清 ⇒ 角色已软删、关联行仍在，
                    //     部门删除被 `sys_role_dept` 计数永久拦住（界面上找不到占用者，
                    //     用户无法自助解除）。清理范围 = 本角色全部行，与数据权限写入同源。
                    role_dept_repo.delete_by_role_id_conn(txn, role_id).await?;

                    // 3. 物理删除 sys_user_role 关联（冗余保护，正常应已被上面校验拦截）
                    user_role_repo.delete_by_role_id_conn(txn, role_id).await?;
                    Ok(())
                }
                .boxed()
            })
            .await;

        match txn_result {
            Ok(()) => {
                // 角色删除影响绑定该角色的用户权限，全量失效权限缓存
                self.invalidate_all_perm_cache().await;
                Ok(())
            }
            // TOCTOU 检查的业务错误：映射为 400 bad_request
            Err(sea_orm::TransactionError::Transaction(sea_orm::DbErr::Custom(msg))) => {
                Err(ServiceError::bad_request(&msg))
            }
            // 其他数据库/事务错误：走通用转换
            Err(e) => Err(ServiceError::from(e)),
        }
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

        // 多租户越权防护（批量）：任一所选角色跨越操作者租户即整体拒绝（平台操作者放行）
        let targets = self.role_repo.find_by_ids(&role_ids).await?;
        // b342：存在性/存活判定前移到抢闸与事务之前。原形状要先进事务（且先抢全局
        // RBAC 闸）才在事务内以 `DbErr::Custom` 发现"选了一个已被删除的角色"，
        // 而那个通道只能折成 **400**——"角色不存在"是 404 语义（单条 `delete_role`
        // 就是 404），同一个业务事实两条路径两个码。与 `delete_users`（b341）同口径：
        // `find_by_ids` 已过滤 `del_flag='2'`（`role_alive_condition`），缺失即不存在或已删。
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

        // b338：角色-菜单/字段权限写入与「菜单删除」、角色本身与「用户角色绑定」共用一把闸。
        // 抢闸早于下面所有"菜单存在/套餐白名单/可授予"校验——校验读到的父行若在抢闸前
        // 已被并发删除，闸就白加了（b337 的"闸只串行化写、不串行化读的时点"同形）。
        let _rbac_guard = crate::common::write_guard::acquire_rbac_bind(&self.store).await?;

        // 批量删除：单个事务包装所有操作
        // b273：关联清理已合并为批删（role_menu/role_dept 直接走实体 delete_many，
        // field_perm/user_role 用 repo 批量形态），不再需要这两个 repo 的闭包捕获。
        let role_repo = self.role_repo.clone();
        let role_field_perm_repo = self.role_field_perm_repo.clone();
        let user_role_repo = self.user_role_repo.clone();
        let db = self.db().clone();
        let operator_owned = operator.to_string();

        let txn_result = db
            .transaction::<_, (), sea_orm::DbErr>(|txn| {
                async move {
                    // b273（N+1 合并）：原逐角色"点查 + COUNT"（上限 100 ⇒ 最多 200 次事务内
                    // 往返）改为一次 IN 批查建 map + 一次 GROUP BY 计数；关联清理从
                    // "每角色 4 条 DELETE"合并为 4 条批删。审计留痕与软删 update 逐行内容
                    // 不同（freed_key 依赖 role_id），保持循环执行。
                    let all_ids = role_ids.clone();
                    let mut found: std::collections::HashMap<i64, SysRoleModel> = role_repo
                        .base()
                        .find_many_conn(
                            txn,
                            crate::entity::sys_role::Entity::find()
                                .filter(RoleColumn::RoleId.is_in(role_ids.iter().copied())),
                        )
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
                        // 1. 查询角色存在性（事务内批查结果，防 TOCTOU 语义与原逐条点查一致）
                        let existing = found.remove(&role_id).ok_or_else(|| {
                            sea_orm::DbErr::Custom(crate::tr!(
                                "error.role.not_found_by_id",
                                id = role_id
                            ))
                        })?;
                        if existing.del_flag.as_deref() == Some("2") {
                            return Err(sea_orm::DbErr::Custom(crate::tr!(
                                "error.role.not_found_by_id",
                                id = role_id
                            )));
                        }

                        // 2. TOCTOU 防护：事务内重新检查用户关联（批查结果，缺失=0）
                        let user_count = user_counts.get(&role_id).copied().unwrap_or(0);
                        if user_count > 0 {
                            return Err(sea_orm::DbErr::Custom(crate::tr!(
                                "error.role.assigned_to_user",
                                id = role_id
                            )));
                        }

                        // 3. 释放唯一字段值（避免软删除后唯一索引冲突）
                        let deleted_role_key = crate::common::soft_delete_key::freed_key(
                            &existing.role_key,
                            role_id,
                            100,
                        );

                        // 3.5 审计合规域：DELETE 变更留痕（b131 批量路径补齐——与单条
                        //     delete_role 同口径、同事务；必须先于 existing 被 move）
                        //
                        // b470：本条此前传 `(None, Some(name))`，而 `resolve_operator` 在
                        // 回查不到 user_id 时返回 `(0, name)` —— 真机 295 条 DELETE
                        // 全是 `operator_id=NULL, operator_name=NULL`。原因是这段代码
                        // 在**批量路径**上跑，`operator` 只带了用户名的 owned String，
                        // 而 handler 明明拿到了 `Operator`（含 user_id）。
                        // 现在由调用方把 user_id 一并传入，不再依赖"回查补 id"。
                        crate::service::sys_audit_change_service::audit_delete(
                            txn,
                            "sys_role",
                            &role_id.to_string(),
                            &existing,
                            operator_uid,
                            Some(operator_owned.as_str()),
                        )
                        .await?;

                        // 4. 软删除 sys_role
                        let mut am: SysRoleActiveModel = existing.into();
                        am.del_flag = Set(Some("2".to_string()));
                        am.role_key = Set(deleted_role_key);
                        // b456：同单条删除，软删必须落删除时刻
                        am.update_time = Set(Some(crate::common::datetime::now_naive()));
                        role_repo.base().update_conn(txn, am).await?;
                    }

                    // 5-6. 关联清理批量化：与逐角色删除完全同语义（按 role_id 物理删除），
                    // 差异只在往返次数（4N → 4）。
                    crate::entity::sys_role_menu::Entity::delete_many()
                        .filter(
                            crate::entity::sys_role_menu::Column::RoleId
                                .is_in(all_ids.iter().copied()),
                        )
                        .exec(txn)
                        .await?;
                    // 5.5 物理删除 sys_role_field_perm 级联（repo 自带批量形态）
                    role_field_perm_repo
                        .delete_by_role_ids_conn(txn, &all_ids)
                        .await?;
                    // 5.6 物理删除 sys_role_dept 级联（b270，与单条删除同判据）：
                    //     漏清会让"角色已删、部门删不掉"成为永久死路。
                    crate::entity::sys_role_dept::Entity::delete_many()
                        .filter(
                            crate::entity::sys_role_dept::Column::RoleId
                                .is_in(all_ids.iter().copied()),
                        )
                        .exec(txn)
                        .await?;
                    // 6. 物理删除 sys_user_role 关联（冗余保护）
                    user_role_repo
                        .delete_by_role_ids_conn(txn, &all_ids)
                        .await?;
                    Ok(())
                }
                .boxed()
            })
            .await;

        match txn_result {
            Ok(()) => {
                // 角色批量删除影响绑定这些角色的用户权限，全量失效权限缓存
                self.invalidate_all_perm_cache().await;
                Ok(())
            }
            Err(sea_orm::TransactionError::Transaction(sea_orm::DbErr::Custom(msg))) => {
                Err(ServiceError::bad_request(&msg))
            }
            Err(e) => Err(ServiceError::from(e)),
        }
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

        let existing = self
            .role_repo
            .base()
            .find_by_id(role_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.role.not_found")))?;
        if existing.del_flag.as_deref() == Some("2") {
            return Err(ServiceError::not_found(&crate::tr!("error.role.not_found")));
        }
        // 多租户越权防护：只能启停本租户角色（平台操作者放行）
        if !crate::common::tenant::tenant_allowed(operator_tid, existing.tenant_id) {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }

        let now = crate::common::datetime::now_naive();
        // b473：启停角色 = 「该角色所有持有者瞬间失去/获得权限」，sys_role 台账 Governance
        // 覆盖 UPDATE；此前本入口零 audit（edit_role 那条路径有，第二条写路径漏了——
        // 与 b470 的 delete_role / delete_roles 同型：单条有、独立端点没有）。
        let before_snapshot =
            crate::common::audit_snapshot::snapshot_or_null(&existing, "update_role_status_before");
        let mut am: SysRoleActiveModel = existing.into();
        am.status = Set(status.to_string());
        am.update_by = Set(Some(operator.to_string()));
        am.update_time = Set(Some(now));
        let operator_owned = operator.to_string();
        let role_repo = self.role_repo.clone();
        self.db()
            .transaction::<_, (), sea_orm::DbErr>(|txn| {
                let before_snapshot = before_snapshot.clone();
                let operator_owned = operator_owned.clone();
                async move {
                    let saved = role_repo.base().update_conn(txn, am).await?;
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
            .await?;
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

        let existing = self
            .role_repo
            .base()
            .find_by_id(dto.role_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.role.not_found")))?;
        if existing.del_flag.as_deref() == Some("2") {
            return Err(ServiceError::not_found(&crate::tr!("error.role.not_found")));
        }
        // 多租户越权防护：只能修改本租户角色的数据权限（平台操作者放行）
        if !crate::common::tenant::tenant_allowed(operator_tid, existing.tenant_id) {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }

        // b340：角色数据范围写 sys_role_dept，与「角色本身删除」「菜单删除」共用同一把
        // RBAC 关联闸。抢闸早于下面所有 dept 归属/存在性校验读——校验读到的部门若在抢闸前
        // 已被并发删除，闸就白加了（b337「闸只串行化写、不串行化读的时点」同形）。
        let _rbac_guard = crate::common::write_guard::acquire_rbac_bind(&self.store).await?;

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
        // b473：`data_scope` 从"本部门"改成"全部"是可见面的直接放大——与 `sys_data_rule`
        // （b463 已立审计）同一类"改一行就改数据可见范围"的动作。`sys_role` 台账
        // Governance 覆盖 UPDATE，而此前本入口零 audit（edit_role 有，这条独立端点漏了）。
        let before_snapshot =
            crate::common::audit_snapshot::snapshot_or_null(&existing, "update_data_scope_before");

        let role_repo = self.role_repo.clone();
        let role_dept_repo = self.role_dept_repo.clone();
        self.db()
            .transaction::<_, (), sea_orm::DbErr>(|txn| {
                let operator = operator.clone();
                let data_scope = data_scope.clone();
                let dept_ids = dept_ids.clone();
                let before_snapshot = before_snapshot.clone();
                async move {
                    // 1. 更新 sys_role 的 data_scope 和 dept_check_strictly（通过 Repository）
                    let mut am: SysRoleActiveModel = existing.into();
                    am.data_scope = Set(Some(data_scope.clone()));
                    if let Some(strict) = dept_check_strictly {
                        am.dept_check_strictly = Set(Some(strict));
                    }
                    am.update_by = Set(Some(operator.clone()));
                    am.update_time = Set(Some(now));
                    let saved = role_repo.base().update_conn(txn, am).await?;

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
                    // 4. 审计（同事务）：before 是 data_scope 变更前的角色行，
                    //    after 是落库后的角色行——两者差集即「可见面被放大/收窄」的证据。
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
            .await?;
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

        // 横向越权：角色与目标用户都必须属于操作者租户（平台操作者 tid=0 放行全部）
        self.ensure_role_in_operator_tenant(operator_tid, dto.role_id)
            .await?;
        self.ensure_user_in_operator_tenant(operator_tid, dto.user_id)
            .await?;

        // 垂直越权校验：operator 不得对持有更高优先级角色的用户执行取消授权
        self.check_vertical_auth_by_user_id(operator_user_id, dto.user_id)
            .await?;

        // b473：取消一条角色授权 = 「谁能访问什么」变了。`sys_user_role` 台账此前被登记为
        // Infra 且理由声称"由 sys_user / sys_role 的写事务同时留痕"——而本入口只改关联表，
        // 父行一个字段都不动 ⇒ 真机零留痕（假声明）。
        // 删除与留痕必须**同事务**（AGENTS 第 20 条）：分开写时删除已提交、审计失败就产生
        // "有变更无留痕"。before/after 以「用户为行主 + `_roleIds` 前后集合」表达，
        // 与 `assign_user_roles` 同形。
        let user_role_repo = self.user_role_repo.clone();
        self.db()
            .transaction::<_, (), sea_orm::DbErr>(|txn| {
                async move {
                    let before_ids = user_role_repo
                        .find_role_ids_by_user_id_conn(txn, dto.user_id)
                        .await?;
                    user_role_repo
                        .delete_by_user_and_role_conn(txn, dto.user_id, dto.role_id)
                        .await?;
                    let after_ids = user_role_repo
                        .find_role_ids_by_user_id_conn(txn, dto.user_id)
                        .await?;
                    let before_snapshot = crate::common::audit_snapshot::snapshot_with_list(
                        &serde_json::json!({ "userId": dto.user_id, "roleId": dto.role_id }),
                        "_roleIds",
                        &before_ids,
                        "cancel_auth_user_before",
                    );
                    let after_snapshot = crate::common::audit_snapshot::snapshot_with_list(
                        &serde_json::json!({ "userId": dto.user_id, "roleId": dto.role_id }),
                        "_roleIds",
                        &after_ids,
                        "cancel_auth_user_after",
                    );
                    crate::service::sys_audit_change_service::record_change(
                        txn,
                        "sys_user_role",
                        &dto.user_id.to_string(),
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
                    Ok(())
                }
                .boxed()
            })
            .await?;
        // 用户角色绑定变更，失效该用户的权限缓存
        self.invalidate_perm_cache(dto.user_id).await;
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

        // 横向越权：角色本身必须先属于操作者租户（否则租户可操作系统角色/他租角色）
        self.ensure_role_in_operator_tenant(operator_tid, dto.role_id)
            .await?;

        // b340：批量取消授权写 sys_user_role，与批量授予/角色删除共用同一把 RBAC 关联闸。
        // 抢闸早于下面的用户归属/档位校验读（b337/b338 同形）。
        let _rbac_guard = crate::common::write_guard::acquire_rbac_bind(&self.store).await?;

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

        // b473：批量取消授权同样是「谁能访问什么」的变更，且必须与留痕**同事务**。
        // 逐用户留痕（每个用户的角色集合 diff 各自可追），与单条 `cancel_auth_user` 同形。
        let user_role_repo = self.user_role_repo.clone();
        let role_id = dto.role_id;
        let audit_user_ids = user_ids.clone();
        self.db()
            .transaction::<_, (), sea_orm::DbErr>(|txn| {
                let audit_user_ids = audit_user_ids.clone();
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
                    user_role_repo
                        .delete_by_role_and_users_conn(txn, role_id, &audit_user_ids)
                        .await?;
                    for uid in &audit_user_ids {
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
                    Ok(())
                }
                .boxed()
            })
            .await?;
        // 批量用户角色绑定变更，全量失效权限缓存
        self.invalidate_all_perm_cache().await;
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

        // 横向越权：不得把平台角色/他租角色授予本租用户。
        // 目标用户同租只证明"人"没跨租，不证明"角色"没跨租；缺它就是
        // "把平台角色挂给租户用户"的提权通道。
        let role_tid = self
            .ensure_role_in_operator_tenant(operator_tid, dto.role_id)
            .await?;

        // b340：批量授予写 sys_user_role，与「用户角色绑定」单条入口及「角色删除」
        // 共用同一把 RBAC 关联闸。抢闸早于下面所有用户归属/档位校验读——并发删除角色时
        // 这些读到的父行可能已失效，闸必须在读之前落下（b337/b338 同形）。
        let _rbac_guard = crate::common::write_guard::acquire_rbac_bind(&self.store).await?;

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
        // b473：批量授予 = 「谁能访问什么」变了，且必须与留痕**同事务**。
        // 逐用户留痕（每个用户的角色集合 diff），与 `assign_user_roles` 同形。
        let user_role_repo = self.user_role_repo.clone();
        let role_id = dto.role_id;
        let operator_uid = operator_user_id;
        let insert_user_ids = to_insert.clone();
        self.db()
            .transaction::<_, (), sea_orm::DbErr>(|txn| {
                let models = models.clone();
                let insert_user_ids = insert_user_ids.clone();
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
                    user_role_repo
                        .insert_many_idempotent_conn(txn, models)
                        .await?;
                    for uid in &insert_user_ids {
                        let before_ids = before_map.get(uid).cloned().unwrap_or_default();
                        let after_ids = user_role_repo
                            .find_role_ids_by_user_id_conn(txn, *uid)
                            .await?;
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
                    Ok(())
                }
                .boxed()
            })
            .await?;
        // 批量用户角色绑定变更，全量失效权限缓存
        self.invalidate_all_perm_cache().await;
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

    // ==================== 内部辅助方法 ====================

    /// 查询角色已绑定的菜单 ID 列表
    async fn get_menu_ids_by_role_id(&self, role_id: i64) -> Result<Vec<i64>, ServiceError> {
        let role_menus = self.role_menu_repo.find_by_role_id(role_id).await?;
        let menu_ids: Vec<i64> = role_menus.into_iter().map(|rm| rm.menu_id).collect();
        Ok(menu_ids)
    }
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
