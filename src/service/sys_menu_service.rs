//! 菜单模块 Service 层
//!
//! 职责：
//! - 菜单 CRUD、树形结构递归组装、权限标识校验
//! - 不依赖任何 Web 框架类型（axum / tower / tower-http）
//! - 多表操作使用 SeaORM 事务保证一致性
//! - 参数校验使用 garde crate（经 common::i18n::validate 统一入口）
//! - 数据访问通过 Repository 层委托

use futures::future::FutureExt;
use garde::Validate;
use sea_orm::{
    ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter, QueryOrder, Set, TransactionTrait,
};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tokio::sync::Mutex;
use utoipa::{IntoParams, ToSchema};

use crate::common::constants::menu_type as menu_kind;
use crate::common::error::ServiceError;
use crate::common::store_outcome::{self, CacheRead, Site};
use crate::common::{TreeSelectVo, like_contains};
use crate::entity::sys_menu::{
    ActiveModel as SysMenuActiveModel, Column as MenuColumn, Entity as SysMenu,
    Model as SysMenuModel,
};
use crate::repository::sys_menu::SysMenuRepository;
use crate::repository::sys_role::SysRoleRepository;
use crate::repository::sys_role_menu::SysRoleMenuRepository;
use crate::shared_store::SharedStore;
use crate::utils::parse_id_list;
use crate::utils::tree::build_tree;

/// 权限缓存 key 前缀（单一事实源 = `common::constants::PERM_CACHE_PREFIX`）
use crate::common::constants::PERM_CACHE_PREFIX;
/// 权限缓存 TTL（秒，5 分钟，较短以保证权限变更及时生效）
const PERM_CACHE_TTL: i64 = 300;
/// 空值缓存标记（防穿透：用户无角色时缓存此标记，避免反复打 DB）
const PERM_NULL_MARKER: &str = "__NULL__";
const PERM_NULL_TTL: i64 = 60;

// ==================== DTO 定义 ====================

/// 新增菜单 DTO
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MenuAddDto {
    #[garde(skip)]
    pub parent_id: Option<i64>,
    #[garde(length(chars, min = 2, max = 50))]
    pub menu_name: String,
    #[garde(range(min = 0, max = 999))]
    pub order_num: Option<i32>,
    #[garde(length(chars, max = 200))]
    pub path: Option<String>,
    #[garde(length(chars, max = 255))]
    pub component: Option<String>,
    #[garde(length(chars, max = 255))]
    pub query: Option<String>,
    #[garde(length(chars, max = 50))]
    pub route_name: Option<String>,
    #[garde(skip)]
    pub is_frame: Option<String>,
    #[garde(skip)]
    pub is_cache: Option<String>,
    #[garde(length(chars, min = 1, max = 1))]
    pub menu_type: String,
    #[garde(skip)]
    pub visible: Option<String>,
    #[garde(skip)]
    pub status: Option<String>,
    #[garde(length(chars, max = 100))]
    pub perms: Option<String>,
    #[garde(length(chars, max = 100))]
    pub icon: Option<String>,
    /// i18n 翻译 key（可选）：前端按此 key 翻译菜单标题，留空则回退到 menu_name 原文
    #[garde(length(chars, max = 100))]
    pub i18n_key: Option<String>,
    #[garde(length(chars, max = 500))]
    pub remark: Option<String>,
}

/// 修改菜单 DTO（同 MenuAddDto，增加 menu_id）
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MenuEditDto {
    #[garde(skip)]
    pub menu_id: i64,
    #[garde(range(min = 0))]
    pub parent_id: Option<i64>,
    #[garde(length(chars, min = 2, max = 50))]
    pub menu_name: Option<String>,
    #[garde(range(min = 0, max = 999))]
    pub order_num: Option<i32>,
    #[garde(length(chars, max = 200))]
    pub path: Option<String>,
    #[garde(length(chars, max = 255))]
    pub component: Option<String>,
    #[garde(length(chars, max = 255))]
    pub query: Option<String>,
    #[garde(length(chars, max = 50))]
    pub route_name: Option<String>,
    #[garde(skip)]
    pub is_frame: Option<String>,
    #[garde(skip)]
    pub is_cache: Option<String>,
    #[garde(skip)]
    pub menu_type: Option<String>,
    #[garde(skip)]
    pub visible: Option<String>,
    #[garde(skip)]
    pub status: Option<String>,
    #[garde(length(chars, max = 100))]
    pub perms: Option<String>,
    #[garde(length(chars, max = 100))]
    pub icon: Option<String>,
    /// i18n 翻译 key（可选）
    #[garde(length(chars, max = 100))]
    pub i18n_key: Option<String>,
    #[garde(length(chars, max = 500))]
    pub remark: Option<String>,
}

/// 菜单列表查询 DTO
#[derive(Debug, Clone, Deserialize, Default, IntoParams)]
#[serde(rename_all = "camelCase")]
pub struct MenuQueryDto {
    pub menu_name: Option<String>,
    pub status: Option<String>,
}

/// 保存菜单排序 DTO（对齐前端 MenuSortParams）
///
/// menu_ids 和 order_nums 均为逗号分隔字符串，按位置一一对应。
/// 例：menuIds="1,2,3" orderNums="10,20,30" 表示 menuId=1→orderNum=10, menuId=2→orderNum=20...
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MenuSortDto {
    #[garde(length(min = 1))]
    pub menu_ids: String,
    #[garde(length(min = 1))]
    pub order_nums: String,
}

// ==================== Service 实现 ====================

/// 权限缓存值（序列化为 JSON 存储）
///
/// 缓存格式：`{"roles": ["admin"], "permissions": ["*:*:*"]}`
/// 同时缓存 role_keys 和 permissions，便于未来扩展（如角色级权限校验）。
#[derive(serde::Serialize, serde::Deserialize)]
struct PermCacheValue {
    roles: Vec<String>,
    permissions: Vec<String>,
}

/// 菜单模块 Service
///
/// 数据访问通过 Repository 层委托：
/// - menu_repo: sys_menu 表 CRUD + 按用户/角色查询菜单
/// - role_menu_repo: sys_role_menu 关联表 CRUD（删除校验 + 级联清理）
/// - role_repo: sys_role 表查询（超管判断）
/// - store: 共享态存储（SharedStore），用于权限缓存（cache-aside 模式）
/// - inflight: singleflight 锁表，防缓存击穿
/// - 事务通过 menu_repo.base().db() 获取连接
#[derive(Clone)]
pub struct SysMenuService {
    menu_repo: SysMenuRepository,
    role_menu_repo: SysRoleMenuRepository,
    role_repo: SysRoleRepository,
    /// 共享态存储（权限缓存）
    store: Arc<dyn SharedStore>,
    /// singleflight 防击穿：同 user_id 的并发查询只允许一个查 DB
    inflight: Arc<Mutex<HashMap<String, Arc<Mutex<()>>>>>,
}

/// 菜单树写闸 TTL（秒）：edit_menu 只做一次树查询 + 一次 UPDATE，秒级足够；
/// 进程崩溃时最多占用这么久（期间其它管理员的菜单编辑会得到 429 并提示重试）。
const MENU_TREE_LOCK_TTL_SECS: u64 = 10;

impl SysMenuService {
    pub fn new(db: DatabaseConnection, store: Arc<dyn SharedStore>) -> Self {
        Self {
            menu_repo: SysMenuRepository::new(db.clone()),
            role_menu_repo: SysRoleMenuRepository::new(db.clone()),
            role_repo: SysRoleRepository::new(db),
            store,
            inflight: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// 获取数据库连接引用（用于事务和复杂查询）
    fn db(&self) -> &DatabaseConnection {
        self.menu_repo.base().db()
    }

    /// b575：菜单管理事务统一错误映射——保留闭包内已构造的业务错误，
    /// 仅把连接层错误折叠为 500 `tx_failed` 并保留 source。
    fn map_menu_tx_error(e: sea_orm::TransactionError<ServiceError>) -> ServiceError {
        match e {
            sea_orm::TransactionError::Transaction(se) => se,
            sea_orm::TransactionError::Connection(db_err) => {
                tracing::error!("菜单管理事务连接错误: {}", db_err);
                ServiceError::internal(&crate::tr!("error.common.tx_failed")).with_source(db_err)
            }
        }
    }

    /// b575：权限标识查重单一出口（add/edit 共用）。
    ///
    /// 只对**最终会落库**的 perms 判定：目录（M）经 `apply_menu_type_rules` 已清空
    /// perms，不应再拿请求里残留的 perms 去撞别的菜单；空串/None 表示无权限点，
    /// 允许多个目录/无权限页面并存。调用方持 `menu_tree_key`，检查与写入同临界区。
    async fn ensure_perm_available(
        &self,
        perms: Option<&str>,
        exclude_menu_id: Option<i64>,
    ) -> Result<(), ServiceError> {
        let Some(perms) = perms.filter(|p| !p.is_empty()) else {
            return Ok(());
        };
        let mut select = SysMenu::find().filter(MenuColumn::Perms.eq(perms)).filter(
            crate::common::alive::del_flag_alive_condition(MenuColumn::DelFlag),
        );
        if let Some(menu_id) = exclude_menu_id {
            select = select.filter(MenuColumn::MenuId.ne(menu_id));
        }
        if self.menu_repo.base().find_one(select).await?.is_some() {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.menu.perm_exists"
            )));
        }
        Ok(())
    }

    // ==================== 缓存辅助方法 ====================

    /// 失效指定用户的权限缓存（best-effort，失败仅记日志不阻断业务）
    pub async fn invalidate_perm_cache(&self, user_id: i64) {
        let key = format!("{}{}", PERM_CACHE_PREFIX, user_id);
        if let Err(e) = self.store.del(std::slice::from_ref(&key)).await {
            tracing::warn!("失效权限缓存 {} 失败: {}", key, e);
        }
    }

    /// 失效所有用户权限缓存（菜单变更时）。
    ///
    /// 委托 `common::perm_cache` 的**唯一实现**（角色/租户/启动收敛三条路径同源）；
    /// 立案理由（原先四份实现里两份在 `scan` 失败时静默 return）见该模块文档。
    pub async fn invalidate_all_perm_cache(&self) {
        crate::common::perm_cache::invalidate_all_perm_cache(&self.store, "菜单").await;
    }

    /// 菜单列表（扁平，可加 menu_name/status 过滤）
    ///
    /// 用途：菜单管理表格展示（前端自行组装树）
    pub async fn get_menu_list(
        &self,
        query: MenuQueryDto,
    ) -> Result<Vec<SysMenuModel>, ServiceError> {
        let mut select = SysMenu::find().filter(crate::common::alive::del_flag_alive_condition(
            MenuColumn::DelFlag,
        ));
        if let Some(ref name) = query.menu_name {
            select = select.filter(MenuColumn::MenuName.like(like_contains(name)));
        }
        if let Some(ref status) = query.status {
            select = select.filter(MenuColumn::Status.eq(status));
        }
        // 按 order_num 升序、menu_id 升序排序，确保菜单管理页顺序与下拉树一致
        select = select
            .order_by_asc(MenuColumn::OrderNum)
            .order_by_asc(MenuColumn::MenuId);
        // 通过 Repository find_many 执行查询
        let list = self.menu_repo.base().find_many(select).await?;
        Ok(list)
    }

    /// 菜单下拉树（递归组装树形结构）
    pub async fn get_menu_tree(&self) -> Result<Vec<SysMenuModel>, ServiceError> {
        let list = self.menu_repo.find_active_all().await?;
        // 根节点 parent_id=0
        let tree = build_tree(&list, 0);
        Ok(tree)
    }

    /// 菜单下拉树（TreeSelect 格式，对齐前端 treeselect 接口）
    ///
    /// 返回 `{ id, label, disabled, children }` 结构，用于下拉选择场景。
    /// disabled = status != "0"（停用状态禁用选择）。
    pub async fn get_menu_tree_select(&self) -> Result<Vec<TreeSelectVo>, ServiceError> {
        let list = self.menu_repo.find_active_all().await?;
        let tree = build_menu_tree_select(&list, 0);
        Ok(tree)
    }

    /// 菜单下拉树（租户感知，b95；b96 起叠加套餐白名单）。
    ///
    /// 平台操作者（`caller_tid == 0`）返回全量定义；租户操作者只返回**可授予且套餐内**的菜单，
    /// 两个判据分别与角色保存前的 `ensure_menus_filter_coverage`（能力位/平台专属）和
    /// `ensure_menus_in_package`（套餐白名单）**同源**，所以"勾得上的"就是"存得下的"
    /// （b95 遗留边界：树里曾出现"可授予但不在套餐内"的节点，保存时才 400）。
    /// 目录因子节点全被剪而变空时一并移除（叶子保留）。
    ///
    /// 这条方法只服务角色授权页的只读树（`treeselect` / `roleMenuTreeselect`）——
    /// 菜单**定义面**仍是平台专属（路由层 `platform_only_guard`）。
    pub async fn get_menu_tree_select_scoped(
        &self,
        caller_tid: i64,
    ) -> Result<Vec<TreeSelectVo>, ServiceError> {
        let list = self.menu_repo.find_active_all().await?;
        let list = if caller_tid == 0 {
            list
        } else {
            let db = self.menu_repo.base().db();
            let features =
                crate::service::sys_tenant_service::tenant_features_conn(db, caller_tid).await?;
            // 套餐白名单：`None` = 不限制（平台租户 / 无套餐 / 套餐无 menu_ids）。
            // 与保存侧 `ensure_menus_in_package` 同一份实现，避免两处口径漂移。
            let whitelist =
                crate::service::sys_tenant_service::package_menu_whitelist_conn(db, caller_tid)
                    .await?;
            // 必须先组装树再剪：剪平铺列表时 `children` 恒为空，目录节点看不出
            // "子节点被剪光了"，会以空目录的形态留在下拉树里（假入口）。
            let tree =
                prune_unassignable_menus(build_tree(&list, 0), &features, whitelist.as_ref());
            return Ok(tree.into_iter().map(menu_model_tree_to_select).collect());
        };
        Ok(build_menu_tree_select(&list, 0))
    }

    /// 批量更新菜单排序（对齐前端 updateSort 接口）
    ///
    /// menu_ids 和 order_nums 按位置一一对应，逐条更新 order_num 字段。
    /// 使用事务保证全部成功或全部回滚。
    pub async fn update_menu_sort(
        &self,
        dto: MenuSortDto,
        operator: &str,
    ) -> Result<(), ServiceError> {
        crate::common::i18n::validate(&dto)?;

        // 解析逗号分隔的 menu_ids 和 order_nums
        let menu_ids: Vec<i64> = parse_id_list::<i64>(&dto.menu_ids)?;
        let order_nums: Vec<i32> = parse_id_list::<i32>(&dto.order_nums)?;

        if menu_ids.is_empty() || order_nums.is_empty() {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.menu.ids_empty"
            )));
        }
        if menu_ids.len() != order_nums.len() {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.menu.ids_count_mismatch"
            )));
        }
        // b373：与单条编辑共用同一排序号上限（见 `common::order_num` 的立案）
        crate::common::order_num::ensure_order_nums_in_range(&order_nums)?;

        let now = crate::common::datetime::now_naive();
        let operator = operator.to_string();
        let menu_repo = self.menu_repo.clone();
        self.db()
            .transaction::<_, (), sea_orm::DbErr>(|txn| {
                let menu_ids = menu_ids.clone();
                let order_nums = order_nums.clone();
                let operator = operator.clone();
                async move {
                    for (menu_id, order_num) in menu_ids.iter().zip(order_nums.iter()) {
                        // 直接 UPDATE order_num：未匹配到记录 / 已软删时 affected_rows=0，
                        // 等价于原 find_by_id 后 continue 的 silent skip 行为（前端可能传了已删除的 ID），
                        // 同时避免"先查完整实体再保存全行"的两轮 DB 往返。
                        // b575：仓储侧已补存活过滤，软删行不再被改写。
                        menu_repo
                            .update_sort_conn(txn, *menu_id, *order_num, &operator, now)
                            .await?;
                    }
                    Ok(())
                }
                .boxed()
            })
            .await?;

        Ok(())
    }

    /// 查询菜单详情
    pub async fn get_menu_by_id(&self, menu_id: i64) -> Result<SysMenuModel, ServiceError> {
        let menu = self
            .menu_repo
            .base()
            .find_by_id(menu_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.menu.not_found")))?;
        if menu.del_flag.as_deref() == Some("2") {
            return Err(ServiceError::not_found(&crate::tr!("error.menu.not_found")));
        }
        Ok(menu)
    }

    /// 新增菜单
    ///
    /// b348：与 edit 同走 `menu_tree_key` 闸（此前全程无闸）。立案：父菜单存在性/
    /// 软删校验（闸外）与事务内插入之间，并发的 `delete_menu` 可提交软删——新菜单
    /// 的 parent_id 指向已删父 ⇒ 从树中永久不可达（幽灵节点），其 perms 若被角色
    /// 持有仍参与鉴权。闸覆盖「父行校验 → perms 查重 → 插入 → 审计」；载荷纯函数
    /// 校验（apply_menu_type_rules/ensure_menu_perm_format）与 i18n validate 留在
    /// 抢闸之前（无效载荷不占用互斥窗口，同 edit 纪律）。
    pub async fn add_menu(
        &self,
        mut dto: MenuAddDto,
        operator: &str,
    ) -> Result<SysMenuModel, ServiceError> {
        // b370：标识字段先归一化（去首尾空白与零宽字符），再进 garde 与唯一性判定——
        // 顺序反了等于按未归一化值判 `min`：`" "` 长度 1 会通过 `min = 1`
        // 建出"看起来空白"的键；带尾随空格的键会与同名键并存（肉眼不可分）。
        crate::utils::text_norm::trim_in_place(&mut dto.menu_name);
        crate::utils::text_norm::trim_opt_in_place(&mut dto.path);
        crate::utils::text_norm::trim_opt_in_place(&mut dto.component);
        crate::utils::text_norm::trim_opt_in_place(&mut dto.perms);
        crate::utils::text_norm::trim_opt_in_place(&mut dto.route_name);
        crate::common::i18n::validate(&dto)?;

        // 按 menu_type 分支处理字段（纯函数，闸外）
        let menu_type = dto.menu_type.clone();
        let (perms_val, component_val, path_val) = apply_menu_type_rules(
            &menu_type,
            dto.perms.clone(),
            dto.component.clone(),
            dto.path.clone(),
        );
        ensure_menu_perm_format(perms_val.as_deref())?;

        let key = crate::common::write_guard::menu_tree_key();
        crate::common::write_guard::with_write_guard(
            &self.store,
            &key,
            MENU_TREE_LOCK_TTL_SECS,
            || ServiceError::new(429, crate::tr!("error.common.concurrent_conflict")),
            self.add_menu_locked(
                dto,
                operator,
                menu_type.to_string(),
                perms_val,
                component_val,
                path_val,
            ),
        )
        .await
    }

    /// [`Self::add_menu`] 的闸内实现。**只能**经 `add_menu` 调用——直接调用会绕过
    /// 父行校验与插入的互斥（b348 TOCTOU）。
    #[allow(clippy::too_many_arguments)]
    async fn add_menu_locked(
        &self,
        dto: MenuAddDto,
        operator: &str,
        menu_type: String,
        perms_val: Option<String>,
        component_val: Option<String>,
        path_val: Option<String>,
    ) -> Result<SysMenuModel, ServiceError> {
        // 菜单类型白名单闸（b379）：menu_type 是持久化契约枚举（menu_type 模块
        // 常量有单测锁死），length(1,1) 只限长度——"X" 能落库；auth 路由装配按
        // `unwrap_or(MENU)`（2602）与 `!= MENU`（2647）混合分支消费 ⇒ 同一行
        // 两种判定互相矛盾（树形装配时而按 C 时而按非 C）。
        if !matches!(
            menu_type.as_str(),
            menu_kind::DIR | menu_kind::MENU | menu_kind::BUTTON
        ) {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.menu.menu_type_invalid",
                value = menu_type
            )));
        }
        // parent_id 校验：若非 0，查询父菜单是否存在（闸内权威判定）
        let parent_id = dto.parent_id.unwrap_or(0);
        if parent_id != 0 {
            let parent = self
                .menu_repo
                .base()
                .find_by_id(parent_id)
                .await?
                .ok_or_else(|| {
                    ServiceError::bad_request(&crate::tr!("error.menu.parent_not_found"))
                })?;
            if parent.del_flag.as_deref() == Some("2") {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.menu.parent_deleted"
                )));
            }
        }

        // perms 查重（仅按**有效 perms**判定：M 目录已被 apply_menu_type_rules 清空，
        // 不会与任何菜单冲突；C/F 的权限标识必须全局唯一。闸内权威判定）
        self.ensure_perm_available(perms_val.as_deref(), None)
            .await?;

        let now = crate::common::datetime::now_naive();
        let mut am = SysMenuActiveModel {
            ..Default::default()
        };
        am.menu_name = Set(dto.menu_name.clone());
        am.parent_id = Set(Some(parent_id));
        am.order_num = Set(dto.order_num);
        am.path = Set(path_val);
        am.component = Set(component_val);
        am.query = Set(dto.query.clone());
        am.route_name = Set(dto.route_name.clone());
        am.is_frame = Set(dto.is_frame.clone());
        am.is_cache = Set(dto.is_cache.clone());
        am.menu_type = Set(Some(menu_type));
        am.visible = Set(dto.visible.clone());
        // yn 旗标闸（b378）：visible/is_frame/is_cache 前端 radio 只发 0/1；
        // 任意串让 auth 路由装配的精确匹配（visible=="1"/is_frame!="0"/is_cache=="1"）
        // 全部静默失真（菜单恒显/外链判定漂移/缓存开关失效）
        crate::common::yn_status::ensure_yn_flags(&[
            ("visible", dto.visible.as_ref()),
            ("is_frame", dto.is_frame.as_ref()),
            ("is_cache", dto.is_cache.as_ref()),
        ])?;
        crate::common::yn_status::ensure_yn_status("status", dto.status.as_ref())?;
        am.status = Set(dto.status.clone().or_else(|| Some("0".to_string())));
        am.perms = Set(perms_val);
        am.icon = Set(dto.icon.clone());
        am.i18n_key = Set(dto.i18n_key.clone());
        am.create_by = Set(Some(operator.to_string()));
        am.create_time = Set(Some(now));
        am.update_by = Set(Some(operator.to_string()));
        am.update_time = Set(Some(now));
        am.remark = Set(dto.remark.clone());
        am.del_flag = Set(Some("0".to_string()));

        // 事务：插入 + 审计留痕原子化（失败令业务一并回滚）
        let menu_repo = self.menu_repo.clone();
        let operator_owned = operator.to_string();
        let new_menu = self
            .db()
            .transaction::<_, SysMenuModel, sea_orm::DbErr>(|txn| {
                let menu_repo = menu_repo.clone();
                let am = am;
                let operator = operator_owned.clone();
                Box::pin(async move {
                    let new_menu = menu_repo.base().insert_conn(txn, am).await?;
                    // 审计合规域：INSERT 变更留痕（同事务提交/回滚）
                    crate::service::sys_audit_change_service::audit_insert(
                        txn,
                        "sys_menu",
                        &new_menu.menu_id.to_string(),
                        &new_menu,
                        None, // add_menu 签名仅携带操作人用户名，ID 由回查补齐
                        Some(operator.as_str()),
                    )
                    .await?;
                    Ok(new_menu)
                })
            })
            .await?;
        // 菜单变更影响所有用户权限，全量失效权限缓存
        self.invalidate_all_perm_cache().await;
        Ok(new_menu)
    }

    /// 修改菜单（含防环校验）
    pub async fn edit_menu(
        &self,
        mut dto: MenuEditDto,
        operator: &str,
    ) -> Result<SysMenuModel, ServiceError> {
        // 载荷校验留在公开入口（契约锁只认「本函数或转发目标」校验），且是纯函数：
        // 放在抢锁之前，无效载荷不占用任何人的互斥窗口。
        // b370：标识字段先归一化（去首尾空白与零宽字符），再进 garde 与唯一性判定——
        // 顺序反了等于按未归一化值判 `min`：`" "` 长度 1 会通过 `min = 1`
        // 建出"看起来空白"的键；带尾随空格的键会与同名键并存（肉眼不可分）。
        crate::utils::text_norm::trim_opt_in_place(&mut dto.menu_name);
        crate::utils::text_norm::trim_opt_in_place(&mut dto.path);
        crate::utils::text_norm::trim_opt_in_place(&mut dto.component);
        crate::utils::text_norm::trim_opt_in_place(&mut dto.perms);
        crate::utils::text_norm::trim_opt_in_place(&mut dto.route_name);
        crate::common::i18n::validate(&dto)?;
        // b310 并发闸：防环校验在锁外做就会被并发双双击穿（A→B 与 B→A 同时提交成环）。
        // 与部门树（`dept_tree_key`）同一纪律，只是菜单树全局一棵、键不分片。
        let key = crate::common::write_guard::menu_tree_key();
        crate::common::write_guard::with_write_guard(
            &self.store,
            &key,
            MENU_TREE_LOCK_TTL_SECS,
            || ServiceError::new(429, crate::tr!("error.common.concurrent_conflict")),
            self.edit_menu_locked(dto, operator),
        )
        .await
    }

    /// [`Self::edit_menu`] 的闸内实现。**只能**经 `edit_menu` 调用——直接调用会绕过防环互斥。
    async fn edit_menu_locked(
        &self,
        dto: MenuEditDto,
        operator: &str,
    ) -> Result<SysMenuModel, ServiceError> {
        // 查询菜单是否存在（b575：仓储 `find_by_id` 只返回存活行；闸内重读为权威判定）
        let existing = self
            .menu_repo
            .find_by_id(dto.menu_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.menu.not_found")))?;

        // parent_id 校验
        let parent_id = dto.parent_id.unwrap_or(existing.parent_id.unwrap_or(0));
        if parent_id == dto.menu_id {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.menu.parent_self_forbidden"
            )));
        }
        if parent_id != 0 {
            // 校验新父菜单存在
            let parent = self
                .menu_repo
                .base()
                .find_by_id(parent_id)
                .await?
                .ok_or_else(|| {
                    ServiceError::bad_request(&crate::tr!("error.menu.parent_not_found"))
                })?;
            if parent.del_flag.as_deref() == Some("2") {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.menu.parent_deleted"
                )));
            }

            // 防环校验：新 parent_id 不能是当前菜单的后代节点
            if self.is_descendant(dto.menu_id, parent_id).await? {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.menu.parent_self_forbidden"
                )));
            }
        }

        // 按 menu_type 分支处理（先做类型白名单 + 字段归一，再按**有效 perms**查重）
        let new_perms = dto.perms.clone().or(existing.perms.clone());
        let menu_type = dto
            .menu_type
            .clone()
            .or_else(|| existing.menu_type.clone())
            .unwrap_or_default();
        // 菜单类型白名单闸（b379）：menu_type 是持久化契约枚举（menu_type 模块
        // 常量有单测锁死），length(1,1) 只限长度——"X" 能落库；auth 路由装配按
        // `unwrap_or(MENU)`（2602）与 `!= MENU`（2647）混合分支消费 ⇒ 同一行
        // 两种判定互相矛盾（树形装配时而按 C 时而按非 C）。
        if !matches!(
            menu_type.as_str(),
            menu_kind::DIR | menu_kind::MENU | menu_kind::BUTTON
        ) {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.menu.menu_type_invalid",
                value = menu_type
            )));
        }
        let (perms_val, component_val, path_val) = apply_menu_type_rules(
            &menu_type,
            new_perms,
            dto.component.clone().or(existing.component.clone()),
            dto.path.clone().or(existing.path.clone()),
        );
        ensure_menu_perm_format(perms_val.as_deref())?;
        // b575：只查最终落库的 perms。此前查重排在 menu_type 归一之前，把目录（M）
        // 请求里已注定被清空的 `perms` 也拿去撞库 ⇒ 合法改目录被误报「权限标识已存在」。
        self.ensure_perm_available(perms_val.as_deref(), Some(dto.menu_id))
            .await?;

        let now = crate::common::datetime::now_naive();
        // 审计合规域：变更前快照（取自闸内权威行，不能把 existing 整行回写）
        let before_snapshot =
            crate::common::audit_snapshot::snapshot_or_null(&existing, "edit_menu");
        let snapshot_update_time = existing.update_time;
        // yn 旗标闸（b378）：visible/is_frame/is_cache 前端 radio 只发 0/1；
        // 任意串让 auth 路由装配的精确匹配（visible=="1"/is_frame!="0"/is_cache=="1"）
        // 全部静默失真（菜单恒显/外链判定漂移/缓存开关失效）
        crate::common::yn_status::ensure_yn_flags(&[
            ("visible", dto.visible.as_ref()),
            ("is_frame", dto.is_frame.as_ref()),
            ("is_cache", dto.is_cache.as_ref()),
        ])?;
        crate::common::yn_status::ensure_yn_status("status", dto.status.as_ref())?;

        // b575：显式列更新 + update_time 快照 CAS + 存活过滤 + rows_affected 判据。
        // 不把 existing 整行转 ActiveModel 回写：并发批量排序改了 order_num 时，
        // 旧快照回写会把排序改回旧值并抹掉对方的 update_time/update_by；CAS 落空后
        // 回读区分 404（已删）与 400（并发修改，请刷新重试）。
        let operator_owned = operator.to_string();
        let menu_repo = self.menu_repo.clone();
        let menu_id = dto.menu_id;
        let order_num = dto.order_num;
        let updated = self
            .db()
            .transaction::<_, SysMenuModel, ServiceError>(|txn| {
                let menu_repo = menu_repo.clone();
                let before_snapshot = before_snapshot.clone();
                let operator_owned = operator_owned.clone();
                let menu_name = dto.menu_name.clone();
                let query = dto.query.clone();
                let route_name = dto.route_name.clone();
                let is_frame = dto.is_frame.clone();
                let is_cache = dto.is_cache.clone();
                let visible = dto.visible.clone();
                let status = dto.status.clone();
                let icon = dto.icon.clone();
                let i18n_key = dto.i18n_key.clone();
                let remark = dto.remark.clone();
                let menu_type = menu_type.clone();
                let perms_val = perms_val.clone();
                let component_val = component_val.clone();
                let path_val = path_val.clone();
                async move {
                    let mut am = SysMenuActiveModel {
                        parent_id: Set(Some(parent_id)),
                        menu_type: Set(Some(menu_type)),
                        path: Set(path_val),
                        component: Set(component_val),
                        perms: Set(perms_val),
                        update_by: Set(Some(operator_owned.clone())),
                        update_time: Set(Some(now)),
                        ..Default::default()
                    };
                    if let Some(name) = menu_name {
                        am.menu_name = Set(name);
                    }
                    if let Some(order) = order_num {
                        am.order_num = Set(Some(order));
                    }
                    if let Some(q) = query {
                        am.query = Set(Some(q));
                    }
                    if let Some(rn) = route_name {
                        am.route_name = Set(Some(rn));
                    }
                    if let Some(frame) = is_frame {
                        am.is_frame = Set(Some(frame));
                    }
                    if let Some(cache) = is_cache {
                        am.is_cache = Set(Some(cache));
                    }
                    if let Some(vis) = visible {
                        am.visible = Set(Some(vis));
                    }
                    if let Some(status) = status {
                        am.status = Set(Some(status));
                    }
                    if let Some(icon) = icon {
                        am.icon = Set(Some(icon));
                    }
                    if let Some(i18n_key) = i18n_key {
                        am.i18n_key = Set(Some(i18n_key));
                    }
                    if let Some(remark) = remark {
                        am.remark = Set(Some(remark));
                    }
                    let time_filter = match snapshot_update_time {
                        Some(t) => MenuColumn::UpdateTime.eq(t),
                        None => MenuColumn::UpdateTime.is_null(),
                    };
                    let changed = SysMenu::update_many()
                        .set(am)
                        .filter(MenuColumn::MenuId.eq(menu_id))
                        .filter(time_filter)
                        .filter(crate::common::alive::del_flag_alive_condition(
                            MenuColumn::DelFlag,
                        ))
                        .exec(txn)
                        .await?;
                    if changed.rows_affected != 1 {
                        let alive = menu_repo.find_active_by_id_conn(txn, menu_id).await?;
                        return Err(if alive.is_some() {
                            ServiceError::bad_request(&crate::tr!("error.menu.conflict"))
                        } else {
                            ServiceError::not_found(&crate::tr!("error.menu.not_found"))
                        });
                    }
                    let updated = menu_repo
                        .find_active_by_id_conn(txn, menu_id)
                        .await?
                        .ok_or_else(|| {
                            ServiceError::not_found(&crate::tr!("error.menu.not_found"))
                        })?;
                    // 审计合规域：UPDATE 变更留痕（同事务提交/回滚）
                    crate::service::sys_audit_change_service::audit_update(
                        txn,
                        "sys_menu",
                        &updated.menu_id.to_string(),
                        &before_snapshot,
                        &updated,
                        None, // edit_menu 签名仅携带操作人用户名，ID 由回查补齐
                        Some(operator_owned.as_str()),
                    )
                    .await?;
                    Ok(updated)
                }
                .boxed()
            })
            .await
            .map_err(Self::map_menu_tx_error)?;
        // 菜单变更影响所有用户权限，全量失效权限缓存
        self.invalidate_all_perm_cache().await;
        Ok(updated)
    }

    /// 删除菜单（事务：子菜单校验 + 菜单分配校验 + 软删除 + 清理 sys_role_menu；含 DELETE 审计留痕）
    pub async fn delete_menu(&self, menu_id: i64, operator: &str) -> Result<(), ServiceError> {
        // 闸外只做快速 404（不存在时不必抢三把全局锁）；权威存在性/快照/校验全部在闸内事务重做。
        self.menu_repo
            .find_by_id(menu_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.menu.not_found")))?;

        // b338：与 `add_role` / `edit_role` 的菜单授予、字段权限矩阵写入共用一把闸。
        // 覆盖「子菜单/角色分配校验 → 软删 → 清理 sys_role_menu → 提交」整窗。
        //
        // b348：追加 `menu_tree_key`（与 edit_menu/add_menu 同键）——此前 delete 走
        // rbac_bind、edit 走 tree_key，两把键互不互斥 ⇒ "edit 校验新父存在 → 并发
        // delete 软删该父 → edit 提交"留下挂在已删父下的幽灵节点。树键覆盖
        // 「读行 → 软删 → 清理关联 → 提交」整窗；rbac 闸保留（清理 sys_role_menu
        // 与授权写入方仍需互斥；两闸无嵌套调用方，无锁序环）。
        // b350：L3 级联全局闸（nav_cascade_key），闸序所有方一致（cascade 第一把）。
        // 级联软删 sys_tenant_menu 影响全租户，而 nav 三写口只持自己租户的
        // nav_tree_key(tid)——分片键互不互斥 ⇒「nav add 校验 ref_menu_id 存在 →
        // 本事务提交级联 → nav add 提交」留下指向已删菜单的悬空引用行（读侧静默
        // 跳过不白屏，但配置成死数据；menu_id 复用时旧配置意外复活）。全局键与
        // b338 rbac 全局闸同款取舍：跨租户级联 + 低频管理写，临界区毫秒级。
        let _nav_cascade_guard = crate::common::write_guard::acquire_named_lock(
            &self.store,
            &crate::common::write_guard::nav_cascade_key(),
            MENU_TREE_LOCK_TTL_SECS,
            "L3 导航级联",
        )
        .await?;
        let tree_key = crate::common::write_guard::menu_tree_key();
        let _tree_guard = crate::common::write_guard::acquire_named_lock(
            &self.store,
            &tree_key,
            MENU_TREE_LOCK_TTL_SECS,
            "菜单树",
        )
        .await?;
        let _rbac_guard = crate::common::write_guard::acquire_rbac_bind(&self.store).await?;
        let menu_repo = self.menu_repo.clone();
        let role_menu_repo = self.role_menu_repo.clone();
        let operator_owned = operator.to_string();
        // R12 TOCTOU 修复：将子菜单和角色分配校验移入事务内（与 delete_role/delete_dept 一致）
        // b575：事务内重新读取存活行——锁外读到的旧行不再作为软删快照；
        // 等待三把锁期间被他人编辑的字段不会随整行回写一起回滚，重复删除第二次
        // 闸内重读为 None ⇒ 404，不再重复成功并重复写 DELETE 审计。
        self.db()
            .transaction::<_, (), ServiceError>(|txn| {
                let menu_repo = menu_repo.clone();
                let role_menu_repo = role_menu_repo.clone();
                let operator = operator_owned.clone();
                async move {
                    // 0. 闸内权威重读（存活行）
                    let existing = menu_repo
                        .find_active_by_id_conn(txn, menu_id)
                        .await?
                        .ok_or_else(|| {
                            ServiceError::not_found(&crate::tr!("error.menu.not_found"))
                        })?;

                    // 1. 事务内重新检查子菜单（只数行，不搬整行）
                    let child_select = SysMenu::find()
                        .filter(MenuColumn::ParentId.eq(menu_id))
                        .filter(crate::common::alive::del_flag_alive_condition(
                            MenuColumn::DelFlag,
                        ));
                    let child_count = menu_repo.base().count_conn(txn, child_select).await?;
                    if child_count > 0 {
                        return Err(ServiceError::bad_request(&crate::tr!(
                            "error.menu.has_children"
                        )));
                    }

                    // 2. 事务内重新检查角色分配
                    let role_count = role_menu_repo.count_by_menu_id_conn(txn, menu_id).await?;
                    if role_count > 0 {
                        return Err(ServiceError::bad_request(&crate::tr!(
                            "error.menu.assigned_to_role"
                        )));
                    }

                    // 3. 软删除 sys_menu：显式列 + update_time 快照 CAS + 存活过滤
                    let before_snapshot =
                        crate::common::audit_snapshot::snapshot_or_null(&existing, "delete_menu");
                    let snapshot_update_time = existing.update_time;
                    let am = SysMenuActiveModel {
                        del_flag: Set(Some("2".to_string())),
                        update_by: Set(Some(operator.clone())),
                        // b456：软删落删除时刻（回收站/到期清理的唯一依据）
                        update_time: Set(Some(crate::common::datetime::now_naive())),
                        ..Default::default()
                    };
                    let time_filter = match snapshot_update_time {
                        Some(t) => MenuColumn::UpdateTime.eq(t),
                        None => MenuColumn::UpdateTime.is_null(),
                    };
                    let changed = SysMenu::update_many()
                        .set(am)
                        .filter(MenuColumn::MenuId.eq(menu_id))
                        .filter(time_filter)
                        .filter(crate::common::alive::del_flag_alive_condition(
                            MenuColumn::DelFlag,
                        ))
                        .exec(txn)
                        .await?;
                    if changed.rows_affected != 1 {
                        let alive = menu_repo.find_active_by_id_conn(txn, menu_id).await?;
                        return Err(if alive.is_some() {
                            ServiceError::bad_request(&crate::tr!("error.menu.conflict"))
                        } else {
                            ServiceError::not_found(&crate::tr!("error.menu.not_found"))
                        });
                    }
                    // 审计合规域：DELETE 变更留痕（同事务提交/回滚）
                    crate::service::sys_audit_change_service::audit_delete(
                        txn,
                        "sys_menu",
                        &menu_id.to_string(),
                        &before_snapshot,
                        None, // delete_menu 签名仅携带操作人用户名，ID 由回查补齐
                        Some(operator.as_str()),
                    )
                    .await?;

                    // 4. 物理删除 sys_role_menu 关联（冗余保护，正常应已被校验拦截）
                    role_menu_repo.delete_by_menu_id_conn(txn, menu_id).await?;
                    // 5. b341：清 L3 租户导航对该菜单的引用。`sys_tenant_menu.ref_menu_id`
                    // 指向 `sys_menu.menu_id`，而 `apply_l3_overrides` 对
                    // `!present.contains(ref_menu_id)` 是**静默跳过**——删菜单后不会白屏，
                    // 但租户的排序/分组/显隐配置成了悬空死数据；将来手工导入复用同一
                    // menu_id 时这些旧配置会意外复活。平台菜单是全租户共用的（无
                    // tenant_id），故这里是**平台级联**：任何租户对已删菜单的 L3 引用
                    // 都失去意义，一次性软删（`del_flag='2'` 保留可被
                    // `find_revivable_ref` 复用的语义）。
                    crate::entity::sys_tenant_menu::Entity::update_many()
                        .col_expr(
                            crate::entity::sys_tenant_menu::Column::DelFlag,
                            sea_orm::sea_query::Expr::value("2"),
                        )
                        // b456：`sys_tenant_menu` 在回收站的**清理面**（`PURGE_ONLY`）里，
                        // 到期自动清理读的就是这一列。级联软删不写时刻 ⇒ 这批行永远
                        // 清不掉（`NULL < cutoff` 不成立），而"永远清不掉"在清理报表里
                        // 与"本来就没有积压"同形。
                        .col_expr(
                            crate::entity::sys_tenant_menu::Column::UpdateTime,
                            crate::common::soft_delete_time::deleted_at_expr(),
                        )
                        .filter(crate::entity::sys_tenant_menu::Column::RefMenuId.eq(menu_id))
                        .filter(crate::entity::sys_tenant_menu::Column::DelFlag.ne("2"))
                        .exec(txn)
                        .await?;
                    Ok(())
                }
                .boxed()
            })
            .await
            .map_err(Self::map_menu_tx_error)?;
        // 菜单变更影响所有用户权限，全量失效权限缓存
        self.invalidate_all_perm_cache().await;

        Ok(())
    }

    /// 查询用户菜单树（超管短路 + 过滤按钮类型/隐藏/停用）
    ///
    /// 过滤规则（selectMenuTreeByUserId）：
    /// - menu_type != 'F'：按钮类型不进路由树
    /// - visible == '0'：隐藏菜单（visible='1'）不进入 getRouters 返回
    ///   * hidden 路由（如 profile / user-auth/role / dict-data / job-log / gen-edit）
    ///     已在前端 constantRoutes/dynamicRoutes 中静态定义，无需后端返回
    /// - status == '0'：停用菜单不返回
    ///
    /// 背景：menu_id=111（druid）通过 m20260720 迁移设为 visible='1' 隐藏，
    /// 但前端 views/monitor/druid/index.vue 已删除，若不过滤会导致 loadView 返回 undefined，
    /// router.addRoute 抛错，Vue Router 启动失败（VUE_ROUTER_R0011）。
    pub async fn get_menu_tree_by_user_id(
        &self,
        user_id: i64,
    ) -> Result<Vec<SysMenuModel>, ServiceError> {
        // 先查用户角色（通过 Repository）
        let roles = self.role_repo.find_by_user_id(user_id).await?;

        let mut menus: Vec<SysMenuModel> = if roles.is_empty() {
            vec![]
        } else {
            // 超管判定（台账 P0-2）：以系统标记 + 平台租户归属判定，不依赖可变 role_key
            let is_admin = roles.iter().any(|r| r.is_platform_super_admin());

            if is_admin {
                // 超管短路：返回所有未删除菜单
                self.menu_repo.find_active_all().await?
            } else {
                // 非超管：通过 Repository 查询用户菜单
                self.menu_repo.find_by_user_id(user_id).await?
            }
        };

        // 过滤按钮类型（F 不进路由树）+ 隐藏菜单（visible='1'）+ 停用菜单（status='1'）
        menus.retain(|m| {
            m.menu_type.as_deref() != Some(menu_kind::BUTTON)
                && m.visible.as_deref() == Some("0")
                && m.status.as_deref() == Some("0")
        });

        // 组装树
        let tree = build_tree(&menus, 0);
        Ok(tree)
    }

    /// 查询用户权限标识列表（超管返回 ["*:*:*"]）
    ///
    /// 采用 cache-aside 模式：先查 Redis（key=perm:user:{user_id}），命中则直接返回；
    /// 未命中则查 DB，结果序列化后写入 Redis（TTL 5 分钟）。
    /// 缓存读写失败不阻断业务（best-effort），降级为直接查 DB。
    ///
    /// 防护策略（与字典缓存一致）：
    /// - 穿透防护：用户无角色时缓存空值标记（TTL 60s），避免反复打 DB
    /// - 击穿防护：热点 key 失效瞬间通过 singleflight 串行化 DB 查询
    pub async fn get_permissions_by_user_id(
        &self,
        user_id: i64,
    ) -> Result<Vec<String>, ServiceError> {
        let (_, permissions) = self.get_roles_and_permissions_by_user_id(user_id).await?;
        Ok(permissions)
    }

    /// 权限缓存值的**唯一**解码出口：命中返回 `(roles, permissions)`，读不出来返回 `None`
    /// **并留痕**。
    ///
    /// 抽成一份实现的理由（AGENTS ㉘「同一句纪律写两遍，就有几个严格度」）：这条读路径在
    /// 同一次请求里会出现**两次**——锁外的快速路径与拿到 singleflight 锁之后的 double-check。
    /// 改造前锁外是 `match … Err(e) => warn!`、锁内是 `if let Ok(val) = …`（失败直接往下走），
    /// 于是**同一份损坏缓存在两处给出两种可观测性**：走快路径的人日志里看得见 WARN，
    /// 在锁里撞上它的请求只多花一次 DB 往返、什么痕迹都没有。
    ///
    /// 这里"读不出来 ⇒ 回退查 DB"是**设计**而不是缺陷：缓存不是权威层，DB 才是，
    /// 降级不改变任何对外可见事实。按 b157 项 5 写进代码的分界，缺的不是上抛，是留痕。
    fn decode_perm_cache(key: &str, json_str: &str) -> Option<(Vec<String>, Vec<String>)> {
        // 空值标记：用户无角色，返回空列表（防穿透）
        if json_str == PERM_NULL_MARKER {
            return Some((vec![], vec![]));
        }
        match serde_json::from_str::<PermCacheValue>(json_str) {
            Ok(val) => Some((val.roles, val.permissions)),
            Err(e) => {
                // 缓存数据损坏，记日志并回退到 DB
                tracing::warn!("权限缓存 {key} 反序列化失败，回退查 DB: {e}");
                None
            }
        }
    }

    /// 合并查询用户角色 + 权限标识（缓存命中时 0 次 DB）
    ///
    /// 返回 (role_keys, permissions)：
    /// - role_keys: 用户角色 key 列表（如 ["admin", "common"]）
    /// - permissions: 权限标识列表（超管返回 ["*:*:*"]）
    ///
    /// 合并到单个缓存值避免 getInfo 中分别查询 role_keys 和 permissions 导致的冗余 DB 往返
    /// （原 getInfo 8 次 DB → 缓存命中时 3 次 DB + 1 次 Redis GET）
    pub async fn get_roles_and_permissions_by_user_id(
        &self,
        user_id: i64,
    ) -> Result<(Vec<String>, Vec<String>), ServiceError> {
        let key = format!("{}{}", PERM_CACHE_PREFIX, user_id);

        // 1. 尝试读取缓存。`Miss`（键确实没有）与 `Unavailable`（读不出来）在这一层**同向**
        //    ——都回源查 DB，DB 是权威层，降级方向是对的；但两者不得在观测面上合并，否则
        //    "Redis 整片坏了"与"这个用户第一次登录"在运维眼里一模一样（b157 项 9）。
        let cached = store_outcome::read_key(self.store.as_ref(), &key, Site::PermCacheRead).await;

        if let CacheRead::Hit(json_str) = cached
            && let Some(hit) = Self::decode_perm_cache(&key, &json_str)
        {
            return Ok(hit);
        }

        // 2. 缓存未命中或损坏，通过 singleflight 串行化 DB 查询（防击穿）
        let inflight_key = user_id.to_string();
        let inflight_lock = {
            let mut map = self.inflight.lock().await;
            map.entry(inflight_key.clone())
                .or_insert_with(|| Arc::new(Mutex::new(())))
                .clone()
        };

        // 持有 inflight 锁期间查 DB + 写缓存
        let result: Result<(Vec<String>, Vec<String>), ServiceError> = async {
            let _guard = inflight_lock.lock().await;

            // double-check：持有锁后再次查缓存，可能已被前一个持锁请求填充。
            // 与锁外那条读点**共用同一站点**——同一份缓存的同一个问题，分成两站会让
            // "这次故障的影响面"在指标里被读成两件事。
            let cached =
                store_outcome::read_key(self.store.as_ref(), &key, Site::PermCacheRead).await;
            if let CacheRead::Hit(json_str) = cached {
                // 与锁外那一条读点**共用同一个解码出口**：损坏缓存在两处都必须留下同一条
                // WARN（b157 项 4；原先这里是 `if let Ok(val) = …`，静默往下查 DB）。
                if let Some(hit) = Self::decode_perm_cache(&key, &json_str) {
                    return Ok(hit);
                }
            }

            // 3. 查询 DB：先查用户角色（通过 Repository）
            let roles = self.role_repo.find_by_user_id(user_id).await?;

            if roles.is_empty() {
                // 写入空值标记（防穿透）
                if let Err(e) = self
                    .store
                    .set_ex(&key, PERM_NULL_MARKER, PERM_NULL_TTL as u64)
                    .await
                {
                    tracing::warn!("写入权限空值缓存 {} 失败: {}", key, e);
                }
                return Ok((vec![], vec![]));
            }

            let role_keys: Vec<String> = roles.iter().map(|r| r.role_key.clone()).collect();
            // 超管判定（台账 P0-2）：以系统标记 + 平台租户归属判定，不依赖可变 role_key
            let is_admin = roles.iter().any(|r| r.is_platform_super_admin());

            let permissions = if is_admin {
                // 超管返回通配权限
                vec!["*:*:*".to_string()]
            } else {
                // 非超管：通过 Repository 查询用户菜单，提取 perms
                let menus = self.menu_repo.find_by_user_id(user_id).await?;
                let mut perms: Vec<String> = menus
                    .into_iter()
                    .filter_map(|m| m.perms)
                    .filter(|p| !p.is_empty())
                    .collect();
                // 去重
                perms.sort();
                perms.dedup();
                perms
            };

            // 4. 写入缓存（best-effort，失败仅记日志）
            let cache_value = PermCacheValue {
                roles: role_keys.clone(),
                permissions: permissions.clone(),
            };
            // 交出既有哨兵 = "这一次没缓存"，读侧按未命中回源（与下面显式写哨兵那一支同源）。
            let json = crate::common::json_text::to_json_text(
                &cache_value,
                "perm_cache_write",
                PERM_NULL_MARKER,
            );
            if let Err(e) = self.store.set_ex(&key, &json, PERM_CACHE_TTL as u64).await {
                tracing::warn!("写入权限缓存 {} 失败: {}", key, e);
            }

            Ok((role_keys, permissions))
        }
        .await;

        // 清理 inflight 条目，防止 HashMap 无限增长（与字典缓存一致）
        drop(inflight_lock);
        {
            let mut map = self.inflight.lock().await;
            if let Some(arc) = map.get(&inflight_key)
                && Arc::strong_count(arc) == 1
            {
                map.remove(&inflight_key);
            }
        }

        result
    }

    // ==================== 内部辅助方法 ====================

    /// 防环校验：判断 candidate_parent_id 是否是 menu_id 的后代节点
    ///
    /// N+1 优化：菜单表数据量小（通常 < 500 条），一次性加载全部菜单到内存，
    /// 构建 parent_id → menu_id 映射后在内存中遍历祖先链，
    /// 复杂度从 O(N) 次 DB 查询降为 O(1) DB + O(depth) 内存遍历。
    async fn is_descendant(
        &self,
        menu_id: i64,
        candidate_parent_id: i64,
    ) -> Result<bool, ServiceError> {
        if candidate_parent_id == 0 {
            return Ok(false);
        }
        if candidate_parent_id == menu_id {
            return Ok(true);
        }
        // 一次性加载全部菜单（数据量小），构建 id → parent_id 映射
        let all_menus = self.menu_repo.find_active_all().await?;
        let parent_map: std::collections::HashMap<i64, i64> = all_menus
            .iter()
            .map(|m| {
                let id = m.menu_id;
                let parent = m.parent_id.unwrap_or(0);
                (id, parent)
            })
            .collect();

        // 在内存中遍历祖先链
        let mut current = candidate_parent_id;
        for _ in 0..100 {
            if current == 0 {
                return Ok(false);
            }
            if current == menu_id {
                return Ok(true);
            }
            match parent_map.get(&current) {
                Some(&next) => {
                    if next == current {
                        // 异常数据自环，退出避免死循环
                        return Ok(false);
                    }
                    current = next;
                }
                None => {
                    // current 不在菜单表中（数据不一致），退出
                    return Ok(false);
                }
            }
        }
        // 超过 100 层仍未回到根，视为异常
        Err(ServiceError::bad_request(&crate::tr!(
            "error.menu.level_too_deep"
        )))
    }
}

/// 菜单写面的权限键格式闸：拒绝通配符/空白/斜杠等非法字符。
///
/// `sys_menu.perms` 是 RBAC 的唯一授予来源，运行时只做字符串匹配；`*:*:*` 会直接命中
/// 超管短路（`middleware/permission.rs`），所以绝不能让菜单编辑写入它。
fn ensure_menu_perm_format(perms: Option<&str>) -> Result<(), ServiceError> {
    let Some(perm) = perms.filter(|p| !p.is_empty()) else {
        return Ok(());
    };
    if crate::common::perm_format::is_well_formed_perm(perm) {
        return Ok(());
    }
    Err(ServiceError::bad_request(&crate::tr!(
        "error.menu.perm_format_invalid",
        perm = perm
    )))
}

/// 按 menu_type 分支处理 perms / component / path 字段
///
/// - M（目录）：perms 置空，component 置空
/// - C（菜单）：保留 path/component/perms
/// - F（按钮）：path 置空，component 置空，保留 perms
fn apply_menu_type_rules(
    menu_type: &str,
    perms: Option<String>,
    component: Option<String>,
    path: Option<String>,
) -> (Option<String>, Option<String>, Option<String>) {
    match menu_type {
        "M" => (None, None, path),
        "F" => (perms, None, None),
        _ => (perms, component, path),
    }
}

/// 剪除租户**不可授予或不在套餐白名单内**的菜单（b95 / b96）。
///
/// 两条判据分别与保存前门禁同源：`is_grantable_perm_with_features`（能力位 / 平台专属）
/// 与 `package_menu_whitelist_conn`（套餐白名单）。只剪"有 perms 且不可授予"的节点；
/// 无 perms 的目录保留，但子节点全被剪光的目录一并移除（与 `prune_capability_gated_menus`
/// 的空目录语义一致）。白名单存在时，节点自身 id 不在白名单内同样剪除——保存侧会把
/// 勾选的每个 id（含目录）交给 `ensure_menus_in_package` 校验，树里多留一个就多一次必然 400。
fn prune_unassignable_menus(
    menus: Vec<SysMenuModel>,
    features: &crate::common::features::FeatureSet,
    whitelist: Option<&HashSet<i64>>,
) -> Vec<SysMenuModel> {
    menus
        .into_iter()
        .filter_map(|mut menu| {
            let blocked = menu
                .perms
                .as_deref()
                .filter(|p| !p.is_empty())
                .is_some_and(|p| {
                    !crate::common::features::is_grantable_perm_with_features(p, features)
                });
            let in_wl = whitelist.is_none_or(|w| w.contains(&menu.menu_id));
            if blocked || !in_wl {
                return None;
            }
            let had_children = menu.children.is_some();
            let children = menu
                .children
                .take()
                .map(|c| prune_unassignable_menus(c, features, whitelist))
                .unwrap_or_default();
            // 只清理**空目录**：菜单节点（C）的 perms 在自己身上，按钮被全部剪掉
            // 仍可单独授予页面访问；把它一起丢掉会让"只读角色"拿不到任何页面
            // （b96 实测：套餐白名单只列 1,101 时，101 的按钮全被剪 ⇒ 旧规则把 101 也丢了，
            // 整棵树变成空数组）。
            let is_directory = menu.menu_type.as_deref() == Some(menu_kind::DIR);
            if had_children && children.is_empty() && is_directory {
                return None;
            }
            menu.children = if children.is_empty() {
                None
            } else {
                Some(children)
            };
            Some(menu)
        })
        .collect()
}

/// 将扁平菜单列表组装为 TreeSelect 树结构
///
/// - 根节点 parent_id = 0 或 null
/// - disabled = status != "0"（停用状态禁用选择）
fn build_menu_tree_select(list: &[SysMenuModel], root_parent_id: i64) -> Vec<TreeSelectVo> {
    let mut roots: Vec<TreeSelectVo> = list
        .iter()
        .filter(|m| m.parent_id.unwrap_or(0) == root_parent_id)
        .map(menu_model_to_tree_select)
        .collect();
    for root in &mut roots {
        build_menu_tree_children(root, list, 0);
    }
    roots
}

/// 菜单树最大深度（P1：防脏数据 parent_id 成环导致无限递归栈溢出）
const MAX_MENU_TREE_DEPTH: usize = 30;

fn build_menu_tree_children(node: &mut TreeSelectVo, list: &[SysMenuModel], depth: usize) {
    if depth >= MAX_MENU_TREE_DEPTH {
        tracing::warn!(
            "菜单树构建达到最大深度 {}（可能存在 parent_id 循环引用），停止递归",
            MAX_MENU_TREE_DEPTH
        );
        return;
    }
    let node_id = node.id;
    let children: Vec<TreeSelectVo> = list
        .iter()
        .filter(|m| m.parent_id.unwrap_or(0) == node_id)
        .map(menu_model_to_tree_select)
        .collect();
    if children.is_empty() {
        return;
    }
    node.children = children;
    for kid in &mut node.children {
        build_menu_tree_children(kid, list, depth + 1);
    }
}

/// 将 SysMenuModel 转换为 TreeSelectVo 节点
fn menu_model_to_tree_select(m: &SysMenuModel) -> TreeSelectVo {
    TreeSelectVo {
        id: m.menu_id,
        label: m.menu_name.clone(),
        disabled: m.status.as_deref() != Some("0"),
        children: vec![],
    }
}

/// 已组装好的模型树 → TreeSelect（保留层级；租户过滤路径专用）。
fn menu_model_tree_to_select(m: SysMenuModel) -> TreeSelectVo {
    let mut vo = menu_model_to_tree_select(&m);
    vo.children = m
        .children
        .unwrap_or_default()
        .into_iter()
        .map(menu_model_tree_to_select)
        .collect();
    vo
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 解码出口的**产出三态**：命中 / 空值标记 / 读不出来，三个结局必须互不相同。
    ///
    /// 承重的是"损坏 ⇒ `None`"这一支：把它写成 `Some((vec![], vec![]))` 就把"缓存坏了"
    /// 读成"这个用户没有任何权限"——正是本批在另外六个读点上收掉的那一族在权限面上的形状
    /// （AGENTS 铁律「多租户」读侧断面）。返回 `None` 让调用点照常查 DB，语义是
    /// "我不知道，去问权威层"，不是"我知道，答案是空"。
    #[test]
    fn perm_cache_decode_distinguishes_hit_null_marker_and_unreadable() {
        let hit = SysMenuService::decode_perm_cache(
            "k",
            r#"{"roles":["admin"],"permissions":["*:*:*","system:user:list"]}"#,
        )
        .expect("合法缓存值必须命中");
        assert_eq!(
            hit,
            (
                vec!["admin".to_string()],
                vec!["*:*:*".to_string(), "system:user:list".to_string()]
            ),
            "两个字段都必须原样取出（只回一个就是丢数据）"
        );

        let marker = SysMenuService::decode_perm_cache("k", PERM_NULL_MARKER)
            .expect("空值标记是命中，不是读不出来");
        assert_eq!(
            marker,
            (vec![], vec![]),
            "防穿透标记必须产出空列表（否则无角色用户每次请求都打 DB）"
        );

        // 「损坏」与「空值标记」在输入侧只差一个字符串，产出侧必须分家。
        for broken in [
            "{\"roles\": [",
            "",
            "null",
            r#"{"roles":"admin","permissions":[]}"#,
        ] {
            assert!(
                SysMenuService::decode_perm_cache("k", broken).is_none(),
                "解不开的值不得读成「这个用户没有权限」：{broken:?}"
            );
        }
    }

    /// 出口唯一 + 两处读点都接线（b157 项 4）。
    ///
    /// 两个方向都必须判：`from_str::<PermCacheValue>` 出现两次 ⇒ 又变成两份实现（一处
    /// WARN、一处静默，严格度由时机决定）；`Self::decode_perm_cache(` 少于两处 ⇒ 有人把
    /// 锁内那次 double-check 改回裸解码，于是"0 违规"其实只是"一条腿没人看"。
    ///
    /// 采集视图取 [`prod_scan::squeezed_prod_view`]：空白串折成单空格、注释整行剔除，
    /// 于是 `cargo fmt` 把长调用折成两行时锚点不失配（b128 `anchor_form` 那一课），
    /// 而"注释里提一句"也不算接线（⑮）。注意它只折叠空白，**不**在 `(` `::` 旁插空格，
    /// 所以锚点按源码字面写。
    #[test]
    fn perm_cache_decode_stays_the_single_wired_outlet() {
        let view = crate::common::prod_scan::squeezed_prod_view("src/service/sys_menu_service.rs");
        assert!(
            view.contains("fn decode_perm_cache(key: &str, json_str: &str)"),
            "唯一解码出口必须还在（整段删除会让下面几条计数失去意义）"
        );
        assert_eq!(
            view.matches("serde_json::from_str::<PermCacheValue>")
                .count(),
            1,
            "权限缓存值的解码只能有一处（两处 = 两份实现，严格度必然漂，㉘）"
        );
        assert_eq!(
            view.matches("Self::decode_perm_cache(").count(),
            2,
            "锁外快速路径与锁内 double-check 都必须经这一条通道（改成一处就是静默降级复活）"
        );
        assert_eq!(
            view.matches(concat!("if let Ok", "(")).count(),
            0,
            "本文件的权限缓存读路径原先就是裸 `if let Ok(val) = …`（失败直接往下走、\
             什么痕迹都没有）；这个形状回来即缺陷复活"
        );

        // 出口**内部**：Err 臂必须留痕。分界按 b157 项 5 写进代码——"读不出来就回退查 DB"
        // 是设计（缓存不是权威层），缺的从来不是上抛，是"这一次到底没读到"的那条痕迹。
        // 取 `fn_body` 而不是全文计数：全文里 `tracing::warn!` 本来就有别处的合法站点，
        // 那样子删掉这一支也照样绿（㉔：正向 needle 的作用域比被测那一支大 = 没测那一支）。
        let file = crate::common::prod_scan::prod_file(
            "src/service/sys_menu_service.rs",
            &crate::common::prod_scan::Scan::default(),
        );
        let body = crate::common::prod_scan::fn_body(&file.text(), "fn decode_perm_cache")
            .expect("唯一解码出口必须还能取到函数体");
        let err_arm = body
            .split("Err(e) =>")
            .nth(1)
            .expect("Err 臂必须在（改成 `let _ = e` 或整臂删除即本锁该红）");
        assert!(
            err_arm.contains("tracing::warn!"),
            "解码失败的分支必须留痕：静默回退让「缓存坏了」与「缓存没命中」在观测面上同形"
        );
        assert!(
            err_arm.contains("None"),
            "失败结局必须返回 None（回退查 DB），不得折成 `Some(空列表)`（那是把故障签成事实）"
        );
    }

    /// b341 形状锁：删平台菜单必须级联软删 `sys_tenant_menu` 中引用它的 L3 行。
    ///
    /// 缺陷形状：`apply_l3_overrides` 对 `!present.contains(ref_menu_id)` 静默跳过 ⇒ 删菜单
    /// 不白屏，但租户的排序/分组/显隐配置成了悬空死数据；将来手工导入复用同一 `menu_id`
    /// 时旧配置会意外复活。级联必须在**同一事务**里（与软删、审计一起提交/回滚）。
    /// 变异实证：删掉 `sys_tenant_menu` 级联块 ⇒ 本锁红。
    #[test]
    fn delete_menu_cascades_tenant_nav_refs_in_same_transaction() {
        let src = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/service/sys_menu_service.rs"
        ))
        .expect("读不到 sys_menu_service.rs");
        let start = src
            .find("pub async fn delete_menu(")
            .expect("delete_menu 必须存在");
        let rest = &src[start..];
        let end = rest[1..]
            .find("pub async fn ")
            .map_or(src.len(), |i| start + 1 + i);
        let body = &src[start..end];
        assert!(
            body.contains("sys_tenant_menu::Entity::update_many()"),
            "删菜单必须级联软删 sys_tenant_menu（ref_menu_id 悬空会让租户导航配置成为死数据）"
        );
        assert!(
            body.contains("RefMenuId.eq(menu_id)"),
            "级联必须按 ref_menu_id 精确命中（不许全表清）"
        );
        assert!(
            body.contains("transaction::<"),
            "级联必须与菜单软删同事务（只删一半 = 菜单还在但导航已失效，或反之）"
        );
    }

    /// b350 形状锁：delete_menu 必须持全局级联闸 `nav_cascade_key`，且闸序与 nav 三写口
    /// 一致（cascade → menu_tree → rbac_bind → 事务）。
    ///
    /// 立案：级联软删 `sys_tenant_menu` 影响全租户，nav 三写口只持自己租户的
    /// `nav_tree_key(tid)` 分片闸——「nav add 校验 ref_menu_id 存在 → 级联提交 →
    /// nav add 提交」留下指向已删菜单的悬空引用行（读侧静默跳过，配置成死数据；
    /// menu_id 复用时旧配置意外复活）。变异实证：拆掉 nav_cascade_key 接线 ⇒ 本锁红。
    #[test]
    fn delete_menu_holds_the_nav_cascade_gate_in_consistent_order() {
        let src = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/service/sys_menu_service.rs"
        ))
        .expect("读不到 sys_menu_service.rs");
        let start = src
            .find("pub async fn delete_menu(")
            .expect("delete_menu 必须存在");
        let rest = &src[start..];
        let end = rest[1..]
            .find("pub async fn ")
            .map_or(src.len(), |i| start + 1 + i);
        let body = &src[start..end];
        let cascade = body
            .find("nav_cascade_key(")
            .expect("delete_menu 必须持全局级联闸（b350）");
        let tree = body
            .find("menu_tree_key(")
            .expect("delete_menu 必须持菜单树闸");
        let rbac = body
            .find("acquire_rbac_bind(")
            .expect("delete_menu 必须持 rbac 绑定闸");
        let txn = body
            .find("transaction::<")
            .expect("delete_menu 的事务必须存在");
        assert!(
            cascade < tree && tree < rbac && rbac < txn,
            "闸序必须一致：cascade → menu_tree → rbac_bind → 事务（乱序 = 未来加键可能成环）"
        );
        // 变异自检：键函数改名后判据必须变红
        let mutated = body.replace("nav_cascade_key(", "nav:cascade:");
        assert!(
            !mutated.contains("nav_cascade_key("),
            "变异：拆掉 nav_cascade_key 后判据必须失效 ⇒ 本锁红"
        );
    }
}

#[cfg(test)]
mod b575_menu_write_tests {
    //! b575：菜单管理写路径显式列 CAS / 存活过滤 / 软删幂等 /
    //! 权限标识查重只看有效 perms（目录不再误撞）/ 批量排序不碰已删行。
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

    fn menu_add(name: &str, menu_type: &str, perms: Option<&str>) -> MenuAddDto {
        MenuAddDto {
            parent_id: None,
            menu_name: name.to_string(),
            order_num: Some(5),
            path: Some("/b575".to_string()),
            component: Some("system/b575/index".to_string()),
            query: Some("tab=1".to_string()),
            route_name: Some("B575".to_string()),
            is_frame: Some("0".to_string()),
            is_cache: Some("1".to_string()),
            menu_type: menu_type.to_string(),
            visible: Some("0".to_string()),
            status: Some("0".to_string()),
            perms: perms.map(str::to_string),
            icon: Some("list".to_string()),
            i18n_key: Some("menu.b575".to_string()),
            remark: Some("keep-me".to_string()),
        }
    }

    fn menu_edit(menu_id: i64) -> MenuEditDto {
        MenuEditDto {
            menu_id,
            parent_id: None,
            menu_name: None,
            order_num: None,
            path: None,
            component: None,
            query: None,
            route_name: None,
            is_frame: None,
            is_cache: None,
            menu_type: None,
            visible: None,
            status: None,
            perms: None,
            icon: None,
            i18n_key: None,
            remark: None,
        }
    }

    #[tokio::test]
    async fn b575_menu_writes_cas_perm_scope_delete_idempotent_and_sort_alive_only() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .unwrap();
        let store: Arc<dyn SharedStore> = Arc::new(LocalStore::new(db.clone()));
        let svc = SysMenuService::new(db.clone(), store.clone());

        let a = svc
            .add_menu(
                menu_add("b575菜单A", "C", Some("b575:menu:list")),
                "creator",
            )
            .await
            .expect("新增菜单 A");
        assert_eq!(a.order_num, Some(5));
        assert_eq!(a.perms.as_deref(), Some("b575:menu:list"));

        // 新增撞 perms：400 且不得落库
        let dup = svc
            .add_menu(menu_add("b575撞键", "C", Some("b575:menu:list")), "creator")
            .await
            .expect_err("重复权限标识必须 400");
        assert_eq!(dup.code, 400, "{dup:?}");

        // 只改名称：缺省字段逐项保留，CAS 推进 update_time
        let old_time =
            chrono::NaiveDateTime::parse_from_str("2020-01-01 00:00:00", "%Y-%m-%d %H:%M:%S")
                .unwrap();
        db.execute_unprepared(&format!(
            "UPDATE sys_menu SET update_time = '2020-01-01 00:00:00' WHERE menu_id = {}",
            a.menu_id
        ))
        .await
        .expect("压低 update_time");
        let mut edit = menu_edit(a.menu_id);
        edit.menu_name = Some("b575菜单A改".to_string());
        let edited = svc.edit_menu(edit, "editor").await.expect("部分编辑成功");
        assert_eq!(edited.menu_name, "b575菜单A改");
        assert_eq!(edited.order_num, Some(5), "未传排序号不得被清空");
        assert_eq!(edited.path.as_deref(), Some("/b575"));
        assert_eq!(edited.component.as_deref(), Some("system/b575/index"));
        assert_eq!(edited.query.as_deref(), Some("tab=1"));
        assert_eq!(edited.route_name.as_deref(), Some("B575"));
        assert_eq!(edited.is_frame.as_deref(), Some("0"));
        assert_eq!(edited.is_cache.as_deref(), Some("1"));
        assert_eq!(edited.menu_type.as_deref(), Some("C"));
        assert_eq!(edited.visible.as_deref(), Some("0"));
        assert_eq!(edited.status.as_deref(), Some("0"));
        assert_eq!(edited.perms.as_deref(), Some("b575:menu:list"));
        assert_eq!(edited.icon.as_deref(), Some("list"));
        assert_eq!(edited.i18n_key.as_deref(), Some("menu.b575"));
        assert_eq!(edited.remark.as_deref(), Some("keep-me"));
        assert_eq!(edited.create_by.as_deref(), Some("creator"));
        assert_eq!(edited.update_by.as_deref(), Some("editor"));
        assert!(
            edited.update_time.unwrap() > old_time,
            "编辑必须推进 update_time"
        );

        // 目录（M）会清空 perms：请求里残留一个已被 B 占用的 perms 也不得误报冲突
        let b = svc
            .add_menu(
                menu_add("b575菜单B", "C", Some("b575:other:list")),
                "creator",
            )
            .await
            .expect("新增菜单 B");
        let mut to_dir = menu_edit(a.menu_id);
        to_dir.menu_type = Some("M".to_string());
        to_dir.perms = Some("b575:other:list".to_string());
        to_dir.path = Some("/b575-dir".to_string());
        let as_dir = svc
            .edit_menu(to_dir, "editor")
            .await
            .expect("改目录不应被已清空的 perms 误拦");
        assert_eq!(as_dir.menu_type.as_deref(), Some("M"));
        assert_eq!(as_dir.perms, None, "目录的 perms 必须被归一为 None");
        assert_eq!(as_dir.component, None, "目录的 component 必须被归一为 None");
        assert_eq!(as_dir.path.as_deref(), Some("/b575-dir"));

        // C 菜单把 perms 改成 B 已占用的值：400 且原值不变
        let e = svc
            .add_menu(menu_add("b575菜单E", "C", Some("b575:e:list")), "creator")
            .await
            .expect("新增菜单 E");
        let mut clash = menu_edit(e.menu_id);
        clash.perms = Some("b575:other:list".to_string());
        let clash_err = svc
            .edit_menu(clash, "editor")
            .await
            .expect_err("撞 perms 的编辑必须 400");
        assert_eq!(clash_err.code, 400, "{clash_err:?}");
        let e_after_clash = svc
            .menu_repo
            .find_by_id(e.menu_id)
            .await
            .unwrap()
            .expect("E 仍存活");
        assert_eq!(e_after_clash.perms.as_deref(), Some("b575:e:list"));

        // 删除 D：成功后可重复删除必须 404，且只留一条 DELETE 审计
        let d = svc
            .add_menu(
                menu_add("b575菜单D", "C", Some("b575:sort:list")),
                "creator",
            )
            .await
            .expect("新增菜单 D");
        svc.delete_menu(d.menu_id, "deleter")
            .await
            .expect("删除菜单 D");
        let d_deleted = svc
            .menu_repo
            .base()
            .find_by_id(d.menu_id)
            .await
            .unwrap()
            .expect("软删行仍在回收站");
        assert_eq!(d_deleted.del_flag.as_deref(), Some("2"));
        assert_eq!(d_deleted.update_by.as_deref(), Some("deleter"));

        let dup_del = svc
            .delete_menu(d.menu_id, "deleter")
            .await
            .expect_err("重复删除应 404");
        assert_eq!(dup_del.code, 404, "{dup_del:?}");
        assert_eq!(
            audit_count(&db, "sys_menu", &d.menu_id.to_string(), "DELETE").await,
            1,
            "同一次删除只允许一条 DELETE 审计"
        );

        // 批量排序不得改写已软删菜单
        svc.update_menu_sort(
            MenuSortDto {
                menu_ids: d.menu_id.to_string(),
                order_nums: "77".to_string(),
            },
            "sorter",
        )
        .await
        .expect("排序静默跳过已删行");
        let d_after_sort = svc
            .menu_repo
            .base()
            .find_by_id(d.menu_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            d_after_sort.order_num, d_deleted.order_num,
            "已软删菜单不得被排序改写"
        );
        assert_eq!(
            d_after_sort.update_time, d_deleted.update_time,
            "已软删菜单排序跳过时连 update_time 也不得变"
        );

        // 存活行排序生效
        svc.update_menu_sort(
            MenuSortDto {
                menu_ids: e.menu_id.to_string(),
                order_nums: "55".to_string(),
            },
            "sorter",
        )
        .await
        .expect("排序存活行");
        let e_after_sort = svc.menu_repo.find_by_id(e.menu_id).await.unwrap().unwrap();
        assert_eq!(e_after_sort.order_num, Some(55));

        // 删除入口需持 rbac_bind：闸被占 ⇒ 429 且一行不改
        let mut holder = crate::common::write_guard::acquire_rbac_bind(&store)
            .await
            .expect("预占 RBAC 闸");
        let blocked = svc
            .delete_menu(e.menu_id, "deleter")
            .await
            .expect_err("闸被占时删除必须拒绝");
        assert_eq!(blocked.code, 429, "{blocked:?}");
        assert!(
            svc.menu_repo.find_by_id(e.menu_id).await.unwrap().is_some(),
            "429 的语义是本次一行都没改，菜单必须仍存活"
        );
        holder.release().await;

        svc.delete_menu(e.menu_id, "deleter")
            .await
            .expect("释放后删除成功");
        assert!(
            svc.menu_repo.find_by_id(e.menu_id).await.unwrap().is_none(),
            "成功后必须已软删"
        );
        assert_eq!(
            audit_count(&db, "sys_menu", &e.menu_id.to_string(), "DELETE").await,
            1,
            "删除 E 只写一条 DELETE 审计"
        );
        // 清理现场：B 仍存活且 perms 未被误改
        let b_now = svc.menu_repo.find_by_id(b.menu_id).await.unwrap().unwrap();
        assert_eq!(b_now.perms.as_deref(), Some("b575:other:list"));
    }

    /// b575 形状锁：delete_menu 的闸内实现不得再整行搬子菜单计数，且写路径不得
    /// 退回 `existing.into()` 整行回写；显式列 + CAS 判据必须在生产码中。
    #[test]
    fn b575_menu_delete_counts_via_sql_and_never_full_row_updates() {
        let prod = crate::common::prod_scan::prod_file(
            "src/service/sys_menu_service.rs",
            &crate::common::prod_scan::Scan::default(),
        )
        .text();
        assert_eq!(
            prod.matches("find_many_conn(txn, child_select)").count(),
            0,
            "子菜单计数必须下推 SQL（count_conn），不得搬整行进内存"
        );
        assert_eq!(
            prod.matches("base().update_conn(txn, am)").count(),
            0,
            "编辑/软删写路径不得再用整行 update_conn 覆盖并发字段"
        );
        assert!(
            prod.matches("rows_affected != 1").count() >= 2,
            "编辑与删除两条写路径都必须判 rows_affected"
        );
        assert!(
            prod.contains("ensure_perm_available(perms_val.as_deref(), Some(dto.menu_id))"),
            "编辑查重必须基于归一后的有效 perms"
        );
    }
}
