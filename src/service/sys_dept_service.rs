//! 部门模块 Service 层
//!
//! 职责：
//! - 部门 CRUD、ancestors 祖先链维护、树形结构组装
//! - 不依赖任何 Web 框架类型（axum / tower / tower-http）
//! - 多表操作使用 SeaORM 事务保证一致性
//! - 参数校验使用 garde crate（经 common::i18n::validate 统一入口）
//! - 数据访问通过 Repository 层委托

use futures::future::FutureExt;
use garde::Validate;
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseBackend, DatabaseConnection, EntityTrait, PaginatorTrait,
    QueryFilter, Set, Statement, TransactionTrait,
};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use utoipa::{IntoParams, ToSchema};

use crate::common::constants::SUPER_ADMIN_USER_ID;
use crate::common::error::ServiceError;
use crate::common::{TreeSelectVo, like_contains};
use crate::entity::sys_dept::{
    ActiveModel as SysDeptActiveModel, Column as DeptColumn, Entity as SysDept,
    Model as SysDeptModel,
};
use crate::entity::sys_role_dept::{Column as RoleDeptColumn, Entity as SysRoleDept};
use crate::entity::sys_user::{Column as UserColumn, Entity as SysUser};
use crate::repository::sys_dept::SysDeptRepository;
use crate::repository::sys_role::SysRoleRepository;
use crate::repository::sys_role_dept::SysRoleDeptRepository;
use crate::repository::sys_user::SysUserRepository;
use crate::service::import_parse::{ImportErrorItem, ImportPrecheckVo, ImportResultVo};
use crate::utils::parse_id_list;

// 部门树组装函数抽取至 service/mod.rs，复用 sys_role_service 的实现
use super::build_dept_tree_select;

// ==================== DTO 定义 ====================

/// 部门列表查询 DTO
#[derive(Debug, Clone, Deserialize, Default, IntoParams)]
#[serde(rename_all = "camelCase")]
pub struct DeptQueryDto {
    pub dept_name: Option<String>,
    pub status: Option<String>,
}

/// 新增部门 DTO
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DeptAddDto {
    #[garde(range(min = 0))]
    pub parent_id: Option<i64>,
    #[garde(length(chars, min = 2, max = 30))]
    pub dept_name: String,
    #[garde(range(min = 0, max = 999))]
    pub order_num: Option<i32>,
    #[garde(length(chars, min = 1, max = 20))]
    pub leader: Option<String>,
    #[garde(length(chars, min = 1, max = 11))]
    pub phone: Option<String>,
    #[garde(length(chars, max = 50))]
    #[garde(email)]
    pub email: Option<String>,
    #[garde(length(chars, min = 1, max = 1))]
    pub status: Option<String>,
}

/// 修改部门 DTO（同 Add + dept_id，字段均可选以支持部分更新）
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DeptEditDto {
    #[garde(skip)]
    pub dept_id: i64,
    #[garde(range(min = 0))]
    pub parent_id: Option<i64>,
    #[garde(length(chars, min = 2, max = 30))]
    pub dept_name: Option<String>,
    #[garde(range(min = 0, max = 999))]
    pub order_num: Option<i32>,
    #[garde(length(chars, min = 1, max = 20))]
    pub leader: Option<String>,
    #[garde(length(chars, min = 1, max = 11))]
    pub phone: Option<String>,
    #[garde(length(chars, max = 50))]
    #[garde(email)]
    pub email: Option<String>,
    #[garde(length(chars, min = 1, max = 1))]
    pub status: Option<String>,
}

/// 部门排序 DTO（对齐前端 DeptSortParams：deptIds/orderNums 逗号分隔字符串）
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DeptSortDto {
    #[garde(length(min = 1))]
    pub dept_ids: String,
    #[garde(length(min = 1))]
    pub order_nums: String,
}

// ==================== Service 实现 ====================

/// 部门模块 Service
///
/// 数据访问通过 Repository 层委托：
/// - dept_repo: sys_dept 表 CRUD + 按状态/名称查询
/// - role_dept_repo: sys_role_dept 关联表（删除校验 + data_scope=2 自定义数据权限）
/// - role_repo: sys_role 表查询（data_scope 读取）
/// - user_repo: sys_user 表查询（operator.dept_id 读取）
/// - 事务通过 dept_repo.base().db() 获取连接
#[derive(Clone)]
pub struct SysDeptService {
    dept_repo: SysDeptRepository,
    role_dept_repo: SysRoleDeptRepository,
    role_repo: SysRoleRepository,
    user_repo: SysUserRepository,
    /// 部门树写闸的共享态（见 `edit_dept`：防环校验与写入必须在同一条闸内）。
    store: std::sync::Arc<dyn crate::shared_store::SharedStore>,
}

/// 部门树写闸的租约时长（秒）。一次部门编辑最坏是若干次 DB 往返 + 子部门 ancestors 递归更新，
/// 30s 远超正常耗时；这个数只用于持锁进程崩溃时止损（正常路径靠显式释放）。
const DEPT_TREE_LOCK_TTL_SECS: u64 = 30;

impl SysDeptService {
    pub fn new(
        db: DatabaseConnection,
        store: std::sync::Arc<dyn crate::shared_store::SharedStore>,
    ) -> Self {
        Self {
            dept_repo: SysDeptRepository::new(db.clone()),
            role_dept_repo: SysRoleDeptRepository::new(db.clone()),
            role_repo: SysRoleRepository::new(db.clone()),
            user_repo: SysUserRepository::new(db),
            store,
        }
    }

    /// 获取数据库连接引用（用于事务和复杂查询）
    fn db(&self) -> &DatabaseConnection {
        self.dept_repo.base().db()
    }

    /// b575：部门管理事务统一错误映射——保留闭包内已构造的业务错误，
    /// 仅把连接层错误折叠为 500 `tx_failed` 并保留 source。
    fn map_dept_tx_error(e: sea_orm::TransactionError<ServiceError>) -> ServiceError {
        match e {
            sea_orm::TransactionError::Transaction(se) => se,
            sea_orm::TransactionError::Connection(db_err) => {
                tracing::error!("部门管理事务连接错误: {}", db_err);
                ServiceError::internal(&crate::tr!("error.common.tx_failed")).with_source(db_err)
            }
        }
    }

    /// 部门列表（扁平，可加 dept_name/status 过滤）
    ///
    /// 用途：部门管理表格展示（前端自行组装树）
    ///
    /// 数据权限（P0-R81-004）：当传入 operator_user_id 时，按 operator 角色的 data_scope 过滤：
    /// - data_scope=1（全部）：不过滤
    /// - data_scope=2（自定义）：filter by sys_role_dept 中角色绑定的 dept_ids
    /// - data_scope=3（本部门）：filter by operator.dept_id
    /// - data_scope=4（本部门及以下）：filter by operator.dept_id 及其所有后代部门（ancestors 含 operator.dept_id）
    /// - data_scope=5（仅本人）：部门无 user_id 概念，等同 data_scope=3（限定为 operator.dept_id）
    ///
    /// 取 operator 所有角色中 data_scope 值最小者（最宽松）生效。
    /// 超管（user_id==1）短路：直接返回全部。
    pub async fn list_depts(
        &self,
        query: DeptQueryDto,
        operator_user_id: Option<i64>,
        tenant_scope: Option<i64>,
    ) -> Result<Vec<SysDeptModel>, ServiceError> {
        let mut select = SysDept::find().filter(crate::common::alive::del_flag_alive_condition(
            DeptColumn::DelFlag,
        ));
        // 多租户 Phase 2：租户用户仅见本租户部门树；平台 0 不过滤
        if let Some(t) = tenant_scope {
            select = select.filter(DeptColumn::TenantId.eq(t));
        }
        if let Some(ref name) = query.dept_name {
            select = select.filter(DeptColumn::DeptName.like(like_contains(name)));
        }
        if let Some(ref status) = query.status {
            select = select.filter(DeptColumn::Status.eq(status));
        }

        // 数据权限过滤（P0-R81-004 / P0-6 统一入口）
        if let Some(op_uid) = operator_user_id {
            let scope_dept_ids = self.resolve_scope_dept_ids(op_uid).await?;
            match scope_dept_ids {
                Some(ids) if ids.is_empty() => {
                    // 空集合：无可见部门，返回空结果（用永假条件）
                    select = select.filter(DeptColumn::DeptId.eq(-1_i64));
                }
                Some(ids) => {
                    select = select.filter(DeptColumn::DeptId.is_in(ids));
                }
                None => {}
            }
        }

        let list = self.dept_repo.base().find_many(select).await?;
        Ok(list)
    }

    /// 计算操作人的数据范围部门 ID 集合（P0-6 统一入口）
    ///
    /// 供 list / list_exclude / treeselect / get_info 等所有部门查询端点复用，
    /// 杜绝"list 有过滤、旁路端点裸奔"的 data_scope 不一致越权。
    ///
    /// - 超管（user_id==1）或 data_scope=1（全部）：返回 `None`（不过滤）
    /// - 其他：返回 `Some(ids)`，ids 为空表示无可见部门
    async fn resolve_scope_dept_ids(
        &self,
        operator_user_id: i64,
    ) -> Result<Option<Vec<i64>>, ServiceError> {
        // 超管短路
        if operator_user_id == SUPER_ADMIN_USER_ID {
            return Ok(None);
        }

        let op_roles = self.role_repo.find_by_user_id(operator_user_id).await?;
        let min_scope = crate::common::data_scope::min_data_scope(&op_roles);

        let scope_dept_ids: Option<Vec<i64>> = if let Some(scope) = min_scope {
            match scope {
                1 => None, // 全部数据：不追加过滤
                2 => {
                    // 自定义：聚合 operator 所有角色的 sys_role_dept 部门
                    let role_ids: Vec<i64> = op_roles
                        .iter()
                        .filter(|r| r.data_scope.as_deref() == Some("2"))
                        .map(|r| r.role_id)
                        .collect();
                    let rids = self.role_dept_repo.find_by_role_ids(&role_ids).await?;
                    Some(rids.into_iter().map(|rd| rd.dept_id).collect())
                }
                3 | 5 => {
                    // 本部门 / 仅本人：部门无 user_id 概念，两者均限定为 operator.dept_id
                    Some(self.read_op_dept(operator_user_id).await?)
                }
                4 => {
                    // 本部门及以下：operator.dept_id + 所有后代部门
                    let op_user = self.user_repo.base().find_by_id(operator_user_id).await?;
                    let op_dept_id = op_user.and_then(|u| u.dept_id).unwrap_or(0);
                    Some(self.dept_repo.find_descendant_ids(op_dept_id).await?)
                }
                _ => {
                    // 未知 data_scope 值，安全失败：限定为 operator.dept_id
                    Some(self.read_op_dept(operator_user_id).await?)
                }
            }
        } else {
            // operator 无角色或 data_scope 缺失：安全失败，限定为 operator.dept_id
            Some(self.read_op_dept(operator_user_id).await?)
        };
        Ok(scope_dept_ids)
    }

    /// 读取操作人所属部门 ID（None → 空集合，安全失败）
    async fn read_op_dept(&self, operator_user_id: i64) -> Result<Vec<i64>, ServiceError> {
        self.user_repo
            .base()
            .find_by_id(operator_user_id)
            .await
            .map(|u| {
                u.and_then(|u| u.dept_id)
                    .map(|d| vec![d])
                    .unwrap_or_default()
            })
            .map_err(ServiceError::from)
    }

    /// 保存部门排序（批量更新 order_num）
    ///
    /// 前端传入逗号分隔的 dept_ids 和 order_nums，事务内逐条更新。
    pub async fn update_dept_sort(
        &self,
        dto: DeptSortDto,
        operator: &str,
        operator_tid: i64,
    ) -> Result<(), ServiceError> {
        crate::common::i18n::validate(&dto)?;

        // 解析逗号分隔的 dept_ids 和 order_nums
        let dept_ids: Vec<i64> = parse_id_list::<i64>(&dto.dept_ids)?;
        let order_nums: Vec<i32> = parse_id_list::<i32>(&dto.order_nums)?;

        if dept_ids.is_empty() || order_nums.is_empty() {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.dept.ids_empty"
            )));
        }
        if dept_ids.len() != order_nums.len() {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.dept.ids_count_mismatch"
            )));
        }
        // b373：批量入口与单条编辑共用同一排序号上限（此前只校验"非空/个数一致"，
        // 1000 或 -1 会原样写库，而同一行在编辑对话框里再保存会被 garde 拒绝）
        crate::common::order_num::ensure_order_nums_in_range(&order_nums)?;

        // 多租户越权防护：排序涉及的部门必须属于操作者租户（平台操作者放行）。
        // b575：预检只取**存活**部门——已软删行不会再被 update_sort_conn 命中，
        // 不应把历史行的租户归属混进本次鉴权结果。
        let targets = self.dept_repo.find_active_by_ids(&dept_ids).await?;
        if targets
            .iter()
            .any(|d| !crate::common::tenant::tenant_allowed(operator_tid, d.tenant_id))
        {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }

        let now = crate::common::datetime::now_naive();
        let operator = operator.to_string();
        let dept_repo = self.dept_repo.clone();
        self.db()
            .transaction::<_, (), sea_orm::DbErr>(|txn| {
                let dept_ids = dept_ids.clone();
                let order_nums = order_nums.clone();
                let operator = operator.clone();
                async move {
                    for (dept_id, order_num) in dept_ids.iter().zip(order_nums.iter()) {
                        // 直接 UPDATE order_num：未匹配到记录 / 已软删时 affected_rows=0，
                        // 等价于原 find_by_id 后 continue 的 silent skip 行为（前端可能传了已删除的 ID），
                        // 同时避免"先查完整实体再保存全行"的两轮 DB 往返。
                        // b575：仓储侧已补存活过滤，软删行不再被改写。
                        dept_repo
                            .update_sort_conn(txn, *dept_id, *order_num, &operator, now)
                            .await?;
                    }
                    Ok(())
                }
                .boxed()
            })
            .await?;

        Ok(())
    }

    /// 排除指定节点及其子部门的部门列表（修改部门时选择父部门用）
    ///
    /// 排除 dept_id 本身 + 其所有后代（ancestors 中包含 dept_id 的部门）。
    /// P0-6：`operator_user_id` 传入时先应用 data_scope 过滤（超管/全部数据不限制），
    /// 防止低权限管理员通过本端点枚举全部部门结构（此前与 list 的数据范围不一致）。
    pub async fn list_exclude(
        &self,
        dept_id: i64,
        operator_user_id: Option<i64>,
        tenant_scope: Option<i64>,
    ) -> Result<Vec<SysDeptModel>, ServiceError> {
        // 数据范围过滤后的可见部门
        let visible_ids: Option<Vec<i64>> = match operator_user_id {
            Some(uid) => self.resolve_scope_dept_ids(uid).await?,
            None => None, // 无操作人上下文（如内部调用）：不过滤，保持原行为
        };
        // 多租户 Phase 2：租户用户仅见本租户部门；平台 0 不过滤（del_flag NULL-safe，b475）
        let mut select = SysDept::find().filter(crate::common::alive::del_flag_alive_condition(
            DeptColumn::DelFlag,
        ));
        if let Some(t) = tenant_scope {
            select = select.filter(DeptColumn::TenantId.eq(t));
        }
        let all = self.dept_repo.base().find_many(select).await?;
        // 收集要排除的 ID：dept_id 本身 + 后代部门
        let result: Vec<SysDeptModel> = all
            .into_iter()
            .filter(|d| {
                // data_scope 限制：不在可见集合内的部门直接过滤（visible_ids 为 None 表示全部可见）
                if let Some(ref ids) = visible_ids
                    && !ids.contains(&d.dept_id)
                {
                    return false;
                }
                if d.dept_id == dept_id {
                    return false;
                }
                // 后代判定：ancestors 中包含 dept_id
                d.ancestors
                    .as_ref()
                    .map(|a| ancestor_contains(a, dept_id))
                    .unwrap_or(false)
            })
            .collect();
        Ok(result)
    }

    /// 部门详情
    ///
    /// P0-6：`operator_user_id` 传入时校验部门是否在数据范围内，不在则视为不存在
    /// （返回 404 而非 403，避免暴露部门存在性）。
    pub async fn get_dept_by_id(
        &self,
        dept_id: i64,
        operator_user_id: Option<i64>,
        tenant_scope: Option<i64>,
    ) -> Result<SysDeptModel, ServiceError> {
        let dept = self
            .dept_repo
            .base()
            .find_by_id(dept_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.dept.not_found")))?;
        if dept.del_flag.as_deref() == Some("2") {
            return Err(ServiceError::not_found(&crate::tr!("error.dept.not_found")));
        }
        // 多租户 Phase 2：租户用户仅见本租户部门，跨租户视为不存在（不泄漏存在性）
        if let Some(t) = tenant_scope
            && dept.tenant_id != t
        {
            return Err(ServiceError::not_found(&crate::tr!("error.dept.not_found")));
        }
        // 数据范围校验（P0-6）
        if let Some(uid) = operator_user_id
            && uid != SUPER_ADMIN_USER_ID
        {
            let scope_ids = self.resolve_scope_dept_ids(uid).await?;
            if let Some(ref ids) = scope_ids
                && !ids.contains(&dept_id)
            {
                return Err(ServiceError::not_found(&crate::tr!("error.dept.not_found")));
            }
        }
        Ok(dept)
    }

    /// 新增部门（校验父部门存在，自动计算 ancestors）
    ///
    /// ancestors 计算：
    /// - parent_id = 0 → ancestors = "0"
    /// - parent_id != 0 → ancestors = "{parent.ancestors},{parent_id}"
    ///
    /// b348：与 edit/delete 同走 `dept_tree_key` 闸（此前 add 全程无闸）。立案：父行
    /// 存在性/软删校验与事务内插入之间，并发的 delete_dept 可提交软删——新部门的
    /// `ancestors` 引用已删父 ⇒ 从树中不可达，`find_descendant_ids` 等 data_scope
    /// 判定随之污染。闸外读父行**只算分片键**（b337 纪律），闸内重读父行做权威判定。
    pub async fn add_dept(
        &self,
        mut dto: DeptAddDto,
        operator: &str,
        operator_tid: i64,
    ) -> Result<SysDeptModel, ServiceError> {
        // b370：标识字段先归一化（去首尾空白与零宽字符），再进 garde 与唯一性判定——
        // 顺序反了等于按未归一化值判 `min`：`" "` 长度 1 会通过 `min = 1`
        // 建出"看起来空白"的键；带尾随空格的键会与同名键并存（肉眼不可分）。
        crate::utils::text_norm::trim_in_place(&mut dto.dept_name);
        crate::utils::text_norm::trim_opt_in_place(&mut dto.leader);
        crate::utils::text_norm::trim_opt_in_place(&mut dto.email);
        crate::utils::text_norm::trim_opt_in_place(&mut dto.phone);
        crate::common::i18n::validate(&dto)?;
        // 负责人电话按地区校验（b375）：与前端 pattern `1[3-9]\d{9}` 同一口径
        // （部门无地区字段 => 回退 CN；None = 留空放行）。判据单源 common::contact。
        crate::common::contact::validate_phone_by_region(&dto.phone, &None)?;

        let parent_id = dto.parent_id.unwrap_or(0);
        let shard_tid = if parent_id == 0 {
            operator_tid
        } else {
            self.dept_repo
                .base()
                .find_by_id(parent_id)
                .await?
                .ok_or_else(|| {
                    ServiceError::bad_request(&crate::tr!("error.dept.parent_not_found"))
                })?
                .tenant_id
        };
        let key = crate::common::write_guard::dept_tree_key(shard_tid);
        crate::common::write_guard::with_write_guard(
            &self.store,
            &key,
            DEPT_TREE_LOCK_TTL_SECS,
            || ServiceError::new(429, crate::tr!("error.common.concurrent_conflict")),
            self.add_dept_locked(dto, operator, operator_tid),
        )
        .await
    }

    /// [`Self::add_dept`] 的闸内实现。**只能**经 `add_dept` 调用——直接调用会绕过
    /// 父行校验与插入的互斥（b348 TOCTOU）。
    async fn add_dept_locked(
        &self,
        dto: DeptAddDto,
        operator: &str,
        operator_tid: i64,
    ) -> Result<SysDeptModel, ServiceError> {
        let parent_id = dto.parent_id.unwrap_or(0);
        // 计算祖先链 + 确定归属租户（多租户 Phase 2）；父行以**闸内重读**为权威
        let (ancestors, tenant_id) = if parent_id == 0 {
            // 顶层组织：平台操作者 → 平台根（tid=0）；租户操作者 → 本租户根
            ("0".to_string(), operator_tid)
        } else {
            let parent = self
                .dept_repo
                .base()
                .find_by_id(parent_id)
                .await?
                .ok_or_else(|| {
                    ServiceError::bad_request(&crate::tr!("error.dept.parent_not_found"))
                })?;
            if parent.del_flag.as_deref() == Some("2") {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.dept.parent_deleted"
                )));
            }
            // 越权校验：父部门必须与操作者同租户（平台操作者放行任意）
            if !crate::common::tenant::tenant_allowed(operator_tid, parent.tenant_id) {
                return Err(ServiceError::forbidden(&crate::tr!(
                    "error.common.forbidden"
                )));
            }
            (
                format!(
                    "{},{}",
                    parent.ancestors.as_deref().unwrap_or("0"),
                    parent_id
                ),
                parent.tenant_id,
            )
        };

        let now = crate::common::datetime::now_naive();
        let mut am = SysDeptActiveModel {
            ..Default::default()
        };
        am.parent_id = Set(Some(parent_id));
        am.ancestors = Set(Some(ancestors));
        am.tenant_id = Set(tenant_id);
        am.dept_name = Set(dto.dept_name.clone());
        am.order_num = Set(dto.order_num);
        am.leader = Set(dto.leader.clone());
        am.phone = Set(dto.phone.clone());
        am.email = Set(dto.email.clone());
        crate::common::yn_status::ensure_yn_status("status", dto.status.as_ref())?;
        am.status = Set(dto.status.clone().or_else(|| Some("0".to_string())));
        am.create_by = Set(Some(operator.to_string()));
        am.create_time = Set(Some(now));
        am.update_by = Set(Some(operator.to_string()));
        am.update_time = Set(Some(now));
        am.del_flag = Set(Some("0".to_string()));

        let dept_repo = self.dept_repo.clone();
        let txn_result = self
            .db()
            .transaction::<_, SysDeptModel, sea_orm::DbErr>(|txn| {
                let dept_repo = dept_repo.clone();
                let am = am;
                let operator = operator.to_string();
                Box::pin(async move {
                    let new_dept = dept_repo.base().insert_conn(txn, am).await?;
                    // 审计合规域：INSERT 变更留痕（同事务提交/回滚，失败令业务一并回滚）
                    crate::service::sys_audit_change_service::audit_insert(
                        txn,
                        "sys_dept",
                        &new_dept.dept_id.to_string(),
                        &new_dept,
                        None, // add_dept 签名仅携带操作人用户名，ID 由回查补齐
                        Some(operator.as_str()),
                    )
                    .await?;
                    Ok(new_dept)
                })
            })
            .await;
        let new_dept = txn_result.map_err(ServiceError::from)?;
        Ok(new_dept)
    }

    /// 修改部门（校验父部门存在 + 防环，父部门变更时递归更新子部门 ancestors）
    ///
    /// 使用事务保证部门自身更新与子部门 ancestors 更新的原子性。
    ///
    /// **并发闸（b129）**：防环校验 `is_descendant` 原先在事务外、事务内不复核——两个管理员
    /// 并发把 A 挂到 B、B 挂到 A 时各自都判「无环」，提交后成环：树从根不可达（两个部门在
    /// 界面消失）、双方都因「有子部门」无法删除、`ancestors` 链污染被后续移动继承。
    /// 闸按**目标部门所属租户**分片：平台代管（`tenant_id = 0` 的操作者）与租户自管对
    /// 同一棵树必须落同一条锁，否则两条路径互不互斥。
    pub async fn edit_dept(
        &self,
        mut dto: DeptEditDto,
        operator: &str,
        operator_tid: i64,
    ) -> Result<SysDeptModel, ServiceError> {
        // 载荷校验留在公开入口（契约锁 `api_contract_guard` 只认「本函数或转发目标」校验；
        // 搬进闸内实现会让它判成"带活 garde 规则却从未被校验"）。且校验是纯函数，
        // 放在抢锁之前：无效载荷不占用任何人的互斥窗口。
        // b370：标识字段先归一化（去首尾空白与零宽字符），再进 garde 与唯一性判定——
        // 顺序反了等于按未归一化值判 `min`：`" "` 长度 1 会通过 `min = 1`
        // 建出"看起来空白"的键；带尾随空格的键会与同名键并存（肉眼不可分）。
        crate::utils::text_norm::trim_opt_in_place(&mut dto.dept_name);
        crate::utils::text_norm::trim_opt_in_place(&mut dto.leader);
        crate::utils::text_norm::trim_opt_in_place(&mut dto.email);
        crate::utils::text_norm::trim_opt_in_place(&mut dto.phone);
        crate::common::i18n::validate(&dto)?;
        // 负责人电话按地区校验（b375）：与前端 pattern `1[3-9]\d{9}` 同一口径
        // （部门无地区字段 => 回退 CN；None = 留空放行）。判据单源 common::contact。
        crate::common::contact::validate_phone_by_region(&dto.phone, &None)?;
        // 这次读只用于确定锁键。`tenant_id` 不可变（跨租户移动在锁内被拒绝），
        // 真正的存在性、存活性与防环校验仍在锁内重做——不依赖这里的快照。
        let lock_tid = self
            .dept_repo
            .find_active_by_id(dto.dept_id)
            .await?
            .map(|m| m.tenant_id)
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.dept.not_found")))?;
        let key = crate::common::write_guard::dept_tree_key(lock_tid);
        crate::common::write_guard::with_write_guard(
            &self.store,
            &key,
            DEPT_TREE_LOCK_TTL_SECS,
            || ServiceError::new(429, crate::tr!("error.common.concurrent_conflict")),
            self.edit_dept_locked(dto, operator, operator_tid),
        )
        .await
    }

    /// [`Self::edit_dept`] 的闸内实现。**只能**经 `edit_dept` 调用——直接调用会绕过防环互斥。
    async fn edit_dept_locked(
        &self,
        dto: DeptEditDto,
        operator: &str,
        operator_tid: i64,
    ) -> Result<SysDeptModel, ServiceError> {
        // 载荷已在 `edit_dept` 入口校验（见那里的注释），这里不再重复。
        // 查询现有部门（b575：只接受存活行；闸内重读是权威判定）
        let existing = self
            .dept_repo
            .find_active_by_id(dto.dept_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.dept.not_found")))?;
        // 多租户越权防护：只能修改本租户部门（平台操作者放行）
        if !crate::common::tenant::tenant_allowed(operator_tid, existing.tenant_id) {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }

        // parent_id 校验
        let parent_id = dto.parent_id.unwrap_or(existing.parent_id.unwrap_or(0));
        if parent_id == dto.dept_id {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.dept.parent_self_forbidden"
            )));
        }
        // 父部门是否发生变化（用于跨租户移动校验）
        let parent_changed = parent_id != existing.parent_id.unwrap_or(0);

        // 计算新祖先链 + 校验父部门存在 + 防环
        let new_ancestors = if parent_id == 0 {
            "0".to_string()
        } else {
            let parent = self
                .dept_repo
                .base()
                .find_by_id(parent_id)
                .await?
                .ok_or_else(|| {
                    ServiceError::bad_request(&crate::tr!("error.dept.parent_not_found"))
                })?;
            if parent.del_flag.as_deref() == Some("2") {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.dept.parent_deleted"
                )));
            }
            // 多租户：禁止跨租户移动部门（新父部门必须与原部门同租户）
            if parent_changed && parent.tenant_id != existing.tenant_id {
                return Err(ServiceError::forbidden(&crate::tr!(
                    "error.common.forbidden"
                )));
            }
            // 防环校验：新 parent_id 不能是当前部门的后代节点
            if self.is_descendant(dto.dept_id, parent_id).await? {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.dept.parent_self_forbidden"
                )));
            }
            format!(
                "{},{}",
                parent.ancestors.as_deref().unwrap_or("0"),
                parent_id
            )
        };

        let old_ancestors = existing
            .ancestors
            .clone()
            .unwrap_or_else(|| "0".to_string());
        let ancestors_changed = new_ancestors != old_ancestors;

        let now = crate::common::datetime::now_naive();
        let dept_id = dto.dept_id;
        let dept_repo = self.dept_repo.clone();

        // 提取 DTO 字段为独立变量（避免在闭包中借用 dto）
        let dept_name = dto.dept_name.clone();
        let order_num = dto.order_num;
        let leader = dto.leader.clone();
        let phone = dto.phone.clone();
        let email = dto.email.clone();
        crate::common::yn_status::ensure_yn_status("status", dto.status.as_ref())?;
        let status = dto.status.clone();
        let operator_owned = operator.to_string();

        // b575：显式列更新 + update_time 快照 CAS + 存活过滤。不把 existing 整行
        // 转 ActiveModel 回写——那样会覆盖并发排序写入、把旧快照里已变化的字段回滚，
        // 也缺少 rows_affected 判据（并发软删后仍返回成功）。CAS 落空后回读区分
        // 404（已删）与 400（被并发修改，请刷新重试）。
        let before_snapshot =
            crate::common::audit_snapshot::snapshot_or_null(&existing, "edit_dept_locked");
        let snapshot_update_time = existing.update_time;

        // 事务：更新部门自身 + 父部门变更时递归更新子部门 ancestors
        let updated = self
            .db()
            .transaction::<_, SysDeptModel, ServiceError>(|txn| {
                let dept_repo = dept_repo.clone();
                let old_ancestors = old_ancestors.clone();
                let new_ancestors = new_ancestors.clone();
                let dept_name = dept_name.clone();
                let leader = leader.clone();
                let phone = phone.clone();
                let email = email.clone();
                let status = status.clone();
                let operator_owned = operator_owned.clone();
                let before_snapshot = before_snapshot.clone();
                async move {
                    let mut am = SysDeptActiveModel {
                        parent_id: Set(Some(parent_id)),
                        ancestors: Set(Some(new_ancestors.clone())),
                        update_by: Set(Some(operator_owned.clone())),
                        update_time: Set(Some(now)),
                        ..Default::default()
                    };
                    if let Some(ref name) = dept_name {
                        am.dept_name = Set(name.clone());
                    }
                    if let Some(order) = order_num {
                        am.order_num = Set(Some(order));
                    }
                    if let Some(ref l) = leader {
                        am.leader = Set(Some(l.clone()));
                    }
                    if let Some(ref p) = phone {
                        am.phone = Set(Some(p.clone()));
                    }
                    if let Some(ref e) = email {
                        am.email = Set(Some(e.clone()));
                    }
                    if let Some(ref s) = status {
                        am.status = Set(Some(s.clone()));
                    }

                    let time_filter = match snapshot_update_time {
                        Some(t) => DeptColumn::UpdateTime.eq(t),
                        None => DeptColumn::UpdateTime.is_null(),
                    };
                    let changed = SysDept::update_many()
                        .set(am)
                        .filter(DeptColumn::DeptId.eq(dept_id))
                        .filter(time_filter)
                        .filter(crate::common::alive::del_flag_alive_condition(
                            DeptColumn::DelFlag,
                        ))
                        .exec(txn)
                        .await?;
                    if changed.rows_affected != 1 {
                        let alive = dept_repo.find_active_by_id_conn(txn, dept_id).await?;
                        return Err(if alive.is_some() {
                            ServiceError::bad_request(&crate::tr!("error.dept.conflict"))
                        } else {
                            ServiceError::not_found(&crate::tr!("error.dept.not_found"))
                        });
                    }
                    let updated = dept_repo
                        .find_active_by_id_conn(txn, dept_id)
                        .await?
                        .ok_or_else(|| {
                            ServiceError::not_found(&crate::tr!("error.dept.not_found"))
                        })?;

                    // 审计合规域：UPDATE 变更留痕（同事务提交/回滚）
                    crate::service::sys_audit_change_service::audit_update(
                        txn,
                        "sys_dept",
                        &updated.dept_id.to_string(),
                        &before_snapshot,
                        &updated,
                        None, // edit_dept 签名仅携带操作人用户名，ID 由回查补齐
                        Some(operator_owned.as_str()),
                    )
                    .await?;

                    // 父部门变更：递归更新子部门 ancestors
                    if ancestors_changed {
                        update_children_ancestors_conn(
                            txn,
                            &dept_repo,
                            dept_id,
                            &old_ancestors,
                            &new_ancestors,
                        )
                        .await?;
                    }
                    Ok(updated)
                }
                .boxed()
            })
            .await
            .map_err(Self::map_dept_tx_error)?;
        Ok(updated)
    }

    /// 删除部门（事务：TOCTOU 防护 + 级联校验 + 软删除）
    ///
    /// P0-H4 TOCTOU 修复：所有校验和软删除放入单个事务，避免事务外预检查后
    /// 被其他事务插入新关联（如新用户绑定此部门）导致数据不一致。
    ///
    /// 删除前置校验（事务内）：
    /// 1. 无子部门（del_flag = '0' 的直接子部门）
    /// 2. 无角色关联（sys_role_dept 中无关联记录）
    /// 3. 无用户关联（sys_user.dept_id 指向此部门的未删除用户）
    ///
    /// b575 追加：
    /// - 事务内**重新读取**存活行作为快照与 CAS 基线（此前沿用锁外旧行：等待树闸期间
    ///   被他人编辑的字段会随整行回写一起回滚，重复删除也会再次成功并重复写审计）；
    /// - 显式列更新 + `update_time` 快照 CAS + 存活过滤 + `rows_affected == 1`；
    /// - 闸序：部门树键 → `rbac_bind`（与菜单删除 cascade→tree→rbac 同纪律）。
    ///   `sys_user_dept` 清理与 `sys_role_dept` 校验需与用户/角色写入口互斥——
    ///   用户新增/编辑、角色数据权限都持 `rbac_bind`；只靠 READ COMMITTED 事务无法
    ///   阻止「校验无关联 → 并发写入关联 → 软删提交」留下孤儿绑定。
    pub async fn delete_dept(
        &self,
        dept_id: i64,
        operator: &str,
        operator_tid: i64,
    ) -> Result<(), ServiceError> {
        // 锁外只取分片键 + 提前拒绝明显越权；权威校验在闸内事务重做。
        let existing = self
            .dept_repo
            .find_active_by_id(dept_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.dept.not_found")))?;
        // 多租户越权防护：只能删除本租户部门（平台操作者放行）
        if !crate::common::tenant::tenant_allowed(operator_tid, existing.tenant_id) {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }

        // b348：与 edit_dept/add_dept 的 `dept_tree_key` 同闸（此前 delete 无任何树闸）。
        // 立案：edit 换父"闸内校验新父存在"与 delete"软删该父"可交错——X 挂上已删的 P
        // ⇒ 树不可达、`data_scope` 子树判定漏掉 X 下全部用户。树键覆盖「读行 → 关联
        // 校验 → 软删 → 提交」整窗（事务内复核仍在，闸补的是与 edit 的互斥窗口）。
        let tree_key = crate::common::write_guard::dept_tree_key(existing.tenant_id);
        let _tree_guard = crate::common::write_guard::acquire_named_lock(
            &self.store,
            &tree_key,
            DEPT_TREE_LOCK_TTL_SECS,
            "部门树",
        )
        .await?;
        let _rbac_guard = crate::common::write_guard::acquire_rbac_bind(&self.store).await?;

        let dept_repo = self.dept_repo.clone();
        let user_repo = self.user_repo.clone();
        let user_dept_repo =
            crate::repository::sys_user_dept::SysUserDeptRepository::new(self.db().clone());
        let operator_owned = operator.to_string();
        // P0-H4 TOCTOU 修复：将所有校验和软删除放入事务内
        self.db()
            .transaction::<_, (), ServiceError>(|txn| {
                let dept_repo = dept_repo.clone();
                let user_repo = user_repo.clone();
                let user_dept_repo = user_dept_repo.clone();
                let operator = operator_owned.clone();
                async move {
                    // 0. 闸内权威重读（存活行）
                    let existing = dept_repo
                        .find_active_by_id_conn(txn, dept_id)
                        .await?
                        .ok_or_else(|| {
                            ServiceError::not_found(&crate::tr!("error.dept.not_found"))
                        })?;
                    if !crate::common::tenant::tenant_allowed(operator_tid, existing.tenant_id) {
                        return Err(ServiceError::forbidden(&crate::tr!(
                            "error.common.forbidden"
                        )));
                    }

                    // 1. 事务内重新检查子部门（存在性下推 SQL：只数行，不搬行）
                    // b475：sys_dept.del_flag 与 sys_user/sys_role 同为 `.char().default("0")`
                    // 无 NOT NULL——SQL 三值逻辑下 `eq("0")` 漏掉 NULL 存活子部门，
                    // 删父放行后 NULL 子部门成孤儿（b326 权威口径：NULL = 存活）。
                    let child_select = SysDept::find()
                        .filter(DeptColumn::ParentId.eq(dept_id))
                        .filter(crate::common::alive::del_flag_alive_condition(
                            DeptColumn::DelFlag,
                        ));
                    let child_count = dept_repo.base().count_conn(txn, child_select).await?;
                    if child_count > 0 {
                        return Err(ServiceError::bad_request(&crate::tr!(
                            "error.dept.has_children"
                        )));
                    }

                    // 2. 事务内重新检查角色关联
                    let role_count = SysRoleDept::find()
                        .filter(RoleDeptColumn::DeptId.eq(dept_id))
                        .count(txn)
                        .await?;
                    if role_count > 0 {
                        return Err(ServiceError::bad_request(&crate::tr!(
                            "error.dept.assigned_to_role"
                        )));
                    }

                    // 3. 事务内重新检查用户关联（§一.16：`sys_user` 的关联判定只需要"有没有"，
                    // 原先经 `find_many_conn` 把整行——含 `password` 摘要——读进内存再数长度）
                    let user_select = SysUser::find()
                        .filter(UserColumn::DeptId.eq(dept_id))
                        // b326 末轮：sys_user.del_flag 可空，NULL 存活用户必须计入
                        .filter(crate::common::alive::user_alive_condition());
                    let user_count = user_repo.base().count_conn(txn, user_select).await?;
                    if user_count > 0 {
                        return Err(ServiceError::bad_request(&crate::tr!(
                            "error.dept.has_users"
                        )));
                    }

                    // 审计合规域：变更前快照（取自闸内权威行，不用锁外旧快照）
                    let before_snapshot =
                        crate::common::audit_snapshot::snapshot_or_null(&existing, "delete_dept");
                    let snapshot_update_time = existing.update_time;
                    let am = SysDeptActiveModel {
                        del_flag: Set(Some("2".to_string())),
                        update_by: Set(Some(operator.clone())),
                        // b456：软删落删除时刻（回收站/到期清理的唯一依据）
                        update_time: Set(Some(crate::common::datetime::now_naive())),
                        ..Default::default()
                    };
                    let time_filter = match snapshot_update_time {
                        Some(t) => DeptColumn::UpdateTime.eq(t),
                        None => DeptColumn::UpdateTime.is_null(),
                    };
                    let changed = SysDept::update_many()
                        .set(am)
                        .filter(DeptColumn::DeptId.eq(dept_id))
                        .filter(time_filter)
                        .filter(crate::common::alive::del_flag_alive_condition(
                            DeptColumn::DelFlag,
                        ))
                        .exec(txn)
                        .await?;
                    if changed.rows_affected != 1 {
                        let alive = dept_repo.find_active_by_id_conn(txn, dept_id).await?;
                        return Err(if alive.is_some() {
                            ServiceError::bad_request(&crate::tr!("error.dept.conflict"))
                        } else {
                            ServiceError::not_found(&crate::tr!("error.dept.not_found"))
                        });
                    }

                    // 4. 多部门任职：物理清理该部门的兼职记录（sys_user_dept）——
                    // 兼职属弱关联（主部门才阻断删除），部门删除时自动解除兼职
                    user_dept_repo.delete_by_dept_id_conn(txn, dept_id).await?;

                    // 审计合规域：DELETE 变更留痕（同事务提交/回滚）
                    crate::service::sys_audit_change_service::audit_delete(
                        txn,
                        "sys_dept",
                        &dept_id.to_string(),
                        &before_snapshot,
                        None, // delete_dept 签名仅携带操作人用户名，ID 由回查补齐
                        Some(operator.as_str()),
                    )
                    .await?;

                    Ok(())
                }
                .boxed()
            })
            .await
            .map_err(Self::map_dept_tx_error)?;
        Ok(())
    }

    /// 部门下拉树（TreeSelect 格式，对齐前端 treeselect 接口）
    ///
    /// 返回 `{ id, label, disabled, children }` 结构，用于下拉选择场景。
    /// disabled = status != "0"（停用状态禁用选择）。
    /// P0-6：`operator_user_id` 传入时先应用 data_scope 过滤，防止旁路枚举全部部门。
    pub async fn build_dept_tree_select(
        &self,
        operator_user_id: Option<i64>,
        tenant_scope: Option<i64>,
    ) -> Result<Vec<TreeSelectVo>, ServiceError> {
        // 统一复用 list_depts：同时应用租户过滤与 data_scope 过滤
        // （此前 None 分支直接 find_active_all() 丢弃 tenant_scope，导致跨租户泄漏）
        let list = self
            .list_depts(DeptQueryDto::default(), operator_user_id, tenant_scope)
            .await?;
        let tree = build_dept_tree_select(&list, 0);
        Ok(tree)
    }

    /// 根据 user_id 查询用户所属部门名称（操作日志中间件用）
    ///
    /// 流程：sys_user.dept_id → sys_dept.dept_name
    /// 用户或部门不存在时返回空字符串（不阻断日志写入）
    pub async fn get_dept_name_by_user_id(&self, user_id: i64) -> Result<String, ServiceError> {
        use crate::entity::sys_user::Entity as SysUser;

        // 1. 查询用户的 dept_id
        let user = SysUser::find_by_id(user_id)
            .one(self.db())
            .await
            .map_err(ServiceError::from)?;
        let Some(user) = user else {
            return Ok(String::new());
        };
        let Some(dept_id) = user.dept_id else {
            return Ok(String::new());
        };

        // 2. 查询部门名称
        let dept = self.dept_repo.base().find_by_id(dept_id).await?;
        match dept {
            Some(d) if d.del_flag.as_deref() != Some("2") => Ok(d.dept_name),
            _ => Ok(String::new()),
        }
    }

    // ==================== 异步导入（b638） ====================

    /// 部门异步导入（b638）：按「上级部门路径」+「部门名称」定位同一租户层内的部门。
    ///
    /// 语义边界：
    /// - 只操作操作者自身租户层（租户操作者=本租户，平台操作者=平台根层 `tenant_id=0`），
    ///   跨层父路径一律解析不到（不提供跨租户写入面）；
    /// - 文件内支持父行后置（按路径拓扑排序执行，失败行仍按物理行号回报）；
    /// - 已存在同路径部门且开启覆盖更新时，仅更新顺序/负责人/电话/邮箱/状态，
    ///   不改部门名称、父级与 ancestors（导入不做移动/改键，避免污染子树祖先链）；
    /// - 整批持有与 add/edit/delete 同一把 `dept_tree_key` 树闸；逐行写入与同事务审计。
    pub async fn import_depts(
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
        let (rows, source_errors) = parse_and_validate_dept_import_rows(&raw_rows)
            .map_err(|msg| ServiceError::bad_request(&msg))?;
        let mut error_list = source_errors;
        let valid_rows = dedupe_dept_rows(rows, &mut error_list);
        if valid_rows.is_empty() {
            error_list.sort_by_key(|e| e.row_num);
            return Ok(ImportResultVo {
                success: 0,
                error_list,
            });
        }
        let key = crate::common::write_guard::dept_tree_key(operator_tid);
        let operator_owned = operator.to_string();
        crate::common::write_guard::with_write_guard(
            &self.store,
            &key,
            DEPT_TREE_LOCK_TTL_SECS,
            || ServiceError::new(429, crate::tr!("error.common.concurrent_conflict")),
            self.import_depts_locked(
                valid_rows,
                error_list,
                update_support,
                &operator_owned,
                operator_user_id,
                operator_tid,
            ),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn import_depts_locked(
        &self,
        valid_rows: Vec<DeptImportRow>,
        mut error_list: Vec<ImportErrorItem>,
        update_support: bool,
        operator: &str,
        operator_user_id: i64,
        operator_tid: i64,
    ) -> Result<ImportResultVo, ServiceError> {
        let existing_rows = self.dept_repo.find_active_all(Some(operator_tid)).await?;
        let paths = compute_dept_paths(&existing_rows);
        let mut existing_by_path: HashMap<String, Vec<SysDeptModel>> = HashMap::new();
        for model in &existing_rows {
            if let Some(path) = paths.get(&model.dept_id) {
                existing_by_path
                    .entry(path.clone())
                    .or_default()
                    .push(model.clone());
            }
        }
        let mut ambiguous_paths: HashSet<String> = HashSet::new();
        let mut path_info: HashMap<String, (i64, String)> = HashMap::new();
        let mut known_paths: HashSet<String> = HashSet::new();
        for (path, models) in &existing_by_path {
            if models.len() == 1 {
                let m = &models[0];
                known_paths.insert(path.clone());
                path_info.insert(
                    path.clone(),
                    (
                        m.dept_id,
                        m.ancestors.clone().unwrap_or_else(|| "0".to_string()),
                    ),
                );
            } else {
                ambiguous_paths.insert(path.clone());
            }
        }

        let mut plans: Vec<DeptImportPlan> = Vec::new();
        let mut pending = valid_rows;
        loop {
            if pending.is_empty() {
                break;
            }
            let mut progressed = false;
            let mut next_pending = Vec::new();
            for row in pending {
                if let Some(parent_path) = row.parent_path.as_deref() {
                    if ambiguous_paths.contains(parent_path) {
                        error_list.push(ImportErrorItem {
                            row_num: row.row_num,
                            error: crate::tr!(
                                "error.task.import_duplicate_record_ambiguous",
                                field = crate::service::import_parse::field_label(
                                    "上级部门路径",
                                    "Parent Dept Path"
                                ),
                                value = parent_path
                            )
                            .to_string(),
                        });
                        progressed = true;
                        continue;
                    }
                    if !known_paths.contains(parent_path) {
                        next_pending.push(row);
                        continue;
                    }
                }
                progressed = true;
                match existing_by_path.get(&row.full_path) {
                    Some(models) if models.len() > 1 => {
                        error_list.push(ImportErrorItem {
                            row_num: row.row_num,
                            error: crate::tr!(
                                "error.task.import_duplicate_record_ambiguous",
                                field = crate::service::import_parse::field_label(
                                    "部门路径",
                                    "Dept Path"
                                ),
                                value = row.full_path
                            )
                            .to_string(),
                        });
                    }
                    Some(models) => {
                        let target = models[0].clone();
                        if !crate::common::tenant::tenant_allowed(operator_tid, target.tenant_id) {
                            error_list.push(ImportErrorItem {
                                row_num: row.row_num,
                                error: crate::tr!(
                                    "error.task.import_row_forbidden",
                                    value = row.full_path
                                )
                                .to_string(),
                            });
                        } else if !update_support {
                            error_list.push(ImportErrorItem {
                                row_num: row.row_num,
                                error: crate::tr!(
                                    "error.task.import_duplicate_record",
                                    field = crate::service::import_parse::field_label(
                                        "部门路径",
                                        "Dept Path"
                                    ),
                                    value = row.full_path
                                )
                                .to_string(),
                            });
                        } else {
                            plans.push(DeptImportPlan::Update(row, Box::new(target)));
                        }
                    }
                    None => {
                        known_paths.insert(row.full_path.clone());
                        plans.push(DeptImportPlan::Insert(row));
                    }
                }
            }
            if next_pending.is_empty() {
                break;
            }
            if !progressed {
                for row in next_pending {
                    let parent_path = row.parent_path.unwrap_or_default();
                    error_list.push(ImportErrorItem {
                        row_num: row.row_num,
                        error: crate::tr!(
                            "error.task.import_parent_not_found",
                            value = parent_path
                        )
                        .to_string(),
                    });
                }
                break;
            }
            pending = next_pending;
        }

        let success = if plans.is_empty() {
            0
        } else {
            let dept_repo = self.dept_repo.clone();
            let operator_owned = operator.to_string();
            let plans_for_tx = plans.clone();
            let path_info_for_tx = path_info.clone();
            let operator_tid_owned = operator_tid;
            self.db()
                .transaction::<_, u32, ServiceError>(move |txn| {
                    let dept_repo = dept_repo.clone();
                    let plans_inner = plans_for_tx.clone();
                    let mut path_info = path_info_for_tx.clone();
                    let operator_owned = operator_owned.clone();
                    Box::pin(async move {
                        let mut success = 0u32;
                        for plan in plans_inner {
                            let now = crate::common::datetime::now_naive();
                            match plan {
                                DeptImportPlan::Insert(row) => {
                                    let (parent_id, parent_ancestors) =
                                        match row.parent_path.as_deref() {
                                            Some(pp) => {
                                                path_info.get(pp).cloned().ok_or_else(|| {
                                                    ServiceError::internal(&crate::tr!(
                                                        "error.common.tx_failed"
                                                    ))
                                                })?
                                            }
                                            None => (0i64, "0".to_string()),
                                        };
                                    let ancestors = if parent_id == 0 {
                                        "0".to_string()
                                    } else {
                                        format!("{parent_ancestors},{parent_id}")
                                    };
                                    if ancestors.chars().count() > 500 {
                                        return Err(ServiceError::bad_request(&crate::tr!(
                                            "error.task.import_field_too_long",
                                            field = crate::service::import_parse::field_label(
                                                "部门层级",
                                                "Dept Ancestors"
                                            ),
                                            max = 500
                                        )));
                                    }
                                    let am = SysDeptActiveModel {
                                        tenant_id: Set(operator_tid_owned),
                                        parent_id: Set(Some(parent_id)),
                                        ancestors: Set(Some(ancestors.clone())),
                                        dept_name: Set(row.dept_name),
                                        order_num: Set(Some(row.order_num)),
                                        leader: Set(row.leader),
                                        phone: Set(row.phone),
                                        email: Set(row.email),
                                        status: Set(Some(row.status)),
                                        create_by: Set(Some(operator_owned.clone())),
                                        create_time: Set(Some(now)),
                                        update_by: Set(Some(operator_owned.clone())),
                                        update_time: Set(Some(now)),
                                        del_flag: Set(Some("0".to_string())),
                                        ..Default::default()
                                    };
                                    let model = dept_repo.base().insert_conn(txn, am).await?;
                                    crate::service::sys_audit_change_service::audit_insert(
                                        txn,
                                        "sys_dept",
                                        &model.dept_id.to_string(),
                                        &model,
                                        Some(operator_user_id),
                                        Some(operator_owned.as_str()),
                                    )
                                    .await?;
                                    path_info.insert(row.full_path, (model.dept_id, ancestors));
                                    success += 1;
                                }
                                DeptImportPlan::Update(row, existing) => {
                                    let before_snapshot =
                                        crate::common::audit_snapshot::snapshot_or_null(
                                            existing.as_ref(),
                                            "import_depts",
                                        );
                                    let snapshot_update_time = existing.update_time;
                                    let dept_id = existing.dept_id;
                                    let am = SysDeptActiveModel {
                                        order_num: Set(Some(row.order_num)),
                                        leader: Set(row.leader),
                                        phone: Set(row.phone),
                                        email: Set(row.email),
                                        status: Set(Some(row.status)),
                                        update_by: Set(Some(operator_owned.clone())),
                                        update_time: Set(Some(now)),
                                        ..Default::default()
                                    };
                                    let time_filter = match snapshot_update_time {
                                        Some(t) => DeptColumn::UpdateTime.eq(t),
                                        None => DeptColumn::UpdateTime.is_null(),
                                    };
                                    let changed = SysDept::update_many()
                                        .set(am)
                                        .filter(DeptColumn::DeptId.eq(dept_id))
                                        .filter(time_filter)
                                        .filter(crate::common::alive::del_flag_alive_condition(
                                            DeptColumn::DelFlag,
                                        ))
                                        .exec(txn)
                                        .await?;
                                    if changed.rows_affected != 1 {
                                        let alive =
                                            dept_repo.find_active_by_id_conn(txn, dept_id).await?;
                                        return Err(if alive.is_some() {
                                            ServiceError::bad_request(&crate::tr!(
                                                "error.dept.conflict"
                                            ))
                                        } else {
                                            ServiceError::not_found(&crate::tr!(
                                                "error.dept.not_found"
                                            ))
                                        });
                                    }
                                    let saved = dept_repo
                                        .find_active_by_id_conn(txn, dept_id)
                                        .await?
                                        .ok_or_else(|| {
                                            ServiceError::not_found(&crate::tr!(
                                                "error.dept.not_found"
                                            ))
                                        })?;
                                    crate::service::sys_audit_change_service::audit_update(
                                        txn,
                                        "sys_dept",
                                        &saved.dept_id.to_string(),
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
                .map_err(Self::map_dept_tx_error)?
        };

        error_list.sort_by_key(|e| e.row_num);
        Ok(ImportResultVo {
            success,
            error_list,
        })
    }

    // ==================== 内部辅助方法 ====================

    /// 防环校验：判断 candidate_parent_id 是否是 dept_id 的后代节点
    ///
    /// N+1 优化：利用 sys_dept.ancestors 字段（CSV 格式 "0,100,101"），
    /// 一次查询 candidate_parent_id 的记录，检查其 ancestors 是否包含 dept_id。
    /// 若包含，则 candidate_parent_id 是 dept_id 的后代，形成环。
    /// 复杂度从 O(N) 次 DB 查询降为 O(1)。
    async fn is_descendant(
        &self,
        dept_id: i64,
        candidate_parent_id: i64,
    ) -> Result<bool, ServiceError> {
        if candidate_parent_id == 0 {
            return Ok(false);
        }
        if candidate_parent_id == dept_id {
            return Ok(true);
        }
        // O(1) 查询：读取 candidate_parent_id 的 ancestors 字段
        let dept = self
            .dept_repo
            .base()
            .find_by_id(candidate_parent_id)
            .await?
            .ok_or_else(|| {
                ServiceError::not_found(&crate::tr!(
                    "error.dept.id_not_found",
                    id = candidate_parent_id
                ))
            })?;
        // ancestors 字段包含 candidate_parent_id 的所有祖先 ID
        // 若 dept_id 在其中，说明 candidate_parent_id 是 dept_id 的后代
        if let Some(ref ancestors) = dept.ancestors
            && ancestor_contains(ancestors, dept_id)
        {
            return Ok(true);
        }
        // ancestors 不包含 dept_id，或者 ancestors 为空（根节点）
        Ok(false)
    }
}

#[derive(Debug, Clone)]
enum DeptImportPlan {
    Insert(DeptImportRow),
    Update(DeptImportRow, Box<SysDeptModel>),
}

#[derive(Debug, Clone)]
struct DeptImportRow {
    row_num: u32,
    dept_name: String,
    parent_path: Option<String>,
    full_path: String,
    order_num: i32,
    leader: Option<String>,
    phone: Option<String>,
    email: Option<String>,
    status: String,
}

fn dept_import_col(header: &str) -> Option<&'static str> {
    match header {
        "部门名称" | "名称" => Some("dept_name"),
        "上级部门路径" | "上级部门" | "父部门路径" | "父部门" => {
            Some("parent_path")
        }
        "显示顺序" | "排序" | "排序号" => Some("order_num"),
        "负责人" => Some("leader"),
        "联系电话" | "电话" | "手机号" => Some("phone"),
        "邮箱" | "电子邮箱" => Some("email"),
        "状态" => Some("status"),
        _ => match header.to_ascii_lowercase().as_str() {
            "dept name" | "dept_name" | "name" => Some("dept_name"),
            "parent dept path" | "parent path" | "parent_path" | "parent" => Some("parent_path"),
            "sort" | "order" | "order_num" | "order num" => Some("order_num"),
            "leader" => Some("leader"),
            "phone" | "phone number" => Some("phone"),
            "email" | "e-mail" => Some("email"),
            "status" => Some("status"),
            _ => None,
        },
    }
}

/// 部门导入模板（双语表头 + 示例行）。上级部门路径可选；路径段以 `/` 分隔。
pub fn build_dept_import_template(locale_zh: bool) -> Result<Vec<u8>, crate::common::AppError> {
    use crate::common::excel::{ImportColumn, build_import_template_bytes};
    let columns = [
        ImportColumn {
            header: ("部门名称", "Dept Name"),
            sample: if locale_zh {
                "示例部门"
            } else {
                "Sample Dept"
            },
            width: 22.0,
        },
        ImportColumn {
            header: ("上级部门路径", "Parent Dept Path"),
            sample: if locale_zh {
                "总部/研发部"
            } else {
                "Headquarters/R&D"
            },
            width: 28.0,
        },
        ImportColumn {
            header: ("显示顺序", "Sort"),
            sample: "1",
            width: 10.0,
        },
        ImportColumn {
            header: ("负责人", "Leader"),
            sample: if locale_zh { "张三" } else { "Alice" },
            width: 16.0,
        },
        ImportColumn {
            header: ("联系电话", "Phone"),
            sample: "13800138000",
            width: 16.0,
        },
        ImportColumn {
            header: ("邮箱", "Email"),
            sample: "dept@example.com",
            width: 24.0,
        },
        ImportColumn {
            header: ("状态", "Status"),
            sample: if locale_zh { "正常" } else { "Enabled" },
            width: 10.0,
        },
    ];
    build_import_template_bytes(&crate::tr!("excel.sheet.dept_import"), &columns, locale_zh)
}

fn normalize_dept_parent_path(raw: Option<String>) -> Result<Option<String>, String> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let mut parts = Vec::new();
    for part in raw.split('/') {
        let seg = crate::utils::text_norm::trim_identity(part);
        if seg.is_empty() {
            return Err(crate::tr!(
                "error.task.import_invalid_path",
                field =
                    crate::service::import_parse::field_label("上级部门路径", "Parent Dept Path")
            )
            .to_string());
        }
        crate::service::import_parse::ensure_chars_range(
            seg,
            2,
            30,
            "上级部门路径",
            "Parent Dept Path",
        )?;
        parts.push(seg.to_string());
    }
    Ok(Some(parts.join("/")))
}

fn parse_and_validate_dept_import_rows(
    raw_rows: &[Vec<String>],
) -> Result<(Vec<DeptImportRow>, Vec<ImportErrorItem>), String> {
    let idx = crate::service::import_parse::resolve_headers(
        raw_rows,
        dept_import_col,
        &[("dept_name", "部门名称", "Dept Name")],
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
        match validate_dept_import_row(row_num, row, &idx) {
            Ok(r) => valid.push(r),
            Err(e) => errors.push(ImportErrorItem { row_num, error: e }),
        }
    }
    Ok((valid, errors))
}

fn validate_dept_import_row(
    row_num: u32,
    row: &[String],
    idx: &HashMap<&'static str, usize>,
) -> Result<DeptImportRow, String> {
    use crate::service::import_parse as ip;
    let dept_name = ip::required_text(
        ip::cell(row, idx.get("dept_name").copied()),
        "部门名称",
        "Dept Name",
    )?;
    if dept_name.contains('/') {
        return Err(crate::tr!(
            "error.task.import_invalid_path",
            field = ip::field_label("部门名称", "Dept Name")
        )
        .to_string());
    }
    ip::ensure_chars_range(&dept_name, 2, 30, "部门名称", "Dept Name")?;
    let parent_path = normalize_dept_parent_path(ip::cell(row, idx.get("parent_path").copied()))?;
    let full_path = match &parent_path {
        Some(p) => format!("{p}/{dept_name}"),
        None => dept_name.clone(),
    };
    ip::ensure_max_chars(&full_path, 500, "部门路径", "Dept Path")?;
    if full_path.split('/').count() > 30 {
        return Err(crate::tr!(
            "error.task.import_field_too_long",
            field = ip::field_label("部门层级", "Dept Depth"),
            max = 30
        )
        .to_string());
    }
    let order_num = ip::parse_sort(
        ip::cell(row, idx.get("order_num").copied()),
        "显示顺序",
        "Sort",
    )?;
    let leader = ip::optional_text(ip::cell(row, idx.get("leader").copied()));
    if let Some(leader) = leader.as_deref() {
        ip::ensure_chars_range(leader, 1, 20, "负责人", "Leader")?;
    }
    let phone = ip::optional_text(ip::cell(row, idx.get("phone").copied()));
    if let Some(phone) = phone.as_deref() {
        ip::ensure_max_chars(phone, 11, "联系电话", "Phone")?;
        crate::common::contact::validate_phone_by_region(&Some(phone.to_string()), &None)
            .map_err(|e| e.message)?;
    }
    let email = ip::optional_text(ip::cell(row, idx.get("email").copied()));
    if let Some(email) = email.as_deref() {
        ip::ensure_max_chars(email, 50, "邮箱", "Email")?;
        if !crate::common::contact::is_valid_email(email) {
            return Err(crate::tr!("error.user.email_invalid").to_string());
        }
    }
    let status = ip::parse_status(ip::cell(row, idx.get("status").copied()), "状态", "Status")?;
    Ok(DeptImportRow {
        row_num,
        dept_name,
        parent_path,
        full_path,
        order_num,
        leader,
        phone,
        email,
        status,
    })
}

fn dedupe_dept_rows(
    rows: Vec<DeptImportRow>,
    errors: &mut Vec<ImportErrorItem>,
) -> Vec<DeptImportRow> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for row in rows {
        if !seen.insert(row.full_path.clone()) {
            errors.push(ImportErrorItem {
                row_num: row.row_num,
                error: crate::tr!(
                    "error.task.import_duplicate_in_file",
                    field = crate::service::import_parse::field_label("部门路径", "Dept Path"),
                    value = row.full_path
                )
                .to_string(),
            });
        } else {
            out.push(row);
        }
    }
    out
}

/// 预检（b638）：解析 + 行级校验 + 批内完整部门路径重复检查（不触库）。
pub fn precheck_dept_import_xlsx(xlsx_bytes: &[u8]) -> Result<ImportPrecheckVo, ServiceError> {
    let raw_rows = crate::common::excel::read_xlsx_rows_limited(
        xlsx_bytes,
        crate::common::excel::MAX_IMPORT_ROWS,
    )
    .map_err(|e| ServiceError::bad_request(&e.message))?;
    let (rows, mut error_list) = parse_and_validate_dept_import_rows(&raw_rows)
        .map_err(|msg| ServiceError::bad_request(&msg))?;
    let total_rows = (rows.len() + error_list.len()) as u32;
    let valid_rows = dedupe_dept_rows(rows, &mut error_list);
    error_list.sort_by_key(|e| e.row_num);
    Ok(ImportPrecheckVo {
        total_rows,
        valid_rows: valid_rows.len() as u32,
        invalid_rows: error_list.len() as u32,
        error_list,
    })
}

/// 由存活部门行计算完整路径（父链 -> `a/b/c`）；孤儿/成环行回退到自身名称，绝不无限递归。
fn compute_dept_paths(rows: &[SysDeptModel]) -> HashMap<i64, String> {
    let by_id: HashMap<i64, &SysDeptModel> = rows.iter().map(|m| (m.dept_id, m)).collect();
    let mut cache: HashMap<i64, String> = HashMap::new();
    for model in rows {
        let mut visiting = HashSet::new();
        let path = compute_dept_path_inner(model.dept_id, &by_id, &mut cache, &mut visiting);
        cache.insert(model.dept_id, path);
    }
    cache
}

fn compute_dept_path_inner(
    id: i64,
    by_id: &HashMap<i64, &SysDeptModel>,
    cache: &mut HashMap<i64, String>,
    visiting: &mut HashSet<i64>,
) -> String {
    if let Some(path) = cache.get(&id) {
        return path.clone();
    }
    let Some(model) = by_id.get(&id) else {
        return String::new();
    };
    let name = crate::utils::text_norm::trim_identity(&model.dept_name).to_string();
    if !visiting.insert(id) {
        return name;
    }
    let parent_id = model.parent_id.unwrap_or(0);
    let path = if parent_id > 0 && by_id.contains_key(&parent_id) {
        let parent = compute_dept_path_inner(parent_id, by_id, cache, visiting);
        if parent.is_empty() {
            name
        } else {
            format!("{parent}/{name}")
        }
    } else {
        name
    };
    visiting.remove(&id);
    cache.insert(id, path.clone());
    path
}

// ==================== 模块级辅助函数 ====================

/// 判断 ancestors 字符串中是否包含指定的部门 ID
///
/// ancestors 格式: "0,100,101"
fn ancestor_contains(ancestors: &str, id: i64) -> bool {
    ancestors
        .split(',')
        .filter_map(|s| s.trim().parse::<i64>().ok())
        .any(|x| x == id)
}

/// 递归更新子部门 ancestors（父部门变更时调用，事务上下文）
///
/// 找出所有 ancestors 中包含 dept_id 的后代部门，
/// 将其 ancestors 中的 old_ancestors 前缀替换为 new_ancestors。
///
/// DB-25：使用单条 SQL 批量更新后代部门的 ancestors，消除 N+1 查询。
///
/// 原实现先 SELECT 后循环 UPDATE（N 个后代 = N+1 次 DB 交互），
/// 现改为单条 UPDATE 完成，性能从 O(N) 降为 O(1)。
///
/// b329 P0 修复：旧实现用 `REPLACE(ancestors, old, new)` 做**全局子串替换**——
/// WHERE 的 `%,dept_id,%` 虽精确筛出了后代（避免 "1" 误匹配 "100"），但 SET 会把
/// 后代 ancestors 里**每一处** old 子串都替换。移动顶层部门（old="0" → new="0,5"）时，
/// 后代 "0,2,10" 变成 "0,5,2,1**0,5**"（"10" 里的 0 也被换）⇒ 祖先链损坏，
/// 而 ancestors 是数据范围/树查询的事实源，损坏后子树归属错乱且已随事务提交。
///
/// 正确口径：祖先链是**有序前缀串**——所有后代的 ancestors 必以 old_ancestors
/// 开头（子的 = old + "," + dept_id，孙 = 子 + "," + ...）。因此只需替换**前缀**：
/// 用 `new_ancestors || SUBSTRING(ancestors, LENGTH(old)+1)` 拼出"新前缀 + 旧后缀"，
/// 后缀原样保留，不会误伤中间的相同子串。
///
/// 多数据库兼容：MySQL `CONCAT` + `CHAR_LENGTH`，PG/SQLite `||` + `LENGTH`。
async fn update_children_ancestors_conn<C: ConnectionTrait>(
    conn: &C,
    _dept_repo: &SysDeptRepository,
    dept_id: i64,
    old_ancestors: &str,
    new_ancestors: &str,
) -> Result<(), sea_orm::DbErr> {
    let backend = conn.get_database_backend();
    let pattern = format!("%,{},%", dept_id);
    // SUBSTRING 从 LENGTH(old)+1 开始取剩余部分（即 old 前缀之后的内容），
    // 与新前缀拼接 —— 只换前缀，不动中间任何同名子串。
    let sql = match backend {
        DatabaseBackend::MySql => {
            r#"UPDATE sys_dept
            SET ancestors = CONCAT(?, SUBSTRING(ancestors, CHAR_LENGTH(?) + 1))
            WHERE (del_flag IS NULL OR del_flag = '0') AND dept_id <> ? AND CONCAT(',', ancestors, ',') LIKE ?"#
        }
        _ => {
            r#"UPDATE sys_dept
            SET ancestors = $1 || SUBSTRING(ancestors, LENGTH($2) + 1)
            WHERE (del_flag IS NULL OR del_flag = '0') AND dept_id <> $3 AND (',' || ancestors || ',') LIKE $4"#
        }
    };
    let stmt = Statement::from_sql_and_values(
        backend,
        sql,
        [
            new_ancestors.into(),
            old_ancestors.into(),
            dept_id.into(),
            pattern.into(),
        ],
    );
    conn.execute_raw(stmt).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    /// 生产码切片（剔除本测试模块）：needle 若按全文匹配会被测试源码自己喂饱（AGENTS ㊴）。
    fn production_src() -> &'static str {
        let src = include_str!("sys_dept_service.rs");
        let cut = src
            .find("\n#[cfg(test)]\nmod tests {")
            .expect("测试模块边界必须存在");
        &src[..cut]
    }

    /// b326 末轮铁律3/4 形状锁：本 service 的生产码不得再用
    /// `UserColumn::DelFlag.eq("0")` 判存活——`sys_user.del_flag` 可空，
    /// SQL 三值逻辑下 NULL 存活用户被整类漏掉（删部门前数用户 ⇒ dept_id 成孤儿）。
    /// 反例夹具喂旧字面串必须判红，证明判据可证伪而非恒真绿。
    #[test]
    fn no_legacy_user_del_flag_eq_zero_in_production() {
        const NEEDLE: &str = "UserColumn::DelFlag.eq(\"0\")";
        let prod = crate::common::prod_scan::prod_file(
            "src/service/sys_dept_service.rs",
            &crate::common::prod_scan::Scan::default(),
        )
        .text();
        assert_eq!(
            prod.matches(NEEDLE).count(),
            0,
            "生产码不得再用 {NEEDLE} 判存活（NULL del_flag 用户会被漏）"
        );
        assert!(
            prod.matches("crate::common::alive::user_alive_condition()")
                .count()
                >= 1,
            "删部门前数用户必须接共享构造器"
        );
        // 反例夹具：判据必须能抓到旧字面串（否则本锁测不出缺陷）
        let bad = format!("let user_select = SysUser::find().filter({NEEDLE});");
        assert_eq!(
            bad.matches(NEEDLE).count(),
            1,
            "反例夹具必须恰好含一处旧判据"
        );
        assert!(!prod.contains(&bad), "真树不得含合成反例");
    }

    /// 接线反查：部门树**四写口同闸**（b348 three writers + b638 import_depts）。
    ///
    /// add（防环/父行校验与插入互斥）、edit（防环）、import_depts（整批拓扑建树/覆盖更新）走
    /// `with_write_guard` 同键；delete 经 `acquire_named_lock` 持同一把树键（长函数中途持锁形态）；
    /// 键必须由 `dept_tree_key` 单点派生（分片：按目标部门所属租户）。
    #[test]
    fn dept_tree_writers_share_one_guard_key() {
        let src = production_src();
        assert_eq!(
            src.matches("edit_dept_locked(").count(),
            2,
            "edit 闸内实现只允许定义 + edit_dept 一处调用"
        );
        assert_eq!(
            src.matches("add_dept_locked(").count(),
            2,
            "b348：add 闸内实现只允许定义 + add_dept 一处调用"
        );
        assert_eq!(
            src.matches("with_write_guard(").count(),
            3,
            "with_write_guard 只允许在 add_dept/edit_dept/import_depts 里各抢一次"
        );
        assert_eq!(
            src.matches("dept_tree_key(").count(),
            4,
            "b638：树键四写口（add/edit/delete/import）必须由 dept_tree_key 单点派生"
        );
        assert_eq!(
            src.matches("acquire_named_lock(").count(),
            1,
            "b348：delete 经 acquire_named_lock 持树键（与 edit 的 with_write_guard 同键互斥）"
        );

        let start = src
            .find("pub async fn edit_dept(")
            .expect("edit_dept 必须存在");
        let end = src[start..]
            .find("/// [`Self::edit_dept`] 的闸内实现")
            .expect("edit_dept 与闸内实现的边界必须存在")
            + start;
        let body = &src[start..end];
        assert!(
            body.len() > 400,
            "edit_dept 函数体切片异常（长度 {}）",
            body.len()
        );
        assert!(
            body.contains("with_write_guard("),
            "抢锁必须发生在 edit_dept 内"
        );
        assert!(
            body.contains("dept_tree_key(lock_tid)"),
            "锁键必须按目标部门所属租户分片"
        );
        // b348：delete 的树键必须按**被删部门**所属租户分片（与 edit 同一分片域）
        let del_start = src
            .find("pub async fn delete_dept(")
            .expect("delete_dept 必须存在");
        let del_body = &src[del_start..];
        assert!(
            del_body.contains("dept_tree_key(existing.tenant_id)"),
            "delete 的树键必须按被删部门所属租户分片（与 edit 同域互斥）"
        );
        assert!(
            del_body.contains("acquire_named_lock("),
            "delete 必须持树键（此前无任何树闸 ⇒ 换父校验与删父交错留幽灵节点）"
        );
    }

    /// b330 P0：祖先链改写必须**只换前缀**，不得用全局 REPLACE。
    /// 旧形态 `REPLACE(ancestors, old, new)` 会把后代 ancestors 中间的相同子串
    /// 也换掉（移动顶层部门 old="0"→new="0,5" 时，"0,2,10" 变 "0,5,2,1**0,5**"）。
    #[test]
    fn ancestors_rewrite_replaces_prefix_only_never_global_substring() {
        let src = production_src();
        // 生产段不得再有全局 REPLACE 的 **SQL 语句**（只查 SET 子句形态，
        // 不查裸 "REPLACE(ancestors" ——后者会出现在本函数讲历史缺陷的注释里，
        // 按字面匹配会自证成假红，AGENTS ㊴）。
        assert!(
            !src.contains("SET ancestors = REPLACE("),
            "发现全局 REPLACE 的 SET 子句：会把后代祖先链里的同名子串一起换掉"
        );
        // 两种方言分支都必须用 SUBSTRING(ancestors, LENGTH/CHAR_LENGTH(old)+1) 保留后缀
        // 下限断言（≥2）而非精确等于：SQL 两分支各一处，注释里复述该片段也会命中，
        // 用 == 2 会被自己的文档喂饱；下限仍能拦住"某个分支漏改/扫描器失效"。
        assert!(
            src.matches("SUBSTRING(ancestors,").count() >= 2,
            "MySQL / PG-SQLite 两分支都必须用 SUBSTRING 截取旧后缀"
        );
        assert!(
            src.contains("LENGTH($2) + 1"),
            "PG/SQLite 分支前缀长度判据缺失"
        );
        assert!(
            src.contains("CHAR_LENGTH(?) + 1"),
            "MySQL 分支前缀长度判据缺失"
        );
        // 合成双向：旧 SET 子句形态若被写回，本判据要能抓到
        let bad = "SET ancestors = REPLACE(ancestors, $1, $2)";
        assert!(
            bad.contains("SET ancestors = REPLACE("),
            "合成反例必须被识别"
        );
        assert!(!src.contains(bad), "真树不得含合成反例形态");
    }

    /// 真 SQLite 行为回归：移动顶层部门后，所有后代祖先链只换前缀、后缀逐字保留。
    #[tokio::test(flavor = "current_thread")]
    async fn moving_root_department_rewrites_descendant_ancestors_without_corruption() {
        use sea_orm::{ConnectionTrait, Database, DatabaseBackend, Statement};
        let db = Database::connect("sqlite::memory:")
            .await
            .expect("内存库可连");
        db.execute_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            "CREATE TABLE sys_dept (dept_id INTEGER PRIMARY KEY, ancestors TEXT, del_flag TEXT)"
                .to_string(),
        ))
        .await
        .expect("建表");
        // 顶层 A(id=2, ancestors="0") 的后代：id=10(ancestors="0,2")、id=20(ancestors="0,2,10")。
        // "10"/"20" 里都含字符 '0'——旧 REPLACE 形态会把这些 '0' 也替换成 "0,5"。
        for (id, anc) in [(2, "0"), (10, "0,2"), (20, "0,2,10")] {
            db.execute_raw(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "INSERT INTO sys_dept (dept_id, ancestors, del_flag) VALUES (?, ?, '0')",
                [id.into(), anc.into()],
            ))
            .await
            .expect("插入后代");
        }
        // 把顶层 A 移到 B(id=5) 下：old="0" → new="0,5"
        super::update_children_ancestors_conn(
            &db,
            &super::SysDeptRepository::new(db.clone()),
            2,
            "0",
            "0,5",
        )
        .await
        .expect("祖先链改写成功");

        let found = db
            .query_all_raw(Statement::from_string(
                DatabaseBackend::Sqlite,
                "SELECT dept_id, ancestors FROM sys_dept ORDER BY dept_id".to_string(),
            ))
            .await
            .expect("回读后代祖先链");
        let ancestors_of = |idx: usize| -> String {
            found[idx]
                .try_get::<String>("", "ancestors")
                .expect("ancestors 列可读")
        };
        assert_eq!(ancestors_of(1), "0,5,2", "直接子部门的祖先链必须只换前缀");
        assert_eq!(
            ancestors_of(2),
            "0,5,2,10",
            "孙部门 id 含 '0' 时后缀必须逐字保留（旧 REPLACE 会变成 0,5,2,10,5）"
        );
    }

    /// b475：`sys_dept.del_flag` 可空——NULL 存活子部门必须计入删除前的子部门计数
    /// （`eq("0")` 在 SQL 三值逻辑下漏 NULL ⇒ 删父放行后 NULL 子部门成孤儿）。
    /// 反向控制：子部门真软删（'2'）后父部门必须可删，证明判据活性。
    #[tokio::test]
    async fn dept_delete_counts_null_del_flag_children_as_alive() {
        use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};

        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        db.execute_unprepared(
            "INSERT INTO sys_dept (dept_id, parent_id, dept_name, del_flag, tenant_id) \
             VALUES (92001, 0, 'b475父', '0', 0)",
        )
        .await
        .expect("插父部门");
        // 存量形态：del_flag 为 NULL 的存活子部门（迁移库默认 '0'，直接 UPDATE 注入 NULL）
        db.execute_unprepared(
            "INSERT INTO sys_dept (dept_id, parent_id, dept_name, del_flag, tenant_id) \
             VALUES (92002, 92001, 'b475NULL子', NULL, 0)",
        )
        .await
        .expect("插 NULL 子部门");

        // 旧判据会漏 NULL：共享谓词必须命中（真库对账，零 mock）
        let alive_count = crate::common::raw_cell::aggregate_count(
            db.query_one_raw(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                format!(
                    "SELECT COUNT(*) AS c FROM sys_dept WHERE parent_id = 92001 AND {}",
                    crate::common::alive::USER_ALIVE_SQL
                ),
                [],
            ))
            .await
            .expect("存活子部门计数"),
            "c",
        )
        .expect("读 c");
        assert_eq!(
            alive_count, 1,
            "NULL del_flag 的子部门必须被存活判据计入（eq(\"0\") 会漏）"
        );

        // 反向控制：子部门真软删后计数归零（判据活性，不是恒真）
        db.execute_unprepared("UPDATE sys_dept SET del_flag = '2' WHERE dept_id = 92002")
            .await
            .expect("软删子部门");
        let after = crate::common::raw_cell::aggregate_count(
            db.query_one_raw(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                format!(
                    "SELECT COUNT(*) AS c FROM sys_dept WHERE parent_id = 92001 AND {}",
                    crate::common::alive::USER_ALIVE_SQL
                ),
                [],
            ))
            .await
            .expect("软删后计数"),
            "c",
        )
        .expect("读 c");
        assert_eq!(after, 0, "软删子部门不得再计入存活");
    }

    /// b475 形状锁：本 service 生产码的 `DeptColumn::DelFlag` 存活读点必须 NULL-safe
    /// （共享谓词或裸 SQL `(del_flag IS NULL OR del_flag = '0')`），不得再出现裸 `eq("0")`。
    #[test]
    fn dept_del_flag_reads_are_null_safe() {
        let prod = crate::common::prod_scan::prod_file(
            "src/service/sys_dept_service.rs",
            &crate::common::prod_scan::Scan::default(),
        )
        .text();
        assert_eq!(
            prod.matches("DeptColumn::DelFlag.eq(\"0\")").count(),
            0,
            "sys_dept 存活读点不得再用裸 eq(\"0\")（NULL 存活部门会被漏，b326 口径）"
        );
        let repo = crate::common::prod_scan::prod_file(
            "src/repository/sys_dept.rs",
            &crate::common::prod_scan::Scan::default(),
        )
        .text();
        assert_eq!(
            repo.matches("Column::DelFlag.eq(\"0\")").count(),
            0,
            "sys_dept Repository 存活读点必须 NULL-safe（递归 CTE / active_id_tenant_pairs 同口径）"
        );
        // 裸 SQL 侧：递归 CTE 的锚点（`del_flag`）与递归臂（`d.del_flag`）共 4 处必须带 NULL 分支
        assert_eq!(
            repo.matches("del_flag IS NULL").count(),
            4,
            "递归 CTE 锚点 + 递归臂共 4 处（MySQL/PG-SQLite 两方言各 2）必须 NULL-safe"
        );
        assert!(
            prod.matches("(del_flag IS NULL OR del_flag = '0')").count() >= 2,
            "ancestors 改写两方言分支必须 NULL-safe"
        );
    }
}

#[cfg(test)]
mod b575_dept_write_tests {
    //! b575：部门管理写路径 CAS / 显式列 / 存活过滤 / 软删幂等 / 树+RBAC 闸 /
    //! 批量排序不碰已删行。全部跑在迁移后的真实 SQLite 库上（零 mock）。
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

    fn dept_add(name: &str, parent_id: Option<i64>) -> DeptAddDto {
        DeptAddDto {
            parent_id,
            dept_name: name.to_string(),
            order_num: Some(3),
            leader: Some("张三".to_string()),
            phone: Some("13800138000".to_string()),
            email: Some("b575-dept@example.com".to_string()),
            status: Some("0".to_string()),
        }
    }

    #[tokio::test]
    async fn b575_dept_writes_cas_delete_audit_and_sort_alive_only() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .unwrap();
        let store: Arc<dyn SharedStore> = Arc::new(LocalStore::new(db.clone()));
        let svc = SysDeptService::new(db.clone(), store.clone());

        let a = svc
            .add_dept(dept_add("b575部门A", None), "creator", 0)
            .await
            .expect("新增部门 A");
        assert_eq!(a.tenant_id, 0);
        assert_eq!(a.ancestors.as_deref(), Some("0"));
        assert_eq!(a.order_num, Some(3));
        assert_eq!(a.leader.as_deref(), Some("张三"));

        // 只改名称：缺省字段必须逐项保留，且 CAS 推进 update_time
        let old_time =
            chrono::NaiveDateTime::parse_from_str("2020-01-01 00:00:00", "%Y-%m-%d %H:%M:%S")
                .unwrap();
        db.execute_unprepared(&format!(
            "UPDATE sys_dept SET update_time = '2020-01-01 00:00:00' WHERE dept_id = {}",
            a.dept_id
        ))
        .await
        .expect("压低 update_time");
        let edited = svc
            .edit_dept(
                DeptEditDto {
                    dept_id: a.dept_id,
                    parent_id: None,
                    dept_name: Some("b575部门A改".to_string()),
                    order_num: None,
                    leader: None,
                    phone: None,
                    email: None,
                    status: None,
                },
                "editor",
                0,
            )
            .await
            .expect("部分更新成功");
        assert_eq!(edited.dept_name, "b575部门A改");
        assert_eq!(edited.order_num, Some(3), "未传排序号不得被清空");
        assert_eq!(edited.leader.as_deref(), Some("张三"));
        assert_eq!(edited.phone.as_deref(), Some("13800138000"));
        assert_eq!(edited.email.as_deref(), Some("b575-dept@example.com"));
        assert_eq!(edited.status.as_deref(), Some("0"));
        assert_eq!(edited.tenant_id, 0);
        assert_eq!(edited.create_by.as_deref(), Some("creator"));
        assert_eq!(edited.update_by.as_deref(), Some("editor"));
        assert!(
            edited.update_time.unwrap() > old_time,
            "编辑必须推进 update_time"
        );

        // 子部门 + 换父：子部门祖先链随父移动同步更新
        let child = svc
            .add_dept(dept_add("b575子部门", Some(a.dept_id)), "creator", 0)
            .await
            .expect("新增子部门");
        assert_eq!(child.ancestors, Some(format!("0,{}", a.dept_id)));
        let parent = svc
            .add_dept(dept_add("b575父部门", None), "creator", 0)
            .await
            .expect("新增父部门");
        let moved = svc
            .edit_dept(
                DeptEditDto {
                    dept_id: a.dept_id,
                    parent_id: Some(parent.dept_id),
                    dept_name: None,
                    order_num: None,
                    leader: None,
                    phone: None,
                    email: None,
                    status: None,
                },
                "mover",
                0,
            )
            .await
            .expect("换父成功");
        assert_eq!(moved.ancestors, Some(format!("0,{}", parent.dept_id)));
        let relocated = svc
            .dept_repo
            .find_active_by_id(child.dept_id)
            .await
            .unwrap()
            .expect("子部门仍存活");
        assert_eq!(
            relocated.ancestors,
            Some(format!("0,{},{}", parent.dept_id, a.dept_id)),
            "后代 ancestors 必须跟随新父链更新"
        );

        // 子部门有子节点？先删它必须成功（无用户/角色/子部门）
        svc.delete_dept(child.dept_id, "deleter", 0)
            .await
            .expect("删除子部门");
        let deleted_row = svc
            .dept_repo
            .base()
            .find_by_id(child.dept_id)
            .await
            .unwrap()
            .expect("软删行仍在回收站");
        assert_eq!(deleted_row.del_flag.as_deref(), Some("2"));
        assert_eq!(deleted_row.update_by.as_deref(), Some("deleter"));

        // 批量排序不得改写已软删行（silent skip 保留，但零副作用）
        svc.update_dept_sort(
            DeptSortDto {
                dept_ids: child.dept_id.to_string(),
                order_nums: "88".to_string(),
            },
            "sorter",
            0,
        )
        .await
        .expect("排序静默跳过已删行");
        let after_sort_deleted = svc
            .dept_repo
            .base()
            .find_by_id(child.dept_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            after_sort_deleted.order_num, deleted_row.order_num,
            "已软删部门不得被排序改写"
        );
        assert_eq!(
            after_sort_deleted.update_time, deleted_row.update_time,
            "已软删部门排序跳过时连 update_time 也不得变"
        );

        // 重复删除必须 404，且不重复写 DELETE 审计
        let dup = svc
            .delete_dept(child.dept_id, "deleter", 0)
            .await
            .expect_err("重复删除应 404");
        assert_eq!(dup.code, 404, "{dup:?}");
        assert_eq!(
            audit_count(&db, "sys_dept", &child.dept_id.to_string(), "DELETE").await,
            1,
            "同一次删除只允许一条 DELETE 审计"
        );

        // 存活行排序仍然生效
        svc.update_dept_sort(
            DeptSortDto {
                dept_ids: a.dept_id.to_string(),
                order_nums: "42".to_string(),
            },
            "sorter",
            0,
        )
        .await
        .expect("排序存活行");
        let after_sort = svc
            .dept_repo
            .find_active_by_id(a.dept_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after_sort.order_num, Some(42));

        // 删除入口需持 rbac_bind：闸被占 ⇒ 429 且一行不改
        let mut holder = crate::common::write_guard::acquire_rbac_bind(&store)
            .await
            .expect("预占 RBAC 闸");
        let blocked = svc
            .delete_dept(a.dept_id, "deleter", 0)
            .await
            .expect_err("闸被占时删除必须拒绝");
        assert_eq!(blocked.code, 429, "{blocked:?}");
        assert!(
            svc.dept_repo
                .find_active_by_id(a.dept_id)
                .await
                .unwrap()
                .is_some(),
            "429 的语义是本次一行都没改，部门必须仍存活"
        );
        holder.release().await;

        svc.delete_dept(a.dept_id, "deleter", 0)
            .await
            .expect("释放后删除成功");
        assert!(
            svc.dept_repo
                .find_active_by_id(a.dept_id)
                .await
                .unwrap()
                .is_none(),
            "成功后必须已软删"
        );
        assert_eq!(
            audit_count(&db, "sys_dept", &a.dept_id.to_string(), "DELETE").await,
            1,
            "删除 A 只写一条 DELETE 审计"
        );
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
        ws.set_name("dept_import").unwrap();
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
    async fn dept_import_parent_topology_updates_and_reports_errors() {
        let db = migrated_db().await.expect("迁移后的临时库");
        db.execute_unprepared(
            "INSERT INTO sys_dept (dept_id, tenant_id, parent_id, ancestors, dept_name, order_num, leader, status, del_flag) VALUES \
             (9701, 7, 0, '0', '总部', 1, '旧负责人', '0', '0'), \
             (9702, 7, 9701, '0,9701', '研发部', 2, '', '0', '0')",
        )
        .await
        .expect("播种部门");
        let store: std::sync::Arc<dyn crate::shared_store::SharedStore> =
            std::sync::Arc::new(crate::shared_store::LocalStore::new(db.clone()));
        let svc = SysDeptService::new(db.clone(), store);

        let headers = [
            "部门名称",
            "上级部门路径",
            "显示顺序",
            "负责人",
            "联系电话",
            "邮箱",
            "状态",
        ];
        let bytes = workbook(
            &headers,
            &[
                &[
                    "前端组",
                    "总部/研发部",
                    "2",
                    "李四",
                    "13800138001",
                    "fe@example.com",
                    "正常",
                ],
                &["测试部", "总部", "3", "", "", "", "正常"],
                &["自动化组", "总部/测试部", "1", "", "", "", "停用"],
                &["总部", "", "8", "王五", "", "", "停用"],
                &["前端组", "总部/研发部", "3", "", "", "", "正常"],
                &["孤儿组", "不存在部", "0", "", "", "", "正常"],
            ],
        );
        let checked = precheck_dept_import_xlsx(&bytes).expect("预检应成功");
        assert_eq!(checked.total_rows, 6);
        assert_eq!(
            checked.invalid_rows, 1,
            "仅文件内重复路径失败；父路径存在性在导入阶段判"
        );
        assert_eq!(checked.error_list[0].row_num, 6);

        let result = svc
            .import_depts(&bytes, true, "b638", 99, 7)
            .await
            .expect("部门导入应执行");
        assert_eq!(result.success, 4, "3 个新增 + 1 个更新");
        let err_rows: Vec<u32> = result.error_list.iter().map(|e| e.row_num).collect();
        assert_eq!(err_rows, vec![6, 7], "重复行 + 缺失父路径行");

        let all = svc.dept_repo.find_active_all(Some(7)).await.unwrap();
        let by_name = |name: &str| all.iter().find(|d| d.dept_name == name).cloned();
        let fe = by_name("前端组").expect("前端组已入库");
        assert_eq!(fe.parent_id, Some(9702));
        assert_eq!(fe.ancestors.as_deref(), Some("0,9701,9702"));
        assert_eq!(fe.email.as_deref(), Some("fe@example.com"));
        let test_dept = by_name("测试部").expect("测试部已入库");
        assert_eq!(test_dept.parent_id, Some(9701));
        let auto = by_name("自动化组").expect("自动化组已入库（父行后置仍可拓扑解析）");
        assert_eq!(auto.parent_id, Some(test_dept.dept_id));
        assert_eq!(
            auto.ancestors.as_deref(),
            Some(format!("0,9701,{}", test_dept.dept_id).as_str())
        );
        assert_eq!(auto.status.as_deref(), Some("1"));
        let root = by_name("总部").expect("总部仍在");
        assert_eq!(root.order_num, Some(8));
        assert_eq!(root.leader.as_deref(), Some("王五"));
        assert_eq!(root.status.as_deref(), Some("1"));

        let audit = scalar_count(
            &db,
            "SELECT COUNT(*) AS c FROM sys_audit_change WHERE table_name = 'sys_dept' AND row_pk = '9701' AND action = 'UPDATE'",
        )
        .await;
        assert_eq!(audit, 1, "覆盖更新同事务写 UPDATE 审计");

        // 不开启覆盖更新：已有部门路径进失败行且原值不变
        let again = workbook(
            &headers,
            &[&["研发部", "总部", "9", "新负责人", "", "", "停用"]],
        );
        let denied = svc
            .import_depts(&again, false, "b638", 99, 7)
            .await
            .expect("导入应返回逐行错误");
        assert_eq!(denied.success, 0);
        assert_eq!(denied.error_list.len(), 1);
        let yanfa = svc
            .dept_repo
            .find_active_by_id(9702)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(yanfa.order_num, Some(2));
        assert_eq!(yanfa.leader.as_deref(), Some(""));
    }

    #[test]
    fn dept_import_precheck_rejects_missing_header_and_bad_path() {
        let missing = workbook(&["状态"], &[&["正常"]]);
        assert_eq!(
            precheck_dept_import_xlsx(&missing)
                .expect_err("缺部门名称列必须 400")
                .code,
            400
        );
        let bad_path = workbook(&["部门名称", "上级部门路径"], &[&["子部门", "总部//研发"]]);
        let checked = precheck_dept_import_xlsx(&bad_path).expect("预检应返回行级错误");
        assert_eq!(checked.invalid_rows, 1);
        let msg = &checked.error_list[0].error;
        assert!(
            msg.contains("import_invalid_path") || msg.contains("/"),
            "预检必须报路径非法，实际: {msg}"
        );
    }
}
