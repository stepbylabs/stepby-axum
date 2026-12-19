//! 岗位模块 Service 层
//!
//! 职责：
//! - 岗位 CRUD、post_code 唯一性校验
//! - 删除前预检 sys_user_post 关联（有关联则拒绝删除）
//! - 不依赖任何 Web 框架类型（axum / tower / tower-http）
//! - 数据访问通过 Repository 层委托

use futures::future::FutureExt;
use garde::Validate;
use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter, Set, TransactionTrait};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use utoipa::{IntoParams, ToSchema};

use crate::common::error::ServiceError;
use crate::common::page::{PageDomain, default_page_num, default_page_size};
use crate::common::sort::{self, SortOrder};
use crate::entity::sys_post::{
    ActiveModel as SysPostActiveModel, Column as PostColumn, Entity as SysPostEntity,
    Model as SysPostModel,
};
use crate::repository::sys_post::SysPostRepository;
use crate::repository::sys_user_post::SysUserPostRepository;
use crate::service::import_parse as ip;
use crate::service::import_parse::{ImportErrorItem, ImportPrecheckVo, ImportResultVo};

// ==================== DTO ====================

/// 岗位分页查询 DTO
#[derive(Debug, Clone, Deserialize, IntoParams, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PostQueryDto {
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
    pub post_code: Option<String>,
    pub post_name: Option<String>,
    pub status: Option<String>,
    /// 开始时间（兼容前端 addDateRange 嵌套格式 `params[beginTime]`）
    #[serde(alias = "params[beginTime]", default)]
    pub begin_time: Option<String>,
    /// 结束时间（兼容前端 addDateRange 嵌套格式 `params[endTime]`）
    #[serde(alias = "params[endTime]", default)]
    pub end_time: Option<String>,
}

impl From<&PostQueryDto> for PageDomain {
    fn from(dto: &PostQueryDto) -> Self {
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

/// 新增岗位 DTO
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PostAddDto {
    #[garde(length(chars, min = 1, max = 64))]
    pub post_code: String,
    #[garde(length(chars, min = 1, max = 50))]
    pub post_name: String,
    // 排序号边界与 `common::order_num::ORDER_NUM_MAX` 同一口径（b374）
    #[garde(range(min = 0, max = 999))]
    pub post_sort: Option<i32>,
    #[garde(skip)]
    pub status: Option<String>,
    #[garde(length(chars, max = 500))]
    pub remark: Option<String>,
}

/// 修改岗位 DTO
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PostEditDto {
    #[garde(skip)]
    pub post_id: i64,
    #[garde(length(chars, min = 1, max = 64))]
    pub post_code: String,
    #[garde(length(chars, min = 1, max = 50))]
    pub post_name: String,
    // 排序号边界与 `common::order_num::ORDER_NUM_MAX` 同一口径（b374）
    #[garde(range(min = 0, max = 999))]
    pub post_sort: Option<i32>,
    #[garde(skip)]
    pub status: Option<String>,
    #[garde(length(chars, max = 500))]
    pub remark: Option<String>,
}

// ==================== Service 实现 ====================

/// 允许排序的列白名单（数据库列名 snake_case；前端 prop 经 camel_to_snake 归一后匹配）。
///
/// 覆盖岗位业务展示列；`tenant_id` / `del_flag` / `remark` 等内部列不开放动态排序。
const SORTABLE_COLUMNS: &[(&str, PostColumn)] = &[
    ("post_id", PostColumn::PostId),
    ("post_code", PostColumn::PostCode),
    ("post_name", PostColumn::PostName),
    ("post_sort", PostColumn::PostSort),
    ("status", PostColumn::Status),
    ("create_time", PostColumn::CreateTime),
];

/// 岗位模块 Service
///
/// 数据访问通过 Repository 层委托：
/// - post_repo: sys_post 表 CRUD
/// - user_post_repo: sys_user_post 关联表（删除预检用）
pub struct SysPostService {
    post_repo: SysPostRepository,
    user_post_repo: SysUserPostRepository,
    /// 共享态存储（b338：RBAC 关联写闸 `rbac_bind_key`）
    store: std::sync::Arc<dyn crate::shared_store::SharedStore>,
}

impl SysPostService {
    pub fn new(
        db: DatabaseConnection,
        store: std::sync::Arc<dyn crate::shared_store::SharedStore>,
    ) -> Self {
        Self {
            post_repo: SysPostRepository::new(db.clone()),
            user_post_repo: SysUserPostRepository::new(db),
            store,
        }
    }

    /// 获取数据库连接引用（用于事务）
    fn db(&self) -> &DatabaseConnection {
        self.post_repo.base().db()
    }

    /// 分页查询岗位
    ///
    /// 支持 post_code 模糊、post_name 模糊、status 精确、create_time 闭区间筛选
    pub async fn get_post_page(
        &self,
        query: PostQueryDto,
        tenant_scope: Option<i64>,
    ) -> Result<(Vec<SysPostModel>, u64), ServiceError> {
        let page = PageDomain::from(&query);
        let offset = page.offset();
        let limit = page.limit();
        // 动态排序：白名单命中才生效，未命中/缺省由 repository 回退默认排序
        let sort = page.order_by_column.as_deref().and_then(|prop| {
            sort::resolve_column::<crate::entity::sys_post::Entity>(prop, SORTABLE_COLUMNS)
                .map(|col| SortOrder::new(col, sort::parse_direction(page.is_asc.as_deref())))
        });
        let time_range = crate::common::datetime::parse_query_range(
            query.begin_time.as_deref(),
            query.end_time.as_deref(),
        )?;

        let (rows, total) = self
            .post_repo
            .find_page_filtered(
                offset,
                limit,
                query.post_code.as_deref(),
                query.post_name.as_deref(),
                query.status.as_deref(),
                time_range.begin,
                time_range.end,
                tenant_scope,
                sort,
            )
            .await?;
        Ok((rows, total))
    }

    /// 查询未删除岗位（前端下拉选择用）。
    ///
    /// 多租户：`tenant_scope = Some(tid)` → 仅本租户岗位；`None`（平台操作者）→ 全量。
    pub async fn get_post_options(
        &self,
        tenant_scope: Option<i64>,
    ) -> Result<Vec<SysPostModel>, ServiceError> {
        let rows = self.post_repo.find_active_all(tenant_scope).await?;
        Ok(rows)
    }

    /// 批量读取岗位 id → tenant_id 映射（b252 N+1 治理，对齐 user/role 同族口径）。
    ///
    /// 批量删除岗位的审计归属预解析原先逐 ID 调 [`Self::get_post_by_id`]（带租户校验、
    /// 语义远超"只读取 tenant_id"），DELETE 一批 N 个岗位要打 N 次往返；本方法用仓储
    /// `find_by_ids` 单条 `is_in` 查询收敛为一次。口径与 `get_post_by_id` 对齐：
    /// `del_flag='2'` 视为不存在（`find_by_ids` 过滤 `del_flag='0'`），未命中的 id 不进 map，
    /// 由调用方以 `all_resolved` 判定。授权真相仍在 `delete_posts` 事务内的
    /// `tenant_allowed`，本方法只服务审计归属决议，不承担授权。
    pub async fn tenant_ids_by_post_ids(
        &self,
        post_ids: &[i64],
    ) -> Result<std::collections::HashMap<i64, i64>, ServiceError> {
        Ok(self
            .post_repo
            .find_by_ids(post_ids.to_vec())
            .await?
            .into_iter()
            .map(|p| (p.post_id, p.tenant_id))
            .collect())
    }

    /// 根据 post_id 查询岗位详情
    ///
    /// `operator_tid`：操作者租户。租户管理员只能读取本租户岗位（平台 0 放行）；
    /// 内部审计快照等无操作人上下文场景传 0 跳过过滤。
    pub async fn get_post_by_id(
        &self,
        post_id: i64,
        operator_tid: i64,
    ) -> Result<SysPostModel, ServiceError> {
        let model = self
            .post_repo
            .find_active_by_id(post_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.post.not_found")))?;
        // 多租户越权防护：租户管理员不得读取其他租户岗位详情（与本文件 edit/delete 的
        // forbidden 惯例保持一致）
        if !crate::common::tenant::tenant_allowed(operator_tid, model.tenant_id) {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }
        Ok(model)
    }

    /// 新增岗位
    ///
    /// 业务校验：post_code 唯一性（未删除范围内）
    pub async fn add_post(
        &self,
        mut dto: PostAddDto,
        operator: &str,
        operator_tid: i64,
    ) -> Result<SysPostModel, ServiceError> {
        // b370：标识字段先归一化（去首尾空白与零宽字符），再进 garde 与唯一性判定——
        // 顺序反了等于按未归一化值判 `min`：`" "` 长度 1 会通过 `min = 1`
        // 建出"看起来空白"的键；带尾随空格的键会与同名键并存（肉眼不可分）。
        crate::utils::text_norm::trim_in_place(&mut dto.post_code);
        crate::utils::text_norm::trim_in_place(&mut dto.post_name);
        crate::common::i18n::validate(&dto)?;

        // b573：岗位写闸与 sys_user_post 绑定写共用 rbac_bind 全局闸，覆盖
        // 「读旧行/查重 → CAS/软删 → 提交」整窗，防止岗位删除与用户分配交错，
        // 以及岗位新增/编辑互相覆盖或唯一编码预检竞态。
        let _post_guard = crate::common::write_guard::acquire_rbac_bind(&self.store).await?;

        // post_code 唯一性校验（闸内权威预检；唯一索引冲突在事务内兜底映射具体 400）
        let existing = self.post_repo.find_by_post_code(&dto.post_code).await?;
        if existing.is_some() {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.post.code_exists"
            )));
        }

        let now = crate::common::datetime::now_naive();
        crate::common::yn_status::ensure_yn_status("status", dto.status.as_ref())?;
        let am = SysPostActiveModel {
            // 多租户 Phase 2：岗位归属操作者租户（平台管理员=0）
            tenant_id: Set(operator_tid),
            post_code: Set(dto.post_code),
            post_name: Set(dto.post_name),
            post_sort: Set(dto.post_sort.unwrap_or(0)),
            status: Set(dto.status.or(Some("0".to_string()))),
            create_by: Set(Some(operator.to_string())),
            create_time: Set(Some(now)),
            update_by: Set(Some(operator.to_string())),
            update_time: Set(Some(now)),
            remark: Set(dto.remark),
            del_flag: Set(Some("0".to_string())),
            ..Default::default()
        };

        // 事务：插入 + 审计留痕原子化（失败令业务一并回滚）
        let post_repo = self.post_repo.clone();
        let operator_owned = operator.to_string();
        let model = self
            .db()
            .transaction::<_, SysPostModel, ServiceError>(|txn| {
                let post_repo = post_repo.clone();
                let am = am.clone();
                let operator = operator_owned.clone();
                Box::pin(async move {
                    let model = match post_repo.base().insert_conn(txn, am).await {
                        Ok(m) => m,
                        Err(e) if crate::common::db_error::is_unique_violation(&e) => {
                            return Err(ServiceError::bad_request(&crate::tr!(
                                "error.post.code_exists"
                            )));
                        }
                        Err(e) => return Err(ServiceError::from(e)),
                    };
                    // 审计合规域：INSERT 变更留痕（同事务提交/回滚）
                    crate::service::sys_audit_change_service::audit_insert(
                        txn,
                        "sys_post",
                        &model.post_id.to_string(),
                        &model,
                        None, // add_post 签名仅携带操作人用户名，ID 由回查补齐
                        Some(operator.as_str()),
                    )
                    .await?;
                    Ok(model)
                })
            })
            .await
            .map_err(|e| match e {
                sea_orm::TransactionError::Transaction(se) => se,
                sea_orm::TransactionError::Connection(db_err) => {
                    tracing::error!("岗位新增事务连接错误: {}", db_err);
                    ServiceError::internal(&crate::tr!("error.common.tx_failed"))
                        .with_source(db_err)
                }
            })?;
        Ok(model)
    }

    /// 修改岗位
    ///
    /// 业务校验：
    /// - 目标存在且未删除
    /// - post_code 若变更，校验新值唯一性（排除自身）
    pub async fn edit_post(
        &self,
        mut dto: PostEditDto,
        operator: &str,
        operator_tid: i64,
    ) -> Result<SysPostModel, ServiceError> {
        // b370：标识字段先归一化（去首尾空白与零宽字符），再进 garde 与唯一性判定——
        // 顺序反了等于按未归一化值判 `min`：`" "` 长度 1 会通过 `min = 1`
        // 建出"看起来空白"的键；带尾随空格的键会与同名键并存（肉眼不可分）。
        crate::utils::text_norm::trim_in_place(&mut dto.post_code);
        crate::utils::text_norm::trim_in_place(&mut dto.post_name);
        crate::common::i18n::validate(&dto)?;

        // b573：岗位写闸覆盖「读旧行/查重 → CAS 更新 → 审计」整窗。
        let _post_guard = crate::common::write_guard::acquire_rbac_bind(&self.store).await?;

        // 多租户越权防护：只能修改本租户岗位（平台操作者放行，由 get_post_by_id 统一校验）
        let existing = self.get_post_by_id(dto.post_id, operator_tid).await?;

        // post_code 变更时校验唯一性（排除自身）
        let old_post_code = existing.post_code.clone();
        if dto.post_code != old_post_code {
            let conflict = self.post_repo.find_by_post_code(&dto.post_code).await?;
            if conflict.is_some() {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.post.code_exists"
                )));
            }
        }

        let now = crate::common::datetime::now_naive();
        // 审计合规域：变更前快照（UPDATE 前取存量行）
        let before_snapshot =
            crate::common::audit_snapshot::snapshot_or_null(&existing, "edit_post");
        let snapshot_update_time = existing.update_time;
        let existing_sort = existing.post_sort;
        let existing_status = existing.status.clone();
        let existing_remark = existing.remark.clone();
        let post_id = existing.post_id;
        crate::common::yn_status::ensure_yn_status("status", dto.status.as_ref())?;

        // b573：显式 ActiveModel 只写可更新列，保留部分更新语义；不改 tenant_id /
        // create_* / del_flag，避免并发删除后旧快照把 del_flag 写回存活。
        let am = SysPostActiveModel {
            post_code: Set(dto.post_code),
            post_name: Set(dto.post_name),
            post_sort: Set(dto.post_sort.unwrap_or(existing_sort)),
            status: Set(dto.status.or(existing_status)),
            update_by: Set(Some(operator.to_string())),
            update_time: Set(Some(now)),
            remark: Set(dto.remark.or(existing_remark)),
            ..Default::default()
        };

        // 事务：update_time 快照 CAS + 行数校验 + 回读审计；落空区分 404 已删 / 400 并发改。
        let post_repo = self.post_repo.clone();
        let operator_owned = operator.to_string();
        let model = self
            .db()
            .transaction::<_, SysPostModel, ServiceError>(|txn| {
                let post_repo = post_repo.clone();
                let am = am.clone();
                let before_snapshot = before_snapshot.clone();
                let operator = operator_owned.clone();
                Box::pin(async move {
                    let time_filter = match snapshot_update_time {
                        Some(t) => PostColumn::UpdateTime.eq(t),
                        None => PostColumn::UpdateTime.is_null(),
                    };
                    let changed = match SysPostEntity::update_many()
                        .set(am)
                        .filter(PostColumn::PostId.eq(post_id))
                        .filter(time_filter)
                        .filter(crate::common::alive::del_flag_alive_condition(
                            PostColumn::DelFlag,
                        ))
                        .exec(txn)
                        .await
                    {
                        Ok(c) => c,
                        Err(e) if crate::common::db_error::is_unique_violation(&e) => {
                            return Err(ServiceError::bad_request(&crate::tr!(
                                "error.post.code_exists"
                            )));
                        }
                        Err(e) => return Err(ServiceError::from(e)),
                    };
                    if changed.rows_affected != 1 {
                        let alive = post_repo.find_active_by_id_conn(txn, post_id).await?;
                        return Err(if alive.is_some() {
                            ServiceError::bad_request(&crate::tr!("error.post.conflict"))
                        } else {
                            ServiceError::not_found(&crate::tr!("error.post.not_found"))
                        });
                    }
                    let saved = post_repo
                        .find_active_by_id_conn(txn, post_id)
                        .await?
                        .ok_or_else(|| {
                            ServiceError::not_found(&crate::tr!("error.post.not_found"))
                        })?;
                    // 审计合规域：UPDATE 变更留痕（同事务提交/回滚）
                    crate::service::sys_audit_change_service::audit_update(
                        txn,
                        "sys_post",
                        &saved.post_id.to_string(),
                        &before_snapshot,
                        &saved,
                        None, // edit_post 签名仅携带操作人用户名，ID 由回查补齐
                        Some(operator.as_str()),
                    )
                    .await?;
                    Ok(saved)
                })
            })
            .await
            .map_err(|e| match e {
                sea_orm::TransactionError::Transaction(se) => se,
                sea_orm::TransactionError::Connection(db_err) => {
                    tracing::error!("岗位编辑事务连接错误: {}", db_err);
                    ServiceError::internal(&crate::tr!("error.common.tx_failed"))
                        .with_source(db_err)
                }
            })?;
        Ok(model)
    }

    /// 批量删除岗位（软删除，事务保证原子化 P0-76）
    ///
    /// 预检 sys_user_post 关联：有关联用户则拒绝删除
    ///
    /// REGRESS-003：软删除时重命名 post_code 为 `{original}_deleted_{post_id}`，
    /// 释放 uk_sys_post_code 唯一索引，避免无法重新创建同名岗位编码。
    ///
    /// C-05：预检查（关联校验 + post_code 预查询）移入事务内，使用同一 conn 查询，
    /// 消除"事务外预检 → 事务内删除"的 TOCTOU 竞态窗口。
    pub async fn delete_posts(
        &self,
        post_ids: Vec<i64>,
        operator: &str,
        operator_tid: i64,
    ) -> Result<(), ServiceError> {
        // b131：重复 id 归一到循环之前——否则第二轮 `find_active_by_id_conn` 读到
        // 上一轮刚软删的行，整批 404 + 零删除（真机取证 `DELETE /system/post/974,974`）。
        let post_ids = crate::common::batch_ids::dedupe_preserving_order(&post_ids);
        if post_ids.is_empty() {
            return Ok(());
        }
        // b338：与 `add_user` / `edit_user` 写 `sys_user_post` 互斥（见 write_guard 说明）。
        // b573：新增/编辑岗位也持同一把 rbac_bind 闸，三写口互斥覆盖「预检关联/查重 →
        // 批量软删/CAS → 提交」整窗。
        let _rbac_guard = crate::common::write_guard::acquire_rbac_bind(&self.store).await?;
        // 事务保证：预检 + 批量软删除原子化（预检移入事务内，消除 TOCTOU 竞态 C-05），审计留痕同事务
        let post_repo = self.post_repo.clone();
        let user_post_repo = self.user_post_repo.clone();
        let operator_owned = operator.to_string();
        self.db()
            .transaction::<_, (), ServiceError>(|txn| {
                let post_ids_inner = post_ids.clone();
                let operator = operator_owned.clone();
                async move {
                    // b339：逐 id 的两次点查收敛成两条 `IN (...)`。原实现 100 个 id 在
                    // 一个写事务内做 200 次读往返（+200 次写），事务持锁时间按 id 数线性
                    // 放大，连接池被长事务占满时并发请求排队超时。批量结果按原 id 顺序
                    // 逐个判定，报错仍点名第一个冲突/缺失的岗位，语义不变。
                    let occupied = user_post_repo
                        .find_occupied_post_ids_conn(txn, &post_ids_inner)
                        .await?;
                    let existing_by_id: std::collections::HashMap<i64, _> = post_repo
                        .find_active_by_ids_conn(txn, &post_ids_inner)
                        .await?
                        .into_iter()
                        .map(|m| (m.post_id, m))
                        .collect();
                    for post_id in &post_ids_inner {
                        // 预检：岗位是否已分配给用户（事务内批量结果，消除 TOCTOU 竞态）
                        if occupied.contains(post_id) {
                            return Err(ServiceError::bad_request(&crate::tr!(
                                "error.post.assigned_to_user",
                                id = post_id
                            )));
                        }
                        // 校验岗位存在且未删除，并记录 post_code 用于重命名（事务内预查询）
                        let existing = existing_by_id.get(post_id).ok_or_else(|| {
                            ServiceError::not_found(&crate::tr!("error.post.not_found"))
                        })?;
                        if existing.del_flag.as_deref() == Some("2") {
                            return Err(ServiceError::not_found(&crate::tr!(
                                "error.post.not_found"
                            )));
                        }
                        // 多租户越权防护：只能删除本租户岗位（平台操作者放行）
                        if !crate::common::tenant::tenant_allowed(operator_tid, existing.tenant_id)
                        {
                            return Err(ServiceError::forbidden(&crate::tr!(
                                "error.common.forbidden"
                            )));
                        }
                        let renamed = crate::common::soft_delete_key::freed_key(
                            &existing.post_code,
                            *post_id,
                            64,
                        );
                        let deleted = post_repo
                            .soft_delete_with_rename_conn(txn, *post_id, renamed)
                            .await?;
                        // b573：实际影响行数不足即整批回滚（含审计），防并发双删重复记账
                        // 与改写删除时刻。
                        if deleted.rows_affected != 1 {
                            return Err(ServiceError::not_found(&crate::tr!(
                                "error.post.not_found"
                            )));
                        }
                        // 审计合规域：DELETE 变更留痕（同事务提交/回滚）
                        crate::service::sys_audit_change_service::audit_delete(
                            txn,
                            "sys_post",
                            &post_id.to_string(),
                            existing,
                            None, // delete_posts 签名仅携带操作人用户名，ID 由回查补齐
                            Some(operator.as_str()),
                        )
                        .await?;
                    }
                    Ok(())
                }
                .boxed()
            })
            .await
            .map_err(|e| match e {
                sea_orm::TransactionError::Transaction(se) => se,
                sea_orm::TransactionError::Connection(db_err) => {
                    tracing::error!("岗位删除事务连接错误: {}", db_err);
                    ServiceError::internal(&crate::tr!("error.common.tx_failed"))
                        .with_source(db_err)
                }
            })?;
        Ok(())
    }

    /// 导出岗位列表（受 EXPORT_MAX_ROWS 限制，避免无上限查询导致 OOM）
    pub async fn export_posts(
        &self,
        query: PostQueryDto,
        tenant_scope: Option<i64>,
    ) -> Result<Vec<SysPostModel>, ServiceError> {
        // 导出与页面列表同序：动态排序白名单解析口径一致
        let page = PageDomain::from(&query);
        let sort = page.order_by_column.as_deref().and_then(|prop| {
            sort::resolve_column::<crate::entity::sys_post::Entity>(prop, SORTABLE_COLUMNS)
                .map(|col| SortOrder::new(col, sort::parse_direction(page.is_asc.as_deref())))
        });
        let time_range = crate::common::datetime::parse_query_range(
            query.begin_time.as_deref(),
            query.end_time.as_deref(),
        )?;
        // 导出使用大分页，获取全部符合条件的记录（上限 EXPORT_MAX_ROWS）
        let (rows, _) = self
            .post_repo
            .find_page_filtered(
                0,
                crate::common::page::EXPORT_MAX_ROWS,
                query.post_code.as_deref(),
                query.post_name.as_deref(),
                query.status.as_deref(),
                time_range.begin,
                time_range.end,
                tenant_scope,
                sort,
            )
            .await?;
        Ok(rows)
    }

    /// 批量导入岗位（b637 异步导入岗位模块）。
    ///
    /// 语义：
    /// - 按 `post_code` 识别记录（与 add_post 的唯一性判据同源，全局唯一）；
    /// - `update_support=false` 时已存在编码进失败行；`true` 时仅允许更新租户可见行
    ///   （租户操作者不得改其他租户岗位），并整行替换名称/排序/状态/备注；
    /// - 整批与 `add_post`/`edit_post`/`delete_posts` 共用 `rbac_bind` 写闸，预取-判定-写
    ///   在同一临界区；逐行 INSERT/UPDATE 与审计留痕同事务原子提交。
    pub async fn import_posts(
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
        let (rows, mut error_list) = parse_and_validate_post_import_rows(&raw_rows)
            .map_err(|msg| ServiceError::bad_request(&msg))?;
        let valid_rows = dedupe_post_rows(rows, &mut error_list);
        if valid_rows.is_empty() {
            error_list.sort_by_key(|e| e.row_num);
            return Ok(ImportResultVo {
                success: 0,
                error_list,
            });
        }

        let _post_guard = crate::common::write_guard::acquire_rbac_bind(&self.store).await?;
        // 与 add_post 的 find_by_post_code（无租户过滤）同口径：加载全部存活岗位按编码分组。
        let existing_rows = self.post_repo.find_active_all(None).await?;
        let mut existing_by_code: HashMap<String, Vec<SysPostModel>> = HashMap::new();
        for model in existing_rows {
            existing_by_code
                .entry(model.post_code.clone())
                .or_default()
                .push(model);
        }

        let mut plans: Vec<PostImportPlan> = Vec::new();
        for row in valid_rows {
            let existing = existing_by_code.remove(&row.post_code).unwrap_or_default();
            match existing.len() {
                0 => plans.push(PostImportPlan::Insert(row)),
                1 => {
                    let target = existing.into_iter().next().expect("len=1");
                    if !update_support {
                        error_list.push(ImportErrorItem {
                            row_num: row.row_num,
                            error: crate::tr!(
                                "error.task.import_duplicate_record",
                                field = ip::field_label("岗位编码", "Post Code"),
                                value = row.post_code
                            )
                            .to_string(),
                        });
                    } else if !crate::common::tenant::tenant_allowed(operator_tid, target.tenant_id)
                    {
                        error_list.push(ImportErrorItem {
                            row_num: row.row_num,
                            error: crate::tr!(
                                "error.task.import_row_forbidden",
                                value = row.post_code
                            )
                            .to_string(),
                        });
                    } else {
                        plans.push(PostImportPlan::Update(row, Box::new(target)));
                    }
                }
                _ => {
                    // 历史脏数据（同编码多行）不猜测目标，要求先清理
                    error_list.push(ImportErrorItem {
                        row_num: row.row_num,
                        error: crate::tr!(
                            "error.task.import_duplicate_record_ambiguous",
                            field = ip::field_label("岗位编码", "Post Code"),
                            value = row.post_code
                        )
                        .to_string(),
                    });
                }
            }
        }

        let success = if plans.is_empty() {
            0
        } else {
            let post_repo = self.post_repo.clone();
            let operator_owned = operator.to_string();
            let plans_for_tx = plans.clone();
            self.db()
                .transaction::<_, u32, ServiceError>(move |txn| {
                    let post_repo = post_repo.clone();
                    let plans_inner = plans_for_tx.clone();
                    let operator_owned = operator_owned.clone();
                    Box::pin(async move {
                        let mut success = 0u32;
                        for plan in plans_inner {
                            let now = crate::common::datetime::now_naive();
                            match plan {
                                PostImportPlan::Insert(row) => {
                                    let am = SysPostActiveModel {
                                        tenant_id: Set(operator_tid),
                                        post_code: Set(row.post_code),
                                        post_name: Set(row.post_name),
                                        post_sort: Set(row.post_sort),
                                        status: Set(Some(row.status)),
                                        create_by: Set(Some(operator_owned.clone())),
                                        create_time: Set(Some(now)),
                                        update_by: Set(Some(operator_owned.clone())),
                                        update_time: Set(Some(now)),
                                        remark: Set(row.remark),
                                        del_flag: Set(Some("0".to_string())),
                                        ..Default::default()
                                    };
                                    let model = match post_repo.base().insert_conn(txn, am).await {
                                        Ok(m) => m,
                                        Err(e)
                                            if crate::common::db_error::is_unique_violation(&e) =>
                                        {
                                            return Err(ServiceError::bad_request(&crate::tr!(
                                                "error.post.code_exists"
                                            )));
                                        }
                                        Err(e) => return Err(e.into()),
                                    };
                                    crate::service::sys_audit_change_service::audit_insert(
                                        txn,
                                        "sys_post",
                                        &model.post_id.to_string(),
                                        &model,
                                        Some(operator_user_id),
                                        Some(operator_owned.as_str()),
                                    )
                                    .await?;
                                    success += 1;
                                }
                                PostImportPlan::Update(row, existing) => {
                                    let before_snapshot =
                                        crate::common::audit_snapshot::snapshot_or_null(
                                            existing.as_ref(),
                                            "import_posts",
                                        );
                                    let snapshot_update_time = existing.update_time;
                                    let post_id = existing.post_id;
                                    let am = SysPostActiveModel {
                                        post_name: Set(row.post_name),
                                        post_sort: Set(row.post_sort),
                                        status: Set(Some(row.status)),
                                        update_by: Set(Some(operator_owned.clone())),
                                        update_time: Set(Some(now)),
                                        remark: Set(row.remark),
                                        ..Default::default()
                                    };
                                    let time_filter = match snapshot_update_time {
                                        Some(t) => PostColumn::UpdateTime.eq(t),
                                        None => PostColumn::UpdateTime.is_null(),
                                    };
                                    let changed = match SysPostEntity::update_many()
                                        .set(am)
                                        .filter(PostColumn::PostId.eq(post_id))
                                        .filter(time_filter)
                                        .filter(crate::common::alive::del_flag_alive_condition(
                                            PostColumn::DelFlag,
                                        ))
                                        .exec(txn)
                                        .await
                                    {
                                        Ok(c) => c,
                                        Err(e)
                                            if crate::common::db_error::is_unique_violation(&e) =>
                                        {
                                            return Err(ServiceError::bad_request(&crate::tr!(
                                                "error.post.code_exists"
                                            )));
                                        }
                                        Err(e) => return Err(e.into()),
                                    };
                                    if changed.rows_affected != 1 {
                                        return Err(ServiceError::bad_request(&crate::tr!(
                                            "error.post.conflict"
                                        )));
                                    }
                                    let saved = post_repo
                                        .find_active_by_id_conn(txn, post_id)
                                        .await?
                                        .ok_or_else(|| {
                                            ServiceError::not_found(&crate::tr!(
                                                "error.post.not_found"
                                            ))
                                        })?;
                                    crate::service::sys_audit_change_service::audit_update(
                                        txn,
                                        "sys_post",
                                        &saved.post_id.to_string(),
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
                        tracing::error!("岗位导入事务连接错误: {}", db_err);
                        ServiceError::internal(&crate::tr!("error.common.tx_failed"))
                            .with_source(db_err)
                    }
                })?
        };

        error_list.sort_by_key(|e| e.row_num);
        Ok(ImportResultVo {
            success,
            error_list,
        })
    }
}

#[derive(Debug, Clone)]
enum PostImportPlan {
    Insert(PostImportRow),
    Update(PostImportRow, Box<SysPostModel>),
}

#[derive(Debug, Clone)]
struct PostImportRow {
    row_num: u32,
    post_code: String,
    post_name: String,
    post_sort: i32,
    status: String,
    remark: Option<String>,
}

fn post_import_col(header: &str) -> Option<&'static str> {
    match header {
        "岗位编码" | "编码" => Some("post_code"),
        "岗位名称" | "名称" => Some("post_name"),
        "显示顺序" | "排序" | "排序号" => Some("post_sort"),
        "状态" => Some("status"),
        "备注" => Some("remark"),
        _ => match header.to_ascii_lowercase().as_str() {
            "post code" | "post_code" | "postcode" | "code" => Some("post_code"),
            "post name" | "post_name" | "postname" | "name" => Some("post_name"),
            "sort" | "post sort" | "post_sort" | "postsort" | "order" => Some("post_sort"),
            "status" => Some("status"),
            "remark" | "remarks" | "note" => Some("remark"),
            _ => None,
        },
    }
}

/// 岗位导入模板（双语表头 + 示例行）。
pub fn build_post_import_template(locale_zh: bool) -> Result<Vec<u8>, crate::common::AppError> {
    use crate::common::excel::{ImportColumn, build_import_template_bytes};
    let columns = [
        ImportColumn {
            header: ("岗位编码", "Post Code"),
            sample: "PM",
            width: 18.0,
        },
        ImportColumn {
            header: ("岗位名称", "Post Name"),
            sample: if locale_zh {
                "项目经理"
            } else {
                "Project Manager"
            },
            width: 20.0,
        },
        ImportColumn {
            header: ("显示顺序", "Sort"),
            sample: "1",
            width: 10.0,
        },
        ImportColumn {
            header: ("状态", "Status"),
            sample: if locale_zh { "正常" } else { "Enabled" },
            width: 10.0,
        },
        ImportColumn {
            header: ("备注", "Remark"),
            sample: if locale_zh {
                "示例岗位"
            } else {
                "Sample post"
            },
            width: 28.0,
        },
    ];
    build_import_template_bytes(&crate::tr!("excel.sheet.post_import"), &columns, locale_zh)
}

fn parse_and_validate_post_import_rows(
    raw_rows: &[Vec<String>],
) -> Result<(Vec<PostImportRow>, Vec<ImportErrorItem>), String> {
    let idx = ip::resolve_headers(
        raw_rows,
        post_import_col,
        &[
            ("post_code", "岗位编码", "Post Code"),
            ("post_name", "岗位名称", "Post Name"),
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
        match validate_post_import_row(row_num, row, &idx) {
            Ok(r) => valid.push(r),
            Err(e) => errors.push(ImportErrorItem { row_num, error: e }),
        }
    }
    Ok((valid, errors))
}

fn validate_post_import_row(
    row_num: u32,
    row: &[String],
    idx: &HashMap<&'static str, usize>,
) -> Result<PostImportRow, String> {
    let post_code = ip::required_text(
        ip::cell(row, idx.get("post_code").copied()),
        "岗位编码",
        "Post Code",
    )?;
    ip::ensure_max_chars(&post_code, 64, "岗位编码", "Post Code")?;
    let post_name = ip::required_text(
        ip::cell(row, idx.get("post_name").copied()),
        "岗位名称",
        "Post Name",
    )?;
    ip::ensure_max_chars(&post_name, 50, "岗位名称", "Post Name")?;
    let post_sort = ip::parse_sort(
        ip::cell(row, idx.get("post_sort").copied()),
        "显示顺序",
        "Sort",
    )?;
    let status = ip::parse_status(ip::cell(row, idx.get("status").copied()), "状态", "Status")?;
    let remark = ip::optional_text(ip::cell(row, idx.get("remark").copied()));
    if let Some(remark) = remark.as_deref() {
        ip::ensure_max_chars(remark, 500, "备注", "Remark")?;
    }
    Ok(PostImportRow {
        row_num,
        post_code,
        post_name,
        post_sort,
        status,
        remark,
    })
}

fn dedupe_post_rows(
    rows: Vec<PostImportRow>,
    errors: &mut Vec<ImportErrorItem>,
) -> Vec<PostImportRow> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for row in rows {
        if !seen.insert(row.post_code.clone()) {
            errors.push(ImportErrorItem {
                row_num: row.row_num,
                error: crate::tr!(
                    "error.task.import_duplicate_in_file",
                    field = ip::field_label("岗位编码", "Post Code"),
                    value = row.post_code
                )
                .to_string(),
            });
        } else {
            out.push(row);
        }
    }
    out
}

/// 岗位导入结构预检：解析 + 行级校验 + 批内岗位编码重复检查（不触库）。
pub fn precheck_post_import_xlsx(xlsx_bytes: &[u8]) -> Result<ImportPrecheckVo, ServiceError> {
    let raw_rows = crate::common::excel::read_xlsx_rows_limited(
        xlsx_bytes,
        crate::common::excel::MAX_IMPORT_ROWS,
    )
    .map_err(|e| ServiceError::bad_request(&e.message))?;
    let (rows, mut error_list) = parse_and_validate_post_import_rows(&raw_rows)
        .map_err(|msg| ServiceError::bad_request(&msg))?;
    let total_rows = (rows.len() + error_list.len()) as u32;
    let valid_rows = dedupe_post_rows(rows, &mut error_list);
    error_list.sort_by_key(|e| e.row_num);
    Ok(ImportPrecheckVo {
        total_rows,
        valid_rows: valid_rows.len() as u32,
        invalid_rows: error_list.len() as u32,
        error_list,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::tenant::tenant_allowed;
    use crate::repository::test_support::migrated_db;
    use sea_orm::ConnectionTrait;

    /// b252 B1：批量审计归属预解析走单条 `is_in`，口径与逐条 `get_post_by_id` 对齐——
    /// ① 未软删的行按 id → tenant_id 返回；② 软删行（del_flag='2'）不进 map（等价于 not_found）；
    /// ③ 跨租户 id 的 tenant_id 仍返回（授权由 delete_posts 事务判，不由本方法判）。
    #[tokio::test]
    async fn tenant_ids_by_post_ids_batch_shape_matches_per_id_read() {
        let db = migrated_db().await.expect("迁移后的临时库");
        // 显式 post_id 插入，覆盖两个租户 + 一行软删
        for (pid, tid, del) in [
            (9101i64, 7i64, "0"),
            (9102, 7, "0"),
            (9103, 8, "0"),
            (9104, 7, "2"),
        ] {
            let sql = format!(
                "INSERT INTO sys_post (post_id, tenant_id, post_code, post_name, post_sort, \
                 del_flag) VALUES ({pid}, {tid}, 'b252-{pid}', 'post-{pid}', 0, '{del}')"
            );
            db.execute_unprepared(&sql).await.expect("插入岗位测试行");
        }
        let store: std::sync::Arc<dyn crate::shared_store::SharedStore> =
            std::sync::Arc::new(crate::shared_store::LocalStore::new(db.clone()));
        let svc = SysPostService::new(db.clone(), store);
        let map = svc
            .tenant_ids_by_post_ids(&[9101, 9102, 9103, 9104, 9999])
            .await
            .expect("批量映射不得报错");

        assert_eq!(map.len(), 3, "软删行 9104 与不存在行 9999 都不得进 map");
        assert_eq!(map.get(&9101).copied(), Some(7), "租户 7 岗位归属");
        assert_eq!(map.get(&9102).copied(), Some(7), "同租户第二行也进 map");
        assert_eq!(
            map.get(&9103).copied(),
            Some(8),
            "跨租岗位 tenant_id 原样返回"
        );
        assert!(!map.contains_key(&9104), "软删行等价于 not_found");
        assert!(!map.contains_key(&9999), "不存在行不得进 map");

        // 复现 handler 的 all_resolved 语义：全部 id 命中 + 全部 tenant_allowed 才解析成功。
        let ids = [9101i64, 9102, 9103];
        let distinct: std::collections::HashSet<i64> = ids.iter().copied().collect();
        let all_same_tenant = distinct.iter().all(|id| map.contains_key(id))
            && map.values().all(|tid| tenant_allowed(7, *tid));
        assert!(
            !all_same_tenant,
            "租户 7 操作者面对跨租 9103，all_resolved 必须为 false（对齐原 get_post_by_id 的 forbidden）"
        );
        let ids_same = [9101i64, 9102];
        let distinct_same: std::collections::HashSet<i64> = ids_same.iter().copied().collect();
        let tids_same: Vec<i64> = distinct_same
            .iter()
            .filter_map(|id| map.get(id).copied())
            .collect();
        let all_same = distinct_same.iter().all(|id| map.contains_key(id))
            && tids_same.iter().all(|tid| tenant_allowed(7, *tid));
        assert!(all_same, "两个同租岗位应解析为单一主体租户");
        assert_eq!(tids_same, vec![7, 7], "同租岗位 tenant_id 列表");
    }

    /// b252 B1 静态锁：批量删除岗位的审计归属预解析不得退回逐条 `get_post_by_id` N+1。
    /// 纯源码对账，覆盖 handler 自身（user/role 同族已批量化，post 是最后的漏网点）。
    #[test]
    fn batch_delete_audit_uses_bulk_lookup_not_n_plus_one() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src/handler/sys_post_handler.rs");
        let src = std::fs::read_to_string(&path).expect("读取 post handler 源码");
        // 只截取批量删除 `remove` 函数体（单条 get/update 合法使用 get_post_by_id，不得误伤）
        let start = src
            .find("pub async fn remove(")
            .expect("批量删除 remove 入口");
        let after = &src[start..];
        let end = after.find("\npub async fn ").unwrap_or(after.len());
        let body: String = after[..end]
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !body.contains("get_post_by_id"),
            "remove 函数体不得逐条 get_post_by_id（N+1 回归）"
        );
        assert!(
            body.contains("tenant_ids_by_post_ids"),
            "必须走批量口径 tenant_ids_by_post_ids"
        );
        assert!(
            body.contains("tenant_allowed"),
            "必须保留跨租户 all_resolved 语义（对齐原 forbidden 判据）"
        );
    }

    /// b475：`sys_post.del_flag` 可空（迁移 `.char().default("0")` 无 NOT NULL），
    /// NULL = 存活（b326 口径）。Repository 的存活读点必须 NULL-safe——
    /// 否则 NULL 存活的岗位在列表/点查/批删/patch 查重里整类消失。
    #[tokio::test]
    async fn post_null_del_flag_is_treated_as_alive() {
        let db = migrated_db().await.expect("迁移后的临时库");
        // 一行 del_flag IS NULL（存量数据形态），一行 '2'（已软删）
        db.execute_unprepared(
            "INSERT INTO sys_post (post_id, tenant_id, post_code, post_name, post_sort, del_flag) \
             VALUES (9201, 7, 'b475-null', 'null-post', 0, NULL)",
        )
        .await
        .expect("插入 NULL del_flag 岗位");
        db.execute_unprepared(
            "INSERT INTO sys_post (post_id, tenant_id, post_code, post_name, post_sort, del_flag) \
             VALUES (9202, 7, 'b475-deleted', 'deleted-post', 0, '2')",
        )
        .await
        .expect("插入软删岗位");
        let repo = crate::repository::sys_post::SysPostRepository::new(db.clone());

        let active = repo.find_active_all(Some(7)).await.expect("列表");
        assert!(
            active.iter().any(|p| p.post_id == 9201),
            "NULL del_flag 的存活岗位必须出现在列表（旧 eq(\"0\") 会整类漏掉）"
        );
        assert!(
            !active.iter().any(|p| p.post_id == 9202),
            "del_flag='2' 的岗位不得出现在列表"
        );
        // 点查同样必须命中 NULL 存活行
        assert!(
            repo.find_active_by_id(9201).await.expect("点查").is_some(),
            "NULL 存活岗位必须能按 id 点查到（否则删改会报 not_found）"
        );
        assert!(
            repo.find_active_by_id(9202).await.expect("点查").is_none(),
            "软删岗位不得按 id 命中"
        );
        // active_id_tenant_pairs 也必须把 NULL 存活行算作已解析（否则分配岗位会误判 400）
        let pairs = repo
            .active_id_tenant_pairs(&[9201, 9202])
            .await
            .expect("配对");
        assert!(
            pairs.iter().any(|(id, _)| *id == 9201),
            "NULL 存活岗位必须进 (id, tenant_id) 配对"
        );
        assert!(
            !pairs.iter().any(|(id, _)| *id == 9202),
            "软删岗位不得进配对"
        );
    }

    /// b475 形状锁：五张 `del_flag` 可空表（sys_post / sys_job / sys_dict_type /
    /// sys_dict_data / sys_menu）的 Repository 与相关 service 存活读点必须走共享
    /// NULL-safe 谓词，不得再出现裸 `DelFlag.eq("0")`。判据用生产视图（剥注释/测试），
    /// 祖先文件 `common/alive.rs` 定义的共享谓词本身不计入。
    #[test]
    fn nullable_del_flag_tables_use_shared_null_safe_predicate() {
        use crate::common::prod_scan::{Scan, prod_file};
        let files = [
            "src/repository/sys_post.rs",
            "src/repository/sys_job.rs",
            "src/repository/sys_dict_type.rs",
            "src/repository/sys_dict_data.rs",
            "src/repository/sys_menu.rs",
            "src/service/sys_menu_service.rs",
        ];
        for rel in files {
            let text = prod_file(rel, &Scan::default()).text();
            assert_eq!(
                text.matches("DelFlag.eq(\"0\")").count(),
                0,
                "{rel} 的 del_flag 存活读点不得再用裸 eq(\"0\")（该表 del_flag 可空，NULL=存活，b326 口径）"
            );
        }
        // sys_menu 的按用户取菜单裸 SQL 两支也必须带 NULL 分支
        let menu = prod_file("src/repository/sys_menu.rs", &Scan::default()).text();
        assert_eq!(
            menu.matches("m.del_flag IS NULL").count(),
            2,
            "find_by_user_id 的 MySQL/通用两支 SQL 都必须 NULL-safe（否则 NULL 存活菜单从路由树消失）"
        );
    }

    /// b559：只改名称的 PUT 不得把未传 remark 清空；显式空串仍可清空。
    #[tokio::test]
    async fn edit_post_preserves_remark_when_omitted() {
        use sea_orm::ConnectionTrait;
        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        db.execute_unprepared(
            "INSERT INTO sys_post (tenant_id, post_id, post_code, post_name, post_sort, \
             status, del_flag, create_by, create_time, update_by, update_time, remark) \
             VALUES (0, 9502, 'b559-post', 'old-name', 3, '0', '0', 'seed', \
             '2026-12-17 00:00:00', 'seed', '2026-12-17 00:00:00', 'keep-me')",
        )
        .await
        .expect("插入岗位");
        let store: std::sync::Arc<dyn crate::shared_store::SharedStore> =
            std::sync::Arc::new(crate::shared_store::LocalStore::new(db.clone()));
        let svc = SysPostService::new(db, store);
        let saved = svc
            .edit_post(
                PostEditDto {
                    post_id: 9502,
                    post_code: "b559-post".into(),
                    post_name: "new-name".into(),
                    post_sort: None,
                    status: None,
                    remark: None,
                },
                "tester",
                0,
            )
            .await
            .expect("只改名称");
        assert_eq!(saved.remark.as_deref(), Some("keep-me"), "未传备注应保留");
        assert_eq!(saved.post_sort, 3, "未传排序应保留");
        assert_eq!(saved.status.as_deref(), Some("0"), "未传状态应保留");

        let cleared = svc
            .edit_post(
                PostEditDto {
                    post_id: 9502,
                    post_code: "b559-post".into(),
                    post_name: "new-name".into(),
                    post_sort: None,
                    status: None,
                    remark: Some(String::new()),
                },
                "tester",
                0,
            )
            .await
            .expect("显式清空备注");
        assert_eq!(cleared.remark.as_deref(), Some(""), "显式空串应清空备注");
    }

    /// b573：真迁移库回归——新增/编辑唯一冲突 400、编辑 CAS 推进 update_time
    /// 且保留缺省字段、批量删除去重与行数校验、重复删 404 且不重复写审计、
    /// 仓储软删 SQL 带存活过滤。
    #[tokio::test]
    async fn b573_post_writes_unique_cas_delete_and_audit_on_migrated_db() {
        use crate::entity::sys_audit_change::{Column as AuditCol, Entity as AuditEntity};
        use crate::shared_store::{LocalStore, SharedStore};
        use sea_orm::sea_query::Expr;
        use sea_orm::{ColumnTrait, EntityTrait, PaginatorTrait, QueryFilter};
        use std::sync::Arc;

        let db = crate::repository::test_support::migrated_db()
            .await
            .unwrap();
        let store: Arc<dyn SharedStore> = Arc::new(LocalStore::new(db.clone()));
        let svc = SysPostService::new(db.clone(), store);

        let added = svc
            .add_post(
                PostAddDto {
                    post_code: "b573-post-a".into(),
                    post_name: "原始岗位".into(),
                    post_sort: Some(7),
                    status: Some("0".into()),
                    remark: Some("keep-me".into()),
                },
                "tester",
                0,
            )
            .await
            .expect("新增岗位");
        let id_a = added.post_id;

        let dup = svc
            .add_post(
                PostAddDto {
                    post_code: "b573-post-a".into(),
                    post_name: "重复编码".into(),
                    post_sort: Some(1),
                    status: Some("0".into()),
                    remark: None,
                },
                "tester",
                0,
            )
            .await
            .expect_err("重复编码必须 400");
        assert_eq!(dup.code, 400, "重复 add 应为业务 400 而非 500");
        assert!(
            dup.message.contains("岗位编码"),
            "文案应指向编码冲突: {}",
            dup.message
        );

        let added_b = svc
            .add_post(
                PostAddDto {
                    post_code: "b573-post-b".into(),
                    post_name: "另一位岗位".into(),
                    post_sort: Some(2),
                    status: Some("0".into()),
                    remark: None,
                },
                "tester",
                0,
            )
            .await
            .expect("新增第二个岗位");
        let id_b = added_b.post_id;

        let old_time =
            chrono::NaiveDateTime::parse_from_str("2020-01-01 00:00:00", "%Y-%m-%d %H:%M:%S")
                .unwrap();
        SysPostEntity::update_many()
            .col_expr(PostColumn::UpdateTime, Expr::value(Some(old_time)))
            .filter(PostColumn::PostId.eq(id_a))
            .exec(&db)
            .await
            .unwrap();

        let edited = svc
            .edit_post(
                PostEditDto {
                    post_id: id_a,
                    post_code: "b573-post-a".into(),
                    post_name: "改名岗位".into(),
                    post_sort: None,
                    status: None,
                    remark: None,
                },
                "editor",
                0,
            )
            .await
            .expect("CAS 编辑成功");
        assert_eq!(edited.post_sort, 7, "未传排序应保留");
        assert_eq!(edited.status.as_deref(), Some("0"), "未传状态应保留");
        assert_eq!(edited.remark.as_deref(), Some("keep-me"), "未传备注应保留");
        assert_eq!(
            edited.create_by.as_deref(),
            Some("tester"),
            "create_by 不应被覆盖"
        );
        let edited_time = edited.update_time.expect("update_time 应存在");
        assert!(edited_time > old_time, "编辑必须推进 update_time");

        let audit_count = |action: &'static str| {
            let db = db.clone();
            let id = id_a.to_string();
            async move {
                AuditEntity::find()
                    .filter(AuditCol::TableName.eq("sys_post"))
                    .filter(AuditCol::RowPk.eq(id))
                    .filter(AuditCol::Action.eq(action))
                    .count(&db)
                    .await
                    .unwrap()
            }
        };
        assert_eq!(audit_count("INSERT").await, 1);
        assert_eq!(audit_count("UPDATE").await, 1);

        // 改名撞码：400 且原行不变
        let clash = svc
            .edit_post(
                PostEditDto {
                    post_id: id_a,
                    post_code: "b573-post-b".into(),
                    post_name: "撞码岗位".into(),
                    post_sort: Some(9),
                    status: None,
                    remark: None,
                },
                "editor",
                0,
            )
            .await
            .expect_err("撞码必须 400");
        assert_eq!(clash.code, 400);
        assert!(
            clash.message.contains("岗位编码"),
            "撞码文案应指向编码: {}",
            clash.message
        );
        let after_clash = svc.get_post_by_id(id_a, 0).await.unwrap();
        // 批删只命中目标 id，另一个岗位必须仍存活
        let row_b = SysPostEntity::find_by_id(id_b)
            .one(&db)
            .await
            .unwrap()
            .expect("第二岗位仍在");
        assert_eq!(row_b.del_flag.as_deref(), Some("0"));
        assert_eq!(after_clash.post_code, "b573-post-a");
        assert_eq!(after_clash.post_name, "改名岗位");
        assert_eq!(
            after_clash.update_time,
            Some(edited_time),
            "撞码不得改写原行"
        );
        assert_eq!(audit_count("UPDATE").await, 1, "撞码不得新增审计");

        // 重复 id 批量删除去重，且只记一条 DELETE 审计
        svc.delete_posts(vec![id_a, id_a], "deleter", 0)
            .await
            .expect("批量删除应去重成功");
        let deleted_row = SysPostEntity::find_by_id(id_a)
            .one(&db)
            .await
            .unwrap()
            .expect("软删行仍在");
        assert_eq!(deleted_row.del_flag.as_deref(), Some("2"));
        assert!(deleted_row.post_code.starts_with("b573-post-a_deleted_"));
        assert_eq!(audit_count("DELETE").await, 1, "去重后只写一条 DELETE 审计");

        let again = svc
            .delete_posts(vec![id_a], "deleter", 0)
            .await
            .expect_err("重复删除应 404");
        assert_eq!(again.code, 404);
        assert!(
            again.message.contains("岗位不存在"),
            "重复删文案: {}",
            again.message
        );
        assert_eq!(audit_count("DELETE").await, 1, "重复删不得重复记账");
        let second_row = SysPostEntity::find_by_id(id_a)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            second_row.update_time, deleted_row.update_time,
            "重复删不得改写删除时刻"
        );

        // 仓储内软删 SQL 自身带存活过滤：对已软删行更新 0 行
        let repo = crate::repository::sys_post::SysPostRepository::new(db.clone());
        let affected = repo
            .soft_delete_with_rename_conn(&db, id_a, "x_deleted_1".into())
            .await
            .unwrap()
            .rows_affected;
        assert_eq!(affected, 0, "仓储软删 SQL 必须过滤存活行");
    }

    /// b573 形状锁：岗位三类写入口共用 rbac_bind 共享闸，编辑走 CAS 与
    /// 显式列更新，删除校验影响行数且仓储软删带存活过滤。
    #[test]
    fn post_writes_share_rbac_guard_cas_and_delete_row_count_contract() {
        let prod = crate::common::prod_scan::prod_file(
            "src/service/sys_post_service.rs",
            &crate::common::prod_scan::Scan::default(),
        )
        .text();
        let prod = prod.as_str();
        let body = |sig: &str| {
            crate::common::prod_scan::fn_body(prod, sig).unwrap_or_else(|| panic!("缺函数 {sig}"))
        };
        let guard = "write_guard::acquire_rbac_bind(&self.store)";
        let add = body("pub async fn add_post(");
        let edit = body("pub async fn edit_post(");
        let delete = body("pub async fn delete_posts(");
        for (name, text) in [
            ("add_post", add),
            ("edit_post", edit),
            ("delete_posts", delete),
        ] {
            let g = text
                .find(guard)
                .unwrap_or_else(|| panic!("{name} 缺 rbac_bind 共享闸"));
            assert!(
                !text.contains("update_conn(txn"),
                "{name} 不得回退整行 update_conn"
            );
            if name == "add_post" {
                assert!(g < text.find("find_by_post_code(").unwrap());
                assert!(text.contains("is_unique_violation"));
                assert!(text.contains("error.post.code_exists"));
            }
            if name == "edit_post" {
                assert!(g < text.find("get_post_by_id(").unwrap());
                assert!(text.contains("SysPostEntity::update_many()"));
                assert!(text.contains("PostColumn::UpdateTime.eq("));
                assert!(text.contains("changed.rows_affected != 1"));
                assert!(text.contains("error.post.conflict"));
                assert!(text.contains("error.post.not_found"));
            }
            if name == "delete_posts" {
                assert!(text.contains("post_ids.is_empty()"));
                assert!(text.contains("deleted.rows_affected != 1"));
                assert!(text.contains("error.post.not_found"));
            }
        }
        let repo = crate::common::prod_scan::prod_file(
            "src/repository/sys_post.rs",
            &crate::common::prod_scan::Scan::default(),
        )
        .text();
        for sig in [
            "pub async fn soft_delete(",
            "pub async fn soft_delete_conn<",
            "pub async fn soft_delete_with_rename_conn<",
        ] {
            let start = repo.find(sig).unwrap_or_else(|| panic!("缺仓储函数 {sig}"));
            let rest = &repo[start..];
            let end = rest.find("\n    }\n").unwrap_or(rest.len());
            let text = &rest[..end];
            assert!(
                text.contains("del_flag_alive_condition"),
                "{sig} 缺存活过滤"
            );
        }
        assert!(repo.contains("pub async fn find_active_by_id_conn<"));
        let zh = include_str!("../../locales/zh-CN.yml");
        let en = include_str!("../../locales/en-US.yml");
        assert!(zh.contains("conflict: 岗位已被其他操作修改或删除"));
        assert!(en.contains("conflict: The post was modified or deleted"));
    }

    /// b592：PostQueryDto 的 beginTime/endTime 必须真实参与列表与导出筛选，
    /// 非法/倒置区间返回 400（不得静默退化成全量）。
    #[tokio::test]
    async fn post_page_and_export_apply_create_time_range() {
        let db = migrated_db().await.expect("迁移后的临时库");
        db.execute_unprepared(
            "INSERT INTO sys_post (post_id, tenant_id, post_code, post_name, post_sort, create_time, del_flag) \
             VALUES (9311, 7, 'b592-old', 'old-post', 0, '2019-06-01 00:00:00', '0'), \
                    (9312, 7, 'b592-new', 'new-post', 0, '2026-06-01 12:00:00', '0')",
        )
        .await
        .expect("插入岗位时间区间测试行");
        let store: std::sync::Arc<dyn crate::shared_store::SharedStore> =
            std::sync::Arc::new(crate::shared_store::LocalStore::new(db.clone()));
        let svc = SysPostService::new(db.clone(), store);
        let query = || PostQueryDto {
            page_num: 1,
            page_size: 10,
            order_by_column: None,
            is_asc: None,
            post_code: None,
            post_name: None,
            status: None,
            begin_time: Some("2026-01-01".to_string()),
            end_time: Some("2026-12-31".to_string()),
        };

        let (rows, total) = svc
            .get_post_page(query(), Some(7))
            .await
            .expect("时间筛选列表应成功");
        assert_eq!(total, 1, "仅 2026 年创建的岗位命中");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].post_id, 9312);

        let exported = svc
            .export_posts(query(), Some(7))
            .await
            .expect("时间筛选导出应成功");
        assert_eq!(exported.len(), 1, "导出必须与列表同口径");
        assert_eq!(exported[0].post_id, 9312);

        let mut bad = query();
        bad.begin_time = Some("2026-12-31".to_string());
        bad.end_time = Some("2026-01-01".to_string());
        let err = svc
            .get_post_page(bad, Some(7))
            .await
            .expect_err("倒置区间必须 400");
        assert_eq!(err.code, 400, "倒置时间区间返回 400");
    }
}

#[cfg(test)]
mod b637_tests {
    use super::*;
    use crate::repository::test_support::migrated_db;
    use sea_orm::ConnectionTrait;

    fn workbook(headers: &[&str], rows: &[&[&str]]) -> Vec<u8> {
        let mut wb = rust_xlsxwriter::Workbook::new();
        let ws = wb.add_worksheet();
        ws.set_name("post_import").unwrap();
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

    #[tokio::test]
    async fn post_import_inserts_updates_and_reports_row_errors() {
        let db = migrated_db().await.expect("迁移后的临时库");
        db.execute_unprepared(
            "INSERT INTO sys_post (post_id, tenant_id, post_code, post_name, post_sort, status, del_flag) \
             VALUES (9611, 8, 'IMP-X', '跨租岗位', 0, '0', '0')",
        )
        .await
        .expect("播种跨租岗位");
        let store: std::sync::Arc<dyn crate::shared_store::SharedStore> =
            std::sync::Arc::new(crate::shared_store::LocalStore::new(db.clone()));
        let svc = SysPostService::new(db.clone(), store);

        let bytes = workbook(
            &["岗位编码", "岗位名称", "显示顺序", "状态", "备注"],
            &[
                &["IMP-A", "岗位A", "1", "正常", "备注A"],
                &["IMP-A", "重复岗位", "2", "正常", ""],
                &["IMP-B", "", "0", "正常", ""],
                &["IMP-X", "试图覆盖跨租", "0", "正常", ""],
                &["IMP-C", "岗位C", "999", "停用", ""],
            ],
        );
        let checked = precheck_post_import_xlsx(&bytes).expect("预检应成功");
        assert_eq!(checked.total_rows, 5);
        // row3 批内重复、row4 岗位名称必填为空；IMP-X（跨租冲突）与 IMP-C 结构合法，归属判定在导入阶段。
        assert_eq!(checked.valid_rows, 3);
        assert_eq!(checked.invalid_rows, 2);
        assert_eq!(checked.error_list.len(), 2);
        assert_eq!(checked.error_list[0].row_num, 3);
        assert_eq!(checked.error_list[1].row_num, 4);

        let result = svc
            .import_posts(&bytes, true, "tester", 99, 7)
            .await
            .expect("岗位导入应成功执行");
        assert_eq!(result.success, 2, "IMP-A 与 IMP-C 应新增成功");
        let err_rows: Vec<u32> = result.error_list.iter().map(|e| e.row_num).collect();
        assert_eq!(err_rows, vec![3, 4, 5], "错误行号升序且覆盖重复/必填/跨租");

        let imported_a = svc
            .post_repo
            .find_by_post_code("IMP-A")
            .await
            .unwrap()
            .expect("IMP-A 应已入库");
        assert_eq!(imported_a.tenant_id, 7);
        assert_eq!(imported_a.post_name, "岗位A");
        assert_eq!(imported_a.post_sort, 1);
        let imported_c = svc
            .post_repo
            .find_by_post_code("IMP-C")
            .await
            .unwrap()
            .expect("IMP-C 应已入库");
        assert_eq!(imported_c.status.as_deref(), Some("1"));
        assert_eq!(imported_c.post_sort, 999);
        let cross = svc
            .post_repo
            .find_by_post_code("IMP-X")
            .await
            .unwrap()
            .expect("跨租岗位仍在");
        assert_eq!(cross.post_name, "跨租岗位", "跨租行不得被覆盖");

        // 未开启覆盖更新：已存在编码必须进入失败行且原值不变
        let bytes_update = workbook(
            &["岗位编码", "岗位名称", "显示顺序", "状态", "备注"],
            &[&["IMP-A", "岗位A改", "5", "停用", "新备注"]],
        );
        let denied = svc
            .import_posts(&bytes_update, false, "tester", 99, 7)
            .await
            .expect("导入应返回逐行错误而非整体失败");
        assert_eq!(denied.success, 0);
        assert_eq!(denied.error_list.len(), 1);
        assert!(
            denied.error_list[0].error.contains("IMP-A"),
            "重复错误应点名岗位编码：{}",
            denied.error_list[0].error
        );
        let unchanged = svc
            .post_repo
            .find_by_post_code("IMP-A")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(unchanged.post_name, "岗位A");

        // 开启覆盖更新：同租户行整行覆盖，归属租户不变
        let updated = svc
            .import_posts(&bytes_update, true, "tester", 99, 7)
            .await
            .expect("覆盖更新应成功");
        assert_eq!(updated.success, 1);
        assert!(updated.error_list.is_empty());
        let after = svc
            .post_repo
            .find_by_post_code("IMP-A")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after.post_name, "岗位A改");
        assert_eq!(after.post_sort, 5);
        assert_eq!(after.status.as_deref(), Some("1"));
        assert_eq!(after.remark.as_deref(), Some("新备注"));
        assert_eq!(after.tenant_id, 7);
    }

    #[test]
    fn post_import_precheck_rejects_missing_required_header() {
        let bytes = workbook(&["岗位编码", "状态"], &[&["IMP-A", "正常"]]);
        let err = precheck_post_import_xlsx(&bytes).expect_err("缺少岗位名称列必须 400");
        assert_eq!(err.code, 400);
    }
}
