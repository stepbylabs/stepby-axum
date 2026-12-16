//! 岗位模块 Service 层
//!
//! 职责：
//! - 岗位 CRUD、post_code 唯一性校验
//! - 删除前预检 sys_user_post 关联（有关联则拒绝删除）
//! - 不依赖任何 Web 框架类型（axum / tower / tower-http）
//! - 数据访问通过 Repository 层委托

use futures::future::FutureExt;
use garde::Validate;
use sea_orm::{DatabaseConnection, Set, TransactionTrait};
use serde::Deserialize;
use utoipa::{IntoParams, ToSchema};

use crate::common::error::ServiceError;
use crate::common::page::{PageDomain, default_page_num, default_page_size};
use crate::common::sort::{self, SortOrder};
use crate::entity::sys_post::{
    ActiveModel as SysPostActiveModel, Column as PostColumn, Model as SysPostModel,
};
use crate::repository::sys_post::SysPostRepository;
use crate::repository::sys_user_post::SysUserPostRepository;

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
    /// 支持 post_code 模糊、post_name 模糊、status 精确筛选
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

        let (rows, total) = self
            .post_repo
            .find_page_filtered(
                offset,
                limit,
                query.post_code.as_deref(),
                query.post_name.as_deref(),
                query.status.as_deref(),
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

        // post_code 唯一性校验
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
            .transaction::<_, SysPostModel, sea_orm::DbErr>(|txn| {
                let post_repo = post_repo.clone();
                let am = am;
                let operator = operator_owned.clone();
                Box::pin(async move {
                    let model = post_repo.base().insert_conn(txn, am).await?;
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
            .await?;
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
        // 部分更新语义快照（2026-09-26 缺陷修复）：`existing` 随即被 `into()` 转移；
        // 未传排序/状态时保持现值，避免排序被归零、岗位被静默置 NULL 失效
        let existing_sort = existing.post_sort;
        let existing_status = existing.status.clone();
        // b559：remark 同属部分更新字段——未传保持现值，显式空串才清空
        let existing_remark = existing.remark.clone();
        // 审计合规域：变更前快照（必须在 existing 被 move 进 ActiveModel 之前计算）
        let before_snapshot =
            crate::common::audit_snapshot::snapshot_or_null(&existing, "edit_post");
        let mut am: SysPostActiveModel = existing.into();
        am.post_code = Set(dto.post_code);
        am.post_name = Set(dto.post_name);
        am.post_sort = Set(dto.post_sort.unwrap_or(existing_sort));
        crate::common::yn_status::ensure_yn_status("status", dto.status.as_ref())?;
        am.status = Set(dto.status.or(existing_status));
        am.update_by = Set(Some(operator.to_string()));
        am.update_time = Set(Some(now));
        am.remark = Set(dto.remark.or(existing_remark));

        // 事务：更新 + 审计留痕原子化（同事务提交/回滚）
        let post_repo = self.post_repo.clone();
        let operator_owned = operator.to_string();
        let model = self
            .db()
            .transaction::<_, SysPostModel, sea_orm::DbErr>(|txn| {
                let post_repo = post_repo.clone();
                let am = am;
                let before_snapshot = before_snapshot.clone();
                let operator = operator_owned.clone();
                Box::pin(async move {
                    let model = post_repo.base().update_conn(txn, am).await?;
                    // 审计合规域：UPDATE 变更留痕（同事务提交/回滚）
                    crate::service::sys_audit_change_service::audit_update(
                        txn,
                        "sys_post",
                        &model.post_id.to_string(),
                        &before_snapshot,
                        &model,
                        None, // edit_post 签名仅携带操作人用户名，ID 由回查补齐
                        Some(operator.as_str()),
                    )
                    .await?;
                    Ok(model)
                })
            })
            .await?;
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
        // b338：与 `add_user` / `edit_user` 写 `sys_user_post` 互斥（见 write_guard 说明）。
        // 闸在事务之前抢、函数结束时释放，覆盖「预检关联 → 批量软删 → 提交」整窗。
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
                        post_repo
                            .soft_delete_with_rename_conn(txn, *post_id, renamed)
                            .await?;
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
        // 导出使用大分页，获取全部符合条件的记录（上限 EXPORT_MAX_ROWS）
        let (rows, _) = self
            .post_repo
            .find_page_filtered(
                0,
                crate::common::page::EXPORT_MAX_ROWS,
                query.post_code.as_deref(),
                query.post_name.as_deref(),
                query.status.as_deref(),
                tenant_scope,
                sort,
            )
            .await?;
        Ok(rows)
    }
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
}
