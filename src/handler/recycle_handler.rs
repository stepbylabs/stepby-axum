// stepby-axum/src/handler/recycle_handler.rs
//! 回收站（软删恢复）Handler —— b433。
//!
//! 接口（权限由 `middleware::permission` 的 `PERM_ROUTE_TABLE` 统一判定）：
//! - `GET  /system/recycle/tables`   当前视角可用的回收站分类（选择器数据源）→ `system:recycle:list`
//! - `GET  /system/recycle/list`     某张表的软删行分页列表                  → `system:recycle:list`
//! - `POST /system/recycle/restore`  批量恢复                                → `system:recycle:restore`
//! - `POST /system/recycle/purge`    批量彻底删除（物理删除，仅平台/超管）    → `system:recycle:purge`
//!
//! **为什么列表接口用 `?table=` 而恢复用 body**：列表要能被浏览器直接打开（排障时贴一条
//! URL 就能看），恢复是写操作必须有结构化 body（`ids` 数组）以便批量与上限校验。
//!
//! 三个写入口都**不做"先查后判"**：`recycle_service` 内部用带 `del_flag <> '0'` 的条件
//! UPDATE / DELETE 把"判断"和"写"合成一个原子决定，因此这里不需要额外的并发闸。

use axum::extract::{Query, State};
use std::sync::Arc;

use crate::common::ValidatedJson;
use crate::common::constants::MAX_BATCH_DELETE_SIZE;
use crate::common::error::ServiceError;
use crate::common::{AjaxResult, AppError, TableDataInfo};
use crate::middleware::Operator;
use crate::service::recycle_service::{
    self, RecycleCategory, RecyclePolicy, RecycleRow, RestoreReport,
};
use crate::state::AppState;

/// `GET /system/recycle/list` 的查询参数。
#[derive(Debug, Clone, serde::Deserialize, utoipa::IntoParams, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RecycleListQuery {
    /// 分类（物理表名），必须命中 `recycle_service::RECYCLE_TABLES`
    pub table: String,
    /// 按展示列模糊过滤
    pub keyword: Option<String>,
    pub page_num: Option<u64>,
    pub page_size: Option<u64>,
}

/// `POST /system/recycle/restore` / `purge` 的请求体。
#[derive(Debug, serde::Deserialize, utoipa::ToSchema, garde::Validate)]
#[serde(rename_all = "camelCase")]
pub struct RecycleIdBody {
    /// 分类（物理表名）。`length(chars, max = 64)` 是硬要求：`chars` 不是可选项，
    /// garde 默认按**字节**计（AGENTS 硬基线；b368 全仓 222 处修正）。
    #[garde(length(chars, min = 1, max = 64))]
    pub table: String,
    /// 主键列表。上限重复声明一次是有意的：garde 在提取期拒绝（400 带字段名），
    /// `ensure_ids_within_limit` 在服务入口再拒一次（防止后续别的提取路径绕过）。
    #[garde(length(min = 1, max = 100))]
    pub ids: Vec<i64>,
}

/// 批量上限校验：**在进入服务层之前**拒绝，避免 `IN (...)` 被塞进上千个参数
/// （PG 参数上限 65535、SQLite 默认 999，超了是驱动层报错，用户看不懂）。
///
/// 判据单一事实源是 `crate::utils::ensure_id_list_len`（`MAX_ID_LIST_LEN`），本函数只负责
/// 把它的 `ParseIdListError` 翻成本仓的统一 400 文案。**不要**在这里另写一份 `> N` 比较：
/// `json_id_list_cap_guard` 的第二条腿会扫"消费入口是否真的调了单源判据"，两份阈值必然漂移。
fn ensure_ids_within_limit(ids: &[i64]) -> Result<(), ServiceError> {
    // ① 全局硬上限：单源在 `utils::ensure_id_list_len`（`MAX_ID_LIST_LEN` = 1000）。
    //    所有 id 列表入口共用这一条，防的是"参数个数把驱动/内存打爆"。
    crate::utils::ensure_id_list_len(ids.len()).map_err(|_| {
        ServiceError::bad_request(&crate::tr!(
            "error.common.batch_size_exceeded",
            max = crate::utils::MAX_ID_LIST_LEN
        ))
    })?;
    // ② 本入口的业务上限：一次回收最多 `MAX_BATCH_DELETE_SIZE` 行（与批量删除同源）。
    //    两条都要有——只留①等于把"一次恢复 1000 条"这种误操作放进来，而且恢复结果弹窗
    //    要逐条列跳过原因，1000 行等于一份人读不完的列表。
    if ids.len() > MAX_BATCH_DELETE_SIZE {
        return Err(ServiceError::bad_request(&crate::tr!(
            "error.common.batch_size_exceeded",
            max = MAX_BATCH_DELETE_SIZE
        )));
    }
    Ok(())
}

/// GET /system/recycle/tables
#[utoipa::path(
    get,
    path = "/system/recycle/tables",
    responses(
        (status = 200, description = "查询成功", body = AjaxResult<Vec<RecycleCategory>>),
        (status = 401, description = "未登录"),
    ),
    tag = "system-recycle"
)]
pub async fn tables(operator: Operator) -> Result<AjaxResult<Vec<RecycleCategory>>, AppError> {
    let scope = crate::common::tenant::tenant_scope(operator.tenant_id());
    Ok(AjaxResult::success(recycle_service::categories(scope)))
}

/// GET /system/recycle/list
#[utoipa::path(
    get,
    path = "/system/recycle/list",
    params(RecycleListQuery),
    responses(
        (status = 200, description = "查询成功", body = TableDataInfo<RecycleRow>),
        (status = 404, description = "该表不支持回收站"),
    ),
    tag = "system-recycle"
)]
pub async fn list(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Query(query): Query<RecycleListQuery>,
) -> Result<TableDataInfo<RecycleRow>, AppError> {
    let scope = crate::common::tenant::tenant_scope(operator.tenant_id());
    let (rows, total) = recycle_service::list(
        &state.db,
        &query.table,
        scope,
        query.keyword.as_deref(),
        query.page_num.unwrap_or(1),
        query.page_size.unwrap_or(10),
    )
    .await?;
    Ok(TableDataInfo::new(total, rows))
}

/// POST /system/recycle/restore
#[utoipa::path(
    post,
    path = "/system/recycle/restore",
    request_body = RecycleIdBody,
    responses(
        (status = 200, description = "恢复完成（含逐条跳过原因）", body = AjaxResult<RestoreReport>),
    ),
    tag = "system-recycle"
)]
pub async fn restore(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    ValidatedJson(body): ValidatedJson<RecycleIdBody>,
) -> Result<AjaxResult<RestoreReport>, AppError> {
    ensure_ids_within_limit(&body.ids)?;
    let scope = crate::common::tenant::tenant_scope(operator.tenant_id());
    let report = recycle_service::restore(
        &state.db,
        &body.table,
        scope,
        &body.ids,
        operator.username(),
    )
    .await?;
    Ok(AjaxResult::success(report))
}

/// POST /system/recycle/purge
#[utoipa::path(
    post,
    path = "/system/recycle/purge",
    request_body = RecycleIdBody,
    responses(
        (status = 200, description = "彻底删除的行数", body = AjaxResult<u64>),
    ),
    tag = "system-recycle"
)]
pub async fn purge(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    ValidatedJson(body): ValidatedJson<RecycleIdBody>,
) -> Result<AjaxResult<u64>, AppError> {
    ensure_ids_within_limit(&body.ids)?;
    let scope = crate::common::tenant::tenant_scope(operator.tenant_id());
    let removed = recycle_service::purge(
        &state.db,
        &body.table,
        scope,
        &body.ids,
        Some(operator.username()),
        operator.user_id_i64().ok(),
    )
    .await?;
    Ok(AjaxResult::success(removed))
}

/// GET /system/recycle/policy
#[utoipa::path(
    get,
    path = "/system/recycle/policy",
    responses(
        (status = 200, description = "查询成功", body = AjaxResult<RecyclePolicy>),
        (status = 401, description = "未登录"),
    ),
    tag = "system-recycle"
)]
pub async fn policy(
    State(state): State<Arc<AppState>>,
) -> Result<AjaxResult<RecyclePolicy>, AppError> {
    // 读的是**启动时快照**（`AppState.config` 里那份 Settings）：与清理轮读同一份配置，
    // 界面上写着"保留 30 天"就必须真的是 30 天。这里若去读 `sys_config` 热键，就会造出
    // "界面显示 7 天、凌晨按 30 天删"的分裂（AGENTS C.7：上限/保留期类配置启动只读）。
    Ok(AjaxResult::success(recycle_service::policy(
        &state.config.recycle,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 上限判据双向：等于上限放行、超一条拒绝。
    ///
    /// 只断言"超限被拒"会放过一个恒真的实现（永远拒绝），只断言"等于上限放行"
    /// 会放过无上限的实现；两个方向都得钉。
    #[test]
    fn batch_limit_is_inclusive_on_the_boundary() {
        // ① 业务上限：等于上限放行、超一条拒绝（只测一侧会放过恒真/恒假实现）
        let ok = vec![1i64; MAX_BATCH_DELETE_SIZE];
        assert!(ensure_ids_within_limit(&ok).is_ok(), "等于上限必须放行");
        let mut over = ok.clone();
        over.push(1);
        assert!(ensure_ids_within_limit(&over).is_err(), "超一条必须拒绝");
        // ② 全局硬上限：越过 `MAX_ID_LIST_LEN` 也必须拒（它比业务上限更宽——
        //    若有人把①删掉，这一侧仍守住"参数个数"这条线）
        let huge = vec![1i64; crate::utils::MAX_ID_LIST_LEN + 1];
        assert!(
            ensure_ids_within_limit(&huge).is_err(),
            "越过全局 id 列表上限必须拒绝"
        );
        assert!(
            ensure_ids_within_limit(&[]).is_ok(),
            "空集交给服务层报 ids_required"
        );
    }
}
