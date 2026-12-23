// stepby-axum/src/handler/sys_scim_group_handler.rs
//! v5-D12 Group：SCIM 组管理端接口（JWT 鉴权，管理界面用）。
//!
//! 职责边界：组权威在 IdP——管理端**不提供建组**（经 SCIM POST /Groups 创建），
//! 仅提供：列表 / 详情（成员只读）/ 绑定与映射类型编辑（全成员联动 diff）/ 删除。
//! ScimError → AppError 按 status 映射（400/404/409/500）。

use axum::Json;
use axum::extract::{Path, Query, State};
use serde::Deserialize;
use std::sync::Arc;

use crate::common::constants::MAX_BATCH_DELETE_SIZE;
use crate::common::{AjaxResult, AppError, TableDataInfo};
use crate::middleware::Operator;
use crate::service::scim_group_service::{ScimGroupAdminDetail, ScimGroupAdminRow};
use crate::service::scim_service::ScimError;
use crate::state::AppState;
use crate::utils::parse_id_list;

/// ScimError → AppError（管理端走全局 AppError 体系）
///
/// b288：旧实现只映射 400/404/409，其余（尤其 `403` 跨租户越权）落进 `_ => internal`
/// 被吞成 500——租户操作者绑跨租户角色/部门时拿到"内部错误"而非"禁止访问"，与
/// 协议端 `scim_error_response_for_app` 尊重任意 status 的口径漂移。`AppError.code`
/// 即 HTTP 状态码（`IntoResponse` 按 code 映射），故这里尊重 `ScimError.status` 的
/// 任意合法 4xx/5xx；仅当状态串不可解析 / 越界时才 fail-closed 回落 500。
/// 常见码走语义构造器（文案/重试语义一致），其余用通用 `AppError::new`。
fn scim_to_app(e: ScimError) -> AppError {
    let status = e
        .status
        .parse::<u16>()
        .ok()
        .filter(|s| (400..=599).contains(s));
    match status {
        None => AppError::internal(&e.detail),
        Some(400) => AppError::bad_request(&e.detail),
        Some(401) => AppError::unauthorized(&e.detail),
        Some(403) => AppError::forbidden(&e.detail),
        Some(404) => AppError::not_found(&e.detail),
        Some(409) => AppError::conflict(&e.detail),
        Some(429) => AppError::new(429, &e.detail),
        Some(s) => AppError::new(s as i32, &e.detail),
    }
}

/// 列表查询参数
///
/// b425：平台查询参数统一 camelCase；本 DTO 此前只认 snake_case，按约定拼
/// `pageNum` 的调用方会被 axum 的 Query 拒绝成 400「请求参数解析失败」（不点名字段）。
/// `alias` 保留旧名 ⇒ 现有调用零改动。
#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[serde(rename_all = "camelCase")]
pub struct ScimGroupQueryDto {
    #[serde(alias = "page_num")]
    pub page_num: Option<u64>,
    #[serde(alias = "page_size")]
    pub page_size: Option<u64>,
    #[serde(alias = "display_name")]
    pub display_name: Option<String>,
    #[serde(alias = "mapping_type")]
    pub mapping_type: Option<String>,
}

/// GET /system/scimGroup/list
#[utoipa::path(
    get,
    path = "/system/scimGroup/list",
    params(ScimGroupQueryDto),
    responses(
        (status = 200, description = "SCIM 组分页列表", body = TableDataInfo<ScimGroupAdminRow>),
        (status = 500, description = "服务器错误"),
    ),
    tag = "system-scim-group"
)]
pub async fn list(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Query(q): Query<ScimGroupQueryDto>,
) -> Result<TableDataInfo<ScimGroupAdminRow>, AppError> {
    // b483：clamp 下沉到 `scim_group_service::admin_list` 的 `page_args`——
    // 在 handler 提前 clamp 会让 service 看不到原始请求值，`x-page-size-clamped`
    // 永远不触发（同 dataRule 的形态）。
    let page = q.page_num.unwrap_or(1);
    let page_size = q.page_size.unwrap_or(10);
    let (rows, total) = state
        .scim_group_service
        .admin_list(
            operator.tenant_id(),
            page,
            page_size,
            q.display_name.as_deref(),
            q.mapping_type.as_deref(),
        )
        .await
        .map_err(scim_to_app)?;
    Ok(TableDataInfo::new(total, rows))
}

/// GET /system/scimGroup/{id}
#[utoipa::path(
    get,
    path = "/system/scimGroup/{id}",
    responses(
        (status = 200, description = "SCIM 组详情（成员只读 + 绑定）", body = AjaxResult<ScimGroupAdminDetail>),
        (status = 404, description = "组不存在"),
    ),
    tag = "system-scim-group"
)]
pub async fn get_info(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(id): Path<i64>,
) -> Result<AjaxResult<ScimGroupAdminDetail>, AppError> {
    let detail = state
        .scim_group_service
        .admin_detail(id, operator.tenant_id())
        .await
        .map_err(scim_to_app)?;
    Ok(AjaxResult::success(detail))
}

/// PUT /system/scimGroup/{id} 请求体：映射类型与/或绑定集合（全量替换）
#[derive(Debug, Deserialize, utoipa::ToSchema, ts_rs::TS)]
#[serde(rename_all = "camelCase")]
#[ts(
    export,
    export_to = "ScimGroupAdminUpsertDto.ts",
    rename_all = "camelCase"
)]
#[schema(as = ScimGroupAdminUpsertDto)]
pub struct ScimGroupAdminUpsertDto {
    /// 映射类型（role/dept）；变更前置：当前绑定必须为空
    pub mapping_type: Option<String>,
    /// 绑定目标 id 全量集合（role→role_id / dept→dept_id）；None = 不动绑定
    pub binding_target_ids: Option<Vec<i64>>,
}

/// PUT /system/scimGroup/{id}
#[utoipa::path(
    put,
    path = "/system/scimGroup/{id}",
    request_body = ScimGroupAdminUpsertDto,
    responses(
        (status = 200, description = "更新后详情（绑定变更已联动全成员授权）", body = AjaxResult<ScimGroupAdminDetail>),
        (status = 400, description = "mappingType 非法 / 变更前置不满足 / 绑定目标不存在"),
    ),
    tag = "system-scim-group"
)]
pub async fn edit(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(id): Path<i64>,
    Json(body): Json<ScimGroupAdminUpsertDto>,
) -> Result<AjaxResult<ScimGroupAdminDetail>, AppError> {
    let detail = state
        .scim_group_service
        .admin_update(
            id,
            operator.tenant_id(),
            operator.user_id_i64()?,
            operator.username(),
            body.mapping_type,
            body.binding_target_ids,
        )
        .await
        .map_err(scim_to_app)?;
    Ok(AjaxResult::success(detail))
}

/// DELETE /system/scimGroup/{id}（= SCIM DELETE 同语义：软删 + 撤仅 scim 来源授权）
/// 支持逗号分隔多 id 批量删除（与字典模块 `/system/dict/type/{dictIds}` 惯例一致，
/// 复用同一路由路径避免 matchit 参数段冲突）。
#[utoipa::path(
    delete,
    path = "/system/scimGroup/{id}",
    params(
        ("id" = String, Path, description = "SCIM 组 ID（单个 id 或逗号分隔 id 列表）")
    ),
    responses(
        (status = 200, description = "删除成功", body = AjaxResult<crate::common::NoData>),
        (status = 400, description = "ID 不合法 / 超出批量上限"),
        (status = 404, description = "组不存在"),
    ),
    tag = "system-scim-group"
)]
pub async fn remove(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(ids): Path<String>,
) -> Result<AjaxResult<crate::common::NoData>, AppError> {
    let id_list: Vec<i64> = parse_id_list::<i64>(&ids)?;

    if id_list.is_empty() {
        return Err(AppError::bad_request(&crate::tr!(
            "error.common.id_invalid"
        )));
    }
    if id_list.len() > MAX_BATCH_DELETE_SIZE {
        return Err(AppError::bad_request(&crate::tr!(
            "error.common.batch_size_exceeded",
            max = MAX_BATCH_DELETE_SIZE
        )));
    }

    state
        .scim_group_service
        .admin_batch_delete(
            id_list,
            operator.tenant_id(),
            operator.user_id_i64()?,
            operator.username(),
        )
        .await
        .map_err(scim_to_app)?;
    Ok(AjaxResult::success_msg(&crate::tr!("msg.success.delete")))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// b288：管理端 SCIM 组越权（403）不得被吞成 500。
    /// 这组断言把 `scim_to_app` 的"尊重 ScimError.status"钉成可证伪事实：
    /// 去掉任一 4xx 映射臂都会让对应用例红。
    #[test]
    fn scim_to_app_respects_client_error_status_without_collapsing_to_500() {
        let cases = [
            (400, 400),
            (401, 401),
            (403, 403), // 跨租户绑定越权——本轮核心
            (404, 404),
            (409, 409),
            (429, 429),
            (422, 422),
            (503, 503),
        ];
        for (in_status, expect) in cases {
            let app = scim_to_app(ScimError::new(in_status, "detail"));
            assert_eq!(
                app.code, expect,
                "ScimError {in_status} 必须映射为 AppError {expect}，不得吞成 500"
            );
        }
    }

    #[test]
    fn scim_to_app_fails_closed_on_invalid_status() {
        // 非数字 / 越界 status 回落 500（fail-closed，不放行）
        for bad in ["garbage", "200", "700", ""] {
            let mut e = ScimError::new(403, "detail");
            e.status = bad.to_string();
            assert_eq!(scim_to_app(e).code, 500, "非法 status `{bad}` 必须回落 500");
        }
    }
}
