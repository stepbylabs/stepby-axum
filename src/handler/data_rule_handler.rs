// stepby-axum/src/handler/data_rule_handler.rs
//! DP-01 数据权限规则管理端（平台/租户管理员）
//!
//! - GET  /system/dataRule/list  规则分页清单
//! - POST /system/dataRule       新建（rule_id 缺省）
//! - PUT  /system/dataRule/{id}  编辑（b239：与 POST 拆开，权限键对齐 `system:dataRule:edit`）
//! - DELETE /system/dataRule/{id} 软删（清关联即时收敛）

use crate::common::{AjaxResult, AppError, TableDataInfo};
use crate::middleware::Operator;
use crate::service::data_rule_service::{DataRuleDto, DataRuleService, DataRuleVo};
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, Query, State};
use serde::Deserialize;
use serde::Serialize;
use std::sync::Arc;
use utoipa::ToSchema;

/// `POST /system/dataRule` 成功体（保存后的规则主键）
///
/// 前端 `main.mjs` F101 与页面本身都按 `data.ruleId` 取值，字段名不得改。
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DataRuleSavedVo {
    pub rule_id: i64,
}

#[derive(Debug, Deserialize)]
pub struct DataRuleListQuery {
    pub page: Option<u64>,
    pub size: Option<u64>,
}

/// GET /system/dataRule/list
#[utoipa::path(
    get,
    path = "/system/dataRule/list",
    params(
        ("page" = Option<u64>, Query, description = "页码（默认 1）"),
        ("size" = Option<u64>, Query, description = "每页条数（默认 20）"),
    ),
    responses(
        (status = 200, description = "数据权限规则分页列表（含已绑定角色集）", body = TableDataInfo<DataRuleVo>),
        (status = 401, description = "未授权"),
        (status = 500, description = "服务器错误"),
    ),
    tag = "system-data-rule"
)]
pub async fn list(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Query(q): Query<DataRuleListQuery>,
) -> Result<TableDataInfo<DataRuleVo>, AppError> {
    let tid = operator.tenant_id();
    // b483：不在 handler 里提前 clamp——`size` 的替换必须由真正算 LIMIT 的
    // `service::list`（`page_args` 单一事实源）上报 `x-page-size-clamped`；
    // 页码同样由 `offset_of` 上报（本端点参数名是 `page/size`，旧中间件按
    // `pageNum` 猜的实现在这里永远看不见）。
    let page = q.page.unwrap_or(1);
    let size = q.size.unwrap_or(20);
    let service = DataRuleService::new(std::sync::Arc::new(state.db.clone()));
    let (rows, total) = service.list(tid, page, size).await?;
    Ok(TableDataInfo::new(total, rows))
}

/// POST /system/dataRule（新建/更新）
///
/// 响应契约（C.8）：走 `AjaxResult` 统一出口（`code` + i18n `msg` + `data`），
/// 不再手搓 `{"code":200,"msg":"ok"}`——手搓体绕过 i18n、绕过 trace_id、
/// 也让"错误契约静态守卫"看不见这一族端点（b74 §一.5）。
#[utoipa::path(
    post,
    path = "/system/dataRule",
    request_body = DataRuleDto,
    responses(
        (status = 200, description = "保存成功（data.ruleId 为规则主键）", body = AjaxResult<DataRuleSavedVo>),
        (status = 400, description = "规则名校验失败、角色数量超限或表/列名不在白名单"),
        (status = 401, description = "未授权"),
        (status = 500, description = "服务器错误"),
    ),
    tag = "system-data-rule"
)]
pub async fn save(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Json(dto): Json<DataRuleDto>,
) -> Result<AjaxResult<DataRuleSavedVo>, AppError> {
    let tid = operator.tenant_id();
    let uid_str = operator.user_id().to_string();
    let service = DataRuleService::new(std::sync::Arc::new(state.db.clone()));
    let rule_id = service.save(dto, tid, &uid_str).await?;
    Ok(AjaxResult::success(DataRuleSavedVo { rule_id }))
}

/// PUT /system/dataRule/{id}（编辑）
///
/// b239 假入口修复：编辑此前复用 `POST /system/dataRule`（upsert），而路由权限表对
/// `POST /system/dataRule` 只认 `system:dataRule:add` —— 前端「编辑」按钮按
/// `system:dataRule:edit` 显示，于是"有 edit 无 add"的角色**看得见按钮、点了必 403**。
/// 拆出 PUT 端点后，权限键与按钮判据同源（`system:dataRule:edit`）。
///
/// **路径 id 为准**：body 里的 `ruleId` 一概覆盖为路径值，避免"路径写 A、body 写 B"
/// 的越权歧义（服务层再按该 id 做存在性与租户归属校验）。
#[utoipa::path(
    put,
    path = "/system/dataRule/{id}",
    params(("id" = i64, Path, description = "数据权限规则 ID")),
    request_body = DataRuleDto,
    responses(
        (status = 200, description = "更新成功（data.ruleId 为规则主键）", body = AjaxResult<DataRuleSavedVo>),
        (status = 400, description = "参数非法或规则不存在"),
        (status = 401, description = "未授权"),
        (status = 403, description = "租户越权"),
        (status = 500, description = "服务器错误"),
    ),
    tag = "system-data-rule"
)]
pub async fn update(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(id): Path<i64>,
    Json(mut dto): Json<DataRuleDto>,
) -> Result<AjaxResult<DataRuleSavedVo>, AppError> {
    dto.rule_id = Some(id);
    let tid = operator.tenant_id();
    let uid_str = operator.user_id().to_string();
    let service = DataRuleService::new(std::sync::Arc::new(state.db.clone()));
    let rule_id = service.save(dto, tid, &uid_str).await?;
    Ok(AjaxResult::success(DataRuleSavedVo { rule_id }))
}

/// DELETE /system/dataRule/{id}
#[utoipa::path(
    delete,
    path = "/system/dataRule/{id}",
    params(("id" = i64, Path, description = "数据权限规则 ID")),
    responses(
        (status = 200, description = "删除成功", body = AjaxResult<crate::common::NoData>),
        (status = 400, description = "规则不存在"),
        (status = 401, description = "未授权"),
        (status = 403, description = "租户越权"),
        (status = 500, description = "服务器错误"),
    ),
    tag = "system-data-rule"
)]
pub async fn remove(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(id): Path<i64>,
) -> Result<AjaxResult<crate::common::NoData>, AppError> {
    let tid = operator.tenant_id();
    let service = DataRuleService::new(std::sync::Arc::new(state.db.clone()));
    // b473：删除数据权限规则 = 该角色可见面放宽，审计必须能归因到人（原传 None/None）。
    service
        .remove(
            id,
            tid,
            operator.user_id_i64().ok(),
            Some(operator.username()),
        )
        .await?;
    Ok(AjaxResult::success_msg(&crate::tr!("msg.success.delete")))
}
