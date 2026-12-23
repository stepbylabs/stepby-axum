//! 岗位模块 Handler（Axum 原生实现）
//!
//! 接口路径对齐前端调用规范：
//! - GET    /system/post/list            分页查询岗位
//! - GET    /system/post/optionselect    查询全部岗位（下拉用）
//! - GET    /system/post/{postId}        查询岗位详情
//! - POST   /system/post                 新增岗位
//! - PUT    /system/post                 修改岗位
//! - DELETE /system/post/{postIds}       批量删除岗位
//! - POST   /system/post/export          导出岗位列表

use crate::common::extract::LenientForm;
use axum::extract::{Path, Query, State};
use axum::response::Response;
use std::sync::Arc;

use crate::common::ValidatedJson;
use crate::common::constants::MAX_BATCH_DELETE_SIZE;
use crate::common::excel::{CellValue, ExcelColumn, export_to_excel};
use crate::common::{AjaxResult, AppError, TableDataInfo};
use crate::entity::sys_post::Model as SysPostModel;
use crate::middleware::{Operator, TargetTenant};
use crate::service::sys_post_service::{PostAddDto, PostEditDto, PostQueryDto};
use crate::state::AppState;
use crate::utils::parse_id_list;

/// GET /system/post/list
/// 分页查询岗位
#[utoipa::path(
    get,
    path = "/system/post/list",
    params(PostQueryDto),
    responses(
        (status = 200, description = "查询成功", body = TableDataInfo<SysPostModel>),
        (status = 500, description = "服务器错误"),
    ),
    tag = "system-post"
)]
pub async fn list(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Query(query): Query<PostQueryDto>,
) -> Result<TableDataInfo<SysPostModel>, AppError> {
    let (rows, total) = state
        .post_service
        .get_post_page(
            query,
            crate::common::tenant::tenant_scope(operator.tenant_id()),
        )
        .await?;
    Ok(TableDataInfo::new(total, rows))
}

/// GET /system/post/optionselect
/// 查询全部岗位（前端下拉选择用）
#[utoipa::path(
    get,
    path = "/system/post/optionselect",
    responses(
        (status = 200, description = "查询成功", body = AjaxResult<Vec<SysPostModel>>),
        (status = 500, description = "服务器错误"),
    ),
    tag = "system-post"
)]
pub async fn optionselect(
    State(state): State<Arc<AppState>>,
    operator: Operator,
) -> Result<AjaxResult<Vec<SysPostModel>>, AppError> {
    let rows = state
        .post_service
        .get_post_options(crate::common::tenant::tenant_scope(operator.tenant_id()))
        .await?;
    Ok(AjaxResult::success(rows))
}

/// GET /system/post/{postId}
/// 查询岗位详情
#[utoipa::path(
    get,
    path = "/system/post/{postId}",
    params(
        ("postId" = i64, Path, description = "岗位 ID")
    ),
    responses(
        (status = 200, description = "查询成功", body = AjaxResult<SysPostModel>),
        (status = 404, description = "岗位不存在"),
    ),
    tag = "system-post"
)]
pub async fn get_info(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(post_id): Path<i64>,
) -> Result<AjaxResult<SysPostModel>, AppError> {
    // 多租户：租户操作者只能读取本租户岗位详情；平台（tenant_id=0）全量
    let model = state
        .post_service
        .get_post_by_id(post_id, operator.tenant_id())
        .await?;
    Ok(AjaxResult::success(model))
}

/// POST /system/post
/// 新增岗位
#[utoipa::path(
    post,
    path = "/system/post",
    request_body = PostAddDto,
    responses(
        (status = 200, description = "新增成功", body = AjaxResult<crate::common::NoData>),
        (status = 400, description = "参数错误或岗位名称/编码重复"),
    ),
    tag = "system-post"
)]
pub async fn add(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    ValidatedJson(dto): ValidatedJson<PostAddDto>,
) -> Result<AjaxResult<crate::common::NoData>, AppError> {
    state
        .post_service
        .add_post(dto, operator.username(), operator.tenant_id())
        .await?;
    Ok(AjaxResult::success_msg(&crate::tr!("msg.success.add")))
}

/// PUT /system/post
/// 修改岗位
#[utoipa::path(
    put,
    path = "/system/post",
    request_body = PostEditDto,
    responses(
        (status = 200, description = "修改成功", body = AjaxResult<crate::common::NoData>),
        (status = 400, description = "参数错误"),
        (status = 404, description = "岗位不存在"),
    ),
    tag = "system-post"
)]
pub async fn edit(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    target_tenant: TargetTenant,
    ValidatedJson(dto): ValidatedJson<PostEditDto>,
) -> Result<AjaxResult<crate::common::NoData>, AppError> {
    // 多租户 Phase 3：记录被操作岗位所属租户，供审计 target_tenant_id（平台代管场景）
    // b71 吞错治理：归属预读失败必须留痕，不得静默回落到操作者租户。
    match state
        .post_service
        .get_post_by_id(dto.post_id, operator.tenant_id())
        .await
    {
        Ok(post) => target_tenant.set(post.tenant_id),
        Err(e) => {
            tracing::warn!(post_id = dto.post_id, error = %e, "审计归属预读失败，target_tenant_id 回落操作者租户")
        }
    }
    state
        .post_service
        .edit_post(dto, operator.username(), operator.tenant_id())
        .await?;
    Ok(AjaxResult::success_msg(&crate::tr!("msg.success.edit")))
}

/// DELETE /system/post/{postIds}
/// 批量删除岗位（postIds 为逗号分隔的 ID 字符串）
#[utoipa::path(
    delete,
    path = "/system/post/{postId}",
    params(
        ("postId" = String, Path, description = "岗位 ID 列表（逗号分隔）")
    ),
    responses(
        (status = 200, description = "删除成功", body = AjaxResult<crate::common::NoData>),
        (status = 400, description = "岗位 ID 不合法"),
    ),
    tag = "system-post"
)]
pub async fn remove(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    target_tenant: TargetTenant,
    Path(post_ids): Path<String>,
) -> Result<AjaxResult<crate::common::NoData>, AppError> {
    let ids: Vec<i64> = parse_id_list::<i64>(&post_ids)?;

    if ids.is_empty() {
        return Err(AppError::bad_request(&crate::tr!("error.post.id_invalid")));
    }

    if ids.len() > MAX_BATCH_DELETE_SIZE {
        return Err(AppError::bad_request(&crate::tr!(
            "error.common.batch_size_exceeded",
            max = MAX_BATCH_DELETE_SIZE
        )));
    }

    // 多租户 Phase 3：解析被删岗位所属租户，全部可解析且唯一时记录审计 target_tenant_id
    // （跨多个租户或存在解析失败时保持 NULL，避免误标归属）
    //
    // b252 N+1 治理：原先逐 ID 调 `get_post_by_id`（每次带租户校验、语义远超"读 tenant_id"），
    // 一批 N 个岗位要打 N 次往返。改走 service 批量口径 `tenant_ids_by_post_ids` 单条
    // `is_in` 查询，与 user/role 批量删除同族。原逐条口径对"不存在/软删"（not_found）与
    // "跨租户"（forbidden）都返回 Err ⇒ all_resolved=false；批取后在**内存**用同样的两判据
    // 复现该语义（id 未进 map = 不存在；tenant_allowed 不过 = 跨租），零 DB 往返。
    // 授权真相仍在 `delete_posts` 事务内的 `tenant_allowed`，此处只决议审计归属。
    {
        let tid_map = state.post_service.tenant_ids_by_post_ids(&ids).await?;
        let distinct: std::collections::HashSet<i64> = ids.iter().copied().collect();
        let all_resolved = distinct.iter().all(|id| tid_map.contains_key(id))
            && tid_map
                .values()
                .all(|tid| crate::common::tenant::tenant_allowed(operator.tenant_id(), *tid));
        let mut resolved: Vec<i64> = distinct
            .iter()
            .filter_map(|id| tid_map.get(id).copied())
            .collect();
        resolved.sort_unstable();
        resolved.dedup();
        if all_resolved && resolved.len() == 1 {
            target_tenant.set(resolved[0]);
        }
    }

    state
        .post_service
        .delete_posts(ids, operator.username(), operator.tenant_id())
        .await?;
    Ok(AjaxResult::success_msg(&crate::tr!("msg.success.delete")))
}

/// POST /system/post/export
/// 导出岗位列表为 Excel
///
/// 前端 download() 发送 application/x-www-form-urlencoded，使用 Form 提取器
#[utoipa::path(
    post,
    path = "/system/post/export",
    request_body(content = inline(PostQueryDto), content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 200, description = "导出成功", content_type = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
        (status = 500, description = "服务器错误"),
    ),
    tag = "system-post"
)]
pub async fn export(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    LenientForm(query): LenientForm<PostQueryDto>,
) -> Result<Response, AppError> {
    let rows = state
        .post_service
        .export_posts(
            query,
            crate::common::tenant::tenant_scope(operator.tenant_id()),
        )
        .await?;

    // b444：`status` 在界面走 `sys_normal_disable` 字典（`views/system/post/index.vue`），
    // 导出却手写 `if status == "0" { 正常 } else { 停用 }`——b439/b440 立过案的同一族。
    // 导出前一次性读字典改写行数据（`getter` 是函数指针，捕获不到环境）。
    let status_map = crate::common::excel::dict_label_map(
        &state.dict_service,
        "sys_normal_disable",
        crate::common::tenant::tenant_scope(operator.tenant_id()),
    )
    .await;
    let rows: Vec<SysPostModel> = rows
        .into_iter()
        .map(|mut r| {
            if let Some(s) = r.status.as_deref() {
                r.status = Some(crate::common::excel::dict_label_or_code(&status_map, s));
            }
            r
        })
        .collect();

    let columns = [
        ExcelColumn {
            key: "postId",
            header: ("岗位编号", "Post ID"),
            getter: |r: &SysPostModel| CellValue::Text(r.post_id.to_string().into()),
        },
        ExcelColumn {
            key: "postCode",
            header: ("岗位编码", "Post Code"),
            getter: |r: &SysPostModel| CellValue::Text(r.post_code.clone().into()),
        },
        ExcelColumn {
            key: "postName",
            header: ("岗位名称", "Post Name"),
            getter: |r: &SysPostModel| CellValue::Text(r.post_name.clone().into()),
        },
        ExcelColumn {
            key: "postSort",
            header: ("岗位排序", "Sort"),
            getter: |r: &SysPostModel| CellValue::Number(f64::from(r.post_sort)),
        },
        ExcelColumn {
            key: "status",
            header: ("状态", "Status"),
            // b444：行数据已在导出前经 `dict_label_or_code(status_map, …)` 改写为
            // `sys_normal_disable` 的标签（与界面 `dict-tag` 同一事实源），直接输出。
            getter: |r: &SysPostModel| CellValue::Text(r.status.clone().unwrap_or_default().into()),
        },
        ExcelColumn {
            key: "createTime",
            header: ("创建时间", "Create Time"),
            getter: |r: &SysPostModel| CellValue::from_opt_datetime(r.create_time),
        },
        ExcelColumn {
            key: "remark",
            header: ("备注", "Remark"),
            getter: |r: &SysPostModel| CellValue::Text(r.remark.clone().unwrap_or_default().into()),
        },
    ];

    export_to_excel(
        &crate::tr!("excel.sheet.post"),
        &crate::tr!("excel.sheet.post"),
        &columns,
        &rows,
    )
    .await
}
