//! 消息渠道与模板管理模块 Handler（Axum 原生实现）
//!
//! 接口路径对齐前端调用规范（前缀 /system/msg）：
//! - GET    /system/msg/channel/list             分页查询消息渠道
//! - GET    /system/msg/channel/{channelId}      查询渠道详情
//! - POST   /system/msg/channel                  新增消息渠道
//! - PUT    /system/msg/channel                  修改消息渠道
//! - DELETE /system/msg/channel/{channelIds}     批量删除消息渠道
//! - POST   /system/msg/channel/test/{channelId} 渠道连通性测试
//! - GET    /system/msg/template/list            分页查询消息模板
//! - GET    /system/msg/template/{templateId}    查询模板详情
//! - POST   /system/msg/template                 新增消息模板
//! - PUT    /system/msg/template                 修改消息模板
//! - DELETE /system/msg/template/{templateIds}   批量删除消息模板
//! - GET    /system/msg/log/list                 分页查询发送记录
//! - POST   /system/msg/log/export               导出发送记录（支持状态/死信筛选）
//! - DELETE /system/msg/log/{logIds}             批量删除发送记录
//! - DELETE /system/msg/log/clean                清空发送记录
//! - POST   /system/msg/send                     直接发送（按模板 + 渠道 + 参数）
//! - POST   /system/msg/log/retry/{logIds}       重试指定发送记录
//! - POST   /system/msg/log/retryPending/{batch} 触发待重试批次批量重试
//! - POST   /system/msg/log/markPending/{logIds} 将发送记录标记为待重试
//!
//! b678：收件人站内信收件箱（仅登录自助接口，见 `router/sys_user_pref_router.rs`）：
//! - GET    /system/profile/messages                我的站内信分页
//! - GET    /system/profile/messages/unread-count   我的未读站内信数
//! - POST   /system/profile/messages/read/{logIds}  标记本人指定站内信已读
//! - POST   /system/profile/messages/read-all       标记本人全部站内信已读

use crate::common::extract::LenientForm;
use axum::extract::{Path, Query, State};
use axum::response::Response;
use std::sync::Arc;

use crate::common::ValidatedJson;
use crate::common::constants::MAX_BATCH_DELETE_SIZE;
use crate::common::excel::export_to_excel;
use crate::common::{AjaxResult, AppError, TableDataInfo};
use crate::entity::sys_msg_send_log::Model as SysMsgSendLogModel;
use crate::entity::sys_msg_template::Model as SysMsgTemplateModel;
use crate::middleware::Operator;
use crate::service::sys_msg_service::{
    ChannelAddDto, ChannelEditDto, ChannelQueryDto, ChannelVo, MyMessageQueryDto,
    MyMessageUnreadVo, MyMessageVo, SendDto, SendLogQueryDto, TemplateAddDto, TemplateEditDto,
    TemplateQueryDto,
};
use crate::state::AppState;

// ==================== 消息渠道 ====================

/// GET /system/msg/channel/list
/// 分页查询消息渠道
#[utoipa::path(
    get,
    path = "/system/msg/channel/list",
    params(ChannelQueryDto),
    responses(
        (status = 200, description = "查询成功", body = TableDataInfo<ChannelVo>),
        (status = 500, description = "服务器错误"),
    ),
    tag = "system-msg"
)]
pub async fn channel_list(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Query(query): Query<ChannelQueryDto>,
) -> Result<TableDataInfo<ChannelVo>, AppError> {
    let (rows, total) = state
        .msg_service
        .get_channel_page(query, operator.tenant_id())
        .await?;
    Ok(TableDataInfo::new(total, rows))
}

/// GET /system/msg/channel/{channelId}
/// 查询渠道详情
#[utoipa::path(
    get,
    path = "/system/msg/channel/{channelId}",
    params(("channelId" = i64, Path, description = "渠道 ID")),
    responses(
        (status = 200, description = "查询成功", body = AjaxResult<ChannelVo>),
        (status = 404, description = "渠道不存在"),
    ),
    tag = "system-msg"
)]
pub async fn channel_info(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(channel_id): Path<i64>,
) -> Result<AjaxResult<ChannelVo>, AppError> {
    let model = state
        .msg_service
        .get_channel_by_id(channel_id, operator.tenant_id())
        .await?;
    Ok(AjaxResult::success(model))
}

/// POST /system/msg/channel
/// 新增消息渠道
#[utoipa::path(
    post,
    path = "/system/msg/channel",
    request_body = ChannelAddDto,
    responses(
        (status = 200, description = "新增成功", body = AjaxResult<ChannelVo>),
        (status = 400, description = "参数错误"),
    ),
    tag = "system-msg"
)]
pub async fn channel_add(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    ValidatedJson(dto): ValidatedJson<ChannelAddDto>,
) -> Result<AjaxResult<ChannelVo>, AppError> {
    let model = state
        .msg_service
        .add_channel(dto, operator.username(), operator.tenant_id())
        .await?;
    Ok(AjaxResult::success(model))
}

/// PUT /system/msg/channel
/// 修改消息渠道
#[utoipa::path(
    put,
    path = "/system/msg/channel",
    request_body = ChannelEditDto,
    responses(
        (status = 200, description = "修改成功", body = AjaxResult<ChannelVo>),
        (status = 400, description = "参数错误"),
        (status = 404, description = "渠道不存在"),
    ),
    tag = "system-msg"
)]
pub async fn channel_edit(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    ValidatedJson(dto): ValidatedJson<ChannelEditDto>,
) -> Result<AjaxResult<ChannelVo>, AppError> {
    let model = state
        .msg_service
        .edit_channel(dto, operator.username(), operator.tenant_id())
        .await?;
    Ok(AjaxResult::success(model))
}

/// DELETE /system/msg/channel/{channelIds}
/// 批量删除消息渠道
#[utoipa::path(
    delete,
    path = "/system/msg/channel/{channelId}",
    params(("channelId" = String, Path, description = "渠道 ID 列表（逗号分隔）")),
    responses(
        (status = 200, description = "删除成功", body = AjaxResult<crate::common::NoData>),
        (status = 400, description = "参数错误"),
    ),
    tag = "system-msg"
)]
pub async fn channel_remove(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(ids): Path<String>,
) -> Result<AjaxResult<crate::common::NoData>, AppError> {
    let ids = crate::service::SysMsgService::parse_ids(&ids)?;
    if ids.is_empty() {
        return Err(AppError::bad_request(&crate::tr!(
            "error.msg.channel_id_invalid"
        )));
    }
    if ids.len() > MAX_BATCH_DELETE_SIZE {
        return Err(AppError::bad_request(&crate::tr!(
            "error.common.batch_size_exceeded",
            max = MAX_BATCH_DELETE_SIZE
        )));
    }
    state
        .msg_service
        .delete_channel(
            ids,
            operator.tenant_id(),
            operator.user_id_i64().ok(),
            operator.username(),
        )
        .await?;
    Ok(AjaxResult::success_msg(&crate::tr!("msg.success.delete")))
}

/// POST /system/msg/channel/test/{channelId}
/// 渠道连通性测试
#[utoipa::path(
    post,
    path = "/system/msg/channel/test/{channelId}",
    params(("channelId" = i64, Path, description = "渠道 ID")),
    responses(
        (status = 200, description = "测试成功", body = AjaxResult<crate::common::NoData>),
        (status = 400, description = "测试失败"),
    ),
    tag = "system-msg"
)]
pub async fn channel_test(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(channel_id): Path<i64>,
) -> Result<AjaxResult<crate::common::NoData>, AppError> {
    state
        .msg_service
        .test_channel(channel_id, operator.tenant_id())
        .await?;
    Ok(AjaxResult::success_msg(&crate::tr!("msg.success.test")))
}

// ==================== 消息模板 ====================

/// GET /system/msg/template/list
/// 分页查询消息模板
#[utoipa::path(
    get,
    path = "/system/msg/template/list",
    params(TemplateQueryDto),
    responses(
        (status = 200, description = "查询成功", body = TableDataInfo<SysMsgTemplateModel>),
        (status = 500, description = "服务器错误"),
    ),
    tag = "system-msg"
)]
pub async fn template_list(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Query(query): Query<TemplateQueryDto>,
) -> Result<TableDataInfo<SysMsgTemplateModel>, AppError> {
    let (rows, total) = state
        .msg_service
        .get_template_page(query, operator.tenant_id())
        .await?;
    Ok(TableDataInfo::new(total, rows))
}

/// GET /system/msg/template/{templateId}
/// 查询模板详情
#[utoipa::path(
    get,
    path = "/system/msg/template/{templateId}",
    params(("templateId" = i64, Path, description = "模板 ID")),
    responses(
        (status = 200, description = "查询成功", body = AjaxResult<SysMsgTemplateModel>),
        (status = 404, description = "模板不存在"),
    ),
    tag = "system-msg"
)]
pub async fn template_info(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(template_id): Path<i64>,
) -> Result<AjaxResult<SysMsgTemplateModel>, AppError> {
    let model = state
        .msg_service
        .get_template_by_id(template_id, operator.tenant_id())
        .await?;
    Ok(AjaxResult::success(model))
}

/// POST /system/msg/template
/// 新增消息模板
#[utoipa::path(
    post,
    path = "/system/msg/template",
    request_body = TemplateAddDto,
    responses(
        (status = 200, description = "新增成功", body = AjaxResult<SysMsgTemplateModel>),
        (status = 400, description = "参数错误"),
    ),
    tag = "system-msg"
)]
pub async fn template_add(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    ValidatedJson(dto): ValidatedJson<TemplateAddDto>,
) -> Result<AjaxResult<SysMsgTemplateModel>, AppError> {
    let model = state
        .msg_service
        .add_template(dto, operator.username(), operator.tenant_id())
        .await?;
    Ok(AjaxResult::success(model))
}

/// PUT /system/msg/template
/// 修改消息模板
#[utoipa::path(
    put,
    path = "/system/msg/template",
    request_body = TemplateEditDto,
    responses(
        (status = 200, description = "修改成功", body = AjaxResult<SysMsgTemplateModel>),
        (status = 400, description = "参数错误"),
        (status = 404, description = "模板不存在"),
    ),
    tag = "system-msg"
)]
pub async fn template_edit(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    ValidatedJson(dto): ValidatedJson<TemplateEditDto>,
) -> Result<AjaxResult<SysMsgTemplateModel>, AppError> {
    let model = state
        .msg_service
        .edit_template(dto, operator.username(), operator.tenant_id())
        .await?;
    Ok(AjaxResult::success(model))
}

/// DELETE /system/msg/template/{templateIds}
/// 批量删除消息模板
#[utoipa::path(
    delete,
    path = "/system/msg/template/{templateId}",
    params(("templateId" = String, Path, description = "模板 ID 列表（逗号分隔）")),
    responses(
        (status = 200, description = "删除成功", body = AjaxResult<crate::common::NoData>),
        (status = 400, description = "参数错误"),
    ),
    tag = "system-msg"
)]
pub async fn template_remove(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(ids): Path<String>,
) -> Result<AjaxResult<crate::common::NoData>, AppError> {
    let ids = crate::service::SysMsgService::parse_ids(&ids)?;
    if ids.is_empty() {
        return Err(AppError::bad_request(&crate::tr!(
            "error.msg.template_id_invalid"
        )));
    }
    if ids.len() > MAX_BATCH_DELETE_SIZE {
        return Err(AppError::bad_request(&crate::tr!(
            "error.common.batch_size_exceeded",
            max = MAX_BATCH_DELETE_SIZE
        )));
    }
    state
        .msg_service
        .delete_template(
            ids,
            operator.tenant_id(),
            operator.user_id_i64().ok(),
            operator.username(),
        )
        .await?;
    Ok(AjaxResult::success_msg(&crate::tr!("msg.success.delete")))
}

// ==================== 发送记录 ====================

/// GET /system/msg/log/list
/// 分页查询发送记录
#[utoipa::path(
    get,
    path = "/system/msg/log/list",
    params(SendLogQueryDto),
    responses(
        (status = 200, description = "查询成功", body = TableDataInfo<SysMsgSendLogModel>),
        (status = 500, description = "服务器错误"),
    ),
    tag = "system-msg"
)]
pub async fn send_log_list(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Query(query): Query<SendLogQueryDto>,
) -> Result<TableDataInfo<SysMsgSendLogModel>, AppError> {
    let (rows, total) = state
        .msg_service
        .get_send_log_page(query, operator.tenant_id())
        .await?;
    Ok(TableDataInfo::new(total, rows))
}

/// POST /system/msg/log/export
/// 导出发送记录（与列表同过滤/时间/排序/租户口径；status='1' 即失败终态死信归档）
#[utoipa::path(
    post,
    path = "/system/msg/log/export",
    request_body(content = inline(SendLogQueryDto), content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 200, description = "导出成功", content_type = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
        (status = 500, description = "服务器错误"),
    ),
    tag = "system-msg"
)]
pub async fn send_log_export(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    LenientForm(mut query): LenientForm<SendLogQueryDto>,
) -> Result<Response, AppError> {
    query.page_num = 1;
    query.page_size = crate::common::page::EXPORT_MAX_ROWS;
    let rows = state
        .msg_service
        .export_send_logs(query, operator.tenant_id())
        .await?;
    // 状态翻译与列表页 msg.log.status.* 同一套词；未知 code 原样保留（不冒充任一状态）
    let rows: Vec<SysMsgSendLogModel> = rows
        .into_iter()
        .map(|mut r| {
            r.status = r.status.map(|s| send_log_status_label(&s));
            r
        })
        .collect();
    let columns = crate::service::export_columns::msg_send_log_columns();
    export_to_excel(
        &crate::tr!("excel.sheet.msg_send_log"),
        &crate::tr!("excel.sheet.msg_send_log"),
        &columns,
        &rows,
    )
    .await
}

/// 发送记录状态码 → 当前语言展示文案；未知 code 原样返回（至少可诊断）。
fn send_log_status_label(code: &str) -> String {
    match code {
        "0" => crate::tr!("msg.send_status.success").to_string(),
        "1" => crate::tr!("msg.send_status.failed").to_string(),
        "2" => crate::tr!("msg.send_status.pending").to_string(),
        other => other.to_string(),
    }
}

/// DELETE /system/msg/log/{logIds}
/// 批量删除发送记录
#[utoipa::path(
    delete,
    path = "/system/msg/log/{logIds}",
    params(("logIds" = String, Path, description = "发送记录 ID 列表（逗号分隔）")),
    responses(
        (status = 200, description = "删除成功", body = AjaxResult<crate::common::NoData>),
        (status = 400, description = "参数错误"),
    ),
    tag = "system-msg"
)]
pub async fn send_log_remove(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(ids): Path<String>,
) -> Result<AjaxResult<crate::common::NoData>, AppError> {
    let ids = crate::service::SysMsgService::parse_ids(&ids)?;
    if ids.is_empty() {
        return Err(AppError::bad_request(&crate::tr!(
            "error.msg.log_id_invalid"
        )));
    }
    if ids.len() > MAX_BATCH_DELETE_SIZE {
        return Err(AppError::bad_request(&crate::tr!(
            "error.common.batch_size_exceeded",
            max = MAX_BATCH_DELETE_SIZE
        )));
    }
    state
        .msg_service
        .delete_send_logs(ids, operator.tenant_id())
        .await?;
    Ok(AjaxResult::success_msg(&crate::tr!("msg.success.delete")))
}

/// DELETE /system/msg/log/clean
/// 清空发送记录
#[utoipa::path(
    delete,
    path = "/system/msg/log/clean",
    responses(
        (status = 200, description = "清空成功", body = AjaxResult<u64>),
    ),
    tag = "system-msg"
)]
pub async fn send_log_clean(
    State(state): State<Arc<AppState>>,
    operator: Operator,
) -> Result<AjaxResult<u64>, AppError> {
    let _gate = crate::common::resource_gate::try_enter(
        crate::common::resource_gate::HeavyEntry::BulkDelete,
    )?;
    let count = state
        .msg_service
        .clean_send_logs(None, operator.tenant_id())
        .await?;
    Ok(AjaxResult::success(count))
}

/// POST /system/msg/send
/// 直接发送（按模板 + 渠道 + 参数落地）
#[utoipa::path(
    post,
    path = "/system/msg/send",
    request_body = SendDto,
    responses(
        (status = 200, description = "发送成功", body = AjaxResult<SysMsgSendLogModel>),
        (status = 400, description = "参数错误或模板/渠道不可用"),
    ),
    tag = "system-msg"
)]
pub async fn send(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    ValidatedJson(dto): ValidatedJson<SendDto>,
) -> Result<AjaxResult<SysMsgSendLogModel>, AppError> {
    let model = state
        .msg_service
        .send(dto, operator.username(), operator.tenant_id())
        .await?;
    // 投递成功 status='0'；否则 status='2'（待重试）由定时任务/手动重试兜底
    Ok(AjaxResult::success(model))
}

/// POST /system/msg/log/retry/{logIds}
/// 重试指定发送记录
#[utoipa::path(
    post,
    path = "/system/msg/log/retry/{logIds}",
    params(("logIds" = String, Path, description = "发送记录 ID 列表（逗号分隔）")),
    responses(
        (status = 200, description = "重试成功", body = AjaxResult<u64>),
    ),
    tag = "system-msg"
)]
pub async fn retry_logs(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(ids): Path<String>,
) -> Result<AjaxResult<u64>, AppError> {
    let ids = crate::service::SysMsgService::parse_ids(&ids)?;
    if ids.is_empty() {
        return Err(AppError::bad_request(&crate::tr!(
            "error.msg.log_id_invalid"
        )));
    }
    if ids.len() > MAX_BATCH_DELETE_SIZE {
        return Err(AppError::bad_request(&crate::tr!(
            "error.common.batch_size_exceeded",
            max = MAX_BATCH_DELETE_SIZE
        )));
    }
    // b344：手动点名批次最多 100 条真实出站投递，与 `retry_pending` 共用同一条
    // 不可回滚通道，必须进同一把 `msg:outbound` 单闸（permits=1）。此前只有
    // `retry_pending` 接了闸，两个管理员同时对两批点重试即可各自并发投递，
    // "整机同时只有一批出站重投"的契约从来不成立。许可由 `_gate` 持至服务调用结束。
    let _gate = crate::common::resource_gate::try_enter(
        crate::common::resource_gate::HeavyEntry::MsgOutbound,
    )?;
    let count = state
        .msg_service
        .retry_logs(ids, operator.tenant_id())
        .await?;
    Ok(AjaxResult::success(count))
}

/// POST /system/msg/log/retryPending/{batch}
/// 触发待重试批次批量重试（供后台手动触发，返回本次实际重试条数）
#[utoipa::path(
    post,
    path = "/system/msg/log/retryPending/{batch}",
    params(("batch" = u64, Path, description = "单批最大重试条数")),
    responses(
        (status = 200, description = "重试完成", body = AjaxResult<u64>),
    ),
    tag = "system-msg"
)]
pub async fn retry_pending(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(batch): Path<u64>,
) -> Result<AjaxResult<u64>, AppError> {
    let _gate = crate::common::resource_gate::try_enter(
        crate::common::resource_gate::HeavyEntry::MsgOutbound,
    )?;
    let count = state
        .msg_service
        .retry_pending(batch, operator.tenant_id())
        .await?;
    Ok(AjaxResult::success(count))
}

/// POST /system/msg/log/markPending/{logIds}
/// 把指定发送记录交回重试队列：仅 status='1'（失败终态）行会被改判，
/// 成功行跳过（防重复投递），并同步把 retry_count 归零（否则调度器仍按
/// retry_count<max 过滤，行会永远停在待重试）。返回**实际交回队列的条数**。
#[utoipa::path(
    post,
    path = "/system/msg/log/markPending/{logIds}",
    params(("logIds" = String, Path, description = "发送记录 ID 列表（逗号分隔）")),
    responses(
        (status = 200, description = "返回实际交回重试队列的条数（成功行不计入）", body = AjaxResult<u64>),
    ),
    tag = "system-msg"
)]
pub async fn mark_pending_retry(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(ids): Path<String>,
) -> Result<AjaxResult<u64>, AppError> {
    let ids = crate::service::SysMsgService::parse_ids(&ids)?;
    if ids.is_empty() {
        return Err(AppError::bad_request(&crate::tr!(
            "error.msg.log_id_invalid"
        )));
    }
    let count = state
        .msg_service
        .mark_pending_retry(&ids, operator.tenant_id())
        .await?;
    Ok(AjaxResult::success(count))
}

// ==================== b678：收件人站内信收件箱 ====================

/// 解析路径里的站内信 log_id 列表并校验非空与批大小上限（单条/全部已读共用）。
///
/// 走路径逗号分隔而非 JSON 数组体：与 `/system/msg/log/retry/{logIds}` 同口径，
/// 解析期即由 `MAX_BATCH_DELETE_SIZE` 卡住上限，不新增无界 `Vec<i64>` JSON 入口。
fn parse_my_message_ids(ids: &str) -> Result<Vec<i64>, AppError> {
    let ids = crate::service::SysMsgService::parse_ids(ids)?;
    if ids.is_empty() {
        return Err(AppError::bad_request(&crate::tr!(
            "error.msg.log_id_invalid"
        )));
    }
    if ids.len() > MAX_BATCH_DELETE_SIZE {
        return Err(AppError::bad_request(&crate::tr!(
            "error.common.batch_size_exceeded",
            max = MAX_BATCH_DELETE_SIZE
        )));
    }
    Ok(ids)
}

/// GET /system/profile/messages
/// 我的站内信分页（收件人 = 当前登录用户）
#[utoipa::path(
    get,
    path = "/system/profile/messages",
    params(MyMessageQueryDto),
    responses(
        (status = 200, description = "查询成功", body = TableDataInfo<MyMessageVo>),
        (status = 401, description = "未登录"),
    ),
    tag = "system-msg"
)]
pub async fn my_message_list(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Query(query): Query<MyMessageQueryDto>,
) -> Result<TableDataInfo<MyMessageVo>, AppError> {
    let user_id = operator.user_id_i64()?;
    let (rows, total) = state.msg_service.my_message_page(user_id, query).await?;
    Ok(TableDataInfo::new(total, rows))
}

/// GET /system/profile/messages/unread-count
/// 我的未读站内信数
#[utoipa::path(
    get,
    path = "/system/profile/messages/unread-count",
    responses(
        (status = 200, description = "查询成功", body = AjaxResult<MyMessageUnreadVo>),
        (status = 401, description = "未登录"),
    ),
    tag = "system-msg"
)]
pub async fn my_message_unread_count(
    State(state): State<Arc<AppState>>,
    operator: Operator,
) -> Result<AjaxResult<MyMessageUnreadVo>, AppError> {
    let user_id = operator.user_id_i64()?;
    let vo = state.msg_service.my_message_unread_count(user_id).await?;
    Ok(AjaxResult::success(vo))
}

/// POST /system/profile/messages/read/{logIds}
/// 标记本人指定站内信已读（返回实际从未读转为已读的条数）
#[utoipa::path(
    post,
    path = "/system/profile/messages/read/{logIds}",
    params(("logIds" = String, Path, description = "站内信发送记录 ID 列表（逗号分隔）")),
    responses(
        (status = 200, description = "返回实际标记已读条数", body = AjaxResult<u64>),
        (status = 400, description = "ID 列表非法或超上限"),
        (status = 401, description = "未登录"),
    ),
    tag = "system-msg"
)]
pub async fn my_message_mark_read(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(ids): Path<String>,
) -> Result<AjaxResult<u64>, AppError> {
    let user_id = operator.user_id_i64()?;
    let ids = parse_my_message_ids(&ids)?;
    let count = state
        .msg_service
        .mark_my_messages_read(user_id, &ids)
        .await?;
    Ok(AjaxResult::success(count))
}

/// POST /system/profile/messages/read-all
/// 标记本人全部站内信已读（返回实际标记条数）
#[utoipa::path(
    post,
    path = "/system/profile/messages/read-all",
    responses(
        (status = 200, description = "返回实际标记已读条数", body = AjaxResult<u64>),
        (status = 401, description = "未登录"),
    ),
    tag = "system-msg"
)]
pub async fn my_message_mark_all_read(
    State(state): State<Arc<AppState>>,
    operator: Operator,
) -> Result<AjaxResult<u64>, AppError> {
    let user_id = operator.user_id_i64()?;
    let count = state.msg_service.mark_all_my_messages_read(user_id).await?;
    Ok(AjaxResult::success(count))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn b666_send_log_status_label_translates_and_keeps_unknown_code() {
        assert_eq!(
            send_log_status_label("0"),
            crate::tr!("msg.send_status.success").to_string()
        );
        assert_eq!(
            send_log_status_label("1"),
            crate::tr!("msg.send_status.failed").to_string()
        );
        assert_eq!(
            send_log_status_label("2"),
            crate::tr!("msg.send_status.pending").to_string()
        );
        assert_eq!(
            send_log_status_label("9"),
            "9",
            "未知状态码不得被冒充成其他档位"
        );
    }
}
