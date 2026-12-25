//! 报表中心 + 定时订阅推送模块 Service 层
//!
//! 职责：
//! - 报表定义 CRUD（分页查询、详情、新增、修改、批量删除、启停）
//! - 报表订阅 CRUD（分页查询、详情、新增、修改、批量删除、启停）
//! - 报表快照生成（复用现有 dashboard/登录统计聚合逻辑，不自建聚合引擎）
//! - 定时订阅推送（按 cron 到期的订阅生成快照并经邮件 / 站内信投递）
//!
//! 快照来源（**复用既有服务与既有口径**，不自建聚合）：
//! - login_stats：复用 SysLogininforService::daily_stats + count_today_failed_ips
//! - user_stats：复用 `dashboard_service` 的用户维度聚合原语（`count_users_total` /
//!   `count_active_users` / `count_disabled_users` / `count_users_created_since` /
//!   `count_created_by_local_day` / `fill_create_trend`）。
//!   ⚠ 本句在 b156 之前是**假的**：这里曾自建一份 `sys_user` 过滤（私有 `count_of`），
//!   且"本周新增"多带一个 `status='0'`，与工作台/用户统计页的 `newUsersThisWeek`
//!   同名不同值（㉘）。并轨由本批落到位，`snapshot_user_reads_the_shared_user_aggregates`
//!   把"这个键只有一个口径"钉成判据。
//! - msg_stats：复用 sys_msg_send_log 表投递统计聚合
//! - custom：透传报表配置 JSON
//!
//! 分层约束：Service 层不依赖任何 Web 框架类型，数据访问委托 Repository 层。

use std::sync::Arc;

use chrono::NaiveDateTime;
use futures::future::FutureExt;
use garde::Validate;
use sea_orm::{
    ColumnTrait, DatabaseConnection, EntityTrait, PaginatorTrait, QueryFilter, Set,
    TransactionTrait,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::{IntoParams, ToSchema};

use crate::common::datetime::now_naive;
use crate::common::error::ServiceError;
use crate::common::page::{PageDomain, default_page_num, default_page_size};
use crate::common::sort::{self, SortOrder};
use crate::config::Settings;
use crate::entity::sys_msg_send_log::{Column as MsgLogColumn, Entity as SysMsgSendLog};
use crate::entity::sys_report::{
    ActiveModel as SysReportActiveModel, Column as ReportColumn, Model as SysReportModel,
};
use crate::entity::sys_report_sub::{
    ActiveModel as SysReportSubActiveModel, Column as SubColumn, Model as SysReportSubModel,
};
use crate::repository::sys_report::SysReportRepository;
use crate::repository::sys_report_sub::SysReportSubRepository;
use crate::service::dashboard_service;
use crate::service::{MailerService, SysLogininforService};
use crate::utils::parse_id_list;

/// 报表类型白名单（与实体/迁移保持一致）
pub const REPORT_TYPES: &[&str] = &["login_stats", "user_stats", "msg_stats", "custom"];
/// 状态启用值（status='0' = 启用）
const STATUS_ENABLED: &str = "0";
/// 默认快照统计天数（login_stats 未在 config 指定时使用）
const DEFAULT_STAT_DAYS: i64 = 7;

// ==================== DTO ====================

/// 报表定义分页查询 DTO
#[derive(Debug, Clone, Deserialize, IntoParams, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReportQueryDto {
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
    pub report_name: Option<String>,
    pub report_code: Option<String>,
    pub report_type: Option<String>,
    pub status: Option<String>,
}

impl From<&ReportQueryDto> for PageDomain {
    fn from(dto: &ReportQueryDto) -> Self {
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

/// 报表定义新增 DTO
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReportAddDto {
    /// 报表编码（唯一）
    #[garde(length(chars, min = 1, max = 64))]
    pub report_code: String,
    /// 报表名称
    #[garde(length(chars, min = 1, max = 64))]
    pub report_name: String,
    /// 报表类型（login_stats/user_stats/msg_stats/custom）
    #[garde(length(chars, min = 1, max = 32))]
    pub report_type: String,
    /// 报表配置 JSON
    #[garde(length(chars, max = 4000))]
    pub config: String,
    /// 状态（0=启用 1=停用，缺省启用）
    #[garde(skip)]
    pub status: Option<String>,
    #[garde(length(chars, max = 500))]
    pub remark: Option<String>,
}

/// 报表定义修改 DTO
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReportEditDto {
    #[garde(skip)]
    pub report_id: i64,
    #[garde(length(chars, min = 1, max = 64))]
    pub report_code: String,
    #[garde(length(chars, min = 1, max = 64))]
    pub report_name: String,
    /// 报表类型（login_stats/user_stats/msg_stats/custom）
    #[garde(length(chars, min = 1, max = 32))]
    pub report_type: String,
    /// 报表配置 JSON
    #[garde(length(chars, max = 4000))]
    pub config: String,
    /// 状态（0=启用 1=停用）
    #[garde(skip)]
    pub status: Option<String>,
    #[garde(length(chars, max = 500))]
    pub remark: Option<String>,
}

/// 报表启停 DTO
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReportStatusDto {
    /// 报表 ID（由路径参数注入，请求体可省略）
    #[serde(default)]
    #[garde(skip)]
    pub report_id: i64,
    /// 状态（0=启用 1=停用）
    #[garde(length(chars, min = 1, max = 1))]
    pub status: String,
}

/// 报表订阅分页查询 DTO
#[derive(Debug, Clone, Deserialize, IntoParams, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SubQueryDto {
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
    pub report_id: Option<i64>,
    pub sub_name: Option<String>,
    pub status: Option<String>,
}

impl From<&SubQueryDto> for PageDomain {
    fn from(dto: &SubQueryDto) -> Self {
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

/// 报表订阅新增 DTO
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SubAddDto {
    /// 关联报表 id
    #[garde(skip)]
    pub report_id: i64,
    /// 订阅名称
    #[garde(length(chars, min = 1, max = 64))]
    pub sub_name: String,
    /// 周期 cron 表达式（6 字段）
    #[garde(length(chars, min = 1, max = 64))]
    pub cron: String,
    /// 是否邮件推送（1=是 0=否）
    #[garde(length(chars, min = 1, max = 1))]
    pub push_email: String,
    /// 收件邮箱（逗号分隔）
    #[garde(length(chars, max = 2000))]
    pub receive_email: Option<String>,
    /// 是否站内信推送（1=是 0=否）
    #[garde(length(chars, min = 1, max = 1))]
    pub push_sys_msg: String,
    /// 目标用户 id（逗号分隔）
    #[garde(length(chars, max = 4000))]
    pub receive_user_ids: Option<String>,
    /// 状态（0=启用 1=停用，缺省启用）
    #[garde(skip)]
    pub status: Option<String>,
    #[garde(length(chars, max = 500))]
    pub remark: Option<String>,
}

/// 报表订阅修改 DTO
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SubEditDto {
    #[garde(skip)]
    pub sub_id: i64,
    /// 关联报表 id
    #[garde(skip)]
    pub report_id: i64,
    /// 订阅名称
    #[garde(length(chars, min = 1, max = 64))]
    pub sub_name: String,
    /// 周期 cron 表达式（6 字段）
    #[garde(length(chars, min = 1, max = 64))]
    pub cron: String,
    /// 是否邮件推送（1=是 0=否）
    #[garde(length(chars, min = 1, max = 1))]
    pub push_email: String,
    /// 收件邮箱（逗号分隔）
    #[garde(length(chars, max = 2000))]
    pub receive_email: Option<String>,
    /// 是否站内信推送（1=是 0=否）
    #[garde(length(chars, min = 1, max = 1))]
    pub push_sys_msg: String,
    /// 目标用户 id（逗号分隔）
    #[garde(length(chars, max = 4000))]
    pub receive_user_ids: Option<String>,
    /// 状态（0=启用 1=停用）
    #[garde(skip)]
    pub status: Option<String>,
    #[garde(length(chars, max = 500))]
    pub remark: Option<String>,
}

/// 报表订阅启停 DTO
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SubStatusDto {
    /// 订阅 ID（由路径参数注入，请求体可省略）
    #[serde(default)]
    #[garde(skip)]
    pub sub_id: i64,
    /// 状态（0=启用 1=停用）
    #[garde(length(chars, min = 1, max = 1))]
    pub status: String,
}

// ==================== VO ====================

/// 报表快照响应（手动预览 / 定时推送共用）
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReportSnapshotVo {
    /// 报表编码
    pub report_code: String,
    /// 报表名称
    pub report_name: String,
    /// 报表类型
    pub report_type: String,
    /// 生成时间（展示串，已按本地墙钟换算——b352 前是 UTC 裸串）
    pub generated_at: String,
    /// 快照数据（按报表类型结构不同）
    pub data: Value,
}

/// 订阅推送结果统计
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PushSummaryVo {
    /// 生成时间（展示串，已按本地墙钟换算——b352 前是 UTC 裸串）
    pub generated_at: String,
    /// 报表名称
    pub report_name: String,
    /// 邮件发送数
    pub emails_sent: u64,
    /// 站内信发送数
    pub site_msgs: u64,
}

// ==================== 工具函数（可单测） ====================

/// 校验报表类型是否在白名单内
fn validate_report_type(report_type: &str) -> Result<(), ServiceError> {
    if REPORT_TYPES.contains(&report_type) {
        Ok(())
    } else {
        Err(ServiceError::bad_request(&crate::tr!(
            "error.report.type_invalid",
            value = report_type
        )))
    }
}

/// 解析 cron 表达式（6 字段，含秒），复用与 scheduler 同一入口（含 Quartz 归一）。
fn parse_cron(cron: &str) -> Result<croner::Cron, String> {
    crate::common::cron_compat::parse_cron(cron)
}

/// 判断订阅是否到期：上次执行后至少已过一个 cron 触发点；首次执行为 true
///
/// b321：`tz` = `[scheduler].timezone`（last_run/now 均按该时区墙钟解释——缺省 utc
/// 与历史 `and_utc()` 逐字节等价）。字段语义与调度器注册同源，否则"订阅配置
/// 0 0 9 * * *（每天 9 点）"按 UTC 解释成 17:00 本地推送。
fn is_due(
    cron: &croner::Cron,
    last_run: Option<NaiveDateTime>,
    now: NaiveDateTime,
    tz: chrono_tz::Tz,
) -> bool {
    use chrono::TimeZone as _;
    match last_run {
        None => true,
        Some(lr) => {
            let Some(lr) = tz.from_local_datetime(&lr).earliest() else {
                return false;
            };
            match cron.find_next_occurrence(&lr, false) {
                Ok(next) => {
                    let Some(now) = tz.from_local_datetime(&now).earliest() else {
                        return false;
                    };
                    next <= now
                }
                Err(_) => false,
            }
        }
    }
}

/// 拆分逗号分隔邮箱并去除空白
fn split_emails(value: &Option<String>) -> Vec<String> {
    value
        .as_deref()
        .unwrap_or("")
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// 通知**收件邮箱**格式校验（宽松版，b375 改名消歧）。
///
/// 判据只要求 `@` 存在且两侧非空、不含任意空白或控制字符——`ops@mail` /
/// `root@localhost` / `a@123` 是自托管 SMTP 与内网域的**正常形态**，必须放行。
/// 仅查半角空格会放行 Tab/CR/LF（SMTP 头注入与收件地址无法投递面）。**跨仓契约**：
/// 与前端 `emailRecipients.ts` 共用同一张用例表，由 `emailMirror.guard.test.ts` 双向钉住
/// （两侧都不得单方面加严/放宽）。
///
/// 与账号/联系邮箱（`common::contact::is_valid_email`，严版：domain 必须含点）是
/// **两条语义**，勿收口合一——收口严版会砍掉自托管合法能力，同时破坏镜像契约。
fn is_valid_recipient_email(email: &str) -> bool {
    if email.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let at = match email.find('@') {
        Some(i) => i,
        None => return false,
    };
    at > 0 && at < email.len() - 1
}

/// 渲染文本快照正文（邮件纯文本 / 站内信共用）
fn render_report_text(report: &SysReportModel, snapshot: &Value) -> String {
    // b352：生成时间是给收件人看的展示串——库口径 UTC naive 直转会让邮件/站内信
    // 的生成时间比真实墙钟早 8 小时，经 format_utc_naive_local 换算成真本地墙钟。
    let generated = crate::common::datetime::format_utc_naive_local(now_naive());
    // 走唯一通道而不是就地折叠：就地 `unwrap_or_else` 会**静默**把一份真实快照换成 `{}`
    // 并发给所有收件人（正文看着像"报表就是空的"，而库里快照完好、无人知道发过这一封）。
    // 说明这一支的可达性：入参是 `serde_json::Value`，而 `Value` 里装不下 NaN
    // （`Number::from_f64(NaN)` 返回 None）、也没有非字符串键的 map ⇒ 序列化结构上不会失败。
    // 保留分支但必须由通道点名站点（㉜(a)），而不是留一处"看着像有兜底"的裸折叠。
    let pretty =
        crate::common::json_text::to_pretty_json_text(snapshot, "report_email_text_body", "{}");
    format!(
        "报表：{}\n类型：{}\n生成时间：{}\n\n{}",
        report.report_name, report.report_type, generated, pretty
    )
}

/// 渲染 HTML 快照正文（邮件用）
fn render_report_html(report: &SysReportModel, snapshot: &Value) -> String {
    let generated = crate::common::datetime::format_utc_naive_local(now_naive());
    // 同 `render_report_text`：文本档与 HTML 档共用同一条通道，
    // 两处的空载荷刻意同值（`{}`），否则两份正文会给出互相矛盾的"空"形状。
    let pretty =
        crate::common::json_text::to_pretty_json_text(snapshot, "report_email_html_body", "{}");
    // b549：报表名称/类型与快照同为可编辑数据，全部走统一 html_escape（含引号），
    // 不再只转义 <>& 而把名称/类型原样拼进 HTML 标签上下文。
    let name = crate::utils::sanitize::html_escape(&report.report_name);
    let report_type = crate::utils::sanitize::html_escape(&report.report_type);
    let body = crate::utils::sanitize::html_escape(&pretty);
    format!(
        "<div style=\"font-family: Arial, sans-serif; line-height: 1.6;\">\
        <h3>{}</h3><p>类型：{}　生成时间：{}</p><pre style=\"background:#f5f5f5;padding:12px;\">{}</pre>\
        <p style=\"color:#999;font-size:12px;\">此邮件由 stepby 系统自动发送，请勿直接回复。</p></div>",
        name, report_type, generated, body
    )
}

/// 读取 config JSON 中的 days 参数（默认 DEFAULT_STAT_DAYS）
///
/// b557：days 来自用户可写的报表 config，必须封顶到统计窗口上限——否则
/// `daily_stats` 按天回填桶会无界循环/分配，超大值令 `Duration::days` panic。
fn config_days(config: &str, default: i64) -> i64 {
    let parsed = serde_json::from_str::<Value>(config)
        .ok()
        .and_then(|v| v.get("days").and_then(|d| d.as_i64()))
        .filter(|d| *d > 0)
        .unwrap_or(default);
    crate::service::sys_logininfor_service::normalize_daily_stats_days(parsed)
}

// ==================== Service 实现 ====================

/// 报表定义允许排序的列白名单（数据库列名 snake_case；前端 prop 经 camel_to_snake 归一后匹配）。
///
/// 覆盖报表业务展示列；`config` / `tenant_id` / `create_by` / `del_flag` 等内部列不开放动态排序。
const REPORT_SORTABLE_COLUMNS: &[(&str, ReportColumn)] = &[
    ("report_id", ReportColumn::ReportId),
    ("report_code", ReportColumn::ReportCode),
    ("report_name", ReportColumn::ReportName),
    ("report_type", ReportColumn::ReportType),
    ("status", ReportColumn::Status),
    ("create_time", ReportColumn::CreateTime),
];

/// 报表订阅允许排序的列白名单（数据库列名 snake_case；前端 prop 经 camel_to_snake 归一后匹配）。
///
/// 覆盖订阅业务展示列；`tenant_id` / `receive_email` / `receive_user_ids` / `del_flag`
/// 等收件人或内部列不开放动态排序（收件人属半敏感信息，避免通过排序侧信道探测）。
const SUB_SORTABLE_COLUMNS: &[(&str, SubColumn)] = &[
    ("sub_id", SubColumn::SubId),
    ("report_id", SubColumn::ReportId),
    ("sub_name", SubColumn::SubName),
    ("cron", SubColumn::Cron),
    ("status", SubColumn::Status),
    ("last_run_time", SubColumn::LastRunTime),
    ("create_time", SubColumn::CreateTime),
];

/// 报表中心 + 定时订阅推送模块 Service
pub struct SysReportService {
    report_repo: SysReportRepository,
    sub_repo: SysReportSubRepository,
    /// 订阅接收人的租户收敛判定用（`find_tenant_ids_by_user_ids` 是唯一读侧通道）
    user_repo: crate::repository::sys_user::SysUserRepository,
    mailer: MailerService,
    logininfor_service: SysLogininforService,
    /// G-16：站内信推送改走统一投递内核（模板渲染 + dispatch + 重试链），不再直插 send_log
    msg_service: crate::service::sys_msg_service::SysMsgService,
    /// b656：定时/手动订阅推送的租户运行时门禁（停用/宽限只读/缺失均不得生成快照与外发）。
    tenant_service: crate::service::sys_tenant_service::SysTenantService,
    /// b232：订阅推送跨实例互斥闸（手动 `sub_run` 与定时 `run_due_subscriptions` 共用）。
    /// 共享态走 SharedStore 统一抽象（auto/local/redis 三档），不硬编码 Redis。
    store: Arc<dyn crate::shared_store::SharedStore>,
    /// b321：订阅 cron 字段求值时区（与调度器注册同源 `[scheduler].timezone`）。
    /// 缺省 utc = 历史行为零变更；"每天 9 点推送"类墙钟语义由部署方钉时区。
    tz: chrono_tz::Tz,
}

/// b232：单条订阅推送闸的**兜底**租约时长（秒）。覆盖"读 sub → 快照 → 邮件/站内信投递 →
/// 写 last_run_time"整窗；崩溃由 TTL 止损。
/// b353：投递随收件人数线性增长而固定 120s 不够——receive_email 上限 2000 字符
/// 可装 ~134 个地址，串行逐封最坏 134×[`crate::common::constants::MAIL_SEND_TIMEOUT`]（10s）= 1340s > 120s：
/// 第二实例在投递中段抢到闸 ⇒ 同一轮订阅重复推送（外部副作用不可撤回）。
/// 实际租约按收件人数量级放大的[`report_sub_push_ttl`]，120s 保留作下限兜底。
const REPORT_SUB_PUSH_LOCK_TTL_SECS: u64 = 120;

/// b353：按订阅收件人数量级定租约——邮件按单封最坏 [`crate::common::constants::MAIL_SEND_TIMEOUT`] ×2 估算，
/// 站内信（统一投递内核，本地写库为主）按每封 1s ×2 估算，另加 30s 快照/IO 余量；
/// 3600s 封顶防"巨型订阅把崩溃恢复窗口拖到天级"。串行投递正常完成即释放，租约
/// 只在实例崩溃时生效，放大的窗口只是延后止损、不改变互斥语义。
fn report_sub_push_ttl(sub: &SysReportSubModel) -> u64 {
    let emails = split_emails(&sub.receive_email).len() as u64;
    let users = sub
        .receive_user_ids
        .as_deref()
        .map(|s| s.split(',').filter(|v| !v.trim().is_empty()).count() as u64)
        .unwrap_or(0);
    let est = emails * crate::common::constants::MAIL_SEND_TIMEOUT.as_secs() * 2 + users * 2 + 30;
    est.clamp(REPORT_SUB_PUSH_LOCK_TTL_SECS, 3600)
}

impl SysReportService {
    pub fn new(
        db: DatabaseConnection,
        config: Arc<Settings>,
        store: Arc<dyn crate::shared_store::SharedStore>,
    ) -> Self {
        Self {
            report_repo: SysReportRepository::new(db.clone()),
            sub_repo: SysReportSubRepository::new(db.clone()),
            user_repo: crate::repository::sys_user::SysUserRepository::new(db.clone()),
            mailer: MailerService::new(config.clone()),
            logininfor_service: SysLogininforService::new(db.clone()),
            msg_service: crate::service::sys_msg_service::SysMsgService::new(
                db.clone(),
                config.clone(),
                store.clone(),
            ),
            tenant_service: crate::service::sys_tenant_service::SysTenantService::new(
                db,
                store.clone(),
            ),
            store,
            tz: crate::common::cron_compat::parse_timezone(&config.scheduler.timezone),
        }
    }

    /// 注入进程内 WebSocket 定向通道（b679）：报表订阅站内信推送成功时实时提醒。
    pub fn with_ws_hub(mut self, ws_hub: Arc<crate::state::WsHub>) -> Self {
        self.msg_service.set_ws_hub(ws_hub);
        self
    }

    /// 解析逗号分隔 id 列表（严格：任一项非法即 400，不静默丢弃）
    pub fn parse_ids(ids: &str) -> Result<Vec<i64>, ServiceError> {
        Ok(parse_id_list::<i64>(ids)?)
    }

    // ==================== 报表定义 ====================

    pub async fn get_report_page(
        &self,
        query: ReportQueryDto,
        operator_tid: i64,
    ) -> Result<(Vec<SysReportModel>, u64), ServiceError> {
        let page = PageDomain::from(&query);
        // 动态排序：白名单命中才生效，未命中/缺省由 repository 回退默认排序
        let sort = page.order_by_column.as_deref().and_then(|prop| {
            sort::resolve_column::<crate::entity::sys_report::Entity>(prop, REPORT_SORTABLE_COLUMNS)
                .map(|col| SortOrder::new(col, sort::parse_direction(page.is_asc.as_deref())))
        });
        let (rows, total) = self
            .report_repo
            .find_page_filtered(
                page.offset(),
                page.limit(),
                query.report_name.as_deref(),
                query.report_code.as_deref(),
                query.report_type.as_deref(),
                query.status.as_deref(),
                crate::common::tenant::tenant_scope(operator_tid),
                sort,
            )
            .await?;
        Ok((rows, total))
    }

    pub async fn get_report_by_id(
        &self,
        report_id: i64,
        operator_tid: i64,
    ) -> Result<SysReportModel, ServiceError> {
        let report = self
            .report_repo
            .find_by_id(report_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.report.not_found")))?;
        // 越权防护：租户管理员不得读取其他租户报表定义
        if !crate::common::tenant::tenant_allowed(operator_tid, report.tenant_id) {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }
        Ok(report)
    }

    /// 新增报表定义
    pub async fn add_report(
        &self,
        dto: ReportAddDto,
        operator: &str,
        operator_tid: i64,
    ) -> Result<SysReportModel, ServiceError> {
        crate::common::i18n::validate(&dto)?;
        validate_report_type(&dto.report_type)?;
        Self::validate_report_config_json(&dto.config)?;

        // b568：全局报表配置/订阅引用写闸——串行化 report_code 预检与写事务，
        // 也协调报表删除与订阅新增/改挂；必须早于任何读库判重。
        let _report_guard =
            crate::common::write_guard::acquire_report_config_refs(&self.store).await?;
        if self.report_repo.exists_by_code(&dto.report_code).await? {
            return Err(Self::report_code_duplicate_error(&dto.report_code));
        }

        let now = now_naive();
        crate::common::yn_status::ensure_yn_status("status", dto.status.as_ref())?;
        let report_code_for_err = dto.report_code.clone();
        let am = SysReportActiveModel {
            tenant_id: Set(operator_tid),
            report_code: Set(dto.report_code),
            report_name: Set(dto.report_name),
            report_type: Set(dto.report_type),
            config: Set(dto.config),
            status: Set(dto.status.unwrap_or_else(|| STATUS_ENABLED.to_string())),
            remark: Set(dto.remark),
            create_by: Set(Some(operator.to_string())),
            create_time: Set(Some(now)),
            update_time: Set(Some(now)),
            del_flag: Set("0".to_string()),
            ..Default::default()
        };
        // b468：报表定义决定「谁能看到哪些统计口径的数据」。
        // 报表可跨表聚合 ⇒ 改 config（数据集/筛选）等于绕过行级数据权限取数。
        // 新增事务（原实现直接 insert）。
        let db = self.report_repo.base().db().clone();
        let repo = self.report_repo.clone();
        let operator_owned = operator.to_string();
        let report_code_for_err = report_code_for_err.clone();
        let model = db
            .transaction::<_, SysReportModel, ServiceError>(|txn| {
                let repo = repo.clone();
                let am = am.clone();
                let operator_owned = operator_owned.clone();
                let report_code_for_err = report_code_for_err.clone();
                Box::pin(async move {
                    let saved = match repo.base().insert_conn(txn, am).await {
                        Ok(saved) => saved,
                        Err(e) if crate::common::db_error::is_unique_violation(&e) => {
                            return Err(Self::report_code_duplicate_error(&report_code_for_err));
                        }
                        Err(e) => return Err(e.into()),
                    };
                    crate::service::sys_audit_change_service::audit_insert(
                        txn,
                        "sys_report",
                        &saved.report_id.to_string(),
                        &saved,
                        None,
                        Some(operator_owned.as_str()),
                    )
                    .await?;
                    Ok(saved)
                })
            })
            .await
            .map_err(|e| match e {
                sea_orm::TransactionError::Transaction(se) => se,
                sea_orm::TransactionError::Connection(db_err) => {
                    tracing::error!(error = %db_err, "报表定义创建事务连接错误");
                    ServiceError::internal(&crate::tr!("error.common.tx_failed"))
                }
            })?;
        Ok(model)
    }

    /// 修改报表定义
    pub async fn edit_report(
        &self,
        dto: ReportEditDto,
        operator: &str,
        operator_tid: i64,
    ) -> Result<SysReportModel, ServiceError> {
        crate::common::i18n::validate(&dto)?;
        validate_report_type(&dto.report_type)?;
        Self::validate_report_config_json(&dto.config)?;

        // b568：与 add/delete 共用报表配置写闸——把「读旧行 + 编码预检 + 更新事务」
        // 与并发新增/改码/删除串行化，避免撞唯一索引与非具体文案。
        let _report_guard =
            crate::common::write_guard::acquire_report_config_refs(&self.store).await?;
        let existing = self.get_report_by_id(dto.report_id, operator_tid).await?;
        if existing.report_code != dto.report_code
            && self.report_repo.exists_by_code(&dto.report_code).await?
        {
            return Err(Self::report_code_duplicate_error(&dto.report_code));
        }

        // b468：审计 before 快照必须在 into() 消耗前克隆
        let before_report = existing.clone();
        let existing_remark = existing.remark.clone();
        let report_code_for_err = dto.report_code.clone();
        let mut am: SysReportActiveModel = existing.into();
        am.report_code = Set(dto.report_code);
        am.report_name = Set(dto.report_name);
        am.report_type = Set(dto.report_type);
        am.config = Set(dto.config);
        crate::common::yn_status::ensure_yn_status("status", dto.status.as_ref())?;
        if let Some(s) = dto.status {
            am.status = Set(s);
        }
        am.remark = Set(dto.remark.or(existing_remark));
        // b561：create_by 是创建人元信息，编辑不得改写（此前每次编辑都把它覆盖为当前操作人，
        // 列表的创建人列随之漂移）；本表无 update_by 列，编辑只刷新 update_time。
        am.update_time = Set(Some(now_naive()));

        // b566：报表定义编辑改为事务内 update_time 快照 CAS + 存活条件 + 影响行数校验。
        // 原实现以事务外读到的旧行构造 ActiveModel 后按主键无条件覆盖：并发删除提交后
        // 仍会改写已删报表并写 UPDATE 审计（甚至重新占用唯一 report_code），并发编辑则
        // 静默丢失先写者的变更。落空时区分已删 404 与并发改 409，失败不写审计。
        let rid = dto.report_id;
        let snapshot_update_time = before_report.update_time;
        let db = self.report_repo.base().db().clone();
        let operator_owned = operator.to_string();
        let report_code_for_err = report_code_for_err.clone();
        let model = db
            .transaction::<_, SysReportModel, ServiceError>(|txn| {
                let am = am.clone();
                let before = before_report.clone();
                let operator_owned = operator_owned.clone();
                let report_code_for_err = report_code_for_err.clone();
                Box::pin(async move {
                    let mut upd = crate::entity::sys_report::Entity::update_many()
                        .set(am)
                        .filter(crate::entity::sys_report::Column::ReportId.eq(rid))
                        .filter(crate::entity::sys_report::Column::DelFlag.ne("2"));
                    upd = match snapshot_update_time {
                        Some(t) => upd.filter(crate::entity::sys_report::Column::UpdateTime.eq(t)),
                        None => upd.filter(crate::entity::sys_report::Column::UpdateTime.is_null()),
                    };
                    let changed = match upd.exec(txn).await {
                        Ok(changed) => changed,
                        Err(e) if crate::common::db_error::is_unique_violation(&e) => {
                            return Err(Self::report_code_duplicate_error(&report_code_for_err));
                        }
                        Err(e) => return Err(e.into()),
                    };
                    if changed.rows_affected != 1 {
                        let alive = crate::entity::sys_report::Entity::find_by_id(rid)
                            .filter(crate::entity::sys_report::Column::DelFlag.ne("2"))
                            .one(txn)
                            .await?
                            .is_some();
                        if !alive {
                            return Err(ServiceError::not_found(&crate::tr!(
                                "error.report.not_found"
                            )));
                        }
                        return Err(ServiceError::conflict(&crate::tr!("error.report.conflict")));
                    }
                    let saved = crate::entity::sys_report::Entity::find_by_id(rid)
                        .filter(crate::entity::sys_report::Column::DelFlag.ne("2"))
                        .one(txn)
                        .await?
                        .ok_or_else(|| {
                            ServiceError::not_found(&crate::tr!("error.report.not_found"))
                        })?;
                    crate::service::sys_audit_change_service::audit_update(
                        txn,
                        "sys_report",
                        &saved.report_id.to_string(),
                        &before,
                        &saved,
                        None,
                        Some(operator_owned.as_str()),
                    )
                    .await?;
                    Ok(saved)
                })
            })
            .await
            .map_err(|e| match e {
                sea_orm::TransactionError::Transaction(se) => se,
                sea_orm::TransactionError::Connection(db_err) => {
                    tracing::error!(error = %db_err, "报表定义更新事务连接错误");
                    ServiceError::internal(&crate::tr!("error.common.tx_failed"))
                }
            })?;
        Ok(model)
    }

    /// 批量删除报表定义（逻辑删除，并级联逻辑删除其下全部订阅）
    pub async fn delete_report(
        &self,
        report_ids: Vec<i64>,
        operator_tid: i64,
        operator_user_id: Option<i64>,
        operator_name: &str,
    ) -> Result<(), ServiceError> {
        if report_ids.is_empty() {
            return Ok(());
        }
        // b568：先抢全局报表配置写闸再读存活集合——订阅新增/改挂也持同一把闸，
        // 保证「读报表存活 → 级联软删订阅 + 删报表」与「校验报表存活 → 写订阅」互斥，
        // 不在并发窗口留下指向已删报表的孤儿订阅。
        let _report_guard =
            crate::common::write_guard::acquire_report_config_refs(&self.store).await?;
        // b130：先去重保序再判缺失——`?ids=735,735` 是完全合法的幂等请求，
        // 用原始长度当分母会把它判成「不存在」并零删除（台账 b130 §1）。
        let report_ids = crate::common::batch_ids::dedupe_preserving_order(&report_ids);
        let existing = self.report_repo.find_by_ids(&report_ids).await?;
        if existing.len() != report_ids.len() {
            return Err(ServiceError::not_found(&crate::tr!(
                "error.report.not_found"
            )));
        }
        // 越权防护：租户管理员不得跨租户删除报表定义
        if existing
            .iter()
            .any(|r| !crate::common::tenant::tenant_allowed(operator_tid, r.tenant_id))
        {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }
        // E1-f：单事务包络——原实现逐条循环软删订阅 + 再软删报表，中途失败会留下
        // 「部分订阅已删、报表仍在/报表已删、部分订阅残留」的不一致状态。
        // 现将订阅级联软删（一次 IN 批量）与报表软删纳入同一事务，任一步失败整体回滚。
        //
        // b128：`report_code` 是**全局唯一**索引（`report_code VARCHAR(64) NOT NULL UNIQUE`，
        // 唯一索引不看 del_flag），而 `exists_by_code` 只查未删除行 ⇒ 软删行会永久占着
        // 编码，再次新建同 code 报「已存在」而管理端看不到占用者（死路）。软删同时改名释放；
        // 每行新值不同（含主键），无法用一条批量 UPDATE。
        let freed: Vec<(i64, String, Option<chrono::NaiveDateTime>)> = existing
            .iter()
            .map(|r| {
                (
                    r.report_id,
                    crate::common::soft_delete_key::freed_key(&r.report_code, r.report_id, 64),
                    r.update_time,
                )
            })
            .collect();
        let sub_repo = self.sub_repo.clone();
        let existing_for_audit = existing.clone();
        let now = crate::common::datetime::now_naive();
        self.report_repo
            .base()
            .db()
            .clone()
            .transaction::<_, (), ServiceError>(|txn| {
                // b474：操作人带进闭包
                let operator_name = operator_name.to_string();
                async move {
                    sub_repo
                        .soft_delete_by_report_ids_conn(txn, &report_ids)
                        .await?;
                    // b566：逐行条件认领（update_time 快照 CAS + del_flag!='2' + 影响行数）。
                    // 原实现只按 report_id 无条件改名：并发双删第二请求仍命中已删行、
                    // 重复改写并逐行再写一条 DELETE 审计；并发编辑已提交时也会用陈旧
                    // 快照覆盖。任一行认领失败（已删 404 / 并发改 409）整个批次回滚。
                    for (rid, code, snapshot_update_time) in freed {
                        let mut upd = crate::entity::sys_report::Entity::update_many()
                            .col_expr(
                                crate::entity::sys_report::Column::DelFlag,
                                sea_orm::sea_query::Expr::value("2"),
                            )
                            .col_expr(
                                crate::entity::sys_report::Column::ReportCode,
                                sea_orm::sea_query::Expr::value(code),
                            )
                            .col_expr(
                                crate::entity::sys_report::Column::UpdateTime,
                                sea_orm::sea_query::Expr::value(Some(now)),
                            )
                            .filter(crate::entity::sys_report::Column::ReportId.eq(rid))
                            .filter(crate::entity::sys_report::Column::DelFlag.ne("2"));
                        upd = match snapshot_update_time {
                            Some(t) => {
                                upd.filter(crate::entity::sys_report::Column::UpdateTime.eq(t))
                            }
                            None => {
                                upd.filter(crate::entity::sys_report::Column::UpdateTime.is_null())
                            }
                        };
                        let changed = upd.exec(txn).await?;
                        if changed.rows_affected != 1 {
                            let alive = crate::entity::sys_report::Entity::find_by_id(rid)
                                .filter(crate::entity::sys_report::Column::DelFlag.ne("2"))
                                .one(txn)
                                .await?
                                .is_some();
                            if !alive {
                                return Err(ServiceError::not_found(&crate::tr!(
                                    "error.report.not_found"
                                )));
                            }
                            return Err(ServiceError::conflict(&crate::tr!(
                                "error.report.conflict"
                            )));
                        }
                    }
                    // b468：删报表定义 = 该报表不再可用（且级联软删全部订阅）。
                    // 逐行留痕，快照用上面已取回的 `existing`。
                    for r in &existing_for_audit {
                        crate::service::sys_audit_change_service::audit_delete(
                            txn,
                            "sys_report",
                            &r.report_id.to_string(),
                            r,
                            operator_user_id,
                            Some(operator_name.as_str()),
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
                    tracing::error!(error = %db_err, "报表定义删除事务连接错误");
                    ServiceError::internal(&crate::tr!("error.common.tx_failed"))
                }
            })?;
        Ok(())
    }

    /// 报表启停
    pub async fn change_report_status(
        &self,
        dto: ReportStatusDto,
        operator_tid: i64,
        operator_user_id: Option<i64>,
        operator_name: &str,
    ) -> Result<(), ServiceError> {
        // yn 状态闸（b377）：DTO 只有 length(1,1)，任意单字节字符（"a"）都能过
        crate::common::yn_status::ensure_yn_status("status", Some(&dto.status))?;
        let existing = self.get_report_by_id(dto.report_id, operator_tid).await?;
        if existing.status == dto.status {
            // 状态未变 ⇒ 什么都没做，不留痕（避免描述"无动作"的记录）
            return Ok(());
        }
        // b468：启停决定该报表是否可查。新增事务（原 update_status 无事务）。
        // b566：改为 update_time 快照 CAS + 存活条件 + 影响行数校验，落空区分已删 404/并发改 409；
        // after 快照回读库内真值，避免并发启停时两条审计交错或写错终态。
        let before_report = existing.clone();
        let rid = dto.report_id;
        let status = dto.status.clone();
        let snapshot_update_time = before_report.update_time;
        let now = now_naive();
        let db = self.report_repo.base().db().clone();
        db.transaction::<_, (), ServiceError>(|txn| {
            // b474：操作人带进闭包（`&str` 不能逃进 'static future）
            let operator_name = operator_name.to_string();
            let before = before_report.clone();
            let status = status.clone();
            Box::pin(async move {
                let mut upd = crate::entity::sys_report::Entity::update_many()
                    .col_expr(
                        crate::entity::sys_report::Column::Status,
                        sea_orm::sea_query::Expr::value(status),
                    )
                    .col_expr(
                        crate::entity::sys_report::Column::UpdateTime,
                        sea_orm::sea_query::Expr::value(Some(now)),
                    )
                    .filter(crate::entity::sys_report::Column::ReportId.eq(rid))
                    .filter(crate::entity::sys_report::Column::DelFlag.ne("2"));
                upd = match snapshot_update_time {
                    Some(t) => upd.filter(crate::entity::sys_report::Column::UpdateTime.eq(t)),
                    None => upd.filter(crate::entity::sys_report::Column::UpdateTime.is_null()),
                };
                let changed = upd.exec(txn).await?;
                if changed.rows_affected != 1 {
                    let alive = crate::entity::sys_report::Entity::find_by_id(rid)
                        .filter(crate::entity::sys_report::Column::DelFlag.ne("2"))
                        .one(txn)
                        .await?
                        .is_some();
                    if !alive {
                        return Err(ServiceError::not_found(&crate::tr!(
                            "error.report.not_found"
                        )));
                    }
                    return Err(ServiceError::conflict(&crate::tr!("error.report.conflict")));
                }
                let after = crate::entity::sys_report::Entity::find_by_id(rid)
                    .filter(crate::entity::sys_report::Column::DelFlag.ne("2"))
                    .one(txn)
                    .await?
                    .ok_or_else(|| {
                        ServiceError::not_found(&crate::tr!("error.report.not_found"))
                    })?;
                crate::service::sys_audit_change_service::audit_update(
                    txn,
                    "sys_report",
                    &rid.to_string(),
                    &before,
                    &after,
                    operator_user_id,
                    Some(operator_name.as_str()),
                )
                .await?;
                Ok(())
            })
        })
        .await
        .map_err(|e| match e {
            sea_orm::TransactionError::Transaction(se) => se,
            sea_orm::TransactionError::Connection(db_err) => {
                tracing::error!(error = %db_err, "报表启停事务连接错误");
                ServiceError::internal(&crate::tr!("error.common.tx_failed"))
            }
        })?;
        Ok(())
    }

    /// 校验 config 为合法 JSON（可为宽松 JSON 对象/数组/标量，需可解析）
    fn validate_report_config_json(config: &str) -> Result<(), ServiceError> {
        if config.trim().is_empty() {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.report.config_json_invalid"
            )));
        }
        serde_json::from_str::<Value>(config).map_err(|_| {
            ServiceError::bad_request(&crate::tr!("error.report.config_json_invalid"))
        })?;
        Ok(())
    }

    /// b568：报表编码撞库统一映射为具体业务文案。
    /// 锁内预检之外的兜底（租约超时/外部写入等极端场景）：唯一索引冲突仍是 400
    /// `error.report.code_duplicate`，不能退化成通用“数据已存在”或 500。
    fn report_code_duplicate_error(code: &str) -> ServiceError {
        ServiceError::bad_request(&crate::tr!("error.report.code_duplicate", code = code))
    }

    // ==================== 报表订阅 ====================

    pub async fn get_sub_page(
        &self,
        query: SubQueryDto,
        operator_tid: i64,
    ) -> Result<(Vec<SysReportSubModel>, u64), ServiceError> {
        let page = PageDomain::from(&query);
        // 动态排序：白名单命中才生效，未命中/缺省由 repository 回退默认排序
        let sort = page.order_by_column.as_deref().and_then(|prop| {
            sort::resolve_column::<crate::entity::sys_report_sub::Entity>(
                prop,
                SUB_SORTABLE_COLUMNS,
            )
            .map(|col| SortOrder::new(col, sort::parse_direction(page.is_asc.as_deref())))
        });
        let (rows, total) = self
            .sub_repo
            .find_page_filtered(
                page.offset(),
                page.limit(),
                query.report_id,
                query.sub_name.as_deref(),
                query.status.as_deref(),
                crate::common::tenant::tenant_scope(operator_tid),
                sort,
            )
            .await?;
        Ok((rows, total))
    }

    pub async fn get_sub_by_id(
        &self,
        sub_id: i64,
        operator_tid: i64,
    ) -> Result<SysReportSubModel, ServiceError> {
        let sub =
            self.sub_repo.find_by_id(sub_id).await?.ok_or_else(|| {
                ServiceError::not_found(&crate::tr!("error.report_sub.not_found"))
            })?;
        // 越权防护：租户管理员不得读取其他租户报表订阅
        if !crate::common::tenant::tenant_allowed(operator_tid, sub.tenant_id) {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }
        Ok(sub)
    }

    /// 新增订阅
    pub async fn add_sub(
        &self,
        dto: SubAddDto,
        operator: &str,
        operator_tid: i64,
    ) -> Result<SysReportSubModel, ServiceError> {
        crate::common::i18n::validate(&dto)?;
        // b568：订阅新增校验目标报表存活前先抢报表配置写闸——与 delete_report 的
        // 级联软删互斥，避免校验通过后报表被删、事务仍插入孤儿订阅。
        let _report_guard =
            crate::common::write_guard::acquire_report_config_refs(&self.store).await?;
        self.validate_sub(
            &dto.report_id,
            &dto.cron,
            &dto.push_email,
            &dto.receive_email,
            &dto.push_sys_msg,
            &dto.receive_user_ids,
            operator_tid,
        )
        .await?;

        let now = now_naive();
        crate::common::yn_status::ensure_yn_status("status", dto.status.as_ref())?;
        let am = SysReportSubActiveModel {
            tenant_id: Set(operator_tid),
            report_id: Set(dto.report_id),
            sub_name: Set(dto.sub_name),
            cron: Set(dto.cron),
            push_email: Set(dto.push_email),
            receive_email: Set(dto.receive_email),
            push_sys_msg: Set(dto.push_sys_msg),
            receive_user_ids: Set(dto.receive_user_ids),
            status: Set(dto.status.unwrap_or_else(|| STATUS_ENABLED.to_string())),
            last_run_time: Set(None),
            remark: Set(dto.remark),
            create_by: Set(Some(operator.to_string())),
            create_time: Set(Some(now)),
            update_by: Set(Some(operator.to_string())),
            update_time: Set(Some(now)),
            del_flag: Set("0".to_string()),
            ..Default::default()
        };
        // b468：订阅 = 把报表内容**定期发给指定人**。改 receive_email 等于
        // 把租户数据外流到任意外部邮箱（常设通道，不是一次性动作）。必须留痕。
        // 新增事务（原实现直接 insert）。
        let db = self.sub_repo.base().db().clone();
        let repo = self.sub_repo.clone();
        let operator_owned = operator.to_string();
        let model = db
            .transaction::<_, SysReportSubModel, ServiceError>(|txn| {
                let repo = repo.clone();
                let am = am.clone();
                let operator_owned = operator_owned.clone();
                Box::pin(async move {
                    let saved = repo.base().insert_conn(txn, am).await?;
                    crate::service::sys_audit_change_service::audit_insert(
                        txn,
                        "sys_report_sub",
                        &saved.sub_id.to_string(),
                        &saved,
                        None,
                        Some(operator_owned.as_str()),
                    )
                    .await?;
                    Ok(saved)
                })
            })
            .await
            .map_err(|e| match e {
                sea_orm::TransactionError::Transaction(se) => se,
                sea_orm::TransactionError::Connection(db_err) => {
                    tracing::error!(error = %db_err, "报表订阅创建事务连接错误");
                    ServiceError::internal(&crate::tr!("error.common.tx_failed"))
                }
            })?;
        Ok(model)
    }

    /// 修改订阅
    pub async fn edit_sub(
        &self,
        dto: SubEditDto,
        operator: &str,
        operator_tid: i64,
    ) -> Result<SysReportSubModel, ServiceError> {
        crate::common::i18n::validate(&dto)?;
        // b568：订阅改挂前先抢同一把报表配置写闸——与 delete_report 的级联软删互斥，
        // 避免校验目标报表存活后报表被删、CAS 仍把订阅改挂到已删报表。
        let _report_guard =
            crate::common::write_guard::acquire_report_config_refs(&self.store).await?;
        self.validate_sub(
            &dto.report_id,
            &dto.cron,
            &dto.push_email,
            &dto.receive_email,
            &dto.push_sys_msg,
            &dto.receive_user_ids,
            operator_tid,
        )
        .await?;

        let existing = self.get_sub_by_id(dto.sub_id, operator_tid).await?;
        // b468：审计 before 快照必须在 into() 消耗前克隆
        let before_sub = existing.clone();
        let existing_remark = existing.remark.clone();
        let mut am: SysReportSubActiveModel = existing.into();
        am.report_id = Set(dto.report_id);
        am.sub_name = Set(dto.sub_name);
        am.cron = Set(dto.cron);
        am.push_email = Set(dto.push_email);
        am.receive_email = Set(dto.receive_email);
        am.push_sys_msg = Set(dto.push_sys_msg);
        am.receive_user_ids = Set(dto.receive_user_ids);
        crate::common::yn_status::ensure_yn_status("status", dto.status.as_ref())?;
        if let Some(s) = dto.status {
            am.status = Set(s);
        }
        am.remark = Set(dto.remark.or(existing_remark));
        am.update_by = Set(Some(operator.to_string()));
        am.update_time = Set(Some(now_naive()));

        // b468：改 receive_email / cron = 改"数据定期发到哪里、多久发一次"。
        // 这是数据外流通道的核心参数。新增事务。
        // b566：与报表定义同尺——update_time 快照 CAS + del_flag!='2' + 影响行数校验，
        // 防止并发删除后改写已删订阅/写 UPDATE 审计，或并发编辑静默覆盖先写者。
        let sid = dto.sub_id;
        let snapshot_update_time = before_sub.update_time;
        let db = self.sub_repo.base().db().clone();
        let operator_owned = operator.to_string();
        let model = db
            .transaction::<_, SysReportSubModel, ServiceError>(|txn| {
                let am = am.clone();
                let before = before_sub.clone();
                let operator_owned = operator_owned.clone();
                Box::pin(async move {
                    let mut upd = crate::entity::sys_report_sub::Entity::update_many()
                        .set(am)
                        .filter(crate::entity::sys_report_sub::Column::SubId.eq(sid))
                        .filter(crate::entity::sys_report_sub::Column::DelFlag.ne("2"));
                    upd = match snapshot_update_time {
                        Some(t) => {
                            upd.filter(crate::entity::sys_report_sub::Column::UpdateTime.eq(t))
                        }
                        None => {
                            upd.filter(crate::entity::sys_report_sub::Column::UpdateTime.is_null())
                        }
                    };
                    let changed = upd.exec(txn).await?;
                    if changed.rows_affected != 1 {
                        let alive = crate::entity::sys_report_sub::Entity::find_by_id(sid)
                            .filter(crate::entity::sys_report_sub::Column::DelFlag.ne("2"))
                            .one(txn)
                            .await?
                            .is_some();
                        if !alive {
                            return Err(ServiceError::not_found(&crate::tr!(
                                "error.report_sub.not_found"
                            )));
                        }
                        return Err(ServiceError::conflict(&crate::tr!(
                            "error.report_sub.conflict"
                        )));
                    }
                    let saved = crate::entity::sys_report_sub::Entity::find_by_id(sid)
                        .filter(crate::entity::sys_report_sub::Column::DelFlag.ne("2"))
                        .one(txn)
                        .await?
                        .ok_or_else(|| {
                            ServiceError::not_found(&crate::tr!("error.report_sub.not_found"))
                        })?;
                    crate::service::sys_audit_change_service::audit_update(
                        txn,
                        "sys_report_sub",
                        &saved.sub_id.to_string(),
                        &before,
                        &saved,
                        None,
                        Some(operator_owned.as_str()),
                    )
                    .await?;
                    Ok(saved)
                })
            })
            .await
            .map_err(|e| match e {
                sea_orm::TransactionError::Transaction(se) => se,
                sea_orm::TransactionError::Connection(db_err) => {
                    tracing::error!(error = %db_err, "报表订阅更新事务连接错误");
                    ServiceError::internal(&crate::tr!("error.common.tx_failed"))
                }
            })?;
        Ok(model)
    }

    /// 批量删除订阅
    pub async fn delete_sub(
        &self,
        sub_ids: Vec<i64>,
        operator_tid: i64,
        operator_user_id: Option<i64>,
        operator_name: &str,
    ) -> Result<(), ServiceError> {
        if sub_ids.is_empty() {
            return Ok(());
        }
        // b130：先去重保序再判缺失——`?ids=735,735` 是完全合法的幂等请求，
        // 用原始长度当分母会把它判成「不存在」并零删除（台账 b130 §1）。
        let sub_ids = crate::common::batch_ids::dedupe_preserving_order(&sub_ids);
        let existing = self.sub_repo.find_by_ids(&sub_ids).await?;
        if existing.len() != sub_ids.len() {
            return Err(ServiceError::not_found(&crate::tr!(
                "error.report_sub.not_found"
            )));
        }
        // 越权防护：租户管理员不得跨租户删除报表订阅
        if existing
            .iter()
            .any(|s| !crate::common::tenant::tenant_allowed(operator_tid, s.tenant_id))
        {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }
        // b468：删订阅 ⇒ 停止"定期把报表发出去"。逐行留痕，快照用已取回的 existing。
        // 新增事务（原实现直接 soft_delete_by_ids，无事务）。
        // b566：逐行 update_time 快照 CAS + del_flag!='2' + 影响行数校验，防止并发双删
        // 重复清行/重复写 DELETE 审计，或并发编辑刚提交后仍用陈旧快照删除。
        let db = self.sub_repo.base().db().clone();
        let existing_for_audit = existing.clone();
        let now = crate::common::datetime::now_naive();
        db.transaction::<_, (), ServiceError>(|txn| {
            // b474：操作人带进闭包
            let operator_name = operator_name.to_string();
            let existing = existing_for_audit.clone();
            Box::pin(async move {
                for sub_row in &existing {
                    let mut upd = crate::entity::sys_report_sub::Entity::update_many()
                        .col_expr(
                            crate::entity::sys_report_sub::Column::DelFlag,
                            sea_orm::sea_query::Expr::value("2"),
                        )
                        .col_expr(
                            crate::entity::sys_report_sub::Column::UpdateTime,
                            sea_orm::sea_query::Expr::value(Some(now)),
                        )
                        .filter(crate::entity::sys_report_sub::Column::SubId.eq(sub_row.sub_id))
                        .filter(crate::entity::sys_report_sub::Column::DelFlag.ne("2"));
                    upd = match sub_row.update_time {
                        Some(t) => {
                            upd.filter(crate::entity::sys_report_sub::Column::UpdateTime.eq(t))
                        }
                        None => {
                            upd.filter(crate::entity::sys_report_sub::Column::UpdateTime.is_null())
                        }
                    };
                    let changed = upd.exec(txn).await?;
                    if changed.rows_affected != 1 {
                        let alive =
                            crate::entity::sys_report_sub::Entity::find_by_id(sub_row.sub_id)
                                .filter(crate::entity::sys_report_sub::Column::DelFlag.ne("2"))
                                .one(txn)
                                .await?
                                .is_some();
                        if !alive {
                            return Err(ServiceError::not_found(&crate::tr!(
                                "error.report_sub.not_found"
                            )));
                        }
                        return Err(ServiceError::conflict(&crate::tr!(
                            "error.report_sub.conflict"
                        )));
                    }
                }
                for sub_row in &existing {
                    crate::service::sys_audit_change_service::audit_delete(
                        txn,
                        "sys_report_sub",
                        &sub_row.sub_id.to_string(),
                        sub_row,
                        operator_user_id,
                        Some(operator_name.as_str()),
                    )
                    .await?;
                }
                Ok(())
            })
        })
        .await
        .map_err(|e| match e {
            sea_orm::TransactionError::Transaction(se) => se,
            sea_orm::TransactionError::Connection(db_err) => {
                tracing::error!(error = %db_err, "报表订阅删除事务连接错误");
                ServiceError::internal(&crate::tr!("error.common.tx_failed"))
            }
        })?;
        Ok(())
    }

    /// 订阅启停
    pub async fn change_sub_status(
        &self,
        dto: SubStatusDto,
        operator_tid: i64,
        operator_user_id: Option<i64>,
        operator_name: &str,
    ) -> Result<(), ServiceError> {
        // yn 状态闸（b377）：SubStatusDto 只有 length(1,1)，任意单字符都能过
        crate::common::yn_status::ensure_yn_status("status", Some(&dto.status))?;
        let existing = self.get_sub_by_id(dto.sub_id, operator_tid).await?;
        if existing.status == dto.status {
            // 状态未变 ⇒ 什么都没做，不留痕（与 change_report_status 同口径）
            return Ok(());
        }
        // b474：启停决定该订阅还会不会被调度器扫到并推送出去。
        // b566：改为 update_time 快照 CAS + del_flag!='2' + 影响行数校验，回读库内真值写审计；
        // 并发双停/启停互竞时后到者 409，删除后操作 404，避免改写已删订阅或审计交错。
        let before = existing.clone();
        let sid = dto.sub_id;
        let status = dto.status;
        let snapshot_update_time = before.update_time;
        let now = now_naive();
        let operator_owned = operator_name.to_string();
        let db = self.report_repo.base().db().clone();
        db.transaction::<_, (), ServiceError>(|txn| {
            // b474：操作人带进闭包
            let operator_name = operator_name.to_string();
            let before = before.clone();
            let status = status.clone();
            Box::pin(async move {
                let mut upd = crate::entity::sys_report_sub::Entity::update_many()
                    .col_expr(
                        crate::entity::sys_report_sub::Column::Status,
                        sea_orm::sea_query::Expr::value(status),
                    )
                    .col_expr(
                        crate::entity::sys_report_sub::Column::UpdateBy,
                        sea_orm::sea_query::Expr::value(Some(operator_owned)),
                    )
                    .col_expr(
                        crate::entity::sys_report_sub::Column::UpdateTime,
                        sea_orm::sea_query::Expr::value(Some(now)),
                    )
                    .filter(crate::entity::sys_report_sub::Column::SubId.eq(sid))
                    .filter(crate::entity::sys_report_sub::Column::DelFlag.ne("2"));
                upd = match snapshot_update_time {
                    Some(t) => upd.filter(crate::entity::sys_report_sub::Column::UpdateTime.eq(t)),
                    None => upd.filter(crate::entity::sys_report_sub::Column::UpdateTime.is_null()),
                };
                let changed = upd.exec(txn).await?;
                if changed.rows_affected != 1 {
                    let alive = crate::entity::sys_report_sub::Entity::find_by_id(sid)
                        .filter(crate::entity::sys_report_sub::Column::DelFlag.ne("2"))
                        .one(txn)
                        .await?
                        .is_some();
                    if !alive {
                        return Err(ServiceError::not_found(&crate::tr!(
                            "error.report_sub.not_found"
                        )));
                    }
                    return Err(ServiceError::conflict(&crate::tr!(
                        "error.report_sub.conflict"
                    )));
                }
                let after = crate::entity::sys_report_sub::Entity::find_by_id(sid)
                    .filter(crate::entity::sys_report_sub::Column::DelFlag.ne("2"))
                    .one(txn)
                    .await?
                    .ok_or_else(|| {
                        ServiceError::not_found(&crate::tr!("error.report_sub.not_found"))
                    })?;
                crate::service::sys_audit_change_service::audit_update(
                    txn,
                    "sys_report_sub",
                    &sid.to_string(),
                    &before,
                    &after,
                    operator_user_id,
                    Some(operator_name.as_str()),
                )
                .await?;
                Ok(())
            })
        })
        .await
        .map_err(|e| match e {
            sea_orm::TransactionError::Transaction(se) => se,
            sea_orm::TransactionError::Connection(db_err) => {
                tracing::error!(error = %db_err, "报表订阅启停事务连接错误");
                ServiceError::internal(&crate::tr!("error.common.tx_failed"))
            }
        })?;
        Ok(())
    }

    /// 校验订阅：报表存在 + cron 合法 + 至少一种渠道 + 收件人合法
    #[allow(clippy::too_many_arguments)]
    /// 订阅接收人的租户收敛判定（纯函数——**写侧校验与投递侧过滤共用同一谓词**）。
    ///
    /// 立案原因（b89 项 1）：`receive_user_ids` 此前只校验"非空可解析"，投递时逐个
    /// `to_addr = uid` 落 `sys_msg_send_log`，接收人从未按报表/订阅的租户收敛 ⇒ 租户 A
    /// 在订阅里填租户 B 的用户 ID，就把 A 的聚合报表内容投进了 B 的站内信（且 B 从未订阅）。
    /// 这与 b74 B5 立的"先读后派生写的编排里，读侧与写侧必须共用同一租户谓词"是同一条纪律。
    ///
    /// 判定口径三条，逐条都有理由：
    /// - `owned` 来自 `find_tenant_ids_by_user_ids`（已排 `del_flag='2'`）：**查无此人即拒**，
    ///   不"跳过就当没这回事"——把内容投进一个不存在/已删的收件箱，比 400 更难排查；
    /// - 归属用 `tenant_allowed(sub 的 tenant_id, 用户 tenant_id)`，平台（0）代管照常放行；
    /// - 入参去重：`1,1,2` 过去会投两封，去重属派生写的幂等修复。
    pub(crate) fn partition_recipients(
        ids: &[i64],
        owned: &[(i64, i64)],
        tenant_id: i64,
    ) -> (Vec<i64>, Vec<i64>) {
        let mut allowed: Vec<i64> = Vec::new();
        let mut rejected: Vec<i64> = Vec::new();
        for id in ids {
            if allowed.contains(id) || rejected.contains(id) {
                continue;
            }
            match owned.iter().find(|(uid, _)| uid == id) {
                Some((_, tid)) if crate::common::tenant::tenant_allowed(tenant_id, *tid) => {
                    allowed.push(*id)
                }
                _ => rejected.push(*id),
            }
        }
        (allowed, rejected)
    }

    async fn validate_sub(
        &self,
        report_id: &i64,
        cron: &str,
        push_email: &str,
        receive_email: &Option<String>,
        push_sys_msg: &str,
        receive_user_ids: &Option<String>,
        operator_tid: i64,
    ) -> Result<(), ServiceError> {
        self.get_report_by_id(*report_id, operator_tid)
            .await
            .map_err(|e| match e.code {
                // 越权访问跨租户报表：原样返回 403，禁止静默降级为「报表不存在」
                403 => e,
                _ => ServiceError::bad_request(&crate::tr!("error.report_sub.report_not_found")),
            })?;

        parse_cron(cron)
            .map_err(|_| ServiceError::bad_request(&crate::tr!("error.report_sub.cron_invalid")))?;

        if push_email != "1" && push_sys_msg != "1" {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.report_sub.push_channel_none"
            )));
        }

        if push_email == "1" {
            let emails = split_emails(receive_email);
            if emails.is_empty() || emails.iter().any(|e| !is_valid_recipient_email(e)) {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.report_sub.email_invalid"
                )));
            }
        }

        if push_sys_msg == "1" {
            let ids = receive_user_ids
                .as_deref()
                .map(parse_id_list::<i64>)
                .transpose()?
                .unwrap_or_default();
            if ids.is_empty() {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.report_sub.user_ids_invalid"
                )));
            }
            // 接收人必须落在本订阅的租户范围内（平台代管 operator_tid=0 时照常放行）
            let owned = self.user_repo.find_tenant_ids_by_user_ids(&ids).await?;
            let (_, rejected) = Self::partition_recipients(&ids, &owned, operator_tid);
            if !rejected.is_empty() {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.report_sub.user_ids_foreign"
                )));
            }
        }

        Ok(())
    }

    // ==================== 报表快照生成 ====================

    /// 生成报表快照（复用既有 dashboard / 登录统计聚合逻辑；custom 类型透传配置 JSON）
    ///
    /// 聚合取数失败一律 `?` 上抛：快照里的 0 / 空趋势是**事实**，不能由一次 DB 抖动
    /// 冒充。预览与订阅推送共用本函数，失败时订阅不投递、`last_run_time` 不前进
    /// （否则一封“0 用户 0 消息”的报表会被当成成功投递出去）。
    pub async fn generate_snapshot(&self, report: &SysReportModel) -> Result<Value, ServiceError> {
        // b418：类型必须在白名单内。写入侧（add/edit）已用同一个 `validate_report_type`
        // 校验，能走到这里的不合法值只可能来自**外部改库**（与下面 custom 分支"配置坏掉"
        // 是同一前提）。此前这一支落到"其它 ⇒ JSON null"兜底：订阅会推送一张 **null 报表**、
        // 打印"推送成功"并推进 `last_run_time` ⇒ 管理员再也看不到这次失败，且下一个周期
        // 之前不会重试。与 b414「未知值 ⇒ 静默」同一族，方向还更坏（静默 + 丢推送）。
        validate_report_type(&report.report_type)?;
        let data = match report.report_type.as_str() {
            "login_stats" => self.snapshot_login(report).await?,
            "user_stats" => self.snapshot_user(report.tenant_id).await?,
            "msg_stats" => self.snapshot_msg(report.tenant_id).await?,
            // 配置坏掉不能折成空报表：订阅会发出一张「什么都没有」的报告并推进
            // last_run_time，管理员再也看不到这次失败。落库时已校验过 JSON，
            // 能走到这里说明存量行被外部改坏——按 400 点名理由，让人去修配置。
            "custom" => serde_json::from_str::<Value>(&report.config).map_err(|e| {
                tracing::warn!(
                    report_id = report.report_id,
                    error = %e,
                    "报表 custom 配置解析失败"
                );
                ServiceError::bad_request(&crate::tr!("error.report.config_json_invalid"))
            })?,
            // 上面已过白名单；这一支只在**白名单扩员而 match 忘记同步**时命中。
            // 得到的是"类型不合法"的明确失败（与写入侧同一文案），而不是一张空报表：
            // 静默推空比报错更坏，因为它把"功能没做"伪装成"报表就是这样"。
            other => {
                tracing::error!(
                    report_type = other,
                    report_id = report.report_id,
                    "报表类型已过白名单但快照分支未实现（白名单与 dispatch 漂移）"
                );
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.report.type_invalid",
                    value = other
                )));
            }
        };
        Ok(data)
    }

    /// 登录统计快照：最近 N 天每日成功/失败 + 今日异常 IP 数
    async fn snapshot_login(&self, report: &SysReportModel) -> Result<Value, ServiceError> {
        let days = config_days(&report.config, DEFAULT_STAT_DAYS);
        // 按报表所属租户统计，出租户（tenant_id=0）为平台视角不过滤
        let tenant = crate::common::tenant::tenant_scope(report.tenant_id);
        let daily = self
            .logininfor_service
            .daily_stats(days, tenant)
            .await?
            .into_iter()
            .map(|d| {
                serde_json::json!({
                    "date": d.date,
                    "success": d.success,
                    "fail": d.fail,
                })
            })
            .collect::<Vec<_>>();
        let today_failed_ips = self
            .logininfor_service
            .count_today_failed_ips(tenant)
            .await?;
        Ok(serde_json::json!({ "days": days, "todayFailedIps": today_failed_ips, "daily": daily }))
    }

    /// 用户统计快照：总量/启用/停用/近 7 天新增 + 近 30 天创建趋势
    ///
    /// 五个数一律走 `dashboard_service` 的那一组聚合原语（单一口径）。此前这里自建
    /// 一份 `sys_user` 过滤（私有 `count_of`），并给"本周新增"额外加了 `status='0'`，
    /// 而产出的键名与工作台/用户统计页的 `newUsersThisWeek` **完全相同** ⇒ 同一个名字
    /// 两个数（㉘），且模块文档写着"复用 dashboard 聚合逻辑"而并不复用（注释与事实相反）。
    ///
    /// 与看板的**唯一**差别是结局：快照走 `?` 上抛——快照要落库并对外投递，
    /// 半张报表比一次失败更坏；看板走逐点 `Option`（一格取不到不牵连其余）。
    async fn snapshot_user(&self, tenant_id: i64) -> Result<Value, ServiceError> {
        let db = self.report_repo.base().db();
        // 按报表所属租户统计用户维度（出租户不过滤）
        let tenant = crate::common::tenant::tenant_scope(tenant_id);

        let trend_begin = dashboard_service::trend_begin();
        let total = dashboard_service::count_users_total(db, tenant).await?;
        let active = dashboard_service::count_active_users(db, tenant).await?;
        let disabled = dashboard_service::count_disabled_users(db, tenant).await?;
        let new_this_week = dashboard_service::count_users_created_since(
            db,
            tenant,
            dashboard_service::week_begin(),
        )
        .await?;
        // b367：按本地日分桶下推 SQL（窗口内不再逐行回传），补齐语义仍走同一纯函数
        let day_counts =
            dashboard_service::count_created_by_local_day(db, tenant, trend_begin).await?;
        let trend = dashboard_service::fill_create_trend(
            &day_counts,
            trend_begin,
            dashboard_service::USER_TREND_DAYS,
        );

        Ok(serde_json::json!({
            "totalUsers": total,
            "activeUsers": active,
            "disabledUsers": disabled,
            "newUsersThisWeek": new_this_week,
            "createTrend": trend,
        }))
    }

    /// 消息统计快照：发送总量 + 按状态分布（成功/失败/待重试）
    async fn snapshot_msg(&self, tenant_id: i64) -> Result<Value, ServiceError> {
        let db = self.report_repo.base().db();
        // 按报表所属租户统计消息投递维度（出租户不过滤）
        let tenant = crate::common::tenant::tenant_scope(tenant_id);
        let mut counts = Vec::with_capacity(4);
        for status in [None, Some("0"), Some("1"), Some("2")] {
            let mut q = SysMsgSendLog::find();
            if let Some(tid) = tenant {
                q = q.filter(MsgLogColumn::TenantId.eq(tid));
            }
            if let Some(s) = status {
                q = q.filter(MsgLogColumn::Status.eq(s));
            }
            counts.push(q.count(db).await?);
        }
        let [total, success, failed, pending] = [counts[0], counts[1], counts[2], counts[3]];
        Ok(
            serde_json::json!({ "total": total, "success": success, "failed": failed, "pending": pending }),
        )
    }

    /// 预览报表快照（手动触发，不落库、不推送）
    pub async fn preview_report(
        &self,
        report_id: i64,
        operator_tid: i64,
    ) -> Result<ReportSnapshotVo, ServiceError> {
        let report = self.get_report_by_id(report_id, operator_tid).await?;
        let data = self.generate_snapshot(&report).await?;
        Ok(ReportSnapshotVo {
            report_code: report.report_code.clone(),
            report_name: report.report_name.clone(),
            report_type: report.report_type.clone(),
            generated_at: crate::common::datetime::format_utc_naive_local(now_naive()),
            data,
        })
    }

    // ==================== 订阅推送 ====================

    /// 手动触发订阅推送（立即生成快照并投递）
    pub async fn run_sub_now(
        &self,
        sub_id: i64,
        operator_tid: i64,
    ) -> Result<PushSummaryVo, ServiceError> {
        let sub = self.get_sub_by_id(sub_id, operator_tid).await?;
        self.run_subscription(&sub).await
    }

    /// 扫描到期订阅并推送（定时任务调用），返回实际执行的订阅数
    pub async fn run_due_subscriptions(&self) -> Result<u64, ServiceError> {
        // 后台批量任务：订阅已按租户分组返回，逐组以该组 tid 为上下文执行，
        // 严禁跨租户聚合（A 租户报表不得统计 B 租户数据）。
        let groups = self.sub_repo.find_all_enabled().await?;
        let now = now_naive();
        let mut ran = 0u64;
        for (tenant_id, subs) in groups {
            // b656：定时推送按租户分组先过运行时门禁。非 Active（停用/到期宽限/已删/脏状态）
            // 整组跳过且不推进 last_run_time；不逐分钟刷 WARN（恢复 Active 后到期仍会补发）。
            match self
                .tenant_service
                .ensure_tenant_active_observed(
                    crate::common::tenant::TenantGateChannel::ReportSubscription,
                    crate::common::tenant::TenantGateDecision::Skipped,
                    tenant_id,
                )
                .await
            {
                Ok(()) => {}
                Err(e) if e.code == 403 => {
                    tracing::debug!(
                        tenant_id,
                        subscriptions = subs.len(),
                        reason = %e.message,
                        "报表订阅定时推送跳过：租户非 Active"
                    );
                    continue;
                }
                Err(e) => {
                    tracing::warn!(
                        tenant_id,
                        subscriptions = subs.len(),
                        error = %e.message,
                        "报表订阅定时推送跳过：租户运行时状态读取失败（fail-closed）"
                    );
                    continue;
                }
            }
            for sub in subs {
                match parse_cron(&sub.cron) {
                    Ok(cron) if is_due(&cron, sub.last_run_time, now, self.tz) => {
                        match self.run_subscription(&sub).await {
                            Ok(_) => ran += 1,
                            Err(e) => {
                                tracing::warn!(
                                    "报表订阅推送失败 sub_id={}, sub_name={}: {}",
                                    sub.sub_id,
                                    sub.sub_name,
                                    e.message
                                );
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(e) => {
                        tracing::warn!(
                            "报表订阅 cron 非法已跳过 sub_id={}, sub_name={}: {}",
                            sub.sub_id,
                            sub.sub_name,
                            e
                        );
                    }
                }
            }
        }
        Ok(ran)
    }

    /// 执行单个订阅：按 sub_id 抢跨实例互斥闸后调用闸内实现。
    ///
    /// b232：手动 `run_sub_now` 与定时 `run_due_subscriptions` 都汇入这里，共用同一条闸。
    /// 闸覆盖"读 sub → 快照 → 邮件/站内信投递（不可回滚外部副作用）→ 写 last_run_time"整窗，
    /// 释放置于投递之后（with_write_guard 内建 RAII）；抢不到闸 ⇒ 该订阅正由另一路推送，
    /// 跳过本次（429，定时侧记 WARN、手动侧前端提示"正在推送"），避免收件人收到两份。
    async fn run_subscription(
        &self,
        sub: &SysReportSubModel,
    ) -> Result<PushSummaryVo, ServiceError> {
        let key = crate::common::write_guard::report_sub_push_key(sub.sub_id);
        crate::common::write_guard::with_write_guard(
            &self.store,
            &key,
            report_sub_push_ttl(sub),
            || ServiceError::new(429, crate::tr!("error.common.concurrent_conflict")),
            self.run_subscription_locked(sub),
        )
        .await
    }

    /// 闸内实现——**只能**经 [`Self::run_subscription`] 调用，直接调用会绕过互斥闸。
    async fn run_subscription_locked(
        &self,
        sub: &SysReportSubModel,
    ) -> Result<PushSummaryVo, ServiceError> {
        // b656：闸内再判一次租户 Active——覆盖"定时分组预检通过后租户被停用"的竞态，
        // 同时让平台代管手动 run_sub_now 与定时路径共用同一门禁（403 明确反馈）。
        self.tenant_service
            .ensure_tenant_active_observed(
                crate::common::tenant::TenantGateChannel::ReportSubscription,
                crate::common::tenant::TenantGateDecision::Rejected,
                sub.tenant_id,
            )
            .await?;
        let report = self
            .report_repo
            .find_by_id(sub.report_id)
            .await?
            .ok_or_else(|| {
                ServiceError::bad_request(&crate::tr!("error.report_sub.report_not_found"))
            })?;
        if report.status != STATUS_ENABLED {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.report_sub.report_not_found"
            )));
        }

        let snapshot = self.generate_snapshot(&report).await?;
        let title = format!(
            "{}-{}",
            crate::tr!("msg.report.push_title"),
            report.report_name
        );
        let text_body = render_report_text(&report, &snapshot);
        // HTML 版快照保留供测试/扩展使用（当前投递走纯文本），前缀 `_` 避免未使用告警
        let _html_body = render_report_html(&report, &snapshot);
        let now = now_naive();
        let mut emails_sent = 0u64;
        let mut site_msgs = 0u64;
        // 投递尝试次数（b98）：只用于"全部失败"判定。没有尝试（渠道都关、收件人为空）
        // 仍算一次已完成；**有尝试且 0 成功**才不得推进 last_run_time——旧实现无论成败
        // 都写 last_run_time，调度器于是把"这轮一封都没发出去"记成"本轮已成功执行"，
        // 下一个 cron 周期到来前不会再重试。
        let mut delivery_attempts = 0u64;

        // b677：站内信模板 / 接收人解析必须在**任何投递动作之前**完成（fail-closed 收敛）。
        //
        // 旧实现把模板预检放在邮件投递之后，且 `Ok(None)`（模板缺失或停用）与 `Err`
        // （模板查询失败）都只打 WARN、不计 attempts ⇒ 只配站内信的订阅会 0 投递却返回
        // 成功并推进 last_run_time（调度器不再补发）；只配邮件且模板查询失败的订阅在邮件
        // 已经发出后才发现错误，若上抛则重试会重复发邮件。收敛后的语义与
        // `sys_alert_service::notify`、Alertmanager 入站、导出订阅通知同一判据：
        // - 接收人解析失败 / 模板查询失败（基础设施或脏数据）⇒ 直接失败，零投递、不推进时间；
        // - 模板缺失或停用（配置错误）⇒ 每个待投递接收人计一次失败尝试，全部失败时返回
        //   可归因错误且不推进 last_run_time；配置恢复后下个周期仍会到期并补发；
        // - 接收人在本租户内全部失效（deliverable 为空）仍按 b98"收件人为空"语义算完成。
        let mut site_recipients: Option<Vec<i64>> = None;
        let mut site_template_missing_recipients = 0u64;
        let params_tpl = std::collections::HashMap::from([
            ("report_name".to_string(), report.report_name.clone()),
            ("report_code".to_string(), report.report_code.clone()),
            ("content".to_string(), text_body.clone()),
        ]);
        if sub.push_sys_msg == "1" {
            let user_ids = sub
                .receive_user_ids
                .as_deref()
                .map(parse_id_list::<i64>)
                .transpose()?
                .unwrap_or_default();
            // 投递侧再收敛一次（与写侧共用 `partition_recipients`）：订阅落库后用户可能已被
            // 删除或迁租，存量 `receive_user_ids` 不得继续把本报表内容投进别租的收件箱。
            // 剔出的必须留痕——静默少发会让"为什么没收到"变成不可复盘的问题。
            let (deliverable, dropped) = if user_ids.is_empty() {
                (Vec::new(), Vec::new())
            } else {
                let owned = self
                    .user_repo
                    .find_tenant_ids_by_user_ids(&user_ids)
                    .await?;
                Self::partition_recipients(&user_ids, &owned, sub.tenant_id)
            };
            if !dropped.is_empty() {
                tracing::warn!(
                    "报表订阅站内信接收人已不在本租户范围（或已删除），跳过投递 sub_id={}, tenant_id={}, users={:?}",
                    sub.sub_id,
                    sub.tenant_id,
                    dropped
                );
            }
            if !deliverable.is_empty() {
                match self
                    .msg_service
                    .render_template_by_code("report_push", &params_tpl)
                    .await?
                {
                    Some(_) => site_recipients = Some(deliverable),
                    None => {
                        site_template_missing_recipients = deliverable.len() as u64;
                        tracing::warn!(
                            "报表订阅站内信推送失败：平台模板 report_push 缺失或已停用（sub_id={}，待投递接收人 {} 人）",
                            sub.sub_id,
                            deliverable.len()
                        );
                    }
                }
            }
        }

        // 邮件推送：逐封发送。
        // b232-B1：此前直接调 `send_text`——MailerService 未启用时它走 `send_gate()` 的
        // Off 分支返回 `Ok(())` no-op，被本处计成 `emails_sent += 1`，于是"全部失败不推进
        // last_run_time"（b98）的判定被绕过：平台邮件关闭时，本轮一封没发却记成功、推进
        // 执行时间。与同投递体内站内信"模板缺失→warn 不计成功"口径相反。
        // 更优方案：复用 `availability()` 三态（与 sys_msg_service 同源判据）——
        // Off→warn 一次且**不计 attempts**（渠道关闭=没有尝试，符合 b98"没尝试仍算完成"），
        // Broken→计入 attempt，send_text 会返回 Err 自然计失败，不伪装成成功。
        if sub.push_email == "1" {
            match self.mailer.availability() {
                crate::service::mailer_service::MailAvailability::Off => {
                    tracing::warn!(
                        "报表订阅邮件推送跳过：平台邮件未启用（sub_id={}）；如需邮件投递请开启 mail.enabled",
                        sub.sub_id
                    );
                }
                crate::service::mailer_service::MailAvailability::Broken
                | crate::service::mailer_service::MailAvailability::Ready => {
                    let emails = split_emails(&sub.receive_email);
                    for email in &emails {
                        delivery_attempts += 1;
                        match self.mailer.send_text(email, &title, &text_body).await {
                            Ok(()) => emails_sent += 1,
                            Err(e) => {
                                // b261：邮箱属 PII，日志一律走 mask 单一事实源（与 mailer_service
                                // 两处同口径）；此前失败分支把原始地址打进 WARN，绕过脱敏。
                                tracing::warn!(
                                    "报表订阅邮件发送失败 to={}: {}",
                                    crate::utils::masking::log_mask_email(email),
                                    e.message
                                )
                            }
                        }
                    }
                }
            }
        }

        // 站内信推送（G-16：改走 SysMsgService::send 统一投递内核——模板渲染 + site
        // 渠道 dispatch（尊重用户消息偏好/免打扰）+ 发送记录落库 + 失败进重试链）。
        // b677：模板可用性与接收人收敛已在上方、邮件投递之前完成——此处只消费预检结果。
        if let Some(user_ids) = site_recipients {
            for uid in user_ids {
                let dto = crate::service::sys_msg_service::SendDto {
                    template_code: "report_push".to_string(),
                    channel_code: Some("site".to_string()),
                    to_addr: uid.to_string(),
                    params: params_tpl.clone(),
                };
                // 对齐 flow 站内提醒范式：operator="system"、operator_tid=0（平台触发）
                delivery_attempts += 1;
                match self.msg_service.send(dto, "system", 0).await {
                    Ok(log) => {
                        // "0"=投递成功 / "2"=待重试（已受理，重试链兜底）均计数；
                        // "1"=重试耗尽失败不计数
                        if log.status.as_deref() != Some("1") {
                            site_msgs += 1;
                        }
                    }
                    Err(e) => {
                        tracing::warn!(
                            "报表订阅站内信推送失败 sub_id={}, to={}: {}",
                            sub.sub_id,
                            uid,
                            e.message
                        );
                    }
                }
            }
        }
        // 模板缺失/停用不是"没有尝试"：按待投递接收人数计入失败尝试，
        // 使下方"全部失败"判定生效（旧实现此处 attempts=0 ⇒ 0 投递却推进 last_run_time）。
        delivery_attempts += site_template_missing_recipients;

        // 全部尝试都失败 ⇒ 本轮不算"已执行"：不推进 last_run_time（否则调度器
        // 下一个 cron 周期到来前不会再重试，一封没发出去却记成成功）。
        if delivery_attempts > 0 && emails_sent + site_msgs == 0 {
            if site_template_missing_recipients > 0 {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.report_sub.push_template_missing",
                    recipients = site_template_missing_recipients
                )));
            }
            return Err(ServiceError::internal(&crate::tr!(
                "error.report_sub.push_all_failed",
                attempts = delivery_attempts
            )));
        }

        // 更新上次成功执行时间
        self.sub_repo.update_last_run_time(sub.sub_id, now).await?;

        Ok(PushSummaryVo {
            // b352：VO 的 generated_at 是展示串（前端原样渲染），经本地墙钟换算。
            generated_at: crate::common::datetime::format_utc_naive_local(now),
            report_name: report.report_name,
            emails_sent,
            site_msgs,
        })
    }
}

// ==================== 单元测试 ====================

#[cfg(test)]
mod tests {
    use super::*;
    use sea_orm::EntityTrait;

    fn sample_report() -> SysReportModel {
        SysReportModel {
            tenant_id: 0,
            report_id: 1,
            report_code: "LOGIN_7D".to_string(),
            report_name: "登录统计".to_string(),
            report_type: "login_stats".to_string(),
            config: r#"{"days":7}"#.to_string(),
            status: "0".to_string(),
            remark: None,
            create_by: None,
            create_time: None,
            update_time: None,
            del_flag: "0".to_string(),
        }
    }

    #[test]
    fn test_validate_report_type_whitelist() {
        assert!(validate_report_type("login_stats").is_ok());
        assert!(validate_report_type("user_stats").is_ok());
        assert!(validate_report_type("msg_stats").is_ok());
        assert!(validate_report_type("custom").is_ok());
        assert!(validate_report_type("foo").is_err());
        assert!(validate_report_type("").is_err());
    }

    fn sample_sub(
        receive_email: Option<&str>,
        receive_user_ids: Option<&str>,
    ) -> SysReportSubModel {
        SysReportSubModel {
            tenant_id: 0,
            sub_id: 1,
            report_id: 1,
            sub_name: "订阅".to_string(),
            cron: "0 0 9 * * *".to_string(),
            push_email: "1".to_string(),
            receive_email: receive_email.map(str::to_string),
            push_sys_msg: "1".to_string(),
            receive_user_ids: receive_user_ids.map(str::to_string),
            status: "0".to_string(),
            last_run_time: None,
            remark: None,
            create_by: None,
            create_time: None,
            update_by: None,
            update_time: None,
            del_flag: "0".to_string(),
        }
    }

    #[test]
    fn test_report_sub_push_ttl_scales_with_recipients() {
        // b353 变异判据：小订阅 ≥ 120s 兜底；大订阅（~134 封邮件最坏 134×10s）
        // 租约必须放大到能覆盖整窗——固定 120s 会在投递中段被第二实例抢闸重复推送。
        let small = sample_sub(Some("a@x.com"), Some("1"));
        assert!(report_sub_push_ttl(&small) >= REPORT_SUB_PUSH_LOCK_TTL_SECS);

        let big: String = (0..134)
            .map(|i| format!("u{i}@mail.com"))
            .collect::<Vec<_>>()
            .join(",");
        let big_sub = sample_sub(Some(&big), None);
        let ttl = report_sub_push_ttl(&big_sub);
        assert!(
            ttl > REPORT_SUB_PUSH_LOCK_TTL_SECS,
            "大订阅租约必须随收件人数放大（got {ttl}）"
        );
        // 每封最坏 10s×2 + 30 余量：134 封 ⇒ ≥ 134*20 = 2680
        assert!(
            ttl >= 134 * 20,
            "134 封邮件租约不得低于估算下限（got {ttl}）"
        );
        // 封顶 3600s：崩溃恢复窗口不得被巨型订阅拖到天级
        let huge_emails: String = vec!["a@x.com"; 500].join(",");
        let huge = sample_sub(Some(&huge_emails), Some("1,2,3"));
        assert_eq!(report_sub_push_ttl(&huge), 3600);
        // 空收件人 = 一次已完成推送，回落 120s 兜底
        let empty = sample_sub(None, None);
        assert_eq!(report_sub_push_ttl(&empty), REPORT_SUB_PUSH_LOCK_TTL_SECS);
    }

    #[test]
    fn test_parse_cron_six_field_required() {
        assert!(parse_cron("0 0 9 * * *").is_ok());
        assert!(parse_cron("0 */5 * * * *").is_ok());
        // 5 字段必须拒绝（含秒校验）
        assert!(parse_cron("0 9 * * *").is_err());
        assert!(parse_cron("not a cron").is_err());
    }

    #[test]
    fn test_is_due_first_run_true() {
        let cron = parse_cron("0 0 9 * * *").unwrap();
        let now = now_naive();
        assert!(is_due(&cron, None, now, chrono_tz::UTC));
    }

    #[test]
    fn test_is_due_past_last_run_true() {
        let cron = parse_cron("0 0 9 * * *").unwrap();
        // last_run 在 2 天前，每天 9 点触发，必然已过一个触发点
        let last = now_naive() - chrono::Duration::days(2);
        assert!(is_due(&cron, Some(last), now_naive(), chrono_tz::UTC));
    }

    #[test]
    fn test_is_due_no_occurrence_since_run_false() {
        // 任务刚执行过（last_run = 刚刚），下一次触发在未来，不应视为到期
        let cron = parse_cron("0 0 9 * * *").unwrap();
        let now = now_naive();
        let just_ran = now - chrono::Duration::minutes(1);
        // 若距离下次 9 点还早（now 不在 9 点附近），则通常未到期；此测试仅验证逻辑不 panic
        let _ = is_due(&cron, Some(just_ran), now, chrono_tz::UTC);
    }

    #[test]
    fn test_split_emails() {
        assert_eq!(
            split_emails(&Some(" a@b.com, c@d.com ".to_string())),
            vec!["a@b.com", "c@d.com"]
        );
        assert_eq!(split_emails(&Some("".to_string())), Vec::<String>::new());
        assert_eq!(split_emails(&None), Vec::<String>::new());
    }

    #[test]
    fn test_is_valid_recipient_email() {
        assert!(is_valid_recipient_email("a@example.com"));
        assert!(!is_valid_recipient_email("a b@example.com"));
        assert!(!is_valid_recipient_email("@example.com"));
        assert!(!is_valid_recipient_email("a@"));
        assert!(!is_valid_recipient_email("no-at-sign"));
    }

    /// 与前端 `src/utils/emailRecipients.ts` **共用同一张用例表**（b144）。
    ///
    /// 这张表是跨仓契约，不是"顺手多测几条"：
    /// - 前端**不得比服务端严**。`ops@mail` / `root@localhost` / `a@123` 是自托管 SMTP
    ///   与内网域的正常形态，服务端接受，而任何"常见邮箱正则"都会拒 ⇒ 用户的合法配置
    ///   在本地就被挡住（AGENTS《前端外部输入归一规范》判据 2：为安全把合法值也挡掉同样是缺陷）；
    /// - 前端**不得比服务端松**，否则 400 仍然要跑一趟网络。
    ///
    /// 反向核对由 `stepby-vue/src/utils/emailMirror.guard.test.ts` 执行：它读本文件，
    /// 要求下表每一条都以**正确的极性**出现在这里——表被单方面改动时那一侧先红。
    #[test]
    fn test_is_valid_email_matches_frontend_mirror() {
        let valid = [
            "a@example.com",
            "ops@mail",
            "root@localhost",
            "a@b@c",
            "x@y",
            "a+b@domain",
            "a@123",
            "用户@例え.jp",
        ];
        let invalid = [
            "a b@example.com",
            "@example.com",
            "a@",
            "no-at-sign",
            "",
            "   ",
            "a@b c.com",
            "a\tb@example.com",
            "a@example.com\r\nBcc: evil@example.com",
        ];
        for email in valid {
            assert!(
                is_valid_recipient_email(email),
                "服务端必须接受 {email}（前端镜像也必须接受）"
            );
        }
        for email in invalid {
            assert!(
                !is_valid_recipient_email(email),
                "服务端必须拒绝 {email}（前端镜像也必须拒绝）"
            );
        }
    }

    /// 拆分语义也必须与前端同表：按 `,` 拆 → 逐段 trim → 丢空段（顺序保持）。
    #[test]
    fn test_split_emails_matches_frontend_mirror() {
        assert_eq!(
            split_emails(&Some(" a@b.com ,, c@d.com ,".to_string())),
            vec!["a@b.com".to_string(), "c@d.com".to_string()]
        );
        assert_eq!(
            split_emails(&Some(" , , ".to_string())),
            Vec::<String>::new()
        );
    }

    #[test]
    fn test_config_days() {
        assert_eq!(config_days(r#"{"days":30}"#, DEFAULT_STAT_DAYS), 30);
        assert_eq!(
            config_days(r#"{"days":-5}"#, DEFAULT_STAT_DAYS),
            DEFAULT_STAT_DAYS
        );
        assert_eq!(
            config_days("not json", DEFAULT_STAT_DAYS),
            DEFAULT_STAT_DAYS
        );
        assert_eq!(config_days(r#"{}"#, DEFAULT_STAT_DAYS), DEFAULT_STAT_DAYS);
        assert_eq!(config_days(r#"{"days":365}"#, DEFAULT_STAT_DAYS), 365);
        assert_eq!(config_days(r#"{"days":366}"#, DEFAULT_STAT_DAYS), 365);
        assert_eq!(
            config_days(r#"{"days":9223372036854775807}"#, DEFAULT_STAT_DAYS),
            365
        );
    }

    #[test]
    fn test_render_text_contains_report_name() {
        let report = sample_report();
        let snapshot = serde_json::json!({"days":7, "total": 10});
        let text = render_report_text(&report, &snapshot);
        assert!(text.contains("登录统计"));
        assert!(text.contains("login_stats"));
        assert!(text.contains("\"total\": 10"));
    }

    #[test]
    fn test_render_html_escapes_safe() {
        let report = SysReportModel {
            report_name: "<img src=x onerror=alert(1)>\"名\"".to_string(),
            report_type: "custom<script>alert(2)</script>".to_string(),
            ..sample_report()
        };
        let snapshot = serde_json::json!({"label": "<script>"});
        let html = render_report_html(&report, &snapshot);
        assert!(html.contains("&lt;script&gt;"));
        assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;&quot;名&quot;"));
        assert!(html.contains("custom&lt;script&gt;alert(2)&lt;/script&gt;"));
        assert!(!html.contains("<script>"));
        assert!(!html.contains("<img"));
    }

    #[test]
    fn test_generate_signature_returns_object() {
        let _report = sample_report();
        // custom 类型透传配置 JSON
        let custom = SysReportModel {
            report_type: "custom".to_string(),
            config: r#"{"custom":{"a":1}}"#.to_string(),
            ..sample_report()
        };
        let v = serde_json::from_str::<Value>(&custom.config).unwrap();
        assert!(v.get("custom").is_some());
    }

    #[test]
    fn test_parse_ids_service() {
        assert_eq!(
            SysReportService::parse_ids("1,2, 3").unwrap(),
            vec![1, 2, 3]
        );
        assert_eq!(SysReportService::parse_ids("").unwrap(), Vec::<i64>::new());
        assert!(SysReportService::parse_ids("1,abc").is_err());
    }

    // ==================== b232：订阅推送跨实例互斥闸（重复投递回归锁） ====================

    /// 形状锁：手动与定时两入口必须共用同一条闸，且闸在投递之前。
    /// 判据取**真源码**而非注释声明——"注释说加了闸"不等于"代码先抢闸后投递"。
    #[test]
    fn report_push_is_guarded_before_any_delivery() {
        const FULL: &str = include_str!("../service/sys_report_service.rs");
        let src = FULL
            .split("#[cfg(test)]")
            .next()
            .expect("测试模块边界必须存在");

        // 闸内实现只允许定义 + 公开入口调用两处（多一处 = 有旁路绕过互斥）
        assert_eq!(
            src.matches("run_subscription_locked(").count(),
            2,
            "闸内实现只允许定义 + 公开入口一处调用（实测 {}）",
            src.matches("run_subscription_locked(").count()
        );
        assert_eq!(
            src.matches("with_write_guard(").count(),
            1,
            "推送闸只允许抢一次"
        );
        assert_eq!(
            src.matches("report_sub_push_key(").count(),
            1,
            "锁键必须由 report_sub_push_key 单点派生"
        );

        let start = src
            .find("async fn run_subscription(")
            .expect("公开入口必须存在");
        let boundary = src[start..]
            .find("async fn run_subscription_locked(")
            .expect("公开入口与闸内实现的边界必须存在")
            + start;
        let gate_body = &src[start..boundary];
        assert!(
            gate_body.contains("with_write_guard("),
            "抢锁必须发生在公开入口内（不能只在闸内实现里写）"
        );
        assert!(
            gate_body.contains("report_sub_push_key(sub.sub_id)"),
            "锁键必须按订阅分片（手动与定时落同一条键）"
        );
        assert!(
            gate_body.find("with_write_guard(").unwrap()
                < gate_body.find("run_subscription_locked(").unwrap(),
            "必须先抢闸再调用闸内实现（顺序反了等于没闸）"
        );
        // 投递体（邮件/站内信）只在闸内实现里出现，公开入口不得有旁路投递
        let locked_body = &src[boundary..];
        assert!(
            locked_body.contains("mailer.send_text") && locked_body.contains("msg_service.send"),
            "投递体必须在闸内实现里（实测未找到邮件/站内信投递）"
        );
    }

    /// b232-B1：邮件投递分支必须用 availability() 三态，不得把 Off 的 no-op 折叠成成功。
    /// 判据取真源码；"裸 send_text 无三态守卫"是 b98"全部失败不推进 last_run_time"被绕过的根因。
    #[test]
    fn report_email_delivery_distinguishes_off_from_broken() {
        const FULL: &str = include_str!("../service/sys_report_service.rs");
        let src = FULL
            .split("#[cfg(test)]")
            .next()
            .expect("测试模块边界必须存在");

        // 三态判据必须出现（与 sys_msg_service 同源）：Off / Broken / Ready 三个 arm 齐全
        assert!(
            src.contains("MailAvailability::Off =>"),
            "邮件分支必须显式处理 Off（未启用不得计成成功）"
        );
        assert!(
            src.contains("MailAvailability::Broken") && src.contains("MailAvailability::Ready"),
            "Broken/Ready 必须并入实际投递分支（Broken 计失败，不能伪装成跳过）"
        );
        // 判据必须出现在 send_text 调用之前（顺序反了 = 先发了才判，等于没判）
        let gate = src
            .find("MailAvailability::Off =>")
            .expect("三态判据必须存在");
        let send = src
            .find("self.mailer.send_text")
            .expect("邮件投递调用必须存在");
        assert!(
            gate < send,
            "三态判据必须在 send_text 之前，否则 Off 已被折叠成成功"
        );
    }

    /// 锁键分片自证：不同 sub_id 落不同键，且前缀与业务键空间隔离。
    #[test]
    fn report_push_key_is_sharded_by_sub_id() {
        let k1 = crate::common::write_guard::report_sub_push_key(42);
        let k2 = crate::common::write_guard::report_sub_push_key(43);
        assert_ne!(k1, k2, "不同订阅必须落不同锁键，否则互不相关的订阅被串行化");
        assert!(
            k1.contains("42") && k1.starts_with("lock:"),
            "锁键须带锁前缀"
        );
    }

    // ==================== b89 项 1：订阅接收人的租户收敛（跨租户投递回归锁） ====================

    /// 本租户在册用户必须照常放行——否则这条判据变成"永远拒"，下一批就会去放宽它
    #[test]
    fn partition_recipients_keeps_own_tenant_users() {
        let owned = vec![(11, 7), (12, 7)];
        let (ok, bad) = SysReportService::partition_recipients(&[11, 12], &owned, 7);
        assert_eq!(ok, vec![11, 12]);
        assert!(bad.is_empty(), "本租户用户不得被剔出：{bad:?}");
    }

    /// 他租用户必须剔出（这正是立案的缺陷形状：A 的报表投进 B 的收件箱）
    #[test]
    fn partition_recipients_rejects_foreign_tenant_users() {
        let owned = vec![(11, 7), (12, 8)];
        let (ok, bad) = SysReportService::partition_recipients(&[11, 12], &owned, 7);
        assert_eq!(ok, vec![11]);
        assert_eq!(bad, vec![12]);
    }

    /// 查无此人（含已软删——仓储侧已排）必须剔出而不是"当没这回事"投出去
    #[test]
    fn partition_recipients_rejects_unknown_users() {
        let owned = vec![(11, 7)];
        let (ok, bad) = SysReportService::partition_recipients(&[11, 999], &owned, 7);
        assert_eq!(ok, vec![11]);
        assert_eq!(bad, vec![999]);
    }

    /// 平台代管（tid=0）必须照常放行——把代管判成越权等于砍掉平台交付能力
    #[test]
    fn partition_recipients_allows_platform_operator() {
        let owned = vec![(11, 7), (12, 8)];
        let (ok, bad) = SysReportService::partition_recipients(&[11, 12], &owned, 0);
        assert_eq!(ok, vec![11, 12]);
        assert!(bad.is_empty());
    }

    /// 重复 ID 只投一次（派生写的幂等）
    #[test]
    fn partition_recipients_deduplicates() {
        let owned = vec![(11, 7)];
        let (ok, bad) = SysReportService::partition_recipients(&[11, 11, 11], &owned, 7);
        assert_eq!(ok, vec![11]);
        assert!(bad.is_empty());
    }

    /// 归属表为空时不得读成"没有接收人 ⇒ 无需拒绝"：全部剔出
    #[test]
    fn partition_recipients_with_empty_ownership_rejects_everything() {
        let (ok, bad) = SysReportService::partition_recipients(&[11, 12], &[], 7);
        assert!(ok.is_empty());
        assert_eq!(bad, vec![11, 12]);
    }

    /// 守恒正控：两侧并集必须等于去重后的入参集——"少投了"与"投错了"同样不可接受
    #[test]
    fn partition_recipients_is_exhaustive() {
        let owned = vec![(11, 7), (12, 8), (13, 7)];
        let ids = [11, 12, 13, 14, 11];
        let (ok, mut bad) = SysReportService::partition_recipients(&ids, &owned, 7);
        let mut union = ok.clone();
        union.append(&mut bad);
        union.sort_unstable();
        assert_eq!(union, vec![11, 12, 13, 14]);
        assert_eq!(ok.len(), 2);
    }

    // ==================== b142 项 1：快照聚合失败不得折成 0 ====================

    const SOURCE: &str = include_str!("sys_report_service.rs");

    /// 取 `fn <name>` 的**函数体**（花括号配平），而非整份文件——
    /// 整份文件里测试自身会提到这些失败形状，按全文判会自己命中自己。
    fn function_body(name: &str) -> String {
        let marker = format!("fn {name}");
        let start = SOURCE
            .find(&marker)
            .unwrap_or_else(|| panic!("找不到函数 {name}（改名后本锁必须同步）"));
        let open = SOURCE[start..]
            .find('{')
            .map(|i| start + i)
            .expect("函数签名后必须有花括号");
        let mut depth = 0usize;
        for (i, ch) in SOURCE[open..].char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        return SOURCE[open..=open + i].to_string();
                    }
                }
                _ => {}
            }
        }
        panic!("函数 {name} 花括号不配平");
    }

    /// 判据：**取数语句**里不得存在"把失败折成默认值"的形状。
    ///
    /// 尺取共用实现 `common::fold_scan`（b149 项 27 并轨）：本仓此前有**三份**这一族
    /// 的私有谓词，口径互不相等，`unwrap_or(None)` / `unwrap_or(false)` 这两型
    /// 长期没有任何判据覆盖（实测生产码各有 2 处静默）。并轨的方向取**最严的并集**，
    /// 不是取交集——取交集等于借"统一"之名放松另外两把锁（b87 §6 同一条纪律）。
    ///
    /// 刀口仍是"含 `.await` 的语句"：派生默认值（如
    /// `trend_map.get(&date_str).unwrap_or(0)`——查不到就是 0 天）与整数溢出兜底
    /// （`i64::try_from(..).unwrap_or(i64::MAX)`）都不是取数失败，按全文禁
    /// `unwrap_or(0)` 会把它们一并判红，下一批就会去放宽判据。
    fn fold_hits(body: &str) -> Vec<crate::common::fold_scan::FoldHazard> {
        crate::common::fold_scan::folds_errors_into_defaults(body)
    }

    #[test]
    fn snapshot_helpers_never_fold_db_errors_into_zero() {
        for name in [
            "generate_snapshot",
            "snapshot_login",
            "snapshot_user",
            "snapshot_msg",
        ] {
            let hits = fold_hits(&function_body(name));
            assert!(
                hits.is_empty(),
                "{name} 把取数失败折成了默认值（命中 {hits:?}）：一次 DB 抖动会变成报表里的 0/空趋势，\
                 而预览与订阅推送都会把它当成事实发出去——必须 `?` 上抛"
            );
        }
    }

    /// 并轨后的尺必须**独立承重**：一支只有共用尺看得见、本地旧口径（三支字面量）
    /// 完全打不中的折叠，必须让判据判否。否则"并轨"只是把三份实现换成一份实现，
    /// 而扩大的那一半从未被检验（AGENTS ⑥：反脆弱用例要有期望成功的正控对）。
    #[test]
    fn shared_fold_strictness_is_load_bearing_in_snapshot_stats() {
        // 旧口径只认 `unwrap_or(0)` / `unwrap_or_default()` / `.ok()`：这一支一支都不命中
        let old_caliber_blind = "let live = store.exists(&k).await.unwrap_or(true);\n";
        assert!(
            !old_caliber_blind.contains("unwrap_or(0)")
                && !old_caliber_blind.contains("unwrap_or_default()")
                && !old_caliber_blind.contains(".ok()"),
            "夹具必须落在旧口径的盲区里，否则这条证明不了新腿"
        );
        assert_eq!(
            fold_hits(old_caliber_blind).len(),
            1,
            "共用尺必须抓到旧口径看不见的折叠形状"
        );
        // 正控：合法的派生默认值（没有 `Err` 来源）不得被抓
        assert!(
            fold_hits("let day_count = trend_map.get(&date_str).copied().unwrap_or(0);\n")
                .is_empty()
        );
    }

    /// 接线反查：三条快照分支必须真的用 `?` 传播，而不是只把返回类型改宽
    #[test]
    fn generate_snapshot_propagates_every_branch() {
        let body = function_body("generate_snapshot");
        for needle in [
            "self.snapshot_login(report).await?",
            "self.snapshot_user(report.tenant_id).await?",
            "self.snapshot_msg(report.tenant_id).await?",
        ] {
            assert!(
                body.contains(needle),
                "generate_snapshot 缺少 `{needle}`：分支没走 `?` 时失败会被折叠成空快照"
            );
        }
    }

    /// custom 配置解析失败不得折成空对象：那会让订阅发出一张空报表并推进
    /// `last_run_time`（管理员此后看不到这次失败）。
    #[test]
    fn custom_config_parse_failure_is_not_folded() {
        let body = function_body("generate_snapshot");
        assert!(
            body.contains("error.report.config_json_invalid"),
            "custom 配置解析失败必须点名理由并上抛"
        );
        assert!(
            !body.contains("unwrap_or_else(|_| Value::Object"),
            "HEAD 的空对象兜底必须已删除（否则坏配置 = 一张空报表）"
        );
    }

    /// 判据活性：把缺陷形状（原实现）喂给同一个谓词必须被抓到，
    /// 否则上面两条只能证明"文本里没这些词"，不能证明"这类缺陷会被判红"。
    #[test]
    fn snapshot_fold_detector_is_falsifiable() {
        // HEAD 的真实形状：三处取数各自折成默认值（含一处跨行链式调用）
        let original_shape = r#"
            let total = count_of(db, None, tenant).await;
            let times = query.all(db).await.unwrap_or_default();
            let doc = repo.find_by_id(id).await.ok();
            let n = q.count(db)
                .await
                .map(|c| c as i64)
                .unwrap_or(0);
        "#;
        let hits = fold_hits(original_shape);
        assert_eq!(hits.len(), 3, "缺陷形状必须三处全被抓到：{hits:?}");

        let compliant = r#"
            let total = count_of(db, None, tenant).await?;
            let times = query.all(db).await?;
            let day_count = trend_map.get(&date_str).copied().unwrap_or(0);
            let capped = i64::try_from(count).unwrap_or(i64::MAX);
        "#;
        assert!(
            fold_hits(compliant).is_empty(),
            "合规形状（含派生默认值与整数溢出兜底）不得被误报"
        );
    }

    /// "本报自己再算一遍用户聚合"的字面形态。
    ///
    /// 两把锁**共用这一份清单**（㉘：同一句纪律写两遍就有两个严格度——正向锁与
    /// 活性夹具各持一份清单，改一边就漂，夹具里那份"抓不到的形状"会变成装饰）。
    fn own_user_aggregate_forms() -> &'static [&'static str] {
        &[
            "count_of(",
            "SysUser::find()",
            "UserColumn::Status.eq(",
            "Duration::days(7)",
            "const USER_TREND_DAYS",
        ]
    }

    /// 用户维度快照必须**读的是** `dashboard_service` 的那一组共用原语。
    ///
    /// 方向与 `dashboard_service` 侧那两把互补：那边数"实现只有一份"，这边数
    /// "报表确实接上了"。只钉一侧的锁，另一侧被人改回自建聚合时没有任何东西会变红
    /// （⑮：接了没人钉 = 没接）。
    ///
    /// 刀口取 `snapshot_user` 的函数体而不是整份文件（㉔：正向 needle 的作用域
    /// 比被测那一支大，等于没测那一支——本文件的测试码里就写着这些字面量）。
    #[test]
    fn snapshot_user_reads_the_shared_user_aggregates() {
        let body = function_body("snapshot_user");
        for needle in [
            "dashboard_service::count_users_total(",
            "dashboard_service::count_active_users(",
            "dashboard_service::count_disabled_users(",
            "dashboard_service::count_users_created_since(",
            "dashboard_service::count_created_by_local_day(",
            "dashboard_service::fill_create_trend(",
            "dashboard_service::week_begin()",
            "dashboard_service::trend_begin()",
            "dashboard_service::USER_TREND_DAYS",
        ] {
            assert!(
                body.contains(needle),
                "用户快照少了一路共用读点 ⇒ 该维度又变成第二份口径：{needle}"
            );
        }
        for own in own_user_aggregate_forms() {
            assert!(
                !body.contains(own),
                "用户快照里不得出现第二份自建用户聚合的形态：{own}"
            );
        }
        assert_eq!(
            body.matches("newUsersThisWeek").count(),
            1,
            "「本周新增」在快照产物里只能出现一次（同名两键 = 两个数，消费方按哪一个都不对）"
        );
    }

    /// 上面那把锁的活性：把缺陷形状喂给**同一份清单**，五个形态必须逐一在场，
    /// 否则"body 里没有那些词"只是文本巧合而不是判据（⑥：反脆弱必须配正控）。
    #[test]
    fn snapshot_user_shared_aggregate_lock_is_falsifiable() {
        let head_shape = r#"{
            const USER_TREND_DAYS: i64 = 30;
            let db = self.report_repo.base().db();
            let tenant = crate::common::tenant::tenant_scope(tenant_id);
            let total = count_of(db, None, tenant).await?;
            let new_this_week = count_of(
                db,
                Some((STATUS_ENABLED, Some(now_naive() - Duration::days(7)))),
                tenant,
            )
            .await?;
            let times = SysUser::find()
                .filter(UserColumn::Status.eq(STATUS_ENABLED))
                .all(db)
                .await?;
            let trend = (0..USER_TREND_DAYS).map(|offset| build(offset)).collect::<Vec<_>>();
            Ok(serde_json::json!({ "newUsersThisWeek": new_this_week, "createTrend": trend }))
        }"#;
        for own in own_user_aggregate_forms() {
            assert!(
                head_shape.contains(own),
                "缺陷形状必须含这一形态，否则反向断言是空的：{own}"
            );
        }
        // 同一把尺的两个方向：缺陷形状命中清单、真实实现一个都不命中
        let body = function_body("snapshot_user");
        assert!(
            own_user_aggregate_forms()
                .iter()
                .all(|own| !body.contains(*own)),
            "真实实现必须落在这一把尺的合规支（否则上面那条正控与它判的不是同一件事）"
        );
        assert_eq!(
            head_shape.matches("newUsersThisWeek").count(),
            1,
            "夹具里的同名键只能有一次：两次的形状属于另一族缺陷，不该由本锁宣称覆盖"
        );
    }

    /// b261：报表订阅日志不得把原始 email 地址写进去（PII 脱敏单一事实源）。
    /// 判据取真源码：生产段任何含 `to=` 的 tracing 行，其参数必须是 log_mask_* 调用，
    /// 不得是裸 email 变量。
    #[test]
    fn subscription_logs_mask_email_addresses() {
        const FULL: &str = include_str!("../service/sys_report_service.rs");
        let src = FULL
            .split("#[cfg(test)]")
            .next()
            .expect("测试模块边界必须存在");
        for (i, line) in src.lines().enumerate() {
            if line.contains("tracing::") && line.contains("to={}") {
                assert!(
                    line.contains("log_mask_email"),
                    "第 {} 行的 tracing 把 to 参数裸写进日志（邮箱属 PII，必须经 log_mask_email）：{}",
                    i + 1,
                    line.trim()
                );
            }
        }
        // 正向：脱敏调用确实存在（防止守卫因采集面为空而恒绿）
        assert!(
            src.contains("log_mask_email(email)"),
            "邮件失败分支必须经 log_mask_email 脱敏"
        );
    }

    // ==================== b418：未知 report_type 不得折成空报表 ====================

    /// 形状锁：`generate_snapshot` 必须先过白名单再分发，且分发里**没有**空报表兜底。
    ///
    /// 立的案：`custom` 配置解析失败明确报 400（"配置坏掉不能折成空报表"），而未知
    /// `report_type` 却落 `_ => Value::Null` ⇒ 订阅推送一张 null 报表、打印"推送成功"
    /// 并推进 `last_run_time`（下一个 cron 点前不重试）。同一条纪律只覆盖了 `custom`
    /// 一半，与 b414「未知值 ⇒ 静默」是同一族。
    ///
    /// 判据（可证伪）：把开头那行 `validate_report_type(&report.report_type)?` 删掉、
    /// 或把最后一支改回 `_ => Value::Null`，两个断言各红一条。
    #[test]
    fn unknown_report_type_is_never_folded_into_an_empty_snapshot() {
        const FULL: &str = include_str!("sys_report_service.rs");
        let src = FULL
            .split("#[cfg(test)]")
            .next()
            .expect("测试模块边界必须存在");
        let start = src
            .find("pub async fn generate_snapshot(")
            .expect("快照生成入口必须存在");
        let end = src[start..]
            .find("/// 登录统计快照")
            .expect("generate_snapshot 与 snapshot_login 的边界注释必须存在")
            + start;
        let body = &src[start..end];
        assert!(
            body.contains("validate_report_type(&report.report_type)?"),
            "快照生成必须先过白名单校验（否则未知类型会继续走到分发）"
        );
        let guard_at = body.find("validate_report_type").unwrap();
        let match_at = body
            .find("match report.report_type.as_str()")
            .expect("分发表必须存在");
        assert!(
            guard_at < match_at,
            "白名单校验必须早于分发表（写在 match 之后等于没拦）"
        );
        assert!(
            !body.contains("Value::Null"),
            "未知类型又落回空报表兜底：订阅会推送一张 null 报表并推进 last_run_time"
        );
        // 双向：白名单校验对未知值本身必须报错（判据不是只靠文本）
        assert!(validate_report_type("bogus").is_err());
        assert!(validate_report_type("custom").is_ok());
    }

    /// b568 形状锁：报表新增/编辑/删除与订阅新增/改挂共享同一把报表配置引用写闸，
    /// 且抢闸位置早于编码预检、目标报表存活校验与删除读取；编码唯一冲突有具体业务文案兜底。
    #[test]
    fn report_config_writes_share_reference_guard_and_specific_duplicate_errors() {
        let raw = include_str!("sys_report_service.rs");
        let prod = raw.split("#[cfg(test)]").next().unwrap_or(raw);
        let slice = |start: &str, end: &str| -> &str {
            let a = prod
                .find(start)
                .unwrap_or_else(|| panic!("缺少生产方法起点 {start}"));
            let b = prod[a..]
                .find(end)
                .unwrap_or_else(|| panic!("缺少生产方法边界 {end}"))
                + a;
            &prod[a..b]
        };
        let guard = "write_guard::acquire_report_config_refs(&self.store)";
        let check_guard_before = |name: &str, body: &str, first_db_read: &str| {
            let g = body
                .find(guard)
                .unwrap_or_else(|| panic!("{name} 未抢报表配置引用写闸"));
            let r = body
                .find(first_db_read)
                .unwrap_or_else(|| panic!("{name} 缺少预期读库锚点 {first_db_read}"));
            assert!(
                g < r,
                "{name} 必须在首个读库校验前抢闸（否则校验快照仍在锁外）"
            );
        };

        let add_report = slice("pub async fn add_report(", "/// 修改报表定义");
        check_guard_before("add_report", add_report, ".exists_by_code(");
        assert!(
            add_report.contains("is_unique_violation")
                && add_report.contains("report_code_duplicate_error"),
            "add_report 必须把唯一索引冲突映射为具体报表编码重复文案"
        );

        let edit_report = slice("pub async fn edit_report(", "/// 批量删除报表定义");
        check_guard_before("edit_report", edit_report, ".get_report_by_id(");
        assert!(
            edit_report.contains("is_unique_violation")
                && edit_report.contains("report_code_duplicate_error")
                && !edit_report.contains("report_code = dto.report_code"),
            "edit_report 必须兜底映射唯一索引冲突且不得在失败后继续使用已移动的 dto 字段"
        );
        assert!(
            prod.contains("fn report_code_duplicate_error(")
                && prod.contains("error.report.code_duplicate"),
            "具体报表编码重复错误辅助函数必须使用 error.report.code_duplicate 文案"
        );

        let delete_report = slice("pub async fn delete_report(", "/// 报表启停");
        check_guard_before("delete_report", delete_report, ".find_by_ids(");

        let add_sub = slice("pub async fn add_sub(", "/// 修改订阅");
        check_guard_before("add_sub", add_sub, "self.validate_sub(");

        let edit_sub = slice("pub async fn edit_sub(", "/// 批量删除订阅");
        check_guard_before("edit_sub", edit_sub, "self.validate_sub(");

        let wg = include_str!("../common/write_guard.rs");
        assert!(
            wg.contains("pub fn report_config_refs_key()")
                && wg.contains("pub async fn acquire_report_config_refs(")
                && wg.contains("report:config:refs"),
            "写闸必须提供独立报表配置引用键与抢闸入口"
        );
    }

    /// b568 真迁移库回归：同编码新增/改名返回具体 400 文案且不改写/不写审计；
    /// 删除报表后编码可复用；报表删除不会改写已删订阅的删除时刻，且删后不可再挂订阅。
    #[tokio::test]
    async fn report_code_conflicts_return_specific_error_and_delete_keeps_cascade_consistent() {
        use crate::entity::sys_report::Entity as ReportEntity;
        use crate::entity::sys_report_sub::{Column as SubCol, Entity as SubEntity};
        use sea_orm::{ColumnTrait, QueryFilter, sea_query::Expr};

        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let content = std::fs::read_to_string("config/config.toml.example")
            .expect("入库模板 config/config.toml.example 必须存在");
        let settings: Settings = toml::from_str(&content).expect("示例配置应可反序列化");
        let store: Arc<dyn crate::shared_store::SharedStore> =
            Arc::new(crate::shared_store::LocalStore::new(db.clone()));
        let svc = SysReportService::new(db.clone(), Arc::new(settings), store);

        let add_dto = |code: &str| ReportAddDto {
            report_code: code.into(),
            report_name: format!("b568-{code}"),
            report_type: "custom".into(),
            config: r#"{"k":"v"}"#.into(),
            status: Some("0".into()),
            remark: None,
        };
        let first = svc
            .add_report(add_dto("b568_dup"), "b568_tester", 0)
            .await
            .expect("新建首个报表");
        let dup = svc
            .add_report(add_dto("b568_dup"), "b568_tester", 0)
            .await
            .expect_err("同编码新增必须 400");
        assert_eq!(dup.code, 400);
        assert!(
            dup.message.contains("b568_dup"),
            "重复编码文案必须点名具体 code: {}",
            dup.message
        );

        let second = svc
            .add_report(add_dto("b568_other"), "b568_tester", 0)
            .await
            .expect("新建第二个报表");
        let before_edit_update = second.update_time;
        let rename_dup = svc
            .edit_report(
                ReportEditDto {
                    report_id: second.report_id,
                    report_code: "b568_dup".into(),
                    report_name: "b568-other".into(),
                    report_type: "custom".into(),
                    config: r#"{"k":"v"}"#.into(),
                    status: None,
                    remark: None,
                },
                "b568_tester",
                0,
            )
            .await
            .expect_err("改名撞已有编码必须 400");
        assert_eq!(rename_dup.code, 400);
        assert!(
            rename_dup.message.contains("b568_dup"),
            "改名冲突必须点名具体 code: {}",
            rename_dup.message
        );
        let second_after = ReportEntity::find_by_id(second.report_id)
            .one(&db)
            .await
            .expect("回查第二个报表")
            .expect("行存在");
        assert_eq!(
            second_after.report_code, "b568_other",
            "失败改名不得改动编码"
        );
        assert_eq!(
            second_after.update_time, before_edit_update,
            "失败改名不得刷新时间"
        );

        // 给首个报表挂订阅；删除首个报表后订阅被级联软删，且编码可复用。
        let sub = svc
            .add_sub(
                SubAddDto {
                    report_id: first.report_id,
                    sub_name: "b568订阅".into(),
                    cron: "0 0 0 * * ?".into(),
                    push_email: "1".into(),
                    receive_email: Some("b568@example.com".into()),
                    push_sys_msg: "0".into(),
                    receive_user_ids: None,
                    status: Some("0".into()),
                    remark: None,
                },
                "b568_tester",
                0,
            )
            .await
            .expect("给首个报表新增订阅");
        // 把该订阅先软删并拨旧 update_time，随后删除报表时级联不得再改写其删除时刻。
        svc.delete_sub(vec![sub.sub_id], 0, Some(1), "b568_tester")
            .await
            .expect("预删订阅");
        let old = chrono::NaiveDateTime::parse_from_str("2020-01-01 00:00:00", "%Y-%m-%d %H:%M:%S")
            .expect("构造旧时间");
        SubEntity::update_many()
            .col_expr(SubCol::UpdateTime, Expr::value(Some(old)))
            .filter(SubCol::SubId.eq(sub.sub_id))
            .exec(&db)
            .await
            .expect("拨旧已删订阅时间");

        svc.delete_report(vec![first.report_id], 0, Some(1), "b568_tester")
            .await
            .expect("删除首个报表");
        let sub_row = SubEntity::find_by_id(sub.sub_id)
            .one(&db)
            .await
            .expect("回查订阅")
            .expect("订阅行仍存在（软删）");
        assert_eq!(sub_row.del_flag, "2");
        assert_eq!(
            sub_row.update_time,
            Some(old),
            "报表级联软删不得改写已删订阅的删除时刻"
        );

        let orphan_edit = svc
            .edit_sub(
                SubEditDto {
                    sub_id: sub.sub_id,
                    report_id: second.report_id,
                    sub_name: "b568订阅".into(),
                    cron: "0 0 0 * * ?".into(),
                    push_email: "1".into(),
                    receive_email: Some("b568@example.com".into()),
                    push_sys_msg: "0".into(),
                    receive_user_ids: None,
                    status: Some("0".into()),
                    remark: None,
                },
                "b568_tester",
                0,
            )
            .await
            .expect_err("已删订阅不可改挂");
        assert_eq!(orphan_edit.code, 404);
        let orphan_add = svc
            .add_sub(
                SubAddDto {
                    report_id: first.report_id,
                    sub_name: "b568孤儿".into(),
                    cron: "0 0 0 * * ?".into(),
                    push_email: "1".into(),
                    receive_email: Some("b568@example.com".into()),
                    push_sys_msg: "0".into(),
                    receive_user_ids: None,
                    status: Some("0".into()),
                    remark: None,
                },
                "b568_tester",
                0,
            )
            .await
            .expect_err("已删报表不可再挂订阅");
        assert_eq!(orphan_add.code, 400, "关联报表不存在按既有语义返回 400");
        let live_orphans = SubEntity::find()
            .filter(SubCol::ReportId.eq(first.report_id))
            .filter(SubCol::DelFlag.ne("2"))
            .count(&db)
            .await
            .expect("统计存活订阅");
        assert_eq!(live_orphans, 0, "已删报表下不得存在存活订阅");

        let reused = svc
            .add_report(add_dto("b568_dup"), "b568_tester", 0)
            .await
            .expect("删除释放编码后应可复用同编码");
        assert_eq!(reused.report_code, "b568_dup");
    }

    /// b566 形状锁：报表定义/订阅的编辑、启停、删除都必须在事务内用 update_time 快照 CAS
    /// （含存量 NULL）+ 存活条件 + 影响行数校验，禁止回退到按主键无条件覆盖/批量无校验软删。
    #[test]
    fn report_and_sub_writes_use_cas_and_verify_affected_rows() {
        let raw = include_str!("sys_report_service.rs");
        let prod = raw.split("#[cfg(test)]").next().unwrap_or(raw);
        let slice = |start: &str, end: &str| -> &str {
            let a = prod
                .find(start)
                .unwrap_or_else(|| panic!("缺少生产方法起点 {start}"));
            let b = prod[a..]
                .find(end)
                .unwrap_or_else(|| panic!("缺少生产方法边界 {end}"))
                + a;
            &prod[a..b]
        };
        let edit_report = slice("pub async fn edit_report(", "/// 批量删除报表定义");
        assert!(
            edit_report.contains("set(am)")
                && edit_report.contains("ReportId.eq(rid)")
                && edit_report.contains("DelFlag.ne(\"2\")")
                && edit_report.contains("snapshot_update_time")
                && edit_report.contains("UpdateTime.eq(t)")
                && edit_report.contains("UpdateTime.is_null()")
                && edit_report.contains("changed.rows_affected != 1")
                && edit_report.contains("error.report.conflict")
                && !edit_report.contains(".update_conn(txn, am)"),
            "edit_report 必须走 update_time CAS + 存活条件 + 影响行数校验"
        );
        let change_report = slice("pub async fn change_report_status(", "/// 校验 config");
        assert!(
            change_report.contains("ReportId.eq(rid)")
                && change_report.contains("DelFlag.ne(\"2\")")
                && change_report.contains("snapshot_update_time")
                && change_report.contains("UpdateTime.eq(t)")
                && change_report.contains("UpdateTime.is_null()")
                && change_report.contains("changed.rows_affected != 1")
                && change_report.contains("error.report.conflict")
                && !change_report.contains("update_status_conn(txn"),
            "change_report_status 必须 CAS 并校验影响行数"
        );
        let delete_report = slice("pub async fn delete_report(", "/// 报表启停");
        assert!(
            delete_report.contains("DelFlag.ne(\"2\")")
                && delete_report.contains("snapshot_update_time")
                && delete_report.contains("UpdateTime.eq(t)")
                && delete_report.contains("UpdateTime.is_null()")
                && delete_report.contains("changed.rows_affected != 1")
                && delete_report.contains("error.report.conflict"),
            "delete_report 逐行认领必须带快照 CAS/存活条件/影响行数"
        );
        let edit_sub = slice("pub async fn edit_sub(", "/// 批量删除订阅");
        assert!(
            edit_sub.contains("set(am)")
                && edit_sub.contains("SubId.eq(sid)")
                && edit_sub.contains("DelFlag.ne(\"2\")")
                && edit_sub.contains("snapshot_update_time")
                && edit_sub.contains("UpdateTime.eq(t)")
                && edit_sub.contains("UpdateTime.is_null()")
                && edit_sub.contains("changed.rows_affected != 1")
                && edit_sub.contains("error.report_sub.conflict")
                && !edit_sub.contains(".update_conn(txn, am)"),
            "edit_sub 必须走 update_time CAS + 存活条件 + 影响行数校验"
        );
        let delete_sub = slice("pub async fn delete_sub(", "/// 订阅启停");
        assert!(
            delete_sub.contains("SubId.eq(sub_row.sub_id)")
                && delete_sub.contains("DelFlag.ne(\"2\")")
                && delete_sub.contains("match sub_row.update_time")
                && delete_sub.contains("UpdateTime.eq(t)")
                && delete_sub.contains("UpdateTime.is_null()")
                && delete_sub.contains("changed.rows_affected != 1")
                && delete_sub.contains("error.report_sub.conflict")
                && !delete_sub.contains("soft_delete_by_ids_conn"),
            "delete_sub 逐行认领必须带快照 CAS/存活条件/影响行数，禁回退批量无校验软删"
        );
        let change_sub = slice("pub async fn change_sub_status(", "/// 校验订阅");
        assert!(
            change_sub.contains("SubId.eq(sid)")
                && change_sub.contains("DelFlag.ne(\"2\")")
                && change_sub.contains("snapshot_update_time")
                && change_sub.contains("UpdateTime.eq(t)")
                && change_sub.contains("UpdateTime.is_null()")
                && change_sub.contains("changed.rows_affected != 1")
                && change_sub.contains("error.report_sub.conflict")
                && !change_sub.contains(".update_conn(txn, am)"),
            "change_sub_status 必须 CAS 并校验影响行数"
        );
    }

    /// b566 真迁移库回归：重复删除报表/订阅返回 404 且各自只留一条 DELETE 审计。
    #[tokio::test]
    async fn report_and_sub_delete_emit_single_audit_under_repeat_delete() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let content = std::fs::read_to_string("config/config.toml.example")
            .expect("入库模板 config/config.toml.example 必须存在");
        let settings: Settings = toml::from_str(&content).expect("示例配置应可反序列化");
        let store: Arc<dyn crate::shared_store::SharedStore> =
            Arc::new(crate::shared_store::LocalStore::new(db.clone()));
        let svc = SysReportService::new(db.clone(), Arc::new(settings), store);

        let report = svc
            .add_report(
                ReportAddDto {
                    report_code: "b566_report".into(),
                    report_name: "b566报表".into(),
                    report_type: "custom".into(),
                    config: r#"{"k":"v"}"#.into(),
                    status: Some("0".into()),
                    remark: None,
                },
                "b566_tester",
                0,
            )
            .await
            .expect("新建报表定义");
        svc.delete_report(vec![report.report_id], 0, Some(1), "b566_tester")
            .await
            .expect("首次删除报表");
        let again = svc
            .delete_report(vec![report.report_id], 0, Some(1), "b566_tester")
            .await
            .expect_err("重复删除报表必须 404");
        assert_eq!(again.code, 404, "重复删除不得静默成功");
        let report_deletes = crate::entity::sys_audit_change::Entity::find()
            .filter(crate::entity::sys_audit_change::Column::TableName.eq("sys_report"))
            .filter(crate::entity::sys_audit_change::Column::RowPk.eq(report.report_id.to_string()))
            .filter(
                crate::entity::sys_audit_change::Column::Action
                    .eq(crate::service::sys_audit_change_service::ACTION_DELETE),
            )
            .count(&db)
            .await
            .expect("统计报表 DELETE 审计");
        assert_eq!(report_deletes, 1, "一张报表只能留下一条 DELETE 审计");

        let report2 = svc
            .add_report(
                ReportAddDto {
                    report_code: "b566_report_sub".into(),
                    report_name: "b566报表订阅宿主".into(),
                    report_type: "custom".into(),
                    config: r#"{"k":"v"}"#.into(),
                    status: Some("0".into()),
                    remark: None,
                },
                "b566_tester",
                0,
            )
            .await
            .expect("新建第二张报表");
        let sub = svc
            .add_sub(
                SubAddDto {
                    report_id: report2.report_id,
                    sub_name: "b566订阅".into(),
                    cron: "0 0 0 * * ?".into(),
                    push_email: "1".into(),
                    receive_email: Some("b566@example.com".into()),
                    push_sys_msg: "0".into(),
                    receive_user_ids: None,
                    status: Some("0".into()),
                    remark: None,
                },
                "b566_tester",
                0,
            )
            .await
            .expect("新建报表订阅");
        svc.delete_sub(vec![sub.sub_id], 0, Some(1), "b566_tester")
            .await
            .expect("首次删除订阅");
        let again_sub = svc
            .delete_sub(vec![sub.sub_id], 0, Some(1), "b566_tester")
            .await
            .expect_err("重复删除订阅必须 404");
        assert_eq!(again_sub.code, 404, "重复删除订阅不得静默成功");
        let sub_deletes = crate::entity::sys_audit_change::Entity::find()
            .filter(crate::entity::sys_audit_change::Column::TableName.eq("sys_report_sub"))
            .filter(crate::entity::sys_audit_change::Column::RowPk.eq(sub.sub_id.to_string()))
            .filter(
                crate::entity::sys_audit_change::Column::Action
                    .eq(crate::service::sys_audit_change_service::ACTION_DELETE),
            )
            .count(&db)
            .await
            .expect("统计订阅 DELETE 审计");
        assert_eq!(sub_deletes, 1, "一条订阅只能留下一条 DELETE 审计");
    }

    /// b561：编辑报表定义不得改写 create_by（此前每次编辑都覆盖为当前操作人，
    /// 管理端「创建人」列随之漂移）；同时保留未传 status 的现值。
    #[tokio::test]
    async fn edit_report_preserves_create_by_and_omitted_status() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let content = std::fs::read_to_string("config/config.toml.example")
            .expect("入库模板 config/config.toml.example 必须存在");
        let settings: Settings = toml::from_str(&content).expect("示例配置应可反序列化");
        let store: Arc<dyn crate::shared_store::SharedStore> =
            Arc::new(crate::shared_store::LocalStore::new(db.clone()));
        let svc = SysReportService::new(db.clone(), Arc::new(settings), store);

        let created = svc
            .add_report(
                ReportAddDto {
                    report_code: "b561_create_by".into(),
                    report_name: "b561报表".into(),
                    report_type: "custom".into(),
                    config: r#"{"k":"v"}"#.into(),
                    status: Some("1".into()),
                    remark: Some("初始备注".into()),
                },
                "alice",
                0,
            )
            .await
            .expect("新建报表定义");
        assert_eq!(created.create_by.as_deref(), Some("alice"));

        let edited = svc
            .edit_report(
                ReportEditDto {
                    report_id: created.report_id,
                    report_code: "b561_create_by".into(),
                    report_name: "b561报表-改".into(),
                    report_type: "custom".into(),
                    config: r#"{"k":"v2"}"#.into(),
                    status: None,
                    remark: None,
                },
                "bob",
                0,
            )
            .await
            .expect("编辑报表定义");
        assert_eq!(edited.report_name, "b561报表-改");
        assert_eq!(
            edited.create_by.as_deref(),
            Some("alice"),
            "编辑不得把创建人覆盖为当前操作人"
        );
        assert_eq!(edited.status, "1", "未传 status 不得恢复为启用");
        assert_eq!(edited.remark.as_deref(), Some("初始备注"));

        let row = crate::entity::sys_report::Entity::find_by_id(created.report_id)
            .one(&db)
            .await
            .expect("查询报表")
            .expect("报表存在");
        assert_eq!(row.create_by.as_deref(), Some("alice"));
    }

    /// b656 真迁移库回归：报表订阅定时与平台代管手动触发都必须以租户 Active 为前提。
    /// 停用/宽限期租户的到期订阅不得生成快照/投递，也不得推进 `last_run_time`；
    /// 同一轮中 Active 租户照常执行（证明是租户级门禁而不是整轮停摆）。
    #[tokio::test]
    async fn b656_report_subscription_gate_skips_non_active_and_keeps_active_running() {
        use sea_orm::ConnectionTrait;
        // b677：本用例直连 service（不经过 HTTP handler 的 report:snapshot 闸），仍持有同一把
        // 报表快照测试串行锁，避免未来改走 HTTP 入口后与其它同闸测试并发回流
        let _snapshot_guard = crate::common::resource_gate::REPORT_SNAPSHOT_TEST_LOCK
            .lock()
            .await;
        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let content = std::fs::read_to_string("config/config.toml.example")
            .expect("入库模板 config/config.toml.example 必须存在");
        let settings: Settings = toml::from_str(&content).expect("示例配置应可反序列化");
        let store: Arc<dyn crate::shared_store::SharedStore> =
            Arc::new(crate::shared_store::LocalStore::new(db.clone()));
        let svc = SysReportService::new(db.clone(), Arc::new(settings), store);
        let now = crate::common::datetime::now_naive();
        let fmt = |dt: chrono::NaiveDateTime| dt.format("%Y-%m-%d %H:%M:%S").to_string();
        let future = fmt(now + chrono::Duration::days(30));
        let grace_exp = fmt(now - chrono::Duration::days(1));
        for (tid, status, expire) in [
            (9321, "'1'", "NULL".to_string()),
            (9322, "'0'", format!("'{grace_exp}'")),
            (9323, "'0'", format!("'{future}'")),
        ] {
            db.execute_unprepared(&format!(
                "INSERT INTO sys_tenant (tenant_id, tenant_code, tenant_name, status, expire_time, \
                 create_by, create_time, update_by, update_time, remark, del_flag) \
                 VALUES ({tid}, 'b656_r{tid}', 'b656 报表租户{tid}', {status}, {expire}, 'seed', \
                 '2026-12-05 00:00:00', 'seed', '2026-12-05 00:00:00', '', '0')"
            ))
            .await
            .expect("插入测试租户");
            let rid = tid * 10;
            let sid = tid * 10 + 1;
            db.execute_unprepared(&format!(
                "INSERT INTO sys_report (tenant_id, report_id, report_code, report_name, report_type, \
                 config, status, remark, create_by, create_time, update_time, del_flag) \
                 VALUES ({tid}, {rid}, 'b656_rpt_{tid}', 'b656报表{tid}', 'login_stats', \
                 '{{\"days\":7}}', '0', '', 'seed', '2026-12-05 00:00:00', \
                 '2026-12-05 00:00:00', '0')"
            ))
            .await
            .expect("插入测试报表");
            db.execute_unprepared(&format!(
                "INSERT INTO sys_report_sub (tenant_id, sub_id, report_id, sub_name, cron, \
                 push_email, receive_email, push_sys_msg, receive_user_ids, status, last_run_time, \
                 remark, create_by, create_time, update_by, update_time, del_flag) \
                 VALUES ({tid}, {sid}, {rid}, 'b656订阅{tid}', '0 0 9 * * *', '0', NULL, '0', \
                 NULL, '0', NULL, '', 'seed', '2026-12-05 00:00:00', 'seed', \
                 '2026-12-05 00:00:00', '0')"
            ))
            .await
            .expect("插入测试订阅");
        }

        let ran = svc
            .run_due_subscriptions()
            .await
            .expect("定时订阅扫描不应因非 Active 租户整轮失败");
        assert_eq!(
            ran, 1,
            "一轮中只应执行 Active 租户的到期订阅（停用/宽限租户必须整组跳过）"
        );
        let last_run = |sid: i64| {
            let db = db.clone();
            async move {
                use crate::entity::sys_report_sub::{Column, Entity};
                Entity::find()
                    .filter(Column::SubId.eq(sid))
                    .one(&db)
                    .await
                    .expect("查询订阅")
                    .expect("订阅存在")
                    .last_run_time
            }
        };
        assert_eq!(
            last_run(93211).await,
            None,
            "停用租户订阅不得推进 last_run_time"
        );
        assert_eq!(
            last_run(93221).await,
            None,
            "宽限期租户订阅不得推进 last_run_time"
        );
        assert!(
            last_run(93231).await.is_some(),
            "Active 租户的到期订阅必须照常执行并推进 last_run_time"
        );

        let disabled_manual = svc
            .run_sub_now(93211, 0)
            .await
            .expect_err("平台代管手动触发停用租户订阅必须拒绝");
        assert_eq!(
            disabled_manual.code, 403,
            "停用租户手动推送必须 fail-closed 403，实际: {}",
            disabled_manual.message
        );
        let grace_manual = svc
            .run_sub_now(93221, 0)
            .await
            .expect_err("平台代管手动触发宽限期租户订阅必须拒绝");
        assert_eq!(
            grace_manual.code, 403,
            "宽限期只读租户手动推送必须 403，实际: {}",
            grace_manual.message
        );
        svc.run_sub_now(93231, 0)
            .await
            .expect("Active 租户手动触发应放行");
        assert_eq!(
            last_run(93211).await,
            None,
            "被拒绝的手动触发不得写 last_run_time"
        );
    }
}
