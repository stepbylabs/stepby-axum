// stepby-axum/src/service/sys_alert_service.rs
//! 告警规则引擎 Service 层
//!
//! 职责：
//! - 告警规则 CRUD（metric / comparator 白名单校验）
//! - 指标采集（真实数据源，见 [`SysAlertService::metric_value`] 逐项说明）
//! - 评估引擎 `evaluate_all`：遍历启用规则 → 取指标 → 比较 → 静默期判定 →
//!   抢占触发权 → 消息中心发送 → 记录 last_fired_at
//!   （存量库表结构兜底由 `initialize/mod.rs::ensure_alert_rule_tables` 负责，
//!   单一事实源为迁移 `m20261003_000003_alert_rule`，本层不再重复持有 DDL）
//!
//! 幂等与并发语义（多实例安全）：
//! - 触发权经 `repository::claim_fire` 的条件 UPDATE 抢占
//!   （`last_fired_at IS NULL OR last_fired_at < now - silent_minutes`），
//!   仅抢占成功方发送通知；并发/多实例重复评估不会重复发送。
//! - 指标采集为纯读操作，可任意重入。
//!
//! 通知发送（真实调用链，b150 评审 B1 收口后）：规则配了 `notify_channel_id` +
//! `notify_template_id` 时，整条链路由**同一个** `SysAlertService::resolve_notify_route`
//! 解析出「投递渠道 + 收件人 + 模板编码」，**配置期校验与触发期发送都调它**：
//! - 投递渠道 = 规则上选的那一条（与前端 `alert.form.notifyChannel`「通知渠道」的语义一致；
//!   改造前它只决定收件人形状、真正投递用的是**模板自带**的默认渠道 ⇒ 两者类型不一致时
//!   `dispatch("site")` 把邮箱串 `parse::<i64>()` 失败后 `return Ok(())`，发送日志记
//!   "成功"而没有任何人收到）；
//! - 收件人按渠道类型落地：`site`（站内信）→ 管理员用户 id `"1"`；`email` → 管理员
//!   （user_id=1）的邮箱（为空则报错）；`wecom_robot` / `dingtalk_robot` → 群即收件人
//!   （to_addr 占位空串）；`sms` 明确不支持（告警链路没有手机号来源，见
//!   `error.alert.channel_unsupported`）。
//!
//! 因此"校验通过但发不出"在结构上不可能：渠道软删/停用、模板软删/停用、模板与渠道
//! 不同租户（`send` 按 `tenant_scope(模板租户)` 取渠道）都在 `add` / `edit` 当场 400。
//! 渠道/模板**缺失**（未配置）时跳过发送但照常更新 last_fired_at（告警事实不丢，日志可见）。

use std::sync::Arc;

use garde::Validate;
use sea_orm::{
    ColumnTrait, DatabaseConnection, EntityTrait, PaginatorTrait, QueryFilter, Set,
    TransactionTrait,
};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use crate::common::error::ServiceError;
use crate::common::i18n::pick_owned;
use crate::common::page::{PageDomain, default_page_num, default_page_size};
use crate::common::sort::{self, SortOrder};
use crate::config::Settings;
use crate::entity::sys_alert_rule::{
    ActiveModel as AlertRuleActiveModel, Column as AlertRuleColumn, Entity as SysAlertRule,
    Model as AlertRuleModel,
};
use crate::entity::sys_backup_log;
use crate::entity::sys_job_log;
use crate::entity::sys_logininfor;
use crate::entity::sys_msg_channel::Model as SysMsgChannelModel;
use crate::entity::sys_msg_template::Model as SysMsgTemplateModel;
use crate::entity::sys_user;
use crate::repository::sys_alert_rule::SysAlertRuleRepository;
use crate::repository::sys_msg_channel::SysMsgChannelRepository;
use crate::repository::sys_msg_template::SysMsgTemplateRepository;
use crate::service::sys_msg_service::{SendDto, SysMsgService};
use crate::service::sys_web_hook_service::{ALERT_TRIGGERED_EVENT_KEY, SysWebHookService};
use crate::shared_store::SharedStore;

/// 管理员用户主键（站内信/邮箱收件人约定，与种子数据 admin 一致）
const ADMIN_USER_ID: i64 = 1;

/// `sys_msg_send_log.status`：投递成功。
///
/// 评估结果只在"这一次真发出去了"时返回 `None`（无补充说明）；`'1'`/`'2'`（失败/待重试）
/// 都必须把结局带到调用方界面上——发送日志里的失败如果只写在日志里，运维看到的仍是
/// "已触发通知"。
const MSG_SEND_LOG_DELIVERED: &str = "0";

/// 告警通知以**平台租户**身份发送（告警规则是平台运维面，`platform_only_guard` 守住入口）。
///
/// 抽成常量而不是两处各写 `0`：配置期校验与触发期发送必须落在**同一个**租户谓词上
/// （AGENTS 铁律①"读侧与写侧共用同一租户谓词"），否则校验按平台放行、发送按他租收窄
/// 就是"校验通过但发不出"。
const ALERT_OPERATOR_TID: i64 = 0;

/// 一轮聚合 WARN 里最多点名的失败规则数（b414）。
///
/// 汇总行必须**有界**：坏规则可能有上百条，逐条点名等于把"每人每轮一行 error"
/// 换成"每人每轮一行超长 WARN"，噪音没消失只是换了形状。
const ALERT_EVAL_FAILURE_SAMPLES: usize = 5;

// ==================== 白名单：枚举即唯一事实源（b414） ====================

/// 告警指标。**枚举即白名单**：`ALL` 派生"支持清单"，`as_str` 派生持久化值。
///
/// 立案（b414）：同一份清单此前散在**四处**且互无判据——`VALID_METRICS` 数组（校验）、
/// `metric_value` 的 `match &str` 分支（实现）、`collect_system_metric` 的第二个
/// `match &str`（cpu/mem/disk 子集）、前端 `views/monitor/alert/index.vue` 的
/// `metricOptions`（选项；注释写着"与后端 VALID_METRICS 白名单对齐"——一句没有任何
/// 判据支撑的承诺）。两种真实后果都无声：
/// - 白名单加、实现没加 ⇒ 规则创建成功（200），评估期落 `_ => Err`，**永不触发**；
/// - 实现加、白名单没加 ⇒ 前端根本选不到（能力静默消失）。
///
/// 改成枚举后 `metric_value` 对枚举做**穷尽匹配**：新增变体不处理即编译失败，
/// 前端选项由契约测试对齐 [`AlertMetric::ALL`]（`frontend_options_match_backend_allowlist`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertMetric {
    LoginFailed5m,
    Http5xx5m,
    JobFailed24h,
    OnlineUsers,
    CpuUsage,
    MemUsage,
    DiskUsage,
    /// b648：24h 内失败备份日志数 + 未落日志行的备份前置失败近期事件数
    BackupFailed24h,
    /// b648：5min 内入站 HTTPS 强约束拒绝次数（require_https=true）
    HttpsRejected5m,
    /// b648：5min 内 OTLP 导出错误批次数（非 2xx / 网络错误 / 超时）
    OtlpExportErrors5m,
    /// b648：5min 内 OTLP 导出队列满丢弃条目数
    OtlpExportDropped5m,
    /// b667：5min 内通知渠道投递失败次数（SMTP/SMS/IM/WebHook 统一口径，进程内窗口）
    NotifyFailed5m,
    /// b667：5min 内通知渠道进入死信/重试耗尽终态的次数（自动重试 → 死信 → 告警闭环）
    NotifyDeadLetter5m,
    /// b667：当前全部通知渠道中的最大连续失败次数（某渠道成功只归零该渠道）
    NotifyConsecutiveFailures,
    /// b684：当前 MQ outbox 待投递（pending）行数（积压告警）
    MqPending,
    /// b684：当前 MQ outbox 死信（dead）行数（重试耗尽，需人工重放）
    MqDead,
    /// b684：最老 pending 行的待投递时长（秒，反映投递延迟/停摆）
    MqOldestPendingAgeSeconds,
}

impl AlertMetric {
    /// 全部受支持指标（顺序即前端下拉顺序）
    pub const ALL: [Self; 17] = [
        Self::LoginFailed5m,
        Self::Http5xx5m,
        Self::JobFailed24h,
        Self::OnlineUsers,
        Self::CpuUsage,
        Self::MemUsage,
        Self::DiskUsage,
        Self::BackupFailed24h,
        Self::HttpsRejected5m,
        Self::OtlpExportErrors5m,
        Self::OtlpExportDropped5m,
        Self::NotifyFailed5m,
        Self::NotifyDeadLetter5m,
        Self::NotifyConsecutiveFailures,
        Self::MqPending,
        Self::MqDead,
        Self::MqOldestPendingAgeSeconds,
    ];

    /// 持久化值（`sys_alert_rule.metric`）
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LoginFailed5m => "login_failed_5m",
            Self::Http5xx5m => "http_5xx_5m",
            Self::JobFailed24h => "job_failed_24h",
            Self::OnlineUsers => "online_users",
            Self::CpuUsage => "cpu_usage",
            Self::MemUsage => "mem_usage",
            Self::DiskUsage => "disk_usage",
            Self::BackupFailed24h => "backup_failed_24h",
            Self::HttpsRejected5m => "https_rejected_5m",
            Self::OtlpExportErrors5m => "otlp_export_errors_5m",
            Self::OtlpExportDropped5m => "otlp_export_dropped_5m",
            Self::NotifyFailed5m => "notify_failed_5m",
            Self::NotifyDeadLetter5m => "notify_dead_letter_5m",
            Self::NotifyConsecutiveFailures => "notify_consecutive_failures",
            Self::MqPending => "mq_pending",
            Self::MqDead => "mq_dead",
            Self::MqOldestPendingAgeSeconds => "mq_oldest_pending_age_seconds",
        }
    }

    /// 解析持久化值。未知值一律 `None`（**不得**退化成某个默认指标——那会把
    /// "配置坏了"变成"按另一个指标在监控"）。
    pub fn parse(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.as_str() == raw)
    }

    /// 受支持清单（错误文案与前端契约测试共用，避免再写一遍字面量）
    pub fn names() -> Vec<&'static str> {
        Self::ALL.iter().map(|m| m.as_str()).collect()
    }
}

/// 告警比较器。与 [`AlertMetric`] 同族：枚举穷尽 ⇒ 不存在"未知比较器返回 false"的分支。
///
/// 立案（b414）：`compare()` 此前对白名单外比较器 `_ => false`——**静默永不命中**，
/// 既不触发也不报错；而同一条坏行里的指标走 `_ => Err`，每分钟至少留一行 error。
/// 同一份数据两条路径两个严格度，后者（比较器）才是本模块唯一"配好了却永远不响"的形态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertComparator {
    Gt,
    Lt,
    Ge,
    Le,
}

impl AlertComparator {
    /// 全部受支持比较器（顺序即前端下拉顺序）
    pub const ALL: [Self; 4] = [Self::Gt, Self::Lt, Self::Ge, Self::Le];

    /// 持久化值（`sys_alert_rule.comparator`）
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Gt => "gt",
            Self::Lt => "lt",
            Self::Ge => "ge",
            Self::Le => "le",
        }
    }

    /// 解析持久化值。未知值一律 `None`（调用方必须在评估期显式失败，不得静默 false）。
    pub fn parse(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.as_str() == raw)
    }

    /// 受支持清单（错误文案与前端契约测试共用）
    pub fn names() -> Vec<&'static str> {
        Self::ALL.iter().map(|c| c.as_str()).collect()
    }

    /// 比较器求值（穷尽匹配：新增变体不处理即编译失败）
    pub fn holds(self, value: f64, threshold: f64) -> bool {
        match self {
            Self::Gt => value > threshold,
            Self::Lt => value < threshold,
            Self::Ge => value >= threshold,
            Self::Le => value <= threshold,
        }
    }
}

/// 允许排序的列白名单（数据库列名 snake_case；前端 prop 经 camel_to_snake 归一后匹配）。
///
/// 覆盖规则业务展示列；`notify_channel_id` / `notify_template_id` 等内部列不开放动态排序。
const SORTABLE_COLUMNS: &[(&str, AlertRuleColumn)] = &[
    ("name", AlertRuleColumn::Name),
    ("metric", AlertRuleColumn::Metric),
    ("enabled", AlertRuleColumn::Enabled),
    ("last_fired_at", AlertRuleColumn::LastFiredAt),
    ("id", AlertRuleColumn::Id),
    ("created_at", AlertRuleColumn::CreatedAt),
];

// ==================== DTO ====================

/// 告警规则分页查询 DTO
#[derive(Debug, Clone, Deserialize, IntoParams, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AlertRuleQueryDto {
    #[serde(default = "default_page_num")]
    pub page_num: u64,
    #[serde(default = "default_page_size")]
    pub page_size: u64,
    /// 排序字段（前端表头 prop，camelCase/snake_case 均可；经列白名单映射后生效）
    #[serde(default)]
    pub order_by_column: Option<String>,
    /// 排序方向 asc / ascending / desc / descending（缺省 desc）
    #[serde(default)]
    pub is_asc: Option<String>,
    /// 规则名称模糊过滤
    pub name: Option<String>,
    /// 指标精确过滤
    pub metric: Option<String>,
    /// 启用状态过滤（'1' 启用 / '0' 停用）
    pub enabled: Option<String>,
}

impl From<&AlertRuleQueryDto> for PageDomain {
    fn from(dto: &AlertRuleQueryDto) -> Self {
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

/// 新增告警规则 DTO
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AlertRuleAddDto {
    #[garde(length(chars, min = 1, max = 64))]
    pub name: String,
    #[garde(length(chars, min = 1, max = 64))]
    pub metric: String,
    #[garde(length(chars, min = 1, max = 2))]
    pub comparator: String,
    #[garde(skip)]
    pub threshold: f64,
    #[serde(default = "default_silent_minutes")]
    #[garde(range(min = 0, max = 14400))]
    pub silent_minutes: i32,
    #[garde(skip)]
    pub notify_channel_id: Option<i64>,
    #[garde(skip)]
    pub notify_template_id: Option<i64>,
    #[serde(default = "default_enabled")]
    #[garde(skip)]
    pub enabled: String,
}

/// 修改告警规则 DTO
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AlertRuleEditDto {
    #[garde(skip)]
    pub id: i64,
    #[garde(length(chars, min = 1, max = 64))]
    pub name: String,
    #[garde(length(chars, min = 1, max = 64))]
    pub metric: String,
    #[garde(length(chars, min = 1, max = 2))]
    pub comparator: String,
    #[garde(skip)]
    pub threshold: f64,
    #[serde(default = "default_silent_minutes")]
    #[garde(range(min = 0, max = 14400))]
    pub silent_minutes: i32,
    #[garde(skip)]
    pub notify_channel_id: Option<i64>,
    #[garde(skip)]
    pub notify_template_id: Option<i64>,
    #[serde(default = "default_enabled")]
    #[garde(skip)]
    pub enabled: String,
}

/// 启用/停用切换 DTO
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AlertRuleEnabledDto {
    #[garde(skip)]
    pub id: i64,
    /// 目标状态（'1' 启用 / '0' 停用）
    #[garde(length(chars, min = 1, max = 1))]
    pub enabled: String,
}

/// 手动评估结果
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AlertEvaluateResult {
    /// 指标当前值
    pub metric_value: f64,
    /// 是否命中阈值并触发（抢占触发权成功）
    pub fired: bool,
    /// 结果说明（i18n）
    pub reason: String,
}

fn default_silent_minutes() -> i32 {
    30
}

fn default_enabled() -> String {
    "1".to_string()
}

// ==================== Service ====================

/// 一条通知链路解析出来的发送要素（见 [`SysAlertService::resolve_notify_route`]）。
///
/// 回带的是 `resolve_send_targets` **返回的那两行本身**，而不是它们的编码。
/// 上一版只回带 `channel_code` / `template_code`，于是触发期调 `send` 时会按编码**再解析一次**
/// ——校验过的行与投递的行是否同一行，就变成了一件事后由"编码列全局唯一"这个 DDL 事实
/// 兜着的假设，而那个假设没有任何判据钉住。现在触发期把这两行原样交给
/// `SysMsgService::send_resolved`，两次解析塌缩成一次，假设不再有生效路径。
struct NotifyRoute {
    template: SysMsgTemplateModel,
    channel: SysMsgChannelModel,
    to_addr: String,
}

/// 告警规则 Service
pub struct SysAlertService {
    repo: SysAlertRuleRepository,
    db: DatabaseConnection,
    store: Arc<dyn SharedStore>,
    msg_service: SysMsgService,
    /// b648：告警触发的 WebHook 事件派发（与业务事件共用 SysWebHookService::emit，
    /// 只对平台租户启用回调匹配；不依赖 AppState，供调度任务/手动评估共用）。
    web_hook_service: SysWebHookService,
    /// 通知目标的「按 ID 取行」用（启用态/软删判定交给 `msg_service::resolve_send_targets`，
    /// 那里才是发送侧真正消费的那一份）
    channel_repo: SysMsgChannelRepository,
    template_repo: SysMsgTemplateRepository,
}

impl SysAlertService {
    pub fn new(db: DatabaseConnection, store: Arc<dyn SharedStore>, config: Arc<Settings>) -> Self {
        Self {
            repo: SysAlertRuleRepository::new(db.clone()),
            msg_service: SysMsgService::new(db.clone(), config, store.clone()),
            web_hook_service: SysWebHookService::new(db.clone(), store.clone()),
            channel_repo: SysMsgChannelRepository::new(db.clone()),
            template_repo: SysMsgTemplateRepository::new(db.clone()),
            db,
            store,
        }
    }

    /// 注入进程内 WebSocket 定向通道（b679）：告警通知走站内信渠道时实时提醒收件人。
    pub fn with_ws_hub(mut self, ws_hub: Arc<crate::state::WsHub>) -> Self {
        self.msg_service.set_ws_hub(ws_hub);
        self
    }

    // ==================== CRUD ====================

    /// 分页查询告警规则（name 模糊 / metric 精确 / enabled 精确 + 动态排序）
    pub async fn list(
        &self,
        query: AlertRuleQueryDto,
    ) -> Result<(Vec<AlertRuleModel>, u64), ServiceError> {
        let page = PageDomain::from(&query);
        let offset = page.offset();
        let limit = page.limit();
        // 动态排序：白名单命中才生效，未命中/缺省由 repository 回退默认排序
        let sort = page.order_by_column.as_deref().and_then(|prop| {
            sort::resolve_column::<SysAlertRule>(prop, SORTABLE_COLUMNS)
                .map(|col| SortOrder::new(col, sort::parse_direction(page.is_asc.as_deref())))
        });

        let (rows, total) = self
            .repo
            .find_page_filtered(
                offset,
                limit,
                query.name.as_deref(),
                query.metric.as_deref(),
                query.enabled.as_deref(),
                sort,
            )
            .await?;
        Ok((rows, total))
    }

    /// 导出全量告警规则（同 list 过滤口径，受 EXPORT_MAX_ROWS 限制，
    /// 绕过 PageDomain 分页截断——对齐 sys_audit_change_service.export_changes 范式；
    /// 修复：此前 export 复用 list 分页逻辑，外部直调不传 pageSize 时仅导出前 10 行）
    pub async fn export_rules(
        &self,
        query: AlertRuleQueryDto,
    ) -> Result<Vec<AlertRuleModel>, ServiceError> {
        // b485：导出与列表共用同一套排序白名单解析。此前 DTO 收下了
        // orderByColumn/isAsc，导出却固定 id DESC，用户按名称排序后导出的文件
        // 与屏幕顺序不同，且没有任何提示。
        let page = PageDomain::from(&query);
        let sort = page.order_by_column.as_deref().and_then(|prop| {
            sort::resolve_column::<SysAlertRule>(prop, SORTABLE_COLUMNS)
                .map(|col| SortOrder::new(col, sort::parse_direction(page.is_asc.as_deref())))
        });
        let rows = self
            .repo
            .find_all_filtered(
                crate::common::page::EXPORT_MAX_ROWS,
                query.name.as_deref(),
                query.metric.as_deref(),
                query.enabled.as_deref(),
                sort,
            )
            .await?;
        Ok(rows)
    }

    /// 按 id 查询告警规则详情
    pub async fn get_by_id(&self, id: i64) -> Result<AlertRuleModel, ServiceError> {
        self.repo
            .find_by_id(id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.alert.rule_not_found")))
    }

    /// 校验通知目标：**配了就必须真的能发出去**。
    ///
    /// 立案：改造前 `add` / `edit` 完全不校验 `notify_channel_id` 与 `notify_template_id`，
    /// 悬空 ID 照常落库并回 200，直到某次触发才在评估侧打一条 WARN 跳过发送 ⇒ 运维界面
    /// 写着"已配通知"而实际永久漏通知（前端 b133 只修了下拉截断，引用完整性没人管）。
    ///
    /// b150 评审 B1 又把这一族收干净：上一批的校验判的是"这一行存不存在"（`find_by_id`
    /// 连软删都不剔），而发送侧判的是 `DelFlag='0'` + `status='0'` + 按模板租户取渠道 ⇒
    /// **软删/停用/跨租户配对**仍然 200 落库、仍然永久漏通知。现在配置期直接调用发送侧的
    /// 同一个解析（[`SysAlertService::resolve_notify_route`] ⇒ `SysMsgService::resolve_send_targets`），
    /// "校验通过但发不出"结构上不可能（AGENTS ㉘：同一句判定抄两遍必然漂）。
    ///
    /// 只配一半也拒：`(Some, None)` 在评估侧走「未配置通知渠道」分支，等于用户以为配了、
    /// 系统认为没配。
    ///
    /// 判据载体：`integration_tests::monitor_alert::test_alert_notify_targets_reference_integrity`
    /// （悬空 / 半配 / 发不出的类型 / 软删 / 停用 / 跨租户配对各判"400 **且零落库**"，
    /// add 与 edit 两侧各配合法对照组）。
    async fn validate_notify_targets(
        &self,
        channel_id: Option<i64>,
        template_id: Option<i64>,
    ) -> Result<(), ServiceError> {
        let (channel_id, template_id) = match (channel_id, template_id) {
            (None, None) => return Ok(()),
            (Some(_), None) | (None, Some(_)) => {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.alert.notify_targets_incomplete"
                )));
            }
            (Some(c), Some(t)) => (c, t),
        };
        self.resolve_notify_route(channel_id, template_id)
            .await
            .map(|_| ())
    }

    /// 解析整条通知链路——**配置期校验（[`Self::validate_notify_targets`]）与触发期发送
    /// （[`Self::notify`]）调用的是这一个函数**。
    ///
    /// 四步各有独立的失败形状，缺一就有"校验说行、发送说不行"的缝隙：
    /// ① 模板按 ID 取且剔软删；② 渠道按 ID 取且剔软删；③ 启用态与租户配对**走发送侧那一份
    /// 判定**（`resolve_send_targets` 内 `tenant_allowed` + `tenant_scope(模板租户)` 两道），
    /// 并且**以它返回的两行作为后续唯一事实源**；④ 收件人按渠道类型落地，类型没有收件人来源
    /// （`sms`）⇒ 当场拒，不留一条触发期 WARN。
    ///
    /// ③ 排在 ④ **之前**、且③的返回行一路带到投递，是 b150 收口补的两条腿。改造前 ④ 读的
    /// 是"按 ID 取来的那一行"、③ 的结果被丢弃，而真正投递用的是 ③ 按 `code + 模板租户`
    /// 收窄后重新取来的行——**两次取行**（按 id 一次、按 code 一次）。它们今天恰好一致，
    /// 唯一依据是 `channel_code` / `template_code` 这两列**全局 UNIQUE**（`m20260818_000002_msg_module`
    /// 建表原文），于是 `find_by_code(..).one()`（sea-orm 的 `one()` = `LIMIT 1` 且**无 ORDER BY**）
    /// 结构上至多命中一行。这条假设当时没有任何判据钉住：把唯一键改成"租户内唯一"
    /// （多租户评审迟早要问的那一步）就会让同一段代码显示 A 租的收件人、投递 B 租的同名渠道，
    /// 而全部现有测试照常绿。现在 ④ 与投递都消费 ③ 返回的那两行，第二次取行不再有生效路径；
    /// 唯一键的形状本身由 `sys_msg_service` 的 `code_columns_are_globally_unique_in_migrated_schema`
    /// 钉住（改它必先红，并写明需要同批改成按 ID 解析的站点）。"配对判定天然成立"不能只在注释里声明（AGENTS 铁律「多租户」）。
    ///
    /// 第 ③ 步刻意**保留** `resolve_send_targets` 的错误消息（那是运维看得懂的"哪个目标停用
    /// 了"），只把 4xx 的**状态**归一成 400（写侧参数不成立才是 C.8 契约）；
    /// 5xx 一律原样上抛——把存储故障说成"你填错了"是本仓反复立案的同一族缺陷。
    async fn resolve_notify_route(
        &self,
        channel_id: i64,
        template_id: i64,
    ) -> Result<NotifyRoute, ServiceError> {
        let by_id_template = self
            .template_repo
            .find_active_by_id(template_id)
            .await?
            .ok_or_else(|| {
                ServiceError::bad_request(&crate::tr!("error.alert.notify_template_not_found"))
            })?;
        let by_id_channel = self
            .channel_repo
            .find_active_by_id(channel_id)
            .await?
            .ok_or_else(|| ServiceError::bad_request(&crate::tr!("error.msg.channel_not_found")))?;
        let (template, channel) = self
            .msg_service
            .resolve_send_targets(
                &by_id_template.template_code,
                Some(by_id_channel.channel_code.as_str()),
                ALERT_OPERATOR_TID,
            )
            .await
            .map_err(|e| {
                if e.code >= 500 {
                    e
                } else {
                    ServiceError::bad_request(&e.message)
                }
            })?;
        let to_addr = Self::recipient_for(&self.db, &channel).await?;
        Ok(NotifyRoute {
            template,
            channel,
            to_addr,
        })
    }

    /// 新增告警规则（metric / comparator 白名单校验）
    pub async fn add(
        &self,
        dto: AlertRuleAddDto,
        operator: &str,
    ) -> Result<AlertRuleModel, ServiceError> {
        crate::common::i18n::validate(&dto)?;
        Self::validate_metric(&dto.metric)?;
        Self::validate_comparator(&dto.comparator)?;
        Self::validate_enabled(&dto.enabled)?;
        // b570：规则管理写与消息侧渠道/模板删除、模板换渠道互斥，固定锁序
        // alert_rule -> msg_channel，保护配置期解析与落库之间无悬空通知引用。
        let _rule_guard = crate::common::write_guard::acquire_alert_rule_refs(&self.store).await?;
        let _msg_guard = crate::common::write_guard::acquire_msg_channel_refs(&self.store).await?;
        self.validate_notify_targets(dto.notify_channel_id, dto.notify_template_id)
            .await?;

        let am = AlertRuleActiveModel {
            name: Set(dto.name),
            metric: Set(dto.metric),
            comparator: Set(dto.comparator),
            threshold: Set(dto.threshold),
            silent_minutes: Set(dto.silent_minutes),
            notify_channel_id: Set(dto.notify_channel_id),
            notify_template_id: Set(dto.notify_template_id),
            enabled: Set(Some(dto.enabled)),
            // 运行期产物：归平台租户（告警规则为平台运维面，配合 platform_only_guard）
            last_fired_at: Set(None),
            created_at: Set(Some(crate::common::datetime::now_naive())),
            updated_at: Set(Some(crate::common::datetime::now_naive())),
            ..Default::default()
        };
        // b469：告警规则改一行就能**静默关掉一条监控**（enabled=false）或抬高触发门槛
        // （threshold）→ 安全事件侦测能力被改掉而没人察觉。必须留痕，且与业务同事务。
        let txn = self.repo.db().begin().await?;
        let saved = self.repo.insert_conn(&txn, am).await?;
        crate::service::sys_audit_change_service::audit_insert(
            &txn,
            "sys_alert_rule",
            &saved.id.to_string(),
            &saved,
            None,
            Some(operator),
        )
        .await?;
        txn.commit().await?;
        tracing::info!("新增告警规则 operator={}", operator);
        Ok(saved)
    }

    /// 修改告警规则（metric / comparator 白名单校验）
    pub async fn edit(
        &self,
        dto: AlertRuleEditDto,
        operator: &str,
    ) -> Result<AlertRuleModel, ServiceError> {
        crate::common::i18n::validate(&dto)?;
        Self::validate_metric(&dto.metric)?;
        Self::validate_comparator(&dto.comparator)?;
        Self::validate_enabled(&dto.enabled)?;
        // b570：锁序 alert_rule -> msg_channel，保证目标校验与落库期间渠道/模板不被删改。
        let _rule_guard = crate::common::write_guard::acquire_alert_rule_refs(&self.store).await?;
        let _msg_guard = crate::common::write_guard::acquire_msg_channel_refs(&self.store).await?;
        self.validate_notify_targets(dto.notify_channel_id, dto.notify_template_id)
            .await?;

        let id = dto.id;
        let name = dto.name;
        let metric = dto.metric;
        let comparator = dto.comparator;
        let threshold = dto.threshold;
        let silent_minutes = dto.silent_minutes;
        let notify_channel_id = dto.notify_channel_id;
        let notify_template_id = dto.notify_template_id;
        let enabled = dto.enabled;
        let db = self.repo.db().clone();
        let repo = self.repo.clone();
        let operator_owned = operator.to_string();
        // b350：编辑面不触碰 last_fired_at / created_at 两列引擎/创建归属列。
        // b570：主体更新改为 updated_at 快照 CAS（含存量 NULL）并校验影响行数；
        // 落空回读存活区分 404 已删 / 400 并发改，回滚整事务（含审计）。
        let saved = db
            .transaction::<_, AlertRuleModel, ServiceError>(|txn| {
                let repo = repo.clone();
                let operator_owned = operator_owned.clone();
                Box::pin(async move {
                    let before = repo.find_by_id_conn(txn, id).await?.ok_or_else(|| {
                        ServiceError::not_found(&crate::tr!("error.alert.rule_not_found"))
                    })?;
                    let snapshot_updated_at = before.updated_at;
                    let am = AlertRuleActiveModel {
                        name: Set(name),
                        metric: Set(metric),
                        comparator: Set(comparator),
                        threshold: Set(threshold),
                        silent_minutes: Set(silent_minutes),
                        notify_channel_id: Set(notify_channel_id),
                        notify_template_id: Set(notify_template_id),
                        enabled: Set(Some(enabled)),
                        updated_at: Set(Some(crate::common::datetime::now_naive())),
                        ..Default::default()
                    };
                    let updated_filter = match snapshot_updated_at {
                        Some(t) => AlertRuleColumn::UpdatedAt.eq(t),
                        None => AlertRuleColumn::UpdatedAt.is_null(),
                    };
                    let changed = SysAlertRule::update_many()
                        .set(am)
                        .filter(AlertRuleColumn::Id.eq(id))
                        .filter(updated_filter)
                        .exec(txn)
                        .await?;
                    if changed.rows_affected != 1 {
                        let alive = repo.find_by_id_conn(txn, id).await?.is_some();
                        return Err(if alive {
                            ServiceError::bad_request(&crate::tr!("error.alert.conflict"))
                        } else {
                            ServiceError::not_found(&crate::tr!("error.alert.rule_not_found"))
                        });
                    }
                    let saved = repo.find_by_id_conn(txn, id).await?.ok_or_else(|| {
                        ServiceError::not_found(&crate::tr!("error.alert.rule_not_found"))
                    })?;
                    crate::service::sys_audit_change_service::audit_update(
                        txn,
                        "sys_alert_rule",
                        &saved.id.to_string(),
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
                    tracing::error!(error = %db_err, "告警规则更新事务连接错误");
                    ServiceError::internal(&crate::tr!("error.common.tx_failed"))
                }
            })?;
        tracing::info!("修改告警规则 id={} operator={}", id, operator);
        Ok(saved)
    }

    /// 切换启用/停用
    pub async fn change_enabled(
        &self,
        dto: AlertRuleEnabledDto,
        operator: &str,
    ) -> Result<(), ServiceError> {
        crate::common::i18n::validate(&dto)?;
        Self::validate_enabled(&dto.enabled)?;

        let _rule_guard = crate::common::write_guard::acquire_alert_rule_refs(&self.store).await?;
        let id = dto.id;
        // b562：日志必须记录切换后的目标状态；原先日志里打印 existed.enabled（旧值），
        // 停用操作会留下 "enabled=1" 的相反排障线索。
        let next_enabled = dto.enabled.clone();
        let enabled = dto.enabled;
        let db = self.repo.db().clone();
        let repo = self.repo.clone();
        let operator_owned = operator.to_string();
        // b570：启停改为 updated_at 快照 CAS 并校验影响行数；落空回读区分 404/400，
        // 避免并发删除后更新 0 行仍写 UPDATE 审计、并发启停/编辑互相静默覆盖。
        db.transaction::<_, (), ServiceError>(|txn| {
            let repo = repo.clone();
            let operator_owned = operator_owned.clone();
            Box::pin(async move {
                let before = repo.find_by_id_conn(txn, id).await?.ok_or_else(|| {
                    ServiceError::not_found(&crate::tr!("error.alert.rule_not_found"))
                })?;
                let snapshot_updated_at = before.updated_at;
                let am = AlertRuleActiveModel {
                    enabled: Set(Some(enabled)),
                    updated_at: Set(Some(crate::common::datetime::now_naive())),
                    ..Default::default()
                };
                let updated_filter = match snapshot_updated_at {
                    Some(t) => AlertRuleColumn::UpdatedAt.eq(t),
                    None => AlertRuleColumn::UpdatedAt.is_null(),
                };
                let changed = SysAlertRule::update_many()
                    .set(am)
                    .filter(AlertRuleColumn::Id.eq(id))
                    .filter(updated_filter)
                    .exec(txn)
                    .await?;
                if changed.rows_affected != 1 {
                    let alive = repo.find_by_id_conn(txn, id).await?.is_some();
                    return Err(if alive {
                        ServiceError::bad_request(&crate::tr!("error.alert.conflict"))
                    } else {
                        ServiceError::not_found(&crate::tr!("error.alert.rule_not_found"))
                    });
                }
                let saved = repo.find_by_id_conn(txn, id).await?.ok_or_else(|| {
                    ServiceError::not_found(&crate::tr!("error.alert.rule_not_found"))
                })?;
                crate::service::sys_audit_change_service::audit_update(
                    txn,
                    "sys_alert_rule",
                    &saved.id.to_string(),
                    &before,
                    &saved,
                    None,
                    Some(operator_owned.as_str()),
                )
                .await?;
                Ok(())
            })
        })
        .await
        .map_err(|e| match e {
            sea_orm::TransactionError::Transaction(se) => se,
            sea_orm::TransactionError::Connection(db_err) => {
                tracing::error!(error = %db_err, "告警规则启停事务连接错误");
                ServiceError::internal(&crate::tr!("error.common.tx_failed"))
            }
        })?;
        tracing::info!(
            "切换告警规则状态 id={} enabled={} operator={}",
            id,
            next_enabled,
            operator
        );
        Ok(())
    }

    /// 批量删除告警规则（物理删除）
    ///
    /// b474：`operator` 为真实操作人。此前该入口传 `None/None`，于是"谁关掉了一条监控"
    /// 在审计里没有操作者——而删规则正是让一条告警彻底消失的最彻底方式，恰好又是四条
    /// 写路径（create / edit / change_enabled / remove）里唯一不留操作者的那条。
    pub async fn remove(&self, ids: Vec<i64>, operator: &str) -> Result<(), ServiceError> {
        if ids.is_empty() {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.common.id_invalid"
            )));
        }
        let _rule_guard = crate::common::write_guard::acquire_alert_rule_refs(&self.store).await?;
        // b342：整体存在性判定。原先直接 `delete_by_ids`，缺失 id 静默成功（"勾 3 条
        // 删 3 条"实际只删 2 条）；告警规则是**配置**（不是日志/记录），缺行必须点名，
        // 与 `delete_posts` / `delete_dict_types` 同口径。去重保序防 `?ids=7,7` 误判。
        let ids = crate::common::batch_ids::dedupe_preserving_order(&ids);
        let existing = self.repo.find_by_ids(&ids).await?;
        if existing.len() != ids.len() {
            return Err(ServiceError::not_found(&crate::tr!(
                "error.alert.rule_not_found"
            )));
        }
        let expected = existing.len() as u64;
        let db = self.repo.db().clone();
        let repo = self.repo.clone();
        let operator_owned = operator.to_string();
        let ids_for_log = ids.clone();
        // b469：before 快照与删除、审计同事务；b570 校验实际删除行数，不足即 404
        // 整批回滚（含 DELETE 审计），并发双删不再对 0 行命中重复记账。
        db.transaction::<_, (), ServiceError>(|txn| {
            let repo = repo.clone();
            let existing = existing.clone();
            let ids = ids.clone();
            let operator_owned = operator_owned.clone();
            Box::pin(async move {
                let deleted = repo.delete_by_ids_conn(txn, ids).await?;
                if deleted.rows_affected != expected {
                    return Err(ServiceError::not_found(&crate::tr!(
                        "error.alert.rule_not_found"
                    )));
                }
                for row in &existing {
                    crate::service::sys_audit_change_service::audit_delete(
                        txn,
                        "sys_alert_rule",
                        &row.id.to_string(),
                        row,
                        None,
                        Some(operator_owned.as_str()),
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
                tracing::error!(error = %db_err, "告警规则删除事务连接错误");
                ServiceError::internal(&crate::tr!("error.common.tx_failed"))
            }
        })?;
        // b474：另补一条带 id 列表的 info 日志——此前 remove 是四条写路径里唯一没有
        // tracing 的（其余三条都有），运维在日志里根本看不到"规则被删了"。
        tracing::info!(
            count = ids_for_log.len(),
            ids = ?ids_for_log,
            operator,
            "批量删除告警规则"
        );
        Ok(())
    }

    // ==================== 评估引擎 ====================

    /// 评估全部启用规则（定时任务每 60s 调用一次；幂等可重入）
    ///
    /// 单条规则评估失败只记账并继续，不影响其余规则（调度器语义：任务失败写 job_log 即可）。
    ///
    /// b414：失败从"每规则一行 error"改为**逐条 debug + 每轮一行聚合 WARN**，并把
    /// `failed` 交给上层（[`AlertEvalStats`]）。旧实现在坏规则上每分钟打一行 error，
    /// 而"这一轮有几条规则根本没评估成"这件事没有任何结构化出口——运维只能靠翻日志。
    /// 反向危害同样存在：一个坏规则每分钟一行 error 会把正常运维噪音化（b412 同族）。
    pub async fn evaluate_all(&self) -> Result<AlertEvalStats, ServiceError> {
        let rules = self.repo.find_enabled().await?;
        let mut fired = 0usize;
        let mut failed = 0usize;
        let mut samples: Vec<String> = Vec::new();
        for rule in &rules {
            match self.evaluate_rule(rule).await {
                Ok(EvaluateOutcome::Fired) => fired += 1,
                Ok(_) => {}
                Err(e) => {
                    failed += 1;
                    tracing::debug!(
                        rule_id = rule.id,
                        metric = %rule.metric,
                        comparator = %rule.comparator,
                        error = %e.message,
                        "告警规则评估失败（明细；本轮汇总见后续 WARN）"
                    );
                    if samples.len() < ALERT_EVAL_FAILURE_SAMPLES {
                        samples.push(format!(
                            "#{} {}/{} {}",
                            rule.id, rule.metric, rule.comparator, e.message
                        ));
                    }
                }
            }
        }
        if failed > 0 {
            tracing::warn!(
                total = rules.len(),
                fired,
                failed,
                samples = %samples.join("; "),
                "告警评估存在失败规则：这些规则本轮不会触发（指标/比较器已不在支持清单，或数据源不可用）"
            );
        }
        Ok(AlertEvalStats {
            evaluated: rules.len(),
            fired,
            failed,
        })
    }

    /// 评估单条规则并返回结果明细（手动评估端点用）
    ///
    /// 与 `evaluate_all` 共用同一触发权抢占路径（claim_fire），手动评估与定时评估
    /// 并发到达时同样只触发一次通知。
    pub async fn evaluate_one(&self, id: i64) -> Result<AlertEvaluateResult, ServiceError> {
        let rule = self.get_by_id(id).await?;
        self.evaluate_rule_detailed(&rule).await
    }

    /// 单规则评估（内部统一入口），返回粗粒度结果
    async fn evaluate_rule(&self, rule: &AlertRuleModel) -> Result<EvaluateOutcome, ServiceError> {
        self.evaluate_rule_detailed(rule).await.map(|r| {
            if r.fired {
                EvaluateOutcome::Fired
            } else {
                EvaluateOutcome::Skipped
            }
        })
    }

    /// 单规则评估（完整明细）：
    /// 取指标 → 比较 → 未命中直接返回；命中后抢占触发权（静默期判定）→
    /// 抢占成功发送通知（无渠道配置时跳过发送）→ 返回结果。
    async fn evaluate_rule_detailed(
        &self,
        rule: &AlertRuleModel,
    ) -> Result<AlertEvaluateResult, ServiceError> {
        // b414：指标与比较器**在采集之前先解析**。改造前只有创建/更新入口校验，
        // 评估期直接拿库里的字符串用：未知指标落到 `_ => Err`（每分钟一行 error 可见），
        // 未知比较器落到 `_ => false`（**静默永不触发**，连日志都没有）——同一条坏行
        // 两条路径两个严格度。现在两者都在这里显式失败，且失败带归因（规则 id + 原始值）。
        let metric = AlertMetric::parse(rule.metric.as_str()).ok_or_else(|| {
            tracing::warn!(
                rule_id = rule.id,
                raw = %rule.metric,
                allowed = %AlertMetric::names().join("/"),
                "告警规则引用了不受支持的指标（可能由直接改库、导入或旧版本数据产生）"
            );
            ServiceError::bad_request(&crate::tr!("error.alert.metric_invalid"))
        })?;
        let comparator = AlertComparator::parse(rule.comparator.as_str()).ok_or_else(|| {
            tracing::warn!(
                rule_id = rule.id,
                raw = %rule.comparator,
                allowed = %AlertComparator::names().join("/"),
                "告警规则引用了不受支持的比较器（旧实现在此静默判定为不命中，规则永不触发）"
            );
            ServiceError::bad_request(&crate::tr!(
                "error.alert.comparator_invalid",
                allowed = AlertComparator::names().join("/")
            ))
        })?;
        let value = self.metric_value(metric).await?;
        let hit = comparator.holds(value, rule.threshold);

        if !hit {
            return Ok(AlertEvaluateResult {
                metric_value: value,
                fired: false,
                reason: crate::tr!(
                    "alert.evaluate.not_fired",
                    metric = rule.metric,
                    value = format_value(value),
                    threshold = format_value(rule.threshold),
                    comparator = rule.comparator
                ),
            });
        }

        // 命中阈值：抢占触发权（静默期判定在同一 UPDATE 内原子完成）
        let now = crate::common::datetime::now_naive();
        let silence_before = crate::common::datetime::minutes_ago_saturating(
            now,
            i64::from(rule.silent_minutes.max(0)),
        );
        let claimed = self
            .repo
            .claim_fire(rule.id, rule.updated_at, silence_before, now)
            .await?;

        if claimed == 0 {
            // b570：先区分“快照已失效”（评估途中被编辑/停用/删除）与真正的静默期，
            // 前者不得按旧阈值继续发送，返回文案也不能误报成静默期内。
            let latest = self.repo.find_by_id(rule.id).await?;
            let stale = match &latest {
                Some(row) => {
                    row.enabled.as_deref() != Some("1") || row.updated_at != rule.updated_at
                }
                None => true,
            };
            if stale {
                tracing::debug!(
                    rule_id = rule.id,
                    "告警规则在评估期间已被修改、停用或删除，放弃本次触发"
                );
                return Ok(AlertEvaluateResult {
                    metric_value: value,
                    fired: false,
                    reason: crate::tr!("alert.evaluate.stale"),
                });
            }
            // 已有并发评估方触发过（静默期内），本方跳过
            tracing::debug!(
                "告警规则 id={} 在静默期内（silent_minutes={}），跳过通知",
                rule.id,
                rule.silent_minutes
            );
            return Ok(AlertEvaluateResult {
                metric_value: value,
                fired: false,
                reason: crate::tr!("alert.evaluate.silent", minutes = rule.silent_minutes),
            });
        }

        // 抢占成功：发送通知（无渠道配置时跳过发送——last_fired_at 已更新，日志留痕）
        let notify_note = self.notify(rule, value).await;

        // b648：抢占成功即派发平台 WebHook 事件 `alert.triggered`（无论是否配置站内信/邮件渠道；
        // 静默期淘汰的并发评估在上面已返回，不会重复派发）。事件异步投递，不阻断评估结果。
        let notify_configured =
            rule.notify_channel_id.is_some() && rule.notify_template_id.is_some();
        let notify_status = if !notify_configured {
            "unconfigured"
        } else if notify_note.is_none() {
            "delivered"
        } else {
            "attention"
        };
        self.emit_alert_triggered(rule, value, notify_status);

        Ok(AlertEvaluateResult {
            metric_value: value,
            fired: true,
            reason: notify_note.unwrap_or_else(|| {
                crate::tr!(
                    "alert.evaluate.fired",
                    metric = rule.metric,
                    value = format_value(value),
                    threshold = format_value(rule.threshold),
                    comparator = rule.comparator
                )
            }),
        })
    }

    /// b648：派发 `alert.triggered` WebHook 事件。
    ///
    /// 告警规则与评估引擎均为平台运维面（`ALERT_OPERATOR_TID = 0`），因此事件租户固定为
    /// 平台租户：只有平台租户的启用回调会收到，租户回调不会串收平台告警。负载只含规则
    /// 配置与数值/状态，不含收件人邮箱、消息正文或任何密钥材料；`eventKey` / `time` 由
    /// `SysWebHookService::emit_event` 统一补齐（与种子 `payload_example` 对齐）。
    fn emit_alert_triggered(&self, rule: &AlertRuleModel, value: f64, notify_status: &str) {
        let payload = serde_json::json!({
            "ruleId": rule.id,
            "ruleName": rule.name,
            "metric": rule.metric,
            "comparator": rule.comparator,
            "threshold": rule.threshold,
            "value": value,
            "notifyStatus": notify_status,
            "tenantId": ALERT_OPERATOR_TID,
        });
        self.web_hook_service
            .emit_event(ALERT_TRIGGERED_EVENT_KEY, payload, ALERT_OPERATOR_TID);
    }

    /// 按规则配置发送通知（真实调用消息中心）
    ///
    /// 返回 Some(reason) 表示发送链路有值得反馈给调用方的说明（渠道缺失/收件人为空）；
    /// 返回 None 表示通知已正常发出（或无模板参数场景，均以发送日志为准）。
    ///
    /// 链路解析与配置期校验**同源**（[`Self::resolve_notify_route`]），且 `channel_code`
    /// **显式传规则配置的那一条**——改造前这里传 `None`，实际投递走的是模板自带的默认渠道，
    /// 于是"通知渠道"这个字段只决定收件人形状：规则选 email、模板默认 site 时 `to_addr`
    /// 是一串邮箱，`dispatch("site")` 把它 `parse::<i64>()` 失败后 `return Ok(())` ⇒
    /// 发送日志记 status='0'（成功）而没有任何人收到（界面与日志同时说谎）。
    async fn notify(&self, rule: &AlertRuleModel, value: f64) -> Option<String> {
        // 未配置渠道/模板：跳过发送，仅日志留痕（last_fired_at 已在 claim_fire 中更新）
        let (channel_id, template_id) = match (rule.notify_channel_id, rule.notify_template_id) {
            (Some(c), Some(t)) => (c, t),
            _ => {
                tracing::info!(
                    "告警规则 id={}（{}）命中阈值 {}，未配置通知渠道，仅记录触发不发送",
                    rule.id,
                    rule.name,
                    format_value(value)
                );
                return Some(crate::tr!("alert.evaluate.no_channel"));
            }
        };

        // 整条链路：模板/渠道存在且未软删、类型有收件人来源、启用态与租户配对全部成立
        let route = match self.resolve_notify_route(channel_id, template_id).await {
            Ok(r) => r,
            Err(e) => {
                // 配置在保存之后被改坏（渠道被停用/删除、模板被软删…）是**运维需要立刻知道**
                // 的事：告警事实已经落库而通知一次都没出去，只打一条 WARN 就没人看得见。
                // 故 reason 用真实故障文案而不是复用「未配置通知渠道」——那句话会把
                // "配置坏了"说成"这人根本没配"（b149 一族：失败必须带着能被归因的形态到达）。
                tracing::warn!(
                    "告警规则 id={} 通知链路不可用: {}（last_fired_at 已更新，不发送）",
                    rule.id,
                    e.message
                );
                // b332（b325 C-2 同族漏网）：这里也曾只打 WARN 就返回，而 claim_fire 已推进
                // last_fired_at ⇒ 静默期内不再评估，那次通知永久丢失且无任何发送记录可归因。
                // 与 send_resolved 的前置校验失败一样，故障必须先落一条 status='2' 待重试行
                // 再返回：管理员可见、配置修好后可手动重试（渠道仍缺失时自动重试会点名失败）。
                // b343：待重试行必须落**真实 code**，否则配置修好后重试也永远失败——
                // 旧实现把 ID 编成 `id:{id}` 当 code 落库，重试的 resolve_send_targets
                // 按 code 查不到 ⇒ 落终态失败，上一段注释承诺的"配置修好后可手动重试"从未成立。
                // 用 find_by_ids 按 ID 取真实 code（不过滤 active/软删——停用的也要拿到 code，
                // 否则修好启用态后仍无法重试）；只有行已物理删除才退回 `id:{id}` 作诊断线索。
                let template_code = match rule.notify_template_id {
                    Some(id) => match self.template_repo.find_by_ids(&[id]).await {
                        Ok(rows) => rows
                            .into_iter()
                            .next()
                            .map(|m| m.template_code)
                            .unwrap_or_else(|| format!("id:{id}")),
                        Err(db_err) => {
                            // 读失败不得静默折叠成"没有 code"——与 b146 不同族（这里不是授权边界），
                            // 但排障时必须能区分"物理删除"与"DB 故障"。
                            tracing::warn!(
                                template_id = id,
                                error = %db_err,
                                "告警待重试取模板 code 失败，退化为 id 形态（该行重试将失败）"
                            );
                            format!("id:{id}")
                        }
                    },
                    None => String::new(),
                };
                let channel_code = match rule.notify_channel_id {
                    Some(id) => match self.channel_repo.find_by_ids(&[id]).await {
                        Ok(rows) => rows
                            .into_iter()
                            .next()
                            .map(|m| m.channel_code)
                            .unwrap_or_else(|| format!("id:{id}")),
                        Err(db_err) => {
                            tracing::warn!(
                                channel_id = id,
                                error = %db_err,
                                "告警待重试取渠道 code 失败，退化为 id 形态（该行重试将失败）"
                            );
                            format!("id:{id}")
                        }
                    },
                    None => String::new(),
                };
                if let Err(log_err) = self
                    .msg_service
                    .record_unresolved_failure(
                        if template_code.is_empty() {
                            None
                        } else {
                            Some(template_code)
                        },
                        if channel_code.is_empty() {
                            None
                        } else {
                            Some(channel_code)
                        },
                        &e.message,
                        "alert-engine",
                    )
                    .await
                {
                    // 落库自身失败（存储故障）无法凭空造行，诚实留痕，不吞。
                    tracing::error!(
                        "告警规则 id={} 通知失败待重试行落库失败: {}",
                        rule.id,
                        log_err.message
                    );
                }
                return Some(crate::tr!(
                    "alert.evaluate.notify_unavailable",
                    reason = e.message.clone()
                ));
            }
        };

        let params = [
            ("rule_name".to_string(), rule.name.clone()),
            ("metric".to_string(), rule.metric.clone()),
            ("value".to_string(), format_value(value)),
            ("threshold".to_string(), format_value(rule.threshold)),
            ("comparator".to_string(), rule.comparator.clone()),
        ]
        .into_iter()
        .collect();

        let dto = SendDto {
            template_code: route.template.template_code.clone(),
            channel_code: Some(route.channel.channel_code.clone()),
            to_addr: route.to_addr,
            params,
        };
        // 投递消费的就是配置期解析出来的那两行——不再第二次按 code 取行（见 NotifyRoute 文档）
        match self
            .msg_service
            .send_resolved(dto, route.template, route.channel, "alert-engine")
            .await
        {
            Ok(log) => {
                tracing::info!(
                    "告警规则 id={}（{}）触发通知已发送 template={:?} status={:?}",
                    rule.id,
                    rule.name,
                    log.template_code,
                    log.status
                );
                // `status='2'` = 落库成功但**投递失败**（等重试机制兜底）。返回 None 会被
                // 调用方读成"通知已送达"，而实际一次都没投出去——发送日志里的结局必须
                // 同屏出现在评估结果里（b149 一族：失败不得藏进成功形状）。
                if log.status.as_deref() == Some(MSG_SEND_LOG_DELIVERED) {
                    None
                } else {
                    Some(crate::tr!(
                        "alert.evaluate.notify_queued_for_retry",
                        reason = log
                            .last_error
                            .clone()
                            .unwrap_or_else(|| crate::tr!("alert.evaluate.reason_unrecorded"))
                    ))
                }
            }
            Err(e) => {
                // C-2（b325）：这里不再靠一句"由消息重试机制兜底"的空承诺——
                // send_resolved 保证前置校验/投递失败都先落 status='2' 待重试行才上抛，
                // 重试链确实有行可认领（落库本身失败属存储故障，不伪装成已兜底）。
                tracing::error!(
                    "告警规则 id={} 通知发送失败: {}（last_fired_at 已更新；失败已落 status='2' 待重试行）",
                    rule.id,
                    e.message
                );
                Some(crate::tr!(
                    "alert.evaluate.notify_send_failed",
                    reason = e.message.clone()
                ))
            }
        }
    }

    // ==================== 指标采集（真实数据源） ====================

    /// 采集指标当前值
    ///
    /// 数据源说明（全部真实查询，无造假数据）：
    /// - `login_failed_5m`：sys_logininfor 最近 5 分钟 status='1'（失败）计数
    /// - `http_5xx_5m`：进程内 MetricsRegistry 5xx 环形窗口计数
    ///   （monitoring_middleware 每请求记录真实响应状态，重启清零、单实例口径）
    /// - `job_failed_24h`：sys_job_log 最近 24h status='1'（失败）计数
    /// - `online_users`：共享态存储 `online:*` 键计数（登录会话真实登记）
    /// - `cpu_usage` / `mem_usage` / `disk_usage`：sysinfo 采集（0-100，百分比；
    ///   disk_usage 取全部挂载点中的最大已用百分比）
    /// - `backup_failed_24h`（b648）：sys_backup_log 最近 24h status='failed' 计数
    ///   + 未落日志行的备份前置失败近期事件数（磁盘余量闸/路径校验/数据库类型解析）
    /// - `https_rejected_5m`（b648）：MetricsRegistry 最近 5 分钟入站 HTTPS 强约束拒绝次数
    /// - `otlp_export_errors_5m` / `otlp_export_dropped_5m`（b648）：MetricsRegistry 最近
    ///   5 分钟 OTLP 导出非成功批次 / 队列满丢弃条目数（进程内口径，与 stepby_otlp_exports_total 互补）
    /// - `notify_failed_5m`（b667）：MetricsRegistry 最近 5 分钟通知渠道投递失败次数
    ///   （失败埋点在 `record_notify_channel_delivery` 单点，覆盖 SMTP/短信/IM/WebHook）
    /// - `notify_dead_letter_5m`（b667）：MetricsRegistry 最近 5 分钟通知渠道死信/重试耗尽终态次数
    ///   （WebHook 死信 + 消息重试达上限终态；"自动重试 → 死信 → 告警"闭环的指标源）
    /// - `notify_consecutive_failures`（b667）：当前全部通知渠道中的最大连续失败次数
    ///   （单渠道成功只归零该渠道；反映"某个渠道是否在持续失败"）
    pub async fn metric_value(&self, metric: AlertMetric) -> Result<f64, ServiceError> {
        // b414：`match` 对枚举穷尽——新增指标变体不实现采集就编译失败，
        // 不再依赖"记得同步改白名单/实现/前端"这三处人肉纪律。
        match metric {
            AlertMetric::LoginFailed5m => {
                let since = crate::common::datetime::now_naive() - chrono::Duration::minutes(5);
                let count = sys_logininfor::Entity::find()
                    .filter(sys_logininfor::Column::Status.eq("1"))
                    .filter(sys_logininfor::Column::LoginTime.gte(since))
                    .count(&self.db)
                    .await?;
                Ok(count as f64)
            }
            AlertMetric::Http5xx5m => {
                // 进程内 5xx 窗口计数（metrics.rs：monitoring_middleware 真实记录）
                Ok(crate::observability::metrics::MetricsRegistry::global()
                    .count_recent_5xx(std::time::Duration::from_secs(300))
                    as f64)
            }
            AlertMetric::JobFailed24h => {
                let since = crate::common::datetime::now_naive() - chrono::Duration::hours(24);
                let count = sys_job_log::Entity::find()
                    .filter(sys_job_log::Column::Status.eq("1"))
                    .filter(sys_job_log::Column::CreateTime.gte(since))
                    .count(&self.db)
                    .await?;
                Ok(count as f64)
            }
            AlertMetric::OnlineUsers => {
                // b710：告警阈值必须基于精确在线数——原先 `Some(5000)` 截断后静默停在
                // 5000，阈值 > 5000 的规则永远不触发。告警是安全语义，不能接受有界下限：
                // 走全量扫描（scan(None) 语义，同租户踢线）。
                let keys = self.store.scan("online:*", None).await.map_err(|e| {
                    tracing::error!("online_users 指标采集失败（scan online:*）: {e}");
                    ServiceError::internal(&crate::tr!("error.alert.metric_fetch_failed"))
                })?;
                Ok(keys.len() as f64)
            }
            AlertMetric::CpuUsage | AlertMetric::MemUsage | AlertMetric::DiskUsage => {
                // sysinfo 采集为同步阻塞操作，spawn_blocking 包裹（monitor_server_handler 同款）
                tokio::task::spawn_blocking(move || collect_system_metric(metric))
                    .await
                    .map_err(|e| {
                        tracing::error!("系统资源指标采集失败（sysinfo）: {e}");
                        ServiceError::internal(&crate::tr!("error.alert.metric_fetch_failed"))
                    })?
            }
            AlertMetric::BackupFailed24h => {
                let since = crate::common::datetime::now_naive() - chrono::Duration::hours(24);
                let logged_failed = sys_backup_log::Entity::find()
                    .filter(sys_backup_log::Column::Status.eq("failed"))
                    .filter(sys_backup_log::Column::CreateTime.gte(since))
                    .count(&self.db)
                    .await?;
                // 未落 sys_backup_log 失败行的备份前置失败（如磁盘余量不足在插 running 行前被拒）
                let unlogged = crate::observability::metrics::MetricsRegistry::global()
                    .count_recent_event(
                        crate::observability::metrics::RECENT_EVENT_BACKUP_FAILURE_UNLOGGED,
                        std::time::Duration::from_secs(24 * 3600),
                    );
                Ok((logged_failed + unlogged) as f64)
            }
            AlertMetric::HttpsRejected5m => Ok(
                crate::observability::metrics::MetricsRegistry::global().count_recent_event(
                    crate::observability::metrics::RECENT_EVENT_HTTPS_REJECTED,
                    std::time::Duration::from_secs(300),
                ) as f64,
            ),
            AlertMetric::OtlpExportErrors5m => Ok(
                crate::observability::metrics::MetricsRegistry::global().count_recent_event(
                    crate::observability::metrics::RECENT_EVENT_OTLP_ERROR,
                    std::time::Duration::from_secs(300),
                ) as f64,
            ),
            AlertMetric::OtlpExportDropped5m => Ok(
                crate::observability::metrics::MetricsRegistry::global().count_recent_event(
                    crate::observability::metrics::RECENT_EVENT_OTLP_DROPPED,
                    std::time::Duration::from_secs(300),
                ) as f64,
            ),
            AlertMetric::NotifyFailed5m => Ok(
                crate::observability::metrics::MetricsRegistry::global().count_recent_event(
                    crate::observability::metrics::RECENT_EVENT_NOTIFY_FAILED,
                    std::time::Duration::from_secs(300),
                ) as f64,
            ),
            AlertMetric::NotifyDeadLetter5m => Ok(
                crate::observability::metrics::MetricsRegistry::global().count_recent_event(
                    crate::observability::metrics::RECENT_EVENT_NOTIFY_DEAD_LETTER,
                    std::time::Duration::from_secs(300),
                ) as f64,
            ),
            AlertMetric::NotifyConsecutiveFailures => {
                Ok(crate::observability::metrics::MetricsRegistry::global()
                    .notify_channel_max_consecutive_failures() as f64)
            }
            AlertMetric::MqPending
            | AlertMetric::MqDead
            | AlertMetric::MqOldestPendingAgeSeconds => {
                let c = crate::service::mq_admin_service::counters(&self.db)
                    .await
                    .map_err(|e| {
                        tracing::error!("MQ outbox 告警指标采集失败: {}", e.message);
                        ServiceError::internal(&crate::tr!("error.alert.metric_fetch_failed"))
                    })?;
                Ok(match metric {
                    AlertMetric::MqPending => c.pending as f64,
                    AlertMetric::MqDead => c.dead as f64,
                    AlertMetric::MqOldestPendingAgeSeconds => c.oldest_pending_age_seconds as f64,
                    other => unreachable!("MQ 告警指标分支出现意外值: {other:?}"),
                })
            }
        }
    }

    // ==================== 校验助手 ====================

    fn validate_metric(metric: &str) -> Result<(), ServiceError> {
        // b414：判据来自枚举（唯一事实源），不再与数组字面量比对。
        if AlertMetric::parse(metric).is_some() {
            Ok(())
        } else {
            Err(ServiceError::bad_request(&crate::tr!(
                "error.alert.metric_invalid"
            )))
        }
    }

    fn validate_comparator(comparator: &str) -> Result<(), ServiceError> {
        // b414：判据来自枚举；文案里的允许清单同样由枚举派生——把 `gt/lt/ge/le`
        // 再抄一遍进 YAML 就是第 N 份副本（加一个比较器就得记得改文案）。
        if AlertComparator::parse(comparator).is_some() {
            Ok(())
        } else {
            Err(ServiceError::bad_request(&crate::tr!(
                "error.alert.comparator_invalid",
                allowed = AlertComparator::names().join("/")
            )))
        }
    }

    fn validate_enabled(enabled: &str) -> Result<(), ServiceError> {
        match enabled {
            "0" | "1" => Ok(()),
            _ => Err(ServiceError::bad_request(&crate::tr!(
                "error.alert.enabled_invalid"
            ))),
        }
    }

    /// 渠道类型 → 收件人（**入参是已按发送侧谓词取回的渠道行**，这里不再判存在性/启用态）。
    /// - `site` → 管理员用户 id（站内信 to_addr 约定）
    /// - `email` → 管理员用户邮箱（为空则报错——没有收件人来源的配置在保存时就该拒，
    ///   不能留到触发期打一条 WARN）
    /// - `wecom_robot` / `dingtalk_robot` → 群即收件人（to_addr 占位空串，dispatch 忽略）
    /// - `sms` → 明确不支持：告警链路没有"管理员手机号"这一来源
    pub(crate) async fn recipient_for(
        db: &DatabaseConnection,
        channel: &SysMsgChannelModel,
    ) -> Result<String, ServiceError> {
        match channel.channel_type.as_str() {
            "site" => Ok(ADMIN_USER_ID.to_string()),
            "email" => {
                let email = sys_user::Entity::find_by_id(ADMIN_USER_ID)
                    .one(db)
                    .await?
                    .and_then(|u| u.email)
                    .filter(|e| !e.trim().is_empty())
                    .ok_or_else(|| {
                        ServiceError::bad_request(&crate::tr!("error.alert.no_recipient"))
                    })?;
                Ok(email)
            }
            "sms" => Err(ServiceError::bad_request(&crate::tr!(
                "error.alert.channel_unsupported"
            ))),
            // 批次十八：IM 群机器人——群即收件人（to_addr 占位空串，dispatch 分支忽略）
            "wecom_robot" | "dingtalk_robot" => Ok(String::new()),
            _ => Err(ServiceError::bad_request(&crate::tr!(
                "error.msg.channel_type_invalid",
                channel_type = channel.channel_type.as_str()
            ))),
        }
    }
}

/// 单规则评估粗粒度结果
enum EvaluateOutcome {
    Fired,
    Skipped,
}

/// 数值展示：整数省小数位，其余保留两位
fn format_value(v: f64) -> String {
    if v.fract() == 0.0 && v.abs() < 1e9 {
        format!("{}", v as i64)
    } else {
        format!("{v:.2}")
    }
}

/// sysinfo 系统指标采集（同步阻塞，须在 spawn_blocking 中调用）
///
/// - cpu_usage：全局 CPU 使用率（两次采样取间隔均值，间隔 200ms）
/// - mem_usage：物理内存使用率
/// - disk_usage：全部挂载点中最大已用百分比
fn collect_system_metric(metric: AlertMetric) -> Result<f64, ServiceError> {
    use sysinfo::{Disks, System};

    // b414：此处的 `match &str` 曾是同一份清单的第二个副本（cpu/mem/disk 子集），
    // 现在按枚举穷尽匹配，未知值在类型层面不可能到达（调用方已 `parse`）。
    match metric {
        AlertMetric::CpuUsage => {
            let mut sys = System::new();
            sys.refresh_cpu_usage();
            std::thread::sleep(std::time::Duration::from_millis(200));
            sys.refresh_cpu_usage();
            Ok(sys.global_cpu_usage() as f64)
        }
        AlertMetric::MemUsage => {
            let mut sys = System::new();
            sys.refresh_memory();
            let total = sys.total_memory();
            if total == 0 {
                return Ok(0.0);
            }
            Ok(sys.used_memory() as f64 / total as f64 * 100.0)
        }
        AlertMetric::DiskUsage => {
            let disks = Disks::new_with_refreshed_list();
            let mut max_usage = 0.0f64;
            for disk in disks.list() {
                let total = disk.total_space();
                if total == 0 {
                    continue;
                }
                let used = total.saturating_sub(disk.available_space());
                let usage = used as f64 / total as f64 * 100.0;
                if usage > max_usage {
                    max_usage = usage;
                }
            }
            Ok(max_usage)
        }
        // 其余指标走 DB/共享态采集，不进本函数（调用方按枚举分派）。
        _ => Err(ServiceError::bad_request(&crate::tr!(
            "error.alert.metric_invalid"
        ))),
    }
}

// ==================== 调度任务函数（scheduler 挂载用） ====================

/// 执行一轮告警规则评估（调度器任务函数，cron 建议每 60s 一次）
///
/// 供 `scheduler/mod.rs` 内置 cron 任务闭包与 registry 任务函数复用
/// （挂载片段见任务报告——scheduler/mod.rs 为禁改公共注册文件，由主线程集成）。
/// 错误类型为 `Box<dyn Error + Send + Sync>`，与 `registry::TaskFn` 签名对齐
/// （R5-TYPE-19）；评估内部已逐规则容错，此处仅整体不可恢复错误（如启用规则
/// 列表查询失败）上抛，由调度器写入 job_log。
/// 一轮告警评估的**结局类型**（b412）。
///
/// 为什么不是 `String`：调度器要按"这一轮有没有真干活"决定日志级别。默认部署（无启用规则）
/// 每分钟一轮，照旧打 INFO 就是 **1440 行/天纯噪音**（同一文件里 `tokenRevocationCleanup`
/// 与 `webhookStaleConverge` 都已按"有工作才 info"处理，只有本任务例外）。
/// 若改用 `summary.contains("跳过")` 判断，就是把文案当判据——改一句文案判据即失效。
/// 一轮评估的统计（b414）。
///
/// 存在的理由：`failed` 必须能被上层看见。改造前失败只写日志、返回值只有
/// `(评估数, 触发数)` ⇒ 一行坏规则让"评估 3 条触发 0 条"与"评估 3 条失败 3 条"
/// 在摘要里**完全同形**（旧形态的静默正是靠这一点活下来的）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlertEvalStats {
    pub evaluated: usize,
    pub fired: usize,
    pub failed: usize,
}

impl AlertEvalStats {
    /// 本轮是否存在评估失败（有 ⇒ 摘要必须如实点名，不得只报"触发 0 条"）
    pub fn has_failure(self) -> bool {
        self.failed > 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertEvalOutcome {
    /// 无启用规则（默认状态）：本轮无事可做
    NoEnabledRules,
    /// `alert:evaluate` 闸满，本轮跳过（服务内已 WARN + 决策指标留痕，这里不重复刷屏）
    GateBusy,
    /// 实际评估 `rules` 条：触发 `fired` 条、失败 `failed` 条
    Evaluated {
        rules: usize,
        fired: usize,
        failed: usize,
    },
}

impl AlertEvalOutcome {
    /// 本轮是否产生了实际工作（调度器据此选日志级别：true ⇒ info，false ⇒ debug）
    pub fn did_work(self) -> bool {
        matches!(self, Self::Evaluated { .. })
    }

    /// 面向人的摘要（registry 手动执行页/日志共用，保持既有文案不变）
    pub fn message(self) -> String {
        match self {
            Self::NoEnabledRules => pick_owned(
                "无启用告警规则，本轮评估跳过".to_string(),
                "No enabled alert rules; evaluation skipped".to_string(),
            ),
            Self::GateBusy => pick_owned(
                alert_eval_busy_summary().to_string(),
                "alert:evaluate gate is full; this round is skipped and will retry next round \
                 (no rule is lost)"
                    .to_string(),
            ),
            Self::Evaluated {
                rules,
                fired,
                failed,
            } => {
                if failed == 0 {
                    pick_owned(
                        format!("评估告警规则 {rules} 条，触发 {fired} 条"),
                        format!("Evaluated {rules} alert rules, triggered {fired}"),
                    )
                } else {
                    // 失败必须进摘要：只报"触发 0 条"会让"全都评估失败"与"全都未命中"同形。
                    pick_owned(
                        format!(
                            "评估告警规则 {rules} 条，触发 {fired} 条，失败 {failed} 条（失败规则本轮不会触发，详见 WARN）"
                        ),
                        format!(
                            "Evaluated {rules} alert rules, triggered {fired}, {failed} failed \
                             (failed rules cannot fire this round; see WARN)"
                        ),
                    )
                }
            }
        }
    }
}

pub async fn alert_eval_once(
    db: DatabaseConnection,
    store: Arc<dyn SharedStore>,
    config: Arc<Settings>,
    ws_hub: Option<Arc<crate::state::WsHub>>,
) -> Result<AlertEvalOutcome, Box<dyn std::error::Error + Send + Sync>> {
    // b92 N-90-2：调度器与 registry 手动执行都走这里，必须与单条手动评估共用同一把闸。
    // 闸满 ⇒ 本轮跳过（下一分钟重试，规则不丢），但 WARN + 决策指标都要留痕——
    // 静默跳过会让"告警为什么没触发"永远查不到成因。
    let _gate = match crate::common::resource_gate::try_enter(
        crate::common::resource_gate::HeavyEntry::AlertEvaluate,
    ) {
        Ok(permit) => permit,
        Err(err) => {
            tracing::warn!(
                entry = crate::common::resource_gate::HeavyEntry::AlertEvaluate.label(),
                action = "alert_eval_once",
                code = err.code,
                error = %err.message,
                "告警评估闸已满：本轮跳过，下一轮重试（规则不丢）"
            );
            return Ok(AlertEvalOutcome::GateBusy);
        }
    };
    let service = match ws_hub {
        Some(ws_hub) => SysAlertService::new(db, store, config).with_ws_hub(ws_hub),
        None => SysAlertService::new(db, store, config),
    };
    let stats = service.evaluate_all().await?;
    if stats.evaluated == 0 {
        return Ok(AlertEvalOutcome::NoEnabledRules);
    }
    Ok(AlertEvalOutcome::Evaluated {
        rules: stats.evaluated,
        fired: stats.fired,
        failed: stats.failed,
    })
}

/// 闸满时的可行动文案（单测钉住：必须点名入口、说明会重试、并保证规则不丢）。
fn alert_eval_busy_summary() -> &'static str {
    "告警评估闸已满（alert:evaluate）：本轮跳过，下一轮重试（规则不丢）"
}

/// 注册 registry 任务函数（invoke_target = `alertEvalTask.run`）
///
/// 由 `scheduler/mod.rs::register_builtin_tasks` 调用（挂载片段见任务报告）；
/// 注册后可在「定时任务」管理页以 invoke_target 手动执行/验证。
/// 范式对齐 `cleanup_expired_logs`（db/config clone 进闭包，registry 覆盖式注册）。
pub fn register_alert_eval_task(
    db: DatabaseConnection,
    store: Arc<dyn SharedStore>,
    config: Arc<Settings>,
    ws_hub: Option<Arc<crate::state::WsHub>>,
) {
    crate::scheduler::registry::register_task(
        "alertEvalTask.run",
        Arc::new(move || {
            let db = db.clone();
            let store = store.clone();
            let config = config.clone();
            let ws_hub = ws_hub.clone();
            // 手动执行页展示的是人话摘要：结局类型 → `message()`（与自动调度同一份文案，
            // 避免两处各写一份）。b412 起结局是类型而非字符串，日志级别由调度器按
            // `did_work()` 判定。
            Box::pin(async move {
                alert_eval_once(db, store, config, ws_hub)
                    .await
                    .map(|outcome| outcome.message())
            })
        }),
    );
    tracing::info!("任务函数已注册: alertEvalTask.run（告警规则评估）");
}

// ==================== 单元测试 ====================

#[cfg(test)]
mod tests {
    use super::{
        AlertComparator, AlertEvalOutcome, AlertEvalStats, AlertMetric, alert_eval_busy_summary,
    };

    /// b412：评估结局必须能区分「有工作」与「空转」。
    ///
    /// 判据取类型语义而不是文案：`did_work()` 是调度器选日志级别的唯一依据，
    /// 若它恒 true ⇒ 默认部署继续每分钟刷 INFO（1440 行/天）；恒 false ⇒ 真触发时反而静默。
    /// 两个方向都断言，才是可证伪的判据。
    #[test]
    fn alert_eval_outcome_distinguishes_idle_from_work() {
        assert!(
            !AlertEvalOutcome::NoEnabledRules.did_work(),
            "无启用规则是空转（默认部署的常态，不得按 INFO 播报）"
        );
        assert!(
            !AlertEvalOutcome::GateBusy.did_work(),
            "闸满跳过是空转——服务内已 WARN + 决策指标留痕，调度器不必再刷一行"
        );
        assert!(
            AlertEvalOutcome::Evaluated {
                rules: 1,
                fired: 0,
                failed: 0
            }
            .did_work(),
            "评估过即有工作（本轮触发 0 条也算，否则规则长期不命中就永远看不到心跳）"
        );

        // 文案不得因改类型而漂移：闸满文案仍是可行动那条（点名入口 + 重试时机 + 不丢规则）
        let busy = AlertEvalOutcome::GateBusy.message();
        assert_eq!(
            busy,
            alert_eval_busy_summary(),
            "闸满摘要必须与单一事实源同源"
        );
        assert!(
            busy.contains("alert:evaluate") && busy.contains("下一轮") && busy.contains("规则不丢"),
            "闸满文案必须可行动，实际: {busy}"
        );
        // Evaluated / NoEnabledRules 走 i18n（zh/en 两档都可能），只断言与语言无关的事实
        let evaluated = AlertEvalOutcome::Evaluated {
            rules: 3,
            fired: 2,
            failed: 0,
        }
        .message();
        assert!(
            evaluated.contains('3') && evaluated.contains('2'),
            "评估摘要必须带上条数（否则日志看不出规模），实际: {evaluated}"
        );
        assert!(
            !AlertEvalOutcome::NoEnabledRules.message().is_empty(),
            "空转摘要不得为空——手动执行页要靠它说明为什么没动静"
        );
    }

    #[test]
    fn comparator_gt_lt() {
        assert!(AlertComparator::Gt.holds(5.0, 4.0));
        assert!(!AlertComparator::Gt.holds(4.0, 4.0), "gt 为严格大于");
        assert!(AlertComparator::Lt.holds(3.0, 4.0));
        assert!(!AlertComparator::Lt.holds(4.0, 4.0));
    }

    #[test]
    fn comparator_ge_le() {
        assert!(AlertComparator::Ge.holds(4.0, 4.0), "ge 含等号边界");
        assert!(AlertComparator::Le.holds(4.0, 4.0), "le 含等号边界");
        assert!(!AlertComparator::Ge.holds(3.9, 4.0));
        assert!(!AlertComparator::Le.holds(4.1, 4.0));
    }

    /// b414：未知比较器**不得**再被静默判为不命中。
    ///
    /// 改造前 `compare("==", 5.0, 4.0) == false` 是"防御式处理"，实际后果是：一条
    /// 绕过 API 写入的坏规则（直接改库 / 导入 / 旧版本数据）**永久不触发且无任何信号**。
    /// 现在类型层面无法表达未知比较器，未知值只能停在 `parse → None`，由评估入口显式报错。
    /// 判据双向：四个合法值必须解析成功（否则 `[]` 空清单也能让"拒绝"恒绿），
    /// 未知值必须 None（否则静默 false 会以另一种形态回来）。
    #[test]
    fn unknown_comparator_and_metric_are_rejected_not_silently_false() {
        for c in AlertComparator::ALL {
            assert_eq!(
                AlertComparator::parse(c.as_str()),
                Some(c),
                "合法比较器必须能解析回来（否则白名单形同空表）"
            );
        }
        for m in AlertMetric::ALL {
            assert_eq!(
                AlertMetric::parse(m.as_str()),
                Some(m),
                "合法指标必须能解析回来"
            );
        }
        for bad in ["==", "", "EQ", "eq", " gt", "gt "] {
            assert_eq!(
                AlertComparator::parse(bad),
                None,
                "非法比较器必须解析失败（大小写与空白都不放过）：{bad:?}"
            );
        }
        for bad in ["", "bogus_metric", "CPU_USAGE", "cpu_usage "] {
            assert_eq!(
                AlertMetric::parse(bad),
                None,
                "非法指标必须解析失败：{bad:?}"
            );
        }
        // 清单长度与枚举变体数一致：`ALL` 漏一项会让"校验通过但实现没有"
        assert_eq!(AlertComparator::names(), vec!["gt", "lt", "ge", "le"]);
        assert_eq!(
            AlertMetric::names().len(),
            AlertMetric::ALL.len(),
            "names() 必须与 ALL 同源"
        );
    }

    /// b414：失败规则必须在摘要里被点名，否则"评估 3 条失败 3 条"与"评估 3 条均未命中"
    /// 在日志与手动执行页上**完全同形**（旧形态的静默正是靠这一点活下来的）。
    #[test]
    fn evaluated_summary_reports_failures_distinctly() {
        let ok = AlertEvalOutcome::Evaluated {
            rules: 3,
            fired: 2,
            failed: 0,
        };
        let bad = AlertEvalOutcome::Evaluated {
            rules: 3,
            fired: 0,
            failed: 3,
        };
        assert_ne!(
            ok.message(),
            bad.message(),
            "存在失败时必须与全部成功不同形（否则静默失败无法被发现）"
        );
        assert!(
            bad.message().contains('3'),
            "失败条数必须出现在摘要里，实际: {}",
            bad.message()
        );
        // did_work 语义：有失败也算"这一轮有工作"，调度器据此用 info 播报（可视）
        assert!(bad.did_work(), "失败轮次必须被播报，不得降级成 debug");
        assert!(
            AlertEvalStats {
                evaluated: 3,
                fired: 0,
                failed: 3
            }
            .has_failure(),
            "失败轮次必须能被上层识别（否则摘要无法点名）"
        );
        assert!(
            !AlertEvalStats {
                evaluated: 3,
                fired: 1,
                failed: 0
            }
            .has_failure()
        );
    }

    /// b414 契约锁：前端下拉选项 / i18n 标签必须与后端枚举**集合相等**。
    ///
    /// 立案：`alert/index.vue` 的 `metricOptions` 注释写着"与后端 VALID_METRICS 白名单对齐"——
    /// 一句没有任何判据支撑的承诺。三份清单（白名单 / 实现 / 前端选项）任意两处漂移都无声：
    /// 前端多一项 ⇒ 用户选得到、保存 400；前端少一项 ⇒ 能力静默消失；标签缺失 ⇒ 下拉显示原始键。
    ///
    /// 独立仓构建（只 fork `stepby-axum`）时前端目录不存在——此时**跳过并说明**，
    /// 不把"没检查"伪装成"检查通过"。
    #[test]
    fn frontend_options_match_backend_allowlist() {
        let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let vue = manifest.join("../stepby-vue/src/views/monitor/alert/index.vue");
        if !vue.exists() {
            eprintln!(
                "跳过：未找到 {}（独立仓构建），前端契约由 monorepo 校验",
                vue.display()
            );
            return;
        }
        let src = std::fs::read_to_string(&vue).expect("读取 alert/index.vue 失败");
        let metric_vals = collect_option_values(&src, "metricOptions");
        let cmp_vals = collect_option_values(&src, "comparatorOptions");
        assert_eq!(
            metric_vals,
            AlertMetric::names(),
            "前端指标下拉必须与 AlertMetric::ALL 集合相等（顺序也一致）"
        );
        assert_eq!(
            cmp_vals,
            AlertComparator::names(),
            "前端比较器下拉必须与 AlertComparator::ALL 集合相等"
        );

        // i18n：每个指标/比较器都要有中文与英文标签，否则下拉里显示的是原始键
        for (lang, dir) in [("zh-CN", "zh-CN"), ("en-US", "en-US")] {
            let path = manifest.join(format!("../stepby-vue/src/i18n/locales/{dir}/monitor.ts"));
            if !path.exists() {
                eprintln!("跳过 {} 标签校验：未找到 {}", lang, path.display());
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("读取 monitor.ts 失败");
            for name in AlertMetric::names() {
                assert!(
                    text.contains(&format!("{name}:")),
                    "{lang} 缺少指标标签 alert.metric.{name}（下拉会显示原始键）"
                );
            }
            for name in AlertComparator::names() {
                assert!(
                    text.contains(&format!("{name}:")),
                    "{lang} 缺少比较器标签 alert.comparator.{name}"
                );
            }
        }
    }

    /// b414 形状锁：评估失败必须"逐条 debug + 每轮一行聚合 WARN"，且失败计数不可丢。
    ///
    /// 三个可证伪方向：
    /// ① 失败计数必须真的自增（删掉 `failed += 1` ⇒ 摘要永远报"失败 0 条"，回到静默）；
    /// ② 逐条明细不得再走 `error!`（坏规则 N 条 = N 行/分钟，把运维噪音化后真故障被淹）；
    /// ③ 聚合行必须有点名上界（`ALERT_EVAL_FAILURE_SAMPLES`），否则换汤不换药。
    #[test]
    fn evaluate_all_aggregates_failures_and_keeps_detail_at_debug() {
        let src = include_str!("sys_alert_service.rs");
        let body = crate::common::prod_scan::fn_body(src, "pub async fn evaluate_all(")
            .expect("evaluate_all 必须存在且花括号闭合");
        assert_eq!(
            body.matches("failed += 1").count(),
            1,
            "失败计数必须恰好一处自增（删掉它 ⇒ 摘要恒报 0 条失败，静默失败回归）"
        );
        assert!(
            body.contains("AlertEvalStats") && body.contains("failed,"),
            "统计结构必须把 failed 交给上层，不得只留在日志里"
        );
        assert!(
            !body.contains("tracing::error!"),
            "逐条失败不得再用 error!（按规则数刷屏会把真故障淹没）"
        );
        assert!(
            body.contains("tracing::warn!") && body.contains("ALERT_EVAL_FAILURE_SAMPLES"),
            "必须有每轮一行聚合 WARN，且点名条数有上界"
        );
    }

    /// 从 `const xxxOptions = computed(() => [ { value: 'a' }, ... ])` 里按顺序抽 `value` 字面量。
    fn collect_option_values(src: &str, name: &str) -> Vec<String> {
        let start = src
            .find(&format!("const {name}"))
            .unwrap_or_else(|| panic!("找不到 {name} 定义（前端改名后契约锁必须同步）"));
        let tail = &src[start..];
        let end = tail.find("])").unwrap_or(tail.len());
        let block = &tail[..end];
        let mut out = Vec::new();
        let mut rest = block;
        while let Some(i) = rest.find("{ value: '") {
            let after = &rest[i + "{ value: '".len()..];
            let Some(j) = after.find('\'') else { break };
            out.push(after[..j].to_string());
            rest = &after[j..];
        }
        out
    }

    /// b92 N-90-2：定时/registry 评估必须与手动评估共用 `alert:evaluate` 闸，
    /// 且取闸要排在真正评估之前（否则"闸满时整表评估照常开始"）。
    #[test]
    fn alert_eval_once_takes_the_gate_before_evaluating() {
        fn gate_before_work(src: &str) -> bool {
            match (src.find("try_enter("), src.find("service.evaluate_all()")) {
                (Some(gate), Some(work)) => gate < work,
                _ => false,
            }
        }

        let text = crate::common::prod_scan::prod_file(
            "src/service/sys_alert_service.rs",
            &crate::common::prod_scan::Scan::default(),
        )
        .text();
        let start = text
            .find("pub async fn alert_eval_once(")
            .expect("alert_eval_once 被删了 ⇒ 定时告警评估链路断裂");
        let body = &text[start..];
        let body = &body[..body
            .find("\n}\n")
            .expect("alert_eval_once 函数体边界找不到（本锁的对照失效）")];

        assert!(
            body.contains("try_enter(") && body.contains("HeavyEntry::AlertEvaluate"),
            "评估入口必须取 alert:evaluate 闸"
        );
        assert!(
            body.contains("let _gate ="),
            "许可必须在整个评估轮次内持有（`let _ =` 会立即释放，等于没限流）"
        );
        assert!(
            gate_before_work(body),
            "取闸必须排在 service.evaluate_all() 之前，否则闸满时整表评估已经开始"
        );
        // 顺序反例必须能被同一条纯函数抓到
        assert!(
            !gate_before_work("service.evaluate_all().await; try_enter(AlertEvaluate);"),
            "顺序反例不得被误判为合规"
        );

        let summary = alert_eval_busy_summary();
        assert!(
            summary.contains("alert:evaluate")
                && summary.contains("下一轮")
                && summary.contains("规则不丢"),
            "闸满文案必须可行动（点名入口 + 重试时机 + 不丢规则），实际: {summary}"
        );
    }

    /// b150 评审 B1 的形状锁：**配置期校验与触发期发送必须是同一条解析**，且校验排在写库之前。
    ///
    /// 立的案（两半，各自都真实发生过）：
    /// 1. `add`/`edit` 曾完全不校验通知目标 ⇒ 悬空 ID 200 落库，直到某次触发才在评估侧打一条
    ///    WARN 跳过发送——界面写着"已配通知"而实际永久漏通知，且没有任何人能看到那条 WARN。
    /// 2. `notify()` 曾传 `channel_code: None`，实际投递走模板自带的默认渠道 ⇒ 规则上那个
    ///    "通知渠道"只决定收件人形状。渠道选 email、模板默认 site 时 `to_addr` 是邮箱串，
    ///    `dispatch("site")` 里 `parse::<i64>()` 失败后 `return Ok(())` ⇒ 发送日志记
    ///    status='0'（成功）而没有任何人收到——日志与界面同时说谎。
    ///
    /// 这两半各自都能"测试通过"（第一条只测了端点返回码，第二条当时根本没有判据），
    /// 所以这一族由四条腿钉住，且**顺序**与**同源**都必须是被判的对象：
    /// ① add / edit 都在构造 ActiveModel **之前**调用校验（写一半再报错等于没校验）；
    /// ② 校验体只委托给 `resolve_notify_route`，不自己写一份"存不存在"；
    /// ③ 该解析四条腿齐（模板按 ID 剔软删 / 渠道按 ID 剔软删 / 发送侧判定 / 收件人来源），
    ///    且**配对判定排在收件人之前**、后续字段只取判定返回的那两行——b150 收口实测缺陷；
    /// ④ 发送体必须带规则配置的渠道，`channel_code: None` 这一形状不得再出现。
    #[test]
    fn notify_targets_share_one_resolution_and_gate_the_write() {
        let text = crate::common::prod_scan::prod_file(
            "src/service/sys_alert_service.rs",
            &crate::common::prod_scan::Scan::default(),
        )
        .text();
        // 代码形状一律读**掩码**文本（注释与字符串里的字面量不参与判定），而**文案键**读原文——
        // 那三枚 i18n 键本身就是字符串字面量，掩码会把它们折白。两种输入各有归属：
        // 混用要么让"给这段代码写一句注释"变成假红，要么让文案键永远取不到。
        let code = crate::common::prod_scan::masked_body_source(&text);
        assert_eq!(
            code.len(),
            text.len(),
            "掩码必须逐字节等长，否则 fn_body 的偏移会切错位置"
        );

        /// 「校验排在写库之前」的纯判据：两个偏移都在，且校验在前。
        fn validated_before_write(body: &str) -> bool {
            match (
                body.find("validate_notify_targets("),
                body.find("AlertRuleActiveModel {"),
            ) {
                (Some(check), Some(write)) => check < write,
                // 取不到任何一侧都算失败：缺校验 = 本批缺陷；缺写库锚点 = 形状改名，
                // 判据不得把"看不见"读成"合规"（AGENTS ⑧ 那一族）。
                _ => false,
            }
        }

        /// 「租户配对判定排在收件人取值之前」的纯判据——与上面同形，判的是**顺序**而不是
        /// "两处都出现过调用"：收件人若取自配对判定**之前**的那一行，界面上那句话就读的是
        /// "按 ID 取来的那一次查询"，而投递用的是按 code 收窄后的**第二次查询**——两次取行
        /// 今天恰好同一行，唯一依据是 code 列全局 UNIQUE（由
        /// `code_columns_are_globally_unique_in_migrated_schema` 钉住），而不是代码路径。
        fn paired_before_recipient(body: &str) -> bool {
            match (
                body.find("resolve_send_targets("),
                body.find("recipient_for("),
            ) {
                (Some(pair), Some(recipient)) => pair < recipient,
                _ => false,
            }
        }

        for name in ["pub async fn add(", "pub async fn edit("] {
            let body = crate::common::prod_scan::fn_body(&code, name)
                .unwrap_or_else(|| panic!("{name} 必须存在且花括号闭合"));
            assert!(
                validated_before_write(&body),
                "{name} 必须在校验通知目标之后才构造 ActiveModel——先写后判会把坏配置留在库里"
            );
        }
        // 顺序反例必须被同一条纯函数抓到（否则这条判据是"两处都出现过调用"的别名）
        assert!(
            !validated_before_write(
                "AlertRuleActiveModel { id }; validate_notify_targets(a, b).await?;"
            ),
            "反例不得被误判为合规"
        );
        assert!(
            !validated_before_write("AlertRuleActiveModel { id };"),
            "整条校验被删掉时不得读成通过"
        );

        // ② 校验体只委托，不自己再写一份引用检查
        let v = crate::common::prod_scan::fn_body(&code, "async fn validate_notify_targets(")
            .expect("validate_notify_targets 必须存在");
        assert!(
            v.contains("resolve_notify_route("),
            "配置期必须走与发送期同一条解析（两份实现必然漂，AGENTS ㉘）"
        );
        for second_copy in ["find_by_id(", "::Entity::find()", "sql("] {
            assert!(
                !v.contains(second_copy),
                "校验体不得另起一份查询——那正是本批立案的第二份实现：命中 {second_copy}"
            );
        }

        // ③ 四条腿齐
        let r = crate::common::prod_scan::fn_body(&code, "async fn resolve_notify_route(")
            .expect("resolve_notify_route 必须存在");
        assert_eq!(
            r.matches("find_active_by_id(").count(),
            2,
            "模板与渠道各一条「剔软删按 ID 取行」，缺一侧就回到\"这一行存在但已停用/软删\""
        );
        assert!(
            r.contains("recipient_for(") && r.contains("resolve_send_targets("),
            "收件人来源与发送侧判定都必须在同一条解析里（sms 这类\"没有收件人来源\"必须配置期就拒）"
        );
        assert!(
            paired_before_recipient(&r),
            "「按 code + 模板租户收窄」必须排在收件人取值之前——改造前收件人取自配对判定之前的那一行，
             界面显示的行与投递的行由两次独立查询给出，一致性只剩「DDL 恰好全局唯一」这条没被钉住的假设"
        );
        // 收件人与路由字段只能取判定**返回**的那两行；取自"按 ID 取来的那一行"就是本批立案的形状
        assert!(
            !r.contains("recipient_for(&self.db, &by_id_channel"),
            "收件人必须由配对后的渠道决定（`&by_id_channel` 正是缺陷形状：读的行与投递的行不是同一行）"
        );
        for discarded in [
            "channel_code: by_id_channel",
            "template_code: by_id_template",
        ] {
            assert!(
                !r.contains(discarded),
                "解析返回的两行才是投递真正消费的行；路由里出现 {discarded} 等于把判定结果丢掉"
            );
        }
        // 正向腿：路由必须把配对判定返回的**两行**整体带走（结构体字段声明也在这条函数体之后，
        // 这里按 NotifyRoute 的字段文本判）。缺这条，上面的两支否定面会退化成恒真——
        // "把字段名改掉"这种合法重构（变异 B4）恰好能把否定面全部洗掉。
        let route_struct = code
            .find("struct NotifyRoute {")
            .map(|i| &code[i..i + 400])
            .unwrap_or_default();
        for sourced in [
            "template: SysMsgTemplateModel",
            "channel: SysMsgChannelModel",
        ] {
            assert!(
                route_struct.contains(sourced),
                "NotifyRoute 必须持有配对判定返回的两行（缺 {sourced} ⇒ 调用点只能按 code 再查一次）"
            );
        }
        for loose_code in ["channel_code: String", "template_code: String"] {
            assert!(
                !route_struct.contains(loose_code),
                "路由里出现裸编码字段 {loose_code} 就是「第二次按 code 取行」的入口"
            );
        }
        // 反例必须被同一条纯函数抓到，否则"顺序"这条判据是"两个调用都在体内"的别名
        assert!(
            !paired_before_recipient("recipient_for(&self.db, c); resolve_send_targets(a).await?;"),
            "收件人排在配对判定之前不得读成合规"
        );
        assert!(
            !paired_before_recipient("resolve_send_targets(a).await?;"),
            "整条收件人取值被删掉时不得读成通过"
        );
        assert!(
            r.contains("if e.code >= 500"),
            "存储故障不得被折成\"你填错了\"——4xx 归一成 400、5xx 原样上抛是这条解析的语义"
        );

        // ④ 发送体：渠道取规则配置的那一条
        let n = crate::common::prod_scan::fn_body(&code, "async fn notify(")
            .expect("notify 必须存在（评估引擎唯一发送出口）");
        // 文案键是**字符串字面量**，掩码会把它们折白 ⇒ 那一支单独读原文（两种输入各有归属）。
        let n_raw = crate::common::prod_scan::fn_body(&text, "async fn notify(")
            .expect("notify 必须存在（文案键那一支读原文）");
        assert!(
            n.contains("resolve_notify_route("),
            "触发期必须走同一条解析，否则校验通过的链路仍可能在发送时换一条"
        );
        assert!(
            n.contains("channel_code: Some("),
            "必须把规则配置的渠道交给发送侧（b150 前的缺陷形状是 None ⇒ 实际投递走模板默认渠道）"
        );
        // 投递腿：触发期必须把配置期解析出的**那两行**交给 send_resolved，而不是再走一次
        // 按 code 的解析。摘掉这一腿，"校验过的行 == 投递的行"就重新变成 DDL 假设。
        assert!(
            n.contains("send_resolved(dto, route.template, route.channel"),
            "触发期必须消费配置期返回的两行（缺它 ⇒ 投递会第二次按 code 取行）"
        );
        // b332（b325 C-2 同族）：resolve_notify_route 的 Err 臂在 claim_fire 已推进后
        // 若只 WARN 不落库，静默期内通知永久丢失且无痕。必须落一条 status='2' 待重试行。
        assert!(
            n.contains("record_unresolved_failure("),
            "通知链路解析失败必须先落待重试行再返回（否则静默期内永久漏通知，b325 C-2 同族）"
        );
        assert!(
            !n.contains(".send(dto"),
            "发送体不得再调 `send`——那正是第二次解析的入口（本批改造前的形状）"
        );
        assert!(
            !n.contains("channel_code: None"),
            "`channel_code: None` 就是本批立案的那个形状，不得再出现在发送体里"
        );
        // 结局必须三分：送达 / 投递失败待重试 / 发送报错，各自文案不同
        for key in [
            "alert.evaluate.notify_unavailable",
            "alert.evaluate.notify_send_failed",
            "alert.evaluate.notify_queued_for_retry",
        ] {
            assert!(
                n_raw.contains(key),
                "触发期失败必须有可归因的独立结局：缺 {key}"
            );
        }
        assert!(
            n.contains("MSG_SEND_LOG_DELIVERED"),
            "只有发送日志记'投递成功'才允许返回 None（无补充说明）"
        );
    }

    /// b343：告警通知失败待重试行必须落真实 channel/template code，才能"配置修好后重试"。
    /// 旧实现落 `id:{id}` 当 code，重试按 code 查不到 ⇒ 永远失败。守卫钉住两处 code
    /// 由 find_by_ids 取真实值（id: 只作物理删除时的诊断兜底）。
    #[test]
    fn unresolved_failure_logs_use_real_codes() {
        // 用原文而非 masked 文本：本判据按"立案注释 → 调用点"的相对位置取窗，
        // 原文上调用点(727) 早于测试段(1346+)，字符串字面量不会抢先命中。
        let src = include_str!("sys_alert_service.rs");
        let at = src
            .find("record_unresolved_failure(")
            .expect("必须有待重试行落库调用");
        // 调用点之前的窗口：应包含两次 find_by_ids 取真实 code
        // （窗口从立案注释起，覆盖 WARN 分支后仍 ≥800 字符）
        let win_start = src[..at]
            .rfind("// b343：待重试行必须落")
            .expect("取 code 段的立案注释必须在调用点之前");
        let window = &src[win_start..at];
        assert!(
            window.len() >= 800,
            "采集面塌缩（窗口 {} 字符）",
            window.len()
        );
        assert!(
            window.contains("template_repo") && window.contains("find_by_ids"),
            "template code 必须由 find_by_ids 取真实值"
        );
        assert!(
            window.contains("channel_repo") && window.matches("find_by_ids").count() >= 2,
            "channel code 必须由 find_by_ids 取真实值"
        );
        // 绑定形态计数：真实 code 缺失（物理删除）时的 id: 兜底必须恰好挂在两处
        // find_by_ids 链的 unwrap_or_else 上——少于 2 说明有人把兜底换成了静默空串
        //（该行重试将永远失败且无诊断线索），多于 2 说明出现了第二份伪 code 写入点。
        assert_eq!(
            window
                .matches(".unwrap_or_else(|| format!(\"id:{id}\")),")
                .count(),
            2,
            "id: 兜底必须恰好挂在两处 find_by_ids 链上（少=静默丢 code，多=第二份伪 code 写入点）"
        );
    }

    /// b350 形状锁：告警规则编辑不得回写评估引擎列（last_fired_at / created_at）。
    ///
    /// 立案：`last_fired_at: Set(existed.last_fired_at)` 把"读行之后"评估引擎刚写的
    /// 时间戳盖回读行旧值 ⇒ 静默期窗口失效，同一告警在静默期内重复投递。编辑面只
    /// Set 自己拥有的列；引擎列归评估引擎所有。
    #[test]
    fn edit_does_not_write_back_engine_owned_columns() {
        let src = include_str!("sys_alert_service.rs");
        let start = src.find("pub async fn edit(").expect("edit 必须存在");
        let end = src[start..]
            .find("pub async fn change_enabled(")
            .expect("edit 与 change_enabled 的边界必须存在")
            + start;
        let body = &src[start..end];
        assert!(
            !body.contains("last_fired_at: Set("),
            "编辑不得显式回写 last_fired_at（静默期窗口失效 → 重复投递）"
        );
        assert!(
            !body.contains("created_at: Set("),
            "编辑不得回写 created_at（首建时点归创建路径所有）"
        );
    }

    /// b562：启停日志必须打印切换后的目标状态，不能打印 existed.enabled 旧值。
    #[test]
    fn change_enabled_logs_target_state_not_old_state() {
        let src = include_str!("sys_alert_service.rs");
        let start = src
            .find("pub async fn change_enabled(")
            .expect("change_enabled 必须存在");
        let end = src[start..]
            .find("pub async fn remove(")
            .expect("change_enabled 与 remove 的边界必须存在")
            + start;
        let body = &src[start..end];
        assert!(
            body.contains("let next_enabled = dto.enabled.clone();"),
            "必须在移动 dto.enabled 前保存目标状态供日志使用"
        );
        assert!(body.contains("next_enabled,"), "日志必须输出 next_enabled");
        assert!(
            !body.contains("existed.enabled.as_deref()"),
            "日志不得再打印 existed.enabled 旧值"
        );
    }

    /// b485：告警导出必须复现列表排序。
    ///
    /// 反例：页面按名称升序展示，导出固定 id DESC ⇒ 文件行序与屏幕不同。
    /// 三种名称与写入顺序刻意错开，确保默认 id DESC 与 name ASC 得到不同序列。
    #[tokio::test]
    async fn export_rules_honours_sort_whitelist() {
        use crate::entity::sys_alert_rule::{ActiveModel, Entity as AlertEntity};
        use crate::shared_store::{LocalStore, SharedStore};
        use sea_orm::{EntityTrait, Set};
        use std::sync::Arc;

        let db = crate::repository::test_support::migrated_db()
            .await
            .unwrap();
        for (id, name) in [(99001_i64, "zeta"), (99002, "alpha"), (99003, "mu")] {
            AlertEntity::insert(ActiveModel {
                id: Set(id),
                name: Set(name.to_string()),
                metric: Set("login_failed_5m".to_string()),
                comparator: Set("gt".to_string()),
                threshold: Set(1.0),
                silent_minutes: Set(30),
                notify_channel_id: Set(None),
                notify_template_id: Set(None),
                enabled: Set(Some("1".to_string())),
                last_fired_at: Set(None),
                created_at: Set(None),
                updated_at: Set(None),
            })
            .exec(&db)
            .await
            .unwrap();
        }

        let store: Arc<dyn SharedStore> = Arc::new(LocalStore::new(db.clone()));
        let config_path = format!("{}/config/config.toml", env!("CARGO_MANIFEST_DIR"));
        let config = Arc::new(crate::config::settings::Settings::from_file(&config_path).unwrap());
        let service = super::SysAlertService::new(db, store, config);

        let rows = service
            .export_rules(super::AlertRuleQueryDto {
                page_num: 1,
                page_size: 10,
                order_by_column: Some("name".to_string()),
                is_asc: Some("asc".to_string()),
                name: None,
                metric: None,
                enabled: None,
            })
            .await
            .unwrap();

        let names: Vec<&str> = rows.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["alpha", "mu", "zeta"],
            "导出必须按请求的 name ASC 排序（默认 id DESC 会得到 mu/alpha/zeta）"
        );
    }

    /// b570 形状锁：告警规则管理写共用写闸（add/edit 固定锁序 alert -> msg）、
    /// 编辑/启停走 updated_at 快照 CAS、删除校验影响行数、评估 claim_fire 带启用态与
    /// 配置版本守卫且不写 updated_at；消息侧阻断被告警引用的渠道/模板删除与模板换渠道。
    #[test]
    fn alert_rule_writes_use_guards_cas_and_notify_reference_locks() {
        let raw = include_str!("sys_alert_service.rs");
        let prod = &raw[..raw.find("\n#[cfg(test)]\nmod tests {").unwrap()];
        fn slice<'a>(src: &'a str, name: &str) -> &'a str {
            let needle = format!(" async fn {name}(");
            let at = src
                .find(&needle)
                .unwrap_or_else(|| panic!("{name} 必须存在"));
            let rest = &src[at + needle.len()..];
            let end = ["\n    pub async fn ", "\n    async fn ", "\n    fn "]
                .iter()
                .filter_map(|m| rest.find(m))
                .min()
                .unwrap_or(rest.len());
            &rest[..end]
        }
        let rule_guard = "write_guard::acquire_alert_rule_refs(&self.store)";
        let msg_guard = "write_guard::acquire_msg_channel_refs(&self.store)";

        for name in ["add", "edit"] {
            let b = slice(prod, name);
            let rg = b
                .find(rule_guard)
                .unwrap_or_else(|| panic!("{name} 未抢告警规则写闸"));
            let mg = b
                .find(msg_guard)
                .unwrap_or_else(|| panic!("{name} 未抢消息引用闸"));
            let val = b
                .find("validate_notify_targets(")
                .unwrap_or_else(|| panic!("{name} 缺少目标校验锚点"));
            assert!(rg < mg, "{name} 锁序必须固定 alert_rule -> msg_channel");
            assert!(mg < val, "{name} 消息引用闸必须早于目标校验");
        }

        let edit = slice(prod, "edit");
        for needle in [
            "snapshot_updated_at",
            "SysAlertRule::update_many()",
            "AlertRuleColumn::UpdatedAt.eq(t)",
            "AlertRuleColumn::UpdatedAt.is_null()",
            "changed.rows_affected != 1",
            "error.alert.conflict",
        ] {
            assert!(edit.contains(needle), "edit 缺少 CAS/冲突锚点: {needle}");
        }
        assert!(
            !edit.contains("update_conn(txn") && !edit.contains("update_conn(&txn"),
            "edit 不得回退为无条件 update_conn"
        );

        let toggle = slice(prod, "change_enabled");
        let g = toggle
            .find(rule_guard)
            .expect("change_enabled 必须抢告警规则写闸");
        let read = toggle
            .find("find_by_id_conn(")
            .expect("change_enabled 需有事务内读取锚点");
        assert!(g < read, "change_enabled 抢闸必须早于读库");
        for needle in [
            "snapshot_updated_at",
            "AlertRuleColumn::UpdatedAt.eq(t)",
            "AlertRuleColumn::UpdatedAt.is_null()",
            "changed.rows_affected != 1",
            "error.alert.conflict",
        ] {
            assert!(
                toggle.contains(needle),
                "change_enabled 缺少 CAS/冲突锚点: {needle}"
            );
        }
        assert!(
            !toggle.contains("update_conn(txn"),
            "change_enabled 不得回退为无条件 update_conn"
        );

        let remove = slice(prod, "remove");
        let g = remove.find(rule_guard).expect("remove 必须抢告警规则写闸");
        let read = remove.find("find_by_ids(").expect("remove 需有读取锚点");
        assert!(g < read, "remove 抢闸必须早于读库");
        assert!(
            remove.contains("delete_by_ids_conn")
                && remove.contains("deleted.rows_affected != expected")
                && remove.contains("error.alert.rule_not_found"),
            "remove 必须校验实际删除行数并在不足时返回 404 回滚"
        );
        assert!(
            remove.find("delete_by_ids_conn").unwrap() < remove.find("audit_delete(").unwrap(),
            "remove 必须先删后写审计，避免删失败仍写审计"
        );

        let eval = slice(prod, "evaluate_rule_detailed");
        assert!(
            eval.contains("claim_fire(rule.id, rule.updated_at,"),
            "评估必须把快照版本传给 claim_fire"
        );
        assert!(
            eval.contains("error.alert.stale") || eval.contains("alert.evaluate.stale"),
            "旧快照放弃触发必须返回专门文案"
        );

        let repo = include_str!("../repository/sys_alert_rule.rs");
        let claim = &repo[repo
            .find("pub async fn claim_fire(")
            .expect("claim_fire 必须存在")..];
        assert!(
            claim.contains("Column::Enabled.eq(\"1\")")
                && claim.contains("expected_updated_at")
                && claim.contains("Column::UpdatedAt.eq(t)")
                && claim.contains("Column::UpdatedAt.is_null()"),
            "claim_fire 必须校验启用态与快照 updated_at"
        );
        assert!(
            !claim.contains("col_expr(Column::UpdatedAt"),
            "claim_fire 不得再写 updated_at（会与管理 CAS/快照冲突）"
        );
        assert!(repo.contains("find_by_notify_channel_ids"));
        assert!(repo.contains("find_by_notify_template_ids"));

        let msg = include_str!("sys_msg_service.rs");
        let del_channel = slice(msg, "delete_channel");
        assert!(
            del_channel.contains("find_by_notify_channel_ids")
                && del_channel.contains("error.msg.channel_in_use_by_alert"),
            "delete_channel 必须阻断被告警规则引用的渠道"
        );
        let del_tpl = slice(msg, "delete_template");
        assert!(
            del_tpl.contains("find_by_notify_template_ids")
                && del_tpl.contains("error.msg.template_in_use_by_alert"),
            "delete_template 必须阻断被告警规则引用的模板"
        );
        let edit_tpl = slice(msg, "edit_template");
        assert!(
            edit_tpl.contains("find_by_notify_template_ids")
                && edit_tpl.contains("error.msg.template_channel_locked_by_alert"),
            "edit_template 换渠道前必须检查告警引用"
        );

        let wg = include_str!("../common/write_guard.rs");
        assert!(wg.contains("pub fn alert_rule_refs_key() -> String"));
        assert!(wg.contains("pub async fn acquire_alert_rule_refs("));
        let zh = include_str!("../../locales/zh-CN.yml");
        let en = include_str!("../../locales/en-US.yml");
        assert!(
            zh.contains("conflict: 告警规则已被其他操作修改或删除")
                && en.contains("conflict: The alert rule was modified or deleted"),
            "告警冲突文案必须中英文齐备"
        );
        assert!(
            zh.contains("stale: 规则在评估期间已被修改")
                && en.contains("stale: The rule was modified, disabled, or deleted"),
            "评估旧快照文案必须中英文齐备"
        );
        for key in [
            "channel_in_use_by_alert",
            "template_in_use_by_alert",
            "template_channel_locked_by_alert",
        ] {
            assert!(
                zh.contains(key) && en.contains(key),
                "告警引用阻断文案必须中英文齐备: {key}"
            );
        }
    }

    /// b570 真迁移库回归：告警规则编辑 CAS、claim_fire 版本/启用守卫、
    /// 被告警引用的渠道/模板禁止删除与模板换渠道、解绑后可删、删除审计幂等。
    #[tokio::test]
    async fn alert_rule_cas_claim_guard_and_notify_reference_lifecycle_work_on_migrated_db() {
        use crate::entity::sys_alert_rule::{Column as AlertCol, Entity as AlertEntity};
        use crate::entity::sys_audit_change::{Column as AuditCol, Entity as AuditEntity};
        use crate::entity::sys_msg_channel::ActiveModel as ChannelActive;
        use crate::entity::sys_msg_template::ActiveModel as TemplateActive;
        use crate::shared_store::{LocalStore, SharedStore};
        use sea_orm::{
            ActiveModelTrait, ColumnTrait, EntityTrait, PaginatorTrait, QueryFilter, Set,
            sea_query::Expr,
        };
        use std::sync::Arc;

        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let store: Arc<dyn SharedStore> = Arc::new(LocalStore::new(db.clone()));
        let config_path = format!("{}/config/config.toml", env!("CARGO_MANIFEST_DIR"));
        let config = Arc::new(crate::config::settings::Settings::from_file(&config_path).unwrap());
        let svc = super::SysAlertService::new(db.clone(), store.clone(), config.clone());
        let now = crate::common::datetime::now_naive();
        let channel_id = 570101_i64;
        let template_id = 570102_i64;
        ChannelActive {
            tenant_id: Set(0),
            channel_id: Set(channel_id),
            channel_name: Set("b570 site".into()),
            channel_code: Set("b570_site".into()),
            channel_type: Set("site".into()),
            config_json: Set(None),
            status: Set(Some("0".into())),
            create_by: Set(Some("b570".into())),
            create_time: Set(Some(now)),
            update_by: Set(Some("b570".into())),
            update_time: Set(Some(now)),
            remark: Set(None),
            del_flag: Set(Some("0".into())),
        }
        .insert(&db)
        .await
        .expect("插入站点渠道");
        TemplateActive {
            tenant_id: Set(0),
            template_id: Set(template_id),
            template_name: Set("b570 tpl".into()),
            template_code: Set("b570_tpl".into()),
            channel_code: Set("b570_site".into()),
            template_subject: Set("b570 {{title}}".into()),
            template_content: Set("b570 {{content}}".into()),
            sms_template_code: Set(None),
            status: Set(Some("0".into())),
            create_by: Set(Some("b570".into())),
            create_time: Set(Some(now)),
            update_by: Set(Some("b570".into())),
            update_time: Set(Some(now)),
            remark: Set(None),
            del_flag: Set(Some("0".into())),
        }
        .insert(&db)
        .await
        .expect("插入消息模板");

        let make_add =
            |name: &str, channel: Option<i64>, template: Option<i64>| -> super::AlertRuleAddDto {
                super::AlertRuleAddDto {
                    name: name.into(),
                    metric: "login_failed_5m".into(),
                    comparator: "gt".into(),
                    threshold: 1.0,
                    silent_minutes: 30,
                    notify_channel_id: channel,
                    notify_template_id: template,
                    enabled: "1".into(),
                }
            };
        let simple = svc
            .add(make_add("b570 simple", None, None), "b570")
            .await
            .expect("新增无通知规则");
        let targeted = svc
            .add(
                make_add("b570 targeted", Some(channel_id), Some(template_id)),
                "b570",
            )
            .await
            .expect("新增带通知规则");

        // 被告警规则引用的渠道/模板禁止删除；模板也不能切走渠道
        let blocked = svc
            .msg_service
            .delete_channel(vec![channel_id], 0, Some(1), "b570")
            .await
            .expect_err("被告警引用的渠道不可删");
        assert_eq!(blocked.code, 400);
        assert!(
            blocked.message.contains("b570 site") && blocked.message.contains("b570 targeted"),
            "阻断文案必须点名渠道与告警规则: {}",
            blocked.message
        );
        let blocked = svc
            .msg_service
            .delete_template(vec![template_id], 0, Some(1), "b570")
            .await
            .expect_err("被告警引用的模板不可删");
        assert_eq!(blocked.code, 400);
        assert!(
            blocked.message.contains("b570 tpl") && blocked.message.contains("b570 targeted"),
            "阻断文案必须点名模板与告警规则: {}",
            blocked.message
        );
        let edit_tpl_dto = |channel_code: Option<&str>, subject: &str| {
            crate::service::sys_msg_service::TemplateEditDto {
                template_id,
                template_name: "b570 tpl".into(),
                template_code: "b570_tpl".into(),
                channel_code: channel_code.map(str::to_string),
                template_subject: subject.into(),
                template_content: "b570 {{content}}".into(),
                sms_template_code: None,
                status: Some("0".into()),
                remark: None,
            }
        };
        let locked = svc
            .msg_service
            .edit_template(
                edit_tpl_dto(Some("b570_other"), "b570 {{title}}"),
                "b570",
                0,
            )
            .await
            .expect_err("被告警引用的模板不可更换所属渠道");
        assert_eq!(locked.code, 400);
        assert!(
            locked.message.contains("b570 tpl") && locked.message.contains("b570 targeted"),
            "模板换渠道阻断文案必须点名模板与告警规则: {}",
            locked.message
        );
        // 不改渠道的普通编辑（内容/主题）不应被过度阻断
        let normal_edit = svc
            .msg_service
            .edit_template(
                edit_tpl_dto(Some("b570_site"), "b570 edited {{title}}"),
                "b570",
                0,
            )
            .await
            .expect("被告警引用但未换渠道的模板仍可编辑正文");
        assert_eq!(normal_edit.template_subject, "b570 edited {{title}}");

        // 编辑 CAS：拨旧 updated_at，成功后快照推进
        let old = chrono::NaiveDateTime::parse_from_str("2020-01-01 00:00:00", "%Y-%m-%d %H:%M:%S")
            .expect("构造旧时间");
        AlertEntity::update_many()
            .col_expr(AlertCol::UpdatedAt, Expr::value(Some(old)))
            .filter(AlertCol::Id.eq(simple.id))
            .exec(&db)
            .await
            .expect("拨旧 updated_at");
        let edited = svc
            .edit(
                super::AlertRuleEditDto {
                    id: simple.id,
                    name: "b570 simple edited".into(),
                    metric: "login_failed_5m".into(),
                    comparator: "gt".into(),
                    threshold: 2.0,
                    silent_minutes: 30,
                    notify_channel_id: None,
                    notify_template_id: None,
                    enabled: "1".into(),
                },
                "b570",
            )
            .await
            .expect("编辑存活告警规则");
        assert_eq!(edited.name, "b570 simple edited");
        assert_eq!(edited.threshold, 2.0);
        assert!(
            edited.updated_at.map(|t| t > old).unwrap_or(false),
            "编辑后 updated_at 必须推进"
        );

        // claim_fire：旧版本/停用态不得抢占；正常点击只推进 last_fired_at，不动 updated_at
        let current = AlertEntity::find_by_id(simple.id)
            .one(&db)
            .await
            .expect("回查规则")
            .expect("行存在");
        let fire_time = now + chrono::Duration::seconds(5);
        let silence_before = crate::common::datetime::minutes_ago_saturating(now, 30);
        assert_eq!(
            svc.repo
                .claim_fire(simple.id, Some(old), silence_before, fire_time)
                .await
                .expect("旧版本 claim_fire"),
            0,
            "旧 updated_at 快照不得抢占触发权"
        );
        let not_fired = AlertEntity::find_by_id(simple.id)
            .one(&db)
            .await
            .expect("回查未触发规则")
            .expect("行存在");
        assert!(not_fired.last_fired_at.is_none());
        assert_eq!(not_fired.updated_at, current.updated_at);

        assert_eq!(
            svc.repo
                .claim_fire(simple.id, current.updated_at, silence_before, fire_time)
                .await
                .expect("当前版本 claim_fire"),
            1
        );
        let fired = AlertEntity::find_by_id(simple.id)
            .one(&db)
            .await
            .expect("回查触发规则")
            .expect("行存在");
        assert_eq!(fired.last_fired_at, Some(fire_time));
        assert_eq!(
            fired.updated_at, current.updated_at,
            "claim_fire 只推进 last_fired_at，不得改动配置版本 updated_at"
        );

        AlertEntity::update_many()
            .col_expr(AlertCol::UpdatedAt, Expr::value(Some(old)))
            .filter(AlertCol::Id.eq(simple.id))
            .exec(&db)
            .await
            .expect("再次拨旧 updated_at");
        svc.change_enabled(
            super::AlertRuleEnabledDto {
                id: simple.id,
                enabled: "0".into(),
            },
            "b570",
        )
        .await
        .expect("停用告警规则");
        let disabled = AlertEntity::find_by_id(simple.id)
            .one(&db)
            .await
            .expect("回查停用规则")
            .expect("行存在");
        assert_eq!(disabled.enabled.as_deref(), Some("0"));
        assert!(
            disabled.updated_at.map(|t| t > old).unwrap_or(false),
            "启停后 updated_at 必须推进"
        );
        assert_eq!(
            svc.repo
                .claim_fire(
                    simple.id,
                    disabled.updated_at,
                    silence_before,
                    fire_time + chrono::Duration::seconds(60),
                )
                .await
                .expect("停用规则 claim_fire"),
            0,
            "停用规则不得再抢占触发权"
        );
        let still_fired = AlertEntity::find_by_id(simple.id)
            .one(&db)
            .await
            .expect("回查停用后规则")
            .expect("行存在");
        assert_eq!(
            still_fired.last_fired_at,
            Some(fire_time),
            "停用后旧触发时间不得被覆盖"
        );

        // 删除幂等 + 删后编辑 404
        svc.remove(vec![simple.id], "b570")
            .await
            .expect("删除简单告警规则");
        let audits = || {
            let db = db.clone();
            async move {
                AuditEntity::find()
                    .filter(AuditCol::TableName.eq("sys_alert_rule"))
                    .filter(AuditCol::RowPk.eq(simple.id.to_string()))
                    .filter(
                        AuditCol::Action
                            .eq(crate::service::sys_audit_change_service::ACTION_DELETE),
                    )
                    .count(&db)
                    .await
                    .expect("统计告警 DELETE 审计")
            }
        };
        assert_eq!(audits().await, 1, "一次删除只能留一条 DELETE 审计");
        let again = svc
            .remove(vec![simple.id], "b570")
            .await
            .expect_err("重复删除告警规则必须 404");
        assert_eq!(again.code, 404);
        assert_eq!(audits().await, 1, "重复删除不得追加审计");
        let gone = svc
            .edit(
                super::AlertRuleEditDto {
                    id: simple.id,
                    name: "b570 gone".into(),
                    metric: "login_failed_5m".into(),
                    comparator: "gt".into(),
                    threshold: 1.0,
                    silent_minutes: 30,
                    notify_channel_id: None,
                    notify_template_id: None,
                    enabled: "1".into(),
                },
                "b570",
            )
            .await
            .expect_err("已删规则不可编辑");
        assert_eq!(gone.code, 404);

        // 删除带通知规则后释放引用，模板与渠道可按序删除
        svc.remove(vec![targeted.id], "b570")
            .await
            .expect("删除带通知告警规则");
        svc.msg_service
            .delete_template(vec![template_id], 0, Some(1), "b570")
            .await
            .expect("解除告警引用后可删模板");
        svc.msg_service
            .delete_channel(vec![channel_id], 0, Some(1), "b570")
            .await
            .expect("解除模板与告警引用后可删渠道");
    }

    /// b648：新告警指标必须从真实数据源采集——备份失败读 sys_backup_log（只计 24h 内 failed），
    /// HTTPS 拒绝 / OTLP 错误 / OTLP 丢弃读 MetricsRegistry 近期窗口（不造常量、不依赖外部服务）。
    #[tokio::test]
    async fn new_alert_metrics_read_real_backup_log_and_recent_event_sources() {
        use crate::entity::sys_backup_log::ActiveModel as BackupActive;
        use crate::shared_store::{LocalStore, SharedStore};
        use sea_orm::{ActiveModelTrait, Set};
        use std::sync::Arc;

        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let store: Arc<dyn SharedStore> = Arc::new(LocalStore::new(db.clone()));
        let config_path = format!("{}/config/config.toml", env!("CARGO_MANIFEST_DIR"));
        let config = Arc::new(crate::config::settings::Settings::from_file(&config_path).unwrap());
        let svc = super::SysAlertService::new(db.clone(), store, config);
        let now = crate::common::datetime::now_naive();
        for (id, status, created_at) in [
            (648001_i64, "failed", now),
            (648002_i64, "success", now),
            (648003_i64, "failed", now - chrono::Duration::hours(25)),
        ] {
            BackupActive {
                tenant_id: Set(0),
                backup_id: Set(id),
                file_name: Set(format!("b648_{id}.sql")),
                file_path: Set(format!("/tmp/b648_{id}.sql")),
                file_size: Set(1),
                backup_type: Set("manual".into()),
                status: Set(status.into()),
                error_msg: Set(None),
                create_by: Set(Some("b648".into())),
                create_time: Set(Some(created_at)),
            }
            .insert(&db)
            .await
            .expect("插入备份日志测试行");
        }
        assert_eq!(
            svc.metric_value(super::AlertMetric::BackupFailed24h)
                .await
                .expect("采集 backup_failed_24h"),
            1.0,
            "只能计最近 24h 的 failed 行（success 与 25h 前失败不得混入）"
        );

        let reg = crate::observability::metrics::MetricsRegistry::global();
        let https_before = svc
            .metric_value(super::AlertMetric::HttpsRejected5m)
            .await
            .unwrap();
        reg.record_https_rejection();
        let https_after = svc
            .metric_value(super::AlertMetric::HttpsRejected5m)
            .await
            .unwrap();
        assert!(
            https_after >= https_before + 1.0,
            "https_rejected_5m 必须真实读取近期事件窗口（before={https_before}, after={https_after}）"
        );

        let err_before = svc
            .metric_value(super::AlertMetric::OtlpExportErrors5m)
            .await
            .unwrap();
        reg.record_recent_event(crate::observability::metrics::RECENT_EVENT_OTLP_ERROR);
        let err_after = svc
            .metric_value(super::AlertMetric::OtlpExportErrors5m)
            .await
            .unwrap();
        assert!(
            err_after >= err_before + 1.0,
            "otlp_export_errors_5m 必须读取错误事件窗口"
        );

        let drop_before = svc
            .metric_value(super::AlertMetric::OtlpExportDropped5m)
            .await
            .unwrap();
        reg.record_recent_event(crate::observability::metrics::RECENT_EVENT_OTLP_DROPPED);
        let drop_after = svc
            .metric_value(super::AlertMetric::OtlpExportDropped5m)
            .await
            .unwrap();
        assert!(
            drop_after >= drop_before + 1.0,
            "otlp_export_dropped_5m 必须读取丢弃事件窗口"
        );

        // b648 形状锁：告警触发只在抢占成功路径上派发 alert.triggered，且事件键走常量。
        let src = include_str!("sys_alert_service.rs");
        let eval = crate::common::prod_scan::fn_body(src, "async fn evaluate_rule_detailed(")
            .expect("evaluate_rule_detailed 必须存在");
        assert!(eval.contains("emit_alert_triggered(rule, value, notify_status)"));
        let emit = crate::common::prod_scan::fn_body(src, "fn emit_alert_triggered(")
            .expect("emit_alert_triggered 必须存在");
        assert!(emit.contains("ALERT_TRIGGERED_EVENT_KEY"));
        assert!(emit.contains("ALERT_OPERATOR_TID"));
        for field in [
            "ruleId",
            "ruleName",
            "metric",
            "comparator",
            "threshold",
            "value",
            "notifyStatus",
        ] {
            assert!(
                emit.contains(&format!("\"{field}\"")),
                "WebHook 负载缺字段 {field}"
            );
        }
    }

    /// b667：通知渠道失败/死信/连续失败三项告警指标必须读取真实数据源
    /// （MetricsRegistry 近期事件窗口与全渠道最大连续失败计数），
    /// 支撑 "自动重试 → 死信（告警指标）→ 告警规则引擎 → 站内信 + alert.triggered" 闭环。
    #[tokio::test]
    async fn notify_alert_metrics_read_real_notify_failure_and_dead_letter_sources() {
        use crate::shared_store::{LocalStore, SharedStore};
        use std::sync::Arc;

        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let store: Arc<dyn SharedStore> = Arc::new(LocalStore::new(db.clone()));
        let config_path = format!("{}/config/config.toml", env!("CARGO_MANIFEST_DIR"));
        let config = Arc::new(crate::config::settings::Settings::from_file(&config_path).unwrap());
        let svc = super::SysAlertService::new(db.clone(), store, config);

        // 用全局注册表里其它单测不触碰的渠道类型（wecom_robot），降低并行扰动；
        // 断言一律取增量下界（>= before + n），并发只可能让计数更大、不会让判据误红。
        let reg = crate::observability::metrics::MetricsRegistry::global();
        let failed_before = svc
            .metric_value(super::AlertMetric::NotifyFailed5m)
            .await
            .unwrap();
        let dead_before = svc
            .metric_value(super::AlertMetric::NotifyDeadLetter5m)
            .await
            .unwrap();

        reg.record_notify_channel_delivery("wecom_robot", false);
        reg.record_notify_channel_delivery("wecom_robot", false);
        reg.record_notify_channel_delivery("wecom_robot", false);
        let failed_after = svc
            .metric_value(super::AlertMetric::NotifyFailed5m)
            .await
            .unwrap();
        assert!(
            failed_after >= failed_before + 3.0,
            "notify_failed_5m 必须真实读取失败事件窗口（before={failed_before}, after={failed_after}）"
        );
        let consec = svc
            .metric_value(super::AlertMetric::NotifyConsecutiveFailures)
            .await
            .unwrap();
        assert!(
            consec >= 3.0 && consec >= reg.notify_channel_max_consecutive_failures() as f64,
            "notify_consecutive_failures 必须反映全渠道最大连续失败次数（actual={consec}）"
        );

        reg.record_notify_channel_dead_letter("wecom_robot");
        let dead_after = svc
            .metric_value(super::AlertMetric::NotifyDeadLetter5m)
            .await
            .unwrap();
        assert!(
            dead_after >= dead_before + 1.0,
            "notify_dead_letter_5m 必须真实读取死信事件窗口（before={dead_before}, after={dead_after}）"
        );
        // 恢复渠道健康态（连续失败归零），避免污染依赖全局注册表的其它用例。
        reg.record_notify_channel_delivery("wecom_robot", true);

        // 形状锁：三项指标必须分别读取各自的常量/函数（读错窗口会变成"另一个指标在监控"）。
        let src = include_str!("sys_alert_service.rs");
        let body = crate::common::prod_scan::fn_body(src, "pub async fn metric_value(")
            .expect("metric_value 必须存在");
        assert!(
            body.contains("RECENT_EVENT_NOTIFY_FAILED"),
            "notify_failed_5m 必须读取失败事件窗口"
        );
        assert!(
            body.contains("RECENT_EVENT_NOTIFY_DEAD_LETTER"),
            "notify_dead_letter_5m 必须读取死信事件窗口"
        );
        assert!(
            body.contains("notify_channel_max_consecutive_failures()"),
            "notify_consecutive_failures 必须读取全渠道最大连续失败次数"
        );
        for name in [
            "notify_failed_5m",
            "notify_dead_letter_5m",
            "notify_consecutive_failures",
        ] {
            assert!(
                super::AlertMetric::parse(name).is_some(),
                "AlertMetric 白名单必须接受 {name}"
            );
            assert!(
                crate::observability::metrics::RECENT_EVENT_NOTIFY_FAILED
                    == "notify_channel_failed"
                    && crate::observability::metrics::RECENT_EVENT_NOTIFY_DEAD_LETTER
                        == "notify_channel_dead_letter",
                "近期事件键是跨模块单一事实源，不得改名漂移"
            );
        }
    }
}
