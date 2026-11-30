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
use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, PaginatorTrait, QueryFilter, Set};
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
use crate::entity::sys_job_log;
use crate::entity::sys_logininfor;
use crate::entity::sys_msg_channel::Model as SysMsgChannelModel;
use crate::entity::sys_msg_template::Model as SysMsgTemplateModel;
use crate::entity::sys_user;
use crate::repository::sys_alert_rule::SysAlertRuleRepository;
use crate::repository::sys_msg_channel::SysMsgChannelRepository;
use crate::repository::sys_msg_template::SysMsgTemplateRepository;
use crate::service::sys_msg_service::{SendDto, SysMsgService};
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

// ==================== 白名单 ====================

/// 支持的指标清单（白名单，创建/更新时校验）
pub const VALID_METRICS: &[&str] = &[
    "login_failed_5m",
    "http_5xx_5m",
    "job_failed_24h",
    "online_users",
    "cpu_usage",
    "mem_usage",
    "disk_usage",
];

/// 支持的比较器清单（白名单，创建/更新时校验）
pub const VALID_COMPARATORS: &[&str] = &["gt", "lt", "ge", "le"];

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
            channel_repo: SysMsgChannelRepository::new(db.clone()),
            template_repo: SysMsgTemplateRepository::new(db.clone()),
            db,
            store,
        }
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
        let rows = self
            .repo
            .find_all_filtered(
                crate::common::page::EXPORT_MAX_ROWS,
                query.name.as_deref(),
                query.metric.as_deref(),
                query.enabled.as_deref(),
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
        tracing::info!("新增告警规则 operator={}", operator);
        Ok(self.repo.insert(am).await?)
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
        self.validate_notify_targets(dto.notify_channel_id, dto.notify_template_id)
            .await?;

        let existed = self.get_by_id(dto.id).await?;
        // b350：部分列写。此前编辑面显式把评估引擎列按读行旧值回写（last_fired_at /
        // created_at 两列都在编辑 ActiveModel 里 Set），读行与落库之间评估引擎可能刚写
        // last_fired_at——被盖回旧值 ⇒ 静默期窗口失效，同一告警在静默期内重复投递。
        // 这两列归评估引擎与首次创建所有，编辑面不再触碰；未 Set 列不进 UPDATE。
        let am = AlertRuleActiveModel {
            id: Set(existed.id),
            name: Set(dto.name),
            metric: Set(dto.metric),
            comparator: Set(dto.comparator),
            threshold: Set(dto.threshold),
            silent_minutes: Set(dto.silent_minutes),
            notify_channel_id: Set(dto.notify_channel_id),
            notify_template_id: Set(dto.notify_template_id),
            enabled: Set(Some(dto.enabled)),
            updated_at: Set(Some(crate::common::datetime::now_naive())),
            ..Default::default()
        };
        tracing::info!("修改告警规则 id={} operator={}", existed.id, operator);
        Ok(self.repo.update(am).await?)
    }

    /// 切换启用/停用
    pub async fn change_enabled(
        &self,
        dto: AlertRuleEnabledDto,
        operator: &str,
    ) -> Result<(), ServiceError> {
        crate::common::i18n::validate(&dto)?;
        Self::validate_enabled(&dto.enabled)?;

        let existed = self.get_by_id(dto.id).await?;
        let am = AlertRuleActiveModel {
            id: Set(existed.id),
            enabled: Set(Some(dto.enabled)),
            updated_at: Set(Some(crate::common::datetime::now_naive())),
            ..Default::default()
        };
        self.repo.update(am).await?;
        tracing::info!(
            "切换告警规则状态 id={} enabled={} operator={}",
            existed.id,
            existed.enabled.as_deref().unwrap_or(""),
            operator
        );
        Ok(())
    }

    /// 批量删除告警规则（物理删除）
    pub async fn remove(&self, ids: Vec<i64>) -> Result<(), ServiceError> {
        if ids.is_empty() {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.common.id_invalid"
            )));
        }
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
        self.repo.delete_by_ids(ids).await?;
        Ok(())
    }

    // ==================== 评估引擎 ====================

    /// 评估全部启用规则（定时任务每 60s 调用一次；幂等可重入）
    ///
    /// 单条规则评估失败（指标采集/DB 错误）只记日志并继续，不影响其余规则——
    /// 评估循环整体不向上传播错误（调度器语义：任务失败写 job_log 即可）。
    /// 返回 (评估规则数, 触发规则数)。
    pub async fn evaluate_all(&self) -> Result<(usize, usize), ServiceError> {
        let rules = self.repo.find_enabled().await?;
        let mut fired_count = 0usize;
        for rule in &rules {
            match self.evaluate_rule(rule).await {
                Ok(EvaluateOutcome::Fired) => fired_count += 1,
                Ok(_) => {}
                Err(e) => {
                    tracing::error!(
                        "告警规则评估失败 id={} metric={}: {}",
                        rule.id,
                        rule.metric,
                        e.message
                    );
                }
            }
        }
        Ok((rules.len(), fired_count))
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
        let value = self.metric_value(&rule.metric).await?;
        let hit = compare(rule.comparator.as_str(), value, rule.threshold);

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
        let silence_before = now - chrono::Duration::minutes(i64::from(rule.silent_minutes.max(0)));
        let claimed = self.repo.claim_fire(rule.id, silence_before, now).await?;

        if claimed == 0 {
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
    pub async fn metric_value(&self, metric: &str) -> Result<f64, ServiceError> {
        match metric {
            "login_failed_5m" => {
                let since = crate::common::datetime::now_naive() - chrono::Duration::minutes(5);
                let count = sys_logininfor::Entity::find()
                    .filter(sys_logininfor::Column::Status.eq("1"))
                    .filter(sys_logininfor::Column::LoginTime.gte(since))
                    .count(&self.db)
                    .await?;
                Ok(count as f64)
            }
            "http_5xx_5m" => {
                // 进程内 5xx 窗口计数（metrics.rs：monitoring_middleware 真实记录）
                Ok(crate::observability::metrics::MetricsRegistry::global()
                    .count_recent_5xx(std::time::Duration::from_secs(300))
                    as f64)
            }
            "job_failed_24h" => {
                let since = crate::common::datetime::now_naive() - chrono::Duration::hours(24);
                let count = sys_job_log::Entity::find()
                    .filter(sys_job_log::Column::Status.eq("1"))
                    .filter(sys_job_log::Column::CreateTime.gte(since))
                    .count(&self.db)
                    .await?;
                Ok(count as f64)
            }
            "online_users" => {
                // 复用在线会话统计口径（monitor_online_handler 同款 SCAN 上限 5000）
                let keys = self.store.scan("online:*", Some(5000)).await.map_err(|e| {
                    tracing::error!("online_users 指标采集失败（scan online:*）: {e}");
                    ServiceError::internal(&crate::tr!("error.alert.metric_fetch_failed"))
                })?;
                Ok(keys.len() as f64)
            }
            "cpu_usage" | "mem_usage" | "disk_usage" => {
                // sysinfo 采集为同步阻塞操作，spawn_blocking 包裹（monitor_server_handler 同款）
                let metric = metric.to_string();
                tokio::task::spawn_blocking(move || collect_system_metric(&metric))
                    .await
                    .map_err(|e| {
                        tracing::error!("系统资源指标采集失败（sysinfo）: {e}");
                        ServiceError::internal(&crate::tr!("error.alert.metric_fetch_failed"))
                    })?
            }
            _ => Err(ServiceError::bad_request(&crate::tr!(
                "error.alert.metric_invalid"
            ))),
        }
    }

    // ==================== 校验助手 ====================

    fn validate_metric(metric: &str) -> Result<(), ServiceError> {
        if VALID_METRICS.contains(&metric) {
            Ok(())
        } else {
            Err(ServiceError::bad_request(&crate::tr!(
                "error.alert.metric_invalid"
            )))
        }
    }

    fn validate_comparator(comparator: &str) -> Result<(), ServiceError> {
        if VALID_COMPARATORS.contains(&comparator) {
            Ok(())
        } else {
            Err(ServiceError::bad_request(&crate::tr!(
                "error.alert.comparator_invalid"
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
    async fn recipient_for(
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

/// 比较器求值：gt/lt/ge/le（白名单外的比较器视为不命中，防御式处理）
fn compare(comparator: &str, value: f64, threshold: f64) -> bool {
    match comparator {
        "gt" => value > threshold,
        "lt" => value < threshold,
        "ge" => value >= threshold,
        "le" => value <= threshold,
        _ => false,
    }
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
fn collect_system_metric(metric: &str) -> Result<f64, ServiceError> {
    use sysinfo::{Disks, System};

    match metric {
        "cpu_usage" => {
            let mut sys = System::new();
            sys.refresh_cpu_usage();
            std::thread::sleep(std::time::Duration::from_millis(200));
            sys.refresh_cpu_usage();
            Ok(sys.global_cpu_usage() as f64)
        }
        "mem_usage" => {
            let mut sys = System::new();
            sys.refresh_memory();
            let total = sys.total_memory();
            if total == 0 {
                return Ok(0.0);
            }
            Ok(sys.used_memory() as f64 / total as f64 * 100.0)
        }
        "disk_usage" => {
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertEvalOutcome {
    /// 无启用规则（默认状态）：本轮无事可做
    NoEnabledRules,
    /// `alert:evaluate` 闸满，本轮跳过（服务内已 WARN + 决策指标留痕，这里不重复刷屏）
    GateBusy,
    /// 实际评估 `rules` 条，触发 `fired` 条
    Evaluated { rules: usize, fired: usize },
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
            Self::Evaluated { rules, fired } => pick_owned(
                format!("评估告警规则 {rules} 条，触发 {fired} 条"),
                format!("Evaluated {rules} alert rules, triggered {fired}"),
            ),
        }
    }
}

pub async fn alert_eval_once(
    db: DatabaseConnection,
    store: Arc<dyn SharedStore>,
    config: Arc<Settings>,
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
    let service = SysAlertService::new(db, store, config);
    let (evaluated, fired) = service.evaluate_all().await?;
    if evaluated == 0 {
        return Ok(AlertEvalOutcome::NoEnabledRules);
    }
    Ok(AlertEvalOutcome::Evaluated {
        rules: evaluated,
        fired,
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
) {
    crate::scheduler::registry::register_task(
        "alertEvalTask.run",
        Arc::new(move || {
            let db = db.clone();
            let store = store.clone();
            let config = config.clone();
            // 手动执行页展示的是人话摘要：结局类型 → `message()`（与自动调度同一份文案，
            // 避免两处各写一份）。b412 起结局是类型而非字符串，日志级别由调度器按
            // `did_work()` 判定。
            Box::pin(async move {
                alert_eval_once(db, store, config)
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
    use super::{AlertEvalOutcome, alert_eval_busy_summary, compare};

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
            AlertEvalOutcome::Evaluated { rules: 1, fired: 0 }.did_work(),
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
        let evaluated = AlertEvalOutcome::Evaluated { rules: 3, fired: 2 }.message();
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
        assert!(compare("gt", 5.0, 4.0));
        assert!(!compare("gt", 4.0, 4.0), "gt 为严格大于");
        assert!(compare("lt", 3.0, 4.0));
        assert!(!compare("lt", 4.0, 4.0));
    }

    #[test]
    fn comparator_ge_le() {
        assert!(compare("ge", 4.0, 4.0), "ge 含等号边界");
        assert!(compare("le", 4.0, 4.0), "le 含等号边界");
        assert!(!compare("ge", 3.9, 4.0));
        assert!(!compare("le", 4.1, 4.0));
    }

    #[test]
    fn comparator_unknown_is_fail_closed() {
        // 非法比较器一律不命中（创建/更新入口另有白名单校验，此处为纵深防御）
        assert!(!compare("==", 5.0, 4.0));
        assert!(!compare("", 5.0, 4.0));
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
}
