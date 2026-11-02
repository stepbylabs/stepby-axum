//! 消息渠道与模板管理模块 Service 层
//!
//! 职责：
//! - 消息渠道 CRUD（分页查询、详情、新增、修改、批量删除、连通性测试）
//! - 消息模板 CRUD（分页查询、详情、新增、修改、批量删除）
//! - 发送记录管理（分页查询、批量删除、清空）
//! - 模板变量渲染（`{{var}}` 占位符替换）
//! - 直接发送（按模板 + 渠道落地）
//! - 失败重试（指定记录重试 + 待重试批次批量重试，供定时任务调用）
//!
//! 分层约束：不依赖任何 Web 框架类型（axum / tower / tower-http），
//! 数据访问委托 Repository 层，状态/错误使用 ServiceError。
//!
//! 投递语义（b71 文档订正：本段原写"sms / site 渠道当前无实现，记录日志后视为模拟成功"，
//! 该结论早于真实派发链路落地，与下方实现自相矛盾）：
//! - email 渠道：实际经 MailerService（全局 SMTP 配置）发送
//! - sms 渠道：按渠道配置派发**真实 provider**（generic HTTP 网关 / 阿里云 / 腾讯云），
//!   网关回执落库；配置无效 → 400，投递失败 → 显式报错并计入重试链路
//! - site 渠道：站内信的投递即 `sys_msg_send_log` 记录本身（消息中心按收件人读取），
//!   投递前尊重用户消息偏好与免打扰窗口（opt-out / 免打扰时段跳过）
//! - 发送失败时记录 status='2'（待重试），由 retry_logs / retry_pending 重试，
//!   重试耗尽（retry_count >= max_retry_count）后置为 status='1'（失败）

use std::collections::HashMap;
use std::sync::Arc;

use garde::Validate;
use sea_orm::{DatabaseConnection, Set};
use serde::Deserialize;
use utoipa::{IntoParams, ToSchema};

use crate::common::encrypted_value::EncryptedString;
use crate::common::error::ServiceError;
use crate::common::page::{PageDomain, default_page_num, default_page_size};
use crate::common::sort::{self, SortOrder};
use crate::config::Settings;
use crate::entity::sys_msg_channel::{
    ActiveModel as SysMsgChannelActiveModel, Column as ChannelColumn, Model as SysMsgChannelModel,
};
use crate::entity::sys_msg_send_log::{
    ActiveModel as SysMsgSendLogActiveModel, Column as SendLogColumn, Model as SysMsgSendLogModel,
};
use crate::entity::sys_msg_template::{
    ActiveModel as SysMsgTemplateActiveModel, Column as TemplateColumn,
    Model as SysMsgTemplateModel,
};
use crate::repository::sys_msg_channel::SysMsgChannelRepository;
use crate::repository::sys_msg_send_log::SysMsgSendLogRepository;
use crate::repository::sys_msg_template::SysMsgTemplateRepository;
use crate::repository::sys_user_pref::SysUserPrefRepository;
use crate::service::MailerService;
use crate::service::sms_provider::SmsProvider;
use crate::service::sys_user_pref_service::{PrefChannel, allows_delivery, now_hm_str};
use crate::utils::parse_id_list;

/// 渠道类型白名单（与实体/迁移保持一致）
/// 批次十八：+wecom_robot / dingtalk_robot（IM 群机器人——G-15b 小程序的更优替代）
const CHANNEL_TYPES: &[&str] = &["email", "sms", "site", "wecom_robot", "dingtalk_robot"];
/// 默认最大重试次数
const DEFAULT_MAX_RETRY: i32 = 3;

/// `sys_msg_channel` / `sys_msg_template` 的启用态取值（'0'=启用 / '1'=停用）。
const MSG_STATUS_ENABLED: &str = "0";

/// 一条消息配置（渠道或模板）当前是否**可用于发送**。
///
/// **NULL 按未启用处理**：两列都是 `Option<String>`，`insert` 缺省写 `'0'`，但存量行 /
/// 外部写入可能留 NULL——把"读不到状态"当成"启用"等于让一条状态不明的配置通过校验
/// 并真的发出去（AGENTS 判据⑧"取不到不得读成有值"在这一族的形状）。
///
/// 抽成函数而不是各处再手写"状态列与启用码的字面比较"：告警规则的**配置期**
/// 校验必须与**发送期**同判据（见 [`SysMsgService::resolve_send_targets`]），两份实现
/// 必然漂（AGENTS ㉘）。判据载体：`tests::enablement_predicate_is_the_single_authority`
/// 钉住"生产码里不得再有第二份字面比较"。
pub(crate) fn msg_enabled(status: &Option<String>) -> bool {
    status.as_deref() == Some(MSG_STATUS_ENABLED)
}

/// 重试批次里「投递渠道已不存在」的处理策略（b130 / N-129-B）。
///
/// 两个取值**刻意方向相反**，改动前先读这里：
/// - [`AbortBatch`](OrphanChannelPolicy::AbortBatch)：显式点名 id 的批次（前端批量重试）。
///   任一行前置不成立 ⇒ 整批 404 且**零投递**——用户要能看见"哪条前置坏了"，
///   而不是拿到一个"部分成功"的 404（旧实现正是后者：前几条真发出去了，接口却报失败）。
/// - [`FailRow`](OrphanChannelPolicy::FailRow)：调度器自选的待重试批次。那一行**永远投不出去**
///   （渠道已删），若让它整批失败，调度器每轮都会在同一行上终止，队列**永不排空**。
///   故该行落终态失败并写明原因，其余行照常投递。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrphanChannelPolicy {
    AbortBatch,
    FailRow,
}

/// 校验渠道类型是否在白名单内
fn validate_channel_type(channel_type: &str) -> Result<(), ServiceError> {
    if CHANNEL_TYPES.contains(&channel_type) {
        Ok(())
    } else {
        Err(ServiceError::bad_request(&crate::tr!(
            "error.msg.channel_type_invalid",
            channel_type = channel_type
        )))
    }
}

/// 渲染模板：将 {{var}} 占位符替换为 params 中的值；未提供的变量替换为空串。
///
/// 手工扫描实现，避免引入正则依赖，同时天然避免用户输入中的正则元字符误解释。
///
/// **有意不引模板引擎**（G-16 深审 2026-10-06 决策）：消息模板场景只需"变量替换"，
/// 不需要控制流（if/for）；引入 minijinja/tera 是为用不到的能力付费（tera 已在
/// 依赖树但仅用于代码生成器脚手架）。若未来确需循环渲染（列表类消息），届时
/// 再评估复用 tera——在此之前请勿重复立项引引擎。
fn render_template(template: &str, params: &HashMap<String, String>) -> String {
    let mut result = String::new();
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        result.push_str(&rest[..start]);
        let tail = &rest[start + 2..];
        match tail.find("}}") {
            Some(end_rel) => {
                let key = tail[..end_rel].trim();
                let value = params.get(key).map(String::as_str).unwrap_or("");
                result.push_str(value);
                rest = &tail[end_rel + 2..];
            }
            None => {
                // 无闭合括号：视为字面量原样追加
                result.push_str(&rest[start..]);
                return result;
            }
        }
    }
    result.push_str(rest);
    result
}

// ==================== DTO ====================

/// 消息渠道分页查询 DTO
#[derive(Debug, Clone, Deserialize, IntoParams)]
#[serde(rename_all = "camelCase")]
pub struct ChannelQueryDto {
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
    pub channel_name: Option<String>,
    pub channel_code: Option<String>,
    pub channel_type: Option<String>,
    pub status: Option<String>,
}

impl From<&ChannelQueryDto> for PageDomain {
    fn from(dto: &ChannelQueryDto) -> Self {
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

/// 消息渠道新增 DTO
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ChannelAddDto {
    #[garde(length(min = 1, max = 64))]
    pub channel_name: String,
    #[garde(length(min = 1, max = 64))]
    pub channel_code: String,
    /// 渠道类型（email/sms/site）
    #[garde(length(min = 1, max = 32))]
    pub channel_type: String,
    #[garde(skip)]
    pub config_json: Option<String>,
    #[garde(skip)]
    pub status: Option<String>,
    #[garde(length(max = 500))]
    pub remark: Option<String>,
}

/// 消息渠道修改 DTO
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ChannelEditDto {
    #[garde(skip)]
    pub channel_id: i64,
    #[garde(length(min = 1, max = 64))]
    pub channel_name: String,
    #[garde(length(min = 1, max = 64))]
    pub channel_code: String,
    /// 渠道类型（email/sms/site）
    #[garde(length(min = 1, max = 32))]
    pub channel_type: String,
    #[garde(skip)]
    pub config_json: Option<String>,
    #[garde(skip)]
    pub status: Option<String>,
    #[garde(length(max = 500))]
    pub remark: Option<String>,
    /// 显式清空声明（批次 4）：列出的字段写 NULL；缺省 = 保持现值（见 `common::clear_fields`）
    #[serde(default)]
    #[garde(skip)]
    pub clear_fields: Option<Vec<String>>,
}

/// 「显式清空」契约：`configJson` 是**默认安全语义**下唯一清不掉、又确实需要清掉的字段。
///
/// 背景：`config_json` 未传/空串 = 保持现值（防"只改名称的 PUT 擦除已加密的 SMTP 凭据"），
/// 故清空必须显式声明。`remark` 不列入：它的更新语义本就是"未传即写 NULL"，无需额外通道。
impl crate::common::clear_fields::ClearFieldsDto for ChannelEditDto {
    const CLEARABLE_FIELDS: &'static [&'static str] = &["configJson"];

    fn clear_fields(&self) -> Option<&[String]> {
        self.clear_fields.as_deref()
    }

    fn field_value_is_present(&self, field: &str) -> bool {
        match field {
            "configJson" => {
                crate::common::clear_fields::value_is_present(self.config_json.as_deref())
            }
            _ => false,
        }
    }
}

/// 消息渠道出参 VO（G-14：实体 config_json 为 EncryptedString 加密列，
/// Model 直接序列化会输出掩码；渠道配置遵循"管理员配置**明文回显**"产品语义
/// ——编辑表单需回填，故经 VO 显式声明出参为解密后明文，字段与 Model 同构）
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ChannelVo {
    pub tenant_id: i64,
    pub channel_id: i64,
    pub channel_name: String,
    pub channel_code: String,
    pub channel_type: String,
    pub config_json: Option<String>,
    pub status: Option<String>,
    pub create_by: Option<String>,
    pub create_time: Option<String>,
    pub update_by: Option<String>,
    pub update_time: Option<String>,
    pub remark: Option<String>,
    pub del_flag: Option<String>,
}

impl ChannelVo {
    fn from_model(m: &SysMsgChannelModel) -> Self {
        Self {
            tenant_id: m.tenant_id,
            channel_id: m.channel_id,
            channel_name: m.channel_name.clone(),
            channel_code: m.channel_code.clone(),
            channel_type: m.channel_type.clone(),
            // 读路径已自动解密，直取明文（管理员配置回显）
            config_json: m.config_json.as_ref().map(|e| e.0.clone()),
            status: m.status.clone(),
            create_by: m.create_by.clone(),
            create_time: m.create_time.map(|t| t.to_string()),
            update_by: m.update_by.clone(),
            update_time: m.update_time.map(|t| t.to_string()),
            remark: m.remark.clone(),
            del_flag: m.del_flag.clone(),
        }
    }
}

/// 消息模板分页查询 DTO
#[derive(Debug, Clone, Deserialize, IntoParams)]
#[serde(rename_all = "camelCase")]
pub struct TemplateQueryDto {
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
    pub template_name: Option<String>,
    pub template_code: Option<String>,
    pub channel_code: Option<String>,
    pub status: Option<String>,
}

impl From<&TemplateQueryDto> for PageDomain {
    fn from(dto: &TemplateQueryDto) -> Self {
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

/// 消息模板新增 DTO
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TemplateAddDto {
    #[garde(length(min = 1, max = 64))]
    pub template_name: String,
    #[garde(length(min = 1, max = 64))]
    pub template_code: String,
    /// 渠道编码（默认 email）
    #[garde(length(max = 64))]
    pub channel_code: Option<String>,
    /// 模板主题（支持 {{var}} 变量）
    #[garde(length(min = 1, max = 200))]
    pub template_subject: String,
    /// 模板内容（支持 {{var}} 变量）
    #[garde(length(min = 1))]
    pub template_content: String,
    #[garde(skip)]
    pub status: Option<String>,
    #[garde(length(max = 500))]
    pub remark: Option<String>,
}

/// 消息模板修改 DTO
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TemplateEditDto {
    #[garde(skip)]
    pub template_id: i64,
    #[garde(length(min = 1, max = 64))]
    pub template_name: String,
    #[garde(length(min = 1, max = 64))]
    pub template_code: String,
    /// 渠道编码（默认 email）
    #[garde(length(max = 64))]
    pub channel_code: Option<String>,
    /// 模板主题（支持 {{var}} 变量）
    #[garde(length(min = 1, max = 200))]
    pub template_subject: String,
    /// 模板内容（支持 {{var}} 变量）
    #[garde(length(min = 1))]
    pub template_content: String,
    #[garde(skip)]
    pub status: Option<String>,
    #[garde(length(max = 500))]
    pub remark: Option<String>,
}

/// 发送记录分页查询 DTO
#[derive(Debug, Clone, Deserialize, IntoParams)]
#[serde(rename_all = "camelCase")]
pub struct SendLogQueryDto {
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
    pub to_addr: Option<String>,
    pub template_code: Option<String>,
    pub channel_code: Option<String>,
    pub status: Option<String>,
    /// 发送时间范围-起（兼容前端 addDateRange 嵌套格式 `params[beginTime]`）
    #[serde(alias = "params[beginTime]", default)]
    pub begin_time: Option<String>,
    /// 发送时间范围-止（兼容前端 addDateRange 嵌套格式 `params[endTime]`）
    #[serde(alias = "params[endTime]", default)]
    pub end_time: Option<String>,
}

impl From<&SendLogQueryDto> for PageDomain {
    fn from(dto: &SendLogQueryDto) -> Self {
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

/// 直接发送 DTO（按模板 + 渠道 + 参数落地）
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SendDto {
    /// 模板编码
    #[garde(length(min = 1, max = 64))]
    pub template_code: String,
    /// 渠道编码（缺省使用模板默认渠道）
    #[garde(length(max = 64))]
    pub channel_code: Option<String>,
    /// 收件地址（邮箱/手机号/站内用户）
    #[garde(length(min = 1, max = 200))]
    pub to_addr: String,
    /// 模板变量参数（key → value）
    #[garde(skip)]
    pub params: HashMap<String, String>,
}

// ==================== Service ====================

/// 允许排序的渠道列白名单（数据库列名 snake_case；前端 prop 经 camel_to_snake 归一后匹配）。
///
/// 覆盖渠道业务展示列；`config_json`（密钥配置）、`tenant_id` / `del_flag` 等内部列不开放动态排序。
const CHANNEL_SORTABLE_COLUMNS: &[(&str, ChannelColumn)] = &[
    ("channel_id", ChannelColumn::ChannelId),
    ("channel_name", ChannelColumn::ChannelName),
    ("channel_code", ChannelColumn::ChannelCode),
    ("channel_type", ChannelColumn::ChannelType),
    ("status", ChannelColumn::Status),
    ("create_time", ChannelColumn::CreateTime),
    ("update_time", ChannelColumn::UpdateTime),
];

/// 允许排序的模板列白名单（数据库列名 snake_case）。
///
/// `template_subject` / `template_content`（长文本）与内部列不开放动态排序。
const TEMPLATE_SORTABLE_COLUMNS: &[(&str, TemplateColumn)] = &[
    ("template_id", TemplateColumn::TemplateId),
    ("template_name", TemplateColumn::TemplateName),
    ("template_code", TemplateColumn::TemplateCode),
    ("channel_code", TemplateColumn::ChannelCode),
    ("status", TemplateColumn::Status),
    ("create_time", TemplateColumn::CreateTime),
    ("update_time", TemplateColumn::UpdateTime),
];

/// 允许排序的发送记录列白名单（数据库列名 snake_case）。
///
/// 覆盖发送记录业务展示列（含重试次数/发送时间）；`subject` / `content` / `last_error`
/// （长文本）与 `tenant_id` 等内部列不开放动态排序。
const SEND_LOG_SORTABLE_COLUMNS: &[(&str, SendLogColumn)] = &[
    ("log_id", SendLogColumn::LogId),
    ("template_code", SendLogColumn::TemplateCode),
    ("channel_code", SendLogColumn::ChannelCode),
    ("to_addr", SendLogColumn::ToAddr),
    ("status", SendLogColumn::Status),
    ("retry_count", SendLogColumn::RetryCount),
    ("send_time", SendLogColumn::SendTime),
    ("create_time", SendLogColumn::CreateTime),
];

/// 消息渠道与模板管理模块 Service
pub struct SysMsgService {
    channel_repo: SysMsgChannelRepository,
    template_repo: SysMsgTemplateRepository,
    send_log_repo: SysMsgSendLogRepository,
    /// 邮件发送 Service（email 渠道实际投递用）
    mailer: MailerService,
    /// 用户消息偏好 Repository（site 站内信需尊重用户的站内信开关与免打扰）
    pref_repo: SysUserPrefRepository,
}

/// 云厂商模板制投递上下文（G-07 扩展）：云端模板 code + 原始渲染参数 JSON 快照。
/// 快照落 `sys_msg_send_log.sms_params`，重试时原样还原（云厂商无法从渲染后文本反推参数）。
struct SmsCloudCtx<'a> {
    template_code: &'a str,
    params_json: String,
}

impl SysMsgService {
    pub fn new(db: DatabaseConnection, config: Arc<Settings>) -> Self {
        Self {
            channel_repo: SysMsgChannelRepository::new(db.clone()),
            template_repo: SysMsgTemplateRepository::new(db.clone()),
            send_log_repo: SysMsgSendLogRepository::new(db.clone()),
            mailer: MailerService::new(config.clone()),
            pref_repo: SysUserPrefRepository::new(db),
        }
    }

    /// G-16：按编码渲染平台默认模板（不做渠道查找/不落发送记录）
    ///
    /// 供"自带投递链路、只需模板内容"的业务复用（如公告邮件：有用户枚举/偏好过滤/
    /// 批量发送逻辑，比 [`Self::send`] 的单地址投递更重）。语义：
    /// - 模板不存在或已停用 → `Ok(None)`，调用方回落内置默认内容；
    /// - 渲染失败不可能（render_template 无失败路径），返回值恒为渲染后文本。
    pub async fn render_template_by_code(
        &self,
        template_code: &str,
        params: &HashMap<String, String>,
    ) -> Result<Option<(String, String)>, ServiceError> {
        let Some(template) = self.template_repo.find_by_code(template_code, None).await? else {
            return Ok(None);
        };
        if !msg_enabled(&template.status) {
            return Ok(None);
        }
        Ok(Some((
            render_template(&template.template_subject, params),
            render_template(&template.template_content, params),
        )))
    }

    /// 校验 config_json 为合法 JSON（存在时）
    fn validate_config_json(config: &Option<String>) -> Result<(), ServiceError> {
        if let Some(json) = config
            && !json.trim().is_empty()
        {
            serde_json::from_str::<serde_json::Value>(json).map_err(|e| {
                tracing::warn!("渠道配置 JSON 解析失败: {}", e);
                ServiceError::bad_request(&crate::tr!("error.msg.config_json_invalid"))
            })?;
        }
        Ok(())
    }

    // ==================== 消息渠道 ====================

    /// 分页查询消息渠道
    pub async fn get_channel_page(
        &self,
        query: ChannelQueryDto,
        operator_tid: i64,
    ) -> Result<(Vec<ChannelVo>, u64), ServiceError> {
        let page = PageDomain::from(&query);
        // 动态排序：白名单命中才生效，未命中/缺省由 repository 回退默认排序
        let sort = page.order_by_column.as_deref().and_then(|prop| {
            sort::resolve_column::<crate::entity::sys_msg_channel::Entity>(
                prop,
                CHANNEL_SORTABLE_COLUMNS,
            )
            .map(|col| SortOrder::new(col, sort::parse_direction(page.is_asc.as_deref())))
        });
        let (rows, total) = self
            .channel_repo
            .find_page_filtered(
                page.offset(),
                page.limit(),
                query.channel_name.as_deref(),
                query.channel_code.as_deref(),
                query.channel_type.as_deref(),
                query.status.as_deref(),
                crate::common::tenant::tenant_scope(operator_tid),
                sort,
            )
            .await?;
        // G-14：实体读路径已自动解密，出参经 VO 明文回显（管理员配置回填语义）
        Ok((rows.iter().map(ChannelVo::from_model).collect(), total))
    }

    /// 查询渠道详情
    pub async fn get_channel_by_id(
        &self,
        channel_id: i64,
        operator_tid: i64,
    ) -> Result<ChannelVo, ServiceError> {
        // G-14：实体读路径已自动解密，出参经 VO 明文回显（管理员配置回填语义）
        Ok(ChannelVo::from_model(
            &self
                .get_channel_model_by_id(channel_id, operator_tid)
                .await?,
        ))
    }

    /// 内部：查询渠道 Model（含越权校验；供 edit 等需要 ActiveModel 转移所有权的路径复用）
    async fn get_channel_model_by_id(
        &self,
        channel_id: i64,
        operator_tid: i64,
    ) -> Result<SysMsgChannelModel, ServiceError> {
        let model = self
            .channel_repo
            .find_active_by_id(channel_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.msg.channel_not_found")))?;
        // 越权防护：租户管理员不得读取其他租户消息渠道
        if !crate::common::tenant::tenant_allowed(operator_tid, model.tenant_id) {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }
        Ok(model)
    }

    /// 新增消息渠道
    pub async fn add_channel(
        &self,
        dto: ChannelAddDto,
        operator: &str,
        operator_tid: i64,
    ) -> Result<ChannelVo, ServiceError> {
        crate::common::i18n::validate(&dto)?;
        validate_channel_type(&dto.channel_type)?;
        Self::validate_config_json(&dto.config_json)?;

        if self.channel_repo.exists_by_code(&dto.channel_code).await? {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.msg.channel_code_duplicate"
            )));
        }

        let now = crate::common::datetime::now_naive();
        // G-14：config_json（含 SMTP 等凭据）走 EncryptedString 列类型，
        // Set 转换时自动加密（enc3 信封；密钥未配置时迁移期 fail-open 明文）
        let am = SysMsgChannelActiveModel {
            tenant_id: Set(operator_tid),
            channel_name: Set(dto.channel_name),
            channel_code: Set(dto.channel_code),
            channel_type: Set(dto.channel_type),
            config_json: Set(dto.config_json.map(EncryptedString::plaintext)),
            status: Set(dto.status.or(Some("0".to_string()))),
            remark: Set(dto.remark),
            create_by: Set(Some(operator.to_string())),
            create_time: Set(Some(now)),
            update_by: Set(Some(operator.to_string())),
            update_time: Set(Some(now)),
            del_flag: Set(Some("0".to_string())),
            ..Default::default()
        };
        let model = self.channel_repo.insert(am).await?;
        Ok(ChannelVo::from_model(&model))
    }

    /// 修改消息渠道
    pub async fn edit_channel(
        &self,
        dto: ChannelEditDto,
        operator: &str,
        operator_tid: i64,
    ) -> Result<ChannelVo, ServiceError> {
        crate::common::i18n::validate(&dto)?;
        validate_channel_type(&dto.channel_type)?;
        Self::validate_config_json(&dto.config_json)?;
        // 显式清空声明（批次 4）：白名单校验 + 与提交值冲突检测（400），缺省为空集
        let clears = crate::common::clear_fields::resolve(&dto)?;

        let existing = self.get_channel_by_id(dto.channel_id, operator_tid).await?;
        // 唯一编码校验（排除自身）
        if existing.channel_code != dto.channel_code
            && self.channel_repo.exists_by_code(&dto.channel_code).await?
        {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.msg.channel_code_duplicate"
            )));
        }

        // 部分更新语义快照（existing Model 随即被 `into()` 转移）：未传字段保持现值
        let existing = self
            .get_channel_model_by_id(dto.channel_id, operator_tid)
            .await?;
        let existing_status = existing.status.clone();
        let mut am: SysMsgChannelActiveModel = existing.into();
        am.channel_name = Set(dto.channel_name);
        am.channel_code = Set(dto.channel_code);
        am.channel_type = Set(dto.channel_type);
        // G-14：config_json 走 EncryptedString 列类型，Set 转换时自动加密。
        // **部分更新语义（2026-09-26 缺陷修复）**：仅当显式传入非空配置时才覆盖，
        // 否则保持现值——避免"只改名称"的 PUT 把已加密的渠道配置/密钥擦除为 NULL。
        if let Some(c) = dto.config_json.as_deref().filter(|c| !c.is_empty()) {
            am.config_json = Set(Some(EncryptedString::plaintext(c.to_string())));
        }
        // ③ 显式清空（批次 4）：`clearFields: ["configJson"]` ⇒ 写 NULL（清掉历史凭据）。
        //    与 ② 互斥由 `clear_fields::resolve` 的冲突检测保证（同时给值 + 声明清空 ⇒ 400）。
        if crate::common::clear_fields::is_cleared(&clears, "configJson") {
            am.config_json = Set(None);
        }
        // status 未传时保持现值，避免渠道被静默置 NULL 失效
        am.status = Set(dto.status.or(existing_status));
        am.remark = Set(dto.remark);
        am.update_by = Set(Some(operator.to_string()));
        am.update_time = Set(Some(crate::common::datetime::now_naive()));

        let model = self.channel_repo.update(am).await?;
        Ok(ChannelVo::from_model(&model))
    }

    /// 批量删除消息渠道（物理删除；被模板引用的渠道拒绝删除）
    pub async fn delete_channel(
        &self,
        channel_ids: Vec<i64>,
        operator_tid: i64,
    ) -> Result<(), ServiceError> {
        if channel_ids.is_empty() {
            return Ok(());
        }
        // b130：先去重保序再判缺失——`?ids=735,735` 是完全合法的幂等请求，
        // 用原始长度当分母会把它判成「不存在」并零删除（台账 b130 §1）。
        let channel_ids = crate::common::batch_ids::dedupe_preserving_order(&channel_ids);
        let existing = self.channel_repo.find_by_ids(&channel_ids).await?;
        if existing.len() != channel_ids.len() {
            return Err(ServiceError::not_found(&crate::tr!(
                "error.msg.channel_not_found"
            )));
        }
        // 越权防护：租户管理员不得跨租户删除消息渠道
        if existing
            .iter()
            .any(|c| !crate::common::tenant::tenant_allowed(operator_tid, c.tenant_id))
        {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }
        // 引用校验：任一渠道被启用模板引用则拒绝删除
        for channel in &existing {
            let refs = self
                .template_repo
                .count_by_channel_code(
                    &channel.channel_code,
                    crate::common::tenant::tenant_scope(operator_tid),
                )
                .await?;
            if refs > 0 {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.msg.channel_in_use",
                    channel_name = channel.channel_name
                )));
            }
        }
        self.channel_repo.delete_by_ids(channel_ids).await?;
        Ok(())
    }

    /// 渠道连通性测试（email 校验 SMTP 配置可用；sms/site 校验配置合法性）
    pub async fn test_channel(
        &self,
        channel_id: i64,
        operator_tid: i64,
    ) -> Result<(), ServiceError> {
        let channel = self
            .get_channel_model_by_id(channel_id, operator_tid)
            .await?;
        match channel.channel_type.as_str() {
            "email" => {
                // b144：布尔 `is_enabled()` 把"没配"和"配了但坏了"折成一个 false，
                // 于是渠道连通性测试在 SMTP 客户端构建失败时报"邮件未启用"——
                // 用户照提示去开开关，而开关本来就是开的。三态各有自己的文案与码值。
                match self.mailer.availability() {
                    crate::service::mailer_service::MailAvailability::Ready => Ok(()),
                    crate::service::mailer_service::MailAvailability::Off => Err(
                        ServiceError::bad_request(&crate::tr!("error.msg.mail_disabled")),
                    ),
                    crate::service::mailer_service::MailAvailability::Broken => Err(
                        ServiceError::new(503, crate::tr!("error.mail.transport_unavailable")),
                    ),
                }
            }
            "site" => Ok(()),
            "sms" => {
                // G-07：sms 校验配置完整性（gateway_url/鉴权头配对等），fail-closed。
                //
                // b144 顺带修掉一个**长期存在的形状错配**：这一支原先无条件按
                // `SmsChannelConfig`（通用网关形态，必含 `gateway_url`）解析，而云厂商渠道的
                // `config_json` 里根本没有 `gateway_url`（只有 `provider`/`endpoint`/凭据），
                // 于是**阿里云/腾讯云渠道的"测试"按钮永远报"配置无效"**——配置本身是合法的，
                // 判据用错了形态。现按 `detect_provider_kind` 分流（与 `dispatch` 同一把尺，
                // 避免出现第三份口径）。
                let raw_cfg = channel.config_json.as_ref().map(|e| e.0.as_str());
                let invalid =
                    || ServiceError::bad_request(&crate::tr!("error.msg.sms_config_invalid"));
                match crate::service::sms_provider::detect_provider_kind(raw_cfg) {
                    crate::service::sms_provider::SmsProviderKind::Generic => {
                        let cfg = crate::service::sms_provider::SmsChannelConfig::from_config_json(
                            raw_cfg,
                        )
                        .map_err(|e| {
                            tracing::warn!(
                                "短信渠道 {} 连通性测试：配置无效: {}",
                                channel.channel_code,
                                e
                            );
                            invalid()
                        })?;
                        let provider = crate::service::sms_provider::GenericHttpProvider::new();
                        provider.probe(&cfg).await.map_err(|e| {
                            tracing::warn!(
                                "短信渠道 {} 连通性测试：网关地址不可用: {}",
                                channel.channel_code,
                                e
                            );
                            ServiceError::bad_request(&format!(
                                "{}: {e}",
                                crate::tr!("error.msg.sms_config_invalid")
                            ))
                        })
                    }
                    kind => {
                        // 云厂商是模板制签名，"探活"要么真发一条、要么依赖厂商的 dry-run 端点
                        // （两家都没有统一形态）——刻意不伪造"测试成功"。这里只做与投递同口径的
                        // 配置校验（含 endpoint 的地址守卫），真实可达性由"测试发送"真投递验证，
                        // 与 IM 机器人那一支的既定语义一致。
                        crate::service::sms_provider::CloudSmsConfig::from_config_json(raw_cfg)
                            .map(|_| ())
                            .map_err(|e| {
                                tracing::warn!(
                                    "短信云渠道 {}（{kind:?}）连通性测试：配置无效: {}",
                                    channel.channel_code,
                                    e
                                );
                                invalid()
                            })
                    }
                }
            }
            // 批次十八：IM 机器人渠道连通性测试 = 配置解析 fail-closed（webhookUrl 形态/
            // secret 可选）；真实可达性由"测试发送"真投递验证（与 sms probe 同语义）
            "wecom_robot" | "dingtalk_robot" => {
                crate::service::im_robot_provider::ImRobotConfig::from_config_json(
                    channel.config_json.as_ref().map(|e| e.0.as_str()),
                )
                .map(|_| ())
                .map_err(|e| {
                    tracing::warn!(
                        "IM 机器人渠道 {} 连通性测试：配置无效: {}",
                        channel.channel_code,
                        e
                    );
                    ServiceError::bad_request(&crate::tr!("error.msg.robot_config_invalid"))
                })
            }
            _ => Err(ServiceError::bad_request(&crate::tr!(
                "error.msg.channel_type_invalid",
                channel_type = channel.channel_type.as_str()
            ))),
        }
    }

    // ==================== 消息模板 ====================

    /// 分页查询消息模板
    pub async fn get_template_page(
        &self,
        query: TemplateQueryDto,
        operator_tid: i64,
    ) -> Result<(Vec<SysMsgTemplateModel>, u64), ServiceError> {
        let page = PageDomain::from(&query);
        // 动态排序：白名单命中才生效，未命中/缺省由 repository 回退默认排序
        let sort = page.order_by_column.as_deref().and_then(|prop| {
            sort::resolve_column::<crate::entity::sys_msg_template::Entity>(
                prop,
                TEMPLATE_SORTABLE_COLUMNS,
            )
            .map(|col| SortOrder::new(col, sort::parse_direction(page.is_asc.as_deref())))
        });
        let (rows, total) = self
            .template_repo
            .find_page_filtered(
                page.offset(),
                page.limit(),
                query.template_name.as_deref(),
                query.template_code.as_deref(),
                query.channel_code.as_deref(),
                query.status.as_deref(),
                crate::common::tenant::tenant_scope(operator_tid),
                sort,
            )
            .await?;
        Ok((rows, total))
    }

    /// 查询模板详情
    pub async fn get_template_by_id(
        &self,
        template_id: i64,
        operator_tid: i64,
    ) -> Result<SysMsgTemplateModel, ServiceError> {
        let model = self
            .template_repo
            .find_active_by_id(template_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.msg.template_not_found")))?;
        // 越权防护：租户管理员不得读取其他租户消息模板
        if !crate::common::tenant::tenant_allowed(operator_tid, model.tenant_id) {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }
        Ok(model)
    }

    /// 校验模板绑定的渠道存在且启用（按模板租户维度查找渠道）
    async fn validate_channel_exists(
        &self,
        channel_code: &str,
        tenant_id: i64,
    ) -> Result<SysMsgChannelModel, ServiceError> {
        let channel = self
            .channel_repo
            .find_by_code(channel_code, crate::common::tenant::tenant_scope(tenant_id))
            .await?
            .ok_or_else(|| ServiceError::bad_request(&crate::tr!("error.msg.channel_not_found")))?;
        if !msg_enabled(&channel.status) {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.msg.channel_disabled"
            )));
        }
        Ok(channel)
    }

    /// 新增消息模板
    pub async fn add_template(
        &self,
        dto: TemplateAddDto,
        operator: &str,
        operator_tid: i64,
    ) -> Result<SysMsgTemplateModel, ServiceError> {
        crate::common::i18n::validate(&dto)?;
        let channel_code = dto
            .channel_code
            .clone()
            .unwrap_or_else(|| "email".to_string());
        self.validate_channel_exists(&channel_code, operator_tid)
            .await?;

        if self
            .template_repo
            .exists_by_code(&dto.template_code)
            .await?
        {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.msg.template_code_duplicate"
            )));
        }

        let now = crate::common::datetime::now_naive();
        let am = SysMsgTemplateActiveModel {
            tenant_id: Set(operator_tid),
            template_name: Set(dto.template_name),
            template_code: Set(dto.template_code),
            channel_code: Set(channel_code),
            template_subject: Set(dto.template_subject),
            template_content: Set(dto.template_content),
            status: Set(dto.status.or(Some("0".to_string()))),
            remark: Set(dto.remark),
            create_by: Set(Some(operator.to_string())),
            create_time: Set(Some(now)),
            update_by: Set(Some(operator.to_string())),
            update_time: Set(Some(now)),
            del_flag: Set(Some("0".to_string())),
            ..Default::default()
        };
        let model = self.template_repo.insert(am).await?;
        Ok(model)
    }

    /// 修改消息模板
    pub async fn edit_template(
        &self,
        dto: TemplateEditDto,
        operator: &str,
        operator_tid: i64,
    ) -> Result<SysMsgTemplateModel, ServiceError> {
        crate::common::i18n::validate(&dto)?;

        let existing = self
            .get_template_by_id(dto.template_id, operator_tid)
            .await?;
        // 部分更新语义（2026-09-26 缺陷修复）：未传渠道编码时保持现值，
        // 而非硬编码回落 "email"（否则"只改正文"的 PUT 会把模板静默切到 email 渠道）。
        let channel_code = dto
            .channel_code
            .clone()
            .unwrap_or_else(|| existing.channel_code.clone());
        self.validate_channel_exists(&channel_code, operator_tid)
            .await?;
        if existing.template_code != dto.template_code
            && self
                .template_repo
                .exists_by_code(&dto.template_code)
                .await?
        {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.msg.template_code_duplicate"
            )));
        }

        // status 未传时保持现值（避免模板被静默置 NULL 失效）
        let existing_status = existing.status.clone();
        let mut am: SysMsgTemplateActiveModel = existing.into();
        am.template_name = Set(dto.template_name);
        am.template_code = Set(dto.template_code);
        am.channel_code = Set(channel_code);
        am.template_subject = Set(dto.template_subject);
        am.template_content = Set(dto.template_content);
        am.status = Set(dto.status.or(existing_status));
        am.remark = Set(dto.remark);
        am.update_by = Set(Some(operator.to_string()));
        am.update_time = Set(Some(crate::common::datetime::now_naive()));

        let model = self.template_repo.update(am).await?;
        Ok(model)
    }

    /// 批量删除消息模板
    pub async fn delete_template(
        &self,
        template_ids: Vec<i64>,
        operator_tid: i64,
    ) -> Result<(), ServiceError> {
        if template_ids.is_empty() {
            return Ok(());
        }
        // b130：先去重保序再判缺失——`?ids=735,735` 是完全合法的幂等请求，
        // 用原始长度当分母会把它判成「不存在」并零删除（台账 b130 §1）。
        let template_ids = crate::common::batch_ids::dedupe_preserving_order(&template_ids);
        let existing = self.template_repo.find_by_ids(&template_ids).await?;
        if existing.len() != template_ids.len() {
            return Err(ServiceError::not_found(&crate::tr!(
                "error.msg.template_not_found"
            )));
        }
        // 越权防护：租户管理员不得跨租户删除消息模板
        if existing
            .iter()
            .any(|t| !crate::common::tenant::tenant_allowed(operator_tid, t.tenant_id))
        {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }
        self.template_repo.delete_by_ids(template_ids).await?;
        Ok(())
    }

    // ==================== 发送记录 ====================

    /// 分页查询发送记录
    pub async fn get_send_log_page(
        &self,
        query: SendLogQueryDto,
        operator_tid: i64,
    ) -> Result<(Vec<SysMsgSendLogModel>, u64), ServiceError> {
        let page = PageDomain::from(&query);
        // 动态排序：白名单命中才生效，未命中/缺省由 repository 回退默认排序
        let sort = page.order_by_column.as_deref().and_then(|prop| {
            sort::resolve_column::<crate::entity::sys_msg_send_log::Entity>(
                prop,
                SEND_LOG_SORTABLE_COLUMNS,
            )
            .map(|col| SortOrder::new(col, sort::parse_direction(page.is_asc.as_deref())))
        });
        // P1：时间解析统一走 parse_query_date（本地日→UTC），与全项目一致
        let begin_time = match query.begin_time.as_deref() {
            Some(s) if !s.is_empty() => Some(crate::common::datetime::parse_query_date(s)?),
            _ => None,
        };
        let end_time = match query.end_time.as_deref() {
            Some(s) if !s.is_empty() => Some(crate::common::datetime::parse_query_date(s)?),
            _ => None,
        };
        let (rows, total) = self
            .send_log_repo
            .find_page_filtered(
                page.offset(),
                page.limit(),
                query.to_addr.as_deref(),
                query.template_code.as_deref(),
                query.channel_code.as_deref(),
                query.status.as_deref(),
                begin_time,
                end_time,
                crate::common::tenant::tenant_scope(operator_tid),
                sort,
            )
            .await?;
        Ok((rows, total))
    }

    /// 批量删除发送记录
    pub async fn delete_send_logs(
        &self,
        log_ids: Vec<i64>,
        operator_tid: i64,
    ) -> Result<(), ServiceError> {
        if log_ids.is_empty() {
            return Ok(());
        }
        // b130：先去重保序再判缺失——`?ids=735,735` 是完全合法的幂等请求，
        // 用原始长度当分母会把它判成「不存在」并零删除（台账 b130 §1）。
        let log_ids = crate::common::batch_ids::dedupe_preserving_order(&log_ids);
        let existing = self.send_log_repo.find_by_ids(&log_ids).await?;
        if existing.len() != log_ids.len() {
            return Err(ServiceError::not_found(&crate::tr!(
                "error.msg.log_not_found"
            )));
        }
        // 越权防护：租户管理员不得跨租户删除发送记录
        if existing
            .iter()
            .any(|l| !crate::common::tenant::tenant_allowed(operator_tid, l.tenant_id))
        {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }
        self.send_log_repo.delete_by_ids(log_ids).await?;
        Ok(())
    }

    /// 保留期清理：删除 days 天前已完成投递的发送记录（批五十七）
    pub async fn clean_send_logs_expired(&self, days: i64) -> Result<u64, ServiceError> {
        let cutoff = crate::common::datetime::now_naive() - chrono::Duration::days(days);
        let result = self.send_log_repo.delete_older_than(cutoff, None).await?;
        Ok(result.rows_affected)
    }

    /// 清空发送记录（按操作者租户维度，禁止跨租户 mass-clean）
    pub async fn clean_send_logs(
        &self,
        limit: Option<u64>,
        operator_tid: i64,
    ) -> Result<u64, ServiceError> {
        let result = self
            .send_log_repo
            .clean(limit, crate::common::tenant::tenant_scope(operator_tid))
            .await?;
        Ok(result)
    }

    // ==================== 投递内核 ====================

    /// 按渠道类型实际投递消息
    ///
    /// - email：经 MailerService（全局 SMTP 配置）真实发送
    /// - sms：按渠道 `config_json.provider` 分发——generic 走自由文本 HTTP 网关，
    ///   aliyun/tencent 走云厂商模板制投递（需 `sms_ctx` 携带云端模板 code 与原始参数；
    ///   `send_log.sms_params` 快照保证重试可还原）
    /// - site：站内信投递（尊重用户偏好）
    async fn dispatch(
        &self,
        channel: &SysMsgChannelModel,
        to_addr: &str,
        subject: &str,
        content: &str,
        sms_ctx: Option<SmsCloudCtx<'_>>,
    ) -> Result<(), ServiceError> {
        match channel.channel_type.as_str() {
            "email" => {
                // b144：与渠道测试同一三态口径。此前这里 `!is_enabled()` 直接返回
                // "邮件未启用"的 400，而 SMTP 构建失败时**发送其实从未发生**，
                // 调用方（报表订阅 / 消息中心）会把它当成"渠道配置问题"而不是服务故障。
                match self.mailer.availability() {
                    crate::service::mailer_service::MailAvailability::Ready => {}
                    crate::service::mailer_service::MailAvailability::Off => {
                        return Err(ServiceError::bad_request(&crate::tr!(
                            "error.msg.mail_disabled"
                        )));
                    }
                    crate::service::mailer_service::MailAvailability::Broken => {
                        return Err(ServiceError::new(
                            503,
                            crate::tr!("error.mail.transport_unavailable"),
                        ));
                    }
                }
                self.mailer.send_text(to_addr, subject, content).await?;
                Ok(())
            }
            "sms" => {
                // G-07：真实投递——按渠道 config_json 的 provider 分发。
                // generic：自由文本 HTTP 网关（EncryptedString 读路径已解密）；
                // aliyun/tencent：云厂商模板制投递（真实签名 + 真实 HTTP），失败 Err
                // 交由调用方记 status='2' 待重试（B6：超时 + 重试上限 + 失败审计）。
                let raw_cfg = channel.config_json.as_ref().map(|e| e.0.as_str());
                let provider_kind = crate::service::sms_provider::detect_provider_kind(raw_cfg);
                match provider_kind {
                    crate::service::sms_provider::SmsProviderKind::Generic => {
                        let cfg = crate::service::sms_provider::SmsChannelConfig::from_config_json(
                            raw_cfg,
                        )
                        .map_err(|e| {
                            tracing::error!("短信渠道 {} 配置无效: {}", channel.channel_code, e);
                            ServiceError::bad_request(&crate::tr!("error.msg.sms_config_invalid"))
                        })?;
                        let provider = crate::service::sms_provider::GenericHttpProvider::new();
                        // b72（AGENTS #4）：短信属外部依赖，必须有组件级指标（generic/aliyun/tencent
                        // 三家共用 `component="sms"`，按渠道 kind 无法区分结局，故只区分 outcome）
                        let sms_started = std::time::Instant::now();
                        let gateway_id =
                            provider.send(&cfg, to_addr, content).await.map_err(|e| {
                                crate::observability::metrics::MetricsRegistry::global()
                                    .record_outbound(
                                        "sms",
                                        "error",
                                        sms_started.elapsed().as_secs_f64(),
                                    );
                                tracing::error!(
                                    "短信投递失败渠道={} to={}: {}",
                                    channel.channel_code,
                                    to_addr,
                                    e
                                );
                                ServiceError::internal(&crate::tr!("error.msg.sms_send_failed"))
                            })?;
                        crate::observability::metrics::MetricsRegistry::global().record_outbound(
                            "sms",
                            "ok",
                            sms_started.elapsed().as_secs_f64(),
                        );
                        tracing::info!(
                            "短信投递受理成功渠道={} to={} 网关回执={}",
                            channel.channel_code,
                            to_addr,
                            gateway_id
                        );
                    }
                    kind @ (crate::service::sms_provider::SmsProviderKind::Aliyun
                    | crate::service::sms_provider::SmsProviderKind::Tencent) => {
                        // 云厂商为模板制：必须携带云端模板 code 与原始参数（重试由
                        // send_log.sms_params 快照还原）
                        let Some(ctx) = sms_ctx else {
                            return Err(ServiceError::bad_request(&crate::tr!(
                                "error.msg.sms_template_code_required"
                            )));
                        };
                        let cloud =
                            crate::service::sms_provider::CloudSmsConfig::from_config_json(raw_cfg)
                                .map_err(|e| {
                                    tracing::error!(
                                        "短信云渠道 {} 配置无效: {}",
                                        channel.channel_code,
                                        e
                                    );
                                    ServiceError::bad_request(&crate::tr!(
                                        "error.msg.sms_config_invalid"
                                    ))
                                })?;
                        let params: serde_json::Value =
                            serde_json::from_str(&ctx.params_json).unwrap_or(serde_json::json!({}));
                        let cloud_started = std::time::Instant::now();
                        let result = match kind {
                            crate::service::sms_provider::SmsProviderKind::Aliyun => {
                                crate::service::sms_provider::AliyunSmsProvider::new()
                                    .send_templated(&cloud, to_addr, ctx.template_code, &params)
                                    .await
                            }
                            _ => {
                                crate::service::sms_provider::TencentSmsProvider::new()
                                    .send_templated(&cloud, to_addr, ctx.template_code, &params)
                                    .await
                            }
                        };
                        match result {
                            Ok(receipt) => {
                                crate::observability::metrics::MetricsRegistry::global()
                                    .record_outbound(
                                        "sms",
                                        "ok",
                                        cloud_started.elapsed().as_secs_f64(),
                                    );
                                tracing::info!(
                                    "云厂商短信受理成功渠道={} provider={:?} to={} code={} 回执={}",
                                    channel.channel_code,
                                    kind,
                                    to_addr,
                                    ctx.template_code,
                                    receipt
                                );
                            }
                            Err(e) => {
                                crate::observability::metrics::MetricsRegistry::global()
                                    .record_outbound(
                                        "sms",
                                        "error",
                                        cloud_started.elapsed().as_secs_f64(),
                                    );
                                tracing::error!(
                                    "云厂商短信投递失败渠道={} to={}: {}",
                                    channel.channel_code,
                                    to_addr,
                                    e
                                );
                                return Err(ServiceError::internal(&crate::tr!(
                                    "error.msg.sms_send_failed"
                                )));
                            }
                        }
                    }
                }
                Ok(())
            }
            "site" => {
                // 站内信投递尊重目标用户消息偏好（站内信开关 sysmsg_notify + 免打扰窗口）：
                // 用户 opt-out 或处于免打扰时间窗内则跳过投递（to_addr 约定为目标用户 id）。
                let Ok(user_id) = to_addr.trim().parse::<i64>() else {
                    return Ok(());
                };
                // b71 吞错治理：原 `if let Ok(Some(pref)) = …await` 把**数据库故障**折叠成
                // "无偏好 ⇒ 允许投递"。保留"读不到偏好就按默认口径投递"的可用性取舍
                // （站内信是系统内记录，静默丢弃同样失真），但故障必须 WARN 留痕，
                // 否则免打扰在 DB 抖动期间被违反且无从排障。
                match self.pref_repo.find_by_user_id(user_id).await {
                    Ok(Some(pref)) => {
                        if !allows_delivery(PrefChannel::Sysmsg, &pref, &now_hm_str()) {
                            tracing::info!("站内信被用户消息偏好/免打扰拦截: to={}", to_addr);
                            return Ok(());
                        }
                    }
                    Ok(None) => {}
                    Err(e) => {
                        tracing::warn!(user_id, error = %e, "站内信偏好读取失败，按默认口径投递（免打扰可能未生效）");
                    }
                }
                tracing::info!("消息渠道 site 站内信投递（系统内记录）: to={}", to_addr);
                Ok(())
            }
            // 批次十八（G-15b 更优替代）：IM 群机器人——模板渲染后的 content 组装为
            // text 消息 POST 到群 webhook；errcode != 0 / HTTP 失败 → Err（走重试链）。
            // to_addr 对群机器人无意义（忽略）；config_json 存 webhookUrl [+ 钉钉 secret]。
            "wecom_robot" | "dingtalk_robot" => {
                let raw_cfg = channel.config_json.as_ref().map(|e| e.0.as_str());
                let robot_cfg =
                    crate::service::im_robot_provider::ImRobotConfig::from_config_json(raw_cfg)
                        .map_err(|e| {
                            tracing::error!(
                                "IM 机器人渠道 {} 配置无效: {}",
                                channel.channel_code,
                                e
                            );
                            ServiceError::bad_request(&crate::tr!("error.msg.robot_config_invalid"))
                        })?;
                // b72（AGENTS #4）：IM 群机器人属外部 HTTP 依赖，同样纳入组件级指标
                let robot_started = std::time::Instant::now();
                let result = if channel.channel_type == "wecom_robot" {
                    crate::service::im_robot_provider::WeComRobotProvider::new()
                        .send(&robot_cfg, content)
                        .await
                } else {
                    crate::service::im_robot_provider::DingTalkRobotProvider::new()
                        .send(&robot_cfg, content)
                        .await
                };
                match result {
                    Ok(()) => {
                        crate::observability::metrics::MetricsRegistry::global().record_outbound(
                            "im_robot",
                            "ok",
                            robot_started.elapsed().as_secs_f64(),
                        );
                        tracing::info!(
                            "IM 机器人投递成功渠道={} type={}",
                            channel.channel_code,
                            channel.channel_type
                        );
                        Ok(())
                    }
                    Err(e) => {
                        crate::observability::metrics::MetricsRegistry::global().record_outbound(
                            "im_robot",
                            "error",
                            robot_started.elapsed().as_secs_f64(),
                        );
                        tracing::error!(
                            "IM 机器人投递失败渠道={} type={}: {}",
                            channel.channel_code,
                            channel.channel_type,
                            e
                        );
                        Err(ServiceError::internal(&crate::tr!(
                            "error.msg.robot_send_failed"
                        )))
                    }
                }
            }
            _ => Err(ServiceError::bad_request(&crate::tr!(
                "error.msg.channel_type_invalid",
                channel_type = channel.channel_type.as_str()
            ))),
        }
    }

    // ==================== 直接发送 & 重试 ====================

    /// 解析发送目标（模板行 + 实际投递渠道行）——** [`Self::send`] 用的就是这一份判定**。
    ///
    /// 为什么单独成函数（b150 评审 B1）：告警规则的 `add` / `edit` 必须在**配置期**就
    /// 证明"这条通知真得出去"。改造前校验只判"这一行存不存在"（`find_by_id` 连软删
    /// 都不剔），于是软删 / 停用的渠道或模板照样 200 落库，直到触发时 `send` 在
    /// `DelFlag='0'` 或 `status='0'` 上失败 ⇒ 运维界面写着"已配通知"、实际永久漏通知。
    /// 把同一套判定抄第二遍必然漂（AGENTS ㉘），所以校验侧调用的就是发送侧的这一个函数。
    ///
    /// `channel_code = None` 时取模板默认渠道（与改造前的 `send` 逐字等价）。
    /// 错误语义与顺序保持 `send` 原样：模板缺失 404 → 跨租户 403 → 模板停用 400 →
    /// 渠道缺失 404 → 渠道停用 400。
    ///
    /// 判据载体：`integration_tests::monitor_alert::test_alert_notify_targets_reference_integrity`
    /// （软删/停用/跨租户三种形状各判"400 **且零落库**"，合法配对为对照组）+
    /// `sys_msg_service` 的等价性单测（`send` 抽出的这段判定与抽取前逐条同结局）。
    pub async fn resolve_send_targets(
        &self,
        template_code: &str,
        channel_code: Option<&str>,
        operator_tid: i64,
    ) -> Result<(SysMsgTemplateModel, SysMsgChannelModel), ServiceError> {
        let template = self
            .template_repo
            // 按编码全局查找后做 tenant_allowed 判定（跨租户明确返回 403，不静默降级）
            .find_by_code(template_code, None)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.msg.template_not_found")))?;
        // 越权防护：租户管理员不得跨租户使用消息模板
        if !crate::common::tenant::tenant_allowed(operator_tid, template.tenant_id) {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }
        if !msg_enabled(&template.status) {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.msg.template_disabled"
            )));
        }

        let resolved_channel_code = channel_code.unwrap_or(template.channel_code.as_str());
        let channel = self
            .channel_repo
            .find_by_code(
                resolved_channel_code,
                crate::common::tenant::tenant_scope(template.tenant_id),
            )
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.msg.channel_not_found")))?;
        if !msg_enabled(&channel.status) {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.msg.channel_disabled"
            )));
        }
        Ok((template, channel))
    }

    /// 按模板 + 渠道 + 参数直接发送，并写入发送记录
    ///
    /// 投递成功记录 status='0'；投递失败记录 status='2'（待重试）并由重试机制兜底。
    pub async fn send(
        &self,
        dto: SendDto,
        operator: &str,
        operator_tid: i64,
    ) -> Result<SysMsgSendLogModel, ServiceError> {
        // 校验排在解析**之前**是错误语义的一部分：入参形状不成立（模板编码空 / 收件地址超长）
        // 必须回 400，而不是先去查库回 404。`send_resolved` 里那句校验是给"不经本函数"
        // 的调用点（告警触发期）兜底的，两者对同一个 dto 结论相同。
        crate::common::i18n::validate(&dto)?;

        let (template, channel) = self
            .resolve_send_targets(
                &dto.template_code,
                dto.channel_code.as_deref(),
                operator_tid,
            )
            .await?;
        self.send_resolved(dto, template, channel, operator).await
    }

    /// 投递**已经解析好的**模板行 + 渠道行——`send` 解析之后的那一段，抽出来是单一实现。
    ///
    /// 为什么要这个入口（b150 评审 B1 的第二半）：告警规则在**配置期**已经用
    /// `resolve_send_targets` 校验过某一对具体的行，触发期若再调 `send`，就会**第二次**
    /// 按 `code + 模板租户` 解析一次。两次解析之间的任何差异（渠道在这中间被改/停用、
    /// 唯一键形状变化）都会让"校验过的那一行"与"真正投递的那一行"不是同一行——
    /// 而 AGENTS 铁律①要求派生结论的成立前提由**代码路径**保证，不得靠注释声明"天然成立"。
    /// 让触发期直接消费配置期返回的那两行，这条缝隙结构上不存在。
    pub async fn send_resolved(
        &self,
        dto: SendDto,
        template: SysMsgTemplateModel,
        channel: SysMsgChannelModel,
        operator: &str,
    ) -> Result<SysMsgSendLogModel, ServiceError> {
        crate::common::i18n::validate(&dto)?;

        let subject = render_template(&template.template_subject, &dto.params);
        let content = render_template(&template.template_content, &dto.params);
        let now = crate::common::datetime::now_naive();

        // G-07 扩展：sms 渠道记录原始参数快照（云厂商重试还原用）；云端模板 code 存在时
        // 组装模板制投递上下文（generic 网关忽略 sms_ctx，自由文本照投）
        let sms_params_snapshot = if channel.channel_type == "sms" {
            serde_json::to_string(&dto.params).ok()
        } else {
            None
        };
        let sms_ctx = template
            .sms_template_code
            .as_deref()
            .filter(|c| !c.trim().is_empty())
            .map(|c| SmsCloudCtx {
                template_code: c,
                params_json: sms_params_snapshot.clone().unwrap_or_else(|| "{}".into()),
            });

        let (status, last_error, send_time) = match self
            .dispatch(&channel, &dto.to_addr, &subject, &content, sms_ctx)
            .await
        {
            Ok(()) => ("0".to_string(), None, Some(now)),
            Err(e) => {
                tracing::warn!(
                    "消息发送失败 template={}, to={}: {}",
                    dto.template_code,
                    dto.to_addr,
                    e.message
                );
                // 投递失败 → 待重试
                ("2".to_string(), Some(e.message.clone()), None)
            }
        };

        let am = SysMsgSendLogActiveModel {
            // 运行期产物：归所属模板租户（可能由定时/异步投递触发，无操作者上下文）
            tenant_id: Set(template.tenant_id),
            template_code: Set(Some(dto.template_code)),
            channel_code: Set(Some(channel.channel_code.clone())),
            to_addr: Set(dto.to_addr),
            subject: Set(Some(subject)),
            content: Set(Some(content)),
            sms_params: Set(sms_params_snapshot),
            status: Set(Some(status)),
            retry_count: Set(Some(0)),
            max_retry_count: Set(Some(DEFAULT_MAX_RETRY)),
            last_error: Set(last_error),
            send_time: Set(send_time),
            remark: Set(Some(format!("operator={}", operator))),
            create_time: Set(Some(now)),
            ..Default::default()
        };
        let model = self.send_log_repo.insert(am).await?;
        Ok(model)
    }

    /// 按 log_id 重试发送记录（mark_pending_retry 后调用，或直接对指定记录重发）
    ///
    /// 复用记录中已渲染的 subject/content；成功置 status='0'，
    /// 失败累加 retry_count，未达上限保持 status='2'，达到上限置 status='1'。
    pub async fn retry_logs(
        &self,
        log_ids: Vec<i64>,
        operator_tid: i64,
    ) -> Result<u64, ServiceError> {
        if log_ids.is_empty() {
            return Ok(0);
        }
        let logs = self.send_log_repo.find_by_ids(&log_ids).await?;
        if logs.is_empty() {
            return Err(ServiceError::not_found(&crate::tr!(
                "error.msg.log_not_found"
            )));
        }
        // 越权防护：租户管理员不得跨租户重试发送记录
        if logs
            .iter()
            .any(|l| !crate::common::tenant::tenant_allowed(operator_tid, l.tenant_id))
        {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }
        self.retry_loaded_logs(logs, OrphanChannelPolicy::AbortBatch)
            .await
    }

    /// 对**已加载的行**逐条重试，认领版本号取行加载时的 `retry_count`。
    ///
    /// 为什么必须用加载时的快照而不是在循环里重读：`retry_pending` 的两步之间
    /// （`find_pending_retry` → 认领）正是最宽的并发窗口——重读会让两个调度实例
    /// 各自拿到"已经被对方推进过的"新版本、双双通过 CAS，重复投递照旧发生。
    ///
    /// b130（N-129-B）：渠道解析放在**任何认领与投递之前**做完全批解析。旧实现把
    /// `find_by_code` 写在循环里 `?` 上抛 ⇒ 批内第 3 条的渠道已被删除时，前 2 条已经
    /// 真实投递出去（`dispatch` 不可回滚），接口却回 404 且不返回 `processed`——
    /// 用户无法判断哪些真的发出去了，这是**静默的部分成功**，比整批拒绝坏得多。
    /// 解析通过后，投递用的就是同一份渠道快照（不再二次查询，避免两处口径漂移）。
    ///
    /// `orphan_policy` 的两个取值**刻意方向相反**（见该枚举的注释）：显式 id 的批次要
    /// 原子拒绝，调度器自选的批次必须能排空——单行前置失效若让整批每轮都失败，
    /// 队列会永久卡在那一行上，比部分成功更糟。
    async fn retry_loaded_logs(
        &self,
        logs: Vec<crate::entity::sys_msg_send_log::Model>,
        orphan_policy: OrphanChannelPolicy,
    ) -> Result<u64, ServiceError> {
        let mut resolved: Vec<(crate::entity::sys_msg_send_log::Model, _)> =
            Vec::with_capacity(logs.len());
        let mut orphans: Vec<crate::entity::sys_msg_send_log::Model> = Vec::new();
        for log in logs {
            let channel_code = log.channel_code.clone().unwrap_or_default();
            match self
                .channel_repo
                .find_by_code(
                    &channel_code,
                    crate::common::tenant::tenant_scope(log.tenant_id),
                )
                .await?
            {
                Some(channel) => resolved.push((log, channel)),
                None => orphans.push(log),
            }
        }

        match orphan_policy {
            OrphanChannelPolicy::AbortBatch => {
                if let Some(orphan) = orphans.first() {
                    return Err(ServiceError::not_found(&crate::tr!(
                        "error.msg.retry_channel_missing",
                        log_id = orphan.log_id
                    )));
                }
            }
            OrphanChannelPolicy::FailRow => {
                // 渠道已消失 = 这条**永远投不出去**：落终态失败并写明原因，
                // 让批次能继续排空。用户补建渠道后可手动「标记待重试」把它交回队列。
                for orphan in &orphans {
                    let retry_count = orphan.retry_count.unwrap_or(0) + 1;
                    let reason =
                        crate::tr!("error.msg.retry_channel_missing", log_id = orphan.log_id);
                    tracing::warn!(
                        log_id = orphan.log_id,
                        channel_code = orphan.channel_code.as_deref().unwrap_or(""),
                        "重试批次的投递渠道已不存在：该行落终态失败，批内其它行照常重试"
                    );
                    self.send_log_repo
                        .update(SysMsgSendLogActiveModel {
                            log_id: Set(orphan.log_id),
                            status: Set(Some("1".to_string())),
                            retry_count: Set(Some(retry_count)),
                            last_error: Set(Some(reason)),
                            ..Default::default()
                        })
                        .await?;
                }
            }
        }

        let handled_orphans = orphans.len() as u64;
        let mut processed = 0u64;
        for (log, channel) in resolved {
            let subject = log.subject.clone().unwrap_or_default();
            let content = log.content.clone().unwrap_or_default();
            let now = crate::common::datetime::now_naive();

            // G-07 扩展：sms 渠道重试时还原云厂商投递上下文——云端模板 code 从原模板行取
            // （log.template_code 是本系统模板编码），原始参数从 sms_params 快照还原
            let cloud_code: Option<String> = if channel.channel_type == "sms" {
                match log.template_code.as_deref() {
                    Some(tc) => {
                        let t = self
                            .template_repo
                            .find_by_code(tc, crate::common::tenant::tenant_scope(log.tenant_id))
                            .await?;
                        t.and_then(|t| t.sms_template_code)
                    }
                    None => None,
                }
            } else {
                None
            };
            let sms_ctx = cloud_code.as_deref().map(|c| SmsCloudCtx {
                template_code: c,
                params_json: log.sms_params.clone().unwrap_or_else(|| "{}".into()),
            });

            // 原子认领（b129）：`dispatch` 是**真实外部投递**，不可回滚。两个并发重试原先都
            // 从同一份快照出发 ⇒ 各投一次（重复短信/邮件）、两次回写同一个 retry_count
            // （丢一次计数）、成功与失败结局互相覆盖。`claim_retry` 以 retry_count 为版本号
            // 做条件更新，只有抢到的那一次才允许投递；抢不到说明同一条记录已被另一次
            // 同版本重试认领 ⇒ 跳过本行，继续处理批内其它记录。
            let expected_retry_count = log.retry_count.unwrap_or(0);
            if !self
                .send_log_repo
                .claim_retry(log.log_id, expected_retry_count)
                .await?
            {
                tracing::info!(
                    log_id = log.log_id,
                    "重试已被其他请求认领（retry_count 版本号已前移），跳过以避免重复外部投递"
                );
                continue;
            }

            let (status, last_error, send_time, retry_count) = match self
                .dispatch(&channel, &log.to_addr, &subject, &content, sms_ctx)
                .await
            {
                Ok(()) => (
                    "0".to_string(),
                    None,
                    Some(now),
                    // 认领时已把 retry_count 加到 expected+1，这里写回同一个值，
                    // 避免「先加一又写回旧值」把认领记号冲掉。
                    expected_retry_count + 1,
                ),
                Err(e) => {
                    let retry_count = expected_retry_count + 1;
                    let max = log.max_retry_count.unwrap_or(DEFAULT_MAX_RETRY);
                    let status = if retry_count >= max { "1" } else { "2" };
                    (
                        status.to_string(),
                        Some(e.message.clone()),
                        None,
                        retry_count,
                    )
                }
            };

            let am = SysMsgSendLogActiveModel {
                log_id: Set(log.log_id),
                status: Set(Some(status)),
                retry_count: Set(Some(retry_count)),
                last_error: Set(last_error),
                send_time: Set(send_time),
                ..Default::default()
            };
            self.send_log_repo.update(am).await?;
            processed += 1;
        }
        Ok(processed + handled_orphans)
    }

    /// 把指定 log_id 交回重试队列（前端「标记待重试」按钮）：
    /// 仅失败终态行生效，成功行由仓储层的 `status='1'` 过滤跳过（防重复投递）。
    pub async fn mark_pending_retry(
        &self,
        log_ids: &[i64],
        operator_tid: i64,
    ) -> Result<u64, ServiceError> {
        if log_ids.is_empty() {
            return Ok(0);
        }
        let existing = self.send_log_repo.find_by_ids(log_ids).await?;
        // 越权防护：租户管理员不得跨租户标记发送记录
        if existing
            .iter()
            .any(|l| !crate::common::tenant::tenant_allowed(operator_tid, l.tenant_id))
        {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }
        let result = self.send_log_repo.mark_pending_retry(log_ids).await?;
        Ok(result.rows_affected)
    }

    /// 待重试批次批量重试（定时任务调用）
    ///
    /// 查询 status='2' 且 retry_count < max_retry_count 的记录，最多 batch_limit 条，逐条重发。
    ///
    /// 返回值 = **本轮处理的条数**（真正投递的 + 因投递渠道已删除而落终态失败的）。
    /// 后者必须计入：若只数"投递过几条"，一批全是死信时会打出 0，与"本轮无事可做"
    /// 逐字节同形，而队列其实被清理过（b130）。
    pub async fn retry_pending(
        &self,
        batch_limit: u64,
        operator_tid: i64,
    ) -> Result<u64, ServiceError> {
        let pending = self
            .send_log_repo
            .find_pending_retry(
                batch_limit,
                crate::common::tenant::tenant_scope(operator_tid),
            )
            .await?;
        if pending.is_empty() {
            return Ok(0);
        }
        // 直接把**这批快照行**交给重试体：不走 `retry_logs(ids)` 的二次加载，
        // 否则两次调度各自重读会拿到不同版本、双双通过认领（b129 台账 §1 C）。
        self.retry_loaded_logs(pending, OrphanChannelPolicy::FailRow)
            .await
    }

    /// 解析逗号分隔 id 列表（严格：任一项非法即 400，不静默丢弃）
    pub fn parse_ids(ids: &str) -> Result<Vec<i64>, ServiceError> {
        Ok(parse_id_list::<i64>(ids)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_render_template_basic() {
        let mut params = HashMap::new();
        params.insert("name".to_string(), "Alice".to_string());
        params.insert("code".to_string(), "A-123".to_string());
        let out = render_template("Hi {{name}}, your code is {{code}}.", &params);
        assert_eq!(out, "Hi Alice, your code is A-123.");
    }

    #[test]
    fn test_render_template_missing_var_blank() {
        let params = HashMap::new();
        let out = render_template("你好 {{name}} 先生", &params);
        assert_eq!(out, "你好  先生");
    }

    #[test]
    fn test_render_template_no_placeholder_untouched() {
        let params = HashMap::new();
        let out = render_template("纯文本内容，无占位符", &params);
        assert_eq!(out, "纯文本内容，无占位符");
    }

    #[test]
    fn test_render_template_unclosed_brace_literal() {
        let params = HashMap::new();
        let out = render_template("开头的 {{未闭合", &params);
        assert_eq!(out, "开头的 {{未闭合");
    }

    #[test]
    fn test_render_template_trimmed_key() {
        let mut params = HashMap::new();
        params.insert("user".to_string(), "bob".to_string());
        let out = render_template("{{ user }}", &params);
        assert_eq!(out, "bob");
    }

    #[test]
    fn test_validate_channel_type_whitelist() {
        assert!(validate_channel_type("email").is_ok());
        assert!(validate_channel_type("sms").is_ok());
        assert!(validate_channel_type("site").is_ok());
        assert!(validate_channel_type("wechat").is_err());
        assert!(validate_channel_type("").is_err());
    }

    #[test]
    fn test_validate_config_json_valid() {
        assert!(SysMsgService::validate_config_json(&None).is_ok());
        assert!(
            SysMsgService::validate_config_json(&Some(
                r#"{"host":"smtp.example.com"}"#.to_string()
            ))
            .is_ok()
        );
    }

    #[test]
    fn test_validate_config_json_invalid() {
        let err =
            SysMsgService::validate_config_json(&Some("{not valid json".to_string())).unwrap_err();
        assert_eq!(err.code, 400);
    }
    /// 生产码切片（剔除本测试模块）：needle 若按全文匹配会被测试源码自己喂饱（AGENTS ㊴）。
    fn production_src() -> &'static str {
        let src = include_str!("sys_msg_service.rs");
        let cut = src
            .find(
                "
#[cfg(test)]
mod tests {",
            )
            .expect("测试模块边界必须存在");
        &src[..cut]
    }

    /// 接线反查：重试必须先按「加载时的快照版本」认领，再投递；批量路径不得二次加载。
    #[test]
    fn retry_paths_claim_from_the_loaded_snapshot() {
        let src = production_src();
        assert_eq!(
            src.matches("retry_loaded_logs(").count(),
            3,
            "重试体只允许定义 1 处 + 两个入口各调用 1 处"
        );
        assert_eq!(
            src.matches("claim_retry(").count(),
            1,
            "认领必须只有一处（在重试体内）"
        );

        // 重试体：认领必须排在真实投递之前，抢不到时跳过本行而不是继续投递
        let start = src
            .find("async fn retry_loaded_logs(")
            .expect("retry_loaded_logs 必须存在");
        let end = src[start..]
            .find("/// 把指定 log_id 交回重试队列")
            .expect("重试体与下一个函数的边界必须存在")
            + start;
        let body = &src[start..end];
        let claim = body.find("claim_retry(").expect("必须调用 claim_retry");
        let dispatch = body.find(".dispatch(").expect("必须存在真实投递");
        assert!(claim < dispatch, "认领必须先于真实投递");
        assert!(body.contains("continue;"), "抢不到认领必须跳过本行");

        // 调度器入口：必须把 find_pending_retry 的快照直接交给重试体
        let p_start = src
            .find("pub async fn retry_pending(")
            .expect("retry_pending 必须存在");
        let p_end = src[p_start..]
            .find("/// 解析逗号分隔 id 列表")
            .expect("retry_pending 与下一个函数的边界必须存在")
            + p_start;
        let p_body = &src[p_start..p_end];
        assert!(
            !p_body.contains("self.retry_logs("),
            "retry_pending 不得二次加载（会丢掉快照版本号，两次调度双双通过认领）"
        );
        assert!(
            // 第二个实参是「渠道已消失」的策略，不是"重新加载"：真正的口径是
            // **快照行原样传入**——`retry_logs(` 仍被禁，`find_by_ids` 不得出现在这里。
            p_body.contains("self.retry_loaded_logs(pending,"),
            "retry_pending 必须把快照行直接交给重试体"
        );
    }

    /// 启用态判定的**三态**：NULL 不得读成"启用"。
    ///
    /// 这一条是纯函数判据，集成测试造不出 NULL（两条写入来路都显式给 `'0'`），
    /// 所以只能在这里钉方向——把它"放宽"成 `status.as_deref() != Some("1")` 之后，
    /// 一条状态不明的渠道会通过配置期校验并真的被发送。
    #[test]
    fn msg_enabled_is_fail_closed_on_unknown_status() {
        assert!(msg_enabled(&Some("0".to_string())), "'0' = 启用");
        assert!(!msg_enabled(&Some("1".to_string())), "'1' = 停用");
        assert!(
            !msg_enabled(&Some("01".to_string())),
            "必须逐字等于启用码，不得用前缀/包含判定"
        );
        assert!(
            !msg_enabled(&None),
            "NULL（读不到状态）必须按未启用处理，与 `AGENTS` 判据⑧同向"
        );
    }

    /// b150 评审 B1 的形状锁：消息配置的"能不能发"只有**一份**判定，且配置期与发送期
    /// 共用同一个解析出口。
    ///
    /// 立的案是告警规则那侧曾自己写了一份"这一行存不存在"，而发送侧写的是
    /// `DelFlag='0'` + 启用码 + 按模板租户取渠道 ⇒ 软删/停用/跨租户配对照样 200
    /// 落库、永久漏通知。两份实现必然漂（AGENTS ㉘），所以这一族由本锁钉住"不许有第二份"：
    /// ① 生产码里不得再出现状态字面比较（`msg_enabled` 自己用常量，不参与匹配）；
    /// ② 判定调用点数量固定，新增旁路或删站点都必须同步这条锁；
    /// ③ `send` 必须经 `resolve_send_targets`，不得把那段判定复制回自己体内；
    /// ④ 可证伪：合成违规必须被同一个 needle 数到。
    #[test]
    fn enablement_predicate_is_the_single_authority() {
        let src = production_src();
        // needle 用拼接得到：反向 needle 不得以连续字面量出现在被检文本可达的范围内
        // （AGENTS ㊴②）。这里靠 production_src() 已剔测试模块，拼接是第二道保险。
        let enabled_lit = concat!("Some", "(\"0\")");
        let disabled_lit = concat!("Some", "(\"1\")");
        for needle in [enabled_lit, disabled_lit] {
            assert_eq!(
                src.matches(needle).count(),
                0,
                "启用态只能由 `msg_enabled` 判，生产码不得再写字面比较；命中形状: {needle}"
            );
        }
        // 1 处定义 + 4 个判定站点（模板渲染回落 / 渠道存在性 / 模板启用 / 渠道启用）
        assert_eq!(
            src.matches("msg_enabled(").count(),
            5,
            "判定调用点必须逐条在册；新增旁路或删站点都要同步这条锁"
        );
        assert_eq!(
            src.matches("resolve_send_targets(").count(),
            2,
            "解析出口必须只有 1 定义 + 1 消费（send）；告警侧那份是跨文件 pub 调用，不在本文件计数内"
        );

        // send **函数体**内不得再出现"自己判启用态"的形状（取配平体而不是"到下一段注释"：
        // 边界靠相邻函数的注释文本，别人改名就会把别的函数体计进来判红——本仓已三次踩到）
        let send_body = crate::common::prod_scan::fn_body(src, "pub async fn send(")
            .expect("send 必须存在且花括号闭合（B1 的发送侧入口）");
        assert!(
            send_body.contains("resolve_send_targets("),
            "send 必须经共用解析出口，否则配置期校验与发送期判定是两份东西"
        );
        for needle in ["template_disabled", "channel_disabled", enabled_lit] {
            assert!(
                !send_body.contains(needle),
                "send 体内不得再写一份启用态判定/文案，那正是第二份实现：命中 {needle}"
            );
        }

        // 合成违规必须被同一条尺数到（只"期望它含 needle"是恒真断言，等于没测）
        let synthetic = format!("{src}\nif c.status.as_deref() != {enabled_lit} {{ return; }}\n");
        assert_eq!(
            synthetic.matches(enabled_lit).count(),
            1,
            "needle 必须恰好抓到合成违规这一个形状"
        );
    }

    /// b150 收口：投递段只能有**一份**实现（`send` = 解析 + 委托，`send_resolved` = 渲染 + 投递 + 留痕）。
    ///
    /// 立的案是告警触发期原本调 `send`，于是同一次通知被解析**两次**（配置期一次、投递前一次）。
    /// 两次取值今天恰好同一行，依据只是"code 列全局唯一"这条 DDL 事实（见
    /// `code_columns_are_globally_unique_in_migrated_schema`），而不是代码路径 ⇒ 一旦有人把
    /// `send` 的后半段复制回去，"校验过的行 == 投递的行"就重新变成一个假设。
    #[test]
    fn delivery_tail_has_exactly_one_implementation() {
        let src = production_src();
        // **刀口只落在代码上**：注释与字符串字面量里的 `send_resolved(` 不得进计数——否则"给这段
        // 代码写一句文档"就会让锁假红（本仓真实前例是 `#[cfg(test)]` 那句把生产码从采集面删掉）。
        // 掩码逐字节等长，所以 `fn_body` 的偏移照常可用；`fn_body` 返回切片的输入是掩码文本，
        // 于是它交回来的也是"只剩代码"的那一段。
        let code = crate::common::prod_scan::masked_body_source(src);
        // 定义唯一：投递后半段在这份文件里只有一份实现（0 = 被搬走/改名，>1 = 有人复制）
        assert_eq!(
            code.matches("pub async fn send_resolved(").count(),
            1,
            "投递后半段必须只有一份定义（0=被搬走或改名，此时另两支文件里的调用点会断编译；>1=有人复制）"
        );

        let send_body = crate::common::prod_scan::fn_body(&code, "pub async fn send(")
            .expect("send 必须存在且花括号闭合");
        let tail_body = crate::common::prod_scan::fn_body(&code, "pub async fn send_resolved(")
            .expect("send_resolved 必须存在且花括号闭合");
        // 委托恰好一次：0 = 后半段被复制回 `send`（本批改造前的形状）或委托被摘，2 = 重复投递。
        // **只数 `send` 体内的出现**——全文计数会把"别处新增一个合法调用点"判成缺陷（本批设计时
        // 由变异盘上实测抓到的假红方向，见台账 b150 §4 补 2）。
        assert_eq!(
            send_body.matches(".send_resolved(").count(),
            1,
            "`send` 必须恰好委托投递段一次（0=后半段被复制回来或被摘掉，>1=同一次发送投递两遍）"
        );
        // 掩码这一腿必须承重：合成断面里"只在注释中出现的 needle"不得被读成代码
        let synth = crate::common::prod_scan::masked_body_source(
            "// dispatch(&channel); SysMsgSendLogActiveModel\nfn a() { let _ = 1; }\n",
        );
        for folded in ["dispatch(", "SysMsgSendLogActiveModel"] {
            assert!(
                !synth.contains(folded),
                "注释里的形状被折白后不得仍被 needle 命中（命中说明这条判据读的是原文而不是代码）：{folded}"
            );
        }
        assert!(
            synth.contains("let _ = 1;"),
            "掩码不得把真代码一起吃掉（否则上面两支否定面是恒真）"
        );

        // 纯判据：委托必须发生在"自己干活"之前——先渲染再委托等于把后半段抄了两遍
        fn delegates_before_doing_work(body: &str) -> bool {
            match (body.find("send_resolved("), body.find("render_template(")) {
                (Some(call), Some(work)) => call < work,
                // 没有 render 是合规形状（send 只解析后委托）；取不到委托则一律不合规
                (Some(_), None) => true,
                _ => false,
            }
        }
        assert!(
            delegates_before_doing_work(&send_body),
            "send 必须先委托再干活：体内出现 render_template 就是第二份投递实现"
        );
        assert!(
            !send_body.contains("dispatch(") && !send_body.contains("SysMsgSendLogActiveModel"),
            "投递与留痕只能在 send_resolved 里发生（send 体内出现即第二份实现）"
        );
        for needle in [
            "render_template(&template.template_subject",
            "dispatch(&channel",
            "SysMsgSendLogActiveModel",
        ] {
            assert!(
                tail_body.contains(needle),
                "投递段必须留在唯一实现里（缺 {needle} ⇒ 上面三支否定面全部退化成恒真）"
            );
        }
        // 反例必须被同一条纯函数抓到（否则"顺序"这支只是"两个调用都在体内"的别名）
        assert!(
            !delegates_before_doing_work("render_template(a); send_resolved(b);"),
            "先干活再委托不得读成合规"
        );
        assert!(
            !delegates_before_doing_work("render_template(a); dispatch(&channel);"),
            "整条委托被复制掉时不得读成通过"
        );
        assert!(
            delegates_before_doing_work(
                "let (t, c) = resolve(a).await?; send_resolved(b, t, c).await"
            ),
            "正控：解析后直接委托必须判为合规"
        );
    }

    /// b150 收口的**关系锁**：按 code 取行这条路径的"至多一行"保证来自 DDL，不是来自代码。
    ///
    /// `find_by_code(..).one()` 在 sea-orm 里是 `LIMIT 1` 且**没有 ORDER BY**——同码多行时它
    /// 返回哪一行由存储引擎决定。今天不会发生，因为 `channel_code` / `template_code` 建表原文
    /// 就写着全局 `UNIQUE`（`m20260818_000002_msg_module`）。但"多租户评审迟早把唯一键改成
    /// `(tenant_id, code)`"是这条链上可预见的下一步，而那一步做完，`resolve_send_targets` 里
    /// `find_by_code(template_code, None)`（平台租户 scope=None ⇒ 全库）就会**静默**变成任意行，
    /// 全部现有测试照常绿。这条锁把因果关系签死：**改唯一键形状必须同时改按 code 取行的站点**。
    ///
    /// 判据跑真实迁移建库（与 b128 `policies_match_migrated_schema` 同一把尺），并用
    /// `sys_user` 的两枚唯一索引（一枚单列 + 一枚复合）作活体正控——证明采集面读到了东西、
    /// 且复合与单列分得开，而不是"扫不到所以没缺口"。
    #[tokio::test]
    async fn code_columns_are_globally_unique_in_migrated_schema() {
        use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};

        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移库创建失败");

        /// 某表的非主键唯一索引 → 列集合（升序，便于与期望集合直接比较）。
        /// 列名读不到一律折成空串——**不得用 `?` 抛错**：抛错会让"某一枚索引读不动"与
        /// "这张表没有唯一索引"在同一条断言里同形，而这两件事要做的动作完全相反。
        /// 采集面坏掉由函数末尾 `sys_user` 的两枚活体正控兜住（空串进不了期望集合）。
        async fn unique_index_cols(db: &DatabaseConnection, table: &str) -> Vec<Vec<String>> {
            let rows = db
                .query_all_raw(Statement::from_string(
                    DatabaseBackend::Sqlite,
                    format!(r#"PRAGMA index_list("{table}")"#),
                ))
                .await
                .unwrap_or_else(|e| panic!("{table} 的 PRAGMA index_list 读取失败: {e}"));
            let mut out = Vec::new();
            for row in rows {
                let name = row.try_get::<String>("", "name").unwrap_or_default();
                let unique = row.try_get::<i64>("", "unique").unwrap_or(0) == 1;
                let origin = row.try_get::<String>("", "origin").unwrap_or_default();
                if !unique || origin == "pk" {
                    continue;
                }
                let cols_rows = db
                    .query_all_raw(Statement::from_string(
                        DatabaseBackend::Sqlite,
                        format!(r#"PRAGMA index_info("{name}")"#),
                    ))
                    .await
                    .unwrap_or_else(|e| {
                        panic!("{table}.{name} 的 PRAGMA index_info 读取失败: {e}")
                    });
                let mut cols: Vec<String> = cols_rows
                    .iter()
                    .map(|c| c.try_get::<String>("", "name").unwrap_or_default())
                    .collect();
                cols.sort();
                out.push(cols);
            }
            out
        }

        for (table, column) in [
            ("sys_msg_channel", "channel_code"),
            ("sys_msg_template", "template_code"),
        ] {
            let found = unique_index_cols(&db, table).await;
            assert_eq!(
                found,
                vec![vec![column.to_string()]],
                "{} 的「非主键唯一索引」必须恰好是 {} 单列全局唯一——按 code 取行 \
                 (`find_by_code(..).one()` = LIMIT 1 且无 ORDER BY) 的「至多一行」唯一依据就是它。\
                 若把唯一键改成 (tenant_id, {}) 这类复合形状，必须同批把 `resolve_send_targets` \
                 的模板/渠道解析改成按 ID 取行，并同步本锁。",
                table,
                column,
                column
            );
        }

        // 活体正控：同一把尺在 sys_user 上必须读到两枚唯一索引（一枚单列 + 一枚复合）——
        // 否则上面两支可能只是"什么都没扫到"的恒真比较（前言 ⑥/⑬）。
        let user_idx = unique_index_cols(&db, "sys_user").await;
        assert!(
            user_idx.contains(&vec!["user_name".to_string()]),
            "正控失败：sys_user 的单列唯一索引 user_name 没被读到，说明采集逻辑坏了: {:?}",
            user_idx
        );
        assert!(
            user_idx.contains(&vec![
                "scim_external_id".to_string(),
                "tenant_id".to_string()
            ]),
            "正控失败：sys_user 的复合唯一索引 (tenant_id, scim_external_id) 没被读到/列集合解析错: {:?}",
            user_idx
        );
    }
}
