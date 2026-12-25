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
use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter, Set, TransactionTrait};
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
use crate::repository::sys_alert_rule::SysAlertRuleRepository;
use crate::repository::sys_msg_channel::SysMsgChannelRepository;
use crate::repository::sys_msg_send_log::SysMsgSendLogRepository;
use crate::repository::sys_msg_template::SysMsgTemplateRepository;
use crate::repository::sys_user_pref::SysUserPrefRepository;
use crate::service::MailerService;
use crate::service::sms_provider::SmsProvider;
use crate::service::sys_user_pref_service::{PrefChannel, allows_delivery, now_hm_str};
use crate::shared_store::SharedStore;
use crate::utils::parse_id_list;

/// 渠道类型白名单（与实体/迁移保持一致）
/// 批次十八：+wecom_robot / dingtalk_robot（IM 群机器人——G-15b 小程序的更优替代）
const CHANNEL_TYPES: &[&str] = &["email", "sms", "site", "wecom_robot", "dingtalk_robot"];
/// 默认最大重试次数
const DEFAULT_MAX_RETRY: i32 = 3;

/// b331：消息重试写闸租约（秒）。正常路径在回写后由 `HeldLock` 显式释放（CAS），
/// TTL 仅作持锁进程崩溃时的止损；取 120s 覆盖慢短信/邮件网关的 dispatch 窗口
/// （正常释放不依赖 TTL，故取值不影响吞吐，只影响故障止损时长）。
const MSG_RETRY_LOCK_TTL_SECS: u64 = 120;

/// b658：通知收件地址的日志脱敏口径（日志永远不写完整邮箱/手机号/用户标识）。
///
/// - 含 `@` 或 email 渠道：`log_mask_email`（保留首字符与域名，本地部分 `***`）；
/// - sms 渠道或纯电话形状（数字/`+`/`-`/空格）：`log_mask_phone`（保留前 3 后 4）；
/// - 其它（site 用户 id、异常形态）：保留首尾各 1 位（过短 fail-closed `***`）。
///
/// 统一 trim；空串返回 `***`，避免"空串看起来像没脱敏"。
pub(crate) fn log_mask_recipient(channel_type: &str, to_addr: &str) -> String {
    let t = to_addr.trim();
    if t.is_empty() {
        return "***".to_string();
    }
    if channel_type == "email" || t.contains('@') {
        return crate::utils::masking::log_mask_email(t);
    }
    let phone_shaped = t
        .chars()
        .all(|c| c.is_ascii_digit() || matches!(c, '+' | '-' | ' ' | '(' | ')'));
    if channel_type == "sms" || phone_shaped {
        return crate::utils::masking::log_mask_phone(t);
    }
    crate::utils::masking::mask_keep(t, 1, 1)
}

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

/// 重试批次里「某一行的前置条件不成立」的处理策略（b130 / N-129-B）。
///
/// 名称取"前置条件"而不是"渠道"：b130 立项时只有「投递渠道已被删除」一个来源，b157 项 3
/// 加入第二个来源「参数快照读不出来」——两者是同一条判据（这一行**永远投不出去**），
/// 而名字只点其中一个的话，下一个来源进来时这里又会变成一句说不全事实的注释。
///
/// 两个取值**刻意方向相反**，改动前先读这里：
/// - [`AbortBatch`](RetryPreconditionPolicy::AbortBatch)：显式点名 id 的批次（前端批量重试）。
///   任一行前置不成立 ⇒ 整批 4xx/5xx 且**零投递**——用户要能看见"哪条前置坏了"，
///   而不是拿到一个"部分成功"的 404（旧实现正是后者：前几条真发出去了，接口却报失败）。
///   渠道缺失走 404（补建渠道就能重来），快照读不出来走 500（这是本行存储的故障，
///   不是用户点错了哪一条）。
/// - [`FailRow`](RetryPreconditionPolicy::FailRow)：调度器自选的待重试批次。那一行**永远投不出去**，
///   若让它整批失败，调度器每轮都会在同一行上终止，队列**永不排空**。
///   故该行落终态失败并写明原因，其余行照常投递。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetryPreconditionPolicy {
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
/// 渲染结果视图（**仅测试**用）：生产路径一律走 [`render_template_with_missing`]，
/// 因为它必须拿到"缺了哪些参数"才能留痕。保留本函数是为了让既有渲染语义用例
/// （缺参→空串、不闭合括号→字面量）继续以最简形态表达。
#[cfg(test)]
fn render_template(template: &str, params: &HashMap<String, String>) -> String {
    render_template_with_missing(template, params).0
}

/// `render_template` 的**可归因**版本：同时返回模板里出现、但 `params` 没提供的占位符。
///
/// 注意文档里不写 intra-doc 链接：同名的旧包装是 `#[cfg(test)]`，非测试构建的 rustdoc
/// 看不到它，写 `[`render_template`]` 会变成破链（docgate 判红）。
///
/// 为什么需要：缺参时旧实现把占位符替换成空串（"验证码：{{code}}" → "验证码："），
/// 消息**照常发出**且落 `status='0'` 成功——短信/邮件不可撤回，管理端却在日志里
/// 看不到任何异常。模板与调用方参数名对不上（`{{username}}` vs `userName`）是最常见的
/// 配置错误，必须留痕。
///
/// 返回值保持"渲染结果 + 缺失键名（去重、按首次出现顺序）"两段，调用方自行决定
/// 是记录告警还是拒绝——**不改既有渲染语义**（仍以空串替换），避免把"可选变量省略"
/// 这种合法用法误判成失败。
fn render_template_with_missing(
    template: &str,
    params: &HashMap<String, String>,
) -> (String, Vec<String>) {
    let mut result = String::new();
    let mut missing: Vec<String> = Vec::new();
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        result.push_str(&rest[..start]);
        let tail = &rest[start + 2..];
        match tail.find("}}") {
            Some(end_rel) => {
                let key = tail[..end_rel].trim();
                match params.get(key).map(String::as_str) {
                    Some(value) => result.push_str(value),
                    None => {
                        // 空 key（`{{}}`）不当作缺参：它本身就是无意义的字面量
                        if !key.is_empty() && !missing.iter().any(|k| k == key) {
                            missing.push(key.to_string());
                        }
                    }
                }
                rest = &tail[end_rel + 2..];
            }
            None => {
                // 无闭合括号：视为字面量原样追加
                result.push_str(&rest[start..]);
                return (result, missing);
            }
        }
    }
    result.push_str(rest);
    (result, missing)
}

/// 模板缺参留痕（单点）：短信/邮件发出去就不可撤回，"发之前看得到"是唯一补救时机。
fn warn_if_template_params_missing(
    template_code: &str,
    scene: &str,
    subject_missing: &[String],
    content_missing: &[String],
) {
    if subject_missing.is_empty() && content_missing.is_empty() {
        return;
    }
    tracing::warn!(
        template_code,
        scene,
        subject_missing = ?subject_missing,
        content_missing = ?content_missing,
        "消息模板缺少参数：缺失占位符已按空串渲染，投递内容可能与预期不符（检查模板占位符与调用方参数名）"
    );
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
    #[garde(length(chars, min = 1, max = 64))]
    pub channel_name: String,
    #[garde(length(chars, min = 1, max = 64))]
    pub channel_code: String,
    /// 渠道类型（email/sms/site）
    #[garde(length(chars, min = 1, max = 32))]
    pub channel_type: String,
    #[garde(skip)]
    pub config_json: Option<String>,
    #[garde(skip)]
    pub status: Option<String>,
    #[garde(length(chars, max = 500))]
    pub remark: Option<String>,
}

/// 消息渠道修改 DTO
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ChannelEditDto {
    #[garde(skip)]
    pub channel_id: i64,
    #[garde(length(chars, min = 1, max = 64))]
    pub channel_name: String,
    #[garde(length(chars, min = 1, max = 64))]
    pub channel_code: String,
    /// 渠道类型（email/sms/site）
    #[garde(length(chars, min = 1, max = 32))]
    pub channel_type: String,
    #[garde(skip)]
    pub config_json: Option<String>,
    #[garde(skip)]
    pub status: Option<String>,
    #[garde(length(chars, max = 500))]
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
            create_time: m
                .create_time
                .map(crate::common::datetime::format_utc_naive_local),
            update_by: m.update_by.clone(),
            update_time: m
                .update_time
                .map(crate::common::datetime::format_utc_naive_local),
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
    #[garde(length(chars, min = 1, max = 64))]
    pub template_name: String,
    #[garde(length(chars, min = 1, max = 64))]
    pub template_code: String,
    /// 渠道编码（默认 email）
    #[garde(length(chars, max = 64))]
    pub channel_code: Option<String>,
    /// 模板主题（支持 {{var}} 变量）
    #[garde(length(chars, min = 1, max = 200))]
    pub template_subject: String,
    /// 模板内容（支持 {{var}} 变量）
    #[garde(length(min = 1))]
    pub template_content: String,
    /// 云厂商短信模板 code（aliyun / tencent 的模板 ID）。
    ///
    /// b157：这一列自 G-07 起就在，投递内核也一直消费它（`sms_cloud_template_code`），
    /// 但新增/修改 DTO **从来没带这个字段** ⇒ 管理员建好云厂商渠道之后，每一次发送都固定
    /// 收到「必须由配置了云端模板 code 的模板投递」，而管理端没有任何入口能填它——
    /// 整条云厂商模板制投递链路在唯一一处缺口上永久不可跑通（AGENTS 项目定位：能力必须可配置）。
    /// 空白一律按"没有"落库（见 `normalized_cloud_code`），不做跨渠道校验：渠道可以从
    /// generic 改成云厂商形态，那时这个 code 就生效，拒绝保存只会逼人删了模板重建。
    #[garde(length(chars, max = 64))]
    pub sms_template_code: Option<String>,
    #[garde(skip)]
    pub status: Option<String>,
    #[garde(length(chars, max = 500))]
    pub remark: Option<String>,
}

/// 消息模板修改 DTO
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TemplateEditDto {
    #[garde(skip)]
    pub template_id: i64,
    #[garde(length(chars, min = 1, max = 64))]
    pub template_name: String,
    #[garde(length(chars, min = 1, max = 64))]
    pub template_code: String,
    /// 渠道编码（默认 email）
    #[garde(length(chars, max = 64))]
    pub channel_code: Option<String>,
    /// 模板主题（支持 {{var}} 变量）
    #[garde(length(chars, min = 1, max = 200))]
    pub template_subject: String,
    /// 模板内容（支持 {{var}} 变量）
    #[garde(length(min = 1))]
    pub template_content: String,
    /// 云厂商短信模板 code：**未传 = 保持现值**，**传空白 = 显式清除**（与 `status`
    /// 同一套部分更新语义，见 `edit_template` 的注释）。
    #[garde(length(chars, max = 64))]
    pub sms_template_code: Option<String>,
    #[garde(skip)]
    pub status: Option<String>,
    #[garde(length(chars, max = 500))]
    pub remark: Option<String>,
}

/// 发送记录分页查询 DTO（也用于导出表单体）
#[derive(Debug, Clone, Deserialize, IntoParams, ToSchema)]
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

/// b678：收件人「我的消息」分页查询 DTO（仅分页；收件人从登录态取，不接受请求指定用户）
#[derive(Debug, Clone, Deserialize, IntoParams, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MyMessageQueryDto {
    #[serde(default = "default_page_num")]
    pub page_num: u64,
    #[serde(default = "default_page_size")]
    pub page_size: u64,
}

impl From<&MyMessageQueryDto> for PageDomain {
    fn from(dto: &MyMessageQueryDto) -> Self {
        PageDomain {
            page_num: dto.page_num,
            page_size: dto.page_size,
            order_by_column: None,
            is_asc: None,
        }
    }
}

/// b678：收件人视角的单条站内信（不暴露 tenant_id / to_addr / last_error 等内部字段）
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MyMessageVo {
    pub log_id: i64,
    pub template_code: Option<String>,
    pub subject: Option<String>,
    pub content: Option<String>,
    pub send_time: Option<String>,
    pub read_time: Option<String>,
    pub create_time: Option<String>,
    /// 已读标记（`read_time IS NOT NULL`；与 `read_time` 同源派生，前端无需自行判空）
    pub is_read: bool,
}

impl MyMessageVo {
    fn from_model(m: &SysMsgSendLogModel) -> Self {
        let fmt = |dt: Option<chrono::NaiveDateTime>| {
            dt.map(crate::common::datetime::format_utc_naive_local)
        };
        Self {
            log_id: m.log_id,
            template_code: m.template_code.clone(),
            subject: m.subject.clone(),
            content: m.content.clone(),
            send_time: fmt(m.send_time),
            read_time: fmt(m.read_time),
            create_time: fmt(m.create_time),
            is_read: m.read_time.is_some(),
        }
    }
}

/// b678：未读站内信数（收件箱角标）
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MyMessageUnreadVo {
    pub unread_count: u64,
}

/// 直接发送 DTO（按模板 + 渠道 + 参数落地）
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SendDto {
    /// 模板编码
    #[garde(length(chars, min = 1, max = 64))]
    pub template_code: String,
    /// 渠道编码（缺省使用模板默认渠道）
    #[garde(length(chars, max = 64))]
    pub channel_code: Option<String>,
    /// 收件地址（邮箱/手机号/站内用户）
    #[garde(length(chars, min = 1, max = 200))]
    pub to_addr: String,
    /// 模板变量参数（key → value）
    #[garde(skip)]
    pub params: HashMap<String, String>,
}

/// b662：标记「发送日志本身落库失败」这一唯一无重试载体的 Err 分支。
///
/// `send_resolved` 对前置校验/投递失败会先落 status='2' 重试行再返回 Err（内部重试链
/// 可兜底）；只有日志 insert 失败时无任何持久化载体。Alertmanager receiver 通过
/// `ServiceError.source` 的向下转型区分两者：前者视为已受理（不重复投递），后者必须
/// 503 让 Alertmanager 重试。
#[derive(Debug)]
pub(crate) struct SendLogPersistFailed {
    inner: Option<Box<dyn std::error::Error + Send + Sync>>,
}

impl std::fmt::Display for SendLogPersistFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("消息发送日志落库失败")
    }
}

impl std::error::Error for SendLogPersistFailed {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.inner
            .as_deref()
            .map(|e| e as &(dyn std::error::Error + 'static))
    }
}

/// b678：投递内核的真实结局（见 `SysMsgService::dispatch` 注释）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DispatchOutcome {
    /// 真正投递（或站内信落入收件箱可见集合）
    Delivered,
    /// 收件人消息偏好/免打扰主动抑制：不重试、不进收件箱、不计渠道投递量
    Suppressed,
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
    /// b570：告警规则通过 notify_channel_id / notify_template_id 引用消息渠道与模板，
    /// 删除渠道/模板或模板换渠道前需查询引用方，阻断破坏告警通知链路的改动。
    alert_rule_repo: SysAlertRuleRepository,
    /// 邮件发送 Service（email 渠道实际投递用）
    mailer: MailerService,
    /// 用户消息偏好 Repository（site 站内信需尊重用户的站内信开关与免打扰）
    pref_repo: SysUserPrefRepository,
    /// b656：后台重试/人工重试的租户运行态门禁（非 Active 不出站、不重试积压）。
    tenant_service: crate::service::sys_tenant_service::SysTenantService,
    /// b331：重试写闸的共享态后端。dispatch 是不可回滚的外部投递（短信/邮件），
    /// CAS 认领只挡"同一快照并发"，挡不住"dispatch 在途 + 新快照二次认领"——
    /// 必须按 log_id 加跨实例闸覆盖"认领 → 投递 → 回写"整窗。
    store: Arc<dyn SharedStore>,
    /// b679：站内信成功投递/重试成功后向目标用户在线连接推 `siteMessage` 提示帧。
    /// `None` = 无在线通道（单元测试、仅做清理的临时实例），推送静默跳过，不影响落库。
    ws_hub: Option<Arc<crate::state::WsHub>>,
}

/// 云厂商模板制投递上下文（G-07 扩展）：云端模板 code + **已解析**的渲染参数。
///
/// 为什么这里存的不是 JSON 串而是 `Value`（b157 项 3）：改造前投递点写的是
/// `from_str(&ctx.params_json).unwrap_or(json!({}))`，于是"这串参数读不出来"被折成
/// "这个模板没有变量"——实际发生的是一次**已经发出去、无法撤回**的空参数短信（模板
/// 里的 `{{code}}` 原样出现在用户手机上），而落库还记成 `status='0'` 成功。解析失败与
/// 参数为空是两件事，必须由**类型**分开：构造上下文时解析，解析不了的行不允许进入投递。
///
/// 两个字段都取**所有权**而不是借用：重试路径要在任何认领之前把整批的参数还原完，
/// 还原结果必须能装进一个跨越循环所有权的集合；借用版本只能靠"循环里再解一次"绕开，
/// 而那正是本项要消除的第二份实现。一次 `String` 分配相对云端 HTTPS 往返可忽略。
struct SmsCloudCtx {
    template_code: String,
    params: serde_json::Value,
}

impl SysMsgService {
    pub fn new(db: DatabaseConnection, config: Arc<Settings>, store: Arc<dyn SharedStore>) -> Self {
        Self {
            channel_repo: SysMsgChannelRepository::new(db.clone()),
            template_repo: SysMsgTemplateRepository::new(db.clone()),
            send_log_repo: SysMsgSendLogRepository::new(db.clone()),
            alert_rule_repo: SysAlertRuleRepository::new(db.clone()),
            mailer: MailerService::new(config.clone()),
            pref_repo: SysUserPrefRepository::new(db.clone()),
            tenant_service: crate::service::sys_tenant_service::SysTenantService::new(
                db,
                store.clone(),
            ),
            store,
            ws_hub: None,
        }
    }

    /// 注入进程内 WebSocket 定向通道注册表（b679）
    ///
    /// 需与 `AppState.ws_hub` 为同一 `Arc`，否则推送会发往另一份空注册表。
    pub fn with_ws_hub(mut self, ws_hub: Arc<crate::state::WsHub>) -> Self {
        self.ws_hub = Some(ws_hub);
        self
    }

    /// 就地注入 WebSocket 定向通道注册表（供外层 Service 的 builder 透传）
    pub fn set_ws_hub(&mut self, ws_hub: Arc<crate::state::WsHub>) {
        self.ws_hub = Some(ws_hub);
    }

    /// 站内信真实送达后向收件人推 `siteMessage` 提示帧（b679）
    ///
    /// 判据与收件箱可见条件同形：仅 `site` 渠道 + 成功且带 `send_time`（被偏好抑制的
    /// 记录不算送达，不推送）。帧只带 `action` 与 `logId`，不携带主题/正文；前端收到后
    /// 重新拉取收件箱与未读数，权限与租户边界仍由 HTTP 登录态校验，不依赖 WS 载荷。
    fn notify_site_delivered(
        &self,
        channel: &SysMsgChannelModel,
        log_id: i64,
        to_addr: &str,
        delivered: bool,
    ) {
        if !delivered || channel.channel_type != "site" {
            return;
        }
        let Some(ws_hub) = self.ws_hub.as_ref() else {
            return;
        };
        let Ok(user_id) = to_addr.trim().parse::<i64>() else {
            return;
        };
        if user_id <= 0 {
            return;
        }
        ws_hub.broadcast_to_user(
            user_id,
            "siteMessage",
            serde_json::json!({ "action": "received", "logId": log_id }),
        );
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
        let (subject, subject_missing) =
            render_template_with_missing(&template.template_subject, params);
        let (content, content_missing) =
            render_template_with_missing(&template.template_content, params);
        warn_if_template_params_missing(template_code, "渲染", &subject_missing, &content_missing);
        Ok(Some((subject, content)))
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
        // b563：渠道编码全局唯一，新增与改名/删模板共用同一把消息引用闸，
        // 把「exists_by_code 预检 → INSERT」串行化，避免并发撞唯一索引返回 500。
        let _refs_guard = crate::common::write_guard::acquire_msg_channel_refs(&self.store).await?;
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
        crate::common::yn_status::ensure_yn_status("status", dto.status.as_ref())?;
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
        // b465：新增渠道 = 开一条"系统通知往外送"的管道。
        // 若 config_json 里的 SMTP 主机 / 短信网关被指向攻击者，
        // 所有系统邮件与短信（含验证码、告警）都会**经过攻击者**。必须留痕。
        let db = self.channel_repo.base().db().clone();
        let repo = self.channel_repo.clone();
        let operator_owned = operator.to_string();
        let model = db
            .transaction::<_, SysMsgChannelModel, ServiceError>(|txn| {
                let repo = repo.clone();
                let am = am.clone();
                let operator_owned = operator_owned.clone();
                Box::pin(async move {
                    let saved = repo.base().insert_conn(txn, am).await?;
                    crate::service::sys_audit_change_service::audit_insert(
                        txn,
                        "sys_msg_channel",
                        &saved.channel_id.to_string(),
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
                    tracing::error!(error = %db_err, "消息渠道创建事务连接错误");
                    ServiceError::internal(&crate::tr!("error.common.tx_failed"))
                }
            })?;
        Ok(ChannelVo::from_model(&model))
    }

    /// b577：仅当 `update_time` 快照一致且行未删时更新渠道（显式列 CAS）。
    async fn update_channel_if_snapshot_unchanged<C: sea_orm::ConnectionTrait>(
        conn: &C,
        channel_id: i64,
        snapshot_update_time: Option<chrono::NaiveDateTime>,
        am: SysMsgChannelActiveModel,
    ) -> Result<u64, ServiceError> {
        use sea_orm::{ColumnTrait, QueryFilter};
        let mut upd = crate::entity::sys_msg_channel::Entity::update_many()
            .set(am)
            .filter(ChannelColumn::ChannelId.eq(channel_id))
            .filter(ChannelColumn::DelFlag.eq("0"));
        upd = match snapshot_update_time {
            Some(t) => upd.filter(ChannelColumn::UpdateTime.eq(t)),
            None => upd.filter(ChannelColumn::UpdateTime.is_null()),
        };
        let res = upd.exec(conn).await?;
        Ok(res.rows_affected)
    }

    /// b577：仅当 `update_time` 快照一致且行未删时更新模板（显式列 CAS）。
    async fn update_template_if_snapshot_unchanged<C: sea_orm::ConnectionTrait>(
        conn: &C,
        template_id: i64,
        snapshot_update_time: Option<chrono::NaiveDateTime>,
        am: SysMsgTemplateActiveModel,
    ) -> Result<u64, ServiceError> {
        use sea_orm::{ColumnTrait, QueryFilter};
        let mut upd = crate::entity::sys_msg_template::Entity::update_many()
            .set(am)
            .filter(TemplateColumn::TemplateId.eq(template_id))
            .filter(TemplateColumn::DelFlag.eq("0"));
        upd = match snapshot_update_time {
            Some(t) => upd.filter(TemplateColumn::UpdateTime.eq(t)),
            None => upd.filter(TemplateColumn::UpdateTime.is_null()),
        };
        let res = upd.exec(conn).await?;
        Ok(res.rows_affected)
    }

    /// 修改消息渠道
    pub async fn edit_channel(
        &self,
        dto: ChannelEditDto,
        operator: &str,
        operator_tid: i64,
    ) -> Result<ChannelVo, ServiceError> {
        crate::common::i18n::validate(&dto)?;
        // b563：渠道改名级联模板、模板改绑定渠道、渠道删除三路共享引用写闸；
        // 读旧行与整段校验→写入都在闸内，避免留下指向已删渠道的模板引用。
        let _refs_guard = crate::common::write_guard::acquire_msg_channel_refs(&self.store).await?;
        validate_channel_type(&dto.channel_type)?;
        Self::validate_config_json(&dto.config_json)?;
        // 显式清空声明（批次 4）：白名单校验 + 与提交值冲突检测（400），缺省为空集
        let clears = crate::common::clear_fields::resolve(&dto)?;

        // b577：一次读取 Model，租户校验与部分更新快照共用同一行。
        let existing = self
            .get_channel_model_by_id(dto.channel_id, operator_tid)
            .await?;
        // 唯一编码校验（排除自身）
        if existing.channel_code != dto.channel_code
            && self.channel_repo.exists_by_code(&dto.channel_code).await?
        {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.msg.channel_code_duplicate"
            )));
        }

        // b336：改名级联的判据必须取改名前快照——模板按 **channel_code** 引用
        // 渠道（`sys_msg_template.channel_code`），改码不级联则模板指向一个不存在的编码，
        // 发送时按码查渠道得到 `channel_not_found`（通知静默丢失、无归因）。
        // 租户维度取**行的归属租户**（不是操作者）：模板与渠道同租户才可能互相引用。
        let old_code = existing.channel_code.clone();
        let new_code = dto.channel_code.clone();
        let row_tenant_id = existing.tenant_id;
        let existing_status = existing.status.clone();
        let existing_remark = existing.remark.clone();
        // b577：CAS 快照与审计 before 快照都取本次读取的行。
        let snapshot_update_time = existing.update_time;
        let before_channel = existing;
        // status 未传时保持现值，避免渠道被静默置 NULL 失效
        crate::common::yn_status::ensure_yn_status("status", dto.status.as_ref())?;
        let write_now = crate::common::datetime::now_naive();
        let mut am = SysMsgChannelActiveModel {
            channel_name: Set(dto.channel_name),
            channel_code: Set(dto.channel_code),
            channel_type: Set(dto.channel_type),
            status: Set(dto.status.or(existing_status)),
            remark: Set(dto.remark.or(existing_remark)),
            update_by: Set(Some(operator.to_string())),
            update_time: Set(Some(write_now)),
            ..Default::default()
        };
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

        // b336：渠道行更新与模板改码级联**同一事务**——要么渠道和引用它的模板一起换码，
        // 要么都不动。分两次写会出现"渠道改了、模板还指旧码"的中间断面（正是本缺陷的成因）。
        let operator_owned = operator.to_string();
        let channel_id = dto.channel_id;
        let model = self
            .channel_repo
            .base()
            .db()
            .transaction::<_, SysMsgChannelModel, ServiceError>(|txn| {
                let operator_owned = operator_owned.clone();
                let old_code = old_code.clone();
                let new_code = new_code.clone();
                let before_channel = before_channel.clone();
                let operator_for_audit = operator_owned.clone();
                Box::pin(async move {
                    let changed = Self::update_channel_if_snapshot_unchanged(
                        txn,
                        channel_id,
                        snapshot_update_time,
                        am,
                    )
                    .await?;
                    if changed != 1 {
                        let alive = crate::entity::sys_msg_channel::Entity::find_by_id(channel_id)
                            .filter(ChannelColumn::DelFlag.eq("0"))
                            .one(txn)
                            .await?
                            .is_some();
                        if alive {
                            return Err(ServiceError::bad_request(&crate::tr!(
                                "error.msg.channel_conflict"
                            )));
                        }
                        return Err(ServiceError::not_found(&crate::tr!(
                            "error.msg.channel_not_found"
                        )));
                    }
                    let model = crate::entity::sys_msg_channel::Entity::find_by_id(channel_id)
                        .filter(ChannelColumn::DelFlag.eq("0"))
                        .one(txn)
                        .await?
                        .ok_or_else(|| {
                            ServiceError::not_found(&crate::tr!("error.msg.channel_not_found"))
                        })?;
                    // b465：改 config_json（SMTP 主机/短信网关/凭据）会改变
                    // 「系统通知经过谁」——这是把内部信息送到外部的路径。
                    // 该列本身是 EncryptedString ⇒ after 快照拿到的是**密文**：
                    // 明文不会进审计表（好），代价是也说不出"改成了什么"。
                    // **刻意不解密**：解密再进快照等于把凭证复制到权限面更宽的表
                    // （b461 立过的反面）。审计仍答得出"谁 / 何时 / 哪个字段变了"。
                    crate::service::sys_audit_change_service::audit_update(
                        txn,
                        "sys_msg_channel",
                        &model.channel_id.to_string(),
                        &before_channel,
                        &model,
                        None,
                        Some(operator_for_audit.as_str()),
                    )
                    .await?;
                    if old_code != new_code {
                        Self::cascade_template_channel_code(
                            txn,
                            row_tenant_id,
                            &old_code,
                            &new_code,
                            Some(operator_owned.as_str()),
                        )
                        .await?;
                    }
                    Ok(model)
                })
            })
            .await
            .map_err(|e| match e {
                sea_orm::TransactionError::Transaction(se) => se,
                sea_orm::TransactionError::Connection(db_err) => {
                    tracing::error!(error = %db_err, "消息渠道更新事务连接错误");
                    ServiceError::internal(&crate::tr!("error.common.tx_failed"))
                }
            })?;
        Ok(ChannelVo::from_model(&model))
    }

    /// 渠道编码改名级联：把**同租户**下按旧编码引用该渠道的模板一并改到新编码。
    ///
    /// 为什么必须有：`sys_msg_template.channel_code` 是编码字符串（不是 channel_id），
    /// `validate_channel_exists` / 发送链路都按编码查渠道。改名不级联 ⇒ 模板成了断链，
    /// 发送时报 `error.msg.channel_not_found`，而管理端看不出任何异常。
    ///
    /// 租户谓词取 `tenant_id`（渠道行的归属租户）：模板与渠道必须同租户才可能互相引用，
    /// 只改本租户行——跨租户行同名编码属于各自租户的数据，不得被一次改名波及。
    /// 调用方**必须**把它与渠道行更新放在同一个事务里（本函数只借用外层连接，不自己开事务）。
    pub(crate) async fn cascade_template_channel_code<C: sea_orm::ConnectionTrait>(
        conn: &C,
        tenant_id: i64,
        old_code: &str,
        new_code: &str,
        operator: Option<&str>,
    ) -> Result<u64, sea_orm::DbErr> {
        use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
        let now = crate::common::datetime::now_naive();
        let mut am = crate::entity::sys_msg_template::ActiveModel {
            channel_code: Set(new_code.to_string()),
            update_time: Set(Some(now)),
            ..Default::default()
        };
        if let Some(op) = operator {
            am.update_by = Set(Some(op.to_string()));
        }
        let res = crate::entity::sys_msg_template::Entity::update_many()
            .set(am)
            .filter(TemplateColumn::TenantId.eq(tenant_id))
            .filter(TemplateColumn::ChannelCode.eq(old_code))
            .exec(conn)
            .await?;
        Ok(res.rows_affected)
    }

    /// 批量删除消息渠道（物理删除；被模板引用的渠道拒绝删除）
    pub async fn delete_channel(
        &self,
        channel_ids: Vec<i64>,
        operator_tid: i64,
        operator_user_id: Option<i64>,
        operator_name: &str,
    ) -> Result<(), ServiceError> {
        if channel_ids.is_empty() {
            return Ok(());
        }
        // b563：删除渠道的占用检查、存在性检查与删除事务必须与模板写入口互斥；
        // 否则「查无模板引用 → 模板绑定该渠道 → 删除渠道」留下悬空引用，重复删除还会双写审计。
        let _refs_guard = crate::common::write_guard::acquire_msg_channel_refs(&self.store).await?;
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
        // b570：告警规则持有渠道引用（notify_channel_id）时禁止删除对应渠道，
        // 防止告警通知链路在无提示的情况下变成悬空引用；管理写入已在消息引用写闸内。
        if let Some(rule) = self
            .alert_rule_repo
            .find_by_notify_channel_ids(&existing.iter().map(|c| c.channel_id).collect::<Vec<_>>())
            .await?
        {
            let channel_name = existing
                .iter()
                .find(|c| Some(c.channel_id) == rule.notify_channel_id)
                .map(|c| c.channel_name.clone())
                .unwrap_or_default();
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.msg.channel_in_use_by_alert",
                channel_name = channel_name,
                rule_name = rule.name
            )));
        }
        // 引用校验：任一渠道被启用模板引用则拒绝删除（b351：一次 IN 查替代逐渠道 count）
        let referenced = self
            .template_repo
            .find_referenced_channel_codes(
                &existing
                    .iter()
                    .map(|c| c.channel_code.clone())
                    .collect::<Vec<_>>(),
                crate::common::tenant::tenant_scope(operator_tid),
            )
            .await?;
        if let Some(channel) = existing
            .iter()
            .find(|c| referenced.contains(&c.channel_code))
        {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.msg.channel_in_use",
                channel_name = channel.channel_name
            )));
        }
        // b465：删渠道 ⇒ 该通道的通知**静默不发**（可用来压制告警）。
        // 逐行留痕，快照用上面已取回的 `existing`（删完查不到）。
        // 新增事务：原实现直接 delete_by_ids（无事务），审计无法与之同提交。
        let db = self.channel_repo.base().db().clone();
        let repo = self.channel_repo.clone();
        let existing_for_audit = existing.clone();
        let ids_for_tx = channel_ids.clone();
        db.transaction::<_, (), ServiceError>(|txn| {
            let repo = repo.clone();
            let existing = existing_for_audit.clone();
            let ids = ids_for_tx.clone();
            // b474：操作人带进闭包
            let operator_name = operator_name.to_string();
            Box::pin(async move {
                let expected = existing.len() as u64;
                let deleted = repo.delete_by_ids_conn(txn, ids).await?;
                // b563：即使写闸到期或存在非服务层清理，也绝不在实际未删到全部行时写审计。
                if deleted.rows_affected != expected {
                    return Err(ServiceError::not_found(&crate::tr!(
                        "error.msg.channel_not_found"
                    )));
                }
                for c in &existing {
                    crate::service::sys_audit_change_service::audit_delete(
                        txn,
                        "sys_msg_channel",
                        &c.channel_id.to_string(),
                        c,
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
                tracing::error!(error = %db_err, "消息渠道删除事务连接错误");
                ServiceError::internal(&crate::tr!("error.common.tx_failed"))
            }
        })?;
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
        // b563：模板绑定渠道的校验与写入必须与渠道删除互斥，防止校验通过后渠道被删。
        let _refs_guard = crate::common::write_guard::acquire_msg_channel_refs(&self.store).await?;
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
        crate::common::yn_status::ensure_yn_status("status", dto.status.as_ref())?;
        let am = SysMsgTemplateActiveModel {
            tenant_id: Set(operator_tid),
            template_name: Set(dto.template_name),
            template_code: Set(dto.template_code),
            channel_code: Set(channel_code),
            template_subject: Set(dto.template_subject),
            template_content: Set(dto.template_content),
            sms_template_code: Set(Self::normalized_cloud_code(dto.sms_template_code)),
            status: Set(dto.status.or(Some("0".to_string()))),
            remark: Set(dto.remark),
            create_by: Set(Some(operator.to_string())),
            create_time: Set(Some(now)),
            update_by: Set(Some(operator.to_string())),
            update_time: Set(Some(now)),
            del_flag: Set(Some("0".to_string())),
            ..Default::default()
        };
        // b466：模板决定「系统发给用户的通知长什么样」。换成钓鱼正文 =
        // 系统用自己的域名/号码发出**伪造通知**（用户无法分辨）。必须留痕。
        // 新增事务（原实现直接 insert，无事务）。
        let db = self.template_repo.base().db().clone();
        let repo = self.template_repo.clone();
        let operator_owned = operator.to_string();
        let model = db
            .transaction::<_, SysMsgTemplateModel, ServiceError>(|txn| {
                let repo = repo.clone();
                let am = am.clone();
                let operator_owned = operator_owned.clone();
                Box::pin(async move {
                    let saved = repo.base().insert_conn(txn, am).await?;
                    crate::service::sys_audit_change_service::audit_insert(
                        txn,
                        "sys_msg_template",
                        &saved.template_id.to_string(),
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
                    tracing::error!(error = %db_err, "消息模板创建事务连接错误");
                    ServiceError::internal(&crate::tr!("error.common.tx_failed"))
                }
            })?;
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
        // b563：模板可切换 channel_code，校验新渠道存在与更新必须与渠道删除互斥。
        let _refs_guard = crate::common::write_guard::acquire_msg_channel_refs(&self.store).await?;

        let existing = self
            .get_template_by_id(dto.template_id, operator_tid)
            .await?;
        // 部分更新语义（2026-09-26 缺陷修复）：未传渠道编码时保持现值，
        // 而非硬编码回落 "email"（否则"只改正文"的 PUT 会把模板静默切到 email 渠道）。
        let channel_code = dto
            .channel_code
            .clone()
            .unwrap_or_else(|| existing.channel_code.clone());
        // b570：模板被告警规则引用时不允许切换渠道，否则 rule.notify_channel_id 与
        // template.channel_code 失配，配置期校验通过但触发期通知链路持续失败。
        if channel_code != existing.channel_code
            && let Some(rule) = self
                .alert_rule_repo
                .find_by_notify_template_ids(&[existing.template_id])
                .await?
        {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.msg.template_channel_locked_by_alert",
                template_name = existing.template_name,
                rule_name = rule.name
            )));
        }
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
        // 云端模板 code 与 status 同一套部分更新语义：未传=保持、传空白=清除。
        // 必须在 `existing.into()` 之前取现值——`into()` 会搬走那一列。
        let existing_cloud_code = existing.sms_template_code.clone();
        let existing_remark = existing.remark.clone();
        let cloud_code_patch = match dto.sms_template_code {
            None => existing_cloud_code,
            Some(raw) => Self::normalized_cloud_code(Some(raw)),
        };
        // b577：CAS 快照与审计 before 快照都取本次读取的行。
        let snapshot_update_time = existing.update_time;
        let before_template = existing;
        crate::common::yn_status::ensure_yn_status("status", dto.status.as_ref())?;
        let am = SysMsgTemplateActiveModel {
            template_name: Set(dto.template_name),
            template_code: Set(dto.template_code),
            channel_code: Set(channel_code),
            template_subject: Set(dto.template_subject),
            template_content: Set(dto.template_content),
            sms_template_code: Set(cloud_code_patch),
            status: Set(dto.status.or(existing_status)),
            remark: Set(dto.remark.or(existing_remark)),
            update_by: Set(Some(operator.to_string())),
            update_time: Set(Some(crate::common::datetime::now_naive())),
            ..Default::default()
        };

        // b466：改正文 = 改掉系统对用户说的话（可制造钓鱼通知）；改 channel_code =
        // 换投递方式（例如从站内信改成短信 ⇒ 产生真实费用/暴露手机号）。必须留痕。
        // b577：CAS + 重读 + 审计同事务；落败区分「已删 404」与「被并发修改 400」。
        let db = self.template_repo.base().db().clone();
        let operator_owned = operator.to_string();
        let template_id = dto.template_id;
        let model = db
            .transaction::<_, SysMsgTemplateModel, ServiceError>(|txn| {
                let am = am.clone();
                let before = before_template.clone();
                let operator_owned = operator_owned.clone();
                Box::pin(async move {
                    let changed = Self::update_template_if_snapshot_unchanged(
                        txn,
                        template_id,
                        snapshot_update_time,
                        am,
                    )
                    .await?;
                    if changed != 1 {
                        let alive =
                            crate::entity::sys_msg_template::Entity::find_by_id(template_id)
                                .filter(TemplateColumn::DelFlag.eq("0"))
                                .one(txn)
                                .await?
                                .is_some();
                        if alive {
                            return Err(ServiceError::bad_request(&crate::tr!(
                                "error.msg.template_conflict"
                            )));
                        }
                        return Err(ServiceError::not_found(&crate::tr!(
                            "error.msg.template_not_found"
                        )));
                    }
                    let saved = crate::entity::sys_msg_template::Entity::find_by_id(template_id)
                        .filter(TemplateColumn::DelFlag.eq("0"))
                        .one(txn)
                        .await?
                        .ok_or_else(|| {
                            ServiceError::not_found(&crate::tr!("error.msg.template_not_found"))
                        })?;
                    crate::service::sys_audit_change_service::audit_update(
                        txn,
                        "sys_msg_template",
                        &saved.template_id.to_string(),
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
                    tracing::error!(error = %db_err, "消息模板更新事务连接错误");
                    ServiceError::internal(&crate::tr!("error.common.tx_failed"))
                }
            })?;
        Ok(model)
    }

    /// 批量删除消息模板
    pub async fn delete_template(
        &self,
        template_ids: Vec<i64>,
        operator_tid: i64,
        operator_user_id: Option<i64>,
        operator_name: &str,
    ) -> Result<(), ServiceError> {
        if template_ids.is_empty() {
            return Ok(());
        }
        // b563：批量删除模板与渠道引用检查/重复删共享写闸，避免并发删除双写审计、
        // 以及删除提交顺序与渠道占用检查交错。
        let _refs_guard = crate::common::write_guard::acquire_msg_channel_refs(&self.store).await?;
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
        // b570：告警规则持有模板引用（notify_template_id）时禁止删除对应模板。
        if let Some(rule) = self
            .alert_rule_repo
            .find_by_notify_template_ids(
                &existing.iter().map(|t| t.template_id).collect::<Vec<_>>(),
            )
            .await?
        {
            let template_name = existing
                .iter()
                .find(|t| Some(t.template_id) == rule.notify_template_id)
                .map(|t| t.template_name.clone())
                .unwrap_or_default();
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.msg.template_in_use_by_alert",
                template_name = template_name,
                rule_name = rule.name
            )));
        }
        // b466：删模板 ⇒ 相关通知**静默不发**。逐行留痕，快照用上面已取回的 existing。
        // 新增事务（原实现直接 delete_by_ids，无事务）。
        let db = self.template_repo.base().db().clone();
        let repo = self.template_repo.clone();
        let existing_for_audit = existing.clone();
        let ids_for_tx = template_ids.clone();
        db.transaction::<_, (), ServiceError>(|txn| {
            let repo = repo.clone();
            let existing = existing_for_audit.clone();
            let ids = ids_for_tx.clone();
            // b474：操作人带进闭包
            let operator_name = operator_name.to_string();
            Box::pin(async move {
                let expected = existing.len() as u64;
                let deleted = repo.delete_by_ids_conn(txn, ids).await?;
                // b563：实际影响行数不足时回滚，避免并发/越界删产生虚假 DELETE 审计。
                if deleted.rows_affected != expected {
                    return Err(ServiceError::not_found(&crate::tr!(
                        "error.msg.template_not_found"
                    )));
                }
                for t in &existing {
                    crate::service::sys_audit_change_service::audit_delete(
                        txn,
                        "sys_msg_template",
                        &t.template_id.to_string(),
                        t,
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
                tracing::error!(error = %db_err, "消息模板删除事务连接错误");
                ServiceError::internal(&crate::tr!("error.common.tx_failed"))
            }
        })?;
        Ok(())
    }

    // ==================== 发送记录 ====================

    /// 发送记录查询统一实现：列表分页与导出共用同一套筛选/时间/排序/租户谓词。
    async fn query_send_logs(
        &self,
        query: &SendLogQueryDto,
        offset: u64,
        limit: u64,
        operator_tid: i64,
    ) -> Result<(Vec<SysMsgSendLogModel>, u64), ServiceError> {
        let page = PageDomain::from(query);
        // 动态排序：白名单命中才生效，未命中/缺省由 repository 回退默认排序
        let sort = page.order_by_column.as_deref().and_then(|prop| {
            sort::resolve_column::<crate::entity::sys_msg_send_log::Entity>(
                prop,
                SEND_LOG_SORTABLE_COLUMNS,
            )
            .map(|col| SortOrder::new(col, sort::parse_direction(page.is_asc.as_deref())))
        });
        // P1：时间解析统一走 parse_query_date（本地日→UTC），与全项目一致
        let __time_range = crate::common::datetime::parse_query_range(
            query.begin_time.as_deref(),
            query.end_time.as_deref(),
        )?;
        let begin_time = __time_range.begin;
        let end_time = __time_range.end;
        self.send_log_repo
            .find_page_filtered(
                offset,
                limit,
                query.to_addr.as_deref(),
                query.template_code.as_deref(),
                query.channel_code.as_deref(),
                query.status.as_deref(),
                begin_time,
                end_time,
                crate::common::tenant::tenant_scope(operator_tid),
                sort,
            )
            .await
            .map_err(ServiceError::from)
    }

    /// 分页查询发送记录
    pub async fn get_send_log_page(
        &self,
        query: SendLogQueryDto,
        operator_tid: i64,
    ) -> Result<(Vec<SysMsgSendLogModel>, u64), ServiceError> {
        let page = PageDomain::from(&query);
        self.query_send_logs(&query, page.offset(), page.limit(), operator_tid)
            .await
    }

    // ==================== b678：收件人站内信收件箱 ====================

    /// 收件人本人的站内信分页（`user_id` 来自登录态，不接受请求参数指定他人）。
    pub async fn my_message_page(
        &self,
        user_id: i64,
        query: MyMessageQueryDto,
    ) -> Result<(Vec<MyMessageVo>, u64), ServiceError> {
        let page = PageDomain::from(&query);
        let (rows, total) = self
            .send_log_repo
            .find_my_site_page(user_id, page.offset(), page.limit())
            .await?;
        Ok((rows.iter().map(MyMessageVo::from_model).collect(), total))
    }

    /// 收件人本人未读站内信数。
    pub async fn my_message_unread_count(
        &self,
        user_id: i64,
    ) -> Result<MyMessageUnreadVo, ServiceError> {
        let unread_count = self.send_log_repo.count_my_site_unread(user_id).await?;
        Ok(MyMessageUnreadVo { unread_count })
    }

    /// 把本人指定 log_id 的未读站内信标为已读；返回实际更新条数（重复/他人的 id 不计）。
    pub async fn mark_my_messages_read(
        &self,
        user_id: i64,
        log_ids: &[i64],
    ) -> Result<u64, ServiceError> {
        let log_ids = crate::common::batch_ids::dedupe_preserving_order(log_ids);
        let now = crate::common::datetime::now_naive();
        let affected = self
            .send_log_repo
            .mark_my_site_read(&log_ids, user_id, now)
            .await?;
        Ok(affected)
    }

    /// 把本人全部未读站内信标为已读；返回实际更新条数。
    pub async fn mark_all_my_messages_read(&self, user_id: i64) -> Result<u64, ServiceError> {
        let now = crate::common::datetime::now_naive();
        let affected = self
            .send_log_repo
            .mark_all_my_site_read(user_id, now)
            .await?;
        Ok(affected)
    }

    /// 导出发送记录（与列表同过滤/时间/排序/租户口径，上限 EXPORT_MAX_ROWS）。
    ///
    /// 关键用途：按 `status='1'` 筛选即可导出失败终态（死信）记录归档；
    /// 与 `delete_older_than` 的终态口径互补，清理前可留档。
    pub async fn export_send_logs(
        &self,
        query: SendLogQueryDto,
        operator_tid: i64,
    ) -> Result<Vec<SysMsgSendLogModel>, ServiceError> {
        let (rows, _total) = self
            .query_send_logs(
                &query,
                0,
                crate::common::page::EXPORT_MAX_ROWS,
                operator_tid,
            )
            .await?;
        Ok(rows)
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

    /// 保留期清理：删除 days 天前已结束的发送记录（成功 + 失败终态；仍可重试的
    /// status='2' 保留，重试额度耗尽的僵尸待重试按终态清理）。
    ///
    /// 终态按 `create_time < cutoff` 判定：失败终态的 `send_time` 恒为 NULL，
    /// 旧实现按 `send_time` 删除导致死信永不清理；`status='2'` 且仍有重试额度
    /// 的记录永不清理。
    pub async fn clean_send_logs_expired(&self, days: i64) -> Result<u64, ServiceError> {
        let cutoff = crate::common::datetime::cutoff_days_ago(days);
        let result = self.send_log_repo.delete_older_than(cutoff, None).await?;
        Ok(result.rows_affected)
    }

    /// 清空发送记录（按操作者租户维度，禁止跨租户 mass-clean；仅清终态，保留待重试）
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

    /// 按渠道类型实际投递消息（b659：统一包装通知渠道指标）
    ///
    /// - `email` 由 `MailerService::send` 唯一记账（覆盖消息中心、公告、订阅、告警邮件），
    ///   本包装层不重复计数；但 `email` 在到达 MailerService 前因 `Broken` 被拒时在本层记账
    ///   （`Off` 属关闭态，不记失败）；
    /// - `sms` / `site` / `wecom_robot` / `dingtalk_robot` 及未知类型在本层按一次 dispatch 的
    ///   最终成败记一次；渠道类型由 metrics 层按固定白名单归一，绝不把渠道编码/收件人作标签。
    ///
    /// b678：投递结局区分「已投递」与「被收件人偏好/免打扰主动抑制」。
    ///
    /// 此前被抑制的站内信也返回 `Ok(())`，上层落 `status='0'` + `send_time=Some(now)`，
    /// 与真正送达完全同形——收件箱按 `status='0'` 查会把用户明确关掉/免打扰的消息展示出来。
    /// 抑制是成功处理（不重试、不计失败指标），但不是投递：`send_time` 留空，收件箱
    /// 谓词 `send_time IS NOT NULL` 因此天然排除。
    async fn dispatch(
        &self,
        channel: &SysMsgChannelModel,
        to_addr: &str,
        subject: &str,
        content: &str,
        sms_ctx: Option<SmsCloudCtx>,
    ) -> Result<DispatchOutcome, ServiceError> {
        let result = self
            .dispatch_inner(channel, to_addr, subject, content, sms_ctx)
            .await;
        if channel.channel_type != "email" {
            // 用户偏好主动抑制不是渠道失败，也不冒充一次成功投递（不计入渠道投递量）。
            if !matches!(result, Ok(DispatchOutcome::Suppressed)) {
                crate::observability::metrics::MetricsRegistry::global()
                    .record_notify_channel_delivery(&channel.channel_type, result.is_ok());
            }
        }
        result
    }

    /// 投递内核（指标口径统一由 `dispatch` 包装层与 `MailerService::send` 负责）。
    async fn dispatch_inner(
        &self,
        channel: &SysMsgChannelModel,
        to_addr: &str,
        subject: &str,
        content: &str,
        sms_ctx: Option<SmsCloudCtx>,
    ) -> Result<DispatchOutcome, ServiceError> {
        // b658：日志只用脱敏收件地址，完整邮箱/手机号不得进入 tracing。
        let masked_to = log_mask_recipient(&channel.channel_type, to_addr);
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
                        // b659：Broken 时未调用 MailerService::send，本层补记 email 渠道失败，
                        // 防止 SMTP 构建失败长期静默（Off 是关闭态，不计失败）。
                        crate::observability::metrics::MetricsRegistry::global()
                            .record_notify_channel_delivery("email", false);
                        return Err(ServiceError::new(
                            503,
                            crate::tr!("error.mail.transport_unavailable"),
                        ));
                    }
                }
                self.mailer.send_text(to_addr, subject, content).await?;
                Ok(DispatchOutcome::Delivered)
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
                                    masked_to,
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
                            masked_to,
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
                        let params = &ctx.params;
                        let cloud_started = std::time::Instant::now();
                        let result = match kind {
                            crate::service::sms_provider::SmsProviderKind::Aliyun => {
                                crate::service::sms_provider::AliyunSmsProvider::new()
                                    .send_templated(&cloud, to_addr, &ctx.template_code, params)
                                    .await
                            }
                            _ => {
                                crate::service::sms_provider::TencentSmsProvider::new()
                                    .send_templated(&cloud, to_addr, &ctx.template_code, params)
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
                                    masked_to,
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
                                    masked_to,
                                    e
                                );
                                return Err(ServiceError::internal(&crate::tr!(
                                    "error.msg.sms_send_failed"
                                )));
                            }
                        }
                    }
                }
                Ok(DispatchOutcome::Delivered)
            }
            "site" => {
                // 站内信投递尊重目标用户消息偏好（站内信开关 sysmsg_notify + 免打扰窗口）：
                // 用户 opt-out 或处于免打扰时间窗内则跳过投递（to_addr 约定为目标用户 id）。
                //
                // b348：to_addr 必须是**存活用户**的 id。此前 `parse` 失败被折成
                // `return Ok(())` ⇒ 上层 `send_resolved` 落 status='0'（已发送 + send_time），
                // 实际零投递且与真实成功完全同形（email 渠道格式错误至少投递失败落 '2'
                // 可归因）。非数字/非正数/目标用户不存在一律 Err ⇒ 上层落 '2'、进重试链。
                let user_id = to_addr.trim().parse::<i64>().map_err(|_| {
                    tracing::warn!(
                        to_addr = %masked_to,
                        channel = %channel.channel_code,
                        "site 渠道 to_addr 非数字用户 id（此前被静默折成投递成功）"
                    );
                    ServiceError::bad_request(&crate::tr!("error.msg.site_addr_invalid"))
                })?;
                if user_id <= 0 {
                    return Err(ServiceError::bad_request(&crate::tr!(
                        "error.msg.site_addr_invalid"
                    )));
                }
                let recipient_exists = crate::entity::sys_user::Entity::find_by_id(user_id)
                    .one(self.pref_repo.base().db())
                    .await
                    .map_err(|e| {
                        tracing::error!(user_id, error = %e, "site 站内信目标用户查询失败");
                        ServiceError::internal(&crate::tr!("error.msg.site_addr_invalid"))
                    })?
                    .filter(|u| u.del_flag.as_deref() != Some("2"))
                    .is_some();
                if !recipient_exists {
                    tracing::warn!(
                        user_id,
                        "site 站内信目标用户不存在或已删除（此前被静默折成投递成功）"
                    );
                    return Err(ServiceError::bad_request(&crate::tr!(
                        "error.msg.site_addr_invalid"
                    )));
                }
                // b71 吞错治理：原 `if let Ok(Some(pref)) = …await` 把**数据库故障**折叠成
                // "无偏好 ⇒ 允许投递"。保留"读不到偏好就按默认口径投递"的可用性取舍
                // （站内信是系统内记录，静默丢弃同样失真），但故障必须 WARN 留痕，
                // 否则免打扰在 DB 抖动期间被违反且无从排障。
                match self.pref_repo.find_by_user_id(user_id).await {
                    Ok(Some(pref)) => {
                        if !allows_delivery(PrefChannel::Sysmsg, &pref, &now_hm_str()) {
                            tracing::info!("站内信被用户消息偏好/免打扰拦截: to={}", masked_to);
                            return Ok(DispatchOutcome::Suppressed);
                        }
                    }
                    Ok(None) => {}
                    Err(e) => {
                        tracing::warn!(user_id, error = %e, "站内信偏好读取失败，按默认口径投递（免打扰可能未生效）");
                    }
                }
                tracing::info!("消息渠道 site 站内信投递（系统内记录）: to={}", masked_to);
                Ok(DispatchOutcome::Delivered)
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
                        Ok(DispatchOutcome::Delivered)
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

    /// b348：公告邮件群发的**批次级留痕**（唯一载体）。
    ///
    /// 立案：公告邮件群发是 fire-and-forget（收件人/偏好查询 Err 整批放弃、
    /// `send_batch` Err 仅 WARN）——接口照常"发布成功"，全部收件人一封未收时库里
    /// 没有任何行能回答"发了没有/发给谁/失败原因"，也无补发入口。本方法按批次落
    /// **一条汇总行**（to_addr 空、max_retry_count=0 ⇒ `retry_count < max_retry_count`
    /// 的重试查询永不认领它——汇总行不可逐行重发，补发由管理员重发公告承担），
    /// 发送日志页可见 total/success/failed 与失败原因。对照 `record_unresolved_failure`
    /// 同族语义：留痕 ≠ 可自动重试，是"可归因、可人工介入"的最低承诺。
    #[allow(clippy::too_many_arguments)]
    pub async fn record_notice_batch_outcome(
        &self,
        tenant_id: i64,
        subject: &str,
        recipient_count: usize,
        success_count: usize,
        failed_count: usize,
        status: &str,
        last_error: Option<&str>,
    ) -> Result<(), ServiceError> {
        let now = crate::common::datetime::now_naive();
        let am = SysMsgSendLogActiveModel {
            tenant_id: Set(tenant_id),
            template_code: Set(None),
            channel_code: Set(Some("email".to_string())),
            to_addr: Set(String::new()),
            subject: Set(Some(subject.to_string())),
            content: Set(None),
            sms_params: Set(None),
            status: Set(Some(status.to_string())),
            retry_count: Set(Some(0)),
            max_retry_count: Set(Some(0)),
            last_error: Set(last_error.map(|e| e.to_string())),
            send_time: Set(if status == "0" { Some(now) } else { None }),
            remark: Set(Some(format!(
                "notice_email_batch; total={recipient_count}; success={success_count}; failed={failed_count}"
            ))),
            create_time: Set(Some(now)),
            ..Default::default()
        };
        self.send_log_repo.insert(am).await.map_err(|e| {
            tracing::error!(error = %e, "公告邮件批次留痕行落库失败");
            ServiceError::from(e)
        })?;
        Ok(())
    }

    /// 落一条"通知链路未能解析"的 status='2' 待重试行（b332）。
    ///
    /// 用于调用方已完成前置动作（如告警的 `claim_fire` 推进 `last_fired_at`）但
    /// 模板/渠道在**此刻**被软删/停用、`resolve_send_targets` 解析失败的场景：
    /// 此时拿不到解析好的 template/channel，无法走 `send_resolved`（它内部也要再解析一次）。
    /// 若只打 WARN 就返回，下一次评估在静默期内跳过 ⇒ 那次通知**永久丢失且无痕**，
    /// 与 b325 C-2 修的"前置校验 Err 零落库"同族。这里落一条可归因的待重试行：
    /// 管理员在发送日志页可见失败原因，配置修好后可手动重试；自动重试会因渠道仍缺失
    /// 而按 `RetryPreconditionPolicy::FailRow` 点名失败（这是正确的归因，不是静默丢）。
    ///
    /// 租户取 0（平台）：告警规则本身是平台级配置（sys_alert_rule 无 tenant_id 列），
    /// 与 b325 site 渠道测试的 tenant=0 同口径。template_code/channel_code 保留规则上
    /// 配置的 ID 串（解析失败时它们仍是有效线索），to_addr 空（未解析出收件人）。
    pub async fn record_unresolved_failure(
        &self,
        template_code: Option<String>,
        channel_code: Option<String>,
        reason: &str,
        operator: &str,
    ) -> Result<SysMsgSendLogModel, ServiceError> {
        let now = crate::common::datetime::now_naive();
        let am = SysMsgSendLogActiveModel {
            tenant_id: Set(0),
            template_code: Set(template_code),
            channel_code: Set(channel_code),
            to_addr: Set(String::new()),
            subject: Set(None),
            content: Set(None),
            sms_params: Set(None),
            status: Set(Some("2".to_string())),
            retry_count: Set(Some(0)),
            max_retry_count: Set(Some(DEFAULT_MAX_RETRY)),
            last_error: Set(Some(reason.to_string())),
            send_time: Set(None),
            remark: Set(Some(format!("operator={operator}; unresolved"))),
            create_time: Set(Some(now)),
            ..Default::default()
        };
        self.send_log_repo.insert(am).await.map_err(|e| {
            // 原文只进日志；对外复用 From<DbErr> 的脱敏单源（b259/b264 口径）。
            tracing::error!(error = %e, "通知失败待重试行落库失败");
            ServiceError::from(e)
        })
    }

    /// 按模板 + 渠道 + 参数直接发送，并写入发送记录
    ///
    /// 投递成功记录 status='0'；投递失败或前置校验失败都记录 status='2'（待重试）
    /// 并由重试机制兜底——Err 返回前必先落行，告警等触发方才不会丢通知（C-2/b325）。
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
        // C-2（b325）：前置校验**不得**在零副作用处直接 `?` 上抛。告警触发期已经由
        // `claim_fire` 推进 last_fired_at，若这里 Err 且零落库，下一轮评估在静默期内跳过，
        // 而 retry_pending 又没有行可认领 ⇒ 那次通知永久丢失。把校验结果留到日志行落库
        // **之后**才上抛：Err 路径也先写一条 status='2' 待重试行，兜底承诺才有载体。
        // `send` 入口的 validate 仍在解析之前，对外 400 语义与原来完全一致。
        let preflight: Result<Option<(String, serde_json::Value)>, ServiceError> = (|| {
            crate::common::i18n::validate(&dto)?;
            if channel.channel_type == "sms" {
                Self::sms_params_pair(&dto.params).map(Some)
            } else {
                Ok(None)
            }
        })();

        let (subject, subject_missing) =
            render_template_with_missing(&template.template_subject, &dto.params);
        let (content, content_missing) =
            render_template_with_missing(&template.template_content, &dto.params);
        warn_if_template_params_missing(
            &template.template_code,
            "发送",
            &subject_missing,
            &content_missing,
        );
        let now = crate::common::datetime::now_naive();
        // b658：前置校验/发送失败日志同样只写脱敏收件地址。
        let masked_to = log_mask_recipient(&channel.channel_type, &dto.to_addr);

        // G-07 扩展：sms 渠道记录原始参数快照（云厂商重试还原用）；云端模板 code 存在时
        // 组装模板制投递上下文（generic 网关忽略 sms_ctx，自由文本照投）。
        //
        // b157 项 3：落库的字节与投递用的对象由**同一次序列化 + 同一次解析**给出（见
        // `sms_params_pair`）。改造前这里写 `to_string(..).ok()`（失败 ⇒ 整列 NULL），投递点
        // 再 `from_str(..).unwrap_or(json!({}))`——同一份参数被折叠两次，结局是一条**空参数短信
        // 真的发了出去**（模板里的 `{{code}}` 原样出现在用户手机上，不可撤回），而落库记成
        // `status='0'` 成功。失败现在落 status='2' 待重试行并保留可归因错误，不再凭空消失。
        let (sms_params_snapshot, status, last_error, send_time, deferred_error) = match preflight {
            Ok(sms_pair) => {
                let sms_params_snapshot = sms_pair.as_ref().map(|(raw, _)| raw.clone());
                // 判"这个模板配没配云端 code"与"投出去的那个 code 是什么"必须同形，且**同一条实现**：
                // 写侧（add / edit）经 `normalized_cloud_code` 落库，读侧若再自己 `.filter(trim)` 一遍，
                // 存量里的未归一值就会带着空白真的拿去签名（云端必然拒签 + 留下一条待重试记录），
                // 而管理端看起来"已配置"。AGENTS ㉘：同一句纪律写两遍就有两个严格度。
                let cloud_template_code =
                    Self::normalized_cloud_code(template.sms_template_code.clone());
                let sms_ctx = match (cloud_template_code, sms_pair) {
                    (Some(code), Some((_, params))) => Some(SmsCloudCtx {
                        template_code: code,
                        params,
                    }),
                    _ => None,
                };

                match self
                    .dispatch(&channel, &dto.to_addr, &subject, &content, sms_ctx)
                    .await
                {
                    Ok(DispatchOutcome::Delivered) => {
                        (sms_params_snapshot, "0".to_string(), None, Some(now), None)
                    }
                    Ok(DispatchOutcome::Suppressed) => {
                        // b678：被收件人偏好/免打扰抑制 —— 不重试、不进收件箱、无发送时刻。
                        (sms_params_snapshot, "0".to_string(), None, None, None)
                    }
                    Err(e) => {
                        tracing::warn!(
                            "消息发送失败 template={}, to={}: {}",
                            dto.template_code,
                            masked_to,
                            e.message
                        );
                        // 投递失败 → 待重试
                        (
                            sms_params_snapshot,
                            "2".to_string(),
                            Some(e.message.clone()),
                            None,
                            None,
                        )
                    }
                }
            }
            Err(e) => {
                tracing::warn!(
                    "消息前置校验失败 template={}, to={}: {}（落 status='2' 待重试行后上抛）",
                    dto.template_code,
                    masked_to,
                    e.message
                );
                (
                    None,
                    "2".to_string(),
                    Some(e.message.clone()),
                    None,
                    Some(e),
                )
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
        // 无论前置校验还是投递失败，日志行都在 Err 返回**之前**落库 ⇒ 重试链有行可认领。
        // 唯一例外是 insert 自身失败（存储故障）：那条 Err 无法凭空造出一行，按原样上抛，
        // 并打上 `SendLogPersistFailed` 来源标记（b662）供上层区分"无重试载体"。
        let model = match self.send_log_repo.insert(am).await {
            Ok(model) => model,
            Err(db_err) => {
                let mut e = ServiceError::from(db_err);
                let inner = e.source.take();
                e.source = Some(Box::new(SendLogPersistFailed { inner }));
                return Err(e);
            }
        };
        if let Some(e) = deferred_error {
            return Err(e);
        }
        // 收件箱可见条件同源（b678）：只有真实送达才写 send_time；被偏好抑制写 status='0'
        // 但 send_time=None，不得推送提醒。只认 send_time，不再另写一遍状态字面比较。
        let delivered = model.send_time.is_some();
        self.notify_site_delivered(&channel, model.log_id, &model.to_addr, delivered);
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
        // b656：人工重试也是出站副作用——平台代管/租户自管都必须以目标租户 Active 为前提
        // （Grace 只读、Disabled/缺失/脏状态均拒绝，不发送任何邮件/短信）。
        let mut checked_tenants = std::collections::HashSet::new();
        for log in &logs {
            if checked_tenants.insert(log.tenant_id) {
                self.tenant_service
                    .ensure_tenant_active_observed(
                        crate::common::tenant::TenantGateChannel::MsgRetry,
                        crate::common::tenant::TenantGateDecision::Rejected,
                        log.tenant_id,
                    )
                    .await?;
            }
        }
        self.retry_loaded_logs(logs, RetryPreconditionPolicy::AbortBatch)
            .await
    }

    /// 一条重试行**是否需要**云端模板 code，以及按哪个本系统模板编码去取。
    ///
    /// 「只有 sms 渠道才要还原云厂商模板」这一条规则只在这里写一次：前置批查（要取哪些编码）
    /// 与逐行还原 code 两处都经它。写两遍就会有两种严格度（AGENTS ㉘），而漂移的方向恰好是
    /// 「批查少取一类、投递多解一类」——那种不一致不会有任何编译错误。
    fn sms_template_lookup_key<'a>(
        log: &'a SysMsgSendLogModel,
        channel: &SysMsgChannelModel,
    ) -> Option<&'a str> {
        if channel.channel_type != "sms" {
            return None;
        }
        log.template_code.as_deref().filter(|code| !code.is_empty())
    }

    /// **单个**云端模板 code 的唯一归一：去首尾空白，空白一律算"没有"。
    ///
    /// 写侧（add / edit）与两处读侧（首投组装、重试还原）都走这里 ⇒ 判"有没有"与取"是什么"
    /// 是同一条实现。为什么必须归一而不是原样落库/原样投出：`sms_cloud_template_code` 只判
    /// `Some(code)`，`" "` 会被当成"这个模板配了云端 code"并真的拿去签发给云厂商（发出去必然
    /// 失败、还留下一条待重试记录），而管理端看起来"已经配置了"。判"有没有"的那一把尺
    /// 与写"是什么"的那一把尺必须同形（㉘：同一句纪律写两遍就有两个严格度）。
    fn normalized_cloud_code(raw: Option<String>) -> Option<String> {
        raw.map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
    }

    /// 「批量取回前先把这一批的 code 归一」的唯一实现：去重 + 保留首次出现顺序。
    ///
    /// 与 `common::batch_ids::dedupe_preserving_order`（i64 入参那一族）同一语义，只是这里归的是
    /// 字符串编码；渠道 code 与模板 code 两处调用共用这一份——同一件事在本文件写两遍必漂（㉘），
    /// 而 b152 的 clippy 变异轮正是先在其中一处改出第三种写法的。
    /// 借用 `&'a str` 做集合键 ⇒ 每个唯一值只分配一次 `String`。
    fn unique_codes<'a>(codes: impl IntoIterator<Item = &'a str>) -> Vec<String> {
        let mut seen = std::collections::HashSet::new();
        let mut out: Vec<String> = Vec::new();
        for code in codes {
            if seen.insert(code) {
                out.push(code.to_string());
            }
        }
        out
    }

    /// 纯函数：把「批量取回的渠道行」按**每行自己的租户作用域**切成可投递与孤儿两组。
    ///
    /// 为什么单独成函数、而不是把那条 `.filter(..)` 留在重试体内（b152 B5）：这一族的租户谓词
    /// 是从 SQL 侧（`find_by_code(.., Some(tid))` 的 `WHERE tenant_id = ?`）搬到内存侧的，
    /// 搬错了没有任何既有用例报错，只会把**别租的渠道当自己的**投出去。留在体内时它只能按
    /// 「字面出现几次」判；抽出来之后可以由行为断言逐档驱动（平台 / 本租 / 他租 / 空编码 / 缺行），
    /// 摘掉判定必须让单测转红——形状锁因此退化成只钉接线。
    fn split_retry_targets(
        logs: Vec<SysMsgSendLogModel>,
        channel_by_code: &HashMap<String, SysMsgChannelModel>,
    ) -> (
        Vec<(SysMsgSendLogModel, SysMsgChannelModel)>,
        Vec<SysMsgSendLogModel>,
    ) {
        let mut resolved = Vec::with_capacity(logs.len());
        let mut orphans: Vec<SysMsgSendLogModel> = Vec::new();
        for log in logs {
            let found = log
                .channel_code
                .as_deref()
                .filter(|code| !code.is_empty())
                .and_then(|code| channel_by_code.get(code))
                .filter(|channel| {
                    crate::common::tenant::scope_allows(
                        crate::common::tenant::tenant_scope(log.tenant_id),
                        channel.tenant_id,
                    )
                });
            match found {
                Some(channel) => resolved.push((log, channel.clone())),
                None => orphans.push(log),
            }
        }
        (resolved, orphans)
    }

    /// 纯函数：这一行重试真正要带给云厂商的模板 code。
    ///
    /// 取不到一律 `None`，与改造前「模板行不存在 / 属别租 / 没配云端 code」三种情形的结局相同
    /// （走本系统已渲染好的正文投递，不替换成云端模板）——批量读把「有没有这一行」的判定搬进
    /// 了内存，所以这里必须把 `scope_allows` 一并搬过来，而不是只查 map。
    fn sms_cloud_template_code(
        log: &SysMsgSendLogModel,
        channel: &SysMsgChannelModel,
        template_by_code: &HashMap<String, SysMsgTemplateModel>,
    ) -> Option<String> {
        Self::sms_template_lookup_key(log, channel)
            .and_then(|code| template_by_code.get(code))
            .filter(|template| {
                crate::common::tenant::scope_allows(
                    crate::common::tenant::tenant_scope(log.tenant_id),
                    template.tenant_id,
                )
            })
            .and_then(|template| Self::normalized_cloud_code(template.sms_template_code.clone()))
    }

    /// 纯函数：这一行的投递会不会真的走到「云厂商模板制」支路（= `dispatch` 消费 `sms_ctx`
    /// 的充要条件）。
    ///
    /// 判据与 `dispatch` 共用 `detect_provider_kind`，**不另写一份 `provider` 字符串匹配**
    /// （㉘：同一句纪律写两遍就有两个严格度）。这一条同时是"坏快照该不该拦这次重试"的判据：
    /// generic 网关走自由文本投递、从不读 `sms_params`，若只按"模板有没有云端 code"就拒绝，
    /// 一条 generic 记录会因为一个没人消费的坏快照被永久挡在重试之外——判据比消费面宽，
    /// 就是拿判据砍掉既有能力（项目定位：能力全备）。
    fn is_cloud_sms_channel(channel: &SysMsgChannelModel) -> bool {
        if channel.channel_type != "sms" {
            return false;
        }
        matches!(
            crate::service::sms_provider::detect_provider_kind(
                channel.config_json.as_ref().map(|e| e.0.as_str())
            ),
            crate::service::sms_provider::SmsProviderKind::Aliyun
                | crate::service::sms_provider::SmsProviderKind::Tencent
        )
    }

    /// 由模板参数产出「**落库的字节** + **可直接投递的对象**」，两者同源。
    ///
    /// 为什么一次序列化、立刻反解回来，而不是 `to_value` 直接用：`sys_msg_send_log.sms_params`
    /// 存的就是这串字节，重试时还原的也是它。让**首投走一遍与重试完全相同的解析路径**，
    /// 才不会出现"首投成功、重试永远失败"这种只在两条通道分别构造参数时才可能存在的分裂。
    ///
    /// 为什么必须上抛而不是折成 `{}`：序列化 `HashMap<String, String>` 在实践中不会失败，
    /// 真失败说明这一行的参数根本没法还原——带着空参数投出去是不可撤回的外部副作用，
    /// 而落库还会记成成功（AGENTS C.8「失败必须能被归因」在出站面上的形态）。
    fn sms_params_pair(
        params: &HashMap<String, String>,
    ) -> Result<(String, serde_json::Value), ServiceError> {
        let snapshot = serde_json::to_string(params).map_err(|e| {
            tracing::warn!(error = %e, "短信参数快照序列化失败：本次投递中止（不得用空参数替代）");
            ServiceError::internal(&crate::tr!("error.msg.sms_params_invalid"))
        })?;
        let value = Self::parse_sms_params(&snapshot).map_err(|e| {
            tracing::warn!(error = %e, "短信参数快照回解失败：本次投递中止");
            ServiceError::internal(&crate::tr!("error.msg.sms_params_invalid"))
        })?;
        Ok((snapshot, value))
    }

    /// 把快照字节解析成云端模板参数对象；**解析不了 ≠ 参数为空**。
    fn parse_sms_params(snapshot: &str) -> Result<serde_json::Value, serde_json::Error> {
        serde_json::from_str(snapshot)
    }

    /// 从落库快照还原重试要用的参数，三态分流（本仓反复立的那条：读不出来不得折成"没有"）。
    ///
    /// - `Ok(Some(合法 JSON))` = 参数还原成功；
    /// - `Ok(None)`（列本来就是 `NULL`）= **当时没有记录参数**（generic 渠道、或 G-07 之前的
    ///   存量行）。这是合法的"没有"，按空对象投：零变量的云端模板本来就该收到空参数，
    ///   把它判成失败会砍掉"重试存量短信记录"这项既有能力（项目定位：能力全备）；
    /// - `Err` = 列里**有内容但读不出来** ⇒ 绝不允许当成"没有参数"投出去。空串同样落在这一支：
    ///   本服务写出的快照最少是 `{}`，`""` 不是"当时没有参数"的合法形状。
    ///
    /// 这里刻意只返回 `serde_json::Error` 而**不返回 `ServiceError`**：坏快照的结局由**入口**
    /// 决定（人工批次整批拒绝、调度器该行落终态），归因要点的 `log_id` 也只有调用方知道。
    /// 在本函数里就把结局签成一种，等于替两个入口做同一个相反的决定（b130 那条纪律）。
    fn restore_sms_params(
        stored: Option<&String>,
    ) -> Result<Option<serde_json::Value>, serde_json::Error> {
        let Some(raw) = stored else {
            return Ok(None);
        };
        Self::parse_sms_params(raw).map(Some)
    }

    /// 把一行**永远不可能重试成功**的发送记录落终态失败（`status='1'` + 写明原因 + 计一次数）。
    ///
    /// 这一份实现同时服务"投递渠道已被删除"与"参数快照读不出来"两个来源（b157 项 3 新增后者）。
    /// 抽出来的理由与㉘同一条：两处各写一遍 `update` 就必然漂——一处漏 `retry_count + 1`（计数
    /// 与队列口径不符）、一处把终态写成 `'2'`（该行永远留在队列里，把每轮都钉在同一行上），
    /// 而这两种坏法都不会让任何既有用例变红。终态与"待重试"的分别只在**这一处**决定。
    async fn terminate_unrecoverable_row(
        &self,
        log: &SysMsgSendLogModel,
        reason: &str,
    ) -> Result<bool, ServiceError> {
        // b345：用加载时的 retry_count 做 CAS，只有仍是该版本的待重试行才落终态；
        // 返回 false = 另一路已经推进过（投递成功/失败写回），本路不得覆盖它的结局。
        Ok(self
            .send_log_repo
            .terminate_unrecoverable(log.log_id, log.retry_count.unwrap_or(0), reason)
            .await?)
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
    /// b152（B5）把这一条**补完整**：b130 只挪了渠道，模板那一次单键 `find_by_code` 仍留在
    /// 投递循环里带 `?` 上抛——同一个形状在另一半上原样活着（"修一处不是修一类"），而且两处
    /// 都是每行一次 SELECT。现在渠道与模板各**一次批量读**回，投递循环里一个会抛的**读**都不剩，
    /// 只剩「认领」和「回写」两个必须发生的写。
    ///
    /// 批量读不带租户条件（`channel_code` / `template_code` 是全局唯一列，见
    /// `code_columns_are_globally_unique_in_migrated_schema`），租户谓词因此从 SQL 侧搬进内存侧，
    /// 由 `split_retry_targets` / `sms_cloud_template_code` 套用共用的
    /// `common::tenant::scope_allows`。搬错了不会有任何编译错误，只会把别租的渠道/模板当自己的，
    /// 所以这一族有**三条各挡一种坏法**的判据：
    /// - 纯函数单测（`split_retry_targets_applies_the_tenant_scope_in_memory`、
    ///   `sms_cloud_template_code_requires_matching_tenant_scope`）钉**收窄本身**——摘掉判定必须让单测红；
    /// - 形状锁 `retry_targets_are_resolved_in_batch_before_any_claim` 钉**接线**——批查与两条纯函数
    ///   必须排在 `claim_retry` 之前，重试体内不得再出现单键取行或自己另写一份租户判定；
    /// - 等价锁 `batch_scope_narrowing_matches_find_by_code_scope` 钉**搬迁前后是否同一件事**——
    ///   在真实迁移库上逐档对账「批查 + 内存收窄」与「单键 SQL 过滤」（三档 scope × 两张表 × 三种行态）。
    ///
    /// `precondition_policy` 的两个取值**刻意方向相反**（见该枚举的注释）：显式 id 的批次要
    /// 原子拒绝，调度器自选的批次必须能排空——单行前置失效若让整批每轮都失败，
    /// 队列会永久卡在那一行上，比部分成功更糟。b157 项 3 起，这条分流同时管**两个**前置来源
    /// （渠道已删除 / 参数快照读不出来），因为它们是同一条判据。
    async fn retry_loaded_logs(
        &self,
        logs: Vec<crate::entity::sys_msg_send_log::Model>,
        precondition_policy: RetryPreconditionPolicy,
    ) -> Result<u64, ServiceError> {
        // b152（B5）：整批一次读回，替代改造前"每行一次单键取渠道"。租户收窄在
        // `split_retry_targets` 里发生（纯函数 ⇒ 可由行为断言逐档驱动，见其注释）。
        let channel_codes = Self::unique_codes(
            logs.iter()
                .filter_map(|log| log.channel_code.as_deref())
                .filter(|code| !code.is_empty()),
        );
        let mut channel_by_code: HashMap<String, SysMsgChannelModel> =
            HashMap::with_capacity(channel_codes.len());
        for row in self.channel_repo.find_by_codes(&channel_codes).await? {
            channel_by_code.insert(row.channel_code.clone(), row);
        }
        let (resolved, orphans) = Self::split_retry_targets(logs, &channel_by_code);
        let mut handled_orphans = 0u64;

        match precondition_policy {
            RetryPreconditionPolicy::AbortBatch => {
                if let Some(orphan) = orphans.first() {
                    return Err(ServiceError::not_found(&crate::tr!(
                        "error.msg.retry_channel_missing",
                        log_id = orphan.log_id
                    )));
                }
            }
            RetryPreconditionPolicy::FailRow => {
                // 渠道已消失 = 这条**永远投不出去**：落终态失败并写明原因，
                // 让批次能继续排空。用户补建渠道后可手动「标记待重试」把它交回队列。
                //
                // b157 项 3：文案取 `_row` 那一支而不是复用整批拒绝的那一条——同一条判据
                // 在两个入口方向相反，"整批未投递"这句话写进**行级** `last_error`
                // 就是界面在撒谎（这一批的其它行确实投出去了）。
                let mut handled = 0u64;
                for orphan in &orphans {
                    let reason = crate::tr!(
                        "error.msg.retry_channel_missing_row",
                        log_id = orphan.log_id
                    );
                    tracing::warn!(
                        log_id = orphan.log_id,
                        channel_code = orphan.channel_code.as_deref().unwrap_or(""),
                        "重试批次的投递渠道已不存在：该行落终态失败，批内其它行照常重试"
                    );
                    // b345：只有 CAS 赢家才计入本轮处理数；被并发推进过的行由另一路负责。
                    if self.terminate_unrecoverable_row(orphan, &reason).await? {
                        handled += 1;
                    }
                }
                handled_orphans = handled;
            }
        }

        // G-07 扩展：sms 渠道重试时还原云厂商投递上下文——云端模板 code 从原模板行取
        // （log.template_code 是本系统模板编码），原始参数从 sms_params 快照还原。
        //
        // b152（B5）：这一步此前**坐在投递循环里**并带 `?` 上抛 ⇒ 批内第 k 行遇到一次
        // 数据库故障时，前 k-1 行已经真实投递出去（`dispatch` 不可回滚），接口却整批报错
        // 且不返回 `processed`——正是 b130 给渠道修掉的那个形状在模板这一半原样留着。
        // 现在整批一次读回，投递循环里只剩「认领」和「回写」两个必须发生的写；
        // 「哪些行需要模板」由 `sms_template_lookup_key` 单点判定，取 code 由纯函数完成。
        let template_codes = Self::unique_codes(
            resolved
                .iter()
                .filter_map(|(log, channel)| Self::sms_template_lookup_key(log, channel)),
        );
        let mut template_by_code: HashMap<String, SysMsgTemplateModel> =
            HashMap::with_capacity(template_codes.len());
        for row in self.template_repo.find_by_codes(&template_codes).await? {
            template_by_code.insert(row.template_code.clone(), row);
        }

        // b157 项 3：模板制投递要的参数从落库快照还原，且这一步同样排在**任何认领与投递之前**
        // （与上面给模板行读回立的 b130/b152 纪律同一条）。改造前这里是
        // `params_json: log.sms_params.clone().unwrap_or_else(|| "{}".into())`，投递点再
        // `from_str(..).unwrap_or(json!({}))`：一串**读不出来**的参数被折成"这个模板没有变量"，
        // 于是一条空参数短信真的发出去（`{{code}}` 原样出现在用户手机上、不可撤回），而落库
        // 记成 `status='0'` 成功——用户看到"已重发"，收件人看到乱码。
        //
        // 坏快照与"渠道已被删除"是同一条判据（这一行**永远投不出去**），所以
        // `precondition_policy` 的两个方向在这里同样成立：人工批次整批拒绝（零认领零投递），
        // 调度器让该行落终态失败、批内其余照常排空——坏快照重试一万次也一样坏，留在队列里
        // 等于每轮把整批钉在同一行上。
        //
        // 只还原"这一行确实会把参数交出去"的记录：判据是 `is_cloud_sms_channel` **且**
        // `sms_cloud_template_code` 取得到 code，与 `dispatch` 消费 `sms_ctx` 的条件同形。
        // 比消费面宽（例如 generic 渠道的模板恰好配了云端 code）就会因为一个没人读的坏快照
        // 拒绝一次合法重试，那是拿判据砍掉既有能力——generic 网关的存量行本来就允许
        // `sms_params` 为空。
        let mut targets: Vec<(SysMsgSendLogModel, SysMsgChannelModel, Option<SmsCloudCtx>)> =
            Vec::with_capacity(resolved.len());
        let mut broken_snapshots: Vec<SysMsgSendLogModel> = Vec::new();
        for (log, channel) in resolved {
            // 只有 dispatch 真的会消费参数的行才受这条判据约束（generic 渠道走自由文本投递）。
            let cloud_code = if Self::is_cloud_sms_channel(&channel) {
                Self::sms_cloud_template_code(&log, &channel, &template_by_code)
            } else {
                None
            };
            let Some(template_code) = cloud_code else {
                targets.push((log, channel, None));
                continue;
            };
            match Self::restore_sms_params(log.sms_params.as_ref()) {
                Ok(params) => targets.push((
                    log,
                    channel,
                    Some(SmsCloudCtx {
                        template_code,
                        params: params.unwrap_or_else(|| serde_json::json!({})),
                    }),
                )),
                Err(e) => {
                    tracing::warn!(
                        log_id = log.log_id,
                        error = %e,
                        "短信重试：sys_msg_send_log.sms_params 无法解析 ⇒ 按入口分流，绝不投空参数"
                    );
                    broken_snapshots.push(log);
                }
            }
        }

        let mut handled_broken = 0u64;
        match precondition_policy {
            RetryPreconditionPolicy::AbortBatch => {
                if let Some(broken) = broken_snapshots.first() {
                    return Err(ServiceError::internal(&crate::tr!(
                        "error.msg.retry_params_unreadable",
                        log_id = broken.log_id
                    )));
                }
            }
            RetryPreconditionPolicy::FailRow => {
                for broken in &broken_snapshots {
                    let reason = crate::tr!(
                        "error.msg.retry_params_unreadable_row",
                        log_id = broken.log_id
                    );
                    tracing::warn!(
                        log_id = broken.log_id,
                        "短信参数快照读不出来：该行落终态失败，批内其它记录照常重试"
                    );
                    // b345：与孤儿行同口径，CAS 输家不计入本轮处理数。
                    if self.terminate_unrecoverable_row(broken, &reason).await? {
                        handled_broken += 1;
                    }
                }
            }
        }

        let mut processed = 0u64;
        for (log, channel, sms_ctx) in targets {
            let subject = log.subject.clone().unwrap_or_default();
            let content = log.content.clone().unwrap_or_default();
            let now = crate::common::datetime::now_naive();

            // b331：按 log_id 抢跨实例写闸，覆盖「认领 → dispatch → 回写」整窗。
            // 原实现只有 `claim_retry` 的 CAS 认领（挡同一快照并发），但 dispatch 是
            // 不可回滚的外部投递且耗时秒级：认领后 status 仍为 '2'、retry_count 前移，
            // 此时第二次重试（手动双点 / 与调度器并发）读到新快照仍能认领并再投一次 ⇒
            // 收件人收到两条相同短信/邮件，成功/失败结局还会按主键互相覆盖。
            // 闸内 claim_retry 保留（挡同快照），闸挡跨快照在途；抢不到闸 = 另一路
            // 正在重试本行 ⇒ 跳过该行（与 webhook 重试同语义），继续处理批内其它行。
            let log_id = log.log_id;
            let expected_retry_count = log.retry_count.unwrap_or(0);
            let key = crate::common::write_guard::msg_retry_key(log_id);
            let outcome = crate::common::write_guard::with_write_guard(
                &self.store,
                &key,
                MSG_RETRY_LOCK_TTL_SECS,
                || ServiceError::new(409, crate::tr!("error.common.concurrent_conflict")),
                async {
                    // 原子认领（b129）：以 retry_count 为版本号 CAS，只有抢到的那次才投递。
                    if !self
                        .send_log_repo
                        .claim_retry(log_id, expected_retry_count)
                        .await?
                    {
                        tracing::info!(
                            log_id,
                            "重试已被其他请求认领（retry_count 版本号已前移），跳过以避免重复外部投递"
                        );
                        return Ok(false);
                    }

                    let (status, last_error, send_time, retry_count) = match self
                        .dispatch(&channel, &log.to_addr, &subject, &content, sms_ctx)
                        .await
                    {
                        Ok(DispatchOutcome::Delivered) => (
                            "0".to_string(),
                            None,
                            Some(now),
                            // 认领时已把 retry_count 加到 expected+1，这里写回同一个值。
                            expected_retry_count + 1,
                        ),
                        Ok(DispatchOutcome::Suppressed) => (
                            "0".to_string(),
                            None,
                            None,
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

                    let terminal_dead = status == "1";
                    // b679：重试真实送达（带 send_time）同样触发站内信实时提醒；
                    // 被偏好抑制（无 send_time）与失败行不推送。与收件箱同源判据只认 send_time。
                    let delivered = send_time.is_some();
                    let am = SysMsgSendLogActiveModel {
                        log_id: Set(log_id),
                        status: Set(Some(status)),
                        retry_count: Set(Some(retry_count)),
                        last_error: Set(last_error),
                        send_time: Set(send_time),
                        ..Default::default()
                    };
                    self.send_log_repo.update(am).await?;
                    self.notify_site_delivered(&channel, log_id, &log.to_addr, delivered);
                    if terminal_dead {
                        crate::observability::metrics::MetricsRegistry::global()
                            .record_notify_channel_dead_letter(&channel.channel_type);
                    }
                    Ok(true)
                },
            )
            .await;

            match outcome {
                Ok(true) => processed += 1,
                Ok(false) => continue, // 同快照已被认领
                Err(e) if e.code == 409 => {
                    tracing::info!(log_id, "另一路正在重试本行（写闸占用），跳过避免重复投递");
                    continue;
                }
                Err(e) => return Err(e), // DB 故障 / 闸不可用（fail-closed）照常上抛
            }
        }
        Ok(processed + handled_orphans + handled_broken)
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
    /// 返回值 = **本轮处理的条数**：真正投递的，加上两类落终态失败的——投递渠道已删除的，
    /// 以及参数快照读不出来的（b157 项 3）。
    /// 后者必须计入：若只数"投递过几条"，一批全是死信时会打出 0，与"本轮无事可做"
    /// 逐字节同形，而队列其实被清理过（b130）。
    pub async fn retry_pending(
        &self,
        batch_limit: u64,
        operator_tid: i64,
    ) -> Result<u64, ServiceError> {
        // b656：候选查询只取 Active 租户（含平台 0）。租户事实读取失败直接上抛（fail-closed），
        // 不得把"读不到"退化成"不限制"——否则停用租户的待重试消息照旧在后台发出。
        let active_tenant_ids = self
            .tenant_service
            .active_tenant_ids_observed(crate::common::tenant::TenantGateChannel::MsgRetry)
            .await?;
        let pending = self
            .send_log_repo
            .find_pending_retry(
                batch_limit,
                crate::common::tenant::tenant_scope(operator_tid),
                &active_tenant_ids,
            )
            .await?;
        if pending.is_empty() {
            return Ok(0);
        }
        // 直接把**这批快照行**交给重试体：不走 `retry_logs(ids)` 的二次加载，
        // 否则两次调度各自重读会拿到不同版本、双双通过认领（b129 台账 §1 C）。
        self.retry_loaded_logs(pending, RetryPreconditionPolicy::FailRow)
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

    /// b362：缺参不止渲染成空串，还要**报出缺了哪些键**（短信/邮件不可撤回，
    /// "发之前看得到"是唯一补救时机）。
    #[test]
    fn render_template_reports_missing_keys_without_duplicates() {
        let mut params = HashMap::new();
        params.insert("name".to_string(), "Alice".to_string());

        let (out, missing) =
            render_template_with_missing("Hi {{name}}，验证码 {{code}}（再次：{{code}}）", &params);
        assert_eq!(out, "Hi Alice，验证码 （再次：）");
        assert_eq!(missing, vec!["code".to_string()], "缺失键名必须去重且保序");

        // 全部命中 ⇒ 不报缺失
        let (_, missing) = render_template_with_missing("Hi {{name}}", &params);
        assert!(missing.is_empty());

        // 空键名不当作缺参（`{{}}` 是无意义字面量，不是调用方漏传）
        let (_, missing) = render_template_with_missing("值：{{}}", &params);
        assert!(missing.is_empty());

        // 未闭合括号：保持既有语义（字面量原样），且不误报缺参
        let (out, missing) = render_template_with_missing("开头的 {{name", &params);
        assert_eq!(out, "开头的 {{name");
        assert!(missing.is_empty());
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

    /// 定义侧计数：`fn 名字` 之后必须落在**标识符边界**，才算这一份定义。
    ///
    /// 本批第一次真跑就红在这里：`sms_template_lookup_key<'a>(` 带生命周期参数，
    /// 按 `fn 名字(` 取定义会把那份**真存在**的定义读成 0 处——"改名/搬走"这一支因此在
    /// 带泛型的定义上结构上打不中（正向 needle 被自己的形状假设吃掉，AGENTS ㉔/㊴ 同族）。
    ///
    /// 抽成模块级 helper 而不是留在某一把锁体内（㉘：同一件事写两遍就有两个严格度）：
    /// b157 项 3 的新锁同样要数定义，两处各写一份 ⇒ 其中一份改了另一份不知道。
    fn def_sites(text: &str, bare: &str) -> usize {
        let probe = format!("fn {bare}");
        text.match_indices(&probe)
            .filter(|(at, hit)| {
                text[*at + hit.len()..]
                    .chars()
                    .next()
                    .is_some_and(|c| !(c.is_alphanumeric() || c == '_'))
            })
            .count()
    }

    /// 探针自身必须可证伪：`def_sites` 恒返 1（或恒返 0）时，所有 `defs == 1` 断言同形。
    ///
    /// 这条不是"顺手加的用例"——它是下面那几把锁的**唯一**载体：那些锁只在真源码上数一次，
    /// 真源码此刻恰好只有一份定义，探针坏了它们照样绿（⑥「反脆弱用例必须配一条正控」的镜像）。
    #[test]
    fn the_definition_probe_is_falsifiable() {
        assert_eq!(
            def_sites("fn no_generic(x: u8) -> u8 { x }", "no_generic"),
            1,
            "定义探针必须取到不带泛型的那一份"
        );
        assert_eq!(
            def_sites(
                "fn with_generic<'a>(x: &'a str) -> &'a str { x }",
                "with_generic"
            ),
            1,
            "带泛型的定义同样必须被取到（这正是本批真跑红掉的形状）"
        );
        assert_eq!(
            def_sites("fn longer_name_suffix() {}\nfn z() {}", "longer_name"),
            0,
            "名字未由标识符边界收尾时不得算定义（否则前缀撞名会把别人的函数记成这一份）"
        );
        assert_eq!(
            def_sites("fn duplicated() {}\nfn duplicated() {}", "duplicated"),
            2,
            "复制出来的第二份定义必须数得到（否则 defs==1 这条断言永远成立）"
        );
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

    // ==================== b152（B5）：重试批次的前置解析 ====================
    //
    // 夹具用 `entity::*::Model` 的结构体字面量（与 `common::data_scope` 同一写法）：
    // sea-orm 2.0.4 只生成 `TryFrom<ActiveModel> for Model`，未赋值的列会直接报错，
    // 走 ActiveModel 反而要写满每一个字段还要吞一次 `try_into`——不如把字段显式列全。

    fn b152_log(
        log_id: i64,
        tenant_id: i64,
        channel_code: Option<&str>,
        template_code: Option<&str>,
    ) -> SysMsgSendLogModel {
        SysMsgSendLogModel {
            tenant_id,
            log_id,
            template_code: template_code.map(str::to_string),
            channel_code: channel_code.map(str::to_string),
            to_addr: "13900000000".to_string(),
            subject: None,
            content: Some("正文".to_string()),
            sms_params: Some("{\"name\":\"x\"}".to_string()),
            status: Some("2".to_string()),
            retry_count: Some(0),
            max_retry_count: Some(3),
            last_error: None,
            send_time: None,
            read_time: None,
            remark: None,
            create_time: None,
        }
    }

    fn b152_channel(tenant_id: i64, code: &str, channel_type: &str) -> SysMsgChannelModel {
        SysMsgChannelModel {
            tenant_id,
            channel_id: 900_000 + tenant_id,
            channel_name: format!("b152_{code}"),
            channel_code: code.to_string(),
            channel_type: channel_type.to_string(),
            config_json: None,
            status: Some("0".to_string()),
            create_by: None,
            create_time: None,
            update_by: None,
            update_time: None,
            remark: None,
            del_flag: Some("0".to_string()),
        }
    }

    fn b152_template(tenant_id: i64, code: &str, cloud: Option<&str>) -> SysMsgTemplateModel {
        SysMsgTemplateModel {
            tenant_id,
            template_id: 910_000 + tenant_id,
            template_name: format!("b152_{code}"),
            template_code: code.to_string(),
            channel_code: "sms".to_string(),
            template_subject: "主题".to_string(),
            template_content: "正文 {{name}}".to_string(),
            sms_template_code: cloud.map(str::to_string),
            status: Some("0".to_string()),
            create_by: None,
            create_time: None,
            update_by: None,
            update_time: None,
            remark: None,
            del_flag: Some("0".to_string()),
        }
    }

    /// 内存侧租户收窄的**行为**判据（b152 B5）：摘掉 `split_retry_targets` 里那条
    /// `.filter(scope_allows(..))`，本用例必须红——形状锁给不了这个载体（它只数得出字面出现几次）。
    ///
    /// 三条断言共用**同一份**渠道集合，差别只在行自己的 `tenant_id`：于是"取不到"这一结局
    /// 只可能由租户判定产生，不可能由"批查没取回那一行"蒙过去（那是 ④⑤⑥ 三条的成因，分开数）。
    #[test]
    fn split_retry_targets_applies_the_tenant_scope_in_memory() {
        let own = "b152_mem_own";
        let other = "b152_mem_other";
        let mut by_code: HashMap<String, SysMsgChannelModel> = HashMap::new();
        for row in [
            b152_channel(7, own, "email"),
            b152_channel(8, other, "email"),
        ] {
            by_code.insert(row.channel_code.clone(), row);
        }

        let logs = vec![
            // ① 本租行命中本租渠道
            b152_log(1, 7, Some(own), None),
            // ② 同一份渠道行对别租的行必须算孤儿
            b152_log(2, 8, Some(own), None),
            // ③ 平台租户（tid=0 ⇒ scope=None）不过滤：这是 `tenant_scope` 的既有语义，
            //    把它"顺手收紧"会让平台侧的重试永远找不到渠道
            b152_log(3, 0, Some(other), None),
            // ④⑤⑥ 空编码 / 没有编码 / 编码不在集合里：三种都必须落孤儿，与改造前逐条同结局
            b152_log(5, 7, Some(""), None),
            b152_log(6, 7, None, None),
            b152_log(7, 7, Some("b152_mem_missing"), None),
        ];
        let (resolved, orphans) = SysMsgService::split_retry_targets(logs, &by_code);

        let mut hits: Vec<(i64, i64)> = resolved
            .iter()
            .map(|(log, channel)| (log.log_id, channel.tenant_id))
            .collect();
        hits.sort();
        assert_eq!(
            hits,
            vec![(1, 7), (3, 8)],
            "可投递集合必须恰是「本租命中 + 平台不过滤」两条：出现 (2,7) 是跨租泄漏（收窄被摘），\
             缺 (3,8) 是把平台语义也收窄了"
        );
        let orphan_ids: Vec<i64> = orphans.iter().map(|log| log.log_id).collect();
        assert_eq!(
            orphan_ids,
            vec![2, 5, 6, 7],
            "别租行与三种「没有渠道」都必须落孤儿，且顺序跟住入参顺序（AbortBatch 要点名第一条）"
        );
        assert_eq!(
            resolved.len() + orphans.len(),
            6,
            "每一行必须恰好归入一组（既不许丢行也不许一行两处）"
        );
    }

    /// 云端模板 code 的行为判据：非 sms / 跨租 / 缺行 / 没配 code / 空编码都必须 `None`，
    /// 而本租与平台必须 `Some`——两个方向都判，"永远返回 None 的假修复"才打不中（AGENTS ⑭）。
    #[test]
    fn sms_cloud_template_code_requires_matching_tenant_scope() {
        let tpl = "b152_mem_tpl";
        let mut by_code: HashMap<String, SysMsgTemplateModel> = HashMap::new();
        by_code.insert(tpl.to_string(), b152_template(7, tpl, Some("SMS_7001")));
        let sms = b152_channel(7, "sms", "sms");

        assert_eq!(
            SysMsgService::sms_cloud_template_code(
                &b152_log(1, 7, Some("sms"), Some(tpl)),
                &sms,
                &by_code
            ),
            Some("SMS_7001".to_string()),
            "本租 sms 行必须还原出云端模板 code（收窄不得把自己的也剔掉）"
        );
        assert_eq!(
            SysMsgService::sms_cloud_template_code(
                &b152_log(2, 8, Some("sms"), Some(tpl)),
                &b152_channel(8, "sms", "sms"),
                &by_code
            ),
            None,
            "别租的同一份模板行必须取不到（摘掉判定就把别租模板当自己的发出去）"
        );
        assert_eq!(
            SysMsgService::sms_cloud_template_code(
                &b152_log(3, 7, Some("email"), Some(tpl)),
                &b152_channel(7, "email", "email"),
                &by_code
            ),
            None,
            "非 sms 渠道即使带着 template_code 也不得还原云端 code（这条规则只写在一处）"
        );
        assert_eq!(
            SysMsgService::sms_cloud_template_code(
                &b152_log(4, 0, Some("sms"), Some(tpl)),
                &sms,
                &by_code
            ),
            Some("SMS_7001".to_string()),
            "平台租户（scope=None）必须照常取到"
        );
        by_code.insert(
            "b152_mem_nocloud".to_string(),
            b152_template(7, "b152_mem_nocloud", None),
        );
        assert_eq!(
            SysMsgService::sms_cloud_template_code(
                &b152_log(5, 7, Some("sms"), Some("b152_mem_nocloud")),
                &sms,
                &by_code
            ),
            None,
            "NULL 云端 code 走本系统正文，不得凭空造一个"
        );
        assert_eq!(
            SysMsgService::sms_cloud_template_code(
                &b152_log(6, 7, Some("sms"), Some("b152_mem_absent")),
                &sms,
                &by_code
            ),
            None,
            "模板行不存在时必须 None，与改造前单键取行的 `let Some(..) else` 同结局"
        );
        // 空串编码：库里的确可能存在一行 `template_code = ''`（非本用例造的夹具列，实体上可为空），
        // 所以"空即不查"必须由行为断言钉住，而不是靠"大概不会有空码"的假设。
        by_code.insert(String::new(), b152_template(7, "", Some("SMS_EMPTY")));
        assert_eq!(
            SysMsgService::sms_cloud_template_code(
                &b152_log(7, 7, Some("sms"), Some("")),
                &sms,
                &by_code
            ),
            None,
            "空模板编码必须按「没有模板」处理，否则空串行会被当成本系统的模板投出去"
        );
    }

    /// 形状锁（b152 B5）：重试的**前置解析**必须整体排在第一次认领之前，且只经那三条纯函数。
    ///
    /// 立的案是 b130 只挪了渠道、模板那次单键读留在投递循环里：批内第 k 行一次数据库故障 ⇒
    /// 前 k-1 行已真实投递、接口整批报错且不回 `processed`。这条锁只判**接线**（收窄本身由上面
    /// 两支单测判——计数证明不了规则生效），刀口一律落在掩码后的代码上（注释里的形状不进面）。
    #[test]
    fn retry_targets_are_resolved_in_batch_before_any_claim() {
        let masked = crate::common::prod_scan::masked_body_source(production_src());
        let body = crate::common::prod_scan::fn_body(&masked, "async fn retry_loaded_logs(")
            .expect("retry_loaded_logs 必须存在且花括号闭合");
        let body = body.as_str();
        assert!(
            body.len() > 2_000,
            "函数体必须取回一段真码（过短说明采集面坏了，下面的否定面全是恒真）：\
             体 {} 字节 / 掩码后全文 {} 字节",
            body.len(),
            masked.len()
        );

        // 判定条件抽成 closure：一条事实只写一遍，聚合式与归因式共用同一份实现（AGENTS ㉘）
        let two_batches = |b: &str| b.matches(".find_by_codes(").count() == 2;
        let batch_before_claim = |b: &str| {
            match (b.rfind(".find_by_codes("), b.find("claim_retry(")) {
                (Some(last), Some(claim)) => last < claim,
                // 取不到任一侧一律不合规（"没批查"不得读成"批查排在前面"）
                _ => false,
            }
        };
        let no_single_key = |b: &str| b.matches(".find_by_code(").count() == 0;
        let no_inline_scope = |b: &str| b.matches("scope_allows(").count() == 0;
        let helpers_wired = |b: &str| {
            b.matches("Self::split_retry_targets(").count() == 1
                && b.matches("Self::sms_cloud_template_code(").count() == 1
                && b.matches("Self::sms_template_lookup_key(").count() == 1
        };
        let sound = |b: &str| {
            two_batches(b)
                && batch_before_claim(b)
                && no_single_key(b)
                && no_inline_scope(b)
                && helpers_wired(b)
        };

        assert!(
            sound(body),
            "重试体的前置解析不合规｜批查恰两次={}/批查早于认领={}/无单键取行={}/\
             体内无自写租户判定={}/三条纯函数各一次={}（逐项含义见各 closure）",
            two_batches(body),
            batch_before_claim(body),
            no_single_key(body),
            no_inline_scope(body),
            helpers_wired(body)
        );

        // 定义/调用两条探测都由模块级 `def_sites` 提供（其自身可证伪见
        // `the_definition_probe_is_falsifiable`）；调用侧用 `Self::名字(`
        // （三个 helper 都是固有方法，`Self::` 前缀把定义行天然排除在外，不必再猜签名形状）。
        // 定义侧：三条纯函数各一份定义、且都被真码调用（定义了没接线=没写，AGENTS ⑮）
        for (bare, defs, calls) in [
            ("split_retry_targets", 1usize, 1usize),
            ("sms_cloud_template_code", 1, 1),
            ("sms_template_lookup_key", 1, 2),
        ] {
            assert_eq!(
                def_sites(&masked, bare),
                defs,
                "纯函数 {bare} 必须只有一份定义（0=被搬走或改名，>1=有人复制）"
            );
            assert_eq!(
                masked.matches(&format!("Self::{bare}(")).count(),
                calls,
                "纯函数 {bare} 的调用点必须逐条在册（少于预期=接线被摘，多于预期=长了第二处）"
            );
        }

        // 可证伪：四种缺陷形状各由**指定那一支**抓到（少了这组，聚合式可以靠"全都永远为真"绿着）
        let per_row = "async fn retry_loaded_logs() {\n\
             for (log, channel) in resolved {\n\
                 let cloud = self.template_repo.find_by_code(t, scope).await?;\n\
                 self.send_log_repo.claim_retry(log.log_id, v).await?;\n\
                 self.dispatch(&channel).await\n\
             }\n}\n";
        assert!(
            !sound(per_row),
            "缺陷①（改造前：每行一次单键取行、无批查）必须判为不合规"
        );
        assert!(!two_batches(per_row), "缺陷①应由「批查恰两次」这一支抓到");

        let late_batch = "async fn retry_loaded_logs() {\n\
             self.send_log_repo.claim_retry(a, v).await?;\n\
             let _ = self.channel_repo.find_by_codes(&c).await?;\n\
             let _ = self.template_repo.find_by_codes(&t).await?;\n\
             Self::split_retry_targets(logs, &m);\n\
             let _ = Self::sms_template_lookup_key(&l, &c);\n\
             Self::sms_cloud_template_code(&l, &c, &m)\n}\n";
        assert!(
            !sound(late_batch),
            "缺陷②（批查仍在、却排在认领之后 = 部分成功没修掉）必须判为不合规"
        );
        assert!(
            !batch_before_claim(late_batch),
            "缺陷②应由「批查早于认领」这一支抓到"
        );
        // 独立性：其余各腿在这一枚夹具上必须照常成立（否则"只红自己那条"是假的）
        assert!(
            two_batches(late_batch)
                && no_single_key(late_batch)
                && no_inline_scope(late_batch)
                && helpers_wired(late_batch),
            "缺陷②的夹具只能坏在顺序上——其他腿也得判绿，它才是「顺序」这一维的受控对照"
        );

        let inline_scope = "async fn retry_loaded_logs() {\n\
             let _ = self.channel_repo.find_by_codes(&c).await?;\n\
             let _ = self.template_repo.find_by_codes(&t).await?;\n\
             let ok = scope_allows(s, tid);\n\
             Self::split_retry_targets(logs, &m);\n\
             let _ = Self::sms_template_lookup_key(&l, &c);\n\
             Self::sms_cloud_template_code(&l, &c, &m);\n\
             self.send_log_repo.claim_retry(a, v).await\n}\n";
        assert!(
            !sound(inline_scope),
            "缺陷③（接线在，但体内又写一份租户判定 = 两份实现必漂）必须判为不合规"
        );
        assert!(
            !no_inline_scope(inline_scope),
            "缺陷③应由「体内不得出现 scope_allows」这一支抓到"
        );
        assert!(
            two_batches(inline_scope)
                && batch_before_claim(inline_scope)
                && no_single_key(inline_scope)
                && helpers_wired(inline_scope),
            "缺陷③的夹具只多写了那份自写判定——接线与顺序都得判绿，这一支才是独立承重的"
        );

        let unwired = "async fn retry_loaded_logs() {\n\
             let _ = self.channel_repo.find_by_codes(&c).await?;\n\
             let _ = self.template_repo.find_by_codes(&t).await?;\n\
             self.send_log_repo.claim_retry(a, v).await\n}\n";
        assert!(
            !sound(unwired),
            "缺陷④（只批查、不分组 = 纯函数定义了没接线）必须判为不合规"
        );
        assert!(
            !helpers_wired(unwired),
            "缺陷④应由「三条纯函数各调用一次」这一支抓到"
        );
        assert!(
            two_batches(unwired)
                && batch_before_claim(unwired)
                && no_single_key(unwired)
                && no_inline_scope(unwired),
            "缺陷④的夹具只少了接线——批查、顺序、单键、自写判定都得判绿，接线这一支才看得见"
        );

        // 掩码这一腿必须承重：只在注释里出现的形状不得进面（否则"给这段代码写句文档"就判红）
        let synth = crate::common::prod_scan::masked_body_source(
            "// let _ = self.channel_repo.find_by_codes(&c);\nfn a() { let _ = 1; }\n",
        );
        assert!(
            !synth.contains(".find_by_codes(") && synth.contains("let _ = 1;"),
            "注释里的 needle 不得被折进采集面，真代码也不得被一起吃掉"
        );
    }

    // ==================== b157 项 3：短信参数快照的三态与"判定不得宽于消费面" ====================

    /// 快照还原的**三态**必须各有独立结局（`Ok(Some)` / `Ok(None)` / `Err`）。
    ///
    /// 改造前这里是 `params_json: …unwrap_or_else(|| "{}")` + 投递点 `unwrap_or(json!({}))`，
    /// 于是「读不出来」与「当时没记参数」产出同一个空对象：一条 `{{code}}` 原样出现在收件人
    /// 手机上（`dispatch` 是不可撤回的外部副作用），而落库记成 `status='0'` 成功。
    /// 三支各有必须存在的理由，放宽任何一支都会长出一个新缺陷：
    /// - 把 `NULL` 也判失败 ⇒ 砍掉"重试存量短信记录"这项既有能力（generic 渠道与 G-07 之前的
    ///   存量行 `sms_params` 本来就是 NULL）；
    /// - 把坏快照读成"没有参数" ⇒ 就是本批修掉的缺陷本身；
    /// - 把 `{}` 读成 NULL ⇒ 零变量的云端模板确实要收到一个空对象参数，两者不是同一种"没有"。
    #[test]
    fn sms_param_snapshot_keeps_three_outcomes_apart() {
        // ① 合法快照 ⇒ Ok(Some(参数本身))
        let good = "{\"name\":\"x\"}".to_string();
        let restored = SysMsgService::restore_sms_params(Some(&good))
            .expect("合法快照必须还原成功")
            .expect("非 NULL 列不得还原成 None");
        assert_eq!(
            restored["name"],
            serde_json::json!("x"),
            "还原出来的必须是那次投递真正用过的参数"
        );

        // ② NULL ⇒ Ok(None)（合法结局，绝不判失败）
        assert_eq!(
            SysMsgService::restore_sms_params(None).unwrap(),
            None,
            "NULL = 当时没有记录参数，必须是\"成功且没有\"而不是失败"
        );

        // ③ 空对象 ⇒ Ok(Some({}))，与 ② 是两个状态
        let empty_obj = "{}".to_string();
        let obj = SysMsgService::restore_sms_params(Some(&empty_obj))
            .unwrap()
            .expect("空对象是\"记了参数但一个变量都没有\"，不得与 NULL 合并");
        assert!(obj.is_object() && obj.as_object().is_some_and(|m| m.is_empty()));

        // ④ 有内容但读不出来 ⇒ Err（空串也算：本服务写出的快照最少是 `{}`）
        for (label, raw) in [
            ("空串", String::new()),
            ("截断的对象", "{\"name\":".to_string()),
            ("非 JSON 文本", "not-json".to_string()),
        ] {
            assert!(
                SysMsgService::restore_sms_params(Some(&raw)).is_err(),
                "{label} 必须读成 Err——把它当\"没有参数\"投出去就是不可撤回的错误投递"
            );
        }

        // ⑤ 往返：首投写出的字节必须能被重试原样读回（同一条解析路径）
        //    这一支是"首投成功、重试永远失败"这一族的唯一载体：两条通道各构造一次参数时，
        //    序列化与反解的不对称不会被任何单侧用例看见。
        let mut params = HashMap::new();
        params.insert("code".to_string(), "123456".to_string());
        params.insert("name".to_string(), "张三".to_string());
        let (snapshot, delivered) =
            SysMsgService::sms_params_pair(&params).expect("合法参数必须同源产出");
        let again = SysMsgService::restore_sms_params(Some(&snapshot))
            .unwrap()
            .expect("首投落库的快照必须还原出 Some");
        assert_eq!(
            again, delivered,
            "首投用的参数对象与重试还原的参数对象必须逐字段相等"
        );

        // ⑥ 零参数同样往返成功（对照组：证明 ④ 的严格不是"什么都拒绝"）
        let (empty_snapshot, empty_delivered) =
            SysMsgService::sms_params_pair(&HashMap::new()).expect("零参数必须有合法快照");
        assert_eq!(empty_snapshot, "{}", "零参数写出的必须是空对象而非 NULL");
        assert_eq!(
            SysMsgService::restore_sms_params(Some(&empty_snapshot))
                .unwrap()
                .as_ref(),
            Some(&empty_delivered),
            "零变量的云端模板：首投与重试必须拿到同一个空对象"
        );
    }

    /// 云端短信的**形状判定**与**编码归一**都必须与消费面同形（b157 项 3）。
    ///
    /// 两条各挡一种坏法：
    /// - `is_cloud_sms_channel` 若宽于 `dispatch` 的消费条件（例如 generic 渠道的模板恰好配了
    ///   云端 code 就纳入判定），一条**没人会读参数**的记录会因为坏快照被永久挡在重试之外——
    ///   那是拿判据砍掉既有能力；若窄了，则真的会被消费的坏快照漏判、空参数照样投出去。
    /// - `normalized_cloud_code` 是"有没有"与"是什么"的唯一实现：库里存 `" "` 时，
    ///   判"有"而投 `" "` 会真的发给云厂商（必然失败并留下一条待重试记录），管理端却显示"已配置"。
    #[test]
    fn cloud_sms_shape_and_code_normalization_match_dispatch() {
        let aliyun = r#"{"provider":"aliyun","endpoint":"https://dysmsapi.aliyuncs.com","access_key_id":"AK","access_key_secret":"SK","sign_name":"签名"}"#;
        let tencent = r#"{"provider":"tencent","secret_id":"AK","secret_key":"SK","sdk_app_id":"1600000000","sign_name":"签名"}"#;
        let generic = r#"{"gateway_url":"http://127.0.0.1:1/send"}"#;
        let broken = r#"{"provider":"aliyun"#;

        // (渠道类型, config_json, 期望)
        let cases = [
            ("sms", Some(aliyun), true, "阿里云 sms 必须走模板制"),
            ("sms", Some(tencent), true, "腾讯云 sms 必须走模板制"),
            (
                "sms",
                Some(generic),
                false,
                "generic 网关走自由文本，从不读参数",
            ),
            (
                "sms",
                None,
                false,
                "没配渠道配置一律按 generic 处理（fail-closed）",
            ),
            (
                "sms",
                Some(broken),
                false,
                "配置本身读不出来时必须不纳入，判定不得抛错",
            ),
            (
                "email",
                Some(aliyun),
                false,
                "非 sms 渠道即使带着阿里云配置也不消费参数",
            ),
            ("site", Some(aliyun), false, "站内信同样不消费参数"),
        ];
        for (kind, cfg, want, why) in cases {
            let mut channel = b152_channel(7, "sms", kind);
            channel.config_json = cfg.map(|raw| EncryptedString(raw.to_string()));
            assert_eq!(SysMsgService::is_cloud_sms_channel(&channel), want, "{why}");

            // 与消费面同源的行为证明：sms 渠道上，本判定必须恰好等于 `dispatch` 用来选
            // provider 的那把尺（共用 `detect_provider_kind`，不另写一份 provider 字符串匹配）。
            if kind == "sms" {
                let provider_side = matches!(
                    crate::service::sms_provider::detect_provider_kind(
                        channel.config_json.as_ref().map(|e| e.0.as_str())
                    ),
                    crate::service::sms_provider::SmsProviderKind::Aliyun
                        | crate::service::sms_provider::SmsProviderKind::Tencent
                );
                assert_eq!(
                    want, provider_side,
                    "{why}：判定与 dispatch 的消费条件必须逐档同形（宽了砍能力、窄了漏投递）"
                );
            }
        }

        // 编码归一的三档
        assert_eq!(
            SysMsgService::normalized_cloud_code(None),
            None,
            "NULL = 没配"
        );
        assert_eq!(
            SysMsgService::normalized_cloud_code(Some("   ".to_string())),
            None,
            "纯空白必须算\"没配\"，否则会被当成云端 code 真的发给云厂商"
        );
        assert_eq!(
            SysMsgService::normalized_cloud_code(Some(" SMS_7001 ".to_string())),
            Some("SMS_7001".to_string()),
            "两侧空白必须抹掉：云厂商按编码精确查模板"
        );

        // 读侧取 code 时同样归一（写侧与读侧是同一条实现，㉘）
        let mut by_code: HashMap<String, SysMsgTemplateModel> = HashMap::new();
        by_code.insert(
            "b157_padded_tpl".to_string(),
            b152_template(7, "b157_padded_tpl", Some("  SMS_9  ")),
        );
        assert_eq!(
            SysMsgService::sms_cloud_template_code(
                &b152_log(1, 7, Some("sms"), Some("b157_padded_tpl")),
                &b152_channel(7, "sms", "sms"),
                &by_code
            ),
            Some("SMS_9".to_string()),
            "重试还原出的必须是归一后的编码（不判归一则库里带空白的行永远签不发）"
        );
        by_code.insert(
            "b157_blank_tpl".to_string(),
            b152_template(7, "b157_blank_tpl", Some("  ")),
        );
        assert_eq!(
            SysMsgService::sms_cloud_template_code(
                &b152_log(2, 7, Some("sms"), Some("b157_blank_tpl")),
                &b152_channel(7, "sms", "sms"),
                &by_code
            ),
            None,
            "空白编码在写侧与读侧必须得到同一个结局：走本系统正文，不投一个空 code"
        );
    }

    /// 形状锁：坏快照必须在**任何认领之前**判完，且判定链上不许留第二把尺。
    ///
    /// 这一条判的是**接线**（行为由上面两支单测 + 下面两支集成用例判）：
    /// - 还原若排在 `claim_retry` 之后，前 k-1 行已经真实投递、接口才整批报错，
    ///   正是 b130 给渠道修掉的那个"静默部分成功"在参数这一半原样活着；
    /// - 判定若不走 `is_cloud_sms_channel` 而是自己再判一次 `provider` 字符串，
    ///   两份实现必漂（㉘），漂的方向恰好是"宽于消费面"⇒ 砍掉 generic 渠道的重试能力；
    /// - 终态回写若在各分流点手写 `update`，一处漏 `retry_count + 1`、一处把终态写成 `'2'`
    ///   （该行永远留在队列里，把每轮钉在同一行上），两种坏法都不让既有用例变红。
    #[test]
    fn broken_snapshot_decided_before_any_claim_and_never_folded() {
        let masked = crate::common::prod_scan::masked_body_source(production_src());
        let body = crate::common::prod_scan::fn_body(&masked, "async fn retry_loaded_logs(")
            .expect("retry_loaded_logs 必须存在且花括号闭合");
        let body = body.as_str();
        assert!(
            body.len() > 2_000,
            "函数体必须取回一段真码（过短说明采集面坏了，下面的否定面全是恒真）：\
             体 {} 字节 / 掩码后全文 {} 字节",
            body.len(),
            masked.len()
        );

        let restored_before_claim = |b: &str| {
            b.matches("Self::restore_sms_params(").count() == 1
                && match (b.find("Self::restore_sms_params("), b.find(".claim_retry(")) {
                    (Some(restore), Some(claim)) => restore < claim,
                    // 取不到任一侧一律不合规（"没还原"不得读成"还原排在前面"）
                    _ => false,
                }
        };
        let gate_shares_dispatch_scale =
            |b: &str| b.matches("Self::is_cloud_sms_channel(").count() == 1;
        let one_terminal_shape =
            |b: &str| b.matches("self.terminate_unrecoverable_row(").count() == 2;
        let no_inline_parse = |b: &str| b.matches("serde_json::from_str(").count() == 0;
        let both_policies_applied = |b: &str| {
            b.matches("RetryPreconditionPolicy::AbortBatch").count() == 2
                && b.matches("RetryPreconditionPolicy::FailRow").count() == 2
        };
        let sound = |b: &str| {
            restored_before_claim(b)
                && gate_shares_dispatch_scale(b)
                && one_terminal_shape(b)
                && no_inline_parse(b)
                && both_policies_applied(b)
        };

        assert!(
            sound(body),
            "重试体的坏快照处理不合规｜还原恰一次且早于认领={}/与消费面共用形状判定={}/\
             终态只有一处实现={}/体内不自己解析={}/两来源各走两入口分流={}（逐项含义见各 closure）",
            restored_before_claim(body),
            gate_shares_dispatch_scale(body),
            one_terminal_shape(body),
            no_inline_parse(body),
            both_policies_applied(body)
        );

        // 两个入口的方向**刻意相反**（b130）：这一支必须在入口函数体上单独判，
        // 因为体内只有 match 分支、看不出哪个入口带哪个策略。
        let manual = crate::common::prod_scan::fn_body(&masked, "pub async fn retry_logs(")
            .expect("retry_logs 必须存在且花括号闭合");
        let scheduled = crate::common::prod_scan::fn_body(&masked, "pub async fn retry_pending(")
            .expect("retry_pending 必须存在且花括号闭合");
        assert!(
            manual.contains("RetryPreconditionPolicy::AbortBatch")
                && !manual.contains("RetryPreconditionPolicy::FailRow"),
            "人工点名批次必须整批拒绝：部分成功对用户不可解释，且认领之前就没人被投递"
        );
        assert!(
            scheduled.contains("RetryPreconditionPolicy::FailRow")
                && !scheduled.contains("RetryPreconditionPolicy::AbortBatch"),
            "调度器批次必须逐行落终态：否则一行脏数据把整个重试队列永久钉死"
        );

        // 文件级：五个 helper 各一份定义、归一实现被四处消费、解析只有一条路径。
        for (bare, defs, calls) in [
            ("restore_sms_params", 1usize, 1usize),
            ("parse_sms_params", 1, 2),
            ("is_cloud_sms_channel", 1, 1),
            ("normalized_cloud_code", 1, 4),
            ("terminate_unrecoverable_row", 1, 2),
            ("sms_params_pair", 1, 1),
        ] {
            assert_eq!(
                def_sites(&masked, bare),
                defs,
                "{bare} 必须只有一份定义（0=被搬走或改名，>1=有人复制了一份实现）"
            );
            assert_eq!(
                masked.matches(&format!("Self::{bare}(")).count()
                    + masked.matches(&format!("self.{bare}(")).count(),
                calls,
                "{bare} 的消费点必须逐条在册（少了=接线被摘，多了=长了第二处实现）"
            );
        }
        assert_eq!(
            masked.matches("serde_json::from_str(").count(),
            1,
            "全文件只允许 parse_sms_params 内部那一次解析：第二条解析路径就是第二把尺"
        );

        // 负向：改造前的折叠形状一律不得回来。三条**今天就躺在注释里**（正是它们把这段
        // 缺陷解释给人看），所以同时要求"原文有、掩码后没有"——这才证明归零的是**掩码**，
        // 而不是采集面坏了（⑥：否定面必须先证明 X 那行真在采集面里）。
        let raw = production_src();
        for shape in ["params_json", "sms_params.clone()", ".unwrap_or(json!("] {
            assert!(
                raw.contains(shape),
                "原文必须仍有 {shape}（它只应被掩码剔掉；原文也没有时这条否定面是空的，说明夹具与判据都失效了）"
            );
            assert_eq!(
                masked.matches(shape).count(),
                0,
                "{shape} 在代码文本里必须 0 处：读侧一旦重新自己折叠参数，坏快照就又投得出去了"
            );
        }

        // 每条腿的"必须被抓"正控：把缺陷形状真的放进一段合成码，掩码后必须数得到
        // （否则上面那条 ==0 可能只是 needle 结构上打不中——㉔ 在本仓的老账）。
        let synth = crate::common::prod_scan::masked_body_source(
            "fn a() {\n\
                 let p = log.sms_params.clone().unwrap_or(json!(1));\n\
                 let _ = ctx.params_json;\n\
             }\n",
        );
        for shape in ["sms_params.clone()", ".unwrap_or(json!(", "params_json"] {
            assert!(
                synth.contains(shape),
                "合成违规 {shape} 必须在掩码后存活——不存活时真树上的 0 处毫无意义"
            );
        }
        assert!(
            crate::common::prod_scan::masked_body_source(
                "// let p = log.sms_params.clone();\nfn a() { let _ = 1; }\n"
            )
            .contains("let _ = 1;"),
            "注释里的折叠形状不得进面，而同一行的真代码不得被一起吃掉"
        );

        // 合法的"零变量"支必须仍在：拒坏快照不等于不许空参数（NULL 那一档是既有能力）。
        assert_eq!(
            masked
                .matches("unwrap_or_else(|| serde_json::json!({}))")
                .count(),
            1,
            "NULL 分支必须恰有一处把\"没记参数\"落成空对象——少了它就是把 NULL 也判失败"
        );

        // ---- 四枚缺陷夹具：各自只坏一支（少了这组，聚合式又能靠"全都永远为真"绿着）----
        let base = "async fn retry_loaded_logs() {\n\
             let _ = Self::is_cloud_sms_channel(&c);\n\
             match Self::restore_sms_params(log.sms_params.as_ref()) {\n\
                 Ok(v) => push(v.unwrap_or_else(|| serde_json::json!({})),),\n\
                 Err(_) => broken.push(log),\n\
             }\n\
             match policy {\n\
                 RetryPreconditionPolicy::AbortBatch => return Err(e),\n\
                 RetryPreconditionPolicy::FailRow => { self.terminate_unrecoverable_row(r, &why).await?; }\n\
             }\n\
             match policy {\n\
                 RetryPreconditionPolicy::AbortBatch => {}\n\
                 RetryPreconditionPolicy::FailRow => { self.terminate_unrecoverable_row(r, &why).await?; }\n\
             }\n\
             self.send_log_repo.claim_retry(id, v).await\n}\n";
        assert!(
            sound(base),
            "夹具基准形状必须合规（否则下面每一支的\"只红自己那条\"都无从判起）"
        );

        // 缺陷①：还原挪到认领之后（= 部分成功回来了）。
        let f1 = base.replace(
            "self.send_log_repo.claim_retry(id, v).await\n}",
            "self.send_log_repo.claim_retry(id, v).await;\n\
             match Self::restore_sms_params(p) { Ok(v) => v, Err(_) => json!(0) }\n}",
        );
        assert!(f1 != base, "缺陷①必须真的改动夹具");
        assert!(!sound(&f1), "缺陷①（还原晚于认领）必须判不合规");
        assert!(
            !restored_before_claim(&f1)
                && gate_shares_dispatch_scale(&f1)
                && no_inline_parse(&f1)
                && both_policies_applied(&f1),
            "缺陷①只能坏在顺序上：`restore` 出现两次 ⇒ 由「还原恰一次」这一支抓到，\
             其余三支必须在同一枚夹具上照常成立"
        );

        // 缺陷②：整段还原消失（回到"直接投快照"）。
        let f2 = base.replace(
            "match Self::restore_sms_params(log.sms_params.as_ref()) {\n\
                 Ok(v) => push(v.unwrap_or_else(|| serde_json::json!({})),),\n\
                 Err(_) => broken.push(log),\n\
             }",
            "push(json!({}),)",
        );
        assert!(f2 != base, "缺陷②必须真的改动夹具");
        assert!(!sound(&f2), "缺陷②（不再还原）必须判不合规");
        assert!(
            !restored_before_claim(&f2)
                && gate_shares_dispatch_scale(&f2)
                && one_terminal_shape(&f2)
                && no_inline_parse(&f2)
                && both_policies_applied(&f2),
            "缺陷②只少了还原这一处调用，其余四支必须照常成立"
        );

        // 缺陷③：判定宽于消费面（generic 渠道也纳入 ⇒ 坏快照挡掉合法重试）。
        let f3 = base.replace(
            "let _ = Self::is_cloud_sms_channel(&c);",
            "let _ = !Self::sms_cloud_template_code(&l, &c, &m).is_empty();",
        );
        assert!(f3 != base, "缺陷③必须真的改动夹具");
        assert!(!sound(&f3), "缺陷③（自己另写一份形状判定）必须判不合规");
        assert!(
            !gate_shares_dispatch_scale(&f3)
                && restored_before_claim(&f3)
                && one_terminal_shape(&f3)
                && no_inline_parse(&f3)
                && both_policies_applied(&f3),
            "缺陷③只换了判据来源，顺序/终态/解析/分流三支必须照常成立"
        );

        // 缺陷④：分流点**之一**改成手写终态回写（= 同一语义长出两份实现）。
        // 必须用 `replacen(.., 1)`：Rust 的 `str::replace` 换**全部**匹配（与 JS 只换第一处
        // 相反），两处一起换 ⇒ `terminate` 归零，"只判出现过一次"的宽松写法也会跟着红，
        // 这一枚夹具就顶不出计数形态与存在形态的差别（判据自己的形状假设要一条条验，㉓）。
        let f4 = base.replacen(
            "RetryPreconditionPolicy::FailRow => { self.terminate_unrecoverable_row(r, &why).await?; }",
            "RetryPreconditionPolicy::FailRow => { self.send_log_repo.update(am).await?; }",
            1,
        );
        assert!(f4 != base, "缺陷④必须真的改动夹具");
        assert!(!sound(&f4), "缺陷④（终态回写长出第二处）必须判不合规");
        assert!(
            !one_terminal_shape(&f4)
                && restored_before_claim(&f4)
                && gate_shares_dispatch_scale(&f4)
                && no_inline_parse(&f4)
                && both_policies_applied(&f4),
            "缺陷④只把共用出口换成现写 update，其余四支必须照常成立"
        );
        // 这一枚夹具的另一半价值：`terminate` 还剩**一处** ⇒ "出现过一次即合规"的写法照常绿，
        // 只有计数形态（== 2）能抓住它。两个断言同时成立才叫"计数形态承重"。
        let remaining = f4.matches("self.terminate_unrecoverable_row(").count();
        assert_eq!(
            remaining, 1,
            "缺陷④必须是\"还剩一处\"的形状：0 处说明 replace 换了全部匹配（应改 replacen）"
        );
        assert!(
            remaining >= 1,
            "存在形态在这一枚夹具上恒成立 ⇒ 把 one_terminal_shape 放宽成\"出现过一次\"就等于没判"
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
            // 注意用**前缀**而不是 `render_template(`：投递段的真实调用已升级为
            // `render_template_with_missing(...)`（b362，缺参留痕），写死后缀会让
            // "先渲染再委托"这支反例从判据里漏掉。
            match (body.find("send_resolved("), body.find("render_template")) {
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
            "render_template_with_missing(&template.template_subject",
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

    /// b331：消息重试的「认领 → dispatch → 回写」必须整窗在 per-log 写闸内。
    /// CAS 认领只挡同一快照并发；dispatch 在途期间 status 仍是 '2'、retry_count 已前移，
    /// 第二次重试读到新快照仍可认领 ⇒ 重复外部投递。写闸抢不到 = 跳过该行。
    #[test]
    fn retry_dispatch_runs_inside_a_per_log_write_guard() {
        let code = crate::common::prod_scan::masked_body_source(production_src());
        let body = crate::common::prod_scan::fn_body(&code, "async fn retry_loaded_logs(")
            .expect("retry_loaded_logs 必须存在且花括号闭合");
        assert!(
            body.contains("write_guard::msg_retry_key(log_id)"),
            "重试体必须按 log_id 取写闸键（同日志两次重试落同一把锁）"
        );
        assert!(
            body.contains("write_guard::with_write_guard("),
            "重试体必须走 write_guard 唯一实现，不得自造锁"
        );
        // 顺序：先抢闸再把 claim/dispatch 包进闭包——闸必须在认领之前建立
        let (Some(key_at), Some(guard_at), Some(claim_at), Some(dispatch_at)) = (
            body.find("msg_retry_key("),
            body.find("with_write_guard("),
            body.find(".claim_retry("),
            body.find(".dispatch("),
        ) else {
            panic!("重试体缺 key/guard/claim/dispatch 之一，写闸接线不完整");
        };
        assert!(
            key_at < guard_at && guard_at < claim_at && claim_at < dispatch_at,
            "写闸必须在认领与投递之前建立（key<guard<claim<dispatch）"
        );
        assert!(
            body.contains("Err(e) if e.code == 409"),
            "抢闸失败（另一路正在重试）必须跳过该行，不得上抛中断整批"
        );
        // 键空间独立：不得借用 webhook 的键（两族不可回滚投递互不阻塞）
        let wg = include_str!("../common/write_guard.rs");
        assert!(
            wg.contains("pub fn msg_retry_key(log_id: i64)"),
            "msg_retry_key 必须存在"
        );
        assert!(
            wg.find("msg:retry:").unwrap() != wg.find("webhook:retry:").unwrap(),
            "消息重试与 WebHook 重试必须分属不同键空间"
        );
    }

    /// b336：渠道改码必须级联同租户模板；跨租户同名编码与其它编码不得被波及。
    /// 真库（migrated_db + 迁移种子）上验证，判据是三行模板的终态各就各位。
    #[tokio::test]
    async fn channel_code_rename_cascades_same_tenant_templates_only() {
        use sea_orm::ConnectionTrait;

        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        // 三行模板：本租户旧码（应改）、他租户同码（不得改）、本租户其它码（不得改）
        for (tid, code, name) in [
            (0i64, "b336-old", "own"),
            (5i64, "b336-old", "other-tenant"),
            (0i64, "b336-keep", "other-code"),
        ] {
            let sql = format!(
                "INSERT INTO sys_msg_template (tenant_id, template_id, template_name, template_code, \
                 channel_code, template_subject, template_content, status, create_by, create_time, \
                 del_flag) VALUES ({tid}, NULL, '{name}', 'b336-{name}', '{code}', 's', 'c', '0', \
                 'seed', '2026-11-25 00:00:00', '0')"
            );
            db.execute_unprepared(&sql).await.expect("插入模板行");
        }

        let affected = SysMsgService::cascade_template_channel_code(
            &db,
            0,
            "b336-old",
            "b336-new",
            Some("tester"),
        )
        .await
        .expect("级联改码");
        assert_eq!(affected, 1, "只应命中本租户旧码那一行，实际 {affected}");

        let rows = db
            .query_all_raw(sea_orm::Statement::from_string(
                db.get_database_backend(),
                "SELECT tenant_id, template_code, channel_code, update_by FROM sys_msg_template \
                 WHERE template_code LIKE 'b336-%' ORDER BY template_code"
                    .to_string(),
            ))
            .await
            .expect("回查模板");
        let got: Vec<(i64, String, String, Option<String>)> = rows
            .iter()
            .map(|r| {
                (
                    r.try_get::<i64>("", "tenant_id").unwrap(),
                    r.try_get::<String>("", "template_code").unwrap(),
                    r.try_get::<String>("", "channel_code").unwrap(),
                    r.try_get::<Option<String>>("", "update_by").unwrap(),
                )
            })
            .collect();
        assert_eq!(
            got,
            vec![
                (0, "b336-other-code".into(), "b336-keep".into(), None),
                (5, "b336-other-tenant".into(), "b336-old".into(), None),
                (
                    0,
                    "b336-own".into(),
                    "b336-new".into(),
                    Some("tester".into())
                ),
            ],
            "本租户旧码行必须改到新码并留改动人；他租户同码与其它编码必须原样"
        );
    }

    /// b336 形状锁：`edit_channel` 的渠道行更新与改码级联必须在**同一个事务闭包**里，
    /// 且级联判据用的是改名前快照 `old_code`（不是 dto 里已覆盖的新值）。
    /// 分开写会重新引入"渠道已改、模板仍指旧码"的中间断面。
    #[test]
    fn edit_channel_cascades_code_inside_one_transaction() {
        let src = include_str!("sys_msg_service.rs");
        let at = src
            .find("pub async fn edit_channel(")
            .expect("edit_channel");
        let rest = &src[at..];
        let end = rest.find("\n    /// 渠道编码改名级联").expect("函数尾");
        let body = &rest[..end];
        assert!(
            body.contains(".transaction::<_, SysMsgChannelModel, ServiceError>("),
            "渠道更新与级联必须包在同一事务里"
        );
        let txn_at = body.find(".transaction::<").unwrap();
        let upd_at = body
            .find("update_channel_if_snapshot_unchanged(")
            .expect("事务内渠道 CAS 更新");
        let cas_at = body
            .find("cascade_template_channel_code(")
            .expect("级联调用");
        assert!(
            txn_at < upd_at && upd_at < cas_at,
            "级联必须在同一事务闭包内、且排在渠道行更新之后（txn<update<cascade）"
        );
        assert!(
            body.contains("let old_code = existing.channel_code.clone();"),
            "级联判据必须取改名前快照"
        );
        assert!(
            body.contains("if old_code != new_code"),
            "编码未变时不得触发级联写"
        );
    }

    /// b345：不可恢复行落终态必须走仓储 CAS，不能再回退成"拿旧快照全行 update"。
    #[test]
    fn terminate_unrecoverable_uses_the_repository_cas() {
        let src = production_src();
        let start = src
            .find("async fn terminate_unrecoverable_row(")
            .expect("helper 必须存在");
        let end = src[start..]
            .find("\n    /// 对**已加载的行**")
            .expect("helper 尾注释锚点");
        let body = &src[start..start + end];
        assert!(
            body.contains(".terminate_unrecoverable("),
            "终态写入必须走仓储 CAS 方法"
        );
        assert!(
            !body.contains(".update("),
            "旧快照全行 update 会覆盖并发投递写回的真实结局（status/retry_count 同时丢）"
        );
        assert!(
            body.contains("retry_count.unwrap_or(0)"),
            "CAS 的 expected 必须取加载时快照，不能在写前二次读库"
        );
        // 两个调用方都只数 CAS 赢家（被并发推进的行由另一路负责）
        let count = src.matches("if self.terminate_unrecoverable_row(").count();
        assert_eq!(count, 2, "孤儿行与坏快照行两条链都必须按 CAS 结果计数");
    }

    /// b465 形状锁：`sys_msg_channel` 的**每一个写方法**都必须留审计痕迹，且同事务。
    ///
    /// 立的案（真机取证）：这张表决定「系统通知从哪条通道发出去、发给谁」——
    /// `channel_type`（email / sms / site）+ `config_json`（SMTP 主机、短信网关 URL、
    /// 鉴权头、webhook）。
    ///
    /// 改它一行 = 把**系统内部通知的内容送到外部**：
    /// - `config_json` 的 SMTP 主机/凭据改成攻击者的 ⇒ 所有系统邮件（含验证码/告警）
    ///   **经过攻击者**；
    /// - 短信网关 URL 改成攻击者的 ⇒ 所有短信（含验证码）外流；
    /// - `status` 置非 `'0'` 或删除 ⇒ 告警**静默不发**（可用来压制通知）。
    ///
    /// 而这张表此前**零 audit_**。
    ///
    /// `config_json` 是 `EncryptedString`（落库前加密）⇒ 审计快照拿到的是**密文**：
    /// 明文不会进审计表（好），代价是说不出"改成了什么"。**刻意不解密** ——
    /// 解密再进快照等于把凭证复制到权限面更宽的表（b461 立过的反面）。
    /// 审计仍答得出"谁 / 何时 / 哪个字段变了"。
    #[test]
    fn every_msg_channel_write_audits_inside_its_transaction() {
        let raw = include_str!("sys_msg_service.rs");
        let prod = match raw.find("\n#[cfg(test)]\nmod tests {") {
            Some(i) => &raw[..i],
            None => raw,
        };

        const MULTI_BRANCH: &[(&str, &[&str])] = &[
            ("add_channel", &["audit_insert("]),
            ("edit_channel", &["audit_update("]),
            ("delete_channel", &["audit_delete("]),
        ];

        let mut checked = 0usize;
        let mut missing: Vec<String> = Vec::new();
        for (name, expected) in MULTI_BRANCH {
            let needle = format!(" async fn {name}(");
            let Some(at) = prod.find(&needle) else {
                missing.push(format!("{name}: 找不到该写方法（名字改了要同步本判据）"));
                continue;
            };
            let rest = &prod[at + needle.len()..];
            let end = ["\n    pub async fn ", "\n    async fn ", "\n    fn "]
                .iter()
                .filter_map(|m| rest.find(m))
                .min()
                .unwrap_or(rest.len());
            let body = &rest[..end];
            checked += 1;

            for call in *expected {
                if !body.contains(call) {
                    missing.push(format!(
                        "{name}: 缺少 {call}（通知通道变更无人归因——可把系统邮件/短信引到外部）"
                    ));
                }
            }
            let tx_at = body
                .find("transaction::<")
                .or_else(|| body.find(".begin()"));
            let Some(tx_at) = tx_at else {
                missing.push(format!("{name}: 有审计但**不在事务内**"));
                continue;
            };
            let audit_at = ["audit_insert(", "audit_update(", "audit_delete("]
                .iter()
                .filter_map(|m| body.find(m))
                .min()
                .unwrap_or(usize::MAX);
            if audit_at < tx_at {
                missing.push(format!(
                    "{name}: audit_* 出现在事务之前（会在**事务外**执行）"
                ));
            }
        }

        assert!(
            checked >= 3,
            "采集面塌陷：只扫到 {checked} 个写方法（本项目实有 3 个）——不是「全部合规」"
        );
        assert!(
            missing.is_empty(),
            "消息渠道写方法必须同事务留痕：\n{}",
            missing.join("\n")
        );
    }

    /// b466 形状锁：`sys_msg_template` 的**每一个写方法**都必须留审计痕迹，且同事务。
    ///
    /// 立的案（真机取证）：这张表决定「系统发给用户的邮件/短信**长什么样**」——
    /// `template_subject` + `template_content`（含占位符）+ `channel_code`。
    ///
    /// 改它一行 = 改掉系统对用户说的话：
    /// - `template_content` 换成钓鱼正文 ⇒ 系统用自己的域名/号码发出**伪造通知**
    ///   （用户无法分辨真假）；
    /// - 加一个指向攻击者的链接 ⇒ 同上，且以官方身份引导点击；
    /// - `channel_code` 换渠道 ⇒ 换投递方式（站内信→短信会**产生真实费用**/暴露手机号）；
    /// - `status` 置非 `'0'` 或删除 ⇒ 相关通知**静默不发**。
    ///
    /// 而这张表此前**零 audit_**。
    #[test]
    fn every_msg_template_write_audits_inside_its_transaction() {
        let raw = include_str!("sys_msg_service.rs");
        let prod = match raw.find("\n#[cfg(test)]\nmod tests {") {
            Some(i) => &raw[..i],
            None => raw,
        };

        const MULTI_BRANCH: &[(&str, &[&str])] = &[
            ("add_template", &["audit_insert("]),
            ("edit_template", &["audit_update("]),
            ("delete_template", &["audit_delete("]),
        ];

        let mut checked = 0usize;
        let mut missing: Vec<String> = Vec::new();
        for (name, expected) in MULTI_BRANCH {
            let needle = format!(" async fn {name}(");
            let Some(at) = prod.find(&needle) else {
                missing.push(format!("{name}: 找不到该写方法（名字改了要同步本判据）"));
                continue;
            };
            let rest = &prod[at + needle.len()..];
            let end = ["\n    pub async fn ", "\n    async fn ", "\n    fn "]
                .iter()
                .filter_map(|m| rest.find(m))
                .min()
                .unwrap_or(rest.len());
            let body = &rest[..end];
            checked += 1;

            for call in *expected {
                if !body.contains(call) {
                    missing.push(format!(
                        "{name}: 缺少 {call}（通知正文变更无人归因——可制造钓鱼通知）"
                    ));
                }
            }
            let tx_at = body
                .find("transaction::<")
                .or_else(|| body.find(".begin()"));
            let Some(tx_at) = tx_at else {
                missing.push(format!("{name}: 有审计但**不在事务内**"));
                continue;
            };
            let audit_at = ["audit_insert(", "audit_update(", "audit_delete("]
                .iter()
                .filter_map(|m| body.find(m))
                .min()
                .unwrap_or(usize::MAX);
            if audit_at < tx_at {
                missing.push(format!(
                    "{name}: audit_* 出现在事务之前（会在**事务外**执行）"
                ));
            }
        }

        assert!(
            checked >= 3,
            "采集面塌陷：只扫到 {checked} 个写方法（本项目实有 3 个）——不是「全部合规」"
        );
        assert!(
            missing.is_empty(),
            "消息模板写方法必须同事务留痕：\n{}",
            missing.join("\n")
        );
    }

    /// b563 形状锁：渠道/模板的引用一致性写入口必须共用同一把全局写闸，
    /// 且抢闸早于任何存在性/占用检查；删除方与模板写入方缺一都会重新打开
    /// 「删除查无引用 → 模板绑定 → 删除提交」的悬空引用窗口。
    #[test]
    fn msg_channel_reference_writes_share_the_guard() {
        let prod = production_src();
        let guard = "write_guard::acquire_msg_channel_refs(&self.store)";
        let cases: &[(&str, &str)] = &[
            ("add_channel", "validate_channel_type("),
            ("edit_channel", "validate_channel_type("),
            ("delete_channel", ".find_by_ids("),
            ("add_template", "validate_channel_exists("),
            ("edit_template", "get_template_by_id("),
            ("delete_template", ".find_by_ids("),
        ];
        let mut checked = 0usize;
        for (name, first_check) in cases {
            let needle = format!(" async fn {name}(");
            let at = prod
                .find(&needle)
                .unwrap_or_else(|| panic!("{name} 必须存在（改名要同步本判据）"));
            let rest = &prod[at + needle.len()..];
            let end = ["\n    pub async fn ", "\n    async fn ", "\n    fn "]
                .iter()
                .filter_map(|m| rest.find(m))
                .min()
                .unwrap_or(rest.len());
            let body = &rest[..end];
            let guard_at = body
                .find(guard)
                .unwrap_or_else(|| panic!("{name} 未接消息引用写闸"));
            let check_at = body
                .find(first_check)
                .unwrap_or_else(|| panic!("{name} 缺少预期校验锚点 {first_check}"));
            assert!(
                guard_at < check_at,
                "{name} 必须先抢闸再读库校验（guard_at={guard_at}, check_at={check_at}）"
            );
            checked += 1;
        }
        assert_eq!(checked, 6, "六个渠道/模板写入口必须全部覆盖");
        for (name, err_key) in [
            ("delete_channel", "error.msg.channel_not_found"),
            ("delete_template", "error.msg.template_not_found"),
        ] {
            let needle = format!(" async fn {name}(");
            let at = prod.find(&needle).expect("删除方法必须存在");
            let rest = &prod[at + needle.len()..];
            let end = ["\n    pub async fn ", "\n    async fn ", "\n    fn "]
                .iter()
                .filter_map(|m| rest.find(m))
                .min()
                .unwrap_or(rest.len());
            let body = &rest[..end];
            assert!(
                body.contains("deleted.rows_affected != expected") && body.contains(err_key),
                "{name} 必须校验实际删除行数并在不足时返回 404 回滚审计"
            );
        }
        let wg = include_str!("../common/write_guard.rs");
        assert!(wg.contains("pub fn msg_channel_ref_key() -> String"));
        assert!(wg.contains("pub async fn acquire_msg_channel_refs("));
        assert!(
            wg.contains("msg:channel:ref")
                && !wg.contains("msg:channel:ref:")
                && wg.find("msg:channel:ref").unwrap() != wg.find("msg:retry:").unwrap(),
            "渠道引用闸键必须独立于消息重试键空间"
        );
    }

    /// b577：渠道/模板编辑必须用显式列 + update_time 快照 CAS + 存活过滤，
    /// 并发删除后不得继续写入，陈旧快照不得覆盖胜者字段，冲突文案中英文齐备。
    #[tokio::test]
    async fn b577_msg_edits_use_snapshot_cas() {
        use sea_orm::ActiveModelTrait;

        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移库创建失败");
        let channel = SysMsgChannelActiveModel {
            tenant_id: Set(0),
            channel_name: Set("b577-before".into()),
            channel_code: Set("b577-channel".into()),
            channel_type: Set("site".into()),
            status: Set(Some("0".into())),
            create_by: Set(Some("seed".into())),
            update_by: Set(Some("seed".into())),
            del_flag: Set(Some("0".into())),
            ..Default::default()
        }
        .insert(&db)
        .await
        .expect("插入渠道");
        let snapshot = channel.update_time;
        let winner = SysMsgChannelActiveModel {
            channel_name: Set("b577-winner".into()),
            update_time: Set(Some(crate::common::datetime::now_naive())),
            ..Default::default()
        };
        assert_eq!(
            SysMsgService::update_channel_if_snapshot_unchanged(
                &db,
                channel.channel_id,
                snapshot,
                winner
            )
            .await
            .expect("渠道 CAS 首次写入"),
            1,
            "匹配快照的渠道编辑必须恰好命中一行"
        );
        let stale = SysMsgChannelActiveModel {
            channel_name: Set("b577-stale".into()),
            update_time: Set(Some(crate::common::datetime::now_naive())),
            ..Default::default()
        };
        assert_eq!(
            SysMsgService::update_channel_if_snapshot_unchanged(
                &db,
                channel.channel_id,
                snapshot,
                stale
            )
            .await
            .expect("渠道陈旧快照 CAS"),
            0,
            "陈旧 update_time 快照必须落败"
        );
        let stored = crate::entity::sys_msg_channel::Entity::find_by_id(channel.channel_id)
            .filter(ChannelColumn::DelFlag.eq("0"))
            .one(&db)
            .await
            .expect("回查渠道")
            .expect("渠道存活");
        assert_eq!(stored.channel_name, "b577-winner", "落败写不得覆盖胜者字段");

        let template = SysMsgTemplateActiveModel {
            tenant_id: Set(0),
            template_name: Set("b577-before".into()),
            template_code: Set("b577-template".into()),
            channel_code: Set("b577-channel".into()),
            template_subject: Set("s".into()),
            template_content: Set("c".into()),
            status: Set(Some("0".into())),
            create_by: Set(Some("seed".into())),
            update_by: Set(Some("seed".into())),
            del_flag: Set(Some("0".into())),
            ..Default::default()
        }
        .insert(&db)
        .await
        .expect("插入模板");
        let t_snapshot = template.update_time;
        let t_winner = SysMsgTemplateActiveModel {
            template_name: Set("b577-winner".into()),
            update_time: Set(Some(crate::common::datetime::now_naive())),
            ..Default::default()
        };
        assert_eq!(
            SysMsgService::update_template_if_snapshot_unchanged(
                &db,
                template.template_id,
                t_snapshot,
                t_winner
            )
            .await
            .expect("模板 CAS 首次写入"),
            1,
            "匹配快照的模板编辑必须恰好命中一行"
        );
        let t_stale = SysMsgTemplateActiveModel {
            template_name: Set("b577-stale".into()),
            update_time: Set(Some(crate::common::datetime::now_naive())),
            ..Default::default()
        };
        assert_eq!(
            SysMsgService::update_template_if_snapshot_unchanged(
                &db,
                template.template_id,
                t_snapshot,
                t_stale
            )
            .await
            .expect("模板陈旧快照 CAS"),
            0,
            "陈旧 update_time 快照必须落败"
        );
        let stored_t = crate::entity::sys_msg_template::Entity::find_by_id(template.template_id)
            .filter(TemplateColumn::DelFlag.eq("0"))
            .one(&db)
            .await
            .expect("回查模板")
            .expect("模板存活");
        assert_eq!(
            stored_t.template_name, "b577-winner",
            "落败写不得覆盖胜者字段"
        );
    }

    #[test]
    fn b577_msg_edit_writes_are_snapshot_cas_and_conflict_guarded() {
        let prod = production_src();
        let body_of = |name: &str| -> String {
            let needle = format!(" async fn {name}");
            let at = prod
                .find(&needle)
                .unwrap_or_else(|| panic!("找不到 {name}"));
            let rest = &prod[at + needle.len()..];
            let end = ["\n    pub async fn ", "\n    async fn ", "\n    /// "]
                .iter()
                .filter_map(|m| rest.find(m))
                .min()
                .unwrap_or(rest.len());
            rest[..end].to_string()
        };
        for (name, helper, conflict_key, not_found_key) in [
            (
                "edit_channel",
                "update_channel_if_snapshot_unchanged(",
                "error.msg.channel_conflict",
                "error.msg.channel_not_found",
            ),
            (
                "edit_template",
                "update_template_if_snapshot_unchanged(",
                "error.msg.template_conflict",
                "error.msg.template_not_found",
            ),
        ] {
            let body = body_of(name);
            assert!(body.contains(helper), "{name} 必须走 update_time 快照 CAS");
            assert!(
                body.contains(conflict_key) && body.contains(not_found_key),
                "{name} 落败必须区分并发冲突与已删除"
            );
            assert!(
                !body.contains("update_conn(txn, am)"),
                "{name} 不得回退为按主键无条件更新"
            );
        }
        for helper in [
            "update_channel_if_snapshot_unchanged",
            "update_template_if_snapshot_unchanged",
        ] {
            let body = body_of(helper);
            assert!(
                body.contains("DelFlag.eq(\"0\")"),
                "{helper} 必须过滤已删行"
            );
            assert!(body.contains("UpdateTime.eq(t)"), "{helper} 必须按快照 CAS");
            assert!(
                body.contains("UpdateTime.is_null()"),
                "{helper} 必须处理 NULL 时间快照"
            );
        }
        let zh = include_str!("../../locales/zh-CN.yml");
        let en = include_str!("../../locales/en-US.yml");
        assert!(zh.contains("channel_conflict: 消息渠道已被其他操作修改或删除"));
        assert!(zh.contains("template_conflict: 消息模板已被其他操作修改或删除"));
        assert!(en.contains("channel_conflict: The message channel was modified or deleted"));
        assert!(en.contains("template_conflict: The message template was modified or deleted"));
    }

    /// b656 真迁移库回归：消息重试（后台定时 + 人工点名）都以目标租户 Active 为前提。
    /// - 停用租户的待重试行不进入候选（不会占满 batch_limit 饿死活租户）；
    /// - 平台代管人工重试停用租户记录返回 403，且不改写发送记录/不触发投递；
    /// - Active 租户与平台租户 0 仍正常进入候选。
    #[tokio::test]
    async fn b656_msg_retry_gate_excludes_non_active_and_blocks_manual_retry() {
        use sea_orm::ConnectionTrait;
        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let content = std::fs::read_to_string("config/config.toml.example")
            .expect("入库模板 config/config.toml.example 必须存在");
        let settings: Settings = toml::from_str(&content).expect("示例配置应可反序列化");
        let store: Arc<dyn SharedStore> =
            Arc::new(crate::shared_store::LocalStore::new(db.clone()));
        let svc = SysMsgService::new(db.clone(), Arc::new(settings), store);
        let now = crate::common::datetime::now_naive();
        let future = (now + chrono::Duration::days(30))
            .format("%Y-%m-%d %H:%M:%S")
            .to_string();
        for (tid, status, expire) in [
            (9521, "'0'", format!("'{future}'")),
            (9522, "'1'", "NULL".to_string()),
        ] {
            db.execute_unprepared(&format!(
                "INSERT INTO sys_tenant (tenant_id, tenant_code, tenant_name, status, expire_time, \
                 create_by, create_time, update_by, update_time, remark, del_flag) \
                 VALUES ({tid}, 'b656_m{tid}', 'b656 消息租户{tid}', {status}, {expire}, 'seed', \
                 '2026-12-05 00:00:00', 'seed', '2026-12-05 00:00:00', '', '0')"
            ))
            .await
            .expect("插入测试租户");
        }
        let insert_log = |log_id: i64, tenant_id: i64, status: &str| {
            let sql = format!(
                "INSERT INTO sys_msg_send_log (tenant_id, log_id, template_code, channel_code, \
                 to_addr, subject, content, sms_params, status, retry_count, max_retry_count, \
                 last_error, send_time, remark, create_time) \
                 VALUES ({tenant_id}, {log_id}, 'b656_tpl', 'email', 'nobody@example.com', \
                 NULL, NULL, NULL, '{status}', 0, 3, 'previous failure', NULL, NULL, \
                 '2026-12-05 00:00:00')"
            );
            let db = db.clone();
            async move {
                use sea_orm::ConnectionTrait;
                db.execute_unprepared(&sql).await.expect("插入发送记录");
            }
        };
        // 先只放停用租户的待重试行：定时重试不得认领/改写它。
        insert_log(95222, 9522, "2").await;
        let retried = svc
            .retry_pending(10, 0)
            .await
            .expect("定时重试扫描不应因停用租户报错");
        assert_eq!(retried, 0, "停用租户的待重试消息不得被定时重试认领");
        let disabled_row = sys_msg_send_log_entity(&db, 95222).await;
        assert_eq!(disabled_row.status.as_deref(), Some("2"));
        assert_eq!(
            disabled_row.retry_count,
            Some(0),
            "被门禁跳过的行不得消耗重试次数"
        );

        let manual_err = svc
            .retry_logs(vec![95222], 0)
            .await
            .expect_err("平台代管人工重试停用租户消息必须拒绝");
        assert_eq!(
            manual_err.code, 403,
            "人工重试非 Active 租户必须 403，实际: {}",
            manual_err.message
        );
        let still = sys_msg_send_log_entity(&db, 95222).await;
        assert_eq!(still.status.as_deref(), Some("2"), "拒绝分支不得改写原记录");
        assert_eq!(still.retry_count, Some(0));

        insert_log(95221, 9521, "2").await;
        insert_log(95223, 0, "2").await;
        let active_ids = svc
            .tenant_service
            .active_tenant_ids()
            .await
            .expect("读取 Active 租户清单");
        let repo = SysMsgSendLogRepository::new(db.clone());
        let pending = repo
            .find_pending_retry(10, None, &active_ids)
            .await
            .expect("候选查询");
        let ids: Vec<i64> = pending.iter().map(|l| l.log_id).collect();
        assert!(ids.contains(&95221), "Active 租户待重试行必须在候选内");
        assert!(ids.contains(&95223), "平台租户 0 待重试行必须在候选内");
        assert!(
            !ids.contains(&95222),
            "停用租户待重试行不得进入 SQL 候选集（防批次饥饿）"
        );
    }

    /// b666：消息发送记录导出与列表共用同一过滤/租户/排序口径；
    /// `status='1'`（失败终态/死信）筛选能精确导出，不夹带成功或待重试行。
    #[tokio::test]
    async fn b666_export_send_logs_matches_list_filters_and_tenant_scope() {
        use sea_orm::ConnectionTrait;
        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let content = std::fs::read_to_string("config/config.toml.example")
            .expect("入库模板 config/config.toml.example 必须存在");
        let settings: Settings = toml::from_str(&content).expect("示例配置应可反序列化");
        let store: Arc<dyn SharedStore> =
            Arc::new(crate::shared_store::LocalStore::new(db.clone()));
        let svc = SysMsgService::new(db.clone(), Arc::new(settings), store);
        for (id, tid, status, addr) in [
            (96661, 1, "1", "dead1@example.test"),
            (96662, 1, "0", "ok1@example.test"),
            (96663, 1, "2", "pending1@example.test"),
            (96664, 2, "1", "dead2@example.test"),
        ] {
            let sql = format!(
                "INSERT INTO sys_msg_send_log (tenant_id, log_id, template_code, channel_code, \
                 to_addr, subject, content, sms_params, status, retry_count, max_retry_count, \
                 last_error, send_time, remark, create_time) \
                 VALUES ({tid}, {id}, 'b666_tpl', 'email', '{addr}', 'subj', 'body', NULL, \
                 '{status}', 3, 3, 'smtp failed', NULL, NULL, '2026-12-05 00:00:00')"
            );
            db.execute_unprepared(&sql).await.expect("插入发送记录");
        }
        let query = |status: Option<&str>| SendLogQueryDto {
            page_num: 1,
            page_size: 10,
            order_by_column: Some("logId".to_string()),
            is_asc: Some("asc".to_string()),
            to_addr: None,
            template_code: Some("b666_tpl".to_string()),
            channel_code: None,
            status: status.map(str::to_string),
            begin_time: None,
            end_time: None,
        };

        // 租户 1 只看到本租户的失败终态（status='1'）死信
        let rows = svc
            .export_send_logs(query(Some("1")), 1)
            .await
            .expect("导出发送记录");
        let ids: Vec<i64> = rows.iter().map(|r| r.log_id).collect();
        assert_eq!(ids, vec![96661], "只导出本租户失败终态行，实际: {ids:?}");

        // 导出与列表在同筛选下完全同集（仅分页上限不同）
        let (page_rows, total) = svc
            .get_send_log_page(query(None), 1)
            .await
            .expect("查询列表");
        let exported = svc
            .export_send_logs(query(None), 1)
            .await
            .expect("导出全量查询");
        assert_eq!(total, 3, "租户 1 共 3 条记录");
        assert_eq!(
            exported.iter().map(|r| r.log_id).collect::<Vec<_>>(),
            page_rows.iter().map(|r| r.log_id).collect::<Vec<_>>(),
            "列表与导出必须同过滤/同排序"
        );

        // 平台视角（tenant_id=0 操作者）可导出全部租户，含租户 2 死信
        let all_dead: Vec<i64> = svc
            .export_send_logs(query(Some("1")), 0)
            .await
            .expect("平台导出")
            .into_iter()
            .map(|r| r.log_id)
            .collect();
        assert_eq!(all_dead, vec![96661, 96664]);
    }

    async fn sys_msg_send_log_entity(
        db: &sea_orm::DatabaseConnection,
        log_id: i64,
    ) -> crate::entity::sys_msg_send_log::Model {
        use crate::entity::sys_msg_send_log::{Column, Entity};
        use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
        Entity::find()
            .filter(Column::LogId.eq(log_id))
            .one(db)
            .await
            .expect("查询发送记录")
            .expect("发送记录存在")
    }

    // ==================== b658 收件地址 PII 日志脱敏 ====================

    #[test]
    fn b658_log_mask_recipient_masks_contact_and_short_values() {
        assert_eq!(
            log_mask_recipient("email", "alice@example.com"),
            "a***@example.com"
        );
        assert_eq!(log_mask_recipient("sms", "13812345678"), "138****5678");
        let intl = log_mask_recipient("sms", "+8613812345678");
        assert!(
            !intl.contains("13812345678"),
            "国际号码不得完整出现: {intl}"
        );
        assert_eq!(
            log_mask_recipient("site", "alice@example.com"),
            "a***@example.com",
            "site 渠道误填邮箱也必须按邮箱口径脱敏"
        );
        // 纯数字短串会被识别为电话号码形状：<=7 位 fail-closed 整值掩码
        assert_eq!(log_mask_recipient("site", "12345"), "***");
        assert_eq!(log_mask_recipient("site", "abcde"), "a***e");
        assert_eq!(log_mask_recipient("sms", ""), "***");
        assert_eq!(log_mask_recipient("site", "   "), "***");
        assert_eq!(log_mask_recipient("sms", "1"), "***");
        let opaque = log_mask_recipient("wecom_robot", "opaque-target");
        assert!(opaque.starts_with('o') && opaque.ends_with('t'));
        assert!(!opaque.contains("opaque-target"));
        // 任一口径输出都不得包含完整原始地址
        for (ch, raw) in [
            ("email", "bob.smith@example.org"),
            ("sms", "13900001111"),
            ("site", "user-12345678"),
        ] {
            assert!(!log_mask_recipient(ch, raw).contains(raw));
        }
    }

    /// b658 形状锁：生产代码里的 tracing 日志不得把 `to_addr` / `%to_addr` / `dto.to_addr`
    /// 直接作为收件人插值（必须走 `log_mask_recipient` 的 masked_to）。
    /// 扫描粒度 = 每条 `tracing::...!(` 到第一个 `);` 的宏体（跨行日志也能命中）。
    #[test]
    fn b658_tracing_logs_never_interpolate_raw_recipient() {
        let src = include_str!("sys_msg_service.rs");
        let prod = src.split("\n#[cfg(test)]\nmod tests").next().unwrap_or(src);
        let mut checked = 0usize;
        for chunk in prod.split("tracing::").skip(1) {
            let body = chunk.split(");").next().unwrap_or(chunk);
            let mentions_recipient = body.contains("to={}")
                || body.contains("to={ ")
                || body.contains("to_addr = %")
                || body.contains("to={:?}");
            if !mentions_recipient {
                continue;
            }
            checked += 1;
            for raw in ["dto.to_addr", "%to_addr", ", to_addr,", "to_addr\n"] {
                assert!(
                    !body.contains(raw),
                    "tracing 日志仍直接输出原始收件地址（{raw}），必须改用 masked_to: {}",
                    body.trim()
                );
            }
        }
        assert!(
            checked >= 5,
            "形状锁采集面塌陷：应扫到 >=5 条带收件人字段的 tracing 日志，实际 {checked}"
        );
        assert!(
            prod.contains("fn log_mask_recipient"),
            "脱敏 helper 必须存在于生产代码"
        );
        assert!(
            prod.matches("masked_to").count() >= 10,
            "调度/发送/前置校验日志必须统一引用 masked_to"
        );
    }
}
