//! WebHook 事件订阅 Service 层（G5）
//!
//! 职责：
//! - 回调查配置 CRUD（增删改查、启停、SSRF 目标校验）
//! - 手动测试推送（同步投递并返回结果）
//! - 事件分发（`dispatch_event` 火后即忘：查询启用匹配回调并异步投递）
//! - 出站投递（HTTP POST + 可选 HMAC-SHA256 签名 + 投递留痕到 sys_web_hook_log）
//! - 推送记录管理（查询 / 删除 / 清空 / 按保留期清理 / 失败重试）
//!
//! 分层约束：不依赖任何 Web 框架类型（axum / tower）；错误统一使用 [`ServiceError`]。

use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::future::FutureExt;
use garde::Validate;
use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter, Set, TransactionTrait};
use serde::{Deserialize, Serialize};
use ts_rs::TS;
use utoipa::{IntoParams, ToSchema};

use crate::common::datetime;
use crate::common::error::ServiceError;
use crate::common::i18n::validate;
use crate::common::page::{PageDomain, default_page_num, default_page_size};
use crate::common::sort::{self, SortOrder};
use crate::common::ssrf;
use crate::entity::sys_web_hook::{
    ActiveModel as SysWebHookActiveModel, Column as WebHookColumn, Model as SysWebHookModel,
};
use crate::entity::sys_web_hook_log::{
    ActiveModel as SysWebHookLogActiveModel, Column as WebHookLogColumn,
    Model as SysWebHookLogModel,
};
use crate::repository::sys_web_hook::SysWebHookRepository;
use crate::repository::sys_web_hook_log::{LogCompletion, SysWebHookLogRepository};
use crate::repository::sys_webhook_event::SysWebhookEventRepository;

// ==================== 出站投递并发闸（AGENTS.md 工程硬基线 #2）====================

/// WebHook 出站投递的**进程级**并发上限。
///
/// `dispatch_event` / `emit` 原实现对每个命中回调 `tokio::spawn` **无界**并发：一份
/// "订阅全部事件"（`subscribed_events = NULL`）的回调配置 × 登录风暴，即可把并发出站
/// 连接放大到不可控规模（fd 耗尽 / 接收方被打爆 / 本进程 DNS 与内存风暴）。
/// 现按本仓既有 `report_dataset_service::DATASET_GATE` 范式加全局信号量限流。
const WEBHOOK_DELIVERY_PERMITS: usize = 16;

/// 取全局投递闸。
///
/// 饱和时的取舍是**等待而非丢弃**：WebHook 事件是不可重放的出站事实，排队才是正确
/// 背压语义（与数据集试跑的 fail-closed 429 相反，那里丢的是可重来的用户请求）。
/// 单条投递自带 `timeout_secs`（clamp [`MAX_TIMEOUT_SECS`]）⇒ 许可必然归还，不会泄漏停摆。
fn webhook_delivery_gate() -> Arc<tokio::sync::Semaphore> {
    static GATE: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();
    GATE.get_or_init(|| Arc::new(tokio::sync::Semaphore::const_new(WEBHOOK_DELIVERY_PERMITS)))
        .clone()
}

/// b658：全局出站许可的**唯一获取点**（首次投递与自动重试共用）。
/// 与 `webhook_delivery_gate()` 一起收敛"全仓只有一处取许可"，防止新增链路绕闸。
async fn acquire_webhook_delivery_permit() -> Result<tokio::sync::OwnedSemaphorePermit, ServiceError>
{
    let gate = webhook_delivery_gate();
    gate.acquire_owned()
        .await
        .map_err(|_| ServiceError::internal(&crate::tr!("error.common.internal")))
}

// ==================== 事件常量 ====================

/// 登录成功事件（存量 event_types 订阅口径，保留兼容）
pub const EVENT_LOGIN_SUCCESS: &str = "login_success";
/// 登录失败事件（含账号锁定等态）；payload 含用户名与原因（存量 event_types 订阅口径）
pub const EVENT_LOGIN_FAILURE: &str = "login_failure";
/// v5-D12：SCIM provision 创建用户事件（payload 含 id/userName/externalId）
pub const EVENT_SCIM_USER_PROVISIONED: &str = "scim_user_provisioned";
/// v5-D12：SCIM deprovision 停用用户事件（payload 含 id/userName）
pub const EVENT_SCIM_USER_DEACTIVATED: &str = "scim_user_deactivated";
/// v5-D12 Group：SCIM 建组事件（payload 含 id/displayName/externalId/memberCount）
pub const EVENT_SCIM_GROUP_PROVISIONED: &str = "scim_group_provisioned";
/// v5-D12 Group：SCIM 删组事件（payload 含 id/displayName/externalId）
pub const EVENT_SCIM_GROUP_DELETED: &str = "scim_group_deleted";

/// 事件分发中间件注入的扩展 key（当前仅用于路由分发）
pub const EVENT_HEADERS: [&str; 1] = ["X-Webhook-Event"];

/// 存量事件名 → 事件目录 event_key 映射表（方案 C 单一匹配口径的兼容桥梁）。
///
/// 与 `migration/src/migrations/m20261003_000004_webhook_unify.rs` 的
/// `LEGACY_EVENT_KEY_MAP` **必须保持一致**（集成测试 `webhook_unify.rs` 双向断言
/// 两份表相等，防漂移；数据收敛迁移以同一映射改写存量订阅）。
///
/// 盘点来源（dispatch_event 全部调用点）：
/// - auth_handler 登录成功/失败（方案 C 已删除双发）→ `login_success` / `login_failure`；
/// - webauthn_handler 登录成功/失败 → 同上两个常量；
/// - scim_handler 四个 SCIM 事件 → **不在事件目录**，不映射：派发时按原事件名
///   原样匹配 `subscribed_events`（大小写不敏感），语义与旧 `event_types` 口径等价，
///   不破坏存量用户订阅（数据收敛迁移同样原样保留这些元素）。
/// - 另宽容收录存量用户可能手写的变体：`login` / `login_fail` / `login_failed`。
pub const LEGACY_EVENT_KEY_MAP: &[(&str, &str)] = &[
    ("login", "login.success"),
    ("login_success", "login.success"),
    ("login_failure", "login.failed"),
    ("login_fail", "login.failed"),
    ("login_failed", "login.failed"),
];

/// 查映射表：存量事件名 → 目录 event_key；不在表中则**原样返回**（自定义事件名
/// 与 SCIM 等目录外事件按原名匹配，保持旧口径行为）。
pub fn map_legacy_event_key(event_type: &str) -> &str {
    let lower = event_type.trim().to_ascii_lowercase();
    LEGACY_EVENT_KEY_MAP
        .iter()
        .find(|(k, _)| *k == lower)
        .map_or(event_type, |(_, v)| v)
}

/// 将存量 `event_types`（逗号分隔；空串 = 订阅全部）转换为目录口径键列表。
///
/// 返回 `None` 表示「订阅全部」（空串/全空白/全空元素）；元素经
/// [`map_legacy_event_key`] 映射（命中映射表 → 目录键，否则原样保留）。
/// 供保存/更新 DTO 的兼容转换使用（仅传 `event_types` 的存量前端仍可用）。
pub fn convert_legacy_event_types(event_types: &str) -> Option<Vec<String>> {
    let raw = event_types.trim();
    if raw.is_empty() {
        return None;
    }
    let items: Vec<String> = raw
        .split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| map_legacy_event_key(s).to_string())
        .collect();
    if items.is_empty() { None } else { Some(items) }
}

/// 订阅键列表 → `subscribed_events` 列值（**单一实现**，b157 项 6）。
///
/// `Ok(None)` = 「订阅全部」，而它**只允许**由 `keys = None` 这一条来路产生（即
/// `event_types` 空白/全空元素——那才是存量语义里的"没配订阅"）。序列化失败一律上抛：
/// 旧写法 `to_string(&v).unwrap_or_default()` 后接 `.filter(|s| !s.is_empty())`，
/// 编码一坏就产出 `""` → 被过滤成 `None` → 写回库里的含义是"这个回调订阅了目录里的
/// **每一个**事件"。那是把一次故障放宽成对外投递范围扩大（本来只想收 `login_success`
/// 的收件人，下次任意事件都会打过去），与 AGENTS 铁律「范围读失败不得回退成不限制」
/// 是同一条纪律在**写侧**的断面。
///
/// 泛型不是风格：`Vec<String>` 今天不会序列化失败，于是那一支在纯行为测试里**结构上
/// 打不中**；留出 `T: Serialize` 才能让判据注入"编码必然报错"的夹具，把"上抛而不是
/// 折成 None"这条方向钉成可证伪的断言（AGENTS ⑥：反脆弱用例必须真能转红）。
fn encode_subscribed_column<T: serde::Serialize>(
    keys: Option<T>,
) -> Result<Option<String>, ServiceError> {
    let Some(keys) = keys else { return Ok(None) };
    serde_json::to_string(&keys)
        .map(Some)
        .map_err(|_| ServiceError::internal(&crate::tr!("error.common.process_failed")))
}

/// 存量 `event_types` 口径 → 列值（新增/修改两条兼容路径共用）。
fn legacy_subscribed_column(event_types: &str) -> Result<Option<String>, ServiceError> {
    encode_subscribed_column(convert_legacy_event_types(event_types))
}

/// 出站请求落库最大体长（60 KiB，防止 payload 异常膨胀）。
///
/// b658：MySQL `TEXT` 上限 65,535 字节，旧值 1 MiB 在 MySQL 严格模式下会让日志行
/// 插入直接失败（= 整次业务事件投递失败），且截断标记还会再占用几十字节。降到
/// 60 KiB 留足标记余量；截断只影响**落库留痕**，真实出站仍发送完整 body；
/// 一旦截断（`payload_truncated=true`）该行禁止自动/手动重试（fail-closed）。
const MAX_PAYLOAD_BYTES: usize = 60 * 1024;
/// 响应体截断存储上限（8 KiB）
const MAX_STORED_RESPONSE_BYTES: usize = 8 * 1024;
/// 出站投递超时上限（秒）
const MAX_TIMEOUT_SECS: u64 = 30;
/// 订阅事件键数量上限（SubscribedEventsInput 归一后手动校验，防异常膨胀）
const MAX_SUBSCRIBED_EVENT_KEYS: usize = 100;
/// 投递来源：手动测试发送（sys_web_hook_log.source；NULL/其他 = 业务事件派发）
pub const LOG_SOURCE_TEST: &str = "test";
/// 投递来源：事件派发（emit_event / dispatch_event）
pub const LOG_SOURCE_DISPATCH: &str = "dispatch";
/// 投递来源：失败重试（手动重试生成的新日志行；自动重试就地更新原行）
pub const LOG_SOURCE_RETRY: &str = "retry";
/// b658：新写入失败行的默认自动重试上限（3 次：30s / 120s / 600s 退避）。
pub const DEFAULT_MAX_RETRY_COUNT: i32 = 3;
/// b658：自动重试认领租约（秒）。投递中途进程崩溃时，租约到期后由下一轮重投
/// （至少一次语义；外部回调不可回滚，租约期间不重复认领）。
const WEBHOOK_AUTO_RETRY_LEASE_SECS: i64 = 300;

/// b658：第 `next_retry_number` 次自动重试（1 起）前的退避秒数。
///
/// 采用 30s → 120s → 600s 的递增退避（超出默认 3 次后按 1800s 封顶，防止
/// 调大上限时线性膨胀）；`next_retry_number <= 1` 统一按 30s 处理。
pub fn retry_backoff_secs(next_retry_number: i32) -> i64 {
    match next_retry_number {
        i32::MIN..=1 => 30,
        2 => 120,
        3 => 600,
        _ => 1800,
    }
}

/// b658：失败后的自动重试调度决策（初始投递、自动重试、手动重试子行共用同一状态机）。
#[derive(Debug, Clone, PartialEq, Eq)]
struct RetrySchedule {
    next_retry_time: Option<chrono::NaiveDateTime>,
    dead_letter: bool,
}

/// 计算失败行的下一次自动重试时间与死信标记。
///
/// 规则（单一事实源）：
/// - 手动测试（source='test'）：不自动重试，也不标死信（只是测试结果，不进入业务重试链）；
/// - 载荷被截断：无法原样重发 ⇒ 立即死信（fail-closed，绝不发出损坏 JSON）；
/// - 重试序号已达上限（`retry_count >= max_retry_count`）：死信；
/// - 否则：安排下一次重试（退避取 `retry_backoff_secs(retry_count + 1)`）。
fn schedule_after_failure(
    now: chrono::NaiveDateTime,
    retry_count: i32,
    max_retry_count: i32,
    payload_truncated: bool,
    source_is_test: bool,
) -> RetrySchedule {
    if source_is_test {
        return RetrySchedule {
            next_retry_time: None,
            dead_letter: false,
        };
    }
    if payload_truncated || retry_count >= max_retry_count {
        return RetrySchedule {
            next_retry_time: None,
            dead_letter: true,
        };
    }
    let next_number = retry_count.saturating_add(1);
    RetrySchedule {
        next_retry_time: Some(now + chrono::Duration::seconds(retry_backoff_secs(next_number))),
        dead_letter: false,
    }
}

/// b658：自动重试批处理结果（调度日志与单测共用）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AutoRetryReport {
    /// 本轮真正发起投递的次数
    pub attempted: u64,
    /// 重投成功
    pub succeeded: u64,
    /// 重投失败但仍会继续退避（未死信）
    pub failed: u64,
    /// 本次失败后进入死信（或到期时发现不可再投递而停止）
    pub dead_lettered: u64,
    /// 被其他实例/请求占用、已不满足到期条件等原因跳过
    pub skipped: u64,
}

// ==================== DTO ====================

/// 回调查配置分页查询 DTO
#[derive(Debug, Clone, Deserialize, IntoParams, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WebHookQueryDto {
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
    pub hook_name: Option<String>,
    pub event_types: Option<String>,
    pub status: Option<String>,
}

impl From<&WebHookQueryDto> for PageDomain {
    fn from(dto: &WebHookQueryDto) -> Self {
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

/// 新增回调查配置 DTO
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WebHookAddDto {
    #[garde(length(chars, min = 1, max = 100))]
    pub hook_name: String,
    /// 订阅的事件类型（逗号分隔；空串匹配全部）。**deprecated（方案 C）**：仍接受，
    /// 内部经 `convert_legacy_event_types` 转换写入 `subscribed_events`（存量前端兼容）
    #[garde(length(chars, max = 2000))]
    pub event_types: Option<String>,
    /// 订阅的事件目录键。接受三种形态（`SubscribedEventsInput`）：
    /// JSON 数组（新前端）、JSON 数组字符串、逗号分隔串（存量前端）；
    /// 空 = 订阅全部。每个键必须在事件目录内，或属于该回调的存量订阅/影子值
    /// （`validate_subscribed_events` 的 extra_allowed，保护存量自定义事件名）
    #[garde(skip)]
    pub subscribed_events: Option<SubscribedEventsInput>,
    #[garde(length(chars, min = 1, max = 1000))]
    pub target_url: String,
    #[garde(length(chars, max = 255))]
    pub secret: Option<String>,
    /// json / form-urlencoded
    #[garde(length(chars, max = 16))]
    pub content_type: Option<String>,
    #[garde(skip)]
    pub timeout_secs: Option<i32>,
    /// 0=启用 1=停用
    #[garde(length(chars, max = 2))]
    pub status: Option<String>,
    #[garde(length(chars, max = 500))]
    pub remark: Option<String>,
}

/// 修改回调查配置 DTO
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WebHookEditDto {
    #[garde(skip)]
    pub id: i64,
    #[garde(length(chars, min = 1, max = 100))]
    pub hook_name: String,
    /// 语义同新增（deprecated；传入且与现值不同时重新转换覆盖 subscribed_events）
    #[garde(length(chars, max = 2000))]
    pub event_types: Option<String>,
    /// 订阅的事件目录键（语义同新增；未传保持现值）
    #[garde(skip)]
    pub subscribed_events: Option<SubscribedEventsInput>,
    #[garde(length(chars, min = 1, max = 1000))]
    pub target_url: String,
    #[garde(length(chars, max = 255))]
    pub secret: Option<String>,
    #[garde(length(chars, max = 16))]
    pub content_type: Option<String>,
    #[garde(skip)]
    pub timeout_secs: Option<i32>,
    #[garde(length(chars, max = 2))]
    pub status: Option<String>,
    #[garde(length(chars, max = 500))]
    pub remark: Option<String>,
}

/// 订阅事件入参（方案 C 写入收敛的多形态兼容）：
///
/// - `List(Vec<String>)`：新前端直接提交 JSON 数组；
/// - `Raw(String)`：存量前端提交的字符串——JSON 数组串（如 `["a","b"]`）或
///   逗号分隔串（如 `a,b`，兼容旧版直接透传行为）；空串 = 订阅全部。
///
/// 统一经 [`Self::to_keys`] 归一化为键列表后再校验/落库。
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(untagged)]
pub enum SubscribedEventsInput {
    /// 数组形态（新前端）
    List(Vec<String>),
    /// 字符串形态（JSON 数组串 / 逗号分隔串 / 空串）
    Raw(String),
}

impl SubscribedEventsInput {
    /// 归一化为事件键列表（空列表 = 订阅全部）
    pub fn to_keys(&self) -> Vec<String> {
        match self {
            Self::List(v) => v.clone(),
            Self::Raw(s) => {
                let t = s.trim();
                if t.is_empty() {
                    return Vec::new();
                }
                // 优先按 JSON 数组串解析（兼容旧前端 JSON.stringify 提交形态），
                // 解析失败再按逗号分隔串处理
                if let Ok(list) = serde_json::from_str::<Vec<String>>(t) {
                    return list;
                }
                t.split(',').map(|x| x.trim().to_string()).collect()
            }
        }
    }
}

/// 手动测试推送 DTO（复用新增字段；event_type 为空时用 `login_success` 便于演示）
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WebHookTestDto {
    /// 要模拟投递的事件类型；为空则默认 login_success
    #[garde(length(chars, max = 128))]
    pub event_type: Option<String>,
    /// 测试负载；为空则使用占位负载
    #[garde(skip)]
    pub payload: Option<serde_json::Value>,
}

/// 回调启停 DTO（b675）：替代匿名 `Json<Value>` 请求体，OpenAPI 可生成具名请求 schema。
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WebHookStatusDto {
    /// 0=启用 1=停用（具体取值校验由 `change_status` 统一执行，保持既有 400 文案）
    #[garde(length(chars, min = 1, max = 2))]
    pub status: String,
}

/// 推送记录分页查询 DTO
#[derive(Debug, Clone, Deserialize, IntoParams, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WebHookLogQueryDto {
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
    pub hook_id: Option<i64>,
    pub event_type: Option<String>,
    /// 0=成功 1=失败
    pub status: Option<String>,
    /// 是否仅看死信（true=仅死信 false=排除死信 缺省=不过滤）
    pub dead_letter: Option<bool>,
    /// 创建时间范围-起（兼容前端 addDateRange 嵌套格式 `params[beginTime]`）
    #[serde(alias = "params[beginTime]", default)]
    pub begin_time: Option<String>,
    /// 创建时间范围-止（兼容前端 addDateRange 嵌套格式 `params[endTime]`）
    #[serde(alias = "params[endTime]", default)]
    pub end_time: Option<String>,
}

/// b661：死信批量重放请求 DTO（按当前筛选条件选待处理死信，受硬上限约束）
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WebHookDeadLetterReplayDto {
    /// 可选：仅重放某个回调的死信
    pub hook_id: Option<i64>,
    /// 可选：事件类型（模糊匹配，与列表筛选同口径）
    pub event_type: Option<String>,
    /// 可选：创建时间起（兼容前端 `params[beginTime]`）
    #[serde(alias = "params[beginTime]", default)]
    pub begin_time: Option<String>,
    /// 可选：创建时间止（兼容前端 `params[endTime]`）
    #[serde(alias = "params[endTime]", default)]
    pub end_time: Option<String>,
    /// 本批最多重放条数（默认 50，硬上限 200；越界 400 不静默截断）
    pub limit: Option<u32>,
}

/// b661：死信批量重放结果（与筛选面同口径，计数恒有界可对账）
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = WebHookDeadLetterReplayResult)]
pub struct DeadLetterReplayResult {
    pub selected: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub skipped: usize,
}

/// 死信批量重放硬上限（与前端确认文案同源，避免一次点出无界出站风暴）
pub const DEAD_LETTER_REPLAY_DEFAULT_LIMIT: u32 = 50;
pub const DEAD_LETTER_REPLAY_MAX_LIMIT: u32 = 200;

impl From<&WebHookLogQueryDto> for PageDomain {
    fn from(dto: &WebHookLogQueryDto) -> Self {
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

/// 事件目录分页查询 DTO（GET /system/webhook/event/list）
#[derive(Debug, Clone, Deserialize, IntoParams, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WebhookEventQueryDto {
    #[serde(default = "default_page_num")]
    pub page_num: u64,
    #[serde(default = "default_page_size")]
    pub page_size: u64,
    /// 排序字段（白名单：event_key / name / enabled / id；未命中回退 id 升序）
    #[serde(default)]
    pub order_by_column: Option<String>,
    /// 排序方向 asc / ascending / desc / descending（缺省 desc）
    #[serde(default)]
    pub is_asc: Option<String>,
    /// 事件键模糊过滤
    pub event_key: Option<String>,
    /// 事件名称模糊过滤
    pub name: Option<String>,
    /// 状态精确过滤（'1'=启用 '0'=停用）
    pub enabled: Option<String>,
}

impl From<&WebhookEventQueryDto> for PageDomain {
    fn from(dto: &WebhookEventQueryDto) -> Self {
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

/// 事件目录出参 VO
#[derive(Debug, Clone, Serialize, ToSchema, TS)]
#[serde(rename_all = "camelCase")]
#[ts(
    export,
    rename = "WebhookEventVo",
    export_to = "WebhookEventVo.ts",
    rename_all = "camelCase"
)]
#[schema(as = WebhookEventVo)]
pub struct WebhookEventVo {
    pub id: i64,
    /// 事件键（如 `user.created`）
    pub event_key: String,
    /// 事件名称
    pub name: String,
    /// 事件说明
    pub description: Option<String>,
    /// 负载样例（JSON 文本；test-send 的真实投递数据源）
    pub payload_example: Option<String>,
    /// 状态（'1'=启用 '0'=停用）
    pub enabled: String,
    #[serde(
        serialize_with = "datetime::serialize_opt",
        deserialize_with = "datetime::deserialize_opt"
    )]
    #[ts(as = "Option<String>")]
    pub created_at: Option<chrono::NaiveDateTime>,
    #[serde(
        serialize_with = "datetime::serialize_opt",
        deserialize_with = "datetime::deserialize_opt"
    )]
    #[ts(as = "Option<String>")]
    pub updated_at: Option<chrono::NaiveDateTime>,
}

impl WebhookEventVo {
    fn from_model(m: crate::entity::sys_webhook_event::Model) -> Self {
        Self {
            id: m.id,
            event_key: m.event_key,
            name: m.name,
            description: m.description,
            payload_example: m.payload_example,
            enabled: m.enabled,
            created_at: m.created_at,
            updated_at: m.updated_at,
        }
    }
}

/// 测试发送 DTO（POST /system/webhook/{id}/test-send）
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WebhookTestSendDto {
    /// 事件目录键（必须存在于 sys_webhook_event；以该事件的 payload_example 构造真实投递）
    #[garde(length(chars, min = 1, max = 64))]
    pub event_key: String,
}

/// 事件目录停用/启用 DTO（PUT /system/webhook/event/{id}/enabled）
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WebhookEventEnabledDto {
    /// 目标状态：'1' 启用 / '0' 停用（停用 = 目录下架展示并拒绝新订阅与测试发送）
    #[garde(length(chars, min = 1, max = 1))]
    pub enabled: String,
}

/// 单次出站投递结果（供 test / 事件分发留痕）
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DeliveryResult {
    pub ok: bool,
    pub status_code: i32,
    /// 服务端响应体（截断）
    pub response: String,
    /// 失败原因
    pub error: Option<String>,
    pub cost_ms: u64,
    /// 已写入的记录 id
    pub log_id: i64,
}

/// b658：自动重试单条结局。
enum AutoRetryOutcome {
    Succeeded,
    Failed,
    DeadLettered,
    /// 到期但因租户非 Active / 回调停用或删除 / 载荷不能原样重发而停止自动重试（未出站）
    Stopped,
    Skipped,
}

/// b661：人工重试/批量死信重放统一计数（选中 = 成功 + 失败 + 跳过）。
#[derive(Debug, Default)]
pub struct RetryLogsReport {
    pub succeeded: usize,
    pub failed: usize,
    pub skipped: usize,
}

/// b661：人工重试单条结局（写闸内二次确认后的内部态）。
enum ManualRetryOutcome {
    Succeeded,
    Failed,
    Skipped,
}

/// b658：单次 HTTP 出站结果（`send_outbound` 返回值；首次投递与自动重试共用）。
struct OutboundOutcome {
    /// "0"=HTTP 2xx 成功，"1"=失败
    stored_status: &'static str,
    status_code: Option<i32>,
    response: Option<String>,
    error_msg: Option<String>,
    cost_ms: i32,
}

/// 回调查配置**出参 VO**（脱敏）
///
/// 安全约束（为何需要独立 VO）：`secret` 是出站请求的 HMAC 签名密钥，若随
/// `GET /monitor/webHook/list` / `/{id}` 直出实体，则任何持有
/// `monitor:webHook:list` 的角色（含租户管理员）都能读到密钥，进而伪造第三方
/// 回调签名。故出参**只暴露** `hasSecret`（是否已配置），永不回传密钥原文。
/// 同时不暴露 `tenantId` / `delFlag`：二者为内部字段，前端无任何语义。
///
/// `secret` 的写入语义（与 i18n `webHook.form.secretTip` 一致）：
/// - 新增：传非空则设置，空/缺省则未配置；
/// - 修改：传非空则覆盖，**空/缺省则保持原值**。
#[derive(Debug, Clone, Serialize, ToSchema, TS)]
#[serde(rename_all = "camelCase")]
#[ts(
    export,
    rename = "WebHookVo",
    export_to = "WebHookVo.ts",
    rename_all = "camelCase"
)]
#[schema(as = WebHookVo)]
pub struct WebHookVo {
    pub id: i64,
    /// 回调名称
    pub hook_name: String,
    /// 订阅的事件类型（逗号分隔；空串匹配全部）
    pub event_types: String,
    /// 订阅的事件目录键（JSON 数组字符串；空/缺省 = 订阅全部）
    pub subscribed_events: Option<String>,
    /// 出站目标 URL
    pub target_url: String,
    /// 请求体格式：json / form-urlencoded
    pub content_type: String,
    /// 超时秒数
    pub timeout_secs: i32,
    /// 状态（0=启用 1=停用）
    pub status: String,
    pub remark: Option<String>,
    /// 是否已配置签名密钥（**不回传密钥原文**）
    pub has_secret: bool,
    pub create_by: Option<String>,
    #[serde(
        serialize_with = "datetime::serialize_opt",
        deserialize_with = "datetime::deserialize_opt"
    )]
    #[ts(as = "Option<String>")]
    pub create_time: Option<chrono::NaiveDateTime>,
    pub update_by: Option<String>,
    #[serde(
        serialize_with = "datetime::serialize_opt",
        deserialize_with = "datetime::deserialize_opt"
    )]
    #[ts(as = "Option<String>")]
    pub update_time: Option<chrono::NaiveDateTime>,
}

impl WebHookVo {
    /// 由实体模型构造脱敏 VO（**丢弃 `secret` 原文**，仅保留 `hasSecret` 布尔）
    pub fn from_model(m: SysWebHookModel) -> Self {
        Self {
            id: m.id,
            hook_name: m.hook_name,
            event_types: m.event_types,
            subscribed_events: m.subscribed_events,
            target_url: m.target_url,
            content_type: m.content_type,
            timeout_secs: m.timeout_secs,
            status: m.status,
            remark: m.remark,
            has_secret: m.secret.as_ref().is_some_and(|s| !s.0.is_empty()),
            create_by: m.create_by,
            create_time: m.create_time,
            update_by: m.update_by,
            update_time: m.update_time,
        }
    }
}

/// serde 默认值函数：启用态 "0"
fn default_enabled_status() -> String {
    "0".to_string()
}

/// 默认超时（秒）
fn default_timeout_secs() -> i32 {
    10
}

/// 判断回调的事件目录订阅（subscribed_events）是否命中给定事件键
///
/// 匹配规则（迁移 m20261003_000002）：
/// - `NULL` / 空白 = 订阅全部目录事件（兼容存量回调）；
/// - 非空 = JSON 数组字符串，任一元素（忽略首尾空白，大小写不敏感）等于 event_key 即命中；
/// - 非空但非法 JSON 属脏数据 → fail-closed 不匹配（防误发），记 warn 便于排查。
pub fn hook_matches_subscribed(subscribed_events: Option<&str>, event_key: &str) -> bool {
    let raw = subscribed_events.unwrap_or("").trim();
    if raw.is_empty() {
        return true;
    }
    match serde_json::from_str::<Vec<String>>(raw) {
        // event_key 与数组元素均忽略首尾空白 + 大小写不敏感（对齐 hook_matches_event 口径）
        Ok(list) => list
            .iter()
            .any(|s| s.trim().eq_ignore_ascii_case(event_key.trim())),
        Err(e) => {
            tracing::warn!(
                subscribed_events = %raw,
                error = %e,
                "subscribed_events 非法 JSON（fail-closed 不派发），请修正回调配置"
            );
            false
        }
    }
}

/// 按租户口径筛选启用回调组：仅保留与事件同租户（`tenant_id` 精确相等）的回调
///
/// P0 跨租户泄漏修复：[`SysWebHookService::dispatch_event`] 与 [`SysWebHookService::emit`]
/// 两条派发链共用本实现（单一事实源），确保租户口径严格一致、不会漂移——
/// 事件只投递给事件所属租户自己配置的回调，严禁跨租户触达
/// （A 租户事件不得推给 B 租户 WebHook；tid=0 平台事件仅投递平台租户回调组）。
fn filter_groups_by_tenant(
    groups: Vec<(i64, Vec<SysWebHookModel>)>,
    tenant_id: i64,
) -> Vec<SysWebHookModel> {
    groups
        .into_iter()
        .filter(|(tid, _)| *tid == tenant_id)
        .flat_map(|(_, hooks)| hooks)
        .collect()
}

/// WebHook 目录事件的**主体租户决议**（b198）：单一事实源，供所有"改/删了某种资源"
/// 的 handler 复用，杜绝同一个事件一处取主体租户、一处取操作者租户的口径分裂。
///
/// - `subject_tenant`：单主体事件=该资源所属租户；批量事件=所有被操作资源租户去重的唯一值
///   （调用方已证 `all_resolved && len==1` 才传 `Some`）；跨多租户/解析失败传 `None`。
/// - `operator_tenant`：操作者租户，仅在 `subject_tenant=None`（无唯一主体）时作回落——
///   此时"一批跨租户资源"没有单一归属，事件投给操作者回调组，与审计 target_tenant_id
///   保持 NULL 的口径一致（AGENTS「Err/NULL/空三态分治」）。
///
/// 为什么不能一律取操作者租户：平台管理员（tid=0）代管编辑/删除租户资源时，事件会被
/// 投给平台 hook，而**目标租户的订阅者永远收不到**，payload `tenantId` 也被写成 0（错误
/// 归属）——与 user.updated 的 b71 修复是同一族跨租户投递缺陷。
pub fn event_tenant_id(subject_tenant: Option<i64>, operator_tenant: i64) -> i64 {
    subject_tenant.unwrap_or(operator_tenant)
}

/// 计算请求体签名：HMAC-SHA256(key=secret, data=body) 的十六进制串
///
/// 无 secret 时返回空串（不签名）。约定请求头写入 `X-Webhook-Signature: sha256={hex}`，
/// 与 GitHub/企业微信等主流 Webhook 签名格式一致，便于接收方校验。
pub fn sign_payload(secret: &str, body: &str) -> String {
    if secret.is_empty() {
        return String::new();
    }
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(secret.as_bytes())
        .expect("HMAC 密钥任意长度均可接受，初始化不应失败");
    mac.update(body.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

// ==================== Service ====================

/// 回调查配置允许排序的列白名单（数据库列名 snake_case；前端 prop 经 camel_to_snake 归一后匹配）。
///
/// 覆盖回调配置业务展示列；`secret`（签名密钥）、`tenant_id`、`del_flag` 等内部/敏感列不开放动态排序。
const WEB_HOOK_SORTABLE_COLUMNS: &[(&str, WebHookColumn)] = &[
    ("id", WebHookColumn::Id),
    ("hook_name", WebHookColumn::HookName),
    ("event_types", WebHookColumn::EventTypes),
    ("target_url", WebHookColumn::TargetUrl),
    ("content_type", WebHookColumn::ContentType),
    ("timeout_secs", WebHookColumn::TimeoutSecs),
    ("status", WebHookColumn::Status),
    ("create_time", WebHookColumn::CreateTime),
    ("update_time", WebHookColumn::UpdateTime),
];

/// 推送记录允许排序的列白名单。
///
/// 覆盖投递留痕业务展示列（主键、关联回调、事件、目标、状态、响应码、耗时、时间）；
/// `payload` / `response` / `error_msg`（大文本）、`tenant_id` 不开放动态排序。
const WEB_HOOK_LOG_SORTABLE_COLUMNS: &[(&str, WebHookLogColumn)] = &[
    ("id", WebHookLogColumn::Id),
    ("hook_id", WebHookLogColumn::HookId),
    ("hook_name", WebHookLogColumn::HookName),
    ("event_type", WebHookLogColumn::EventType),
    ("target_url", WebHookLogColumn::TargetUrl),
    ("status", WebHookLogColumn::Status),
    ("status_code", WebHookLogColumn::StatusCode),
    ("cost_ms", WebHookLogColumn::CostMs),
    // b658：前端重试次数/下次重试时间列可排序（白名单命中才生效）
    ("retry_count", WebHookLogColumn::RetryCount),
    ("next_retry_time", WebHookLogColumn::NextRetryTime),
    ("dead_letter", WebHookLogColumn::DeadLetter),
    ("create_time", WebHookLogColumn::CreateTime),
];

/// 事件目录允许排序的列白名单（数据库列名 snake_case；前端 prop 经 camel_to_snake 归一后匹配）。
///
/// 任务口径：仅开放 event_key / name / enabled 三业务列（另加主键 id 供稳定排序）；
/// `payload_example`（大文本）、`description` 不开放动态排序。
const WEBHOOK_EVENT_SORTABLE_COLUMNS: &[(&str, crate::entity::sys_webhook_event::Column)] = &[
    ("id", crate::entity::sys_webhook_event::Column::Id),
    (
        "event_key",
        crate::entity::sys_webhook_event::Column::EventKey,
    ),
    ("name", crate::entity::sys_webhook_event::Column::Name),
    ("enabled", crate::entity::sys_webhook_event::Column::Enabled),
];

/// WebHook 事件订阅 Service
pub struct SysWebHookService {
    hook_repo: SysWebHookRepository,
    log_repo: SysWebHookLogRepository,
    /// 事件目录 Repository（订阅校验 / 事件样例查询）
    event_repo: SysWebhookEventRepository,
    /// 出站 HTTP 客户端（禁自动重定向，SSRF 在保存时已校验，投递直连）
    ///
    /// Option 的原因是宿主事实而非编程错误：`debian:*-slim` 一类最小镜像没有系统信任库，
    /// `Client::builder().build()` 会失败，而本服务挂在 AppState 构造里＝启动路径——
    /// 原先的 `.expect("reqwest client 初始化失败")` 会让整个后端起不来
    /// （批八十一，v0.3.0 冒烟实测；构造与回落见 [`crate::common::outbound_client`]）。
    /// 取不到客户端时按**传输失败**同一终态处理（审计行、指标、DeliveryResult 形状都不变），
    /// 而不是新开一个结局类。
    http: Option<reqwest::Client>,
    db: DatabaseConnection,
    /// b656：平台代管/租户人工重试失败回调同样属于租户出站副作用，需要租户运行时门禁。
    tenant_service: crate::service::sys_tenant_service::SysTenantService,
    /// b232：失败日志重试闸（按 log_id 分片，与报表订阅闸同族）。共享态走 SharedStore 抽象。
    store: Arc<dyn crate::shared_store::SharedStore>,
}

/// b232：单条失败日志重试闸租约时长（秒）。覆盖"读日志 → 原样重发 HTTP → 写新日志行"整窗。
const WEBHOOK_RETRY_LOCK_TTL_SECS: u64 = 60;

impl SysWebHookService {
    pub fn new(db: DatabaseConnection, store: Arc<dyn crate::shared_store::SharedStore>) -> Self {
        let http = crate::common::outbound_client::build_with("webhook", |b| {
            b.redirect(reqwest::redirect::Policy::none())
                .connect_timeout(Duration::from_secs(10))
                .user_agent("stepby-webhook/1.0")
        })
        .map(Some)
        .unwrap_or_else(|e| {
            tracing::error!("webhook 出站 http client 构建失败，回调投递将按传输失败留痕: {e}");
            None
        });
        Self {
            hook_repo: SysWebHookRepository::new(db.clone()),
            log_repo: SysWebHookLogRepository::new(db.clone()),
            event_repo: SysWebhookEventRepository::new(db.clone()),
            http,
            tenant_service: crate::service::sys_tenant_service::SysTenantService::new(
                db.clone(),
                store.clone(),
            ),
            db,
            store,
        }
    }

    /// 对目标 URL 执行 SSRF 双层校验（静态 + 动态 DNS），返回规范化 URL
    async fn validate_target_url(&self, raw: &str) -> Result<url::Url, ServiceError> {
        let url = ssrf::validate_url(raw.trim()).map_err(|e| ServiceError::bad_request(&e))?;
        let host = url
            .host_str()
            .ok_or_else(|| ServiceError::bad_request(&crate::tr!("error.web_hook.url_invalid")))?;
        let port = url
            .port_or_known_default()
            .unwrap_or(if url.scheme() == "https" { 443 } else { 80 });
        ssrf::validate_host_resolution(host, port)
            .await
            .map_err(|e| ServiceError::bad_request(&e))?;
        Ok(url)
    }

    /// 校验订阅的事件目录键（每个 event_key 必须存在于 sys_webhook_event）
    ///
    /// 输入为空列表 = 显式订阅全部，合法。每个键必须在事件目录内，**或**命中
    /// `extra_allowed`（存量豁免集：该回调的影子 `event_types` / 既有
    /// `subscribed_events` 中已存在的自定义事件名，如 `scim_user_provisioned`、
    /// 用户自建串——方案 C 收敛后允许存量配置原样编辑，不强制迁移到目录）。
    /// 返回规范化后的 JSON 数组字符串（去空白；空数组 → None = 订阅全部）。
    async fn validate_subscribed_events(
        &self,
        keys: &[String],
        extra_allowed: &[String],
    ) -> Result<Option<String>, ServiceError> {
        // 键数量防御（原 garde 长度校验随形态归一改为手动检查，防异常膨胀）
        if keys.len() > MAX_SUBSCRIBED_EVENT_KEYS {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.web_hook.event_invalid"
            )));
        }
        // 目录命中需 enabled='1'：停用事件（目录下架）拒绝新订阅；
        // 存量豁免集（extra_allowed）不受目录 enabled 影响（方案 C 兼容口径）。
        //
        // 一次 `is_in` 批查后按**输入序**判定：错误仍然只报首个违规键（逐键查的旧语义，
        // 空串在同一序位上依旧优先于"未知键"），但不再把一次保存变成 N 次往返。
        // `is_in` 与逐键 `eq` 的集合结果相同（精确匹配），顺序由下面的循环自己控制。
        let trimmed: Vec<String> = keys.iter().map(|k| k.trim().to_string()).collect();
        let catalog = self.event_repo.find_by_event_keys(&trimmed).await?;
        let enabled_keys: std::collections::HashSet<&str> = catalog
            .iter()
            .filter(|e| e.enabled == "1")
            .map(|e| e.event_key.as_str())
            .collect();
        for k in keys {
            let k = k.trim();
            if k.is_empty() {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.web_hook.event_invalid"
                )));
            }
            let in_extra = extra_allowed
                .iter()
                .any(|e| e.trim().eq_ignore_ascii_case(k));
            if in_extra {
                continue;
            }
            if !enabled_keys.contains(k) {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.web_hook.event_key_unknown",
                    key = k
                )));
            }
        }
        let cleaned: Vec<&str> = keys.iter().map(|s| s.trim()).collect();
        if cleaned.is_empty() {
            return Ok(None);
        }
        serde_json::to_string(&cleaned)
            .map(Some)
            .map_err(|_| ServiceError::internal(&crate::tr!("error.common.process_failed")))
    }

    /// 从影子 `event_types` 逗号串拆出存量豁免集（trim + 去空）
    fn legacy_event_types_allowlist(event_types: &str) -> Vec<String> {
        event_types
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    }

    /// 规范化输入（content_type / timeout / status）
    ///
    /// ## `status` 必须**受检**（b446）
    ///
    /// 此前这里只有 `status.unwrap_or_else(default_enabled_status)` —— 只给默认值，
    /// **不做值域校验**。而 DTO 侧的 `WebHookAddDto::status` 只有
    /// `length(chars, min = 1, max = 1)`（只限长度），于是 `"7"` / `"x"` 都能落库。
    ///
    /// 后果是**功能性静默失效**，比"颜色不对"严重得多：
    /// 派发链 `repository::sys_web_hook::find_all_enabled` 只取 `status = '0'`
    /// （`sys_web_hook.rs:52`），非法值 ⇒ 该回调**永不投递且无任何报错**；
    /// 管理员在列表里也能看到这个非法值，却没有任何线索说明它为什么不生效。
    ///
    /// 这不是"可以用后果轻解释"的边角：**同一文件里 `change_status`（启停接口）
    /// 有正确的值域闸**（`if status != "0" && status != "1"` → 400），
    /// 而新增/编辑走的 `normalize` 没有 ⇒ 同一个 `status` 字段两条写入路径、
    /// 两种校验强度，绕过哪条决定合法与否。
    ///
    /// 复用 `ensure_yn_status` 与全仓 88 处同口径（trim 后必须恰为 "0"/"1"），
    /// 错误文案沿用 `change_status` 的 `error.common.invalid_param` —— 同一字段的错误
    /// 不能说成两套话。
    fn normalize(
        content_type: &Option<String>,
        timeout: &Option<i32>,
        status: &Option<String>,
    ) -> Result<(String, i32, String), ServiceError> {
        let ct = match content_type
            .as_deref()
            .unwrap_or("json")
            .to_ascii_lowercase()
            .as_str()
        {
            "form" | "form-urlencoded" => "form-urlencoded".to_string(),
            _ => "json".to_string(),
        };
        let timeout = timeout
            .unwrap_or(default_timeout_secs())
            .clamp(1, MAX_TIMEOUT_SECS as i32);
        // 值域闸（None 放行 = 走默认值；Some 必须恰为 0/1）
        crate::common::yn_status::ensure_yn_status("status", status.as_ref())?;
        let status = status.clone().unwrap_or_else(default_enabled_status);
        Ok((ct, timeout, status))
    }

    // ==================== 回调查配置 CRUD ====================

    /// 分页查询回调查配置（operator_tid 用于租户过滤：租户管理员仅见本租户）
    ///
    /// 出参为**脱敏 VO**（不含签名密钥原文，仅 `hasSecret`）。
    pub async fn list(
        &self,
        query: WebHookQueryDto,
        operator_tid: i64,
    ) -> Result<(Vec<WebHookVo>, u64), ServiceError> {
        let page = PageDomain::from(&query);
        let offset = page.offset();
        let limit = page.limit();
        // 动态排序：白名单命中才生效，未命中/缺省由 repository 回退默认排序
        let sort = page.order_by_column.as_deref().and_then(|prop| {
            sort::resolve_column::<crate::entity::sys_web_hook::Entity>(
                prop,
                WEB_HOOK_SORTABLE_COLUMNS,
            )
            .map(|col| SortOrder::new(col, sort::parse_direction(page.is_asc.as_deref())))
        });
        let (rows, total) = self
            .hook_repo
            .find_page_filtered(
                offset,
                limit,
                query.hook_name.as_deref(),
                query.event_types.as_deref(),
                query.status.as_deref(),
                crate::common::tenant::tenant_scope(operator_tid),
                sort,
            )
            .await
            .map_err(ServiceError::from)?;
        Ok((rows.into_iter().map(WebHookVo::from_model).collect(), total))
    }

    /// 导出全量回调配置（b228）：与 `list` 同过滤/排序/租户口径，但绕过
    /// `PageDomain::limit()` 的 100 行钳制，按 `EXPORT_MAX_ROWS` 取全量。
    ///
    /// 此前导出端点把 `page_size = EXPORT_MAX_ROWS` 传给 `list`，`PageDomain::limit()`
    /// 仍把它钳回 100 ⇒ 超过 100 条配置时静默只导出前 100 条（用户以为导全了）。
    /// 与 `sys_oper_log_service::export_oper_logs` 同一范式：直接给 repository 传
    /// `(0, EXPORT_MAX_ROWS)`，不经过分页上限。
    pub async fn export_hooks(
        &self,
        query: WebHookQueryDto,
        operator_tid: i64,
    ) -> Result<Vec<WebHookVo>, ServiceError> {
        let page = PageDomain::from(&query);
        let sort = page.order_by_column.as_deref().and_then(|prop| {
            sort::resolve_column::<crate::entity::sys_web_hook::Entity>(
                prop,
                WEB_HOOK_SORTABLE_COLUMNS,
            )
            .map(|col| SortOrder::new(col, sort::parse_direction(page.is_asc.as_deref())))
        });
        let (rows, _) = self
            .hook_repo
            .find_page_filtered(
                0,
                crate::common::page::EXPORT_MAX_ROWS,
                query.hook_name.as_deref(),
                query.event_types.as_deref(),
                query.status.as_deref(),
                crate::common::tenant::tenant_scope(operator_tid),
                sort,
            )
            .await
            .map_err(ServiceError::from)?;
        Ok(rows.into_iter().map(WebHookVo::from_model).collect())
    }

    /// 查询回调查配置**详情**（脱敏 VO；跨租户按主键访问 → 403）
    pub async fn detail(&self, id: i64, operator_tid: i64) -> Result<WebHookVo, ServiceError> {
        self.get_by_id(id, operator_tid)
            .await
            .map(WebHookVo::from_model)
    }

    /// 根据 id 查询回调查配置**实体**（内部使用）
    ///
    /// 注意：返回体含 `secret` 密文，**严禁直接作为 HTTP 响应体**；对外一律走
    /// [`Self::detail`] / [`Self::list`] 的脱敏 VO。
    pub async fn get_by_id(
        &self,
        id: i64,
        operator_tid: i64,
    ) -> Result<SysWebHookModel, ServiceError> {
        let model = self
            .hook_repo
            .find_by_id(id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.web_hook.not_found")))?;
        if !crate::common::tenant::tenant_allowed(operator_tid, model.tenant_id) {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }
        Ok(model)
    }

    /// 新增回调查配置（保存时执行 SSRF 校验）
    pub async fn add(
        &self,
        dto: WebHookAddDto,
        operator: &str,
        operator_tid: i64,
    ) -> Result<SysWebHookModel, ServiceError> {
        validate(&dto)?;
        let (content_type, timeout_secs, status) =
            Self::normalize(&dto.content_type, &dto.timeout_secs, &dto.status)?;
        let event_types = dto.event_types.unwrap_or_default().trim().to_string();
        if !event_types.is_empty() {
            for ev in event_types.split(',') {
                if ev.trim().is_empty() {
                    return Err(ServiceError::bad_request(&crate::tr!(
                        "error.web_hook.event_invalid"
                    )));
                }
            }
        }
        // 订阅的事件目录键：优先取 subscribed_events（多形态归一 + 目录/存量豁免校验）；
        // 未传时由存量 event_types 兼容转换（方案 C：逗号串 → 映射 → JSON 数组），
        // 空串 = 订阅全部（NULL）。转换结果不做目录强校验（存量自定义事件名合法）。
        let subscribed_events = match &dto.subscribed_events {
            Some(input) => {
                let keys = input.to_keys();
                let extra = Self::legacy_event_types_allowlist(&event_types);
                self.validate_subscribed_events(&keys, &extra).await?
            }
            None => legacy_subscribed_column(&event_types)?,
        };
        self.validate_target_url(&dto.target_url).await?;

        let now = crate::common::datetime::now_naive();
        let am = SysWebHookActiveModel {
            tenant_id: Set(operator_tid),
            hook_name: Set(dto.hook_name),
            event_types: Set(event_types),
            subscribed_events: Set(subscribed_events),
            target_url: Set(dto.target_url.trim().to_string()),
            // G-14：EncryptedString 列类型——Set 时自动 seal（幂等，防双重加密）
            secret: Set(dto
                .secret
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .map(crate::common::encrypted_value::EncryptedString)),
            content_type: Set(content_type),
            timeout_secs: Set(timeout_secs),
            status: Set(status),
            remark: Set(dto.remark),
            create_by: Set(Some(operator.to_string())),
            create_time: Set(Some(now)),
            update_by: Set(Some(operator.to_string())),
            update_time: Set(Some(now)),
            del_flag: Set("0".to_string()),
            ..Default::default()
        };
        // WebHook 变更 + 审计留痕同事务：add 原为无事务直插，接入变更留痕后
        // 引入事务保证「变更与留痕」原子性（secret 密文由 record_change 内部打码）
        let hook_repo = self.hook_repo.clone();
        let model = self
            .db
            .transaction::<_, SysWebHookModel, sea_orm::DbErr>(|txn| {
                let am = am.clone();
                // 审计留痕块为 boxed()（需 'static），operator 为 &str 引用生命周期不足，
                // 克隆为 owned String 移入 async move 块
                let operator_owned = operator.to_string();
                async move {
                    let new_hook = hook_repo.base().insert_conn(txn, am).await?;

                    // 审计合规域：INSERT 变更留痕（同事务提交/回滚）
                    let after = crate::common::audit_snapshot::snapshot_or_null(&new_hook, "add");
                    let audit_operator =
                        crate::service::sys_audit_change_service::resolve_operator(
                            txn,
                            None, // add 签名仅携带操作人用户名，ID 由回查补齐
                            Some(operator_owned.as_str()),
                        )
                        .await;
                    crate::service::sys_audit_change_service::record_change(
                        txn,
                        "sys_web_hook",
                        &new_hook.id.to_string(),
                        crate::service::sys_audit_change_service::ACTION_INSERT,
                        None,
                        Some(after),
                        audit_operator,
                    )
                    .await?;
                    Ok(new_hook)
                }
                .boxed()
            })
            .await
            .map_err(ServiceError::from)?;
        Ok(model)
    }

    /// 修改回调查配置（保存时重新执行 SSRF 校验）
    pub async fn edit(
        &self,
        dto: WebHookEditDto,
        operator: &str,
        operator_tid: i64,
    ) -> Result<SysWebHookModel, ServiceError> {
        validate(&dto)?;
        // 越权防护（get_by_id 内已校验租户归属）：租户管理员不得跨租户修改 WebHook 配置
        let existing = self.get_by_id(dto.id, operator_tid).await?;
        // 部分更新语义快照（`existing` 随即被 `into()` 转移）：未传字段保持现值
        let existing_event_types = existing.event_types.clone();
        let existing_subscribed_events = existing.subscribed_events.clone();
        let existing_content_type = existing.content_type.clone();
        let existing_timeout_secs = existing.timeout_secs;
        let existing_status = existing.status.clone();
        let existing_remark = existing.remark.clone();
        // **部分更新语义（2026-09-26 缺陷修复）**：未传时保持现值，而非回落默认值。
        // 否则"只改名称/URL"的 PUT 会把已停用的回调静默启用（status 回落 default_enabled_status）
        // 并清空订阅事件类型、重置 content_type/timeout。
        let (content_type, timeout_secs, status) = Self::normalize(
            &dto.content_type.clone().or(Some(existing_content_type)),
            &dto.timeout_secs.or(Some(existing_timeout_secs)),
            &dto.status.clone().or(Some(existing_status)),
        )?;
        let event_types = dto
            .event_types
            .clone()
            .unwrap_or_else(|| existing_event_types.clone())
            .trim()
            .to_string();
        if !event_types.is_empty() {
            for ev in event_types.split(',') {
                if ev.trim().is_empty() {
                    return Err(ServiceError::bad_request(&crate::tr!(
                        "error.web_hook.event_invalid"
                    )));
                }
            }
        }
        // 订阅的事件目录键（方案 C 写入收敛）：
        // - 显式传入 subscribed_events → 多形态归一 + 校验（目录键 ∪ 存量豁免集）后覆盖；
        // - 未传时：传了 event_types 且与现值不同 → 重新兼容转换覆盖（存量前端改订阅）；
        //   否则保持现值（部分更新语义：只改名称/URL 不触碰订阅配置）。
        let subscribed_events = match &dto.subscribed_events {
            Some(input) => {
                let keys = input.to_keys();
                // 存量豁免集：影子 event_types（现值 + 本次传入）∪ 既有 subscribed_events 已有键
                let mut extra = Self::legacy_event_types_allowlist(&existing_event_types);
                extra.extend(Self::legacy_event_types_allowlist(&event_types));
                if let Some(list) = existing_subscribed_events
                    .as_deref()
                    .and_then(|cur| serde_json::from_str::<Vec<String>>(cur.trim()).ok())
                {
                    extra.extend(list);
                }
                self.validate_subscribed_events(&keys, &extra).await?
            }
            None => {
                let et_changed =
                    dto.event_types.as_deref().map(str::trim) != Some(existing_event_types.trim());
                if dto.event_types.is_some() && et_changed {
                    legacy_subscribed_column(&event_types)?
                } else {
                    existing_subscribed_events
                }
            }
        };
        // 目标 URL 变化时重新做 SSRF 校验
        if dto.target_url.trim() != existing.target_url {
            self.validate_target_url(&dto.target_url).await?;
        }

        let now = crate::common::datetime::now_naive();
        // 审计合规域：变更前快照（必须在 existing 被 move 进 ActiveModel 之前计算）
        let before_snapshot = crate::common::audit_snapshot::snapshot_or_null(&existing, "edit");
        let snapshot_update_time = existing.update_time;
        let mut am: SysWebHookActiveModel = existing.into();
        am.hook_name = Set(dto.hook_name);
        am.event_types = Set(event_types);
        am.subscribed_events = Set(subscribed_events);
        am.target_url = Set(dto.target_url.trim().to_string());
        // secret 语义（与 i18n `webHook.form.secretTip` 一致）：**传非空才覆盖**；
        // 空/缺省一律保持原值。此处不能用 `Set(None)`——那会把已配置的签名密钥静默清空，
        // 导致用户「只改 URL」后回调签名能力无声失效（且无任何提示）。
        if let Some(plain) = dto
            .secret
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        {
            // G-14：Set 时自动 seal（幂等）；空/缺省走 NotSet 保持原值
            am.secret = Set(Some(crate::common::encrypted_value::EncryptedString(plain)));
        }
        am.content_type = Set(content_type);
        am.timeout_secs = Set(timeout_secs);
        am.status = Set(status);
        am.remark = Set(dto.remark.or(existing_remark));
        am.update_by = Set(Some(operator.to_string()));
        am.update_time = Set(Some(now));

        // WebHook 变更 + 审计留痕同事务：edit 原为无事务直更，接入变更留痕后引入事务
        // b567：改为事务内 update_time 快照 CAS + del_flag!='2' + 影响行数校验，防止
        // 并发删除后仍改写已删回调/写 UPDATE 审计，或并发编辑静默覆盖先写者。
        let hook_id = dto.id;
        let model = self
            .db
            .transaction::<_, SysWebHookModel, ServiceError>(|txn| {
                let am = am.clone();
                let before_snapshot = before_snapshot.clone();
                // 审计留痕块为 boxed()（需 'static），operator 为 &str 引用生命周期不足，
                // 克隆为 owned String 移入 async move 块
                let operator_owned = operator.to_string();
                async move {
                    let mut upd = crate::entity::sys_web_hook::Entity::update_many()
                        .set(am)
                        .filter(crate::entity::sys_web_hook::Column::Id.eq(hook_id))
                        .filter(crate::entity::sys_web_hook::Column::DelFlag.ne("2"));
                    upd = match snapshot_update_time {
                        Some(t) => {
                            upd.filter(crate::entity::sys_web_hook::Column::UpdateTime.eq(t))
                        }
                        None => {
                            upd.filter(crate::entity::sys_web_hook::Column::UpdateTime.is_null())
                        }
                    };
                    let changed = upd.exec(txn).await?;
                    if changed.rows_affected != 1 {
                        let alive = crate::entity::sys_web_hook::Entity::find_by_id(hook_id)
                            .filter(crate::entity::sys_web_hook::Column::DelFlag.ne("2"))
                            .one(txn)
                            .await?
                            .is_some();
                        if !alive {
                            return Err(ServiceError::not_found(&crate::tr!(
                                "error.web_hook.not_found"
                            )));
                        }
                        return Err(ServiceError::conflict(&crate::tr!(
                            "error.web_hook.conflict"
                        )));
                    }
                    let updated = crate::entity::sys_web_hook::Entity::find_by_id(hook_id)
                        .filter(crate::entity::sys_web_hook::Column::DelFlag.ne("2"))
                        .one(txn)
                        .await?
                        .ok_or_else(|| {
                            ServiceError::not_found(&crate::tr!("error.web_hook.not_found"))
                        })?;

                    // 审计合规域：UPDATE 变更留痕（同事务提交/回滚）
                    let after = crate::common::audit_snapshot::snapshot_or_null(&updated, "edit");
                    let audit_operator =
                        crate::service::sys_audit_change_service::resolve_operator(
                            txn,
                            None, // edit 签名仅携带操作人用户名，ID 由回查补齐
                            Some(operator_owned.as_str()),
                        )
                        .await;
                    crate::service::sys_audit_change_service::record_change(
                        txn,
                        "sys_web_hook",
                        &updated.id.to_string(),
                        crate::service::sys_audit_change_service::ACTION_UPDATE,
                        Some(before_snapshot),
                        Some(after),
                        audit_operator,
                    )
                    .await?;
                    Ok(updated)
                }
                .boxed()
            })
            .await
            .map_err(|e| match e {
                sea_orm::TransactionError::Transaction(se) => se,
                sea_orm::TransactionError::Connection(db_err) => {
                    tracing::error!(error = %db_err, "WebHook 更新事务连接错误");
                    ServiceError::internal(&crate::tr!("error.common.tx_failed"))
                }
            })?;
        Ok(model)
    }

    /// 逻辑删除回调查配置（并级联清理其推送记录）
    ///
    /// E1-e：日志清理不再 `let _` 吞错——原实现中推送记录删除失败会被静默忽略，
    /// 出现「配置已删但日志残留」的不一致；现把日志清理与配置软删纳入同一事务，
    /// 任一步失败整体回滚（与 delete_user / remove 租户的原子事务模式一致）。
    pub async fn remove(
        &self,
        ids: Vec<i64>,
        operator_tid: i64,
        operator_uid: Option<i64>,
        operator_name: Option<&str>,
    ) -> Result<(), ServiceError> {
        if ids.is_empty() {
            return Ok(());
        }
        // b342：去重保序（`?ids=5,5` 是合法幂等入参）+ **整体存在性判定**。
        // 原形状对不存在/已软删的 id 静默成功 ⇒ "勾 3 条删 3 条"实际只删 2 条，
        // 用户以为已删、刷新后才发现（静默部分成功）。与 `delete_posts` /
        // `delete_dict_types` / `delete_users` 的整体拒绝语义对齐。
        let ids = crate::common::batch_ids::dedupe_preserving_order(&ids);
        // 越权防护：租户管理员不得跨租户删除 WebHook 配置
        let existing = self.hook_repo.find_by_ids(&ids).await?;
        if existing.len() != ids.len() {
            let present: std::collections::HashSet<i64> = existing.iter().map(|h| h.id).collect();
            let missing = ids
                .iter()
                .find(|id| !present.contains(id))
                .copied()
                .unwrap_or_default();
            return Err(ServiceError::not_found(&format!(
                "{}: {}",
                crate::tr!("error.common.not_found"),
                missing
            )));
        }
        if existing
            .iter()
            .any(|h| !crate::common::tenant::tenant_allowed(operator_tid, h.tenant_id))
        {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }
        // 审计合规域：变更前快照（批量逐条留痕，必须在 existing 被 move 进事务闭包之前计算）
        let before_snapshots: Vec<serde_json::Value> = existing
            .iter()
            .map(|h| crate::common::audit_snapshot::snapshot_or_null(h, "remove"))
            .collect();
        let log_repo = self.log_repo.clone();
        let existing_for_tx = existing.clone();
        let now = crate::common::datetime::now_naive();
        // `operator_name: Option<&str>` 不能跨进 `'static` 闭包 ⇒ 提前转 owned。
        let operator_name_owned = operator_name.map(str::to_string);
        self.db
            .transaction::<_, (), ServiceError>(|txn| {
                let before_snapshots = before_snapshots.clone();
                let existing_for_tx = existing_for_tx.clone();
                let operator_name_owned = operator_name_owned.clone();
                async move {
                    // b567：先逐行以 update_time 快照 CAS + del_flag!='2' 条件认领配置，
                    // 再删推送记录/写审计。原实现先物理删日志、再按 id 集合无校验软删，
                    // 并发双删第二请求仍命中已删行并再写一条 DELETE 审计；任一行认领失败
                    // （已删 404 / 并发改 409）整批回滚，已删日志也不会丢失。
                    for hook in &existing_for_tx {
                        let snapshot_update_time = hook.update_time;
                        let mut upd = crate::entity::sys_web_hook::Entity::update_many()
                            .col_expr(
                                crate::entity::sys_web_hook::Column::DelFlag,
                                sea_orm::sea_query::Expr::value("2"),
                            )
                            .col_expr(
                                crate::entity::sys_web_hook::Column::UpdateTime,
                                sea_orm::sea_query::Expr::value(Some(now)),
                            )
                            .filter(crate::entity::sys_web_hook::Column::Id.eq(hook.id))
                            .filter(crate::entity::sys_web_hook::Column::DelFlag.ne("2"));
                        upd = match snapshot_update_time {
                            Some(t) => {
                                upd.filter(crate::entity::sys_web_hook::Column::UpdateTime.eq(t))
                            }
                            None => upd
                                .filter(crate::entity::sys_web_hook::Column::UpdateTime.is_null()),
                        };
                        let changed = upd.exec(txn).await?;
                        if changed.rows_affected != 1 {
                            let alive = crate::entity::sys_web_hook::Entity::find_by_id(hook.id)
                                .filter(crate::entity::sys_web_hook::Column::DelFlag.ne("2"))
                                .one(txn)
                                .await?
                                .is_some();
                            if !alive {
                                return Err(ServiceError::not_found(&format!(
                                    "{}: {}",
                                    crate::tr!("error.common.not_found"),
                                    hook.id
                                )));
                            }
                            return Err(ServiceError::conflict(&crate::tr!(
                                "error.web_hook.conflict"
                            )));
                        }
                    }
                    // 级联清理推送记录（物理删，历史审计走操作日志）
                    log_repo.delete_by_hook_ids_conn(txn, &ids).await?;

                    // 审计合规域：DELETE 变更留痕（逐条；同事务提交/回滚）。
                    //
                    // b470：原注释写「remove 签名无操作人信息，操作人两列留空」——
                    // 而 handler 明明拿到了 `Operator`（含 user_id / username）。
                    // 真机 1128 条 DELETE **全部** operator 两列为 NULL，说明这条
                    // 路径删掉一个"把内部事件推给外部地址"的 WebHook 之后，
                    // **查不出是谁删的**。审计的目的就是答"谁改了什么"，答不出"谁"
                    // 等于没留痕。现在由调用方把操作人透传下来。
                    let audit_operator =
                        crate::service::sys_audit_change_service::resolve_operator(
                            txn,
                            operator_uid,
                            operator_name_owned.as_deref(),
                        )
                        .await;
                    for (h, before) in existing_for_tx.iter().zip(before_snapshots) {
                        crate::service::sys_audit_change_service::record_change(
                            txn,
                            "sys_web_hook",
                            &h.id.to_string(),
                            crate::service::sys_audit_change_service::ACTION_DELETE,
                            Some(before),
                            None,
                            audit_operator.clone(),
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
                    tracing::error!(error = %db_err, "WebHook 删除事务连接错误");
                    ServiceError::internal(&crate::tr!("error.common.tx_failed"))
                }
            })
    }

    /// 启停回调（status：0=启用 1=停用）
    pub async fn change_status(
        &self,
        id: i64,
        status: &str,
        operator_tid: i64,
    ) -> Result<(), ServiceError> {
        if status != "0" && status != "1" {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.common.invalid_param"
            )));
        }
        // 越权防护（get_by_id 内已校验租户归属）：租户管理员不得跨租户启停 WebHook 配置
        // b567：事务内 update_time 快照 CAS + del_flag!='2' + 影响行数校验，避免并发删除后
        // 改写已删回调，或并发启停/编辑静默覆盖；同时刷新 update_time 使后续 CAS 可见本次变更。
        let existing = self.get_by_id(id, operator_tid).await?;
        let snapshot_update_time = existing.update_time;
        let status_owned = status.to_string();
        let now = crate::common::datetime::now_naive();
        self.db
            .transaction::<_, (), ServiceError>(|txn| {
                let status_owned = status_owned.clone();
                Box::pin(async move {
                    let mut upd = crate::entity::sys_web_hook::Entity::update_many()
                        .col_expr(
                            crate::entity::sys_web_hook::Column::Status,
                            sea_orm::sea_query::Expr::value(status_owned),
                        )
                        .col_expr(
                            crate::entity::sys_web_hook::Column::UpdateTime,
                            sea_orm::sea_query::Expr::value(Some(now)),
                        )
                        .filter(crate::entity::sys_web_hook::Column::Id.eq(id))
                        .filter(crate::entity::sys_web_hook::Column::DelFlag.ne("2"));
                    upd = match snapshot_update_time {
                        Some(t) => {
                            upd.filter(crate::entity::sys_web_hook::Column::UpdateTime.eq(t))
                        }
                        None => {
                            upd.filter(crate::entity::sys_web_hook::Column::UpdateTime.is_null())
                        }
                    };
                    let changed = upd.exec(txn).await?;
                    if changed.rows_affected != 1 {
                        let alive = crate::entity::sys_web_hook::Entity::find_by_id(id)
                            .filter(crate::entity::sys_web_hook::Column::DelFlag.ne("2"))
                            .one(txn)
                            .await?
                            .is_some();
                        if !alive {
                            return Err(ServiceError::not_found(&crate::tr!(
                                "error.web_hook.not_found"
                            )));
                        }
                        return Err(ServiceError::conflict(&crate::tr!(
                            "error.web_hook.conflict"
                        )));
                    }
                    Ok(())
                })
            })
            .await
            .map_err(|e| match e {
                sea_orm::TransactionError::Transaction(se) => se,
                sea_orm::TransactionError::Connection(db_err) => {
                    tracing::error!(error = %db_err, "WebHook 启停事务连接错误");
                    ServiceError::internal(&crate::tr!("error.common.tx_failed"))
                }
            })
    }

    // ==================== 出站投递 ====================

    /// 构建出站请求体（json / form-urlencoded）
    ///
    /// `None` = 载荷序列化不出来 ⇒ **本次投递不得发出**，由调用方 [`Self::deliver`] 在任何
    /// 落库之前上抛。此前这里折成 `"{}"`，一次失败会同时造出两件不可逆的事：
    /// ① 向目标地址真的投递了一个 `{}` 事件（接收方按"发生了但内容为空"处理，
    ///    外部系统可能据此改状态——出站事实一旦发出就不能收回）；
    /// ② `sys_web_hook_log.payload` 里存下 `"{}"`，留痕与真实事件内容**逐字段自洽**，
    ///    事后无人能从审计面看出这条不是真载荷（AGENTS「派生记录的成立前提不得只在注释里声明」）。
    /// 可达性按实说：入参是 `serde_json::Value`，而 `Value` 装不下 NaN、也没有非字符串键的
    /// map ⇒ 序列化结构上不会失败，所以这是一条"到不了但必须点名"的分支（㉜(a)）；
    /// 通道按站点 WARN 交回 `None`，本函数把它如实上抛，而不是就地编一个空载荷。
    fn build_body(&self, hook: &SysWebHookModel, payload: &serde_json::Value) -> Option<String> {
        if hook.content_type == "form-urlencoded" {
            // 表单路径不经过 JSON 文本序列化（`flatten_json_to_form` 自己逐标量转串、
            // 结构上没有失败出口），因此只有 json 档需要走序列化通道。
            return Some(flatten_json_to_form(payload));
        }
        crate::common::json_text::to_json_text_opt(payload, "webhook_outbound_body")
    }

    /// 执行一次出站投递并写入 sys_web_hook_log
    ///
    /// 说明：SSRF 校验仅在保存回调时执行；投递阶段直连目标（由带外调度触发，非用户可改地址）。
    /// `source` 写入 `sys_web_hook_log.source`（'test'=手动测试发送，'dispatch'=事件派发，
    /// 'retry'=失败重试；NULL 兼容存量口径）。
    pub async fn deliver(
        &self,
        hook: &SysWebHookModel,
        event_type: &str,
        payload: &serde_json::Value,
        source: Option<&str>,
    ) -> Result<DeliveryResult, ServiceError> {
        let body = match self.build_body(hook, payload) {
            Some(body) => body,
            None => {
                // 在插入日志行**之前**上抛：先落 `status="0"`（处理中）再失败，
                // 会留下一条永不推进的行——重试队列每轮都把它当"进行中"跳过，
                // 管理端则永远显示"投递中"。这里没有任何已提交的外部事实需要收尾。
                return Err(ServiceError::internal(&crate::tr!(
                    "error.common.process_failed"
                )));
            }
        };
        self.deliver_body(hook, event_type, &body, source).await
    }

    /// 按**已构造好的 body 原文**执行一次出站投递（deliver 与 retry_logs 共用的唯一出站通道）。
    ///
    /// b216：拆出这一层是为了让重试能"原样重发"——此前 retry_logs 把 log.payload（投递体
    /// 文本）反序列化回 `Value` 再交给 deliver 重建 body，对 form-urlencoded（存的是
    /// `a=1&b=2` 而非 JSON）与超长截断体必然解析失败，而 `.ok().unwrap_or_else(空壳)` 把失败
    /// 折叠成 `{"event":…,"note":"retry"}`：向外部系统发出**丢失全部业务字段的空壳事件**，
    /// 且 content_type 硬编码 json、接口仍报成功。出站事实不可撤回，静默空壳与
    /// sys_msg_service 已治理的"空参数短信"同族（存 Value + 失败上抛 + 三态）。
    /// 这里让 body 原文直达出站，签名按原 body 重算，content_type 由调用方按真实配置传入，
    /// 从结构上消除"序列化产物反推原始载荷"的降级链。
    ///
    /// b658：默认初始重试元数据（0 次已试；业务派发上限 3，手动测试上限 0 不自动重试）。
    async fn deliver_body(
        &self,
        hook: &SysWebHookModel,
        event_type: &str,
        body: &str,
        source: Option<&str>,
    ) -> Result<DeliveryResult, ServiceError> {
        let max_retry_count = if source == Some(LOG_SOURCE_TEST) {
            0
        } else {
            DEFAULT_MAX_RETRY_COUNT
        };
        self.deliver_body_with_retry(hook, event_type, body, source, 0, max_retry_count)
            .await
    }

    /// b658：按已构造 body 执行出站投递并落一条新日志行（含自动重试链元数据）。
    ///
    /// `retry_count`/`max_retry_count` 由调用方传入：首次投递为 0 / 默认上限；
    /// 手动重试子行为 `parent.retry_count + 1` / `parent.max_retry_count`。
    async fn deliver_body_with_retry(
        &self,
        hook: &SysWebHookModel,
        event_type: &str,
        body: &str,
        source: Option<&str>,
        retry_count: i32,
        max_retry_count: i32,
    ) -> Result<DeliveryResult, ServiceError> {
        // b345：把 16 permits 的出站闸收敛到**唯一出站构造点**。此前 dispatch_event /
        // 事件目录两处各自取闸，而手动测试发送、事件样例发送、失败重试三条链路直接调
        // 本函数绕闸——AGENTS A.2 承诺的"WebHook 投递 16 permits（排队）"对那三条
        // 从来不成立，两个管理员同时重试两批即可各自并发打爆接收方。
        // 必须在**落日志行之前**取闸：闸关闭时若先插 status='0' 行再跳过投递，
        // 那行会永久停在"进行中"（b272 同型死信）。关门只返回 Err、不留半截行。
        let _permit = match acquire_webhook_delivery_permit().await {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(
                    hook_id = hook.id,
                    event = %event_type,
                    "WebHook 投递闸已关闭，跳过本次出站投递"
                );
                return Err(e);
            }
        };

        let now = crate::common::datetime::now_naive();
        let payload_truncated = body.len() > MAX_PAYLOAD_BYTES;
        let source_is_test = source == Some(LOG_SOURCE_TEST);
        let log_am = SysWebHookLogActiveModel {
            // 运行期产物：归该 WebHook 配置所属租户（可能由事件分发/重试异步触发，无操作者上下文）
            tenant_id: Set(hook.tenant_id),
            hook_id: Set(Some(hook.id)),
            hook_name: Set(Some(hook.hook_name.clone())),
            event_type: Set(event_type.to_string()),
            target_url: Set(hook.target_url.clone()),
            payload: Set(Some(truncate_utf8(body, MAX_PAYLOAD_BYTES))),
            status: Set("0".to_string()), // 0=处理中/成功，1=失败
            status_code: Set(None),
            retry_count: Set(retry_count),
            max_retry_count: Set(max_retry_count),
            next_retry_time: Set(None),
            payload_truncated: Set(payload_truncated),
            dead_letter: Set(false),
            response: Set(None),
            error_msg: Set(None),
            cost_ms: Set(0),
            source: Set(source.map(|s| s.to_string())),
            create_time: Set(Some(now)),
            ..Default::default()
        };
        let saved = self.log_repo.insert(log_am).await?;
        let log_id = saved.id;

        // 真正出站：首次投递与自动重试共用 `send_outbound` 单一实现。
        // 构造请求失败/传输失败也归入失败终态（照常回填），绝不提前 return 留卡死行。
        let outcome = self.send_outbound(hook, event_type, body).await;
        let is_ok = outcome.stored_status == "0";
        let schedule = if is_ok {
            RetrySchedule {
                next_retry_time: None,
                dead_letter: false,
            }
        } else {
            schedule_after_failure(
                now,
                retry_count,
                max_retry_count,
                payload_truncated,
                source_is_test,
            )
        };
        let completion_error = if !is_ok && payload_truncated && !source_is_test {
            Some(format!(
                "{}；落库载荷超过 {} 字节上限已截断，禁止原样重发",
                outcome
                    .error_msg
                    .clone()
                    .unwrap_or_else(|| "投递失败".to_string()),
                MAX_PAYLOAD_BYTES
            ))
        } else {
            outcome.error_msg.clone()
        };
        let completion = LogCompletion {
            status: outcome.stored_status,
            status_code: outcome.status_code,
            response: outcome.response.clone(),
            error_msg: completion_error,
            cost_ms: outcome.cost_ms,
            retry_count,
            next_retry_time: schedule.next_retry_time,
            dead_letter: schedule.dead_letter,
        };

        // 回填结果。b272：回填失败先重试一次（DB 抖动多为瞬时）——重试仍失败才上抛。
        // 卡死在"进行中"的数据面后果由 webhookStaleConverge 每日任务兜底收敛为失败终态。
        let finish_result = match self
            .log_repo
            .finish_log_with_retry(log_id, completion.clone())
            .await
        {
            Ok(r) => Ok(r),
            Err(first) => {
                tracing::warn!(
                    log_id,
                    error = %first,
                    "WebHook 投递日志回填失败，立即重试一次"
                );
                self.log_repo
                    .finish_log_with_retry(log_id, completion)
                    .await
                    .map_err(|second| {
                        tracing::error!(
                            log_id,
                            error = %second,
                            "WebHook 投递日志回填重试仍失败：该行将停留「进行中」\
                             （webhookStaleConverge 每日任务会把超时在途行收敛为失败终态）"
                        );
                        second
                    })
            }
        };
        finish_result?;

        // b72（AGENTS #4 组件级指标内建）：出站投递的请求数/耗时/结局在**唯一一处**记录。
        // 注意 finish_log 失败走 `?` 提前返回、不计入本指标——那是"审计写入故障"而非
        // "出站投递故障"，混记会让 webhook 健康度被 DB 抖动冒充（口径失真比缺指标更糟）。
        self.record_webhook_outcome(&outcome);
        if schedule.dead_letter {
            crate::observability::metrics::MetricsRegistry::global()
                .record_notify_channel_dead_letter("webhook");
        }

        Ok(DeliveryResult {
            ok: is_ok,
            status_code: outcome.status_code.unwrap_or(0),
            response: outcome.response.unwrap_or_default(),
            error: outcome.error_msg,
            cost_ms: outcome.cost_ms as u64,
            log_id,
        })
    }

    /// b658：执行一次 HTTP 出站（SSRF 投递期守卫 + 签名 + 超时 + 响应体截断），
    /// 不含并发闸/落库/回填，首次投递与自动重试共用这一份实现。
    async fn send_outbound(
        &self,
        hook: &SysWebHookModel,
        event_type: &str,
        body: &str,
    ) -> OutboundOutcome {
        let start = Instant::now();
        let timeout =
            Duration::from_secs(hook.timeout_secs.clamp(1, MAX_TIMEOUT_SECS as i32) as u64);

        // 出站请求。构造请求本身就需要客户端，所以缺客户端时**在这一条语句里**就归入
        // "传输失败"终态（Err(String) ⇒ stored_status=1 + error_msg），由调用方回填。
        // 也不 panic：宿主没有系统信任库是运维事实，不是编程错误
        // （构造与内嵌根证书回落见 [`crate::common::outbound_client`]）。
        //
        // b399：**投递期 DNS 守卫**（与 SMS/IM provider、ACME/events 推送同族的"发送时判"，
        // 判据取 webhook 自己的严格档 [`ssrf::validate_host_resolution`]——与配置时
        // `validate_target_url` 同一函数，口径单一）。配置时只判一次，而本表是**租户可配**
        // 出站面：租户管理员可在配置通过后把域名重新指向回环/内网/元数据地址（DNS
        // rebinding TOCTOU），投递期的响应体还会截断存库、推送记录页租户可见 ⇒ 完整
        // SSRF 读原语。IP 字面量跳过解析检查：配置时静态层已按 `is_blocked_ip` 拒绝，
        // 字面量不存在"重新解析"，rebinding 只能经域名发生（与 `guard_gateway_url` 对
        // IP 字面量的既有口径一致，本机回环 listener 测试也因此照常可用）。拦截落
        // "传输失败"终态（与构建失败同桶，b191：不得提前 return 卡"进行中"）；**被拦的
        // 尝试本身是安全审计事实**，必须留痕可见而非静默跳过，error_msg 明示拦截原因。
        let preflight_err: Option<String> = match url::Url::parse(&hook.target_url) {
            // 解析不了的 URL 交给既有构建失败路径报"构建失败"（b191 终态，语义更准确）：
            // 守卫只管 DNS 层——发不出去的 URL 本就没有 rebinding 面。
            Err(_) => None,
            Ok(u) => {
                // IPv6 字面量在 host_str() 里带方括号，`"[::1]".parse::<IpAddr>()` 会失败
                // ⇒ 必须用 host() 枚举判字面量（ssrf::may_follow_redirect 同源教训），
                // 否则 IPv6 字面量误入解析分支被 fail-closed 拒绝。
                let ip_literal = matches!(u.host(), Some(url::Host::Ipv4(_) | url::Host::Ipv6(_)));
                if ip_literal {
                    None
                } else {
                    let host = u.host_str().unwrap_or_default();
                    let port = u.port_or_known_default().unwrap_or(80);
                    ssrf::validate_host_resolution(host, port)
                        .await
                        .err()
                        .map(|e| format!("WebHook 投递期 SSRF 守卫拦截：{e}"))
                }
            }
        };
        let resp: Result<reqwest::Response, String> = match self.http.as_ref() {
            None => Err("WebHook 出站不可用：宿主缺少系统信任库且内嵌根证书不可用".to_string()),
            Some(http) => {
                if let Some(pe) = &preflight_err {
                    Err(pe.clone())
                } else {
                    let mut builder = http
                        .post(&hook.target_url)
                        .timeout(timeout)
                        .header("content-type", content_type_header(&hook.content_type))
                        .header("user-agent", "stepby-webhook/1.0")
                        .header("X-Webhook-Event", event_type);
                    // G-14：EncryptedString 读取已自动 unseal，直接取明文签名
                    let signature = sign_payload(
                        hook.secret
                            .as_ref()
                            .map(|e| e.0.as_str())
                            .unwrap_or_default(),
                        body,
                    );
                    if !signature.is_empty() {
                        builder =
                            builder.header("X-Webhook-Signature", format!("sha256={}", signature));
                    }
                    // b191：`.build()?` 曾在日志行 insert 之后把 ServiceError 直接上抛，
                    // 跳过 finish_log + record_outbound ⇒ 该行永久卡 status="0"（进行中）、重试队列
                    // 每轮跳过、管理端永远显示"投递中"，且出站指标漏记一次失败。构建失败（多为
                    // target_url 非法）与 execute 失败同属"传输失败"终态：映射成 Err(String) 融入
                    // resp，照常走下面统一的 finish_log + 指标，绝不提前 return。
                    match builder.body(body.to_string()).build() {
                        Ok(req) => http.execute(req).await.map_err(|e| e.to_string()),
                        Err(e) => Err(format!("WebHook 出站请求构建失败: {e}")),
                    }
                }
            }
        };

        let (stored_status, status_code, response, error_msg) = match resp {
            Ok(r) => {
                let code = r.status().as_u16() as i32;
                // b276：只读前 MAX_STORED_RESPONSE_BYTES 字节进内存——原来的 r.text()
                // 先把完整响应体读进内存再 truncate，8KiB 的存库上限是假防。
                // 复用出站响应体流式读取单一事实源。
                let txt = match crate::common::outbound_error_body::read_capped_bytes(
                    r,
                    MAX_STORED_RESPONSE_BYTES,
                )
                .await
                {
                    Ok((buf, _total)) => {
                        truncate_utf8(&String::from_utf8_lossy(&buf), MAX_STORED_RESPONSE_BYTES)
                    }
                    Err(e) => format!("(读取响应体失败: {e})"),
                };
                let ok = (200..300).contains(&code);
                (
                    if ok { "0" } else { "1" },
                    Some(code),
                    Some(txt),
                    if ok {
                        None
                    } else {
                        Some(format!("HTTP {}", code))
                    },
                )
            }
            Err(e) => ("1", None, Some(String::new()), Some(e)),
        };
        let cost_ms = start.elapsed().as_millis() as i32;
        OutboundOutcome {
            stored_status,
            status_code,
            response,
            error_msg,
            cost_ms,
        }
    }

    /// b658：记录 WebHook 出站指标（首次投递与自动重试共用，唯一口径）。
    fn record_webhook_outcome(&self, outcome: &OutboundOutcome) {
        let ok = outcome.stored_status == "0";
        let metrics = crate::observability::metrics::MetricsRegistry::global();
        metrics.record_outbound(
            "webhook",
            if ok { "ok" } else { "error" },
            outcome.cost_ms as f64 / 1000.0,
        );
        // b659：WebHook 作为通知渠道之一，与消息渠道共用健康/连续失败/失败率告警口径
        // （固定 channel_type="webhook"，不带 hook id/URL/响应原文，避免基数与信息泄漏）。
        metrics.record_notify_channel_delivery("webhook", ok);
    }

    /// 手动测试推送（同步投递并返回结果；不要求回调已保存）
    pub async fn test_hook(
        &self,
        id: i64,
        dto: WebHookTestDto,
        operator_tid: i64,
    ) -> Result<DeliveryResult, ServiceError> {
        let hook = self.get_by_id(id, operator_tid).await?;
        let event_type = dto
            .event_type
            .unwrap_or_else(|| EVENT_LOGIN_SUCCESS.to_string());
        let payload = dto
            .payload
            .unwrap_or_else(|| serde_json::json!({ "event": event_type, "ts": "test" }));
        // 与配置订阅无关：测试总是尝试投递
        self.deliver(&hook, &event_type, &payload, Some(LOG_SOURCE_TEST))
            .await
    }

    // ==================== 事件分发 ====================

    /// 分发事件到所有启用且订阅匹配的回调（火后即忘；方案 C 收敛后的派发入口）
    ///
    /// 对于每个命中回调 spawn 一个独立任务投递，互不阻塞调用方（如登录请求）。
    /// 投递失败仅落库 + 日志，不向上抛错，保证事件分发绝不阻断主链路。
    ///
    /// 多租户（后台批量任务硬约束）：启用回调**按租户分组**加载，**仅**投递与事件
    /// 同租户（`tenant_id`）的回调组，并在 payload 注入 `tenantId`，严禁跨租户触达
    /// （A 租户事件不得推给 B 租户 WebHook）。
    ///
    /// 方案 C（订阅双轨合并）：匹配口径收敛为 `subscribed_events` 列（旧
    /// `event_types` 口径退役）——入参事件名先经 [`map_legacy_event_key`] 映射
    /// （`login_success` → `login.success` 等目录键；映射表外事件如 `scim_*`
    /// 原样保留），再用 [`hook_matches_subscribed`] 匹配（NULL/空 = 订阅全部，
    /// 兼容存量行为；数据收敛迁移 m20261003_000004 已把存量订阅改写为新列）。
    pub fn dispatch_event(&self, event_type: &str, payload: serde_json::Value, tenant_id: i64) {
        let hook_repo = self.hook_repo.clone();
        let db = self.db.clone();
        // 客户端整体不可用 ⇒ 本次派发一条都不出。记 `rejected`（未发起出站）而不是 `error`
        // （发了但失败），与 ai 闸门的口径一致：把"没尝试"混进"尝试失败"会虚增出站故障率。
        let Some(http) = self.http.clone() else {
            tracing::error!("webhook 出站不可用，本次事件不派发: event={event_type}");
            crate::observability::metrics::MetricsRegistry::global()
                .record_outbound("webhook", "rejected", 0.0);
            return;
        };
        let http = Arc::new(http);
        let event_type = event_type.to_string();

        // 派发主体走统一后台任务范式（超时 + panic 隔离 + 失败留痕计数）。
        // 预算只覆盖"查启用回调 + fan-out"这段，不含出站投递本身：
        // 投递的超时由每条回调自己的 `timeout_secs`（clamp MAX_TIMEOUT_SECS）负责，见下方内层任务。
        tokio::spawn(crate::common::background::run_tracked(
            "webhook_dispatch",
            crate::common::background::LIGHT_DB_BUDGET,
            Some(crate::observability::metrics::MetricsRegistry::global()),
            async move {
                // 先按租户分组加载启用回调，再仅取事件所属租户组并在内存中过滤匹配事件
                let groups = match hook_repo.find_all_enabled().await {
                    Ok(g) => g,
                    Err(e) => {
                        tracing::warn!(event = %event_type, error = %e, "WebHook 事件分发：加载启用回调失败");
                        // b475：加载失败 = 本次没发出任何出站请求，与"客户端不可用"同属
                        // `rejected`（未尝试），计入 /metrics 才能从"事件根本没派发"里看出故障
                        crate::observability::metrics::MetricsRegistry::global()
                            .record_outbound("webhook", "rejected", 0.0);
                        return;
                    }
                };
                // 方案 C：存量事件名映射为目录键（映射表外原样），统一按 subscribed_events 匹配
                // 租户口径：与 emit 共用 filter_groups_by_tenant（单一事实源，防口径漂移）
                let mapped = map_legacy_event_key(&event_type).to_string();
                let matched: Vec<_> = filter_groups_by_tenant(groups, tenant_id)
                    .into_iter()
                    .filter(|h| hook_matches_subscribed(h.subscribed_events.as_deref(), &mapped))
                    .collect();
                if matched.is_empty() {
                    return;
                }
                // 事件 payload 注入租户上下文，接收方据此判定归属
                let payload = {
                    let mut p = payload;
                    if let serde_json::Value::Object(ref mut m) = p {
                        m.insert("tenantId".to_string(), serde_json::json!(tenant_id));
                    }
                    p
                };
                for hook in matched {
                    let hc = http.clone();
                    let db2 = db.clone();
                    // 投递事件名统一目录口径（方案 C）；映射表外事件 mapped == 原样，scim 等无损
                    let event_type = mapped.clone();
                    let payload = payload.clone();
                    // 投递任务**有意不走** `background::spawn_tracked`：其超时由每条回调自身的
                    // `timeout_secs`（clamp `MAX_TIMEOUT_SECS`）负责，套固定预算会误杀慢回调；
                    // 结局已落 `web_hook_log` 审计 + `deliver_body()` 内记录
                    // `stepby_outbound_requests_total{component="webhook"}`；16 permits 的
                    // 出站闸已收敛到 `deliver_body()` 唯一构造点（b345），panic 时许可随
                    // 任务栈展开自动归还（不泄漏闸门）。
                    // （豁免登记见 `handler/fail_closed_guard.rs::background_tasks_use_shared_helper`）
                    tokio::spawn(async move {
                        // 新建一个与 Service 等价的投递器（复用同一 http 客户端与 DB）
                        let svc = SysWebHookService::with_shared(db2, hc);
                        if let Err(e) = svc
                            .deliver(&hook, &event_type, &payload, Some(LOG_SOURCE_DISPATCH))
                            .await
                        {
                            tracing::warn!(
                                hook_id = hook.id,
                                event = %event_type,
                                error = %e,
                                "WebHook 出站投递失败"
                            );
                        }
                    });
                }
            },
        ));
    }

    /// 事件目录派发（subscribed_events 口径；火后即忘，供 [`emit_event`] 调用）
    ///
    /// 与 [`Self::dispatch_event`] 的差异：emit 直接收目录 `event_key`，无旧事件名
    /// 映射步骤；两者匹配口径已统一为 [`hook_matches_subscribed`]（方案 C）。
    ///
    /// P0 跨租户泄漏修复：`tenant_id` 为事件所属租户（由 [`emit_event`] 调用点从
    /// 操作者/事件主体上下文取得）。启用回调经 [`filter_groups_by_tenant`] **仅保留
    /// 与事件同租户的回调**，与 dispatch_event 严格同口径（共用同一过滤实现）——
    /// 严禁跨租户触达（A 租户事件不得推给 B 租户 WebHook）。
    ///
    /// 派发链路：加载启用回调 → 同租户过滤 → `subscribed_events` 过滤
    /// （NULL/空 = 订阅全部）→ 逐回调 spawn 真实出站投递（含 HMAC 签名）
    /// → 失败仅留痕（web_hook_log）。
    fn emit(&self, event_key: &str, payload: serde_json::Value, tenant_id: i64) {
        let hook_repo = self.hook_repo.clone();
        let db = self.db.clone();
        let Some(http) = self.http.clone() else {
            tracing::error!("webhook 出站不可用，本次事件不投递: event={event_key}");
            crate::observability::metrics::MetricsRegistry::global()
                .record_outbound("webhook", "rejected", 0.0);
            return;
        };
        let http = Arc::new(http);
        let event_key = event_key.to_string();

        // 与 dispatch_event 同范式（超时 + panic 隔离 + 失败留痕计数），共用 LIGHT_DB_BUDGET；
        // 内层出站投递的超时由每条回调自己的 `timeout_secs` 负责，不在本预算内
        tokio::spawn(crate::common::background::run_tracked(
            "webhook_emit",
            crate::common::background::LIGHT_DB_BUDGET,
            Some(crate::observability::metrics::MetricsRegistry::global()),
            async move {
                let groups = match hook_repo.find_all_enabled().await {
                    Ok(g) => g,
                    Err(e) => {
                        tracing::warn!(event = %event_key, error = %e, "WebHook 目录事件派发：加载启用回调失败");
                        // b475：同 dispatch_event，加载失败没出网 ⇒ 记 `rejected`
                        crate::observability::metrics::MetricsRegistry::global()
                            .record_outbound("webhook", "rejected", 0.0);
                        return;
                    }
                };
                // 租户口径：先与 dispatch_event 共用 filter_groups_by_tenant 精确同租户过滤，
                // 再取订阅了该 event_key 的启用回调（subscribed_events 空豁免）
                let matched: Vec<_> = filter_groups_by_tenant(groups, tenant_id)
                    .into_iter()
                    .filter(|h| hook_matches_subscribed(h.subscribed_events.as_deref(), &event_key))
                    .collect();
                if matched.is_empty() {
                    return;
                }
                for hook in matched {
                    let hc = http.clone();
                    let db2 = db.clone();
                    let event_key = event_key.clone();
                    let payload = payload.clone();
                    // 同 dispatch_event 内层投递的豁免理由；出站闸已收敛到
                    // `deliver_body()` 唯一构造点（b345），两条派发轨道与手动发送/重试
                    // 现在共用同一份上限，不再各取一次。
                    tokio::spawn(async move {
                        let svc = SysWebHookService::with_shared(db2, hc);
                        if let Err(e) = svc
                            .deliver(&hook, &event_key, &payload, Some(LOG_SOURCE_DISPATCH))
                            .await
                        {
                            tracing::warn!(
                                hook_id = hook.id,
                                event = %event_key,
                                error = %e,
                                "WebHook 目录事件出站投递失败"
                            );
                        }
                    });
                }
            },
        ));
    }

    /// 用共享 http 客户端构造投递器（供事件分发内部使用）。
    /// 只走 `deliver`（每事件投一次、无重试去重语义），不进 `retry_logs` 的互斥闸；
    /// store 从同一 db 起一个 local 视图即可——该投递器不调用带闸的重试路径。
    fn with_shared(db: DatabaseConnection, http: Arc<reqwest::Client>) -> Self {
        let store: Arc<dyn crate::shared_store::SharedStore> = Arc::new(
            crate::shared_store::local_store::LocalStore::new(db.clone()),
        );
        Self {
            hook_repo: SysWebHookRepository::new(db.clone()),
            log_repo: SysWebHookLogRepository::new(db.clone()),
            event_repo: SysWebhookEventRepository::new(db.clone()),
            http: Some((*http).clone()),
            tenant_service: crate::service::sys_tenant_service::SysTenantService::new(
                db.clone(),
                store.clone(),
            ),
            db,
            store,
        }
    }

    // ==================== 外部依赖探活（AGENTS #5，被动口径） ====================

    /// 启用回调数（`/health` 探针用；口径同事件派发扫描）
    pub async fn count_enabled_hooks(&self) -> Result<u64, sea_orm::DbErr> {
        self.hook_repo.count_enabled().await
    }

    /// `since` 之后的**失败**投递留痕条数（`/health` 探针的被动健康信号）。
    ///
    /// 探针绝不对回调目标发起真实 POST：那等于用免鉴权公开端点驱动任意出站请求
    /// （SSRF 面 + 骚扰使用者接收端）。投递健康一律以 `web_hook_log` 事实为准。
    pub async fn count_failed_deliveries_since(
        &self,
        since: chrono::NaiveDateTime,
    ) -> Result<u64, sea_orm::DbErr> {
        self.log_repo.count_by_status_since("1", since).await
    }

    // ==================== 推送记录管理 ====================

    /// 分页查询推送记录（operator_tid 用于租户过滤：租户管理员仅见本租户）
    pub async fn list_logs(
        &self,
        query: WebHookLogQueryDto,
        operator_tid: i64,
    ) -> Result<(Vec<SysWebHookLogModel>, u64), ServiceError> {
        let page = PageDomain::from(&query);
        let offset = page.offset();
        let limit = page.limit();
        // 动态排序：白名单命中才生效，未命中/缺省由 repository 回退默认排序
        let sort = page.order_by_column.as_deref().and_then(|prop| {
            sort::resolve_column::<crate::entity::sys_web_hook_log::Entity>(
                prop,
                WEB_HOOK_LOG_SORTABLE_COLUMNS,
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
        self.log_repo
            .find_page_filtered(
                offset,
                limit,
                query.hook_id,
                query.event_type.as_deref(),
                query.status.as_deref(),
                query.dead_letter,
                begin_time,
                end_time,
                crate::common::tenant::tenant_scope(operator_tid),
                sort,
            )
            .await
            .map_err(ServiceError::from)
    }

    /// 导出全量推送记录（b228）：与 `list_logs` 同过滤/排序/时间/租户口径，但绕过
    /// `PageDomain::limit()` 的 100 行钳制，按 `EXPORT_MAX_ROWS` 取全量。
    ///
    /// 与 [`Self::export_hooks`] 同时修：此前两处导出都把 `EXPORT_MAX_ROWS` 喂给分页
    /// `list`，实际仍被钳到 100 行静默残缺。时间范围必须在此重新解析（与 list_logs
    /// 同源 `parse_query_date`），否则导出会忽略用户选的时间窗。
    pub async fn export_logs(
        &self,
        query: WebHookLogQueryDto,
        operator_tid: i64,
    ) -> Result<Vec<SysWebHookLogModel>, ServiceError> {
        let page = PageDomain::from(&query);
        let sort = page.order_by_column.as_deref().and_then(|prop| {
            sort::resolve_column::<crate::entity::sys_web_hook_log::Entity>(
                prop,
                WEB_HOOK_LOG_SORTABLE_COLUMNS,
            )
            .map(|col| SortOrder::new(col, sort::parse_direction(page.is_asc.as_deref())))
        });
        let __time_range = crate::common::datetime::parse_query_range(
            query.begin_time.as_deref(),
            query.end_time.as_deref(),
        )?;
        let begin_time = __time_range.begin;
        let end_time = __time_range.end;
        let (rows, _) = self
            .log_repo
            .find_page_filtered(
                0,
                crate::common::page::EXPORT_MAX_ROWS,
                query.hook_id,
                query.event_type.as_deref(),
                query.status.as_deref(),
                query.dead_letter,
                begin_time,
                end_time,
                crate::common::tenant::tenant_scope(operator_tid),
                sort,
            )
            .await
            .map_err(ServiceError::from)?;
        Ok(rows)
    }

    /// b661：按筛选条件批量重放待人工处理死信（单次受硬上限约束）。
    ///
    /// 与列表/导出共用 `tenant_scope` 与时间解析；只选 `status='1' AND dead_letter=true
    /// AND payload_truncated=false` 的行。逐条进入人工重试同一实现（写闸互斥 + 子行审计），
    /// 并在写闸内重读死信标记，防止并发/重复提交让已接管死信被再次投递。
    pub async fn replay_dead_letters(
        &self,
        query: WebHookDeadLetterReplayDto,
        operator_tid: i64,
    ) -> Result<DeadLetterReplayResult, ServiceError> {
        let limit = query.limit.unwrap_or(DEAD_LETTER_REPLAY_DEFAULT_LIMIT);
        if limit == 0 || limit > DEAD_LETTER_REPLAY_MAX_LIMIT {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.web_hook.dead_letter_limit_invalid",
                max = DEAD_LETTER_REPLAY_MAX_LIMIT
            )));
        }
        let range = crate::common::datetime::parse_query_range(
            query.begin_time.as_deref(),
            query.end_time.as_deref(),
        )?;
        let ids = self
            .log_repo
            .find_dead_letter_ids_filtered(
                query.hook_id,
                query.event_type.as_deref(),
                range.begin,
                range.end,
                crate::common::tenant::tenant_scope(operator_tid),
                u64::from(limit),
            )
            .await?;
        if ids.is_empty() {
            return Ok(DeadLetterReplayResult {
                selected: 0,
                succeeded: 0,
                failed: 0,
                skipped: 0,
            });
        }
        let selected = ids.len();
        let report = self.retry_logs_report(ids, operator_tid, true).await?;
        Ok(DeadLetterReplayResult {
            selected,
            succeeded: report.succeeded,
            failed: report.failed,
            skipped: report.skipped,
        })
    }

    /// 根据 id 查询推送记录详情（跨租户按主键访问 → 403）
    pub async fn get_log_by_id(
        &self,
        id: i64,
        operator_tid: i64,
    ) -> Result<SysWebHookLogModel, ServiceError> {
        let model =
            self.log_repo.find_by_id(id).await?.ok_or_else(|| {
                ServiceError::not_found(&crate::tr!("error.web_hook.log_not_found"))
            })?;
        if !crate::common::tenant::tenant_allowed(operator_tid, model.tenant_id) {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }
        Ok(model)
    }

    /// 删除推送记录
    pub async fn remove_logs(&self, ids: Vec<i64>, operator_tid: i64) -> Result<(), ServiceError> {
        if ids.is_empty() {
            return Ok(());
        }
        let existing = self.log_repo.find_by_ids(&ids).await?;
        // 越权防护：租户管理员不得跨租户删除推送记录
        if existing
            .iter()
            .any(|l| !crate::common::tenant::tenant_allowed(operator_tid, l.tenant_id))
        {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }
        self.log_repo
            .delete_by_ids(ids)
            .await
            .map(|_| ())
            .map_err(ServiceError::from)
    }

    /// 清空推送记录（按保留期：先清理超期，再清剩余；operator_tid 决定租户范围）
    ///
    /// b398：保留段天数改由调用方传入（`[sys_log].web_hook_log_retention_days`）——
    /// 与每日清理轮共用同一配置键（唯一事实源）。此前本方法读服务内遮蔽常量
    /// `LOG_RETENTION_DAYS = 30`，与 constants 同名常量（90）形成口径分裂隐患，
    /// 且管理员改配置后"每日清理"与"手动清空保留段"会按不同天数计算。
    pub async fn clean_logs(
        &self,
        operator_tid: i64,
        retention_days: i64,
    ) -> Result<(u64, u64), ServiceError> {
        let scope = crate::common::tenant::tenant_scope(operator_tid);
        let cutoff = crate::common::datetime::cutoff_days_ago(retention_days);
        // 两条 DELETE 同事务：任一失败整体回滚（旧实现各自提交，第二条失败时
        // 管理端看到"清理失败"而过期行已被删掉）
        self.log_repo
            .clean_retention_and_all(cutoff, scope)
            .await
            .map_err(ServiceError::from)
    }

    /// 卡死投递行收敛（b272，webhookStaleConverge 每日任务的入口）。
    ///
    /// 收敛阈值取 1 小时：出站投递超时上限 30 秒（MAX_TIMEOUT_SECS）+ 回填毫秒级，
    /// "进行中"超过 1 小时的行必然是回填丢失（finish_log 失败上抛 / 投递后进程中断），
    /// 不可能误伤真正在途的投递。收敛后行进入失败终态，管理端可见、可重试；
    /// error_msg 明示"出站事实可能已发生且结果未知"，不冒充确认失败。
    pub async fn converge_stale_in_flight(&self) -> Result<u64, ServiceError> {
        const STALE_CUTOFF_HOURS: i64 = 1;
        let cutoff =
            crate::common::datetime::now_naive() - chrono::Duration::hours(STALE_CUTOFF_HOURS);
        let msg = "投递结果回填丢失（进程中断或数据库故障）：出站请求可能已发出且结果未知，\
                   请人工核对外部系统后决定是否重发";
        let n = self
            .log_repo
            .converge_stale_in_flight(cutoff, msg)
            .await
            .map_err(ServiceError::from)?;
        Ok(n)
    }

    /// b658：自动重试调度入口（`webhook_retry_due` 内置任务每分钟调用）。
    ///
    /// 处理流程（全部 fail-closed）：
    /// 1. 取 Active 租户清单（含平台租户 0；读租户事实失败直接 Err，不回退不限制）；
    /// 2. 查 `status='1' AND next_retry_time <= now` 的到期行（仅在 Active 租户内，防停用租户饿死活租户）；
    /// 3. 逐行在 `webhook_retry_key(log_id)` 跨实例写闸内：重读行 → Active 门禁观测 →
    ///    载荷截断/回调停用检查 → CAS 认领租约 → `send_outbound` → 回填结果与下一次退避；
    /// 4. 自动重试成功置 `status='0'`；失败未耗尽继续排下一次；耗尽/不可投递置 `dead_letter=true`。
    pub async fn process_due_retries(
        &self,
        batch_limit: usize,
    ) -> Result<AutoRetryReport, ServiceError> {
        let mut report = AutoRetryReport::default();
        if batch_limit == 0 {
            return Ok(report);
        }
        let now = crate::common::datetime::now_naive();
        // b656/b657 同口径：Active 租户过滤在 SQL 层完成；读失败 Err 上抛（不得回退不限制）。
        let active_tenant_ids = self.tenant_service.active_tenant_ids().await?;
        let due = self
            .log_repo
            .find_due_retry(now, &active_tenant_ids, batch_limit as u64)
            .await?;
        if due.is_empty() {
            return Ok(report);
        }
        let hook_ids: Vec<i64> = due.iter().filter_map(|l| l.hook_id).collect();
        let hooks: std::collections::HashMap<i64, SysWebHookModel> = if hook_ids.is_empty() {
            Default::default()
        } else {
            self.hook_repo
                .find_by_ids(&hook_ids)
                .await?
                .into_iter()
                .map(|h| (h.id, h))
                .collect()
        };
        for log in due {
            let log_id = log.id;
            let hook = log.hook_id.and_then(|id| hooks.get(&id));
            match self.auto_retry_one(log, hook).await {
                Ok(AutoRetryOutcome::Succeeded) => {
                    report.attempted += 1;
                    report.succeeded += 1;
                }
                Ok(AutoRetryOutcome::Failed) => {
                    report.attempted += 1;
                    report.failed += 1;
                }
                Ok(AutoRetryOutcome::DeadLettered) => {
                    report.attempted += 1;
                    report.dead_lettered += 1;
                }
                Ok(AutoRetryOutcome::Stopped) => {
                    // 未真正出站（租户非 Active / 回调停用 / 载荷不可重发等）：
                    // 记入死信治理数，但不计入 attempted（避免把"没发"报成"重试过"）。
                    report.dead_lettered += 1;
                }
                Ok(AutoRetryOutcome::Skipped) => {
                    report.skipped += 1;
                }
                Err(e) => {
                    report.skipped += 1;
                    tracing::error!(
                        log_id,
                        error = %e,
                        "WebHook 自动重试单条处理失败（保留到期状态，下轮继续）"
                    );
                }
            }
        }
        Ok(report)
    }

    /// b658：自动重试单行（写闸内完成，返回本轮结局）。
    async fn auto_retry_one(
        &self,
        log: SysWebHookLogModel,
        hook: Option<&SysWebHookModel>,
    ) -> Result<AutoRetryOutcome, ServiceError> {
        let log_id = log.id;
        let hook_cloned = hook.cloned();
        let key = crate::common::write_guard::webhook_retry_key(log_id);
        let result = crate::common::write_guard::with_write_guard(
            &self.store,
            &key,
            WEBHOOK_RETRY_LOCK_TTL_SECS,
            || ServiceError::new(429, crate::tr!("error.common.concurrent_conflict")),
            async {
                // 重读：查询到现在的窗口内可能已被人工重试、删除或改期。
                let Some(current) = self.log_repo.find_by_id(log_id).await? else {
                    return Ok(AutoRetryOutcome::Skipped);
                };
                if current.status != "1" {
                    return Ok(AutoRetryOutcome::Skipped);
                }
                let now = crate::common::datetime::now_naive();
                let Some(due_at) = current.next_retry_time else {
                    return Ok(AutoRetryOutcome::Skipped);
                };
                if due_at > now {
                    return Ok(AutoRetryOutcome::Skipped);
                }
                // 单行门禁观测（b657 通道 WebhookRetry；后台跳过传 Skipped，HTTP 人工传 Rejected）。
                match self
                    .tenant_service
                    .ensure_tenant_active_observed(
                        crate::common::tenant::TenantGateChannel::WebhookRetry,
                        crate::common::tenant::TenantGateDecision::Skipped,
                        current.tenant_id,
                    )
                    .await
                {
                    Ok(()) => {}
                    Err(e) if e.code == 403 => {
                        let msg = format!(
                            "{}；目标租户当前非 Active，自动重试已停止（恢复后可人工重试）",
                            current.error_msg.clone().unwrap_or_default()
                        );
                        self.log_repo
                            .stop_auto_retry_as_dead_letter(
                                current.id,
                                current.retry_count,
                                Some(msg),
                            )
                            .await?;
                        return Ok(AutoRetryOutcome::Stopped);
                    }
                    Err(e) => return Err(e),
                }
                // 不可原样重发的终态：截断载荷 / 回调已删除 / 回调已停用 / 载荷缺失。
                let dead_reason: Option<String> = if current.payload_truncated {
                    Some(format!(
                        "{}；原载荷超过存储上限被截断，禁止原样重发",
                        current.error_msg.clone().unwrap_or_default()
                    ))
                } else {
                    match &hook_cloned {
                        None => Some(format!(
                            "{}；回调配置已删除，自动重试已停止",
                            current.error_msg.clone().unwrap_or_default()
                        )),
                        Some(h) if h.status != "0" => Some(format!(
                            "{}；回调配置已停用，自动重试已停止（重新启用后可人工重试）",
                            current.error_msg.clone().unwrap_or_default()
                        )),
                        Some(_) => None,
                    }
                };
                if let Some(msg) = dead_reason {
                    self.log_repo
                        .stop_auto_retry_as_dead_letter(current.id, current.retry_count, Some(msg))
                        .await?;
                    return Ok(AutoRetryOutcome::Stopped);
                }
                let h = hook_cloned.as_ref().expect("上方已排除 None 分支");
                let Some((body, content_type)) =
                    retry_body_from_log(current.payload.as_deref(), Some(&h.content_type))
                else {
                    let msg = format!(
                        "{}；原记录无 payload，无法原样重发",
                        current.error_msg.clone().unwrap_or_default()
                    );
                    self.log_repo
                        .stop_auto_retry_as_dead_letter(current.id, current.retry_count, Some(msg))
                        .await?;
                    return Ok(AutoRetryOutcome::Stopped);
                };
                let virtual_hook = SysWebHookModel {
                    // 投递归属沿用原记录租户，目标/密钥/超时取当前回调配置
                    tenant_id: current.tenant_id,
                    id: h.id,
                    hook_name: current
                        .hook_name
                        .clone()
                        .unwrap_or_else(|| h.hook_name.clone()),
                    event_types: String::new(),
                    subscribed_events: None,
                    target_url: h.target_url.clone(),
                    secret: h.secret.clone(),
                    content_type,
                    timeout_secs: h.timeout_secs,
                    status: "0".to_string(),
                    remark: None,
                    create_by: None,
                    create_time: None,
                    update_by: None,
                    update_time: None,
                    del_flag: "0".to_string(),
                };
                // 16 permits 出站闸仍走唯一构造点语义：先取闸再认领租约，闸关闭时不消耗租约。
                let Ok(_permit) = acquire_webhook_delivery_permit().await else {
                    tracing::warn!(log_id, "WebHook 自动重试闸已关闭，保留到期状态");
                    return Ok(AutoRetryOutcome::Skipped);
                };
                // CAS 认领：把 next_retry_time 置为租约截止时间；并发认领只有一个成功。
                let lease_until = now + chrono::Duration::seconds(WEBHOOK_AUTO_RETRY_LEASE_SECS);
                let claimed = self
                    .log_repo
                    .claim_due_retry(current.id, now, lease_until)
                    .await?;
                if claimed == 0 {
                    return Ok(AutoRetryOutcome::Skipped);
                }
                let outcome = self
                    .send_outbound(&virtual_hook, &current.event_type, &body)
                    .await;
                let is_ok = outcome.stored_status == "0";
                let new_retry_count = current.retry_count.saturating_add(1);
                let schedule = if is_ok {
                    RetrySchedule {
                        next_retry_time: None,
                        dead_letter: false,
                    }
                } else {
                    schedule_after_failure(
                        crate::common::datetime::now_naive(),
                        new_retry_count,
                        current.max_retry_count,
                        current.payload_truncated,
                        false,
                    )
                };
                let completion = LogCompletion {
                    status: outcome.stored_status,
                    status_code: outcome.status_code,
                    response: outcome.response.clone(),
                    error_msg: outcome.error_msg.clone(),
                    cost_ms: outcome.cost_ms,
                    retry_count: new_retry_count,
                    next_retry_time: schedule.next_retry_time,
                    dead_letter: schedule.dead_letter,
                };
                self.log_repo
                    .finish_log_with_retry(current.id, completion)
                    .await?;
                self.record_webhook_outcome(&outcome);
                if schedule.dead_letter {
                    crate::observability::metrics::MetricsRegistry::global()
                        .record_notify_channel_dead_letter("webhook");
                }
                if is_ok {
                    tracing::info!(
                        log_id,
                        retry_count = new_retry_count,
                        "WebHook 自动重试成功"
                    );
                    Ok(AutoRetryOutcome::Succeeded)
                } else if schedule.dead_letter {
                    tracing::warn!(
                        log_id,
                        retry_count = new_retry_count,
                        "WebHook 自动重试耗尽，进入死信（保留人工重试入口）"
                    );
                    Ok(AutoRetryOutcome::DeadLettered)
                } else {
                    tracing::warn!(
                        log_id,
                        retry_count = new_retry_count,
                        "WebHook 自动重试仍未成功，已安排下一次退避"
                    );
                    Ok(AutoRetryOutcome::Failed)
                }
            },
        )
        .await;
        match result {
            Ok(outcome) => Ok(outcome),
            Err(e) if e.code == 429 => Ok(AutoRetryOutcome::Skipped),
            Err(e) => Err(e),
        }
    }

    /// 重试失败记录（按已保存的 payload 重新投递到原目标）
    ///
    /// b658：手动重试生成一条新日志行（保留原失败行审计），子行继承重试序号与上限；
    /// 成功/失败回填后清空父行 `next_retry_time`（人工接管，避免自动调度重复投递）。
    /// `payload_truncated=true` 的行一律 fail-closed 跳过（截断体无法原样重发）。
    ///
    /// b661：批量死信重放复用同一实现（`only_dead_letter=true`），在写闸内重读
    /// `dead_letter` 标记并在接管时清除父行死信，保证重复/并发提交不会重复投递。
    pub async fn retry_logs(
        &self,
        ids: Vec<i64>,
        operator_tid: i64,
    ) -> Result<usize, ServiceError> {
        Ok(self
            .retry_logs_report(ids, operator_tid, false)
            .await?
            .succeeded)
    }

    /// 人工重试统一实现：`only_dead_letter` 仅允许批量死信重放使用（写闸内二次确认死信态）。
    pub async fn retry_logs_report(
        &self,
        ids: Vec<i64>,
        operator_tid: i64,
        only_dead_letter: bool,
    ) -> Result<RetryLogsReport, ServiceError> {
        if ids.is_empty() {
            return Ok(RetryLogsReport::default());
        }
        let failed = self.log_repo.find_failed_by_ids(&ids).await?;
        // 越权防护：租户管理员不得跨租户重试推送记录
        if failed
            .iter()
            .any(|l| !crate::common::tenant::tenant_allowed(operator_tid, l.tenant_id))
        {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }
        // b656：人工重试会真实再发一次 HTTP 出站；目标租户非 Active 时拒绝（与站内消息/
        // 报表订阅/导出订阅同一口径），平台代管也不能替停用/只读租户触发外发。
        let mut checked_tenants = std::collections::HashSet::new();
        for log in &failed {
            if checked_tenants.insert(log.tenant_id) {
                self.tenant_service
                    .ensure_tenant_active_observed(
                        crate::common::tenant::TenantGateChannel::WebhookRetry,
                        crate::common::tenant::TenantGateDecision::Rejected,
                        log.tenant_id,
                    )
                    .await?;
            }
        }
        // 未命中失败行（已成功/已删除/并发状态变化）计入跳过，保证 selected = 各项之和。
        let mut report = RetryLogsReport {
            skipped: ids.len().saturating_sub(failed.len()),
            ..Default::default()
        };
        let hook_ids: Vec<i64> = failed.iter().filter_map(|l| l.hook_id).collect();
        let hooks: std::collections::HashMap<i64, SysWebHookModel> = if hook_ids.is_empty() {
            Default::default()
        } else {
            self.hook_repo
                .find_by_ids(&hook_ids)
                .await?
                .into_iter()
                .map(|h| (h.id, h))
                .collect()
        };
        for log in failed {
            // b658：截断载荷无法原样重发（先于任何出站/写闸判定，fail-closed 跳过）。
            if log.payload_truncated {
                tracing::warn!(
                    retry_of_log = log.id,
                    "WebHook 重试跳过：原载荷已截断，禁止原样重发"
                );
                report.skipped += 1;
                continue;
            }
            let (hook_id, target_url, secret, hook_content_type, timeout_secs) =
                match log.hook_id.and_then(|id| hooks.get(&id)) {
                    Some(h) => (
                        h.id,
                        h.target_url.clone(),
                        h.secret.clone(),
                        Some(h.content_type.clone()),
                        h.timeout_secs,
                    ),
                    None => (
                        log.hook_id.unwrap_or(-1),
                        log.target_url.clone(),
                        None,
                        None,
                        10,
                    ),
                };
            let (body, content_type) =
                match retry_body_from_log(log.payload.as_deref(), hook_content_type.as_deref()) {
                    Some(v) => v,
                    None => {
                        tracing::warn!(
                            retry_of_log = log.id,
                            "WebHook 重试跳过：原记录无 payload，无法原样重发"
                        );
                        report.skipped += 1;
                        continue;
                    }
                };
            let child_source = if log.source.as_deref() == Some(LOG_SOURCE_TEST) {
                LOG_SOURCE_TEST
            } else {
                LOG_SOURCE_RETRY
            };
            let child_max_retry = if log.source.as_deref() == Some(LOG_SOURCE_TEST) {
                0
            } else {
                log.max_retry_count.max(0)
            };
            let child_retry_count = log.retry_count.saturating_add(1);
            let hook = SysWebHookModel {
                tenant_id: log.tenant_id,
                id: hook_id,
                hook_name: log.hook_name.clone().unwrap_or_default(),
                event_types: String::new(),
                subscribed_events: None,
                target_url,
                secret,
                content_type,
                timeout_secs,
                status: "0".to_string(),
                remark: None,
                create_by: None,
                create_time: None,
                update_by: None,
                update_time: None,
                del_flag: "0".to_string(),
            };
            let log_id = log.id;
            let key = crate::common::write_guard::webhook_retry_key(log_id);
            let deliver = crate::common::write_guard::with_write_guard(
                &self.store,
                &key,
                WEBHOOK_RETRY_LOCK_TTL_SECS,
                || ServiceError::new(429, crate::tr!("error.common.concurrent_conflict")),
                async {
                    if only_dead_letter {
                        // b661：写闸内重读死信态，防止与另一路批量/人工重放并发重复投递。
                        let still_dead = self
                            .log_repo
                            .find_by_id(log_id)
                            .await?
                            .map(|r| r.status == "1" && r.dead_letter && !r.payload_truncated)
                            .unwrap_or(false);
                        if !still_dead {
                            tracing::info!(
                                retry_of_log = log_id,
                                "WebHook 批量死信重放跳过：记录已不处于待处理死信态"
                            );
                            return Ok(ManualRetryOutcome::Skipped);
                        }
                    }
                    match self
                        .deliver_body_with_retry(
                            &hook,
                            &log.event_type,
                            &body,
                            Some(child_source),
                            child_retry_count,
                            child_max_retry,
                        )
                        .await
                    {
                        Ok(r) => {
                            // 人工已接管：清空父行自动重试排期并清除死信态，防止后续调度
                            // 或批量重放重复投递同一事件；失败态由新建子行承接。
                            self.log_repo.mark_manual_takeover(log_id).await?;
                            if r.ok {
                                Ok(ManualRetryOutcome::Succeeded)
                            } else {
                                tracing::warn!(
                                    retry_of_log = log_id,
                                    status_code = r.status_code,
                                    error = ?r.error,
                                    "WebHook 重试投递未成功"
                                );
                                Ok(ManualRetryOutcome::Failed)
                            }
                        }
                        Err(e) => {
                            tracing::warn!(retry_of_log = log_id, error = %e, "WebHook 重试投递异常");
                            Ok(ManualRetryOutcome::Failed)
                        }
                    }
                },
            )
            .await;
            match deliver {
                Ok(ManualRetryOutcome::Succeeded) => report.succeeded += 1,
                Ok(ManualRetryOutcome::Failed) => report.failed += 1,
                Ok(ManualRetryOutcome::Skipped) => report.skipped += 1,
                Err(e) if e.code == 429 => {
                    tracing::info!(
                        retry_of_log = log_id,
                        "WebHook 重试跳过：另一路正在重试同一条日志（跨实例互斥闸）"
                    );
                    report.skipped += 1;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(report)
    }

    // ==================== 事件目录 ====================

    /// 分页查询事件目录（过滤 + 动态排序白名单：event_key/name/enabled）
    pub async fn list_events(
        &self,
        query: WebhookEventQueryDto,
    ) -> Result<(Vec<WebhookEventVo>, u64), ServiceError> {
        let page = PageDomain::from(&query);
        let offset = page.offset();
        let limit = page.limit();
        // 动态排序：白名单命中才生效，未命中/缺省由 repository 回退默认排序（id 升序）
        let sort = page.order_by_column.as_deref().and_then(|prop| {
            sort::resolve_column::<crate::entity::sys_webhook_event::Entity>(
                prop,
                WEBHOOK_EVENT_SORTABLE_COLUMNS,
            )
            .map(|col| SortOrder::new(col, sort::parse_direction(page.is_asc.as_deref())))
        });
        let (rows, total) = self
            .event_repo
            .find_page_filtered(
                offset,
                limit,
                query.event_key.as_deref(),
                query.name.as_deref(),
                query.enabled.as_deref(),
                sort,
            )
            .await
            .map_err(ServiceError::from)?;
        Ok((
            rows.into_iter().map(WebhookEventVo::from_model).collect(),
            total,
        ))
    }

    /// 事件目录停用/启用（system:webhook:event:edit）
    ///
    /// 语义边界：`enabled = '0'` 仅下架目录展示并拒绝新订阅
    /// （`Self::validate_subscribed_events`）与测试发送（[`Self::test_send`]）；
    /// 事件派发（emit_event）以 hook 订阅关系为准、不查目录 enabled——
    /// 存量 hook 不因目录停用而中断。
    pub async fn change_event_enabled(
        &self,
        id: i64,
        enabled: &str,
        operator_user_id: Option<i64>,
        operator_name: Option<&str>,
    ) -> Result<(), ServiceError> {
        if enabled != "0" && enabled != "1" {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.web_hook.event_invalid"
            )));
        }
        // b478：**事件目录是全平台共用的治理面，必须可归因**。
        //
        // 病根：本函数原签名 `(id, enabled)` 完全不接收操作人，而 `sys_webhook_event`
        // 无 `tenant_id`——改一行的效果是"所有租户都不能再订阅/测试该事件"。
        // 这是本仓反复出现的"服务层签名把操作人丢了"形态（b470 的
        // `sys_web_hook` / `sys_role` / `gen_table` 删除审计全因此为空）：
        // handler 明明拿到了 `Operator`，是签名把它丢掉的。
        //
        // 现在在**同一事务**内读 before → 更新 → 写 audit_change（before 必须在
        // 更新之前读，否则 before/after 同值，审计说不出改成了什么）。
        use sea_orm::TransactionTrait;
        let db = self.event_repo.db().clone();
        let repo = self.event_repo.clone();
        let enabled_owned = enabled.to_string();
        let op_name = operator_name.map(str::to_string);
        db.transaction::<_, (), ServiceError>(|txn| {
            let repo = repo.clone();
            let enabled = enabled_owned.clone();
            let op_name = op_name.clone();
            Box::pin(async move {
                // 全部走 txn：另开连接会既读不到事务内状态、又在事务持有期多占一条池连接
                let before = repo
                    .find_by_id_conn(txn, id)
                    .await
                    .map_err(ServiceError::from)?;
                let Some(before) = before else {
                    return Err(ServiceError::not_found(&crate::tr!(
                        "error.common.not_found"
                    )));
                };
                let affected = repo.update_enabled_conn(txn, id, &enabled).await?;
                if affected == 0 {
                    // 事务内读到、更新 0 行：只可能是并发删除（由事务隔离兜住）
                    return Err(ServiceError::not_found(&crate::tr!(
                        "error.common.not_found"
                    )));
                }
                let mut after = before.clone();
                after.enabled = enabled;
                crate::service::sys_audit_change_service::audit_update(
                    txn,
                    "sys_webhook_event",
                    &id.to_string(),
                    &before,
                    &after,
                    operator_user_id,
                    op_name.as_deref(),
                )
                .await?;
                Ok(())
            })
        })
        .await
        .map_err(|e| match e {
            sea_orm::TransactionError::Transaction(se) => se,
            sea_orm::TransactionError::Connection(db_err) => {
                tracing::error!("WebHook 事件目录启停事务连接错误: {}", db_err);
                ServiceError::internal("更新事件目录状态失败").with_source(db_err)
            }
        })
    }

    /// 按事件目录构造真实测试发送（POST /system/webhook/{id}/test-send）
    ///
    /// 与 [`Self::test_hook`] 的差异：
    /// - event_key 必须存在于 sys_webhook_event（目录口径）；
    /// - payload 取该事件的 payload_example（真实字段样例）而非占位负载；
    /// - 投递结果返回给调用方，同时留痕 web_hook_log（source='test'，含签名）。
    pub async fn test_send(
        &self,
        id: i64,
        event_key: &str,
        operator_tid: i64,
    ) -> Result<DeliveryResult, ServiceError> {
        let hook = self.get_by_id(id, operator_tid).await?;
        let event = self
            .event_repo
            .find_by_event_key(event_key)
            .await?
            .ok_or_else(|| {
                ServiceError::bad_request(&crate::tr!(
                    "error.web_hook.event_key_unknown",
                    key = event_key
                ))
            })?;
        // 目录停用（下架）事件拒绝测试发送：与订阅校验同口径，避免"目录上看不到
        // 却能按样例投递"的认知割裂；派发链（emit_event）不受影响，存量 hook 照常。
        if event.enabled != "1" {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.web_hook.event_disabled"
            )));
        }
        // 样例非法 JSON 时回退最小真实负载（仍可真实投递 + 验签）
        let payload: serde_json::Value = event
            .payload_example
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or_else(|| serde_json::json!({ "eventKey": event.event_key }));
        self.deliver(
            &hook,
            event.event_key.trim(),
            &payload,
            Some(LOG_SOURCE_TEST),
        )
        .await
    }

    // ==================== 查询辅助 ====================

    /// 事件类型列表常量（供前端下拉提示；不作为枚举强校验，允许自定义事件）
    pub fn supported_events() -> Vec<&'static str> {
        vec![
            EVENT_LOGIN_SUCCESS,
            EVENT_LOGIN_FAILURE,
            // v5-D12：SCIM 用户目录同步事件（provision 创建 / deprovision 停用）
            EVENT_SCIM_USER_PROVISIONED,
            EVENT_SCIM_USER_DEACTIVATED,
            // v5-D12 Group：SCIM 组事件（建组 / 删组）
            EVENT_SCIM_GROUP_PROVISIONED,
            EVENT_SCIM_GROUP_DELETED,
        ]
    }
}

/// 将扁平 JSON 转为 key=value&key2=value2（仅一层；嵌套值按 JSON 编码）
fn flatten_json_to_form(value: &serde_json::Value) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let serde_json::Value::Object(map) = value {
        for (k, v) in map {
            let val = match v {
                serde_json::Value::String(s) => s.clone(),
                serde_json::Value::Null => String::new(),
                other => other.to_string(),
            };
            parts.push(format!("{}={}", k, urlencoding_encode(&val)));
        }
    }
    parts.join("&")
}

/// 极简 percent-encode（仅编码需要转义的字符，覆盖 URL 表单场景）
fn urlencoding_encode(input: &str) -> String {
    let mut out = String::new();
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

/// 内容类型请求头值
fn content_type_header(content_type: &str) -> &'static str {
    if content_type == "form-urlencoded" {
        "application/x-www-form-urlencoded"
    } else {
        "application/json"
    }
}

/// 重试时的载荷还原（b216 纯函数，供 retry_logs 与单测共用同一口径）。
///
/// 返回 `(body 原文, content_type)`；`None` = 原记录无可重发事实，调用方 fail-closed 跳过。
/// 三态：① payload 缺失/空 ⇒ None（绝不编空壳）；② hook 在 ⇒ 用真实 content_type；
/// ③ hook 删 ⇒ 按 body 形状推断。body **原样返回**，不做任何 JSON 反序列化/重建
/// （那正是 form 档与截断体被降级成 `note:retry` 空壳的根因）。
fn retry_body_from_log(
    payload: Option<&str>,
    hook_content_type: Option<&str>,
) -> Option<(String, String)> {
    let body = payload.filter(|b| !b.is_empty())?;
    let content_type = hook_content_type
        .filter(|c| !c.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| infer_content_type_from_body(body).to_string());
    Some((body.to_string(), content_type))
}

/// 从保存的投递体文本推断 content_type（仅用于 hook 已被删除、无快照配置可依的降级路径）。
///
/// b216：JSON 序列化（serde_json::Value）顶层以 `{`（对象）或 `[`（数组）开头；
/// form-urlencoded 是 `k=v&...`（标识符开头）。这不是解析器而是有依据的形状判据——
/// 比硬编码 `"json"` 正确，且 hook 仍在时会用真实 `hook.content_type`，此函数只在无快照时兜底。
fn infer_content_type_from_body(body: &str) -> &'static str {
    if body.trim_start().starts_with(['{', '[']) {
        "json"
    } else {
        "form-urlencoded"
    }
}

/// 按字节上限截断 UTF-8 字符串（避免截断点在多字节字符中间）
fn truncate_utf8(s: &str, cap: usize) -> String {
    if s.len() <= cap {
        return s.to_string();
    }
    let mut end = cap;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…[截断 {}→{}bytes]", &s[..end], end, s.len())
}

/// 为事件负载补全事件上下文（对象负载注入 `eventKey` / `time`；非对象负载原样透传）。
fn with_event_context(event_key: &str, mut payload: serde_json::Value) -> serde_json::Value {
    if let serde_json::Value::Object(ref mut m) = payload {
        m.entry("eventKey")
            .or_insert_with(|| serde_json::json!(event_key));
        m.entry("time")
            .or_insert_with(|| serde_json::json!(crate::common::datetime::now_naive().to_string()));
    }
    payload
}

/// b648：告警触发事件目录键（告警服务派发与事件目录种子共用的单一事实源）
pub const ALERT_TRIGGERED_EVENT_KEY: &str = "alert.triggered";

/// 业务事件派发入口（开放域统一事件源，m20261003_000002_webhook_event）
///
/// 供各业务模块在**事务提交成功后**调用（handler 层于 service 成功返回后触发，
/// 避免事务内失败产生假事件）：
///
/// ```ignore
/// crate::service::sys_web_hook_service::emit_event(
///     &state,
///     "user.created",
///     serde_json::json!({ "userId": 1, "userName": "admin", "tenantId": 0 }),
///     operator.tenant_id(),
/// ).await;
/// ```
///
/// # 参数
/// - `tenant_id`：事件所属租户（P0 跨租户泄漏修复新增，**必传且严禁硬编码 0**）。
///   调用点从操作者上下文（`Operator::tenant_id()` / 登录主机租户）或事件主体
///   租户（payload 内 `tenantId`，两者应一致）取得；启用回调**仅匹配同租户**
///   （与 [`SysWebHookService::dispatch_event`] 共用 `filter_groups_by_tenant`，
///   严格同口径），A 租户事件不会推给 B 租户回调。
///
/// 行为：查启用回调 → 同租户过滤 → `subscribed_events` 过滤（空/NULL = 订阅全部，
/// JSON 数组含 event_key = 命中）→ 逐回调 spawn 真实出站投递（复用既有签名/HMAC +
/// HTTP 链路）→ 发送失败仅写 `sys_web_hook_log`（source='dispatch'），绝不阻断主链路。
///
/// payload 建议字段与 `sys_webhook_event.payload_example` 种子样例对齐；
/// 本函数在派发前自动注入 `eventKey` 与 `time`（接收方判定归属的事实源）。
pub async fn emit_event(
    state: &crate::state::AppState,
    event_key: &str,
    payload: serde_json::Value,
    tenant_id: i64,
) {
    // emit 内部 tokio::spawn 火后即忘，本 await 仅收敛调用侧语义（无阻塞投递）
    state
        .web_hook_service
        .emit_event(event_key, payload, tenant_id);
}

impl SysWebHookService {
    /// b648：实例版事件派发入口（供 `SysAlertService` 等不持有 `AppState` 的服务复用）。
    ///
    /// 与 free 函数 [`emit_event`] 共用 `with_event_context` 与 `Self::emit`，不另起一套
    /// 租户过滤/订阅匹配/签名投递逻辑；告警触发等后台服务可凭 db+store 构造的实例直接派发。
    pub fn emit_event(&self, event_key: &str, payload: serde_json::Value, tenant_id: i64) {
        let payload = with_event_context(event_key, payload);
        self.emit(event_key, payload, tenant_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sea_orm::ActiveModelTrait;

    /// b198：主体租户决议三态锁。把 `unwrap_or` 换成恒定 `operator_tenant`（=旧缺陷口径）
    /// 时，前两例必红；换成恒定 `subject`（无回落）时第三例必红——双向钉死口径。
    #[test]
    fn event_tenant_id_prefers_subject_and_falls_back_only_when_absent() {
        // 有唯一主体：无论操作者是谁（含平台 tid=0），一律取主体租户
        assert_eq!(
            event_tenant_id(Some(42), 0),
            42,
            "平台代管编辑/删除租户资源：事件必须投给主体租户 42，而非平台 0"
        );
        assert_eq!(
            event_tenant_id(Some(7), 99),
            7,
            "主体租户优先于操作者租户（即使操作者是另一租户管理员）"
        );
        // 主体为 0（平台资源被平台操作者改）时仍是合法主体，不能被当成"无主体"
        assert_eq!(
            event_tenant_id(Some(0), 5),
            0,
            "主体 tenant_id=0 是有效主体，不得回落"
        );
        // 无唯一主体（跨多租户 / 解析失败）：回落操作者租户
        assert_eq!(
            event_tenant_id(None, 8),
            8,
            "无唯一主体时回落操作者租户（跨租户批量按审计 NULL 口径）"
        );
    }

    #[test]
    fn map_legacy_event_key_translates_known_names() {
        // 映射表内：存量事件名 → 目录键
        assert_eq!(map_legacy_event_key(EVENT_LOGIN_SUCCESS), "login.success");
        assert_eq!(map_legacy_event_key(EVENT_LOGIN_FAILURE), "login.failed");
        // 宽容变体 + 大小写/空白容忍
        assert_eq!(map_legacy_event_key("login"), "login.success");
        assert_eq!(map_legacy_event_key("login_fail"), "login.failed");
        assert_eq!(map_legacy_event_key("Login_Failed"), "login.failed");
        assert_eq!(map_legacy_event_key("  login_success "), "login.success");
        // 映射表外：原样返回（SCIM / 自定义事件名保持旧口径语义）
        assert_eq!(
            map_legacy_event_key(EVENT_SCIM_USER_PROVISIONED),
            EVENT_SCIM_USER_PROVISIONED
        );
        assert_eq!(map_legacy_event_key("my_event"), "my_event");
    }

    #[test]
    fn convert_legacy_event_types_to_catalog_keys() {
        // 空串 = 订阅全部（None）
        assert_eq!(convert_legacy_event_types(""), None);
        assert_eq!(convert_legacy_event_types("   "), None);
        // 全空元素 → 订阅全部
        assert_eq!(convert_legacy_event_types(" , "), None);
        // 映射 + 保留自定义串；空白容忍
        assert_eq!(
            convert_legacy_event_types(" login_success , my_event "),
            Some(vec!["login.success".to_string(), "my_event".to_string()])
        );
        // SCIM 存量事件名原样保留
        assert_eq!(
            convert_legacy_event_types(EVENT_SCIM_USER_PROVISIONED),
            Some(vec![EVENT_SCIM_USER_PROVISIONED.to_string()])
        );
    }

    /// b157 项 6：`Ok(None)`（= 订阅全部）只能由"没配订阅"这一条来路产生。
    ///
    /// 立项形状是 `to_string(&v).unwrap_or_default()` 后接 `.filter(|s| !s.is_empty())`：
    /// 编码一坏就落进 `None`，于是**故障把订阅范围放大成目录里的每一个事件**，而界面上
    /// 只有一句"保存成功"。三条断言各自挡一种退化：
    /// ① 合法入参必须真编码出 JSON（否则"永不失败"的分支被摘掉也测不出）；
    /// ② 空白必须 `Ok(None)`（这是唯一合法的"订阅全部"来路，不能被误判成错误）；
    /// ③ **编码必然失败的夹具必须 `Err` 而不是 `Ok(None)`**——这一支是这条判据存在的理由，
    ///    也是它唯一能被证伪的地方（`Vec<String>` 今天不会坏，所以必须泛型注入）。
    #[test]
    fn subscribe_all_is_never_a_fallback_for_a_failed_encode() {
        use serde::ser::{Error as _, Serializer};

        /// 序列化一定失败的夹具：只让判据有第二条来路可走（上抛），不留"折成 None"。
        struct Broken;
        impl serde::Serialize for Broken {
            fn serialize<S: Serializer>(&self, _serializer: S) -> Result<S::Ok, S::Error> {
                Err(S::Error::custom("b157 夹具：编码失败"))
            }
        }

        // ① 合法入参：出 JSON，且是数组串而不是空串
        assert_eq!(
            encode_subscribed_column(Some(vec!["login.success".to_string()])).unwrap(),
            Some(r#"["login.success"]"#.to_string()),
            "非空键列表必须编码成 JSON 数组串"
        );
        // ② 唯一合法的"订阅全部"来路
        assert_eq!(
            encode_subscribed_column(None::<Vec<String>>).unwrap(),
            None,
            "未配订阅才是订阅全部"
        );
        // 反向：空白 event_types 走兼容通道同样只在这一条上得到 None
        assert_eq!(legacy_subscribed_column("").unwrap(), None);
        assert_eq!(legacy_subscribed_column(" , ").unwrap(), None);
        // ③ 编码失败必须上抛——摘掉 map_err 改回 unwrap_or_default 就会在这里红。
        // 用 match 而不是 `expect_err`：后者在 Ok 一臂只打出库自带的
        // "called `Result::unwrap_err()` on an `Ok` value"，把"订阅全部"这一后果丢了（⑨）。
        let err = match encode_subscribed_column(Some(Broken)) {
            Ok(v) => panic!("编码失败必须返回 Err，不得折成 Ok(None) ⇒ 订阅全部，实际 Ok({v:?})"),
            Err(e) => e,
        };
        assert_eq!(err.code, 500, "结局必须是可归因的服务端错误：{err:?}");
    }

    #[test]
    fn dispatch_and_emit_match_consistently_after_mapping() {
        // 方案 C 防回归：dispatch（映射后走 subscribed_events）与 emit（目录键直配）
        // 对同一 hook 的匹配结果必须一致。编码走**生产码那一条通道**，不在测试里
        // 手搓 `to_string().unwrap_or_default()`（那会让测试的形状定义生产的形状，㉓）。
        let converted = legacy_subscribed_column("login_success,my_event")
            .expect("合法 event_types 的编码不应失败");
        let sub = converted.as_deref();
        assert_eq!(
            sub,
            Some(r#"["login.success","my_event"]"#),
            "转换产物应为 JSON 数组串"
        );
        // dispatch 路径：映射存量名后匹配
        assert!(hook_matches_subscribed(
            sub,
            map_legacy_event_key(EVENT_LOGIN_SUCCESS)
        ));
        // emit 路径：目录键直接匹配 → 与 dispatch 同判定
        assert!(hook_matches_subscribed(sub, "login.success"));
        // 未订阅事件两口径一致不命中
        assert!(!hook_matches_subscribed(sub, "role.created"));
        // NULL（存量空 event_types）= 全部：两口径一致命中
        assert!(hook_matches_subscribed(
            None,
            map_legacy_event_key(EVENT_LOGIN_SUCCESS)
        ));
        assert!(hook_matches_subscribed(None, "login.success"));
    }

    /// b127：订阅键校验走一次批查，但**语义逐条不变**。
    ///
    /// 旧实现每个键一次 `find_by_event_key`（上限 100 键 = 100 次往返）；批量化最容易
    /// 悄悄改掉的是三件事：`extra_allowed` 的优先级（存量豁免不受目录 enabled 影响）、
    /// 错误**按输入序**只报首个违规键、空串在同一序位上优先于"未知键"。
    /// 这三条各自都能单独被改坏，所以分条断言而不是只判 `is_err()`。
    #[tokio::test]
    async fn subscribed_event_keys_are_validated_in_one_batch_preserving_input_order() {
        use crate::entity::sys_webhook_event::{Column as ECol, Entity as EventCatalog};
        use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};

        let db = crate::repository::test_support::migrated_db()
            .await
            .unwrap();
        let svc = SysWebHookService::new(
            db.clone(),
            std::sync::Arc::new(crate::shared_store::local_store::LocalStore::new(
                db.clone(),
            )),
        );

        // 停用一个种子事件：目录里存在但 enabled='0' 必须拒绝新订阅
        let disabled = EventCatalog::find()
            .filter(ECol::EventKey.eq("user.deleted"))
            .one(&db)
            .await
            .unwrap()
            .expect("迁移应已播种 user.deleted");
        svc.event_repo
            .update_enabled(disabled.id, "0")
            .await
            .unwrap();

        // ① 启用键 + 空白：通过，且规范化后保持输入序
        let ok = svc
            .validate_subscribed_events(
                &["  user.created ".to_string(), "login.success".to_string()],
                &[],
            )
            .await
            .expect("已启用键应通过");
        assert_eq!(ok.as_deref(), Some(r#"["user.created","login.success"]"#));

        // ② 停用键：拒绝且点名（不是一句泛化文案）
        let err = svc
            .validate_subscribed_events(&["user.deleted".to_string()], &[])
            .await
            .expect_err("停用键不得通过");
        assert_eq!(err.code, 400);
        assert!(err.message.contains("user.deleted"), "应点名停用键: {err}");

        // ③ 存量豁免：大小写/空白容忍，且不受目录 enabled 影响（user.deleted 已停用仍放行）
        let ok = svc
            .validate_subscribed_events(
                &[" USER.DELETED ".to_string(), "My_Custom".to_string()],
                &["user.deleted".to_string(), "my_custom".to_string()],
            )
            .await
            .expect("命中存量豁免应放行");
        assert_eq!(ok.as_deref(), Some(r#"["USER.DELETED","My_Custom"]"#));

        // ④ 多个未知键：只报输入序首个（逐键查的旧语义）
        let err = svc
            .validate_subscribed_events(&["nope.a".to_string(), "nope.b".to_string()], &[])
            .await
            .expect_err("未知键必须拒绝");
        assert!(
            err.message.contains("nope.a") && !err.message.contains("nope.b"),
            "应只点名首个未知键: {err}"
        );

        // ⑤ 空串与未知键混合：报告哪一个由**序位**决定，不由错误种类决定
        let err = svc
            .validate_subscribed_events(&["nope.a".to_string(), String::new()], &[])
            .await
            .expect_err("含未知键必须拒绝");
        assert!(err.message.contains("nope.a"), "首违规键是 nope.a: {err}");
        let err = svc
            .validate_subscribed_events(&[String::new(), "nope.a".to_string()], &[])
            .await
            .expect_err("含空键必须拒绝");
        assert!(
            !err.message.contains("nope.a"),
            "空串在同一序位上优先，不得报后面的未知键: {err}"
        );

        // ⑥ 空列表 = 订阅全部
        assert_eq!(
            svc.validate_subscribed_events(&[], &[]).await.unwrap(),
            None
        );
    }

    #[test]
    fn dispatch_and_emit_share_tenant_caliber() {
        // P0 跨租户泄漏防回归：dispatch_event 与 emit_event 的租户口径必须严格一致
        // （共用 filter_groups_by_tenant：精确同租户过滤，tid=0 平台事件仅投平台租户回调组）
        fn mk_hook(id: i64, tenant_id: i64, subscribed: Option<&str>) -> SysWebHookModel {
            SysWebHookModel {
                tenant_id,
                id,
                hook_name: format!("hook-{id}"),
                event_types: String::new(),
                subscribed_events: subscribed.map(|s| s.to_string()),
                target_url: "http://127.0.0.1:1/hook".to_string(),
                secret: None,
                content_type: "json".to_string(),
                timeout_secs: 2,
                status: "0".to_string(),
                remark: None,
                create_by: None,
                create_time: None,
                update_by: None,
                update_time: None,
                del_flag: "0".to_string(),
            }
        }
        let groups = vec![
            // 租户 1：一个订阅全部（NULL）+ 一个只订阅 user.created
            (
                1,
                vec![
                    mk_hook(11, 1, None),
                    mk_hook(12, 1, Some(r#"["user.created"]"#)),
                ],
            ),
            // 租户 2：订阅全部
            (2, vec![mk_hook(21, 2, None)]),
            // 平台租户 0：订阅全部
            (0, vec![mk_hook(1, 0, None)]),
        ];
        // 两条派发链同口径模拟：dispatch（映射后 subscribed 匹配）与 emit（目录键直配）
        let ids_by = |tid: i64, event_key: &str| -> Vec<i64> {
            filter_groups_by_tenant(groups.clone(), tid)
                .into_iter()
                .filter(|h| hook_matches_subscribed(h.subscribed_events.as_deref(), event_key))
                .map(|h| h.id)
                .collect()
        };
        // 同租户事件：dispatch 与 emit 命中同一 hook 集合
        assert_eq!(
            ids_by(1, map_legacy_event_key("user.created")),
            vec![11, 12],
            "租户 1 的 user.created 应命中本租户两个回调"
        );
        assert_eq!(
            ids_by(1, "user.created"),
            vec![11, 12],
            "emit 同口径命中一致"
        );
        // 跨租户隔离核心断言：租户 2 触发的事件绝不能命中租户 1 的回调，反之亦然
        assert_eq!(
            ids_by(2, "user.created"),
            vec![21],
            "租户 2 事件只命中租户 2 回调"
        );
        assert_eq!(
            ids_by(1, "role.created"),
            vec![11],
            "未订阅事件：仅『订阅全部』（NULL）回调命中，定向订阅回调不命中"
        );
        // 平台事件（tid=0）：仅平台租户回调组命中，不波及业务租户
        assert_eq!(
            ids_by(0, "user.created"),
            vec![1],
            "平台事件仅命中平台租户回调"
        );
        // 不存在的租户：任何回调都不命中（fail-closed）
        assert_eq!(ids_by(999, "user.created"), Vec::<i64>::new());
    }

    /// b228：导出必须绕过 `PageDomain::limit()` 的 100 行钳制，且保留 list 的过滤
    /// 与租户口径。改前 `export` handler 把 `page_size=EXPORT_MAX_ROWS` 喂给 `list`，
    /// `PageDomain::limit()` 仍钳到 100 ⇒ 105 行只导出 100 行且无任何提示。
    /// 三条断言各自挡一种退化：① 钳制真实存在（否则本测试无意义）；② export 拿到全量；
    /// ③ 导出保留租户隔离与 hook_name 过滤（防"为绕过钳制而裸查整表"）。
    #[tokio::test]
    async fn export_hooks_bypasses_page_cap_and_keeps_filter_and_tenant_scope() {
        use crate::entity::sys_web_hook::Entity as Hook;
        use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, QueryFilter};

        let db = crate::repository::test_support::migrated_db()
            .await
            .unwrap();
        let svc = SysWebHookService::new(
            db.clone(),
            std::sync::Arc::new(crate::shared_store::local_store::LocalStore::new(
                db.clone(),
            )),
        );

        // 租户 7：105 行（其中 5 行 hook_name 含 "keep"），租户 8：3 行（须被隔离）
        let mut rows: Vec<SysWebHookActiveModel> = Vec::new();
        for i in 0..105i64 {
            rows.push(SysWebHookActiveModel {
                tenant_id: Set(7),
                hook_name: Set(format!("cand-{i:03}")),
                event_types: Set(String::new()),
                subscribed_events: Set(None),
                target_url: Set("http://127.0.0.1:1/hook".to_string()),
                secret: Set(None),
                content_type: Set("json".to_string()),
                timeout_secs: Set(2),
                status: Set("0".to_string()),
                remark: Set(None),
                create_by: Set(None),
                create_time: Set(None),
                update_by: Set(None),
                update_time: Set(None),
                del_flag: Set("0".to_string()),
                id: sea_orm::NotSet,
            });
        }
        for i in 0..5i64 {
            rows.push(SysWebHookActiveModel {
                tenant_id: Set(7),
                hook_name: Set(format!("keep-{i}")),
                event_types: Set(String::new()),
                subscribed_events: Set(None),
                target_url: Set("http://127.0.0.1:1/hook".to_string()),
                secret: Set(None),
                content_type: Set("json".to_string()),
                timeout_secs: Set(2),
                status: Set("0".to_string()),
                remark: Set(None),
                create_by: Set(None),
                create_time: Set(None),
                update_by: Set(None),
                update_time: Set(None),
                del_flag: Set("0".to_string()),
                id: sea_orm::NotSet,
            });
        }
        for i in 0..3i64 {
            rows.push(SysWebHookActiveModel {
                tenant_id: Set(8),
                hook_name: Set(format!("foreign-{i}")),
                event_types: Set(String::new()),
                subscribed_events: Set(None),
                target_url: Set("http://127.0.0.1:1/hook".to_string()),
                secret: Set(None),
                content_type: Set("json".to_string()),
                timeout_secs: Set(2),
                status: Set("0".to_string()),
                remark: Set(None),
                create_by: Set(None),
                create_time: Set(None),
                update_by: Set(None),
                update_time: Set(None),
                del_flag: Set("0".to_string()),
                id: sea_orm::NotSet,
            });
        }
        Hook::insert_many(rows).exec(&db).await.unwrap();

        let big_query = || WebHookQueryDto {
            page_num: 1,
            page_size: crate::common::page::EXPORT_MAX_ROWS,
            order_by_column: None,
            is_asc: None,
            hook_name: None,
            event_types: None,
            status: None,
        };

        // ① 钳制确实存在：分页视图 100 行上限（改前 export 复用它 ⇒ 缺陷根因）
        let (page_rows, _) = svc.list(big_query(), 7).await.unwrap();
        assert_eq!(
            page_rows.len(),
            100,
            "分页视图应钳到 100 行（若此断言红，说明钳制前提已变，需重审本测试）"
        );

        // ② export 绕过钳制：租户 7 的 110 行全量拿到
        let exported = svc.export_hooks(big_query(), 7).await.unwrap();
        assert_eq!(
            exported.len(),
            110,
            "导出必须绕过 100 行钳制拿到租户 7 全部 110 行，实际 {}",
            exported.len()
        );

        // ③ 租户隔离 + 过滤口径：租户 7 导出不含 foreign-；hook_name 过滤仍生效
        assert!(
            exported
                .iter()
                .all(|r| !r.hook_name.starts_with("foreign-")),
            "导出必须保留租户隔离，不得混入租户 8 的行"
        );
        let filtered = svc
            .export_hooks(
                WebHookQueryDto {
                    hook_name: Some("keep".to_string()),
                    ..big_query()
                },
                7,
            )
            .await
            .unwrap();
        assert_eq!(filtered.len(), 5, "导出必须保留 hook_name 过滤口径");
        assert!(
            filtered.iter().all(|r| r.hook_name.starts_with("keep-")),
            "过滤结果不得夹带其它行"
        );

        // ④ 软删行不进导出（与 list 同 DelFlag 口径）
        let one = Hook::find()
            .filter(crate::entity::sys_web_hook::Column::HookName.eq("cand-000"))
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        let mut deleted: SysWebHookActiveModel = one.into();
        deleted.del_flag = Set("2".to_string());
        deleted.update(&db).await.unwrap();
        let after = svc.export_hooks(big_query(), 7).await.unwrap();
        assert_eq!(after.len(), 109, "软删行不得进导出（与 list 同口径）");

        // ⑤ b228 B2 根因取证：status 折叠成 Some("") ⇒ `status = ''` 恒空（缺陷后果）；
        // Some("0") 只返回启用行。handler 必须原样透传 Option，不得把 None 折成 Some("")。
        let empty_status = svc
            .export_hooks(
                WebHookQueryDto {
                    status: Some(String::new()),
                    ..big_query()
                },
                7,
            )
            .await
            .unwrap();
        assert_eq!(
            empty_status.len(),
            0,
            "status=Some(\"\") 必然恒空——这正是 B2 折叠缺陷的后果，取证明"
        );
        let enabled = svc
            .export_hooks(
                WebHookQueryDto {
                    status: Some("0".to_string()),
                    ..big_query()
                },
                7,
            )
            .await
            .unwrap();
        assert_eq!(enabled.len(), 109, "status=Some(\"0\") 应返回全部启用行");
        assert!(
            enabled.iter().all(|r| r.status == "0"),
            "status 过滤结果必须都是启用行"
        );
    }

    #[test]
    fn legacy_map_identical_with_migration_map() {
        // 服务层映射表与数据收敛迁移映射表必须逐项一致（单一事实源双份，防漂移）
        let svc_map: Vec<(&str, &str)> = LEGACY_EVENT_KEY_MAP.to_vec();
        let mig_map: Vec<(&str, &str)> =
            migration::m20261003_000004_webhook_unify::LEGACY_EVENT_KEY_MAP.to_vec();
        assert_eq!(
            svc_map, mig_map,
            "两份映射表漂移：服务层 {svc_map:?} vs 迁移 {mig_map:?}"
        );
    }

    #[test]
    fn subscribed_input_accepts_all_shapes() {
        // 新前端：数组形态
        let list = serde_json::from_str::<SubscribedEventsInput>(r#"["user.created"]"#)
            .expect("数组形态应可反序列化");
        assert_eq!(list.to_keys(), vec!["user.created".to_string()]);
        // 存量前端：JSON 数组串（旧版 JSON.stringify 提交形态）
        let raw = SubscribedEventsInput::Raw(r#"["user.created","login.success"]"#.to_string());
        assert_eq!(
            raw.to_keys(),
            vec!["user.created".to_string(), "login.success".to_string()]
        );
        // 存量前端：逗号串
        let comma = SubscribedEventsInput::Raw("user.created, login.success".to_string());
        assert_eq!(
            comma.to_keys(),
            vec!["user.created".to_string(), "login.success".to_string()]
        );
        // 空串 = 订阅全部
        assert!(
            SubscribedEventsInput::Raw(String::new())
                .to_keys()
                .is_empty()
        );
    }

    #[test]
    fn sign_payload_empty_secret_returns_empty() {
        assert!(sign_payload("", "hello").is_empty());
    }

    #[test]
    fn hook_matches_subscribed_null_or_empty_matches_all() {
        // NULL / 空 = 订阅全部（兼容存量回调）
        assert!(hook_matches_subscribed(None, "user.created"));
        assert!(hook_matches_subscribed(Some(""), "user.created"));
        assert!(hook_matches_subscribed(Some("   "), "anything.else"));
    }

    #[test]
    fn hook_matches_subscribed_json_array() {
        let sub = Some(r#"["user.created","login.success"]"#);
        assert!(hook_matches_subscribed(sub, "user.created"));
        assert!(hook_matches_subscribed(sub, " login.success "));
        assert!(!hook_matches_subscribed(sub, "role.created"));
        // 脏数据（非法 JSON）fail-closed：不派发
        assert!(!hook_matches_subscribed(
            Some("user.created"),
            "user.created"
        ));
    }

    #[test]
    fn sign_payload_deterministic_hex() {
        // 已知向量：key="secret"，data="msg" 的 HMAC-SHA256
        let sig = sign_payload("secret", "msg");
        assert_eq!(sig.len(), 64);
        // 幂等
        assert_eq!(sig, sign_payload("secret", "msg"));
        assert_ne!(sig, sign_payload("secret", "msg2"));
        assert!(sig.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn flatten_form_encoding() {
        let v = serde_json::json!({"name": "a b", "count": 2, "note": "x&y"});
        let s = flatten_json_to_form(&v);
        assert!(s.contains("name=a+b"));
        assert!(s.contains("count=2"));
        assert!(s.contains("note=x%26y"));
    }

    #[test]
    fn truncate_respects_boundary() {
        let s = "中文字符串内容";
        let t = truncate_utf8(s, 5);
        // 绝不会在 UTF-8 边界外截断导致非法 UTF-8
        assert!(String::from_utf8(t.as_bytes().to_vec()).is_ok());
    }

    #[tokio::test]
    async fn deliver_to_local_listener_succeeds_and_logs() {
        // 构造本地接收端（真实投递，验证网络链路 + 签名头 + 落库）
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _n = socket.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf);
            let sig = req
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("x-webhook-signature:"))
                .map(|l| l.to_string())
                .unwrap_or_default();
            let body = r#"{"code":200}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\ncontent-type: application/json\r\nconnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            socket.write_all(resp.as_bytes()).await.unwrap();
            socket.flush().await.unwrap();
            sig
        });

        // 直接迁移建好的临时库构造 Service（不经过保存，故无 SSRF 拦截）
        let db = crate::repository::test_support::migrated_db()
            .await
            .unwrap();
        let svc = SysWebHookService::new(
            db.clone(),
            std::sync::Arc::new(crate::shared_store::local_store::LocalStore::new(
                db.clone(),
            )),
        );
        let hook = SysWebHookModel {
            tenant_id: 0,
            id: 1,
            hook_name: "本地测试".to_string(),
            event_types: "login_success".to_string(),
            subscribed_events: None,
            target_url: format!("http://{}:{}/hook", addr.ip(), addr.port()),
            secret: Some(crate::common::encrypted_value::EncryptedString(
                "test-secret".to_string(),
            )),
            content_type: "json".to_string(),
            timeout_secs: 5,
            status: "0".to_string(),
            remark: None,
            create_by: None,
            create_time: None,
            update_by: None,
            update_time: None,
            del_flag: "0".to_string(),
        };
        let res = svc
            .deliver(
                &hook,
                "login_success",
                &serde_json::json!({"user":"admin"}),
                None,
            )
            .await;
        assert!(res.is_ok(), "投递应成功: {:?}", res.err());
        let res = res.unwrap();
        assert!(res.ok, "业务应成功: {res:?}");
        assert!(res.status_code >= 200 && res.status_code < 300);
        assert_eq!(res.response, r#"{"code":200}"#);

        // 签名头已上报
        let sig = server.await.unwrap();
        assert!(
            sig.to_ascii_lowercase()
                .starts_with("x-webhook-signature: sha256="),
            "应携带签名头: {sig}"
        );

        // 记录已落库且状态=成功
        let log = svc.get_log_by_id(res.log_id, 0).await.unwrap();
        assert_eq!(log.status, "0");
        assert_eq!(log.hook_name.as_deref(), Some("本地测试"));
        assert_eq!(log.event_type, "login_success");
    }

    #[tokio::test]
    async fn deliver_to_unreachable_logs_failure() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .unwrap();
        let svc = SysWebHookService::new(
            db.clone(),
            std::sync::Arc::new(crate::shared_store::local_store::LocalStore::new(
                db.clone(),
            )),
        );
        let hook = SysWebHookModel {
            tenant_id: 0,
            id: 2,
            hook_name: "不可达".to_string(),
            event_types: "login_success".to_string(),
            subscribed_events: None,
            target_url: "http://127.0.0.1:1/unreachable".to_string(),
            secret: None,
            content_type: "json".to_string(),
            timeout_secs: 2,
            status: "0".to_string(),
            remark: None,
            create_by: None,
            create_time: None,
            update_by: None,
            update_time: None,
            del_flag: "0".to_string(),
        };
        let res = svc
            .deliver(&hook, "login_success", &serde_json::json!({}), None)
            .await
            .unwrap();
        assert!(!res.ok, "不可达应失败: {res:?}");
        let log = svc.get_log_by_id(res.log_id, 0).await.unwrap();
        assert_eq!(log.status, "1");
        assert!(log.error_msg.is_some());
    }

    /// b399：投递期 DNS 守卫——解析不可判的域名必须在**发送前**拦截，且拦截以
    /// **可见失败**留痕（status=1 + 点名守卫的原因进 error_msg），不是静默跳过。
    ///
    /// 判据环境解耦：用 `.invalid` 保留 TLD（RFC 2606）——标准解析器对它必然
    /// NXDOMAIN；离线环境下解析同样 Err ⇒ 同一 fail-closed 判据，测试不依赖外网，
    /// 也不依赖"解析到内网"这种环境耦合的断言（真实"解析到内网段的判别"由
    /// `ssrf::validate_host_resolution` 与其纯函数侧单测承担，本用例钉的是
    /// deliver_body 的**接线**：守卫真的在发送前跑、真的把结局落库）。
    #[tokio::test]
    async fn deliver_to_unresolvable_domain_is_blocked_by_ssrf_guard_and_audited() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .unwrap();
        let svc = SysWebHookService::new(
            db.clone(),
            std::sync::Arc::new(crate::shared_store::local_store::LocalStore::new(
                db.clone(),
            )),
        );
        let hook = SysWebHookModel {
            tenant_id: 0,
            id: 3,
            hook_name: "rebinding".to_string(),
            event_types: "login_success".to_string(),
            subscribed_events: None,
            // 域名（非 IP 字面量）⇒ 守卫必须走解析检查；.invalid 保证解析必然失败
            target_url: "http://rebind-b399.invalid/hook".to_string(),
            secret: None,
            content_type: "json".to_string(),
            timeout_secs: 5,
            status: "0".to_string(),
            remark: None,
            create_by: None,
            create_time: None,
            update_by: None,
            update_time: None,
            del_flag: "0".to_string(),
        };
        let res = svc
            .deliver(&hook, "login_success", &serde_json::json!({}), None)
            .await
            .unwrap();
        assert!(!res.ok, "解析不可判的域名必须在发送前拦截: {res:?}");
        assert!(
            res.error
                .as_deref()
                .unwrap_or_default()
                .contains("SSRF 守卫"),
            "拦截原因必须点名守卫: {res:?}"
        );
        // 可见失败：日志行失败终态 + 拦截原因（被拦的尝试是安全审计事实，不得静默吞掉）
        let log = svc.get_log_by_id(res.log_id, 0).await.unwrap();
        assert_eq!(log.status, "1");
        assert!(
            log.error_msg
                .as_deref()
                .unwrap_or_default()
                .contains("SSRF 守卫"),
            "拦截原因必须落库可见: {:?}",
            log.error_msg
        );
    }

    /// b399 形状锁：投递期 DNS 守卫必须留在 `deliver_body` 的发送路径上——守卫调用
    /// 在构造请求之前、IP 字面量跳过分支在位、拦截原因点名守卫。
    ///
    /// 为什么不并入 `outbound_client::every_gateway_send_path_guarded_its_url`：那把锁
    /// 按 `build_delivery_client(` 派生采集面、按 `.send()` 找发送点——webhook 用
    /// `build_with`（Policy::none）与 `execute(req)`，两把刀口都扫不到它（b144 的
    /// "派生采集面"教训的镜像：派生判据定义了族，没进族的面不受锁约束）。本锁用
    /// 本文件生产段的行序断言钉住：删守卫、把守卫挪到发送之后都会红。
    #[test]
    fn b399_delivery_dns_guard_stays_on_the_send_path() {
        let src = include_str!("sys_web_hook_service.rs");
        // 生产段切到首个 `#[cfg(test)]`（本文件唯一一处，tests 模块头）
        let prod = src.split("#[cfg(test)]").next().unwrap_or(src);
        let start = prod
            .find("async fn deliver_body(")
            .expect("deliver_body 函数头找不到（形状锁采集口径失效）");
        let send_at = prod[start..]
            .find(".post(&hook.target_url)")
            .expect("发送点找不到（形状锁采集口径失效）");
        let seg = &prod[start..start + send_at];
        assert!(
            seg.contains("validate_host_resolution("),
            "deliver_body 的发送路径必须先过投递期 DNS 守卫（配置时只判一次，\
             域名 rebinding TOCTOU 必须在发送时拦截）"
        );
        assert!(
            seg.contains("Host::Ipv4"),
            "IP 字面量跳过分支必须在位（字面量已在配置时判过、不存在重新解析；\
             本机回环测试与自托管内网部署依赖跳过语义）"
        );
        assert!(
            seg.contains("SSRF 守卫拦截"),
            "拦截必须以点名守卫的原因落库（可见失败，安全审计事实不得静默）"
        );
    }

    /// b191：请求构建失败（target_url 非法）必须与 execute 失败走同一条"传输失败"终态。
    /// 变异证伪：把生产码改回 `.build().map_err(ServiceError)?` 提前返回，本测试的 deliver
    /// 会变 Err（unwrap 失败）+ 日志行卡在 status="0" ⇒ 红；修正后 deliver 返回 Ok(ok=false)
    /// 且日志 status="1"、error_msg 含"构建失败"。
    #[tokio::test]
    async fn deliver_build_failure_finishes_log_instead_of_leaving_it_stuck() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .unwrap();
        let svc = SysWebHookService::new(
            db.clone(),
            std::sync::Arc::new(crate::shared_store::local_store::LocalStore::new(
                db.clone(),
            )),
        );
        let hook = SysWebHookModel {
            tenant_id: 0,
            id: 3,
            hook_name: "非法 URL".to_string(),
            event_types: "login_success".to_string(),
            subscribed_events: None,
            // 含空格 ⇒ reqwest RequestBuilder::build() 解析 URL 失败（不经保存故无 SSRF 拦截）
            target_url: "http://bad host with space/hook".to_string(),
            secret: None,
            content_type: "json".to_string(),
            timeout_secs: 2,
            status: "0".to_string(),
            remark: None,
            create_by: None,
            create_time: None,
            update_by: None,
            update_time: None,
            del_flag: "0".to_string(),
        };
        // 构建失败不得从函数提前上抛成 Err——否则调用方拿不到 log_id，且日志卡死无人回填。
        let res = svc
            .deliver(&hook, "login_success", &serde_json::json!({}), None)
            .await
            .expect("构建失败应作为投递终态返回 Ok(DeliveryResult)，不得上抛 ServiceError");
        assert!(!res.ok, "构建失败应判为投递失败: {res:?}");
        let log = svc.get_log_by_id(res.log_id, 0).await.unwrap();
        assert_eq!(log.status, "1", "日志行不得卡在 status=0（进行中）");
        assert!(
            log.error_msg
                .as_deref()
                .is_some_and(|m| m.contains("构建失败")),
            "error_msg 应标明构建失败，实得: {:?}",
            log.error_msg
        );
    }

    /// b216：重试载荷还原三态锁——form 串/JSON 原文不得被降级成 note:retry 空壳。
    /// 变异：把 body 换成 `from_str(..).ok().unwrap_or(空壳)` 的旧口径时，前两例必红。
    #[test]
    fn retry_body_from_log_preserves_original_body_and_content_type() {
        // ① form-urlencoded：payload 列存的是 `a=1&b=2` 文本，必须原样重发（不再反序列化失败回退）
        let form = retry_body_from_log(Some("userId=1&userName=admin"), Some("form-urlencoded"));
        assert_eq!(
            form,
            Some((
                "userId=1&userName=admin".to_string(),
                "form-urlencoded".to_string()
            )),
            "form 串必须原样重发且 content_type 用真实配置，不得变空壳"
        );
        // ② JSON：hook 在被删场景仍原样重发，不用 event_type 编占位
        let json = retry_body_from_log(Some(r#"{"userId":1,"ts":42}"#), Some("json"));
        assert_eq!(
            json,
            Some((r#"{"userId":1,"ts":42}"#.to_string(), "json".to_string())),
            "JSON body 原文必须保留全部业务字段"
        );
        // ③ hook 已删：按 body 形状推断 content_type，不硬编码 json
        let inferred_form = retry_body_from_log(Some("k=v&x=1"), None);
        assert_eq!(
            inferred_form,
            Some(("k=v&x=1".to_string(), "form-urlencoded".to_string())),
            "hook 删除后 form 串不得被硬编码成 json 重发"
        );
        assert_eq!(
            retry_body_from_log(Some(r#"{"a":1}"#), None),
            Some((r#"{"a":1}"#.to_string(), "json".to_string()))
        );
        // ④ 无 payload：fail-closed 跳过，绝不发空壳
        assert_eq!(retry_body_from_log(None, Some("json")), None);
        assert_eq!(retry_body_from_log(Some(""), None), None);
    }

    // ==================== b232：失败日志重试跨实例互斥闸（重复投递回归锁） ====================

    /// 形状锁：deliver_body 的调用点（重试语义）必须被 write_guard 包住，且闸在投递之前。
    /// 判据取真源码；正常事件派发的 deliver_body 调用点不在面内（那条是"每事件投一次"，无去重需求）。
    #[test]
    fn webhook_retry_is_guarded_before_delivery() {
        const FULL: &str = include_str!("../service/sys_web_hook_service.rs");
        let src = FULL
            .split("#[cfg(test)]")
            .next()
            .expect("测试模块边界必须存在");

        // b658：两条互斥写路径（人工 retry_logs / 自动 auto_retry_one）各有一处且仅一处写闸
        assert_eq!(
            src.matches("with_write_guard(").count(),
            2,
            "写闸调用点应恰为 2：人工重试 + 自动重试各一处（新增路径必须登记）"
        );
        assert_eq!(
            src.matches("write_guard::webhook_retry_key(").count(),
            2,
            "锁键必须由 webhook_retry_key 单点派生（两条路径各一次）"
        );
        // 人工重试：抢闸在唯一实现 retry_logs_report 内且先于投递；retry_logs 只做计数委托
        let wrapper = src
            .find("pub async fn retry_logs(")
            .expect("retry_logs 必须存在");
        let report_at = wrapper
            + src[wrapper..]
                .find("pub async fn retry_logs_report(")
                .expect("统一实现紧随其后");
        let wrapper_body = &src[wrapper..report_at];
        assert!(
            wrapper_body.contains("retry_logs_report("),
            "retry_logs 必须委托给唯一人工重试实现"
        );
        let start = src
            .find("pub async fn retry_logs_report(")
            .expect("retry_logs_report 必须存在");
        let next_fn = src[start..]
            .find("// ==================== 事件目录")
            .expect("retry_logs_report 之后应有边界注释");
        let body = &src[start..start + next_fn];
        assert!(
            body.matches("with_write_guard(").count() == 1,
            "抢闸必须在 retry_logs_report 内且唯一"
        );
        assert!(
            body.find("with_write_guard(").unwrap()
                < body.find("deliver_body_with_retry(").unwrap(),
            "必须先抢闸再投递（顺序反了等于没闸）"
        );
        assert!(
            body.contains("webhook_retry_key(log_id)"),
            "锁键必须按日志主键分片"
        );
        // fail-closed：非 429 错误必须上抛（存储不可用必须 fail-closed，不得吞成跳过）
        assert!(
            body.contains("Err(e) => return Err(e)"),
            "存储不可用必须 fail-closed 上抛，不得吞成跳过"
        );
        // 自动重试：写闸 → 认领租约 → 出站，三段顺序不可倒置
        let a_start = src
            .find("async fn auto_retry_one(")
            .expect("auto_retry_one 必须存在");
        let a_end = src[a_start..]
            .find("/// 重试失败记录")
            .expect("auto_retry_one 之后应有下一方法注释");
        let a_body = &src[a_start..a_start + a_end];
        assert!(
            a_body.matches("with_write_guard(").count() == 1,
            "自动重试抢闸必须唯一落在 auto_retry_one 内"
        );
        let guard_at = a_body.find("with_write_guard(").unwrap();
        let claim_at = a_body
            .find("claim_due_retry(")
            .expect("自动重试必须 CAS 认领租约");
        let send_at = a_body
            .find("send_outbound(")
            .expect("自动重试必须走统一出站实现");
        assert!(
            guard_at < claim_at && claim_at < send_at,
            "自动重试顺序必须为 写闸 → CAS 认领 → 出站"
        );
        // 自动重试对锁忙(429)跳过、对存储故障(503 等)上抛，不能把后端故障吞成跳过
        assert!(
            a_body.contains("Err(e) if e.code == 429 => Ok(AutoRetryOutcome::Skipped)"),
            "仅 429 锁忙可转为 Skipped"
        );
        assert!(
            a_body.contains("Err(e) => Err(e)"),
            "存储不可用必须 fail-closed 上抛"
        );
    }

    /// b345/b658：16 permits 的出站闸必须收敛到**唯一许可获取函数** `acquire_webhook_delivery_permit()`；
    /// 首次投递（deliver_body_with_retry）与自动重试（auto_retry_one）都必须调用它，
    /// 且首次投递在落日志行之前、自动重试在 CAS 认领/出站之前取闸。
    #[test]
    fn every_webhook_outbound_takes_the_shared_delivery_gate() {
        const FULL: &str = include_str!("../service/sys_web_hook_service.rs");
        let src = FULL
            .split("#[cfg(test)]")
            .next()
            .expect("测试模块边界必须存在");
        let gate_fn = "fn webhook_delivery_gate() -> Arc<tokio::sync::Semaphore>";
        assert_eq!(
            src.matches(gate_fn).count(),
            1,
            "全局 Semaphore 构造点必须唯一"
        );
        assert_eq!(
            src.matches("gate.acquire_owned()").count(),
            1,
            "许可 acquire 必须唯一收敛在 acquire_webhook_delivery_permit 内"
        );
        assert_eq!(
            src.matches("acquire_webhook_delivery_permit().await")
                .count(),
            2,
            "首次投递与自动重试两条真实出站路径都必须走统一许可获取点"
        );
        // 花括号配对取 deliver_body_with_retry 函数体
        let start = src
            .find("async fn deliver_body_with_retry(")
            .expect("deliver_body_with_retry 必须存在");
        let open = start + src[start..].find('{').expect("函数体必须存在");
        let mut depth = 0usize;
        let mut end = None;
        for (i, ch) in src[open..].char_indices() {
            if ch == '{' {
                depth += 1;
            } else if ch == '}' {
                depth -= 1;
                if depth == 0 {
                    end = Some(open + i + 1);
                    break;
                }
            }
        }
        let body = &src[start..end.expect("deliver_body_with_retry 花括号必须闭合")];
        let at = body
            .find("acquire_webhook_delivery_permit().await")
            .expect("取闸必须落在 deliver_body_with_retry 体内（不是外面包一层）");
        let insert = body
            .find("let saved = self.log_repo.insert(log_am)")
            .expect("落日志行的语句必须存在（顺序判据的锚点）");
        assert!(
            at < insert,
            "闸必须在落 status='0' 日志行之前：先落行再发现闸关闭会留下永久'进行中'死信"
        );
        // 自动重试同样在本函数体内取闸，且先于 CAS 认领与出站
        let a_start = src
            .find("async fn auto_retry_one(")
            .expect("auto_retry_one 必须存在");
        let a_end = src[a_start..]
            .find("/// 重试失败记录")
            .expect("auto_retry_one 之后应有下一方法注释");
        let a_body = &src[a_start..a_start + a_end];
        let a_at = a_body
            .find("acquire_webhook_delivery_permit().await")
            .expect("自动重试必须走统一许可获取点");
        let a_claim = a_body.find("claim_due_retry(").expect("必须有 CAS 认领");
        let a_send = a_body.find("send_outbound(").expect("必须有出站调用");
        assert!(
            a_at < a_claim && a_claim < a_send,
            "自动重试必须先取闸再 CAS 认领再出站（否则闸满会白耗租约）"
        );
    }

    #[test]
    fn webhook_retry_key_is_sharded_by_log_id() {
        let k1 = crate::common::write_guard::webhook_retry_key(7);
        let k2 = crate::common::write_guard::webhook_retry_key(8);
        assert_ne!(k1, k2, "不同日志必须落不同锁键");
        assert!(k1.starts_with("lock:") && k1.contains('7'));
    }

    /// b446：`normalize` 必须**拒收**非法 status，否则回调静默失效。
    ///
    /// ## 立的案
    ///
    /// 派发链只取 `status = '0'`（`repository::sys_web_hook::find_all_enabled`，
    /// `sys_web_hook.rs:52`）。而写入侧的 `normalize` 原先只有
    /// `status.unwrap_or_else(default_enabled_status)` —— **只给默认值，不校验值域**，
    /// DTO 侧也只有 `length(chars, min = 1, max = 1)`（只限长度）。
    /// 于是 `"7"` / `"x"` 都能落库 ⇒ 该回调**永不投递且无任何报错**。
    ///
    /// 同一文件里 `change_status`（启停接口）有正确闸（`!= "0" && != "1"` → 400），
    /// 所以这不是"漏了一处"，而是同一字段两条写入路径两种强度：
    /// **绕过启停接口走新增/编辑就能写入任意值**。
    #[test]
    fn normalize_rejects_out_of_domain_status() {
        // 非法值一律 400，且错误文案与 change_status 同一条（同一字段不说两套话）
        for bad in ["7", "x", "2", "", "  ", "01", "true"] {
            let err = SysWebHookService::normalize(&None, &None, &Some(bad.to_string()))
                .err()
                .unwrap_or_else(|| {
                    panic!("normalize 放行了非法 status {bad:?} —— 该行将永不投递且无报错")
                });
            assert_eq!(
                err.code, 400,
                "非法 status {bad:?} 应 400（与实际 {err:?} 不符）"
            );
        }
    }

    /// 合法值与缺省必须照常通过（闸不能误伤正常路径）。
    #[test]
    fn normalize_accepts_domain_status_and_defaults() {
        for ok in ["0", "1"] {
            let (_, _, status) = SysWebHookService::normalize(&None, &None, &Some(ok.to_string()))
                .unwrap_or_else(|e| panic!("合法 status {ok:?} 被拒：{e:?}"));
            assert_eq!(status, ok);
        }
        // None ⇒ 走默认值（启用），不得因为加了闸就把"未传"也当成非法
        let (_, _, status) = SysWebHookService::normalize(&None, &None, &None)
            .expect("未传 status 必须放行走默认值（部分更新依赖这个语义）");
        assert_eq!(
            status,
            default_enabled_status(),
            "未传 status 的默认值语义被改动"
        );
    }

    /// 回归锁：`normalize` 的签名必须返回 `Result`。
    ///
    /// 这条防的是"把闸写进去又被顺手改回非受检"——非受检签名下非法值只能被静默接受，
    /// 而这正是本缺陷的形状。用源码形状断言（`?`/`Result` 无法从调用点反推）。
    #[test]
    fn normalize_signature_stays_fallible() {
        let src = include_str!("sys_web_hook_service.rs");
        let start = src.find("fn normalize(").expect("normalize 必须存在");
        // 切到函数体的收尾锚点（`Ok((ct,`）而不是固定字节数：
        // 正文里常加注释，固定窗口会因为注释变长而漏扫真代码（本判据第一版就这么红过）。
        let end = src[start..]
            .find("Ok((ct,")
            .expect("normalize 必须以 Ok((ct, ...)) 收尾（形状锁的结束锚点）");
        let body = &src[start..start + end + 8];
        assert!(
            body.contains("Result<"),
            "normalize 必须返回 Result —— 非受检签名等于允许任意 status 落库（b446 缺陷形状）"
        );
        assert!(
            body.contains("ensure_yn_status"),
            "normalize 必须接线到 ensure_yn_status（全仓 88 处同口径），否则又成一套独立判据"
        );
    }

    /// b567 形状锁：WebHook 编辑、启停、删除都必须走事务内 update_time 快照 CAS
    /// （含存量 NULL）+ 存活条件 + 影响行数校验，禁止回退到无条件直更/按主键批量软删。
    #[test]
    fn webhook_writes_use_cas_and_verify_affected_rows() {
        let raw = include_str!("sys_web_hook_service.rs");
        let prod = raw
            .split("\n#[cfg(test)]\nmod tests {")
            .next()
            .unwrap_or(raw);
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
        let edit = slice("pub async fn edit(", "/// 逻辑删除回调查配置");
        assert!(
            edit.contains("update_many()")
                && edit.contains("set(am)")
                && edit.contains("Column::Id.eq(hook_id)")
                && edit.contains("Column::DelFlag.ne(\"2\")")
                && edit.contains("snapshot_update_time")
                && edit.contains("UpdateTime.eq(t)")
                && edit.contains("UpdateTime.is_null()")
                && edit.contains("changed.rows_affected != 1")
                && edit.contains("error.web_hook.conflict")
                && edit.contains("error.web_hook.not_found")
                && !edit.contains(".update_conn(txn, am)"),
            "edit 必须走 update_time CAS + 存活条件 + 影响行数校验"
        );
        let remove = slice("pub async fn remove(", "/// 启停回调");
        assert!(
            remove.contains("update_many()")
                && remove.contains("Column::Id.eq(hook.id)")
                && remove.contains("Column::DelFlag.ne(\"2\")")
                && remove.contains("snapshot_update_time")
                && remove.contains("UpdateTime.eq(t)")
                && remove.contains("UpdateTime.is_null()")
                && remove.contains("changed.rows_affected != 1")
                && remove.contains("error.web_hook.conflict")
                && remove.contains("error.common.not_found")
                && !remove.contains("soft_delete_by_ids_conn"),
            "remove 逐行认领必须带快照 CAS/存活条件/影响行数，禁回退批量无校验软删"
        );
        let change = slice(
            "pub async fn change_status(",
            "// ==================== 出站投递",
        );
        assert!(
            change.contains("update_many()")
                && change.contains("Column::Id.eq(id)")
                && change.contains("Column::DelFlag.ne(\"2\")")
                && change.contains("snapshot_update_time")
                && change.contains("UpdateTime.eq(t)")
                && change.contains("UpdateTime.is_null()")
                && change.contains("changed.rows_affected != 1")
                && change.contains("error.web_hook.conflict")
                && !change.contains(".update_conn(txn,"),
            "change_status 必须 CAS 并校验影响行数"
        );

        let zh = include_str!("../../locales/zh-CN.yml");
        let en = include_str!("../../locales/en-US.yml");
        assert!(zh.contains("conflict: 回调配置已被其他操作修改或删除，请刷新后重试"));
        assert!(en.contains(
            "conflict: The webhook configuration was modified or deleted by another operation; please refresh and retry"
        ));
    }

    /// b567 真迁移库回归：编辑/启停刷新 update_time 快照；重复删除返回 404 且只留一条
    /// DELETE 审计；删除后再编辑返回 404 且不再追加 UPDATE 审计。
    #[tokio::test]
    async fn webhook_edit_status_and_repeat_remove_keep_single_audits_and_refresh_snapshot() {
        use crate::entity::sys_audit_change::{Column as AuditCol, Entity as AuditEntity};
        use crate::entity::sys_web_hook::{Column, Entity};
        use sea_orm::{ActiveModelTrait, PaginatorTrait, QueryFilter, sea_query::Expr};

        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let svc = SysWebHookService::new(
            db.clone(),
            Arc::new(crate::shared_store::local_store::LocalStore::new(
                db.clone(),
            )),
        );
        let now = crate::common::datetime::now_naive();
        let row = SysWebHookActiveModel {
            tenant_id: Set(0),
            hook_name: Set("b567-hook".into()),
            event_types: Set(String::new()),
            subscribed_events: Set(None),
            target_url: Set("http://127.0.0.1:1/hook".into()),
            secret: Set(None),
            content_type: Set("json".into()),
            timeout_secs: Set(5),
            status: Set("0".into()),
            remark: Set(Some("before".into())),
            create_by: Set(Some("seed".into())),
            create_time: Set(Some(now)),
            update_by: Set(Some("seed".into())),
            update_time: Set(Some(now)),
            del_flag: Set("0".into()),
            ..Default::default()
        }
        .insert(&db)
        .await
        .expect("插入 webhook");
        let hook_id = row.id;
        let old = chrono::NaiveDateTime::parse_from_str("2020-01-01 00:00:00", "%Y-%m-%d %H:%M:%S")
            .expect("构造旧时间");
        Entity::update_many()
            .col_expr(Column::UpdateTime, Expr::value(Some(old)))
            .filter(Column::Id.eq(hook_id))
            .exec(&db)
            .await
            .expect("拨旧 update_time");
        let before = svc.get_by_id(hook_id, 0).await.expect("读取初始行");
        assert_eq!(before.update_time, Some(old));

        let edited = svc
            .edit(
                WebHookEditDto {
                    id: hook_id,
                    hook_name: "b567-hook-edited".into(),
                    event_types: None,
                    subscribed_events: None,
                    target_url: "http://127.0.0.1:1/hook".into(),
                    secret: None,
                    content_type: None,
                    timeout_secs: None,
                    status: None,
                    remark: Some("after".into()),
                },
                "b567_tester",
                0,
            )
            .await
            .expect("编辑存活回调");
        assert_eq!(edited.hook_name, "b567-hook-edited");
        assert_eq!(
            edited.create_by.as_deref(),
            Some("seed"),
            "编辑不得改写创建人"
        );
        assert!(
            edited.update_time.map(|t| t > old).unwrap_or(false),
            "编辑后 update_time 必须推进，后续 CAS/列表排序才可见本次变更"
        );
        let edit_updates = AuditEntity::find()
            .filter(AuditCol::TableName.eq("sys_web_hook"))
            .filter(AuditCol::RowPk.eq(hook_id.to_string()))
            .filter(AuditCol::Action.eq(crate::service::sys_audit_change_service::ACTION_UPDATE))
            .count(&db)
            .await
            .expect("统计 UPDATE 审计");
        assert_eq!(edit_updates, 1, "一次编辑只能留下一条 UPDATE 审计");

        // 再次拨旧，验证 change_status 也会刷新快照并写入目标状态
        Entity::update_many()
            .col_expr(Column::UpdateTime, Expr::value(Some(old)))
            .filter(Column::Id.eq(hook_id))
            .exec(&db)
            .await
            .expect("再次拨旧 update_time");
        svc.change_status(hook_id, "1", 0)
            .await
            .expect("停用存活回调");
        let after_status = svc.get_by_id(hook_id, 0).await.expect("读取启停后行");
        assert_eq!(after_status.status, "1");
        assert!(
            after_status.update_time.map(|t| t > old).unwrap_or(false),
            "启停后 update_time 必须推进"
        );

        svc.remove(vec![hook_id], 0, Some(1), Some("b567_tester"))
            .await
            .expect("首次删除回调");
        let again = svc
            .remove(vec![hook_id], 0, Some(1), Some("b567_tester"))
            .await
            .expect_err("重复删除回调必须 404");
        assert_eq!(again.code, 404, "重复删除不得静默成功");
        let stored = Entity::find_by_id(hook_id)
            .one(&db)
            .await
            .expect("回查回调")
            .expect("行仍存在（软删）");
        assert_eq!(stored.del_flag, "2");
        let deletes = AuditEntity::find()
            .filter(AuditCol::TableName.eq("sys_web_hook"))
            .filter(AuditCol::RowPk.eq(hook_id.to_string()))
            .filter(AuditCol::Action.eq(crate::service::sys_audit_change_service::ACTION_DELETE))
            .count(&db)
            .await
            .expect("统计 DELETE 审计");
        assert_eq!(deletes, 1, "同一个回调只能留下一条 DELETE 审计");

        let edit_after_delete = svc
            .edit(
                WebHookEditDto {
                    id: hook_id,
                    hook_name: "b567-hook-after-delete".into(),
                    event_types: None,
                    subscribed_events: None,
                    target_url: "http://127.0.0.1:1/hook".into(),
                    secret: None,
                    content_type: None,
                    timeout_secs: None,
                    status: None,
                    remark: None,
                },
                "b567_tester",
                0,
            )
            .await
            .expect_err("已删回调不可再编辑");
        assert_eq!(edit_after_delete.code, 404);
        let updates_after = AuditEntity::find()
            .filter(AuditCol::TableName.eq("sys_web_hook"))
            .filter(AuditCol::RowPk.eq(hook_id.to_string()))
            .filter(AuditCol::Action.eq(crate::service::sys_audit_change_service::ACTION_UPDATE))
            .count(&db)
            .await
            .expect("复查 UPDATE 审计");
        assert_eq!(updates_after, 1, "删除后的编辑失败不得追加 UPDATE 审计");
    }

    /// b648：事件上下文注入与实例版 emit_event 的路径：缺省补齐 eventKey/time、已有值不覆盖、
    /// 非对象负载原样透传（与既有 free 函数 emit_event 共用同一实现）。
    #[test]
    fn with_event_context_injects_event_key_and_time_without_overwriting() {
        let payload = serde_json::json!({ "ruleId": 1 });
        let out = with_event_context(ALERT_TRIGGERED_EVENT_KEY, payload);
        assert_eq!(out["eventKey"], "alert.triggered");
        assert!(out["time"].as_str().is_some_and(|s| !s.is_empty()));

        let existing = serde_json::json!({
            "eventKey": "custom.key",
            "time": "2026-01-01 00:00:00",
            "x": 1
        });
        let out = with_event_context("alert.triggered", existing);
        assert_eq!(out["eventKey"], "custom.key");
        assert_eq!(out["time"], "2026-01-01 00:00:00");
        assert_eq!(out["x"], 1);

        let array = serde_json::json!([1, 2, 3]);
        assert_eq!(with_event_context("alert.triggered", array.clone()), array);
    }

    /// b656 真迁移库回归：平台代管人工重试失败 WebHook 记录前必须校验目标租户 Active；
    /// 非 Active/缺失租户返回 403，且不会尝试出站、也不会追加新的投递记录。
    #[tokio::test]
    async fn b656_webhook_retry_rejects_non_active_tenant_before_outbound() {
        use crate::entity::sys_web_hook_log::{Column as LogCol, Entity as LogEntity};
        use sea_orm::{ConnectionTrait, PaginatorTrait, QueryFilter};
        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let svc = SysWebHookService::new(
            db.clone(),
            Arc::new(crate::shared_store::local_store::LocalStore::new(
                db.clone(),
            )),
        );
        db.execute_unprepared(
            "INSERT INTO sys_tenant (tenant_id, tenant_code, tenant_name, status, expire_time, \
             create_by, create_time, update_by, update_time, remark, del_flag) \
             VALUES (9622, 'b656_h9622', 'b656 停用回调租户', '1', NULL, 'seed', \
             '2026-12-05 00:00:00', 'seed', '2026-12-05 00:00:00', '', '0')",
        )
        .await
        .expect("插入停用租户");
        db.execute_unprepared(
            "INSERT INTO sys_web_hook_log (tenant_id, id, hook_id, hook_name, event_type, \
             target_url, payload, status, status_code, response, error_msg, cost_ms, source, \
             create_time) VALUES (9622, 96221, NULL, 'b656-hook', 'user.created', \
             'http://127.0.0.1:1/b656', '{\"a\":1}', '1', 500, NULL, 'failed', 1, NULL, \
             '2026-12-05 00:00:00')",
        )
        .await
        .expect("插入失败回调记录");
        let before = LogEntity::find().count(&db).await.expect("统计回调记录");
        let err = svc
            .retry_logs(vec![96221], 0)
            .await
            .expect_err("停用租户失败回调不得被平台代管重试");
        assert_eq!(
            err.code, 403,
            "停用租户 WebHook 重试必须 403，实际: {}",
            err.message
        );
        let after = LogEntity::find().count(&db).await.expect("统计回调记录");
        assert_eq!(after, before, "被拒绝的重试不得产生新的出站记录");
        let row = LogEntity::find()
            .filter(LogCol::Id.eq(96221))
            .one(&db)
            .await
            .expect("回查回调记录")
            .expect("原记录存在");
        assert_eq!(row.error_msg.as_deref(), Some("failed"));
    }

    // ==================== b658 自动退避重试 / 死信治理 ====================

    #[test]
    fn b658_retry_backoff_and_schedule_matrix() {
        let now = chrono::NaiveDateTime::parse_from_str("2026-12-20 12:00:00", "%Y-%m-%d %H:%M:%S")
            .unwrap();
        assert_eq!(retry_backoff_secs(1), 30);
        assert_eq!(retry_backoff_secs(2), 120);
        assert_eq!(retry_backoff_secs(3), 600);
        assert_eq!(retry_backoff_secs(9), 1800);
        assert_eq!(retry_backoff_secs(0), 30);

        // 首次失败：安排 30s 后第 1 次自动重试
        let s0 = schedule_after_failure(now, 0, DEFAULT_MAX_RETRY_COUNT, false, false);
        assert_eq!(
            s0.next_retry_time,
            Some(now + chrono::Duration::seconds(30))
        );
        assert!(!s0.dead_letter);
        // 第 1 次重试失败：安排 120s 后第 2 次
        let s1 = schedule_after_failure(now, 1, DEFAULT_MAX_RETRY_COUNT, false, false);
        assert_eq!(
            s1.next_retry_time,
            Some(now + chrono::Duration::seconds(120))
        );
        assert!(!s1.dead_letter);
        // 第 2 次重试失败：安排 600s 后第 3 次
        let s2 = schedule_after_failure(now, 2, DEFAULT_MAX_RETRY_COUNT, false, false);
        assert_eq!(
            s2.next_retry_time,
            Some(now + chrono::Duration::seconds(600))
        );
        assert!(!s2.dead_letter);
        // 耗尽（retry_count == max）：不再排队并标死信
        let s3 = schedule_after_failure(now, 3, DEFAULT_MAX_RETRY_COUNT, false, false);
        assert_eq!(s3.next_retry_time, None);
        assert!(s3.dead_letter);
        // 上限 0（测试来源 / 显式禁止）：立即死信
        let s4 = schedule_after_failure(now, 0, 0, false, false);
        assert_eq!(s4.next_retry_time, None);
        assert!(s4.dead_letter);
        // 截断载荷：即使还有预算也立即死信（fail-closed）
        let s5 = schedule_after_failure(now, 0, 3, true, false);
        assert_eq!(s5.next_retry_time, None);
        assert!(s5.dead_letter);
        // 手动测试（source=test）：不自动重试、也不标死信（与业务失败链分离）
        let s6 = schedule_after_failure(now, 0, 3, false, true);
        assert_eq!(s6.next_retry_time, None);
        assert!(!s6.dead_letter);
    }

    #[test]
    fn b658_payload_budget_fits_mysql_text_column() {
        // MySQL TEXT 上限 65,535 字节：上限 + 截断标记必须留足余量
        let sample = "中".repeat(MAX_PAYLOAD_BYTES); // 3 bytes/char
        let stored = truncate_utf8(&sample, MAX_PAYLOAD_BYTES);
        assert!(
            stored.len() <= MAX_PAYLOAD_BYTES + 128,
            "截断产物必须 <= 上限 + 标记余量，实际 {}",
            stored.len()
        );
        assert!(
            stored.len() < 65_535,
            "截断产物必须能写入 MySQL TEXT，实际 {}",
            stored.len()
        );
        assert!(stored.contains("…[截断 "), "截断标记必须保留以便诊断");
    }

    async fn b658_insert_hook(
        db: &DatabaseConnection,
        target_url: String,
        timeout_secs: i32,
    ) -> SysWebHookModel {
        let repo = SysWebHookRepository::new(db.clone());
        repo.insert(SysWebHookActiveModel {
            tenant_id: Set(0),
            hook_name: Set("b658-autoretry".to_string()),
            event_types: Set("login.success".to_string()),
            subscribed_events: Set(None),
            target_url: Set(target_url),
            secret: Set(None),
            content_type: Set("json".to_string()),
            timeout_secs: Set(timeout_secs),
            status: Set("0".to_string()),
            remark: Set(None),
            create_by: Set(None),
            create_time: Set(None),
            update_by: Set(None),
            update_time: Set(None),
            del_flag: Set("0".to_string()),
            id: sea_orm::NotSet,
        })
        .await
        .expect("插入 b658 回调")
    }

    /// 启动本地 HTTP 接收桩：按 `statuses` 顺序逐个连接应答，返回 `(url, captured_requests)`。
    async fn b658_spawn_listener(
        statuses: Vec<u16>,
    ) -> (String, tokio::task::JoinHandle<Vec<String>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let mut captured = Vec::new();
            for status in statuses {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut raw = Vec::new();
                let mut tmp = vec![0u8; 16 * 1024];
                loop {
                    let n = match tokio::time::timeout(
                        std::time::Duration::from_secs(2),
                        socket.read(&mut tmp),
                    )
                    .await
                    {
                        Ok(Ok(n)) => n,
                        _ => 0,
                    };
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&tmp[..n]);
                    let Some(hpos) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
                        continue;
                    };
                    let head = String::from_utf8_lossy(&raw[..hpos]).to_ascii_lowercase();
                    let cl = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    if raw.len() >= hpos + 4 + cl {
                        break;
                    }
                }
                captured.push(String::from_utf8_lossy(&raw).to_string());
                let body = r#"{"b658":true}"#;
                let reason = if status == 200 { "OK" } else { "ERR" };
                let resp = format!(
                    "HTTP/1.1 {} {}\r\ncontent-length: {}\r\ncontent-type: application/json\r\nconnection: close\r\n\r\n{}",
                    status,
                    reason,
                    body.len(),
                    body
                );
                let _ = socket.write_all(resp.as_bytes()).await;
                let _ = socket.flush().await;
            }
            captured
        });
        (format!("http://{}:{}/hook", addr.ip(), addr.port()), handle)
    }

    async fn b658_force_due(db: &DatabaseConnection, log_id: i64) {
        use sea_orm::ConnectionTrait;
        let past = (crate::common::datetime::now_naive() - chrono::Duration::minutes(1))
            .format("%Y-%m-%d %H:%M:%S");
        db.execute_unprepared(&format!(
            "UPDATE sys_web_hook_log SET next_retry_time = '{past}' WHERE id = {log_id}"
        ))
        .await
        .expect("把到期时间改到过去");
    }

    #[tokio::test]
    async fn b658_auto_retry_succeeds_and_updates_same_row() {
        let (url, server) = b658_spawn_listener(vec![500, 200]).await;
        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let svc = SysWebHookService::new(
            db.clone(),
            Arc::new(crate::shared_store::local_store::LocalStore::new(
                db.clone(),
            )),
        );
        let hook = b658_insert_hook(&db, url, 5).await;
        let first = svc
            .deliver(
                &hook,
                "login.success",
                &serde_json::json!({"b658":"retry-ok"}),
                Some(LOG_SOURCE_DISPATCH),
            )
            .await
            .expect("首次投递调用成功（HTTP 500 落失败日志）");
        assert!(!first.ok, "首次应失败");
        let failed = svc.get_log_by_id(first.log_id, 0).await.unwrap();
        assert_eq!(failed.status, "1");
        assert_eq!(failed.retry_count, 0);
        assert_eq!(failed.max_retry_count, DEFAULT_MAX_RETRY_COUNT);
        assert!(
            failed.next_retry_time.is_some(),
            "首次失败必须安排下次自动重试"
        );
        assert!(!failed.dead_letter);
        assert!(!failed.payload_truncated);
        b658_force_due(&db, failed.id).await;

        let report = svc.process_due_retries(10).await.expect("自动重试批处理");
        assert_eq!(report.attempted, 1, "应真正发起一次自动重试: {report:?}");
        assert_eq!(report.succeeded, 1, "第二次 200 应成功: {report:?}");
        let done = svc.get_log_by_id(failed.id, 0).await.unwrap();
        assert_eq!(done.status, "0");
        assert_eq!(done.retry_count, 1, "重试序号应递增");
        assert!(done.next_retry_time.is_none(), "成功后不再排队");
        assert!(!done.dead_letter);
        assert_eq!(done.status_code, Some(200));

        let reqs = server.await.unwrap();
        assert_eq!(reqs.len(), 2, "应真实收到 2 次出站请求");
        assert!(
            reqs.iter().all(|r| r.contains("retry-ok")),
            "自动重试必须原样重发首次 payload"
        );
        // 再次扫描无到期行
        let again = svc.process_due_retries(10).await.unwrap();
        assert_eq!(again.attempted, 0);
    }

    #[tokio::test]
    async fn b658_auto_retry_exhaustion_marks_dead_letter() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let svc = SysWebHookService::new(
            db.clone(),
            Arc::new(crate::shared_store::local_store::LocalStore::new(
                db.clone(),
            )),
        );
        let hook = b658_insert_hook(&db, "http://127.0.0.1:1/b658-dead".to_string(), 2).await;
        let first = svc
            .deliver(
                &hook,
                "login.success",
                &serde_json::json!({"b658":"dead-letter"}),
                Some(LOG_SOURCE_DISPATCH),
            )
            .await
            .expect("首次投递落失败日志");
        assert!(!first.ok);
        let log_id = first.log_id;
        for attempt in 1..=DEFAULT_MAX_RETRY_COUNT {
            b658_force_due(&db, log_id).await;
            let report = svc.process_due_retries(10).await.expect("自动重试批处理");
            assert_eq!(report.attempted, 1, "第 {attempt} 次自动重试应出站");
            if attempt < DEFAULT_MAX_RETRY_COUNT {
                assert_eq!(report.failed, 1, "第 {attempt} 次失败但未耗尽");
            } else {
                assert_eq!(report.dead_lettered, 1, "第 {attempt} 次失败后应进入死信");
            }
        }
        let log = svc.get_log_by_id(log_id, 0).await.unwrap();
        assert_eq!(log.status, "1");
        assert_eq!(log.retry_count, DEFAULT_MAX_RETRY_COUNT);
        assert!(log.next_retry_time.is_none(), "耗尽后不得再排队");
        assert!(log.dead_letter, "耗尽后必须标记死信");
        let again = svc.process_due_retries(10).await.unwrap();
        assert_eq!(again.attempted, 0, "死信行不得再次自动投递");
    }

    #[tokio::test]
    async fn b658_truncated_payload_is_dead_letter_and_never_retried() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let svc = SysWebHookService::new(
            db.clone(),
            Arc::new(crate::shared_store::local_store::LocalStore::new(
                db.clone(),
            )),
        );
        let hook = b658_insert_hook(&db, "http://127.0.0.1:1/b658-trunc".to_string(), 2).await;
        let huge = "x".repeat(MAX_PAYLOAD_BYTES + 1024);
        let first = svc
            .deliver(
                &hook,
                "login.success",
                &serde_json::json!({"huge": huge}),
                Some(LOG_SOURCE_DISPATCH),
            )
            .await
            .expect("超大载荷首次投递仍应落日志");
        assert!(!first.ok);
        let log = svc.get_log_by_id(first.log_id, 0).await.unwrap();
        assert!(log.payload_truncated, "超限载荷必须标记截断");
        assert!(log.next_retry_time.is_none(), "截断载荷不得自动排队");
        assert!(log.dead_letter, "截断载荷失败直接死信");
        assert!(
            log.error_msg
                .as_deref()
                .unwrap_or("")
                .contains("禁止原样重发")
        );
        let retried = svc.retry_logs(vec![log.id], 0).await.unwrap();
        assert_eq!(retried, 0, "截断载荷必须 fail-closed 拒绝手动重试");
        let rows = crate::entity::sys_web_hook_log::Entity::find()
            .filter(WebHookLogColumn::HookId.eq(hook.id))
            .all(&db)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1, "截断载荷重试不得生成新日志行");
        let due = svc.process_due_retries(10).await.unwrap();
        assert_eq!(due.attempted, 0);
    }

    #[tokio::test]
    async fn b658_manual_retry_takeover_clears_parent_schedule_and_continues_chain() {
        let (url, server) = b658_spawn_listener(vec![500, 200]).await;
        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let svc = SysWebHookService::new(
            db.clone(),
            Arc::new(crate::shared_store::local_store::LocalStore::new(
                db.clone(),
            )),
        );
        let hook = b658_insert_hook(&db, url, 5).await;
        let first = svc
            .deliver(
                &hook,
                "login.success",
                &serde_json::json!({"b658":"manual-takeover"}),
                Some(LOG_SOURCE_DISPATCH),
            )
            .await
            .unwrap();
        assert!(!first.ok);
        let parent_id = first.log_id;
        let parent = svc.get_log_by_id(parent_id, 0).await.unwrap();
        assert!(parent.next_retry_time.is_some(), "父行初始应已排队");

        let ok = svc.retry_logs(vec![parent_id], 0).await.expect("人工重试");
        assert_eq!(ok, 1, "人工重试应成功一次");
        let parent_after = svc.get_log_by_id(parent_id, 0).await.unwrap();
        assert!(
            parent_after.next_retry_time.is_none(),
            "人工接管后必须清空父行自动重试排期（防重复投递）"
        );
        let rows = crate::entity::sys_web_hook_log::Entity::find()
            .filter(WebHookLogColumn::HookId.eq(hook.id))
            .all(&db)
            .await
            .unwrap();
        assert_eq!(rows.len(), 2, "人工重试应追加子行保留原失败行审计");
        let child = rows.into_iter().find(|r| r.id != parent_id).unwrap();
        assert_eq!(child.status, "0");
        assert_eq!(child.retry_count, 1, "子行继承并递增重试序号");
        assert_eq!(child.max_retry_count, DEFAULT_MAX_RETRY_COUNT);
        assert_eq!(child.source.as_deref(), Some(LOG_SOURCE_RETRY));
        let due = svc.process_due_retries(10).await.unwrap();
        assert_eq!(due.attempted, 0, "已人工接管成功的链不得再自动重试");
        assert_eq!(server.await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn b658_auto_retry_stops_when_hook_disabled_without_outbound() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let svc = SysWebHookService::new(
            db.clone(),
            Arc::new(crate::shared_store::local_store::LocalStore::new(
                db.clone(),
            )),
        );
        let hook = b658_insert_hook(&db, "http://127.0.0.1:1/b658-disabled".to_string(), 2).await;
        let first = svc
            .deliver(
                &hook,
                "login.success",
                &serde_json::json!({"b658":"disabled"}),
                Some(LOG_SOURCE_DISPATCH),
            )
            .await
            .unwrap();
        assert!(!first.ok);
        use sea_orm::ConnectionTrait;
        db.execute_unprepared(&format!(
            "UPDATE sys_web_hook SET status = '1' WHERE id = {}",
            hook.id
        ))
        .await
        .unwrap();
        b658_force_due(&db, first.log_id).await;
        let report = svc.process_due_retries(10).await.unwrap();
        assert_eq!(report.attempted, 0, "回调停用不得发起自动出站");
        assert_eq!(report.dead_lettered, 1, "停用后应停止自动重试并标死信");
        let log = svc.get_log_by_id(first.log_id, 0).await.unwrap();
        assert!(log.dead_letter);
        assert!(log.next_retry_time.is_none());
        assert!(
            log.error_msg
                .as_deref()
                .unwrap_or("")
                .contains("回调配置已停用"),
            "死信原因必须可归因: {:?}",
            log.error_msg
        );
    }

    // ==================== b661 死信筛选 / 批量重放 ====================

    #[allow(clippy::too_many_arguments)]
    async fn b661_insert_log(
        db: &DatabaseConnection,
        tenant_id: i64,
        hook_id: Option<i64>,
        target_url: &str,
        event_type: &str,
        status: &str,
        dead_letter: bool,
        payload_truncated: bool,
        payload: Option<&str>,
    ) -> i64 {
        SysWebHookLogActiveModel {
            tenant_id: Set(tenant_id),
            id: sea_orm::NotSet,
            hook_id: Set(hook_id),
            hook_name: Set(Some("b661-tests".to_string())),
            event_type: Set(event_type.to_string()),
            target_url: Set(target_url.to_string()),
            payload: Set(payload.map(str::to_string)),
            status: Set(status.to_string()),
            status_code: Set(Some(500)),
            retry_count: Set(3),
            max_retry_count: Set(3),
            next_retry_time: Set(None),
            payload_truncated: Set(payload_truncated),
            dead_letter: Set(dead_letter),
            response: Set(None),
            error_msg: Set(Some("simulated failure".to_string())),
            cost_ms: Set(1),
            source: Set(Some(LOG_SOURCE_DISPATCH.to_string())),
            create_time: Set(None),
        }
        .insert(db)
        .await
        .expect("插入 b661 推送记录")
        .id
    }

    fn b661_empty_query(dead_letter: Option<bool>) -> WebHookLogQueryDto {
        WebHookLogQueryDto {
            page_num: 1,
            page_size: 20,
            order_by_column: None,
            is_asc: None,
            hook_id: None,
            event_type: None,
            status: None,
            dead_letter,
            begin_time: None,
            end_time: None,
        }
    }

    #[tokio::test]
    async fn b661_dead_letter_filter_applies_to_list_export_and_tenant_scope() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let svc = SysWebHookService::new(
            db.clone(),
            Arc::new(crate::shared_store::local_store::LocalStore::new(
                db.clone(),
            )),
        );
        let dead_retryable = b661_insert_log(
            &db,
            0,
            None,
            "http://127.0.0.1:1/b661-dead",
            "b661.dead",
            "1",
            true,
            false,
            Some(r#"{"k":1}"#),
        )
        .await;
        let _dead_truncated = b661_insert_log(
            &db,
            0,
            None,
            "http://127.0.0.1:1/b661-trunc",
            "b661.trunc",
            "1",
            true,
            true,
            Some("x"),
        )
        .await;
        let _failed = b661_insert_log(
            &db,
            0,
            None,
            "http://127.0.0.1:1/b661-failed",
            "b661.failed",
            "1",
            false,
            false,
            Some(r#"{"k":2}"#),
        )
        .await;
        let _ok = b661_insert_log(
            &db,
            0,
            None,
            "http://127.0.0.1:1/b661-ok",
            "b661.ok",
            "0",
            false,
            false,
            Some(r#"{"k":3}"#),
        )
        .await;
        let _tenant5_dead = b661_insert_log(
            &db,
            5,
            None,
            "http://127.0.0.1:1/b661-t5",
            "b661.dead",
            "1",
            true,
            false,
            Some(r#"{"k":4}"#),
        )
        .await;

        // 死信过滤：true 命中全部死信（含不可重试的截断死信），false 为互补集合
        let (rows, total) = svc
            .list_logs(b661_empty_query(Some(true)), 0)
            .await
            .unwrap();
        assert_eq!(
            total, 3,
            "平台视角：2 条可重试死信 + 1 条截断死信 + 租户5死信"
        );
        assert_eq!(rows.len(), 3);
        assert!(rows.iter().all(|r| r.dead_letter));
        let (rows, total) = svc
            .list_logs(b661_empty_query(Some(false)), 0)
            .await
            .unwrap();
        assert_eq!(total, 2, "非死信集合不得混入死信");
        assert!(rows.iter().all(|r| !r.dead_letter));
        let (rows, total) = svc.list_logs(b661_empty_query(None), 0).await.unwrap();
        assert_eq!(total, 5);
        assert_eq!(rows.len(), 5);
        let (_, total) = svc.list_logs(b661_empty_query(None), 5).await.unwrap();
        assert_eq!(total, 1, "租户管理员仅见本租户记录");
        assert_eq!(
            svc.export_logs(b661_empty_query(Some(true)), 0)
                .await
                .unwrap()
                .len(),
            3,
            "同步导出必须与列表同 deadLetter 过滤"
        );
        assert_eq!(
            svc.export_logs(b661_empty_query(Some(false)), 0)
                .await
                .unwrap()
                .len(),
            2,
            "导出 deadLetter=false 同样排除死信"
        );

        // 批量选择器只选可重试死信（截断死信排除），租户范围与列表同谓词
        let ids = svc
            .log_repo
            .find_dead_letter_ids_filtered(None, None, None, None, None, 50)
            .await
            .unwrap();
        assert_eq!(ids, vec![dead_retryable, _tenant5_dead]);
        let tenant_ids = svc
            .log_repo
            .find_dead_letter_ids_filtered(None, None, None, None, Some(5), 50)
            .await
            .unwrap();
        assert_eq!(tenant_ids, vec![_tenant5_dead]);
    }

    #[tokio::test]
    async fn b661_replay_dead_letters_delivers_once_and_clears_parent_dead_state() {
        let (url, server) = b658_spawn_listener(vec![200, 200]).await;
        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let svc = SysWebHookService::new(
            db.clone(),
            Arc::new(crate::shared_store::local_store::LocalStore::new(
                db.clone(),
            )),
        );
        let hook = b658_insert_hook(&db, url, 5).await;
        let first_id = b661_insert_log(
            &db,
            0,
            Some(hook.id),
            "http://127.0.0.1:1/old",
            "login.success",
            "1",
            true,
            false,
            Some(r#"{"b661":"one"}"#),
        )
        .await;
        let second_id = b661_insert_log(
            &db,
            0,
            Some(hook.id),
            "http://127.0.0.1:1/old",
            "login.success",
            "1",
            true,
            false,
            Some(r#"{"b661":"two"}"#),
        )
        .await;
        // 截断死信必须被选中器排除，不能被计入 selected/出站。
        let _truncated = b661_insert_log(
            &db,
            0,
            Some(hook.id),
            "http://127.0.0.1:1/old",
            "login.success",
            "1",
            true,
            true,
            Some("truncated"),
        )
        .await;

        let result = svc
            .replay_dead_letters(
                WebHookDeadLetterReplayDto {
                    hook_id: Some(hook.id),
                    event_type: Some("login.success".to_string()),
                    begin_time: None,
                    end_time: None,
                    limit: Some(10),
                },
                0,
            )
            .await
            .expect("批量重放应成功");
        assert_eq!(result.selected, 2);
        assert_eq!(result.succeeded, 2);
        assert_eq!(result.failed, 0);
        assert_eq!(result.skipped, 0);
        assert_eq!(
            result.selected,
            result.succeeded + result.failed + result.skipped
        );

        let reqs = server.await.unwrap();
        assert_eq!(reqs.len(), 2, "两条可重试死信各真实出站一次");
        assert!(reqs.iter().any(|r| r.contains("one")));
        assert!(reqs.iter().any(|r| r.contains("two")));
        for id in [first_id, second_id] {
            let parent = svc.get_log_by_id(id, 0).await.unwrap();
            assert!(!parent.dead_letter, "父行应已清除死信标记");
        }

        // 再次批量重放：已接管父行不再是死信，只选器返回 0，不再出站。
        let again = svc
            .replay_dead_letters(
                WebHookDeadLetterReplayDto {
                    hook_id: Some(hook.id),
                    event_type: Some("login.success".to_string()),
                    begin_time: None,
                    end_time: None,
                    limit: Some(10),
                },
                0,
            )
            .await
            .unwrap();
        assert_eq!(again.selected, 0);
        assert_eq!(again.succeeded, 0);

        let rows = crate::entity::sys_web_hook_log::Entity::find()
            .filter(WebHookLogColumn::HookId.eq(hook.id))
            .all(&db)
            .await
            .unwrap();
        assert_eq!(rows.len(), 5, "原 3 条死信 + 2 条重试子行");
        assert_eq!(
            rows.iter()
                .filter(|r| r.source.as_deref() == Some(LOG_SOURCE_RETRY)
                    && r.status == "0"
                    && !r.dead_letter)
                .count(),
            2,
            "成功子行应落库为 retry 来源且无死信标记"
        );
    }

    #[tokio::test]
    async fn b661_replay_dead_letters_counts_failure_and_rejects_invalid_limit() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let svc = SysWebHookService::new(
            db.clone(),
            Arc::new(crate::shared_store::local_store::LocalStore::new(
                db.clone(),
            )),
        );
        let dead_id = b661_insert_log(
            &db,
            0,
            None,
            "http://127.0.0.1:1/b661-unreachable",
            "b661.fail",
            "1",
            true,
            false,
            Some(r#"{"b661":"fail"}"#),
        )
        .await;

        let zero = svc
            .replay_dead_letters(
                WebHookDeadLetterReplayDto {
                    hook_id: None,
                    event_type: None,
                    begin_time: None,
                    end_time: None,
                    limit: Some(0),
                },
                0,
            )
            .await
            .expect_err("limit=0 必须拒绝");
        assert_eq!(zero.code, 400);
        let too_big = svc
            .replay_dead_letters(
                WebHookDeadLetterReplayDto {
                    hook_id: None,
                    event_type: None,
                    begin_time: None,
                    end_time: None,
                    limit: Some(DEAD_LETTER_REPLAY_MAX_LIMIT + 1),
                },
                0,
            )
            .await
            .expect_err("超过硬上限必须拒绝，不得静默截断");
        assert_eq!(too_big.code, 400);
        let still_dead = svc.get_log_by_id(dead_id, 0).await.unwrap();
        assert!(still_dead.dead_letter, "被拒绝的请求不得改变死信状态");

        let result = svc
            .replay_dead_letters(
                WebHookDeadLetterReplayDto {
                    hook_id: None,
                    event_type: Some("b661.fail".to_string()),
                    begin_time: None,
                    end_time: None,
                    limit: Some(5),
                },
                0,
            )
            .await
            .unwrap();
        assert_eq!(result.selected, 1);
        assert_eq!(result.succeeded, 0);
        assert_eq!(result.failed, 1);
        assert_eq!(result.skipped, 0);
        let parent = svc.get_log_by_id(dead_id, 0).await.unwrap();
        assert!(
            !parent.dead_letter,
            "人工/批量重放已接管父行（无论子行成败）；失败态由子行承接"
        );
    }

    #[test]
    fn b658_scheduler_registers_webhook_auto_retry_job() {
        let sched = include_str!("../scheduler/mod.rs");
        let prod = sched.split("#[cfg(test)]").next().unwrap_or(sched);
        assert!(prod.contains("webhook_retry_due"));
        assert!(prod.contains("WEBHOOK_AUTO_RETRY_BATCH"));
        assert!(
            prod.contains("process_due_retries(WEBHOOK_AUTO_RETRY_BATCH)"),
            "调度任务必须调用唯一自动重试入口 process_due_retries"
        );
        assert!(
            prod.contains("webhook_retry_round_lock_needed"),
            "内置任务必须纳入 cluster_mode 整轮锁治理"
        );
    }
}
