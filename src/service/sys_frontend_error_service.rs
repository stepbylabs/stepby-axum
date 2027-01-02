//! 前端异常与性能监控模块 Service 层（Tier-S #1）
//!
//! 职责：
//! - 批量上报（前端一次提交多条，含异常与 Web Vitals 指标，服务端截断字段后落库）
//! - 分页查询（level / source 精确、name 模糊、时间范围）
//! - 详情查询
//! - 批量删除（物理删除）/ 保留期清理
//! - 概览统计（按来源分布 + 最近 N 天每日 error 数）
//!
//! 不依赖任何 Web 框架类型（axum / tower / tower-http）。

use sea_orm::{DatabaseConnection, Set, TransactionTrait};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use crate::common::error::ServiceError;
use crate::common::page::{PageDomain, default_page_num, default_page_size};
use crate::common::sort::{self, SortOrder};
use crate::entity::sys_frontend_error::{
    ActiveModel as FrontendErrorActiveModel, Column as FrontendErrorColumn,
    Model as FrontendErrorModel,
};
use crate::repository::sys_frontend_error::{FrontendErrorFilter, SysFrontendErrorRepository};

// ==================== 字段长度上限（防前端上报超大内容撑爆库） ====================

const MAX_ITEMS_PER_REPORT: usize = 100;
/// 同一 `(level, source, message)` 在**单次批量**内的落库上限（b448）。
///
/// 立案：真机存量库出现过单条
/// `Resource load failed: IMG .../profile-*.webp` 累积 **64218 行**、单秒 350 行
/// 的自激上报（前端回退守卫失效导致无限重试，见 b448 的前端修复）。
/// 前端已加按 URL 的去重，但上报是**客户端行为**：旧版本客户端、被篡改的页面、
/// 脚本刷接口都能绕过。服务端必须有一道自己的闸。
///
/// 取 1 而不是"每批 N 条"：同一批里同一条消息重复出现，语义上就是"同一个事件被
/// 重试了 N 次"，落一条足够定位；保留 `count` 语义交给统计侧（按行聚合）。
const MAX_IDENTICAL_PER_REPORT: usize = 1;
const MAX_NAME_LEN: usize = 255;
const MAX_MESSAGE_LEN: usize = 2000;
const MAX_STACK_LEN: usize = 8000;
const MAX_USER_AGENT_LEN: usize = 512;
const MAX_LEVEL_LEN: usize = 16;
const MAX_SOURCE_LEN: usize = 32;

/// 性能采样来源（Web Vitals：LCP/FCP/CLS…）。保留期分档与页面默认排除都以它为准，
/// 因此收敛成一个常量，避免"清理按一个字面、查询按另一个字面"这种静默失配。
pub const SOURCE_VITAL: &str = "vital";
/// 允许的来源集合（超出归一化为 other，防枚举膨胀）
/// 对齐前端 errorHub.ErrorSource（api/download/vue/global/unhandledrejection/resource/other）+ Web Vitals 的 vital。
const ALLOWED_SOURCES: &[&str] = &[
    "api",
    "download",
    "vue",
    "global",
    "unhandledrejection",
    "resource",
    SOURCE_VITAL,
    "other",
];
/// 允许的级别集合（超出归一化为 info）
const ALLOWED_LEVELS: &[&str] = &["error", "warning", "info"];
/// 允许的设备类型集合（FCP-011 分桶；超出置 None，防枚举膨胀）
const ALLOWED_DEVICE_TYPES: &[&str] = &["mobile", "tablet", "desktop"];

/// 归一化 `exclude_source`（逗号分隔）→ 白名单内的去重来源列表。
///
/// - 空串/全空白/全非法 ⇒ `None`（不过滤）：`NOT IN (空)` 经 sea-query 折成永真 `1 = 1`，
///   与"没传"同义，交出去只会多出一条恒真谓词；
/// - 只保留 `ALLOWED_SOURCES` 内的值（与上报侧归一化同源，防止拼错就静默失效）；
/// - 大小写与空白容忍（`VITAL , other` ⇒ `["vital","other"]`）。
fn normalize_exclude_sources(raw: Option<&str>) -> Option<Vec<String>> {
    let raw = raw?;
    let mut out: Vec<String> = Vec::new();
    for part in raw.split(',') {
        let p = part.trim().to_ascii_lowercase();
        if p.is_empty() {
            continue;
        }
        if ALLOWED_SOURCES.contains(&p.as_str()) && !out.contains(&p) {
            out.push(p);
        }
    }
    if out.is_empty() { None } else { Some(out) }
}

/// 归一化单个 `source`（包含筛选）→ 白名单内的值。
///
/// 与 [`normalize_exclude_sources`] 同一份白名单：非法值 ⇒ `None`（不过滤）。
/// **为什么非法值不报 400**：列表侧一直是这样（静默丢弃），统计侧若改成报错，
/// 同一个拼错的参数在两处会给出两种结局——那正是本轮要消灭的"两套口径"。
fn normalize_source(raw: Option<&str>) -> Option<String> {
    let p = raw?.trim().to_ascii_lowercase();
    if p.is_empty() {
        return None;
    }
    ALLOWED_SOURCES.contains(&p.as_str()).then_some(p)
}

/// 「来源」这一维的**唯一**筛选语义（列表与统计共用）。
///
/// 名字与仓储层的 `SourceFilter`（保留期清理用的 `Only`/`Except` 枚举）刻意区分：
/// 那个是「清哪些来源」的一次性动作参数，这个是「查哪些来源」的查询谓词，
/// 两者语义不同、不得混用。
///
/// # 为什么需要一个类型而不是两个 `Option` 参数
///
/// b457 立案：`source`（包含）与 `exclude_source`（排除）是两个可以**同时**出现的
/// 参数，而它们互相矛盾。改造前两处各写一套谓词，于是：
///
/// ```text
/// GET /monitor/frontendError/list?source=vital&excludeSource=vital
/// → total=0      （两个谓词相与 ⇒ 恒空集）
/// GET /monitor/frontendError/stats?excludeSource=vital      ← 不认 source
/// → bySource=[{vital:6920}]                                  ← 与列表 0 条自相矛盾
/// ```
///
/// 真机取证（2026-12-03）：表里 6920 行**全是** `source='vital'`，页面默认
/// `excludeSource='vital'` ⇒ 用户在下拉框里选「vital」后**永远看到空列表**，
/// 而数据明明有 6920 条。这不是"筛选生效了"，而是两个开关打架且没人告诉用户。
///
/// 定案：**包含优先**。显式选了某个来源就是在问"给我看这个来源"，
/// 排除列表是"默认别烦我"的批量习惯，显式选择应当胜过默认习惯。
/// 具体：
/// - `source` 有值 ⇒ 只按它过滤，**忽略** `exclude_source`（并记录一次 debug，
///   让"我明明开了排除却还有 vital"这种疑问有据可查）；
/// - `source` 为空 ⇒ 按 `exclude_source` 排除（原有行为不变）。
///
/// 收成一个类型后，列表与统计**结构上**不可能再各写一套（`source_filter` 是
/// 唯一的谓词构造入口）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceScope {
    /// 命中这个来源（`None` = 不按来源收窄）
    pub include: Option<String>,
    /// 排除这些来源（`include` 有值时恒为空）
    pub exclude: Option<Vec<String>>,
}

impl SourceScope {
    /// 从**原始查询参数**构造（这是唯一构造入口，两个端点都走它）。
    ///
    /// 参数名与列表 DTO 一致：`source` / `exclude_source`。
    pub fn resolve(source: Option<&str>, exclude_source: Option<&str>) -> Self {
        let include = normalize_source(source);
        if include.is_some() {
            // 显式选择胜过默认排除（见类型文档）。`exclude` 归一为 None ⇒ 不产生
            // `NOT IN` 谓词，两个条件不会相与成空集。
            if normalize_exclude_sources(exclude_source).is_some() {
                tracing::debug!(
                    "来源筛选同时给了 source 与 excludeSource：按「包含优先」只取 source\
                     （否则两个谓词相与恒为空集，界面会显示「没有数据」而数据其实存在）"
                );
            }
            return Self {
                include,
                exclude: None,
            };
        }
        Self {
            include: None,
            exclude: normalize_exclude_sources(exclude_source),
        }
    }

    /// 是否完全没有来源约束（仓储据此跳过谓词构造）。
    pub fn is_empty(&self) -> bool {
        self.include.is_none() && self.exclude.as_ref().is_none_or(|v| v.is_empty())
    }
}

// ==================== DTO ====================

/// 单条上报项（前端 errorReporter / web-vitals 采集后批量提交）
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FrontendErrorItem {
    pub level: String,
    pub source: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub stack: Option<String>,
    #[serde(default)]
    pub page_url: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
    /// 设备类型分桶（FCP-011）：mobile / tablet / desktop；非法值置 None
    #[serde(default)]
    pub device_type: Option<String>,
    #[serde(default)]
    pub view_width: Option<i32>,
    #[serde(default)]
    pub view_height: Option<i32>,
    #[serde(default)]
    pub value: Option<f64>,
}

/// 批量上报请求体
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FrontendReportDto {
    pub items: Vec<FrontendErrorItem>,
}

/// 前端异常分页查询 DTO
#[derive(Debug, Clone, Deserialize, IntoParams, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FrontendErrorQueryDto {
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
    pub level: Option<String>,
    pub source: Option<String>,
    /// 来源**排除**列表（逗号分隔，如 `vital` 或 `vital,other`）。
    ///
    /// 为什么需要它：本表是"异常 + 性能埋点"统一表，实测 101 342 行里
    /// **101 272 行（99.93%）是 `source='vital'` 的 Web Vitals 采样**。
    /// `source` 只能等值命中 ⇒ 「前端错误」页首屏全是 `LCP=…`，
    /// 想只看异常得把 8 个来源逐个查一遍。这个字段让页面能"默认排除采样"。
    /// 只接受 `ALLOWED_SOURCES` 内的值（非法值丢弃，防枚举膨胀）。
    pub exclude_source: Option<String>,
    pub name: Option<String>,
    /// 设备类型分桶筛选（FCP-011）：mobile / tablet / desktop
    pub device_type: Option<String>,
    #[serde(alias = "params[beginTime]", default)]
    pub begin_time: Option<String>,
    #[serde(alias = "params[endTime]", default)]
    pub end_time: Option<String>,
    /// 显式「按租户筛选」（`[ui].tenant_filter` 决定前端是否给出入口）。
    ///
    /// 服务层把它与 `tenant_scope` **相与**（AND）⇒ 只能收窄、永不放宽：
    /// 租户操作者即便手工传他租户 id，结果集也只是空集，不存在越权读面。
    pub tenant_id: Option<i64>,
}

impl From<&FrontendErrorQueryDto> for PageDomain {
    fn from(dto: &FrontendErrorQueryDto) -> Self {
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

/// 概览统计的完整过滤参数（b707）。
///
/// 必须覆盖列表页的所有筛选维度：此前统计只吃时间 + 来源，页面上的
/// 租户筛选、级别、设备类型、错误名只作用于列表，造成同屏上下口径分裂。
#[derive(Debug, Clone, Default)]
pub struct FrontendErrorStatsParams {
    pub days: i64,
    pub range: Option<(chrono::NaiveDateTime, chrono::NaiveDateTime)>,
    pub level: Option<String>,
    pub source: Option<String>,
    pub exclude_source: Option<String>,
    pub name: Option<String>,
    pub device_type: Option<String>,
    pub tenant_id: Option<i64>,
}

/// 概览统计响应
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FrontendErrorStatsVo {
    /// 按来源分组计数
    pub by_source: Vec<SourceCount>,
    /// 最近 N 天每日 error 数
    pub daily: Vec<DailyErrorCount>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SourceCount {
    pub source: String,
    pub count: i64,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DailyErrorCount {
    pub date: String,
    pub count: i64,
}

// ==================== 辅助函数 ====================

/// 按字符数截断（含边界安全：非 ASCII 按字符而非字节截断）
fn truncate(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    s.chars().take(max_chars).collect()
}

/// 归一化字符串枚举字段：trim、空则 fallback、超长截断
fn normalize_enum(value: &str, allowed: &[&str], fallback: &str, max_len: usize) -> String {
    let v = value.trim();
    if allowed.contains(&v) {
        truncate(v, max_len)
    } else {
        fallback.to_string()
    }
}

fn opt_truncate(value: &Option<String>, max_chars: usize) -> Option<String> {
    value
        .as_deref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| truncate(s, max_chars))
}

/// 先脱敏再截断：截断在前会把"超长 URL 的尾巴"留下来、把要遮的值留在中间。
fn opt_redact_truncate(value: &Option<String>, max_chars: usize) -> Option<String> {
    value
        .as_deref()
        .map(crate::common::redact::redact_query_values)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(|s| truncate(&s, max_chars))
}

/// page_url 走更强的 URL 归一（丢弃凭据键与 hash、只保留参数名）。
/// 边界兜底：客户端是用户可改的外部输入，前端脱敏只决定"大多数请求有多干净"。
fn opt_sanitize_page_url(value: &Option<String>) -> Option<String> {
    value
        .as_deref()
        .map(crate::common::redact::sanitize_telemetry_page_url)
        .filter(|s| !s.is_empty())
}

// ==================== Service ====================

/// 允许排序的前端异常列白名单（数据库列名 snake_case；前端 prop 经 camel_to_snake 归一后匹配）。
///
/// 覆盖业务展示列（主键、级别、来源、错误名、错误信息、页面 URL、User-Agent、
/// 设备类型、指标数值、上报用户、时间；大文本列 user_agent 排序无害）；
/// `tenant_id` 等内部列与调试用超大文本列（stack）不开放动态排序。
const SORTABLE_COLUMNS: &[(&str, FrontendErrorColumn)] = &[
    ("id", FrontendErrorColumn::Id),
    ("level", FrontendErrorColumn::Level),
    ("source", FrontendErrorColumn::Source),
    ("name", FrontendErrorColumn::Name),
    ("message", FrontendErrorColumn::Message),
    ("page_url", FrontendErrorColumn::PageUrl),
    ("user_agent", FrontendErrorColumn::UserAgent),
    ("device_type", FrontendErrorColumn::DeviceType),
    ("value", FrontendErrorColumn::Value),
    ("user_name", FrontendErrorColumn::UserName),
    ("create_time", FrontendErrorColumn::CreateTime),
];

/// 前端异常与性能监控 Service
#[derive(Clone)]
pub struct SysFrontendErrorService {
    repo: SysFrontendErrorRepository,
}

/// 归一化设备类型：trim 后命中白名单才保留（与落库/指标同源）。
fn normalize_device_type(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|s| ALLOWED_DEVICE_TYPES.contains(s))
        .map(str::to_string)
}

/// 将一条上报归一成**落库与指标共用**的规范形态（b706）。
///
/// 旧实现里去重键用原始 `level`/`source`，落库才 `normalize_enum`：`critical` 与
/// `info` 都落库为 `info`，却因原始键不同绕过 `MAX_IDENTICAL_PER_REPORT` 折叠闸；
/// 指标判断又直接比较原始 `source == "vital"`、原始 `device_type`，带空白的
/// `" vital "`/`" mobile "` 落库已归一却被指标跳过（落库与指标两套口径）。
/// 现在只归一一次，后续去重、指标与落库消费同一份规范值。
fn canonicalize_item(mut it: FrontendErrorItem) -> FrontendErrorItem {
    it.level = normalize_enum(&it.level, ALLOWED_LEVELS, "info", MAX_LEVEL_LEN);
    it.source = normalize_enum(&it.source, ALLOWED_SOURCES, "other", MAX_SOURCE_LEN);
    it.device_type = normalize_device_type(it.device_type.as_deref());
    it
}

/// 同批内按**规范化后的** `(level, source, message)` 去重（b448），
/// 最多保留 `MAX_IDENTICAL_PER_REPORT` 条。
///
/// 抽成纯函数是为了能被单测直接钉住——藏在 async 方法体里就只能靠集成测试，
/// 而这类"兜底闸"恰恰最容易在重构时被顺手删掉且无人发现。
///
/// 归一化口径与落库侧一致：`level`/`source` 按枚举白名单归一（非法值回落
/// `info`/`other`，因此同一非法枚举变体不能放大同批条数），`message` 去首尾空白；
/// 返回的就是规范形态，供落库与指标直接消费。
pub(crate) fn dedupe_identical(items: Vec<FrontendErrorItem>) -> Vec<FrontendErrorItem> {
    let mut seen: std::collections::HashMap<(String, String, String), usize> =
        std::collections::HashMap::new();
    items
        .into_iter()
        .map(canonicalize_item)
        .filter(|it| {
            let key = (
                it.level.clone(),
                it.source.clone(),
                it.message.as_deref().unwrap_or("").trim().to_string(),
            );
            let n = seen.entry(key).or_insert(0);
            *n += 1;
            *n <= MAX_IDENTICAL_PER_REPORT
        })
        .collect()
}

impl SysFrontendErrorService {
    pub fn new(db: DatabaseConnection) -> Self {
        Self {
            repo: SysFrontendErrorRepository::new(db),
        }
    }

    /// 批量上报（返回实际落库条数）。items 超过 MAX_ITEMS_PER_REPORT 时截断丢弃多余项。
    pub async fn report(
        &self,
        items: Vec<FrontendErrorItem>,
        user_name: Option<String>,
        tenant_id: i64,
    ) -> Result<u64, ServiceError> {
        let items: Vec<FrontendErrorItem> = items.into_iter().take(MAX_ITEMS_PER_REPORT).collect();
        if items.is_empty() {
            return Ok(0);
        }
        // b448：同批内按 (level, source, message) 去重，最多保留 MAX_IDENTICAL_PER_REPORT 条。
        // 这是服务端对"客户端自激上报"的兜底闸——前端去重（按资源 URL、一小时一条）
        // 只对**新版本客户端**生效，旧客户端仍可能把同一句错误刷成几万行。
        let items = dedupe_identical(items);
        if items.is_empty() {
            return Ok(0);
        }
        let models: Vec<FrontendErrorActiveModel> = items
            .into_iter()
            .map(|it| {
                // FCP-010：vitals 同步观察进 Prometheus 直方图/gauge（与落库同源），
                // 供 stepby-frontend-vitals 告警组做 P95 退化检测。
                // b706：source/device 已在 dedupe_identical 中按落库白名单归一，
                // 这里直接用规范值，禁止再对原始字符串比较（否则 " vital "/" mobile " 落库了却漏指标）。
                if it.source == SOURCE_VITAL
                    && let (Some(name), Some(value)) = (
                        it.name.as_deref().map(str::trim).filter(|s| !s.is_empty()),
                        it.value,
                    )
                {
                    let device = it.device_type.as_deref().unwrap_or("unknown");
                    if name == "CLS" {
                        crate::observability::metrics::MetricsRegistry::global()
                            .set_frontend_cls(device, value);
                    } else {
                        crate::observability::metrics::MetricsRegistry::global()
                            .record_frontend_vital(name, device, value / 1000.0);
                    }
                }
                FrontendErrorActiveModel {
                    level: Set(it.level.clone()),
                    source: Set(it.source.clone()),
                    name: Set(opt_truncate(&it.name, MAX_NAME_LEN)),
                    // b132：遥测落库前脱敏（查询值遮蔽 / 凭据键丢弃），C.9 边界兜底
                    message: Set(opt_redact_truncate(&it.message, MAX_MESSAGE_LEN)),
                    stack: Set(opt_redact_truncate(&it.stack, MAX_STACK_LEN)),
                    page_url: Set(opt_sanitize_page_url(&it.page_url)),
                    user_agent: Set(opt_truncate(&it.user_agent, MAX_USER_AGENT_LEN)),
                    device_type: Set(it.device_type.clone()),
                    view_width: Set(it.view_width),
                    view_height: Set(it.view_height),
                    value: Set(it.value),
                    user_name: Set(user_name.clone()),
                    // 多租户：上报记录归属上报者租户（平台 0），供列表/统计按租户收敛
                    tenant_id: Set(tenant_id),
                    // 批量 insert_many 不触发 ActiveModelBehavior::before_save，
                    // 故 create_time 必须在此显式写入，否则落库为 NULL 且破坏按天聚合统计。
                    create_time: Set(Some(crate::common::datetime::now_naive())),
                    ..Default::default()
                }
            })
            .collect();
        let affected = self.repo.insert_many(models).await?;
        Ok(affected)
    }

    /// 分页查询
    ///
    /// `tenant_scope`：租户操作者 → `Some(tid)` 仅本租户记录；平台 → `None` 全量。
    pub async fn get_page(
        &self,
        query: FrontendErrorQueryDto,
        tenant_scope: Option<i64>,
    ) -> Result<(Vec<FrontendErrorModel>, u64), ServiceError> {
        let page = PageDomain::from(&query);
        // 动态排序：白名单命中才生效，未命中/缺省由 repository 回退默认排序
        let sort = page.order_by_column.as_deref().and_then(|prop| {
            sort::resolve_column::<crate::entity::sys_frontend_error::Entity>(
                prop,
                SORTABLE_COLUMNS,
            )
            .map(|col| SortOrder::new(col, sort::parse_direction(page.is_asc.as_deref())))
        });
        let __time_range = crate::common::datetime::parse_query_range(
            query.begin_time.as_deref(),
            query.end_time.as_deref(),
        )?;
        let begin = __time_range.begin;
        let end = __time_range.end;
        // 来源维的唯一裁决点（`source` 与 `excludeSource` 的冲突语义见 `SourceScope`）。
        // 列表与统计都从它出发 ⇒ 两个面结构上不可能再各写一套口径。
        let scope = SourceScope::resolve(query.source.as_deref(), query.exclude_source.as_deref());
        let filter = FrontendErrorFilter {
            level: query.level,
            source: scope.include,
            exclude_source: scope.exclude,
            name: query.name,
            device_type: query.device_type,
            begin_time: begin,
            end_time: end,
            tenant_scope,
            tenant_filter: query.tenant_id,
        };
        let (rows, total) = self
            .repo
            .find_page_filtered(page.offset(), page.limit(), &filter, sort)
            .await?;
        Ok((rows, total))
    }

    /// 详情查询（不存在返回 ServiceError::not_found）
    ///
    /// `operator_tid`：租户操作者只能查询本租户记录（越权统一按不存在处理，避免存在性泄露）；
    /// 平台（0）放行。
    pub async fn get_by_id(
        &self,
        id: i64,
        operator_tid: i64,
    ) -> Result<FrontendErrorModel, ServiceError> {
        let model = self.repo.find_by_id(id).await?.ok_or_else(|| {
            ServiceError::not_found(&crate::tr!("error.frontend_error.not_found"))
        })?;
        if !crate::common::tenant::tenant_allowed(operator_tid, model.tenant_id) {
            return Err(ServiceError::not_found(&crate::tr!(
                "error.frontend_error.not_found"
            )));
        }
        Ok(model)
    }

    /// 批量删除（物理删除）
    ///
    /// 多租户：`tenant_scope = Some(tid)` → 仅删除本租户记录；`None`（平台）→ 不过滤。
    pub async fn remove(
        &self,
        ids: Vec<i64>,
        tenant_scope: Option<i64>,
    ) -> Result<(), ServiceError> {
        self.repo.delete_by_ids(ids, tenant_scope).await?;
        Ok(())
    }

    /// 保留期清理：仅删除 days 天前的记录，返回受影响行数
    ///
    /// 多租户：`tenant_scope = Some(tid)` → 仅清理本租户记录；`None`（平台）→ 全量。
    pub async fn clean(&self, days: i64, tenant_scope: Option<i64>) -> Result<u64, ServiceError> {
        let cutoff = crate::common::datetime::cutoff_days_ago(days);
        let result = self.repo.delete_older_than(cutoff, tenant_scope).await?;
        Ok(result.rows_affected)
    }

    /// 按「性能采样 / 其余」两档清理保留期（批七十九）。
    ///
    /// 两档谓词 `source IN (vital)` 与 `source NOT IN (vital)` **互斥且并集覆盖全表**，
    /// 所以合起来与改造前那一次无条件删除清得一样干净——不存在"分档后漏清某类来源"，
    /// 也不存在同一行被删两次。
    ///
    /// 多租户与 [`Self::clean`] 同口径：`tenant_scope = Some(tid)` 仅清本租户，
    /// `None`（平台）不过滤。读侧与写侧共用同一个谓词参数，不做二次推导。
    ///
    /// 返回 `(vitals 行数, 其余行数)`。
    pub async fn clean_split_vital(
        &self,
        vital_days: i64,
        other_days: i64,
        tenant_scope: Option<i64>,
    ) -> Result<(u64, u64), ServiceError> {
        use crate::repository::sys_frontend_error::SourceFilter;
        // b271：两档删除**同事务**。两条谓词互斥且并集覆盖全表，但"语义上分两刀"不等于
        // "可以各自提交"——第二条失败时第一条已落库，函数却返回 Err：调度器只看到一次失败，
        // 下轮重跑只补删其余，`(vitals, others)` 的计数与真实清理量对不上，且这半次清理
        // 无法区分"本来就没有 vital"与"已经删过"。与 `sys_web_hook_service::clean_logs`
        // 的"两删同事务、任一失败整体回滚"口径对齐。
        let now = crate::common::datetime::now_naive();
        let repo = self.repo.clone();
        let db = repo.db().clone();
        let (vitals, others) = db
            .transaction::<_, (u64, u64), sea_orm::DbErr>(|txn| {
                Box::pin(async move {
                    let vital = [SOURCE_VITAL.to_string()];
                    let vital_cutoff =
                        crate::common::datetime::days_ago_saturating(now, vital_days);
                    let other_cutoff =
                        crate::common::datetime::days_ago_saturating(now, other_days);
                    let vitals = repo
                        .delete_older_than_sources_conn(
                            txn,
                            vital_cutoff,
                            tenant_scope,
                            SourceFilter::Only(&vital),
                        )
                        .await?;
                    let others = repo
                        .delete_older_than_sources_conn(
                            txn,
                            other_cutoff,
                            tenant_scope,
                            SourceFilter::Except(&vital),
                        )
                        .await?;
                    Ok((vitals, others))
                })
            })
            .await
            .map_err(ServiceError::from)?;
        Ok((vitals, others))
    }

    /// 按时间范围清理（物理删除 `[begin, end]` 区间，任一侧可为空）
    ///
    /// 多租户：`tenant_scope = Some(tid)` → 仅清理本租户记录；`None`（平台）→ 全量。
    pub async fn clean_by_range(
        &self,
        begin_time: Option<String>,
        end_time: Option<String>,
        tenant_scope: Option<i64>,
    ) -> Result<u64, ServiceError> {
        // b419：与 logininfor/operlog 共用 `common::cleanup_range` 判据。
        // 旧实现把空白串解析成 None 后调 `delete_by_time_range(None, None)`：
        // 接口文档承诺"删除保留期之外"（无参分支保留最近 30 天），`params[beginTime]=&params[endTime]=`
        // 却会清空本租户**全部**前端异常记录。`*_by_range` 拿不到区间一律 400。
        let Some(range) = crate::common::cleanup_range::parse_cleanup_range(
            begin_time.as_deref(),
            end_time.as_deref(),
        )?
        else {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.common.cleanup_range_both_required"
            )));
        };
        let result = self
            .repo
            .delete_by_time_range(Some(range.begin), Some(range.end), tenant_scope)
            .await?;
        Ok(result.rows_affected)
    }

    /// 概览统计：来源分布 + 每日条数（**与列表同一过滤口径**）
    ///
    /// `range = Some((begin, end))`：跟随页面列表的时间筛选（b338，结束时间含当天整天）；
    /// `None`：最近 `days` 天（从今天往前推，含今天）。
    /// `tenant_scope`：租户操作者 → `Some(tid)` 仅统计本租户；平台 → `None` 全量。
    /// 其余过滤维度（来源、级别、设备类型、错误名、显式租户）全部经同一个
    /// [`FrontendErrorFilter`] 下发到 `stats_by_source` 与 `stats_daily_errors`，
    /// 与 `get_page` 共用谓词构造（b707：补齐此前只有列表生效的筛选维度）。
    pub async fn get_stats(
        &self,
        params: FrontendErrorStatsParams,
        tenant_scope: Option<i64>,
    ) -> Result<FrontendErrorStatsVo, ServiceError> {
        let (begin, end) = match params.range {
            Some((begin, end)) => {
                // 跨度上限 366 天：日报表按月/季看足够，再大就变成全量扫描（本端点无分页）
                if begin > end || (end.date() - begin.date()).num_days() >= 366 {
                    return Err(ServiceError::bad_request(&crate::tr!(
                        "error.frontend_error.range_invalid"
                    )));
                }
                (begin, end)
            }
            None => {
                // b346：窗口两端都按**本地**自然日（与列表日期筛选同源）。改造前用 UTC 日界，
                // +08 部署下窗口是「北京 08:00 … 次日 08:00」，与用户按"最近 N 天"筛出的
                // 行数差一段；终点也从 `today 23:59:59`（UTC 解释）改成"本地明天零点前 1 秒"。
                let today = crate::common::datetime::today_local();
                let start = today - chrono::Duration::days(params.days.clamp(1, 365) - 1);
                let begin = crate::common::datetime::local_day_start_utc(start)
                    .unwrap_or_else(|| start.and_time(chrono::NaiveTime::MIN));
                let end =
                    crate::common::datetime::local_day_start_utc(today + chrono::Duration::days(1))
                        .map(|d| d - chrono::Duration::seconds(1))
                        .unwrap_or_else(|| {
                            today.and_time(
                                chrono::NaiveTime::from_hms_opt(23, 59, 59)
                                    .expect("23:59:59 是合法时刻常量"),
                            )
                        });
                (begin, end)
            }
        };
        // 来源维的唯一裁决点（与 `get_page` 同一处）：两个子查询共用同一份结果，
        // 各算一次就会出现「分布排了 vital、趋势没排」这类第三条口径。
        let scope =
            SourceScope::resolve(params.source.as_deref(), params.exclude_source.as_deref());
        let filter = FrontendErrorFilter {
            level: params.level,
            source: scope.include,
            exclude_source: scope.exclude,
            name: params.name,
            device_type: params.device_type,
            begin_time: Some(begin),
            end_time: Some(end),
            tenant_scope,
            tenant_filter: params.tenant_id,
        };
        let by_source = self
            .repo
            .stats_by_source(&filter)
            .await?
            .into_iter()
            .map(|(source, count)| SourceCount { source, count })
            .collect();
        let daily = self
            .repo
            .stats_daily_errors(&filter)
            .await?
            .into_iter()
            .map(|(date, count)| DailyErrorCount { date, count })
            .collect();
        Ok(FrontendErrorStatsVo { by_source, daily })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// b706：去重键必须使用与落库相同的枚举归一结果，否则非法枚举变体
    /// （如 `critical` 与合法 `info` 都落成 `info`）会绕过单批折叠闸。
    #[test]
    fn dedupe_collapses_items_that_share_normalized_storage_values() {
        let mk = |level: &str, source: &str, msg: &str| FrontendErrorItem {
            level: level.to_string(),
            source: source.to_string(),
            name: None,
            message: Some(msg.to_string()),
            stack: None,
            page_url: None,
            user_agent: None,
            device_type: None,
            view_width: None,
            view_height: None,
            value: None,
        };
        let out = dedupe_identical(vec![
            mk("critical", "not-a-source", "same"),
            mk("info", "other", "same"),
            mk("CRITICAL", " OTHER ", " same "),
        ]);
        assert_eq!(out.len(), 1, "规范化后同一事件必须折叠成一条");
        assert_eq!(out[0].level, "info");
        assert_eq!(out[0].source, "other");
    }

    /// b706：`vital` 来源与设备类型必须返回规范值，供落库与指标同源消费。
    #[test]
    fn dedupe_normalizes_vital_source_and_device_for_metrics() {
        let mk = |name: &str, source: &str, device: Option<&str>| FrontendErrorItem {
            level: " info ".to_string(),
            source: source.to_string(),
            name: Some(name.to_string()),
            message: Some(name.to_string()),
            stack: None,
            page_url: None,
            user_agent: None,
            device_type: device.map(str::to_string),
            view_width: None,
            view_height: None,
            value: Some(1200.0),
        };
        let out = dedupe_identical(vec![
            mk(" LCP ", " vital ", Some(" mobile ")),
            mk("CLS", "vital", Some("bogus")),
        ]);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].level, "info");
        assert_eq!(out[0].source, SOURCE_VITAL);
        assert_eq!(out[0].device_type.as_deref(), Some("mobile"));
        assert_eq!(out[1].source, SOURCE_VITAL);
        assert_eq!(out[1].device_type, None, "白名单外设备类型必须置空");
    }

    /// b706 形状锁：report 消费的去重结果必须是规范值，且指标/落库不得再按原始值判断。
    #[test]
    fn report_consumes_canonicalized_item_for_storage_and_metrics() {
        let src = include_str!("sys_frontend_error_service.rs");
        let prod = src
            .split("#[cfg(test)]")
            .next()
            .expect("测试模块边界必须存在");
        let start = prod
            .find("pub async fn report(")
            .expect("report 必须在生产段");
        let rest = &prod[start + 1..];
        let end = rest
            .find("\n    pub async fn ")
            .map(|i| i + 1)
            .unwrap_or(rest.len());
        let body = &prod[start..start + 1 + end];
        assert!(
            body.contains("let items = dedupe_identical(items);"),
            "report 必须先做规范化去重"
        );
        assert!(
            body.contains("it.source == SOURCE_VITAL") && !body.contains("it.source == \"vital\""),
            "指标判断必须使用规范来源常量，不得比较原始字面量"
        );
        assert_eq!(
            body.matches("normalize_enum(").count(),
            0,
            "report 不得自行再归一一次（会与去重键形成两套口径）"
        );
        assert!(
            body.contains("level: Set(it.level.clone())")
                && body.contains("source: Set(it.source.clone())")
                && body.contains("device_type: Set(it.device_type.clone())"),
            "落库字段必须直接消费规范化后的枚举/设备值"
        );
    }

    /// b448：同批内同一事件的重复上报必须被折叠。
    ///
    /// 立案：存量库曾出现单条资源错误累积 64218 行（前端回退守卫失效导致自激）。
    /// 前端已修，但服务端必须有独立闸——旧客户端/脚本不受前端代码约束。
    #[test]
    fn identical_items_in_one_batch_are_collapsed() {
        let mk = |msg: &str, level: &str| FrontendErrorItem {
            level: level.to_string(),
            source: "resource".to_string(),
            name: None,
            message: Some(msg.to_string()),
            stack: None,
            page_url: None,
            user_agent: None,
            device_type: None,
            view_width: None,
            view_height: None,
            value: None,
        };
        let input = vec![
            mk("Resource load failed: IMG /a.webp", "warning"),
            mk("Resource load failed: IMG /a.webp", "warning"),
            mk("Resource load failed: IMG /a.webp", "warning"),
            mk("Resource load failed: IMG /b.webp", "warning"),
            mk("boom", "error"),
        ];
        let out = dedupe_identical(input);
        // 同一 message 只留 1 条；不同 message 各自保留
        assert_eq!(
            out.len(),
            3,
            "实际 {:?}",
            out.iter().map(|i| i.message.clone()).collect::<Vec<_>>()
        );
    }

    /// 归一化口径：尾随空白不得让同一事件被当成两条（否则闸形同虚设）。
    #[test]
    fn dedupe_ignores_surrounding_whitespace() {
        let mk = |msg: &str| FrontendErrorItem {
            level: " warning ".to_string(),
            source: " resource ".to_string(),
            name: None,
            message: Some(msg.to_string()),
            stack: None,
            page_url: None,
            user_agent: None,
            device_type: None,
            view_width: None,
            view_height: None,
            value: None,
        };
        let out = dedupe_identical(vec![mk("x"), mk("x  "), mk(" x")]);
        assert_eq!(out.len(), 1);
    }

    /// 不同 level/source 的同一句话不算重复（error 与 warning 是两个事实）。
    #[test]
    fn dedupe_key_includes_level_and_source() {
        let mk = |level: &str, source: &str| FrontendErrorItem {
            level: level.to_string(),
            source: source.to_string(),
            name: None,
            message: Some("same".to_string()),
            stack: None,
            page_url: None,
            user_agent: None,
            device_type: None,
            view_width: None,
            view_height: None,
            value: None,
        };
        let out = dedupe_identical(vec![
            mk("error", "global"),
            mk("warning", "global"),
            mk("error", "api"),
        ]);
        assert_eq!(out.len(), 3);
    }

    /// 空批与单条批不变形。
    #[test]
    fn dedupe_handles_degenerate_batches() {
        assert!(dedupe_identical(vec![]).is_empty());
        let one = vec![FrontendErrorItem {
            level: "error".to_string(),
            source: "global".to_string(),
            name: None,
            message: Some("only".to_string()),
            stack: None,
            page_url: None,
            user_agent: None,
            device_type: None,
            view_width: None,
            view_height: None,
            value: None,
        }];
        assert_eq!(dedupe_identical(one).len(), 1);
    }

    /// `exclude_source` 归一化：只留白名单、去重、容忍空白与大小写。
    ///
    /// 为什么这条必须钉住：它是页面"默认排除性能采样"的唯一开关。若拼错/传了非法值就
    /// 静默变成 `None`（不过滤），页面会悄悄退回"首屏全是 LCP 采样"的老样子，
    /// 而没有任何报错——正是本项目一直在防的"判据静默失效"。
    #[test]
    fn normalize_exclude_sources_filters_and_dedupes() {
        // 正常单值
        assert_eq!(
            normalize_exclude_sources(Some("vital")),
            Some(vec!["vital".to_string()])
        );
        // 多值 + 空白 + 大小写
        assert_eq!(
            normalize_exclude_sources(Some(" VITAL , other ")),
            Some(vec!["vital".to_string(), "other".to_string()])
        );
        // 重复值只留一个
        assert_eq!(
            normalize_exclude_sources(Some("vital,vital")),
            Some(vec!["vital".to_string()])
        );
        // 非法值全丢弃 ⇒ 不过滤（与"没传"同义；`NOT IN (空)` 折成永真，交出去只是多一条恒真谓词）
        assert_eq!(normalize_exclude_sources(Some("not-a-source")), None);
        assert_eq!(normalize_exclude_sources(Some(" , , ")), None);
        // 缺省/空串 ⇒ 不过滤
        assert_eq!(normalize_exclude_sources(None), None);
        assert_eq!(normalize_exclude_sources(Some("")), None);
    }

    /// b457：`source` 与 `excludeSource` 的冲突语义——**包含优先**。
    ///
    /// 立案（真机取证，2026-12-03）：
    /// ```text
    /// GET /monitor/frontendError/list?source=vital&excludeSource=vital   → total=0
    /// 直查库：6920 行，全部 source='vital'
    /// ```
    /// 两个谓词相与 ⇒ 恒空集，而界面把它显示成"没有数据"。页面默认
    /// `excludeSource='vital'` + 下拉框可选 `vital` ⇒ 用户选了 vital **永远看不到数据**，
    /// 而数据明明有 6920 条。这不是"筛选生效了"，是两个开关打架且没人告诉用户。
    ///
    /// 判据（双向）：
    /// - 正向：`source` 有值时 `exclude` 必须被清空（否则会相与成空集）；
    /// - 反向控制组：`source` 为空时必须**保留**排除列表（否则"默认排除采样"失效，
    ///   首屏又被 99.93% 的采样占满——那是 b450 修过的另一半）。
    #[test]
    fn source_include_wins_over_exclude() {
        // ① 冲突：包含优先，排除被清空
        let scope = SourceScope::resolve(Some("vital"), Some("vital"));
        assert_eq!(
            scope.include.as_deref(),
            Some("vital"),
            "显式选择的来源必须生效"
        );
        assert_eq!(
            scope.exclude, None,
            "source 有值时必须清空排除列表——否则 `source = ? AND source NOT IN (?)` 恒空集，\
             界面显示「没有数据」而数据其实存在（b457 真机：6920 行 vital 显示 0 条）"
        );
        assert!(
            !scope.is_empty(),
            "冲突场景下必须仍有来源约束（不能退化成全量）"
        );

        // ② 反向控制组：不含 source 时排除列表必须保留（b450 的默认排除采样不能被本轮改回去）
        let scope = SourceScope::resolve(None, Some("vital"));
        assert_eq!(scope.include, None);
        assert_eq!(
            scope.exclude,
            Some(vec!["vital".to_string()]),
            "没选来源时排除列表必须生效（否则首屏被 99.93% 的性能采样占满，b450 已立案）"
        );

        // ③ 只给 source：只按它过滤
        let scope = SourceScope::resolve(Some("vue"), None);
        assert_eq!(scope.include.as_deref(), Some("vue"));
        assert_eq!(scope.exclude, None);

        // ④ 都不给：无约束
        assert!(SourceScope::resolve(None, None).is_empty());

        // ⑤ 非法值一律丢弃（与列表侧既有行为一致，不因"选了非法来源"变成 400）
        assert!(SourceScope::resolve(Some("not-a-source"), None).is_empty());
        assert!(SourceScope::resolve(Some("  "), None).is_empty());
        // ⑥ 大小写与空白容忍
        assert_eq!(
            SourceScope::resolve(Some(" VUE "), None).include.as_deref(),
            Some("vue")
        );
    }

    /// b457：统计与列表必须吃**同一份**来源裁决（两个面各写一套必然漂到"同屏两套口径"）。
    ///
    /// 上一轮 b450 只修了 `excludeSource` 的转发，本轮发现 `source` 完全没进统计：
    /// 选了来源之后列表被收窄、分布图仍画全量。本判据从**源码结构**钉住
    /// "两个端点都调 `SourceScope::resolve`"，而不是断言某个具体 SQL。
    #[test]
    fn list_and_stats_share_one_source_scope() {
        let src = include_str!("sys_frontend_error_service.rs");
        let prod = src
            .split("#[cfg(test)]")
            .next()
            .expect("测试模块边界必须存在");

        // 采集面自检：两个端点都在场（否则下面的计数毫无意义）
        for anchor in ["pub async fn get_page(", "pub async fn get_stats("] {
            assert!(prod.contains(anchor), "采集面塌陷：{anchor} 不在生产段");
        }
        let calls = prod.matches("SourceScope::resolve(").count();
        assert_eq!(
            calls, 2,
            "`SourceScope::resolve` 必须被列表与统计各调一次（实际 {calls} 次）——\
             少一处就意味着那个面又回到了「自己的口径」"
        );

        // 反向控制组：`normalize_exclude_sources` 不得被这两个端点直接调用
        // （它只是 `SourceScope` 的内部实现细节；直调等于绕过冲突裁决）
        let stats_at = prod.find("pub async fn get_stats(").expect("get_stats");
        let page_at = prod.find("pub async fn get_page(").expect("get_page");
        for (name, at) in [("get_stats", stats_at), ("get_page", page_at)] {
            let rest = &prod[at..];
            let end = rest[1..]
                .find("\n    pub async fn ")
                .map(|i| i + 1)
                .unwrap_or(rest.len());
            let body = &rest[..end];
            assert!(
                !body.contains("normalize_exclude_sources("),
                "{name} 直接调了 `normalize_exclude_sources`（绕过 `SourceScope` 的冲突裁决 ⇒ \
                 会在 source 与 excludeSource 同时存在时相与成空集）"
            );
        }
    }

    /// 多字节按**字符**截断（按字节截会在汉字中间切片 panic 或产出乱码）。
    #[test]
    fn truncate_counts_characters_not_bytes() {
        assert_eq!(truncate("abcde", 3), "abc");
        assert_eq!(truncate("中文测试消息", 2), "中文");
        assert_eq!(truncate("中文测试消息", 100), "中文测试消息");
        assert_eq!(truncate("", 5), "");
        // 混合：emoji 的组合序列按 char 计（此处钉住实现口径 = Unicode Scalar Value）
        assert_eq!(truncate("a中b", 2), "a中");
    }

    /// 枚举白名单归一：命中取值、未命中回兜底、带空白先 trim。
    #[test]
    fn normalize_enum_allows_only_whitelisted_values() {
        assert_eq!(
            normalize_enum("error", ALLOWED_LEVELS, "error", MAX_LEVEL_LEN),
            "error"
        );
        assert_eq!(
            normalize_enum("  warning ", ALLOWED_LEVELS, "error", MAX_LEVEL_LEN),
            "warning"
        );
        // 白名单外一律回落（不允许任意字符串入库污染分级面）
        assert_eq!(
            normalize_enum("ERROR", ALLOWED_LEVELS, "error", MAX_LEVEL_LEN),
            "error"
        );
        assert_eq!(
            normalize_enum("fatal", ALLOWED_LEVELS, "error", MAX_LEVEL_LEN),
            "error"
        );
        assert_eq!(
            normalize_enum("", ALLOWED_LEVELS, "error", MAX_LEVEL_LEN),
            "error"
        );
        assert_eq!(
            normalize_enum("unknown", ALLOWED_SOURCES, "console", MAX_SOURCE_LEN),
            "console"
        );
    }

    /// 可选字段：空白视为缺失（None），非空白按字符截断。
    #[test]
    fn opt_truncate_treats_blank_as_absent() {
        assert_eq!(opt_truncate(&None, 10), None);
        assert_eq!(opt_truncate(&Some(String::new()), 10), None);
        assert_eq!(opt_truncate(&Some("   ".to_string()), 10), None);
        assert_eq!(
            opt_truncate(&Some("  hello  ".to_string()), 10),
            Some("hello".to_string())
        );
        assert_eq!(
            opt_truncate(&Some("中文测试消息".to_string()), 2),
            Some("中文".to_string())
        );
    }
}
