//! 用户消息偏好 + 免打扰模块 Service 层
//!
//! 职责：
//! - 查询当前用户的消息偏好（无记录时返回默认值：全量接收、免打扰关闭）
//! - 更新当前用户的消息偏好 / 免打扰（幂等 upsert，取值与时间格式严格校验）
//! - 投递 enforcement：向投递路径（通知公告邮件、站内信）提供「是否应通知某用户」的判定，
//!   未配置偏好（缺省行）一律视为全量接收，保证默认行为不被破坏
//!
//! 分层约束：不依赖任何 Web 框架类型（axum / tower / tower-http），
//! 数据访问委托 Repository 层，状态/错误使用 ServiceError。

use garde::Validate;
use sea_orm::{ConnectionTrait, DatabaseConnection, TransactionTrait};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::sync::Arc;
use utoipa::ToSchema;

use crate::common::error::ServiceError;
use crate::entity::sys_user_pref::Model as PrefModel;
use crate::repository::sys_user_pref::SysUserPrefRepository;
use crate::service::async_import_service::AsyncImportModule;
use crate::service::download_share_service::{
    DOWNLOAD_SHARE_HISTORY_RETENTION_MS, DownloadShareLink, MAX_ACTIVE_DOWNLOAD_SHARES_PER_TASK,
    MAX_DOWNLOAD_SHARES_PER_USER, constant_time_eq, extra_download_shares,
    extra_with_download_shares,
};
use crate::service::export_preset_service::{
    ExportSubscription, ExportSubscriptionNotifyUpdate, ExportSubscriptionRunUpdate,
    ExportTemplate, ValidatedExportSubscription, ValidatedExportTemplate,
    extra_export_subscriptions, extra_export_templates, extra_with_export_subscriptions,
    extra_with_export_templates,
};
use crate::service::import_template::normalize_selected_fields;
use crate::service::sys_audit_change_service::{
    ACTION_DELETE, ACTION_INSERT, ACTION_UPDATE, record_change,
};
use crate::shared_store::SharedStore;

/// 通知渠道 / 类型分类（用于 enforcement 判定）
///
/// 各渠道对应的偏好开关：
/// - Sysmsg   ：站内信 → 由 sysmsg_notify 控制
/// - Announce ：系统通知/公告 → 由 announce_notify 控制
/// - Email    ：公告邮件（批量投递）→ 由 email_notify 且 announce_notify 共同控制
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrefChannel {
    Sysmsg,
    Announce,
    Email,
}

impl PrefChannel {
    fn allows(&self, p: &PrefModel) -> bool {
        match self {
            PrefChannel::Sysmsg => p.sysmsg_notify == "1",
            PrefChannel::Announce => p.announce_notify == "1",
            PrefChannel::Email => p.email_notify == "1" && p.announce_notify == "1",
        }
    }
}

/// `extra` 扩展列里承载引导版本用的键名。
///
/// 为什么复用 `extra` 而不是加一列：这是**每用户一次性**的引导状态，与消息偏好
/// 同生命周期、同读取方（登录后布局层读一次），单独开表/加列要为它付一份迁移与
/// 一份实体，收益不成比例。`extra` 本就是"预留扩展"，这里给它第一个明确契约。
const EXTRA_TOUR_KEY: &str = "tourSeenVersion";
/// `extra` 扩展列里承载列表筛选方案的键名（b628）。
const EXTRA_FILTER_SCHEMES_KEY: &str = "filterSchemes";
/// `extra` 扩展列里承载各导入模块模板字段偏好的键名（b641）。
const EXTRA_IMPORT_TEMPLATE_PREFS_KEY: &str = "importTemplatePrefs";
/// `extra` 扩展列里承载 AI 问数常用问题收藏的键名（b701：R6-X1）。
const EXTRA_AI_FAVORITES_KEY: &str = "aiFavorites";

/// 单个用户最多保存的 AI 常用问题数（与筛选方案同口径，防 extra 无界膨胀）。
pub const MAX_AI_FAVORITES: usize = 30;
/// AI 收藏问题最大字符数（与 `/ai/chat` 问题长度上限一致）。
pub const MAX_AI_FAVORITE_QUESTION_CHARS: usize = 500;

/// 单个用户最多保存的筛选方案数（总上限，防 extra 无界膨胀）。
pub const MAX_FILTER_SCHEMES: usize = 30;
/// 单个列表页最多保存的筛选方案数。
pub const MAX_FILTER_SCHEMES_PER_PAGE: usize = 10;
/// 方案名最大字符数。
pub const MAX_FILTER_SCHEME_NAME_CHARS: usize = 30;
/// 单个方案最多条件键数。
pub const MAX_FILTER_SCHEME_QUERY_KEYS: usize = 50;
/// 单个条件字符串最大字符数。
pub const MAX_FILTER_SCHEME_VALUE_CHARS: usize = 500;
/// b630：单次团队共享筛选方案查询最多返回的条数（按更新时间倒序截断，避免菜单无限膨胀）。
pub const MAX_SHARED_FILTER_SCHEMES: usize = 50;
/// b635：自定义共享单个方案最多指定的用户数 / 角色数（防 extra 无界膨胀）。
pub const MAX_FILTER_SCHEME_SHARE_TARGETS: usize = 50;
/// b635：共享目标候选用户列表上限（共享弹窗选择器一次加载量）。
pub const MAX_FILTER_SCHEME_SHARE_OPTION_USERS: u64 = 500;
/// b635：共享目标候选角色列表上限。
pub const MAX_FILTER_SCHEME_SHARE_OPTION_ROLES: u64 = 200;

/// 从 `extra` 里取引导版本。脏 JSON / 非字符串 / 缺失一律当作"没看过"。
fn extra_tour_version(extra: Option<&str>) -> Option<String> {
    let raw = extra?;
    let v: serde_json::Value = serde_json::from_str(raw).ok()?;
    v.get(EXTRA_TOUR_KEY)?
        .as_str()
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty())
}

/// 把 `extra` JSON 解析为对象；脏值/非对象回退为空对象，避免一个坏键拖垮全部扩展。
pub(crate) fn extra_object(extra: Option<&str>) -> Map<String, Value> {
    extra
        .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
}

/// 写/删 `extra` 的任意键，同时保留其它未知键；空对象回收为 `None`。
pub(crate) fn extra_with_json_key(
    extra: Option<&str>,
    key: &str,
    value: Option<Value>,
) -> Option<String> {
    let mut obj = extra_object(extra);
    match value {
        Some(v) => {
            obj.insert(key.to_string(), v);
        }
        None => {
            obj.remove(key);
        }
    }
    if obj.is_empty() {
        None
    } else {
        Some(Value::Object(obj).to_string())
    }
}

/// 把引导版本写进 `extra`，**保留原有未知键**。
///
/// 扩展列将来可能被别的功能复用；直接 `{"tourSeenVersion":...}` 整体覆盖会把
/// 别人写的键抹掉（那种丢数据在读取侧完全看不出来）。全空时回 `None`，不留 `{}`。
fn extra_with_tour_version(extra: Option<&str>, version: Option<&str>) -> Option<String> {
    let value = version
        .filter(|v| !v.is_empty())
        .map(|v| Value::String(v.to_string()));
    extra_with_json_key(extra, EXTRA_TOUR_KEY, value)
}

/// 从 `extra.filterSchemes` 解析已保存方案；单条损坏只跳过该条，不拖垮其余方案。
fn extra_filter_schemes(extra: Option<&str>) -> Vec<SavedFilterScheme> {
    let Some(arr) = extra_object(extra)
        .get(EXTRA_FILTER_SCHEMES_KEY)
        .and_then(|v| v.as_array())
        .cloned()
    else {
        return Vec::new();
    };
    arr.into_iter()
        .filter_map(|item| serde_json::from_value::<SavedFilterScheme>(item).ok())
        .collect()
}

/// 把筛选方案列表写进 `extra`，保留 `tourSeenVersion` 与未知键；空列表移除该键。
///
/// 序列化失败直接上抛（`ServiceError: From<serde_json::Error>`），不把失败折成
/// "移除筛选方案"——否则用户会以为方案被静默清空。
fn extra_with_filter_schemes(
    extra: Option<&str>,
    schemes: &[SavedFilterScheme],
) -> Result<Option<String>, ServiceError> {
    let value = if schemes.is_empty() {
        None
    } else {
        Some(serde_json::to_value(schemes)?)
    };
    Ok(extra_with_json_key(extra, EXTRA_FILTER_SCHEMES_KEY, value))
}

/// 从 `extra.aiFavorites` 解析 AI 常用问题；单条损坏只跳过该条，不拖垮其余收藏。
fn extra_ai_favorites(extra: Option<&str>) -> Vec<AiFavorite> {
    let Some(arr) = extra_object(extra)
        .get(EXTRA_AI_FAVORITES_KEY)
        .and_then(|v| v.as_array())
        .cloned()
    else {
        return Vec::new();
    };
    arr.into_iter()
        .filter_map(|item| serde_json::from_value::<AiFavorite>(item).ok())
        .filter(|item| !item.id.trim().is_empty() && !item.question.trim().is_empty())
        .collect()
}

/// 把 AI 常用问题写进 `extra`，保留其它键；空列表移除该键。
fn extra_with_ai_favorites(
    extra: Option<&str>,
    favorites: &[AiFavorite],
) -> Result<Option<String>, ServiceError> {
    let value = if favorites.is_empty() {
        None
    } else {
        Some(serde_json::to_value(favorites)?)
    };
    Ok(extra_with_json_key(extra, EXTRA_AI_FAVORITES_KEY, value))
}

/// AI 常用问题排序：最近收藏在前；同一毫秒按 id 升序保证稳定。
fn sort_ai_favorites(favorites: &mut [AiFavorite]) {
    favorites.sort_by(|a, b| {
        b.created_at
            .cmp(&a.created_at)
            .then_with(|| a.id.cmp(&b.id))
    });
}

/// 校验并归一 AI 收藏问题（trim + 长度 + 控制字符）。
fn validate_ai_favorite_question(raw: &str) -> Result<String, ServiceError> {
    let question = raw.trim();
    if question.is_empty() || question.chars().count() > MAX_AI_FAVORITE_QUESTION_CHARS {
        return Err(ServiceError::bad_request(crate::common::i18n::pick(
            "收藏问题长度必须在 1-500 个字符之间",
            "Favorite question must be 1-500 characters",
        )));
    }
    if question
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return Err(ServiceError::bad_request(crate::common::i18n::pick(
            "收藏问题不能包含控制字符",
            "Favorite question must not contain control characters",
        )));
    }
    Ok(question.to_string())
}

/// 从 `extra.importTemplatePrefs` 解析用户各导入模块的模板字段偏好（b641）。
/// 只接受已知模块与字符串数组；未知模块/损坏项静默跳过，不让一条坏偏好拖垮其余模块。
fn extra_import_template_prefs(
    extra: Option<&str>,
) -> std::collections::BTreeMap<String, Vec<String>> {
    let mut out = std::collections::BTreeMap::new();
    let Some(obj) = extra_object(extra)
        .get(EXTRA_IMPORT_TEMPLATE_PREFS_KEY)
        .and_then(|v| v.as_object())
        .cloned()
    else {
        return out;
    };
    for (module_code, value) in obj {
        if AsyncImportModule::parse(&module_code).is_none() {
            continue;
        }
        let Some(arr) = value.as_array() else {
            continue;
        };
        let fields: Vec<String> = arr
            .iter()
            .filter_map(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if !fields.is_empty() {
            out.insert(module_code, fields);
        }
    }
    out
}

/// 把模块模板字段偏好写进 `extra`，保留其它键；空映射移除该键。
fn extra_with_import_template_prefs(
    extra: Option<&str>,
    prefs: &std::collections::BTreeMap<String, Vec<String>>,
) -> Result<Option<String>, ServiceError> {
    let value = if prefs.is_empty() {
        None
    } else {
        Some(serde_json::to_value(prefs)?)
    };
    Ok(extra_with_json_key(
        extra,
        EXTRA_IMPORT_TEMPLATE_PREFS_KEY,
        value,
    ))
}

/// 导入模板字段偏好更新 DTO（b641）：空数组 = 恢复模块默认（移除已保存偏好）。
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ImportTemplatePrefUpdateDto {
    #[serde(default)]
    pub fields: Vec<String>,
}

/// 当前用户各模块已保存的导入模板字段偏好（只包含显式保存过的模块）。
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ImportTemplatePrefsVo {
    pub prefs: std::collections::BTreeMap<String, Vec<String>>,
}

/// 消息偏好出参 VO
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PrefVo {
    pub user_id: i64,
    /// 是否接收公告邮件（'1' 是，默认；'0' 否）
    pub email_notify: String,
    /// 是否接收站内信通知（'1' 是，默认；'0' 否）
    pub sysmsg_notify: String,
    /// 是否接收通知公告（'1' 是，默认；'0' 否）
    pub announce_notify: String,
    /// 是否启用免打扰（'0' 否，默认；'1' 是）
    pub dnd_enabled: String,
    /// 免打扰开始时间（HH:MM）
    pub dnd_start: String,
    /// 免打扰结束时间（HH:MM）
    pub dnd_end: String,
    /// 已看过的新手引导版本（`None` = 没看过）。前端据此决定"是否首次登录"：
    /// 只有"没看过"或"版本变了"（新增功能/位置调整）才展示一次。
    pub tour_seen_version: Option<String>,
}

impl PrefVo {
    /// 缺省偏好（无记录时使用：全量接收、免打扰关闭）
    fn defaults(user_id: i64) -> Self {
        Self {
            user_id,
            email_notify: "1".to_string(),
            sysmsg_notify: "1".to_string(),
            announce_notify: "1".to_string(),
            dnd_enabled: "0".to_string(),
            dnd_start: String::new(),
            dnd_end: String::new(),
            tour_seen_version: None,
        }
    }

    fn from_model(m: &PrefModel) -> Self {
        Self {
            user_id: m.user_id,
            email_notify: m.email_notify.clone(),
            sysmsg_notify: m.sysmsg_notify.clone(),
            announce_notify: m.announce_notify.clone(),
            dnd_enabled: m.dnd_enabled.clone(),
            dnd_start: m.dnd_start.clone(),
            dnd_end: m.dnd_end.clone(),
            tour_seen_version: extra_tour_version(m.extra.as_deref()),
        }
    }
}

/// 消息偏好更新 DTO
///
/// 字段均可选（部分更新）：未提供的字段沿用现有值（无记录时沿用默认值）。
/// 取值约束：notify 与 dnd_enabled 必须是 '0' 或 '1'；dnd_start/end 必须为合法 HH:MM。
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PrefUpdateDto {
    #[garde(skip)]
    pub email_notify: Option<String>,
    #[garde(skip)]
    pub sysmsg_notify: Option<String>,
    #[garde(skip)]
    pub announce_notify: Option<String>,
    #[garde(skip)]
    pub dnd_enabled: Option<String>,
    #[garde(length(chars, max = 5))]
    pub dnd_start: Option<String>,
    #[garde(length(chars, max = 5))]
    pub dnd_end: Option<String>,
    /// 引导版本（前端在**成功展示之后**回写；空串视为清除）
    #[garde(length(chars, max = 32))]
    pub tour_seen_version: Option<String>,
}

/// b633/b635：筛选方案共享范围。
///
/// - `Tenant`：同租户全部存活成员可见（b630 原有行为，旧数据缺省回退到此后保持兼容）；
/// - `Department`：同部门（dept_id 相同且 > 0）可见；`include_sub_depts` 为 true 时
///   同时覆盖子部门（依据 `sys_dept.ancestors` 祖先链判定）；
/// - `Custom`：仅指定用户（`shared_user_ids`）与指定有效角色成员（`shared_role_ids`）可见。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema, Default)]
#[serde(rename_all = "camelCase")]
pub enum FilterSchemeShareScope {
    #[default]
    Tenant,
    Department,
    Custom,
}

/// 旧数据/未来枚举值兼容反序列化（b633 筛选方案 / b644 导出模板与订阅共用同一判据）：
/// 缺失、非字符串或未知取值均回退 `Tenant`，绝不让一个未知范围字段导致整条记录被跳过。
pub(crate) fn deserialize_share_scope<'de, D>(
    deserializer: D,
) -> Result<FilterSchemeShareScope, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Value::deserialize(deserializer).unwrap_or(Value::Null);
    Ok(match value.as_str() {
        Some("department") => FilterSchemeShareScope::Department,
        Some("custom") => FilterSchemeShareScope::Custom,
        _ => FilterSchemeShareScope::Tenant,
    })
}

/// 已保存的列表筛选方案（落在 `sys_user_pref.extra.filterSchemes`）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SavedFilterScheme {
    pub id: String,
    /// 页面路由 path（不含 query），例如 `/system/user`
    pub page_key: String,
    pub name: String,
    /// 标量筛选条件（与 URL query 同步口径一致，不含分页参数）
    #[schema(value_type = Object)]
    pub query: Value,
    /// 最近更新时间（Unix 毫秒）
    pub updated_at: i64,
    /// b630：是否分享给当前租户内的团队成员（旧数据缺省为 false）
    #[serde(default)]
    pub shared: bool,
    /// b633：共享范围（仅 `shared == true` 时有意义；旧数据缺省按 tenant 兼容）
    #[serde(default, deserialize_with = "deserialize_share_scope")]
    pub share_scope: FilterSchemeShareScope,
    /// b635：按部门共享时是否包含子部门（仅 department 范围有效；旧数据缺省 false）
    #[serde(default)]
    pub include_sub_depts: bool,
    /// b635：自定义共享的指定用户 ID 列表（仅 custom 范围有效，按升序去重存储）
    #[serde(default)]
    pub shared_user_ids: Vec<i64>,
    /// b635：自定义共享的指定角色 ID 列表（仅 custom 范围有效，按升序去重存储）
    #[serde(default)]
    pub shared_role_ids: Vec<i64>,
    /// b630：分享者显示名快照（仅共享方案需要；个人方案为空）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_name: Option<String>,
}

/// b701（R6-X1）：AI 问数常用问题收藏（落在 `sys_user_pref.extra.aiFavorites`）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AiFavorite {
    pub id: String,
    pub question: String,
    /// 收藏时间（Unix 毫秒）
    pub created_at: i64,
}

/// b701（R6-X1）：收藏 AI 问题入参。
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AiFavoriteSaveDto {
    #[garde(length(chars, min = 1, max = 500))]
    pub question: String,
}

/// 保存 / 覆盖筛选方案入参。
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FilterSchemeSaveDto {
    /// 为空=新建（同页同名覆盖）；提供=按 id 更新（必须属于同一 pageKey）
    pub id: Option<String>,
    pub page_key: String,
    pub name: String,
    #[schema(value_type = Object)]
    pub query: Value,
    /// b630：是否分享到本租户团队列表；更新时省略表示沿用原状态
    #[serde(default)]
    pub shared: Option<bool>,
    /// b633：共享范围；省略时新建/原未共享默认 tenant，更新已共享方案沿用原范围
    #[serde(default)]
    pub share_scope: Option<FilterSchemeShareScope>,
    /// b635：department 范围是否包含子部门；省略时沿用原值（原非 department 默认 false）
    #[serde(default)]
    pub include_sub_depts: Option<bool>,
    /// b635：custom 范围共享用户 ID 列表；省略时沿用原有 custom 列表
    #[serde(default)]
    pub shared_user_ids: Option<Vec<i64>>,
    /// b635：custom 范围共享角色 ID 列表；省略时沿用原有 custom 列表
    #[serde(default)]
    pub shared_role_ids: Option<Vec<i64>>,
}

/// b635：所有权转移入参（把当前用户的一条筛选方案转给同租户另一启用用户）。
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FilterSchemeTransferDto {
    pub scheme_id: String,
    pub target_user_id: i64,
}

/// b635：共享目标候选用户选项（只包含 ID 与展示名，不暴露联系方式）。
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FilterSchemeShareUserVo {
    pub user_id: i64,
    pub user_name: String,
    pub nick_name: String,
}

/// b635：共享目标候选角色选项。
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FilterSchemeShareRoleVo {
    pub role_id: i64,
    pub role_name: String,
    pub role_key: String,
}

/// b635：自定义共享目标候选（同租户启用存活用户/角色，用户侧排除当前登录人）。
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FilterSchemeShareOptionsVo {
    pub users: Vec<FilterSchemeShareUserVo>,
    pub roles: Vec<FilterSchemeShareRoleVo>,
}

/// b630：团队共享筛选方案查询入参（Query string 的 pageKey）。
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SharedFilterSchemeQuery {
    pub page_key: String,
}

// ==================== Service ====================

/// 用户消息偏好模块 Service
pub struct SysUserPrefService {
    pref_repo: SysUserPrefRepository,
    /// 共享态存储（b350：每用户偏好写闸 `user_pref_key`）
    store: Arc<dyn SharedStore>,
}

/// 偏好写闸 TTL（秒）：临界区 = 读行 + 内存合并 + 一次原生 upsert，毫秒级。
const PREF_LOCK_TTL_SECS: u64 = 15;

impl SysUserPrefService {
    pub fn new(db: DatabaseConnection, store: Arc<dyn SharedStore>) -> Self {
        Self {
            pref_repo: SysUserPrefRepository::new(db),
            store,
        }
    }

    /// 查询当前用户偏好（无记录返回默认值：全量接收、免打扰关闭）
    pub async fn get(&self, user_id: i64) -> Result<PrefVo, ServiceError> {
        match self.pref_repo.find_by_user_id(user_id).await? {
            Some(m) => Ok(PrefVo::from_model(&m)),
            None => Ok(PrefVo::defaults(user_id)),
        }
    }

    /// 更新当前用户偏好（幂等 upsert）
    ///
    /// 校验通过后写入。部分更新字段沿用现有值（无记录时沿用默认值）。
    pub async fn update(
        &self,
        user_id: i64,
        tenant_id: i64,
        dto: PrefUpdateDto,
    ) -> Result<PrefVo, ServiceError> {
        crate::common::i18n::validate(&dto)?;
        Self::validate_dto(&dto)?;

        // b350：读-改-写整窗互斥（user_pref_key 按用户分片）。原生 upsert 只消解
        // "行存在性"TOCTOU；两个并发各改不同字段都以同一份旧值作合并底稿，后提交者
        // 会把先提交者的字段盖回旧值（lost update）。闸内重读保证合并底稿是最新值。
        let key = crate::common::write_guard::user_pref_key(user_id);
        crate::common::write_guard::with_write_guard(
            &self.store,
            &key,
            PREF_LOCK_TTL_SECS,
            || ServiceError::new(429, crate::tr!("error.common.concurrent_conflict")),
            async {
                let existing = self.pref_repo.find_by_user_id(user_id).await?;
                // 原始 extra 要单独留一份：合并底稿是"库里已有 + 本次改动"，
                // 不能从 VO 反推（VO 只认识引导这一个键，别的键会被丢掉）。
                let base_extra = existing.as_ref().and_then(|m| m.extra.clone());

                // 取「合并后」的各字段值：显式给定则用之，否则沿用现有（缺省则用默认）
                let base = existing
                    .as_ref()
                    .map(PrefVo::from_model)
                    .unwrap_or_else(|| PrefVo::defaults(user_id));
                let vo = PrefVo {
                    user_id,
                    email_notify: dto.email_notify.clone().unwrap_or(base.email_notify),
                    sysmsg_notify: dto.sysmsg_notify.clone().unwrap_or(base.sysmsg_notify),
                    announce_notify: dto.announce_notify.clone().unwrap_or(base.announce_notify),
                    dnd_enabled: dto.dnd_enabled.clone().unwrap_or(base.dnd_enabled),
                    dnd_start: dto.dnd_start.clone().unwrap_or(base.dnd_start),
                    dnd_end: dto.dnd_end.clone().unwrap_or(base.dnd_end),
                    // 三态（同 b430 手机号 `PhoneUpdate` 的口径）：**未提供**=沿用、
                    // **空串**=清除、有值=设置。
                    // 用 `.filter(!is_empty).or(base)` 会把"空串"折叠成"未提供"，
                    // 于是"清除"变成"保持原值"——真机取证：PUT {"tourSeenVersion":""}
                    // 回读到仍是 "1"，界面上"重置引导"永远不生效。
                    tour_seen_version: match dto.tour_seen_version.as_deref() {
                        None => base.tour_seen_version,
                        Some("") => None,
                        Some(v) => Some(v.to_string()),
                    },
                };

                let extra =
                    extra_with_tour_version(base_extra.as_deref(), vo.tour_seen_version.as_deref());
                self.pref_repo
                    .upsert(user_id, &vo_to_model(&vo, tenant_id, extra))
                    .await?;
                Ok(vo)
            },
        )
        .await
    }

    /// b701（R6-X1）：查询当前用户的 AI 问数常用问题（按收藏时间倒序）。
    pub async fn list_ai_favorites(&self, user_id: i64) -> Result<Vec<AiFavorite>, ServiceError> {
        let Some(model) = self.pref_repo.find_by_user_id(user_id).await? else {
            return Ok(Vec::new());
        };
        let mut list = extra_ai_favorites(model.extra.as_deref());
        sort_ai_favorites(&mut list);
        Ok(list)
    }

    /// b701（R6-X1）：收藏一条 AI 问题（幂等：同用户同问题不重复插入）。
    ///
    /// 与偏好/筛选方案共用 `user_pref_key` 写闸：读 extra → 合并 → upsert 整窗互斥，
    /// 避免与消息偏好或筛选方案并发保存时把对方的键覆盖回旧值。
    pub async fn save_ai_favorite(
        &self,
        user_id: i64,
        tenant_id: i64,
        dto: AiFavoriteSaveDto,
    ) -> Result<Vec<AiFavorite>, ServiceError> {
        crate::common::i18n::validate(&dto)?;
        let question = validate_ai_favorite_question(&dto.question)?;
        let key = crate::common::write_guard::user_pref_key(user_id);
        crate::common::write_guard::with_write_guard(
            &self.store,
            &key,
            PREF_LOCK_TTL_SECS,
            || ServiceError::new(429, crate::tr!("error.common.concurrent_conflict")),
            async {
                let existing = self.pref_repo.find_by_user_id(user_id).await?;
                let base_extra = existing.as_ref().and_then(|m| m.extra.clone());
                let mut favorites = extra_ai_favorites(base_extra.as_deref());
                if favorites.iter().any(|f| f.question == question) {
                    // 幂等返回：不重复写库、不改收藏时间，避免用户重复点收藏把列表顺序打乱。
                    let mut list = favorites.clone();
                    sort_ai_favorites(&mut list);
                    return Ok(list);
                }
                if favorites.len() >= MAX_AI_FAVORITES {
                    return Err(ServiceError::bad_request(crate::common::i18n::pick(
                        "常用问题收藏数量已达上限，请先删除旧收藏",
                        "Favorite question limit reached; delete an old favorite first",
                    )));
                }
                favorites.push(AiFavorite {
                    id: format!("fav_{}", uuid::Uuid::new_v4().simple()),
                    question: question.clone(),
                    created_at: chrono::Utc::now().timestamp_millis(),
                });
                sort_ai_favorites(&mut favorites);
                let extra = extra_with_ai_favorites(base_extra.as_deref(), &favorites)?;
                let model = pref_model_with_extra(existing.as_ref(), user_id, tenant_id, extra);
                self.pref_repo.upsert(user_id, &model).await?;
                Ok(favorites)
            },
        )
        .await
    }

    /// b701（R6-X1）：删除当前用户的一条 AI 常用问题（不存在明确 404，不静默成功）。
    pub async fn delete_ai_favorite(
        &self,
        user_id: i64,
        tenant_id: i64,
        favorite_id: &str,
    ) -> Result<Vec<AiFavorite>, ServiceError> {
        let favorite_id = favorite_id.trim();
        if favorite_id.is_empty() || favorite_id.chars().count() > 64 {
            return Err(ServiceError::bad_request(crate::common::i18n::pick(
                "收藏标识非法",
                "Invalid favorite id",
            )));
        }
        let key = crate::common::write_guard::user_pref_key(user_id);
        crate::common::write_guard::with_write_guard(
            &self.store,
            &key,
            PREF_LOCK_TTL_SECS,
            || ServiceError::new(429, crate::tr!("error.common.concurrent_conflict")),
            async {
                let existing = self.pref_repo.find_by_user_id(user_id).await?;
                let base_extra = existing.as_ref().and_then(|m| m.extra.clone());
                let mut favorites = extra_ai_favorites(base_extra.as_deref());
                let Some(idx) = favorites.iter().position(|f| f.id == favorite_id) else {
                    return Err(ServiceError::not_found(crate::common::i18n::pick(
                        "常用问题收藏不存在",
                        "Favorite question not found",
                    )));
                };
                favorites.remove(idx);
                let extra = extra_with_ai_favorites(base_extra.as_deref(), &favorites)?;
                let model = pref_model_with_extra(existing.as_ref(), user_id, tenant_id, extra);
                self.pref_repo.upsert(user_id, &model).await?;
                Ok(favorites)
            },
        )
        .await
    }

    /// 查询当前用户已保存的筛选方案（按最近更新时间倒序）。
    pub async fn list_filter_schemes(
        &self,
        user_id: i64,
    ) -> Result<Vec<SavedFilterScheme>, ServiceError> {
        let Some(model) = self.pref_repo.find_by_user_id(user_id).await? else {
            return Ok(Vec::new());
        };
        let mut list = extra_filter_schemes(model.extra.as_deref());
        sort_filter_schemes(&mut list);
        Ok(list)
    }

    /// 查询当前用户各导入模块的模板字段偏好（b641；未保存的模块不出现在映射中）。
    pub async fn get_import_template_prefs(
        &self,
        user_id: i64,
    ) -> Result<ImportTemplatePrefsVo, ServiceError> {
        let Some(model) = self.pref_repo.find_by_user_id(user_id).await? else {
            return Ok(ImportTemplatePrefsVo {
                prefs: std::collections::BTreeMap::new(),
            });
        };
        Ok(ImportTemplatePrefsVo {
            prefs: extra_import_template_prefs(model.extra.as_deref()),
        })
    }

    /// 保存/清除当前用户某导入模块的模板字段偏好（b641）。
    ///
    /// `fields` 为空/全空白 = 恢复默认（移除该模块已保存偏好）；非空时必须通过模块级字段
    /// 校验（未知字段/缺少必填列 400）。与既有偏好更新共用同一把 `user_pref_key` 写闸，
    /// 闸内重读 `extra` 后合并，避免与消息偏好/筛选方案并发写互相覆盖。
    pub async fn save_import_template_pref(
        &self,
        user_id: i64,
        tenant_id: i64,
        module_code: &str,
        fields: Vec<String>,
    ) -> Result<ImportTemplatePrefsVo, ServiceError> {
        let module = AsyncImportModule::parse(module_code).ok_or_else(|| {
            ServiceError::bad_request(&crate::tr!(
                "error.task.async_import_module_unsupported",
                module = module_code
            ))
        })?;
        let cleaned = if fields.iter().all(|s| s.trim().is_empty()) {
            None
        } else {
            Some(
                normalize_selected_fields(module, &fields)
                    .map_err(|msg| ServiceError::bad_request(&msg))?,
            )
        };

        let key = crate::common::write_guard::user_pref_key(user_id);
        crate::common::write_guard::with_write_guard(
            &self.store,
            &key,
            PREF_LOCK_TTL_SECS,
            || ServiceError::new(429, crate::tr!("error.common.concurrent_conflict")),
            async {
                let existing = self.pref_repo.find_by_user_id(user_id).await?;
                let base_extra = existing.as_ref().and_then(|m| m.extra.clone());
                let mut prefs = extra_import_template_prefs(base_extra.as_deref());
                match &cleaned {
                    Some(list) => {
                        prefs.insert(module.code().to_string(), list.clone());
                    }
                    None => {
                        prefs.remove(module.code());
                    }
                }
                let extra = extra_with_import_template_prefs(base_extra.as_deref(), &prefs)?;
                let base = existing
                    .as_ref()
                    .map(PrefVo::from_model)
                    .unwrap_or_else(|| PrefVo::defaults(user_id));
                self.pref_repo
                    .upsert(user_id, &vo_to_model(&base, tenant_id, extra))
                    .await?;
                Ok(ImportTemplatePrefsVo { prefs })
            },
        )
        .await
    }

    /// b630/b633/b635：查询当前租户内其他成员分享到指定页面的筛选方案（按更新时间倒序，最多 50 条）。
    ///
    /// 只扫描同租户的 `sys_user_pref.extra` 行（仓库层按紧凑 `"shared":true` 粗筛并投影），
    /// 解析后仍按 `shared == true && page_key` 精确过滤；排除调用者自己的方案避免与个人列表重复。
    /// b633：批量查询候选分享人与调用者的存活/部门信息——已删除或不存在的分享人不再下发
    /// 其共享方案；`share_scope == department` 仅同部门（dept_id 相同且 > 0）可见。
    /// b635：department + `include_sub_depts` 沿 `sys_dept.ancestors` 覆盖子部门；
    /// custom 范围按指定用户 ID / 调用者有效角色集合精确匹配（fail-closed）。
    pub async fn list_shared_filter_schemes(
        &self,
        user_id: i64,
        tenant_id: i64,
        page_key: &str,
    ) -> Result<Vec<SavedFilterScheme>, ServiceError> {
        let page_key = validate_filter_scheme_page_key(page_key)?;
        let rows = self.pref_repo.find_tenant_pref_extras(tenant_id).await?;
        let visibility = self
            .build_share_visibility_context(user_id, tenant_id, &rows)
            .await?;
        let mut out = Vec::new();
        for (owner_id, extra) in rows {
            if owner_id == user_id {
                continue;
            }
            for mut item in extra_filter_schemes(extra.as_deref()) {
                if !item.shared || item.page_key != page_key {
                    continue;
                }
                if !visibility.is_visible(
                    owner_id,
                    item.share_scope,
                    item.include_sub_depts,
                    &item.shared_user_ids,
                    &item.shared_role_ids,
                ) {
                    continue;
                }
                let owner_name = item.owner_name.as_deref().map(str::trim).unwrap_or("");
                if owner_name.is_empty() {
                    item.owner_name = Some(normalize_owner_label(""));
                }
                out.push(item);
            }
        }
        sort_filter_schemes(&mut out);
        out.truncate(MAX_SHARED_FILTER_SCHEMES);
        Ok(out)
    }

    /// b644：构造共享可见性上下文（筛选方案与导出模板/订阅共用同一来源）。
    ///
    /// 一次性批量查候选分享人的启用存活部门、调用者祖先链与有效角色集合，避免逐条 N+1。
    /// 已软删/停用/跨租户分享人在 `owner_dept_map` 中缺键 ⇒ [`ShareVisibilityContext::is_visible`] 直接跳过。
    async fn build_share_visibility_context(
        &self,
        user_id: i64,
        tenant_id: i64,
        rows: &[(i64, Option<String>)],
    ) -> Result<ShareVisibilityContext, ServiceError> {
        let mut user_ids: Vec<i64> = rows.iter().map(|(id, _)| *id).collect();
        if !user_ids.contains(&user_id) {
            user_ids.push(user_id);
        }
        let owner_dept_map = self
            .pref_repo
            .find_alive_user_dept_ids(tenant_id, &user_ids)
            .await?;
        let caller_dept = owner_dept_map.get(&user_id).copied().flatten();
        let caller_ancestors = match caller_dept {
            Some(dept) if dept > 0 => {
                let mut map = self
                    .pref_repo
                    .find_alive_dept_ancestors(tenant_id, &[dept])
                    .await?;
                map.remove(&dept).flatten()
            }
            _ => None,
        };
        let caller_role_ids = self
            .pref_repo
            .find_alive_role_ids_for_user(tenant_id, user_id)
            .await?;
        Ok(ShareVisibilityContext {
            user_id,
            caller_dept,
            caller_ancestors,
            caller_role_ids,
            owner_dept_map,
        })
    }

    /// b644：列出租户内其他成员共享给调用者的导出模板（按更新时间倒序，最多 50 条）。
    pub async fn list_shared_export_templates(
        &self,
        user_id: i64,
        tenant_id: i64,
    ) -> Result<Vec<ExportTemplate>, ServiceError> {
        let rows = self.pref_repo.find_tenant_pref_extras(tenant_id).await?;
        let visibility = self
            .build_share_visibility_context(user_id, tenant_id, &rows)
            .await?;
        let mut out = Vec::new();
        for (owner_id, extra) in rows {
            if owner_id == user_id {
                continue;
            }
            for mut item in extra_export_templates(extra.as_deref()) {
                if !item.shared {
                    continue;
                }
                if !visibility.is_visible(
                    owner_id,
                    item.share_scope,
                    item.include_sub_depts,
                    &item.shared_user_ids,
                    &item.shared_role_ids,
                ) {
                    continue;
                }
                let owner_name = item.owner_name.as_deref().map(str::trim).unwrap_or("");
                item.owner_name = Some(if owner_name.is_empty() {
                    normalize_owner_label("")
                } else {
                    owner_name.to_string()
                });
                item.owner_user_id = Some(owner_id);
                out.push(item);
            }
        }
        sort_export_presets_by_updated(&mut out, |t| (t.updated_at, t.id.as_str()));
        out.truncate(MAX_SHARED_FILTER_SCHEMES);
        Ok(out)
    }

    /// b644：列出租户内其他成员共享给调用者的导出订阅（按更新时间倒序，最多 50 条）。
    pub async fn list_shared_export_subscriptions(
        &self,
        user_id: i64,
        tenant_id: i64,
    ) -> Result<Vec<ExportSubscription>, ServiceError> {
        let rows = self.pref_repo.find_tenant_pref_extras(tenant_id).await?;
        let visibility = self
            .build_share_visibility_context(user_id, tenant_id, &rows)
            .await?;
        let mut out = Vec::new();
        for (owner_id, extra) in rows {
            if owner_id == user_id {
                continue;
            }
            for mut item in extra_export_subscriptions(extra.as_deref()) {
                if !item.shared {
                    continue;
                }
                if !visibility.is_visible(
                    owner_id,
                    item.share_scope,
                    item.include_sub_depts,
                    &item.shared_user_ids,
                    &item.shared_role_ids,
                ) {
                    continue;
                }
                let owner_name = item.owner_name.as_deref().map(str::trim).unwrap_or("");
                item.owner_name = Some(if owner_name.is_empty() {
                    normalize_owner_label("")
                } else {
                    owner_name.to_string()
                });
                item.owner_user_id = Some(owner_id);
                out.push(item);
            }
        }
        sort_export_presets_by_updated(&mut out, |s| (s.updated_at, s.id.as_str()));
        out.truncate(MAX_SHARED_FILTER_SCHEMES);
        Ok(out)
    }

    /// b635/b711：自定义共享目标候选（同租户启用存活用户/角色；排除当前登录用户）。
    ///
    /// 本人排除下推到仓储 SQL（limit 之前），避免活跃用户 >500 时返回 499 条并漏掉第 501 个合法候选。
    pub async fn list_filter_scheme_share_options(
        &self,
        user_id: i64,
        tenant_id: i64,
    ) -> Result<FilterSchemeShareOptionsVo, ServiceError> {
        let users = self
            .pref_repo
            .list_enabled_share_users(
                tenant_id,
                Some(user_id),
                MAX_FILTER_SCHEME_SHARE_OPTION_USERS,
            )
            .await?;
        let roles = self
            .pref_repo
            .list_enabled_share_roles(tenant_id, MAX_FILTER_SCHEME_SHARE_OPTION_ROLES)
            .await?;
        Ok(FilterSchemeShareOptionsVo {
            users: users
                .into_iter()
                .map(|(user_id, user_name, nick_name)| FilterSchemeShareUserVo {
                    user_id,
                    user_name,
                    nick_name,
                })
                .collect(),
            roles: roles
                .into_iter()
                .map(|(role_id, role_name, role_key)| FilterSchemeShareRoleVo {
                    role_id,
                    role_name,
                    role_key,
                })
                .collect(),
        })
    }

    /// 保存 / 覆盖筛选方案（同一用户写闸内读-改-写，保留 extra 其余键）。
    ///
    /// b630：支持 `shared` 开关把方案分享给同租户团队；`owner_name` 由 handler 传入当前
    /// 登录用户名作为展示快照（不用昵称/邮箱，避免把个人隐私字段暴露给团队成员）。
    /// b635：共享范围支持 tenant / department（可选子部门）/ custom（指定用户与角色）；
    /// 共享态变化（含新建共享/取消共享/共享中改条件）与共享方案删除均在业务事务内
    /// 写入 `sys_audit_change`（table=`sys_user_pref`，row_pk=方案 id，操作人=当前用户）。
    pub async fn save_filter_scheme(
        &self,
        user_id: i64,
        tenant_id: i64,
        owner_name: &str,
        dto: FilterSchemeSaveDto,
    ) -> Result<Vec<SavedFilterScheme>, ServiceError> {
        let name = dto.name.trim().to_string();
        if name.is_empty() || name.chars().count() > MAX_FILTER_SCHEME_NAME_CHARS {
            return Err(ServiceError::bad_request(crate::common::i18n::pick(
                "筛选方案名称长度必须在 1-30 个字符之间",
                "Filter scheme name must be 1-30 characters",
            )));
        }
        if name.chars().any(|c| c.is_control()) {
            return Err(ServiceError::bad_request(crate::common::i18n::pick(
                "筛选方案名称不能包含控制字符",
                "Filter scheme name must not contain control characters",
            )));
        }
        let page_key = validate_filter_scheme_page_key(&dto.page_key)?;
        let owner_label = normalize_owner_label(owner_name);
        let query = normalize_filter_scheme_query(&dto.query)?;
        let requested_id = dto
            .id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        // b633：保存前读取当前用户在数据库中的存活部门（无部门/未分配时为 None），
        // 用于校验「按部门共享」与保存后的可见范围一致。
        let caller_dept = self
            .pref_repo
            .find_alive_user_dept_ids(tenant_id, &[user_id])
            .await?
            .get(&user_id)
            .copied()
            .flatten();

        let key = crate::common::write_guard::user_pref_key(user_id);
        crate::common::write_guard::with_write_guard(
            &self.store,
            &key,
            PREF_LOCK_TTL_SECS,
            || ServiceError::new(429, crate::tr!("error.common.concurrent_conflict")),
            async {
                let existing = self.pref_repo.find_by_user_id(user_id).await?;
                let base_extra = existing.as_ref().and_then(|m| m.extra.clone());
                let mut schemes = extra_filter_schemes(base_extra.as_deref());
                let now_ms = chrono::Utc::now().timestamp_millis();

                let mut existing_idx: Option<usize> = None;
                let mut before_scheme: Option<SavedFilterScheme> = None;
                if let Some(id) = requested_id.as_ref() {
                    let Some(idx) = schemes.iter().position(|s| s.id == *id) else {
                        return Err(ServiceError::not_found(crate::common::i18n::pick(
                            "筛选方案不存在",
                            "Filter scheme not found",
                        )));
                    };
                    if schemes[idx].page_key != page_key {
                        return Err(ServiceError::bad_request(crate::common::i18n::pick(
                            "筛选方案所属页面不匹配",
                            "Filter scheme page does not match",
                        )));
                    }
                    if schemes
                        .iter()
                        .enumerate()
                        .any(|(i, s)| i != idx && s.page_key == page_key && s.name == name)
                    {
                        return Err(ServiceError::bad_request(crate::common::i18n::pick(
                            "同名筛选方案已存在",
                            "A filter scheme with the same name already exists",
                        )));
                    }
                    existing_idx = Some(idx);
                    before_scheme = Some(schemes[idx].clone());
                } else if let Some(idx) = schemes
                    .iter()
                    .position(|s| s.page_key == page_key && s.name == name)
                {
                    // 同页同名 = 覆盖，避免用户重复点保存后堆出多条同名字样。
                    existing_idx = Some(idx);
                    before_scheme = Some(schemes[idx].clone());
                } else if schemes.len() >= MAX_FILTER_SCHEMES
                    || schemes.iter().filter(|s| s.page_key == page_key).count()
                        >= MAX_FILTER_SCHEMES_PER_PAGE
                {
                    return Err(ServiceError::bad_request(crate::common::i18n::pick(
                        "筛选方案数量已达上限，请先删除旧方案",
                        "Filter scheme limit reached; delete an old scheme first",
                    )));
                }

                let state = resolve_share_state(
                    before_scheme.as_ref().is_some_and(|s| s.shared),
                    before_scheme
                        .as_ref()
                        .map(|s| s.share_scope)
                        .unwrap_or_default(),
                    before_scheme.as_ref().is_some_and(|s| s.include_sub_depts),
                    before_scheme
                        .as_ref()
                        .map(|s| s.shared_user_ids.as_slice())
                        .unwrap_or(&[]),
                    before_scheme
                        .as_ref()
                        .map(|s| s.shared_role_ids.as_slice())
                        .unwrap_or(&[]),
                    dto.shared,
                    dto.share_scope,
                    dto.include_sub_depts,
                    dto.shared_user_ids.as_deref(),
                    dto.shared_role_ids.as_deref(),
                    caller_dept,
                )?;
                let state = self.finalize_share_state(user_id, tenant_id, state).await?;

                let mut item = before_scheme.clone().unwrap_or_else(|| SavedFilterScheme {
                    id: format!("fs_{}", uuid::Uuid::new_v4().simple()),
                    page_key: page_key.clone(),
                    name: name.clone(),
                    query: query.clone(),
                    updated_at: now_ms,
                    shared: false,
                    share_scope: FilterSchemeShareScope::Tenant,
                    include_sub_depts: false,
                    shared_user_ids: Vec::new(),
                    shared_role_ids: Vec::new(),
                    owner_name: None,
                });
                item.name = name.clone();
                item.query = query.clone();
                item.updated_at = now_ms;
                apply_filter_scheme_share_state(&mut item, state, &owner_label);
                let after_scheme = item.clone();
                if let Some(idx) = existing_idx {
                    schemes[idx] = item;
                } else {
                    schemes.push(item);
                }

                sort_filter_schemes(&mut schemes);
                let extra = extra_with_filter_schemes(base_extra.as_deref(), &schemes)?;
                let mut model = existing
                    .unwrap_or_else(|| vo_to_model(&PrefVo::defaults(user_id), tenant_id, None));
                model.tenant_id = tenant_id;
                model.extra = extra;
                let should_audit =
                    before_scheme.as_ref().is_some_and(|s| s.shared) || after_scheme.shared;
                let txn = self.pref_repo.base().db().begin().await?;
                self.pref_repo.upsert_conn(&txn, user_id, &model).await?;
                if should_audit {
                    let action = if before_scheme.is_some() {
                        ACTION_UPDATE
                    } else {
                        ACTION_INSERT
                    };
                    record_filter_scheme_audit(
                        &txn,
                        tenant_id,
                        user_id,
                        &owner_label,
                        &after_scheme.id,
                        action,
                        before_scheme.as_ref().map(|s| (user_id, s)),
                        Some((user_id, &after_scheme)),
                    )
                    .await?;
                }
                txn.commit().await?;
                Ok(schemes)
            },
        )
        .await
    }

    /// 删除当前用户的一条筛选方案（幂等性由 404 明确告知，不静默成功）。
    ///
    /// b635：删除共享方案时同事务写入 `sys_audit_change` DELETE 流水；删除私有方案不留痕。
    pub async fn delete_filter_scheme(
        &self,
        user_id: i64,
        tenant_id: i64,
        operator_name: &str,
        scheme_id: &str,
    ) -> Result<Vec<SavedFilterScheme>, ServiceError> {
        let scheme_id = scheme_id.trim();
        if scheme_id.is_empty() || scheme_id.chars().count() > 80 {
            return Err(ServiceError::bad_request(crate::common::i18n::pick(
                "筛选方案标识非法",
                "Invalid filter scheme id",
            )));
        }
        let owner_label = normalize_owner_label(operator_name);
        let key = crate::common::write_guard::user_pref_key(user_id);
        crate::common::write_guard::with_write_guard(
            &self.store,
            &key,
            PREF_LOCK_TTL_SECS,
            || ServiceError::new(429, crate::tr!("error.common.concurrent_conflict")),
            async {
                let Some(mut model) = self.pref_repo.find_by_user_id(user_id).await? else {
                    return Err(ServiceError::not_found(crate::common::i18n::pick(
                        "筛选方案不存在",
                        "Filter scheme not found",
                    )));
                };
                let base_extra = model.extra.clone();
                let mut schemes = extra_filter_schemes(base_extra.as_deref());
                let Some(idx) = schemes.iter().position(|s| s.id == scheme_id) else {
                    return Err(ServiceError::not_found(crate::common::i18n::pick(
                        "筛选方案不存在",
                        "Filter scheme not found",
                    )));
                };
                let removed = schemes.remove(idx);
                sort_filter_schemes(&mut schemes);
                model.tenant_id = tenant_id;
                model.extra = extra_with_filter_schemes(base_extra.as_deref(), &schemes)?;
                let txn = self.pref_repo.base().db().begin().await?;
                self.pref_repo.upsert_conn(&txn, user_id, &model).await?;
                if removed.shared {
                    record_filter_scheme_audit(
                        &txn,
                        tenant_id,
                        user_id,
                        &owner_label,
                        &removed.id,
                        ACTION_DELETE,
                        Some((user_id, &removed)),
                        None,
                    )
                    .await?;
                }
                txn.commit().await?;
                Ok(schemes)
            },
        )
        .await
    }

    /// b635：把当前用户的一条筛选方案所有权转移给同租户另一启用存活用户。
    ///
    /// 并发控制：按 `user_pref_key` 字典序依次获取源/目标两把写闸（稳定顺序避免死锁）；
    /// 原子性：源/目标两行偏好与 `sys_audit_change` 流水在同一个数据库事务内提交；
    /// 约束：拒绝转给自己 / 非本租户或停用目标 / 目标同名冲突 / 目标容量或每页上限；
    /// 共享态适配：department 范围要求目标有有效部门；custom 范围剔除源/目标本人后
    /// 仍须至少保留一个共享对象，否则拒绝并要求先调整共享范围；owner_name 更新为目标用户名。
    pub async fn transfer_filter_scheme(
        &self,
        user_id: i64,
        tenant_id: i64,
        operator_name: &str,
        dto: FilterSchemeTransferDto,
    ) -> Result<Vec<SavedFilterScheme>, ServiceError> {
        let scheme_id = dto.scheme_id.trim().to_string();
        if scheme_id.is_empty() || scheme_id.chars().count() > 80 {
            return Err(ServiceError::bad_request(crate::common::i18n::pick(
                "筛选方案标识非法",
                "Invalid filter scheme id",
            )));
        }
        let target_user_id = dto.target_user_id;
        if target_user_id <= 0 {
            return Err(ServiceError::bad_request(crate::common::i18n::pick(
                "目标用户标识非法",
                "Invalid target user id",
            )));
        }
        if target_user_id == user_id {
            return Err(ServiceError::bad_request(crate::common::i18n::pick(
                "不能将筛选方案转移给自己",
                "Cannot transfer a filter scheme to yourself",
            )));
        }
        let profiles = self
            .pref_repo
            .find_enabled_user_profiles(tenant_id, &[target_user_id])
            .await?;
        let Some((target_name, target_dept)) = profiles.get(&target_user_id) else {
            return Err(ServiceError::bad_request(crate::common::i18n::pick(
                "目标用户不存在、已停用或不属于当前租户",
                "Target user does not exist, is disabled, or belongs to another tenant",
            )));
        };
        let target_owner_label = normalize_owner_label(target_name);
        let operator_label = normalize_owner_label(operator_name);
        let key_a = crate::common::write_guard::user_pref_key(user_id);
        let key_b = crate::common::write_guard::user_pref_key(target_user_id);
        let (first, second) = if key_a <= key_b {
            (key_a, key_b)
        } else {
            (key_b, key_a)
        };
        let store = self.store.clone();
        crate::common::write_guard::with_write_guard(
            &self.store,
            &first,
            PREF_LOCK_TTL_SECS,
            || ServiceError::new(429, crate::tr!("error.common.concurrent_conflict")),
            async {
                crate::common::write_guard::with_write_guard(
                    &store,
                    &second,
                    PREF_LOCK_TTL_SECS,
                    || ServiceError::new(429, crate::tr!("error.common.concurrent_conflict")),
                    async {
                        let Some(mut source_model) = self.pref_repo.find_by_user_id(user_id).await?
                        else {
                            return Err(ServiceError::not_found(crate::common::i18n::pick(
                                "筛选方案不存在",
                                "Filter scheme not found",
                            )));
                        };
                        let source_extra = source_model.extra.clone();
                        let mut source_schemes = extra_filter_schemes(source_extra.as_deref());
                        let Some(idx) = source_schemes.iter().position(|s| s.id == scheme_id)
                        else {
                            return Err(ServiceError::not_found(crate::common::i18n::pick(
                                "筛选方案不存在",
                                "Filter scheme not found",
                            )));
                        };
                        let before_scheme = source_schemes[idx].clone();
                        let mut moving = before_scheme.clone();
                        if moving.shared
                            && moving.share_scope == FilterSchemeShareScope::Department
                            && !target_dept.is_some_and(|d| d > 0)
                        {
                            return Err(ServiceError::bad_request(crate::common::i18n::pick(
                                "目标用户未关联部门，无法承接按部门共享的筛选方案",
                                "Target user has no department and cannot receive a department-shared filter scheme",
                            )));
                        }
                        if moving.shared && moving.share_scope == FilterSchemeShareScope::Custom
                        {
                            moving
                                .shared_user_ids
                                .retain(|id| *id != user_id && *id != target_user_id);
                            if moving.shared_user_ids.is_empty() && moving.shared_role_ids.is_empty()
                            {
                                return Err(ServiceError::bad_request(crate::common::i18n::pick(
                                    "转移后共享对象为空，请先调整共享范围或取消共享",
                                    "No share targets remain after transfer; adjust the share scope or unshare first",
                                )));
                            }
                        }
                        moving.owner_name = moving.shared.then(|| target_owner_label.clone());

                        let target_model = self.pref_repo.find_by_user_id(target_user_id).await?;
                        let target_extra = target_model.as_ref().and_then(|m| m.extra.clone());
                        let mut target_schemes = extra_filter_schemes(target_extra.as_deref());
                        if target_schemes
                            .iter()
                            .any(|s| s.page_key == moving.page_key && s.name == moving.name)
                        {
                            return Err(ServiceError::new(
                                409,
                                crate::common::i18n::pick(
                                    "目标用户已存在同名筛选方案",
                                    "Target user already has a filter scheme with the same name",
                                ),
                            ));
                        }
                        if target_schemes.len() >= MAX_FILTER_SCHEMES
                            || target_schemes
                                .iter()
                                .filter(|s| s.page_key == moving.page_key)
                                .count()
                                >= MAX_FILTER_SCHEMES_PER_PAGE
                        {
                            return Err(ServiceError::bad_request(crate::common::i18n::pick(
                                "目标用户筛选方案数量已达上限",
                                "Target user's filter scheme limit reached",
                            )));
                        }

                        target_schemes.push(moving.clone());
                        sort_filter_schemes(&mut target_schemes);
                        let mut target_model = target_model.unwrap_or_else(|| {
                            vo_to_model(&PrefVo::defaults(target_user_id), tenant_id, None)
                        });
                        target_model.tenant_id = tenant_id;
                        target_model.extra =
                            extra_with_filter_schemes(target_extra.as_deref(), &target_schemes)?;

                        source_schemes.remove(idx);
                        sort_filter_schemes(&mut source_schemes);
                        source_model.tenant_id = tenant_id;
                        source_model.extra =
                            extra_with_filter_schemes(source_extra.as_deref(), &source_schemes)?;

                        let txn = self.pref_repo.base().db().begin().await?;
                        self.pref_repo
                            .upsert_conn(&txn, user_id, &source_model)
                            .await?;
                        self.pref_repo
                            .upsert_conn(&txn, target_user_id, &target_model)
                            .await?;
                        record_filter_scheme_audit(
                            &txn,
                            tenant_id,
                            user_id,
                            &operator_label,
                            &scheme_id,
                            ACTION_UPDATE,
                            Some((user_id, &before_scheme)),
                            Some((target_user_id, &moving)),
                        )
                        .await?;
                        txn.commit().await?;
                        Ok(source_schemes)
                    },
                )
                .await
            },
        )
        .await
    }

    /// b644：校验并规范化自定义共享目标（筛选方案与导出模板/订阅共用唯一实现）。
    async fn finalize_share_state(
        &self,
        user_id: i64,
        tenant_id: i64,
        state: ShareState,
    ) -> Result<ShareState, ServiceError> {
        if !state.shared || state.share_scope != FilterSchemeShareScope::Custom {
            return Ok(state);
        }
        let mut users = state.shared_user_ids;
        let mut roles = state.shared_role_ids;
        if users.iter().any(|id| *id <= 0) || roles.iter().any(|id| *id <= 0) {
            return Err(ServiceError::bad_request(crate::common::i18n::pick(
                "共享目标包含非法标识",
                "Share target contains an invalid id",
            )));
        }
        // 自定义目标里的本人无意义（自己的方案本来就在个人列表），静默剔除后再校验非空
        users.retain(|id| *id != user_id);
        users.sort_unstable();
        users.dedup();
        roles.sort_unstable();
        roles.dedup();
        if users.is_empty() && roles.is_empty() {
            return Err(ServiceError::bad_request(crate::common::i18n::pick(
                "请至少选择一个共享用户或角色",
                "Select at least one shared user or role",
            )));
        }
        if users.len() > MAX_FILTER_SCHEME_SHARE_TARGETS
            || roles.len() > MAX_FILTER_SCHEME_SHARE_TARGETS
        {
            return Err(ServiceError::bad_request(crate::common::i18n::pick(
                "共享目标数量超出上限",
                "Too many share targets",
            )));
        }
        if !users.is_empty() {
            let found = self
                .pref_repo
                .find_enabled_user_profiles(tenant_id, &users)
                .await?;
            if found.len() != users.len() {
                return Err(ServiceError::bad_request(crate::common::i18n::pick(
                    "共享目标用户不存在、已停用或不属于当前租户",
                    "Shared user does not exist, is disabled, or belongs to another tenant",
                )));
            }
        }
        if !roles.is_empty() {
            let found = self
                .pref_repo
                .find_alive_role_ids(tenant_id, &roles)
                .await?;
            if found.len() != roles.len() {
                return Err(ServiceError::bad_request(crate::common::i18n::pick(
                    "共享目标角色不存在、已停用或不属于当前租户",
                    "Shared role does not exist, is disabled, or belongs to another tenant",
                )));
            }
        }
        Ok(ShareState {
            shared: true,
            share_scope: FilterSchemeShareScope::Custom,
            include_sub_depts: false,
            shared_user_ids: users,
            shared_role_ids: roles,
        })
    }

    /// 校验更新 DTO 的取值与时间格式
    fn validate_dto(dto: &PrefUpdateDto) -> Result<(), ServiceError> {
        for (field, name) in [
            (&dto.email_notify, "email_notify"),
            (&dto.sysmsg_notify, "sysmsg_notify"),
            (&dto.announce_notify, "announce_notify"),
            (&dto.dnd_enabled, "dnd_enabled"),
        ] {
            if let Some(v) = field
                && v != "0"
                && v != "1"
            {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.pref.value_invalid",
                    field = name
                )));
            }
        }
        for (field, name) in [(&dto.dnd_start, "dnd_start"), (&dto.dnd_end, "dnd_end")] {
            if let Some(v) = field
                && !v.is_empty()
                && parse_hm(v).is_none()
            {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.pref.time_invalid",
                    field = name,
                    value = v
                )));
            }
        }
        Ok(())
    }

    // ==================== b642 导出模板 / 定时导出订阅 ====================

    /// 读取用户偏好原始行（导出订阅执行/回写前重新确认归属与 extra 用）。
    pub async fn find_pref_model(&self, user_id: i64) -> Result<Option<PrefModel>, ServiceError> {
        Ok(self.pref_repo.find_by_user_id(user_id).await?)
    }

    /// 调度器扫描候选行：`extra` 含 `exportSubscriptions` 的用户偏好投影。
    pub async fn list_export_subscription_pref_rows(
        &self,
    ) -> Result<Vec<(i64, i64, Option<String>)>, ServiceError> {
        Ok(self.pref_repo.find_export_subscription_extras().await?)
    }

    /// 列出用户导出模板（updatedAt 倒序）。
    pub async fn list_export_templates(
        &self,
        user_id: i64,
    ) -> Result<Vec<ExportTemplate>, ServiceError> {
        let Some(model) = self.pref_repo.find_by_user_id(user_id).await? else {
            return Ok(Vec::new());
        };
        let mut list = extra_export_templates(model.extra.as_deref());
        sort_export_presets_by_updated(&mut list, |t| (t.updated_at, t.id.as_str()));
        Ok(list)
    }

    /// 保存导出模板（写闸内读-改-写 extra；`id` 缺省按「同模块同名覆盖」）。
    ///
    /// b644：共享开关/范围/自定义 ACL 与筛选方案共用 `resolve_share_state` +
    /// `finalize_share_state`；共享态变化或共享模板变更/删除在业务同事务写审计。
    pub async fn save_export_template(
        &self,
        user_id: i64,
        tenant_id: i64,
        operator_name: &str,
        draft: ValidatedExportTemplate,
    ) -> Result<Vec<ExportTemplate>, ServiceError> {
        // 纵深防御：即便调用方跳过服务入口的校验，写闸前也统一 trim + 校验名称，
        // 避免「 同名 」与「同名」并存绕过覆盖判定。
        let mut draft = draft;
        draft.name = crate::service::export_preset_service::validate_preset_name(&draft.name)?;
        let owner_label = normalize_owner_label(operator_name);
        let caller_dept = self
            .pref_repo
            .find_alive_user_dept_ids(tenant_id, &[user_id])
            .await?
            .get(&user_id)
            .copied()
            .flatten();
        let key = crate::common::write_guard::user_pref_key(user_id);
        crate::common::write_guard::with_write_guard(
            &self.store,
            &key,
            PREF_LOCK_TTL_SECS,
            || ServiceError::new(429, crate::tr!("error.common.concurrent_conflict")),
            async {
                let existing = self.pref_repo.find_by_user_id(user_id).await?;
                let base_extra = existing.as_ref().and_then(|m| m.extra.clone());
                let mut list = extra_export_templates(base_extra.as_deref());
                let now = chrono::Utc::now().timestamp_millis();

                let existing_idx =
                    if let Some(id) = draft.id.as_deref() {
                        let idx = list.iter().position(|t| t.id == id).ok_or_else(|| {
                            ServiceError::not_found(&crate::tr!(
                                "error.export_preset.template_not_found"
                            ))
                        })?;
                        if list.iter().enumerate().any(|(i, t)| {
                            i != idx && t.module == draft.module && t.name == draft.name
                        }) {
                            return Err(ServiceError::bad_request(&crate::tr!(
                                "error.export_preset.template_name_conflict"
                            )));
                        }
                        Some(idx)
                    } else {
                        list.iter()
                            .position(|t| t.module == draft.module && t.name == draft.name)
                    };

                let previous = existing_idx.map(|i| list[i].clone());
                if previous.is_none()
                    && list.len() >= crate::service::export_preset_service::MAX_EXPORT_TEMPLATES
                {
                    return Err(ServiceError::bad_request(&crate::tr!(
                        "error.export_preset.template_limit",
                        max = crate::service::export_preset_service::MAX_EXPORT_TEMPLATES
                    )));
                }
                let share_state = resolve_share_state(
                    previous.as_ref().is_some_and(|t| t.shared),
                    previous.as_ref().map(|t| t.share_scope).unwrap_or_default(),
                    previous.as_ref().is_some_and(|t| t.include_sub_depts),
                    previous
                        .as_ref()
                        .map(|t| t.shared_user_ids.as_slice())
                        .unwrap_or(&[]),
                    previous
                        .as_ref()
                        .map(|t| t.shared_role_ids.as_slice())
                        .unwrap_or(&[]),
                    draft.share.shared,
                    draft.share.share_scope,
                    draft.share.include_sub_depts,
                    draft.share.shared_user_ids.as_deref(),
                    draft.share.shared_role_ids.as_deref(),
                    caller_dept,
                )?;
                let share_state = self
                    .finalize_share_state(user_id, tenant_id, share_state)
                    .await?;
                let mut item = ExportTemplate {
                    id: previous
                        .as_ref()
                        .map(|t| t.id.clone())
                        .unwrap_or_else(|| format!("et_{}", uuid::Uuid::new_v4().simple())),
                    name: draft.name,
                    module: draft.module,
                    filters: draft.filters,
                    fields: draft.fields,
                    created_at: previous.as_ref().map(|t| t.created_at).unwrap_or(now),
                    updated_at: now,
                    shared: false,
                    share_scope: FilterSchemeShareScope::Tenant,
                    include_sub_depts: false,
                    shared_user_ids: Vec::new(),
                    shared_role_ids: Vec::new(),
                    owner_name: None,
                    owner_user_id: None,
                };
                apply_export_template_share(&mut item, share_state, &owner_label);
                let after_item = item.clone();
                match existing_idx {
                    Some(i) => list[i] = item,
                    None => list.push(item),
                }
                let extra = extra_with_export_templates(base_extra.as_deref(), &list)?;
                let model = pref_model_with_extra(existing.as_ref(), user_id, tenant_id, extra);
                let should_audit = previous.as_ref().is_some_and(|t| t.shared) || after_item.shared;
                let txn = self.pref_repo.base().db().begin().await?;
                self.pref_repo.upsert_conn(&txn, user_id, &model).await?;
                if should_audit {
                    let action = if previous.is_some() {
                        ACTION_UPDATE
                    } else {
                        ACTION_INSERT
                    };
                    record_export_preset_audit(
                        &txn,
                        user_id,
                        &owner_label,
                        &after_item.id,
                        action,
                        previous
                            .as_ref()
                            .map(|t| export_template_audit_snapshot(tenant_id, user_id, t)),
                        Some(export_template_audit_snapshot(
                            tenant_id,
                            user_id,
                            &after_item,
                        )),
                    )
                    .await?;
                }
                txn.commit().await?;
                sort_export_presets_by_updated(&mut list, |t| (t.updated_at, t.id.as_str()));
                Ok(list)
            },
        )
        .await
    }

    /// 删除导出模板（不存在 404）；b644：删除共享模板同事务写审计。
    pub async fn delete_export_template(
        &self,
        user_id: i64,
        tenant_id: i64,
        operator_name: &str,
        template_id: &str,
    ) -> Result<Vec<ExportTemplate>, ServiceError> {
        let owner_label = normalize_owner_label(operator_name);
        let key = crate::common::write_guard::user_pref_key(user_id);
        crate::common::write_guard::with_write_guard(
            &self.store,
            &key,
            PREF_LOCK_TTL_SECS,
            || ServiceError::new(429, crate::tr!("error.common.concurrent_conflict")),
            async {
                let existing = self.pref_repo.find_by_user_id(user_id).await?;
                let base_extra = existing.as_ref().and_then(|m| m.extra.clone());
                let mut list = extra_export_templates(base_extra.as_deref());
                let Some(idx) = list.iter().position(|t| t.id == template_id) else {
                    return Err(ServiceError::not_found(&crate::tr!(
                        "error.export_preset.template_not_found"
                    )));
                };
                let removed = list.remove(idx);
                let extra = extra_with_export_templates(base_extra.as_deref(), &list)?;
                let model = pref_model_with_extra(existing.as_ref(), user_id, tenant_id, extra);
                let txn = self.pref_repo.base().db().begin().await?;
                self.pref_repo.upsert_conn(&txn, user_id, &model).await?;
                if removed.shared {
                    record_export_preset_audit(
                        &txn,
                        user_id,
                        &owner_label,
                        &removed.id,
                        ACTION_DELETE,
                        Some(export_template_audit_snapshot(tenant_id, user_id, &removed)),
                        None,
                    )
                    .await?;
                }
                txn.commit().await?;
                sort_export_presets_by_updated(&mut list, |t| (t.updated_at, t.id.as_str()));
                Ok(list)
            },
        )
        .await
    }

    /// 列出用户导出定时订阅（updatedAt 倒序）。
    pub async fn list_export_subscriptions(
        &self,
        user_id: i64,
    ) -> Result<Vec<ExportSubscription>, ServiceError> {
        let Some(model) = self.pref_repo.find_by_user_id(user_id).await? else {
            return Ok(Vec::new());
        };
        let mut list = extra_export_subscriptions(model.extra.as_deref());
        sort_export_presets_by_updated(&mut list, |s| (s.updated_at, s.id.as_str()));
        Ok(list)
    }

    /// 保存导出定时订阅（写闸内合并 extra；修改定义/cron 时失效旧的运行态信息）。
    ///
    /// b644：共享字段与筛选方案共用 `resolve_share_state` + `finalize_share_state`；
    /// 共享态变化不触发运行态失效（仅定义/cron/通知配置变化才清对应运行态）。
    pub async fn save_export_subscription(
        &self,
        user_id: i64,
        tenant_id: i64,
        operator_name: &str,
        draft: ValidatedExportSubscription,
    ) -> Result<Vec<ExportSubscription>, ServiceError> {
        let mut draft = draft;
        draft.name = crate::service::export_preset_service::validate_preset_name(&draft.name)?;
        let owner_label = normalize_owner_label(operator_name);
        let caller_dept = self
            .pref_repo
            .find_alive_user_dept_ids(tenant_id, &[user_id])
            .await?
            .get(&user_id)
            .copied()
            .flatten();
        let key = crate::common::write_guard::user_pref_key(user_id);
        crate::common::write_guard::with_write_guard(
            &self.store,
            &key,
            PREF_LOCK_TTL_SECS,
            || ServiceError::new(429, crate::tr!("error.common.concurrent_conflict")),
            async {
                let existing = self.pref_repo.find_by_user_id(user_id).await?;
                let base_extra = existing.as_ref().and_then(|m| m.extra.clone());
                let mut list = extra_export_subscriptions(base_extra.as_deref());
                let now = chrono::Utc::now().timestamp_millis();

                let existing_idx =
                    if let Some(id) = draft.id.as_deref() {
                        let idx = list.iter().position(|s| s.id == id).ok_or_else(|| {
                            ServiceError::not_found(&crate::tr!(
                                "error.export_preset.subscription_not_found"
                            ))
                        })?;
                        if list.iter().enumerate().any(|(i, s)| {
                            i != idx && s.module == draft.module && s.name == draft.name
                        }) {
                            return Err(ServiceError::bad_request(&crate::tr!(
                                "error.export_preset.subscription_name_conflict"
                            )));
                        }
                        Some(idx)
                    } else {
                        list.iter()
                            .position(|s| s.module == draft.module && s.name == draft.name)
                    };

                let previous = existing_idx.map(|i| list[i].clone());
                if previous.is_none()
                    && list.len() >= crate::service::export_preset_service::MAX_EXPORT_SUBSCRIPTIONS
                {
                    return Err(ServiceError::bad_request(&crate::tr!(
                        "error.export_preset.subscription_limit",
                        max = crate::service::export_preset_service::MAX_EXPORT_SUBSCRIPTIONS
                    )));
                }
                let definition_changed = previous
                    .as_ref()
                    .map(|p| {
                        p.module != draft.module
                            || p.filters != draft.filters
                            || p.fields != draft.fields
                            || p.cron != draft.cron
                    })
                    .unwrap_or(true);
                let keep_runtime = previous.as_ref().filter(|_| !definition_changed);
                let notify_channels = draft.notify_channels.clone().unwrap_or_else(|| {
                    previous
                        .as_ref()
                        .map(|s| s.notify_channels.clone())
                        .unwrap_or_default()
                });
                let notify_changed = previous
                    .as_ref()
                    .map(|s| s.notify_channels != notify_channels)
                    .unwrap_or(false);
                let keep_notify_runtime = keep_runtime.filter(|_| !notify_changed);
                let share_state = resolve_share_state(
                    previous.as_ref().is_some_and(|s| s.shared),
                    previous.as_ref().map(|s| s.share_scope).unwrap_or_default(),
                    previous.as_ref().is_some_and(|s| s.include_sub_depts),
                    previous
                        .as_ref()
                        .map(|s| s.shared_user_ids.as_slice())
                        .unwrap_or(&[]),
                    previous
                        .as_ref()
                        .map(|s| s.shared_role_ids.as_slice())
                        .unwrap_or(&[]),
                    draft.share.shared,
                    draft.share.share_scope,
                    draft.share.include_sub_depts,
                    draft.share.shared_user_ids.as_deref(),
                    draft.share.shared_role_ids.as_deref(),
                    caller_dept,
                )?;
                let share_state = self
                    .finalize_share_state(user_id, tenant_id, share_state)
                    .await?;
                let mut item = ExportSubscription {
                    id: previous
                        .as_ref()
                        .map(|s| s.id.clone())
                        .unwrap_or_else(|| format!("es_{}", uuid::Uuid::new_v4().simple())),
                    name: draft.name,
                    module: draft.module,
                    filters: draft.filters,
                    fields: draft.fields,
                    cron: draft.cron,
                    enabled: draft.enabled,
                    created_at: previous.as_ref().map(|s| s.created_at).unwrap_or(now),
                    updated_at: now,
                    last_run_at: keep_runtime.and_then(|s| s.last_run_at),
                    last_task_id: keep_runtime.and_then(|s| s.last_task_id),
                    last_status: keep_runtime.and_then(|s| s.last_status.clone()),
                    last_error: keep_runtime.and_then(|s| s.last_error.clone()),
                    notify_channels,
                    last_notify_task_id: keep_notify_runtime.and_then(|s| s.last_notify_task_id),
                    last_notify_status: keep_notify_runtime
                        .and_then(|s| s.last_notify_status.clone()),
                    last_notify_error: keep_notify_runtime
                        .and_then(|s| s.last_notify_error.clone()),
                    last_notify_at: keep_notify_runtime.and_then(|s| s.last_notify_at),
                    shared: false,
                    share_scope: FilterSchemeShareScope::Tenant,
                    include_sub_depts: false,
                    shared_user_ids: Vec::new(),
                    shared_role_ids: Vec::new(),
                    owner_name: None,
                    owner_user_id: None,
                };
                apply_export_subscription_share(&mut item, share_state, &owner_label);
                let after_item = item.clone();
                match existing_idx {
                    Some(i) => list[i] = item,
                    None => list.push(item),
                }
                let extra = extra_with_export_subscriptions(base_extra.as_deref(), &list)?;
                let model = pref_model_with_extra(existing.as_ref(), user_id, tenant_id, extra);
                let should_audit = previous.as_ref().is_some_and(|s| s.shared) || after_item.shared;
                let txn = self.pref_repo.base().db().begin().await?;
                self.pref_repo.upsert_conn(&txn, user_id, &model).await?;
                if should_audit {
                    let action = if previous.is_some() {
                        ACTION_UPDATE
                    } else {
                        ACTION_INSERT
                    };
                    record_export_preset_audit(
                        &txn,
                        user_id,
                        &owner_label,
                        &after_item.id,
                        action,
                        previous
                            .as_ref()
                            .map(|s| export_subscription_audit_snapshot(tenant_id, user_id, s)),
                        Some(export_subscription_audit_snapshot(
                            tenant_id,
                            user_id,
                            &after_item,
                        )),
                    )
                    .await?;
                }
                txn.commit().await?;
                sort_export_presets_by_updated(&mut list, |s| (s.updated_at, s.id.as_str()));
                Ok(list)
            },
        )
        .await
    }

    /// 删除导出定时订阅（不存在 404）；b644：删除共享订阅同事务写审计。
    pub async fn delete_export_subscription(
        &self,
        user_id: i64,
        tenant_id: i64,
        operator_name: &str,
        sub_id: &str,
    ) -> Result<Vec<ExportSubscription>, ServiceError> {
        let owner_label = normalize_owner_label(operator_name);
        let key = crate::common::write_guard::user_pref_key(user_id);
        crate::common::write_guard::with_write_guard(
            &self.store,
            &key,
            PREF_LOCK_TTL_SECS,
            || ServiceError::new(429, crate::tr!("error.common.concurrent_conflict")),
            async {
                let existing = self.pref_repo.find_by_user_id(user_id).await?;
                let base_extra = existing.as_ref().and_then(|m| m.extra.clone());
                let mut list = extra_export_subscriptions(base_extra.as_deref());
                let Some(idx) = list.iter().position(|s| s.id == sub_id) else {
                    return Err(ServiceError::not_found(&crate::tr!(
                        "error.export_preset.subscription_not_found"
                    )));
                };
                let removed = list.remove(idx);
                let extra = extra_with_export_subscriptions(base_extra.as_deref(), &list)?;
                let model = pref_model_with_extra(existing.as_ref(), user_id, tenant_id, extra);
                let txn = self.pref_repo.base().db().begin().await?;
                self.pref_repo.upsert_conn(&txn, user_id, &model).await?;
                if removed.shared {
                    record_export_preset_audit(
                        &txn,
                        user_id,
                        &owner_label,
                        &removed.id,
                        ACTION_DELETE,
                        Some(export_subscription_audit_snapshot(
                            tenant_id, user_id, &removed,
                        )),
                        None,
                    )
                    .await?;
                }
                txn.commit().await?;
                sort_export_presets_by_updated(&mut list, |s| (s.updated_at, s.id.as_str()));
                Ok(list)
            },
        )
        .await
    }

    /// 回写某条订阅的最近触发结果（写闸内重读订阅；订阅已被删除或租户不符返回 None）。
    pub async fn record_export_subscription_run(
        &self,
        user_id: i64,
        tenant_id: i64,
        sub_id: &str,
        update: ExportSubscriptionRunUpdate,
    ) -> Result<Option<ExportSubscription>, ServiceError> {
        let key = crate::common::write_guard::user_pref_key(user_id);
        crate::common::write_guard::with_write_guard(
            &self.store,
            &key,
            PREF_LOCK_TTL_SECS,
            || ServiceError::new(429, crate::tr!("error.common.concurrent_conflict")),
            async {
                let Some(mut model) = self.pref_repo.find_by_user_id(user_id).await? else {
                    return Ok(None);
                };
                if model.tenant_id != tenant_id {
                    return Ok(None);
                }
                let base_extra = model.extra.clone();
                let mut list = extra_export_subscriptions(base_extra.as_deref());
                let Some(sub) = list.iter_mut().find(|s| s.id == sub_id) else {
                    return Ok(None);
                };
                sub.last_run_at = Some(update.last_run_at);
                sub.last_task_id = update.last_task_id;
                sub.last_status = Some(update.last_status);
                sub.last_error = update.last_error;
                let updated = sub.clone();
                let extra = extra_with_export_subscriptions(base_extra.as_deref(), &list)?;
                model.tenant_id = tenant_id;
                model.extra = extra;
                self.pref_repo.upsert(user_id, &model).await?;
                Ok(Some(updated))
            },
        )
        .await
    }

    /// b643：回写某条订阅的最近结果通知状态（写闸内重读；要求 `last_task_id == task_id`
    /// 且尚未对同一任务通知过，订阅已变更/删除/租户不符返回 None）。
    pub async fn record_export_subscription_notify(
        &self,
        user_id: i64,
        tenant_id: i64,
        sub_id: &str,
        update: ExportSubscriptionNotifyUpdate,
    ) -> Result<Option<ExportSubscription>, ServiceError> {
        let key = crate::common::write_guard::user_pref_key(user_id);
        crate::common::write_guard::with_write_guard(
            &self.store,
            &key,
            PREF_LOCK_TTL_SECS,
            || ServiceError::new(429, crate::tr!("error.common.concurrent_conflict")),
            async {
                let Some(mut model) = self.pref_repo.find_by_user_id(user_id).await? else {
                    return Ok(None);
                };
                if model.tenant_id != tenant_id {
                    return Ok(None);
                }
                let base_extra = model.extra.clone();
                let mut list = extra_export_subscriptions(base_extra.as_deref());
                let Some(sub) = list.iter_mut().find(|s| s.id == sub_id) else {
                    return Ok(None);
                };
                if sub.last_task_id != Some(update.task_id)
                    || sub.last_notify_task_id == Some(update.task_id)
                {
                    return Ok(None);
                }
                sub.last_notify_task_id = Some(update.task_id);
                sub.last_notify_status = Some(update.status);
                sub.last_notify_error = update.error;
                sub.last_notify_at = Some(update.notified_at);
                let updated = sub.clone();
                let extra = extra_with_export_subscriptions(base_extra.as_deref(), &list)?;
                model.tenant_id = tenant_id;
                model.extra = extra;
                self.pref_repo.upsert(user_id, &model).await?;
                Ok(Some(updated))
            },
        )
        .await
    }

    /// b645：列出当前用户签发的下载分享链接（只读本人 extra，不经共享可见性过滤）。
    pub async fn list_download_shares(
        &self,
        user_id: i64,
    ) -> Result<Vec<DownloadShareLink>, ServiceError> {
        let existing = self.pref_repo.find_by_user_id(user_id).await?;
        Ok(existing
            .as_ref()
            .map(|m| extra_download_shares(m.extra.as_deref()))
            .unwrap_or_default())
    }

    /// b645：按链接 id 在当前用户 extra 中定位一条下载分享（公开领取校验用；只读）。
    pub async fn find_download_share(
        &self,
        user_id: i64,
        share_id: &str,
    ) -> Result<Option<DownloadShareLink>, ServiceError> {
        let existing = self.pref_repo.find_by_user_id(user_id).await?;
        Ok(existing.as_ref().and_then(|m| {
            extra_download_shares(m.extra.as_deref())
                .into_iter()
                .find(|l| l.id == share_id)
        }))
    }

    /// b645：追加一条下载分享链接（每用户写闸内重读，清理过期历史后校验配额；
    /// 同事务写 `sys_audit_change`）。
    pub async fn create_download_share(
        &self,
        user_id: i64,
        tenant_id: i64,
        operator_name: &str,
        link: DownloadShareLink,
    ) -> Result<Vec<DownloadShareLink>, ServiceError> {
        let owner_label = normalize_owner_label(operator_name);
        let key = crate::common::write_guard::user_pref_key(user_id);
        crate::common::write_guard::with_write_guard(
            &self.store,
            &key,
            PREF_LOCK_TTL_SECS,
            || ServiceError::new(429, crate::tr!("error.common.concurrent_conflict")),
            async {
                let existing = self.pref_repo.find_by_user_id(user_id).await?;
                let base_extra = existing.as_ref().and_then(|m| m.extra.clone());
                let now = link.created_at;
                let mut list = extra_download_shares(base_extra.as_deref());
                // 清理超过保留窗的历史（过期/撤销久远的条目），防止 extra 无界膨胀
                let cutoff = now.saturating_sub(DOWNLOAD_SHARE_HISTORY_RETENTION_MS);
                list.retain(|l| l.expires_at > cutoff && l.revoked_at.is_none_or(|r| r > cutoff));
                if list.len() >= MAX_DOWNLOAD_SHARES_PER_USER {
                    return Err(ServiceError::bad_request(&crate::tr!(
                        "error.download_share.quota_exceeded"
                    )));
                }
                let active_on_task = list
                    .iter()
                    .filter(|l| {
                        l.task_id == link.task_id
                            && l.revoked_at.is_none()
                            && now < l.expires_at
                            && (l.max_downloads == 0 || l.download_count < l.max_downloads)
                    })
                    .count();
                if active_on_task >= MAX_ACTIVE_DOWNLOAD_SHARES_PER_TASK {
                    return Err(ServiceError::bad_request(&crate::tr!(
                        "error.download_share.task_quota_exceeded"
                    )));
                }
                list.push(link.clone());
                let extra = extra_with_download_shares(base_extra.as_deref(), &list)?;
                let model = pref_model_with_extra(existing.as_ref(), user_id, tenant_id, extra);
                let txn = self.pref_repo.base().db().begin().await?;
                self.pref_repo.upsert_conn(&txn, user_id, &model).await?;
                record_download_share_audit(
                    &txn,
                    user_id,
                    &owner_label,
                    &link.id,
                    ACTION_INSERT,
                    None,
                    Some(download_share_audit_snapshot(tenant_id, user_id, &link)),
                )
                .await?;
                txn.commit().await?;
                Ok(list)
            },
        )
        .await
    }

    /// b645：撤销本人签发的下载分享链接（幂等；不存在返回 404；撤销变更同事务写审计）。
    pub async fn revoke_download_share(
        &self,
        user_id: i64,
        tenant_id: i64,
        operator_name: &str,
        share_id: &str,
        now_ms: i64,
    ) -> Result<Vec<DownloadShareLink>, ServiceError> {
        let owner_label = normalize_owner_label(operator_name);
        let key = crate::common::write_guard::user_pref_key(user_id);
        crate::common::write_guard::with_write_guard(
            &self.store,
            &key,
            PREF_LOCK_TTL_SECS,
            || ServiceError::new(429, crate::tr!("error.common.concurrent_conflict")),
            async {
                let existing = self.pref_repo.find_by_user_id(user_id).await?;
                let base_extra = existing.as_ref().and_then(|m| m.extra.clone());
                let mut list = extra_download_shares(base_extra.as_deref());
                let Some(link) = list.iter_mut().find(|l| l.id == share_id) else {
                    return Err(ServiceError::not_found(&crate::tr!(
                        "error.download_share.share_not_found"
                    )));
                };
                let already_revoked = link.revoked_at.is_some();
                if !already_revoked {
                    let before = link.clone();
                    link.revoked_at = Some(now_ms);
                    let after = link.clone();
                    let extra = extra_with_download_shares(base_extra.as_deref(), &list)?;
                    let model = pref_model_with_extra(existing.as_ref(), user_id, tenant_id, extra);
                    let txn = self.pref_repo.base().db().begin().await?;
                    self.pref_repo.upsert_conn(&txn, user_id, &model).await?;
                    record_download_share_audit(
                        &txn,
                        user_id,
                        &owner_label,
                        share_id,
                        ACTION_UPDATE,
                        Some(download_share_audit_snapshot(tenant_id, user_id, &before)),
                        Some(download_share_audit_snapshot(tenant_id, user_id, &after)),
                    )
                    .await?;
                    txn.commit().await?;
                }
                Ok(list)
            },
        )
        .await
    }

    /// b645：公开下载写闸内复核并原子消耗一次额度（并发下 maxDownloads=1 只有一次成功）。
    ///
    /// 返回 `None` 表示链接在短暂窗口内被撤销/过期/次数用尽/被删，调用方按统一 404 处理；
    /// 消耗只更新使用计数（外带事实由公开下载 handler 写 `sys_oper_log` 出站审计），
    /// 因此不再重复写 `sys_audit_change` 变更台账。
    pub async fn consume_download_share(
        &self,
        user_id: i64,
        share_id: &str,
        token_hash: &str,
        now_ms: i64,
    ) -> Result<Option<DownloadShareLink>, ServiceError> {
        let key = crate::common::write_guard::user_pref_key(user_id);
        crate::common::write_guard::with_write_guard(
            &self.store,
            &key,
            PREF_LOCK_TTL_SECS,
            || ServiceError::new(429, crate::tr!("error.common.concurrent_conflict")),
            async {
                let Some(mut model) = self.pref_repo.find_by_user_id(user_id).await? else {
                    return Ok(None);
                };
                let base_extra = model.extra.clone();
                let mut list = extra_download_shares(base_extra.as_deref());
                let Some(link) = list.iter_mut().find(|l| l.id == share_id) else {
                    return Ok(None);
                };
                if !constant_time_eq(link.token_hash.as_bytes(), token_hash.as_bytes())
                    || link.revoked_at.is_some()
                    || now_ms >= link.expires_at
                    || (link.max_downloads > 0 && link.download_count >= link.max_downloads)
                {
                    return Ok(None);
                }
                link.download_count = link.download_count.saturating_add(1);
                link.last_download_at = Some(now_ms);
                let updated = link.clone();
                let extra = extra_with_download_shares(base_extra.as_deref(), &list)?;
                model.extra = extra;
                self.pref_repo.upsert(user_id, &model).await?;
                Ok(Some(updated))
            },
        )
        .await
    }

    // ==================== Enforcement 判定 ====================

    /// 免打扰窗口当前是否生效（dnd_enabled='1' 且给定时刻落在 [start, end) 内）
    ///
    /// b74：这是 DND 判据的**唯一实现**，由 [`allows_delivery`] 复用。此前它与
    /// `allows_delivery` 里的内联条件各写一份（同一判据两处实现，改动必然漂移），
    /// 而 `can_receive` / `filter_receivable` 两个包装又零调用者 ⇒ 三个符号一起收口。
    fn dnd_active(p: &PrefModel, now_hm: &str) -> bool {
        p.dnd_enabled == "1"
            && !p.dnd_start.is_empty()
            && !p.dnd_end.is_empty()
            && is_in_dnd_window(&p.dnd_start, &p.dnd_end, now_hm)
    }
}

// ==================== 纯函数辅助 ====================

/// 解析 `HH:MM` 为「当日第几分钟」，非法输入返回 None
fn parse_hm(s: &str) -> Option<i32> {
    let bytes: Vec<&str> = s.split(':').collect();
    let [h, m] = bytes.as_slice() else {
        return None;
    };
    // 要求严格 `HH:MM`（时/分均为两位十进制）
    if h.len() != 2 || m.len() != 2 {
        return None;
    }
    let h: i32 = h.parse().ok()?;
    let m: i32 = m.parse().ok()?;
    if !(0..=23).contains(&h) || !(0..=59).contains(&m) {
        return None;
    }
    Some(h * 60 + m)
}

/// 当前时刻（服务器本地时区）的 `HH:MM`
pub fn now_hm_str() -> String {
    chrono::Local::now().format("%H:%M").to_string()
}

/// 投递判定纯函数：结合渠道开关与免打扰窗口，判断该偏好是否允许当前投递
///
/// 供各投递路径（通知公告邮件、站内信）直接复用，避免在多处重复实现 DND 判定。
/// `now_hm` 形如 `"HH:MM"`（如需服务器当前时刻可用 [`now_hm_str`]）。
pub fn allows_delivery(channel: PrefChannel, p: &PrefModel, now_hm: &str) -> bool {
    channel.allows(p) && !SysUserPrefService::dnd_active(p, now_hm)
}

/// 判断时刻 `now` 是否落在免打扰窗口 [start, end) 内
///
/// - 同天窗口（start <= end）：`now` 在 [start, end) 内即命中
/// - 跨天窗口（start > end，如 22:00 → 06:00）：落在 [start, 24:00) 或 [00:00, end) 内即命中
/// - 任一参数非法（非 HH:MM）→ 返回 false（保守地视为不在窗口内）
pub fn is_in_dnd_window(start: &str, end: &str, now: &str) -> bool {
    let (Some(s), Some(e), Some(n)) = (parse_hm(start), parse_hm(end), parse_hm(now)) else {
        return false;
    };
    if s <= e {
        n >= s && n < e
    } else {
        n >= s || n < e
    }
}

/// b633：两个部门 ID 是否为同一个有效部门（`None` 与 `<= 0` 不视为可共享部门）。
fn same_positive_dept(a: Option<i64>, b: Option<i64>) -> bool {
    matches!((a, b), (Some(x), Some(y)) if x > 0 && x == y)
}

/// b635：筛选方案共享状态（解析结果，校验前中间态）。
#[derive(Debug, Clone, PartialEq)]
struct ShareState {
    shared: bool,
    share_scope: FilterSchemeShareScope,
    include_sub_depts: bool,
    shared_user_ids: Vec<i64>,
    shared_role_ids: Vec<i64>,
}

/// b635：分享者显示名快照归一（去首尾空白、空值回退团队成员、截断 64 字符）。
fn normalize_owner_label(name: &str) -> String {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        crate::common::i18n::pick("团队成员", "Team member").to_string()
    } else {
        trimmed.chars().take(64).collect()
    }
}

/// b644：共享可见性上下文（筛选方案与导出模板/订阅共用，构建一次供批量列表复用）。
struct ShareVisibilityContext {
    user_id: i64,
    caller_dept: Option<i64>,
    caller_ancestors: Option<String>,
    caller_role_ids: std::collections::HashSet<i64>,
    /// 键存在 = 同租户存活用户（值可为 None 表示未分配部门）；缺键 = 已软删/停用/跨租户。
    owner_dept_map: std::collections::HashMap<i64, Option<i64>>,
}

impl ShareVisibilityContext {
    fn is_visible(
        &self,
        owner_id: i64,
        scope: FilterSchemeShareScope,
        include_sub_depts: bool,
        shared_user_ids: &[i64],
        shared_role_ids: &[i64],
    ) -> bool {
        let Some(owner_dept) = self.owner_dept_map.get(&owner_id).copied() else {
            // 分享人必须仍是本租户存活用户；已软删/不存在的分享人其历史共享不再下发
            return false;
        };
        shared_target_visible(
            scope,
            include_sub_depts,
            shared_user_ids,
            shared_role_ids,
            self.user_id,
            self.caller_dept,
            self.caller_ancestors.as_deref(),
            &self.caller_role_ids,
            owner_dept,
        )
    }
}

/// b644：共享范围可见性唯一判据（纯函数）。
///
/// - Tenant：同租户全部存活成员可见；
/// - Department：调用者部门在分享人部门内（`include_sub_depts` 时按祖先链覆盖子部门）；
/// - Custom：显式指定用户包含调用者，或其有效角色集合命中指定角色。
#[allow(clippy::too_many_arguments)]
fn shared_target_visible(
    scope: FilterSchemeShareScope,
    include_sub_depts: bool,
    shared_user_ids: &[i64],
    shared_role_ids: &[i64],
    caller_user_id: i64,
    caller_dept: Option<i64>,
    caller_ancestors: Option<&str>,
    caller_role_ids: &std::collections::HashSet<i64>,
    owner_dept: Option<i64>,
) -> bool {
    match scope {
        FilterSchemeShareScope::Tenant => true,
        FilterSchemeShareScope::Department => {
            dept_within_owner_scope(caller_dept, caller_ancestors, owner_dept, include_sub_depts)
        }
        FilterSchemeShareScope::Custom => {
            shared_user_ids.contains(&caller_user_id)
                || shared_role_ids
                    .iter()
                    .any(|role_id| caller_role_ids.contains(role_id))
        }
    }
}

/// b635：判断调用者部门是否处于分享人部门范围内。
///
/// - 两侧部门均须 > 0；同部门恒命中；
/// - `include_sub == false` 仅同部门命中；
/// - `include_sub == true` 时，调用者 `sys_dept.ancestors`（形如 `0,100,101`）含分享人
///   部门 ID 即命中（直接/多层子部门）；祖先链缺失或脏值按不命中 fail-closed。
fn dept_within_owner_scope(
    caller_dept: Option<i64>,
    caller_ancestors: Option<&str>,
    owner_dept: Option<i64>,
    include_sub: bool,
) -> bool {
    if same_positive_dept(caller_dept, owner_dept) {
        return true;
    }
    if !include_sub {
        return false;
    }
    let (Some(caller), Some(owner)) = (caller_dept, owner_dept) else {
        return false;
    };
    if caller <= 0 || owner <= 0 {
        return false;
    }
    caller_ancestors.is_some_and(|raw| {
        let mut found = false;
        for part in raw.split(',') {
            match part.trim().parse::<i64>() {
                Ok(id) if id >= 0 => {
                    if id == owner {
                        found = true;
                    }
                }
                // 祖先链任一节点为脏值即整链判定不命中（fail-closed），不采纳部分可解析结果
                _ => return false,
            }
        }
        found
    })
}

/// b644：解析共享最终状态（筛选方案与导出模板/订阅共用唯一判据，纯函数不查库）。
///
/// - `shared` 省略沿用原值（新建默认 false）；未共享时范围归一 tenant 并清空子部门/自定义列表；
/// - 已共享时范围省略沿用原共享范围（新建/原未共享默认 tenant）；
/// - department 要求当前账号关联有效部门（dept_id > 0），否则 400；
/// - department 子部门开关省略沿用原值（原非 department / 原未共享默认 false）；
/// - custom 列表仅在原共享且原范围同为 custom 时沿用，随后由
///   [`SysUserPrefService::finalize_share_state`] 校验目标合法性与非空。
#[allow(clippy::too_many_arguments)]
fn resolve_share_state(
    existing_shared: bool,
    existing_scope: FilterSchemeShareScope,
    existing_include_sub_depts: bool,
    existing_user_ids: &[i64],
    existing_role_ids: &[i64],
    dto_shared: Option<bool>,
    dto_scope: Option<FilterSchemeShareScope>,
    dto_include_sub_depts: Option<bool>,
    dto_user_ids: Option<&[i64]>,
    dto_role_ids: Option<&[i64]>,
    caller_dept: Option<i64>,
) -> Result<ShareState, ServiceError> {
    let shared = dto_shared.unwrap_or(existing_shared);
    if !shared {
        return Ok(ShareState {
            shared: false,
            share_scope: FilterSchemeShareScope::Tenant,
            include_sub_depts: false,
            shared_user_ids: Vec::new(),
            shared_role_ids: Vec::new(),
        });
    }
    let fallback_scope = if existing_shared {
        existing_scope
    } else {
        FilterSchemeShareScope::default()
    };
    let scope = dto_scope.unwrap_or(fallback_scope);
    if scope == FilterSchemeShareScope::Department && !caller_dept.is_some_and(|d| d > 0) {
        return Err(ServiceError::bad_request(crate::common::i18n::pick(
            "当前账号未关联部门，无法按部门共享",
            "Your account has no department and cannot share by department",
        )));
    }
    let existing_same_scope = existing_shared && existing_scope == scope;
    let include_sub_depts = if scope == FilterSchemeShareScope::Department {
        dto_include_sub_depts.unwrap_or(existing_same_scope && existing_include_sub_depts)
    } else {
        false
    };
    let mut shared_user_ids = Vec::new();
    let mut shared_role_ids = Vec::new();
    if scope == FilterSchemeShareScope::Custom {
        shared_user_ids = dto_user_ids.map(|v| v.to_vec()).unwrap_or_else(|| {
            if existing_same_scope {
                existing_user_ids.to_vec()
            } else {
                Vec::new()
            }
        });
        shared_role_ids = dto_role_ids.map(|v| v.to_vec()).unwrap_or_else(|| {
            if existing_same_scope {
                existing_role_ids.to_vec()
            } else {
                Vec::new()
            }
        });
        shared_user_ids.sort_unstable();
        shared_user_ids.dedup();
        shared_role_ids.sort_unstable();
        shared_role_ids.dedup();
    }
    Ok(ShareState {
        shared: true,
        share_scope: scope,
        include_sub_depts,
        shared_user_ids,
        shared_role_ids,
    })
}

/// b635：把校验后的共享状态写回方案字段并同步 owner_name 快照。
fn apply_filter_scheme_share_state(
    item: &mut SavedFilterScheme,
    state: ShareState,
    owner_label: &str,
) {
    item.shared = state.shared;
    item.share_scope = state.share_scope;
    item.include_sub_depts = state.shared && state.include_sub_depts;
    item.shared_user_ids = state.shared_user_ids;
    item.shared_role_ids = state.shared_role_ids;
    item.owner_name = state.shared.then(|| owner_label.to_string());
}

/// b635：构造共享审计快照（`tenantId` 供 `record_change` 提取归属租户）。
fn filter_scheme_audit_snapshot(
    tenant_id: i64,
    owner_user_id: i64,
    scheme: &SavedFilterScheme,
) -> Value {
    serde_json::json!({
        "tenantId": tenant_id,
        "ownerUserId": owner_user_id,
        "id": scheme.id,
        "pageKey": scheme.page_key,
        "name": scheme.name,
        "query": scheme.query,
        "shared": scheme.shared,
        "shareScope": scheme.share_scope,
        "includeSubDepts": scheme.include_sub_depts,
        "sharedUserIds": scheme.shared_user_ids,
        "sharedRoleIds": scheme.shared_role_ids,
        "ownerName": scheme.owner_name,
        "updatedAt": scheme.updated_at,
    })
}

/// b635：在调用方事务连接内写一条筛选方案共享审计流水。
///
/// 表名用实际承载存储 `sys_user_pref`，行主键使用方案 id（`fs_*`），
/// 操作人取当前登录用户（`operator_id` / `operator_name` 双非空，满足审计可归因）。
async fn record_filter_scheme_audit<C: ConnectionTrait>(
    conn: &C,
    tenant_id: i64,
    operator_id: i64,
    operator_name: &str,
    scheme_id: &str,
    action: &str,
    before: Option<(i64, &SavedFilterScheme)>,
    after: Option<(i64, &SavedFilterScheme)>,
) -> Result<(), ServiceError> {
    let before_value =
        before.map(|(owner_id, scheme)| filter_scheme_audit_snapshot(tenant_id, owner_id, scheme));
    let after_value =
        after.map(|(owner_id, scheme)| filter_scheme_audit_snapshot(tenant_id, owner_id, scheme));
    record_change(
        conn,
        "sys_user_pref",
        scheme_id,
        action,
        before_value,
        after_value,
        (operator_id, operator_name.to_string()),
    )
    .await?;
    Ok(())
}

/// b644：把校验后的共享状态写回导出模板并同步 owner_name 快照。
fn apply_export_template_share(item: &mut ExportTemplate, state: ShareState, owner_label: &str) {
    item.shared = state.shared;
    item.share_scope = state.share_scope;
    item.include_sub_depts = state.shared && state.include_sub_depts;
    item.shared_user_ids = state.shared_user_ids;
    item.shared_role_ids = state.shared_role_ids;
    item.owner_name = state.shared.then(|| owner_label.to_string());
    item.owner_user_id = None;
}

/// b644：把校验后的共享状态写回导出订阅并同步 owner_name 快照。
fn apply_export_subscription_share(
    item: &mut ExportSubscription,
    state: ShareState,
    owner_label: &str,
) {
    item.shared = state.shared;
    item.share_scope = state.share_scope;
    item.include_sub_depts = state.shared && state.include_sub_depts;
    item.shared_user_ids = state.shared_user_ids;
    item.shared_role_ids = state.shared_role_ids;
    item.owner_name = state.shared.then(|| owner_label.to_string());
    item.owner_user_id = None;
}

/// b644：导出模板共享审计快照（`tenantId` 供 `record_change` 提取归属租户）。
fn export_template_audit_snapshot(
    tenant_id: i64,
    owner_user_id: i64,
    item: &ExportTemplate,
) -> Value {
    serde_json::json!({
        "tenantId": tenant_id,
        "ownerUserId": owner_user_id,
        "kind": "exportTemplate",
        "id": item.id,
        "name": item.name,
        "module": item.module.code(),
        "filters": item.filters,
        "fields": item.fields,
        "shared": item.shared,
        "shareScope": item.share_scope,
        "includeSubDepts": item.include_sub_depts,
        "sharedUserIds": item.shared_user_ids,
        "sharedRoleIds": item.shared_role_ids,
        "ownerName": item.owner_name,
        "updatedAt": item.updated_at,
    })
}

/// b644：导出订阅共享审计快照（不含易失运行态，只记影响可见范围与执行口径的字段）。
fn export_subscription_audit_snapshot(
    tenant_id: i64,
    owner_user_id: i64,
    item: &ExportSubscription,
) -> Value {
    serde_json::json!({
        "tenantId": tenant_id,
        "ownerUserId": owner_user_id,
        "kind": "exportSubscription",
        "id": item.id,
        "name": item.name,
        "module": item.module.code(),
        "filters": item.filters,
        "fields": item.fields,
        "cron": item.cron,
        "enabled": item.enabled,
        "notifyChannels": item.notify_channels,
        "shared": item.shared,
        "shareScope": item.share_scope,
        "includeSubDepts": item.include_sub_depts,
        "sharedUserIds": item.shared_user_ids,
        "sharedRoleIds": item.shared_role_ids,
        "ownerName": item.owner_name,
        "updatedAt": item.updated_at,
    })
}

/// b644：在调用方事务连接内写一条导出模板/订阅共享审计流水。
///
/// 表名用承载存储 `sys_user_pref`，行主键使用模板/订阅 id（`et_*` / `es_*`），
/// 与筛选方案共享审计同表同操作人口径；私有模板/订阅的日常改动不留痕。
async fn record_export_preset_audit<C: ConnectionTrait>(
    conn: &C,
    operator_id: i64,
    operator_name: &str,
    preset_id: &str,
    action: &str,
    before_value: Option<Value>,
    after_value: Option<Value>,
) -> Result<(), ServiceError> {
    record_change(
        conn,
        "sys_user_pref",
        preset_id,
        action,
        before_value,
        after_value,
        (operator_id, operator_name.to_string()),
    )
    .await?;
    Ok(())
}

/// b645：下载分享链接审计快照（不含令牌明文与 tokenHash，避免把凭证材料写入审计表）。
fn download_share_audit_snapshot(
    tenant_id: i64,
    owner_user_id: i64,
    link: &DownloadShareLink,
) -> Value {
    serde_json::json!({
        "tenantId": tenant_id,
        "ownerUserId": owner_user_id,
        "kind": "downloadShare",
        "id": link.id,
        "taskId": link.task_id,
        "taskType": link.task_type,
        "taskName": link.task_name,
        "taskTenantId": link.task_tenant_id,
        "expiresAt": link.expires_at,
        "maxDownloads": link.max_downloads,
        "downloadCount": link.download_count,
        "lastDownloadAt": link.last_download_at,
        "revokedAt": link.revoked_at,
    })
}

/// b645：在调用方事务连接内写一条下载分享链接审计流水（与导出模板/订阅同表同口径）。
async fn record_download_share_audit<C: ConnectionTrait>(
    conn: &C,
    operator_id: i64,
    operator_name: &str,
    share_id: &str,
    action: &str,
    before_value: Option<Value>,
    after_value: Option<Value>,
) -> Result<(), ServiceError> {
    record_change(
        conn,
        "sys_user_pref",
        share_id,
        action,
        before_value,
        after_value,
        (operator_id, operator_name.to_string()),
    )
    .await?;
    Ok(())
}

/// 筛选方案统一排序：最近更新优先，其次按页面与名称稳定排序。
fn sort_filter_schemes(list: &mut [SavedFilterScheme]) {
    list.sort_by(|a, b| {
        b.updated_at
            .cmp(&a.updated_at)
            .then_with(|| a.page_key.cmp(&b.page_key))
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.id.cmp(&b.id))
    });
}

/// 校验并规范化筛选方案页面标识（保存与共享列表共用同一口径）。
fn validate_filter_scheme_page_key(raw: &str) -> Result<String, ServiceError> {
    let page_key = raw.trim().to_string();
    if page_key.is_empty()
        || page_key.chars().count() > 200
        || !page_key.starts_with('/')
        || page_key.contains("//")
        || page_key.chars().any(|c| c.is_whitespace())
        || page_key.contains('?')
        || page_key.contains('#')
    {
        return Err(ServiceError::bad_request(crate::common::i18n::pick(
            "筛选方案页面标识非法",
            "Invalid filter scheme page key",
        )));
    }
    Ok(page_key)
}

/// 校验并收敛筛选方案条件：只接受 JSON 对象内的标量值，丢弃空值，拒绝嵌套/数组。
fn normalize_filter_scheme_query(query: &Value) -> Result<Value, ServiceError> {
    let Some(obj) = query.as_object() else {
        return Err(ServiceError::bad_request(crate::common::i18n::pick(
            "筛选方案条件必须是 JSON 对象",
            "Filter scheme query must be a JSON object",
        )));
    };
    if obj.len() > MAX_FILTER_SCHEME_QUERY_KEYS {
        return Err(ServiceError::bad_request(crate::common::i18n::pick(
            "筛选方案条件字段过多",
            "Too many fields in filter scheme query",
        )));
    }
    let mut out = Map::new();
    for (key, value) in obj {
        if key.is_empty()
            || key.trim() != key
            || key.chars().count() > 100
            || matches!(key.as_str(), "__proto__" | "prototype" | "constructor")
        {
            return Err(ServiceError::bad_request(crate::common::i18n::pick(
                "筛选方案条件字段名非法",
                "Invalid field name in filter scheme query",
            )));
        }
        // 分页属于浏览位置，不属于筛选方案；即便调用方误传也不落库。
        if matches!(key.as_str(), "pageNum" | "pageSize") {
            continue;
        }
        match value {
            Value::String(s) => {
                if s.chars().count() > MAX_FILTER_SCHEME_VALUE_CHARS {
                    return Err(ServiceError::bad_request(crate::common::i18n::pick(
                        "筛选方案条件值过长",
                        "Filter scheme value is too long",
                    )));
                }
                if !s.trim().is_empty() {
                    out.insert(key.clone(), Value::String(s.clone()));
                }
            }
            Value::Bool(b) => {
                out.insert(key.clone(), Value::Bool(*b));
            }
            Value::Number(n) => {
                if !n.as_f64().map(f64::is_finite).unwrap_or(false) {
                    return Err(ServiceError::bad_request(crate::common::i18n::pick(
                        "筛选方案条件值非法",
                        "Invalid numeric value in filter scheme query",
                    )));
                }
                out.insert(key.clone(), Value::Number(n.clone()));
            }
            Value::Null => {}
            _ => {
                return Err(ServiceError::bad_request(crate::common::i18n::pick(
                    "筛选方案只支持标量筛选条件",
                    "Filter scheme query only supports scalar values",
                )));
            }
        }
    }
    if out.is_empty() {
        return Err(ServiceError::bad_request(crate::common::i18n::pick(
            "当前没有可保存的筛选条件",
            "No filter conditions to save",
        )));
    }
    let value = Value::Object(out);
    let size = match serde_json::to_string(&value) {
        Ok(s) => s.len(),
        Err(err) => {
            // 不再用 unwrap_or(usize::MAX) 把序列化失败伪装成"体积过大"（静态锁禁止未追踪折叠）。
            tracing::warn!(error = %err, "筛选方案条件序列化失败");
            return Err(ServiceError::bad_request(crate::common::i18n::pick(
                "筛选方案条件无法序列化",
                "Failed to serialize filter scheme query",
            )));
        }
    };
    if size > 32 * 1024 {
        return Err(ServiceError::bad_request(crate::common::i18n::pick(
            "筛选方案条件体积过大",
            "Filter scheme query is too large",
        )));
    }
    Ok(value)
}

/// b642：按 base 行构造写入模型（保留通知/免打扰字段，仅替换 extra）。
fn pref_model_with_extra(
    existing: Option<&PrefModel>,
    user_id: i64,
    tenant_id: i64,
    extra: Option<String>,
) -> PrefModel {
    let base = existing
        .map(PrefVo::from_model)
        .unwrap_or_else(|| PrefVo::defaults(user_id));
    vo_to_model(&base, tenant_id, extra)
}

/// b642：模板/订阅列表按 (updatedAt, id) 倒序排序。
fn sort_export_presets_by_updated<T, F>(list: &mut [T], key: F)
where
    F: for<'a> Fn(&'a T) -> (i64, &'a str),
{
    list.sort_by(|a, b| {
        let (ua, ia) = key(a);
        let (ub, ib) = key(b);
        ub.cmp(&ua).then_with(|| ib.cmp(ia))
    });
}

/// 将 PrefVo 转换为可写入库的 Model（tenant_id 随 operator 带出，归 operator 租户）
fn vo_to_model(vo: &PrefVo, tenant_id: i64, extra: Option<String>) -> PrefModel {
    PrefModel {
        tenant_id,
        user_id: vo.user_id,
        email_notify: vo.email_notify.clone(),
        sysmsg_notify: vo.sysmsg_notify.clone(),
        announce_notify: vo.announce_notify.clone(),
        dnd_enabled: vo.dnd_enabled.clone(),
        dnd_start: vo.dnd_start.clone(),
        dnd_end: vo.dnd_end.clone(),
        extra,
        update_time: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// b633：在真实迁移库插入一个存活用户（指定租户与部门），用于共享审计。
    async fn insert_test_user(
        db: &DatabaseConnection,
        user_id: i64,
        user_name: &str,
        tenant_id: i64,
        dept_id: Option<i64>,
    ) {
        use crate::entity::sys_user::{
            ActiveModel as UserActiveModel, Column as UserColumn, Entity as UserEntity,
        };
        use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, QueryFilter, Set};
        let exists = UserEntity::find()
            .filter(UserColumn::UserId.eq(user_id))
            .one(db)
            .await
            .expect("查测试用户");
        if exists.is_none() {
            UserActiveModel {
                user_id: Set(user_id),
                dept_id: Set(dept_id),
                user_name: Set(user_name.to_string()),
                nick_name: Set(user_name.to_string()),
                status: Set(Some("0".to_string())),
                del_flag: Set(Some("0".to_string())),
                tenant_id: Set(tenant_id),
                ..Default::default()
            }
            .insert(db)
            .await
            .expect("插入测试用户");
        }
    }

    /// b633：更新测试用户租户（模拟租户迁移后 sys_user 与偏好行同步变化）。
    async fn move_test_user_tenant(db: &DatabaseConnection, user_id: i64, tenant_id: i64) {
        use crate::entity::sys_user::{ActiveModel as UserActiveModel, Entity as UserEntity};
        use sea_orm::{ActiveModelTrait, EntityTrait, Set};
        let user = UserEntity::find_by_id(user_id)
            .one(db)
            .await
            .expect("查测试用户")
            .expect("测试用户必须存在");
        let mut active: UserActiveModel = user.into();
        active.tenant_id = Set(tenant_id);
        active.update(db).await.expect("迁移测试用户租户");
    }

    /// b633：软删除测试用户（del_flag='2'）。
    async fn soft_delete_test_user(db: &DatabaseConnection, user_id: i64) {
        use crate::entity::sys_user::{ActiveModel as UserActiveModel, Entity as UserEntity};
        use sea_orm::{ActiveModelTrait, EntityTrait, Set};
        let user = UserEntity::find_by_id(user_id)
            .one(db)
            .await
            .expect("查测试用户")
            .expect("测试用户必须存在");
        let mut active: UserActiveModel = user.into();
        active.del_flag = Set(Some("2".to_string()));
        active.update(db).await.expect("软删测试用户");
    }

    /// `extra` 承载引导版本：往返、脏值、**保留未知键**、清除不留空对象。
    ///
    /// 这条判据盯的是"顺手把扩展列整体覆盖"那种丢数据：`extra` 是预留扩展，
    /// 将来可能被别的功能写入别的键；只认识 `tourSeenVersion` 的实现会把它们抹掉，
    /// 而读取侧完全看不出（读到的就是"没配过"）。
    #[test]
    fn extra_tour_version_roundtrip_and_keeps_unknown_keys() {
        assert_eq!(extra_tour_version(None), None);
        assert_eq!(
            extra_tour_version(Some("not-json")),
            None,
            "脏 JSON 当作没看过"
        );
        assert_eq!(extra_tour_version(Some("{}")), None);
        assert_eq!(
            extra_tour_version(Some(r#"{"tourSeenVersion":""}"#)),
            None,
            "空串＝没看过"
        );

        let written = extra_with_tour_version(None, Some("1")).expect("写出版本");
        assert_eq!(extra_tour_version(Some(&written)).as_deref(), Some("1"));

        // 未知键必须原样保留
        let mixed = extra_with_tour_version(Some(r#"{"other":123}"#), Some("2")).expect("合并");
        assert!(mixed.contains("\"other\""), "未知键被抹掉了: {mixed}");
        assert_eq!(extra_tour_version(Some(&mixed)).as_deref(), Some("2"));

        // 清除版本：未知键仍在，且不留 "{}" 这种空壳
        let cleared = extra_with_tour_version(Some(&mixed), None);
        assert_eq!(extra_tour_version(cleared.as_deref()), None);
        assert!(cleared.as_deref().unwrap_or("").contains("\"other\""));

        // 只写过版本 ⇒ 清除后整列为 None
        assert_eq!(extra_with_tour_version(Some(&written), None), None);
        // 空串等价于清除
        assert_eq!(extra_with_tour_version(Some(&written), Some("")), None);
    }

    #[test]
    fn test_parse_hm() {
        assert_eq!(parse_hm("00:00"), Some(0));
        assert_eq!(parse_hm("08:30"), Some(510));
        assert_eq!(parse_hm("23:59"), Some(1439));
        assert_eq!(parse_hm("24:00"), None);
        assert_eq!(parse_hm("08:60"), None);
        assert_eq!(parse_hm("8:30"), None);
        assert_eq!(parse_hm("abc"), None);
        assert_eq!(parse_hm(""), None);
        assert_eq!(parse_hm("08"), None);
    }

    #[test]
    fn test_is_in_dnd_window_same_day() {
        // 08:00 – 18:00，正常窗口
        assert!(is_in_dnd_window("08:00", "18:00", "10:00"));
        assert!(is_in_dnd_window("08:00", "18:00", "08:00")); // 含起点
        assert!(!is_in_dnd_window("08:00", "18:00", "18:00")); // 不含终点
        assert!(!is_in_dnd_window("08:00", "18:00", "07:59"));
        assert!(!is_in_dnd_window("08:00", "18:00", "23:00"));
    }

    #[test]
    fn test_is_in_dnd_window_overnight_wrap() {
        // 22:00 – 06:00 跨天
        assert!(is_in_dnd_window("22:00", "06:00", "23:30"));
        assert!(is_in_dnd_window("22:00", "06:00", "00:30"));
        assert!(is_in_dnd_window("22:00", "06:00", "22:00"));
        assert!(!is_in_dnd_window("22:00", "06:00", "06:00"));
        assert!(!is_in_dnd_window("22:00", "06:00", "12:00"));
        assert!(!is_in_dnd_window("22:00", "06:00", "21:59"));
    }

    #[test]
    fn test_is_in_dnd_window_invalid_returns_false() {
        assert!(!is_in_dnd_window("", "", "10:00"));
        assert!(!is_in_dnd_window("08:00", "bad", "10:00"));
        assert!(!is_in_dnd_window("08:00", "18:00", "bad"));
        assert!(!is_in_dnd_window("08:00", "18:00", ""));
    }

    #[test]
    fn test_channel_allows() {
        let mut p = PrefModel {
            tenant_id: 0,
            user_id: 1,
            email_notify: "1".into(),
            sysmsg_notify: "1".into(),
            announce_notify: "1".into(),
            dnd_enabled: "0".into(),
            dnd_start: String::new(),
            dnd_end: String::new(),
            extra: None,
            update_time: None,
        };
        assert!(PrefChannel::Sysmsg.allows(&p));
        assert!(PrefChannel::Announce.allows(&p));
        assert!(PrefChannel::Email.allows(&p)); // email 需 announce 同时开启

        p.announce_notify = "0".into();
        assert!(PrefChannel::Sysmsg.allows(&p));
        assert!(!PrefChannel::Announce.allows(&p));
        assert!(!PrefChannel::Email.allows(&p)); // announce 关闭则公告邮件也关闭

        p.sysmsg_notify = "0".into();
        assert!(!PrefChannel::Sysmsg.allows(&p));
    }

    #[test]
    fn test_validate_dto_rejects_bad_flag() {
        let dto = PrefUpdateDto {
            email_notify: Some("5".into()),
            sysmsg_notify: None,
            announce_notify: None,
            dnd_enabled: None,
            dnd_start: None,
            dnd_end: None,
            tour_seen_version: None,
        };
        let err = SysUserPrefService::validate_dto(&dto).unwrap_err();
        assert_eq!(err.code, 400);
    }

    #[test]
    fn test_validate_dto_rejects_bad_time() {
        let dto = PrefUpdateDto {
            email_notify: None,
            sysmsg_notify: None,
            announce_notify: None,
            dnd_enabled: Some("1".into()),
            dnd_start: Some("25:00".into()),
            dnd_end: None,
            tour_seen_version: None,
        };
        let err = SysUserPrefService::validate_dto(&dto).unwrap_err();
        assert_eq!(err.code, 400);
    }

    #[test]
    fn test_validate_dto_accepts_valid() {
        let dto = PrefUpdateDto {
            email_notify: Some("0".into()),
            sysmsg_notify: Some("1".into()),
            announce_notify: Some("1".into()),
            dnd_enabled: Some("1".into()),
            dnd_start: Some("22:00".into()),
            dnd_end: Some("06:00".into()),
            tour_seen_version: None,
        };
        assert!(SysUserPrefService::validate_dto(&dto).is_ok());
    }

    /// b350 形状锁：`update` 的「读行 → 合并 → upsert」整窗必须持每用户分片闸。
    ///
    /// 立案：两个并发各改不同字段都以同一份旧值作合并底稿，后提交者把先提交者的
    /// 字段盖回旧值（lost update）。原生 upsert 只消解行存在性 TOCTOU，管不了底稿
    /// 竞态 ⇒ 闸内重读。变异实证：拆掉 user_pref_key 接线 ⇒ 本锁红。
    #[test]
    fn update_holds_the_per_user_pref_gate() {
        let src = include_str!("sys_user_pref_service.rs");
        let start = src.find("pub async fn update(").expect("update 必须存在");
        let end = src[start..]
            .find("fn validate_dto(")
            .expect("update 与 validate_dto 的边界必须存在")
            + start;
        let body = &src[start..end];
        let gate = body.find("with_write_guard(").expect("update 必须持闸");
        let read = body
            .find("find_by_user_id")
            .expect("闸内必须有重读（否则闸只挡写不护底稿）");
        let merge = body.find("unwrap_or(base.").expect("合并段必须存在");
        assert!(
            gate < read && read < merge,
            "闸序必须覆盖 读行 → 合并 → upsert 整窗（读在闸外 = 底稿仍可陈旧）"
        );
        assert!(
            body.contains("user_pref_key(user_id)"),
            "锁键必须按用户分片派生"
        );
        let mutated = body.replace("user_pref_key(", "pref:user:");
        assert!(
            !mutated.contains("user_pref_key("),
            "变异：拆掉 user_pref_key 后判据必须失效 ⇒ 本锁红"
        );
    }

    #[test]
    fn filter_schemes_roundtrip_and_keep_tour_and_unknown_keys() {
        let schemes = vec![SavedFilterScheme {
            id: "fs_1".into(),
            page_key: "/system/user".into(),
            name: "启用账号".into(),
            query: serde_json::json!({"status": "0", "pageSizeIgnored": 10}),
            updated_at: 1700000000000,
            shared: false,
            share_scope: FilterSchemeShareScope::Tenant,
            include_sub_depts: false,
            shared_user_ids: Vec::new(),
            shared_role_ids: Vec::new(),
            owner_name: None,
        }];
        let written = extra_with_filter_schemes(
            Some(r#"{"tourSeenVersion":"1","futureFeature":{"x":1}}"#),
            &schemes,
        )
        .expect("写方案")
        .expect("有筛选方案时必有 extra");
        let parsed = extra_filter_schemes(Some(&written));
        assert_eq!(parsed, schemes);
        assert_eq!(extra_tour_version(Some(&written)).as_deref(), Some("1"));
        assert!(
            written.contains("futureFeature"),
            "未知键必须保留: {written}"
        );

        // 方案清空后只移除 filterSchemes，引导版本仍保留
        let cleared = extra_with_filter_schemes(Some(&written), &[])
            .expect("序列化筛选方案")
            .expect("仍有键");
        assert!(!cleared.contains("filterSchemes"));
        assert_eq!(extra_tour_version(Some(&cleared)).as_deref(), Some("1"));

        // update 只写 tourSeenVersion 时也不得抹掉 filterSchemes
        let tour_updated =
            extra_with_tour_version(Some(&written), Some("2")).expect("更新引导版本");
        assert_eq!(extra_filter_schemes(Some(&tour_updated)), schemes);
        assert_eq!(
            extra_tour_version(Some(&tour_updated)).as_deref(),
            Some("2")
        );

        // 单条损坏只跳过该条
        let damaged = extra_with_json_key(
            Some(&written),
            EXTRA_FILTER_SCHEMES_KEY,
            Some(serde_json::json!([{"id": 1}, schemes[0]])),
        )
        .expect("写脏混合");
        assert_eq!(extra_filter_schemes(Some(&damaged)).len(), 1);
    }

    #[test]
    fn normalize_filter_query_accepts_scalars_only() {
        let ok = normalize_filter_scheme_query(&serde_json::json!({
            "userName": "admin",
            "status": "0",
            "tenantId": 1,
            "flag": true,
            "empty": "",
            "nil": null
        }))
        .expect("合法标量应通过");
        assert_eq!(
            ok,
            serde_json::json!({"userName": "admin", "status": "0", "tenantId": 1, "flag": true})
        );

        for bad in [
            serde_json::json!({"nested": {"beginTime": "2026-01-01"}}),
            serde_json::json!({"arr": [1, 2]}),
            serde_json::json!({"": "x"}),
            serde_json::json!({"__proto__": "x"}),
            serde_json::json!({"x": "a".repeat(MAX_FILTER_SCHEME_VALUE_CHARS + 1)}),
            serde_json::json!({}),
        ] {
            let err = normalize_filter_scheme_query(&bad).unwrap_err();
            assert_eq!(err.code, 400, "非法条件必须 400: {bad}");
        }
        let too_many: Map<String, Value> = (0..=MAX_FILTER_SCHEME_QUERY_KEYS)
            .map(|i| (format!("k{i}"), Value::String("v".into())))
            .collect();
        assert_eq!(
            normalize_filter_scheme_query(&Value::Object(too_many))
                .unwrap_err()
                .code,
            400
        );
        assert_eq!(
            normalize_filter_scheme_query(&serde_json::json!(["a"]))
                .unwrap_err()
                .code,
            400
        );
    }

    /// 真迁移库 + LocalStore 回归（无需 Redis）：筛选方案 CRUD 与 extra 多键共存。
    #[tokio::test]
    async fn filter_scheme_crud_uses_real_db_and_local_store() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移测试库");
        let store: Arc<dyn crate::shared_store::SharedStore> =
            Arc::new(crate::shared_store::LocalStore::new(db.clone()));
        let svc = SysUserPrefService::new(db, store);
        let uid = 9_628_001_i64;

        svc.update(
            uid,
            1,
            PrefUpdateDto {
                email_notify: None,
                sysmsg_notify: None,
                announce_notify: None,
                dnd_enabled: None,
                dnd_start: None,
                dnd_end: None,
                tour_seen_version: Some("b628".into()),
            },
        )
        .await
        .expect("写引导版本");

        let created = svc
            .save_filter_scheme(
                uid,
                1,
                "alice",
                FilterSchemeSaveDto {
                    id: None,
                    page_key: "/system/user".into(),
                    name: " 启用账号 ".into(),
                    query: serde_json::json!({
                        "status": "0",
                        "userName": "admin",
                        "pageNum": 3,
                        "pageSize": 50
                    }),
                    shared: None,
                    share_scope: None,
                    include_sub_depts: None,
                    shared_user_ids: None,
                    shared_role_ids: None,
                },
            )
            .await
            .expect("新建方案");
        assert_eq!(created.len(), 1);
        let first_id = created[0].id.clone();
        assert_eq!(created[0].name, "启用账号");
        assert_eq!(
            created[0].query,
            serde_json::json!({"status": "0", "userName": "admin"})
        );

        // 同页同名覆盖：id 不变、query 更新
        let overwritten = svc
            .save_filter_scheme(
                uid,
                1,
                "alice",
                FilterSchemeSaveDto {
                    id: None,
                    page_key: "/system/user".into(),
                    name: "启用账号".into(),
                    query: serde_json::json!({"status": "1"}),
                    shared: None,
                    share_scope: None,
                    include_sub_depts: None,
                    shared_user_ids: None,
                    shared_role_ids: None,
                },
            )
            .await
            .expect("同名覆盖");
        assert_eq!(overwritten.len(), 1);
        assert_eq!(overwritten[0].id, first_id);
        assert_eq!(overwritten[0].query, serde_json::json!({"status": "1"}));

        // 再写消息偏好，筛选方案必须仍在；反之引导版本也仍在
        svc.update(
            uid,
            1,
            PrefUpdateDto {
                email_notify: None,
                sysmsg_notify: Some("0".into()),
                announce_notify: None,
                dnd_enabled: None,
                dnd_start: None,
                dnd_end: None,
                tour_seen_version: None,
            },
        )
        .await
        .expect("更新消息偏好");
        let list = svc.list_filter_schemes(uid).await.expect("回读方案");
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, first_id);
        assert_eq!(
            svc.get(uid)
                .await
                .expect("回读偏好")
                .tour_seen_version
                .as_deref(),
            Some("b628")
        );

        // 非法嵌套条件 / 不存在 id 均拒绝，且不破坏已有方案
        assert_eq!(
            svc.save_filter_scheme(
                uid,
                1,
                "alice",
                FilterSchemeSaveDto {
                    id: None,
                    page_key: "/system/user".into(),
                    name: "坏条件".into(),
                    query: serde_json::json!({"nested": {"a": 1}}),
                    shared: None,
                    share_scope: None,
                    include_sub_depts: None,
                    shared_user_ids: None,
                    shared_role_ids: None,
                },
            )
            .await
            .unwrap_err()
            .code,
            400
        );
        assert_eq!(
            svc.delete_filter_scheme(uid, 1, "alice", "fs_missing")
                .await
                .unwrap_err()
                .code,
            404
        );
        assert_eq!(svc.list_filter_schemes(uid).await.expect("仍在").len(), 1);

        let left = svc
            .delete_filter_scheme(uid, 1, "alice", &first_id)
            .await
            .expect("删除方案");
        assert!(left.is_empty());
        assert_eq!(
            svc.get(uid)
                .await
                .expect("回读偏好")
                .tour_seen_version
                .as_deref(),
            Some("b628")
        );
    }

    /// b630：共享筛选方案按租户隔离、排除自己、可取消分享，旧 JSON 缺 shared 默认 false。
    #[tokio::test]
    async fn shared_filter_schemes_are_tenant_scoped_and_unshareable() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移测试库");
        let store: Arc<dyn crate::shared_store::SharedStore> =
            Arc::new(crate::shared_store::LocalStore::new(db.clone()));
        let svc = SysUserPrefService::new(db.clone(), store);
        let alice = 9_629_001_i64;
        let bob = 9_629_002_i64;
        let carol = 9_629_003_i64;
        insert_test_user(&db, alice, "alice", 7, Some(100)).await;
        insert_test_user(&db, bob, "bob", 7, Some(100)).await;
        insert_test_user(&db, carol, "carol", 8, Some(100)).await;

        let alice_list = svc
            .save_filter_scheme(
                alice,
                7,
                "alice",
                FilterSchemeSaveDto {
                    id: None,
                    page_key: "/system/user".into(),
                    name: "团队启用账号".into(),
                    query: serde_json::json!({"status": "0"}),
                    shared: Some(true),
                    share_scope: None,
                    include_sub_depts: None,
                    shared_user_ids: None,
                    shared_role_ids: None,
                },
            )
            .await
            .expect("alice 共享保存");
        let alice_id = alice_list[0].id.clone();
        assert!(alice_list[0].shared);
        assert_eq!(alice_list[0].owner_name.as_deref(), Some("alice"));

        svc.save_filter_scheme(
            bob,
            7,
            "bob",
            FilterSchemeSaveDto {
                id: None,
                page_key: "/system/user".into(),
                name: "bob 私有".into(),
                query: serde_json::json!({"status": "1"}),
                shared: Some(false),
                share_scope: None,
                include_sub_depts: None,
                shared_user_ids: None,
                shared_role_ids: None,
            },
        )
        .await
        .expect("bob 私有保存");
        svc.save_filter_scheme(
            carol,
            8,
            "carol",
            FilterSchemeSaveDto {
                id: None,
                page_key: "/system/user".into(),
                name: "别的租户".into(),
                query: serde_json::json!({"status": "2"}),
                shared: Some(true),
                share_scope: None,
                include_sub_depts: None,
                shared_user_ids: None,
                shared_role_ids: None,
            },
        )
        .await
        .expect("carol 共享保存");

        // 同租户 bob 可见 alice 的共享；看不到自己私有和别的租户共享
        let visible = svc
            .list_shared_filter_schemes(bob, 7, "/system/user")
            .await
            .expect("bob 查询团队共享");
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0].id, alice_id);
        assert_eq!(visible[0].owner_name.as_deref(), Some("alice"));
        assert_eq!(visible[0].query, serde_json::json!({"status": "0"}));
        // alice 自己查询团队列表时排除自己的方案
        let own_view = svc
            .list_shared_filter_schemes(alice, 7, "/system/user")
            .await
            .expect("alice 查询团队共享");
        assert!(own_view.is_empty());
        // 其他页面 / 非法页面标识
        assert!(
            svc.list_shared_filter_schemes(bob, 7, "/monitor/operlog")
                .await
                .expect("其他页面")
                .is_empty()
        );
        assert_eq!(
            svc.list_shared_filter_schemes(bob, 7, "bad?x=1")
                .await
                .unwrap_err()
                .code,
            400
        );

        // 同名覆盖但省略 shared 时保留原共享状态
        let overwritten = svc
            .save_filter_scheme(
                alice,
                7,
                "alice",
                FilterSchemeSaveDto {
                    id: None,
                    page_key: "/system/user".into(),
                    name: "团队启用账号".into(),
                    query: serde_json::json!({"status": "3"}),
                    shared: None,
                    share_scope: None,
                    include_sub_depts: None,
                    shared_user_ids: None,
                    shared_role_ids: None,
                },
            )
            .await
            .expect("同名覆盖");
        assert!(overwritten[0].shared);

        // 按 id 取消分享后团队不可见、个人方案 owner_name 清空
        let unshared = svc
            .save_filter_scheme(
                alice,
                7,
                "alice",
                FilterSchemeSaveDto {
                    id: Some(alice_id.clone()),
                    page_key: "/system/user".into(),
                    name: "团队启用账号".into(),
                    query: serde_json::json!({"status": "0"}),
                    shared: Some(false),
                    share_scope: None,
                    include_sub_depts: None,
                    shared_user_ids: None,
                    shared_role_ids: None,
                },
            )
            .await
            .expect("取消分享");
        assert!(!unshared[0].shared);
        assert!(unshared[0].owner_name.is_none());
        assert!(
            svc.list_shared_filter_schemes(bob, 7, "/system/user")
                .await
                .expect("取消后查询")
                .is_empty()
        );

        // 旧数据缺 shared/ownerName 字段：解析默认 false，不拖垮其他字段
        let legacy = extra_filter_schemes(Some(
            r#"{"filterSchemes":[{"id":"fs_old","pageKey":"/system/user","name":"旧方案","query":{"status":"0"},"updatedAt":1}]}"#,
        ));
        assert_eq!(legacy.len(), 1);
        assert!(!legacy[0].shared);
        assert_eq!(legacy[0].share_scope, FilterSchemeShareScope::Tenant);
        assert!(legacy[0].owner_name.is_none());
    }

    /// b630 横向修复：已存在偏好行在操作者租户变化后写回必须同步 tenant_id，
    /// 否则共享筛选方案仍留在旧租户，跨租户隔离与团队可见性都会错位。
    #[tokio::test]
    async fn pref_upsert_moves_tenant_id_with_operator() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移测试库");
        let store: Arc<dyn crate::shared_store::SharedStore> =
            Arc::new(crate::shared_store::LocalStore::new(db.clone()));
        let svc = SysUserPrefService::new(db.clone(), store);
        let alice = 9_629_101_i64;
        let bob = 9_629_102_i64;
        insert_test_user(&db, alice, "alice", 7, Some(100)).await;
        insert_test_user(&db, bob, "bob", 7, Some(100)).await;
        svc.save_filter_scheme(
            alice,
            7,
            "alice",
            FilterSchemeSaveDto {
                id: None,
                page_key: "/system/user".into(),
                name: "搬迁前共享".into(),
                query: serde_json::json!({"status": "0"}),
                shared: Some(true),
                share_scope: None,
                include_sub_depts: None,
                shared_user_ids: None,
                shared_role_ids: None,
            },
        )
        .await
        .expect("保存共享方案");
        assert_eq!(
            svc.list_shared_filter_schemes(bob, 7, "/system/user")
                .await
                .expect("旧租户可见")
                .len(),
            1
        );
        svc.update(
            alice,
            8,
            PrefUpdateDto {
                email_notify: None,
                sysmsg_notify: None,
                announce_notify: None,
                dnd_enabled: None,
                dnd_start: None,
                dnd_end: None,
                tour_seen_version: None,
            },
        )
        .await
        .expect("按新租户更新偏好");
        move_test_user_tenant(&db, alice, 8).await;
        assert!(
            svc.list_shared_filter_schemes(bob, 7, "/system/user")
                .await
                .expect("旧租户查询")
                .is_empty(),
            "租户变化后旧租户不应再看到共享方案"
        );
        let moved = svc
            .list_shared_filter_schemes(bob + 100, 8, "/system/user")
            .await
            .expect("新租户查询");
        assert_eq!(moved.len(), 1);
        assert_eq!(moved[0].name, "搬迁前共享");
    }

    /// b633：共享范围按部门隔离、无部门拒绝按部门共享、已有方案可切换/收敛范围，
    /// 且软删/不存在的分享人不再下发历史共享；旧数据未知 shareScope 回退 tenant。
    #[tokio::test]
    async fn department_shared_filter_schemes_are_scoped_and_deleted_owner_hidden() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移测试库");
        let store: Arc<dyn crate::shared_store::SharedStore> =
            Arc::new(crate::shared_store::LocalStore::new(db.clone()));
        let svc = SysUserPrefService::new(db.clone(), store);
        let alice = 9_633_001_i64;
        let bob = 9_633_002_i64;
        let dave = 9_633_003_i64;
        let nodept = 9_633_004_i64;
        let zero_dept = 9_633_005_i64;
        insert_test_user(&db, alice, "alice", 7, Some(100)).await;
        insert_test_user(&db, bob, "bob", 7, Some(100)).await;
        insert_test_user(&db, dave, "dave", 7, Some(200)).await;
        insert_test_user(&db, nodept, "nodept", 7, None).await;
        insert_test_user(&db, zero_dept, "zerodept", 7, Some(0)).await;

        // 1) 无部门账号（dept_id 为 NULL 或 0）按部门共享必须 400
        for uid in [nodept, zero_dept] {
            let err = svc
                .save_filter_scheme(
                    uid,
                    7,
                    "u",
                    FilterSchemeSaveDto {
                        id: None,
                        page_key: "/system/user".into(),
                        name: "非法部门共享".into(),
                        query: serde_json::json!({"status": "0"}),
                        shared: Some(true),
                        share_scope: Some(FilterSchemeShareScope::Department),
                        include_sub_depts: None,
                        shared_user_ids: None,
                        shared_role_ids: None,
                    },
                )
                .await
                .unwrap_err();
            assert_eq!(err.code, 400, "无部门/无 dept_id 应按部门共享 400");
        }

        // 2) alice 保存仅本部门共享：同部门 bob 可见，跨部门 dave、无部门 nodept 不可见
        let dept_saved = svc
            .save_filter_scheme(
                alice,
                7,
                "alice",
                FilterSchemeSaveDto {
                    id: None,
                    page_key: "/system/user".into(),
                    name: "本部门启用".into(),
                    query: serde_json::json!({"status": "0"}),
                    shared: Some(true),
                    share_scope: Some(FilterSchemeShareScope::Department),
                    include_sub_depts: None,
                    shared_user_ids: None,
                    shared_role_ids: None,
                },
            )
            .await
            .expect("保存本部门共享");
        let dept_id = dept_saved[0].id.clone();
        assert_eq!(
            dept_saved[0].share_scope,
            FilterSchemeShareScope::Department
        );

        let bob_view = svc
            .list_shared_filter_schemes(bob, 7, "/system/user")
            .await
            .expect("同部门 bob 查询");
        assert_eq!(bob_view.len(), 1);
        assert_eq!(bob_view[0].id, dept_id);
        assert_eq!(bob_view[0].share_scope, FilterSchemeShareScope::Department);
        for uid in [dave, nodept] {
            assert!(
                svc.list_shared_filter_schemes(uid, 7, "/system/user")
                    .await
                    .expect("跨部门查询")
                    .is_empty(),
                "不同部门/无部门不应看到部门共享方案"
            );
        }

        // 3) 再保存全租户共享：dave 仅看到全租户，bob 两者都看到
        let tenant_saved = svc
            .save_filter_scheme(
                alice,
                7,
                "alice",
                FilterSchemeSaveDto {
                    id: None,
                    page_key: "/system/user".into(),
                    name: "全租户预警".into(),
                    query: serde_json::json!({"status": "1"}),
                    shared: Some(true),
                    share_scope: Some(FilterSchemeShareScope::Tenant),
                    include_sub_depts: None,
                    shared_user_ids: None,
                    shared_role_ids: None,
                },
            )
            .await
            .expect("保存全租户共享");
        let tenant_id = tenant_saved
            .iter()
            .find(|s| s.name == "全租户预警")
            .expect("全租户方案")
            .id
            .clone();
        assert_eq!(
            svc.list_shared_filter_schemes(dave, 7, "/system/user")
                .await
                .expect("dave 查询")
                .len(),
            1
        );
        assert_eq!(
            svc.list_shared_filter_schemes(bob, 7, "/system/user")
                .await
                .expect("bob 查询")
                .len(),
            2
        );

        // 4) 按 id 切换范围（省略 shared 沿用已共享）：department -> tenant -> department
        let wider = svc
            .save_filter_scheme(
                alice,
                7,
                "alice",
                FilterSchemeSaveDto {
                    id: Some(dept_id.clone()),
                    page_key: "/system/user".into(),
                    name: "本部门启用".into(),
                    query: serde_json::json!({"status": "0"}),
                    shared: None,
                    share_scope: Some(FilterSchemeShareScope::Tenant),
                    include_sub_depts: None,
                    shared_user_ids: None,
                    shared_role_ids: None,
                },
            )
            .await
            .expect("扩为全租户");
        assert!(
            wider
                .iter()
                .find(|s| s.id == dept_id)
                .is_some_and(|s| s.shared && s.share_scope == FilterSchemeShareScope::Tenant)
        );
        assert_eq!(
            svc.list_shared_filter_schemes(dave, 7, "/system/user")
                .await
                .expect("dave 扩大后查询")
                .len(),
            2
        );

        let narrower = svc
            .save_filter_scheme(
                alice,
                7,
                "alice",
                FilterSchemeSaveDto {
                    id: Some(dept_id.clone()),
                    page_key: "/system/user".into(),
                    name: "本部门启用".into(),
                    query: serde_json::json!({"status": "0"}),
                    shared: None,
                    share_scope: Some(FilterSchemeShareScope::Department),
                    include_sub_depts: None,
                    shared_user_ids: None,
                    shared_role_ids: None,
                },
            )
            .await
            .expect("收窄为本部门");
        assert!(
            narrower
                .iter()
                .find(|s| s.id == dept_id)
                .is_some_and(|s| s.shared && s.share_scope == FilterSchemeShareScope::Department)
        );
        assert_eq!(
            svc.list_shared_filter_schemes(dave, 7, "/system/user")
                .await
                .expect("dave 收窄后查询")
                .len(),
            1
        );

        // 5) 取消分享时同时传 department：共享关闭且范围归一为 tenant，不因无意义范围报错
        let unshared = svc
            .save_filter_scheme(
                alice,
                7,
                "alice",
                FilterSchemeSaveDto {
                    id: Some(tenant_id.clone()),
                    page_key: "/system/user".into(),
                    name: "全租户预警".into(),
                    query: serde_json::json!({"status": "1"}),
                    shared: Some(false),
                    share_scope: Some(FilterSchemeShareScope::Department),
                    include_sub_depts: None,
                    shared_user_ids: None,
                    shared_role_ids: None,
                },
            )
            .await
            .expect("取消分享");
        assert!(
            unshared
                .iter()
                .find(|s| s.id == tenant_id)
                .is_some_and(|s| !s.shared && s.share_scope == FilterSchemeShareScope::Tenant)
        );

        // 5.1) 重新分享且省略范围：原未共享 => 回退 tenant，不继承上次 department 入参
        let reshared = svc
            .save_filter_scheme(
                alice,
                7,
                "alice",
                FilterSchemeSaveDto {
                    id: Some(tenant_id.clone()),
                    page_key: "/system/user".into(),
                    name: "全租户预警".into(),
                    query: serde_json::json!({"status": "1"}),
                    shared: Some(true),
                    share_scope: None,
                    include_sub_depts: None,
                    shared_user_ids: None,
                    shared_role_ids: None,
                },
            )
            .await
            .expect("重新分享");
        assert!(
            reshared
                .iter()
                .find(|s| s.id == tenant_id)
                .is_some_and(|s| s.shared && s.share_scope == FilterSchemeShareScope::Tenant)
        );
        assert_eq!(
            svc.list_shared_filter_schemes(bob, 7, "/system/user")
                .await
                .expect("重新分享后 bob 查询")
                .len(),
            2
        );

        // 6) 软删分享人：历史共享（部门/全租户）均不再下发
        soft_delete_test_user(&db, alice).await;
        assert!(
            svc.list_shared_filter_schemes(bob, 7, "/system/user")
                .await
                .expect("软删后查询")
                .is_empty()
        );

        // 7) 旧数据/未知 shareScope 回退 tenant，不丢方案
        let legacy = extra_filter_schemes(Some(
            r#"{"filterSchemes":[{"id":"fs_legacy","pageKey":"/system/user","name":"旧共享","query":{"status":"0"},"updatedAt":1,"shared":true,"shareScope":"future-scope","ownerName":"alice"}]}"#,
        ));
        assert_eq!(legacy.len(), 1);
        assert_eq!(legacy[0].share_scope, FilterSchemeShareScope::Tenant);
    }

    /// b635：插入测试部门（指定租户/父级/祖先链）。
    async fn insert_test_dept(
        db: &DatabaseConnection,
        dept_id: i64,
        tenant_id: i64,
        parent_id: Option<i64>,
        ancestors: Option<&str>,
        dept_name: &str,
    ) {
        use crate::entity::sys_dept::{
            ActiveModel as DeptActiveModel, Column as DeptColumn, Entity as DeptEntity,
        };
        use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, QueryFilter, Set};
        let exists = DeptEntity::find()
            .filter(DeptColumn::DeptId.eq(dept_id))
            .one(db)
            .await
            .expect("查测试部门");
        if exists.is_none() {
            DeptActiveModel {
                tenant_id: Set(tenant_id),
                dept_id: Set(dept_id),
                parent_id: Set(parent_id),
                ancestors: Set(ancestors.map(str::to_string)),
                dept_name: Set(dept_name.to_string()),
                order_num: Set(Some(0)),
                status: Set(Some("0".to_string())),
                del_flag: Set(Some("0".to_string())),
                ..Default::default()
            }
            .insert(db)
            .await
            .expect("插入测试部门");
        }
    }

    /// b635：软删测试部门（验证祖先链查询 fail-closed）。
    async fn soft_delete_test_dept(db: &DatabaseConnection, dept_id: i64) {
        use crate::entity::sys_dept::{
            ActiveModel as DeptActiveModel, Column as DeptColumn, Entity as DeptEntity,
        };
        use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, QueryFilter, Set};
        let dept = DeptEntity::find()
            .filter(DeptColumn::DeptId.eq(dept_id))
            .one(db)
            .await
            .expect("查测试部门")
            .expect("测试部门必须存在");
        let mut active: DeptActiveModel = dept.into();
        active.del_flag = Set(Some("2".to_string()));
        active.update(db).await.expect("软删测试部门");
    }

    /// b635：插入测试角色（指定租户/状态）。
    async fn insert_test_role(
        db: &DatabaseConnection,
        role_id: i64,
        tenant_id: i64,
        role_key: &str,
        status: &str,
    ) {
        use crate::entity::sys_role::{
            ActiveModel as RoleActiveModel, Column as RoleColumn, Entity as RoleEntity,
        };
        use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, QueryFilter, Set};
        let exists = RoleEntity::find()
            .filter(RoleColumn::RoleId.eq(role_id))
            .one(db)
            .await
            .expect("查测试角色");
        if exists.is_none() {
            RoleActiveModel {
                tenant_id: Set(tenant_id),
                role_id: Set(role_id),
                role_name: Set(format!("测试角色{role_id}")),
                role_key: Set(role_key.to_string()),
                role_sort: Set(0),
                status: Set(status.to_string()),
                is_system: Set(false),
                del_flag: Set(Some("0".to_string())),
                ..Default::default()
            }
            .insert(db)
            .await
            .expect("插入测试角色");
        }
    }

    /// b635：修改测试角色启用状态。
    async fn set_test_role_status(db: &DatabaseConnection, role_id: i64, status: &str) {
        use crate::entity::sys_role::{
            ActiveModel as RoleActiveModel, Column as RoleColumn, Entity as RoleEntity,
        };
        use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, QueryFilter, Set};
        let role = RoleEntity::find()
            .filter(RoleColumn::RoleId.eq(role_id))
            .one(db)
            .await
            .expect("查测试角色")
            .expect("测试角色必须存在");
        let mut active: RoleActiveModel = role.into();
        active.status = Set(status.to_string());
        active.update(db).await.expect("更新测试角色状态");
    }

    /// b635：修改测试用户启用状态（status='1' 为停用）。
    async fn set_test_user_status(db: &DatabaseConnection, user_id: i64, status: &str) {
        use crate::entity::sys_user::{
            ActiveModel as UserActiveModel, Column as UserColumn, Entity as UserEntity,
        };
        use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, QueryFilter, Set};
        let user = UserEntity::find()
            .filter(UserColumn::UserId.eq(user_id))
            .one(db)
            .await
            .expect("查测试用户")
            .expect("测试用户必须存在");
        let mut active: UserActiveModel = user.into();
        active.status = Set(Some(status.to_string()));
        active.update(db).await.expect("更新测试用户状态");
    }

    /// b635：绑定测试用户角色。
    async fn insert_test_user_role(db: &DatabaseConnection, user_id: i64, role_id: i64) {
        use crate::entity::sys_user_role::{
            ActiveModel as UserRoleActiveModel, Column as UserRoleColumn, Entity as UserRoleEntity,
        };
        use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, QueryFilter, Set};
        let exists = UserRoleEntity::find()
            .filter(UserRoleColumn::UserId.eq(user_id))
            .filter(UserRoleColumn::RoleId.eq(role_id))
            .one(db)
            .await
            .expect("查测试用户角色");
        if exists.is_none() {
            UserRoleActiveModel {
                user_id: Set(user_id),
                role_id: Set(role_id),
                source: Set("admin".to_string()),
            }
            .insert(db)
            .await
            .expect("绑定测试用户角色");
        }
    }

    /// b635：解绑测试用户角色。
    async fn remove_test_user_role(db: &DatabaseConnection, user_id: i64, role_id: i64) {
        use crate::entity::sys_user_role::{Column as UserRoleColumn, Entity as UserRoleEntity};
        use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
        UserRoleEntity::delete_many()
            .filter(UserRoleColumn::UserId.eq(user_id))
            .filter(UserRoleColumn::RoleId.eq(role_id))
            .exec(db)
            .await
            .expect("解绑测试用户角色");
    }

    /// b635：查询某筛选方案的审计流水（按 id 升序）。
    async fn filter_scheme_audit_rows(
        db: &DatabaseConnection,
        scheme_id: &str,
    ) -> Vec<crate::entity::sys_audit_change::Model> {
        use crate::entity::sys_audit_change::{Column as AuditColumn, Entity as AuditEntity};
        use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, QueryOrder};
        AuditEntity::find()
            .filter(AuditColumn::TableName.eq("sys_user_pref"))
            .filter(AuditColumn::RowPk.eq(scheme_id))
            .order_by_asc(AuditColumn::Id)
            .all(db)
            .await
            .expect("查筛选方案审计流水")
    }

    /// b635：子部门范围纯函数边界 + 新字段/自定义范围旧数据反序列化兼容。
    #[test]
    fn b635_dept_inheritance_helpers_and_custom_scope_deserialize() {
        // 同部门命中；include_sub=false 时子部门不命中
        assert!(dept_within_owner_scope(
            Some(100),
            Some("0"),
            Some(100),
            false
        ));
        assert!(!dept_within_owner_scope(
            Some(101),
            Some("0,100"),
            Some(100),
            false
        ));
        // include_sub=true：直接子部门与多层后代均命中，跨分支/无部门/零部门不命中
        assert!(dept_within_owner_scope(
            Some(101),
            Some("0,100"),
            Some(100),
            true
        ));
        assert!(dept_within_owner_scope(
            Some(102),
            Some("0,100,101"),
            Some(100),
            true
        ));
        assert!(!dept_within_owner_scope(
            Some(200),
            Some("0,200"),
            Some(100),
            true
        ));
        assert!(!dept_within_owner_scope(None, None, Some(100), true));
        assert!(!dept_within_owner_scope(
            Some(0),
            Some("0,100"),
            Some(100),
            true
        ));
        assert!(!dept_within_owner_scope(
            Some(101),
            Some("bad,100"),
            Some(100),
            true
        ));

        // custom 范围与新增 ACL 字段可往返；旧数据缺字段回退 false/空数组
        let parsed = extra_filter_schemes(Some(
            r#"{"filterSchemes":[{"id":"fs_custom","pageKey":"/system/user","name":"定制","query":{"status":"0"},"updatedAt":1,"shared":true,"shareScope":"custom","includeSubDepts":false,"sharedUserIds":[5,3,5],"sharedRoleIds":[9],"ownerName":"alice"}]}"#,
        ));
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].share_scope, FilterSchemeShareScope::Custom);
        assert_eq!(parsed[0].shared_user_ids, vec![5, 3, 5]);
        assert_eq!(parsed[0].shared_role_ids, vec![9]);
        assert!(!parsed[0].include_sub_depts);

        let legacy = extra_filter_schemes(Some(
            r#"{"filterSchemes":[{"id":"fs_old","pageKey":"/system/user","name":"旧","query":{"status":"0"},"updatedAt":1,"shared":true,"shareScope":"department","ownerName":"alice"}]}"#,
        ));
        assert_eq!(legacy.len(), 1);
        assert_eq!(legacy[0].share_scope, FilterSchemeShareScope::Department);
        assert!(!legacy[0].include_sub_depts);
        assert!(legacy[0].shared_user_ids.is_empty());
        assert!(legacy[0].shared_role_ids.is_empty());
    }

    /// b635：自定义共享（指定用户/角色）校验、可见性、角色撤销/停用即时失效与选项接口。
    #[tokio::test]
    async fn b635_custom_shared_filter_schemes_enforce_user_role_acl() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移测试库");
        let store: Arc<dyn crate::shared_store::SharedStore> =
            Arc::new(crate::shared_store::LocalStore::new(db.clone()));
        let svc = SysUserPrefService::new(db.clone(), store);
        let alice = 9_635_001_i64;
        let bob = 9_635_002_i64;
        let dave = 9_635_003_i64;
        let carol = 9_635_004_i64;
        let disabled = 9_635_005_i64;
        let other_tenant = 9_635_006_i64;
        let role_ok = 9_635_101_i64;
        let role_disabled = 9_635_102_i64;
        let role_other = 9_635_103_i64;
        insert_test_user(&db, alice, "alice", 7, Some(100)).await;
        insert_test_user(&db, bob, "bob", 7, Some(200)).await;
        insert_test_user(&db, dave, "dave", 7, Some(200)).await;
        insert_test_user(&db, carol, "carol", 7, Some(200)).await;
        insert_test_user(&db, disabled, "disabled", 7, Some(200)).await;
        set_test_user_status(&db, disabled, "1").await;
        insert_test_user(&db, other_tenant, "other", 8, Some(200)).await;
        insert_test_role(&db, role_ok, 7, "auditor", "0").await;
        insert_test_role(&db, role_disabled, 7, "disabled_role", "1").await;
        insert_test_role(&db, role_other, 8, "other_role", "0").await;
        insert_test_user_role(&db, dave, role_ok).await;

        // 保存自定义共享：本人 ID 自动剔除、重复 ID 去重；包含用户 bob 与角色 role_ok
        let saved = svc
            .save_filter_scheme(
                alice,
                7,
                "alice",
                FilterSchemeSaveDto {
                    id: None,
                    page_key: "/system/user".into(),
                    name: "定制共享".into(),
                    query: serde_json::json!({"status": "0"}),
                    shared: Some(true),
                    share_scope: Some(FilterSchemeShareScope::Custom),
                    include_sub_depts: Some(true),
                    shared_user_ids: Some(vec![alice, bob, bob]),
                    shared_role_ids: Some(vec![role_ok, role_ok]),
                },
            )
            .await
            .expect("保存自定义共享");
        assert_eq!(saved.len(), 1);
        let scheme_id = saved[0].id.clone();
        assert!(saved[0].shared);
        assert_eq!(saved[0].share_scope, FilterSchemeShareScope::Custom);
        assert!(!saved[0].include_sub_depts, "custom 范围不保留子部门开关");
        assert_eq!(saved[0].shared_user_ids, vec![bob]);
        assert_eq!(saved[0].shared_role_ids, vec![role_ok]);
        assert_eq!(saved[0].owner_name.as_deref(), Some("alice"));

        // 指定用户 bob 可见；指定角色成员 dave 可见；未授权 carol 不可见；自己排除
        let bob_view = svc
            .list_shared_filter_schemes(bob, 7, "/system/user")
            .await
            .expect("bob 查询");
        assert_eq!(bob_view.len(), 1);
        assert_eq!(bob_view[0].id, scheme_id);
        assert_eq!(bob_view[0].share_scope, FilterSchemeShareScope::Custom);
        let dave_view = svc
            .list_shared_filter_schemes(dave, 7, "/system/user")
            .await
            .expect("dave 查询");
        assert_eq!(dave_view.len(), 1);
        assert!(
            svc.list_shared_filter_schemes(carol, 7, "/system/user")
                .await
                .expect("carol 查询")
                .is_empty()
        );
        assert!(
            svc.list_shared_filter_schemes(alice, 7, "/system/user")
                .await
                .expect("alice 查询")
                .is_empty()
        );

        // 目标候选：同租户启用用户/角色，用户排除本人；停用/跨租户不出现
        let options = svc
            .list_filter_scheme_share_options(alice, 7)
            .await
            .expect("共享目标候选");
        let user_ids: Vec<i64> = options.users.iter().map(|u| u.user_id).collect();
        assert!(user_ids.contains(&bob));
        assert!(user_ids.contains(&dave));
        assert!(!user_ids.contains(&alice));
        assert!(!user_ids.contains(&disabled));
        assert!(!user_ids.contains(&other_tenant));
        let role_ids: Vec<i64> = options.roles.iter().map(|r| r.role_id).collect();
        assert!(role_ids.contains(&role_ok));
        assert!(!role_ids.contains(&role_disabled));
        assert!(!role_ids.contains(&role_other));

        // 非法自定义目标：空目标 / 不存在 / 停用 / 跨租户用户 / 停用 / 跨租户角色 均 400
        for (users, roles) in [
            (Some(vec![alice]), None),
            (Some(vec![9_635_999]), None),
            (Some(vec![disabled]), None),
            (Some(vec![other_tenant]), None),
            (None, Some(vec![role_disabled])),
            (None, Some(vec![role_other])),
            (None, Some(vec![9_635_998])),
            (Some(vec![bob]), Some(vec![alice])),
        ] {
            let err = svc
                .save_filter_scheme(
                    alice,
                    7,
                    "alice",
                    FilterSchemeSaveDto {
                        id: None,
                        page_key: "/system/user".into(),
                        name: "非法共享".into(),
                        query: serde_json::json!({"status": "0"}),
                        shared: Some(true),
                        share_scope: Some(FilterSchemeShareScope::Custom),
                        include_sub_depts: None,
                        shared_user_ids: users.clone(),
                        shared_role_ids: roles.clone(),
                    },
                )
                .await
                .unwrap_err();
            assert_eq!(err.code, 400, "非法自定义目标必须 400: {users:?}/{roles:?}");
        }
        // 超过上限（51 个）直接 400
        let too_many: Vec<i64> = (1..=51).map(|i| 9_635_500 + i).collect();
        assert_eq!(
            svc.save_filter_scheme(
                alice,
                7,
                "alice",
                FilterSchemeSaveDto {
                    id: None,
                    page_key: "/system/user".into(),
                    name: "超限共享".into(),
                    query: serde_json::json!({"status": "0"}),
                    shared: Some(true),
                    share_scope: Some(FilterSchemeShareScope::Custom),
                    include_sub_depts: None,
                    shared_user_ids: Some(too_many),
                    shared_role_ids: None,
                },
            )
            .await
            .unwrap_err()
            .code,
            400
        );

        // 撤销 dave 角色后立即不可见；重新绑定但停用角色后仍不可见
        remove_test_user_role(&db, dave, role_ok).await;
        assert!(
            svc.list_shared_filter_schemes(dave, 7, "/system/user")
                .await
                .expect("撤销角色后 dave 查询")
                .is_empty()
        );
        insert_test_user_role(&db, dave, role_ok).await;
        set_test_role_status(&db, role_ok, "1").await;
        assert!(
            svc.list_shared_filter_schemes(dave, 7, "/system/user")
                .await
                .expect("停用角色后 dave 查询")
                .is_empty()
        );
        set_test_role_status(&db, role_ok, "0").await;
        assert_eq!(
            svc.list_shared_filter_schemes(dave, 7, "/system/user")
                .await
                .expect("恢复角色后 dave 查询")
                .len(),
            1
        );

        // 切换为按部门共享：自定义用户/角色列表清空；再切回 custom 缺目标时 400，显式目标成功
        let switched = svc
            .save_filter_scheme(
                alice,
                7,
                "alice",
                FilterSchemeSaveDto {
                    id: Some(scheme_id.clone()),
                    page_key: "/system/user".into(),
                    name: "定制共享".into(),
                    query: serde_json::json!({"status": "0"}),
                    shared: None,
                    share_scope: Some(FilterSchemeShareScope::Department),
                    include_sub_depts: None,
                    shared_user_ids: None,
                    shared_role_ids: None,
                },
            )
            .await
            .expect("切部门范围");
        assert!(switched[0].shared_user_ids.is_empty());
        assert!(switched[0].shared_role_ids.is_empty());
        let err = svc
            .save_filter_scheme(
                alice,
                7,
                "alice",
                FilterSchemeSaveDto {
                    id: Some(scheme_id.clone()),
                    page_key: "/system/user".into(),
                    name: "定制共享".into(),
                    query: serde_json::json!({"status": "0"}),
                    shared: None,
                    share_scope: Some(FilterSchemeShareScope::Custom),
                    include_sub_depts: None,
                    shared_user_ids: None,
                    shared_role_ids: None,
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, 400);
        let restored = svc
            .save_filter_scheme(
                alice,
                7,
                "alice",
                FilterSchemeSaveDto {
                    id: Some(scheme_id.clone()),
                    page_key: "/system/user".into(),
                    name: "定制共享".into(),
                    query: serde_json::json!({"status": "0"}),
                    shared: None,
                    share_scope: Some(FilterSchemeShareScope::Custom),
                    include_sub_depts: None,
                    shared_user_ids: Some(vec![bob]),
                    shared_role_ids: Some(vec![role_ok]),
                },
            )
            .await
            .expect("恢复自定义范围");
        assert_eq!(restored[0].shared_user_ids, vec![bob]);
        assert_eq!(restored[0].shared_role_ids, vec![role_ok]);
    }

    /// b711：共享目标候选的「排除本人」必须先于 SQL limit。
    ///
    /// 旧实现先取前 500 个启用用户再在内存剔掉当前用户：当租户活跃用户恰好 501 人且
    /// 当前用户排第一时，结果只有 499 条且第 501 个合法候选被漏掉。本用例用真实迁移库
    /// 插入 501 个启用存活用户，对旧实现可证伪。
    #[tokio::test]
    async fn b711_share_option_users_exclude_self_before_limit() {
        use crate::entity::sys_user::{ActiveModel as UserActiveModel, Entity as UserEntity};
        use sea_orm::{EntityTrait, Set};

        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移测试库");
        let store: Arc<dyn crate::shared_store::SharedStore> =
            Arc::new(crate::shared_store::LocalStore::new(db.clone()));
        let svc = SysUserPrefService::new(db.clone(), store);

        let base = 9_711_000_i64;
        let alice = base; // user_id 最小者即当前用户，旧实现会占用 500 上限的一个名额
        let mut models = Vec::with_capacity(501);
        for i in 0..501 {
            models.push(UserActiveModel {
                user_id: Set(base + i),
                user_name: Set(format!("b711_u{i}")),
                nick_name: Set(format!("b711_u{i}")),
                status: Set(Some("0".to_string())),
                del_flag: Set(Some("0".to_string())),
                tenant_id: Set(7),
                ..Default::default()
            });
        }
        for chunk in models.chunks(100) {
            UserEntity::insert_many(chunk.to_vec())
                .exec(&db)
                .await
                .expect("批量插入测试用户");
        }

        let options = svc
            .list_filter_scheme_share_options(alice, 7)
            .await
            .expect("共享目标候选");
        assert_eq!(
            options.users.len(),
            500,
            "排除本人后仍应返回满额 500 条候选（旧实现只有 499 条）"
        );
        assert!(
            options.users.iter().all(|u| u.user_id != alice),
            "当前用户必须被排除"
        );
        assert!(
            options.users.iter().any(|u| u.user_id == base + 500),
            "第 501 个合法用户必须进入候选（排在第 500 位），旧实现会被 limit 截掉"
        );
    }

    /// b635：按部门共享 + 子部门继承（sys_dept.ancestors 判定、开关沿用/关闭、软删部门 fail-closed）。
    #[tokio::test]
    async fn b635_department_share_supports_subdepartment_inheritance() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移测试库");
        let store: Arc<dyn crate::shared_store::SharedStore> =
            Arc::new(crate::shared_store::LocalStore::new(db.clone()));
        let svc = SysUserPrefService::new(db.clone(), store);
        let root_dept = 9_635_200_i64;
        let child_dept = 9_635_201_i64;
        let grand_dept = 9_635_202_i64;
        let other_dept = 9_635_300_i64;
        let alice = 9_635_211_i64;
        let bob = 9_635_212_i64;
        let carol = 9_635_213_i64;
        let eve = 9_635_214_i64;
        let dave = 9_635_215_i64;
        insert_test_dept(&db, root_dept, 7, Some(0), Some("0"), "根部门").await;
        insert_test_dept(
            &db,
            child_dept,
            7,
            Some(root_dept),
            Some(&format!("0,{root_dept}")),
            "子部门",
        )
        .await;
        insert_test_dept(
            &db,
            grand_dept,
            7,
            Some(child_dept),
            Some(&format!("0,{root_dept},{child_dept}")),
            "孙部门",
        )
        .await;
        insert_test_dept(&db, other_dept, 7, Some(0), Some("0"), "其他部门").await;
        insert_test_user(&db, alice, "alice", 7, Some(root_dept)).await;
        insert_test_user(&db, bob, "bob", 7, Some(root_dept)).await;
        insert_test_user(&db, carol, "carol", 7, Some(child_dept)).await;
        insert_test_user(&db, eve, "eve", 7, Some(grand_dept)).await;
        insert_test_user(&db, dave, "dave", 7, Some(other_dept)).await;

        let saved = svc
            .save_filter_scheme(
                alice,
                7,
                "alice",
                FilterSchemeSaveDto {
                    id: None,
                    page_key: "/system/user".into(),
                    name: "部门含子级".into(),
                    query: serde_json::json!({"status": "0"}),
                    shared: Some(true),
                    share_scope: Some(FilterSchemeShareScope::Department),
                    include_sub_depts: Some(true),
                    shared_user_ids: Some(vec![bob]),
                    shared_role_ids: Some(vec![1]),
                },
            )
            .await
            .expect("保存含子部门共享");
        let scheme_id = saved[0].id.clone();
        assert!(saved[0].include_sub_depts);
        assert!(saved[0].shared_user_ids.is_empty());

        // 同部门 bob、直接子部门 carol、孙部门 eve 均可见；跨部门 dave 不可见
        for uid in [bob, carol, eve] {
            let view = svc
                .list_shared_filter_schemes(uid, 7, "/system/user")
                .await
                .expect("部门范围内查询");
            assert_eq!(view.len(), 1, "部门范围内成员应可见");
            assert!(view[0].include_sub_depts);
        }
        assert!(
            svc.list_shared_filter_schemes(dave, 7, "/system/user")
                .await
                .expect("跨部门查询")
                .is_empty()
        );

        // 关闭子部门开关（省略 shared 沿用共享、省略 includeSubDepts 用显式 false）
        let narrowed = svc
            .save_filter_scheme(
                alice,
                7,
                "alice",
                FilterSchemeSaveDto {
                    id: Some(scheme_id.clone()),
                    page_key: "/system/user".into(),
                    name: "部门含子级".into(),
                    query: serde_json::json!({"status": "0"}),
                    shared: None,
                    share_scope: None,
                    include_sub_depts: Some(false),
                    shared_user_ids: None,
                    shared_role_ids: None,
                },
            )
            .await
            .expect("关闭子部门");
        assert!(
            narrowed
                .iter()
                .find(|s| s.id == scheme_id)
                .is_some_and(|s| s.shared && !s.include_sub_depts)
        );
        assert_eq!(
            svc.list_shared_filter_schemes(bob, 7, "/system/user")
                .await
                .expect("同部门查询")
                .len(),
            1
        );
        assert!(
            svc.list_shared_filter_schemes(carol, 7, "/system/user")
                .await
                .expect("子部门关闭后查询")
                .is_empty()
        );

        // 省略 includeSubDepts 再次开启前先显式打开，再通过省略更新其他字段应沿用 true
        svc.save_filter_scheme(
            alice,
            7,
            "alice",
            FilterSchemeSaveDto {
                id: Some(scheme_id.clone()),
                page_key: "/system/user".into(),
                name: "部门含子级".into(),
                query: serde_json::json!({"status": "0"}),
                shared: None,
                share_scope: None,
                include_sub_depts: Some(true),
                shared_user_ids: None,
                shared_role_ids: None,
            },
        )
        .await
        .expect("重新打开子部门");
        let kept = svc
            .save_filter_scheme(
                alice,
                7,
                "alice",
                FilterSchemeSaveDto {
                    id: Some(scheme_id.clone()),
                    page_key: "/system/user".into(),
                    name: "部门含子级".into(),
                    query: serde_json::json!({"status": "1"}),
                    shared: None,
                    share_scope: None,
                    include_sub_depts: None,
                    shared_user_ids: None,
                    shared_role_ids: None,
                },
            )
            .await
            .expect("省略开关沿用");
        assert!(
            kept.iter()
                .any(|s| s.id == scheme_id && s.include_sub_depts)
        );

        // 软删子部门后祖先链查询不到该部门 -> 子部门成员 fail-closed 不再可见
        soft_delete_test_dept(&db, child_dept).await;
        assert!(
            svc.list_shared_filter_schemes(carol, 7, "/system/user")
                .await
                .expect("软删子部门后查询")
                .is_empty()
        );
    }

    /// b635：所有权转移（双锁 + 单事务 + 目标校验/冲突/共享态适配 + 审计流水）
    /// 以及共享保存/更新/取消/删除的审计动作覆盖。
    #[tokio::test]
    async fn b635_transfer_filter_scheme_and_share_audit_flow() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移测试库");
        let store: Arc<dyn crate::shared_store::SharedStore> =
            Arc::new(crate::shared_store::LocalStore::new(db.clone()));
        let svc = SysUserPrefService::new(db.clone(), store);
        let alice = 9_635_401_i64;
        let bob = 9_635_402_i64;
        let nodept = 9_635_403_i64;
        let disabled = 9_635_404_i64;
        let other_tenant = 9_635_405_i64;
        let role_id = 9_635_411_i64;
        insert_test_user(&db, alice, "alice", 7, Some(100)).await;
        insert_test_user(&db, bob, "bob", 7, Some(200)).await;
        insert_test_user(&db, nodept, "nodept", 7, None).await;
        insert_test_user(&db, disabled, "disabled", 7, Some(200)).await;
        set_test_user_status(&db, disabled, "1").await;
        insert_test_user(&db, other_tenant, "other", 8, Some(200)).await;
        insert_test_role(&db, role_id, 7, "reviewer", "0").await;

        // 源用户已有引导版本与私有方案；目标用户已有消息偏好与自己的方案
        svc.update(
            alice,
            7,
            PrefUpdateDto {
                email_notify: None,
                sysmsg_notify: None,
                announce_notify: None,
                dnd_enabled: None,
                dnd_start: None,
                dnd_end: None,
                tour_seen_version: Some("b635".into()),
            },
        )
        .await
        .expect("写 alice 引导版本");
        svc.update(
            bob,
            7,
            PrefUpdateDto {
                email_notify: Some("0".into()),
                sysmsg_notify: None,
                announce_notify: None,
                dnd_enabled: None,
                dnd_start: None,
                dnd_end: None,
                tour_seen_version: Some("bob-tour".into()),
            },
        )
        .await
        .expect("写 bob 偏好");
        svc.save_filter_scheme(
            bob,
            7,
            "bob",
            FilterSchemeSaveDto {
                id: None,
                page_key: "/system/user".into(),
                name: "bob 自有".into(),
                query: serde_json::json!({"status": "1"}),
                shared: None,
                share_scope: None,
                include_sub_depts: None,
                shared_user_ids: None,
                shared_role_ids: None,
            },
        )
        .await
        .expect("bob 自有方案");

        let alice_saved = svc
            .save_filter_scheme(
                alice,
                7,
                "alice",
                FilterSchemeSaveDto {
                    id: None,
                    page_key: "/system/user".into(),
                    name: "待转移共享".into(),
                    query: serde_json::json!({"status": "0"}),
                    shared: Some(true),
                    share_scope: Some(FilterSchemeShareScope::Custom),
                    include_sub_depts: None,
                    shared_user_ids: Some(vec![bob]),
                    shared_role_ids: Some(vec![role_id]),
                },
            )
            .await
            .expect("保存待转移共享方案");
        let scheme_id = alice_saved[0].id.clone();
        let alice_saved2 = svc
            .save_filter_scheme(
                alice,
                7,
                "alice",
                FilterSchemeSaveDto {
                    id: None,
                    page_key: "/system/user".into(),
                    name: "私有也转移".into(),
                    query: serde_json::json!({"status": "2"}),
                    shared: Some(false),
                    share_scope: None,
                    include_sub_depts: None,
                    shared_user_ids: None,
                    shared_role_ids: None,
                },
            )
            .await
            .expect("保存私有方案");
        let private_id = alice_saved2
            .iter()
            .find(|s| s.name == "私有也转移")
            .expect("私有方案")
            .id
            .clone();

        // 保存共享产生 INSERT、更新共享产生 UPDATE、取消共享产生 UPDATE 审计流水
        let audit_before_transfer = filter_scheme_audit_rows(&db, &scheme_id).await;
        assert_eq!(audit_before_transfer.len(), 1);
        assert_eq!(audit_before_transfer[0].action, ACTION_INSERT);
        assert_eq!(audit_before_transfer[0].operator_id, Some(alice));
        assert_eq!(
            audit_before_transfer[0].operator_name.as_deref(),
            Some("alice")
        );
        assert_eq!(audit_before_transfer[0].tenant_id, 7);

        let updated = svc
            .save_filter_scheme(
                alice,
                7,
                "alice",
                FilterSchemeSaveDto {
                    id: Some(scheme_id.clone()),
                    page_key: "/system/user".into(),
                    name: "待转移共享".into(),
                    query: serde_json::json!({"status": "3"}),
                    shared: None,
                    share_scope: None,
                    include_sub_depts: None,
                    shared_user_ids: None,
                    shared_role_ids: None,
                },
            )
            .await
            .expect("更新共享方案条件");
        assert!(updated.iter().any(|s| s.id == scheme_id && s.shared));
        let audit_after_update = filter_scheme_audit_rows(&db, &scheme_id).await;
        assert_eq!(audit_after_update.len(), 2);
        assert_eq!(audit_after_update[1].action, ACTION_UPDATE);
        assert!(audit_after_update[1].changed_fields.contains("query"));

        // 转移前校验失败路径：自己 / 不存在 / 停用 / 跨租户目标均 400，且不丢方案
        for target in [alice, 9_635_999, disabled, other_tenant] {
            let err = svc
                .transfer_filter_scheme(
                    alice,
                    7,
                    "alice",
                    FilterSchemeTransferDto {
                        scheme_id: scheme_id.clone(),
                        target_user_id: target,
                    },
                )
                .await
                .unwrap_err();
            assert_eq!(err.code, 400, "非法转移目标 {target} 必须 400");
        }
        assert_eq!(svc.list_filter_schemes(alice).await.expect("仍在").len(), 2);

        // custom 范围剔除本人与目标后必须有剩余共享对象：该方案仅目标 bob 是用户，
        // 但有角色 role_id 仍在，因此转移成功；仅剩目标用户的方案另测拒绝
        let moved = svc
            .transfer_filter_scheme(
                alice,
                7,
                "alice",
                FilterSchemeTransferDto {
                    scheme_id: scheme_id.clone(),
                    target_user_id: bob,
                },
            )
            .await
            .expect("转移共享方案");
        assert!(moved.iter().all(|s| s.id != scheme_id));
        assert!(moved.iter().any(|s| s.id == private_id));
        // 源用户 extra 其它键（引导版本）保留；目标消息偏好与自有方案保留
        assert_eq!(
            svc.get(alice)
                .await
                .expect("alice 偏好")
                .tour_seen_version
                .as_deref(),
            Some("b635")
        );
        let bob_pref = svc.get(bob).await.expect("bob 偏好");
        assert_eq!(bob_pref.email_notify, "0");
        assert_eq!(bob_pref.tour_seen_version.as_deref(), Some("bob-tour"));
        let bob_schemes = svc.list_filter_schemes(bob).await.expect("bob 方案");
        let moved_scheme = bob_schemes
            .iter()
            .find(|s| s.id == scheme_id)
            .expect("目标应收到方案");
        assert_eq!(moved_scheme.owner_name.as_deref(), Some("bob"));
        assert_eq!(moved_scheme.shared_user_ids, Vec::<i64>::new());
        assert_eq!(moved_scheme.shared_role_ids, vec![role_id]);
        assert!(bob_schemes.iter().any(|s| s.name == "bob 自有"));

        // 转移审计：UPDATE，before 归属 alice / after 归属 bob，操作人 alice
        let transfer_audits = filter_scheme_audit_rows(&db, &scheme_id).await;
        assert_eq!(transfer_audits.len(), 3);
        let transfer_audit = &transfer_audits[2];
        assert_eq!(transfer_audit.action, ACTION_UPDATE);
        assert_eq!(transfer_audit.operator_id, Some(alice));
        assert!(transfer_audit.changed_fields.contains("ownerUserId"));
        assert!(transfer_audit.changed_fields.contains("ownerName"));
        let before_data = transfer_audit.before_data.clone().unwrap_or_default();
        let after_data = transfer_audit.after_data.clone().unwrap_or_default();
        assert!(before_data.contains(&format!("\"ownerUserId\":{alice}")));
        assert!(after_data.contains(&format!("\"ownerUserId\":{bob}")));
        assert!(after_data.contains("\"ownerName\":\"bob\""));

        // 转移私有方案：成功且目标收到、owner_name 为空
        svc.transfer_filter_scheme(
            alice,
            7,
            "alice",
            FilterSchemeTransferDto {
                scheme_id: private_id.clone(),
                target_user_id: bob,
            },
        )
        .await
        .expect("转移私有方案");
        let bob_schemes = svc.list_filter_schemes(bob).await.expect("bob 方案");
        assert!(
            bob_schemes
                .iter()
                .find(|s| s.id == private_id)
                .is_some_and(|s| s.owner_name.is_none() && !s.shared)
        );

        // 同名冲突 409：bob 已有“bob 自有”，alice 建同名后转移被拒且双方保持原状
        svc.save_filter_scheme(
            alice,
            7,
            "alice",
            FilterSchemeSaveDto {
                id: None,
                page_key: "/system/user".into(),
                name: "bob 自有".into(),
                query: serde_json::json!({"status": "9"}),
                shared: None,
                share_scope: None,
                include_sub_depts: None,
                shared_user_ids: None,
                shared_role_ids: None,
            },
        )
        .await
        .expect("alice 同名方案");
        let conflict_id = svc
            .list_filter_schemes(alice)
            .await
            .expect("alice 列表")
            .into_iter()
            .find(|s| s.name == "bob 自有")
            .expect("同名方案")
            .id;
        let err = svc
            .transfer_filter_scheme(
                alice,
                7,
                "alice",
                FilterSchemeTransferDto {
                    scheme_id: conflict_id.clone(),
                    target_user_id: bob,
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, 409);
        assert!(
            svc.list_filter_schemes(alice)
                .await
                .expect("alice 仍在")
                .iter()
                .any(|s| s.id == conflict_id)
        );

        // 按部门共享的方案不能转给无部门用户
        let dept_saved = svc
            .save_filter_scheme(
                alice,
                7,
                "alice",
                FilterSchemeSaveDto {
                    id: None,
                    page_key: "/system/user".into(),
                    name: "部门方案".into(),
                    query: serde_json::json!({"status": "4"}),
                    shared: Some(true),
                    share_scope: Some(FilterSchemeShareScope::Department),
                    include_sub_depts: None,
                    shared_user_ids: None,
                    shared_role_ids: None,
                },
            )
            .await
            .expect("保存部门共享");
        let dept_scheme_id = dept_saved
            .iter()
            .find(|s| s.name == "部门方案")
            .expect("部门方案")
            .id
            .clone();
        let err = svc
            .transfer_filter_scheme(
                alice,
                7,
                "alice",
                FilterSchemeTransferDto {
                    scheme_id: dept_scheme_id.clone(),
                    target_user_id: nodept,
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, 400);

        // 自定义共享只剩目标本人时，转移后共享对象为空 -> 400
        let self_only = svc
            .save_filter_scheme(
                alice,
                7,
                "alice",
                FilterSchemeSaveDto {
                    id: None,
                    page_key: "/system/user".into(),
                    name: "只剩目标".into(),
                    query: serde_json::json!({"status": "5"}),
                    shared: Some(true),
                    share_scope: Some(FilterSchemeShareScope::Custom),
                    include_sub_depts: None,
                    shared_user_ids: Some(vec![bob]),
                    shared_role_ids: None,
                },
            )
            .await
            .expect("保存仅目标的自定义共享");
        let self_only_id = self_only
            .iter()
            .find(|s| s.name == "只剩目标")
            .expect("只剩目标方案")
            .id
            .clone();
        let err = svc
            .transfer_filter_scheme(
                alice,
                7,
                "alice",
                FilterSchemeTransferDto {
                    scheme_id: self_only_id.clone(),
                    target_user_id: bob,
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, 400);

        // 取消分享（UPDATE）与共享方案删除（DELETE）均写审计；私有方案删除不留痕
        let unshared = svc
            .save_filter_scheme(
                alice,
                7,
                "alice",
                FilterSchemeSaveDto {
                    id: Some(self_only_id.clone()),
                    page_key: "/system/user".into(),
                    name: "只剩目标".into(),
                    query: serde_json::json!({"status": "5"}),
                    shared: Some(false),
                    share_scope: None,
                    include_sub_depts: None,
                    shared_user_ids: None,
                    shared_role_ids: None,
                },
            )
            .await
            .expect("取消分享");
        assert!(unshared.iter().any(|s| s.id == self_only_id && !s.shared));
        let unshare_audits = filter_scheme_audit_rows(&db, &self_only_id).await;
        assert_eq!(unshare_audits.len(), 2);
        assert_eq!(unshare_audits[1].action, ACTION_UPDATE);
        let deleted = svc
            .delete_filter_scheme(alice, 7, "alice", &self_only_id)
            .await
            .expect("删除已取消共享方案");
        assert!(deleted.iter().all(|s| s.id != self_only_id));
        assert_eq!(
            filter_scheme_audit_rows(&db, &self_only_id).await.len(),
            2,
            "删除未共享方案不额外留痕"
        );

        // 仍共享的方案删除 -> DELETE 流水
        let shared_del = svc
            .save_filter_scheme(
                alice,
                7,
                "alice",
                FilterSchemeSaveDto {
                    id: None,
                    page_key: "/system/user".into(),
                    name: "待删共享".into(),
                    query: serde_json::json!({"status": "6"}),
                    shared: Some(true),
                    share_scope: Some(FilterSchemeShareScope::Tenant),
                    include_sub_depts: None,
                    shared_user_ids: None,
                    shared_role_ids: None,
                },
            )
            .await
            .expect("保存待删共享");
        let shared_del_id = shared_del
            .iter()
            .find(|s| s.name == "待删共享")
            .expect("待删共享方案")
            .id
            .clone();
        svc.delete_filter_scheme(alice, 7, "alice", &shared_del_id)
            .await
            .expect("删除共享方案");
        let del_audits = filter_scheme_audit_rows(&db, &shared_del_id).await;
        assert_eq!(del_audits.len(), 2);
        assert_eq!(del_audits[1].action, ACTION_DELETE);
        assert_eq!(del_audits[1].operator_id, Some(alice));
        assert!(del_audits[1].after_data.is_none());
    }

    #[test]
    fn import_template_prefs_roundtrip_preserves_other_extra_keys() {
        let base = serde_json::json!({
            "tourSeenVersion": "2",
            "filterSchemes": [],
            "unknownKey": {"keep": true}
        })
        .to_string();
        let mut prefs = std::collections::BTreeMap::new();
        prefs.insert(
            "user".to_string(),
            vec!["loginName".to_string(), "nickName".to_string()],
        );
        let written = extra_with_import_template_prefs(Some(&base), &prefs)
            .expect("序列化模板偏好")
            .expect("应写回 extra");
        let parsed_json: serde_json::Value = serde_json::from_str(&written).expect("合法 JSON");
        assert_eq!(parsed_json["tourSeenVersion"], "2");
        assert_eq!(parsed_json["unknownKey"]["keep"], true);
        assert_eq!(
            extra_import_template_prefs(Some(&written)).get("user"),
            prefs.get("user")
        );
        let cleared =
            extra_with_import_template_prefs(Some(&written), &std::collections::BTreeMap::new())
                .expect("序列化模板偏好")
                .expect("仍有其它键");
        assert!(!cleared.contains(EXTRA_IMPORT_TEMPLATE_PREFS_KEY));
        assert!(cleared.contains("tourSeenVersion"));
    }

    #[test]
    fn import_template_prefs_skips_unknown_module_and_bad_values() {
        let damaged = serde_json::json!({
            "importTemplatePrefs": {
                "user": ["loginName", " nickName ", "", 123],
                "evil_module": ["x"],
                "post": "not-an-array",
                "empty": []
            }
        })
        .to_string();
        let parsed = extra_import_template_prefs(Some(&damaged));
        assert_eq!(parsed.len(), 1);
        assert_eq!(
            parsed.get("user").expect("user 偏好"),
            &vec!["loginName".to_string(), "nickName".to_string()]
        );
        assert!(extra_import_template_prefs(Some("not json")).is_empty());
    }

    #[tokio::test]
    async fn export_templates_and_subscriptions_crud_merge_and_record_run() {
        use crate::service::async_export_service::AsyncExportModule;
        use crate::service::export_preset_service::{
            ExportShareInput, ExportSubscriptionRunUpdate, ValidatedExportSubscription,
            ValidatedExportTemplate,
        };

        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移测试库");
        let store: Arc<dyn crate::shared_store::SharedStore> =
            Arc::new(crate::shared_store::LocalStore::new(db.clone()));
        let svc = SysUserPrefService::new(db, store);
        let uid = 9_642_001_i64;

        svc.update(
            uid,
            1,
            PrefUpdateDto {
                email_notify: None,
                sysmsg_notify: None,
                announce_notify: None,
                dnd_enabled: None,
                dnd_start: None,
                dnd_end: None,
                tour_seen_version: Some("b642".into()),
            },
        )
        .await
        .expect("写引导版本");

        // 模板：无 id 同模块同名覆盖（保留 id/createdAt），列表倒序。
        let created = svc
            .save_export_template(
                uid,
                1,
                "tester",
                ValidatedExportTemplate {
                    id: None,
                    name: "日志模板".into(),
                    module: AsyncExportModule::OperLog,
                    filters: serde_json::json!({"status": "0"}),
                    fields: Some(vec!["operId".into(), "title".into()]),
                    share: ExportShareInput::default(),
                },
            )
            .await
            .expect("新建模板");
        assert_eq!(created.len(), 1);
        let tid = created[0].id.clone();
        assert!(tid.starts_with("et_"));
        assert_eq!(created[0].filters["status"], "0");

        let overwritten = svc
            .save_export_template(
                uid,
                1,
                "tester",
                ValidatedExportTemplate {
                    id: None,
                    name: " 日志模板 ".into(),
                    module: AsyncExportModule::OperLog,
                    filters: serde_json::json!({"operName": "alice"}),
                    fields: Some(vec!["title".into()]),
                    share: ExportShareInput::default(),
                },
            )
            .await
            .expect("同名覆盖");
        assert_eq!(overwritten.len(), 1);
        assert_eq!(overwritten[0].id, tid);
        assert_eq!(overwritten[0].created_at, created[0].created_at);
        assert_eq!(overwritten[0].filters["operName"], "alice");

        // 指定 id 不存在 → 404；删除不存在 → 404。
        let err = svc
            .save_export_template(
                uid,
                1,
                "tester",
                ValidatedExportTemplate {
                    id: Some("et_missing".into()),
                    name: "x".into(),
                    module: AsyncExportModule::OperLog,
                    filters: serde_json::json!({}),
                    fields: None,
                    share: ExportShareInput::default(),
                },
            )
            .await
            .expect_err("不存在的 id 应 404");
        assert_eq!(err.code, 404);
        let err = svc
            .delete_export_template(uid, 1, "tester", "et_missing")
            .await
            .expect_err("删除不存在模板应 404");
        assert_eq!(err.code, 404);

        // 订阅：新建 → 回写运行态 → 修改名称/启停保留运行态 → 修改 cron 清空任务态。
        let subs = svc
            .save_export_subscription(
                uid,
                1,
                "tester",
                ValidatedExportSubscription {
                    id: None,
                    name: "每日用户".into(),
                    module: AsyncExportModule::User,
                    filters: serde_json::json!({"userName": "alice"}),
                    fields: None,
                    cron: "0 0 9 * * *".into(),
                    enabled: true,
                    notify_channels: Some(vec!["site".into()]),
                    share: ExportShareInput::default(),
                },
            )
            .await
            .expect("新建订阅");
        assert_eq!(subs.len(), 1);
        let sid = subs[0].id.clone();
        assert!(sid.starts_with("es_"));
        assert_eq!(subs[0].notify_channels, vec!["site".to_string()]);
        let created_sub = subs[0].clone();

        let recorded = svc
            .record_export_subscription_run(
                uid,
                1,
                &sid,
                ExportSubscriptionRunUpdate {
                    last_run_at: 1_700_000_000_000,
                    last_task_id: Some(77),
                    last_status: "submitted".into(),
                    last_error: None,
                },
            )
            .await
            .expect("回写运行态")
            .expect("订阅仍存在");
        assert_eq!(recorded.last_task_id, Some(77));
        assert_eq!(recorded.last_status.as_deref(), Some("submitted"));

        // b643：通知态回写按 lastTaskId 幂等绑定，同任务重复回写返回 None。
        let notified = svc
            .record_export_subscription_notify(
                uid,
                1,
                &sid,
                ExportSubscriptionNotifyUpdate {
                    task_id: 77,
                    status: "sent".into(),
                    error: None,
                    notified_at: 1_700_000_000_500,
                },
            )
            .await
            .expect("回写通知态")
            .expect("任务与 lastTaskId 对齐");
        assert_eq!(notified.last_notify_task_id, Some(77));
        assert_eq!(notified.last_notify_status.as_deref(), Some("sent"));
        let dup = svc
            .record_export_subscription_notify(
                uid,
                1,
                &sid,
                ExportSubscriptionNotifyUpdate {
                    task_id: 77,
                    status: "failed".into(),
                    error: Some("dup".into()),
                    notified_at: 1,
                },
            )
            .await
            .expect("重复通知查询");
        assert!(dup.is_none());

        let renamed = svc
            .save_export_subscription(
                uid,
                1,
                "tester",
                ValidatedExportSubscription {
                    id: Some(sid.clone()),
                    name: "每日用户-改".into(),
                    module: AsyncExportModule::User,
                    filters: serde_json::json!({"userName": "alice"}),
                    fields: None,
                    cron: "0 0 9 * * *".into(),
                    enabled: false,
                    notify_channels: None,
                    share: ExportShareInput::default(),
                },
            )
            .await
            .expect("仅改名停用");
        assert_eq!(renamed[0].name, "每日用户-改");
        assert!(!renamed[0].enabled);
        assert_eq!(renamed[0].created_at, created_sub.created_at);
        assert_eq!(renamed[0].last_task_id, Some(77));
        assert_eq!(renamed[0].last_run_at, Some(1_700_000_000_000));
        // 未提交 notifyChannels（None）必须保留原通知渠道与通知运行态。
        assert_eq!(renamed[0].notify_channels, vec!["site".to_string()]);
        assert_eq!(renamed[0].last_notify_task_id, Some(77));
        assert_eq!(renamed[0].last_notify_status.as_deref(), Some("sent"));

        let channels_changed = svc
            .save_export_subscription(
                uid,
                1,
                "tester",
                ValidatedExportSubscription {
                    id: Some(sid.clone()),
                    name: "每日用户-改".into(),
                    module: AsyncExportModule::User,
                    filters: serde_json::json!({"userName": "alice"}),
                    fields: None,
                    cron: "0 0 9 * * *".into(),
                    enabled: false,
                    notify_channels: Some(vec!["email".into(), "site".into()]),
                    share: ExportShareInput::default(),
                },
            )
            .await
            .expect("修改通知渠道");
        assert_eq!(
            channels_changed[0].notify_channels,
            vec!["email".to_string(), "site".to_string()]
        );
        // 定义未变：任务态保留；通知渠道变更：通知态清空。
        assert_eq!(channels_changed[0].last_task_id, Some(77));
        assert_eq!(channels_changed[0].last_notify_task_id, None);

        let cron_changed = svc
            .save_export_subscription(
                uid,
                1,
                "tester",
                ValidatedExportSubscription {
                    id: Some(sid.clone()),
                    name: "每日用户-改".into(),
                    module: AsyncExportModule::User,
                    filters: serde_json::json!({"userName": "alice"}),
                    fields: None,
                    cron: "0 0 10 * * *".into(),
                    enabled: true,
                    notify_channels: None,
                    share: ExportShareInput::default(),
                },
            )
            .await
            .expect("修改 cron");
        assert_eq!(cron_changed[0].cron, "0 0 10 * * *");
        assert_eq!(cron_changed[0].last_task_id, None);
        assert_eq!(cron_changed[0].last_run_at, None);
        assert_eq!(cron_changed[0].last_status, None);
        // 修改定义清空任务态/通知态，但通知渠道仍保留（未显式提交也沿用）。
        assert_eq!(
            cron_changed[0].notify_channels,
            vec!["email".to_string(), "site".to_string()]
        );
        assert_eq!(cron_changed[0].last_notify_task_id, None);

        // 任务不再匹配 lastTaskId 时，通知态回写拒绝。
        let stale = svc
            .record_export_subscription_notify(
                uid,
                1,
                &sid,
                ExportSubscriptionNotifyUpdate {
                    task_id: 77,
                    status: "sent".into(),
                    error: None,
                    notified_at: 1,
                },
            )
            .await
            .expect("陈旧任务通知查询");
        assert!(stale.is_none());

        // 跨租户回写不生效。
        let wrong_tenant = svc
            .record_export_subscription_run(
                uid,
                999,
                &sid,
                ExportSubscriptionRunUpdate {
                    last_run_at: 1,
                    last_task_id: None,
                    last_status: "failed".into(),
                    last_error: Some("x".into()),
                },
            )
            .await
            .expect("跨租户返回 None");
        assert!(wrong_tenant.is_none());

        // extra 合并：引导版本与新增键共存，删除到空只移除导出键。
        let model = svc
            .find_pref_model(uid)
            .await
            .expect("读偏好行")
            .expect("偏好行存在");
        let extra = model.extra.clone().unwrap_or_default();
        assert!(extra.contains("tourSeenVersion"));
        assert!(extra.contains("exportTemplates"));
        assert!(extra.contains("exportSubscriptions"));

        let left = svc
            .delete_export_template(uid, 1, "tester", &tid)
            .await
            .expect("删除模板");
        assert!(left.is_empty());
        let left = svc
            .delete_export_subscription(uid, 1, "tester", &sid)
            .await
            .expect("删除订阅");
        assert!(left.is_empty());
        let model = svc
            .find_pref_model(uid)
            .await
            .expect("读偏好行")
            .expect("偏好行存在");
        let extra = model.extra.unwrap_or_default();
        assert!(extra.contains("tourSeenVersion"));
        assert!(!extra.contains("exportTemplates"));
        assert!(!extra.contains("exportSubscriptions"));
    }

    /// b644：导出模板/订阅共享范围（tenant/department+子部门/custom ACL）、失效目标拒绝、
    /// 共享列表归属隔离与共享变更/删除审计（与筛选方案共用同一判据）。
    #[tokio::test]
    async fn b644_shared_export_presets_visibility_audit_and_unshare() {
        use crate::service::async_export_service::AsyncExportModule;
        use crate::service::export_preset_service::ExportShareInput;

        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移测试库");
        let store: Arc<dyn crate::shared_store::SharedStore> =
            Arc::new(crate::shared_store::LocalStore::new(db.clone()));
        let svc = SysUserPrefService::new(db.clone(), store);
        let tenant = 7_i64;
        let root_dept = 9_644_100_i64;
        let child_dept = 9_644_101_i64;
        let other_dept = 9_644_200_i64;
        let alice = 9_644_001_i64;
        let bob = 9_644_002_i64;
        let carol = 9_644_003_i64;
        let dave = 9_644_004_i64;
        let eve = 9_644_005_i64;
        let other_tenant_user = 9_644_006_i64;
        let role_ok = 9_644_301_i64;
        insert_test_dept(&db, root_dept, tenant, Some(0), Some("0"), "根").await;
        insert_test_dept(
            &db,
            child_dept,
            tenant,
            Some(root_dept),
            Some(&format!("0,{root_dept}")),
            "子部门",
        )
        .await;
        insert_test_dept(&db, other_dept, tenant, Some(0), Some("0"), "其它").await;
        insert_test_user(&db, alice, "alice", tenant, Some(root_dept)).await;
        insert_test_user(&db, bob, "bob", tenant, Some(root_dept)).await;
        insert_test_user(&db, carol, "carol", tenant, Some(child_dept)).await;
        insert_test_user(&db, dave, "dave", tenant, Some(child_dept)).await;
        insert_test_user(&db, eve, "eve", tenant, Some(other_dept)).await;
        insert_test_user(&db, other_tenant_user, "other", 8, Some(root_dept)).await;
        insert_test_role(&db, role_ok, tenant, "auditor", "0").await;
        insert_test_user_role(&db, dave, role_ok).await;

        // 1) 租户级共享模板：同租户成员可见、本人共享列表排除、跨租户不可见。
        let created = svc
            .save_export_template(
                alice,
                tenant,
                "alice",
                ValidatedExportTemplate {
                    id: None,
                    name: "共享模板".into(),
                    module: AsyncExportModule::OperLog,
                    filters: serde_json::json!({"status": "0"}),
                    fields: Some(vec!["title".into()]),
                    share: ExportShareInput {
                        shared: Some(true),
                        share_scope: Some(FilterSchemeShareScope::Tenant),
                        ..ExportShareInput::default()
                    },
                },
            )
            .await
            .expect("保存租户共享模板");
        let tid = created[0].id.clone();
        assert!(created[0].shared);
        assert_eq!(created[0].share_scope, FilterSchemeShareScope::Tenant);
        assert_eq!(created[0].owner_name.as_deref(), Some("alice"));
        assert!(created[0].owner_user_id.is_none());
        let bob_view = svc
            .list_shared_export_templates(bob, tenant)
            .await
            .expect("bob 查共享模板");
        assert_eq!(bob_view.len(), 1);
        assert_eq!(bob_view[0].id, tid);
        assert_eq!(bob_view[0].owner_name.as_deref(), Some("alice"));
        assert_eq!(bob_view[0].owner_user_id, Some(alice));
        assert!(
            svc.list_shared_export_templates(alice, tenant)
                .await
                .expect("本人共享列表")
                .is_empty()
        );
        assert!(
            svc.list_shared_export_templates(other_tenant_user, 8)
                .await
                .expect("跨租户共享列表")
                .is_empty()
        );

        // 2) 部门范围 + 子部门继承：同部门 bob/子部门 carol 可见，其它部门 eve 不可见。
        svc.save_export_template(
            alice,
            tenant,
            "alice",
            ValidatedExportTemplate {
                id: Some(tid.clone()),
                name: "共享模板".into(),
                module: AsyncExportModule::OperLog,
                filters: serde_json::json!({"status": "0"}),
                fields: Some(vec!["title".into()]),
                share: ExportShareInput {
                    shared: None,
                    share_scope: Some(FilterSchemeShareScope::Department),
                    include_sub_depts: Some(true),
                    ..ExportShareInput::default()
                },
            },
        )
        .await
        .expect("切部门共享");
        assert_eq!(
            svc.list_shared_export_templates(bob, tenant)
                .await
                .expect("bob")
                .len(),
            1
        );
        assert_eq!(
            svc.list_shared_export_templates(carol, tenant)
                .await
                .expect("carol 子部门")
                .len(),
            1
        );
        assert!(
            svc.list_shared_export_templates(eve, tenant)
                .await
                .expect("eve 跨部门")
                .is_empty()
        );

        // 3) 自定义 ACL：指定用户 bob + 角色成员 dave 可见；本人 ID 自动剔除、重复去重。
        let custom_saved = svc
            .save_export_template(
                alice,
                tenant,
                "alice",
                ValidatedExportTemplate {
                    id: Some(tid.clone()),
                    name: "共享模板".into(),
                    module: AsyncExportModule::OperLog,
                    filters: serde_json::json!({"status": "0"}),
                    fields: Some(vec!["title".into()]),
                    share: ExportShareInput {
                        shared: Some(true),
                        share_scope: Some(FilterSchemeShareScope::Custom),
                        include_sub_depts: Some(true),
                        shared_user_ids: Some(vec![alice, bob, bob]),
                        shared_role_ids: Some(vec![role_ok, role_ok]),
                    },
                },
            )
            .await
            .expect("切自定义共享");
        assert!(!custom_saved[0].include_sub_depts);
        assert_eq!(custom_saved[0].shared_user_ids, vec![bob]);
        assert_eq!(custom_saved[0].shared_role_ids, vec![role_ok]);
        assert_eq!(
            svc.list_shared_export_templates(bob, tenant)
                .await
                .expect("bob custom")
                .len(),
            1
        );
        assert_eq!(
            svc.list_shared_export_templates(dave, tenant)
                .await
                .expect("dave 角色成员")
                .len(),
            1
        );
        assert!(
            svc.list_shared_export_templates(carol, tenant)
                .await
                .expect("carol 未授权")
                .is_empty()
        );

        // 非法自定义目标（空目标/跨租户用户）必须 400，且不改写已保存的共享配置。
        // 显式传入空角色列表，避免省略字段沿用上一条自定义共享的角色授权。
        for (users, roles) in [
            (Some(vec![]), Some(vec![])),
            (Some(vec![other_tenant_user]), Some(vec![])),
        ] {
            let err = svc
                .save_export_template(
                    alice,
                    tenant,
                    "alice",
                    ValidatedExportTemplate {
                        id: Some(tid.clone()),
                        name: "共享模板".into(),
                        module: AsyncExportModule::OperLog,
                        filters: serde_json::json!({"status": "0"}),
                        fields: Some(vec!["title".into()]),
                        share: ExportShareInput {
                            shared: Some(true),
                            share_scope: Some(FilterSchemeShareScope::Custom),
                            shared_user_ids: users,
                            shared_role_ids: roles,
                            ..ExportShareInput::default()
                        },
                    },
                )
                .await
                .unwrap_err();
            assert_eq!(err.code, 400, "非法共享目标必须 400");
        }
        assert_eq!(
            svc.list_shared_export_templates(bob, tenant)
                .await
                .expect("失败保存后仍保持原共享")
                .len(),
            1
        );

        // 4) 订阅同样支持共享列表与归属隔离（不同范围独立判定）。
        let sub_created = svc
            .save_export_subscription(
                alice,
                tenant,
                "alice",
                ValidatedExportSubscription {
                    id: None,
                    name: "共享订阅".into(),
                    module: AsyncExportModule::User,
                    filters: serde_json::json!({"status": "0"}),
                    fields: None,
                    cron: "0 0 9 * * *".into(),
                    enabled: true,
                    notify_channels: None,
                    share: ExportShareInput {
                        shared: Some(true),
                        share_scope: Some(FilterSchemeShareScope::Custom),
                        shared_user_ids: Some(vec![bob]),
                        shared_role_ids: Some(vec![]),
                        ..ExportShareInput::default()
                    },
                },
            )
            .await
            .expect("保存共享订阅");
        let sid = sub_created[0].id.clone();
        let bob_subs = svc
            .list_shared_export_subscriptions(bob, tenant)
            .await
            .expect("bob 查共享订阅");
        assert_eq!(bob_subs.len(), 1);
        assert_eq!(bob_subs[0].id, sid);
        assert_eq!(bob_subs[0].owner_user_id, Some(alice));
        assert_eq!(bob_subs[0].owner_name.as_deref(), Some("alice"));
        assert!(bob_subs[0].shared);
        assert!(
            svc.list_shared_export_subscriptions(carol, tenant)
                .await
                .expect("carol 未授权订阅")
                .is_empty()
        );
        assert!(
            svc.list_shared_export_subscriptions(alice, tenant)
                .await
                .expect("本人共享订阅")
                .is_empty()
        );

        // 5) 审计：模板 4 条（INSERT + 2 UPDATE + 非法失败不落痕）；共享删除追加 DELETE。
        let tpl_audits = filter_scheme_audit_rows(&db, &tid).await;
        assert_eq!(tpl_audits.len(), 3, "共享模板保存/改范围审计条数");
        assert_eq!(tpl_audits[0].action, ACTION_INSERT);
        assert_eq!(tpl_audits[1].action, ACTION_UPDATE);
        assert_eq!(tpl_audits[2].action, ACTION_UPDATE);
        let before_after: Value = serde_json::from_str(
            tpl_audits[2]
                .after_data
                .as_deref()
                .expect("更新审计含 after"),
        )
        .expect("快照为合法 JSON");
        assert_eq!(before_after["shareScope"], "custom");
        assert_eq!(before_after["sharedUserIds"][0], bob);

        let _ = svc
            .delete_export_template(alice, tenant, "alice", &tid)
            .await
            .expect("删除共享模板");
        let del_audits = filter_scheme_audit_rows(&db, &tid).await;
        assert_eq!(del_audits.len(), 4);
        assert_eq!(del_audits[3].action, ACTION_DELETE);
        assert!(
            svc.list_shared_export_templates(bob, tenant)
                .await
                .expect("删除后不可见")
                .is_empty()
        );

        let _ = svc
            .delete_export_subscription(alice, tenant, "alice", &sid)
            .await
            .expect("删除共享订阅");
        let sub_audits = filter_scheme_audit_rows(&db, &sid).await;
        assert_eq!(sub_audits.len(), 2, "订阅 INSERT + DELETE 审计");
        assert_eq!(sub_audits[1].action, ACTION_DELETE);
        assert!(
            svc.list_shared_export_subscriptions(bob, tenant)
                .await
                .expect("删除订阅后不可见")
                .is_empty()
        );
    }

    /// b653：停用分享人（status='1'）的历史共享必须与软删同口径立即隐藏：
    /// 覆盖筛选方案、导出模板、导出订阅三类共享列表（共用
    /// `find_alive_user_dept_ids` + `ShareVisibilityContext` 判据）。
    #[tokio::test]
    async fn disabled_owner_shared_presets_are_hidden() {
        use crate::service::async_export_service::AsyncExportModule;
        use crate::service::export_preset_service::ExportShareInput;

        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移测试库");
        let store: Arc<dyn crate::shared_store::SharedStore> =
            Arc::new(crate::shared_store::LocalStore::new(db.clone()));
        let svc = SysUserPrefService::new(db.clone(), store);
        let tenant = 7_i64;
        let dept = 9_653_100_i64;
        let alice = 9_653_001_i64;
        let bob = 9_653_002_i64;
        insert_test_dept(&db, dept, tenant, Some(0), Some("0"), "b653部").await;
        insert_test_user(&db, alice, "alice", tenant, Some(dept)).await;
        insert_test_user(&db, bob, "bob", tenant, Some(dept)).await;

        // 1) alice 保存全租户共享筛选方案、共享导出模板与定向共享导出订阅。
        let schemes = svc
            .save_filter_scheme(
                alice,
                tenant,
                "alice",
                FilterSchemeSaveDto {
                    id: None,
                    page_key: "/system/user".into(),
                    name: "b653停用分享人方案".into(),
                    query: serde_json::json!({"status": "0"}),
                    shared: Some(true),
                    share_scope: Some(FilterSchemeShareScope::Tenant),
                    include_sub_depts: None,
                    shared_user_ids: None,
                    shared_role_ids: None,
                },
            )
            .await
            .expect("保存共享筛选方案");
        assert!(schemes.iter().any(|s| s.shared));

        let tpls = svc
            .save_export_template(
                alice,
                tenant,
                "alice",
                ValidatedExportTemplate {
                    id: None,
                    name: "b653停用分享人模板".into(),
                    module: AsyncExportModule::OperLog,
                    filters: serde_json::json!({"status": "0"}),
                    fields: Some(vec!["title".into()]),
                    share: ExportShareInput {
                        shared: Some(true),
                        share_scope: Some(FilterSchemeShareScope::Tenant),
                        ..ExportShareInput::default()
                    },
                },
            )
            .await
            .expect("保存共享导出模板");
        let tpl_id = tpls[0].id.clone();

        let subs = svc
            .save_export_subscription(
                alice,
                tenant,
                "alice",
                ValidatedExportSubscription {
                    id: None,
                    name: "b653停用分享人订阅".into(),
                    module: AsyncExportModule::User,
                    filters: serde_json::json!({"status": "0"}),
                    fields: None,
                    cron: "0 0 9 * * *".into(),
                    enabled: true,
                    notify_channels: None,
                    share: ExportShareInput {
                        shared: Some(true),
                        share_scope: Some(FilterSchemeShareScope::Custom),
                        shared_user_ids: Some(vec![bob]),
                        shared_role_ids: Some(vec![]),
                        ..ExportShareInput::default()
                    },
                },
            )
            .await
            .expect("保存共享导出订阅");
        let sub_id = subs[0].id.clone();

        // 启用态下 bob 三类共享均可见（证明后续隐藏来自停用过滤而非从未下发）。
        assert_eq!(
            svc.list_shared_filter_schemes(bob, tenant, "/system/user")
                .await
                .expect("启用态查询共享方案")
                .len(),
            1
        );
        assert_eq!(
            svc.list_shared_export_templates(bob, tenant)
                .await
                .expect("启用态查询共享模板")
                .len(),
            1
        );
        assert_eq!(
            svc.list_shared_export_subscriptions(bob, tenant)
                .await
                .expect("启用态查询共享订阅")
                .len(),
            1
        );

        // 2) 停用分享人：三类历史共享全部立即隐藏。
        set_test_user_status(&db, alice, "1").await;
        assert!(
            svc.list_shared_filter_schemes(bob, tenant, "/system/user")
                .await
                .expect("停用后查询共享方案")
                .is_empty(),
            "停用分享人的共享筛选方案不应继续下发"
        );
        assert!(
            svc.list_shared_export_templates(bob, tenant)
                .await
                .expect("停用后查询共享模板")
                .is_empty(),
            "停用分享人的共享导出模板不应继续下发"
        );
        assert!(
            svc.list_shared_export_subscriptions(bob, tenant)
                .await
                .expect("停用后查询共享订阅")
                .is_empty(),
            "停用分享人的共享导出订阅不应继续下发"
        );

        // 3) 重新启用后恢复可见（过滤基于当前启用状态而非永久删除）。
        set_test_user_status(&db, alice, "0").await;
        assert_eq!(
            svc.list_shared_filter_schemes(bob, tenant, "/system/user")
                .await
                .expect("重新启用后查询共享方案")
                .len(),
            1
        );
        assert_eq!(
            svc.list_shared_export_templates(bob, tenant)
                .await
                .expect("重新启用后查询共享模板")
                .len(),
            1
        );
        assert_eq!(
            svc.list_shared_export_subscriptions(bob, tenant)
                .await
                .expect("重新启用后查询共享订阅")
                .len(),
            1
        );

        let ids: Vec<String> = schemes.into_iter().map(|s| s.id).collect();
        assert!(!ids.is_empty());
        assert!(!tpl_id.is_empty());
        assert!(!sub_id.is_empty());
    }

    /// b701（R6-X1）：AI 常用问题走真实迁移库 + LocalStore 写闸：幂等收藏、
    /// 上限、删除 404、跨用户隔离与 extra 未知键保留必须同时成立。
    #[tokio::test]
    async fn ai_favorites_crud_uses_write_guard_and_preserves_extra_keys() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移测试库");
        let store: Arc<dyn crate::shared_store::SharedStore> =
            Arc::new(crate::shared_store::LocalStore::new(db.clone()));
        let svc = SysUserPrefService::new(db, store);
        let uid = 9_701_001_i64;
        let other = 9_701_002_i64;

        // 先写引导版本，验证收藏读写不覆盖 extra 的其它键
        svc.update(
            uid,
            1,
            PrefUpdateDto {
                email_notify: None,
                sysmsg_notify: None,
                announce_notify: None,
                dnd_enabled: None,
                dnd_start: None,
                dnd_end: None,
                tour_seen_version: Some("b701".into()),
            },
        )
        .await
        .expect("写引导版本");
        assert!(svc.list_ai_favorites(uid).await.expect("空列表").is_empty());

        let first = svc
            .save_ai_favorite(
                uid,
                1,
                AiFavoriteSaveDto {
                    question: "  每个部门有多少用户？  ".into(),
                },
            )
            .await
            .expect("收藏成功");
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].question, "每个部门有多少用户？");
        assert!(first[0].id.starts_with("fav_"));
        assert!(first[0].created_at > 0);
        let first_id = first[0].id.clone();

        // 同问题重复收藏幂等：不新增行、id 不变
        let duplicate = svc
            .save_ai_favorite(
                uid,
                1,
                AiFavoriteSaveDto {
                    question: "每个部门有多少用户？".into(),
                },
            )
            .await
            .expect("幂等收藏");
        assert_eq!(duplicate.len(), 1);
        assert_eq!(duplicate[0].id, first_id);

        let two = svc
            .save_ai_favorite(
                uid,
                1,
                AiFavoriteSaveDto {
                    question: "最近 10 条登录日志".into(),
                },
            )
            .await
            .expect("收藏第二条");
        assert_eq!(two.len(), 2);
        assert_ne!(two[0].id, two[1].id);

        // 跨用户隔离：另一用户看不到，也删不掉别人的收藏
        assert!(
            svc.list_ai_favorites(other)
                .await
                .expect("他人列表")
                .is_empty()
        );
        let err = svc
            .delete_ai_favorite(other, 1, &first_id)
            .await
            .expect_err("他人收藏不可删除");
        assert_eq!(err.code, 404);
        assert_eq!(
            svc.list_ai_favorites(uid).await.expect("原用户列表").len(),
            2
        );

        // 参数校验：空白、超长、控制字符均 400
        for bad in [
            "   ".to_string(),
            "问".repeat(501),
            "a\u{0007}b".to_string(),
        ] {
            let err = svc
                .save_ai_favorite(uid, 1, AiFavoriteSaveDto { question: bad })
                .await
                .expect_err("非法问题必须拒绝");
            assert_eq!(err.code, 400);
        }

        // 删除成功；再次删除 404；extra 的其它键仍在
        let left = svc
            .delete_ai_favorite(uid, 1, &first_id)
            .await
            .expect("删除收藏");
        assert_eq!(left.len(), 1);
        assert_ne!(left[0].id, first_id);
        let err = svc
            .delete_ai_favorite(uid, 1, &first_id)
            .await
            .expect_err("重复删除 404");
        assert_eq!(err.code, 404);
        assert_eq!(
            svc.get(uid)
                .await
                .expect("回读偏好")
                .tour_seen_version
                .as_deref(),
            Some("b701")
        );

        // 上限 30：直接预置满额 extra，再收藏必须 400 且不写坏原有键
        let full: Vec<AiFavorite> = (0..MAX_AI_FAVORITES)
            .map(|i| AiFavorite {
                id: format!("fav_{i}"),
                question: format!("q{i}"),
                created_at: i as i64,
            })
            .collect();
        let extra = extra_with_ai_favorites(Some(r#"{"tourSeenVersion":"b701"}"#), &full)
            .expect("序列化满额收藏");
        svc.pref_repo
            .upsert(uid, &vo_to_model(&PrefVo::defaults(uid), 1, extra))
            .await
            .expect("预置满额收藏");
        let err = svc
            .save_ai_favorite(
                uid,
                1,
                AiFavoriteSaveDto {
                    question: "overflow".into(),
                },
            )
            .await
            .expect_err("超过上限必须拒绝");
        assert_eq!(err.code, 400);
        assert_eq!(
            svc.list_ai_favorites(uid).await.expect("满额列表").len(),
            MAX_AI_FAVORITES
        );
        assert_eq!(
            svc.get(uid)
                .await
                .expect("上限校验后 extra")
                .tour_seen_version
                .as_deref(),
            Some("b701")
        );
    }

    /// b701：extra 解析容错与未知键保留（坏条目只跳过自身，不拖垮其余收藏）。
    #[test]
    fn extra_ai_favorites_skips_corrupt_entries_and_keeps_unknown_keys() {
        let raw = r#"{"other":1,"aiFavorites":[{"id":"fav_1","question":"ok","createdAt":1},{"id":"","question":"bad","createdAt":2},{"id":"fav_2","question":"","createdAt":3}]}"#;
        let list = extra_ai_favorites(Some(raw));
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, "fav_1");
        let written = extra_with_ai_favorites(Some(raw), &list).expect("写回");
        assert!(written.as_deref().unwrap_or("").contains("\"other\""));
        assert_eq!(extra_ai_favorites(written.as_deref()).len(), 1);
        let cleared = extra_with_ai_favorites(written.as_deref(), &[]).expect("清空");
        assert!(cleared.as_deref().unwrap_or("").contains("\"other\""));
        assert!(
            !cleared
                .as_deref()
                .unwrap_or("")
                .contains(EXTRA_AI_FAVORITES_KEY)
        );
    }
}
