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
use sea_orm::DatabaseConnection;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::sync::Arc;
use utoipa::ToSchema;

use crate::common::error::ServiceError;
use crate::entity::sys_user_pref::Model as PrefModel;
use crate::repository::sys_user_pref::SysUserPrefRepository;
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
fn extra_object(extra: Option<&str>) -> Map<String, Value> {
    extra
        .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
}

/// 写/删 `extra` 的任意键，同时保留其它未知键；空对象回收为 `None`。
fn extra_with_json_key(extra: Option<&str>, key: &str, value: Option<Value>) -> Option<String> {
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
fn extra_with_filter_schemes(extra: Option<&str>, schemes: &[SavedFilterScheme]) -> Option<String> {
    let value = if schemes.is_empty() {
        None
    } else {
        serde_json::to_value(schemes).ok()
    };
    extra_with_json_key(extra, EXTRA_FILTER_SCHEMES_KEY, value)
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

/// b633：筛选方案共享范围。
///
/// - `Tenant`：同租户全部存活成员可见（b630 原有行为，旧数据缺省回退到此后保持兼容）；
/// - `Department`：仅与分享人同一部门（dept_id 相同且 > 0）的存活成员可见。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema, Default)]
#[serde(rename_all = "camelCase")]
pub enum FilterSchemeShareScope {
    #[default]
    Tenant,
    Department,
}

/// 旧数据/未来枚举值兼容反序列化：缺失、非字符串或未知取值均回退 `Tenant`，
/// 绝不让一个未知范围字段导致整条筛选方案被跳过。
fn deserialize_filter_scheme_share_scope<'de, D>(
    deserializer: D,
) -> Result<FilterSchemeShareScope, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Value::deserialize(deserializer).unwrap_or(Value::Null);
    Ok(match value.as_str() {
        Some("department") => FilterSchemeShareScope::Department,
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
    #[serde(default, deserialize_with = "deserialize_filter_scheme_share_scope")]
    pub share_scope: FilterSchemeShareScope,
    /// b630：分享者显示名快照（仅共享方案需要；个人方案为空）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_name: Option<String>,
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

    /// b630/b633：查询当前租户内其他成员分享到指定页面的筛选方案（按更新时间倒序，最多 50 条）。
    ///
    /// 只扫描同租户的 `sys_user_pref.extra` 行（仓库层按紧凑 `"shared":true` 粗筛并投影），
    /// 解析后仍按 `shared == true && page_key` 精确过滤；排除调用者自己的方案避免与个人列表重复。
    /// b633：批量查询候选分享人与调用者的存活/部门信息——已删除或不存在的分享人不再下发
    /// 其共享方案；`share_scope == department` 仅同部门（dept_id 相同且 > 0）可见。
    pub async fn list_shared_filter_schemes(
        &self,
        user_id: i64,
        tenant_id: i64,
        page_key: &str,
    ) -> Result<Vec<SavedFilterScheme>, ServiceError> {
        let page_key = validate_filter_scheme_page_key(page_key)?;
        let rows = self.pref_repo.find_tenant_pref_extras(tenant_id).await?;
        let mut user_ids: Vec<i64> = rows.iter().map(|(id, _)| *id).collect();
        if !user_ids.contains(&user_id) {
            user_ids.push(user_id);
        }
        let dept_map = self
            .pref_repo
            .find_alive_user_dept_ids(tenant_id, &user_ids)
            .await?;
        let caller_dept = dept_map.get(&user_id).copied().flatten();
        let mut out = Vec::new();
        for (owner_id, extra) in rows {
            if owner_id == user_id {
                continue;
            }
            // 分享人必须仍是本租户存活用户；已软删/不存在的分享人其历史共享不再下发
            let Some(owner_dept) = dept_map.get(&owner_id).copied() else {
                continue;
            };
            for mut item in extra_filter_schemes(extra.as_deref()) {
                if !item.shared || item.page_key != page_key {
                    continue;
                }
                if item.share_scope == FilterSchemeShareScope::Department
                    && !same_positive_dept(caller_dept, owner_dept)
                {
                    continue;
                }
                let owner_name = item.owner_name.as_deref().map(str::trim).unwrap_or("");
                if owner_name.is_empty() {
                    item.owner_name =
                        Some(crate::common::i18n::pick("团队成员", "Team member").to_string());
                }
                out.push(item);
            }
        }
        sort_filter_schemes(&mut out);
        out.truncate(MAX_SHARED_FILTER_SCHEMES);
        Ok(out)
    }

    /// 保存 / 覆盖筛选方案（同一用户写闸内读-改-写，保留 extra 其余键）。
    ///
    /// b630：支持 `shared` 开关把方案分享给同租户团队；`owner_name` 由 handler 传入当前
    /// 登录用户名作为展示快照（不用昵称/邮箱，避免把个人隐私字段暴露给团队成员）。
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
        let owner_label: String = {
            let trimmed = owner_name.trim();
            if trimmed.is_empty() {
                crate::common::i18n::pick("团队成员", "Team member").to_string()
            } else {
                trimmed.chars().take(64).collect()
            }
        };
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

                if let Some(id) = requested_id {
                    let Some(idx) = schemes.iter().position(|s| s.id == id) else {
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
                    let (shared, share_scope) = resolve_filter_scheme_share_state(
                        Some(schemes[idx].shared),
                        Some(schemes[idx].share_scope),
                        dto.shared,
                        dto.share_scope,
                        caller_dept,
                    )?;
                    let item = &mut schemes[idx];
                    item.name = name;
                    item.query = query;
                    item.updated_at = now_ms;
                    item.shared = shared;
                    item.share_scope = share_scope;
                    item.owner_name = shared.then(|| owner_label.clone());
                } else if let Some(idx) = schemes
                    .iter()
                    .position(|s| s.page_key == page_key && s.name == name)
                {
                    let (shared, share_scope) = resolve_filter_scheme_share_state(
                        Some(schemes[idx].shared),
                        Some(schemes[idx].share_scope),
                        dto.shared,
                        dto.share_scope,
                        caller_dept,
                    )?;
                    // 同页同名 = 覆盖，避免用户重复点保存后堆出多条同名字样。
                    let item = &mut schemes[idx];
                    item.query = query;
                    item.updated_at = now_ms;
                    item.shared = shared;
                    item.share_scope = share_scope;
                    item.owner_name = shared.then(|| owner_label.clone());
                } else {
                    if schemes.len() >= MAX_FILTER_SCHEMES
                        || schemes.iter().filter(|s| s.page_key == page_key).count()
                            >= MAX_FILTER_SCHEMES_PER_PAGE
                    {
                        return Err(ServiceError::bad_request(crate::common::i18n::pick(
                            "筛选方案数量已达上限，请先删除旧方案",
                            "Filter scheme limit reached; delete an old scheme first",
                        )));
                    }
                    let (shared, share_scope) = resolve_filter_scheme_share_state(
                        None,
                        None,
                        dto.shared,
                        dto.share_scope,
                        caller_dept,
                    )?;
                    schemes.push(SavedFilterScheme {
                        id: format!("fs_{}", uuid::Uuid::new_v4().simple()),
                        page_key: page_key.clone(),
                        name: name.clone(),
                        query: query.clone(),
                        updated_at: now_ms,
                        shared,
                        share_scope,
                        owner_name: shared.then(|| owner_label.clone()),
                    });
                }

                sort_filter_schemes(&mut schemes);
                let extra = extra_with_filter_schemes(base_extra.as_deref(), &schemes);
                let mut model = existing
                    .unwrap_or_else(|| vo_to_model(&PrefVo::defaults(user_id), tenant_id, None));
                model.tenant_id = tenant_id;
                model.extra = extra;
                self.pref_repo.upsert(user_id, &model).await?;
                Ok(schemes)
            },
        )
        .await
    }

    /// 删除当前用户的一条筛选方案（幂等性由 404 明确告知，不静默成功）。
    pub async fn delete_filter_scheme(
        &self,
        user_id: i64,
        scheme_id: &str,
    ) -> Result<Vec<SavedFilterScheme>, ServiceError> {
        let scheme_id = scheme_id.trim();
        if scheme_id.is_empty() || scheme_id.chars().count() > 80 {
            return Err(ServiceError::bad_request(crate::common::i18n::pick(
                "筛选方案标识非法",
                "Invalid filter scheme id",
            )));
        }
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
                let before = schemes.len();
                schemes.retain(|s| s.id != scheme_id);
                if schemes.len() == before {
                    return Err(ServiceError::not_found(crate::common::i18n::pick(
                        "筛选方案不存在",
                        "Filter scheme not found",
                    )));
                }
                sort_filter_schemes(&mut schemes);
                model.extra = extra_with_filter_schemes(base_extra.as_deref(), &schemes);
                self.pref_repo.upsert(user_id, &model).await?;
                Ok(schemes)
            },
        )
        .await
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

/// b633：解析并校验筛选方案的最终共享状态。
///
/// - `shared` 省略时沿用原值（新建默认 false）；
/// - 未共享时范围归一为 `tenant`，避免私有方案残留无意义的 department；
/// - 已共享时范围省略则沿用原共享范围（新建/原未共享默认 tenant）；
/// - 按部门共享要求当前账号关联有效部门（dept_id > 0），否则 400。
fn resolve_filter_scheme_share_state(
    existing_shared: Option<bool>,
    existing_scope: Option<FilterSchemeShareScope>,
    dto_shared: Option<bool>,
    dto_scope: Option<FilterSchemeShareScope>,
    caller_dept: Option<i64>,
) -> Result<(bool, FilterSchemeShareScope), ServiceError> {
    let shared = dto_shared.unwrap_or_else(|| existing_shared.unwrap_or(false));
    let fallback_scope = if existing_shared == Some(true) {
        existing_scope.unwrap_or_default()
    } else {
        FilterSchemeShareScope::Tenant
    };
    let scope = if shared {
        dto_scope.unwrap_or(fallback_scope)
    } else {
        FilterSchemeShareScope::Tenant
    };
    if shared && scope == FilterSchemeShareScope::Department && !caller_dept.is_some_and(|d| d > 0)
    {
        return Err(ServiceError::bad_request(crate::common::i18n::pick(
            "当前账号未关联部门，无法按部门共享筛选方案",
            "Your account has no department and cannot share filter schemes by department",
        )));
    }
    Ok((shared, scope))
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
    let size = serde_json::to_string(&value)
        .map(|s| s.len())
        .unwrap_or(usize::MAX);
    if size > 32 * 1024 {
        return Err(ServiceError::bad_request(crate::common::i18n::pick(
            "筛选方案条件体积过大",
            "Filter scheme query is too large",
        )));
    }
    Ok(value)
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
            owner_name: None,
        }];
        let written = extra_with_filter_schemes(
            Some(r#"{"tourSeenVersion":"1","futureFeature":{"x":1}}"#),
            &schemes,
        )
        .expect("写方案");
        let parsed = extra_filter_schemes(Some(&written));
        assert_eq!(parsed, schemes);
        assert_eq!(extra_tour_version(Some(&written)).as_deref(), Some("1"));
        assert!(
            written.contains("futureFeature"),
            "未知键必须保留: {written}"
        );

        // 方案清空后只移除 filterSchemes，引导版本仍保留
        let cleared = extra_with_filter_schemes(Some(&written), &[]).expect("仍有键");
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
                },
            )
            .await
            .unwrap_err()
            .code,
            400
        );
        assert_eq!(
            svc.delete_filter_scheme(uid, "fs_missing")
                .await
                .unwrap_err()
                .code,
            404
        );
        assert_eq!(svc.list_filter_schemes(uid).await.expect("仍在").len(), 1);

        let left = svc
            .delete_filter_scheme(uid, &first_id)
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
}
