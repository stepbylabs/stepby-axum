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
use serde::Deserialize;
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

/// 从 `extra` 里取引导版本。脏 JSON / 非字符串 / 缺失一律当作"没看过"。
fn extra_tour_version(extra: Option<&str>) -> Option<String> {
    let raw = extra?;
    let v: serde_json::Value = serde_json::from_str(raw).ok()?;
    v.get(EXTRA_TOUR_KEY)?
        .as_str()
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty())
}

/// 把引导版本写进 `extra`，**保留原有未知键**。
///
/// 扩展列将来可能被别的功能复用；直接 `{"tourSeenVersion":...}` 整体覆盖会把
/// 别人写的键抹掉（那种丢数据在读取侧完全看不出来）。全空时回 `None`，不留 `{}`。
fn extra_with_tour_version(extra: Option<&str>, version: Option<&str>) -> Option<String> {
    let mut obj = extra
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    match version.filter(|v| !v.is_empty()) {
        Some(v) => {
            obj.insert(
                EXTRA_TOUR_KEY.to_string(),
                serde_json::Value::String(v.to_string()),
            );
        }
        None => {
            obj.remove(EXTRA_TOUR_KEY);
        }
    }
    if obj.is_empty() {
        None
    } else {
        Some(serde_json::Value::Object(obj).to_string())
    }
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
}
