// stepby-axum/src/service/sys_report_board_service.rs
//! 报表看板（配置化只读报表 v1）Service 层
//!
//! 职责：
//! - 看板 CRUD（v1 仅本人：list/get/save/delete 均按 user_id 过滤，404 语义防探测）
//! - 看板配置强类型校验（ReportBoardConfig：卡片数组，chartType 枚举 + 尺寸约束）
//! - 数据源白名单：sourceKey 只允许命中 [`SOURCES`] 中登记的 6 个既有统计口径，
//!   每个 sourceKey 一条独立实现函数（复用既有服务层聚合，非通用 SQL 执行器——杜绝注入面）
//! - 数据端点：GET /tool/report-board/data/{sourceKey}?range=7d|30d
//!
//! 数据源清单（全部复用既有聚合函数/口径，见各自实现函数注释）：
//! - login_trend        登录趋势（每日成功+失败总次数）    ← SysLogininforService::daily_stats
//! - login_fail_trend   登录失败趋势（每日失败次数）        ← SysLogininforService::daily_stats
//! - user_growth        用户增长（每日新增用户数）          ← dashboard 用户统计同口径（sys_user 聚合）
//! - online_count       当前在线用户数                      ← Redis online:* SCAN（与 dashboard 同口径）
//! - today_anomaly_ips  今日登录失败不重复 IP 数            ← SysLogininforService::count_today_failed_ips
//! - msg_delivery       消息投递状态分布（成功/失败/待重试）← sys_msg_send_log 状态计数（报表快照同口径）
//!
//! 分层约束：不依赖任何 Web 框架类型（axum / tower / tower-http），
//! 数据访问委托 Repository 层，状态/错误使用 ServiceError。

use std::sync::Arc;

use chrono::{Duration, NaiveTime};
use sea_orm::{
    ColumnTrait, DatabaseConnection, EntityTrait, PaginatorTrait, QueryFilter, QuerySelect,
    TransactionTrait,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;

use crate::common::error::ServiceError;
use crate::common::session_owner::{LegacyOwnerLookup, OwnerVerdict};
use crate::entity::sys_msg_send_log::{Column as MsgLogColumn, Entity as SysMsgSendLog};
use crate::entity::sys_user::{Column as UserColumn, Entity as SysUser};
use crate::repository::sys_report_board::SysReportBoardRepository;
use crate::repository::sys_user::SysUserRepository;
use crate::service::sys_logininfor_service::SysLogininforService;
use crate::shared_store::SharedStore;

/// 看板卡片数量上限（防配置膨胀；大屏路线 v1 的合理上界）
pub const MAX_CARDS: usize = 24;
/// 看板名称长度上限（与表列 VARCHAR(64) 对齐）
pub const MAX_NAME_LEN: usize = 64;
/// 卡片 ID / 标题长度上限
const MAX_CARD_FIELD_LEN: usize = 64;

// ==================== 配置强类型 ====================

/// 图表类型（serde 小写：line / bar / pie）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum ChartType {
    /// 折线图
    Line,
    /// 柱状图
    Bar,
    /// 饼图
    Pie,
}

/// 卡片网格尺寸（单位：网格格数，取值 1-2）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CardSize {
    /// 宽（1=半行，2=整行）
    pub w: u8,
    /// 高（1=半高，2=全高）
    pub h: u8,
}

/// 看板卡片
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReportCard {
    /// 卡片 ID（用户内唯一，前端生成的短标识）
    pub id: String,
    /// 卡片标题
    pub title: String,
    /// 图表类型
    pub chart_type: ChartType,
    /// 数据源标识（必须命中 [`SOURCES`] 白名单）
    pub source_key: String,
    /// 网格尺寸
    pub size: CardSize,
}

/// 看板配置（config 列 JSON 的强类型形态）
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReportBoardConfig {
    /// 卡片数组（默认空看板）
    #[serde(default)]
    pub cards: Vec<ReportCard>,
}

// ==================== 数据源白名单 ====================

/// 可用数据源白名单（sourceKey, 中文名, 英文名）
///
/// **新增数据源的唯一入口**：在此登记后实现对应的 `src_*` 函数，
/// /sources 端点与配置校验自动生效。白名单外 sourceKey 一律 400。
/// 名称不走 tr!（动态 key 不受宏支持），用静态双语表 + i18n::pick。
pub const SOURCES: &[(&str, &str, &str)] = &[
    ("login_trend", "登录趋势", "Login Trend"),
    ("login_fail_trend", "登录失败趋势", "Login Failures"),
    ("user_growth", "用户增长", "User Growth"),
    ("online_count", "当前在线数", "Online Users"),
    ("today_anomaly_ips", "今日异常 IP", "Today's Anomaly IPs"),
    ("msg_delivery", "消息投递分布", "Message Delivery"),
];

/// sourceKey 是否在白名单内
pub fn is_source_allowed(source_key: &str) -> bool {
    SOURCES.iter().any(|(k, _, _)| *k == source_key)
}

/// 数据源元数据出参（/sources 端点行）
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SourceMetaVo {
    pub source_key: String,
    pub name: String,
}

/// 数据点（统一单序列形态：label 为横轴/扇区名，value 为数值）
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SourcePoint {
    pub label: String,
    pub value: i64,
}

/// 数据源数据出参（/data/{sourceKey} 端点）
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SourceDataVo {
    pub source_key: String,
    pub items: Vec<SourcePoint>,
}

/// 消息投递状态扇区标签（zh / en）
const MSG_STATUS_LABELS: [(&str, &str); 3] = [
    ("成功", "Success"),
    ("失败", "Failed"),
    ("待重试", "Pending Retry"),
];

// ==================== CRUD DTO / VO ====================

/// 看板创建 DTO（config 为原始 JSON，服务层反序列化为强类型并校验）
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BoardCreateDto {
    pub name: String,
    pub config: Value,
    /// 启用状态（'1'=启用 '0'=停用，缺省 '1'）
    #[serde(default = "default_enabled")]
    pub enabled: String,
}

/// 看板更新 DTO（字段可选，未提供的沿用现有值；config 至少提供一项变更）
#[derive(Debug, Deserialize, ToSchema, Default)]
#[serde(rename_all = "camelCase")]
pub struct BoardUpdateDto {
    pub name: Option<String>,
    pub config: Option<Value>,
    pub enabled: Option<String>,
}

fn default_enabled() -> String {
    "1".to_string()
}

/// 看板出参 VO
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BoardVo {
    pub id: i64,
    pub name: String,
    /// 看板配置（强类型后回传，保证前端拿到的即校验通过的形态）。
    ///
    /// **`None` 与"空看板"是两种状态**：`None` 表示库里那一列的内容不是本服务写得出的配置
    /// （改库 / schema 演进 / 历史脏行），前端必须显式说"这份看板的配置读不出来"并**禁止保存**；
    /// `{ cards: [] }` 才是用户真的没有卡片。把前者折成后者就是本模块立案的那个形状——
    /// 用户在空画布上点一次保存，把本来还能救的配置覆盖掉。
    /// 读侧的逐行结局（列表不为一行停摆）与写侧的响亮失败（详情/更新）都记在
    /// `stored_config_from_json`（本模块私有）上。
    pub config: Option<ReportBoardConfig>,
    pub enabled: String,
    pub create_time: Option<String>,
    pub update_time: Option<String>,
}

// ==================== 纯函数辅助（可单测） ====================

/// 解析 config JSON 为强类型 `ReportBoardConfig`（serde 反序列化失败 → 400）
pub fn parse_config_value(v: &Value) -> Result<ReportBoardConfig, ServiceError> {
    serde_json::from_value::<ReportBoardConfig>(v.clone()).map_err(|e| {
        ServiceError::bad_request(&crate::tr!(
            "error.report_board.config_invalid",
            reason = e.to_string()
        ))
    })
}

/// 库内 `config` 列 → 强类型（**读不出来不得读成"空看板"**）。
///
/// 此前两处读点折成 `unwrap_or_default()`，结局是把"这一行的配置不是本服务写出去的"
/// （改库 / schema 演进 / 历史脏行）显示成"你还没有任何卡片"——而列里的真实内容仍在：
/// 用户看到空画布、点一次保存，就把原本还能救的配置覆盖成空布局。
/// 这与 AGENTS 测试门禁里的「『因为失败而空』与『本来就没有』必须是两种界面」
/// 同一条纪律，只是这一族的面在配置列上：默认值在这里不是"少显示一点"，而是下一次写的输入。
///
/// `id` 只用于归因（该行属于已鉴权的属主，不越权泄露）。
///
/// **两个调用方向刻意相反**（b130 那条"同一件事在两个入口方向相反"在读侧的断面）：
/// 详情与更新走 [`board_vo_strict`] / `update` 里的 `?`（要的就是这一份 ⇒ 响亮失败），
/// 列表走 [`board_vo_tolerant`]（一行脏数据不得把整页带走，且脏行必须留在界面上才删得掉）。
/// 两侧的"留痕"都只有这一处 WARN，所以第二种做法不是"把失败折掉"，而是把失败
/// **换成一个看得见的缺失状态**。
fn stored_config_from_json(raw: &str, id: i64) -> Result<ReportBoardConfig, ServiceError> {
    serde_json::from_str::<ReportBoardConfig>(raw).map_err(|e| {
        tracing::warn!(board_id = id, "看板配置列无法解析: {}", e);
        ServiceError::bad_request(&crate::tr!(
            "error.report_board.config_invalid",
            reason = format!("stored config of board {id} is unreadable: {e}")
        ))
    })
}

/// 强类型 config → 库内文本（**唯一序列化出口**，㉘：两处写点不得各写一份折叠）。
///
/// 此前两处都是 `unwrap_or_else(|_| "{}".to_string())`：一次序列化失败会把用户的整份
/// 布局写成空对象，而接口照常返回 200 且响应体里回显的是**真实** config——
/// 屏幕说"已保存"，库里存的是 `{}`（㊶「失败被藏进成功形状」）。
/// 校验（[`validate_config`]）已经过了 yet 序列化不出来，属 ㉜(a) 那类"结构上到不了
/// 但必须点名"的分支：通道按站点 WARN 交回 `None`，这里折算成 400——
/// 动作方向是"改这份配置再来"，不是"再点一次保存"。
fn config_to_json(config: &ReportBoardConfig) -> Result<String, ServiceError> {
    crate::common::json_text::to_json_text_opt(config, "report_board_config_column").ok_or_else(
        || {
            ServiceError::bad_request(&crate::tr!(
                "error.report_board.config_invalid",
                reason = "config is not serializable"
            ))
        },
    )
}

/// 校验看板配置业务规则：
/// - 卡片数 ≤ [`MAX_CARDS`]
/// - 卡片 id 非空、长度 ≤ 上限且用户内唯一
/// - 标题非空且长度 ≤ 上限
/// - 尺寸 w/h ∈ 1..=2
/// - sourceKey 必须命中 [`SOURCES`] 白名单（白名单外 → 400，防任意 URL/SQL 注入面）
pub fn validate_config(config: &ReportBoardConfig) -> Result<(), ServiceError> {
    if config.cards.len() > MAX_CARDS {
        return Err(ServiceError::bad_request(&crate::tr!(
            "error.report_board.config_invalid",
            reason = format!("cards count > {MAX_CARDS}")
        )));
    }
    let mut seen_ids = std::collections::HashSet::new();
    for card in &config.cards {
        if card.id.is_empty()
            || card.id.len() > MAX_CARD_FIELD_LEN
            || !seen_ids.insert(card.id.as_str())
        {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.report_board.config_invalid",
                reason = format!("card id invalid: {:?}", card.id)
            )));
        }
        if card.title.is_empty() || card.title.chars().count() > MAX_CARD_FIELD_LEN {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.report_board.config_invalid",
                reason = format!("card title invalid: {:?}", card.title)
            )));
        }
        if !(1..=2).contains(&card.size.w) || !(1..=2).contains(&card.size.h) {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.report_board.config_invalid",
                reason = format!("card size invalid: w={}, h={}", card.size.w, card.size.h)
            )));
        }
        if !is_source_allowed(&card.source_key) {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.report_board.source_unknown",
                key = card.source_key.clone()
            )));
        }
    }
    Ok(())
}

/// 解析时间范围参数（7d → 7 天，30d → 30 天，其余 → 400）
pub fn parse_range_days(range: &str) -> Result<i64, ServiceError> {
    match range {
        "7d" => Ok(7),
        "30d" => Ok(30),
        _ => Err(ServiceError::bad_request(&crate::tr!(
            "error.report_board.range_invalid"
        ))),
    }
}

/// 校验看板名称（1-64 字符）
fn validate_name(name: &str) -> Result<(), ServiceError> {
    if name.is_empty() || name.chars().count() > MAX_NAME_LEN {
        return Err(ServiceError::bad_request(&crate::tr!(
            "error.report_board.name_invalid"
        )));
    }
    Ok(())
}

/// 校验启用状态（'0'/'1'）
fn validate_enabled(enabled: &str) -> Result<(), ServiceError> {
    if enabled != "0" && enabled != "1" {
        return Err(ServiceError::bad_request(&crate::tr!(
            "error.report_board.enabled_invalid"
        )));
    }
    Ok(())
}

// ==================== Service ====================

/// 报表看板 Service
pub struct SysReportBoardService {
    repo: SysReportBoardRepository,
    logininfor_service: SysLogininforService,
    user_repo: SysUserRepository,
    db: DatabaseConnection,
    store: Arc<dyn SharedStore>,
}

impl SysReportBoardService {
    pub fn new(db: DatabaseConnection, store: Arc<dyn SharedStore>) -> Self {
        Self {
            repo: SysReportBoardRepository::new(db.clone()),
            logininfor_service: SysLogininforService::new(db.clone()),
            user_repo: SysUserRepository::new(db.clone()),
            db,
            store,
        }
    }

    // ==================== CRUD（v1 仅本人） ====================

    /// 查询本人看板清单
    ///
    /// 逐行结局（`board_vo_tolerant`，本模块私有）：配置列读不动的那一行带着 `config = None` 回来，
    /// 其余行照常可见可删——一行脏数据不得把整个列表带走。
    pub async fn list(&self, user_id: i64) -> Result<Vec<BoardVo>, ServiceError> {
        let rows = self.repo.find_by_user_id(user_id).await?;
        Ok(rows.iter().map(board_vo_tolerant).collect())
    }

    /// 查询本人单个看板（他人/不存在 → 404 语义，不区分两者防 ID 探测）
    pub async fn get(&self, id: i64, user_id: i64) -> Result<BoardVo, ServiceError> {
        let m = self
            .repo
            .find_by_id_and_user(id, user_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.report_board.not_found")))?;
        board_vo_strict(&m)
    }

    /// 创建看板（同名预检 → 400；config 强类型校验 → 400）
    pub async fn create(
        &self,
        user_id: i64,
        tenant_id: i64,
        dto: BoardCreateDto,
    ) -> Result<BoardVo, ServiceError> {
        validate_name(&dto.name)?;
        validate_enabled(&dto.enabled)?;
        let config = parse_config_value(&dto.config)?;
        validate_config(&config)?;

        if self.repo.name_exists(user_id, &dto.name, None).await? {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.report_board.name_exists"
            )));
        }

        let model = crate::entity::sys_report_board::Model {
            tenant_id,
            id: 0,
            user_id,
            name: dto.name.clone(),
            config: config_to_json(&config)?,
            enabled: dto.enabled.clone(),
            create_time: None,
            update_time: None,
        };
        // b469：看板的 `config` 是取数配置——菜单权限管「哪个页面」，管不住
        // 「这个页面取哪些数据」。改 config 等于在权限体系外重划一次可见数据面，
        // 必须留痕。审计与业务写入同事务：审计失败让业务一并回滚。
        let txn = self.repo.db().begin().await?;
        let id = self.repo.insert_conn(&txn, model).await?;
        let saved = self
            .repo
            .find_by_id_and_user_conn(&txn, id, user_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.report_board.not_found")))?;
        crate::service::sys_audit_change_service::audit_insert(
            &txn,
            "sys_report_board",
            &id.to_string(),
            &saved,
            Some(user_id),
            None,
        )
        .await?;
        txn.commit().await?;
        Ok(BoardVo {
            id,
            name: dto.name,
            // 这一支的 config 刚经 [`validate_config`] 校验并序列化成功 ⇒ 必定是 `Some`；
            // 写成 `None` 的分支在这里不存在，所以不做映射（凭空造一个不可达状态也是假功能）。
            config: Some(config),
            enabled: dto.enabled,
            create_time: None,
            update_time: None,
        })
    }

    /// 更新看板（按属主过滤；0 行受影响 → 404 语义）
    pub async fn update(
        &self,
        id: i64,
        user_id: i64,
        dto: BoardUpdateDto,
    ) -> Result<BoardVo, ServiceError> {
        // 归属校验（404 语义）
        let existing = self
            .repo
            .find_by_id_and_user(id, user_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.report_board.not_found")))?;

        let name = match &dto.name {
            Some(n) => {
                validate_name(n)?;
                n.clone()
            }
            None => existing.name.clone(),
        };
        let enabled = match &dto.enabled {
            Some(e) => {
                validate_enabled(e)?;
                e.clone()
            }
            None => existing.enabled.clone(),
        };
        // config：提供则强类型校验并覆盖；未提供沿用现有（读不出来 ⇒ 400，
        // 不得折成默认空布局：那会让随后的保存把真实配置覆盖掉）
        let config = match &dto.config {
            Some(v) => {
                let c = parse_config_value(v)?;
                validate_config(&c)?;
                c
            }
            None => stored_config_from_json(&existing.config, id)?,
        };

        // 只在"这一轮真的带 config"时序列化；失败即中止整次更新（零写入）。
        // 放在同名预检之前：既然注定要失败，就不该先把"名称重复"这类无关结论给用户。
        let config_column = dto
            .config
            .as_ref()
            .map(|_| config_to_json(&config))
            .transpose()?;

        // 同名预检（排除自身）
        if self.repo.name_exists(user_id, &name, Some(id)).await? {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.report_board.name_exists"
            )));
        }

        // b350：update_time CAS（与 save_dashboard 同款）。读行到落库之间的并发更新
        // （双编辑后写胜）由快照比对拦截；0 行时重读区分"不存在"与"并发冲突"。
        // b469：before 快照必须取事务内已确认的那一行（`existing` 是事务外读的，
        // 与 CAS 将要改到的行可能不同版本）。CAS 落败（0 行）表示"并发者已完成，
        // 本次什么都没做"——为它留痕会产生描述「无动作」的记录，噪声比缺失更难排障。
        let txn = self.repo.db().begin().await?;
        let rows = self
            .repo
            .update_by_id_and_user_conn(
                &txn,
                id,
                user_id,
                dto.name.map(|_| name.clone()),
                config_column,
                dto.enabled.map(|_| enabled.clone()),
                existing.update_time,
            )
            .await?;
        if rows > 0 {
            let after = self
                .repo
                .find_by_id_and_user_conn(&txn, id, user_id)
                .await?;
            if let Some(after) = after {
                crate::service::sys_audit_change_service::audit_update(
                    &txn,
                    "sys_report_board",
                    &id.to_string(),
                    &existing,
                    &after,
                    Some(user_id),
                    None,
                )
                .await?;
            }
            txn.commit().await?;
        } else {
            txn.rollback().await?;
        }
        if rows == 0 {
            return match self.repo.find_by_id_and_user(id, user_id).await? {
                Some(_) => Err(ServiceError::conflict(&crate::tr!(
                    "error.report_board.board_conflict"
                ))),
                None => Err(ServiceError::not_found(&crate::tr!(
                    "error.report_board.not_found"
                ))),
            };
        }
        Ok(BoardVo {
            id,
            name,
            config: Some(config),
            enabled,
            create_time: None,
            update_time: None,
        })
    }

    /// 删除看板（按属主过滤；0 行受影响 → 404 语义）
    pub async fn delete(&self, id: i64, user_id: i64) -> Result<(), ServiceError> {
        // b469：删除前的行是 before 快照的唯一来源——删完再查就查不到了。
        let txn = self.repo.db().begin().await?;
        let before = self
            .repo
            .find_by_id_and_user_conn(&txn, id, user_id)
            .await?;
        let rows = self
            .repo
            .delete_by_id_and_user_conn(&txn, id, user_id)
            .await?;
        if rows == 0 {
            return Err(ServiceError::not_found(&crate::tr!(
                "error.report_board.not_found"
            )));
        }
        if let Some(before) = before {
            crate::service::sys_audit_change_service::audit_delete(
                &txn,
                "sys_report_board",
                &id.to_string(),
                &before,
                Some(user_id),
                None,
            )
            .await?;
        }
        txn.commit().await?;
        Ok(())
    }

    // ==================== 数据源白名单端点 ====================

    /// 可用数据源清单（[/SOURCES] 白名单 + 按 locale 的双语名称）
    pub fn available_sources(&self) -> Vec<SourceMetaVo> {
        SOURCES
            .iter()
            .map(|(key, zh, en)| SourceMetaVo {
                source_key: (*key).to_string(),
                name: crate::common::i18n::pick(zh, en).to_string(),
            })
            .collect()
    }

    /// 拉取指定数据源数据（白名单外 → 400；租户隔离随 operator 租户）
    ///
    /// range 仅对趋势类数据源生效（7d/30d）；时点类数据源（online_count /
    /// today_anomaly_ips / msg_delivery）忽略 range。
    pub async fn resolve_source(
        &self,
        source_key: &str,
        range_days: i64,
        operator_tid: i64,
    ) -> Result<SourceDataVo, ServiceError> {
        if !is_source_allowed(source_key) {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.report_board.source_unknown",
                key = source_key.to_string()
            )));
        }
        // 租户维度：None = 平台操作者（不过滤），Some(tid) = 仅本租户
        let tenant = crate::common::tenant::tenant_scope(operator_tid);
        // b71 吞错治理：本族 5 个数据源里 4 个原先把 DB 故障折叠成空数组/0（`unwrap_or_default`
        // / `unwrap_or(0)`），看板因此把"数据库挂了"渲染成"用户零增长/零消息"——真实故障与
        // 数据下滑不可区分，且零日志线索。现在故障一律上抛（`resolve_source` 本就返回 Result，
        // 调用方与前端错误通道不变）。`online_count` 保留既有"Redis 故障降级为 0 + WARN"设计：
        // 它不是静默，是显式记录在案的降级。
        let items = match source_key {
            "login_trend" => self.src_login_trend(range_days, tenant, true).await?,
            "login_fail_trend" => self.src_login_trend(range_days, tenant, false).await?,
            "user_growth" => self.src_user_growth(range_days, tenant).await?,
            "online_count" => self.src_online_count(tenant).await,
            "today_anomaly_ips" => {
                let (_, zh, en) = SOURCES
                    .iter()
                    .find(|(k, _, _)| *k == "today_anomaly_ips")
                    .copied()
                    .unwrap_or(("", "", ""));
                vec![SourcePoint {
                    label: crate::common::i18n::pick(zh, en).to_string(),
                    value: self
                        .logininfor_service
                        .count_today_failed_ips(tenant)
                        .await?,
                }]
            }
            "msg_delivery" => self.src_msg_delivery(tenant).await?,
            other => {
                // 白名单已挡住，理论不可达；不可达时显式报错而非静默返回空数据
                return Err(ServiceError::internal(&format!(
                    "数据源 {other} 未接入实现"
                )));
            }
        };
        Ok(SourceDataVo {
            source_key: source_key.to_string(),
            items,
        })
    }

    /// 登录趋势（复用 [`SysLogininforService::daily_stats`] 单条 GROUP BY 聚合）：
    /// `sum_only=true` 返回每日成功+失败总次数，否则仅失败次数
    async fn src_login_trend(
        &self,
        days: i64,
        tenant: Option<i64>,
        sum_only: bool,
    ) -> Result<Vec<SourcePoint>, ServiceError> {
        Ok(self
            .logininfor_service
            .daily_stats(days, tenant)
            .await?
            .into_iter()
            .map(|d| {
                let value = if sum_only { d.success + d.fail } else { d.fail };
                SourcePoint {
                    label: d.date,
                    value,
                }
            })
            .collect())
    }

    /// 用户增长（每日新增用户数；与 dashboard/报表快照 user_stats 同口径：
    /// del_flag != '2' 的 sys_user 按 create_time 日期分组，缺数日期补 0）
    ///
    /// **列投影**（b140，与 `sys_notice_service::find_active_user_email_pairs` 的 b74 §一.16
    /// 同一口径）：本函数只需要 `create_time` 一列做按日计数，而未投影的 `find()` 会把
    /// **整行**读进内存——含 `password` 的 argon2 摘要与手机号/邮箱。凭据摘要没有任何理由
    /// 出现在一条趋势查询的内存里（同一条链路将来加日志或序列化就是凭据外泄面），
    /// 且窗口内每行都读全部列纯属浪费。
    async fn src_user_growth(
        &self,
        days: i64,
        tenant: Option<i64>,
    ) -> Result<Vec<SourcePoint>, ServiceError> {
        // b346：日界与分桶都按**本地**自然日（与列表筛选、dashboard 趋势同源）。
        // 改造前 today_utc 的窗口 + UTC 日期键 ⇒ +08 部署下每天的桶从 08:00 起，
        // 且与 `start_date`（UTC 日期序列）配对时第一天的数据会漏。
        let today = crate::common::datetime::today_local();
        let start_date = today - Duration::days(days - 1);
        let begin = crate::common::datetime::local_day_start_utc(start_date)
            .unwrap_or_else(|| start_date.and_time(NaiveTime::MIN));

        // 只取投影列：(create_time) 的元组，而不是 Model
        let mut query = SysUser::find()
            .select_only()
            .column(UserColumn::CreateTime)
            .filter(crate::common::alive::user_alive_condition())
            .filter(UserColumn::CreateTime.gte(begin));
        if let Some(tid) = tenant {
            query = query.filter(UserColumn::TenantId.eq(tid));
        }
        let create_times: Vec<chrono::NaiveDateTime> = query
            .into_tuple::<Option<chrono::NaiveDateTime>>()
            .all(&self.db)
            .await?
            .into_iter()
            .flatten()
            .collect();

        let mut map: std::collections::HashMap<String, i64> = std::collections::HashMap::new();
        for ct in &create_times {
            // b346：日期键按本地日（`local_day_key` 与 SQL 侧 `day_bucket_sql` 同偏移），
            // 不能直接 `ct.format("%Y-%m-%d")`——那是 UTC 日，与上面的本地日期序列错位。
            *map.entry(crate::common::datetime::local_day_key(*ct))
                .or_insert(0) += 1;
        }
        Ok((0..days)
            .map(|i| {
                let key = (start_date + Duration::days(i))
                    .format("%Y-%m-%d")
                    .to_string();
                SourcePoint {
                    value: map.get(&key).copied().unwrap_or(0),
                    label: key,
                }
            })
            .collect())
    }

    /// 当前在线用户数（与 dashboard `count_online_sessions` 同口径：
    /// Redis SCAN online:*；租户操作者解析 OnlineSession 仅计本租户，
    /// 旧会话按 sys_user.tenant_id 回查兜底；Redis 故障降级为 0）
    async fn src_online_count(&self, tenant: Option<i64>) -> Vec<SourcePoint> {
        // b710：租户视角全量扫描（先截断再按租户过滤会少算本租户在线数）；
        // 平台视角保留有界扫描并在真实溢出（len > cap）时 WARN，与 dashboard 同源。
        let scanned = match crate::common::capped_scan::scan_online_keys(
            self.store.as_ref(),
            tenant.is_some(),
        )
        .await
        {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!("Redis SCAN online:* 失败，看板在线数降级为 0: {}", e);
                return Vec::new();
            }
        };
        if scanned.truncated {
            tracing::warn!(
                scanned = scanned.keys.len(),
                cap = crate::common::capped_scan::ONLINE_SCAN_CAP,
                "看板在线数达到扫描上限：本格显示的是下限而非真实在线数"
            );
        }
        let keys = scanned.keys;
        let Some(operator_tid) = tenant else {
            let (_, zh, en) = SOURCES
                .iter()
                .find(|(k, _, _)| *k == "online_count")
                .copied()
                .unwrap_or(("", "", ""));
            return vec![SourcePoint {
                label: crate::common::i18n::pick(zh, en).to_string(),
                value: keys.len() as i64,
            }];
        };
        if keys.is_empty() {
            return Vec::new();
        }
        let values: Vec<Option<String>> = match self.store.get_many(&keys).await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!("Redis MGET online 失败，看板在线数降级为 0: {}", e);
                return Vec::new();
            }
        };
        let sessions: Vec<crate::utils::crypto::OnlineSession> = values
            .iter()
            .flatten()
            .filter_map(|json| {
                serde_json::from_str::<crate::utils::crypto::OnlineSession>(json).ok()
            })
            .collect();

        // 旧会话兜底：tenant_id=0 的会话按 user_id 回查 sys_user.tenant_id
        //
        // b152：这里原先手搓了一次 `SysUser::find()…into_tuple()` 并把它折进
        // `if … && let Ok(rows) = ….await { }`——一次数据库故障因此被读成"这些旧会话
        // 都不在本租户"，在线数**静默变短**而日志一条没有（读失败 ≠ 没有这件事）。
        // 它同时是归属判据的锚点盲区：`common::session_owner` 的三条腿按**方法名**取锚点，
        // 手搓的查询结构上不在任何一条腿的视野里，所以这个形状静默了三批。
        // 现在与 dashboard `count_online_sessions` 同源：走仓储批量方法 + 结局类型，
        // 失败按「不含这些旧会话」计并 WARN 出受影响条数（残余口径同 N-149-A，
        // 区别只在于这句话有可归因的日志撑着，而不是静默）。
        //
        // **谓词也一并换了**（这条不是顺手，是必须说清的交付事实）：手搓那份不带 `del_flag`，
        // 而首页在线数与在线用户列表走的是 `find_tenant_ids_by_user_ids`（排 `del_flag='2'`）
        // ⇒ 改造前"软删用户的旧会话计进本租户在线数、却在在线列表里看不见"这一对
        // 自相矛盾的数，现在三处同谓词。**代价**：软删用户仍存活的旧会话不再进这一格数。
        // 该会话不会因此消失（`delete_user` 只失效权限缓存、`delete_users` 连这一步都没有），
        // 它随 `online:*` 的 TTL 自然过期，而这一段窗口里它对本租户既不可见也踢不掉
        // ——这一条是既有行为、与本批的谓词对齐无关，按实登记为待处置项而不是在这里扩大影响面。
        // 谓词同向这件事不得只写在注释里，由 `session_owner::tests` 的
        // `the_online_surfaces_share_one_owner_predicate` 逐站点钉住（改任一处即红）。
        let legacy_user_ids: Vec<i64> = sessions
            .iter()
            .filter(|s| s.tenant_id == 0 && s.user_id > 0)
            .map(|s| s.user_id)
            .collect();
        let legacy_owner = LegacyOwnerLookup::from_outcome(
            &legacy_user_ids,
            self.user_repo
                .find_tenant_ids_by_user_ids(&legacy_user_ids)
                .await
                .map(|rows| rows.into_iter().collect())
                .map_err(|e| e.to_string()),
        );
        if let Some(reason) = legacy_owner.failed() {
            tracing::warn!(
                "看板在线数租户回查失败：本租户在线数已按「不含这些旧会话」计（待回查 {} 条，可能少算）: {}",
                legacy_user_ids.len(),
                crate::common::redact::fold_abs_paths(reason)
            );
        }

        let count = sessions
            .iter()
            .filter(|s| {
                // Unknown（查不了）与 Orphan（这份谓词下查不到人）在这一条路上都按"不属于本
                // 租户"计（operator_tid != 0 时）。⚠ 只有 Unknown 那一支与改造前同数：改造前
                // 的回查不过滤 `del_flag`，软删用户的旧会话会被算进本租户——上面那段写明
                // 这正是本批对齐掉的差异。区别是现在两种事实分得开，且失败有 WARN 可归因。
                let session_tid = match legacy_owner.owner_of(s.tenant_id, &s.user_id) {
                    OwnerVerdict::Known(tid) => tid,
                    _ => 0,
                };
                session_tid == operator_tid
            })
            .count() as i64;
        let (_, zh, en) = SOURCES
            .iter()
            .find(|(k, _, _)| *k == "online_count")
            .copied()
            .unwrap_or(("", "", ""));
        vec![SourcePoint {
            label: crate::common::i18n::pick(zh, en).to_string(),
            value: count,
        }]
    }

    /// 消息投递状态分布（与报表快照 msg_stats 同口径：sys_msg_send_log 按
    /// status 计数——0=成功 1=失败 2=待重试；出租户不过滤）
    async fn src_msg_delivery(
        &self,
        tenant: Option<i64>,
    ) -> Result<Vec<SourcePoint>, ServiceError> {
        let count_by = |status: &'static str| {
            let mut q = SysMsgSendLog::find();
            if let Some(tid) = tenant {
                q = q.filter(MsgLogColumn::TenantId.eq(tid));
            }
            q.filter(MsgLogColumn::Status.eq(status)).count(&self.db)
        };
        let (success, failed, pending) = (
            count_by("0").await? as i64,
            count_by("1").await? as i64,
            count_by("2").await? as i64,
        );
        let label =
            |i: usize| crate::common::i18n::pick(MSG_STATUS_LABELS[i].0, MSG_STATUS_LABELS[i].1);
        Ok(vec![
            SourcePoint {
                label: label(0).to_string(),
                value: success,
            },
            SourcePoint {
                label: label(1).to_string(),
                value: failed,
            },
            SourcePoint {
                label: label(2).to_string(),
                value: pending,
            },
        ])
    }
}

/// Model → VO 的**唯一**构造点（`config` 由调用方按"这一页能不能容忍一行读不动"决定）。
///
/// 为什么把 `config` 做成参数而不是两份函数各写一遍 VO：字段清单写两遍必然漂（㉘），
/// 而这里恰好有两种结局（列表逐行、详情整份）——两种结局共用同一个构造，只在
/// "读不动时上抛还是交出 `None`"这一维上分岔。
fn board_vo_from(
    m: &crate::entity::sys_report_board::Model,
    config: Option<ReportBoardConfig>,
) -> BoardVo {
    BoardVo {
        id: m.id,
        name: m.name.clone(),
        config,
        enabled: m.enabled.clone(),
        create_time: crate::common::datetime::format_utc_naive_local_opt(m.create_time),
        update_time: crate::common::datetime::format_utc_naive_local_opt(m.update_time),
    }
}

/// 严格侧：一行读不动 ⇒ 整次请求 400（详情与更新走这一支）。
///
/// 调用方要的就是**这一份**看板，失败点名的正是它，动作方向明确（改这份配置或删掉重建）。
fn board_vo_strict(m: &crate::entity::sys_report_board::Model) -> Result<BoardVo, ServiceError> {
    Ok(board_vo_from(
        m,
        Some(stored_config_from_json(&m.config, m.id)?),
    ))
}

/// 宽容侧：**逐行**结局，脏行不得把整页带走（列表走这一支）。
///
/// 与 b127(b) 的"行已查出、计数失败让整页 500"是同一条纪律的第二个断面：读列表时
/// 用户要的是"我有哪些看板"，那一列读不动并不改变这一事实。更关键的是**可达性**——
/// 整页 400 时那枚脏行在界面上根本看不见，唯一出路是手工改库；逐行 `None` 时它照常列在
/// 那里、带着"配置读不出来"的显式提示，删除入口（`DELETE /{id}` 只认 id）照常可用。
/// 失败不是被折掉：`stored_config_from_json` 已经 WARN 点名 `board_id` 与原因，
/// `None` 让它在界面上占一个看得见的状态（㊷①：「失败且从未成功」不是空态）。
fn board_vo_tolerant(m: &crate::entity::sys_report_board::Model) -> BoardVo {
    // 留痕已在 `stored_config_from_json` 那一侧做过（WARN 点名 `board_id` 与原因），
    // 这里的 `.ok()` 只把那个**已经响过的**结局折算成界面上看得见的缺失，不是把失败折掉。
    let config = stored_config_from_json(&m.config, m.id).ok();
    board_vo_from(m, config)
}

#[cfg(test)]
mod tests {
    use super::*;

    // ==================== parse_config_value ====================

    #[test]
    fn parse_config_valid() {
        let v = serde_json::json!({
            "cards": [
                { "id": "c1", "title": "登录趋势", "chartType": "line",
                  "sourceKey": "login_trend", "size": { "w": 2, "h": 1 } }
            ]
        });
        let cfg = parse_config_value(&v).expect("合法配置应解析成功");
        assert_eq!(cfg.cards.len(), 1);
        assert_eq!(cfg.cards[0].chart_type, ChartType::Line);
        assert_eq!(cfg.cards[0].size, CardSize { w: 2, h: 1 });
    }

    #[test]
    fn parse_config_empty_is_default() {
        let cfg = parse_config_value(&serde_json::json!({})).expect("空对象应解析为默认空看板");
        assert!(cfg.cards.is_empty());
    }

    #[test]
    fn parse_config_rejects_bad_chart_type() {
        let v = serde_json::json!({
            "cards": [
                { "id": "c1", "title": "x", "chartType": "gauge",
                  "sourceKey": "login_trend", "size": { "w": 1, "h": 1 } }
            ]
        });
        assert!(parse_config_value(&v).is_err(), "非法 chartType 应被拒绝");
    }

    // ==================== validate_config（白名单/业务规则） ====================

    fn card(id: &str, source_key: &str, w: u8, h: u8) -> ReportCard {
        ReportCard {
            id: id.to_string(),
            title: "卡片".to_string(),
            chart_type: ChartType::Bar,
            source_key: source_key.to_string(),
            size: CardSize { w, h },
        }
    }

    #[test]
    fn validate_config_rejects_unknown_source() {
        let cfg = ReportBoardConfig {
            cards: vec![card("c1", "http://evil.example.com", 1, 1)],
        };
        let err = validate_config(&cfg).unwrap_err();
        assert_eq!(err.code, 400, "白名单外 sourceKey 必须 400");
    }

    #[test]
    fn validate_config_rejects_sql_like_source() {
        let cfg = ReportBoardConfig {
            cards: vec![card("c1", "SELECT 1; DROP TABLE users", 1, 1)],
        };
        assert_eq!(validate_config(&cfg).unwrap_err().code, 400);
    }

    #[test]
    fn validate_config_accepts_all_whitelisted_sources() {
        for (key, _, _) in SOURCES {
            let cfg = ReportBoardConfig {
                cards: vec![card("c1", key, 1, 1)],
            };
            assert!(validate_config(&cfg).is_ok(), "白名单源 {key} 应通过");
        }
    }

    #[test]
    fn validate_config_rejects_duplicate_ids() {
        let cfg = ReportBoardConfig {
            cards: vec![
                card("c1", "login_trend", 1, 1),
                card("c1", "user_growth", 1, 1),
            ],
        };
        assert!(validate_config(&cfg).is_err(), "重复 id 应被拒绝");
    }

    #[test]
    fn validate_config_rejects_bad_size() {
        let cfg = ReportBoardConfig {
            cards: vec![card("c1", "login_trend", 3, 1)],
        };
        assert!(validate_config(&cfg).is_err(), "尺寸 w>2 应被拒绝");
        let cfg = ReportBoardConfig {
            cards: vec![card("c1", "login_trend", 1, 0)],
        };
        assert!(validate_config(&cfg).is_err(), "尺寸 h=0 应被拒绝");
    }

    #[test]
    fn validate_config_rejects_empty_title() {
        let mut c = card("c1", "login_trend", 1, 1);
        c.title = String::new();
        let cfg = ReportBoardConfig { cards: vec![c] };
        assert!(validate_config(&cfg).is_err(), "空标题应被拒绝");
    }

    #[test]
    fn validate_config_rejects_too_many_cards() {
        let cards: Vec<ReportCard> = (0..(MAX_CARDS + 1))
            .map(|i| card(&format!("c{i}"), "login_trend", 1, 1))
            .collect();
        let cfg = ReportBoardConfig { cards };
        assert!(validate_config(&cfg).is_err(), "超过上限卡片数应被拒绝");
    }

    // ==================== parse_range_days ====================

    #[test]
    fn parse_range_valid() {
        assert_eq!(parse_range_days("7d").unwrap(), 7);
        assert_eq!(parse_range_days("30d").unwrap(), 30);
    }

    #[test]
    fn parse_range_rejects_others() {
        for bad in ["", "1d", "90d", "7", "DROP TABLE", "7d;--"] {
            assert_eq!(
                parse_range_days(bad).unwrap_err().code,
                400,
                "range={bad:?} 应 400"
            );
        }
    }

    // ==================== is_source_allowed ====================

    #[test]
    fn source_whitelist_membership() {
        assert!(is_source_allowed("login_trend"));
        assert!(!is_source_allowed(""));
        assert!(!is_source_allowed("LOGIN_TREND"), "大小写敏感");
        assert!(!is_source_allowed("../etc/passwd"));
    }

    // ==================== validate_name / validate_enabled ====================

    #[test]
    fn validate_name_bounds() {
        assert!(validate_name("我的看板").is_ok());
        assert!(validate_name("").is_err());
        assert!(validate_name(&"x".repeat(MAX_NAME_LEN + 1)).is_err());
        assert!(validate_name(&"x".repeat(MAX_NAME_LEN)).is_ok());
    }

    #[test]
    fn validate_enabled_bounds() {
        assert!(validate_enabled("0").is_ok());
        assert!(validate_enabled("1").is_ok());
        assert!(validate_enabled("2").is_err());
        assert!(validate_enabled("").is_err());
    }

    /// b326 铁律3同族形状锁：`src_user_growth` 的今日新增用户统计必须走
    /// `user_alive_condition()`，不得再写裸 `DelFlag.ne("2")`（NULL 存活用户漏计）。
    /// 反例夹具证明判据可证伪，不是恒真绿。
    #[test]
    fn no_bare_del_flag_predicate_survives_in_production_code() {
        fn forbidden(text: &str) -> bool {
            text.contains("DelFlag.ne(\"2\")") || text.contains("del_flag <> '2'")
        }
        let view = crate::common::prod_scan::prod_file(
            "src/service/sys_report_board_service.rs",
            &crate::common::prod_scan::Scan::default(),
        )
        .text();
        assert!(
            !forbidden(&view),
            "报表看板生产码不得再留裸删除判据（NULL 存活用户会被漏计）"
        );
        assert!(
            view.contains("user_alive_condition()"),
            "今日新增用户统计必须走 sys_user 共享构造器"
        );

        // 反例夹具（可证伪）
        assert!(
            forbidden(".filter(UserColumn::DelFlag.ne(\"2\"))"),
            "反例夹具失效：判据抓不到裸 ne"
        );
        assert!(
            forbidden("String::from(\"del_flag <> '2'\")"),
            "反例夹具失效：判据抓不到裸 SQL"
        );
    }
}
