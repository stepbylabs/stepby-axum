//! 录制快捷命令 Service 层
//!
//! 职责：
//! - 个人级命令的增删改查（tenant_id + owner_id 双隔离，service 不提供跨用户入口）
//! - 配置校验：名称/icon/placement/scope 值域，options_json 形状与数值边界
//! - 播放选项的反序列化（把 options_json 还原成 replay 的 ReplayOptions）
//!
//! **安全边界（关键）**：本服务只管「配置」，**永不执行**回放。执行统一走
//! `op_recording_replay_service::start`——它内部已按 tenant_scope 校验目标录制可见，
//! 且 handler 会在调用前重新校验 `tool:recording:replay` 权限。配置一条命令
//! 不等于获得回放授权：命令被分享/被跨界面引用时，执行权限始终按当前登录用户判定。
//!
//! 分层约束：不依赖任何 Web 框架类型；数据访问委托 Repository；错误用 ServiceError。

use sea_orm::{DatabaseConnection, TransactionTrait};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::common::datetime;
use crate::common::error::ServiceError;
use crate::common::i18n::pick;
use crate::entity::sys_recording_command::{ActiveModel as CommandActive, Model as CommandModel};
use crate::repository::op_recording::OpRecordingRepository;
use crate::repository::recording_command::RecordingCommandRepository;

/// 合法放置位置（单一事实源：前后端都以此为准）
pub const PLACEMENTS: &[&str] = &["context", "workbench", "both"];

/// 一条命令回显 VO
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CommandVo {
    pub command_id: i64,
    pub name: String,
    pub icon: String,
    pub recording_id: i64,
    /// 录制名称（列表展示用，可能为空——录制被删后命令仍在）
    pub recording_name: Option<String>,
    /// 录制状态（b406：ready/draft/archived——archived 时前端禁点、execute 400）
    pub recording_status: Option<String>,
    pub placement: String,
    pub scope: String,
    pub options_json: Option<String>,
    pub enabled: bool,
    pub sort: i32,
    pub create_time: Option<String>,
    pub update_time: Option<String>,
}

impl From<CommandModel> for CommandVo {
    fn from(m: CommandModel) -> Self {
        Self {
            command_id: m.command_id,
            name: m.name,
            icon: m.icon,
            recording_id: m.recording_id,
            recording_name: None,
            recording_status: None,
            placement: m.placement,
            scope: m.scope,
            options_json: m.options_json,
            enabled: m.enabled == "1",
            sort: m.sort,
            create_time: datetime::format_utc_naive_local_opt(m.create_time),
            update_time: datetime::format_utc_naive_local_opt(m.update_time),
        }
    }
}

/// 命令写入 DTO（新增与编辑共用；新增缺省取默认值，编辑缺省保留现值）
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CommandWriteDto {
    pub name: String,
    #[serde(default)]
    pub icon: Option<String>,
    pub recording_id: i64,
    #[serde(default)]
    pub placement: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub options_json: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub sort: Option<i32>,
}

fn default_placement() -> String {
    "both".to_string()
}
fn default_scope() -> String {
    "*".to_string()
}
fn default_enabled() -> bool {
    true
}

/// options_json 的内部形状——只接受白名单字段，未知字段忽略（serde 默认行为），
/// 并对数值做边界夹取，防止命令配置里塞进超大 maxSteps 造成回放风暴。
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CommandReplayOptions {
    #[serde(default = "default_stop_on_error")]
    pub stop_on_error: bool,
    #[serde(default)]
    pub vars: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub max_steps: Option<i32>,
}

fn default_stop_on_error() -> bool {
    true
}

impl Default for CommandReplayOptions {
    fn default() -> Self {
        Self {
            stop_on_error: true,
            vars: std::collections::BTreeMap::new(),
            timeout_secs: None,
            max_steps: None,
        }
    }
}

impl CommandReplayOptions {
    /// 从 options_json 解析；空/null → 默认值；非法 JSON → 400（不静默吞）
    pub fn parse(raw: Option<&str>) -> Result<Self, ServiceError> {
        match raw {
            None | Some("") => Ok(Self::default()),
            Some(s) => serde_json::from_str(s).map_err(|_| {
                ServiceError::bad_request(pick(
                    "命令回放选项不是合法 JSON",
                    "Command replay options are not valid JSON",
                ))
            }),
        }
    }

    /// 转成回放服务需要的 ReplayOptions（dryRun 恒 false：命令执行是真跑）。
    /// max_steps 夹取 1..=200，timeout_secs 夹取 1..=30，与回放服务自身边界一致。
    pub fn into_replay_options(self) -> crate::service::op_recording_replay::ReplayOptions {
        crate::service::op_recording_replay::ReplayOptions {
            stop_on_error: self.stop_on_error,
            vars: self.vars,
            timeout_secs: self.timeout_secs.map(|v| v.clamp(1, 30)),
            max_steps: self.max_steps.map(|v| v.clamp(1, 200)),
            dry_run: false,
        }
    }
}

pub struct RecordingCommandService {
    repo: RecordingCommandRepository,
    recording_repo: OpRecordingRepository,
}

impl RecordingCommandService {
    pub fn new(db: DatabaseConnection) -> Self {
        Self {
            repo: RecordingCommandRepository::new(db.clone()),
            recording_repo: OpRecordingRepository::new(db),
        }
    }

    /// 列出当前用户的命令，附录制名称与状态（一次查询回填，避免 N+1）。
    /// b406：status 一并带出——前端据此对 archived 命令禁点（菜单/工作台），
    /// 不再"点了才 400"。
    pub async fn list(
        &self,
        tenant_id: i64,
        owner_id: i64,
    ) -> Result<Vec<CommandVo>, ServiceError> {
        let models = self.repo.list_owned(tenant_id, owner_id).await?;
        let mut vos: Vec<CommandVo> = models.into_iter().map(CommandVo::from).collect();
        let ids: Vec<i64> = vos.iter().map(|v| v.recording_id).collect();
        if ids.is_empty() {
            return Ok(vos);
        }
        // 与回放侧同口径：平台态 tid=0 不过滤（否则平台管理员看不到/回填不了他租录制名）
        let briefs = self
            .recording_repo
            .names_by_ids(&ids, crate::common::tenant::tenant_scope(tenant_id))
            .await?;
        for vo in &mut vos {
            if let Some((name, status)) = briefs.get(&vo.recording_id) {
                vo.recording_name = Some(name.clone());
                vo.recording_status = Some(status.clone());
            }
        }
        Ok(vos)
    }

    /// 取一条命令（强制归属）；不存在返回 None，由 handler 决定 404
    pub async fn get(
        &self,
        command_id: i64,
        tenant_id: i64,
        owner_id: i64,
    ) -> Result<Option<CommandVo>, ServiceError> {
        Ok(self
            .repo
            .find_owned(command_id, tenant_id, owner_id)
            .await?
            .map(CommandVo::from))
    }

    /// 新增命令：校验录制在本人租户可见（防止配置指向他租/不存在录制）
    pub async fn create(
        &self,
        dto: CommandWriteDto,
        tenant_id: i64,
        owner_id: i64,
    ) -> Result<CommandVo, ServiceError> {
        Self::validate(&dto)?;
        let placement = dto.placement.unwrap_or_else(default_placement);
        let scope = dto.scope.unwrap_or_else(default_scope);
        let enabled = dto.enabled.unwrap_or_else(default_enabled);
        let sort = dto.sort.unwrap_or(0);
        let icon = dto.icon.unwrap_or_default();
        self.ensure_recording_visible(dto.recording_id, tenant_id)
            .await?;
        let now = datetime::now_naive();
        // b469：一条命令 = 把某段录制挂到工作台/上下文菜单供一键执行，
        // 并带 `options_json`（回放目标与参数）。`enabled=false` 停用入口、
        // 改 `recording_id` 换个脚本、改 `scope` 换「谁能看到并执行它」
        // ⇒ 是「谁能触发哪段自动化」的授予面。必须留痕。
        let txn = self.repo.db().begin().await?;
        let model = self
            .repo
            .insert_conn(
                &txn,
                CommandActive {
                    tenant_id: sea_orm::Set(tenant_id),
                    owner_id: sea_orm::Set(owner_id),
                    name: sea_orm::Set(dto.name.trim().to_string()),
                    icon: sea_orm::Set(icon),
                    recording_id: sea_orm::Set(dto.recording_id),
                    placement: sea_orm::Set(placement),
                    scope: sea_orm::Set(scope),
                    options_json: sea_orm::Set(dto.options_json),
                    enabled: sea_orm::Set(if enabled { "1" } else { "0" }.to_string()),
                    sort: sea_orm::Set(sort),
                    create_time: sea_orm::Set(Some(now)),
                    update_time: sea_orm::Set(Some(now)),
                    ..Default::default()
                },
            )
            .await?;
        crate::service::sys_audit_change_service::audit_insert(
            &txn,
            "sys_recording_command",
            &model.command_id.to_string(),
            &model,
            Some(owner_id),
            None,
        )
        .await?;
        txn.commit().await?;
        Ok(CommandVo::from(model))
    }

    /// 编辑命令（强制归属）；录制改绑时同样校验可见性
    pub async fn update(
        &self,
        command_id: i64,
        dto: CommandWriteDto,
        tenant_id: i64,
        owner_id: i64,
    ) -> Result<Option<CommandVo>, ServiceError> {
        Self::validate(&dto)?;
        let existing = match self
            .repo
            .find_owned(command_id, tenant_id, owner_id)
            .await?
        {
            Some(m) => m,
            None => return Ok(None),
        };
        if existing.recording_id != dto.recording_id {
            self.ensure_recording_visible(dto.recording_id, tenant_id)
                .await?;
        }
        // b469：before 用事务内重读的行（`existing` 是事务外读的，
        // 与将要改到的行可能不是同一版本）。
        let txn = self.repo.db().begin().await?;
        let Some(before) = self
            .repo
            .find_owned_conn(&txn, command_id, tenant_id, owner_id)
            .await?
        else {
            txn.rollback().await?;
            return Ok(None);
        };
        // b561：编辑是部分更新——未传字段保留现值；显式空串可清空 icon/optionsJson。
        // 否则只改名/绑定的 PUT 会把已停用的命令重新启用、清掉回放参数与图标。
        let icon = dto.icon.unwrap_or_else(|| before.icon.clone());
        let placement = dto.placement.unwrap_or(before.placement.clone());
        let scope = dto.scope.unwrap_or(before.scope.clone());
        let options_json = dto.options_json.or(before.options_json.clone());
        let enabled = dto.enabled.unwrap_or(before.enabled == "1");
        let sort = dto.sort.unwrap_or(before.sort);
        let model = self
            .repo
            .update_conn(
                &txn,
                CommandActive {
                    command_id: sea_orm::Set(existing.command_id),
                    name: sea_orm::Set(dto.name.trim().to_string()),
                    icon: sea_orm::Set(icon),
                    recording_id: sea_orm::Set(dto.recording_id),
                    placement: sea_orm::Set(placement),
                    scope: sea_orm::Set(scope),
                    options_json: sea_orm::Set(options_json),
                    enabled: sea_orm::Set(if enabled { "1" } else { "0" }.to_string()),
                    sort: sea_orm::Set(sort),
                    update_time: sea_orm::Set(Some(datetime::now_naive())),
                    ..Default::default()
                },
            )
            .await?;
        crate::service::sys_audit_change_service::audit_update(
            &txn,
            "sys_recording_command",
            &model.command_id.to_string(),
            &before,
            &model,
            Some(owner_id),
            None,
        )
        .await?;
        txn.commit().await?;
        Ok(Some(CommandVo::from(model)))
    }

    /// 删除命令（强制归属）；返回是否删到行
    pub async fn remove(
        &self,
        command_id: i64,
        tenant_id: i64,
        owner_id: i64,
    ) -> Result<bool, ServiceError> {
        // b469：before 在删之前取（删完查不到），且与删除同事务。
        let txn = self.repo.db().begin().await?;
        let before = self
            .repo
            .find_owned_conn(&txn, command_id, tenant_id, owner_id)
            .await?;
        let removed = self
            .repo
            .delete_owned_conn(&txn, command_id, tenant_id, owner_id)
            .await?
            > 0;
        if removed && let Some(before) = before {
            crate::service::sys_audit_change_service::audit_delete(
                &txn,
                "sys_recording_command",
                &command_id.to_string(),
                &before,
                Some(owner_id),
                None,
            )
            .await?;
        }
        txn.commit().await?;
        Ok(removed)
    }

    /// 取一条命令 + 解析后的回放选项，供 execute handler 委托 replay 使用。
    /// 这里再查一次归属，是 execute 的第一道闸：命令必须属于当前用户。
    pub async fn load_for_execute(
        &self,
        command_id: i64,
        tenant_id: i64,
        owner_id: i64,
    ) -> Result<(CommandModel, CommandReplayOptions), ServiceError> {
        let model = self
            .repo
            .find_owned(command_id, tenant_id, owner_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(pick("命令不存在", "Command not found")))?;
        if model.enabled != "1" {
            return Err(ServiceError::bad_request(pick(
                "命令已停用",
                "Command is disabled",
            )));
        }
        let options = CommandReplayOptions::parse(model.options_json.as_deref())?;
        Ok((model, options))
    }

    // ==================== 私有校验 ====================

    fn validate(dto: &CommandWriteDto) -> Result<(), ServiceError> {
        let name = dto.name.trim();
        if name.is_empty() || name.chars().count() > 60 {
            return Err(ServiceError::bad_request(pick(
                "命令名称长度必须在 1~60 之间",
                "Command name length must be within 1-60",
            )));
        }
        // b320：icon 有 DDL 上限 VARCHAR(64)，SQLite 不强制但 PG/严格 MySQL 会 500；
        // 在服务层拒绝，统一 400（与 name 同款边界校验）。
        if dto.icon.as_ref().is_some_and(|s| s.chars().count() > 64) {
            return Err(ServiceError::bad_request(pick(
                "图标名长度不能超过 64",
                "Icon name must not exceed 64 characters",
            )));
        }
        if let Some(placement) = dto.placement.as_deref()
            && !PLACEMENTS.contains(&placement)
        {
            return Err(ServiceError::bad_request(pick(
                "放置位置只能是 context / workbench / both",
                "Placement must be one of context / workbench / both",
            )));
        }
        if let Some(scope) = dto.scope.as_deref()
            && scope.chars().count() > 512
        {
            return Err(ServiceError::bad_request(pick(
                "作用域过长",
                "Scope is too long",
            )));
        }
        if dto.recording_id <= 0 {
            return Err(ServiceError::bad_request(pick(
                "recordingId 非法",
                "Invalid recordingId",
            )));
        }
        if let Some(raw) = dto.options_json.as_deref()
            && !raw.is_empty()
        {
            // b320 深审 #2：options_json 无长度上限 ⇒ 认证用户可写入任意大 JSON 行
            // （列是 TEXT，无服务端防线）。限额：总长 4KB、变量 ≤20 条、键 ≤64、
            // 值 ≤2048（容纳 token 类头部值）——超限一律 400。
            if raw.chars().count() > 4096 {
                return Err(ServiceError::bad_request(pick(
                    "回放选项 JSON 过长（上限 4096 字符）",
                    "Replay options JSON is too long (limit 4096 characters)",
                )));
            }
            // 解析即校验：非法 JSON / 非法字段类型当场 400，不写入库
            let opts = CommandReplayOptions::parse(Some(raw))?;
            // b320：与直接回放口径一致——越界值拒绝（400），不静默 clamp 成 1 步。
            // 静默改值会让用户以为配了 50 步、实际只跑 1 步（与 parseVars 的静默失败同族）。
            if let Some(n) = opts.max_steps
                && !(1..=200).contains(&n)
            {
                return Err(ServiceError::bad_request(pick(
                    "最多步数必须在 1~200 之间",
                    "Max steps must be within 1-200",
                )));
            }
            if let Some(t) = opts.timeout_secs
                && !(1..=30).contains(&t)
            {
                return Err(ServiceError::bad_request(pick(
                    "单步超时必须在 1~30 秒之间",
                    "Per-step timeout must be within 1-30 seconds",
                )));
            }
            if opts.vars.len() > 20 {
                return Err(ServiceError::bad_request(pick(
                    "变量数量不能超过 20 条",
                    "Variables must not exceed 20 entries",
                )));
            }
            for (k, v) in &opts.vars {
                if k.is_empty() || k.chars().count() > 64 {
                    return Err(ServiceError::bad_request(pick(
                        "变量名长度必须在 1~64 之间",
                        "Variable name length must be within 1-64",
                    )));
                }
                if v.chars().count() > 2048 {
                    return Err(ServiceError::bad_request(pick(
                        "变量值长度不能超过 2048",
                        "Variable value must not exceed 2048 characters",
                    )));
                }
            }
        }
        Ok(())
    }

    /// 校验录制在给定租户可见：复用录制仓库的租户口径查询（与 detail 同一谓词）。
    /// 配置命令时就拒绝指向他租/不存在录制，避免留下"能配置但执行必失败"的死命令。
    async fn ensure_recording_visible(
        &self,
        recording_id: i64,
        tenant_id: i64,
    ) -> Result<(), ServiceError> {
        let briefs = self
            .recording_repo
            .names_by_ids(
                &[recording_id],
                crate::common::tenant::tenant_scope(tenant_id),
            )
            .await?;
        let Some((_, status)) = briefs.get(&recording_id) else {
            return Err(ServiceError::not_found(pick(
                "录制不存在或不属于当前租户",
                "Recording not found or not in the current tenant",
            )));
        };
        // b406：archived = 退役（编辑面早已拒绝它的步骤修改，1153/1213 同口径）——
        // 绑定面同步拒绝，不给用户"绑了才发现在归档里"的配置；执行面（replay::start）
        // 另有一道兜底（写入侧可能被历史数据绕过，回放侧是真正出网的那一刻）。
        if status == "archived" {
            return Err(ServiceError::bad_request(pick(
                "录制已归档，无法绑定为命令；请先在录制列表中恢复为就绪状态",
                "Recording is archived and cannot be bound as a command; restore it to ready first",
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::op_recording::{OpRecordingService, RecordingCreateDto};

    /// b561：新增缺省取默认值；编辑缺省保留现值（避免只改名/绑定的 PUT 清掉图标、
    /// 回放参数、启停状态、放置位置、作用域与排序）。显式空串仍可清空 icon/optionsJson。
    #[tokio::test]
    async fn create_defaults_and_update_preserves_omitted_fields() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let rec_svc = OpRecordingService::new(db.clone());
        let rec = rec_svc
            .create(
                RecordingCreateDto {
                    name: "b561绑定录制".into(),
                    description: None,
                    source: Some("api".into()),
                },
                1,
                Some(561001),
                "b561_tester",
            )
            .await
            .expect("新建录制");
        let svc = RecordingCommandService::new(db.clone());
        let created = svc
            .create(
                CommandWriteDto {
                    name: "b561命令".into(),
                    icon: Some("star".into()),
                    recording_id: rec.recording_id,
                    placement: Some("context".into()),
                    scope: Some("/system".into()),
                    options_json: Some(r#"{"stopOnError":false,"maxSteps":20}"#.into()),
                    enabled: Some(false),
                    sort: Some(3),
                },
                1,
                561001,
            )
            .await
            .expect("新建命令");

        let updated = svc
            .update(
                created.command_id,
                CommandWriteDto {
                    name: "b561命令改".into(),
                    icon: None,
                    recording_id: rec.recording_id,
                    placement: None,
                    scope: None,
                    options_json: None,
                    enabled: None,
                    sort: None,
                },
                1,
                561001,
            )
            .await
            .expect("编辑命令")
            .expect("应返回命令");
        assert_eq!(updated.name, "b561命令改");
        assert_eq!(updated.icon, "star", "未传 icon 不得清空");
        assert_eq!(updated.placement, "context", "未传 placement 不得回落 both");
        assert_eq!(updated.scope, "/system", "未传 scope 不得回落 *");
        assert_eq!(
            updated.options_json.as_deref(),
            Some(r#"{"stopOnError":false,"maxSteps":20}"#),
            "未传 optionsJson 不得清空回放参数"
        );
        assert!(!updated.enabled, "未传 enabled 不得把停用命令重新启用");
        assert_eq!(updated.sort, 3, "未传 sort 不得归零");

        let defaults = svc
            .create(
                CommandWriteDto {
                    name: "b561默认命令".into(),
                    icon: None,
                    recording_id: rec.recording_id,
                    placement: None,
                    scope: None,
                    options_json: None,
                    enabled: None,
                    sort: None,
                },
                1,
                561001,
            )
            .await
            .expect("默认新建");
        assert_eq!(defaults.icon, "");
        assert_eq!(defaults.placement, "both");
        assert_eq!(defaults.scope, "*");
        assert!(defaults.enabled);
        assert_eq!(defaults.sort, 0);
        assert!(defaults.options_json.is_none());

        let cleared = svc
            .update(
                created.command_id,
                CommandWriteDto {
                    name: "b561命令清空".into(),
                    icon: Some(String::new()),
                    recording_id: rec.recording_id,
                    placement: None,
                    scope: None,
                    options_json: Some(String::new()),
                    enabled: None,
                    sort: None,
                },
                1,
                561001,
            )
            .await
            .expect("显式清空")
            .expect("应返回命令");
        assert_eq!(cleared.icon, "");
        assert_eq!(cleared.options_json.as_deref(), Some(""));

        let other = svc
            .update(
                created.command_id,
                CommandWriteDto {
                    name: "他人改".into(),
                    icon: None,
                    recording_id: rec.recording_id,
                    placement: None,
                    scope: None,
                    options_json: None,
                    enabled: None,
                    sort: None,
                },
                1,
                999999,
            )
            .await
            .expect("非属主编辑应返回 None 而非报错");
        assert!(other.is_none());
    }
}
