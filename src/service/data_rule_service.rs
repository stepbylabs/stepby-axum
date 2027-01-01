// stepby-axum/src/service/data_rule_service.rs
//! DP-01 结构化数据权限规则引擎（§5.53）。
//!
//! **设计要点**（对标 JeecgBoot 数据权限规则、否决裸 SQL 改写与 PG RLS）：
//! 1. 规则挂角色（sys_role_data_rule），用户多角色的规则 **OR 合并**（任一命中即可见，
//!    对齐 data_scope"最宽松优先"）；
//! 2. 求值产物是 sea-orm `Condition`（值参数化，零字符串拼接——注入面仅剩表/列名，
//!    由录入期正则白名单 + 停用即失效收敛）；
//! 3. 无规则/未接入 = 零附加条件（opt-in 渐进，现状行为不变）；
//! 4. 多租户行级隔离：租户管理员仅能管理本租户规则；平台管理全量。

use crate::common::error::ServiceError;
use crate::entity::{sys_data_rule, sys_role_data_rule};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, ConnectionTrait, DatabaseConnection, EntityTrait,
    PaginatorTrait, QueryFilter, QueryOrder, Set,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use utoipa::ToSchema;

pub struct DataRuleService {
    pub db: Arc<DatabaseConnection>,
}

/// 录入期表/列名白名单（防注入的单点闸门）
fn is_valid_identifier(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

const OPS: &[&str] = &["eq", "ne", "like", "gt", "lt", "ge", "le", "in"];
/// `rule_value` 长度上限（**字符**）。判据与文案同源的锁见
/// `tests::validate_rule_value_length_bound`。
const RULE_VALUE_MAX: usize = 500;
const VALUE_TYPES: &[&str] = &[
    "fixed",
    "current_user",
    "current_dept",
    "current_dept_children",
    "current_tenant",
];

/// 求值上下文（由调用方从 operator 会话构造）
#[derive(Debug, Clone)]
pub struct DataRuleContext {
    pub tenant_id: i64,
    pub user_id: i64,
    /// 用户主部门 ID（current_dept / current_dept_children 需要）
    pub dept_id: Option<i64>,
    /// 部门及后代部门 ID 集（含自身；current_dept_children 需要）
    pub dept_children: Vec<i64>,
}

/// 单条规则求值后的操作数（结构化表示；`Condition` 面与 AI 文本 SQL 面共用）
#[derive(Debug, Clone, PartialEq)]
pub enum RuleOperand {
    /// 标量数值（fixed 可解析为 i64 或动态用户/部门/租户 ID）
    Number(i64),
    /// 标量字符串（fixed 非数值；like 时为原始子串，由 Condition / AI SQL 两处消费方各自包 `%`）
    Text(String),
    /// IN 数值列表（current_dept_children 的部门子树）
    NumberList(Vec<i64>),
    /// IN 字符串列表（fixed 的逗号分隔值；保持与既有 `is_in(Vec<String>)` 口径一致）
    TextList(Vec<String>),
}

/// 单条规则求值结果（字段 + 操作符 + 操作数）
#[derive(Debug, Clone, PartialEq)]
pub struct EvaluatedRule {
    pub field_name: String,
    pub op: String,
    pub operand: RuleOperand,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DataRuleDto {
    pub rule_id: Option<i64>,
    pub rule_name: String,
    pub table_name: String,
    pub field_name: String,
    pub op: String,
    pub value_type: String,
    pub rule_value: Option<String>,
    pub status: Option<String>,
    /// 分配给哪些角色（upsert 语义：全量覆盖关联）
    pub role_ids: Option<Vec<i64>>,
}

/// 规则清单视图对象（列表返回 = 规则行 + 已绑定角色集）
///
/// 管理端编辑需回显"当前绑定了哪些角色"——原实现只返回 `sys_data_rule::Model`
/// （无 role_ids），前端编辑弹窗角色多选恒为空，管理员误以为未绑定，
/// 一旦改动即触发 upsert 全量覆盖、静默删除原有绑定。故列表必须带 role_ids。
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DataRuleVo {
    #[serde(flatten)]
    pub rule: sys_data_rule::Model,
    /// 已绑定角色 ID 集（无绑定时为空数组，非 null）
    pub role_ids: Vec<i64>,
}

impl DataRuleService {
    pub fn new(db: Arc<DatabaseConnection>) -> Self {
        Self { db }
    }

    fn validate_dto(dto: &DataRuleDto) -> Result<(), ServiceError> {
        if dto.rule_name.trim().is_empty() || dto.rule_name.chars().count() > 64 {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.dataRule.name_invalid"
            )));
        }
        // b339：`role_ids` 是无上限 JSON 数组（本 DTO 无 garde）。不设界时一个请求可在
        // 事务内做 N 次 INSERT，把连接池占满（管理面低频接口，正常业务远小于 100）。
        if let Some(role_ids) = &dto.role_ids {
            if role_ids.len() > crate::common::constants::MAX_BATCH_DELETE_SIZE {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.dataRule.too_many_roles",
                    max = crate::common::constants::MAX_BATCH_DELETE_SIZE
                )));
            }
            if role_ids.iter().any(|id| *id <= 0) {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.dataRule.identifier_invalid",
                    label = "role_id",
                    value = role_ids
                        .iter()
                        .find(|id| **id <= 0)
                        .map(|id| id.to_string())
                        .unwrap_or_default()
                )));
            }
        }
        for (label, v) in [("表名", &dto.table_name), ("列名", &dto.field_name)] {
            if !is_valid_identifier(v) {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.dataRule.identifier_invalid",
                    label = label,
                    value = v
                )));
            }
        }
        if !OPS.contains(&dto.op.as_str()) {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.dataRule.op_invalid",
                value = &dto.op
            )));
        }
        if !VALUE_TYPES.contains(&dto.value_type.as_str()) {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.dataRule.value_type_invalid",
                value = &dto.value_type
            )));
        }
        if dto.value_type == "fixed" && dto.rule_value.as_deref().unwrap_or("").trim().is_empty() {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.dataRule.fixed_value_required"
            )));
        }
        // b560：current_dept_children 的语义是「当前用户部门子树 IN 列表」，只允许搭配
        // in 操作符；其余操作符在求值期会把 Vec 值交给 eq/gt 等标量比较生成非法 SQL
        // （或把动态子树误当字面量）。写入侧先拦住无意义组合。
        if dto.value_type == "current_dept_children" && dto.op != "in" {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.dataRule.dept_children_requires_in"
            )));
        }
        // op=in 的列表来源只有两种：fixed 的 rule_value，或 current_dept_children 的
        // 动态子树。current_user/current_dept/current_tenant 是标量值，搭配 in 会
        // 被求值期忽略值类型、按 rule_value 字面量匹配，形成"配置写动态、实际查常量"
        // 的静默语义漂移——写入侧拒绝该组合。
        if dto.op == "in" && !matches!(dto.value_type.as_str(), "fixed" | "current_dept_children") {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.dataRule.in_requires_fixed_or_dept_children"
            )));
        }
        // op=in 需要逗号分隔的值列表（求值期空列表会静默跳过该规则 → 数据面口径漂移）。
        // 原实现误写为 `value_type == "in"`——value_type 白名单不含 "in"（见 VALUE_TYPES），
        // 该分支永不触发，规则可在 op=in 且无值时落库并在求值期被静默丢弃。
        // current_dept_children 的列表来自当前用户部门子树，不要求 rule_value。
        if dto.op == "in"
            && dto.value_type != "current_dept_children"
            && dto.rule_value.as_deref().unwrap_or("").trim().is_empty()
        {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.dataRule.in_value_required"
            )));
        }
        // b185：like 是字面子串匹配，模式串只能来自 fixed 的 rule_value（前端仅在
        // valueType=fixed 时才展示规则值输入框）。放行 like+非fixed 会在求值期退化成
        // LIKE '%%' 匹配全部行——多规则 Condition::any() 以 OR 合并，一条放宽即整批
        // 越权（跨用户/跨租户可见）。写入侧 fail-closed；空值由上面的 fixed_value_required 拦。
        if dto.op == "like" && dto.value_type != "fixed" {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.dataRule.like_requires_fixed"
            )));
        }
        // b74 B2：`rule_value` 必须有长度上限。它不进 `like_escape`（那里的 100 字符兜底
        // 是给**不受信查询输入**用的；规则值里的 `%` 是管理员有意写的通配符，转义等于砍掉
        // like 规则能力）。但它会在求值期拼成 `LIKE '%<值>%'` 打在无索引列上 ⇒
        // 无上限 = 一次保存换来每次查询的 CPU 消耗。上限取 500 字符：够写业务规则
        // （含 op=in 的逗号列表），又不足以构成病态模式。
        if dto.rule_value.as_deref().unwrap_or("").chars().count() > RULE_VALUE_MAX {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.dataRule.value_too_long"
            )));
        }
        Ok(())
    }

    /// 规则清单（平台全量 / 租户本租户；operator_tid=0 管理全量）
    pub async fn list(
        &self,
        operator_tid: i64,
        page: u64,
        size: u64,
    ) -> Result<(Vec<DataRuleVo>, u64), ServiceError> {
        use sea_orm::QuerySelect;
        let mut sel = sys_data_rule::Entity::find().filter(sys_data_rule::Column::DelFlag.eq("0"));
        if operator_tid != 0 {
            sel = sel.filter(sys_data_rule::Column::TenantId.eq(operator_tid));
        }
        let total = sel.clone().count(self.db.as_ref()).await?;
        // b275 AB-1：service 入口同样要封顶——offset 由封顶后的 limit 派生，杜绝
        // 绕过 handler clamp 直接调本方法时 size=u64::MAX 触发近全表读（ defense-in-depth）。
        // 与其余 service 单源对齐：page_args = (offset_of(page, cap), cap)。
        let (offset, limit) = crate::common::page::page_args(page, size);
        let items = sel
            .order_by_desc(sys_data_rule::Column::RuleId)
            .offset(offset)
            .limit(limit)
            .all(self.db.as_ref())
            .await?;
        // 批量取绑定（单次 IN 查询，避免逐行 N+1）；按规则聚合角色集
        let rule_ids: Vec<i64> = items.iter().map(|r| r.rule_id).collect();
        let mut bindings: std::collections::HashMap<i64, Vec<i64>> =
            std::collections::HashMap::new();
        if !rule_ids.is_empty() {
            let rows = sys_role_data_rule::Entity::find()
                .filter(sys_role_data_rule::Column::RuleId.is_in(rule_ids))
                .all(self.db.as_ref())
                .await?;
            for b in rows {
                bindings.entry(b.rule_id).or_default().push(b.role_id);
            }
        }
        let vos = items
            .into_iter()
            .map(|rule| {
                let role_ids = bindings.remove(&rule.rule_id).unwrap_or_default();
                DataRuleVo { rule, role_ids }
            })
            .collect();
        Ok((vos, total))
    }

    /// 新建/更新（rule_id 缺省 = 新建；tenant_id 按操作者归属）
    pub async fn save(
        &self,
        dto: DataRuleDto,
        operator_tid: i64,
        operator: &str,
    ) -> Result<i64, ServiceError> {
        Self::validate_dto(&dto)?;
        // yn 状态闸（b377）：前端只发 radio 0/1，API 任意串会让精确匹配消费点失真
        crate::common::yn_status::ensure_yn_status("status", dto.status.as_ref())?;
        // b188：从属角色归属校验必须**在任何写之前**完成。旧实现把它放在 set_role_bindings
        // 内部（规则主体已 insert/update 落库之后），跨租角色触发 403 时规则主体已提交 ⇒
        // 留下一条无绑定的孤儿规则，调用方重试又再建一条（写侧事故 + 数据污染）。此处前置
        // 校验，任何异租角色都在写规则主体之前被挡住；平台操作者 tid=0 放行（平台代管能力）。
        if let Some(role_ids) = &dto.role_ids {
            self.ensure_role_ids_tenant_allowed(role_ids, operator_tid)
                .await?;
        }
        // 落库时间统一走 `common::datetime::now_naive()`（UTC）。本行原为
        // `chrono::Local::now().naive_local()`（批七十四 B1 实测）⇒ dev 库
        // `sys_data_rule` 6 行 create_time 比同库 `sys_post` 等表快整 8 小时，
        // 即"同一库内两种时间口径并存"；且部署到 UTC- 时区后差异反向，
        // `db_state_audit` 的未来时间检查看不见（负偏移盲区，见台账 §3.2-3）。
        let now = crate::common::datetime::now_naive();
        // 主体 upsert 与角色绑定必须同属一个事务：任一步失败整体回滚，杜绝
        // "规则主体已落库、绑定写失败 ⇒ 无绑定孤儿规则"的半应用状态（对照 remove()
        // 的软删 + 清绑定单事务）。归属校验已在事务外前置完成（见 save 顶部），
        // 校验失败既不占写锁也不产生任何写。
        use sea_orm::TransactionTrait;
        let txn = self.db.begin().await?;
        let rule_id = match dto.rule_id {
            None => {
                let am = sys_data_rule::ActiveModel {
                    rule_name: Set(dto.rule_name.clone()),
                    table_name: Set(dto.table_name.clone()),
                    field_name: Set(dto.field_name.clone()),
                    op: Set(dto.op.clone()),
                    value_type: Set(dto.value_type.clone()),
                    rule_value: Set(dto.rule_value.clone()),
                    status: Set(dto.status.clone().unwrap_or_else(|| "0".into())),
                    tenant_id: Set(operator_tid),
                    create_by: Set(Some(operator.to_string())),
                    create_time: Set(Some(now)),
                    del_flag: Set(Some("0".into())),
                    ..Default::default()
                };
                let inserted = am.insert(&txn).await?;
                // b463：新建一条数据权限规则 = 给某角色**放出一段行可见范围**。
                // 同事务（save 已有 txn）：审计失败则规则不生效。
                crate::service::sys_audit_change_service::audit_insert(
                    &txn,
                    "sys_data_rule",
                    &inserted.rule_id.to_string(),
                    &inserted,
                    None,
                    Some(operator),
                )
                .await?;
                inserted.rule_id
            }
            Some(id) => {
                let existing = sys_data_rule::Entity::find_by_id(id)
                    .one(&txn)
                    .await?
                    .filter(|r| r.del_flag.as_deref() == Some("0"))
                    .ok_or_else(|| {
                        ServiceError::not_found(&crate::tr!("error.dataRule.not_found"))
                    })?;
                // 行级越权防护：租户管理员不得改动他租户规则
                if operator_tid != 0 && existing.tenant_id != operator_tid {
                    return Err(ServiceError::forbidden(&crate::tr!(
                        "error.common.forbidden"
                    )));
                }
                // b560：未传 status 时必须保留原状态（与 b556 report_dataset / b559
                // 同族）。旧实现 None → "0" 会把停用规则静默重新启用，数据可见范围
                // 被放宽且调用方毫不知情；显式传 "0"/"1" 仍按传入值更新。
                let next_status = dto
                    .status
                    .clone()
                    .unwrap_or_else(|| existing.status.clone());
                // b565：编辑与删除/并发编辑可能同时读写同一行。原实现拿事务内读到
                // 的快照后无条件按主键覆盖，删除已提交时仍会把规则字段写回已删行并重新
                // 绑定角色（复活已删规则），或后写者覆盖先行变更。现以 update_time 快照
                // 做 CAS，并限定 del_flag='0' 与影响行数；落空时区分"已删 404"与"并发改 409"。
                let snapshot_update_time = existing.update_time;
                // b463：审计 before 快照必须在 into() 消耗前克隆
                let before_rule = existing.clone();
                let mut am: sys_data_rule::ActiveModel = existing.into();
                am.rule_name = Set(dto.rule_name.clone());
                am.table_name = Set(dto.table_name.clone());
                am.field_name = Set(dto.field_name.clone());
                am.op = Set(dto.op.clone());
                am.value_type = Set(dto.value_type.clone());
                am.rule_value = Set(dto.rule_value.clone());
                am.status = Set(next_status);
                am.update_by = Set(Some(operator.to_string()));
                am.update_time = Set(Some(now));
                let mut upd = sys_data_rule::Entity::update_many()
                    .set(am)
                    .filter(sys_data_rule::Column::RuleId.eq(id))
                    .filter(sys_data_rule::Column::DelFlag.eq("0"));
                upd = match snapshot_update_time {
                    Some(t) => upd.filter(sys_data_rule::Column::UpdateTime.eq(t)),
                    None => upd.filter(sys_data_rule::Column::UpdateTime.is_null()),
                };
                let changed = upd.exec(&txn).await?;
                if changed.rows_affected != 1 {
                    let still_alive = sys_data_rule::Entity::find_by_id(id)
                        .filter(sys_data_rule::Column::DelFlag.eq("0"))
                        .one(&txn)
                        .await?
                        .is_some();
                    if !still_alive {
                        return Err(ServiceError::not_found(&crate::tr!(
                            "error.dataRule.not_found"
                        )));
                    }
                    return Err(ServiceError::conflict(&crate::tr!(
                        "error.dataRule.conflict"
                    )));
                }
                let updated = sys_data_rule::Entity::find_by_id(id)
                    .filter(sys_data_rule::Column::DelFlag.eq("0"))
                    .one(&txn)
                    .await?
                    .ok_or_else(|| {
                        ServiceError::not_found(&crate::tr!("error.dataRule.not_found"))
                    })?;
                // b463：改 rule_value / op / status 都会**改变该角色的数据可见范围**。
                // after 用 `updated`（库内真值），不得用 dto 拼——dto 可能省略字段，
                // 拼出来会与库不一致。
                crate::service::sys_audit_change_service::audit_update(
                    &txn,
                    "sys_data_rule",
                    &id.to_string(),
                    &before_rule,
                    &updated,
                    None,
                    Some(operator),
                )
                .await?;
                id
            }
        };

        // 角色关联全量覆盖（归属校验已在写规则主体之前完成，见 save 顶部）
        if let Some(role_ids) = &dto.role_ids {
            Self::set_role_bindings(&txn, rule_id, role_ids).await?;
        }
        txn.commit().await?;
        Ok(rule_id)
    }

    /// b188（N-187-A）：`sys_role_data_rule` 是无 tenant_id 的关联表，绑定前必须校验父资源
    /// （role）归属——与 sys_user_service 的岗位、B1 的部门同口径。旧实现不校验 ⇒ 租户
    /// 操作者可把规则绑到平台角色或其他租户角色，在平台视角（ctx.tenant_id=0 不做规则
    /// 租户过滤）下注入该规则收窄/放宽数据面。批量取实际存在角色的 tenant_id，任一异租
    /// 即 403（fail-closed）；平台操作者 tid=0 放行（保留平台代管能力）；不存在的 id
    /// 不在结果中（跳过，与既有 ensure_roles_tenant_allowed 语义一致）。
    ///
    /// 抽成独立方法由 `save` 在**写规则主体之前**调用：校验失败时不得留下孤儿规则。
    async fn ensure_role_ids_tenant_allowed(
        &self,
        role_ids: &[i64],
        operator_tid: i64,
    ) -> Result<(), ServiceError> {
        if role_ids.is_empty() {
            return Ok(());
        }
        let repo = crate::repository::sys_role::SysRoleRepository::new((*self.db).clone());
        let pairs = repo.active_id_tenant_pairs(role_ids).await?;
        // 存在性判据必须比**角色 id**（比 tenant_id 会把正常角色误判成缺失）
        let resolved: Vec<i64> = pairs.iter().map(|(id, _)| *id).collect();
        let tids: Vec<i64> = pairs.iter().map(|(_, tid)| *tid).collect();
        // b284：缺失/已软删的角色不得静默跳过——规则绑定是声明，写进去读侧看不见，
        // 规则对所有人生效或完全不生效都说不清（数据面被悄悄改写）。
        let missing = crate::common::batch_ids::unresolved_ids(role_ids, &resolved);
        if !missing.is_empty() {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.common.role_missing_or_deleted",
                count = missing.len(),
                ids = crate::common::batch_ids::format_ids_for_error(&missing)
            )));
        }
        for tid in &tids {
            if !crate::common::tenant::tenant_allowed(operator_tid, *tid) {
                return Err(ServiceError::forbidden(&crate::tr!(
                    "error.common.forbidden"
                )));
            }
        }
        Ok(())
    }

    /// 角色关联全量覆盖的**绑定写**（不含事务边界，由调用方决定）：`save` 把它与
    /// 主体 upsert 放进同一事务，任一步失败整体回滚。接收 `&C: ConnectionTrait`
    /// 既能吃事务连接（`&DatabaseTransaction`）也能吃普通连接，职责单一、无重复逻辑。
    async fn set_role_bindings<C: ConnectionTrait>(
        conn: &C,
        rule_id: i64,
        role_ids: &[i64],
    ) -> Result<(), ServiceError> {
        let role_ids = crate::common::batch_ids::dedupe_preserving_order(role_ids);
        sys_role_data_rule::Entity::delete_many()
            .filter(sys_role_data_rule::Column::RuleId.eq(rule_id))
            .exec(conn)
            .await?;
        for rid in role_ids {
            let am = sys_role_data_rule::ActiveModel {
                role_id: Set(rid),
                rule_id: Set(rule_id),
            };
            am.insert(conn).await?;
        }
        Ok(())
    }

    /// 软删（del_flag=1）——停用语义保留审计；同时清除角色关联（即时收敛）
    pub async fn remove(
        &self,
        rule_id: i64,
        operator_tid: i64,
        operator_user_id: Option<i64>,
        operator_name: Option<&str>,
    ) -> Result<(), ServiceError> {
        // 事务保证（批次十五）：软删规则与级联清理角色绑定两步写原子化——
        // 原实现第二步失败会留下"规则已停用但绑定残留"的半应用状态。
        // b565：读取与软删都放进事务并做 update_time 快照 CAS + del_flag='0' 条件。
        // 并发双删时第二请求影响行数为 0 ⇒ 回滚本事务（不清绑定/不写第二条 DELETE 审计），
        // 并发编辑已提交时也因快照不符冲突退出，避免用陈旧 before 快照误记删除内容。
        use sea_orm::TransactionTrait;
        let txn = self.db.begin().await?;
        let existing = sys_data_rule::Entity::find_by_id(rule_id)
            .filter(sys_data_rule::Column::DelFlag.eq("0"))
            .one(&txn)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.dataRule.not_found")))?;
        if operator_tid != 0 && existing.tenant_id != operator_tid {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }
        let snapshot_update_time = existing.update_time;
        let mut am: sys_data_rule::ActiveModel = existing.into();
        am.del_flag = Set(Some("1".into()));
        // b456：软删落删除时刻（回收站/到期清理的唯一依据）
        let removed_at = crate::common::datetime::now_naive();
        am.update_time = Set(Some(removed_at));
        let mut del = sys_data_rule::Entity::update_many()
            .set(am)
            .filter(sys_data_rule::Column::RuleId.eq(rule_id))
            .filter(sys_data_rule::Column::DelFlag.eq("0"));
        del = match snapshot_update_time {
            Some(t) => del.filter(sys_data_rule::Column::UpdateTime.eq(t)),
            None => del.filter(sys_data_rule::Column::UpdateTime.is_null()),
        };
        let changed = del.exec(&txn).await?;
        if changed.rows_affected != 1 {
            let still_alive = sys_data_rule::Entity::find_by_id(rule_id)
                .filter(sys_data_rule::Column::DelFlag.eq("0"))
                .one(&txn)
                .await?
                .is_some();
            if !still_alive {
                return Err(ServiceError::not_found(&crate::tr!(
                    "error.dataRule.not_found"
                )));
            }
            return Err(ServiceError::conflict(&crate::tr!(
                "error.dataRule.conflict"
            )));
        }
        let removed = sys_data_rule::Entity::find_by_id(rule_id)
            .one(&txn)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.dataRule.not_found")))?;
        sys_role_data_rule::Entity::delete_many()
            .filter(sys_role_data_rule::Column::RuleId.eq(rule_id))
            .exec(&txn)
            .await?;
        // b463：软删规则 ⇒ 该角色失去这条收窄条件 ⇒ 数据面**放宽**。
        // 这是"一次变更让可见范围变大"的动作，必须可归因。
        // DELETE 快照用**软删后**的行（del_flag='1'）：它既是"删掉的那条"的记录，
        // 又保留了规则语义（rule_value/op），复盘时能答出"被删掉的是哪条规则"。
        crate::service::sys_audit_change_service::audit_delete(
            &txn,
            "sys_data_rule",
            &rule_id.to_string(),
            &removed,
            operator_user_id,
            operator_name,
        )
        .await?;
        txn.commit().await?;
        Ok(())
    }

    /// 读取指定角色集的启用规则（租户域隔离：operator_tid!=0 时仅本租户规则）
    async fn rules_for_roles(
        &self,
        ctx: &DataRuleContext,
        role_ids: &[i64],
    ) -> Result<Vec<sys_data_rule::Model>, ServiceError> {
        if role_ids.is_empty() {
            return Ok(vec![]);
        }
        let bindings = sys_role_data_rule::Entity::find()
            .filter(sys_role_data_rule::Column::RoleId.is_in(role_ids.to_vec()))
            .all(self.db.as_ref())
            .await?;
        let rule_ids: Vec<i64> = bindings.iter().map(|b| b.rule_id).collect();
        if rule_ids.is_empty() {
            return Ok(vec![]);
        }
        let mut sel = sys_data_rule::Entity::find()
            .filter(sys_data_rule::Column::RuleId.is_in(rule_ids))
            .filter(sys_data_rule::Column::Status.eq("0"))
            .filter(sys_data_rule::Column::DelFlag.eq("0"));
        if ctx.tenant_id != 0 {
            sel = sel.filter(sys_data_rule::Column::TenantId.eq(ctx.tenant_id));
        }
        Ok(sel.all(self.db.as_ref()).await?)
    }

    /// 求值目标表在当前角色集下的启用规则（**结构化**，供 Condition 与 AI 文本 SQL 共用）。
    ///
    /// 跳过无法求值的规则（`current_dept` 无部门、`current_dept_children` 空子树、
    /// `like` 非 fixed/空值、空 `in` 列表、未知操作符/值类型）——与既有 `build_conditions`
    /// 的 b185/b560 口径逐条一致，避免两处严格度漂移。
    pub async fn evaluate_rules_for_table(
        &self,
        ctx: &DataRuleContext,
        table_name: &str,
        role_ids: &[i64],
    ) -> Result<Vec<EvaluatedRule>, ServiceError> {
        let rules = self.rules_for_roles(ctx, role_ids).await?;
        let mut out = Vec::new();
        for r in rules.into_iter().filter(|r| r.table_name == table_name) {
            if let Some(ev) = Self::evaluate_rule(ctx, &r) {
                out.push(ev);
            }
        }
        Ok(out)
    }

    /// 单条规则求值（纯函数；跳过不可求值规则返回 None）
    fn evaluate_rule(ctx: &DataRuleContext, r: &sys_data_rule::Model) -> Option<EvaluatedRule> {
        // b560：current_dept_children 必须走真正的动态子树 IN 求值，只允许 in 语义；
        // 空子树/标量动态值无法求值时跳过（不放宽也不收紧）。
        if r.op == "in" {
            if r.value_type == "current_dept_children" {
                if ctx.dept_children.is_empty() {
                    return None;
                }
                return Some(EvaluatedRule {
                    field_name: r.field_name.clone(),
                    op: "in".into(),
                    operand: RuleOperand::NumberList(ctx.dept_children.clone()),
                });
            }
            // 与旧实现一致：in 分支从 rule_value 拆列表（写入校验只允许 fixed/dept_children；
            // 存量非 fixed 脏规则沿用按 rule_value 字面量拆分，不静默放全表）。
            let raw = r.rule_value.clone().unwrap_or_default();
            let items: Vec<String> = raw
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if items.is_empty() {
                return None;
            }
            return Some(EvaluatedRule {
                field_name: r.field_name.clone(),
                op: "in".into(),
                operand: RuleOperand::TextList(items),
            });
        }

        // 标量 / like 路径
        let value = match r.value_type.as_str() {
            "fixed" => {
                let v = r.rule_value.clone().unwrap_or_default();
                if r.op == "like" {
                    if v.trim().is_empty() {
                        return None;
                    }
                    // b185：like 模式串只允许 fixed 且非空；其它值类型没有输入框，
                    // 硬拼 `%` 会匹配全表。通配符包装留在 `build_conditions` 调用点，
                    // 保持 b74 B2 形状锁能审计该 like 站点（白名单登记同源）。
                    return Some(EvaluatedRule {
                        field_name: r.field_name.clone(),
                        op: "like".into(),
                        operand: RuleOperand::Text(v),
                    });
                }
                match v.parse::<i64>() {
                    Ok(n) => RuleOperand::Number(n),
                    Err(_) => RuleOperand::Text(v),
                }
            }
            "current_user" => {
                if r.op == "like" {
                    return None;
                }
                RuleOperand::Number(ctx.user_id)
            }
            "current_dept" => {
                if r.op == "like" {
                    return None;
                }
                RuleOperand::Number(ctx.dept_id?)
            }
            "current_tenant" => {
                if r.op == "like" {
                    return None;
                }
                RuleOperand::Number(ctx.tenant_id)
            }
            _ => return None,
        };

        if !matches!(r.op.as_str(), "eq" | "ne" | "gt" | "lt" | "ge" | "le") {
            return None;
        }
        Some(EvaluatedRule {
            field_name: r.field_name.clone(),
            op: r.op.clone(),
            operand: value,
        })
    }

    /// 求值：按目标表返回附加 Condition（多规则 OR 合并）。
    ///
    /// **返回 None = 无适用规则（调用方不得 and_where）**——空 Condition::any()
    /// 在 sea-orm 中编译为恒假谓词，误用会将数据面清空（fail-open 不可接受）。
    ///
    /// 调用方将其 `and_where(condition)` 进业务查询——**与 data_scope（部门维度）是
    /// 叠加关系（AND）**：data_scope 决定"看哪些部门"，规则引擎决定"行值满足什么业务条件"。
    pub async fn build_conditions(
        &self,
        ctx: &DataRuleContext,
        table_name: &str,
        role_ids: &[i64],
    ) -> Result<Option<Condition>, ServiceError> {
        use sea_orm::sea_query::Alias;
        use sea_orm::sea_query::Expr;
        use sea_orm::sea_query::ExprTrait;
        let evaluated = self
            .evaluate_rules_for_table(ctx, table_name, role_ids)
            .await?;
        if evaluated.is_empty() {
            return Ok(None);
        }
        let mut cond = Condition::any();
        for r in evaluated {
            let field_expr = Expr::col((Alias::new(table_name), Alias::new(&r.field_name)));
            let single = match (r.op.as_str(), r.operand) {
                ("eq", RuleOperand::Number(v)) => field_expr.eq(Expr::value(v)),
                ("eq", RuleOperand::Text(v)) => field_expr.eq(Expr::value(v)),
                ("ne", RuleOperand::Number(v)) => field_expr.ne(Expr::value(v)),
                ("ne", RuleOperand::Text(v)) => field_expr.ne(Expr::value(v)),
                ("gt", RuleOperand::Number(v)) => field_expr.gt(Expr::value(v)),
                ("gt", RuleOperand::Text(v)) => field_expr.gt(Expr::value(v)),
                ("lt", RuleOperand::Number(v)) => field_expr.lt(Expr::value(v)),
                ("lt", RuleOperand::Text(v)) => field_expr.lt(Expr::value(v)),
                ("ge", RuleOperand::Number(v)) => field_expr.gte(Expr::value(v)),
                ("ge", RuleOperand::Text(v)) => field_expr.gte(Expr::value(v)),
                ("le", RuleOperand::Number(v)) => field_expr.lte(Expr::value(v)),
                ("le", RuleOperand::Text(v)) => field_expr.lte(Expr::value(v)),
                ("like", RuleOperand::Text(v)) => field_expr.like(format!("%{v}%")),
                ("in", RuleOperand::NumberList(v)) => field_expr.is_in(v),
                ("in", RuleOperand::TextList(v)) => field_expr.is_in(v),
                _ => continue,
            };
            cond = cond.add(single);
        }
        Ok(Some(cond))
    }
}

/// 单元测试：录入校验与求值纯逻辑
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_rejects_bad_identifier() {
        let base = |table: &str, field: &str| DataRuleDto {
            rule_id: None,
            rule_name: "t".into(),
            table_name: table.into(),
            field_name: field.into(),
            op: "eq".into(),
            value_type: "current_user".into(),
            rule_value: None,
            status: None,
            role_ids: None,
        };
        assert!(DataRuleService::validate_dto(&base("sys_user", "create_by")).is_ok());
        assert!(
            DataRuleService::validate_dto(&base("_audit", "_id")).is_ok(),
            "后端 is_valid_identifier 允许下划线开头（只拒绝数字开头），前端表单必须同口径"
        );
        assert!(
            DataRuleService::validate_dto(&base("sys_user; DROP TABLE x", "create_by")).is_err()
        );
        assert!(DataRuleService::validate_dto(&base("SysUser", "create_by")).is_err());
        assert!(DataRuleService::validate_dto(&base("sys_user", "a b")).is_err());
        assert!(DataRuleService::validate_dto(&base("1user", "create_by")).is_err());
    }

    #[test]
    fn validate_rejects_bad_op_and_value_type() {
        let dto = |op: &str, vt: &str, rv: Option<&str>| DataRuleDto {
            rule_id: None,
            rule_name: "t".into(),
            table_name: "sys_user".into(),
            field_name: "create_by".into(),
            op: op.into(),
            value_type: vt.into(),
            rule_value: rv.map(|s| s.into()),
            status: None,
            role_ids: None,
        };
        assert!(DataRuleService::validate_dto(&dto("eq", "fixed", Some("1"))).is_ok());
        assert!(DataRuleService::validate_dto(&dto("union", "fixed", Some("1"))).is_err());
        assert!(DataRuleService::validate_dto(&dto("eq", "magic", Some("1"))).is_err());
        assert!(DataRuleService::validate_dto(&dto("eq", "fixed", None)).is_err());
    }

    /// op=in 必须有非空值列表（历史缺陷：校验误写成 value_type=="in"，永不触发，
    /// 规则可在 op=in 且无值时落库，求值期被静默跳过 → 数据面口径漂移）。
    /// b560：current_dept_children 的 in 列表来自当前用户部门子树，不要求 rule_value；
    /// 标量动态值类型（current_user/current_dept/current_tenant）不得搭配 in。
    #[test]
    fn validate_in_op_requires_value_list() {
        let dto = |op: &str, vt: &str, rv: Option<&str>| DataRuleDto {
            rule_id: None,
            rule_name: "t".into(),
            table_name: "sys_user".into(),
            field_name: "create_by".into(),
            op: op.into(),
            value_type: vt.into(),
            rule_value: rv.map(|s| s.into()),
            status: None,
            role_ids: None,
        };
        // 标量动态类型 + in：即使带值也拒绝（求值期原本会忽略 value_type，按字面量匹配）
        assert!(DataRuleService::validate_dto(&dto("in", "current_tenant", None)).is_err());
        assert!(DataRuleService::validate_dto(&dto("in", "current_tenant", Some("1,2"))).is_err());
        assert!(DataRuleService::validate_dto(&dto("in", "current_user", Some("1,2"))).is_err());
        // in + fixed + 空值/空白值 → 拒绝
        assert!(DataRuleService::validate_dto(&dto("in", "fixed", None)).is_err());
        assert!(DataRuleService::validate_dto(&dto("in", "fixed", Some("   "))).is_err());
        // in + fixed + 有值 → 通过
        assert!(DataRuleService::validate_dto(&dto("in", "fixed", Some("1,2,3"))).is_ok());
        // in + current_dept_children 无需 rule_value（动态子树 IN），合法
        assert!(DataRuleService::validate_dto(&dto("in", "current_dept_children", None)).is_ok());
        // 非 in 操作符不受此约束（current_tenant 无值仍合法）
        assert!(DataRuleService::validate_dto(&dto("eq", "current_tenant", None)).is_ok());
    }

    /// b560：current_dept_children 是部门子树 IN 语义，只允许 op=in；其余操作符
    /// 会在求值期把 Vec 值交给标量比较生成非法 SQL。
    #[test]
    fn validate_current_dept_children_requires_in_operator() {
        let dto = |op: &str| DataRuleDto {
            rule_id: None,
            rule_name: "t".into(),
            table_name: "sys_user".into(),
            field_name: "dept_id".into(),
            op: op.into(),
            value_type: "current_dept_children".into(),
            rule_value: None,
            status: None,
            role_ids: None,
        };
        for bad_op in ["eq", "ne", "gt", "lt", "ge", "le", "like"] {
            let err = DataRuleService::validate_dto(&dto(bad_op))
                .expect_err("current_dept_children 非 in 操作符必须拒绝");
            assert_eq!(err.code, 400);
        }
        assert!(DataRuleService::validate_dto(&dto("in")).is_ok());
    }

    /// b560：current_dept_children 求值必须真正按当前用户部门子树做 IN 过滤，
    /// 不能读取 rule_value 字面量，也不能生成非法 SQL。
    #[tokio::test]
    async fn current_dept_children_condition_filters_by_subtree() {
        use crate::entity::sys_user;
        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let svc = DataRuleService::new(Arc::new(db.clone()));
        sys_data_rule::ActiveModel {
            rule_id: Set(9101),
            rule_name: Set("b560子树规则".into()),
            table_name: Set("sys_user".into()),
            field_name: Set("dept_id".into()),
            op: Set("in".into()),
            value_type: Set("current_dept_children".into()),
            rule_value: Set(None),
            status: Set("0".into()),
            tenant_id: Set(1),
            del_flag: Set(Some("0".into())),
            ..Default::default()
        }
        .insert(&db)
        .await
        .expect("插入规则");
        sys_role_data_rule::ActiveModel {
            role_id: Set(771),
            rule_id: Set(9101),
        }
        .insert(&db)
        .await
        .expect("插入角色绑定");
        for (uid, dept) in [(560001, 10), (560002, 11), (560003, 20), (560004, 10)] {
            sys_user::ActiveModel {
                user_id: Set(uid),
                user_name: Set(format!("b560_user_{uid}")),
                nick_name: Set(format!("b560-{uid}")),
                tenant_id: Set(1),
                dept_id: Set(Some(dept)),
                status: Set(Some("0".into())),
                del_flag: Set(Some("0".into())),
                ..Default::default()
            }
            .insert(&db)
            .await
            .expect("插入用户");
        }
        let ctx = DataRuleContext {
            tenant_id: 1,
            user_id: 99,
            dept_id: Some(10),
            dept_children: vec![10, 11],
        };
        let cond = svc
            .build_conditions(&ctx, "sys_user", &[771])
            .await
            .expect("求值")
            .expect("应产出条件");
        let mut ids: Vec<i64> = sys_user::Entity::find()
            .filter(cond)
            .all(&db)
            .await
            .expect("执行子树条件查询")
            .into_iter()
            .map(|u| u.user_id)
            .collect();
        ids.sort_unstable();
        assert_eq!(
            ids,
            vec![560001, 560002, 560004],
            "只应匹配 dept_children=[10,11] 内的用户"
        );
    }

    /// b560：编辑未传 status 时保留原状态；已软删规则不得被编辑/再次删除（404）。
    #[tokio::test]
    async fn edit_preserves_status_when_omitted_and_rejects_deleted_rule() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let svc = DataRuleService::new(Arc::new(db.clone()));
        let create = DataRuleDto {
            rule_id: None,
            rule_name: "b560规则".into(),
            table_name: "sys_user".into(),
            field_name: "create_by".into(),
            op: "eq".into(),
            value_type: "fixed".into(),
            rule_value: Some("1".into()),
            status: Some("1".into()),
            role_ids: None,
        };
        let id = svc.save(create, 0, "b560_tester").await.expect("新建规则");
        let update = |rule_name: &str| DataRuleDto {
            rule_id: Some(id),
            rule_name: rule_name.into(),
            table_name: "sys_user".into(),
            field_name: "create_by".into(),
            op: "eq".into(),
            value_type: "fixed".into(),
            rule_value: Some("1".into()),
            status: None,
            role_ids: None,
        };
        svc.save(update("b560规则改名"), 0, "b560_tester")
            .await
            .expect("编辑规则");
        let row = sys_data_rule::Entity::find_by_id(id)
            .one(&db)
            .await
            .expect("查询规则")
            .expect("规则存在");
        assert_eq!(row.rule_name, "b560规则改名");
        assert_eq!(row.status, "1", "未传 status 不得把停用规则重置为启用");

        svc.remove(id, 0, None, Some("b560_tester"))
            .await
            .expect("软删规则");
        let edit_err = svc
            .save(update("b560规则改名后编辑"), 0, "b560_tester")
            .await
            .expect_err("已软删规则不得编辑");
        assert_eq!(edit_err.code, 404);
        let remove_err = svc
            .remove(id, 0, None, Some("b560_tester"))
            .await
            .expect_err("已软删规则不得再次删除");
        assert_eq!(remove_err.code, 404);
    }

    /// b185：op=like 只接受 fixed 值类型——非 fixed（无 rule_value）在求值期会退化成
    /// LIKE '%%' 匹配全部行，OR 合并下放宽整批数据面。写入侧必须 fail-closed。
    #[test]
    fn validate_like_requires_fixed_value_type() {
        let dto = |op: &str, vt: &str, rv: Option<&str>| DataRuleDto {
            rule_id: None,
            rule_name: "t".into(),
            table_name: "sys_user".into(),
            field_name: "user_name".into(),
            op: op.into(),
            value_type: vt.into(),
            rule_value: rv.map(|s| s.into()),
            status: None,
            role_ids: None,
        };
        // like + fixed + 非空：合法
        assert!(DataRuleService::validate_dto(&dto("like", "fixed", Some("admin"))).is_ok());
        // like + 非fixed（即便带 rule_value 也拒绝：前端不展示输入框，语义无意义且易退化成全匹配）
        for vt in [
            "current_user",
            "current_dept",
            "current_dept_children",
            "current_tenant",
        ] {
            let err = DataRuleService::validate_dto(&dto("like", vt, None))
                .expect_err("like + 非fixed 必须拒绝");
            assert_eq!(err.code, 400);
        }
        // like + fixed + 空值：由 fixed_value_required 拦（不是误判成 like_requires_fixed）
        let empty = DataRuleService::validate_dto(&dto("like", "fixed", None))
            .expect_err("like + fixed + 空值必须拒绝");
        assert_eq!(empty.code, 400);
        // 非 like 操作符不受此约束：eq + current_tenant 无值仍合法
        assert!(DataRuleService::validate_dto(&dto("eq", "current_tenant", None)).is_ok());
    }

    /// 批七十四 B2：`rule_value` 长度上限 500 **字符**（不是字节）。
    ///
    /// 求值期会把它拼成 `LIKE '%<值>%'` 打在无索引列上——一次保存换来每次查询的
    /// CPU 消耗，故必须有上限；但 `op=like` 的规则值允许含管理员有意写的 `%`，
    /// 不能走 `like_escape` 的 100 字符兜底（那等于砍掉 like 规则能力）。
    /// 判据取 `chars().count()`：中文规则值按字计，既不过严（按字节会把 167 个汉字
    /// 当超限拒绝）也不放松（按字节可塞 500 个多字节字符）。
    /// 批七十四 B2：`rule_value` 必须有长度上限（`RULE_VALUE_MAX` **字符**，不是字节）。
    ///
    /// 求值期会把它拼成 `LIKE '%<值>%'` 打在无索引列上——一次保存换来每次查询的 CPU
    /// 消耗，故必须有上限；但 `op=like` 的规则值允许含管理员有意写的 `%`，不能走
    /// `like_escape` 的 100 字符兜底（那等于砍掉 like 规则能力）。
    /// 判据取 `chars().count()`：按字节会把 167 个汉字当超限拒掉（过严），
    /// 又能塞进 500 个多字节字符（过松）。
    #[test]
    fn validate_rule_value_length_bound() {
        let dto = |rv: String| DataRuleDto {
            rule_id: None,
            rule_name: "t".into(),
            table_name: "sys_user".into(),
            field_name: "create_by".into(),
            op: "like".into(),
            value_type: "fixed".into(),
            rule_value: Some(rv),
            status: None,
            role_ids: None,
        };
        // 上界内侧：恰好等于上限必须放行（防"为安全把合法值也挡掉"）
        assert!(DataRuleService::validate_dto(&dto("x".repeat(RULE_VALUE_MAX))).is_ok());
        // 越界 1 个字符即拒（上限是硬闸，不是量级提醒）
        assert!(DataRuleService::validate_dto(&dto("x".repeat(RULE_VALUE_MAX + 1))).is_err());
        // 按字符而非字节：满额汉字合法、再多 1 个字非法
        let cn = "规则".repeat(RULE_VALUE_MAX / 2);
        assert_eq!(cn.chars().count(), RULE_VALUE_MAX);
        assert!(
            cn.len() > RULE_VALUE_MAX,
            "本用例必须是多字节串，才能证明判据按字符计"
        );
        assert!(DataRuleService::validate_dto(&dto(cn.clone())).is_ok());
        assert!(DataRuleService::validate_dto(&dto(format!("{cn}尾"))).is_err());
        // 错误键与状态码：400 + 专用键（不得回落成泛化"参数校验失败"）
        let err = DataRuleService::validate_dto(&dto("x".repeat(RULE_VALUE_MAX + 1)))
            .expect_err("越界必须拒绝");
        assert_eq!(err.code, 400);
        // 上限数字必须与两份文案同源：改了常量没改 yml = "提示说 500、实际放行 600"（C.7）
        // 同时运行期消息必须**逐字等于**其中一份文案——否则"两边都是 translation missing"
        // 也能让 `assert_eq!(err.message, tr!(...))` 恒真（虚锁，本批 §一.16 同款教训）。
        let mut texts: Vec<String> = Vec::new();
        for f in ["locales/zh-CN.yml", "locales/en-US.yml"] {
            let text = std::fs::read_to_string(f).expect("语言文件应存在");
            let line = text
                .lines()
                .find(|l| l.trim_start().starts_with("value_too_long:"))
                .unwrap_or_else(|| panic!("{f} 缺 error.dataRule.value_too_long 键"));
            assert!(
                line.contains(&RULE_VALUE_MAX.to_string()),
                "{f} 文案里的上限与代码常量 {RULE_VALUE_MAX} 不一致: {line}"
            );
            texts.push(
                line.split_once(':')
                    .map(|x| x.1)
                    .unwrap_or("")
                    .trim()
                    .trim_matches('"')
                    .to_string(),
            );
        }
        assert!(
            texts.contains(&err.message),
            "运行期消息未逐字命中任何一份文案（键可能未被 rust_i18n 解析）: {:?} vs {texts:?}",
            err.message
        );
    }

    /// b463 形状锁：`sys_data_rule` 的**每一个写方法**都必须留审计痕迹，且同事务。
    ///
    /// 立的案（真机取证）：这张表定义「某个角色能看**哪些行**」——
    /// `table_name` + `field_name` + `op` + `rule_value` 会被 `build_conditions`
    /// 求值成附加到业务查询上的谓词。改它一行 = **直接改数据可见范围**：
    ///
    /// - `rule_value` 从 `current_user` 改成 `current_tenant` ⇒
    ///   该角色从"只看自己创建的"变成"看整个租户的"（**越权可见**）；
    /// - `op` 从 `eq` 改成 `like` 并配 `%` ⇒ 谓词退化到近乎恒真；
    /// - `status` 置非 `'0'` ⇒ `rules_for_roles` 过滤掉它，数据面**放宽**；
    /// - `remove` ⇒ 软删 + 清绑定，同样放宽。
    ///
    /// 而这张表此前**零 audit_**。数据越权事件的复盘第一问是
    /// "这个角色的可见范围是什么时候被放开的、谁改的"。
    #[test]
    fn every_data_rule_write_audits_inside_its_transaction() {
        let raw = include_str!("data_rule_service.rs");
        let prod = match raw.find("\n#[cfg(test)]\nmod tests {") {
            Some(i) => &raw[..i],
            None => raw,
        };

        // ⚠ `save` 是**多分支**方法（新建 / 更新各一次审计）。
        // 首版只判"方法体内是否出现 audit_*"，删掉其中一个分支仍绿 —— 见下方
        // MULTI_BRANCH 的精确计数。这类"存在性判据对多分支方法失明"是结构性缺陷，
        // 靠变异才暴露（M1/M2 都报绿）。
        const WRITE_METHODS: &[&str] = &["save", "remove"];
        /// 方法名 → 该方法体内**必须各自出现**的审计调用
        const MULTI_BRANCH: &[(&str, &[&str])] = &[
            ("save", &["audit_insert(", "audit_update("]),
            ("remove", &["audit_delete("]),
        ];

        let mut checked = 0usize;
        let mut missing: Vec<String> = Vec::new();
        for name in WRITE_METHODS {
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

            if !body.contains("audit_insert(")
                && !body.contains("audit_update(")
                && !body.contains("audit_delete(")
            {
                missing.push(format!(
                    "{name}: 数据权限规则写方法没有调用 audit_*（可见范围变更无人归因）"
                ));
                continue;
            }
            // save / remove 都用 `self.db.begin()`（手动式），两种形态都认
            let tx_at = body
                .find("transaction::<")
                .or_else(|| body.find(".begin()"));
            let Some(tx_at) = tx_at else {
                missing.push(format!(
                    "{name}: 有审计但**不在事务内**（audit 失败时规则变更已提交）"
                ));
                continue;
            };
            let audit_at = ["audit_insert(", "audit_update(", "audit_delete("]
                .iter()
                .filter_map(|m| body.find(m))
                .min()
                .unwrap_or(usize::MAX);
            if audit_at < tx_at {
                missing.push(format!(
                    "{name}: audit_* 出现在 begin()/transaction( 之前——它会在**事务外**执行"
                ));
            }
        }

        // 多分支精确计数：每个方法体内**每一个**登记的审计调用都必须出现。
        // 这条是 M1/M2 报绿之后的修法 —— "存在性"判据看不见"少了一个分支"。
        let mut branch_missing: Vec<String> = Vec::new();
        for (name, expected_calls) in MULTI_BRANCH {
            let needle = format!(" async fn {name}(");
            let Some(at) = prod.find(&needle) else {
                continue; // 上面已记过"找不到该方法"
            };
            let rest = &prod[at + needle.len()..];
            let end = ["\n    pub async fn ", "\n    async fn ", "\n    fn "]
                .iter()
                .filter_map(|m| rest.find(m))
                .min()
                .unwrap_or(rest.len());
            let body = &rest[..end];
            for call in *expected_calls {
                if !body.contains(call) {
                    branch_missing.push(format!("{name}: 缺少 {call}（该分支的变更无人归因）"));
                }
            }
        }

        assert!(
            checked >= 2,
            "采集面塌陷：只扫到 {checked} 个写方法（本项目实有 2 个）——不是「全部合规」"
        );
        assert!(
            branch_missing.is_empty(),
            "多分支写方法的每个分支都必须留痕：\n{}",
            branch_missing.join("\n")
        );
        assert!(
            missing.is_empty(),
            "数据权限规则写方法必须同事务留痕：\n{}",
            missing.join("\n")
        );
    }

    /// b565 形状锁：编辑与删除都必须走 update_time 快照 CAS + del_flag='0' + 影响行数校验，
    /// 防止并发双删重复写 DELETE 审计、编辑把已删规则重新绑定角色或覆盖先行变更。
    #[test]
    fn edit_and_remove_guard_affected_rows_and_concurrent_writes() {
        let raw = include_str!("data_rule_service.rs");
        let prod = match raw.find("\n#[cfg(test)]\nmod tests {") {
            Some(i) => &raw[..i],
            None => raw,
        };
        let save_at = prod.find("pub async fn save(").expect("save 必须存在");
        let save_end = prod[save_at..]
            .find("\n    async fn ensure_role_ids_tenant_allowed(")
            .expect("save 边界必须存在")
            + save_at;
        let save = &prod[save_at..save_end];
        assert!(
            save.contains("let snapshot_update_time = existing.update_time;")
                && save.contains("UpdateTime.eq(t)")
                && save.contains("UpdateTime.is_null()"),
            "编辑必须用 update_time 快照 CAS（含存量 NULL 形态）拦截并发写"
        );
        assert!(
            save.contains("DelFlag.eq(\"0\")")
                && save.contains("changed.rows_affected != 1")
                && save.contains("error.dataRule.conflict"),
            "编辑落库必须限定存活行、校验影响行数并在竞态时返回 409"
        );
        assert!(
            !save.contains("am.update(&txn)"),
            "禁回退：按主键无条件写会在并发删除后改写已删行并重新绑定角色"
        );
        let rem_at = prod.find("pub async fn remove(").expect("remove 必须存在");
        let rem_end = prod[rem_at..]
            .find("\n    async fn rules_for_roles(")
            .expect("remove 边界必须存在")
            + rem_at;
        let rem = &prod[rem_at..rem_end];
        assert!(
            rem.contains("let snapshot_update_time = existing.update_time;")
                && rem.contains("UpdateTime.eq(t)")
                && rem.contains("UpdateTime.is_null()")
                && rem.contains("DelFlag.eq(\"0\")"),
            "删除必须在事务内读行并以 update_time 快照 + 存活条件写"
        );
        assert!(
            rem.contains("changed.rows_affected != 1")
                && rem.contains("error.dataRule.conflict")
                && rem.contains("error.dataRule.not_found"),
            "删除影响行数不足必须区分已删 404 与并发改 409，并回滚不写审计"
        );
        assert!(
            !rem.contains("am.update(&txn)"),
            "禁回退：无条件主键更新会让并发双删各写一条 DELETE 审计"
        );
    }

    /// b565 真迁移库回归：并发双删最终只留一条 DELETE 审计，第二次删除返回 404。
    #[tokio::test]
    async fn remove_writes_single_delete_audit_under_repeat_delete() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let svc = DataRuleService::new(Arc::new(db.clone()));
        let id = svc
            .save(
                DataRuleDto {
                    rule_id: None,
                    rule_name: "b565规则".into(),
                    table_name: "sys_user".into(),
                    field_name: "create_by".into(),
                    op: "eq".into(),
                    value_type: "fixed".into(),
                    rule_value: Some("1".into()),
                    status: Some("0".into()),
                    role_ids: None,
                },
                0,
                "b565_tester",
            )
            .await
            .expect("新建规则");
        svc.remove(id, 0, None, Some("b565_tester"))
            .await
            .expect("首次删除成功");
        let second = svc
            .remove(id, 0, None, Some("b565_tester"))
            .await
            .expect_err("重复删除必须 404");
        assert_eq!(second.code, 404, "重复删除不得静默成功");
        let deletes = crate::entity::sys_audit_change::Entity::find()
            .filter(crate::entity::sys_audit_change::Column::TableName.eq("sys_data_rule"))
            .filter(crate::entity::sys_audit_change::Column::RowPk.eq(id.to_string()))
            .filter(
                crate::entity::sys_audit_change::Column::Action
                    .eq(crate::service::sys_audit_change_service::ACTION_DELETE),
            )
            .count(&db)
            .await
            .expect("统计 DELETE 审计");
        assert_eq!(deletes, 1, "一条规则只能留下一条 DELETE 审计");
    }

    /// b463 反向断言：数据权限规则的**语义字段不得脱敏**。
    ///
    /// 按 AGENTS 第 21 条（b462 立）：**脱敏的对象是「能当凭证用的材料」，
    /// 不是「敏感的业务参数」**。若把 `rule_value` / `op` / `table_name` /
    /// `field_name` 加进脱敏清单，审计会变成
    /// "记录了有人改过数据权限规则，但说不出改成了什么"——**比不留痕更误导**。
    ///
    /// 规则语义本身就是审计要记录的内容：
    /// - `ruleValue: "current_user"` vs `"current_tenant"` 是**完全不同的可见范围**；
    /// - `op: "eq"` vs `"like"` 决定谓词是精确还是模糊。
    #[test]
    fn data_rule_semantic_fields_must_stay_visible_in_audit() {
        let marks = include_str!("sys_audit_change_service.rs");
        let start = marks
            .find("const SENSITIVE_KEY_MARKS")
            .expect("脱敏清单常量必须存在");
        let end = marks[start..].find("];").unwrap_or(marks.len() - start) + start;
        let block = marks[start..end].to_ascii_lowercase();

        for field in [
            "rule_value",
            "rulevalue",
            "table_name",
            "tablename",
            "field_name",
            "fieldname",
        ] {
            assert!(
                !block.contains(field),
                "规则语义字段 {field} 不得进脱敏清单：审计必须答得出可见范围被改成了什么"
            );
        }
    }
}
