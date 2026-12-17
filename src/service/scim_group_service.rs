// stepby-axum/src/service/scim_group_service.rs
//! v5-D12 Group：SCIM 2.0 Group 资源 + 双映射联动引擎（RFC 7644 §4.2）。
//!
//! 拍板方案（福哥 2026-09-24，方案一全做）：
//! - **A 组→角色集合映射**（mapping_type='role'，默认）：组绑定一组角色
//!   （sys_scim_group_binding，target_id=role_id），成员变更自动联动
//!   sys_user_role 授权增删，来源标记 source='scim:{group_id}'——与管理员
//!   手授（source='admin'）两个事实源分离，消除回写抖动。
//! - **B 组→兼职部门同步**（mapping_type='dept'）：组绑定一个部门
//!   （target_id=dept_id），成员变更联动 sys_user_dept 兼职记录
//!   （source='scim:{group_id}'）。主部门永远人工管理（IdP 不决定主部门）。
//!
//! 生命周期语义（§23 §3 + §24 第二轮核查补充）：
//! 1. **成员 diff 幂等**：PUT/replace members 全量 diff；重放同一列表零副作用
//!    （授权行存在且 source 相同 → 跳过）。
//! 2. **组删除**：软删组 + 物理清成员/绑定 + 撤销**仅 source='scim:{gid}'**
//!    的授权与兼职记录（管理员手授的不动）。
//! 3. **用户 deprovision**：清理该用户全部组成员记录 + 撤 scim 来源授权/兼职。
//! 4. **组 rename 无影响**：绑定按 group_id 持久化，displayName 纯展示字段。
//! 5. **mapping_type 变更前置**：必须先清空绑定（服务层强制），防 target 语义混淆。
//! 6. **授权优先级**：目标行已存在（admin 或其它组来源）→ 不覆盖不重复插入；
//!    撤销只删本组 source 行。

use crate::entity::sys_scim_group::{
    ActiveModel as GroupAM, Column as GroupCol, Entity as ScimGroup, Model as GroupModel,
};
use crate::entity::sys_scim_group_binding::{
    ActiveModel as BindingAM, Column as BindingCol, Entity as GroupBinding,
};
use crate::entity::sys_scim_group_member::{
    ActiveModel as MemberAM, Column as MemberCol, Entity as GroupMember,
};
use crate::entity::sys_user;
use crate::entity::sys_user_dept::{
    ActiveModel as UserDeptAM, Column as UserDeptCol, Entity as SysUserDept,
};
use crate::entity::sys_user_role::{
    ActiveModel as UserRoleAM, Column as UserRoleCol, Entity as SysUserRole,
};
use crate::service::scim_service::{ScimError, scim_db_error};
use crate::shared_store::SharedStore;
use sea_orm::sea_query::{Expr, ExprTrait};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseBackend, DatabaseConnection,
    DatabaseTransaction, EntityTrait, PaginatorTrait, QueryFilter, QueryOrder, QuerySelect, Select,
    Set, TransactionTrait, Value,
};
use std::collections::HashMap;
use std::sync::Arc;

const SCIM_GROUP_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
pub const MAPPING_ROLE: &str = "role";
pub const MAPPING_DEPT: &str = "dept";
/// b580：组行并发写落败时的统一冲突文案（SCIM 与管理端共用 409 语义）。
const GROUP_WRITE_CONFLICT_MSG: &str = "组信息已被其他操作修改，请刷新后重试";
const GROUP_NOT_FOUND_MSG: &str = "Group not found";

/// source 标记格式：'scim:{group_id}'
fn scim_source(group_id: i64) -> String {
    format!("scim:{group_id}")
}

/// SCIM Group 资源（响应体，RFC 7644 §4.2）
#[derive(Debug, serde::Serialize)]
pub struct ScimGroupResource {
    pub schemas: Vec<String>,
    pub id: String,
    #[serde(rename = "externalId", skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    #[serde(rename = "displayName")]
    pub display_name: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<ScimGroupMemberRef>,
    pub meta: crate::service::scim_service::ScimMeta,
}

#[derive(Debug, serde::Serialize)]
pub struct ScimGroupMemberRef {
    pub value: String,
    #[serde(rename = "$ref", skip_serializing_if = "String::is_empty")]
    pub ref_: String,
    #[serde(rename = "display", skip_serializing_if = "Option::is_none")]
    pub display: Option<String>,
}

/// SCIM Group ListResponse 信封（resources 与 Users 列表类型不同，独立结构）
#[derive(Debug, serde::Serialize)]
pub struct ScimGroupListResponse {
    pub schemas: Vec<String>,
    #[serde(rename = "totalResults")]
    pub total_results: u64,
    #[serde(rename = "startIndex")]
    pub start_index: u64,
    #[serde(rename = "itemsPerPage")]
    pub items_per_page: u64,
    #[serde(rename = "Resources")]
    pub resources: Vec<ScimGroupResource>,
}

/// 管理端：组详情出参
#[derive(Debug, serde::Serialize, ts_rs::TS, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
#[ts(
    export,
    export_to = "ScimGroupAdminDetail.ts",
    rename_all = "camelCase"
)]
#[schema(as = ScimGroupAdminDetail)]
pub struct ScimGroupAdminDetail {
    pub group_id: i64,
    pub display_name: String,
    pub external_id: Option<String>,
    pub mapping_type: String,
    /// 成员（只读——权威在 IdP）
    pub members: Vec<ScimGroupAdminMember>,
    /// 绑定目标 id 列表（role→role_id / dept→dept_id，按 mapping_type 语义）
    pub binding_target_ids: Vec<i64>,
    pub create_time: Option<String>,
}

#[derive(Debug, serde::Serialize, ts_rs::TS, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
#[ts(
    export,
    export_to = "ScimGroupAdminMember.ts",
    rename_all = "camelCase"
)]
#[schema(as = ScimGroupAdminMember)]
pub struct ScimGroupAdminMember {
    pub user_id: i64,
    pub user_name: String,
    pub nick_name: String,
}

pub struct ScimGroupService {
    db: DatabaseConnection,
    /// v5-N2 Phase 3：SCIM 凭据归属租户。该凭据 provisioning 出的组归属此租户，
    /// 读路径亦按此租户过滤（0 = 平台租户，读不过滤 + 写归属平台 0）。
    tenant_id: i64,
    /// b331：`perm:user:*` 失效通道。SCIM 组的成员/绑定变更会改写 `sys_user_role` /
    /// `sys_user_dept`（经 grant_member_targets / revoke_member / teardown_group），
    /// 而权限缓存 `PermCacheValue` 内含 roles+permissions、TTL 300s——撤权后不失效
    /// 会让被移出组的用户在最长 5 分钟内仍持旧权限。失效走 `common::perm_cache`
    /// 的唯一实现（全量 SCAN+DEL、失败 WARN 不阻断），与菜单/角色/租户三条路径同源。
    store: Arc<dyn SharedStore>,
}

impl ScimGroupService {
    pub fn new(db: DatabaseConnection, tenant_id: i64, store: Arc<dyn SharedStore>) -> Self {
        Self {
            db,
            tenant_id,
            store,
        }
    }

    /// b338：SCIM 组同步会写 `sys_user_role`，必须与角色/菜单/岗位删除共用同一把 RBAC 闸。
    /// 外部协议只认 SCIM 状态码，故把 ServiceError 折成 429（可重试）/ 503（fail-closed）。
    async fn lock_rbac_bind(
        &self,
    ) -> Result<crate::common::held_lock::HeldLock<dyn crate::shared_store::SharedStore>, ScimError>
    {
        crate::common::write_guard::acquire_rbac_bind(&self.store)
            .await
            .map_err(|e| {
                let status = if e.code == 429 { 429 } else { 503 };
                ScimError::new(status, e.message)
            })
    }

    fn db(&self) -> &DatabaseConnection {
        &self.db
    }

    /// b331：写事务**提交成功后**失效全部用户权限缓存（best-effort，与本仓
    /// `common::perm_cache::invalidate_all_perm_cache` 唯一实现同源）。
    /// 一旦放在事务闭包内部会被回滚吞掉，故所有调用点必须在 `.await?` 之后。
    async fn invalidate_perms(&self) {
        crate::common::perm_cache::invalidate_all_perm_cache(&self.store, "scim-group").await;
    }

    // ==================== SCIM 端（RFC 7644 §4.2） ====================

    /// 组 Model → SCIM Group 资源（members 展开用户 display）
    async fn to_scim_group(
        &self,
        m: &GroupModel,
        base_url: &str,
    ) -> Result<ScimGroupResource, ScimError> {
        let member_rows = GroupMember::find()
            .filter(MemberCol::GroupId.eq(m.group_id))
            .all(self.db())
            .await
            .map_err(scim_db_error)?;
        // b71 N+1 治理：原实现循环逐个 find_by_id 取昵称，且 DB 错误被 `.ok()` 静默吞掉
        // （成员昵称静默缺失、故障不可观测）。改为一次 is_in 批查 + 错误显式上抛；
        // 用户行缺失（已删除）时 display=None，与 RFC 7644 的可选 display 语义一致。
        let user_ids: Vec<i64> = member_rows.iter().map(|mr| mr.user_id).collect();
        let nick_names: std::collections::HashMap<i64, String> = if user_ids.is_empty() {
            Default::default()
        } else {
            // 列投影（b74 §一.16 同族）：成员装配只需要昵称，未投影会把 `password`
            // （argon2 摘要）读进 SCIM 链路内存
            sys_user::Entity::find()
                .select_only()
                .column(sys_user::Column::UserId)
                .column(sys_user::Column::NickName)
                .filter(sys_user::Column::UserId.is_in(user_ids))
                .into_tuple::<(i64, String)>()
                .all(self.db())
                .await
                .map_err(scim_db_error)?
                .into_iter()
                .collect()
        };
        let members = member_rows
            .iter()
            .map(|mr| ScimGroupMemberRef {
                value: mr.user_id.to_string(),
                ref_: format!("{base_url}/scim/v2/Users/{}", mr.user_id),
                display: nick_names.get(&mr.user_id).cloned(),
            })
            .collect();
        Ok(ScimGroupResource {
            schemas: vec![SCIM_GROUP_SCHEMA.to_string()],
            id: m.group_id.to_string(),
            external_id: m.external_id.clone(),
            display_name: m.display_name.clone(),
            members,
            meta: crate::service::scim_service::ScimMeta {
                resource_type: "Group".to_string(),
                location: format!("{base_url}/scim/v2/Groups/{}", m.group_id),
            },
        })
    }

    /// 批量装配 SCIM Group 资源（消除列表 N+1）
    ///
    /// 固定 3 次查询：组（IN）→ 成员（IN group_id）→ 用户（IN user_id），
    /// 保持入参 `gids` 的顺序（即 SQL 的 ORDER BY group_id）；
    /// 已软删（del_flag='2'）或缺失的组自动跳过，与旧逐条 `find_by_id` 行为一致。
    async fn build_resources_batch(
        &self,
        gids: &[i64],
        base_url: &str,
    ) -> Result<Vec<ScimGroupResource>, ScimError> {
        if gids.is_empty() {
            return Ok(Vec::new());
        }
        let groups = ScimGroup::find()
            .filter(GroupCol::GroupId.is_in(gids.to_vec()))
            .all(self.db())
            .await
            .map_err(scim_db_error)?;
        let by_gid: std::collections::HashMap<i64, GroupModel> =
            groups.into_iter().map(|g| (g.group_id, g)).collect();

        // 一次查全部相关成员（含 group_id，用于回流分组）
        let member_rows = GroupMember::find()
            .filter(MemberCol::GroupId.is_in(gids.to_vec()))
            .all(self.db())
            .await
            .map_err(scim_db_error)?;
        let user_ids: Vec<i64> = member_rows.iter().map(|mr| mr.user_id).collect();
        let users: Vec<(i64, String)> = if user_ids.is_empty() {
            Vec::new()
        } else {
            // 列投影（b74 §一.16 同族）：见上方同名注释——批量装配同样不得读整行
            sys_user::Entity::find()
                .select_only()
                .column(sys_user::Column::UserId)
                .column(sys_user::Column::NickName)
                .filter(sys_user::Column::UserId.is_in(user_ids))
                .into_tuple::<(i64, String)>()
                .all(self.db())
                .await
                .map_err(scim_db_error)?
        };
        let nick_by_uid: std::collections::HashMap<i64, String> = users.into_iter().collect();
        let mut members_by_gid: std::collections::HashMap<i64, Vec<ScimGroupMemberRef>> =
            std::collections::HashMap::new();
        for mr in member_rows {
            members_by_gid
                .entry(mr.group_id)
                .or_default()
                .push(ScimGroupMemberRef {
                    value: mr.user_id.to_string(),
                    ref_: format!("{base_url}/scim/v2/Users/{}", mr.user_id),
                    display: nick_by_uid.get(&mr.user_id).cloned(),
                });
        }

        let mut out = Vec::with_capacity(gids.len());
        for gid in gids {
            if let Some(m) = by_gid.get(gid) {
                out.push(ScimGroupResource {
                    schemas: vec![SCIM_GROUP_SCHEMA.to_string()],
                    id: m.group_id.to_string(),
                    external_id: m.external_id.clone(),
                    display_name: m.display_name.clone(),
                    members: members_by_gid.remove(gid).unwrap_or_default(),
                    meta: crate::service::scim_service::ScimMeta {
                        resource_type: "Group".to_string(),
                        location: format!("{base_url}/scim/v2/Groups/{}", m.group_id),
                    },
                });
            }
        }
        Ok(out)
    }

    /// filter 白名单：displayName eq / externalId eq（同 Users 语义）
    /// 返回 (列名, 原始值)；值由调用方参数化绑定（不再做字符串转义）。
    fn parse_group_filter(filter: &str) -> Option<(&'static str, String)> {
        let parts: Vec<&str> = filter.split_whitespace().collect();
        if parts.len() != 3 || !parts[1].eq_ignore_ascii_case("eq") {
            return None;
        }
        let val = parts[2].trim_matches('\'').trim_matches('"');
        if parts[0].eq_ignore_ascii_case("displayName") {
            Some(("display_name", val.to_string()))
        } else if parts[0].eq_ignore_ascii_case("externalId") {
            Some(("external_id", val.to_string()))
        } else {
            None
        }
    }

    /// GET /Groups：分页 + filter
    pub async fn list_groups(
        &self,
        start_index: u64,
        count: u64,
        filter: Option<&str>,
        base_url: &str,
    ) -> Result<ScimGroupListResponse, ScimError> {
        use sea_orm::Statement;
        let backend = self.db().get_database_backend();
        // 上界钳制到 `i64::MAX`：下方 OFFSET 以字面量拼进 SQL，而 Postgres 要求
        // `OFFSET` ∈ [0, 9223372036854775807]，超大 `startIndex` 会让整条查询报错 → 500。
        let start = start_index.clamp(1, i64::MAX as u64);
        let count = count.clamp(1, 200);
        // Postgres 需 $n 占位符，Sqlite/MySQL 用 ?（值均参数化绑定，杜绝拼接注入）
        let ph = |i: usize| -> String {
            if backend == DatabaseBackend::Postgres {
                format!("${i}")
            } else {
                "?".to_string()
            }
        };
        // b326 铁律3同族：sys_scim_group.del_flag 是 Option<String>，裸 `<> '2'`
        // 在三值逻辑下漏掉 NULL 存活组（与 get_group 的内存判定矛盾，IdP 据此
        // 把 NULL 组当已删除）。统一走 alive.rs 的 NULL-safe 裸 SQL（自带括号）。
        let mut where_clause = String::from(crate::common::alive::USER_ALIVE_SQL);
        let mut values: Vec<Value> = Vec::new();
        // v5-N2 Phase 3：按 SCIM 凭据归属租户过滤（0 = 平台租户，全量可见）
        if let Some(tid) = crate::common::tenant::tenant_scope(self.tenant_id) {
            where_clause.push_str(&format!(" AND tenant_id = {}", ph(values.len() + 1)));
            values.push(tid.into());
        }
        if let Some(f) = filter {
            match Self::parse_group_filter(f) {
                Some((col, val)) => {
                    where_clause.push_str(&format!(" AND {col} = {}", ph(values.len() + 1)));
                    values.push(val.into());
                }
                None => {
                    return Err(ScimError::new(
                        400,
                        "unsupported filter（仅支持 displayName eq / externalId eq \"<value>\"）",
                    ));
                }
            }
        }
        let count_sql = format!("SELECT COUNT(*) AS c FROM sys_scim_group WHERE {where_clause}");
        let total = crate::common::raw_cell::aggregate_count(
            self.db()
                .query_one_raw(Statement::from_sql_and_values(
                    backend,
                    count_sql,
                    values.clone(),
                ))
                .await
                .map_err(scim_db_error)?,
            "c",
        )
        .map_err(|e| ScimError::new(500, e))? as u64;
        let list_sql = format!(
            "SELECT group_id FROM sys_scim_group WHERE {where_clause} ORDER BY group_id LIMIT {count} OFFSET {}",
            start - 1
        );
        let rows = self
            .db()
            .query_all_raw(Statement::from_sql_and_values(backend, list_sql, values))
            .await
            .map_err(scim_db_error)?;
        // 批量装配（消除 N+1）：1 次 IN 查组 → 1 次 IN 查成员 → 1 次 IN 查用户
        // 任一行的主键读不出来 ⇒ 整页 500：`unwrap_or(0)` + `filter(!= 0)` 会把"解码失败"
        // 变成"这个组不存在"，IdP 据此漏建且零留痕（见 common::raw_cell 的立案）。
        let mut gids: Vec<i64> = Vec::with_capacity(rows.len());
        for r in &rows {
            gids.push(
                crate::common::raw_cell::required_i64(r, "group_id")
                    .map_err(|e| ScimError::new(500, e))?,
            );
        }
        let resources = self.build_resources_batch(&gids, base_url).await?;
        Ok(ScimGroupListResponse {
            schemas: vec!["urn:ietf:params:scim:api:messages:2.0:ListResponse".to_string()],
            total_results: total,
            start_index: start,
            items_per_page: resources.len() as u64,
            resources,
        })
    }

    /// GET /Groups/{id}
    pub async fn get_group(&self, id: i64, base_url: &str) -> Result<ScimGroupResource, ScimError> {
        let m = self.find_active(id).await?;
        self.to_scim_group(&m, base_url).await
    }

    /// 解析 members[].value → user_id 列表（去重；校验用户存在且未软删 → 400）
    ///
    /// `group_tid` 是**本组所属租户**（b153 项 1 / N-152-C）：成员关系是授权的起点，
    /// 组会把自己绑定的角色/部门写给每一个成员。若允许「他租用户 ∈ 本租组」，
    /// `grant_member_targets` 就会落下跨租 `sys_user_role` 行——读侧自本批起按
    /// `common::tenant::grant_ends_match` 收敛，那些行**写了也不生效**（AGENTS 铁律
    /// 「先读后派生写：读侧与写侧必须共用同一租户谓词」的反面）。所以这里在入口就拒。
    ///
    /// 平台组（`tenant_id = 0`）只收平台用户，是同一条式的特例，不受影响。
    async fn parse_member_ids(
        &self,
        body: &serde_json::Value,
        group_tid: i64,
    ) -> Result<Vec<i64>, ScimError> {
        let raw = body
            .get("members")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let mut ids = Vec::with_capacity(raw.len());
        for item in raw {
            let val = item
                .get("value")
                .and_then(|v| v.as_str())
                .ok_or_else(|| ScimError::new(400, "members[].value is required"))?;
            let uid: i64 = val
                .parse()
                .map_err(|_| ScimError::new(400, format!("invalid member value: {val}")))?;
            if !ids.contains(&uid) {
                ids.push(uid);
            }
        }
        // b71 N+1 治理：成员存在性由循环逐个 find_by_id 收敛为一次 `is_in` 批查；
        // 报错文案与"按 ids 原序报告首个缺失成员"的语义保持不变。
        if !ids.is_empty() {
            // 存在性判定下推到 SQL + 只投影 (user_id, tenant_id)：原实现把整行（含 `password`）
            // 读进内存再内存过滤，两件事都不必要；本批需要租户列，但**只要这两列**。
            // NULL 安全：`del_flag` 可为 NULL，SQL 的 `<> '2'` 对 NULL 求值为 NULL（会漏掉
            // 存量 NULL 行），而旧内存判定 `as_deref() != Some("2")` 把 NULL 视为存活 ⇒
            // 必须显式补 `IS NULL` 分支，否则语义漂移。
            let alive: std::collections::HashMap<i64, i64> = sys_user::Entity::find()
                .select_only()
                .column(sys_user::Column::UserId)
                .column(sys_user::Column::TenantId)
                .filter(sys_user::Column::UserId.is_in(ids.clone()))
                .filter(
                    sea_orm::Condition::any()
                        .add(sys_user::Column::DelFlag.ne("2"))
                        .add(sys_user::Column::DelFlag.is_null()),
                )
                .into_tuple::<(i64, i64)>()
                .all(self.db())
                .await
                .map_err(scim_db_error)?
                .into_iter()
                .collect();
            for uid in &ids {
                let Some(user_tid) = alive.get(uid) else {
                    return Err(ScimError::new(400, format!("member user not found: {uid}")));
                };
                if !crate::common::tenant::grant_ends_match(group_tid, *user_tid) {
                    return Err(ScimError::new(
                        403,
                        format!("成员用户与本组不属于同一租户: {uid}"),
                    ));
                }
            }
        }
        Ok(ids)
    }

    /// POST /Groups：建组 + 成员 + 联动授权（mapping_type 默认 role；
    /// externalId 唯一校验防 IdP 重复推送）
    ///
    /// v5-N2 Phase 3：SCIM 端点由身份凭据的归属租户（`scim.tenant_id`）确定建组归属，
    /// 取代先前硬编码平台租户 0（与 `scim_service::create_user` 同源语义）。
    pub async fn create_group(
        &self,
        body: &serde_json::Value,
        base_url: &str,
    ) -> Result<ScimGroupResource, ScimError> {
        let _rbac_guard = self.lock_rbac_bind().await?;
        let display_name = body
            .get("displayName")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ScimError::new(400, "displayName is required"))?
            .to_string();
        if display_name.chars().count() > 255 {
            return Err(ScimError::new(400, "displayName 长度须 ≤255"));
        }
        let external_id = body
            .get("externalId")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if let Some(ext) = &external_id {
            if ext.chars().count() > 255 {
                return Err(ScimError::new(400, "externalId 长度须 ≤255"));
            }
            // b202：唯一索引为 uk_scim_group_tenant_external (tenant_id, external_id)
            // ——同租户内唯一、跨租户合法同值。读侧查重必须与写侧 tenant_id:Set(self.tenant_id)
            // 共用同一精确租户谓词（与 put_user:560 同形）；不带 tenant 会把别租同 ext 误判
            // 409，合法建组被拒。DB 错误上抛，不折叠成"不重复"放行。
            if ScimGroup::find()
                .filter(GroupCol::ExternalId.eq(ext))
                .filter(GroupCol::TenantId.eq(self.tenant_id))
                .one(self.db())
                .await
                .map_err(scim_db_error)?
                .is_some()
            {
                return Err(ScimError::new(409, "externalId 已存在"));
            }
        }
        // 新建组的归属就是凭据租户（下面 `tenant_id` 同一事实），成员必须同租
        let member_ids = self.parse_member_ids(body, self.tenant_id).await?;
        let now = crate::common::datetime::now_naive();
        // v5-N2 Phase 3：归属 SCIM 凭据所属租户（0 = 平台租户）；取代先前硬编码 Set(0)
        let tenant_id = self.tenant_id;

        let saved = self
            .db()
            .transaction::<_, GroupModel, ScimError>(|txn| {
                Box::pin(async move {
                    let am = GroupAM {
                        display_name: Set(display_name.clone()),
                        external_id: Set(external_id.clone()),
                        mapping_type: Set(MAPPING_ROLE.to_string()),
                        del_flag: Set(Some("0".to_string())),
                        tenant_id: Set(tenant_id),
                        create_by: Set(Some("scim".to_string())),
                        create_time: Set(Some(now)),
                        update_time: Set(Some(now)),
                        ..Default::default()
                    };
                    let group = am.insert(txn).await.map_err(db_err_500)?;
                    // b323：M 成员一条 insert_many（存在性/租户校验已在 parse_member_ids 批量完成）
                    insert_members_batch(txn, group.group_id, &member_ids, now).await?;
                    // b468：新建 SCIM 组 = 建立一个新的"身份集合"，IdP 后续可通过
                    // 成员变更间接改变谁能访问什么。必须留痕。
                    // 域差异：本服务错误类型是 `ScimError`，审计的 DbErr 走既有
                    // `db_err_500` 映射（与业务写同一条出口，不新增分支）。
                    // b472：复合快照（抬头 + 成员 id 列表）。只记抬头答不出
                    // 「这个组里现在有谁」，而组成员变更是「谁能访问什么」的
                    // 间接授予路径（b470 记为"已知取舍"，本轮补齐）。
                    // 成员已在上面 `insert_members_batch` 写入，故事务内重读即终态。
                    let after_with_members = crate::common::audit_snapshot::snapshot_with_members(
                        &group,
                        &member_ids_of(txn, group.group_id).await?,
                        "scim_group_create",
                    );
                    crate::service::sys_audit_change_service::record_change(
                        txn,
                        "sys_scim_group",
                        &group.group_id.to_string(),
                        crate::service::sys_audit_change_service::ACTION_INSERT,
                        None,
                        Some(after_with_members),
                        crate::service::sys_audit_change_service::resolve_operator(
                            txn,
                            None,
                            Some("scim"),
                        )
                        .await,
                    )
                    .await
                    .map_err(db_err_500)?;
                    // role 组：按当前绑定（空）授权——新建组无绑定，仅落成员关系。
                    Ok(group)
                })
            })
            .await;
        let group = saved?;
        self.invalidate_perms().await;
        let resource = self.to_scim_group(&group, base_url).await?;
        Ok(resource)
    }

    /// PUT /Groups/{id}：displayName + members 全量 diff。
    /// externalId 保守处理：携带则校验唯一并更新，未携带保留（不做全量置空——
    /// externalId 是 IdP 关联键，误清会导致后续同步重复建组）。
    pub async fn put_group(
        &self,
        id: i64,
        body: &serde_json::Value,
        base_url: &str,
    ) -> Result<ScimGroupResource, ScimError> {
        let _rbac_guard = self.lock_rbac_bind().await?;
        let m = self.find_active(id).await?;
        let display_name = body
            .get("displayName")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&m.display_name)
            .to_string();
        if display_name.chars().count() > 255 {
            return Err(ScimError::new(400, "displayName 长度须 ≤255"));
        }
        let external_id = match body
            .get("externalId")
            .and_then(|v| v.as_str())
            .map(str::trim)
        {
            Some(ext) if !ext.is_empty() => {
                if ext.chars().count() > 255 {
                    return Err(ScimError::new(400, "externalId 长度须 ≤255"));
                }
                if ScimGroup::find()
                    .filter(GroupCol::TenantId.eq(m.tenant_id))
                    .filter(GroupCol::ExternalId.eq(ext))
                    .one(self.db())
                    .await
                    .map_err(db_err_500)?
                    .filter(|g| g.group_id != id)
                    .is_some()
                {
                    return Err(ScimError::new(409, "externalId 已存在"));
                }
                Some(ext.to_string())
            }
            _ => m.external_id.clone(),
        };
        // b153 项 1：成员归属按**本组**租户判，不按凭据租户判——`find_active` 走
        // `tenant_allowed`，平台凭据（tid=0）可操作租户组，此时两侧不同源。
        let member_ids = self.parse_member_ids(body, m.tenant_id).await?;
        let now = crate::common::datetime::now_naive();
        // b580：快照版本固定在事务外读取的活跃组行上；写路径按 CAS 落库。
        let snapshot_update_time = m.update_time;
        // b468：审计 before 快照（闭包内不能借用外层 m）
        let m_for_audit = m.clone();

        let updated = self
            .db()
            .transaction::<_, GroupModel, ScimError>(|txn| {
                Box::pin(async move {
                    // b472：**必须在 diff 之前**读改前成员 —— diff 会把库改成新集合，
                    // 改完再读拿到的是终态，before/after 两侧同值 ⇒
                    // 审计变成「记录了有人改过，但看不出改成了什么」
                    // （与 b462 立过的「before 必须在 update 之前读」是同一条）。
                    let before_members = member_ids_of(txn, m.group_id).await?;
                    let am = GroupAM {
                        display_name: Set(display_name.clone()),
                        external_id: Set(external_id.clone()),
                        update_time: Set(Some(now)),
                        ..Default::default()
                    };
                    let changed = match update_group_if_snapshot_unchanged(
                        txn,
                        m.group_id,
                        snapshot_update_time,
                        am,
                    )
                    .await
                    {
                        Ok(n) => n,
                        Err(e) if is_unique_violation(&e) => {
                            return Err(ScimError::new(409, "externalId 已存在"));
                        }
                        Err(e) => return Err(db_err_500(e)),
                    };
                    if changed != 1 {
                        return Err(classify_group_write_miss(txn, m.group_id)
                            .await
                            .map_err(db_err_500)?);
                    }
                    let group = ScimGroup::find_by_id(m.group_id)
                        .one(txn)
                        .await
                        .map_err(db_err_500)?
                        .filter(|g| g.del_flag.as_deref() != Some("2"))
                        .ok_or_else(|| ScimError::new(404, GROUP_NOT_FOUND_MSG))?;
                    diff_members(txn, group.group_id, &group.mapping_type, &member_ids, now)
                        .await?;
                    // b468：PUT 是**全量覆盖**成员集合（diff 会增删授权）⇒ 一次请求可
                    // 大范围改变"谁能访问什么"。必须留痕（审计含成员变更后的组行）。
                    // b472：PUT 是**全量覆盖**成员集合 —— before 必须带**改前**成员，
                    // after 带改后成员，否则「这次把谁踢出组了」永远答不出。
                    // ⚠ before 的成员必须在 `diff_members` **之前**读：
                    // diff 已把库改成新集合，改完再读拿到的是终态（两侧同值）。
                    let before_with_members = crate::common::audit_snapshot::snapshot_with_members(
                        &m_for_audit,
                        &before_members,
                        "scim_group_put_before",
                    );
                    let after_with_members = crate::common::audit_snapshot::snapshot_with_members(
                        &group,
                        &member_ids_of(txn, group.group_id).await?,
                        "scim_group_put_after",
                    );
                    crate::service::sys_audit_change_service::record_change(
                        txn,
                        "sys_scim_group",
                        &group.group_id.to_string(),
                        crate::service::sys_audit_change_service::ACTION_UPDATE,
                        Some(before_with_members),
                        Some(after_with_members),
                        crate::service::sys_audit_change_service::resolve_operator(
                            txn,
                            None,
                            Some("scim"),
                        )
                        .await,
                    )
                    .await
                    .map_err(db_err_500)?;
                    Ok(group)
                })
            })
            .await;
        let group = updated?;
        self.invalidate_perms().await;
        self.to_scim_group(&group, base_url).await
    }

    /// PATCH /Groups/{id}（RFC 7644 §3.5.2）：
    /// - add path=members：逐成员授权（幂等）
    /// - remove path=members：逐成员撤销（仅本组 source）
    /// - replace path=displayName / 无 path（含 displayName/members 对象）
    /// - replace path=members：全量 diff
    pub async fn patch_group(
        &self,
        id: i64,
        body: &serde_json::Value,
        base_url: &str,
    ) -> Result<ScimGroupResource, ScimError> {
        let _rbac_guard = self.lock_rbac_bind().await?;
        let m = self.find_active(id).await?;
        let ops = body
            .get("Operations")
            .and_then(|v| v.as_array())
            .ok_or_else(|| ScimError::new(400, "Operations is required"))?
            .clone();

        // 解析目标状态（在同一事务内按序应用）
        // b580：快照版本固定在事务外读取的活跃组行上。
        let snapshot_update_time = m.update_time;
        // b468：审计 before 快照（闭包内不能借用外层 m）
        let m_for_audit = m.clone();
        let updated = self
            .db()
            .transaction::<_, GroupModel, ScimError>(|txn| {
                Box::pin(async move {
                    // b472：成员集合必须在**任何 op 执行前**读 —— 循环里的
                    // add/remove/replace members 会直接改库，读完再改就没有 before 了。
                    let before_members = member_ids_of(txn, m.group_id).await?;
                    let now = crate::common::datetime::now_naive();
                    // b580：先用快照 CAS 抢占组行（推进 update_time）再做成员/绑定写；
                    // 并发删除/编辑先提交时这里 0 行命中，整事务回滚，绝不复活已删组。
                    let changed = update_group_if_snapshot_unchanged(
                        txn,
                        m.group_id,
                        snapshot_update_time,
                        GroupAM {
                            update_time: Set(Some(now)),
                            ..Default::default()
                        },
                    )
                    .await
                    .map_err(db_err_500)?;
                    if changed != 1 {
                        return Err(classify_group_write_miss(txn, m.group_id)
                            .await
                            .map_err(db_err_500)?);
                    }
                    let mut current: GroupModel = ScimGroup::find_by_id(m.group_id)
                        .one(txn)
                        .await
                        .map_err(db_err_500)?
                        .filter(|g| g.del_flag.as_deref() != Some("2"))
                        .ok_or_else(|| ScimError::new(404, GROUP_NOT_FOUND_MSG))?;
                    let initial_display_name = current.display_name.clone();
                    for op in &ops {
                        let op_name = op
                            .get("op")
                            .and_then(|v| v.as_str())
                            .unwrap_or_default()
                            .to_ascii_lowercase();
                        let path = op
                            .get("path")
                            .and_then(|v| v.as_str())
                            .unwrap_or_default()
                            .to_string();
                        let value = op.get("value").cloned().unwrap_or(serde_json::Value::Null);
                        match (op_name.as_str(), path.as_str()) {
                            ("add", "members") => {
                                // b71：绑定集合按组一次加载（原每个成员各重读一遍 GroupBinding）
                                let targets = member_target_ids(txn, current.group_id).await?;
                                // b323：校验批量化（一次 is_in 取回，缺失/跨租明细全列）
                                let add_ids = parse_member_values(&value)?;
                                validate_members_batch(txn, &add_ids, current.tenant_id).await?;
                                for uid in add_ids {
                                    insert_member(txn, current.group_id, uid, now).await?;
                                    grant_member(
                                        txn,
                                        current.group_id,
                                        &current.mapping_type,
                                        uid,
                                        &targets,
                                    )
                                    .await?;
                                }
                            }
                            ("remove", "members") => {
                                for uid in parse_member_values(&value)? {
                                    delete_member(txn, current.group_id, uid).await?;
                                    revoke_member(txn, current.group_id, uid).await?;
                                }
                            }
                            ("replace", "members") => {
                                let ids = parse_member_values(&value)?;
                                validate_members_batch(txn, &ids, current.tenant_id).await?;
                                diff_members(
                                    txn,
                                    current.group_id,
                                    &current.mapping_type,
                                    &ids,
                                    now,
                                )
                                .await?;
                            }
                            ("replace", "displayName") => {
                                let dn = value
                                    .as_str()
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .ok_or_else(|| {
                                        ScimError::new(400, "displayName 值必须为非空字符串")
                                    })?;
                                if dn.chars().count() > 255 {
                                    return Err(ScimError::new(400, "displayName 长度须 ≤255"));
                                }
                                current.display_name = dn.to_string();
                            }
                            ("replace", "") => {
                                if let Some(dn) = value.get("displayName").and_then(|v| v.as_str())
                                {
                                    let dn = dn.trim();
                                    if dn.is_empty() || dn.chars().count() > 255 {
                                        return Err(ScimError::new(
                                            400,
                                            "displayName 长度须 1-255",
                                        ));
                                    }
                                    current.display_name = dn.to_string();
                                }
                                if let Some(mv) = value.get("members") {
                                    let ids = parse_member_values(mv)?;
                                    validate_members_batch(txn, &ids, current.tenant_id).await?;
                                    diff_members(
                                        txn,
                                        current.group_id,
                                        &current.mapping_type,
                                        &ids,
                                        now,
                                    )
                                    .await?;
                                }
                            }
                            _ => {
                                return Err(ScimError::new(
                                    400,
                                    format!("不支持的 PATCH op/path: {op_name} {path}"),
                                ));
                            }
                        }
                    }
                    // b580：displayName 是显式列更新（其余列保持 NotSet），
                    // 并在写后回读权威行，审计 after 不再使用可能过期的内存态。
                    if current.display_name != initial_display_name {
                        ScimGroup::update_many()
                            .set(GroupAM {
                                display_name: Set(current.display_name.clone()),
                                ..Default::default()
                            })
                            .filter(GroupCol::GroupId.eq(current.group_id))
                            .filter(crate::common::alive::del_flag_alive_condition(
                                GroupCol::DelFlag,
                            ))
                            .exec(txn)
                            .await
                            .map_err(db_err_500)?;
                    }
                    let saved = ScimGroup::find_by_id(current.group_id)
                        .one(txn)
                        .await
                        .map_err(db_err_500)?
                        .filter(|g| g.del_flag.as_deref() != Some("2"))
                        .ok_or_else(|| ScimError::new(404, GROUP_NOT_FOUND_MSG))?;
                    // b468：PATCH 可增删成员（逐成员授权/撤销）⇒ 改"谁能访问什么"。
                    // before 用进入循环前的那一份（`current` 已被各 op 就地修改）。
                    // b472：两侧都带成员集合 —— 否则「这次把谁踢出组了」答不出。
                    let before_with_members = crate::common::audit_snapshot::snapshot_with_members(
                        &m_for_audit,
                        &before_members,
                        "scim_group_patch_before",
                    );
                    let after_with_members = crate::common::audit_snapshot::snapshot_with_members(
                        &saved,
                        &member_ids_of(txn, saved.group_id).await?,
                        "scim_group_patch_after",
                    );
                    crate::service::sys_audit_change_service::record_change(
                        txn,
                        "sys_scim_group",
                        &saved.group_id.to_string(),
                        crate::service::sys_audit_change_service::ACTION_UPDATE,
                        Some(before_with_members),
                        Some(after_with_members),
                        crate::service::sys_audit_change_service::resolve_operator(
                            txn,
                            None,
                            Some("scim"),
                        )
                        .await,
                    )
                    .await
                    .map_err(db_err_500)?;
                    Ok(saved)
                })
            })
            .await;
        let group = updated?;
        self.invalidate_perms().await;
        self.to_scim_group(&group, base_url).await
    }

    /// DELETE /Groups/{id}：软删 + 清成员/绑定 + 撤销仅本组 source 的授权与兼职。
    pub async fn delete_group(&self, id: i64) -> Result<(), ScimError> {
        let m = self.find_active(id).await?;
        self.teardown(m.group_id, None, "scim").await
    }

    // ==================== 管理端（JWT 鉴权 /system/scim-groups） ====================

    /// 管理端列表（分页 + display_name 模糊 + mapping_type 精确），带成员/绑定计数。
    /// v5-N2 Phase 3：按操作者租户过滤（operator_tid=0 平台管理员不过滤）。
    pub async fn admin_list(
        &self,
        operator_tid: i64,
        page: u64,
        page_size: u64,
        display_name: Option<&str>,
        mapping_type: Option<&str>,
    ) -> Result<(Vec<ScimGroupAdminRow>, u64), ScimError> {
        let mut q = ScimGroup::find().filter(crate::common::alive::del_flag_alive_condition(
            GroupCol::DelFlag,
        ));
        if let Some(tid) = crate::common::tenant::tenant_scope(operator_tid) {
            q = q.filter(GroupCol::TenantId.eq(tid));
        }
        if let Some(n) = display_name {
            q = q.filter(GroupCol::DisplayName.contains(n));
        }
        if let Some(t) = mapping_type {
            q = q.filter(GroupCol::MappingType.eq(t));
        }
        let total = q.clone().count(self.db()).await.map_err(db_err_500)?;
        // b275 AB-1：service 入口自封顶——offset 由封顶后的 limit 派生，
        // 防止内部编排/未来 handler 复用绕过 handler clamp 时 page_size=u64::MAX
        // 退化成近全表读。与数据规则服务同口径走 page_args 单一事实源。
        let (offset, limit) = crate::common::page::page_args(page, page_size);
        let rows = q
            .order_by_asc(GroupCol::GroupId)
            .offset(offset)
            .limit(limit)
            .all(self.db())
            .await
            .map_err(db_err_500)?;
        // 计数一次聚合：原实现每行 2 条 COUNT（100 行 = 200 次往返），
        // 且"行已查出、计数查询失败"会让整页 500——同一份事实读两遍不增加任何保证。
        // `is_in` 只限扫描面（映射只按本页 id 取值，去掉它结果一样但会扫全表）——
        // 别当它是可去的冗余：它守的是"分页查询别把全表成员行读回来"。
        let group_ids: Vec<i64> = rows.iter().map(|g| g.group_id).collect();
        let (member_counts, binding_counts) = if group_ids.is_empty() {
            (HashMap::new(), HashMap::new())
        } else {
            (
                group_counts(
                    GroupMember::find()
                        .select_only()
                        .column(MemberCol::GroupId)
                        .column_as(Expr::col(MemberCol::GroupId).count(), "cnt")
                        .filter(MemberCol::GroupId.is_in(group_ids.clone()))
                        .group_by(MemberCol::GroupId),
                    self.db(),
                )
                .await
                .map_err(db_err_500)?,
                group_counts(
                    GroupBinding::find()
                        .select_only()
                        .column(BindingCol::GroupId)
                        .column_as(Expr::col(BindingCol::GroupId).count(), "cnt")
                        .filter(BindingCol::GroupId.is_in(group_ids))
                        .group_by(BindingCol::GroupId),
                    self.db(),
                )
                .await
                .map_err(db_err_500)?,
            )
        };
        let out = rows
            .into_iter()
            .map(|g| ScimGroupAdminRow {
                member_count: member_counts.get(&g.group_id).copied().unwrap_or(0),
                binding_count: binding_counts.get(&g.group_id).copied().unwrap_or(0),
                group_id: g.group_id,
                display_name: g.display_name,
                external_id: g.external_id,
                mapping_type: g.mapping_type,
                create_time: g
                    .create_time
                    .map(crate::common::datetime::format_utc_naive_local),
            })
            .collect();
        Ok((out, total))
    }

    /// 管理端详情（成员展开用户名 + 绑定 id 列表）。
    /// v5-N2 Phase 3：按操作者租户过滤（operator_tid=0 平台管理员不过滤）。
    pub async fn admin_detail(
        &self,
        id: i64,
        operator_tid: i64,
    ) -> Result<ScimGroupAdminDetail, ScimError> {
        let m = self.find_active_scoped(id, operator_tid).await?;
        let member_rows = GroupMember::find()
            .filter(MemberCol::GroupId.eq(id))
            .all(self.db())
            .await
            .map_err(db_err_500)?;
        // b71 N+1 治理：成员用户一次 is_in 批查（原循环逐个 find_by_id），保持
        // 「成员用户不存在 → 404」与 member_rows 原序语义不变
        let user_ids: Vec<i64> = member_rows.iter().map(|mr| mr.user_id).collect();
        let users: std::collections::HashMap<i64, (String, String)> = if user_ids.is_empty() {
            Default::default()
        } else {
            // 列投影（b74 §一.16 同族）：详情装配只用 (user_name, nick_name)
            sys_user::Entity::find()
                .select_only()
                .column(sys_user::Column::UserId)
                .column(sys_user::Column::UserName)
                .column(sys_user::Column::NickName)
                .filter(sys_user::Column::UserId.is_in(user_ids))
                .into_tuple::<(i64, String, String)>()
                .all(self.db())
                .await
                .map_err(db_err_500)?
                .into_iter()
                .map(|(uid, name, nick)| (uid, (name, nick)))
                .collect()
        };
        let mut members = Vec::with_capacity(member_rows.len());
        for mr in member_rows {
            let (user_name, nick_name) = users
                .get(&mr.user_id)
                .cloned()
                .ok_or_else(|| ScimError::new(404, format!("成员用户不存在: {}", mr.user_id)))?;
            members.push(ScimGroupAdminMember {
                user_id: mr.user_id,
                user_name,
                nick_name,
            });
        }
        let bindings = GroupBinding::find()
            .filter(BindingCol::GroupId.eq(id))
            .all(self.db())
            .await
            .map_err(db_err_500)?;
        Ok(ScimGroupAdminDetail {
            group_id: m.group_id,
            display_name: m.display_name,
            external_id: m.external_id,
            mapping_type: m.mapping_type,
            members,
            binding_target_ids: bindings.iter().map(|b| b.target_id).collect(),
            create_time: m
                .create_time
                .map(crate::common::datetime::format_utc_naive_local),
        })
    }

    /// 管理端更新：mappingType 与/或绑定集合（全量替换 + 全成员联动 diff）。
    /// - mapping_type 变更前置：当前绑定必须为空（否则 400，先清空再换）。
    /// - 绑定目标必须存在（role 未删 / dept 存在）。
    /// - 绑定替换 diff：新增目标 × 全成员 grant；移除目标 × 全成员 revoke。
    pub async fn admin_update(
        &self,
        id: i64,
        operator_tid: i64,
        operator_id: i64,
        operator_name: &str,
        mapping_type: Option<String>,
        binding_target_ids: Option<Vec<i64>>,
    ) -> Result<ScimGroupAdminDetail, ScimError> {
        // b366：`bindingTargetIds` 是 JSON 数组，绕过逗号列表的解析期上限——超量时下面的
        // `is_in(targets.clone())` 会撞方言绑定变量上限（500 而非 400），并放大后续 diff 写入。
        // 先判长度再抢闸：非法输入不该占着 RBAC 闸。
        if let Some(targets) = &binding_target_ids {
            crate::utils::ensure_id_list_len(targets.len()).map_err(|_| {
                ScimError::new(
                    400,
                    crate::tr!(
                        "error.common.id_list_too_many",
                        max = crate::utils::MAX_ID_LIST_LEN
                    ),
                )
            })?;
        }
        let _rbac_guard = self.lock_rbac_bind().await?;
        let binding_target_ids = binding_target_ids
            .map(|targets| crate::common::batch_ids::dedupe_preserving_order(&targets));
        let m = self.find_active_scoped(id, operator_tid).await?;
        if let Some(mt) = &mapping_type {
            if mt != MAPPING_ROLE && mt != MAPPING_DEPT {
                return Err(ScimError::new(400, "mappingType 仅支持 role / dept"));
            }
            if *mt != m.mapping_type {
                let has_binding = GroupBinding::find()
                    .filter(BindingCol::GroupId.eq(id))
                    .one(self.db())
                    .await
                    .map_err(db_err_500)?
                    .is_some();
                if has_binding {
                    return Err(ScimError::new(400, "mappingType 变更前必须先清空绑定目标"));
                }
            }
        }
        // 绑定目标存在性校验
        if let Some(targets) = &binding_target_ids {
            let effective_type = mapping_type.as_deref().unwrap_or(&m.mapping_type);
            // b71 N+1 治理：目标存在性校验由循环逐个 find_by_id 改为一次 is_in 批查
            // + 逐目标校验（错误文案、校验顺序与租户越权防护语义全部保持不变）
            let roles: std::collections::HashMap<i64, crate::entity::sys_role::Model> =
                if effective_type == MAPPING_ROLE && !targets.is_empty() {
                    crate::entity::sys_role::Entity::find()
                        .filter(crate::entity::sys_role::Column::RoleId.is_in(targets.clone()))
                        .all(self.db())
                        .await
                        .map_err(db_err_500)?
                        .into_iter()
                        .map(|r| (r.role_id, r))
                        .collect()
                } else {
                    Default::default()
                };
            let depts: std::collections::HashMap<i64, crate::entity::sys_dept::Model> =
                if effective_type == MAPPING_DEPT && !targets.is_empty() {
                    crate::entity::sys_dept::Entity::find()
                        .filter(crate::entity::sys_dept::Column::DeptId.is_in(targets.clone()))
                        .all(self.db())
                        .await
                        .map_err(db_err_500)?
                        .into_iter()
                        .map(|d| (d.dept_id, d))
                        .collect()
                } else {
                    Default::default()
                };
            for t in targets {
                match effective_type {
                    MAPPING_ROLE => {
                        let role = roles.get(t).filter(|r| r.del_flag.as_deref() != Some("2"));
                        let Some(role) = role else {
                            return Err(ScimError::new(400, format!("角色不存在: {t}")));
                        };
                        // 越权防护（2026-09-26 复核发现并修复）：绑定目标必须属于操作者租户
                        // （`tenant_allowed` 对平台操作者 tid=0 放行）。否则租户操作者可将组绑定到
                        // **平台角色**（`tenant_id=0`，携带平台专属菜单）或**他租户角色**，从而把该
                        // 角色的菜单授权间接授予本租户用户，绕过租户边界
                        // （`system:scimgroup:*` 在过滤矩阵中为 Covered ⇒ 租户管理员可持有该权限）。
                        if !crate::common::tenant::tenant_allowed(operator_tid, role.tenant_id) {
                            return Err(ScimError::new(403, format!("角色不属于当前租户: {t}")));
                        }
                        // b153 项 1（N-152-C）第二条腿：`tenant_allowed` 对平台操作者
                        // （tid=0）恒放行，于是"平台把租户角色绑到另一租户的组"不拦；
                        // 而绑定会经 `grant_member_targets` 落成成员身上的 `sys_user_role` 行，
                        // 读侧自本批起按同一谓词收敛 ⇒ 写了不生效。判据与读侧同源：
                        // **角色租户 == 本组租户**（组成员租户已由成员腿保证与组一致）。
                        if !crate::common::tenant::grant_ends_match(m.tenant_id, role.tenant_id) {
                            return Err(ScimError::new(
                                403,
                                format!("角色与本组不属于同一租户: {t}"),
                            ));
                        }
                    }
                    MAPPING_DEPT => {
                        let Some(dept) = depts.get(t) else {
                            return Err(ScimError::new(400, format!("部门不存在: {t}")));
                        };
                        // 同理：跨租户部门绑定同样是越权（组→部门映射会改本租户用户的兼职归属）
                        if !crate::common::tenant::tenant_allowed(operator_tid, dept.tenant_id) {
                            return Err(ScimError::new(403, format!("部门不属于当前租户: {t}")));
                        }
                        // 同上（b153 项 1）：部门腿对平台操作者也须收敛到"与本组同租户"，
                        // 否则平台可把租户组的兼职指向平台部门，落下的 `sys_user_dept` 行
                        // 在本租部门树里不可见（写了不生效 + 跨租引用）。
                        if !crate::common::tenant::grant_ends_match(m.tenant_id, dept.tenant_id) {
                            return Err(ScimError::new(
                                403,
                                format!("部门与本组不属于同一租户: {t}"),
                            ));
                        }
                    }
                    other => {
                        return Err(ScimError::new(400, format!("未知 mappingType: {other}")));
                    }
                }
            }
        }
        let now = crate::common::datetime::now_naive();
        // b580：无任何写项时保持只读详情，不再空跑事务/失效权限缓存。
        if mapping_type.is_none() && binding_target_ids.is_none() {
            return self.admin_detail(id, operator_tid).await;
        }
        let snapshot_update_time = m.update_time;
        let operator_name_owned = operator_name.to_string();
        let mapping_type_for_tx = mapping_type.clone();
        let binding_targets_for_tx = binding_target_ids.clone();
        let m_for_audit = m.clone();
        self.db()
            .transaction::<_, (), ScimError>(|txn| {
                Box::pin(async move {
                    // b580：管理端改 mappingType 或绑定集合都会改变组成员的有效权限，
                    // 统一经 update_time 快照 CAS 推进组版本；落败区分 409/404。
                    let am = GroupAM {
                        mapping_type: match &mapping_type_for_tx {
                            Some(mt) => Set(mt.clone()),
                            None => sea_orm::NotSet,
                        },
                        update_time: Set(Some(now)),
                        ..Default::default()
                    };
                    let changed =
                        update_group_if_snapshot_unchanged(txn, id, snapshot_update_time, am)
                            .await
                            .map_err(db_err_500)?;
                    if changed != 1 {
                        return Err(classify_group_write_miss(txn, id)
                            .await
                            .map_err(db_err_500)?);
                    }
                    let current = ScimGroup::find_by_id(id)
                        .one(txn)
                        .await
                        .map_err(db_err_500)?
                        .filter(|g| g.del_flag.as_deref() != Some("2"))
                        .ok_or_else(|| ScimError::new(404, GROUP_NOT_FOUND_MSG))?;
                    if let Some(mt) = &mapping_type_for_tx
                        && *mt != m_for_audit.mapping_type
                    {
                        let has_binding = GroupBinding::find()
                            .filter(BindingCol::GroupId.eq(id))
                            .one(txn)
                            .await
                            .map_err(db_err_500)?
                            .is_some();
                        if has_binding {
                            return Err(ScimError::new(
                                400,
                                "mappingType 变更前必须先清空绑定目标",
                            ));
                        }
                    }
                    let before_members = member_ids_of(txn, id).await?;
                    let before_bindings = binding_ids_of(txn, id).await?;
                    if let Some(targets) = &binding_targets_for_tx {
                        let mt = mapping_type_for_tx
                            .as_deref()
                            .unwrap_or(&current.mapping_type)
                            .to_string();
                        apply_bindings_diff(txn, id, &mt, targets, now).await?;
                    }
                    let after_group = ScimGroup::find_by_id(id)
                        .one(txn)
                        .await
                        .map_err(db_err_500)?
                        .filter(|g| g.del_flag.as_deref() != Some("2"))
                        .ok_or_else(|| ScimError::new(404, GROUP_NOT_FOUND_MSG))?;
                    let after_members = member_ids_of(txn, id).await?;
                    let after_bindings = binding_ids_of(txn, id).await?;
                    let before_snapshot = snapshot_group_with_bindings(
                        &m_for_audit,
                        &before_members,
                        &before_bindings,
                        "scim_group_admin_update_before",
                    );
                    let after_snapshot = snapshot_group_with_bindings(
                        &after_group,
                        &after_members,
                        &after_bindings,
                        "scim_group_admin_update_after",
                    );
                    crate::service::sys_audit_change_service::record_change(
                        txn,
                        "sys_scim_group",
                        &id.to_string(),
                        crate::service::sys_audit_change_service::ACTION_UPDATE,
                        Some(before_snapshot),
                        Some(after_snapshot),
                        crate::service::sys_audit_change_service::resolve_operator(
                            txn,
                            Some(operator_id),
                            Some(&operator_name_owned),
                        )
                        .await,
                    )
                    .await
                    .map_err(db_err_500)?;
                    Ok(())
                })
            })
            .await?;
        self.invalidate_perms().await;
        self.admin_detail(id, operator_tid).await
    }

    /// 管理端删除 = SCIM delete_group 同语义。
    /// v5-N2 Phase 3：按操作者租户校验（operator_tid=0 平台管理员不过滤）。
    pub async fn admin_delete(
        &self,
        id: i64,
        operator_tid: i64,
        operator_id: i64,
        operator_name: &str,
    ) -> Result<(), ScimError> {
        let m = self.find_active_scoped(id, operator_tid).await?;
        self.teardown(m.group_id, Some(operator_id), operator_name)
            .await
    }

    /// 管理端批量删除：**一个事务内先全量校验、再统一拆除**。
    ///
    /// 语义对齐 `sys_dict_service::delete_dict_types`（"任一不存在 ⇒ 整体拒绝、零删除"），
    /// 但把校验也放进同一个事务，去掉"预校验后到拆除前"的竞态窗口。
    ///
    /// 旧实现是"逐条删、首错即中断"：删 5 个组时第 3 个不存在 ⇒ 前 2 个已真删（各自事务
    /// 已提交）、接口却回 404，使用者看到"失败"而数据已部分消失，且无从知道是哪几个——
    /// 这是**静默的部分成功**，比整批拒绝或整批成功都坏。
    /// 失败文案点名缺失/越权的 id：批量里错一个却只说一句 "Group not found"，
    /// 使用者只能逐个试。
    /// 上限校验（MAX_BATCH_DELETE_SIZE）由 handler 层完成。
    pub async fn admin_batch_delete(
        &self,
        ids: Vec<i64>,
        operator_tid: i64,
        operator_id: i64,
        operator_name: &str,
    ) -> Result<(), ScimError> {
        let _rbac_guard = self.lock_rbac_bind().await?;
        // 去重保序：`?ids=5,5` 只应拆一次，错误点名也不重复
        // b130：换成 `common::batch_ids` 的唯一实现（原手写 `Vec::contains` 是 O(n²)）
        let unique = crate::common::batch_ids::dedupe_preserving_order(&ids);
        let operator_name_owned = operator_name.to_string();
        self.db()
            .transaction::<_, (), ScimError>(|txn| {
                Box::pin(async move {
                    // b273（N+1 合并）：逐 id 点查（上限 100 ⇒ 100 次事务内往返）改为一次
                    // IN 批查建 map；判定口径逐项不变（del_flag != '2' 且 tenant_allowed）。
                    let mut found: HashMap<i64, GroupModel> = ScimGroup::find()
                        .filter(GroupCol::GroupId.is_in(unique.iter().copied()))
                        .all(txn)
                        .await
                        .map_err(db_err_500)?
                        .into_iter()
                        .map(|g| (g.group_id, g))
                        .collect();
                    let mut missing: Vec<i64> = Vec::new();
                    for id in &unique {
                        let visible = found.remove(id).is_some_and(|g| {
                            g.del_flag.as_deref() != Some("2")
                                && crate::common::tenant::tenant_allowed(operator_tid, g.tenant_id)
                        });
                        if !visible {
                            missing.push(*id);
                        }
                    }
                    if !missing.is_empty() {
                        missing.sort_unstable();
                        let list = missing
                            .iter()
                            .map(|i| i.to_string())
                            .collect::<Vec<_>>()
                            .join(",");
                        return Err(ScimError::new(404, format!("Group not found: {list}")));
                    }
                    // b472：批量删除此前**完全没有审计** —— 单条 `teardown` 早就写好了
                    // `audit_delete`，批量路径漏了（与 b470 的「单条修了、批量漏了」同型，
                    // 而那类缺口在 review 里看着像有意设计）。
                    // before 必须在 teardown 之前取：teardown 会清成员表并软删组行。
                    for id in &unique {
                        let before = ScimGroup::find_by_id(*id)
                            .one(txn)
                            .await
                            .map_err(db_err_500)?
                            .filter(|g| g.del_flag.as_deref() != Some("2"))
                            .ok_or_else(|| ScimError::new(404, format!("Group not found: {id}")))?;
                        let members = member_ids_of(txn, *id).await?;
                        let before_snapshot = crate::common::audit_snapshot::snapshot_with_members(
                            &before,
                            &members,
                            "scim_group_batch_delete",
                        );
                        teardown_group(txn, *id).await?;
                        crate::service::sys_audit_change_service::record_change(
                            txn,
                            "sys_scim_group",
                            &id.to_string(),
                            crate::service::sys_audit_change_service::ACTION_DELETE,
                            Some(before_snapshot),
                            None,
                            crate::service::sys_audit_change_service::resolve_operator(
                                txn,
                                Some(operator_id),
                                Some(&operator_name_owned),
                            )
                            .await,
                        )
                        .await
                        .map_err(db_err_500)?;
                    }
                    Ok(())
                })
            })
            .await?;
        self.invalidate_perms().await;
        Ok(())
    }

    /// 组 teardown 公共实现（软删 + 清成员/绑定 + 撤仅本组 source 的授权与兼职）
    async fn teardown(
        &self,
        group_id: i64,
        operator_id: Option<i64>,
        operator_name: &str,
    ) -> Result<(), ScimError> {
        // b341：删组会撤 `sys_user_role` / `sys_user_dept` 中 `source='scim:{gid}'` 的行，
        // 与组同步、授权写入同属 RBAC 关联域。此前**单条删除是唯一不抢闸的写入口**
        // （批量版 `admin_batch_delete` 抢了、`create/put/patch` 也抢了）⇒ 删组事务提交后，
        // 并发中的授权写入仍可能落一条"属于已删组"的 `scim:` 授权，而该行引用有效
        // role_id/user_id，读侧一致性检查不会丢弃它 ⇒ 已删组的权限仍在生效。
        let _rbac_guard = self.lock_rbac_bind().await?;
        // b468：删组会撤销该组 source 的全部授权（`sys_user_role` / `sys_user_dept`
        // 里 `source='scim:{gid}'` 的行）—— 这直接让一批用户**失去权限**。
        // b472：before 改到**事务内**读 —— 事务外读到的是另一版本，且
        // teardown 会先清成员表，之后再也读不出「删前组里有哪些人」。
        let operator_name_owned = operator_name.to_string();
        self.db()
            .transaction::<_, (), ScimError>(|txn| {
                Box::pin(async move {
                    let before = ScimGroup::find_by_id(group_id)
                        .one(txn)
                        .await
                        .map_err(db_err_500)?
                        .filter(|g| g.del_flag.as_deref() != Some("2"))
                        .ok_or_else(|| ScimError::new(404, GROUP_NOT_FOUND_MSG))?;
                    // 成员集合也必须在 teardown 之前读（它会把 member 表清空）
                    let members = member_ids_of(txn, group_id).await?;
                    let before_snapshot = crate::common::audit_snapshot::snapshot_with_members(
                        &before,
                        &members,
                        "scim_group_delete",
                    );
                    teardown_group(txn, group_id).await?;
                    crate::service::sys_audit_change_service::record_change(
                        txn,
                        "sys_scim_group",
                        &group_id.to_string(),
                        crate::service::sys_audit_change_service::ACTION_DELETE,
                        Some(before_snapshot),
                        None,
                        crate::service::sys_audit_change_service::resolve_operator(
                            txn,
                            operator_id,
                            Some(&operator_name_owned),
                        )
                        .await,
                    )
                    .await
                    .map_err(db_err_500)?;
                    Ok(())
                })
            })
            .await?;
        self.invalidate_perms().await;
        Ok(())
    }

    // ==================== 用户侧联动 ====================

    /// 用户 deprovision / 删除联动：清该用户全部组成员记录 + 撤全部 scim 来源
    /// 授权与兼职记录（admin 手授保留）。
    /// 用户删除/注销后的 SCIM 关联清理（单个）：委托批量实现，保持一条判据。
    pub async fn cleanup_user_membership(&self, user_id: i64) -> Result<(), ScimError> {
        self.cleanup_users_membership(&[user_id]).await
    }

    /// 批量清理多个用户的 SCIM 关联（b339）。
    ///
    /// 旧实现由调用方逐 id 调单条版：100 个用户 ⇒ 100 个独立事务 + 100 次全量权限缓存
    /// 失效，全部串行，且每个用户各抢一次 `lock:rbac:bind`。这里收敛成**一个事务**
    /// 三条 `user_id IN (...)` DELETE + 一次 `invalidate_perms`。
    pub async fn cleanup_users_membership(&self, user_ids: &[i64]) -> Result<(), ScimError> {
        if user_ids.is_empty() {
            return Ok(());
        }
        let _rbac_guard = self.lock_rbac_bind().await?;
        let ids: Vec<i64> = user_ids.to_vec();
        self.db()
            .transaction::<_, (), ScimError>(|txn| {
                Box::pin(async move {
                    GroupMember::delete_many()
                        .filter(MemberCol::UserId.is_in(ids.clone()))
                        .exec(txn)
                        .await
                        .map_err(db_err_500)?;
                    SysUserRole::delete_many()
                        .filter(UserRoleCol::UserId.is_in(ids.clone()))
                        .filter(UserRoleCol::Source.starts_with("scim:"))
                        .exec(txn)
                        .await
                        .map_err(db_err_500)?;
                    SysUserDept::delete_many()
                        .filter(UserDeptCol::UserId.is_in(ids))
                        .filter(UserDeptCol::Source.starts_with("scim:"))
                        .exec(txn)
                        .await
                        .map_err(db_err_500)?;
                    Ok(())
                })
            })
            .await?;
        self.invalidate_perms().await;
        Ok(())
    }

    async fn find_active(&self, id: i64) -> Result<GroupModel, ScimError> {
        self.find_active_scoped(id, self.tenant_id).await
    }

    /// 按指定租户上下文读取活跃组（scope_tid=0 放行任意租户；否则须同租户）
    async fn find_active_scoped(&self, id: i64, scope_tid: i64) -> Result<GroupModel, ScimError> {
        ScimGroup::find_by_id(id)
            .one(self.db())
            .await
            .map_err(db_err_500)?
            .filter(|g| {
                g.del_flag.as_deref() != Some("2")
                    && crate::common::tenant::tenant_allowed(scope_tid, g.tenant_id)
            })
            .ok_or_else(|| ScimError::new(404, "Group not found"))
    }
}

// ==================== 管理端行结构 ====================

/// 管理端列表行（ts-rs 导出供前端）
#[derive(Debug, serde::Serialize, ts_rs::TS, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
#[ts(export, export_to = "ScimGroupAdminRow.ts", rename_all = "camelCase")]
#[schema(as = ScimGroupAdminRow)]
pub struct ScimGroupAdminRow {
    pub group_id: i64,
    pub display_name: String,
    pub external_id: Option<String>,
    pub mapping_type: String,
    pub member_count: u64,
    pub binding_count: u64,
    pub create_time: Option<String>,
}

// ==================== 事务内联动引擎（free fn，便于测试与复用） ====================

fn db_err_500(e: sea_orm::DbErr) -> ScimError {
    scim_db_error(e)
}

/// b580：SCIM 组行显式列 + `update_time` 快照 CAS（含存量 NULL）。
///
/// 只在组仍存活（`del_flag` 为 NULL 或非 `'2'`）且版本未推进时落笔；返回影响行数，
/// 落败由调用方经 `classify_group_write_miss` 区分 409 冲突 / 404 已删，杜绝
/// 陈旧快照覆盖、软删组复活与并发双删重复写审计。
async fn update_group_if_snapshot_unchanged<C: ConnectionTrait>(
    conn: &C,
    group_id: i64,
    snapshot_update_time: Option<chrono::NaiveDateTime>,
    am: GroupAM,
) -> Result<u64, sea_orm::DbErr> {
    let mut query = ScimGroup::update_many()
        .set(am)
        .filter(GroupCol::GroupId.eq(group_id))
        .filter(crate::common::alive::del_flag_alive_condition(
            GroupCol::DelFlag,
        ));
    query = match snapshot_update_time {
        Some(t) => query.filter(GroupCol::UpdateTime.eq(t)),
        None => query.filter(GroupCol::UpdateTime.is_null()),
    };
    Ok(query.exec(conn).await?.rows_affected)
}

/// b580：组行快照 CAS 落败后的 409/404 裁决（含软删与 NULL 存活判据）。
async fn classify_group_write_miss<C: ConnectionTrait>(
    conn: &C,
    group_id: i64,
) -> Result<ScimError, sea_orm::DbErr> {
    let latest = ScimGroup::find_by_id(group_id).one(conn).await?;
    let alive = latest.is_some_and(|g| g.del_flag.as_deref() != Some("2"));
    Ok(if alive {
        ScimError::new(409, GROUP_WRITE_CONFLICT_MSG)
    } else {
        ScimError::new(404, GROUP_NOT_FOUND_MSG)
    })
}

/// b580：组绑定目标集合（升序去重），供管理端更新审计记录绑定 diff。
async fn binding_ids_of<C: ConnectionTrait>(
    conn: &C,
    group_id: i64,
) -> Result<Vec<i64>, ScimError> {
    let rows = GroupBinding::find()
        .filter(BindingCol::GroupId.eq(group_id))
        .all(conn)
        .await
        .map_err(db_err_500)?;
    let mut ids: Vec<i64> = rows.into_iter().map(|b| b.target_id).collect();
    ids.sort_unstable();
    ids.dedup();
    Ok(ids)
}

/// b580：管理端组更新复合审计快照 = 组抬头 + 成员集合 + 绑定目标集合。
fn snapshot_group_with_bindings<T: serde::Serialize + ?Sized>(
    group: &T,
    members: &[i64],
    bindings: &[i64],
    site: &str,
) -> serde_json::Value {
    let mut base = crate::common::audit_snapshot::snapshot_with_members(group, members, site);
    if let Some(obj) = base.as_object_mut() {
        let mut sorted = bindings.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        obj.insert(
            "_binding_targets".to_string(),
            serde_json::Value::Array(sorted.into_iter().map(serde_json::Value::from).collect()),
        );
    }
    base
}

/// 把"按 group_id 分组计数"的查询收敛成 `group_id → 行数` 映射。
///
/// 缺省即 0 由调用方补：SQL 的 GROUP BY 不返回零行分组，而页面要显示 0 而不是空。
async fn group_counts<E: EntityTrait>(
    query: Select<E>,
    db: &DatabaseConnection,
) -> Result<HashMap<i64, u64>, sea_orm::DbErr> {
    Ok(query
        .into_tuple::<(i64, i64)>()
        .all(db)
        .await?
        .into_iter()
        .map(|(id, n)| (id, n.clamp(0, i64::MAX) as u64))
        .collect())
}

/// 解析 members value（PATCH value 形态：[{value:"1"}] 或 ["1"]）
fn parse_member_values(value: &serde_json::Value) -> Result<Vec<i64>, ScimError> {
    let mut ids = Vec::new();
    match value {
        serde_json::Value::Array(arr) => {
            for item in arr {
                let v = match item {
                    serde_json::Value::String(s) => s.clone(),
                    serde_json::Value::Object(_) => item
                        .get("value")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| ScimError::new(400, "members[].value is required"))?
                        .to_string(),
                    _ => return Err(ScimError::new(400, "members 值格式不合法")),
                };
                let uid: i64 = v
                    .parse()
                    .map_err(|_| ScimError::new(400, format!("invalid member value: {v}")))?;
                if !ids.contains(&uid) {
                    ids.push(uid);
                }
            }
        }
        serde_json::Value::Object(_) => {
            return parse_member_values(&serde_json::Value::Array(vec![value.clone()]));
        }
        serde_json::Value::Null => {}
        _ => return Err(ScimError::new(400, "members 值格式不合法")),
    }
    Ok(ids)
}

/// 校验成员用户存在且未软删（fail-fast，IdP 重试语义），并校验其**与本组同租户**
/// （b153 项 1 / N-152-C，判据与读侧共用 [`crate::common::tenant::grant_ends_match`]：
/// 组成员会拿到本组绑定的角色/部门，跨租成员 ⇒ 落下的 `sys_user_role` 行写了也不生效）。
/// 插入成员记录（唯一约束兜底防重——重复插入视为幂等成功）
async fn insert_member<C: ConnectionTrait>(
    txn: &C,
    group_id: i64,
    user_id: i64,
    now: chrono::NaiveDateTime,
) -> Result<(), ScimError> {
    let am = MemberAM {
        group_id: Set(group_id),
        user_id: Set(user_id),
        create_time: Set(Some(now)),
    };
    match GroupMember::insert(am).exec(txn).await {
        Ok(_) => Ok(()),
        Err(e) if is_unique_violation(&e) => Ok(()),
        Err(e) => Err(db_err_500(e)),
    }
}

/// 批量插入成员（b323 性能：M 行一条 INSERT … ON CONFLICT DO NOTHING——IdP 全量
/// 同步数百人组时，逐成员单行 INSERT 会把事务持锁时间线性放大）。
/// 语义与 [`insert_member`] 逐字一致：唯一冲突 = 幂等成功。
/// 读某组的成员 user_id 集合（升序、去重），供审计复合快照使用（b472）。
///
/// 为什么单独一个函数：4 处审计调用（create / put / patch / delete）都要它，
/// 各写一遍就会出现「某一处忘了排序」⇒ 同样两组成员产出不同快照 ⇒
/// diff 里永远显示"改过"。排序与去重在这里做**一次**。
async fn member_ids_of<C: ConnectionTrait>(conn: &C, group_id: i64) -> Result<Vec<i64>, ScimError> {
    let rows = GroupMember::find()
        .filter(MemberCol::GroupId.eq(group_id))
        .all(conn)
        .await
        .map_err(db_err_500)?;
    let mut ids: Vec<i64> = rows.iter().map(|m| m.user_id).collect();
    ids.sort_unstable();
    ids.dedup();
    Ok(ids)
}

async fn insert_members_batch<C: ConnectionTrait>(
    txn: &C,
    group_id: i64,
    user_ids: &[i64],
    now: chrono::NaiveDateTime,
) -> Result<(), ScimError> {
    if user_ids.is_empty() {
        return Ok(());
    }
    let ams: Vec<MemberAM> = user_ids
        .iter()
        .map(|uid| MemberAM {
            group_id: Set(group_id),
            user_id: Set(*uid),
            create_time: Set(Some(now)),
        })
        .collect();
    GroupMember::insert_many(ams)
        .on_conflict(
            sea_orm::sea_query::OnConflict::columns([MemberCol::GroupId, MemberCol::UserId])
                .do_nothing()
                .to_owned(),
        )
        .exec(txn)
        .await
        .map_err(db_err_500)?;
    Ok(())
}

/// 批量成员校验（b323）：一次 `find_by_ids` 取回未删用户，缺失集 400、跨租集 403
/// （与单条成员校验同码同语义，只是把"首个违规"扩展为"违规明细全列"）。
async fn validate_members_batch<C: ConnectionTrait>(
    txn: &C,
    user_ids: &[i64],
    group_tid: i64,
) -> Result<(), ScimError> {
    if user_ids.is_empty() {
        return Ok(());
    }
    // §一.16 投影读：本函数只消费 (user_id, tenant_id)——select_only 投影两列，
    // 不把 password 摘要等整行读进内存（形状守卫 user_table_reads_must_project_columns）
    let found: std::collections::HashMap<i64, i64> = sys_user::Entity::find()
        .select_only()
        .column(sys_user::Column::UserId)
        .column(sys_user::Column::TenantId)
        .filter(sys_user::Column::UserId.is_in(user_ids.to_vec()))
        .filter(crate::common::alive::user_alive_condition())
        .into_tuple::<(i64, i64)>()
        .all(txn)
        .await
        .map_err(db_err_500)?
        .into_iter()
        .collect();
    let missing: Vec<i64> = user_ids
        .iter()
        .filter(|uid| !found.contains_key(uid))
        .copied()
        .collect();
    if !missing.is_empty() {
        return Err(ScimError::new(
            400,
            format!("member user not found: {missing:?}"),
        ));
    }
    let cross_tenant: Vec<i64> = user_ids
        .iter()
        .filter(|uid| {
            found
                .get(uid)
                .is_some_and(|utid| !crate::common::tenant::grant_ends_match(group_tid, *utid))
        })
        .copied()
        .collect();
    if !cross_tenant.is_empty() {
        return Err(ScimError::new(
            403,
            format!("成员用户与本组不属于同一租户: {cross_tenant:?}"),
        ));
    }
    Ok(())
}

/// 删除成员记录
async fn delete_member<C: ConnectionTrait>(
    txn: &C,
    group_id: i64,
    user_id: i64,
) -> Result<(), ScimError> {
    GroupMember::delete_many()
        .filter(MemberCol::GroupId.eq(group_id))
        .filter(MemberCol::UserId.eq(user_id))
        .exec(txn)
        .await
        .map_err(db_err_500)?;
    Ok(())
}

/// 唯一约束冲突识别（b478：收敛到 `common::db_error` 的单一事实源）。
///
/// 原实现是本文件自己的一份大小写双写匹配（`UNIQUE` / `unique` / `duplicate` /
/// `Duplicate`），与 `repository::op_recording` / `shared_store::local_store` /
/// 判据侧共 4 份副本、口径各不相同（`local_store` 那份多判 `1062`）。现在只做委托：
/// 三方言的标记子串（含 MySQL 错误码）由 `common::db_error` 统一维护。
/// 插入前已业务判重，此处仅兜底并发窗口。
fn is_unique_violation(e: &sea_orm::DbErr) -> bool {
    crate::common::db_error::is_unique_violation(e)
}

/// 组的授权目标集合（b71 N+1 治理：从 `grant_member` 内移出，改由调用方**按组一次加载**；
/// 原实现每个成员都重读同一批 `sys_scim_group_binding` 行）。
async fn member_target_ids<C: ConnectionTrait>(
    txn: &C,
    group_id: i64,
) -> Result<Vec<i64>, ScimError> {
    Ok(GroupBinding::find()
        .filter(BindingCol::GroupId.eq(group_id))
        .all(txn)
        .await
        .map_err(db_err_500)?
        .into_iter()
        .map(|b| b.target_id)
        .collect())
}

/// 组成员 grant 的批形态：一次 `is_in` 存在性查询取出该用户已持有的目标，只为缺失目标插入。
///
/// b71 N+1 治理：原实现（`grant_member` / `grant_single`）对每个目标单独 `.one(txn)` 点查，
/// 绑定 diff 场景放大为 `目标数 × 成员数` 次查询。语义保持不变：
/// **已存在的行（admin 手授或其它组来源）一律跳过、不覆盖来源**；未知 `mapping_type` 静默跳过
/// （与旧 `grant_single` 一致，`grant_member` 侧的显式报错由自身守卫保留）。
async fn grant_member_targets<C: ConnectionTrait>(
    txn: &C,
    group_id: i64,
    mapping_type: &str,
    user_id: i64,
    targets: &[i64],
) -> Result<(), ScimError> {
    if targets.is_empty() {
        return Ok(());
    }
    let src = scim_source(group_id);
    match mapping_type {
        MAPPING_ROLE => {
            let held: std::collections::HashSet<i64> = SysUserRole::find()
                .filter(UserRoleCol::UserId.eq(user_id))
                .filter(UserRoleCol::RoleId.is_in(targets))
                .all(txn)
                .await
                .map_err(db_err_500)?
                .into_iter()
                .map(|r| r.role_id)
                .collect();
            // b323：per-target 循环 INSERT → 一条 insert_many（T 目标 = 1 条语句；
            // IdP 全量同步数百成员 × 多绑定角色时事务持锁时间线性放大）。
            // b283 的 ON CONFLICT DO NOTHING 语义逐字保留（"已存在"= 幂等成功，
            // PG 事务不置 aborted）。
            let new_roles: Vec<UserRoleAM> = targets
                .iter()
                .filter(|t| !held.contains(t))
                .map(|role_id| UserRoleAM {
                    user_id: Set(user_id),
                    role_id: Set(*role_id),
                    source: Set(src.clone()),
                })
                .collect();
            if !new_roles.is_empty() {
                SysUserRole::insert_many(new_roles)
                    .on_conflict(
                        sea_orm::sea_query::OnConflict::columns([
                            UserRoleCol::UserId,
                            UserRoleCol::RoleId,
                        ])
                        .do_nothing()
                        .to_owned(),
                    )
                    .exec(txn)
                    .await
                    .map_err(db_err_500)?;
            }
        }
        MAPPING_DEPT => {
            let held: std::collections::HashSet<i64> = SysUserDept::find()
                .filter(UserDeptCol::UserId.eq(user_id))
                .filter(UserDeptCol::DeptId.is_in(targets))
                .all(txn)
                .await
                .map_err(db_err_500)?
                .into_iter()
                .map(|d| d.dept_id)
                .collect();
            // b323：同 role 分支——per-target 循环 INSERT → 一条 insert_many
            let new_depts: Vec<UserDeptAM> = targets
                .iter()
                .filter(|t| !held.contains(t))
                .map(|dept_id| UserDeptAM {
                    id: sea_orm::NotSet,
                    user_id: Set(user_id),
                    dept_id: Set(*dept_id),
                    source: Set(src.clone()),
                    create_time: Set(Some(crate::common::datetime::now_naive())),
                })
                .collect();
            if !new_depts.is_empty() {
                SysUserDept::insert_many(new_depts)
                    .on_conflict(
                        sea_orm::sea_query::OnConflict::columns([
                            UserDeptCol::UserId,
                            UserDeptCol::DeptId,
                        ])
                        .do_nothing()
                        .to_owned(),
                    )
                    .exec(txn)
                    .await
                    .map_err(db_err_500)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// 组成员 grant（联动引擎核心）：
/// - role 组：绑定角色逐个 upsert sys_user_role(source='scim:{gid}')；
///   行已存在（admin/其它组来源）→ 跳过（不覆盖）
/// - dept 组：绑定部门 upsert sys_user_dept(source='scim:{gid}')；已有
///   admin 行同部门 → 跳过（人工优先）
///
/// `targets` 由调用方按组一次加载（见 [`member_target_ids`]）；未知 mappingType 且
/// 确有绑定时才报错（与改造前的循环体语义逐字一致）。
async fn grant_member<C: ConnectionTrait>(
    txn: &C,
    group_id: i64,
    mapping_type: &str,
    user_id: i64,
    targets: &[i64],
) -> Result<(), ScimError> {
    if !targets.is_empty() && !matches!(mapping_type, MAPPING_ROLE | MAPPING_DEPT) {
        return Err(ScimError::new(
            500,
            format!("未知 mappingType: {mapping_type}"),
        ));
    }
    grant_member_targets(txn, group_id, mapping_type, user_id, targets).await
}

/// 组成员 revoke（只撤本组 source 行；admin 手授与其它组来源不动）
async fn revoke_member<C: ConnectionTrait>(
    txn: &C,
    group_id: i64,
    user_id: i64,
) -> Result<(), ScimError> {
    let src = scim_source(group_id);
    SysUserRole::delete_many()
        .filter(UserRoleCol::UserId.eq(user_id))
        .filter(UserRoleCol::Source.eq(&src))
        .exec(txn)
        .await
        .map_err(db_err_500)?;
    SysUserDept::delete_many()
        .filter(UserDeptCol::UserId.eq(user_id))
        .filter(UserDeptCol::Source.eq(&src))
        .exec(txn)
        .await
        .map_err(db_err_500)?;
    Ok(())
}

/// 成员全量 diff（PUT / replace members 语义）：重放同一列表零副作用。
/// added → 成员记录 + grant；removed → 撤销（仅本组 source）+ 成员记录删除。
async fn diff_members<C: ConnectionTrait>(
    txn: &C,
    group_id: i64,
    mapping_type: &str,
    new_members: &[i64],
    now: chrono::NaiveDateTime,
) -> Result<(), ScimError> {
    let current = GroupMember::find()
        .filter(MemberCol::GroupId.eq(group_id))
        .all(txn)
        .await
        .map_err(db_err_500)?;
    let current_ids: Vec<i64> = current.iter().map(|m| m.user_id).collect();
    // b71：绑定集合一次加载，供全部新增成员复用
    let targets = member_target_ids(txn, group_id).await?;
    // b323：新增集批量插入（一条 insert_many）+ 每成员 grant 的内部已批量化；
    // 删除路径保持逐条（revoke 带 source 谓词的单行 DELETE，量小且语义独立）
    let to_add: Vec<i64> = new_members
        .iter()
        .filter(|uid| !current_ids.contains(uid))
        .copied()
        .collect();
    if !to_add.is_empty() {
        insert_members_batch(txn, group_id, &to_add, now).await?;
        for uid in &to_add {
            grant_member(txn, group_id, mapping_type, *uid, &targets).await?;
        }
    }
    for uid in &current_ids {
        if !new_members.contains(uid) {
            delete_member(txn, group_id, *uid).await?;
            revoke_member(txn, group_id, *uid).await?;
        }
    }
    Ok(())
}

/// 绑定集合全量 diff（管理端改绑定）：对全组成员按新绑定集合联动。
/// added 目标 × 全成员 grant；removed 目标 × 全成员 revoke（仅本组 source 行）。
async fn apply_bindings_diff<C: ConnectionTrait>(
    txn: &C,
    group_id: i64,
    mapping_type: &str,
    new_targets: &[i64],
    _now: chrono::NaiveDateTime,
) -> Result<(), ScimError> {
    let current = GroupBinding::find()
        .filter(BindingCol::GroupId.eq(group_id))
        .all(txn)
        .await
        .map_err(db_err_500)?;
    let current_ids: Vec<i64> = current.iter().map(|b| b.target_id).collect();
    let members = GroupMember::find()
        .filter(MemberCol::GroupId.eq(group_id))
        .all(txn)
        .await
        .map_err(db_err_500)?;
    // 新增目标：插入绑定 + 全成员 grant
    //
    // b71 N+1 治理：原实现按 `目标 × 成员` 逐个点查再插入（T×M 次查询）；改为先收集本轮
    // 新增目标，再**按成员**做一次 `is_in` 批量存在性查询（M 次查询 + 仅缺失项插入）。
    // "已存在行跳过、不覆盖来源"的语义不变。
    let mut added: Vec<i64> = Vec::new();
    for t in new_targets {
        if current_ids.contains(t) {
            continue;
        }
        let am = BindingAM {
            id: sea_orm::NotSet,
            group_id: Set(group_id),
            target_id: Set(*t),
            create_time: Set(Some(crate::common::datetime::now_naive())),
        };
        if let Err(e) = GroupBinding::insert(am).exec(txn).await
            && !is_unique_violation(&e)
        {
            return Err(db_err_500(e));
        }
        added.push(*t);
    }
    for m in &members {
        grant_member_targets(txn, group_id, mapping_type, m.user_id, &added).await?;
    }
    // 移除目标：全成员 revoke 该目标（仅本组 source）+ 删绑定
    for t in &current_ids {
        if !new_targets.contains(t) {
            let src = scim_source(group_id);
            match mapping_type {
                MAPPING_ROLE => {
                    SysUserRole::delete_many()
                        .filter(UserRoleCol::RoleId.eq(*t))
                        .filter(UserRoleCol::Source.eq(&src))
                        .exec(txn)
                        .await
                        .map_err(db_err_500)?;
                }
                MAPPING_DEPT => {
                    SysUserDept::delete_many()
                        .filter(UserDeptCol::DeptId.eq(*t))
                        .filter(UserDeptCol::Source.eq(&src))
                        .exec(txn)
                        .await
                        .map_err(db_err_500)?;
                }
                _ => {}
            }
            GroupBinding::delete_many()
                .filter(BindingCol::GroupId.eq(group_id))
                .filter(BindingCol::TargetId.eq(*t))
                .exec(txn)
                .await
                .map_err(db_err_500)?;
        }
    }
    Ok(())
}

/// 组删除 teardown：软删组 + 清成员/绑定 + 撤仅本组 source 的授权与兼职。
/// b580：软删行先按活跃快照 CAS 抢占版本，再做级联清理；重复/竞态删除返回 404，
/// 不复写已删组、不重复写 DELETE 审计。
async fn teardown_group(txn: &DatabaseTransaction, group_id: i64) -> Result<(), ScimError> {
    let now = crate::common::datetime::now_naive();
    let src = scim_source(group_id);
    let g = ScimGroup::find_by_id(group_id)
        .one(txn)
        .await
        .map_err(db_err_500)?
        .filter(|g| g.del_flag.as_deref() != Some("2"))
        .ok_or_else(|| ScimError::new(404, GROUP_NOT_FOUND_MSG))?;
    // 释放唯一键 `uk_scim_group_external_id`（唯一索引不含 del_flag）：
    // IdP 侧删组后常用**同一个 externalId** 重新下发，占用不放会让 create 恒 409"已存在"，
    // 而该组在管理端又已不可见 —— 死路。改名规则与全仓一致（见 common::soft_delete_key）。
    let freed_external_id = g
        .external_id
        .as_deref()
        .map(|ext| crate::common::soft_delete_key::freed_key(ext, group_id, 255));
    let mut am = GroupAM {
        del_flag: Set(Some("2".to_string())),
        update_time: Set(Some(now)),
        ..Default::default()
    };
    if let Some(freed) = freed_external_id {
        am.external_id = Set(Some(freed));
    }
    let changed = update_group_if_snapshot_unchanged(txn, group_id, g.update_time, am)
        .await
        .map_err(db_err_500)?;
    if changed != 1 {
        return Err(classify_group_write_miss(txn, group_id)
            .await
            .map_err(db_err_500)?);
    }
    // 撤销授权/兼职（仅本组来源）
    SysUserRole::delete_many()
        .filter(UserRoleCol::Source.eq(&src))
        .exec(txn)
        .await
        .map_err(db_err_500)?;
    SysUserDept::delete_many()
        .filter(UserDeptCol::Source.eq(&src))
        .exec(txn)
        .await
        .map_err(db_err_500)?;
    // 清成员/绑定
    GroupMember::delete_many()
        .filter(MemberCol::GroupId.eq(group_id))
        .exec(txn)
        .await
        .map_err(db_err_500)?;
    GroupBinding::delete_many()
        .filter(BindingCol::GroupId.eq(group_id))
        .exec(txn)
        .await
        .map_err(db_err_500)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    /// b331：SCIM 组的所有写事务（增/改成员、改绑定、删组、批量删、deprovision）
    /// 都会改写 sys_user_role / sys_user_dept，而权限缓存 perm:user:* 内含 roles+
    /// permissions、TTL 300s。任何一处写事务后漏失效 ⇒ 撤权后最长 5 分钟仍持旧权限。
    /// 判据取"写事务数 == 失效数"等式（不是逐点 contains，漏一处即红），并把
    /// 采集面下限钉到 7 防扫描塌缩；失效 helper 必须委托 common::perm_cache 唯一实现。
    #[test]
    fn every_group_write_invalidates_perm_cache_after_commit() {
        let src = include_str!("scim_group_service.rs");
        // 只扫生产段：测试模块的夹具若含相同字面量会污染计数
        let prod = src.split("#[cfg(test)]").next().unwrap_or(src);
        let txns = prod.matches(".transaction::<").count();
        let invalidations = prod.matches("self.invalidate_perms().await").count();
        assert!(txns >= 7, "写事务采集面塌缩（实际 {txns}），守卫失去意义");
        assert_eq!(
            txns, invalidations,
            "每个写事务提交后必须恰好失效一次权限缓存（写事务 {txns} / 失效 {invalidations}）——\
             漏一处即撤权后 5 分钟仍持旧权限"
        );
        // 失效 helper 本体必须委托单一实现，不得自己 SCAN/DEL（同 perm_cache.rs 接线锁纪律）
        let at = prod
            .find("async fn invalidate_perms")
            .expect("invalidate_perms helper 消失，站点清单需同步");
        let tail = &prod[at..];
        let body_end = tail.find("\n    }").expect("helper 体边界");
        let body = &tail[..body_end];
        assert!(
            body.contains("invalidate_all_perm_cache(&self.store"),
            "invalidate_perms 未委托 common::perm_cache 唯一实现"
        );
        assert!(
            !body.contains(".scan("),
            "invalidate_perms 自己 SCAN ⇒ 失效面会漂移"
        );
    }

    /// b202：组 externalId 查重的两处站点（create_user/create_group 与 put_user）
    /// 都必须带精确 tenant 谓词，与唯一索引 uk_scim_group_tenant_external
    /// (tenant_id, external_id) 的复合口径一致。修复前 create 站点缺该谓词 ⇒
    /// 他租户同 ext 被误判 409，合法建组被拒。
    /// 可证伪：删掉任一处 `.filter(...TenantId.eq(...))` 即变红。
    #[test]
    fn external_id_checks_are_tenant_scoped() {
        let src = include_str!("scim_group_service.rs");
        // 逐行扫描：每条 `ExternalId.eq(ext)` 查询站点，向上看 3 行内是否出现
        // `GroupCol::TenantId.eq(` 谓词。按行而非字节切片，避免切进 UTF-8 中文字符中。
        let lines: Vec<&str> = src.lines().collect();
        let check_sites: Vec<usize> = lines
            .iter()
            .enumerate()
            .filter(|(_, ln)| {
                ln.trim_start()
                    .starts_with(".filter(GroupCol::ExternalId.eq(ext))")
            })
            .map(|(i, _)| i)
            .collect();
        assert_eq!(
            check_sites.len(),
            2,
            "create 与 put 两处 externalId 查重都必须在（实际 {}）",
            check_sites.len()
        );
        for (n, &i) in check_sites.iter().enumerate() {
            // 两处谓词相对 ExternalId 行的位置不同（create 在后、put 在前），故上下都看。
            let hi = (i + 2).min(lines.len().saturating_sub(1));
            let window: String = lines[i.saturating_sub(3)..=hi].join("\n");
            assert!(
                window.contains("GroupCol::TenantId.eq("),
                "第 {} 处 externalId 查重缺 tenant 谓词 ⇒ 跨租户误判 409",
                n + 1
            );
        }
    }

    /// b326 铁律3同族形状锁：SCIM list 裸 SQL、管理端 list、成员批量投影校验
    /// 三处读点必须统一走 `common::alive` 的共享判据，不得再出现裸
    /// `DelFlag.ne("2")` 或 `del_flag <> '2'`。
    ///
    /// 唯一保留的 `.ne("2")` 是 `parse_member_ids` 里内联的
    /// `Condition::any().add(ne).add(is_null)`（不在 11 处候选内，且 NULL-safe），
    /// 故判据按「裸 filter 形态 OR 出现数 > 1」判定，并要求它必须伴随 `is_null`。
    /// 反例夹具把修复前的两种裸形态喂给同一判据，必须判红——证明锁可证伪。
    #[test]
    fn no_bare_del_flag_predicate_survives_in_production_code() {
        fn forbidden(text: &str) -> bool {
            text.contains("del_flag <> '2'")
                || text.contains(".filter(GroupCol::DelFlag.ne(\"2\"))")
                || text.contains(".filter(sys_user::Column::DelFlag.ne(\"2\"))")
                || text.matches("DelFlag.ne(\"2\")").count() > 1
        }
        let view = crate::common::prod_scan::prod_file(
            "src/service/scim_group_service.rs",
            &crate::common::prod_scan::Scan::default(),
        )
        .text();
        assert!(
            !forbidden(&view),
            "SCIM 组三处读点不得再留裸删除判据（NULL 存活组会被漏）"
        );
        assert!(
            view.contains(".add(sys_user::Column::DelFlag.is_null())"),
            "唯一保留的内联 .ne(\"2\") 必须伴随 IS NULL 分支"
        );
        assert!(
            view.contains("USER_ALIVE_SQL"),
            "SCIM list/count 必须拼共享裸 SQL 常量"
        );
        // 注意：cargo fmt 会把 `crate::common::alive::del_flag_alive_condition(\n
        // GroupCol::DelFlag,\n)` 折成多行，断言必须对空白不敏感（b280 needle 陈旧教训），
        // 否则一次合法格式化就打碎形状锁。
        let squeezed: String = view.split_whitespace().collect();
        assert!(
            squeezed.contains("del_flag_alive_condition(GroupCol::DelFlag,)"),
            "管理端 list 必须走共享泛型构造器"
        );
        assert!(
            view.contains("user_alive_condition()"),
            "成员批量投影校验必须走 sys_user 具名构造器"
        );

        // 反例夹具：修复前的裸形态必须被判据抓住。
        assert!(
            forbidden("let mut where_clause = String::from(\"del_flag <> '2'\");"),
            "反例夹具失效：判据抓不到裸 SQL"
        );
        assert!(
            forbidden("let mut q = ScimGroup::find().filter(GroupCol::DelFlag.ne(\"2\"));"),
            "反例夹具失效：判据抓不到裸 GroupCol.ne"
        );
        assert!(
            forbidden(
                "let found = sys_user::Entity::find().filter(sys_user::Column::DelFlag.ne(\"2\"));"
            ),
            "反例夹具失效：判据抓不到裸 sys_user.ne"
        );
    }
}

#[cfg(test)]
mod b472_audit_snapshot_tests {
    /// b472：SCIM 组的审计快照必须**含成员集合**（复合快照）。
    ///
    /// ## 立的案
    ///
    /// `sys_scim_group` 抬头只有 `display_name` / `external_id` / `mapping_type`，
    /// 而「这个组里现在有谁」在 `sys_scim_group_member`。只记抬头快照时，
    /// 审计答不出「这次改前/改后有哪些成员」—— 而组成员变更是
    /// **「谁能访问什么」的间接授予路径**。
    ///
    /// b470 把它记为「已知取舍」，b472 补上。选择复合快照而不是逐成员留痕，
    /// 是因为后者会在一次 500 人同步里产出 500 条裸关联记录，反而淹没
    /// 「哪个组被谁改过」这个真信号。
    ///
    /// ## 判据钉什么
    ///
    /// 三件事缺一都会退化成「看起来记了、实际答不出」：
    /// 1. 用了 `snapshot_with_members`（不是裸 `&group`）
    /// 2. **四条写路径全覆盖**（create / put / patch / delete）
    /// 3. before 的成员在**变更动作之前**读（否则两侧同值）
    #[test]
    fn b472_scim_group_audit_snapshots_carry_members() {
        let src = include_str!("scim_group_service.rs");
        let prod = src.split("#[cfg(test)]").next().unwrap_or(src);

        // 1) **每个站点**都必须用复合快照通道。
        //
        // ⚠ 首版写的是「全文件出现 ≥6 次」，结果删掉任一站点后仍有 7 次 ⇒
        // 判据照绿（M1 变异逃逸）。这与 b463/b468 那两次同型：
        // **全局计数看不见"某一处被删"，必须按站点逐个断言**。
        let n = prod.matches("snapshot_with_members(").count();
        assert!(
            n >= 7,
            "SCIM 组审计必须用 snapshot_with_members 构造复合快照（当前 {n} 处，应 ≥7）—— \
             只记抬头答不出「这个组里现在有谁」"
        );

        // 2) 四条写路径都要有（按 site 名逐个点名，防某一支被漏）
        for site in [
            "scim_group_create",
            "scim_group_put_before",
            "scim_group_put_after",
            "scim_group_patch_before",
            "scim_group_patch_after",
            "scim_group_delete",
            "scim_group_batch_delete",
        ] {
            // ⚠ 必须钉**调用形态**（`"site"` 出现在 `snapshot_with_members(` 的实参里），
            // 不能只钉站点名出现在文件里 —— 换成 `snapshot_or_null(&group, "site")`
            // 时站点名仍在，判据照绿（M1 变异正是这么逃的，第 2 次自吞）。
            let needle = format!("\"{site}\",");
            assert!(
                prod.contains(&needle),
                "缺少审计站点 {site} —— 四条写路径（create/put/patch/delete 含批量）\
                 必须全覆盖；漏一支的那条路径改组成员就不留痕"
            );
            // 且该站点必须由 snapshot_with_members 承载
            let idx = prod.find(&needle).expect("刚断言过");
            // ⚠ 不能用 `idx - 400` 直接切：源码含中文，按字节截断会落在
            // UTF-8 字符中间而 panic（本仓第 3 次撞到，b462/b469 各一次）。
            let window_start = prod[..idx]
                .char_indices()
                .rev()
                .nth(400)
                .map(|(i, _)| i)
                .unwrap_or(0);
            let window = &prod[window_start..idx];
            assert!(
                window.contains("snapshot_with_members("),
                "站点 {site} 必须由 snapshot_with_members 构造（当前用的是裸实体快照）—— \
                 那样审计答不出「这个组里现在有谁」"
            );
        }

        // 3) before 的成员必须早于改动。put 的 diff_members 会清/建成员表，
        //    patch 的 op 循环同理 —— 两处读点都要在动作之前。
        let put_before = prod
            .find("let before_members = member_ids_of(txn, m.group_id)")
            .expect("put 必须先读 before_members");
        let put_diff = prod
            .find("diff_members(txn, group.group_id")
            .expect("put 必须有 diff_members");
        assert!(
            put_before < put_diff,
            "put 的 before_members 必须在 diff_members **之前**读 —— \
             改完再读拿到的是终态，before/after 两侧同值"
        );

        // patch 的 before 同理：在 `let mut current` 之前
        let patch_before = prod
            .find("let before_members = member_ids_of(txn, m.group_id)")
            .expect("patch 必须先读 before_members");
        let patch_current = prod
            .find("let mut current: GroupModel = ScimGroup::find_by_id(m.group_id)")
            .expect("patch 有 current");
        assert!(
            patch_before < patch_current,
            "patch 的 before_members 必须在 op 循环之前读（循环会直接改库）"
        );
    }

    /// b472：**批量删除与单条删除必须同口径留痕**。
    ///
    /// ## 立的案
    ///
    /// 单条 `teardown` 早就写好了 `audit_delete`；`admin_batch_delete` 里
    /// **完全没有** —— 删 100 个组，审计里一行都没有。
    ///
    /// 这与 b470 抓到的 `delete_role` / `delete_roles` 是同一型：
    /// **单条修了、批量漏了**。而那类缺口在 review 里看着像有意设计
    /// （「批量大概是不需要吧」），所以特别需要一条判据钉住。
    #[test]
    fn b472_batch_and_single_delete_both_leave_audit() {
        let src = include_str!("scim_group_service.rs");
        let prod = src.split("#[cfg(test)]").next().unwrap_or(src);

        // ⚠ 站点名「出现在文件里」不算数 —— 把它赋给一个局部变量就能骗过
        // `contains`（M3 变异正是这么逃的，本轮第 3 次自吞）。
        // 判据要钉**它真的是审计调用的 site 实参**：`snapshot_with_members(` 的
        // 末位实参、或 `record_change` 之前的标识。
        // 这里钉两件事：① 站点名成对出现在 snapshot_with_members 的实参位置；
        // ② 该站点所在的代码块里确实有 `record_change(`。
        for site in ["scim_group_delete", "scim_group_batch_delete"] {
            let needle = format!("\"{site}\",");
            let mut from = 0usize;
            let mut found_with_audit = false;
            while let Some(pos) = prod[from..].find(&needle) {
                let idx = from + pos;
                from = idx + 1;
                // 站点名之前 400 字符内必须有 snapshot_with_members(
                let ws = prod[..idx]
                    .char_indices()
                    .rev()
                    .nth(400)
                    .map(|(i, _)| i)
                    .unwrap_or(0);
                let before = &prod[ws..idx];
                if !before.contains("snapshot_with_members(") {
                    continue;
                }
                // ⚠ 「之后 N 字符内有 record_change」这种窗口判定**会串到别处**：
                // 变异删掉本处调用后，文件里单条删除的 `record_change(` 在
                // 2335 字符外，而窗口若放宽就会命中它 ⇒ 判据照绿（M3 逃逸两次）。
                //
                // 正确做法：以**语句边界**为界 —— 站点名在
                // `snapshot_with_members(...)` 的实参里，其所在语句的收尾是
                // `);`；紧随其后的下一次审计调用必须属于**同一个 for 循环体**
                // （同缩进层级）。这里用「站点名之后到下一个 `for ` 或函数尾」
                // 作为作用域，再在其中找 `record_change(`。
                let scope_end = {
                    let rest = &prod[idx..];
                    // 先找下一个同缩进（24 空格）的 `for `
                    let by_for = rest.find("\n                        for ");
                    // 再找下一个函数边界
                    let by_fn = rest.find("\n    /// ");
                    by_for
                        .into_iter()
                        .chain(by_fn)
                        .min()
                        .map(|i| idx + i)
                        .unwrap_or(prod.len())
                };
                let after = &prod[idx..scope_end];
                if after.contains("record_change(") {
                    found_with_audit = true;
                    break;
                }
            }
            assert!(
                found_with_audit,
                "审计站点 {site} 必须**真的写进 record_change** —— 只把站点名赋给\
                 局部变量不算（那是「看起来有审计」）；且单条与批量必须同口径\
                 （单条有、批量没有是同型缺陷，b470 在 role 上实证过）"
            );
        }
    }
}

#[cfg(test)]
mod b580_group_write_tests {
    use super::*;

    fn fixture_ts() -> chrono::NaiveDateTime {
        chrono::NaiveDateTime::parse_from_str("2026-12-05 00:00:00", "%Y-%m-%d %H:%M:%S")
            .expect("固定夹具时间")
    }

    async fn insert_role(db: &DatabaseConnection, tenant_id: i64, key: &str) -> i64 {
        use crate::entity::sys_role::{ActiveModel, Entity};
        let now = fixture_ts();
        Entity::insert(ActiveModel {
            role_id: sea_orm::NotSet,
            tenant_id: Set(tenant_id),
            role_name: Set(format!("b580 角色 {key}")),
            role_key: Set(key.to_string()),
            role_sort: Set(0),
            data_scope: Set(Some("1".to_string())),
            custom_sql: Set(None),
            menu_check_strictly: Set(None),
            dept_check_strictly: Set(None),
            status: Set("0".to_string()),
            is_system: Set(false),
            del_flag: Set(Some("0".to_string())),
            create_by: Set(Some("tester".to_string())),
            create_time: Set(Some(now)),
            update_by: Set(None),
            update_time: Set(Some(now)),
            remark: Set(None),
        })
        .exec_with_returning(db)
        .await
        .expect("插入角色夹具")
        .role_id
    }

    async fn audit_rows(
        db: &DatabaseConnection,
        group_id: i64,
    ) -> Vec<crate::entity::sys_audit_change::Model> {
        use crate::entity::sys_audit_change::{Column, Entity};
        use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, QueryOrder};
        Entity::find()
            .filter(Column::TableName.eq("sys_scim_group"))
            .filter(Column::RowPk.eq(group_id.to_string()))
            .order_by_asc(Column::Id)
            .all(db)
            .await
            .expect("读取审计行")
    }

    /// b580：真库验证组写快照 CAS 的三类边界——匹配快照命中、陈旧快照落败、
    /// 已软删行不复活、NULL 快照按 IS NULL 精确匹配，并验证落败经典裁决
    /// （活跃→409，不存在/已删→404）。
    #[tokio::test]
    async fn b580_group_write_snapshot_cas_only_hits_matching_row() {
        use sea_orm::ConnectionTrait as _;

        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let ts = fixture_ts();
        let newer = chrono::NaiveDate::from_ymd_opt(2026, 12, 17)
            .unwrap()
            .and_hms_opt(1, 0, 0)
            .unwrap();
        db.execute_unprepared(
            "INSERT INTO sys_scim_group (group_id, display_name, external_id, mapping_type, del_flag, tenant_id, update_time) VALUES \
             (990801, 'b580_active', 'b580-active-ext', 'role', '0', 0, '2026-12-05 00:00:00'), \
             (990802, 'b580_deleted', 'b580-deleted-ext', 'role', '2', 0, '2026-12-05 00:00:00'), \
             (990803, 'b580_null_time', 'b580-null-time-ext', 'role', '0', 0, NULL)",
        )
        .await
        .expect("造 b580 组夹具");

        let hit = update_group_if_snapshot_unchanged(
            &db,
            990801,
            Some(ts),
            GroupAM {
                display_name: Set("b580_active_new".to_string()),
                update_time: Set(Some(newer)),
                ..Default::default()
            },
        )
        .await
        .expect("CAS 更新");
        assert_eq!(hit, 1);

        // 陈旧快照：0 行命中，不得覆盖刚写入的名称
        let stale = update_group_if_snapshot_unchanged(
            &db,
            990801,
            Some(ts),
            GroupAM {
                display_name: Set("b580_stale".to_string()),
                update_time: Set(Some(newer)),
                ..Default::default()
            },
        )
        .await
        .expect("陈旧 CAS 更新");
        assert_eq!(stale, 0);
        let active = ScimGroup::find_by_id(990801)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(active.display_name, "b580_active_new");
        assert_eq!(active.update_time, Some(newer));
        let conflict = classify_group_write_miss(&db, 990801)
            .await
            .expect("活跃行落败必须裁决为冲突");
        assert_eq!(conflict.status, "409");

        // 已软删行即便快照一致也不得被写活/改写
        let deleted_hit = update_group_if_snapshot_unchanged(
            &db,
            990802,
            Some(ts),
            GroupAM {
                display_name: Set("b580_resurrect".to_string()),
                update_time: Set(Some(newer)),
                ..Default::default()
            },
        )
        .await
        .expect("已删行 CAS 更新");
        assert_eq!(deleted_hit, 0);
        let deleted = ScimGroup::find_by_id(990802)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(deleted.display_name, "b580_deleted");
        assert_eq!(deleted.del_flag.as_deref(), Some("2"));
        let gone = classify_group_write_miss(&db, 990802)
            .await
            .expect("已删行落败必须裁决为 404");
        assert_eq!(gone.status, "404");

        // NULL 快照只命中 update_time IS NULL 的存活行
        let null_time_hit = update_group_if_snapshot_unchanged(
            &db,
            990803,
            None,
            GroupAM {
                display_name: Set("b580_null_time_new".to_string()),
                update_time: Set(Some(newer)),
                ..Default::default()
            },
        )
        .await
        .expect("NULL 快照 CAS 更新");
        assert_eq!(null_time_hit, 1);
        let null_time = ScimGroup::find_by_id(990803)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(null_time.display_name, "b580_null_time_new");
    }

    /// b580：`delete_group` 连续两次——第一次成功软删并清理成员/绑定/仅本组来源授权，
    /// 第二次 404 且不得重复写 DELETE 审计；管理员手授行必须保留。
    #[tokio::test]
    async fn b580_delete_group_is_idempotent_and_audited_once() {
        use sea_orm::ConnectionTrait as _;

        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let store: Arc<dyn SharedStore> =
            Arc::new(crate::shared_store::LocalStore::new(db.clone()));
        let svc = ScimGroupService::new(db.clone(), 0, store);
        let src = scim_source(990811);
        db.execute_unprepared(&format!(
            "INSERT INTO sys_scim_group (group_id, display_name, external_id, mapping_type, del_flag, tenant_id, update_time) VALUES \
             (990811, 'b580_del', 'b580-del-ext', 'role', '0', 0, '2026-12-05 00:00:00'); \
             INSERT INTO sys_scim_group_member (group_id, user_id, create_time) VALUES (990811, 990871, '2026-12-05 00:00:00'); \
             INSERT INTO sys_scim_group_binding (group_id, target_id, create_time) VALUES (990811, 990821, '2026-12-05 00:00:00'); \
             INSERT INTO sys_user_role (user_id, role_id, source) VALUES (990871, 990821, '{src}'), (990871, 990822, 'admin');"
        ))
        .await
        .expect("造删除夹具");

        svc.delete_group(990811).await.expect("首次删除成功");
        let group = ScimGroup::find_by_id(990811)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(group.del_flag.as_deref(), Some("2"));
        assert_ne!(
            group.external_id.as_deref(),
            Some("b580-del-ext"),
            "删组必须释放 externalId 唯一键"
        );
        assert_eq!(
            GroupMember::find()
                .filter(MemberCol::GroupId.eq(990811))
                .count(&db)
                .await
                .unwrap(),
            0
        );
        assert_eq!(
            GroupBinding::find()
                .filter(BindingCol::GroupId.eq(990811))
                .count(&db)
                .await
                .unwrap(),
            0
        );
        let scim_roles = SysUserRole::find()
            .filter(UserRoleCol::UserId.eq(990871))
            .filter(UserRoleCol::Source.eq(&src))
            .count(&db)
            .await
            .unwrap();
        assert_eq!(scim_roles, 0, "删组只撤本组 source 的授权");
        let admin_roles = SysUserRole::find()
            .filter(UserRoleCol::UserId.eq(990871))
            .filter(UserRoleCol::RoleId.eq(990822))
            .filter(UserRoleCol::Source.eq("admin"))
            .count(&db)
            .await
            .unwrap();
        assert_eq!(admin_roles, 1, "管理员手授行必须保留");

        let second = svc.delete_group(990811).await;
        assert_eq!(second.expect_err("重复删除必须 404").status, "404");
        let audits = audit_rows(&db, 990811).await;
        assert_eq!(audits.len(), 1, "重复删除不得再写 DELETE 审计");
        assert_eq!(audits[0].action, "DELETE");
        assert_eq!(audits[0].operator_name.as_deref(), Some("scim"));
        assert!(
            audits[0]
                .before_data
                .as_deref()
                .is_some_and(|s| s.contains("_members"))
        );
    }

    /// b580：管理端更新绑定集合——去重、推进组 update_time、授予成员角色、
    /// 并写 UPDATE 审计（before/after 含 `_members` + `_binding_targets`，
    /// 操作人为传入管理员）；随后 `admin_delete` 留痕真实操作人且重复删除 404。
    #[tokio::test]
    async fn b580_admin_update_bindings_and_delete_are_audited_with_operator() {
        use sea_orm::ConnectionTrait as _;

        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let store: Arc<dyn SharedStore> =
            Arc::new(crate::shared_store::LocalStore::new(db.clone()));
        let svc = ScimGroupService::new(db.clone(), 0, store);
        db.execute_unprepared(
            "INSERT INTO sys_user (user_id, user_name, nick_name, password, status, del_flag, tenant_id, create_by, update_time) VALUES \
             (990871, 'b580_member', '成员', 'x', '0', '0', 0, 'tester', '2026-12-05 00:00:00'); \
             INSERT INTO sys_scim_group (group_id, display_name, external_id, mapping_type, del_flag, tenant_id, update_time) VALUES \
             (990831, 'b580_admin', 'b580-admin-ext', 'role', '0', 0, '2026-12-05 00:00:00'); \
             INSERT INTO sys_scim_group_member (group_id, user_id, create_time) VALUES (990831, 990871, '2026-12-05 00:00:00');",
        )
        .await
        .expect("造管理端更新夹具");
        let role_id = insert_role(&db, 0, "b580_admin_role").await;

        let detail = svc
            .admin_update(
                990831,
                0,
                990881,
                "b580_admin_op",
                None,
                Some(vec![role_id, role_id]),
            )
            .await
            .expect("管理端更新绑定成功");
        assert_eq!(detail.binding_target_ids, vec![role_id]);
        assert_eq!(
            GroupBinding::find()
                .filter(BindingCol::GroupId.eq(990831))
                .count(&db)
                .await
                .unwrap(),
            1,
            "重复 target 必须先去重"
        );
        let group = ScimGroup::find_by_id(990831)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert!(
            group.update_time.unwrap() > fixture_ts(),
            "绑定变更必须推进组版本"
        );
        let granted = SysUserRole::find()
            .filter(UserRoleCol::UserId.eq(990871))
            .filter(UserRoleCol::RoleId.eq(role_id))
            .one(&db)
            .await
            .unwrap()
            .expect("成员应获得绑定角色");
        assert_eq!(granted.source, scim_source(990831));

        let audits = audit_rows(&db, 990831).await;
        assert_eq!(audits.len(), 1);
        assert_eq!(audits[0].action, "UPDATE");
        assert_eq!(audits[0].operator_id, Some(990881));
        assert_eq!(audits[0].operator_name.as_deref(), Some("b580_admin_op"));
        let before = audits[0].before_data.as_deref().unwrap_or_default();
        let after = audits[0].after_data.as_deref().unwrap_or_default();
        assert!(before.contains("_members"));
        assert!(before.contains("_binding_targets"));
        assert!(after.contains("_members"));
        assert!(after.contains("_binding_targets"));

        svc.admin_delete(990831, 0, 990881, "b580_admin_op")
            .await
            .expect("管理端删除成功");
        let second = svc.admin_delete(990831, 0, 990881, "b580_admin_op").await;
        assert_eq!(second.expect_err("重复删除必须 404").status, "404");
        let audits = audit_rows(&db, 990831).await;
        assert_eq!(audits.len(), 2);
        assert_eq!(audits[1].action, "DELETE");
        assert_eq!(audits[1].operator_id, Some(990881));
        assert_eq!(audits[1].operator_name.as_deref(), Some("b580_admin_op"));
    }

    /// b580：批量删除对每个活跃组各写一条 DELETE 审计并记真实操作人；
    /// 含已删组的批次整笔回滚，不留下半截删除或审计。
    #[tokio::test]
    async fn b580_admin_batch_delete_audits_operator_and_rejects_already_deleted() {
        use sea_orm::ConnectionTrait as _;

        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let store: Arc<dyn SharedStore> =
            Arc::new(crate::shared_store::LocalStore::new(db.clone()));
        let svc = ScimGroupService::new(db.clone(), 0, store);
        db.execute_unprepared(
            "INSERT INTO sys_scim_group (group_id, display_name, external_id, mapping_type, del_flag, tenant_id, update_time) VALUES \
             (990841, 'b580_batch_a', 'b580-batch-a', 'role', '0', 0, '2026-12-05 00:00:00'), \
             (990842, 'b580_batch_b', 'b580-batch-b', 'role', '0', 0, '2026-12-05 00:00:00'), \
             (990843, 'b580_batch_del', 'b580-batch-del', 'role', '2', 0, '2026-12-05 00:00:00');",
        )
        .await
        .expect("造批量删除夹具");

        svc.admin_batch_delete(vec![990841, 990841, 990842], 0, 990881, "b580_admin_op")
            .await
            .expect("批量删除成功");
        for id in [990841i64, 990842] {
            let g = ScimGroup::find_by_id(id).one(&db).await.unwrap().unwrap();
            assert_eq!(g.del_flag.as_deref(), Some("2"));
            let rows = audit_rows(&db, id).await;
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].action, "DELETE");
            assert_eq!(rows[0].operator_id, Some(990881));
            assert_eq!(rows[0].operator_name.as_deref(), Some("b580_admin_op"));
        }

        // 含已删组的批次：整笔失败，不把另一个活跃组删掉、不追加审计
        let err = svc
            .admin_batch_delete(vec![990842, 990843], 0, 990881, "b580_admin_op")
            .await
            .expect_err("含已删组必须 404");
        assert_eq!(err.status, "404");
        assert_eq!(audit_rows(&db, 990842).await.len(), 1);
        assert_eq!(audit_rows(&db, 990843).await.len(), 0);
    }

    /// b580 形状锁：四个组写入口（put/patch/admin_update/teardown_group）都必须走
    /// 快照 CAS，且不得再出现整行 `am.update(txn)` 无条件写；管理端更新必须带审计站点。
    #[test]
    fn b580_group_writes_use_snapshot_cas_and_admin_update_is_audited() {
        let src = include_str!("scim_group_service.rs");
        let prod = src.split("#[cfg(test)]").next().unwrap_or(src);
        assert_eq!(
            prod.matches("update_group_if_snapshot_unchanged(").count(),
            4,
            "put/patch/admin_update/teardown_group 四处都必须走快照 CAS"
        );
        assert!(
            !prod.contains(".update(txn)"),
            "SCIM 组写路径不得再有整行 ActiveModel::update 无条件回写"
        );
        assert!(
            prod.matches("classify_group_write_miss(").count() >= 4,
            "每个 CAS 落败点都必须按 409/404 裁决"
        );
        for needle in [
            "\"scim_group_admin_update_before\",",
            "\"scim_group_admin_update_after\",",
        ] {
            assert!(prod.contains(needle), "管理端组更新缺少审计站点 {needle}");
        }
        assert!(
            prod.matches("snapshot_group_with_bindings(").count() >= 2,
            "管理端更新必须经 snapshot_group_with_bindings 构造 before/after 复合快照"
        );
        assert!(
            prod.matches("record_change(").count() >= 6,
            "SCIM 组各写路径必须写 record_change（含 create/put/patch/delete/批量/admin_update）"
        );
    }
}
