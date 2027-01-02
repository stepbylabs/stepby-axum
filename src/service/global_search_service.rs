//! 全局搜索服务（跨白名单实体的 LIKE 检索）
//!
//! 设计要点：
//! - 白名单实体（列名取自 src/entity 真实定义，非臆测）：
//!   user(sys_user: user_name,nick_name) / dept(sys_dept: dept_name) /
//!   tenant(sys_tenant: tenant_name) / role(sys_role: role_name) /
//!   menu(sys_menu: menu_name) / job(sys_job: job_name) /
//!   config(sys_config: config_key,config_name) / notice(sys_notice: notice_title) /
//!   task(sys_task: task_name) / template(sys_msg_template: template_name)
//! - 租户隔离：所有含 tenant_id 列的实体按 `tenant_scope` 注入条件
//!   （None = 平台操作者不过滤，Some(tid) = 仅本租户），与 dashboard_stats 口径一致；
//!   sys_menu 为全局菜单无租户列，不做过滤。
//! - 逻辑删除过滤：实体带 del_flag 列的统一排除 '2'（已删除）。
//! - 性能安全：每域 cap 硬顶（sea-orm limit），q 中通配符按 **LIKE 转义 + 显式 ESCAPE**
//!   处理——既不能放大扫描（`%` 不得变成全表），也不能把用户输入的字面 `_` 吃掉
//!   （`sys_user` / `zhang_san` 这类词必须能搜到自己，见 [`SanitizedQuery`]）。
//! - 排序：全域前缀命中优先（跨域合并后统一稳定排序），域间按轮转交错输出，
//!   避免固定域序在 handler 总 limit 截断下把后续域整段饿死；域内按实体主键稳定输出。

use sea_orm::{
    ColumnTrait, EntityTrait, QueryFilter, QueryOrder, QuerySelect, QueryTrait,
    sea_query::{Expr, ExprTrait, LikeExpr},
};
use serde::Serialize;
use utoipa::ToSchema;

use crate::entity::{
    sys_config, sys_dept, sys_job, sys_menu, sys_msg_template, sys_notice, sys_role, sys_task,
    sys_tenant, sys_user,
};

/// 每个搜索域的最大返回条数（硬顶，防单域刷屏）
pub const PER_DOMAIN_CAP: u64 = 5;

/// 全局搜索单条结果项（对齐前端契约：type/id/title/subtitle/url）
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct GlobalSearchItem {
    /// 搜索域类型（user/dept/tenant/role/menu/job/config/notice/task/template）
    #[serde(rename = "type")]
    pub item_type: String,
    /// 记录主键
    pub id: i64,
    /// 主标题（用于展示的名称）
    pub title: String,
    /// 副标题（补充信息，可为空串）
    pub subtitle: String,
    /// 前端路由路径（真实有效，供跳转）
    pub url: String,
}

/// 搜索域枚举（handler 按操作者权限逐域启用）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchDomain {
    User,
    Dept,
    Tenant,
    Role,
    Menu,
    Job,
    Config,
    Notice,
    Task,
    Template,
}

/// 搜索词最短有效字符数——**剔除通配符后**判据的单一事实源（b235）。
///
/// 旧实现把长度判据打在原始 q（handler `Q_MIN_CHARS`）而净化在 service，
/// 输入 `%_`（2 字符）通过判据后净化成空串 ⇒ 每个域执行 `LIKE '%%'` 全表扫描。
pub const MIN_QUERY_CHARS: usize = 2;

/// 净化后的搜索词：**LIKE 模式与长度判据一次算清，调用方拿不到"半净化"的串**。
///
/// ## 为什么不是单纯"剥离 % 和 _"（b240）
///
/// b235 的净化把 `%` **和** `_` 一起删掉。`%` 确实必须处理（一个 `%` 打穿全表），
/// 但 `_` 是**单字符**通配符：删掉它等于把用户搜的词改写成另一个词——
/// 搜 `sys_user` 变成搜 `sysuser`，**永远搜不到 `sys_user` 自己**（配置键、字典类型、
/// 用户名 `zhang_san` 全是下划线命名），而会命中 `sysuser`。这不是安全取舍，
/// 是"搜自己的名字搜不到"的功能缺陷。`%` 同理会把 `50%` 改写成 `50`，命中 `500`。
///
/// ## 正确形态
///
/// 转义统一走 [`crate::common::like_escape`]（与全站 60+ 处模糊搜索同一份实现，
/// 转义符取自 [`crate::common::LIKE_ESCAPE_CHAR`]）：用户输入按字面量匹配（能搜到自己），
/// 不再具有通配能力（不能放大扫描）。长度判据仍打在**剔除通配符后的字符数**上——
/// `%_`、`___` 这类纯通配输入不打 DB。
///
/// b309：此前本模块自带一份反斜杠转义副本，与 `common::like_escape` 是**两套判据**
/// （转义符不同、是否转 `_` 不同、长度上限不同）。同一契约两份实现，改一处必漏另一处。
/// ## 正确形态
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedQuery {
    /// 完整 LIKE 模式：两侧 `%` + 已转义的词，配合 `fuzzy_like` 使用
    pub pattern: String,
    /// trim 后的原始词，仅用于 Rust 侧前缀排序（不进 SQL，不参与匹配）
    pub raw: String,
}

/// 清洗搜索词：[`SanitizedQuery`] 的唯一构造点。
///
/// 返回 `None` = 剔除通配符后不足 [`MIN_QUERY_CHARS`]（不打 DB）。
/// handler 与本模块共用这一入口，判据不再分裂在"原始串长度"与"净化结果"两处。
pub fn sanitized_query(q: &str) -> Option<SanitizedQuery> {
    let raw = q.trim();
    // 长度判据：纯通配符输入（`%_` / `___`）净化后为空 ⇒ 不打 DB。
    let substantive = raw.chars().filter(|c| *c != '%' && *c != '_').count();
    if substantive < MIN_QUERY_CHARS {
        return None;
    }
    Some(SanitizedQuery {
        pattern: format!("%{}%", crate::common::like_escape(raw)),
        raw: raw.to_string(),
    })
}

/// 转义感知的模糊匹配表达式——全模块唯一构造点。
///
/// `pattern` 必须来自 [`SanitizedQuery::pattern`]（已转义）。`ESCAPE` 子句不可省：
/// SQLite 的 LIKE **没有**默认转义符（MySQL 有），只转义不加 ESCAPE 时
/// `!%` 会被当成"字面 `!` + 任意串"，比不转义更糟——同一份代码在两种方言下行为相反
/// （b240 立的案）。转义符由 [`crate::common::LIKE_ESCAPE_CHAR`] 单点决定，
/// 三方言渲染一致由 `common::like_escape_tests` 的渲染锁钉住（b309）。
fn fuzzy_like<C: ColumnTrait>(col: C, pattern: &str) -> sea_orm::sea_query::SimpleExpr {
    col.like(LikeExpr::new(pattern).escape(crate::common::LIKE_ESCAPE_CHAR))
}

/// 域内排序：前缀命中（大小写不敏感）优先，其余保持原序
fn sort_prefix_first(items: &mut [GlobalSearchItem], q: &str) {
    let ql = q.to_lowercase();
    items.sort_by_key(|i| !i.title.to_lowercase().starts_with(&ql));
}

/// 执行全局搜索
///
/// `domains`：本次允许检索的域（由 handler 按操作者权限计算）；
/// `tenant_scope`：租户过滤（None = 平台操作者）；
/// `q`：原始搜索词（本函数用 [`sanitized_query`] 统一净化 + 长度判定）。
/// 净化后不足 [`MIN_QUERY_CHARS`] 直接返回空结果——**不打 DB**。
/// 这道防御性判据与 handler 的同源：即便有人绕过 handler 直接调本函数，也不会
/// 因空串生成 `LIKE '%%'` 全表扫描（handler 传入它自己那份 [`SanitizedQuery::raw`]，
/// 两者都调用同一个纯函数，结果必然一致）。
pub async fn global_search(
    db: &sea_orm::DatabaseConnection,
    domains: &[SearchDomain],
    tenant_scope: Option<i64>,
    q: &str,
) -> Result<Vec<GlobalSearchItem>, sea_orm::DbErr> {
    let Some(q) = sanitized_query(q) else {
        return Ok(Vec::new());
    };
    let mut by_domain: Vec<Vec<GlobalSearchItem>> = Vec::with_capacity(domains.len());
    for &domain in domains {
        let items = match domain {
            SearchDomain::User => search_user(db, tenant_scope, &q.pattern).await?,
            SearchDomain::Dept => search_dept(db, tenant_scope, &q.pattern).await?,
            SearchDomain::Tenant => search_tenant(db, tenant_scope, &q.pattern).await?,
            SearchDomain::Role => search_role(db, tenant_scope, &q.pattern).await?,
            SearchDomain::Menu => search_menu(db, &q.pattern).await?,
            SearchDomain::Job => search_job(db, tenant_scope, &q.pattern).await?,
            SearchDomain::Config => search_config(db, tenant_scope, &q.pattern).await?,
            SearchDomain::Notice => search_notice(db, tenant_scope, &q.pattern).await?,
            SearchDomain::Task => search_task(db, tenant_scope, &q.pattern).await?,
            SearchDomain::Template => search_template(db, tenant_scope, &q.pattern).await?,
        };
        by_domain.push(items);
    }
    Ok(merge_domain_results(by_domain, &q.raw))
}

/// 跨域结果合并：先按域轮转交错，再对全域做稳定前缀优先排序。
///
/// 旧实现按固定域序 `out.extend(items)` 后直接交给 handler `truncate(limit)`：
/// ① 前几个域各满 5 条时，后面域（配置/菜单/任务等）在默认 limit=10/20 下整段不可见；
/// ② 排序只在域内做，后置域的前缀命中排在前面域的非前缀子串命中之后。
fn merge_domain_results(
    by_domain: Vec<Vec<GlobalSearchItem>>,
    raw_query: &str,
) -> Vec<GlobalSearchItem> {
    let max_len = by_domain.iter().map(Vec::len).max().unwrap_or(0);
    let mut out: Vec<GlobalSearchItem> = Vec::with_capacity(by_domain.iter().map(Vec::len).sum());
    for idx in 0..max_len {
        for items in &by_domain {
            if let Some(item) = items.get(idx) {
                out.push(item.clone());
            }
        }
    }
    sort_prefix_first(&mut out, raw_query);
    out
}

/// 用户域：sys_user（user_name / nick_name）
async fn search_user(
    db: &sea_orm::DatabaseConnection,
    tenant_scope: Option<i64>,
    pattern: &str,
) -> Result<Vec<GlobalSearchItem>, sea_orm::DbErr> {
    use sys_user::Column as Col;
    let mut query = sys_user::Entity::find()
        .select_only()
        .column(Col::UserId)
        .column(Col::UserName)
        .column(Col::NickName)
        // sys_user.del_flag: Option<String> —— user 域必须 NULL-safe（b326 铁律3同族）
        .filter(crate::common::alive::user_alive_condition())
        .filter(
            sea_orm::Condition::any()
                .add(fuzzy_like(Col::UserName, pattern))
                .add(fuzzy_like(Col::NickName, pattern)),
        );
    if let Some(tid) = tenant_scope {
        query = query.filter(Col::TenantId.eq(tid));
    }
    // 列投影（b74 §一.16 同族）：搜索条目只要 `(id, 账号, 昵称)`，
    // 未投影会把 `password`（argon2 摘要）读进全局搜索链路
    let rows = query
        .order_by_asc(Col::UserId)
        .limit(PER_DOMAIN_CAP)
        .into_tuple::<(i64, String, String)>()
        .all(db)
        .await?;
    Ok(rows
        .into_iter()
        .map(|(id, user_name, nick_name)| GlobalSearchItem {
            item_type: "user".to_string(),
            id,
            title: user_name,
            subtitle: nick_name,
            url: "/system/user".to_string(),
        })
        .collect())
}

/// 部门域：sys_dept（dept_name）
async fn search_dept(
    db: &sea_orm::DatabaseConnection,
    tenant_scope: Option<i64>,
    pattern: &str,
) -> Result<Vec<GlobalSearchItem>, sea_orm::DbErr> {
    use sys_dept::Column as Col;
    let mut query = sys_dept::Entity::find()
        // sys_dept.del_flag: Option<String>（entity/sys_dept.rs:37）—— NULL 存活行不得漏
        .filter(crate::common::alive::del_flag_alive_condition(Col::DelFlag))
        .filter(fuzzy_like(Col::DeptName, pattern));
    if let Some(tid) = tenant_scope {
        query = query.filter(Col::TenantId.eq(tid));
    }
    let rows = query
        .order_by_asc(Col::DeptId)
        .limit(PER_DOMAIN_CAP)
        .all(db)
        .await?;
    Ok(rows
        .into_iter()
        .map(|m| GlobalSearchItem {
            item_type: "dept".to_string(),
            id: m.dept_id,
            title: m.dept_name,
            subtitle: m.leader.unwrap_or_default(),
            url: "/system/dept".to_string(),
        })
        .collect())
}

/// 租户域：sys_tenant（tenant_name）
async fn search_tenant(
    db: &sea_orm::DatabaseConnection,
    tenant_scope: Option<i64>,
    pattern: &str,
) -> Result<Vec<GlobalSearchItem>, sea_orm::DbErr> {
    use sys_tenant::Column as Col;
    let mut query = sys_tenant::Entity::find()
        // sys_tenant.del_flag: Option<String>（entity/sys_tenant.rs:56）—— NULL 存活行不得漏
        .filter(crate::common::alive::del_flag_alive_condition(Col::DelFlag))
        .filter(fuzzy_like(Col::TenantName, pattern));
    if let Some(tid) = tenant_scope {
        query = query.filter(Col::TenantId.eq(tid));
    }
    let rows = query
        .order_by_asc(Col::TenantId)
        .limit(PER_DOMAIN_CAP)
        .all(db)
        .await?;
    Ok(rows
        .into_iter()
        .map(|m| GlobalSearchItem {
            item_type: "tenant".to_string(),
            id: m.tenant_id,
            title: m.tenant_name,
            subtitle: m.tenant_code,
            url: "/system/tenant".to_string(),
        })
        .collect())
}

/// 角色域：sys_role（role_name）
async fn search_role(
    db: &sea_orm::DatabaseConnection,
    tenant_scope: Option<i64>,
    pattern: &str,
) -> Result<Vec<GlobalSearchItem>, sea_orm::DbErr> {
    use sys_role::Column as Col;
    let mut query = sys_role::Entity::find()
        // sys_role.del_flag: Option<String>（entity/sys_role.rs:48）—— 具名 role 构造器
        .filter(crate::common::alive::role_alive_condition())
        .filter(fuzzy_like(Col::RoleName, pattern));
    if let Some(tid) = tenant_scope {
        query = query.filter(Col::TenantId.eq(tid));
    }
    let rows = query
        .order_by_asc(Col::RoleId)
        .limit(PER_DOMAIN_CAP)
        .all(db)
        .await?;
    Ok(rows
        .into_iter()
        .map(|m| GlobalSearchItem {
            item_type: "role".to_string(),
            id: m.role_id,
            title: m.role_name,
            subtitle: m.role_key,
            url: "/system/role".to_string(),
        })
        .collect())
}

/// 菜单域：sys_menu（menu_name）
///
/// sys_menu 为全局菜单表，无 tenant_id 列，不做租户过滤。
async fn search_menu(
    db: &sea_orm::DatabaseConnection,
    pattern: &str,
) -> Result<Vec<GlobalSearchItem>, sea_orm::DbErr> {
    use sys_menu::Column as Col;
    let rows = sys_menu::Entity::find()
        // sys_menu.del_flag: Option<String>（entity/sys_menu.rs:62）—— NULL 存活行不得漏
        .filter(crate::common::alive::del_flag_alive_condition(Col::DelFlag))
        .filter(fuzzy_like(Col::MenuName, pattern))
        .order_by_asc(Col::MenuId)
        .limit(PER_DOMAIN_CAP)
        .all(db)
        .await?;
    Ok(rows
        .into_iter()
        .map(|m| GlobalSearchItem {
            item_type: "menu".to_string(),
            id: m.menu_id,
            title: m.menu_name,
            subtitle: m.path.unwrap_or_default(),
            url: "/system/menu".to_string(),
        })
        .collect())
}

/// 定时任务域：sys_job（job_name）
async fn search_job(
    db: &sea_orm::DatabaseConnection,
    tenant_scope: Option<i64>,
    pattern: &str,
) -> Result<Vec<GlobalSearchItem>, sea_orm::DbErr> {
    use sys_job::Column as Col;
    let mut query = sys_job::Entity::find()
        // sys_job.del_flag: Option<String>（entity/sys_job.rs:49）—— NULL 存活行不得漏
        .filter(crate::common::alive::del_flag_alive_condition(Col::DelFlag))
        .filter(fuzzy_like(Col::JobName, pattern));
    if let Some(tid) = tenant_scope {
        query = query.filter(Col::TenantId.eq(tid));
    }
    let rows = query
        .order_by_asc(Col::JobId)
        .limit(PER_DOMAIN_CAP)
        .all(db)
        .await?;
    Ok(rows
        .into_iter()
        .map(|m| GlobalSearchItem {
            item_type: "job".to_string(),
            id: m.job_id,
            title: m.job_name,
            subtitle: m.job_group,
            url: "/monitor/job".to_string(),
        })
        .collect())
}

/// 参数配置域：sys_config（config_key / config_name）
///
/// sys_config 无 del_flag 列，仅做租户过滤。
async fn search_config(
    db: &sea_orm::DatabaseConnection,
    tenant_scope: Option<i64>,
    pattern: &str,
) -> Result<Vec<GlobalSearchItem>, sea_orm::DbErr> {
    use sys_config::Column as Col;
    // 租户口径必须与**配置列表/按键读取的生效视图**一致（b271）：
    // `find_effective_all` / `find_effective_page` 的可见面是
    // 「本租户自己的行（含 tenant_private）+ 平台 `visible_to_tenant='1'` 的行，
    // 同 key 以租户行覆盖平台行」。改造前这里只查 `tenant_id = tid`，
    // 于是平台下放的配置在列表里看得见、在搜索框里搜不到——同一份"租户可见配置"
    // 两个口径（功能缺陷，非越权）。平台操作者（None）仍看全量。
    // 只投影搜索展示所需的 (config_id, config_key, config_name)，
    // 不把 config_value 等无关列读进搜索链路。
    let matched = || {
        sys_config::Entity::find()
            .select_only()
            .column(Col::ConfigId)
            .column(Col::ConfigKey)
            .column(Col::ConfigName)
            .filter(
                sea_orm::Condition::any()
                    .add(fuzzy_like(Col::ConfigKey, pattern))
                    .add(fuzzy_like(Col::ConfigName, pattern)),
            )
    };
    let rows: Vec<(i64, String, Option<String>)> = match tenant_scope {
        Some(tid) => {
            let own: Vec<(i64, String, Option<String>)> = matched()
                .filter(Col::TenantId.eq(tid))
                .order_by_asc(Col::ConfigId)
                .limit(PER_DOMAIN_CAP)
                .into_tuple::<(i64, String, Option<String>)>()
                .all(db)
                .await?;
            // 生效视图的覆盖判据取「本租户存在的全部 key」，不只是本次命中的 own 行：
            // ① 平台侧在 SQL 侧先排除被覆盖 key 再 limit，避免前 5 条平台行全被覆盖时
            //    真正的平台下放行被挡在 limit 之外（先 limit 再过滤会漏结果）；
            // ② 租户行改名/不含关键词时，被它覆盖的平台旧行也不得再凭旧名被搜出来。
            let tenant_keys = sys_config::Entity::find()
                .select_only()
                .column(Col::ConfigKey)
                .filter(Col::TenantId.eq(tid))
                .into_query();
            let platform: Vec<(i64, String, Option<String>)> = matched()
                .filter(Col::TenantId.eq(0))
                .filter(Col::VisibleToTenant.eq("1"))
                .filter(Expr::col(Col::ConfigKey).not_in_subquery(tenant_keys))
                .order_by_asc(Col::ConfigId)
                .limit(PER_DOMAIN_CAP)
                .into_tuple::<(i64, String, Option<String>)>()
                .all(db)
                .await?;
            let mut merged = own;
            merged.extend(platform);
            merged.sort_by_key(|m| m.0);
            merged.truncate(PER_DOMAIN_CAP as usize);
            merged
        }
        None => {
            matched()
                .order_by_asc(Col::ConfigId)
                .limit(PER_DOMAIN_CAP)
                .into_tuple::<(i64, String, Option<String>)>()
                .all(db)
                .await?
        }
    };
    Ok(rows
        .into_iter()
        .map(|(id, config_key, config_name)| GlobalSearchItem {
            item_type: "config".to_string(),
            id,
            title: config_key,
            subtitle: config_name.unwrap_or_default(),
            url: "/system/config".to_string(),
        })
        .collect())
}

/// 通知公告域：sys_notice（notice_title）
///
/// sys_notice 无 del_flag 列，仅做租户过滤。
async fn search_notice(
    db: &sea_orm::DatabaseConnection,
    tenant_scope: Option<i64>,
    pattern: &str,
) -> Result<Vec<GlobalSearchItem>, sea_orm::DbErr> {
    use sys_notice::Column as Col;
    let mut query = sys_notice::Entity::find().filter(fuzzy_like(Col::NoticeTitle, pattern));
    if let Some(tid) = tenant_scope {
        query = query.filter(Col::TenantId.eq(tid));
    }
    let rows = query
        .order_by_asc(Col::NoticeId)
        .limit(PER_DOMAIN_CAP)
        .all(db)
        .await?;
    Ok(rows
        .into_iter()
        .map(|m| GlobalSearchItem {
            item_type: "notice".to_string(),
            id: m.notice_id,
            title: m.notice_title,
            subtitle: m.notice_type,
            url: "/system/notice".to_string(),
        })
        .collect())
}

/// 任务域：sys_task（task_name）
///
/// sys_task 无 del_flag 列，仅做租户过滤。
async fn search_task(
    db: &sea_orm::DatabaseConnection,
    tenant_scope: Option<i64>,
    pattern: &str,
) -> Result<Vec<GlobalSearchItem>, sea_orm::DbErr> {
    use sys_task::Column as Col;
    let mut query = sys_task::Entity::find().filter(fuzzy_like(Col::TaskName, pattern));
    if let Some(tid) = tenant_scope {
        query = query.filter(Col::TenantId.eq(tid));
    }
    let rows = query
        .order_by_asc(Col::TaskId)
        .limit(PER_DOMAIN_CAP)
        .all(db)
        .await?;
    Ok(rows
        .into_iter()
        .map(|m| GlobalSearchItem {
            item_type: "task".to_string(),
            id: m.task_id,
            title: m.task_name,
            subtitle: m.task_type,
            url: "/system/task".to_string(),
        })
        .collect())
}

/// 消息模板域：sys_msg_template（template_name）
async fn search_template(
    db: &sea_orm::DatabaseConnection,
    tenant_scope: Option<i64>,
    pattern: &str,
) -> Result<Vec<GlobalSearchItem>, sea_orm::DbErr> {
    use sys_msg_template::Column as Col;
    let mut query = sys_msg_template::Entity::find()
        // sys_msg_template.del_flag: Option<String>（entity/sys_msg_template.rs:61）—— NULL 存活行不得漏
        .filter(crate::common::alive::del_flag_alive_condition(Col::DelFlag))
        .filter(fuzzy_like(Col::TemplateName, pattern));
    if let Some(tid) = tenant_scope {
        query = query.filter(Col::TenantId.eq(tid));
    }
    let rows = query
        .order_by_asc(Col::TemplateId)
        .limit(PER_DOMAIN_CAP)
        .all(db)
        .await?;
    Ok(rows
        .into_iter()
        .map(|m| GlobalSearchItem {
            item_type: "template".to_string(),
            id: m.template_id,
            title: m.template_name,
            subtitle: m.template_code,
            url: "/system/msg/template".to_string(),
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(title: &str) -> GlobalSearchItem {
        GlobalSearchItem {
            item_type: "user".to_string(),
            id: 1,
            title: title.to_string(),
            subtitle: String::new(),
            url: "/x".to_string(),
        }
    }

    /// b235：长度判据打在**剔除通配符后的实质字符数**上——纯通配符输入不打 DB。
    /// b240：放行时返回的结构同时含 LIKE 模式与原始词，调用方拿不到"半净化"的串。
    #[test]
    fn sanitized_query_rejects_wildcard_only_input_after_cleaning() {
        assert!(
            sanitized_query("%_").is_none(),
            "纯通配符净化后为空 ⇒ 不打 DB"
        );
        assert!(sanitized_query("%%").is_none());
        assert!(sanitized_query("__").is_none());
        assert!(
            sanitized_query("  %  ").is_none(),
            "首尾空白 + 单通配符 ⇒ 空"
        );
        assert_eq!(
            sanitized_query("ab"),
            Some(SanitizedQuery {
                pattern: "%ab%".to_string(),
                raw: "ab".to_string()
            }),
            "正常 2 字符必须放行（对照组，防止判据永远拒绝）"
        );
        assert_eq!(
            sanitized_query(" a b "),
            Some(SanitizedQuery {
                pattern: "%a b%".to_string(),
                raw: "a b".to_string()
            })
        );
        // 剔除通配符后不足 2 字符的也要拒（`a%` → 实质 1 字符）。
        assert!(
            sanitized_query("a%").is_none(),
            "净化后只剩 1 字符 ⇒ 不打 DB"
        );
        assert!(
            sanitized_query("_a_").is_none(),
            "实质 1 字符（两边是通配符）"
        );
    }

    /// b240 立的案：`_` 是**单字符**通配符，剥离它等于把用户搜的词改写掉。
    /// `sys_user` / `zhang_san` 这类下划线命名必须按字面量转义，否则
    /// `sanitize_q` 把它变成 `sysuser` ⇒ **搜自己的名字搜不到**；
    /// `%` 同理会把 `50%` 改写成 `50` ⇒ 命中 `500`。
    #[test]
    fn sanitized_query_escapes_literal_wildcards_instead_of_stripping() {
        assert_eq!(
            sanitized_query("sys_user"),
            Some(SanitizedQuery {
                pattern: "%sys!_user%".to_string(),
                raw: "sys_user".to_string()
            }),
            "字面下划线必须转义保留（否则搜不到 sys_user 自己）"
        );
        assert_eq!(
            sanitized_query("50%"),
            Some(SanitizedQuery {
                pattern: "%50!%%".to_string(),
                raw: "50%".to_string()
            }),
            "字面百分号必须转义保留（否则 50% 变成 50 命中 500）"
        );
        // 转义符自身必须能按字面搜索：b309 起转义符是 `!`（三方言都不用引号转义），
        // 反斜杠在 `ESCAPE '!'` 下是普通字符，按字面原样保留（搜 Windows 路径）。
        assert_eq!(
            sanitized_query("a!b").map(|q| q.pattern),
            Some("%a!!b%".to_string()),
            "转义符自身必须成对转义，否则 `!` 会吃掉下一个字符"
        );
        assert_eq!(
            sanitized_query("a\\b").map(|q| q.pattern),
            Some("%a\\b%".to_string()),
            "反斜杠不再是转义符，必须按字面保留"
        );
        // 首尾空白归一，内部空白保留。
        assert_eq!(
            sanitized_query("  zhang  san ").map(|q| q.raw),
            Some("zhang  san".to_string())
        );
    }

    /// b240 运行态证伪：内存 SQLite 上真跑一次 LIKE。
    ///
    /// 旧实现（剥离下划线）在第一条断言上必红：`zhang_san` → `zhangsan`
    /// ⇒ `LIKE '%zhangsan%'` 不命中 `zhang_san` 行。第二条断言同时钉住
    /// "不会反过来命中 `zhangxsan`"（`_` 未转义时会命中，那是另一个方向的错）。
    #[tokio::test]
    async fn global_search_matches_literal_underscore_in_sqlite() {
        use sea_orm::ConnectionTrait;
        let db = sea_orm::Database::connect("sqlite::memory:")
            .await
            .expect("内存库建连");
        // 最小列集：search_user 只投影 (user_id, user_name, nick_name)，
        // 过滤 del_flag，tenant_scope=None 时不碰 tenant_id。
        db.execute_unprepared(
            "CREATE TABLE sys_user (\
               user_id INTEGER PRIMARY KEY, user_name TEXT NOT NULL, \
               nick_name TEXT NOT NULL, del_flag TEXT NOT NULL DEFAULT '0', \
               tenant_id INTEGER NOT NULL DEFAULT 0)",
        )
        .await
        .expect("建表");
        db.execute_unprepared(
            "INSERT INTO sys_user (user_id, user_name, nick_name) VALUES \
             (1, 'zhang_san', '张三'), (2, 'zhangxsan', '张三X')",
        )
        .await
        .expect("插种子");

        let hit = global_search(&db, &[SearchDomain::User], None, "zhang_san")
            .await
            .expect("搜索不得报错");
        assert_eq!(
            hit.iter().map(|i| i.title.as_str()).collect::<Vec<_>>(),
            vec!["zhang_san"],
            "字面下划线词必须命中自己，且不得把 `_` 当通配符命中 zhangxsan"
        );

        // 对照组：不含下划线的前缀仍按普通子串命中（防止转义把正常搜索改坏）。
        let hit = global_search(&db, &[SearchDomain::User], None, "zhangx")
            .await
            .expect("搜索不得报错");
        assert_eq!(
            hit.iter().map(|i| i.title.as_str()).collect::<Vec<_>>(),
            vec!["zhangxsan"],
            "普通子串匹配不受转义影响"
        );
    }

    /// global_search 自身的防御性空串判据：绕过 handler 直接调用也不打 DB。
    #[tokio::test]
    async fn global_search_empty_after_sanitize_returns_without_db() {
        let db = sea_orm::Database::connect("sqlite::memory:")
            .await
            .expect("内存库建连");
        let out = global_search(&db, &[SearchDomain::User], None, "%_")
            .await
            .expect("空串净化不得报错");
        assert!(out.is_empty(), "绕过 handler 也不能用 LIKE '%%' 打全表");
    }

    /// 前缀命中优先，且大小写不敏感；非前缀项保持原有相对次序。
    #[test]
    fn sort_prefix_first_puts_exact_prefix_hits_first_case_insensitively() {
        let mut items = vec![item("张三研发"), item("abc"), item("ABCd"), item("zzz")];
        sort_prefix_first(&mut items, "abc");
        assert_eq!(
            items.iter().map(|i| i.title.as_str()).collect::<Vec<_>>(),
            vec!["abc", "ABCd", "张三研发", "zzz"],
            "前缀命中（含大小写变体）应前置，其余保持原序"
        );
    }

    /// 空结果与全不命中都必须稳定（排序是稳定语义的一部分，不能重排乱序）。
    #[test]
    fn sort_prefix_first_is_stable_when_nothing_matches() {
        let mut items = vec![item("x1"), item("x2"), item("x3")];
        sort_prefix_first(&mut items, "nomatch");
        assert_eq!(
            items.iter().map(|i| i.title.as_str()).collect::<Vec<_>>(),
            vec!["x1", "x2", "x3"]
        );
        let mut empty: Vec<GlobalSearchItem> = Vec::new();
        sort_prefix_first(&mut empty, "abc");
        assert!(empty.is_empty());
    }

    /// b326 可证伪夹具（真实 SQLite，零 mock）：同一张可空 del_flag 表上，
    /// 裸 `.ne("2")` 在 SQL 三值逻辑下**漏掉** NULL 存活行，共享构造器则命中。
    /// 这正是一体化测试 `global_search_hits_null_del_flag_alive_user` 在修复前必红的根因。
    #[tokio::test]
    async fn bare_ne_drops_null_alive_user_but_shared_condition_keeps_it() {
        use sea_orm::{
            ColumnTrait, ConnectionTrait, Database, EntityTrait, QueryFilter, QuerySelect,
        };
        let db = Database::connect("sqlite::memory:")
            .await
            .expect("内存库建连");
        db.execute_unprepared(
            "CREATE TABLE sys_user (\
               user_id INTEGER PRIMARY KEY, user_name TEXT NOT NULL, \
               nick_name TEXT NOT NULL, del_flag TEXT, tenant_id INTEGER NOT NULL DEFAULT 0)",
        )
        .await
        .expect("建表（del_flag 可空）");
        db.execute_unprepared(
            "INSERT INTO sys_user (user_id, user_name, nick_name, del_flag) \
             VALUES (1, 'nullalive', 'NULL存活', NULL)",
        )
        .await
        .expect("插 NULL 存活行");

        let query = |filter: sea_orm::Condition| {
            sys_user::Entity::find()
                .select_only()
                .column(sys_user::Column::UserId)
                .filter(filter)
                .into_tuple::<(i64,)>()
        };
        // 反例：裸 ne 在当前实现语义下必须漏掉 NULL 行（夹具若命中则说明判据失效）。
        let legacy: Vec<(i64,)> = query(sys_user::Column::DelFlag.ne("2").into())
            .all(&db)
            .await
            .expect("裸 ne 查询");
        assert!(
            legacy.is_empty(),
            "反例夹具失效：裸 .ne(\"2\") 竟命中 NULL 行，本族缺陷无法复现"
        );
        // 对照：共享构造器必须命中该行。
        let fixed: Vec<(i64,)> = query(crate::common::alive::user_alive_condition())
            .all(&db)
            .await
            .expect("共享判据查询");
        assert_eq!(fixed.len(), 1, "NULL-safe 判据必须把 NULL 存活行纳入");
    }

    /// b326 铁律3形状锁：三个同族 service 的生产码里不得再出现旧判据字面串。
    /// 11 处修复点必须全部接到 `common::alive` 的共享构造器/常量（锚点计数下限）。
    /// 反例夹具证明本扫描可证伪，不是恒真绿。
    #[test]
    fn no_legacy_alive_literals_in_three_service_files() {
        /// 只数"裸"判据：裸 SQL + `.filter(...DelFlag.ne("2"))`。
        /// SCIM `parse_member_ids` 内联的 `Condition::any().add(ne).add(is_null)`
        /// 是 NULL-safe 判据而非裸漏读（由 scim_group 自己的锁守着 is_null 伴随），
        /// 本锁不把它算作违规；注释由 prod_scan 置空。
        fn legacy_count(text: &str) -> usize {
            text.matches("del_flag <> '2'").count()
                + text
                    .lines()
                    .filter(|ln| ln.contains(".filter(") && ln.contains("DelFlag.ne(\"2\")"))
                    .count()
        }
        fn production_view(rel: &str) -> String {
            crate::common::prod_scan::prod_file(rel, &crate::common::prod_scan::Scan::default())
                .text()
        }

        let files = [
            "src/service/scim_group_service.rs",
            "src/service/global_search_service.rs",
            "src/service/sys_report_board_service.rs",
        ];
        let mut anchors = 0usize;
        for rel in files {
            let view = production_view(rel);
            assert_eq!(
                legacy_count(&view),
                0,
                "{rel} 的生产码不得再出现裸 DelFlag.ne(\"2\") / del_flag <> '2'（NULL 存活行会被漏）"
            );
            assert!(
                view.contains("alive::"),
                "{rel} 必须经 common::alive 共享构造器取判据"
            );
            anchors += view.matches("alive_condition").count();
            anchors += view.matches("USER_ALIVE_SQL").count();
        }
        assert!(
            anchors >= 11,
            "共享判据调用点不足（实际 {anchors}）——11 处修复点必须全部接线"
        );

        // 反例夹具：旧判据一旦回潮，同一扫描必须抓到，证明判据可证伪。
        let fixture = "Entity::find().filter(Col::DelFlag.ne(\"2\")); \
                       let sql = \"del_flag <> '2'\";";
        assert_eq!(
            legacy_count(fixture),
            2,
            "反例夹具失效：扫描抓不到旧判据，本形状锁是恒真绿"
        );
    }

    /// b711：配置域生效视图在 SQL 侧排除被本租户覆盖的全部 key 后再 limit。
    ///
    /// 旧实现两个缺陷同时被本用例钉住：
    /// ① 平台前 5 条全部被租户同 key 覆盖时，平台第 6..10 条（真正下放且未被覆盖）
    ///    被 limit 挡在查询外，最终只返回租户行、漏掉平台可用配置；
    /// ② 租户覆盖行改名后，平台旧名仍能被搜出来（覆盖判据只看本次命中行）。
    #[tokio::test]
    async fn b711_search_config_excludes_shadowed_platform_keys_before_limit() {
        use sea_orm::ConnectionTrait;
        let db = sea_orm::Database::connect("sqlite::memory:")
            .await
            .expect("内存库建连");
        db.execute_unprepared(
            "CREATE TABLE sys_config (\
               config_id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL DEFAULT 0, \
               config_key TEXT NOT NULL, config_name TEXT, \
               visible_to_tenant TEXT NOT NULL DEFAULT '0')",
        )
        .await
        .expect("建表");
        // 平台 1..10：key p01..p10，name 均含「目标配置」；其中 1..5 被租户覆盖
        let mut sql = String::from(
            "INSERT INTO sys_config (config_id, tenant_id, config_key, config_name, visible_to_tenant) VALUES ",
        );
        let mut parts: Vec<String> = Vec::new();
        for i in 1..=10 {
            parts.push(format!("({i}, 0, 'p{i:02}', '目标配置 平台{i}', '1')"));
        }
        for i in 1..=5 {
            parts.push(format!(
                "({}, 7, 'p{i:02}', '目标配置 租户{i}', '0')",
                100 + i
            ));
        }
        // 平台被覆盖旧名：key shadow，平台名含「独有平台旧名」，租户改名后不含该词
        parts.push("(11, 0, 'shadow', '独有平台旧名', '1')".to_string());
        parts.push("(111, 7, 'shadow', '租户显示新名', '0')".to_string());
        sql.push_str(&parts.join(","));
        db.execute_unprepared(&sql).await.expect("插种子");

        let rows = search_config(&db, Some(7), "%目标配置%")
            .await
            .expect("配置域搜索");
        let ids: Vec<i64> = rows.iter().map(|r| r.id).collect();
        assert_eq!(
            ids,
            vec![6, 7, 8, 9, 10],
            "覆盖 key 必须先排除再取前 5 条，返回真正生效的配置 id（旧实现返回租户 101..105）"
        );

        let shadowed = search_config(&db, Some(7), "%独有平台旧名%")
            .await
            .expect("被覆盖旧名搜索");
        assert!(
            shadowed.is_empty(),
            "租户覆盖行改名后，被覆盖的平台旧行不得再被搜出来，实际: {:?}",
            shadowed.iter().map(|r| &r.title).collect::<Vec<_>>()
        );
    }

    /// b711：跨域合并必须轮转交错且全局前缀优先。
    ///
    /// 旧实现 `out.extend` 固定域序：前两个域各 5 条就会吃掉 limit=10；
    /// 且后置域的前缀命中排在前面域的非前缀命中之后。本用例直接驱动合并函数
    /// （global_search 的实际返回值就是它），旧实现必红。
    #[test]
    fn b711_merge_domain_results_interleaves_domains_and_prioritizes_prefix_globally() {
        let domain_a: Vec<GlobalSearchItem> = (1..=5)
            .map(|i| GlobalSearchItem {
                item_type: "user".into(),
                id: i,
                title: format!("xabc{i}"),
                subtitle: String::new(),
                url: "/system/user".into(),
            })
            .collect();
        let domain_b = vec![GlobalSearchItem {
            item_type: "config".into(),
            id: 99,
            title: "abcd".into(),
            subtitle: String::new(),
            url: "/system/config".into(),
        }];
        let merged = merge_domain_results(vec![domain_a, domain_b], "abc");
        assert_eq!(
            merged[0].title, "abcd",
            "后置域的前缀命中必须排在前面域的非前缀命中之前"
        );
        let first_ten: Vec<&str> = merged.iter().take(10).map(|i| i.title.as_str()).collect();
        assert!(
            first_ten.contains(&"abcd") && first_ten.contains(&"xabc1"),
            "轮转合并后 limit=10 必须同时覆盖前域与后域，实际: {first_ten:?}"
        );
        let user_order: Vec<&str> = merged
            .iter()
            .filter(|i| i.item_type == "user")
            .map(|i| i.title.as_str())
            .collect();
        assert_eq!(
            user_order,
            vec!["xabc1", "xabc2", "xabc3", "xabc4", "xabc5"],
            "域内原有稳定顺序必须保持"
        );
    }
}
