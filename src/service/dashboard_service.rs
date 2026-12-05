//! 工作台/仪表盘聚合统计服务（B-2：handler 层 ORM 下沉）
//!
//! 原 `common_handler.rs::dashboard_stats` / `user_stats` 直接在 handler 内写
//! sea-orm 查询（`sys_user::Entity::find()...`），违反分层（handler 只做参数解析
//! 与响应封装，数据访问归 service/repository）。此处把聚合逻辑下沉为服务，
//! handler 仅负责把服务结果包成 `AjaxResult`。
//!
//! 口径严格保持与原实现一致（并发 join!、租户过滤、软删语义、趋势聚合窗口），
//! 仅搬迁代码位置，不改变行为。
//!
//! ## b156 项 47：这一族改的是行为，不是位置
//!
//! 搬迁时（上面那句描述的是 B-2 那一批）十三个聚合读点原样带着 `.. .await.unwrap_or(0)`
//! / `.ok()` / `.unwrap_or_default()` 迁了过来，于是**一次数据库抖动**在首页上产出的症状是
//! 「用户总数 0 / 最近操作日志空表 / 创建趋势全是 0」——与"这个租户真的没有数据"逐像素同形，
//! 界面、日志、`/metrics` 三层同时全绿。`count_online_sessions` 更贵：Redis `scan` /
//! `get_many` 失败时 `return 0`，首页写着「当前 0 人在线」，而事实是共享态读不出来
//! （AGENTS 铁律「多租户」的读侧断面）。全部读点现走
//! [`crate::common::dashboard_outcome`]，逐点交 `Option<T>`：`null` ⇔ 从未读到，
//! `0` ⇔ 真的读了是 0。
//!
//! 同一批补上 `DashboardStatsVo::new_users_this_week`：前端「本周新增」卡自始就读
//! `newUsersThisWeek`，而后端**从不返回**这个键 ⇒ 卡片恒显示 0（67(a)
//! 「字段存在 ≠ 字段被消费」的镜像：字段被消费、从来不存在）。

use std::sync::Arc;

use sea_orm::{
    ColumnTrait, DatabaseConnection, EntityTrait, PaginatorTrait, QueryFilter, QueryOrder,
    QuerySelect,
};
use serde::Serialize;
use utoipa::ToSchema;

use crate::common::alive::{role_alive_condition, user_alive_condition};
use crate::common::dashboard_outcome::{Item, resolve_read};
use crate::entity::{sys_oper_log, sys_role, sys_user};
use crate::state::AppState;

/// 工作台统计响应
///
/// 每个标量都是 `Option`：**缺席与 0 是两件事**（`handler` 原样序列化，`None` ⇒ JSON `null`）。
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DashboardStatsVo {
    /// 今日异常登录 IP 数
    pub today_anomaly_ips: Option<i64>,
    /// 用户总数
    pub total_users: Option<i64>,
    /// 最近 7 天新增用户数
    pub new_users_this_week: Option<i64>,
    /// 角色总数
    pub total_roles: Option<i64>,
    /// 启用角色数
    pub active_roles: Option<i64>,
    /// 今日登录次数（成 + 败）
    pub today_logins: Option<i64>,
    /// 今日登录失败次数
    pub login_fail: Option<i64>,
    /// 在线用户数
    pub online_count: Option<i64>,
    /// 最近操作日志
    pub recent_oper_logs: Option<Vec<RecentOperLog>>,
}

/// 最近操作日志项
///
/// 这里的字段**不是** `Option`：整张表读到了（列表本身才是 `Option`），单列的空是
/// 数据列自身可空的既有语义（老日志没记耗时），折成展示默认值不丢弃任何 `Err`。
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RecentOperLog {
    /// 操作模块标题
    pub title: String,
    /// 操作人
    pub oper_name: String,
    /// 状态（0 成功 / 1 失败）
    pub status: String,
    /// 耗时（毫秒）
    pub cost_time: i64,
}

/// 用户统计响应
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UserStatsVo {
    /// 用户总数
    pub total_users: Option<i64>,
    /// 最近 7 天新增用户数
    pub new_users_this_week: Option<i64>,
    /// 启用状态（status='0'）的用户数
    pub active_users: Option<i64>,
    /// 停用状态（status='1'）的用户数
    pub disabled_users: Option<i64>,
    /// 最近 30 天按天聚合的新增用户数
    pub create_trend: Option<Vec<UserCreateTrendItem>>,
}

/// 用户创建趋势单项
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UserCreateTrendItem {
    /// 日期（YYYY-MM-DD）
    pub date: String,
    /// 当天新增用户数
    pub count: i64,
}

/// 工作台聚合统计服务（无状态，直接借 AppState 取 db / 子服务）
pub struct DashboardService;

impl DashboardService {
    /// 工作台统计：用户/角色/登录/操作日志并发聚合
    ///
    /// `tenant_scope`：None = 平台操作者（不过滤），Some(tid) = 仅本租户。
    ///
    /// 各路互不依赖，所以**任何一路读失败只让那一格缺席**，不牵连其余五路已经读到的事实
    /// （让最坏的一路把整块看板判成 500 = 用户看到整页空白，而其中五个数本来是好的）。
    pub async fn dashboard_stats(
        state: &Arc<AppState>,
        tenant_scope: Option<i64>,
    ) -> DashboardStatsVo {
        use sys_oper_log::Column as OperCol;
        use sys_role::Column as RoleCol;

        let db = &state.db;
        let new_user_floor = week_begin();

        // 并发聚合查询：用户/角色/登录日志/操作日志（各查询互不依赖，用 tokio::join! 并发执行）
        let (
            total_users,
            new_users_this_week,
            total_roles,
            active_roles,
            today_login,
            recent_logs,
            today_anomaly_ips,
        ) = tokio::join!(
            // 用户总数（del_flag != '2'，即未被逻辑删除）
            async { resolve_read(Item::TotalUsers, count_users_total(db, tenant_scope).await) },
            // 本周新增：与用户统计页、报表快照共用一个口径（见 `count_users_created_since`）
            async {
                resolve_read(
                    Item::NewUsersThisWeek,
                    count_users_created_since(db, tenant_scope, new_user_floor).await,
                )
            },
            // 角色总数（del_flag != '2'）
            async {
                let mut query = sys_role::Entity::find().filter(role_alive_condition());
                if let Some(tid) = tenant_scope {
                    query = query.filter(RoleCol::TenantId.eq(tid));
                }
                resolve_read(Item::TotalRoles, to_i64(query.count(db).await))
            },
            // 启用角色数（status='0' 且 del_flag != '2'）
            async {
                let mut query = sys_role::Entity::find()
                    .filter(RoleCol::Status.eq("0"))
                    .filter(role_alive_condition());
                if let Some(tid) = tenant_scope {
                    query = query.filter(RoleCol::TenantId.eq(tid));
                }
                resolve_read(Item::ActiveRoles, to_i64(query.count(db).await))
            },
            // 今日登录统计：复用 logininfor_service.daily_stats(1)
            //
            // `Ok(vec![])` = 今天一条登录都没有 ⇒ `(0, 0)` 是**读到的事实**；
            // 只有 `Err` 才让下面两格一起缺席（改造前这两种结局产出同一个 (0,0)）。
            async {
                resolve_read(
                    Item::TodayLogins,
                    state.logininfor_service.daily_stats(1, tenant_scope).await,
                )
                .map(|rows| match rows.into_iter().next() {
                    Some(stat) => (stat.success, stat.fail),
                    None => (0, 0),
                })
            },
            // 最近 5 条操作日志（按 oper_time 降序）
            async {
                let mut query = sys_oper_log::Entity::find();
                if let Some(tid) = tenant_scope {
                    query = query.filter(OperCol::TenantId.eq(tid));
                }
                resolve_read(
                    Item::RecentOperLogs,
                    query
                        .order_by_desc(OperCol::OperTime)
                        .limit(5)
                        .all(db)
                        .await,
                )
            },
            // 今日异常登录 IP 数（已有方法）
            async {
                resolve_read(
                    Item::AnomalyIps,
                    state
                        .logininfor_service
                        .count_today_failed_ips(tenant_scope)
                        .await,
                )
            }
        );

        // 在线用户数：Redis SCAN online:*（与 monitor_online_handler 口径一致，租户仅本租户）
        let online_count = count_online_sessions(state, tenant_scope).await;

        let recent_oper_logs = recent_logs.map(|rows| {
            rows.into_iter()
                .map(|m| RecentOperLog {
                    title: m.title.unwrap_or_default(),
                    oper_name: m.oper_name.unwrap_or_default(),
                    status: m.status.unwrap_or_else(|| "0".to_string()),
                    cost_time: m.cost_time.unwrap_or(0),
                })
                .collect()
        });

        // 今日登录总数与失败数同源于同一次读：那一路失败时**两格一起**缺席，
        // 不得一支 null 一支 0（那会让"登录 0 次、失败取不到"这种自相矛盾的数落进界面）。
        let (today_logins, login_fail) = match today_login {
            Some((success, fail)) => (Some(success + fail), Some(fail)),
            None => (None, None),
        };

        DashboardStatsVo {
            today_anomaly_ips,
            total_users,
            new_users_this_week,
            total_roles,
            active_roles,
            today_logins,
            login_fail,
            online_count,
            recent_oper_logs,
        }
    }

    /// 用户统计：总数 / 周新增 / 启用 / 停用 + 近 30 天创建趋势
    ///
    /// 五个数全部取自 `count_users_*` / `count_created_by_local_day` 这一组**单一口径**
    /// 的原语（报表快照 `snapshot_user` 走同一组），本页只决定**结局**：逐点 `Option`。
    pub async fn user_stats(state: &Arc<AppState>, tenant_scope: Option<i64>) -> UserStatsVo {
        let db = &state.db;
        let new_user_floor = week_begin();
        let trend_floor = trend_begin();

        // 并发执行：总数 / 周新增 / 启用数 / 停用数 / 窗口内按本地日分组的创建数
        let (total_users, new_users_this_week, active_users, disabled_users, recent_users) = tokio::join!(
            async {
                resolve_read(
                    Item::UserStatsTotalUsers,
                    count_users_total(db, tenant_scope).await,
                )
            },
            async {
                resolve_read(
                    Item::UserStatsNewUsersWeek,
                    count_users_created_since(db, tenant_scope, new_user_floor).await,
                )
            },
            async {
                resolve_read(
                    Item::UserStatsActiveUsers,
                    count_active_users(db, tenant_scope).await,
                )
            },
            async {
                resolve_read(
                    Item::UserStatsDisabledUsers,
                    count_disabled_users(db, tenant_scope).await,
                )
            },
            async {
                resolve_read(
                    Item::UserStatsCreateTrend,
                    count_created_by_local_day(db, tenant_scope, trend_floor).await,
                )
            }
        );

        // 按天聚合近 30 天的用户创建数：原始行集读不出来时整条趋势**缺席**，
        // 不得画一条全 0 的线（那等于把"取不到"说成"这三十天没人注册"）。
        let create_trend =
            recent_users.map(|pairs| fill_create_trend(&pairs, trend_floor, USER_TREND_DAYS));

        UserStatsVo {
            total_users,
            new_users_this_week,
            active_users,
            disabled_users,
            create_trend,
        }
    }
}

/// `count` 的 `u64` 收成 `i64`：超界取上界而不是失败，也**不是**折成 0。
///
/// 夹取只住这一处（`count_clamping_is_centralised` 钉住）：写七遍就有七个严格度，
/// 而其中任何一遍漏掉时，`u64 → i64` 的溢出会静默变成一个负数。
fn to_i64(res: Result<u64, sea_orm::DbErr>) -> Result<i64, sea_orm::DbErr> {
    res.map(|c| i64::try_from(c).unwrap_or(i64::MAX))
}

/// 「最近 7 天」的起点（**单一实现**，工作台 / 用户统计页 / 报表快照共用）。
///
/// 两处各自 `now - Duration::days(7)` 时，一边改成 `days(6)` 或换成本地时区，
/// 首页与用户统计页的"本周新增"就会给出两个数，而没有任何判据会红
/// （㉘：同一句纪律写两遍就有两个严格度——这里让它只写一遍）。
///
/// b346：日界改**本地**（`today_local` + `local_day_start_utc`）。改造前用 `today_utc()`
/// 的零点，+08 部署下"本周新增"实际从上周某天 08:00 起算，与用户按日期筛选的口径错位；
/// 换算失败（时区数据缺失）时退回"本地今天零点"的保守近似会掩盖问题，故直接取
/// `today_local` 的当刻零点，不用 `unwrap_or`。
pub(crate) fn week_begin() -> chrono::NaiveDateTime {
    let start = crate::common::datetime::today_local() - chrono::Duration::days(7);
    crate::common::datetime::local_day_start_utc(start)
        .unwrap_or_else(|| start.and_time(chrono::NaiveTime::MIN))
}

/// 创建趋势的天数（**单一实现**）。
///
/// 这一支原先在报表侧写着 `const USER_TREND_DAYS = 30;` 并注释"对齐 dashboard"，
/// 而 dashboard 写的是字面量 `Duration::days(29)` 与 `0..30i64`——"对齐"是承诺不是判据，
/// 谁改一边都不会红（⑮）。现在两个产物都从这一个常量派生。
pub(crate) const USER_TREND_DAYS: i64 = 30;

/// 趋势窗口起点（含今天往前 `USER_TREND_DAYS` 天的**本地**零点，b346 同 `week_begin`）。
pub(crate) fn trend_begin() -> chrono::NaiveDateTime {
    let start =
        crate::common::datetime::today_local() - chrono::Duration::days(USER_TREND_DAYS - 1);
    crate::common::datetime::local_day_start_utc(start)
        .unwrap_or_else(|| start.and_time(chrono::NaiveTime::MIN))
}

/// 用户维度聚合的**单一口径**（工作台、用户统计页、报表快照三处共用）。
///
/// 立这条的原因是盘上实测到的两份实现：`sys_report_service::snapshot_user` 自建
/// `sys_user` 过滤（私有 `count_of`），并把"本周新增"额外加了 `status='0'`，
/// 而它产出的键名与 dashboard 的 `newUsersThisWeek` **完全相同** ⇒ 同一个名字下
/// 两个数（㉘）；该模块文档还写着"复用 dashboard 用户统计聚合逻辑"（注释与事实相反，
/// 台账 b156）。并轨后"本周新增"取注册量口径（`del_flag != '2'` 且本周创建，**不限启停**
/// ——新建后被停用的账号仍然是"本周新增过"这件事的事实）。
///
/// **结局分流刻意不同**，这是两条链唯一允许的差别：看板走 `resolve_read` 逐点 `Option`
/// （一格取不到不牵连其余五路），快照走 `?` 上抛（快照要落库并对外投递，
/// 半张报表比一次失败更坏——AGENTS「唯一不可逆的一次性写入里读失败必须中止整轮」同源）。
/// b318 SQL-NULL-1 / b326 A 组：`sys_user.del_flag` 是 `Option<String>`（migration
/// 无 NOT NULL），SQL 三值逻辑下 `del_flag <> '2'` 对 NULL 求值为 NULL（**不**匹配），
/// 会把存量 `del_flag IS NULL` 的存活用户整类漏掉。仓内权威口径见
/// scim_group_service.rs:421-432（内存判定 `as_deref() != Some("2")` 把 NULL 视为
/// 存活，SQL 侧显式补 `IS NULL`），sys_audit_change_service.rs:254 亦用同款。
///
/// b326：两个私有 helper 已提升为 [`crate::common::alive`] 的
/// `user_alive_condition()` / `role_alive_condition()`，与 SCIM 裸 SQL 片段由同一个
/// 删除标记字面量派生。本文件 6 处生产读点（用户 4 + 角色 2）全部改走共享构造器，
/// 不再保留私有副本——本文件再出现裸 `DelFlag.ne("2")` 即判红（`common::alive`
/// 的形状锁与下方 `null_del_flag_rows_count_as_alive` 双向钉住）。
pub(crate) async fn count_users_total(
    db: &DatabaseConnection,
    tenant_scope: Option<i64>,
) -> Result<i64, sea_orm::DbErr> {
    use sys_user::Column as UserCol;

    let mut query = sys_user::Entity::find().filter(user_alive_condition());
    if let Some(tid) = tenant_scope {
        query = query.filter(UserCol::TenantId.eq(tid));
    }
    to_i64(query.count(db).await)
}

/// 用户启用/停用状态值（`sys_user.status`）。
///
/// 与 `sys_report_service::STATUS_ENABLED` 同字面量而**不同域**（那是报表定义的启停），
/// 刻意不并轨；也因此用户维度的聚合原语**不暴露 status 形参**（见 `count_active_users`
/// / `count_disabled_users`）——把"传错域的 '0'"这一支从类型上关掉。
const USER_STATUS_ACTIVE: &str = "0";
const USER_STATUS_DISABLED: &str = "1";

/// 指定启停状态的用户数（`del_flag != '2'` 且 `status` 匹配）。
async fn count_users_by_status(
    db: &DatabaseConnection,
    tenant_scope: Option<i64>,
    status: &str,
) -> Result<i64, sea_orm::DbErr> {
    use sys_user::Column as UserCol;

    let mut query = sys_user::Entity::find()
        .filter(user_alive_condition())
        .filter(UserCol::Status.eq(status));
    if let Some(tid) = tenant_scope {
        query = query.filter(UserCol::TenantId.eq(tid));
    }
    to_i64(query.count(db).await)
}

/// 启用状态的用户数。
pub(crate) async fn count_active_users(
    db: &DatabaseConnection,
    tenant_scope: Option<i64>,
) -> Result<i64, sea_orm::DbErr> {
    count_users_by_status(db, tenant_scope, USER_STATUS_ACTIVE).await
}

/// 停用状态的用户数。
pub(crate) async fn count_disabled_users(
    db: &DatabaseConnection,
    tenant_scope: Option<i64>,
) -> Result<i64, sea_orm::DbErr> {
    count_users_by_status(db, tenant_scope, USER_STATUS_DISABLED).await
}

/// 指定时刻之后创建的**用户数**（注册量口径，不限启停）。
pub(crate) async fn count_users_created_since(
    db: &DatabaseConnection,
    tenant_scope: Option<i64>,
    since: chrono::NaiveDateTime,
) -> Result<i64, sea_orm::DbErr> {
    use sys_user::Column as UserCol;

    let mut query = sys_user::Entity::find()
        .filter(user_alive_condition())
        .filter(UserCol::CreateTime.gte(since));
    if let Some(tid) = tenant_scope {
        query = query.filter(UserCol::TenantId.eq(tid));
    }
    to_i64(query.count(db).await)
}

/// 近 N 天每日新增用户数（**SQL 侧按本地日分桶**）。
///
/// 立的案（b367）：同一条"近 N 天按日分桶"在仓里已有三处 SQL 实现
/// （`sys_logininfor::daily_counts` / `sys_oper_log::daily_counts` / `sys_frontend_error::daily_counts`），
/// 只有用户创建趋势还在把窗口内**每一条** `create_time` 读进内存再分桶——缓冲量 = 窗口内
/// 注册量（开放注册期无界），而消费方只要 `USER_TREND_DAYS` 个点。
///
/// 口径与三兄弟同源：窗口起点由调用方传（`trend_begin()` = 本地零点对应的 UTC 瞬时），
/// 分桶走 [`crate::common::datetime::day_bucket_sql`]（同一偏移，b346），
/// 存活谓词走 [`crate::common::alive::USER_ALIVE_SQL`]（NULL 也算存活——与 ORM 侧
/// `user_alive_condition()` 是同一个 `$deleted` 字面量派生，不存在第二版判据）。
///
/// 日期键的读取**上抛**而不是折成空串（与两个兄弟实现同口径）：折掉会把那一天挂到
/// 永不匹配的键上 ⇒ 接口 200、图上少一天、日志零线索。
pub(crate) async fn count_created_by_local_day(
    db: &DatabaseConnection,
    tenant_scope: Option<i64>,
    begin: chrono::NaiveDateTime,
) -> Result<Vec<(String, i64)>, sea_orm::DbErr> {
    use sea_orm::sea_query::Value;
    use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};

    let backend = db.get_database_backend();
    let bucket = crate::common::datetime::day_bucket_sql(
        crate::common::datetime::SqlDialect::of(backend),
        "create_time",
    );
    // Postgres 需 $n 占位符，Sqlite/MySQL 用 ?（from_sql_and_values 不改写占位符）
    let ph = |i: usize| -> String {
        if backend == DatabaseBackend::Postgres {
            format!("${i}")
        } else {
            "?".to_string()
        }
    };
    let alive = crate::common::alive::USER_ALIVE_SQL;
    let (sql, values): (String, Vec<Value>) = match tenant_scope {
        Some(t) => (
            format!(
                "SELECT {bucket} AS d, COUNT(*) AS cnt FROM sys_user WHERE {alive} AND create_time IS NOT NULL AND create_time >= {} AND tenant_id = {} GROUP BY {bucket} ORDER BY d ASC",
                ph(1),
                ph(2)
            ),
            vec![begin.into(), t.into()],
        ),
        None => (
            format!(
                "SELECT {bucket} AS d, COUNT(*) AS cnt FROM sys_user WHERE {alive} AND create_time IS NOT NULL AND create_time >= {} GROUP BY {bucket} ORDER BY d ASC",
                ph(1)
            ),
            vec![begin.into()],
        ),
    };
    let stmt = Statement::from_sql_and_values(backend, sql, values);
    let rows = db.query_all_raw(stmt).await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let d = crate::common::raw_cell::required_str(&row, "d")
            .map_err(|e| sea_orm::DbErr::Exec(sea_orm::RuntimeErr::Internal(e)))?;
        // 计数喂的是趋势图 ⇒ 走通道缺省档（0 + WARN + 计数），与兄弟实现一致
        out.push((d, crate::common::raw_cell::cell_i64(&row, "cnt")));
    }
    Ok(out)
}

/// 把「日键 → 计数」补成连续 `days` 天（自 `begin` 的本地日期起）的趋势。
///
/// **纯函数**：真实的库不会配合造一个"某几天有行、中间空一天"的断面，而这个补齐语义
/// （缺席的那天是 `0` 而不是缺席）正是本模块判据本体的一部分，所以它必须能被单测真喂到。
/// 这里的 `0` 是补齐——计数已经读到了，那一天确实没有行；与"读失败折成 0"是两件事。
///
/// b346：日期键与序列都按**本地**自然日——`begin` 是本地零点对应的 UTC 瞬时，
/// 直接 `.format("%Y-%m-%d")` 得到的是 UTC 日期（+08 下比本地日期早一天），
/// 与 `trend_begin()` 的日界错位 ⇒ 整条趋势会错一天。
pub(crate) fn fill_create_trend(
    day_counts: &[(String, i64)],
    begin: chrono::NaiveDateTime,
    days: i64,
) -> Vec<UserCreateTrendItem> {
    let mut trend_map: std::collections::HashMap<&str, i64> =
        std::collections::HashMap::with_capacity(day_counts.len());
    for (date, count) in day_counts {
        trend_map.insert(date.as_str(), *count);
    }
    let start_day = crate::common::datetime::local_day_date(begin);
    (0..days)
        .map(|i| {
            let date = start_day + chrono::Duration::days(i);
            let date_str = date.format("%Y-%m-%d").to_string();
            let count = trend_map.get(date_str.as_str()).copied().unwrap_or(0);
            UserCreateTrendItem {
                date: date_str,
                count,
            }
        })
        .collect()
}

/// 统计在线会话数（§27.13.2 分层视图口径，与 `monitor_online_handler::list` 一致）
///
/// - `tenant_scope = None`（平台操作者）：key 数量即在线数，无需解析 JSON；
/// - `tenant_scope = Some(tid)`：解析 `OnlineSession` 仅计本租户；v2.13 前的旧 JSON
///   无 `tenant_id`（serde default=0）时按 `user_id` 回查 `sys_user.tenant_id` 兜底归属
///   （无法定位租户的旧会话视为平台会话，不计入租户）。
///
/// Redis 故障时返回 `None`（b156 项 47）：这一格在界面上显示为「取不到」。
/// 改造前它 `return 0`——首页因此写着「当前 0 人在线」，把"共享态读不出来"说成
/// "你们的人都不在线"；而「扫描成功且零个 key」是读到的事实，仍返回 `Some(0)`。
async fn count_online_sessions(state: &Arc<AppState>, tenant_scope: Option<i64>) -> Option<i64> {
    use crate::utils::crypto::OnlineSession;

    let store = state.store.clone();
    // 截断版扫描（保持原 scan_keys 上限 5000 与截断语义——仅读展示，S3 允许截断）
    //
    // b474：**触到扫描上限必须留痕**。`scan` 只返回前 N 个 key，不回传"是否被截断"；
    // 超过 5000 时 `keys.len()` 会安静地停在 5000，与"真实就是 5000 人在线"不可区分
    // （同文件 538-540 的注释刚批评过"把取不到说成 0"这一族）。用 `ONLINE_SCAN_CAP`
    // 命中即打 WARN，让运维知道这一格是下限而非事实。
    const ONLINE_SCAN_CAP: usize = 5000;
    let keys = resolve_read(
        Item::OnlineScan,
        store.scan("online:*", Some(ONLINE_SCAN_CAP)).await,
    )?;
    if keys.is_empty() {
        return Some(0);
    }
    if keys.len() >= ONLINE_SCAN_CAP {
        tracing::warn!(
            scanned = keys.len(),
            cap = ONLINE_SCAN_CAP,
            "在线会话数达到扫描上限：本格显示的是下限而非真实在线数"
        );
    }
    let Some(operator_tid) = tenant_scope else {
        return Some(keys.len() as i64);
    };

    let values: Vec<Option<String>> = resolve_read(Item::OnlineMget, store.get_many(&keys).await)?;

    let sessions: Vec<OnlineSession> = values
        .iter()
        .flatten()
        .filter_map(|json| match serde_json::from_str::<OnlineSession>(json) {
            Ok(s) => Some(s),
            Err(e) => {
                tracing::warn!("解析 online JSON 失败（跳过）: {}", e);
                None
            }
        })
        .collect();

    // 旧会话兜底：按 user_id 回查 sys_user.tenant_id（否则租户看不到本租户旧会话的在线数）
    //
    // b146：这里维持 best-effort（在线数只是首页一个数，失败不该让整块看板 500），
    // 但**不得**再写成 `unwrap_or_else(|_| HashMap::new())`——那种写法把"查不了"洗成
    // "这些会话都不属于本租户"，少算了多少人无从判断。改判 `LegacyOwnerLookup` 后
    // 失败与"查到了但没这个人"分得开，WARN 因此能报出**受影响的条数**。
    // 残余（归属未定的旧会话落进平台桶 ⇒ 租户侧这个数可能少算）按实登记
    // N-149-A（`docs/optimization/quality-batch-149-2026-11-02.md` §6）。
    let legacy_user_ids: Vec<i64> = sessions
        .iter()
        .filter(|s| s.tenant_id == 0 && s.user_id > 0)
        .map(|s| s.user_id)
        .collect();
    let legacy_owner = crate::common::session_owner::LegacyOwnerLookup::from_outcome(
        &legacy_user_ids,
        state
            .user_service
            .tenant_ids_by_user_ids(&legacy_user_ids)
            .await
            .map_err(|e| e.to_string()),
    );
    if let Some(reason) = legacy_owner.failed() {
        tracing::warn!(
            "在线数租户回查失败：本租户在线数已按「不含这些旧会话」计（待回查 {} 条，可能少算）: {}",
            legacy_user_ids.len(),
            // C.9：DbErr 串可能带 SQLite 文件绝对路径，日志面同样只报文件名（与看板在线数同一形状）
            crate::common::redact::fold_abs_paths(reason)
        );
    }

    Some(
        sessions
            .iter()
            .filter(|s| {
                // Unknown 在这一条路上按"不属于本租户"计（operator_tid != 0 时），与改造前同数；
                // 区别是现在这句话有可归因的 WARN 撑着，而不是静默。
                let session_tid = match legacy_owner.owner_of(s.tenant_id, &s.user_id) {
                    crate::common::session_owner::OwnerVerdict::Known(tid) => tid,
                    _ => 0,
                };
                session_tid == operator_tid
            })
            .count() as i64,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::prod_scan::{self, Scan};

    /// 本文件的**生产码视图**（测试码与整行注释已被剔除）。
    ///
    /// 口径取 `Scan::default()`（`Comments::Blank`：注释置空但**保行号**），因为
    /// `FoldHazard.line` 要能指回真实文件行——用 `Comments::Drop` 时上报的行号与
    /// 真实文件错位，人照着提示去改另一处（AGENTS ⑨ / b140(j)① 的同族）。
    fn view() -> String {
        prod_scan::prod_file("src/service/dashboard_service.rs", &Scan::default()).text()
    }

    /// 报表快照文件的**生产码视图**（与 `view()` 同一口径）。
    ///
    /// 必须是视图而不是原文：报表文件自己的 `#[cfg(test)]` 夹具里写着改造前的
    /// `count_of(` / `i64::try_from(` 字面串，拿原文当采集面就是"参考集合里混进被审对象
    /// 自己供给的 needle"（㉔）——那样的话"报表侧重新实现"这一支结构上永远打不中。
    fn report_view() -> String {
        prod_scan::prod_file("src/service/sys_report_service.rs", &Scan::default()).text()
    }

    /// **主判据**：看板读点不得把 `Err` 折成默认值。
    ///
    /// 三枚合成缺陷（改造原样）必须被同一把尺抓到，两枚合规形状必须不报——
    /// 缺任何一头，上面那条断言都可能只是"恒真"（⑥：反脆弱必须配正控）。
    #[test]
    fn dashboard_reads_never_fold_errors_into_defaults() {
        let hazards = crate::common::fold_scan::folds_errors_into_defaults(&view());
        assert!(
            hazards.is_empty(),
            "看板读点把 Err 折成默认值：{hazards:?}（line 即真实文件行号）"
        );

        for defective in [
            "let total = sys_user::Entity::find().count(db).await.unwrap_or(0);",
            "let logs = query.order_by_desc(OperCol::OperTime).all(db).await.unwrap_or_default();",
            "let stat = svc.daily_stats(1, tid).await.ok();",
        ] {
            assert_eq!(
                crate::common::fold_scan::folds_errors_into_defaults(defective).len(),
                1,
                "合成缺陷形状必须被抓，否则上面那条断言是恒真：{defective}"
            );
        }

        // 反证一：u64→i64 的溢出夹取不丢弃任何 Err（`to_i64` 用的正是这一支）
        assert!(
            crate::common::fold_scan::folds_errors_into_defaults(
                "let c = i64::try_from(count).unwrap_or(i64::MAX);"
            )
            .is_empty(),
            "溢出夹取不得判成折叠：那是 `Ok` 之后的取值，没有失败通道被丢弃"
        );
        // 反证二：可空数据列的展示默认值——同一条语句里没有 `Err` 来源（代理证据 `.await`）
        assert!(
            crate::common::fold_scan::folds_errors_into_defaults(
                "cost_time: m.cost_time.unwrap_or(0),"
            )
            .is_empty(),
            "列自身可空时的补齐默认值不得判成折叠（否则 `RecentOperLog` 整块被点名）"
        );
    }

    /// 通道采集面与本文件的读点集合必须**逐条相等**。
    ///
    /// 方向是双向的：少一条 = 有读点绕过了结局通道；多一条 = 枚举里躺着一个没人用的变体，
    /// `/metrics` 会为它渲一行恒 0 的档，看起来"有观测"（㉜(a)）。
    #[test]
    fn read_point_labels_cover_the_enumeration_exactly() {
        let code = crate::common::prod_scan::masked_body_source(&view().replace("\r\n", "\n"));
        let mut got: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        let mut from = 0usize;
        while let Some(rel) = code[from..].find("Item::") {
            let at = from + rel;
            let tail = &code[at + "Item::".len()..];
            let name: String = tail
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if !name.is_empty() {
                got.insert(name);
            }
            from = at + "Item::".len();
        }
        let want: std::collections::BTreeSet<String> =
            Item::ALL.iter().map(|i| i.variant().to_string()).collect();
        assert_eq!(
            got, want,
            "看板读点集合与通道采集面不一致（少 ⇒ 有读点绕过通道，多 ⇒ 枚举里有没人用的变体）"
        );
        // 采集面自证（⑥：零捕获与"抓到了且干净"同形）
        assert!(
            got.len() >= 14,
            "本文件必须至少 14 个读点（dashboard 7 + 在线 2 + 用户统计 5），实测 {}",
            got.len()
        );
    }

    /// 每个读点都必须经过 `resolve_read` 这一条通道。
    ///
    /// 14 个读点，地板取 **13** 而不是等号：本轮的写法是每个 owner 各调一次通道（14），
    /// 但把两支同口径的读点收进一个带 `Item` 形参的共用函数（13）不是缺陷——
    /// 两种形状都保证"没有一支绕过通道"。取下限的方向只有一个：**少一处才是**缺陷。
    #[test]
    fn every_read_goes_through_the_channel() {
        let calls = view().matches("resolve_read(").count();
        assert!(
            calls >= 13,
            "`resolve_read(` 调用点只剩 {calls}（地板 13）⇒ 有读点绕过结局通道，直接被折成默认值"
        );
    }

    /// 在线数这一路的两**次**共享态读必须各有结局，且故障不得再写成 0。
    ///
    /// 取函数体而不是整份文件（㉔：正向 needle 的作用域比被测那一支大，等于没测那一支）。
    #[test]
    fn online_count_keeps_the_two_shared_store_reads_apart() {
        let text = view();
        let body = prod_scan::fn_body(&text, "async fn count_online_sessions")
            .expect("找不到 `async fn count_online_sessions` ⇒ 签名变了，本锁的输入已坏");
        assert_eq!(
            body.matches("resolve_read(").count(),
            2,
            "SCAN 与 MGET 必须各有结局：合一次计数就把「Redis 连不上」与「MGET 慢」混成同一个数"
        );
        assert!(
            body.contains("Item::OnlineScan") && body.contains("Item::OnlineMget"),
            "两个标签都必须在这次读上：{body}"
        );
        assert!(
            !body.contains("return 0"),
            "故障不得 `return 0`：那会把共享态读不出来写成「当前 0 人在线」"
        );
        assert!(!body.contains(".unwrap_or("), "体内不得有折叠形态");
        assert!(
            body.contains("Some(0)"),
            "「扫描成功且零个 key」是读到的事实，必须仍返回 `Some(0)`——不得连坐改成 None"
        );
    }

    /// 「本周新增」必须是**一份实现、三个 owner**（工作台 / 用户统计页 / 报表快照）。
    ///
    /// 立这条的方向是刻意分开的两问（㉘）：
    /// - **实现**数只允许 1（本文件 1、报表侧 0）——报表侧曾自建 `count_of` 并把
    ///   "本周新增"多带一个 `status='0'`，而产物里同名键 `newUsersThisWeek` 就出现了两个数；
    /// - **owner** 数取下限（≥3）——新增一屏读同一个数不应该让锁变红，那是在惩罚复用。
    #[test]
    fn week_new_user_count_has_one_implementation_and_three_owners() {
        let dash = view();
        let report = report_view();
        assert_eq!(
            dash.matches("async fn count_users_created_since(").count(),
            1,
            "周新增的实现必须只在 dashboard 一处"
        );
        assert_eq!(
            report.matches("fn count_users_created_since(").count(),
            0,
            "报表侧重新实现周新增计数 ⇒ 同名键 `newUsersThisWeek` 又会有两个数"
        );
        let owners = dash.matches("count_users_created_since(").count()
            + report.matches("count_users_created_since(").count()
            - 1; // 减去实现那一行的定义（形参表也含左括号，但整个仓只有一处定义）
        assert!(
            owners >= 3,
            "周新增必须至少三个 owner 共用实现，实测 {owners}"
        );
        assert_eq!(
            dash.matches("Duration::days(7)").count(),
            1,
            "「本周」的起点只能有一处定义（`week_begin`），两处各写一遍就会给出两个数"
        );
        assert!(
            dash.contains("Item::NewUsersThisWeek") && dash.contains("Item::UserStatsNewUsersWeek"),
            "两个 owner 必须各自成档：合成一档就看不出坏的是哪一屏"
        );
    }

    /// 趋势窗口（天数与起点）必须是**一份定义**，两个产物都从它派生。
    ///
    /// 报表侧那句"对齐 dashboard"原先只是注释：dashboard 写 `Duration::days(29)` +
    /// `0..30i64`，报表写 `const USER_TREND_DAYS = 30`，谁改一边都不会红（⑮ 的承诺没有
    /// 生效路径）。现在常量只在本文件声明一次，两处产物各自引用它。
    #[test]
    fn trend_window_is_declared_once_and_used_by_both_products() {
        let dash = view();
        let report = report_view();
        assert_eq!(
            dash.matches("const USER_TREND_DAYS").count(),
            1,
            "趋势天数只能在 dashboard 声明一次"
        );
        assert_eq!(
            report.matches("const USER_TREND_DAYS").count(),
            0,
            "报表侧不得再声明第二份趋势天数（那份注释声称「对齐 dashboard」却没有任何判据看着它）"
        );
        assert!(
            report.contains("dashboard_service::USER_TREND_DAYS")
                && report.contains("dashboard_service::trend_begin()"),
            "报表快照的趋势窗口必须由本文件的单一窗口派生"
        );
        // 补齐语义（缺席的那一天是 0 而不是缺席）是纯函数的交付物，必须能被真喂到
        let begin = chrono::NaiveDate::from_ymd_opt(2026, 1, 1)
            .unwrap()
            .and_hms_opt(0, 0, 0)
            .unwrap();
        // b367：分桶已下推 SQL，纯函数只负责"补齐缺席的天"——输入是「日键 → 计数」
        let day_counts = vec![("2026-01-01".to_string(), 2), ("2026-01-03".to_string(), 1)];
        let trend = fill_create_trend(&day_counts, begin, 4);
        assert_eq!(
            trend.len(),
            4,
            "窗口必须补齐成连续 4 天（不是只输出有行的那几天）"
        );
        assert_eq!(
            trend
                .iter()
                .map(|t| (t.date.as_str(), t.count))
                .collect::<Vec<_>>(),
            vec![
                ("2026-01-01", 2),
                ("2026-01-02", 0),
                ("2026-01-03", 1),
                ("2026-01-04", 0)
            ],
            "0 必须是「那天确实没有行」的事实，而不是读失败被折成 0"
        );
    }

    /// b318 SQL-NULL-1：NULL del_flag 的存活用户/角色必须计入看板。
    ///
    /// 形状锁而非内存库：两个 helper 生成的 SQL 必须同时含 `<> '2'` **与** `IS NULL`
    /// （缺后者 ⇒ NULL 行被 SQL 三值逻辑漏掉，这正是修复前 `.ne("2")` 的形状）。
    /// 生产视图里 sys_user/sys_role 的读取点必须全部改走 helper，不得再有裸 `.ne("2")`。
    /// 反例夹具（变异）钉死判据可证伪，避免"视图里没有字面串"的恒真绿。
    #[test]
    fn null_del_flag_rows_count_as_alive() {
        use sea_orm::QueryTrait;
        let backend = sea_orm::DatabaseBackend::Sqlite;
        for (name, sql) in [
            (
                "user",
                QueryTrait::build(
                    &sys_user::Entity::find().filter(user_alive_condition()),
                    backend,
                )
                .to_string(),
            ),
            (
                "role",
                QueryTrait::build(
                    &sys_role::Entity::find().filter(role_alive_condition()),
                    backend,
                )
                .to_string(),
            ),
        ] {
            assert!(
                sql.contains("IS NULL"),
                "{name} 存活谓词缺 IS NULL 分支（NULL del_flag 行会被漏）：{sql}"
            );
            assert!(
                sql.contains("<> '2'") || sql.contains("<>\"2\""),
                "{name} 谓词丢了删除排除：{sql}"
            );
        }
        // 反例活性：裸 ne("2") 生成的 SQL 无 IS NULL —— 证明上面的判据不是恒真。
        let bad = QueryTrait::build(
            &sys_user::Entity::find().filter(sys_user::Column::DelFlag.ne("2")),
            backend,
        )
        .to_string();
        assert!(
            !bad.contains("IS NULL"),
            "反例夹具：裸 .ne(\"2\") 不应含 IS NULL，否则判据恒真：{bad}"
        );
        // 生产视图：helper 已提升到 common::alive，本文件内 0 个裸 ne；
        // 6 处生产读点必须全部走共享判据（用户 4 + 角色 2）。
        //
        // b367：用户的 4 处里 3 处是 ORM 形态（`user_alive_condition()`），日分桶那一处
        // 只能写成裸 SQL（`GROUP BY` 需要方言表达式）——它走 `USER_ALIVE_SQL`，与 ORM 形态
        // 由同一个 `define_del_flag_alive!` 的 `$deleted` 字面量派生，仍是单源而不是第二判据。
        let code = view();
        assert_eq!(
            code.matches("DelFlag.ne(\"2\")").count(),
            0,
            "存活谓词已提升到 common::alive；本文件不得再留私有副本"
        );
        assert_eq!(
            code.matches("user_alive_condition()").count(),
            3,
            "sys_user 的 ORM 读点必须全走共享构造器"
        );
        assert_eq!(
            code.matches("USER_ALIVE_SQL").count(),
            1,
            "裸 SQL 读点（日分桶）必须走 NULL-safe 常量，不得手写 del_flag 判据"
        );
        assert!(
            !code.contains("del_flag >=") && !code.contains("del_flag <"),
            "本文件不得手写 del_flag 比较（共享判据之外一律视为第二版）"
        );
        assert_eq!(
            code.matches("role_alive_condition()").count(),
            2,
            "sys_role 2 处生产读点必须全走共享构造器"
        );
    }

    /// b367：日分桶必须走 `day_bucket_sql` 单源，不得在 SQL 字面量里手写方言日期函数。
    ///
    /// 手写 `strftime` / `DATE_FORMAT` / `date_trunc` 等于给三方言各留一份实现，
    /// 而"只改一处偏移/格式"正是 b346 立案的形状（图上少一天而接口照常 200）。
    /// 同样的判据适用于其余三个兄弟实现——它们各自也只用 `day_bucket_sql`，
    /// 本文件新增读点时不得成为第一份例外。
    #[test]
    fn day_bucket_is_not_hand_rolled() {
        let code = view();
        assert!(
            code.contains("day_bucket_sql("),
            "近 N 天分桶必须走 common::datetime 的方言单源"
        );
        for hand in ["strftime", "DATE_FORMAT", "date_trunc", "to_char("] {
            assert!(
                !code.contains(hand),
                "不得手写方言日期函数（{hand}）——改偏移就会与 local_day_key 分叉"
            );
        }
    }

    /// `u64 → i64` 的夹取必须集中在 `to_i64` 一处。
    #[test]
    fn count_clamping_is_centralised() {
        let code = view();
        assert_eq!(
            code.matches("i64::try_from(").count(),
            1,
            "夹取写几遍就有几个严格度：本轮必须只在 `to_i64` 一处"
        );
        // 定义 1 + 三个共用原语（总数 / 启停 / 周新增）+ 两个角色查询 = 6
        assert_eq!(
            code.matches("to_i64(").count(),
            6,
            "`to_i64` 的调用点数变了 ⇒ 要么漏了一路读，要么有人绕开夹取直接计数"
        );
        // 报表侧那份额外的夹取（`count_of` 里的 `unwrap_or(i64::MAX)`）随并轨一起消失
        assert!(
            !report_view().contains("i64::try_from("),
            "报表侧不得留第二份 u64→i64 夹取（㉘：两份实现两个严格度）"
        );
    }
}
