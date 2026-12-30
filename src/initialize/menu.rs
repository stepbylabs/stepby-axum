// stepby-axum/src/initialize/menu.rs

use sea_orm::{ConnectionTrait, DatabaseBackend, DatabaseConnection, Statement};
use std::collections::BTreeSet;

// 原置于文件末尾（test mod 之后），clippy::items_after_test_module 在 --all-targets
// 门禁下报错；use 在模块作用域内与书写位置无关，移到顶部以保持名称解析语义不变。
use super::*;

// ===== b180 / N-177-B 余项：启动期菜单图标对账（仅告警不阻断）=====
//
// 静态守卫（前端 svgMenuIcons.guard.test.ts）只能覆盖"写进源码的种子/迁移"图标名，
// 手工建菜单、直改库写入的未知名在源码里不存在，静态手段结构性够不着——运行时靠
// SvgIcon 回退到 component 兜住（不留空白），但数据面错误需要一个可观测落点。
// 这里在启动期做一次 DB DISTINCT 对账：sys_menu 里 C/M 行（会渲染图标；F 按钮行不渲染）
// 的 icon 若不在精灵图合法集合里，就打一条结构化 WARN 点名未知名。仅告警不阻断
// （同 sso_startup_self_check / tenant_host_chain_self_check 口径，存量部署先启动后整改）。
//
// 合法集合事实源 = 前端 src/assets/icons/svg/*.svg 的文件名；此处硬编码一份快照，
// 由前端守卫 spriteIconsManifestMatchesSprites 与 svg 目录**双向**对账，防止快照漂移——
// 新增/删除 sprite 时若忘记同步本表，前端守卫即红（比后端静默漏检更早暴露）。

/// 精灵图合法图标名快照（与 stepby-vue/src/assets/icons/svg/ 的 .svg 文件名集合一致；
/// 由前端守卫双向钉住，勿手工漂移）。
pub(crate) const SPRITE_ICON_NAMES: &[&str] = &[
    "404",
    "ai",
    "alert",
    "audit",
    "backup",
    "bell",
    "bug",
    "build",
    "button",
    "cascader",
    "chart",
    "checkbox",
    "clipboard",
    "code",
    "color",
    "component",
    "connection",
    "dashboard",
    "date",
    "date-range",
    "dict",
    "documentation",
    "download",
    "drag",
    "druid",
    "edit",
    "education",
    "email",
    "enter",
    "example",
    "excel",
    "exit-fullscreen",
    "eye",
    "eye-open",
    "form",
    "fullscreen",
    "gitee",
    "github",
    "guide",
    "history",
    "icon",
    "info",
    "input",
    "international",
    "ip",
    "job",
    "key",
    "language",
    "link",
    "list",
    "lock",
    "log",
    "logininfor",
    "logo",
    "mail",
    "message",
    "money",
    "monitor",
    "moon",
    "more-up",
    "nested",
    "number",
    "online",
    "password",
    "pdf",
    "people",
    "peoples",
    "phone",
    "post",
    "qq",
    "question",
    "radio",
    "rate",
    "redis",
    "redis-list",
    "row",
    "rule",
    "search",
    "select",
    "send",
    "server",
    "shopping",
    "size",
    "skill",
    "slider",
    "star",
    "sunny",
    "swagger",
    "switch",
    "system",
    "tab",
    "table",
    "task",
    "textarea",
    "theme",
    "time",
    "time-range",
    "tool",
    "tree",
    "tree-table",
    "upload",
    "user",
    "validCode",
    "video",
    "warning",
    "wechat",
    "wecom",
    "zip",
];

/// 纯函数：DB 里 C/M 行的 icon 集合 → 精灵图未登记的未知名（去重、字典序）。
///
/// 忽略空串 / `#`（历史占位）/ 按钮图标——调用方 SQL 已过滤 menu_type，这里再过滤
/// 占位值使函数对任意输入稳健，便于可证伪单测。
pub(crate) fn unknown_menu_icons(db_icons: &[Option<String>]) -> Vec<String> {
    let allowed: BTreeSet<&str> = SPRITE_ICON_NAMES.iter().copied().collect();
    let mut unknown = BTreeSet::new();
    for icon in db_icons.iter().flatten() {
        let name = icon.trim();
        if name.is_empty() || name == "#" {
            continue;
        }
        if !allowed.contains(name) {
            unknown.insert(name.to_string());
        }
    }
    unknown.into_iter().collect()
}

/// 启动期对账入口：查 sys_menu 的 C/M 行 icon，与精灵图合法集合比对。
///
/// 任何失败（表缺失 / 查询错 / 解码错）都只 WARN 不阻断——这是自检而非准入门槛。
/// 走强类型 ORM（而非裸 SQL + try_get 解码）：Model 的 icon/menu_type 由 SeaORM 解码，
/// 失败随 `.all().await?` 上抛到 Err 分支，不折成默认值（对齐 api_contract_guard 的
/// "裸 SQL 解码不得折叠"纪律，避免 b180 全量首跑抓到的那处 .ok() 折叠）。
pub(crate) async fn menu_icon_startup_audit(db: &DatabaseConnection) {
    use crate::entity::sys_menu::{Column as MenuColumn, Entity as SysMenu};
    use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};

    let models = match SysMenu::find()
        .filter(crate::common::alive::del_flag_alive_condition(
            MenuColumn::DelFlag,
        ))
        .filter(MenuColumn::MenuType.is_in(["C", "M"]))
        .all(db)
        .await
    {
        Ok(models) => models,
        Err(e) => {
            tracing::warn!(
                target: "menu_icon_audit",
                error = %e,
                "启动期菜单图标对账查询失败（不阻断启动，下次启动重试）"
            );
            return;
        }
    };
    // menu_type ∈ {C,M} 与前端守卫口径一致：只有页面/目录渲染图标，F 按钮不渲染。
    // DISTINCT 交给 BTreeSet —— 与 audit_menu_icons 的去重口径一致，且不依赖方言。
    let icons: Vec<Option<String>> = models.into_iter().map(|m| m.icon).collect();
    let unknown = unknown_menu_icons(&icons);
    if unknown.is_empty() {
        tracing::info!(
            target: "menu_icon_audit",
            scanned = icons.len(),
            sprite_count = SPRITE_ICON_NAMES.len(),
            "启动期菜单图标对账：C/M 行的 icon 全部在精灵图里"
        );
    } else {
        tracing::warn!(
            target: "menu_icon_audit",
            scanned = icons.len(),
            sprite_count = SPRITE_ICON_NAMES.len(),
            unknown_count = unknown.len(),
            unknown = ?unknown,
            "启动期菜单图标对账：存在精灵图未登记的图标名（侧边栏留空白，SvgIcon 已回退到 component 兜底；请修数据或补 sprite）"
        );
    }
    let _ = db;
}

/// 已知拼写修正表（b448）。与 `migration/src/migrations/m20261202_000001_menu_icon_typo_fix.rs`
/// 的 `ICON_TYPO_FIXES` **同源**：这里用于启动兜底（存量库不跑迁移），那边用于迁移。
///
/// 为什么要两处：本仓两条建库路径（`Migrator::up` 与 `initialize::run` 兜底）都必须
/// 拿到修正后的数据，只修一条路径就是"换个部署方式缺陷复现"。
const MENU_ICON_TYPO_FIXES: &[(&str, &str)] = &[("histroy", "history")];

/// 启动兜底：把存量库里拼错的菜单图标名改正（幂等，只更新仍为错名的行）。
///
/// 与 `menu_icon_startup_audit` 的区别：审计只 WARN 不修；本函数**真的修数据**，
/// 因为错名会让前端每渲染一次就记一条"未知图标名"警告（实测进错误角标）。
/// 失败只 WARN——自检/治理不得阻断启动（与同模块其余 `ensure_*` 口径一致）。
pub(crate) async fn fix_menu_icon_typos(db: &DatabaseConnection) {
    for (bad, good) in MENU_ICON_TYPO_FIXES {
        let sql = format!("UPDATE sys_menu SET icon = '{good}' WHERE icon = '{bad}'");
        match db
            .execute_raw(Statement::from_string(db.get_database_backend(), sql))
            .await
        {
            Ok(res) => {
                let n = res.rows_affected();
                if n > 0 {
                    tracing::info!(
                        target: "menu_icon_audit",
                        fixed = n,
                        from = bad,
                        to = good,
                        "启动兜底：已修正拼错的菜单图标名"
                    );
                }
            }
            Err(e) => {
                tracing::warn!(
                    target: "menu_icon_audit",
                    error = %e,
                    "启动兜底：菜单图标名修正失败（不阻断启动，下次启动重试）"
                );
            }
        }
    }
}

/// 幂等确保 AI 助手菜单就绪（NL2SQL v4.1，menu_id 4100 顶级 C 菜单，perms `ai:chat`）。
///
/// 不授予 role 2：AI 能力由管理员按需在角色管理里勾选 `ai:chat`（三层开关的角色层）；
/// 超管 `*:*:*` 天然可用。能力位 `ai.copilot` + `[ai].enabled` 双门控在 handler 校验。
pub(crate) async fn ensure_ai_menu(db: &DatabaseConnection) -> anyhow::Result<()> {
    let backend = db.get_database_backend();
    let insert_prefix = match backend {
        DatabaseBackend::Sqlite => "INSERT OR IGNORE INTO ",
        DatabaseBackend::Postgres => "INSERT INTO ",
        DatabaseBackend::MySql => "INSERT IGNORE INTO ",
        _ => "INSERT INTO ",
    };
    let insert_suffix = if backend == DatabaseBackend::Postgres {
        " ON CONFLICT DO NOTHING"
    } else {
        ""
    };
    let now_expr = crate::common::datetime::seed_now_expr();
    let menu_cols = "sys_menu (menu_id, menu_name, parent_id, order_num, path, component, query, route_name, is_frame, is_cache, menu_type, visible, status, perms, icon, create_by, create_time, remark, del_flag, i18n_key)";
    db.execute_raw(
        Statement::from_string(
            backend,
            format!(
                "{insert_prefix}{menu_cols} VALUES (4100, 'AI助手', 0, 9, 'ai', 'ai/panel/index', '', '', '1', '0', 'C', '0', '0', 'ai:chat', 'chart', 'admin', {now_expr}, 'AI 数据查询助手（NL2SQL，受白名单与租户隔离约束）', '0', 'menu.ai'){insert_suffix}"
            ),
        ),
    )
    .await?;
    // 兜底修正：init.rs 基线 seed 先占位 menu_id=4100（无 i18n_key），INSERT OR IGNORE 跳过后
    // 增强列不会写入——UPDATE 幂等补齐（新库/存量库均安全，见 UX 真机核查的新旧库 diff 实证）
    db.execute_raw(Statement::from_string(
        backend,
        "UPDATE sys_menu SET i18n_key = 'menu.ai' WHERE menu_id = 4100 AND (i18n_key IS NULL OR i18n_key = '')".to_string(),
    ))
    .await?;
    Ok(())
}

/// 菜单信息架构优化兜底（与迁移 m20260928_000004_optimize_menu_structure 等价，全幂等）：
/// ① 新目录 3950「租户服务」并收编自助页 3900/3627（原游离顶层）；
/// ② 三个目录内 order 重排（消除 order=8/10/11 多处重复导致的显示顺序不稳定）；
/// ③ icon 语义修正（peoples/connection/documentation 等多处复用改贴切图标）。
/// 全部为幂等 UPDATE/INSERT，重复执行无副作用。
/// 菜单-only 迁移兜底（与迁移 m20260818_000001_add_log_monitor_menu /
/// m20260819_000002_http_debugger_menu / m20260819_000006_observability_menu 等价，全幂等）：
/// 补建 实时日志(135) / HTTP 调试器(3410) / 运行监控(3550) / 清空按钮(3551) 四行菜单。
///
/// 为何必须有本兜底：这四个菜单的迁移**只建菜单行**（页面后端零专属表依赖），
/// 此前无 ensure 孪生 ⇒ 极老存量库（m20260818 之前）四个功能页面假功能
/// （schema 等价性总锁实测发现）。3.5d-6 的菜单结构优化兜底只 UPDATE 既有行，
/// 故本兜底必须**先于** `ensure_menu_structure_optimize` 执行，让 order/icon 收敛到终态。
/// 幂等：menu_id 已存在则 INSERT OR IGNORE 跳过。
/// ⚠️ 不补 `sys_role_menu` 授权：这些 perms 前缀（monitor:log / tool:httpDebug /
/// monitor:slowSql）属平台专属（`PLATFORM_ONLY_PERM_PREFIXES`），m20260926_000005/000006
/// 已把 role_id=2 的授权回收，补授权会与迁移终态漂移。
pub(crate) async fn ensure_menu_only_migration_menus(
    db: &DatabaseConnection,
) -> anyhow::Result<()> {
    if !sso_table_exists(db, "sys_menu").await? {
        return Ok(());
    }
    let backend = db.get_database_backend();
    let insert_prefix = match backend {
        DatabaseBackend::Sqlite => "INSERT OR IGNORE INTO ",
        DatabaseBackend::Postgres => "INSERT INTO ",
        DatabaseBackend::MySql => "INSERT IGNORE INTO ",
        _ => "INSERT INTO ",
    };
    let insert_suffix = if backend == DatabaseBackend::Postgres {
        " ON CONFLICT DO NOTHING"
    } else {
        ""
    };
    let now_expr = crate::common::datetime::seed_now_expr();
    let menu_cols = "sys_menu (menu_id, menu_name, parent_id, order_num, path, component, query, route_name, is_frame, is_cache, menu_type, visible, status, perms, icon, create_by, create_time, remark, del_flag)";
    for body in [
        format!(
            "{menu_cols} VALUES (135, '实时日志', 2, 9, 'logtail', 'monitor/logtail/index', '', '', '1', '0', 'C', '0', '0', 'monitor:log:list', 'log', 'admin', {now_expr}, '在线查看应用实时日志（自动刷新，支持级别/关键字过滤）', '0')"
        ),
        format!(
            "{menu_cols} VALUES (3410, 'HTTP 调试器', 3, 9, 'http-debugger', 'tool/http-debugger/index', '', '', '1', '0', 'C', '0', '0', 'tool:httpDebug:list', 'send', 'admin', {now_expr}, '在线 HTTP 转发调试（服务端代理 + SSRF 防护）', '0')"
        ),
        format!(
            "{menu_cols} VALUES (3550, '运行监控', 2, 10, 'observability', 'monitor/observability/index', '', '', '1', '0', 'C', '0', '0', 'monitor:slowSql:list', 'monitor', 'admin', {now_expr}, '可观测性：慢请求 / 错误聚合 / Redis 指标', '0')"
        ),
        format!(
            "{menu_cols} VALUES (3551, '清空', 3550, 1, '', '', '', '', '1', '0', 'F', '0', '0', 'monitor:slowSql:remove', 'delete', 'admin', {now_expr}, '清空慢请求 / 错误日志缓冲', '0')"
        ),
    ] {
        db.execute_raw(Statement::from_string(
            backend,
            format!("{insert_prefix}{body}{insert_suffix}"),
        ))
        .await?;
    }
    // 存量库的 3551 建于写权限拆分之前（perms=monitor:slowSql:list）：只改这行的 perms 字面量，
    // 不发/不收任何角色授权（回收只允许挂在一次性迁移 m20261026_000001）。按旧字面量守卫 ⇒ 幂等。
    db.execute_raw(Statement::from_string(
        backend,
        "UPDATE sys_menu SET perms = 'monitor:slowSql:remove' WHERE menu_id = 3551 AND perms = 'monitor:slowSql:list'"
            .to_string(),
    ))
    .await?;
    Ok(())
}

pub(crate) async fn ensure_menu_structure_optimize(db: &DatabaseConnection) -> anyhow::Result<()> {
    let backend = db.get_database_backend();

    // ---- ① 3950 目录（幂等插入）----
    let exists: Option<i64> = match db
        .query_one_raw(Statement::from_string(
            backend,
            "SELECT menu_id FROM sys_menu WHERE menu_id = 3950".to_string(),
        ))
        .await
    {
        Ok(row) => row.and_then(
            |r| match crate::common::raw_cell::required_i64(&r, "menu_id") {
                Ok(id) => Some(id),
                // 行在而列读不出来 ⇒ 按"不存在"走一次幂等插入（Sqlite/MySQL 是 IGNORE；PG 撞主键
                // 会由下面的 `?` 响亮失败）。留痕不可省：否则"目录被历史行占着"与"目录缺失"同形。
                Err(e) => {
                    tracing::warn!(
                        "菜单 3950 存在性探测的 menu_id 解码失败，本轮按不存在处理: {e}"
                    );
                    None
                }
            },
        ),
        // 查询本身失败同样按"不存在"处理，但必须留痕——这条分支此前把故障洗成了"目录缺失"
        Err(e) => {
            tracing::warn!("菜单 3950 存在性探测查询失败，本轮按不存在处理: {e}");
            None
        }
    };
    if exists.is_none() {
        let prefix = match backend {
            DatabaseBackend::Sqlite => "INSERT OR IGNORE INTO",
            DatabaseBackend::MySql => "INSERT IGNORE INTO",
            DatabaseBackend::Postgres => "INSERT INTO",
            backend => unreachable!("unknown backend: {backend:?}"),
        };
        let now = crate::common::datetime::seed_now_expr();
        db.execute_raw(Statement::from_string(
            backend,
            format!(
                "{} sys_menu (menu_id, menu_name, parent_id, order_num, path, component, query, route_name, is_frame, is_cache, menu_type, visible, status, perms, icon, create_by, create_time, remark, del_flag, i18n_key) VALUES (3950, '租户服务', 0, 5, 'tenant-space', NULL, '', '', '1', '0', 'M', '0', '0', '', 'shopping', 'admin', {}, '租户自助功能聚合（我的域名 / 导航设置）', '0', 'menu.tenantSpace')",
                prefix, now
            ),
        ))
        .await?;
        // 目录 3950 授予 common（b73 轮 15：统一走策略体，方言前后缀由 flow_insert 承担）
        flow_insert(db, &governance::common_role_grant_select_body(&[3950])).await?;
    }

    // ---- ② 自助页收编 + order 重排 + icon 修正（幂等 UPDATE 清单）----
    let updates: &[&str] = &[
        "UPDATE sys_menu SET menu_name = '域名管理' WHERE menu_id = 3900",
        "UPDATE sys_menu SET menu_name = '我的导航' WHERE menu_id = 3627",
        "UPDATE sys_menu SET parent_id = 3950 WHERE menu_id = 3900",
        "UPDATE sys_menu SET parent_id = 3950 WHERE menu_id = 3627",
        "UPDATE sys_menu SET parent_id = 3 WHERE menu_id = 3560",
        "UPDATE sys_menu SET order_num = 1 WHERE menu_id = 3900",
        "UPDATE sys_menu SET order_num = 2 WHERE menu_id = 3627",
        // 顶层：工作台 0 / 数据看板 1 / 系统管理 2 / 系统监控 3 / 系统工具 4 / 租户服务 5 / 官网 6
        "UPDATE sys_menu SET order_num = 0 WHERE menu_id = 127",
        "UPDATE sys_menu SET order_num = 1 WHERE menu_id = 132",
        "UPDATE sys_menu SET order_num = 2 WHERE menu_id = 1",
        "UPDATE sys_menu SET order_num = 3 WHERE menu_id = 2",
        "UPDATE sys_menu SET order_num = 4 WHERE menu_id = 3",
        "UPDATE sys_menu SET order_num = 5 WHERE menu_id = 3950",
        "UPDATE sys_menu SET order_num = 6 WHERE menu_id = 4",
        // 系统管理(1)
        "UPDATE sys_menu SET order_num = 1 WHERE menu_id = 100",
        "UPDATE sys_menu SET order_num = 2 WHERE menu_id = 101",
        "UPDATE sys_menu SET order_num = 3 WHERE menu_id = 102",
        "UPDATE sys_menu SET order_num = 4 WHERE menu_id = 103",
        "UPDATE sys_menu SET order_num = 5 WHERE menu_id = 104",
        "UPDATE sys_menu SET order_num = 6 WHERE menu_id = 105",
        "UPDATE sys_menu SET order_num = 7 WHERE menu_id = 106",
        "UPDATE sys_menu SET order_num = 8 WHERE menu_id = 107",
        "UPDATE sys_menu SET order_num = 9 WHERE menu_id = 3700",
        "UPDATE sys_menu SET order_num = 10 WHERE menu_id = 108",
        "UPDATE sys_menu SET order_num = 11 WHERE menu_id = 125",
        "UPDATE sys_menu SET order_num = 12 WHERE menu_id = 134",
        "UPDATE sys_menu SET order_num = 13 WHERE menu_id = 140",
        "UPDATE sys_menu SET order_num = 14 WHERE menu_id = 151",
        "UPDATE sys_menu SET order_num = 15 WHERE menu_id = 3600",
        "UPDATE sys_menu SET order_num = 16 WHERE menu_id = 145",
        "UPDATE sys_menu SET order_num = 17 WHERE menu_id = 157",
        // 系统监控(2)
        "UPDATE sys_menu SET order_num = 1 WHERE menu_id = 109",
        "UPDATE sys_menu SET order_num = 2 WHERE menu_id = 110",
        "UPDATE sys_menu SET order_num = 3 WHERE menu_id = 119",
        "UPDATE sys_menu SET order_num = 4 WHERE menu_id = 113",
        "UPDATE sys_menu SET order_num = 5 WHERE menu_id = 135",
        "UPDATE sys_menu SET order_num = 6 WHERE menu_id = 118",
        "UPDATE sys_menu SET order_num = 7 WHERE menu_id = 3550",
        "UPDATE sys_menu SET order_num = 8 WHERE menu_id = 133",
        "UPDATE sys_menu SET order_num = 9 WHERE menu_id = 121",
        "UPDATE sys_menu SET order_num = 10 WHERE menu_id = 122",
        "UPDATE sys_menu SET order_num = 11 WHERE menu_id = 120",
        "UPDATE sys_menu SET order_num = 12 WHERE menu_id = 160",
        "UPDATE sys_menu SET order_num = 13 WHERE menu_id = 501",
        // 系统工具(3)
        "UPDATE sys_menu SET order_num = 1 WHERE menu_id = 115",
        "UPDATE sys_menu SET order_num = 2 WHERE menu_id = 116",
        "UPDATE sys_menu SET order_num = 3 WHERE menu_id = 117",
        "UPDATE sys_menu SET order_num = 4 WHERE menu_id = 3410",
        "UPDATE sys_menu SET order_num = 5 WHERE menu_id = 3560",
        "UPDATE sys_menu SET order_num = 6 WHERE menu_id = 124",
        "UPDATE sys_menu SET order_num = 7 WHERE menu_id = 128",
        "UPDATE sys_menu SET order_num = 8 WHERE menu_id = 129",
        "UPDATE sys_menu SET order_num = 9 WHERE menu_id = 131",
        // icon 语义修正（第二批，语义直觉优先——同语义页面允许复用同图标）：
        "UPDATE sys_menu SET icon = 'message' WHERE menu_id = 107",
        "UPDATE sys_menu SET icon = 'email' WHERE menu_id = 140",
        "UPDATE sys_menu SET icon = 'log' WHERE menu_id = 135",
        "UPDATE sys_menu SET icon = 'druid' WHERE menu_id = 133",
        "UPDATE sys_menu SET icon = 'icon' WHERE menu_id = 124",
        "UPDATE sys_menu SET icon = 'switch' WHERE menu_id = 146",
        "UPDATE sys_menu SET icon = 'nested' WHERE menu_id = 3700",
        "UPDATE sys_menu SET icon = 'peoples' WHERE menu_id = 3950",
        "UPDATE sys_menu SET icon = 'clipboard' WHERE menu_id = 3560",
        "UPDATE sys_menu SET icon = 'drag' WHERE menu_id = 3627",
    ];
    for sql in updates {
        db.execute_raw(Statement::from_string(backend, sql.to_string()))
            .await?;
    }
    tracing::info!("菜单信息架构优化已应用（order 重排 / 自助页收编 3950 / icon 语义修正）");
    Ok(())
}

/// 数据看板菜单去重兜底（与迁移 m20260928_000003_dedupe_dashboard_menu 等价，全幂等）：
/// 删除「系统管理」下与顶级 132 重复的 dashboard 菜单（m20260801_000002 查重条件
/// 带 parent_id=1 漏判顶级 132 所致的重复注册）。重复执行为 no-op。
pub(crate) async fn ensure_dashboard_menu_dedupe(db: &DatabaseConnection) -> anyhow::Result<()> {
    let backend = db.get_database_backend();
    let dedup_rows = db
        .execute_raw(Statement::from_string(
            backend,
            "DELETE FROM sys_role_menu WHERE menu_id IN (
                SELECT menu_id FROM sys_menu
                WHERE path = 'dashboard' AND parent_id = 1 AND component = 'dashboard/index'
            )",
        ))
        .await?;
    let deleted = db
        .execute_raw(Statement::from_string(
            backend,
            "DELETE FROM sys_menu WHERE path = 'dashboard' AND parent_id = 1 AND component = 'dashboard/index'",
        ))
        .await?;
    let rows = deleted.rows_affected() + dedup_rows.rows_affected();
    if rows > 0 {
        tracing::info!("数据看板重复菜单已清理 {} 行（存量库兜底）", rows);
    }
    Ok(())
}

/// 租户自助域名页面菜单（批次 1c；与迁移
/// `m20260926_000011_tenant_domain_self_service_menu` **双写一致**，R4 为回归门禁）。
///
/// 新增 `menu-id-registry.md` §「新增大模块 3900 起」段位的一组自包含菜单：
/// - C 页面 3900「我的域名」（顶层菜单，`system/tenant/domain/index`，perms 复用
///   `system:tenant:domain:list`）；
/// - F 按钮 3901 新增 / 3902 验证 / 3903 修改 / 3904 删除。
///
/// **不授予任何角色**：能力位 `tenant.domain_self_service` 默认 `off`，
/// 授予与回收由 [`ensure_tenant_role_menu_governance`] 的 ①/①' 按能力位动态处理
/// （开启 ⇒ 回填给平台普通角色 role 2 作新建租户模板；关闭 ⇒ 收回）。
pub(crate) async fn ensure_domain_self_service_menu(db: &DatabaseConnection) -> anyhow::Result<()> {
    let backend = db.get_database_backend();
    if !sso_table_exists(db, "sys_menu").await? {
        return Ok(());
    }
    let insert_prefix = match backend {
        DatabaseBackend::Sqlite => "INSERT OR IGNORE INTO ",
        DatabaseBackend::Postgres => "INSERT INTO ",
        DatabaseBackend::MySql => "INSERT IGNORE INTO ",
        backend => unreachable!("unknown backend: {backend:?}"),
    };
    let insert_suffix = if backend == DatabaseBackend::Postgres {
        " ON CONFLICT DO NOTHING"
    } else {
        ""
    };
    let now_expr = crate::common::datetime::seed_now_expr();
    let menu_cols = "sys_menu (menu_id, menu_name, parent_id, order_num, path, component, query, route_name, is_frame, is_cache, menu_type, visible, status, perms, icon, create_by, create_time, remark, del_flag, i18n_key)";
    let body_rows = [
        format!(
            "{menu_cols} VALUES (3900, '我的域名', 0, 90, 'my-domain', 'system/tenant/domain/index', '', '', '1', '0', 'C', '0', '0', 'system:tenant:domain:list', 'link', 'admin', {now_expr}, '租户自助域名管理（需能力位 tenant.domain_self_service）', '0', 'menu.myDomain')"
        ),
        format!(
            "{menu_cols} VALUES (3901, '域名新增', 3900, 1, '', '', '', '', '1', '0', 'F', '0', '0', 'system:tenant:domain:add', '#', 'admin', {now_expr}, '', '0', NULL)"
        ),
        format!(
            "{menu_cols} VALUES (3902, '域名验证', 3900, 2, '', '', '', '', '1', '0', 'F', '0', '0', 'system:tenant:domain:verify', '#', 'admin', {now_expr}, '', '0', NULL)"
        ),
        format!(
            "{menu_cols} VALUES (3903, '域名修改', 3900, 3, '', '', '', '', '1', '0', 'F', '0', '0', 'system:tenant:domain:edit', '#', 'admin', {now_expr}, '', '0', NULL)"
        ),
        format!(
            "{menu_cols} VALUES (3904, '域名删除', 3900, 4, '', '', '', '', '1', '0', 'F', '0', '0', 'system:tenant:domain:remove', '#', 'admin', {now_expr}, '', '0', NULL)"
        ),
    ];
    for body in body_rows {
        db.execute_raw(Statement::from_string(
            backend,
            format!("{insert_prefix}{body}{insert_suffix}"),
        ))
        .await?;
    }
    tracing::info!("租户自助域名页面菜单已就绪（3900-3904，幂等确保完成）");
    Ok(())
}

/// 备份权限粒度化菜单（批次 2；与迁移
/// `m20260926_000012_backup_permission_granularity` **双写一致**，R4 为回归门禁）。
///
/// 新增两个 F 按钮（`menu-id-registry.md`「新增 C/F 页面按钮（小模块）3625 起」），
/// 挂在既有备份页 118 之下：
/// - 3625 `system:backup:download`（整库文件下载，原与 `query` 混用）
/// - 3626 `system:backup:export`（数据包导出：平台代导出 + 租户自助导出）
///
/// **不授予任何角色**：与 3900-3904 同理，授予/回收由
/// [`ensure_tenant_role_menu_governance`] 按能力位 **perms 粒度**动态处理。
pub(crate) async fn ensure_backup_permission_menus(db: &DatabaseConnection) -> anyhow::Result<()> {
    let backend = db.get_database_backend();
    if !sso_table_exists(db, "sys_menu").await? {
        return Ok(());
    }
    let insert_prefix = match backend {
        DatabaseBackend::Sqlite => "INSERT OR IGNORE INTO ",
        DatabaseBackend::Postgres => "INSERT INTO ",
        DatabaseBackend::MySql => "INSERT IGNORE INTO ",
        backend => unreachable!("unknown backend: {backend:?}"),
    };
    let insert_suffix = if backend == DatabaseBackend::Postgres {
        " ON CONFLICT DO NOTHING"
    } else {
        ""
    };
    let now_expr = crate::common::datetime::seed_now_expr();
    let menu_cols = "sys_menu (menu_id, menu_name, parent_id, order_num, path, component, query, route_name, is_frame, is_cache, menu_type, visible, status, perms, icon, create_by, create_time, remark, del_flag, i18n_key)";
    let body_rows = [
        format!(
            "{menu_cols} VALUES (3625, '备份下载', 118, 5, '', '', '', '', '1', '0', 'F', '0', '0', 'system:backup:download', '#', 'admin', {now_expr}, '整库备份文件下载（批次 2 从 query 独立）', '0', NULL)"
        ),
        format!(
            "{menu_cols} VALUES (3626, '数据包导出', 118, 6, '', '', '', '', '1', '0', 'F', '0', '0', 'system:backup:export', '#', 'admin', {now_expr}, '租户数据包导出（平台代导出 + 租户自助导出）', '0', NULL)"
        ),
    ];
    for body in body_rows {
        db.execute_raw(Statement::from_string(
            backend,
            format!("{insert_prefix}{body}{insert_suffix}"),
        ))
        .await?;
    }
    tracing::info!("备份权限粒度化菜单已就绪（3625-3626，幂等确保完成）");
    Ok(())
}

/// 租户自建导航 L3 页面菜单（批次 3；与迁移
/// `m20260926_000014_tenant_nav_menu` **双写一致**，R4 为回归门禁）。
///
/// 新增 `menu-id-registry.md` §「新增 C/F 页面按钮（小模块）3627 起」的一组菜单：
/// - C 页面 3627「导航设置」（顶层菜单，`system/tenant/nav/index`，
///   perms `system:tenantMenu:list`）；
/// - F 按钮 3628 新增 / 3629 修改 / 3630 删除。
///
/// **不授予任何角色**：能力位 `nav.l3` 默认 `off`，授予与回收由
/// [`ensure_tenant_role_menu_governance`] 的 ①/①' 按能力位 **perms 粒度 + 档位阈值**
/// 动态处理（`view_only` ⇒ 仅回填 3627；`full` ⇒ 追加回填 3628-3630）。
pub(crate) async fn ensure_tenant_nav_menu(db: &DatabaseConnection) -> anyhow::Result<()> {
    let backend = db.get_database_backend();
    if !sso_table_exists(db, "sys_menu").await? {
        return Ok(());
    }
    let insert_prefix = match backend {
        DatabaseBackend::Sqlite => "INSERT OR IGNORE INTO ",
        DatabaseBackend::Postgres => "INSERT INTO ",
        DatabaseBackend::MySql => "INSERT IGNORE INTO ",
        backend => unreachable!("unknown backend: {backend:?}"),
    };
    let insert_suffix = if backend == DatabaseBackend::Postgres {
        " ON CONFLICT DO NOTHING"
    } else {
        ""
    };
    let now_expr = crate::common::datetime::seed_now_expr();
    let menu_cols = "sys_menu (menu_id, menu_name, parent_id, order_num, path, component, query, route_name, is_frame, is_cache, menu_type, visible, status, perms, icon, create_by, create_time, remark, del_flag, i18n_key)";
    let body_rows = [
        format!(
            "{menu_cols} VALUES (3627, '导航设置', 0, 91, 'my-nav', 'system/tenant/nav/index', '', '', '1', '0', 'C', '0', '0', 'system:tenantMenu:list', 'tree-table', 'admin', {now_expr}, '租户自建导航 L3 配置（需能力位 nav.l3）', '0', 'menu.myNav')"
        ),
        format!(
            "{menu_cols} VALUES (3628, '导航新增', 3627, 1, '', '', '', '', '1', '0', 'F', '0', '0', 'system:tenantMenu:add', '#', 'admin', {now_expr}, '', '0', NULL)"
        ),
        format!(
            "{menu_cols} VALUES (3629, '导航修改', 3627, 2, '', '', '', '', '1', '0', 'F', '0', '0', 'system:tenantMenu:edit', '#', 'admin', {now_expr}, '', '0', NULL)"
        ),
        format!(
            "{menu_cols} VALUES (3630, '导航删除', 3627, 3, '', '', '', '', '1', '0', 'F', '0', '0', 'system:tenantMenu:remove', '#', 'admin', {now_expr}, '', '0', NULL)"
        ),
    ];
    for body in body_rows {
        db.execute_raw(Statement::from_string(
            backend,
            format!("{insert_prefix}{body}{insert_suffix}"),
        ))
        .await?;
    }
    tracing::info!("租户自建导航页面菜单已就绪（3627-3630，幂等确保完成）");
    Ok(())
}

/// 幂等确保 PAT 管理菜单存在（Tier-S #3）
///
/// 背景同 `ensure_sys_pat_table`：存量库启动不跑 Migrator::up，m20260823_000001_sys_pat
/// 迁移登记的 sys_menu（页 3560 + 按钮 3561）不会落到已有库。此处以等价的检查-后-插入补齐，
/// 使管理员页 /monitor/pat 在存量库上同样可经"系统监控"菜单进入并被 E2E 覆盖。
/// 超管用户可见全部菜单（不依赖 sys_role_menu），role_id=2 的授权仅为与普通角色对齐。
pub(crate) async fn ensure_sys_pat_menu(db: &DatabaseConnection) -> anyhow::Result<()> {
    let backend = db.get_database_backend();
    // sys_menu 表存在性保护：空库未建表时跳过，交由 migration 负责初始种子
    let exists_sql = match backend {
        DatabaseBackend::Sqlite => {
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='sys_menu'".to_string()
        }
        DatabaseBackend::Postgres => {
            "SELECT 1 FROM information_schema.tables WHERE table_name='sys_menu' AND table_schema=current_schema() LIMIT 1".to_string()
        }
        DatabaseBackend::MySql => {
            "SELECT 1 FROM information_schema.tables WHERE table_name='sys_menu' AND table_schema=DATABASE() LIMIT 1".to_string()
        }
        backend => unreachable!("unknown backend: {backend:?}"),
    };
    if !db
        .query_all_raw(Statement::from_string(backend, exists_sql))
        .await?
        .is_empty()
    {
        let ts = crate::common::datetime::now_naive()
            .format("%Y-%m-%d %H:%M:%S")
            .to_string();

        // 页菜单 3560
        if count_scalar(
            db,
            "SELECT COUNT(*) AS c FROM sys_menu WHERE menu_id=3560".to_string(),
        )
        .await?
            == 0
        {
            db.execute_raw(Statement::from_string(
                backend,
                format!(
                    "INSERT INTO sys_menu (menu_id, menu_name, parent_id, order_num, path, component, query, route_name, is_frame, is_cache, menu_type, visible, status, perms, icon, create_by, create_time, remark, del_flag, i18n_key) \
                     VALUES (3560, 'API 令牌', 2, 11, 'pat', 'monitor/pat/index', '', '', '1', '0', 'C', '0', '0', 'monitor:pat:list', 'key', 'admin', '{ts}', '个人访问令牌统一管理', '0', 'menu.pat')"
                ),
            ))
            .await?;
            tracing::info!("已登记 PAT 管理页菜单 (menu_id=3560)");
        }

        // 按钮 3561
        if count_scalar(
            db,
            "SELECT COUNT(*) AS c FROM sys_menu WHERE menu_id=3561".to_string(),
        )
        .await?
            == 0
        {
            db.execute_raw(Statement::from_string(
                backend,
                format!(
                    "INSERT INTO sys_menu (menu_id, menu_name, parent_id, order_num, path, component, query, route_name, is_frame, is_cache, menu_type, visible, status, perms, icon, create_by, create_time, remark, del_flag, i18n_key) \
                     VALUES (3561, '吊销', 3560, 1, '', '', '', '', '1', '0', 'F', '0', '0', 'monitor:pat:revoke', 'delete', 'admin', '{ts}', '吊销指定用户的访问令牌', '0', '')"
                ),
            ))
            .await?;
            tracing::info!("已登记 PAT 吊销按钮 (menu_id=3561)");
        }

        // role_id=2（普通角色）授权，与迁移对齐；超管无需授权即可见全部菜单。
        // b73 轮 15：改走 governance 策略体（SELECT 侧过滤）——3560 页面放行，
        // 3561 `monitor:pat:revoke` 属"吊销他人令牌"越权面 ⇒ 不再默认授予普通角色。
        flow_insert(
            db,
            &governance::common_role_grant_select_body(&[3560, 3561]),
        )
        .await?;
    }
    Ok(())
}

/// 回收站页面菜单（b433，存量库兜底）。
///
/// menu_id：**4210 页面 + 4211/4212 按钮**（4210 之前的 4200-4207 属操作录制，
/// 4210 起为本模块保留）。
///
/// - 4210 页面「回收站」`system/recycle/index`，perms `system:recycle:list`
/// - 4211 按钮「恢复」`system:recycle:restore`
/// - 4212 按钮「彻底删除」`system:recycle:purge`
///
/// 为什么必须有本兜底：存量库按架构约定**不跑 `Migrator::up`**，只在迁移里发菜单会让
/// 已部署实例出现「后端 4 个端点、前端零入口」的分裂（同 `ensure_sys_pat_menu` 的立案；
/// b431 的 `docgate` 与 b432 的 `testdata` 都是这条"存量库看不到新东西"的变体）。
///
/// 授权：**只把页面（4210）发给 `common` 角色**——`system:recycle:list` 是只读面。
/// `restore` 与 `purge` 都是写权限，按 `governance::COMMON_ROLE_*` 的单一判据不得默认
/// 发放；`purge` 还不可逆，连"写例外"都不申请（`COMMON_ROLE_WRITE_EXCEPTIONS` 不加项）。
/// 回收站页面菜单 id 与组件路径（与迁移里的常量**同源**，改一处即改两处）。
const PAGE_MENU_ID: i64 = migration::migrations::m20261201_000002_recycle_menu::PAGE_MENU_ID;
const RECYCLE_PAGE_COMPONENT: &str = "system/recycle/index";

pub(crate) async fn ensure_recycle_menu(db: &DatabaseConnection) -> anyhow::Result<()> {
    if !sso_table_exists(db, "sys_menu").await? {
        return Ok(());
    }
    let backend = db.get_database_backend();
    // 占用检查（同 G-14 加固口径）：4210 若被别的菜单占着，`INSERT OR IGNORE` 会静默失效
    // 且不留任何痕迹 —— 必须显性告警，否则"菜单没建上"要靠人眼发现。
    let occupied = db
        .query_all_raw(Statement::from_string(
            backend,
            format!("SELECT component FROM sys_menu WHERE menu_id = {PAGE_MENU_ID}"),
        ))
        .await?;
    let already_ours = if occupied.is_empty() {
        false
    } else {
        let existing = occupied
            .first()
            .map(|r| crate::common::raw_cell::required_str(r, "component"))
            .transpose();
        let ours = matches!(&existing, Ok(Some(c)) if c == RECYCLE_PAGE_COMPONENT);
        if !ours {
            tracing::warn!(
                "menu_id=4210 已被其它菜单占用（component={:?}）——回收站菜单补建跳过；\
                 请清理占位菜单后重启，或把 b433 菜单迁到其它 menu_id",
                existing
            );
            return Ok(());
        }
        true
    };

    if !already_ours {
        // SQL 体只在迁移里定义（`m20261201_000002_recycle_menu::menu_seed_bodies`），
        // 本处只补方言幂等外壳——两处各写一份 SQL 必然漂移（b430 的教训）。
        for body in
            migration::migrations::m20261201_000002_recycle_menu::menu_seed_bodies(&flow_now(db))
        {
            flow_insert(db, &body).await?;
        }
        tracing::info!("回收站菜单已补建（4210-4212，b433 存量库兜底）");
    }

    // 授权**不能**跟着"已存在就 return"一起跳过：全新库先跑迁移建菜单、再跑本兜底，
    // 若这里提前返回，`common` 永远拿不到只读入口（页面对它不可见，而超管照旧可用，
    // 属"部分角色静默缺入口"）。故授权单独判存在性，幂等。
    let granted = count_scalar(
        db,
        format!(
            "SELECT COUNT(*) AS c FROM sys_role_menu WHERE role_id = 2 AND menu_id = {PAGE_MENU_ID}"
        ),
    )
    .await?;
    if granted == 0 {
        // 只把页面发给 common（只读面）；两个写按钮不发放。
        flow_insert(
            db,
            &governance::common_role_grant_select_body(&[PAGE_MENU_ID]),
        )
        .await?;
    }
    Ok(())
}

/// MQ 管理面菜单（b684 / 路线图 M5，存量库兜底）。
///
/// menu_id：**4220 页面 + 4221 重放按钮**（4210-4212 回收站之后的下一段 4220）。
/// - 4220 页面「MQ 监控」`monitor/mq/index`，perms `monitor:mq:list`
/// - 4221 按钮「死信重放」`monitor:mq:replay`
///
/// 平台专属（`monitor:mq:` 在 `PLATFORM_ONLY_PERM_PREFIXES` 内）：**不向 common 发授权**，
/// 避免平台专属菜单被授予租户角色形成假入口；超管靠 `*:*:*` 可见。
/// SQL 体仅在迁移 `m20261230_000002_mq_menu::menu_seed_bodies` 定义，两处共用防漂移。
const MQ_PAGE_MENU_ID: i64 = migration::migrations::m20261230_000002_mq_menu::PAGE_MENU_ID;
const MQ_PAGE_COMPONENT: &str = "monitor/mq/index";

pub(crate) async fn ensure_mq_menu(db: &DatabaseConnection) -> anyhow::Result<()> {
    if !sso_table_exists(db, "sys_menu").await? {
        return Ok(());
    }
    let backend = db.get_database_backend();
    let occupied = db
        .query_all_raw(Statement::from_string(
            backend,
            format!("SELECT component FROM sys_menu WHERE menu_id = {MQ_PAGE_MENU_ID}"),
        ))
        .await?;
    let already_ours = if occupied.is_empty() {
        false
    } else {
        let existing = occupied
            .first()
            .map(|r| crate::common::raw_cell::required_str(r, "component"))
            .transpose();
        let ours = matches!(&existing, Ok(Some(c)) if c == MQ_PAGE_COMPONENT);
        if !ours {
            tracing::warn!(
                "menu_id={MQ_PAGE_MENU_ID} 已被其它菜单占用（component={:?}）——MQ 管理面菜单补建跳过；\
                 请清理占位菜单后重启",
                existing
            );
            return Ok(());
        }
        true
    };
    if !already_ours {
        for body in migration::migrations::m20261230_000002_mq_menu::menu_seed_bodies(&flow_now(db))
        {
            flow_insert(db, &body).await?;
        }
        tracing::info!("MQ 管理面菜单已补建（4220-4221，b684 存量库兜底）");
    }
    Ok(())
}

/// G-11（存量库兜底，等价迁移 `m20261007_000002`）：OSS 存储配置管理页菜单
/// （menu_id 4103，platform-only，perms `system:uploadConfig:edit`）。
///
/// 菜单缺失不产生 500（仅 getRouters 少一个入口），但为"权限齐备、入口可见"
/// 的完整性兜底（避免"超管有 perms 却无菜单入口"）；幂等：menu_id 已存在跳过。
pub(crate) async fn ensure_upload_config_menu(db: &DatabaseConnection) -> anyhow::Result<()> {
    if !sso_table_exists(db, "sys_menu").await? {
        return Ok(());
    }
    let backend = db.get_database_backend();
    let occupied = db
        .query_all_raw(Statement::from_string(
            backend,
            "SELECT component, path AS comp_path FROM sys_menu WHERE menu_id = 4103".to_string(),
        ))
        .await?;
    if !occupied.is_empty() {
        // G-14 批次五加固：4103 已存在时**校验内容**而非盲目跳过——
        // 若被非目标菜单占位（如历史 e2e 孤儿残留），OR IGNORE 会静默失效
        // 且无任何日志（实测缺陷：孤儿 test-menu-* 占位导致 OSS 菜单从未落库，
        // uploadConfig 页面入口丢失）。此处显性化冲突，交由人工/测试侧清理重建。
        // 三种结局要分得开：列值真是 NULL / 列读不出来 / 读到了别的组件名。
        // 用 Result<Option<String>, String> 承载，下面的 WARN 把它原样打出来。
        let existing = occupied
            .first()
            .map(|r| crate::common::raw_cell::required_str(r, "component"))
            .transpose();
        if matches!(&existing, Ok(Some(c)) if c == "system/uploadConfig/index") {
            return Ok(());
        }
        tracing::warn!(
            "menu_id=4103 未被本菜单占用或 component 读不出来（读得={:?}）——OSS 存储配置菜单补建跳过；\
             请清理占位菜单后重启，或将 G-11 菜单迁移至其他 menu_id",
            existing
        );
        return Ok(());
    }
    let now = flow_now(db);
    flow_insert(
        db,
        &format!(
            "sys_menu (menu_id, menu_name, parent_id, order_num, path, component, query, route_name, is_frame, is_cache, menu_type, visible, status, perms, icon, create_by, create_time, remark, del_flag) VALUES              (4103, 'OSS 存储配置', 1, 15, 'uploadConfig', 'system/uploadConfig/index', '', '', '1', '0', 'C', '0', '0', 'system:uploadConfig:edit', 'upload', 'admin', {now}, 'OSS 凭据动态化管理（平台专属；仅 backend=s3 档生效）', '0')"
        ),
    )
    .await?;
    tracing::info!("OSS 存储配置菜单已补建（menu_id=4103，G-11 存量库兜底）");
    Ok(())
}

/// 台账（G-01 M1，存量库兜底，等价迁移 `m20261007_000004`）：
/// report_dataset / report_dashboard 两表。
///
/// 为何必须有本兜底：embedded/存量库按架构约定**不跑 `Migrator::up`**，而
/// `report_dataset_service` 已读写两表 ⇒ 缺此兜底则数据集 CRUD/试跑/大屏存取全链 500。
/// 幂等：表存在即跳过；唯一索引容错"已存在"。
pub(crate) async fn ensure_report_tables(db: &DatabaseConnection) -> anyhow::Result<()> {
    if sso_table_exists(db, "report_dataset").await?
        && sso_table_exists(db, "report_dashboard").await?
    {
        return Ok(());
    }
    let backend = db.get_database_backend();
    let (pk, text_type) = match backend {
        DatabaseBackend::Sqlite => ("INTEGER PRIMARY KEY AUTOINCREMENT", "TEXT"),
        DatabaseBackend::Postgres => ("BIGSERIAL PRIMARY KEY", "TEXT"),
        _ => ("BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY", "LONGTEXT"),
    };
    let dataset_sql = format!(
        "CREATE TABLE IF NOT EXISTS report_dataset (\
         dataset_id {pk},\
         tenant_id BIGINT NOT NULL DEFAULT 0,\
         dataset_code VARCHAR(64) NOT NULL,\
         dataset_name VARCHAR(128) NOT NULL,\
         sql_template {text_type} NOT NULL,\
         params_schema {text_type},\
         columns_meta {text_type},\
         status CHAR(1) NOT NULL DEFAULT '0',\
         remark VARCHAR(500),\
         create_by VARCHAR(64),\
         create_time DATETIME,\
         update_by VARCHAR(64),\
         update_time DATETIME,\
         del_flag CHAR(1) DEFAULT '0')"
    );
    db.execute_raw(Statement::from_string(backend, dataset_sql))
        .await?;
    let dashboard_sql = format!(
        "CREATE TABLE IF NOT EXISTS report_dashboard (\
         dashboard_id {pk},\
         tenant_id BIGINT NOT NULL DEFAULT 0,\
         dashboard_code VARCHAR(64) NOT NULL,\
         dashboard_name VARCHAR(128) NOT NULL,\
         layout_json {text_type} NOT NULL,\
         schema_version INT NOT NULL DEFAULT 1,\
         status CHAR(1) NOT NULL DEFAULT '0',\
         remark VARCHAR(500),\
         create_by VARCHAR(64),\
         create_time DATETIME,\
         update_by VARCHAR(64),\
         update_time DATETIME,\
         del_flag CHAR(1) DEFAULT '0')"
    );
    db.execute_raw(Statement::from_string(backend, dashboard_sql))
        .await?;
    // 唯一索引：统一走 `migration::ensure_index_ddl`（先探测、必要时 SAVEPOINT 隔离）。
    // 此前这里是"拼 IF NOT EXISTS + 按错误文案吞掉"的本地副本：MySQL 没有 IF NOT EXISTS
    // 子句所以靠吞错兜，而 PG 一旦语句失败整笔事务 aborted，吞掉首错等于废掉后面所有语句
    // （批七十七 R-11 根因，四份同构副本一并收口成一份实现）。
    for (idx_name, table, cols) in [
        (
            "uq_report_dataset_code",
            "report_dataset",
            "(tenant_id, dataset_code)",
        ),
        (
            "uq_report_dashboard_code",
            "report_dashboard",
            "(tenant_id, dashboard_code)",
        ),
    ] {
        let idx_sql = format!("CREATE UNIQUE INDEX {idx_name} ON {table} {cols}");
        migration::ensure_index_ddl(db, &idx_sql).await?;
    }
    tracing::info!("report_dataset / report_dashboard 表已补建（G-01 存量库兜底）");
    Ok(())
}

/// 台账（G-01/G-02 M1，存量库兜底，等价迁移 `m20261007_000005`）：
/// 流程定义与报表数据集/大屏的菜单权限承载（menu_id 4140-4150）。
///
/// 契约测试 `menu_perm_contract` 要求后端 PERM_ROUTE_TABLE 每个权限键 ⊆ sys_menu.perms，
/// 存量库缺菜单行则普通角色永远无法被授予这些能力。页面菜单 `visible='1'`（隐藏，
/// M2 前端上线时翻转可见性）。幂等 + E6 加固：menu_id 已存在时**校验 perms 内容**，
/// 被其他菜单占位则显性 warn（不盲目跳过、不覆盖）。
pub(crate) async fn ensure_flow_report_menus(db: &DatabaseConnection) -> anyhow::Result<()> {
    if !sso_table_exists(db, "sys_menu").await? {
        return Ok(());
    }
    /// 菜单 seed 行（与迁移 m20261007_000005 的 MENUS 同构；b60 起 remark 一并镜像，
    /// 消除兜底通用文案与迁移种子逐菜单文案的种子源漂移）
    struct MenuSeedRow {
        menu_id: i64,
        menu_name: &'static str,
        parent_id: i64,
        order_num: i64,
        menu_type: &'static str,
        path: &'static str,
        component: &'static str,
        perms: &'static str,
        icon: &'static str,
        remark: &'static str,
    }
    const MENUS: &[MenuSeedRow] = &[
        MenuSeedRow {
            menu_id: 4140,
            menu_name: "流程定义",
            parent_id: 1,
            order_num: 16,
            menu_type: "C",
            path: "flowDefinition",
            component: "flow/designer/index",
            perms: "flow:definition:list",
            icon: "form",
            remark: "G-02 可视化流程定义管理页（M2 前端上线时翻转可见）",
        },
        MenuSeedRow {
            menu_id: 4141,
            menu_name: "流程定义查询",
            parent_id: 4140,
            order_num: 1,
            menu_type: "F",
            path: "",
            component: "",
            perms: "flow:definition:query",
            icon: "#",
            remark: "流程定义详情查询按钮",
        },
        MenuSeedRow {
            menu_id: 4142,
            menu_name: "流程定义新增",
            parent_id: 4140,
            order_num: 2,
            menu_type: "F",
            path: "",
            component: "",
            perms: "flow:definition:add",
            icon: "#",
            remark: "流程定义新增按钮",
        },
        MenuSeedRow {
            menu_id: 4143,
            menu_name: "流程定义编辑",
            parent_id: 4140,
            order_num: 3,
            menu_type: "F",
            path: "",
            component: "",
            perms: "flow:definition:edit",
            icon: "#",
            remark: "流程定义编辑按钮",
        },
        MenuSeedRow {
            menu_id: 4144,
            menu_name: "流程定义发布",
            parent_id: 4140,
            order_num: 4,
            menu_type: "F",
            path: "",
            component: "",
            perms: "flow:definition:publish",
            icon: "#",
            remark: "流程定义发布按钮（生成新版本并切换 is_latest）",
        },
        MenuSeedRow {
            menu_id: 4145,
            menu_name: "流程定义删除",
            parent_id: 4140,
            order_num: 5,
            menu_type: "F",
            path: "",
            component: "",
            perms: "flow:definition:remove",
            icon: "#",
            remark: "流程定义删除按钮",
        },
        MenuSeedRow {
            menu_id: 4146,
            menu_name: "报表数据集",
            parent_id: 1,
            order_num: 17,
            menu_type: "C",
            path: "reportDataset",
            component: "report/dataset/index",
            perms: "report:dataset:list",
            icon: "chart",
            remark: "G-01 受控数据集管理页（M2 前端上线时翻转可见）",
        },
        MenuSeedRow {
            menu_id: 4147,
            menu_name: "数据集编辑",
            parent_id: 4146,
            order_num: 1,
            menu_type: "F",
            path: "",
            component: "",
            perms: "report:dataset:edit",
            icon: "#",
            remark: "数据集新增/编辑/删除/试跑按钮（含 preview，权限合并模型）",
        },
        MenuSeedRow {
            menu_id: 4148,
            menu_name: "大屏管理",
            parent_id: 1,
            order_num: 18,
            menu_type: "C",
            path: "reportDashboard",
            component: "report/view/index",
            perms: "report:dashboard:view",
            icon: "dashboard",
            remark: "G-01 大屏查看入口（写权限见「大屏编辑」「大屏删除」按钮）",
        },
        MenuSeedRow {
            menu_id: 4149,
            menu_name: "大屏编辑",
            parent_id: 4148,
            order_num: 1,
            menu_type: "F",
            path: "",
            component: "",
            perms: "report:dashboard:edit",
            icon: "#",
            remark: "大屏新增/保存按钮（写权限）",
        },
        MenuSeedRow {
            menu_id: 4150,
            menu_name: "大屏删除",
            parent_id: 4148,
            order_num: 2,
            menu_type: "F",
            path: "",
            component: "",
            perms: "report:dashboard:remove",
            icon: "#",
            remark: "大屏删除按钮（写权限）",
        },
    ];
    let backend = db.get_database_backend();
    for m in MENUS {
        let occupied = db
            .query_all_raw(Statement::from_string(
                backend,
                format!("SELECT perms FROM sys_menu WHERE menu_id = {}", m.menu_id),
            ))
            .await?;
        if let Some(row) = occupied.first() {
            // perms 读不出来时**不得**走"占位垃圾行 ⇒ 整行 UPDATE 覆盖"那一支：
            // 把一次解码故障签成"这行是垃圾"会改掉真实菜单的授权键（perms 是权限判定的输入），
            // 而启动期没有第二次机会归因。留痕并跳过本条 = 本轮不修正，管理员可手工处理。
            let existing = match crate::common::raw_cell::required_str(row, "perms") {
                Ok(perms) => Some(perms),
                Err(e) => {
                    tracing::warn!(
                        "菜单 {} 的 perms 解码失败，本轮跳过自动修正（不覆盖读不出来的行）: {e}",
                        m.menu_id
                    );
                    continue;
                }
            };
            if existing.as_deref() == Some(m.perms) {
                continue;
            }
            // 自动修正（批次十三，用户拍板）：menu_id 被占且 perms 不符 = 占位垃圾行
            //（实证：存量库 4148 被历史 e2e 菜单测试孤儿占用 ⇒ 迁移 INSERT OR IGNORE
            // 静默失效，大屏管理菜单从未落库，垃圾行还入了菜单树）。内容字段整行
            // 对齐 seed；visible 保持现值（页面行随后由翻转兜底收敛到显示态）。
            // e2e 垃圾行零引用（无 role_menu/子菜单），整行 UPDATE 安全。
            // b60：UPDATE 补齐 query/route_name/is_frame/is_cache/remark 五列——
            // 原实现遗漏导致修正行残留 NULL/垃圾值（seed diff 实证 4148 五列 None）。
            db.execute_raw(Statement::from_string(
                backend,
                format!(
                    "UPDATE sys_menu SET menu_name = '{}', parent_id = {}, order_num = {}, \
                     path = '{}', component = '{}', query = '', route_name = '', \
                     is_frame = '1', is_cache = '0', menu_type = '{}', perms = '{}', \
                     icon = '{}', remark = '{}', del_flag = '0' WHERE menu_id = {}",
                    m.menu_name,
                    m.parent_id,
                    m.order_num,
                    m.path,
                    m.component,
                    m.menu_type,
                    m.perms,
                    m.icon,
                    m.remark,
                    m.menu_id
                ),
            ))
            .await?;
            tracing::warn!(
                "menu_id={} 原被占位菜单占用（perms={existing:?}），已自动修正为 G-01/G-02 \
                 菜单（预期 perms={}）——批次十三自动修正",
                m.menu_id,
                m.perms,
            );
            continue;
        }
        let now = flow_now(db);
        flow_insert(
            db,
            &format!(
                "sys_menu (menu_id, menu_name, parent_id, order_num, path, component, query, \
                 route_name, is_frame, is_cache, menu_type, visible, status, perms, icon, \
                 create_by, create_time, remark, del_flag) VALUES \
                 ({}, '{}', {}, {}, '{}', '{}', '', '', \
                 '1', '0', '{}', '1', '0', '{}', '{}', 'admin', {}, \
                 '{}', '0')",
                m.menu_id,
                m.menu_name,
                m.parent_id,
                m.order_num,
                m.path,
                m.component,
                m.menu_type,
                m.perms,
                m.icon,
                now,
                m.remark
            ),
        )
        .await?;
    }
    // b60：历史行 remark 收敛——旧版兜底 INSERT 用通用文案，与迁移 m20261007_000005
    // 逐菜单 remark 漂移（seed diff 实证 4140-4147 八处）。仅收敛仍为旧通用文案的行
    // （不碰运营手调的其他 remark），幂等可重复执行。
    for m in MENUS {
        db.execute_raw(Statement::from_string(
            backend,
            format!(
                "UPDATE sys_menu SET remark = '{}' WHERE menu_id = {} AND \
                 remark = 'G-01/G-02 菜单权限承载（存量库兜底）'",
                m.remark, m.menu_id
            ),
        ))
        .await?;
    }
    // b60：批次十三自动修正行残留修复——旧版修正 UPDATE 未含 query/route_name/
    // is_frame/is_cache/remark 五列（seed diff 实证 4148 五列 NULL）。仅修 NULL 残留
    // （perms 已相符的行走 continue 分支，上述两条收敛均不命中），幂等可重复执行。
    for m in MENUS {
        db.execute_raw(Statement::from_string(
            backend,
            format!(
                "UPDATE sys_menu SET query = '', route_name = '', is_frame = '1', \
                 is_cache = '0', remark = '{}' WHERE menu_id = {} AND \
                 (query IS NULL OR route_name IS NULL OR is_frame IS NULL OR is_cache IS NULL)",
                m.remark, m.menu_id
            ),
        ))
        .await?;
    }
    // b94：4148 的旧 remark 声称"save/view 同权限键"，与写权限拆分后的终态不符。
    // 只收敛仍为旧文案的行（不碰运营手调的其他 remark），与迁移 m20261026_000002 同口径。
    db.execute_raw(Statement::from_string(
        backend,
        "UPDATE sys_menu SET remark = 'G-01 大屏查看入口（写权限见「大屏编辑」「大屏删除」按钮）' \
         WHERE menu_id = 4148 AND remark = 'G-01 大屏查看/保存/删除入口（save/view 同权限键，M2 前端上线时翻转可见）'"
            .to_string(),
    ))
    .await?;
    // role_menu 补授（批次十三，用户拍板：平台普通角色 role 2 全量授权 4140-4148）。
    // 对齐菜单 148/3950 惯例（新业务菜单默认授予 role 2）；超管经 isAdmin 特判无需授权行。
    // 幂等：INSERT OR IGNORE（方言感知由 flow_insert 承担）；写权限仍受三层守卫
    // （菜单 perms 契约 + report.designer/flow.designer 能力位 + 租户过滤）。
    // b94：4149/4150 是新增写按钮，不在 `COMMON_ROLE_WRITE_EXCEPTIONS` 内 ⇒
    // `common_role_grant_select_body` 不会发放给 role 2（唯一例外需显式理由）。
    if sso_table_exists(db, "sys_role_menu").await? {
        // b73 轮 15：本表的写按钮（4142-4145 / 4147）已逐条登记进
        // `governance::COMMON_ROLE_WRITE_EXCEPTIONS`，故策略体与"全量授权"拍板**当前等价**；
        // 但今后往 MENUS 里加未登记的写按钮会被策略拒发，而不是静默越权放行。
        flow_insert(
            db,
            &governance::common_role_grant_select_body(
                &MENUS.iter().map(|m| m.menu_id).collect::<Vec<_>>(),
            ),
        )
        .await?;
        tracing::info!(
            "role 2 已按策略补授 G-01/G-02 菜单 4140-4150（批次十三拍板 + b73 单一事实源；写按钮 4149/4150 被策略拒发）"
        );
    }
    tracing::info!("流程/报表菜单已补建（4140-4150，G-01/G-02 存量库兜底）");
    Ok(())
}

/// 台账（b60，存量库终态收敛，等价迁移 `m20261006_000002` 种子）：
/// 菜单 4122（规则删除按钮）在迁移登记前被手工创建于错误位置（挂在 4121
/// 「字段权限保存」按钮之下，语义错位），迁移 INSERT OR IGNORE 对已占 menu_id
/// 静默跳过 ⇒ 存量库永续保留畸形结构。此处向迁移种子终态收敛：
/// parent_id 4121→4117（数据权限规则页）、order_num 4→3、path ''→'#'、remark 清空。
/// perms 不变（system:dataRule:remove，role_menu 授权行零影响）。幂等：值已对齐零写入。
pub(crate) async fn ensure_data_rule_menu_alignment(db: &DatabaseConnection) -> anyhow::Result<()> {
    if !sso_table_exists(db, "sys_menu").await? {
        return Ok(());
    }
    let affected = db
        .execute_raw(Statement::from_string(
            db.get_database_backend(),
            "UPDATE sys_menu SET parent_id = 4117, order_num = 3, path = '#', remark = '' \
             WHERE menu_id = 4122 AND (parent_id != 4117 OR order_num != 3 \
             OR path != '#' OR remark IS NOT NULL AND remark != '')"
                .to_string(),
        ))
        .await?;
    if affected.rows_affected() > 0 {
        tracing::info!("菜单 4122（规则删除）已收敛至迁移种子终态（挂 4117，b60）");
    }
    Ok(())
}

/// 台账（G-01 M2，存量库兜底，等价迁移 `m20261007_000008`）：
/// 报表前端三页上线，翻转菜单 4146（报表数据集）/4148（大屏管理）可见性。
/// **仅翻这两行**——4140-4145（G-02 流程定义）属 M3 前端，继续隐藏。
/// 幂等：仅当 visible='1' 时置 '0'，可重复执行；表/行不存在零影响。
pub(crate) async fn ensure_report_menus_visible(db: &DatabaseConnection) -> anyhow::Result<()> {
    if !sso_table_exists(db, "sys_menu").await? {
        return Ok(());
    }
    db.execute_raw(Statement::from_string(
        db.get_database_backend(),
        "UPDATE sys_menu SET visible = '0' WHERE menu_id IN (4146, 4148) AND visible = '1'"
            .to_string(),
    ))
    .await?;
    Ok(())
}

/// 台账（G-02 M3，存量库兜底，等价迁移 m20261007_000009）：
/// 流程定义设计器上线，翻转菜单 4140（流程定义页面）可见性。
/// 4141-4145 为 F（按钮）行，visible 无导航语义，不翻。幂等：仅当 visible='1' 置 '0'。
pub(crate) async fn ensure_flow_designer_menu_visible(
    db: &DatabaseConnection,
) -> anyhow::Result<()> {
    if !sso_table_exists(db, "sys_menu").await? {
        return Ok(());
    }
    db.execute_raw(Statement::from_string(
        db.get_database_backend(),
        "UPDATE sys_menu SET visible = '0' WHERE menu_id = 4140 AND visible = '1'".to_string(),
    ))
    .await?;
    Ok(())
}

/// 台账（批次三十一，存量库兜底，等价迁移 m20261010_000001）：
/// 「AI 问数历史」(4116) 原挂在菜单 120「审计大屏」之下，而 120 自身是
/// menu_type='C' 且带 component 的页面菜单——C 型菜单带 children 时，
/// 前端注册嵌套路由需父组件以 `<router-view>` 承接，而 audit-dashboard/index.vue
/// 无 router-view ⇒ 子页面永不渲染，访问 /monitor/audit-dashboard/aiHistory
/// 实际显示审计大屏（静默失效，不报错不 404）。修复：4116 改挂「系统监控」(2)
/// 平级，与同域其它 14 项页面菜单结构一致。幂等：仅当仍挂在 120 下时修正。
pub(crate) async fn ensure_ai_history_menu_parent(db: &DatabaseConnection) -> anyhow::Result<()> {
    if !sso_table_exists(db, "sys_menu").await? {
        return Ok(());
    }
    db.execute_raw(Statement::from_string(
        db.get_database_backend(),
        "UPDATE sys_menu SET parent_id = 2, path = 'aiHistory' WHERE menu_id = 4116 AND parent_id = 120"
            .to_string(),
    ))
    .await?;
    Ok(())
}

/// 菜单软删标记归一（批六十四）：把历史遗留的 `del_flag = '1'` 收敛为应用约定值 `'2'`。
///
/// 背景：应用层 `delete_menu` 写 `'2'`，详情/删除守卫以 `== "2"` 判定"已删"；而
/// `m20261007_000011`（批十四菜单卫生）对 3800-3804/4115 写的是 `'1'`——应用从不写入、
/// 无代码消费。列表过滤 `= '0'` ⇒ 二者均隐藏（无可见影响），但 `get_menu_by_id` 对
/// `'1'` 不返回 404 ⇒ "已删"菜单可被直连 API 取回。本兜底为存量库幂等镜像
/// （迁移 `m20261013_000001` 为新库路径）。
pub(crate) async fn ensure_menu_del_flag_normalized(db: &DatabaseConnection) -> anyhow::Result<()> {
    if !sso_table_exists(db, "sys_menu").await? {
        return Ok(());
    }
    db.execute_raw(Statement::from_string(
        db.get_database_backend(),
        "UPDATE sys_menu SET del_flag = '2' WHERE del_flag = '1'".to_string(),
    ))
    .await?;
    Ok(())
}

/// 「审计归档下载」(4180) 与「链完整性校验」(4181) 按钮菜单兜底（批五十六）
///
/// 批次十九（链感知保留）的两个 F 型功能按钮 2026-10-08 以菜单管理页手工创建、
/// 未登记种子——种子漂移审计实证全新部署缺失两个功能入口。迁移
/// m20261012_000001 补种；本兜底为存量库幂等镜像（仅当 menu_id 缺失时插入，
/// 对齐 ensure_ai_history_menu_parent 先例）。role_menu 授权为部署决策不随种子。
pub(crate) async fn ensure_archive_menus(db: &DatabaseConnection) -> anyhow::Result<()> {
    if !sso_table_exists(db, "sys_menu").await? {
        return Ok(());
    }
    let backend = db.get_database_backend();
    // 幂等前缀必须按方言分支：`INSERT OR IGNORE` 是 **SQLite 专属语法**，在 PostgreSQL 上
    // 直接语法错误 ⇒ 启动兜底失败 ⇒ 进程退出 ⇒ 容器无限重启（批七十五在 PG 上首次真实拉起
    // compose 全栈时命中：`补种归档按钮菜单失败: syntax error at or near "OR"`）。
    // 同一条种子的迁移侧（m20261012_000001）早已分支过，兜底这侧漏了 —— 两处是镜像关系，
    // 改一处必须同步另一处。
    // b83：`create_time` 原交给 `CURRENT_TIMESTAMP`——SQLite 落 UTC、MySQL/PG 落会话时区
    // （compose 给 PG 容器设 TZ=Asia/Shanghai，实测差 8 小时）。种子与迁移是镜像关系，
    // 两处必须同一口径，故显式绑定应用侧 UTC 时钟（`common::datetime::now_naive`）。
    let now = crate::common::datetime::now_naive()
        .format("%Y-%m-%d %H:%M:%S")
        .to_string();
    let seed_body = format!(
        "\
         (menu_id, menu_name, parent_id, order_num, path, component, query, route_name, \
          is_frame, is_cache, menu_type, visible, status, perms, icon, create_by, create_time, \
          remark, del_flag) \
         VALUES \
         (4180, '审计归档下载', 500, 4, '#', '', '', '', '1', '0', 'F', '0', '0', \
          'monitor:operlogArchive:download', '#', 'admin', '{now}', \
          '链感知保留：归档对象下载（平台专属，monitor:operlogArchive: 前缀）', '0'), \
         (4181, '链完整性校验', 500, 5, '#', '', '', '', '1', '0', 'F', '0', '0', \
          'monitor:operlogArchive:verify', '#', 'admin', '{now}', \
          '批次十九收尾：verify-chain 收紧平台专属（原复用 monitor:operlog:query，租户可见即泄漏全平台链统计）', '0')"
    );
    let seed_sql = match backend {
        DatabaseBackend::Sqlite => format!("INSERT OR IGNORE INTO sys_menu {seed_body}"),
        DatabaseBackend::Postgres => {
            format!("INSERT INTO sys_menu {seed_body} ON CONFLICT DO NOTHING")
        }
        DatabaseBackend::MySql => format!("INSERT IGNORE INTO sys_menu {seed_body}"),
        _ => format!("INSERT INTO sys_menu {seed_body}"),
    };
    db.execute_raw(Statement::from_string(backend, seed_sql))
        .await?;
    Ok(())
}

/// 侧边栏主题缺省归一（批八十六 N-1，等价迁移 m20261022_000002 的存量库交付路径）
///
/// 背景：**存量库启动跳过 `Migrator::up`**（initialize/mod.rs:45 实证）——迁移只服务
/// 全新库，存量库的一切数据修正必须走兜底。
///
/// 本函数取代原 `ensure_skin_governance`（批五十六）。那一半职责已经不需要兜底：
/// sideTheme 如今回到注册表并登记为 `Coverage::Free`，治理列三元组由
/// `ensure_tenant_saas_governance` 的注册表驱动收敛 UPDATE 无条件给出（且只作用于
/// `tenant_id = 0`），比原函数"仅当恰为 legacy 三元组才翻转"的守卫更强；
/// 而原函数指向的 `sys.index.skinName` 已退役，留着它 = 每次启动试图洗一个不存在的行。
///
/// 这里只剩**数据缺省与说明文案**的归一，两条都按"仍是历史字面量"守卫 ⇒ 幂等，
/// 且绝不覆盖管理员在真旋钮上线后改过的值。语句文本取
/// [`governance::side_theme_normalize_sql`]（与窄迁移同一事实源，两份文本必漂）。
pub(crate) async fn ensure_side_theme_defaults(db: &DatabaseConnection) -> anyhow::Result<()> {
    if !sso_table_exists(db, "sys_config").await? {
        return Ok(());
    }
    let backend = db.get_database_backend();
    for sql in governance::side_theme_normalize_sql() {
        db.execute_raw(Statement::from_string(backend, sql)).await?;
    }
    Ok(())
}

/// 退役参数键死行清理（批八十六 N-1，等价迁移 m20261022_000002 的存量库交付路径）
///
/// **为什么这条允许挂启动兜底**（AGENTS《开关规范》禁止的是"回收类语句挂启动兜底
/// 反复摧毁管理员授权"）：`governance::RETIRED_CONFIG_KEYS` 里的键**没有任何运行时
/// 消费者**，而服务层写入闸门（`sys_config_service::ensure_value_writable`）已把这
/// 两个键名拒绝在 add/edit/内部写三条通道之外——升级后不可能再出现"管理员有意建立的
/// 同名行"，因此本兜底只可能清掉历史遗留，第一次启动之后每轮影响 0 行。
/// 两条腿缺一即不成立：只有 DELETE 而没有写入闸门 = 反复摧毁；只有闸门而没有 DELETE
/// = 存量库的假入口永久留在参数页。
///
/// 执行序位置：排在 `ensure_governance_config_rows`（3.5f'，注册表补行）之后
/// ——与"收回必须晚于任何发放"那条不变式同一口径，即使有人日后把退役键误补回注册表，
/// 本语句也会在同一次启动里把它删掉并因 `test_retire_and_normalize_sql_shape` 而红。
pub(crate) async fn ensure_dead_config_keys_retired(db: &DatabaseConnection) -> anyhow::Result<()> {
    if !sso_table_exists(db, "sys_config").await? {
        return Ok(());
    }
    db.execute_raw(Statement::from_string(
        db.get_database_backend(),
        governance::dead_config_keys_retire_sql(),
    ))
    .await?;
    Ok(())
}

#[cfg(test)]
mod menu_icon_audit_tests {
    use super::*;

    /// b448：拼写修正表必须指向**真实存在的**图标，且不得留下"改了也不存在"的死条目。
    ///
    /// 立的案：`histroy` → `history` 的修正若把名字改成一个同样不存在的图标，
    /// 前端警告会从"未知图标 histroy"变成"未知图标 history"，缺陷只是换了个名字。
    /// 这条判据把"修正目标必须合法"钉住。
    #[test]
    fn typo_fixes_point_to_real_sprite_icons() {
        let allowed: BTreeSet<&str> = SPRITE_ICON_NAMES.iter().copied().collect();
        assert!(!MENU_ICON_TYPO_FIXES.is_empty(), "修正表为空 ⇒ 判据失效");
        for (bad, good) in MENU_ICON_TYPO_FIXES {
            assert_ne!(bad, good, "错名与正确名相同（无意义条目）");
            assert!(
                allowed.contains(good),
                "修正目标 `{good}` 不在精灵图快照里 —— 改了也还是未知图标"
            );
            assert!(
                !allowed.contains(bad),
                "错名 `{bad}` 竟然在精灵图里 —— 说明修正表条目已过期"
            );
        }
    }

    /// 修正表必须与迁移 crate 同源（全新库走 `Migrator::up`，不跑本启动兜底）。
    ///
    /// 只修一侧 = 换个部署方式缺陷复现，正是 AGENTS 铁律 3「同一判据的其它副本」。
    #[test]
    fn typo_fixes_match_migration_crate() {
        let mig =
            include_str!("../../migration/src/migrations/m20261202_000001_menu_icon_typo_fix.rs");
        for (bad, good) in MENU_ICON_TYPO_FIXES {
            let needle = format!("(\"{bad}\", \"{good}\")");
            assert!(
                mig.contains(&needle),
                "迁移 crate 缺条目 {needle} —— 全新库不会修正"
            );
        }
    }

    #[test]
    fn sprite_snapshot_has_full_coverage_and_must_hits() {
        // 采集面下限 + must-hit：防"快照被清空/缩水后全绿"的伪判据；
        // 前端守卫 spriteIconsManifestMatchesSprites 还会与 svg 目录逐名双向对账。
        assert!(
            SPRITE_ICON_NAMES.len() >= 100,
            "精灵图快照缩水（{} < 100），对账失去意义",
            SPRITE_ICON_NAMES.len()
        );
        let set: BTreeSet<&str> = SPRITE_ICON_NAMES.iter().copied().collect();
        for must in ["dashboard", "component", "peoples", "system"] {
            assert!(set.contains(must), "must-hit 图标 {must} 不在快照里");
        }
        let dupes: BTreeSet<&&str> = SPRITE_ICON_NAMES
            .iter()
            .filter(|n| SPRITE_ICON_NAMES.iter().filter(|m| m == n).count() > 1)
            .collect();
        assert!(dupes.is_empty(), "快照有重复项：{dupes:?}");
    }

    #[test]
    fn unknown_menu_icons_names_only_unregistered_and_ignores_placeholders() {
        let icons = vec![
            Some("dashboard".to_string()),          // 合法
            Some("component".to_string()),          // 合法（回退图标自身）
            Some("definitely-missing".to_string()), // 未知名 —— 证伪核心：格式完全合法，只有集合差能抓
            Some("ghost-icon-xyz".to_string()),     // 另一个未知名
            Some("definitely-missing".to_string()), // 重复 —— 须去重
            Some("#".to_string()),                  // 占位 —— 忽略
            Some("  ".to_string()),                 // 空白 —— 忽略
            Some("".to_string()),                   // 空串 —— 忽略
            None,                                   // NULL —— 忽略
        ];
        assert_eq!(
            unknown_menu_icons(&icons),
            vec![
                "definitely-missing".to_string(),
                "ghost-icon-xyz".to_string()
            ],
            "未知名须去重+字典序；占位/NULL/合法名不得进入"
        );
    }

    #[test]
    fn unknown_menu_icons_is_empty_when_all_registered() {
        let icons = vec![
            Some("dashboard".to_string()),
            Some("user".to_string()),
            Some("system".to_string()),
        ];
        assert!(unknown_menu_icons(&icons).is_empty(), "全部合法时不应告警");
    }
}
