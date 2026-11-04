// stepby-axum/src/initialize/tenant.rs

use crate::shared_store::SharedStore;
use sea_orm::{
    ConnectionTrait, DatabaseBackend, DatabaseConnection, Statement, TransactionTrait, Value,
};
use std::collections::HashMap;
use std::sync::Arc;

/// 多租户 Phase 2 存量库兜底（与迁移 m20260925_000001/000002 等价，全幂等）：
/// 1) 27 张业务表补 tenant_id 列（BIGINT NOT NULL DEFAULT 0，存量归平台租户 0）
/// 2) tid 索引（3 张大表用 (tenant_id, 时间列) 组合索引，其余单列）
/// 3) 菜单 3700-3704 租户管理段 + role_menu（3700/3701 → role_id=2 只读）
pub(crate) async fn ensure_multitenant_module(db: &DatabaseConnection) -> anyhow::Result<()> {
    let backend = db.get_database_backend();

    // ---- 1. 幂等补列 ----
    const TABLES: &[&str] = &[
        "sys_dept",
        "sys_role",
        "sys_post",
        "sys_config",
        "sys_dict_type",
        "sys_dict_data",
        "sys_notice",
        "sys_notice_read",
        "sys_pat",
        "sys_user_pref",
        "sys_oauth_consent",
        "sys_oauth_provider",
        "sys_oauth_user",
        "sys_msg_channel",
        "sys_msg_template",
        "sys_msg_send_log",
        "sys_web_hook",
        "sys_web_hook_log",
        "sys_report",
        "sys_report_sub",
        "sys_job",
        "sys_job_log",
        "sys_task",
        "sys_backup_log",
        "sys_oper_log",
        "sys_logininfor",
        "sys_frontend_error",
    ];
    let mut added = 0usize;
    for table in TABLES {
        if sso_table_exists(db, table).await? && !sso_has_column(db, table, "tenant_id").await? {
            db.execute_raw(Statement::from_string(
                backend,
                format!("ALTER TABLE {table} ADD COLUMN tenant_id BIGINT NOT NULL DEFAULT 0"),
            ))
            .await?;
            added += 1;
        }
    }
    if added > 0 {
        tracing::info!("多租户 tenant_id 列已补建 {added} 张表（存量库兜底）");
    }

    // ---- 2. 幂等建索引（三方言全覆盖：MySQL 经 information_schema 查存后建，不再跳过）----
    {
        let mut idx_defs: Vec<(String, String, String)> = Vec::new();
        // 大表组合索引（时间列名各异：oper_time/login_time/create_time）
        for (t, c) in [
            ("sys_oper_log", "oper_time"),
            ("sys_logininfor", "login_time"),
            ("sys_msg_send_log", "create_time"),
        ] {
            idx_defs.push((
                t.to_string(),
                format!("idx_{t}_tid_time"),
                format!("tenant_id, {c}"),
            ));
        }
        for t in TABLES {
            if !matches!(*t, "sys_oper_log" | "sys_logininfor" | "sys_msg_send_log") {
                idx_defs.push((
                    t.to_string(),
                    format!("idx_{t}_tid"),
                    "tenant_id".to_string(),
                ));
            }
        }
        for (table, index_name, columns) in &idx_defs {
            if let Err(e) = ensure_tenant_index(db, table, index_name, columns, false).await {
                // ensure_tenant_index 现在只在真失败时报错（已存在会被探测跳过），
                // 因此这里不能用 debug 淹没：口径同 §Phase3 / 性能索引兜底
                tracing::warn!("租户索引 {index_name} 创建失败（不阻断启动，请人工核查）: {e}");
            }
        }
    }

    // ---- 3. 菜单 3700-3704 段幂等登记 + role_menu（对齐 m20260925_000002）----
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
    // common（role_id=2）授权统一由策略体在菜单行写入**之后**补发（b73 轮 15 单一事实源）：
    // 3700 页面 / 3701 `:query` / 3800 `:list` 放行；3802 `:verify` 属写动作 ⇒ 拒发
    // （3800-3804 已被 m20261007_000011 软删，此处 del_flag='0' 过滤天然跳过）。
    let body_rows = [
        format!(
            "{menu_cols} VALUES (3700, '租户管理', 1, 8, 'tenant', 'system/tenant/index', '', '', '1', '0', 'C', '0', '0', 'system:tenant:list', 'peoples', 'admin', {now_expr}, '多租户管理（dept 树根=租户）', '0', 'menu.tenant')"
        ),
        format!(
            "{menu_cols} VALUES (3701, '租户查询', 3700, 1, '', '', '', '', '1', '0', 'F', '0', '0', 'system:tenant:query', '#', 'admin', {now_expr}, '', '0', NULL)"
        ),
        format!(
            "{menu_cols} VALUES (3702, '租户新增', 3700, 1, '', '', '', '', '1', '0', 'F', '0', '0', 'system:tenant:add', '#', 'admin', {now_expr}, '', '0', NULL)"
        ),
        format!(
            "{menu_cols} VALUES (3703, '租户修改', 3700, 1, '', '', '', '', '1', '0', 'F', '0', '0', 'system:tenant:edit', '#', 'admin', {now_expr}, '', '0', NULL)"
        ),
        format!(
            "{menu_cols} VALUES (3704, '租户删除', 3700, 4, '', '', '', '', '1', '0', 'F', '0', '0', 'system:tenant:remove', '#', 'admin', {now_expr}, '', '0', NULL)"
        ),
        // ---- 域名绑定（多租户 Phase 3 域名链路，menu_id 段位 3800-3804，父 3700）----
        // 授予约定与 3700/3701 一致：运维查看（list）授予平台普通角色（role_id=2），
        // 新增/修改/删除/验证仅平台操作者（operator_tid=0）可用，故不授予普通角色。
        format!(
            "{menu_cols} VALUES (3800, '域名查询', 3700, 5, '', '', '', '', '1', '0', 'F', '0', '0', 'system:tenant:domain:list', '#', 'admin', {now_expr}, '', '0', NULL)"
        ),
        format!(
            "{menu_cols} VALUES (3801, '域名新增', 3700, 6, '', '', '', '', '1', '0', 'F', '0', '0', 'system:tenant:domain:add', '#', 'admin', {now_expr}, '', '0', NULL)"
        ),
        format!(
            "{menu_cols} VALUES (3802, '域名验证', 3700, 7, '', '', '', '', '1', '0', 'F', '0', '0', 'system:tenant:domain:verify', '#', 'admin', {now_expr}, '', '0', NULL)"
        ),
        format!(
            "{menu_cols} VALUES (3803, '域名修改', 3700, 8, '', '', '', '', '1', '0', 'F', '0', '0', 'system:tenant:domain:edit', '#', 'admin', {now_expr}, '', '0', NULL)"
        ),
        format!(
            "{menu_cols} VALUES (3804, '域名删除', 3700, 9, '', '', '', '', '1', '0', 'F', '0', '0', 'system:tenant:domain:remove', '#', 'admin', {now_expr}, '', '0', NULL)"
        ),
        governance::common_role_grant_select_body(&[3700, 3701, 3800, 3802]),
    ];
    for body in body_rows {
        db.execute_raw(Statement::from_string(
            backend,
            format!("{insert_prefix}{body}{insert_suffix}"),
        ))
        .await?;
    }

    // ---- 菜单卫生孪生（等价迁移 m20261007_000011 第 2 项，幂等）----
    // 上面的插入逐字段镜像 m20260925_000002（含 3800-3804 域名按钮组），而该组已被
    // m20261007_000011 软删（与 3950 下 3900 组重复、且是平台专属能力 ⇒ 3800 组属
    // 假入口）。缺此孪生时兜底路径会复活 3800-3804（schema 等价性总锁实测发现）。
    // role_menu 授权无需处理：3.5h 的平台专属剔除（role_id = 2 + 租户角色）覆盖。
    if sso_table_exists(db, "sys_menu").await? {
        db.execute_raw(Statement::from_string(
            backend,
            "UPDATE sys_menu SET del_flag = '2' \
             WHERE menu_id IN (3800, 3801, 3802, 3803, 3804) AND del_flag = '0'"
                .to_string(),
        ))
        .await?;
    }

    tracing::info!("多租户 Phase 2 模块已就绪（幂等确保完成）");
    Ok(())
}

/// 承载租户归属的表清单（Phase 3 remap 改写范围；同时被
/// `service::sys_backup_service::export_tenant_package` 复用为「租户数据包」导出范围）：
/// = Phase 2 `ensure_multitenant_module::TABLES` 的 27 张 + `sys_user`（列由
/// m20260924_000005 / `ensure_user_tenant_id_column` 补）+ 后加却带 tenant_id
/// 的 5 张（oauth_client / flow_task / flow_log / scim_group / flow_demo_doc）。
/// **两处清单须同步维护**（R4 门禁解析的是 ensure_multitenant_module 内的字面量，
/// 故此处必须独立成表；实际改写前逐个探测列存在性，缺列则跳过）。
pub(crate) const TENANT_CARRYING_TABLES: &[&str] = &[
    "sys_dept",
    "sys_user",
    "sys_role",
    "sys_post",
    "sys_config",
    "sys_dict_type",
    "sys_dict_data",
    "sys_notice",
    "sys_notice_read",
    "sys_pat",
    "sys_user_pref",
    "sys_oauth_consent",
    "sys_oauth_provider",
    "sys_oauth_user",
    "sys_msg_channel",
    "sys_msg_template",
    "sys_msg_send_log",
    "sys_web_hook",
    "sys_web_hook_log",
    "sys_report",
    "sys_report_sub",
    "sys_job",
    "sys_job_log",
    "sys_task",
    "sys_backup_log",
    "sys_oper_log",
    "sys_logininfor",
    "sys_frontend_error",
    "sys_oauth_client",
    "sys_flow_task",
    "sys_flow_log",
    "sys_scim_group",
    "flow_demo_doc",
];

/// 多租户 Phase 3 存量库兜底（与迁移 m20260925_000003_tenant_phase3 等价，全幂等）：
///
/// 1) 幂等建 5 张租户表族（sys_tenant / sys_tenant_package / sys_tenant_domain /
///    sys_tenant_menu / sys_tenant_migration_map）+ 索引（三方言）；
/// 2) 默认套餐「标准版」种子（`menu_ids = NULL` = 不限制功能白名单）；
/// 3) **tid remap（唯一不可逆点，§29.7）**：旧模型"dept 树根 = 租户"（租户 tid 复用
///    根部门 dept_id）一次性换源为 `sys_tenant.tenant_id` 独立 id 空间：
///    - 扫 `sys_dept` 中 `parent_id = 0`、未删除、且非平台根（100）的根部门；
///    - 每根部门建一行 `sys_tenant`（`tenant_code = t{root_dept_id}` 确定性唯一、
///      `dept_id` = 该根部门）并**同事务**写 `sys_tenant_migration_map`
///      （`old_tid → new_tenant_id`，回滚唯一依赖，禁止清理）；
///    - 按映射把承载表的 `tenant_id` 由旧 tid 改写为新 tenant_id；
///    - 用 BFS 求租户子树，顺带修复子树内 `tenant_id = 0` 的后代部门与用户
///      （Phase 2 兜底把存量行统一归 0 导致的串号 bug）。
///
/// 一次性语义（幂等关键）：仅当 `sys_tenant` 与映射表**均为空**时执行 remap——
/// 首次启动换源后再次启动即跳过；此后新建租户由服务层落表（其根部门不会再被换源）。
pub(crate) async fn ensure_tenant_phase3(db: &DatabaseConnection) -> anyhow::Result<()> {
    let backend = db.get_database_backend();
    let (id_pk, dt) = match backend {
        DatabaseBackend::Sqlite => ("INTEGER PRIMARY KEY AUTOINCREMENT", "DATETIME"),
        DatabaseBackend::Postgres => ("BIGSERIAL PRIMARY KEY", "TIMESTAMP"),
        _ => ("BIGINT PRIMARY KEY AUTO_INCREMENT", "DATETIME"),
    };
    let ph = |i: usize| -> String {
        if backend == DatabaseBackend::Postgres {
            format!("${i}")
        } else {
            "?".to_string()
        }
    };
    let now_expr = crate::common::datetime::seed_now_expr();

    // ---- 1. 幂等建表（与迁移 m20260925_000003 DDL 逐列一致）----
    db.execute_raw(Statement::from_string(
        backend,
        format!(
            r#"CREATE TABLE IF NOT EXISTS sys_tenant (
            tenant_id     {id_pk},
            tenant_code   VARCHAR(64) NOT NULL,
            tenant_name   VARCHAR(64) NOT NULL,
            dept_id       BIGINT NULL,
            package_id    BIGINT NULL,
            contact_name  VARCHAR(64) NULL,
            contact_phone VARCHAR(20) NULL,
            contact_email VARCHAR(64) NULL,
            domain        VARCHAR(255) NULL,
            expire_time   {dt} NULL,
            account_count INT NOT NULL DEFAULT 0,
            status        VARCHAR(1) NOT NULL DEFAULT '0',
            del_flag      VARCHAR(1) NOT NULL DEFAULT '0',
            create_by     VARCHAR(64) NULL,
            create_time   {dt} NULL,
            update_by     VARCHAR(64) NULL,
            update_time   {dt} NULL,
            remark        VARCHAR(500) NULL
        )"#
        ),
    ))
    .await?;
    db.execute_raw(Statement::from_string(
        backend,
        format!(
            r#"CREATE TABLE IF NOT EXISTS sys_tenant_package (
            package_id            {id_pk},
            package_name          VARCHAR(64) NOT NULL,
            menu_ids              TEXT NULL,
            default_account_count INT NOT NULL DEFAULT 0,
            status                VARCHAR(1) NOT NULL DEFAULT '0',
            del_flag              VARCHAR(1) NOT NULL DEFAULT '0',
            create_by             VARCHAR(64) NULL,
            create_time           {dt} NULL,
            update_by             VARCHAR(64) NULL,
            update_time           {dt} NULL,
            remark                VARCHAR(500) NULL
        )"#
        ),
    ))
    .await?;
    db.execute_raw(Statement::from_string(
        backend,
        format!(
            r#"CREATE TABLE IF NOT EXISTS sys_tenant_domain (
            domain_id     {id_pk},
            tenant_id     BIGINT NOT NULL DEFAULT 0,
            domain        VARCHAR(255) NOT NULL,
            domain_type   VARCHAR(16) NOT NULL DEFAULT '1',
            is_primary    VARCHAR(1) NOT NULL DEFAULT '1',
            verify_status VARCHAR(1) NOT NULL DEFAULT '0',
            verify_token  VARCHAR(64) NULL,
            verified_at   {dt} NULL,
            status        VARCHAR(1) NOT NULL DEFAULT '0',
            del_flag      VARCHAR(1) NOT NULL DEFAULT '0',
            create_by     VARCHAR(64) NULL,
            create_time   {dt} NULL,
            update_by     VARCHAR(64) NULL,
            update_time   {dt} NULL,
            remark        VARCHAR(500) NULL
        )"#
        ),
    ))
    .await?;
    db.execute_raw(Statement::from_string(
        backend,
        format!(
            r#"CREATE TABLE IF NOT EXISTS sys_tenant_menu (
            l3_id       BIGINT NOT NULL PRIMARY KEY,
            tenant_id   BIGINT NOT NULL DEFAULT 0,
            ref_menu_id BIGINT NOT NULL DEFAULT 0,
            parent_id   BIGINT NOT NULL DEFAULT 0,
            order_num   INT NOT NULL DEFAULT 0,
            visible     VARCHAR(1) NOT NULL DEFAULT '0',
            status      VARCHAR(1) NOT NULL DEFAULT '0',
            del_flag    VARCHAR(1) NOT NULL DEFAULT '0',
            create_by   VARCHAR(64) NULL,
            create_time {dt} NULL,
            update_by   VARCHAR(64) NULL,
            update_time {dt} NULL
        )"#
        ),
    ))
    .await?;
    db.execute_raw(Statement::from_string(
        backend,
        format!(
            r#"CREATE TABLE IF NOT EXISTS sys_tenant_migration_map (
            map_id        {id_pk},
            old_tid       BIGINT NOT NULL,
            new_tenant_id BIGINT NOT NULL,
            create_time   {dt} NULL,
            remark        VARCHAR(500) NULL
        )"#
        ),
    ))
    .await?;

    // 索引：失败只告警不阻断启动（与 Phase 2 兜底同策略；缺失仅影响性能与
    // 唯一约束强度，可在服务起来后由 migration 补齐）
    for (table, index, cols, unique) in [
        ("sys_tenant", "uk_sys_tenant_code", "tenant_code", true),
        ("sys_tenant", "idx_sys_tenant_dept", "dept_id", false),
        (
            "sys_tenant_package",
            "uk_sys_tenant_package_name",
            "package_name",
            true,
        ),
        (
            "sys_tenant_domain",
            "uk_sys_tenant_domain_domain",
            "domain",
            true,
        ),
        (
            "sys_tenant_domain",
            "idx_sys_tenant_domain_tid",
            "tenant_id",
            false,
        ),
        (
            "sys_tenant_menu",
            "uk_sys_tenant_menu",
            "tenant_id, ref_menu_id",
            true,
        ),
        (
            "sys_tenant_menu",
            "idx_sys_tenant_menu_tid",
            "tenant_id",
            false,
        ),
        (
            "sys_tenant_migration_map",
            "uk_sys_tenant_migration_map_old",
            "old_tid",
            true,
        ),
    ] {
        if let Err(e) = ensure_tenant_index(db, table, index, cols, unique).await {
            tracing::warn!("Phase 3 索引 {index} 创建失败（不阻断启动，请人工核查）: {e}");
        }
    }

    // ---- 1b. 存量库幂等补列：sys_tenant_domain 域名链路列（domain_type / verified_at）----
    // 域名链路（§27.7）：`domain_type` 决定验证策略（'0' 子域名平台分配免验证 / '1' 自定义需 DNS TXT），
    // `verified_at` 记录 TXT 验证通过时间。`CREATE TABLE IF NOT EXISTS` 对存量表不生效，故此处补列。
    if sso_table_exists(db, "sys_tenant_domain").await? {
        for (column, column_def) in [
            (
                "domain_type",
                "VARCHAR(16) NOT NULL DEFAULT '1'".to_string(),
            ),
            ("verified_at", format!("{dt} NULL")),
        ] {
            if sso_has_column(db, "sys_tenant_domain", column).await? {
                continue;
            }
            db.execute_raw(Statement::from_string(
                backend,
                format!("ALTER TABLE sys_tenant_domain ADD COLUMN {column} {column_def}"),
            ))
            .await?;
            tracing::info!("域名链路列 sys_tenant_domain.{column} 已补建（存量库兜底）");
        }
    }

    // ---- 2. 默认套餐种子（menu_ids = NULL = 不限制）----
    if tenant_scalar_count(db, "sys_tenant_package").await? == 0 {
        db.execute_raw(Statement::from_string(
            backend,
            format!(
                "INSERT INTO sys_tenant_package (package_name, menu_ids, default_account_count, status, del_flag, create_by, create_time, remark) \
                 VALUES ('标准版', NULL, 0, '0', '0', 'system', {now_expr}, 'Phase3 默认套餐：menu_ids 为空即不限制功能白名单')"
            ),
        ))
        .await?;
        tracing::info!("已种入默认租户套餐「标准版」（不限制功能白名单）");
    }

    // ---- 3. tid remap（唯一不可逆点）----
    let tenants = tenant_scalar_count(db, "sys_tenant").await?;
    let mapped = tenant_scalar_count(db, "sys_tenant_migration_map").await?;
    if tenants > 0 || mapped > 0 {
        tracing::debug!(
            "Phase 3 换源已完成（sys_tenant={tenants} 行 / 映射={mapped} 行），跳过一次性 remap"
        );
        return Ok(());
    }
    if !sso_table_exists(db, "sys_dept").await? {
        return Ok(());
    }
    let roots = db
        .query_all_raw(Statement::from_string(
            backend,
            "SELECT dept_id, dept_name, status FROM sys_dept \
             WHERE parent_id = 0 AND del_flag = '0' AND dept_id <> 100 ORDER BY dept_id",
        ))
        .await?;
    if roots.is_empty() {
        tracing::info!(
            "Phase 3 换源：无旧模型租户根部门（parent_id=0 且 dept_id<>100），无需 remap"
        );
        return Ok(());
    }

    // 部门父子关系（BFS 求子树；不依赖 ancestors 字段，兼容 NULL/脏数据）
    //
    // **读失败一律中止本轮换源，不得 `continue` 剔行**：这一段是"唯一不可逆点"，且入口
    // 用 `sys_tenant > 0 || 映射 > 0` 判"已完成"——一旦按残缺的 `children` 图跑完，
    // 漏掉的部门带着旧 `tenant_id` 永久留存，而重启不会再修（改做错一半比不做更坏）。
    // NULL parent_id（旧模型的根/孤儿行）是**值**不是读失败，仍按原语义跳过。
    let dept_rows = db
        .query_all_raw(Statement::from_string(
            backend,
            "SELECT dept_id, parent_id FROM sys_dept",
        ))
        .await?;
    let mut children: HashMap<i64, Vec<i64>> = HashMap::new();
    for row in &dept_rows {
        // 解码口径走 `common::raw_cell`（与 SCIM 同一把尺）：这里保留换源专属的动作指引，
        // 但"Err 与 NULL 必须分家"这件事不在每个站点重写一遍——同一句纪律写两遍就有两个严格度。
        // 列名限定由这里给：`raw_cell` 只知道自己读的是哪一列，不知道读的是哪张表，
        // 而运维据此行动需要的恰是 `表.列`（集成用例判的就是这个限定名可见）。
        let id = crate::common::raw_cell::required_i64(row, "dept_id").map_err(|e| {
            anyhow::anyhow!(
                "Phase 3 换源中止：sys_dept.dept_id 读不出来：{e}；\
                 继续执行会按残缺的父子图 remap 并永久阻止重试（请先修列形状）"
            )
        })?;
        let pid = crate::common::raw_cell::optional_i64(row, "parent_id").map_err(|e| {
            anyhow::anyhow!(
                "Phase 3 换源中止：sys_dept.parent_id 读不出来（dept_id={id}）：{e}；\
                 该行会被整棵子树漏在旧租户下且重启不自愈"
            )
        })?;
        if let Some(pid) = pid {
            children.entry(pid).or_default().push(id);
        }
    }
    // 改写范围：逐个探测列存在性（极旧库后加表可能还没有 tenant_id 列）
    let mut remap_tables: Vec<&str> = Vec::new();
    for t in TENANT_CARRYING_TABLES {
        if sso_table_exists(db, t).await? && sso_has_column(db, t, "tenant_id").await? {
            remap_tables.push(t);
        }
    }
    // 一次性换源里，"读不出来"与"没有标准版"是两件事：折成 None 会把整族租户的 package_id
    // 写成 NULL，而幂等判据（映射表非空）从此阻止重试 ⇒ 残缺状态永久留库（AGENTS 铁律「唯一
    // 不可逆的一次性迁移里，读失败必须中止整轮」）。列真的没有行才允许 None。
    let default_pkg_row = db
        .query_one_raw(Statement::from_string(
            backend,
            "SELECT package_id FROM sys_tenant_package WHERE package_name = '标准版' AND del_flag = '0' \
             ORDER BY package_id LIMIT 1"
                .to_string(),
        ))
        .await?;
    let default_pkg: Option<i64> = match default_pkg_row.as_ref() {
        Some(r) => Some(
            crate::common::raw_cell::required_i64(r, "package_id")
                .map_err(|e| anyhow::anyhow!("Phase 3 换源中止：默认套餐 {e}"))?,
        ),
        None => None,
    };

    let txn = db.begin().await?;
    let mut migrated = 0usize;
    for root in &roots {
        // 同 BFS：根部门读不出来就 `continue` 会**静默少建一个租户**，而其子树仍带着旧
        // tenant_id 留在原处，"已完成"判定又阻止重试 ⇒ 与上面同一族，一律中止（txn 未提交即回滚）
        let Ok(root_dept_id) = root.try_get::<i64>("", "dept_id") else {
            return Err(anyhow::anyhow!(
                "Phase 3 换源中止：旧模型租户根部门行的 dept_id 无法按 BIGINT 读出，\
                 跳过会让该根部门对应的租户整族缺失且重启不自愈"
            ));
        };
        // 两个字段缺省后的**后果**不同，所以结局也不同（AGENTS「缺省值会不会成为不可逆动作的输入」）：
        // dept_name 只是显示名，管理员随时可改、不参与任何判定 ⇒ 缺省 + 留痕；
        // status 决定这个租户算不算已停用 ⇒ 折成 '0' 会把停用租户复活，而换源是一次性且幂等判据
        // 不让重试 ⇒ 中止整轮。真 NULL 与"读不出来"也分得开（optional_str 的 Ok(None) 与 Err）。
        let dept_name = match crate::common::raw_cell::optional_str(root, "dept_name") {
            Ok(Some(name)) if !name.trim().is_empty() => name,
            Ok(_) => format!("租户{root_dept_id}"),
            Err(e) => {
                tracing::warn!(
                    "Phase 3 换源：旧根部门 {root_dept_id} 的 dept_name 读不出来，按占位名写入（可由管理员修改）: {e}"
                );
                format!("租户{root_dept_id}")
            }
        };
        let status = match crate::common::raw_cell::optional_str(root, "status") {
            Ok(Some(status)) if !status.trim().is_empty() => status,
            Ok(_) => "0".to_string(),
            Err(e) => {
                return Err(anyhow::anyhow!(
                    "Phase 3 换源中止：旧根部门 {root_dept_id} 的 status {e}；\
                     按 '0'（正常）写会把已停用租户建成正常租户，而换源完成后幂等判据不再重试"
                ));
            }
        };
        let code = format!("t{root_dept_id}");
        let pkg_id: Value = match default_pkg {
            Some(v) => v.into(),
            None => Value::BigInt(None),
        };
        txn.execute_raw(Statement::from_sql_and_values(
            backend,
            format!(
                "INSERT INTO sys_tenant (tenant_code, tenant_name, dept_id, package_id, account_count, status, del_flag, create_by, create_time, remark) \
                 VALUES ({}, {}, {}, {}, 0, {}, '0', 'system', {now_expr}, {})",
                ph(1),
                ph(2),
                ph(3),
                ph(4),
                ph(5),
                ph(6)
            ),
            [
                code.clone().into(),
                dept_name.clone().into(),
                root_dept_id.into(),
                pkg_id,
                status.into(),
                "Phase3 存量换源：旧模型租户根部门（dept 树根）→ 独立 tenant_id 空间".into(),
            ],
        ))
        .await?;
        // 回读的 tenant_id 是映射表与后续业务改写的外键 ⇒ 严格读。原实现把"解码失败"折进
        // `.ok_or_else(|| …回读 tenant_id 为空)`，报错文案指错了方向（行在、值在读不出来），
        // 而 `new_tid` 一旦算错就是把旧租户数据挂到别人的新主键上。
        let new_tid_row = txn
            .query_one_raw(Statement::from_sql_and_values(
                backend,
                format!(
                    "SELECT tenant_id FROM sys_tenant WHERE tenant_code = {}",
                    ph(1)
                ),
                [code.clone().into()],
            ))
            .await?;
        let new_tid = match new_tid_row.as_ref() {
            Some(r) => crate::common::raw_cell::required_i64(r, "tenant_id").map_err(|e| {
                anyhow::anyhow!("Phase 3 换源失败：tenant_code={code} 插入后回读 tenant_id：{e}")
            })?,
            None => {
                return Err(anyhow::anyhow!(
                    "Phase 3 换源失败：tenant_code={code} 插入后回读不到租户行"
                ));
            }
        };
        if new_tid <= 0 {
            return Err(anyhow::anyhow!(
                "Phase 3 换源失败：tenant_code={code} 回读到非正 tenant_id={new_tid}，\
                 映射表会写下无效主键"
            ));
        }
        // 映射表与业务改写同事务写入（回滚唯一依赖，禁止清理）
        txn.execute_raw(Statement::from_sql_and_values(
            backend,
            format!(
                "INSERT INTO sys_tenant_migration_map (old_tid, new_tenant_id, create_time, remark) \
                 VALUES ({}, {}, {now_expr}, {})",
                ph(1),
                ph(2),
                ph(3)
            ),
            [
                root_dept_id.into(),
                new_tid.into(),
                "Phase3 remap：旧 tid（租户根 dept_id）→ 新 tenant_id（回滚=反向 UPDATE）".into(),
            ],
        ))
        .await?;

        // 子树 BFS（含软删部门）：顺带修复子树内 tenant_id = 0 的后代部门
        let mut subtree = vec![root_dept_id];
        let mut cursor = 0usize;
        while cursor < subtree.len() {
            let cur = subtree[cursor];
            cursor += 1;
            if let Some(kids) = children.get(&cur) {
                for k in kids {
                    if !subtree.contains(k) {
                        subtree.push(*k);
                    }
                }
            }
        }
        for chunk in subtree.chunks(200) {
            let list = chunk
                .iter()
                .map(|v| v.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            txn.execute_raw(Statement::from_string(
                backend,
                format!("UPDATE sys_dept SET tenant_id = {new_tid} WHERE dept_id IN ({list})"),
            ))
            .await?;
            // 子树内用户：tenant_id 仍为旧 tid，或 0（Phase 2 统一归平台）→ 新 tenant_id
            txn.execute_raw(Statement::from_string(
                backend,
                format!(
                    "UPDATE sys_user SET tenant_id = {new_tid} \
                     WHERE tenant_id = {root_dept_id} OR (tenant_id = 0 AND dept_id IN ({list}))"
                ),
            ))
            .await?;
        }
        // 其余承载表（含 sys_dept / sys_user 的子树外遗留行）：旧 tid → 新 tenant_id
        for table in &remap_tables {
            txn.execute_raw(Statement::from_string(
                backend,
                format!(
                    "UPDATE {table} SET tenant_id = {new_tid} WHERE tenant_id = {root_dept_id}"
                ),
            ))
            .await?;
        }
        migrated += 1;
        tracing::info!(
            "Phase 3 换源：租户根部门 {root_dept_id}（{dept_name}）→ tenant_id={new_tid}（映射已持久化，回滚依赖）"
        );
    }
    txn.commit().await?;
    tracing::info!(
        "多租户 Phase 3 换源完成：共迁移 {migrated} 个存量租户；sys_tenant_migration_map 为回滚唯一依赖，禁止清理"
    );
    Ok(())
}

/// 多租户 Phase 3.5f 存量库兜底（与迁移 m20260925_000004_tenant_saas_governance
/// 等价，全幂等；列定义须与迁移逐列一致）：
///
/// 1) `sys_config` 增治理列 `scope` / `tenant_editable` / `visible_to_tenant`；
/// 2) `sys_oper_log` 增 `target_tenant_id`（审计目标租户列，只建列不写数据）；
/// 3) **唯一域租户化 4 项**：先幂等删旧单列唯一索引，再建 `(tenant_id, <列>)`
///    复合唯一索引；**建索引失败只告警不阻断启动**（存量数据可能存在同租户重复 key）；
/// 4) config 治理元数据 seed（幂等 UPDATE，只改治理列，不动 config_value）。
///
/// 缺此兜底时：sys_config 实体 SELECT 带治理列 → 参数配置全站 500；
/// 旧单列唯一索引仍生效 → 租户无法自建同 key 覆盖行。
pub(crate) async fn ensure_tenant_saas_governance(db: &DatabaseConnection) -> anyhow::Result<()> {
    let backend = db.get_database_backend();

    // ---- 1. 幂等补列（列名/类型/默认值须与迁移 m20260925_000004 逐列一致）----
    for (table, column, column_def) in [
        (
            "sys_config",
            "scope",
            "VARCHAR(32) NOT NULL DEFAULT 'platform_only'",
        ),
        (
            "sys_config",
            "tenant_editable",
            "VARCHAR(1) NOT NULL DEFAULT '0'",
        ),
        (
            "sys_config",
            "visible_to_tenant",
            "VARCHAR(1) NOT NULL DEFAULT '0'",
        ),
        ("sys_oper_log", "target_tenant_id", "BIGINT NULL"),
    ] {
        if !sso_table_exists(db, table).await? || sso_has_column(db, table, column).await? {
            continue;
        }
        db.execute_raw(Statement::from_string(
            backend,
            format!("ALTER TABLE {table} ADD COLUMN {column} {column_def}"),
        ))
        .await?;
        tracing::info!("多租户 SaaS 治理列 {table}.{column} 已补建（存量库兜底）");
    }

    // ---- 2. 唯一域租户化 4 项（先删旧单列唯一，再建复合唯一）----
    for (table, old_index, new_index, columns) in [
        (
            "sys_role",
            "uk_sys_role_key",
            "uk_sys_role_tenant_key",
            "tenant_id, role_key",
        ),
        (
            "sys_user",
            "idx_sys_user_scim_external_id",
            "uk_sys_user_tenant_scim",
            "tenant_id, scim_external_id",
        ),
        (
            "sys_config",
            "uk_sys_config_key",
            "uk_sys_config_tenant_key",
            "tenant_id, config_key",
        ),
        (
            "sys_dict_type",
            "uk_sys_dict_type",
            "uk_sys_dict_type_tenant",
            "tenant_id, dict_type",
        ),
    ] {
        if !sso_table_exists(db, table).await? {
            continue;
        }
        drop_tenant_index(db, table, old_index).await?;
        if let Err(e) = ensure_tenant_index(db, table, new_index, columns, true).await {
            tracing::warn!(
                "Phase 3.5f 唯一索引 {new_index} 创建失败（存量数据可能存在同租户重复 key，不阻断启动，请人工核查）: {e}"
            );
        }
    }

    // ---- 3. config 治理元数据 seed（幂等 UPDATE，只改治理列）----
    if sso_table_exists(db, "sys_config").await? {
        // 按覆盖策略分组做幂等 UPDATE：每组的 (scope, tenant_editable, visible_to_tenant)
        // 三元组由共享注册表的 `Coverage` 单一事实源给出 ⇒ **新增治理域无需改本函数**
        // （此前是两个硬编码 SQL 分支，新增一档就要再来一个分支）。
        // 只改治理列，**绝不动 `config_value`**：平台运维已调过的值不被启动流程覆盖。
        //
        // ⚠️ **必须限定 `tenant_id = 0`**（批八十六补）：注册表声明的是**平台层**姿态，
        // 而租户覆盖行/自建行的治理列由服务层写路径固定为 `tenant_private`
        // （`sys_config_service::add_config` 的 else 分支）。此前全库注册表只有
        // `Coverage::Locked` 一项都不可能被租户写入（写入即 403），"无 tenant_id 条件"
        // 这支条件在结构上碰不到；批八十六把 `sys.index.sideTheme` 登记成第一个
        // `Coverage::Free` 参数项后，同一 key 的租户覆盖行会在每次启动被洗成
        // `platform_default`——租户覆盖行伪装成平台默认行，读侧与治理侧当场分裂。
        // 判据由 `ensure_governance_convergence_is_platform_layer_only` 钉住。
        for coverage in [
            governance::Coverage::Locked,
            governance::Coverage::Free,
            governance::Coverage::Ceiling,
            governance::Coverage::Private,
        ] {
            let keys: Vec<String> = governance::keys_with_coverage(coverage)
                .map(|k| format!("'{k}'"))
                .collect();
            if keys.is_empty() {
                continue;
            }
            db.execute_raw(Statement::from_string(
                backend,
                format!(
                    "UPDATE sys_config SET scope = '{}', tenant_editable = '{}', \
                     visible_to_tenant = '{}' WHERE config_key IN ({}) AND tenant_id = 0",
                    coverage.scope(),
                    coverage.tenant_editable(),
                    coverage.visible_to_tenant(),
                    keys.join(", ")
                ),
            ))
            .await?;
        }
    }

    tracing::info!("多租户 Phase 3 SaaS 治理模块已就绪（幂等确保完成）");
    Ok(())
}

/// 治理参数项**缺行补齐**（批次十四，注册表驱动）：按 `governance::CONFIG_DEFAULTS`
/// 三元组 INSERT OR IGNORE 全部 `CONFIGS` 键，治理列（scope/tenant_editable/
/// visible_to_tenant）由 `Coverage` 单一事实源生成。
///
/// 为何必须有本兜底：`ensure_tenant_saas_governance` 的 seed 段**只 UPDATE 既有行、
/// 不 INSERT 新行**，而 G-11 的 8 个 `sys.upload.*` 键从未在任何迁移 seed ⇒ 存量库
/// 无行，且 `UploadConfigService` 写入是**纯 UPDATE** ⇒ 0 行更新不报错 = OSS 管理
/// 页保存静默失效（接口 200 实际未落库，重启回落 config.toml——集成测试用迁移齐全
/// 的隔离库故从未暴露）。
///
/// 幂等：行在零影响（INSERT OR IGNORE）；**只补缺行，绝不动既有 config_value**——
/// 平台运维已调过的值不被覆盖；治理列交给上方 3.5f 的收敛 UPDATE（本函数补的行
/// 在同一次启动内即被收敛到注册表声明的姿态）。
pub(crate) async fn ensure_governance_config_rows(db: &DatabaseConnection) -> anyhow::Result<()> {
    if !sso_table_exists(db, "sys_config").await? {
        return Ok(());
    }
    let now = flow_now(db);
    for (key, name, value) in governance::CONFIG_DEFAULTS {
        // Coverage → 治理列三元组（与 3.5f 收敛 UPDATE 同源，单一事实源）
        let coverage = governance::item(key)
            .map(|i| i.coverage)
            .unwrap_or(governance::Coverage::Locked);
        flow_insert(
            db,
            &format!(
                "sys_config (config_name, config_key, config_value, config_type, create_by, \
                 create_time, remark, scope, tenant_editable, visible_to_tenant) VALUES \
                 ('{}', '{}', '{}', 'Y', 'admin', {}, \
                 '{}', '{}', '{}', '{}')",
                name,
                key,
                value,
                now,
                governance::GOVERNANCE_BACKFILL_REMARK,
                coverage.scope(),
                coverage.tenant_editable(),
                coverage.visible_to_tenant(),
            ),
        )
        .await?;
    }
    tracing::info!(
        "治理参数项缺行补齐完成（扫描 {} 项，INSERT OR IGNORE 幂等——批次十四）",
        governance::CONFIG_DEFAULTS.len()
    );
    Ok(())
}

/// 3.5g 多租户 Phase 3.5g 存量库兜底：与迁移 `m20260925_000005_tenant_unique_scope`
/// 等价（**双写关系，修改时必须两处同步**——启动不跑 `Migrator::up`）。
///
/// 剩余唯一域租户化 2 项（先删旧单列唯一，再建含 tenant_id 的复合唯一）：
/// - `sys_flow_task`：业务键唯一（biz_type/biz_id/...）改为租户内唯一；
/// - `sys_scim_group`：`external_id`（IdP 标识）改为租户内唯一。
///
/// 缺此兜底时：不同租户使用相同业务键 / externalId 会互相顶撞（第二个租户写入失败）。
pub(crate) async fn ensure_tenant_unique_scope(db: &DatabaseConnection) -> anyhow::Result<()> {
    for (table, old_index, new_index, columns) in [
        (
            "sys_flow_task",
            "uk_flow_task_biz",
            "uk_flow_task_tenant_biz",
            "tenant_id, biz_type, biz_id, round_no, node_seq, assignee_id",
        ),
        (
            "sys_scim_group",
            "uk_scim_group_external_id",
            "uk_scim_group_tenant_external",
            "tenant_id, external_id",
        ),
    ] {
        if !sso_table_exists(db, table).await? {
            continue;
        }
        drop_tenant_index(db, table, old_index).await?;
        if let Err(e) = ensure_tenant_index(db, table, new_index, columns, true).await {
            tracing::warn!(
                "Phase 3.5g 唯一索引 {new_index} 创建失败（存量数据可能存在同租户重复键，不阻断启动，请人工核查）: {e}"
            );
        }
    }
    tracing::info!("多租户 Phase 3.5g 唯一域租户化模块已就绪（幂等确保完成）");
    Ok(())
}

/// 某租户在「补齐自助按钮授权」里可被发放的范围（**三态**）。
///
/// 立的案：改造前这里用 `HashMap<i64, Option<HashSet<i64>>>`，而"这一行没能读出来"与
/// "该租户的套餐确实不限制"都是 `None`（前者连 key 都不会插入，发放处 `match` 的
/// `_ => targets.clone()` 把它和后者一起接走）。于是**一次列读取失败就被读成"这个租户
/// 不受套餐白名单约束"**，把他租白名单之外的菜单也发了下去——AGENTS 铁律「多租户」里
/// "读侧与写侧必须共用同一租户谓词"的反面形态（这里读侧坏了，写侧按最宽的默认走）。
///
/// `Unrestricted` 是**业务语义**（`menu_ids` 为空/NULL = 不限制，口径由
/// `sys_tenant_service::parse_menu_ids` 单点给出，本类型不复述它）；
/// `Limited` 是**业务语义**（套餐白名单，可以为空集）；`Unknown` 是**读侧事实**
/// （`menu_ids` 列取不出来）。`Unrestricted` 与 `Unknown` 的动作刻意相反：
/// 前者照常全量补齐，后者一个都不补。
///
/// 注意 `tenant_id` 本身读不出来的行**不进这张表**（无法归属，连键都没有）——
/// 它在发放侧表现为 `None`（"该租户不在册"），与 `Unknown` 分别计数。
#[derive(Debug, Clone, PartialEq, Eq)]
enum TenantMenuScope {
    Unrestricted,
    Limited(std::collections::HashSet<i64>),
    Unknown,
}

/// 「这一轮给该角色补哪些菜单」的**裁定结果**（三种结局分开，不折叠成 `Option`）。
///
/// 折叠成 `Option<Vec<i64>>` 会把「按套餐一个都不补」（`Limited(∅)`，业务上完全正常）
/// 与「读侧坏了」（`Unknown` / 租户不在册）混成同一个 `None`：两者动作相同而**归因相反**，
/// 日志里再也分不出"这个租户确实没解法"和"这次套餐表没读通"。㉔ 那条
/// 「不可消除的东西至少必须可归因」在返回类型上的形态就是这里。
#[derive(Debug, PartialEq, Eq)]
enum ScopeGrant {
    /// 照范围补：`Unrestricted` = 全量，`Limited` = 交集（可以为空集，那是正常结果）
    Grant(Vec<i64>),
    /// 套餐行读出来了，但 `menu_ids` 取不出 ⇒ 读侧坏了，不得当"不限制"全量补
    SkipUnknownScope,
    /// `sys_tenant` 里没有这个租户（角色挂在已删/不存在的租户上）⇒ 给他扩权无正当解释
    SkipMissingTenant,
}

/// 由租户范围裁定「这一轮给该角色补哪些菜单」。
///
/// 抽成纯函数的理由：判据不能靠"跑到那一行去插一条脏数据"，而"少补"与"不补"在日志里
/// 只差一个计数，必须由测试逐条钉住。
fn menus_allowed_by_scope(scope: Option<&TenantMenuScope>, targets: &[i64]) -> ScopeGrant {
    match scope {
        Some(TenantMenuScope::Unrestricted) => ScopeGrant::Grant(targets.to_vec()),
        Some(TenantMenuScope::Limited(set)) => ScopeGrant::Grant(
            targets
                .iter()
                .copied()
                .filter(|id| set.contains(id))
                .collect(),
        ),
        Some(TenantMenuScope::Unknown) => ScopeGrant::SkipUnknownScope,
        None => ScopeGrant::SkipMissingTenant,
    }
}

/// Phase 3.5h 租户角色菜单治理回填（存量库兜底，幂等）：**一剔一补**。
///
/// ① **剔除**平台专属菜单：除能力位已解锁者外，全部平台专属前缀
///    （`system:tenant:domain:*` / `tool:gen:*` / `monitor:cache:*` …）整体为平台专属
///    （服务层对租户一律 403），存量租户管理员角色因继承平台普通角色而持有
///    `domain:list` / `domain:verify` → "菜单可见但请求一律 403"的假入口，
///    此处从非平台租户角色中移除该前缀菜单授权（幂等，重复执行为 0 行）。
///
///    **能力位感知（2026-09-26 批次 1c，批次 2 升级为 perms 粒度）**：剔除条件 =
///    命中 `PLATFORM_ONLY_PERM_PREFIXES` **且** 不在
///    `common::features::unlocked_capability_perms` 内。否则平台开启
///    `tenant.domain_self_service` 并授出域名菜单后，**每次重启都会把授权收回**，
///    能力位形同虚设。默认（全关）下解锁清单为空 ⇒ 剔除清单 = 全量 ⇒ 与改造前逐条等价。
///
///    必须 **perms 粒度**而非前缀粒度：`system:backup:` 是部分解锁前缀
///    （只读 3 条 + 导出 1 条可下放，创建/恢复/删除仍平台专属），按前缀粒度会把这些
///    危险菜单一并"免剔 + 回填"给 role 2，重造假入口（见 `unlocked_capability_perms` 文档）。
///
///    ①' **回填**（与①严格对称）：把**解锁清单内**的 perms 对应菜单重新授予
///    **平台普通角色（role_id=2）**——role 2 是"新建租户默认管理员角色"的
///    菜单模板（见 `sys_tenant_service::tenant_role_menu_ids`），缺它则能力位开启后
///    新建租户仍拿不到租户自助页面。**只回填 role 2**，不回填存量租户角色
///    （那等于静默给存量租户扩权；存量租户的授权由管理员按需授予）。
///
/// ② **补齐**租户自助能力按钮：租户默认管理员角色的菜单 = 平台普通角色菜单 ∩ 套餐白名单，
///    而平台普通角色只有 config/dict 的 list/query，缺 add/edit/remove 按钮 perms →
///    存量租户自建字典类型 / 覆盖 `platform_default` 键 / 自建 `tenant_private` 键的
///    写入链路一律 403（链路断裂）。新建租户已由 `SysTenantService::add` 并入
///    `TENANT_SELF_SERVICE_PERMS`，存量租户在此回填：
///    - **最小补齐**：仅补缺失授权，不回收①以外的任何已有授权；
///    - 候选角色 = 非平台租户（`tenant_id <> 0`）、未删除、且已持有 dict/config
///      **列表**菜单的"管理型角色"（只读角色不会因此获得写权限）；
///    - 受套餐白名单约束（`menu_ids` 为空 = 不限制；非空则仅补白名单内菜单）。
///
/// 无迁移孪生：纯数据治理修复（依赖 sys_menu 实时 perms 集合与租户角色现状），非 schema 变更。
pub(crate) async fn ensure_tenant_role_menu_governance(
    db: &DatabaseConnection,
) -> anyhow::Result<()> {
    let self_service_perms = crate::service::sys_tenant_service::TENANT_SELF_SERVICE_PERMS;
    // 台账 F-4/F-5（原则 B）：平台专属能力 perms 前缀统一清单。
    // 剔除 = 命中前缀 **且** 不在解锁清单内；回填 = 在解锁清单内（二者的唯一事实源，
    // 见 `common::features::unlocked_capability_perms` 的文档）。
    let platform_features = crate::common::features::platform_features();
    let unlocked_perms = crate::common::features::unlocked_capability_perms(platform_features);
    let platform_only_prefixes = crate::common::tenant::PLATFORM_ONLY_PERM_PREFIXES;
    const LIST_PERMS: [&str; 2] = ["system:config:list", "system:dict:list"];

    if !sso_table_exists(db, "sys_role_menu").await?
        || !sso_table_exists(db, "sys_role").await?
        || !sso_table_exists(db, "sys_menu").await?
    {
        return Ok(());
    }
    let backend = db.get_database_backend();
    let ph = |i: usize| -> String {
        if backend == DatabaseBackend::Postgres {
            format!("${i}")
        } else {
            "?".to_string()
        }
    };
    // `sys_role_menu` 的 (role_id, menu_id) 主键 ⇒ 重复执行必须 0 行而不是撞主键。
    // 提到函数作用域是单一事实源：本函数有两条写入口（①' 按 perms 回填 role 2、④ 按角色补自助按钮），
    // 各自内联一份三方言前缀就有两个严格度（前言 ㉘）；而少一份守卫的后果是**多副本共库同时启动**时
    // 后写的那实例撞主键、`.await?` 把整轮治理打断（形状：A 实例读完 granted 之后 B 插入同一对）。
    let insert_prefix = match backend {
        DatabaseBackend::Sqlite => "INSERT OR IGNORE INTO ",
        DatabaseBackend::Postgres => "INSERT INTO ",
        DatabaseBackend::MySql => "INSERT IGNORE INTO ",
        backend => unreachable!("unknown backend: {backend:?}"),
    };
    let conflict_suffix = if backend == DatabaseBackend::Postgres {
        " ON CONFLICT DO NOTHING"
    } else {
        ""
    };

    // ---- ① 剔除平台专属菜单（域名管理 / 代码生成 / 缓存监控 / 备份 / …）----
    // 目标角色：平台普通角色（role_id=2，只读白名单曾保底授予）+ 存量租户自建角色
    // （tenant_id <> 0，初始化时复制了平台普通角色菜单 ⇒ 残留假入口）。
    // 集中生成 LIKE 子句（**含 `perms LIKE` 列名**）：见 `common::tenant::perms_like_clause`
    // 的文档——原实现只拼裸占位符（`? OR ? …`），使本段 SQL 恒为假、DELETE 影响 0 行，
    // 导致**存量库的平台专属菜单治理从未生效**（2026-09-26 实测 role2 仍持 13 个，含 3800/3802）。
    //
    // 能力位感知（perms 粒度）：命中前缀 **且** 不在解锁清单内才剔除；
    // 解锁清单为空（默认全关）时 `NOT IN` 子句省略 ⇒ 与改造前逐条等价。
    {
        let like_clause = crate::common::tenant::perms_like_clause(platform_only_prefixes, ph);
        let mut like_values: Vec<Value> = platform_only_prefixes
            .iter()
            .map(|p| format!("{p}%").into())
            .collect();
        // 占位符编号**续接** LIKE 子句：Postgres 用 `$n`（需绝对序号），其余方言是 `?`
        // （`ph` 忽略入参，位置由 values 顺序决定）。
        let like_len = like_values.len();
        let not_in_clause =
            crate::common::features::perms_not_in_clause(&unlocked_perms, |i| ph(like_len + i))
                .map(|c| format!(" AND {c}"))
                .unwrap_or_default();
        like_values.extend(unlocked_perms.iter().map(|p| (*p).into()));
        let removed = db
            .execute_raw(Statement::from_sql_and_values(
                backend,
                format!(
                    "DELETE FROM sys_role_menu WHERE menu_id IN (\
                       SELECT menu_id FROM sys_menu WHERE ({like_clause}){not_in_clause}) \
                     AND (role_id = 2 OR role_id IN (\
                       SELECT role_id FROM sys_role WHERE tenant_id <> 0 AND del_flag = '0'))"
                ),
                like_values,
            ))
            .await?;
        if removed.rows_affected() > 0 {
            tracing::info!(
                removed = removed.rows_affected(),
                prefixes = platform_only_prefixes.len(),
                unlocked_perms = unlocked_perms.len(),
                "Phase 3.5h 已剔除平台专属菜单授权（剔除条件已按能力位 perms 粒度收窄）"
            );
        }
    }

    // ---- ①' 回填：解锁清单内的 perms → 重新授予平台普通角色（role_id=2）----
    // 与①严格对称：①剔的是"平台专属且未被能力位解锁"的面，①'补的是"已被能力位解锁"的面。
    // 只补 role 2（新建租户默认管理员角色的菜单模板），不回填存量租户角色。
    // 幂等：SQLite/MySQL 用 `INSERT OR IGNORE` / `INSERT IGNORE`，Postgres 用
    // `ON CONFLICT DO NOTHING`，配合 `sys_role_menu` 的 (role_id, menu_id) 主键，
    // 重复执行 0 行。
    if !unlocked_perms.is_empty() {
        let ph_list = (1..=unlocked_perms.len())
            .map(ph)
            .collect::<Vec<_>>()
            .join(", ");
        // b89 项 2：语句体改由 governance 的单一事实源产出（DB 侧套 common 授权策略）。
        // 缺它时"能力位一开 ⇒ 备份下载/租户导航/域名写按钮进 common"是结构上必然的，
        // 而 common 是新租户管理员的菜单模板源，等于把平台面复制到每一个新租户。
        let granted = db
            .execute_raw(Statement::from_sql_and_values(
                backend,
                format!(
                    "{insert_prefix}{}{conflict_suffix}",
                    governance::common_role_grant_select_body_by_perms(&ph_list)
                ),
                unlocked_perms
                    .iter()
                    .map(|p| (*p).into())
                    .collect::<Vec<Value>>(),
            ))
            .await?;
        tracing::info!(
            granted = granted.rows_affected(),
            perms = %unlocked_perms.join(","),
            "Phase 3.5h 已按能力位回填平台普通角色的已解锁菜单授权（perms 粒度）"
        );
    }

    // 1) 目标 perms → menu_id（仅启用、未删除；缺菜单的 perms 跳过，不阻断启动）
    let wanted: Vec<&str> = self_service_perms
        .iter()
        .chain(LIST_PERMS.iter())
        .copied()
        .collect();
    let placeholders = (1..=wanted.len()).map(ph).collect::<Vec<_>>().join(", ");
    let menu_rows = db
        .query_all_raw(Statement::from_sql_and_values(
            backend,
            format!(
                "SELECT menu_id, perms FROM sys_menu WHERE status = '0' AND del_flag = '0' AND perms IN ({placeholders})"
            ),
            wanted.iter().map(|p| (*p).into()).collect::<Vec<Value>>(),
        ))
        .await?;
    let mut perm_menu: std::collections::HashMap<String, i64> = std::collections::HashMap::new();
    let mut unreadable_menu_rows = 0usize;
    for row in &menu_rows {
        // 读不出来的行**不计入** perm_menu ⇒ 本轮少补（下一轮启动或管理员手工授予都能补上）。
        // 方向与下面的 `SkipUnknownScope` 刻意一致：多补是把越权授权写进 sys_role_menu，
        // 事后既无法归因也无法回滚；少补只是晚一轮生效。但"少补"必须可见——原实现把两支
        // `.ok()` 折在一起，一整批菜单读不出来时 `targets` 变空，日志打的还是"自助能力菜单不存在"。
        let menu_id = crate::common::raw_cell::required_i64(row, "menu_id");
        let perms = crate::common::raw_cell::optional_str(row, "perms");
        match (menu_id, perms) {
            (Ok(menu_id), Ok(Some(perms))) => {
                perm_menu.entry(perms).or_insert(menu_id);
            }
            (Ok(_), Ok(_)) => {} // perms 真的是 NULL：这一行本来没有授权键，不是故障
            (menu_result, perms_result) => {
                unreadable_menu_rows += 1;
                tracing::warn!(
                    "Phase 3.5h 跳过一条 sys_menu（本轮少补）：menu_id 读得={:?} perms 读得={:?}",
                    menu_result.err(),
                    perms_result.err()
                );
            }
        }
    }
    if unreadable_menu_rows > 0 {
        tracing::warn!(
            unreadable = unreadable_menu_rows,
            scanned = menu_rows.len(),
            "Phase 3.5h 有菜单行解码失败，本轮授权回填按少补方向进行（不得据此认为能力菜单缺失）"
        );
    }
    let mut targets: Vec<i64> = self_service_perms
        .iter()
        .filter_map(|p| perm_menu.get(*p).copied())
        .collect();
    targets.sort_unstable();
    targets.dedup();
    if targets.is_empty() {
        tracing::info!("Phase 3.5h 自助能力菜单不存在，跳过权限回填");
        return Ok(());
    }
    let list_menu_ids: Vec<i64> = LIST_PERMS
        .iter()
        .filter_map(|p| perm_menu.get(*p).copied())
        .collect();
    if list_menu_ids.is_empty() {
        tracing::info!("Phase 3.5h 未找到 dict/config 列表菜单，跳过权限回填");
        return Ok(());
    }

    // 2) 候选角色：非平台、未删除、已持有列表菜单
    let list_ph = (1..=list_menu_ids.len())
        .map(ph)
        .collect::<Vec<_>>()
        .join(", ");
    let role_rows = db
        .query_all_raw(Statement::from_sql_and_values(
            backend,
            format!(
                "SELECT DISTINCT rm.role_id AS role_id, r.tenant_id AS tenant_id \
                 FROM sys_role_menu rm \
                 JOIN sys_role r ON r.role_id = rm.role_id \
                 WHERE r.tenant_id <> 0 AND r.del_flag = '0' AND rm.menu_id IN ({list_ph})"
            ),
            list_menu_ids
                .iter()
                .map(|id| (*id).into())
                .collect::<Vec<Value>>(),
        ))
        .await?;
    if role_rows.is_empty() {
        // 无候选角色（无租户角色 / 无持有 config·dict 列表菜单的管理型角色）：
        // 属正常幂等路径（新租户建租时已并入自助 perms，无需回填），
        // 但仍打日志，避免"回填是否执行过"不可观测。
        tracing::info!("Phase 3.5h 无待回填的租户管理型角色（候选为空，跳过自助权限补齐）");
        return Ok(());
    }

    // 3) 套餐白名单（None = 不限制）
    let pkg_rows = db
        .query_all_raw(Statement::from_string(
            backend,
            "SELECT t.tenant_id AS tenant_id, p.menu_ids AS menu_ids \
             FROM sys_tenant t LEFT JOIN sys_tenant_package p ON p.package_id = t.package_id"
                .to_string(),
        ))
        .await?;
    let mut whitelist: std::collections::HashMap<i64, TenantMenuScope> =
        std::collections::HashMap::new();
    // 三个"本轮补齐被削弱"的计量分开记：合成一个数就只能说"少补了 3 个"，说不出为什么
    let mut pkg_rows_unattributable = 0usize;
    let mut pkg_scope_unknown = 0usize;
    for row in &pkg_rows {
        // tenant_id 取不出来 ⇒ 这一行连"属于哪个租户"都不可知，不进 whitelist
        // （发放侧按 `None` 走"租户不在册"分支；这里只负责把它数出来）
        let Ok(tid) = row.try_get::<i64>("", "tenant_id") else {
            pkg_rows_unattributable += 1;
            continue;
        };
        // menu_ids 取不出来 ≠ 空/NULL：前者是读侧坏了（Unknown），后者是不限制（业务语义）
        let Ok(raw) = row.try_get::<Option<String>>("", "menu_ids") else {
            whitelist.insert(tid, TenantMenuScope::Unknown);
            pkg_scope_unknown += 1;
            continue;
        };
        // 复用服务层解析口径（空/NULL = 不限制），避免两处语义漂移
        whitelist.insert(
            tid,
            match crate::service::sys_tenant_service::parse_menu_ids(&raw) {
                Some(ids) => TenantMenuScope::Limited(ids.into_iter().collect()),
                None => TenantMenuScope::Unrestricted,
            },
        );
    }

    // 4) 现有授权 → 差集插入
    let mut candidates: Vec<(i64, i64)> = Vec::new();
    // 与上面两量同族：角色行读失败 ⇒ 这个角色连"属于哪个租户"都不知道，本轮不补，
    // 但必须计数（`.ok()` 折叠成 `None` 会让"读坏了"和"这行本来就不该来"长得一样）
    let mut roles_unidentifiable = 0usize;
    for row in &role_rows {
        let (Ok(role_id), Ok(tenant_id)) = (
            row.try_get::<i64>("", "role_id"),
            row.try_get::<i64>("", "tenant_id"),
        ) else {
            roles_unidentifiable += 1;
            continue;
        };
        candidates.push((role_id, tenant_id));
    }
    let role_ph = (1..=candidates.len())
        .map(ph)
        .collect::<Vec<_>>()
        .join(", ");
    let granted_rows = db
        .query_all_raw(Statement::from_sql_and_values(
            backend,
            format!("SELECT role_id, menu_id FROM sys_role_menu WHERE role_id IN ({role_ph})"),
            candidates
                .iter()
                .map(|(rid, _)| (*rid).into())
                .collect::<Vec<Value>>(),
        ))
        .await?;
    let mut granted: std::collections::HashMap<i64, std::collections::HashSet<i64>> =
        std::collections::HashMap::new();
    let mut granted_rows_unreadable = 0usize;
    for row in &granted_rows {
        // 读不出来的既有授权不进 `granted` ⇒ 那一对 (role, menu) 会被再插一次。插入侧已按
        // (role_id, menu_id) 主键幂等（`insert_prefix` / `conflict_suffix`），落到库里是 0 行，
        // 所以这里的缺省方向是安全的；但"多少行既有授权读不出来"必须计数——它是
        // "本轮为什么重复执行了插入"的唯一出口（原来两支 `.ok()` 折在一起，零留痕）。
        match (
            crate::common::raw_cell::required_i64(row, "role_id"),
            crate::common::raw_cell::required_i64(row, "menu_id"),
        ) {
            (Ok(role_id), Ok(menu_id)) => {
                granted.entry(role_id).or_default().insert(menu_id);
            }
            _ => granted_rows_unreadable += 1,
        }
    }

    let mut inserted = 0u64;
    let mut roles_skipped_unknown_scope = 0usize;
    let mut roles_skipped_missing_tenant = 0usize;
    for (role_id, tenant_id) in candidates {
        let allowed = match menus_allowed_by_scope(whitelist.get(&tenant_id), &targets) {
            // 读侧不可信 ⇒ 本轮不补（少补可由管理员手工授予或下一轮启动自愈；
            // 多补是把越权授权写进 sys_role_menu，事后无法归因也无法回滚）
            ScopeGrant::SkipUnknownScope => {
                roles_skipped_unknown_scope += 1;
                continue;
            }
            // 角色挂在一个 sys_tenant 里没有的租户上：既无从判定套餐范围，也没有正当的
            // 扩权理由 ⇒ 不补。与上一种的差别必须在计数上体现（运维该查的东西不同：
            // 前者查套餐表读取，后者查孤儿角色）
            ScopeGrant::SkipMissingTenant => {
                roles_skipped_missing_tenant += 1;
                continue;
            }
            ScopeGrant::Grant(ids) => ids,
        };
        for menu_id in allowed {
            if granted.get(&role_id).is_some_and(|s| s.contains(&menu_id)) {
                continue;
            }
            db.execute_raw(Statement::from_sql_and_values(
                backend,
                format!(
                    "{insert_prefix}sys_role_menu (role_id, menu_id) VALUES ({}, {}){conflict_suffix}",
                    ph(1),
                    ph(2)
                ),
                [role_id.into(), menu_id.into()],
            ))
            .await?;
            inserted += 1;
        }
    }
    if pkg_rows_unattributable > 0
        || pkg_scope_unknown > 0
        || roles_skipped_unknown_scope > 0
        || roles_skipped_missing_tenant > 0
        || roles_unidentifiable > 0
        || granted_rows_unreadable > 0
    {
        // 方向取"少补"，但**不得静默**：这些量是"本轮补齐动作有没有按白名单约束执行"的唯一出口。
        // 六个量而不是一个总数，是因为它们指向的排查动作各不相同（行不可归属 / 值不可读 /
        // 租户不在册 / 角色行不可归属 / 既有授权读不出来），合成一个数就只剩"少补了 N 个"这句无法行动的话。
        tracing::warn!(
            pkg_rows_unattributable,
            pkg_scope_unknown,
            roles_skipped_unknown_scope,
            roles_skipped_missing_tenant,
            roles_unidentifiable,
            granted_rows_unreadable,
            inserted,
            "Phase 3.5h 部分租户的套餐范围或既有授权读不出来 ⇒ 这些角色的自助权限本轮未补齐\
             （含 sys_tenant 里没有对应行、套餐行无法归属、menu_ids 不可解码、既有授权行解码失败四种）；\
             待相关行可读后由下一次启动自愈，或由管理员在角色授权页手工授予"
        );
    }
    tracing::info!(
        inserted,
        roles = granted.len(),
        "多租户 Phase 3.5h 租户角色菜单治理完成（幂等：剔除平台专属菜单 + 补齐自助按钮授权）"
    );
    Ok(())
}

/// 存量上传路径回填（3.5i，幂等）：把租户文件隔离**之前**写入的扁平引用改为租户维度。
///
/// 隔离前：文件落在 `uploads/{kind}/{key}`，DB 存 `/uploads/{kind}/{key}`；
/// 隔离后：文件落在 `uploads/{tid}/{kind}/{key}`，URL 为 `/{prefix}/{tid}/{key}`，
/// 且 `GET /uploads/*` 严格按三段解析（`{tid}/{kind}/{key}`）——旧引用段数不足会被判
/// 路径非法 → **400**（表现为全站头像破图、附件预览失败）。
///
/// 处置（逐行、幂等）：
/// - 第二段已是数字（`/uploads/{tid}/...`）→ 跳过；
/// - 目标文件已就位 → 只改写 DB 引用；
/// - 遗留文件存在而目标缺失 → 迁移文件（同盘 rename，跨盘回退 copy+delete）后改写 DB；
/// - 两侧文件都不存在 → 打 `warn` 跳过该行（改写引用只会把 400 变成 404，无收益）。
///
/// 仅 `local` 后端执行：`s3` 后端不存在扁平历史布局（对象键自隔离上线即为租户维度）。
/// 扫描列：`sys_user.avatar`（全库扫描确认唯一存在活引用的列为该列）。
pub(crate) async fn ensure_legacy_upload_paths(
    db: &DatabaseConnection,
    upload_cfg: &crate::config::UploadConfig,
) -> anyhow::Result<()> {
    if upload_cfg.backend != "local" {
        return Ok(());
    }
    if !sso_table_exists(db, "sys_user").await? || !sso_has_column(db, "sys_user", "avatar").await?
    {
        return Ok(());
    }
    let backend = db.get_database_backend();
    let ph = |i: usize| -> String {
        if backend == DatabaseBackend::Postgres {
            format!("${i}")
        } else {
            "?".to_string()
        }
    };
    let rows = db
        .query_all_raw(Statement::from_string(
            backend,
            "SELECT user_id, tenant_id, avatar FROM sys_user WHERE avatar LIKE '/uploads/%'"
                .to_string(),
        ))
        .await?;

    let (mut migrated, mut moved, mut skipped) = (0u64, 0u64, 0u64);
    let mut unreadable = 0usize;
    for row in &rows {
        // `tenant_id` 直接拼进**新文件路径**：折成 0 会把头像/附件挪进租户 0 的目录，
        // 文件系统上的移动不是幂等的，跑一半就永久错位（且跨租户面）。`user_id` 决定归属，
        // 同理。读不出来一律跳过并计数——WHERE 条件（`avatar LIKE '/uploads/%'`）在跳过之后
        // 仍然成立，下一次启动会再选中这一行 ⇒ 跳过是"延后"而不是"漏掉"。
        let (Ok(user_id), Ok(tenant_id)) = (
            crate::common::raw_cell::required_i64(row, "user_id"),
            crate::common::raw_cell::required_i64(row, "tenant_id"),
        ) else {
            unreadable += 1;
            continue;
        };
        // WHERE 已保证非 NULL ⇒ NULL 与"读不出来"里只剩后者，用严格读法
        let Ok(avatar) = crate::common::raw_cell::required_str(row, "avatar") else {
            unreadable += 1;
            continue;
        };
        let segs: Vec<&str> = avatar.trim_matches('/').split('/').collect();
        // 仅处理扁平旧式引用；其余形态（已是租户维度 / 外部 URL / 段数异常）不动
        if segs.len() != 3 || segs[0] != "uploads" || segs[1].parse::<i64>().is_ok() {
            continue;
        }
        let (kind, key) = (segs[1], segs[2]);
        let Some(dir) = crate::common::upload::resolve_kind_dir(upload_cfg, kind) else {
            tracing::warn!(user_id, avatar = %avatar, "存量上传路径回填：未知文件类别，跳过");
            skipped += 1;
            continue;
        };
        let url_prefix = if kind == "avatar" {
            upload_cfg.avatar_url_prefix.as_str()
        } else {
            upload_cfg.common_url_prefix.as_str()
        };
        if !crate::storage::valid_key(key) {
            tracing::warn!(user_id, avatar = %avatar, "存量上传路径回填：文件名非法，跳过");
            skipped += 1;
            continue;
        }

        let legacy_path = crate::common::upload::resolve_upload_dir(&dir)
            .await
            .join(key);
        let target_dir = crate::storage::dir_path(&dir, tenant_id).await;
        let target_path = target_dir.join(key);
        let (lp, td, tp) = (
            legacy_path.to_string_lossy().to_string(),
            target_dir.to_string_lossy().to_string(),
            target_path.to_string_lossy().to_string(),
        );
        let outcome = tokio::task::spawn_blocking(move || -> std::io::Result<bool> {
            let (legacy, target) = (std::path::Path::new(&lp), std::path::Path::new(&tp));
            if target.exists() {
                return Ok(false); // 文件已就位，无需搬动
            }
            if !legacy.exists() {
                return Ok(false);
            }
            std::fs::create_dir_all(&td)?;
            if std::fs::rename(legacy, target).is_err() {
                std::fs::copy(legacy, target)?;
                std::fs::remove_file(legacy)?;
            }
            Ok(true)
        })
        .await
        .map_err(|e| anyhow::anyhow!("存量上传路径回填任务失败: {e}"))?;

        match outcome {
            Ok(did_move) => {
                if !did_move && !target_path.exists() {
                    tracing::warn!(
                        user_id,
                        avatar = %avatar,
                        "存量上传路径回填：遗留文件与目标文件均不存在，保留原引用待人工处置"
                    );
                    skipped += 1;
                    continue;
                }
                if did_move {
                    moved += 1;
                }
                let new_url = format!(
                    "{}/{}",
                    crate::storage::tenant_scoped_path(url_prefix, tenant_id).trim_end_matches('/'),
                    key
                );
                db.execute_raw(Statement::from_sql_and_values(
                    backend,
                    format!(
                        "UPDATE sys_user SET avatar = {} WHERE user_id = {}",
                        ph(1),
                        ph(2)
                    ),
                    [new_url.into(), user_id.into()],
                ))
                .await?;
                migrated += 1;
            }
            Err(e) => {
                tracing::warn!(user_id, avatar = %avatar, error = %e, "存量上传路径回填：文件迁移失败，跳过该行");
                skipped += 1;
            }
        }
    }

    if unreadable > 0 {
        // 与 `skipped` 分开的理由：skipped 是"这行本来就不该动 / 需要人工处置"，
        // unreadable 是"我们还没看清这行" ⇒ 动作不同（前者查数据，后者查驱动/列型），
        // 混在一起就只剩一句无法行动的话。
        tracing::warn!(
            unreadable,
            scanned = rows.len(),
            "存量上传路径回填：有行的 user_id / tenant_id / avatar 解码失败 ⇒ 这些行本轮未处理，\
             下次启动仍会重新选中（不得按 tenant 0 搬文件，那会把附件挪进别的租户目录）"
        );
    }

    tracing::info!(
        migrated,
        moved,
        skipped,
        unreadable,
        scanned = rows.len(),
        "存量上传路径回填完成（幂等：扁平 uploads/kind/key → prefix/tid/key，缺 tid 段的历史引用已租户化）"
    );
    Ok(())
}

/// 方言感知的幂等删索引：SQLite/PostgreSQL 用 `DROP INDEX IF EXISTS`；
/// MySQL 无该从句，先查 information_schema.statistics 判存在再 `DROP INDEX ... ON table`。
pub(crate) async fn drop_tenant_index(
    db: &DatabaseConnection,
    table: &str,
    index_name: &str,
) -> anyhow::Result<()> {
    let backend = db.get_database_backend();
    match backend {
        DatabaseBackend::MySql => {
            let exists = db
                .query_all_raw(Statement::from_string(
                    backend,
                    format!(
                        "SELECT 1 FROM information_schema.statistics WHERE table_schema=DATABASE() AND table_name='{table}' AND index_name='{index_name}' LIMIT 1"
                    ),
                ))
                .await?;
            if !exists.is_empty() {
                db.execute_raw(Statement::from_string(
                    backend,
                    format!("DROP INDEX {index_name} ON {table}"),
                ))
                .await?;
            }
            Ok(())
        }
        _ => {
            db.execute_raw(Statement::from_string(
                backend,
                format!("DROP INDEX IF EXISTS {index_name}"),
            ))
            .await?;
            Ok(())
        }
    }
}

/// 标量计数（三方言；表不存在时返回 0，供幂等探测用）
/// 表行数（表不存在 ⇒ 0；**计数读不出来一律上抛**）。
///
/// 三个调用点都拿 `== 0` 决定"要不要播种 / 要不要跑 Phase 3 换源"，折成 0 会让**已迁移的库**
/// 被判定成"还没迁" ⇒ 二次执行换源（映射表已有行时写重复关系），而换源侧的幂等判据本身
/// 就是这个计数。计数判不了就说判不了，不得替调用方决定一个会让它动笔的数。
pub(crate) async fn tenant_scalar_count(
    db: &DatabaseConnection,
    table: &str,
) -> anyhow::Result<i64> {
    if !sso_table_exists(db, table).await? {
        return Ok(0);
    }
    let backend = db.get_database_backend();
    let row = db
        .query_one_raw(Statement::from_string(
            backend,
            format!("SELECT COUNT(*) AS c FROM {table}"),
        ))
        .await?;
    let Some(row) = row else {
        return Err(anyhow::anyhow!(
            "表 {table} 的 COUNT(*) 返回空结果集 ⇒ 无法判定行数，不得按 0 处理"
        ));
    };
    crate::common::raw_cell::required_i64(&row, "c").map_err(|e| {
        anyhow::anyhow!("表 {table} 的行数{e}；该计数决定播种与换源要不要执行 ⇒ 中止本轮启动")
    })
}

/// 方言感知的幂等索引创建：三方言统一委托 `migration::ensure_index_ddl`
/// （先按方言探测存在性、必要时用 SAVEPOINT 隔离单条语句）。
/// `unique = true` 时建 `CREATE UNIQUE INDEX`。
pub(crate) async fn ensure_tenant_index(
    db: &DatabaseConnection,
    table: &str,
    index_name: &str,
    columns: &str,
    unique: bool,
) -> anyhow::Result<()> {
    // 关键字必须是完整 token：`CREATE {kind}INDEX …` 的插值形态会让统一执行器的
    // 解析器认不出（退化成不探测），所以这里分两条完整字面量拼（ddl_dialect_discipline
    // 判据 D 静态盯着这一点）。
    let sql = if unique {
        format!("CREATE UNIQUE INDEX {index_name} ON {table} ({columns})")
    } else {
        format!("CREATE INDEX {index_name} ON {table} ({columns})")
    };
    migration::ensure_index_ddl(db, &sql)
        .await
        .map_err(|e| anyhow::anyhow!("索引 {index_name} 创建失败: {e}"))
}

/// v4 §13-F1：历史 JWT 型 SSO 访问令牌一次性转写吊销（幂等 + 精准识别）。
///
/// 背景：P0-A 修复前 SSO access_token 是平台 JWT（可横扫全站业务 API），仅靠
/// auth 中间件的「`sso:at:{hash}` 绑定命中 → 拒绝」过渡阻断止血。但绑定 TTL（1h 量级）
/// 短于历史 JWT 本体 TTL（最长 24h）——绑定过期后历史 JWT 失去唯一标识，剩余窗口内
/// 仍可通行业务路由，**止血动作自毁止血范围**。
///
/// 定案（转写而非清除）：把存量 `sso:at:*` 绑定转写为
/// `blacklist:{hash}`（TTL = max(剩余TTL, 24h)）并删除原绑定 → 历史 JWT 立即全量吊销。
///
/// **精准识别（v5 核查修正）**：绑定 value 含 `access_token_hash` 字段即 A 形态
/// （不透明 AT）活跃绑定，**跳过不转写**——仅转写无该字段的历史 JWT 型绑定。
/// 消除两类误杀：① P0-A 已部署实例（6a60528）升级到本版时，存量绑定是不透明 AT；
/// ② Redis 清空导致标记丢失后重跑。
///
/// 幂等：`sso:v4_legacy_at_migrated` SETNX 标记；已标记即跳过。
/// Redis 故障时跳过转写并告警（下次启动重试）。
/// §5.17 启动期能力位授权收敛（幂等；**任何失败都不阻断启动**）。
///
/// ## 背景（为何需要启动期兜底）
///
/// 授权回收（`converge_tenant_role_menus_conn`）此前只在**套餐变更**时触发；平台层
/// `[features]` on→off（改配置重启）后，租户的"曾经可授予"授权行残留——有效能力集
/// （平台天花板 ∩ 套餐）已把该能力钳为 off，但 `sys_role_menu` 行还在 ⇒
/// "菜单可见但请求 403"的假入口数据层残留。
///
/// ## 语义
///
/// - 遍历**全部绑定套餐**的未删除租户，逐个按其套餐跑收敛核心（幂等：无收敛面零删除）；
/// - 单租户失败 WARN continue（数据清理任务，非启动必需；下次启动自然重试）；
/// - 总删除 > 0 ⇒ best-effort 失效全部 `perm:user:*` 权限缓存（授权集合已变化）；
/// - **WARN 级汇总日志**：授权行被删属不可自动回滚操作（重开能力位后需重新授权），
///   运维必须能看到本次启动删了什么。
///
/// 测试策略：核心收敛语义（回收 + 幂等）由 `integration_tests::capability_features`
/// 直驱 `converge_tenant_role_menus_conn` 覆盖；本函数为**薄编排**（查询 + 循环 +
/// 缓存失效），且全表遍历在并行共享库测试下有跨用例污染风险，故不直测。
pub(crate) async fn converge_tenant_grants_on_startup(
    db: &DatabaseConnection,
    store: &Arc<dyn SharedStore>,
) {
    use crate::entity::{sys_tenant, sys_tenant_package};
    use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
    use std::collections::HashMap;

    // 套餐小表全量载入内存（pkg_id → Model），避免逐租户回查
    let packages: Vec<sys_tenant_package::Model> = match sys_tenant_package::Entity::find()
        .filter(sys_tenant_package::Column::DelFlag.eq("0"))
        .all(db)
        .await
    {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!("启动期授权收敛：查询套餐表失败（跳过，下次启动重试）: {e}");
            return;
        }
    };
    if packages.is_empty() {
        return;
    }
    let pkg_map: HashMap<i64, sys_tenant_package::Model> =
        packages.into_iter().map(|p| (p.package_id, p)).collect();

    let tenants: Vec<sys_tenant::Model> = match sys_tenant::Entity::find()
        .filter(sys_tenant::Column::DelFlag.eq("0"))
        .filter(sys_tenant::Column::PackageId.is_not_null())
        .all(db)
        .await
    {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!("启动期授权收敛：查询租户表失败（跳过，下次启动重试）: {e}");
            return;
        }
    };
    if tenants.is_empty() {
        tracing::info!("启动期授权收敛：无绑定套餐的租户，跳过");
        return;
    }

    let mut total_removed: u64 = 0;
    let mut failed: usize = 0;
    for t in &tenants {
        let Some(pkg_id) = t.package_id else { continue };
        let Some(pkg) = pkg_map.get(&pkg_id) else {
            tracing::warn!(
                tenant_id = t.tenant_id,
                package_id = pkg_id,
                "启动期授权收敛：租户绑定的套餐不存在/已删除，跳过该租户"
            );
            continue;
        };
        match crate::service::sys_tenant_service::converge_tenant_role_menus_conn(
            db,
            t.tenant_id,
            pkg,
        )
        .await
        {
            Ok(removed) => total_removed += removed,
            Err(e) => {
                failed += 1;
                tracing::warn!(
                    tenant_id = t.tenant_id,
                    error = %e,
                    "启动期授权收敛失败（跳过该租户，不阻断启动）"
                );
            }
        }
    }

    if total_removed > 0 {
        // 授权集合已变化 ⇒ perm cache 必须失效。走 `common::perm_cache` 的唯一实现：
        // 原先这一段自带第四份 SCAN+DEL，且 `scan` 失败时整段静默跳过（无任何日志）。
        crate::common::perm_cache::invalidate_all_perm_cache(store, "启动收敛").await;
        tracing::warn!(
            tenants = tenants.len(),
            removed = total_removed,
            failed,
            "启动期授权收敛：回收了平台层能力位/套餐收敛面之外的角色菜单授权。\
             授权行删除不可自动回滚——重开能力位/扩白名单后需重新授权"
        );
    } else {
        tracing::info!(
            tenants = tenants.len(),
            failed,
            "启动期授权收敛：无残留不可授予授权（幂等零删除）"
        );
    }
}

use super::*;

#[cfg(test)]
mod menu_scope_tests {
    use super::*;

    /// 正常路径不得被本批"少补"的收紧误伤：`Unrestricted`（套餐 menu_ids 为空/NULL）
    /// 照旧全量补齐，且保持 `targets` 的原有顺序（插库顺序变了会让启动日志与历史轮次对不上）。
    #[test]
    fn unrestricted_scope_grants_every_target() {
        let targets = vec![10_i64, 20, 30];
        assert_eq!(
            menus_allowed_by_scope(Some(&TenantMenuScope::Unrestricted), &targets),
            ScopeGrant::Grant(targets.clone())
        );
    }

    /// 有套餐白名单时只补交集 —— 交集之外的 id 一个都不能落库（越权授权的直接来源）。
    #[test]
    fn limited_scope_grants_only_the_intersection() {
        let targets = vec![10_i64, 20, 30];
        let set: std::collections::HashSet<i64> = [20_i64, 30, 40].into_iter().collect();
        assert_eq!(
            menus_allowed_by_scope(Some(&TenantMenuScope::Limited(set)), &targets),
            ScopeGrant::Grant(vec![20, 30])
        );
    }

    /// **本批立案点的反面**：空套餐白名单是业务结果（该套餐一个自助按钮都不给），
    /// 必须走 `Grant(空)`——它和 `SkipUnknownScope` 的**动作**相同（都不写库），
    /// **语义相反**（一个"按套餐确实没有"，一个"这次没读通"）。
    /// 折叠成 `Option<Vec<i64>>` 时两者都是 `None`，日志里再也分不出来。
    #[test]
    fn empty_limited_scope_is_a_grant_of_nothing_not_a_skip() {
        let targets = vec![10_i64, 20];
        let empty: std::collections::HashSet<i64> = std::collections::HashSet::new();
        assert_eq!(
            menus_allowed_by_scope(Some(&TenantMenuScope::Limited(empty)), &targets),
            ScopeGrant::Grant(Vec::new())
        );
    }

    /// **本批立案点**：`menu_ids` 读不出来时，改造前会走到 `_ => targets.clone()`
    /// 那条分支（"无套餐限制"），把他租白名单之外的菜单发下去。
    /// 现在必须走 `SkipUnknownScope`——宁可少补（可由管理员手工授予/下次启动自愈），
    /// 不可多补（越权行一旦写进 sys_role_menu，事后既无法归因也无法回滚）。
    #[test]
    fn unknown_scope_must_not_fall_back_to_full_grant() {
        let targets = vec![10_i64, 20, 30];
        assert_eq!(
            menus_allowed_by_scope(Some(&TenantMenuScope::Unknown), &targets),
            ScopeGrant::SkipUnknownScope,
            "读侧不可信时不得产生任何授权写入：未知套餐范围必须落 SkipUnknownScope，\
             这里拿到 Grant(..) 就是把白名单外的自助按钮发给租户"
        );
        assert_ne!(
            menus_allowed_by_scope(Some(&TenantMenuScope::Unknown), &targets),
            ScopeGrant::Grant(targets),
            "读侧不可信时不得产生任何授权写入"
        );
    }

    /// 租户不在册（`None`：`sys_tenant` 无此行）与"值读不出"（`Unknown`）必须可区分：
    /// 前者要查孤儿角色，后者要查套餐表读取，运维动作完全不同 ⇒ 不得共用一个计数。
    #[test]
    fn missing_tenant_row_is_not_conflated_with_unknown_scope() {
        let targets = vec![10_i64, 20];
        assert_eq!(
            menus_allowed_by_scope(None, &targets),
            ScopeGrant::SkipMissingTenant
        );
        assert_ne!(
            menus_allowed_by_scope(None, &targets),
            menus_allowed_by_scope(Some(&TenantMenuScope::Unknown), &targets)
        );
    }

    /// 采集口径的**单一事实源**：生产码视图（`common::prod_scan` 在 `#[cfg(test)]` 处截断、
    /// 注释行置空但保留行号）。
    ///
    /// ⚠ 本批这两把形状锁的第一版都红在判据自己身上，而**两条红的方向相反**：
    /// - 否定面 `!SRC.contains(被禁形态)` **恒假**——`include_str!` 把本模块的断言文本
    ///   一起读了进来，那个字面量就写在源码里；
    /// - 肯定面 `SRC.contains(应有形态)` **恒真**——生产码退回旧写法时测试照样绿，
    ///   判据对它声称的那件事没有任何约束力（比恒红更坏：它看起来在工作）。
    ///
    /// 同一个"取整份文件而不是取生产视图"的缺陷同时供给这两种相反结局（AGENTS ㉔/㊴②
    /// 在本仓的第五次复发）。另一条同批实测：那条中止文案的**计数等式**在整份文件上永远多算——
    /// 判据自己的字面量、以及本模块文档里描述它的那句话，都会被读成"又多了一处必中止读点"。
    /// 所以这一族等式只在生产视图里成立（具体数字一律由 `tenant_prod_view()` 的实测给，
    /// 不在注释里抄：72(a)「记下来的数漂的时候不报错」）。
    ///
    /// 为什么两把锁共用这一个 helper 而各自再写一遍：函数体切片（按下一个顶格 `pub(crate)
    /// async fn` 取界）与生产视图是两种严格度，写两遍必然漂（AGENTS ㉘）；这里统一取
    /// 仓库既有的那把采集器，其余六族形状锁用的都是它。
    fn tenant_prod_view() -> String {
        crate::common::prod_scan::prod_file(
            "src/initialize/tenant.rs",
            &crate::common::prod_scan::Scan::default(),
        )
        .text()
    }

    /// 采集面自证：视图必须**非空**、**确实截在测试模块之前**、且找得到被锁的函数本体。
    ///
    /// 这条不是"多一个测试"，是下面两把形状锁的**前置**：截断点若失效（口径被改动），
    /// "0 违规"会读成"改造仍然成立"，而实际是判据把自己读了进来。有效行数取地板值而非
    /// 精确值——生产码增减是常态，腰斩才是采集面腐化的信号。
    #[test]
    fn tenant_prod_view_cuts_at_the_test_module() {
        let src = tenant_prod_view();
        assert!(
            src.contains("fn menus_allowed_by_scope("),
            "生产视图里找不到被锁的函数本体 ⇒ 采集面坏了，下面两把形状锁全部不作数"
        );
        assert!(
            !src.contains("mod menu_scope_tests"),
            "生产视图没有截在 `#[cfg(test)]` 之前：测试模块（含被禁形态的字面量）进了采集面"
        );
        assert!(
            src.lines().filter(|l| !l.trim().is_empty()).count() >= 800,
            "生产视图有效行数低于地板 800 ⇒ 采集面塌了，不得读成\"没有违规\""
        );
    }

    /// 形状锁：`menu_ids` 的读侧不得再出现把 `Err` 折成 `None` 的写法。
    /// `try_get(...).ok().flatten()` 与 `let Ok(raw) = ... else` 在**类型上**等价，
    /// 前者把"读侧坏了"读成"该租户不受限制"——这正是本批修掉的那一行为，
    /// 而纯函数测试看不见调用点是否又折回去（`menus_allowed_by_scope` 照样全绿）。
    #[test]
    fn menu_ids_read_errors_are_not_flattened_into_unrestricted() {
        let src = tenant_prod_view();
        // 拆成两段拼接：即使采集口径被放宽成"整份文件"，本行源码也不含完整形态，锁不会自指
        let folded = concat!(r#"try_get::<Option<String>>("", "menu_ids")"#, ".ok()");
        assert!(
            !src.contains(folded),
            "menu_ids 读失败又被 .ok() 折成 None（= 不限制），三态改造失效"
        );
        assert!(
            src.contains(r#"let Ok(raw) = row.try_get::<Option<String>>("", "menu_ids") else"#),
            "menu_ids 读侧必须显式区分 Ok(None)（不限制）与 Err（Unknown）"
        );
        assert!(
            !src.contains("scope_unreadable"),
            "旧的单一计量已被拆成 pkg_rows_unattributable / pkg_scope_unknown，\
             重新引入合并计数会让\"少补\"不可归因"
        );
    }

    /// 位置腿的**纯判定**：`read_needle` 必须出现在 `txn_needle` 之前。
    ///
    /// 返回 `Option<bool>` 而不是 `bool`，是因为这一条断言原来写成
    /// `src.find(a).unwrap_or(usize::MAX) < src.find(b).unwrap_or(usize::MAX)`：
    /// 两个 needle 任一个不在生产视图里（改名、被合并进函数、采集面塌了），比较式就变成
    /// `MAX < MAX`（恒假）或 `0 < MAX`（恒真）——**取不到**这个状态在布尔里没有落脚点。
    /// 现在三种结局（顺序对 / 顺序反 / 取不到）各能单独造出来证伪（AGENTS ⑧㉞）。
    fn read_before_transaction(src: &str, read_needle: &str, txn_needle: &str) -> Option<bool> {
        let read_at = src.find(read_needle)?;
        let txn_at = src.find(txn_needle)?;
        Some(read_at < txn_at)
    }

    /// Phase 3 父子图 `parent_id` 读点的**当前真实形态**（正向锚点）。
    ///
    /// 拆段拼接：本行源码里不出现连续的完整字面量——采集口径若被放宽回"整份文件"，
    /// 肯定面会把自己读成"改造仍然成立"（上面记的那次实测，同一事故的两个方向）。
    ///
    /// 由形状锁与合成夹具**共用一份**：夹具按想象中的写法构造，证的是夹具而不是判据
    /// （前言 ㉓「夹具的形状必须等于生产码真实产出的形状」在本仓的第六个断面）。
    fn phase3_parent_read() -> String {
        concat!("raw_cell::optional_i64(row, ", r#""parent_id")"#).to_string()
    }

    /// 取 `call` 之后**紧邻**的方法名（去掉全部空白后比较，故折行不改变结论）。
    ///
    /// 返回 `None` 的三种形状都是"结果没有就地转成中止"：调用点是表达式终点（后面直接 `;`）、
    /// 后面跟的是 `?` 以外的运算符、或整段被换掉。它刻意不返回 `Some("")` 之类的空值——
    /// "取不到"与"取到但名字不对"必须能分开说（前言 ⑧「标签与计数同源」在归因面上的形态）。
    fn method_right_after(src: &str, call: &str) -> Option<String> {
        let tight = |s: &str| -> String { s.chars().filter(|c| !c.is_whitespace()).collect() };
        let (tight_src, tight_call) = (tight(src), tight(call));
        let at = tight_src.find(&tight_call)? + tight_call.len();
        let rest = tight_src[at..].strip_prefix('.')?;
        rest.split('(')
            .next()
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    }

    /// 读点的**三项体检**（一律在去空白视图上做，故 `cargo fmt` 把链折到下一行不改变结论，前言 ⑰）。
    ///
    /// 为什么一把锁要拆成三个能各自判红的量：只判"后随方法是不是 `map_err`"留着一个真实空洞——
    /// `optional_i64(..).map_err(..).unwrap_or(None)` 的第一项完全合规，而 `Err` 照样被消化掉。
    /// 三项互相顶不了，这一点由下面的夹具逐一证（夹具 ⑥ 就是那枚空洞）。
    struct ParentSite {
        /// 紧邻后随方法（`None` = 调用点后面不是方法链，例如结果先绑给了中间变量）
        next: Option<String>,
        /// 所在语句是否以 `?` 结束（把 `Err` 真的抛出去，而不是就地消化）
        ends_with_try: bool,
        /// 这一句里出现的折叠方法名（逐个点名，报错要能照着改）
        folds: Vec<String>,
    }

    fn parent_read_site(src: &str, call: &str) -> Option<ParentSite> {
        let tight: String = src.chars().filter(|c| !c.is_whitespace()).collect();
        let call_tight: String = call.chars().filter(|c| !c.is_whitespace()).collect();
        let at = tight.find(&call_tight)? + call_tight.len();
        let tail = &tight[at..];
        // 语句边界 = 紧凑视图里第一个 `;`。换源文案里的分号一律写成全角 `；`，所以不会被提前截断；
        // 万一将来有人改写半角分号，截短的句子不再以 `?` 结尾 ⇒ 红，而不是静默放行（方向取严）。
        let stmt = match tail.find(';') {
            Some(end) => &tail[..end],
            None => tail,
        };
        let folds = ["ok", "unwrap_or", "unwrap_or_default", "map_or"]
            .iter()
            .filter(|m| stmt.contains(&format!(".{m}(")))
            .map(|m| (*m).to_string())
            .collect();
        Some(ParentSite {
            next: method_right_after(src, call),
            ends_with_try: stmt.ends_with('?'),
            folds,
        })
    }

    /// 上面两条判定的可证伪性：六种形状各指向一个不同结局。
    ///
    /// 立这条而不是"真实树上跑一次"的原因：真实树上三项恒 `map_err / true / []`，把实现改成
    /// 恒合规都不会让真实树转红——腿的牙只能由夹具证（与位置腿同族）。
    /// 其中 ② 专门钉 `cargo fmt` 不得成为假红的来源（前言 ⑰），⑥ 专门钉"第一项合规但整句仍折叠"
    /// 那一型必须由后两项抓到（三项互相顶不了，这是本用例的全部意义）。
    #[test]
    fn parent_read_site_legs_are_falsifiable_by_synthetic_fixtures() {
        let call = phase3_parent_read();
        // ① 合规：就地 map_err 并以 `?` 抛出
        let site = parent_read_site(&format!("{call}.map_err(|e| boom(e))?;"), &call)
            .expect("合规形状必须取到体检结果");
        assert_eq!(site.next.as_deref(), Some("map_err"), "合规形状的后随方法");
        assert!(site.ends_with_try, "合规语句必须以 `?` 结束");
        assert!(
            site.folds.is_empty(),
            "合规形状不得数出折叠：{:?}",
            site.folds
        );
        // ② 同一形状但链被折行 ⇒ 三项结论逐字不变（空白不敏感）
        let wrapped = format!("{call}\n    .map_err(|e| {{\n        boom(e)\n    }})?;");
        let site = parent_read_site(&wrapped, &call).expect("折行不得让体检取不到读点");
        assert_eq!(
            (site.next.as_deref(), site.ends_with_try, site.folds.clone()),
            (Some("map_err"), true, Vec::new()),
            "`cargo fmt` 把链折到下一行不得改变任何一项结论（前言 ⑰：只能判语义，不能判字节）"
        );
        // ③ 直接折叠 ⇒ 三项同时可归因（点名方法，而不是只说"没有 map_err"）
        let site = parent_read_site(&format!("{call}.unwrap_or(None);"), &call).expect("③");
        assert_eq!(
            (site.next.as_deref(), site.ends_with_try, site.folds),
            (Some("unwrap_or"), false, vec!["unwrap_or".to_string()]),
            "把 Err 读成默认值必须被三项同时数出来"
        );
        // ④ 结果先绑给中间变量 ⇒ next=None（不得读成"合规"，也不得与"取不到"同形）
        let site = parent_read_site(
            &format!("let r = {call};\nlet pid = match r {{ Ok(v) => v, Err(_) => None }};"),
            &call,
        )
        .expect("④");
        assert_eq!(site.next, None, "调用点后面不是方法链时必须给 None");
        assert!(!site.ends_with_try, "第一句以 `;` 结束 ⇒ 没有抛出");
        // ⑤ 调用点根本不在这份视图里 ⇒ 整体 None（采集面塌了不得读成违规形态）
        assert!(
            parent_read_site("fn other() {{}}", &call).is_none(),
            "needle 缺失必须与\"取到了但不合规\"分开"
        );
        // ⑥ **那项空洞**：第一项完全合规，但链尾把 `Err` 又折掉 ⇒ 只能由后两项判红
        let site = parent_read_site(
            &format!("{call}.map_err(|e| boom(e)).unwrap_or(None);"),
            &call,
        )
        .expect("⑥");
        assert_eq!(
            site.next.as_deref(),
            Some("map_err"),
            "本项**刻意仍然合规**——它就是抓不住那一型的那一项"
        );
        assert!(
            !site.ends_with_try && site.folds.contains(&"unwrap_or".to_string()),
            "后两项才是承重的：实测 ends_with_try={} folds={:?}",
            site.ends_with_try,
            site.folds
        );
    }

    /// 位置腿自身的可证伪性：合成三种形状，各指向一个不同结局。
    ///
    /// 立这条的理由不是"多一个测试"：真实树上这一条永远是 `Some(true)`，把判定改成恒
    /// `Some(true)`（变异 T-I）之后**真实树照常绿**——也就是说这条腿的牙只能由夹具证。
    #[test]
    fn transaction_position_leg_is_falsifiable_by_synthetic_fixtures() {
        let read = phase3_parent_read();
        const TXN: &str = "let txn = db.begin().await?;";
        // 正控：读在事务之前 ⇒ 放行
        assert_eq!(
            read_before_transaction(&format!("{read}\n{TXN}"), &read, TXN),
            Some(true),
            "合规形状必须放行，否则这一条会变成每轮必红"
        );
        // 缺陷形状：读被挪进事务内 ⇒ 必须判否
        assert_eq!(
            read_before_transaction(&format!("{TXN}\n{read}"), &read, TXN),
            Some(false),
            "读被挪到事务开始之后必须判否，不得读成放行"
        );
        // 输入坏了：任一 needle 缺失 ⇒ None（不得当成"没有违规"，也不得当成"顺序反了"）
        assert_eq!(read_before_transaction(TXN, &read, TXN), None);
        assert_eq!(read_before_transaction(&read, &read, TXN), None);
    }

    /// 形状锁（同族第二处，Phase 3 换源）：`sys_dept` 父子关系的读失败不得再被折成
    /// "这一行不存在"。改造前写的是 `if let Ok(Some(pid)) = …{ children… }`——
    /// `Err`（列形状不符）与 `NULL`（旧模型的根/孤儿行）走同一条"跳过"路径，
    /// 而这一段是**唯一不可逆点**且入口按 `sys_tenant > 0 || 映射 > 0` 判"已完成"：
    /// 按残缺父子图跑完 ⇒ 漏掉的部门永久留在旧 `tenant_id` 下，重启不自愈。
    ///
    /// 判据方向：`Err` 必须成为**中止**（`return Err`），`NULL` 仍是跳过（那是值不是故障）。
    ///
    /// b150 项 34 把裸 SQL 的解码收进 `common::raw_cell`（三态只实现一遍）之后，这一把的
    /// 正向锚点从"`let Ok(..) else { return Err }` 的字面量"换成"接线走单源 **且** 结局仍是
    /// 中止"。**这不是放松**：旧的折叠形态照旧判红，新增的是"退回本文件手写解码"也必须红——
    /// 只判字面量的锁在换实现那天会静默失效（前言 ⑮「写了没接线=没写」在判据侧的镜像）。
    #[test]
    fn phase3_bfs_read_errors_abort_instead_of_dropping_rows() {
        let src = tenant_prod_view();
        // 拆段拼接：被禁形态不在本行源码里连续出现——生产视图已把测试模块截掉，
        // 这是第二层保险（口径若被放宽回"整份文件"，负向锁仍不会自指）。
        let banned = concat!(
            "if let Ok(Some(pid)) = row.try_get::<",
            r#"Option<i64>>("", "parent_id")"#
        );
        assert!(
            !src.contains(banned),
            "parent_id 的 Err 又被折成\"跳过\"，换源会按残缺子树 remap 且重启不再修"
        );
        let required = phase3_parent_read();
        assert!(
            src.contains(&required),
            "parent_id 的解码必须经 `common::raw_cell` 单源；退回本文件手写 `try_get` \
             等于给同一句纪律长出第二个严格度"
        );
        // 接上单源 ≠ 修好：`raw_cell` 返回 `Result`，调用点照样能把它折掉。
        // 判据取读点所在**那一句**的三项形状，而不是"文件里提过 map_err"：正向 needle 的作用域
        // 比被测那一支大就等于没测那一支（前言 ㉔ 的同族新断面）。三项各自可判红、互相顶不了，
        // 由 `parent_read_site_legs_are_falsifiable_by_synthetic_fixtures` 逐条证（含 ⑥ 那枚空洞）。
        let site = parent_read_site(&src, &required)
            .expect("上一条断言已保证该形态在生产视图里；这里取不到说明判据自己坏了");
        assert_eq!(
            site.next.as_deref(),
            Some("map_err"),
            "读点的 `Err` 必须就地映射成中止（左侧是实测的后随方法）：`ok`/`unwrap_or`/`map_or` \
             都是把故障读成\"没有这一行\"；`None` 说明结果先绑给了中间变量、`Err` 分支写在别处——\
             那条路径这条判据看不见，所以宁可判红也不要放宽成\"文件里提过 map_err\""
        );
        assert!(
            site.ends_with_try,
            "读点所在语句必须以 `?` 结束（把 Err 真的抛出去）；实测句末不是 `?` ⇒ 结果被就地消化"
        );
        assert!(
            site.folds.is_empty(),
            "这一句里出现折叠方法 {:?} ⇒ `Err` 又被读成\"没有这一行\"，换源会按残缺子树 remap",
            site.folds
        );
        // 中止必须真的发生在**写之前**：BFS 建图排在 `db.begin()` 之前，
        // 而"跳过根部门"那一条在事务内——它现在必须是 return Err（未提交即整体回滚）。
        // 位置比较走 `read_before_transaction` 而不再就地 `bfs_at < txn_at`：两处 `unwrap_or(usize::MAX)`
        // 让"needle 取不到"与"顺序对"在比较式里长得一样（缺一个就是 `MAX < MAX` ⇒ 恒假，
        // 或 `0 < MAX` ⇒ 恒真），而断言照常绿。取不到必须由 `None` 单独说一件事。
        assert_eq!(
            read_before_transaction(&src, &required, "let txn = db.begin().await?;"),
            Some(true),
            "父子图读取必须排在事务开始之前（否则中止时已写入的行留在未回滚状态）；\
             两个 needle 任一个取不到都是 `None`，同样判红——不得读成放行"
        );
        assert_eq!(
            src.matches("Phase 3 换源中止").count(),
            5,
            "五处必中止读取各有一条点名文案（建图行的 `dept_id` / 建图行的 `parent_id` / \
             默认套餐行 / 根部门行的 `dept_id` / 根部门行的 `status`），少一处说明某一处又退回 \
             `continue`；多一处说明判据把自己读了进来（本断言只读生产视图，\
             见 `tenant_prod_view_cuts_at_the_test_module`）"
        );
        // 计数之外还必须有"五条文案互不相同"这一条：否则"某一处退回 `continue`（少一条）"
        // 可以被"另一处复制了一份文案"（多一条）在总数上完全抵消（㉗：总数相同而成员换了，
        // 在总数口径下读起来像零漂移）。取每条含文案的那一行去重，必须是同样五个。
        let distinct: std::collections::BTreeSet<&str> = src
            .lines()
            .filter(|line| line.contains("Phase 3 换源中止"))
            .map(str::trim)
            .collect();
        assert_eq!(
            distinct.len(),
            5,
            "五条中止文案必须逐条自足且互不相同（各自点名哪一列读不出来），实得 {distinct:?}"
        );
    }
}
