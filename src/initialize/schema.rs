// stepby-axum/src/initialize/schema.rs

use sea_orm::{ConnectionTrait, DatabaseBackend, DatabaseConnection, Statement};

/// 零配置/本地路径引导：`database.url` 为 `sqlite://` 或 `sqlite:`（opaque，b308）时，
/// 解析出库文件父目录并幂等自建。
///
/// 统一覆盖两类场景：① from_env_only 的零配置默认（`sqlite://./data/stepby.db?mode=rwc`）；
/// ② 有 config.toml 但 SQLite 路径父目录尚未创建的存量/新部署。查询串（`?` 起）截除后取
/// parent；非 sqlite 前缀 / 无 parent / 建目录失败一律静默跳过（后续真实 IO 会报确切错误）。
pub(crate) fn ensure_sqlite_parent_dir(url: &str) {
    // 双前缀判定：`sqlite://` 与 opaque `sqlite:`（Windows 绝对路径只能走后者，
    // 见 repository/test_support.rs::migrated_db 注释）——与 DbType::from_url 同形状。
    // 非 sqlite 前缀保持早退（不得把 mysql:// 等整串误当路径建目录）。
    let Some(path) = url
        .strip_prefix("sqlite://")
        .or_else(|| url.strip_prefix("sqlite:"))
    else {
        return;
    };
    let file_part = path.split('?').next().unwrap_or(path);
    let Some(parent) = std::path::Path::new(file_part).parent() else {
        return;
    };
    if let Err(e) = std::fs::create_dir_all(parent) {
        tracing::debug!("SQLite 父目录 {parent:?} 创建失败（不阻断，交由 init 报真实错误）: {e}");
    }
}

/// 共享态存储三表兜底（存量库不跑 Migrator::up，等价迁移 `m20261001_000001_shared_store`）。
///
/// 列定义与迁移**完全一致**（两处必须同步维护）：
/// - `sys_shared_kv`：S2 一次性/短期态（键值 + 可空过期时间戳 UTC 秒）；
/// - `sys_shared_lock`：调度锁（单语句 CAS）；
/// - `sys_token_revocation`：S1 吊销权威层（blacklist + 历史 SSO AT 阻断，source 区分）。
///
/// 共享态存储**三表纯 DDL**（不含 AI 配置种子等衍生兜底）：sys_shared_kv /
/// sys_shared_lock / sys_token_revocation + 两个 GC 扫描索引。
/// 单独抽出供 `shared_store::local_store` 测试复用——测试库建表与生产兜底
/// **同一 DDL 源**，杜绝测试脚手架与生产 schema 漂移。幂等，可重复执行。
pub(crate) async fn create_shared_store_tables(db: &DatabaseConnection) -> anyhow::Result<()> {
    let backend = db.get_database_backend();
    // 主键为 VARCHAR：SQLite/MySQL 直接 PRIMARY KEY；PG VARCHAR PK 通用，无需自增列
    for ddl in [
        "CREATE TABLE IF NOT EXISTS sys_shared_kv (
            kv_key VARCHAR(255) NOT NULL PRIMARY KEY,
            kv_value TEXT NOT NULL,
            expire_at BIGINT NULL
        )",
        "CREATE TABLE IF NOT EXISTS sys_shared_lock (
            lock_key VARCHAR(255) NOT NULL PRIMARY KEY,
            lock_token VARCHAR(64) NOT NULL,
            expire_at BIGINT NOT NULL
        )",
        "CREATE TABLE IF NOT EXISTS sys_token_revocation (
            token_hash VARCHAR(128) NOT NULL PRIMARY KEY,
            expire_at BIGINT NOT NULL,
            source VARCHAR(32) NOT NULL DEFAULT 'logout'
        )",
    ] {
        db.execute_raw(Statement::from_string(backend, ddl.to_string()))
            .await?;
    }
    // 过期行 GC 扫描索引（与迁移同名；MySQL 方言差异由 ensure_tenant_index 收口）
    ensure_tenant_index(
        db,
        "sys_shared_kv",
        "idx_sys_shared_kv_expire_at",
        "expire_at",
        false,
    )
    .await?;
    ensure_tenant_index(
        db,
        "sys_token_revocation",
        "idx_sys_token_revocation_expire_at",
        "expire_at",
        false,
    )
    .await?;
    tracing::info!(
        "共享态存储三表已就绪（sys_shared_kv / sys_shared_lock / sys_token_revocation）"
    );
    Ok(())
}

/// 共享态存储三表 + AI 助手表/种子的启动幂等兜底（完整形态）。
///
/// `CREATE TABLE IF NOT EXISTS` 三方言均合法；索引经 `ensure_tenant_index`（内部委托
/// `migration::ensure_index_ddl`：按方言探测存在性、必要时 SAVEPOINT 隔离）三方言同一条
/// 路径补齐。全部幂等，重复执行无副作用。
pub(crate) async fn ensure_shared_store_tables(db: &DatabaseConnection) -> anyhow::Result<()> {
    let backend = db.get_database_backend();
    create_shared_store_tables(db).await?;

    // ===== AI 助手（AI-01/AI-02，§5.39）：ai_chat_history 表 + sys.ai.* 配置种子兜底 =====
    // 与 m20261006_000001 迁移同源（pub fn 单一事实源）；存量库启动不跑 Migrator 时由本段兜底。
    migration::migrations::m20261006_000001_ai_config_and_history::init_ai_config_and_history(db)
        .await?;
    // 批 699（R6-Q）：NL2SQL 日配额四热键种子兜底（默认空串跟随 config.toml [ai]），
    // 与迁移 m20270101_000003 共用 `seed_ai_quota_config_keys`（单一事实源；幂等不覆盖已改值）。
    migration::migrations::m20270101_000003_ai_quota_config_keys::seed_ai_quota_config_keys(db)
        .await?;
    // 批 700（R6-U）：NL2SQL 语义层配置表（固定 id=1 单行，四列可空 TEXT 承载长文本）
    // + 幂等种子行，与迁移 m20270101_000004 共用 `ensure_ai_semantic_config_table`
    // （单一事实源；不覆盖管理员已改值；不占用 sys_config 的 varchar(255)）。
    migration::migrations::m20270101_000004_ai_semantic_config::ensure_ai_semantic_config_table(db)
        .await?;
    // 批 698（R6-S1）：存量库 `sys.ai.allowed_tables` 旧默认（含 sys_config/sys_tenant）
    // 收紧为新 10 表默认——只精确匹配旧默认值，管理员自定义值不动；与迁移
    // m20270101_000002 共用 `tighten_ai_allowed_tables_default`（单一事实源）。
    migration::migrations::m20270101_000002_ai_allowed_tables_tighten::tighten_ai_allowed_tables_default(db)
        .await?;
    // §5.57 token 观测列兜底（等价迁移 m20261006_000003）：存量库 ai_chat_history
    // 幂等补三列（逐列 has_column 探测后 ALTER，真失败硬上抛——见下方 R-11 注释）。
    // ⚠️ 必须在 init_ai_config_and_history **之后**执行：极老存量库的 ai_chat_history
    // 由上一行刚建出（m20261006_000001 同源 DDL 不含 token 列）；若提前执行（如放在
    // 更早的 ensure_data_rule_tables 里）表尚未创建、ALTER 报错被吞 ⇒ 回填成死代码
    // （schema 等价性总锁实测发现）。
    for col in ["prompt_tokens", "completion_tokens", "total_tokens"] {
        // R-11 同族收口：列补建改为「先探测后 ALTER + 硬失败」。旧写法无条件执行再
        // debug 级吞错，真失败（类型/权限/方言差异）与「列已存在」混成一条 debug，
        // 事后只能靠 token 回填变死代码反推（本文件 §5.57 注释记过一次）。
        if sso_has_column(db, "ai_chat_history", col).await? {
            continue;
        }
        let ddl = format!("ALTER TABLE ai_chat_history ADD COLUMN {col} BIGINT NULL");
        db.execute_raw(Statement::from_string(backend, ddl)).await?;
    }
    // 批 701（R6-X1）：AI 多轮会话归属列兜底（与迁移 m20270101_000005 共用
    // `ensure_ai_chat_conversation_column`；存量库不跑 Migrator 时由本段补列，默认空串 =
    // 单轮模式，旧行为不变）。必须排在 init_ai_config_and_history 之后（表刚被建出的场景）。
    migration::migrations::m20270101_000005_ai_chat_conversation::ensure_ai_chat_conversation_column(
        db,
    )
    .await?;
    tracing::info!(
        "AI 助手：ai_chat_history 表与 sys.ai.* 配置种子已就绪（幂等，管理页可改热生效）"
    );
    Ok(())
}

/// 幂等确保 `sys_user` 含 `password_version` 列（S1 密码版本号权威层；与
/// `ensure_user_tenant_id_column` 同范式：表存在检查 + 列存在检查 + ALTER 补列）。
/// `ALTER TABLE sys_user ADD COLUMN ... BIGINT NOT NULL DEFAULT 0` 三方言语法通用。
/// 缺此兜底时：存量库实体 SELECT 带 password_version ⇒ 登录/改密链路 500。
pub(crate) async fn ensure_user_password_version_column(
    db: &DatabaseConnection,
) -> anyhow::Result<()> {
    if !sso_table_exists(db, "sys_user").await? {
        return Ok(());
    }
    if sso_has_column(db, "sys_user", "password_version").await? {
        return Ok(());
    }
    db.execute_raw(Statement::from_string(
        db.get_database_backend(),
        "ALTER TABLE sys_user ADD COLUMN password_version BIGINT NOT NULL DEFAULT 0".to_string(),
    ))
    .await?;
    tracing::info!("sys_user.password_version 列已补建（存量库兜底）");
    Ok(())
}

/// B4 强制首登改密兜底（等价迁移 `m20261004_000003_force_pwd_change`，幂等）：
/// 1. `sys_user.must_change_pwd CHAR(1) DEFAULT '0'`——列不存在时补建，**仅本次建列时**
///    回填 admin 标记（存量库重跑不误标已改密用户）；
/// 2. `sys_config` 强改开关种子 `sys.user.forceFirstLoginChangePwd='false'`
///    （幂等 INSERT，不 UPDATE——尊重管理员已改值）。
pub(crate) async fn ensure_user_must_change_pwd_column(
    db: &DatabaseConnection,
) -> anyhow::Result<()> {
    if !sso_table_exists(db, "sys_user").await? {
        return Ok(());
    }
    let newly_added = !sso_has_column(db, "sys_user", "must_change_pwd").await?;
    if newly_added {
        db.execute_raw(Statement::from_string(
            db.get_database_backend(),
            "ALTER TABLE sys_user ADD COLUMN must_change_pwd CHAR(1) DEFAULT '0'".to_string(),
        ))
        .await?;
        db.execute_raw(Statement::from_string(
            db.get_database_backend(),
            "UPDATE sys_user SET must_change_pwd = '1' WHERE user_id = 1 AND must_change_pwd = '0'"
                .to_string(),
        ))
        .await?;
        tracing::info!("sys_user.must_change_pwd 列已补建并标记 admin（B4 存量库兜底）");
    }
    if sso_table_exists(db, "sys_config").await? {
        let now = flow_now(db);
        flow_insert(
            db,
            &format!(
                "sys_config (config_id, config_name, config_key, config_value, config_type, create_by, create_time, remark) VALUES \
                (9010, '用户首登强制改密开关', 'sys.user.forceFirstLoginChangePwd', 'false', 'Y', 'admin', {now}, '开启后初始密码/过期密码用户登录时被强制引导改密')"
            ),
        )
        .await?;
    }
    Ok(())
}

/// 口令有效期与服务端强改密闸门兜底（等价迁移 `m20261022_000001_pwd_expire_policy`，幂等）：
/// 1. `sys_user.pwd_update_time`（DATETIME NULL）缺列时补建，**仅本次建列时**回填存量口令年龄
///    （先取 `create_time` 代理，仍 NULL 的取建列时刻）——存量库重跑不得反复回填；
/// 2. `sys_config` 两键种子 `sys.user.pwdExpireDays='0'` / `sys.user.pwdChangeGate='off'`
///    （幂等 INSERT，不 UPDATE——尊重管理员已改值）。
///
/// 种子体与回填体一律取 `migration::…::config_bodies/backfill_bodies`（**同一份文本**），
/// 本函数只负责方言差异与幂等探测——抄第二份就必然漂移。
pub(crate) async fn ensure_user_pwd_expire_policy(db: &DatabaseConnection) -> anyhow::Result<()> {
    use migration::migrations::m20261022_000001_pwd_expire_policy as pwd_expire;

    if !sso_table_exists(db, "sys_user").await? {
        return Ok(());
    }
    let backend = db.get_database_backend();
    if !sso_has_column(db, "sys_user", "pwd_update_time").await? {
        // 方言差异只在这一处：PG 没有 `DATETIME` 这个类型名（MySQL/SQLite 有）。
        // 写进 `schema_equivalence_lock` 的列指纹由 `normalize_col_type` 折叠成 DATETIME
        // （`DATETIME ↔ TIMESTAMP` 同族，见该函数注释），所以这里换名不破坏等价性判据。
        let ty = match backend {
            DatabaseBackend::Postgres => "TIMESTAMP",
            _ => "DATETIME",
        };
        db.execute_raw(Statement::from_string(
            backend,
            format!("ALTER TABLE sys_user ADD COLUMN pwd_update_time {ty}"),
        ))
        .await?;
        let now = flow_now(db);
        for body in pwd_expire::backfill_bodies(&now) {
            db.execute_raw(Statement::from_string(backend, body))
                .await?;
        }
        tracing::info!(
            "sys_user.pwd_update_time 列已补建并回填存量口令年龄（批八十四 项 A 存量库兜底）"
        );
    }
    if sso_table_exists(db, "sys_config").await? {
        // 旧键名就地改名**必须排在种子之前**：两版键名共用 config_id=9011，
        // 而种子走 INSERT OR IGNORE —— 不先改名，新键那条会被静默忽略，
        // 参数面从此看不见这个能力（存量库走的是兜底路径，不跑 Migrator::up）。
        // 收敛逻辑与迁移侧**同一个函数**（含"新行已存在则搬值再删旧行"那一支——
        // 裸改名会撞 UNIQUE(tenant_id, config_key) 并把 initialize 打死，b84 实测事故）
        pwd_expire::rename_legacy_keys(db).await?;
        let now = flow_now(db);
        for body in pwd_expire::config_bodies(&now) {
            flow_insert(db, &body).await?;
        }
        // 说明文案归一（b84 seed_diff 实测的存量库缺口）：这两个键在存量库上由治理注册表
        // 兜底**先**建行（`ensure_governance_config_rows`，remark 是那句通用兜底文案），
        // 于是上面那条 INSERT OR IGNORE 被忽略 ⇒ 参数管理页里看不到
        // `off / deny_write / deny_all` 的档位语义——三档的区别只写在这句 remark 里，
        // 读不出说明就会配错，属真实能力缺口而不只是文案漂移。
        // ⚠️ 谓词限定"remark 仍是兜底文案"：管理员自己改过的说明**一律不动**。
        for (key, remark) in [
            (
                pwd_expire::PWD_EXPIRE_DAYS_CONFIG_KEY,
                pwd_expire::PWD_EXPIRE_DAYS_REMARK,
            ),
            (
                pwd_expire::PWD_CHANGE_GATE_CONFIG_KEY,
                pwd_expire::PWD_CHANGE_GATE_REMARK,
            ),
        ] {
            db.execute_raw(crate::common::sql_dialect::stmt(
                backend,
                "UPDATE sys_config SET remark = ? WHERE config_key = ? AND remark = ?",
                [
                    remark.into(),
                    key.into(),
                    governance::GOVERNANCE_BACKFILL_REMARK.into(),
                ],
            ))
            .await?;
        }
    }
    Ok(())
}

/// v5-N2 Phase 2（第一步）：幂等确保 `sys_user` 含 `tenant_id` 列（登录 JWT 的 tid
/// 数据源）。与 `ensure_user_country_code_column` 同源方案：表不存在跳过；列不存在
/// 则 `ALTER TABLE sys_user ADD COLUMN tenant_id BIGINT NOT NULL DEFAULT 0`。
pub(crate) async fn ensure_user_tenant_id_column(db: &DatabaseConnection) -> anyhow::Result<()> {
    if !sso_table_exists(db, "sys_user").await? {
        return Ok(());
    }
    if sso_has_column(db, "sys_user", "tenant_id").await? {
        tracing::info!("sys_user.tenant_id 列已存在，无需 ALTER");
        return Ok(());
    }
    db.execute_raw(Statement::from_string(
        db.get_database_backend(),
        "ALTER TABLE sys_user ADD COLUMN tenant_id BIGINT NOT NULL DEFAULT 0".to_string(),
    ))
    .await?;
    tracing::info!("sys_user.tenant_id 列已补建（v5-N2 Phase 2 存量库兜底）");
    Ok(())
}

/// 幂等确保 `sys_user` 表含 `country_code` 列（方案 D，G18：手机号多地区化向后兼容）
///
/// 实体新增 `country_code` 字段后，存量 SQLite / Postgres / MySQL 数据库若无该列，
/// 查询会因缺列报错。启动初始化时按当前数据库方言检测列是否存在：
/// - 表不存在则跳过（由 migration 负责建表，下次启动再补列）
/// - 列不存在则执行 `ALTER TABLE sys_user ADD COLUMN country_code VARCHAR(8)`
pub(crate) async fn ensure_user_country_code_column(db: &DatabaseConnection) -> anyhow::Result<()> {
    let backend = db.get_database_backend();

    // 1) 表是否存在（避免对尚未建表的空库误执行 ALTER）
    let table_exists = match backend {
        DatabaseBackend::Sqlite => {
            let rows = db
                .query_all_raw(Statement::from_string(
                    backend,
                    "SELECT name FROM sqlite_master WHERE type='table' AND name='sys_user'",
                ))
                .await?;
            !rows.is_empty()
        }
        DatabaseBackend::Postgres => {
            let rows = db
                .query_all_raw(Statement::from_string(
                    backend,
                    "SELECT 1 FROM information_schema.tables WHERE table_name='sys_user' AND table_schema=current_schema()",
                ))
                .await?;
            !rows.is_empty()
        }
        DatabaseBackend::MySql => {
            let rows = db
                .query_all_raw(Statement::from_string(
                    backend,
                    "SELECT 1 FROM information_schema.tables WHERE table_name='sys_user' AND table_schema=DATABASE()",
                ))
                .await?;
            !rows.is_empty()
        }
        backend => unreachable!("unknown backend: {backend:?}"),
    };

    if !table_exists {
        tracing::info!("sys_user 表尚未创建，跳过 country_code 列检查（由 migration 负责建表）");
        return Ok(());
    }

    // 2) 列是否存在
    let has_column = match backend {
        DatabaseBackend::Sqlite => {
            let rows = db
                .query_all_raw(Statement::from_string(
                    backend,
                    "PRAGMA table_info(sys_user)",
                ))
                .await?;
            // 走 `cell_text` 而不是裸折：列名读不出来时这里仍按"该列不存在"走（随后 ADD COLUMN
            // 若真撞已存在列会响亮失败），但通道会留一条 WARN + 计数，"探测坏了"与"列真的没有"
            // 在日志里分得开（`common::raw_cell` 的缺省档）。
            rows.iter().any(|row| {
                crate::common::raw_cell::cell_text(row, "name").eq_ignore_ascii_case("country_code")
            })
        }
        DatabaseBackend::Postgres => {
            let rows = db
                .query_all_raw(Statement::from_string(
                    backend,
                    "SELECT 1 FROM information_schema.columns WHERE table_name='sys_user' AND column_name='country_code' AND table_schema=current_schema() LIMIT 1",
                ))
                .await?;
            !rows.is_empty()
        }
        DatabaseBackend::MySql => {
            let rows = db
                .query_all_raw(Statement::from_string(
                    backend,
                    "SELECT 1 FROM information_schema.columns WHERE table_name='sys_user' AND column_name='country_code' AND table_schema=DATABASE() LIMIT 1",
                ))
                .await?;
            !rows.is_empty()
        }
        backend => unreachable!("unknown backend: {backend:?}"),
    };

    if !has_column {
        tracing::info!("sys_user 缺少 country_code 列，执行幂等 ALTER 添加");
        db.execute_raw(Statement::from_string(
            backend,
            "ALTER TABLE sys_user ADD COLUMN country_code VARCHAR(8)",
        ))
        .await?;
    } else {
        tracing::info!("sys_user.country_code 列已存在，无需 ALTER");
    }

    Ok(())
}

/// 幂等归一账号手机号的存量形态（等价迁移 `m20261201_000001_user_phone_canonicalize`）。
///
/// ## 为什么必须有这个兜底（而不是只写迁移）
///
/// 本仓架构约定：**存量库启动不跑 `Migrator::up`**（见 `run_migrator_if_fresh_db` 的三态判据）。
/// 迁移只服务全新库与部署动作；老部署里的脏数据只能靠启动期幂等兜底修。
/// 漏了这一步，`+8613800138000` 会永远躺在 `varchar(11)` 里，而
/// `country_code='86'` 的租户管理员**带手机号保存个人资料永远 400**。
///
/// ## 单一事实源
///
/// 语句只在迁移文件的
/// [`migration::migrations::m20261201_000001_user_phone_canonicalize::backfill_statements`]
/// 里定义，本函数逐条执行同一份——
/// 与 `initialize/ledger.rs` 的纪律一致（"漂移物理不可能"）。
///
/// ## 幂等与成本
///
/// 先跑一条廉价探针 `NEEDS_FIX_PROBE`：没有"显然该归一"的行就整段跳过。
/// 不能省这一步去无条件跑 19 条 UPDATE —— `sys_user` 的 `country_code`/`phonenumber`
/// 都没有索引，无条件跑就是每次启动 19 次全表扫。
pub(crate) async fn ensure_user_phone_canonicalized(db: &DatabaseConnection) -> anyhow::Result<()> {
    // 未建表（全新库由 migration 负责）⇒ 没事可做
    if !sso_table_exists(db, "sys_user").await? {
        return Ok(());
    }
    // `country_code` 列可能还不存在（它自己的兜底在本函数之前跑，但顺序不能假设）
    if !sso_has_column(db, "sys_user", "country_code").await? {
        return Ok(());
    }

    use migration::m20261201_000001_user_phone_canonicalize as mig;
    let backend = db.get_database_backend();

    // 探针走迁移侧的唯一实现（内部 `crate::probe_count`）：读不出来就上抛，
    // **不得折成 0**——那会把一次探测故障读成"没有要修的行"，修复静默跳过。
    if !mig::needs_backfill(db).await? {
        return Ok(());
    }

    let statements = mig::backfill_statements();
    for sql in &statements {
        db.execute_raw(Statement::from_string(backend, sql.clone()))
            .await?;
    }
    tracing::info!(
        statements = statements.len(),
        "账号手机号存量已归一（国内号码 + ISO 地区码，等价 m20261201_000001）"
    );
    Ok(())
}

/// 幂等确保 `sys_role` 含 `custom_sql` 列（等价迁移 m20260819_000005_add_role_custom_sql，
/// 自定义数据权限的白名单列条件片段）。
/// 缺此兜底时：极老存量库（该迁移之前）实体 SELECT 带 custom_sql ⇒ 角色
/// 列表/编辑/数据权限解析全链 500（schema 等价性总锁实测发现）。
pub(crate) async fn ensure_role_custom_sql_column(db: &DatabaseConnection) -> anyhow::Result<()> {
    if !sso_table_exists(db, "sys_role").await? {
        return Ok(());
    }
    if sso_has_column(db, "sys_role", "custom_sql").await? {
        return Ok(());
    }
    db.execute_raw(Statement::from_string(
        db.get_database_backend(),
        "ALTER TABLE sys_role ADD COLUMN custom_sql TEXT".to_string(),
    ))
    .await?;
    tracing::info!("sys_role.custom_sql 列已补建（存量库兜底，等价 m20260819_000005）");
    Ok(())
}

/// 幂等确保 `sys_task` 表含 `operator_id` 列（P0-2：taskProgress 定向推送目标 user_id）
///
/// 与 G18 `ensure_user_country_code_column` 同源方案：实体新增 `operator_id` 字段后，
/// 存量库若无该列，`/system/task/list` 等查询会因缺列报 500。启动初始化时按当前数据库方言
/// 检测列是否存在并幂等补列。m20260806_000002_add_task_operator_id 迁移负责全新库建表时带该列；
/// 此处兜底存量库（AppInitializer 启动不跑 Migrator::up，避免对已有种子数据重跑 seed 导致主键冲突）。
pub(crate) async fn ensure_task_operator_id_column(db: &DatabaseConnection) -> anyhow::Result<()> {
    let backend = db.get_database_backend();

    // 1) 表是否存在（避免对尚未建表的空库误执行 ALTER）
    let table_exists = match backend {
        DatabaseBackend::Sqlite => {
            let rows = db
                .query_all_raw(Statement::from_string(
                    backend,
                    "SELECT name FROM sqlite_master WHERE type='table' AND name='sys_task'",
                ))
                .await?;
            !rows.is_empty()
        }
        DatabaseBackend::Postgres => {
            let rows = db
                .query_all_raw(Statement::from_string(
                    backend,
                    "SELECT 1 FROM information_schema.tables WHERE table_name='sys_task' AND table_schema=current_schema()",
                ))
                .await?;
            !rows.is_empty()
        }
        DatabaseBackend::MySql => {
            let rows = db
                .query_all_raw(Statement::from_string(
                    backend,
                    "SELECT 1 FROM information_schema.tables WHERE table_name='sys_task' AND table_schema=DATABASE()",
                ))
                .await?;
            !rows.is_empty()
        }
        backend => unreachable!("unknown backend: {backend:?}"),
    };

    if !table_exists {
        tracing::info!("sys_task 表尚未创建，跳过 operator_id 列检查（由 migration 负责建表）");
        return Ok(());
    }

    // 2) 列是否存在
    let has_column = match backend {
        DatabaseBackend::Sqlite => {
            let rows = db
                .query_all_raw(Statement::from_string(
                    backend,
                    "PRAGMA table_info(sys_task)",
                ))
                .await?;
            rows.iter().any(|row| {
                crate::common::raw_cell::cell_text(row, "name").eq_ignore_ascii_case("operator_id")
            })
        }
        DatabaseBackend::Postgres => {
            let rows = db
                .query_all_raw(Statement::from_string(
                    backend,
                    "SELECT 1 FROM information_schema.columns WHERE table_name='sys_task' AND column_name='operator_id' AND table_schema=current_schema() LIMIT 1",
                ))
                .await?;
            !rows.is_empty()
        }
        DatabaseBackend::MySql => {
            let rows = db
                .query_all_raw(Statement::from_string(
                    backend,
                    "SELECT 1 FROM information_schema.columns WHERE table_name='sys_task' AND column_name='operator_id' AND table_schema=DATABASE() LIMIT 1",
                ))
                .await?;
            !rows.is_empty()
        }
        backend => unreachable!("unknown backend: {backend:?}"),
    };

    if !has_column {
        tracing::info!("sys_task 缺少 operator_id 列，执行幂等 ALTER 添加");
        db.execute_raw(Statement::from_string(
            backend,
            "ALTER TABLE sys_task ADD COLUMN operator_id BIGINT",
        ))
        .await?;
    } else {
        tracing::info!("sys_task.operator_id 列已存在，无需 ALTER");
    }

    Ok(())
}

/// 幂等确保 `sys_oper_log` 表含 `oper_diff` 列（Tier-S #2：字段级审计 diff）
///
/// 与 `ensure_task_operator_id_column` 同源方案：实体新增 `oper_diff` 字段后，存量库若无该列，
/// 操作日志的查询（SeaORM 显式列名 SELECT）与写入都会因缺列报错。m20260822_000001_oper_log_diff
/// 迁移负责全新库建表时带该列；此处兜底存量库（AppInitializer 启动不跑 Migrator::up）。
/// `ALTER TABLE ... ADD COLUMN oper_diff TEXT` 语法在 SQLite/MySQL/PostgreSQL 三方言下均合法。
pub(crate) async fn ensure_oper_log_diff_column(db: &DatabaseConnection) -> anyhow::Result<()> {
    let backend = db.get_database_backend();

    // 1) 表是否存在（避免对尚未建表的空库误执行 ALTER）
    let table_exists = match backend {
        DatabaseBackend::Sqlite => {
            let rows = db
                .query_all_raw(Statement::from_string(
                    backend,
                    "SELECT name FROM sqlite_master WHERE type='table' AND name='sys_oper_log'",
                ))
                .await?;
            !rows.is_empty()
        }
        DatabaseBackend::Postgres => {
            let rows = db
                .query_all_raw(Statement::from_string(
                    backend,
                    "SELECT 1 FROM information_schema.tables WHERE table_name='sys_oper_log' AND table_schema=current_schema()",
                ))
                .await?;
            !rows.is_empty()
        }
        DatabaseBackend::MySql => {
            let rows = db
                .query_all_raw(Statement::from_string(
                    backend,
                    "SELECT 1 FROM information_schema.tables WHERE table_name='sys_oper_log' AND table_schema=DATABASE()",
                ))
                .await?;
            !rows.is_empty()
        }
        backend => unreachable!("unknown backend: {backend:?}"),
    };

    if !table_exists {
        tracing::info!("sys_oper_log 表尚未创建，跳过 oper_diff 列检查（由 migration 负责建表）");
        return Ok(());
    }

    // 2) 列是否存在
    let has_column = match backend {
        DatabaseBackend::Sqlite => {
            let rows = db
                .query_all_raw(Statement::from_string(
                    backend,
                    "PRAGMA table_info(sys_oper_log)",
                ))
                .await?;
            rows.iter().any(|row| {
                crate::common::raw_cell::cell_text(row, "name").eq_ignore_ascii_case("oper_diff")
            })
        }
        DatabaseBackend::Postgres => {
            let rows = db
                .query_all_raw(Statement::from_string(
                    backend,
                    "SELECT 1 FROM information_schema.columns WHERE table_name='sys_oper_log' AND column_name='oper_diff' AND table_schema=current_schema() LIMIT 1",
                ))
                .await?;
            !rows.is_empty()
        }
        DatabaseBackend::MySql => {
            let rows = db
                .query_all_raw(Statement::from_string(
                    backend,
                    "SELECT 1 FROM information_schema.columns WHERE table_name='sys_oper_log' AND column_name='oper_diff' AND table_schema=DATABASE() LIMIT 1",
                ))
                .await?;
            !rows.is_empty()
        }
        backend => unreachable!("unknown backend: {backend:?}"),
    };

    if !has_column {
        tracing::info!("sys_oper_log 缺少 oper_diff 列，执行幂等 ALTER 添加");
        db.execute_raw(Statement::from_string(
            backend,
            "ALTER TABLE sys_oper_log ADD COLUMN oper_diff TEXT",
        ))
        .await?;
    } else {
        tracing::info!("sys_oper_log.oper_diff 列已存在，无需 ALTER");
    }

    Ok(())
}

/// b349：幂等确保 `sys_oper_log` 含 `user_agent` 列（等价迁移
/// `m20261126_000002_oper_log_user_agent`；存量库 AppInitializer 不跑 Migrator::up，
/// 缺列会让实体新增的 user_agent 字段在查询/写入时报错）。与
/// [`ensure_oper_log_diff_column`] 同源方案，VARCHAR(512) 与前端错误表 UA 口径一致。
pub(crate) async fn ensure_oper_log_user_agent_column(
    db: &DatabaseConnection,
) -> anyhow::Result<()> {
    let backend = db.get_database_backend();
    let table_exists = match backend {
        DatabaseBackend::Sqlite => {
            let rows = db
                .query_all_raw(Statement::from_string(
                    backend,
                    "SELECT name FROM sqlite_master WHERE type='table' AND name='sys_oper_log'",
                ))
                .await?;
            !rows.is_empty()
        }
        DatabaseBackend::Postgres => {
            let rows = db
                .query_all_raw(Statement::from_string(
                    backend,
                    "SELECT 1 FROM information_schema.tables WHERE table_name='sys_oper_log' AND table_schema=current_schema()",
                ))
                .await?;
            !rows.is_empty()
        }
        DatabaseBackend::MySql => {
            let rows = db
                .query_all_raw(Statement::from_string(
                    backend,
                    "SELECT 1 FROM information_schema.tables WHERE table_name='sys_oper_log' AND table_schema=DATABASE()",
                ))
                .await?;
            !rows.is_empty()
        }
        backend => unreachable!("unknown backend: {backend:?}"),
    };
    if !table_exists {
        tracing::info!("sys_oper_log 表尚未创建，跳过 user_agent 列检查（由 migration 负责建表）");
        return Ok(());
    }
    let has_column = match backend {
        DatabaseBackend::Sqlite => {
            let rows = db
                .query_all_raw(Statement::from_string(
                    backend,
                    "PRAGMA table_info(sys_oper_log)",
                ))
                .await?;
            rows.iter().any(|row| {
                crate::common::raw_cell::cell_text(row, "name").eq_ignore_ascii_case("user_agent")
            })
        }
        DatabaseBackend::Postgres => {
            let rows = db
                .query_all_raw(Statement::from_string(
                    backend,
                    "SELECT 1 FROM information_schema.columns WHERE table_name='sys_oper_log' AND column_name='user_agent' AND table_schema=current_schema() LIMIT 1",
                ))
                .await?;
            !rows.is_empty()
        }
        DatabaseBackend::MySql => {
            let rows = db
                .query_all_raw(Statement::from_string(
                    backend,
                    "SELECT 1 FROM information_schema.columns WHERE table_name='sys_oper_log' AND column_name='user_agent' AND table_schema=DATABASE() LIMIT 1",
                ))
                .await?;
            !rows.is_empty()
        }
        backend => unreachable!("unknown backend: {backend:?}"),
    };
    if !has_column {
        tracing::info!("sys_oper_log 缺少 user_agent 列，执行幂等 ALTER 添加");
        db.execute_raw(Statement::from_string(
            backend,
            "ALTER TABLE sys_oper_log ADD COLUMN user_agent VARCHAR(512) DEFAULT NULL",
        ))
        .await?;
    } else {
        tracing::info!("sys_oper_log.user_agent 列已存在，无需 ALTER");
    }
    Ok(())
}

/// b374：排序号存量值钳回产品口径 0..=999（等价迁移
/// `m20261129_000001_order_num_clamp`；存量库 AppInitializer 不跑 Migrator::up）。
///
/// 为何必须有本兜底：排序号入口的**写侧**收紧到 999 之后（b373/b374），存量库历史
/// 写入的超界值（旧接口能存任意 i32；租户的 order_num 落根部门 sys_dept）会让
/// "编辑存量行"变成死局——表单回显 5000 → 原样提交 → 被新判据 400 拒绝。SQL 与
/// 迁移共用同一份 `CLAMP_TABLES`（单一事实源，定义在迁移文件内），只 UPDATE 越界行 ⇒ 天然幂等，
/// 每次启动执行零伤害。
///
/// 与 [`ensure_oper_log_user_agent_column`] 的"先探测再 ALTER"不同：这里是数据
/// 归一而非建列，越界行不存在时 UPDATE 命中 0 行即 Ok；缺表探测在
/// `clamp_order_nums` 内部完成（最小 harness 库没有后纪元表时逐表跳过）。
pub(crate) async fn ensure_order_num_clamped(db: &DatabaseConnection) -> anyhow::Result<()> {
    migration::migrations::m20261129_000001_order_num_clamp::clamp_order_nums(db).await?;
    Ok(())
}

/// 幂等确保 DP-01 数据权限规则两表存在（§5.53，等价迁移 `m20261006_000002`）
///
/// 为何必须有本兜底：embedded/存量库按架构约定**不跑 `Migrator::up`**，而规则引擎
/// 管理端（/system/dataRule）与求值入口已接线——缺此兜底则存量库访问规则页/带规则
/// 查询全链路 `no such table: sys_data_rule`（500）。
///
/// 幂等：`CREATE TABLE IF NOT EXISTS` 三方言合法；菜单走 INSERT OR IGNORE/等价子句。
pub(crate) async fn ensure_data_rule_tables(db: &DatabaseConnection) -> anyhow::Result<()> {
    let backend = db.get_database_backend();
    let pk = match backend {
        DatabaseBackend::Sqlite => "rule_id INTEGER PRIMARY KEY AUTOINCREMENT",
        DatabaseBackend::MySql => "rule_id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY",
        DatabaseBackend::Postgres => "rule_id BIGSERIAL PRIMARY KEY",
        backend => unreachable!("unknown backend: {backend:?}"),
    };
    let create_rule = format!(
        "CREATE TABLE IF NOT EXISTS sys_data_rule (
            {pk},
            rule_name VARCHAR(64) NOT NULL,
            table_name VARCHAR(64) NOT NULL,
            field_name VARCHAR(64) NOT NULL,
            op VARCHAR(8) NOT NULL,
            value_type VARCHAR(24) NOT NULL,
            rule_value VARCHAR(255) NULL,
            status VARCHAR(1) NOT NULL DEFAULT '0',
            del_flag VARCHAR(1) NOT NULL DEFAULT '0',
            tenant_id BIGINT NOT NULL DEFAULT 0,
            create_by VARCHAR(64) NULL,
            create_time {ts} NULL,
            update_by VARCHAR(64) NULL,
            update_time {ts} NULL,
            remark VARCHAR(255) NULL
        )",
        ts = "DATETIME"
    );
    db.execute_raw(Statement::from_string(backend, create_rule))
        .await?;
    db.execute_raw(Statement::from_string(
        backend,
        "CREATE TABLE IF NOT EXISTS sys_role_data_rule (
            role_id BIGINT NOT NULL,
            rule_id BIGINT NOT NULL,
            PRIMARY KEY (role_id, rule_id)
        )"
        .to_string(),
    ))
    .await?;

    // 菜单幂等种子（与迁移 m20261006_000002 等价口径）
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
    let menu_rows = format!(
        "(4117, '数据权限规则', 1, 15, 'dataRule', 'system/dataRule/index', '', '', '1', '0', 'C', '0', '0', 'system:dataRule:list', 'rule', 'admin', {now_expr}, 'DP-01 结构化数据权限规则', '0'), \
         (4118, '规则新增', 4117, 1, '#', '', '', '', '1', '0', 'F', '0', '0', 'system:dataRule:add', '#', 'admin', {now_expr}, '', '0'), \
         (4119, '规则编辑', 4117, 2, '#', '', '', '', '1', '0', 'F', '0', '0', 'system:dataRule:edit', '#', 'admin', {now_expr}, '', '0'), \
         (4122, '规则删除', 4117, 3, '#', '', '', '', '1', '0', 'F', '0', '0', 'system:dataRule:remove', '#', 'admin', {now_expr}, '', '0')"
    );
    db.execute_raw(Statement::from_string(
        backend,
        format!("{insert_prefix}{menu_cols} VALUES {menu_rows}{insert_suffix}"),
    ))
    .await?;
    // 注：ai_chat_history 的 §5.57 token 观测列回填已移至 ensure_shared_store_tables
    // （init_ai_config_and_history 之后）——本函数在编排中先于该表创建执行，
    // 放在这里时 ALTER 必然报 no such table 且被吞掉（死代码，总锁实测发现）。
    tracing::info!("data_rule 表/菜单已就绪（幂等确保完成）");
    Ok(())
}

/// 幂等确保 `sys_pat` 表存在（Tier-S #3：个人访问令牌）
///
/// `CREATE TABLE IF NOT EXISTS` 在 SQLite/PostgreSQL/MySQL 三方言下均合法且幂等。
/// 索引创建：三方言统一经 `migration::ensure_index_ddl` 先探测后建（MySQL 8.0 既没有
/// `CREATE INDEX IF NOT EXISTS` 子句、也不会"交由 migration 补齐"——存量库不跑 Migrator）。
/// 主键 `pat_id` 用 VARCHAR 由应用生成 uuid，规避自增列跨方言差异。
pub(crate) async fn ensure_sys_pat_table(db: &DatabaseConnection) -> anyhow::Result<()> {
    let backend = db.get_database_backend();
    let dt = match backend {
        DatabaseBackend::Postgres => "TIMESTAMP",
        _ => "DATETIME",
    };
    let create_sql = format!(
        "CREATE TABLE IF NOT EXISTS sys_pat (
            pat_id       VARCHAR(64) NOT NULL PRIMARY KEY,
            user_id      BIGINT NOT NULL,
            name         VARCHAR(100) NOT NULL,
            token_hash   VARCHAR(64) NOT NULL,
            token_prefix VARCHAR(24) NOT NULL,
            scopes       TEXT NOT NULL,
            status       VARCHAR(1) NOT NULL DEFAULT '0',
            expires_at   {dt} NULL,
            last_used_at {dt} NULL,
            create_by    VARCHAR(64) DEFAULT '',
            create_time  {dt} NULL,
            update_time  {dt} NULL
        )"
    );
    db.execute_raw(Statement::from_string(backend, create_sql))
        .await?;

    for ddl in [
        "CREATE UNIQUE INDEX uk_sys_pat_token_hash ON sys_pat(token_hash)",
        "CREATE INDEX idx_sys_pat_user_id ON sys_pat(user_id)",
    ] {
        // 经 ensure_index_ddl 先探测再建：MySQL 无 IF NOT EXISTS 子句（1064），
        // 旧写法"MySQL 整段跳过"在存量库=索引永不补齐（R-12）
        migration::ensure_index_ddl(db, ddl).await?;
    }

    tracing::info!("sys_pat 表已就绪（幂等确保完成）");
    Ok(())
}

/// 台账（能力位 `auth.webauthn`，存量库兜底，等价迁移 `m20260927_000002`）：
/// WebAuthn / Passkey 凭据表 `sys_user_credential`。
///
/// 为何必须有本兜底：embedded/存量库按架构约定**不跑 `Migrator::up`**，而实体已声明该表
/// ⇒ 缺此兜底则凭据查询/写入全链报 `no such table: sys_user_credential`（500），
/// 能力位开启后自助绑定与 passkey 登录不可用（假功能）。
///
/// 幂等：`CREATE TABLE IF NOT EXISTS` 三方言均合法；主键按方言声明自增（SQLite
/// `INTEGER PRIMARY KEY AUTOINCREMENT` / MySQL `BIGINT AUTO_INCREMENT` / PG `BIGSERIAL`）。
/// 索引：三方言统一经 `migration::ensure_index_ddl`（此前「MySQL 跳过」让只靠兜底段
/// 建表的 MySQL 库长期没有 credential_id 唯一约束——批七十七 R-12 已修）。
pub(crate) async fn ensure_sys_user_credential_table(
    db: &DatabaseConnection,
) -> anyhow::Result<()> {
    let backend = db.get_database_backend();
    let pk = match backend {
        DatabaseBackend::Sqlite => "cred_id INTEGER PRIMARY KEY AUTOINCREMENT",
        DatabaseBackend::MySql => "cred_id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY",
        DatabaseBackend::Postgres => "cred_id BIGSERIAL PRIMARY KEY",
        backend => unreachable!("unknown backend: {backend:?}"),
    };
    let dt = match backend {
        DatabaseBackend::Postgres => "TIMESTAMP",
        _ => "DATETIME",
    };
    let create_sql = format!(
        "CREATE TABLE IF NOT EXISTS sys_user_credential (
            {pk},
            user_id        BIGINT NOT NULL,
            tenant_id      BIGINT NOT NULL DEFAULT 0,
            credential_id  VARCHAR(512) NOT NULL,
            public_key     TEXT NOT NULL,
            name           VARCHAR(255) NOT NULL,
            sign_count     BIGINT NOT NULL DEFAULT 0,
            last_used_at   {dt} NULL,
            create_time    {dt} NULL,
            del_flag       VARCHAR(1) NOT NULL DEFAULT '0'
        )"
    );
    db.execute_raw(Statement::from_string(backend, create_sql))
        .await?;

    // 凭据表索引：与 sys_pat 同口径经 ensure_index_ddl 补齐三方言（旧写法对 MySQL
    // 整段跳过，存量库的 credential_id 唯一约束因此长期缺失——R-12）
    for ddl in [
        "CREATE UNIQUE INDEX uk_sys_user_credential_credential_id ON sys_user_credential(credential_id)",
        "CREATE INDEX idx_sys_user_credential_user_id ON sys_user_credential(user_id)",
    ] {
        migration::ensure_index_ddl(db, ddl).await?;
    }

    tracing::info!("sys_user_credential 表已就绪（幂等确保完成）");
    Ok(())
}

/// 前端错误日志 device_type 列兜底（FCP-011，与迁移
/// m20260928_000002_frontend_error_device_type 等价，全幂等）：
/// `sys_frontend_error` 存量库补 `device_type VARCHAR(16) NULL`。
/// 缺此兜底时（优先级最高的一项）：实体 SELECT 带 device_type ⇒
/// /monitor/frontendError 列表/上报全站 500。
pub(crate) async fn ensure_frontend_error_device_type(
    db: &DatabaseConnection,
) -> anyhow::Result<()> {
    let backend = db.get_database_backend();
    if sso_table_exists(db, "sys_frontend_error").await?
        && !sso_has_column(db, "sys_frontend_error", "device_type").await?
    {
        db.execute_raw(Statement::from_string(
            backend,
            "ALTER TABLE sys_frontend_error ADD COLUMN device_type VARCHAR(16) NULL",
        ))
        .await?;
        tracing::info!("sys_frontend_error.device_type 列已补建（存量库兜底，FCP-011）");
    }
    Ok(())
}

/// E2-a 性能索引兜底（等价迁移 `m20261002_000001_perf_indexes` + `m20261004_000001_alert_rule_index`
/// + b81 `m20261021_000001_notice_read_user_index`，幂等）：
/// - `idx_flow_doc_tenant ON flow_demo_doc (tenant_id)`
/// - `idx_web_hook_log_status ON sys_web_hook_log (status)`
/// - `idx_web_hook_log_event_type ON sys_web_hook_log (event_type)`
/// - `idx_alert_rule_enabled ON sys_alert_rule (enabled)`
/// - `idx_sys_notice_read_user_tenant_notice ON sys_notice_read (user_id, tenant_id, notice_id)`
///
/// 为何必须有本兜底：embedded/存量库按架构约定**不跑 `Migrator::up`**，缺索引仅影响
/// 查询性能（列表分页/过滤全表扫描），故创建失败只告警不阻断（与 Phase 3 索引兜底
/// 同策略）。表不存在时（如对应模块建表迁移未应用过的极老存量库）跳过对应索引。
/// 方言：经 `ensure_tenant_index` 收敛（内部委托 `migration::ensure_index_ddl`——
/// 三方言都先探测存在性再建，不再按方言分岔、也不按错误文案吞掉）。
pub(crate) async fn ensure_perf_indexes(db: &DatabaseConnection) -> anyhow::Result<()> {
    let targets: &[(&str, &str, &str)] = &[
        ("flow_demo_doc", "idx_flow_doc_tenant", "tenant_id"),
        ("sys_web_hook_log", "idx_web_hook_log_status", "status"),
        (
            "sys_web_hook_log",
            "idx_web_hook_log_event_type",
            "event_type",
        ),
        ("sys_alert_rule", "idx_alert_rule_enabled", "enabled"),
        (
            "sys_notice_read",
            "idx_sys_notice_read_user_tenant_notice",
            "user_id, tenant_id, notice_id",
        ),
    ];
    for (table, index, cols) in targets {
        if !sso_table_exists(db, table).await? {
            tracing::debug!("性能索引 {index} 跳过（表 {table} 不存在）");
            continue;
        }
        if let Err(e) = ensure_tenant_index(db, table, index, cols, false).await {
            tracing::warn!("性能索引 {index} 创建失败（不阻断启动，请人工核查）: {e}");
        }
    }
    tracing::info!(
        "性能索引兜底完成（flow_demo_doc / sys_web_hook_log / sys_alert_rule / sys_notice_read，幂等）"
    );
    Ok(())
}

/// 台账 P0-2（存量库兜底，等价迁移 m20260926_000001）：`sys_role.is_system` 列 +
/// 平台 admin 角色标记。
///
/// 超管判定已改为 `is_system && tenant_id == 0`（`entity/sys_role.rs`），实体 SELECT
/// 会带 `is_system` 列 ⇒ 存量库缺列时角色/菜单/权限接口全站 500。
/// 回填为**不变量**（每次启动收敛）：平台租户（tid=0）的 `admin` 角色必须为系统角色。
pub(crate) async fn ensure_role_is_system_column(db: &DatabaseConnection) -> anyhow::Result<()> {
    if !sso_table_exists(db, "sys_role").await? {
        return Ok(());
    }
    let backend = db.get_database_backend();
    // boolean 字面量按方言书写：PG 不接受 0/1 作为 boolean 默认值
    let (false_lit, true_lit) = if backend == DatabaseBackend::Postgres {
        ("FALSE", "TRUE")
    } else {
        ("0", "1")
    };
    if !sso_has_column(db, "sys_role", "is_system").await? {
        db.execute_raw(Statement::from_string(
            backend,
            format!(
                "ALTER TABLE sys_role ADD COLUMN is_system BOOLEAN NOT NULL DEFAULT {false_lit}"
            ),
        ))
        .await?;
        tracing::info!("sys_role.is_system 列已补建（台账 P0-2 存量库兜底）");
    }
    let updated = db
        .execute_raw(Statement::from_string(
            backend,
            format!(
                "UPDATE sys_role SET is_system = {true_lit} \
                 WHERE tenant_id = 0 AND role_key = 'admin' AND del_flag = '0'"
            ),
        ))
        .await?;
    if updated.rows_affected() > 0 {
        tracing::info!(
            rows = updated.rows_affected(),
            "平台 admin 角色已标记为系统角色（is_system=1）"
        );
    }
    Ok(())
}

/// 台账 F-8（存量库兜底，等价迁移 m20260926_000003）：`sys_logininfor.user_id` 列 +
/// 索引 + 按 user_name 精确回填（未匹配置 0；user_name 全局唯一 ⇒ 回填无歧义）。
///
/// 列定义 `BIGINT NOT NULL DEFAULT 0`：0 为"无对应用户"的唯一缺省表示（与 `tenant_id` 同款）。
/// 回填仅在**列刚补建**时执行一次（迁移库已回填；避免每次启动全表扫描）。
pub(crate) async fn ensure_logininfor_user_id_column(
    db: &DatabaseConnection,
) -> anyhow::Result<()> {
    if !sso_table_exists(db, "sys_logininfor").await? {
        return Ok(());
    }
    let backend = db.get_database_backend();
    if sso_has_column(db, "sys_logininfor", "user_id").await? {
        return Ok(());
    }
    db.execute_raw(Statement::from_string(
        backend,
        "ALTER TABLE sys_logininfor ADD COLUMN user_id BIGINT NOT NULL DEFAULT 0".to_string(),
    ))
    .await?;
    // 统一走 `migration::ensure_index_ddl`（先按方言探测、必要时 SAVEPOINT 隔离），
    // 不再靠吞错误文案——PG 事务里首错即 aborted，吞掉首错会废掉本函数后续所有语句
    // （批七十七 R-11；本处保留"单个索引失败只告警不阻断启动"的原有语义）。
    if let Err(e) = migration::ensure_index_ddl(
        db,
        "CREATE INDEX idx_sys_logininfor_user ON sys_logininfor (user_id)",
    )
    .await
    {
        tracing::warn!("sys_logininfor user_id 索引创建跳过: {}", e);
    }
    let updated = db
        .execute_raw(Statement::from_string(
            backend,
            "UPDATE sys_logininfor SET user_id = COALESCE(\
               (SELECT MIN(u.user_id) FROM sys_user u WHERE u.user_name = sys_logininfor.user_name)\
               , 0) WHERE user_name IS NOT NULL"
                .to_string(),
        ))
        .await?;
    tracing::info!(
        rows = updated.rows_affected(),
        "sys_logininfor.user_id 列已补建并完成存量回填（台账 F-8 存量库兜底）"
    );
    Ok(())
}

/// G-09（存量库兜底，等价迁移 `m20261007_000001`）：`sys_job_log.duration_ms`
/// 独立耗时列——定时任务运行统计报表的聚合基础。
///
/// 为何必须有本兜底：embedded/存量库按架构约定**不跑 `Migrator::up`**，而实体已声明该列
/// ⇒ 缺此兜底则调度日志写入/查询全链报 `no such column: duration_ms`（500）。
/// 幂等：列已存在或表不存在时安全返回；存量行留 `NULL` = 无耗时数据，报表聚合跳过。
pub(crate) async fn ensure_job_log_duration_column(db: &DatabaseConnection) -> anyhow::Result<()> {
    if !sso_table_exists(db, "sys_job_log").await? {
        return Ok(());
    }
    if sso_has_column(db, "sys_job_log", "duration_ms").await? {
        return Ok(());
    }
    db.execute_raw(Statement::from_string(
        db.get_database_backend(),
        "ALTER TABLE sys_job_log ADD COLUMN duration_ms BIGINT NULL".to_string(),
    ))
    .await?;
    tracing::info!("sys_job_log.duration_ms 列已补建（G-09 存量库兜底）");
    Ok(())
}

/// G-16（平台默认消息模板 seed，幂等；UNIQUE(template_code) 冲突即忽略）
///
/// - `notice_email`：通知公告邮件正文骨架（channel_code='email' 仅表达用途；
///   公告邮件有自带的用户枚举/偏好过滤/批量投递链路，不经过 send() 的渠道查找）。
///   变量 {{title}}/{{content}}/{{footer}} 均由调用方 html_escape 后注入。
/// - `report_push`：报表订阅站内信模板（site 渠道，经 SysMsgService::send 统一
///   投递内核——尊重用户消息偏好/免打扰 + 失败进重试链）。
/// - `export_sub_notify`（b643）：导出订阅结果通知模板（站内信/邮件共用，按渠道覆写
///   `channel_code`）；同时幂等补齐默认 `email` 渠道（配置为空时复用全局 SMTP，
///   与 site 渠道同样走 SysMsgService 统一投递内核）。
/// - `alertmanager_alert`（b662）：Prometheus Alertmanager 入站 receiver 告警通知模板
///   （默认 site 渠道，可按路由覆写 channel_code；所有变量由 receiver 侧 html_escape 后注入）。
/// - `alertmanager_recovered`（b663）：多路由恢复通知模板（与 `alertmanager_alert` 同为
///   site 渠道，配合路由模板按 firing/resolved 分别投递）。
///
/// 表不存在（极旧存量库）时跳过；与代码侧"模板缺失回落内置默认"双保险。
pub(crate) async fn ensure_msg_template_seeds(db: &DatabaseConnection) -> anyhow::Result<()> {
    if !sso_table_exists(db, "sys_msg_template").await? {
        return Ok(());
    }
    let now = flow_now(db);
    if sso_table_exists(db, "sys_msg_channel").await? {
        flow_insert(
            db,
            &format!(
                "sys_msg_channel (channel_name, channel_code, channel_type, config_json, status, remark, create_by, create_time, del_flag) VALUES \
                 ('邮件渠道', 'email', 'email', NULL, '0', '系统通知邮件渠道（复用全局 SMTP）', 'admin', {now}, '0')"
            ),
        )
        .await?;
    }
    // 公告邮件正文骨架（与 sys_notice_service 内置回落内容保持一致）
    let notice_email_content = "<div style=\"font-family: Arial, sans-serif; line-height: 1.6; max-width: 800px; margin: 0 auto; padding: 20px;\">\
<h2 style=\"color: #409EFF; border-bottom: 2px solid #409EFF; padding-bottom: 10px;\">{{title}}</h2>\
<div style=\"margin: 20px 0;\">{{content}}</div>\
<hr style=\"border: none; border-top: 1px solid #ddd; margin: 20px 0;\"/>\
<p style=\"color: #999; font-size: 12px;\">{{footer}}</p>\
</div>";
    let seeds: &[(&str, &str, &str, &str, &str, &str)] = &[
        (
            "通知公告邮件",
            "notice_email",
            "email",
            "{{title}}",
            notice_email_content,
            "G-16 公告邮件正文骨架（变量已由后端转义）",
        ),
        (
            "报表订阅推送",
            "report_push",
            "site",
            "报表推送：{{report_name}}",
            "{{content}}",
            "G-16 报表订阅站内信模板（site 渠道统一投递）",
        ),
        (
            "导出订阅结果通知",
            "export_sub_notify",
            "site",
            "导出订阅：{{sub_name}} {{status_label}}",
            "导出订阅「{{sub_name}}」（任务 #{{task_id}}，{{task_name}}）已{{status_label}}。{{result}}请登录系统在任务中心查看并下载。",
            "b643 导出订阅结果通知模板（站内信/邮件共用，按渠道覆写 channel_code）",
        ),
        (
            "Alertmanager 告警通知",
            "alertmanager_alert",
            "site",
            "[{{status_label}}] {{alert_name}} ({{severity}})",
            "Alertmanager 告警（receiver={{receiver}}）\n告警：{{alert_name}}\n状态：{{status_label}}\n级别：{{severity}}\n摘要：{{summary}}\n描述：{{description}}\n指纹：{{fingerprint}}\n开始：{{starts_at}}\n结束：{{ends_at}}",
            "b662 Alertmanager 入站 receiver 告警通知模板（默认 site，可按路由覆写 channel_code）",
        ),
        (
            "Alertmanager 告警恢复通知",
            "alertmanager_recovered",
            "site",
            "[{{status_label}}] {{alert_name}} ({{severity}})",
            "Alertmanager 恢复通知（receiver={{receiver}}）\n告警：{{alert_name}}\n状态：{{status_label}}\n级别：{{severity}}\n摘要：{{summary}}\n描述：{{description}}\n指纹：{{fingerprint}}\n开始：{{starts_at}}\n恢复：{{ends_at}}",
            "b663 Alertmanager 多路由恢复通知模板（默认 site，可按路由覆写 channel_code）",
        ),
    ];
    for (name, code, channel, subject, content, remark) in seeds {
        flow_insert(
            db,
            &format!(
                "sys_msg_template (template_name, template_code, channel_code, template_subject, template_content, status, remark, create_by, create_time, del_flag) VALUES \
                 ('{name}', '{code}', '{channel}', '{subject}', '{content}', '0', '{remark}', 'admin', {now}, '0')"
            ),
        )
        .await?;
    }
    tracing::info!(
        "平台默认消息模板 seed 完成（notice_email / report_push / export_sub_notify / alertmanager_alert / alertmanager_recovered + email 渠道，G-16/b643/b662/b663）"
    );
    Ok(())
}

/// 台账（G-07 扩展，存量库兜底，等价迁移 `m20261007_000007`）：
/// `sys_msg_template.sms_template_code`（云厂商短信模板 code）与
/// `sys_msg_send_log.sms_params`（原始渲染参数 JSON 快照，重试还原用）。
///
/// 为何必须有本兜底：embedded/存量库按架构约定**不跑 `Migrator::up`**，而实体已带
/// 新字段 ⇒ 缺此兜底则模板/发送日志读写全链 500。幂等：has_column 守卫逐列判定。
pub(crate) async fn ensure_sms_cloud_columns(db: &DatabaseConnection) -> anyhow::Result<()> {
    let adds: [(&str, &str, &str); 2] = [
        ("sys_msg_template", "sms_template_code", "VARCHAR(64) NULL"),
        ("sys_msg_send_log", "sms_params", "TEXT NULL"),
    ];
    for (table, col, ddl) in adds {
        if !sso_table_exists(db, table).await? {
            continue;
        }
        if sso_has_column(db, table, col).await? {
            continue;
        }
        db.execute_raw(Statement::from_string(
            db.get_database_backend(),
            format!("ALTER TABLE {table} ADD COLUMN {col} {ddl}"),
        ))
        .await?;
        tracing::info!("{table}.{col} 已补列（G-07 扩展存量库兜底）");
    }
    Ok(())
}

/// b678（存量库兜底，等价迁移 `m20261225_000001_msg_send_log_read_time`）：
/// `sys_msg_send_log.read_time` 记录站内信收件人的已读时刻（NULL = 未读）。
///
/// 为何必须有本兜底：embedded/存量库不跑 `Migrator::up`，而实体已带 `read_time`
/// 字段 ⇒ 缺列时站内信收件箱/未读数查询全链 `no such column: read_time`（500）。
/// 幂等：表不存在或列已存在直接返回。
pub(crate) async fn ensure_msg_send_log_read_time_column(
    db: &DatabaseConnection,
) -> anyhow::Result<()> {
    if !sso_table_exists(db, "sys_msg_send_log").await? {
        return Ok(());
    }
    if sso_has_column(db, "sys_msg_send_log", "read_time").await? {
        return Ok(());
    }
    let col_type = match db.get_database_backend() {
        sea_orm::DatabaseBackend::Postgres => "TIMESTAMP NULL",
        _ => "DATETIME NULL",
    };
    db.execute_raw(Statement::from_string(
        db.get_database_backend(),
        format!("ALTER TABLE sys_msg_send_log ADD COLUMN read_time {col_type}"),
    ))
    .await?;
    tracing::info!("sys_msg_send_log.read_time 已补列（b678 站内信收件箱存量库兜底）");
    Ok(())
}

/// b682（存量库兜底，等价迁移 `m20261230_000001_event_outbox`）：
/// 可插拔 MQ 事务型 outbox 表 `sys_event_outbox` + 三索引。
///
/// 存量库不跑 `Migrator::up`；若启用 `[mq].provider = "redis_stream"` 而缺表，
/// 业务事务内 enqueue 会直接失败（fail-closed，不会静默丢事件）。本兜底幂等建表建索引。
pub(crate) async fn ensure_event_outbox_table(db: &DatabaseConnection) -> anyhow::Result<()> {
    let backend = db.get_database_backend();
    let create_sql = match backend {
        sea_orm::DatabaseBackend::Sqlite => {
            r#"CREATE TABLE IF NOT EXISTS sys_event_outbox (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id VARCHAR(64) NOT NULL,
            tenant_id BIGINT NOT NULL DEFAULT 0,
            event_type VARCHAR(128) NOT NULL,
            payload TEXT NOT NULL,
            status VARCHAR(16) NOT NULL DEFAULT 'pending',
            attempts INTEGER NOT NULL DEFAULT 0,
            next_retry_at DATETIME,
            lease_owner VARCHAR(128),
            lease_until DATETIME,
            last_error VARCHAR(512),
            created_at DATETIME NOT NULL,
            published_at DATETIME
        )"#
        }
        sea_orm::DatabaseBackend::Postgres => {
            r#"CREATE TABLE IF NOT EXISTS sys_event_outbox (
            id BIGSERIAL PRIMARY KEY,
            event_id VARCHAR(64) NOT NULL,
            tenant_id BIGINT NOT NULL DEFAULT 0,
            event_type VARCHAR(128) NOT NULL,
            payload TEXT NOT NULL,
            status VARCHAR(16) NOT NULL DEFAULT 'pending',
            attempts INTEGER NOT NULL DEFAULT 0,
            next_retry_at TIMESTAMP,
            lease_owner VARCHAR(128),
            lease_until TIMESTAMP,
            last_error VARCHAR(512),
            created_at TIMESTAMP NOT NULL,
            published_at TIMESTAMP
        )"#
        }
        _ => {
            r#"CREATE TABLE IF NOT EXISTS sys_event_outbox (
            id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
            event_id VARCHAR(64) NOT NULL,
            tenant_id BIGINT NOT NULL DEFAULT 0,
            event_type VARCHAR(128) NOT NULL,
            payload TEXT NOT NULL,
            status VARCHAR(16) NOT NULL DEFAULT 'pending',
            attempts INTEGER NOT NULL DEFAULT 0,
            next_retry_at DATETIME,
            lease_owner VARCHAR(128),
            lease_until DATETIME,
            last_error VARCHAR(512),
            created_at DATETIME NOT NULL,
            published_at DATETIME
        )"#
        }
    };
    db.execute_raw(Statement::from_string(backend, create_sql.to_string()))
        .await?;
    for ddl in [
        "CREATE UNIQUE INDEX uk_sys_event_outbox_event_id ON sys_event_outbox (event_id)",
        "CREATE INDEX idx_sys_event_outbox_status_retry ON sys_event_outbox (status, next_retry_at)",
        "CREATE INDEX idx_sys_event_outbox_tenant_created ON sys_event_outbox (tenant_id, created_at)",
    ] {
        migration::ensure_index_ddl(db, ddl).await?;
    }
    Ok(())
}

/// 台账（第八批，存量库兜底，等价迁移 `m20260926_000009`）：代码生成列元数据的
/// **Java 遗留命名 → Rust 命名** —— `gen_table_column.java_type/java_field`
/// → `rust_type/rust_field`。
///
/// 为何必须有本兜底：embedded/存量库按架构约定**不跑 `Migrator::up`**，而实体已改用新列名
/// ⇒ 缺此兜底则 gen 列表/详情/预览/导入全链报 `no such column: rust_type`（500）。
/// 幂等：仅当**旧列存在且新列不存在**时执行 `RENAME COLUMN`；表不存在时安全返回。
pub(crate) async fn ensure_gen_column_rust_naming(db: &DatabaseConnection) -> anyhow::Result<()> {
    if !sso_table_exists(db, "gen_table_column").await? {
        return Ok(());
    }
    let backend = db.get_database_backend();
    for (old, new) in [("java_type", "rust_type"), ("java_field", "rust_field")] {
        if !sso_has_column(db, "gen_table_column", old).await?
            || sso_has_column(db, "gen_table_column", new).await?
        {
            continue;
        }
        db.execute_raw(Statement::from_string(
            backend,
            format!("ALTER TABLE gen_table_column RENAME COLUMN {old} TO {new}"),
        ))
        .await?;
        tracing::info!("gen_table_column.{old} 已重命名为 {new}（台账第八批 Java 遗留命名收口）");
    }
    Ok(())
}

/// 台账（能力位批次 0，存量库兜底，等价迁移 `m20260926_000010`）：
/// `sys_tenant_package.features` 列（租户套餐能力位 JSON）。
///
/// 为何必须有本兜底：embedded/存量库按架构约定**不跑 `Migrator::up`**，而实体已带
/// `features` 字段 ⇒ 缺此兜底则套餐列表/详情/新建/编辑全链报 `no such column: features`（500）。
/// 列可空（NULL = 全默认 = **全部关闭**），**不回填任何值**（关闭态即安全态）。
pub(crate) async fn ensure_tenant_package_features(db: &DatabaseConnection) -> anyhow::Result<()> {
    if !sso_table_exists(db, "sys_tenant_package").await? {
        return Ok(());
    }
    if sso_has_column(db, "sys_tenant_package", "features").await? {
        return Ok(());
    }
    db.execute_raw(Statement::from_string(
        db.get_database_backend(),
        "ALTER TABLE sys_tenant_package ADD COLUMN features TEXT NULL".to_string(),
    ))
    .await?;
    tracing::info!("sys_tenant_package.features 列已补建（能力位批次 0 存量库兜底）");
    Ok(())
}

/// b439（存量库兜底）：**内置字典的英文标签回填**。
///
/// ## 缺陷本体
///
/// `m20260722_000001_add_dict_label_en` 的 up 里有一句
/// `UPDATE sys_dict_data SET dict_label_en = dict_label WHERE dict_label_en IS NULL`。
/// 它解决了"英文列为 NULL"，却把"未翻译"伪装成"已翻译"：英文值 == 中文值。
/// 前端 `resolveDictOptions` 的判据是 `item.labelEn || item.labelZh`（**非空即采用**），
/// 于是 en-US 界面下性别、启停、操作类型这些内置字典**全部显示中文**；
/// 更麻烦的是管理员打开字典数据页会看到英文列"已经有值了"，既不知道要改、也想不到要改。
///
/// ## 为什么必须"逐条按 dict_code 精确写值"，不能再来一次整列 UPDATE
///
/// 存量库里哪些行是"伪翻译"（en == zh）无法只靠值判断：确有中文标签本身就该是
/// 同一串（如 `sys_oper_type` 的 `'4' → '授权'` 若英文也叫 Grant 则不同，但管理员
/// 完全可能把某条英文**故意**填成与中文一致）。所以判据取**三态**，只动"确知是
/// 历史回填产物"的那一类：
///
/// 1. `dict_label_en IS NULL` —— 列刚补建、迁移没跑到 ⇒ 该填（既有语义，保留）；
/// 2. `dict_label_en = dict_label` **且** 该 dict_code 在内置注册表里
///    ⇒ 是那条 UPDATE 的产物，用注册表的真英文覆盖；
/// 3. 其它（管理员填过的、与中文不同的）⇒ **一律不碰**。
///
/// 第 3 条是"不要替用户做决定"的边界：管理员把英文改成任意值都是他的授权范围内的事，
/// 启动兜底每次都用注册表覆盖回去，会让字典页的编辑功能形同虚设（改完重启就还原，
/// 无日志无提示）——这与铁律里"回收类语句禁止挂启动兜底"是同一形状的风险。
///
/// 幂等：第 2 类第 2 次执行时 `dict_label_en != dict_label`，自然不再命中；影响 0 行。
pub(crate) async fn ensure_builtin_dict_label_en(db: &DatabaseConnection) -> anyhow::Result<()> {
    if !sso_table_exists(db, "sys_dict_data").await? {
        return Ok(());
    }
    // 列不存在（极老存量库：迁移压根没跑过）⇒ 先补列，值交给下面统一回填。
    // 注意不能照抄 `m20260722_000001` 的整列 UPDATE：那句正是本缺陷的来源。
    if !sso_has_column(db, "sys_dict_data", "dict_label_en").await? {
        db.execute_raw(Statement::from_string(
            db.get_database_backend(),
            "ALTER TABLE sys_dict_data ADD COLUMN dict_label_en TEXT NULL".to_string(),
        ))
        .await?;
        tracing::info!("sys_dict_data.dict_label_en 列已补建（b439 存量库兜底）");
    }

    let backend = db.get_database_backend();
    let mut filled_null = 0u64;
    let mut retranslated = 0u64;
    let mut cross_type_fixed = 0u64;
    for row in governance::BUILTIN_DICT_ROWS {
        // 两类分开写两条 UPDATE，而不是一条合并条件 + 事后回查：
        // ① 事后回查要解一次 `dict_label`，解码失败只能折成默认值——而"折成默认值"
        //    正是本仓明令禁止的形态（`raw_sql_decoding_must_not_fold_errors` 当场抓出，
        //    b439 实测）；② 计数本来就由 `rows_affected()` 直接给出，不需要回查。
        // 两类条件互斥（一行不可能同时 IS NULL 且 = dict_label），顺序不影响结果。
        //
        // ## ⚠ 定位键必须是 `(dict_type, dict_value)`，不是 `dict_code`（b446 主案 B）
        //
        // 这一段原先按 `dict_code` 定位，而 `dict_code` 是**历史分配、各库不同**的主键。
        // 真机上两种破损同时存在：
        //
        // 1. **打错行**：老库 `sys_normal_disable` 的「正常」是 `dict_code=1`，
        //    而注册表 `code=1` 是 `sys_user_sex / 0 / 男 / Male` ⇒ 这条 UPDATE 把
        //    **`Male`** 写进了「正常」那行。前端 `resolveDictOptions` 是
        //    `labelEn || labelZh`（非空即采用）⇒ **en-US 界面把「正常」显示成「Male」**。
        // 2. **打不到**：编号漂移后注册表的 `code` 在库里属于**别的类型**，
        //    于是本该修正的行永远不命中（真机 `dict_code=1` 的 `dict_label_en`
        //    至今仍是伪翻译值）。
        //
        // 两种破损的共同成因就是"用编号定位语义"。改用 `(dict_type, dict_value)`
        // 之后：编号漂移不再影响命中，也**结构上不可能串到别的类型**。
        // 这与 b444 补齐段（按 `(dict_type, value)` 判缺失）是同一个结论——
        // b444 只改了"判缺失"，漏了"回填英文"这两条，所以修完仍有旧账。
        let null_res = db
            .execute_raw(Statement::from_string(
                backend,
                format!(
                    "UPDATE sys_dict_data SET dict_label_en = {} \
                     WHERE dict_type = {} AND dict_value = {} AND dict_label_en IS NULL",
                    sql_text(row.en),
                    sql_text(row.dict_type),
                    sql_text(row.value)
                ),
            ))
            .await?;
        filled_null += null_res.rows_affected();

        let pseudo_res = db
            .execute_raw(Statement::from_string(
                backend,
                format!(
                    "UPDATE sys_dict_data SET dict_label_en = {} \
                     WHERE dict_type = {} AND dict_value = {} AND dict_label_en = dict_label",
                    sql_text(row.en),
                    sql_text(row.dict_type),
                    sql_text(row.value)
                ),
            ))
            .await?;
        retranslated += pseudo_res.rows_affected();

        // ## 修正**已经被打错**的行（存量库必需，否则修完还是错的）
        //
        // 上面加了 `dict_type` 之后不会再产生新的错值，但**已经被写错的行不会自己好**
        // （它们现在 `dict_label_en` 既不 NULL、也不等于 `dict_label`，两条 UPDATE 都不命中）。
        // 判据必须能区分"被打错"与"管理员自己填的"——否则就成了"启动兜底覆盖用户编辑"
        // （与本文档第 3 条边界冲突）。
        //
        // 只认一种精确形状：**该行 `(dict_type, value)` 与注册表一致，但
        // `dict_label_en` 恰好等于「另一条注册表记录的 en」**，且那条记录属于**别的 dict_type**。
        // 这是"按 code 串到别的类型"的唯一产物形状；管理员自己填英文不会恰好等于
        // 另一类型的内置英文（即便是，覆盖成本也远低于"英文界面显示 Male"）。
        // 逐条按 (type, value) 定位——**不用 dict_code**，与本轮结论同源。
        for other in governance::BUILTIN_DICT_ROWS {
            if other.dict_type == row.dict_type || other.en == row.en {
                continue;
            }
            let fix_res = db
                .execute_raw(Statement::from_string(
                    backend,
                    format!(
                        "UPDATE sys_dict_data SET dict_label_en = {} \
                         WHERE dict_type = {} AND dict_value = {} AND dict_label_en = {}",
                        sql_text(row.en),
                        sql_text(row.dict_type),
                        sql_text(row.value),
                        sql_text(other.en)
                    ),
                ))
                .await?;
            cross_type_fixed += fix_res.rows_affected();
        }
    }
    if cross_type_fixed > 0 {
        tracing::warn!(
            fixed = cross_type_fixed,
            "内置字典英文标签曾被按 dict_code 串到别的类型（b446），已按 (dict_type,value) 修正"
        );
    }
    if filled_null + retranslated > 0 {
        tracing::info!(
            null_filled = filled_null,
            pseudo_translation_fixed = retranslated,
            "内置字典英文标签已回填（b439）"
        );
    }

    // b444：**补齐注册表里有、库里缺失的字典行**。
    //
    // ## 立的案（真机取证）
    //
    // 上面整段只做 `UPDATE`（按 `dict_code` 改英文列），**从不 INSERT** ⇒
    // 存量库里缺失的档位永远不会被补上。真机实测（`data/stepby.db`）：
    //
    // | dict_type | 注册表行数 | 库里行数 | 后果 |
    // | --- | --- | --- | --- |
    // | `sys_user_sex` | 3（男/女/未知） | **2** | **「男」整档消失** |
    // | `sys_normal_disable` | 2 | **3** | 同值重复（`dict_code` 1 与 6 都是 `0/正常`） |
    //
    // 「男」这档缺失是用户可见的：用户详情/编辑表单的性别单选里没有「男」，
    // b442 新补的性别导出列对男用户只能输出裸 `0`。
    //
    // 成因是 b439 把种子改成 `governance::BUILTIN_DICT_ROWS` 注册表（`dict_code`
    // 从固定编号重排），而老库里同类型同值的行**用的是旧编号**——注册表按
    // `dict_code` 更新，因此更新不到旧行、旧行也从不删除。
    //
    // ## 为什么按 `(dict_type, value)` 而不是 `dict_code`
    //
    // `dict_code` 是历史分配、各库可能不同（正是本缺陷的成因）；`value` 才是
    // 语义键（同一类型下 `value` 唯一）。按 `value` 判缺失，才不会因为编号漂移
    // 而误判成"已有"或"缺失"。
    //
    // ## 为什么只补不删
    //
    // 重复行（`sys_normal_disable` 多出的 `dict_code=1`）**不在这里删除**：
    // 删数据是不可逆的，而重复同值行的实际危害是"两个 code 指向同一档"，
    // 读侧 `dict_label_map` 后者覆盖前者、结果仍然正确。这里只**计数并 WARN**
    // 点名，让人能看见；真要清理应走一次性迁移（有明确撤销路径）。
    let mut inserted = 0u64;
    let mut duplicate_reports: Vec<String> = Vec::new();
    // 取每类的现有 (value → 行数)，用于判缺失与查重。
    let existing = {
        let stmt = Statement::from_string(
            backend,
            "SELECT dict_type, dict_value, COUNT(*) FROM sys_dict_data \
             WHERE del_flag = '0' GROUP BY dict_type, dict_value"
                .to_string(),
        );
        let rows = db.query_all_raw(stmt).await?;
        let mut map: std::collections::HashMap<(String, String), i64> =
            std::collections::HashMap::new();
        // 直接按值迭代（`query_all_raw` 已返回 owned Vec；`for r in &rows` 拿引用即可，
        // 不需要 drain 到第二个 Vec —— clippy 会报 `drain_collect`，b444 实测）。
        for r in &rows {
            // 走 `raw_cell::cell_text`（允许缺省的读法：解码失败留痕 + 计数，缺省只是
            // "这一格读不出来"的占位），不自己 `.ok()`——本仓 `raw_sql_decoding_must_not_fold_errors`
            // 明令禁止把解码失败折成默认值（b444 实测：我第一版写 `.ok()` 被该锁当场抓出 5 处）。
            // 这里的语义确实是"允许缺省"：某行解不出来 ⇒ 这一对 (type,value) 当作不存在，
            // 后面的补齐逻辑会再 INSERT 一次，比"静默当成已有"更安全。
            let ty = crate::common::raw_cell::cell_text(r, "dict_type");
            let val = crate::common::raw_cell::cell_text(r, "dict_value");
            // `COUNT(*)` 是聚合列：读不出即 Err（"有内容但总数读失败"是自相矛盾的响应）。
            // 这里只为查重，读失败退 1 是安全的（1 = 不构成重复，不会触发误报）。
            let cnt = crate::common::raw_cell::required_i64(r, "COUNT(*)").unwrap_or_else(|e| {
                tracing::warn!(error = %e, "字典分组计数解码失败（按 1 处理，不影响缺失判定）");
                1
            });
            if !ty.is_empty() {
                map.insert((ty, val), cnt);
            }
        }
        map
    };
    for (key, cnt) in &existing {
        if *cnt > 1 {
            duplicate_reports.push(format!("{}.{}={}", key.0, key.1, cnt));
        }
    }

    for row in governance::BUILTIN_DICT_ROWS {
        // 按 (type, value) 判存在。已存在 ⇒ 版本是老的但档位在，交给上面的 UPDATE 处理英文。
        if existing.contains_key(&(row.dict_type.to_string(), row.value.to_string())) {
            continue;
        }
        // 缺失 ⇒ 补一行。`dict_code` 取注册表编号；若该编号已被别的行占用
        // （老库编号漂移），改用"本类型当前最大编号 + 1"，避免主键冲突。
        let code_in_use = {
            let stmt = Statement::from_string(
                backend,
                format!(
                    "SELECT COUNT(*) AS c FROM sys_dict_data WHERE dict_code = {}",
                    row.code
                ),
            );
            // `aggregate_count` 读不出即 Err：这是判定"编号是否被占用"的输入，
            // 折成 0 会让"读失败"被当成"没人占用"，进而撞主键（b444 实测过一次）。
            match db.query_one_raw(stmt).await {
                Ok(Some(qr)) => {
                    crate::common::raw_cell::required_i64(&qr, "c").unwrap_or_else(|e| {
                        tracing::warn!(error = %e, "dict_code 占用探测解码失败，按「已占用」处理");
                        1 // 保守：当作被占用 ⇒ 走 max+1 分支，不会撞主键
                    }) > 0
                }
                Ok(None) => false, // 没有结果行 = 该编号没人用
                Err(e) => {
                    tracing::warn!(error = %e, "dict_code 占用探测查询失败，按「已占用」处理");
                    true // 查不出来 ⇒ 走 max+1，宁可多跳号也不撞主键
                }
            }
        };
        let assign_code = if code_in_use {
            // ⚠ 必须取**全表** `MAX(dict_code)`，不能按 `dict_type` 过滤（b444 实测）：
            // `dict_code` 是**全表主键**，不是"每个类型内部编号"。按类型取 max 会得到
            // 本类型内的最大值（如 `sys_user_sex` 的 3），+1 后撞上别的类型的既有编号
            // （`sys_show_hide` 的 4）⇒ `UNIQUE constraint failed: sys_dict_data.dict_code`，
            // 该档仍然补不上，而失败只在 WARN 里（真机上就是"补了没补上"）。
            let stmt = Statement::from_string(
                backend,
                "SELECT COALESCE(MAX(dict_code), 0) AS m FROM sys_dict_data".to_string(),
            );
            match db.query_one_raw(stmt).await {
                // ⚠ 绑定名不能叫 `row`：外层 for 循环的 `row` 是 `&BuiltinDictRow`
                // （要读它的 `.code` 作回退），内层再用 `row` 会把它遮蔽掉
                // （b444 实测：编译报 `no field code on QueryResult`）。
                Ok(Some(qr)) => {
                    let max_code =
                        crate::common::raw_cell::required_i64(&qr, "m").unwrap_or_else(|e| {
                            tracing::warn!(error = %e, "MAX(dict_code) 解码失败，回退注册表编号");
                            row.code
                        });
                    max_code + 1
                }
                Ok(None) => {
                    tracing::warn!("MAX(dict_code) 查询无结果行，回退注册表编号");
                    row.code
                }
                Err(e) => {
                    tracing::warn!(error = %e, "MAX(dict_code) 查询失败，回退注册表编号");
                    row.code
                }
            }
        } else {
            row.code
        };
        let ins = db
            .execute_raw(Statement::from_string(
                backend,
                format!(
                    "INSERT INTO sys_dict_data \
                     (dict_code, dict_sort, dict_label, dict_label_en, dict_value, dict_type, \
                      css_class, list_class, is_default, status, create_by, create_time, \
                      remark, del_flag) \
                     VALUES ({code}, {sort}, {zh}, {en}, {val}, {ty}, '', {cls}, {def}, '0', \
                      'admin', {now}, {remark}, '0')",
                    code = assign_code,
                    sort = row.sort,
                    zh = sql_text(row.zh),
                    en = sql_text(row.en),
                    val = sql_text(row.value),
                    ty = sql_text(row.dict_type),
                    cls = sql_text(row.list_class),
                    def = sql_text(row.is_default),
                    // ⚠ `now_naive()` 返回 `NaiveDateTime`，它的 `Display` 是
                    // `2026-12-02 09:20:52.618` —— **不带引号**，直接拼进 SQL 会让
                    // SQLite 在 `-` 处断句（真机报 `near "09": syntax error`，b444 实测）。
                    // 必须经 `sql_text` 包成字符串字面量。
                    now = sql_text(&crate::common::datetime::now_naive().to_string()),
                    remark = sql_text(row.remark),
                ),
            ))
            .await;
        match ins {
            Ok(r) => inserted += r.rows_affected(),
            Err(e) => {
                // 补行失败不中止启动（字典缺一档是体验退化，不是数据损坏）；
                // 但必须点名，否则"补了没补上"没人知道。
                tracing::warn!(
                    dict_type = row.dict_type,
                    value = row.value,
                    error = %crate::common::redact::fold_abs_paths(&e.to_string()),
                    "内置字典缺失档位补齐失败（该档在界面与导出里仍不可用）"
                );
            }
        }
    }
    if inserted > 0 {
        tracing::info!(inserted = inserted, "内置字典缺失档位已补齐（b444）");
    }
    if !duplicate_reports.is_empty() {
        tracing::warn!(
            duplicates = ?duplicate_reports,
            "内置字典存在同值重复行（同一 dict_type 下多行共享同一 dict_value）——\
             读侧取标签时后者覆盖前者，结果正确但属脏数据；清理应走一次性迁移"
        );
    }
    Ok(())
}

/// b456（存量库兜底）：软删行「删除时刻」从审计表回填。
///
/// ## 缺陷本体
///
/// 回收站（b433）与到期自动清理（b434）都靠 `update_time` 判断"什么时候删的"，
/// 而**全仓 25 处软删写入链一条都没写它**。真机取证（2026-12-03，当时运行库）：
///
/// ```text
/// 回收站显示   2026-09-30 / 2026-10-19 / 2026-12-02 09:35   ← 其实是 create_time
/// 审计表说     2026-12-02 17:30:23（49 条字典数据同一秒删的）
/// ```
///
/// 后果不只是"显示不准"：`auto_purge` 拿 `create_time` 当删除时刻判过期，
/// 真机上 53 条软删行**全部**被判为已过期，索引开到 `on` 后一轮全清（不可逆）。
///
/// ## 写侧与读侧的修复不在本函数
///
/// - 写侧：`common::soft_delete_time` + 25 处仓储软删链（新删除一定有 `update_time`）；
/// - 读侧：`recycle_service::DELETED_AT_EXPR` 从 `COALESCE(update_time, create_time)`
///   收窄为 `update_time`（"缺时刻"如实表达为 NULL，而不是拿另一列顶替）。
///
/// 本函数补的是**存量**：老部署不跑 `Migrator::up`，已存在的软删行时刻永远是空的，
/// 回收站里全是 `-`，而"永远空的判据"等于没有判据。
///
/// ## 唯一可信来源
///
/// `sys_audit_change` 在每次 DELETE 时独立写一行 `(table_name, row_pk, action, operated_at)`，
/// 与业务软删**同一事务**（`audit_delete` 与软删同 `txn`）。真机覆盖率：
/// `sys_dict_data` 47 条缺口回填 47 条（缺口 0）；`sys_menu` 6 条是种子行、从无删除动作
/// ⇒ 回填不到，保持 NULL 且**不参与自动清理**（`NULL < cutoff` 不成立）。
///
/// ## 与迁移共用同一份语句
///
/// 语句住在 `migration::migrations::m20261203_000002_soft_delete_time_backfill::backfill_statements()`。
/// 兜底再抄一份必然漂移，漂移的表现是"新库对了、老库还错"（最难发现）。
///
/// 幂等：`WHERE update_time IS NULL AND del_flag <> '0'` 天然幂等；已有值的行一个字节都不动。
pub(crate) async fn ensure_soft_delete_time_backfilled(
    db: &DatabaseConnection,
) -> anyhow::Result<()> {
    if !sso_table_exists(db, "sys_audit_change").await? {
        tracing::info!("sys_audit_change 表尚未创建，跳过软删时刻回填（由 migration 负责建表）");
        return Ok(());
    }
    let backend = db.get_database_backend();
    let mut total = 0u64;
    let mut failed: Vec<String> = Vec::new();
    for sql in
        migration::migrations::m20261203_000002_soft_delete_time_backfill::backfill_statements_for_backend(
            backend,
        )
    {
        match db.execute_raw(Statement::from_string(backend, sql)).await {
            Ok(res) => total += res.rows_affected(),
            // 逐表独立：某张表在老库上被裁剪过（缺表/缺列）不该让其余表跟着跳过硬填。
            // 但**失败的必须点名**：静默跳过会让"回填没做完"与"本来就没有缺口"同形。
            Err(e) => failed.push(e.to_string()),
        }
    }
    if !failed.is_empty() {
        // 不阻断启动：这是数据补全，失败下次启动重试即可；阻断会让"一张老表缺列"变成"起不来"
        tracing::warn!(
            failures = failed.len(),
            first = failed.first().map(String::as_str).unwrap_or(""),
            "启动兜底：软删时刻回填有失败项（不阻断启动，下次启动重试）"
        );
    }
    if total > 0 {
        // 有修复才打日志：零行是常态（每次启动都跑），不该刷满启动日志
        tracing::info!(
            fixed = total,
            "启动兜底：已从审计表回填软删行的删除时刻（recovered deleted_at）"
        );
    }
    Ok(())
}

/// b457（存量库兜底）：删除重复索引。
///
/// ## 缺陷本体
///
/// 对运行库按 `(表, 列清单)` 分组枚举索引，实测 **4 组完全重复**：
///
/// ```text
/// sys_oper_log(oper_time)       idx_sys_oper_log_ot     + idx_sys_oper_log_oper_time
/// sys_logininfor(login_time)    idx_sys_logininfor_lt   + idx_sys_logininfor_login_time
/// flow_demo_doc(tenant_id)      idx_flow_doc_tenant     + idx_flow_demo_doc_tid
/// sys_audit_change(tenant_id)   idx_audit_change_tenant + idx_sys_audit_change_tid
/// ```
///
/// 根因是 `Index::create().if_not_exists()` 只检查**索引名**、不检查**列**：
/// 后来的"补索引"迁移看不到"同一列上已有另一名字的索引"。
///
/// ## 为什么必须修
///
/// 每棵索引都要在每次写入时维护 B 树。`sys_oper_log` / `sys_logininfor` 是写最频繁的
/// 两张表（操作日志每请求一条、登录日志每次登录/失败一条）——多一棵时间索引就是
/// 每次写多一次随机 IO。更隐蔽的是优化器可能在两个等价索引间选错，导致
/// "同一句 SQL 在两台机器上快慢差一倍"。
///
/// ## 与迁移共用同一份语句
///
/// 清理目标住在 `migration::migrations::m20261204_000001_drop_duplicate_indexes::drop_targets()`，
/// 删除动作走**既有的** `migration::drop_index_idempotent`（b155 项 3 收口的三方言
/// 唯一实现：SQLite/PG 直发 `IF EXISTS`，MySQL 先探测再 `DROP INDEX … ON …`）。
///
/// **不得按错误文案判幂等**：`integration_tests::ddl_dialect_discipline` 的 R-11
/// 判据在防这个——PG 事务里首错即 aborted，吞错等于废掉后续语句；而"哪个文案表示
/// 索引不存在"是方言且版本相关的实现细节（MySQL 1091 / SQLite `no such index`）。
/// 本轮首版写成了文案匹配、还另造了一份 `drop_index_if_exists`，两件事都被该判据
/// 当场抓出（既有的 `drop_index_idempotent` 完全覆盖需求）。
///
/// 幂等：探测到不存在就直接返回（不发任何语句）。
pub(crate) async fn ensure_no_duplicate_indexes(db: &DatabaseConnection) -> anyhow::Result<()> {
    let mut dropped = 0u64;
    let mut failed: Vec<String> = Vec::new();
    for (index, table) in
        migration::migrations::m20261204_000001_drop_duplicate_indexes::drop_targets()
    {
        match migration::drop_index_idempotent(db, table, index).await {
            Ok(()) => dropped += 1,
            Err(e) => failed.push(format!("{table}.{index}: {e}")),
        }
    }
    if !failed.is_empty() {
        // 不阻断启动：这是空间/写入放大优化，失败下次重试即可；
        // 阻断会让"一个索引删不掉"变成"服务起不来"。
        tracing::warn!(
            failures = failed.len(),
            first = failed.first().map(String::as_str).unwrap_or(""),
            "启动兜底：重复索引清理有失败项（不阻断启动，下次启动重试）"
        );
    }
    if dropped > 0 {
        tracing::info!(
            dropped,
            "启动兜底：已删除重复索引（幂等，重复启动影响 0 项）"
        );
    }
    Ok(())
}

/// 把 `&str` 渲染成 SQL 字符串字面量（单引号双写）。
///
/// 与 `migration::migrations::m20250711_000001_init::sql_str` 同形状，但两个 crate
/// 互不依赖，故各留一份**十行以内、无分支**的实现；语义差异会被上面的回填判据
/// 立即暴露（转义错 ⇒ 语句语法错误 ⇒ 初始化失败，不是静默错值）。
fn sql_text(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// b450（存量库兜底）：`sys_oper_log.oper_url` 超列宽数据归一化。
///
/// ## 缺陷本体
///
/// `oper_url` 列是 `varchar(255)`，但批量删除的路径是 `/system/post/1,2,3,…`——
/// 100 个 id 就是 600+ 字符。写入侧此前只做凭据脱敏、**不做长度截断**
/// （同文件的 `oper_param` / `json_result` 都过 `safe_truncate`，唯独这一列漏了），
/// 而 SQLite 只把 varchar 当类型亲和性、超长照写 ⇒ 本仓默认部署完全看不见；
/// 换 MySQL 抛 1406 / PG 抛 22001，失败点在"业务已执行完、只差记一笔审计"之后
/// ⇒ **操作成功但审计链静默丢条目**。
///
/// 写入侧的修复在 `common::redact::sanitize_oper_url`（已加 `OPER_URL_MAX_CHARS`）。
/// 本兜底补的是**存量**：老部署不跑 `Migrator::up`，脏行会一直留着让
/// `db_state_audit` 报 CRIT——而"永远红的判据"等于没有判据。
///
/// ## 为什么与迁移共用同一条 SQL
///
/// 归一化语句住在 `migration::migrations::m20261203_000001_oper_url_truncate::normalize_sql()`。
/// 兜底再抄一份，两处必然漂移；漂移的表现是"新库对了、老库还错"，最难发现。
/// 兜底与迁移读同一个函数 ⇒ 结构上不可能不一致。
///
/// 幂等：`WHERE length(oper_url) > 255` 天然幂等，重复执行影响 0 行；已合规的行
/// 一个字节都不动（审计留痕要求"不得无谓改写"）。
pub(crate) async fn ensure_oper_url_within_column_width(
    db: &DatabaseConnection,
) -> anyhow::Result<()> {
    if !sso_table_exists(db, "sys_oper_log").await? {
        tracing::info!("sys_oper_log 表尚未创建，跳过 oper_url 列宽归一（由 migration 负责建表）");
        return Ok(());
    }
    if !sso_has_column(db, "sys_oper_log", "oper_url").await? {
        tracing::info!("sys_oper_log.oper_url 列不存在，跳过列宽归一（由 migration 负责加列）");
        return Ok(());
    }
    let sql = migration::migrations::m20261203_000001_oper_url_truncate::normalize_sql();
    match db
        .execute_raw(Statement::from_string(db.get_database_backend(), sql))
        .await
    {
        Ok(res) => {
            let n = res.rows_affected();
            if n > 0 {
                // 有修复才打日志：零行是常态（每天启动都会跑），不该刷满启动日志
                tracing::info!(
                    fixed = n,
                    "启动兜底：已把超列宽的 sys_oper_log.oper_url 归一化（截断 + … 标记）"
                );
            }
        }
        // 不阻断启动：这是数据清理，失败下次启动重试即可；阻断会让"一个脏行"变成"起不来"
        Err(e) => tracing::warn!(
            error = %e,
            "启动兜底：oper_url 列宽归一失败（不阻断启动，下次启动重试）"
        ),
    }
    Ok(())
}

use super::*;

#[cfg(test)]
mod b450_oper_url_fallback {
    /// 取 `ensure_oper_url_within_column_width` 的函数体（到下一个顶层 fn 或文件尾）。
    fn fallback_body(src: &str) -> &str {
        let at = src
            .find("pub(crate) async fn ensure_oper_url_within_column_width")
            .expect("兜底函数必须在场");
        let rest = &src[at..];
        let end = rest[1..]
            .find("\npub(crate) async fn")
            .map(|i| i + 1)
            .unwrap_or(rest.len());
        &rest[..end]
    }

    /// 兜底与迁移必须读**同一份** SQL（单一事实源）。
    ///
    /// 不这样钉的后果：两处各写一份截断语句，漂移的表现是"新库对了、老库还错"——
    /// 而且因为 SQLite 不校验列宽，本地怎么测都测不出来。
    ///
    /// 反向对照刻意用 `format!` 拼字面量（b450 第 4 次踩「判据自吞」）：
    /// 若把那条 UPDATE 写成连续字面量，**注释与断言串自身**都会被 `include_str!`
    /// 读进来并命中 ⇒ 判据恒红。拼接后源码里不存在那段连续文本，判据只对生产
    /// 函数体生效。
    #[test]
    fn fallback_uses_the_migration_sql() {
        let src = include_str!("schema.rs");
        let body = fallback_body(src);
        assert!(
            body.contains("m20261203_000001_oper_url_truncate::normalize_sql()"),
            "兜底必须调用迁移里的 normalize_sql()（否则两处 SQL 会漂移）:\n{body}"
        );
        // 不许在兜底里内联自己的 UPDATE（那是第二份事实源）
        let inline_update = format!("{} sys_oper_log SET oper_url", "UPDATE");
        assert!(
            !body.contains(&inline_update),
            "兜底不得内联自己的 UPDATE 语句（会产生第二份事实源）"
        );
    }

    /// 兜底必须先判表/列存在，否则全新库（migration 还没建表）启动即失败。
    #[test]
    fn fallback_guards_table_and_column() {
        let src = include_str!("schema.rs");
        let body = fallback_body(src);
        assert!(
            body.contains("sso_table_exists(db, \"sys_oper_log\")"),
            "缺表存在性守卫（全新库会启动失败）:\n{body}"
        );
        assert!(
            body.contains("sso_has_column(db, \"sys_oper_log\", \"oper_url\")"),
            "缺列存在性守卫:\n{body}"
        );
    }
}

#[cfg(test)]
mod b439_tests {
    use super::*;

    async fn migrated() -> DatabaseConnection {
        crate::repository::test_support::migrated_db()
            .await
            .expect("迁移库创建失败")
    }

    async fn exec(db: &DatabaseConnection, sql: String) {
        let echo = sql.clone();
        db.execute_raw(Statement::from_string(DatabaseBackend::Sqlite, sql))
            .await
            .unwrap_or_else(|e| panic!("执行失败: {e}\nSQL: {echo}"));
    }

    async fn label_en(db: &DatabaseConnection, code: i64) -> Option<String> {
        db.query_one_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            format!("SELECT dict_label_en FROM sys_dict_data WHERE dict_code = {code}"),
        ))
        .await
        .expect("查询失败")
        .and_then(|r| r.try_get::<Option<String>>("", "dict_label_en").ok())
        .flatten()
    }

    /// 主判据：**存量库的"伪翻译"必须被纠正成真英文**。
    ///
    /// 构造缺陷现场（把内置行改回 en == zh，即 `m20260722_000001` 那句 UPDATE 的产物），
    /// 跑兜底后逐条断言"英文与中文不同"。不用"是否非空"当判据——那正是缺陷的形态
    /// （恰好非空、恰好是中文）。
    #[tokio::test]
    async fn backfills_pseudo_translation_into_real_english() {
        let db = migrated().await;
        // 复现缺陷：整列回填成 dict_label（= 迁移 m20260722 的那条 UPDATE）
        exec(
            &db,
            "UPDATE sys_dict_data SET dict_label_en = dict_label WHERE dict_type IN \
             ('sys_user_sex','sys_show_hide','sys_normal_disable','sys_job_status',\
              'sys_job_group','sys_yes_no','sys_notice_type','sys_notice_status',\
              'sys_oper_type','sys_common_status')"
                .to_string(),
        )
        .await;
        assert_eq!(
            label_en(&db, 1).await.as_deref(),
            Some("男"),
            "前置：必须先构造出'英文==中文'的缺陷现场"
        );

        ensure_builtin_dict_label_en(&db).await.expect("回填失败");

        for row in governance::BUILTIN_DICT_ROWS {
            let got = label_en(&db, row.code)
                .await
                .unwrap_or_else(|| panic!("dict_code={} 回填后英文为空", row.code));
            assert_eq!(
                got, row.en,
                "dict_code={}（{} / {}）英文未按注册表回填",
                row.code, row.dict_type, row.zh
            );
            assert_ne!(
                got, row.zh,
                "dict_code={} 英文仍等于中文 ⇒ 前端 labelEn||labelZh 仍取中文，缺陷未修",
                row.code
            );
        }
    }

    /// 边界：**管理员手填的英文不得被启动兜底覆盖**。
    ///
    /// 若这里改成"每次都按注册表刷回去"，字典页的编辑功能就形同虚设
    /// （改完重启即还原，无日志无提示）。判据用"与注册表不同且与中文不同"的值，
    /// 确保它既不是伪翻译、也不是空值——正是兜底必须放手的第三态。
    #[tokio::test]
    async fn never_overwrites_admin_translation() {
        let db = migrated().await;
        exec(
            &db,
            "UPDATE sys_dict_data SET dict_label_en = 'HandWritten' WHERE dict_code = 1"
                .to_string(),
        )
        .await;

        ensure_builtin_dict_label_en(&db).await.expect("回填失败");

        assert_eq!(
            label_en(&db, 1).await.as_deref(),
            Some("HandWritten"),
            "管理员填过的英文被启动兜底覆盖 —— 字典页编辑功能变成重启动即还原"
        );
    }

    /// 边界：`dict_label_en IS NULL`（极老库：迁移没跑到）也必须被填上。
    #[tokio::test]
    async fn fills_null_english() {
        let db = migrated().await;
        exec(
            &db,
            "UPDATE sys_dict_data SET dict_label_en = NULL WHERE dict_code IN (6, 28)".to_string(),
        )
        .await;

        ensure_builtin_dict_label_en(&db).await.expect("回填失败");

        assert_eq!(label_en(&db, 6).await.as_deref(), Some("Enabled"));
        assert_eq!(label_en(&db, 28).await.as_deref(), Some("Success"));
    }

    /// 幂等：跑第二遍影响 0 行、值不变（否则每次启动全表写一遍，且会与管理员编辑打架）。
    #[tokio::test]
    async fn is_idempotent() {
        let db = migrated().await;
        ensure_builtin_dict_label_en(&db).await.expect("首次失败");
        let first: Vec<Option<String>> = {
            let mut v = Vec::new();
            for r in governance::BUILTIN_DICT_ROWS {
                v.push(label_en(&db, r.code).await);
            }
            v
        };

        ensure_builtin_dict_label_en(&db).await.expect("二次失败");

        for (r, before) in governance::BUILTIN_DICT_ROWS.iter().zip(first.iter()) {
            assert_eq!(
                &label_en(&db, r.code).await,
                before,
                "dict_code={} 二次执行后值变了（非幂等）",
                r.code
            );
        }
    }

    /// 形状锁：**注册表与库里实际存在的内置行必须逐条对齐**。
    ///
    /// 反面场景：将来有人往 `sys_dict_data` 里加了一行内置数据（dict_code 30+）却忘了
    /// 登记注册表 ⇒ 回填漏掉它 ⇒ 英文界面下就那一条是中文，而所有现有判据都绿
    /// （它们只遍历注册表）。故判据必须同时问"库里有注册表没有的"。
    #[tokio::test]
    async fn registry_matches_builtin_rows_in_db() {
        let db = migrated().await;
        let types: Vec<String> = governance::BUILTIN_DICT_TYPES
            .iter()
            .map(|t| format!("'{}'", t.dict_type))
            .collect();
        let rows = db
            .query_all_raw(Statement::from_string(
                DatabaseBackend::Sqlite,
                format!(
                    "SELECT dict_code FROM sys_dict_data WHERE dict_type IN ({}) ORDER BY dict_code",
                    types.join(",")
                ),
            ))
            .await
            .expect("查询失败");
        let in_db: Vec<i64> = rows
            .iter()
            .filter_map(|r| r.try_get::<i64>("", "dict_code").ok())
            .collect();
        let registered: Vec<i64> = governance::BUILTIN_DICT_ROWS
            .iter()
            .map(|r| r.code)
            .collect();
        assert_eq!(
            in_db, registered,
            "库里内置字典行与 governance 注册表不一致（新增内置数据必须登记注册表，否则回填漏种）"
        );
    }
}

#[cfg(test)]
mod b444_tests {
    //! 存量库字典缺档 / 重复的补齐与报告（b444）。
    //!
    //! ## 立的案（真机取证）
    //!
    //! b439 的启动兜底整段只做 `UPDATE`（按 `dict_code` 改 `dict_label_en`），
    //! **从不 INSERT** ⇒ 存量库里缺失的档位永远补不上。真机 `data/stepby.db`：
    //!
    //! | dict_type | 注册表 | 库里 | 后果 |
    //! | --- | --- | --- | --- |
    //! | `sys_user_sex` | 3（男/女/未知） | 2 | **「男」整档消失**（界面单选没有它、导出输出裸 `0`）|
    //! | `sys_normal_disable` | 2 | 3 | 同值重复（`dict_code` 1 与 6 都是 `0/正常`）|
    //!
    //! 成因：b439 把种子改成 `governance::BUILTIN_DICT_ROWS`（`dict_code` 重排），
    //! 老库同值行用的是旧编号 ⇒ 按 `dict_code` 更新既改不到旧行、也不删旧行。
    //!
    //! ## 为什么不用现成的 `registry_matches_builtin_rows_in_db`
    //!
    //! 那条锁跑在**干净迁移库**上（`migrated_db()`），而干净库本来就与注册表一致
    //! ⇒ 它永远看不到"存量库漂移"这个形态。必须**先把库改成漂移态**再跑兜底。

    use super::*;

    async fn migrated() -> DatabaseConnection {
        crate::repository::test_support::migrated_db()
            .await
            .expect("迁移库创建失败")
    }

    async fn exec(db: &DatabaseConnection, sql: &str) {
        db.execute_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            sql.to_string(),
        ))
        .await
        .expect("exec 失败");
    }

    /// 取某类型的 `(value, count)` 全表。
    async fn value_counts(db: &DatabaseConnection, dict_type: &str) -> Vec<(String, i64)> {
        let rows = db
            .query_all_raw(Statement::from_string(
                DatabaseBackend::Sqlite,
                format!(
                    "SELECT dict_value, COUNT(*) AS c FROM sys_dict_data \
                     WHERE dict_type = '{}' AND del_flag = '0' GROUP BY dict_value \
                     ORDER BY dict_value",
                    dict_type
                ),
            ))
            .await
            .expect("查询失败");
        rows.iter()
            .filter_map(|r| {
                let v = r.try_get::<String>("", "dict_value").ok()?;
                let c = r.try_get::<i64>("", "c").ok()?;
                Some((v, c))
            })
            .collect()
    }

    /// 存量库缺档（`sys_user_sex` 少「男」）⇒ 兜底必须补齐，且补出来的行**英文也对**。
    #[tokio::test]
    async fn missing_builtin_row_is_inserted_with_english() {
        let db = migrated().await;
        // 造出真机那种漂移态：删掉「男」（value=0）整档
        exec(
            &db,
            "DELETE FROM sys_dict_data WHERE dict_type = 'sys_user_sex' AND dict_value = '0'",
        )
        .await;
        assert_eq!(
            value_counts(&db, "sys_user_sex").await.len(),
            2,
            "前置条件：删掉后应只剩 2 档（女/未知）"
        );

        ensure_builtin_dict_label_en(&db).await.expect("兜底失败");

        let after = value_counts(&db, "sys_user_sex").await;
        assert_eq!(
            after.len(),
            3,
            "缺失档位没补上（真机上「男」就是永久缺失的）"
        );
        assert!(
            after.iter().any(|(v, _)| v == "0"),
            "补出来的行里没有 value=0 —— 补错了档等于没补"
        );
        // 英文列必须一起写上（不是 NULL），否则英文界面下新补的这档还是中文
        let en: Option<String> = db
            .query_one_raw(Statement::from_string(
                DatabaseBackend::Sqlite,
                "SELECT dict_label_en FROM sys_dict_data \
                 WHERE dict_type = 'sys_user_sex' AND dict_value = '0'"
                    .to_string(),
            ))
            .await
            .expect("查询失败")
            .and_then(|m| m.try_get::<String>("", "dict_label_en").ok());
        assert_eq!(
            en.as_deref(),
            Some("Male"),
            "补出来的行 dict_label_en 不是注册表里的英文"
        );
    }

    /// 重复行（`sys_normal_disable` 同值两行）**不删除**，但兜底必须能正常跑完。
    ///
    /// 为什么"不删"也是判据：删数据不可逆，而读侧 `dict_label_map` 后者覆盖前者、
    /// 结果仍正确。这里钉住"遇到重复不崩、也不擅自删"。
    #[tokio::test]
    async fn duplicate_rows_are_reported_not_deleted() {
        let db = migrated().await;
        // 造出真机那种重复：把 `sys_normal_disable` 的 0 档再插一行（不同 dict_code）
        exec(
            &db,
            "INSERT INTO sys_dict_data \
             (dict_code, dict_sort, dict_label, dict_label_en, dict_value, dict_type, \
              css_class, list_class, is_default, status, create_by, create_time, remark, del_flag) \
             VALUES (9001, 0, '正常', 'Enabled', '0', 'sys_normal_disable', '', 'primary', \
              'Y', '0', 'admin', '2026-01-01 00:00:00', '', '0')",
        )
        .await;
        let before = value_counts(&db, "sys_normal_disable").await;
        assert!(
            before.iter().any(|(v, c)| v == "0" && *c == 2),
            "前置条件：0 档应有 2 行（造重复失败）"
        );

        ensure_builtin_dict_label_en(&db).await.expect("兜底失败");

        let after = value_counts(&db, "sys_normal_disable").await;
        assert_eq!(
            after
                .iter()
                .find(|(v, _)| v == "0")
                .map(|(_, c)| *c)
                .unwrap_or(0),
            2,
            "兜底擅自删除了重复行 —— 删数据不可逆，清理应走一次性迁移（有撤销路径）"
        );
    }

    /// 幂等：连跑两次，第二次不新增任何行。
    #[tokio::test]
    async fn backfill_is_idempotent_after_insert() {
        let db = migrated().await;
        exec(
            &db,
            "DELETE FROM sys_dict_data WHERE dict_type = 'sys_user_sex' AND dict_value = '0'",
        )
        .await;

        ensure_builtin_dict_label_en(&db)
            .await
            .expect("第一次兜底失败");
        let first = value_counts(&db, "sys_user_sex").await;

        ensure_builtin_dict_label_en(&db)
            .await
            .expect("第二次兜底失败");
        let second = value_counts(&db, "sys_user_sex").await;

        assert_eq!(first, second, "兜底不幂等 —— 每次启动都会多插一行");
    }

    /// 补齐时 `dict_code` 被占用（老库编号漂移）⇒ 改用 max+1，不能主键冲突。
    #[tokio::test]
    async fn code_collision_falls_back_to_max_plus_one() {
        let db = migrated().await;
        // 删掉「男」，然后把它的注册表编号（1）占给另一行，模拟编号漂移
        exec(
            &db,
            "DELETE FROM sys_dict_data WHERE dict_type = 'sys_user_sex' AND dict_value = '0'",
        )
        .await;
        exec(
            &db,
            "INSERT INTO sys_dict_data \
             (dict_code, dict_sort, dict_label, dict_label_en, dict_value, dict_type, \
              css_class, list_class, is_default, status, create_by, create_time, remark, del_flag) \
             VALUES (1, 9, '占位', 'Squatter', 'x', 'sys_common_status', '', 'info', 'N', \
              '0', 'admin', '2026-01-01 00:00:00', '', '0')",
        )
        .await;

        ensure_builtin_dict_label_en(&db)
            .await
            .expect("编号冲突时补齐必须仍能成功（否则「男」永远补不上）");

        let after = value_counts(&db, "sys_user_sex").await;
        let all: Vec<String> = db
            .query_all_raw(Statement::from_string(
                DatabaseBackend::Sqlite,
                "SELECT dict_code, dict_type, dict_value FROM sys_dict_data ORDER BY dict_code"
                    .to_string(),
            ))
            .await
            .expect("q")
            .iter()
            .map(|r| {
                format!(
                    "{}:{}={}",
                    r.try_get::<i64>("", "dict_code").unwrap_or(-1),
                    r.try_get::<String>("", "dict_type").unwrap_or_default(),
                    r.try_get::<String>("", "dict_value").unwrap_or_default()
                )
            })
            .collect();
        assert!(
            after.iter().any(|(v, _)| v == "0"),
            "编号冲突导致该档没补上；现有行={:?}",
            all
        );
    }

    /// b446 主案 B：英文回填**不得按 `dict_code` 打错行**。
    ///
    /// ## 立的案（真机取证）
    ///
    /// `ensure_builtin_dict_label_en` 的两条 UPDATE 原先只按 `dict_code` 定位。
    /// `dict_code` 是历史分配的主键、各库不同：老库里 `sys_normal_disable` 的
    /// 「正常」是 `dict_code=1`，而注册表 `code=1` 是 `sys_user_sex / 0 / 男 / Male`
    /// ⇒ 那把 **`Male`** 写进了 `sys_normal_disable / 0 / 正常` 的 `dict_label_en`。
    /// 前端 `resolveDictOptions` 是 `labelEn || labelZh`（非空即采用），
    /// 于是 **en-US 界面下「正常」显示成「Male」**。
    ///
    /// 这个缺陷是 b444 补字典时引入的：b444 把"判缺失"的键改成了 `(dict_type, value)`，
    /// **漏改了"回填英文"这两条 UPDATE**——同一个函数里两种定位键并存。
    #[tokio::test]
    async fn english_backfill_must_not_cross_dict_type() {
        let db = migrated().await;
        // 造出真机那种编号漂移：让 sys_normal_disable 的「正常」占用 dict_code=1
        // （注册表里 code=1 属于 sys_user_sex 的「男」）。先腾出 1，再把自己的行改成 1。
        exec(
            &db,
            "UPDATE sys_dict_data SET dict_code = 9001 \
             WHERE dict_type = 'sys_user_sex' AND dict_value = '0'",
        )
        .await;
        exec(
            &db,
            "UPDATE sys_dict_data SET dict_code = 1 \
             WHERE dict_type = 'sys_normal_disable' AND dict_value = '0'",
        )
        .await;
        // 模拟"伪翻译"态：en == zh，让第 2 类条件命中（这是 b444 修复前的真实形态）
        exec(
            &db,
            "UPDATE sys_dict_data SET dict_label_en = dict_label \
             WHERE dict_type = 'sys_normal_disable' AND dict_value = '0'",
        )
        .await;

        ensure_builtin_dict_label_en(&db).await.expect("兜底失败");

        let en: Option<String> = db
            .query_one_raw(Statement::from_string(
                DatabaseBackend::Sqlite,
                "SELECT dict_label_en FROM sys_dict_data \
                 WHERE dict_type = 'sys_normal_disable' AND dict_value = '0' \
                 ORDER BY dict_code LIMIT 1"
                    .to_string(),
            ))
            .await
            .expect("查询失败")
            .and_then(|m| m.try_get::<String>("", "dict_label_en").ok());
        assert_eq!(
            en.as_deref(),
            Some("Enabled"),
            "sys_normal_disable/正常 的英文被写成了 {:?} —— 按 dict_code 打到了 sys_user_sex 那行（en-US 界面会把「正常」显示成 Male）",
            en
        );
        // 对照：别把 sys_user_sex 自己的英文也搞坏
        let sex_en: Option<String> = db
            .query_one_raw(Statement::from_string(
                DatabaseBackend::Sqlite,
                "SELECT dict_label_en FROM sys_dict_data \
                 WHERE dict_type = 'sys_user_sex' AND dict_value = '0'"
                    .to_string(),
            ))
            .await
            .expect("查询失败")
            .and_then(|m| m.try_get::<String>("", "dict_label_en").ok());
        assert_eq!(
            sex_en.as_deref(),
            Some("Male"),
            "sys_user_sex/男 的英文被改坏了"
        );
    }

    /// 已被打错的存量行必须**在启动时被修正**（只加 `dict_type` 限定只能防新增，治不了旧账）。
    #[tokio::test]
    async fn already_crossed_english_is_repaired() {
        let db = migrated().await;
        // 真机现状：sys_normal_disable/0 的 dict_label_en 残留 'Male'
        exec(
            &db,
            "UPDATE sys_dict_data SET dict_label_en = 'Male' \
             WHERE dict_type = 'sys_normal_disable' AND dict_value = '0'",
        )
        .await;

        ensure_builtin_dict_label_en(&db).await.expect("兜底失败");

        let en: Option<String> = db
            .query_one_raw(Statement::from_string(
                DatabaseBackend::Sqlite,
                "SELECT dict_label_en FROM sys_dict_data \
                 WHERE dict_type = 'sys_normal_disable' AND dict_value = '0' \
                 ORDER BY dict_code LIMIT 1"
                    .to_string(),
            ))
            .await
            .expect("查询失败")
            .and_then(|m| m.try_get::<String>("", "dict_label_en").ok());
        assert_eq!(
            en.as_deref(),
            Some("Enabled"),
            "已被打成 'Male' 的存量行没有被修正（只加限定只能防新增，旧账仍在）"
        );
    }

    /// 管理员**自己填的**英文不得被启动兜底覆盖（本文档第 3 条边界）。
    ///
    /// 这条是反向控制组：交叉修正的判据必须收得足够窄，否则"修 bug"就变成了
    /// "每次启动覆盖用户编辑"——比原缺陷更糟（字典页的编辑功能形同虚设）。
    #[tokio::test]
    async fn admin_written_english_is_not_overwritten() {
        let db = migrated().await;
        exec(
            &db,
            "UPDATE sys_dict_data SET dict_label_en = 'Normal (custom)' \
             WHERE dict_type = 'sys_normal_disable' AND dict_value = '0'",
        )
        .await;

        ensure_builtin_dict_label_en(&db).await.expect("兜底失败");

        let en: Option<String> = db
            .query_one_raw(Statement::from_string(
                DatabaseBackend::Sqlite,
                "SELECT dict_label_en FROM sys_dict_data \
                 WHERE dict_type = 'sys_normal_disable' AND dict_value = '0' \
                 ORDER BY dict_code LIMIT 1"
                    .to_string(),
            ))
            .await
            .expect("查询失败")
            .and_then(|m| m.try_get::<String>("", "dict_label_en").ok());
        assert_eq!(
            en.as_deref(),
            Some("Normal (custom)"),
            "管理员自己填的英文被启动兜底覆盖了 —— 字典页的编辑功能会形同虚设"
        );
    }

    /// **形状锁**：英文回填的两条 UPDATE 必须按 `(dict_type, dict_value)` 定位。
    ///
    /// ## 为什么必须有这一条（而不是只靠上面那条行为判据）
    ///
    /// 行为判据 `english_backfill_must_not_cross_dict_type` 在"定位键改回 `dict_code`"
    /// 的变异下**仍然是绿的**（本轮实测）——因为紧随其后的「交叉修正段」也按
    /// `(dict_type, value)` 定位，它会把 UPDATE 打错的行**顺手修回来**，
    /// 于是从外部观察到的最终状态一样。
    ///
    /// 这是"判据被别的路径抢先修正"的假绿（b370 记录过同形：非法邮箱先被 `garde(email)`
    /// 拒 ⇒ 用户名判据被掩蔽）。要守住"定位键本身"，只能直接观测源码形状。
    #[test]
    fn english_backfill_locates_by_semantic_key() {
        let src = include_str!("schema.rs");
        // 切出英文回填函数体（到补齐段开头为止）
        let start = src
            .find("pub(crate) async fn ensure_builtin_dict_label_en")
            .expect("ensure_builtin_dict_label_en 必须存在");
        let end = src[start..]
            .find("b444：**补齐注册表里有、库里缺失的字典行**")
            .expect("补齐段注解必须存在（形状锁的结束锚点）");
        let body = &src[start..start + end];

        // 两条 UPDATE 都必须带 dict_type 与 dict_value（语义键），且**不得**再出现
        // `WHERE dict_code = {}` 这种按历史编号定位的写法。
        assert!(
            !body.contains("WHERE dict_code = {}"),
            "英文回填又按 dict_code 定位了 —— 编号漂移会让 UPDATE 打到别的 dict_type 上\
             （真机：sys_normal_disable/正常 的英文被写成 'Male'）"
        );
        let with_type = body
            .matches("WHERE dict_type = {} AND dict_value = {}")
            .count();
        assert_eq!(
            with_type, 3,
            "英文回填的两条 UPDATE + 交叉修正必须都按 (dict_type, dict_value) 定位，实测 {with_type} 处"
        );
    }
}
