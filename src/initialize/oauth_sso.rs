// stepby-axum/src/initialize/oauth_sso.rs

use crate::config::Settings;
use crate::shared_store::{SharedStore, StoreError};
use async_trait::async_trait;
use sea_orm::{ConnectionTrait, DatabaseBackend, DatabaseConnection, Statement};
use std::sync::Arc;

/// 占位符形态（Postgres `$n`，Sqlite/MySQL `?`）
fn ph(backend: DatabaseBackend, i: usize) -> String {
    if backend == DatabaseBackend::Postgres {
        format!("${i}")
    } else {
        "?".to_string()
    }
}

/// 幂等检查表是否存在（三方言；表名/列名全部参数化，SQLite 的库表清单同样可绑定）
pub(crate) async fn sso_table_exists(db: &DatabaseConnection, table: &str) -> anyhow::Result<bool> {
    let backend = db.get_database_backend();

    let sql = match backend {
        DatabaseBackend::Sqlite => "SELECT 1 FROM sqlite_master WHERE type='table' AND name = ?",
        DatabaseBackend::Postgres => {
            "SELECT 1 FROM information_schema.tables WHERE table_name = $1 AND table_schema=current_schema() LIMIT 1"
        }
        DatabaseBackend::MySql => {
            "SELECT 1 FROM information_schema.tables WHERE table_name = ? AND table_schema=DATABASE() LIMIT 1"
        }
        backend => unreachable!("unknown backend: {backend:?}"),
    };
    Ok(!db
        .query_all_raw(Statement::from_sql_and_values(backend, sql, [table.into()]))
        .await?
        .is_empty())
}

/// 幂等检查列是否存在（三方言；SQLite 只有 PRAGMA 一条路，先钉标识符形状）
pub(crate) async fn sso_has_column(
    db: &DatabaseConnection,
    table: &str,
    column: &str,
) -> anyhow::Result<bool> {
    let backend = db.get_database_backend();
    let rows = match backend {
        DatabaseBackend::Sqlite => {
            if !crate::common::sql_dialect::is_valid_identifier(table) {
                anyhow::bail!("非法表名（SQLite PRAGMA 不支持参数绑定）: {table}");
            }
            db.query_all_raw(Statement::from_string(
                backend,
                format!("PRAGMA table_info({table})"),
            ))
            .await?
        }
        _ => {
            let schema = if backend == DatabaseBackend::Postgres {
                "table_schema=current_schema()"
            } else {
                "table_schema=DATABASE()"
            };
            let sql = format!(
                "SELECT 1 FROM information_schema.columns WHERE table_name = {} AND column_name = {} AND {schema} LIMIT 1",
                ph(backend, 1),
                ph(backend, 2)
            );
            db.query_all_raw(Statement::from_sql_and_values(
                backend,
                sql.as_str(),
                [table.into(), column.into()],
            ))
            .await?
        }
    };
    if backend == DatabaseBackend::Sqlite {
        Ok(rows.iter().any(|row| {
            // 走通道而非裸折：列名读不出来时按"该列不存在"走（后续 ADD COLUMN 若撞已存在列会响亮
            // 失败），但通道留下 WARN + 计数，故障与"真的没有这一列"在日志里分得开。
            crate::common::raw_cell::cell_text(row, "name").eq_ignore_ascii_case(column)
        }))
    } else {
        Ok(!rows.is_empty())
    }
}

/// v4 加固：幂等确保 SSO 表新列与存量数据回填（等价 m20260923_000001_sso_v4_hardening）
///
/// - sys_oauth_client：+ update_by / + del_flag（客户端软删，v2-K7/P1-5）
/// - sys_oauth_consent：auth_time → consented_at 更名（v4-R4 语义修正）、
///   + client_name_snapshot（v4-R6 名称快照）、+ del_flag（撤销=软删，v2-I7）
/// - 存量回填：consented_at ← create_time；client_name_snapshot ← 当前客户端名；
///   grant_types 去除未实现的 refresh_token（v4 §1.2）
/// - 存量明文 id_token_secret 以 `CONFIG_ENC_KEY` 加密（v3-P1'-4，读到一条加密一条）
///
/// 第九批（D10）：主密钥改为**由调用方传入**（`settings.config_enc_key`），
/// 不再在本函数内 `std::env::var("CONFIG_ENC_KEY")` 直读 —— 收敛为 Settings 单一入口，
/// 未来接 KMS/HSM 只需改配置层一处（原实现绕过配置层，是密钥读取点分散的最后一处）。
pub(crate) async fn ensure_sso_v4_columns(
    db: &DatabaseConnection,
    config_enc_key: &str,
) -> anyhow::Result<()> {
    if !sso_table_exists(db, "sys_oauth_client").await?
        || !sso_table_exists(db, "sys_oauth_consent").await?
    {
        tracing::info!("SSO 表尚未创建，跳过 v4 列检查（由 migration 负责建表）");
        return Ok(());
    }

    // ---- sys_oauth_client ----
    if !sso_has_column(db, "sys_oauth_client", "update_by").await? {
        db.execute_raw(Statement::from_string(
            db.get_database_backend(),
            "ALTER TABLE sys_oauth_client ADD COLUMN update_by VARCHAR(64) DEFAULT ''",
        ))
        .await?;
    }
    if !sso_has_column(db, "sys_oauth_client", "del_flag").await? {
        db.execute_raw(Statement::from_string(
            db.get_database_backend(),
            "ALTER TABLE sys_oauth_client ADD COLUMN del_flag VARCHAR(1) NOT NULL DEFAULT '0'",
        ))
        .await?;
    }

    // ---- sys_oauth_consent：auth_time → consented_at ----
    let has_consented_at = sso_has_column(db, "sys_oauth_consent", "consented_at").await?;
    let has_auth_time = sso_has_column(db, "sys_oauth_consent", "auth_time").await?;
    if !has_consented_at && has_auth_time {
        db.execute_raw(Statement::from_string(
            db.get_database_backend(),
            "ALTER TABLE sys_oauth_consent RENAME COLUMN auth_time TO consented_at",
        ))
        .await?;
        tracing::info!("sys_oauth_consent.auth_time 已更名为 consented_at（v4-R4）");
    } else if !has_consented_at && !has_auth_time {
        // 极旧结构缺列：直接补（无可迁移数据）
        db.execute_raw(Statement::from_string(
            db.get_database_backend(),
            "ALTER TABLE sys_oauth_consent ADD COLUMN consented_at DATETIME",
        ))
        .await?;
    }
    if !sso_has_column(db, "sys_oauth_consent", "client_name_snapshot").await? {
        db.execute_raw(Statement::from_string(
            db.get_database_backend(),
            "ALTER TABLE sys_oauth_consent ADD COLUMN client_name_snapshot VARCHAR(128) NOT NULL DEFAULT ''",
        ))
        .await?;
    }
    if !sso_has_column(db, "sys_oauth_consent", "del_flag").await? {
        db.execute_raw(Statement::from_string(
            db.get_database_backend(),
            "ALTER TABLE sys_oauth_consent ADD COLUMN del_flag VARCHAR(1) NOT NULL DEFAULT '0'",
        ))
        .await?;
    }

    // ---- 存量回填 ----
    db.execute_raw(Statement::from_string(
        db.get_database_backend(),
        "UPDATE sys_oauth_consent SET consented_at = create_time WHERE consented_at IS NULL",
    ))
    .await?;
    db.execute_raw(Statement::from_string(
        db.get_database_backend(),
        "UPDATE sys_oauth_consent SET client_name_snapshot = COALESCE(\
            (SELECT c.client_name FROM sys_oauth_client c WHERE c.client_id = sys_oauth_consent.client_id), '') \
         WHERE client_name_snapshot = ''",
    ))
    .await?;
    db.execute_raw(Statement::from_string(
        db.get_database_backend(),
        "UPDATE sys_oauth_client SET grant_types = '[\"authorization_code\"]' \
         WHERE grant_types LIKE '%refresh_token%'",
    ))
    .await?;

    // ---- 存量明文 id_token_secret 加密（fail-open：主密钥未配置时跳过，留待配置后回填）----
    //
    // ⚠️ 双重加密防线（第八批修复，P0）：
    // 原实现有**两个叠加缺陷**，导致每次启动把已加密值**再加密一次**（base64 膨胀 ×4/3），
    // 实测把 `id_token_secret` 单字段涨到 743 MB、全表 4.5 GB（启动缓慢如挂死），
    // 且 HS256 签名密钥被套娃加密 N 层（原密钥不可直接使用）：
    //   ① SQL 判据 `NOT LIKE 'enc:%'` **认不出 `enc2:`**（本函数的写入格式就是 `enc2:`，
    //      见 `crypto::ENCRYPTED_PREFIX_V2`）⇒ 每次启动都把这些行重新选出来；
    //   ② 加密调用用的是**无防重守卫**的 `encrypt_config_value`（`seal_sensitive_value`
    //      才有前缀守卫）⇒ 选出来就真加密一次。
    // 修复：① 判据由**共享常量**拼出（两个前缀都排除，杜绝再次漂移）；
    //       ② 写入改用带守卫的 `seal_sensitive_value`；③ 循环内再用
    //       `crypto::is_encrypted` 做一次 Rust 侧权威判定（纵深防御）。
    let backend = db.get_database_backend();
    let (p1, p2) = (
        crate::utils::crypto::ENCRYPTED_PREFIX,
        crate::utils::crypto::ENCRYPTED_PREFIX_V2,
    );
    let rows = db
        .query_all_raw(Statement::from_string(
            backend,
            format!(
                "SELECT sso_client_id, id_token_secret FROM sys_oauth_client \
                 WHERE id_token_secret != '' \
                   AND id_token_secret NOT LIKE '{p1}%' \
                   AND id_token_secret NOT LIKE '{p2}%'"
            ),
        ))
        .await?;
    if rows.is_empty() {
        return Ok(());
    }
    let enc_key = config_enc_key.to_string();
    if enc_key.is_empty() {
        tracing::warn!(
            "检测到 {} 条明文 id_token_secret，但 CONFIG_ENC_KEY 未配置，跳过加密（fail-open，与配置层策略一致）",
            rows.len()
        );
        return Ok(());
    }
    let mut encrypted = 0usize;
    let (ph_enc, ph_pk) = if backend == DatabaseBackend::Postgres {
        ("$1", "$2")
    } else {
        ("?", "?")
    };
    for row in rows {
        let Ok(pk) = row.try_get::<i64>("", "sso_client_id") else {
            continue;
        };
        let Ok(plain) = row.try_get::<String>("", "id_token_secret") else {
            continue;
        };
        // Rust 侧权威判定：已加密（enc:/enc2:）一律跳过，避免任何 SQL 判据漂移导致双重加密
        if crate::utils::crypto::is_encrypted(&plain) {
            continue;
        }
        match crate::utils::crypto::seal_sensitive_value(&plain, &enc_key) {
            Ok(enc) => {
                db.execute_raw(Statement::from_sql_and_values(
                    backend,
                    format!(
                        "UPDATE sys_oauth_client SET id_token_secret = {ph_enc} WHERE sso_client_id = {ph_pk}"
                    ),
                    [enc.into(), pk.into()],
                ))
                .await?;
                encrypted += 1;
            }
            Err(e) => tracing::error!("id_token_secret 回填加密失败 sso_client_id={pk}: {e}"),
        }
    }
    if encrypted > 0 {
        tracing::info!("已加密存量明文 id_token_secret {encrypted} 条（v3-P1'-4）");
    }
    Ok(())
}

/// 自检专用的"表在不在"判定：`Err` **不折成"不存在"**（b149 项 18）。
///
/// 两处启动自检（SSO 客户端自检 / 域名链路自检）都要先问"这张表存在吗"，
/// 而 `sso_table_exists` 本身是会失败的读。此前它们写 `.unwrap_or(false)`，
/// 于是一次启动期的 DB 抖动 = "这张表不存在" = 自检整项静默跳过，
/// 而日志与退出码同时表现为"一切正常"。这里把第三种结局留在日志里：
/// **动作**不变（跳过本项自检、不影响启动），变的是**归因**——运维能看出
/// 这是"没核对成"，而不是"核对过且没问题"。
pub(crate) async fn sso_table_present_for_check(db: &DatabaseConnection, table: &str) -> bool {
    match sso_table_exists(db, table).await {
        Ok(exists) => exists,
        Err(e) => {
            tracing::warn!(
                "启动自检无法判定 {table} 是否存在（本项未核对，不等于核对过且没问题）：{e}——共享库或连接异常时请复核后重启，自检会在下一次启动重新执行"
            );
            false
        }
    }
}

/// v4 §1.3 / §10：SSO 启动自检（仅告警，不阻断启动）
///
/// 1. SSO 启用时 issuer 必须为 https（本机回环豁免，validate_secrets 已硬校验，此处兜底告警）；
/// 2. 存量 client_id 与平台 JWT 命名空间（audience/issuer）碰撞 → 告警（新客户端已被
///    add_client 保留字校验拦截，存量只提示管理员整改）。
pub(crate) async fn sso_startup_self_check(db: &DatabaseConnection, settings: &Settings) {
    if !settings.sso.enabled {
        return;
    }
    if !sso_table_present_for_check(db, "sys_oauth_client").await {
        return;
    }
    let issuer = settings.sso.issuer.trim();
    if issuer.is_empty() {
        tracing::warn!("SSO 启动自检：issuer 未配置（SSO_ISSUER），发现文档将回退请求 base_url");
    }
    let audience = settings.jwt.audience.trim();
    let jwt_issuer = settings.jwt.issuer.trim();
    let backend = db.get_database_backend();
    for reserved in [audience, jwt_issuer] {
        if reserved.is_empty() {
            continue;
        }
        let sql = format!(
            "SELECT COUNT(*) AS c FROM sys_oauth_client WHERE client_id = {}",
            ph(backend, 1)
        );
        // 自检本身不影响启动，但"查不了"与"查了没有撞名"必须可区分：原形状是
        // `if let Ok(Some(row)) = …await` ⇒ 查询失败时这条自检静默不执行，
        // 而日志上"没有 WARN"读起来和"检查通过"一模一样（b89 项 13 的判据形状）。
        // 绑定而非拼接：audience/issuer 来自配置，配置里一个单引号就能让语句变形。
        match db
            .query_one_raw(Statement::from_sql_and_values(
                backend,
                sql.as_str(),
                [reserved.into()],
            ))
            .await
        {
            Ok(Some(row)) => {
                // 折成 0 会让"撞名检查"在解码失败时静默通过（这条检查存在的意义就是发现问题）
                match crate::common::raw_cell::required_i64(&row, "c") {
                    Ok(count) if count > 0 => tracing::warn!(
                        "SSO 启动自检：存在与平台 JWT 命名空间撞名的 client_id='{reserved}'，请尽快整改（v4 §1.3）"
                    ),
                    Ok(_) => {}
                    Err(e) => tracing::warn!(
                        "SSO 启动自检：client_id='{reserved}' 的撞名计数读不出来，本轮未能确认命名空间冲突: {e}"
                    ),
                }
            }
            Ok(None) => {}
            Err(e) => tracing::warn!(
                "SSO 启动自检：查询 sys_oauth_client 撞名 client_id 失败，本项未核对（不影响启动）: {e}"
            ),
        }
    }
}

/// 台账 MT-4 / E-2（第十批）：域名链路「**静默失效**」启动自检。
///
/// ## 为什么需要它
/// `middleware/tenant_host.rs` 仅在**直连 peer ∈ `server.trusted_proxies`** 时采信
/// `X-Tenant-Code` / `Host`；若生产反代未把网关 IP 段写入该白名单，域名链路会
/// **静默退化**为 `HostTenant(None)`（无异常、无日志、页面照常）——排障成本极高。
///
/// ## 判据（只报"确定不一致"的组合）
/// `trusted_proxies` 为空 **且** `sys_tenant_domain` 存在启用中的绑定行
/// ⇒ 已配置租户域名却永不生效。此组合在开发/单机环境属**正常**
/// （未部署反代、无域名绑定），故仅在"确有域名绑定"时才告警，避免噪音。
///
/// ## 边界
/// - **仅告警不阻断**（与 3.7 SSO 自检同口径：存量部署允许先启动后整改）；
/// - 数据隔离**不因此失效**：JWT `tid` 经 `common::tenant::tenant_scope` 仍强制过滤，
///   降级仅失去"按 host 判定租户 / host×tid 一致性校验"，不产生跨租户数据泄漏；
/// - 表缺失 ⇒ 静默返回（无表即无域名绑定，属正常态）；查询失败 ⇒ **WARN 后返回**
///   （b89 项 13：自检"没跑成"必须与"跑了且没问题"可区分，否则日志里两种结局同形）。
///
/// 返回值：**已告警时**返回可解析的域名绑定数（`Some(count)`），否则 `None`。
/// "可解析"口径与 `find_active_by_domain` 一致（`del_flag='0' + status='0' + verify_status='1'`）。
/// 之所以把"是否告警"作为返回值暴露，是为了让本自检**可被断言**（见
/// `tenant_host_chain_self_check_tests`）——只写日志的检查无法证伪。
pub(crate) async fn tenant_host_chain_self_check(
    db: &DatabaseConnection,
    trusted_proxies: &[String],
) -> Option<i64> {
    if !trusted_proxies.is_empty() {
        return None;
    }
    if !sso_table_present_for_check(db, "sys_tenant_domain").await {
        return None;
    }
    // 口径与真实的 host→tid 解析源严格一致（`SysTenantDomainRepository::find_active_by_domain`：
    // del_flag='0' + status='0' + verify_status='1'）——只有"**可解析**的绑定"配合空白名单
    // 才是**确定**的静默失效；未验证/已停用的绑定不参与解析，不应产生误报。
    let sql = "SELECT COUNT(*) AS c FROM sys_tenant_domain \
               WHERE del_flag = '0' AND status = '0' AND verify_status = '1'";
    match db
        .query_one_raw(Statement::from_string(db.get_database_backend(), sql))
        .await
    {
        Ok(Some(row)) => {
            // 计数列读不出来**不得折成 0**（0 = "没有可解析绑定" = 不告警，
            // 与"读不出这一列"是两件事；b149 项 18）
            let count = match row.try_get::<i64>("", "c") {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!(
                        "域名链路自检：无法按 BIGINT 读出 sys_tenant_domain 的计数列（列形状/affinity 与预期不符），本项**未核对**：{e}"
                    );
                    return None;
                }
            };
            if count > 0 {
                tracing::warn!(
                    active_domains = count,
                    "域名链路自检：server.trusted_proxies 为空但已存在 {count} 条**可解析**的租户域名绑定\
                     （启用 + 已校验）⇒ host→租户 解析将**静默失效**（header 一律不采信）。请在生产反代\
                     环境中把网关 IP 段写入 server.trusted_proxies（台账 MT-4 / E-2；数据隔离不受影响，\
                     仅失去 host 维度）。"
                );
                return Some(count);
            }
        }
        Ok(None) => {}
        Err(e) => tracing::warn!(
            "域名链路自检：查询 sys_tenant_domain 失败，本项未核对（不影响启动）: {e}"
        ),
    }
    None
}

/// v5-D2：为存量 RS256 客户端补生成 RSA-2048 私钥（幂等：仅处理 rsa_private_key 为
/// NULL 且 id_token_alg='RS256' 的行）。PKCS#8 PEM 按 CONFIG_ENC_KEY 信封加密落库
/// （key 未配置时明文，迁移期策略与 v5-E6 一致）；CONFIG_ENC_KEY 未配置时整体跳过。
pub(crate) async fn ensure_sso_rs256_keys(
    db: &DatabaseConnection,
    enc_key: &str,
) -> anyhow::Result<()> {
    if !sso_table_exists(db, "sys_oauth_client").await? {
        return Ok(());
    }
    // v5-D2/D5：存量库启动不跑 Migrator::up——先幂等补列（id_token_alg/rsa_private_key/
    // subject_type），否则下方查询因缺列直接失败（真实运行验证发现的启动阻断）
    if !sso_has_column(db, "sys_oauth_client", "id_token_alg").await? {
        db.execute_raw(Statement::from_string(
            db.get_database_backend(),
            "ALTER TABLE sys_oauth_client ADD COLUMN id_token_alg VARCHAR(8) NOT NULL DEFAULT 'RS256'"
                .to_string(),
        ))
        .await?;
        tracing::info!("sys_oauth_client.id_token_alg 列已补建（v5-D2 存量库兜底）");
    }
    if !sso_has_column(db, "sys_oauth_client", "rsa_private_key").await? {
        db.execute_raw(Statement::from_string(
            db.get_database_backend(),
            "ALTER TABLE sys_oauth_client ADD COLUMN rsa_private_key TEXT".to_string(),
        ))
        .await?;
        tracing::info!("sys_oauth_client.rsa_private_key 列已补建（v5-D2 存量库兜底）");
    }
    if !sso_has_column(db, "sys_oauth_client", "subject_type").await? {
        db.execute_raw(Statement::from_string(
            db.get_database_backend(),
            "ALTER TABLE sys_oauth_client ADD COLUMN subject_type VARCHAR(8) NOT NULL DEFAULT 'public'"
                .to_string(),
        ))
        .await?;
        tracing::info!("sys_oauth_client.subject_type 列已补建（v5-D5 存量库兜底）");
    }
    if enc_key.is_empty() {
        tracing::warn!("CONFIG_ENC_KEY 未配置：跳过 RS256 密钥生成（v5-D2，下次启动重试）");
        return Ok(());
    }
    let backend = db.get_database_backend();
    let select_sql = "SELECT sso_client_id AS pk, client_id AS cid FROM sys_oauth_client \
                      WHERE rsa_private_key IS NULL AND id_token_alg = 'RS256'";
    let rows = db
        .query_all_raw(Statement::from_string(backend, select_sql))
        .await?;
    for row in rows {
        // pk 是下面 UPDATE 的 WHERE 键：折成 0 会把私钥写到 `sso_client_id = 0` 那行（若存在）
        // 或一行都不写——而 keygen 已经跑完，日志还会打"已生成"。这一列必须严格读，读不出来就跳过
        // 本客户端：`rsa_private_key IS NULL` 仍是筛选条件，下次启动自愈。
        let Ok(pk) = crate::common::raw_cell::required_i64(&row, "pk") else {
            tracing::error!(
                "v5-D2 RSA 密钥回填跳过：sso_client_id 读不出来，不得按 0 更新（会写错行或写空）"
            );
            continue;
        };
        // cid 只是日志归属，不参与写侧 ⇒ 走缺省档（空串 + WARN + 计数）
        let cid = crate::common::raw_cell::cell_text(&row, "cid");
        // v5-D2 修正：keygen 在专用大栈线程执行（tokio 栈上 stack overflow 硬崩，
        // 与 sso_service::generate_rsa_private_pem 同款防护）
        let pem = match tokio::task::spawn_blocking(|| {
            crate::service::sso_service::generate_rsa_private_pem()
        })
        .await
        {
            Ok(Ok(p)) => p,
            Ok(Err(e)) => {
                tracing::error!("v5-D2 RSA 生成失败 client_id={cid}: {}", e);
                continue;
            }
            Err(e) => {
                tracing::error!("v5-D2 RSA keygen 任务失败 client_id={cid}: {}", e);
                continue;
            }
        };
        let sealed = match crate::utils::crypto::seal_sensitive_value(&pem, enc_key) {
            Ok(s) => s,
            Err(e) => {
                tracing::error!("v5-D2 RSA 私钥加密失败 client_id={cid}: {}", e);
                continue;
            }
        };
        // 私钥密文原先把单引号手工翻倍后拼进 SQL——手写转义只要有一处漏（或将来
        // 改成别的引号规则）就是注入；绑定参数让"值里有什么字符"与语句结构无关。
        let update_sql = format!(
            "UPDATE sys_oauth_client SET rsa_private_key = {} WHERE sso_client_id = {}",
            ph(backend, 1),
            ph(backend, 2)
        );
        db.execute_raw(Statement::from_sql_and_values(
            backend,
            update_sql.as_str(),
            [sealed.into(), pk.into()],
        ))
        .await?;
        tracing::info!("v5-D2 已为存量客户端生成 RS256 密钥 client_id={cid}");
    }
    Ok(())
}

/// v5-E1：consent 组合唯一索引兜底（幂等）——清软删行、同 (user_id, client_id)
/// 去重（保留最早）、建唯一索引 uq_sso_consent_user_client。与迁移
/// m20260924_000002_sso_consent_unique 等价；索引已存在时容错跳过。
pub(crate) async fn ensure_sso_consent_unique(db: &DatabaseConnection) -> anyhow::Result<()> {
    if !sso_table_exists(db, "sys_oauth_consent").await? {
        return Ok(());
    }
    let backend = db.get_database_backend();
    // 去重 DELETE：MySQL 不允许 DELETE 目标表同时出现在子查询 FROM（1093），
    // 派生表包裹（物化）后三方言等价，与迁移侧 SQL 一致
    let dedup_sql = "DELETE FROM sys_oauth_consent WHERE consent_id NOT IN (\
         SELECT keep_id FROM (\
         SELECT MIN(consent_id) AS keep_id FROM sys_oauth_consent GROUP BY user_id, client_id\
         ) keep_rows)";
    let stmts = [
        "DELETE FROM sys_oauth_consent WHERE del_flag = '2'",
        dedup_sql,
    ];
    for sql in stmts {
        db.execute_raw(Statement::from_string(backend, sql.to_string()))
            .await?;
    }
    // 唯一索引：统一走 `migration::ensure_index_ddl`（先按方言探测存在性、必要时
    // SAVEPOINT 隔离）。吞错误文案的旧写法在 PG 上是结构性错误——sea-orm 一条迁移
    // 一个事务，事务里首错即 aborted，吞掉首错等于废掉本函数后续所有语句（批七十七 R-11）。
    migration::ensure_index_ddl(
        db,
        "CREATE UNIQUE INDEX uq_sso_consent_user_client \
         ON sys_oauth_consent (user_id, client_id)",
    )
    .await?;
    Ok(())
}

/// v5-E6：运行期敏感凭据存量明文回填 + 密钥轮换重写（幂等）。
///
/// 范围（EncryptedString 列，与实体派生态双向对账）：
/// - `sys_oauth_provider.client_secret`（第三方 OAuth 客户端密钥）
/// - `sys_oauth_user.access_token` / `refresh_token`（第三方用户令牌）
/// - `sys_msg_channel.config_json`（渠道配置，含 SMTP 凭据）
/// - `sys_web_hook.secret`（回调 HMAC 签名密钥）
///
/// 以及不在 EncryptedString 派生清单内的手写/可空敏感字段（同标准信封加密）：
/// - `sys_config.config_value` 中的敏感键（AI api_key、S3 secret_key、MaxMind 凭据）
/// - `sys_oauth_client.id_token_secret` / `rsa_private_key`
/// - `sys_pat.secret_key`
///
/// 规则：CONFIG_ENC_KEY 未配置 → 跳过（fail-open，下次启动重试）；
/// 明文 → `seal_sensitive_value` 加密 UPDATE；带信封但当前钥匙解不开/格式非当前
/// （v1/v2、`enc3:k0`、轮换前旧密钥写入的 `enc3:k1`）→ 用 `previous` 旧密钥回退解密后
/// 以当前密钥重写为 `enc3:k1`；已是当前密钥可解的 `enc3:k1` → 幂等跳过。
/// 解密/更新失败保持原值并告警，下轮启动重试（不"修"坏数据）。
pub(crate) async fn ensure_runtime_secrets_encrypted(db: &DatabaseConnection, enc_key: &str) {
    if enc_key.is_empty() {
        tracing::warn!("CONFIG_ENC_KEY 未配置：跳过运行期敏感凭据存量明文回填（v5-E6）");
        return;
    }
    // (表, 主键列, 敏感列)
    //
    // ⚠ 这份清单**不由人记得**：`initialize::encrypted_backfill_contract` 按
    // `src/entity/*.rs` 的列类型派生采集面做双向对账——新增 `EncryptedString` 列却没登记、
    // 登记了但实体已不再是密文列、主键列与实体不一致，三种形状各红一条腿。
    // 通用层写侧的降级明文（密钥未配 / seal 失败）**只能靠这里回填自愈**，漏登记 = 永久明文。
    const TARGETS: &[(&str, &str, &str)] = &[
        ("sys_oauth_provider", "provider_id", "client_secret"),
        ("sys_oauth_user", "oauth_id", "access_token"),
        ("sys_oauth_user", "oauth_id", "refresh_token"),
        ("sys_msg_channel", "channel_id", "config_json"),
        ("sys_web_hook", "id", "secret"),
    ];
    let backend = db.get_database_backend();
    let previous_key = crate::utils::crypto::runtime_previous_key();
    let mut sealed_total = 0usize;
    let mut reencrypted_total = 0usize;
    for (table, pk, col) in TARGETS {
        let select_sql = format!(
            "SELECT {pk} AS pk, {col} AS val FROM {table} WHERE {col} IS NOT NULL AND {col} != ''"
        );
        let rows = match db
            .query_all_raw(Statement::from_string(backend, select_sql))
            .await
        {
            Ok(r) => r,
            Err(e) => {
                // 表可能不存在（极旧存量库），warn 并继续下一目标
                tracing::warn!("v5-E6 回填读取 {table}.{col} 失败（跳过）: {}", e);
                continue;
            }
        };
        for row in rows {
            let pk_val = match row.try_get::<i64>("", "pk") {
                Ok(v) => v,
                Err(_) => continue,
            };
            let val = match row.try_get::<String>("", "val") {
                Ok(v) => v,
                Err(_) => continue,
            };
            // 明文 → seal（enc3:k1）；带信封 → 判断是否已是当前密钥可解的 k1，
            // 否则用 previous 回退解密后重写（覆盖 v1/v2、k0、旧密钥 k1）
            let was_encrypted = crate::utils::crypto::is_encrypted(&val);
            let rewritten = if was_encrypted {
                crate::utils::crypto::rewrap_encrypted_value_with_previous(
                    &val,
                    enc_key,
                    previous_key,
                )
            } else {
                crate::utils::crypto::seal_sensitive_value(&val, enc_key).map(Some)
            };
            let sealed = match rewritten {
                Ok(Some(s)) => s,
                Ok(None) => continue, // 已是当前密钥可解的 enc3:k1，幂等跳过
                Err(e) => {
                    tracing::warn!(
                        "v5-E6 存量密文迁移失败（保持原值，下轮重试） {table}.{col} pk={pk_val}: {}",
                        e
                    );
                    continue;
                }
            };
            // 表/列/主键名取自上面的常量 TARGETS，值一律绑定：手写 `replace('\'', "''")`
            // 只要有一处漏（或将来引号规则变化）就是注入，且密文里出现引号并不罕见。
            let update_sql = format!(
                "UPDATE {table} SET {col} = {} WHERE {pk} = {}",
                ph(backend, 1),
                ph(backend, 2)
            );
            if let Err(e) = db
                .execute_raw(Statement::from_sql_and_values(
                    backend,
                    update_sql.as_str(),
                    [sealed.into(), pk_val.into()],
                ))
                .await
            {
                tracing::error!("v5-E6 回填更新失败 {table}.{col} pk={pk_val}: {}", e);
                continue;
            }
            if was_encrypted {
                reencrypted_total += 1;
            } else {
                sealed_total += 1;
            }
        }
    }

    // 手写加密/可空字段（实体列类型不是 EncryptedString，不能混进 TARGETS 契约数组）：
    // 同标准信封加密，不重写的话轮换结束清空 PREVIOUS 后这些字段将永久解不开。
    let mut stats = SecretRewrapStats::default();
    // 1) sys_config 敏感键（b639：清单收敛到 governance::SEALED_CONFIG_KEYS 单一事实源）
    let config_keys = governance::SEALED_CONFIG_KEYS;
    let placeholders: Vec<String> = (1..=config_keys.len()).map(|i| ph(backend, i)).collect();
    let config_where = format!("AND config_key IN ({})", placeholders.join(", "));
    let config_params: Vec<sea_orm::Value> = config_keys
        .iter()
        .map(|key| (*key).to_string().into())
        .collect();
    rewrap_secret_column(
        db,
        "sys_config",
        "config_id",
        false,
        "config_value",
        &config_where,
        config_params,
        enc_key,
        previous_key,
        &mut stats,
    )
    .await;
    // 2) sys_oauth_client 的 id_token_secret 与可空 rsa_private_key
    for col in ["id_token_secret", "rsa_private_key"] {
        rewrap_secret_column(
            db,
            "sys_oauth_client",
            "sso_client_id",
            false,
            col,
            "",
            Vec::new(),
            enc_key,
            previous_key,
            &mut stats,
        )
        .await;
    }
    // 3) sys_pat.secret_key（主键 pat_id 是 String；可空列）
    rewrap_secret_column(
        db,
        "sys_pat",
        "pat_id",
        true,
        "secret_key",
        "",
        Vec::new(),
        enc_key,
        previous_key,
        &mut stats,
    )
    .await;
    sealed_total += stats.sealed;
    reencrypted_total += stats.reencrypted;

    if sealed_total > 0 {
        tracing::info!("v5-E6 已加密回填运行期敏感凭据 {sealed_total} 条");
    }
    if reencrypted_total > 0 {
        tracing::info!(
            "G-14/b647 密钥轮换/格式迁移：存量信封已以当前算法/密钥重写为 {}{} 共 {reencrypted_total} 条",
            crate::utils::crypto::runtime_encryption_algorithm().envelope_prefix(),
            crate::utils::crypto::CURRENT_KEY_ID
        );
    }
}

#[derive(Default)]
struct SecretRewrapStats {
    sealed: usize,
    reencrypted: usize,
}

enum SecretPkValue {
    Int(i64),
    Str(String),
}

impl SecretPkValue {
    fn label(&self) -> String {
        match self {
            Self::Int(v) => v.to_string(),
            Self::Str(v) => v.clone(),
        }
    }

    fn into_value(self) -> sea_orm::Value {
        match self {
            Self::Int(v) => v.into(),
            Self::Str(v) => v.into(),
        }
    }
}

/// 重写单张表的一列敏感值（主键支持 i64 / String；空值与 NULL 行跳过）。
///
/// `extra_where` 以 ` AND ...` 开头，参数占位符由调用方按后端编号并用 `params` 绑定。
/// 表/列/主键名仅来自本文件内硬编码常量，值一律参数绑定。
#[allow(clippy::too_many_arguments)]
async fn rewrap_secret_column(
    db: &DatabaseConnection,
    table: &str,
    pk_col: &str,
    pk_is_text: bool,
    val_col: &str,
    extra_where: &str,
    params: Vec<sea_orm::Value>,
    enc_key: &str,
    previous_key: Option<&str>,
    stats: &mut SecretRewrapStats,
) {
    let backend = db.get_database_backend();
    let select_sql = format!(
        "SELECT {pk_col} AS pk, {val_col} AS val FROM {table} \
         WHERE {val_col} IS NOT NULL AND {val_col} != '' {extra_where}"
    );
    let rows = match db
        .query_all_raw(Statement::from_sql_and_values(
            backend,
            select_sql.as_str(),
            params,
        ))
        .await
    {
        Ok(rows) => rows,
        Err(e) => {
            tracing::warn!(
                "v5-E6 敏感列重写读取 {table}.{val_col} 失败（跳过，可能为极旧库缺列）: {}",
                e
            );
            return;
        }
    };
    for row in rows {
        let pk = if pk_is_text {
            match row.try_get::<String>("", "pk") {
                Ok(v) => SecretPkValue::Str(v),
                Err(_) => continue,
            }
        } else {
            match row.try_get::<i64>("", "pk") {
                Ok(v) => SecretPkValue::Int(v),
                Err(_) => continue,
            }
        };
        let val = match row.try_get::<String>("", "val") {
            Ok(v) => v,
            Err(_) => continue,
        };
        let pk_label = pk.label();
        let was_encrypted = crate::utils::crypto::is_encrypted(&val);
        let rewritten = if was_encrypted {
            crate::utils::crypto::rewrap_encrypted_value_with_previous(&val, enc_key, previous_key)
        } else {
            crate::utils::crypto::seal_sensitive_value(&val, enc_key).map(Some)
        };
        let new_val = match rewritten {
            Ok(Some(v)) => v,
            Ok(None) => continue,
            Err(e) => {
                tracing::warn!(
                    "v5-E6 敏感列重写失败（保持原值，下轮重试） {table}.{val_col} pk={pk_label}: {}",
                    e
                );
                continue;
            }
        };
        let update_sql = format!(
            "UPDATE {table} SET {val_col} = {} WHERE {pk_col} = {}",
            ph(backend, 1),
            ph(backend, 2)
        );
        if let Err(e) = db
            .execute_raw(Statement::from_sql_and_values(
                backend,
                update_sql.as_str(),
                [new_val.into(), pk.into_value()],
            ))
            .await
        {
            tracing::error!(
                "v5-E6 敏感列重写更新失败 {table}.{val_col} pk={pk_label}: {}",
                e
            );
            continue;
        }
        if was_encrypted {
            stats.reencrypted += 1;
        } else {
            stats.sealed += 1;
        }
    }
}

/// 密钥轮换回填：Redis 中持久化的 TOTP 启用密钥（`totp:enabled:{user_id}`，10 年 TTL）
/// 与数据库列同标准信封加密，轮换后必须迁移为当前密钥的 `enc3:k1`，否则清空
/// PREVIOUS 后 2FA 用户会被锁死。幂等：当前密钥可解的 k1 跳过；写回失败保留旧值并告警。
/// 待验证的 `totp:pending:*` 仅 600s TTL，靠读取回退自然过期，不在重写范围。
pub(crate) async fn rewrap_totp_enabled_secrets(store: &dyn SharedStore, enc_key: &str) {
    if enc_key.is_empty() {
        return;
    }
    let keys = match store.scan("totp:enabled:*", None).await {
        Ok(keys) => keys,
        Err(e) => {
            tracing::warn!(
                "v5-E6 TOTP 启用密钥重写扫描失败（跳过，下轮启动重试）: {}",
                e
            );
            return;
        }
    };
    let previous_key = crate::utils::crypto::runtime_previous_key();
    let mut reencrypted = 0usize;
    let mut sealed = 0usize;
    for key in keys {
        let val = match store.get(&key).await {
            Ok(Some(v)) => v,
            Ok(None) => continue,
            Err(e) => {
                tracing::warn!("v5-E6 TOTP 启用密钥读取失败（跳过） key={key}: {}", e);
                continue;
            }
        };
        // 旧版无密钥迁移期可能落过明文：同数据库列口径补 seal；带信封则判断当前钥匙是否
        // 可解，解不开/格式旧则用 previous 回退后重写为当前密钥的 enc3:k1。
        let was_encrypted = crate::utils::crypto::is_encrypted(&val);
        let rewritten = if was_encrypted {
            crate::utils::crypto::rewrap_encrypted_value_with_previous(&val, enc_key, previous_key)
        } else {
            crate::utils::crypto::seal_sensitive_value(&val, enc_key).map(Some)
        };
        match rewritten {
            Ok(None) => continue,
            Ok(Some(new_val)) => {
                if new_val == val {
                    continue;
                }
                if let Err(e) = store
                    .set_ex(
                        &key,
                        &new_val,
                        crate::handler::totp_handler::TOTP_ENABLED_TTL_SECS,
                    )
                    .await
                {
                    // 保留旧值，下轮启动重试（旧值仍在读侧回退窗口内可解）
                    tracing::warn!("v5-E6 TOTP 启用密钥写回失败（保留旧值） key={key}: {}", e);
                    continue;
                }
                if was_encrypted {
                    reencrypted += 1;
                } else {
                    sealed += 1;
                }
            }
            Err(e) => {
                tracing::warn!("v5-E6 TOTP 启用密钥重写失败（保持原值） key={key}: {}", e);
            }
        }
    }
    if sealed > 0 {
        tracing::info!("v5-E6 TOTP 启用密钥已加密回填 {sealed} 条（旧明文）");
    }
    if reencrypted > 0 {
        tracing::info!(
            "G-14/b647 密钥轮换/格式迁移：Redis TOTP 启用密钥已重写为 {}{} 共 {reencrypted} 条",
            crate::utils::crypto::runtime_encryption_algorithm().envelope_prefix(),
            crate::utils::crypto::CURRENT_KEY_ID
        );
    }
}

/// v5-S1：SSO/OIDC 公开端点限流分档（存量库兜底，幂等）。
///
/// 与迁移 m20260924_000001_sso_rate_limit_tiers 等价：rate_limit 中间件先按
/// route_pattern 精确匹配、未命中回退 '*'；此处为不跑 Migrator::up 的存量库
/// 以「查存在 → 缺则 INSERT」补齐五条分档（应用层判存，跨 SQLite/PG/MySQL 稳定）。
/// 已有同 pattern 行（运维自调）不覆盖。生效时机：下次启动或 Redis 配置缓存过期。
pub(crate) async fn ensure_sso_rate_limit_tiers(db: &DatabaseConnection) -> anyhow::Result<()> {
    if !sso_table_exists(db, "sys_rate_limit").await? {
        return Ok(()); // 极旧存量库无限流表（理论不可达，防御性跳过）
    }
    const TIERS: &[(&str, u32, f64, &str)] = &[
        (
            "/sso/token",
            30,
            0.5,
            "SSO 令牌兑换（机器对机器，严档防暴力试 secret）",
        ),
        (
            "/sso/authorize",
            60,
            1.0,
            "SSO 授权端点（浏览器导航，中档）",
        ),
        ("/sso/logout", 30, 0.5, "SSO 登出（低频严档）"),
        (
            "/sso/userinfo",
            120,
            2.0,
            "SSO 用户信息（RP 高频会话校验，宽档）",
        ),
        (
            "/.well-known/openid-configuration",
            60,
            1.0,
            "OIDC 发现文档（RP 启动期拉取，中档）",
        ),
    ];
    let backend = db.get_database_backend();
    for (pattern, capacity, refill, description) in TIERS {
        let count_sql =
            format!("SELECT COUNT(*) AS c FROM sys_rate_limit WHERE route_pattern = '{pattern}'");
        let exists = match db
            .query_one_raw(Statement::from_string(backend, count_sql))
            .await?
        {
            Some(row) => match crate::common::raw_cell::required_i64(&row, "c") {
                Ok(count) => count > 0,
                // 折成"不存在"会紧接着走 plain INSERT ⇒ 撞 route_pattern 唯一键 ⇒ `.await?`
                // 把整个启动打断，报的还是 SQL 错而不是"计数读不出来"。跳过本档 = 本轮不播种，
                // 下一轮自愈（这一族是"只补缺失"，不是不可逆迁移）。
                Err(e) => {
                    tracing::warn!(
                        "SSO 限流分档 {pattern} 的存在性计数读不出来，本轮跳过该档: {e}"
                    );
                    continue;
                }
            },
            // COUNT(*) 恒有一行；空结果集同样按"判不了"处理，不得当成"不存在"
            None => {
                tracing::warn!("SSO 限流分档 {pattern} 的存在性探测返回空结果集，本轮跳过该档");
                continue;
            }
        };
        if exists {
            continue;
        }
        // 落库时间必须走 UTC 口径（`now_naive()`），不得用本机挂钟：
        // 批七十四 B1 实测本行原为 `chrono::Local::now()` ⇒ 同一库内 SSO 限流档的
        // create_time 比运行期写入的其余行快 8 小时，`db_state_audit` 的"未来时间"
        // 检查看不到它（该检查仅在 UTC+ 时区暴露问题，见台账 §3.2-3 负偏移盲区）。
        let now = crate::common::datetime::now_naive().format("%Y-%m-%d %H:%M:%S");
        let insert_sql = format!(
            "INSERT INTO sys_rate_limit (route_pattern, capacity, refill_per_second, enabled, description, create_by, create_time, update_by, update_time) \
             VALUES ('{pattern}', {capacity}, {refill}, TRUE, '{description}', 'admin', '{now}', 'admin', '{now}')"
        );
        db.execute_raw(Statement::from_string(backend, insert_sql))
            .await?;
        tracing::info!("已插入 SSO 限流分档 route_pattern={pattern}");
    }
    Ok(())
}

/// 读取一条 `SELECT COUNT(*) AS c ...` 的结果（跨方言返回 i64）。
///
/// 读不出来一律上抛，不折成 0：两个调用点都拿"== 0"决定"这一档/这一行要不要播种"，
/// 折成 0 会紧接着对已存在的行发 plain `INSERT`（显式主键 ⇒ 撞唯一键，`.await?` 打断启动，
/// 报的还是 SQL 错而不是"计数读不出来"）。计数判不了就说判不了。
pub(crate) async fn count_scalar(db: &DatabaseConnection, sql: String) -> anyhow::Result<i64> {
    let backend = db.get_database_backend();
    let row = db
        .query_one_raw(Statement::from_string(backend, sql))
        .await?;
    let Some(row) = row else {
        return Err(anyhow::anyhow!(
            "COUNT 查询返回空结果集（COUNT(*) 恒有一行）⇒ 无法判定计数，不得按 0 处理"
        ));
    };
    crate::common::raw_cell::required_i64(&row, "c").map_err(anyhow::Error::msg)
}

/// 存量转写的幂等标记（SETNX）。
const LEGACY_MARKER: &str = "sso:v4_legacy_at_migrated";
/// 历史 JWT 型 SSO 访问令牌的绑定键前缀。
const LEGACY_AT_PREFIX: &str = "sso:at:";
/// 历史 JWT 型 SSO AT 的最大剩余寿命 = 平台 JWT TTL 上限（expire_hours ≤ 24h）
const LEGACY_TTL_FLOOR_SECS: i64 = 86_400;
/// 幂等标记 TTL。原实现为无 TTL 的永久 SETNX；trait 的 NX 语义统一带 TTL，
/// 取 10 年近似"永久"（标记丢失的最坏后果 = 重跑一次幂等转写，无害）。
const MARKER_TTL_SECS: u64 = 10 * 365 * 24 * 3600;

/// 存量转写所需的共享态能力（本作业只依赖这五件事）。
///
/// 抽窄 trait 的两个理由与 [`crate::service::sso_service`] 的 `TokenRevokeOps` 同源：
///
/// 1. **注入式证伪**：「标记必须按结局交还」这条判据要求能构造出"SCAN 读不出来""某条绑定
///    登记失败"这类真实存储不会配合的断面。`SharedStore` 有三十余个方法，为测四条分支
///    实现整张 trait，写出来的桩与生产行为没有关系，还会随 trait 增长长期腐化。
/// 2. **把纪律写进签名**：这里刻意**不给 `scan` 开 `max` 形参**——安全吊销必须扫到尾，
///    截断版结构上无法被请求。旧实现靠注释守这一条，而注释不承重。
#[async_trait]
trait LegacyAtOps: Send + Sync {
    async fn set_nx_ex(&self, key: &str, val: &str, ttl_secs: u64) -> Result<bool, StoreError>;
    async fn scan(&self, pattern: &str) -> Result<Vec<String>, StoreError>;
    async fn get(&self, key: &str) -> Result<Option<String>, StoreError>;
    async fn del(&self, keys: &[String]) -> Result<u64, StoreError>;
    async fn revocation_add(&self, hash: &str, exp_at: i64, source: &str)
    -> Result<(), StoreError>;
}

#[async_trait]
impl LegacyAtOps for dyn SharedStore {
    async fn set_nx_ex(&self, key: &str, val: &str, ttl_secs: u64) -> Result<bool, StoreError> {
        SharedStore::set_nx_ex(self, key, val, ttl_secs).await
    }
    async fn scan(&self, pattern: &str) -> Result<Vec<String>, StoreError> {
        // `None` = 不限量扫描；形状锁钉住这一处（见 tests 的同一把锁）。
        SharedStore::scan(self, pattern, None).await
    }
    async fn get(&self, key: &str) -> Result<Option<String>, StoreError> {
        SharedStore::get(self, key).await
    }
    async fn del(&self, keys: &[String]) -> Result<u64, StoreError> {
        SharedStore::del(self, keys).await
    }
    async fn revocation_add(
        &self,
        hash: &str,
        exp_at: i64,
        source: &str,
    ) -> Result<(), StoreError> {
        SharedStore::revocation_add(self, hash, exp_at, source).await
    }
}

/// 一轮存量转写的结局。生产路径据此打日志，判据据此断言"标记到底还在不在"。
#[derive(Debug, PartialEq, Eq)]
enum LegacyAtOutcome {
    /// 没抢到标记（其它副本正在做，或已做完）——**不得**去删别人的标记。
    NotClaimed,
    /// 抢到了但 SCAN 读不出来：本轮一条都没处理。标记已交还 ⇒ 下次启动真会重试。
    ScanUnreadable,
    /// 抢到了但有绑定没处理完（读不出来 / 登记失败）。标记已交还 ⇒ 下次启动继续。
    Deferred {
        migrated: usize,
        skipped: usize,
        failed: usize,
    },
    /// 全部绑定处理完毕（含"一条都没有"）。标记保留。
    Complete { migrated: usize, skipped: usize },
}

/// 交还**本轮刚抢到**的幂等标记，让下一轮启动真的会重试。
///
/// 只在抢到之后调用——未抢到时标记属于别的副本，删它等于把别人的进度擦掉。
/// 交还本身失败只留痕：标记 TTL 取 10 年，删不掉就意味着这一轮的转写永不重试，
/// 所以文案必须给出人工通道（那是此时唯一生效的路径）。
async fn release_legacy_marker<S: LegacyAtOps + ?Sized>(ops: &S) {
    if let Err(e) = ops.del(&[LEGACY_MARKER.to_string()]).await {
        tracing::warn!("v4-F1 幂等标记交还失败，需人工 DEL {LEGACY_MARKER} 才会重试: {e}");
    }
}

/// 把历史 JWT 型 SSO 访问令牌转写进 blacklist（v4-F1 存量面）。
///
/// **标记按结局交还**：旧实现只要抢到就把标记留着，无论后面做没做成——SCAN 读不出来、
/// 某条绑定登记失败都只打一句"下次启动重试"，而标记还在，下次启动第一句 SETNX 就返回
/// `false` 直接退出，**那句话结构上永远不会生效**（b146：幂等判据永久阻止重试，跑一半
/// 等于错一半）。现在只有"全部处理完毕"才保留标记，其余结局一律交还。
async fn run_legacy_at_migration<S: LegacyAtOps + ?Sized>(ops: &S) -> LegacyAtOutcome {
    // 幂等标记（SETNX；已标记即跳过转写）。ops 内部已管超时/事务，无需 cmd_timeout 包裹。
    match ops.set_nx_ex(LEGACY_MARKER, "1", MARKER_TTL_SECS).await {
        Err(e) => {
            tracing::warn!("v4-F1 存量转写跳过（共享态存储不可达，下次启动重试）: {e}");
            return LegacyAtOutcome::NotClaimed;
        }
        Ok(false) => return LegacyAtOutcome::NotClaimed, // 已标记：转写已完成
        Ok(true) => {}
    }

    // 全量扫描 sso:at:*（窄 trait 不给截断通道，见 [`LegacyAtOps`] 的签名理由）
    let keys = match ops.scan(&format!("{LEGACY_AT_PREFIX}*")).await {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!("v4-F1 存量转写 SCAN 失败: {e}");
            release_legacy_marker(ops).await;
            return LegacyAtOutcome::ScanUnreadable;
        }
    };

    let mut migrated = 0usize;
    let mut skipped = 0usize;
    let mut failed = 0usize;
    // 时刻只取一次（同一轮的所有 blacklist 行共用同一基准，便于按轮归因）。
    // 旧实现写 `SystemTime…unwrap_or(0)`：时钟回拨/早于 epoch 时 expire_at 落到 1970，
    // blacklist 行**当场过期** = 吊销没生效而日志照打"已转写吊销 N 条"（假成功）。
    let now = chrono::Utc::now().timestamp();

    for key in &keys {
        let Some(hash) = key.strip_prefix(LEGACY_AT_PREFIX) else {
            continue;
        };
        if hash.is_empty() {
            continue;
        }
        // v5 核查：A 形态活跃绑定（value 含 access_token_hash）不转写，防误杀。
        // 三态必须分开：**读不出来**时无法判定它是历史形态还是活跃绑定，按过期清理
        // 处理就是误杀活跃会话（删绑定 + 用户被迫重登）⇒ 本轮跳过、计入待重试。
        let is_active_binding = match ops.get(key).await {
            Err(e) => {
                failed += 1;
                tracing::warn!(
                    "v4-F1 绑定 {key} 读取失败，本轮不处理（不删绑定、不写 blacklist）: {e}"
                );
                continue;
            }
            // 键已消失 ⇒ 无活跃会话可误杀，按过期清理处理。
            Ok(None) => false,
            // 值损坏 ⇒ 同样按过期清理处理（多吊销一段 hash 属 fail-safe，无越权风险）；
            // 只有"读得出且带 access_token_hash"才认作活跃绑定。
            Ok(Some(v)) => serde_json::from_str::<serde_json::Value>(&v)
                .map(|json| json.get("access_token_hash").is_some())
                .unwrap_or(false),
        };
        if is_active_binding {
            skipped += 1;
            continue;
        }
        // TTL 语义：原实现 effective_ttl = max(剩余TTL, 24h) ≥ 24h；trait 未暴露 TTL 读数，
        // 统一取下界 24h（对已失效/不存在键多吊销一段 hash 属 fail-safe，无越权风险）。
        let expire_at = now + LEGACY_TTL_FLOOR_SECS;
        // blacklist 登记（redis 档 = SETEX + DB 权威层双写；local 档 = INSERT 权威层）
        if let Err(e) = ops.revocation_add(hash, expire_at, "sso_legacy_at").await {
            failed += 1;
            tracing::warn!("v4-F1 绑定 {key} 转写失败（不删绑定，标记将在本轮结束时交还）: {e}");
            continue;
        }
        // 绑定转写成功后删除原 key：userinfo（只认绑定）与业务路由（认 blacklist）
        // 双路径同时立即 401。删除失败不改安全结论——blacklist 已写，故**不**计入待重试。
        if let Err(e) = ops.del(std::slice::from_ref(key)).await {
            tracing::warn!(
                "SSO 旧令牌键 {key} 清理失败，可能延迟 401（已写入 blacklist，安全语义不受影响）: {e}"
            );
        }
        migrated += 1;
    }

    if failed > 0 {
        release_legacy_marker(ops).await;
        return LegacyAtOutcome::Deferred {
            migrated,
            skipped,
            failed,
        };
    }
    LegacyAtOutcome::Complete { migrated, skipped }
}

/// 生产入口：跑一轮存量转写并把结局翻成运维看得见的话。
pub(crate) async fn revoke_legacy_sso_at_tokens(store: &Arc<dyn SharedStore>) {
    match run_legacy_at_migration(store.as_ref()).await {
        LegacyAtOutcome::NotClaimed => {}
        LegacyAtOutcome::ScanUnreadable => {
            tracing::warn!("v4-F1 存量转写本轮未处理任何键，幂等标记已交还 ⇒ 下次启动自动重试")
        }
        LegacyAtOutcome::Deferred {
            migrated,
            skipped,
            failed,
        } => {
            tracing::warn!(
                "v4-F1 存量转写本轮未完成（转写 {migrated}、跳过 {skipped}、待重试 {failed}），\
                 幂等标记已交还 ⇒ 下次启动继续"
            )
        }
        LegacyAtOutcome::Complete { migrated, skipped } => {
            if migrated > 0 {
                tracing::info!(
                    "v4-F1 已转写吊销历史 JWT 型 SSO 访问令牌 {migrated} 条（blacklist，TTL≥24h）"
                );
            }
            if skipped > 0 {
                tracing::info!(
                    "v4-F1 跳过 A 形态活跃绑定 {skipped} 条（含 access_token_hash，不转写）"
                );
            }
        }
    }
}

/// 台账 D9（存量库兜底，等价迁移 m20260926_000004）：`sys_oauth_client.key_id`
/// 密钥版本列（RS256 密钥轮换预备；历史密钥留 NULL = 未登记版本）。
pub(crate) async fn ensure_oauth_client_key_id_column(
    db: &DatabaseConnection,
) -> anyhow::Result<()> {
    if !sso_table_exists(db, "sys_oauth_client").await? {
        return Ok(());
    }
    if sso_has_column(db, "sys_oauth_client", "key_id").await? {
        return Ok(());
    }
    db.execute_raw(Statement::from_string(
        db.get_database_backend(),
        "ALTER TABLE sys_oauth_client ADD COLUMN key_id VARCHAR(64) NULL".to_string(),
    ))
    .await?;
    tracing::info!("sys_oauth_client.key_id 列已补建（台账 D9 存量库兜底）");
    Ok(())
}

/// SSO D9（存量库兜底，等价迁移 `m20260927_000001`）：`sys_oauth_client.previous_client_secret_hash`
/// —— `client_secret` 零停机轮换的"双密钥读取期"列。
///
/// 为何必须有本兜底：embedded/存量库按架构约定**不跑 `Migrator::up`**，而实体已声明该列
/// ⇒ 缺此兜底则客户端列表/详情/令牌端点鉴权全链报 `no such column: previous_client_secret_hash`（500）。
/// 幂等：列已存在或表不存在时安全返回；存量行留 `NULL` = 无过渡期 = 行为与改造前逐字节一致。
pub(crate) async fn ensure_oauth_client_prev_secret_column(
    db: &DatabaseConnection,
) -> anyhow::Result<()> {
    if !sso_table_exists(db, "sys_oauth_client").await? {
        return Ok(());
    }
    if sso_has_column(db, "sys_oauth_client", "previous_client_secret_hash").await? {
        return Ok(());
    }
    db.execute_raw(Statement::from_string(
        db.get_database_backend(),
        "ALTER TABLE sys_oauth_client ADD COLUMN previous_client_secret_hash VARCHAR(64) NULL"
            .to_string(),
    ))
    .await?;
    tracing::info!("sys_oauth_client.previous_client_secret_hash 列已补建（SSO D9 存量库兜底）");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::prod_scan;
    use std::sync::Mutex;

    /// 注入式桩：只实现 [`LegacyAtOps`] 的五个方法，用来构造真实存储不会配合的断面
    /// （SCAN 读不出来 / 某条绑定读不出来 / 某条登记失败）。
    ///
    /// `scan` 的返回集合与 `get` 的取值都由 `values` 派生，所以"扫到的键"与"读得到的键"
    /// 不可能互相矛盾——桩自己不会造出一个生产上打不出的断面（㉓）。
    struct SpyStore {
        /// `set_nx_ex` 的返回值（false = 别的副本已抢到）
        claim: bool,
        scan_fail: bool,
        values: Vec<(String, String)>,
        get_fail_for: Vec<String>,
        add_fail_for: Vec<String>,
        dels: Mutex<Vec<String>>,
        adds: Mutex<Vec<(String, i64)>>,
        scans: Mutex<Vec<String>>,
    }

    impl SpyStore {
        fn new(values: Vec<(&str, &str)>) -> Self {
            Self {
                claim: true,
                scan_fail: false,
                values: values
                    .into_iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
                get_fail_for: Vec::new(),
                add_fail_for: Vec::new(),
                dels: Mutex::new(Vec::new()),
                adds: Mutex::new(Vec::new()),
                scans: Mutex::new(Vec::new()),
            }
        }

        fn dels(&self) -> Vec<String> {
            self.dels.lock().expect("记录锁可用").clone()
        }

        fn adds(&self) -> Vec<(String, i64)> {
            self.adds.lock().expect("记录锁可用").clone()
        }

        fn scans(&self) -> Vec<String> {
            self.scans.lock().expect("记录锁可用").clone()
        }

        /// 对幂等标记的删除次数（本轮"交还"了几次）。
        fn marker_deletes(&self) -> usize {
            self.dels()
                .iter()
                .filter(|k| k.as_str() == LEGACY_MARKER)
                .count()
        }

        fn legacy_key(hash: &str) -> String {
            format!("{LEGACY_AT_PREFIX}{hash}")
        }
    }

    #[async_trait]
    impl LegacyAtOps for SpyStore {
        async fn set_nx_ex(&self, _key: &str, _val: &str, _ttl: u64) -> Result<bool, StoreError> {
            Ok(self.claim)
        }

        async fn scan(&self, pattern: &str) -> Result<Vec<String>, StoreError> {
            self.scans
                .lock()
                .expect("记录锁可用")
                .push(pattern.to_string());
            if self.scan_fail {
                return Err(StoreError::Backend("injected scan failure".into()));
            }
            Ok(self.values.iter().map(|(k, _)| k.clone()).collect())
        }

        async fn get(&self, key: &str) -> Result<Option<String>, StoreError> {
            if self.get_fail_for.iter().any(|k| k == key) {
                return Err(StoreError::Backend("injected get failure".into()));
            }
            Ok(self
                .values
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.clone()))
        }

        async fn del(&self, keys: &[String]) -> Result<u64, StoreError> {
            self.dels
                .lock()
                .expect("记录锁可用")
                .extend(keys.iter().cloned());
            Ok(keys.len() as u64)
        }

        async fn revocation_add(
            &self,
            hash: &str,
            exp_at: i64,
            _source: &str,
        ) -> Result<(), StoreError> {
            self.adds
                .lock()
                .expect("记录锁可用")
                .push((hash.to_string(), exp_at));
            if self.add_fail_for.iter().any(|h| h == hash) {
                return Err(StoreError::Backend("injected add failure".into()));
            }
            Ok(())
        }
    }

    /// 抢到了标记却什么都没做成（SCAN 读不出来）⇒ **标记必须交还**。
    ///
    /// 旧实现把标记留在存储里，只打一句"可用 DEL 重跑"，于是那句"下次启动重试"结构上
    /// 永远不生效：下次启动第一句 SETNX 返回 false 就退出了。这条用例钉的是"交还"这个
    /// 动作本身，不是文案。
    #[tokio::test]
    async fn scan_unreadable_releases_the_claimed_marker() {
        let mut ops = SpyStore::new(Vec::new());
        ops.scan_fail = true;

        assert_eq!(
            run_legacy_at_migration(&ops).await,
            LegacyAtOutcome::ScanUnreadable
        );
        assert_eq!(
            ops.marker_deletes(),
            1,
            "SCAN 读不出来时标记必须交还，否则幂等判据永久挡住重试"
        );
        assert!(ops.adds().is_empty(), "一条都没扫到 ⇒ 一条都不该登记");
        assert_eq!(
            ops.scans(),
            vec![format!("{LEGACY_AT_PREFIX}*")],
            "扫描必须走 sso:at:* 全量形态"
        );
    }

    /// 对照组：没抢到标记时**不得**去删它——那颗标记属于别的副本，删它等于把别人的进度擦掉。
    /// 少了这一条，上一条用例的"交还"动作可以被写成"永远删标记"而照样全绿。
    #[tokio::test]
    async fn unclaimed_marker_is_never_deleted() {
        let mut ops = SpyStore::new(vec![(SpyStore::legacy_key("h-legacy").as_str(), "{}")]);
        ops.claim = false;

        assert_eq!(
            run_legacy_at_migration(&ops).await,
            LegacyAtOutcome::NotClaimed
        );
        assert!(
            ops.dels().is_empty(),
            "没抢到标记就不得删除，也不得扫描：{:#?}",
            ops.dels()
        );
        assert!(ops.scans().is_empty(), "没抢到就不该扫描");
    }

    /// 绑定**读不出来**不得折成"按过期清理处理"：那一刻无法判定它是历史 JWT 形态还是
    /// A 形态活跃绑定，按清理处理就是误杀活跃会话（删绑定 + 用户被迫重登）。
    /// 本轮跳过它、计入待重试，并交还标记让下次继续。
    #[tokio::test]
    async fn binding_read_failure_is_not_folded_into_expired_cleanup() {
        let key = SpyStore::legacy_key("h-pending");
        let mut ops = SpyStore::new(vec![(key.as_str(), r#"{"client_id":"app","user_id":1}"#)]);
        ops.get_fail_for = vec![key.clone()];

        assert_eq!(
            run_legacy_at_migration(&ops).await,
            LegacyAtOutcome::Deferred {
                migrated: 0,
                skipped: 0,
                failed: 1
            }
        );
        assert!(
            ops.adds().is_empty(),
            "读不出来时不得写 blacklist（不知道是不是活跃绑定）"
        );
        assert_eq!(
            ops.dels(),
            vec![LEGACY_MARKER.to_string()],
            "只交还标记、不删绑定：绑定留给下一轮判定"
        );
    }

    /// 三种结局必须分家：登记成功的键被删、登记失败的键留着、活跃绑定既不删也不登记。
    /// `adds()` 记的是**尝试**序列，所以它同时证明"活跃绑定一次都没被登记"。
    #[tokio::test]
    async fn partial_failure_defers_and_releases_marker() {
        let done = SpyStore::legacy_key("h-ok");
        let pending = SpyStore::legacy_key("h-fail");
        let active = SpyStore::legacy_key("h-active");
        let mut ops = SpyStore::new(vec![
            (done.as_str(), r#"{"client_id":"app_old","user_id":1}"#),
            (pending.as_str(), r#"{"client_id":"app_old","user_id":2}"#),
            (
                active.as_str(),
                r#"{"client_id":"app_now","access_token_hash":"self"}"#,
            ),
        ]);
        ops.add_fail_for = vec!["h-fail".to_string()];

        assert_eq!(
            run_legacy_at_migration(&ops).await,
            LegacyAtOutcome::Deferred {
                migrated: 1,
                skipped: 1,
                failed: 1
            }
        );
        assert_eq!(
            ops.adds().into_iter().map(|(h, _)| h).collect::<Vec<_>>(),
            vec!["h-ok".to_string(), "h-fail".to_string()],
            "A 形态活跃绑定不得被登记吊销"
        );
        assert_eq!(
            ops.dels(),
            vec![done.clone(), LEGACY_MARKER.to_string()],
            "登记成功的键删掉、失败的键留着、标记交还——顺序即本轮事实"
        );
    }

    /// 全部处理完毕 ⇒ 标记**保留**（交还它等于每次重启都重扫一遍），且 blacklist 的过期
    /// 时刻锚在"本轮时刻 + 24h 下界"。
    ///
    /// ⚠ 时刻这一支的**取值通道**由下面那把形状锁承重，这里只能钉住"值对"：健康机器上
    /// `SystemTime…unwrap_or(0)` 与 chrono 给出同一个数，行为用例看不见那个折叠（桩不会
    /// 让时钟早于 epoch）。所以"把基准时刻换成 0"的变异必须由这一条抓到，而"换回 SystemTime
    /// 通道"的变异只能由形状锁抓到——两条腿互不顶班。
    #[tokio::test]
    async fn complete_round_keeps_marker_and_expires_from_now() {
        let key = SpyStore::legacy_key("h-legacy");
        let ops = SpyStore::new(vec![(
            key.as_str(),
            r#"{"client_id":"app_old","user_id":1}"#,
        )]);

        assert_eq!(
            run_legacy_at_migration(&ops).await,
            LegacyAtOutcome::Complete {
                migrated: 1,
                skipped: 0
            }
        );
        assert_eq!(
            ops.dels(),
            vec![key],
            "本轮全部做完 ⇒ 只删绑定，标记必须留下"
        );

        let adds = ops.adds();
        let (hash, expire_at) = adds.first().expect("必须登记一次");
        assert_eq!(hash, "h-legacy");
        let now = chrono::Utc::now().timestamp();
        assert!(
            expire_at.abs_diff(now + LEGACY_TTL_FLOOR_SECS) <= 60,
            "blacklist 过期时刻必须是「本轮时刻 + 24h 下界」，实际 {expire_at} vs {now}"
        );
    }

    /// 形状锁：四段函数体各钉一条，区间由花括号配平界住，所以本测试模块里的同名字面量
    /// 不可能把任何一支顶住。needle 一律 `concat!` 拼装——反向 needle（谁出现谁红）若以
    /// 连续字面量写在判据自己的源码里，"文件里提到过"就恒成立（㉔）。
    ///
    /// 比较一律在**去空白与逗号**后的 token 序列上做（b128 的 `anchor_form` 同一条纪律）：
    /// `cargo fmt` 会把长调用折成 `release_legacy_marker(ops)` + 换行 + `.await`，也会把实参表
    /// 竖排并补上**尾逗号**——代码事实一字未改而按字节匹配的锁会红在排版上。
    #[test]
    fn legacy_at_marker_release_and_fold_discipline_is_wired() {
        fn flat(s: &str) -> String {
            s.chars()
                .filter(|c| !c.is_whitespace() && *c != ',')
                .collect()
        }

        let text = include_str!("oauth_sso.rs");
        let sig_run =
            "async fn run_legacy_at_migration<S: LegacyAtOps + ?Sized>(ops: &S) -> LegacyAtOutcome";
        let run = prod_scan::fn_body(text, sig_run)
            .unwrap_or_else(|| panic!("取不到函数体 ⇒ 签名已改名或形状坏了：{sig_run}"));
        let run = flat(&run);

        // ① 交还点恰两处：SCAN 读不出来 + 有绑定待重试。少一处 = 那种失败又会永久挡住重试。
        let release = flat(concat!("release_legacy_", "marker(ops).await"));
        let releases = run.matches(&release).count();
        assert_eq!(
            releases, 2,
            "标记交还点必须是「SCAN 失败」与「有待重试」两处，实际 {releases}"
        );

        // ② 共享态读点不得再用 `.ok()` 折叠（旧实现靠它把"读不出来"混进"按过期清理处理"）。
        let ok_fold = flat(concat!(".", "ok()"));
        assert!(
            !run.contains(&ok_fold),
            "本轮的读点必须逐态分流，不得把共享态失败折成默认值"
        );

        // ③ 时刻不得有 epoch 折叠兜底，且必须走本仓唯一口径。
        let epoch_fold = flat(concat!(".unwrap_or(", "0)"));
        assert!(
            !run.contains(&epoch_fold),
            "过期时刻不得用 unwrap_or(0) 兜底——那会把吊销写到早已过期的时刻上而照打「已转写」"
        );
        let chrono_now = flat("chrono::Utc::now().timestamp()");
        assert!(
            run.contains(&chrono_now),
            "时刻必须走 chrono（与 local_store / redis_store 同源）"
        );

        // ④ 入口只是转调：它自己不得抢标记（抢了就不归 run 管，交还通道随之失效）。
        let sig_entry =
            "pub(crate) async fn revoke_legacy_sso_at_tokens(store: &Arc<dyn SharedStore>)";
        let entry = prod_scan::fn_body(text, sig_entry)
            .unwrap_or_else(|| panic!("取不到函数体 ⇒ 签名已改名或形状坏了：{sig_entry}"));
        let entry = flat(&entry);
        assert!(
            entry.contains(&flat("run_legacy_at_migration(")),
            "生产入口必须转调 run_legacy_at_migration，否则交还通道没有生效路径"
        );
        let claim = flat(concat!("set_", "nx_ex"));
        assert!(
            !entry.contains(&claim),
            "生产入口不得自己抢幂等标记——标记的归属必须只有一个持有者"
        );

        // ⑤ 全量扫描出口必须显式不限量（窄 trait 没有 max 形参，唯一能截断的地方就是这里）。
        let sig_impl = "impl LegacyAtOps for dyn SharedStore";
        let impl_body = prod_scan::fn_body(text, sig_impl)
            .unwrap_or_else(|| panic!("取不到函数体 ⇒ 签名已改名或形状坏了：{sig_impl}"));
        let impl_body = flat(&impl_body);
        let full_scan = flat("SharedStore::scan(self, pattern, None)");
        assert!(
            impl_body.contains(&full_scan),
            "共享态适配层必须以 None（不限量）调 scan，截断版会静默少吊销存量令牌"
        );

        // 活性正控：折叠形状本身必须真的能被上面几支抓到，否则"不含"是空转。夹具刻意
        // **带换行**——按字节匹配的话这些形状全都命中不了，那"抓不到"就会被读成"很严格"。
        let defective = flat(concat!(
            "let v = store.get(key).await",
            ".ok()\n    .flatten();\n",
            "let t = clock.unwrap_or(",
            "\n    0);\n",
            "release_legacy_",
            "marker(ops)\n    .await;\n",
            "release_legacy_",
            "marker(ops).await;\n",
            "SharedStore::scan(\n    self, pattern, None,\n)"
        ));
        assert!(
            defective.contains(&ok_fold),
            "`.ok()` 锚点失效 ⇒ 折叠形状会被当成合规"
        );
        assert!(
            defective.contains(&epoch_fold),
            "epoch 折叠锚点失效 ⇒ unwrap_or(0) 会被当成合规"
        );
        assert_eq!(
            defective.matches(&release).count(),
            2,
            "交还点计数失效 ⇒ 少一处交还也照样绿"
        );
        assert!(
            defective.contains(&full_scan),
            "scan 锚点失效 ⇒ 截断版扫描无人看（这一条同时钉住「去空白」是承重的）"
        );
    }
}
