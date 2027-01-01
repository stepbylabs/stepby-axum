// stepby-axum/migration/src/migrations/m20270101_000003_ai_quota_config_keys.rs
//! 批 699（R6-Q）：NL2SQL 日配额与成本治理配置键种子。
//!
//! 为 `sys.ai.*` 新增 4 个配额热键（默认空串 = 跟随 `config.toml` 的 `[ai]` 启动缺省）：
//!   - `sys.ai.daily_request_limit`
//!   - `sys.ai.daily_token_limit`
//!   - `sys.ai.tenant_daily_request_limit`
//!   - `sys.ai.tenant_daily_token_limit`
//!
//! ## 为什么默认写空串而不是 `0`
//!
//! `0` 在 `AiConfigService::effective_u64` 中是「明确不限额」——若种子写 `0`，运维在
//! `config.toml` 的 `[ai]` 段里配的启动缺省会被 `sys_config` 行永久遮蔽（热键优先）。
//! 空串按既有双源约定回落启动缺省，统一为 0 时即不限额。
//!
//! 幂等：`INSERT OR IGNORE`（SQLite）/ `ON CONFLICT DO NOTHING`（PostgreSQL）/
//! `INSERT IGNORE`（MySQL），已有同名键（管理员改过值）一个字节都不动。
//! 与 `initialize::schema::ensure_shared_store_tables` 启动兜底共用本文件函数。

use sea_orm_migration::prelude::*;
use sea_orm_migration::sea_orm::{ConnectionTrait, DatabaseBackend};

pub struct Migration;

impl MigrationName for Migration {
    fn name(&self) -> &str {
        "m20270101_000003_ai_quota_config_keys"
    }
}

/// 四键单一事实源：(config_id, config_name, config_key, config_value, remark)。
/// config_id 选 9500..=9503：9036 起被不带 id 的自增种子（上传配置等）占用；
/// 若与既有主键冲突，`INSERT OR IGNORE` 会静默吞掉行——full migrator 单测钉住此点。
pub const AI_QUOTA_CONFIG_SEEDS: &[(i64, &str, &str, &str, &str)] = &[
    (
        9500,
        "AI 单用户日请求配额",
        "sys.ai.daily_request_limit",
        "",
        "每个用户每日 AI 提问次数上限（0=不限额；空串跟随 `config.toml` 的 AI 配置）",
    ),
    (
        9501,
        "AI 单用户日 token 配额",
        "sys.ai.daily_token_limit",
        "",
        "每个用户每日 AI token 用量上限（0=不限额；空串跟随 `config.toml` 的 AI 配置）",
    ),
    (
        9502,
        "AI 租户日请求配额",
        "sys.ai.tenant_daily_request_limit",
        "",
        "每个租户每日 AI 提问次数上限（0=不限额；空串跟随 `config.toml` 的 AI 配置）",
    ),
    (
        9503,
        "AI 租户日 token 配额",
        "sys.ai.tenant_daily_token_limit",
        "",
        "每个租户每日 AI token 用量上限（0=不限额；空串跟随 `config.toml` 的 AI 配置）",
    ),
];

/// 生成四键的幂等 INSERT 语句（按数据库方言选择冲突忽略语法）。
pub fn ai_quota_config_seed_sql(backend: DatabaseBackend, now_expr: &str) -> Vec<String> {
    AI_QUOTA_CONFIG_SEEDS
        .iter()
        .map(|(id, name, key, value, remark)| {
            let body = format!(
                "sys_config (config_id, config_name, config_key, config_value, config_type, create_by, create_time, remark) VALUES \
                ({id}, '{name}', '{key}', '{value}', 'Y', 'admin', {now_expr}, '{remark}')"
            );
            match backend {
                DatabaseBackend::Sqlite => format!("INSERT OR IGNORE INTO {body}"),
                DatabaseBackend::Postgres => format!("INSERT INTO {body} ON CONFLICT DO NOTHING"),
                _ => format!("INSERT IGNORE INTO {body}"),
            }
        })
        .collect()
}

/// 迁移 `up()` 与启动兜底共用入口：幂等补齐四配额键，不覆盖已有行。
pub async fn seed_ai_quota_config_keys<C>(db: &C) -> Result<(), DbErr>
where
    C: ConnectionTrait + ?Sized,
{
    let backend = db.get_database_backend();
    let now = crate::seed_now_expr();
    for sql in ai_quota_config_seed_sql(backend, &now) {
        db.execute_unprepared(&sql).await?;
    }
    Ok(())
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        seed_ai_quota_config_keys(manager.get_connection()).await
    }

    async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
        // 回滚不删除已种下的行：管理员可能已修改或依赖这些配置；
        // 保留空值行按双源约定仍跟随 config.toml 启动缺省。
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sea_orm::{Database, Statement};

    #[tokio::test]
    async fn seeds_four_keys_idempotently_and_preserves_admin_values() {
        let db = Database::connect("sqlite::memory:")
            .await
            .expect("sqlite memory");
        db.execute_unprepared(
            "CREATE TABLE sys_config (\
                config_id INTEGER PRIMARY KEY, \
                config_name TEXT NOT NULL, \
                config_key TEXT NOT NULL UNIQUE, \
                config_value TEXT, \
                config_type TEXT, \
                create_by TEXT, \
                create_time TEXT, \
                remark TEXT\
             )",
        )
        .await
        .expect("create table");

        seed_ai_quota_config_keys(&db).await.expect("first seed");
        seed_ai_quota_config_keys(&db)
            .await
            .expect("idempotent seed");

        let backend = db.get_database_backend();
        let rows = db
            .query_all_raw(Statement::from_string(
                backend,
                "SELECT config_key, config_value FROM sys_config ORDER BY config_id",
            ))
            .await
            .expect("query rows");
        assert_eq!(rows.len(), AI_QUOTA_CONFIG_SEEDS.len(), "四键不重复");
        for (idx, (_, _, key, value, _)) in AI_QUOTA_CONFIG_SEEDS.iter().enumerate() {
            let got_key: String = rows[idx]
                .try_get("", "config_key")
                .expect("decode config_key");
            let got_value: String = rows[idx]
                .try_get("", "config_value")
                .expect("decode config_value");
            assert_eq!(got_key, *key);
            assert_eq!(got_value, *value);
            assert_eq!(got_value, "", "默认必须为空串以回落 config.toml");
        }

        // 管理员改过的值不得被重复执行覆盖
        db.execute_unprepared(
            "UPDATE sys_config SET config_value = '5' WHERE config_key = 'sys.ai.daily_request_limit'",
        )
        .await
        .expect("admin update");
        seed_ai_quota_config_keys(&db).await.expect("third seed");
        let admin_value: String = db
            .query_one_raw(Statement::from_string(
                backend,
                "SELECT config_value FROM sys_config WHERE config_key = 'sys.ai.daily_request_limit'",
            ))
            .await
            .expect("query admin value")
            .expect("row exists")
            .try_get("", "config_value")
            .expect("decode admin value");
        assert_eq!(admin_value, "5", "幂等种子不得覆盖管理员已改值");
    }

    #[tokio::test]
    async fn full_migrator_up_seeds_quota_keys() {
        let db = Database::connect("sqlite::memory:")
            .await
            .expect("sqlite memory");
        crate::Migrator::up(&db, None).await.expect("migrator up");
        let backend = db.get_database_backend();
        for (_, _, key, _, _) in AI_QUOTA_CONFIG_SEEDS {
            let row = db
                .query_one_raw(Statement::from_string(
                    backend,
                    format!("SELECT config_value FROM sys_config WHERE config_key = '{key}'"),
                ))
                .await
                .expect("query key")
                .unwrap_or_else(|| panic!("full migrator up 缺少配额种子键 {key}"));
            let value: String = row.try_get("", "config_value").expect("decode value");
            assert_eq!(value, "", "默认空串跟随 config.toml");
        }
    }
}
