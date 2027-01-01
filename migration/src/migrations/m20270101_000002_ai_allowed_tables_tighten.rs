// stepby-axum/migration/src/migrations/m20270101_000002_ai_allowed_tables_tighten.rs
//! 批 698（R6-S1）：收紧 NL2SQL 默认表白名单。
//!
//! ## 背景
//!
//! `sys.ai.allowed_tables` 的历史缺省值把 `sys_config`（含 `config_value` 配置明文）
//! 与 `sys_tenant`（租户主数据）放进了默认可查询面，`config.toml.example` 的 12 表
//! 清单同样包含二者。代码缺省（`AiConfig::default` / `config.toml.example`）本轮
//! 已收紧为 10 张业务/日志元数据表，但**已建库的部署**里 `sys_config` 行仍是旧值，
//! 只改代码缺省不会生效（运行态热键优先）。
//!
//! 本迁移只做**精确匹配旧默认值**的条件更新：
//! - 命中旧 7 表种子或旧 12 表 example 清单 ⇒ 改写为新 10 表默认；
//! - 管理员自定义过（值不等于这两个旧默认）⇒ 一个字节都不动（不覆盖用户选择）。
//!
//! 敏感列级防护（S1）与软删过滤（S3）不依赖本迁移，即使管理员显式把 `sys_config`
//! 加回白名单，`config_value` 仍会被 schema/守卫/结果兜底三处剔除。

use sea_orm_migration::prelude::*;
use sea_orm_migration::sea_orm::ConnectionTrait;

pub struct Migration;

impl MigrationName for Migration {
    fn name(&self) -> &str {
        "m20270101_000002_ai_allowed_tables_tighten"
    }
}

/// 旧迁移种子（7 表）与旧 config.toml.example / 代码缺省（12 表）
pub const OLD_DEFAULT_SEED: &str =
    "sys_user,sys_dept,sys_role,sys_post,sys_config,sys_dict_type,sys_dict_data";
pub const OLD_DEFAULT_EXAMPLE: &str = "sys_user,sys_dept,sys_role,sys_post,sys_config,sys_dict_type,sys_dict_data,sys_notice,sys_job,sys_logininfor,sys_oper_log,sys_tenant";
/// 新默认（与 `src/config/settings.rs::default_ai_allowed_tables` 逐项一致）
pub const NEW_DEFAULT: &str = "sys_user,sys_dept,sys_role,sys_post,sys_dict_type,sys_dict_data,sys_notice,sys_job,sys_logininfor,sys_oper_log";

/// 幂等收紧：只精确匹配旧默认的两个形态才改写为 [`NEW_DEFAULT`]，管理员自定义值不动。
///
/// 迁移 `up()` 与启动兜底（`ensure_shared_store_tables`，存量库不跑 Migrator 时）
/// **共用本函数**（单一事实源）；重复执行是 no-op。
///
/// 泛型 `C: ConnectionTrait`：`up()` 传入 `SchemaManagerConnection`，启动兜底传入
/// `DatabaseConnection`——两者都实现同一 sea-orm 连接 trait；写成具体
/// `&DatabaseConnection` 会让迁移 `up()` 传不进（b698 首轮编译实测）。
pub async fn tighten_ai_allowed_tables_default<C>(db: &C) -> Result<(), DbErr>
where
    C: ConnectionTrait + ?Sized,
{
    db.execute_unprepared(&tighten_sql()).await?;
    Ok(())
}

/// 供迁移与启动兜底共用（纯字符串，便于单测核验不拼用户输入）。
pub fn tighten_sql() -> String {
    format!(
        "UPDATE sys_config SET config_value = '{NEW_DEFAULT}' \
         WHERE config_key = 'sys.ai.allowed_tables' \
           AND config_value IN ('{OLD_DEFAULT_SEED}', '{OLD_DEFAULT_EXAMPLE}')"
    )
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        tighten_ai_allowed_tables_default(manager.get_connection()).await
    }

    async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
        // 回滚不恢复旧默认：旧默认包含敏感表，重新放宽是安全回退；
        // 需要旧清单的部署应在管理页显式配置（能力全备，默认安全）。
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sea_orm::Database;

    #[tokio::test]
    async fn tightens_only_exact_old_defaults_and_is_idempotent() {
        let db = Database::connect("sqlite::memory:")
            .await
            .expect("sqlite memory");
        db.execute_unprepared(
            "CREATE TABLE sys_config (config_key TEXT PRIMARY KEY, config_value TEXT NOT NULL)",
        )
        .await
        .expect("create table");
        db.execute_unprepared(&format!(
            "INSERT INTO sys_config (config_key, config_value) VALUES \
             ('sys.ai.allowed_tables', '{OLD_DEFAULT_SEED}')"
        ))
        .await
        .unwrap();
        // 旧 7 表种子形态：命中后改写为新 10 表默认，重跑幂等
        tighten_ai_allowed_tables_default(&db)
            .await
            .expect("第一次收紧");
        let rows = db
            .query_all_raw(sea_orm::Statement::from_string(
                sea_orm::DatabaseBackend::Sqlite,
                "SELECT config_value FROM sys_config WHERE config_key = 'sys.ai.allowed_tables'",
            ))
            .await
            .unwrap();
        assert_eq!(
            rows[0].try_get::<String>("", "config_value").unwrap(),
            NEW_DEFAULT
        );
        tighten_ai_allowed_tables_default(&db)
            .await
            .expect("幂等重跑");
        let rows = db
            .query_all_raw(sea_orm::Statement::from_string(
                sea_orm::DatabaseBackend::Sqlite,
                "SELECT config_value FROM sys_config WHERE config_key = 'sys.ai.allowed_tables'",
            ))
            .await
            .unwrap();
        assert_eq!(
            rows[0].try_get::<String>("", "config_value").unwrap(),
            NEW_DEFAULT
        );
    }

    #[tokio::test]
    async fn tightens_old_example_list_and_leaves_other_keys_untouched() {
        let db = Database::connect("sqlite::memory:")
            .await
            .expect("sqlite memory");
        db.execute_unprepared(
            "CREATE TABLE sys_config (config_key TEXT PRIMARY KEY, config_value TEXT NOT NULL)",
        )
        .await
        .expect("create table");
        db.execute_unprepared(&format!(
            "INSERT INTO sys_config (config_key, config_value) VALUES \
             ('sys.ai.allowed_tables', '{OLD_DEFAULT_EXAMPLE}'), \
             ('sys.ai.other', '{OLD_DEFAULT_EXAMPLE}')"
        ))
        .await
        .unwrap();
        tighten_ai_allowed_tables_default(&db).await.unwrap();
        let rows = db
            .query_all_raw(sea_orm::Statement::from_string(
                sea_orm::DatabaseBackend::Sqlite,
                "SELECT config_key, config_value FROM sys_config ORDER BY config_key",
            ))
            .await
            .unwrap();
        let pairs: Vec<(String, String)> = rows
            .iter()
            .map(|r| {
                (
                    r.try_get::<String>("", "config_key").unwrap(),
                    r.try_get::<String>("", "config_value").unwrap(),
                )
            })
            .collect();
        assert_eq!(
            pairs,
            vec![
                ("sys.ai.allowed_tables".to_string(), NEW_DEFAULT.to_string()),
                ("sys.ai.other".to_string(), OLD_DEFAULT_EXAMPLE.to_string()),
            ],
            "只收紧目标键的旧 12 表清单，其它配置键一个字节都不动"
        );
    }

    #[tokio::test]
    async fn keeps_admin_custom_value_untouched() {
        let db = Database::connect("sqlite::memory:")
            .await
            .expect("sqlite memory");
        db.execute_unprepared(
            "CREATE TABLE sys_config (config_key TEXT PRIMARY KEY, config_value TEXT NOT NULL)",
        )
        .await
        .unwrap();
        let custom = "sys_user,sys_dept";
        db.execute_unprepared(&format!(
            "INSERT INTO sys_config (config_key, config_value) VALUES \
             ('sys.ai.allowed_tables', '{custom}')"
        ))
        .await
        .unwrap();
        tighten_ai_allowed_tables_default(&db).await.unwrap();
        let rows = db
            .query_all_raw(sea_orm::Statement::from_string(
                sea_orm::DatabaseBackend::Sqlite,
                "SELECT config_value FROM sys_config WHERE config_key = 'sys.ai.allowed_tables'",
            ))
            .await
            .unwrap();
        assert_eq!(
            rows[0].try_get::<String>("", "config_value").unwrap(),
            custom,
            "管理员自定义值不得被迁移覆盖"
        );
    }
}
