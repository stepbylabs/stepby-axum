// stepby-axum/migration/src/migrations/m20261126_000002_oper_log_user_agent.rs
//! 操作日志补 User-Agent 审计字段（b349 审计完整性深审）
//!
//! 立案：`sys_oper_log` 有 oper_ip/oper_location/oper_param 等全字段，**唯独没有
//! user_agent**；登录日志（sys_logininfor）与前端错误（sys_frontend_error）都落 UA
//! （同仓已认定 UA 是审计必要字段）。缺口：攻击者窃取会话后在同一 IP（或同出口
//! NAT）下用脚本执行写操作，操作审计只有"同账号同 IP"的写流水，无法区分终端
//! 指纹，与登录日志对账时缺 UA 关联键，溯源链断一环。
//!
//! 列型 VARCHAR(512)：与 `sys_frontend_error.user_agent` 的 MAX_USER_AGENT_LEN=512
//! 同口径（UA 上限 512B，中间件侧同样截断到 512）。
//!
//! 数据库兼容性（与 m20260722_000002 同形状）：
//! - MySQL：`ADD COLUMN ... AFTER oper_ip` 精确定位字段顺序
//! - PostgreSQL / SQLite：表尾追加

use sea_orm_migration::prelude::*;

pub struct Migration;

impl MigrationName for Migration {
    fn name(&self) -> &str {
        "m20261126_000002_oper_log_user_agent"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let backend = manager.get_connection().get_database_backend();
        match backend {
            sea_orm_migration::sea_orm::DatabaseBackend::MySql => {
                manager
                    .get_connection()
                    .execute_unprepared(
                        "ALTER TABLE sys_oper_log ADD COLUMN user_agent VARCHAR(512) DEFAULT NULL AFTER oper_ip",
                    )
                    .await?;
            }
            sea_orm_migration::sea_orm::DatabaseBackend::Postgres => {
                manager
                    .get_connection()
                    .execute_unprepared(
                        "ALTER TABLE sys_oper_log ADD COLUMN user_agent VARCHAR(512) DEFAULT NULL",
                    )
                    .await?;
            }
            sea_orm_migration::sea_orm::DatabaseBackend::Sqlite => {
                manager
                    .get_connection()
                    .execute_unprepared(
                        "ALTER TABLE sys_oper_log ADD COLUMN user_agent VARCHAR(512) DEFAULT NULL",
                    )
                    .await?;
            }
            _ => unreachable!("unknown backend"),
        }
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let backend = manager.get_connection().get_database_backend();
        match backend {
            sea_orm_migration::sea_orm::DatabaseBackend::MySql
            | sea_orm_migration::sea_orm::DatabaseBackend::Postgres => {
                manager
                    .get_connection()
                    .execute_unprepared("ALTER TABLE sys_oper_log DROP COLUMN user_agent")
                    .await?;
            }
            sea_orm_migration::sea_orm::DatabaseBackend::Sqlite => {
                eprintln!(
                    "[migration][warn] m20261126_000002: SQLite 不支持 DROP COLUMN，跳过回滚"
                );
            }
            _ => unreachable!("unknown backend"),
        }
        Ok(())
    }
}
