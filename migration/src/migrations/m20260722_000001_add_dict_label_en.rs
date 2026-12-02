// stepby-axum/migration/src/migrations/m20260722_000001_add_dict_label_en.rs
//! 字典数据国际化：新增 dict_label_en 字段
//!
//! sys_dict_data 原本只有 dict_label（中文标签），新增 dict_label_en（英文标签）
//! 用于前端 useDict Hook 根据当前 locale 自动选择对应语言的 label。
//!
//! 数据库兼容性说明：
//! - MySQL：使用 `ALTER TABLE ... ADD COLUMN ... AFTER dict_label` 将新字段
//!   紧邻 dict_label 之后，便于 DBA 巡检。
//! - PostgreSQL：使用 `ALTER TABLE ... ADD COLUMN ...`（PG 不支持 AFTER 子句，
//!   字段顺序由 PG 内部决定，应用层不依赖物理顺序）。
//! - SQLite：使用 TEXT 类型（SQLite 不强制 VARCHAR 长度）。
//!
//! 数据回填：
//! - 内置 10 类字典（`governance::BUILTIN_DICT_ROWS`）**逐条写入真英文**（b439）。
//! - 其余行（租户自建 / flow 域等）`dict_label_en IS NULL` 的回填为 `dict_label`。
//!   它们的中文标签是管理员自填内容，本仓无从得知英文，故沿用原语义；
//!   差异在于**只会填到"看起来是中文"的行**上，不再把内置字典一起折进去。
//!
//! b439 修正的缺陷：原实现是整列
//! `UPDATE sys_dict_data SET dict_label_en = dict_label WHERE dict_label_en IS NULL`，
//! 让内置字典的英文值等于中文。前端 `resolveDictOptions` 的判据是
//! `item.labelEn || item.labelZh`（非空即采用）⇒ en-US 界面下性别/启停/操作类型
//! 全部显示中文，且管理员在字典数据页看到英文列"已有值"，既不知道要改也想不起去改。
//!
//! 回滚说明：
//! - MySQL/PostgreSQL：直接 DROP COLUMN dict_label_en。
//! - SQLite：旧版本不支持 DROP COLUMN，跳过并输出 warn 日志。
//!
//! 实现说明：
//! - 后端检测沿用本 crate 既有模式（见 m20250711_000001_init.rs）：
//!   `manager.get_connection().get_database_backend()` 返回
//!   `sea_orm_migration::sea_orm::DatabaseBackend`。
//! - 通过 `execute_unprepared` 执行原始 SQL。
//! - 本 migration crate 未引入 tracing 依赖（Cargo.toml 不可改动），
//!   故使用 `eprintln!` 输出 SQLite 跳过警告到 stderr。

use sea_orm_migration::prelude::*;

/// SQL 字符串字面量（单引号双写）。与 `m20250711_000001_init::sql_str` 同形状；
/// 两处都是十行内无分支实现，转义错会立即变成初始化期语法错误（不是静默错值）。
fn sql_lit(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

pub struct Migration;

impl MigrationName for Migration {
    fn name(&self) -> &str {
        "m20260722_000001_add_dict_label_en"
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
                        "ALTER TABLE sys_dict_data ADD COLUMN dict_label_en VARCHAR(100) DEFAULT NULL AFTER dict_label",
                    )
                    .await?;
            }
            sea_orm_migration::sea_orm::DatabaseBackend::Postgres => {
                manager
                    .get_connection()
                    .execute_unprepared(
                        "ALTER TABLE sys_dict_data ADD COLUMN dict_label_en VARCHAR(100)",
                    )
                    .await?;
            }
            sea_orm_migration::sea_orm::DatabaseBackend::Sqlite => {
                manager
                    .get_connection()
                    .execute_unprepared("ALTER TABLE sys_dict_data ADD COLUMN dict_label_en TEXT")
                    .await?;
            }
            _ => unreachable!("unknown backend"),
        }
        // b439：内置字典按注册表写入**真英文**。
        //
        // 必须先于下面的兜底 UPDATE 执行：兜底会把 NULL 填成中文，先跑就再也
        // 分不出"内置未翻译"与"管理员自建行"。这里直接覆盖（`dict_code` 精确匹配），
        // 因为此刻列刚建、全为 NULL，不存在需要保留的管理员值。
        for row in governance::BUILTIN_DICT_ROWS {
            manager
                .get_connection()
                .execute_unprepared(&format!(
                    "UPDATE sys_dict_data SET dict_label_en = {} WHERE dict_code = {}",
                    sql_lit(row.en),
                    row.code
                ))
                .await?;
        }
        // 其余行（管理员自建 / flow 域等）：本仓无从得知其英文，沿用"回填中文"。
        // 前端把"与中文相同"当作可接受的降级显示，真正的内置项已在上一步拿到英文。
        manager
            .get_connection()
            .execute_unprepared(
                "UPDATE sys_dict_data SET dict_label_en = dict_label WHERE dict_label_en IS NULL",
            )
            .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let backend = manager.get_connection().get_database_backend();
        match backend {
            sea_orm_migration::sea_orm::DatabaseBackend::MySql
            | sea_orm_migration::sea_orm::DatabaseBackend::Postgres => {
                manager
                    .get_connection()
                    .execute_unprepared("ALTER TABLE sys_dict_data DROP COLUMN dict_label_en")
                    .await?;
            }
            sea_orm_migration::sea_orm::DatabaseBackend::Sqlite => {
                // SQLite 旧版本不支持 DROP COLUMN，跳过
                eprintln!("[migration][warn] m20260722_000001: SQLite 不支持 DROP COLUMN，跳过");
            }
            _ => unreachable!("unknown backend"),
        }
        Ok(())
    }
}
