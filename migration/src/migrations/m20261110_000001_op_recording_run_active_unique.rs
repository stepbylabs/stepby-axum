// stepby-axum/migration/src/migrations/m20261110_000001_op_recording_run_active_unique.rs
//! 回放运行表的「每录制至多一条 `running`」数据库约束（b175 / N-172-A 收口）。
//!
//! ## 为什么需要 DB 约束
//!
//! b172 的并发守卫是**咨询式防重**：「查 running → 建任务 → 落运行行」三步由
//! `write_guard` 收进原子窗口（b174），但窗口释放后只剩应用层判据。判据与落库之间
//! 没有任何违反唯一性的硬保证——任何绕过闸的旧版本实例、或者闸后端短时不可用后
//! 恢复的并发请求，都能把第二条 `running` 写进去。两条运行记录交错推进时，目标 API
//! 会收到两轮同样的写，且谁也说不清哪条结论算数（运行行本身没有唯一性判据）。
//!
//! 本迁移把这条不变量下沉到数据库：**同一 `recording_id` 至多一条 `status='running'`**。
//! 应用层判据保留（它给出可读的 409 与运行号），数据库约束是第二道保险：
//! 判据漏了，写也进不去；服务层把唯一冲突映射成同一个 409（见
//! `service::op_recording_replay::start_locked`）。
//!
//! ## 三方言的实现差异（不是"同一句 SQL 抄三遍"）
//!
//! - **SQLite / PostgreSQL**：部分唯一索引，语义最直接
//!   `CREATE UNIQUE INDEX … ON sys_op_recording_run (recording_id) WHERE status = 'running'`。
//! - **MySQL 8.0 不支持部分索引**：用 STORED 生成列把「running 时的 recording_id」投影
//!   成可空列（非 running ⇒ NULL），再在该列上建普通唯一索引——MySQL 的唯一索引允许多个
//!   NULL，恰好等价于"只约束 running 行"。
//!   SeaORM 实体不认识这个生成列，这是刻意的：它只服务约束，不参与任何读写。
//!
//! ## 一次性迁移的收敛前提
//!
//! 建约束之前必须先把存量里的重复 `running` 收敛掉（否则索引建不起来，而一次性迁移
//! 不会重试）。收敛只改状态与完成时刻：每录制保留 `MAX(run_id)`（最新那条），其余落
//! `failed` 并补 `finished_at`——**保留**已落库的计数与逐步骤明细（那是崩溃/旧版本
//! 留下的真实证据，迁移没有资格把它们换成 `[]`）。收敛读取失败一律上抛：这是唯一
//! 不可逆的一次性迁移，读失败必须中止整轮，不得把 `Err` 折成"没有重复"（AGENTS 铁律）。
//!
//! ## 交付口径
//!
//! `sys_op_recording*` 三张表在 `MIGRATION_ONLY_TABLES` 里（整模块由迁移管理、无 initialize
//! 兜底），因此新约束也必须随迁移下发——补一条 initialize 兜底会与迁移形成第二事实源。

use std::collections::BTreeMap;

use crate::{drop_index_idempotent, IndexDdlExt};
use sea_orm_migration::prelude::*;
use sea_orm_migration::sea_orm::{ConnectionTrait, DatabaseBackend, Statement};

pub struct Migration;

const TABLE: &str = "sys_op_recording_run";
const ACTIVE_INDEX: &str = "uk_op_recording_run_active";
/// MySQL 的生成列名（其余方言不建这一列）
const MYSQL_PROJECTION_COLUMN: &str = "active_recording_id";

impl MigrationName for Migration {
    fn name(&self) -> &str {
        "m20261110_000001_op_recording_run_active_unique"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();
        let backend = conn.get_database_backend();

        let converged = converge_duplicate_running(conn, backend).await?;
        if converged > 0 {
            // 迁移 crate 未引入 tracing，沿用 `[migration][warn]` 到 stderr（同仓既有口径）
            eprintln!(
                "[migration][warn] {TABLE}: 收敛 {converged} 条重复 running 运行（每录制保留最新一条，\
                 其余落 failed 并保留计数与明细）——这是旧版本并发守卫缺失留下的存量"
            );
        }

        if backend == DatabaseBackend::MySql {
            ensure_mysql_projection_column(conn).await?;
        }
        // SQLite / PG 走部分唯一索引；MySQL 在生成列上建普通唯一索引。
        // 三方言都由统一执行器探测后再建（MySQL 的 CREATE INDEX 不带 IF NOT EXISTS）。
        let ddl = if backend == DatabaseBackend::MySql {
            format!("CREATE UNIQUE INDEX {ACTIVE_INDEX} ON {TABLE} ({MYSQL_PROJECTION_COLUMN})")
        } else {
            format!(
                "CREATE UNIQUE INDEX {ACTIVE_INDEX} ON {TABLE} (recording_id) WHERE status = 'running'"
            )
        };
        conn.execute_index_ddl_ic(&ddl).await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();
        drop_index_idempotent(conn, TABLE, ACTIVE_INDEX).await?;
        if conn.get_database_backend() == DatabaseBackend::MySql
            && mysql_projection_column_exists(conn).await?
        {
            conn.execute_unprepared(&format!(
                "ALTER TABLE {TABLE} DROP COLUMN {MYSQL_PROJECTION_COLUMN}"
            ))
            .await?;
        }
        Ok(())
    }
}

/// 收敛存量重复 `running`：每录制保留 `MAX(run_id)`，其余落 `failed`。
///
/// 返回被收敛的行数（0 表示存量本来就满足新不变量）。
/// 任何读取/解码失败都上抛——一次性迁移里把读失败折成"没有重复"会永久阻止重试。
async fn converge_duplicate_running(
    conn: &SchemaManagerConnection<'_>,
    backend: DatabaseBackend,
) -> Result<usize, DbErr> {
    let rows = conn
        .query_all_raw(Statement::from_string(
            backend,
            format!("SELECT run_id, recording_id FROM {TABLE} WHERE status = 'running'"),
        ))
        .await?;
    // recording_id -> 保留的 run_id（最大者）
    let mut keep: BTreeMap<i64, i64> = BTreeMap::new();
    let mut all: Vec<(i64, i64)> = Vec::with_capacity(rows.len());
    for row in &rows {
        let run_id = row.try_get::<i64>("", "run_id")?;
        let recording_id = row.try_get::<i64>("", "recording_id")?;
        all.push((recording_id, run_id));
        keep.entry(recording_id)
            .and_modify(|cur| *cur = std::cmp::max(*cur, run_id))
            .or_insert(run_id);
    }
    let stale: Vec<i64> = all
        .into_iter()
        .filter(|(recording_id, run_id)| keep.get(recording_id) != Some(run_id))
        .map(|(_, run_id)| run_id)
        .collect();
    if stale.is_empty() {
        return Ok(0);
    }
    let now = crate::seed_now_expr();
    let ids = stale
        .iter()
        .map(|id| id.to_string())
        .collect::<Vec<_>>()
        .join(",");
    conn.execute_unprepared(&format!(
        "UPDATE {TABLE} SET status = 'failed', finished_at = {now} \
         WHERE run_id IN ({ids}) AND status = 'running'"
    ))
    .await?;
    Ok(stale.len())
}

/// MySQL 的投影列是否存在（information_schema 探测；读不出来必须上抛）。
///
/// 表名与列名都是本文件常量（不是入参），直接内联进 SQL——与
/// `m20260925_000001_multitenant_phase2.rs::ensure_tenant_column` 同形态。刻意不写成
/// `from_sql_and_values(DatabaseBackend::MySql, …)`：那条路要求源码显式声明方言安全
/// （`pgscan` S1/S2/S3），而这是一条只在 MySQL 支被调用的常量探测，没有占位符可声明。
async fn mysql_projection_column_exists(conn: &SchemaManagerConnection<'_>) -> Result<bool, DbErr> {
    let rows = conn
        .query_all_raw(Statement::from_string(
            DatabaseBackend::MySql,
            format!(
                "SELECT 1 FROM information_schema.columns \
                 WHERE table_schema = DATABASE() AND table_name = '{TABLE}' \
                   AND column_name = '{MYSQL_PROJECTION_COLUMN}' LIMIT 1"
            ),
        ))
        .await?;
    Ok(!rows.is_empty())
}

/// 幂等补 MySQL 生成列：`running` 时投影 `recording_id`，否则 NULL。
async fn ensure_mysql_projection_column(conn: &SchemaManagerConnection<'_>) -> Result<(), DbErr> {
    if mysql_projection_column_exists(conn).await? {
        return Ok(());
    }
    conn.execute_unprepared(&format!(
        "ALTER TABLE {TABLE} ADD COLUMN {MYSQL_PROJECTION_COLUMN} BIGINT \
         GENERATED ALWAYS AS (CASE WHEN status = 'running' THEN recording_id ELSE NULL END) STORED"
    ))
    .await?;
    Ok(())
}
