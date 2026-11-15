// stepby-axum/src/integration_tests/replay_reclaim.rs
//! 回放孤儿 `running` 的周期回收（b177 / N-174-B 收口）。
//!
//! ## 立的案
//!
//! b174 的惰性回收只在「有人再次启动同一录制」时触发；没人重试时，崩溃留下的一行
//! `running` 会让该录制**永久 409**、任务页永久显示"进行中"。b174 台账把它记成
//! N-174-B（「只做惰性回收，没有后台巡检」），本用例钉住 b177 补上的周期扫描。
//!
//! ## 判据两侧
//!
//! - **必须处置**：超过陈旧线的行落 `failed` + 完成时刻，关联任务行收口，`detail_json`
//!   原样保留（那是崩溃前真跑过的证据，回收没有资格清空）；
//! - **不得误杀**：刚刚起跑的 `running` 行必须**保持** `running`（本进程可能正在跑它）。
//!
//! 第二轮扫描必须零命中（已落终态的行不再是候选），这是"周期任务不会反复改写同一行"的
//! 最小证明。

use sea_orm::{ConnectionTrait, DatabaseBackend, EntityTrait, Statement};

use super::TestContext;
use crate::service::sys_task_service::TaskCreateDto;

/// 与服务层写入口径一致的 naive UTC 文本
fn naive_utc(offset: chrono::Duration) -> String {
    (chrono::Utc::now() + offset)
        .naive_utc()
        .format("%Y-%m-%d %H:%M:%S")
        .to_string()
}

/// 建一条录制（经真实 API，拿到合法 recording_id）
async fn create_recording(ctx: &TestContext, name: &str) -> i64 {
    let v = ctx
        .post_json("/tool/recording", serde_json::json!({ "name": name }))
        .await;
    ctx.assert_ok(&v);
    v["data"]["recordingId"].as_i64().expect("recordingId")
}

/// 直接落一行运行记录（候选面由 SQL 造：`start()` 正常路径不会留下陈旧行）
async fn insert_run(
    ctx: &TestContext,
    recording_id: i64,
    task_id: Option<i64>,
    started_at: Option<&str>,
    detail: &str,
) -> i64 {
    let started = match started_at {
        Some(ts) => format!("'{ts}'"),
        None => "NULL".to_string(),
    };
    let task = match task_id {
        Some(id) => id.to_string(),
        None => "NULL".to_string(),
    };
    let sql = format!(
        "INSERT INTO sys_op_recording_run \
         (tenant_id, recording_id, task_id, status, total, succeeded, failed, skipped, detail_json, operator, started_at, finished_at) \
         VALUES (0, {recording_id}, {task}, 'running', 3, 1, 0, 0, '{detail}', 'admin', {started}, NULL)"
    );
    ctx.state
        .db
        .execute_raw(Statement::from_string(DatabaseBackend::Sqlite, sql))
        .await
        .expect("插入运行行失败");
    let row = ctx
        .state
        .db
        .query_one_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            format!(
                "SELECT MAX(run_id) AS v FROM sys_op_recording_run WHERE recording_id = {recording_id}"
            ),
        ))
        .await
        .expect("查询运行行失败")
        .expect("运行行必须存在");
    row.try_get::<i64>("", "v").expect("run_id")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn periodic_reclaim_settles_orphans_and_never_kills_live_runs() {
    let ctx = TestContext::new().await;
    let stale_rid = create_recording(&ctx, "it_b177_reclaim_stale").await;
    let live_rid = create_recording(&ctx, "it_b177_reclaim_live").await;

    // 陈旧行带一条关联任务（回收必须把任务行也收口，否则任务页永远停在"进行中"）
    let task = ctx
        .state
        .task_service
        .create_task(
            TaskCreateDto {
                task_type: "replay".to_string(),
                task_name: "it_b177_reclaim_stale".to_string(),
                total: 3,
                operator_id: None,
            },
            "admin",
            0,
            &ctx.state,
        )
        .await
        .expect("创建任务行失败");

    let detail = r#"[{"seq":1,"method":"GET","path":"/a","ok":true}]"#;
    let stale_run = insert_run(
        &ctx,
        stale_rid,
        Some(task.task_id),
        Some(&naive_utc(chrono::Duration::minutes(-20))),
        detail,
    )
    .await;
    // 刚刚起跑的行：必须原样保留（算术上的对照，不是陪衬——把阈值写反这条会红）
    let live_run = insert_run(
        &ctx,
        live_rid,
        None,
        Some(&naive_utc(chrono::Duration::seconds(-5))),
        "[]",
    )
    .await;

    let summary = ctx
        .state
        .op_recording_replay_service
        .reclaim_stale_runs(&ctx.state, 100)
        .await
        .expect("周期回收失败");
    assert_eq!(
        (summary.scanned, summary.reclaimed, summary.failed),
        (1, 1, 0),
        "只应命中陈旧的这一行（实际 {summary:?}）"
    );

    use crate::entity::sys_op_recording_run::{Entity as Run, Model as RunModel};
    let runs: Vec<RunModel> = Run::find().all(&ctx.state.db).await.expect("回读运行行");
    let settled = runs
        .iter()
        .find(|r| r.run_id == stale_run)
        .expect("陈旧运行行不得被删除（保留可追溯）");
    assert_eq!(settled.status, "failed", "陈旧 running 必须落 failed");
    assert!(
        settled.finished_at.is_some(),
        "回收必须写完成时刻（否则界面无法判断它已结束）"
    );
    assert_eq!(
        settled.detail_json.as_deref(),
        Some(detail),
        "崩溃前已落库的逐步骤明细必须原样保留（回收只改结局，不擦证据）"
    );

    let alive = runs
        .iter()
        .find(|r| r.run_id == live_run)
        .expect("在途运行行必须仍存在");
    assert_eq!(
        alive.status, "running",
        "未超过陈旧线的运行**不得**被回收（阈值方向写反就会误杀正在跑的回放）"
    );

    let task_after = crate::entity::sys_task::Entity::find_by_id(task.task_id)
        .one(&ctx.state.db)
        .await
        .expect("回读任务行")
        .expect("任务行必须存在");
    assert_eq!(
        task_after.status, "failed",
        "关联任务行必须同步收口，否则任务页永远停在进行中"
    );

    // 第二轮：已落终态的行不再是候选（周期任务不会反复改写同一行）
    let again = ctx
        .state
        .op_recording_replay_service
        .reclaim_stale_runs(&ctx.state, 100)
        .await
        .expect("第二轮回收失败");
    assert_eq!(
        (again.scanned, again.reclaimed, again.failed),
        (0, 0, 0),
        "已收口/未过线的行都不得再次命中（实际 {again:?}）"
    );
}

/// 接线锁：周期回收必须在**构建路由之前**启动。
///
/// 只测服务方法抓不到"忘了接进 main"这一族——`reclaim_stale_runs` 全绿而线上从不被调用，
/// 与"没有这段代码"逐字节同形。周期与陈旧线的关系不在这里判：两者都是常量，
/// 由 `op_recording_replay.rs` 的编译期断言钳住（`assertions_on_constants` 也不允许运行时比）。
#[test]
fn reclaimer_is_wired_before_router_build() {
    let main = include_str!("../main.rs");
    let spawn_at = main
        .find("OpRecordingReplayService::spawn_stale_run_reclaimer(")
        .expect("main 必须启动回放孤儿周期回收（否则孤儿行永远没人收口）");
    let router_at = main
        .find("router::build_app(state)")
        .expect("main 必须构建路由");
    assert!(
        spawn_at < router_at,
        "回收循环必须在构建路由之前启动（服务开始收请求时就已在扫）"
    );
}
