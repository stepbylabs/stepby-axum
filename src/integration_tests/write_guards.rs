// stepby-axum/src/integration_tests/write_guards.rs
//! 「读-判断-写」并发敏感路径的守护（台账 b129 §1）
//!
//! 四条路径的**互斥/认领**都必须能在串行测试里被证伪——并发窗口本身不可复现，
//! 但「闸已被占用时请求必须被拒且副作用为零」与「同一快照版本只能认领一次」
//! 都可以用确定性夹具造出来：
//!
//! - A：PAT 签发配额（`common::write_guard::pat_create_key`）
//! - B：部门移动成环（`common::write_guard::dept_tree_key`）
//! - C：消息重试原子认领（`repository::sys_msg_send_log::claim_retry`）
//!
//! 每条用例都带**对照组**：释放闸 / 推进版本号之后，同一请求必须照常成功——
//! 否则「闸永远拒绝」也能让 429 断言变绿（AGENTS 前端归一规范 §3.③）。

use axum::body::Body;
use axum::extract::connect_info::ConnectInfo;
use axum::http::{Method, Request, StatusCode};
use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};
use std::net::SocketAddr;

use super::TestContext;
use crate::jwt::JwtUtils;

/// b326：回放启动测试必须串行——`RecordingReplay` 全局重活闸（permits=2）是
/// `static OnceLock` 单例，无法按 TestContext 注入。`test_replay_start_rejected_while_guard_held`
/// 与 `test_replay_start_reclaims_stale_running_run` 的对照组都会真正启动后台回放并**持许可
/// 至执行结束**（b320 语义）；四个测试并行时这两个对照组占满 2 个许可，另两个只测 409 判重
/// 的请求在 handler 入口就被全局闸挡成 429（期望 409）⇒ flaky（b325 诚实登记：单跑/串行绿）。
///
/// 这是**测试夹具的共享资源竞争**，不是生产缺陷：生产"全局背压优先于业务判重"的顺序是
/// 合理的（否则大量注定失败的请求能绕过背压）。修法只锁测试，不改生产闸容量、不放宽判据。
static REPLAY_START_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// 构造带鉴权头 + ConnectInfo 的原始请求（用于断言非 200 状态码与响应体）。
fn raw_req(
    ctx: &TestContext,
    method: Method,
    uri: &str,
    body: Option<serde_json::Value>,
) -> Request<Body> {
    raw_req_with_token(ctx, &ctx.token, method, uri, body)
}

/// 同 [`raw_req`]，但用指定 Bearer 令牌（租户操作者断言的入口）。
fn raw_req_with_token(
    ctx: &TestContext,
    token: &str,
    method: Method,
    uri: &str,
    body: Option<serde_json::Value>,
) -> Request<Body> {
    let builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {token}"));
    let mut req = match body {
        Some(b) => builder
            .header("content-type", "application/json")
            .body(Body::from(b.to_string()))
            .expect("构造请求失败"),
        None => builder.body(Body::empty()).expect("构造请求失败"),
    };
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((ctx.peer_ip, 4321))));
    req
}

/// 租户操作者合成令牌（与 `monitor_alert.rs` 同构：超管主体短路 RBAC，租户归属由 tid 携带）。
fn token_with_tid(ctx: &TestContext, tid: i64) -> String {
    let (token, _claims) = JwtUtils::generate_token("1", "admin", &ctx.state.config.jwt, 0, tid)
        .expect("签发合成租户令牌失败");
    token
}

/// 单值查询（sqlite 夹具库）。调用方 SQL 必须给结果列起别名 `v`。
async fn query_scalar<T>(ctx: &TestContext, sql: &str) -> T
where
    T: sea_orm::TryGetable,
{
    ctx.state
        .db
        .query_one_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            sql.to_string(),
        ))
        .await
        .expect("查询失败")
        .expect("夹具行必须存在")
        .try_get::<T>("", "v")
        .expect("标量类型不匹配")
}

/// A：PAT 签发闸被占用时，创建请求必须 429 且**不落库**；释放后同一请求照常成功。
///
/// 缺陷形状（台账 §1 A）：`count_by_user` → 与 `max_per_user` 比较 → `insert` 三步之间
/// 没有互斥，两个并发请求都读到 N-1 时各自插入 ⇒ 有效令牌数突破上限（用户无法自行修复：
/// 多出来的令牌仍然可用，只能逐条手工吊销）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_pat_create_rejected_while_quota_guard_held() {
    let ctx = TestContext::new().await;
    let uid: i64 = query_scalar(
        &ctx,
        "SELECT user_id AS v FROM sys_user WHERE user_name = 'admin'",
    )
    .await;
    let key = crate::common::write_guard::pat_create_key(uid);

    let count_before: i64 = query_scalar(
        &ctx,
        &format!("SELECT COUNT(*) AS v FROM sys_pat WHERE user_id = {uid}"),
    )
    .await;

    // 抢住闸（等价于「另一个并发请求正在做配额判断」）
    let held = ctx
        .state
        .store
        .lock_acquire(&key, 30)
        .await
        .expect("占用闸失败")
        .expect("首次占用必须成功");

    let (status, body) = ctx
        .send_raw(raw_req(
            &ctx,
            Method::POST,
            "/system/user/profile/tokens",
            Some(serde_json::json!({
                "name": "it_b129_guard",
                "scopes": ["system:config:list"],
                "expireDays": 30
            })),
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "闸被占用时必须 429，实际 body={body}"
    );
    assert_eq!(
        body["code"].as_i64(),
        Some(429),
        "业务码必须同步为 429: {body}"
    );
    let count_blocked: i64 = query_scalar(
        &ctx,
        &format!("SELECT COUNT(*) AS v FROM sys_pat WHERE user_id = {uid}"),
    )
    .await;
    assert_eq!(
        count_blocked, count_before,
        "被拒的请求不得落库（否则闸只是把错误提前报出来）"
    );

    // 对照组：释放闸之后，同一请求必须成功（否则「永远拒绝」也能过上面两条断言）
    ctx.state
        .store
        .lock_release(&held)
        .await
        .expect("释放闸失败");
    let v = ctx
        .post_json(
            "/system/user/profile/tokens",
            serde_json::json!({
                "name": "it_b129_guard",
                "scopes": ["system:config:list"],
                "expireDays": 30
            }),
        )
        .await;
    ctx.assert_ok(&v);
    let count_after: i64 = query_scalar(
        &ctx,
        &format!("SELECT COUNT(*) AS v FROM sys_pat WHERE user_id = {uid}"),
    )
    .await;
    assert_eq!(count_after, count_before + 1, "释放后必须真正落库一条");
}

/// B：部门移动闸被占用时，移动请求必须 429 且部门数据**一字未改**；释放后照常生效。
///
/// 缺陷形状（台账 §1 B，最严重）：防环校验在事务外、事务内不复核 ⇒ 两个管理员并发
/// 把 A 挂到 B、B 挂到 A 时各自都判「无环」，提交后成环。成环后部门树从根不可达
/// （前端消失）、双方都因「有子部门」无法删除、`ancestors` 链污染被后续移动继承。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_dept_edit_rejected_while_tree_guard_held() {
    let ctx = TestContext::new().await;
    let (tid, original_name): (i64, String) = {
        let row = ctx
            .state
            .db
            .query_one_raw(Statement::from_string(
                DatabaseBackend::Sqlite,
                "SELECT tenant_id, dept_name FROM sys_dept WHERE dept_id = 103".to_string(),
            ))
            .await
            .expect("查询部门失败")
            .expect("种子部门 103 必须存在");
        (
            row.try_get::<i64>("", "tenant_id").expect("tenant_id"),
            row.try_get::<String>("", "dept_name").expect("dept_name"),
        )
    };
    let key = crate::common::write_guard::dept_tree_key(tid);
    let held = ctx
        .state
        .store
        .lock_acquire(&key, 30)
        .await
        .expect("占用闸失败")
        .expect("首次占用必须成功");

    let new_name = format!("{original_name}-b129");
    let (status, body) = ctx
        .send_raw(raw_req(
            &ctx,
            Method::PUT,
            "/system/dept",
            Some(serde_json::json!({ "deptId": 103, "deptName": new_name })),
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "闸被占用时必须 429，实际 body={body}"
    );
    assert_eq!(
        body["code"].as_i64(),
        Some(429),
        "业务码必须同步为 429: {body}"
    );
    let name_blocked: String = query_scalar(
        &ctx,
        "SELECT dept_name AS v FROM sys_dept WHERE dept_id = 103",
    )
    .await;
    assert_eq!(
        name_blocked, original_name,
        "被拒的移动不得产生任何写入（半截更新比不做更糟）"
    );

    // 对照组：释放闸后同一请求必须生效
    ctx.state
        .store
        .lock_release(&held)
        .await
        .expect("释放闸失败");
    let v = ctx
        .put_json(
            "/system/dept",
            serde_json::json!({ "deptId": 103, "deptName": new_name }),
        )
        .await;
    ctx.assert_ok(&v);
    let name_after: String = query_scalar(
        &ctx,
        "SELECT dept_name AS v FROM sys_dept WHERE dept_id = 103",
    )
    .await;
    assert_eq!(name_after, new_name, "释放后移动必须真正生效");
}

/// C：同一快照版本的重试只能被认领一次；版本号前移后下一次快照仍可认领。
///
/// 缺陷形状（台账 §1 C）：两个并发重试都从 `retry_count=0` 的快照出发，各自
/// `dispatch` 一次（重复短信/邮件，**不可撤回**），并互相覆盖结局。
/// 这里用确定性顺序复现同一个快照：两次都以 `expected=0` 认领。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_msg_retry_claim_rejects_the_same_snapshot_twice() {
    let ctx = TestContext::new().await;
    let repo =
        crate::repository::sys_msg_send_log::SysMsgSendLogRepository::new(ctx.state.db.clone());

    ctx.state
        .db
        .execute_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            "INSERT INTO sys_msg_send_log \
             (tenant_id, channel_code, to_addr, status, retry_count, max_retry_count, create_time) \
             VALUES (1, 'it_b129_no_channel', 'it_b129@example.com', '2', 0, 3, datetime('now'))"
                .to_string(),
        ))
        .await
        .expect("插入发送记录夹具失败");
    let log_id: i64 = query_scalar(
        &ctx,
        "SELECT MAX(log_id) AS v FROM sys_msg_send_log WHERE channel_code = 'it_b129_no_channel'",
    )
    .await;

    // 两个请求都在 retry_count=0 这一版上：只有第一个能认领
    assert!(
        repo.claim_retry(log_id, 0).await.expect("认领查询失败"),
        "第一个请求必须认领成功"
    );
    assert!(
        !repo.claim_retry(log_id, 0).await.expect("认领查询失败"),
        "同一快照版本的第二个请求必须被拒（否则会重复外部投递）"
    );
    let after: i32 = query_scalar(
        &ctx,
        &format!("SELECT retry_count AS v FROM sys_msg_send_log WHERE log_id = {log_id}"),
    )
    .await;
    assert_eq!(after, 1, "两次认领只能把版本号推进一格（不是 2）");

    // 对照组：版本号前移后的新快照仍可认领（正常重试不能被闸死）
    assert!(
        repo.claim_retry(log_id, 1).await.expect("认领查询失败"),
        "新快照（expected=1）必须能认领"
    );

    // 历史数据兼容：retry_count 为 NULL 的行必须能被 expected=0 认领
    ctx.state
        .db
        .execute_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            "INSERT INTO sys_msg_send_log \
             (tenant_id, channel_code, to_addr, status, retry_count, max_retry_count, create_time) \
             VALUES (1, 'it_b129_null_rc', 'it_b129@example.com', '2', NULL, 3, datetime('now'))"
                .to_string(),
        ))
        .await
        .expect("插入 NULL 版本夹具失败");
    let null_id: i64 = query_scalar(
        &ctx,
        "SELECT MAX(log_id) AS v FROM sys_msg_send_log WHERE channel_code = 'it_b129_null_rc'",
    )
    .await;
    assert!(
        repo.claim_retry(null_id, 0).await.expect("认领查询失败"),
        "retry_count 为 NULL 的旧行必须能被首次认领（否则它永远抢不到、死信永远发不出去）"
    );
    let null_after: i32 = query_scalar(
        &ctx,
        &format!("SELECT retry_count AS v FROM sys_msg_send_log WHERE log_id = {null_id}"),
    )
    .await;
    assert_eq!(null_after, 1, "NULL 认领后必须落成 1（不是 NULL+1 丢值）");
}

/// D：回放启动闸被占用时，启动请求必须 429 且**零任务/零运行行**；释放后照常启动。
///
/// 缺陷形状（b172 / N-172-A）：「查 running → 建任务 → 落运行行」三步无互斥，
/// 双击同刻穿透 ⇒ 目标 API 收到两轮同样的写操作、两条运行记录交错推进。
/// `server.port` 钳到无监听端口：对照组真启动后执行段立刻连接拒绝并落终态，
/// 不触碰任何真实服务（启动段的成功与执行段的结局是两件事）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_replay_start_rejected_while_guard_held() {
    let _replay_test_guard = REPLAY_START_TEST_LOCK.lock().await;
    let ctx = TestContext::new_with(&[], |s| s.server.port = 1).await;
    let v = ctx
        .post_json(
            "/tool/recording",
            serde_json::json!({ "name": "it_b174_guard" }),
        )
        .await;
    ctx.assert_ok(&v);
    let rid = v["data"]["recordingId"].as_i64().expect("recordingId");
    let v = ctx
        .post_json(
            &format!("/tool/recording/{rid}/steps"),
            serde_json::json!({ "method": "GET", "path": "/system/notice/list" }),
        )
        .await;
    ctx.assert_ok(&v);

    let key = crate::common::write_guard::recording_replay_key(rid);
    let tasks_before: i64 = query_scalar(
        &ctx,
        "SELECT COUNT(*) AS v FROM sys_task WHERE task_type = 'replay'",
    )
    .await;
    let runs_before: i64 = query_scalar(
        &ctx,
        &format!("SELECT COUNT(*) AS v FROM sys_op_recording_run WHERE recording_id = {rid}"),
    )
    .await;

    // 抢住闸（等价于「另一个并发请求正在做 running 判断 + 落库」）
    let held = ctx
        .state
        .store
        .lock_acquire(&key, 30)
        .await
        .expect("占用闸失败")
        .expect("首次占用必须成功");
    let (status, body) = ctx
        .send_raw(raw_req(
            &ctx,
            Method::POST,
            &format!("/tool/recording/{rid}/replay"),
            Some(serde_json::json!({})),
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "闸被占用时必须 429，实际 body={body}"
    );
    assert_eq!(
        body["code"].as_i64(),
        Some(429),
        "业务码必须同步为 429: {body}"
    );
    let tasks_blocked: i64 = query_scalar(
        &ctx,
        "SELECT COUNT(*) AS v FROM sys_task WHERE task_type = 'replay'",
    )
    .await;
    let runs_blocked: i64 = query_scalar(
        &ctx,
        &format!("SELECT COUNT(*) AS v FROM sys_op_recording_run WHERE recording_id = {rid}"),
    )
    .await;
    assert_eq!(tasks_blocked, tasks_before, "被拒的请求不得建任务行");
    assert_eq!(runs_blocked, runs_before, "被拒的请求不得落运行行");

    // 对照组：释放闸之后，同一请求必须照常启动（否则「永远拒绝」也能过上面断言）
    ctx.state
        .store
        .lock_release(&held)
        .await
        .expect("释放闸失败");
    let v = ctx
        .post_json(
            &format!("/tool/recording/{rid}/replay"),
            serde_json::json!({}),
        )
        .await;
    ctx.assert_ok(&v);
    let run_id = v["data"]["runId"].as_i64().expect("runId");
    assert!(run_id > 0, "启动成功必须返回真实运行号");
    let runs_after: i64 = query_scalar(
        &ctx,
        &format!("SELECT COUNT(*) AS v FROM sys_op_recording_run WHERE recording_id = {rid}"),
    )
    .await;
    let tasks_after: i64 = query_scalar(
        &ctx,
        "SELECT COUNT(*) AS v FROM sys_task WHERE task_type = 'replay'",
    )
    .await;
    assert_eq!(runs_after, runs_before + 1, "释放后必须真正落一条运行行");
    assert_eq!(tasks_after, tasks_before + 1, "释放后必须真正建一条任务行");

    // 等执行段落终态（端口拒连 ⇒ 很快落 failed），避免测试结束后还有后台写
    let mut settled = false;
    for _ in 0..100 {
        let st: String = query_scalar(
            &ctx,
            &format!("SELECT status AS v FROM sys_op_recording_run WHERE run_id = {run_id}"),
        )
        .await;
        if st != "running" {
            settled = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(settled, "执行段必须在端口拒连后落终态（不得永久 running）");
}

/// D2：闸内判据的 409 语义在收闸后保持不变——已有 running 运行时点名拒绝且零新行。
///
/// 直接落一条 running 夹具（确定性，不依赖执行段时序）：这是 b172 守卫的既有语义，
/// b174 把它搬进闸内后必须逐字保持（F158 ⑲ 的 e2e 判据同此形状）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_replay_start_conflicts_while_a_run_is_running() {
    let _replay_test_guard = REPLAY_START_TEST_LOCK.lock().await;
    let ctx = TestContext::new_with(&[], |s| s.server.port = 1).await;
    let v = ctx
        .post_json(
            "/tool/recording",
            serde_json::json!({ "name": "it_b174_conflict" }),
        )
        .await;
    ctx.assert_ok(&v);
    let rid = v["data"]["recordingId"].as_i64().expect("recordingId");
    let v = ctx
        .post_json(
            &format!("/tool/recording/{rid}/steps"),
            serde_json::json!({ "method": "GET", "path": "/system/notice/list" }),
        )
        .await;
    ctx.assert_ok(&v);

    // 夹具必须是**活着的** running：生产码 insert_run 恒写 started_at，而缺 started_at 的行
    // 不可能有执行者 —— b174 起那种形状按陈旧孤儿回收（两条判据各自守在对面：
    // `test_replay_start_reclaims_stale_running_run` 用超线时刻，本用例用当下的时刻）。
    let now_s = crate::common::datetime::now_naive()
        .format("%Y-%m-%d %H:%M:%S")
        .to_string();
    ctx.state
        .db
        .execute_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            format!(
                "INSERT INTO sys_op_recording_run (recording_id, tenant_id, status, total, started_at) \
                 VALUES ({rid}, 0, 'running', 1, '{now_s}')"
            ),
        ))
        .await
        .expect("插入 running 夹具失败");
    let running_id: i64 = query_scalar(
        &ctx,
        &format!("SELECT MAX(run_id) AS v FROM sys_op_recording_run WHERE recording_id = {rid}"),
    )
    .await;
    let tasks_before: i64 = query_scalar(
        &ctx,
        "SELECT COUNT(*) AS v FROM sys_task WHERE task_type = 'replay'",
    )
    .await;

    let (status, body) = ctx
        .send_raw(raw_req(
            &ctx,
            Method::POST,
            &format!("/tool/recording/{rid}/replay"),
            Some(serde_json::json!({})),
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "已有 running 运行时必须 409，实际 body={body}"
    );
    assert_eq!(body["code"].as_i64(), Some(409));
    let msg = body["msg"].as_str().expect("msg");
    assert!(
        msg.contains(&format!("#{running_id}")),
        "409 必须点名运行号（双语任一形态），实际 msg={msg}"
    );
    let tasks_after: i64 = query_scalar(
        &ctx,
        "SELECT COUNT(*) AS v FROM sys_task WHERE task_type = 'replay'",
    )
    .await;
    let runs_after: i64 = query_scalar(
        &ctx,
        &format!("SELECT COUNT(*) AS v FROM sys_op_recording_run WHERE recording_id = {rid}"),
    )
    .await;
    assert_eq!(tasks_after, tasks_before, "409 不得建任务行");
    assert_eq!(runs_after, 1, "409 不得落新运行行");
}

/// D3：陈旧 `running` 孤儿必须被**回收**而不是永久 409（b174 追加）。
///
/// 缺陷形状：进程崩溃 / panic / 后台取消都会留下 `status='running'` 的运行行，而这张表
/// **没有任何启动收敛扫描**（`STALE_RUN_AFTER_SECS` 的注释里写着实测结论）。若启动路径
/// 对 Some 一律 409，该录制此后**永久不可回放**，任务页也永久停在"进行中"——
/// 使用者没有任何取消入口，只能改库。回收必须同时满足三条：旧行落 `failed` 且带完成时刻、
/// **保留**崩溃前已落库的计数与逐步骤明细（证据不是回收动作的牺牲品）、本次启动照常成功。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_replay_start_reclaims_stale_running_run() {
    let _replay_test_guard = REPLAY_START_TEST_LOCK.lock().await;
    let ctx = TestContext::new_with(&[], |s| s.server.port = 1).await;
    let v = ctx
        .post_json(
            "/tool/recording",
            serde_json::json!({ "name": "it_b174_stale" }),
        )
        .await;
    ctx.assert_ok(&v);
    let rid = v["data"]["recordingId"].as_i64().expect("recordingId");
    let v = ctx
        .post_json(
            &format!("/tool/recording/{rid}/steps"),
            serde_json::json!({ "method": "GET", "path": "/system/notice/list" }),
        )
        .await;
    ctx.assert_ok(&v);

    let old = crate::common::datetime::now_naive()
        - chrono::Duration::seconds(
            crate::service::op_recording_replay::STALE_RUN_AFTER_SECS as i64 + 60,
        );
    let old_s = old.format("%Y-%m-%d %H:%M:%S").to_string();
    ctx.state
        .db
        .execute_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            format!(
                "INSERT INTO sys_op_recording_run \
                 (recording_id, tenant_id, status, total, succeeded, detail_json, started_at) \
                 VALUES ({rid}, 0, 'running', 5, 2, '[{{\"seq\":1,\"ok\":true}}]', '{old_s}')"
            ),
        ))
        .await
        .expect("插入陈旧 running 夹具失败");
    let stale_id: i64 = query_scalar(
        &ctx,
        &format!("SELECT MAX(run_id) AS v FROM sys_op_recording_run WHERE recording_id = {rid}"),
    )
    .await;

    // 陈旧孤儿不得挡住启动：必须成功，且新运行行与旧行不同。
    let v = ctx
        .post_json(
            &format!("/tool/recording/{rid}/replay"),
            serde_json::json!({}),
        )
        .await;
    ctx.assert_ok(&v);
    let new_run = v["data"]["runId"].as_i64().expect("runId");
    assert_ne!(new_run, stale_id, "新运行必须是新行，不能复用孤儿行");

    let old_status: String = query_scalar(
        &ctx,
        &format!("SELECT status AS v FROM sys_op_recording_run WHERE run_id = {stale_id}"),
    )
    .await;
    assert_eq!(old_status, "failed", "陈旧行必须被收口为 failed");
    let old_finished: i64 = query_scalar(
        &ctx,
        &format!(
            "SELECT (finished_at IS NOT NULL) AS v FROM sys_op_recording_run WHERE run_id = {stale_id}"
        ),
    )
    .await;
    assert_eq!(old_finished, 1, "回收必须补完成时刻");
    let old_succeeded: i64 = query_scalar(
        &ctx,
        &format!("SELECT succeeded AS v FROM sys_op_recording_run WHERE run_id = {stale_id}"),
    )
    .await;
    assert_eq!(old_succeeded, 2, "回收不得重置崩溃前已落库的计数");
    let old_detail: String = query_scalar(
        &ctx,
        &format!("SELECT detail_json AS v FROM sys_op_recording_run WHERE run_id = {stale_id}"),
    )
    .await;
    assert!(
        old_detail.contains("seq"),
        "回收不得用 [] 覆盖崩溃前的逐步骤明细，实际={old_detail}"
    );

    // 等新运行落终态（端口拒连 ⇒ 很快 failed），避免测试结束后还有后台写。
    let mut settled = false;
    for _ in 0..100 {
        let st: String = query_scalar(
            &ctx,
            &format!("SELECT status AS v FROM sys_op_recording_run WHERE run_id = {new_run}"),
        )
        .await;
        if st != "running" {
            settled = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(settled, "新运行必须在端口拒连后落终态");
}

/// D4：并发判据是**录制维度**的全局不变量——跨操作者租户同样生效（b175 / N-172-A）。
///
/// 缺陷形状：`find_running_run_of` 曾按**操作者租户**过滤，而运行行的 `tenant_id` 记的是
/// **发起者**租户。平台管理员（tid=0）为租户 5 的录制启动回放后，租户管理员看不到那条
/// running ⇒ 同一录制被并发执行两轮、目标 API 收到两轮同样的写。这里直插一条 tid=0 的
/// running（等价于平台刚启动），再用租户 5 的令牌请求启动：必须 409 且点名运行号，
/// 且零新任务行、零新运行行。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_replay_start_conflict_is_global_across_operator_tenants() {
    let _replay_test_guard = REPLAY_START_TEST_LOCK.lock().await;
    let ctx = TestContext::new_with(&[], |s| s.server.port = 1).await;
    let tenant_token = token_with_tid(&ctx, 5);
    let (status, v) = ctx
        .send_raw(raw_req_with_token(
            &ctx,
            &tenant_token,
            Method::POST,
            "/tool/recording",
            Some(serde_json::json!({ "name": "it_b175_global" })),
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "租户令牌建录制必须成功：{v}");
    let rid = v["data"]["recordingId"].as_i64().expect("recordingId");
    let (status, v) = ctx
        .send_raw(raw_req_with_token(
            &ctx,
            &tenant_token,
            Method::POST,
            &format!("/tool/recording/{rid}/steps"),
            Some(serde_json::json!({ "method": "GET", "path": "/system/notice/list" })),
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "租户令牌追加步骤必须成功：{v}");
    let rec_tenant: i64 = query_scalar(
        &ctx,
        &format!("SELECT tenant_id AS v FROM sys_op_recording WHERE recording_id = {rid}"),
    )
    .await;
    assert_eq!(rec_tenant, 5, "夹具前提：录制必须归属租户 5");

    // 平台替该租户启动：运行行的 tenant_id=0、时刻是**当下**（活行，不是陈旧孤儿）
    let now_s = crate::common::datetime::now_naive()
        .format("%Y-%m-%d %H:%M:%S")
        .to_string();
    ctx.state
        .db
        .execute_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            format!(
                "INSERT INTO sys_op_recording_run (recording_id, tenant_id, status, total, started_at) \
                 VALUES ({rid}, 0, 'running', 1, '{now_s}')"
            ),
        ))
        .await
        .expect("插入平台发起的 running 夹具失败");
    let running_id: i64 = query_scalar(
        &ctx,
        &format!("SELECT MAX(run_id) AS v FROM sys_op_recording_run WHERE recording_id = {rid}"),
    )
    .await;
    let tasks_before: i64 = query_scalar(
        &ctx,
        "SELECT COUNT(*) AS v FROM sys_task WHERE task_type = 'replay'",
    )
    .await;

    let (status, body) = ctx
        .send_raw(raw_req_with_token(
            &ctx,
            &tenant_token,
            Method::POST,
            &format!("/tool/recording/{rid}/replay"),
            Some(serde_json::json!({})),
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "平台发起的 running 必须挡住租户侧的重复启动，实际 body={body}"
    );
    assert_eq!(body["code"].as_i64(), Some(409));
    let msg = body["msg"].as_str().expect("msg");
    assert!(
        msg.contains(&format!("#{running_id}")),
        "409 必须点名正在运行的运行号，实际 msg={msg}"
    );
    let tasks_after: i64 = query_scalar(
        &ctx,
        "SELECT COUNT(*) AS v FROM sys_task WHERE task_type = 'replay'",
    )
    .await;
    let runs_after: i64 = query_scalar(
        &ctx,
        &format!("SELECT COUNT(*) AS v FROM sys_op_recording_run WHERE recording_id = {rid}"),
    )
    .await;
    assert_eq!(tasks_after, tasks_before, "被拒的启动不得建任务行");
    assert_eq!(runs_after, 1, "被拒的启动不得落新运行行");
}

/// D5：「每录制至多一条 running」由**迁移产出的真实 schema**兜底（b175）。
///
/// 集成库由 `Migrator::up` 建表，所以这条用例同时证明三件事：索引真的建了、第二条
/// running 真的插不进去（不是只靠服务层判据）、首条收口之后重跑通道仍然通。
/// 服务层的 409 映射以「错误能被 `is_unique_violation` 认出」为前提，这里一并断掉——
/// 否则约束撞出来的会是 500。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_active_run_unique_index_exists_and_bounds_running() {
    let ctx = TestContext::new_with(&[], |s| s.server.port = 1).await;
    let v = ctx
        .post_json(
            "/tool/recording",
            serde_json::json!({ "name": "it_b175_unique" }),
        )
        .await;
    ctx.assert_ok(&v);
    let rid = v["data"]["recordingId"].as_i64().expect("recordingId");

    let indexes = ctx
        .state
        .db
        .query_all_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            "PRAGMA index_list('sys_op_recording_run')".to_string(),
        ))
        .await
        .expect("读取索引清单失败");
    let names: Vec<String> = indexes
        .iter()
        .map(|r| r.try_get::<String>("", "name").expect("索引名"))
        .collect();
    assert!(
        names.iter().any(|n| n == "uk_op_recording_run_active"),
        "迁移必须落下 uk_op_recording_run_active（否则并发兜底只剩服务层判据），实际={names:?}"
    );

    let now_s = crate::common::datetime::now_naive()
        .format("%Y-%m-%d %H:%M:%S")
        .to_string();
    let insert_running = |tag: &'static str| {
        let sql = format!(
            "INSERT INTO sys_op_recording_run (recording_id, tenant_id, status, total, started_at) \
             VALUES ({rid}, 0, 'running', 1, '{now_s}')"
        );
        let db = ctx.state.db.clone();
        async move {
            (
                tag,
                db.execute_raw(Statement::from_string(DatabaseBackend::Sqlite, sql))
                    .await,
            )
        }
    };
    let (_, first) = insert_running("first").await;
    first.expect("首条 running 必须能插入");
    let first_run: i64 = query_scalar(
        &ctx,
        &format!("SELECT MAX(run_id) AS v FROM sys_op_recording_run WHERE recording_id = {rid}"),
    )
    .await;
    let (_, second) = insert_running("second").await;
    let err = second.expect_err("同录制第二条 running 必须被唯一索引拒绝");
    assert!(
        err.to_string().to_ascii_lowercase().contains("unique"),
        "约束冲突的报错文本必须可被 is_unique_violation 认出，实际={err}"
    );

    ctx.state
        .db
        .execute_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            format!(
                "UPDATE sys_op_recording_run SET status='failed', finished_at='{now_s}' \
                 WHERE run_id = {first_run}"
            ),
        ))
        .await
        .expect("收口首条失败");
    let (_, retry) = insert_running("retry").await;
    retry.expect("首条收口后同一录制必须能再次启动");
}

/// b451：租户域名 `add` 必须持 `tenant_domain_key(tid)` 闸。
///
/// **立案**（真机 8 线程实测，6/8 成功）：`add` 是「读同租户主域名 → 判 `is_primary`
/// 该给谁 → 插入」，中间无事务无锁，而数据库侧**没有任何约束**能表达"每租户至多一个
/// 主域名"——`uk_sys_tenant_domain_domain` 只保证域名全局唯一，
/// `idx_sys_tenant_domain_tid` 是普通索引。并发 8 个 add 各自读到
/// `existing_primary = None`、各自判"我是第一个"、各自写 `is_primary='0'`
/// ⇒ 一个租户落下 6 个主域名（库内取证）。
///
/// 危害：主域名是租户默认入口（host→tid 第一跳），多个主域名让解析结果取决于扫描
/// 顺序；而「设为主域名」按 `is_primary='0'` 降级，会把**所有**主域名一起降级
/// ⇒ 用户点一次切换，租户入口整体消失。
///
/// 判据形态沿用本文件既有范式（并发窗口本身不可复现，但"闸被占时零副作用"可确定造）：
/// 占住闸 → 同一请求必须 429 且**库里一行都不多** → 释放后对照组必须成功。
#[tokio::test]
async fn test_tenant_domain_add_rejected_while_guard_held() {
    let ctx = TestContext::new().await;
    // 自建租户（**不依赖种子数据**）：`add` 要求归属租户存在且未删除，而测试库的
    // `sys_tenant` 不一定有行——首版写成 `SELECT ... LIMIT 1` 直接 panic 在
    // `夹具行必须存在`（b451 实测）。显式给定 tenant_id 也顺便让锁键可预测。
    const TID: i64 = 9451;
    ctx.state
        .db
        .execute_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            "INSERT INTO sys_tenant (tenant_id, tenant_code, tenant_name, dept_id, contact_name, \
             contact_phone, contact_email, account_count, status, del_flag, create_time, update_time) \
             VALUES (9451, 'it_b451dom', 'b451 域名闸租户', 9451, '联系人', '13800000000', \
             'b451@example.com', 0, '0', '0', datetime('now'), datetime('now'))"
                .to_string(),
        ))
        .await
        .expect("播种租户失败");
    let tid: i64 = TID;

    let count_before: i64 = query_scalar(
        &ctx,
        "SELECT COUNT(*) AS v FROM sys_tenant_domain WHERE del_flag <> '2'",
    )
    .await;

    let key = crate::common::write_guard::tenant_domain_key(tid);
    let held = ctx
        .state
        .store
        .lock_acquire(
            &key,
            crate::common::write_guard::TENANT_DOMAIN_LOCK_TTL_SECS,
        )
        .await
        .expect("占用闸失败")
        .expect("首次占用必须成功");

    let (status, body) = ctx
        .send_raw(raw_req(
            &ctx,
            Method::POST,
            "/system/tenant/domain",
            Some(serde_json::json!({
                "tenantId": tid,
                "domain": "b451-guard-held.example.com",
                "domainType": "1",
                "isPrimary": "0",
            })),
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "闸被占用时必须 429，实际 body={body}"
    );
    assert_eq!(
        body["code"].as_i64(),
        Some(429),
        "业务码必须同步为 429: {body}"
    );

    let count_blocked: i64 = query_scalar(
        &ctx,
        "SELECT COUNT(*) AS v FROM sys_tenant_domain WHERE del_flag <> '2'",
    )
    .await;
    assert_eq!(
        count_blocked, count_before,
        "被拒的 add 不得产生任何写入（半截写入比不做更糟）"
    );

    // 对照组：释放闸后同一请求必须生效——否则"闸永远拒绝"也能让上面的 429 断言变绿
    ctx.state
        .store
        .lock_release(&held)
        .await
        .expect("释放闸失败");
    let (status2, body2) = ctx
        .send_raw(raw_req(
            &ctx,
            Method::POST,
            "/system/tenant/domain",
            Some(serde_json::json!({
                "tenantId": tid,
                "domain": "b451-guard-released.example.com",
                "domainType": "1",
                "isPrimary": "0",
            })),
        ))
        .await;
    assert_eq!(
        status2,
        StatusCode::OK,
        "释放闸后必须成功（否则这条锁测的是「恒拒绝」）: {body2}"
    );
    let count_after: i64 = query_scalar(
        &ctx,
        "SELECT COUNT(*) AS v FROM sys_tenant_domain WHERE del_flag <> '2'",
    )
    .await;
    assert_eq!(
        count_after,
        count_before + 1,
        "对照组必须真的插入一行（+1）"
    );
}

/// b451 反向控制：闸键必须按**租户**分片，不能全局一把。
///
/// 若某次重构把 `tenant_domain_key(tid)` 写成常量键，跨租户的域名新增会互相 429
/// ——用户看不出原因（另一个租户在改自己的域名，凭什么我这边失败）。这条直接钉
/// 键生成函数的分片性，成本零、可完全证伪。
#[test]
fn test_tenant_domain_key_is_sharded_by_tenant() {
    let a = crate::common::write_guard::tenant_domain_key(7);
    let b = crate::common::write_guard::tenant_domain_key(8);
    let a2 = crate::common::write_guard::tenant_domain_key(7);
    assert_ne!(a, b, "不同租户必须落在不同键上（否则跨租户互相阻塞）");
    assert_eq!(a, a2, "同一租户必须稳定映射到同一键（否则闸形同虚设）");
    assert!(a.contains("tenant:domain:"), "键族前缀必须可辨识，实际={a}");
}
