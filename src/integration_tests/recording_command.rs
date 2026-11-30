// stepby-axum/src/integration_tests/recording_command.rs
//! 录制快捷命令链路集成测试
//!
//! 钉住三件可证伪事实：
//! ① CRUD 全链路（建命令绑定录制 → 列表回读 → 改 → 删 → 列表空）；
//! ② 归属隔离：另一 user_id 的合成令牌看不到、改不了、删不掉第一条命令的命令；
//! ③ execute 前置守卫：停用命令被拒（不进入回放），非法归属被拒。
//! 真回放的执行细节由 F158 / write_guards 覆盖，这里只测命令层新增的边界。

use axum::body::Body;
use axum::extract::connect_info::ConnectInfo;
use axum::http::{Method, Request};
use std::net::SocketAddr;

use super::TestContext;
use crate::jwt::JwtUtils;

/// 造一个指定 user_id / tid 的合成令牌（RBAC 按 user_id 查权限）。
fn token_for(ctx: &TestContext, uid: &str, tid: i64) -> String {
    let (token, _) = JwtUtils::generate_token(uid, "tester", &ctx.state.config.jwt, 0, tid)
        .expect("签发合成令牌失败");
    token
}

/// 造一个带 PAT scopes 的令牌：属主超管但 scope 不含回放键——按 middleware
/// 口径应被拒（PAT 不享超管短路）。实现已共享到 integration_tests::pat_token_for。
use super::pat_token_for;

/// 以指定令牌发请求并解析业务 JSON（不断言 code==200，便于断言越权失败）。
async fn send_with_token(
    ctx: &TestContext,
    token: &str,
    method: Method,
    uri: &str,
    body: Option<serde_json::Value>,
) -> serde_json::Value {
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
    // send_raw 不断言 code==200：本 helper 专用于"应被拒"的非快乐路径取证
    let (_status, body) = ctx.send_raw(req).await;
    body
}

/// 建一条最小录制，返回 recordingId。
async fn seed_recording(ctx: &TestContext) -> i64 {
    let v = ctx
        .post_json(
            "/tool/recording",
            serde_json::json!({ "name": "命令绑定用录制" }),
        )
        .await;
    v["data"]["recordingId"]
        .as_i64()
        .expect("建录制应返回 recordingId")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_recording_command_crud_chain() {
    let ctx = TestContext::new().await;
    let rec_id = seed_recording(&ctx).await;

    // 1) 建命令（placement=both, scope=*）
    let created = ctx
        .post_json(
            "/tool/recording-command",
            serde_json::json!({
                "name": "一键审批",
                "recordingId": rec_id,
                "placement": "both",
                "scope": "*",
                "enabled": true,
                "optionsJson": "{\"stopOnError\":true,\"maxSteps\":20}"
            }),
        )
        .await;
    assert_eq!(created["code"], 200, "建命令应成功: {created}");
    let cmd_id = created["data"]["commandId"]
        .as_i64()
        .expect("应返回 commandId");
    assert_eq!(created["data"]["enabled"], true, "VO enabled 应为布尔 true");

    // 2) 列表回读（含录制名称回填）
    let list = ctx.get_json("/tool/recording-command/list").await;
    assert_eq!(list["code"], 200, "列表应成功: {list}");
    let rows = list["data"].as_array().expect("data 应为数组");
    assert_eq!(rows.len(), 1, "应恰有 1 条命令: {list}");
    assert_eq!(rows[0]["recordingId"], rec_id);
    assert_eq!(rows[0]["recordingName"], "命令绑定用录制", "应回填录制名称");

    // 3) 改（改名 + 停用）
    let updated = ctx
        .put_json(
            &format!("/tool/recording-command/{cmd_id}"),
            serde_json::json!({
                "name": "一键审批-改",
                "recordingId": rec_id,
                "placement": "context",
                "scope": "/system",
                "enabled": false
            }),
        )
        .await;
    assert_eq!(updated["code"], 200, "改命令应成功: {updated}");
    assert_eq!(updated["data"]["name"], "一键审批-改");
    assert_eq!(updated["data"]["enabled"], false);

    // 4) 删 → 列表空
    let deleted = ctx
        .delete_json(&format!("/tool/recording-command/{cmd_id}"))
        .await;
    assert_eq!(deleted["code"], 200, "删命令应成功: {deleted}");
    let list = ctx.get_json("/tool/recording-command/list").await;
    assert_eq!(
        list["data"].as_array().map(|a| a.len()),
        Some(0),
        "删后应为空"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_recording_command_owner_isolation() {
    let ctx = TestContext::new().await;
    let rec_id = seed_recording(&ctx).await;
    let created = ctx
        .post_json(
            "/tool/recording-command",
            serde_json::json!({
                "name": "本人命令", "recordingId": rec_id,
                "placement": "both", "scope": "*"
            }),
        )
        .await;
    let cmd_id = created["data"]["commandId"].as_i64().expect("commandId");

    // 另一 user_id（uid=2）的合成令牌：列表看不到、改不了、删不掉
    let other = token_for(&ctx, "2", 0);
    let list_other = send_with_token(
        &ctx,
        &other,
        Method::GET,
        "/tool/recording-command/list",
        None,
    )
    .await;
    assert_eq!(
        list_other["data"].as_array().map(|a| a.len()),
        Some(0),
        "他用户不应看到本人命令: {list_other}"
    );

    let edit_other = send_with_token(
        &ctx,
        &other,
        Method::PUT,
        &format!("/tool/recording-command/{cmd_id}"),
        Some(serde_json::json!({
            "name": "越权改", "recordingId": rec_id,
            "placement": "both", "scope": "*"
        })),
    )
    .await;
    assert_ne!(edit_other["code"], 200, "他用户改命令应失败: {edit_other}");

    let del_other = send_with_token(
        &ctx,
        &other,
        Method::DELETE,
        &format!("/tool/recording-command/{cmd_id}"),
        None,
    )
    .await;
    assert_ne!(del_other["code"], 200, "他用户删命令应失败: {del_other}");

    // 本人仍能删（证明命令没被越权改动/删除）
    let del_self = ctx
        .delete_json(&format!("/tool/recording-command/{cmd_id}"))
        .await;
    assert_eq!(del_self["code"], 200, "本人应能删自己的命令: {del_self}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_recording_command_create_rejects_foreign_recording() {
    let ctx = TestContext::new().await;
    // recordingId=999999 不存在 → 配命令时应 404（不留死命令）
    let created = send_with_token(
        &ctx,
        &ctx.token.clone(),
        Method::POST,
        "/tool/recording-command",
        Some(serde_json::json!({
            "name": "指向不存在录制", "recordingId": 999999,
            "placement": "both", "scope": "*"
        })),
    )
    .await;
    assert_ne!(
        created["code"], 200,
        "指向不存在录制的命令应被拒: {created}"
    );
}

/// 链路闭环：启用命令 execute 必须真正启动回放——返回 runId/taskId，
/// 且落到 sys_task(replay) 与 sys_op_recording_run 两行（与直接回放同一事实源）。
/// 端口钳到 1（无监听）：启动段成功入库，执行段连接拒绝后落终态，不碰真实服务。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_recording_command_execute_starts_replay_and_task() {
    use sea_orm::{ConnectionTrait, Statement};

    let ctx = TestContext::new_with(&[], |s| s.server.port = 1).await;
    let rec_id = seed_recording(&ctx).await;
    let v = ctx
        .post_json(
            &format!("/tool/recording/{rec_id}/steps"),
            serde_json::json!({ "method": "GET", "path": "/system/notice/list" }),
        )
        .await;
    ctx.assert_ok(&v);

    let created = ctx
        .post_json(
            "/tool/recording-command",
            serde_json::json!({
                "name": "链路闭环命令", "recordingId": rec_id,
                "placement": "both", "scope": "*", "enabled": true
            }),
        )
        .await;
    let cmd_id = created["data"]["commandId"].as_i64().expect("commandId");

    let before: i64 = ctx
        .state
        .db
        .query_one_raw(Statement::from_string(
            ctx.state.db.get_database_backend(),
            "SELECT COUNT(*) AS v FROM sys_task WHERE task_type = 'replay'".to_string(),
        ))
        .await
        .expect("查任务")
        .and_then(|r| r.try_get::<i64>("", "v").ok())
        .unwrap_or(0);

    let exec = ctx
        .post_json(
            &format!("/tool/recording-command/{cmd_id}/execute"),
            serde_json::json!({}),
        )
        .await;
    ctx.assert_ok(&exec);
    let run_id = exec["data"]["runId"].as_i64().expect("应返回 runId");
    let task_id = exec["data"]["taskId"].as_i64().expect("应返回 taskId");
    assert!(
        run_id > 0 && task_id > 0,
        "runId/taskId 应在执行前入库: {exec}"
    );

    let after: i64 = ctx
        .state
        .db
        .query_one_raw(Statement::from_string(
            ctx.state.db.get_database_backend(),
            "SELECT COUNT(*) AS v FROM sys_task WHERE task_type = 'replay'".to_string(),
        ))
        .await
        .expect("查任务")
        .and_then(|r| r.try_get::<i64>("", "v").ok())
        .unwrap_or(0);
    assert!(
        after > before,
        "execute 应新建一条 replay 任务行: {before}->{after}"
    );

    // 运行行应绑定该任务与录制
    let run_row = ctx
        .state
        .db
        .query_one_raw(Statement::from_string(
            ctx.state.db.get_database_backend(),
            format!(
                "SELECT task_id, recording_id FROM sys_op_recording_run WHERE run_id = {run_id}"
            ),
        ))
        .await
        .expect("查运行行")
        .expect("运行行应存在");
    let bound_task: i64 = run_row.try_get("", "task_id").expect("task_id 列");
    let bound_rec: i64 = run_row
        .try_get("", "recording_id")
        .expect("recording_id 列");
    assert_eq!(bound_task, task_id, "运行行应绑定返回的任务");
    assert_eq!(bound_rec, rec_id, "运行行应绑定命令指向的录制");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_recording_command_execute_rejects_disabled() {
    let ctx = TestContext::new().await;
    let rec_id = seed_recording(&ctx).await;
    let created = ctx
        .post_json(
            "/tool/recording-command",
            serde_json::json!({
                "name": "停用命令", "recordingId": rec_id,
                "placement": "both", "scope": "*", "enabled": false
            }),
        )
        .await;
    let cmd_id = created["data"]["commandId"].as_i64().expect("commandId");
    let exec = send_with_token(
        &ctx,
        &ctx.token.clone(),
        Method::POST,
        &format!("/tool/recording-command/{cmd_id}/execute"),
        Some(serde_json::json!({})),
    )
    .await;
    assert_ne!(exec["code"], 200, "停用命令执行应被拒: {exec}");
}

/// b320 PAT 绕过修复：execute 走 PERM_ROUTE_TABLE（tool:recording:replay），
/// 与直接回放同一套 middleware 判定。超管属主 + 不含 replay 的 PAT scope 必须 403——
/// 若 execute 仍在仅登录白名单、靠 handler 内 may_replay（只查用户权限串），
/// 此PAT会借 `*:*:*` 放行 ⇒ 本测试对旧实现可证伪。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_execute_denies_pat_without_replay_scope() {
    let ctx = TestContext::new().await;
    let rec_id = seed_recording(&ctx).await;
    // 用 admin（uid=1，超管）建命令，owner=1
    let created = ctx
        .post_json(
            "/tool/recording-command",
            serde_json::json!({
                "name": "PAT作用域测试", "recordingId": rec_id,
                "placement": "both", "scope": "*", "enabled": true
            }),
        )
        .await;
    let cmd_id = created["data"]["commandId"].as_i64().expect("commandId");

    // 属主同为 uid=1（超管用户权限含 *:*:*），但令牌是 PAT 且 scope 不含 replay
    let pat = pat_token_for(&ctx, "1", &["system:user:list"]);
    let (status, body) = {
        let builder = Request::builder()
            .method(Method::POST)
            .uri(format!("/tool/recording-command/{cmd_id}/execute"))
            .header("authorization", format!("Bearer {pat}"))
            .header("content-type", "application/json");
        let mut req = builder
            .body(Body::from(serde_json::json!({}).to_string()))
            .expect("构造请求失败");
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from((ctx.peer_ip, 4321))));
        ctx.send_raw(req).await
    };
    assert_eq!(
        status,
        axum::http::StatusCode::FORBIDDEN,
        "PAT 无 replay scope 应 403: {body}"
    );
}

/// b320 深审 #2：options_json 无服务端上限 ⇒ 认证用户可写任意大 JSON 行。
/// 超长 / 变量超量 / 键值越界一律 400，不写库（列是 TEXT，DDL 无防线）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_recording_command_rejects_oversized_options() {
    let ctx = TestContext::new().await;
    let rec_id = seed_recording(&ctx).await;
    let token = token_for(&ctx, "1", 0);

    // 总长 > 4096
    let big_raw = format!(
        "{{\"stopOnError\":true,\"vars\":{{\"k\":\"{pad}\"}}}}",
        pad = "x".repeat(4200)
    );
    let v = send_with_token(
        &ctx,
        &token,
        Method::POST,
        "/tool/recording-command",
        Some(serde_json::json!({
            "name": "超长选项", "recordingId": rec_id,
            "placement": "both", "scope": "*", "enabled": true,
            "optionsJson": big_raw
        })),
    )
    .await;
    assert_ne!(v["code"], 200, "超长 optionsJson 应被拒: {v}");

    // 变量 > 20 条
    let many_vars: serde_json::Map<String, serde_json::Value> = (0..21)
        .map(|i| (format!("k{i}"), serde_json::Value::String("v".into())))
        .collect();
    let v = send_with_token(
        &ctx,
        &token,
        Method::POST,
        "/tool/recording-command",
        Some(serde_json::json!({
            "name": "变量超量", "recordingId": rec_id,
            "placement": "both", "scope": "*", "enabled": true,
            "optionsJson": serde_json::json!({"stopOnError":true,"vars":many_vars}).to_string()
        })),
    )
    .await;
    assert_ne!(v["code"], 200, "变量超量应被拒: {v}");

    // 正向对照：合法边界（20 条变量）必须通过——证明拒绝来自判据而非其它校验
    let ok_vars: serde_json::Map<String, serde_json::Value> = (0..20)
        .map(|i| (format!("k{i}"), serde_json::Value::String("v".into())))
        .collect();
    let v = send_with_token(
        &ctx,
        &token,
        Method::POST,
        "/tool/recording-command",
        Some(serde_json::json!({
            "name": "边界合法", "recordingId": rec_id,
            "placement": "both", "scope": "*", "enabled": true,
            "optionsJson": serde_json::json!({"stopOnError":true,"vars":ok_vars}).to_string()
        })),
    )
    .await;
    assert_eq!(v["code"], 200, "20 条变量的合法选项应通过: {v}");
}

/// b406：绑定面拒绝归档录制——archived = 退役（编辑面早已拒绝它的步骤修改），
/// 命令绑定同步拒绝，不给用户"绑了才发现在归档里"的配置。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_recording_command_rejects_archived_recording_binding() {
    let ctx = TestContext::new().await;
    let rec_id = seed_recording(&ctx).await;
    // 置为归档（PUT /tool/recording 的 status 字段）
    let v = ctx
        .put_json(
            "/tool/recording",
            serde_json::json!({
                "recordingId": rec_id,
                "name": "命令绑定用录制",
                "status": "archived"
            }),
        )
        .await;
    ctx.assert_ok(&v);

    // 负路径必须走 send_with_token（post_json 内部经 send_json 对非 200 直接 panic——
    // 取证断言拿不到响应体）
    let v = send_with_token(
        &ctx,
        &ctx.token.clone(),
        Method::POST,
        "/tool/recording-command",
        Some(serde_json::json!({
            "name": "归档绑定命令", "recordingId": rec_id,
            "placement": "both", "scope": "*", "enabled": true
        })),
    )
    .await;
    assert_ne!(v["code"], 200, "绑定归档录制必须 400: {v}");
    let msg = v["msg"].as_str().unwrap_or_default();
    assert!(
        msg.contains("归档") || msg.to_lowercase().contains("archived"),
        "错误文案必须点名归档语义: {v}"
    );
}

/// b406：执行面兜底——命令在录制 ready 时绑定，之后录制被归档（历史绑定数据），
/// execute 必须拒绝（回放是真正出网的那一刻，写入侧可能被历史数据绕过）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_recording_command_execute_rejects_archived_recording() {
    let ctx = TestContext::new_with(&[], |s| s.server.port = 1).await;
    let rec_id = seed_recording(&ctx).await;
    let v = ctx
        .post_json(
            &format!("/tool/recording/{rec_id}/steps"),
            serde_json::json!({ "method": "GET", "path": "/system/notice/list" }),
        )
        .await;
    ctx.assert_ok(&v);

    // ready 状态先成功绑定
    let created = ctx
        .post_json(
            "/tool/recording-command",
            serde_json::json!({
                "name": "后归档命令", "recordingId": rec_id,
                "placement": "both", "scope": "*", "enabled": true
            }),
        )
        .await;
    let cmd_id = created["data"]["commandId"].as_i64().expect("commandId");

    // 归档录制（历史绑定数据现在指向退役录制）
    let v = ctx
        .put_json(
            "/tool/recording",
            serde_json::json!({
                "recordingId": rec_id,
                "name": "命令绑定用录制",
                "status": "archived"
            }),
        )
        .await;
    ctx.assert_ok(&v);

    // 负路径必须走 send_with_token（post_json 对非 200 直接 panic，取证拿不到响应体）
    let exec = send_with_token(
        &ctx,
        &ctx.token.clone(),
        Method::POST,
        &format!("/tool/recording-command/{cmd_id}/execute"),
        Some(serde_json::json!({})),
    )
    .await;
    assert_ne!(exec["code"], 200, "归档录制的 execute 必须 400: {exec}");
    let msg = exec["msg"].as_str().unwrap_or_default();
    assert!(
        msg.contains("归档") || msg.to_lowercase().contains("archived"),
        "错误文案必须点名归档语义: {exec}"
    );
}
