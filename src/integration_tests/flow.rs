//! 审批工作流模块链路集成测试（方案 B′）：
//! - 提交（single 两级单审）→ 待办 → 同意 → 推进第二级 → 办结（approved）
//! - 会签（countersign）：task_type 由节点 Quorum 决定（与审批人数量无关）
//! - 驳回终止 + 重新提交（round_no + 1）
//! - 撤回（发起人按单据维度）+ 重新提交
//! - 水平越权：非 assignee 审批 → 403
//! - 全链自审拒绝：审批人仅为提交人本人 → 400（防单据卡死）
//! - 管理视图 list 走权限键 system:flow:list
//! - PAT 边界（W-14）：审批写动作禁 PAT、只读放行
//!
//! 账号：stepby（普通用户，提交方）/ admin（部门主管 + admin 角色，审批方）。
//! 数据前缀：it_flow

use super::TestContext;
use axum::body::Body;
use axum::extract::connect_info::ConnectInfo;
use axum::http::{Method, Request};
use std::net::SocketAddr;

/// 用指定 token 构造 JSON 请求（stepby 等非 admin 账号复用）
fn token_request(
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

/// 用 stepby 的会话发 POST 并断言业务码 200
async fn ry_post_json(
    ctx: &TestContext,
    token: &str,
    uri: &str,
    body: serde_json::Value,
) -> serde_json::Value {
    let req = token_request(ctx, token, Method::POST, uri, Some(body));
    ctx.send_json(req).await
}

async fn ry_get_json(ctx: &TestContext, token: &str, uri: &str) -> serde_json::Value {
    let req = token_request(ctx, token, Method::GET, uri, None);
    ctx.send_json(req).await
}

/// stepby 提交一张示例请假单（返回 docId）
async fn submit_as_ry(ctx: &TestContext, stepby_token: &str, title: &str, mode: &str) -> i64 {
    let v = ry_post_json(
        ctx,
        stepby_token,
        "/system/flow/demo/submit",
        serde_json::json!({
            "title": title,
            "leaveType": "annual",
            "days": 2,
            "reason": "integration test",
            "flowMode": mode
        }),
    )
    .await;
    v["data"]["docId"].as_i64().expect("docId 应为数字")
}

/// admin 取自己待办中属于某单据的任务（可选过滤节点）
async fn admin_todo_task_for(ctx: &TestContext, doc_id: i64, node_seq: Option<i64>) -> i64 {
    let v = ctx
        .get_json("/system/flow/todo?pageNum=1&pageSize=50")
        .await;
    let rows = v["rows"].as_array().expect("rows 应为数组");
    let mut candidates = rows.iter().filter(|r| r["bizId"].as_i64() == Some(doc_id));
    match node_seq {
        Some(seq) => candidates
            .find(|r| r["nodeSeq"].as_i64() == Some(seq))
            .and_then(|r| r["taskId"].as_i64()),
        None => candidates.next().and_then(|r| r["taskId"].as_i64()),
    }
    .unwrap_or_else(|| panic!("admin 待办中应存在单据 {doc_id} 的任务，实际: {v}"))
}

/// 链路 1：single 模式两级审批全部通过（stepby 提交 → admin 两级审批）
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_flow_single_mode_full_chain() {
    let ctx = TestContext::new().await;
    let stepby_token = super::login(&ctx.app, ctx.peer_ip, "stepby", "admin123").await;

    let doc_id = submit_as_ry(&ctx, &stepby_token, "it_flow_single", "single").await;

    // 第一级（部门主管 = admin）
    let task1 = admin_todo_task_for(&ctx, doc_id, Some(1)).await;
    let v = ctx
        .post_json(
            &format!("/system/flow/task/{task1}/action"),
            serde_json::json!({ "action": "approve", "comment": "ok" }),
        )
        .await;
    ctx.assert_ok(&v);

    // 第二级（管理员角色）出现
    let task2 = admin_todo_task_for(&ctx, doc_id, Some(2)).await;
    let v = ctx
        .post_json(
            &format!("/system/flow/task/{task2}/action"),
            serde_json::json!({ "action": "approve" }),
        )
        .await;
    ctx.assert_ok(&v);

    // 办结：stepby 视角单据 approved；流水含 submit + approve×2
    let v = ry_get_json(
        &ctx,
        &stepby_token,
        "/system/flow/mine?pageNum=1&pageSize=50",
    )
    .await;
    let doc = v["rows"]
        .as_array()
        .expect("rows 应为数组")
        .iter()
        .find(|r| r["docId"].as_i64() == Some(doc_id))
        .expect("我发起的列表应含该单据");
    assert_eq!(doc["status"], "approved", "两级同意后应办结，实际: {doc}");

    let v = ctx.get_json(&format!("/system/flow/task/{task2}")).await;
    ctx.assert_ok(&v);
    let timeline = v["data"]["timeline"].as_array().expect("timeline 应为数组");
    assert_eq!(timeline.len(), 3, "应有三条流水（提交+两级同意）");
    assert_eq!(timeline[0]["action"], "submit");

    super::cleanup_flow_demo_docs(&ctx, &[doc_id]).await;
}

/// 链路 2：驳回终止 + 重新提交（round_no + 1）
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_flow_reject_then_resubmit() {
    let ctx = TestContext::new().await;
    let stepby_token = super::login(&ctx.app, ctx.peer_ip, "stepby", "admin123").await;

    let doc_id = submit_as_ry(&ctx, &stepby_token, "it_flow_reject", "single").await;
    let task1 = admin_todo_task_for(&ctx, doc_id, Some(1)).await;

    // 驳回（admin）
    let v = ctx
        .post_json(
            &format!("/system/flow/task/{task1}/action"),
            serde_json::json!({ "action": "reject", "comment": "材料不全" }),
        )
        .await;
    ctx.assert_ok(&v);

    // stepby 视角单据 rejected
    let v = ry_get_json(
        &ctx,
        &stepby_token,
        "/system/flow/mine?pageNum=1&pageSize=50",
    )
    .await;
    let doc = v["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["docId"].as_i64() == Some(doc_id))
        .expect("列表应含该单据");
    assert_eq!(doc["status"], "rejected", "驳回后单据应为 rejected");

    // stepby 重新提交 → round 2
    let v = ry_post_json(
        &ctx,
        &stepby_token,
        &format!("/system/flow/demo/{doc_id}/resubmit"),
        serde_json::json!({}),
    )
    .await;
    assert_eq!(
        v["data"]["currentRound"], 2,
        "重新提交后应为 round 2，实际: {v}"
    );
    assert_eq!(v["data"]["status"], "pending");

    super::cleanup_flow_demo_docs(&ctx, &[doc_id]).await;
}

/// 链路 3：撤回（发起人按单据维度）→ withdrawn → 可重新提交
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_flow_withdraw() {
    let ctx = TestContext::new().await;
    let stepby_token = super::login(&ctx.app, ctx.peer_ip, "stepby", "admin123").await;

    let doc_id = submit_as_ry(&ctx, &stepby_token, "it_flow_withdraw", "single").await;
    let task1 = admin_todo_task_for(&ctx, doc_id, Some(1)).await;

    let v = ry_post_json(
        &ctx,
        &stepby_token,
        &format!("/system/flow/demo/{doc_id}/withdraw"),
        serde_json::json!({}),
    )
    .await;
    ctx.assert_ok(&v);

    // b421：撤回的**响应体**必须是动作后的状态，不得回显动作前快照。
    //
    // 立案（真机取证）：`withdraw()` 用 `task_by_id` 在动作**之前**取的 `task` 拼
    // `FlowActOutcome` 并直接回给 HTTP 层（handler 把 `outcome.task` 当 `data` 返回），
    // 于是撤回成功时响应体里 `status` 仍是 `"pending"`，而库里该轮 pending 行已全部
    // 转 `cancelled`、单据已转 `withdrawn`。同族的 `transfer` / `delegate` /
    // `countersign-del` 都在提交后 `task_by_id` 重载，只有撤回这一支漏了。
    //
    // 为什么它不是"无害的旧值"：前端撤回后按返回值刷新行时会显示"待审批"，
    // 而再点审批必然 400——用户看到的是"系统状态自相矛盾"。
    assert_eq!(
        v["data"]["status"], "cancelled",
        "撤回响应体必须是动作后状态（pending → cancelled），实际回显动作前快照: {v}"
    );

    let v = ry_get_json(
        &ctx,
        &stepby_token,
        "/system/flow/mine?pageNum=1&pageSize=50",
    )
    .await;
    let doc = v["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["docId"].as_i64() == Some(doc_id))
        .expect("列表应含该单据");
    assert_eq!(doc["status"], "withdrawn", "撤回后应为 withdrawn");

    // W-13：撤回后**他人待办必须消失**（task 行转 cancelled，不再出现在 assignee 待办列表）
    let v = ctx
        .get_json("/system/flow/todo?pageNum=1&pageSize=50")
        .await;
    assert!(
        !v["rows"]
            .as_array()
            .expect("rows 应为数组")
            .iter()
            .any(|r| r["taskId"].as_i64() == Some(task1)),
        "撤回后 admin 待办 {task1} 应消失，实际: {v}"
    );

    // 撤回后可重新提交
    let v = ry_post_json(
        &ctx,
        &stepby_token,
        &format!("/system/flow/demo/{doc_id}/resubmit"),
        serde_json::json!({}),
    )
    .await;
    ctx.assert_ok(&v);
    assert_eq!(v["data"]["status"], "pending");

    super::cleanup_flow_demo_docs(&ctx, &[doc_id]).await;
}

/// 链路 4：会签节点 —— task_type 由 Quorum 决定（与实际审批人数无关，V7 系修正）
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_flow_countersign_mode() {
    let ctx = TestContext::new().await;
    let stepby_token = super::login(&ctx.app, ctx.peer_ip, "stepby", "admin123").await;

    let doc_id = submit_as_ry(&ctx, &stepby_token, "it_flow_countersign", "countersign").await;

    // 会签节点（Quorum::All）→ task_type 必须为 countersign（即便解析后仅 1 个审批人）
    let v = ctx
        .get_json("/system/flow/todo?pageNum=1&pageSize=50")
        .await;
    let rows = v["rows"].as_array().expect("rows 应为数组");
    let countersign_tasks: Vec<i64> = rows
        .iter()
        .filter(|r| {
            r["bizId"].as_i64() == Some(doc_id)
                && r["taskType"] == "countersign"
                && r["status"] == "pending"
        })
        .filter_map(|r| r["taskId"].as_i64())
        .collect();
    assert!(
        !countersign_tasks.is_empty(),
        "应存在 countersign 类型待办，实际: {v}"
    );

    // 全部通过后办结
    for tid in countersign_tasks {
        let v = ctx
            .post_json(
                &format!("/system/flow/task/{tid}/action"),
                serde_json::json!({ "action": "approve" }),
            )
            .await;
        ctx.assert_ok(&v);
    }

    let v = ry_get_json(
        &ctx,
        &stepby_token,
        "/system/flow/mine?pageNum=1&pageSize=50",
    )
    .await;
    let doc = v["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["docId"].as_i64() == Some(doc_id))
        .expect("列表应含该单据");
    assert_eq!(doc["status"], "approved", "会签全部通过后应办结");

    super::cleanup_flow_demo_docs(&ctx, &[doc_id]).await;
}

/// 链路 5：水平越权 —— 非 assignee（stepby）对 admin 的待办发起审批 → 403
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_flow_horizontal_forbidden() {
    let ctx = TestContext::new().await;
    let stepby_token = super::login(&ctx.app, ctx.peer_ip, "stepby", "admin123").await;

    let doc_id = submit_as_ry(&ctx, &stepby_token, "it_flow_forbidden", "single").await;
    let task1 = admin_todo_task_for(&ctx, doc_id, Some(1)).await;

    // stepby 用自己的会话审批 admin 的待办（assignee=1 != stepby）→ 403
    let req = token_request(
        &ctx,
        &stepby_token,
        Method::POST,
        &format!("/system/flow/task/{task1}/action"),
        Some(serde_json::json!({ "action": "approve" })),
    );
    let (status, _) = ctx.send_raw(req).await;
    assert_eq!(
        status,
        axum::http::StatusCode::FORBIDDEN,
        "非 assignee 审批应 403，实际: {status}"
    );

    super::cleanup_flow_demo_docs(&ctx, &[doc_id]).await;
}

/// 链路 6：全链自审拒绝 —— admin 提交时链路审批人仅为 admin 本人 → 400
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_flow_self_approve_chain_rejected() {
    let ctx = TestContext::new().await;

    // admin 提交：部门主管（回填=admin）与 admin 角色用户均为 admin 本人 → 全链自审 → 400
    let req = token_request(
        &ctx,
        &ctx.token,
        Method::POST,
        "/system/flow/demo/submit",
        Some(serde_json::json!({
            "title": "it_flow_selfchain",
            "leaveType": "annual",
            "days": 1,
            "flowMode": "single"
        })),
    );
    let (status, v) = ctx.send_raw(req).await;
    assert_eq!(
        status,
        axum::http::StatusCode::BAD_REQUEST,
        "全链自审提交应 400，实际: {status} {v}"
    );
    assert_eq!(v["code"], 400, "业务码应为 400，实际: {v}");
}

/// 链路 7：管理视图 list（权限键 system:flow:list；admin 属超管角色可访问）
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_flow_admin_list() {
    let ctx = TestContext::new().await;
    let v = ctx
        .get_json("/system/flow/list?pageNum=1&pageSize=10")
        .await;
    ctx.assert_ok(&v);
    assert!(v["rows"].is_array(), "rows 应为数组，实际: {v}");
    assert!(v["total"].is_u64(), "total 应为数字，实际: {v}");
}

/// 链路 8：转办边界 —— admin 把待办转回给提交人本人必须 400（防绕过自审禁令），且无副作用
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_flow_transfer_back_to_applicant_rejected() {
    let ctx = TestContext::new().await;
    let stepby_token = super::login(&ctx.app, ctx.peer_ip, "stepby", "admin123").await;

    let doc_id = submit_as_ry(&ctx, &stepby_token, "it_flow_transfer", "single").await;
    let task1 = admin_todo_task_for(&ctx, doc_id, Some(1)).await;

    // 动态取提交人 user_id（不硬编码 stepby=2）
    let v = ry_get_json(
        &ctx,
        &stepby_token,
        "/system/flow/mine?pageNum=1&pageSize=50",
    )
    .await;
    let applicant_id = v["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["docId"].as_i64() == Some(doc_id))
        .and_then(|r| r["applicantId"].as_i64())
        .expect("mine 列表应含该单据且带 applicantId");

    // admin 转办给提交人本人 → 400（transfer 校验 to_user_id != applicant_id）
    let req = token_request(
        &ctx,
        &ctx.token,
        Method::POST,
        &format!("/system/flow/task/{task1}/action"),
        Some(serde_json::json!({ "action": "transfer", "toUserId": applicant_id })),
    );
    let (status, _) = ctx.send_raw(req).await;
    assert_eq!(
        status,
        axum::http::StatusCode::BAD_REQUEST,
        "转办给提交人本人应 400，实际: {status}"
    );

    // 被拒后 stepby 不应出现该单据待办（无副作用）
    let v = ry_get_json(
        &ctx,
        &stepby_token,
        "/system/flow/todo?pageNum=1&pageSize=50",
    )
    .await;
    let leaked = v["rows"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["bizId"].as_i64() == Some(doc_id));
    assert!(!leaked, "转办被拒后提交人不应出现该单据待办，实际: {v}");

    super::cleanup_flow_demo_docs(&ctx, &[doc_id]).await;
}

/// 链路 9：并发双审 —— 3 个并发审批同一 pending 任务，恰 1 个 200。
///
/// 落败者有两种合法结局（b309 起）：① 抢到闸时任务已被改（400 task_not_pending）；
/// ② 没抢到闸（429 concurrent_conflict，写闸按单据串行）。此前只有 ①，
/// 因为聚合判定没有互斥——同一单据的两个**不同**任务行同时通过时会双双判"节点未完成"，
/// 节点永不收敛（见 `flow_act_key` 文档）。本用例断言"恰一个成功"这个真正的不变式，
/// 不把落败码钉成单一值（钉死会逼着后续修复再改一次测试）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_flow_concurrent_approve_exactly_one_wins() {
    use futures::future::join_all;

    let ctx = TestContext::new().await;
    let stepby_token = super::login(&ctx.app, ctx.peer_ip, "stepby", "admin123").await;

    let doc_id = submit_as_ry(&ctx, &stepby_token, "it_flow_concurrent", "single").await;
    let task1 = admin_todo_task_for(&ctx, doc_id, Some(1)).await;

    let reqs: Vec<_> = (0..3)
        .map(|_| {
            token_request(
                &ctx,
                &ctx.token,
                Method::POST,
                &format!("/system/flow/task/{task1}/action"),
                Some(serde_json::json!({ "action": "approve", "comment": "race" })),
            )
        })
        .collect();
    let results = join_all(reqs.into_iter().map(|req| {
        let ctx = &ctx;
        async move { ctx.send_raw(req).await }
    }))
    .await;

    let ok = results
        .iter()
        .filter(|(status, _)| *status == axum::http::StatusCode::OK)
        .count();
    let losers: Vec<_> = results
        .iter()
        .filter(|(status, _)| *status != axum::http::StatusCode::OK)
        .map(|(status, body)| (*status, body.to_string()))
        .collect();
    assert_eq!(ok, 1, "并发 3 审应恰有 1 个成功，实际 ok={ok}");
    assert_eq!(losers.len(), 2, "其余两个必须失败，实际 {losers:?}");
    for (status, body) in &losers {
        assert!(
            *status == axum::http::StatusCode::BAD_REQUEST
                || *status == axum::http::StatusCode::TOO_MANY_REQUESTS,
            "落败者只能是 400（已被处理）或 429（写闸繁忙），实际 {status}: {body}"
        );
    }

    // 唯一赢家推进到第二级（node 2）
    let v = ctx
        .get_json("/system/flow/todo?pageNum=1&pageSize=50")
        .await;
    let node2 = v["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["bizId"].as_i64() == Some(doc_id) && r["nodeSeq"].as_i64() == Some(2));
    assert!(node2.is_some(), "并发赢家应推进到第二级，实际: {v}");

    super::cleanup_flow_demo_docs(&ctx, &[doc_id]).await;
}

/// 链路 10：PAT 边界（V7-E1 方案 S / W-14）—— 审批写动作禁 PAT，只读放行
///
/// 设计口径（方案 §3.5.5 / §3.6.1 / D6）：**同意/驳回/转办/加签禁 PAT**（弱化不可否认性），
/// **只读列表放行**，**提交（submit）按设计放行**（视为草稿创建，非审批裁决）。
/// 本用例同时锁住"禁"与"放行"两侧，防止后续重构静默破坏安全边界。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_flow_pat_boundary() {
    let ctx = TestContext::new().await;
    let stepby_token = super::login(&ctx.app, ctx.peer_ip, "stepby", "admin123").await;

    // 1) stepby 提交一张 single 单据：admin（部门主管）持有第一级待办
    let doc_id = submit_as_ry(&ctx, &stepby_token, "it_flow_pat", "single").await;
    let task1 = admin_todo_task_for(&ctx, doc_id, Some(1)).await;

    // 2) admin（超管）签发宽作用域 PAT —— scope 覆盖 system:flow:list 与管理视图
    let v = ctx
        .post_json(
            "/system/user/profile/tokens",
            serde_json::json!({ "name": "it_flow_pat", "scopes": ["*:*:*"], "expireDays": 30 }),
        )
        .await;
    let pat = v["data"]["token"]
        .as_str()
        .expect("应返回 PAT 明文")
        .to_string();

    // 3) 只读放行：待办（仅登录）与管理视图（system:flow:list，由 scope 覆盖）
    let (status, body) = ctx
        .send_raw(token_request(
            &ctx,
            &pat,
            Method::GET,
            "/system/flow/todo?pageNum=1&pageSize=5",
            None,
        ))
        .await;
    assert_eq!(status, 200, "PAT 只读待办应放行，实际: {status} {body}");

    let (status, body) = ctx
        .send_raw(token_request(
            &ctx,
            &pat,
            Method::GET,
            "/system/flow/list?pageNum=1&pageSize=5",
            None,
        ))
        .await;
    assert_eq!(
        status, 200,
        "PAT 只读管理列表应放行（scope 覆盖 system:flow:list），实际: {status} {body}"
    );

    // 4) 写动作禁 PAT：审批（approve）→ 400 pat_forbidden
    let (status, body) = ctx
        .send_raw(token_request(
            &ctx,
            &pat,
            Method::POST,
            &format!("/system/flow/task/{task1}/action"),
            Some(serde_json::json!({ "action": "approve" })),
        ))
        .await;
    assert_eq!(status, 400, "PAT 审批应 400（禁写），实际: {status} {body}");
    assert_eq!(body["code"], 400, "业务码应为 400，实际: {body}");

    // 5) 写动作禁 PAT：撤回（withdraw）—— is_pat 校验先于属主校验，故非提交人亦返回 400
    let (status, body) = ctx
        .send_raw(token_request(
            &ctx,
            &pat,
            Method::POST,
            &format!("/system/flow/demo/{doc_id}/withdraw"),
            None,
        ))
        .await;
    assert_eq!(status, 400, "PAT 撤回应 400（禁写），实际: {status} {body}");

    // 6) 写动作禁 PAT：重新提交（resubmit）
    let (status, body) = ctx
        .send_raw(token_request(
            &ctx,
            &pat,
            Method::POST,
            &format!("/system/flow/demo/{doc_id}/resubmit"),
            None,
        ))
        .await;
    assert_eq!(
        status, 400,
        "PAT 重新提交应 400（禁写），实际: {status} {body}"
    );

    // 7) 写动作禁 PAT：转办（transfer）
    let (status, body) = ctx
        .send_raw(token_request(
            &ctx,
            &pat,
            Method::POST,
            &format!("/system/flow/task/{task1}/action"),
            Some(serde_json::json!({ "action": "transfer", "toUserId": 1 })),
        ))
        .await;
    assert_eq!(status, 400, "PAT 转办应 400（禁写），实际: {status} {body}");

    // 8) 无副作用：审批未生效，admin 待办仍在（task1 仍 pending）
    let v = ctx
        .get_json("/system/flow/todo?pageNum=1&pageSize=50")
        .await;
    assert!(
        v["rows"]
            .as_array()
            .expect("rows 应为数组")
            .iter()
            .any(|r| r["taskId"].as_i64() == Some(task1)),
        "PAT 被拒后 task {task1} 应仍为 pending 待办，实际: {v}"
    );

    super::cleanup_flow_demo_docs(&ctx, &[doc_id]).await;
}

/// 链路 11：管理视图 data_scope 的仓储层可见范围过滤（W-5 / 方案 §7.6「部门树 + 本人」）
///
/// 覆盖 `FlowDocScope` 三个分支在真实 SQL 上的行为（`All` / `Depts` / `Applicant`），
/// 并验证空部门集合只返回空结果、超管全量不受影响。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_flow_doc_scope_filtering() {
    use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};

    use crate::repository::flow_demo_doc::{FlowDemoDocRepository, FlowDocScope};

    let ctx = TestContext::new().await;
    let stepby_token = super::login(&ctx.app, ctx.peer_ip, "stepby", "admin123").await;
    let doc_id = submit_as_ry(&ctx, &stepby_token, "it_flow_scope", "single").await;

    // 取 stepby 的 user_id 与部门（单据 dept_id 为提交人部门快照）
    let stepby = crate::entity::sys_user::Entity::find()
        .filter(crate::entity::sys_user::Column::UserName.eq("stepby"))
        .one(&ctx.state.db)
        .await
        .expect("查询 stepby 失败")
        .expect("stepby 应存在");
    let ry_dept = stepby.dept_id.expect("stepby 应有部门");

    let repo = FlowDemoDocRepository::new(ctx.state.db.clone());
    let has_doc =
        |rows: &[crate::entity::flow_demo_doc::Model]| rows.iter().any(|r| r.doc_id == doc_id);

    // All：可见
    let (rows, _) = repo
        .find_all_page(None, 0, 100, None, &FlowDocScope::All)
        .await
        .expect("All 查询失败");
    assert!(has_doc(&rows), "All 范围应含该单据");

    // Depts([ry_dept])：可见（单据 dept_id = 提交人部门）
    let (rows, _) = repo
        .find_all_page(None, 0, 100, None, &FlowDocScope::Depts(vec![ry_dept]))
        .await
        .expect("Depts 查询失败");
    assert!(has_doc(&rows), "本部门范围应含该单据");

    // Depts([-1])：不可见（部门不匹配）
    let (rows, _) = repo
        .find_all_page(None, 0, 100, None, &FlowDocScope::Depts(vec![-1]))
        .await
        .expect("Depts 查询失败");
    assert!(!has_doc(&rows), "其他部门范围不应含该单据");

    // Depts([])：空集合短路，返回空且不报 SQL 错误
    let (rows, total) = repo
        .find_all_page(None, 0, 100, None, &FlowDocScope::Depts(vec![]))
        .await
        .expect("空部门集合查询失败");
    assert!(rows.is_empty() && total == 0, "空部门集合应不可见任何单据");

    // Applicant(stepby)：可见；Applicant(admin=1)：不可见
    let (rows, _) = repo
        .find_all_page(None, 0, 100, None, &FlowDocScope::Applicant(stepby.user_id))
        .await
        .expect("Applicant 查询失败");
    assert!(has_doc(&rows), "仅本人范围应含本人单据");
    let (rows, _) = repo
        .find_all_page(None, 0, 100, None, &FlowDocScope::Applicant(1))
        .await
        .expect("Applicant 查询失败");
    assert!(!has_doc(&rows), "仅本人范围不应含他人单据");

    // 超管（admin=1）解析为 All：接口仍可见该单据（回归：W-5 不得收窄超管可见面）
    let scope = ctx
        .state
        .flow_service
        .resolve_doc_scope(1)
        .await
        .expect("解析超管 data_scope 失败");
    assert_eq!(scope, FlowDocScope::All, "超管应解析为全量");

    super::cleanup_flow_demo_docs(&ctx, &[doc_id]).await;
}

/// 链路 12：离岗自动转办（W-4）—— 停用待办持有人后自动转办 + 系统归因流水
///
/// 场景：管理员把 stepby 单据的第一级待办**转办**给一个新用户（该用户所在部门主管 = admin），
/// 随后停用该用户 ⇒ 待办应自动转出（部门主管 admin）并写入 `operator_id = NULL` 的
/// `transfer` 系统流水。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_flow_user_disabled_auto_transfer() {
    use sea_orm::{EntityTrait, Set};

    let ctx = TestContext::new().await;
    let stepby_token = super::login(&ctx.app, ctx.peer_ip, "stepby", "admin123").await;

    // 1) 新建"离岗"用户（部门 103），并固定部门 103 主管 = admin(1)（保证转办目标确定）
    ctx.post_json(
        "/system/user",
        serde_json::json!({
            "deptId": 103,
            "userName": "it_flow_leave",
            "nickName": "离岗测试",
            "email": "it_flow_leave@stepby.test",
            "phonenumber": "13800005555",
            "password": "Stepby@12345",
            "status": "0",
            "roleIds": [2]
        }),
    )
    .await;
    let v = ctx
        .get_json("/system/user/list?userName=it_flow_leave")
        .await;
    let leave_uid = v["rows"][0]["userId"]
        .as_i64()
        .expect("应查到离岗用户 userId");

    let mut dept_am: crate::entity::sys_dept::ActiveModel =
        crate::entity::sys_dept::Entity::find_by_id(103)
            .one(&ctx.state.db)
            .await
            .expect("查询部门失败")
            .expect("部门 103 应存在")
            .into();
    dept_am.leader_user_id = Set(Some(1));
    crate::entity::sys_dept::Entity::update(dept_am)
        .exec(&ctx.state.db)
        .await
        .expect("更新部门主管失败");

    // 2) stepby 提交 → 第一级待办归 admin；admin 将其转办给离岗用户
    let doc_id = submit_as_ry(&ctx, &stepby_token, "it_flow_leave_auto", "single").await;
    let task_id = admin_todo_task_for(&ctx, doc_id, Some(1)).await;
    let v = ctx
        .post_json(
            &format!("/system/flow/task/{task_id}/action"),
            serde_json::json!({ "action": "transfer", "toUserId": leave_uid }),
        )
        .await;
    ctx.assert_ok(&v);

    let task_repo =
        crate::repository::sys_flow_task::SysFlowTaskRepository::new(ctx.state.db.clone());
    assert!(
        task_repo
            .find_pending_by_assignee(leave_uid)
            .await
            .expect("查询待办失败")
            .iter()
            .any(|t| t.task_id == task_id),
        "转办后待办应归离岗用户"
    );

    // 3) 管理员停用该用户 ⇒ 触发离岗自动转办
    let v = ctx
        .put_json(
            "/system/user/changeStatus",
            serde_json::json!({ "userId": leave_uid, "status": "1" }),
        )
        .await;
    ctx.assert_ok(&v);

    // 4) 待办已转出：离岗用户名下无 pending；任务回到 admin（部门主管）
    let left = task_repo
        .find_pending_by_assignee(leave_uid)
        .await
        .expect("查询离岗用户待办失败");
    assert!(
        left.is_empty(),
        "离岗用户不应再有 pending 待办，实际: {left:?}"
    );
    let admin_pending = task_repo
        .find_pending_by_assignee(1)
        .await
        .expect("查询 admin 待办失败");
    assert!(
        admin_pending.iter().any(|t| t.task_id == task_id),
        "待办应自动转办给部门主管 admin(1)，实际: {admin_pending:?}"
    );

    // 5) 系统归因流水：自动转办那条 transfer 的 operatorId 为 null（区别于手工转办）
    let v = ctx.get_json(&format!("/system/flow/task/{task_id}")).await;
    let timeline = v["data"]["timeline"].as_array().expect("timeline 应为数组");
    let auto_transfer = timeline
        .iter()
        .find(|x| x["action"] == "transfer" && x["operatorId"].is_null())
        .unwrap_or_else(|| panic!("应写入 operator_id=NULL 的自动转办流水，实际: {timeline:?}"));
    assert_eq!(
        auto_transfer["toUserId"].as_i64(),
        Some(1),
        "自动转办目标应为 admin(1)，实际: {auto_transfer}"
    );

    super::cleanup_flow_demo_docs(&ctx, &[doc_id]).await;
}

/// 链路 13：加签（W-3）—— 当前节点追加会签人，节点由单审升级为会签（须全部通过）
///
/// 断言：加签后目标出现待办且 taskType=countersign；重复加签 400；
/// 原审批人单独同意**不足以**推进节点；加签人同意后节点完成并推进第二级直至办结。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_flow_countersign_add() {
    let ctx = TestContext::new().await;
    let stepby_token = super::login(&ctx.app, ctx.peer_ip, "stepby", "admin123").await;

    // 1) 建加签目标用户并登录
    ctx.post_json(
        "/system/user",
        serde_json::json!({
            "deptId": 103,
            "userName": "it_flow_cs",
            "nickName": "加签目标",
            "email": "it_flow_cs@stepby.test",
            "phonenumber": "13800006666",
            "password": "Stepby@12345",
            "status": "0",
            "roleIds": [2]
        }),
    )
    .await;
    let v = ctx.get_json("/system/user/list?userName=it_flow_cs").await;
    let cs_uid = v["rows"][0]["userId"]
        .as_i64()
        .expect("应查到加签目标 userId");
    let cs_token = super::login(
        &ctx.app,
        super::next_peer_ip(),
        "it_flow_cs",
        "Stepby@12345",
    )
    .await;

    let doc_id = submit_as_ry(&ctx, &stepby_token, "it_flow_countersign_add", "single").await;
    let task1 = admin_todo_task_for(&ctx, doc_id, Some(1)).await;

    // 2) admin（当前节点审批人）加签 cs_uid
    let v = ctx
        .post_json(
            &format!("/system/flow/task/{task1}/countersign-add"),
            serde_json::json!({ "toUserId": cs_uid }),
        )
        .await;
    ctx.assert_ok(&v);
    assert_eq!(
        v["data"]["taskType"], "countersign",
        "当前节点应升级为会签，实际: {v}"
    );

    // 3) 重复加签 → 400（防重，避免唯一索引报错暴露 500）
    let (status, body) = ctx
        .send_raw(token_request(
            &ctx,
            &ctx.token,
            Method::POST,
            &format!("/system/flow/task/{task1}/countersign-add"),
            Some(serde_json::json!({ "toUserId": cs_uid })),
        ))
        .await;
    assert_eq!(status, 400, "重复加签应 400，实际: {status} {body}");

    // 4) 加签目标出现同一单据待办
    let v = ry_get_json(&ctx, &cs_token, "/system/flow/todo?pageNum=1&pageSize=50").await;
    let cs_task = v["rows"]
        .as_array()
        .expect("rows 应为数组")
        .iter()
        .find(|r| r["bizId"].as_i64() == Some(doc_id))
        .and_then(|r| r["taskId"].as_i64())
        .expect("加签目标应有该单据待办");

    // 5) 原审批人单独同意：会签未全部通过 → 单据仍 pending，不推进第二级
    let v = ctx
        .post_json(
            &format!("/system/flow/task/{task1}/action"),
            serde_json::json!({ "action": "approve" }),
        )
        .await;
    ctx.assert_ok(&v);
    let v = ry_get_json(
        &ctx,
        &stepby_token,
        "/system/flow/mine?pageNum=1&pageSize=50",
    )
    .await;
    let doc = v["rows"]
        .as_array()
        .expect("rows 应为数组")
        .iter()
        .find(|r| r["docId"].as_i64() == Some(doc_id))
        .expect("我发起的列表应含该单据");
    assert_eq!(
        doc["status"], "pending",
        "会签未全部通过前单据不应推进，实际: {doc}"
    );

    // 6) 加签人同意 → 节点完成 → 第二级出现 → 办结
    let v = ry_post_json(
        &ctx,
        &cs_token,
        &format!("/system/flow/task/{cs_task}/action"),
        serde_json::json!({ "action": "approve" }),
    )
    .await;
    ctx.assert_ok(&v);
    let task2 = admin_todo_task_for(&ctx, doc_id, Some(2)).await;
    let v = ctx
        .post_json(
            &format!("/system/flow/task/{task2}/action"),
            serde_json::json!({ "action": "approve" }),
        )
        .await;
    ctx.assert_ok(&v);

    let v = ry_get_json(
        &ctx,
        &stepby_token,
        "/system/flow/mine?pageNum=1&pageSize=50",
    )
    .await;
    let doc = v["rows"]
        .as_array()
        .expect("rows 应为数组")
        .iter()
        .find(|r| r["docId"].as_i64() == Some(doc_id))
        .expect("我发起的列表应含该单据");
    assert_eq!(
        doc["status"], "approved",
        "会签通过并二级同意后应办结，实际: {doc}"
    );

    super::cleanup_flow_demo_docs(&ctx, &[doc_id]).await;
}

/// 链路 14：已办视图（W-8）—— 仅收录本人**裁决类**动作流水
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_flow_done_view() {
    let ctx = TestContext::new().await;
    let stepby_token = super::login(&ctx.app, ctx.peer_ip, "stepby", "admin123").await;

    let doc_id = submit_as_ry(&ctx, &stepby_token, "it_flow_done", "single").await;
    let task1 = admin_todo_task_for(&ctx, doc_id, Some(1)).await;
    ctx.post_json(
        &format!("/system/flow/task/{task1}/action"),
        serde_json::json!({ "action": "approve", "comment": "done-1" }),
    )
    .await;
    let task2 = admin_todo_task_for(&ctx, doc_id, Some(2)).await;
    ctx.post_json(
        &format!("/system/flow/task/{task2}/action"),
        serde_json::json!({ "action": "approve", "comment": "done-2" }),
    )
    .await;

    // admin 视角：两条 approve 流水（倒序）
    let v = ctx
        .get_json("/system/flow/done?pageNum=1&pageSize=50")
        .await;
    let rows = v["rows"].as_array().expect("rows 应为数组");
    let mine: Vec<&serde_json::Value> = rows
        .iter()
        .filter(|r| r["bizId"].as_i64() == Some(doc_id))
        .collect();
    assert_eq!(mine.len(), 2, "admin 应看到两条已办流水，实际: {v}");
    assert!(
        mine.iter().all(|r| r["action"] == "approve"),
        "已办仅含裁决类动作，实际: {v}"
    );
    assert_eq!(
        mine[0]["comment"], "done-2",
        "应按 actedAt 倒序（最新在前）"
    );
    assert_eq!(
        mine[0]["title"], "it_flow_done",
        "已办应带单据标题（按 biz_id 联查补全），实际: {v}"
    );

    // stepby 视角（stepby 只有 submit 流水）：不应出现该单据的已办
    let v = ry_get_json(
        &ctx,
        &stepby_token,
        "/system/flow/done?pageNum=1&pageSize=50",
    )
    .await;
    assert!(
        !v["rows"]
            .as_array()
            .expect("rows 应为数组")
            .iter()
            .any(|r| r["bizId"].as_i64() == Some(doc_id)),
        "非审批人的已办列表不应含该单据，实际: {v}"
    );

    super::cleanup_flow_demo_docs(&ctx, &[doc_id]).await;
}

/// 链路 15：超时扫描幂等（W-13）—— 直调 scan 两轮，第二轮由 SETNX 去重跳过
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_flow_timeout_scan_idempotent() {
    use sea_orm::{EntityTrait, Set};

    let ctx = TestContext::new().await;
    let stepby_token = super::login(&ctx.app, ctx.peer_ip, "stepby", "admin123").await;
    let doc_id = submit_as_ry(&ctx, &stepby_token, "it_flow_timeout", "single").await;
    let task1 = admin_todo_task_for(&ctx, doc_id, Some(1)).await;

    // 第一轮：due_at 尚在未来 → 无候选
    let first = ctx
        .state
        .flow_service
        .scan_timeouts_with_redis(ctx.state.store.clone(), 200)
        .await
        .expect("首轮扫描失败");
    assert_eq!(first.reminded, 0, "未超时的待办不应被提醒");

    // 把 due_at 提前到过去，制造超时候选
    let mut am: crate::entity::sys_flow_task::ActiveModel =
        crate::entity::sys_flow_task::Entity::find_by_id(task1)
            .one(&ctx.state.db)
            .await
            .expect("查询任务失败")
            .expect("任务应存在")
            .into();
    am.due_at = Set(Some(
        crate::common::datetime::now_naive() - chrono::Duration::hours(1),
    ));
    crate::entity::sys_flow_task::Entity::update(am)
        .exec(&ctx.state.db)
        .await
        .expect("更新 due_at 失败");

    // 第二轮：提醒 1 次（写 timeout_remind 系统流水）
    let second = ctx
        .state
        .flow_service
        .scan_timeouts_with_redis(ctx.state.store.clone(), 200)
        .await
        .expect("第二轮扫描失败");
    assert_eq!(second.reminded, 1, "超时待办应被提醒一次");
    assert_eq!(second.skipped, 0, "同一批内不应有跳过");

    // 第三轮：该行已提醒且未到升级周期 ⇒ **不进候选集**（b477 修了候选集饥饿：
    // 原实现把它查回来只落 skipped，超期待办超上限时新超时永远拿不到名额）。
    // 去重效果不变——判据改为"时间线只有一条提醒"，那才是用户可感知的事实。
    let third = ctx
        .state
        .flow_service
        .scan_timeouts_with_redis(ctx.state.store.clone(), 200)
        .await
        .expect("第三轮扫描失败");
    assert_eq!(third.reminded, 0, "TTL 内不应重复提醒");
    assert_eq!(
        third.skipped + third.escalated,
        0,
        "已提醒且未到升级周期的行不该占候选名额（b477：否则新超时永远排不进来）"
    );

    // 系统归因：timeout_remind 流水的 operatorId 为 null
    let v = ctx.get_json(&format!("/system/flow/task/{task1}")).await;
    let timeline = v["data"]["timeline"].as_array().expect("timeline 应为数组");
    let reminds: Vec<_> = timeline
        .iter()
        .filter(|x| x["action"] == "timeout_remind")
        .collect();
    assert_eq!(
        reminds.len(),
        1,
        "去重生效：三轮扫描只能写一条提醒流水，实际: {reminds:?}"
    );
    let remind = reminds[0];
    assert!(
        remind["operatorId"].is_null(),
        "超时提醒为系统动作，operatorId 应为 null，实际: {remind}"
    );

    super::cleanup_flow_demo_docs(&ctx, &[doc_id]).await;
}

/// 链路 16：升级提醒（W-7）—— 首次提醒后超 N 天未处理 → 升级提醒部门主管，且重置 N 天周期
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_flow_timeout_escalation() {
    use sea_orm::{EntityTrait, Set};

    let ctx = TestContext::new().await;
    let stepby_token = super::login(&ctx.app, ctx.peer_ip, "stepby", "admin123").await;

    // 建一个非 admin 的待办持有人（部门 103 主管固定为 admin(1)）
    ctx.post_json(
        "/system/user",
        serde_json::json!({
            "deptId": 103,
            "userName": "it_flow_esc",
            "nickName": "升级测试",
            "email": "it_flow_esc@stepby.test",
            "phonenumber": "13800007777",
            "password": "Stepby@12345",
            "status": "0",
            "roleIds": [2]
        }),
    )
    .await;
    let v = ctx.get_json("/system/user/list?userName=it_flow_esc").await;
    let esc_uid = v["rows"][0]["userId"].as_i64().expect("userId");

    let mut dept_am: crate::entity::sys_dept::ActiveModel =
        crate::entity::sys_dept::Entity::find_by_id(103)
            .one(&ctx.state.db)
            .await
            .expect("查询部门失败")
            .expect("部门 103 应存在")
            .into();
    dept_am.leader_user_id = Set(Some(1));
    crate::entity::sys_dept::Entity::update(dept_am)
        .exec(&ctx.state.db)
        .await
        .expect("更新部门主管失败");

    // stepby 提交 → 转办给 esc 用户（转办重置 last_reminded_at）→ 待办超期
    let doc_id = submit_as_ry(&ctx, &stepby_token, "it_flow_escalate", "single").await;
    let task1 = admin_todo_task_for(&ctx, doc_id, Some(1)).await;
    ctx.post_json(
        &format!("/system/flow/task/{task1}/action"),
        serde_json::json!({ "action": "transfer", "toUserId": esc_uid }),
    )
    .await;

    let mut am: crate::entity::sys_flow_task::ActiveModel =
        crate::entity::sys_flow_task::Entity::find_by_id(task1)
            .one(&ctx.state.db)
            .await
            .expect("查询任务失败")
            .expect("任务应存在")
            .into();
    am.due_at = Set(Some(
        crate::common::datetime::now_naive() - chrono::Duration::hours(1),
    ));
    crate::entity::sys_flow_task::Entity::update(am)
        .exec(&ctx.state.db)
        .await
        .expect("更新 due_at 失败");

    // 第一轮：首次提醒待办持有人（escalate 判定因 last_reminded_at 为空而不触发）
    let first = ctx
        .state
        .flow_service
        .scan_timeouts_with_redis(ctx.state.store.clone(), 200)
        .await
        .expect("扫描失败");
    assert_eq!(first.reminded, 1, "首次应提醒待办持有人");
    assert_eq!(
        first.escalated, 0,
        "尚未首次提醒完成（last_reminded_at 为空）不应升级"
    );

    // 快进时间：把 last_reminded_at 拨回 4 天前（> 默认升级周期 remind_escalate_days=3）
    let mut am: crate::entity::sys_flow_task::ActiveModel =
        crate::entity::sys_flow_task::Entity::find_by_id(task1)
            .one(&ctx.state.db)
            .await
            .expect("查询任务失败")
            .expect("任务应存在")
            .into();
    am.last_reminded_at = Set(Some(
        crate::common::datetime::now_naive() - chrono::Duration::days(4),
    ));
    crate::entity::sys_flow_task::Entity::update(am)
        .exec(&ctx.state.db)
        .await
        .expect("回拨 last_reminded_at 失败");

    // 第二轮：首提已过 N 天 → 升级提醒部门主管（esc 的部门主管=admin，非 assignee/申请人本人）
    let second = ctx
        .state
        .flow_service
        .scan_timeouts_with_redis(ctx.state.store.clone(), 200)
        .await
        .expect("扫描失败");
    assert_eq!(second.reminded, 0, "首次提醒只发一次（W-7）");
    assert_eq!(second.skipped, 1, "已提醒过应计为跳过");
    assert_eq!(second.escalated, 1, "首提超 N 天应升级提醒部门主管");
    assert!(
        second.notify.iter().any(|(uid, _)| *uid == 1),
        "升级通知应发给 admin(1)，实际: {:?}",
        second.notify
    );

    // 第三轮：升级提醒已重写 last_reminded_at（周期重置）→ 不重复升级（防重断言）
    let third = ctx
        .state
        .flow_service
        .scan_timeouts_with_redis(ctx.state.store.clone(), 200)
        .await
        .expect("扫描失败");
    assert_eq!(third.escalated, 0, "升级提醒后周期重置，N 天内不重复升级");
    assert_eq!(third.reminded, 0, "首次提醒同样不重复");

    // 升级提醒写流水：timeout_remind（系统归因 operatorId=null）+ 升级备注
    let v = ctx.get_json(&format!("/system/flow/task/{task1}")).await;
    let timeline = v["data"]["timeline"].as_array().expect("timeline 应为数组");
    let escalate_log = timeline
        .iter()
        .find(|x| x["action"] == "timeout_remind" && x["comment"] == "超时升级提醒（部门主管）")
        .unwrap_or_else(|| panic!("应写入升级提醒流水，实际: {timeline:?}"));
    assert!(
        escalate_log["operatorId"].is_null(),
        "升级提醒为系统动作，operatorId 应为 null，实际: {escalate_log}"
    );

    super::cleanup_flow_demo_docs(&ctx, &[doc_id]).await;
}

/// 链路 17：审批单据 Excel 导出（W-11）—— 内容正确 + 可见范围与列表一致
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_flow_export_excel() {
    use tower::ServiceExt;

    let ctx = TestContext::new().await;
    let stepby_token = super::login(&ctx.app, ctx.peer_ip, "stepby", "admin123").await;
    let doc_id = submit_as_ry(&ctx, &stepby_token, "it_flow_export", "single").await;

    // 导出走表单编码（前端 download() 同款）
    let req = Request::builder()
        .method(Method::POST)
        .uri("/system/flow/export")
        .header("authorization", format!("Bearer {}", ctx.token))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from("pageNum=1&pageSize=10"))
        .expect("构造请求失败");
    let resp = ctx.app.clone().oneshot(req).await.expect("请求执行失败");
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("读取响应体失败")
        .to_vec();
    assert!(bytes.starts_with(b"PK"), "应为 xlsx（zip）字节流");

    // 回读校验：表头双语 + 含刚提交的单据标题
    let rows = crate::common::excel::read_xlsx_rows(&bytes).expect("xlsx 回读失败");
    assert!(!rows.is_empty(), "导出不应为空");
    assert_eq!(rows[0][0], "单据编号", "表头应为中文（默认 locale）");
    let hit = rows
        .iter()
        .skip(1)
        .any(|r| r.iter().any(|c| c.contains("it_flow_export")));
    assert!(hit, "导出内容应含刚提交的单据，实际: {rows:?}");
    assert!(
        rows.iter().skip(1).any(|r| r.contains(&doc_id.to_string())),
        "导出应含单据编号 {doc_id}"
    );

    super::cleanup_flow_demo_docs(&ctx, &[doc_id]).await;
}

/// 链路 18（W-19）：通用审批引擎**不绑定单据类型**——任意 `biz_type` 均可开轮
///
/// 可证伪点：引擎若仍硬编码 `demo_doc`（改造前即如此），本用例传入
/// `it_flow_custom_biz` 后，落库 task/log 行的 `biz_type` 就会与入参不一致 → 断言立即失败。
/// 引擎实现上不触达任何单据表，故 `biz_id` 用一个**不存在的单据主键**也能验证；
/// 同时顺带锁定"初始节点 task 行也带 `applicant_name` 快照"（改造前 submit 路径漏写，
/// 只有重提交/加签路径有，属同源不一致）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_flow_engine_open_round_is_biz_type_agnostic() {
    use crate::service::sys_flow_service::{OpenRoundSpec, biz_type, engine_open_round};
    use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, TransactionTrait};

    let ctx = TestContext::new().await;
    // 未登记类型：注册表不认识，但引擎仍应**原样落库**（泛化边界 = 引擎不校验业务类型）
    let custom_biz = "it_flow_custom_biz";
    assert!(
        !biz_type::is_registered(custom_biz),
        "用例前提：该类型不得已被登记为内置类型"
    );
    let biz_id = 900_000_001i64; // 不存在于 flow_demo_doc：证明引擎不触达单据表
    let now = crate::common::datetime::now_naive();

    ctx.state
        .db
        .transaction::<_, (), crate::common::error::ServiceError>(|txn| {
            Box::pin(async move {
                engine_open_round(
                    txn,
                    OpenRoundSpec {
                        biz_type: custom_biz,
                        actions: &[],
                        biz_id,
                        round_no: 1,
                        title: "it_flow_engine_generic",
                        applicant_id: 1,
                        applicant_name: Some("管理员"),
                        tenant_id: 0,
                        node_seq: 1,
                        node_name: "自定义节点",
                        task_type: "single",
                        assignees: &[1, 2],
                        weights: &[],
                        node_threshold: None,
                        due_at: Some(now),
                        from_status: Some("draft"),
                        comment: Some("generic engine"),
                        now,
                    },
                )
                .await
            })
        })
        .await
        .expect("引擎开轮应成功（不依赖任何单据表）");

    // ---- task 行：数量 = 快照审批人数，biz_type 原样保留，状态 pending ----
    let tasks = crate::entity::sys_flow_task::Entity::find()
        .filter(crate::entity::sys_flow_task::Column::BizType.eq(custom_biz))
        .filter(crate::entity::sys_flow_task::Column::BizId.eq(biz_id))
        .all(&ctx.state.db)
        .await
        .expect("查询待办失败");
    assert_eq!(tasks.len(), 2, "应为每个快照审批人各插入一条待办");
    for t in &tasks {
        assert_eq!(
            t.biz_type, custom_biz,
            "biz_type 必须原样保留（不得回落 demo_doc）"
        );
        assert_eq!(t.status, "pending");
        assert_eq!(t.round_no, 1);
        assert_eq!(t.node_seq, 1);
        assert_eq!(t.task_type, "single");
        assert_eq!(t.applicant_id, 1);
        assert_eq!(
            t.applicant_name.as_deref(),
            Some("管理员"),
            "初始节点 task 行也应带申请人姓名快照（原 submit 路径漏写）"
        );
        assert_eq!(t.title.as_deref(), Some("it_flow_engine_generic"));
    }
    let mut assignees: Vec<i64> = tasks.iter().map(|t| t.assignee_id).collect();
    assignees.sort_unstable();
    assert_eq!(assignees, vec![1, 2], "审批人快照应与入参一致");

    // ---- log 行：恰 1 条 submit 流水，biz_type 原样保留 ----
    let logs = crate::entity::sys_flow_log::Entity::find()
        .filter(crate::entity::sys_flow_log::Column::BizType.eq(custom_biz))
        .filter(crate::entity::sys_flow_log::Column::BizId.eq(biz_id))
        .all(&ctx.state.db)
        .await
        .expect("查询流水失败");
    assert_eq!(logs.len(), 1, "开轮应恰写入 1 条 submit 流水");
    assert_eq!(logs[0].action, "submit");
    assert_eq!(logs[0].from_status.as_deref(), Some("draft"));
    assert_eq!(logs[0].to_status.as_deref(), Some("pending"));
    assert_eq!(logs[0].operator_id, Some(1));

    // ---- 清理（隔离用例不污染其它 flow 断言）----
    crate::entity::sys_flow_task::Entity::delete_many()
        .filter(crate::entity::sys_flow_task::Column::BizType.eq(custom_biz))
        .filter(crate::entity::sys_flow_task::Column::BizId.eq(biz_id))
        .exec(&ctx.state.db)
        .await
        .expect("清理待办失败");
    crate::entity::sys_flow_log::Entity::delete_many()
        .filter(crate::entity::sys_flow_log::Column::BizType.eq(custom_biz))
        .filter(crate::entity::sys_flow_log::Column::BizId.eq(biz_id))
        .exec(&ctx.state.db)
        .await
        .expect("清理流水失败");
}

/// 链路 19（W-19 推进路径 fail-closed）：**未登记**业务类型的待办在推进时**显式失败**，
/// 且失败发生在任何写入之前（task 行仍为 `pending`）。
///
/// 可证伪点：若引擎在推进时才取注册项（改造前的错误落点），本用例会看到
/// task 行已被条件更新为 `approved` 却无对应流水/单据回写——即"半应用状态"。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_flow_act_unregistered_biz_type_fails_closed() {
    use crate::service::sys_flow_service::{FlowActionDto, biz_type};
    use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, Set};

    let ctx = TestContext::new().await;
    let unknown_biz = "it_flow_unknown_biz";
    assert!(
        !biz_type::is_registered(unknown_biz) && biz_type::find(unknown_biz).is_none(),
        "用例前提：该类型不得被登记为内置类型"
    );

    let biz_id = 900_000_002i64;
    let now = crate::common::datetime::now_naive();
    // 直接落一条 pending 待办：引擎不校验开轮来源，故可绕过 submit 构造该状态
    let repo = crate::repository::sys_flow_task::SysFlowTaskRepository::new(ctx.state.db.clone());
    let task = repo
        .base()
        .insert(crate::entity::sys_flow_task::ActiveModel {
            biz_type: Set(unknown_biz.to_string()),
            biz_id: Set(biz_id),
            round_no: Set(1),
            node_seq: Set(1),
            node_name: Set(Some("未知节点".to_string())),
            assignee_id: Set(1),
            task_type: Set("single".to_string()),
            status: Set("pending".to_string()),
            title: Set(Some("未登记类型单据".to_string())),
            applicant_id: Set(1),
            applicant_name: Set(Some("管理员".to_string())),
            due_at: Set(Some(now)),
            create_time: Set(Some(now)),
            ..Default::default()
        })
        .await
        .expect("插入待办失败");

    let err = ctx
        .state
        .flow_service
        .act(
            1,
            0,
            false,
            task.task_id,
            FlowActionDto {
                action: "approve".to_string(),
                comment: None,
                to_user_id: None,
            },
        )
        .await
        .expect_err("未登记业务类型的推进必须显式失败（不静默降级）");
    assert_eq!(err.code, 500, "登记缺失属内部错误");
    assert!(
        err.message.contains("未在审批引擎注册"),
        "错误须指明业务类型未注册，实际: {}",
        err.message
    );

    // 关键断言：注册项判定先于写入 → task 行仍为 pending，无半应用状态
    let after = crate::entity::sys_flow_task::Entity::find()
        .filter(crate::entity::sys_flow_task::Column::TaskId.eq(task.task_id))
        .one(&ctx.state.db)
        .await
        .expect("回查待办失败")
        .expect("待办不应消失");
    assert_eq!(
        after.status, "pending",
        "注册项判定必须先于写入，否则会留下半应用状态"
    );
    let logs = crate::entity::sys_flow_log::Entity::find()
        .filter(crate::entity::sys_flow_log::Column::BizType.eq(unknown_biz))
        .filter(crate::entity::sys_flow_log::Column::BizId.eq(biz_id))
        .all(&ctx.state.db)
        .await
        .expect("查询流水失败");
    assert!(logs.is_empty(), "失败路径不得写入任何流水");

    // 清理
    crate::entity::sys_flow_task::Entity::delete_many()
        .filter(crate::entity::sys_flow_task::Column::BizType.eq(unknown_biz))
        .exec(&ctx.state.db)
        .await
        .expect("清理待办失败");
}

/// 链路 20：已办视图的标题补齐必须按**流水行自身租户**收敛（跨租户标题泄漏回归锁）
///
/// 背景：唯一索引为 `uk_flow_task_tenant_biz (tenant_id, biz_type, biz_id, …)`，
/// 即 `(biz_type, biz_id)` **不跨租户唯一**。改造前 `find_titles_by_biz` 只按
/// `biz_type + biz_id IN (…)` 查询并把结果收进以 `biz_id` 为键的 HashMap
/// ⇒ 他租户同号行会覆盖本租户标题（跨租户标题泄漏）。
///
/// **可证伪点**：本用例故意让他租户行**后插入**（`task_id` 更大）。SQLite 全表扫描
/// 按 rowid 顺序返回，故"后写覆盖"在改造前**必然**选中他租户标题 ⇒ 改造前必红。
/// 修复后按 `Some(流水租户)` 过滤，同号他租户行不参与查询 ⇒ 恒取本租户标题。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_flow_done_title_is_tenant_scoped() {
    use crate::service::sys_flow_service::FlowPageQuery;
    use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, Set};

    let ctx = TestContext::new().await;
    let biz = "it_flow_title_scope";
    let biz_id = 900_000_003i64;
    let other_tid = 999i64;
    let now = crate::common::datetime::now_naive();
    let operator_id = 1i64;

    let task_repo =
        crate::repository::sys_flow_task::SysFlowTaskRepository::new(ctx.state.db.clone());
    let mk_task = |tid: i64, title: &str| crate::entity::sys_flow_task::ActiveModel {
        biz_type: Set(biz.to_string()),
        biz_id: Set(biz_id),
        round_no: Set(1),
        node_seq: Set(1),
        node_name: Set(Some("标题租户作用域节点".to_string())),
        assignee_id: Set(operator_id),
        task_type: Set("single".to_string()),
        status: Set("approved".to_string()),
        title: Set(Some(title.to_string())),
        applicant_id: Set(operator_id),
        applicant_name: Set(Some("管理员".to_string())),
        tenant_id: Set(tid),
        create_time: Set(Some(now)),
        ..Default::default()
    };
    // 平台行先插入（task_id 小）；他租户行后插入（task_id 大）
    task_repo
        .base()
        .insert(mk_task(0, "平台单据标题"))
        .await
        .expect("插入平台 task 失败");
    task_repo
        .base()
        .insert(mk_task(other_tid, "他租户单据标题"))
        .await
        .expect("插入他租户 task 失败");

    // admin(1) 在**平台租户**留下一条裁决流水（已办视图的数据源）
    let log_repo = crate::repository::sys_flow_log::SysFlowLogRepository::new(ctx.state.db.clone());
    log_repo
        .base()
        .insert(crate::entity::sys_flow_log::ActiveModel {
            biz_type: Set(biz.to_string()),
            biz_id: Set(biz_id),
            round_no: Set(1),
            node_seq: Set(Some(1)),
            action: Set("approve".to_string()),
            from_status: Set(Some("pending".to_string())),
            to_status: Set(Some("approved".to_string())),
            operator_id: Set(Some(operator_id)),
            acted_at: Set(Some(now)),
            tenant_id: Set(0),
            create_time: Set(Some(now)),
            ..Default::default()
        })
        .await
        .expect("插入流水失败");

    let (rows, _total) = ctx
        .state
        .flow_service
        .done_page(
            operator_id,
            0,
            FlowPageQuery {
                page_num: Some(1),
                page_size: Some(50),
                status: None,
            },
        )
        .await
        .expect("查询已办失败");
    let row = rows
        .iter()
        .find(|r| r.biz_type == biz && r.biz_id == biz_id)
        .unwrap_or_else(|| {
            panic!("已办列表应含 (biz_type={biz}, biz_id={biz_id})，实际: {rows:?}")
        });
    assert_eq!(
        row.title, "平台单据标题",
        "标题必须取**本租户** task 行；取到他租户标题即跨租户泄漏"
    );

    // 清理
    crate::entity::sys_flow_task::Entity::delete_many()
        .filter(crate::entity::sys_flow_task::Column::BizType.eq(biz))
        .exec(&ctx.state.db)
        .await
        .expect("清理 task 失败");
    crate::entity::sys_flow_log::Entity::delete_many()
        .filter(crate::entity::sys_flow_log::Column::BizType.eq(biz))
        .exec(&ctx.state.db)
        .await
        .expect("清理流水失败");
}

/// 链路 21：同轮聚合读取必须按租户精确收敛（W-2 建议② 纵深防御回归锁）
///
/// 背景：`(biz_type, biz_id, round_no)` 在 `uk_flow_task_tenant_biz` 下**不跨租户唯一**。
/// `find_by_biz_round` 曾无租户过滤 ⇒ 会签/或签聚合可能把他租户同号行的 `approved`
/// 计入本租户节点 ⇒ **误判节点已完成**（正确性缺陷）。
///
/// **可证伪点**：造"本租户 1 条 pending + 他租户 1 条 approved"同 (biz_type,biz_id,round_no)
/// 的两行。带租户收敛时结果集**只含本租户那 1 行**；若过滤被移除，结果集变 2 行 ⇒ 用例红。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_flow_find_by_biz_round_is_tenant_scoped() {
    use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, Set};

    let ctx = TestContext::new().await;
    let biz = "it_flow_round_scope";
    let biz_id = 900_000_004i64;
    let other_tid = 999i64;
    let now = crate::common::datetime::now_naive();

    let repo = crate::repository::sys_flow_task::SysFlowTaskRepository::new(ctx.state.db.clone());
    let mk_task = |tid: i64, status: &str| crate::entity::sys_flow_task::ActiveModel {
        biz_type: Set(biz.to_string()),
        biz_id: Set(biz_id),
        round_no: Set(1),
        node_seq: Set(1),
        node_name: Set(Some("同轮聚合节点".to_string())),
        assignee_id: Set(1),
        task_type: Set("countersign".to_string()),
        status: Set(status.to_string()),
        title: Set(Some("同轮聚合单据".to_string())),
        applicant_id: Set(1),
        tenant_id: Set(tid),
        create_time: Set(Some(now)),
        ..Default::default()
    };
    repo.base()
        .insert(mk_task(0, "pending"))
        .await
        .expect("插入本租户 task 失败");
    repo.base()
        .insert(mk_task(other_tid, "approved"))
        .await
        .expect("插入他租户 task 失败");

    // 本租户视角：只应看到本租户那 1 行（他租户同号行不得参与聚合）
    let rows = repo
        .find_by_biz_round(biz, biz_id, 1, Some(0))
        .await
        .expect("查询同轮 task 失败");
    assert_eq!(
        rows.len(),
        1,
        "同轮聚合必须按租户精确收敛，实际返回 {} 行（含他租户行即误判风险）",
        rows.len()
    );
    assert!(
        rows.iter().all(|r| r.tenant_id == 0),
        "结果集不得含他租户行"
    );

    // 清理
    crate::entity::sys_flow_task::Entity::delete_many()
        .filter(crate::entity::sys_flow_task::Column::BizType.eq(biz))
        .exec(&ctx.state.db)
        .await
        .expect("清理 task 失败");
}

// ==================== G-02 M2：四模式推进 + 委派 + 减签 ====================

/// 直查某 task 行状态（绕过 todo 视图——cancelled/discarded 行不在待办列表）
async fn m2_task_status(ctx: &TestContext, task_id: i64) -> String {
    use sea_orm::ConnectionTrait;
    let row = ctx
        .state
        .db
        .query_one_raw(sea_orm::Statement::from_string(
            sea_orm::DatabaseBackend::Sqlite,
            format!("SELECT status FROM sys_flow_task WHERE task_id = {task_id}"),
        ))
        .await
        .expect("查询 task status 失败")
        .expect("task 行应存在");
    row.try_get::<String>("", "status")
        .expect("status 列读取失败")
}

/// 为 or_sign/weighted 用例手工追加一个兄弟 pending 行（模拟多审批人节点）；
/// 返回新行 task_id。审批人 uid 由调用方保证启用存在。
async fn m2_insert_sibling_pending(ctx: &TestContext, doc_id: i64, uid: i64, weight: i64) -> i64 {
    use sea_orm::ConnectionTrait;
    let res = ctx
        .state
        .db
        .execute_raw(sea_orm::Statement::from_string(
            sea_orm::DatabaseBackend::Sqlite,
            format!(
                "INSERT INTO sys_flow_task (biz_type, biz_id, round_no, node_seq, node_name,                  assignee_id, task_type, status, title, applicant_id, applicant_name, weight,                  threshold, tenant_id, create_time)                  SELECT 'demo_doc', {doc_id}, t.round_no, t.node_seq, t.node_name, {uid},                  t.task_type, 'pending', t.title, t.applicant_id, t.applicant_name, {weight},                  t.threshold, t.tenant_id, CURRENT_TIMESTAMP                  FROM sys_flow_task t WHERE t.biz_type = 'demo_doc' AND t.biz_id = {doc_id}                  LIMIT 1"
            ),
        ))
        .await
        .expect("插入兄弟 pending 行失败");
    res.last_insert_id() as i64
}

/// 链路：or_sign 任一通过 → 兄弟 pending 取消 → 节点完成即办结
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_flow_or_sign_mode_full_chain() {
    let ctx = TestContext::new().await;
    let stepby_token = super::login(&ctx.app, ctx.peer_ip, "stepby", "admin123").await;

    let doc_id = submit_as_ry(&ctx, &stepby_token, "it_flow_orsign", "or_sign").await;
    let task1 = admin_todo_task_for(&ctx, doc_id, Some(1)).await;

    // 兄弟 pending 行（独立用户 9002；dedupe 后 demo or_sign 链只有 admin 一行）
    let sibling = m2_insert_sibling_pending(&ctx, doc_id, 9002, 1).await;

    // admin approve → or_sign 任一通过 → 兄弟行 cancelled + 单据办结（单节点链）
    let v = ctx
        .post_json(
            &format!("/system/flow/task/{task1}/action"),
            serde_json::json!({ "action": "approve" }),
        )
        .await;
    ctx.assert_ok(&v);

    assert_eq!(
        m2_task_status(&ctx, task1).await,
        "approved",
        "or_sign 主行应为 approved"
    );
    assert_eq!(
        m2_task_status(&ctx, sibling).await,
        "cancelled",
        "or_sign 兄弟 pending 应随节点完成被取消"
    );

    let v = ry_get_json(
        &ctx,
        &stepby_token,
        "/system/flow/mine?pageNum=1&pageSize=50",
    )
    .await;
    let doc = v["rows"]
        .as_array()
        .expect("rows 应为数组")
        .iter()
        .find(|r| r["docId"].as_i64() == Some(doc_id))
        .expect("我发起的列表应含该单据");
    assert_eq!(
        doc["status"], "approved",
        "or_sign 单人通过即办结，实际: {doc}"
    );

    super::cleanup_flow_demo_docs(&ctx, &[doc_id]).await;
}

/// 链路：weighted 权重和 ≥ threshold 才推进；不达标保持 pending
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_flow_weighted_mode_threshold() {
    use sea_orm::ConnectionTrait;
    let ctx = TestContext::new().await;
    let stepby_token = super::login(&ctx.app, ctx.peer_ip, "stepby", "admin123").await;

    let doc_id = submit_as_ry(&ctx, &stepby_token, "it_flow_weighted", "weighted").await;
    let task1 = admin_todo_task_for(&ctx, doc_id, Some(1)).await;

    // demo weighted 链：DeptLeader(w1) + Role admin(w2)，同身份取 max → admin 行 w=2, threshold=2
    // 场景 A：降权到 1 → approve 后权重和 1 < 2 → 单据仍 pending（不推进）
    ctx.state
        .db
        .execute_raw(sea_orm::Statement::from_string(
            sea_orm::DatabaseBackend::Sqlite,
            format!("UPDATE sys_flow_task SET weight = 1 WHERE task_id = {task1}"),
        ))
        .await
        .expect("降权失败");
    let v = ctx
        .post_json(
            &format!("/system/flow/task/{task1}/action"),
            serde_json::json!({ "action": "approve" }),
        )
        .await;
    ctx.assert_ok(&v);
    let v = ry_get_json(
        &ctx,
        &stepby_token,
        "/system/flow/mine?pageNum=1&pageSize=50",
    )
    .await;
    let doc = v["rows"]
        .as_array()
        .expect("rows 应为数组")
        .iter()
        .find(|r| r["docId"].as_i64() == Some(doc_id))
        .expect("我发起的列表应含该单据");
    assert_eq!(
        doc["status"], "pending",
        "权重和 1 < 门槛 2 时不得推进，实际: {doc}"
    );

    // 场景 B：补票跨行聚合——插入 w=2 兄弟行（第二审批人），其 approve 后
    // 权重和 1+2=3 ≥ 2 → 节点完成 → 单节点链办结
    ctx.post_json(
        "/system/user",
        serde_json::json!({
            "deptId": 103,
            "userName": "it_flow_w2",
            "nickName": "加权第二票",
            "email": "it_flow_w2@stepby.test",
            "phonenumber": "13800009999",
            "password": "Stepby@12345",
            "status": "0",
            "roleIds": [2]
        }),
    )
    .await;
    let v = ctx.get_json("/system/user/list?userName=it_flow_w2").await;
    let w2_uid = v["rows"][0]["userId"].as_i64().expect("应查到第二票用户");
    let w2_token = super::login(
        &ctx.app,
        super::next_peer_ip(),
        "it_flow_w2",
        "Stepby@12345",
    )
    .await;
    let w2_task = m2_insert_sibling_pending(&ctx, doc_id, w2_uid, 2).await;
    let v = ry_post_json(
        &ctx,
        &w2_token,
        &format!("/system/flow/task/{w2_task}/action"),
        serde_json::json!({ "action": "approve", "comment": "第二票达标" }),
    )
    .await;
    ctx.assert_ok(&v);
    let v = ry_get_json(
        &ctx,
        &stepby_token,
        "/system/flow/mine?pageNum=1&pageSize=50",
    )
    .await;
    let doc = v["rows"]
        .as_array()
        .expect("rows 应为数组")
        .iter()
        .find(|r| r["docId"].as_i64() == Some(doc_id))
        .expect("我发起的列表应含该单据");
    assert_eq!(
        doc["status"], "approved",
        "权重 1+2 ≥ 门槛 2 应办结，实际: {doc}"
    );

    super::cleanup_flow_demo_docs(&ctx, &[doc_id]).await;
}

/// 链路：delegate 委派（delegate_from 落库 + 受托人推进全链 + 边界拒绝）
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_flow_delegate_chain() {
    use sea_orm::ConnectionTrait;
    let ctx = TestContext::new().await;
    let stepby_token = super::login(&ctx.app, ctx.peer_ip, "stepby", "admin123").await;

    // 建受托用户
    ctx.post_json(
        "/system/user",
        serde_json::json!({
            "deptId": 103,
            "userName": "it_flow_dlg",
            "nickName": "受托人",
            "email": "it_flow_dlg@stepby.test",
            "phonenumber": "13800007777",
            "password": "Stepby@12345",
            "status": "0",
            "roleIds": [2]
        }),
    )
    .await;
    let v = ctx.get_json("/system/user/list?userName=it_flow_dlg").await;
    let dlg_uid = v["rows"][0]["userId"]
        .as_i64()
        .expect("应查到受托人 userId");
    let admin_uid: i64 = {
        let row = ctx
            .state
            .db
            .query_one_raw(sea_orm::Statement::from_string(
                sea_orm::DatabaseBackend::Sqlite,
                "SELECT user_id FROM sys_user WHERE user_name = 'admin'".to_string(),
            ))
            .await
            .expect("查 admin 失败")
            .expect("admin 应存在");
        row.try_get::<i64>("", "user_id").expect("user_id 列")
    };

    let doc_id = submit_as_ry(&ctx, &stepby_token, "it_flow_delegate", "single").await;
    let task1 = admin_todo_task_for(&ctx, doc_id, Some(1)).await;

    // 边界 1：自委派 → 400
    let (status, _) = ctx
        .send_raw(token_request(
            &ctx,
            &ctx.token,
            Method::POST,
            &format!("/system/flow/task/{task1}/action"),
            Some(serde_json::json!({ "action": "delegate", "toUserId": admin_uid })),
        ))
        .await;
    assert_eq!(status, 400, "自委派应 400");

    // 边界 2：委派给提交人 → 400（禁自审）
    let stepby_uid: i64 = {
        let row = ctx
            .state
            .db
            .query_one_raw(sea_orm::Statement::from_string(
                sea_orm::DatabaseBackend::Sqlite,
                "SELECT user_id FROM sys_user WHERE user_name = 'stepby'".to_string(),
            ))
            .await
            .expect("查 stepby 失败")
            .expect("stepby 应存在");
        row.try_get::<i64>("", "user_id").expect("user_id 列")
    };
    let (status, _) = ctx
        .send_raw(token_request(
            &ctx,
            &ctx.token,
            Method::POST,
            &format!("/system/flow/task/{task1}/action"),
            Some(serde_json::json!({ "action": "delegate", "toUserId": stepby_uid })),
        ))
        .await;
    assert_eq!(status, 400, "委派给提交人应 400");

    // 委派成功：assignee 换受托人 + delegate_from = admin + 行仍 pending
    let v = ctx
        .post_json(
            &format!("/system/flow/task/{task1}/action"),
            serde_json::json!({ "action": "delegate", "toUserId": dlg_uid }),
        )
        .await;
    ctx.assert_ok(&v);
    assert_eq!(m2_task_status(&ctx, task1).await, "pending");
    {
        let row = ctx
            .state
            .db
            .query_one_raw(sea_orm::Statement::from_string(
                sea_orm::DatabaseBackend::Sqlite,
                format!(
                    "SELECT assignee_id, delegate_from FROM sys_flow_task WHERE task_id = {task1}"
                ),
            ))
            .await
            .expect("查 task 失败")
            .expect("task 应存在");
        assert_eq!(
            row.try_get::<i64>("", "assignee_id").expect("assignee"),
            dlg_uid,
            "委派后 assignee 应为受托人"
        );
        let from: i64 = row
            .try_get::<i64>("", "delegate_from")
            .expect("delegate_from");
        assert!(
            from == admin_uid,
            "delegate_from 应为转出人 admin，实际 {from}"
        );
    }

    // 受托人登录 → approve → 推进第二级（admin）→ 办结
    let dlg_token = super::login(
        &ctx.app,
        super::next_peer_ip(),
        "it_flow_dlg",
        "Stepby@12345",
    )
    .await;
    let v = ry_post_json(
        &ctx,
        &dlg_token,
        &format!("/system/flow/task/{task1}/action"),
        serde_json::json!({ "action": "approve", "comment": "受托审批" }),
    )
    .await;
    ctx.assert_ok(&v);
    let task2 = admin_todo_task_for(&ctx, doc_id, Some(2)).await;
    let v = ctx
        .post_json(
            &format!("/system/flow/task/{task2}/action"),
            serde_json::json!({ "action": "approve" }),
        )
        .await;
    ctx.assert_ok(&v);
    let v = ry_get_json(
        &ctx,
        &stepby_token,
        "/system/flow/mine?pageNum=1&pageSize=50",
    )
    .await;
    let doc = v["rows"]
        .as_array()
        .expect("rows 应为数组")
        .iter()
        .find(|r| r["docId"].as_i64() == Some(doc_id))
        .expect("我发起的列表应含该单据");
    assert_eq!(doc["status"], "approved", "委派链全通应办结，实际: {doc}");

    super::cleanup_flow_demo_docs(&ctx, &[doc_id]).await;
}

/// 链路：减签三场景 —— ①清空 pending 后 settle 收敛办结 ②已投票减签 discarded
/// ③减到节点无有效审批人 → 400（threshold 归零防线）
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_flow_countersign_del_chain() {
    let ctx = TestContext::new().await;
    let stepby_token = super::login(&ctx.app, ctx.peer_ip, "stepby", "admin123").await;

    // 建两个会签用户
    for (name, phone) in [
        ("it_flow_csd1", "13800008881"),
        ("it_flow_csd2", "13800008882"),
    ] {
        ctx.post_json(
            "/system/user",
            serde_json::json!({
                "deptId": 103,
                "userName": name,
                "nickName": "会签用户",
                "email": format!("{name}@stepby.test"),
                "phonenumber": phone,
                "password": "Stepby@12345",
                "status": "0",
                "roleIds": [2]
            }),
        )
        .await;
    }
    let mut cs_uids = Vec::new();
    for name in ["it_flow_csd1", "it_flow_csd2"] {
        let v = ctx
            .get_json(&format!("/system/user/list?userName={name}"))
            .await;
        cs_uids.push(v["rows"][0]["userId"].as_i64().expect("应查到会签用户"));
    }
    let cs_token1 = super::login(
        &ctx.app,
        super::next_peer_ip(),
        "it_flow_csd1",
        "Stepby@12345",
    )
    .await;

    // ========== 场景 ①：加签两人 → admin approve（不完成）→ 逐个减签 → settle 收敛办结 ==========
    let doc_id = submit_as_ry(&ctx, &stepby_token, "it_flow_csd_chain", "countersign").await;
    let task1 = admin_todo_task_for(&ctx, doc_id, Some(1)).await;
    for uid in &cs_uids {
        let v = ctx
            .post_json(
                &format!("/system/flow/task/{task1}/countersign-add"),
                serde_json::json!({ "toUserId": uid }),
            )
            .await;
        ctx.assert_ok(&v);
    }
    // admin 先批（u1/u2 仍 pending → 节点不完成）
    let v = ctx
        .post_json(
            &format!("/system/flow/task/{task1}/action"),
            serde_json::json!({ "action": "approve" }),
        )
        .await;
    ctx.assert_ok(&v);
    // 减签 u1（pending → cancelled）
    let v = ctx
        .post_json(
            &format!("/system/flow/task/{task1}/countersign-del"),
            serde_json::json!({ "toUserId": cs_uids[0] }),
        )
        .await;
    ctx.assert_ok(&v);
    let v = ry_get_json(
        &ctx,
        &stepby_token,
        "/system/flow/mine?pageNum=1&pageSize=50",
    )
    .await;
    let doc = v["rows"]
        .as_array()
        .expect("rows 应为数组")
        .iter()
        .find(|r| r["docId"].as_i64() == Some(doc_id))
        .expect("我发起的列表应含该单据");
    assert_eq!(
        doc["status"], "pending",
        "仍剩 u2 pending，减签 u1 后不应收敛，实际: {doc}"
    );
    // 减签 u2（pending → cancelled）→ 无 pending 且有 approved（admin）→ settle 收敛办结
    let v = ctx
        .post_json(
            &format!("/system/flow/task/{task1}/countersign-del"),
            serde_json::json!({ "toUserId": cs_uids[1] }),
        )
        .await;
    ctx.assert_ok(&v);
    let v = ry_get_json(
        &ctx,
        &stepby_token,
        "/system/flow/mine?pageNum=1&pageSize=50",
    )
    .await;
    let doc = v["rows"]
        .as_array()
        .expect("rows 应为数组")
        .iter()
        .find(|r| r["docId"].as_i64() == Some(doc_id))
        .expect("我发起的列表应含该单据");
    assert_eq!(
        doc["status"], "approved",
        "清空 pending 后 settle 应收敛办结，实际: {doc}"
    );

    // ========== 场景 ②：已投票减签 → discarded（投票事实保留，聚合排除）==========
    let doc2 = submit_as_ry(&ctx, &stepby_token, "it_flow_csd_discard", "countersign").await;
    let t2 = admin_todo_task_for(&ctx, doc2, Some(1)).await;
    // 加签 u1（返回的新行即 u1 自己的待办行）
    ctx.post_json(
        &format!("/system/flow/task/{t2}/countersign-add"),
        serde_json::json!({ "toUserId": cs_uids[0] }),
    )
    .await;
    // u1 行从其待办查询（加签响应的 task 为原行，不是新行）
    let todo1 = ry_get_json(&ctx, &cs_token1, "/system/flow/todo?pageNum=1&pageSize=50").await;
    let u1_task = todo1["rows"]
        .as_array()
        .expect("rows 应为数组")
        .iter()
        .find(|r| r["bizId"].as_i64() == Some(doc2))
        .and_then(|r| r["taskId"].as_i64())
        .expect("u1 应有该单据待办");
    // u1 先投票（approved）
    let v = ry_post_json(
        &ctx,
        &cs_token1,
        &format!("/system/flow/task/{u1_task}/action"),
        serde_json::json!({ "action": "approve", "comment": "u1 先批" }),
    )
    .await;
    ctx.assert_ok(&v);
    // 减签已投票的 u1 → discarded
    let v = ctx
        .post_json(
            &format!("/system/flow/task/{t2}/countersign-del"),
            serde_json::json!({ "toUserId": cs_uids[0] }),
        )
        .await;
    ctx.assert_ok(&v);
    assert_eq!(
        m2_task_status(&ctx, t2).await,
        "pending",
        "admin 行仍 pending，单据不应收敛"
    );
    // 用 SQL 直查 u1 行状态应为 discarded（task_id 由 assignee 定位）
    {
        use sea_orm::ConnectionTrait;
        let row = ctx
            .state
            .db
            .query_one_raw(sea_orm::Statement::from_string(
                sea_orm::DatabaseBackend::Sqlite,
                format!(
                    "SELECT status FROM sys_flow_task WHERE biz_type = 'demo_doc' AND biz_id = {doc2} AND assignee_id = {}",
                    cs_uids[0]
                ),
            ))
            .await
            .expect("查 u1 行失败")
            .expect("u1 行应存在");
        assert_eq!(
            row.try_get::<String>("", "status").expect("status 列"),
            "discarded",
            "已投票减签应置 discarded"
        );
    }
    // admin approve → 节点完成（discarded 不阻塞）→ 办结
    let v = ctx
        .post_json(
            &format!("/system/flow/task/{t2}/action"),
            serde_json::json!({ "action": "approve" }),
        )
        .await;
    ctx.assert_ok(&v);
    let v = ry_get_json(
        &ctx,
        &stepby_token,
        "/system/flow/mine?pageNum=1&pageSize=50",
    )
    .await;
    let doc = v["rows"]
        .as_array()
        .expect("rows 应为数组")
        .iter()
        .find(|r| r["docId"].as_i64() == Some(doc2))
        .expect("我发起的列表应含该单据");
    assert_eq!(
        doc["status"], "approved",
        "discarded 行不应阻塞节点完成，实际: {doc}"
    );

    // ========== 场景 ③：减到节点无有效审批人 → 400（threshold 归零防线）==========
    let doc3 = submit_as_ry(&ctx, &stepby_token, "it_flow_csd_last", "countersign").await;
    let t3 = admin_todo_task_for(&ctx, doc3, Some(1)).await;
    let admin_uid: i64 = {
        use sea_orm::ConnectionTrait;
        let row = ctx
            .state
            .db
            .query_one_raw(sea_orm::Statement::from_string(
                sea_orm::DatabaseBackend::Sqlite,
                "SELECT user_id FROM sys_user WHERE user_name = 'admin'".to_string(),
            ))
            .await
            .expect("查 admin 失败")
            .expect("admin 应存在");
        row.try_get::<i64>("", "user_id").expect("user_id 列")
    };
    // 单行 countersign（admin 唯一审批人）→ 减签自己行 → effective_after = 0 → 400
    let (status, _) = ctx
        .send_raw(token_request(
            &ctx,
            &ctx.token,
            Method::POST,
            &format!("/system/flow/task/{t3}/countersign-del"),
            Some(serde_json::json!({ "toUserId": admin_uid })),
        ))
        .await;
    assert_eq!(
        status, 400,
        "减到节点无有效审批人必须 400 拦截，实际: {status}"
    );

    super::cleanup_flow_demo_docs(&ctx, &[doc_id, doc2, doc3]).await;
}

/// W1 回归锁（b284）：审批动作的多步写必须同一事务
///
/// 注入方式：预置一条与"下一节点待办"同唯一键的冲突行，使 `settle_node` 的插入撞
/// `uk_flow_task_tenant_biz`。**修复前**：任务行已 approved 并提交，而节点未推进、
/// 单据投影仍 pending（无 pending 待办、重试撞条件更新 0 行 ⇒ 永久卡死，W-9 巡检
/// 只告警不回写）。**修复后**：整次审批回滚，任务/单据/流水全部保持原样。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_flow_approve_rolls_back_when_settle_fails() {
    use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};

    let ctx = TestContext::new().await;
    let stepby_token = super::login(&ctx.app, ctx.peer_ip, "stepby", "admin123").await;
    let doc_id = submit_as_ry(&ctx, &stepby_token, "it_flow_atomic", "single").await;
    let task1 = admin_todo_task_for(&ctx, doc_id, Some(1)).await;

    let db = &ctx.state.db;
    let backend = DatabaseBackend::Sqlite;

    let task_row = db
        .query_one_raw(Statement::from_sql_and_values(
            backend,
            "SELECT tenant_id, round_no, applicant_id FROM sys_flow_task WHERE task_id = ?",
            vec![sea_orm::Value::BigInt(Some(task1))],
        ))
        .await
        .expect("读取任务行失败")
        .expect("任务行应存在");
    let tenant_id: i64 = task_row.try_get("", "tenant_id").expect("tenant_id 列");
    let round_no: i32 = task_row.try_get("", "round_no").expect("round_no 列");
    let applicant_id: i64 = task_row
        .try_get("", "applicant_id")
        .expect("applicant_id 列");

    let admin_row = db
        .query_one_raw(Statement::from_string(
            backend,
            "SELECT user_id FROM sys_user WHERE user_name = 'admin'".to_string(),
        ))
        .await
        .expect("查 admin 失败")
        .expect("admin 应存在");
    let admin_uid: i64 = admin_row.try_get("", "user_id").expect("user_id 列");

    // 下一节点（node_seq=2）同一审批人的冲突行：settle_node 插入必撞唯一索引
    db.execute_raw(Statement::from_sql_and_values(
        backend,
        "INSERT INTO sys_flow_task (tenant_id, biz_type, biz_id, round_no, node_seq, node_name, \
         assignee_id, task_type, status, title, applicant_id) \
         VALUES (?, 'demo_doc', ?, ?, 2, '占位冲突', ?, 'single', 'pending', 'it_flow_atomic', ?)",
        vec![
            sea_orm::Value::BigInt(Some(tenant_id)),
            sea_orm::Value::BigInt(Some(doc_id)),
            sea_orm::Value::Int(Some(round_no)),
            sea_orm::Value::BigInt(Some(admin_uid)),
            sea_orm::Value::BigInt(Some(applicant_id)),
        ],
    ))
    .await
    .expect("预置冲突待办失败");

    // 走 send_raw：这里预期非 200（推进阶段撞唯一键），post_json 会断言 200
    let (status, v) = ctx
        .send_raw(token_request(
            &ctx,
            &ctx.token,
            Method::POST,
            &format!("/system/flow/task/{task1}/action"),
            Some(serde_json::json!({ "action": "approve", "comment": "should rollback" })),
        ))
        .await;
    assert_ne!(
        v["code"], 200,
        "推进阶段失败时审批不得返回成功（HTTP {status}），实际: {v}"
    );

    // ① 本任务仍 pending（条件更新随事务回滚）
    let row = db
        .query_one_raw(Statement::from_sql_and_values(
            backend,
            "SELECT status FROM sys_flow_task WHERE task_id = ?",
            vec![sea_orm::Value::BigInt(Some(task1))],
        ))
        .await
        .expect("复查任务行失败")
        .expect("任务行应存在");
    assert_eq!(
        row.try_get::<String>("", "status").expect("status 列"),
        "pending",
        "推进失败后任务状态必须回滚为 pending（否则单据永久卡死）"
    );

    // ② 单据投影仍 pending
    let row = db
        .query_one_raw(Statement::from_sql_and_values(
            backend,
            "SELECT status FROM flow_demo_doc WHERE doc_id = ?",
            vec![sea_orm::Value::BigInt(Some(doc_id))],
        ))
        .await
        .expect("复查单据失败")
        .expect("单据应存在");
    assert_eq!(
        row.try_get::<String>("", "status").expect("status 列"),
        "pending",
        "推进失败后单据投影必须保持 pending"
    );

    // ③ 没有落下半条 approve 流水（流水与状态同生共死）
    let row = db
        .query_one_raw(Statement::from_sql_and_values(
            backend,
            "SELECT COUNT(*) AS c FROM sys_flow_log WHERE biz_type = 'demo_doc' AND biz_id = ? AND action = 'approve'",
            vec![sea_orm::Value::BigInt(Some(doc_id))],
        ))
        .await
        .expect("复查流水失败")
        .expect("COUNT 应有一行");
    assert_eq!(
        row.try_get::<i64>("", "c").expect("c 列"),
        0,
        "回滚后不应残留 approve 流水"
    );

    super::cleanup_flow_demo_docs(&ctx, &[doc_id]).await;
}
