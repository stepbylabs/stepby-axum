// stepby-axum/src/integration_tests/flow_task_tenant.rs
//! b270：审批任务的**四道租户边界**——写侧改派/委派/加签的目标、读侧待办/详情、
//! 审批人解析结果、动作执行前置校验。
//!
//! 立项事实（改造前逐条可复现）：
//! 1. `transfer` / `delegate` / `countersign_add` 只校验目标用户"存在 + 启用 + 未删"，
//!    不判租户 ⇒ A 租审批人可把待办塞给 B 租任意用户（对方待办里出现他租单据）；
//! 2. `find_todo_page` / `count_pending` 只按 `assignee_id` 过滤（无租户），
//!    与同文件 `sys_flow_task` 的注释"待办列表按操作者租户过滤"**不一致**；
//! 3. `task_detail` 的管理视图只判 `system:flow:list` 权限 ⇒ 任一租户管理员按
//!    taskId 直查可读他租单据正文与时间线；
//! 4. `load_task_for_act` 只判 assignee ⇒ 脏数据（跨租改派/直改库）下的他租用户
//!    可以用自己的会话推进本租审批链。
//!
//! 本模块每条都配**反向对照组**（同租目标必须照常成功），否则"永远拒绝"也能让
//! "拒绝他租"的断言变绿（AGENTS 前言 ⑭）。
//!
//! 命名空间：租户 9070/9080、部门 9700、user_id 97xx、role_id 97xx、单据 9_700_xxx。

use sea_orm::{
    ActiveModelTrait, ColumnTrait, DatabaseConnection, EntityTrait, PaginatorTrait, QueryFilter,
    Set,
};

use super::TestContext;
use crate::entity::{sys_role, sys_role_dept, sys_user};
use crate::service::sys_flow_service::{
    ApproverPolicy, FlowActionDto, FlowPageQuery, NodeSpec, Quorum, full_actions_vec,
    resolve_node_assignee_pairs,
};

fn transfer_dto(to_user_id: i64) -> FlowActionDto {
    FlowActionDto {
        action: "transfer".to_string(),
        comment: None,
        to_user_id: Some(to_user_id),
    }
}

const TID_A: i64 = 9070;
const TID_B: i64 = 9080;
const DEPT_A: i64 = 9700;

async fn insert_user(db: &DatabaseConnection, id: i64, tid: i64, dept: Option<i64>) {
    sys_user::ActiveModel {
        user_id: Set(id),
        user_name: Set(format!("it_b270_{id}")),
        nick_name: Set(format!("IT-B227-{id}")),
        tenant_id: Set(tid),
        dept_id: Set(dept),
        status: Set(Some("0".to_string())),
        del_flag: Set(Some("0".to_string())),
        ..Default::default()
    }
    .insert(db)
    .await
    .expect("插入 sys_user 失败");
}

/// 直插一条 pending 待办（绕过提交链，精确构造"跨租脏行"这一被测状态）。
async fn insert_task(
    db: &DatabaseConnection,
    task_id: i64,
    tid: i64,
    assignee: i64,
    applicant: i64,
    biz_id: i64,
) {
    let now = crate::common::datetime::now_naive();
    crate::repository::sys_flow_task::SysFlowTaskRepository::new(db.clone())
        .base()
        .insert(crate::entity::sys_flow_task::ActiveModel {
            task_id: Set(task_id),
            tenant_id: Set(tid),
            biz_type: Set("demo_doc".to_string()),
            biz_id: Set(biz_id),
            round_no: Set(1),
            node_seq: Set(1),
            node_name: Set(Some("b270-审批".to_string())),
            assignee_id: Set(assignee),
            task_type: Set("single".to_string()),
            status: Set("pending".to_string()),
            title: Set(Some("b270 单据".to_string())),
            applicant_id: Set(applicant),
            applicant_name: Set(Some("b270 申请人".to_string())),
            due_at: Set(Some(now)),
            create_time: Set(Some(now)),
            ..Default::default()
        })
        .await
        .expect("插入 sys_flow_task 失败");
}

fn user_node(ids: &[i64]) -> NodeSpec {
    NodeSpec {
        node_seq: 1,
        node_name: "b270-指派".to_string(),
        policies: ids
            .iter()
            .map(|id| ApproverPolicy::User { user_id: *id })
            .collect(),
        quorum: Quorum::Any,
        or_sign: false,
        policy_weights: Vec::new(),
        actions: full_actions_vec(),
    }
}

fn empty_query() -> FlowPageQuery {
    FlowPageQuery {
        page_num: None,
        page_size: None,
        status: None,
    }
}

/// ① 写侧：改派 / 委派 / 加签的目标用户必须与单据同租户；同租目标必须照常成功。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn it_flow_assignment_targets_must_share_the_document_tenant() {
    let ctx = TestContext::new().await;
    let db = &ctx.state.db;
    let svc = &ctx.state.flow_service;

    insert_user(db, 9701, TID_A, Some(DEPT_A)).await; // 审批人（操作者）
    insert_user(db, 9702, TID_A, Some(DEPT_A)).await; // 申请人
    insert_user(db, 9703, TID_B, Some(DEPT_A)).await; // 他租目标
    insert_user(db, 9704, TID_A, Some(DEPT_A)).await; // 同租目标

    insert_task(db, 9_700_001, TID_A, 9701, 9702, 9_700_101).await;

    // 他租目标：三个入口都必须 400 且点名租户不一致
    for (label, err) in [
        (
            "transfer",
            svc.act(9701, TID_A, false, 9_700_001, transfer_dto(9703))
                .await,
        ),
        (
            "delegate",
            svc.delegate(9701, TID_A, 9_700_001, 9703, None).await,
        ),
        (
            "countersign_add",
            svc.countersign_add(9701, TID_A, false, 9_700_001, 9703)
                .await,
        ),
    ] {
        let err = err.expect_err(&format!("{label} 不得接受他租目标用户"));
        assert_eq!(err.code, 400, "{label} 应是可行动的业务错误");
        assert!(
            err.message.contains("不属于本单据所属租户"),
            "{label} 的报错必须点名租户不一致，实际: {}",
            err.message
        );
    }

    // 反向对照：同租目标必须成功（证明拒绝来自租户判据，不是入口永久坏掉）
    let outcome = svc
        .act(9701, TID_A, false, 9_700_001, transfer_dto(9704))
        .await
        .expect("同租目标必须允许转办");
    assert_eq!(
        outcome.task.assignee_id, 9704,
        "转办后持有人必须是同租目标用户"
    );
}

/// ② 读侧：待办列表 / 红点计数按操作者租户收敛，跨租脏行不得出现。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn it_todo_and_count_are_scoped_to_the_operator_tenant() {
    let ctx = TestContext::new().await;
    let db = &ctx.state.db;
    let svc = &ctx.state.flow_service;

    insert_user(db, 9711, TID_A, Some(DEPT_A)).await;
    insert_user(db, 9712, TID_A, Some(DEPT_A)).await;
    insert_task(db, 9_700_011, TID_A, 9711, 9712, 9_700_111).await;
    // 跨租脏行：B 租单据挂在本用户名下（改造前会直接出现在待办里）
    insert_task(db, 9_700_012, TID_B, 9711, 9712, 9_700_112).await;

    let (rows, total) = svc
        .todo_page(9711, TID_A, empty_query())
        .await
        .expect("待办查询失败");
    assert_eq!(total, 1, "待办总数只能算本租户那一行");
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].task_id, 9_700_011,
        "他租任务不得出现在本租户操作者的待办列表中"
    );

    let count = svc.pending_count(9711, TID_A).await.expect("红点计数失败");
    assert_eq!(count, 1, "红点计数必须与待办列表同口径");

    // 反向对照：B 租视角必须只看到自己那一行（证明过滤是双向的，不是"恒返回空"）
    let (b_rows, b_total) = svc
        .todo_page(9711, TID_B, empty_query())
        .await
        .expect("B 租查询失败");
    assert_eq!(b_total, 1);
    assert_eq!(b_rows[0].task_id, 9_700_012);

    // 同一条纪律的第二个入口（"已办"）：流水行也归属单据租户，只按 operator_id
    // 过滤会让本用户的已办里出现他租单据的动作。两侧都必须收敛。
    insert_log(db, 9_700_013, TID_A, 9711, 9_700_111).await;
    insert_log(db, 9_700_014, TID_B, 9711, 9_700_112).await;
    let (done, done_total) = svc
        .done_page(9711, TID_A, empty_query())
        .await
        .expect("已办查询失败");
    assert_eq!(done_total, 1, "已办总数只能算本租户那一条");
    assert_eq!(
        done[0].biz_id, 9_700_111,
        "他租流水的动作/意见不得出现在本租户操作者的已办视图里"
    );
}

/// 直插一条裁决类流水（已办视图的输入）。
async fn insert_log(db: &DatabaseConnection, log_id: i64, tid: i64, operator_id: i64, biz_id: i64) {
    let now = crate::common::datetime::now_naive();
    crate::entity::sys_flow_log::ActiveModel {
        log_id: Set(log_id),
        tenant_id: Set(tid),
        biz_type: Set("demo_doc".to_string()),
        biz_id: Set(biz_id),
        round_no: Set(1),
        node_seq: Set(Some(1)),
        action: Set("approve".to_string()),
        from_status: Set(Some("pending".to_string())),
        to_status: Set(Some("approved".to_string())),
        operator_id: Set(Some(operator_id)),
        comment: Set(Some("b270 意见".to_string())),
        acted_at: Set(Some(now)),
        create_time: Set(Some(now)),
        ..Default::default()
    }
    .insert(db)
    .await
    .expect("插入 sys_flow_log 失败");
}

/// ③ 读侧：任务详情的管理视图不得跨租户读取；同租申请人必须照常可读。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn it_task_detail_rejects_cross_tenant_managers() {
    let ctx = TestContext::new().await;
    let db = &ctx.state.db;
    let svc = &ctx.state.flow_service;

    insert_user(db, 9721, TID_A, Some(DEPT_A)).await; // A 租管理员（持有 system:flow:list）
    insert_user(db, 9722, TID_B, Some(DEPT_A)).await; // B 租单据申请人
    insert_task(db, 9_700_021, TID_B, 9722, 9722, 9_700_121).await;

    let err = svc
        .task_detail(9721, TID_A, true, 9_700_021)
        .await
        .expect_err("A 租管理员不得读取 B 租任务详情");
    assert_eq!(err.code, 403, "跨租读取必须是 403，不能降级成空详情");

    // 反向对照：同租申请人（is_manager=false）必须能打开自己的任务
    let detail = svc
        .task_detail(9722, TID_B, false, 9_700_021)
        .await
        .expect("同租申请人必须能查看自己的任务");
    assert_eq!(
        detail["task"]["taskId"].as_i64(),
        Some(9_700_021),
        "返回的必须是目标任务"
    );
}

/// ④ 审批人解析的最后一个出口：`User` 策略指向他租用户必须响亮拒绝，
/// 同租用户必须照常解析；`dedupe_and_guard` 的 admin 补位也不得把平台用户塞进租户单据。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn it_resolved_approvers_must_share_the_document_tenant() {
    let ctx = TestContext::new().await;
    let db = &ctx.state.db;

    insert_user(db, 9731, TID_A, Some(DEPT_A)).await; // 申请人
    insert_user(db, 9732, TID_A, Some(DEPT_A)).await; // 同租审批人
    insert_user(db, 9733, TID_B, Some(DEPT_A)).await; // 他租审批人

    // 他租 `User` 策略 ⇒ 解析结果被他租过滤清空 ⇒ 显式拒绝（不得回 Ok(vec![])）
    let err = resolve_node_assignee_pairs(db, &user_node(&[9733]), 9731, Some(DEPT_A), Some(TID_A))
        .await
        .expect_err("他租审批人不得被解析成本租单据的审批人");
    assert!(
        err.message.contains("审批人均不属于单据所属租户"),
        "报错必须点名租户不一致，实际: {}",
        err.message
    );

    // 同租 `User` 策略 ⇒ 照常解析（反向对照）
    let ok = resolve_node_assignee_pairs(db, &user_node(&[9732]), 9731, Some(DEPT_A), Some(TID_A))
        .await
        .expect("同租审批人必须照常解析");
    assert_eq!(ok, vec![(9732, 1)]);

    // admin 补位侧：申请人 + 同租审批人同列时，dedupe 剔除申请人并回退 user 1（平台租户），
    // 该补位必须被租户过滤掉，最终只剩同租审批人。
    let with_applicant = resolve_node_assignee_pairs(
        db,
        &user_node(&[9731, 9732]),
        9731,
        Some(DEPT_A),
        Some(TID_A),
    )
    .await
    .expect("剔除申请人后仍有同租审批人，必须解析成功");
    assert_eq!(
        with_applicant,
        vec![(9732, 1)],
        "admin 补位（平台租户）不得进入租户单据的审批人列表"
    );
}

/// ⑤ 角色删除必须清理 `sys_role_dept`（单条与批量两条路径同一判据）：
/// 否则"角色已软删、部门关联仍在"，部门删除会被永久拦住。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn it_role_delete_clears_department_grants() {
    let ctx = TestContext::new().await;
    let db = &ctx.state.db;
    let svc = &ctx.state.role_service;

    for (role_id, dept_id) in [(9751i64, 9_750i64), (9752, 9_752)] {
        sys_role::ActiveModel {
            role_id: Set(role_id),
            role_name: Set(format!("it_b270_role_{role_id}")),
            role_key: Set(format!("it_b270_key_{role_id}")),
            role_sort: Set(0),
            data_scope: Set(Some("2".to_string())),
            status: Set("0".to_string()),
            del_flag: Set(Some("0".to_string())),
            tenant_id: Set(TID_A),
            ..Default::default()
        }
        .insert(db)
        .await
        .expect("插入 sys_role 失败");
        sys_role_dept::ActiveModel {
            role_id: Set(role_id),
            dept_id: Set(dept_id),
        }
        .insert(db)
        .await
        .expect("插入 sys_role_dept 失败");
    }

    svc.delete_role(9751, "it_b270", TID_A, None)
        .await
        .expect("单条删除角色失败");
    assert_eq!(
        role_dept_rows(db, 9751).await,
        0,
        "单条删除角色后 sys_role_dept 关联必须清零（否则对应部门永久不可删）"
    );

    svc.delete_roles(vec![9752], "it_b270", TID_A, None)
        .await
        .expect("批量删除角色失败");
    assert_eq!(
        role_dept_rows(db, 9752).await,
        0,
        "批量删除角色与单条删除必须同口径清理部门关联"
    );
}

async fn role_dept_rows(db: &DatabaseConnection, role_id: i64) -> u64 {
    sys_role_dept::Entity::find()
        .filter(sys_role_dept::Column::RoleId.eq(role_id))
        .count(db)
        .await
        .expect("统计 sys_role_dept 失败")
}

/// b320 PAT 读侧收口（handler 级）：task_detail 的管理视图放宽（is_flow_manager）
/// 经 `effective_perm_allows` 判定后，超管属主的 PAT 在 scope 不含
/// `system:flow:list` 时不得再借 `*:*:*` 读到非本人任务详情。
/// 旧实现（handler 内只查用户权限串）下本用例的 PAT 会拿到 200 —— 可证伪。
/// 对照组：JWT 超管（同一属主）仍以管理视图 200 —— 证明收紧仅作用于 PAT。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn it_task_detail_manager_widening_denies_pat_without_scope() {
    use axum::body::Body;
    use axum::extract::connect_info::ConnectInfo;
    use axum::http::{Method, Request};
    use std::net::SocketAddr;

    let ctx = TestContext::new().await;
    let db = &ctx.state.db;

    insert_user(db, 9723, TID_B, Some(DEPT_A)).await; // B 租任务属主（assignee=applicant）
    insert_task(db, 9_700_031, TID_B, 9723, 9723, 9_700_131).await;

    // 超管属主 PAT，scope 不含 flow 键：管理视图放宽必须失效 → 非归属人 → 403
    let pat = super::pat_token_for(&ctx, "1", &["system:user:list"]);
    let mut req = Request::builder()
        .method(Method::GET)
        .uri("/system/flow/task/9700031")
        .header("authorization", format!("Bearer {pat}"))
        .body(Body::empty())
        .expect("构造请求失败");
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((ctx.peer_ip, 4321))));
    let (status, v) = ctx.send_raw(req).await;
    assert_eq!(
        status,
        axum::http::StatusCode::FORBIDDEN,
        "无 flow scope 的 PAT 不得借管理视图读他属主任务详情: {v}"
    );

    // 对照组：JWT 超管（真实登录的 admin，平台态）仍走管理视图 200
    let jwt = ctx.token.clone();
    let mut req2 = Request::builder()
        .method(Method::GET)
        .uri("/system/flow/task/9700031")
        .header("authorization", format!("Bearer {jwt}"))
        .body(Body::empty())
        .expect("构造请求失败");
    req2.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((ctx.peer_ip, 4322))));
    let (status2, v2) = ctx.send_raw(req2).await;
    assert_eq!(
        status2,
        axum::http::StatusCode::OK,
        "JWT 超管管理视图不得被本修复误伤: {v2}"
    );
    assert_eq!(
        v2["data"]["task"]["taskId"].as_i64(),
        Some(9_700_031),
        "JWT 超管必须读到目标任务"
    );
}
