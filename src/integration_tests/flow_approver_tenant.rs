// stepby-axum/src/integration_tests/flow_approver_tenant.rs
//! b152 B1：审批链上的**角色可用性判定**只能有一套口径，且必须按单据租户收窄。
//!
//! 改造前的两副样子（同一链上、各自成立）：
//! 1. `resolve_policy`（审批人解析）按 `role_key` 取角色**不带租户**。而
//!    `sys_role.role_key` 的唯一约束是 `uk_sys_role_tenant_key (tenant_id, role_key)`
//!    —— 同名角色在**每个租户**都合法。sea-orm 的 `.one()` 走 `LIMIT 1`，多行不报错，
//!    于是 A 租户的单据会把 B 租户的同名角色成员解析成**自己的审批人**：
//!    跨租户投递待办（不是显示问题，是把别人的用户名下塞进本租户的审批流）。
//! 2. `operator_roles`（单据管理视图 data_scope 解析）手写「`sys_user_role` → `sys_role`」
//!    两跳，不滤 `del_flag`/`status`；而 `sys_dept`/`sys_user`/`sys_role` 各面走的是
//!    `SysRoleRepository::find_by_user_id`（含两道过滤）。⇒ 一个**已停用/已软删**的
//!    `data_scope='1'` 角色，在审批授权面早已失效，却仍把单据可见范围放开成"全部"。
//!
//! 本模块在**真实隔离库**上判四件事，每条都配方向相反的对照组（否则"永远解析不出人"
//! 也满足"看不到他租"）：
//! - 同名角色跨租户：按 A 租解析只得 A 租成员、按 B 租解析只得 B 租成员；
//! - 租户取不到 ⇒ `Role` 策略显式报错（不回退成"不限租户"），而 `User` 策略照常解析；
//! - 停用 / 软删角色不得作为审批人来源，同角色改回启用后照常解析；
//! - `resolve_doc_scope` 与授权面同口径：停用/软删的 scope=1 角色 ⇒ 降级为"仅本人"，
//!   改回启用后恢复"全部"（证明收窄来自过滤而不是缓存）。
//!
//! 命名空间：租户 9030/9040、部门 9300、user_id/role_id 94xx（避开种子 tid=0 与其它模块）。

use sea_orm::{ActiveModelTrait, DatabaseConnection, EntityTrait, Set};

use super::TestContext;
use crate::entity::{sys_role, sys_user, sys_user_role};
use crate::repository::flow_demo_doc::FlowDocScope;
use crate::service::sys_flow_service::{
    ApproverPolicy, NodeSpec, Quorum, full_actions_vec, resolve_node_assignees,
};

const TID_A: i64 = 9030;
const TID_B: i64 = 9040;
const DEPT_A: i64 = 9300;

/// 直插一个启用、未删除的租户（b656 起超时扫描按 active_tenant_ids 收窄，
/// 租户行缺失/停用会被视为非 Active，测试必须先落真实租户事实）。
async fn insert_tenant(db: &DatabaseConnection, id: i64) {
    crate::entity::sys_tenant::ActiveModel {
        tenant_id: Set(id),
        tenant_code: Set(format!("it_b152_{id}")),
        tenant_name: Set(format!("IT-B152-{id}")),
        status: Set(Some("0".to_string())),
        del_flag: Set(Some("0".to_string())),
        ..Default::default()
    }
    .insert(db)
    .await
    .expect("插入 sys_tenant 失败");
}

/// 直插一个启用、未删除、归属指定租户的用户。
async fn insert_user(db: &DatabaseConnection, id: i64, tid: i64, dept: Option<i64>) {
    sys_user::ActiveModel {
        user_id: Set(id),
        user_name: Set(format!("it_b152_{id}")),
        nick_name: Set(format!("IT-B152-{id}")),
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

/// 直插一个角色（指定租户 / data_scope / 启用态 / 删除位）。
#[allow(clippy::too_many_arguments)]
async fn insert_role(
    db: &DatabaseConnection,
    id: i64,
    tid: i64,
    key: &str,
    scope: &str,
    status: &str,
    del_flag: &str,
) {
    sys_role::ActiveModel {
        role_id: Set(id),
        role_name: Set(format!("it_b152_role_{id}")),
        role_key: Set(key.to_string()),
        role_sort: Set(0),
        data_scope: Set(Some(scope.to_string())),
        status: Set(status.to_string()),
        del_flag: Set(Some(del_flag.to_string())),
        tenant_id: Set(tid),
        ..Default::default()
    }
    .insert(db)
    .await
    .expect("插入 sys_role 失败");
}

/// 绑定用户 ↔ 角色。
async fn bind_role(db: &DatabaseConnection, user_id: i64, role_id: i64) {
    sys_user_role::ActiveModel {
        user_id: Set(user_id),
        role_id: Set(role_id),
        ..Default::default()
    }
    .insert(db)
    .await
    .expect("插入 sys_user_role 失败");
}

/// 改角色状态列（证明"收窄来自过滤本身"而不是造数造不出来）。
async fn set_role_status(db: &DatabaseConnection, id: i64, status: &str) {
    let am = sys_role::ActiveModel {
        role_id: Set(id),
        status: Set(status.to_string()),
        ..Default::default()
    };
    am.update(db).await.expect("更新 sys_role.status 失败");
}

/// 改角色删除位。
async fn set_role_del(db: &DatabaseConnection, id: i64, del_flag: &str) {
    let am = sys_role::ActiveModel {
        role_id: Set(id),
        del_flag: Set(Some(del_flag.to_string())),
        ..Default::default()
    };
    am.update(db).await.expect("更新 sys_role.del_flag 失败");
}

/// 单策略审批节点（`Role{role_key}` 或调用方给别的策略）。
fn role_node(role_key: &str) -> NodeSpec {
    NodeSpec {
        node_seq: 1,
        node_name: "b152-审批".to_string(),
        policies: vec![ApproverPolicy::Role {
            role_key: role_key.to_string(),
        }],
        quorum: Quorum::Any,
        or_sign: false,
        policy_weights: Vec::new(),
        actions: full_actions_vec(),
    }
}

/// 单策略「指定用户」节点（用于证明租户缺失只影响 `Role` 分支）。
fn user_node(user_id: i64) -> NodeSpec {
    NodeSpec {
        node_seq: 1,
        node_name: "b152-指派".to_string(),
        policies: vec![ApproverPolicy::User { user_id }],
        quorum: Quorum::Any,
        or_sign: false,
        policy_weights: Vec::new(),
        actions: full_actions_vec(),
    }
}

/// ① 同名角色跨租户：按哪个租户解析就只得那个租户的成员，两个方向都必须成立。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn it_role_policy_never_resolves_another_tenant_role() {
    let ctx = TestContext::new().await;
    let db = &ctx.state.db;
    const KEY: &str = "it_b152_finance";

    // 申请人（A 租，无角色，避免自审剔除干扰成员集合）
    insert_user(db, 9401, TID_A, Some(DEPT_A)).await;
    // A 租：同名角色 + 成员 9402
    insert_role(db, 9451, TID_A, KEY, "3", "0", "0").await;
    insert_user(db, 9402, TID_A, Some(DEPT_A)).await;
    bind_role(db, 9402, 9451).await;
    // B 租：**同 role_key** 的另一枚角色 + 成员 9403
    insert_role(db, 9452, TID_B, KEY, "3", "0", "0").await;
    insert_user(db, 9403, TID_B, Some(DEPT_A)).await;
    bind_role(db, 9403, 9452).await;

    let a = resolve_node_assignees(db, &role_node(KEY), 9401, Some(DEPT_A), Some(TID_A))
        .await
        .expect("A 租解析失败");
    assert_eq!(
        a,
        vec![9402],
        "按 A 租解析必须只得到 A 租成员（他租成员不得入列）"
    );

    // 对照组：把申请人换成 B 租身份，同 key 必须解析出 B 租成员 ——
    // 证明收窄是"按租户选行"，不是"这一支永远解析不出人"。
    insert_user(db, 9404, TID_B, Some(DEPT_A)).await;
    let b = resolve_node_assignees(db, &role_node(KEY), 9404, Some(DEPT_A), Some(TID_B))
        .await
        .expect("B 租解析失败");
    assert_eq!(b, vec![9403], "按 B 租解析必须只得到 B 租成员");
}

/// ② 租户取不到 ⇒ `Role` 策略显式报错；`User` 策略不受影响（对照组，防"一刀切禁用"）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn it_role_policy_fails_closed_when_tenant_is_unknown() {
    let ctx = TestContext::new().await;
    let db = &ctx.state.db;
    const KEY: &str = "it_b152_unknown_tid";

    insert_user(db, 9411, TID_A, Some(DEPT_A)).await;
    insert_role(db, 9461, TID_A, KEY, "3", "0", "0").await;
    insert_user(db, 9412, TID_A, Some(DEPT_A)).await;
    bind_role(db, 9412, 9461).await;

    let err = resolve_node_assignees(db, &role_node(KEY), 9411, Some(DEPT_A), None)
        .await
        .expect_err("租户未知时不得静默按「不限租户」解析");
    let msg = format!("{err:?}");
    assert!(
        msg.contains("error.flow.tenant_missing") || msg.contains("无法确定提交人所属租户"),
        "报错必须是租户未知的具体原因，实际: {msg}"
    );

    // 对照组：同一次调用里给上租户 ⇒ 必须解析成功（证明失败的是"未知"而不是"这个策略"）
    let ok = resolve_node_assignees(db, &role_node(KEY), 9411, Some(DEPT_A), Some(TID_A))
        .await
        .expect("带租户时必须照常解析");
    assert_eq!(ok, vec![9412]);

    // 对照组 2：`User` 策略不需要租户上下文，租户缺失也必须照常解析
    let by_user = resolve_node_assignees(db, &user_node(9412), 9411, Some(DEPT_A), None)
        .await
        .expect("User 策略不应因租户未知而被拒");
    assert_eq!(
        by_user,
        vec![9412],
        "只有 Role 分支需要租户，别误伤指派型策略"
    );
}

/// ③ 停用 / 软删角色不得作为审批人来源；改回启用后必须照常解析（可逆对照）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn it_disabled_or_deleted_role_is_not_an_approver_source() {
    let ctx = TestContext::new().await;
    let db = &ctx.state.db;
    const KEY: &str = "it_b152_disabled_role";

    insert_user(db, 9421, TID_A, Some(DEPT_A)).await;
    insert_role(db, 9471, TID_A, KEY, "3", "0", "0").await;
    insert_user(db, 9422, TID_A, Some(DEPT_A)).await;
    bind_role(db, 9422, 9471).await;

    // 停用 ⇒ 与授权面同口径（P0-43：角色禁用后其权限不再生效）
    set_role_status(db, 9471, "1").await;
    let e1 = resolve_node_assignees(db, &role_node(KEY), 9421, Some(DEPT_A), Some(TID_A))
        .await
        .expect_err("停用角色不得再被解析成审批人来源");
    assert!(
        format!("{e1:?}").contains("role_not_found")
            || format!("{e1:?}").contains("审批角色不存在"),
        "报错应是角色不可用，实际: {e1:?}"
    );
    set_role_status(db, 9471, "0").await;
    let back = resolve_node_assignees(db, &role_node(KEY), 9421, Some(DEPT_A), Some(TID_A))
        .await
        .expect("改回启用后必须照常解析");
    assert_eq!(back, vec![9422], "失败必须来自状态过滤本身");

    // 软删 ⇒ 同样不可用（回收站里的角色不该继续派发待办）
    set_role_del(db, 9471, "2").await;
    let e2 = resolve_node_assignees(db, &role_node(KEY), 9421, Some(DEPT_A), Some(TID_A))
        .await
        .expect_err("软删角色不得再被解析成审批人来源");
    assert!(
        format!("{e2:?}").contains("role_not_found")
            || format!("{e2:?}").contains("审批角色不存在"),
        "报错应是角色不可用，实际: {e2:?}"
    );
}

/// ④ data_scope 与授权面同口径：停用/软删的 scope=1 角色不得把单据视图放开成"全部"。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn it_doc_scope_excludes_disabled_and_deleted_roles() {
    let ctx = TestContext::new().await;
    let db = &ctx.state.db;

    // 操作者：9431（A 租，非超管）；角色 scope=1（全部数据）
    insert_user(db, 9431, TID_A, Some(DEPT_A)).await;
    insert_role(db, 9481, TID_A, "it_b152_all", "1", "0", "0").await;
    bind_role(db, 9431, 9481).await;

    let svc = &ctx.state.flow_service;
    let all = svc
        .resolve_doc_scope(9431)
        .await
        .expect("resolve_doc_scope 失败");
    assert_eq!(
        all,
        FlowDocScope::All,
        "启用的 scope=1 角色应放开全量（对照组），实际: {all:?}"
    );

    // 停用 ⇒ 该角色的授权面已失效，可见范围必须跟着收窄（此前"仅本人"缺失正是本批缺陷）
    set_role_status(db, 9481, "1").await;
    let narrowed = svc.resolve_doc_scope(9431).await.expect("停用后解析失败");
    assert_eq!(
        narrowed,
        FlowDocScope::Applicant(9431),
        "停用角色不得继续决定可见范围（收窄必须来自过滤，不是缓存）"
    );

    // 改回启用 ⇒ 恢复全量（可逆对照，排除"第二次调用恒定降级"这类假修复）
    set_role_status(db, 9481, "0").await;
    let restored = svc.resolve_doc_scope(9431).await.expect("恢复后解析失败");
    assert!(
        matches!(restored, FlowDocScope::All),
        "改回启用后应恢复全量，实际: {restored:?}"
    );

    // 软删 ⇒ 同样收窄
    set_role_del(db, 9481, "2").await;
    let after_delete = svc.resolve_doc_scope(9431).await.expect("软删后解析失败");
    assert_eq!(
        after_delete,
        FlowDocScope::Applicant(9431),
        "软删角色（回收站中的历史角色）不得把视图放开成全部"
    );
}

/// ⑤（b153 项 1 的第三条读侧，收台账 b152 N-152-C）：**脏 `sys_user_role`**（A 租角色 ↔ B 租用户）
/// 不得被解析成审批人，且"成员全是脏的"必须**响亮拒绝**而不是回一个空列表。
///
/// 立项理由不是"少一个审批人"这种小事：`resolve_policy` 上面只把**角色**按单据租户收窄，
/// 成员用户此前不判租户。而脏关联是**可造的**——写侧 `tenant_allowed` 对平台操作者（tid=0）
/// 恒放行。不拦的结局是**单据永久卡死**：B 租用户看不到 A 租待办（待办列表按操作者租户过滤），
/// A 租提交方却收到 200，于是这一次审批永远不会发生。**沉默的卡死比一次 400 坏得多**，
/// 所以两条断言方向分别是"排除他租成员"与"一个都不剩时必须报错"。
///
/// 对照组（前言 ⑭：只判"闸门生效"的判据可以同时被"这个入口永远解析不出人"满足）：
/// 同租成员必须**照常**入列，否则"排除了 9423"什么都证明不了。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn it_dirty_member_from_another_tenant_is_not_an_approver() {
    let ctx = TestContext::new().await;
    let db = &ctx.state.db;
    const KEY: &str = "it_b152_dirty_member";
    const KEY_DIRTY_ONLY: &str = "it_b152_dirty_only";

    // 申请人（A 租，不带角色 ⇒ 不会被自审剔除干扰成员集合）
    insert_user(db, 9421, TID_A, Some(DEPT_A)).await;
    // A 租角色 9471：一名同租成员（对照组）+ 一名**他租**成员（脏关联）
    insert_role(db, 9471, TID_A, KEY, "3", "0", "0").await;
    insert_user(db, 9422, TID_A, Some(DEPT_A)).await;
    bind_role(db, 9422, 9471).await;
    insert_user(db, 9423, TID_B, Some(DEPT_A)).await;
    bind_role(db, 9423, 9471).await; // ← 脏关联：A 租角色挂了 B 租用户

    let got = resolve_node_assignees(db, &role_node(KEY), 9421, Some(DEPT_A), Some(TID_A))
        .await
        .expect("含脏成员的节点必须仍能解析（同租成员可用）");
    assert_eq!(
        got,
        vec![9422],
        "他租成员必须被排除、同租成员必须保留（两条同时成立才说明判的是租户而不是别的）"
    );

    // 全员皆脏 ⇒ 必须响亮拒绝：回 Ok(vec![]) 会被上层当成"解析出人"，
    // 而实际没有任何人能审 ⇒ 正是本条要消除的静默卡死。
    insert_role(db, 9472, TID_A, KEY_DIRTY_ONLY, "3", "0", "0").await;
    bind_role(db, 9423, 9472).await;
    let err = resolve_node_assignees(
        db,
        &role_node(KEY_DIRTY_ONLY),
        9421,
        Some(DEPT_A),
        Some(TID_A),
    )
    .await
    .expect_err("角色成员全是脏关联时必须拒绝，不得静默放行");
    let msg = format!("{err:?}");
    assert!(
        msg.contains("审批角色下无可用用户") || msg.contains("role_no_active_user"),
        "报错必须是「该角色下无可用审批人」的具体原因，实际: {msg}"
    );

    // 对照组二：把那名 B 租用户换成**同租**绑定 ⇒ 同一个角色必须解析出他
    // （证明上一条的拒绝来自租户不一致，而不是"这个角色查不出人"）。
    insert_user(db, 9424, TID_A, Some(DEPT_A)).await;
    bind_role(db, 9424, 9472).await;
    let ok = resolve_node_assignees(
        db,
        &role_node(KEY_DIRTY_ONLY),
        9421,
        Some(DEPT_A),
        Some(TID_A),
    )
    .await
    .expect("补上同租成员后必须解析成功");
    assert_eq!(
        ok,
        vec![9424],
        "同租成员必须入列（否则「全员皆脏 ⇒ 拒绝」那条断言是假绿）"
    );
}

// ---------- b272：离岗自动转办（W-4）与升级提醒（W-7）的候选同租校验 ----------

/// 直插部门行（`resolve_reassign_target` / `resolve_escalation_target` 会 `find_by_id`
/// 部门行 ⇒ 必须真实存在；`leader_user_id` 即"脏主管"注入点）。
async fn insert_dept(db: &DatabaseConnection, id: i64, tid: i64, leader: Option<i64>) {
    crate::entity::sys_dept::ActiveModel {
        dept_id: Set(id),
        dept_name: Set(format!("it_b272_dept_{id}")),
        tenant_id: Set(tid),
        leader_user_id: Set(leader),
        status: Set(Some("0".to_string())),
        del_flag: Set(Some("0".to_string())),
        ..Default::default()
    }
    .insert(db)
    .await
    .expect("插入 sys_dept 失败");
}

/// 直插一条 **pending** 审批待办（`handle_user_disabled` / `scan_timeouts_with_redis`
/// 的输入面；biz_id 指定以便同用例多任务不撞 `uk_flow_task_tenant_biz`）。
async fn insert_pending_task(
    db: &DatabaseConnection,
    tid: i64,
    biz_id: i64,
    assignee: i64,
    applicant: i64,
    overdue: bool,
) -> i64 {
    use crate::service::sys_flow_service::biz_type;
    let now = crate::common::datetime::now_naive();
    let am = crate::entity::sys_flow_task::ActiveModel {
        biz_type: Set(biz_type::DEMO_DOC.to_string()),
        biz_id: Set(biz_id),
        round_no: Set(1),
        node_seq: Set(1),
        node_name: Set(Some("b272-跨租边界节点".to_string())),
        assignee_id: Set(assignee),
        task_type: Set("single".to_string()),
        status: Set("pending".to_string()),
        title: Set(Some("b272 跨租边界单据".to_string())),
        applicant_id: Set(applicant),
        applicant_name: Set(Some("IT-B272-申请人".to_string())),
        tenant_id: Set(tid),
        create_time: Set(Some(now)),
        due_at: Set(if overdue {
            Some(now - chrono::Duration::hours(1))
        } else {
            None
        }),
        ..Default::default()
    };
    am.insert(db)
        .await
        .expect("插入 sys_flow_task 失败")
        .task_id
}

/// 按主键取待办行（断言 assignee 用）。
async fn task_by_id(db: &DatabaseConnection, task_id: i64) -> crate::entity::sys_flow_task::Model {
    use sea_orm::EntityTrait;
    crate::entity::sys_flow_task::Entity::find_by_id(task_id)
        .one(db)
        .await
        .expect("查询 sys_flow_task 失败")
        .expect("任务应存在")
}

/// ⑥（b272）：**离岗自动转办**的候选必须按任务租户校验——脏部门主管（A 租部门的
/// `leader_user_id` 指到 B 租用户，平台代管可造）不得成为改派目标；被跳过后必须落到
/// W-4 §7.6 明文设计的 admin 回退（平台接手保底），而不是让待办转到"对方看不到"的
/// 他租用户手上（跨租改派 ⇒ 审批链静默卡死，与 b270 修掉的手工转办/委派/加签逐字同形）。
///
/// 对照组（防"永远转 admin"假绿）：同一把刀换成**同租**主管后，转办目标必须是
/// 那名主管本人——证明跨租分支走的是回退、同租分支走的是主管。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn it_dirty_dept_leader_is_not_an_auto_reassign_target() {
    let ctx = TestContext::new().await;
    let db = &ctx.state.db;

    insert_dept(db, DEPT_A, TID_A, None).await;
    // 场景 1：跨租脏主管
    insert_user(db, 9441, TID_A, Some(DEPT_A)).await; // 离岗用户（A 租待办持有人）
    insert_user(db, 9442, TID_B, Some(DEPT_A)).await; // ← 脏主管：B 租用户
    insert_user(db, 9443, TID_A, Some(DEPT_A)).await; // 申请人
    crate::entity::sys_dept::Entity::update(crate::entity::sys_dept::ActiveModel {
        dept_id: Set(DEPT_A),
        leader_user_id: Set(Some(9442)),
        ..Default::default()
    })
    .exec(db)
    .await
    .expect("注入脏主管失败");

    let task1 = insert_pending_task(db, TID_A, 1, 9441, 9443, false).await;
    let done = ctx
        .state
        .flow_service
        .handle_user_disabled(9441)
        .await
        .expect("离岗自动转办不应报错");
    assert_eq!(done.len(), 1, "跨租主管被跳过后应转给 admin 回退：{done:?}");
    assert_eq!(
        done[0].to_user_id,
        crate::common::constants::SUPER_ADMIN_USER_ID,
        "改派目标必须是 admin（平台接手保底），不得是跨租主管：{done:?}"
    );
    let t1 = task_by_id(db, task1).await;
    assert_eq!(
        t1.assignee_id,
        crate::common::constants::SUPER_ADMIN_USER_ID,
        "待办持有人应已换到 admin"
    );

    // 场景 2（对照组）：同租主管 ⇒ 正常转给主管本人，不落 admin
    insert_user(db, 9444, TID_A, Some(DEPT_A)).await; // 离岗用户 2
    insert_user(db, 9445, TID_A, Some(DEPT_A)).await; // 同租主管
    crate::entity::sys_dept::Entity::update(crate::entity::sys_dept::ActiveModel {
        dept_id: Set(DEPT_A),
        leader_user_id: Set(Some(9445)),
        ..Default::default()
    })
    .exec(db)
    .await
    .expect("换成同租主管失败");
    let task2 = insert_pending_task(db, TID_A, 2, 9444, 9443, false).await;
    let done2 = ctx
        .state
        .flow_service
        .handle_user_disabled(9444)
        .await
        .expect("离岗自动转办不应报错");
    assert_eq!(done2.len(), 1, "同租主管可用时必须转给他：{done2:?}");
    assert_eq!(
        done2[0].to_user_id, 9445,
        "同租主管必须优先于 admin 回退（证明场景 1 的 admin 来自跨租判据）"
    );
    let t2 = task_by_id(db, task2).await;
    assert_eq!(t2.assignee_id, 9445, "待办应转给同租主管本人");
}

/// ⑦（b272）：**升级提醒（W-7）**的候选同样必须按任务租户校验——升级会把任务标题
/// 推给目标，跨租申请人部门主管（脏数据可造）= 跨租泄漏任务信息；必须跳过并回退
/// admin（与 ⑥ 同一豁免口径）。
///
/// 对照组：二轮升级的 `notify` 里 admin 必须出现（证明提醒链路活着、只是候选被换），
/// 跨租主管不得出现在任何通知里。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn it_dirty_dept_leader_is_not_an_escalation_target() {
    let ctx = TestContext::new().await;
    let db = &ctx.state.db;

    insert_tenant(db, TID_A).await;
    insert_tenant(db, TID_B).await;
    insert_dept(db, DEPT_A, TID_A, None).await;
    insert_user(db, 9451, TID_A, Some(DEPT_A)).await; // 待办持有人
    insert_user(db, 9452, TID_A, Some(DEPT_A)).await; // 申请人（主管取**他**的部门）
    insert_user(db, 9453, TID_B, Some(DEPT_A)).await; // ← 跨租脏主管
    crate::entity::sys_dept::Entity::update(crate::entity::sys_dept::ActiveModel {
        dept_id: Set(DEPT_A),
        leader_user_id: Set(Some(9453)),
        ..Default::default()
    })
    .exec(db)
    .await
    .expect("注入跨租主管失败");

    let task1 = insert_pending_task(db, TID_A, 3, 9451, 9452, true).await;

    // 首轮：首次提醒待办持有人（due_at 已过期；escalate 因 last_reminded_at 为空不触发）
    let first = ctx
        .state
        .flow_service
        .scan_timeouts_with_redis(ctx.state.store.clone(), 200)
        .await
        .expect("扫描失败");
    assert_eq!(first.reminded, 1, "首次应提醒待办持有人");
    assert_eq!(first.escalated, 0, "未首提完成不应升级");

    // 快进：把 last_reminded_at 拨回 4 天前（> 默认升级周期 3 天）
    use sea_orm::{EntityTrait, Set};
    let am = crate::entity::sys_flow_task::ActiveModel {
        task_id: Set(task1),
        last_reminded_at: Set(Some(
            crate::common::datetime::now_naive() - chrono::Duration::days(4),
        )),
        ..Default::default()
    };
    crate::entity::sys_flow_task::Entity::update(am)
        .exec(db)
        .await
        .expect("回拨 last_reminded_at 失败");

    // 二轮：升级 → 跨租主管必须被跳过，通知落在 admin 回退上
    let second = ctx
        .state
        .flow_service
        .scan_timeouts_with_redis(ctx.state.store.clone(), 200)
        .await
        .expect("扫描失败");
    assert_eq!(second.escalated, 1, "首提超 N 天应升级（链路活着）");
    assert!(
        second
            .notify
            .iter()
            .any(|(uid, _)| *uid == crate::common::constants::SUPER_ADMIN_USER_ID),
        "跨租主管被跳过后应通知 admin 回退，实际: {:?}",
        second.notify
    );
    assert!(
        second.notify.iter().all(|(uid, _)| *uid != 9453),
        "跨租主管不得收到任何任务通知（泄漏任务标题），实际: {:?}",
        second.notify
    );
}

/// 直插一条指定节点/类型/状态的待办（b284：冲突收敛用例需要同节点第二行）。
#[allow(clippy::too_many_arguments)]
async fn insert_task_row(
    db: &DatabaseConnection,
    tid: i64,
    biz_id: i64,
    node_seq: i32,
    assignee: i64,
    applicant: i64,
    task_type: &str,
    status: &str,
) -> i64 {
    let now = crate::common::datetime::now_naive();
    crate::entity::sys_flow_task::ActiveModel {
        biz_type: Set(crate::service::sys_flow_service::biz_type::DEMO_DOC.to_string()),
        biz_id: Set(biz_id),
        round_no: Set(1),
        node_seq: Set(node_seq),
        node_name: Set(Some("b284-冲突收敛节点".to_string())),
        assignee_id: Set(assignee),
        task_type: Set(task_type.to_string()),
        status: Set(status.to_string()),
        title: Set(Some("b284 冲突收敛单据".to_string())),
        applicant_id: Set(applicant),
        applicant_name: Set(Some("IT-B284-申请人".to_string())),
        tenant_id: Set(tid),
        create_time: Set(Some(now)),
        ..Default::default()
    }
    .insert(db)
    .await
    .expect("插入 sys_flow_task 失败")
    .task_id
}

/// W2 回归锁（b284）：离岗自动转办遇到"目标已是同节点审批人"不得整批报错
///
/// 原实现直接 UPDATE assignee，撞 `uk_flow_task_tenant_biz` 后 `?` 中断整批：
/// 该行及之后所有待办都留在已停用用户名下（无法登录、他人又不是 assignee），
/// 单据永久卡死。修复后：冲突行按减签语义取消并重聚合，其余待办照常转办，
/// 整批仍是**一个事务**（要么全成、要么全回滚）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn it_auto_reassign_conflict_cancels_row_instead_of_aborting_batch() {
    use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};

    let ctx = TestContext::new().await;
    let db = &ctx.state.db;

    insert_dept(db, DEPT_A, TID_A, Some(9555)).await; // 同租主管 = 转办目标
    insert_user(db, 9551, TID_A, Some(DEPT_A)).await; // 离岗用户
    insert_user(db, 9555, TID_A, Some(DEPT_A)).await; // 主管（目标）
    insert_user(db, 9552, TID_A, Some(DEPT_A)).await; // 申请人

    // 单据 9101：会签节点两行——离岗用户 pending，目标主管 pending（占位 ⇒ 改派必撞唯一键）
    let conflict = insert_task_row(db, TID_A, 9101, 1, 9551, 9552, "countersign", "pending").await;
    let _occupied = insert_task_row(db, TID_A, 9101, 1, 9555, 9552, "countersign", "pending").await;
    // 单据 9102：普通可转办待办（证明批量里"可转的照转"，不是整批放弃）
    let transferable = insert_task_row(db, TID_A, 9102, 1, 9551, 9552, "single", "pending").await;

    let done = ctx
        .state
        .flow_service
        .handle_user_disabled(9551)
        .await
        .expect("冲突行必须被收敛，不得让整批转办报错");
    assert_eq!(done.len(), 1, "只有可转办的那条应计入结果：{done:?}");
    assert_eq!(done[0].task_id, transferable);

    // 冲突行：cancelled（不再挂在离岗用户名下阻塞节点），并有 countersign_del 流水
    let row = task_by_id(db, conflict).await;
    assert_eq!(
        row.status, "cancelled",
        "冲突行必须按减签语义取消，实际: {row:?}"
    );
    // 可转行：目标主管
    assert_eq!(task_by_id(db, transferable).await.assignee_id, 9555);

    let log = db
        .query_one_raw(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "SELECT from_status, to_status FROM sys_flow_log \
             WHERE biz_type = 'demo_doc' AND biz_id = 9101 AND action = 'countersign_del'",
            vec![],
        ))
        .await
        .expect("查流水失败")
        .expect("冲突行必须留下减签流水（否则取消无审计）");
    assert_eq!(log.try_get::<String>("", "from_status").unwrap(), "pending");
    assert_eq!(log.try_get::<String>("", "to_status").unwrap(), "cancelled");
}
