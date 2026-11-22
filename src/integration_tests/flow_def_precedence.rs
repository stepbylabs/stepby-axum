// stepby-axum/src/integration_tests/flow_def_precedence.rs
//! b271：**平台图与租户图同 `flow_code` 并存**时的解析优先级。
//!
//! 改造前 `submit_graph` 用一条 `tenant_id IN (0, tid)` + `.one()` 取"已发布版本"：
//! `.one()` 是 `LIMIT 1` 且**没有 ORDER BY**，两行并存时取哪条由数据库扫描顺序决定。
//! 后果不是"少一个字段"：租户可能被静默绑到平台种子图（节点名/审批策略与租户配置不符），
//! 或者平台租户误用租户图；同一份代码在不同机器/不同索引统计下行为还可能不同。
//!
//! 现行口径：**本租户图覆盖平台图**（与 `sys_config` 生效视图同一语义）。
//! 本模块判三件事，两个方向互为对照：
//! - 同 code 两图并存 ⇒ 租户提交绑**租户图**；
//! - 只有平台图 ⇒ 租户提交回落**平台图**（防"永远优先租户"把平台图变成不可用）；
//! - 平台租户提交 ⇒ 仍绑平台图（不被租户图串台）。
//!
//! 命名空间：租户 9090 / 用户 979x / 流程码 `it_b271_*`。

use sea_orm::{ActiveModelTrait, ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter, Set};

use super::TestContext;
use crate::entity::{flow_definition, sys_role, sys_user, sys_user_role};
use crate::service::sys_flow_service::FlowGraphSubmitDto;

const TID_A: i64 = 9090;

async fn insert_user(db: &DatabaseConnection, id: i64, tid: i64) {
    sys_user::ActiveModel {
        user_id: Set(id),
        user_name: Set(format!("it_b271_{id}")),
        nick_name: Set(format!("IT-B271-{id}")),
        tenant_id: Set(tid),
        status: Set(Some("0".to_string())),
        del_flag: Set(Some("0".to_string())),
        ..Default::default()
    }
    .insert(db)
    .await
    .expect("插入 sys_user 失败");
}

/// 租户内建一个 `role_key='admin'` 的角色并绑定一名同租成员（审批人来源）。
async fn insert_tenant_admin_role(db: &DatabaseConnection, role_id: i64, user_id: i64) {
    sys_role::ActiveModel {
        role_id: Set(role_id),
        role_name: Set("it_b271_admin".to_string()),
        role_key: Set("admin".to_string()),
        role_sort: Set(0),
        data_scope: Set(Some("1".to_string())),
        status: Set("0".to_string()),
        del_flag: Set(Some("0".to_string())),
        tenant_id: Set(TID_A),
        ..Default::default()
    }
    .insert(db)
    .await
    .expect("插入 sys_role 失败");
    sys_user_role::ActiveModel {
        user_id: Set(user_id),
        role_id: Set(role_id),
        ..Default::default()
    }
    .insert(db)
    .await
    .expect("插入 sys_user_role 失败");
}

/// 单审批节点图；`node_name` 是断言用的"身份标记"。
fn graph_json(node_name: &str) -> String {
    serde_json::json!({
        "nodes": [
            {"id": "s", "type": "start", "name": "开始"},
            {"id": "a1", "type": "approve", "name": node_name, "assignees": ["role:admin"], "quorum": "any"},
            {"id": "e", "type": "end", "name": "结束"}
        ],
        "edges": [
            {"from": "s", "to": "a1"},
            {"from": "a1", "to": "e"}
        ]
    })
    .to_string()
}

async fn insert_def(db: &DatabaseConnection, flow_id: i64, tid: i64, code: &str, node_name: &str) {
    let now = crate::common::datetime::now_naive();
    flow_definition::ActiveModel {
        flow_id: Set(flow_id),
        tenant_id: Set(tid),
        flow_code: Set(code.to_string()),
        flow_name: Set(format!("{code}-{tid}")),
        graph_json: Set(graph_json(node_name)),
        version: Set(1),
        is_latest: Set("1".to_string()),
        status: Set("1".to_string()),
        del_flag: Set(Some("0".to_string())),
        create_time: Set(Some(now)),
        update_time: Set(Some(now)),
        ..Default::default()
    }
    .insert(db)
    .await
    .expect("插入 flow_definition 失败");
}

fn submit_dto(code: &str, title: &str) -> FlowGraphSubmitDto {
    FlowGraphSubmitDto {
        flow_code: code.to_string(),
        title: title.to_string(),
        fields: serde_json::json!({}),
    }
}

/// 提交后取该单据当前轮的审批节点名（图定义的身份标记）。
async fn first_task_node_name(ctx: &TestContext, doc_id: i64) -> String {
    use crate::entity::sys_flow_task;
    sys_flow_task::Entity::find()
        .filter(sys_flow_task::Column::BizId.eq(doc_id))
        .filter(sys_flow_task::Column::Status.eq("pending"))
        .one(&ctx.state.db)
        .await
        .expect("查询 sys_flow_task 失败")
        .expect("提交后必须存在 pending 待办")
        .node_name
        .unwrap_or_default()
}

/// ① 同 code 平台图 + 租户图并存 ⇒ 租户提交必须绑租户图（反向对照：平台租户仍绑平台图）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn it_tenant_graph_overrides_platform_graph_with_same_code() {
    let ctx = TestContext::new().await;
    let db = &ctx.state.db;
    const CODE: &str = "it_b271_dup";

    insert_user(db, 9791, TID_A).await; // 租户申请人
    insert_user(db, 9792, TID_A).await; // 租户审批人
    insert_tenant_admin_role(db, 9771, 9792).await;
    insert_def(db, 9_710_001, 0, CODE, "平台审批").await;
    insert_def(db, 9_710_002, TID_A, CODE, "租户审批").await;

    let tenant = ctx
        .state
        .flow_service
        .submit_graph(9791, "b271 租户申请人", submit_dto(CODE, "租户单据"))
        .await
        .expect("租户提交失败");
    assert_eq!(tenant.doc.tenant_id, TID_A);
    assert_eq!(
        first_task_node_name(&ctx, tenant.doc.doc_id).await,
        "租户审批",
        "同 code 并存时必须绑租户图（平台图不得抢先生效）"
    );

    // 反向对照：平台租户（uid=1, tid=0）同 code 提交必须仍绑平台图。
    // 平台图的 `role:admin` 指向种子角色（成员含 admin），申请人就是 admin ⇒
    // 自审剔除后为空会 400；故平台侧只断言"不会解析到租户图"，用错误/节点名两种结局都行。
    let platform = ctx
        .state
        .flow_service
        .submit_graph(1, "admin", submit_dto(CODE, "平台单据"))
        .await;
    match platform {
        Ok(out) => assert_eq!(
            first_task_node_name(&ctx, out.doc.doc_id).await,
            "平台审批",
            "平台租户不得被租户图串台"
        ),
        Err(e) => assert!(
            e.message.contains("自审") || e.message.contains("审批人"),
            "平台侧若失败只能是审批人解析（种子角色成员=申请人），实际: {}",
            e.message
        ),
    }
}

/// ② 只有平台图时，租户提交必须回落平台图（防"永远优先租户"把平台图变成不可用）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn it_tenant_submit_falls_back_to_platform_graph() {
    let ctx = TestContext::new().await;
    let db = &ctx.state.db;
    const CODE: &str = "it_b271_platform_only";

    insert_user(db, 9795, TID_A).await;
    insert_user(db, 9796, TID_A).await;
    insert_tenant_admin_role(db, 9772, 9796).await;
    insert_def(db, 9_710_011, 0, CODE, "平台唯一图").await;

    let out = ctx
        .state
        .flow_service
        .submit_graph(9795, "b271 租户申请人", submit_dto(CODE, "回落单据"))
        .await
        .expect("只有平台图时租户提交必须成功（回落平台）");
    assert_eq!(
        first_task_node_name(&ctx, out.doc.doc_id).await,
        "平台唯一图",
        "回落路径必须真的用到平台图"
    );
}
