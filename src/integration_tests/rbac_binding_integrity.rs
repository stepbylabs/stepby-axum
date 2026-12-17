//! b338：RBAC 父子关联 / 数据集引用的**写闸**（父资源删除 ↔ 子关联写入）。
//!
//! 三条缺陷面（同一形状：删除侧的"查 → 删"与写入侧的"查 → 写"不在同一个临界区）：
//! 1. `delete_posts` ↔ `add_user`/`edit_user` 写 `sys_user_post`；
//! 2. `delete_role` / `delete_roles` ↔ `assign_user_roles` / SCIM 组同步 / 字段权限矩阵
//!    写 `sys_user_role`、`sys_role_menu`、`sys_role_field_perm`；
//! 3. `save_dashboard` 的"校验引用 → 写入" ↔ `remove_dataset` 的"扫描引用 → 删除"
//!    （`layout_json` 是 JSON，数据库无法用外键兜底）。
//!
//! 本文件钉两件事：
//! - **行为**：闸被外部持有时，删除/保存必须 429 且**一行都不改**；释放后同一调用成功。
//! - **形状**：每个已登记的写入入口都必须在**任何 DB 访问之前**抢闸（含变异自检，
//!   证明锁不是恒真）。
//!
//! 为什么"预占同一把键"能代表并发：`SharedStore::lock_acquire` 是 SETNX 语义，测试持锁
//! 等价于另一个请求正处在临界区中——这正是缺陷的交错序，只是把时间拉长到可断言。

use super::TestContext;

use crate::common::write_guard::{acquire_rbac_bind, acquire_report_dataset_refs};
use crate::service::report_dataset_service::{DashboardUpsertDto, DatasetUpsertDto};

/// 直插一条岗位（不经过服务：服务入口本身要抢闸，会被本用例的预占挡成 429）
async fn seed_post(ctx: &TestContext, post_id: i64, code: &str) {
    use sea_orm::ConnectionTrait;
    ctx.state
        .db
        .execute_unprepared(&format!(
            "INSERT INTO sys_post (post_id, tenant_id, post_code, post_name, post_sort, del_flag) \
             VALUES ({post_id}, 0, '{code}', 'b338-{code}', 0, '0')"
        ))
        .await
        .expect("插入岗位");
}

async fn seed_role(ctx: &TestContext, role_id: i64, key: &str) {
    use sea_orm::ConnectionTrait;
    ctx.state
        .db
        .execute_unprepared(&format!(
            "INSERT INTO sys_role (role_id, tenant_id, role_name, role_key, role_sort, status, \
             del_flag, create_time) VALUES ({role_id}, 0, 'b338-{key}', '{key}', 0, '0', '0', \
             '2026-11-26 00:00:00')"
        ))
        .await
        .expect("插入角色");
}

async fn role_active(ctx: &TestContext, role_id: i64) -> bool {
    use sea_orm::ConnectionTrait;
    ctx.state
        .db
        .query_one_raw(sea_orm::Statement::from_string(
            ctx.state.db.get_database_backend(),
            format!("SELECT del_flag FROM sys_role WHERE role_id = {role_id}"),
        ))
        .await
        .expect("回查角色")
        .and_then(|r| r.try_get::<String>("", "del_flag").ok())
        .as_deref()
        == Some("0")
}

fn dataset_dto(code: &str) -> DatasetUpsertDto {
    DatasetUpsertDto {
        dataset_id: None,
        dataset_code: code.to_string(),
        dataset_name: format!("b338-{code}"),
        sql_template: "SELECT 1 AS one".to_string(),
        params_schema: None,
        status: None,
        remark: None,
    }
}

fn board_dto(code: &str, dataset_id: i64) -> DashboardUpsertDto {
    DashboardUpsertDto {
        dashboard_id: None,
        dashboard_code: code.to_string(),
        dashboard_name: format!("b338-{code}"),
        layout_json: serde_json::json!({
            "schemaVersion": 2,
            "charts": [{
                "chartId": "c1",
                "chartType": "bar",
                "datasetId": dataset_id,
                "title": "c1",
                "span": 12
            }]
        }),
        status: None,
        remark: None,
    }
}

/// 行为判据①：RBAC 闸被占 ⇒ 岗位删除 429 且岗位仍在；释放后同一调用成功。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_b338_post_delete_refuses_while_rbac_gate_is_held() {
    let ctx = TestContext::new().await;
    seed_post(&ctx, 9_338_001, "b338_post_a").await;

    let mut holder = acquire_rbac_bind(&ctx.state.store)
        .await
        .expect("预占 RBAC 闸");
    let err = ctx
        .state
        .post_service
        .delete_posts(vec![9_338_001], "tester", 0)
        .await
        .expect_err("闸被占用时删除必须拒绝");
    assert_eq!(err.code, 429, "{err:?}");

    use sea_orm::ConnectionTrait;
    let row = ctx
        .state
        .db
        .query_one_raw(sea_orm::Statement::from_string(
            ctx.state.db.get_database_backend(),
            "SELECT del_flag FROM sys_post WHERE post_id = 9338001".to_string(),
        ))
        .await
        .expect("回查岗位")
        .expect("岗位仍存在");
    assert_eq!(
        row.try_get::<String>("", "del_flag").expect("del_flag"),
        "0",
        "429 的语义是'本次一行都没删'，岗位必须仍是活跃态"
    );

    holder.release().await;
    ctx.state
        .post_service
        .delete_posts(vec![9_338_001], "tester", 0)
        .await
        .expect("释放后必须能删");
}

/// 行为判据②：RBAC 闸被占 ⇒ 角色删除 429 且角色仍在；释放后成功。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_b338_role_delete_refuses_while_rbac_gate_is_held() {
    let ctx = TestContext::new().await;
    seed_role(&ctx, 9_338_101, "b338_role_a").await;

    let mut holder = acquire_rbac_bind(&ctx.state.store)
        .await
        .expect("预占 RBAC 闸");
    let err = ctx
        .state
        .role_service
        .delete_role(9_338_101, "tester", 0, None)
        .await
        .expect_err("闸被占用时删除必须拒绝");
    assert_eq!(err.code, 429, "{err:?}");
    assert!(
        role_active(&ctx, 9_338_101).await,
        "429 后角色必须仍是活跃态"
    );

    holder.release().await;
    ctx.state
        .role_service
        .delete_role(9_338_101, "tester", 0, None)
        .await
        .expect("释放后必须能删");
    assert!(!role_active(&ctx, 9_338_101).await, "成功后必须已软删");
}

/// 行为判据③：数据集引用闸被占 ⇒ 大屏保存 429 且一块看板都没落库；释放后成功。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_b338_dashboard_save_refuses_while_dataset_gate_is_held() {
    let ctx = TestContext::new().await;
    let svc = &ctx.state.report_dataset_service;
    let ds = svc
        .add_dataset(dataset_dto("b338_save_ds"), "tester", 0)
        .await
        .expect("建数据集");

    let mut holder = acquire_report_dataset_refs(&ctx.state.store)
        .await
        .expect("预占数据集引用闸");
    let err = svc
        .save_dashboard(board_dto("b338_board_a", ds.dataset_id), "tester", 0)
        .await
        .expect_err("闸被占用时保存必须拒绝");
    assert_eq!(err.code, 429, "{err:?}");

    let (rows, total) = svc
        .get_dashboard_page(Default::default(), 0)
        .await
        .expect("回查看板");
    assert_eq!(total, 0, "429 不得留下任何看板行: {rows:?}");

    holder.release().await;
    svc.save_dashboard(board_dto("b338_board_a", ds.dataset_id), "tester", 0)
        .await
        .expect("释放后必须能保存");
}

/// 行为判据④：数据集引用闸被占 ⇒ 数据集删除 429 且数据集仍活跃；释放后成功。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_b338_dataset_delete_refuses_while_gate_is_held() {
    let ctx = TestContext::new().await;
    let svc = &ctx.state.report_dataset_service;
    let ds = svc
        .add_dataset(dataset_dto("b338_del_ds"), "tester", 0)
        .await
        .expect("建数据集");

    let mut holder = acquire_report_dataset_refs(&ctx.state.store)
        .await
        .expect("预占数据集引用闸");
    let err = svc
        .remove_dataset(vec![ds.dataset_id], "tester", 0)
        .await
        .expect_err("闸被占用时删除必须拒绝");
    assert_eq!(err.code, 429, "{err:?}");
    let page = svc
        .get_dataset_page(Default::default(), 0)
        .await
        .expect("回查");
    assert_eq!(page.1, 1, "429 后数据集必须仍在: {page:?}");

    holder.release().await;
    svc.remove_dataset(vec![ds.dataset_id], "tester", 0)
        .await
        .expect("释放后必须能删");
}

// ==================== 形状锁：每个写入入口都必须先抢闸再碰 DB ====================

/// 从 `sig` 开始截到下一个 `pub async fn` / `async fn` / `fn ` 之前（同文件同缩进的方法边界）。
fn method_body<'a>(src: &'a str, sig: &str) -> &'a str {
    let at = src
        .find(sig)
        .unwrap_or_else(|| panic!("找不到入口 {sig}（改名后必须同步更新形状锁）"));
    let rest = &src[at..];
    let mut end = rest.len();
    for marker in [
        "\n    pub async fn ",
        "\n    async fn ",
        "\n    pub fn ",
        "\n    fn ",
    ] {
        if let Some(i) = rest[2..].find(marker) {
            end = end.min(i + 2);
        }
    }
    &rest[..end]
}

/// 返回违规描述（纯函数，供变异自检喂合成输入）。
///
/// 只对**真正的写锚点**判顺序（各服务的事务调用 / 字段权限的覆盖写），不要求"抢闸早于
/// 任何一次读"：`add_user` 的用户名查重、`edit_role` 的归属加载都在抢闸之前，它们读的
/// 不是本闸保护的父行；把"任意读"也算违规会逼着把闸提前到密码哈希之前，白白拉长
/// 全局临界区（且那种"更早"并不增加正确性）。
fn violations(src: &str, sig: &str, gate_token: &str, write_anchor: &str) -> Vec<String> {
    let mut out = Vec::new();
    let body = method_body(src, sig);
    let Some(gate) = body.find(gate_token) else {
        out.push(format!("{sig} 完全没抢 RBAC/引用闸（缺 `{gate_token}`）"));
        return out;
    };
    if let Some(idx) = body.find(write_anchor)
        && gate > idx
    {
        out.push(format!("{sig} 的写锚点 `{write_anchor}` 排在抢闸之前"));
    }
    out
}

#[test]
fn every_binding_writer_holds_the_gate_before_db_access() {
    let root = env!("CARGO_MANIFEST_DIR");
    // (文件, 入口签名, 抢闸写法, 写锚点)
    let cases: [(&str, &str, &str, &str); 27] = [
        (
            "src/service/sys_user_service.rs",
            "pub async fn add_user(",
            "acquire_rbac_bind",
            "transaction::<",
        ),
        (
            "src/service/sys_user_service.rs",
            "pub async fn edit_user(",
            "acquire_rbac_bind",
            "transaction::<",
        ),
        (
            "src/service/sys_user_service.rs",
            "pub async fn assign_user_roles(",
            "acquire_rbac_bind",
            "transaction::<",
        ),
        (
            "src/service/sys_post_service.rs",
            "pub async fn delete_posts(",
            "acquire_rbac_bind",
            "transaction::<",
        ),
        (
            "src/service/sys_role_service.rs",
            "pub async fn add_role(",
            "acquire_rbac_bind",
            "transaction::<",
        ),
        (
            "src/service/sys_role_service.rs",
            "pub async fn edit_role(",
            "acquire_rbac_bind",
            "transaction::<",
        ),
        (
            "src/service/sys_role_service.rs",
            "pub async fn delete_role(",
            "acquire_rbac_bind",
            "transaction::<",
        ),
        (
            "src/service/sys_role_service.rs",
            "pub async fn delete_roles(",
            "acquire_rbac_bind",
            "transaction::<",
        ),
        (
            "src/service/sys_menu_service.rs",
            "pub async fn delete_menu(",
            "acquire_rbac_bind",
            "transaction::<",
        ),
        (
            "src/service/sys_role_field_perm_service.rs",
            "pub async fn save_matrix(",
            "acquire_rbac_bind",
            "replace_role_fields(",
        ),
        (
            "src/service/scim_group_service.rs",
            "pub async fn create_group(",
            "lock_rbac_bind",
            "transaction::<",
        ),
        (
            "src/service/scim_group_service.rs",
            "pub async fn put_group(",
            "lock_rbac_bind",
            "transaction::<",
        ),
        (
            "src/service/scim_group_service.rs",
            "pub async fn patch_group(",
            "lock_rbac_bind",
            "transaction::<",
        ),
        (
            "src/service/scim_group_service.rs",
            "pub async fn admin_update(",
            "lock_rbac_bind",
            "transaction::<",
        ),
        (
            "src/service/scim_group_service.rs",
            "pub async fn admin_batch_delete(",
            "lock_rbac_bind",
            "transaction::<",
        ),
        // b339：单用户清理改为委托批量实现，真正的写事务在批量入口；锁跟着写入口走。
        // 单条版若去掉委托，jit 会因"没有 transaction"被上面的同名族判据抓到。
        (
            "src/service/scim_group_service.rs",
            "pub async fn cleanup_users_membership(",
            "lock_rbac_bind",
            "transaction::<",
        ),
        // 建租户会创建管理员角色并写 role_menu / user_role；OAuth 自动建号会绑默认角色
        // （且可能幂等创建该角色）。两者都是"给新用户/新角色挂现有父行"的同族写入方。
        (
            "src/service/sys_tenant_service.rs",
            "pub async fn add(",
            "acquire_rbac_bind",
            "transaction::<",
        ),
        (
            "src/service/sys_oauth_service.rs",
            "async fn auto_create_and_bind(",
            "acquire_rbac_bind",
            "transaction::<",
        ),
        // b340：批量授权/取消/数据范围三个入口都写 RBAC 关联行，但此前不在登记表里——
        // 闸门本体已覆盖单条绑定与角色删除，批量版漏网会让"授权返回 200 但从未生效"
        // （写侧造行、读侧 role_grant_is_consistent 丢弃），正是 b338 立闸时要堵的形状。
        (
            "src/service/sys_role_service.rs",
            "pub async fn select_all_auth_users(",
            "acquire_rbac_bind",
            "transaction::<",
        ),
        (
            "src/service/sys_role_service.rs",
            "pub async fn cancel_all_auth_users(",
            "acquire_rbac_bind",
            "transaction::<",
        ),
        (
            "src/service/sys_role_service.rs",
            "pub async fn update_data_scope(",
            "acquire_rbac_bind",
            "transaction::<",
        ),
        // b341：SCIM 单条删组（SCIM DELETE / 管理端删除）此前是唯一不抢闸的写入口——
        // 批量版抢了、create/put/patch 也抢了。teardown 会撤 `source='scim:{gid}'` 的
        // user_role/user_dept，与并发授权写入同域 ⇒ 闸必须跟着这个公共写入口走
        // （两个调用方 delete_group / admin_delete 因此一并覆盖）。
        (
            "src/service/scim_group_service.rs",
            "async fn teardown(",
            "lock_rbac_bind",
            "transaction::<",
        ),
        // b575：部门删除会校验 sys_role_dept 并清理 sys_user_dept — 与用户写入口、
        // 角色数据权限写入口共用 rbac_bind（闸序：dept_tree_key → rbac_bind）。
        (
            "src/service/sys_dept_service.rs",
            "pub async fn delete_dept(",
            "acquire_rbac_bind",
            "transaction::<",
        ),
        // b579：用户删除会物理清理 sys_user_role / sys_user_post / sys_user_dept，
        // 与授权写同域；单删与批量删除都必须在 RBAC 写闸内重读/校验/落库。
        (
            "src/service/sys_user_service.rs",
            "pub async fn delete_user(",
            "acquire_rbac_bind",
            "transaction::<",
        ),
        (
            "src/service/sys_user_service.rs",
            "pub async fn delete_users(",
            "acquire_rbac_bind",
            "transaction::<",
        ),
        (
            "src/service/sys_user_service.rs",
            "pub async fn reset_user_pwd(",
            "acquire_rbac_bind",
            "transaction::<",
        ),
        (
            "src/service/sys_user_service.rs",
            "pub async fn update_user_status(",
            "acquire_rbac_bind",
            "transaction::<",
        ),
    ];

    let mut problems = Vec::new();
    for (rel, sig, token, anchor) in cases {
        let path = std::path::Path::new(root).join(rel);
        let src = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("读不到 {}: {e}", path.display()));
        problems.extend(violations(&src, sig, token, anchor));
    }
    assert!(
        problems.is_empty(),
        "写入口未按序抢闸：\n{}",
        problems.join("\n")
    );

    // 变异自检：把同一个入口的抢闸行去掉，必须被上面同一判据抓到（锁不是恒真）
    let mutant = "pub async fn add_user(\n        &self,\n    ) -> Result<(), E> {\n        \
                  self.db().transaction::<_, (), E>(|t| Box::pin(async move { Ok(()) })).await\n    }\n";
    assert!(
        !violations(
            mutant,
            "pub async fn add_user(",
            "acquire_rbac_bind",
            "transaction::<"
        )
        .is_empty(),
        "变异体必须被抓：这条锁在证明自己看得见'没抢闸就碰 DB'"
    );
}

/// 形状判定自身的反向控制：闸在 DB 之前 ⇒ 不得报（防止判据写成"永远报"）。
#[test]
fn ordered_gate_is_not_reported() {
    let ok = "pub async fn add_user(\n        &self,\n    ) -> Result<(), E> {\n        \
              let _g = acquire_rbac_bind(&self.store).await?;\n        \
              self.db().transaction::<_, (), E>(|t| Box::pin(async move { Ok(()) })).await\n    }\n";
    assert!(
        violations(
            ok,
            "pub async fn add_user(",
            "acquire_rbac_bind",
            "transaction::<"
        )
        .is_empty(),
        "闸在 DB 之前必须判合规"
    );
}
