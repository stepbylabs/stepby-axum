// stepby-axum/src/integration_tests/null_del_flag_service_reads.rs
//! b326 末轮铁律3/4：service 读点作用于**可空** `sys_user.del_flag` 的六处
//! `UserColumn::DelFlag.eq("0")` 必须改走 `common::alive::user_alive_condition()`。
//!
//! 与 A 组（Repository 8 处 / SCIM 裸 SQL）同根因：SQL 三值逻辑下 `eq("0")` 对
//! `del_flag IS NULL` 求值为 NULL（不匹配），存量 NULL 存活用户被整类漏掉。
//!
//! 本文件用真实迁移库（`TestContext`）取证后果最重的两个断面，零 mock：
//! - ① 删部门前数用户（sys_dept_service :789）：NULL 存活用户必须阻止删除；
//! - ② 租户用户计数/配额（sys_tenant_service :1236/:2897/:3086）：NULL 存活用户必须计入。
//!
//! 每个用例都先跑**旧判据 `eq("0")`** 的反证计数（必须为 0），再跑共享判据（必须为 1），
//! 证明夹具真能区分修复前后——否则变成"怎么改都绿"的虚锁。

use super::TestContext;
use crate::entity::sys_user::{Column as UserColumn, Entity as UserEntity};
use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, PaginatorTrait, QueryFilter};

/// 旧判据（修复前）计数：作用在可空列上，NULL 行必漏。
async fn count_by_legacy_eq_zero(db: &sea_orm::DatabaseConnection, tenant_id: i64) -> u64 {
    UserEntity::find()
        .filter(UserColumn::TenantId.eq(tenant_id))
        .filter(UserColumn::DelFlag.eq("0"))
        .count(db)
        .await
        .expect("旧判据计数")
}

/// 共享判据（修复后）计数：NULL 行必须纳入。
async fn count_by_shared_alive(db: &sea_orm::DatabaseConnection, tenant_id: i64) -> u64 {
    UserEntity::find()
        .filter(UserColumn::TenantId.eq(tenant_id))
        .filter(crate::common::alive::user_alive_condition())
        .count(db)
        .await
        .expect("共享判据计数")
}

/// ① 删部门前数用户：NULL del_flag 的存活用户必须阻止删除（Err has_users）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delete_dept_is_blocked_by_null_del_flag_alive_user() {
    let ctx = TestContext::new().await;
    let db = &ctx.state.db;

    // 造一个无子部门、无角色关联的叶子部门。
    db.execute_unprepared(
        "INSERT INTO sys_dept (dept_id, tenant_id, parent_id, ancestors, dept_name, order_num, status, del_flag, create_by) \
         VALUES (99001, 0, 101, '0,100,101', 'b326-null-alive-dept', 0, '0', '0', 'admin')",
    )
    .await
    .expect("造叶子部门");

    // 造一个 del_flag = NULL 的存活用户挂靠该部门。
    // sys_user.del_flag 建表为 `.char().default("0")` 无 NOT NULL ⇒ 可安全置 NULL（A 组同款夹具）。
    db.execute_unprepared(
        "INSERT INTO sys_user (user_id, dept_id, user_name, nick_name, password, status, del_flag, tenant_id, create_by) \
         VALUES (99001, 99001, 'b326_null_alive_dept_user', 'NULL存活部门用户', 'x', '0', NULL, 0, 'admin')",
    )
    .await
    .expect("造 NULL 存活用户");

    // 反证：旧判据在真实库上数不到这行；共享判据数得到（夹具可证伪）。
    let old_dept_count = UserEntity::find()
        .filter(UserColumn::DeptId.eq(99001))
        .filter(UserColumn::DelFlag.eq("0"))
        .count(db)
        .await
        .expect("旧判据按部门计数");
    let alive_dept_count = UserEntity::find()
        .filter(UserColumn::DeptId.eq(99001))
        .filter(crate::common::alive::user_alive_condition())
        .count(db)
        .await
        .expect("共享判据按部门计数");
    assert_eq!(
        old_dept_count, 0,
        "旧判据 eq(\"0\") 必须漏计 NULL 行——否则本用例测不出修复"
    );
    assert_eq!(
        alive_dept_count, 1,
        "共享判据必须计入 NULL del_flag 的存活用户"
    );

    // 真实服务调用：NULL 存活用户必须阻止删除（修复前 count=0 ⇒ 部门被删、dept_id 成孤儿）。
    let err = ctx
        .state
        .dept_service
        .delete_dept(99001, "admin", 0)
        .await
        .expect_err("NULL del_flag 存活用户必须阻止删除部门");
    assert_eq!(
        err.code, 400,
        "has_users 映射为 400 bad_request，实际: {err:?}"
    );
    assert!(
        err.message.contains(&crate::tr!("error.dept.has_users")),
        "错误信息必须是 has_users 文案，实际: {}",
        err.message
    );

    // 差异法：把用户软删后同一部门必须可删（证明拦截确实来自那条用户计数）。
    db.execute_unprepared("UPDATE sys_user SET del_flag = '2' WHERE user_id = 99001")
        .await
        .expect("把用户改为软删");
    ctx.state
        .dept_service
        .delete_dept(99001, "admin", 0)
        .await
        .expect("用户软删后部门应可删");
}

/// ② 租户用户计数/配额：NULL del_flag 的存活用户必须计入。
/// 覆盖 :1236（列表 user_count）、:2897（配额可用性）、:3086（count_users_for_tenant）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tenant_user_count_and_quota_include_null_del_flag_alive_user() {
    let ctx = TestContext::new().await;
    let db = &ctx.state.db;

    // 造一个配额上限 = 1 的租户，并放一个 del_flag = NULL 的存活用户进去。
    db.execute_unprepared(
        "INSERT INTO sys_tenant (tenant_id, tenant_code, tenant_name, dept_id, account_count, status, del_flag, create_by, create_time) \
         VALUES (9201, 'b326_null_alive', 'b326 NULL存活租户', 0, 1, '0', '0', 'admin', datetime('now'))",
    )
    .await
    .expect("造配额租户");
    db.execute_unprepared(
        "INSERT INTO sys_user (user_id, dept_id, user_name, nick_name, password, status, del_flag, tenant_id, create_by) \
         VALUES (9201, 0, 'b326_null_alive_tenant_user', 'NULL存活租户用户', 'x', '0', NULL, 9201, 'admin')",
    )
    .await
    .expect("造 NULL 存活租户用户");

    // 反证：旧判据数不到、共享判据数得到（夹具可证伪）。
    assert_eq!(
        count_by_legacy_eq_zero(db, 9201).await,
        0,
        "旧判据 eq(\"0\") 必须漏计 NULL 行——否则本用例测不出修复"
    );
    assert_eq!(
        count_by_shared_alive(db, 9201).await,
        1,
        "共享判据必须计入 NULL del_flag 的存活用户"
    );

    // :1236 租户列表 user_count（容量/quota 依据）：修复前为 0，修复后必须为 1。
    let list = ctx
        .get_json("/system/tenant/list?pageNum=1&pageSize=200")
        .await;
    let rows = list["data"].as_array().expect("租户列表 data 必须是数组");
    let vo = rows
        .iter()
        .find(|r| r["tenantId"].as_i64() == Some(9201))
        .expect("新建租户必须出现在列表中");
    assert_eq!(
        vo["userCount"].as_u64(),
        Some(1),
        "租户列表 user_count 必须计入 NULL 存活用户（修复前漏计为 0）: {vo}"
    );

    // :3086 count_users_for_tenant —— 经 check_account_quota 暴露：
    // 配额 = 1 且已有 1 个 NULL 存活用户 ⇒ 必须拒绝新增（修复前 current=0 会放行）。
    let quota_err = ctx
        .state
        .tenant_service
        .check_account_quota(9201)
        .await
        .expect_err("NULL 存活用户必须占用账号配额");
    assert_eq!(
        quota_err.code, 400,
        "配额超限映射为 400 bad_request，实际: {quota_err:?}"
    );
    assert!(
        quota_err
            .message
            .contains(&crate::tr!("error.tenant.account_quota_exceeded", max = 1)),
        "错误信息必须是配额超限文案，实际: {}",
        quota_err.message
    );

    // :2897 配额可用性：同一口径，remaining 必须为 0。
    use crate::service::sys_tenant_service::TenantQuotaAvailability;
    let availability = crate::service::SysTenantService::lock_and_available_quota_conn(db, 9201)
        .await
        .expect("查询配额可用性");
    match availability {
        TenantQuotaAvailability::Limited { limit, remaining } => {
            assert_eq!(limit, 1, "配额上限应来自 sys_tenant.account_count");
            assert_eq!(remaining, 0, "NULL 存活用户必须占掉唯一剩余名额");
        }
        other => panic!("期望 Limited，实际: {other:?}"),
    }

    // 差异法：软删该用户后配额必须回升（证明计数确实来自判据而非写死）。
    db.execute_unprepared("UPDATE sys_user SET del_flag = '2' WHERE user_id = 9201")
        .await
        .expect("把用户改为软删");
    let after = crate::service::SysTenantService::lock_and_available_quota_conn(db, 9201)
        .await
        .expect("软删后查询配额可用性");
    match after {
        TenantQuotaAvailability::Limited { remaining, .. } => {
            assert_eq!(remaining, 1, "用户软删后剩余名额应回升到 1");
        }
        other => panic!("期望 Limited，实际: {other:?}"),
    }
}
