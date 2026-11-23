// stepby-axum/src/integration_tests/data_scope_tenant.rs
//! 台账 P2-2：`data_scope × tenant` 组合回归（真实调用 `SysUserService::get_user_page`）。
//!
//! 现状缺口：`integration_tests/tenant_scope.rs` 只覆盖「租户隔离」（sso_client 样本），
//! `common/data_scope.rs` 只覆盖 scope 纯计算；**缺「同租户内 data_scope 收窄 +
//! 跨租户不可见」的组合用例**。本模块通过唯一入口 `get_user_page(query, operator_user_id,
//! tenant_scope)` 覆盖三层语义：
//!
//! 1. 同租户内 `data_scope` 收窄生效（scope=3 本部门：范围外同租户行不可见）；
//! 2. 跨租户不可见且与 data_scope **正交**（scope=1 全部数据也看不到它租户行 ⇒
//!    tenant 过滤是 data_scope 之外的一层硬约束）；
//! 3. 平台操作者（tid=0）**不受**租户过滤，**仍受** data_scope 影响；
//! 4. **脏 `sys_user_role` 关联**（本租用户 ↔ 他租角色）在两条读侧都失效：既不参与
//!    档位计算（Rust 侧 `SysRoleRepository::find_by_user_id`），也不下发菜单与 perms
//!    （SQL 侧 `SysMenuRepository::find_by_user_id`）——b153 项 1，收台账 b152 N-152-C。
//!
//! 造数：直连隔离 sqlite（`ctx.state.db`）插入 sys_user / sys_role / sys_user_role
//! （④ 另插 sys_menu / sys_role_menu）。
//! 断言全部可证伪：任一过滤层缺失（tenant 或 data_scope）都会使计数/成员集合改变；
//! ④ 还带**三侧对照**（同租宽角色确实放宽、他租角色在自己租户内确实下发、平台同租仍是
//! `*:*:*`），否则"永远什么都不给"也能满足"脏关联不生效"。
//!
//! 命名空间隔离：测试租户用 9010/9020（种子数据均为 tid=0），部门用 9100/9200/9300/9400，
//! user_id / role_id 用 9001+，避免与迁移种子（admin user_id=1 等）冲突。

use sea_orm::{ActiveModelTrait, DatabaseConnection, Set};

use super::TestContext;
use crate::common::tenant::tenant_scope;
use crate::entity::{sys_menu, sys_role, sys_role_menu, sys_user, sys_user_role};
use crate::service::sys_user_service::UserQueryDto;

/// 测试租户（均非 0，避免与种子 tid=0 混同）
const TID_A: i64 = 9010;
const TID_B: i64 = 9020;

fn query_all() -> UserQueryDto {
    UserQueryDto {
        page_num: 1,
        page_size: 100,
        order_by_column: None,
        is_asc: None,
        dept_id: None,
        user_name: None,
        phonenumber: None,
        status: None,
        begin_time: None,
        end_time: None,
        last_id: None,
        // 该集成测试只验证 data_scope × tenant_scope 的隔离，不叠加显式租户筛选
        tenant_id: None,
    }
}

/// 直插一条未删除、启用状态的用户。
async fn insert_user(db: &DatabaseConnection, id: i64, tid: i64, dept: Option<i64>) {
    sys_user::ActiveModel {
        user_id: Set(id),
        user_name: Set(format!("it_ds_{id}")),
        nick_name: Set(format!("IT-DS-{id}")),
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

/// 直插一条启用角色（含指定 data_scope，归属指定租户）。
async fn insert_role(db: &DatabaseConnection, id: i64, tid: i64, scope: &str) {
    sys_role::ActiveModel {
        role_id: Set(id),
        role_name: Set(format!("it_ds_role_{id}")),
        role_key: Set(format!("it_ds_key_{id}")),
        role_sort: Set(0),
        data_scope: Set(Some(scope.to_string())),
        status: Set("0".to_string()),
        tenant_id: Set(tid),
        del_flag: Set(Some("0".to_string())),
        ..Default::default()
    }
    .insert(db)
    .await
    .expect("插入 sys_role 失败");
}

/// 绑定用户 ↔ 角色（`find_by_user_id` 经 sys_user_role 关联取角色）。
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

/// 从分页结果提取 user_id 集合。
fn ids(rows: &[crate::service::sys_user_service::UserVo]) -> Vec<i64> {
    rows.iter().map(|v| v.user.user_id).collect()
}

/// ① + ②：同租户内 data_scope 收窄（scope=3 本部门）+ 跨租户不可见。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn it_data_scope_narrows_within_tenant_and_blocks_cross_tenant() {
    let ctx = TestContext::new().await;
    let db = &ctx.state.db;

    // 租户 A（9010）：operator 与 1 名同部门用户（可见）、1 名它部门用户（范围外）；
    // 租户 B（9020）：1 名同部门用户（应被 tenant 硬约束挡住）。
    insert_user(db, 9001, TID_A, Some(9100)).await; // operator（本部门 9100）
    insert_user(db, 9002, TID_A, Some(9100)).await; // 租户 A · 本部门 → 应可见
    insert_user(db, 9003, TID_A, Some(9200)).await; // 租户 A · 它部门 → 应不可见（scope 收窄）
    insert_user(db, 9004, TID_B, Some(9100)).await; // 租户 B · 同部门 → 应不可见（tenant）
    insert_role(db, 9001, TID_A, "3").await; // data_scope=3 本部门
    bind_role(db, 9001, 9001).await;

    let (rows, total) = ctx
        .state
        .user_service
        .get_user_page(
            query_all(),
            Some(9001),
            tenant_scope(TID_A),
            &std::collections::HashSet::new(),
        )
        .await
        .expect("get_user_page 失败");

    let got = ids(&rows);
    assert_eq!(
        total, 2,
        "scope=3 应命中租户 A 本部门 2 人（operator+9002），实际 {total}：{got:?}"
    );
    assert!(
        got.contains(&9001) && got.contains(&9002),
        "本部门应可见：{got:?}"
    );
    assert!(
        !got.contains(&9003),
        "同租户·它部门行应被 data_scope=3 收窄挡住：{got:?}"
    );
    assert!(
        !got.contains(&9004),
        "它租户行应被 tenant 过滤挡住（data_scope 之外的一层硬约束）：{got:?}"
    );
}

/// ②（正交性核心）：data_scope=1「全部数据」放宽到最大，仍看不到它租户行。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn it_scope_all_still_cannot_see_other_tenant_rows() {
    let ctx = TestContext::new().await;
    let db = &ctx.state.db;

    // 租户 A：operator（scope=1）+ 2 名用户在两个不同部门；
    // 租户 B：1 名用户（同部门 9100）。
    insert_user(db, 9005, TID_A, Some(9100)).await; // operator
    insert_user(db, 9006, TID_A, Some(9100)).await;
    insert_user(db, 9007, TID_A, Some(9200)).await;
    insert_user(db, 9008, TID_B, Some(9100)).await; // 它租户 → 应不可见
    insert_role(db, 9005, TID_A, "1").await; // data_scope=1 全部数据
    bind_role(db, 9005, 9005).await;

    let (rows, total) = ctx
        .state
        .user_service
        .get_user_page(
            query_all(),
            Some(9005),
            tenant_scope(TID_A),
            &std::collections::HashSet::new(),
        )
        .await
        .expect("get_user_page 失败");

    let got = ids(&rows);
    assert_eq!(
        total, 3,
        "scope=1 应命中租户 A 全部 3 人（跨部门），实际 {total}：{got:?}"
    );
    assert!(
        got.contains(&9005) && got.contains(&9006) && got.contains(&9007),
        "scope=1 不应按部门收窄（跨部门全可见）：{got:?}"
    );
    assert!(
        !got.contains(&9008),
        "scope=1（全部数据）仍不得跨租户可见 ⇒ tenant 过滤是正交硬约束：{got:?}"
    );
}

/// ③：平台操作者（tid=0）不受租户过滤，但 data_scope 仍然生效。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn it_platform_operator_ignores_tenant_but_honors_data_scope() {
    let ctx = TestContext::new().await;
    let db = &ctx.state.db;

    // 平台 operator（tid=0, 部门 9300, scope=3 本部门）；部门 9300 下两个租户各一名用户；
    // 部门 9400 下一名租户 A 用户（应被 data_scope 挡住）。
    insert_user(db, 9009, 0, Some(9300)).await; // platform operator
    insert_user(db, 9010, TID_A, Some(9300)).await; // 租户 A · 部门 9300 → 可见
    insert_user(db, 9011, TID_B, Some(9300)).await; // 租户 B · 部门 9300 → 可见（平台不受租户过滤）
    insert_user(db, 9012, TID_A, Some(9400)).await; // 租户 A · 部门 9400 → 不可见（scope 收窄）
    insert_role(db, 9009, 0, "3").await; // platform role, data_scope=3 本部门
    bind_role(db, 9009, 9009).await;

    // tenant_scope(0) == None ⇒ 平台操作者不过滤租户
    assert_eq!(tenant_scope(0), None, "平台 tid=0 应求值为不过滤");

    let (rows, total) = ctx
        .state
        .user_service
        .get_user_page(
            query_all(),
            Some(9009),
            tenant_scope(0),
            &std::collections::HashSet::new(),
        )
        .await
        .expect("get_user_page 失败");

    let got = ids(&rows);
    assert_eq!(
        total, 3,
        "平台操作者 scope=3 应命中部门 9300 全租户 3 人（含 operator），实际 {total}：{got:?}"
    );
    assert!(
        got.contains(&9009) && got.contains(&9010) && got.contains(&9011),
        "平台操作者不受租户过滤（跨租户同部门均可见）：{got:?}"
    );
    assert!(
        !got.contains(&9012),
        "平台操作者仍受 data_scope 影响（部门 9400 超出本部门范围）：{got:?}"
    );
}

/// 直插一条**未删除**的菜单（只给 perms，其余列走库默认）。
async fn insert_menu(db: &DatabaseConnection, id: i64, perms: &str) {
    sys_menu::ActiveModel {
        menu_id: Set(id),
        menu_name: Set(format!("it_ds_menu_{id}")),
        perms: Set(Some(perms.to_string())),
        del_flag: Set(Some("0".to_string())),
        ..Default::default()
    }
    .insert(db)
    .await
    .expect("插入 sys_menu 失败");
}

/// 把菜单发给角色（`find_by_user_id` 经 sys_role_menu 取菜单）。
async fn grant_menu(db: &DatabaseConnection, role_id: i64, menu_id: i64) {
    sys_role_menu::ActiveModel {
        role_id: Set(role_id),
        menu_id: Set(menu_id),
    }
    .insert(db)
    .await
    .expect("插入 sys_role_menu 失败");
}

/// 直插一条**平台超管**角色（`is_system = true`、`tenant_id = 0`）。
async fn insert_super_role(db: &DatabaseConnection, id: i64) {
    sys_role::ActiveModel {
        role_id: Set(id),
        role_name: Set(format!("it_ds_super_{id}")),
        role_key: Set(format!("it_ds_key_{id}")),
        role_sort: Set(0),
        data_scope: Set(Some("1".to_string())),
        status: Set("0".to_string()),
        tenant_id: Set(0),
        is_system: Set(true),
        del_flag: Set(Some("0".to_string())),
        ..Default::default()
    }
    .insert(db)
    .await
    .expect("插入平台超管 sys_role 失败");
}

/// ④（b153 项 1，收台账 b152 N-152-C）：一条**脏** `sys_user_role` 关联（本租用户 ↔ 他租角色）
/// 在**两条读侧都必须失效**——既不参与 `data_scope` 计算，也不下发菜单与 perms。
///
/// 为什么两条都要判：改造前这条关联被两条链各自消费——`SysRoleRepository::find_by_user_id`
/// （档位）与 `SysMenuRepository::find_by_user_id`（菜单 + perms，见 `sys_menu_service.rs`
/// 里 `get_roles_and_permissions_by_user_id` 的取 perms 段）。只收窄前者 ⇒ 后者仍把他租
/// perms 发给本租用户；只收窄后者 ⇒ `min_data_scope` 取**最小（最宽）档位**，一条
/// `data_scope='1'` 的他租角色照样抹掉本租操作者的收窄。两条都是"用户到底能看见什么、
/// 能做什么"，必须各判一次。
///
/// 对照组不是装饰（前言 ⑭/㉔：只判"闸门生效"的判据可以同时被"这个入口永远不返回东西"满足）：
/// - **同租**宽角色绑定 ⇒ 档位**确实**放宽到全部、菜单**确实**下发 ⇒ 证明"失效"来自租户
///   不一致，而不是查询坏了或角色被无条件忽略；
/// - 平台用户 ↔ 平台超管角色 ⇒ 仍是 `*:*:*` ⇒ 钉住 [`crate::common::tenant::grant_ends_match`]
///   的**同租特例**没有被误伤（这条如果被挡住，全站管理员登录即失能）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn it_cross_tenant_role_grant_is_inert_on_both_read_sides() {
    let ctx = TestContext::new().await;
    let db = &ctx.state.db;

    // 租户 A：脏 operator（窄角色 + 一条指向租户 B 宽角色的脏关联）+ 三名同租用户；
    // 租户 B：宽角色 9030 的**合法**用户 9031（对照组）。
    insert_user(db, 9021, TID_A, Some(9100)).await; // 脏 operator
    insert_user(db, 9022, TID_A, Some(9100)).await; // 本部门 → 应可见
    insert_user(db, 9023, TID_A, Some(9200)).await; // 它部门 → 只有收窄真生效时才不可见
    insert_user(db, 9024, TID_A, Some(9200)).await; // 对照组 operator（同租宽角色）；刻意放它部门，
    // 不污染 9021 的「本部门」集合 ⇒ 两条断言的期望值各自只由一条规则决定
    insert_user(db, 9031, TID_B, Some(9100)).await; // 对照组：他租角色在自己租户内的合法用户
    insert_user(db, 9040, 0, Some(9300)).await; // 平台超管用户
    insert_role(db, 9021, TID_A, "3").await; // 本租窄角色（本部门）
    insert_role(db, 9024, TID_A, "1").await; // 同租宽角色（全部数据）
    insert_role(db, 9030, TID_B, "1").await; // 他租宽角色 —— 脏关联的目标
    insert_super_role(db, 9040).await; // 平台超管角色
    bind_role(db, 9021, 9021).await;
    bind_role(db, 9021, 9030).await; // ← 脏关联：本租用户 ↔ 他租角色
    bind_role(db, 9024, 9024).await;
    bind_role(db, 9031, 9030).await; // ← 合法关联：同租
    bind_role(db, 9040, 9040).await;

    // 菜单只发给租户 B 的那个角色 ⇒ 本租任何人拿到它都是越界
    insert_menu(db, 96001, "it:ds:cross").await;
    grant_menu(db, 9030, 96001).await;

    // —— 读侧一：data_scope 档位（Rust 侧谓词）——
    let (rows, total) = ctx
        .state
        .user_service
        .get_user_page(
            query_all(),
            Some(9021),
            tenant_scope(TID_A),
            &std::collections::HashSet::new(),
        )
        .await
        .expect("脏 operator 的 get_user_page 失败");
    let got = ids(&rows);
    assert_eq!(
        total, 2,
        "脏关联不得参与档位计算：本部门应命中 2 人（9021+9022），实际 {total}：{got:?}"
    );
    assert!(
        !got.contains(&9023),
        "他租 `data_scope='1'` 若参与，`min_data_scope` 会把本租收窄抹平成「全部数据」⇒ 9023 会进来：{got:?}"
    );

    // 对照组：同租宽角色**确实**放宽到全部（证明上一条的"没放宽"来自租户不一致）
    let (rows_ok, total_ok) = ctx
        .state
        .user_service
        .get_user_page(
            query_all(),
            Some(9024),
            tenant_scope(TID_A),
            &std::collections::HashSet::new(),
        )
        .await
        .expect("对照 operator 的 get_user_page 失败");
    let got_ok = ids(&rows_ok);
    assert_eq!(
        total_ok, 4,
        "同租 data_scope=1 应命中租户 A 全部 4 人（含它部门），实际 {total_ok}：{got_ok:?} \
         ——对照组红了说明角色被无条件忽略，上一条断言就是假绿"
    );
    assert!(
        got_ok.contains(&9023),
        "同租宽角色必须把 9023（它部门）放进范围：{got_ok:?}"
    );

    // —— 读侧二：菜单与 perms（SQL 侧谓词）——
    let (roles_dirty, perms_dirty) = ctx
        .state
        .menu_service
        .get_roles_and_permissions_by_user_id(9021)
        .await
        .expect("脏 operator 的权限查询失败");
    assert!(
        !perms_dirty.iter().any(|p| p == "it:ds:cross"),
        "脏关联不得下发他租菜单的 perms：{perms_dirty:?}"
    );
    assert!(
        !roles_dirty.iter().any(|k| k == "it_ds_key_9030"),
        "他租角色的 role_key 不得进入权限集合：{roles_dirty:?}"
    );
    assert!(
        roles_dirty.iter().any(|k| k == "it_ds_key_9021"),
        "同租角色必须照常参与（本租窄角色被一起挡掉说明过滤写错了边）：{roles_dirty:?}"
    );

    // 对照组：他租角色在**自己租户内**照常下发菜单 perms
    let (roles_ok, perms_ok) = ctx
        .state
        .menu_service
        .get_roles_and_permissions_by_user_id(9031)
        .await
        .expect("对照用户 9031 的权限查询失败");
    assert!(
        perms_ok.iter().any(|p| p == "it:ds:cross"),
        "同租用户必须拿得到本租角色的 perms（拿不到说明 SQL 谓词写严了，是回归不是收紧）：{perms_ok:?}"
    );
    assert!(
        roles_ok.iter().any(|k| k == "it_ds_key_9030"),
        "同租 role_key 必须下发：{roles_ok:?}"
    );

    // 平台特例：平台用户 ↔ 平台超管角色仍是 `*:*:*`（同租特例不得被误伤）
    let (_, perms_super) = ctx
        .state
        .menu_service
        .get_roles_and_permissions_by_user_id(9040)
        .await
        .expect("平台超管的权限查询失败");
    assert_eq!(
        perms_super,
        vec!["*:*:*".to_string()],
        "平台用户持平台角色必须仍是超管——这一条红了说明一致性判据把同租特例也挡掉了"
    );
}

/// b188（B1）：角色自定义数据范围（data_scope=2）写入 dept_ids 时，租户操作者不得绑定
/// 他租/平台部门（从属 id 归属校验）。证伪：旧实现只校验角色归属、dept_ids 原样落库 ⇒ 本测试红。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn it_data_scope_rejects_cross_tenant_dept_ids() {
    use crate::service::sys_role_service::{DataScopeDto, SysRoleService};
    use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};

    let ctx = TestContext::new().await;
    let db = &ctx.state.db;
    let backend = DatabaseBackend::Sqlite;

    // 本租角色（tid=9010）+ 他租部门（tid=9020）
    insert_role(db, 9902, TID_A, "2").await;
    db.execute_raw(Statement::from_sql_and_values(
        backend,
        "INSERT OR IGNORE INTO sys_dept (dept_id, dept_name, tenant_id, del_flag) VALUES (9903, 'it_b_dept', 9020, '0')",
        [],
    ))
    .await
    .expect("插入他租部门失败");

    let service = SysRoleService::new(db.clone(), ctx.state.store.clone());
    let dto = |dept_ids: Vec<i64>| DataScopeDto {
        role_id: 9902,
        data_scope: "2".into(),
        dept_ids,
        dept_check_strictly: Some(true),
    };

    // ① 租户 A 绑定他租部门 ⇒ 403
    let err = service
        .update_data_scope(dto(vec![9903]), "it", TID_A)
        .await
        .expect_err("跨租部门必须拒绝");
    assert_eq!(err.code, 403, "跨租部门必须是 forbidden，实际: {err:?}");

    // ② 不存在的部门 id ⇒ 400 并**点名**（b284 从"跳过"收紧）。
    //
    // 旧口径是"缺失 id 不参与校验、整批照写"：绑定行落进 `sys_role_dept`，
    // 而读侧按 `del_flag='0'` 取部门 ⇒ 这条限制看不见也删不掉，管理员以为已限制、
    // 实际数据范围里少了一个部门（fail-open 方向）。现在与「先存在后归属」同一条链：
    // 缺失 ⇒ 400（点名 id），跨租 ⇒ 403。
    let missing = service
        .update_data_scope(dto(vec![999999]), "it", TID_A)
        .await
        .expect_err("不存在的部门 id 必须拒绝");
    assert_eq!(missing.code, 400, "应为 400，实际: {missing:?}");
    assert!(
        missing.message.contains("999999"),
        "必须点名缺失的部门 id：{}",
        missing.message
    );

    // ③ 平台操作者（tid=0）绑定他租部门 ⇒ 放行（平台代管能力不被误伤）
    let platform = service.update_data_scope(dto(vec![9903]), "admin", 0).await;
    assert!(platform.is_ok(), "平台代管必须放行: {platform:?}");
}
