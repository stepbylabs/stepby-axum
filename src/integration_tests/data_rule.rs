// stepby-axum/src/integration_tests/data_rule.rs
//! DP-01 数据权限规则引擎集成测试（§5.53）：
//! 真实建规则 → build_conditions 求值 → 以 Condition 执行查询验证注入效果。

use super::TestContext;
use sea_orm::ConnectionTrait;
use sea_orm::{ColumnTrait, Condition, DatabaseBackend, EntityTrait, QueryFilter, Statement};

/// 端到端：fixed 规则 + current_user 规则 OR 合并 → 查询仅命中满足任一规则的行。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_data_rule_conditions_inject_and_evaluate() {
    let ctx = TestContext::new().await;
    let db = &ctx.state.db;
    let backend = DatabaseBackend::Sqlite;

    // 规则 1（挂角色 2）：sys_user.user_name eq fixed 'stepby'
    // 规则 2（挂角色 2）：sys_user.user_id ge fixed '1'（uid=1 → 所有 id>=1 都命中）
    let rules: Vec<(i64, &str, &str, &str, &str, &str, &str)> = vec![
        (
            9101,
            "仅 stepby",
            "sys_user",
            "user_name",
            "eq",
            "fixed",
            "stepby",
        ),
        (
            9102,
            "本人 ID 起",
            "sys_user",
            "user_id",
            "ge",
            "fixed",
            "1",
        ),
    ];
    for (id, name, field, op, vt, val, rv) in rules {
        db.execute_raw(Statement::from_sql_and_values(
            backend,
            "INSERT OR IGNORE INTO sys_data_rule (rule_id, rule_name, table_name, field_name, op, value_type, rule_value, status, tenant_id, create_by, create_time, del_flag) \
             VALUES (?, ?, ?, ?, ?, ?, ?, '0', 0, 'admin', CURRENT_TIMESTAMP, '0')",
            [id.into(), name.into(), field.into(), op.into(), vt.into(), val.into(), rv.into()],
        ))
        .await
        .expect("插入规则失败");
    }
    for (rid, rule) in [(2i64, 9101i64), (2, 9102)] {
        db.execute_raw(Statement::from_sql_and_values(
            backend,
            "INSERT OR IGNORE INTO sys_role_data_rule (role_id, rule_id) VALUES (?, ?)",
            [rid.into(), rule.into()],
        ))
        .await
        .expect("绑定规则失败");
    }

    let service = crate::service::data_rule_service::DataRuleService::new(std::sync::Arc::new(
        ctx.state.db.clone(),
    ));
    let rule_ctx = crate::service::data_rule_service::DataRuleContext {
        tenant_id: 0,
        user_id: 1,
        dept_id: Some(103),
        dept_children: vec![103],
    };
    let cond: Option<Condition> = service
        .build_conditions(&rule_ctx, "sys_user", &[2])
        .await
        .expect("求值失败");

    // OR 合并语义：user_name='stepby' OR user_id >= 1 → 两条种子用户都可见
    let visible = crate::entity::sys_user::Entity::find()
        .filter(crate::entity::sys_user::Column::DelFlag.eq("0"))
        .filter(cond.unwrap_or_else(Condition::any))
        .all(db)
        .await
        .expect("带规则条件查询失败");
    let names: Vec<&str> = visible.iter().map(|u| u.user_name.as_str()).collect();
    assert!(
        names.contains(&"stepby"),
        "规则 OR 合并后 stepby 必须可见: {names:?}"
    );
    assert!(
        names.contains(&"admin"),
        "user_id>=1（current_user=1）应命中 admin: {names:?}"
    );

    // 收窄对照：把规则 2 的值类型改为 current_tenant 不改变（tid=0 平台），
    // 改为仅规则 1 生效（停用规则 2）→ 只剩 stepby 可见
    db.execute_raw(Statement::from_string(
        backend,
        "UPDATE sys_data_rule SET status='1' WHERE rule_id=9102",
    ))
    .await
    .expect("停用规则失败");
    let cond2: Option<Condition> = service
        .build_conditions(&rule_ctx, "sys_user", &[2])
        .await
        .expect("二次求值失败");
    let visible2 = crate::entity::sys_user::Entity::find()
        .filter(crate::entity::sys_user::Column::DelFlag.eq("0"))
        .filter(cond2.unwrap())
        .all(db)
        .await
        .expect("二次查询失败");
    assert_eq!(visible2.len(), 1, "停用规则 2 后仅 stepby 可见");
    assert_eq!(visible2[0].user_name, "stepby");

    // 横向越权对照：租户管理员（tid=2）求值 → 规则归属平台（tenant_id=0）按租户过滤
    // 不可见 → build_conditions 返回 None（不注入——租户数据面不受平台规则影响）
    let tenant_ctx = crate::service::data_rule_service::DataRuleContext {
        tenant_id: 2,
        user_id: 100,
        dept_id: None,
        dept_children: vec![],
    };
    let cond3 = service
        .build_conditions(&tenant_ctx, "sys_user", &[2])
        .await
        .expect("租户求值失败");
    assert!(
        cond3.is_none(),
        "平台规则对租户管理员必须不可见（None=不注入，租户隔离语义）"
    );
}

/// b185 fail-open 回归：`like` 规则若 value_type≠fixed 或 rule_value 为空，求值期必须
/// **跳过该规则**而不是拼成 LIKE '%%' 匹配全部行。直插脏数据绕过 validate_dto（模拟
/// 存量库/遷移写入），验证求值侧的兜底；与写入侧单元测试构成双向。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_data_rule_like_dirty_rule_is_skipped_not_match_all() {
    let ctx = TestContext::new().await;
    let db = &ctx.state.db;
    let backend = DatabaseBackend::Sqlite;

    // 三条脏 like 规则，都挂在平台角色 2：
    //  - 9201: like + current_tenant + NULL（非fixed，前端无输入框）
    //  - 9202: like + fixed + '   '（空模式串）
    //  - 9203: like + current_user + 'x'（非fixed，即便带值也跳过）
    // 再配一条**生效**的 eq 规则 9204（user_name='stepby'）确保求值链本身没坏。
    let rules: Vec<(i64, &str, &str, &str, &str, &str, Option<&str>)> = vec![
        (
            9201,
            "脏-like-非fixed空值",
            "sys_user",
            "user_name",
            "like",
            "current_tenant",
            None,
        ),
        (
            9202,
            "脏-like-fixed空模式",
            "sys_user",
            "user_name",
            "like",
            "fixed",
            Some("   "),
        ),
        (
            9203,
            "脏-like-非fixed带值",
            "sys_user",
            "user_name",
            "like",
            "current_user",
            Some("x"),
        ),
        (
            9204,
            "生效-eq",
            "sys_user",
            "user_name",
            "eq",
            "fixed",
            Some("stepby"),
        ),
    ];
    for (id, name, table, field, op, vt, rv) in rules {
        db.execute_raw(Statement::from_sql_and_values(
            backend,
            "INSERT OR IGNORE INTO sys_data_rule (rule_id, rule_name, table_name, field_name, op, value_type, rule_value, status, tenant_id, create_by, create_time, del_flag) \
             VALUES (?, ?, ?, ?, ?, ?, ?, '0', 0, 'admin', CURRENT_TIMESTAMP, '0')",
            [
                id.into(), name.into(), table.into(), field.into(), op.into(), vt.into(),
                rv.map(|s| s.into()).unwrap_or(sea_orm::Value::String(None)),
            ],
        ))
        .await
        .expect("插入脏规则失败");
        db.execute_raw(Statement::from_sql_and_values(
            backend,
            "INSERT OR IGNORE INTO sys_role_data_rule (role_id, rule_id) VALUES (?, ?)",
            [2i64.into(), id.into()],
        ))
        .await
        .expect("绑定角色失败");
    }

    let service = crate::service::data_rule_service::DataRuleService::new(std::sync::Arc::new(
        ctx.state.db.clone(),
    ));
    let rule_ctx = crate::service::data_rule_service::DataRuleContext {
        tenant_id: 0,
        user_id: 1,
        dept_id: Some(103),
        dept_children: vec![103],
    };
    let cond = service
        .build_conditions(&rule_ctx, "sys_user", &[2])
        .await
        .expect("求值失败")
        .expect("有生效的 eq 规则，条件不应为 None");

    let visible = crate::entity::sys_user::Entity::find()
        .filter(crate::entity::sys_user::Column::DelFlag.eq("0"))
        .filter(cond)
        .all(db)
        .await
        .expect("带规则条件查询失败");
    let names: Vec<&str> = visible.iter().map(|u| u.user_name.as_str()).collect();

    // 关键断言：脏 like 规则被跳过，未把条件放宽成「全部可见」——只剩 eq 规则的 stepby。
    assert_eq!(
        names,
        vec!["stepby"],
        "脏 like 规则不得退化成 LIKE '%%' 放行全表，应只保留生效 eq 规则的结果: {names:?}"
    );
}

/// 无规则场景：返回空 Condition，调用方查询行为与未接入一致（opt-in 渐进）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_data_rule_no_rules_is_noop() {
    let ctx = TestContext::new().await;
    let service = crate::service::data_rule_service::DataRuleService::new(std::sync::Arc::new(
        ctx.state.db.clone(),
    ));
    let rule_ctx = crate::service::data_rule_service::DataRuleContext {
        tenant_id: 0,
        user_id: 1,
        dept_id: None,
        dept_children: vec![],
    };
    let cond = service
        .build_conditions(&rule_ctx, "sys_user", &[2])
        .await
        .expect("无规则求值不应报错");
    assert!(cond.is_none(), "无规则必须返回 None（不得恒假注入）");
    let visible = crate::entity::sys_user::Entity::find()
        .filter(crate::entity::sys_user::Column::DelFlag.eq("0"))
        .all(&ctx.state.db)
        .await
        .expect("空条件查询失败");
    assert!(visible.len() >= 2, "无规则时不应收窄数据面");
}

/// b188（N-187-A）：规则绑定角色时，租户操作者不得绑到他租/平台角色（从属 id 归属校验）。
/// 证伪：若 set_role_bindings 不查 role.tenant_id，租户 A 绑定平台角色 2 会成功 ⇒ 本测试红。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_data_rule_rejects_cross_tenant_role_binding() {
    use crate::service::data_rule_service::{DataRuleDto, DataRuleService};

    let ctx = TestContext::new().await;
    let db = &ctx.state.db;
    let backend = DatabaseBackend::Sqlite;

    // 平台角色 2 是种子（tenant_id=0）；再造一条明确属于租户 B 的角色 9901
    db.execute_raw(Statement::from_sql_and_values(
        backend,
        "INSERT OR IGNORE INTO sys_role (role_id, role_name, role_key, role_sort, data_scope, status, tenant_id, del_flag) \
         VALUES (9901, 'it_b_role', 'it_b_role', 0, '1', '0', 9020, '0')",
        [],
    ))
    .await
    .expect("插入他租角色失败");

    let service = DataRuleService::new(std::sync::Arc::new(db.clone()));
    let dto = |role_ids: Vec<i64>| DataRuleDto {
        rule_id: None,
        rule_name: "it_rule_binding".into(),
        table_name: "sys_user".into(),
        field_name: "user_name".into(),
        op: "eq".into(),
        value_type: "fixed".into(),
        rule_value: Some("x".into()),
        status: Some("0".into()),
        role_ids: Some(role_ids),
    };

    // ① 租户 A（tid=9010）绑平台角色 2 ⇒ 必须 403
    let err = service
        .save(dto(vec![2]), 9010, "it")
        .await
        .expect_err("跨租（绑平台角色）必须拒绝");
    assert_eq!(err.code, 403, "跨租绑定必须是 forbidden，实际: {err:?}");

    // ② 租户 A 绑租户 B 角色 9901 ⇒ 必须 403
    let err2 = service
        .save(dto(vec![9901]), 9010, "it")
        .await
        .expect_err("跨租（绑他租角色）必须拒绝");
    assert_eq!(err2.code, 403, "跨租绑定必须是 forbidden，实际: {err2:?}");

    // ②b 写侧不变量：两次 403 都发生在**写规则主体之前**，不得留下无绑定的孤儿规则。
    // 证伪：把 save 顶部的 ensure_role_ids_tenant_allowed 挪到 set_role_bindings 之后（即
    // 旧结构），本断言变 2 ⇒ 红。这样才真正钉住"校验早于任何写"的顺序，而不是只验状态码。
    let orphan = db
        .query_one_raw(Statement::from_sql_and_values(
            backend,
            "SELECT COUNT(*) AS n FROM sys_data_rule WHERE rule_name = 'it_rule_binding' AND tenant_id = 9010",
            [],
        ))
        .await
        .expect("查孤儿规则失败")
        .expect("COUNT 必有一行");
    let orphan_n: i64 = orphan.try_get::<i64>("", "n").expect("n 列应为整数");
    assert_eq!(
        orphan_n, 0,
        "被拒的跨租保存不得留下孤儿规则，实际 {orphan_n} 条"
    );

    // ③ 平台操作者（tid=0）绑平台角色 ⇒ 必须成功（平台代管能力不被误伤）
    let ok = service.save(dto(vec![2]), 0, "admin").await;
    assert!(ok.is_ok(), "平台代管绑定平台角色必须放行: {ok:?}");
}

/// 单事务原子性回归：save 的主体 upsert 与角色绑定必须同属一个事务。注入
/// "绑定写失败"（SQLite BEFORE INSERT TRIGGER 抛 ABORT）后，save 必须返回 Err，
/// 且规则主体行数=0（整体回滚）——否则会留下无绑定的孤儿规则（永不生效、
/// 重试又建一条重复规则）。
///
/// 证伪：把 save 拆回旧形态（主体走 self.db 自动提交 + 绑定单独 begin/commit），
/// 主体已落库 ⇒ 本测试最后一行变红（n=1）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_data_rule_save_rolls_back_body_when_binding_write_fails() {
    use crate::service::data_rule_service::{DataRuleDto, DataRuleService};

    let ctx = TestContext::new().await;
    let db = &ctx.state.db;
    let backend = DatabaseBackend::Sqlite;
    let service = DataRuleService::new(std::sync::Arc::new(db.clone()));
    let dto = |name: &str| DataRuleDto {
        rule_id: None,
        rule_name: name.into(),
        table_name: "sys_user".into(),
        field_name: "user_name".into(),
        op: "eq".into(),
        value_type: "fixed".into(),
        rule_value: Some("x".into()),
        status: Some("0".into()),
        // 平台角色 2；平台操作者 tid=0 放行归属校验，确保失败只来自绑定注入。
        role_ids: Some(vec![2]),
    };

    // ① 对照：未注入时同样的 dto 必须保存成功。证明后续 Err 确实来自绑定写注入，
    // 而不是 dto 校验/角色归属等其它原因（排除"因校验失败而无主体"的假阳性）。
    let ok = service.save(dto("it_atomic_save_happy"), 0, "admin").await;
    assert!(ok.is_ok(), "无注入时保存必须成功: {ok:?}");

    // ② 故障注入：sys_role_data_rule 上 BEFORE INSERT 触发器抛 ABORT，
    // 让绑定写失败而主体写本身完全正常。
    db.execute_raw(Statement::from_sql_and_values(
        backend,
        "CREATE TRIGGER it_fail_role_rule_bind BEFORE INSERT ON sys_role_data_rule \
         BEGIN SELECT RAISE(ABORT, 'injected_binding_failure'); END",
        [],
    ))
    .await
    .expect("注入绑定写失败触发器失败");

    // ③ save 必须返回 Err（DB 执行错误 → 500）；若它"吞掉"绑定失败返回 Ok 同样是缺陷。
    let err = service
        .save(dto("it_atomic_save_rollback"), 0, "admin")
        .await
        .expect_err("绑定写失败时 save 必须返回 Err");
    assert_eq!(err.code, 500, "注入的是 DB 执行错误，应为内部错误: {err:?}");

    // ④ 关键断言：主体必须整体回滚——行数=0，而不只是"返回了 Err"。
    let row = db
        .query_one_raw(Statement::from_sql_and_values(
            backend,
            "SELECT COUNT(*) AS n FROM sys_data_rule WHERE rule_name = 'it_atomic_save_rollback'",
            [],
        ))
        .await
        .expect("查规则主体失败")
        .expect("COUNT 必有一行");
    let n: i64 = row.try_get::<i64>("", "n").expect("n 列应为整数");
    assert_eq!(
        n, 0,
        "绑定写失败必须整体回滚，不得留下无绑定孤儿规则，实际 {n} 条"
    );
}
