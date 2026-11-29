// stepby-axum/src/integration_tests/user_private_data.rs
//! b400：用户删除的私有数据清理面（真实 DB 端到端）。
//!
//! ## 立的案
//!
//! 用户删除 = 软删 `sys_user` + 同事务物理清理私有数据。改造前这份清单在单条
//! `delete_user` 与批量 `delete_users` 里**各写一遍**，且都漏了四张用户私属表：
//!
//! - `ai_chat_history`：用户提问原文 + 按其提问生成的 SQL（可含人名/订单号等 PII）
//! - `sys_oauth_consent`：用户对 OAuth 客户端的授权同意（用户已删仍显示"曾授权"）
//! - `sys_scim_group_member`：SCIM 组成员关系 ⇒ IdP `GET /Groups` 返回**幽灵成员**
//!   （成员行在、用户行已软删，`display` 落 None，成员数虚高）
//! - `sys_report_board`：个人报表看板（v1 仅属主可读写 ⇒ 属主删除后纯死行）
//!
//! ## 判据
//!
//! 两个入口（单条 / 批量）各跑一遍：四张表按目标 user_id 种行 → 删除 → 行必须归零；
//! 同时种一条 `sys_logininfor`（审计域）→ 删除后必须**仍在**（豁免不只是登记表里的一句话）。
//! 行为断言取真实 HTTP 入口，不直调 service，避免"接线路由没接上"这一类漏网。

use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, PaginatorTrait, QueryFilter, Set};

use super::TestContext;

/// 造一个用户并返回其 `user_id`（走真实 HTTP：POST /system/user + 列表回查）。
async fn create_user(ctx: &TestContext, uname: &str) -> i64 {
    let v = ctx
        .post_json(
            "/system/user",
            serde_json::json!({
                "deptId": 103,
                "userName": uname,
                "nickName": format!("{uname}-nick"),
                "email": format!("{uname}@stepby.test"),
                "phonenumber": "13800008888",
                "sex": "0",
                "password": "Stepby@12345",
                "status": "0",
                "roleIds": [2]
            }),
        )
        .await;
    ctx.assert_ok(&v);
    let v = ctx
        .get_json(&format!(
            "/system/user/list?userName={uname}&pageNum=1&pageSize=10"
        ))
        .await;
    ctx.assert_ok(&v);
    v["rows"][0]["userId"]
        .as_i64()
        .expect("列表应能查到新建用户 userId")
}

/// 取用户所属租户（造数时行必须落在同一租户，否则后续按租户过滤的断言会失真）。
async fn tenant_of(ctx: &TestContext, uid: i64) -> i64 {
    use crate::entity::sys_user::Entity as User;
    User::find_by_id(uid)
        .one(&ctx.state.db)
        .await
        .expect("查 sys_user 失败")
        .expect("新建用户必须存在")
        .tenant_id
}

/// 按 `user_id` 给四张私属表 + 一张审计表各种一行。
///
/// 走实体 `insert` 而不是裸 SQL：列集合由实体给出，表结构演进时不会静默写成半行
/// （AI 历史表没有实体，那是本仓唯一必须裸 SQL 的一张，见下方 INSERT）。
async fn seed_private_rows(ctx: &TestContext, uid: i64, tenant_id: i64) {
    let db = &ctx.state.db;

    // ai_chat_history（无实体，裸 SQL）
    db.execute_unprepared(&format!(
        "INSERT INTO ai_chat_history \
         (tenant_id, user_id, question, sql_text, tables_used, rows_count, duration_ms, success, create_time) \
         VALUES ({tenant_id}, {uid}, '查一下 {uid} 的订单', 'SELECT 1', 'sys_user', 1, 5, '1', \
                 '2026-11-29 10:00:00')"
    ))
    .await
    .expect("种 ai_chat_history 失败");

    // sys_oauth_consent
    use crate::entity::sys_oauth_consent::{ActiveModel as ConsentAM, Entity as Consent};
    Consent::insert(ConsentAM {
        tenant_id: Set(tenant_id),
        user_id: Set(uid),
        client_id: Set(format!("it-client-{uid}")),
        scopes: Set(r#"["openid"]"#.to_string()),
        client_name_snapshot: Set("集成测试客户端".to_string()),
        del_flag: Set("0".to_string()),
        consented_at: Set(Some(crate::common::datetime::now_naive())),
        create_time: Set(Some(crate::common::datetime::now_naive())),
        ..Default::default()
    })
    .exec(db)
    .await
    .expect("种 sys_oauth_consent 失败");

    // sys_scim_group_member（复合主键，不需要组行存在：成员表无外键，判据只看行数）
    use crate::entity::sys_scim_group_member::{ActiveModel as MemberAM, Entity as Member};
    Member::insert(MemberAM {
        group_id: Set(990_001),
        user_id: Set(uid),
        create_time: Set(Some(crate::common::datetime::now_naive())),
    })
    .exec(db)
    .await
    .expect("种 sys_scim_group_member 失败");

    // sys_report_board
    use crate::entity::sys_report_board::{ActiveModel as BoardAM, Entity as Board};
    Board::insert(BoardAM {
        tenant_id: Set(tenant_id),
        user_id: Set(uid),
        name: Set(format!("it-board-{uid}")),
        config: Set(r#"{"cards":[]}"#.to_string()),
        enabled: Set("1".to_string()),
        // 显式给时间列：`Entity::insert` 不触发 ActiveModelBehavior::before_save
        // （宏只在 `ActiveModelTrait::insert` 路径上补 create_time/update_time）
        create_time: Set(Some(crate::common::datetime::now_naive())),
        update_time: Set(Some(crate::common::datetime::now_naive())),
        ..Default::default()
    })
    .exec(db)
    .await
    .expect("种 sys_report_board 失败");

    // sys_logininfor（审计域：删除用户**不得**删它）
    use crate::entity::sys_logininfor::{ActiveModel as LoginAM, Entity as Login};
    Login::insert(LoginAM {
        tenant_id: Set(tenant_id),
        user_id: Set(uid),
        user_name: Set(Some(format!("audit-{uid}"))),
        status: Set(Some("0".to_string())),
        login_time: Set(Some(crate::common::datetime::now_naive())),
        ..Default::default()
    })
    .exec(db)
    .await
    .expect("种 sys_logininfor 失败");
}

/// 四张私属表按 user_id 计数（删除后必须全为 0）。
async fn private_counts(ctx: &TestContext, uid: i64) -> [u64; 4] {
    use crate::entity::sys_oauth_consent::{Column as ConsentCol, Entity as ConsentEntity};
    use crate::entity::sys_report_board::{Column as BoardCol, Entity as BoardEntity};
    use crate::entity::sys_scim_group_member::{Column as MemberCol, Entity as MemberEntity};
    let db = &ctx.state.db;
    let consent = ConsentEntity::find()
        .filter(ConsentCol::UserId.eq(uid))
        .count(db)
        .await
        .expect("统计 sys_oauth_consent 失败");
    let member = MemberEntity::find()
        .filter(MemberCol::UserId.eq(uid))
        .count(db)
        .await
        .expect("统计 sys_scim_group_member 失败");
    let board = BoardEntity::find()
        .filter(BoardCol::UserId.eq(uid))
        .count(db)
        .await
        .expect("统计 sys_report_board 失败");
    // `ai_chat_history` 无实体（AI 模块裸 SQL 维护），只能裸查
    let ai_rows = db
        .query_one_raw(crate::common::sql_dialect::stmt(
            db.get_database_backend(),
            "SELECT COUNT(*) AS c FROM ai_chat_history WHERE user_id = ?",
            [uid.into()],
        ))
        .await
        .expect("统计 ai_chat_history 失败");
    let ai_count = crate::common::raw_cell::aggregate_count(ai_rows, "c")
        .expect("解析 ai_chat_history 计数失败");
    [consent, member, board, ai_count as u64]
}

/// 审计行必须保留（用户删除不清审计域）。
async fn audit_rows(ctx: &TestContext, uid: i64) -> u64 {
    use crate::entity::sys_logininfor::{Column as LoginCol, Entity as LoginEntity};
    LoginEntity::find()
        .filter(LoginCol::UserId.eq(uid))
        .count(&ctx.state.db)
        .await
        .expect("统计 sys_logininfor 失败")
}

/// 单条删除入口：四张私属表归零，审计行保留。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn single_delete_purges_every_user_private_table() {
    let ctx = TestContext::new().await;
    let uname = "it_b400_single";
    let uid = create_user(&ctx, uname).await;
    let tenant_id = tenant_of(&ctx, uid).await;

    seed_private_rows(&ctx, uid, tenant_id).await;
    // 前置：四张表都真的有行（否则"删除后为 0"是空断言）
    assert_eq!(
        private_counts(&ctx, uid).await,
        [1, 1, 1, 1],
        "造数失败：四张私属表应各 1 行"
    );
    assert_eq!(audit_rows(&ctx, uid).await, 1, "造数失败：审计行应 1 行");

    let v = ctx.delete_json(&format!("/system/user/{uid}")).await;
    ctx.assert_ok(&v);

    assert_eq!(
        private_counts(&ctx, uid).await,
        [0, 0, 0, 0],
        "用户删除必须清空 ai_chat_history / sys_oauth_consent / \
         sys_scim_group_member / sys_report_board"
    );
    assert_eq!(
        audit_rows(&ctx, uid).await,
        1,
        "审计域（sys_logininfor）不随用户删除清理（保留期任务负责截断）"
    );
}

/// 批量删除入口：同一判据（两条清单上收为单一事实源后必须仍等价）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn batch_delete_purges_every_user_private_table() {
    let ctx = TestContext::new().await;
    let uid_a = create_user(&ctx, "it_b400_batch_a").await;
    let uid_b = create_user(&ctx, "it_b400_batch_b").await;
    let tenant_id = tenant_of(&ctx, uid_a).await;

    for uid in [uid_a, uid_b] {
        seed_private_rows(&ctx, uid, tenant_id).await;
        assert_eq!(
            private_counts(&ctx, uid).await,
            [1, 1, 1, 1],
            "造数失败：uid={uid} 四张私属表应各 1 行"
        );
    }

    let v = ctx
        .delete_json(&format!("/system/user/{uid_a},{uid_b}"))
        .await;
    ctx.assert_ok(&v);

    for uid in [uid_a, uid_b] {
        assert_eq!(
            private_counts(&ctx, uid).await,
            [0, 0, 0, 0],
            "批量删除必须与单条删除同一口径（uid={uid}）"
        );
        assert_eq!(
            audit_rows(&ctx, uid).await,
            1,
            "批量删除同样不清审计域（uid={uid}）"
        );
    }
}
