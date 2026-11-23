// stepby-axum/src/integration_tests/tenant_kick_owner_lookup.rs
//! 台账 b152 B2：租户踢线时**旧会话/旧 RT 的租户归属回查**三档结局
//! （真实调用 `SysTenantService::revoke_tenant_sessions`，不 mock）。
//!
//! 现状缺口：改造前这一处是本文件外唯一**手搓**归属查询的站点
//! （`SysUser::find().select_only()…into_tuple().all(db).await.unwrap_or_default()`），
//! 于是两个相反方向的缺陷都静默存在：
//!
//! 1. **读失败被折成"不属于本租户"** —— 一次数据库抖动让每条旧会话都算成 `tenant_id = 0`
//!    ⇒ 整租户踢线一条都不踢，而返回值 / 日志 / 界面三处都读不出"没踢"和"不该踢"的区别
//!    （AGENTS 69(a)「读不出来 ≠ 没有这件事」在吊销面上的断面）；
//! 2. 手搓的那一份**不在任何判据的采集面里**（`common::session_owner` 的三条锚点腿按方法名
//!    取锚点）⇒ 它静默了三批，比"复制四遍"那一族更隐蔽。
//!
//! 本模块因此判四件事，每件事都能指到一个相反的动作：
//! · 软删用户（`del_flag='2'`）的旧会话**必须被踢**——吊销口径刻意取"不过滤软删"的那一份
//!   仓储方法（在线列表口径反过来会永久留下软删用户的存量凭证）；
//! · 他租户用户 / 用户行确实不存在（孤儿按平台会话 = 现状）**不得被踢**（隔离边界）；
//! · 归属**证明不了**时：旧会话不踢（不得跨租户动手），但自带归属的会话**照常踢**
//!   （一次抖动不得被放大成"整轮吊销全都不做"）；
//! · 同一份种子在正常库上必须两条都踢（**对照组**——否则"回查失败时没踢"可以被
//!   "这条本来就不该踢"解释掉，那是恒假的判据）。
//!
//! 造数：直连隔离 sqlite 插 `sys_user`；会话与 RT 绑定经 `ctx.state.store` 写入隔离 Redis 槽
//! （与生产读路径同一抽象，不绕过 SharedStore）。租户 ID 用 9060+、用户 ID 用 9061+，
//! 避开迁移种子（admin user_id=1 / tid=0）。

use sea_orm::{ActiveModelTrait, Database, DatabaseConnection, Set};

use super::TestContext;
use crate::entity::sys_user;
use crate::service::sys_tenant_service::SysTenantService;

/// 测试租户（均非 0；本函数对 `tenant_id == 0` 直接早退）
const TID: i64 = 9060;
const OTHER_TID: i64 = 9061;

/// 直插一条用户（`del_flag` 由参数给，用于钉"吊销不过滤软删"这一维）
async fn insert_user(db: &DatabaseConnection, id: i64, tid: i64, del_flag: &str) {
    sys_user::ActiveModel {
        user_id: Set(id),
        user_name: Set(format!("it_kick_{id}")),
        nick_name: Set(format!("IT-KICK-{id}")),
        tenant_id: Set(tid),
        status: Set(Some("0".to_string())),
        del_flag: Set(Some(del_flag.to_string())),
        ..Default::default()
    }
    .insert(db)
    .await
    .expect("插入 sys_user 失败");
}

/// 旧会话 JSON（`tenant_id` 缺省 = 旧结构，必须靠归属回查证明是谁的）。
///
/// 只填**旧版本一定存在**的字段，`tenant_id` 显式给：`0` 走回查，非 0 由会话自己证明。
fn session_json(user_id: i64, tid: i64) -> String {
    serde_json::json!({
        "user_id": user_id,
        "username": format!("it_kick_{user_id}"),
        "ip": "127.0.0.1",
        "login_time": "2026-11-03 00:00:00",
        "browser": "it",
        "os": "it",
        "jti": format!("it-kick-{user_id}-{tid}"),
        "tenant_id": tid,
    })
    .to_string()
}

/// RT 绑定 JSON（字段名与 `sso_service::RefreshBinding` 的线上形状一致）
fn rt_json(user_id: i64, tid: i64) -> String {
    serde_json::json!({
        "client_id": "app_it_kick",
        "user_id": user_id,
        "username": format!("it_kick_{user_id}"),
        "scope": ["openid"],
        "tid": tid,
    })
    .to_string()
}

/// 写入一条 `online:{hash}`，返回 hash（键名由入参种子派生，逐条稳定可回查）
async fn seed_online(ctx: &TestContext, seed: &str, user_id: i64, tid: i64) -> String {
    let hash = crate::utils::crypto::token_hash(&format!("it-kick-online-{seed}"));
    ctx.state
        .store
        .set_ex(&format!("online:{hash}"), &session_json(user_id, tid), 3600)
        .await
        .expect("写 online 会话失败");
    hash
}

/// 写入一条 `sso:rt:{hash}`，返回 hash
async fn seed_rt(ctx: &TestContext, seed: &str, user_id: i64, tid: i64) -> String {
    let hash = crate::utils::crypto::token_hash(&format!("it-kick-rt-{seed}"));
    ctx.state
        .store
        .set_ex(&format!("sso:rt:{hash}"), &rt_json(user_id, tid), 3600)
        .await
        .expect("写 RT 绑定失败");
    hash
}

/// AT 绑定 JSON（字段名与 `sso_service::AccessBinding` 线上形状一致）。
/// 刻意**不写** `online:{hash}`：这正是 b282 T1 的缺口——AT 已签发、绑定已落盘，
/// 但 `to_json_text_opt` 失败时在线会话整支跳过 ⇒ ① 的 online 扫描无从发现它，
/// 而 `/sso/userinfo` 公开端点只验绑定、不查租户状态 ⇒ 停用后仍可取身份声明。
fn at_json(user_id: i64, tid: i64) -> String {
    serde_json::json!({
        "client_id": "app_it_kick",
        "user_id": user_id,
        "username": format!("it_kick_{user_id}"),
        "nick_name": "",
        "email": "",
        "scope": ["openid"],
        "auth_time": 0,
        "tid": tid,
    })
    .to_string()
}

/// 只写 `sso:at:{hash}`（无 online 键），返回 hash
async fn seed_at(ctx: &TestContext, seed: &str, user_id: i64, tid: i64) -> String {
    let hash = crate::utils::crypto::token_hash(&format!("it-kick-at-{seed}"));
    ctx.state
        .store
        .set_ex(&format!("sso:at:{hash}"), &at_json(user_id, tid), 3600)
        .await
        .expect("写 AT 绑定失败");
    hash
}

async fn exists(ctx: &TestContext, key: &str) -> bool {
    ctx.state
        .store
        .get(key)
        .await
        .expect("读 SharedStore 失败（测试输入坏了）")
        .is_some()
}

/// ① 归属回查的**数据事实**三档：本租户在职 / 本租户软删 / 他租 / 用户行不存在。
///
/// 可证伪性：
/// · 若误用带 `del_flag='0'` 的仓储方法（在线列表口径），软删那条会留在库里 ⇒ ①-b 红；
/// · 若吊销不看归属（全踢），①-c / ①-d 红（跨租户动手）；
/// · 若回查整条被绕过（折成 0），①-a / ①-b 红（本租户的一条都没踢）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_kick_resolves_legacy_owner_and_excludes_other_tenants() {
    let ctx = TestContext::new().await;
    const U_ACTIVE: i64 = 9062;
    const U_SOFT: i64 = 9063;
    const U_OTHER: i64 = 9064;
    const U_GONE: i64 = 9065;

    insert_user(&ctx.state.db, U_ACTIVE, TID, "0").await;
    insert_user(&ctx.state.db, U_SOFT, TID, "2").await;
    insert_user(&ctx.state.db, U_OTHER, OTHER_TID, "0").await;
    // U_GONE 故意不建行：孤儿（数据事实）按平台会话处理 = 既有口径

    let h_active = seed_online(&ctx, "active", U_ACTIVE, 0).await;
    let h_soft = seed_online(&ctx, "soft", U_SOFT, 0).await;
    let h_other = seed_online(&ctx, "other", U_OTHER, 0).await;
    let h_gone = seed_online(&ctx, "gone", U_GONE, 0).await;
    let rt_soft = seed_rt(&ctx, "soft", U_SOFT, 0).await;
    let rt_other = seed_rt(&ctx, "other", U_OTHER, 0).await;

    let revoked = ctx.state.tenant_service.revoke_tenant_sessions(TID).await;
    assert_eq!(
        revoked, 2,
        "应恰好吊销「在职 + 软删」两条旧会话，实际 {revoked}"
    );

    assert!(
        !exists(&ctx, &format!("online:{h_active}")).await,
        "①-a 本租户在职用户的旧会话应被吊销"
    );
    assert!(
        !exists(&ctx, &format!("online:{h_soft}")).await,
        "①-b 软删用户的旧会话同样必须失效（吊销刻意不过滤 del_flag）"
    );
    assert!(
        exists(&ctx, &format!("online:{h_other}")).await,
        "①-c 他租户会话不得被误杀（跨租户动作不可逆）"
    );
    assert!(
        exists(&ctx, &format!("online:{h_gone}")).await,
        "①-d 用户行确实不存在 ⇒ 按平台会话处理（= 现状），不得当成「谁的都是本租户」"
    );
    assert!(
        !exists(&ctx, &format!("sso:rt:{rt_soft}")).await,
        "①-e 旧 RT 绑定与旧会话共用同一份归属回查，软删用户的 RT 必须一并吊销"
    );
    assert!(
        exists(&ctx, &format!("sso:rt:{rt_other}")).await,
        "①-f 他租户的旧 RT 不得被误删"
    );
}

/// b282 T1：`sso:at:*` 必须纳入租户停用踢线，且**不依赖 online 键**。
///
/// 可证伪性：若仍只靠 ① 的 online 扫描，本用例三枚 AT 一枚都扫不到 ⇒ 红；
/// 若归属判定漏掉 tid=0 旧绑定，T1-b 红；若按 tid 过滤写反，T1-c 红（跨租户误撤）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_kick_revokes_access_tokens_without_online_key() {
    let ctx = TestContext::new().await;
    const U_MINE: i64 = 9081;
    const U_OTHER: i64 = 9082;
    insert_user(&ctx.state.db, U_MINE, TID, "0").await;
    insert_user(&ctx.state.db, U_OTHER, OTHER_TID, "0").await;

    let at_mine = seed_at(&ctx, "mine", U_MINE, TID).await;
    let at_legacy = seed_at(&ctx, "legacy", U_MINE, 0).await;
    let at_other = seed_at(&ctx, "other", U_OTHER, OTHER_TID).await;

    // 返回值契约保持"在线会话数"（本用例没 seed online，故不断言它的具体值）；
    // AT 撤销由键状态 + Site::TenantKickAt 指标作证。
    ctx.state.tenant_service.revoke_tenant_sessions(TID).await;
    assert!(
        !exists(&ctx, &format!("sso:at:{at_mine}")).await,
        "T1-a 无 online 键的本租 AT 必须被扫描兜底撤销"
    );
    assert!(
        !exists(&ctx, &format!("sso:at:{at_legacy}")).await,
        "T1-b tid=0 旧绑定按用户归属回查命中后必须撤销"
    );
    assert!(
        exists(&ctx, &format!("sso:at:{at_other}")).await,
        "T1-c 他租户 AT 不得被误撤（跨租户动作不可逆）"
    );
}

/// ② 归属**证明不了**时的去向：旧凭证不动、自带归属的照常吊销。
///
/// 断面不是 mock：服务持有一枚**没有 `sys_user` 表**的库（`sqlite::memory:` 空库），
/// 于是 `tenant_ids_by_user_ids` 返回真实的 `DbErr`（no such table）——这正是
/// 改造前被 `unwrap_or_default()` 折成空表的那条错误路径。
///
/// 两条结论方向相反，缺一都不是修好：
/// · 旧会话（`tenant_id=0`）不踢 ⇒ 不得在一次存储故障里去动归属未证明的凭证；
/// · 自带归属的会话**必须照踢** ⇒ 改造前的形状会把这一条也拖成 `tenant_id=0` 吗？
///   不会（`session.tenant_id != 0` 时旧代码直接取字段），但新实现走了
///   `LegacyOwnerLookup::owner_of`，所以**这条判据锁的是新实现的方向**：
///   回查失败只影响"没有自带归属"的凭证，不得把故障放大成整轮不踢。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_kick_with_unresolvable_owner_skips_legacy_but_keeps_proven() {
    let ctx = TestContext::new().await;
    const U_KICK: i64 = 9071;

    // 库里没有 sys_user 行（也不建表）⇒ 回查必然失败
    let broken = Database::connect("sqlite::memory:")
        .await
        .expect("空 sqlite 内存库应可连接（测试输入坏了）");
    let svc = SysTenantService::new(broken, ctx.state.store.clone());

    let h_legacy = seed_online(&ctx, "unresolved-legacy", U_KICK, 0).await;
    let h_proven = seed_online(&ctx, "unresolved-proven", U_KICK, TID).await;
    let rt_legacy = seed_rt(&ctx, "unresolved-legacy", U_KICK, 0).await;

    let revoked = svc.revoke_tenant_sessions(TID).await;
    assert_eq!(
        revoked, 1,
        "②-a 回查失败不得拖住自带归属的会话（一次抖动 ≠ 整轮不踢），实际 {revoked}"
    );
    assert!(
        exists(&ctx, &format!("online:{h_legacy}")).await,
        "②-b 归属证明不了的旧会话不得动手（不得折成 0 后猜一个归属再吊销）"
    );
    assert!(
        !exists(&ctx, &format!("online:{h_proven}")).await,
        "②-c 自带归属的会话必须被吊销"
    );
    assert!(
        exists(&ctx, &format!("sso:rt:{rt_legacy}")).await,
        "②-d 旧 RT 绑定同属「证明不了」那一档，同样不得动手"
    );
}

/// ③ 对照组：与 ② **同一份种子**，但用户行存在且归属正常 ⇒ 两条都必须被踢。
///
/// 为什么必须单独一条：②-b 的"没踢"也可以被"这条本来就不该踢"解释掉——那 ② 就是恒假判据。
/// 只有这里把同形状的一条旧会话踢掉，②-b 才读成"是回查失败拦住了它"（AGENTS ⑥ 的正控）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_kick_resolves_the_same_legacy_session_when_the_db_is_healthy() {
    let ctx = TestContext::new().await;
    const U_KICK: i64 = 9081;

    insert_user(&ctx.state.db, U_KICK, TID, "0").await;

    let h_legacy = seed_online(&ctx, "control-legacy", U_KICK, 0).await;
    let h_proven = seed_online(&ctx, "control-proven", U_KICK, TID).await;
    let rt_legacy = seed_rt(&ctx, "control-legacy", U_KICK, 0).await;

    let revoked = ctx.state.tenant_service.revoke_tenant_sessions(TID).await;
    assert_eq!(
        revoked, 2,
        "③-a 同一形状的旧会话在库正常时必须被吊销（否则 ②-b 的红无法归因于回查失败），实际 {revoked}"
    );
    assert!(
        !exists(&ctx, &format!("online:{h_legacy}")).await,
        "③-b 对照组：旧会话已吊销"
    );
    assert!(
        !exists(&ctx, &format!("online:{h_proven}")).await,
        "③-c 对照组：自带归属的会话已吊销"
    );
    assert!(
        !exists(&ctx, &format!("sso:rt:{rt_legacy}")).await,
        "③-d 对照组：旧 RT 绑定已吊销"
    );
}
