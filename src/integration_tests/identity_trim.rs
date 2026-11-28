// stepby-axum/src/integration_tests/identity_trim.rs
//! 身份字段首尾归一化的**行为**验证（b370）。
//!
//! 形状锁 `handler/identity_trim_guard` 管"每个入口都接了归一化"；本文件管"接线后
//! 用户看到的行为真的变了"。四条用例对应立案时的三条后果 + 一条历史兼容：
//!
//! 1. `"   "`（纯空白）不得建出账号（修前 `min = 2` 放行 ⇒ 列表里一个看不见的用户）；
//! 2. `" it_trim_u "` / `" 张三 "` 写入后按归一化值落库（修前原样落库，与 `it_trim_u`
//!    并存成两个肉眼看不出差别的账号）；
//! 3. 用带首尾空白/零宽字符的用户名登录必须成功（修前直接"用户名或密码错误"）；
//! 4. 修复前**已经存在**的带空格账号仍能登录（归一化查不到时按原串回退，不把人锁死）。

use axum::http::{Method, StatusCode};
use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};

use super::TestContext;

/// 统一的建用户载荷（`userName` / `nickName` 由调用方决定）。
///
/// 邮箱刻意从**手机号**派生而不是从用户名派生：本轮要钉的正是"用户名是纯空白"，
/// 若邮箱跟着用户名走会变成 `@stepby.test`（非法邮箱）——那会让 `garde(email)`
/// 先一步返回 400，用户名判据被**掩蔽**，变异验证时测试仍然是绿的（实测踩到过一次）。
fn user_payload(user_name: &str, nick_name: &str, phone: &str) -> serde_json::Value {
    serde_json::json!({
        "deptId": 103,
        "userName": user_name,
        "nickName": nick_name,
        "email": format!("{phone}@stepby.test"),
        "phonenumber": phone,
        "password": "Stepby@12345",
        "status": "0"
    })
}

/// 立案后果①：纯空白的用户名不得建出"看不见的账号"。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn whitespace_only_username_is_rejected() {
    let ctx = TestContext::new().await;

    // 两个空格：修前通过 `length(chars, min = 2)`
    let (status, v) = ctx
        .send_raw(ctx.request(
            Method::POST,
            "/system/user",
            Some(user_payload("  ", "空白账号", "13800006101")),
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "纯空白用户名必须 400（不是建出空行账号），实际: HTTP {status} {v}"
    );
    assert_eq!(v["code"], 400);

    // 零写：库中不得出现空名行（按空名直接查，列表 LIKE 对空白不可靠）
    let rows = ctx
        .state
        .db
        .query_all_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            "SELECT user_id FROM sys_user WHERE TRIM(user_name) = ''".to_string(),
        ))
        .await
        .expect("查空名用户失败");
    assert!(
        rows.is_empty(),
        "被拒请求不得落库；实际存在 {} 条空名用户",
        rows.len()
    );

    // 对照组：同一份载荷换成正常名 ⇒ 200（证明拒绝的是空白，不是别的字段）
    let v = ctx
        .post_json(
            "/system/user",
            user_payload("it_ws_ctrl", "空白对照", "13800006102"),
        )
        .await;
    ctx.assert_ok(&v);
}

/// 立案后果②：首尾空白在写入时被归一化，不会与无空白的同名账号并存。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn username_and_nickname_are_trimmed_on_write() {
    let ctx = TestContext::new().await;

    let v = ctx
        .post_json(
            "/system/user",
            user_payload("  it_trim_u  ", " 张三 ", "13800006103"),
        )
        .await;
    ctx.assert_ok(&v);

    // 落库值是归一化后的形态
    let v = ctx.get_json("/system/user/list?userName=it_trim_u").await;
    let rows = v["rows"].as_array().expect("rows 应为数组");
    assert_eq!(rows.len(), 1, "只应存在一个 `it_trim_u`，实际: {v}");
    assert_eq!(
        rows[0]["userName"], "it_trim_u",
        "用户名必须去掉首尾空白后落库"
    );
    assert_eq!(rows[0]["nickName"], "张三", "昵称必须去掉首尾空白后落库");

    // 带空白的同名再建 ⇒ 必须判重（若未归一化，这里会成功插入第二个账号）
    let (status, v) = ctx
        .send_raw(ctx.request(
            Method::POST,
            "/system/user",
            Some(user_payload(" it_trim_u ", "重复", "13800006104")),
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "归一化后同名必须判重（否则 `admin ` 与 `admin` 会并存成两个账号），实际: HTTP {status} {v}"
    );
}

/// 立案后果③：登录容忍首尾空白与零宽字符（复制粘贴的高频残留）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn login_tolerates_surrounding_whitespace_and_zero_width() {
    let ctx = TestContext::new().await;
    let v = ctx
        .post_json(
            "/system/user",
            user_payload("it_trim_login", "登录归一", "13800006105"),
        )
        .await;
    ctx.assert_ok(&v);

    // 1) 首尾空格
    let token = super::login(
        &ctx.app,
        super::next_peer_ip(),
        "  it_trim_login ",
        "Stepby@12345",
    )
    .await;
    assert!(!token.is_empty(), "带首尾空格的登录必须成功并签发 token");

    // 2) 零宽空格 U+200B（富文本复制常见残留，浏览器不可见）
    let token = super::login(
        &ctx.app,
        super::next_peer_ip(),
        "it_trim_login\u{200B}",
        "Stepby@12345",
    )
    .await;
    assert!(!token.is_empty(), "带零宽字符的登录必须成功并签发 token");
}

/// 立案后果③的兼容面：修复前已存在的带空格账号不得被归一化挡在门外。
///
/// 造法：先用接口建一个正常账号，再把库里的 `user_name` 直接改成带尾随空格的形态
/// （模拟修复前的历史数据）。登录时归一化名查不到，必须回退按原串再查一次。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_username_with_trailing_space_can_still_login() {
    let ctx = TestContext::new().await;
    let v = ctx
        .post_json(
            "/system/user",
            user_payload("it_legacy_sp", "历史空格", "13800006106"),
        )
        .await;
    ctx.assert_ok(&v);

    // 直接改库：把名字变成 `it_legacy_sp `（历史脏数据形态）
    ctx.state
        .db
        .execute_raw(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "UPDATE sys_user SET user_name = ? WHERE user_name = ?",
            [
                "it_legacy_sp ".to_string().into(),
                "it_legacy_sp".to_string().into(),
            ],
        ))
        .await
        .expect("改写历史脏数据失败");

    // 库确认：确实只有一个带尾随空格的账号
    let v = ctx
        .get_json("/system/user/list?userName=it_legacy_sp")
        .await;
    let rows = v["rows"].as_array().expect("rows 应为数组");
    assert_eq!(rows.len(), 1, "历史脏数据应只有一行，实际: {v}");

    // 归一化名查不到 ⇒ 回退按原串查 ⇒ 仍可登录（不锁死）
    let token = super::login(
        &ctx.app,
        super::next_peer_ip(),
        "it_legacy_sp ",
        "Stepby@12345",
    )
    .await;
    assert!(
        !token.is_empty(),
        "历史带空格账号必须仍能登录（回退查原串）"
    );
}

/// 同类横向检索（b370）：主数据标识字段同一缺陷——`min = 1` 的岗位编码允许 `" "`。
///
/// 岗位编码是唯一键，`" "` 这种"看起来空白"的编码建出来后，在岗位下拉里显示为空行，
/// 管理员无法判断那是什么。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn whitespace_only_post_code_is_rejected() {
    let ctx = TestContext::new().await;
    let (status, v) = ctx
        .send_raw(ctx.request(
            Method::POST,
            "/system/post",
            Some(serde_json::json!({
                "postCode": "  ",
                "postName": "空白编码岗位",
                "postSort": 9,
                "status": "0"
            })),
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "纯空白岗位编码必须 400（`min = 1` 修前放行），实际: HTTP {status} {v}"
    );

    // 对照组：正常编码 200（证明拒绝的是空白）
    let v = ctx
        .post_json(
            "/system/post",
            serde_json::json!({
                "postCode": "it_post_ws_ctrl",
                "postName": "空白对照岗位",
                "postSort": 9,
                "status": "0"
            }),
        )
        .await;
    ctx.assert_ok(&v);
}

/// 角色键（权限判据）的首尾归一化：`"it_role_ws "` 与 `"it_role_ws"` 必须是同一个键。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn role_key_is_trimmed_so_permission_keys_stay_unique() {
    let ctx = TestContext::new().await;
    let v = ctx
        .post_json(
            "/system/role",
            serde_json::json!({
                "roleName": " 空白角色 ",
                "roleKey": "  it_role_ws  ",
                "roleSort": 9,
                "status": "0",
                "menuIds": [100]
            }),
        )
        .await;
    ctx.assert_ok(&v);

    let v = ctx.get_json("/system/role/list?roleKey=it_role_ws").await;
    let rows = v["rows"].as_array().expect("rows 应为数组");
    assert_eq!(rows.len(), 1, "只应存在一个 `it_role_ws`，实际: {v}");
    assert_eq!(
        rows[0]["roleKey"], "it_role_ws",
        "角色键必须去掉首尾空白后落库"
    );
    assert_eq!(rows[0]["roleName"], "空白角色", "角色名同样归一化");

    // 带空白的同键再建 ⇒ 必须判重（修前会插出第二个肉眼同名的权限键）
    let (status, v) = ctx
        .send_raw(ctx.request(
            Method::POST,
            "/system/role",
            Some(serde_json::json!({
                "roleName": "重复角色",
                "roleKey": " it_role_ws ",
                "roleSort": 9,
                "status": "0",
                "menuIds": [100]
            })),
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "归一化后同键必须判重，实际: HTTP {status} {v}"
    );
}
