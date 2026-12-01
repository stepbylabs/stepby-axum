// stepby-axum/src/integration_tests/sys_user_pref.rs
//! 用户消息偏好 / 免打扰模块链路集成测试：
//! - GET 获取默认偏好结构（无记录时返回全量接收 + 免打扰关闭）
//! - PUT 保存偏好（部分更新，合并返回完整 VO）→ 回读验证持久化
//! - 非法取值异常路径

use axum::body::Body;
use axum::extract::connect_info::ConnectInfo;
use axum::http::{Request, StatusCode};
use std::net::SocketAddr;

use super::TestContext;

/// 用户消息偏好全链路（默认结构 → 保存 → 回读 → 局部更新 → 非法值拒绝）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_user_pref_chain() {
    let ctx = TestContext::new().await;

    // 1. 获取默认偏好结构（admin 无记录：全量接收 + 免打扰关闭）
    let v = ctx.get_json("/system/profile/pref").await;
    assert_eq!(
        v["data"]["userId"], 1,
        "偏好 userId 应为 admin(1)，实际: {v}"
    );
    assert_eq!(
        v["data"]["emailNotify"].as_str(),
        Some("1"),
        "默认 emailNotify 应为 1，实际: {v}"
    );
    assert_eq!(
        v["data"]["sysmsgNotify"].as_str(),
        Some("1"),
        "默认 sysmsgNotify 应为 1，实际: {v}"
    );
    assert_eq!(
        v["data"]["announceNotify"].as_str(),
        Some("1"),
        "默认 announceNotify 应为 1，实际: {v}"
    );
    assert_eq!(
        v["data"]["dndEnabled"].as_str(),
        Some("0"),
        "默认 dndEnabled 应为 0，实际: {v}"
    );

    // 2. 保存偏好（PUT，返回合并后完整 VO）
    let v = ctx
        .put_json(
            "/system/profile/pref",
            serde_json::json!({
                "emailNotify": "0",
                "sysmsgNotify": "1",
                "announceNotify": "1",
                "dndEnabled": "1",
                "dndStart": "22:00",
                "dndEnd": "06:00"
            }),
        )
        .await;
    ctx.assert_ok(&v);
    assert_eq!(
        v["data"]["emailNotify"].as_str(),
        Some("0"),
        "保存后 emailNotify 应为 0，实际: {v}"
    );
    assert_eq!(
        v["data"]["dndStart"].as_str(),
        Some("22:00"),
        "保存后 dndStart 应为 22:00，实际: {v}"
    );

    // 3. 回读验证持久化
    let v = ctx.get_json("/system/profile/pref").await;
    assert_eq!(
        v["data"]["emailNotify"].as_str(),
        Some("0"),
        "回读 emailNotify 应为 0，实际: {v}"
    );
    assert_eq!(
        v["data"]["dndEnabled"].as_str(),
        Some("1"),
        "回读 dndEnabled 应为 1，实际: {v}"
    );
    assert_eq!(
        v["data"]["dndStart"].as_str(),
        Some("22:00"),
        "回读 dndStart 应为 22:00，实际: {v}"
    );
    assert_eq!(
        v["data"]["dndEnd"].as_str(),
        Some("06:00"),
        "回读 dndEnd 应为 06:00，实际: {v}"
    );

    // 4. 局部更新（只改 sysmsgNotify，其余字段沿用现有值）
    let v = ctx
        .put_json(
            "/system/profile/pref",
            serde_json::json!({ "sysmsgNotify": "0" }),
        )
        .await;
    ctx.assert_ok(&v);
    assert_eq!(
        v["data"]["sysmsgNotify"].as_str(),
        Some("0"),
        "局部更新后 sysmsgNotify 应为 0，实际: {v}"
    );
    assert_eq!(
        v["data"]["emailNotify"].as_str(),
        Some("0"),
        "未更新的 emailNotify 应沿用 0，实际: {v}"
    );

    // 5. 异常路径：非法取值 emailNotify=5 → 400
    let mut req = Request::builder()
        .method("PUT")
        .uri("/system/profile/pref")
        .header("authorization", format!("Bearer {}", ctx.token))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({ "emailNotify": "5" }).to_string(),
        ))
        .expect("构造请求失败");
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((ctx.peer_ip, 4321))));
    let (status, v) = ctx.send_raw(req).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "非法偏好取值应返回 400，实际: {status} {v}"
    );
}

/// 引导版本（`extra.tourSeenVersion`）必须**真的落库**并能回读（b436）。
///
/// 这条判据是被真机打出来的：第一版只把版本放进了 `PrefVo`，而仓储的 upsert SQL
/// 里根本没有 `extra` 这一列 —— `PUT` 返回 200、返回体里也带着 `tourSeenVersion: "1"`，
/// 可**回读就是空**。症状会表现为"用户看完引导、换台设备又弹一遍"，而接口看起来一切正常。
/// 所以判据必须是 `PUT` → `GET` 的回读，不能只断言 `PUT` 的返回体。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_user_pref_tour_version_persists() {
    let ctx = TestContext::new().await;

    // 1. 初值：从没看过
    let v = ctx.get_json("/system/profile/pref").await;
    assert!(
        v["data"]["tourSeenVersion"].is_null(),
        "初始应为 null（没看过），实际: {v}"
    );

    // 2. 写入版本
    let v = ctx
        .put_json(
            "/system/profile/pref",
            serde_json::json!({ "tourSeenVersion": "1" }),
        )
        .await;
    ctx.assert_ok(&v);

    // 3. 回读：这条才是关键（写成功 ≠ 落库成功）
    let v = ctx.get_json("/system/profile/pref").await;
    assert_eq!(
        v["data"]["tourSeenVersion"].as_str(),
        Some("1"),
        "版本必须回读得到（仓储 upsert 的 SET 里漏了 extra 就是这里红），实际: {v}"
    );

    // 4. 局部更新不该把版本冲掉（合并底稿必须含 extra）
    let v = ctx
        .put_json(
            "/system/profile/pref",
            serde_json::json!({ "sysmsgNotify": "0" }),
        )
        .await;
    ctx.assert_ok(&v);
    assert_eq!(
        v["data"]["tourSeenVersion"].as_str(),
        Some("1"),
        "只改通知开关不得清掉引导版本，实际: {v}"
    );

    // 5. 空串 = 清除
    let v = ctx
        .put_json(
            "/system/profile/pref",
            serde_json::json!({ "tourSeenVersion": "" }),
        )
        .await;
    ctx.assert_ok(&v);
    let v = ctx.get_json("/system/profile/pref").await;
    assert!(
        v["data"]["tourSeenVersion"].is_null(),
        "空串应清除版本（不是回一个空字符串），实际: {v}"
    );
}
