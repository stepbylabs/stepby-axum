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

/// b628：个人筛选方案跨设备持久化、同页同名覆盖、与引导版本共存、删除与非法输入拒绝。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_user_pref_filter_schemes_chain() {
    let ctx = TestContext::new().await;

    // 1. 初始为空
    let v = ctx.get_json("/system/profile/filter-schemes").await;
    ctx.assert_ok(&v);
    assert_eq!(
        v["data"].as_array().map(|a| a.len()),
        Some(0),
        "初始为空: {v}"
    );

    // 2. 先写引导版本，验证后续方案写入不会把它抹掉
    let v = ctx
        .put_json(
            "/system/profile/pref",
            serde_json::json!({ "tourSeenVersion": "b628" }),
        )
        .await;
    ctx.assert_ok(&v);

    // 3. 新建方案：分页参数由服务端剔除，标量条件原样保留
    let v = ctx
        .post_json(
            "/system/profile/filter-schemes",
            serde_json::json!({
                "pageKey": "/system/user",
                "name": "启用账号",
                "query": {
                    "userName": "admin",
                    "status": "0",
                    "pageNum": 9,
                    "pageSize": 100,
                    "empty": ""
                }
            }),
        )
        .await;
    ctx.assert_ok(&v);
    let list = v["data"].as_array().expect("列表应为数组");
    assert_eq!(list.len(), 1, "新建后应有 1 条方案: {v}");
    let scheme_id = list[0]["id"].as_str().expect("方案应带 id").to_string();
    assert_eq!(list[0]["pageKey"], "/system/user");
    assert_eq!(list[0]["name"], "启用账号");
    assert_eq!(list[0]["query"]["status"], "0");
    assert!(
        list[0]["query"].get("pageNum").is_none(),
        "分页参数应被剔除"
    );
    assert!(list[0]["query"].get("empty").is_none(), "空值应被剔除");

    // 4. 同页同名再次保存 = 覆盖（id 不变、query 更新）
    let v = ctx
        .post_json(
            "/system/profile/filter-schemes",
            serde_json::json!({
                "pageKey": "/system/user",
                "name": "启用账号",
                "query": { "status": "1" }
            }),
        )
        .await;
    ctx.assert_ok(&v);
    let list = v["data"].as_array().expect("列表应为数组");
    assert_eq!(list.len(), 1, "同名应覆盖而非新增: {v}");
    assert_eq!(list[0]["id"].as_str(), Some(scheme_id.as_str()));
    assert_eq!(list[0]["query"]["status"], "1");

    // 5. 另一页面方案 + 回读，确认持久化与引导版本共存
    let v = ctx
        .post_json(
            "/system/profile/filter-schemes",
            serde_json::json!({
                "pageKey": "/monitor/operlog",
                "name": "失败请求",
                "query": { "status": "1", "operName": "admin" }
            }),
        )
        .await;
    ctx.assert_ok(&v);
    assert_eq!(v["data"].as_array().map(|a| a.len()), Some(2));
    let v = ctx.get_json("/system/profile/filter-schemes").await;
    ctx.assert_ok(&v);
    assert_eq!(v["data"].as_array().map(|a| a.len()), Some(2));
    let v = ctx.get_json("/system/profile/pref").await;
    assert_eq!(
        v["data"]["tourSeenVersion"].as_str(),
        Some("b628"),
        "保存筛选方案不得抹掉引导版本: {v}"
    );

    // 6. 局部更新通知偏好也不得抹掉筛选方案
    let v = ctx
        .put_json(
            "/system/profile/pref",
            serde_json::json!({ "sysmsgNotify": "0" }),
        )
        .await;
    ctx.assert_ok(&v);
    let v = ctx.get_json("/system/profile/filter-schemes").await;
    assert_eq!(v["data"].as_array().map(|a| a.len()), Some(2));

    // 7. 非法输入：嵌套条件 / 非法页面标识 / 不存在 id
    let mut req = Request::builder()
        .method("POST")
        .uri("/system/profile/filter-schemes")
        .header("authorization", format!("Bearer {}", ctx.token))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "pageKey": "/system/user",
                "name": "坏条件",
                "query": { "nested": { "a": 1 } }
            })
            .to_string(),
        ))
        .expect("构造请求失败");
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((ctx.peer_ip, 4321))));
    let (status, v) = ctx.send_raw(req).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "嵌套条件应 400: {v}");

    let mut req = Request::builder()
        .method("POST")
        .uri("/system/profile/filter-schemes")
        .header("authorization", format!("Bearer {}", ctx.token))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "pageKey": "system/user?x=1",
                "name": "坏页面",
                "query": { "status": "0" }
            })
            .to_string(),
        ))
        .expect("构造请求失败");
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((ctx.peer_ip, 4322))));
    let (status, v) = ctx.send_raw(req).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "非法 pageKey 应 400: {v}");

    let mut req = Request::builder()
        .method("POST")
        .uri("/system/profile/filter-schemes")
        .header("authorization", format!("Bearer {}", ctx.token))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "id": "fs_missing",
                "pageKey": "/system/user",
                "name": "不存在",
                "query": { "status": "0" }
            })
            .to_string(),
        ))
        .expect("构造请求失败");
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((ctx.peer_ip, 4323))));
    let (status, v) = ctx.send_raw(req).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "不存在的 id 应 404: {v}");
    assert_eq!(v["code"].as_i64(), Some(404), "不存在的 id 应 404: {v}");

    // 8. 删除一条后再回读：另一条与引导版本仍在
    let v = ctx
        .delete_json(&format!("/system/profile/filter-schemes/{scheme_id}"))
        .await;
    ctx.assert_ok(&v);
    let list = v["data"].as_array().expect("列表应为数组");
    assert_eq!(list.len(), 1, "删除后应剩 1 条: {v}");
    assert_eq!(list[0]["name"], "失败请求");
    let mut req = Request::builder()
        .method("DELETE")
        .uri("/system/profile/filter-schemes/fs_missing")
        .header("authorization", format!("Bearer {}", ctx.token))
        .body(Body::empty())
        .expect("构造请求失败");
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((ctx.peer_ip, 4324))));
    let (status, v) = ctx.send_raw(req).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "重复删除应 404: {v}");
    assert_eq!(v["code"].as_i64(), Some(404), "重复删除应 404: {v}");
    let v = ctx.get_json("/system/profile/pref").await;
    assert_eq!(v["data"]["tourSeenVersion"].as_str(), Some("b628"));

    // 9. b630：分享开关持久化、个人列表带 ownerName、共享端点排除自己、非法 pageKey 400
    let v = ctx
        .post_json(
            "/system/profile/filter-schemes",
            serde_json::json!({
                "pageKey": "/system/user",
                "name": "团队视图",
                "query": { "status": "0" },
                "shared": true
            }),
        )
        .await;
    ctx.assert_ok(&v);
    let list = v["data"].as_array().expect("列表应为数组");
    let shared_scheme = list
        .iter()
        .find(|item| item["name"] == "团队视图")
        .expect("应返回共享方案");
    assert_eq!(shared_scheme["shared"], true, "共享标志应持久化: {v}");
    assert_eq!(
        shared_scheme["ownerName"], "admin",
        "共享方案应带当前用户名快照: {v}"
    );
    let v = ctx
        .get_json("/system/profile/filter-schemes/shared?pageKey=%2Fsystem%2Fuser")
        .await;
    ctx.assert_ok(&v);
    assert_eq!(
        v["data"].as_array().map(|a| a.len()),
        Some(0),
        "共享列表应排除调用者自己的方案: {v}"
    );
    let mut req = Request::builder()
        .method("GET")
        .uri("/system/profile/filter-schemes/shared?pageKey=bad%3Fx%3D1")
        .header("authorization", format!("Bearer {}", ctx.token))
        .body(Body::empty())
        .expect("构造请求失败");
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((ctx.peer_ip, 4323))));
    let (status, v) = ctx.send_raw(req).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "共享查询非法 pageKey 应 400: {v}"
    );
}
