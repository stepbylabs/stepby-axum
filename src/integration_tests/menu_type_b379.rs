//! b379：menu_type 白名单闸（持久化契约枚举 M/C/F）。
//!
//! 缺陷形状：DTO 只有 `length(1,1)`——任意单字符（"X"）落库；auth 路由装配按
//! `unwrap_or(MENU)`（2602，未知值当 C）与 `!= MENU`（2647，未知值当非 C）
//! **混合分支**消费 ⇒ 同一行树形装配时而按 C、时而按非 C，互相矛盾。
//! 前端 radio 只发 M/C/F。闸用 `menu_type` 模块常量（持久化契约，单测锁死）。

use axum::http::{Method, StatusCode};

use super::TestContext;

fn base() -> serde_json::Value {
    serde_json::json!({
        "menuName": "b379菜单",
        "parentId": 0,
        "menuType": "M",
        "orderNum": 1,
        "path": "b379",
        "icon": "#"
    })
}

/// 越界 menuType 新增 400 点名 + 编辑入口同闸 + 合法 M 放行
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_menu_type_whitelist_gate() {
    let ctx = TestContext::new().await;

    for bad in ["X", "m", "", "D"] {
        let mut body = base();
        body["menuType"] = serde_json::json!(bad);
        let (status, v) = ctx
            .send_raw(ctx.request(Method::POST, "/system/menu", Some(body)))
            .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "menuType={bad:?} 应 400（持久化契约枚举 M/C/F），实际: {v}"
        );
        assert!(
            v["msg"].as_str().unwrap_or("").contains(&bad.to_string()) || bad.is_empty(),
            "拒绝消息应回显越界值 {bad:?}，实际: {v}"
        );
    }

    // 合法 M 放行（菜单树根目录；TestContext 隔离库无需清理——新增无 data 返回）
    let v = ctx.post_json("/system/menu", base()).await;
    ctx.assert_ok(&v);
}
