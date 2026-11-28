// stepby-axum/src/integration_tests/sys_menu_dept.rs
//! 菜单 + 部门模块链路集成测试：
//! - 菜单：列表 / 下拉树 / 角色菜单树 / 详情 / 新增 → 修改 → 排序 → 删除
//! - 部门：列表 / 排除节点 / 下拉树 / 详情 / 新增 → 修改 → 排序 → 删除

use super::TestContext;
use axum::http::{Method, StatusCode};

/// 菜单模块全链路。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_menu_chain() {
    let ctx = TestContext::new().await;

    // 1. 菜单列表（AjaxResult<Vec>，数据在 data 字段）
    let v = ctx.get_json("/system/menu/list").await;
    let data = v["data"].as_array().expect("data 应为数组");
    assert!(
        data.iter().any(|r| r["menuName"] == "系统管理"),
        "菜单列表应包含系统管理，实际: {v}"
    );

    // 2. 菜单下拉树
    let v = ctx.get_json("/system/menu/treeselect").await;
    let data = v["data"].as_array().expect("data 应为数组");
    assert!(
        data.iter().any(|n| n["label"] == "系统管理"),
        "下拉树应包含系统管理，实际: {v}"
    );

    // 3. 角色菜单树（roleId=1，顶层含 menus/checkedKeys）
    let v = ctx.get_json("/system/menu/roleMenuTreeselect/1").await;
    ctx.assert_ok(&v);
    assert!(
        v["menus"]
            .as_array()
            .map(|a| !a.is_empty())
            .unwrap_or(false),
        "角色菜单树 menus 不应为空，实际: {v}"
    );

    // 4. 菜单详情
    let v = ctx.get_json("/system/menu/1").await;
    assert_eq!(v["data"]["menuId"], 1, "菜单详情 menuId 应为 1，实际: {v}");

    // 5. 新增菜单
    let v = ctx
        .post_json(
            "/system/menu",
            serde_json::json!({
                "parentId": 1,
                "menuName": "集成测试菜单",
                "orderNum": 99,
                "path": "it-menu",
                "component": "system/itMenu/index",
                "menuType": "C",
                "visible": "0",
                "status": "0",
                "perms": "system:itMenu:list",
                "icon": "tool"
            }),
        )
        .await;
    ctx.assert_ok(&v);

    // 6. 按 perms 过滤查到新菜单
    let v = ctx
        .get_json("/system/menu/list?menuName=集成测试菜单")
        .await;
    let data = v["data"].as_array().expect("data 应为数组");
    assert_eq!(data.len(), 1, "应查到 1 条新菜单，实际: {v}");
    let menu_id = data[0]["menuId"].as_i64().expect("menuId 应为数字");

    // 7. 修改菜单
    let v = ctx
        .put_json(
            "/system/menu",
            serde_json::json!({
                "menuId": menu_id,
                "parentId": 1,
                "menuName": "集成测试菜单改",
                "menuType": "C"
            }),
        )
        .await;
    ctx.assert_ok(&v);
    let v = ctx.get_json(&format!("/system/menu/{}", menu_id)).await;
    assert_eq!(
        v["data"]["menuName"].as_str(),
        Some("集成测试菜单改"),
        "修改后的 menuName 应生效，实际: {v}"
    );

    // 7b. 权限键格式闸：通配符会命中超管短路，必须在写面拒绝（新增与修改两条路径）。
    let wildcard_menu = serde_json::json!({
        "parentId": 1,
        "menuName": "非法通配菜单",
        "orderNum": 100,
        "path": "it-wildcard",
        "component": "system/itWildcard/index",
        "menuType": "C",
        "visible": "0",
        "status": "0",
        "perms": "*:*:*"
    });
    let (status, v) = ctx
        .send_raw(ctx.request(Method::POST, "/system/menu", Some(wildcard_menu)))
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "通配权限键应 400，实际: {v}"
    );
    let (status, v) = ctx
        .send_raw(ctx.request(
            Method::PUT,
            "/system/menu",
            Some(serde_json::json!({
                "menuId": menu_id,
                "parentId": 1,
                "menuName": "集成测试菜单改",
                "menuType": "C",
                "perms": "*:*:*"
            })),
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "修改为通配权限键应 400，实际: {v}"
    );
    let v = ctx.get_json(&format!("/system/menu/{}", menu_id)).await;
    assert_eq!(
        v["data"]["perms"].as_str(),
        Some("system:itMenu:list"),
        "被拒绝的通配写入不得改动原 perms，实际: {v}"
    );

    // 8. 菜单排序
    let v = ctx
        .put_json(
            "/system/menu/updateSort",
            serde_json::json!({ "menuIds": "100,101", "orderNums": "1,2" }),
        )
        .await;
    ctx.assert_ok(&v);

    // 9. 删除菜单
    let v = ctx.delete_json(&format!("/system/menu/{}", menu_id)).await;
    ctx.assert_ok(&v);
    let v = ctx
        .get_json("/system/menu/list?menuName=集成测试菜单改")
        .await;
    let data = v["data"].as_array().expect("data 应为数组");
    assert!(data.is_empty(), "删除后不应再查到该菜单，实际: {v}");
}

/// 部门模块全链路。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_dept_chain() {
    let ctx = TestContext::new().await;

    // 1. 部门列表（data 数组）
    let v = ctx.get_json("/system/dept/list").await;
    let data = v["data"].as_array().expect("data 应为数组");
    assert!(
        data.iter().any(|d| d["deptName"] == "Stepby科技"),
        "部门列表应包含 Stepby科技，实际: {v}"
    );

    // 2. 排除节点列表（排除 100 后不应包含其自身）
    let v = ctx.get_json("/system/dept/list/exclude/100").await;
    let data = v["data"].as_array().expect("data 应为数组");
    assert!(
        !data.iter().any(|d| d["deptId"] == 100),
        "排除节点 100 后不应包含 deptId=100，实际: {v}"
    );

    // 3. 部门下拉树
    let v = ctx.get_json("/system/dept/treeselect").await;
    let data = v["data"].as_array().expect("data 应为数组");
    assert!(
        data.iter().any(|n| n["label"] == "Stepby科技"),
        "部门树应包含 Stepby科技，实际: {v}"
    );

    // 4. 部门详情
    let v = ctx.get_json("/system/dept/100").await;
    assert_eq!(
        v["data"]["deptId"], 100,
        "部门详情 deptId 应为 100，实际: {v}"
    );

    // 5. 新增部门（挂在 103 研发部门下）
    let v = ctx
        .post_json(
            "/system/dept",
            serde_json::json!({
                "parentId": 103,
                "deptName": "集成测试部门",
                "orderNum": 99,
                "leader": "Stepby",
                "phone": "15888888888",
                "email": "stepby@tzkj.net",
                "status": "0"
            }),
        )
        .await;
    ctx.assert_ok(&v);

    // 6. 查询到新部门
    let v = ctx
        .get_json("/system/dept/list?deptName=集成测试部门")
        .await;
    let data = v["data"].as_array().expect("data 应为数组");
    assert_eq!(data.len(), 1, "应查到 1 个新部门，实际: {v}");
    let dept_id = data[0]["deptId"].as_i64().expect("deptId 应为数字");

    // 7. 修改部门
    let v = ctx
        .put_json(
            "/system/dept",
            serde_json::json!({
                "deptId": dept_id,
                "parentId": 103,
                "deptName": "集成测试部门改"
            }),
        )
        .await;
    ctx.assert_ok(&v);
    let v = ctx.get_json(&format!("/system/dept/{}", dept_id)).await;
    assert_eq!(
        v["data"]["deptName"].as_str(),
        Some("集成测试部门改"),
        "修改后的 deptName 应生效，实际: {v}"
    );

    // 8. 部门排序
    let v = ctx
        .put_json(
            "/system/dept/updateSort",
            serde_json::json!({ "deptIds": "100,101", "orderNums": "1,2" }),
        )
        .await;
    ctx.assert_ok(&v);

    // 9. 删除部门
    let v = ctx.delete_json(&format!("/system/dept/{}", dept_id)).await;
    ctx.assert_ok(&v);
    let v = ctx
        .get_json("/system/dept/list?deptName=集成测试部门改")
        .await;
    let data = v["data"].as_array().expect("data 应为数组");
    assert!(data.is_empty(), "删除后不应再查到该部门，实际: {v}");
}

/// b310：菜单编辑的防环校验必须与落库互斥（并发 A→B / B→A 不得成环）
///
/// 立此案：`edit_menu` 先 `is_descendant` 判"新父不是自己的后代"，再 UPDATE，两步之间
/// 没有任何互斥。两个管理员并发把 A 挂到 B、B 挂到 A 时各自都读到旧树、都判无环，
/// 提交后成环——菜单从根不可达（界面凭空少两个菜单），授权与面包屑跟着断。
/// 读侧虽有深度上限不至于卡死，但用户无法自查"菜单去哪了"。
///
/// 判据（SQLite 上无法用行为复现并发，故用"锁被占 ⇒ 429"证明闸真的覆盖了写路径）：
/// ① 闸被他人持有时 edit_menu 必须 429 而不是照常落库；② 释放后同一编辑成功。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_edit_menu_is_serialized_by_tree_guard() {
    let ctx = TestContext::new().await;

    // 造一个待编辑菜单（父 = 系统管理 1）
    let v = ctx
        .post_json(
            "/system/menu",
            serde_json::json!({
                "parentId": 1,
                "menuName": "b310-并发闸",
                "orderNum": 99,
                "path": "b310-guard",
                "menuType": "C",
                "perms": "b310:guard:list"
            }),
        )
        .await;
    ctx.assert_ok(&v);
    // 新增接口只回 AjaxResult 成功消息（不回实体）⇒ 按 perms 反查 id（与既有用例同法）
    let v = ctx.get_json("/system/menu/list?menuName=b310-并发闸").await;
    let data = v["data"].as_array().expect("data 应为数组");
    assert_eq!(data.len(), 1, "应查到 1 条新菜单，实际: {v}");
    let menu_id = data[0]["menuId"].as_i64().expect("menuId 应为数字");

    let key = crate::common::write_guard::menu_tree_key();
    let held = ctx
        .state
        .store
        .set_nx_ex(&key, "other-admin", 60)
        .await
        .expect("占锁失败");
    assert!(held, "首次占锁应成功");

    let (status, body) = ctx
        .send_raw(ctx.request(
            Method::PUT,
            "/system/menu",
            Some(serde_json::json!({ "menuId": menu_id, "menuName": "b310-被闸挡住" })),
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "闸被占时必须 429（提示重试），实际: {status} {body}"
    );
    // 名字未被改（说明连写都没开始）
    let v = ctx.get_json(&format!("/system/menu/{menu_id}")).await;
    assert_eq!(
        v["data"]["menuName"].as_str(),
        Some("b310-并发闸"),
        "被闸挡住时不得落库，实际: {v}"
    );

    // 释放后同一编辑成功
    ctx.state.store.del(&[key]).await.expect("释放锁失败");
    let v = ctx
        .put_json(
            "/system/menu",
            serde_json::json!({ "menuId": menu_id, "menuName": "b310-放行后" }),
        )
        .await;
    ctx.assert_ok(&v);
    let v = ctx.get_json(&format!("/system/menu/{menu_id}")).await;
    assert_eq!(
        v["data"]["menuName"].as_str(),
        Some("b310-放行后"),
        "释放后编辑应生效，实际: {v}"
    );

    // 清理：删掉本用例造的菜单
    let v = ctx.delete_json(&format!("/system/menu/{menu_id}")).await;
    ctx.assert_ok(&v);
}

/// b373：排序号边界在**两条写入口**上必须一致。
///
/// 立案：单条编辑 `order_num` 受 `garde(range(0..=999))` 约束，而批量排序
/// （`updateSort` 的逗号串）只校验"非空 / 个数一致"，解析后的 `i32` 原样写库。
/// 于是同一行：内联排序填 5000 保存成功 ⇒ 再点「修改」保存被 400 拒绝。
/// 本用例把"999 通过 / 1000 与 -1 拒绝"在**单条与批量两条入口**上都钉住。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_sort_order_num_boundary_is_consistent_across_write_paths() {
    let ctx = TestContext::new().await;

    // ① 单条新增：orderNum=1000 必须 400（garde 上限）
    let (status, v) = ctx
        .send_raw(ctx.request(
            Method::POST,
            "/system/dept",
            Some(serde_json::json!({
                "parentId": 103,
                "deptName": "边界部门超限",
                "orderNum": 1000,
                "status": "0"
            })),
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "单条入口 orderNum=1000 应 400，实际: {v}"
    );

    // ② 单条新增：orderNum=999 通过（上界本身合法）
    let v = ctx
        .post_json(
            "/system/dept",
            serde_json::json!({
                "parentId": 103,
                "deptName": "边界部门上界",
                "orderNum": 999,
                "status": "0"
            }),
        )
        .await;
    ctx.assert_ok(&v);
    let v = ctx
        .get_json("/system/dept/list?deptName=边界部门上界")
        .await;
    let dept_id = v["data"]
        .as_array()
        .and_then(|rows| rows.first())
        .and_then(|d| d["deptId"].as_i64())
        .unwrap_or_else(|| panic!("应能查到边界部门，实际: {v}"));

    // ③ 批量排序：1000 必须 400（修前会 200 并写库）
    let (status, v) = ctx
        .send_raw(ctx.request(
            Method::PUT,
            "/system/dept/updateSort",
            Some(serde_json::json!({
                "deptIds": dept_id.to_string(),
                "orderNums": "1000"
            })),
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "批量入口 orderNums=1000 应 400（与单条入口同一上界），实际: {v}"
    );

    // ④ 批量排序：负数必须 400（排序号没有负语义）
    let (status, v) = ctx
        .send_raw(ctx.request(
            Method::PUT,
            "/system/dept/updateSort",
            Some(serde_json::json!({
                "deptIds": dept_id.to_string(),
                "orderNums": "-1"
            })),
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "批量入口 orderNums=-1 应 400，实际: {v}"
    );

    // ⑤ 批量排序：999 通过，并且真的落库（否则"拒绝"可能只是另一种静默）
    let v = ctx
        .put_json(
            "/system/dept/updateSort",
            serde_json::json!({ "deptIds": dept_id.to_string(), "orderNums": "999" }),
        )
        .await;
    ctx.assert_ok(&v);
    let v = ctx.get_json(&format!("/system/dept/{dept_id}")).await;
    assert_eq!(
        v["data"]["orderNum"].as_i64(),
        Some(999),
        "上界 999 应落库，实际: {v}"
    );

    // ⑥ 菜单批量入口同判据（同一条 `orderNums` 语义、不同服务，不能只修一处）
    let (status, v) = ctx
        .send_raw(ctx.request(
            Method::PUT,
            "/system/menu/updateSort",
            Some(serde_json::json!({ "menuIds": "100", "orderNums": "1000" })),
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "菜单批量排序也必须用同一上界，实际: {v}"
    );
    let v = ctx
        .put_json(
            "/system/menu/updateSort",
            serde_json::json!({ "menuIds": "100", "orderNums": "5" }),
        )
        .await;
    ctx.assert_ok(&v);

    // 清理（999 那条部门）
    let v = ctx.delete_json(&format!("/system/dept/{dept_id}")).await;
    ctx.assert_ok(&v);
}
