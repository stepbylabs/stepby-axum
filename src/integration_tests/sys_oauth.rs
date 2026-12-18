// stepby-axum/src/integration_tests/sys_oauth.rs
//! 第三方登录 / OAuth2 / OIDC 提供商链路集成测试：
//! - 公开端点：GET /oauth2/providers（启用提供商列表）、GET /oauth2/authorize
//! - 提供商管理：列表 / 详情 / 新增 → 修改 → 删除 / 启停（status）
//! - 绑定管理：GET /oauth2/my-bindings（当前账号绑定列表）
//!
//! 种子数据（m20260819_000001_oauth_module）：
//! github / gitee / wecom / oidc 四个提供商（provider_id 1..=4，enabled='0'）。
//!
//! 唯一前缀：it_oa。

use super::TestContext;
use axum::http::Method;

/// 公开端点 + 提供商分页/详情：种子数据与脱敏校验。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_oauth_provider_list_and_detail() {
    let ctx = TestContext::new().await;

    // 1. 公开：启用提供商列表（种子均未启用，应为空数组）
    let v = ctx.get_json("/oauth2/providers").await;
    let providers = v["data"].as_array().expect("data 应为数组");
    assert!(
        providers.is_empty(),
        "种子提供商默认未启用，公开列表应为空，实际: {v}"
    );

    // 2. 分页列表（需登录）
    let v = ctx
        .get_json("/system/oauth/provider/list?pageNum=1&pageSize=10")
        .await;
    let rows = v["rows"].as_array().expect("rows 应为数组");
    assert!(rows.len() >= 4, "种子应至少 4 个提供商，实际: {v}");
    assert_eq!(v["total"].as_u64(), Some(4), "提供商总数应为 4，实际: {v}");

    // 3. 详情（provider_id=1 为 github）——client_secret 必须脱敏
    let v = ctx.get_json("/system/oauth/provider/1").await;
    assert_eq!(v["data"]["providerId"], 1, "providerId 应为 1，实际: {v}");
    assert_eq!(
        v["data"]["providerCode"].as_str(),
        Some("github"),
        "providerCode 应为 github，实际: {v}"
    );
    assert_eq!(
        v["data"]["clientSecret"].as_str(),
        Some(""),
        "出参 client_secret 应脱敏为空串，实际: {v}"
    );
}

/// 提供商 CRUD 全链路：新增 → 修改 → 启停 → 删除。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_oauth_provider_crud_chain() {
    let ctx = TestContext::new().await;

    // 1. 新增提供商
    let v = ctx
        .post_json(
            "/system/oauth/provider",
            serde_json::json!({
                "providerCode": "it_oa_github",
                "providerName": "集成测试 OAuth",
                "providerType": "github",
                "clientId": "it-client-id",
                "clientSecret": "it-client-secret",
                "authorizeUrl": "https://example.com/oauth/authorize",
                "tokenUrl": "https://example.com/oauth/token",
                "userInfoUrl": "https://example.com/oauth/userinfo",
                "scope": "read:user",
                "redirectUri": "http://localhost:5173/oauth-login",
                "autoCreateUser": "1",
                "enabled": "1",
                "displayOrder": 99,
                "remark": "集成测试"
            }),
        )
        .await;
    ctx.assert_ok(&v);
    let new_id = v["data"]["providerId"].as_i64().expect("应返回 providerId");

    // 2. 按 providerCode 过滤查询
    let v = ctx
        .get_json("/system/oauth/provider/list?providerCode=it_oa_github")
        .await;
    let rows = v["rows"].as_array().expect("rows 应为数组");
    assert_eq!(rows.len(), 1, "应查到 1 个新提供商，实际: {v}");
    assert_eq!(
        rows[0]["clientSecret"].as_str(),
        Some(""),
        "列表出参 client_secret 应脱敏，实际: {v}"
    );

    // 3. 修改提供商
    let v = ctx
        .put_json(
            "/system/oauth/provider",
            serde_json::json!({
                "providerId": new_id,
                "providerCode": "it_oa_github",
                "providerName": "集成测试 OAuth 改",
                "providerType": "github",
                "clientId": "it-client-id-2",
                "clientSecret": "",
                "authorizeUrl": "https://example.com/oauth/authorize",
                "tokenUrl": "https://example.com/oauth/token",
                "userInfoUrl": "https://example.com/oauth/userinfo",
                "scope": "read:user",
                "redirectUri": "http://localhost:5173/oauth-login",
                "autoCreateUser": "1",
                "enabled": "1"
            }),
        )
        .await;
    ctx.assert_ok(&v);

    // 4. 详情确认修改生效
    let v = ctx
        .get_json(&format!("/system/oauth/provider/{}", new_id))
        .await;
    assert_eq!(
        v["data"]["providerName"].as_str(),
        Some("集成测试 OAuth 改"),
        "修改后的 providerName 应生效，实际: {v}"
    );

    // 5. 启停：停用（enabled=0）
    let v = ctx
        .put_json(
            &format!("/system/oauth/provider/{}/status?enabled=0", new_id),
            serde_json::json!({}),
        )
        .await;
    ctx.assert_ok(&v);
    let v = ctx
        .get_json(&format!("/system/oauth/provider/{}", new_id))
        .await;
    assert_eq!(
        v["data"]["enabled"].as_str(),
        Some("0"),
        "停用后 enabled 应为 0，实际: {v}"
    );

    // 6. 再启用（enabled=1）后，公开端点应能看到该提供商
    let v = ctx
        .put_json(
            &format!("/system/oauth/provider/{}/status?enabled=1", new_id),
            serde_json::json!({}),
        )
        .await;
    ctx.assert_ok(&v);
    let v = ctx.get_json("/oauth2/providers").await;
    let providers = v["data"].as_array().expect("data 应为数组");
    let hit = providers
        .iter()
        .find(|p| p["providerCode"] == "it_oa_github")
        .unwrap_or_else(|| panic!("启用后公开列表应包含新提供商，实际: {v}"));
    // b174：providerType 必须随公开列表下发——登录页据此选图标，而 providerCode 是
    // 管理员自定的串（本用例特意写成 it_oa_github 而不是 github），不能反推类型。
    assert_eq!(
        hit["providerType"].as_str(),
        Some("github"),
        "公开列表必须下发 providerType，实际: {v}"
    );

    // 7. 删除提供商
    let v = ctx
        .delete_json(&format!("/system/oauth/provider/{}", new_id))
        .await;
    ctx.assert_ok(&v);
    let v = ctx
        .get_json("/system/oauth/provider/list?providerCode=it_oa_github")
        .await;
    let rows = v["rows"].as_array().expect("rows 应为数组");
    assert!(rows.is_empty(), "删除后不应再查到该提供商，实际: {v}");
}

/// 提供商参数校验错误分支（确定性，无需外部依赖）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_oauth_provider_validation_errors() {
    let ctx = TestContext::new().await;

    // 1. 非法 providerType → 400（provider_type_invalid）
    let (status, v) = ctx
        .send_raw(ctx.request(
            Method::POST,
            "/system/oauth/provider",
            Some(serde_json::json!({
                "providerCode": "it_oa_bad",
                "providerName": "非法类型",
                "providerType": "not-a-provider",
                "clientId": "x",
                "clientSecret": "x",
                "authorizeUrl": "https://example.com",
                "tokenUrl": "https://example.com",
                "userInfoUrl": "https://example.com",
                "scope": "read:user",
                "redirectUri": "https://example.com/callback"
            })),
        ))
        .await;
    assert_ne!(
        v["code"], 200,
        "非法 providerType 业务码不应为 200，实际: {v}"
    );
    assert_eq!(
        status,
        axum::http::StatusCode::BAD_REQUEST,
        "非法 providerType 应 400，实际: {status}"
    );

    // 2. 重复 providerCode → 400（provider_code_exists）
    let (status, v) = ctx
        .send_raw(ctx.request(
            Method::POST,
            "/system/oauth/provider",
            Some(serde_json::json!({
                "providerCode": "github",
                "providerName": "重复 code",
                "providerType": "github",
                "clientId": "x",
                "clientSecret": "x",
                "authorizeUrl": "https://example.com",
                "tokenUrl": "https://example.com",
                "userInfoUrl": "https://example.com",
                "scope": "read:user",
                "redirectUri": "https://example.com/callback"
            })),
        ))
        .await;
    assert_ne!(
        v["code"], 200,
        "重复 providerCode 业务码不应为 200，实际: {v}"
    );
    assert_eq!(
        status,
        axum::http::StatusCode::BAD_REQUEST,
        "重复 providerCode 应 400，实际: {status}"
    );

    // 3. 批量删除传非法 ID（abc）→ 400（provider_id_invalid）
    let (status, v) = ctx
        .send_raw(ctx.request(Method::DELETE, "/system/oauth/provider/abc", None))
        .await;
    assert_ne!(v["code"], 200, "非法 ID 删除业务码不应为 200，实际: {v}");
    assert_eq!(
        status,
        axum::http::StatusCode::BAD_REQUEST,
        "非法 ID 删除应 400，实际: {status}"
    );

    // 4. 删除不存在的提供商 → 404（provider_not_found）
    let (status, v) = ctx
        .send_raw(ctx.request(Method::DELETE, "/system/oauth/provider/999999", None))
        .await;
    assert_ne!(
        v["code"], 200,
        "删除不存在提供商业务码不应为 200，实际: {v}"
    );
    assert_eq!(
        status,
        axum::http::StatusCode::NOT_FOUND,
        "删除不存在提供商应 404，实际: {status}"
    );

    // 5. 启停非法 enabled 值 → 400（enabled_invalid）
    let (status, v) = ctx
        .send_raw(ctx.request(
            Method::PUT,
            "/system/oauth/provider/1/status?enabled=2",
            Some(serde_json::json!({})),
        ))
        .await;
    assert_ne!(v["code"], 200, "非法 enabled 业务码不应为 200，实际: {v}");
    assert_eq!(
        status,
        axum::http::StatusCode::BAD_REQUEST,
        "非法 enabled 应 400，实际: {status}"
    );
}

use percent_encoding::percent_decode_str;

/// 授权发起与绑定管理端点。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_oauth_authorize_and_bindings() {
    let ctx = TestContext::new().await;

    // 1. 未启用提供商发起授权 → 400（provider_disabled）
    let (status, v) = ctx
        .send_raw(ctx.request(Method::GET, "/oauth2/authorize?providerCode=github", None))
        .await;
    assert_ne!(
        v["code"], 200,
        "未启用提供商授权业务码不应为 200，实际: {v}"
    );
    assert_eq!(
        status,
        axum::http::StatusCode::BAD_REQUEST,
        "未启用提供商授权应 400，实际: {status}"
    );

    // 2. 不存在的提供商 → 404（provider_not_found）
    let (status, v) = ctx
        .send_raw(ctx.request(
            Method::GET,
            "/oauth2/authorize?providerCode=nonexistent",
            None,
        ))
        .await;
    assert_ne!(
        v["code"], 200,
        "不存在提供商授权业务码不应为 200，实际: {v}"
    );
    assert_eq!(
        status,
        axum::http::StatusCode::NOT_FOUND,
        "不存在提供商授权应 404，实际: {status}"
    );

    // 3. 当前账号绑定列表（新上下文无绑定，应为空数组）
    let v = ctx.get_json("/oauth2/my-bindings").await;
    let data = v["data"].as_array().expect("data 应为数组");
    assert!(data.is_empty(), "初始应无任何第三方绑定，实际: {v}");
}

/// b274（V-1）：OAuth 回调的上游 `error` 参数是**攻击者/第三方可控**的查询参数——
/// 修复前直接拼进错误消息并 302 到前端登录页展示（公开端点不可信字符串直出，
/// 可被用于在登录页渲染任意文案做钓鱼）。修复后按 RFC 6749 §5.2 白名单映射：
/// 仅 `access_denied` / `invalid_scope` 给出用户可自救文案，其余（含未知值）
/// 折叠 `unknown_error` 通用文案——**重定向 Location 的 error 参数不得含原始攻击串**。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_oauth_callback_error_param_never_echoes_attacker_string() {
    let ctx = TestContext::new().await;
    let location_error_of = |headers: &axum::http::HeaderMap| -> String {
        let loc = headers
            .get(axum::http::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        loc.split("error=").nth(1).unwrap_or_default().to_string()
    };

    // ① 未知/恶意值：重定向到登录页，error 参数必须是 URL 编码的通用文案（不含攻击串）
    let attack = "%3Cscript%3Ealert(1)%3C%2Fscript%3E";
    let (status, headers, _) = ctx
        .send_binary(ctx.request(
            Method::GET,
            &format!("/oauth2/callback?error={attack}&state=x"),
            None,
        ))
        .await;
    assert!(
        status.is_redirection(),
        "上游拒绝授权应 3xx 重定向到前端登录页，实际: {status}"
    );
    let err_param = location_error_of(&headers);
    assert!(
        !err_param.contains("<script>"),
        "error 参数不得回显攻击串（解码前后都不行），实际: {err_param}"
    );

    // ② 已知白名单值 access_denied：给用户可自救文案
    let (status, headers, _) = ctx
        .send_binary(ctx.request(Method::GET, "/oauth2/callback?error=access_denied", None))
        .await;
    assert!(status.is_redirection(), "实际: {status}");
    let err_param = location_error_of(&headers);
    let decoded = percent_decode_str(&err_param)
        .decode_utf8_lossy()
        .to_string();
    assert!(
        decoded.contains("取消") || decoded.to_lowercase().contains("cancel"),
        "access_denied 必须映射为「您取消了授权」类自救文案，实际: {decoded}"
    );

    // ③ 对照：无 error 参数时走正常校验链（缺 code → code_missing，映射分支不误伤业务码面）
    let (status, headers, _) = ctx
        .send_binary(ctx.request(Method::GET, "/oauth2/callback", None))
        .await;
    assert!(status.is_redirection(), "实际: {status}");
    let decoded = percent_decode_str(&location_error_of(&headers))
        .decode_utf8_lossy()
        .to_string();
    assert!(
        decoded.contains("code") || decoded.contains("授权码"),
        "无 error 参数应报 code_missing（业务码面不回归），实际: {decoded}"
    );
}

/// b272：租户的 provider 管理面必须对齐登录页生效视图——平台下发行（tid=0）在
/// 租户列表/详情**只读可见**（此前列表只查本租户 ⇒ 平台 provider 在租户登录页真实
/// 出现并有功能效果、租户管理端却查无此行）；写侧（编辑/启停/删除）保持收口
/// （平台行对租户 403），`platformManaged` 标注来源供前端禁用写按钮。
///
/// service 层直测（与 `flow_approver_tenant.rs` 同形状）：租户操作者 tid=9030、
/// 平台操作者 tid=0；种子行 provider_id 1..4 均为平台层（tid=0）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_oauth_provider_tenant_view_matches_login_page() {
    use crate::service::sys_oauth_service::{ProviderQueryDto, ProviderUpsertDto};

    let ctx = TestContext::new().await;
    const TID_TENANT: i64 = 9030;
    const TID_OTHER: i64 = 9040;
    let svc = &ctx.state.oauth_service;
    let query = || ProviderQueryDto {
        page_num: 1,
        page_size: 50,
        order_by_column: None,
        is_asc: None,
        provider_name: None,
        provider_code: None,
        provider_type: None,
        enabled: None,
    };

    // ① 租户列表包含平台种子行（tid=0 的 github/gitee/wecom/oidc）——改造前必缺；
    //    全部行 platformManaged=true（种子里没有租户行）
    let (rows, total) = svc
        .get_provider_page(query(), Some(TID_TENANT))
        .await
        .expect("租户列表查询失败");
    assert!(
        total >= 4 && rows.iter().any(|r| r.provider_id == 1),
        "租户列表必须包含平台下发行 provider_id=1（登录页生效面），实际 total={total}"
    );
    assert!(
        rows.iter().all(|r| r.platform_managed),
        "种子行均为平台下发，platformManaged 必须为 true，实际: {rows:?}"
    );

    // ② 租户可读平台行详情（排查登录页按钮来源）——改造前 ensure_provider_access 403
    let detail = svc
        .get_provider_by_id(1, TID_TENANT)
        .await
        .expect("租户应可读平台行详情（只读可见）");
    assert!(
        detail.platform_managed,
        "平台行详情 platformManaged 应为 true"
    );

    // ③ 对照：其它租户的行对租户不可见（不得把"可见平台行"放宽成"可见一切"）——
    //    直插 TID_OTHER 的一行 provider，租户 9030 的列表必须查无此行。
    let other = svc
        .add_provider(
            ProviderUpsertDto {
                provider_id: None,
                provider_code: "it_oa_other_tenant".to_string(),
                provider_name: "他租自建".to_string(),
                provider_type: "github".to_string(),
                client_id: "other-id".to_string(),
                client_secret: "other-secret".to_string(),
                authorize_url: "https://example.com/oauth/authorize".to_string(),
                token_url: "https://example.com/oauth/token".to_string(),
                user_info_url: "https://example.com/oauth/userinfo".to_string(),
                scope: "read:user".to_string(),
                redirect_uri: "https://example.com/callback".to_string(),
                auto_create_user: Some("0".to_string()),
                enabled: Some("0".to_string()),
                display_order: Some(99),
                remark: None,
            },
            "it_b272_other",
            TID_OTHER,
        )
        .await
        .expect("他租新增应成功");
    assert!(
        !other.platform_managed,
        "他租自建行 platformManaged 应为 false"
    );
    let (rows_tenant, _) = svc
        .get_provider_page(query(), Some(TID_TENANT))
        .await
        .expect("租户列表查询失败");
    assert!(
        rows_tenant
            .iter()
            .all(|r| r.provider_id != other.provider_id),
        "租户列表不得出现他租自建行（可见面只有本租 + 平台），实际: {rows_tenant:?}"
    );

    // ④ 写侧保持收口：租户编辑/启停/删除平台行 → 403
    let evil = ProviderUpsertDto {
        provider_id: Some(1),
        provider_code: "github".to_string(),
        provider_name: "租户篡改".to_string(),
        provider_type: "github".to_string(),
        client_id: "evil".to_string(),
        client_secret: String::new(),
        authorize_url: "https://example.com/oauth/authorize".to_string(),
        token_url: "https://example.com/oauth/token".to_string(),
        user_info_url: "https://example.com/oauth/userinfo".to_string(),
        scope: "read:user".to_string(),
        redirect_uri: "https://example.com/callback".to_string(),
        auto_create_user: Some("0".to_string()),
        enabled: Some("0".to_string()),
        display_order: None,
        remark: None,
    };
    let err = svc
        .edit_provider(evil, "it_b272_tenant", TID_TENANT)
        .await
        .expect_err("租户编辑平台行必须 403");
    assert_eq!(err.code, 403, "编辑平台行错误码应为 403，实际: {err:?}");
    let err = svc
        .toggle_provider(1, "0".to_string(), TID_TENANT, None, "it_b272_tenant")
        .await
        .expect_err("租户启停平台行必须 403");
    assert_eq!(err.code, 403, "启停平台行错误码应为 403，实际: {err:?}");
    let err = svc
        .delete_providers(vec![1], TID_TENANT, None, "it_b272_tenant")
        .await
        .expect_err("租户删除平台行必须 403");
    assert_eq!(err.code, 403, "删除平台行错误码应为 403，实际: {err:?}");

    // ⑤ 对照：租户自建行可编辑/启停/删除（写收口不得误伤属主）
    let own = svc
        .add_provider(
            ProviderUpsertDto {
                provider_id: None,
                provider_code: "it_oa_tenant_view".to_string(),
                provider_name: "租户自建对照".to_string(),
                provider_type: "github".to_string(),
                client_id: "tenant-view-id".to_string(),
                client_secret: "tenant-view-secret".to_string(),
                authorize_url: "https://example.com/oauth/authorize".to_string(),
                token_url: "https://example.com/oauth/token".to_string(),
                user_info_url: "https://example.com/oauth/userinfo".to_string(),
                scope: "read:user".to_string(),
                redirect_uri: "https://example.com/callback".to_string(),
                auto_create_user: Some("0".to_string()),
                enabled: Some("0".to_string()),
                display_order: Some(99),
                remark: None,
            },
            "it_b272_tenant",
            TID_TENANT,
        )
        .await
        .expect("租户新增应成功");
    assert!(
        !own.platform_managed,
        "租户自建行 platformManaged 应为 false"
    );
    let (rows_tenant, _) = svc
        .get_provider_page(query(), Some(TID_TENANT))
        .await
        .expect("租户列表查询失败");
    assert!(
        rows_tenant.iter().any(|r| r.provider_id == own.provider_id),
        "租户列表必须包含本租自建行"
    );
    svc.edit_provider(
        ProviderUpsertDto {
            provider_id: Some(own.provider_id),
            provider_code: "it_oa_tenant_view".to_string(),
            provider_name: "租户自建对照改".to_string(),
            provider_type: "github".to_string(),
            client_id: "tenant-view-id-2".to_string(),
            client_secret: String::new(),
            authorize_url: "https://example.com/oauth/authorize".to_string(),
            token_url: "https://example.com/oauth/token".to_string(),
            user_info_url: "https://example.com/oauth/userinfo".to_string(),
            scope: "read:user".to_string(),
            redirect_uri: "https://example.com/callback".to_string(),
            auto_create_user: Some("0".to_string()),
            enabled: Some("0".to_string()),
            display_order: None,
            remark: None,
        },
        "it_b272_tenant",
        TID_TENANT,
    )
    .await
    .expect("租户编辑本租行必须放行（写收口不得误伤属主）");

    // ⑥ 平台操作者（tid=0）视角不变：全量可见（含平台行与他租行）
    let (rows_platform, _) = svc
        .get_provider_page(query(), None)
        .await
        .expect("平台列表查询失败");
    assert!(
        rows_platform
            .iter()
            .any(|r| r.provider_id == other.provider_id),
        "平台操作者必须能看到他租行（平台代管全量视角），实际: {rows_platform:?}"
    );

    // 清理自建行
    svc.delete_providers(vec![own.provider_id], TID_TENANT, None, "it_b272_tenant")
        .await
        .expect("租户删除本租行应成功");
    svc.delete_providers(vec![other.provider_id], TID_OTHER, None, "it_b272_other")
        .await
        .expect("他租删除本租行应成功");
}

/// b626：OAuth state / handoff 必须绑定发起浏览器 HttpOnly Cookie 与发起 IP。
///
/// 端到端校验（需本机 Redis，CI/本地集成库可用时执行）：
/// 1. `/oauth2/authorize` 下发 `stepby_oauth_state`（HttpOnly+SameSite=Lax）；
/// 2. 回调缺失 / 错误 state Cookie 均 302 error 并清除 state Cookie；
/// 3. `/oauth2/bind` 缺失 handoff Cookie 返回 400 且不消费 handoff；同浏览器同 IP 成功并清除 Cookie；重放拒绝。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_oauth_state_and_handoff_require_browser_cookie_and_ip() {
    let ctx = TestContext::new().await;
    let created = ctx
        .send_json(ctx.request(
            Method::POST,
            "/system/oauth/provider",
            Some(serde_json::json!({
                "providerCode": "b626_it",
                "providerName": "B626 IT",
                "providerType": "oidc",
                "clientId": "b626-cid",
                "clientSecret": "b626-csec",
                "authorizeUrl": "https://idp.b626.example/authorize",
                "tokenUrl": "https://idp.b626.example/token",
                "userInfoUrl": "https://idp.b626.example/userinfo",
                "scope": "openid profile",
                "redirectUri": "https://app.b626.example/oauth2/callback"
            })),
        ))
        .await;
    let provider_id = created["data"]["providerId"]
        .as_i64()
        .unwrap_or_else(|| panic!("新增提供商应返回 providerId，实际: {created}"));
    ctx.put_json(
        &format!("/system/oauth/provider/{provider_id}/status?enabled=1"),
        serde_json::json!({}),
    )
    .await;

    // 1. 发起授权：响应下发 HttpOnly state Cookie
    let (status, headers, body) = ctx
        .send_binary(ctx.request(Method::GET, "/oauth2/authorize?providerCode=b626_it", None))
        .await;
    assert_eq!(status, axum::http::StatusCode::OK, "发起授权应 200");
    let v: serde_json::Value = serde_json::from_slice(&body).expect("发起授权响应应为 JSON");
    assert_eq!(v["code"], 200, "发起授权业务码应为 200，实际: {v}");
    let authorize_url = v["data"]["authorizeUrl"]
        .as_str()
        .unwrap_or_else(|| panic!("缺少 authorizeUrl: {v}"));
    let state = authorize_url
        .split("state=")
        .nth(1)
        .and_then(|s| s.split('&').next())
        .expect("authorizeUrl 必须带 state")
        .to_string();
    let set_cookies: Vec<String> = headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|h| h.to_str().ok())
        .map(str::to_string)
        .collect();
    let state_cookie = set_cookies
        .iter()
        .find(|c| c.starts_with("stepby_oauth_state="))
        .unwrap_or_else(|| panic!("发起授权必须下发 state Cookie，实际: {set_cookies:?}"));
    assert!(
        state_cookie.contains("HttpOnly") && state_cookie.contains("SameSite=Lax"),
        "state Cookie 必须 HttpOnly+SameSite=Lax: {state_cookie}"
    );

    // 2. 回调缺失 / 错误 state Cookie：拒绝并清除 state Cookie
    let callback_uri = format!("/oauth2/callback?code=it-code&state={state}");
    let (status, headers, _) = ctx
        .send_binary(ctx.request(Method::GET, &callback_uri, None))
        .await;
    assert_eq!(
        status,
        axum::http::StatusCode::TEMPORARY_REDIRECT,
        "回调应 302 重定向"
    );
    let location = headers
        .get("location")
        .and_then(|h| h.to_str().ok())
        .unwrap_or_default();
    assert!(
        location.contains("/oauth-login?error="),
        "缺失 state Cookie 的回调应重定向错误页，实际: {location}"
    );
    let cleared = headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|h| h.to_str().ok())
        .any(|c| c.starts_with("stepby_oauth_state=;") && c.contains("Max-Age=0"));
    assert!(cleared, "回调响应必须清除 state Cookie");

    let mut wrong_cookie_req = ctx.request(Method::GET, &callback_uri, None);
    wrong_cookie_req.headers_mut().insert(
        axum::http::header::COOKIE,
        axum::http::HeaderValue::from_static("stepby_oauth_state=wrong-nonce"),
    );
    let (status, headers, _) = ctx.send_binary(wrong_cookie_req).await;
    assert_eq!(status, axum::http::StatusCode::TEMPORARY_REDIRECT);
    let location = headers
        .get("location")
        .and_then(|h| h.to_str().ok())
        .unwrap_or_default();
    assert!(
        location.contains("/oauth-login?error="),
        "错误 state Cookie 的回调应重定向错误页，实际: {location}"
    );

    // 3. handoff 绑定：缺失 Cookie 拒绝且不消费；携带正确 Cookie 成功；重放拒绝
    let bind_nonce = "b626-it-bind-nonce";
    let trusted = &ctx.state.config.server.trusted_proxies;
    let client_ip =
        crate::utils::ip::extract_client_ip(&axum::http::HeaderMap::new(), ctx.peer_ip, trusted);
    let handoff_json = serde_json::json!({
        "provider": "b626_it",
        "provider_user_id": "b626-it-sub",
        "nickname": "B626 IT",
        "avatar": null,
        "email": null,
        "access_token": null,
        "refresh_token": null,
        "expires_at": null,
        "initiator_ip": client_ip,
        "browser_nonce_hash": crate::utils::crypto::token_hash(bind_nonce),
    });
    ctx.state
        .store
        .set_ex("oauth:handoff:b626-it", &handoff_json.to_string(), 300)
        .await
        .expect("写入测试 handoff");

    let (status, v) = ctx
        .send_raw(ctx.request(
            Method::POST,
            "/oauth2/bind",
            Some(serde_json::json!({ "handoff": "b626-it" })),
        ))
        .await;
    assert_eq!(
        status,
        axum::http::StatusCode::BAD_REQUEST,
        "缺失 handoff Cookie 应 400，实际: {status} {v}"
    );
    assert!(
        ctx.state
            .store
            .get("oauth:handoff:b626-it")
            .await
            .expect("查询 handoff")
            .is_some(),
        "绑定校验失败不得消费 handoff"
    );

    let mut bind_req = ctx.request(
        Method::POST,
        "/oauth2/bind",
        Some(serde_json::json!({ "handoff": "b626-it" })),
    );
    bind_req.headers_mut().insert(
        axum::http::header::COOKIE,
        axum::http::HeaderValue::from_str(&format!("stepby_oauth_handoff={bind_nonce}"))
            .expect("构造 Cookie 头"),
    );
    let (status, headers, body) = ctx.send_binary(bind_req).await;
    assert_eq!(
        status,
        axum::http::StatusCode::OK,
        "同浏览器同 IP 绑定应 200"
    );
    let v: serde_json::Value = serde_json::from_slice(&body).expect("绑定响应应为 JSON");
    assert_eq!(v["code"], 200, "绑定业务码应为 200，实际: {v}");
    let cleared_handoff = headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|h| h.to_str().ok())
        .any(|c| c.starts_with("stepby_oauth_handoff=;") && c.contains("Max-Age=0"));
    assert!(cleared_handoff, "绑定成功后必须清除 handoff Cookie");

    let (status, v) = ctx
        .send_raw(ctx.request(
            Method::POST,
            "/oauth2/bind",
            Some(serde_json::json!({ "handoff": "b626-it" })),
        ))
        .await;
    assert_eq!(status, axum::http::StatusCode::BAD_REQUEST);
    assert_eq!(
        v["message"],
        crate::tr!("error.oauth.handoff_invalid"),
        "已消费 handoff 重放必须拒绝，实际: {v}"
    );
}
