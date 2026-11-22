// stepby-axum/src/integration_tests/sso.rs
//! 单点登录 / OIDC Provider（本系统作为授权服务器）端到端链路集成测试。
//!
//! 覆盖真实 HTTP 全栈（build_app + auth/permission/rate-limit 中间件 + Redis + sqlite），
//! 验证规范要求的授权码 + PKCE(S256) 流程与各安全红线：
//! - 发现文档 / 客户端 CRUD / 启停 / 删除；
//! - consent_required='0'：authorize 直接签发一次性授权码 → token(code+PKCE) → userinfo；
//! - 安全负向：授权码重放、PKCE 校验失败、redirect_uri 不在白名单、未登录引导、错误凭据；
//! - consent_required='1'：authorize → NeedConsent 引导同意页 → POST /sso/consent 批准 → token。
//!
//! PKCE 使用 RFC 7636 附录 B 已知向量（确定性，无需在测试内实现哈希）：
//!   verifier  = dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk
//!   challenge = E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM
//!
//! 唯一 clientName 前缀：it_sso。

use std::net::SocketAddr;

use super::TestContext;
use axum::Router;
use axum::body::Body;
use axum::body::to_bytes;
use axum::extract::connect_info::ConnectInfo;
use axum::http::{HeaderMap, HeaderName, Method, Request, StatusCode};
use base64::Engine as _;
use tower::ServiceExt;

/// RFC 7636 附录 B 固定向量
const PKCE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const PKCE_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
/// 客户端登记的回调地址（与 authorize/token 携带值保持一致）
const REDIRECT_URI: &str = "https://app.test/sso/callback";
/// REDIRECT_URI 的 percent-encoded 形式（用于 query / 表单）
const REDIRECT_URI_ENC: &str = "https%3A%2F%2Fapp.test%2Fsso%2Fcallback";

/// 构建启用了 SSO 的隔离测试上下文。
///
/// 通过实例级 `configure` 显式开启（`settings.sso = SsoConfig::default()` 是集成测试
/// 夹具的钳制基线，`SSO_ENABLED` 环境变量覆盖已被钳制中和——不再依赖进程级 `set_var`，
/// 后者会污染并行测试的 `from_file` 结果）。
/// 该开关仅被 5 个 OIDC 公开端点与 /sso/consent 读取，对其它并行测试无副作用。
async fn sso_ctx() -> TestContext {
    TestContext::new_with(&[], |s| {
        s.sso.enabled = true;
        // v4-P1-2：enabled=true 时 validate_secrets 强制要求显式 https issuer
        //（禁止按请求 Host 推导），测试与其对齐，同时覆盖 issuer 恒定语义
        s.sso.issuer = "https://sso.test".to_string();
    })
    .await
}

/// 低层 GET 请求（可带任意头，如 Cookie / Bearer），返回状态码 + 头 + 体。
async fn raw_get(
    app: &Router,
    peer: std::net::IpAddr,
    uri: &str,
    headers: &[(&str, &str)],
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut b = Request::builder().method(Method::GET).uri(uri);
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let mut req = b.body(Body::empty()).expect("构造 GET 请求失败");
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((peer, 1234))));
    let resp = app.clone().oneshot(req).await.expect("GET 执行失败");
    decode(resp).await
}

/// 低层 POST 请求（任意 content-type + 原始体），返回状态码 + 头 + 体。
async fn raw_post(
    app: &Router,
    peer: std::net::IpAddr,
    uri: &str,
    content_type: &str,
    body: &str,
    headers: &[(&str, &str)],
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut b = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header("content-type", content_type);
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let mut req = b
        .body(Body::from(body.to_string()))
        .expect("构造 POST 请求失败");
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((peer, 1234))));
    let resp = app.clone().oneshot(req).await.expect("POST 执行失败");
    decode(resp).await
}

async fn decode(resp: axum::response::Response) -> (StatusCode, HeaderMap, Vec<u8>) {
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("读取响应体失败")
        .to_vec();
    (status, headers, body)
}

fn json_of(body: &[u8]) -> serde_json::Value {
    serde_json::from_slice(body).unwrap_or_else(|e| {
        panic!(
            "响应非合法 JSON: {e}\nbody={}",
            String::from_utf8_lossy(body)
        )
    })
}

fn location_of(headers: &HeaderMap) -> String {
    headers
        .get(HeaderName::from_static("location"))
        .and_then(|v| v.to_str().ok())
        .unwrap_or_else(|| panic!("302 响应应含 Location 头，实际: {headers:?}"))
        .to_string()
}

/// 从回跳 URL 中解析 query 参数值（仅本测试用，够精确即可）。
fn query_param(url: &str, key: &str) -> Option<String> {
    let query = url.split_once('?')?.1;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(v.to_string());
        }
    }
    None
}

/// 组装授权端点 URL。
fn authorize_url(client_id: &str, challenge: &str, redirect_uri_enc: &str) -> String {
    format!(
        "/sso/authorize?client_id={}&response_type=code&scope=openid%20profile&redirect_uri={}&state=st_42&code_challenge={}&code_challenge_method=S256",
        urlenc(client_id),
        redirect_uri_enc,
        urlenc(challenge)
    )
}

fn urlenc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

/// 解码 JWT 的 payload 段（base64url，不校验签名——仅用于断言声明不变量）。
fn decode_jwt_payload(jwt: &str) -> serde_json::Value {
    use base64::Engine;
    let payload = jwt.split('.').nth(1).expect("id_token 应为三段 JWT");
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload.trim_end_matches('='))
        .expect("id_token payload 应为合法 base64url");
    serde_json::from_slice(&bytes).expect("id_token payload 应为合法 JSON")
}

/// 组装令牌端点表单体。
fn token_form(code: &str, client_id: &str, client_secret: &str, verifier: &str) -> String {
    format!(
        "grant_type=authorization_code&code={}&redirect_uri={}&client_id={}&client_secret={}&code_verifier={}",
        urlenc(code),
        REDIRECT_URI_ENC,
        urlenc(client_id),
        urlenc(client_secret),
        urlenc(verifier),
    )
}

/// 新增一个 consent_required 可控的客户端，返回 (clientId, 一次性明文 clientSecret)。
async fn add_client(ctx: &TestContext, consent_required: &str, name: &str) -> (String, String) {
    add_client_uris(ctx, consent_required, name, &[REDIRECT_URI]).await
}

/// 同 add_client，但可指定回调地址白名单（跨客户端拒绝用例需要互异的地址）。
async fn add_client_uris(
    ctx: &TestContext,
    consent_required: &str,
    name: &str,
    uris: &[&str],
) -> (String, String) {
    add_client_full(ctx, consent_required, name, uris, None).await
}

/// 完整参数客户端创建（v5-D3：grant_types 可指定，供 refresh_token 链路测试）。
async fn add_client_full(
    ctx: &TestContext,
    consent_required: &str,
    name: &str,
    uris: &[&str],
    grant_types: Option<&[&str]>,
) -> (String, String) {
    let mut payload = serde_json::json!({
        "clientName": name,
        "redirectUris": uris,
        "scopes": ["openid", "profile", "email"],
        "consentRequired": consent_required,
        "enabled": "1",
        "remark": "集成测试 SSO 客户端"
    });
    if let Some(g) = grant_types {
        payload["grantTypes"] = serde_json::json!(g);
    }
    let v = ctx.post_json("/system/oauth/client", payload).await;
    ctx.assert_ok(&v);
    let cid = v["data"]["clientId"]
        .as_str()
        .expect("新增应返回 clientId")
        .to_string();
    let secret = v["data"]["clientSecret"]
        .as_str()
        .expect("新增应返回一次性明文 clientSecret")
        .to_string();
    assert!(!secret.is_empty(), "clientSecret 不应为空");
    (cid, secret)
}

/// 完整快乐路径：发现文档 → 新增客户端(免同意) → authorize(带会话 Cookie) 拿 code →
/// token(code+PKCE) → userinfo(Bearer)。并验证授权码一次性（重放失败）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_sso_full_flow_and_replay() {
    let ctx = sso_ctx().await;

    // 1. 发现文档（公开，bare JSON）
    let (status, _, body) = raw_get(
        &ctx.app,
        ctx.peer_ip,
        "/.well-known/openid-configuration",
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "发现文档应 200");
    let doc = json_of(&body);
    assert_eq!(doc["response_types_supported"][0], "code");
    assert_eq!(doc["code_challenge_methods_supported"][0], "S256");
    // v5-D2：RS256 为推荐算法（HS256 兼容保留）
    assert_eq!(doc["id_token_signing_alg_values_supported"][0], "RS256");
    assert!(doc["jwks_uri"].is_string(), "RS256 形态应声明 jwks_uri");
    assert!(
        doc["token_endpoint"]
            .as_str()
            .unwrap_or_default()
            .ends_with("/sso/token"),
        "发现文档端点应指向 /sso/*，实际: {doc}"
    );

    // 2. 新增免同意客户端
    let (cid, secret) = add_client(&ctx, "0", "it_sso_flow").await;

    // 3. authorize（携带 Admin-Token 会话 Cookie）→ 302 回跳带 code
    let cookie = format!("Admin-Token={}", ctx.token);
    let (status, headers, abody) = raw_get(
        &ctx.app,
        ctx.peer_ip,
        &authorize_url(&cid, PKCE_CHALLENGE, REDIRECT_URI_ENC),
        &[("cookie", cookie.as_str())],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FOUND,
        "免同意 authorize 应 302，body={}",
        String::from_utf8_lossy(&abody)
    );
    let loc = location_of(&headers);
    assert!(
        loc.starts_with(REDIRECT_URI),
        "回跳应指向登记地址，实际: {loc}"
    );
    assert_eq!(
        query_param(&loc, "state").as_deref(),
        Some("st_42"),
        "state 应回显"
    );
    let code = query_param(&loc, "code").expect("回跳应含 code");

    // 4. token 交换（code + PKCE verifier）→ 200 含 access_token + id_token
    let (status, _, body) = raw_post(
        &ctx.app,
        ctx.peer_ip,
        "/sso/token",
        "application/x-www-form-urlencoded",
        &token_form(&code, &cid, &secret, PKCE_VERIFIER),
        &[],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "token 交换应 200，body={}",
        String::from_utf8_lossy(&body)
    );
    let tr = json_of(&body);
    assert_eq!(tr["token_type"], "Bearer");
    let access_token = tr["access_token"]
        .as_str()
        .expect("应返回 access_token")
        .to_string();
    assert!(
        !tr["id_token"].as_str().unwrap_or_default().is_empty(),
        "应返回 id_token，实际: {tr}"
    );

    // 4b. id_token 声明不变量：iss 必须恒等于发现文档 advertised issuer（否则合规 RP 校验 iss 会拒绝）。
    //     这是曾经的真实缺陷：SSO_ISSUER 未配置时 discovery 回退 base_url、而 id_token 误回退 jwt.issuer。
    let id_claims = decode_jwt_payload(tr["id_token"].as_str().unwrap());
    assert_eq!(
        id_claims["iss"].as_str().unwrap_or_default(),
        doc["issuer"].as_str().unwrap_or_default(),
        "id_token iss 必须等于发现文档 issuer，iss={:?} discovery={:?}",
        id_claims["iss"].as_str(),
        doc["issuer"].as_str()
    );
    assert_eq!(
        id_claims["aud"].as_str().unwrap_or_default(),
        cid,
        "id_token aud 应为 client_id"
    );
    assert!(
        !id_claims["sub"].as_str().unwrap_or_default().is_empty(),
        "id_token sub 应非空，实际: {id_claims}"
    );
    assert!(
        id_claims["exp"].as_i64().unwrap_or(0) > id_claims["iat"].as_i64().unwrap_or(0),
        "exp 应晚于 iat"
    );

    // 5. userinfo（Bearer access_token）→ 200，sub 非空
    let bearer = format!("Bearer {access_token}");
    let (status, _, body) = raw_get(
        &ctx.app,
        ctx.peer_ip,
        "/sso/userinfo",
        &[("authorization", bearer.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "userinfo 应 200");
    let ui = json_of(&body);
    assert!(
        ui["sub"].as_str().is_some_and(|s| !s.is_empty()),
        "userinfo sub 应非空，实际: {ui}"
    );
    // scope 含 profile → 返回 preferred_username
    assert_eq!(
        ui["preferred_username"].as_str(),
        Some("admin"),
        "profile scope 应回显 preferred_username，实际: {ui}"
    );

    // 6. 授权码一次性：重放同一 code → 400 invalid_grant
    let (status, _, body) = raw_post(
        &ctx.app,
        ctx.peer_ip,
        "/sso/token",
        "application/x-www-form-urlencoded",
        &token_form(&code, &cid, &secret, PKCE_VERIFIER),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "重放授权码应 400");
    assert_eq!(
        json_of(&body)["error"].as_str(),
        Some("invalid_grant"),
        "重放应返回 invalid_grant，实际: {}",
        String::from_utf8_lossy(&body)
    );

    // 7. 清理：删除客户端
    let v = ctx
        .delete_json(&format!(
            "/system/oauth/client/{}",
            cid_pk(&ctx, &cid).await
        ))
        .await;
    ctx.assert_ok(&v);
}

/// 负向安全：PKCE 校验失败、错误 client_secret、未登录引导、redirect_uri 不在白名单。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_sso_security_negative_paths() {
    let ctx = sso_ctx().await;
    let (cid, secret) = add_client(&ctx, "0", "it_sso_neg").await;
    let cookie = format!("Admin-Token={}", ctx.token);

    // 1. PKCE verifier 与 challenge 不匹配 → 400 invalid_grant
    let (status, headers, _) = raw_get(
        &ctx.app,
        ctx.peer_ip,
        &authorize_url(&cid, PKCE_CHALLENGE, REDIRECT_URI_ENC),
        &[("cookie", cookie.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::FOUND);
    let code = query_param(&location_of(&headers), "code").expect("应含 code");
    let (status, _, body) = raw_post(
        &ctx.app,
        ctx.peer_ip,
        "/sso/token",
        "application/x-www-form-urlencoded",
        &token_form(
            &code,
            &cid,
            &secret,
            "wrong-verifier-value-00000000000000000000000000x",
        ),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "PKCE 不匹配应 400");
    assert_eq!(json_of(&body)["error"].as_str(), Some("invalid_grant"));

    // 2. 错误 client_secret → 401 invalid_client + WWW-Authenticate: Basic
    //   （RFC 6749 §5.2，v2-C2；需重新取码，上一 code 已消耗）
    let (status, headers, _) = raw_get(
        &ctx.app,
        ctx.peer_ip,
        &authorize_url(&cid, PKCE_CHALLENGE, REDIRECT_URI_ENC),
        &[("cookie", cookie.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::FOUND, "重取授权码应 302");
    let code2 = query_param(&location_of(&headers), "code").expect("应含 code");
    let (status, headers, body) = raw_post(
        &ctx.app,
        ctx.peer_ip,
        "/sso/token",
        "application/x-www-form-urlencoded",
        &token_form(&code2, &cid, "not-the-real-secret", PKCE_VERIFIER),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "错误密钥应 401");
    assert_eq!(json_of(&body)["error"].as_str(), Some("invalid_client"));
    assert!(
        headers.get("www-authenticate").is_some(),
        "invalid_client 401 应带 WWW-Authenticate（v2-C2）"
    );

    // 3. 未登录（无 Cookie）→ 302 引导 /login
    let (status, headers, _) = raw_get(
        &ctx.app,
        ctx.peer_ip,
        &authorize_url(&cid, PKCE_CHALLENGE, REDIRECT_URI_ENC),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::FOUND, "未登录应 302");
    let loc = location_of(&headers);
    assert!(loc.starts_with("/login"), "未登录应回跳登录页，实际: {loc}");
    // redirect 参数必须是同源相对路径（%2F/sso/authorize…）：绝对 URL（含 %3A%2F%2F 即 ://）
    // 会被前端 isSafeRedirect 开放重定向守卫拒绝 → 登录后回落首页 → RP 链路断裂（E2E 审计回归）
    assert!(
        loc.starts_with("/login?redirect=%2Fsso%2Fauthorize"),
        "redirect 必须挂相对 authorize 路径，实际: {loc}"
    );
    assert!(
        !loc.contains("%3A%2F%2F"),
        "redirect 不应混入绝对 URL: {loc}"
    );

    // 4. redirect_uri 不在白名单 → 不可回跳（硬错误 400，防开放重定向）
    let bad = "/sso/authorize?client_id=PLACEHOLDER&response_type=code&scope=openid&redirect_uri=https%3A%2F%2Fevil.test%2Fcb&code_challenge=x&code_challenge_method=S256"
        .replace("PLACEHOLDER", &urlenc(&cid));
    let (status, _, body) =
        raw_get(&ctx.app, ctx.peer_ip, &bad, &[("cookie", cookie.as_str())]).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "非法 redirect_uri 应硬错误 400（不开放重定向），body={}",
        String::from_utf8_lossy(&body)
    );
}

/// v5-D9（本轮新增）：`[sso].consent_ticket = required` 的**同意票**语义（可证伪）。
///
/// 覆盖：① 无票 ⇒ 拒绝；② 伪造票 ⇒ 拒绝；③ 合法票但改了 state ⇒ 拒绝，且**票未被消费**；
/// ④ 参数一致 ⇒ 成功；⑤ 同票**重放** ⇒ 拒绝（可证伪"一次性"）。
///
/// 断言一律比较**业务码**（不假定 HTTP 状态），因此与 `legacy` / `restful` 两档都兼容；
/// 同时默认档用例 `test_sso_consent_flow`（不带票也成功）继续通过 ⇒ "关闭态零行为变更"
/// 由**正反两面**同时锁定。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_sso_consent_ticket_required() {
    // 实例级翻档：只影响本用例（写入 `Arc<Settings>`），不污染并行测试。
    // SSO enabled/issuer 同样实例级显式声明（钳制基线为默认关，见 sso_ctx 文档）。
    let ctx = TestContext::new_with(&[], |s| {
        s.sso.enabled = true;
        s.sso.issuer = "https://sso.test".to_string();
        s.sso.consent_ticket = "required".to_string();
    })
    .await;
    let (cid, _secret) = add_client(&ctx, "1", "it_sso_consent_ticket").await;
    let cookie = format!("Admin-Token={}", ctx.token);

    // 1. authorize（需同意）⇒ 302 /sso-consent?...&ticket=<id>
    let (status, headers, _) = raw_get(
        &ctx.app,
        ctx.peer_ip,
        &authorize_url(&cid, PKCE_CHALLENGE, REDIRECT_URI_ENC),
        &[("cookie", cookie.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::FOUND);
    let loc = location_of(&headers);
    assert!(loc.starts_with("/sso-consent"), "实际: {loc}");
    let ticket = query_param(&loc, "ticket").expect("required 档必须下发 ticket");
    assert!(!ticket.is_empty(), "票据不得为空串");

    // 2. 无票 ⇒ 拒绝
    assert_ne!(
        consent_code(&ctx, &cid, None, "openid profile", "st_42").await,
        200,
        "required 档缺票必须拒绝"
    );
    // 3. 伪造票 ⇒ 拒绝
    assert_ne!(
        consent_code(
            &ctx,
            &cid,
            Some("forged_ticket_id"),
            "openid profile",
            "st_42"
        )
        .await,
        200,
        "伪造票必须拒绝"
    );
    // 4. 合法票但改了 state ⇒ 拒绝，且票**已被消费**（b274 W-1：consume 原子取删后
    //    "校验不匹配也烧票"——旧语义不烧票会让拿到票的攻击者可无限穷举绑定参数；
    //    现在只有一次试参机会，正常用户传错重走 authorize 拿新票即可）
    assert_ne!(
        consent_code(&ctx, &cid, Some(&ticket), "openid profile", "st_TAMPERED").await,
        200,
        "回显参数与票面不一致必须拒绝"
    );
    // 4b. 烧票后同票 + 原 state ⇒ 拒绝（证明第 4 步确实消费了票——探测旁路已封）
    assert_ne!(
        consent_code(&ctx, &cid, Some(&ticket), "openid profile", "st_42").await,
        200,
        "参数不匹配的尝试必须烧掉票（防穷举），重试同票不得放行"
    );
    // 4c. 重新 authorize 拿**新票** ⇒ 成功（证明消费闸不误伤正常流程）
    let (status, headers, _) = raw_get(
        &ctx.app,
        ctx.peer_ip,
        &authorize_url(&cid, PKCE_CHALLENGE, REDIRECT_URI_ENC),
        &[("cookie", cookie.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::FOUND);
    let ticket2 = query_param(&location_of(&headers), "ticket").expect("重发必须拿到新票");
    assert_ne!(ticket2, ticket, "新票必须是新 id");
    assert_eq!(
        consent_code(&ctx, &cid, Some(&ticket2), "openid profile", "st_42").await,
        200,
        "新票 + 一致参数应放行（正常流程不受烧票语义影响）"
    );
    // 5. 一次性：同票重放 ⇒ 拒绝
    assert_ne!(
        consent_code(&ctx, &cid, Some(&ticket2), "openid profile", "st_42").await,
        200,
        "票一次性使用，重放必须拒绝"
    );
}

/// 提交同意页（可带票），返回**业务码**（不假定 HTTP 状态，兼容 legacy/restful）。
async fn consent_code(
    ctx: &TestContext,
    client_id: &str,
    ticket: Option<&str>,
    scope: &str,
    state: &str,
) -> i64 {
    let auth = format!("Bearer {}", ctx.token);
    let mut body = serde_json::json!({
        "clientId": client_id,
        "redirectUri": REDIRECT_URI,
        "scope": scope,
        "state": state,
        "codeChallenge": PKCE_CHALLENGE,
        "codeChallengeMethod": "S256",
        "approved": true
    });
    if let Some(t) = ticket {
        body["ticket"] = serde_json::Value::String(t.to_string());
    }
    let (_, _, raw) = raw_post(
        &ctx.app,
        ctx.peer_ip,
        "/sso/consent",
        "application/json",
        &body.to_string(),
        &[("authorization", auth.as_str())],
    )
    .await;
    json_of(&raw)["code"].as_i64().unwrap_or(-1)
}

/// consent_required='1'：authorize → NeedConsent 引导同意页 → POST /sso/consent 批准 → token。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_sso_consent_flow() {
    let ctx = sso_ctx().await;
    let (cid, secret) = add_client(&ctx, "1", "it_sso_consent").await;
    let cookie = format!("Admin-Token={}", ctx.token);

    // 1. authorize（需同意）→ 302 到 /sso-consent，不含 code
    let (status, headers, _) = raw_get(
        &ctx.app,
        ctx.peer_ip,
        &authorize_url(&cid, PKCE_CHALLENGE, REDIRECT_URI_ENC),
        &[("cookie", cookie.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::FOUND);
    let loc = location_of(&headers);
    assert!(
        loc.starts_with("/sso-consent"),
        "需同意时应引导至同意页，实际: {loc}"
    );
    assert!(
        query_param(&loc, "code").is_none(),
        "同意页阶段不应签发 code"
    );

    // 2. 同意页批准（受保护，Bearer 登录态）→ 返回 { redirect } 含 code
    let v = ctx
        .post_json(
            "/sso/consent",
            serde_json::json!({
                "clientId": cid,
                "redirectUri": REDIRECT_URI,
                "scope": "openid profile",
                "state": "st_42",
                "codeChallenge": PKCE_CHALLENGE,
                "codeChallengeMethod": "S256",
                "approved": true
            }),
        )
        .await;
    ctx.assert_ok(&v);
    let redirect = v["data"]["redirect"]
        .as_str()
        .expect("同意批准应返回 redirect");
    assert!(
        redirect.starts_with(REDIRECT_URI),
        "回跳登记地址，实际: {redirect}"
    );
    let code = query_param(redirect, "code").expect("批准应签发 code");

    // 3. token 交换（同一 PKCE）→ 200
    let (status, _, body) = raw_post(
        &ctx.app,
        ctx.peer_ip,
        "/sso/token",
        "application/x-www-form-urlencoded",
        &token_form(&code, &cid, &secret, PKCE_VERIFIER),
        &[],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "同意后 token 应 200，body={}",
        String::from_utf8_lossy(&body)
    );
    assert!(
        json_of(&body)["access_token"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );

    // 4. 二次 authorize：已同意且 scope 覆盖 → 直接签发 code（不再引导同意页）
    let (status, headers, _) = raw_get(
        &ctx.app,
        ctx.peer_ip,
        &authorize_url(&cid, PKCE_CHALLENGE, REDIRECT_URI_ENC),
        &[("cookie", cookie.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::FOUND);
    assert!(
        location_of(&headers).starts_with(REDIRECT_URI),
        "已同意应直接回跳，实际: {}",
        location_of(&headers)
    );
}

/// 客户端管理 CRUD + 启停 + 列表过滤（受 RBAC 权限 system:oauth:client:* 保护）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_sso_client_crud_and_toggle() {
    let ctx = sso_ctx().await;
    let (cid, _) = add_client(&ctx, "0", "it_sso_crud").await;
    let pk = cid_pk(&ctx, &cid).await;

    // 详情：clientSecret / idTokenSecret 均不得出现在出参
    let v = ctx.get_json(&format!("/system/oauth/client/{pk}")).await;
    assert_eq!(v["data"]["clientId"].as_str(), Some(cid.as_str()));
    assert_eq!(v["data"]["consentRequired"].as_str(), Some("0"));
    assert!(
        v["data"].get("clientSecret").is_none(),
        "详情出参不应含 clientSecret，实际: {v}"
    );
    assert!(
        v["data"].get("clientSecretHash").is_none() && v["data"].get("idTokenSecret").is_none(),
        "详情出参不应泄漏密钥，实际: {v}"
    );

    // 修改：改名 + 关掉 email scope
    let v = ctx
        .put_json(
            "/system/oauth/client",
            serde_json::json!({
                "ssoClientId": pk,
                "clientId": cid,
                "clientName": "it_sso_crud 改",
                "redirectUris": [REDIRECT_URI],
                "scopes": ["openid", "profile"],
                "consentRequired": "0",
                "enabled": "1"
            }),
        )
        .await;
    ctx.assert_ok(&v);
    let v = ctx.get_json(&format!("/system/oauth/client/{pk}")).await;
    assert_eq!(v["data"]["clientName"].as_str(), Some("it_sso_crud 改"));

    // 启停：停用后 authorize 应被拒（client_disabled → 硬错误 400）
    let v = ctx
        .put_json(
            &format!("/system/oauth/client/{pk}/status?enabled=0"),
            serde_json::json!({}),
        )
        .await;
    ctx.assert_ok(&v);
    let cookie = format!("Admin-Token={}", ctx.token);
    let (status, _, body) = raw_get(
        &ctx.app,
        ctx.peer_ip,
        &authorize_url(&cid, PKCE_CHALLENGE, REDIRECT_URI_ENC),
        &[("cookie", cookie.as_str())],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "停用客户端 authorize 应 400，body={}",
        String::from_utf8_lossy(&body)
    );

    // 列表按 clientName 过滤命中
    let v = ctx
        .get_json("/system/oauth/client/list?clientName=it_sso_crud&pageSize=10")
        .await;
    let rows = v["rows"].as_array().expect("rows 数组");
    assert!(
        rows.iter()
            .any(|r| r["clientId"].as_str() == Some(cid.as_str())),
        "列表应含新建客户端，实际: {v}"
    );

    // 删除
    let v = ctx.delete_json(&format!("/system/oauth/client/{pk}")).await;
    ctx.assert_ok(&v);
}

/// SSO D9：通过令牌端点的**客户端鉴权阶段**判定密钥是否被接受。
///
/// 令牌服务先做客户端鉴权、再校验授权码（见 `token_authorization_code`）⇒
/// 用一个必然无效的授权码即可把两段解耦：
/// - 密钥**被接受** ⇒ 卡在授权码校验 ⇒ `invalid_grant`（400）；
/// - 密钥**被拒** ⇒ `invalid_client`（401）。
async fn client_auth_accepted(ctx: &TestContext, client_id: &str, secret: &str) -> bool {
    let form = token_form(
        "bogus-code-for-auth-probe",
        client_id,
        secret,
        PKCE_VERIFIER,
    );
    let (status, _, body) = raw_post(
        &ctx.app,
        ctx.peer_ip,
        "/sso/token",
        "application/x-www-form-urlencoded",
        &form,
        &[],
    )
    .await;
    let err = json_of(&body)["error"].as_str().unwrap_or("").to_string();
    if status == StatusCode::UNAUTHORIZED {
        assert_eq!(
            err, "invalid_client",
            "401 必须是客户端鉴权失败，实际: {err}"
        );
        return false;
    }
    assert_eq!(
        err, "invalid_grant",
        "客户端鉴权通过后应因无效授权码返回 invalid_grant，实际 status={status} err={err}"
    );
    true
}

/// SSO D9：`client_secret` 零停机轮换（双密钥读取期）。
///
/// 契约（可证伪）：轮换后**新密钥立即可用**且**旧密钥在过渡期内仍可用**（不断服）；
/// 结束过渡期后**旧密钥立即失效**、新密钥持续有效；未知第三把密钥恒被拒。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_sso_d9_client_secret_rotation_dual_key_read_period() {
    let ctx = sso_ctx().await;
    let (cid, old_secret) = add_client(&ctx, "0", "it_sso_d9_rotate").await;
    let pk = cid_pk(&ctx, &cid).await;

    // 0) 基线：轮换前旧密钥可用
    assert!(
        client_auth_accepted(&ctx, &cid, &old_secret).await,
        "基线：轮换前旧密钥应可通过鉴权"
    );

    // 1) 轮换：返回一次性新密钥明文
    let v = ctx
        .post_json(
            &format!("/system/oauth/client/{pk}/rotate-secret"),
            serde_json::json!({}),
        )
        .await;
    ctx.assert_ok(&v);
    assert_eq!(
        v["data"]["clientId"].as_str(),
        Some(cid.as_str()),
        "应回带 clientId"
    );
    let new_secret = v["data"]["clientSecret"]
        .as_str()
        .expect("轮换应返回一次性新密钥明文")
        .to_string();
    assert!(!new_secret.is_empty(), "新密钥不应为空");
    assert_ne!(new_secret, old_secret, "新密钥必须与旧密钥不同");

    // 2) 双密钥读取期：新旧两把都可用
    assert!(
        client_auth_accepted(&ctx, &cid, &new_secret).await,
        "轮换后新密钥应**立即**可用"
    );
    assert!(
        client_auth_accepted(&ctx, &cid, &old_secret).await,
        "过渡期内旧密钥应仍可用（RP 换配期间不断服）"
    );
    // 读取期不等于放行任意密钥
    assert!(
        !client_auth_accepted(&ctx, &cid, "unrelated-third-secret-value").await,
        "未知第三把密钥必须被拒"
    );

    // 3) 结束读取期（DELETE）⇒ 旧密钥立即失效，新密钥持续有效
    let v = ctx
        .delete_json(&format!("/system/oauth/client/{pk}/rotate-secret"))
        .await;
    ctx.assert_ok(&v);
    assert!(
        !client_auth_accepted(&ctx, &cid, &old_secret).await,
        "结束读取期后旧密钥必须立即失效"
    );
    assert!(
        client_auth_accepted(&ctx, &cid, &new_secret).await,
        "结束读取期不应影响新密钥"
    );

    // 4) 幂等：本无过渡期时再次结束同样成功
    let v = ctx
        .delete_json(&format!("/system/oauth/client/{pk}/rotate-secret"))
        .await;
    ctx.assert_ok(&v);

    // 5) 连续轮换：第二次轮换后，仅"上一把"（即首次的新密钥）在读取期内，最早的旧密钥不再可用
    let v = ctx
        .post_json(
            &format!("/system/oauth/client/{pk}/rotate-secret"),
            serde_json::json!({}),
        )
        .await;
    ctx.assert_ok(&v);
    let newest = v["data"]["clientSecret"]
        .as_str()
        .expect("应返回新密钥")
        .to_string();
    assert!(
        client_auth_accepted(&ctx, &cid, &new_secret).await,
        "第二次轮换后，上一把密钥（首次轮换所得）应进入读取期"
    );
    assert!(
        client_auth_accepted(&ctx, &cid, &newest).await,
        "最新密钥应立即可用"
    );
    assert!(
        !client_auth_accepted(&ctx, &cid, &old_secret).await,
        "读取期只保留一把旧密钥 ⇒ 更早的密钥不应复活"
    );
}

/// 通过列表按 clientId 反查内部主键 ssoClientId。
async fn cid_pk(ctx: &TestContext, client_id: &str) -> i64 {
    let v = ctx
        .get_json(&format!(
            "/system/oauth/client/list?clientId={}&pageSize=10",
            urlenc(client_id)
        ))
        .await;
    let rows = v["rows"].as_array().expect("rows 数组");
    rows.iter()
        .find(|r| r["clientId"].as_str() == Some(client_id))
        .and_then(|r| r["ssoClientId"].as_i64())
        .unwrap_or_else(|| panic!("未能按 clientId={client_id} 反查主键，实际: {v}"))
}

// ==================== v4 加固专项（P0-A / P0-B / §7 / §6 / R1 / R8） ====================

/// 带自定义 scope 的 authorize URL（email claim 用例需要）
fn authorize_url_scopes(client_id: &str, challenge: &str, scope: &str) -> String {
    format!(
        "/sso/authorize?client_id={}&response_type=code&scope={}&redirect_uri={}&state=st_42&code_challenge={}&code_challenge_method=S256",
        urlenc(client_id),
        urlenc(scope),
        REDIRECT_URI_ENC,
        urlenc(challenge)
    )
}

/// authorize（带会话 Cookie）→ 提取一次性 code
async fn obtain_code(ctx: &TestContext, cid: &str, scope: &str) -> String {
    let cookie = format!("Admin-Token={}", ctx.token);
    let (status, headers, body) = raw_get(
        &ctx.app,
        ctx.peer_ip,
        &authorize_url_scopes(cid, PKCE_CHALLENGE, scope),
        &[("cookie", cookie.as_str())],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FOUND,
        "authorize 应 302，body={}",
        String::from_utf8_lossy(&body)
    );
    let loc = location_of(&headers);
    query_param(&loc, "code").expect("回跳应含 code")
}

/// token 交换 → (access_token, id_token, 响应头)
async fn exchange_token(
    ctx: &TestContext,
    code: &str,
    cid: &str,
    secret: &str,
    with_redirect_uri: bool,
) -> (serde_json::Value, HeaderMap) {
    let mut form = format!(
        "grant_type=authorization_code&code={}&client_id={}&client_secret={}&code_verifier={}",
        urlenc(code),
        urlenc(cid),
        urlenc(secret),
        urlenc(PKCE_VERIFIER)
    );
    if with_redirect_uri {
        form.push_str(&format!("&redirect_uri={REDIRECT_URI_ENC}"));
    }
    let (status, headers, body) = raw_post(
        &ctx.app,
        ctx.peer_ip,
        "/sso/token",
        "application/x-www-form-urlencoded",
        &form,
        &[],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "token 交换应 200，body={}",
        String::from_utf8_lossy(&body)
    );
    (json_of(&body), headers)
}

/// userinfo 请求状态码
async fn userinfo_status(ctx: &TestContext, access_token: &str) -> StatusCode {
    let bearer = format!("Bearer {access_token}");
    let (status, _, _) = raw_get(
        &ctx.app,
        ctx.peer_ip,
        "/sso/userinfo",
        &[("authorization", bearer.as_str())],
    )
    .await;
    status
}

/// v4-P0-A：access_token 为不透明令牌——
/// ① 形如随机串（非三段 JWT）；② 不能访问平台业务 API（越权隔离）；
/// ③ token/userinfo 响应携带 Cache-Control: no-store（RFC 6749 §5.1）；
/// ④ id_token 携带 auth_time + at_hash；⑤ email scope 走通完整数据链路。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_sso_v4_opaque_token_isolation_and_claims() {
    let ctx = sso_ctx().await;
    let (cid, secret) = add_client(&ctx, "0", "it_sso_v4opaque").await;

    let code = obtain_code(&ctx, &cid, "openid profile email").await;
    let (tr, token_headers) = exchange_token(&ctx, &code, &cid, &secret, true).await;
    let access_token = tr["access_token"]
        .as_str()
        .expect("应返回 access_token")
        .to_string();

    // ① 不透明令牌：不是 JWT（无 '.' 三段结构）
    assert!(
        !access_token.contains('.'),
        "SSO access_token 必须为不透明令牌（不得复用平台 JWT），实际: {access_token}"
    );

    // ③ no-store 头（RFC 6749 §5.1）
    let cache_control = token_headers
        .get("cache-control")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert!(
        cache_control.contains("no-store"),
        "token 响应必须携带 Cache-Control: no-store，实际: {cache_control}"
    );

    // ② 业务 API 越权隔离：SSO AT 调 /getInfo 必须 401
    let bearer = format!("Bearer {access_token}");
    let (status, _, _) = raw_get(
        &ctx.app,
        ctx.peer_ip,
        "/getInfo",
        &[("authorization", bearer.as_str())],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "SSO 访问令牌不得访问平台业务 API（v4-P0-A 越权隔离）"
    );

    // ④ id_token 声明：auth_time 为登录认证时刻（iat 同源）、at_hash 存在
    let id_claims = decode_jwt_payload(tr["id_token"].as_str().unwrap());
    assert!(
        id_claims["auth_time"].as_i64().unwrap_or(0) > 0,
        "id_token 应携带 auth_time（v3 P1'-1），实际: {id_claims}"
    );
    assert!(
        id_claims["at_hash"].as_str().is_some_and(|s| !s.is_empty()),
        "id_token 应携带 at_hash（v4 C7），实际: {id_claims}"
    );
    // ⑤ v5-E5：认证强度声明（admin 未启用 TOTP → acr="pwd"、amr=["pwd"]）
    assert_eq!(
        id_claims["acr"].as_str(),
        Some("pwd"),
        "未启用 TOTP 用户 acr 应为 pwd，实际: {id_claims}"
    );
    assert_eq!(
        id_claims["amr"][0].as_str(),
        Some("pwd"),
        "amr 应含 pwd，实际: {id_claims}"
    );

    // ⑤ email 数据链路：scope 含 email → userinfo 返回 email + email_verified:false
    let (status, _, body) = raw_get(
        &ctx.app,
        ctx.peer_ip,
        "/sso/userinfo",
        &[("authorization", bearer.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "userinfo 应 200");
    let ui = json_of(&body);
    assert!(
        ui["email"].is_string(),
        "email scope 应回显 email claim（v4 §6），实际: {ui}"
    );
    assert_eq!(ui["email_verified"], serde_json::json!(false));

    // ⑥ v5-D2/D9：JWKS 端点聚合该客户端的 RS256 公钥（kid=密钥指纹），私钥不出库
    let (jw_status, _, jw_body) = raw_get(&ctx.app, ctx.peer_ip, "/sso/jwks", &[]).await;
    assert_eq!(jw_status, StatusCode::OK, "jwks 应 200");
    let jw = json_of(&jw_body);
    let keys = jw["keys"].as_array().expect("keys 数组");
    assert_eq!(keys.len(), 1, "本隔离库仅一个 RS256 客户端，实际: {jw}");
    let jwk = &keys[0];
    // D9：kid 取登记密钥指纹（RFC 7638 thumbprint，base64url 无填充 43 字符），
    // 不再等于 client_id（为空时才回退 client_id）
    let kid = jwk["kid"].as_str().unwrap_or_default();
    assert_eq!(kid.len(), 43, "kid 应为 RFC 7638 thumbprint，实际: {kid}");
    assert_ne!(kid, cid.as_str(), "kid 应为密钥指纹而非 client_id");
    assert_eq!(jwk["kty"], "RSA");
    assert_eq!(jwk["alg"], "RS256");
    assert!(jwk["n"].as_str().is_some_and(|s| !s.is_empty()));
    assert_eq!(jwk["e"], "AQAB", "RSA 公钥指数默认 65537");
}

/// v5-D4：prompt=none 静默模式——
/// ① 未登录 + prompt=none → 302 回跳 error=login_required（redirect_uri 可信前提下）；
/// ② 未登录 + 无 prompt → 引导登录页（行为不变）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_sso_d4_prompt_none_requires_error_redirect() {
    let ctx = sso_ctx().await;
    let (cid, _secret) = add_client(&ctx, "0", "it_sso_d4pn").await;

    // ① prompt=none（未登录）→ 302 回跳 error=login_required
    let auth_url = format!(
        "/sso/authorize?client_id={}&redirect_uri={}&response_type=code&scope=openid&prompt=none&code_challenge={}&code_challenge_method=S256",
        urlenc(&cid),
        REDIRECT_URI_ENC,
        PKCE_CHALLENGE
    );
    let (status, headers, _) = raw_get(&ctx.app, ctx.peer_ip, &auth_url, &[]).await;
    assert_eq!(status, StatusCode::FOUND, "prompt=none 应 302 回跳 error");
    let loc = location_of(&headers);
    assert_eq!(
        query_param(&loc, "error").as_deref(),
        Some("login_required"),
        "prompt=none 未登录应回跳 login_required，实际: {loc}"
    );

    // ② 无 prompt（未登录）→ 302 登录页（行为不变）
    let auth_url2 = format!(
        "/sso/authorize?client_id={}&redirect_uri={}&response_type=code&scope=openid&code_challenge={}&code_challenge_method=S256",
        urlenc(&cid),
        REDIRECT_URI_ENC,
        PKCE_CHALLENGE
    );
    let (status2, headers2, _) = raw_get(&ctx.app, ctx.peer_ip, &auth_url2, &[]).await;
    assert_eq!(status2, StatusCode::FOUND);
    let loc2 = location_of(&headers2);
    assert!(
        loc2.starts_with("/login"),
        "无 prompt 未登录应引导登录页，实际: {loc2}"
    );
}

/// v5-D3：refresh_token 轮换 + RFC 7009 吊销全链路。
/// ① 授权码兑换返回 RT（grant_types 含 refresh_token）；② refresh 得新 AT/RT（均异于旧）；
/// ③ 旧 RT 重放 → 400 invalid_grant（轮换作废）；④ 新 AT 可用；⑤ revoke AT → userinfo 401；
/// ⑥ revoke RT → refresh 400；⑦ revoke 无效 token 恒 200（防枚举）；
/// ⑧ 未声明 refresh_token 的客户端不签发 RT。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_sso_d3_refresh_rotation_and_revoke() {
    let ctx = sso_ctx().await;
    let (cid, secret) = add_client_full(
        &ctx,
        "0",
        "it_sso_d3rt",
        &[REDIRECT_URI],
        Some(&["authorization_code", "refresh_token"]),
    )
    .await;

    // ① 授权码兑换 → AT1 + RT1
    let code = obtain_code(&ctx, &cid, "openid profile").await;
    let (tr1, _) = exchange_token(&ctx, &code, &cid, &secret, true).await;
    let at1 = tr1["access_token"].as_str().expect("AT1").to_string();
    let rt1 = tr1["refresh_token"]
        .as_str()
        .expect("应签发 RT1")
        .to_string();
    assert!(
        tr1["refresh_expires_in"].as_u64().unwrap_or(0) > 0,
        "refresh_expires_in 应为正数"
    );

    // ② refresh 轮换 → AT2 + RT2
    let refresh_form = |rt: &str| {
        format!(
            "grant_type=refresh_token&client_id={}&client_secret={}&refresh_token={}",
            urlenc(&cid),
            urlenc(&secret),
            urlenc(rt)
        )
    };
    let (r2, _, body2) = raw_post(
        &ctx.app,
        ctx.peer_ip,
        "/sso/token",
        "application/x-www-form-urlencoded",
        &refresh_form(&rt1),
        &[],
    )
    .await;
    assert_eq!(
        r2,
        StatusCode::OK,
        "refresh 应 200: {}",
        String::from_utf8_lossy(&body2)
    );
    let tr2 = json_of(&body2);
    let at2 = tr2["access_token"].as_str().expect("AT2").to_string();
    let rt2 = tr2["refresh_token"]
        .as_str()
        .expect("应轮换出 RT2")
        .to_string();
    assert_ne!(at1, at2, "AT 应轮换");
    assert_ne!(rt1, rt2, "RT 应轮换");

    // ③ 旧 RT1 重放 → 400 invalid_grant（轮换后作废）
    let (r3, _, _) = raw_post(
        &ctx.app,
        ctx.peer_ip,
        "/sso/token",
        "application/x-www-form-urlencoded",
        &refresh_form(&rt1),
        &[],
    )
    .await;
    assert_eq!(r3, StatusCode::BAD_REQUEST, "旧 RT 重放应被拒绝");

    // ④ 新 AT2 可用
    assert_eq!(
        userinfo_status(&ctx, &at2).await,
        StatusCode::OK,
        "刷新后的 AT 应可用"
    );

    // ⑤ revoke AT2 → userinfo 401
    let revoke_form = |t: &str| {
        format!(
            "token={}&client_id={}&client_secret={}",
            urlenc(t),
            urlenc(&cid),
            urlenc(&secret)
        )
    };
    let (rr1, _, _) = raw_post(
        &ctx.app,
        ctx.peer_ip,
        "/sso/revoke",
        "application/x-www-form-urlencoded",
        &revoke_form(&at2),
        &[],
    )
    .await;
    assert_eq!(rr1, StatusCode::OK, "revoke 应 200");
    assert_eq!(
        userinfo_status(&ctx, &at2).await,
        StatusCode::UNAUTHORIZED,
        "吊销后 AT 应立即失效"
    );

    // ⑥ revoke RT2 → refresh 400
    let (rr2, _, _) = raw_post(
        &ctx.app,
        ctx.peer_ip,
        "/sso/revoke",
        "application/x-www-form-urlencoded",
        &revoke_form(&rt2),
        &[],
    )
    .await;
    assert_eq!(rr2, StatusCode::OK, "revoke RT 应 200");
    let (r4, _, _) = raw_post(
        &ctx.app,
        ctx.peer_ip,
        "/sso/token",
        "application/x-www-form-urlencoded",
        &refresh_form(&rt2),
        &[],
    )
    .await;
    assert_eq!(r4, StatusCode::BAD_REQUEST, "吊销后的 RT 刷新应被拒绝");

    // ⑦ revoke 无效 token 恒 200（防枚举，RFC 7009 §2.2）
    let (rr3, _, _) = raw_post(
        &ctx.app,
        ctx.peer_ip,
        "/sso/revoke",
        "application/x-www-form-urlencoded",
        &revoke_form("not-a-real-token"),
        &[],
    )
    .await;
    assert_eq!(rr3, StatusCode::OK, "无效 token 吊销应恒 200");

    // ⑧ 未声明 refresh_token 的客户端不签发 RT
    let (cid2, secret2) = add_client(&ctx, "0", "it_sso_d3nort").await;
    let code2 = obtain_code(&ctx, &cid2, "openid profile").await;
    let (tr3, _) = exchange_token(&ctx, &code2, &cid2, &secret2, true).await;
    assert!(
        tr3.get("refresh_token").is_none(),
        "未声明 refresh_token grant 的客户端不应获得 RT，实际: {tr3}"
    );
}

/// 批八十五 项 E：刷新链路上的认证强度声明（`acr` / `amr`）必须一路保持真实。
///
/// 缺陷形状（已修）：`RefreshBinding` 没有 TOTP 位，`token_refresh` 用 `CodeBinding`
/// 重建身份快照时把 `totp_enabled` 写死 `false`，而 `acr`/`amr` 正是按那一位派生
/// ⇒ **TOTP 用户在第一次静默刷新后声明从 `mfa`/`[pwd,totp]` 静默降为 `pwd`/`[pwd]`**。
/// 按 acr 判定强度的 RP 会拿到一个"更弱但其实没变"的错误事实。
///
/// 判据形状（缺任一都不成立）：
/// ① 正向：启用 TOTP ⇒ 首签 `mfa`、**一次刷新后仍是 `mfa`**、**二次刷新（RT→RT 链）仍是 `mfa`**
///    （只断一跳的话，"刷新时从库里重查"这类实现也能蒙过，而缺陷恰在 RT 绑定不带这一位）；
/// ② 对照组：未启用 TOTP ⇒ 首签与两次刷新恒为 `pwd`（否则"写死 mfa"也能让 ① 全绿）；
/// ③ 主体身份取自 id_token 的 `sub`（= user_id，非 pairwise 客户端），不硬编码用户主键
///    ——键由真实签发路径给出，绑定测试用户与共享态键之间不会有第二份口径。
///
/// `totp:enabled:{uid}` 生产码写入的是 AES-256-GCM 密文，但 [`SsoService`] 只判
/// "键是否存在"（值不被消费，见 sso_service 的 issue_code_redirect 注释），
/// 故测试写入哨兵串即可复现"该用户已启用 TOTP"这一事实，不伪造任何解密材料。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_sso_refresh_preserves_acr_claim() {
    let ctx = sso_ctx().await;
    let (cid, secret) = add_client_full(
        &ctx,
        "0",
        "it_sso_acrkeep",
        &[REDIRECT_URI],
        Some(&["authorization_code", "refresh_token"]),
    )
    .await;

    let refresh_form = |rt: &str| {
        format!(
            "grant_type=refresh_token&client_id={}&client_secret={}&refresh_token={}",
            urlenc(&cid),
            urlenc(&secret),
            urlenc(rt)
        )
    };
    /// token 端点响应 → (acr, amr 拼接串, RT)
    async fn post_refresh(ctx: &TestContext, form: &str) -> (String, String, String) {
        let (status, _, body) = raw_post(
            &ctx.app,
            ctx.peer_ip,
            "/sso/token",
            "application/x-www-form-urlencoded",
            form,
            &[],
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "refresh 应 200: {}",
            String::from_utf8_lossy(&body)
        );
        let tr = json_of(&body);
        let cl = decode_jwt_payload(tr["id_token"].as_str().expect("刷新应重签 id_token"));
        (
            cl["acr"].as_str().unwrap_or_default().to_string(),
            cl["amr"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str())
                        .collect::<Vec<_>>()
                        .join(",")
                })
                .unwrap_or_default(),
            tr["refresh_token"]
                .as_str()
                .expect("应轮换出新的 RT")
                .to_string(),
        )
    }

    // ── ② 对照组：未启用 TOTP，三跳恒 pwd ──
    let code = obtain_code(&ctx, &cid, "openid profile").await;
    let (tr, _) = exchange_token(&ctx, &code, &cid, &secret, true).await;
    let id0 = decode_jwt_payload(tr["id_token"].as_str().expect("id_token"));
    let uid = id0["sub"].as_str().expect("sub = user_id").to_string();
    assert_eq!(
        id0["acr"].as_str(),
        Some("pwd"),
        "对照：未启用 TOTP 首签应 pwd"
    );
    assert_eq!(
        id0["amr"][0].as_str(),
        Some("pwd"),
        "对照：amr 首项应为 pwd"
    );
    assert_eq!(
        id0["amr"].as_array().map(|a| a.len()),
        Some(1),
        "对照：amr 不得含 totp"
    );
    let (acr_r1, amr_r1, rt1) =
        post_refresh(&ctx, &refresh_form(tr["refresh_token"].as_str().unwrap())).await;
    let (acr_r2, amr_r2, _) = post_refresh(&ctx, &refresh_form(&rt1)).await;
    for (tag, acr, amr) in [("刷新 1", &acr_r1, &amr_r1), ("刷新 2", &acr_r2, &amr_r2)] {
        assert_eq!(acr, "pwd", "对照：未启用 TOTP 的{tag}仍应 pwd，实际 {acr}");
        assert_eq!(
            amr, "pwd",
            "对照：未启用 TOTP 的{tag} amr 应只有 pwd，实际 {amr}"
        );
    }

    // ── ① 正向：启用 TOTP 后同一主体三跳恒 mfa ──
    // 哨兵值不被生产码消费（只判存在），故无需伪造密文。
    ctx.state
        .store
        .set_ex(&format!("totp:enabled:{uid}"), "it-sentinel", 3600)
        .await
        .expect("写入 TOTP enabled 键失败");

    let code = obtain_code(&ctx, &cid, "openid profile").await;
    let (tr, _) = exchange_token(&ctx, &code, &cid, &secret, true).await;
    let id0 = decode_jwt_payload(tr["id_token"].as_str().expect("id_token"));
    assert_eq!(
        id0["acr"].as_str(),
        Some("mfa"),
        "已启用 TOTP 首签应为 mfa（否则本用例的后半段无约束力），实际: {id0}"
    );
    assert_eq!(
        id0["amr"].as_array().map(|a| a.len()),
        Some(2),
        "首签 amr 应为 [pwd,totp]，实际: {id0}"
    );
    let (acr_r1, amr_r1, rt1) =
        post_refresh(&ctx, &refresh_form(tr["refresh_token"].as_str().unwrap())).await;
    let (acr_r2, amr_r2, _) = post_refresh(&ctx, &refresh_form(&rt1)).await;
    for (tag, acr, amr) in [("刷新 1", &acr_r1, &amr_r1), ("刷新 2", &acr_r2, &amr_r2)] {
        assert_eq!(
            acr, "mfa",
            "批八十五 项 E：TOTP 用户{tag}后不得静默降级为 pwd，实际 {acr}"
        );
        assert_eq!(
            amr, "pwd,totp",
            "{tag}后 amr 必须保持 [pwd,totp]，实际 {amr}"
        );
    }
}

/// v4 §7：token 请求必须携带与 authorize 完全一致的 redirect_uri（缺失 → 400 invalid_grant）
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_sso_v4_token_redirect_uri_mandatory() {
    let ctx = sso_ctx().await;
    let (cid, secret) = add_client(&ctx, "0", "it_sso_v4ru").await;
    let code = obtain_code(&ctx, &cid, "openid profile").await;

    // 缺失 redirect_uri → 拒绝（不再允许"未提供即通过"）
    let (status, _, body) = raw_post(
        &ctx.app,
        ctx.peer_ip,
        "/sso/token",
        "application/x-www-form-urlencoded",
        &format!(
            "grant_type=authorization_code&code={}&client_id={}&client_secret={}&code_verifier={}",
            urlenc(&code),
            urlenc(&cid),
            urlenc(&secret),
            urlenc(PKCE_VERIFIER)
        ),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "缺 redirect_uri 应 400");
    assert_eq!(
        json_of(&body)["error"].as_str(),
        Some("invalid_grant"),
        "缺 redirect_uri 应 invalid_grant，实际: {}",
        String::from_utf8_lossy(&body)
    );
}

/// v4-P0-B：end_session 真实登出——
/// ① 同源 Cookie 登出 → 302 回跳白名单地址；② 该用户 SSO AT 即刻 401；
/// ③ 浏览器会话 JWT 进黑名单（后续 /getInfo 401）；④ 跨站无 hint 的登出 CSRF 无副作用；
/// ⑤ hint 被篡改/跨客户端 → fail-closed 不回跳。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_sso_v4_end_session_real_logout() {
    let ctx = sso_ctx().await;
    let (cid, secret) = add_client(&ctx, "0", "it_sso_v4logout").await;

    // 签发一枚有效 SSO AT
    let code = obtain_code(&ctx, &cid, "openid profile").await;
    let (tr, _) = exchange_token(&ctx, &code, &cid, &secret, true).await;
    let access_token = tr["access_token"].as_str().unwrap().to_string();
    assert_eq!(userinfo_status(&ctx, &access_token).await, StatusCode::OK);

    // ④ 跨站且无 hint 的登出（CSRF 模拟）→ 无副作用：不回跳、AT 仍有效
    let logout_url = format!(
        "/sso/logout?client_id={}&post_logout_redirect_uri={}",
        urlenc(&cid),
        REDIRECT_URI_ENC
    );
    let (status, headers, body) = raw_get(
        &ctx.app,
        ctx.peer_ip,
        &logout_url,
        &[("sec-fetch-site", "cross-site")],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "跨站无 hint 登出不得回跳");
    assert_eq!(
        json_of(&body)["status"].as_str(),
        Some("logged_out"),
        "跨站无 hint 登出应返回 logged_out JSON"
    );
    assert!(
        headers.get("location").is_none(),
        "跨站无 hint 登出不应携带 Location"
    );
    assert_eq!(
        userinfo_status(&ctx, &access_token).await,
        StatusCode::OK,
        "跨站 CSRF 登出后 SSO AT 不应被吊销"
    );

    // ① 同源 Cookie 登出（无 sec-fetch-site 头 = 同源保守放行）→ 302 回跳白名单
    let cookie = format!("Admin-Token={}", ctx.token);
    let (status, headers, _) = raw_get(
        &ctx.app,
        ctx.peer_ip,
        &logout_url,
        &[("cookie", cookie.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::FOUND, "同源登出应 302 回跳白名单地址");
    assert_eq!(location_of(&headers), REDIRECT_URI);

    // ② SSO AT 即刻失效
    assert_eq!(
        userinfo_status(&ctx, &access_token).await,
        StatusCode::UNAUTHORIZED,
        "end_session 后 SSO AT 应被全量吊销（v4-P0-B）"
    );

    // ③ 浏览器会话 JWT 黑名单：携带旧 Cookie 的业务请求 401
    let (status, _, _) = raw_get(
        &ctx.app,
        ctx.peer_ip,
        "/getInfo",
        &[("cookie", cookie.as_str())],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "end_session 后浏览器会话应被拉黑（v4-P0-B）"
    );
}

/// v4-P0-B：id_token_hint 验签失败 / 跨客户端误用 → fail-closed（不回跳、不产生副作用）
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_sso_v4_end_session_hint_fail_closed() {
    let ctx = sso_ctx().await;
    let (cid_a, secret_a) = add_client(&ctx, "0", "it_sso_v4hintA").await;
    // 客户端 B 登记互异的回调地址，验证 A 的 hint 不得回跳到 B 的登记地址
    let (cid_b, _) = add_client_uris(&ctx, "0", "it_sso_v4hintB", &["https://b.test/cb"]).await;

    // 客户端 A 签发 id_token
    let code = obtain_code(&ctx, &cid_a, "openid profile").await;
    let (tr, _) = exchange_token(&ctx, &code, &cid_a, &secret_a, true).await;
    let id_token = tr["id_token"].as_str().unwrap().to_string();
    let access_token = tr["access_token"].as_str().unwrap().to_string();

    // 用 A 的 hint 但要求回跳到 A 的白名单 → hint 有效，应 302
    let logout_url = format!(
        "/sso/logout?id_token_hint={}&post_logout_redirect_uri={}",
        urlenc(&id_token),
        REDIRECT_URI_ENC
    );
    let (status, headers, _) = raw_get(&ctx.app, ctx.peer_ip, &logout_url, &[]).await;
    assert_eq!(
        status,
        StatusCode::FOUND,
        "有效 hint（aud=A）+ A 白名单回跳应 302"
    );
    assert_eq!(location_of(&headers), REDIRECT_URI);
    // hint 路径吊销了 A 名下该用户的全部 AT（跨端登出语义）
    assert_eq!(
        userinfo_status(&ctx, &access_token).await,
        StatusCode::UNAUTHORIZED,
        "有效 hint 登出应吊销用户全部 SSO AT"
    );

    // 跨客户端误用：A 的有效 hint + client_id=B + B 的登记回跳地址 →
    // 回跳目标以 hint 的 aud（A）为准，A 白名单不含 B 的地址 → fail-closed 不回跳
    let (status, headers, _) = raw_get(
        &ctx.app,
        ctx.peer_ip,
        &format!(
            "/sso/logout?id_token_hint={}&client_id={}&post_logout_redirect_uri={}",
            urlenc(&id_token),
            urlenc(&cid_b),
            "https%3A%2F%2Fb.test%2Fcb"
        ),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "跨客户端回跳地址不得放行");
    assert!(headers.get("location").is_none());

    // 篡改 hint（破坏签名）→ fail-closed：200 logged_out、不回跳
    let tampered = format!("{}tampered", &id_token[..id_token.len() - 4]);
    let (status, headers, _) = raw_get(
        &ctx.app,
        ctx.peer_ip,
        &format!(
            "/sso/logout?id_token_hint={}&post_logout_redirect_uri={}",
            urlenc(&tampered),
            REDIRECT_URI_ENC
        ),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "篡改 hint 不得回跳");
    assert!(headers.get("location").is_none());
}

/// v3-K3/v4：客户端禁用/删除后，已签发 SSO AT 即刻失效（不等到 TTL 过期）
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_sso_v4_disabled_client_invalidates_at() {
    let ctx = sso_ctx().await;
    let (cid, secret) = add_client(&ctx, "0", "it_sso_v4disable").await;
    let code = obtain_code(&ctx, &cid, "openid profile").await;
    let (tr, _) = exchange_token(&ctx, &code, &cid, &secret, true).await;
    let access_token = tr["access_token"].as_str().unwrap().to_string();
    assert_eq!(userinfo_status(&ctx, &access_token).await, StatusCode::OK);

    // 停用客户端 → AT 立即 401
    let pk = cid_pk(&ctx, &cid).await;
    let v = ctx
        .put_json(
            &format!("/system/oauth/client/{pk}/status?enabled=0"),
            serde_json::json!({}),
        )
        .await;
    ctx.assert_ok(&v);
    assert_eq!(
        userinfo_status(&ctx, &access_token).await,
        StatusCode::UNAUTHORIZED,
        "客户端停用后其名下 SSO AT 应立即失效（v3-K3）"
    );
}

/// v4-R8：自助授权管理——consent 批准后 grants 列表可见（client_name 快照），
/// 撤销后同意记录软删且该客户端名下 AT 级联吊销。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_sso_v4_grants_list_and_revoke() {
    let ctx = sso_ctx().await;
    let (cid, secret) = add_client(&ctx, "1", "it_sso_v4grants").await;

    // authorize → NeedConsent → consent 批准（auth_time 由服务端 Operator.iat 权威注入）
    let cookie = format!("Admin-Token={}", ctx.token);
    let (status, headers, _) = raw_get(
        &ctx.app,
        ctx.peer_ip,
        &authorize_url_scopes(&cid, PKCE_CHALLENGE, "openid profile email"),
        &[("cookie", cookie.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::FOUND, "需同意客户端应 302 引导同意页");
    let loc = location_of(&headers);
    assert!(
        loc.starts_with("/sso-consent"),
        "应引导至同意页，实际: {loc}"
    );

    let v = ctx
        .post_json(
            "/sso/consent",
            serde_json::json!({
                "clientId": cid,
                "redirectUri": REDIRECT_URI,
                "scope": "openid profile email",
                "state": "st_42",
                "codeChallenge": PKCE_CHALLENGE,
                "codeChallengeMethod": "S256",
                "approved": true
            }),
        )
        .await;
    ctx.assert_ok(&v);
    let redirect = v["data"]["redirect"]
        .as_str()
        .expect("consent 应返回 redirect");
    let code = query_param(redirect, "code").expect("consent 回跳应含 code");

    let (tr, _) = exchange_token(&ctx, &code, &cid, &secret, true).await;
    let access_token = tr["access_token"].as_str().unwrap().to_string();
    assert_eq!(userinfo_status(&ctx, &access_token).await, StatusCode::OK);

    // grants 列表可见（client_name 快照）
    let v = ctx.get_json("/system/user/profile/sso-grants").await;
    ctx.assert_ok(&v);
    let rows = v["data"].as_array().expect("grants 数组");
    let grant = rows
        .iter()
        .find(|g| g["clientId"].as_str() == Some(cid.as_str()))
        .unwrap_or_else(|| panic!("grants 应含刚授权的客户端，实际: {v}"));
    assert_eq!(grant["clientName"].as_str(), Some("it_sso_v4grants"));
    assert!(
        grant["consentedAt"].is_string(),
        "grants 应含同意时刻，实际: {grant}"
    );

    // 撤销授权 → 该客户端名下 AT 级联吊销 + 记录软删
    let v = ctx
        .delete_json(&format!("/system/user/profile/sso-grants/{}", urlenc(&cid)))
        .await;
    ctx.assert_ok(&v);
    assert_eq!(
        userinfo_status(&ctx, &access_token).await,
        StatusCode::UNAUTHORIZED,
        "撤销授权后该客户端名下 SSO AT 应级联吊销（v4-R8）"
    );
    let v = ctx.get_json("/system/user/profile/sso-grants").await;
    let rows = v["data"].as_array().expect("grants 数组");
    assert!(
        !rows
            .iter()
            .any(|g| g["clientId"].as_str() == Some(cid.as_str())),
        "撤销后 grants 不应再含该客户端，实际: {v}"
    );
}

/// v2-C2 / RFC 6749 §5.2：client 认证失败（凭据错误 / 缺失）→ 401 + `WWW-Authenticate: Basic`
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_sso_v4_invalid_client_401_www_authenticate() {
    let ctx = sso_ctx().await;
    let (cid, secret) = add_client(&ctx, "0", "it_sso_v4badcred").await;
    let code = obtain_code(&ctx, &cid, "openid").await;

    // 错误凭据 → 401 + WWW-Authenticate
    let form = format!(
        "grant_type=authorization_code&code={}&client_id={}&client_secret=WRONG&code_verifier={}&redirect_uri={REDIRECT_URI_ENC}",
        urlenc(&code),
        urlenc(&cid),
        urlenc(PKCE_VERIFIER)
    );
    let (status, headers, body) = raw_post(
        &ctx.app,
        ctx.peer_ip,
        "/sso/token",
        "application/x-www-form-urlencoded",
        &form,
        &[],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "错误凭据应 401，body={}",
        String::from_utf8_lossy(&body)
    );
    let www = headers
        .get("www-authenticate")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert!(
        www.starts_with("Basic"),
        "401 应带 WWW-Authenticate: Basic，实际: {www}"
    );
    // v5 核查（F3 补全）：协议面错误响应同样 no-store
    assert_eq!(
        headers.get("cache-control").and_then(|v| v.to_str().ok()),
        Some("no-store"),
        "错误响应应 no-store"
    );

    // 凭据完全缺失 → 同样 401 + WWW-Authenticate（invalid_client）
    let form = format!(
        "grant_type=authorization_code&code={}&code_verifier={}&redirect_uri={REDIRECT_URI_ENC}",
        urlenc(&code),
        urlenc(PKCE_VERIFIER)
    );
    let (status, headers, body) = raw_post(
        &ctx.app,
        ctx.peer_ip,
        "/sso/token",
        "application/x-www-form-urlencoded",
        &form,
        &[],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "缺失凭据应 401，body={}",
        String::from_utf8_lossy(&body)
    );
    assert!(headers.get("www-authenticate").is_some());

    // 错误凭据不得消费授权码：再用正确凭据换同一 code 应 invalid_grant（code 尚在，
    // 但此处验证的是认证失败未产生副作用 —— 正确凭据仍可换）
    let (tr, _) = exchange_token(&ctx, &code, &cid, &secret, true).await;
    assert!(
        tr["access_token"].as_str().is_some(),
        "认证失败后正确凭据仍应可换码"
    );
}

/// v3 P1'-5：`client_secret_basic`（Authorization: Basic 头，RFC 6749 §2.3.1）换 token 成功；
/// 同时验证 Basic 凭据按 form-urlencoded percent-decode 还原
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_sso_v4_client_secret_basic_flow() {
    let ctx = sso_ctx().await;
    let (cid, secret) = add_client(&ctx, "0", "it_sso_v4basic").await;
    let code = obtain_code(&ctx, &cid, "openid").await;

    // RFC 6749 §2.3.1：凭据先按 application/x-www-form-urlencoded 编码再拼 Basic
    let cid_enc: String = url::form_urlencoded::byte_serialize(cid.as_bytes()).collect();
    let sec_enc: String = url::form_urlencoded::byte_serialize(secret.as_bytes()).collect();
    let basic_val =
        base64::engine::general_purpose::STANDARD.encode(format!("{cid_enc}:{sec_enc}").as_bytes());

    // 表单只带协议参数，凭据走 Basic 头
    let form = format!(
        "grant_type=authorization_code&code={}&code_verifier={}&redirect_uri={REDIRECT_URI_ENC}",
        urlenc(&code),
        urlenc(PKCE_VERIFIER)
    );
    let auth_header = format!("Basic {basic_val}");
    let (status, headers, body) = raw_post(
        &ctx.app,
        ctx.peer_ip,
        "/sso/token",
        "application/x-www-form-urlencoded",
        &form,
        &[("authorization", auth_header.as_str())],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "client_secret_basic 应成功换 token，body={}",
        String::from_utf8_lossy(&body)
    );
    let tr = json_of(&body);
    assert!(tr["access_token"].as_str().is_some());
    assert!(tr["id_token"].as_str().is_some());
    // RFC 6749 §5.1
    assert_eq!(
        headers.get("cache-control").and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        userinfo_status(&ctx, tr["access_token"].as_str().unwrap()).await,
        StatusCode::OK,
        "Basic 流程签发的 AT 应可通过 userinfo 校验"
    );
}

/// v4 §13-F1：历史 JWT 型 SSO 访问令牌一次性转写吊销（幂等 + blacklist 生效）
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_sso_v4_legacy_at_rewrite() {
    let ctx = sso_ctx().await;
    let mut redis = ctx.redis();

    // 清理标记，保证本测试触发一次完整转写
    let _: Result<i64, _> = redis::cmd("DEL")
        .arg("sso:v4_legacy_at_migrated")
        .query_async(&mut redis)
        .await;

    // 伪造历史形态绑定：sso:at:{hash}（A 形态上线前由旧 token 端点写入）
    let legacy_token = "legacy-jwt-style-sso-access-token";
    let hash = crate::utils::crypto::token_hash(legacy_token);
    let at_key = format!("sso:at:{hash}");
    let _: () = redis::cmd("SETEX")
        .arg(&at_key)
        .arg(3600i64)
        .arg(r#"{"client_id":"app_legacy","user_id":1}"#)
        .query_async(&mut redis)
        .await
        .expect("写入历史绑定失败");

    // 伪造 A 形态活跃绑定（含 access_token_hash）→ 精准转写必须跳过（v5 核查防误杀）
    let opaque_hash = crate::utils::crypto::token_hash("active-opaque-access-token");
    let opaque_key = format!("sso:at:{opaque_hash}");
    let _: () = redis::cmd("SETEX")
        .arg(&opaque_key)
        .arg(3600i64)
        .arg(r#"{"client_id":"app_now","user_id":1,"access_token_hash":"self","scope":["openid"]}"#)
        .query_async(&mut redis)
        .await
        .expect("写入活跃绑定失败");

    // SharedStore 迁移：转写入口改为经 store（RedisStore 档落同一隔离 DB），
    // 下方裸 redis::cmd 断言（GET blacklist 等）语义不变
    crate::initialize::revoke_legacy_sso_at_tokens(&ctx.state.store).await;

    // 历史绑定被删 + blacklist 命中（业务路由过渡阻断/黑名单双路径立即拒绝）
    let bound: Option<String> = redis::cmd("GET")
        .arg(&at_key)
        .query_async(&mut redis)
        .await
        .expect("GET 失败");
    assert!(bound.is_none(), "历史绑定应被转写删除");
    let blacklisted: Option<String> = redis::cmd("GET")
        .arg(format!("blacklist:{hash}"))
        .query_async(&mut redis)
        .await
        .expect("GET 失败");
    assert!(blacklisted.is_some(), "历史令牌应转写为 blacklist");
    let ttl: i64 = redis::cmd("TTL")
        .arg(format!("blacklist:{hash}"))
        .query_async(&mut redis)
        .await
        .expect("TTL 失败");
    // b272：判据是"覆盖 JWT 最长剩余寿命"的量级下限，不是逐秒相等——转写入口在
    // 读取 JWT exp 与 SETEX 之间会消耗真实墙钟（全量并行下 Redis 槽位排队可吃掉
    // 数十秒），紧贴 86400 的断言在 TTL 回读时已流逝 1 秒而偶发 86399。放宽到
    // 24h - 60s 仍能钉住"至少一整天量级"的语义（既有缺陷形状是 TTL 掉到分钟级）。
    assert!(
        ttl >= 86_400 - 60,
        "blacklist TTL 应 ≥ 24h（覆盖 JWT 最长剩余寿命，容差 60s 墙钟），实际 {ttl}"
    );

    // 活跃不透明 AT 绑定不受影响（精准识别，防误杀）
    let opaque_alive: Option<String> = redis::cmd("GET")
        .arg(&opaque_key)
        .query_async(&mut redis)
        .await
        .expect("GET 失败");
    assert!(opaque_alive.is_some(), "A 形态活跃绑定不得被转写误杀");
    let opaque_bl: Option<String> = redis::cmd("GET")
        .arg(format!("blacklist:{opaque_hash}"))
        .query_async(&mut redis)
        .await
        .expect("GET 失败");
    assert!(opaque_bl.is_none(), "活跃绑定不得写入 blacklist");

    // 清理活跃绑定（隔离 DB 内不影响其它断言）
    let _: i64 = redis::cmd("DEL")
        .arg(&opaque_key)
        .query_async(&mut redis)
        .await
        .unwrap_or(0);

    // 幂等：重复调用不报错（标记已置），且不复活任何键
    crate::initialize::revoke_legacy_sso_at_tokens(&ctx.state.store).await;
    let blacklisted2: Option<String> = redis::cmd("GET")
        .arg(format!("blacklist:{hash}"))
        .query_async(&mut redis)
        .await
        .expect("GET 失败");
    assert!(blacklisted2.is_some());

    // 清理本测试遗留的 blacklist 与标记（隔离 DB 内不影响其它断言）
    let _: i64 = redis::cmd("DEL")
        .arg(format!("blacklist:{hash}"))
        .arg("sso:v4_legacy_at_migrated")
        .query_async(&mut redis)
        .await
        .unwrap_or(0);
}

/// v5 核查（F2 兑现）：管理员强退在线 SSO 会话 → Lua 原子化吊销
/// blacklist + online + `sso:at:` 三键（不透明 AT 的唯一吊销路径是 DEL 绑定）
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_sso_v5_force_logout_revokes_sso_at() {
    let ctx = sso_ctx().await;
    let mut redis = ctx.redis();

    // 伪造 SSO 在线会话（user_id=2 非 superadmin，online hash = 不透明 AT hash）
    let at_hash = crate::utils::crypto::token_hash("sso-at-under-force-logout");
    let online_json = serde_json::json!({
        "user_id": 2,
        "username": "test_force",
        "ip": "sso",
        "login_time": "2026-09-23 20:00:00",
        "browser": "SSO",
        "os": "-",
        "jti": "sso-at-app_x",
        "dept_name": "",
        "exp": chrono::Utc::now().timestamp() + 3600,
        "source": "sso"
    })
    .to_string();
    let online_key = format!("online:{at_hash}");
    let at_key = format!("sso:at:{at_hash}");
    let _: () = redis::cmd("SETEX")
        .arg(&online_key)
        .arg(3600i64)
        .arg(&online_json)
        .query_async(&mut redis)
        .await
        .expect("写 online 失败");
    let _: () = redis::cmd("SETEX")
        .arg(&at_key)
        .arg(3600i64)
        .arg(r#"{"client_id":"app_x","user_id":2,"access_token_hash":"self"}"#)
        .query_async(&mut redis)
        .await
        .expect("写绑定失败");

    // 管理员强退
    let v = ctx
        .delete_json(&format!("/monitor/online/{}", urlenc(&at_hash)))
        .await;
    ctx.assert_ok(&v);

    // 三键全清：online 消失、绑定删除（userinfo 即 401）、blacklist 生效
    let online_left: Option<String> = redis::cmd("GET")
        .arg(&online_key)
        .query_async(&mut redis)
        .await
        .expect("GET 失败");
    assert!(online_left.is_none(), "强退后 online 应删除");
    let at_left: Option<String> = redis::cmd("GET")
        .arg(&at_key)
        .query_async(&mut redis)
        .await
        .expect("GET 失败");
    assert!(at_left.is_none(), "强退 SSO 会话应联动删除 sso:at: 绑定");
    let bl: Option<String> = redis::cmd("GET")
        .arg(format!("blacklist:{at_hash}"))
        .query_async(&mut redis)
        .await
        .expect("GET 失败");
    assert!(bl.is_some(), "强退应写 blacklist");

    // 清理遗留
    let _: i64 = redis::cmd("DEL")
        .arg(format!("blacklist:{at_hash}"))
        .query_async(&mut redis)
        .await
        .unwrap_or(0);
}

/// P0-1：租户停用 → 会话踢线**同步**吊销 SSO refresh_token（`sso:rt:*`）与 PAT。
///
/// 复用既有隔离 fixture（`sso_ctx`）：直插 Redis RT 绑定与 `sys_pat` 行后调用
/// `SysTenantService::revoke_tenant_sessions`，验证：
/// ① 权威 tid 命中的 RT 被删；② 旧绑定（tid=0）按 `user_id` 回查归属后命中；
/// ③ 异租户 RT 不受影响；④ 本租户 PAT 置 '1'、异租户 PAT 保持 '0'。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_tenant_disabled_revokes_rt_and_pat() {
    use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};

    let ctx = sso_ctx().await;
    let mut redis = ctx.redis();
    const TID: i64 = 9001;
    const OTHER_TID: i64 = 9002;

    // ① 将种子用户 1 归属到 TID，使旧绑定（tid=0）按 user_id 回查命中
    ctx.state
        .db
        .execute_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            format!("UPDATE sys_user SET tenant_id = {TID} WHERE user_id = 1"),
        ))
        .await
        .expect("更新用户归属失败");

    // ② 直插 RT 绑定（权威结构 RefreshBinding）：命中 / 旧绑定命中 / 异租户存活 / 旧绑定异用户存活
    let rt_json = |tid: i64, uid: i64| {
        serde_json::json!({
            "client_id": "app_it_tenant",
            "user_id": uid,
            "username": "u",
            "scope": ["openid"],
            "tid": tid,
        })
        .to_string()
    };
    let seeds: [(&str, String); 4] = [
        ("it-rt-hit", rt_json(TID, 1)),
        ("it-rt-legacy-hit", rt_json(0, 1)),
        ("it-rt-other", rt_json(OTHER_TID, 1)),
        ("it-rt-legacy-other", rt_json(0, 2)),
    ];
    let mut hashes = Vec::new();
    for (name, json) in &seeds {
        let h = crate::utils::crypto::token_hash(name);
        let _: () = redis::cmd("SETEX")
            .arg(format!("sso:rt:{h}"))
            .arg(3600i64)
            .arg(json.as_str())
            .query_async(&mut redis)
            .await
            .expect("写 RT 绑定失败");
        hashes.push(h);
    }

    // ③ 直插两条 PAT：本租户（应被吊销）+ 异租户（应存活）
    let pat_sql = |pat_id: &str, tid: i64| {
        format!(
            "INSERT INTO sys_pat (tenant_id, pat_id, user_id, name, token_hash, token_prefix, \
             scopes, status, create_by, create_time, update_time) \
             VALUES ({tid}, '{pat_id}', 1, 'it_pat', '{hash}', 'ybt_it', '[\"openid\"]', '0', \
             'admin', datetime('now'), datetime('now'))",
            hash = crate::utils::crypto::token_hash(pat_id),
        )
    };
    for (pat_id, tid) in [("it-pat-hit", TID), ("it-pat-other", OTHER_TID)] {
        ctx.state
            .db
            .execute_raw(Statement::from_string(
                DatabaseBackend::Sqlite,
                pat_sql(pat_id, tid),
            ))
            .await
            .expect("插入 PAT 失败");
    }

    // ④ 停用租户 → 会话踢线（含 RT + PAT）；admin 在线会话的 legacy 归属亦命中
    let revoked = ctx.state.tenant_service.revoke_tenant_sessions(TID).await;
    assert!(
        revoked >= 1,
        "应至少吊销 admin 的一个在线会话，实际 {revoked}"
    );

    macro_rules! get_rt {
        ($h:expr) => {
            redis::cmd("GET")
                .arg(format!("sso:rt:{}", $h))
                .query_async::<Option<String>>(&mut redis)
                .await
                .expect("GET sso:rt 失败")
        };
    }
    assert!(get_rt!(&hashes[0]).is_none(), "权威 tid 命中的 RT 应被吊销");
    assert!(
        get_rt!(&hashes[1]).is_none(),
        "旧绑定按用户归属回查命中后应被吊销"
    );
    assert!(get_rt!(&hashes[2]).is_some(), "异租户 RT 不应被误杀");
    assert!(
        get_rt!(&hashes[3]).is_some(),
        "异租户用户的旧绑定不应被误杀"
    );

    macro_rules! pat_status {
        ($pat_id:expr) => {{
            let row = ctx
                .state
                .db
                .query_one_raw(Statement::from_string(
                    DatabaseBackend::Sqlite,
                    format!("SELECT status FROM sys_pat WHERE pat_id = '{}'", $pat_id),
                ))
                .await
                .expect("查询 PAT 失败")
                .expect("PAT 行应存在");
            let s: String = row.try_get("", "status").expect("读取 pat.status 失败");
            s
        }};
    }
    assert_eq!(pat_status!("it-pat-hit"), "1", "本租户 PAT 应被即时吊销");
    assert_eq!(pat_status!("it-pat-other"), "0", "异租户 PAT 不应被误吊销");

    // 清理本测试遗留的 RT 绑定（隔离 DB 内不影响其它断言）
    let mut del = redis::cmd("DEL");
    for h in &hashes {
        del.arg(format!("sso:rt:{h}"));
    }
    let _: i64 = del.query_async(&mut redis).await.unwrap_or(0);
}

/// 第九批（可证伪锁）：租户吊销的 RT 扫描**不得被上限截断**。
///
/// 缺陷背景：`utils::redis::scan_keys` 的 `max_results` 是**硬上限**——达到即 `truncate`
/// 并只打一条 `warn`（**静默截断**）。`revoke_tenant_sessions` 原先用
/// `scan_keys(.., 5000)`，因此某租户 RT 超过 5000 条时**只剩前 5000 条被清**，
/// 剩余 RT 仍可在 `token_refresh` 续期身份 —— 正是 P0-1 要堵的口子。
///
/// 播种 5200 条本租户 RT（> 旧上限）+ 2 条异租户 RT 后调用 `revoke_tenant_sessions`，
/// 断言：本租户 RT 全清（残留 **0**）、异租户 RT 存活。
/// 对旧实现：截断必然残留 ≥200 条 ⇒ 本用例失败（故为可证伪锁）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_tenant_revoke_rt_sweep_is_not_truncated() {
    use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};

    let ctx = sso_ctx().await;
    let mut redis = ctx.redis();
    const TID: i64 = 9003;
    const OTHER_TID: i64 = 9004;
    /// 播种量：必须 > 旧实现的 5000 硬上限，截断路径才会残留
    const SEED: i64 = 5200;
    /// 本租户 RT 键前缀（供"残留复核"精确匹配，不误伤其它键）
    const SWEEP_PREFIX: &str = "it-rt-sweep-";

    // ⓪ 将种子用户 1 归属到 TID：使 admin 的旧会话（OnlineSession.tenant_id=0）
    //    经 user_id 回查后命中本租户，从而"在线会话吊销"路径也被执行
    ctx.state
        .db
        .execute_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            format!("UPDATE sys_user SET tenant_id = {TID} WHERE user_id = 1"),
        ))
        .await
        .expect("更新用户归属失败");

    // ① Lua 批量播种（5200 次 SETEX 收敛为单次往返；绑定为权威结构 RefreshBinding）
    let script = r#"
        local n = tonumber(ARGV[1])
        local tid = tonumber(ARGV[2])
        local prefix = ARGV[3]
        for i = 1, n do
          redis.call('SETEX', 'sso:rt:' .. prefix .. i, 3600, string.format(
            '{"client_id":"app_it_tenant","user_id":1,"username":"u","scope":["openid"],"tid":%d}', tid))
        end
        return n
    "#;
    let seeded: i64 = redis::cmd("EVAL")
        .arg(script)
        .arg(0)
        .arg(SEED)
        .arg(TID)
        .arg(SWEEP_PREFIX)
        .query_async(&mut redis)
        .await
        .expect("批量播种 RT 失败");
    assert_eq!(seeded, SEED, "播种数量应与预期一致");
    let sweep_pattern = format!("sso:rt:{SWEEP_PREFIX}*");

    // ①.5 截断语义自证（本用例"可证伪"的依据）：同一 pattern 下，
    //     上限版 `scan_keys(.., 5000)` 必然截断到 5000（旧实现的漏清与其完全等价），
    //     不截断版 `scan_keys_all` 返回全量 5200。
    //     若此步断言失败，说明"截断风险/上限"前提已变 —— 用例需重新设计，
    //     而不是让 ④ 在前提失效时静默通过。
    let capped = crate::utils::redis::scan_keys(&mut redis, &sweep_pattern, 5000)
        .await
        .expect("上限扫描失败");
    assert_eq!(
        capped.len(),
        5000,
        "scan_keys 达到上限应截断为 5000（旧实现漏清的等价前提）"
    );
    let full = crate::utils::redis::scan_keys_all(&mut redis, &sweep_pattern)
        .await
        .expect("全量扫描失败");
    assert_eq!(
        full.len(),
        SEED as usize,
        "scan_keys_all 应为全量（不截断）语义"
    );

    // ② 两条异租户 RT（应存活）
    let keep: Vec<String> = (1..=2).map(|i| format!("it-rt-keep-{i}")).collect();
    for name in &keep {
        let h = crate::utils::crypto::token_hash(name);
        let json = serde_json::json!({
            "client_id": "app_it_tenant",
            "user_id": 1,
            "username": "u",
            "scope": ["openid"],
            "tid": OTHER_TID,
        })
        .to_string();
        let _: () = redis::cmd("SETEX")
            .arg(format!("sso:rt:{h}"))
            .arg(3600i64)
            .arg(json)
            .query_async(&mut redis)
            .await
            .expect("写异租户 RT 失败");
    }

    // ③ 停用租户 → 触发全量吊销
    let revoked = ctx.state.tenant_service.revoke_tenant_sessions(TID).await;
    assert!(revoked >= 1, "应至少吊销 admin 的在线会话，实际 {revoked}");

    // ④ 残留复核：本租户 RT 必须全清（旧实现此处必剩 ≥200 条）
    let left = crate::utils::redis::scan_keys_all(&mut redis, &sweep_pattern)
        .await
        .expect("复核扫描失败");
    assert!(
        left.is_empty(),
        "本租户 RT 应被全量吊销，实际残留 {} 条（首条: {:?}）—— 扫描被截断？",
        left.len(),
        left.first()
    );

    // ⑤ 异租户 RT 不得被误杀
    for name in &keep {
        let h = crate::utils::crypto::token_hash(name);
        let v: Option<String> = redis::cmd("GET")
            .arg(format!("sso:rt:{h}"))
            .query_async(&mut redis)
            .await
            .expect("GET 异租户 RT 失败");
        assert!(v.is_some(), "异租户 RT {name} 不应被误杀");
    }

    // 清理本测试遗留
    let mut del = redis::cmd("DEL");
    for name in &keep {
        del.arg(format!("sso:rt:{}", crate::utils::crypto::token_hash(name)));
    }
    let _: i64 = del.query_async(&mut redis).await.unwrap_or(0);
}

/// 批次 4（可证伪的"关闭态即安全态"）：三个 SSO 可选开关默认 `false` 时，对应端点/字段
/// **必须不存在**——否则"默认关"只是文档口径而非真实行为。
///
/// 覆盖：① `discovery` 不得声明 `introspection_endpoint`；② `POST /sso/introspect` ⇒ **404**；
/// ③ `GET /sso/client-logo/{clientId}` ⇒ **404**（先用真实客户端排除"因客户端不存在而 404"的假象）。
///
/// 开启态的正路径（内省 `active`、审计日志、logo 反代）需改 `config.toml` 并重启，
/// 单轮 e2e 无法完成 ⇒ 配方见 `stepby-vue/tests/e2e/RUN-RECIPE.md §3.18(2)`。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_sso_batch4_optional_switches_are_absent_when_off() {
    let ctx = sso_ctx().await;

    // ① 发现文档不声明内省端点（关闭态）
    let (status, _, body) = raw_get(
        &ctx.app,
        ctx.peer_ip,
        "/.well-known/openid-configuration",
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "发现文档应 200");
    let doc = json_of(&body);
    assert!(
        doc.get("introspection_endpoint").is_none(),
        "关闭态 discovery 不得声明 introspection_endpoint，实际: {doc}"
    );

    // ② 内省端点不存在（不暴露"存在但被关掉"的差异，也不泄漏任何令牌状态）
    let (status, _, _) = raw_post(
        &ctx.app,
        ctx.peer_ip,
        "/sso/introspect",
        "application/x-www-form-urlencoded",
        "token=whatever&token_type_hint=access_token",
        &[],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "关闭态 /sso/introspect 应 404，实际: {status}"
    );

    // ③ logo 代理端点不存在（先建真实客户端，确保 404 归因于开关而非"客户端查不到"）
    let (cid, secret) = add_client(&ctx, "0", "it_sso_batch4_off").await;
    assert!(
        !cid.is_empty() && !secret.is_empty(),
        "客户端应创建成功（cid={cid}）"
    );
    let (status, _, _) = raw_get(
        &ctx.app,
        ctx.peer_ip,
        &format!("/sso/client-logo/{cid}"),
        &[],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "关闭态 /sso/client-logo 应 404，实际: {status}"
    );
}

/// b156 项 48（撤权侧真实链路）：**解不开的绑定**必须"不删 + 进计数 + 让调用点知道
/// 本次不完整"，而同一用户同一客户端的好绑定必须照常吊销、别家客户端不得连坐。
///
/// 三条一起判才成立（⑥ 的正控纪律）：只断"坏绑定还在"可以由"整个函数什么都不做"
/// 满足，只断"好绑定被删"可以由"把判不了的也一并删掉"满足——改造前的
/// `unwrap_or(false)` 恰好后一种都能做到。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_client_revoke_keeps_unreadable_binding_and_counts_it() {
    use crate::common::token_binding::{Site, Verdict, count_of};

    let ctx = sso_ctx().await;
    let store = ctx.state.store.clone();
    const UID: i64 = 8156001;
    const CID: &str = "it_sso_b156_unreadable";

    let good_hash = crate::utils::crypto::token_hash("b156-good-opaque-at");
    let bad_hash = crate::utils::crypto::token_hash("b156-broken-opaque-at");
    let other_hash = crate::utils::crypto::token_hash("b156-other-client-opaque-at");
    let at_key = |h: &str| format!("sso:at:{h}");
    // 夹具形状 = `issue_access_token` 真实写出的那九个字段（㉓：夹具必须等于生产码
    // 产出形状）。缺 `username` 这类**必填**字段时，本用例红在下面的 `revoked == 1`
    // / `unreadable == 1` 上——那时该改的是这里的夹具，不是判据。
    let binding_json = |client: &str| {
        serde_json::json!({
            "client_id": client,
            "user_id": UID,
            "username": "it_b156_u",
            "nick_name": "",
            "email": "",
            "scope": ["openid"],
            "auth_time": 1_760_000_000_i64,
            "tid": 0,
            "exp_at": chrono::Utc::now().timestamp() + 3600,
        })
        .to_string()
    };

    store
        .set_ex(&at_key(&good_hash), &binding_json(CID), 3600)
        .await
        .expect("写好绑定失败");
    store
        .set_ex(&at_key(&bad_hash), "}{ 这不是 JSON", 3600)
        .await
        .expect("写坏绑定失败");
    store
        .set_ex(
            &at_key(&other_hash),
            &binding_json("it_sso_b156_other"),
            3600,
        )
        .await
        .expect("写他客户端绑定失败");
    let index_key = format!("sso:user_at:{UID}");
    for h in [&good_hash, &bad_hash, &other_hash] {
        store
            .set_add(&index_key, h, 3600)
            .await
            .expect("写 AT 索引失败");
    }

    // 计数只断**严格前进**：`COUNTS` 是进程级全局量，并行轮里别的用例也会记同一档
    // （AGENTS ④：绿红不得由并行度决定）。
    let before = count_of(Site::SsoRevokeAt, Verdict::Unreadable);
    let tally = ctx
        .state
        .sso_service
        .revoke_user_client_tokens(&store, UID, CID)
        .await;

    // ① 五档各归其位：改造前这四件事共用一个 `false`，`revoked` 之外无任何信号
    assert_eq!(
        tally.revoked,
        1,
        "本客户端的好绑定应恰好删除一条，实际结局 [{}]——若三条全落在 unreadable，\
         先怀疑上面的夹具形状已不等于 `issue_access_token` 写出的字段集（㉓），\
         该改夹具而不是改判据",
        tally.detail()
    );
    assert_eq!(
        tally.unreadable, 1,
        "解不开的绑定必须记一条 unreadable（不删，但必须数得到）"
    );
    assert_eq!(
        tally.binding_read_failed, 0,
        "「解不开」与「存储读失败」是两种相反的动作方向，不得并档"
    );
    assert_eq!(tally.delete_failed, 0, "存储侧没有拒绝，不该记删除失败");
    assert_eq!(
        tally.index_read_failed, 0,
        "索引读到了 ⇒ 不得冒充「整条链无从枚举」"
    );
    assert!(
        tally.is_incomplete(),
        "有东西没被处置、而调用点刚对用户说过「已撤销」⇒ 必须判不完整"
    );

    // ② 三条键的终态：判不了的不删、命中本客户端的删、别家客户端的不得连坐
    assert!(
        store
            .get(&at_key(&bad_hash))
            .await
            .expect("读坏绑定失败")
            .is_some(),
        "解不开的绑定不得被删——它本来就不可用，而删归属不明的键等于替**另一个客户端**\
         做不可逆动作（AGENTS 78(a)）"
    );
    assert!(
        store
            .get(&at_key(&good_hash))
            .await
            .expect("读好绑定失败")
            .is_none(),
        "本客户端的好绑定必须被吊销（这条也挡住「整段没执行」那种假修复）"
    );
    assert!(
        store
            .get(&at_key(&other_hash))
            .await
            .expect("读他客户端绑定失败")
            .is_some(),
        "别家客户端的绑定不得被连坐——那正是本批立案时把四件事折成一个 `false` 的反面"
    );

    // ③ 计数真的前进（判不了只写日志、不进通道，就是"采了不判"）
    let after = count_of(Site::SsoRevokeAt, Verdict::Unreadable);
    assert!(
        after > before,
        "解不开必须进 stepby_token_binding_total{{site=\"sso_revoke_at\",verdict=\"unreadable\"}}，\
         实际 {before} → {after}"
    );

    // ④ 留痕文本不含任何会话标识（C.9：`detail()` 会被拼进 WARN）
    let detail = tally.detail();
    for secret in [&bad_hash, &good_hash, &other_hash] {
        assert!(
            !detail.contains(secret),
            "留痕里不得出现令牌哈希（它本身就是会话标识）：{detail}"
        );
    }
    assert!(
        !detail.contains("sso:at:") && !detail.contains("client_id"),
        "留痕里不得出现键名或绑定字段：{detail}"
    );

    let _ = store
        .del(&[
            at_key(&good_hash),
            at_key(&bad_hash),
            at_key(&other_hash),
            index_key,
        ])
        .await;
}

/// b156 项 48（踢线侧真实链路）：租户停用扫描到的绑定**解不开**时必须
/// "不删 + 计数 + 首告留痕"，而同一租户的好绑定照常吊销、异租户不得连坐。
///
/// 这一侧的解码与归属判定天然分在两段（归属要等 legacy 批量回查之后才判得出来），
/// 所以缺陷形状是 `let Ok(…) else { continue }`——连一次计数都没有。本用例把
/// "`Unreadable` 有自己的数"钉在真实 store 链路上，而不只在单测的通道层。
///
/// **两条轴各自判**（RT 与在线会话）：合成一个数就说不清"单个客户端的绑定坏了"与
/// "整租户下线的扫描坏了"，而盘上变异只摘其中一条时必须只红对应那一条。
///
/// 在线会话那一支同时是 `Kick::NotMine ⇒ continue` 的**行为**载体（形状锁只能证明那行代码
/// 在，不能证明它改变了控制流）：本租一条必须被吊销、他租一条必须幸存，两方向各判一件事，
/// 而 `revoked` 取相等而非 `>=`（成因与教训见下面那段注释）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_tenant_kick_keeps_unreadable_bindings_and_counts_both_axes() {
    use crate::common::token_binding::{Site, Verdict, count_of};

    let ctx = sso_ctx().await;
    let store = ctx.state.store.clone();
    const TID: i64 = 9011;
    const OTHER_TID: i64 = 9012;
    const UID: i64 = 1;

    let rt_key = |name: &str| format!("sso:rt:{}", crate::utils::crypto::token_hash(name));
    let online_key = |name: &str| format!("online:{}", crate::utils::crypto::token_hash(name));
    let rt_json = |tid: i64| {
        serde_json::json!({
            "client_id": "app_it_tenant",
            "user_id": UID,
            "username": "u",
            "scope": ["openid"],
            "tid": tid,
        })
        .to_string()
    };
    // 在线会话（`utils::crypto::OnlineSession`）的**可解开标量**：`tenant_id` 非 0 时
    // 归属由这一列直接判定，不需要 legacy 回查，因此它才是 `revoked` 这个返回值的合法来源。
    let online_json = |tid: i64, uid: i64| {
        serde_json::json!({
            "user_id": uid,
            "username": "u",
            "ip": "127.0.0.1",
            "login_time": "2026-11-05 00:00:00",
            "browser": "itest",
            "os": "itest",
            "jti": format!("b156-kick-{tid}-{uid}"),
            "exp": 0,
            "source": "login",
            "tenant_id": tid,
        })
        .to_string()
    };

    let good = rt_key("b156-kick-good");
    let broken = rt_key("b156-kick-broken");
    let other = rt_key("b156-kick-other");
    let online_broken = online_key("b156-kick-online-broken");
    let online_mine = online_key("b156-kick-online-mine");
    let online_other = online_key("b156-kick-online-other");
    store
        .set_ex(&good, &rt_json(TID), 3600)
        .await
        .expect("写本租户 RT 失败");
    store
        .set_ex(&broken, "}{ 这不是 JSON", 3600)
        .await
        .expect("写坏 RT 失败");
    store
        .set_ex(&other, &rt_json(OTHER_TID), 3600)
        .await
        .expect("写异租户 RT 失败");
    store
        .set_ex(&online_broken, "}{ 这不是 JSON", 3600)
        .await
        .expect("写坏在线会话失败");
    store
        .set_ex(&online_mine, &online_json(TID, 9_011_001), 3600)
        .await
        .expect("写本租户在线会话失败");
    store
        .set_ex(&online_other, &online_json(OTHER_TID, 9_012_001), 3600)
        .await
        .expect("写异租户在线会话失败");

    let before_rt = count_of(Site::TenantKickRt, Verdict::Unreadable);
    let before_online = count_of(Site::TenantKickOnline, Verdict::Unreadable);
    let revoked = ctx.state.tenant_service.revoke_tenant_sessions(TID).await;
    // `revoked` 只数**在线会话**那一支真正走到 `Kick::Revoke` 的条数（RT 的吊销数另记）。
    // 取相等而不是 `>= 1`：本用例跑在**自己独占的 Redis DB**（`build_isolated_state_with` 每次
    // 抢占一个槽位并 FLUSHDB），库里的在线会话只有三条——本租这条、他租那条，以及 harness
    // 自己 `login(admin)` 那条（`tenant_id = 0` ⇒ 归属回查判为平台会话 ⇒ NotMine）。
    // 所以"恰好 1"是**由本用例自己造的数据**给出的确定值，而 `>= 1` 曾经是这个判据的坏形状：
    // 它上线时 `Kick::NotMine` 那一臂丢了 `continue`，harness 的平台会话被连坐吊销并把数顶到
    // 1，于是这条断言**靠被测缺陷本身转绿**（三批全量轮皆然），把 continue 按根补回来的那一刻
    // 它当场变红——正是 AGENTS ㉖/78(c) 说的"锁绿不等于判据接对了"。
    assert_eq!(
        revoked, 1,
        "必须只吊销本租户那一条在线会话（他租与平台会话一条都不能动），实际 {revoked}"
    );

    assert!(
        store
            .get(&online_mine)
            .await
            .expect("读本租户在线会话失败")
            .is_none(),
        "本租户的可解码在线会话必须被吊销"
    );
    assert!(
        store
            .get(&online_other)
            .await
            .expect("读异租户在线会话失败")
            .is_some(),
        "异租户的在线会话不得被连坐：`Kick::NotMine` 必须换回控制流（continue），\
         只记一笔观测不改变行为——少一次 continue 就是一次对他租的不可逆吊销"
    );
    assert!(
        store.get(&good).await.expect("读本租户 RT 失败").is_none(),
        "本租户的好 RT 必须被吊销"
    );
    assert!(
        store.get(&broken).await.expect("读坏 RT 失败").is_some(),
        "解不开的 RT 不得被删：归属判不了时删它，就是把别的租户的令牌当成自己的处置掉了"
    );
    assert!(
        store.get(&other).await.expect("读异租户 RT 失败").is_some(),
        "异租户 RT 不得被连坐"
    );
    assert!(
        store
            .get(&online_broken)
            .await
            .expect("读坏在线会话失败")
            .is_some(),
        "解不开的在线会话同样不得被删（与 RT 同一理由）"
    );

    let after_rt = count_of(Site::TenantKickRt, Verdict::Unreadable);
    assert!(
        after_rt > before_rt,
        "踢线侧 RT 的「判不了」必须进自己的站点（与撤权侧合成一个数就说不清是单个客户端\
         的绑定坏了、还是整库扫描抖动），实际 {before_rt} → {after_rt}"
    );
    let after_online = count_of(Site::TenantKickOnline, Verdict::Unreadable);
    assert!(
        after_online > before_online,
        "在线会话那一支的「判不了」必须**单独**有一个数：它与 RT 是两条相反的动作方向\
         （重试点「注销」 vs 查会话写入侧），折叠成一条就只剩一句日志，实际 {before_online} → {after_online}"
    );

    let _ = store
        .del(&[
            good,
            broken,
            other,
            online_broken,
            online_mine,
            online_other,
        ])
        .await;
}
