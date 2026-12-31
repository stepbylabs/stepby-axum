//! WebSocket 实时通知链路集成测试（补 M7：ws_handler 此前 0% 覆盖）
//!
//! WebSocket 升级无法通过 `tower::oneshot` 模拟（需要真实 TCP 会话），因此本模块
//! 启动一个真实 HTTP 服务（`axum::serve` + `TcpListener` 临时端口），用
//! `tokio-tungstenite` 客户端做真实握手与收发，覆盖：
//! - 成功握手 → 收到欢迎消息（system）
//! - 全局广播（`ws_handler::broadcast`）→ 客户端收到 notice
//! - 用户定向推送（`broadcast_to_user`）→ 仅目标用户收到
//! - 文本 ping → 服务端回 pong
//! - 子协议承载鉴权（`Sec-WebSocket-Protocol: bearer.<jwt>`）+ 回显
//! - 未授权（无 token / 无效 token）→ HTTP 401 拒绝
//! - **query 参数 token 必须被拒**（b418：旧兼容面已移除，token 不得出现在 URL）
//! - 黑名单 token（已登出）→ HTTP 401 拒绝（C7-3）
//! - 每用户连接数上限 → 第 21 个返回 HTTP 429，且计数归零（C7-2 / 启动重置）
//!
//! 与其它集成测试一致：独立 sqlite + 独立 Redis DB + 独立 peer IP，可并行。

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::http::HeaderValue;
use futures_util::{SinkExt, StreamExt};
use tokio::net::TcpListener;
use tokio::time::{sleep, timeout};
use tokio_tungstenite::tungstenite::Message as WsFrame;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

use crate::state::AppState;

use super::{RedisSlot, build_isolated_state, login, next_peer_ip};

/// 客户端 WebSocket 流类型（真实 TCP，非 TLS）。
type WsStream =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// 每个测试的 WS 环境：真实服务地址 + admin token + AppState（用于广播/黑名单/计数断言）。
struct WsEnv {
    addr: SocketAddr,
    /// admin/admin123 登录得到的合法 JWT
    token: String,
    /// admin 的用户 ID（种子数据固定为 1）
    user_id: i64,
    state: Arc<AppState>,
    /// 测试断言专用的原生 Redis 连接（redis 档；裸 redis::cmd 断言用）
    redis: crate::db::redis::RedisConnection,
    _slot: RedisSlot,
}

/// 在 127.0.0.1 临时端口启动真实 HTTP 服务（含 `/ws` 路由），返回监听地址。
async fn start_server(state: Arc<AppState>) -> SocketAddr {
    let app = crate::router::build_app(state);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("绑定测试端口失败");
    let addr = listener.local_addr().expect("获取监听地址失败");
    tokio::spawn(async move {
        let router = app.into_make_service_with_connect_info::<SocketAddr>();
        if let Err(e) = axum::serve(listener, router).await {
            eprintln!("测试 WS 服务异常退出: {e}");
        }
    });
    addr
}

/// 构建隔离状态 + 登录 admin + 启动真实服务。
async fn setup() -> WsEnv {
    let (state, slot) = build_isolated_state().await;
    // redis 档测试：从 AppState 取回原生 Redis 连接，供黑名单/连接计数断言使用
    let redis = state
        .redis_conn
        .clone()
        .expect("集成测试固定走 redis 档，redis_conn 必为 Some");
    let app = crate::router::build_app(state.clone());
    let peer_ip = next_peer_ip();
    let token = login(&app, peer_ip, "admin", "admin123").await;
    let addr = start_server(state.clone()).await;
    WsEnv {
        addr,
        token,
        user_id: 1,
        state,
        redis,
        _slot: slot,
    }
}

/// 构造握手请求：token 走 `Sec-WebSocket-Protocol: bearer.<jwt>`（**生产唯一路径**）。
///
/// b418 起 query 参数鉴权已移除（未上线项目不留旧前端兼容面），因此测试也必须走
/// 真实路径——否则"测试绿"只证明了一条已被删除的分支还能跑。token 为空时不带该头，
/// 用于"无凭据必须 401"的用例。
fn ws_request(
    addr: SocketAddr,
    token: &str,
) -> tokio_tungstenite::tungstenite::handshake::client::Request {
    let mut request = format!("ws://{addr}/ws")
        .into_client_request()
        .expect("构造握手请求失败");
    if !token.is_empty() {
        request.headers_mut().insert(
            "sec-websocket-protocol",
            HeaderValue::from_str(&format!("bearer.{token}")).expect("token 可作为合法头部值"),
        );
    }
    request
}

/// 建立 WS 连接（子协议鉴权）。
async fn connect(addr: SocketAddr, token: &str) -> WsStream {
    let (ws, _resp) = tokio_tungstenite::connect_async(ws_request(addr, token))
        .await
        .expect("WS 握手应成功");
    ws
}

/// 期望握手失败并返回 HTTP 状态码（401/429 等非升级响应）。
async fn connect_expect_status(addr: SocketAddr, token: &str) -> u16 {
    match tokio_tungstenite::connect_async(ws_request(addr, token)).await {
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => resp.status().as_u16(),
        Err(e) => panic!("期望收到 HTTP 拒绝，实际为其他错误: {e}"),
        Ok(_) => panic!("期望连接被拒绝，实际握手成功"),
    }
}

/// 带超时读取下一帧文本（避免测试挂起）。返回文本内容。
async fn recv_text(ws: &mut WsStream, label: &str) -> String {
    let frame = timeout(Duration::from_secs(5), ws.next())
        .await
        .unwrap_or_else(|_| panic!("{label}: 等待服务端消息超时"))
        .expect("{label}: 连接意外关闭");
    match frame {
        Ok(WsFrame::Text(text)) => text.to_string(),
        other => panic!("{label}: 期望文本帧，实际: {other:?}"),
    }
}

// ==================== 测试用例 ====================

#[tokio::test]
async fn ws_upgrade_welcome_and_broadcast() {
    let env = setup().await;
    let mut ws = connect(env.addr, &env.token).await;

    // 1. 握手成功后应收到欢迎消息（system 类型）
    let welcome = recv_text(&mut ws, "欢迎").await;
    let v: serde_json::Value = serde_json::from_str(&welcome).expect("欢迎消息 JSON 解析失败");
    assert_eq!(v["type"], "system", "欢迎消息类型应为 system，实际: {v}");
    // b100：前端按 kind 识别"连接成功"，不再比较本地化文案
    assert_eq!(
        v["data"]["kind"], "connected",
        "欢迎消息必须带 kind=connected，实际: {v}"
    );
    assert_eq!(v["data"]["userId"], env.user_id);

    // 2. 服务端全局广播 → 客户端应收到 notice 消息
    crate::handler::ws_handler::broadcast(
        &env.state,
        "notice",
        serde_json::json!({ "title": "系统公告", "id": 888 }),
    );
    let broadcast_msg = recv_text(&mut ws, "广播").await;
    let v: serde_json::Value =
        serde_json::from_str(&broadcast_msg).expect("广播消息 JSON 解析失败");
    assert_eq!(v["type"], "notice", "广播类型应为 notice，实际: {v}");
    assert_eq!(v["data"]["id"], 888);
    ws.close(None).await.ok();
}

#[tokio::test]
async fn ws_user_directed_message_and_pong() {
    let env = setup().await;
    let mut ws = connect(env.addr, &env.token).await;
    let _welcome = recv_text(&mut ws, "欢迎").await;

    // 1. 用户定向推送 → 仅本连接收到（含身份信息的消息不广播）
    env.state.broadcast_to_user(
        env.user_id,
        "system",
        serde_json::json!({ "forceLogout": true }),
    );
    let dir = recv_text(&mut ws, "定向").await;
    let v: serde_json::Value = serde_json::from_str(&dir).expect("定向消息 JSON 解析失败");
    assert_eq!(v["data"]["forceLogout"], true);

    // 2. 客户端发文本 ping → 服务端回 pong
    ws.send(WsFrame::Text("ping".into()))
        .await
        .expect("发送 ping 失败");
    let pong = recv_text(&mut ws, "pong").await;
    let v: serde_json::Value = serde_json::from_str(&pong).expect("pong JSON 解析失败");
    assert_eq!(v["type"], "pong", "ping 应收到 pong 响应，实际: {v}");
    ws.close(None).await.ok();
}

#[tokio::test]
async fn ws_auth_via_sec_protocol_header_and_echo() {
    // 推荐鉴权路径：token 放在 Sec-WebSocket-Protocol 子协议头，不出现在 URL/日志。
    let env = setup().await;
    // 先由 IntoClientRequest 生成带完整握手头（Sec-WebSocket-Key/Upgrade/Version 等）的
    // 请求，再叠加 Sec-WebSocket-Protocol 头携带 token。避免手搓 Request 因缺关键头报
    // Protocol(InvalidHeader("sec-websocket-key"))。
    let mut request = format!("ws://{}/ws", env.addr)
        .into_client_request()
        .expect("构造子协议握手请求失败");
    request.headers_mut().insert(
        "sec-websocket-protocol",
        HeaderValue::from_str(&format!("bearer.{}", env.token)).expect("token 可作为合法头部值"),
    );
    let (mut ws, resp) = tokio_tungstenite::connect_async(request)
        .await
        .expect("子协议鉴权握手应成功");
    // 服务端必须回显子协议，否则浏览器会拒绝握手（从响应头读取所选协议）
    let echoed = resp
        .headers()
        .get("sec-websocket-protocol")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    assert_eq!(
        echoed,
        Some(format!("bearer.{}", env.token)),
        "服务端应回显客户端子协议"
    );
    let welcome = recv_text(&mut ws, "欢迎").await;
    let v: serde_json::Value = serde_json::from_str(&welcome).expect("欢迎消息 JSON 解析失败");
    assert_eq!(v["type"], "system");
    ws.close(None).await.ok();
}

#[tokio::test]
async fn ws_reject_unauthenticated_and_blacklisted() {
    let env = setup().await;

    // 1. 无 token → 401
    let status = connect_expect_status(env.addr, "").await;
    assert_eq!(status, 401, "无 token 应被拒绝");

    // 2. 无效（伪造）token → 401
    let status = connect_expect_status(env.addr, "invalid.jwt.token").await;
    assert_eq!(status, 401, "无效 token 应被拒绝");

    // 2b. b418：**合法** token 但只放在 query 参数（旧兼容面）也必须 401 ——
    //     否则"已移除"只是注释里的一句话，泄露进访问日志的那条路仍然通。
    let query_url = format!("ws://{}/ws?token={}", env.addr, env.token);
    match tokio_tungstenite::connect_async(query_url).await {
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => assert_eq!(
            resp.status().as_u16(),
            401,
            "query 参数鉴权已移除（token 不得出现在 URL），必须 401"
        ),
        Ok(_) => panic!("query 参数 token 握手不得成功：旧兼容面仍在生效"),
        Err(e) => panic!("期望收到 HTTP 401，实际为其他错误: {e}"),
    }

    // 3. 合法 token 但已登出（加入黑名单）→ 401（C7-3）
    let hash = crate::utils::crypto::token_hash(&env.token);
    let key = format!("blacklist:{hash}");
    {
        let mut conn = env.redis.clone();
        redis::cmd("SET")
            .arg(&key)
            .arg("1")
            .query_async::<()>(&mut conn)
            .await
            .expect("写入黑名单失败");
    }
    let status = connect_expect_status(env.addr, &env.token).await;
    assert_eq!(status, 401, "黑名单 token 应被拒绝");
    // 清理黑名单，避免影响其它并行测试（此测试独占 Redis DB，其实不必要，但保持整洁）
    {
        let mut conn = env.redis.clone();
        let _: Option<()> = redis::cmd("DEL")
            .arg(&key)
            .query_async(&mut conn)
            .await
            .ok();
    }
}

#[tokio::test]
async fn ws_connection_limit_enforced_and_reset_on_close() {
    // C7-2：每用户最多 20 个并发连接；超限的 21 个返回 429；关闭后计数归零。
    let env = setup().await;
    let mut conns: Vec<WsStream> = Vec::new();

    // 前 20 个连接全部成功
    for i in 0..20 {
        let mut ws = connect(env.addr, &env.token).await;
        let _ = recv_text(&mut ws, &format!("连接{i}欢迎前缀")).await;
        conns.push(ws);
    }

    // 确认 Redis 计数为 20
    let count: i64 = {
        let mut conn = env.redis.clone();
        redis::cmd("GET")
            .arg(format!("ws_conn:{}", env.user_id))
            .query_async::<Option<i64>>(&mut conn)
            .await
            .expect("读取连接计数失败")
            .unwrap_or(0)
    };
    assert_eq!(count, 20, "20 个活跃连接时计数应为 20");

    // 第 21 个 → 429
    let status = connect_expect_status(env.addr, &env.token).await;
    assert_eq!(status, 429, "超过每用户最大连接数应被拒绝");

    // 关闭所有连接后，计数应回到 0
    drop(conns);
    sleep(Duration::from_millis(800)).await; // 等服务端 handle_ws 退出并 DECR
    {
        let mut conn = env.redis.clone();
        let remaining: i64 = redis::cmd("GET")
            .arg(format!("ws_conn:{}", env.user_id))
            .query_async::<Option<i64>>(&mut conn)
            .await
            .expect("读取连接计数失败")
            .unwrap_or(0);
        assert_eq!(remaining, 0, "全部连接关闭后计数应归零，实际: {remaining}");
    }
}

// ==================== b100：公告实时推送 / 会话到期 ====================

/// 签发一份「主体是 admin、租户指定」的合成令牌（与 platform_guard 测试同口径）。
fn token_with_tid(env: &WsEnv, user_id: &str, tid: i64) -> String {
    let (token, _claims) = crate::jwt::JwtUtils::generate_token(
        user_id,
        "tenant-admin",
        &env.state.config.jwt,
        0,
        tid,
    )
    .expect("签发合成租户令牌失败");
    token
}

/// 签发一份 1 秒后过期的令牌（用于会话到期断开的分支）。
fn short_lived_token(env: &WsEnv, ttl_secs: i64) -> String {
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
    let now = chrono::Utc::now().timestamp();
    let claims = crate::jwt::Claims {
        sub: "1".to_string(),
        username: "admin".to_string(),
        exp: usize::try_from(now + ttl_secs).expect("时间戳应可转 usize"),
        iat: usize::try_from(now).expect("时间戳应可转 usize"),
        iss: env.state.config.jwt.issuer.clone(),
        aud: env.state.config.jwt.audience.clone(),
        jti: uuid::Uuid::new_v4().to_string(),
        pwd_ver: 0,
        pat_scopes: None,
        tid: 0,
    };
    let mut header = Header::new(Algorithm::HS256);
    header.typ = Some("JWT".to_string());
    encode(
        &header,
        &claims,
        &EncodingKey::from_secret(env.state.config.jwt.secret.as_bytes()),
    )
    .expect("签发短期令牌失败")
}

/// 断言在窗口内**收不到**任何帧（用于"另一租户不得收到"的负向判据）。
async fn expect_no_frame(ws: &mut WsStream, label: &str) {
    match timeout(Duration::from_millis(300), ws.next()).await {
        Err(_) => {}
        Ok(other) => panic!("{label}: 不应收到消息，实际 {other:?}"),
    }
}

#[tokio::test]
async fn ws_broadcast_to_tenant_is_scoped() {
    let env = setup().await;
    // admin = 平台租户 0；另一连接 = 租户 42
    let mut admin = connect(env.addr, &env.token).await;
    let _ = recv_text(&mut admin, "admin 欢迎").await;
    let tenant_token = token_with_tid(&env, "2", 42);
    let mut tenant = connect(env.addr, &tenant_token).await;
    let _ = recv_text(&mut tenant, "租户欢迎").await;

    // 租户 42 的公告：只有租户 42 收到
    let delivered = env.state.broadcast_to_tenant(
        42,
        "notice",
        serde_json::json!({ "action": "published", "noticeId": 7 }),
    );
    assert_eq!(delivered, 1, "应只投递到租户 42 的 1 条连接");
    let text = recv_text(&mut tenant, "租户公告").await;
    let v: serde_json::Value = serde_json::from_str(&text).expect("租户公告 JSON 解析失败");
    assert_eq!(v["type"], "notice");
    assert_eq!(v["data"]["noticeId"], 7);
    expect_no_frame(&mut admin, "平台连接不得收到租户公告").await;

    // 平台公告（tid=0）：只有平台连接收到
    let delivered = env.state.broadcast_to_tenant(
        0,
        "notice",
        serde_json::json!({ "action": "published", "noticeId": 8 }),
    );
    assert_eq!(delivered, 1, "应只投递到平台租户的 1 条连接");
    let text = recv_text(&mut admin, "平台公告").await;
    let v: serde_json::Value = serde_json::from_str(&text).expect("平台公告 JSON 解析失败");
    assert_eq!(v["data"]["noticeId"], 8);
    expect_no_frame(&mut tenant, "租户连接不得收到平台公告").await;

    admin.close(None).await.ok();
    tenant.close(None).await.ok();
}

#[tokio::test]
async fn ws_notice_publish_edit_close_delete_reaches_tenant_only() {
    use crate::service::sys_notice_service::{NoticeAddDto, NoticeEditDto};

    let env = setup().await;
    let mut admin = connect(env.addr, &env.token).await;
    let _ = recv_text(&mut admin, "admin 欢迎").await;
    let tenant_token = token_with_tid(&env, "2", 42);
    let mut tenant = connect(env.addr, &tenant_token).await;
    let _ = recv_text(&mut tenant, "租户欢迎").await;

    // 1) 租户 42 发布公告 → 只推同租户
    let model = env
        .state
        .notice_service
        .add_notice(
            NoticeAddDto {
                notice_title: "维护通知".to_string(),
                notice_type: "1".to_string(),
                notice_content: Some("<p>今晚维护</p>".to_string()),
                status: Some("0".to_string()),
                remark: None,
                notify_email: false,
            },
            "tenant-admin",
            42,
            Some(&env.state),
        )
        .await
        .expect("新增公告应成功");

    let text = recv_text(&mut tenant, "公告发布").await;
    let v: serde_json::Value = serde_json::from_str(&text).expect("公告发布 JSON 解析失败");
    assert_eq!(v["type"], "notice");
    assert_eq!(v["data"]["action"], "published");
    assert_eq!(v["data"]["noticeId"], model.notice_id);
    assert_eq!(v["data"]["title"], "维护通知");
    expect_no_frame(&mut admin, "平台连接不得收到租户公告发布").await;

    // 2) 下架（0 → 1）→ action=closed
    env.state
        .notice_service
        .edit_notice(
            NoticeEditDto {
                notice_id: model.notice_id,
                notice_title: "维护通知".to_string(),
                notice_type: "1".to_string(),
                notice_content: Some("<p>今晚维护</p>".to_string()),
                status: Some("1".to_string()),
                remark: None,
            },
            "tenant-admin",
            42,
            Some(&env.state),
        )
        .await
        .expect("下架公告应成功");
    let text = recv_text(&mut tenant, "公告下架").await;
    let v: serde_json::Value = serde_json::from_str(&text).expect("公告下架 JSON 解析失败");
    assert_eq!(v["data"]["action"], "closed");

    // 3) 已下架再编辑（仍是 1）→ 用户看不见，不得再推
    env.state
        .notice_service
        .edit_notice(
            NoticeEditDto {
                notice_id: model.notice_id,
                notice_title: "维护通知（改）".to_string(),
                notice_type: "1".to_string(),
                notice_content: Some("changed".to_string()),
                status: Some("1".to_string()),
                remark: None,
            },
            "tenant-admin",
            42,
            Some(&env.state),
        )
        .await
        .expect("编辑已下架公告应成功");
    expect_no_frame(&mut tenant, "未发布公告编辑不得推送").await;

    // 4) 重新发布（1 → 0）→ action=published（新的可见事实）
    env.state
        .notice_service
        .edit_notice(
            NoticeEditDto {
                notice_id: model.notice_id,
                notice_title: "维护通知（改）".to_string(),
                notice_type: "1".to_string(),
                notice_content: Some("changed".to_string()),
                status: Some("0".to_string()),
                remark: None,
            },
            "tenant-admin",
            42,
            Some(&env.state),
        )
        .await
        .expect("重新发布应成功");
    let text = recv_text(&mut tenant, "公告重新发布").await;
    let v: serde_json::Value = serde_json::from_str(&text).expect("公告重新发布 JSON 解析失败");
    assert_eq!(v["data"]["action"], "published");

    // 5) 删除 → action=deleted
    env.state
        .notice_service
        .delete_notice(vec![model.notice_id], "tenant-admin", 42, Some(&env.state))
        .await
        .expect("删除公告应成功");
    let text = recv_text(&mut tenant, "公告删除").await;
    let v: serde_json::Value = serde_json::from_str(&text).expect("公告删除 JSON 解析失败");
    assert_eq!(v["data"]["action"], "deleted");
    expect_no_frame(&mut admin, "平台连接不得收到租户公告删除").await;

    admin.close(None).await.ok();
    tenant.close(None).await.ok();
}

#[tokio::test]
async fn ws_session_expires_and_closes() {
    let env = setup().await;
    let token = short_lived_token(&env, 1);
    let mut ws = connect(env.addr, &token).await;
    let _welcome = recv_text(&mut ws, "欢迎").await;

    // 到期后：先收到 system/sessionExpired，再收到 Close（5s 内）
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut saw_expired = false;
    loop {
        let frame = timeout(
            deadline.saturating_duration_since(tokio::time::Instant::now()),
            ws.next(),
        )
        .await
        .expect("会话到期后 5s 内应收到消息/关闭帧")
        .expect("连接不应在发送到期通知前消失")
        .expect("读取帧失败");
        match frame {
            WsFrame::Text(text) => {
                let v: serde_json::Value =
                    serde_json::from_str(&text).expect("到期通知 JSON 解析失败");
                if v["data"]["kind"] == "sessionExpired" {
                    assert_eq!(v["type"], "system");
                    saw_expired = true;
                }
            }
            WsFrame::Close(_) => break,
            _ => {}
        }
    }
    assert!(
        saw_expired,
        "关闭前必须先告知 sessionExpired（可归因，不是静默掉线）"
    );
}
