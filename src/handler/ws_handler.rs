//! WebSocket 实时通知 Handler
//!
//! 设计要点：
//! - 鉴权 token 优先通过 `Sec-WebSocket-Protocol` 子协议头传递（避免出现在 URL/日志中）
//! - 兼容旧前端：仍支持 `?token=xxx` query 参数（fallback）
//! - 全局广播通道：AppState 中的 `ws_broadcast` 维护所有活跃连接
//! - 消息类型：notice(通知公告)、operLog(操作日志)、system(系统消息)
//! - 心跳机制：服务端每 30s 发送 ping，客户端回复 pong；90s 无响应则断开（C7-1）
//! - 连接限制：每用户最多 20 个并发 WS 连接，防止 DoS（C7-2）
//! - 黑名单校验：JWT 验证后检查 Redis 黑名单，已登出 token 拒绝连接（C7-3）
//! - Close 帧：断开前发送 Close 帧，符合 RFC 6455 规范（C7-4）

use std::sync::Arc;
use std::time::Duration;

use axum::extract::ws::{Message, WebSocket};
use axum::extract::{Query, State, WebSocketUpgrade};
use axum::http::HeaderMap;
use axum::response::Response;
use futures::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
// b155 项 3：广播订阅的三态裁决需要 `broadcast::error::RecvError`，故把该模块显式引进来
// （原先本文件只经 `state.ws_broadcast` 间接使用它，错误类型从未出现在任何签名上——
// 那正是"错误从未被处理"的原因）。
use tokio::sync::{broadcast, mpsc};
use tracing::{info, warn};

use crate::jwt::JwtUtils;
use crate::state::AppState;

/// 每用户最大并发 WebSocket 连接数
///
/// 设计权衡（P4 修复：5 → 20）：
/// - 5 过小：真实用户打开 6+ 标签页后实时通知即失效，且 E2E 多次登录/登出时
///   若某连接因网络抖动未及时 DECR，计数易被陈旧值顶到上限，导致后续握手全部 429。
/// - 20 足够容纳常规多标签页使用，同时仍可防止单用户（如被盗 token）建立海量连接。
/// - 配合 ws_conn:* 启动时重置（reset_ws_conn_counts），杜绝陈旧计数长期残留。
const MAX_WS_CONN_PER_USER: u32 = 20;

/// 心跳间隔（秒）
const HEARTBEAT_INTERVAL_SECS: u64 = 30;

/// 心跳超时（秒）：连续 3 次心跳无 pong 响应则断开
const HEARTBEAT_TIMEOUT_SECS: u64 = 90;

#[derive(Debug, Deserialize)]
pub struct WsAuthQuery {
    /// JWT token（query 参数鉴权，兼容旧前端，不推荐）
    ///
    /// 安全提示：token 出现在 URL 中会被记录到访问日志、浏览器历史、Referer 头。
    /// 推荐前端改用 `Sec-WebSocket-Protocol` 子协议头传递 token（见下方 headers 参数）。
    pub token: Option<String>,
}

/// WebSocket 推送消息体
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WsMessage {
    /// 消息类型：notice / operLog / system / pong / ping
    pub r#type: String,
    /// 消息内容（JSON）
    pub data: serde_json::Value,
    /// 时间戳（毫秒）
    pub timestamp: i64,
}

impl WsMessage {
    pub fn new(msg_type: &str, data: serde_json::Value) -> Self {
        Self {
            r#type: msg_type.to_string(),
            data,
            timestamp: chrono::Utc::now().timestamp_millis(),
        }
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "{}".to_string())
    }
}

/// 从 `Sec-WebSocket-Protocol` 头部提取 token
///
/// 前端使用方式：`new WebSocket(url, ['bearer.<jwt>'])`，
/// 浏览器会在握手请求中带上 `Sec-WebSocket-Protocol: bearer.<jwt>` 头。
/// 服务端必须回显相同的子协议，否则浏览器会拒绝握手。
fn extract_token_from_protocol(headers: &HeaderMap) -> Option<String> {
    headers
        .get("sec-websocket-protocol")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            // 协议头格式：`bearer.<jwt>` 或多个逗号分隔
            s.split(',')
                .map(|p| p.trim())
                .find_map(|p| p.strip_prefix("bearer.").map(|t| t.to_string()))
        })
}

/// 检查 token 是否在黑名单中（fail-closed：存储异常时拒绝连接）
///
/// 复用 auth_middleware 的黑名单机制：登出时将 token_hash 加入 `blacklist:{token_hash}` key
async fn is_token_blacklisted(
    state: &AppState,
    token: &str,
) -> Result<bool, axum::http::StatusCode> {
    let token_hash = crate::utils::crypto::token_hash(token);
    let blacklist_key = format!("blacklist:{}", token_hash);
    let is_blacklisted = state.store.get(&blacklist_key).await.map_err(|e| {
        tracing::error!(error = %e, "WebSocket 黑名单查询失败（fail-closed 拒绝连接）");
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    })?;
    Ok(is_blacklisted.is_some())
}

/// 原子化增加用户 WS 连接计数，返回当前连接数
///
/// 使用 `store.incr_with_ttl`（INCR + 首次自增时设置 TTL 的原子语义），
/// 支持多实例部署；若返回值 > MAX_WS_CONN_PER_USER，调用方需 DECR 回滚并拒绝连接
async fn incr_ws_conn_count(state: &AppState, user_id: i64) -> Result<u32, axum::http::StatusCode> {
    let key = format!("ws_conn:{}", user_id);
    // TTL 24h：进程崩溃后 key 无 TTL 永久驻留的防护（与原 Lua INCR+首次 EXPIRE 等价）
    const WS_CONN_TTL_SECS: u64 = 86400;
    let count = state
        .store
        .incr_with_ttl(&key, WS_CONN_TTL_SECS)
        .await
        .map_err(|e| {
            tracing::error!(user_id = user_id, error = %e, "WebSocket 连接计数 INCR 失败（fail-closed 拒绝连接）");
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        })?;
    Ok(count as u32)
}

/// 减少用户 WS 连接计数（best-effort：失败仅忽略，TTL 兜底防残留）
///
/// P2 修复: 原实现 DECR + GET + 条件 DEL 共 3 次 RTT 且非原子，并发关闭时存在竞态
/// （DECR 后 GET 可能读到对方 DECR 后的值，误判 count<=0 而 DEL key）。
/// 改经 `store.decr` 单次原子执行 DECR → 判断 ≤0 → DEL（Lua 语义封进实现层，无竞态）。
async fn decr_ws_conn_count(state: &AppState, user_id: i64) {
    let key = format!("ws_conn:{}", user_id);
    // best-effort：递减失败不阻断关闭流程，计数留待 24h TTL 自然过期。
    // 高频关闭路径故用 debug 级（失败不改变业务结果，仅影响在线数展示精度）。
    if let Err(e) = state.store.decr(&key).await {
        tracing::debug!(key = %key, error = %e, "WS 连接计数递减失败，将依赖 TTL 自然过期")
    }
}

/// 重置所有用户的 WebSocket 连接计数（服务启动时调用）
///
/// 问题（P4 修复）：`ws_conn:{user_id}` 计数器在以下场景会残留陈旧值：
/// - 服务重启：重启前建立的连接全部消失，但 DECR 的 spawn 任务在 runtime 关闭时可能未执行；
/// - 进程异常退出（kill -9 / panic）：RAII Drop 中的 spawn DECR 永远无法运行；
/// - 网络闪断：服务端需等心跳超时（90s）才 DECR，期间新连接可能顶到上限。
///
/// 陈旧计数会导致该用户后续所有 WS 握手返回 429（"超过每用户最大连接数"），
/// 使实时通知静默失效——这是 E2E 中反复出现的 `ws://.../ws ... 429` 控制台错误根因。
///
/// 服务启动时所有历史连接必然已失效，重置计数是安全且正确的做法：
/// SCAN 匹配 `ws_conn:*` 后 DEL（**不截断**全量扫描——残留会让对应用户 WS 握手恒 429）。
/// 失败仅记日志不阻断启动（计数留待 24h TTL 自然过期）。
pub async fn reset_ws_conn_counts(state: &AppState) {
    let keys = match state.store.scan("ws_conn:*", None).await {
        Ok(keys) => keys,
        Err(e) => {
            tracing::warn!("WebSocket 连接计数重置失败（SCAN 异常，忽略）: {}", e);
            return;
        }
    };
    if keys.is_empty() {
        return;
    }
    // best-effort：批量 DEL 失败仅告警（未删键留待 TTL 自然过期）
    if let Err(e) = state.store.del(&keys).await {
        tracing::warn!(
            "WebSocket 连接计数重置失败（批量 DEL {} 个）: {}",
            keys.len(),
            e
        );
    }
    tracing::info!("已重置 {} 个 WebSocket 连接计数（服务启动）", keys.len());
}

/// RAII 守卫：确保 WebSocket 连接计数在任何情况下（包括 Future 被取消/drop）都能 DECR
///
/// P2 修复：原实现在 handle_ws 末尾调用 decr_ws_conn_count，但当 Future 被外部
/// 取消（drop）时，await 点之后的代码不会执行，导致连接计数泄漏。使用 RAII 模式
/// 在 Drop 中 spawn 异步任务执行 DECR，确保计数最终归零。
struct WsConnGuard {
    state: Arc<AppState>,
    user_id: i64,
    armed: bool,
}

impl WsConnGuard {
    fn new(state: Arc<AppState>, user_id: i64) -> Self {
        Self {
            state,
            user_id,
            armed: true,
        }
    }

    /// 主动解除（正常关闭时调用，避免 Drop 中重复 DECR）
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for WsConnGuard {
    fn drop(&mut self) {
        if self.armed {
            let state = self.state.clone();
            let user_id = self.user_id;
            // Drop 不能 await，spawn 异步任务执行 DECR（走统一范式：超时 + panic 隔离 + 失败计数）
            // 计数漏减会让"在线连接数"长期偏高，因此结局必须可观测
            crate::common::background::spawn_tracked(
                "ws_conn_decr",
                crate::common::background::LIGHT_DB_BUDGET,
                Some(crate::observability::metrics::MetricsRegistry::global()),
                async move {
                    decr_ws_conn_count(&state, user_id).await;
                },
            );
        }
    }
}

/// GET /ws 或 /ws?token=xxx
/// WebSocket 升级握手
///
/// 鉴权流程（优先级从高到低）：
/// 1. 从 `Sec-WebSocket-Protocol` 头提取 `bearer.<jwt>` 形式的 token（推荐）
/// 2. 从 query 参数提取 token（兼容旧前端）
/// 3. JwtUtils::verify_token 验证签名和过期时间
/// 4. Redis 黑名单校验（C7-3：已登出 token 拒绝连接）
/// 5. 连接数限制校验（C7-2：每用户最多 5 个并发连接）
/// 6. 验证通过则升级为 WebSocket，订阅全局广播
#[utoipa::path(
    get,
    path = "/ws",
    responses(
        (status = 101, description = "WebSocket 升级成功（实时通知推送）"),
        (status = 401, description = "token 缺失/无效或已登出（黑名单）"),
        (status = 429, description = "超过每用户最大并发连接数"),
        (status = 503, description = "Redis 不可用（fail-closed 拒绝连接）"),
    ),
    security(()),
    tag = "ws"
)]
pub async fn ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<WsAuthQuery>,
) -> Result<Response, axum::http::StatusCode> {
    // 优先从 Sec-WebSocket-Protocol 头提取 token
    let token = extract_token_from_protocol(&headers)
        .or(query.token)
        .ok_or(axum::http::StatusCode::UNAUTHORIZED)?;

    // 鉴权：验证 JWT 签名 + 过期时间
    let claims = JwtUtils::verify_token(&token, &state.config.jwt)
        .map_err(|_| axum::http::StatusCode::UNAUTHORIZED)?;

    // C7-3：Redis 黑名单校验（fail-closed）
    if is_token_blacklisted(&state, &token).await? {
        warn!(user_id = %claims.sub, "WebSocket 拒绝连接：token 已登出（黑名单）");
        return Err(axum::http::StatusCode::UNAUTHORIZED);
    }

    // P2 修复: JWT sub 解析失败时拒绝连接，而非回退 user_id=0（可能导致越权/计数错乱）
    let user_id: i64 = claims.sub.parse().map_err(|_| {
        warn!(sub = %claims.sub, "WebSocket 拒绝连接：JWT sub 不是有效数字");
        axum::http::StatusCode::UNAUTHORIZED
    })?;
    let user_name = claims.username.clone();

    // C7-2：连接数限制（每用户最多 MAX_WS_CONN_PER_USER 个并发连接）
    let conn_count = incr_ws_conn_count(&state, user_id).await?;
    if conn_count > MAX_WS_CONN_PER_USER {
        // 超限：回滚 INCR 并拒绝连接
        decr_ws_conn_count(&state, user_id).await;
        warn!(
            user_id = user_id,
            count = conn_count,
            "WebSocket 拒绝连接：超过每用户最大连接数"
        );
        return Err(axum::http::StatusCode::TOO_MANY_REQUESTS);
    }

    // b100：握手 JWT 的租户与到期时刻进入会话生命周期
    // - tenant_id：公告类推送按租户过滤（平台操作者 tid=0 与租户用户互不越界）
    // - exp：连接存活不得超过令牌有效期（此前握手只验一次，过期后连接仍会继续
    //   接收 forceLogout / taskProgress 等定向消息）
    let tenant_id = claims.tid;
    let token_exp = i64::try_from(claims.exp).unwrap_or(i64::MAX);

    info!(user_id = user_id, user_name = %user_name, conn_count = conn_count, tenant_id, "WebSocket 连接建立");

    // 若客户端通过 Sec-WebSocket-Protocol 发起握手，需回显子协议以满足浏览器要求
    let protocols = headers
        .get("sec-websocket-protocol")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            // 取第一个 protocol 作为回显（浏览器要求服务端必须从客户端提供的列表中选一个）
            s.split(',').next().map(|p| p.trim().to_string())
        });

    let upgrade = match protocols {
        Some(p) => ws.protocols([p]),
        None => ws,
    };

    Ok(upgrade.on_upgrade(move |socket| {
        handle_ws(socket, state, user_id, user_name, tenant_id, token_exp)
    }))
}

/// 处理单个 WebSocket 连接
///
/// 安全设计：
/// - C7-1 心跳超时：90 秒无 pong 响应则主动断开（3 次心跳周期）
/// - C7-4 Close 帧：断开前发送 Close 帧，符合 RFC 6455
/// - b100 会话到期：连接存活不得超过握手 JWT 的 `exp`，到点通知并断开
/// - 连接计数：函数退出时自动 DECR（使用 RAII 模式确保执行）
async fn handle_ws(
    socket: WebSocket,
    state: Arc<AppState>,
    user_id: i64,
    user_name: String,
    tenant_id: i64,
    token_exp: i64,
) {
    // P2 修复: RAII 守卫确保连接计数在任何退出路径（包括 Future 被 drop）都能 DECR
    let mut conn_guard = WsConnGuard::new(state.clone(), user_id);

    let (mut sender, mut receiver) = socket.split();
    // 全局广播订阅（公开消息：公告、通知等）
    let mut rx = state.ws_broadcast.subscribe();
    // 用户定向消息通道（P0-2 越权广播修复）：forceLogout / taskProgress 等
    // 含用户身份/会话信息的消息经此通道仅投递到目标用户，杜绝跨用户泄漏。
    let (user_tx, mut user_rx) = mpsc::unbounded_channel::<WsMessage>();
    // 注册到定向投递注册表（clone 一份进注册表，本地保留原件用于关闭时注销）
    state.register_ws_user(user_id, tenant_id, user_tx.clone());
    // RAII：确保任何退出路径（包括 Future 被 drop/panic）都能从注册表注销，避免悬挂发送端
    let _user_channel_guard = WsUserChannelGuard::new(state.clone(), user_id, user_tx.clone());

    // 发送连接成功消息（P3 修复: 改用 tr!() 宏，遵循项目 i18n 规范）
    // kind 是稳定契约（b100）：前端按它识别"连接成功"，不再比较本地化文案
    // （旧做法在语言/文案漂移时会把它当普通系统消息塞进通知中心）。
    let welcome = WsMessage::new(
        "system",
        serde_json::json!({
            "kind": "connected",
            "message": crate::tr!("websocket.connected"),
            "userId": user_id,
            "userName": user_name
        }),
    );
    let _ = sender.send(Message::Text(welcome.to_json().into())).await;

    // C7-1：心跳定时器 + 超时检测
    let mut heartbeat = tokio::time::interval(Duration::from_secs(HEARTBEAT_INTERVAL_SECS));
    heartbeat.tick().await; // 立即触发一次（跳过）

    // C7-1：超时检测定时器 — 每 30 秒检查一次客户端是否活跃
    // 用 interval 而非 sleep_until，确保即使广播消息频繁也能定期检测
    let mut timeout_check = tokio::time::interval(Duration::from_secs(HEARTBEAT_INTERVAL_SECS));
    timeout_check.tick().await; // 跳过首次立即触发

    // b100：会话到期定时器（与心跳分开，保证"到点即断"而不是"下一拍才断"）
    let expiry = tokio::time::sleep(session_expiry_delay(
        chrono::Utc::now().timestamp(),
        token_exp,
    ));
    tokio::pin!(expiry);

    // 记录最后一次收到客户端消息的时间（用于超时检测）
    let mut last_msg_time = tokio::time::Instant::now();
    let heartbeat_timeout = Duration::from_secs(HEARTBEAT_TIMEOUT_SECS);

    loop {
        tokio::select! {
            // 接收全局广播消息并转发给客户端（公开消息）
            //
            // b155 项 3：原先写 `Ok(msg) = rx.recv()` —— select! 的**模式不匹配会把这一分支
            // 永久禁用且不报错**，于是 `Err(Lagged)`（客户端消费不过来，环形缓冲溢出）或
            // `Err(Closed)`（所有 Sender 已 drop）发生时，这条连接继续心跳、继续收定向消息、
            // 客户端也看不到任何异常，而广播面**从此永久静默**。改成绑定完整 `Result` 并交
            // 给 `broadcast_recv_step` 裁决：落后 ⇒ 留痕继续，通道关闭 ⇒ 终止。
            res = rx.recv() => {
                let step = broadcast_recv_step(res);
                if step.close {
                    info!(user_id = user_id, "WebSocket 广播通道已关闭，结束连接");
                    break;
                }
                if step.dropped > 0 {
                    warn!(
                        user_id = user_id,
                        dropped = step.dropped,
                        "WebSocket 广播订阅落后（客户端消费不过来），已错过若干帧并保持连接；\
                         客户端下一次显式取数会补齐现状"
                    );
                }
                if let Some(msg) = step.frame {
                    let text = msg.to_json();
                    if sender.send(Message::Text(text.into())).await.is_err() {
                        break;
                    }
                }
            }
            // 会话到期：先告知客户端原因，再断开（客户端据此提示重新登录）
            _ = &mut expiry => {
                warn!(user_id = user_id, "WebSocket 会话到期，主动断开");
                let expired = WsMessage::new(
                    "system",
                    serde_json::json!({
                        "kind": "sessionExpired",
                        "message": crate::tr!("websocket.sessionExpired")
                    }),
                );
                let _ = sender.send(Message::Text(expired.to_json().into())).await;
                let _ = sender.send(Message::Close(None)).await;
                break;
            }
            // 接收用户定向消息并转发给客户端（P0-2：forceLogout / taskProgress 等）
            Some(msg) = user_rx.recv() => {
                let text = msg.to_json();
                if sender.send(Message::Text(text.into())).await.is_err() {
                    break;
                }
            }
            // 接收客户端消息（ping/pong/业务消息）
            // P4 修复: 原 `Some(Ok(msg))` 模式无法匹配客户端断连（receiver.next() 返回
            // None/TCP EOF）或协议错误（Some(Err)），导致服务端循环一直空转直至心跳超时，
            // 连接计数与广播订阅得不到及时释放。改为绑定完整 Option 结果，任何终止态都 break。
            msg = receiver.next() => {
                // None（客户端关闭 TCP）或 Some(Err)（协议错误）→ 连接终结，立即关闭
                let msg = match msg {
                    Some(Ok(m)) => m,
                    _ => break,
                };
                last_msg_time = tokio::time::Instant::now(); // 更新最后活跃时间
                match msg {
                    Message::Text(text) => {
                        // 客户端发送 ping，回复 pong
                        if text.as_str() == "ping" {
                            let pong = WsMessage::new("pong", serde_json::json!({"time": chrono::Utc::now().timestamp_millis()}));
                            let _ = sender.send(Message::Text(pong.to_json().into())).await;
                        }
                    }
                    Message::Pong(_) => {
                        // 浏览器原生 Pong 帧（对应服务端 Ping 帧），更新 last_msg_time
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
            // C7-1：心跳超时检测 — 每 30 秒检查，90 秒无客户端响应则断开
            _ = timeout_check.tick() => {
                let elapsed = last_msg_time.elapsed();
                if elapsed >= heartbeat_timeout {
                    warn!(user_id = user_id, elapsed_secs = elapsed.as_secs(), "WebSocket 心跳超时，主动断开");
                    // C7-4：发送 Close 帧后断开
                    let _ = sender.send(Message::Close(None)).await;
                    break;
                }
            }
            // 心跳：每 30 秒发送一次 ping
            _ = heartbeat.tick() => {
                let ping = WsMessage::new("ping", serde_json::json!({"time": chrono::Utc::now().timestamp_millis()}));
                if sender.send(Message::Text(ping.to_json().into())).await.is_err() {
                    break;
                }
            }
        }
    }

    // C7-4：连接关闭前发送 Close 帧（RFC 6455 规范）
    // 注：sender 可能已关闭，忽略错误
    let _ = sender.send(Message::Close(None)).await;

    // C7-2：减少连接计数（best-effort）
    // P2 修复: 先 disarm 守卫，再手动 DECR，避免 Drop 中重复 spawn
    conn_guard.disarm();
    decr_ws_conn_count(&state, user_id).await;

    info!(user_id = user_id, "WebSocket 连接关闭");
}

/// RAII 守卫：确保 WebSocket 用户定向通道在任何退出路径都能从注册表注销
///
/// 与 WsConnGuard 同理：Future 被外部取消（drop）时，await 点之后的代码不会执行，
/// 若仅靠 handle_ws 末尾手动注销，会留下悬挂的 mpsc 发送端导致定向消息堆积。
struct WsUserChannelGuard {
    state: Arc<AppState>,
    user_id: i64,
    tx: mpsc::UnboundedSender<WsMessage>,
}

impl WsUserChannelGuard {
    fn new(state: Arc<AppState>, user_id: i64, tx: mpsc::UnboundedSender<WsMessage>) -> Self {
        Self { state, user_id, tx }
    }
}

impl Drop for WsUserChannelGuard {
    fn drop(&mut self) {
        self.state.unregister_ws_user(self.user_id, &self.tx);
    }
}

/// 向所有连接的客户端广播消息（供其他模块调用）
pub fn broadcast(state: &AppState, msg_type: &str, data: serde_json::Value) {
    let msg = WsMessage::new(msg_type, data);
    let _ = state.ws_broadcast.send(msg);
}

/// 会话到期还剩多久（秒）；已过期返回 0（立即断开）
///
/// 单独成纯函数：`handle_ws` 的到期分支由集成测试用 1 秒有效期的 token 真跑，
/// 这里只钉边界（恰好到期 / 已过期 / 超远未来不得溢出）。
fn session_expiry_delay(now_secs: i64, exp_secs: i64) -> Duration {
    if exp_secs <= now_secs {
        Duration::ZERO
    } else {
        Duration::from_secs(u64::try_from(exp_secs - now_secs).unwrap_or(u64::MAX))
    }
}

/// 广播订阅这一拍该做什么（b155 项 3）。
///
/// 三个字段都是**结论**，不是过程量：`frame` 是要写给客户端的帧，`close` 是这条连接
/// 还要不要继续跑，`dropped` 是落后期间永久错过的帧数（必须进 WARN，丢了就没法归因）。
/// 之所以把裁决抽出来：`tokio::select!` 的分支模式**不匹配会把该分支永久禁用而不报错**，
/// 于是原先的 `Ok(msg) = rx.recv()` 在 `Err(Lagged)`/`Err(Closed)` 时让这条连接
/// "看起来在线、实际再也收不到任何广播"——没有日志、没有断连、前端也不会重连。
/// 裁决放在纯函数里，三种结局才各自有可证伪的用例（分支里的 `break` 是文本，
/// 而 `close` 是值）。
struct WsBroadcastStep {
    frame: Option<WsMessage>,
    close: bool,
    dropped: u64,
}

/// 把 `broadcast::Receiver::recv` 的三态折算成 [`WsBroadcastStep`]。
///
/// 取向：**落后不等于坏**。环形缓冲溢出说明客户端消费不过来（后台标签页被节流、
/// 网络抖动、任务进度风暴），连接本身是健康的，后续帧照常可达 ⇒ 断连是把可恢复的
/// 观测丢包升级成用户可见的"通知断了"。通道关闭（所有 `Sender` 已 drop ⇒ 进程正在收尾，
/// 不会再有任何广播）才是终止态。
fn broadcast_recv_step(res: Result<WsMessage, broadcast::error::RecvError>) -> WsBroadcastStep {
    match res {
        Ok(msg) => WsBroadcastStep {
            frame: Some(msg),
            close: false,
            dropped: 0,
        },
        Err(broadcast::error::RecvError::Lagged(dropped)) => WsBroadcastStep {
            frame: None,
            close: false,
            dropped,
        },
        Err(broadcast::error::RecvError::Closed) => WsBroadcastStep {
            frame: None,
            close: true,
            dropped: 0,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::{WsMessage, broadcast_recv_step, session_expiry_delay};
    use crate::common::prod_scan::{self, ProdFile, Scan};
    use std::time::Duration;
    use tokio::sync::broadcast;

    // ==================== b155 项 3：广播订阅的三态 ====================

    /// 三种结局必须**两两不同**，且 `Lagged` 与 `Closed` 的"要不要断连"必须相反。
    ///
    /// 为什么单独立这条：把"客户端消费不过来"折成"通道关闭"（同一个 `close = true`）
    /// 看起来只是保守，实际是把一次可恢复的观测丢包升级成用户可见的"通知断了 + 重连"，
    /// 而反向折叠（`Closed` 也只留痕）会让连接永远挂在一个再也不会来帧的订阅上。
    /// 断言取**产出**而不是文本（70(c)：文案改了、结论没改，判据要看不见那种"修"）。
    #[test]
    fn broadcast_recv_step_keeps_the_three_outcomes_apart() {
        let msg = WsMessage::new("system", serde_json::json!({ "kind": "x" }));
        let ok = broadcast_recv_step(Ok(msg.clone()));
        assert!(ok.frame.is_some(), "正常帧必须交出去转发");
        assert!(!ok.close, "收到帧不得结束连接");
        assert_eq!(ok.dropped, 0, "正常帧没有丢包");

        let lag = broadcast_recv_step(Err(broadcast::error::RecvError::Lagged(7)));
        assert!(lag.frame.is_none(), "落后时没有帧可发（不得凭空造一帧）");
        assert!(
            !lag.close,
            "落后是**可恢复**的观测丢包：连接健康，断连是把小故障升级成大故障"
        );
        assert_eq!(lag.dropped, 7, "丢了几帧必须原样带出来，否则 WARN 无从归因");

        let shut = broadcast_recv_step(Err(broadcast::error::RecvError::Closed));
        assert!(shut.frame.is_none());
        assert!(
            shut.close,
            "所有发送端已 drop ⇒ 这条订阅永远不会再来帧，必须终止"
        );
        assert_eq!(shut.dropped, 0);

        //   方向相反的两态不得被折叠成同一种结局（⑯(c) 的镜像：折叠即静默）
        assert_ne!(
            lag.dropped, shut.dropped,
            "Lagged 带丢包数、Closed 不带 ⇒ 两者必须可区分"
        );
        assert_ne!(
            lag.close, shut.close,
            "Lagged 保持连接、Closed 终止 ⇒ 折叠就是编造结局"
        );
    }

    /// 夹具活性：`Lagged` 与 `Closed` 在**真通道**上确实能造出来，且同一种构造下
    /// 正常容量必须回 `Ok`（对照组）。
    ///
    /// 这条不是为了测 tokio，是为了测上面那条用例的输入：如果 `Lagged(7)` 是手搓的
    /// 而真通道永远不会产生它，那三条断言判的是想象出来的形状（㉓）。
    #[tokio::test]
    async fn lagged_and_closed_are_reachable_on_real_channels() {
        //   用 `recv().await` 而不是 `try_recv()`：后者的错误类型是另一个枚举
        //   （`TryRecvError`，多一个 `Empty` 臂），拿它喂 `broadcast_recv_step` 就变成
        //   自造转换夹具；生产臂拿到的正是 `recv()` 的 `Result<_, RecvError>`（㉓）。
        //   容量 1 的通道：订阅者一帧不读，第二帧就把它挤成 Lagged
        let (tx, _) = broadcast::channel::<WsMessage>(1);
        let mut rx = tx.subscribe();
        tx.send(WsMessage::new("a", serde_json::json!({}))).unwrap();
        tx.send(WsMessage::new("b", serde_json::json!({}))).unwrap();
        let res = rx.recv().await;
        assert!(
            matches!(res, Err(broadcast::error::RecvError::Lagged(_))),
            "容量 1 + 连发两帧必须产生 Lagged（上面那条用例的输入形状在真通道上成立），实测 {}",
            outcome_tag(&res)
        );
        //   真通道的 Lagged 交进裁决函数，结局必须与手搓夹具一致（不然用例判的是想象形状）
        let lag = broadcast_recv_step(res);
        assert!(!lag.close, "真通道上的 Lagged 经裁决后仍不得断连");
        assert!(lag.frame.is_none(), "真通道上的 Lagged 不得凭空造帧");

        //   对照组：容量足够时同样的两次发送必须正常收到 —— 否则上面的 Err 是恒真的
        let (tx2, _) = broadcast::channel::<WsMessage>(8);
        let mut rx2 = tx2.subscribe();
        tx2.send(WsMessage::new("a", serde_json::json!({})))
            .unwrap();
        tx2.send(WsMessage::new("b", serde_json::json!({})))
            .unwrap();
        let got = rx2.recv().await;
        assert!(
            got.is_ok(),
            "容量 8 的正常通道不得被判成落后（对照组，⑭：闸门生效与按钮失灵不得同形）"
        );
        assert_eq!(outcome_tag(&got), "Ok", "对照组的结局标签必须如实可归因");

        //   Closed：发送端全部 drop 之后
        let (tx3, _) = broadcast::channel::<WsMessage>(4);
        let mut rx3 = tx3.subscribe();
        drop(tx3);
        let res3 = rx3.recv().await;
        assert!(
            matches!(res3, Err(broadcast::error::RecvError::Closed)),
            "发送端 drop 后必须得到 Closed（终止态在真通道上成立）"
        );
        assert!(
            broadcast_recv_step(res3).close,
            "真通道上的 Closed 经裁决后必须走终止分支"
        );
    }

    /// `{res:?}` 的另一条腿：`RecvError` 不实现 `Debug` 之外的可读形状时，
    /// 失败文案得能说出**是哪一种结局**，而不是打出一串无从归因的字节。
    fn outcome_tag(res: &Result<WsMessage, broadcast::error::RecvError>) -> &'static str {
        match res {
            Ok(_) => "Ok",
            Err(broadcast::error::RecvError::Lagged(_)) => "Err(Lagged)",
            Err(broadcast::error::RecvError::Closed) => "Err(Closed)",
        }
    }

    /// 广播接收臂的形状锁（生产码视图）。
    ///
    /// 三条腿各自对应一种坏法：
    /// ① 臂的**模式侧只接 `Ok(..)`** ⇒ select! 在 `Err` 时把这一分支永久禁用且不报错，
    ///    正是本批修掉的缺陷形状；
    /// ② 臂体绕开 `broadcast_recv_step` 自己折算 ⇒ 同一句裁决两处实现（㉘），
    ///    纯函数的用例从此管不到真链路；
    /// ③ 裁决的三个字段有任一没被消费 ⇒ 那一态被折回"什么都不做"（⑮：算了却不咬 = 没接线）。
    fn broadcast_arm_gaps(rel: &str, view: &str) -> Vec<String> {
        let mut gaps = Vec::new();
        // needle 拼接：完整的 `rx.recv()` 在本文件里同时出现在 `user_rx.recv()` 中，
        // 而判据源码自己也不能含可被反向命中的整串（㉔②）。
        let needle = concat!("rx", ".recv()");
        let mut heads: Vec<usize> = Vec::new();
        for (idx, _) in view.match_indices(needle) {
            let prev_ident = view[..idx]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
            // 前一个字符是标识符字符 ⇒ 这是 `user_rx.recv()`（mpsc 的 Option 结局，另论）
            if !prev_ident {
                heads.push(idx);
            }
        }
        if heads.is_empty() {
            gaps.push(format!(
                "{rel} 的生产码视图里找不到广播接收臂 ⇒ 采集面坏了（改名/搬文件/整段删除都会到这里），\
                 不得据此判任何结论（⑥：扫不到 ≠ 干净）"
            ));
            return gaps;
        }
        for idx in heads {
            let line_start = view[..idx].rfind('\n').map(|p| p + 1).unwrap_or(0);
            let head = &view[line_start..idx];
            if head.contains("Ok(") {
                gaps.push(format!(
                    "{rel} 的广播接收臂把模式写成 `Ok(..) = {needle}` ⇒ `Err(Lagged)`/`Err(Closed)` \
                     会被 select! **静默禁用整条分支**（连接看起来在线，广播从此永久不再到达）。改成绑定完整 \
                     `Result` 并交 `broadcast_recv_step` 裁决"
                ));
            }
        }
        let body = match prod_scan::fn_body(view, "async fn handle_ws(") {
            Some(b) => b,
            None => {
                gaps.push(format!(
                    "{rel} 取不到 `handle_ws` 的函数体 ⇒ 它被改名或整段删除，这条臂没人钉住了"
                ));
                return gaps;
            }
        };
        let squeezed = body.replace(' ', "");
        if !squeezed.contains("broadcast_recv_step(") {
            gaps.push(format!(
                "{rel} 的 `handle_ws` 里没有 `broadcast_recv_step(` 这个裁决点 ⇒ 要么臂被删，\
                 要么在原地自己折算结局（同一句规则两份实现，纯函数的用例就管不到真链路了，㉘）"
            ));
        }
        for field in ["close", "dropped", "frame"] {
            if !squeezed.contains(&format!(".{field}")) {
                gaps.push(format!(
                    "{rel} 的广播臂没有消费裁决的 `.{field}` 字段 ⇒ 那一态被折回「什么都不做」，\
                     而它的用户可见结局正是本批立案的那件事"
                ));
            }
        }
        gaps
    }

    /// 真文件必须干净，三种缺陷形状必须各自被抓（合成双向，⑥）。
    #[test]
    fn handle_ws_binds_the_whole_recv_result() {
        let f = prod_scan::prod_file("src/handler/ws_handler.rs", &Scan::default());
        prod_scan::require_volume(std::slice::from_ref(&f), 1, 200, "广播臂三态形状锁");
        let view = f.text();
        let gaps = broadcast_arm_gaps("src/handler/ws_handler.rs", &view);
        assert!(
            gaps.is_empty(),
            "广播订阅臂不合规（{} 条）：\n{}",
            gaps.len(),
            gaps.join("\n")
        );

        //   合规夹具逐行拼接（不用跨行字符串续行：反斜杠续行与 `\n` 混写过一次
        //   "unknown character escape"，形状锁的输入坏了红的是判据自己）。
        let compliant = concat!(
            "async fn handle_ws() {\n",
            "    loop {\n",
            "        tokio::select! {\n",
            "            res = rx.recv() => {\n",
            "                let step = broadcast_recv_step(res);\n",
            "                if step.close { break; }\n",
            "                if step.dropped > 0 { warn!(dropped = step.dropped); }\n",
            "                if let Some(m) = step.frame { send(m).await; }\n",
            "            }\n",
            "            Some(msg) = user_rx.recv() => { send(msg).await; }\n",
            "            _ = expiry => { break; }\n",
            "        }\n",
            "    }\n",
            "}\n",
        );
        assert!(
            broadcast_arm_gaps("synth_ok.rs", compliant).is_empty(),
            "合规形状不得被报（否则每轮必红、结局是被放宽，⑯(c)）"
        );

        //   ① 缺陷：模式侧只接 Ok（本批修掉的正是这一形状）
        let swallowed = compliant.replace("res = rx.recv()", "Ok(msg) = rx.recv()");
        let g1 = broadcast_arm_gaps("synth_1.rs", &swallowed);
        assert_eq!(
            g1.len(),
            1,
            "`Ok(..) = rx.recv()` 必须被点名（那是静默禁用分支的缺陷形状），实测 {g1:?}"
        );
        assert!(
            g1[0].contains("静默禁用"),
            "文案必须说出坏在哪个机制上，实测 {}",
            g1[0]
        );

        //   ② 缺陷：绕开裁决函数，在臂里自己折算
        let forked = compliant.replace(
            "let step = broadcast_recv_step(res);",
            "let step = fold_it(res);",
        );
        let g2 = broadcast_arm_gaps("synth_2.rs", &forked);
        assert_eq!(g2.len(), 1, "第二份裁决实现必须被点名，实测 {g2:?}");

        //   ③ 缺陷：丢包字段没人消费（落后被折成"什么都不做"）
        let no_drop =
            compliant.replace("if step.dropped > 0 { warn!(dropped = step.dropped); }", "");
        let g3 = broadcast_arm_gaps("synth_3.rs", &no_drop);
        assert_eq!(g3.len(), 1, "少了丢包留痕必须被点名，实测 {g3:?}");
        assert!(
            g3[0].contains(".dropped"),
            "文案必须点名坏的是哪个字段，实测 {}",
            g3[0]
        );

        //   采集面坏了必须响亮失败：删掉整条臂 ⇒ 不得读成"干净"
        let gone = compliant.replace("res = rx.recv()", "res = other.recv()");
        let g4 = broadcast_arm_gaps("synth_4.rs", &gone);
        assert_eq!(
            g4.len(),
            1,
            "找不到广播臂 ⇒ 必须报「采集面坏了」，实测 {g4:?}"
        );
        assert!(
            g4[0].contains("采集面坏了"),
            "文案必须说清坏的是输入而不是结论"
        );

        println!(
            "广播臂三态形状锁：真文件 {} 行 / 合规 + ① 静默禁用 + ② 第二份裁决 + ③ 丢包不留痕 + \
             ④ 臂被删 ⇒ 五个方向各判一次",
            view.lines().count()
        );
    }

    #[test]
    fn session_expiry_boundaries() {
        assert_eq!(session_expiry_delay(100, 105), Duration::from_secs(5));
        assert_eq!(session_expiry_delay(100, 100), Duration::ZERO);
        assert_eq!(session_expiry_delay(100, 99), Duration::ZERO);
        // 极端 exp 不得 panic / 回绕
        assert_eq!(
            session_expiry_delay(0, i64::MAX),
            Duration::from_secs(u64::try_from(i64::MAX).unwrap_or(u64::MAX))
        );
    }

    // ==================== b117：全局广播的租户边界形状锁 ====================

    /// 生产码里唯一允许出现的"全局广播"调用：`AppState::broadcast` 的转发实现本身。
    ///
    /// 这是**包装器**而不是业务调用。登记成 `(文件, 行内 needle)` 而不是整文件豁免，
    /// 是为了让"包装器被改写成别的实现"时这条豁免因**未命中**而报撤销（同 §㉘）。
    const GLOBAL_BROADCAST_ALLOWED: &[(&str, &str)] = &[(
        "src/state.rs",
        "ws_handler::broadcast(self, msg_type, data)",
    )];

    /// 在归一后的代码文本里找"真的在调用"的位置（`needle` 之后跳过空白必须是 `(`）。
    ///
    /// 少了这一步，`.broadcast` 的子串会把 `broadcast_to_user` / `broadcast_to_tenant`
    /// 一起吃掉——而那正是唯一的合规写法（判据会把修好的代码判红）。
    fn call_positions(text: &str, needle: &str) -> Vec<usize> {
        text.match_indices(needle)
            .map(|(i, _)| i)
            .filter(|&i| text[i + needle.len()..].trim_start().starts_with('('))
            .collect()
    }

    fn global_broadcast_hits(files: &[ProdFile]) -> Vec<String> {
        let mut hits = Vec::new();
        for f in files {
            let text = f.text();
            for needle in [".broadcast", "ws_handler::broadcast"] {
                for idx in call_positions(&text, needle) {
                    let line_no = text[..idx].matches('\n').count() + 1;
                    let line = text.lines().nth(line_no - 1).unwrap_or("").trim();
                    hits.push(format!("{}:{} {line}", f.rel, line_no));
                }
            }
        }
        hits
    }

    /// b117：生产码不得使用**无租户谓词**的全局广播。
    ///
    /// `ws_handler::broadcast` 把消息塞进 `ws_broadcast` 通道，而 `handle_ws` 对每条连接
    /// 都订阅了这条通道 ⇒ 消息会投递给**所有租户**的在线客户端。b100 起公告推送改走
    /// `broadcast_to_tenant`（按握手 JWT 的 `tid` 过滤），全局广播因此在生产码里零调用；
    /// 但"零调用"只是今天的巧合——没有锁的话，下一个人写一句 `state.broadcast("notice", …)`
    /// 就是一次跨租户泄漏，而且编译、单测、e2e 全绿（多租户门禁扫的是 DB 谓词，
    /// 看不见 WS 推送面）。这条锁把"WS 推送也必须带租户谓词"补进同一族纪律。
    #[test]
    fn production_code_never_uses_the_unscoped_broadcast() {
        let files = prod_scan::prod_files(&Scan::default());
        prod_scan::require_volume(&files, 300, 40_000, "全局广播租户边界锁");

        let hits = global_broadcast_hits(&files);
        let unexpected: Vec<&String> = hits
            .iter()
            .filter(|hit| {
                let Some((at, line)) = hit.split_once(' ') else {
                    return true;
                };
                !GLOBAL_BROADCAST_ALLOWED.iter().any(|(rel, needle)| {
                    at.starts_with(&format!("{rel}:")) && line.contains(needle)
                })
            })
            .collect();
        assert!(
            unexpected.is_empty(),
            "以下生产码使用了无租户谓词的全局广播（会跨租户投递）：{unexpected:#?}\n\
             请改用 `broadcast_to_tenant(tenant_id, …)` / `broadcast_to_user(user_id, …)`；\
             确属公开消息的，须在本锁的 GLOBAL_BROADCAST_ALLOWED 里带理由逐条登记"
        );

        // 豁免必须仍命中：包装器被改写成别的实现时，这条登记要报撤销而不是静默失效
        for (rel, needle) in GLOBAL_BROADCAST_ALLOWED {
            assert!(
                hits.iter()
                    .any(|hit| hit.starts_with(&format!("{rel}:")) && hit.contains(needle)),
                "登记条目已腐化：{rel} 里找不到 `{needle}`（包装器实现变了，请重新核对豁免）"
            );
        }
    }

    /// b117：公告推送的三条路径（发布 / 编辑 / 删除）必须都走租户广播，
    /// 且租户参数取自公告行——只把方法名改对、参数却传常量或 0 同样是跨租户面。
    #[test]
    fn notice_pushes_stay_inside_the_tenant_boundary() {
        let f = prod_scan::prod_file("src/service/sys_notice_service.rs", &Scan::default());
        prod_scan::require_volume(std::slice::from_ref(&f), 1, 300, "公告推送接线反查");
        let text = f.text();

        let pushes = call_positions(&text, "broadcast_to_tenant");
        assert_eq!(
            pushes.len(),
            3,
            "公告的发布 / 编辑 / 删除三条推送都必须走租户广播（实测 {} 处）",
            pushes.len()
        );
        for idx in pushes {
            let tail: String = text[idx..].chars().take(160).collect();
            assert!(
                tail.contains("tenant_id"),
                "租户广播的租户参数必须取自公告行（片段：{tail}）"
            );
        }
        assert!(
            call_positions(&text, ".broadcast").is_empty(),
            "公告推送不得回退到全局广播（那会让公告跨租户可见）"
        );
    }

    /// 判据活性：缺陷形状必须被抓、合规写法必须不误报（两个方向都要有真受约束的样本）。
    #[test]
    fn unscoped_broadcast_lock_is_falsifiable() {
        fn hits_in(src: &str) -> Vec<String> {
            let f = ProdFile {
                rel: "x.rs".to_string(),
                lines: prod_scan::normalize(src, &Scan::default()),
            };
            global_broadcast_hits(&[f])
        }

        // 必须抓到：方法调用 / 带空格的调用 / 直达模块函数
        assert_eq!(
            hits_in("fn f(state: &AppState) { state.broadcast(\"x\", v); }").len(),
            1
        );
        assert_eq!(
            hits_in("fn f(state: &AppState) { state.broadcast (\"x\", v); }").len(),
            1
        );
        assert_eq!(
            hits_in("crate::handler::ws_handler::broadcast(&state, \"x\", v);").len(),
            1
        );

        // 不得误报：定向投递（方法前缀只差一个下划线）、tokio 通道、整行注释
        assert!(hits_in("state.broadcast_to_tenant(1, \"x\", v);").is_empty());
        assert!(hits_in("state.broadcast_to_user(1, \"x\", v);").is_empty());
        assert!(hits_in("let (tx, _rx) = tokio::sync::broadcast::channel(16);").is_empty());
        assert!(hits_in("// state.broadcast() 在生产码里禁用\nfn f() {}").is_empty());
    }
}
