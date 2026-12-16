//! WebSocket 实时通知 Handler
//!
//! 设计要点：
//! - 鉴权 token **只**通过 `Sec-WebSocket-Protocol` 子协议头传递（`bearer.<jwt>`），
//!   不再接受 `?token=xxx`：token 出现在 URL 里会被写进访问日志 / 浏览器历史 / Referer，
//!   而本仓前端（`utils/websocket.ts`）与 E2E 一直走子协议，query 分支是无客户端的死面
//!   （b418：项目未上线，旧前端不存在，按"不留向后兼容"移除）。
//! - 全局广播通道：AppState 中的 `ws_broadcast` 维护所有活跃连接
//! - 消息类型：notice(通知公告)、operLog(操作日志)、system(系统消息)
//! - 心跳机制：服务端每 30s 发送 ping，客户端回复 pong；90s 无响应则断开（C7-1）
//! - 连接限制：每用户最多 20 个并发 WS 连接，防止 DoS（C7-2）
//! - 黑名单校验：JWT 验证后检查 Redis 黑名单，已登出 token 拒绝连接（C7-3）
//! - Close 帧：断开前发送 Close 帧，符合 RFC 6455 规范（C7-4）

use std::sync::Arc;
use std::time::Duration;

use axum::extract::ws::{Message, WebSocket};
use axum::extract::{State, WebSocketUpgrade};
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

/// 连接计数的 TTL（秒）= 24h：进程崩溃后 key 无 TTL 永久驻留的防护。
/// b321：由心跳续期跟随连接存活窗口（见 `expire` trait 契约）——否则常驻大屏类
/// 长连接存活超过 24h 后计数 key 过期归零，每用户连接上限可被累积突破。
const WS_CONN_TTL_SECS: u64 = 86400;

/// 心跳间隔（秒）
const HEARTBEAT_INTERVAL_SECS: u64 = 30;

/// 心跳超时（秒）：连续 3 次心跳无 pong 响应则断开
const HEARTBEAT_TIMEOUT_SECS: u64 = 90;

/// 下行写超时（秒）（b321 深审 #1）。
///
/// 半开 TCP（WiFi→蜂窝切换、拔线不发 RST）会让发送缓冲填满后 `sender.send` **永久
/// pending**——若无此超时，心跳超时臂自己的 Close 写也会卡在同一死 socket 上，
/// "90 秒无响应断开"退化为 OS 级 TCP 重传超时（Linux tcp_retries2 ≈ 15~30 分钟），
/// 期间连接计数/注册表条目全部滞留、该用户重连被逐次 429。所有下行写统一走
/// [`send_with_deadline`]：写不出去 = 连接已死，立即终结走 RAII 清理（客户端重连即自愈）。
const WS_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// 带写超时的下行发送（b321）。
///
/// `Ok(())` = 帧已写入（TCP 缓冲）；`Err(())` = **超时或对端已关闭**——调用方对两种
/// 失败取同一裁决（终结连接），不做区分：半开 socket 上区分二者既不可能也无收益，
/// 客户端重连是唯一恢复路径。
async fn send_with_deadline(
    sender: &mut futures::stream::SplitSink<axum::extract::ws::WebSocket, Message>,
    msg: Message,
) -> Result<(), ()> {
    match tokio::time::timeout(WS_WRITE_TIMEOUT, sender.send(msg)).await {
        Ok(Ok(())) => Ok(()),
        _ => Err(()),
    }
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

    /// 帧文本：序列化失败时**不出这一帧**（`None`），而不是发一帧 `{}`。
    ///
    /// 为什么取"跳过"而不是"发空帧"：`{}` 在客户端是一条**已送达的消息**，
    /// `switch (msg.type)` 落到默认分支什么都不做——它比"没收到"更坏，因为前端与运维都
    /// 无从知道这一帧的内容被吞掉了。跳过 + 通道留痕让这件事在日志里有唯一一处可归因。
    ///
    /// `site` 由调用方给（连接 / 过期 / 广播 / 用户帧 / 心跳各一支）：六种帧的丢失后果
    /// 不同，归因粒度也是判据的一部分——只写 `ws_frame` 的日志说不出是哪一次。
    pub fn frame_text(&self, site: &str) -> Option<String> {
        crate::common::json_text::to_json_text_opt(self, site)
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

/// WebSocket 握手的安全闸门（fail-closed：存储异常时拒绝连接）。
///
/// b260：旧实现直接 `store.get("blacklist:{hash}")` 裸查一个 key，而登出/强退/改密在
/// `SharedStore` 抽象下走的是**复合闸门** `auth_gate_check`（blacklisted / sso_at_bound /
/// pwd_ver / 租户运行时，local 档由 `sys_token_revocation` + DB 聚合，根本不写裸键）。
/// 结果：local 档下用户登出/被强退/改密后，旧 JWT 仍可连 WS 继续收 forceLogout/消息推送
/// ——HTTP 路由已被中间件拒绝，WS 却活着，同一令牌两个入口口径相反。
///
/// 更优方案：取数复用与 HTTP 中间件**同一个** `auth_gate_check` 单一事实源（不是补裸键查询
/// ——那会让两处判据必漂），并对其中三项做与中间件同口径判定：
/// - `blacklisted`：登出/强退/租户停用拉黑；
/// - `sso_at_bound`：历史 SSO JWT 访问凭证（v4-F1 过渡阻断）；
/// - `pwd_ver`：改密后旧令牌（存储版本 > claim 版本）。
///
/// 租户运行时/域名归属属于 HTTP 请求维度（逐请求 host、读写方法），WS 握手无此上下文，
/// 不纳入（与既有 WS 语义一致）。
/// 推送面（只读）的租户闸门裁决：**宽限期放行、停用/超期拒绝**。
///
/// 为什么不复用 `enforce_tenant_runtime`：那个函数按 HTTP 方法区分读写，WS 推送没有方法，
/// 语义上等价于"读"。但状态机本身**不得重写**——这里只调同一求值器
/// [`crate::common::tenant::eval_tenant_runtime_state`]，判定口径与 HTTP 逐字同源。
fn tenant_blocks_push(state_raw: Option<&str>, expire_epoch: i64, now_epoch: i64) -> bool {
    matches!(
        crate::common::tenant::eval_tenant_runtime_state(state_raw, expire_epoch, now_epoch),
        crate::common::tenant::TenantRuntimeState::Disabled
    )
}

async fn ws_auth_gate_denies(
    state: &AppState,
    token: &str,
    uid: &str,
    tid: i64,
    claims_pwd_ver: u64,
) -> Result<bool, axum::http::StatusCode> {
    let token_hash = crate::utils::crypto::token_hash(token);
    // 与 middleware/auth.rs 同口径：超时/存储异常一律 fail-closed 拒绝连接。
    let gate = tokio::time::timeout(
        Duration::from_secs(crate::db::redis::redis_cmd_timeout_secs()),
        state.store.auth_gate_check(&token_hash, uid, tid),
    )
    .await
    .map_err(|_| {
        tracing::error!("WebSocket auth 闸门查询超时（fail-closed 拒绝连接）");
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    })?
    .map_err(|e| {
        tracing::error!(error = %e, "WebSocket auth 闸门查询失败（fail-closed 拒绝连接）");
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    })?;
    // 令牌级撤权：与 HTTP 中间件调**同一个函数**（`AuthGate::token_revoked`）。
    // 不得在这里再比对 blacklisted / sso_at_bound / pwd_ver 字段——两份判定就是两个严格度。
    if gate.token_revoked(claims_pwd_ver).is_some() {
        return Ok(true);
    }
    // b413：租户生命周期闸门。此前握手与心跳都**完全不看租户状态**——租户被停用后，
    // 其用户仍能建立 WS 并继续收公告/待办推送（与"停用用户仍收推送"同一类泄漏面）。
    if tenant_blocks_push(
        gate.tenant_state.as_deref(),
        gate.tenant_expire.unwrap_or(0),
        chrono::Utc::now().timestamp(),
    ) {
        return Ok(true);
    }
    Ok(false)
}

/// 原子化增加用户 WS 连接计数，返回当前连接数
///
/// 使用 `store.incr_with_ttl`（INCR + 首次自增时设置 TTL 的原子语义），
/// 支持多实例部署；若返回值 > MAX_WS_CONN_PER_USER，调用方需 DECR 回滚并拒绝连接
async fn incr_ws_conn_count(state: &AppState, user_id: i64) -> Result<u32, axum::http::StatusCode> {
    let key = format!("ws_conn:{}", user_id);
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

/// 派生一个受守卫的 WS 连接计数递减任务（Drop / 超限回滚 / 正常关闭共用）。
///
/// b530：返回 `JoinHandle` 而不是裸 `async` 调用——调用方可以 `await` 它来保持
/// "正常关闭等 DECR 完成再返回"，而外层 handler future 若在这个 await 上被取消，
/// 已派生的 Tokio 任务仍会继续跑完（丢弃 JoinHandle 只是 detach，不是取消任务），
/// 因此恰好递减一次：既不会像旧写法那样先 disarm 再 await 导致取消时漏减，也不会在
/// Drop 里重复补减。
fn spawn_decr_ws_conn_count(state: Arc<AppState>, user_id: i64) -> tokio::task::JoinHandle<()> {
    crate::common::background::spawn_tracked(
        "ws_conn_decr",
        crate::common::background::LIGHT_DB_BUDGET,
        Some(crate::observability::metrics::MetricsRegistry::global()),
        async move {
            decr_ws_conn_count(&state, user_id).await;
        },
    )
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

    /// 正常关闭路径：先同步登记已 disarm 并派发递减任务，再等待任务完成。
    ///
    /// b530：旧实现先 `disarm()` 再直接 `decr_ws_conn_count(..).await`——若 handler
    /// future 正好在该 await 上被取消（客户端断开），守卫已解除且没有任何任务在跑，
    /// 计数永久多 1（直到 24h TTL）。现在递减由独立 Tokio 任务承担，取消 await 不会
    /// 取消任务，也不会触发 Drop 重复递减。
    async fn finish(&mut self) {
        if !self.armed {
            return;
        }
        self.armed = false;
        let task = spawn_decr_ws_conn_count(self.state.clone(), self.user_id);
        let _ = task.await;
    }
}

impl Drop for WsConnGuard {
    fn drop(&mut self) {
        if self.armed {
            // Drop 不能 await，spawn 异步任务执行 DECR（走统一范式：超时 + panic 隔离 + 失败计数）
            // 计数漏减会让"在线连接数"长期偏高，因此结局必须可观测
            spawn_decr_ws_conn_count(self.state.clone(), self.user_id);
        }
    }
}

/// GET /ws
/// WebSocket 升级握手
///
/// 鉴权流程：
/// 1. 从 `Sec-WebSocket-Protocol` 头提取 `bearer.<jwt>` 形式的 token（唯一入口）
/// 2. JwtUtils::verify_token 验证签名和过期时间
/// 3. 共享安全闸门校验（登出黑名单 / SSO 历史令牌 / 改密旧令牌 / 租户停用）
/// 4. 连接数限制校验（C7-2：每用户最多 20 个并发连接）
/// 5. 验证通过则升级为 WebSocket，订阅全局广播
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
) -> Result<Response, axum::http::StatusCode> {
    // 唯一入口：`Sec-WebSocket-Protocol: bearer.<jwt>`（b418 移除 query 参数兼容面）
    let token =
        extract_token_from_protocol(&headers).ok_or(axum::http::StatusCode::UNAUTHORIZED)?;

    // 鉴权：验证 JWT 签名 + 过期时间
    let claims = JwtUtils::verify_token(&token, &state.config.jwt)
        .map_err(|_| axum::http::StatusCode::UNAUTHORIZED)?;

    // b260：共享安全闸门（登出黑名单 / SSO 历史令牌 / 改密旧令牌），与 HTTP 中间件同源。
    // 注意顺序：claims 已验签过期，此处再查复合闸门；fail-closed 由函数内建。
    if ws_auth_gate_denies(&state, &token, &claims.sub, claims.tid, claims.pwd_ver).await? {
        warn!(user_id = %claims.sub, "WebSocket 拒绝连接：令牌已被吊销/改密/SSO 阻断");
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
        // 超限：回滚 INCR 并拒绝连接（经独立任务回滚：即使本次握手 future 在等待
        // 回滚期间被取消，已派生的递减任务仍会完成，不会把计数永久留在超限值）
        let _ = spawn_decr_ws_conn_count(state.clone(), user_id).await;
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

    // b388：入站帧/消息大小上限。axum（tokio-tungstenite）默认 max_message_size
    // = 64MiB、max_frame_size = 16MiB——服务端收到大帧会把整帧读进缓冲再交给
    // 处理循环，而本端点入站语义只有 4 字节心跳 "ping"（其余消息一律忽略），
    // 64MiB 默认值等于允许认证用户以 20 连接（MAX_WS_CONN_PER_USER）× 64MiB
    // 的量级做内存放大。钉 4KiB：合法客户端心跳余量 1000+ 倍，异常大帧在
    // tungstenite 层直接断连（不进处理循环）。
    const WS_INBOUND_MAX_FRAME_BYTES: usize = 4 * 1024;
    let upgrade = match protocols {
        Some(p) => ws.protocols([p]),
        None => ws,
    }
    .max_frame_size(WS_INBOUND_MAX_FRAME_BYTES)
    .max_message_size(WS_INBOUND_MAX_FRAME_BYTES);

    Ok(upgrade.on_upgrade(move |socket| {
        handle_ws(
            socket,
            state,
            user_id,
            user_name,
            tenant_id,
            token_exp,
            token,
            claims.pwd_ver,
        )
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
    // b413：撤权复核需要**与握手同一枚 token** 的哈希（闸门键与黑名单键同一哈希），
    // 以及改密判定基准 `pwd_ver`。缺这两个参数就只能"建连时查一次"，而 HTTP 是每请求查。
    token: String,
    pwd_ver: u64,
) {
    // P2 修复: RAII 守卫确保连接计数在任何退出路径（包括 Future 被 drop）都能 DECR
    let mut conn_guard = WsConnGuard::new(state.clone(), user_id);

    let (mut sender, mut receiver) = socket.split();
    // 全局广播订阅（公开消息：公告、通知等）
    let mut rx = state.ws_broadcast.subscribe();
    // b324 优雅停机订阅：SIGTERM/Ctrl+C 置位全局 watch 后本臂发 GoingAway Close 并退出
    // 循环——升级连接不被 hyper 的 graceful_shutdown 收敛（见 common::shutdown 模块文档），
    // 没有这条臂，活跃连接会让 serve 的 graceful 等待永久挂起。
    let mut shutdown_rx = crate::common::shutdown::subscribe();
    // 用户定向消息通道（P0-2 越权广播修复）：forceLogout / taskProgress 等
    // 含用户身份/会话信息的消息经此通道仅投递到目标用户，杜绝跨用户泄漏。
    // b156（收 N-155-E）：**有界**通道。此前是 unbounded ⇒ 慢客户端的排队长度只由内存
    // 决定，且"这一帧到底进没进队列"在发送侧被折成 `is_err()` 一句 debug；现在溢出是
    // 一个真实的、被计数并被首告 WARN 的结局，投递一律经 `common::ws_queue::deliver`。
    let (user_tx, mut user_rx) =
        mpsc::channel::<WsMessage>(crate::common::ws_queue::USER_QUEUE_CAPACITY);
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
    if let Some(text) = welcome.frame_text("ws_welcome_frame") {
        let _ = send_with_deadline(&mut sender, Message::Text(text.into())).await;
    }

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
                    // 帧文本序列化不了 ⇒ 不发这一帧（见 `frame_text` 的分界）
                    if let Some(text) = msg.frame_text("ws_broadcast_frame")
                        && send_with_deadline(&mut sender, Message::Text(text.into()))
                            .await
                            .is_err()
                    {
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
                if let Some(text) = expired.frame_text("ws_session_expired_frame") {
                    let _ = send_with_deadline(&mut sender, Message::Text(text.into())).await;
                }
                // 关闭帧本身不依赖上面的原因帧：原因送不出去也要终止会话
                let _ = send_with_deadline(&mut sender, Message::Close(None)).await;
                break;
            }
            // 接收用户定向消息并转发给客户端（P0-2：forceLogout / taskProgress 等）
            //
            // b156（收 N-155-E 的第二半）：原先写 `Some(msg) = user_rx.recv()`，与本文件
            // 广播臂（b155）和下行臂（P4）曾经是**同一个形状**——select! 的模式不匹配会把
            // 这一分支禁用且不留任何痕迹。今天"发送端全部释放"要同时凑齐三件事（注册表摘掉、
            // RAII 守卫释放、本地原件被 drop），所以 None 当前到不了；但这句成立的前提散在
            // 两个文件里，任何一次重构凑齐它，症状就是"连接照常心跳、客户端显示在线，
            // 而强退与任务进度**从此永久不再到达**"。改成绑定完整 `Option`：None ⇒ 这条
            // 连接再也不可能收到定向提示，保留它只会让"在线"这个读数骗人，故留痕后终止
            // （与广播臂 `close ⇒ break` 同一裁决；客户端重连即重新登记发送端 = 自愈）。
            opt = user_rx.recv() => {
                let Some(msg) = opt else {
                    warn!(
                        user_id = user_id,
                        "WebSocket 定向通道已关闭（发送端全部释放），结束连接"
                    );
                    break;
                };
                if let Some(text) = msg.frame_text("ws_user_frame")
                    && send_with_deadline(&mut sender, Message::Text(text.into()))
                        .await
                        .is_err()
                {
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
                            if let Some(text) = pong.frame_text("ws_pong_frame") {
                                let _ =
                                    send_with_deadline(&mut sender, Message::Text(text.into())).await;
                            }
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
                    // C7-4：发送 Close 帧后断开。b321：Close 写也走写超时——半开 socket 上
                    // 这一句曾是整个超时臂自己的死点（写阻塞 ⇒ break 永远到不了 ⇒ 90s 判活失效）。
                    let _ = send_with_deadline(&mut sender, Message::Close(None)).await;
                    break;
                }
            }
            // 心跳：每 30 秒发送一次 ping
            _ = heartbeat.tick() => {
                // b413：撤权复核。HTTP 每请求都过 auth 闸门，WS 建连后不再经过它——
                // 停用/删除/改密/强退/租户停用之后，旧连接会继续收推送直到 JWT 到期。
                // 实测（b413 真机）：停用用户后 1 秒，该用户的 WS 仍收到新公告推送，
                // 而同一 token 的 HTTP 已经 401。这里每拍用**与握手同一判据**复核，
                // 命中即告知原因并断开；存储不可用一律 fail-closed 断开（与 HTTP 503 同向，
                // 绝不因为"查不出来"就把一个可能已被撤权的连接继续留在推送面里）。
                match ws_auth_gate_denies(
                    &state,
                    &token,
                    &user_id.to_string(),
                    tenant_id,
                    pwd_ver,
                )
                .await
                {
                    Ok(false) => {}
                    Ok(true) => {
                        info!(
                            user_id = user_id,
                            "WebSocket 会话已被撤权（登出/停用/改密/强退/租户停用），主动断开"
                        );
                        let revoked = WsMessage::new(
                            "system",
                            serde_json::json!({
                                "kind": "sessionExpired",
                                "message": crate::tr!("websocket.sessionExpired")
                            }),
                        );
                        if let Some(text) = revoked.frame_text("ws_revoked_frame") {
                            let _ =
                                send_with_deadline(&mut sender, Message::Text(text.into())).await;
                        }
                        let _ = send_with_deadline(&mut sender, Message::Close(None)).await;
                        break;
                    }
                    Err(code) => {
                        warn!(
                            user_id = user_id,
                            status = %code,
                            "WebSocket 撤权复核不可用（fail-closed 断开）"
                        );
                        let _ = send_with_deadline(&mut sender, Message::Close(None)).await;
                        break;
                    }
                }
                // b321：心跳顺带续期连接计数的 TTL（best-effort）——计数 key 的生命周期
                // 必须跟随连接存活窗口，否则长连接 24h 后 key 过期、计数归零、上限失效。
                let _ = state
                    .store
                    .expire(&format!("ws_conn:{user_id}"), WS_CONN_TTL_SECS)
                    .await;
                let ping = WsMessage::new("ping", serde_json::json!({"time": chrono::Utc::now().timestamp_millis()}));
                if let Some(text) = ping.frame_text("ws_ping_frame")
                    && send_with_deadline(&mut sender, Message::Text(text.into()))
                        .await
                        .is_err()
                {
                    break;
                }
            }
            // b324 优雅停机：SIGTERM/Ctrl+C 置位全局 watch（common::shutdown）⇒ 发
            // GoingAway Close（1001，客户端可感知"服务端停机，稍后重连"）后退出循环。
            // 这是升级连接在 graceful shutdown 下唯一的收敛路径——hyper 不再管理已
            // 升级连接，活跃客户端的心跳 pong 会让读循环永不自然退出（模块文档立案）。
            _ = shutdown_rx.changed() => {
                warn!(user_id = user_id, "服务停机中，主动关闭 WebSocket 连接");
                let _ = send_with_deadline(&mut sender, Message::Close(Some(
                    axum::extract::ws::CloseFrame {
                        code: axum::extract::ws::close_code::AWAY,
                        reason: "server shutdown".into(),
                    },
                ))).await;
                break;
            }
        }
    }

    // C7-4：连接关闭前发送 Close 帧（RFC 6455 规范）
    // 注：sender 可能已关闭，忽略错误。b321：同样走写超时——半开 socket 上这一句
    // 曾会无限阻塞在 RAII 清理（DECR/注册表注销）之前，泄漏连接计数。
    let _ = send_with_deadline(&mut sender, Message::Close(None)).await;

    // C7-2：减少连接计数（best-effort）
    // b530：由 WsConnGuard::finish 派发独立递减任务并等待其完成——取消窗口不再漏减，
    // 也不会在 Drop 中重复补减。
    conn_guard.finish().await;

    info!(user_id = user_id, "WebSocket 连接关闭");
}

/// RAII 守卫：确保 WebSocket 用户定向通道在任何退出路径都能从注册表注销
///
/// 与 WsConnGuard 同理：Future 被外部取消（drop）时，await 点之后的代码不会执行，
/// 若仅靠 handle_ws 末尾手动注销，会留下悬挂的 mpsc 发送端导致定向消息堆积。
struct WsUserChannelGuard {
    state: Arc<AppState>,
    user_id: i64,
    tx: mpsc::Sender<WsMessage>,
}

impl WsUserChannelGuard {
    fn new(state: Arc<AppState>, user_id: i64, tx: mpsc::Sender<WsMessage>) -> Self {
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
    use crate::common::ws_queue;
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

    /// b388：WS 升级链必须显式钉入站帧/消息上限——axum（tokio-tungstenite）默认
    /// 64MiB/16MiB，而本端点入站语义只有 4 字节心跳；上限被拆除（重构时链式调用
    /// 重排丢方法）= 认证用户可按 20 连接 × 64MiB 做内存放大。判据只允许住在
    /// 升级构造段（ 之后的链上），两方法缺一即红。
    #[test]
    fn ws_upgrade_pins_inbound_frame_limits() {
        let f = prod_scan::prod_file("src/handler/ws_handler.rs", &Scan::default());
        let view = f.text();
        let anchor_idx = view
            .find("ws.protocols([p])")
            .unwrap_or_else(|| panic!("升级构造段锚点丢失（protocols 回显被改名/搬走）"));
        // 锚点之后的 600 字符窗口必须覆盖两条上限配置（链式方法紧随其后）
        let window = &view[anchor_idx..(anchor_idx + 600).min(view.len())];
        assert!(
            window.contains(".max_frame_size("),
            "WS 升级链必须保留 .max_frame_size( 上限配置（防认证用户大帧内存放大，b388）"
        );
        assert!(
            window.contains(".max_message_size("),
            "WS 升级链必须保留 .max_message_size( 上限配置（防认证用户大帧内存放大，b388）"
        );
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
            "            opt = user_rx.recv() => { let Some(msg) = opt else { break; };\n",
            "                send(msg).await;\n",
            "            }\n",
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

    /// b321 写超时形状锁：`handle_ws` 生产体里**禁止裸 `sender.send(`**——半开 TCP 上
    /// 裸写会永久 pending，心跳超时臂自己的 Close 写也曾因此卡死（90s 判活失效 + 连接
    /// 计数泄漏）。所有下行写必须经 `send_with_deadline`（超时/对端关闭统一裁决终结）。
    /// 新增发送点照抄现有臂的写法；谁绕开封装，这条锁点名。
    #[test]
    fn handle_ws_never_sends_without_a_deadline() {
        let f = prod_scan::prod_file("src/handler/ws_handler.rs", &Scan::default());
        prod_scan::require_volume(std::slice::from_ref(&f), 1, 200, "下行写超时形状锁");
        let body = match prod_scan::fn_body(f.text().as_str(), "async fn handle_ws(") {
            Some(b) => b,
            None => panic!("取不到 handle_ws 函数体 ⇒ 函数被改名，本锁没人钉住了"),
        };
        let bare: Vec<usize> = body
            .lines()
            .enumerate()
            .filter(|(_, l)| {
                let squeezed = l.replace(' ', "");
                squeezed.contains("sender.send(")
                    && !squeezed.contains("send_with_deadline(&mutsender")
            })
            .map(|(i, _)| i)
            .collect();
        assert!(
            bare.is_empty(),
            "handle_ws 第 {bare:?} 行出现裸 `sender.send(`：半开 TCP 上会永久阻塞（心跳超时臂 \
             自己的 Close 写曾卡死在同一死 socket 上）。一律改走 `send_with_deadline(&mut sender, ..)`，\
             超时/对端关闭由封装统一裁决"
        );
        // 反向对照：封装本身在文件里存在且真被使用（防止"锁还在、封装被删"的恒真绿）
        assert!(
            body.contains("send_with_deadline(&mut sender"),
            "handle_ws 里没有 send_with_deadline 调用 ⇒ 写超时封装没接线"
        );
    }

    /// b530 取消安全形状锁：连接关闭的 DECR 必须由独立 Tokio 任务承担并等待其句柄，
    /// 禁止恢复为"先 disarm 再直接 await decr_ws_conn_count"——否则 handler future 在
    /// 该 await 上被取消时，守卫已解除且递减未执行，连接计数泄漏到 24h TTL。
    #[test]
    fn ws_conn_cleanup_is_cancellation_safe() {
        let f = prod_scan::prod_file("src/handler/ws_handler.rs", &Scan::default());
        prod_scan::require_volume(
            std::slice::from_ref(&f),
            1,
            200,
            "WS 连接计数取消安全形状锁",
        );
        let view = f.text();
        let body = match prod_scan::fn_body(view.as_str(), "async fn handle_ws(") {
            Some(b) => b,
            None => panic!("取不到 handle_ws 函数体 ⇒ 函数被改名，本锁没人钉住了"),
        };
        assert!(
            body.contains("conn_guard.finish().await"),
            "正常关闭路径必须走 conn_guard.finish().await"
        );
        assert!(
            !body.contains("conn_guard.disarm()"),
            "禁止先 disarm 再手工 await DECR（取消窗口会漏减）"
        );
        let handshake = match prod_scan::fn_body(view.as_str(), "pub async fn ws_handler(") {
            Some(b) => b,
            None => panic!("取不到 ws_handler 函数体 ⇒ 函数被改名，本锁没人钉住了"),
        };
        assert!(
            handshake.contains("spawn_decr_ws_conn_count(state.clone(), user_id).await"),
            "超限回滚也必须经独立任务执行（取消不丢回滚）"
        );
        let finish = match prod_scan::fn_body(view.as_str(), "async fn finish(") {
            Some(b) => b,
            None => panic!("取不到 WsConnGuard::finish 函数体 ⇒ 函数被改名，本锁没人钉住了"),
        };
        let spawn_at = finish
            .find("spawn_decr_ws_conn_count(")
            .expect("finish 必须派发递减任务");
        let await_at = finish
            .find(".await")
            .expect("finish 必须等待派发任务的句柄");
        assert!(
            spawn_at < await_at,
            "必须先同步派发独立任务、再 await 句柄（取消 await 时任务仍会完成）"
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

    // ==================== b156：定向队列的有界性、唯一通道与观测接线 ====================

    /// 定向队列的四处契约收成**一份**纯判据（输入 = 三份生产码视图，输出 = 缺口清单）。
    ///
    /// 为什么必须是一份而不是三个 `#[test]` 各读各的文件：同一句纪律写三遍就有三个
    /// 严格度（㉘），而合成违规只有能喂进同一个函数才算"这条腿真的受力"。
    ///
    /// 判的四件事（每一件都对应一个"照常绿"的坏法）：
    /// ① 每条连接的定向通道**有界**且容量取代码常量 —— 否则慢客户端的排队深度只由内存
    ///    决定，而 `MAX_WS_CONN_PER_USER` 限的是连接数不是字节数（N-155-E 的前一半）；
    /// ② 定向臂绑定**完整 `Option`** —— `Some(..) = user_rx.recv()` 模式不匹配会把分支
    ///    禁用且不报错，症状与 b155 刚修掉的广播臂逐字相同（N-155-E 的后一半）；
    /// ③ 两个发送点都经 `ws_queue::deliver` 且**作用域各归各位** —— 绕过唯一通道就是
    ///    绕过计数与首告；作用域接反则运维按 `scope=` 归因时指错故障面（B.4）；
    /// ④ `/metrics` 的渲染与快照**都在接线** —— "写了没接线 = 没写"（⑮），有闸没观测
    ///    等于背压被藏起来（A.2）。
    fn ws_queue_gaps(ws_view: &str, state_view: &str, health_view: &str) -> Vec<String> {
        let mut gaps = Vec::new();

        // --- ① / ②：每连接通道的形状（锚点取不到 ⇒ 采集面坏了，不得读成"干净"，⑥）---
        let ws_body = match prod_scan::fn_body(ws_view, "async fn handle_ws(") {
            Some(b) => b,
            None => {
                gaps.push(
                    "ws_handler 取不到 `handle_ws` 的函数体 ⇒ 它被改名或整段删除，\
                     定向队列的有界性没人钉住了；不得据此判任何结论（⑥：扫不到 ≠ 干净）"
                        .to_string(),
                );
                return gaps;
            }
        };
        let ws_squeezed = ws_body.replace(' ', "");
        if !ws_squeezed.contains("mpsc::channel::<WsMessage>(") {
            gaps.push(
                "ws_handler 的 `handle_ws` 里没有 `mpsc::channel::<WsMessage>(..)` ⇒ \
                 定向通道又回到了无界形状（慢客户端的排队深度只由内存决定）"
                    .to_string(),
            );
        }
        if !ws_squeezed.contains("USER_QUEUE_CAPACITY") {
            gaps.push(
                "ws_handler 建通道时没取 `USER_QUEUE_CAPACITY` ⇒ 容量与承诺各说各话\
                 （`/metrics` 的 `stepby_ws_queue_capacity` 渲染的是常量，不是这里实际用的数）"
                    .to_string(),
            );
        }
        if ws_squeezed.contains("unbounded_channel") {
            gaps.push(
                "ws_handler 的 `handle_ws` 里又出现了 unbounded 通道 ⇒ 队列满在结构上不可能发生，\
                 `dropped_full` 这一档计数永远是 0，而它正是本批立观测的理由"
                    .to_string(),
            );
        }
        //   定向臂：按行首判定"是不是把结局折成了模式"（与广播臂的 `Ok(` 检查同形）。
        let recv_needle = concat!("user_", "rx.recv()");
        if ws_body.contains(recv_needle) {
            for (idx, _) in ws_body.match_indices(recv_needle) {
                let line_start = ws_body[..idx].rfind('\n').map(|p| p + 1).unwrap_or(0);
                let head = &ws_body[line_start..idx];
                if head.contains("Some(") {
                    gaps.push(
                        "ws_handler 的定向接收臂把模式写成 `Some(..) = user_rx.recv()` ⇒ \
                         发送端全部释放时 select! 会**静默禁用整条分支**（连接看起来在线，\
                         forceLogout / taskProgress 从此永久不再到达）。改成绑定完整 `Option` \
                         并在 `None` 时终止（与广播臂的 `close ⇒ break` 同一裁决）"
                            .to_string(),
                    );
                }
            }
        } else {
            gaps.push(
                "ws_handler 的生产码视图里找不到定向接收臂 ⇒ 采集面坏了（改名/搬文件/整段删除\
                 都会到这里），不得据此判任何结论（⑥）"
                    .to_string(),
            );
        }

        // --- ③：两个发送点经唯一通道，且作用域与函数体一一对应 ---
        for (signature, scope) in [
            ("pub fn broadcast_to_user(", "Scope::User"),
            ("pub fn broadcast_to_tenant(", "Scope::Tenant"),
        ] {
            let body = match prod_scan::fn_body(state_view, signature) {
                Some(b) => b,
                None => {
                    gaps.push(format!(
                        "state 取不到 `{signature}` 的函数体 ⇒ 定向/租户广播的发送点之一\
                         被改名或整段删除，唯一通道没人钉住了（⑥：扫不到 ≠ 干净）"
                    ));
                    continue;
                }
            };
            let squeezed = body.replace(' ', "");
            let want = format!("deliver(ws_queue::{scope},");
            if !squeezed.contains(&want) {
                gaps.push(format!(
                    "state 的 `{signature}` 没有经 `ws_queue::deliver(ws_queue::{scope}, ..)` ⇒ \
                     要么绕过了唯一通道（入队/计数/首告三件事少做了后两件），要么把作用域接到了\
                     另一侧（`/metrics` 按 `scope=` 归因会指错故障面：公告风暴替慢客户端背锅）"
                ));
            }
            for bare in [".tx.send(", ".tx.try_send("] {
                if squeezed.contains(bare) {
                    gaps.push(format!(
                        "state 的 `{signature}` 里还有裸 `{bare}` ⇒ 这一处的结局没进计数面、\
                         也不会触发首告（同一句纪律两份实现，纯函数的用例管不到真链路，㉘）"
                    ));
                }
            }
        }

        //   快照必须量出来，不是编出来：`min_remaining_frames` 的唯一合法来源是 `capacity()`。
        let snap = match prod_scan::fn_body(state_view, "pub fn ws_queue_snapshot(") {
            Some(b) => b,
            None => {
                gaps.push(
                    "state 取不到 `ws_queue_snapshot` 的函数体 ⇒ 「事实」那一栏的实现没了，\
                     而 health 侧还在渲染它（要么编译不过要么渲染的是别的数）"
                        .to_string(),
                );
                String::new()
            }
        };
        if !snap.is_empty() && !snap.replace(' ', "").contains("capacity()") {
            gaps.push(
                "state 的 `ws_queue_snapshot` 没读 `capacity()` ⇒ 「最紧那条队列还剩几格」是编的\
                 （回落成常量或 0 都是把取不到读成结论，与 `NaN > 容差` 恒 false 同族，⑧）"
                    .to_string(),
            );
        }

        // --- ④：观测必须接线（写了没接线 = 没写，⑮）---
        for needle in ["ws_queue::render_prometheus(", "ws_queue_snapshot("] {
            if !health_view.replace(' ', "").contains(needle) {
                gaps.push(format!(
                    "health.rs 的 `/metrics` 出口没有 `{needle}` 这一环 ⇒ WS 队列有闸、没观测，\
                     运维收到的症状只是「通知有时候不来」（A.2：背压只有客户端能看见 = 被藏起来）"
                ));
            }
        }

        gaps
    }

    /// 真文件必须四处契约全闭合。
    #[test]
    fn directed_ws_queue_contracts_are_all_closed() {
        let ws = prod_scan::prod_file("src/handler/ws_handler.rs", &Scan::default());
        let state = prod_scan::prod_file("src/state.rs", &Scan::default());
        let health = prod_scan::prod_file("src/handler/health.rs", &Scan::default());
        prod_scan::require_volume(
            &[ws.clone(), state.clone(), health.clone()],
            3,
            600,
            "定向队列有界性与观测接线锁",
        );
        let gaps = ws_queue_gaps(&ws.text(), &state.text(), &health.text());
        assert!(
            gaps.is_empty(),
            "定向队列的四处契约没有全部闭合（{} 条）：\n{}",
            gaps.len(),
            gaps.join("\n")
        );
    }

    /// 合规夹具不得被报，四种缺陷形状必须各自被抓，采集面坏了必须响亮失败（⑥）。
    #[test]
    fn directed_ws_queue_lock_is_falsifiable() {
        //   合规夹具：三视图各取本批生产码的压缩同形样本（跨行字符串一律 concat!，
        //   理由同 b155 那条——反斜杠续行与 `\n` 混写过一次，形状锁的输入坏了红的是判据自己）。
        let ws_ok = concat!(
            "async fn handle_ws() {\n",
            "    let (user_tx, mut user_rx) =\n",
            "        mpsc::channel::<WsMessage>(crate::common::ws_queue::USER_QUEUE_CAPACITY);\n",
            "    state.register_ws_user(user_id, tenant_id, user_tx.clone());\n",
            "    loop {\n",
            "        tokio::select! {\n",
            "            opt = user_rx.recv() => {\n",
            "                let Some(msg) = opt else { break; };\n",
            "                send(msg).await;\n",
            "            }\n",
            "            _ = heartbeat.tick() => {}\n",
            "        }\n",
            "    }\n",
            "}\n",
        );
        //   用户侧发送块**抽成常量**给夹具与变异模式共用：夹具与"改掉它"的字符串必须逐字节
        //   同源。第一版在模式串里写了 `\` 续行，它吃掉换行后的缩进而 fixture 带着 12 个空格
        //   ⇒ `replace` 静默无效、那条用例空跑（下面的 assert_ne 就是为这一刻准备的，⑥）。
        const USER_SEND_BLOCK: &str = concat!(
            "            if ws_queue::deliver(ws_queue::Scope::User, &conn.tx, msg.clone())\n",
            "                != ws_queue::QueueOutcome::Delivered\n",
            "            { debug!(); }\n",
        );
        let state_ok = [
            "impl AppState {\n",
            "    pub fn broadcast_to_user(&self, user_id: i64, msg_type: &str, data: Value) {\n",
            "        for conn in conns {\n",
            USER_SEND_BLOCK,
            "        }\n",
            "    }\n",
            "    pub fn broadcast_to_tenant(&self, tenant_id: i64, msg_type: &str, data: Value) -> usize {\n",
            "        for conn in conns {\n",
            "            if ws_queue::deliver(ws_queue::Scope::Tenant, &conn.tx, msg.clone())\n",
            "                == ws_queue::QueueOutcome::Delivered\n",
            "            { delivered += 1; }\n",
            "        }\n",
            "        delivered\n",
            "    }\n",
            "    pub fn ws_queue_snapshot(&self) -> QueueSnapshot {\n",
            "        let remaining = conn.tx.capacity();\n",
            "        QueueSnapshot { live_connections: n, min_remaining_frames: Some(remaining) }\n",
            "    }\n",
            "}\n",
        ]
        .concat();
        let health_ok = concat!(
            "pub async fn metrics(state: &AppState) -> String {\n",
            "    s.push_str(&crate::common::ws_queue::render_prometheus(\n",
            "        state.ws_queue_snapshot(),\n",
            "    ));\n",
            "    s\n",
            "}\n",
        );
        assert!(
            ws_queue_gaps(ws_ok, &state_ok, health_ok).is_empty(),
            "合规形状不得被报（否则每轮必红、结局是被放宽，⑯(c)）"
        );

        //   ① 缺陷：又回到无界通道。这一个形状**同时**违反三条独立谓词——没有有界构造、
        //   没取容量常量、出现了 unbounded——三条都必须各自点名（少报任何一条，就是
        //   "摘掉一支也照常红同样条数"，那三支互相顶了班）。条数由实测给，不是推断：
        //   第一版把它写成 2，红出来的正是我自己数的这一支。
        let unbounded = ws_ok.replace(
            "mpsc::channel::<WsMessage>(crate::common::ws_queue::USER_QUEUE_CAPACITY);",
            "mpsc::unbounded_channel::<WsMessage>();",
        );
        let g1 = ws_queue_gaps(&unbounded, &state_ok, health_ok);
        assert_eq!(g1.len(), 3, "无界形状必须同时报三条，实测 {g1:?}");
        for (clause, reason) in [
            ("又回到了无界形状", "有界构造整条消失"),
            ("容量与承诺各说各话", "容量常量没被消费"),
            ("队列满在结构上不可能发生", "出现了 unbounded 通道"),
        ] {
            assert!(
                g1.iter().any(|g| g.contains(clause)),
                "{reason} 必须有自己那条文案，实测 {g1:?}"
            );
        }

        //   ② 缺陷：定向臂把结局折成模式（b155 那条纪律在 mpsc 上的断面）
        let folded = ws_ok.replace(
            "opt = user_rx.recv() => {\n                let Some(msg) = opt else { break; };\n",
            "Some(msg) = user_rx.recv() => {\n",
        );
        let g2 = ws_queue_gaps(&folded, &state_ok, health_ok);
        assert_eq!(g2.len(), 1, "折成模式的定向臂必须被点名，实测 {g2:?}");
        assert!(
            g2[0].contains("静默禁用"),
            "文案必须说出坏在哪个机制上，实测 {}",
            g2[0]
        );

        //   ②b 缺陷：定向臂整段消失 ⇒ 报的是「采集面坏了」，不是「干净」
        let no_arm = folded.replace("Some(msg) = user_rx.recv() => {", "other_rx.poll() => {");
        let g2b = ws_queue_gaps(&no_arm, &state_ok, health_ok);
        assert_eq!(g2b.len(), 1, "找不到定向臂必须报输入坏了，实测 {g2b:?}");
        assert!(
            g2b[0].contains("采集面坏了"),
            "文案必须说清坏的是输入而不是结论，实测 {}",
            g2b[0]
        );

        //   ③ 缺陷：一处发送点绕过唯一通道、走裸 send
        let bypassed =
            state_ok.replace(USER_SEND_BLOCK, "            conn.tx.send(msg.clone());\n");
        assert_ne!(
            bypassed, state_ok,
            "夹具必须真的改掉那一句（否则这条用例空跑恒绿，⑥）"
        );
        let g3 = ws_queue_gaps(ws_ok, &bypassed, health_ok);
        assert_eq!(g3.len(), 2, "绕过通道 + 裸 send 各报一条，实测 {g3:?}");

        //   ③b 缺陷：作用域接反（两个函数都投 Scope::User）⇒ 计数分桶错
        let swapped = state_ok.replace(
            "ws_queue::deliver(ws_queue::Scope::Tenant,",
            "ws_queue::deliver(ws_queue::Scope::User,",
        );
        let g3b = ws_queue_gaps(ws_ok, &swapped, health_ok);
        assert_eq!(g3b.len(), 1, "租户侧接错作用域必须被点名，实测 {g3b:?}");
        assert!(
            g3b[0].contains("Scope::Tenant"),
            "文案必须写出缺的是哪个作用域，实测 {}",
            g3b[0]
        );

        //   ③c 缺陷：快照不读实测容量 ⇒ 「还剩几格」是编的
        let invented = state_ok.replace("let remaining = conn.tx.capacity();", "");
        let g3c = ws_queue_gaps(ws_ok, &invented, health_ok);
        assert_eq!(g3c.len(), 1, "快照取不到事实必须被点名，实测 {g3c:?}");

        //   ④ 缺陷：指标没接线 / 快照没被取（两个方向：摘渲染、摘快照）
        let no_render = health_ok.replace("render_prometheus(", "rendered_elsewhere(");
        let g4 = ws_queue_gaps(ws_ok, &state_ok, &no_render);
        assert_eq!(g4.len(), 1, "渲染被摘掉必须被点名，实测 {g4:?}");
        assert!(
            g4[0].contains("有闸、没观测"),
            "文案必须说出用户可见结局，实测 {}",
            g4[0]
        );
        let no_snapshot = health_ok.replace("state.ws_queue_snapshot(),", "");
        let g4b = ws_queue_gaps(ws_ok, &state_ok, &no_snapshot);
        assert_eq!(g4b.len(), 1, "快照取数被摘掉必须被点名，实测 {g4b:?}");

        println!(
            "定向队列形状锁：真文件三视图 + 合规夹具 + ① 无界 + ② 折成模式 + ②b 臂被删 + \
             ③ 绕过通道 + ③b 作用域接反 + ③c 快照编数 + ④ 渲染/快照未接线 ⇒ 八个方向各判一次"
        );
    }

    /// 枚举扩员反查（㉜(a)）：`Scope::ALL` 的每个变体都必须有**生产消费点**。
    ///
    /// 立项形状：给 `Scope` 加一族（例如 `Global`）却忘了接发送点 ⇒ `/metrics` 会渲染
    /// 出一行恒 0 的 `scope="global"`，看起来"有观测"，实际那条面上永远不会发生任何事。
    ///
    /// needle **必须带模块路径**（`ws_queue::Scope::Tenant`），裸 `Scope::Tenant` 会被
    /// 本仓另外三枚同后缀枚举洗绿：`DomainScope::Tenant(..)`
    /// （`service/sys_tenant_domain_service.rs`）、`NavScope::TenantViewOnly(..)`
    /// （`service/sys_tenant_nav_service.rs`）、`TaskScope::TenantNeutral`
    /// （`scheduler/registry.rs`）——三处**都在生产码采集面里**，于是"把 `state.rs` 那条
    /// WS 接线整行删掉"这一枚盘上变异照常绿（㉔：反查的输入不得由与被审对象无关的文本
    /// 供给）。真接线的两处发送点写的正是带路径的形态，所以带路径只可能由真消费点满足。
    #[test]
    fn every_ws_scope_is_wired_in_production_code() {
        let scan = Scan {
            exclude: &["src/common/ws_queue.rs"],
            ..Scan::default()
        };
        let files = prod_scan::prod_files(&scan);
        prod_scan::require_volume(&files, 300, 40_000, "WS 作用域接线反查面");
        let texts: Vec<String> = files.iter().map(|f| f.text()).collect();
        for scope in ws_queue::Scope::ALL {
            let needle = format!("ws_queue::Scope::{scope:?}");
            assert!(
                texts.iter().any(|t| t.contains(&needle)),
                "作用域 {needle} 在采集面里却没有任何生产码用它 ⇒ 通道写了没接线，\
                 /metrics 会出一条恒 0 的档"
            );
        }
        //   区分度自证（"带路径"这一维承重与否由实测给，不由推断给）：只含同后缀枚举的
        //   文本必须满足裸 needle 而**不**满足带路径 needle——否则本条的修法只是装饰。
        let wash = "DomainScope::Tenant(tid) | TaskScope::TenantNeutral";
        assert!(
            wash.contains("Scope::Tenant"),
            "洗绿夹具坏了（形状与那三枚枚举不同）⇒ 下面两条对账没有意义（⑥）"
        );
        assert!(
            !wash.contains("ws_queue::Scope::Tenant"),
            "带路径 needle 竟然也被同后缀枚举满足 ⇒ 路径没有承重，needle 写法要重想"
        );
        //   真实面上两者必须**不等**：裸的命中一批同名枚举，带路径的只命中真接线。
        //   两者同数 ⇒ 面上的同名枚举已经消失，这条前提不再成立（按实测决定留还是撤，
        //   不得让一条没有区分度的 needle 假装还在管事，⑯(c)）。
        let bare_hits = texts.iter().filter(|t| t.contains("Scope::Tenant")).count();
        let wired_hits = texts
            .iter()
            .filter(|t| t.contains("ws_queue::Scope::Tenant"))
            .count();
        assert!(
            wired_hits >= 1,
            "带路径 needle 一个文件都没命中 ⇒ WS 的租户发送点被删或改名"
        );
        assert!(
            bare_hits > wired_hits,
            "裸 needle 命中 {bare_hits} 个文件、带路径命中 {wired_hits} 个 ⇒ 两者之间已无同名\
             后缀枚举，本条的区分度前提不成立：要么改判据形状，要么把它撤掉，不得留着"
        );
        // 活性正控：一个"只存在于枚举、不存在于消费者"的名字必须真的取不到
        // （否则上面那个 any() 可能是在拿空集合骗自己）。
        assert!(
            !texts
                .iter()
                .any(|t| t.contains("ws_queue::Scope::B156ScopeThatDoesNotExist")),
            "反控文本竟然在面里出现 ⇒ 采集面含了不该含的文件"
        );
    }

    // ==================== b260：WS 握手必须走共享安全闸门（令牌吊销口径单一事实源） ====================

    /// 形状锁：WS 握手必须经 `auth_gate_check` 取数，并对 blacklisted/sso_at_bound/pwd_ver
    /// 三项判定；不得再裸查 `blacklist:` key（local 档根本不写裸键 ⇒ 登出/改密旧令牌仍可连 WS）。
    /// 判据取真源码，注释声明不算。
    #[test]
    fn ws_handshake_uses_shared_auth_gate_not_raw_blacklist_key() {
        const FULL: &str = include_str!("../handler/ws_handler.rs");
        let src = FULL
            .split("#[cfg(test)]")
            .next()
            .expect("测试模块边界必须存在");

        // 取数单一事实源：必须调用 auth_gate_check
        assert!(
            src.contains("state.store.auth_gate_check("),
            "WS 握手必须复用 auth_gate_check（与 HTTP 中间件同源），不得自建黑名单查询"
        );
        // 三项判定**不得**再各自比对字段——判定只有一份（`AuthGate::token_revoked`），
        // WS 与 HTTP 中间件调同一个函数。b413 收敛前这里各写一份，租户闸门只加进了 HTTP，
        // WS 因此漏了半年（停用用户继续收推送）。
        assert!(
            src.contains("gate.token_revoked("),
            "WS 令牌撤权判定必须走 AuthGate::token_revoked（单一事实源），不得内联比对字段"
        );
        for field in ["gate.blacklisted", "gate.sso_at_bound", "gate.pwd_ver"] {
            assert!(
                !src.contains(field),
                "禁止在 WS 侧内联判定 {field}——一份判定两个副本就是两个严格度\
                 （该收敛由 b413 完成，判据反向钉住旧形态）"
            );
        }
        // fail-closed：超时与存储异常都必须转 503——只在 ws_auth_gate_denies 函数体内计数
        // （文件里还有连接计数超限那一路的 fail-closed，不属于闸门判据，不能混进来）
        let gate_start = src
            .find("async fn ws_auth_gate_denies(")
            .expect("闸门函数必须存在");
        let gate_end = src[gate_start..].find("\n}\n").expect("闸门函数必须有闭合") + gate_start;
        let gate_fn = &src[gate_start..gate_end];
        assert_eq!(
            gate_fn
                .matches("axum::http::StatusCode::SERVICE_UNAVAILABLE")
                .count(),
            2,
            "auth 闸门的超时与存储异常两路都必须 fail-closed 拒绝连接"
        );
        // 反面：不得再有裸 blacklist key 查询（旧缺陷形态）
        assert!(
            !src.contains("blacklist:{}"),
            "不得再裸查 blacklist key（local 档不写该键，登出旧令牌仍能连 WS）"
        );
        // 调用点必须传齐 claims 的三项（uid/tid/pwd_ver）
        assert!(
            src.contains("claims.tid, claims.pwd_ver"),
            "握手调用必须把 tid/pwd_ver 传入闸门，否则改密/租户判定拿不到数据"
        );
    }

    /// b413：租户运行时对**推送面**的裁决——宽限期放行（推送属读），停用/超期拒绝。
    ///
    /// 判据取纯函数每一个档位：把 Grace 判成拒绝会让"到期宽限"变成"立即断推"，
    /// 把 Disabled 判成放行则等于租户停用后仍能收推送（本轮立案的另一半）。
    #[test]
    fn tenant_runtime_blocks_push_only_after_grace() {
        use crate::common::tenant::{
            TENANT_EXPIRE_GRACE_DAYS, TENANT_STATE_ACTIVE, TENANT_STATE_DISABLED,
            TENANT_STATE_GRACE,
        };
        let now = 1_700_000_000i64;
        assert!(!super::tenant_blocks_push(None, 0, now), "键缺失按 Active");
        assert!(!super::tenant_blocks_push(
            Some(TENANT_STATE_ACTIVE),
            0,
            now
        ));
        assert!(
            !super::tenant_blocks_push(Some(TENANT_STATE_GRACE), 0, now),
            "宽限期是只读模式，推送属于读，必须放行"
        );
        assert!(
            super::tenant_blocks_push(Some(TENANT_STATE_DISABLED), 0, now),
            "租户停用后其用户不得再收推送"
        );
        let grace = TENANT_EXPIRE_GRACE_DAYS * 24 * 3600;
        assert!(!super::tenant_blocks_push(None, now + 60, now), "未到期");
        assert!(
            !super::tenant_blocks_push(None, now - 60, now),
            "到期后的宽限期仍是只读，不得断推"
        );
        assert!(
            super::tenant_blocks_push(None, now - grace - 60, now),
            "宽限期结束 = 停用，必须断推"
        );
    }

    /// b413：撤权复核必须挂在**心跳拍**上——HTTP 每请求都过 auth 闸门，WS 建连后
    /// 只有这一处机会。立案：停用用户后同一 token 的 HTTP 已 401，但已建立的 WS
    /// 仍在收公告推送（真机实测停用后 1 秒就收到）。
    ///
    /// 判据取"生产码里闸门函数被调用 ≥2 次（握手 + 心跳）**且**心跳臂之后确实出现过它"。
    /// 只断言"函数存在"会让复核臂被删掉时照样绿（b411 的同族教训：判据钉错形状）。
    #[test]
    fn ws_revalidates_the_auth_gate_on_heartbeat() {
        let src = prod_scan::prod_file("src/handler/ws_handler.rs", &Scan::default()).text();
        let calls = src.matches("ws_auth_gate_denies(").count();
        assert!(
            calls >= 3,
            "闸门函数必须被调用两次（握手 + 心跳复核），加上定义共 3 处；实际 {calls} 处 ⇒ \
             复核臂可能被删（停用用户会继续收推送）"
        );
        let hb = src
            .find("_ = heartbeat.tick() =>")
            .expect("心跳臂必须存在（它同时承担 ping、计数续期与撤权复核）");
        assert!(
            src[hb..].contains("ws_auth_gate_denies("),
            "心跳臂之后必须出现撤权复核调用"
        );
        assert!(
            src.contains("ws_revoked_frame"),
            "命中时必须先发原因帧（sessionExpired）再断开，否则客户端只会看到“连接意外断开”"
        );
        assert!(
            src.contains("WebSocket 会话已被撤权"),
            "命中分支必须有可归因日志（排障要能区分“被撤权”与“网络问题”）"
        );
    }

    /// b418：token **只**从 `Sec-WebSocket-Protocol` 读，query 参数兼容面不得回潮。
    ///
    /// 为什么需要这条锁：删除一个"能用但不安全"的入口后，最容易被后来的调试顺手加回来
    /// （"本地压测方便"），而它一旦存在，token 就会被写进访问日志 / 浏览器历史 / Referer。
    /// 判据取生产段源码，双向：合法调用必须在、旧形态字面必须不在。
    #[test]
    fn ws_token_is_never_read_from_the_query_string() {
        const FULL: &str = include_str!("ws_handler.rs");
        let prod = FULL
            .split("#[cfg(test)]")
            .next()
            .expect("测试模块边界必须存在");
        assert!(
            prod.contains("extract_token_from_protocol(&headers)"),
            "子协议提取必须是鉴权入口（否则 WS 无法建立）"
        );
        for banned in ["WsAuthQuery", "query.token", "Query(query)"] {
            assert!(
                !prod.contains(banned),
                "生产段出现 `{banned}`：query 参数鉴权兼容面回潮（token 会进 URL/日志）"
            );
        }
    }
}
