// stepby-axum/src/middleware/rate_limit.rs
//
// P0-59（备份方案）：全局限流中间件
//
// 实现：per-(租户, IP) 令牌桶（Token Bucket）
// - 每个「租户 + IP」组合维护一个独立令牌桶（租户彼此隔离，互不占用配额）
// - 桶容量（capacity）：突发请求上限
// - 补充速率（refill_per_second）：每秒匀速补充令牌
// - 内存态（Mutex<HashMap>），单实例有效；多实例部署改用 `[rate_limit].mode = "redis"`（见下 M-8）
// - 未登录 / 无 claims 请求（登录页、公开页）回退到平台维度（tid=0），确保可用
//
// 多租户（Phase 3）说明：
// - 维度键：回落 `*` 的路由用 `rate_limit:{tid}:{ip}`（一个客户端一份总闸），
//   拥有独立档位的路由用 `rate_limit:{tid}:{ip}#{route}`（b72 修复，见
//   [`rate_limit_route_bucket_key`]）；均与既有 Redis key 命名风格
//   （`rate_limit:config:{route}`）同前缀 ⇒ 监控台键分组口径不变。
// - tid 取自 auth 中间件注入的 `Claims.tid`（中间件链中 auth 先于 rate_limit 执行）；
//   `Claims.tid = 0` 表示平台租户维度，同时承担「无 claims 兜底」语义。
// - 配额（capacity / refill_per_second）仍来自平台级 `sys_rate_limit` 表（按请求路径匹配，
//   未命中回退 `*`），即「租户隔离计数 + 平台统一配额」。
//
// M-1 双重限流说明：本中间件与 auth_service.rs 内的 Redis 限流（RATE_LIMIT_SCRIPT）
// 同时生效，构成两层防护：
// - 本中间件（内存令牌桶）：粗粒度防护，单实例下快速拦截突发流量，无 Redis 往返开销
// - auth_service Redis 限流：精确计数（同 IP 1 分钟 ≤20 次登录尝试），多实例兼容
// 两者职责不同，不冲突：本中间件按桶容量+补充速率平滑限流，Redis 版按窗口计数硬性拦截。
// 维护者修改任一层时需注意保持另一层语义不变。
//
// M-8 多实例限制：本限流器为内存态（Mutex<HashMap>），仅支持单实例部署。
// 多实例部署时，各实例独立计数，攻击者可通过轮询不同实例绕过限流。
//
// **2026-09-28 收口（[rate_limit].mode = redis）**：上述限制已提供配置化解法——
// 配置 `[rate_limit] mode = "redis"`（或环境变量 `RATE_LIMIT_MODE=redis`）后，令牌桶
// 改由 Redis（Lua 原子执行）承载，多实例**共享同一配额**；Redis 命令失败时
// **fail-closed 返回 503**（限流器不可用却放行 = 攻击者获准）。
// 默认仍为 `local`（= 改造前行为，逐字节等价）。
//
// 用法：
//   use axum::middleware::from_fn;
//   use crate::middleware::rate_limit::rate_limit_middleware;
//
//   let app = Router::new()
//       .route_layer(from_fn(rate_limit_middleware));
//
// 注意：此中间件已挂载到公开认证端点（/login、/register、/captchaImage），
// 见 router/auth_router.rs::public_auth_routes。其他敏感写操作（改密等）由业务层 Redis 限流兜底。
// 如需扩展覆盖范围，在 router/mod.rs 中通过 from_fn_with_state 挂载到目标路由分组。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use crate::middleware::normalize_api_prefix;
use crate::state::AppState;
use crate::utils::ip::extract_client_ip;

/// 取限流判定用的路由模板（去同源前缀）。
///
/// b179：`MatchedPath` 会保留 `nest` 前缀（如 `/prod-api/system/user/profile/updatePwd`），
/// 而 `sys_rate_limit.route_pattern` 与敏感档位矩阵（`SENSITIVE_LIMIT_TIERS`）全以**去前缀**
/// 模板登记。此前直接取 `as_str()` 不做归一化 ⇒ 同源部署下精确匹配必然失败、静默回退 `*`
/// 全局默认 ⇒ 改密 / TOTP / AK 轮换等严档全部失效（与 permission.rs:65 同款缺陷，那里已修）。
/// 回退分支用 `req.uri().path()`：在 nest 子路由内它已被 StripPrefix 剥离前缀，本就是去前缀的，
/// 不要再归一化（否则与 permission 的回退口径相反）。
pub(crate) fn rate_limit_route_of(req: &Request) -> String {
    req.extensions()
        .get::<axum::extract::MatchedPath>()
        .map(|p| normalize_api_prefix(p.as_str()).to_string())
        .unwrap_or_else(|| req.uri().path().to_string())
}

/// 令牌桶配置
#[derive(Clone, Copy, Debug)]
pub struct RateLimitConfig {
    /// 桶容量（最大突发请求数）
    pub capacity: u32,
    /// 每秒补充令牌数
    pub refill_per_second: f64,
}

/// 构造限流维度键：`rate_limit:{tid}:{ip}`
///
/// - `tid` 为请求者租户（取自 `Claims.tid`）；无 claims 时传 `0`（平台维度兜底）
/// - 命名与既有 Redis key 风格（`rate_limit:config:{route}`）保持一致，
///   便于后续迁移到 Redis 计数实现时沿用同一 key 布局
/// - 本键**只**用于回落 `*` 全局默认的路由（即绝大多数接口），语义与改造前逐字节等价：
///   一个客户端一份总闸
pub fn rate_limit_bucket_key(tenant_id: i64, ip: &str) -> String {
    format!("rate_limit:{tenant_id}:{ip}")
}

/// 构造**独立档位**路由的限流维度键：`rate_limit:{tid}:{ip}#{route}`
///
/// 为什么必须另起一把键（b72 缺陷修复）：`sys_rate_limit` 的行是"按路由分档"的，
/// 但桶此前只有 `(租户, IP)` 一个维度，桶参数取"本次请求命中的行"——于是
/// **紧档位会污染共享桶**：一次"租户恢复"（桶 5 / 每 20s 一个额度）之后，同客户端的
/// 域名 verify、列表查询等无关接口一起 429（b71 之后由 b72 敏感操作分档实跑 e2e 暴露，
/// 功能 71 两条断言直接红）。"独立限流"（AGENTS C.10）只有在**独立成桶**时才成立。
///
/// 分隔符用 `#` 而非 `:`：`ip` 可能是 IPv6（含冒号），`:` 分隔的键无法机械区分
/// 段边界；`#` 后的整段就是路由模板，键仍归 `rate_limit:` 前缀 ⇒
/// 监控台的键分组（`monitor_cache_handler`）口径不变。
pub fn rate_limit_route_bucket_key(tenant_id: i64, ip: &str, route: &str) -> String {
    format!("rate_limit:{tenant_id}:{ip}#{route}")
}

impl Default for RateLimitConfig {
    /// 默认：100 个突发请求，每秒补充 10 个
    fn default() -> Self {
        Self {
            capacity: 100,
            refill_per_second: 10.0,
        }
    }
}

/// 单个 IP 的令牌桶
struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
}

/// 本地令牌桶绝对硬顶（超限后拒绝新键，存量桶保留）。
const LOCAL_BUCKET_ABSOLUTE_MAX: usize = 100_000;
/// 本地令牌桶惰性清理的规模阈值（桶数超过即进入清理观察窗）。
const LOCAL_BUCKET_CLEANUP_THRESHOLD: usize = 10_000;
/// 闲置桶回收阈值（30 分钟未访问）。
const LOCAL_BUCKET_MAX_IDLE_SECS: u64 = 1800;
/// 惰性清理的最小执行间隔。
///
/// 清理会对整张 HashMap 做一次 `retain`；旧实现只要桶数超过阈值就**每次请求**都扫一遍，
/// 建桶阶段退化成 O(n²)：10 万桶的压测/攻击场景下，限流器自己会占满 CPU，且扫描期间
/// 一直持有互斥锁，后续请求全部排队。这里把全量扫描限制为最长每分钟一次，
/// 硬顶仍逐请求生效（新键在 10 万处 fail-closed），既保留内存兜底又消除放大效应。
const LOCAL_BUCKET_CLEANUP_MIN_INTERVAL: Duration = Duration::from_secs(60);

struct RateLimiterState {
    buckets: HashMap<String, TokenBucket>,
    last_cleanup: Option<Instant>,
}

/// 全局限流器（per-IP 令牌桶）
///
/// 使用 LazyLock 实现 once-only 初始化，所有请求共享同一实例。
pub struct RateLimiter {
    state: Mutex<RateLimiterState>,
}

impl RateLimiter {
    fn new() -> Self {
        Self {
            state: Mutex::new(RateLimiterState {
                buckets: HashMap::new(),
                last_cleanup: None,
            }),
        }
    }

    /// 尝试消费 1 个令牌
    ///
    /// 返回 true 表示放行，false 表示限流。
    /// 内部按时间差补充令牌（懒补充模式）。
    pub fn try_acquire(&self, key: &str, config: RateLimitConfig) -> bool {
        self.try_acquire_with_retry_after(key, config).0
    }

    /// 尝试消费 1 个令牌，并返回 429 时的建议 Retry-After 秒数
    ///
    /// 返回 (是否放行, Retry-After 秒数)。
    /// Retry-After 仅在限流时有意义，放行时为 0。
    pub fn try_acquire_with_retry_after(&self, key: &str, config: RateLimitConfig) -> (bool, u64) {
        let now = Instant::now();
        // Mutex 中毒时恢复 Guard 而非 panic，遵循项目约定（P0-New-3）
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());

        // P0-5 改进 + b705：惰性清理只按最小间隔触发，避免桶数过阈值后每次请求
        // 都对整张表做 `retain`（O(n²) CPU 放大并长期占锁）。硬顶仍逐请求检查。
        if state.buckets.len() > LOCAL_BUCKET_CLEANUP_THRESHOLD
            && state
                .last_cleanup
                .is_none_or(|t| now.duration_since(t) >= LOCAL_BUCKET_CLEANUP_MIN_INTERVAL)
        {
            let idle_threshold = Duration::from_secs(LOCAL_BUCKET_MAX_IDLE_SECS);
            state
                .buckets
                .retain(|_, bucket| now.duration_since(bucket.last_refill) <= idle_threshold);
            state.last_cleanup = Some(now);
        }
        let buckets = &mut state.buckets;
        // b349：绝对硬顶——`trusted_proxies` 配置下限流身份取自 XFF（客户端可控），
        // 伪造 XFF 每请求一个新键 ⇒ local 档 HashMap 以请求速率线性增长
        //（惰性清理只回收 30 分钟未访问的桶，稳态规模 = 最近 30 分钟新键数，
        // 千 rps × 1800s ≈ 180 万条目）。超 10 万桶即异常信号：fail-closed 拒绝
        // **新键**（存量为既有用户保留），宁可误伤此刻的新客户端也不让内存攻击
        // 得逞——正常部署远达不到该量级。Redis 档键自带 TTL 不受此害，
        // 配额绕过面由部署语义收口（trusted_proxies 仅当反代重写 XFF 时可启用，
        // 见 config.toml.example 与 deploy/README.md §7）。
        if buckets.len() >= LOCAL_BUCKET_ABSOLUTE_MAX && !buckets.contains_key(key) {
            return (false, 60);
        }

        let bucket = buckets.entry(key.to_string()).or_insert(TokenBucket {
            tokens: config.capacity as f64,
            last_refill: now,
        });

        // 按时间差补充令牌
        let elapsed = now.duration_since(bucket.last_refill);
        let refill = elapsed.as_secs_f64() * config.refill_per_second;
        bucket.tokens = (bucket.tokens + refill).min(config.capacity as f64);
        bucket.last_refill = now;

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            (true, 0)
        } else {
            // 计算恢复所需秒数：还需补充 (1.0 - tokens) 个令牌
            // 时间 = 令牌数 / 补充速率
            let retry_after = if config.refill_per_second > 0.0 {
                let needed = 1.0 - bucket.tokens;
                let secs = needed / config.refill_per_second;
                // 向上取整，最少 1 秒
                (secs.ceil() as u64).max(1)
            } else {
                // 补充速率为 0 时，给一个默认值
                60
            };
            (false, retry_after)
        }
    }

    // M-3：原 cleanup() 方法已删除（dead code）。
    // 惰性清理已在 try_acquire 中实现：HashMap 大小超过 LOCAL_BUCKET_CLEANUP_THRESHOLD
    // 且距上次清理达到 LOCAL_BUCKET_CLEANUP_MIN_INTERVAL 时，清理超过
    // LOCAL_BUCKET_MAX_IDLE_SECS 未访问的桶，无需外部调用 cleanup()。
}

/// 全局限流器单例
static RATE_LIMITER: LazyLock<RateLimiter> = LazyLock::new(RateLimiter::new);

// ==================== M-8 收口：Redis 分布式令牌桶 ====================

/// Redis 分布式令牌桶 Lua 脚本（原子执行；多实例共享配额）
///
/// 与进程内 [`RateLimiter`] **逐字段等价**：以 `HMGET tokens ts`（ts = 毫秒时间戳）
/// 取桶状态，按 `elapsed_ms` 懒补充令牌并夹取到 `capacity`；够 1 个则扣减并放行，
/// 否则返回 `ceil((1 - tokens) / refill_per_second)` 秒的 Retry-After
/// （`refill_per_second = 0` 时回落 60s，与内存实现一致，且避免除零）。
/// 每次执行刷新 `PEXPIRE`，不产生永久残留键。
///
/// 数值以 `string.format('%.6f')` 写回，避免 Lua number → Redis 参数的整数截断
/// 丢失小数令牌（那会让桶"凭空变慢"）。
const TOKEN_BUCKET_LUA: &str = r#"
local key = KEYS[1]
local capacity = tonumber(ARGV[1])
local rate = tonumber(ARGV[2])
local now_ms = tonumber(ARGV[3])
local ttl_ms = tonumber(ARGV[4])
local data = redis.call('HMGET', key, 'tokens', 'ts')
local tokens = tonumber(data[1])
local ts = tonumber(data[2])
if tokens == nil or ts == nil then
    tokens = capacity
    ts = now_ms
end
local elapsed = now_ms - ts
if elapsed > 0 then
    tokens = math.min(capacity, tokens + (elapsed / 1000.0) * rate)
    ts = now_ms
end
local allowed = 0
local retry = 0
if tokens >= 1 then
    tokens = tokens - 1
    allowed = 1
elseif rate > 0 then
    retry = math.ceil((1 - tokens) / rate)
    if retry < 1 then retry = 1 end
else
    retry = 60
end
redis.call('HSET', key, 'tokens', string.format('%.6f', tokens), 'ts', tostring(math.floor(ts)))
redis.call('PEXPIRE', key, ttl_ms)
return {allowed, retry}
"#;

/// 计算 Redis 桶键 TTL（毫秒）
///
/// TTL 取「配置值」与「桶自然补满所需秒数 × 2」的**较大者**：若 TTL 短于补满时间，
/// 桶会在尚未补满时过期并被按"满桶"重建 ⇒ 实际限流比配置更宽松（真实缺陷场景）。
fn redis_bucket_ttl_ms(config: RateLimitConfig, configured_ttl_secs: u64) -> u64 {
    let full_refill_secs = if config.refill_per_second > 0.0 {
        (config.capacity as f64 / config.refill_per_second).ceil() as u64
    } else {
        // 补充速率为 0 ⇒ 不存在"自然补满"，TTL 无需抬高
        0
    };
    configured_ttl_secs
        .max(full_refill_secs.saturating_mul(2))
        .max(1)
        .saturating_mul(1000)
}

/// 从 Redis 消费 1 个令牌（分布式令牌桶，跨实例共享配额）
///
/// 返回 `(是否放行, Retry-After 秒数)`。**不吞错**：Redis 命令失败原样返回，
/// 由调用方 fail-closed 处置（503），绝不在限流器不可用时静默放行。
pub async fn try_acquire_redis(
    redis: &mut crate::db::redis::RedisConnection,
    key: &str,
    config: RateLimitConfig,
    configured_ttl_secs: u64,
) -> Result<(bool, u64), redis::RedisError> {
    let ttl_ms = redis_bucket_ttl_ms(config, configured_ttl_secs);
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    let (allowed, retry): (i64, i64) = crate::utils::redis::cmd_timeout(
        redis::Script::new(TOKEN_BUCKET_LUA)
            .key(key)
            .arg(config.capacity)
            .arg(config.refill_per_second)
            .arg(now_ms)
            .arg(ttl_ms)
            .invoke_async(redis),
    )
    .await?;
    Ok((allowed == 1, std::cmp::max(retry, 0) as u64))
}

/// 全局限流中间件
///
/// 流程：
/// 1. 从请求扩展中提取 `ConnectInfo<SocketAddr>`，获取客户端 IP
/// 2. 复用 auth_handler::extract_client_ip 的可信代理白名单逻辑提取真实客户端 IP
///    （trusted_proxies 为空时仅信任直连 IP，不信任 XFF，防止伪造绕过限流）
/// 3. 从请求扩展中提取 `Claims.tid` 作为租户维度（无 claims → 0，平台维度兜底）
/// 4. 从数据库读取限流配置（带 Redis 缓存，5 分钟过期），失败时 fail-closed 返回 503
/// 5. 调用令牌桶 try_acquire（回落 `*` ⇒ `rate_limit:{tid}:{ip}`；独立档位 ⇒
///    `rate_limit:{tid}:{ip}#{route}`，见 [`rate_limit_route_bucket_key`]），放行或返回 429
pub async fn rate_limit_middleware(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let _trace_stage = crate::observability::trace::stage("rate_limit");
    // 复用 utils::ip::extract_client_ip 的可信代理白名单逻辑提取真实客户端 IP
    // （trusted_proxies 为空时仅信任直连 IP，不信任 XFF，防止伪造绕过限流）
    let peer_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip())
        .unwrap_or_else(|| std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
    let ip = extract_client_ip(req.headers(), peer_ip, &state.config.server.trusted_proxies);

    // 租户维度：auth 中间件（route_layer 中先于本中间件执行）已注入 Claims；
    // 公开端点（/login、/captchaImage 等）无 claims，回退到平台维度 0，保证可用
    let tenant_id = req
        .extensions()
        .get::<crate::jwt::Claims>()
        .map(|c| c.tid)
        .unwrap_or(0);
    // 从数据库读取限流配置（带 Redis 缓存）
    // 查询逻辑：先精确匹配 route_pattern=oper_url，未命中则使用 "*" 全局默认
    // 安全（P0-11）：fail-closed，Redis/DB 故障时返回 503 而非静默降级到 DEFAULT_CONFIG，
    // 避免限流配置丢失导致限流被绕过。
    // §5.35（逐文件审计 F-MW-2）：用 MatchedPath（路由模板）而非原始 path——
    //   嵌入式同源部署下原始 path 带 /prod-api 前缀，会导致 DB 中按模板登记的
    //   精确限流规则全部失配、静默回退 "*"；与 permission（MatchedPath）口径对齐。
    // b179：MatchedPath 同样带前缀，必须经 rate_limit_route_of 归一化后再查表，
    //   否则这里的"修复"反而在同源部署下让精确档位全部失配（见该函数文档）。
    let oper_url = rate_limit_route_of(&req);
    // 同一路由模板可能同时承载读接口与敏感写接口（GET 列表/详情 + POST/PUT/DELETE 写）。
    // 读方法不得消耗严格写档位（否则正常浏览会被 429 误伤）；此类路由在
    // SENSITIVE_TIER_METHOD_SCOPES 登记后，非写方法以 `*` 全局档解析并回落共享桶。
    let tier_route =
        if crate::initialize::sensitive_tier_method_allowed(&oper_url, req.method().as_str()) {
            oper_url.as_str()
        } else {
            "*"
        };
    let tier = match state
        .rate_limit_service
        .resolve_tier_for_route(tier_route)
        .await
    {
        Ok(t) => t,
        Err(e) => {
            tracing::error!("限流配置查询失败（fail-closed）: {}", e);
            return rate_limit_unavailable_response();
        }
    };
    let config = tier.config;

    // 分桶口径（b72 缺陷修复，见 [`rate_limit_route_bucket_key`] 文档）：
    // 拥有独立档位的路由各自成桶；回落 `*` 的路由沿用 (租户,IP) 共享总闸（= 改造前行为）。
    let bucket_key = if tier.own_tier {
        rate_limit_route_bucket_key(tenant_id, &ip, &oper_url)
    } else {
        rate_limit_bucket_key(tenant_id, &ip)
    };

    let (allowed, retry_after) = match state.config.rate_limit_mode() {
        // 多实例：Redis 分布式令牌桶（跨实例共享配额）；命令失败 fail-closed（503），不静默放行
        crate::config::settings::RateLimitMode::Redis => {
            // local 档误配 rate_limit.mode=redis（未注入 Redis 连接）：fail-closed
            // 与 Redis 命令失败同口径 503，不静默放行
            let Some(mut redis) = state.redis_conn.clone() else {
                tracing::error!("rate_limit.mode=redis 但未初始化 Redis 连接（fail-closed）");
                return rate_limit_unavailable_response();
            };
            match try_acquire_redis(
                &mut redis,
                &bucket_key,
                config,
                state.config.rate_limit.key_ttl(),
            )
            .await
            {
                Ok(v) => v,
                Err(e) => {
                    tracing::error!("Redis 限流执行失败（fail-closed）: {}", e);
                    return rate_limit_unavailable_response();
                }
            }
        }
        // 默认（= 现状）：进程内令牌桶，无 Redis 往返
        crate::config::settings::RateLimitMode::Local => {
            RATE_LIMITER.try_acquire_with_retry_after(&bucket_key, config)
        }
    };
    if allowed {
        next.run(req).await
    } else {
        // 429 响应包含 Retry-After 头（RFC 6585 / RFC 7231），告知客户端何时可重试
        let mut resp = (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({
                "code": 429,
                "msg": crate::tr!("error.rate_limit.too_many_requests")
            })),
        )
            .into_response();
        let headers = resp.headers_mut();
        // Retry-After 头：以秒为单位，告知客户端需等待多久才能再次发送请求
        if let Ok(val) = axum::http::HeaderValue::from_str(&retry_after.to_string()) {
            headers.insert(axum::http::header::RETRY_AFTER, val);
        }
        resp
    }
}

/// 限流依赖不可用时的统一响应（fail-closed）
///
/// 两个触发点：①限流配置查询失败（Redis/DB 故障）；②`mode = "redis"` 下 Redis 命令失败。
/// 二者都**不得**静默降级放行——限流失效即等于攻击者获准，故统一返回 503。
fn rate_limit_unavailable_response() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(serde_json::json!({
            "code": 503,
            "msg": crate::tr!("error.rate_limit.service_unavailable")
        })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// b179：限流判定的路由键必须归一化同源前缀，否则精确档位在嵌入式部署下全部失配。
    /// 这条锁取生产码视图（剥掉 `#[cfg(test)]` 段），判的是提取函数本体，而非"调用处恰好写了"。
    /// 反向证据：permission.rs:65-76 同款缺陷曾让 /prod-api/* 整体绕过 RBAC，那里已归一化；
    /// 本锁把同一纪律钉到限流中间件，防止有人把 `rate_limit_route_of` 改回裸 `as_str()`。
    #[test]
    fn rate_limit_route_key_normalizes_api_prefix() {
        let cfg = crate::common::prod_scan::Scan {
            strip_test_code: true,
            comments: crate::common::prod_scan::Comments::Blank,
            include_integration_tests: false,
            exclude: &[],
            roots: &["src/middleware"],
        };
        let text = crate::common::prod_scan::prod_file("src/middleware/rate_limit.rs", &cfg).text();
        assert!(
            text.contains("fn rate_limit_route_of("),
            "路由提取必须收敛到 rate_limit_route_of 单一实现"
        );
        // 取函数体窗口，判其 MatchedPath 分支确经归一化（不能只看文件里出现了这个名）
        let start = text
            .find("fn rate_limit_route_of(")
            .expect("提取函数必须存在");
        let end = text[start..]
            .find("\n}")
            .map(|p| p + start)
            .expect("函数边界必须存在");
        let body = &text[start..end];
        assert!(
            body.contains("normalize_api_prefix("),
            "rate_limit_route_of 的 MatchedPath 分支必须归一化前缀（b179：裸 as_str 会让敏感限流档位在同源部署下失效）"
        );
        // 中间件主流程必须调用该函数，不能自己另写一条未归一化的提取
        assert!(
            text.contains("let oper_url = rate_limit_route_of("),
            "主流程的 oper_url 必须由 rate_limit_route_of 派生"
        );
        assert_eq!(
            text.matches("MatchedPath::as_str").count(),
            0,
            "主流程不得残留裸 MatchedPath::as_str 提取（那是 b179 修复的缺陷形状）"
        );
    }

    #[test]
    fn test_token_bucket_allows_burst() {
        let limiter = RateLimiter::new();
        let config = RateLimitConfig {
            capacity: 5,
            refill_per_second: 1.0,
        };

        // 5 个突发请求应全部放行
        for _ in 0..5 {
            assert!(limiter.try_acquire("1.2.3.4", config));
        }
        // 第 6 个应被拒绝
        assert!(!limiter.try_acquire("1.2.3.4", config));
    }

    #[test]
    fn test_token_bucket_isolates_ips() {
        let limiter = RateLimiter::new();
        let config = RateLimitConfig {
            capacity: 2,
            refill_per_second: 0.0, // 不补充
        };

        // IP A 用完额度
        assert!(limiter.try_acquire("10.0.0.1", config));
        assert!(limiter.try_acquire("10.0.0.1", config));
        assert!(!limiter.try_acquire("10.0.0.1", config));

        // IP B 仍可访问
        assert!(limiter.try_acquire("10.0.0.2", config));
    }

    #[test]
    fn test_token_bucket_refills_over_time() {
        let limiter = RateLimiter::new();
        let config = RateLimitConfig {
            capacity: 1,
            refill_per_second: 1000.0, // 极快补充
        };

        assert!(limiter.try_acquire("1.1.1.1", config));
        // 立即再次请求应失败（瞬时）
        assert!(!limiter.try_acquire("1.1.1.1", config));

        // 等待少量时间后应能再次获取
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(limiter.try_acquire("1.1.1.1", config));
    }

    #[test]
    fn test_try_acquire_with_retry_after_reports_wait_seconds() {
        // 容量 1、慢补充（0.5/s）：用尽后下一次应被拒，并返回合理的 Retry-After
        let limiter = RateLimiter::new();
        let config = RateLimitConfig {
            capacity: 1,
            refill_per_second: 0.5,
        };
        let (allowed, retry_after) = limiter.try_acquire_with_retry_after("9.9.9.9", config);
        assert!(allowed, "首次请求应放行");
        assert_eq!(retry_after, 0);

        let (allowed2, retry_after2) = limiter.try_acquire_with_retry_after("9.9.9.9", config);
        assert!(!allowed2, "桶空后必须拒绝");
        // 还需补充 1.0 个令牌 / 0.5 每秒 = 2 秒（向上取整，至少 1 秒）
        assert_eq!(retry_after2, 2, "Retry-After 应反映恢复所需秒数");
    }

    #[test]
    fn test_try_acquire_with_retry_after_zero_refill_defaults_to_60() {
        // 补充速率为 0 时无法恢复，应给出默认 60s（而非除零 panic）
        let limiter = RateLimiter::new();
        let config = RateLimitConfig {
            capacity: 1,
            refill_per_second: 0.0,
        };
        let (allowed, _) = limiter.try_acquire_with_retry_after("8.8.8.8", config);
        assert!(allowed);
        let (denied, retry_after) = limiter.try_acquire_with_retry_after("8.8.8.8", config);
        assert!(!denied);
        assert_eq!(retry_after, 60, "补充速率为 0 时应回退到默认 60s");
    }

    // ---------- 多租户维度（Phase 3） ----------

    #[test]
    fn test_rate_limit_bucket_key_shape() {
        // 命名与既有 Redis key 风格一致：rate_limit:{tid}:{ip}
        assert_eq!(rate_limit_bucket_key(0, "1.2.3.4"), "rate_limit:0:1.2.3.4");
        assert_eq!(
            rate_limit_bucket_key(42, "10.0.0.9"),
            "rate_limit:42:10.0.0.9"
        );
        // 独立档位桶：`#` 后整段是路由模板；前缀仍为 rate_limit:（监控台分组不变）
        assert_eq!(
            rate_limit_route_bucket_key(0, "1.2.3.4", "/system/user/resetPwd"),
            "rate_limit:0:1.2.3.4#/system/user/resetPwd"
        );
    }

    /// b72 缺陷回归锁：**同客户端的不同档位必须互不掐断**。
    ///
    /// 旧形态（复现即红）：桶只有 `(tid,ip)` 一个维度、参数取"本次请求命中的行"，
    /// 于是 5 次/20s 的敏感操作档位会把同客户端的无关接口一起打成 429
    /// （e2e 功能 71 实测：租户恢复 → 域名 verify 429）。
    /// 修法是按档位分桶，本测试锁的是"键空间隔离"这一根因，而非某条接口的表象。
    #[test]
    fn test_own_tier_buckets_are_isolated_per_route() {
        let tight = RateLimitConfig {
            capacity: 2,
            refill_per_second: 0.05,
        };
        let loose = RateLimitConfig {
            capacity: 100,
            refill_per_second: 10.0,
        };
        let limiter = RateLimiter::new();
        let restore =
            rate_limit_route_bucket_key(7, "1.2.3.4", "/system/tenant/restore/{tenantId}");
        let verify = rate_limit_route_bucket_key(7, "1.2.3.4", "/system/tenant/domain/{id}/verify");

        // 紧档位打满 ⇒ 第三条被拒
        assert!(limiter.try_acquire_with_retry_after(&restore, tight).0);
        assert!(limiter.try_acquire_with_retry_after(&restore, tight).0);
        assert!(
            !limiter.try_acquire_with_retry_after(&restore, tight).0,
            "紧档位自身必须限流（否则 C.10 的独立限流形同虚设）"
        );
        // 关键：无关路由（不同桶）不受牵连，仍按自己的档位放行
        for _ in 0..50 {
            assert!(
                limiter.try_acquire_with_retry_after(&verify, loose).0,
                "无关接口不得被紧档位掐断（旧缺陷形态）"
            );
        }
        // 共享总闸桶与档位桶也是两套键空间（回落 `*` 的流量不会被独立档位污染）
        let shared = rate_limit_bucket_key(7, "1.2.3.4");
        assert!(limiter.try_acquire_with_retry_after(&shared, loose).0);
        assert_ne!(shared, restore);
    }

    #[test]
    fn test_token_bucket_isolates_tenants() {
        // 同一 IP、不同租户必须各自独立计数（租户 A 用尽不影响租户 B）
        let limiter = RateLimiter::new();
        let config = RateLimitConfig {
            capacity: 1,
            refill_per_second: 0.0,
        };
        let ip = "10.1.1.1";
        let (tid_a, tid_b) = (5, 6);

        assert!(limiter.try_acquire(&rate_limit_bucket_key(tid_a, ip), config));
        assert!(
            !limiter.try_acquire(&rate_limit_bucket_key(tid_a, ip), config),
            "同租户同 IP 第二次应被限流"
        );
        assert!(
            limiter.try_acquire(&rate_limit_bucket_key(tid_b, ip), config),
            "不同租户同 IP 应独立计数，仍可放行"
        );
        // 平台维度（无 claims 兜底，tid=0）同样独立
        assert!(limiter.try_acquire(&rate_limit_bucket_key(0, ip), config));
    }

    // ---------- M-8 收口：Redis 分布式令牌桶的 TTL 计算 ----------

    #[test]
    fn test_redis_bucket_ttl_never_shorter_than_full_refill() {
        // 容量 100、10/s ⇒ 自然补满需 10s ⇒ TTL 至少 20s（配置 5s 必须被抬高）
        let cfg = RateLimitConfig {
            capacity: 100,
            refill_per_second: 10.0,
        };
        assert_eq!(
            redis_bucket_ttl_ms(cfg, 5),
            20_000,
            "TTL 短于补满时间会让桶提前过期并重建 ⇒ 限流被悄悄放宽"
        );
        // 配置值更大时以配置值为准
        assert_eq!(redis_bucket_ttl_ms(cfg, 300), 300_000);
    }

    #[test]
    fn test_redis_bucket_ttl_zero_refill_keeps_configured() {
        // refill = 0 ⇒ 无"自然补满"概念，TTL 取配置值（并保留 1s 下限兜底）
        let cfg = RateLimitConfig {
            capacity: 10,
            refill_per_second: 0.0,
        };
        assert_eq!(redis_bucket_ttl_ms(cfg, 120), 120_000);
        assert_eq!(redis_bucket_ttl_ms(cfg, 0), 1_000);
    }
}
#[cfg(test)]
mod hard_cap_tests {
    use super::*;

    /// b349：local 档桶绝对硬顶——伪造 XFF 每请求一个新键的内存攻击在
    /// 10 万桶处 fail-closed（新键拒绝、存量桶保留）。可证伪：删掉硬顶分支
    /// 本用例必红（超限后的新键会成功建桶放行）。
    #[test]
    fn local_buckets_reject_new_keys_beyond_absolute_cap() {
        let limiter = RateLimiter::new();
        let cfg = RateLimitConfig {
            capacity: 10,
            refill_per_second: 1.0,
        };
        for i in 0..100_000u32 {
            let key = format!("cap:{i}");
            let (allowed, _) = limiter.try_acquire_with_retry_after(&key, cfg);
            assert!(allowed, "常规量级新键必须放行（cap:{i}）");
        }
        // 超硬顶后的**新键**一律拒绝（fail-closed，Retry-After 提示 60s）
        let (allowed, retry_after) = limiter.try_acquire_with_retry_after("cap:new-overflow", cfg);
        assert!(!allowed, "超 10 万桶的新键必须 fail-closed 拒绝");
        assert!(retry_after > 0);
        // **存量桶**不受硬顶影响（老用户继续可用）
        let (allowed, _) = limiter.try_acquire_with_retry_after("cap:0", cfg);
        assert!(allowed, "既有桶必须保留可用（硬顶只拒新键）");
    }

    /// b705：超阈值后的惰性清理必须按最小间隔节流，而不是每次请求全量 `retain`。
    /// 可证伪：删掉 `last_cleanup` 间隔判断后，清理间隔内的闲置桶会被立即回收，本用例必红。
    #[test]
    fn lazy_cleanup_is_throttled_instead_of_rescanning_every_request() {
        let limiter = RateLimiter::new();
        let cfg = RateLimitConfig {
            capacity: 10,
            refill_per_second: 1.0,
        };
        // 建到阈值 + 2 个桶：第 10002 次请求进来前 len 已越过阈值，触发首次清理并记录时间
        for i in 0..=(LOCAL_BUCKET_CLEANUP_THRESHOLD as u32 + 1) {
            let key = format!("cleanup:{i}");
            let (allowed, _) = limiter.try_acquire_with_retry_after(&key, cfg);
            assert!(allowed, "常规量级新键必须放行");
        }
        {
            let mut state = limiter.state.lock().unwrap_or_else(|e| e.into_inner());
            assert!(
                state.last_cleanup.is_some(),
                "首次越过阈值必须执行一次清理并记录时间"
            );
            state.buckets.insert(
                "cleanup:stale".to_string(),
                TokenBucket {
                    tokens: 1.0,
                    last_refill: Instant::now()
                        - Duration::from_secs(LOCAL_BUCKET_MAX_IDLE_SECS + 60),
                },
            );
        }

        // 间隔内继续建桶：不得再次全量扫描（闲置桶应仍留在表里）
        let (allowed, _) = limiter.try_acquire_with_retry_after("cleanup:within-interval", cfg);
        assert!(allowed);
        {
            let state = limiter.state.lock().unwrap_or_else(|e| e.into_inner());
            assert!(
                state.buckets.contains_key("cleanup:stale"),
                "最小清理间隔内不得每次请求全量扫描并回收闲置桶"
            );
        }

        // 模拟间隔已到：下一次请求触发清理，闲置桶被回收且时间戳刷新
        {
            let mut state = limiter.state.lock().unwrap_or_else(|e| e.into_inner());
            state.last_cleanup =
                Some(Instant::now() - LOCAL_BUCKET_CLEANUP_MIN_INTERVAL - Duration::from_secs(1));
        }
        let (allowed, _) = limiter.try_acquire_with_retry_after("cleanup:after-interval", cfg);
        assert!(allowed);
        {
            let state = limiter.state.lock().unwrap_or_else(|e| e.into_inner());
            assert!(
                !state.buckets.contains_key("cleanup:stale"),
                "距上次清理超过最小间隔后必须回收闲置桶"
            );
        }
    }
}
