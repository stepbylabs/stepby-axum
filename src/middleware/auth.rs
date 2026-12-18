// stepby-axum/src/middleware/auth.rs

use crate::common::AppError;
use crate::jwt::{Claims, JwtUtils};
use crate::middleware::request_id::RequestId;
use crate::state::AppState;
use axum::extract::{FromRequestParts, Request, State};
use axum::http::HeaderMap;
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;
use axum::middleware::Next;
use axum::response::Response;
use std::sync::Arc;
use std::time::Duration;

/// JWT 鉴权中间件（from_fn_with_state 模式，纯 Axum 原生 Tower Layer）
///
/// 校验流程：
/// 1. 提取 Authorization header（缺失返回 401）
/// 2. 解析 Bearer token（格式错误返回 401）
/// 3. JWT 签名验证 + exp 过期校验（显式 map_err 为 401，不走 anyhow → 500）
/// 4. 共享态闸门校验（blacklist / pwd_ver / sso:at / 租户运行时，单次 auth_gate_check）
/// 5. 注入 Claims 到 request extensions
///
/// 白名单通过路由结构实现：公开路由（/health, /login, /captchaImage）不挂载此中间件，
/// 受保护路由通过 .layer(from_fn_with_state(state, auth_middleware)) 挂载。
pub fn extract_bearer_token(headers: &HeaderMap) -> Result<&str, AppError> {
    let auth_header = headers
        .get(&AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| AppError::unauthorized(&crate::tr!("error.auth.token_missing")))?;

    let token = auth_header
        .strip_prefix("Bearer ")
        .ok_or_else(|| AppError::unauthorized(&crate::tr!("error.auth.token_invalid")))?;

    Ok(token)
}

pub async fn auth_middleware(
    State(state): State<Arc<AppState>>,
    mut req: Request,
    next: Next,
) -> Result<Response, AppError> {
    let _trace_stage = crate::observability::trace::stage("auth");
    // 1+2. 提取 Bearer token（纯函数，见 extract_bearer_token）
    let token = extract_bearer_token(req.headers())?;

    // P2-11：提取 request_id / 方法 / 路径（结构化日志 + 租户宽限期只读判定）
    let request_id = req
        .extensions()
        .get::<RequestId>()
        .map(|r| r.0.clone())
        .unwrap_or_default();
    let req_is_write = is_write_method(req.method());
    let req_path = req.uri().path().to_string();

    // Tier-S #3：个人访问令牌（PAT）分支。
    // 以配置前缀（默认 "sb_"，yebot 时代为 "ybt_"）区分于登录 JWT（其头以 "eyJ" base64 开头，永不冲突）。
    // 命中前缀即走 PAT 鉴权：按摘要查库校验有效性，合成带 pat_scopes 的 Claims 注入 extensions，
    // 跳过 JWT 专属的 blacklist / pwd_ver（PAT 吊销靠每请求查库即时生效）；下游全部无感复用。
    if !state.config.pat.prefix.is_empty() && token.starts_with(&state.config.pat.prefix) {
        let claims = authenticate_pat(&state, token, Some(request_id.clone())).await?;
        // Phase 3：PAT 同样受租户生命周期闸门约束（否则租户停用后凭 PAT 仍可长期访问）
        if claims.tid != 0 {
            let runtime = load_tenant_runtime_state(
                &state,
                &crate::utils::crypto::token_hash(token),
                &claims.sub,
                claims.tid,
                &request_id,
            )
            .await?;
            enforce_tenant_runtime(runtime, claims.tid, req_is_write, &req_path, &request_id)?;
        }
        // Phase 3 域名链路：PAT 会话同样校验 host 归属与 token tid 一致性
        ensure_host_tenant_consistent(host_tenant_of(&req), claims.tid)?;
        req.extensions_mut().insert(claims);
        return Ok(next.run(req).await);
    }

    // 3. JWT 签名验证 + exp 过期校验
    //    verify_token 返回 Result<Claims, JwtError>，通过 From<JwtError> for AppError 自动转为 401
    let claims = JwtUtils::verify_token(token, &state.config.jwt)?;

    // 4+5. 闸门检查：blacklist + pwd_ver + sso:at 过渡阻断 + 租户运行时状态
    //    （原 pipe 5 键收敛为单次 store.auth_gate_check；token_hash 与原 blacklist key 同一哈希，
    //     租户键仅租户用户追加查询，平台租户 tid=0 时两字段恒 None）
    //    fail-closed 策略：存储层异常时拒绝请求，避免已登出 token 继续访问
    let token_hash = crate::utils::crypto::token_hash(token);
    // 多租户 Phase 3：租户生命周期闸门（§27.4）——不依赖 JWT 声明即可让存量令牌
    // 随租户停用/删除/超期立即失效，并支持「宽限期只读」非二值状态。
    let tenant_tid = claims.tid;
    let check_tenant = tenant_tid != 0;
    // R11：命令级超时（REDIS_CMD_TIMEOUT_SECS=3s，store 内部亦管超时，此处外层兜底），
    // fail-closed：超时返回 503 拒绝请求
    let gate = tokio::time::timeout(
        Duration::from_secs(crate::db::redis::redis_cmd_timeout_secs()),
        state
            .store
            .auth_gate_check(&token_hash, &claims.sub, claims.tid),
    )
    .await
    .map_err(|_| {
        tracing::error!(
            request_id = %request_id,
            user_id = %claims.sub,
            // 批三十八：文案改档位无关——local 档下 store 为 SQL 承载（超时源为 DB 负载尖峰），
            // 旧文案「Redis 黑名单/pwd_ver」在 local 档具误导性
            "auth 闸门查询超时（fail-closed 拒绝请求；redis 档=Redis 查询/local 档=业务库查询）"
        );
        AppError::new(503, crate::tr!("error.auth.auth_unavailable"))
    })?
    .map_err(|e| {
        tracing::error!(
            request_id = %request_id,
            user_id = %claims.sub,
            error = %e,
            "Redis 黑名单/pwd_ver 查询失败（fail-closed 拒绝请求）"
        );
        AppError::new(503, crate::tr!("error.auth.auth_unavailable"))
    })?;
    // 令牌级撤权：判据的**唯一来源**是 `AuthGate::token_revoked`（b413 收敛）——
    // WS 握手与心跳复核调的是同一个函数。文案差异留在本层（HTTP 要区分原因），
    // 判定本身不得再各写一份：此前 HTTP 与 WS 各自比对字段，租户闸门只加进了 HTTP，
    // WS 连接因此可以带着已撤权的令牌继续收推送。
    if let Some(reason) = gate.token_revoked(claims.pwd_ver) {
        use crate::shared_store::TokenRevokeReason as Rev;
        return Err(match reason {
            Rev::Blacklisted => AppError::unauthorized(&crate::tr!("error.auth.token_revoked")),
            // v4-F1 过渡阻断（历史越权止血，落地裁决记录见
            // docs/optimization/all-topics-open-items-2026-09-26.md 的 §13-F1 条目）：
            // 该 JWT 的哈希命中 `sso:at:{hash}` 绑定 → 是历史阶段由 SSO token 端点签发的
            // 平台同构 JWT → 其持有者本应只被允许调 /sso/userinfo，必须拒绝进入业务路由。
            // SSO 令牌只应被 /sso/userinfo 消费（该端点自行校验绑定，不经过本中间件）。
            // 【移除条件】A 形态（不透明 access_token）上线且历史令牌全部过期
            // （一个 JWT TTL 周期）后，此分支成为死代码，可安全删除。
            Rev::SsoHistoricalToken => {
                tracing::warn!(user_id = %claims.sub, "SSO 历史访问令牌尝试访问业务路由（过渡阻断拒绝）");
                AppError::unauthorized(&crate::tr!("error.auth.token_revoked"))
            }
            // 改密后旧 token 失效校验（P0-R81-007 版本号机制）：
            // 版本号单调递增，无秒级时间戳同秒竞态——即使登录与改密发生在同一秒，
            // 版本号也已 +1，旧 token 立即失效；改密后新登录的 token 携带最新版本号。
            // pwd_ver None = 键未设置 = 不拒绝（与改造前"键缺失不拒绝"语义等价）。
            Rev::PasswordChanged => {
                AppError::unauthorized(&crate::tr!("error.auth.password_changed"))
            }
        });
    }

    // 6. 多租户 Phase 3：租户生命周期闸门（逐请求判定，存量 JWT 同样受控）
    // tenant_state/tenant_expire None = 键缺失 = Active（与原键缺失语义等价）
    if check_tenant {
        let runtime = crate::common::tenant::eval_tenant_runtime_state(
            gate.tenant_state.as_deref(),
            gate.tenant_expire.unwrap_or(0),
            chrono::Utc::now().timestamp(),
        );
        enforce_tenant_runtime(runtime, tenant_tid, req_is_write, &req_path, &request_id)?;
    }

    // 7. 多租户 Phase 3 域名链路：host 归属租户与 JWT tid 必须一致（以 token 为准，禁止静默降级）
    ensure_host_tenant_consistent(host_tenant_of(&req), claims.tid)?;

    // 8. 注入 Claims 到 request extensions，供下游 handler/中间件使用
    req.extensions_mut().insert(claims);
    Ok(next.run(req).await)
}

/// Tier-S #3：个人访问令牌（PAT）鉴权——校验并合成 Claims
///
/// 校验：功能启用 → 摘要命中有效令牌（status='0' 且未过期）→ 合成携带 `pat_scopes` 的 Claims。
/// 最近使用时间以 best-effort `tokio::spawn` 异步更新，不阻塞请求。
async fn authenticate_pat(
    state: &Arc<AppState>,
    token: &str,
    request_id: Option<String>,
) -> Result<Claims, AppError> {
    if !state.config.pat.enabled {
        // PAT 关闭：携带令牌前缀的请求一律拒绝（不回退到 JWT 分支）
        return Err(AppError::unauthorized(&crate::tr!(
            "error.auth.token_invalid"
        )));
    }
    let request_id = request_id.unwrap_or_default();
    let verified = state.pat_service.verify_token(token).await.map_err(|e| {
        tracing::error!(
            request_id = %request_id,
            error = %e,
            "PAT 鉴权查库失败（fail-closed 拒绝请求）"
        );
        AppError::new(503, crate::tr!("error.auth.auth_unavailable"))
    })?;
    let Some(v) = verified else {
        // 未命中 / 已吊销 / 已过期 → 401
        return Err(AppError::unauthorized(&crate::tr!(
            "error.auth.token_revoked"
        )));
    };
    // best-effort 更新最近使用时间：走统一后台任务范式（超时 + panic 隔离 + 失败留痕与计数），
    // 丢弃 JoinHandle 是有意 detached，但结局必须可观测（AGENTS B.6）
    let svc = state.pat_service.clone();
    let pat_id = v.pat_id.clone();
    crate::common::background::spawn_tracked(
        "pat_touch_last_used",
        crate::common::background::LIGHT_DB_BUDGET,
        Some(state.observability.metrics.clone()),
        async move {
            svc.touch_last_used(&pat_id).await;
        },
    );
    // Phase 3：PAT 同样受租户生命周期闸门约束（否则租户停用后凭 PAT 仍可长期访问）
    let pat_tid = v.tenant_id;
    Ok(Claims {
        sub: v.user_id.to_string(),
        username: v.username,
        exp: 0,
        iat: 0,
        iss: state.config.pat.prefix.clone(),
        aud: state.config.pat.prefix.clone(),
        jti: v.pat_id,
        pwd_ver: 0,
        pat_scopes: Some(v.scopes),
        // v5-N2 Phase 3：PAT 合成 Claims 的 tid 随令牌行带出（PAT 属用户级凭据，租户随用户）
        tid: pat_tid,
    })
}

/// 查询租户运行时状态（PAT 路径；JWT 路径在同一 auth_gate_check 中已内联查询以省 RTT）。
/// 存储层异常 → 503 fail-closed（拒绝请求，不静默放行）。
///
/// 复用 `auth_gate_check` 取租户两键（档位无关，store 内部处理键名构造）：
/// blacklist/pwd_ver/sso_at 字段对 PAT 无意义（PAT 吊销走每请求查库），本函数只消费
/// tenant_state/tenant_expire 两字段。
async fn load_tenant_runtime_state(
    state: &Arc<AppState>,
    token_hash: &str,
    uid: &str,
    tenant_id: i64,
    request_id: &str,
) -> Result<crate::common::tenant::TenantRuntimeState, AppError> {
    if tenant_id == 0 {
        return Ok(crate::common::tenant::TenantRuntimeState::Active);
    }
    // R11：命令级超时（store 内部亦管超时，此处外层兜底），fail-closed 503
    let gate = match tokio::time::timeout(
        Duration::from_secs(crate::db::redis::redis_cmd_timeout_secs()),
        state.store.auth_gate_check(token_hash, uid, tenant_id),
    )
    .await
    {
        Ok(Ok(g)) => g,
        Ok(Err(e)) => {
            tracing::error!(
                request_id = %request_id,
                tenant_id,
                error = %e,
                "租户运行时键查询失败（fail-closed 拒绝请求）"
            );
            return Err(AppError::new(
                503,
                crate::tr!("error.auth.auth_unavailable"),
            ));
        }
        Err(_) => {
            tracing::error!(
                request_id = %request_id,
                tenant_id,
                "租户运行时键查询超时（fail-closed 拒绝请求）"
            );
            return Err(AppError::new(
                503,
                crate::tr!("error.auth.auth_unavailable"),
            ));
        }
    };
    // tenant_state/tenant_expire None = 键缺失 = Active（与原键缺失语义等价）
    Ok(crate::common::tenant::eval_tenant_runtime_state(
        gate.tenant_state.as_deref(),
        gate.tenant_expire.unwrap_or(0),
        chrono::Utc::now().timestamp(),
    ))
}

/// 请求方法是否写操作（宽限期「只读」判定；只放行 GET/HEAD/OPTIONS）
fn is_write_method(m: &axum::http::Method) -> bool {
    !matches!(
        *m,
        axum::http::Method::GET | axum::http::Method::HEAD | axum::http::Method::OPTIONS
    )
}

/// 取出 host 归属租户（由 `tenant_host_middleware` 注入；缺失视为无上下文）
fn host_tenant_of(req: &Request) -> Option<i64> {
    req.extensions()
        .get::<crate::middleware::HostTenant>()
        .and_then(|h| h.tid())
}

/// 多租户 Phase 3 域名链路一致性校验（安全关键）：
/// - 无 host 租户上下文（`None`）→ 放行（平台 host / 未绑定域名 / 来源不可信）；
/// - host 归属 == token tid → 放行；
/// - host 归属 != token tid → **403**（以 token 为准，绝不静默改用 host 的 tid）。
pub fn ensure_host_tenant_consistent(
    host_tid: Option<i64>,
    token_tid: i64,
) -> Result<(), AppError> {
    if let Some(host) = host_tid
        && host != token_tid
    {
        tracing::warn!(
            host_tenant_id = host,
            token_tenant_id = token_tid,
            "请求 host 归属租户与登录令牌 tid 不一致（拒绝访问，禁止静默降级）"
        );
        return Err(AppError::forbidden(&crate::tr!(
            "error.tenant.host_mismatch"
        )));
    }
    Ok(())
}

/// 按租户运行时状态执行闸门（JWT 与 PAT 两条链路共用，保证行为一致）：
/// - `Active`：放行；
/// - `Grace`：仅放行读请求与登出（`*/logout`），其余写请求 403 `expired_readonly`；
/// - `Disabled`：403 `tenant.disabled` 拒绝全部请求。
fn enforce_tenant_runtime(
    runtime: crate::common::tenant::TenantRuntimeState,
    tenant_id: i64,
    is_write: bool,
    path: &str,
    request_id: &str,
) -> Result<(), AppError> {
    use crate::common::tenant::TenantRuntimeState as Rt;
    match runtime {
        Rt::Active => Ok(()),
        Rt::Grace => {
            if is_write && !path.ends_with("/logout") {
                tracing::info!(
                    request_id = %request_id,
                    tenant_id,
                    path = %path,
                    "租户处于到期宽限期：拒绝写请求（只读模式）"
                );
                Err(AppError::new(
                    403,
                    crate::tr!("error.tenant.expired_readonly"),
                ))
            } else {
                Ok(())
            }
        }
        Rt::Disabled => {
            tracing::warn!(
                request_id = %request_id,
                tenant_id,
                path = %path,
                "租户已停用/超期：拒绝请求"
            );
            Err(AppError::new(403, crate::tr!("error.tenant.disabled")))
        }
    }
}

/// 操作人提取器（从 request extensions 中提取 Claims）
///
/// 用法：`handler(State(state): State<Arc<AppState>>, operator: Operator)`
/// 中间件已将 Claims 注入 extensions，此处直接取出
///
/// R5-TYPE-16：封装内部 Claims 字段，外部统一通过 `username()`/`user_id()` 访问，
/// 避免 `operator.0.xxx` 直接穿透封装。
#[derive(Debug, Clone)]
pub struct Operator(Claims);

impl<S> FromRequestParts<S> for Operator
where
    S: Send + Sync,
{
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<Claims>()
            .cloned()
            .map(Operator)
            .ok_or_else(|| AppError::unauthorized(&crate::tr!("error.auth.login_info_missing")))
    }
}

impl Operator {
    /// 获取操作人用户名（作为业务层的 operator 参数）
    pub fn username(&self) -> &str {
        &self.0.username
    }

    /// 获取操作人用户 ID
    pub fn user_id(&self) -> &str {
        &self.0.sub
    }

    /// 操作人用户 ID 的**严格解析**（b96 单一事实源）。
    ///
    /// `sub` 由本服务签发时恒为数值用户 ID（`user_id.to_string()`），解析失败意味着
    /// 令牌形状异常（伪造/跨系统令牌）。此时必须 fail-closed 返回 401，**不得**回落成
    /// `Option::None`：服务层把 `None` 定义为"无操作人上下文 ⇒ 不做数据范围过滤"，
    /// 那会让一次畸形令牌直接变成越权读（fail-open）。**全 `src` 生产码**一律走本方法，
    /// 由形状锁 `production_code_never_parses_operator_sub_directly` 常驻钉住。
    pub fn user_id_i64(&self) -> Result<i64, AppError> {
        self.0
            .sub
            .parse::<i64>()
            .map_err(|_| AppError::unauthorized(&crate::tr!("error.auth.user_id_parse_failed")))
    }

    /// 用户认证时刻（JWT iat，UTC 秒；v3 P1'-1：consent 批准路径的 auth_time 数据源）
    pub fn iat(&self) -> usize {
        self.0.iat
    }

    /// 是否 PAT 会话（V7-E1 方案 S：审批写动作要求本人 JWT 会话，禁 PAT 代持）
    pub fn is_pat(&self) -> bool {
        self.0.pat_scopes.is_some()
    }

    /// PAT scope 列表（非 PAT 返回 None）。
    /// b320：handler 层逐键/逐域权限判定必须经 `permission::effective_perm_allows`
    /// 消费本访问器做 scope 交集——禁止只用用户权限串判定（超管属主的受限令牌
    /// 会借"仅登录"路径绕过 scope 约束）。
    pub fn pat_scopes(&self) -> Option<&[String]> {
        self.0.pat_scopes.as_deref()
    }

    /// v5-N2 Phase 1：获取租户 ID（当前恒 0 = 平台单租户；
    /// 多租户 Phase 2 立项后 Repository 过滤层据此注入 tid 条件）
    pub fn tenant_id(&self) -> i64 {
        self.0.tid
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn test_extract_bearer_token_missing_header() {
        let headers = HeaderMap::new();
        let err = extract_bearer_token(&headers).unwrap_err();
        assert_eq!(
            err.code, 401,
            "缺失 Authorization header 必须返回 401（token_missing）"
        );
    }

    #[test]
    fn test_extract_bearer_token_non_bearer_prefix() {
        let mut headers = HeaderMap::new();
        // 形如 Basic / 无 Bearer 前缀 → 401（token_invalid）
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_static("Basic abcdef123456"),
        );
        let err = extract_bearer_token(&headers).unwrap_err();
        assert_eq!(err.code, 401, "非 Bearer 前缀必须返回 401（token_invalid）");
    }

    #[test]
    fn test_extract_bearer_token_empty_bearer() {
        // "Bearer " 后无 token：strip_prefix 成功但 remainder 为空 → 返回 Ok("")
        // 注意：空 token 不会在此阶段被拒，但会在后续 verify_token（解码失败）处返回 401，
        // 整体请求仍被拒绝。此处仅断言前缀解析阶段的纯行为。
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer "));
        assert_eq!(extract_bearer_token(&headers).unwrap(), "");
    }

    #[test]
    fn test_extract_bearer_token_ok() {
        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig"),
        );
        assert_eq!(
            extract_bearer_token(&headers).unwrap(),
            "eyJhbGciOiJIUzI1NiJ9.payload.sig"
        );
    }

    #[tokio::test]
    async fn test_operator_rejects_when_claims_absent() {
        // 未经过 auth_middleware（extensions 中没有 Claims）→ Operator 提取必须 401
        let req = axum::http::Request::builder().body(()).unwrap();
        let (mut parts, _body) = req.into_parts();
        let err = Operator::from_request_parts(&mut parts, &())
            .await
            .unwrap_err();
        assert_eq!(
            err.code, 401,
            "缺少 Claims 时 Operator 提取必须返回 401（login_info_missing）"
        );
    }

    #[tokio::test]
    async fn test_operator_extracts_claims() {
        let req = axum::http::Request::builder().body(()).unwrap();
        let (mut parts, _body) = req.into_parts();
        let claims = Claims {
            sub: "42".to_string(),
            username: "alice".to_string(),
            exp: 0,
            iat: 0,
            iss: "stepby".to_string(),
            aud: "stepby".to_string(),
            jti: "jti-1".to_string(),
            pwd_ver: 0,
            pat_scopes: None,
            tid: 0,
        };
        parts.extensions.insert(claims);
        let operator = Operator::from_request_parts(&mut parts, &()).await.unwrap();
        assert_eq!(operator.user_id(), "42");
        assert_eq!(operator.username(), "alice");
        assert_eq!(operator.tenant_id(), 0, "v5-N2 Phase 1：tid 默认平台租户 0");
    }

    fn claims_with_sub(sub: &str) -> Claims {
        Claims {
            sub: sub.to_string(),
            username: "alice".to_string(),
            exp: 0,
            iat: 0,
            iss: "stepby".to_string(),
            aud: "stepby".to_string(),
            jti: "jti-sub".to_string(),
            pwd_ver: 0,
            pat_scopes: None,
            tid: 7,
        }
    }

    /// 严格解析：数值 sub 正常返回，畸形 sub 必须 401（fail-closed）。
    ///
    /// 可证伪：把实现改回 `.parse().ok()`（返回 Option）时本用例编译失败/或若改成
    /// `unwrap_or(0)`，第二条断言会拿到 Ok(0) 而变红——两种退化都绕不过去。
    #[test]
    fn operator_user_id_parse_is_strict_and_fails_closed() {
        let ok = Operator(claims_with_sub("42"));
        assert_eq!(ok.user_id_i64().expect("数值 sub 应解析成功"), 42);

        let bad = Operator(claims_with_sub("alice@example.com"));
        let err = bad.user_id_i64().expect_err("非数值 sub 必须拒绝");
        assert_eq!(err.code, 401, "畸形 sub 必须 401，实际 {err}");
        assert!(
            !err.message.is_empty(),
            "401 必须带可解析的提示（i18n 键缺失会暴露为空串）"
        );
    }

    /// 形状锁的检测器（正反两向都要能判）：只认**代码**里的两种裸解析形状。
    fn direct_sub_parse_hits(text: &str) -> Vec<(usize, String)> {
        // b427：判据必须在**折叠空白**的视图上做。旧实现按行 `code.contains("user_id().parse")`，
        // 而 rustfmt 完全可能把链式调用折成
        //     operator
        //         .user_id()
        //         .parse()
        // 三行——`my_session_logout` 正是这种写法（b427 实测），于是"生产码里唯一一处
        // 绕过 `user_id_i64()` 的地方"从来没被这把锁看见。**判据假设了排版，就等于只覆盖
        // 一种排版**（与 b426 的 `\.route\(\s*"` 漏夹注释同一族）。
        //
        // 折叠时保留 `compact[i]` → 原文字节偏移的映射，命中后仍能回报行号与原文。
        let mut compact = String::new();
        let mut origin: Vec<usize> = Vec::new();
        // 行注释先剥掉（采集面 `Scan::default()` 已抹注释，这里是为直接喂原文的自检用例
        // 保持自足；块注释由上游 `prod_scan` 处理）。
        let stripped: String = text
            .lines()
            .map(|l| l.split("//").next().unwrap_or(""))
            .collect::<Vec<_>>()
            .join("\n");
        for (byte_idx, ch) in stripped.char_indices() {
            if ch.is_whitespace() {
                continue;
            }
            // `compact` 的每个**字节**都要有映射（`match_indices` 返回字节偏移，
            // 中文等多字节字符会让"按字符计数"的映射错位——b427 首版实测越界 panic）。
            for _ in 0..ch.len_utf8() {
                origin.push(byte_idx);
            }
            compact.push(ch);
        }
        let needle_parse = concat!("user_id().", "parse");
        let needle_fn = concat!("fnparse_", "user_id");
        let mut out: Vec<(usize, String)> = Vec::new();
        for needle in [needle_parse, needle_fn] {
            for (idx, _) in compact.match_indices(needle) {
                let orig = origin[idx];
                // 行号在 stripped 上算（剥离注释后字节偏移已变，但**行数不变**），
                // snippet 回原文取同号行，报错时给人看的是真实代码。
                let line = stripped[..orig].matches('\n').count() + 1;
                let snippet = text
                    .lines()
                    .nth(line.saturating_sub(1))
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if !out.iter().any(|(l, _)| *l == line) {
                    out.push((line, snippet));
                }
            }
        }
        out.sort_by_key(|(line, _)| *line);
        out
    }

    #[test]
    fn sub_parse_detector_is_falsifiable() {
        let synthetic = "fn parse_user_id(sub: &str) -> i64 { 0 }\nlet a = operator.user_id().parse::<i64>().ok();\n// operator.user_id().parse in comment\nlet b = operator.user_id_i64()?;";
        let hits = direct_sub_parse_hits(synthetic);
        assert_eq!(
            hits.len(),
            2,
            "合成违规必须被抓到 2 处（注释与合规写法不得计入），实际 {hits:?}"
        );
        assert!(
            direct_sub_parse_hits("let ok = operator.user_id_i64()?;").is_empty(),
            "合规写法不得误报"
        );

        // b427：**跨行链式**形态必须同样被抓。rustfmt 会把
        //     operator
        //         .user_id()
        //         .parse()
        // 折成三行，旧实现按行 `contains("user_id().parse")` 完全看不见——
        // 实测因此漏掉 25 处生产码（含 `my_session_logout` 那唯一的运行时裸解析）。
        let multiline = "fn f(operator: &Operator) -> Result<i64, AppError> {\n    let id: i64 = operator\n        .user_id()\n        .parse::<i64>()\n        .map_err(|_| AppError::internal(\"x\"))?;\n    Ok(id)\n}";
        let ml_hits = direct_sub_parse_hits(multiline);
        assert_eq!(
            ml_hits.len(),
            1,
            "跨行链式裸解析必须被抓（判据不得假设排版）: {ml_hits:?}"
        );
        assert_eq!(
            ml_hits[0].0, 3,
            "行号必须指向违规的 `.user_id()` 那一行: {ml_hits:?}"
        );

        // 折叠视图不得把中文多字节字符算错位（首版按字符计数映射字节偏移 ⇒ 越界 panic）
        let cn = "// 中文注释占位\nfn f(operator: &Operator) -> Result<i64, AppError> {\n    operator\n        .user_id()\n        .parse::<i64>()\n        .map_err(|_| AppError::internal(\"x\"))\n}";
        assert_eq!(
            direct_sub_parse_hits(cn).len(),
            1,
            "多字节前缀下的跨行形态仍须命中"
        );
    }

    /// 常驻形状锁：**全 `src` 生产码**不得再出现"裸解析 sub 并回落 None"的形状。
    ///
    /// 立据：`None` 在数据范围服务里表示"无操作人上下文 ⇒ 不过滤"（fail-open）。
    /// b96 立这把锁时采集面只有 `src/handler/**`，而 `src/ai/handler.rs` 在 `src/ai/` 下
    /// ⇒ 四处 `operator.user_id().parse().unwrap_or(0)` 从来不在视野里（b97 实测）。
    /// 采集面改由 `prod_scan` 派生（`#[cfg(test)]` 刀口 + 测试专用模块剔除），
    /// 体量下限由 `require_volume` 硬判——"扫不到文件"必须响亮失败，不得读成零违规。
    #[test]
    fn production_code_never_parses_operator_sub_directly() {
        use crate::common::prod_scan::{Scan, prod_files, require_volume};
        let files = prod_files(&Scan::default());
        require_volume(&files, 350, 50_000, "操作者 sub 裸解析锁（全 src 生产码）");
        let mut hits = Vec::new();
        for f in &files {
            for (line, snippet) in direct_sub_parse_hits(&f.text()) {
                hits.push(format!("{}:{line} {snippet}", f.rel));
            }
        }
        assert!(
            hits.is_empty(),
            "生产码出现裸解析操作者 sub（fail-open 形状）：\n{}",
            hits.join("\n")
        );
    }
}
