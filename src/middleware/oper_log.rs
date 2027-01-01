// stepby-axum/src/middleware/oper_log.rs
//! 操作日志记录中间件（Axum 原生 Tower Layer，from_fn_with_state 模式）
//!
//! 设计要点：
//! - 仅记录写操作（POST/PUT/DELETE），GET 请求不记录
//! - 从 request extensions 提取 Claims（由 auth_middleware 注入），获取操作人信息
//! - 从 MatchedPath 提取路由路径，推断业务模块标题
//! - 读取请求体作为 oper_param（脱敏 password 等敏感字段）
//! - 读取响应体作为 json_result（脱敏 token/phone/idCard 等敏感字段，限制最大 2KB，超出截断）
//! - 通过 user_name 异步查询部门名称（dept_name）
//! - 使用 tokio::spawn 异步写入日志，不阻断主流程（spawn 内 catch_unwind 防 panic 击溃 worker）
//! - 记录请求耗时（cost_time）
//! - 操作失败时记录 error_msg，status=1
//!
//! 挂载位置：permission_middleware 之后（layer 顺序：auth → permission → oper_log）
//! 确保只有通过权限校验的请求才记录日志。

use std::net::SocketAddr;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::{Body, HttpBody, to_bytes};
use axum::extract::{ConnectInfo, MatchedPath, Request, State};
use axum::http::{HeaderMap, Method};
use axum::middleware::Next;
use axum::response::Response;
use futures::FutureExt;

use crate::common::error::ServiceError;
use crate::service::sys_oper_log_service::OperLogRecord;
use crate::state::AppState;
use crate::utils::ip::extract_client_ip;
// C9（日志脱敏强制）统一出口：脱敏函数自本文件迁移至 utils::masking（行为不变），
// 经别名保持原有调用点与单测引用（mask_phone 等）零改动。
use crate::utils::masking::{
    log_mask_bankcard as mask_bankcard, log_mask_email as mask_email,
    log_mask_idcard as mask_idcard, log_mask_phone as mask_phone,
};

/// 「目标租户单元」：中间件在请求处理前注入到 request extensions，
/// handler 在确知「被操作资源所属租户」时写入，中间件在 `next.run` 返回后读取并落库。
///
/// 多租户 Phase 3：操作者租户（`Claims.tid`）与目标资源租户不同（平台代管）时，
/// 审计日志记录 `target_tenant_id` = 被操作资源租户，使资源所属租户也能检索到该操作；
/// 二者相同或无 handler 写入时为 `None`。
///
/// 内部用 `AtomicI64` + `UNSET` 哨兵（此前是 `Arc<Mutex<Option<i64>>>`）。
///
/// **为什么换**：`Mutex` 有"中毒"这一第三态，而旧实现的两支读取路径都把它折回了正常值——
/// `if let Ok(mut guard) = self.0.lock()`（写侧：中毒 ⇒ 静默不写）与
/// `self.0.lock().ok().and_then(...)`（读侧：中毒 ⇒ 读成"handler 没写目标租户"）。
/// 于是"前一个 panic 弄坏了这把锁"与"这次操作没有跨租户目标"在审计行里**逐字节同形**，
/// 平台代管操作的归属就此静默丢失且无从归因（b149 项 18；AGENTS「失败不得折成正常值」）。
/// 原子量没有中毒态，这个失败模式在类型上不存在——比"记得处理 `PoisonError`"更便宜也更可靠。
#[derive(Clone, Debug)]
pub struct TargetTenant(pub Arc<std::sync::atomic::AtomicI64>);

/// "尚未写入目标租户"的哨兵。取 `i64::MIN` 而不是 `0`：**`0` 是合法的平台租户号**，
/// 拿它当"没有"会把平台代管操作写成未记录（AGENTS ㉓：哨兵值必须落在值域之外）。
const UNSET_TENANT: i64 = i64::MIN;

impl TargetTenant {
    /// 创建空单元（哨兵表示未记录目标租户）
    pub fn new() -> Self {
        Self(Arc::new(std::sync::atomic::AtomicI64::new(UNSET_TENANT)))
    }

    /// handler 侧写入被操作资源所属租户
    ///
    /// 无失败通道（原子 store），因此"审计字段没写到"这一族在这里结构上不可能。
    pub fn set(&self, tenant_id: i64) {
        self.0
            .store(tenant_id, std::sync::atomic::Ordering::Relaxed);
    }

    /// 中间件侧读取目标租户；未写入时返回 `None`
    ///
    /// `Relaxed` 足够：写侧与读侧同处一条请求的 future 内（中间件在 `next.run` 返回后读），
    /// 先后关系由任务本身给出，不依赖这里的内存序。
    pub fn get(&self) -> Option<i64> {
        let v = self.0.load(std::sync::atomic::Ordering::Relaxed);
        (v != UNSET_TENANT).then_some(v)
    }
}

/// `Default` 必须**手写**：`#[derive(Default)]` 会给 `AtomicI64` 装上 `0`，
/// 而 `0` 是平台租户号——"没记录"就变成了"归属平台租户"。
impl Default for TargetTenant {
    fn default() -> Self {
        Self::new()
    }
}

/// 提取器实现：handler 通过 `TargetTenant` 参数注入即可写入目标租户，
/// 无需手工访问 extensions（未注入时返回独立空单元，写入不生效但不报错）。
impl<S> axum::extract::FromRequestParts<S> for TargetTenant
where
    S: Send + Sync,
{
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        Ok(parts
            .extensions
            .get::<TargetTenant>()
            .cloned()
            .unwrap_or_else(TargetTenant::new))
    }
}

/// 日志记录的请求体/响应体阈值（超出则记录截断警告）
/// 原 64KB 过小，正常请求体（如富文本通知、菜单配置）会被静默丢弃，导致日志缺失且转发空体。
const MAX_BODY_BYTES: usize = 1024 * 1024; // 1MB
/// 请求体/响应体读取硬上限（对齐全局 DefaultBodyLimit 10MB，确保转发完整不丢失）
const BODY_READ_LIMIT: usize = 10 * 1024 * 1024; // 10MB
/// 日志字段最大保存字符数（超出截断）
///
/// b138：外带审计（`common::egress_audit`）与中间件是同表的两条写入路径，必须共用
/// 同一份脱敏与截断口径，故本常量与下述三个助手改为 `pub(crate)`。
pub(crate) const MAX_LOG_FIELD_LEN: usize = 2000;
/// 操作日志异步写入的超时上限（R6-RUST-13）
/// 超时后 spawn 任务直接放弃，避免日志写入卡死导致 spawn 任务累积
const OPER_LOG_TIMEOUT: Duration = Duration::from_secs(5);

/// 解析响应体的**已知长度**（b668 修复 b477 引入的审计盲区）。
///
/// b477 为保护流式导出（`Body::from_stream`，size_hint 上界未知）免于 `to_bytes` 失败丢响应，
/// 在“响应无 Content-Length 头”时一律跳过缓冲、把 `json_result` 记成占位符。
/// 但 Axum 的 `Json`/`Bytes` 响应在真机 HTTP/1.1 下通常**不带** `Content-Length` 头
/// （由 hyper 选择 chunked 发送），其 `Body` 的 `size_hint` 却是精确值——把两者混为一谈
/// 会让几乎所有写操作的 `json_result` 退化成 `[streaming response, not buffered]`，
/// 业务错误消息（`json_result.msg`）随之丢失，`oper-log-audit` 的 `msg` 判据全部失配。
///
/// 口径：头长度与 size_hint 精确值取较大者（两者任一存在即可判定已知大小）；
/// 只有真正未知大小（无头且 size_hint 上界缺失/不精确）才返回 `None`，走直传分支。
fn resolve_resp_body_len(header_len: Option<usize>, body: &Body) -> Option<usize> {
    let hint = body.size_hint();
    let exact = match (hint.lower(), hint.upper()) {
        (lower, Some(upper)) if lower == upper => usize::try_from(upper).ok(),
        _ => None,
    };
    match (header_len, exact) {
        (Some(h), Some(e)) => Some(h.max(e)),
        (Some(h), None) => Some(h),
        (None, Some(e)) => Some(e),
        (None, None) => None,
    }
}

/// 安全截断字符串到指定字节数，确保不截断在 UTF-8 字符中间（C-1 新 P0）
///
/// `String::truncate(new_len)` 在 `new_len` 不在 UTF-8 字符边界时会 panic；
/// 此函数回退到最近的字符边界，并附加 `...(truncated)` 标记。
///
/// b349：**标记预算必须在截断额内预留**——原实现先截满 `max_bytes` 再追加
/// 14 字节标记 ⇒ 结果最长 `max_bytes + 14`；`MAX_LOG_FIELD_LEN = 2000` 恰是
/// `sys_oper_log` 的 `oper_param`/`json_result` 列宽（VARCHAR(2000)），MySQL
/// STRICT 模式下 1406 Data too long ⇒ **整行审计插入失败**，重试 3 次同错
/// 后丢弃——恰恰是内容最"有料"的超长请求在审计面上系统性缺行，且防御代码
/// 本身是诱因。预留后结果恒 ≤ max_bytes，一处改全 callers（6 个调用点）继承。
pub(crate) fn safe_truncate(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    const MARKER: &str = "...(truncated)";
    // 标记占掉的预算从截断额内预留；极端小 max_bytes（< 标记长）时宁缺标记不超预算
    let budget = max_bytes.saturating_sub(MARKER.len());
    let mut end = budget.min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let mut result = s[..end].to_string();
    if s.len() > end && MARKER.len() <= max_bytes {
        result.push_str(MARKER);
    }
    debug_assert!(result.len() <= max_bytes, "safe_truncate 超预算");
    result
}

/// 操作日志记录中间件
///
/// 机器遥测上报通道（不入操作日志：已有专属存储与审计面）。
/// 匹配 normalize_api_prefix 之后的路由模板；精确枚举而非前缀通配，避免误伤业务写接口。
fn is_telemetry_path(path: &str) -> bool {
    matches!(path, "/monitor/frontendError/report")
}

/// 仅对 POST/PUT/DELETE 请求记录日志，GET 请求直接放行。
pub async fn oper_log_middleware(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let _trace_stage = crate::observability::trace::stage("oper_log");
    let method = req.method().clone();
    // 归一化 nest 前缀（/prod-api|/dev-api|/stage-api）：模块推断按去前缀的路由模板匹配，
    // 否则同源部署下所有操作日志都会被推断为"其他"（W-1 同源缺陷）。
    // ⚠ 末句 `unwrap_or_default()` **不是**本批消除的那一族"读不出来折成空"（负结论按实登记，
    // 台账 b157 §3）：`MatchedPath` 缺失只发生在路由本身没匹配上（404/未注册路径），那一刻
    // **确实没有**路由模板——空串是这件事的真实取值，而不是对故障的猜测。它的后果也只到
    // "模块列显示『其他』"为止，不参与任何授权或租户边界判定；给它补一条 WARN 会让每条 404
    // 都多一行噪声（⑯(c)：前提不成立的判据是每轮产出噪声的负资产）。
    let matched_path = req
        .extensions()
        .get::<MatchedPath>()
        .cloned()
        .map(|p| crate::middleware::normalize_api_prefix(p.as_str()).to_string())
        .unwrap_or_default();

    // 仅记录写操作；例外：**带 `delete=true` 的 GET** 是有副作用的下载后删除
    // （`/common/download`）。method 判据看不见 query，旧实现让这条删除在审计面
    // 零记录（b339）：内部人员逐个下载删除即可清掉证据文件而无任何 oper_log 行。
    let destructive_get = is_destructive_get(&method, req.uri().query());
    if !is_write_method(method.clone()) && !destructive_get {
        return next.run(req).await;
    }

    // b69 审计降噪：机器遥测通道不入操作日志。
    // `/monitor/frontendError/report`（前端 vitals/错误批量上报）每次页面导航都会 POST 数次，
    // 全部落入 oper_log 后把「操作审计」刷成遥测流水（实证：本机库最近 100 条中 97 条是该
    // 上报，10 万总量大头同源）——真实失败审计信号（400/403/404 探针与业务错误）被淹没。
    // 遥测已有专属存储与审计面（sys_frontend_error 表 + 前端错误列表/统计页），此处排除属
    // **重复记录治理**而非功能裁剪：上报链路本身不变。
    if is_telemetry_path(&matched_path) {
        return next.run(req).await;
    }

    // 提取操作人信息（auth_middleware 已注入 Claims）
    // 必须在 req.into_parts() 之前从 extensions 读取
    let (oper_name, operator_type, user_id, operator_tid) = req
        .extensions()
        .get::<crate::jwt::Claims>()
        .map(|c| (c.username.clone(), 1i32, c.sub.clone(), c.tid))
        .unwrap_or_else(|| {
            (
                crate::tr!("error.oper_log.anonymous").to_string(),
                0,
                String::new(),
                0i64,
            )
        });

    // 提取客户端真实 IP（含可信代理白名单 + XFF 链校验）
    let peer_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip())
        .unwrap_or_else(|| std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
    let headers: HeaderMap = req.headers().clone();
    let oper_ip = extract_client_ip(&headers, peer_ip, &state.config.server.trusted_proxies);
    // b349：终端指纹（512B 截断，与 sys_frontend_error MAX_USER_AGENT_LEN 同口径）——
    // 会话被盗用时区分"同 IP 脚本操作"与真实终端（此前操作审计只有 IP 无 UA，
    // 与登录日志对账缺关联键）
    let user_agent = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .map(|ua| safe_truncate(ua, 512))
        .unwrap_or_default();

    // P0-M2 修复：记录 path + query string，确保角色授权等通过 query 传参的操作可审计
    // 原 `req.uri().path()` 丢弃 query，导致 cancelAll/selectAll 等接口的 oper_param 为空。
    // b280：query 里可能夹带凭据（token/password/code/secret/...），整段落 sys_oper_log
    // 等于把凭据写进可导出的审计表。走 `sanitize_oper_url` 只删凭据键的参数对、保留
    // 其它参数原值——审计面与脱敏两者兼得（与遥测 page_url 全遮蔽口径不同）。
    let oper_url = crate::common::redact::sanitize_oper_url(
        &req.uri()
            .path_and_query()
            .map(|s| s.to_string())
            .unwrap_or_else(|| req.uri().path().to_string()),
    );
    let title = infer_module_title(&matched_path);
    let business_type = if destructive_get {
        // DELETE 语义：审计页按"删除"归类检索
        3
    } else {
        infer_business_type(method.clone(), &matched_path)
    };
    let start = Instant::now();

    // 查询 IP 归属地（mmdb 文件不存在或查询失败时返回空字符串）
    let oper_location = state.ip_locator.locate(&oper_ip);

    // 读取请求体（用于 oper_param + 提取 ID 用于审计快照）
    // SEC-006：检查 Content-Length，超大请求体不缓冲直接透传，避免 10MB×并发数 的内存放大
    let (mut parts, body) = req.into_parts();
    // 多租户 Phase 3：注入「目标租户单元」，供 handler 写入被操作资源所属租户
    let target_tenant = TargetTenant::new();
    parts.extensions.insert(target_tenant.clone());
    let req_content_length = parts
        .headers
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);

    let (oper_param, body_bytes_for_snapshot, req) = if req_content_length > MAX_BODY_BYTES {
        // 超大请求体：直接透传，不缓冲，仅记录大小标记
        tracing::debug!(
            len = req_content_length,
            threshold = MAX_BODY_BYTES,
            "请求体超过日志阈值，跳过缓冲直接透传，oper_param 记录大小标记"
        );
        let oper_param = format!("[body too large: {} bytes, skipped]", req_content_length);
        let req = Request::from_parts(parts, body);
        (oper_param, None, req)
    } else {
        // 正常请求体：读取并脱敏
        let body_bytes = match to_bytes(body, BODY_READ_LIMIT).await {
            Ok(bytes) => bytes,
            Err(e) => {
                // b408：请求体读不出来时**不得把空体转发给下游**。
                //
                // 改造前这里转发空字节并注一句"不改 HTTP 契约"，实际结果恰好相反：
                // 下游 `Json`/`ValidatedJson` 收到 EOF，按"畸形 JSON"回 400
                // 「请求参数解析失败」；而同一份超限请求若带 Content-Length
                // （走上面的透传分支）会得到 413「请求体过大」。同一失败原因两种结论，
                // 客户端无法区分"内容坏了"与"太大"，代理/SDK 的重试策略也按 400 处理。
                //
                // 语义上此刻已经确定的事实是"体超过我们允许审计缓冲的上限"，
                // 正确的结局是 fail-closed 返回 413（与提取器契约同一文案单一事实源），
                // 而不是让一个被清空的请求继续往下走。审计行不落：没有任何业务操作发生。
                tracing::warn!(
                    error = %e,
                    limit = BODY_READ_LIMIT,
                    "读取请求体失败（超过读取上限），按 413 拒绝（fail-closed，不转发空体）"
                );
                return crate::common::response::status_error(
                    axum::http::StatusCode::PAYLOAD_TOO_LARGE,
                    crate::common::extract::rejection_message(
                        axum::http::StatusCode::PAYLOAD_TOO_LARGE,
                    ),
                );
            }
        };
        if body_bytes.len() > MAX_BODY_BYTES {
            tracing::warn!(
                len = body_bytes.len(),
                threshold = MAX_BODY_BYTES,
                "请求体超过日志阈值，oper_param 字段将截断记录"
            );
        }
        // 读失败分支已在上面 fail-closed 返回（b408），此处只有"读成功"一种结局：
        // 空体与读失败不再需要在本字段上区分（失败不再产生日志行）。
        let oper_param = sanitize_param(String::from_utf8_lossy(&body_bytes).to_string());
        // 保留 body_bytes 副本用于提取 ID（审计快照），仅 PUT 请求需要
        let body_for_snapshot = if method == Method::PUT {
            Some(body_bytes.clone())
        } else {
            None
        };
        let req = Request::from_parts(parts, Body::from(body_bytes));
        (oper_param, body_for_snapshot, req)
    };

    // 提取记录 ID：优先从 URL 路径末段解析，若失败则从请求体 JSON 提取
    // 适用场景：PUT /system/config（ID 在 body 的 configId 字段）、PUT /system/user/profile/resetPwd（body userId）等
    let record_id = extract_record_id(&oper_url, body_bytes_for_snapshot.as_deref());

    // 捕获变更前数据快照 Value（仅 PUT/DELETE 请求）
    // 同时用于：① oper_before 字段；② PUT 成功后与变更后快照比对得到字段级 diff
    let before_value =
        capture_before_snapshot(&state, &method, &oper_url, record_id, operator_tid).await;
    let oper_before = match &before_value {
        Some(v) => safe_truncate(&audit_value_json("oper_before", v), MAX_LOG_FIELD_LEN),
        None => String::new(),
    };

    // 执行请求
    let response = next.run(req).await;

    // 多租户 Phase 3：读取 handler 写入的目标租户；与操作者租户相同则不记录（NULL）
    let target_tenant_id = target_tenant.get().filter(|t| *t != operator_tid);

    // 计算耗时
    let cost_time = start.elapsed().as_millis() as i64;

    // 读取响应体（用于 json_result）
    // SEC-006：检查 Content-Length，超大响应体不缓冲直接透传，避免内存放大
    let (resp_parts, resp_body) = response.into_parts();
    // b477：`None` = 响应没有 Content-Length（chunked / 流式）⇒ **大小未知**。
    // 原实现用 `unwrap_or(0)` 把它和"0 字节响应"混成一档，于是流式响应会掉进
    // "正常缓冲"分支；一旦实际长度超过 `BODY_READ_LIMIT`，`to_bytes` 失败后 body
    // 已被消费、无法透传 ⇒ 客户端收到 **200 + 空响应体**（CSV/文本流式导出必现）。
    // 现在把三态分明：无头 = 不缓冲、直传（只为一条日志字段冒丢数据的风险不成立）。
    let resp_content_length: Option<usize> = resp_parts
        .headers
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<usize>().ok());

    // T-03：二进制响应（xlsx 导出、文件下载等）跳过缓冲与文本脱敏，
    // 避免乱码入库与无谓的内存/CPU 消耗，仅记录类型与大小占位符
    let resp_content_type = resp_parts
        .headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let is_textual = resp_content_type.is_empty()
        || resp_content_type.contains("json")
        || resp_content_type.starts_with("text/")
        || resp_content_type.starts_with("application/x-www-form-urlencoded");

    // b668：响应是否可安全缓冲不能只看 Content-Length 头——Axum Json 响应在真机通常无此头，
    // 但 Body::size_hint 精确；只有真正未知大小的流式 body 才走直传分支（见 resolve_resp_body_len）。
    let known_resp_len = resolve_resp_body_len(resp_content_length, &resp_body);

    let (json_result_raw, response) = if !is_textual {
        let json_result_raw = match known_resp_len {
            Some(len) if len > 0 => {
                format!("[binary: {}, {} bytes, skipped]", resp_content_type, len)
            }
            _ => format!("[binary: {}, skipped]", resp_content_type),
        };
        let response = Response::from_parts(resp_parts, resp_body);
        (json_result_raw, response)
    } else if known_resp_len.is_some_and(|len| len > MAX_BODY_BYTES) {
        // 超大响应体：直接透传，不缓冲
        let len = known_resp_len.unwrap_or(0);
        tracing::debug!(
            len,
            threshold = MAX_BODY_BYTES,
            "响应体超过日志阈值，跳过缓冲直接透传"
        );
        let json_result_raw = format!("[response too large: {} bytes, skipped]", len);
        let response = Response::from_parts(resp_parts, resp_body);
        (json_result_raw, response)
    } else if known_resp_len.is_none() {
        // b477：已知长度也不可得（无 Content-Length 且 size_hint 不精确）⇒ 大小未知，
        // **不缓冲直接透传**。`to_bytes` 一旦失败，body 已被消费、无法透传 —— 原实现把失败
        // 折成空字节却原样回传 200，客户端收到 "200 + 空响应体"（流式 CSV/文本导出超 10MB 必现）：
        // 数据静默丢失。损失只是这一条日志的 json_result（记占位），换响应完整性。
        tracing::debug!(
            content_type = %resp_content_type,
            "响应无已知长度（流式），跳过缓冲直接透传（json_result 记占位）"
        );
        let json_result_raw = "[streaming response, not buffered]".to_string();
        let response = Response::from_parts(resp_parts, resp_body);
        (json_result_raw, response)
    } else {
        // 正常响应体：读取并脱敏
        let (resp_bytes, resp_read_err) = match to_bytes(resp_body, BODY_READ_LIMIT).await {
            Ok(bytes) => (bytes, None),
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    limit = BODY_READ_LIMIT,
                    "读取响应体失败，json_result 记为读取失败哨兵"
                );
                (Default::default(), Some(e.to_string()))
            }
        };
        if resp_bytes.len() > MAX_BODY_BYTES {
            tracing::warn!(
                len = resp_bytes.len(),
                threshold = MAX_BODY_BYTES,
                "响应体超过日志阈值，json_result 字段将截断记录"
            );
        }
        // 脱敏响应体中的 token/phone/idCard/password 等敏感字段，避免明文写入 sys_oper_log（P0-33）
        // b181：读取失败落成可区分的非空哨兵（带失败原因），不与"读成功但为空"同形。
        let json_result_raw = match &resp_read_err {
            Some(err) => crate::common::outbound_error_body::unreadable_sentinel(err),
            None => sanitize_response_body(&String::from_utf8_lossy(&resp_bytes)),
        };
        // 重新构造 response 返回（使用原始字节，不修改返回给客户端的响应）
        let response = Response::from_parts(resp_parts, Body::from(resp_bytes));
        (json_result_raw, response)
    };

    // 判断操作结果（HTTP 2xx 成功，其他失败）
    let status_code = response.status().as_u16();
    let (status, error_msg) = if (200..300).contains(&status_code) {
        ("0".to_string(), String::new())
    } else {
        ("1".to_string(), format!("HTTP {}", status_code))
    };

    // 截断 json_result（避免过长字段）
    // C-1：使用 safe_truncate 避免在 UTF-8 多字节字符边界处截断导致 panic
    // （String::truncate 在非字符边界处会 panic）
    let json_result = if json_result_raw.len() > MAX_LOG_FIELD_LEN {
        safe_truncate(&json_result_raw, MAX_LOG_FIELD_LEN)
    } else {
        json_result_raw
    };

    // Tier-S #2：PUT 成功后重新读取变更后快照，逐字段计算 before→after 差异
    // 仅在"修改"类操作且请求成功（HTTP 2xx）时计算。两种"没有差异"必须分开：
    // 写入未改变数据 ⇒ `"[]"`（服务端**确认**无变化）；读不出来 / 没有 before ⇒ `""`
    // （本条**没有**权威 diff，前端据此才允许回退启发式）。二者此前同为空串，
    // 于是"算不出"被显示成"猜出的差异"（b155 项 3⑥，AGENTS ㉷①）。
    let oper_diff = if business_type == 2 && status == "0" {
        match (record_id, &before_value) {
            (Some(id), Some(before_val)) => {
                match read_snapshot_for_audit(&state, &oper_url, id, operator_tid).await {
                    Some(after_val) => compute_field_diff(before_val, &after_val),
                    None => String::new(),
                }
            }
            _ => String::new(),
        }
    } else {
        String::new()
    };

    // 异步写入日志，不阻断响应
    let record = OperLogRecord {
        title,
        business_type,
        method: matched_path.clone(),
        request_method: method.to_string(),
        operator_type,
        oper_name: oper_name.clone(),
        tenant_id: operator_tid,
        target_tenant_id,
        dept_name: String::new(), // 占位，spawn 任务中查询后填入
        oper_url,
        oper_ip,
        user_agent,
        oper_location,
        oper_param,
        oper_before,
        oper_diff,
        json_result,
        status,
        error_msg,
        cost_time,
    };

    // spawn 异步任务写入日志，不等待完成
    // 任务中先查询部门名称，再写入日志
    // 使用 AssertUnwindSafe + catch_unwind 包裹整个 future，防止 spawn 内 panic 击溃 Tokio worker（P0-38）
    // R6-RUST-13：包裹 tokio::time::timeout，避免日志写入卡死导致 spawn 任务无限累积
    let oper_log_service = state.oper_log_service.clone();
    let dept_service = state.dept_service.clone();
    tokio::spawn(async move {
        let result = AssertUnwindSafe(async {
            // 超时保护：超过 5 秒未完成则放弃本次日志写入
            if let Err(_elapsed) = tokio::time::timeout(OPER_LOG_TIMEOUT, async {
                // 查询操作人部门名称（通过 user_id → dept_id → dept_name）
                let dept_name = if !user_id.is_empty() {
                    match user_id.parse::<i64>() {
                        Ok(uid) => match dept_service.get_dept_name_by_user_id(uid).await {
                            Ok(name) => name,
                            Err(e) => {
                                tracing::warn!("查询操作人部门名称失败 (user_id={}): {}", uid, e);
                                String::new()
                            }
                        },
                        Err(_) => String::new(),
                    }
                } else {
                    String::new()
                };

                let mut record = record;
                record.dept_name = dept_name;
                oper_log_service.record_oper_log(record).await;
            })
            .await
            {
                tracing::warn!(
                    timeout_secs = OPER_LOG_TIMEOUT.as_secs(),
                    "oper_log 写入超时，已放弃本次日志记录"
                );
            }
        })
        .catch_unwind()
        .await;

        if let Err(panic_err) = result {
            tracing::error!("oper_log spawn 内发生 panic: {:?}", panic_err);
        }
    });

    response
}

/// 判断是否为写操作（需记录日志）
///
/// b477：纳入 PATCH。当前 PATCH 只有 SCIM 段（公开路由、另经 `sys_audit_change` 审计），
/// 该维度无实际越权面；但"新增一条 PATCH 写路由"时本函数是唯一闸口，漏一个方法名
/// 就会让那条路由**完全不留操作日志**（且没人会发现）。写操作口径按语义收齐，不按现状收。
fn is_write_method(method: Method) -> bool {
    matches!(
        method,
        Method::POST | Method::PUT | Method::DELETE | Method::PATCH
    )
}

/// 带 `delete=true` 的 GET 是否为破坏性操作（b339）。
///
/// 只认精确的 `delete=true` 键值对（大小写不敏感），不做子串匹配：
/// `delete=false` / `nodelete=true` 不得被误判成删除审计。
fn is_destructive_get(method: &Method, query: Option<&str>) -> bool {
    *method == Method::GET
        && query.is_some_and(|q| {
            q.split('&')
                .any(|kv| kv.eq_ignore_ascii_case("delete=true"))
        })
}

/// 从 URL 路径或请求体 JSON 提取记录 ID
///
/// 优先从 URL 路径末段解析数字 ID（如 /system/user/123 → 123）。
/// 若 URL 无数字 ID（如 PUT /system/config），则从请求体 JSON 提取，
/// 根据路径前缀选择对应的 ID 字段名（configId/userId/roleId/menuId/deptId/postId/noticeId）。
///
/// 返回 None 表示无法提取 ID（如 POST 新增、路径无 ID 且 body 非 JSON）。
fn extract_record_id(oper_url: &str, body: Option<&[u8]>) -> Option<i64> {
    // §5.35：oper_url 为 path+query（P0-M2 审计语义保留），末段含 `?id=..` 时
    // 数字解析会失败——先剥掉 query 只按纯路径取末段。
    let path_only = oper_url.split('?').next().unwrap_or(oper_url);
    // 策略 1：从 URL 路径末段解析数字 ID
    let path_segments: Vec<&str> = path_only.split('/').collect();
    if let Some(last_seg) = path_segments.last()
        && let Ok(id) = last_seg.parse::<i64>()
    {
        return Some(id);
    }

    // 策略 2：从请求体 JSON 提取 ID
    let body_bytes = body?;
    let json: serde_json::Value = serde_json::from_slice(body_bytes).ok()?;

    // 根据路径前缀选择对应的 ID 字段名
    let field_name = if oper_url.starts_with("/system/user") {
        "userId"
    } else if oper_url.starts_with("/system/role") {
        "roleId"
    } else if oper_url.starts_with("/system/menu") {
        "menuId"
    } else if oper_url.starts_with("/system/dept") {
        "deptId"
    } else if oper_url.starts_with("/system/post") {
        "postId"
    } else if oper_url.starts_with("/system/config") {
        "configId"
    } else if oper_url.starts_with("/system/notice") {
        "noticeId"
    } else if oper_url.starts_with("/system/dict/type") {
        "dictId"
    } else if oper_url.starts_with("/system/dict/data") {
        "dictCode"
    } else if oper_url.starts_with("/system/rateLimit") {
        "id"
    } else {
        return None;
    };

    json.get(field_name).and_then(|v| v.as_i64()).or_else(|| {
        json.get(field_name)
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse().ok())
    })
}

/// 「404 = 这一行不存在」的码值事实源。
///
/// 为什么不直接在各臂写字面量：读侧判的语义是「这一行确实不在」，而不是「这个错误码
/// 恰好等于 404」。两者的对账由 `the_absent_arm_follows_the_not_found_constructor` 钉住——
/// `ServiceError::not_found` 的码若改了，那条锁一起红，而不是让读侧把故障读成「不存在」
/// （或反过来把正常的幂等 DELETE 刷成 WARN）。
const SNAPSHOT_NOT_FOUND_CODE: i32 = 404;

/// 审计快照的读取结局（b155 项 3⑥）。
///
/// 立项事实：改造前 `fetch_snapshot_value` 把**三件不同的事**折成同一个 `None`——
/// ① 库里确实没有这一行（各 service 的 `get_*_by_id` 一律 `ok_or_else(ServiceError::not_found)`）；
/// ② 读不出来（DB 抖动、连接池耗尽、序列化失败）；
/// ③ 路径前缀不在快照采集面内（函数尾的 `else { None }`）。
/// ① 在「变更前快照」语义下是**正常结局**（DELETE 一条已不存在的行），②是**故障**，
/// 而两者在审计面上逐字节同形：`oper_before` 留空、`oper_diff` 留空。前端把 `oper_diff`
/// 的空串读成「这条日志没有权威 diff」⇒ 静默回退 `heuristicDiff`
/// （`views/monitor/operlog/diff.ts` 明写「仅对无 oper_diff 的旧数据使用」），
/// 于是「服务端没算出来」被显示成「服务端猜出来的差异」——AGENTS ㉷①
/// 「『失败』与『没有』必须在界面上可区分」在审计面上的断面。
///
/// `Debug` 只为单测的失败文案存在：红的时候必须说清落进了哪一臂。只说「落错了」
/// 就等于把归因丢了（前言 ⑩：崩掉同样非零，但「红在哪条」丢了）。
#[derive(Debug)]
enum SnapshotRead {
    /// 读到实体并序列化成功
    Found(serde_json::Value),
    /// 这一行确实不在（含软删）：正常结局，不留痕
    Absent,
    /// 读不出来：必须留痕，且不得被当成「没有这一行」
    Unreadable(String),
}

/// 把一次「服务层读 + 序列化」归一成结局——纯函数，三条臂各有反证。
///
/// `Err(code != 404)` 一律算 Unreadable：快照读点全部按平台视角调用
/// （`get_role_by_id(id, None)`、`get_post_by_id(id, 0)`…），越权分支结构上到不了，
/// 真到了也只可能是「读不出这个实体」的另一种故障，方向取「向留痕倾斜」（69(a)）。
///
/// 序列化失败也走 Unreadable 而不是 `Some(Value::Null)`：旧写法的
/// `serde_json::to_value(&vo).unwrap_or_default()` 会产出 `Null`，于是
/// `oper_before` 落库成字符串 `"null"`（界面上显示 null），而 diff 侧
/// `Null.as_object()` = None ⇒ 空串 ⇒ 又回退启发式——**读到了**这件事被折成
/// 两种相反的坏结局，比"没读到"更难归因。
/// `operator_tid`：操作者租户归属，用于审计快照的**读侧租户谓词**。
///
/// b327（P1）：快照在 `next.run`（鉴权/判权）**之前**按平台视角读取——
/// `get_user_by_id(id)` 只按主键查、不过滤 tenant。租户 A 操作者 PUT/DELETE 他租 uid
/// 时请求会被 handler 403/404，但中间件已把目标用户的完整 PII（UserVo flatten
/// SysUserModel，含 phone/email）写进 `oper_before`——租户管理员可读审计日志 ⇒ 跨租户
/// PII 泄漏。根因是"先读后派生写"的读侧与写侧谓词不一致（AGENTS 全局铁律第 1 条）。
///
/// 修法不在各 service 加 scoped 重载（13 处调用点、签名各异），而是在**唯一出口**
/// `snapshot_outcome` 按实体自带的 `tenantId` 校验归属：读到了他租数据也按 `Absent`
/// 处理（无快照 = 无可泄漏字段）。无 `tenantId` 的实体（sys_menu 平台共享）放行。
/// `Absent` 与"这一行确实不在"同形——两者对审计而言都意味着"没有可记录的目标资源"，
/// 不需要新枚举分支，也不破坏既有 ③ 三态语义。
fn snapshot_outcome<T: serde::Serialize>(
    read: Result<T, ServiceError>,
    operator_tid: i64,
) -> SnapshotRead {
    match read {
        Ok(vo) => match serde_json::to_value(&vo) {
            Ok(value) => {
                let resource_tid = value
                    .get("tenantId")
                    .or_else(|| value.get("tenant_id"))
                    .and_then(|v| v.as_i64());
                match resource_tid {
                    Some(tid) if !crate::common::tenant::tenant_allowed(operator_tid, tid) => {
                        // 他租资源：按"看不到"处理，绝不把内容写进审计日志
                        SnapshotRead::Absent
                    }
                    _ => SnapshotRead::Found(value),
                }
            }
            Err(e) => SnapshotRead::Unreadable(format!("序列化失败: {e}")),
        },
        Err(e) if e.code == SNAPSHOT_NOT_FOUND_CODE => SnapshotRead::Absent,
        Err(e) => SnapshotRead::Unreadable(format!("code={} message={}", e.code, e.message)),
    }
}

/// 「读不出来」的唯一留痕出口：两处调用点共用，文案点名**哪个路径、哪条 ID、哪一类失败**。
///
/// `Absent` 与「路径不在面内」**不打**——前者在 DELETE 幂等路径上每轮必发，后者属采集面
/// 而不是故障；给必然发生的正常事配一条 WARN，就是下一批把它放宽的开始（⑯(c)）。
/// 实体值本身不进日志（快照里可能正是口令/PII，C.9）；错误串先过 `fold_abs_paths`。
fn report_snapshot_gap(oper_url: &str, id: i64, why: &str) {
    tracing::warn!(
        oper_url,
        id,
        "审计快照读不出来：该条日志的 before/diff 只能回退启发式对比（原因 {}）",
        crate::common::redact::fold_abs_paths(why)
    );
}

/// 审计文本列的 `Value → JSON` **唯一**序列化出口（b157 项 4c）。
///
/// 为什么这一支可以"失败也返回空串"：入参类型是 `&Value`，而 `Value` 的表示本身就排除了
/// `serde_json::to_string` 唯一的两条失败来路——浮点 `NaN`/`Inf` 存不进 `Value::Number`
/// （`from_f64` 返回 `None`），对象键在 `Value::Object` 里已经是 `String`。所以这两处调用
/// **结构上不可能**拿到 `Err`。
///
/// 按 AGENTS ㉜(a)「结构上到不了的分支可以保留，但它必须点名」：原先两处都写
/// `.unwrap_or_default()`，那等于把"上游哪天把 `&Value` 换成真正会失败的 `&T`"静默吸收掉，
/// 而**没有任何判据会红**（⑥：少报比缺检查更危险）。留痕用 `error` 而不是 panic——
/// 审计面不得把用户的请求赔进去。
fn audit_value_json(site: &str, value: &serde_json::Value) -> String {
    match serde_json::to_string(value) {
        Ok(text) => text,
        Err(e) => {
            tracing::error!(
                site,
                "审计序列化出口收到一个不可能失败的 Value（该列按空快照记录，原因 {}）",
                crate::common::redact::fold_abs_paths(&e.to_string())
            );
            String::new()
        }
    }
}

/// 按路径前缀 + 记录 ID 重新读取实体快照
///
/// 供变更前快照与变更后 diff 计算复用：
/// - 根据请求路径前缀分派到对应 service 的 get_*_by_id
/// - 各 service 返回值均实现 serde::Serialize（Model 或 VO）
/// - 返回 `None` 只表达「这个路径本来就没有快照面」；有面而读不出交 [`SnapshotRead`]
async fn fetch_snapshot_value(
    state: &Arc<AppState>,
    oper_url: &str,
    id: i64,
    operator_tid: i64,
) -> Option<SnapshotRead> {
    // 根据路径前缀分派到对应 service
    if oper_url.starts_with("/system/user") {
        Some(snapshot_outcome(
            state.user_service.get_user_by_id(id).await,
            operator_tid,
        ))
    } else if oper_url.starts_with("/system/role") {
        Some(snapshot_outcome(
            state
                .role_service
                .get_role_by_id(id, None) // 内部快照提取：无操作人上下文，不过滤
                .await,
            operator_tid,
        ))
    } else if oper_url.starts_with("/system/menu") {
        Some(snapshot_outcome(
            state.menu_service.get_menu_by_id(id).await,
            operator_tid,
        ))
    } else if oper_url.starts_with("/system/dept") {
        Some(snapshot_outcome(
            state
                .dept_service
                .get_dept_by_id(id, None, None) // 内部快照提取：无操作人上下文，不过滤
                .await,
            operator_tid,
        ))
    } else if oper_url.starts_with("/system/post") {
        Some(snapshot_outcome(
            state
                .post_service
                .get_post_by_id(id, 0) // 内部快照提取：0=平台视角，不做租户越权过滤
                .await,
            operator_tid,
        ))
    } else if oper_url.starts_with("/system/config") {
        Some(snapshot_outcome(
            state
                .config_service
                .get_config_by_id(id, None) // 内部快照提取：无操作人上下文，不过滤（平台视角）
                .await,
            operator_tid,
        ))
    } else if oper_url.starts_with("/system/notice") {
        Some(snapshot_outcome(
            state
                .notice_service
                .get_notice_by_id(id, 0) // 内部快照提取：0=平台视角，不做租户越权过滤
                .await,
            operator_tid,
        ))
    } else if oper_url.starts_with("/system/dict/type") {
        Some(snapshot_outcome(
            state
                .dict_service
                .get_dict_type_by_id(id, None) // 内部快照提取：无操作人上下文，不过滤（平台视角）
                .await,
            operator_tid,
        ))
    } else if oper_url.starts_with("/system/dict/data") {
        Some(snapshot_outcome(
            state
                .dict_service
                .get_dict_data_by_id(id, None) // 内部快照提取：无操作人上下文，不过滤（平台视角）
                .await,
            operator_tid,
        ))
    } else if oper_url.starts_with("/monitor/job") {
        Some(snapshot_outcome(
            state.job_service.get_job_by_id(id).await,
            operator_tid,
        ))
    } else {
        None
    }
}

/// 审计快照的唯一读取出口：分派 + 「读不出来必须留痕」+ 折成可落库的 `Option<Value>`。
///
/// 两处调用点（变更前快照、PUT 成功后的 diff）都走这里，于是「接了读取却忘了接留痕」
/// 在结构上不可能发生——留痕住在本函数而不是调用方（AGENTS ⑮「写了必须有生效路径」）。
async fn read_snapshot_for_audit(
    state: &Arc<AppState>,
    oper_url: &str,
    id: i64,
    operator_tid: i64,
) -> Option<serde_json::Value> {
    match fetch_snapshot_value(state, oper_url, id, operator_tid).await {
        Some(SnapshotRead::Found(value)) => Some(value),
        // 这一行确实不在：before 快照语义下是正常结局（DELETE 幂等路径），不留痕
        Some(SnapshotRead::Absent) => None,
        Some(SnapshotRead::Unreadable(why)) => {
            report_snapshot_gap(oper_url, id, &why);
            None
        }
        // 路径不在快照采集面内：不是故障，也不是「这一行没了」，是这类操作本就没有 before
        None => None,
    }
}

/// 捕获变更前数据快照（仅对 PUT/DELETE 请求）
///
/// 根据请求路径前缀和记录 ID，调用对应 service 查询旧数据并序列化为 JSON。
///
/// 设计要点：
/// - 仅对 PUT/DELETE 触发（POST 是新增，无"变更前"概念）
/// - ID 优先从 URL 路径末段解析，若 URL 无数字 ID 则从请求体 JSON 提取（如 PUT /system/config）
/// - 通过路径前缀分派到对应 service（见 fetch_snapshot_value）
/// - 「读不出来」不留空即走：交 [`report_snapshot_gap`] 点名，`Absent` 与"路径不在面内"静默
async fn capture_before_snapshot(
    state: &Arc<AppState>,
    method: &Method,
    oper_url: &str,
    id: Option<i64>,
    operator_tid: i64,
) -> Option<serde_json::Value> {
    // 仅对 PUT/DELETE 捕获
    if !matches!(method, &Method::PUT | &Method::DELETE) {
        return None;
    }
    let id = id?; // 无 ID，跳过
    read_snapshot_for_audit(state, oper_url, id, operator_tid).await
}

/// 计算字段级 before→after 差异（Tier-S #2）
///
/// 比对变更前/后两个 JSON 对象的顶层字段，输出 JSON 数组
/// `[{field, old, new}]`。仅记录发生变化的字段，敏感字段（密码/token/手机号等）
/// 值统一脱敏为 "***"（审计 diff 不应泄露明文）。
///
/// 三种返回形状各有归属，且**只有前者与后者的区分是判据**：
/// - 非空数组串 ⇒ 权威差异；
/// - `"[]"` ⇒ 服务端**确认**无字段变化（b155 项 3⑥ 之前这里返回空串，于是
///   「确认没变」与「根本没算出来」在 `sys_oper_log.oper_diff` 上逐字节同形，
///   前端 `detail.vue` 那条「oper_diff 存在但为空数组 ⇒ 不回退启发式」的分支
///   **从来没有生效路径**——⑮「写过的字段必须有生效路径」在审计面上的断面）；
/// - 空串 ⇒ 本条没有权威 diff（两侧不都是对象 / 序列化失败），前端据此才回退启发式。
///
/// 结果按 MAX_LOG_FIELD_LEN 截断，避免超长。
fn compute_field_diff(before: &serde_json::Value, after: &serde_json::Value) -> String {
    let (Some(bmap), Some(omap)) = (before.as_object(), after.as_object()) else {
        return String::new();
    };

    // 合并两侧 key，保持稳定顺序（先按变更前字段顺序，再补变更后新增字段）
    let mut keys: Vec<&String> = bmap.keys().collect();
    for k in omap.keys() {
        if !bmap.contains_key(k) {
            keys.push(k);
        }
    }

    let mut diffs: Vec<serde_json::Value> = Vec::new();
    for k in keys {
        let old_v = bmap.get(k);
        let new_v = omap.get(k);
        if old_v == new_v {
            continue;
        }
        // 敏感字段：整字段值脱敏，不泄露旧/新明文
        let (old_out, new_out) = if is_sensitive_key(k) {
            (serde_json::json!("***"), serde_json::json!("***"))
        } else {
            (
                old_v.cloned().unwrap_or(serde_json::Value::Null),
                new_v.cloned().unwrap_or(serde_json::Value::Null),
            )
        };
        diffs.push(serde_json::json!({
            "field": k,
            "old": old_out,
            "new": new_out,
        }));
    }

    if diffs.is_empty() {
        // 「确认无变化」写空数组而不是空串：空串在前端等于「本条没有权威 diff」⇒ 回退
        // 启发式，于是"没变"会被显示成 operParam 与 jsonResult 之间那些并不存在的差异。
        return "[]".to_string();
    }
    // 序列化失败交空串（「算不出权威 diff」）而不是半截 JSON——方向与 `report_snapshot_gap`
    // 一致：算不出就承认算不出，让前端走它自己那条回退分支。走 [`audit_value_json`]
    // 而不是裸 `.unwrap_or_default()`：`Vec<Value>` 同样结构上不可能失败，真失败了要有名字。
    let s = audit_value_json("field_diff", &serde_json::Value::Array(diffs));
    safe_truncate(&s, MAX_LOG_FIELD_LEN)
}

/// 敏感键的**分类**：脱敏方式的单一判据来源（b371）
///
/// 为什么必须是分类而不是布尔：脱敏有三种"力度"（整值 `***` / 保留首尾的掩码 / 不动），
/// 一个键同时像两类时（`secretPhone`）只有**一处**能回答该用哪种。b144 立过案：
/// `is_sensitive_key`（布尔）与 `sanitize_value`（内联四组布尔）是同一判据的两份副本，
/// 两份名单没同批扩，于是 `oldPassword` 在兜底名单里、主路径反而不脱敏。
/// b371 把两份合成本函数，`sanitize_value` 只做"按类别派发"，不再自己写判据。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SensitiveKind {
    /// 整值替换 `***`：凭据材料，以及无法"部分保留"却又能反查到人的 PII（昵称/头像）
    Token,
    Phone,
    IdCard,
    Email,
    BankCard,
}

/// 名字像凭据、但**值不是秘密**的字段：精确名豁免（先于子串判据）
///
/// `idTokenAlg` 的值是 JWT 签名算法名（`RS256`）。审计里正是靠它排障"算法被悄悄改弱"，
/// 而 `contains("token")` 会把它整值抹成 `***`——把排障信息毁掉同样是缺陷（C.9 的另一半）。
/// 豁免必须是**精确名**：`idToken` 本身是凭据，要继续被抹。
///
/// b699：`dailyTokenLimit` / `tenantDailyTokenLimit`（以及 snake_case 落库键形态）是
/// R6-Q AI 日 token 配额**阈值**，不是 token 凭据；`contains("token")` 曾把配额改动
/// 抹成 `***`，使审计无法回答"谁把每日 token 上限从 5 万调到 100 万"——安全参数
/// 必须保持可读（与限流阈值同口径）。只豁免精确名，不放松任何凭据键。
const NON_SECRET_EXACT_NAMES: &[&str] = &[
    "idtokenalg",
    "dailytokenlimit",
    "tenantdailytokenlimit",
    "daily_token_limit",
    "tenant_daily_token_limit",
];

/// 判断字段名是否为敏感字段，并给出脱敏类别
///
/// 优先序固定为 Token → Phone → IdCard → Email → BankCard：凭据材料一个字符都不能留，
/// 所以"同时命中两类"时整值抹掉永远优先（旧实现里 `sanitize_value` 用的是同一顺序，
/// 但写在四组内联布尔里，任何一处调整都会与 `is_sensitive_key` 分叉）。
fn classify_sensitive_key(key: &str) -> Option<SensitiveKind> {
    let lower = key.to_lowercase();
    if NON_SECRET_EXACT_NAMES.contains(&lower.as_str()) {
        return None;
    }
    if lower.contains("token")
        // b144：口令类键是 `oldPassword` / `newPassword` 这类带前后缀的形状，
        // 精确匹配等于没匹配。刻意不放宽 `pwd`：`pwd_update_time` / `must_change_pwd`
        // 是排障要用的时间与标志位，精确匹配即可（C.9"不得误伤排障必需信息"）。
        || lower.contains("password")
        || lower.contains("passwd")
        || lower == "pwd"
        || lower == "salt"
        || lower.contains("secret")
        // b371：第三方许可密钥（MaxMind）与对象存储访问键同属凭据材料。
        // 修前 `maxmindLicenseKey` 三份名单**全不命中** ⇒ 明文落 `sys_oper_log.oper_param`，
        // 而 `sys_oper_log` 是跨租户可读面，等于把付费密钥交给所有能看日志的人。
        || lower.contains("license_key")
        || lower.contains("licensekey")
        || lower.contains("access_key")
        || lower.contains("accesskey")
        // 短信通用网关的鉴权头值就叫 `auth_value`（`SmsChannelConfig`），
        // 它既不含 token 也不含 secret，早前完全在名单外。
        || lower.contains("auth_value")
        || lower.contains("authvalue")
        || lower.contains("apikey")
        || lower.contains("api_key")
        // 昵称与头像 URL 同为个人标识：改昵称的审计 `oper_diff` 会留下明文昵称，
        // 主体身份可从审计反查，使"匿名化 / 被遗忘权"形同虚设。
        || lower.contains("nickname")
        || lower.contains("nick_name")
        || lower.contains("avatar")
    {
        return Some(SensitiveKind::Token);
    }
    if lower.contains("phone") || lower.contains("mobile") {
        return Some(SensitiveKind::Phone);
    }
    if lower.contains("idcard") || lower.contains("id_card") || lower.contains("idno") {
        return Some(SensitiveKind::IdCard);
    }
    if lower.contains("email") {
        return Some(SensitiveKind::Email);
    }
    if lower.contains("bankcard")
        || lower.contains("cardnumber")
        || lower.contains("bank_card")
        || lower.contains("card_number")
    {
        return Some(SensitiveKind::BankCard);
    }
    None
}

/// 布尔视图（`classify_sensitive_key` 的派生物，不是第二份判据）
fn is_sensitive_key(key: &str) -> bool {
    classify_sensitive_key(key).is_some()
}

/// 字符串模式（整体不是合法 JSON 时的兜底通道）使用的**精确键名**名单。
///
/// 为什么单独一份而不是复用 `is_sensitive_key`：这一路做的是文本替换，需要**字面键名**
/// 才能拼出 `"k":"` 模式；`contains` 语义在这里没有对应的文本形状。
/// 两处语义不同但必须覆盖同一批字段，所以由
/// `flat_list_keys_are_recognized_by_the_other_two` 逐条与另两份名单对账——
/// 三件事各写一份而无人核对，正是 `oldPassword` 只在兜底名单里出现、
/// 因而"合法 JSON 的主路径反而不脱敏"的成因（b144 实测）。
const SENSITIVE_FLAT_KEYS: &[&str] = &[
    "password",
    "oldPassword",
    "newPassword",
    "confirmPassword",
    "initPassword",
    "passwd",
    "pwd",
    // b144：与 `is_sensitive_key` / `sanitize_value` 同步补入凭据类键名。
    // 这份名单只在"整体不是合法 JSON"（超长截断 / form-encoded）时生效，
    // 而截断恰恰是嵌套 `configJson` 里密钥的漏网路径——三处必须同批扩。
    "auth_value",
    "authValue",
    "access_key_secret",
    "accessKeySecret",
    "secretKey",
    "appSecret",
    "clientSecret",
    "token",
    "accessToken",
    "refreshToken",
    "access_token",
    "phone",
    "mobile",
    "phonenumber",
    "phoneNumber",
    "idCard",
    "idcard",
    "id_card",
    "email",
    "bankCard",
    "bank_card",
    "cardNumber",
    "card_number",
    "idNo",
    // PII 补漏：昵称 / 头像 URL（非 JSON 请求体的字符串模式匹配需精确大小写变体）
    "nickName",
    "nickname",
    "nick_name",
    "avatar",
    "salt",
    "secret",
    "apiKey",
    "api_key",
    // b371：补齐"判据认、名单没认"的键。兜底路径是**精确拼写匹配**，所以判断据改对了
    // 并不能覆盖非 JSON 体——两份必须同时有。下面的闭合测试（DTO 敏感字段 ⊆ 本表）
    // 就是为了让这条纪律不再靠人记。
    "contactPhone",
    "contactEmail",
    "emailNotify",
    "notifyEmail",
    "pushEmail",
    "receiveEmail",
    "tokenUrl",
    "tokenHashes",
    // 第三方许可密钥与对象存储访问键：修前**三份名单全不命中**，
    // `PUT /monitor/ip-location/config` 的请求体让 MaxMind 付费密钥明文进审计。
    "licenseKey",
    "license_key",
    "maxmindLicenseKey",
    "maxmind_license_key",
    "accessKey",
    "access_key",
];

/// 请求参数脱敏失败（已改写却序列化不回来）时使用的占位串。
///
/// 为什么与 `REDACTED_BODY` 分两条：这两句写进的是**不同的列**（`oper_param` /
/// `oper_response`），一句 "response body unavailable" 出现在请求参数列里，读日志的人会去
/// 查响应链而缺陷在入参侧——归因文案说错面，与没有文案同样坏（前言 ⑨ 的同一族）。
const REDACTED_PARAM: &str = "<request param unavailable or contains sensitive data>";

/// 脱敏请求参数（移除敏感字段值）
///
/// REGRESS-010：扩展脱敏字段，覆盖 phone/mobile/phonenumber/idCard/idcard/id_card
/// 密码类、手机号类、身份证类字段值统一替换为 "***"（审计日志无需保留掩码后部分）
pub(crate) fn sanitize_param(s: String) -> String {
    if s.is_empty() {
        return s;
    }
    // 截断过长参数
    // C-1：使用 safe_truncate 避免在 UTF-8 多字节字符边界处截断导致 panic
    let s = if s.len() > MAX_LOG_FIELD_LEN {
        safe_truncate(&s, MAX_LOG_FIELD_LEN)
    } else {
        s
    };

    // 优先尝试 JSON 解析 + 递归脱敏（更准确，能覆盖嵌套对象）
    if let Ok(mut value) = serde_json::from_str::<serde_json::Value>(&s) {
        sanitize_value(&mut value);
        // 改造前这里是 `unwrap_or(s)`——`s` 是**未脱敏的原文**，于是"这一串解不开"被折算成
        // "把原样交出去"，方向恰好与上面 `sanitize_value` 的全部工作相反（fail-open）。
        // 与 `sanitize_response_body` 的同一句纪律此前在两处各写一遍、一处关了一处没关，
        // 现在两处共用 to_masked_text：它的签名里没有原文，这一支结构上写不出来。
        return crate::common::json_text::to_masked_text(
            &value,
            "oper_param_sanitize",
            REDACTED_PARAM,
        );
    }

    // 非 JSON（form-encoded 等）：字符串模式脱敏
    let mut result = s;
    // REGRESS-010 / P0-33：字段名名单见模块级 `SENSITIVE_FLAT_KEYS`（单一事实源，
    // 由 `flat_list_keys_are_recognized_by_the_other_two` 与另两份名单对账）。
    let sensitive_fields = SENSITIVE_FLAT_KEYS;
    for field in sensitive_fields {
        // 三种书写形状：`"k":"v"`、`"k": "v"`，以及**嵌套串里的转义形状** `\"k\":\"v\"`。
        // 第三种是 b144 补的：整体被 `safe_truncate` 截断后 JSON 解析失败，而请求体里的
        // `configJson` 本身就是"字符串装的 JSON"——不认转义形状就等于内层密钥原样留档。
        let patterns = [
            format!("\"{}\":\"", field),
            format!("\"{}\": \"", field),
            format!("\\\"{}\\\":\\\"", field),
        ];
        for pat in &patterns {
            // 同名键可能出现多次（批量保存多条渠道 / 多个 DTO 字段）。旧实现用单次
            // `find` 只替第一处，其余原样落库；这里改成游标推进的循环——
            // 游标必须前移，否则替换后的 `***` 仍紧跟在 pat 之后，`find` 会命中同一处死循环。
            let mut from = 0usize;
            while let Some(rel) = result[from..].find(pat) {
                let value_start = from + rel + pat.len();
                let Some(end) = result[value_start..].find('"') else {
                    // b371：截断恰好落在**值的中间**（末字段没有闭合引号）。旧实现
                    // `break` 掉，把这一段没闭合的值原样留在审计里——而"超长被截断"
                    // 正是本兜底路径存在的原因，等于最该抹的那一格反而最常漏。
                    // 值没有闭合引号 ⇒ 去掉尾部（从 value_start 到末尾全是这个值）
                    // 再补 `***`，方向与 fail-closed 一致：宁可多抹，不留半截。
                    result.truncate(value_start);
                    result.push_str("***");
                    break;
                };
                result = format!(
                    "{}***{}",
                    &result[..value_start],
                    &result[value_start + end..]
                );
                from = value_start + "***".len();
            }
        }
    }
    result
}

/// 路由前缀 → 模块 key 的**唯一事实源**。
///
/// 顺序敏感：更具体的路径必须排在它的前缀之前（`/system/user/profile` 之于
/// `/system/user`、`/sso/consent` 之于 `/sso`）。命中规则是 `starts_with`。
///
/// b437：此前 104 个**写**端点（回收站、租户、消息、报表、数据集、录制、告警、
/// 前端错误、IP 库、文件、上传配置、SCIM、PAT、OAuth 提供方……）全部落进
/// `module.other`，操作日志的"模块"列对这些业务毫无区分度；而没有任何判据会红
/// （`infer_module_title` 的兜底分支恒成功）。现在表驱动 + 形状锁
/// `every_write_route_has_a_module` 钉住"新增写端点不得落在 other"。
///
/// 注意与 `common/i18n.rs::MODULE_TITLES`、前端 `operlog.module.*` 三处同步：
/// 后两处由 `module_titles_cover_every_inferable_key` 与
/// `operlog.module.*` 前端守卫（`operModuleCatalog.guard.test.ts`）钉住。
const MODULE_PREFIXES: &[(&str, &str)] = &[
    // 个人中心必须先于 /system/user
    ("/system/user/profile", "module.profile"),
    ("/system/profile", "module.profile"),
    ("/system/user", "module.user"),
    ("/system/role", "module.role"),
    ("/system/menu", "module.menu"),
    ("/system/dict", "module.dict"),
    ("/system/dept", "module.dept"),
    ("/system/post", "module.post"),
    ("/system/notice", "module.notice"),
    ("/system/audit-change", "module.auditChange"),
    ("/system/backup", "module.backup"),
    // b632：异步大导出下载属于任务中心外带面，必须显式收口为 module.task；
    // 否则 `/system/async-task/...` 不命中 `/system/task` 前缀会落成 module.other。
    ("/system/async-task", "module.task"),
    // b636：异步导入（模板/预检/提交/失败行报告下载）同属任务中心。
    ("/system/async-import", "module.task"),
    // b645：公开分享链接下载属于任务中心外带面（免鉴权出口，外带审计归 module.task）。
    ("/public/async-download", "module.task"),
    // b662：Alertmanager 入站 webhook 告警接收（写端点），归告警规则模块。
    ("/public/alertmanager", "module.alert"),
    ("/system/task", "module.task"),
    ("/system/rateLimit", "module.rateLimit"),
    ("/system/recycle", "module.recycle"),
    ("/system/tenant", "module.tenant"),
    ("/system/msg", "module.msg"),
    ("/system/report", "module.report"),
    ("/report/dataset", "module.dataset"),
    ("/report/dashboard", "module.reportBoard"),
    ("/system/dataRule", "module.dataRule"),
    ("/system/scimGroup", "module.scim"),
    ("/system/ipLocation", "module.ipLocation"),
    ("/system/uploadConfig", "module.uploadConfig"),
    ("/system/webhook", "module.webHook"),
    ("/system/pat", "module.pat"),
    ("/system/file", "module.file"),
    ("/system/oauth/client", "module.oauthClient"),
    ("/system/oauth/provider", "module.oauth"),
    ("/system/ai", "module.ai"),
    ("/system/flow", "module.flow"),
    // 配置类放最后：`/system/config` 是宽前缀，先匹配会把 uploadConfig 抢走
    ("/system/config", "module.config"),
    ("/ai/", "module.ai"),
    ("/monitor/webHook", "module.webHook"),
    ("/monitor/alert", "module.alert"),
    // b694：MQ outbox 管理面（b684 新增写端点 /monitor/mq/outbox/replay）此前落
    // module.other；MQ 为独立运维面，登记 module.mq（i18n 与前端字典同步）。
    ("/monitor/mq", "module.mq"),
    ("/monitor/frontendError", "module.frontendError"),
    ("/monitor/error-log", "module.observability"),
    ("/monitor/slow-sql", "module.observability"),
    ("/monitor/log", "module.observability"),
    ("/monitor/db-pool", "module.observability"),
    ("/monitor/redis", "module.observability"),
    // b632 横向排查：b631 新增 POST /monitor/trace/clear 遗漏模块前缀，写端点会落 module.other；
    // 链路追踪属运行观测面，与 slow-sql/error-log/db-pool 同归 module.observability。
    ("/monitor/trace", "module.observability"),
    ("/monitor/metrics-summary", "module.observability"),
    ("/monitor/job", "module.job"),
    ("/monitor/operlog", "module.operlog"),
    ("/monitor/logininfor", "module.logininfor"),
    ("/monitor/my-login", "module.logininfor"),
    ("/monitor/online", "module.online"),
    ("/monitor/my-session", "module.online"),
    ("/monitor/pat", "module.pat"),
    ("/monitor/cache", "module.cache"),
    ("/monitor/server", "module.server"),
    ("/monitor/audit-dashboard", "module.auditDashboard"),
    ("/tool/gen", "module.gen"),
    ("/tool/recording", "module.recording"),
    ("/tool/report-board", "module.reportBoard"),
    ("/tool/http-debug", "module.httpDebug"),
    // /sso/consent 必须在前：它是用户对客户端的授权决策，不是协议端点
    ("/sso/consent", "module.ssoConsent"),
    ("/sso/", "module.sso"),
    ("/oauth2/", "module.oauth"),
    ("/scim/v2", "module.scim"),
    ("/common/", "module.common"),
];

/// 认证类**精确**路径（`/login/webauthn/*` 这类子路径用前缀表另列）。
const AUTH_EXACT: &[&str] = &["/logout", "/login", "/register", "/unlockscreen"];
const AUTH_PREFIXES: &[&str] = &["/login/webauthn"];

/// 根据路由路径推断业务模块标题（用于日志分类）
///
/// T-11：返回稳定 i18n key（`module.*`），新数据存 key；旧中文数据由展示层
/// `common::i18n::module_title` 回退原样显示。
///
/// M-1：改为 pub(crate) 以便 permission_middleware 在权限拒绝时复用同一映射。
pub(crate) fn infer_module_title(path: &str) -> String {
    for (prefix, key) in MODULE_PREFIXES {
        if path.starts_with(prefix) {
            return (*key).to_string();
        }
    }
    if AUTH_EXACT.contains(&path) || AUTH_PREFIXES.iter().any(|p| path.starts_with(p)) {
        return "module.auth".to_string();
    }
    "module.other".to_string()
}

/// **不可逆的物理删除挂在 POST 上**——"按方法推断业务类型"的另一半坑（b437）。
///
/// 立案：`POST /system/recycle/purge` 是**物理删除**（唯一不可恢复的动作），
/// 方法却是 POST ⇒ `business_type = 1`（新增）。审计按「删除」筛条件时永远筛不到它，
/// 按「新增」看到的又是"创建了一条记录"——与事实相反。同坑：`POST /system/file/delete`、
/// `POST /system/pat/{id}/revoke-ak`、`*/clear`（清空）。
///
/// 登记口径：**路径语义已表达删除/清空，而方法不是 DELETE**。已经是 DELETE 的无需登记
/// （方法映射天然正确）。新增此类端点必须登记，由
/// `destructive_paths_exist_and_are_not_delete` 与 `destructive_paths_are_classified` 钉住。
const DESTRUCTIVE_PATHS: &[(&str, i32)] = &[
    ("/system/recycle/purge", 3),
    ("/system/pat/{patId}/revoke-ak", 3),
];

/// 根据 HTTP 方法 + 路由路径推断业务类型
///
/// 对齐前端调用约定的 BusinessType 枚举与 sys_oper_type 字典：
/// - 0=其他 1=新增（POST）2=修改（PUT）3=删除（DELETE）
/// - 5=导出（*/export）6=导入（*/import*）
/// - 7=强退（DELETE /monitor/online/*）8=生成代码（POST /tool/gen/*）9=清空（*/clean|*/clear）
///
/// T-04：此前仅按 HTTP 方法映射，导出接口（POST）被误记为"新增"。
/// b437：**破坏性端点挂错方法**（见 [`DESTRUCTIVE_PATHS`]）必须先于方法映射判定。
pub(crate) fn infer_business_type(method: Method, path: &str) -> i32 {
    // 路径优先：特殊业务类型（注意 /import 需先于 /tool/gen 判断）
    if path.ends_with("/export") {
        return 5;
    }
    // M-5：用 ends_with + /import/ 双重匹配，避免误命中 /import_log 等无关路径
    if path.ends_with("/import") || path.contains("/import/") {
        return 6;
    }
    // b437：显式登记的"挂错方法"的破坏性端点先于 /clean 前缀判定
    if let Some((_, kind)) = DESTRUCTIVE_PATHS.iter().find(|(p, _)| path == *p) {
        return *kind;
    }
    if path.ends_with("/clean") || path.ends_with("/clear") {
        return 9;
    }
    if path.starts_with("/monitor/online/") && method == Method::DELETE {
        return 7;
    }
    if path.starts_with("/tool/gen") && method == Method::POST {
        return 8;
    }
    // 登出操作：不是新增，归类为"其他"（0）
    if path == "/logout" {
        return 0;
    }
    // 解锁用户操作：不是新增，归类为"其他"（0）
    if path.starts_with("/monitor/logininfor/unlock/") {
        return 0;
    }
    match method {
        Method::POST => 1,
        Method::PUT => 2,
        Method::DELETE => 3,
        _ => 0,
    }
}

// ==================== 响应体脱敏（P0-33） ====================

/// 响应体脱敏失败（非 JSON / 序列化失败）时使用的脱敏占位串。
/// 绝不回写原始响应体——原始体可能含 token/手机号/身份证等敏感数据（B5）。
const REDACTED_BODY: &str = "<response body unavailable or contains sensitive data>";

/// 脱敏响应体中的敏感字段（token/phone/idCard/password 等）
///
/// 解析 JSON 后递归处理，遇到敏感 key 时替换 value：
/// - token / password / pwd → "***"
/// - phone / mobile → 中间 4 位掩码
/// - idCard → 中间 8 位掩码
///
/// 非 JSON 响应原样返回（不影响日志可读性）。
pub(crate) fn sanitize_response_body(body: &str) -> String {
    if body.is_empty() {
        return String::new();
    }
    let mut value: serde_json::Value = match serde_json::from_str(body) {
        Ok(v) => v,
        // B5：解析失败绝不留原始 body（可能含 token/手机号），返回脱敏占位
        Err(_) => return REDACTED_BODY.to_string(),
    };
    sanitize_value(&mut value);
    // B5：序列化失败同样返回脱敏占位，绝不回写原始 body
    crate::common::json_text::to_masked_text(&value, "oper_body_sanitize", REDACTED_BODY)
}

/// 「字符串里再装一段 JSON」脱敏重排失败时使用的占位串。
///
/// 为什么是**第三条**而不是复用上面两条（㉘：同一件事写两遍就有两个严格度，
/// 但这里是三件不同的事，合并反而会丢掉归因）：
/// - `REDACTED_PARAM` / `REDACTED_BODY` 说的是"整个请求参数 / 整个响应体没脱敏成"；
/// - 本条说的是"外层已经脱敏成功，只有内嵌那一段 JSON 重排失败"。
///   运维看到前者会去查请求层，看到本条会去查内嵌列的形状——动作方向不同。
///
/// 方向仍是"交出哨兵而不是交出原文"：这一支生效的前提是内层确实脱敏出了差异，
/// 于是失败时保留原文 = 把密钥留在跨租户可见的审计列里。
const REDACTED_NESTED: &str = "<nested json payload redacted: inner reserialization failed>";

/// 递归脱敏 JSON 值
fn sanitize_value(v: &mut serde_json::Value) {
    match v {
        serde_json::Value::Object(map) => {
            // 收集需要脱敏的 key（避免在迭代中修改）
            let keys: Vec<String> = map.keys().cloned().collect();
            for k in keys {
                // b371：判据只有 `classify_sensitive_key` 一处，本函数只做"按类别派发"。
                // 改造前这里有四组内联布尔（need_mask_phone/idcard/email/bankcard/token），
                // 与 `is_sensitive_key` 是同一判据的两份副本——任何一处改了另一处不动，
                // 就是 b144 的 `oldPassword` 漏网形态。
                let Some(kind) = classify_sensitive_key(&k) else {
                    // 非敏感键继续下降：字段名不在名单 ≠ 值里没有秘密（见下方 String 分支）
                    if let Some(val) = map.get_mut(&k) {
                        sanitize_value(val);
                    }
                    continue;
                };
                let Some(val) = map.get_mut(&k) else {
                    continue;
                };
                match kind {
                    // 整值抹掉：对任何 JSON 类型都成立（连对象/数组的结构也不留）
                    SensitiveKind::Token => *val = serde_json::Value::String("***".to_string()),
                    // 掩码类只对字符串生效：数字/布尔/对象保持原样（与改造前同口径）
                    SensitiveKind::Phone => {
                        if let Some(s) = val.as_str() {
                            *val = serde_json::Value::String(mask_phone(s));
                        }
                    }
                    SensitiveKind::IdCard => {
                        if let Some(s) = val.as_str() {
                            *val = serde_json::Value::String(mask_idcard(s));
                        }
                    }
                    SensitiveKind::Email => {
                        if let Some(s) = val.as_str() {
                            *val = serde_json::Value::String(mask_email(s));
                        }
                    }
                    SensitiveKind::BankCard => {
                        if let Some(s) = val.as_str() {
                            *val = serde_json::Value::String(mask_bankcard(s));
                        }
                    }
                }
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr.iter_mut() {
                sanitize_value(item);
            }
        }
        // 「字符串里再装一段 JSON」是本仓多处配置列的既有形状（消息渠道 `configJson`
        // 内嵌 `auth_value`/`secret`、WebHook `headers`、AI 供应商 `credentials`…）。
        // 此前这一支是 `_ => {}`，于是内层的密钥/手机号/邮箱**一字不改**地落进
        // `sys_oper_log.oper_param`——审计面按 C.9 是跨租户可见面，
        // "字段名不在敏感名单"不等于"值不含敏感信息"，判据必须是"能不能从中读出秘密"。
        // 只对能解析成对象/数组的串下降：标量串（`"123"`、`"true"`）不动，
        // 且只有真的脱敏出差异时才重写，避免把历史审计的排版整体改变。
        serde_json::Value::String(s) => {
            let trimmed = s.trim();
            let looks_structured = (trimmed.starts_with('{') && trimmed.ends_with('}'))
                || (trimmed.starts_with('[') && trimmed.ends_with(']'));
            if !looks_structured {
                return;
            }
            let Ok(parsed) = serde_json::from_str::<serde_json::Value>(trimmed) else {
                return;
            };
            if !matches!(
                parsed,
                serde_json::Value::Object(_) | serde_json::Value::Array(_)
            ) {
                return;
            }
            let mut sanitized = parsed.clone();
            sanitize_value(&mut sanitized);
            if sanitized == parsed {
                return;
            }
            // 失败分支不得留在原处：这一支重写的前提是"内层确实脱敏出了差异"，
            // 于是序列化失败时**不写**= 把带密钥的原文留在 `oper_param` 里，
            // 是"降级可以、交出原文不行"里唯一不允许的那一档。
            *v = serde_json::Value::String(crate::common::json_text::to_masked_text(
                &sanitized,
                "oper_nested_string_resanitize",
                REDACTED_NESTED,
            ));
        }
        _ => {}
    }
}

// 脱敏函数已迁移至 utils::masking（C9 统一出口，行为不变）：
// mask_phone / mask_idcard / mask_email / mask_bankcard 现为
// crate::utils::masking::{log_mask_phone, log_mask_idcard, log_mask_email,
// log_mask_bankcard} 的别名引用，见文件头部 use 语句。

#[cfg(test)]
mod tests {
    use super::*;

    /// 采集面自证：路由文件数 / 写端点数的下限。低于下限说明采集坏了（不是"没有路由"）。
    /// （文件数下限由 `prod_scan::router_files` 自己断言，这里只守写端点体量。）
    const MIN_WRITE_ROUTES: usize = 120;

    /// b437 形状锁（① 采集面）：每个**写**端点都必须能归到 `module.other` 之外的模块。
    ///
    /// 立案：改造前 104 个写端点（回收站/租户/消息/报表/数据集/录制/告警/前端错误/
    /// IP 库/文件/上传配置/SCIM/PAT/OAuth 提供方……）的模块列全是"其他"，
    /// 而 `infer_module_title` 的兜底分支让这件事**恒成功**——没有任何判据会红。
    /// 操作日志是审计面的主要入口，"模块"列没有区分度等于把筛选项废掉。
    ///
    /// 采集面走 `prod_scan::route_blocks`（与其它路由形状锁同一份口径），
    /// 新增路由自动进面，不需要维护任何清单。
    #[test]
    fn every_write_route_has_a_module() {
        let registry = crate::common::prod_scan::router_registry();
        let blocks = crate::common::prod_scan::route_blocks(&registry);
        assert!(
            blocks.len() >= MIN_WRITE_ROUTES,
            "路由采集面塌陷：只解析到 {} 条（下限 {MIN_WRITE_ROUTES}）",
            blocks.len()
        );
        let mut unclassified: Vec<String> = Vec::new();
        let mut write_routes = 0usize;
        for (path, expr) in &blocks {
            // 只看写方法（GET 不进操作日志；带 delete=true 的 GET 是下载后删除，
            // 它的模块归属与同路径的普通下载一致，无需单独归类）
            let has_write = ["post(", "put(", "delete(", "patch("]
                .iter()
                .any(|m| expr.contains(m));
            if !has_write {
                continue;
            }
            write_routes += 1;
            let key = infer_module_title(path);
            if key == "module.other" {
                unclassified.push(path.clone());
            }
        }
        assert!(
            write_routes >= MIN_WRITE_ROUTES,
            "写端点采集面塌陷：只识别到 {write_routes} 条（下限 {MIN_WRITE_ROUTES}）"
        );
        assert!(
            unclassified.is_empty(),
            "以下写端点会落进「其他」模块——操作日志的模块列对它们没有区分度：\n  {}\n\
             修法：在 `MODULE_PREFIXES` 加前缀（顺序敏感，更具体的必须在前），\
             并在 `common/i18n.rs::MODULE_TITLES` 与前端 `operlog.module.*` 同步登记。",
            unclassified.join("\n  ")
        );
    }

    /// b437 形状锁（② 单一事实源）：`infer_module_title` 能产出的每个 key 都必须在
    /// `MODULE_TITLES` 里有中英标题——否则后端导出（`module_title` 回退裸 key）
    /// 与前端会显示 `module.recycle` 这种内部标识。
    #[test]
    fn module_titles_cover_every_inferable_key() {
        let mut produced: Vec<&str> = MODULE_PREFIXES.iter().map(|(_, k)| *k).collect();
        produced.push("module.auth");
        produced.push("module.other");
        produced.sort_unstable();
        produced.dedup();
        let missing: Vec<&&str> = produced
            .iter()
            .filter(|k| {
                !crate::common::i18n::MODULE_TITLES
                    .iter()
                    .any(|(key, _, _)| key == *k)
            })
            .collect();
        assert!(
            missing.is_empty(),
            "以下模块 key 由 infer_module_title 产出但不在 MODULE_TITLES 里：{missing:?}"
        );
        // 反向：表里也不该有永远不会被产出的死键（否则前端要维护无意义文案）
        let dead: Vec<&&str> = crate::common::i18n::MODULE_TITLES
            .iter()
            .map(|(k, _, _)| k)
            .filter(|k| !produced.contains(k))
            .collect();
        assert!(
            dead.is_empty(),
            "MODULE_TITLES 里有 infer_module_title 永远不会产出的键（死键）：{dead:?}"
        );
    }

    /// b437 形状锁（③ 语义）：登记在 [`DESTRUCTIVE_PATHS`] 的每条路径都必须
    /// **真的存在于路由表**，且方法确实不是 DELETE（否则这条登记是多余的死配置）。
    ///
    /// 这一条防的是"表写成愿望清单"：写一条不存在的路径不会报错、也不影响任何行为，
    /// 而真正需要登记的新端点照样被漏掉。
    #[test]
    fn destructive_paths_exist_and_are_not_delete() {
        let registry = crate::common::prod_scan::router_registry();
        let blocks = crate::common::prod_scan::route_blocks(&registry);
        let norm = |p: &str| -> String {
            p.split('/')
                .map(|seg| {
                    if seg.starts_with('{') && seg.ends_with('}') {
                        "{x}".to_string()
                    } else {
                        seg.to_string()
                    }
                })
                .collect::<Vec<_>>()
                .join("/")
        };
        let by_path: std::collections::HashMap<String, String> = blocks
            .into_iter()
            .map(|(p, expr)| (norm(&p), expr))
            .collect();
        for (path, kind) in DESTRUCTIVE_PATHS {
            let key = norm(path);
            let expr = by_path.get(&key).unwrap_or_else(|| {
                panic!(
                    "DESTRUCTIVE_PATHS 登记了不存在的路由 {path}（规范化后 {key}）\
                     ——死配置不会报错，只会让下一个人以为这条已经覆盖了"
                )
            });
            assert!(
                !expr.contains("delete("),
                "{path} 已经是 DELETE 方法，方法映射天然给出 3，不必登记在 DESTRUCTIVE_PATHS"
            );
            assert!(
                *kind == 3 || *kind == 9,
                "{path} 的业务类型只能是 3（删除）或 9（清空），实际 {kind}"
            );
        }
    }

    /// b437：登记的每一条都必须真的改变分类结果（反脆弱）。
    ///
    /// 只断言"表里有这条"是不够的——`infer_business_type` 若在登记之前就把路径
    /// 判给了别的类型（比如 `/clean` 前缀先命中），表照样在、结论照样错。
    #[test]
    fn destructive_paths_are_classified() {
        // 挂 POST 的物理删除：必须是 3 而不是 1（新增）
        assert_eq!(
            infer_business_type(Method::POST, "/system/recycle/purge"),
            3,
            "回收站彻底删除是唯一不可恢复的动作，记成「新增」等于审计永远筛不到它"
        );
        // `infer_business_type` 的入参是**路由模板**（`MatchedPath`），不是真实 URL：
        // 带路径参数的端点必须以 `{patId}` 形态比对（这点由本行钉住）。
        assert_eq!(
            infer_business_type(Method::POST, "/system/pat/{patId}/revoke-ak"),
            3,
            "AK/SK 清空是删除凭据，不是新增"
        );
        // 本来就是 DELETE 的破坏性端点：方法映射已正确，不必登记进表
        assert_eq!(
            infer_business_type(Method::DELETE, "/system/file/delete"),
            3
        );
        // `/clean` 与 `/clear` 两条清理形态都要被清空语义覆盖
        assert_eq!(
            infer_business_type(Method::DELETE, "/monitor/slow-sql/clear"),
            9
        );
        assert_eq!(
            infer_business_type(Method::DELETE, "/monitor/error-log/clear"),
            9
        );
        assert_eq!(
            infer_business_type(Method::DELETE, "/monitor/operlog/clean"),
            9
        );
        assert_eq!(
            infer_business_type(Method::DELETE, "/monitor/frontendError/clean"),
            9
        );
        // 对照：普通 POST 仍是新增、普通 DELETE 仍是删除（登记没有把面扩大）
        assert_eq!(infer_business_type(Method::POST, "/system/user"), 1);
        assert_eq!(infer_business_type(Method::DELETE, "/system/user/2"), 3);
    }

    /// b437：前缀表的顺序本身是判据——更具体的路径必须排在宽前缀之前。
    ///
    /// 反例（必须被判红）：`/system/config` 排在 `/system/uploadConfig` 之前的话，
    /// 上传配置的写操作会被记成"参数设置"；`/sso/` 排在 `/sso/consent` 之前的话，
    /// 用户的授权决定会被记成"SSO 协议端点"。这里用**真实样本**逐条钉住归属。
    #[test]
    fn module_prefix_order_resolves_specific_before_broad() {
        let cases: &[(&str, &str)] = &[
            ("/system/uploadConfig/test", "module.uploadConfig"),
            ("/system/async-import/user/submit", "module.task"),
            ("/system/async-import/report/7", "module.task"),
            ("/public/async-download/{token}", "module.task"),
            ("/system/config", "module.config"),
            ("/system/user/profile", "module.profile"),
            ("/system/user/profile/tokens", "module.profile"),
            ("/system/user", "module.user"),
            ("/sso/consent", "module.ssoConsent"),
            ("/sso/token", "module.sso"),
            ("/system/oauth/client", "module.oauthClient"),
            ("/system/oauth/provider", "module.oauth"),
            ("/monitor/my-session/{tokenHash}", "module.online"),
            ("/monitor/pat/{patId}", "module.pat"),
            ("/system/pat/{patId}/rotate-ak", "module.pat"),
            ("/system/report/sub/{subId}/run", "module.report"),
            ("/system/recycle/purge", "module.recycle"),
            ("/system/tenant/domain/verify/{domainId}", "module.tenant"),
            ("/tool/recording/{recordingId}/replay", "module.recording"),
            ("/tool/report-board/{boardId}", "module.reportBoard"),
            ("/login/webauthn/finish", "module.auth"),
            ("/logout", "module.auth"),
            // 未登记路径仍然兜底为 other（兜底分支必须存在，只是写端点不许落进去）
            ("/sso/authorize-something-else", "module.sso"),
        ];
        for (path, want) in cases {
            assert_eq!(infer_module_title(path), *want, "路径 {path} 归类错误");
        }
    }

    #[test]
    fn test_telemetry_path_exact_match() {
        // b69 审计降噪：仅精确匹配遥测上报通道
        assert!(is_telemetry_path("/monitor/frontendError/report"));
        // 前缀相近的业务写接口不得误伤
        assert!(!is_telemetry_path("/monitor/frontendError/clean"));
        assert!(!is_telemetry_path("/monitor/frontendError/1"));
        assert!(!is_telemetry_path("/monitor/frontendError"));
        assert!(!is_telemetry_path("/system/user"));
        assert!(!is_telemetry_path(""));
    }

    #[test]
    fn test_mask_phone_normal() {
        assert_eq!(mask_phone("13812345678"), "138****5678");
    }

    #[test]
    fn test_mask_phone_short() {
        assert_eq!(mask_phone("123"), "***");
    }

    #[test]
    fn test_mask_idcard_normal() {
        assert_eq!(mask_idcard("110101199001011234"), "1101********34");
    }

    #[test]
    fn test_mask_idcard_short() {
        assert_eq!(mask_idcard("12345"), "***");
    }

    #[test]
    fn test_sanitize_response_body_token() {
        let body = r#"{"token":"abc.def.ghi","msg":"ok"}"#;
        let result = sanitize_response_body(body);
        assert!(result.contains("\"***\""));
        assert!(!result.contains("abc.def.ghi"));
        // 验证非敏感字段 msg 被保留
        assert!(result.contains("msg"), "应保留 msg 字段名");
        assert!(result.contains("ok"), "应保留 msg 的值 'ok'");
    }

    #[test]
    fn test_sanitize_response_body_phone() {
        let body = r#"{"phone":"13812345678"}"#;
        let result = sanitize_response_body(body);
        assert!(result.contains("138****5678"));
        // 验证字段名 phone 被保留
        assert!(result.contains("phone"), "应保留 phone 字段名");
    }

    #[test]
    fn test_sanitize_response_body_nested() {
        let body = r#"{"data":{"password":"secret","mobile":"13900001111"}}"#;
        let result = sanitize_response_body(body);
        assert!(result.contains("\"***\""));
        assert!(result.contains("139****1111"));
        assert!(!result.contains("secret"));
    }

    #[test]
    fn test_sanitize_response_body_non_json() {
        // B5：非 JSON 解析失败时不得回写原始响应体，必须返回脱敏占位
        let body = "plain text response";
        let result = sanitize_response_body(body);
        assert_eq!(result, REDACTED_BODY);
        assert!(!result.contains("plain text response"));
    }

    #[test]
    fn test_sanitize_response_body_invalid_json_with_sensitive_phone() {
        // B5：含敏感字段（phone）的非法 JSON，解析失败分支必须脱敏，
        // 不得泄露手机号明文，且返回占位串。
        let body = "{\"phone\":\"13812345678\""; // 缺少闭合括号，非法 JSON
        let result = sanitize_response_body(body);
        assert!(!result.contains("13812345678"), "不应泄露手机号明文");
        assert!(result.contains(REDACTED_BODY), "应返回脱敏占位串");
    }

    #[test]
    fn test_sanitize_response_body_array() {
        let body = r#"[{"token":"t1"},{"token":"t2"}]"#;
        let result = sanitize_response_body(body);
        assert!(result.contains("\"***\""));
        assert!(!result.contains("t1"));
        assert!(!result.contains("t2"));
    }

    // P0-33 改进：email/bankCard/idNo/salt/apiKey 脱敏测试

    #[test]
    fn test_mask_email_normal() {
        assert_eq!(mask_email("alice@example.com"), "a***@example.com");
    }

    #[test]
    fn test_mask_email_no_at() {
        assert_eq!(mask_email("notanemail"), "***");
    }

    #[test]
    fn test_mask_bankcard_normal() {
        // 19 位卡号，保留前 4 后 4，中间 11 个 *
        assert_eq!(mask_bankcard("6222021234567890123"), "6222***********0123");
    }

    #[test]
    fn test_mask_bankcard_short() {
        assert_eq!(mask_bankcard("1234"), "***");
    }

    #[test]
    fn test_sanitize_response_body_email() {
        let body = r#"{"email":"alice@example.com"}"#;
        let result = sanitize_response_body(body);
        assert!(result.contains("a***@example.com"));
        assert!(!result.contains("alice@"));
    }

    #[test]
    fn test_sanitize_response_body_bankcard() {
        let body = r#"{"bankCard":"6222021234567890123"}"#;
        let result = sanitize_response_body(body);
        assert!(result.contains("6222***********0123"));
        assert!(!result.contains("6222021234567890123"));
    }

    #[test]
    fn test_sanitize_response_body_idno() {
        let body = r#"{"idNo":"110101199001011234"}"#;
        let result = sanitize_response_body(body);
        assert!(result.contains("1101********34"));
    }

    #[test]
    fn test_sanitize_response_body_salt_secret_apikey() {
        let body = r#"{"salt":"s3cr3t","apiKey":"ak-12345","secret":"topsecret"}"#;
        let result = sanitize_response_body(body);
        assert!(!result.contains("s3cr3t"));
        assert!(!result.contains("ak-12345"));
        assert!(!result.contains("topsecret"));
        // 三个字段均应被替换为 "***"
        assert_eq!(result.matches("\"***\"").count(), 3);
    }

    /// **PII 补漏回归锁**（本轮）：昵称与头像 URL 此前不在任何脱敏名单内。
    ///
    /// 漏项后果：改昵称的操作会在审计 `oper_diff` 留下前后明文昵称，响应体也会原样回显，
    /// 主体身份可从审计反查 —— 使"匿名化 / 被遗忘权"形同虚设。
    ///
    /// 可证伪性：移除 `sanitize_value` 的 nickname/avatar 分支，本用例立即变红。
    #[test]
    fn test_sanitize_response_body_nickname_and_avatar() {
        let body = r#"{"nickName":"张三丰","avatar":"https://cdn.example.com/u/42.png"}"#;
        let result = sanitize_response_body(body);
        assert!(!result.contains("张三丰"), "昵称必须脱敏");
        assert!(!result.contains("cdn.example.com"), "头像 URL 必须脱敏");
        assert_eq!(result.matches("\"***\"").count(), 2);
        // 下划线形式同样命中
        let snake = sanitize_response_body(r#"{"nick_name":"李四"}"#);
        assert!(!snake.contains("李四"));
    }

    /// **名单一致性锁**：审计 diff 名单（`is_sensitive_key`）与响应体/参数脱敏名单
    /// （`sanitize_value` / `sanitize_param`）必须覆盖同一批 PII 字段。
    ///
    /// 这两处名单历史上是各写一份的（本次已同步把 nickname/avatar 补进三处）；
    /// 本用例作为"下次补字段必须三处同时补"的回归锁。
    #[test]
    fn test_sensitive_field_lists_stay_consistent() {
        for key in [
            "password",
            "pwd",
            "nickName",
            "nick_name",
            "avatar",
            "phonenumber",
            "mobile",
            "email",
            "idCard",
            "idNo",
            "bankCard",
            "cardNumber",
            "apiKey",
            "secret",
            "salt",
            "token",
        ] {
            assert!(is_sensitive_key(key), "审计 diff 名单应覆盖 {key}");
            let body = format!(r#"{{"{key}":"plaintext-value"}}"#);
            let out = sanitize_response_body(&body);
            assert!(
                !out.contains("plaintext-value"),
                "响应体脱敏名单应覆盖 {key}"
            );
        }
    }

    /// **三份名单的逐条对账锁**（b144 把"三处各写一份、只核对两处"收成一条）。
    ///
    /// 立项证据：`oldPassword` / `newPassword` 此前**只**在扁平兜底名单里出现，
    /// 而改密请求体是合法 JSON ⇒ 主路径（`sanitize_value`）从不脱敏，
    /// 实测 `sanitize_param(r#{"oldPassword":"hunter2","newPassword":"brandnew"}#)`
    /// 原样返回两个明文口令（取证见台账 b144）。
    /// 方向取"名单必须互相覆盖"而不是"把主路径改成也读扁平名单"：
    /// 两条通道语义不同（字面键名替换 vs 名字启发），共用一份**判据**而不是共用一份实现。
    #[test]
    fn flat_list_keys_are_recognized_by_the_other_two() {
        for key in SENSITIVE_FLAT_KEYS {
            assert!(
                is_sensitive_key(key),
                "扁平兜底名单里的 {key} 必须同时被 is_sensitive_key 认出，\
                 否则合法 JSON 主路径会漏脱敏"
            );
            // 主路径：整体是合法 JSON
            let body = format!(r#"{{"{key}":"plaintext-value"}}"#);
            let out = sanitize_response_body(&body);
            assert!(!out.contains("plaintext-value"), "主路径必须覆盖 {key}");
            // 兜底路径：整体不是 JSON（超长截断 / form-encoded）
            let flat = sanitize_param(format!("prefix-noise {body} suffix"));
            assert!(!flat.contains("plaintext-value"), "兜底路径必须覆盖 {key}");
        }
        // 采集面自证："名单是空的"会让上面三条恒真（⑬ 的同一课）。
        assert!(
            SENSITIVE_FLAT_KEYS.len() >= 30,
            "扁平名单条数异常少（{}），对账可能已空跑",
            SENSITIVE_FLAT_KEYS.len()
        );
    }

    /// 把 DTO 字段名转成线上（serde）拼写：`rename_all = "camelCase"` 时下划线转驼峰。
    fn to_camel(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        let mut upper = false;
        for c in s.chars() {
            if c == '_' {
                upper = true;
                continue;
            }
            if upper {
                out.extend(c.to_uppercase());
                upper = false;
            } else {
                out.push(c);
            }
        }
        out
    }

    /// 从一个生产文件里抽出「DTO 中会被判敏感的字段名（线上拼写）」
    ///
    /// 采集面刻意只认请求体形态的结构体（`*Dto` / `*Body` / `*Payload` / `*Request` / `*Form`）：
    /// 实体的 `pub` 字段不是"用户提交的键"，把它们算进来会让登记表膨胀到不可维护。
    fn dto_sensitive_fields(text: &str) -> Vec<String> {
        let mut out = Vec::new();
        let bytes = text.as_bytes();
        for (idx, _) in text.match_indices("pub struct ") {
            let rest = &text[idx + "pub struct ".len()..];
            let Some(name_end) = rest.find(|c: char| !(c.is_alphanumeric() || c == '_')) else {
                continue;
            };
            let name = &rest[..name_end];
            let is_body = ["Dto", "Body", "Payload", "Request", "Form"]
                .iter()
                .any(|s| name.ends_with(s));
            if !is_body {
                continue;
            }
            let Some(open_rel) = text[idx..].find('{') else {
                continue;
            };
            let open = idx + open_rel;
            let mut depth = 0usize;
            let mut end = None;
            for (i, ch) in text[open..].char_indices() {
                match ch {
                    '{' => depth += 1,
                    '}' => {
                        depth -= 1;
                        if depth == 0 {
                            end = Some(open + i);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let Some(end) = end else { continue };
            let body = &text[open..end];
            // 属性块在结构体声明之前：`#[serde(rename_all = "camelCase")]`
            //
            // b416：回退 400 必须落在**字符边界**上。旧实现直接 `idx.saturating_sub(400)`
            // 当切片起点，只要该 DTO 之前的注释里有中文（3 字节/字），回退点就可能落进
            // 一个字的中间 ⇒ 判据自己 panic（`start byte index 1516 is not a char boundary`），
            // 真缺陷被"判据崩了"掩盖；而它是否触发取决于**同文件其它内容的长短**——
            // 本轮只是改了相邻 DTO 的注释就让全量 libtest 红了一条。
            let mut attr_start = idx.saturating_sub(400);
            while attr_start < idx && !text.is_char_boundary(attr_start) {
                attr_start += 1;
            }
            let attrs = &text[attr_start..idx];
            let camel = attrs.contains("rename_all = \"camelCase\"");
            for line in body.lines() {
                let t = line.trim();
                let Some(rest) = t.strip_prefix("pub ") else {
                    continue;
                };
                let Some(colon) = rest.find(':') else {
                    continue;
                };
                let fname = rest[..colon].trim();
                if fname.is_empty() || !fname.chars().all(|c| c.is_alphanumeric() || c == '_') {
                    continue;
                }
                let wire = if camel {
                    to_camel(fname)
                } else {
                    fname.to_string()
                };
                if classify_sensitive_key(&wire).is_some() {
                    out.push(wire);
                }
            }
            let _ = bytes;
        }
        out
    }

    /// b371（闭合腿）：**DTO 里被判敏感的字段名，必须出现在兜底名单里**。
    ///
    /// 兜底路径（JSON 解不开的截断体 / form-encoded）是**精确拼写匹配**——判据认了而名单
    /// 没补，那条路照样明文落库。已有的 `flat_list_keys_are_recognized_by_the_other_two`
    /// 只钉了「名单 ⊆ 判据」，漏的正是「判据 ⊋ 名单」这另一半（b371 立项时实测：
    /// `contactEmail` / `notifyEmail` / `maxmindLicenseKey` 等 9 个键正是这么漏的）。
    #[test]
    fn every_sensitive_dto_field_is_in_the_flat_list() {
        use crate::common::prod_scan::{self, Comments, Scan};
        let cfg = Scan {
            strip_test_code: true,
            comments: Comments::Blank,
            exclude: &[],
            ..Default::default()
        };
        let mut missing: Vec<String> = Vec::new();
        let mut scanned = 0usize;
        for rel in prod_scan::rel_paths("src") {
            if rel.contains("integration_tests") {
                continue;
            }
            let f = prod_scan::prod_file(&rel, &cfg);
            if f.lines.is_empty() {
                continue;
            }
            for wire in dto_sensitive_fields(&f.text()) {
                scanned += 1;
                if !SENSITIVE_FLAT_KEYS.contains(&wire.as_str()) {
                    missing.push(format!("{rel}: {wire}"));
                }
            }
        }
        // 采集面自证：扫不到东西时上面的断言会恒真
        assert!(
            scanned >= 15,
            "采集面塌了：只扫到 {scanned} 个敏感 DTO 字段（阈值 15）"
        );
        assert!(
            missing.is_empty(),
            "这些 DTO 字段被判敏感却没进兜底名单——截断体/form-encoded 路径会明文落审计：\n{}",
            missing.join("\n")
        );
    }

    /// b416：属性块回退必须落在字符边界上（否则判据自己 panic，真缺陷被掩盖）。
    ///
    /// 反证：把实现退回 `let attr_start = idx.saturating_sub(400);` 直接切片，本用例
    /// 在第一个 DTO 前有 134 个"败"字（402 字节）时立即 panic
    /// （`start byte index 2 is not a char boundary`）——与全量 libtest 实测的
    /// `index 1516 … inside '败'` 同一形态；它是否触发取决于**同文件其它内容的长短**。
    #[test]
    fn dto_sensitive_fields_survives_multibyte_prefix_at_slice_edge() {
        // 402 字节前缀 ⇒ idx-400 = 2，正好落在第一个 3 字节字符内部
        let prefix = "败".repeat(134);
        // 字段必须独立成行（`dto_sensitive_fields` 按行识别 `pub ` 开头）
        let src = format!("{prefix}pub struct FooDto {{\n    pub password: String,\n}}\n");
        let fields = dto_sensitive_fields(&src);
        assert!(
            fields.iter().any(|f| f == "password"),
            "多字节前缀下的切片必须仍能识别敏感字段，实际 {fields:?}"
        );
    }

    /// b371：`sanitize_value` 不得重新长出内联键判据（判据的第三份副本）。
    ///
    /// 改造前它是四组 `lower.contains(…)` 布尔，与 `is_sensitive_key` 是同一判据的两份
    /// 实现；b144 的 `oldPassword` 漏网正是"改了一处、另一处不动"。判据取窄：
    /// 函数体里出现 `lower.contains(` 或 `lower ==` 即红——只能调 `classify_sensitive_key`。
    #[test]
    fn sanitize_value_must_delegate_instead_of_re_deciding() {
        let body = crate::common::prod_scan::fn_body(
            include_str!("oper_log.rs"),
            "fn sanitize_value(v: &mut serde_json::Value)",
        )
        .expect("sanitize_value 必须存在（签名改了要同步本锁）");
        for banned in ["lower.contains(", "lower =="] {
            assert!(
                !body.contains(banned),
                "sanitize_value 里出现内联判据 `{banned}`——判据必须只在 classify_sensitive_key"
            );
        }
        assert!(
            body.contains("classify_sensitive_key(&k)"),
            "sanitize_value 必须按 classify_sensitive_key 派发"
        );
        // 控制组：把内联判据塞回合成文本，判据必须能抓到
        let regressed = "fn sanitize_value(v: &mut serde_json::Value) {\n    let lower = k.to_lowercase();\n    if lower.contains(\"token\") {}\n}\n";
        let body2 = crate::common::prod_scan::fn_body(regressed, "fn sanitize_value").unwrap();
        assert!(
            body2.contains("lower.contains("),
            "夹具失效：合成文本里没有内联判据"
        );
    }

    /// b371 行为面：MaxMind 许可密钥与联系人邮箱不得进审计；排障用的算法名不得被误伤。
    ///
    /// 立案时的实测反例：`PUT /monitor/ip-location/config` 的请求体键是
    /// `maxmindLicenseKey`——`phone/mobile/idcard/email/bankcard/token/password/secret/…`
    /// **一条都不命中**，于是付费许可密钥明文写进 `sys_oper_log.oper_param`
    /// （该表是跨租户可读面）。
    #[test]
    fn license_key_and_contact_email_never_reach_the_audit_row() {
        let param = r#"{"updateSource":"maxmind","maxmindAccountId":"123456","maxmindLicenseKey":"MmLicKey-PLAINTEXT","contactEmail":"owner@example.com","idTokenAlg":"RS256","autoUpdateEnabled":true}"#;
        let out = sanitize_param(param.to_string());
        assert!(
            !out.contains("MmLicKey-PLAINTEXT"),
            "许可密钥不得进审计，实际: {out}"
        );
        assert!(
            !out.contains("owner@example.com"),
            "联系人邮箱必须按邮箱掩码，实际: {out}"
        );
        // 对照组：设备号与算法名是排障必需信息，不得被抹（C.9 的另一半）
        assert!(out.contains("123456"), "账号 ID 不是秘密，不得误伤: {out}");
        assert!(
            out.contains("RS256"),
            "`idTokenAlg` 的值是算法名不是凭据，不得误伤: {out}"
        );
    }

    /// b699 行为面：AI 日 token 配额是安全参数（阈值），审计必须能读出改动前后值；
    /// 同形凭据键仍须整值抹掉（`contains("token")` 不得因豁免被整体放松）。
    #[test]
    fn quota_token_limits_are_readable_while_token_credentials_stay_masked() {
        let param = r#"{"dailyTokenLimit":1000000,"tenantDailyTokenLimit":5000000,"dailyRequestLimit":100,"daily_token_limit":1000000,"tenant_daily_token_limit":5000000,"accessToken":"tok-PLAINTEXT","refresh_token":"refresh-PLAINTEXT"}"#;
        let out = sanitize_param(param.to_string());
        for kept in [
            "1000000",
            "5000000",
            "dailyTokenLimit",
            "tenantDailyTokenLimit",
        ] {
            assert!(
                out.contains(kept),
                "配额阈值字段 `{kept}` 是安全参数，不得脱敏，实际: {out}"
            );
        }
        assert!(
            !out.contains("tok-PLAINTEXT"),
            "accessToken 必须抹掉: {out}"
        );
        assert!(
            !out.contains("refresh-PLAINTEXT"),
            "refresh_token 必须抹掉: {out}"
        );
    }

    /// b371 行为面：截断恰好落在值的中间时，**尾部半截值也必须抹掉**。
    ///
    /// 旧实现在"值没有闭合引号"时直接 `break`，把这一段没闭合的值原样留在审计里；
    /// 而"超长被截断"正是这条兜底路径存在的理由——最该抹的那一格反而最常漏。
    #[test]
    fn truncated_tail_value_is_masked_instead_of_leaked() {
        let cut = r#"{"maxmindLicenseKey":"MmLicKey-PLAINTEXT-TAIL"#;
        let out = sanitize_param(cut.to_string());
        assert!(
            !out.contains("MmLicKey-PLAINTEXT-TAIL"),
            "截断体里没闭合的密钥值不得残留，实际: {out}"
        );
        assert!(out.contains("***"), "必须替换为 ***，实际: {out}");
    }

    /// 真实改密载荷：口令三键必须全部消失，而非口令字段不得被连带抹掉。
    #[test]
    fn password_key_variants_never_reach_the_audit_row() {
        let param = r#"{"oldPassword":"hunter2","newPassword":"brandnew","confirmPassword":"brandnew","username":"admin","pwd_update_time":"2026-11-01 09:00:00","must_change_pwd":"1"}"#;
        let out = sanitize_param(param.to_string());
        for secret in ["hunter2", "brandnew"] {
            assert!(!out.contains(secret), "口令明文不得进入审计，实际: {out}");
        }
        // 对照组（⑮ 的"闸门生效"与"按钮失灵"同形防线）：排障要用的时间与标志位
        // **不得**被顺手抹掉——C.9 要求同时钉住"不误伤排障必需信息"。
        assert!(
            out.contains("2026-11-01 09:00:00"),
            "pwd_update_time 是排障字段，脱敏不得吞掉它: {out}"
        );
        assert!(out.contains("must_change_pwd"), "{out}");
        assert!(out.contains("admin"), "用户名必须保留: {out}");
    }

    /// 「字符串里装的 JSON」是本仓多处配置列的既有形状；不下降就是内层密钥原样留档。
    #[test]
    fn stringified_json_payloads_are_descended_and_masked() {
        let inner = r#"{"gateway_url":"http://sms.example.com/send","auth_value":"TOPSECRET","phone_field":"mobile"}"#;
        let param = format!(
            r#"{{"channelType":"sms","channelName":"网关A","configJson":{}}}"#,
            serde_json::to_string(inner).unwrap()
        );
        let out = sanitize_param(param);
        assert!(
            !out.contains("TOPSECRET"),
            "configJson 内嵌串的 auth_value 必须被脱敏"
        );
        // 内层的非敏感字段仍可读（网关地址是排障必需信息）
        assert!(
            out.contains("sms.example.com"),
            "脱敏不得吞掉网关 URL: {out}"
        );
        // 数组里装的串同样下降
        let arr = format!(
            r#"{{"items":[{}]}}"#,
            serde_json::to_string(r#"{"secret":"ARRASECRET"}"#).unwrap()
        );
        assert!(!sanitize_param(arr).contains("ARRASECRET"));
    }

    /// 下降只在"真的脱敏出差异"时重写文本：合法但无敏感信息的串必须逐字节不动。
    #[test]
    fn structured_strings_without_secrets_are_left_byte_identical() {
        let original = r#"{"zField":1,"aField":"keep me"}"#;
        // 外层 JSON 里这段串是**带转义**的形状；拿原文去 `contains` 比的是两个不同
        // 编码层，断言必然假红（本轮实测踩过一次，结论错在判据不在产品）。
        let encoded = serde_json::to_string(original).unwrap();
        let param = format!(r#"{{"remark":{}}}"#, encoded);
        let out = sanitize_param(param);
        assert!(
            out.contains(&encoded),
            "无敏感字段时不得重新序列化（键序/空白会变，历史审计对账会误判）：{out}"
        );
        // `encoded` 里 zField 排在 aField 之前；serde_json 的 Object 是 BTreeMap，
        // 一旦被重新解析+序列化必然变成 aField 在前。所以"含 encoded"同时证了键序未动。
        assert!(
            out.find("zField").unwrap() < out.find("aField").unwrap(),
            "{out}"
        );
        // 标量串（"123" / "true"）不是结构，绝不下降
        let scalar = r#"{"code":"123","ok":"true","desc":"{not json}"}"#;
        let out = sanitize_param(scalar.to_string());
        assert!(out.contains("123") && out.contains("true"), "{out}");
    }

    /// 兜底路径的两种漏网形状：同名键多处、以及转义形状（截断后的嵌套串）。
    #[test]
    fn flat_mode_covers_repeated_keys_and_escaped_shapes() {
        // 截断后整体不是合法 JSON ⇒ 走兜底；同名口令出现两次，两处都得替。
        let broken = r#"{"oldPassword":"AAA","note":"xxxxxxxxxxxxxxxxxxxxxxxxxx"#;
        let out = sanitize_param(broken.to_string());
        assert!(!out.contains("AAA"), "首个口令必须被替: {out}");

        let repeated = r#"prefix {"password":"P1","other":"y","password2":"ignored"} suffix"#;
        let out = sanitize_param(format!("{repeated} ...cut"));
        assert!(!out.contains("P1"), "{out}");

        // 转义形状：外层已被截断、内层 configJson 仍是 \"key\":\"value\" 形状
        let escaped =
            r#"prefix {\"auth_value\":\"INSIDESECRET\",\"x\":1} suffix-and-no-closing-brace"#;
        let out = sanitize_param(escaped.to_string());
        assert!(
            !out.contains("INSIDESECRET"),
            "转义形状（嵌套串）在兜底路径同样必须脱敏: {out}"
        );
    }

    // C-1 新 P0：safe_truncate 单元测试

    #[test]
    fn test_safe_truncate_short_string_unchanged() {
        // 短字符串不应被截断
        assert_eq!(safe_truncate("hello", 100), "hello");
    }

    #[test]
    fn test_safe_truncate_ascii_exact_boundary() {
        // ASCII 字符串在字节边界截断（每个字符 1 字节）。
        // b349：标记 14 字节必须从预算内预留——原实现 5+14=19 字节超预算，
        // 在 MAX_LOG_FIELD_LEN=列宽（VARCHAR(2000)）场景下 MySQL STRICT 1406
        // ⇒ 整行审计丢失。新契约：结果恒 ≤ max_bytes（预算硬顶优先于标记展示）。
        let s = "abcdefghij";
        let result = safe_truncate(s, 5);
        assert!(result.len() <= 5, "结果 {result:?} 必须恒 ≤ max_bytes=5");
        // 2000（=列宽）场景：截断结果必须 ≤ 2000 且含标记
        let big = "x".repeat(5000);
        let result = safe_truncate(&big, 2000);
        assert_eq!(result.len(), 2000, "2000 场景应恰好吃满预算");
        assert!(result.ends_with("...(truncated)"));
        // 变异对照（旧实现形状）：截满 2000 再加标记 = 2014 > 列宽 → 1406
        assert_ne!(result.len(), 2014);
    }

    #[test]
    fn test_safe_truncate_multibyte_no_panic() {
        // 多字节 UTF-8 字符串：3 字节中文字符
        // 模拟 MAX_LOG_FIELD_LEN=2000 落在中文中间的场景（使用更小的阈值）
        let s = "中".repeat(10); // 30 字节
        // 不应在字符中间 panic，结果应是完整中文字符 + 截断标记，且恒 ≤ max_bytes
        let result = safe_truncate(&s, 10);
        assert!(
            result.len() <= 10,
            "结果必须恒 ≤ max_bytes=10（b349 预算硬顶）"
        );
        // 10 < 标记长 14 ⇒ 极小上限下宁缺标记不超预算
        assert!(!result.ends_with("...(truncated)"), "10 字节预算装不下标记");
        // 截断后的字符主体应是合法 UTF-8（完整中文字符）
        assert!(result.chars().all(|c| c == '中'));
        // 大阈值（≥ 标记长）场景：中文 + 标记齐备
        let result2 = safe_truncate(&s, 20);
        assert!(result2.len() <= 20);
        assert!(result2.ends_with("...(truncated)"));
        let body = result2.trim_end_matches("...(truncated)");
        assert!(body.chars().all(|c| c == '中'));
    }

    #[test]
    fn test_safe_truncate_empty_max_bytes() {
        // max_bytes=0 时应返回空字符串（b349：预算硬顶——旧实现返回 14 字节标记
        // 超预算；0 预算装不下任何字节，宁缺标记）
        let result = safe_truncate("abc", 0);
        assert_eq!(result, "");
    }

    // ==================== G6 审计增强：WebHook 留痕 + 敏感操作分类 ====================

    #[test]
    fn test_infer_module_title_webhook() {
        // WebHook 回调配置 / 推送日志均归类为 module.webHook
        assert_eq!(
            infer_module_title("/monitor/webHook/list"),
            "module.webHook"
        );
        assert_eq!(infer_module_title("/monitor/webHook"), "module.webHook");
        assert_eq!(
            infer_module_title("/monitor/webHook/export"),
            "module.webHook"
        );
        assert_eq!(
            infer_module_title("/monitor/webHook/{id}"),
            "module.webHook"
        );
        assert_eq!(
            infer_module_title("/monitor/webHook/log/list"),
            "module.webHook"
        );
        assert_eq!(
            infer_module_title("/monitor/webHook/log/{id}"),
            "module.webHook"
        );
        // 不干扰相邻模块
        assert_eq!(infer_module_title("/monitor/job"), "module.job");
        assert_eq!(infer_module_title("/monitor/operlog"), "module.operlog");
    }

    #[test]
    fn test_infer_module_title_sso() {
        // v5 第八轮：SSO 同意决策 / 客户端管理操作日志归类
        assert_eq!(infer_module_title("/sso/consent"), "module.ssoConsent");
        assert_eq!(
            infer_module_title("/system/oauth/client"),
            "module.oauthClient"
        );
        assert_eq!(
            infer_module_title("/system/oauth/client/list"),
            "module.oauthClient"
        );
        // grants 自助管理归个人中心（页面在个人中心内）
        assert_eq!(
            infer_module_title("/system/user/profile/sso-grants"),
            "module.profile"
        );
        // 不干扰相邻模块
        assert_eq!(infer_module_title("/system/user"), "module.user");
        // b437：`/sso/*` 协议端点（authorize/token/revoke/…)统一归 module.sso。
        // 改前这里是 "module.other"——但 `/sso/authorize` 是 OAuth 授权码的**发放入口**，
        // 记成"其他"等于让审计的人无法按协议面筛查。
        assert_eq!(infer_module_title("/sso/authorize"), "module.sso");
    }

    #[test]
    fn test_infer_business_type_webhook_operations() {
        // 导出（写出推送记录/回调配置）归类为导出=5
        assert_eq!(
            infer_business_type(Method::POST, "/monitor/webHook/export"),
            5
        );
        assert_eq!(
            infer_business_type(Method::POST, "/monitor/webHook/log/export"),
            5
        );
        // 清空推送记录归类为清空=9
        assert_eq!(
            infer_business_type(Method::DELETE, "/monitor/webHook/log/clean"),
            9
        );
        // 重试属于写操作（POST），无特殊类型匹配 → 按方法=新增=1
        assert_eq!(
            infer_business_type(Method::POST, "/monitor/webHook/log/{ids}/retry"),
            1
        );
        assert_eq!(
            infer_business_type(Method::POST, "/monitor/webHook/log/dead-letter/retry"),
            1
        );
        // 启停回调是修改 → PUT=2
        assert_eq!(
            infer_business_type(Method::PUT, "/monitor/webHook/{id}/status"),
            2
        );
    }

    /// b477/b668：未知长度（无 Content-Length 且 size_hint 不精确，如 chunked/流式）时
    /// **不得缓冲**——`to_bytes` 一旦失败，body 已被消费、无法透传，原实现会回传
    /// "200 + 空响应体"（流式导出超上限必现）；但长度已知（含无头 + size_hint 精确的
    /// Axum Json 响应）必须缓冲脱敏，否则所有写操作的 json_result 退化成占位符。
    ///
    /// 三条判据（形状锁，采集面 = 生产码去掉测试模块）：
    /// ① 有独立的"未知长度 ⇒ 直传"分支，且其窗口内不得出现 `to_bytes(`；
    /// ② 该分支出现在 `to_bytes(` **之前**（顺序即保护）；
    /// ③ 已知长度判定必须同时消费 Content-Length 与 size_hint（不能只看头）；
    /// ④ 变异自检：把该分支删掉必须让 ① 变红（否则锁只是装饰）。
    #[test]
    fn missing_content_length_streams_past_instead_of_buffering() {
        let cfg = crate::common::prod_scan::Scan {
            strip_test_code: true,
            comments: crate::common::prod_scan::Comments::Blank,
            include_integration_tests: false,
            exclude: &[],
            roots: &["src/middleware"],
        };
        let text = crate::common::prod_scan::prod_file("src/middleware/oper_log.rs", &cfg).text();

        let resolve = text
            .find("fn resolve_resp_body_len(")
            .expect("缺少响应体已知长度解析函数（b668）");
        let resolve_end = text[resolve..]
            .find("\n}\n")
            .map(|i| resolve + i + 3)
            .unwrap_or(text.len());
        let resolve_window = &text[resolve..resolve_end];
        assert!(
            resolve_window.contains("resp_body.size_hint()")
                || resolve_window.contains(".size_hint()"),
            "已知长度解析必须读取 Body::size_hint：{resolve_window}"
        );
        let calc = text
            .find("let known_resp_len = resolve_resp_body_len(")
            .expect("响应分支缺少 known_resp_len 计算");
        let calc_line_end = text[calc..]
            .find('\n')
            .map(|i| calc + i)
            .unwrap_or(text.len());
        let calc_line = &text[calc..calc_line_end];
        assert!(
            calc_line.contains("resp_content_length"),
            "known_resp_len 必须接收 Content-Length 头：{calc_line}"
        );
        assert!(
            calc_line.contains("&resp_body"),
            "known_resp_len 必须接收响应体 size_hint 来源：{calc_line}"
        );

        let guard = text
            .find("} else if known_resp_len.is_none() {")
            .expect("缺少『响应未知长度 ⇒ 直传』分支（b477/b668）");
        let rest = &text[guard..];
        let end = rest
            .find("\n    } else {")
            .expect("该分支后应有正常缓冲分支");
        let window = &rest[..end];
        assert!(
            !window.contains("to_bytes("),
            "无已知长度的分支不得缓冲（body 读失败即无法透传），实际窗口：{window}"
        );
        assert!(
            window.contains("Response::from_parts"),
            "该分支必须把原 body 原样透传回去"
        );

        // 顺序即保护：该分支必须排在响应体 to_bytes 之前
        let to_bytes_at = text
            .find("let (resp_bytes, resp_read_err) = match to_bytes(")
            .expect("响应体缓冲处消失");
        assert!(
            guard < to_bytes_at,
            "『无已知长度直传』必须在响应体缓冲之前判定（否则已经读过 body）"
        );

        // 变异：删掉该分支，判据必须变红
        let mutated = text.replacen(
            "} else if known_resp_len.is_none() {",
            "} else if false {",
            1,
        );
        assert_ne!(mutated, text, "变异未生效：分支文本已变");
        assert!(
            !mutated.contains("} else if known_resp_len.is_none() {"),
            "变异后仍能找到原分支 ⇒ 判据采集面失效"
        );
    }

    /// b668 行为判据：Axum `Body::from(bytes)` 无 Content-Length 头时 size_hint 精确 ⇒ 必须判为已知；
    /// 真正未知大小的流式 body（StreamBody）⇒ None 走直传；头与 size_hint 取较大者（防头少报绕过超大跳过）。
    #[test]
    fn resolve_resp_body_len_distinguishes_exact_from_streaming() {
        let exact = Body::from(vec![b'x'; 128]);
        assert_eq!(
            resolve_resp_body_len(None, &exact),
            Some(128),
            "无 Content-Length 的精确大小响应不得被当成流式（否则 json_result 全部退化成占位符）"
        );
        assert_eq!(
            resolve_resp_body_len(Some(4096), &exact),
            Some(4096),
            "头与 size_hint 取较大者"
        );
        assert_eq!(
            resolve_resp_body_len(Some(2 * 1024 * 1024), &Body::empty()),
            Some(2 * 1024 * 1024),
            "只有头也必须得到已知长度"
        );

        let streaming = Body::from_stream(futures::stream::iter(vec![Ok::<
            axum::body::Bytes,
            std::io::Error,
        >(
            axum::body::Bytes::from_static(b"chunk"),
        )]));
        assert_eq!(
            resolve_resp_body_len(None, &streaming),
            None,
            "未知大小流式响应必须走直传，不得缓冲"
        );
    }

    #[test]
    fn test_is_write_method_webhook() {
        // 写操作需被 oper_log 记录以实现敏感操作留痕
        assert!(is_write_method(Method::POST));
        assert!(is_write_method(Method::PUT));
        assert!(is_write_method(Method::DELETE));
        // b477：PATCH 也是写操作（贯穿口径按语义收齐，防新增 PATCH 写路由不留痕）
        assert!(is_write_method(Method::PATCH));
        // 查询类 GET 不记录（避免噪声）
        assert!(!is_write_method(Method::GET));
        assert!(!is_write_method(Method::HEAD));
        assert!(!is_write_method(Method::OPTIONS));
    }

    /// b339：有副作用的 GET 必须进审计面，且只认精确的 `delete=true`。
    #[test]
    fn test_is_destructive_get() {
        assert!(is_destructive_get(
            &Method::GET,
            Some("fileName=a.pdf&delete=true")
        ));
        assert!(is_destructive_get(&Method::GET, Some("DELETE=TRUE")));
        // 非删除参数不得误判（子串匹配会在这里翻车）
        assert!(!is_destructive_get(&Method::GET, Some("delete=false")));
        assert!(!is_destructive_get(&Method::GET, Some("nodelete=true")));
        assert!(!is_destructive_get(&Method::GET, Some("fileName=a.pdf")));
        assert!(!is_destructive_get(&Method::GET, None));
        // 方法不是 GET 时由 is_write_method 负责，不走本判据
        assert!(!is_destructive_get(&Method::POST, Some("delete=true")));
    }

    /// 哨兵必须在值域**之外**：`0` 是平台租户号，拿它当"没记录"会把平台代管操作
    /// 写成未记录（AGENTS ㉓「夹具/哨兵的形状必须等于生产码真实值域」）。
    #[test]
    fn target_tenant_sentinel_is_outside_the_tenant_domain() {
        let fresh = TargetTenant::new();
        assert_eq!(fresh.get(), None, "新建单元必须是「未记录」");
        assert_eq!(
            TargetTenant::default().get(),
            None,
            "Default 必须等价于 new()"
        );
        // 平台租户 0 必须能被表达（旧实现若把哨兵取 0，这一条直接红）
        fresh.set(0);
        assert_eq!(
            fresh.get(),
            Some(0),
            "tenant_id=0 是合法目标，不得与「未写入」同形"
        );
        fresh.set(9030);
        assert_eq!(
            fresh.get(),
            Some(9030),
            "后写覆盖前写（同一请求只会有一个目标）"
        );
        assert_eq!(
            UNSET_TENANT,
            i64::MIN,
            "哨兵取值变了就必须重新证明一次它在值域外"
        );
    }

    /// **中毒形态反查**：`TargetTenant` 的实现段里不得再出现任何"锁失败被折成正常值"的
    /// 写法——用共用的 `fold_scan::lock_poison_folds`（本批项 27 并轨的第一位消费者），
    /// 而不是在本模块再抄一份字符串匹配（两份实现必漂，AGENTS ㉘）。
    #[test]
    fn target_tenant_implementation_has_no_poison_fold_shape() {
        use crate::common::fold_scan;
        let scan = crate::common::prod_scan::Scan::default();
        let text = crate::common::prod_scan::prod_file("src/middleware/oper_log.rs", &scan).text();
        let at = text
            .find("impl TargetTenant {")
            .expect("找不到 TargetTenant 实现段 ⇒ 结构变了，本锁的输入已坏");
        // 取到该 impl 的配平块（下一个顶格 `}` 即结束）
        let rest = &text[at..];
        let end = rest
            .find("\n}")
            .unwrap_or_else(|| panic!("TargetTenant 实现段花括号不配平 ⇒ 输入坏"));
        let body = &rest[..end + 2];
        let hits = fold_scan::lock_poison_folds(body);
        assert!(
            hits.is_empty(),
            "TargetTenant 里又出现把锁故障折成正常值的形状：{hits:?}——\
             审计归属会静默缺失且无法归因（b149 项 18 立的案）"
        );
        // 活性反证：同一条判据必须抓得住被修掉的旧形状
        let defective = "impl TargetTenant {\n    fn get(&self) -> Option<i64> {\n        self.0.lock().ok().and_then(|g| *g)\n    }\n}\n";
        assert!(
            !fold_scan::lock_poison_folds(defective).is_empty(),
            "反例文本没被抓到 ⇒ 判据恒真（前言 ⑥）"
        );
    }

    /// 一个**必然序列化失败**的夹具。
    ///
    /// 为什么不能拿 `f64::NAN` 造这一臂：`serde_json::to_value(NAN)` 写的是 `null`
    /// 而**不是 Err**，用它当夹具时"序列化失败"那条臂在测试里根本走不到，
    /// 判据会绿着把生产形状漏掉（AGENTS ㉓：夹具的形状必须等于被检对象的真实产出形状）。
    struct AlwaysFails;

    impl serde::Serialize for AlwaysFails {
        fn serialize<S: serde::Serializer>(&self, _s: S) -> Result<S::Ok, S::Error> {
            Err(<S::Error as serde::ser::Error>::custom(
                "夹具：序列化必然失败",
            ))
        }
    }

    /// b327（P1）：审计快照在鉴权前按平台视角读，读到的他租实体不得进 `oper_before`。
    /// 唯一出口 `snapshot_outcome` 按实体自带 tenantId + 操作者 tid 做读侧谓词校验：
    /// 他租 ⇒ Absent（与"这一行不在"同形、无可泄漏内容）；平台管理员(tid=0) ⇒ Found；
    /// 无 tenantId 的平台共享实体（sys_menu）⇒ Found（无租户归属，不作判据）。
    #[test]
    fn snapshot_outcome_drops_cross_tenant_entity_before_audit_log() {
        let foreign = serde_json::json!({
            "userId": 9,
            "userName": "victim",
            "phonenumber": "13800138000",
            "email": "victim@example.com",
            "tenantId": 7
        });
        // 租户 3 的操作者读到了租户 7 的用户 ⇒ 必须丢弃（否则 PII 进 oper_before）
        assert!(matches!(
            snapshot_outcome(Ok::<_, ServiceError>(foreign.clone()), 3),
            SnapshotRead::Absent
        ));
        // 同一资源，本人租户 7 ⇒ 正常留快照
        assert!(matches!(
            snapshot_outcome(Ok::<_, ServiceError>(foreign.clone()), 7),
            SnapshotRead::Found(_)
        ));
        // 平台管理员（tid=0）代管任意租户 ⇒ 正常留快照
        assert!(matches!(
            snapshot_outcome(Ok::<_, ServiceError>(foreign), 0),
            SnapshotRead::Found(_)
        ));
        // 无 tenantId 的平台共享实体（menu）⇒ 放行，不把"缺字段"误判成越权
        let platform = serde_json::json!({ "menuId": 1, "menuName": "系统管理" });
        assert!(matches!(
            snapshot_outcome(Ok::<_, ServiceError>(platform), 3),
            SnapshotRead::Found(_)
        ));
        // snake_case 兼容（部分内部快照未 rename camelCase）
        let snake = serde_json::json!({ "userId": 8, "tenant_id": 9 });
        assert!(matches!(
            snapshot_outcome(Ok::<_, ServiceError>(snake), 3),
            SnapshotRead::Absent
        ));
    }

    /// 快照读取的三条臂必须是**三种可区分的结局**（b155 项 3⑥ 立案的那一折）。
    #[test]
    fn snapshot_outcome_keeps_the_three_outcomes_distinct() {
        // ① 读到 ⇒ Found，且实体原样交出去
        let vo = serde_json::json!({ "userId": 7, "userName": "e2e" });
        match snapshot_outcome(Ok::<_, ServiceError>(vo.clone()), 0) {
            SnapshotRead::Found(value) => assert_eq!(value, vo, "Found 必须原样携带读到的实体"),
            other => panic!("读到实体却落进 {other:?} ⇒ 快照值在归一层被丢掉"),
        }
        // ② 这一行确实不在 ⇒ Absent，且不带故障文案（否则 DELETE 的幂等路径每轮刷 WARN）
        match snapshot_outcome(
            Err::<serde_json::Value, _>(ServiceError::not_found("不存在")),
            0,
        ) {
            SnapshotRead::Absent => {}
            other => panic!("「没有这一行」落进 {other:?} ⇒ 正常结局被当成故障留痕"),
        }
        // ③ 读不出来 ⇒ Unreadable，且原因里必须看得见码值与文案（可归因，不是一个「失败」）
        match snapshot_outcome(
            Err::<serde_json::Value, _>(ServiceError::new(503, "连接池耗尽")),
            0,
        ) {
            SnapshotRead::Unreadable(why) => {
                assert!(why.contains("503"), "留痕里看不见码值 ⇒ 无法归因：{why}");
                assert!(why.contains("连接池耗尽"), "留痕里看不见原因：{why}");
            }
            other => panic!("故障被折成 {other:?} ⇒ 在审计面上与「没有这一行」逐字节同形"),
        }
        // ④ 序列化失败同样算 Unreadable，**绝不**产出 `Some(Value::Null)`
        //（旧写法的 `unwrap_or_default()` 会落库成字符串 "null"，界面显示 null）
        match snapshot_outcome(Ok::<_, ServiceError>(AlwaysFails), 0) {
            SnapshotRead::Unreadable(why) => {
                assert!(why.contains("序列化失败"), "留痕没说是哪一腿坏了：{why}")
            }
            other => panic!("序列化失败落进 {other:?} ⇒ 又被折成了正常值"),
        }
    }

    /// 「404 ⇒ 这一行不存在」是一条**关系**，不是记住的数字（72(a)）。
    ///
    /// `ServiceError::not_found` 的码值若被改动，本锁与 `SNAPSHOT_NOT_FOUND_CODE` 一起红；
    /// 少了这一条，读侧就会把真故障读成「不存在」（静默）或把正常幂等 DELETE 刷成 WARN（噪声），
    /// 两个方向都由这里拦住。
    #[test]
    fn the_absent_arm_follows_the_not_found_constructor() {
        assert_eq!(
            ServiceError::not_found("x").code,
            SNAPSHOT_NOT_FOUND_CODE,
            "`ServiceError::not_found` 的码值变了 ⇒ 读侧的「这一行不存在」判据必须同批改"
        );
        // 反向：其余构造器都不得落进这个码，否则故障被 Absent 吞掉
        for other in [
            ServiceError::internal("x").code,
            ServiceError::bad_request("x").code,
            ServiceError::forbidden("x").code,
            ServiceError::unauthorized("x").code,
        ] {
            assert_ne!(
                other, SNAPSHOT_NOT_FOUND_CODE,
                "码值 {other} 与「不存在」撞了"
            );
        }
        // 越权（403）在快照读点上结构上到不了（全部按平台视角调用）；
        // 真到了也只能算「读不出来」——方向取「向留痕倾斜」（69(a)），不为其单开一档。
        assert!(
            matches!(
                snapshot_outcome(Err::<serde_json::Value, _>(ServiceError::forbidden("x")), 0),
                SnapshotRead::Unreadable(_)
            ),
            "非 404 的错误必须算读不出来"
        );
    }

    /// `oper_diff` 的三种形状必须互不相同（b155 项 3⑥ 的另一半：确认没变 ≠ 算不出来）。
    #[test]
    fn confirmed_no_change_is_not_the_same_shape_as_no_authority() {
        let a = serde_json::json!({ "userName": "x", "status": "0" });
        // ① 两侧都是对象且逐字段相同 ⇒ "[]"（服务端**确认**无变化）
        assert_eq!(
            compute_field_diff(&a, &a),
            "[]",
            "确认无变化必须写空数组：空串在前端等于「本条没有权威 diff」⇒ 静默回退启发式"
        );
        // ② 真有变化 ⇒ 非空数组，且只记变化的字段
        let b = serde_json::json!({ "userName": "y", "status": "0" });
        let raw = compute_field_diff(&a, &b);
        let parsed: Vec<serde_json::Value> = serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("② 必须是合法 JSON 数组：{raw}（{e}）"));
        assert_eq!(parsed.len(), 1, "只应记 userName，实测 {raw}");
        assert_eq!(parsed[0]["field"], "userName");
        // ③ 有一侧不是对象 ⇒ 空串 =「算不出权威 diff」，前端据此才允许回退
        assert_eq!(
            compute_field_diff(&serde_json::Value::Null, &a),
            String::new(),
            "非对象输入不得被写成「确认无变化」"
        );
        assert_eq!(
            compute_field_diff(&a, &serde_json::json!([1, 2])),
            String::new(),
            "数组侧同样算「没有权威结果」"
        );
        // ④ 敏感字段两向：新旧都遮蔽，明文不得进审计
        let p1 = serde_json::json!({ "newPassword": "old-secret" });
        let p2 = serde_json::json!({ "newPassword": "new-secret" });
        let masked = compute_field_diff(&p1, &p2);
        assert!(
            masked.contains("***") && !masked.contains("secret"),
            "口令明文进审计：{masked}"
        );
    }

    /// 审计快照的读取面**不得再把失败折成正常值**，且两处消费点都必须接在留痕出口上。
    ///
    /// 五条腿各自独立（放宽任一条只红它自己那一支，其余照常绿）：
    /// ① `fetch_snapshot_value` 体内折叠形态 0 处（用共用尺 `fold_scan`，不另写一份 ㉘）；
    /// ② 分派臂数 == 结局归一调用数（新增一条前缀却绕开归一 ⇒ 红），面另有下限（⑥）；
    /// ③ 留痕出口必须在读取出口**体内**被调用（全文 contains 会被隔壁洗绿，㉔②）；
    /// ④ 两处消费点各自必须经唯一出口（"文件里出现过一次"顶不了两处，66(c)）；
    /// ⑤ `fetch_snapshot_value` 的直接调用点恰为「定义 + 唯一出口」两处 ⇒ 无人绕过留痕。
    /// 外加 ⑥ 结局枚举每一臂都有生产消费点（㉜(a)：加了臂没接线 = 恒不生效的静默通道）。
    #[test]
    fn audit_snapshot_reads_must_not_fold_failures() {
        use crate::common::{fold_scan, prod_scan};
        let scan = prod_scan::Scan::default();
        let text = prod_scan::prod_file("src/middleware/oper_log.rs", &scan).text();
        let masked = prod_scan::masked_body_source(&text);
        let squeeze = |s: &str| -> String { s.chars().filter(|c| !c.is_whitespace()).collect() };
        let body_of = |sig: &str| -> String {
            prod_scan::fn_body(&text, sig).unwrap_or_else(|| {
                panic!("取不到 `{sig}` 的函数体 ⇒ 它被改名或整段删除，这条锁已经没人钉住")
            })
        };

        // —— ① 折叠形态 0 处 + 共用尺的活性反证
        let fetch_body = body_of("async fn fetch_snapshot_value");
        let hazards = fold_scan::folds_errors_into_defaults(&fetch_body);
        assert!(
            hazards.is_empty(),
            "快照分派里又出现把 Err 折成正常值的形状：{hazards:?}——\
             「读不出来」会与「没有这一行」在审计面上同形（b155 项 3⑥ 立的案）"
        );
        let old_shape = "state.user_service.get_user_by_id(id).await.ok()\n    .map(|vo| serde_json::to_value(&vo).unwrap_or_default());";
        assert_eq!(
            fold_scan::folds_errors_into_defaults(old_shape).len(),
            2,
            "共用尺抓不住被修掉的旧形状 ⇒ ① 这一条恒真（前言 ⑥）"
        );

        // —— ② 臂数与归一调用数的关系（面由事实派生，下限只问"是不是空转"）
        let arms = fetch_body.matches("starts_with(").count();
        let routed = fetch_body.matches("snapshot_outcome(").count();
        assert!(
            arms >= 8,
            "快照分派面只有 {arms} 条 ⇒ 采集面坏了，本轮这条锁不作数（扫少了 ≠ 干净）"
        );
        assert_eq!(
            arms, routed,
            "{arms} 条路径前缀里有 {routed} 条走了结局归一 ⇒ 有臂把失败又折回了一个正常值"
        );

        // —— ③ 留痕必须在出口体内被调用，且"只 match Found"的写法必须判缺口
        let audit_body = body_of("async fn read_snapshot_for_audit");
        let gap_call = concat!("report_snapshot_gap(", "oper_url, id, &why)");
        assert!(
            squeeze(&audit_body).contains(&squeeze(gap_call)),
            "`read_snapshot_for_audit` 没接留痕出口 ⇒ 「读不出来」重新变成静默"
        );
        let silent_body = "{ match fetch_snapshot_value(state, oper_url, id).await { \
                            Some(SnapshotRead::Found(v)) => Some(v), _ => None } }";
        assert!(
            !squeeze(silent_body).contains(&squeeze(gap_call)),
            "反例没被判成缺口 ⇒ ③ 这条腿恒真（它声称要挡的正是这一形状）"
        );

        // —— ④ 两处消费点各自接线（作用域取各自的函数体，不按全文"出现过"）
        let exit_needle = concat!("read_snapshot_for_", "audit(");
        for sig in [
            "async fn capture_before_snapshot",
            "pub async fn oper_log_middleware",
        ] {
            let body = body_of(sig);
            assert!(
                squeeze(&body).contains(&squeeze(exit_needle)),
                "`{sig}` 没有经唯一出口读快照 ⇒ 它拿到的是未归一的结局，留痕在这一支上缺席"
            );
        }
        assert!(
            !squeeze(&body_of("fn snapshot_outcome")).contains(&squeeze(exit_needle)),
            "反例（归一函数自己）不得被算成消费点 ⇒ 否则这一腿恒真"
        );

        // —— ⑤ 不得有第三处绕过出口直接调分派函数
        let bypass = masked.matches("fetch_snapshot_value(").count();
        assert_eq!(
            bypass, 2,
            "`fetch_snapshot_value` 的调用点必须恰为「定义 + 唯一出口」两处，实测 {bypass} \
             ⇒ 有新增消费者绕过留痕出口（留痕住出口内部，绕过它就等于没有留痕）"
        );

        // —— ⑥ 结局枚举的每一臂都必须有生产消费点（臂名由声明段派生，不手抄）
        let enum_body = body_of("enum SnapshotRead {");
        let variants: Vec<&str> = enum_body
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('}'))
            .map(|l| l.split(|c: char| !c.is_alphanumeric()).next().unwrap_or(""))
            // 只认真正的臂名：大写字母开头（文档注释里的中文行首字符不是大写，天然被排除）
            .filter(|l| !l.is_empty() && l.chars().next().is_some_and(|c| c.is_uppercase()))
            .filter(|l| *l != "SnapshotRead")
            .collect();
        let wired = |name: &str| masked.matches(&format!("SnapshotRead::{name}")).count();
        assert!(
            variants.len() >= 3,
            "结局枚举只解出 {} 个臂 ⇒ 声明段解析坏了，本条不作数（扫少了 ≠ 干净）",
            variants.len()
        );
        for name in variants {
            assert!(
                wired(name) >= 1,
                "结局 `{name}` 在声明之外没有任何生产消费点 ⇒ 它是一条恒不生效的臂（㉜(a)：\
                 加了臂没接线，读取面看着三分、实际仍走同一支）"
            );
        }
        // 正控的对头：计数器不得"对任何名字都返回非零"，否则上面三条恒真
        assert_eq!(wired("NeverWiredArm"), 0, "消费点计数器坏了 ⇒ ⑥ 这一条恒真");
    }

    /// b181 + b408：读失败的两种结局必须各自正确，且都不得静默折成空日志字段。
    ///
    /// - **响应体**读失败：仍是"可区分的非空哨兵"（`json_result` 落 `unreadable_sentinel`），
    ///   因为响应已经生成、审计行要落；
    /// - **请求体**读失败（b408 修正）：不再"转发空体 + 落哨兵"——转发空体会让下游
    ///   `Json`/`ValidatedJson` 按 EOF 判成"畸形 JSON"回 400，而同一份超限请求若带
    ///   Content-Length（透传分支）会得到 413，同一原因两种结论。现在请求侧读失败一律
    ///   **fail-closed 返回 413**（文案与提取器契约同源），审计行不落（没有业务操作发生）。
    #[test]
    fn body_read_failure_is_distinct_sentinel_or_fail_closed() {
        let cfg = crate::common::prod_scan::Scan {
            strip_test_code: true,
            comments: crate::common::prod_scan::Comments::Blank,
            include_integration_tests: false,
            exclude: &[],
            roots: &["src/middleware"],
        };
        let text = crate::common::prod_scan::prod_file("src/middleware/oper_log.rs", &cfg).text();
        // 采集面自证：生产码里恰好两处 to_bytes（请求体 + 响应体）
        let to_bytes_sites = text.matches("to_bytes(").count();
        assert_eq!(
            to_bytes_sites, 2,
            "生产码应有请求体/响应体两处 to_bytes，实测 {to_bytes_sites}"
        );

        // ① 请求侧：读失败必须是 413 fail-closed（窗口 = `let body_bytes = match to_bytes(`
        //    到下一个 `if body_bytes.len()`）
        let at = text
            .find("let body_bytes = match to_bytes(")
            .expect("请求体读取处消失");
        let rest = &text[at..];
        let end = rest
            .find("if body_bytes.len()")
            .expect("请求体超阈值分支消失");
        let request_window = &rest[..end];
        assert!(
            request_window.contains("StatusCode::PAYLOAD_TOO_LARGE"),
            "请求体读失败必须 fail-closed 返回 413（实际窗口：{request_window}）"
        );
        assert!(
            request_window.contains("rejection_message("),
            "413 文案必须复用提取器契约的单一事实源（common::extract::rejection_message）"
        );
        assert!(
            !request_window.contains("Default::default()"),
            "请求体读失败不得再\"转发空体\"（那会让下游把超限误判成畸形 JSON）"
        );

        // ② 响应侧：仍必须落哨兵（带失败原因）
        let sentinel = "unreadable_sentinel(";
        let at = text
            .find("let json_result_raw = match &resp_read_err")
            .expect("响应体读失败的哨兵赋值处消失");
        let rest = &text[at..];
        let end = rest.find(";\n").unwrap_or(rest.len());
        let stmt = &rest[..end];
        assert!(
            stmt.contains(sentinel),
            "json_result 的赋值窗口必须含读取失败哨兵分支，实际：{stmt}"
        );
        assert!(
            text.matches("Some(e.to_string())").count() >= 1,
            "响应体读失败必须把原因带出（否则日志落空串无从归因）"
        );

        // 合成双向：把 413 返回换成"转发空体"必须被 ① 的三条断言判红（判据不得恒绿）
        let broken = request_window.replacen(
            "return crate::common::response::status_error(",
            "let _fallback = (Default::default(),",
            1,
        );
        assert!(
            !broken.contains("StatusCode::PAYLOAD_TOO_LARGE")
                || broken.contains("Default::default()"),
            "合成：改回转发空体后判据必须命中（否则本锁恒绿）"
        );
    }

    /// b280：oper_url 从 `path_and_query()` 落 sys_oper_log 时必须经 sanitize_oper_url
    /// 脱敏凭据类 query 参数（否则 token/password/code 落审计表）。needle 取"建立动作"
    /// 的完整调用形态——只写 `sanitize_oper_url` 会被注释命中恒真（b279 D2 教训），
    /// 只写 `path_and_query()` 会被脱敏后的调用本身命中。
    /// b292：原锁只扫 oper_log.rs 一个文件，而 `permission.rs` 的权限拒绝审计是第二个
    /// 从 path_and_query 落 oper_url 的副本（且越权请求更可能带凭据 query）——漏网。
    /// 改为全仓扫描：任何生产文件里"let oper_url = …path_and_query()"的建立动作都必须
    /// 包在 sanitize_oper_url 内，新增第三个副本忘记脱敏即刻红。
    #[test]
    fn oper_url_from_path_and_query_is_sanitized() {
        let sanitized = regex::Regex::new(
            r"(?s)let\s+oper_url\s*=\s*crate::common::redact::sanitize_oper_url\s*\([\s\S]{0,300}?\.path_and_query\s*\(",
        )
        .expect("正则常量必须可编译");
        // 建立动作：let oper_url = …path_and_query()…（脱敏与未脱敏都会有这段）
        let establishes =
            regex::Regex::new(r"(?s)let\s+oper_url\s*=[\s\S]{0,300}?\.path_and_query\s*\(")
                .expect("正则常量必须可编译");
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let files = crate::common::prod_scan::walk_rs(&root.join("src"));
        assert!(
            files.len() >= 250,
            "采集面异常收缩：{} 个 Rust 文件",
            files.len()
        );

        let mut checked = 0usize;
        for path in &files {
            let text = std::fs::read_to_string(path).expect("生产文件必须可读");
            let code = crate::common::prod_scan::normalize(
                &text,
                &crate::common::prod_scan::Scan::default(),
            )
            .join("\n");
            for m in establishes.find_iter(&code) {
                checked += 1;
                let frag = &code[m.start()..m.end()];
                assert!(
                    sanitized.is_match(frag),
                    "oper_url 从 path_and_query() 落库必须经 sanitize_oper_url 脱敏：\n{}\n文件: {}",
                    frag,
                    path.display()
                );
            }
        }
        assert!(
            checked >= 2,
            "采集面反证：应至少有 oper_log 与 permission 两处 path_and_query 落 oper_url（实际 {checked}）"
        );
        // 变异实证：把脱敏形态摘掉后判据必须红（不是恒真锁）
        let regressed = "let oper_url = req.uri().path_and_query().map(|s| s.to_string())";
        assert!(
            !sanitized.is_match(regressed),
            "夹具：未脱敏的建立动作必须判否"
        );
    }
}
