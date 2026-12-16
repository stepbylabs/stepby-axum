//! 在线 HTTP 调试器 Service 层（/tool/http-debug/execute）
//!
//! 职责：接收客户端指定的 target URL + method + 请求头 + 请求体，由服务端代为发起出站 HTTP 请求，
//! 并返回状态码 / 响应头 / 响应体 / 耗时 / 字节数等调试信息，便于非开发同事在后台调试接口。
//!
//! 安全设计（重点：SSRF）：
//! - 目标 URL 必须通过 [`crate::common::ssrf`] 双重校验（静态 scheme+地址 + 动态 DNS 解析），
//!   阻断内网 / 保留地址 / 云元数据端点 / 保留域名后缀。
//! - 手动跟随重定向链：对每一跳 Location 重新执行 SSRF 校验（不信任第一跳之后的目标），
//!   遵守 301/302/303/307/308 的 method 语义；上限 `MAX_REDIRECTS`。
//! - 跨源重定向（scheme / host / port 任一变化）后剥离凭据类请求头，且一旦离开原始源，
//!   后续跳不再重新附带——防止用户为 A 站填写的 Authorization/Cookie/X-API-Key
//!   被 A 站的 302 带去 B 站（或经由 https→http 明文外发）。
//! - 仅转发用户显式提供的请求头（`HttpDebugDto.headers`），绝不透传本请求携带的管理员
//!   登录态（Authorization/Cookie），防止把后台 Token 泄漏到目标地址。
//!   `Host`/`Content-Length` 等逐跳字段或由客户端按请求体计算的帧字段一律不采信用户输入。
//! - 出站请求时长上限 `MAX_TIMEOUT_SECS` 是整条重定向链共享的总预算（不是每跳各给一次），
//!   响应体大小上限 `MAX_BODY_BYTES`，避免重定向链叠加资源耗尽。
//! - 本接口受 `tool:httpDebug:list` 权限保护（需后台登录 + 授予该权限）。
//!
//! 分层约束：不依赖任何 Web 框架类型；错误统一使用 [`ServiceError`]。

use serde::Deserialize;
use std::time::{Duration, Instant};
use utoipa::ToSchema;

use crate::common::error::ServiceError;
use crate::common::i18n::pick;
use crate::common::ssrf;

/// 请求体 / 响应体最大字节数（1 MiB）——超过则截断并标记
const MAX_BODY_BYTES: usize = 1024 * 1024;
/// 最大重定向跳数
const MAX_REDIRECTS: u32 = 5;
/// 出站请求时长上限（秒）
const MAX_TIMEOUT_SECS: u64 = 30;
/// 默认出站请求时长（秒）
const DEFAULT_TIMEOUT_SECS: u64 = 10;

// b347：入参硬上限。该 DTO 不落库（transient 调试请求），不走 garde/ValidatedJson；
// 校验单点在 [`precheck`]（b145 抽取的初衷就是"校验只有一份实现"），处理器与 service
// 的所有调用方自动继承。与全局 body 10MB / 出站响应 `MAX_BODY_BYTES`（1 MiB）对齐，
// 收敛"反序列化 10MB body + 数万条 header 再整段转发"的请求面放大（闸 permits=2 挡不住单请求自重）。
/// 目标 URL 长度上限（字节；对齐常见网关/浏览器上限）
const MAX_URL_LEN: usize = 2048;
/// 出站请求体上限（字节；与响应体上限同源）
const MAX_REQUEST_BODY_BYTES: usize = MAX_BODY_BYTES;
/// 请求头条数上限
const MAX_HEADERS: usize = 32;
/// 单个请求头 name 上限（字节）
const MAX_HEADER_NAME_BYTES: usize = 256;
/// 单个请求头 value 上限（字节）
const MAX_HEADER_VALUE_BYTES: usize = 4096;

/// 允许的 HTTP method
const ALLOWED_METHODS: [&str; 7] = ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"];

/// 逐跳/连接级字段，以及由客户端按实际请求体计算的帧字段：一律不从用户输入转发。
/// 其余仅凭据类头在用户显式提供时转发（初始请求）；跨源重定向后按 `is_sensitive_redirect_header` 剥离。
const HOP_BY_HOP_HEADERS: [&str; 10] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authorization",
    "transfer-encoding",
    "te",
    "upgrade",
    "trailer",
    "host",
    "content-length",
];

/// 判断两个 URL 是否不同源（scheme、host 或有效端口任一不同）。
fn is_cross_origin(current: &url::Url, next: &url::Url) -> bool {
    current.scheme() != next.scheme()
        || current.host_str() != next.host_str()
        || current.port_or_known_default() != next.port_or_known_default()
}

/// 跨源重定向时必须剥离的凭据类请求头（`name` 已 trim + ASCII 小写）。
///
/// 名称口径故意偏保守：带 `auth`/`cookie`/`token`/`api-key`/`apikey`/`secret`/
/// `password`/`signature` 的常见鉴权头都不带往下一源。普通自定义头（如 `Accept`、
/// `X-Trace-Id`、`Content-Type`）仍照常转发，避免跨域调试时丢业务头。
fn is_sensitive_redirect_header(name: &str) -> bool {
    [
        "auth",
        "cookie",
        "token",
        "api-key",
        "apikey",
        "secret",
        "password",
        "signature",
    ]
    .iter()
    .any(|needle| name.contains(needle))
}

/// 请求头单项（保留用户录入顺序，允许重复键）
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct HeaderItem {
    pub name: String,
    pub value: String,
}

/// 调试请求 DTO
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct HttpDebugDto {
    /// HTTP 方法（GET/POST/PUT/DELETE/PATCH/HEAD/OPTIONS）
    pub method: String,
    /// 目标 URL（http/https）
    pub url: String,
    /// 请求头列表
    #[serde(default)]
    pub headers: Vec<HeaderItem>,
    /// 请求体（原始字符串；为空则不发送 body）
    #[serde(default)]
    pub body: Option<String>,
    /// 请求超时（秒），默认 10，范围 1..=30
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

/// 归一化 + 静态校验后的出站参数（**纯计算，不含任何 I/O**）。
#[derive(Debug, Clone)]
pub struct Prepared {
    /// 已 trim、大写、并在本模块私有常量 `ALLOWED_METHODS` 白名单内
    pub method: String,
    /// 已通过 scheme / 地址 / 保留域名静态 SSRF 校验的目标
    pub base_url: url::Url,
    /// 已夹取到本模块私有常量 `MAX_TIMEOUT_SECS` 的出站超时
    pub timeout: Duration,
    /// 已按方法语义规范化的请求体（GET/HEAD/OPTIONS 一律为空）
    pub body: String,
}

/// 参数规范化 + URL **静态** SSRF 校验：不发网络请求、不解析 DNS，因此可以在占闸之前跑。
///
/// b145 把这一段从 `execute` 里抽出来单独成为一个可先调用的入口，起因是实测：处理器第一句就
/// `try_enter(HttpDebugExecute)`（permits=2），于是"URL 写错了"这种**根本不会出网**的请求
/// 也要先在闸后面排队——闸满时它收到 429「该操作正在进行中」，而正确答案是 400「URL 格式非法」。
/// 并发闸保护的是重活（出站 + 读体 + 跟随重定向），把输入校验挡在闸后等于让背压冒充参数错误
/// （AGENTS「闸的顺序也是判据」⑨ 与 b129「以受影响范围分片」的同族：判据要问"这一刻谁在做重活"）。
///
/// 抽出来而不是复制一份：同一套规则写两遍必然漂（㉘），所以 `execute` 现在也走这一条，
/// 校验只有一份实现；DNS 那一半仍留在 `execute` 内（它是真实工作的一部分，必须在闸之后）。
pub fn precheck(dto: &HttpDebugDto) -> Result<Prepared, ServiceError> {
    let method = dto.method.trim().to_ascii_uppercase();
    if !ALLOWED_METHODS.contains(&method.as_str()) {
        return Err(ServiceError::bad_request(pick(
            "不支持的 HTTP 方法",
            "Unsupported HTTP method",
        )));
    }
    // b347：入参硬上限（长度按字节计——出站转发按字节走，与请求体上限口径一致）
    if dto.url.trim().len() > MAX_URL_LEN {
        return Err(ServiceError::bad_request(pick(
            "目标 URL 长度超过上限（2048 字节）",
            "Target URL exceeds the maximum length of 2048 bytes",
        )));
    }
    if dto.headers.len() > MAX_HEADERS {
        return Err(ServiceError::bad_request(pick(
            "请求头条数超过上限（32 条）",
            "Header count exceeds the maximum of 32",
        )));
    }
    if dto
        .headers
        .iter()
        .any(|h| h.name.len() > MAX_HEADER_NAME_BYTES || h.value.len() > MAX_HEADER_VALUE_BYTES)
    {
        return Err(ServiceError::bad_request(pick(
            "请求头 name/value 长度超过上限（256 / 4096 字节）",
            "Header name/value exceeds the maximum length of 256 / 4096 bytes",
        )));
    }
    // b536：非法请求头不再在 `apply_headers` 里静默丢弃（用户会以为头已发出却对着
    // 缺少该头的响应排障）。空名称行仍视为"未填写"跳过，与前端过滤口径一致。
    for h in &dto.headers {
        let name = h.name.trim();
        if name.is_empty() {
            continue;
        }
        let lowered = name.to_ascii_lowercase();
        if reqwest::header::HeaderName::from_bytes(lowered.as_bytes()).is_err()
            || reqwest::header::HeaderValue::from_str(&h.value).is_err()
        {
            return Err(ServiceError::bad_request(pick(
                "请求头格式非法（名称或值包含不允许的字符）",
                "Invalid header name or value",
            )));
        }
    }
    if dto
        .body
        .as_deref()
        .is_some_and(|b| b.len() > MAX_REQUEST_BODY_BYTES)
    {
        return Err(ServiceError::bad_request(pick(
            "请求体超过上限（1 MiB）",
            "Request body exceeds the maximum of 1 MiB",
        )));
    }
    // b558：与 webhook/replay 同尺夹到 1..=30。此前只 `.min(MAX)`，`timeoutSecs=0`
    // 会构造 Duration::ZERO ⇒ 无论目标多快都按立即超时失败，且与文档「默认 10、上限 30」
    // 的正常调试预期相悖。下界钳到 1 秒保证至少一次真实出站尝试。
    let timeout = Duration::from_secs(
        dto.timeout_secs
            .unwrap_or(DEFAULT_TIMEOUT_SECS)
            .clamp(1, MAX_TIMEOUT_SECS),
    );
    let base_url = ssrf::validate_url(dto.url.trim()).map_err(|e| ServiceError::bad_request(&e))?;
    let mut body = dto.body.clone().unwrap_or_default();
    if !body.is_empty() && matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS") {
        // 校验：GET/HEAD/OPTIONS 不应携带 body，忽略之
        body = String::new();
    }
    Ok(Prepared {
        method,
        base_url,
        timeout,
        body,
    })
}

/// 响应头输出项
#[derive(Debug, serde::Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct HeaderVo {
    pub name: String,
    pub value: String,
}

/// 调试执行结果 VO
#[derive(Debug, serde::Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct HttpDebugVo {
    /// 最终 HTTP 状态码（0 表示连接/发送阶段失败）
    pub status: u16,
    /// 状态文本（如 "OK"，HTTP/2 下可能为空）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_text: Option<String>,
    /// 响应头
    pub headers: Vec<HeaderVo>,
    /// 响应体（超过 max_body 时截断）
    pub body: String,
    /// 总耗时（毫秒）
    pub time_ms: u64,
    /// 响应体字节数（截断前的实际大小）
    pub size_bytes: u64,
    /// 跟随的重定向跳数
    pub redirected: u32,
    /// 传输层错误文案（连接被拒 / 超时 / TLS 等；HTTP 层错误不含此项）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// 在线 HTTP 调试器 Service
pub struct SysHttpDebugService {
    /// 出站 HTTP 客户端：禁自动重定向（由 `execute` 手动逐跳跟随并做 SSRF 校验）
    ///
    /// Option 的原因与终态处理见 [`crate::common::outbound_client`]（批八十一：
    /// 宿主没有系统信任库时构造会失败，这不是编程错误，不该炸掉调用它的请求）。
    /// 取不到时按**传输失败**回 `HttpDebugVo::transport_error`——这个功能本来就是
    /// "帮人看一次出站请求为什么不成"，缺信任库正是它该如实报告的一种。
    http: Option<reqwest::Client>,
}

impl Default for SysHttpDebugService {
    fn default() -> Self {
        Self::new()
    }
}

impl SysHttpDebugService {
    pub fn new() -> Self {
        Self {
            http: crate::common::outbound_client::build_with("http_debug", |b| {
                b.redirect(reqwest::redirect::Policy::none())
                    // 连接被拒等快速失败；TLS 校验默认开启（rustls）
                    .connect_timeout(Duration::from_secs(10))
                    .user_agent("stepby-http-debugger/1.0")
            })
            .map(Some)
            .unwrap_or_else(|e| {
                tracing::error!("http 调试器出站 client 构建失败: {e}");
                None
            }),
        }
    }

    /// 执行一次调试请求（可选地跟随安全重定向链）
    pub async fn execute(&self, dto: HttpDebugDto) -> Result<HttpDebugVo, ServiceError> {
        // ===== 1–3. 参数规范化 + URL 静态校验（纯计算，见 `precheck` 的立项原因）=====
        let prepared = precheck(&dto)?;
        // 重定向链上 301/303 会改写方法与目标（下方循环里赋值），所以这两份必须可变
        let mut current_method = prepared.method;
        let mut base_url = prepared.base_url;
        let timeout = prepared.timeout;
        // 303 之后不带请求体（下方循环里 `body.clear()`），所以必须可变
        let mut body = prepared.body;

        // ===== 2b. 动态 SSRF 校验（要解析 DNS，属"真实工作"，排在并发闸之后）=====
        self.validate_dns(&base_url).await?;

        // ===== 5. 手动安全跟随重定向链 =====
        // b74（AGENTS B.4）：调试器是**用户指定目标**的出网面，故障面与任何内置依赖都不同，
        // 单独成桶。计数口径：**一次 execute = 一次出站事件**（重定向链是同一个用户动作的
        // 组成部分，拆成多笔会让"链上第 3 跳被 SSRF 挡下"混进总量）；结局在响应体读完后
        // 才判成功，因此传输失败、构建失败、链中拒绝、体读取失败一律记 `error`。
        // 参数/SSRF 预校验阶段的拒绝**不计数**（那时还没有出网）。
        // 缺客户端同理归在"预校验"侧：一次都没发出去，记成 error 会把部署态问题混进出站故障率。
        let Some(http) = self.http.as_ref() else {
            return Ok(HttpDebugVo::transport_error(
                format!(
                    "{}{}",
                    pick("请求发送失败：", "Request failed: "),
                    "宿主缺少系统信任库且内嵌根证书不可用"
                ),
                Instant::now(),
                0,
            ));
        };
        let mut outbound = crate::observability::metrics::OutboundGuard::start("http_debug");
        let start = Instant::now();
        // b536：超时是整条重定向链的总预算。此前每跳各自调用 `.timeout(timeout)`，
        // 5 次重定向可把用户设置的 10s 拉长到 60s+，并发闸也被一次调试长期占住。
        let deadline = start + timeout;
        let mut redirected: u32 = 0;
        // b536：一旦重定向离开原始源，后续跳不再重新附带凭据类请求头（即使再跳回原源）。
        let mut strip_credentials = false;
        let mut response;

        loop {
            // 说明：reqwest 的 RequestBuilder 是一次性消费形态，因此这里每跳重建请求并重放
            // 自定义头与 body（同源重定向下跳仍需保留用户头；跨源后由 strip_credentials 剥离凭据）。
            let remaining = match deadline.checked_duration_since(Instant::now()) {
                Some(left) if !left.is_zero() => left,
                _ => {
                    return Ok(HttpDebugVo::transport_error(
                        format!(
                            "{}{}",
                            pick("请求超时：", "Request timed out: "),
                            pick("超过总超时上限", "total timeout exceeded")
                        ),
                        start,
                        redirected,
                    ));
                }
            };
            let mut rb = http
                .request(
                    reqwest::Method::from_bytes(current_method.as_bytes()).expect("method 已校验"),
                    base_url.as_str(),
                )
                .timeout(remaining);
            rb = apply_headers(rb, &dto.headers, strip_credentials);
            if !body.is_empty() && !matches!(current_method.as_str(), "GET" | "HEAD") {
                rb = rb.body(body.clone());
            }
            let req = match rb.build() {
                Ok(r) => r,
                Err(e) => {
                    return Ok(HttpDebugVo::transport_error(
                        format!(
                            "{}{}",
                            pick("请求构造失败：", "Failed to build request: "),
                            e
                        ),
                        start,
                        redirected,
                    ));
                }
            };

            response = match http.execute(req).await {
                Ok(r) => r,
                Err(e) => {
                    return Ok(HttpDebugVo::transport_error(
                        format!("{}{}", pick("请求发送失败：", "Request failed: "), e),
                        start,
                        redirected,
                    ));
                }
            };

            // 5.1 是否可跟随的重定向
            let loc = response
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string());
            let status = response.status();
            let redirectable = matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308)
                && loc.as_ref().map(|s| !s.is_empty()).unwrap_or(false)
                && redirected < MAX_REDIRECTS;

            if !redirectable {
                break;
            }

            // b71：原 `expect("已判非空")` 依赖上方 redirectable 组合逻辑保证非空（逻辑距离远），
            // 改为模式匹配降级——组合逻辑一旦改动即 break 重试循环，不再构成请求路径 panic 面
            let Some(loc) = loc.filter(|s| !s.is_empty()) else {
                break;
            };
            let next = base_url
                .join(&loc)
                .map_err(|e| ServiceError::bad_request(&e.to_string()))?;

            // 5.2 对下一跳重新执行 SSRF 校验（含 DNS 重解析）
            ssrf::validate_url(next.as_str()).map_err(|e| ServiceError::bad_request(&e))?;
            self.validate_dns(&next).await?;

            // b536：跨源（含 https→http 降级、换端口）后永久剥离凭据类头。
            if is_cross_origin(&base_url, &next) {
                strip_credentials = true;
            }

            // 5.3 更新 method / body（依标准语义）
            // 303 → 一律 GET（去 body）；307/308 → 保持 method+body；
            // 301/302 且当前非 GET/HEAD → 转 GET（去 body）
            if status.as_u16() == 303 {
                current_method = "GET".to_string();
                body.clear();
            } else if matches!(status.as_u16(), 301 | 302 | 307 | 308)
                && !matches!(current_method.as_str(), "GET" | "HEAD")
            {
                if status.as_u16() == 307 || status.as_u16() == 308 {
                    // 保持 method + body，无需改动
                } else {
                    current_method = "GET".to_string();
                    body.clear();
                }
            }

            base_url = next;
            redirected += 1;
        }

        // ===== 6. 组装结果 =====
        let status = response.status().as_u16();
        let status_text = response.status().canonical_reason().map(|s| s.to_string());
        let headers: Vec<HeaderVo> = response
            .headers()
            .iter()
            .map(|(n, v)| HeaderVo {
                name: n.as_str().to_string(),
                value: v.to_str().unwrap_or("[二进制]").to_string(),
            })
            .collect();

        // b276：流式带上限读取——response.bytes() 会把整个响应体一次性读进内存，
        // MAX_BODY_BYTES 此前只在 decode_body 里做"读完再截断"，对大响应体不设防
        // （模块头承诺的"避免资源耗尽"没有兑现）。改为 chunk 逐段读：前 MAX_BODY_BYTES
        // 存内存，超出部分只累计真实大小不落内存；读取同样受本跳的剩余总预算约束。
        // b536：读响应体失败（连接中途断开/读取超时）与连接/发送失败同类，是传输层结局，
        // 应返回 200 的 transport_error（带已跟随的 redirected），而不是 400 让调用方误以为输入非法。
        let (bytes, size_bytes) =
            match crate::common::outbound_error_body::read_capped_bytes(response, MAX_BODY_BYTES)
                .await
            {
                Ok(v) => v,
                Err(e) => {
                    return Ok(HttpDebugVo::transport_error(
                        format!(
                            "{} {e}",
                            pick("读取响应体失败：", "Failed to read response body: ")
                        ),
                        start,
                        redirected,
                    ));
                }
            };
        outbound.succeeded();
        let body = decode_body_with_total(&bytes, MAX_BODY_BYTES, size_bytes);

        let time_ms = start.elapsed().as_millis() as u64;
        Ok(HttpDebugVo {
            status,
            status_text,
            headers,
            body,
            time_ms,
            size_bytes,
            redirected,
            error: None,
        })
    }

    /// 对 URL 的主机执行动态 DNS 校验（防解析到内网）
    async fn validate_dns(&self, url: &url::Url) -> Result<(), ServiceError> {
        let host = url.host_str().ok_or_else(|| {
            ServiceError::bad_request(pick("URL 缺少主机名", "URL is missing a host"))
        })?;
        let port = url
            .port_or_known_default()
            .unwrap_or(if url.scheme() == "https" { 443 } else { 80 });
        ssrf::validate_host_resolution(host, port)
            .await
            .map_err(|e| ServiceError::bad_request(&e))
    }
}

/// 将用户自定义头应用到 RequestBuilder（每次重定向后重建并重放）。
///
/// `strip_credentials = true` 时跳过 `is_sensitive_redirect_header` 命中的凭据类头；
/// `HOP_BY_HOP_HEADERS`（含 `host`/`content-length`）在每一跳都过滤。
fn apply_headers(
    mut req: reqwest::RequestBuilder,
    headers: &[HeaderItem],
    strip_credentials: bool,
) -> reqwest::RequestBuilder {
    for h in headers.iter().filter(|h| !h.name.trim().is_empty()) {
        let name = h.name.trim().to_ascii_lowercase();
        if HOP_BY_HOP_HEADERS.contains(&name.as_str()) {
            continue;
        }
        if strip_credentials && is_sensitive_redirect_header(&name) {
            continue;
        }
        // precheck 已校验格式；这里保留防御性跳过，避免任何旁路调用点构造非法头。
        if let (Ok(n), Ok(v)) = (
            reqwest::header::HeaderName::from_bytes(name.as_bytes()),
            reqwest::header::HeaderValue::from_str(&h.value),
        ) {
            req = req.header(n, v);
        }
    }
    req
}

impl HttpDebugVo {
    /// 传输层错误结果（连接失败 / 超时 / 读体失败等，返回 200 但 error 字段携带原因）
    fn transport_error(msg: String, start: Instant, redirected: u32) -> Self {
        HttpDebugVo {
            status: 0,
            status_text: None,
            headers: Vec::new(),
            body: String::new(),
            time_ms: start.elapsed().as_millis() as u64,
            size_bytes: 0,
            redirected,
            error: Some(msg),
        }
    }
}

/// 响应体解码（优先按 UTF-8；失败按字节源丢失文本展示，并截断到上限）
/// 把（可能被流式 cap 截断的）响应体字节解码为展示文本。
/// `total` 是真实响应体大小——流式 cap 读取时 `bytes` 只含前 `cap` 字节，
/// 截断提示必须报真实值而非 cap。
fn decode_body_with_total(bytes: &[u8], cap: usize, total: u64) -> String {
    let text = String::from_utf8_lossy(bytes).into_owned();
    let clipped: String = text
        .char_indices()
        .map_while(|(i, c)| (i < cap).then_some(c))
        .collect();
    if total > cap as u64 {
        format!("{clipped}…\n[响应体超 {cap} 字节已截断，实际 {total} 字节]")
    } else {
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowed_methods_are_uppercase_and_complete() {
        // 常量值统一大写；service 在查询前会把用户输入 to_ascii_uppercase，故此处只需校验大写集合
        assert!(ALLOWED_METHODS.contains(&"GET"));
        assert!(ALLOWED_METHODS.contains(&"POST"));
        assert!(
            !ALLOWED_METHODS.contains(&"get"),
            "常量应为大写，小写不应命中"
        );
        assert!(
            !ALLOWED_METHODS.contains(&"TRACE"),
            "密码级方法 TRACE 不得开放"
        );
    }

    /// b145：`precheck` 是"闸之前"的那一段，因此它必须**只做纯计算**且把所有
    /// 调用方可自行修复的输入错误都归成 400。测试直接调它（不经 HTTP），
    /// 这样"非法输入不需要并发许可"这句话有独立的证伪载体。
    #[test]
    fn precheck_normalizes_without_any_io_and_rejects_bad_input_with_400() {
        let dto =
            |method: &str, url: &str, body: Option<&str>, timeout: Option<u64>| HttpDebugDto {
                method: method.to_string(),
                url: url.to_string(),
                headers: Vec::new(),
                body: body.map(|s| s.to_string()),
                timeout_secs: timeout,
            };
        // 归一化三件事：方法大写、GET 不带体、超时夹到上限
        let p = precheck(&dto(
            "post",
            "https://api.example.com/debug",
            None,
            Some(999),
        ))
        .expect("合法入参必须过 precheck");
        assert_eq!(p.method, "POST");
        assert_eq!(p.timeout, Duration::from_secs(MAX_TIMEOUT_SECS));
        let p = precheck(&dto("get", "https://api.example.com/debug", None, Some(0)))
            .expect("timeout=0 应夹到下界 1，而不是立即超时");
        assert_eq!(p.timeout, Duration::from_secs(1));
        let p = precheck(&dto(
            "get",
            "https://api.example.com/debug",
            Some("x"),
            None,
        ))
        .expect("GET 合法");
        assert!(p.body.is_empty(), "GET 的 body 必须被规范化掉");
        assert_eq!(
            precheck(&dto("post", "https://api.example.com/debug", None, None))
                .expect("默认超时")
                .timeout,
            Duration::from_secs(DEFAULT_TIMEOUT_SECS)
        );
        // 四类坏输入一律 400，且不因任何 I/O 变成 500/429。
        // 每条都只用**未被 SSRF 拦的合法主机**（`api.example.com`，见 ssrf.rs 的同名正控）——
        // 否则一条会因"保留域名后缀"这一无关理由被拒，判据红在哪一维就丢了（⑨ 的文案纪律）。
        for (case, bad) in [
            (
                "方法不在白名单",
                dto("TRACE", "https://api.example.com/debug", None, None),
            ),
            (
                "协议不是 http(s)",
                dto("get", "ftp://api.example.com/x", None, None),
            ),
            (
                "环回地址（SSRF 静态档）",
                dto("get", "http://127.0.0.1/x", None, None),
            ),
            ("URL 根本不成形", dto("get", "not a url", None, None)),
        ] {
            let err = precheck(&bad).expect_err(&format!("{case} 必须被拒"));
            assert_eq!(err.code, 400, "{case} 的结局应是 400，实际 {}", err.code);
            assert!(!err.message.trim().is_empty(), "{case} 的文案不得为空");
        }
    }

    #[test]
    fn hop_by_hop_filtered() {
        for name in ["HOST", "Content-Length"] {
            let lowered = name.to_ascii_lowercase();
            assert!(
                HOP_BY_HOP_HEADERS.contains(&lowered.as_str()),
                "{name} 应由客户端管理，不得采信用户输入"
            );
        }
    }

    #[test]
    fn cross_origin_detects_scheme_host_and_port_changes() {
        let base: url::Url = "https://api.example.com/x".parse().unwrap();
        assert!(!is_cross_origin(
            &base,
            &"https://api.example.com/y".parse().unwrap()
        ));
        assert!(!is_cross_origin(
            &base,
            &"https://api.example.com:443/y".parse().unwrap()
        ));
        assert!(is_cross_origin(
            &base,
            &"http://api.example.com/x".parse().unwrap()
        ));
        assert!(is_cross_origin(
            &base,
            &"https://other.example.com/x".parse().unwrap()
        ));
        assert!(is_cross_origin(
            &base,
            &"https://api.example.com:8443/x".parse().unwrap()
        ));
    }

    #[test]
    fn sensitive_redirect_header_names_cover_common_credentials() {
        for name in [
            "authorization",
            "proxy-authorization",
            "cookie",
            "x-api-key",
            "x-auth-token",
            "x-csrf-token",
            "x-stepby-signature",
            "x-client-secret",
        ] {
            assert!(is_sensitive_redirect_header(name), "{name} 必须跨源剥离");
        }
        for name in ["accept", "content-type", "x-trace-id", "user-agent"] {
            assert!(!is_sensitive_redirect_header(name), "{name} 应照常转发");
        }
    }

    #[test]
    fn cross_origin_redirect_strips_credentials_but_keeps_business_headers() {
        let request = apply_headers(
            reqwest::Client::new().post("https://b.example/y"),
            &[
                HeaderItem {
                    name: "Authorization".into(),
                    value: "Bearer secret".into(),
                },
                HeaderItem {
                    name: "Cookie".into(),
                    value: "sid=1".into(),
                },
                HeaderItem {
                    name: "X-Api-Key".into(),
                    value: "k".into(),
                },
                HeaderItem {
                    name: "X-Auth-Token".into(),
                    value: "t".into(),
                },
                HeaderItem {
                    name: "X-Stepby-Signature".into(),
                    value: "sig".into(),
                },
                HeaderItem {
                    name: "Content-Length".into(),
                    value: "999".into(),
                },
                HeaderItem {
                    name: "X-Trace-Id".into(),
                    value: "trace-1".into(),
                },
                HeaderItem {
                    name: "Accept".into(),
                    value: "application/json".into(),
                },
            ],
            true,
        )
        .build()
        .expect("request should build");
        for name in [
            "authorization",
            "cookie",
            "x-api-key",
            "x-auth-token",
            "x-stepby-signature",
            "content-length",
        ] {
            assert!(
                request.headers().get(name).is_none(),
                "跨源重定向不得转发 {name}"
            );
        }
        assert_eq!(
            request
                .headers()
                .get("x-trace-id")
                .and_then(|v| v.to_str().ok()),
            Some("trace-1")
        );
        assert_eq!(
            request
                .headers()
                .get("accept")
                .and_then(|v| v.to_str().ok()),
            Some("application/json")
        );
    }

    #[test]
    fn same_origin_redirect_keeps_explicit_user_credentials() {
        let request = apply_headers(
            reqwest::Client::new().get("https://a.example/x"),
            &[HeaderItem {
                name: "Authorization".into(),
                value: "Bearer secret".into(),
            }],
            false,
        )
        .build()
        .expect("request should build");
        assert_eq!(
            request
                .headers()
                .get("authorization")
                .and_then(|v| v.to_str().ok()),
            Some("Bearer secret")
        );
    }

    #[test]
    fn precheck_rejects_malformed_headers_instead_of_silently_dropping_them() {
        let base = || HttpDebugDto {
            method: "GET".into(),
            url: "https://api.example.com/debug".into(),
            headers: Vec::new(),
            body: None,
            timeout_secs: None,
        };
        let mut bad_name = base();
        bad_name.headers.push(HeaderItem {
            name: "X-Bad Name".into(),
            value: "v".into(),
        });
        let err = precheck(&bad_name).expect_err("非法头名必须 400");
        assert_eq!(err.code, 400);
        let mut bad_value = base();
        bad_value.headers.push(HeaderItem {
            name: "X-Bad".into(),
            value: "a\r\nb".into(),
        });
        let err = precheck(&bad_value).expect_err("含 CRLF 的头值必须 400");
        assert_eq!(err.code, 400);
        // 空名称行按未填写跳过，与前端过滤口径一致
        let mut blank = base();
        blank.headers.push(HeaderItem {
            name: "  ".into(),
            value: "ignored".into(),
        });
        assert!(precheck(&blank).is_ok());
    }

    #[test]
    fn decode_body_respects_cap() {
        let bytes = vec![b'a'; 100];
        let out = decode_body_with_total(&bytes, 50, bytes.len() as u64);
        assert!(out.contains("已截断"), "应标注截断: {out}");
        assert!(out.starts_with("aaaaaaaa"), "应保留前段");
    }

    #[test]
    fn decode_body_without_cap() {
        let out = decode_body_with_total(b"hello", 100, 5);
        assert_eq!(out, "hello");
    }

    #[test]
    fn transport_error_shape() {
        let vo = HttpDebugVo::transport_error("boom".into(), Instant::now(), 2);
        assert_eq!(vo.status, 0);
        assert_eq!(vo.redirected, 2);
        assert_eq!(vo.error.as_deref(), Some("boom"));
    }

    /// b276：截断提示必须报**真实总大小**，不是保留下来的 cap 字节数。
    #[test]
    fn decode_body_reports_real_total_not_kept_bytes() {
        let kept = vec![b'a'; MAX_BODY_BYTES];
        let total = 50u64 * 1024 * 1024; // 52428800
        let out = decode_body_with_total(&kept, MAX_BODY_BYTES, total);
        assert!(
            out.contains(&total.to_string()),
            "应报真实大小：末尾 60 字符"
        );
        assert!(out.contains("已截断"), "应标截断：{out}");
        // 反证：未超限时保持原文，不误报
        assert_eq!(decode_body_with_total(b"hello", MAX_BODY_BYTES, 5), "hello");
    }

    /// b276 活体：真起一个返回超大响应体的本地服务，验内存里只留 cap 字节、
    /// 但 size_bytes 报真实长度（流式 cap 的核心不变式）。
    #[test]
    fn read_body_capped_keeps_only_cap_but_counts_full_length() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            // 造一个明显超过 1MiB 的响应体（2MiB），分块写出以模拟流式响应
            const TOTAL: usize = 2 * 1024 * 1024;
            let handle = std::thread::spawn(move || {
                use std::io::{BufRead, BufReader, Write};
                let (mut sock, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(sock.try_clone().unwrap());
                let mut line = String::new();
                loop {
                    line.clear();
                    if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                        break;
                    }
                }
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {TOTAL}\r\n\r\n"
                );
                sock.write_all(head.as_bytes()).unwrap();
                let chunk = vec![b'x'; 64 * 1024];
                let mut left = TOTAL;
                while left > 0 {
                    let n = left.min(chunk.len());
                    sock.write_all(&chunk[..n]).unwrap();
                    left -= n;
                }
            });
            let resp = reqwest::Client::new()
                .get(format!("http://{addr}/big"))
                .send()
                .await
                .unwrap();
            let (kept, total) = crate::common::outbound_error_body::read_capped_bytes(resp, MAX_BODY_BYTES)
                .await
                .unwrap();
            let _ = handle.join();
            assert_eq!(total, TOTAL as u64, "真实长度必须准确：{total}");
            assert_eq!(kept.len(), MAX_BODY_BYTES, "内存里只应保留 cap 字节：{}", kept.len());
        });
    }
}
