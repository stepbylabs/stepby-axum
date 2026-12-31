// stepby-axum/src/db/redis.rs

use std::time::Duration;

use crate::config::RedisConfig;
use crate::config::settings::InfraTlsMode;
use redis::aio::{ConnectionManager, ConnectionManagerConfig};

/// Redis 命令读/写超时（秒）。
///
/// R8-CONC-013：避免 Redis 网络抖动时 auth 请求无限挂起导致服务整体降级。
/// 3 秒覆盖绝大多数正常命令（GET/SET/MGET/Lua 均在 10ms 量级），
/// 超时后由调用方决定降级策略（如 fail-closed 返回 503 或 best-effort 跳过缓存查 DB）。
///
/// 实现说明：
/// `redis::Client` 与 `ConnectionManager`（异步多路复用单连接）均不直接暴露
/// `set_read_timeout` / `set_write_timeout`（这两个方法仅存在于同步 `Connection`）。
/// 异步命令超时通过 `tokio::time::timeout` 包裹 `query_async` 调用实现。
/// 此常量作为调用方包裹超时的统一参数，避免各处硬编码。
/// 批三十八：由 `[redis] cmd_timeout_secs` 启动时注入（默认 3 = 本原值，零行为变更）。
/// 全局态理由：该超时被 6 个模块经 `cmd_timeout` 引用，签名级穿透侵入过大；
/// AtomicU64 在启动期一次性写入（无运行期写点），读侧为单次 load，无竞争语义。
pub(crate) static REDIS_CMD_TIMEOUT_SECS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(3);

/// 启动期注入（仅 initialize 调用一次；防运行期改写导致连接池内超时不一致）。
pub(crate) fn set_redis_cmd_timeout_secs(secs: u64) {
    REDIS_CMD_TIMEOUT_SECS.store(secs, std::sync::atomic::Ordering::Relaxed);
}

/// 读当前命令超时（cmd_timeout 统一消费点）。
pub(crate) fn redis_cmd_timeout_secs() -> u64 {
    REDIS_CMD_TIMEOUT_SECS.load(std::sync::atomic::Ordering::Relaxed)
}

/// Redis 连接建立超时（秒）。
///
/// R8-CONC-013 补充：命令级超时（`REDIS_CMD_TIMEOUT_SECS`）只覆盖已建连后的
/// `query_async`；而 `ConnectionManager::new()` 在初始 TCP/TLS 握手阶段无内置超时，
/// 当 `REDIS_URL` 指向不可达地址时可能长时间挂起（曾导致 `cargo test` 在无 Redis 环境
/// 下静默卡死）。此处对连接建立本身加超时护栏，fail-closed：超时即返回错误，
/// 由调用方降级，绝不让调用线程无限阻塞。
pub(crate) const REDIS_CONN_TIMEOUT_SECS: u64 = 5;

/// 连接管理器超时配置（与 `[redis]` 的配置同源）。
///
/// **为什么必须显式设置**：redis-rs 1.7 的 `ConnectionManagerConfig::default()` 把
/// `response_timeout` 定为 **500ms**、`connection_timeout` 定为 1s。不设置时，命令会在
/// 500ms 就被库内部判死并返回 io `timed out`，应用层 `cmd_timeout` 配的 3s（或运维调到的 5s）
/// **永远走不到**——`config.toml` 里"负载尖峰可调高减少 fail-closed 503"这句因此不成立
/// （b94 实测：全量并行测试下登录的 TOTP 状态 GET 偶发 503，日志
/// `共享态后端操作失败: timed out`，隔离单跑恒绿）。这里把两条超时对齐到应用配置：
/// 命令预算 = `cmd_timeout_secs`，建连预算 = `REDIS_CONN_TIMEOUT_SECS`。
fn connection_manager_config(
    response_timeout_secs: u64,
    connection_timeout_secs: u64,
) -> ConnectionManagerConfig {
    ConnectionManagerConfig::new()
        .set_response_timeout(Some(Duration::from_secs(response_timeout_secs)))
        .set_connection_timeout(Some(Duration::from_secs(connection_timeout_secs)))
}

/// Redis 启动期建连/TLS 握手失败的细粒度分类（b691）。
///
/// **为什么需要分类**：`ConnectionManager::new_with_config` 对初始建连默认重试 6 次
/// （指数退避），且把 TLS 证书错误、主机名不符、缺客户端证书、认证失败全部包成
/// `RedisError(Io/Internal)`。此前 `init_redis` 只在 5s 外层 timeout 后记录一句
/// 「Redis 连接建立超时（>5s）」，运维看到的是通用超时，无法区分「CA 配错」与
/// 「服务端没启动」——b687 的 5 个负向场景全部落在这个盲区。
///
/// 这里只做**只读错误链归类**：返回给调用方的文案带稳定 `code`（可被脚本/告警匹配）与
/// 修复提示，不包含连接串/口令/原始错误；原始错误只写 tracing 日志。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum RedisInitFailureKind {
    TlsCaNotTrusted,
    TlsHostnameMismatch,
    TlsClientCertificate,
    TlsCertificateExpired,
    TlsCertificateInvalid,
    TlsHandshakeRejected,
    AuthFailed,
    ConnectionRefused,
    DnsResolution,
    Timeout,
    Other,
}

impl RedisInitFailureKind {
    /// 全量分类（仅单测遍历用：新增变体漏写 code/message 会在单测中失败）。
    #[cfg(test)]
    pub(crate) const ALL: &'static [Self] = &[
        Self::TlsCaNotTrusted,
        Self::TlsHostnameMismatch,
        Self::TlsClientCertificate,
        Self::TlsCertificateExpired,
        Self::TlsCertificateInvalid,
        Self::TlsHandshakeRejected,
        Self::AuthFailed,
        Self::ConnectionRefused,
        Self::DnsResolution,
        Self::Timeout,
        Self::Other,
    ];

    /// 稳定诊断码（脚本按 `[code]` 断言，告警可按 code 聚合）。
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::TlsCaNotTrusted => "redis.tls.ca_not_trusted",
            Self::TlsHostnameMismatch => "redis.tls.hostname_mismatch",
            Self::TlsClientCertificate => "redis.tls.client_certificate",
            Self::TlsCertificateExpired => "redis.tls.certificate_expired",
            Self::TlsCertificateInvalid => "redis.tls.certificate_invalid",
            Self::TlsHandshakeRejected => "redis.tls.handshake_rejected",
            Self::AuthFailed => "redis.auth_failed",
            Self::ConnectionRefused => "redis.connection_refused",
            Self::DnsResolution => "redis.dns_resolution_failed",
            Self::Timeout => "redis.timeout",
            Self::Other => "redis.connection_failed",
        }
    }

    /// 面向启动日志与调用方的安全文案（不含 URL / 口令 / 文件绝对路径）。
    pub(crate) fn message(self) -> &'static str {
        match self {
            Self::TlsCaNotTrusted => {
                "Redis 连接失败[redis.tls.ca_not_trusted]：服务端证书链无法被信任，请检查 [redis.tls].ca_file 是否为签发服务端证书的 CA 根证书（或改用系统信任的证书）"
            }
            Self::TlsHostnameMismatch => {
                "Redis 连接失败[redis.tls.hostname_mismatch]：服务端证书与 REDIS_URL 中的主机名不匹配，请核对连接地址与证书 SAN"
            }
            Self::TlsClientCertificate => {
                "Redis 连接失败[redis.tls.client_certificate]：服务端要求或拒绝了客户端证书，请检查 [redis.tls] 的 client_cert_file/client_key_file 及服务端 mTLS 配置"
            }
            Self::TlsCertificateExpired => {
                "Redis 连接失败[redis.tls.certificate_expired]：服务端证书已过期或尚未生效，请检查服务端证书有效期与系统时间"
            }
            Self::TlsCertificateInvalid => {
                "Redis 连接失败[redis.tls.certificate_invalid]：服务端证书校验失败（签名、编码或用途不符合要求），请检查证书链与 [redis.tls].ca_file"
            }
            Self::TlsHandshakeRejected => {
                "Redis 连接失败[redis.tls.handshake_rejected]：TLS 握手被拒绝，请检查服务端 TLS 协议版本、加密套件与客户端证书配置"
            }
            Self::AuthFailed => {
                "Redis 连接失败[redis.auth_failed]：Redis 认证失败，请检查 REDIS_URL 中的用户名/密码或服务端 requirepass/ACL 配置"
            }
            Self::ConnectionRefused => {
                "Redis 连接失败[redis.connection_refused]：目标端口拒绝连接，请检查 REDIS_URL 主机/端口及 Redis 服务是否已启动"
            }
            Self::DnsResolution => {
                "Redis 连接失败[redis.dns_resolution_failed]：无法解析 REDIS_URL 中的主机名，请检查 DNS 或 hosts 配置"
            }
            Self::Timeout => {
                "Redis 连接失败[redis.timeout]：连接或握手超时，请检查网络连通性、防火墙与 TLS 握手耗时"
            }
            Self::Other => {
                "Redis 连接失败[redis.connection_failed]：无法建立 Redis 连接，请检查 REDIS_URL 配置与网络（原始错误见服务端日志）"
            }
        }
    }
}

fn classify_rustls_error(err: &rustls::Error) -> RedisInitFailureKind {
    use rustls::{AlertDescription, CertificateError, Error as RustlsError};
    match err {
        RustlsError::InvalidCertificate(cert_err) => match cert_err {
            CertificateError::UnknownIssuer => RedisInitFailureKind::TlsCaNotTrusted,
            CertificateError::Expired
            | CertificateError::ExpiredContext { .. }
            | CertificateError::NotValidYet
            | CertificateError::NotValidYetContext { .. } => {
                RedisInitFailureKind::TlsCertificateExpired
            }
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => {
                RedisInitFailureKind::TlsHostnameMismatch
            }
            _ => RedisInitFailureKind::TlsCertificateInvalid,
        },
        RustlsError::AlertReceived(
            AlertDescription::CertificateRequired
            | AlertDescription::BadCertificate
            | AlertDescription::CertificateUnknown
            | AlertDescription::UnknownCA
            | AlertDescription::CertificateExpired
            | AlertDescription::AccessDenied,
        ) => RedisInitFailureKind::TlsClientCertificate,
        RustlsError::AlertReceived(_) => RedisInitFailureKind::TlsHandshakeRejected,
        RustlsError::NoCertificatesPresented => RedisInitFailureKind::TlsClientCertificate,
        _ => RedisInitFailureKind::TlsHandshakeRejected,
    }
}

/// 按错误文案归类（b691）。
///
/// **为什么不能只看 `source()` 链**：redis-rs 的连接错误既有 `ErrorRepr::Internal`
/// （保留 `io::Error`/`rustls::Error` 源链），也有 `ErrorRepr::General`（只把
/// detail 存成字符串）——后者的 `source()` 是 `None`，真实 TLS 握手失败往往以
/// `General`/`Internal(io::Error)` 文本形式出现（`invalid peer certificate: ...`
/// `received fatal alert: ...`），所以必须同时支持「错误链 downcast」与「文案兜底」。
fn classify_error_text(text: &str) -> Option<RedisInitFailureKind> {
    let lower = text.to_ascii_lowercase();
    // 证书类先按具体原因匹配，最后才落到宽泛的 invalid peer certificate。
    if lower.contains("not valid for name")
        || lower.contains("certificate not valid for name")
        || lower.contains("notvalidforname")
        || lower.contains("certificate is only valid for")
        || lower.contains("certificate is not valid for any names")
    {
        return Some(RedisInitFailureKind::TlsHostnameMismatch);
    }
    if lower.contains("certificate expired")
        || lower.contains("expiredcontext")
        || lower.contains("not valid yet")
        || lower.contains("notvalidyet")
        || (lower.contains("invalid peer certificate") && lower.contains("expired"))
    {
        return Some(RedisInitFailureKind::TlsCertificateExpired);
    }
    if lower.contains("unknownissuer")
        || lower.contains("unknown issuer")
        || lower.contains("unable to get local issuer certificate")
        || lower.contains("unable to verify the first certificate")
        || lower.contains("self-signed certificate")
        || lower.contains("self signed certificate")
        || lower.contains("certificate verify failed")
    {
        return Some(RedisInitFailureKind::TlsCaNotTrusted);
    }
    if lower.contains("certificaterequired")
        || lower.contains("peer sent no certificates")
        || lower.contains("nocertificatespresented")
        || lower.contains("badcertificate")
        || lower.contains("certificateunknown")
        || lower.contains("unknownca")
        || lower.contains("accessdenied")
    {
        return Some(RedisInitFailureKind::TlsClientCertificate);
    }
    if lower.contains("invalid peer certificate")
        || lower.contains("badencoding")
        || lower.contains("badsignature")
        || lower.contains("invalidpurpose")
        || lower.contains("certificate revoked")
        || lower.contains("certificate is not correctly encoded")
    {
        return Some(RedisInitFailureKind::TlsCertificateInvalid);
    }
    if lower.contains("received fatal alert")
        || lower.contains("handshakefailure")
        || lower.contains("handshake failure")
        || lower.contains("protocolversion")
        || lower.contains("peer is incompatible")
        || lower.contains("peer misbehaved")
        || lower.contains("unexpected message")
        || lower.contains("handshake not complete")
    {
        return Some(RedisInitFailureKind::TlsHandshakeRejected);
    }
    if lower.contains("wrongpass")
        || lower.contains("invalid username-password")
        || lower.contains("invalid password")
        || lower.contains("noauth")
        || lower.contains("authentication required")
    {
        return Some(RedisInitFailureKind::AuthFailed);
    }
    if lower.contains("connection refused")
        || lower.contains("os error 10061")
        || lower.contains("os error 111")
    {
        return Some(RedisInitFailureKind::ConnectionRefused);
    }
    if lower.contains("failed to lookup address")
        || lower.contains("name or service not known")
        || lower.contains("no such host")
        || lower.contains("temporary failure in name resolution")
        || lower.contains("dns error")
    {
        return Some(RedisInitFailureKind::DnsResolution);
    }
    if lower.contains("timed out")
        || lower.contains("deadline has elapsed")
        || lower.contains("os error 10060")
        || lower.contains("os error 110")
    {
        return Some(RedisInitFailureKind::Timeout);
    }
    None
}

/// 对单个 `dyn Error`（含其内部包装）做结构化归类。
///
/// 注意：redis-rs 的 `source()` 返回的是 `&Arc<dyn Error + Send + Sync>` 这一层
/// （`Arc` 自身实现了 `Error`），因此必须先把 `Arc` 拆开再下钻内层 `io::Error`，
/// 否则 `downcast_ref::<std::io::Error>()` 会一直失败、只剩文案兜底。
fn classify_error_node(
    err: &(dyn std::error::Error + 'static),
    depth: usize,
) -> Option<RedisInitFailureKind> {
    if depth > 16 {
        return None;
    }
    if let Some(rustls_err) = err.downcast_ref::<rustls::Error>() {
        return Some(classify_rustls_error(rustls_err));
    }
    if let Some(arc_err) = err.downcast_ref::<std::sync::Arc<dyn std::error::Error + Send + Sync>>()
    {
        return classify_error_node(arc_err.as_ref(), depth + 1);
    }
    if let Some(io_err) = err.downcast_ref::<std::io::Error>() {
        match io_err.kind() {
            std::io::ErrorKind::ConnectionRefused => {
                return Some(RedisInitFailureKind::ConnectionRefused);
            }
            std::io::ErrorKind::TimedOut => return Some(RedisInitFailureKind::Timeout),
            _ => {}
        }
        // `std::io::Error::new(kind, custom)` 通过 `get_ref()` 暴露内层
        // rustls::Error，而 `source()` 不返回 custom 本身。
        if let Some(inner) = io_err.get_ref() {
            if let Some(rustls_err) = inner.downcast_ref::<rustls::Error>() {
                return Some(classify_rustls_error(rustls_err));
            }
            if let Some(kind) = classify_error_text(&inner.to_string()) {
                return Some(kind);
            }
        }
        if let Some(kind) = classify_error_text(&io_err.to_string()) {
            return Some(kind);
        }
    }
    None
}

/// 沿错误 source 链下钻（含 `Arc` 包装与 `io::Error::get_ref()` 里的 rustls 错误）。
fn classify_error_sources(
    start: &(dyn std::error::Error + 'static),
) -> Option<RedisInitFailureKind> {
    let mut current = start.source();
    let mut depth = 0usize;
    while let Some(source) = current {
        depth += 1;
        if depth > 16 {
            break;
        }
        if let Some(kind) = classify_error_node(source, depth) {
            return Some(kind);
        }
        current = source.source();
    }
    None
}

/// 把 redis-rs 的连接/握手错误归类为稳定的启动诊断类别（b691）。
pub(crate) fn classify_redis_error(err: &redis::RedisError) -> RedisInitFailureKind {
    if err.kind() == redis::ErrorKind::AuthenticationFailed {
        return RedisInitFailureKind::AuthFailed;
    }
    if let Some(code) = err.code() {
        let upper = code.to_ascii_uppercase();
        if matches!(upper.as_str(), "WRONGPASS" | "NOAUTH" | "NOPERM") {
            return RedisInitFailureKind::AuthFailed;
        }
    }
    // 先沿 source 链拿结构化分类（rustls::Error / io::ErrorKind 最可靠），
    // 再退回文案解析（General 错误没有 source，只能看 detail）。
    if let Some(kind) = classify_error_sources(err) {
        return kind;
    }
    classify_error_text(&err.to_string()).unwrap_or(RedisInitFailureKind::Other)
}

fn fail_redis_init(stage: &str, kind: RedisInitFailureKind, raw: Option<&str>) -> anyhow::Error {
    match raw.filter(|s| !s.is_empty()) {
        Some(raw) => {
            tracing::error!(stage = stage, code = kind.code(), error = %raw, "Redis 启动失败: {}", kind.message())
        }
        None => tracing::error!(
            stage = stage,
            code = kind.code(),
            "Redis 启动失败: {}",
            kind.message()
        ),
    }
    anyhow::anyhow!("{}", kind.message())
}

/// 单次建连预检（b691）：在进入 `ConnectionManager` 的 6 次指数退避重试之前先做一次
/// 带连接/响应超时的握手，让证书/主机名/认证/拒绝连接等确定性失败**立刻**暴露具体分类，
/// 而不是被重试退避和 5s 外层 timeout 掩盖成通用超时。
async fn preflight_redis_connect(
    client: &redis::Client,
) -> Result<(), (RedisInitFailureKind, Option<String>)> {
    let conn_timeout = Duration::from_secs(REDIS_CONN_TIMEOUT_SECS);
    let conn_cfg = redis::AsyncConnectionConfig::new()
        .set_connection_timeout(Some(conn_timeout))
        .set_response_timeout(Some(Duration::from_secs(redis_cmd_timeout_secs())));
    match tokio::time::timeout(
        conn_timeout,
        client.get_multiplexed_async_connection_with_config(&conn_cfg),
    )
    .await
    {
        Ok(Ok(conn)) => {
            drop(conn);
            Ok(())
        }
        Ok(Err(e)) => Err((classify_redis_error(&e), Some(e.to_string()))),
        Err(_) => Err((RedisInitFailureKind::Timeout, None)),
    }
}

/// 按 `[redis.tls]` 构造 Redis 客户端（b649）：
/// - `url`（默认）：沿用 `redis://`/`rediss://`，配置了材料时用 `build_with_tls` 挂载；
/// - `disable`：拒绝 `rediss://`（避免"配了禁用却仍走 TLS"）；
/// - `verify_full`：`redis://` 自动升级为 `rediss://`，强制 TLS + 主机名/证书链校验。
pub(crate) fn build_redis_client(config: &RedisConfig) -> anyhow::Result<redis::Client> {
    // b687：redis-rs 的 TLS 客户端内部走 `ClientConfig::builder()`，依赖进程级 provider。
    // 依赖图同时启用 aws-lc-rs 与 ring 时未安装会 panic，必须在构造前统一安装（幂等）。
    crate::utils::tls::install_crypto_provider_once();
    let mode = config.tls.parse_mode().ok_or_else(|| {
        anyhow::anyhow!(
            "[redis.tls].mode 取值非法（当前 `{}`）。允许值：`url` | `disable` | `verify_full`",
            config.tls.mode
        )
    })?;
    let raw = config.url.trim();
    let raw_lower = raw.to_ascii_lowercase();
    let has_material = config.tls.has_material();
    if mode == InfraTlsMode::Disable && raw_lower.starts_with("rediss://") {
        anyhow::bail!("[redis.tls].mode = \"disable\" 与 redis.url 的 rediss:// 冲突");
    }
    if mode == InfraTlsMode::Disable && has_material {
        anyhow::bail!(
            "[redis.tls].mode = \"disable\" 时不得配置 ca_file/client_cert_file/client_key_file（配置了不会生效）"
        );
    }
    let target_url = if mode == InfraTlsMode::VerifyFull {
        if raw_lower.starts_with("rediss://") {
            raw.to_string()
        } else if raw_lower.starts_with("redis://") {
            format!("rediss://{}", &raw["redis://".len()..])
        } else {
            anyhow::bail!("[redis.tls].mode = \"verify_full\" 仅支持 redis:// 或 rediss:// 连接串");
        }
    } else {
        raw.to_string()
    };
    let use_tls = target_url.to_ascii_lowercase().starts_with("rediss://");
    if mode == InfraTlsMode::Url && !use_tls && has_material {
        anyhow::bail!(
            "[redis.tls] 配置了 TLS 证书材料但 redis.url 不是 rediss://：请改用 rediss:// 或设置 mode = \"verify_full\"，避免证书静默不生效"
        );
    }
    if use_tls && has_material {
        let mut certs = redis::TlsCertificates {
            client_tls: None,
            root_cert: None,
        };
        let ca = config.tls.ca_file.trim();
        if !ca.is_empty() {
            certs.root_cert = Some(
                crate::utils::tls::read_pem_bytes(ca, "Redis TLS CA 证书")
                    .map_err(anyhow::Error::msg)?,
            );
        }
        let cert = config.tls.client_cert_file.trim();
        let key = config.tls.client_key_file.trim();
        if !cert.is_empty() && !key.is_empty() {
            certs.client_tls = Some(redis::ClientTlsConfig {
                client_cert: crate::utils::tls::read_pem_bytes(cert, "Redis TLS 客户端证书")
                    .map_err(anyhow::Error::msg)?,
                client_key: crate::utils::tls::read_pem_bytes(key, "Redis TLS 客户端私钥")
                    .map_err(anyhow::Error::msg)?,
            });
        }
        redis::Client::build_with_tls(target_url.as_str(), certs)
    } else {
        if use_tls && mode == InfraTlsMode::VerifyFull {
            tracing::info!("Redis verify_full 档：TLS 已强制启用（沿用客户端默认信任库）");
        }
        redis::Client::open(target_url.as_str())
    }
    .map_err(|e| {
        tracing::error!("Redis 客户端创建失败: {}", e);
        anyhow::anyhow!("Redis 配置错误，请检查 REDIS_URL 与 [redis.tls]")
    })
}

/// 初始化 Redis 连接池（ConnectionManager，自动重连）
///
/// 安全：连接失败时详情写 tracing 日志，对外返回通用文案，
/// 避免连接串（可能含密码）经 anyhow 传播到 stderr。
///
/// R8-CONC-013：命令级超时通过 `tokio::time::timeout(REDIS_CMD_TIMEOUT_SECS, ...)` 包裹
/// `query_async` 调用实现（见 auth_middleware / dict_service 等调用点）。
pub async fn init_redis(config: &RedisConfig) -> anyhow::Result<ConnectionManager> {
    let client = build_redis_client(config)?;

    // b691：先单次预检，确定性失败（CA 不匹配、主机名不符、缺客户端证书、认证失败、
    // 端口拒绝连接）在重试退避前就得到细粒度分类与快速失败（fail-fast）。
    if let Err((kind, raw)) = preflight_redis_connect(&client).await {
        return Err(fail_redis_init("preflight", kind, raw.as_deref()));
    }

    let manager_config =
        connection_manager_config(redis_cmd_timeout_secs(), REDIS_CONN_TIMEOUT_SECS);

    // 连接建立阶段超时护栏（R8-CONC-013 补充）：不可达地址最多等待 REDIS_CONN_TIMEOUT_SECS 秒，
    // 超时即返回错误，避免调用线程无限挂起。
    let mut conn = match tokio::time::timeout(
        Duration::from_secs(REDIS_CONN_TIMEOUT_SECS),
        ConnectionManager::new_with_config(client, manager_config),
    )
    .await
    {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            let kind = classify_redis_error(&e);
            return Err(fail_redis_init(
                "connection_manager",
                kind,
                Some(&e.to_string()),
            ));
        }
        Err(_) => {
            return Err(fail_redis_init(
                "connection_manager_timeout",
                RedisInitFailureKind::Timeout,
                None,
            ));
        }
    };

    // 测试连接（用 tokio::time::timeout 包裹，R8-CONC-013：防止 PING 挂起）
    let pong: String = match tokio::time::timeout(
        Duration::from_secs(redis_cmd_timeout_secs()),
        redis::cmd("PING").query_async::<String>(&mut conn),
    )
    .await
    {
        Ok(Ok(pong)) => pong,
        Ok(Err(e)) => {
            let kind = classify_redis_error(&e);
            return Err(fail_redis_init("ping", kind, Some(&e.to_string())));
        }
        Err(_) => {
            return Err(fail_redis_init(
                "ping_timeout",
                RedisInitFailureKind::Timeout,
                None,
            ));
        }
    };
    tracing::info!(
        "Redis 连接成功 (PING -> {}, cmd_timeout={}s)",
        pong,
        redis_cmd_timeout_secs()
    );

    Ok(conn)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 形状锁：连接管理器的两条超时必须取自应用配置，而不是 redis-rs 的默认值
    /// （500ms / 1s）。否则 `[redis] cmd_timeout_secs` 只能调小不能调大，
    /// 模板里"负载尖峰调高"的语义就是假的。
    #[test]
    fn connection_manager_timeouts_follow_application_config() {
        let cfg = connection_manager_config(5, 7);
        assert_eq!(cfg.response_timeout(), Some(Duration::from_secs(5)));
        assert_eq!(cfg.connection_timeout(), Some(Duration::from_secs(7)));

        // 活性正控：换了入参必须跟着变，防止有人把它写成常量。
        let other = connection_manager_config(2, 9);
        assert_eq!(other.response_timeout(), Some(Duration::from_secs(2)));
        assert_ne!(cfg.response_timeout(), other.response_timeout());
    }

    /// 默认档不得被库的 500ms 悄悄截断：至少与 `REDIS_CONN_TIMEOUT_SECS` 区分开，
    /// 并覆盖配置默认值 3s。
    #[test]
    fn default_command_budget_is_not_the_library_default() {
        let cfg = connection_manager_config(3, REDIS_CONN_TIMEOUT_SECS);
        assert_eq!(cfg.response_timeout(), Some(Duration::from_secs(3)));
        assert_ne!(cfg.response_timeout(), Some(Duration::from_millis(500)));
        assert_eq!(
            cfg.connection_timeout(),
            Some(Duration::from_secs(REDIS_CONN_TIMEOUT_SECS))
        );
    }

    /// b691：TLS/连接/认证错误必须归类到稳定诊断码，而不是一律落进通用连接失败。
    #[test]
    fn redis_init_failure_classifier_maps_tls_and_network_errors() {
        use rustls::{AlertDescription, CertificateError, Error as RustlsError};
        let tls = |e: RustlsError| {
            redis::RedisError::from(std::io::Error::new(std::io::ErrorKind::InvalidData, e))
        };
        let cases = [
            (
                tls(RustlsError::InvalidCertificate(
                    CertificateError::UnknownIssuer,
                )),
                RedisInitFailureKind::TlsCaNotTrusted,
            ),
            (
                tls(RustlsError::InvalidCertificate(
                    CertificateError::NotValidForName,
                )),
                RedisInitFailureKind::TlsHostnameMismatch,
            ),
            (
                tls(RustlsError::InvalidCertificate(CertificateError::Expired)),
                RedisInitFailureKind::TlsCertificateExpired,
            ),
            (
                tls(RustlsError::InvalidCertificate(
                    CertificateError::BadSignature,
                )),
                RedisInitFailureKind::TlsCertificateInvalid,
            ),
            (
                tls(RustlsError::AlertReceived(
                    AlertDescription::CertificateRequired,
                )),
                RedisInitFailureKind::TlsClientCertificate,
            ),
            (
                tls(RustlsError::NoCertificatesPresented),
                RedisInitFailureKind::TlsClientCertificate,
            ),
            (
                tls(RustlsError::AlertReceived(
                    AlertDescription::HandshakeFailure,
                )),
                RedisInitFailureKind::TlsHandshakeRejected,
            ),
        ];
        for (err, expected) in cases {
            assert_eq!(
                classify_redis_error(&err),
                expected,
                "rustls 错误归类不符：{err}"
            );
        }

        // redis-rs 对部分握手失败只保留 General(detail) 文案（source 为 None），
        // 同样必须按文案归类，不能落回通用 Other。
        let tls_general = |e: RustlsError| {
            redis::RedisError::from((redis::ErrorKind::Io, "connection failed", e.to_string()))
        };
        let text_cases = [
            (
                tls_general(RustlsError::InvalidCertificate(
                    CertificateError::UnknownIssuer,
                )),
                RedisInitFailureKind::TlsCaNotTrusted,
            ),
            (
                tls_general(RustlsError::InvalidCertificate(
                    CertificateError::NotValidForName,
                )),
                RedisInitFailureKind::TlsHostnameMismatch,
            ),
            (
                tls_general(RustlsError::InvalidCertificate(CertificateError::Expired)),
                RedisInitFailureKind::TlsCertificateExpired,
            ),
            (
                tls_general(RustlsError::InvalidCertificate(
                    CertificateError::BadSignature,
                )),
                RedisInitFailureKind::TlsCertificateInvalid,
            ),
            (
                tls_general(RustlsError::AlertReceived(
                    AlertDescription::CertificateRequired,
                )),
                RedisInitFailureKind::TlsClientCertificate,
            ),
            (
                tls_general(RustlsError::AlertReceived(
                    AlertDescription::HandshakeFailure,
                )),
                RedisInitFailureKind::TlsHandshakeRejected,
            ),
        ];
        for (err, expected) in text_cases {
            assert_eq!(
                classify_redis_error(&err),
                expected,
                "General 文案归类不符：{err}"
            );
        }

        let auth = redis::RedisError::from((
            redis::ErrorKind::AuthenticationFailed,
            "authentication failed",
        ));
        assert_eq!(
            classify_redis_error(&auth),
            RedisInitFailureKind::AuthFailed
        );
        let refused = redis::RedisError::from(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "connection refused",
        ));
        assert_eq!(
            classify_redis_error(&refused),
            RedisInitFailureKind::ConnectionRefused
        );
        let timeout = redis::RedisError::from(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "timed out",
        ));
        assert_eq!(
            classify_redis_error(&timeout),
            RedisInitFailureKind::Timeout
        );
        let dns = redis::RedisError::from(std::io::Error::other(
            "failed to lookup address information: Name or service not known",
        ));
        assert_eq!(
            classify_redis_error(&dns),
            RedisInitFailureKind::DnsResolution
        );
        let other = redis::RedisError::from(std::io::Error::other("unexpected eof"));
        assert_eq!(classify_redis_error(&other), RedisInitFailureKind::Other);
    }

    /// b691：每个分类都有唯一 code，文案必须携带自己的 code 且不泄漏连接串/口令。
    #[test]
    fn redis_init_failure_messages_are_stable_and_safe() {
        let mut codes = std::collections::HashSet::new();
        for kind in RedisInitFailureKind::ALL {
            let code = kind.code();
            assert!(codes.insert(code), "诊断码重复：{code}");
            let msg = kind.message();
            assert!(
                msg.starts_with("Redis 连接失败[") && msg.contains(&format!("[{code}]")),
                "文案必须携带稳定诊断码：{msg}"
            );
            assert!(
                !msg.contains("://") && !msg.to_ascii_lowercase().contains("password="),
                "对外文案不得泄漏连接串/口令：{msg}"
            );
        }
    }

    /// b687：真实 Redis TLS/mTLS 握手回归（`#[ignore]`，需外部已启动的 TLS Redis 实例）。
    ///
    /// 环境变量约定（均由外部测试编排注入，不写入仓库/日志）：
    /// - `STEPBY_REDIS_TLS_IT_URL`：`redis://` 或 `rediss://` 连接串（必填，含测试密码）；
    /// - `STEPBY_REDIS_TLS_IT_MODE`：`url` | `disable` | `verify_full`（默认 `verify_full`）；
    /// - `STEPBY_REDIS_TLS_IT_CA_FILE` / `_CERT_FILE` / `_KEY_FILE`：PEM 路径（可空）；
    /// - `STEPBY_REDIS_TLS_IT_EXPECT`：`ok`（默认：握手成功 + PING/SET/GET/DEL 往返）
    ///   或 `reject`（必须 fail-closed 返回 Err，不允许 panic）。
    /// - `STEPBY_REDIS_TLS_IT_EXPECT_REASON`（b691，可选）：`reject` 时要求错误文案包含的
    ///   稳定诊断码（如 `[redis.tls.ca_not_trusted]`）；`EXPECT_MAX_MS` 同时断言 fail-fast 时延。
    ///
    /// 该测试覆盖 b687 首跑暴露的进程级 rustls CryptoProvider 缺失 panic：
    /// `init_redis` 内 `build_redis_client` 必须先幂等安装 provider，再交给 redis-rs 建连。
    #[tokio::test]
    #[ignore = "需要真实 Redis TLS 实例与证书材料（见 docs/optimization/admin-console-audit-2026-12-18-b687.md）"]
    async fn redis_tls_it_real_handshake() {
        let url = std::env::var("STEPBY_REDIS_TLS_IT_URL")
            .expect("需设置 STEPBY_REDIS_TLS_IT_URL 指向真实 Redis TLS 实例");
        let mode =
            std::env::var("STEPBY_REDIS_TLS_IT_MODE").unwrap_or_else(|_| "verify_full".to_string());
        let env_or_empty = |name: &str| std::env::var(name).unwrap_or_default();
        let expect =
            std::env::var("STEPBY_REDIS_TLS_IT_EXPECT").unwrap_or_else(|_| "ok".to_string());
        let cfg = RedisConfig {
            url,
            cmd_timeout_secs: 3,
            tls: crate::config::settings::InfraTlsConfig {
                mode,
                ca_file: env_or_empty("STEPBY_REDIS_TLS_IT_CA_FILE"),
                client_cert_file: env_or_empty("STEPBY_REDIS_TLS_IT_CERT_FILE"),
                client_key_file: env_or_empty("STEPBY_REDIS_TLS_IT_KEY_FILE"),
            },
        };

        if expect == "reject" {
            let started = std::time::Instant::now();
            let result = tokio::time::timeout(Duration::from_secs(8), init_redis(&cfg)).await;
            let elapsed_ms = started.elapsed().as_millis();
            let msg = match result {
                Ok(Err(e)) => e.to_string(),
                Ok(Ok(_)) => panic!("EXPECT=reject 时必须 fail-closed 返回 Err，实际连接成功"),
                Err(_) => panic!("EXPECT=reject 时必须在 8s 外层预算内返回 Err，实际超时"),
            };
            if let Ok(expected) = std::env::var("STEPBY_REDIS_TLS_IT_EXPECT_REASON") {
                let expected = expected.trim();
                assert!(
                    expected.is_empty() || msg.contains(expected),
                    "EXPECT=reject 错误分类不符：期望包含 `{expected}`，实际 `{msg}`"
                );
            }
            if let Some(max_ms) = std::env::var("STEPBY_REDIS_TLS_IT_EXPECT_MAX_MS")
                .ok()
                .and_then(|v| v.trim().parse::<u128>().ok())
            {
                assert!(
                    elapsed_ms <= max_ms,
                    "EXPECT=reject 要求 fail-fast <= {max_ms}ms，实际 {elapsed_ms}ms（msg=`{msg}`）"
                );
            }
            eprintln!("REJECT verified: {msg} ({elapsed_ms}ms)");
            return;
        }

        let mut conn = init_redis(&cfg)
            .await
            .expect("EXPECT=ok 时真实 TLS 握手与初始化必须成功");
        let pong: String = redis::cmd("PING")
            .query_async(&mut conn)
            .await
            .expect("PING 必须成功");
        assert_eq!(pong, "PONG");

        let key = format!("stepby:b687:it:{}", std::process::id());
        let _: () = redis::cmd("SET")
            .arg(&key)
            .arg("ok")
            .query_async(&mut conn)
            .await
            .expect("SET 必须成功");
        let got: String = redis::cmd("GET")
            .arg(&key)
            .query_async(&mut conn)
            .await
            .expect("GET 必须成功");
        assert_eq!(got, "ok");
        let _: i64 = redis::cmd("DEL")
            .arg(&key)
            .query_async(&mut conn)
            .await
            .expect("DEL 必须成功");
    }
}
