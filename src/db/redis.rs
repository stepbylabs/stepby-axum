// stepby-axum/src/db/redis.rs

use std::time::Duration;

use redis::aio::ConnectionLike;
use redis::aio::{ConnectionManager, ConnectionManagerConfig};
use redis::cluster::ClusterClient;
use redis::cluster_async::ClusterConnection;
use redis::cluster_routing::{RoutingInfo, SingleNodeRoutingInfo};
use redis::sentinel::{SentinelClient, SentinelClientBuilder, SentinelServerType};
use redis::{AsyncConnectionConfig, ConnectionAddr, TlsCertificates};

use crate::config::RedisConfig;
use crate::config::settings::InfraTlsMode;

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
    SentinelDiscoveryFailed,
    /// b693：Redis Cluster 拓扑不可用（初始节点全部不可达/集群关闭 `CLUSTERDOWN`）。
    ClusterDiscoveryFailed,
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
        Self::SentinelDiscoveryFailed,
        Self::ClusterDiscoveryFailed,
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
            Self::SentinelDiscoveryFailed => "redis.sentinel.discovery_failed",
            Self::ClusterDiscoveryFailed => "redis.cluster.discovery_failed",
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
            Self::SentinelDiscoveryFailed => {
                "Redis 连接失败[redis.sentinel.discovery_failed]：无法通过 Sentinel 发现主节点，请检查 [redis.sentinel] 的 master_name/nodes、Sentinel 服务状态与认证/TLS 配置"
            }
            Self::ClusterDiscoveryFailed => {
                "Redis 连接失败[redis.cluster.discovery_failed]：无法连接 Redis Cluster 节点或集群状态异常，请检查 [redis.cluster].nodes 的主机/端口、集群 slot 覆盖（cluster_state:ok）与认证/TLS 配置"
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
    // b693：集群无法选主/集群关闭（CLUSTERDOWN / 所有种子节点均不可达）。
    if lower.contains("clusterdown")
        || lower.contains("cluster down")
        || lower.contains("connection to node in cluster not found")
        || lower.contains("no connections found")
    {
        return Some(RedisInitFailureKind::ClusterDiscoveryFailed);
    }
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
    // b693：Cluster 全部种子建连失败时 redis-rs 把内层错误折叠进 General(Io) 的 detail
    // 文案（`Password authentication failed - AuthenticationFailed`），必须按聚合文案归类，
    // 否则错口令会被误报成通用 connection_failed。
    if lower.contains("wrongpass")
        || lower.contains("invalid username-password")
        || lower.contains("invalid password")
        || lower.contains("noauth")
        || lower.contains("authentication required")
        || lower.contains("authentication failed")
        || lower.contains("authenticationfailed")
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
    if matches!(
        err.kind(),
        redis::ErrorKind::MasterNameNotFoundBySentinel
            | redis::ErrorKind::EmptySentinelList
            | redis::ErrorKind::NoValidReplicasFoundBySentinel
    ) {
        return RedisInitFailureKind::SentinelDiscoveryFailed;
    }
    if matches!(
        err.kind(),
        redis::ErrorKind::ClusterConnectionNotFound
            | redis::ErrorKind::Server(redis::ServerErrorKind::ClusterDown)
    ) {
        return RedisInitFailureKind::ClusterDiscoveryFailed;
    }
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

/// 单端点连接目标解析结果（b692：抽自 b649 `build_redis_client`，供直连与 Sentinel 共用）。
struct RedisTargetSpec {
    target_url: String,
    use_tls: bool,
    certs: Option<TlsCertificates>,
}

/// 按 `[redis.tls]` 解析单端点连接串、有效 TLS 开关与证书材料（b649 口径单一事实源）。
fn resolve_redis_target(config: &RedisConfig) -> anyhow::Result<RedisTargetSpec> {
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
    let mut certs = None;
    if use_tls && has_material {
        let mut loaded = TlsCertificates {
            client_tls: None,
            root_cert: None,
        };
        let ca = config.tls.ca_file.trim();
        if !ca.is_empty() {
            loaded.root_cert = Some(
                crate::utils::tls::read_pem_bytes(ca, "Redis TLS CA 证书")
                    .map_err(anyhow::Error::msg)?,
            );
        }
        let cert = config.tls.client_cert_file.trim();
        let key = config.tls.client_key_file.trim();
        if !cert.is_empty() && !key.is_empty() {
            loaded.client_tls = Some(redis::ClientTlsConfig {
                client_cert: crate::utils::tls::read_pem_bytes(cert, "Redis TLS 客户端证书")
                    .map_err(anyhow::Error::msg)?,
                client_key: crate::utils::tls::read_pem_bytes(key, "Redis TLS 客户端私钥")
                    .map_err(anyhow::Error::msg)?,
            });
        }
        certs = Some(loaded);
    }
    Ok(RedisTargetSpec {
        target_url,
        use_tls,
        certs,
    })
}

/// Redis 拓扑形态（b693）：直连单端点 / Sentinel 主从发现 / Cluster 分片。
///
/// 单一事实源：`build_redis_client`、`validate_redis_client_config`、
/// `RedisClientProvider::from_config` 与 `init_redis` 全部经本函数裁决，
/// 互斥与单端点旁路防护不在各处重复写一份判据。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RedisTopology {
    Direct,
    Sentinel,
    Cluster,
}

fn resolve_redis_topology(config: &RedisConfig) -> anyhow::Result<RedisTopology> {
    match (
        config.sentinel.is_requested(),
        config.cluster.is_requested(),
    ) {
        (true, true) => anyhow::bail!(
            "[redis.sentinel] 与 [redis.cluster] 不能同时启用（互为互斥的 Redis 拓扑模式，请二选一）"
        ),
        (true, false) => Ok(RedisTopology::Sentinel),
        (false, true) => Ok(RedisTopology::Cluster),
        (false, false) => Ok(RedisTopology::Direct),
    }
}

/// 按 `[redis.tls]` 构造单端点 Redis 客户端（b649）：
/// - `url`（默认）：沿用 `redis://`/`rediss://`，配置了材料时用 `build_with_tls` 挂载；
/// - `disable`：拒绝 `rediss://`（避免"配了禁用却仍走 TLS"）；
/// - `verify_full`：`redis://` 自动升级为 `rediss://`，强制 TLS + 主机名/证书链校验。
///
/// b692/b693：Sentinel 与 Cluster 模式不使用本函数（节点地址由 Sentinel/Cluster 动态解析），
/// 配置了 `[redis.sentinel]` 或 `[redis.cluster]` 时这里 fail-closed，
/// 避免调用方绕过拓扑发现直连单个旧节点。
pub(crate) fn build_redis_client(config: &RedisConfig) -> anyhow::Result<redis::Client> {
    match resolve_redis_topology(config)? {
        RedisTopology::Sentinel => anyhow::bail!(
            "[redis.sentinel] 已配置：Sentinel 模式不能直接构造单端点 Redis 客户端，请使用 init_redis / RedisClientProvider"
        ),
        RedisTopology::Cluster => anyhow::bail!(
            "[redis.cluster] 已配置：Cluster 模式不能直接构造单端点 Redis 客户端，请使用 init_redis / RedisClientProvider"
        ),
        RedisTopology::Direct => {}
    }
    // b687：redis-rs 的 TLS 客户端内部走 `ClientConfig::builder()`，依赖进程级 provider。
    // 依赖图同时启用 aws-lc-rs 与 ring 时未安装会 panic，必须在构造前统一安装（幂等）。
    crate::utils::tls::install_crypto_provider_once();
    let target = resolve_redis_target(config)?;
    let mode = config.tls.parse_mode().unwrap_or(InfraTlsMode::Url);
    let use_tls = target.use_tls;
    let target_url = target.target_url;
    if let Some(certs) = target.certs {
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

/// Sentinel 模式的不可变拓扑规格（b692）：只在启动/刷新时用于构造 SentinelClient 并解析主节点。
#[derive(Clone)]
struct RedisSentinelSpec {
    master_name: String,
    sentinel_addrs: Vec<ConnectionAddr>,
    sentinels_tls: bool,
    data_tls: bool,
    data_username: Option<String>,
    data_password: Option<String>,
    data_db: i64,
    sentinel_username: Option<String>,
    sentinel_password: Option<String>,
    certs: Option<TlsCertificates>,
    cmd_timeout_secs: u64,
}

/// 由 `[redis]` + `[redis.tls]` + `[redis.sentinel]` 构造 Sentinel 拓扑规格（不建连）。
fn build_redis_sentinel_spec(config: &RedisConfig) -> anyhow::Result<RedisSentinelSpec> {
    config.sentinel.validate_shape()?;
    let target = resolve_redis_target(config)?;
    let parsed = redis::Client::open(target.target_url.as_str()).map_err(|_| {
        anyhow::anyhow!("Redis 配置错误：REDIS_URL 无法解析（Sentinel 模式用于认证/DB/TLS 方案）")
    })?;
    let data = parsed.get_connection_info().redis_settings().clone();
    let mut sentinel_addrs = Vec::with_capacity(config.sentinel.nodes.len());
    let mut tls_flag: Option<bool> = None;
    for (idx, node) in config.sentinel.nodes.iter().enumerate() {
        let node = node.trim();
        if node.is_empty() {
            anyhow::bail!("[redis.sentinel].nodes[{idx}] 为空地址");
        }
        let parsed_node = redis::Client::open(node).map_err(|_| {
            anyhow::anyhow!(
                "[redis.sentinel].nodes[{idx}] 地址非法（需 redis:// 或 rediss:// host:port）"
            )
        })?;
        let is_tls = match parsed_node.get_connection_info().addr() {
            ConnectionAddr::Tcp(host, port) => {
                sentinel_addrs.push(ConnectionAddr::Tcp(host.clone(), *port));
                false
            }
            ConnectionAddr::TcpTls {
                host,
                port,
                insecure,
                ..
            } => {
                if *insecure {
                    anyhow::bail!(
                        "[redis.sentinel].nodes[{idx}] 使用了 #insecure 跳过证书校验；请改用 [redis.tls].ca_file 提供 CA"
                    );
                }
                sentinel_addrs.push(ConnectionAddr::TcpTls {
                    host: host.clone(),
                    port: *port,
                    insecure: false,
                    tls_params: None,
                });
                true
            }
            _ => anyhow::bail!(
                "[redis.sentinel].nodes[{idx}] 仅支持 TCP/rediss 地址（不支持 Unix socket）"
            ),
        };
        match tls_flag {
            Some(prev) if prev != is_tls => {
                anyhow::bail!(
                    "[redis.sentinel].nodes 不能混用 redis:// 与 rediss://（Sentinel 与数据节点同一 TLS 口径）"
                )
            }
            _ => tls_flag = Some(is_tls),
        }
    }
    let sentinels_tls = tls_flag.unwrap_or(false);
    if sentinels_tls && !target.use_tls {
        anyhow::bail!(
            "[redis.sentinel].nodes 使用 rediss:// 时数据连接也必须启用 TLS（REDIS_URL 用 rediss:// 或 [redis.tls].mode = \"verify_full\"）"
        );
    }
    Ok(RedisSentinelSpec {
        master_name: config.sentinel.master_name.trim().to_string(),
        sentinel_addrs,
        sentinels_tls,
        data_tls: target.use_tls,
        data_username: data
            .username()
            .filter(|v| !v.is_empty())
            .map(str::to_string),
        data_password: data
            .password()
            .filter(|v| !v.is_empty())
            .map(str::to_string),
        data_db: data.db(),
        sentinel_username: Some(config.sentinel.username.trim())
            .filter(|v| !v.is_empty())
            .map(str::to_string),
        sentinel_password: Some(config.sentinel.password.as_str())
            .filter(|v| !v.is_empty())
            .map(str::to_string),
        certs: target.certs,
        cmd_timeout_secs: config.cmd_timeout_secs,
    })
}

/// 由 Sentinel 规格构造 `redis::sentinel::SentinelClient`（同步；不建立网络连接）。
fn build_sentinel_client(spec: &RedisSentinelSpec) -> redis::RedisResult<SentinelClient> {
    let mut builder = SentinelClientBuilder::new(
        spec.sentinel_addrs.clone(),
        spec.master_name.as_str(),
        SentinelServerType::Master,
    )?
    .set_client_to_redis_db(spec.data_db);
    if spec.data_tls {
        builder = builder.set_client_to_redis_tls_mode(redis::TlsMode::Secure);
    }
    if let Some(username) = spec.data_username.as_deref() {
        builder = builder.set_client_to_redis_username(username);
    }
    if let Some(password) = spec.data_password.as_deref() {
        builder = builder.set_client_to_redis_password(password);
    }
    if let Some(certs) = spec.certs.as_ref() {
        builder = builder.set_client_to_redis_certificates(certs.clone());
    }
    if spec.sentinels_tls {
        builder = builder.set_client_to_sentinel_tls_mode(redis::TlsMode::Secure);
        if let Some(username) = spec.sentinel_username.as_deref() {
            builder = builder.set_client_to_sentinel_username(username);
        }
        if let Some(password) = spec.sentinel_password.as_deref() {
            builder = builder.set_client_to_sentinel_password(password);
        }
        if let Some(certs) = spec.certs.as_ref() {
            builder = builder.set_client_to_sentinel_certificates(certs.clone());
        }
    }
    builder.build()
}

fn sentinel_timeout_error(stage: &'static str) -> redis::RedisError {
    redis::RedisError::from((redis::ErrorKind::Io, stage))
}

/// 通过 Sentinel 解析当前主节点 `Client`（带 `REDIS_CONN_TIMEOUT_SECS` 预算）。
async fn resolve_sentinel_master_client(
    spec: &RedisSentinelSpec,
) -> redis::RedisResult<redis::Client> {
    let mut sentinel = build_sentinel_client(spec)?;
    match tokio::time::timeout(
        Duration::from_secs(REDIS_CONN_TIMEOUT_SECS),
        sentinel.async_get_client(),
    )
    .await
    {
        Ok(result) => result,
        Err(_) => Err(sentinel_timeout_error("sentinel discovery timed out")),
    }
}

/// Redis Cluster 分片拓扑规格（b693）：同步构造 `ClusterClient`（不建连），
/// 另存每个种子节点的单端点 `Client` 仅用于 Pub/Sub（集群内经典发布订阅跨节点广播，
/// 订阅连接可落在任一节点，失败时按种子顺序切换）。
#[derive(Clone)]
struct RedisClusterSpec {
    client: ClusterClient,
    pubsub_clients: Vec<redis::Client>,
    data_tls: bool,
    cmd_timeout_secs: u64,
}

/// 由 `[redis]` + `[redis.tls]` + `[redis.cluster]` 构造集群拓扑规格（不建连）。
fn build_redis_cluster_spec(config: &RedisConfig) -> anyhow::Result<RedisClusterSpec> {
    if resolve_redis_topology(config)? != RedisTopology::Cluster {
        anyhow::bail!("[redis.cluster] 未启用");
    }
    crate::utils::tls::install_crypto_provider_once();
    config.cluster.validate_shape()?;
    let target = resolve_redis_target(config)?;
    let parsed = redis::Client::open(target.target_url.as_str()).map_err(|_| {
        anyhow::anyhow!("Redis 配置错误：REDIS_URL 无法解析（Cluster 模式用于认证/DB/TLS 方案）")
    })?;
    let data = parsed.get_connection_info().redis_settings().clone();
    if data.db() != 0 {
        anyhow::bail!(
            "[redis].url 的 DB 号在 Redis Cluster 模式下必须为 0（当前 {}；Redis Cluster 仅支持 DB 0）",
            data.db()
        );
    }
    let data = data.set_db(0);
    let mut initial_nodes = Vec::with_capacity(config.cluster.nodes.len());
    let mut pubsub_clients = Vec::with_capacity(config.cluster.nodes.len());
    let mut tls_flag: Option<bool> = None;
    for (idx, node) in config.cluster.nodes.iter().enumerate() {
        let node = node.trim();
        if node.is_empty() {
            anyhow::bail!("[redis.cluster].nodes[{idx}] 为空地址");
        }
        let parsed_node = redis::Client::open(node).map_err(|_| {
            anyhow::anyhow!(
                "[redis.cluster].nodes[{idx}] 地址非法（需 redis:// 或 rediss:// host:port）"
            )
        })?;
        let is_tls = match parsed_node.get_connection_info().addr() {
            ConnectionAddr::Tcp(host, port) => {
                initial_nodes.push(
                    parsed_node
                        .get_connection_info()
                        .clone()
                        .set_addr(ConnectionAddr::Tcp(host.clone(), *port))
                        .set_redis_settings(data.clone()),
                );
                false
            }
            ConnectionAddr::TcpTls {
                host,
                port,
                insecure,
                ..
            } => {
                if *insecure {
                    anyhow::bail!(
                        "[redis.cluster].nodes[{idx}] 使用了 #insecure 跳过证书校验；请改用 [redis.tls].ca_file 提供 CA"
                    );
                }
                initial_nodes.push(
                    parsed_node
                        .get_connection_info()
                        .clone()
                        .set_addr(ConnectionAddr::TcpTls {
                            host: host.clone(),
                            port: *port,
                            insecure: false,
                            tls_params: None,
                        })
                        .set_redis_settings(data.clone()),
                );
                true
            }
            _ => anyhow::bail!(
                "[redis.cluster].nodes[{idx}] 仅支持 TCP/rediss 地址（不支持 Unix socket）"
            ),
        };
        match tls_flag {
            Some(prev) if prev != is_tls => anyhow::bail!(
                "[redis.cluster].nodes 不能混用 redis:// 与 rediss://（节点必须同一 TLS 方案）"
            ),
            _ => tls_flag = Some(is_tls),
        }
        let info = initial_nodes[initial_nodes.len() - 1].clone();
        let client = match target.certs.as_ref() {
            Some(certs) => redis::Client::build_with_tls(info, certs.clone()),
            None => redis::Client::open(info),
        }
        .map_err(|_| anyhow::anyhow!("[redis.cluster].nodes[{idx}] 无法构造节点客户端"))?;
        pubsub_clients.push(client);
    }
    let nodes_tls = tls_flag.unwrap_or(false);
    if nodes_tls && !target.use_tls {
        anyhow::bail!(
            "[redis.cluster].nodes 使用 rediss:// 时数据连接也必须启用 TLS（REDIS_URL 用 rediss:// 或 [redis.tls].mode = \"verify_full\"）"
        );
    }
    let mut builder = ClusterClient::builder(initial_nodes)
        .connection_timeout(Duration::from_secs(REDIS_CONN_TIMEOUT_SECS))
        .response_timeout(Duration::from_secs(config.cmd_timeout_secs));
    if let Some(certs) = target.certs.clone() {
        builder = builder.certs(certs);
    }
    if target.use_tls {
        builder = builder.tls(redis::TlsMode::Secure);
    }
    let client = builder.build().map_err(|e| {
        tracing::error!(error = %e, "Redis Cluster 客户端构造失败");
        anyhow::anyhow!(
            "Redis Cluster 配置错误：请检查 [redis.cluster].nodes 与 [redis] 的协议/认证/TLS 口径一致"
        )
    })?;
    Ok(RedisClusterSpec {
        client,
        pubsub_clients,
        data_tls: target.use_tls,
        cmd_timeout_secs: config.cmd_timeout_secs,
    })
}

/// 建立集群连接（b693；建连/响应超时与应用配置同源）。
async fn open_cluster_connection(spec: &RedisClusterSpec) -> redis::RedisResult<ClusterConnection> {
    let cfg = redis::cluster::ClusterConfig::new()
        .set_connection_timeout(Duration::from_secs(REDIS_CONN_TIMEOUT_SECS))
        .set_response_timeout(Duration::from_secs(spec.cmd_timeout_secs));
    spec.client.get_async_connection_with_config(cfg).await
}

/// CLUSTER SLOTS 单条槽区间（b693）：主节点与副本端点。`host` 可能为主机名
/// （由服务端 `cluster-preferred-endpoint-type hostname` 决定）或 IP；redis-rs 的
/// 拓扑解析与 `ByAddress` 路由使用同一字符串，故这里原样保留。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ClusterSlotInfo {
    pub start: u16,
    pub end: u16,
    pub host: String,
    pub port: u16,
    pub replicas: Vec<(String, u16)>,
}

fn value_as_u16(value: &redis::Value) -> Option<u16> {
    match value {
        redis::Value::Int(i) => u16::try_from(*i).ok(),
        redis::Value::BulkString(bytes) => String::from_utf8_lossy(bytes).parse().ok(),
        _ => None,
    }
}

fn value_as_host_port(node: &redis::Value) -> Option<(String, u16)> {
    let redis::Value::Array(items) = node else {
        return None;
    };
    let host = match items.first()? {
        redis::Value::BulkString(bytes) => String::from_utf8_lossy(bytes).to_string(),
        redis::Value::SimpleString(s) => s.clone(),
        _ => return None,
    };
    let port = match items.get(1)? {
        redis::Value::Int(p) => u16::try_from(*p).ok()?,
        redis::Value::BulkString(bytes) => String::from_utf8_lossy(bytes).parse::<u16>().ok()?,
        _ => return None,
    };
    if host.is_empty() {
        return None;
    }
    Some((host, port))
}

/// 解析 `CLUSTER SLOTS` 响应为槽区间列表（b693）；节点形态为
/// `[host, port, id, metadata?]`，第 4 项起为副本节点（元数据数组端口不是数字，自动跳过）。
pub(crate) fn parse_cluster_slots(value: &redis::Value) -> Vec<ClusterSlotInfo> {
    let redis::Value::Array(entries) = value else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries {
        let redis::Value::Array(fields) = entry else {
            continue;
        };
        let Some(start) = fields.first().and_then(value_as_u16) else {
            continue;
        };
        let Some(end) = fields.get(1).and_then(value_as_u16) else {
            continue;
        };
        let Some((host, port)) = fields.get(2).and_then(value_as_host_port) else {
            continue;
        };
        let replicas = fields
            .iter()
            .skip(3)
            .filter_map(value_as_host_port)
            .collect();
        out.push(ClusterSlotInfo {
            start,
            end,
            host,
            port,
            replicas,
        });
    }
    out
}

/// 把 INFO 原始响应规范化为文本（b693）：单端点/Sentinel 为字符串；Cluster 下 redis-rs
/// 广播到所有主节点后返回 `Map<节点地址, INFO 文本>`，取地址字典序最小的主节点文本
/// （监控概览按单主节点展示，避免多节点拼接产生重复键）。
pub(crate) fn info_value_to_text(value: &redis::Value) -> Option<String> {
    match value {
        redis::Value::BulkString(bytes) => String::from_utf8(bytes.clone()).ok(),
        redis::Value::SimpleString(text) => Some(text.clone()),
        redis::Value::VerbatimString { text, .. } => Some(text.clone()),
        redis::Value::Map(entries) => entries
            .iter()
            .filter_map(|(k, v)| {
                let key = match k {
                    redis::Value::BulkString(b) => String::from_utf8_lossy(b).to_string(),
                    redis::Value::SimpleString(s) => s.clone(),
                    _ => String::new(),
                };
                info_value_to_text(v).map(|text| (key, text))
            })
            .min_by(|a, b| a.0.cmp(&b.0))
            .map(|(_, text)| text),
        _ => None,
    }
}

/// 对已解析出的主节点 `Client` 建立多路复用连接（response/connection 超时与应用配置同源）。
async fn open_multiplexed_to(
    client: &redis::Client,
    cmd_timeout_secs: u64,
) -> redis::RedisResult<redis::aio::MultiplexedConnection> {
    let cfg = AsyncConnectionConfig::new()
        .set_connection_timeout(Some(Duration::from_secs(REDIS_CONN_TIMEOUT_SECS)))
        .set_response_timeout(Some(Duration::from_secs(cmd_timeout_secs)));
    client
        .get_multiplexed_async_connection_with_config(&cfg)
        .await
}

/// Sentinel 动态连接状态（b692）：缓存当前主节点的 `MultiplexedConnection` 与代际号。
///
/// 为什么不用 `ConnectionManager`：它在连接断开后会以库内置退避重试**旧主节点**，
/// 而 Sentinel 故障切换后旧主节点永久不再成为主（可能已停止或降级为只读副本），
/// 持续重试只会把命令拖到外层超时；这里改由每次失败后向 Sentinel 重新解析主节点。
struct SentinelConnState {
    conn: redis::aio::MultiplexedConnection,
    generation: u64,
}

struct SentinelRuntime {
    spec: RedisSentinelSpec,
    state: tokio::sync::RwLock<SentinelConnState>,
    refresh_lock: tokio::sync::Mutex<()>,
}

impl SentinelRuntime {
    /// 单次命令尝试预算：比外层 `cmd_timeout` 少 500ms（下限 500ms），
    /// 保证旧主节点失联时外层超时之前还能完成一次「向 Sentinel 重新解析 + 重试」。
    fn attempt_timeout(&self) -> Duration {
        Duration::from_secs(self.spec.cmd_timeout_secs)
            .saturating_sub(Duration::from_millis(500))
            .max(Duration::from_millis(500))
    }

    async fn current(&self) -> (redis::aio::MultiplexedConnection, u64) {
        let guard = self.state.read().await;
        (guard.conn.clone(), guard.generation)
    }

    async fn connect_master(&self) -> redis::RedisResult<redis::aio::MultiplexedConnection> {
        let client = resolve_sentinel_master_client(&self.spec).await?;
        match tokio::time::timeout(
            Duration::from_secs(REDIS_CONN_TIMEOUT_SECS),
            open_multiplexed_to(&client, self.spec.cmd_timeout_secs),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(sentinel_timeout_error("sentinel master connect timed out")),
        }
    }

    /// 刷新主节点连接；并发失败时只有第一个进入者真的重连（代际号去重）。
    async fn refresh(
        &self,
        failed_generation: u64,
    ) -> redis::RedisResult<redis::aio::MultiplexedConnection> {
        let _guard = self.refresh_lock.lock().await;
        {
            let state = self.state.read().await;
            if state.generation != failed_generation {
                return Ok(state.conn.clone());
            }
        }
        let fresh = self.connect_master().await?;
        let mut state = self.state.write().await;
        state.conn = fresh.clone();
        state.generation = state.generation.wrapping_add(1);
        Ok(fresh)
    }

    async fn execute_command(&self, cmd: &redis::Cmd) -> redis::RedisResult<redis::Value> {
        let (mut conn, generation) = self.current().await;
        match tokio::time::timeout(self.attempt_timeout(), conn.req_packed_command(cmd)).await {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(err)) if sentinel_should_refresh(&err) => {
                self.retry_command(cmd, generation, Some(err)).await
            }
            Ok(Err(err)) => Err(err),
            Err(_) => self.retry_command(cmd, generation, None).await,
        }
    }

    async fn retry_command(
        &self,
        cmd: &redis::Cmd,
        failed_generation: u64,
        original: Option<redis::RedisError>,
    ) -> redis::RedisResult<redis::Value> {
        match self.refresh(failed_generation).await {
            Ok(mut fresh) => {
                match tokio::time::timeout(self.attempt_timeout(), fresh.req_packed_command(cmd))
                    .await
                {
                    Ok(result) => result,
                    Err(_) => Err(original
                        .unwrap_or_else(|| sentinel_timeout_error("sentinel retry timed out"))),
                }
            }
            Err(refresh_err) => {
                tracing::warn!(error = %refresh_err, "Redis Sentinel 主节点刷新失败");
                Err(original.unwrap_or(refresh_err))
            }
        }
    }

    async fn execute_pipeline(
        &self,
        pipeline: &redis::Pipeline,
        offset: usize,
        count: usize,
    ) -> redis::RedisResult<Vec<redis::Value>> {
        let (mut conn, generation) = self.current().await;
        match tokio::time::timeout(
            self.attempt_timeout(),
            conn.req_packed_commands(pipeline, offset, count),
        )
        .await
        {
            Ok(Ok(values)) => Ok(values),
            Ok(Err(err)) if sentinel_should_refresh(&err) => {
                self.retry_pipeline(pipeline, offset, count, generation, Some(err))
                    .await
            }
            Ok(Err(err)) => Err(err),
            Err(_) => {
                self.retry_pipeline(pipeline, offset, count, generation, None)
                    .await
            }
        }
    }

    async fn retry_pipeline(
        &self,
        pipeline: &redis::Pipeline,
        offset: usize,
        count: usize,
        failed_generation: u64,
        original: Option<redis::RedisError>,
    ) -> redis::RedisResult<Vec<redis::Value>> {
        match self.refresh(failed_generation).await {
            Ok(mut fresh) => {
                match tokio::time::timeout(
                    self.attempt_timeout(),
                    fresh.req_packed_commands(pipeline, offset, count),
                )
                .await
                {
                    Ok(result) => result,
                    Err(_) => Err(original
                        .unwrap_or_else(|| sentinel_timeout_error("sentinel retry timed out"))),
                }
            }
            Err(refresh_err) => {
                tracing::warn!(error = %refresh_err, "Redis Sentinel 主节点刷新失败");
                Err(original.unwrap_or(refresh_err))
            }
        }
    }
}

/// 哪些错误值得触发「重新向 Sentinel 解析主节点 + 重试一次」。
///
/// - 连接断开/IO/超时：旧主节点停止、网络切换或响应超时；
/// - `READONLY`：旧主节点已被 Sentinel 降级为只读副本（故障切换已完成但连接仍指向旧主）；
/// - `MASTERDOWN`/`LOADING`：主节点切换窗口的临时状态。
fn sentinel_should_refresh(err: &redis::RedisError) -> bool {
    if err.is_connection_dropped() || err.is_io_error() || err.is_timeout() {
        return true;
    }
    matches!(
        err.code().map(|c| c.to_ascii_uppercase()).as_deref(),
        Some("READONLY" | "MASTERDOWN" | "LOADING")
    )
}

/// 统一 Redis 连接句柄（b692）：直连 = 原 `ConnectionManager`；Sentinel = 动态主节点连接。
///
/// 对调用方实现 `redis::aio::ConnectionLike`，因此 `query_async` / `Pipeline` / `scan` /
/// 限流 Lua 等全部既有用法无需感知底层是单端点还是 Sentinel。
#[derive(Clone)]
pub struct RedisConnection {
    kind: RedisConnectionKind,
}

#[derive(Clone)]
enum RedisConnectionKind {
    Direct(ConnectionManager),
    Sentinel(std::sync::Arc<SentinelRuntime>),
    Cluster(ClusterConnection),
}

/// 只打印拓扑档位，不暴露连接地址/凭据（panic 归因与日志脱敏同口径）。
impl std::fmt::Debug for RedisConnectionKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Direct(_) => "Direct",
            Self::Sentinel(_) => "Sentinel",
            Self::Cluster(_) => "Cluster",
        })
    }
}

impl RedisConnection {
    fn direct(conn: ConnectionManager) -> Self {
        Self {
            kind: RedisConnectionKind::Direct(conn),
        }
    }

    fn sentinel(runtime: SentinelRuntime) -> Self {
        Self {
            kind: RedisConnectionKind::Sentinel(std::sync::Arc::new(runtime)),
        }
    }

    fn cluster(conn: ClusterConnection) -> Self {
        Self {
            kind: RedisConnectionKind::Cluster(conn),
        }
    }

    /// 是否为 Sentinel 动态主节点连接（MQ 发布器用于决定失败后是否刷新重试）。
    pub fn is_sentinel(&self) -> bool {
        matches!(self.kind, RedisConnectionKind::Sentinel(_))
    }

    /// 是否为 Redis Cluster 分片连接（b693：SCAN 扇出 / INFO 归一等按拓扑适配）。
    pub fn is_cluster(&self) -> bool {
        matches!(self.kind, RedisConnectionKind::Cluster(_))
    }

    /// Cluster 拓扑扫描（b693）：SCAN 只覆盖单个节点，这里先取 `CLUSTER SLOTS` 的全部
    /// 主节点，再按节点地址（`ByAddress` 路由）逐主节点游标扫描并汇总；非集群连接返回
    /// `None`，调用方继续走单端点 SCAN（行为不变）。
    pub(crate) async fn cluster_scan(
        &self,
        pattern: &str,
        max_results: Option<usize>,
    ) -> Option<redis::RedisResult<Vec<String>>> {
        let RedisConnectionKind::Cluster(_) = &self.kind else {
            return None;
        };
        Some(self.cluster_scan_inner(pattern, max_results).await)
    }

    async fn cluster_scan_inner(
        &self,
        pattern: &str,
        max_results: Option<usize>,
    ) -> redis::RedisResult<Vec<String>> {
        let cluster = match &self.kind {
            RedisConnectionKind::Cluster(cluster) => cluster,
            other => unreachable!("仅 Cluster 连接可扫描，实际: {other:?}"),
        };
        let mut conn = cluster.clone();
        let slots_raw: redis::Value = crate::utils::redis::cmd_timeout(
            redis::cmd("CLUSTER").arg("SLOTS").query_async(&mut conn),
        )
        .await?;
        let mut masters: Vec<(String, u16)> = Vec::new();
        for slot in parse_cluster_slots(&slots_raw) {
            let addr = (slot.host, slot.port);
            if !masters.contains(&addr) {
                masters.push(addr);
            }
        }
        if masters.is_empty() {
            return Err(redis::RedisError::from((
                redis::ErrorKind::ClusterConnectionNotFound,
                "CLUSTER SLOTS 未返回任何主节点",
            )));
        }
        let mut keys: Vec<String> = Vec::new();
        'masters: for (host, port) in masters {
            let mut cursor: u64 = 0;
            loop {
                let mut cmd = redis::cmd("SCAN");
                cmd.arg(cursor)
                    .arg("MATCH")
                    .arg(pattern)
                    .arg("COUNT")
                    .arg(100);
                let routing = RoutingInfo::SingleNode(SingleNodeRoutingInfo::ByAddress {
                    host: host.clone(),
                    port,
                });
                let value =
                    crate::utils::redis::cmd_timeout(conn.route_command(cmd, routing)).await?;
                let (next_cursor, batch): (u64, Vec<String>) =
                    redis::from_redis_value(value).map_err(redis::RedisError::from)?;
                keys.extend(batch);
                if let Some(max) = max_results
                    && keys.len() >= max
                {
                    tracing::warn!(
                        "scan_keys 达到上限 {}（pattern={}），提前停止扫描",
                        max,
                        pattern
                    );
                    keys.truncate(max);
                    break 'masters;
                }
                if next_cursor == 0 {
                    break;
                }
                cursor = next_cursor;
            }
        }
        Ok(keys)
    }
}

impl ConnectionLike for RedisConnection {
    fn req_packed_command<'a>(
        &'a mut self,
        cmd: &'a redis::Cmd,
    ) -> redis::RedisFuture<'a, redis::Value> {
        match &mut self.kind {
            RedisConnectionKind::Direct(manager) => manager.req_packed_command(cmd),
            RedisConnectionKind::Sentinel(runtime) => {
                let runtime = runtime.clone();
                Box::pin(async move { runtime.execute_command(cmd).await })
            }
            RedisConnectionKind::Cluster(conn) => {
                let mut conn = conn.clone();
                Box::pin(async move { conn.req_packed_command(cmd).await })
            }
        }
    }

    fn req_packed_commands<'a>(
        &'a mut self,
        pipeline: &'a redis::Pipeline,
        offset: usize,
        count: usize,
    ) -> redis::RedisFuture<'a, Vec<redis::Value>> {
        match &mut self.kind {
            RedisConnectionKind::Direct(manager) => {
                manager.req_packed_commands(pipeline, offset, count)
            }
            RedisConnectionKind::Sentinel(runtime) => {
                let runtime = runtime.clone();
                Box::pin(async move { runtime.execute_pipeline(pipeline, offset, count).await })
            }
            RedisConnectionKind::Cluster(conn) => {
                let conn = conn.clone();
                Box::pin(
                    async move { cluster_execute_pipeline(conn, pipeline, offset, count).await },
                )
            }
        }
    }

    fn get_db(&self) -> i64 {
        match &self.kind {
            RedisConnectionKind::Direct(manager) => ConnectionLike::get_db(manager),
            RedisConnectionKind::Sentinel(runtime) => runtime.spec.data_db,
            RedisConnectionKind::Cluster(_) => 0,
        }
    }
}

/// Cluster 管道执行（b693）：redis-rs 的集群管道要求所有命令同槽（跨槽直接 `CrossSlot`），
/// 而应用存在跨槽只读管道（`auth_gate_check` 的 blacklist/pwd_ver/sso:at 三键、`get_many`）。
/// 非事务管道按命令逐条经集群路由执行并保序汇总，语义等价于"逐个命令"；事务管道
/// （`MULTI/EXEC`）仍交给集群原生实现（跨槽事务在 Redis Cluster 本身不支持，显式报错）。
async fn cluster_execute_pipeline(
    mut conn: ClusterConnection,
    pipeline: &redis::Pipeline,
    offset: usize,
    count: usize,
) -> redis::RedisResult<Vec<redis::Value>> {
    if pipeline.is_transaction() || offset != 0 || count != pipeline.cmd_iter().count() {
        return conn.req_packed_commands(pipeline, offset, count).await;
    }
    let mut values = Vec::with_capacity(count);
    for cmd in pipeline.cmd_iter() {
        let mut single = conn.clone();
        values.push(single.req_packed_command(cmd).await?);
    }
    Ok(values)
}

/// Redis 客户端提供器（b692）：直连模式给固定 `Client`；Sentinel 模式每次调用向 Sentinel
/// 解析当前主节点（Pub/Sub 重连与 MQ 发布器刷新共用同一份 `[redis]`/`[redis.tls]`/
/// `[redis.sentinel]` 拓扑，避免任何旁路直连旧主节点）。
#[derive(Clone)]
pub struct RedisClientProvider {
    inner: std::sync::Arc<RedisClientProviderInner>,
}

#[derive(Clone)]
enum RedisClientProviderInner {
    Direct(Box<redis::Client>),
    Sentinel(std::sync::Arc<RedisSentinelSpec>),
    Cluster(std::sync::Arc<RedisClusterSpec>),
}

impl RedisClientProvider {
    /// 直接包装一个已构造的固定 `redis::Client`（用于测试注入口）。
    pub fn direct(client: redis::Client) -> Self {
        Self {
            inner: std::sync::Arc::new(RedisClientProviderInner::Direct(Box::new(client))),
        }
    }

    /// 从 `[redis]` + `[redis.tls]` + `[redis.sentinel]` / `[redis.cluster]` 构造提供器（同步、不建连）。
    pub fn from_config(config: &RedisConfig) -> anyhow::Result<Self> {
        crate::utils::tls::install_crypto_provider_once();
        let inner = match resolve_redis_topology(config)? {
            RedisTopology::Sentinel => RedisClientProviderInner::Sentinel(std::sync::Arc::new(
                build_redis_sentinel_spec(config)?,
            )),
            RedisTopology::Cluster => RedisClientProviderInner::Cluster(std::sync::Arc::new(
                build_redis_cluster_spec(config)?,
            )),
            RedisTopology::Direct => {
                RedisClientProviderInner::Direct(Box::new(build_redis_client(config)?))
            }
        };
        Ok(Self {
            inner: std::sync::Arc::new(inner),
        })
    }

    /// 是否通过 Sentinel 动态解析主节点。
    pub fn is_sentinel(&self) -> bool {
        matches!(self.inner.as_ref(), RedisClientProviderInner::Sentinel(_))
    }

    /// 是否为 Cluster 分片拓扑（b693）。
    pub fn is_cluster(&self) -> bool {
        matches!(self.inner.as_ref(), RedisClientProviderInner::Cluster(_))
    }

    /// 取得当前可用的 `redis::Client`（Direct 固定 / Sentinel 每次解析主节点）。
    /// Cluster 模式没有"单端点 Client"语义，fail-closed（必须走 `cluster_connection` / `pubsub`）。
    pub async fn client(&self) -> redis::RedisResult<redis::Client> {
        match self.inner.as_ref() {
            RedisClientProviderInner::Direct(client) => Ok(client.as_ref().clone()),
            RedisClientProviderInner::Sentinel(spec) => resolve_sentinel_master_client(spec).await,
            RedisClientProviderInner::Cluster(_) => Err(redis::RedisError::from((
                redis::ErrorKind::InvalidClientConfig,
                "Redis Cluster 模式不支持单端点 Client（请使用 cluster_connection / pubsub）",
            ))),
        }
    }

    /// 建立集群连接（b693；仅 Cluster 模式）。
    pub(crate) async fn cluster_connection(&self) -> redis::RedisResult<ClusterConnection> {
        match self.inner.as_ref() {
            RedisClientProviderInner::Cluster(spec) => open_cluster_connection(spec).await,
            _ => Err(redis::RedisError::from((
                redis::ErrorKind::InvalidClientConfig,
                "当前 Redis 拓扑不是 Cluster 模式",
            ))),
        }
    }

    /// 建立 Pub/Sub 专用连接（b692/b693）：Direct 固定客户端；Sentinel 每次解析当前主节点；
    /// Cluster 按种子节点顺序尝试（集群内经典 Pub/Sub 跨节点广播，订阅可落在任一节点）。
    pub async fn pubsub(&self) -> redis::RedisResult<redis::aio::PubSub> {
        match self.inner.as_ref() {
            RedisClientProviderInner::Direct(client) => client.get_async_pubsub().await,
            RedisClientProviderInner::Sentinel(spec) => {
                let client = resolve_sentinel_master_client(spec).await?;
                client.get_async_pubsub().await
            }
            RedisClientProviderInner::Cluster(spec) => {
                let mut last_err = None;
                for client in &spec.pubsub_clients {
                    match tokio::time::timeout(
                        Duration::from_secs(REDIS_CONN_TIMEOUT_SECS),
                        client.get_async_pubsub(),
                    )
                    .await
                    {
                        Ok(Ok(pubsub)) => return Ok(pubsub),
                        Ok(Err(err)) => last_err = Some(err),
                        Err(_) => {
                            last_err =
                                Some(sentinel_timeout_error("cluster pubsub connect timed out"))
                        }
                    }
                }
                Err(last_err.unwrap_or_else(|| {
                    redis::RedisError::from((
                        redis::ErrorKind::ClusterConnectionNotFound,
                        "Redis Cluster 没有可用的 Pub/Sub 订阅节点",
                    ))
                }))
            }
        }
    }
}

/// 校验 Redis 客户端配置（不建连）：按拓扑分发到对应规格构造校验
/// （直连 `build_redis_client` / `[redis.sentinel]` / `[redis.cluster]` 的形态与证书可读性）。
pub(crate) fn validate_redis_client_config(config: &RedisConfig) -> anyhow::Result<()> {
    match resolve_redis_topology(config)? {
        RedisTopology::Sentinel => build_redis_sentinel_spec(config).map(|_| ()),
        RedisTopology::Cluster => build_redis_cluster_spec(config).map(|_| ()),
        RedisTopology::Direct => build_redis_client(config).map(|_| ()),
    }
}

/// 构造与 `init_redis` 同源的 Redis 客户端提供器（b692：取代 initialize 里的
/// `build_redis_client` 直连调用，保证 Pub/Sub 订阅在 Sentinel 故障切换后也能解析新主节点）。
pub(crate) fn build_redis_client_provider(
    config: &RedisConfig,
) -> anyhow::Result<RedisClientProvider> {
    RedisClientProvider::from_config(config)
}

/// Sentinel 模式初始化（b692）：解析主节点 → 单次预检分类 → 建多路复用连接 → PING。
async fn init_redis_sentinel(config: &RedisConfig) -> anyhow::Result<RedisConnection> {
    crate::utils::tls::install_crypto_provider_once();
    let spec = build_redis_sentinel_spec(config)?;
    let client = match tokio::time::timeout(
        Duration::from_secs(REDIS_CONN_TIMEOUT_SECS),
        resolve_sentinel_master_client(&spec),
    )
    .await
    {
        Ok(Ok(client)) => client,
        Ok(Err(e)) => {
            return Err(fail_redis_init(
                "sentinel_discovery",
                classify_redis_error(&e),
                Some(&e.to_string()),
            ));
        }
        Err(_) => {
            return Err(fail_redis_init(
                "sentinel_discovery_timeout",
                RedisInitFailureKind::Timeout,
                None,
            ));
        }
    };
    if let Err((kind, raw)) = preflight_redis_connect(&client).await {
        return Err(fail_redis_init("preflight", kind, raw.as_deref()));
    }
    let mut conn = match tokio::time::timeout(
        Duration::from_secs(REDIS_CONN_TIMEOUT_SECS),
        open_multiplexed_to(&client, spec.cmd_timeout_secs),
    )
    .await
    {
        Ok(Ok(conn)) => conn,
        Ok(Err(e)) => {
            return Err(fail_redis_init(
                "sentinel_connect",
                classify_redis_error(&e),
                Some(&e.to_string()),
            ));
        }
        Err(_) => {
            return Err(fail_redis_init(
                "sentinel_connect_timeout",
                RedisInitFailureKind::Timeout,
                None,
            ));
        }
    };
    let pong: String = match tokio::time::timeout(
        Duration::from_secs(spec.cmd_timeout_secs),
        redis::cmd("PING").query_async::<String>(&mut conn),
    )
    .await
    {
        Ok(Ok(pong)) => pong,
        Ok(Err(e)) => {
            return Err(fail_redis_init(
                "ping",
                classify_redis_error(&e),
                Some(&e.to_string()),
            ));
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
        "Redis Sentinel 连接成功 (master={}, PING -> {}, cmd_timeout={}s)",
        spec.master_name,
        pong,
        spec.cmd_timeout_secs
    );
    Ok(RedisConnection::sentinel(SentinelRuntime {
        spec,
        state: tokio::sync::RwLock::new(SentinelConnState {
            conn,
            generation: 0,
        }),
        refresh_lock: tokio::sync::Mutex::new(()),
    }))
}

/// Cluster 模式初始化（b693）：按 `[redis.cluster].nodes` 建集群连接（拓扑发现 +
/// MOVED/ASK 重定向由 `ClusterConnection` 承担）→ PING 确认 → 返回统一 `RedisConnection`。
async fn init_redis_cluster(config: &RedisConfig) -> anyhow::Result<RedisConnection> {
    crate::utils::tls::install_crypto_provider_once();
    let spec = build_redis_cluster_spec(config)?;
    let mut conn = match tokio::time::timeout(
        Duration::from_secs(REDIS_CONN_TIMEOUT_SECS),
        open_cluster_connection(&spec),
    )
    .await
    {
        Ok(Ok(conn)) => conn,
        Ok(Err(e)) => {
            return Err(fail_redis_init(
                "cluster_connect",
                classify_redis_error(&e),
                Some(&e.to_string()),
            ));
        }
        Err(_) => {
            return Err(fail_redis_init(
                "cluster_connect_timeout",
                RedisInitFailureKind::Timeout,
                None,
            ));
        }
    };
    let pong: String = match tokio::time::timeout(
        Duration::from_secs(spec.cmd_timeout_secs),
        redis::cmd("PING").query_async::<String>(&mut conn),
    )
    .await
    {
        Ok(Ok(pong)) => pong,
        Ok(Err(e)) => {
            return Err(fail_redis_init(
                "ping",
                classify_redis_error(&e),
                Some(&e.to_string()),
            ));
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
        "Redis Cluster 连接成功 (seed_nodes={}, tls={}, PING -> {}, cmd_timeout={}s)",
        spec.pubsub_clients.len(),
        spec.data_tls,
        pong,
        spec.cmd_timeout_secs
    );
    Ok(RedisConnection::cluster(conn))
}

/// 初始化 Redis 连接（b692/b693：返回统一 `RedisConnection`，支持单端点 / Sentinel / Cluster）
///
/// 安全：连接失败时详情写 tracing 日志，对外返回通用分类文案，
/// 避免连接串（可能含密码）经 anyhow 传播到 stderr。
///
/// R8-CONC-013：命令级超时通过 `tokio::time::timeout(REDIS_CMD_TIMEOUT_SECS, ...)` 包裹
/// `query_async` 调用实现（见 auth_middleware / dict_service 等调用点）。
pub async fn init_redis(config: &RedisConfig) -> anyhow::Result<RedisConnection> {
    match resolve_redis_topology(config)? {
        RedisTopology::Sentinel => return init_redis_sentinel(config).await,
        RedisTopology::Cluster => return init_redis_cluster(config).await,
        RedisTopology::Direct => {}
    }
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

    Ok(RedisConnection::direct(conn))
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
            sentinel: Default::default(),
            cluster: Default::default(),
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

    fn sentinel_test_config(
        url: &str,
        master_name: &str,
        nodes: &[&str],
        tls_mode: &str,
        ca_file: &str,
    ) -> RedisConfig {
        RedisConfig {
            url: url.to_string(),
            cmd_timeout_secs: 3,
            tls: crate::config::settings::InfraTlsConfig {
                mode: tls_mode.to_string(),
                ca_file: ca_file.to_string(),
                client_cert_file: String::new(),
                client_key_file: String::new(),
            },
            sentinel: crate::config::settings::RedisSentinelConfig {
                master_name: master_name.to_string(),
                nodes: nodes.iter().map(|n| n.to_string()).collect(),
                username: String::new(),
                password: String::new(),
            },
            cluster: Default::default(),
        }
    }

    /// b692：Sentinel 配置形态校验必须 fail-closed——半截配置/混用明文与 TLS/缺数据 TLS 均拒绝。
    #[test]
    fn redis_sentinel_config_shape_validation_rejects_partial_and_mixed_modes() {
        let partial_master = sentinel_test_config(
            "redis://:pass@127.0.0.1:6379/0",
            "stepby-master",
            &[],
            "url",
            "",
        );
        let err = validate_redis_client_config(&partial_master)
            .expect_err("master_name 单独配置必须拒绝");
        assert!(err.to_string().contains("nodes 为空"), "{err}");

        let partial_nodes = sentinel_test_config(
            "redis://:pass@127.0.0.1:6379/0",
            "",
            &["redis://127.0.0.1:26379"],
            "url",
            "",
        );
        let err = validate_redis_client_config(&partial_nodes).expect_err("nodes 单独配置必须拒绝");
        assert!(err.to_string().contains("master_name 为空"), "{err}");

        let mixed = sentinel_test_config(
            "redis://:pass@127.0.0.1:6379/0",
            "stepby-master",
            &["redis://127.0.0.1:26379", "rediss://127.0.0.1:26380"],
            "verify_full",
            "",
        );
        let err = validate_redis_client_config(&mixed).expect_err("混用协议必须拒绝");
        assert!(err.to_string().contains("不能混用"), "{err}");

        let tls_sentinel_plain_data = sentinel_test_config(
            "redis://:pass@127.0.0.1:6379/0",
            "stepby-master",
            &["rediss://127.0.0.1:26379"],
            "url",
            "",
        );
        let err = validate_redis_client_config(&tls_sentinel_plain_data)
            .expect_err("Sentinel TLS 而数据明文必须拒绝");
        assert!(err.to_string().contains("数据连接也必须启用 TLS"), "{err}");

        let valid = sentinel_test_config(
            "redis://:pass@127.0.0.1:6379/2",
            " stepby-master ",
            &["rediss://sentinel-a:26379", "rediss://sentinel-b:26379"],
            "verify_full",
            "",
        );
        let spec = build_redis_sentinel_spec(&valid).expect("合法 Sentinel 配置应通过");
        assert_eq!(spec.master_name, "stepby-master");
        assert_eq!(spec.sentinel_addrs.len(), 2);
        assert!(spec.sentinels_tls);
        assert!(spec.data_tls);
        assert_eq!(spec.data_db, 2);
        assert_eq!(spec.data_password.as_deref(), Some("pass"));
        assert!(spec.certs.is_none());

        // Sentinel 模式下不得绕过 Sentinel 直接造单端点客户端（防止旁路旧主节点）。
        let err = build_redis_client(&valid).expect_err("Sentinel 配置不得直连构造");
        assert!(
            err.to_string().contains("Sentinel 模式不能直接构造"),
            "{err}"
        );
    }

    /// b692：Sentinel 发现失败必须归类到稳定诊断码；需刷新判据只对连接/只读类错误放行。
    #[test]
    fn redis_sentinel_error_classification_and_refresh_predicate() {
        let not_found = redis::RedisError::from((
            redis::ErrorKind::MasterNameNotFoundBySentinel,
            "master not found",
        ));
        assert_eq!(
            classify_redis_error(&not_found),
            RedisInitFailureKind::SentinelDiscoveryFailed
        );

        let readonly = redis::RedisError::from((
            redis::ErrorKind::Server(redis::ServerErrorKind::ReadOnly),
            "READONLY You can't write against a read only replica.",
        ));
        assert_eq!(readonly.code(), Some("READONLY"));
        assert!(sentinel_should_refresh(&readonly));

        let io = redis::RedisError::from(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "connection reset",
        ));
        assert!(sentinel_should_refresh(&io));

        let wrong_type = redis::RedisError::from((
            redis::ErrorKind::Server(redis::ServerErrorKind::ResponseError),
            "WRONGTYPE Operation against a key holding the wrong kind of value",
        ));
        assert!(!sentinel_should_refresh(&wrong_type));
    }

    /// b692：真实 Redis Sentinel TLS 故障切换回归（`#[ignore]`，由
    /// `scripts/redis_sentinel_it_ci.sh` 拉起 1 主 1 从 2 哨兵真实容器驱动）。
    ///
    /// 环境变量（测试编排注入，不写入仓库）：
    /// - `STEPBY_REDIS_SENTINEL_IT_URL`：数据连接串（含认证/DB，Sentinel 模式下 host:port 不参与选址）；
    /// - `STEPBY_REDIS_SENTINEL_IT_MASTER_NAME`：Sentinel 服务名；
    /// - `STEPBY_REDIS_SENTINEL_IT_NODES`：逗号分隔的 Sentinel 地址（`rediss://host:port`）；
    /// - `STEPBY_REDIS_SENTINEL_IT_CA_FILE`：CA PEM 路径；
    /// - `STEPBY_REDIS_SENTINEL_IT_EXPECT`：`ok`（默认：触发真实 FAILOVER 并验证既有连接透明恢复）
    ///   或 `reject`（必须 fail-closed 且错误包含 `_EXPECT_REASON`，可选 `_EXPECT_MAX_MS`）。
    #[tokio::test]
    #[ignore = "需要真实 Redis Sentinel TLS 集群（见 docs/optimization/admin-console-audit-2026-12-18-b692.md）"]
    async fn redis_sentinel_it_real_failover() {
        let env_or_empty = |name: &str| std::env::var(name).unwrap_or_default();
        let url = env_or_empty("STEPBY_REDIS_SENTINEL_IT_URL");
        let master_name = env_or_empty("STEPBY_REDIS_SENTINEL_IT_MASTER_NAME");
        let nodes_raw = env_or_empty("STEPBY_REDIS_SENTINEL_IT_NODES");
        let nodes: Vec<String> = nodes_raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        assert!(
            !url.is_empty() && !master_name.is_empty() && !nodes.is_empty(),
            "需设置 STEPBY_REDIS_SENTINEL_IT_URL / _MASTER_NAME / _NODES"
        );
        let cfg = sentinel_test_config_fields(
            url,
            master_name,
            nodes,
            env_or_empty("STEPBY_REDIS_SENTINEL_IT_CA_FILE"),
        );
        let expect =
            std::env::var("STEPBY_REDIS_SENTINEL_IT_EXPECT").unwrap_or_else(|_| "ok".to_string());

        if expect == "reject" {
            let started = std::time::Instant::now();
            let result = tokio::time::timeout(Duration::from_secs(8), init_redis(&cfg)).await;
            let elapsed_ms = started.elapsed().as_millis();
            let msg = match result {
                Ok(Err(e)) => e.to_string(),
                Ok(Ok(_)) => panic!("EXPECT=reject 时必须 fail-closed 返回 Err，实际连接成功"),
                Err(_) => panic!("EXPECT=reject 时必须在 8s 外层预算内返回 Err，实际超时"),
            };
            if let Ok(expected) = std::env::var("STEPBY_REDIS_SENTINEL_IT_EXPECT_REASON") {
                let expected = expected.trim();
                assert!(
                    expected.is_empty() || msg.contains(expected),
                    "EXPECT=reject 错误分类不符：期望包含 `{expected}`，实际 `{msg}`"
                );
            }
            if let Some(max_ms) = std::env::var("STEPBY_REDIS_SENTINEL_IT_EXPECT_MAX_MS")
                .ok()
                .and_then(|v| v.trim().parse::<u128>().ok())
            {
                assert!(
                    elapsed_ms <= max_ms,
                    "EXPECT=reject 要求 fail-fast <= {max_ms}ms，实际 {elapsed_ms}ms（msg=`{msg}`）"
                );
            }
            eprintln!("SENTINEL REJECT verified: {msg} ({elapsed_ms}ms)");
            return;
        }

        let mut conn = init_redis(&cfg)
            .await
            .expect("Sentinel TLS 初始化（发现主节点 + 预检 + PING）必须成功");
        let pong: String = redis::cmd("PING")
            .query_async(&mut conn)
            .await
            .expect("PING 必须成功");
        assert_eq!(pong, "PONG");
        let key_before = format!("stepby:b692:sentinel:{}:before", std::process::id());
        let _: () = redis::cmd("SET")
            .arg(&key_before)
            .arg("before")
            .query_async(&mut conn)
            .await
            .expect("故障切换前 SET 必须成功");

        // 直接连 Sentinel 节点（TLS + CA），读取当前主节点并触发真实 FAILOVER。
        let ca_bytes = std::fs::read(cfg.tls.ca_file.trim()).expect("必须能读取 Sentinel CA 文件");
        let sentinel_client = redis::Client::build_with_tls(
            cfg.sentinel.nodes[0].as_str(),
            TlsCertificates {
                client_tls: None,
                root_cert: Some(ca_bytes),
            },
        )
        .expect("构造 Sentinel TLS 客户端必须成功");
        let mut sentinel_conn = tokio::time::timeout(
            Duration::from_secs(5),
            sentinel_client.get_multiplexed_async_connection(),
        )
        .await
        .expect("Sentinel 建连不得超时")
        .expect("Sentinel TLS 建连必须成功");
        let addr_before: (String, String) = redis::cmd("SENTINEL")
            .arg("get-master-addr-by-name")
            .arg(&cfg.sentinel.master_name)
            .query_async(&mut sentinel_conn)
            .await
            .expect("读取当前主节点地址必须成功");
        let old_port: u16 = addr_before.1.parse().expect("主节点端口必须是合法 u16");

        let _: () = tokio::time::timeout(
            Duration::from_secs(5),
            redis::cmd("SENTINEL")
                .arg("FAILOVER")
                .arg(&cfg.sentinel.master_name)
                .query_async::<()>(&mut sentinel_conn),
        )
        .await
        .expect("SENTINEL FAILOVER 不得超时")
        .expect("SENTINEL FAILOVER 必须被接受");

        let mut new_port: Option<u16> = None;
        for _ in 0..160 {
            let addr: redis::RedisResult<(String, String)> = redis::cmd("SENTINEL")
                .arg("get-master-addr-by-name")
                .arg(&cfg.sentinel.master_name)
                .query_async(&mut sentinel_conn)
                .await;
            if let Ok((_host, port_raw)) = addr
                && let Ok(port) = port_raw.parse::<u16>()
                && port != old_port
            {
                new_port = Some(port);
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        let new_port = new_port.expect("Sentinel 必须在 40s 内宣布新的主节点");
        assert_ne!(new_port, old_port);

        // 等旧主节点被 Sentinel 降级并出现在 replicas 列表（replica-announce-port == old_port），
        // 确保随后对既有连接写入确实命中旧主的 READONLY 响应，而不是仍写旧主。
        let old_port_str = old_port.to_string();
        let mut demoted = false;
        for _ in 0..160 {
            let replicas: redis::RedisResult<Vec<std::collections::HashMap<String, String>>> =
                redis::cmd("SENTINEL")
                    .arg("replicas")
                    .arg(&cfg.sentinel.master_name)
                    .query_async(&mut sentinel_conn)
                    .await;
            if let Ok(list) = replicas
                && list
                    .iter()
                    .any(|r| r.get("port").is_some_and(|p| p == &old_port_str))
            {
                demoted = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        assert!(
            demoted,
            "旧主节点必须在 40s 内降级为副本并出现在 Sentinel replicas 列表"
        );

        // 关键断言：持有旧主连接的既有 `RedisConnection` 不重建，写入旧主得到 READONLY 后
        // 必须自动向 Sentinel 重新解析新主节点并重试成功（对调用方完全透明）。
        let key_after = format!("stepby:b692:sentinel:{}:after", std::process::id());
        let set_after: redis::RedisResult<()> = tokio::time::timeout(
            Duration::from_secs(6),
            redis::cmd("SET")
                .arg(&key_after)
                .arg("after")
                .query_async::<()>(&mut conn),
        )
        .await
        .expect("故障切换后既有连接 SET 不得超外层预算");
        set_after.expect("故障切换后既有连接必须自动刷新主节点并写入成功");
        let got_after: String = redis::cmd("GET")
            .arg(&key_after)
            .query_async(&mut conn)
            .await
            .expect("故障切换后 GET 必须成功");
        assert_eq!(got_after, "after");

        let role: Vec<redis::Value> = redis::cmd("ROLE")
            .query_async(&mut conn)
            .await
            .expect("故障切换后 ROLE 必须成功");
        match role.first() {
            Some(redis::Value::SimpleString(s)) => assert_eq!(s, "master"),
            Some(redis::Value::BulkString(bytes)) => {
                assert_eq!(String::from_utf8_lossy(bytes), "master")
            }
            other => panic!("ROLE 首元素应为 master，实际 {other:?}"),
        }

        let _: redis::RedisResult<i64> = redis::cmd("DEL")
            .arg(&key_before)
            .arg(&key_after)
            .query_async(&mut conn)
            .await;
        eprintln!(
            "SENTINEL FAILOVER verified: old_port={old_port} new_port={new_port} keys_after_failover=ok"
        );
    }

    /// 测试专用构造函数（允许任意 Vec<String> Sentinel 节点与 CA 路径）。
    fn sentinel_test_config_fields(
        url: String,
        master_name: String,
        nodes: Vec<String>,
        ca_file: String,
    ) -> RedisConfig {
        RedisConfig {
            url,
            cmd_timeout_secs: 3,
            tls: crate::config::settings::InfraTlsConfig {
                mode: "verify_full".to_string(),
                ca_file,
                client_cert_file: String::new(),
                client_key_file: String::new(),
            },
            sentinel: crate::config::settings::RedisSentinelConfig {
                master_name,
                nodes,
                username: String::new(),
                password: String::new(),
            },
            cluster: Default::default(),
        }
    }

    fn cluster_test_config(
        url: &str,
        nodes: &[&str],
        tls_mode: &str,
        ca_file: &str,
    ) -> RedisConfig {
        RedisConfig {
            url: url.to_string(),
            cmd_timeout_secs: 3,
            tls: crate::config::settings::InfraTlsConfig {
                mode: tls_mode.to_string(),
                ca_file: ca_file.to_string(),
                client_cert_file: String::new(),
                client_key_file: String::new(),
            },
            sentinel: Default::default(),
            cluster: crate::config::settings::RedisClusterConfig {
                nodes: nodes.iter().map(|n| n.to_string()).collect(),
            },
        }
    }

    /// b693：Cluster 配置形态校验必须 fail-closed——空节点/混用协议/节点 TLS 而数据明文/
    /// 非 0 DB/`#insecure`/与 Sentinel 互斥/禁止单端点旁路；合法配置通过且为 db=0/TLS 形态。
    #[test]
    fn redis_cluster_config_shape_validation_rejects_partial_and_mixed_modes() {
        let empty_entry = cluster_test_config(
            "redis://:pass@127.0.0.1:6379/0",
            &["", "redis://127.0.0.1:7001"],
            "url",
            "",
        );
        let err = validate_redis_client_config(&empty_entry).expect_err("空节点地址必须拒绝");
        assert!(err.to_string().contains("为空地址"), "{err}");

        let mixed = cluster_test_config(
            "redis://:pass@127.0.0.1:6379/0",
            &["redis://127.0.0.1:7000", "rediss://127.0.0.1:7001"],
            "verify_full",
            "",
        );
        let err = validate_redis_client_config(&mixed).expect_err("混用协议必须拒绝");
        assert!(err.to_string().contains("不能混用"), "{err}");

        let tls_nodes_plain_data = cluster_test_config(
            "redis://:pass@127.0.0.1:6379/0",
            &["rediss://127.0.0.1:7000", "rediss://127.0.0.1:7001"],
            "url",
            "",
        );
        let err = validate_redis_client_config(&tls_nodes_plain_data)
            .expect_err("节点 TLS 而数据明文必须拒绝");
        assert!(err.to_string().contains("数据连接也必须启用 TLS"), "{err}");

        let non_zero_db = cluster_test_config(
            "redis://:pass@127.0.0.1:6379/2",
            &["redis://127.0.0.1:7000"],
            "url",
            "",
        );
        let err = validate_redis_client_config(&non_zero_db).expect_err("非 0 DB 必须拒绝");
        assert!(err.to_string().contains("必须为 0"), "{err}");

        let insecure = cluster_test_config(
            "rediss://:pass@127.0.0.1:6379/0",
            &["rediss://127.0.0.1:7000#insecure"],
            "verify_full",
            "",
        );
        let err = validate_redis_client_config(&insecure).expect_err("#insecure 必须拒绝");
        assert!(
            err.to_string().to_ascii_lowercase().contains("insecure"),
            "{err}"
        );

        let sentinel_and_cluster = RedisConfig {
            url: "rediss://:pass@127.0.0.1:6379/0".to_string(),
            cmd_timeout_secs: 3,
            tls: crate::config::settings::InfraTlsConfig {
                mode: "verify_full".to_string(),
                ca_file: String::new(),
                client_cert_file: String::new(),
                client_key_file: String::new(),
            },
            sentinel: crate::config::settings::RedisSentinelConfig {
                master_name: "m".to_string(),
                nodes: vec!["rediss://127.0.0.1:26379".to_string()],
                username: String::new(),
                password: String::new(),
            },
            cluster: crate::config::settings::RedisClusterConfig {
                nodes: vec!["rediss://127.0.0.1:7000".to_string()],
            },
        };
        let err = validate_redis_client_config(&sentinel_and_cluster)
            .expect_err("Sentinel 与 Cluster 同时启用必须拒绝");
        assert!(err.to_string().contains("不能同时启用"), "{err}");

        let valid = cluster_test_config(
            "rediss://:pass@127.0.0.1:6379/0",
            &["rediss://cluster-a:7000", "rediss://cluster-b:7001"],
            "verify_full",
            "",
        );
        let spec = build_redis_cluster_spec(&valid).expect("合法 Cluster 配置应通过");
        assert_eq!(spec.pubsub_clients.len(), 2);
        assert!(spec.data_tls);
        assert_eq!(spec.cmd_timeout_secs, 3);

        let err = build_redis_client(&valid).expect_err("Cluster 配置不得直连构造");
        assert!(
            err.to_string().contains("Cluster 模式不能直接构造"),
            "{err}"
        );

        let provider = RedisClientProvider::from_config(&valid).expect("provider 构造必须成功");
        assert!(provider.is_cluster());
        assert!(!provider.is_sentinel());
    }

    /// b693：Cluster 错误分类、CLUSTER SLOTS 解析与 INFO 多主响应规范化。
    #[test]
    fn redis_cluster_error_classification_and_info_normalization() {
        let not_found = redis::RedisError::from((
            redis::ErrorKind::ClusterConnectionNotFound,
            "No connections found",
        ));
        assert_eq!(
            classify_redis_error(&not_found),
            RedisInitFailureKind::ClusterDiscoveryFailed
        );
        let cluster_down = redis::RedisError::from((
            redis::ErrorKind::Server(redis::ServerErrorKind::ClusterDown),
            "CLUSTERDOWN The cluster is down",
        ));
        assert_eq!(
            classify_redis_error(&cluster_down),
            RedisInitFailureKind::ClusterDiscoveryFailed
        );
        assert_eq!(
            classify_error_text("CLUSTERDOWN Hash slot not served"),
            Some(RedisInitFailureKind::ClusterDiscoveryFailed)
        );
        // b693：Cluster 全部种子建连失败时 redis-rs 聚合为 General(Io) + detail 文案，
        // 错口令/端口拒绝必须仍按内层语义归类，而不是退化成通用 connection_failed。
        let aggregated_auth = redis::RedisError::from((
            redis::ErrorKind::Io,
            "Failed to create initial connections",
            "Password authentication failed - AuthenticationFailed".to_string(),
        ));
        assert_eq!(
            classify_redis_error(&aggregated_auth),
            RedisInitFailureKind::AuthFailed
        );
        let aggregated_refused = redis::RedisError::from((
            redis::ErrorKind::Io,
            "Failed to create initial connections",
            "Connection refused (os error 10061)".to_string(),
        ));
        assert_eq!(
            classify_redis_error(&aggregated_refused),
            RedisInitFailureKind::ConnectionRefused
        );

        let bulk = redis::Value::BulkString(b"# Server\r\nredis_version:7.4.9\r\n".to_vec());
        assert!(info_value_to_text(&bulk).unwrap().contains("redis_version"));
        let map = redis::Value::Map(vec![
            (
                redis::Value::BulkString(b"10.0.0.2:6379".to_vec()),
                redis::Value::BulkString(b"node-b".to_vec()),
            ),
            (
                redis::Value::BulkString(b"10.0.0.1:6379".to_vec()),
                redis::Value::BulkString(b"node-a".to_vec()),
            ),
        ]);
        assert_eq!(info_value_to_text(&map).as_deref(), Some("node-a"));
        assert!(info_value_to_text(&redis::Value::Nil).is_none());

        let slots = redis::Value::Array(vec![
            redis::Value::Array(vec![
                redis::Value::Int(0),
                redis::Value::Int(5460),
                redis::Value::Array(vec![
                    redis::Value::BulkString(b"master-a".to_vec()),
                    redis::Value::Int(7000),
                    redis::Value::BulkString(b"id-a".to_vec()),
                    redis::Value::Array(vec![
                        redis::Value::BulkString(b"ip".to_vec()),
                        redis::Value::BulkString(b"10.0.0.1".to_vec()),
                    ]),
                ]),
                redis::Value::Array(vec![
                    redis::Value::BulkString(b"replica-a".to_vec()),
                    redis::Value::Int(7001),
                    redis::Value::BulkString(b"id-r".to_vec()),
                ]),
            ]),
            redis::Value::Array(vec![
                redis::Value::Int(5461),
                redis::Value::Int(10922),
                redis::Value::Array(vec![
                    redis::Value::BulkString(b"master-b".to_vec()),
                    redis::Value::Int(7002),
                    redis::Value::BulkString(b"id-b".to_vec()),
                ]),
            ]),
        ]);
        let parsed = parse_cluster_slots(&slots);
        assert_eq!(parsed.len(), 2);
        assert_eq!((parsed[0].start, parsed[0].end), (0, 5460));
        assert_eq!(
            (parsed[0].host.as_str(), parsed[0].port),
            ("master-a", 7000)
        );
        assert_eq!(parsed[0].replicas, vec![("replica-a".to_string(), 7001)]);
        assert_eq!(
            (parsed[1].host.as_str(), parsed[1].port),
            ("master-b", 7002)
        );
        assert!(parsed[1].replicas.is_empty());
    }

    /// b693：真实 Redis Cluster TLS 分片拓扑回归（`#[ignore]`，由
    /// `scripts/redis_cluster_it_ci.sh` 拉起 3 主 3 从真实容器驱动）。
    ///
    /// 环境变量（测试编排注入，不写入仓库）：
    /// - `STEPBY_REDIS_CLUSTER_IT_URL`：数据连接串（含认证/DB，Cluster 模式下 host:port 不参与选址）；
    /// - `STEPBY_REDIS_CLUSTER_IT_NODES`：逗号分隔的种子节点地址（`rediss://host:port`）；
    /// - `STEPBY_REDIS_CLUSTER_IT_CA_FILE`：CA PEM 路径；
    /// - `STEPBY_REDIS_CLUSTER_IT_EXPECT`：`ok`（默认：分片路由/跨槽/管道/脚本/SCAN/PubSub/INFO/FAILOVER）
    ///   或 `reject`（必须 fail-closed 且错误包含 `_EXPECT_REASON`，可选 `_EXPECT_MAX_MS`）。
    #[tokio::test]
    #[ignore = "需要真实 Redis Cluster TLS 集群（见 docs/optimization/admin-console-audit-2026-12-18-b693.md）"]
    async fn redis_cluster_it_real_sharded_ops() {
        use futures::StreamExt;
        let env_or_empty = |name: &str| std::env::var(name).unwrap_or_default();
        let url = env_or_empty("STEPBY_REDIS_CLUSTER_IT_URL");
        let nodes_raw = env_or_empty("STEPBY_REDIS_CLUSTER_IT_NODES");
        let ca_file = env_or_empty("STEPBY_REDIS_CLUSTER_IT_CA_FILE");
        let expect =
            std::env::var("STEPBY_REDIS_CLUSTER_IT_EXPECT").unwrap_or_else(|_| "ok".to_string());
        let expect_reason = env_or_empty("STEPBY_REDIS_CLUSTER_IT_EXPECT_REASON");
        let expect_max_ms: u128 = env_or_empty("STEPBY_REDIS_CLUSTER_IT_EXPECT_MAX_MS")
            .parse()
            .unwrap_or(0);
        let nodes: Vec<String> = nodes_raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        let cfg = RedisConfig {
            url,
            cmd_timeout_secs: 3,
            tls: crate::config::settings::InfraTlsConfig {
                mode: "verify_full".to_string(),
                ca_file,
                client_cert_file: String::new(),
                client_key_file: String::new(),
            },
            sentinel: Default::default(),
            cluster: crate::config::settings::RedisClusterConfig { nodes },
        };

        let started = std::time::Instant::now();
        let conn = match tokio::time::timeout(Duration::from_secs(10), init_redis(&cfg)).await {
            Ok(Ok(conn)) => conn,
            Ok(Err(e)) => {
                let msg = e.to_string();
                if expect == "reject" {
                    let elapsed = started.elapsed().as_millis();
                    assert!(
                        msg.contains(&expect_reason),
                        "错误缺少期望诊断码 {expect_reason}：{msg}"
                    );
                    if expect_max_ms > 0 {
                        assert!(
                            elapsed <= expect_max_ms,
                            "fail-fast 超时：{elapsed}ms > {expect_max_ms}ms"
                        );
                    }
                    println!("CLUSTER REJECT verified: {msg} ({elapsed}ms)");
                    return;
                }
                panic!("init_redis(cluster) 失败: {msg}");
            }
            Err(_) => panic!("init_redis(cluster) 超过 10s 未返回"),
        };
        assert_ne!(expect, "reject", "期望拒绝但成功建立了 Cluster 连接");
        assert!(conn.is_cluster(), "连接必须为 Cluster 形态");

        let mut conn = conn;
        let pong: String =
            crate::utils::redis::cmd_timeout(redis::cmd("PING").query_async(&mut conn))
                .await
                .expect("Cluster PING 必须成功");
        assert_eq!(pong, "PONG");

        // 1) 取 CLUSTER SLOTS：按槽区间找出 3 个不同主节点上的键（无哈希标签 ⇒ 不同槽）。
        let slots_raw: redis::Value = crate::utils::redis::cmd_timeout(
            redis::cmd("CLUSTER").arg("SLOTS").query_async(&mut conn),
        )
        .await
        .expect("CLUSTER SLOTS 必须成功");
        let mut slots = parse_cluster_slots(&slots_raw);
        // b694：拓扑收敛等待。脚本/集群侧已等副本复制链路 up，但 gossip 传播到
        // 客户端实际读取的 CLUSTER SLOTS 视图可能略滞后（Linux CI 0.15s 竞态实证：
        // 某分片 replicas 暂为空）。这里做有界等待（30s），避免把传播延迟当成拓扑缺失。
        for attempt in 0..60 {
            if slots.len() >= 3 && slots.iter().all(|s| !s.replicas.is_empty()) {
                break;
            }
            if attempt == 59 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
            let refreshed: redis::Value = crate::utils::redis::cmd_timeout(
                redis::cmd("CLUSTER").arg("SLOTS").query_async(&mut conn),
            )
            .await
            .expect("CLUSTER SLOTS 必须成功");
            slots = parse_cluster_slots(&refreshed);
        }
        assert!(
            slots.len() >= 3,
            "至少应有 3 段槽区间，实际 {}",
            slots.len()
        );
        assert!(
            slots.iter().all(|s| !s.replicas.is_empty()),
            "每个主分片都应暴露至少一个副本（30s 内未收敛）：{:?}",
            slots
                .iter()
                .map(|s| (s.port, s.replicas.len()))
                .collect::<Vec<_>>()
        );

        let mut picked: Vec<(String, ClusterSlotInfo)> = Vec::new();
        'pick: for i in 0..256u32 {
            let key = format!("stepby-cluster-it:key:{i}");
            let slot: i64 = crate::utils::redis::cmd_timeout(
                redis::cmd("CLUSTER")
                    .arg("KEYSLOT")
                    .arg(&key)
                    .query_async(&mut conn),
            )
            .await
            .expect("CLUSTER KEYSLOT 必须成功");
            let slot = slot as u16;
            let Some(info) = slots.iter().find(|s| slot >= s.start && slot <= s.end) else {
                continue;
            };
            if picked.iter().all(|(_, p)| p.port != info.port) {
                picked.push((key, info.clone()));
            }
            if picked.len() == 3 {
                break 'pick;
            }
        }
        assert_eq!(picked.len(), 3, "必须找到落在 3 个不同主节点上的键");
        let keys: Vec<String> = picked.iter().map(|(k, _)| k.clone()).collect();

        // 2) 按槽路由 SET/GET（3 个分片均可读写）。
        for (idx, key) in keys.iter().enumerate() {
            let val = format!("cluster-val-{idx}");
            let _: () = crate::utils::redis::cmd_timeout(
                redis::cmd("SET").arg(key).arg(&val).query_async(&mut conn),
            )
            .await
            .expect("SET 分片键必须成功");
            let got: Option<String> =
                crate::utils::redis::cmd_timeout(redis::cmd("GET").arg(key).query_async(&mut conn))
                    .await
                    .expect("GET 分片键必须成功");
            assert_eq!(got.as_deref(), Some(val.as_str()));
        }

        // 3) 跨槽多键 MGET（redis-rs 按槽拆分再聚合）。
        let mut mget = redis::cmd("MGET");
        for k in &keys {
            mget.arg(k);
        }
        let vals: Vec<Option<String>> =
            crate::utils::redis::cmd_timeout(mget.query_async(&mut conn))
                .await
                .expect("跨槽 MGET 必须成功");
        assert_eq!(
            vals,
            vec![
                Some("cluster-val-0".to_string()),
                Some("cluster-val-1".to_string()),
                Some("cluster-val-2".to_string())
            ]
        );

        // 4) 跨槽只读管道（auth_gate_check 同形）：集群原生管道会 CrossSlot，
        //    RedisConnection 的集群管道回退必须逐条路由并保序返回。
        let mut cross = redis::pipe();
        for k in &keys {
            cross.cmd("GET").arg(k);
        }
        let pipe_vals: Vec<Option<String>> =
            crate::utils::redis::cmd_timeout(cross.query_async(&mut conn))
                .await
                .expect("跨槽管道必须成功（逐条路由回退）");
        assert_eq!(pipe_vals.len(), 3, "管道响应数量必须与命令数一致");
        assert_eq!(pipe_vals[0].as_deref(), Some("cluster-val-0"));
        assert_eq!(pipe_vals[1].as_deref(), Some("cluster-val-1"));
        assert_eq!(pipe_vals[2].as_deref(), Some("cluster-val-2"));

        // 同槽管道仍走集群原生同槽路径（SET+GET 同键）。
        let mut same = redis::pipe();
        same.cmd("SET")
            .arg(&keys[0])
            .arg("cluster-val-0b")
            .cmd("GET")
            .arg(&keys[0]);
        let (_, same_got): (String, Option<String>) =
            crate::utils::redis::cmd_timeout(same.query_async(&mut conn))
                .await
                .expect("同槽管道必须成功");
        assert_eq!(same_got.as_deref(), Some("cluster-val-0b"));

        // 5) Lua 脚本（EVALSHA 首次 NoScript → SCRIPT LOAD 到全部主节点 → 重试成功）。
        //    脚本用独立计数器键：上面 SET 过的 keys[0] 是字符串，INCR 会报
        //    "value is not an integer or out of range"（脚本自身行为正确，是测试选键错误）。
        let script_key = format!("stepby-cluster-it:script:{}", std::process::id());
        let script = redis::Script::new(
            "local n = redis.call('INCR', KEYS[1]); redis.call('EXPIRE', KEYS[1], 60); return n",
        );
        let first: i64 =
            crate::utils::redis::cmd_timeout(script.key(&script_key).invoke_async(&mut conn))
                .await
                .expect("集群 EVALSHA/SCRIPT LOAD 链路必须成功");
        assert_eq!(first, 1, "脚本首次自增应为 1");
        let second: i64 =
            crate::utils::redis::cmd_timeout(script.key(&script_key).invoke_async(&mut conn))
                .await
                .expect("集群脚本二次调用（EVALSHA 命中）必须成功");
        assert_eq!(second, 2, "脚本二次调用应自增到 2");

        // 6) SCAN 必须扇出到全部主节点（单节点 SCAN 会漏掉其它分片的键）。
        let scanned = crate::utils::redis::scan_keys(&mut conn, "stepby-cluster-it:*", 100)
            .await
            .expect("Cluster SCAN 必须成功");
        for k in &keys {
            assert!(scanned.contains(k), "SCAN 遗漏分片键 {k}：{scanned:?}");
        }
        let scanned_all = crate::utils::redis::scan_keys_all(&mut conn, "stepby-cluster-it:*")
            .await
            .expect("Cluster SCAN 全量必须成功");
        for k in &keys {
            assert!(scanned_all.contains(k), "全量 SCAN 遗漏分片键 {k}");
        }

        // 7) 集群经典 Pub/Sub：经 provider.pubsub() 订阅（落在任一节点），
        //    经集群连接 PUBLISH（路由到槽主节点），集群内广播应送达订阅端。
        let provider = RedisClientProvider::from_config(&cfg).expect("provider 构造必须成功");
        let mut pubsub = tokio::time::timeout(Duration::from_secs(5), provider.pubsub())
            .await
            .expect("Cluster Pub/Sub 建立超时")
            .expect("Cluster Pub/Sub 建立必须成功");
        let channel = "stepby-cluster-it-chan";
        let seed_port: u16 = cfg.cluster.nodes[0]
            .rsplit(':')
            .next()
            .and_then(|p| p.trim_end_matches('/').parse().ok())
            .expect("nodes[0] 必须带端口");
        let seed_host = slots
            .iter()
            .find(|s| s.port == seed_port)
            .map(|s| s.host.clone())
            .expect("种子节点必须出现在 CLUSTER SLOTS 中");
        pubsub.subscribe(channel).await.expect("SUBSCRIBE 必须成功");
        // provider.pubsub() 固定使用第一个种子节点建订阅；Redis Cluster 的 PUBLISH
        // 返回值只统计「发布节点本机」的订阅者，故把 PUBLISH 定向到同一节点
        // （ByAddress）让计数断言确定成立，同时仍验证跨节点集群广播把消息送达订阅端。
        let mut publish = redis::cmd("PUBLISH");
        publish.arg(channel).arg("cluster-hello");
        let receivers: usize = {
            let RedisConnectionKind::Cluster(cluster) = &mut conn.kind else {
                unreachable!();
            };
            let routing = RoutingInfo::SingleNode(SingleNodeRoutingInfo::ByAddress {
                host: seed_host,
                port: seed_port,
            });
            let raw = crate::utils::redis::cmd_timeout(cluster.route_command(publish, routing))
                .await
                .expect("PUBLISH 必须成功");
            redis::from_redis_value(raw).expect("PUBLISH 返回值必须是整数")
        };
        assert!(
            receivers >= 1,
            "PUBLISH 应至少送达 1 个订阅者，实际 {receivers}"
        );
        let received = tokio::time::timeout(Duration::from_secs(5), async {
            let mut stream = pubsub.on_message();
            loop {
                if let Some(msg) = stream.next().await {
                    let payload: String = msg.get_payload().unwrap_or_default();
                    if payload == "cluster-hello" {
                        return payload;
                    }
                }
            }
        })
        .await
        .expect("跨节点 Pub/Sub 应在 5s 内收到消息");
        assert_eq!(received, "cluster-hello");

        // 8) INFO：集群多主聚合响应必须能规范化为文本（监控/健康页依赖）。
        let info_raw: redis::Value =
            crate::utils::redis::cmd_timeout(redis::cmd("INFO").query_async(&mut conn))
                .await
                .expect("INFO 必须成功");
        assert!(
            matches!(info_raw, redis::Value::Map(_)),
            "集群 INFO 应返回多节点 Map"
        );
        let info_text = info_value_to_text(&info_raw).expect("INFO Map 必须可规范化为文本");
        assert!(
            info_text.contains("redis_version"),
            "INFO 文本缺少 redis_version"
        );

        // 9) 真实故障切换：对承载 keys[0] 的主节点副本执行 CLUSTER FAILOVER，
        //    拓扑收敛后既有 RedisConnection 必须透明恢复写入/读取。
        let target = picked[0].1.clone();
        let replica = target
            .replicas
            .first()
            .expect("目标分片必须有副本（测试拓扑 1 主 1 从）")
            .clone();
        assert_ne!(
            (replica.0.as_str(), replica.1),
            (target.host.as_str(), target.port)
        );
        {
            let RedisConnectionKind::Cluster(cluster) = &mut conn.kind else {
                unreachable!();
            };
            let mut failover = redis::cmd("CLUSTER");
            failover.arg("FAILOVER");
            let routing = RoutingInfo::SingleNode(SingleNodeRoutingInfo::ByAddress {
                host: replica.0.clone(),
                port: replica.1,
            });
            crate::utils::redis::cmd_timeout(cluster.route_command(failover, routing))
                .await
                .expect("CLUSTER FAILOVER 必须被副本接受");
        }
        let mut promoted = false;
        for _ in 0..60 {
            let raw: redis::Value = crate::utils::redis::cmd_timeout(
                redis::cmd("CLUSTER").arg("SLOTS").query_async(&mut conn),
            )
            .await
            .expect("故障切换期间 CLUSTER SLOTS 必须成功");
            if let Some(info) = parse_cluster_slots(&raw)
                .into_iter()
                .find(|s| s.start == target.start && s.end == target.end)
                && info.host == replica.0
                && info.port == replica.1
            {
                promoted = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        assert!(
            promoted,
            "CLUSTER FAILOVER 后槽位主节点未在 15s 内切到副本 {replica:?}"
        );

        // 既有连接：在拓扑切换窗口内允许有界重试，但必须由连接自身刷新恢复，不重建连接。
        let mut recovered = false;
        let mut last_err = String::new();
        for _ in 0..20 {
            let res: redis::RedisResult<String> = crate::utils::redis::cmd_timeout(
                redis::cmd("SET")
                    .arg(&keys[0])
                    .arg("cluster-after-failover")
                    .query_async(&mut conn),
            )
            .await;
            match res {
                Ok(_) => {
                    let got: Option<String> = crate::utils::redis::cmd_timeout(
                        redis::cmd("GET").arg(&keys[0]).query_async(&mut conn),
                    )
                    .await
                    .expect("故障切换后 GET 必须成功");
                    if got.as_deref() == Some("cluster-after-failover") {
                        recovered = true;
                        break;
                    }
                }
                Err(e) => last_err = e.to_string(),
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        assert!(
            recovered,
            "既有连接未在故障切换后透明恢复（最后错误：{last_err}）"
        );

        // 清理测试键（含脚本计数器键）
        let mut del = redis::cmd("DEL");
        for k in &keys {
            del.arg(k);
        }
        del.arg(&script_key);
        let _: i64 = crate::utils::redis::cmd_timeout(del.query_async(&mut conn))
            .await
            .expect("清理测试键必须成功");
        println!(
            "CLUSTER FAILOVER verified: old={}:{} new={}:{} shard_key_ok=true pipelined_scan_pubsub_ok=true",
            target.host, target.port, replica.0, replica.1
        );
    }
}
