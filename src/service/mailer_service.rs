//! 邮件发送 Service 层
//!
//! 职责：
//! - 封装 lettre SMTP 客户端，提供同步/异步邮件发送能力
//! - 支持单发与批量发送（批量通过逐封发送实现，避免 SMTP 服务器单次连接配额限制）
//! - 配置未启用（`mail.enabled=false`）时优雅降级，返回 Ok 但不实际发送；
//!   **已启用却不可用**（`MailAvailability::Broken`）返回 Err，不伪装成已发送（b144）
//! - 集成 sys_notice：通知公告新增时可选择同步发送邮件给目标用户
//!
//! 安全要点：
//! - SMTP 密码通过 MAIL_PASSWORD 环境变量注入（settings.rs::from_file 覆盖）
//! - SMTP 连接使用 **rustls**（`Cargo.toml` 的 `lettre = { features = ["tokio1-rustls-tls"] }`）；
//!   本行原写"native-tls"，与本仓"rustls / 无原生 OpenSSL"的构建姿态（AGENTS D.12）矛盾，
//!   且与 Cargo 事实相反——注释不得替代依赖声明（b144 订正）。
//! - 发送失败的**可观测口径**：真实 SMTP 错误进 WARN（不含收件地址），指标按 outcome
//!   分类；日志与审计一律经 `utils::masking::log_mask_email`（邮箱属 PII，C.9）。

use std::sync::Arc;

use futures::stream::{self, StreamExt};
use lettre::message::Mailbox;
use lettre::message::header::ContentType;
use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::client::{
    Certificate, CertificateStore, Identity, Tls, TlsParameters,
};
use lettre::transport::smtp::{AsyncSmtpTransport, AsyncSmtpTransportBuilder};
use lettre::{AsyncTransport, Message, Tokio1Executor};

use crate::common::error::ServiceError;
use crate::config::Settings;
use crate::config::settings::{EgressTlsConfig, EgressTlsMode};

/// 批量投递的并发度。
///
/// 取 5 的理由：常见 SMTP 服务端对单连接账号的并发会话数限制在 2~10，5 是不触发
/// 421/450 "too many connections" 的安全中位。
///
/// **这个数是别处的算式输入**，不是纯实现细节：`sys_notice_service::NOTICE_EMAIL_BUDGET`
/// 的"最坏情况能容多少封"由 `预算 / MAIL_SEND_TIMEOUT × 本并发度` 得出，并由该模块的
/// 编译期断言钳住。写回字面量 `5` 会让那条容量式与真实并发脱钩（AGENTS 单一事实源）。
pub const MAIL_BATCH_CONCURRENCY: usize = 5;

/// 按 `[egress_tls]` 构造 SMTP 客户端 builder（b649）：
/// - `custom_ca`：`CertificateStore::None` + 只加入指定 CA（不混入系统根）；
/// - `mtls`：在信任根基础上加载客户端证书/私钥（`Identity::from_pem`）；
/// - `starttls=true` ⇒ `Tls::Required`（STARTTLS），`false` ⇒ `Tls::Wrapper`（端口 465 隐式 TLS）。
fn build_custom_egress_smtp(
    host: &str,
    port: u16,
    starttls: bool,
    egress: &EgressTlsConfig,
) -> Result<AsyncSmtpTransportBuilder, String> {
    let ca = egress.ca_file.trim();
    let mut tls_builder = TlsParameters::builder(host.to_string());
    if ca.is_empty() {
        // mtls 且未指定 CA：使用内嵌 webpki 根（与 HTTP 出站回落档同源，确定性）
        tls_builder = tls_builder.certificate_store(CertificateStore::WebpkiRoots);
    } else {
        tls_builder = tls_builder.certificate_store(CertificateStore::None);
        let certs = crate::utils::tls::load_cert_chain(ca, "SMTP TLS CA 证书")?;
        for cert in certs {
            let cert = Certificate::from_der(cert.as_ref().to_vec())
                .map_err(|e| format!("SMTP TLS CA 证书无效: {e}"))?;
            tls_builder = tls_builder.add_root_certificate(cert);
        }
    }
    if egress.parse_mode() == Some(EgressTlsMode::Mtls) {
        let cert_bytes = crate::utils::tls::read_pem_bytes(
            egress.client_cert_file.trim(),
            "SMTP TLS 客户端证书",
        )?;
        let key_bytes = crate::utils::tls::read_pem_bytes(
            egress.client_key_file.trim(),
            "SMTP TLS 客户端私钥",
        )?;
        let identity = Identity::from_pem(&cert_bytes, &key_bytes)
            .map_err(|e| format!("SMTP TLS 客户端证书/私钥无效: {e}"))?;
        tls_builder = tls_builder.identify_with(identity);
    }
    let params = tls_builder
        .build()
        .map_err(|e| format!("SMTP TLS 参数构建失败: {e}"))?;
    let tls = if starttls {
        Tls::Required(params)
    } else {
        Tls::Wrapper(params)
    };
    Ok(
        AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host)
            .tls(tls)
            .port(port),
    )
}

/// HTML 邮件 Content-Type 常量
///
/// `ContentType::parse` 在常量字符串上理论恒成功，但解析失败会 panic。
/// 改为 `unwrap_or` 兜底，避免任何意外场景下 panic 中断服务。
fn html_content_type() -> ContentType {
    ContentType::parse("text/html; charset=utf-8").unwrap_or(ContentType::TEXT_HTML)
}

/// 邮件发送结果统计（批量发送时返回）
#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MailBatchResult {
    /// 总数
    pub total: u32,
    /// 成功数
    pub success: u32,
    /// 失败数
    pub failed: u32,
    /// 失败的邮箱列表（供调用方记录日志）
    pub failed_emails: Vec<String>,
}

/// 邮件通道的**可用性三态**（b144）。
///
/// 立项：此前 `enabled = true` 但 SMTP 客户端构建失败时，`transporter = None`
/// 使 `is_enabled()` 为 `false`，于是 `send/send_text` 走"未启用"分支返回 `Ok(())`——
/// 报表订阅据此把 `emails_sent += 1` 并推进 `last_run_time`，公告群发静默跳过，
/// 而 `/health` 的邮件探针同时报"未启用"。**同一个事实有两个相反的结论**，
/// 且运维看到的是"没配"，实际是"配了但坏了"。三态把这两件事分开，
/// 每个消费点必须显式选择结局（合法跳过 / 留痕 / 报错），不得再由布尔值代答。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MailAvailability {
    /// 未启用（`mail.enabled=false`，或 host / from_email 缺失）：合法关闭态，
    /// 调用方按"不发信"处理，行为与改造前逐字节等价。
    Off,
    /// 已就绪。
    Ready,
    /// **配置声明要发信，但客户端构建失败**：这是故障不是关闭。
    /// 发送类调用必须返回 Err，探针必须报 Down。
    Broken,
}

/// 邮件发送 Service
///
/// 包装 lettre AsyncSmtpTransport，提供单发与批量发送能力。
/// 配置未启用时（mail.enabled=false）所有方法直接返回 Ok，不实际发送；
/// **构建失败**（`MailAvailability::Broken`）一律返回 Err——见 [`MailAvailability`]。
pub struct MailerService {
    /// SMTP 传输客户端（enabled=false 时为 None）
    transporter: Option<AsyncSmtpTransport<Tokio1Executor>>,
    /// 发件人邮箱地址
    from_email: String,
    /// 发件人显示名称
    from_name: String,
    /// 是否启用
    enabled: bool,
}

impl MailerService {
    /// 根据配置构建 MailerService
    ///
    /// - `enabled=false` → 禁用实例（`MailAvailability::Off`，合法关闭态）
    /// - `enabled=true` 但 host / from_email 缺失 → **`Broken`**（不是 Off：运维已声明要发信）
    /// - `enabled=true` 且 `relay()` 拒绝该主机 → **`Broken`**，并落 ERROR 日志
    ///   （`build()` 在本版本 lettre 不可失败，构建失败只有这一条出口）
    /// - `enabled=true` 且构建成功 → `Ready`
    pub fn new(config: Arc<Settings>) -> Self {
        let mail_cfg = &config.mail;

        if !mail_cfg.enabled {
            return Self {
                transporter: None,
                from_email: mail_cfg.from_email.clone(),
                from_name: mail_cfg.from_name.clone(),
                enabled: false,
            };
        }

        if mail_cfg.host.is_empty() || mail_cfg.from_email.is_empty() {
            tracing::warn!(
                "邮件功能已启用但 host 或 from_email 为空，SMTP 客户端未构建；\
                 发信将按失败上报（MailAvailability::Broken），不再伪装成\"未启用\""
            );
            // b144：这里刻意保留 `enabled: true`——可用性由 (enabled, transporter) 派生，
            // "配置说要用" 与 "配置说不要用" 必须是两种结局，否则订阅/群发会把
            // 一封没发出去的邮件记成"已发送"并推进执行时间。
            return Self {
                transporter: None,
                from_email: mail_cfg.from_email.clone(),
                from_name: mail_cfg.from_name.clone(),
                enabled: true,
            };
        }

        // 构建 SMTP 客户端（b649：`[egress_tls]` 非 system 档时用自定义 CA / mTLS 参数，
        // 而不是 lettre `relay/starttls_relay` 的默认系统根——否则 SMTP 与 HTTP 出站
        // 会出现"一半走自定义 CA、一半走系统根"的口径分裂）。
        let egress_mode = config.egress_tls.parse_mode();
        let builder: Option<AsyncSmtpTransportBuilder> = match egress_mode {
            Some(EgressTlsMode::System) => {
                if mail_cfg.starttls {
                    AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&mail_cfg.host)
                        .map_err(|e| {
                            tracing::error!("构建 STARTTLS SMTP 客户端失败: {}", e);
                            e
                        })
                        .ok()
                } else {
                    AsyncSmtpTransport::<Tokio1Executor>::relay(&mail_cfg.host)
                        .map_err(|e| {
                            tracing::error!("构建 SSL SMTP 客户端失败: {}", e);
                            e
                        })
                        .ok()
                }
            }
            Some(EgressTlsMode::CustomCa) | Some(EgressTlsMode::Mtls) => {
                match build_custom_egress_smtp(
                    &mail_cfg.host,
                    mail_cfg.port,
                    mail_cfg.starttls,
                    &config.egress_tls,
                ) {
                    Ok(b) => Some(b),
                    Err(e) => {
                        tracing::error!("构建自定义出站 TLS 的 SMTP 客户端失败: {}", e);
                        None
                    }
                }
            }
            None => {
                tracing::error!(
                    "[egress_tls].mode 取值非法（`{}`），SMTP 客户端未构建",
                    config.egress_tls.mode
                );
                None
            }
        };

        // AsyncSmtpTransportBuilder 的配置方法返回 self（move 语义），不能用 as_mut 链式调用
        // 通过函数式管道配置
        let builder = builder.map(|b| {
            let b = b.port(mail_cfg.port);
            if !mail_cfg.username.is_empty() {
                b.credentials(Credentials::new(
                    mail_cfg.username.clone(),
                    mail_cfg.password.clone(),
                ))
            } else {
                b
            }
        });

        // builder.build() 将 AsyncSmtpTransportBuilder 转为 AsyncSmtpTransport。
        // ⚠ 本版本（lettre 0.11）的 `build()` **不可失败**（返回 Transport 而非 Result，
        // 由编译器证伪——原审计报告里"`builder.map(|b| b.build())` 吞掉了 build 的 Err"
        // 这一条不成立，见台账 b144 取证订正）。因此唯一的构建失败出口是上面的
        // `relay()` / `starttls_relay()` / `build_custom_egress_smtp()` 返回 Err。
        let transporter = builder.map(|b| b.build());
        if transporter.is_none() {
            tracing::error!(
                "邮件已启用（mail.enabled=true）但 SMTP 客户端不可用；\
                 报表订阅与消息渠道会返回 503，公告群发会留 WARN 后跳过"
            );
        }

        Self {
            transporter,
            from_email: mail_cfg.from_email.clone(),
            from_name: mail_cfg.from_name.clone(),
            enabled: true,
        }
    }

    /// 是否启用邮件发送
    ///
    /// 语义 = "`Ready`"，即"现在真的能发"。
    /// **不要用布尔判断"为什么不能发"**——那是 [`Self::availability`] 的职责，
    /// 把 Off 与 Broken 折成一个 `false` 正是 b144 立案的形状。
    pub fn is_enabled(&self) -> bool {
        self.availability() == MailAvailability::Ready
    }

    /// 可用性三态：由 `(enabled, transporter)` 派生，不设第三个字段（两处事实必漂）。
    pub fn availability(&self) -> MailAvailability {
        if !self.enabled {
            MailAvailability::Off
        } else if self.transporter.is_some() {
            MailAvailability::Ready
        } else {
            MailAvailability::Broken
        }
    }

    /// 发送类调用的**共用闸门**（单份实现；三处各写一遍必漂）。
    ///
    /// - `Ok(true)`  → `Ready`，调用方继续发送
    /// - `Ok(false)` → `Off`（`mail.enabled=false`），调用方按"未启用"跳过并返回成功
    ///   （默认值 = 现状 = 关闭态零行为变化）
    /// - `Err`       → `Broken`：配置声明要发信却发不出去，**不得**伪装成跳过。
    ///   取 503 与 `From<DbErr>::ConnectionAcquire` 同口径（服务态问题，非调用方参数错）。
    fn send_gate(&self) -> Result<bool, ServiceError> {
        match self.availability() {
            MailAvailability::Ready => Ok(true),
            MailAvailability::Off => Ok(false),
            MailAvailability::Broken => {
                tracing::error!(
                    "邮件已启用但 SMTP 客户端不可用，本次发送按失败返回（不伪装成已发送）"
                );
                Err(ServiceError::new(
                    503,
                    crate::tr!("error.mail.transport_unavailable"),
                ))
            }
        }
    }

    /// 外部依赖探活（AGENTS #5，`/health` 聚合用）：**只握手、不发信**。
    ///
    /// `lettre` 的 `test_connection` 建立连接、读取服务欢迎语后即结束，**不投递任何
    /// 邮件、不需要收件人**，因此可以被周期探针反复调用而无副作用（对比 `send` 会真的
    /// 发信）。超时由调用方统一施加（见 `handler::health_probes`）。
    ///
    /// 错误文本可能含 SMTP 主机名（运维需要），但 lettre 不会回显凭据；调用方仍会过
    /// 一遍脱敏（[`crate::handler::health_probes::sanitize_detail`]）作为纵深防御。
    pub async fn probe(&self) -> Result<(), ServiceError> {
        let Some(transport) = &self.transporter else {
            // b144：这句文案此前无条件写"mail.enabled=false 或 host/from_email 缺失"，
            // 对"已启用但构建失败"是**假话**——探针会把配置故障说成没配置，
            // 运维照着提示去开开关，而开关本来就是开的。现在按三态给不同原因。
            let reason = match self.availability() {
                MailAvailability::Off => "邮件未启用（mail.enabled=false）",
                MailAvailability::Broken => {
                    "邮件已启用但 SMTP 客户端不可用（host/from_email 缺失或构建失败）"
                }
                MailAvailability::Ready => "SMTP 客户端不可用（状态自相矛盾，请检查构造路径）",
            };
            return Err(ServiceError::internal(reason));
        };
        transport
            .test_connection()
            .await
            .map_err(|e| ServiceError::internal("SMTP 握手失败").with_source(e))?;
        Ok(())
    }

    /// 解析发件人 Mailbox
    ///
    /// 注：方法名以 `from_` 开头但需要读取 self 配置，故保留 self 借用，不遵循 `From` trait 命名约定。
    #[allow(clippy::wrong_self_convention)]
    fn from_mailbox(&self) -> Result<Mailbox, ServiceError> {
        let email = self
            .from_email
            .parse()
            .map_err(|_| ServiceError::internal(&crate::tr!("error.mail.from_invalid")))?;
        Ok(Mailbox::new(Some(self.from_name.clone()), email))
    }

    /// 发送单封邮件
    ///
    /// - `to_email`：收件人邮箱
    /// - `subject`：邮件主题
    /// - `html_body`：HTML 邮件正文
    ///
    /// 配置未启用时直接返回 Ok(())，不实际发送。
    ///
    /// b659：所有真实邮件投递（消息中心、公告、订阅、告警）统一经本入口更新通知渠道指标：
    /// `Off` 是"未启用"而非失败，不计数；`Broken` 与实际投递成败按 `email` 渠道记录，
    /// 供 `stepby_notify_channel_health` / `..._consecutive_failures` 告警消费。
    pub async fn send(
        &self,
        to_email: &str,
        subject: &str,
        html_body: &str,
    ) -> Result<(), ServiceError> {
        if self.availability() == MailAvailability::Off {
            return self.send_inner(to_email, subject, html_body).await;
        }
        let result = self.send_inner(to_email, subject, html_body).await;
        crate::observability::metrics::MetricsRegistry::global()
            .record_notify_channel_delivery("email", result.is_ok());
        result
    }

    /// 单封邮件实际发送实现（调用方必须已经过 `send` 的 Off 跳过与渠道指标包装）。
    async fn send_inner(
        &self,
        to_email: &str,
        subject: &str,
        html_body: &str,
    ) -> Result<(), ServiceError> {
        if !self.send_gate()? {
            tracing::debug!(
                "邮件功能未启用，跳过发送给 {}",
                crate::utils::masking::log_mask_email(to_email)
            );
            return Ok(());
        }

        let to_mailbox: lettre::Address = to_email
            .parse()
            .map_err(|_| ServiceError::bad_request(&crate::tr!("error.mail.to_invalid")))?;

        let from_mailbox = self.from_mailbox()?;

        let email = Message::builder()
            .from(from_mailbox)
            .to(Mailbox::new(None, to_mailbox))
            .subject(subject)
            .header(html_content_type())
            .body(html_body.to_string())
            .map_err(|_| ServiceError::internal(&crate::tr!("error.mail.build_failed")))?;

        let transporter = self.transporter.as_ref().ok_or_else(|| {
            ServiceError::internal(&crate::tr!("error.mail.smtp_not_initialized"))
        })?;

        // P1 修复：SMTP 发送加 10s 超时保护。原实现直接 await，SMTP 服务器
        // 无响应/网络黑洞时会无限挂起，拖住调用方请求（如公告创建链路）。
        //
        // b72（AGENTS #4/#9）：改为 match 以区分 timeout 与协议错误两种结局——
        // ① 组件指标按 outcome 分类（`component="mail"`），使 SMTP 故障可与"邮件功能关闭"区分；
        // ② 原实现 `map_err(|_| …)` 把 SMTP 的**真实错误**整体丢弃，运维只能看到"发送失败"，
        //    现在把错误源打进 WARN（**只打错误文本，不打收件地址**——邮箱属 PII，沿用既有脱敏口径）。
        let started = std::time::Instant::now();
        let outcome = match tokio::time::timeout(
            crate::common::constants::MAIL_SEND_TIMEOUT,
            transporter.send(email),
        )
        .await
        {
            Err(_) => {
                crate::observability::metrics::MetricsRegistry::global().record_outbound(
                    "mail",
                    "timeout",
                    started.elapsed().as_secs_f64(),
                );
                tracing::warn!("邮件发送超时（>10s）: subject={subject}");
                return Err(ServiceError::internal(&crate::tr!(
                    "error.mail.send_timeout"
                )));
            }
            Ok(Err(e)) => {
                crate::observability::metrics::MetricsRegistry::global().record_outbound(
                    "mail",
                    "error",
                    started.elapsed().as_secs_f64(),
                );
                tracing::warn!("SMTP 投递失败: {e}（subject={subject}）");
                return Err(ServiceError::internal(&crate::tr!(
                    "error.mail.send_failed"
                )));
            }
            Ok(Ok(_resp)) => "ok",
        };
        crate::observability::metrics::MetricsRegistry::global().record_outbound(
            "mail",
            outcome,
            started.elapsed().as_secs_f64(),
        );

        // b144：本函数上方第 ② 条注释明确写"只打错误文本，不打收件地址（邮箱属 PII）",
        // 而这一行成功日志却把地址原样打出来——同一条口径在同一函数里自相矛盾。
        // C.9 的判据是"未认证者能从中推断什么"，日志对运维可见但对不上审计脱敏面，
        // 一律走 utils::masking::log_mask_email（与 oper_log 同一份实现）。
        tracing::info!(
            "邮件发送成功: to={}, subject={}",
            crate::utils::masking::log_mask_email(to_email),
            subject
        );
        Ok(())
    }

    /// 批量发送邮件
    ///
    /// 并行发送以提升吞吐（并发度 5，避免触发 SMTP 服务器并发连接限制），
    /// 单封失败不影响其他收件人。返回 MailBatchResult 包含成功/失败统计。
    pub async fn send_batch(
        &self,
        to_emails: &[String],
        subject: &str,
        html_body: &str,
    ) -> Result<MailBatchResult, ServiceError> {
        let ready = match self.send_gate() {
            Ok(ready) => ready,
            Err(e) => {
                crate::observability::metrics::MetricsRegistry::global()
                    .record_notify_channel_delivery("email", false);
                return Err(e);
            }
        };
        if !ready {
            tracing::debug!("邮件功能未启用，跳过批量发送（{} 封）", to_emails.len());
            return Ok(MailBatchResult {
                total: to_emails.len() as u32,
                success: 0,
                failed: 0,
                failed_emails: vec![],
            });
        }

        let total = to_emails.len() as u32;

        // 并行发送：buffer_unordered 限制并发度（见 `MAIL_BATCH_CONCURRENCY`），避免 SMTP
        // 服务器并发连接限制。每个 future 持有独立的 MailerService 克隆（transporter 内部
        // 为 Arc，克隆廉价）
        let results: Vec<(String, Result<(), ServiceError>)> =
            stream::iter(to_emails.iter().cloned())
                .map(|email| {
                    let svc = self.clone();
                    let subject = subject.to_string();
                    let html_body = html_body.to_string();
                    async move {
                        let res = svc.send(&email, &subject, &html_body).await;
                        (email, res)
                    }
                })
                .buffer_unordered(MAIL_BATCH_CONCURRENCY)
                .collect()
                .await;

        let mut success = 0u32;
        let mut failed_emails = Vec::new();
        for (email, res) in results {
            match res {
                Ok(()) => success += 1,
                Err(e) => {
                    // 收件地址不进日志：本文件单封路径早就定了这个口径（"只打错误文本，
                    // 不打收件地址——邮箱属 PII，沿用既有脱敏口径"），批量路径此前漏了一层，
                    // 一封公告群发失败会在日志里留下整串个人邮箱。失败清单仍然**返回给调用方**
                    // （`failed_emails`），可见性没有丢，只是不再经由日志这条旁路外泄。
                    tracing::warn!("批量发送邮件失败: {}", e);
                    failed_emails.push(email);
                }
            }
        }

        let failed = total - success;
        tracing::info!(
            "批量邮件发送完成: total={}, success={}, failed={}",
            total,
            success,
            failed
        );

        Ok(MailBatchResult {
            total,
            success,
            failed,
            failed_emails,
        })
    }

    /// 发送纯文本邮件（HTML 转义后发送）
    pub async fn send_text(
        &self,
        to_email: &str,
        subject: &str,
        text: &str,
    ) -> Result<(), ServiceError> {
        // 简单转义 HTML 特殊字符
        let escaped = text
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('\n', "<br/>");
        let html = format!(
            "<div style=\"font-family: Arial, sans-serif; line-height: 1.6;\">{}</div>",
            escaped
        );
        self.send(to_email, subject, &html).await
    }
}

impl Clone for MailerService {
    fn clone(&self) -> Self {
        Self {
            // AsyncSmtpTransport 内部使用 Arc，可安全克隆
            transporter: self.transporter.clone(),
            from_email: self.from_email.clone(),
            from_name: self.from_name.clone(),
            enabled: self.enabled,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 构建一个禁用状态的 MailerService（不实际发送）
    fn disabled_service() -> MailerService {
        MailerService {
            transporter: None,
            from_email: "noreply@example.com".to_string(),
            from_name: "Stepby".to_string(),
            enabled: false,
        }
    }

    /// 构建一个「启用但指向黑洞地址」的 MailerService，用于触发发送超时
    ///
    /// 10.255.255.1 属 RFC6890 保留私网，本机不可达 → TCP SYN 被黑洞 →
    /// 连接挂起直至 MAIL_SEND_TIMEOUT（10s），用于验证 P1 超时保护（不挂死调用方）。
    fn unreachable_service() -> MailerService {
        let transporter = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous("10.255.255.1")
            .port(25)
            .build();
        MailerService {
            transporter: Some(transporter),
            from_email: "noreply@example.com".to_string(),
            from_name: "Stepby".to_string(),
            enabled: true,
        }
    }

    #[test]
    fn test_disabled_service_is_not_enabled() {
        assert!(!disabled_service().is_enabled());
    }

    /// 构造「已声明启用、但 SMTP 客户端不可用」的实例——即 `mail.enabled=true`
    /// 而 host 为空 / `relay()` 或 `build()` 失败的运行时形状。
    fn broken_service() -> MailerService {
        MailerService {
            transporter: None,
            from_email: "noreply@example.com".to_string(),
            from_name: "Stepby".to_string(),
            enabled: true,
        }
    }

    /// **三态必须把"没开"与"开了但坏了"分开**（b144 立案的核心判据）。
    ///
    /// 改造前两者都折成 `is_enabled() == false` ⇒ 发送返回 `Ok(())`，
    /// 报表订阅于是把一封没发出去的邮件记成"已发送"并推进 `last_run_time`。
    #[test]
    fn availability_separates_off_from_broken() {
        assert_eq!(disabled_service().availability(), MailAvailability::Off);
        assert_eq!(broken_service().availability(), MailAvailability::Broken);
        assert_eq!(
            unreachable_service().availability(),
            MailAvailability::Ready
        );
        // 布尔语义保持不变（既有调用方不受影响）
        assert!(!broken_service().is_enabled());
        assert!(!disabled_service().is_enabled());
    }

    /// 故障必须返回 Err（503），合法关闭照旧返回 Ok——两支是**相反**的期望，
    /// 只测一支就等于把"永远跳过"也当修好了。
    #[tokio::test]
    async fn broken_transport_is_an_error_not_a_silent_success() {
        let svc = broken_service();
        let err = svc
            .send("user@example.com", "主题", "<p>内容</p>")
            .await
            .expect_err("SMTP 客户端不可用时 send 必须返回 Err，不得伪装成已发送");
        assert_eq!(err.code, 503, "实际码值 {}", err.code);
        assert!(
            !err.message.contains("error."),
            "必须是可读文案而非裸 i18n 键，实际: {}",
            err.message
        );
        // send_text / send_batch 共用同一闸门
        let err2 = svc
            .send_text("user@example.com", "主题", "正文")
            .await
            .expect_err("send_text 同样不得静默成功");
        assert_eq!(err2.code, 503);
        let batch = svc
            .send_batch(
                &["a@example.com".to_string(), "b@example.com".to_string()],
                "主题",
                "<p>x</p>",
            )
            .await
            .expect_err("批量发送同样必须上抛");
        let _ = batch;
    }

    /// 探活的文案必须说清是哪一种，否则运维按"没配"去开一个本来就开的开关。
    #[tokio::test]
    async fn probe_reasons_distinguish_off_from_broken() {
        let off = disabled_service().probe().await.unwrap_err().message;
        let broken = broken_service().probe().await.unwrap_err().message;
        assert!(off.contains("未启用"), "Off 文案: {off}");
        assert!(
            !off.contains("不可用"),
            "Off 不得被说成客户端坏了（两种成因对应两个动作）"
        );
        assert!(broken.contains("不可用"), "Broken 文案: {broken}");
    }

    /// **单一事实源形状锁**：可用性只能由 `(enabled, transporter)` 派生。
    ///
    /// 立此案是因为"加第三个 bool 字段"是这一族的常见走偏：三处状态两处写，
    /// 新构造点漏赋值就是静默错判（编译器不会管）。
    #[test]
    fn availability_is_derived_not_a_stored_flag() {
        let text = crate::common::prod_scan::prod_file(
            "src/service/mailer_service.rs",
            &crate::common::prod_scan::Scan::default(),
        )
        .text();
        let body = fn_body(&text, "pub fn availability(").expect("availability 必须存在");
        assert!(body.contains("self.enabled"), "必须读 enabled");
        assert!(
            body.contains("self.transporter.is_some()"),
            "必须读 transporter"
        );
        // 结构体字段集合不得扩（三态靠派生，不靠新字段）
        let struct_body = fn_body(&text, "pub struct MailerService {")
            .or_else(|| {
                text.split("pub struct MailerService {")
                    .nth(1)
                    .map(|s| s.to_string())
            })
            .expect("MailerService 定义必须存在");
        let fields = struct_body.split('}').next().unwrap_or_default();
        assert_eq!(
            fields.matches(':').count(),
            4,
            "字段集合必须仍是 transporter/from_email/from_name/enabled 四个，实际:\n{fields}"
        );
        // b659：send 的 Off 跳过与指标包装在 send_inner 之外，闸门仍只实现一次。
        assert_eq!(text.matches("fn send_gate(").count(), 1);
        // 这里按调用点计数 `self.send_gate()`（含 send_inner 内的 `?` 形态），
        // 并显式要求 send_batch 的 Broken 分支同样记 email 失败，防止新增入口绕过指标或闸门。
        assert_eq!(
            text.matches("self.send_gate()").count(),
            2,
            "send_inner 与 send_batch 两个入口都必须走闸门，实际命中 {}",
            text.matches("self.send_gate()").count()
        );
        let batch_body = fn_body(&text, "pub async fn send_batch(").expect("send_batch 必须存在");
        assert!(
            batch_body.contains("record_notify_channel_delivery(\"email\", false)"),
            "send_batch 的 Broken 分支必须记 email 失败指标"
        );
        let send_wrapper = fn_body(&text, "pub async fn send(").expect("send 包装入口必须存在");
        assert!(
            send_wrapper.contains("send_inner(")
                && send_wrapper.contains("record_notify_channel_delivery(\"email\""),
            "send 包装入口必须调用 send_inner 并记录 email 渠道结局"
        );
        assert_eq!(
            text.matches("if !self.is_enabled()").count(),
            0,
            "旧的布尔闸门形状必须绝迹（读生产视图，本测试自己的夹具不算）"
        );
        // 上面三条的正控：缺陷形状确实会被抓到
        let defective = "pub async fn send(&self) { if !self.is_enabled() { return Ok(()); } }";
        assert_eq!(defective.matches("if !self.is_enabled()").count(), 1);
        assert_eq!(defective.matches("self.send_gate()").count(), 0);
    }

    /// 从 `needle` 处取到该顶层条目结束的函数体（按花括号配平，够用且可证伪）。
    fn fn_body(text: &str, needle: &str) -> Option<String> {
        let start = text.find(needle)?;
        let open = text[start..].find('{')? + start;
        let mut depth = 0usize;
        let bytes = text.as_bytes();
        let mut i = open;
        while i < bytes.len() {
            match bytes[i] {
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(text[open..=i].to_string());
                    }
                }
                _ => {}
            }
            i += 1;
        }
        None
    }

    #[tokio::test]
    async fn test_send_disabled_is_noop_ok() {
        // 禁用状态下 send 必须成功返回（不实际发送、不报错、不 panic）
        let svc = disabled_service();
        let res = svc.send("user@example.com", "主题", "<p>内容</p>").await;
        assert!(
            res.is_ok(),
            "禁用邮件下 send 必须返回 Ok，实际: {:?}",
            res.err()
        );
    }

    #[tokio::test]
    async fn test_send_batch_disabled_returns_zeros() {
        let svc = disabled_service();
        let res = svc
            .send_batch(
                &["a@example.com".to_string(), "b@example.com".to_string()],
                "主题",
                "<p>内容</p>",
            )
            .await
            .unwrap();
        assert_eq!(res.total, 2);
        assert_eq!(res.success, 0);
        assert_eq!(res.failed, 0);
        assert!(res.failed_emails.is_empty());
    }

    #[tokio::test]
    async fn test_send_text_disabled_is_noop_ok() {
        let svc = disabled_service();
        let res = svc
            .send_text("user@example.com", "主题", "纯文本\n第二行")
            .await;
        assert!(res.is_ok(), "禁用邮件下 send_text 必须返回 Ok");
    }

    #[tokio::test]
    async fn test_send_invalid_to_email_returns_bad_request() {
        // 启用状态下非法收件人地址必须在发送前返回 400（不触发网络）
        let svc = unreachable_service();
        let res = svc.send("not-an-email", "主题", "<p>内容</p>").await;
        assert!(res.is_err(), "非法收件人地址必须返回 Err");
        assert_eq!(res.unwrap_err().code, 400, "地址解析失败应返回 400");
    }

    /// b657：本地 SMTP 收件桩——验证真实 SMTP 协议投递（EHLO/MAIL/RCPT/DATA/QUIT）、
    /// 正文送达与 RCPT 拒绝时的失败边界（失败必须返回 Err，不得伪装成功）。
    #[tokio::test]
    async fn b657_local_smtp_listener_receives_mail_and_rejects_failure_boundary() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        async fn run_stub(
            listener: tokio::net::TcpListener,
            reject_rcpt: bool,
        ) -> (String, String) {
            let (stream, _) = listener.accept().await.expect("接受 SMTP 连接");
            let (read_half, mut write_half) = tokio::io::split(stream);
            let mut reader = BufReader::new(read_half);
            write_half
                .write_all(b"220 localhost ESMTP b657-stub\r\n")
                .await
                .unwrap();
            let mut transcript = String::new();
            let mut data = String::new();
            loop {
                let mut line = String::new();
                let n = reader.read_line(&mut line).await.unwrap();
                if n == 0 {
                    break;
                }
                transcript.push_str(&line);
                let upper = line.trim().to_ascii_uppercase();
                if upper.starts_with("EHLO") || upper.starts_with("HELO") {
                    write_half
                        .write_all(b"250-localhost\r\n250 OK\r\n")
                        .await
                        .unwrap();
                } else if upper.starts_with("MAIL FROM") {
                    write_half.write_all(b"250 OK\r\n").await.unwrap();
                } else if upper.starts_with("RCPT TO") {
                    if reject_rcpt {
                        write_half
                            .write_all(b"550 5.1.1 mailbox unavailable\r\n")
                            .await
                            .unwrap();
                    } else {
                        write_half.write_all(b"250 OK\r\n").await.unwrap();
                    }
                } else if upper.starts_with("DATA") {
                    write_half
                        .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                        .await
                        .unwrap();
                    loop {
                        let mut dl = String::new();
                        let dn = reader.read_line(&mut dl).await.unwrap();
                        if dn == 0 || dl.trim_end_matches(['\r', '\n']) == "." {
                            break;
                        }
                        data.push_str(&dl);
                    }
                    write_half.write_all(b"250 OK queued\r\n").await.unwrap();
                } else if upper.starts_with("QUIT") {
                    write_half.write_all(b"221 Bye\r\n").await.unwrap();
                    break;
                } else if upper.starts_with("RSET") || upper.starts_with("NOOP") {
                    write_half.write_all(b"250 OK\r\n").await.unwrap();
                } else {
                    write_half.write_all(b"250 OK\r\n").await.unwrap();
                }
            }
            (transcript, data)
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(run_stub(listener, false));
        let transporter = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous("127.0.0.1")
            .port(port)
            .build();
        let svc = MailerService {
            transporter: Some(transporter),
            from_email: "noreply@example.com".to_string(),
            from_name: "Stepby".to_string(),
            enabled: true,
        };
        svc.send_text("b657@example.com", "b657 local subject", "b657-local-body")
            .await
            .expect("本地 SMTP 桩应接收成功");
        let (transcript, data) = tokio::time::timeout(std::time::Duration::from_secs(5), server)
            .await
            .expect("SMTP 桩超时")
            .expect("SMTP 桩任务");
        assert!(transcript.to_ascii_uppercase().contains("RCPT TO"));
        let normalized = data.replace("=\r\n", "").replace("=\n", "");
        assert!(
            normalized.contains("b657-local-body"),
            "DATA 段必须收到真实 HTML 正文，实际:\n{data}"
        );
        assert!(
            data.contains("b657 local subject"),
            "邮件必须带 Subject 头，实际:\n{data}"
        );

        // 失败边界：RCPT 被拒（550）时 send 必须返回 Err，不得伪装成功。
        let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port2 = listener2.local_addr().unwrap().port();
        let server2 = tokio::spawn(run_stub(listener2, true));
        let transporter2 = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous("127.0.0.1")
            .port(port2)
            .build();
        let svc2 = MailerService {
            transporter: Some(transporter2),
            from_email: "noreply@example.com".to_string(),
            from_name: "Stepby".to_string(),
            enabled: true,
        };
        let err = svc2
            .send("fail@example.com", "b657 reject", "<p>b657</p>")
            .await
            .expect_err("RCPT 550 必须导致投递失败");
        assert_eq!(
            err.code, 500,
            "SMTP 投递失败走统一内部错误码，实际 {}",
            err.code
        );
        let (transcript2, _) = tokio::time::timeout(std::time::Duration::from_secs(5), server2)
            .await
            .expect("SMTP 失败桩超时")
            .expect("SMTP 失败桩任务");
        assert!(transcript2.to_ascii_uppercase().contains("RCPT TO"));
    }

    // ==================== b659：SMTP STARTTLS / 465 隐式 TLS 双模式本地真实 TLS 桩 ====================
    //
    // 夹具证书仅用于本机 127.0.0.1 单元测试（有效期 2026-12-23 ~ 2036-12-20，CN=stepby-b659-test-ca，
    // SAN=IP:127.0.0.1,DNS:localhost）；对应私钥是一次性测试密钥，不用于任何部署环境。
    const B659_SMTP_TEST_CA_PEM: &str = r#"-----BEGIN CERTIFICATE-----
MIIDDDCCAfSgAwIBAgIUXpNmnVThRumcEzxMDBtc/gl6Iq4wDQYJKoZIhvcNAQEL
BQAwHjEcMBoGA1UEAwwTc3RlcGJ5LWI2NTktdGVzdC1jYTAeFw0yNjEyMjMwODI1
MDRaFw0zNjEyMjAwODI1MDRaMB4xHDAaBgNVBAMME3N0ZXBieS1iNjU5LXRlc3Qt
Y2EwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCau8gp+0XBnuWadKQM
3o6WMAS/41ToGYAh9rq7TEzBiGpsVpshs0lI0h6Gn94I1GY2Hq/E+V9QYOU4E2E6
d7/jy/bS+exONBvAPTpcDgX+tpH9iyibti9ZD6cKyPrvFkpMlBRcLgjHFKua0Bjc
+0jmrGv3ThkghPlCloI+xDb64cA7kgr3aWw6DjZG1kvV6oz5KB51O2otWGEg60iX
MnKHyG96Zt8DezZcW3giFaifmyDc3OGnkPlgYeuyFBhd0QeQxr8dZEvVWNu0uLUl
cbiz4UIt+HK83jY/aeLf3hflIv+X3lFO8craX2akpkdRzbLFQx2ZCkMiX3zZjQxI
gPaPAgMBAAGjQjBAMB0GA1UdDgQWBBTLp6r5EG8YrsP/0UezihIuAcC8qDAPBgNV
HRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjANBgkqhkiG9w0BAQsFAAOCAQEA
QGq8AjbJHXsHrNMpQun+wB1Hbed6HTaqyZXSzgjhxT8hrCpCXnib7LNrTOz8J7di
K61vSm1SaB8om2I/I8HsXQ//fYcnXJ8rJeIjydSqtc7VGGyJ0vR5Xw51AEojMC4z
WL0aBGFyCdpcRdKIuxFESQjq5YXwqfq6INJOwF1hMbQGVe3/Abz4ypy7IXyylcsT
HLLH8xpbbwWADVMdS/ZfYuzBbCp0N7CCQllO36lZIMWO9qfM8DZqVYFkZzK0SHz6
cKMb3MQ5/X4eYzYGiobK/xeTR9UVYJJQyMrGBiEUCsJCAD+F8iqyemfi0uCoNIww
6ZCAzspGq9Jb7veKGIptCg==
-----END CERTIFICATE-----
"#;
    const B659_SMTP_TEST_SERVER_CERT_PEM: &str = r#"-----BEGIN CERTIFICATE-----
MIIC3jCCAcagAwIBAgIUKVL0opcCEKnUZMIBRiEpEldIU+EwDQYJKoZIhvcNAQEL
BQAwHjEcMBoGA1UEAwwTc3RlcGJ5LWI2NTktdGVzdC1jYTAeFw0yNjEyMjMwODI1
MDRaFw0zNjEyMjAwODI1MDRaMBQxEjAQBgNVBAMMCTEyNy4wLjAuMTCCASIwDQYJ
KoZIhvcNAQEBBQADggEPADCCAQoCggEBAKvcYQx9KIxYIdBrQShjP2Hqy+AqXS7z
vQPduxu3EFbQ5WrC32B94PDovFHzytSjgqQZdVFLmf/fHZ+j6s5ed1Z4sMeQq+yL
ftij5nPzLQ91OgHI3rHTCeg4FSACzhcoOtuKEzMVhVKiqzxKFJsknI++sEuHjnqS
i3CKwMb7i05m5YVM+8KWT9nlluiyYoxTIh3AEUMLpjbrQaVatOBfPdNQbzPjKLRq
L/X0tHp0HWNoaE2AzOFmcQKWQuuGADTMP0tcddUV4CROQ85+Y1Ba5wM5AhgkEqKG
3w5kflgN3/hkEHDWr5HkmtPqKLAJlyQMesGW3LFLibpgyu5AgMWRmosCAwEAAaMe
MBwwGgYDVR0RBBMwEYcEfwAAAYIJbG9jYWxob3N0MA0GCSqGSIb3DQEBCwUAA4IB
AQBQbkgwDhlnFPlJzyt/iJZuqmTnLDxoZpNWxzv/RmkF7nxyUaWC8kRRICaK8BGw
622amHP2Aq+aaPmQE78VJCjTeBCMu+9My6wtQ1zcGhN5Cmt/YpcieNv3huZvdBEc
Zqt1Y7WbPYj8E1CB3Biqf/38pkEG+DR9EABoeerDsiavEsiYiW0rk0ekZGdSYDSo
GrXEm7BLhcLvPr5CrlJnnJ5NlyYt0T/V/AWZaTP4H00gM7O3fC7G6X5Q4iuQzkUN
jXLW/jQ5DqKxD3KLUsATtHlX/o50LIEKlU4SUN4B5DXhOAU4zERgW9eNnHbXogUj
QFWLdPtqr0Of9W5gJTpW1B+s
-----END CERTIFICATE-----
"#;
    const B659_SMTP_TEST_SERVER_KEY_PEM: &str = r#"-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCr3GEMfSiMWCHQ
a0EoYz9h6svgKl0u870D3bsbtxBW0OVqwt9gfeDw6LxR88rUo4KkGXVRS5n/3x2f
o+rOXndWeLDHkKvsi37Yo+Zz8y0PdToByN6x0wnoOBUgAs4XKDrbihMzFYVSoqs8
ShSbJJyPvrBLh456kotwisDG+4tOZuWFTPvClk/Z5ZbosmKMUyIdwBFDC6Y260Gl
WrTgXz3TUG8z4yi0ai/19LR6dB1jaGhNgMzhZnEClkLrhgA0zD9LXHXVFeAkTkPO
fmNQWucDOQIYJBKiht8OZH5YDd/4ZBBw1q+R5JrT6iiwCZckDHrBltyxS4m6YMru
QIDFkZqLAgMBAAECggEARMvG06OEaE3dV1uf7SVxmWZOr5D11VY/mz0W6fzJnx8n
Pyn8Flm9gmKABERVtPIxWTRRuLXNU1aCusV4uJyrI+PTTEfW8q1SnTFbDp5RMudn
zZAVyVRkGl/c4QAOdMmnafunPONIB/DTICK9he9NduNMGigM+ncQN4BrtBu8w6iX
cKd4ISOBLXfa18ZCuPUzyCDvLvAwBhB7Tkwb2tBliXe0k9ys5ywca53msiJ+b38E
H/eiuAWMz2HZhWe0JjUob7MVOusm1x/XC1v3MTraAvJ177bz8B7dfjxlSb4H5qQr
6av+tXqA4tuPiTZnImVRz68++4kULURzIdVm1+7zyQKBgQDlJ0bEX3CFMyu40rQ2
h50Y0PVEMIgtZs30JmuJA6yjAA/WOID0OsDkh0SWJ334PWlYNDFHhmXc8nDKGhe+
/EEb+S9hTq+u66DQ3dt6INGgfU7wdqx1px/VORJmVtq0wx85gIjLPFTOctCQ6J7M
5ANgNFdM4jEo31c+NLe2Foyp0wKBgQC//suirVFlzRcBhraJlkxlr9SSH+cqltbI
KaiflG0plBIkvMhcQruKnncvt7UlO0FCzWZFLLT+UfVnfrGu2X8G1p+IvBWzH70k
r/+S3j2fhPLT8+K2U/5kFxn1tpYEcnJmXEss6mGOS2I9CQvPhsDWeBoRwCSpTnNU
NmsxjP1haQKBgQDdnzHTBBbXzBiSBL4kKt5lvNoom+NoPZAce/fuqG4TqyCl5znY
euZJXwWXTxSGvCYhF0E90p67pIIvBDNJE8CIpGQNcUN6IgsDVj5JDGqRE///klbS
5tJjrnG8Jm4Y+sk9HLGwFWZT0DkknMXQlQkqxxRTmENBK1e+ItA2O/LI3wKBgQCx
i/FKXZahWphEzAvvjjLV8lTUUHZYdybl8UhDUmHkik6A9KcgUoHVvZcgZHU6meJO
4V0K6T3y1V3oOEweEnmanEzpiG1UuSwTSkJA0g4Qf0SDZsynqWLdslNKW2+9awyJ
xh2qypAuo12UbdIjNk0LyALrmVEN1ENog+564xPJyQKBgBRv7azHdZ+h9PcWQlPt
TsRXYl5gcIPDk0t44waNp7BhMJicQRJrKV2JnIiImWN49y7taFSFao9CWdLWsrTJ
3JmjmeRDQUmHJSt+8GqdEZJSKhVmb4BtZP+tP55syBR1ruQ5+DWz/0auEkrir4rr
68ueYlYtRirpfYAFAmb1ec7t
-----END PRIVATE KEY-----
"#;

    fn b659_tls_acceptor() -> tokio_rustls::TlsAcceptor {
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};
        // 单测进程没有走 main.rs 的 provider 安装；显式安装 aws-lc-rs（与生产同源），
        // 用 Once 避免并行测试重复安装的竞态。
        static B659_CRYPTO_INIT: std::sync::Once = std::sync::Once::new();
        B659_CRYPTO_INIT.call_once(|| {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        });
        let cert = CertificateDer::from_pem_slice(B659_SMTP_TEST_SERVER_CERT_PEM.as_bytes())
            .expect("b659 测试服务器证书可解析");
        let key = PrivateKeyDer::from_pem_slice(B659_SMTP_TEST_SERVER_KEY_PEM.as_bytes())
            .expect("b659 测试服务器私钥可解析");
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .expect("b659 测试 TLS ServerConfig 可构建");
        tokio_rustls::TlsAcceptor::from(Arc::new(config))
    }

    async fn b659_smtp_dialog<S>(
        stream: S,
        transcript: &mut String,
        data: &mut String,
        prefix: &str,
        send_greeting: bool,
    ) -> Result<(), String>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let (read_half, mut write_half) = tokio::io::split(stream);
        if send_greeting {
            // 隐式 TLS（465）在握手完成后由服务端先发 220 banner；
            // STARTTLS 升级后不得重发 banner（RFC 3207 客户端会立刻发 EHLO）。
            write_half
                .write_all(b"220 localhost ESMTP b659-implicit\r\n")
                .await
                .map_err(|e| format!("greeting: {e}"))?;
        }
        let mut reader = BufReader::new(read_half);
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader
                .read_line(&mut line)
                .await
                .map_err(|e| format!("stub read: {e}"))?;
            if n == 0 {
                break;
            }
            transcript.push_str(prefix);
            transcript.push_str(&line);
            let upper = line.trim().to_ascii_uppercase();
            if upper.starts_with("EHLO") || upper.starts_with("HELO") {
                write_half
                    .write_all(b"250-localhost\r\n250 OK\r\n")
                    .await
                    .map_err(|e| format!("stub write: {e}"))?;
            } else if upper.starts_with("MAIL FROM") || upper.starts_with("RCPT TO") {
                write_half
                    .write_all(b"250 OK\r\n")
                    .await
                    .map_err(|e| format!("stub write: {e}"))?;
            } else if upper.starts_with("DATA") {
                write_half
                    .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                    .await
                    .map_err(|e| format!("stub write: {e}"))?;
                loop {
                    let mut dl = String::new();
                    let dn = reader
                        .read_line(&mut dl)
                        .await
                        .map_err(|e| format!("stub data read: {e}"))?;
                    if dn == 0 || dl.trim_end_matches(['\r', '\n']) == "." {
                        break;
                    }
                    data.push_str(&dl);
                }
                write_half
                    .write_all(b"250 OK queued\r\n")
                    .await
                    .map_err(|e| format!("stub write: {e}"))?;
            } else if upper.starts_with("QUIT") {
                write_half
                    .write_all(b"221 Bye\r\n")
                    .await
                    .map_err(|e| format!("stub write: {e}"))?;
                break;
            } else if upper.starts_with("RSET") || upper.starts_with("NOOP") {
                write_half
                    .write_all(b"250 OK\r\n")
                    .await
                    .map_err(|e| format!("stub write: {e}"))?;
            } else {
                write_half
                    .write_all(b"250 OK\r\n")
                    .await
                    .map_err(|e| format!("stub write: {e}"))?;
            }
        }
        Ok(())
    }

    /// 本地 STARTTLS 收件桩：先明文 EHLO/STARTTLS 升级，再在 TLS 内完成 SMTP 对话。
    async fn b659_starttls_stub(
        listener: tokio::net::TcpListener,
        offer_starttls: bool,
    ) -> Result<(String, String), String> {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let (stream, _) = listener
            .accept()
            .await
            .map_err(|e| format!("accept: {e}"))?;
        let (read_half, mut write_half) = tokio::io::split(stream);
        let mut reader = BufReader::new(read_half);
        write_half
            .write_all(b"220 localhost ESMTP b659-starttls\r\n")
            .await
            .map_err(|e| format!("greeting: {e}"))?;
        let mut transcript = String::new();
        let mut data = String::new();
        loop {
            let mut line = String::new();
            let n = reader
                .read_line(&mut line)
                .await
                .map_err(|e| format!("plaintext read: {e}"))?;
            if n == 0 {
                break;
            }
            transcript.push_str("PLAIN:");
            transcript.push_str(&line);
            let upper = line.trim().to_ascii_uppercase();
            if upper.starts_with("EHLO") || upper.starts_with("HELO") {
                let reply: &[u8] = if offer_starttls {
                    b"250-localhost\r\n250-STARTTLS\r\n250 OK\r\n"
                } else {
                    b"250-localhost\r\n250 OK\r\n"
                };
                write_half
                    .write_all(reply)
                    .await
                    .map_err(|e| format!("ehlo reply: {e}"))?;
            } else if upper.starts_with("STARTTLS") {
                if !offer_starttls {
                    write_half
                        .write_all(b"502 command not implemented\r\n")
                        .await
                        .map_err(|e| format!("starttls reject: {e}"))?;
                    continue;
                }
                write_half
                    .write_all(b"220 2.0.0 Ready to start TLS\r\n")
                    .await
                    .map_err(|e| format!("starttls ready: {e}"))?;
                let read_half = reader.into_inner();
                let stream = read_half.unsplit(write_half);
                let tls = b659_tls_acceptor()
                    .accept(stream)
                    .await
                    .map_err(|e| format!("starttls handshake: {e}"))?;
                transcript.push_str("TLS_ACCEPTED\n");
                b659_smtp_dialog(tls, &mut transcript, &mut data, "TLS:", false).await?;
                return Ok((transcript, data));
            } else if upper.starts_with("MAIL FROM")
                || upper.starts_with("RCPT TO")
                || upper.starts_with("DATA")
            {
                // 未升级就试图发信：明确记录违规并拒绝，确保降级不会被误判为成功。
                transcript.push_str("PLAINTEXT_VIOLATION\n");
                write_half
                    .write_all(b"530 Must issue STARTTLS first\r\n")
                    .await
                    .map_err(|e| format!("plaintext reject: {e}"))?;
            } else if upper.starts_with("QUIT") {
                write_half
                    .write_all(b"221 Bye\r\n")
                    .await
                    .map_err(|e| format!("quit: {e}"))?;
                break;
            } else {
                write_half
                    .write_all(b"250 OK\r\n")
                    .await
                    .map_err(|e| format!("plaintext reply: {e}"))?;
            }
        }
        Ok((transcript, data))
    }

    /// 本地 465 隐式 TLS 收件桩：TCP 建连后立即 TLS 握手，再完成 SMTP 对话。
    async fn b659_implicit_tls_stub(
        listener: tokio::net::TcpListener,
    ) -> Result<(String, String), String> {
        let (stream, _) = listener
            .accept()
            .await
            .map_err(|e| format!("accept: {e}"))?;
        let tls = b659_tls_acceptor()
            .accept(stream)
            .await
            .map_err(|e| format!("implicit tls handshake: {e}"))?;
        let mut transcript = String::from("TLS_ACCEPTED\n");
        let mut data = String::new();
        b659_smtp_dialog(tls, &mut transcript, &mut data, "TLS:", true).await?;
        Ok((transcript, data))
    }

    fn b659_custom_ca_egress(ca_path: &std::path::Path) -> EgressTlsConfig {
        EgressTlsConfig {
            mode: "custom_ca".to_string(),
            ca_file: ca_path.to_string_lossy().to_string(),
            client_cert_file: String::new(),
            client_key_file: String::new(),
        }
    }

    fn b659_mailer_with_custom_tls(
        port: u16,
        starttls: bool,
        ca_path: &std::path::Path,
    ) -> MailerService {
        let egress = b659_custom_ca_egress(ca_path);
        let builder = build_custom_egress_smtp("127.0.0.1", port, starttls, &egress)
            .expect("b659 自定义 CA SMTP builder 必须可构建");
        MailerService {
            transporter: Some(builder.build()),
            from_email: "noreply@example.com".to_string(),
            from_name: "Stepby".to_string(),
            enabled: true,
        }
    }

    /// b659：STARTTLS 模式（587/自定义 CA）——明文 EHLO 广告 STARTTLS，升级为真实 TLS 后再投递，
    /// 明文阶段不得出现 MAIL FROM；同时验证 email 渠道成功指标递增。
    #[tokio::test]
    async fn b659_smtp_starttls_custom_ca_local_tls_stub_delivers() {
        let ca_path = std::env::temp_dir().join(format!(
            "stepby-b659-starttls-ca-{}.pem",
            std::process::id()
        ));
        std::fs::write(&ca_path, B659_SMTP_TEST_CA_PEM).expect("写测试 CA");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(b659_starttls_stub(listener, true));
        let svc = b659_mailer_with_custom_tls(port, true, &ca_path);
        let ok_before = crate::observability::metrics::MetricsRegistry::global()
            .notify_channel_delivery_count("email", "ok");
        svc.send_text(
            "b659-starttls@example.com",
            "b659 starttls",
            "b659-STARTTLS-BODY",
        )
        .await
        .expect("STARTTLS 本地 TLS 桩必须成功投递");
        let (transcript, data) = tokio::time::timeout(std::time::Duration::from_secs(5), server)
            .await
            .expect("STARTTLS 桩超时")
            .expect("STARTTLS 桩任务")
            .expect("STARTTLS 桩结果");
        assert!(
            transcript.to_ascii_uppercase().contains("PLAIN:STARTTLS"),
            "明文阶段必须先发起 STARTTLS，实际:\n{transcript}"
        );
        let tls_pos = transcript.find("TLS_ACCEPTED").expect("必须完成 TLS 升级");
        let plain_phase = transcript[..tls_pos].to_ascii_uppercase();
        assert!(
            !plain_phase.contains("MAIL FROM"),
            "STARTTLS 升级前不得发送邮件信封，实际:\n{transcript}"
        );
        assert!(
            transcript[tls_pos..]
                .to_ascii_uppercase()
                .contains("TLS:MAIL FROM"),
            "TLS 升级后必须完成 MAIL FROM，实际:\n{transcript}"
        );
        let normalized = data.replace("=\r\n", "").replace("=\n", "");
        assert!(
            normalized.contains("b659-STARTTLS-BODY"),
            "TLS 内 DATA 段必须收到真实正文，实际:\n{data}"
        );
        let ok_after = crate::observability::metrics::MetricsRegistry::global()
            .notify_channel_delivery_count("email", "ok");
        assert!(ok_after >= ok_before + 1, "email 成功指标必须递增");
        let _ = std::fs::remove_file(&ca_path);
    }

    /// b659：465 隐式 TLS 模式——TCP 建连后立即 TLS 握手，不存在明文 SMTP 阶段。
    #[tokio::test]
    async fn b659_smtp_implicit_tls_custom_ca_local_tls_stub_delivers() {
        let ca_path = std::env::temp_dir().join(format!(
            "stepby-b659-implicit-ca-{}.pem",
            std::process::id()
        ));
        std::fs::write(&ca_path, B659_SMTP_TEST_CA_PEM).expect("写测试 CA");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(b659_implicit_tls_stub(listener));
        let svc = b659_mailer_with_custom_tls(port, false, &ca_path);
        svc.send_text(
            "b659-implicit@example.com",
            "b659 implicit",
            "b659-IMPLICIT-BODY",
        )
        .await
        .expect("465 隐式 TLS 本地桩必须成功投递");
        let (transcript, data) = tokio::time::timeout(std::time::Duration::from_secs(5), server)
            .await
            .expect("隐式 TLS 桩超时")
            .expect("隐式 TLS 桩任务")
            .expect("隐式 TLS 桩结果");
        assert!(
            transcript.starts_with("TLS_ACCEPTED"),
            "465 模式必须先完成 TLS 握手，不得有明文阶段，实际:\n{transcript}"
        );
        assert!(
            !transcript.contains("PLAIN:"),
            "465 模式不得出现明文 SMTP 命令，实际:\n{transcript}"
        );
        assert!(
            transcript.to_ascii_uppercase().contains("TLS:MAIL FROM"),
            "TLS 内必须完成 MAIL FROM，实际:\n{transcript}"
        );
        let normalized = data.replace("=\r\n", "").replace("=\n", "");
        assert!(
            normalized.contains("b659-IMPLICIT-BODY"),
            "TLS 内 DATA 段必须收到真实正文，实际:\n{data}"
        );
        let _ = std::fs::remove_file(&ca_path);
    }

    /// b659：STARTTLS 严格失败边界——服务端不广告 STARTTLS 时，`starttls=true` 必须报错，
    /// 不得静默降级为明文投递；同时验证失败指标递增。
    #[tokio::test]
    async fn b659_smtp_starttls_required_refuses_plaintext_downgrade() {
        let ca_path = std::env::temp_dir().join(format!(
            "stepby-b659-downgrade-ca-{}.pem",
            std::process::id()
        ));
        std::fs::write(&ca_path, B659_SMTP_TEST_CA_PEM).expect("写测试 CA");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(b659_starttls_stub(listener, false));
        let svc = b659_mailer_with_custom_tls(port, true, &ca_path);
        let failed_before = crate::observability::metrics::MetricsRegistry::global()
            .notify_channel_delivery_count("email", "failed");
        let err = svc
            .send(
                "b659-downgrade@example.com",
                "b659 downgrade",
                "<p>b659</p>",
            )
            .await
            .expect_err("服务端不支持 STARTTLS 时必须失败");
        assert_eq!(err.code, 500, "投递失败应走统一内部错误码");
        let (transcript, data) = tokio::time::timeout(std::time::Duration::from_secs(5), server)
            .await
            .expect("降级桩超时")
            .expect("降级桩任务")
            .expect("降级桩结果");
        assert!(
            !transcript.to_ascii_uppercase().contains("MAIL FROM"),
            "STARTTLS 不可用时不得明文继续 MAIL FROM，实际:\n{transcript}"
        );
        assert!(
            !transcript.contains("PLAINTEXT_VIOLATION"),
            "不得发生明文投递违规，实际:\n{transcript}"
        );
        assert!(data.is_empty(), "不得有任何明文 DATA 落入收件桩");
        let failed_after = crate::observability::metrics::MetricsRegistry::global()
            .notify_channel_delivery_count("email", "failed");
        assert!(failed_after >= failed_before + 1, "email 失败指标必须递增");
        let _ = std::fs::remove_file(&ca_path);
    }

    #[tokio::test]
    async fn test_send_unreachable_smtp_times_out() {
        // P1 修复核心：慢/不可达 SMTP 必须在 MAIL_SEND_TIMEOUT 内返回 Err，而非无限挂起
        let svc = unreachable_service();
        assert!(svc.is_enabled(), "启用状态 is_enabled 必须为 true");
        let start = std::time::Instant::now();
        let res = svc.send("user@example.com", "主题", "<p>内容</p>").await;
        let elapsed = start.elapsed();
        assert!(
            res.is_err(),
            "不可达 SMTP 必须返回 Err（超时保护），实际: {:?}",
            res.ok()
        );
        // 不得超出超时上限过多（10s + 3s 余量），证明没有无限挂起
        assert!(
            elapsed < std::time::Duration::from_secs(13),
            "send 应在超时后快速返回，实际耗时 {:?}",
            elapsed
        );
    }
}
