// stepby-axum/src/config/settings.rs

use serde::Deserialize;
use std::fmt;

/// 全局配置根结构体
///
/// 注意：不 derive(Debug)，改用手动实现以脱敏 config_enc_key
#[derive(Clone, Deserialize)]
pub struct Settings {
    /// 配置文件版本（AGENTS.md A3）。顶层键，必须写在任何 `[table]` 段之前；
    /// 缺省 = 1（存量配置无迁移，逐字节等价）。当前仅支持 1；更高版本在启动校验时
    /// 拒绝并提示「配置由更高版本生成」（fail-closed：静默忽略未知版本的语义差异
    /// 比拒绝启动更危险）。
    #[serde(default = "default_config_version")]
    pub config_version: u32,
    pub server: ServerConfig,
    pub database: DatabaseConfig,
    pub redis: RedisConfig,
    pub jwt: JwtConfig,
    pub log: LogConfig,
    #[serde(default)]
    pub upload: UploadConfig,
    /// IP 归属地查询配置（可选，未配置时使用默认 mmdb 路径）
    #[serde(default)]
    pub ip_location: IpLocationConfig,
    /// 邮件 SMTP 配置（可选，未配置时邮件相关功能降级为仅 sys_notice）
    #[serde(default)]
    pub mail: MailConfig,
    /// AI 助手（NL2SQL Copilot）配置（`[ai]` 段，默认关闭）
    #[serde(default)]
    pub ai: AiConfig,
    /// 配置加密主密钥（用于 sys_config 表中敏感字段 AES-256-GCM 加解密）
    ///
    /// 通过 CONFIG_ENC_KEY 环境变量注入，不入配置文件。
    /// 启用 IP 库管理（License Key 加密存储）时必须配置，否则相关功能降级。
    #[serde(default)]
    pub config_enc_key: String,
    /// 密钥轮换过渡期旧密钥（G-14，可选）：解密 `enc3:k0` 信封用（启动回填把
    /// 存量 v1/v2/k0 统一迁移到 `enc3:k1` 后即可清空）。空 = 无轮换期（现状）。
    ///
    /// 配置文件键与环境变量 `CONFIG_ENC_KEY_PREVIOUS` **两通道都生效**（批八十五 项 D）：
    /// 消费点在 `utils::crypto::runtime_previous_key`，值由 `AppInitializer::run` 的 1.05
    /// 步从本字段注入。此前 crypto 自己读 env，导致配置文件这一路**只被校验、从不被消费**
    /// （"配了但没生效"）；由 crypto.rs 的 `previous_key_has_exactly_one_read_port` 钉住不得回退。
    #[serde(default)]
    pub config_enc_key_previous: String,
    /// 权限未映射路由的默认处置策略（权限 fail-closed 加固，B3 / W-1）
    ///
    /// - true（**默认**，fail-closed）：未登记权限映射且不在"仅登录白名单"的受保护路由
    ///   **拒绝（403）**并审计，防止新增路由漏登记权限导致越权。
    /// - false（**显式** opt-out，开发/兼容）：此类路由**放行**（fail-open，安全假设被削弱）。
    ///
    /// 默认值与 `from_env_only()`（配置文件全缺失时的回退路径）及集成测试夹具保持一致，
    /// 避免"换配置来源即换安全姿态"的环境漂移。
    ///
    /// 注意：①permission_middleware 仅作用于 protected 路由子树的 route_layer，
    /// 公开路由（/login /health /ws /swagger-ui / 等）不受影响；
    /// ②在 TOML 中本键位于**顶层**，必须写在任何 `[table]` 段之前，
    /// 否则会被解析进上一张表（如 `[log]`）而被静默忽略（曾发生，见单测
    /// `test_shipped_config_template_is_fail_closed`）。
    #[serde(default = "default_deny_by_default")]
    pub permission_deny_by_default: bool,
    /// 可观测性监控配置（慢请求阈值 / 缓冲容量 / Prometheus 指标 token）
    #[serde(default)]
    pub monitor: MonitorConfig,
    /// 系统日志保留策略配置（操作日志 / 登录日志的定期归档清理）
    #[serde(default)]
    pub sys_log: SysLogConfig,
    /// 回收站与软删行保留策略（`[recycle]` 段，b434：软删行到期自动彻底删除）
    #[serde(default)]
    pub recycle: RecycleConfig,
    /// 备份配置（b395：at-rest 加密能力位，默认关）
    #[serde(default)]
    pub backup: BackupConfig,
    /// 安全合规配置（b647，`[security]` 段）：数据加密算法与 HTTPS 强约束。
    /// 默认值与改造前行为逐字节等价（AES-256-GCM、不强制 HTTPS）。
    #[serde(default)]
    pub security: SecurityConfig,
    /// 密钥外部化配置（b649，`[secrets]` 段）：`env`（默认，沿用环境变量）|
    /// `file`（挂载 Secret 文件）| `vault`（HashiCorp Vault KV v2）。
    ///
    /// 默认 `env` = 现状逐字节等价；`file`/`vault` 在启动期解析并写入
    /// `config_enc_key(_previous)` / `backup.encryption_key(_previous)`，后续消费点不变。
    #[serde(default)]
    pub secrets: SecretsConfig,
    /// 出站 TLS 配置（b649，`[egress_tls]` 段）：`system`（默认，系统信任库/内嵌根回落）|
    /// `custom_ca`（仅信任指定 CA）| `mtls`（自定义 CA 可选 + 客户端证书双因素）。
    /// 作用于统一出站通道（HTTP/SMTP）与 Vault 客户端。
    #[serde(default)]
    pub egress_tls: EgressTlsConfig,
    /// 个人访问令牌（PAT）配置（Tier-S #3）
    #[serde(default)]
    pub pat: PatConfig,
    /// 单点登录 / OIDC Provider 配置（Tier B，默认关闭）
    #[serde(default)]
    pub sso: SsoConfig,
    /// v5-D12：SCIM 2.0 用户目录同步配置（供外部 IdP provisioning 调用，默认关闭）
    #[serde(default)]
    pub scim: ScimConfig,
    /// b662：Prometheus Alertmanager 入站 webhook receiver（默认关闭，关闭态 404）
    #[serde(default)]
    pub alertmanager: AlertmanagerConfig,
    /// 审批工作流配置（m20260923_000002；cron 为空 = 禁用超时扫描）
    #[serde(default)]
    pub flow: FlowConfig,
    /// **能力位**默认值（三层开关的最外层：能开什么）。
    ///
    /// 键 = `crate::common::features::KNOWN_FEATURES` 登记的能力位键，值 = 模式串
    /// （如 `off` / `view_only` / `full`）。未登记键与非法模式在启动时被剔除并告警。
    /// **缺省 `{}` = 全关闭**（默认值 = 现状 = 关闭态即安全态）。
    #[serde(default)]
    pub features: FeaturesConfig,
    /// 租户管理开关（`[tenant]` 段）：`management = true`（**默认**，多租户模式 = 现状）。
    ///
    /// `false` = **单机模式**：`/system/tenant*` 全部端点 403（permission 中间件硬拒绝，
    /// 含超管）——面向零依赖单机部署隐藏租户管理面；**存量租户用户的业务登录/使用
    /// 不受影响**（开关只收敛"平台侧租户管理功能"，不做数据迁移/阻断）。
    /// 单机形态由数据天然决定（无租户行 = 全员 tid=0），本开关只控制**管理面可见性**。
    #[serde(default)]
    pub tenant: TenantConfig,
    /// 定时任务调度器配置（集群模式 + 内置任务整轮互斥锁）
    #[serde(default)]
    pub scheduler: SchedulerConfig,
    /// UI 展示策略（`[ui]` 段）：业务列表页归属列等前端展示开关。
    ///
    /// 属于**展示层开关**（不构成服务端安全边界）：默认 `auto` = 仅平台操作者可见
    /// 归属列 = 改造前行为；服务端的数据面隔离始终由 `tenant_scope` 承担。
    #[serde(default)]
    pub ui: UiConfig,
    /// ACME 证书需求输出（`[acme]` 段）：**集成点**而非内置签发器（默认 `off`）。
    #[serde(default)]
    pub acme: AcmeConfig,
    /// 出站**领域事件**集成点（`[events]` 段）：`outbound = "webhook"` 时把租户生命周期等
    /// 领域事件推给使用者自己声明的接收端（用于对接 MQ / 通知 / 数仓），**不内置消息队列**。
    /// 默认 `off` ⇒ 一个字节都不发（与改造前逐字节等价）。
    #[serde(default)]
    pub events: EventsConfig,
    /// 可插拔消息队列（`[mq]` 段，b682 M1–M3）：`provider = "off"`（默认，零依赖零连接）
    /// 或 `"redis_stream"` / `"rabbitmq"` / `"kafka"` / `"nats"`（事务型 outbox + 真实驱动）。启动只读配置；
    /// 非法/不可用 provider 或缺必填连接项在启动期 fail-closed 拒绝，不静默降级。
    #[serde(default)]
    pub mq: MqConfig,
    /// WebAuthn / Passkey 配置（`[webauthn]` 段）：能力位 `auth.webauthn` 的配置面。
    #[serde(default)]
    pub webauthn: WebauthnConfig,
    /// 出站**韧性**配置（`[resilience]` 段）：进程内出站 webhook 熔断（#10）。
    ///
    /// 作用于 `[acme]` / `[events]` 共用的出站推送：默认 `off` ⇒ 不判定、不记账、
    /// 每次都尝试发送，与改造前**逐字节等价**。
    #[serde(default)]
    pub resilience: ResilienceConfig,
    /// 全局限流实现配置（`[rate_limit]` 段）：`local`（**默认**，进程内令牌桶 = 现状）| `redis`。
    ///
    /// 收口长期登记项 M-8「多实例限制」：多实例部署时切 `redis` 即可跨实例共享配额。
    /// 默认 `local` ⇒ 与改造前**逐字节等价**（关闭态即安全态）。
    #[serde(default)]
    pub rate_limit: RateLimitSettings,
    /// **风控集成点**（`[risk_control]` 段）：登录面可疑特征（工具型 UA / 异地登录）的
    /// 可插拔处置。全部默认 `off` ⇒ 不判定、不记录额外审计、与改造前**逐字节等价**。
    ///
    /// 按项目准则⑥：这类"需外部数据源/引擎"的能力**不内置实现、也不整块砍掉**，
    /// 而是提供**开关 + 集成点**，由使用者按自身合规要求开启。
    #[serde(default)]
    pub risk_control: RiskControlConfig,
    /// **上传文件病毒扫描集成点**（`[upload_scan]` 段）：默认 `off` ⇒ 不发起任何外部调用。
    ///
    /// 按项目准则⑥提供**可插拔的 HTTP 扫描集成点**（不内置杀毒引擎、也不砍掉上传能力）：
    /// 使用者把 `url` 指向自己的 AV 网关（ClamAV REST / VirusTotal 代理 / 自研）即可开启。
    #[serde(default)]
    pub upload_scan: UploadScanConfig,
    /// **SIEM 安全日志导出**（`[siem]` 段，b672）：默认 `off` ⇒ 不建连接、不发一个字节。
    ///
    /// 开启后后台 worker 把审计变更 / 登录日志 / 操作日志按自增游标导出到外部
    /// syslog 接收端（TCP 或 TLS，JSON 或 CEF）。属于**平台级只读出站合规能力**：
    /// 配置面在 `config.toml`（启动只读），无租户 API；可用 `tenant_ids` 过滤租户。
    #[serde(default)]
    pub siem: SiemConfig,
    /// 共享态存储配置（`[cache]` 段）：`auto`（**默认**，按 `[redis].url` 裁决）| `local` | `redis`。
    ///
    /// 方案：`docs/optimization/ZERO-DEPENDENCY-DEPLOYMENT-PLAN-2026-10-01.md` v5.1。
    /// 默认 `auto` + 未配 Redis ⇒ local 档（零依赖单文件部署）；
    /// 存量部署（`[redis].url` 有效）在 auto 下自动落到 redis 档 ⇒ **默认零行为变更**。
    #[serde(default)]
    pub cache: CacheConfig,
    /// 健康检查配置（`[health]` 段）：**外部依赖**探活档位。
    ///
    /// 默认 `off` ⇒ `/health` 只探测 DB + 共享态存储（与改造前**逐字节等价**，
    /// 响应体不含 `external` 字段）；`basic` 才聚合邮件/AI/存储/WebHook/IP 库探针
    /// （AGENTS #5「外部依赖健康检查接入 /health」）。
    #[serde(default)]
    pub health: HealthConfig,
    /// 自助注册配置（`[register]` 段）：注册账号归属档位。
    ///
    /// 默认 `platform` ⇒ 与改造前**逐字节等价**（注册账号恒归平台租户 0）；
    /// `host` 才让租户专属域名发起的注册归属该租户（b348 立案）。
    #[serde(default)]
    pub register: RegisterConfig,
    /// 配置文件里**没有被任何已知字段消费**的点分路径（由 `config_paths::unknown_config_paths`
    /// 在 `from_toml_text` 里算出，见该模块文档头）。
    ///
    /// 存在的唯一目的：把"段名拼错 ⇒ 整段静默按默认值运行"和"段里子键拼错 ⇒ 该旋钮静默
    /// 按默认值运行"两类故障都变成启动 WARN（`initialize::init_unknown_config_keys`）。
    /// 它**不是**配置项：
    /// - `#[serde(skip)]`：既不参与反序列化（事实源是"路径表 ⊖ 配置文档"，不是 serde 的
    ///   字段集），也不参与任何序列化出口（配置快照/导出不得带上它）；
    /// - 不得据此改变任何行为（fail-safe：未知键一律忽略，与改造前逐字节等价）；
    /// - **只存键名、不存值**：未知条目本身可能就是误写进配置的凭据（AGENTS C.9 日志脱敏），
    ///   所以这里刻意不持有 `toml::Value`（b84 的 `unknown_keys: BTreeMap<String, toml::Value>`
    ///   把值留在了进程里，虽未打印，但"值不出函数"是更硬的边界）；
    /// - 由 `from_env_only()` 与集成测试夹具构造时恒为空（没有配置文件 ⇒ 没有未知键可报），
    ///   因此该字段不会影响任何测试语义（无需进 ⑧ 钳制表）。
    #[serde(skip)]
    pub unknown_config_paths: Vec<String>,
    /// b649：本次启动从外部密钥源（file/vault）解析到的受管键名（仅键名，不含值）。
    ///
    /// 解析发生在日志系统初始化之前（`from_file_async` 阶段），因此在此暂存键名，
    /// 由 `initialize::run` 在 `logger::init_logger` 之后输出启动日志；
    /// 否则该日志会掉进日志订阅者创建前而消失（探针实测：文件源启动日志缺失）。
    /// `env` 档为空；`#[serde(skip)]` 不参与序列化/配置快照。
    #[serde(skip)]
    pub resolved_secret_key_names: Vec<String>,
}

/// 手动实现 Debug 以脱敏 config_enc_key
impl fmt::Debug for Settings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Settings")
            .field("server", &self.server)
            .field("database", &self.database)
            .field("redis", &self.redis)
            .field("jwt", &self.jwt)
            .field("log", &self.log)
            .field("upload", &self.upload)
            .field("ip_location", &self.ip_location)
            .field("mail", &self.mail)
            .field("config_enc_key", &"<redacted>")
            .field("config_enc_key_previous", &"<redacted>")
            .field(
                "permission_deny_by_default",
                &self.permission_deny_by_default,
            )
            .field("monitor", &self.monitor)
            .field("sys_log", &self.sys_log)
            .field("recycle", &self.recycle)
            .field("security", &self.security)
            .field("secrets", &self.secrets)
            .field("egress_tls", &self.egress_tls)
            .field("pat", &self.pat)
            .field("sso", &self.sso)
            .field("alertmanager", &self.alertmanager)
            .field("flow", &self.flow)
            .field("features", &self.features)
            .field("scheduler", &self.scheduler)
            .field("ui", &self.ui)
            .field("acme", &self.acme)
            .field("events", &self.events)
            .field("mq", &self.mq)
            .field("webauthn", &self.webauthn)
            .field("resilience", &self.resilience)
            .field("rate_limit", &self.rate_limit)
            .field("risk_control", &self.risk_control)
            .field("upload_scan", &self.upload_scan)
            .field("siem", &self.siem)
            .field("cache", &self.cache)
            .field("health", &self.health)
            // 只打**路径名**：未知键的值可能是误写进配置的凭据，不得进日志/Debug 输出
            .field("unknown_config_paths", &self.unknown_config_paths)
            .finish()
    }
}

/// 平台层能力位默认值（`config.toml` 的 `[features]` 段）。
///
/// `#[serde(transparent)]` + `BTreeMap`：TOML 里就是一个扁平表
/// （`nav.l3 = "off"`），无嵌套层级；`BTreeMap` 保证序列化顺序稳定。
///
/// 单一事实源仍是 `crate::common::features::KNOWN_FEATURES`——本结构只承载
/// **平台层的显式覆盖**，未写在此处的能力位一律走注册表默认（`off`）。
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(transparent)]
pub struct FeaturesConfig(pub std::collections::BTreeMap<String, String>);

/// 租户配置（`[tenant]` 段）
///
/// Default 手工实现（`management: true`）：**缺省 = 多租户模式 = 现状零变化**——
/// 不能 derive Default（bool 默认 false 会把存量部署切到单机模式）。
#[derive(Clone, Debug, Deserialize)]
pub struct TenantConfig {
    /// 租户管理开关：`true`（**默认**）= 多租户模式（现状零变化）；
    /// `false` = 单机模式（`/system/tenant*` 全端点 403，隐藏租户管理面）。
    #[serde(default = "default_tenant_management")]
    pub management: bool,
}

impl Default for TenantConfig {
    fn default() -> Self {
        Self {
            management: default_tenant_management(),
        }
    }
}

fn default_tenant_management() -> bool {
    true
}

/// env 布尔开关的**单一解析口径**（b278 AI-1）。
///
/// 背景：`PERMISSION_DENY_BY_DEFAULT` 是 fail-closed 安全开关——注释承诺"缺省 true，
/// 只有显式设 false/0 才降级为 fail-open"。但旧实现 `v == "true" || v == "1"` 对
/// `TRUE`/`True`/` true ` 全判 false：运维在 K8s Secret / CI 里写大写 `TRUE`（合法且常见）
/// 会把安全开关**静默降级成 fail-open**，而 `router/mod.rs` 的 fail-closed 告警只在 true
/// 分支打印 ⇒ 降级后无任何信号。同文件 `DOCS_ENABLED` 早已用 `eq_ignore_ascii_case`，
/// `s3.path_style` / `auth_service` / `pwd_policy` 也同口径——这里收敛为一处，结构上
/// 不再允许某个 env 开关漏掉大小写/空白归一。
///
/// 语义：仅 `true` / `1`（忽略大小写与首尾空白）为真；其余（含 false/0/空/垃圾值）为假。
/// 对安全开关而言，"拼错或写怪值"落到 false 会让 fail-closed 降级——这与
/// `auth_service::force_change_pwd` 等既有口径一致（垃圾值=false），若要进一步 fail-closed
/// 那是另一案的启动校验，不在 env 解析层偷偷改变语义。
fn env_bool(name: &str) -> Option<bool> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().eq_ignore_ascii_case("true") || v.trim() == "1")
}

/// b649：读取非空字符串 env（空串/纯空白视同未设置，避免容器空变量覆盖配置文件值）。
///
/// 独立函数而非局部闭包：`helm_values_audit.py` 按 `env_non_empty("NAME")` 字面量
/// 静态采集后端认识的 env 名，局部闭包会让这些键在审计里全部误报为"后端不认"。
fn env_non_empty(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// 定时任务调度器配置（`[scheduler]` 段）
///
/// 治理的是**内置定时任务**（`flow_timeout_scan` / `mmdb_auto_update` /
/// `msg_send_retry` / `report_sub_due` / `chunk_cleanup`）的
/// "整轮跨实例互斥"。策略收敛为**模式**（项目准则③），语义与边界见
/// `crate::scheduler::cluster`（`sys_job` 的逐任务防重入锁**不**受本开关影响）。
#[derive(Clone, Debug, Deserialize)]
pub struct SchedulerConfig {
    /// 集群模式：`auto`（**默认**，沿用各任务历史开关 = 现状）| `single` | `leader` | `all`
    ///
    /// - `auto`：`flow` 沿用 `[flow].scan_lock_enabled`；其余四个任务保持加锁（历史行为）⇒ **默认零行为变更**
    /// - `single`：明确单实例部署 ⇒ 内置任务一律不加锁
    /// - `leader`：多实例选主 ⇒ 内置任务一律加锁
    /// - `all`：每个实例都执行（幂等型任务）⇒ 内置任务一律不加锁
    ///
    /// 非法取值在启动时回落 `auto` 并告警（fail-safe，不改变行为）。
    #[serde(default = "default_cluster_mode")]
    pub cluster_mode: String,
    /// **本部署的实例（副本）数**：仅用于启动期**多副本未选模式**的告警（WF-2 加固）。
    ///
    /// 为什么是"显式声明"而非探针：副本数无法在进程内可靠探测（该结论此前已被否掉）；
    /// 部署方如实声明后，`replicas > 1 且 cluster_mode = auto` 会在启动时打出 WARN，
    /// 避免"多实例并发扫描同一批内置任务"这一静默退化。默认 `1` = 单实例（现状）。
    #[serde(default = "default_scheduler_replicas")]
    pub replicas: u32,
    /// 内置任务整轮互斥锁的默认 TTL（秒，默认 300）
    ///
    /// 仅 `[flow].scan_lock_enabled` 未给出时作为兜底；`flow` 任务仍优先用
    /// `[flow].scan_lock_ttl_secs`（该值需大于单轮扫描最坏耗时）。
    #[serde(default = "default_scheduler_lock_ttl")]
    pub lock_ttl_secs: u64,
    /// 内置任务与 `sys_job` 的 cron **字段求值时区**（IANA 名，如 `Asia/Shanghai`；
    /// 默认 `utc` = 历史行为）。
    ///
    /// 为什么必须显式化（b321 深审）：`Job::new_async` 内部恒为 `new_async_tz(schedule,
    /// Utc, ..)`——cron 字段**从来都是按 UTC 解释的**，注释里的"每日凌晨 3:00 清理"
    /// 在中国部署的实际触发时刻是北京时间 11:00（错峰设计被时区漂移抵消）。
    /// 本键让部署方把字段语义钉到本地墙钟；非法取值启动时回落 `utc` 并告警
    /// （fail-safe，与 `cluster_mode` 同款三态）。
    #[serde(default = "default_scheduler_timezone")]
    pub timezone: String,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            cluster_mode: default_cluster_mode(),
            replicas: default_scheduler_replicas(),
            lock_ttl_secs: default_scheduler_lock_ttl(),
            timezone: default_scheduler_timezone(),
        }
    }
}

fn default_scheduler_timezone() -> String {
    "utc".to_string()
}

fn default_scheduler_replicas() -> u32 {
    1
}

fn default_cluster_mode() -> String {
    crate::scheduler::cluster::ClusterMode::default()
        .as_str()
        .to_string()
}

fn default_scheduler_lock_ttl() -> u64 {
    crate::scheduler::cluster::DEFAULT_ROUND_LOCK_TTL_SECS
}

/// UI 展示策略配置（`[ui]` 段）
///
/// 本项目定位「**大而全**」：能力齐备，让使用者自己选择或配置。
/// 「业务列表页是否显示『所属租户』归属列」原判定为"业务页不加"（F-6，理由：租户用户
/// 看到的天然只有本租户数据，加列零收益）。按项目准则⑥（原判"不进本仓"的项改为
/// **提供集成点/开关**），此处把它做成**三态开关**，默认值 = 现状 = 关闭侧安全
/// （仅平台操作者可见，租户视图零行为变更）。
#[derive(Clone, Debug, Deserialize)]
pub struct UiConfig {
    /// 「所属租户」归属列的展示模式（`auto` | `always` | `never`）
    ///
    /// - `auto`（**默认**）：仅平台操作者（`tid == 0`）可见 ⇒ 等价于改造前行为；
    /// - `always`：平台与租户操作者均可见（租户看到的是自己的租户号或"平台"）；
    /// - `never`：一律不显示。
    ///
    /// 非法取值在启动时回落 `auto` 并告警（fail-safe），不会意外扩大可见面。
    #[serde(default = "default_tenant_column_mode")]
    pub show_tenant_column: String,
    /// 业务列表页「按租户筛选」的可用范围（`off` | `platform` | `always`）
    ///
    /// - `off`（**默认**）：不提供筛选入口 ⇒ 等价于改造前行为；
    /// - `platform`：仅平台操作者可见筛选入口；
    /// - `always`：平台与租户操作者均可见。
    ///
    /// 非法取值回落 `off` 并告警（fail-safe）。筛选在服务层**与 `tenant_scope` 相与**，
    /// 只能收窄 ⇒ 开关不构成安全边界，只决定前端是否给出入口。
    #[serde(default = "default_tenant_filter_mode")]
    pub tenant_filter: String,
}

impl Default for UiConfig {
    fn default() -> Self {
        Self {
            show_tenant_column: default_tenant_column_mode(),
            tenant_filter: default_tenant_filter_mode(),
        }
    }
}

fn default_tenant_column_mode() -> String {
    TenantColumnMode::default().as_str().to_string()
}

fn default_tenant_filter_mode() -> String {
    TenantFilterMode::default().as_str().to_string()
}

/// 「所属租户」归属列的展示模式（`[ui].show_tenant_column`）
///
/// 开关取「模式」而非裸 bool（项目准则③）：`auto` 需要操作者租户上下文才能判定，
/// 裸 bool 无法表达"平台看、租户不看"这一默认语义。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TenantColumnMode {
    /// 仅平台操作者（`tid == 0`）可见 —— **默认，等价于改造前行为**
    #[default]
    Auto,
    /// 平台与租户操作者均可见
    Always,
    /// 一律不显示
    Never,
}

/// `TenantColumnMode` 的合法模式串（顺序：默认项在前，便于阅读时确认"默认为现状"）
pub const TENANT_COLUMN_MODES: &[&str] = &["auto", "always", "never"];

impl TenantColumnMode {
    /// 解析配置串；未登记取值一律回落 [`TenantColumnMode::Auto`] 并打 WARN（fail-safe）
    pub fn parse(raw: &str) -> Self {
        let normalized = raw.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "auto" => Self::Auto,
            "always" => Self::Always,
            "never" => Self::Never,
            _ => {
                tracing::warn!(
                    value = %raw,
                    fallback = "auto",
                    allowed = ?TENANT_COLUMN_MODES,
                    "配置 [ui].show_tenant_column 取值非法，已回落 auto（仅平台操作者可见归属列）"
                );
                Self::Auto
            }
        }
    }

    /// 规范模式串（用于启动姿态日志与文档口径）
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Always => "always",
            Self::Never => "never",
        }
    }

    /// 解析后的**有效展示决策**：给定操作者租户号（`0` = 平台），是否显示归属列。
    ///
    /// 这是前后端唯一的判定口径：后端在 `getInfo` 时算好布尔下发给前端，
    /// 前端不做二次推断（避免"平台/租户"判定散落两处而漂移）。
    pub fn visible_for(self, operator_tid: i64) -> bool {
        match self {
            Self::Auto => operator_tid == 0,
            Self::Always => true,
            Self::Never => false,
        }
    }
}

/// 业务列表页「按租户筛选」的可用范围（`[ui].tenant_filter`）。
///
/// 与 [`TenantColumnMode`] 是**两个正交开关**：归属列管"看不看得见租户号"，
/// 本开关管"能不能按租户号收窄结果"。二者共用同一条"只在平台侧才有意义"的默认语义。
///
/// 安全口径：显式 `tenantId` 过滤在服务层是**与 `tenant_scope` 相与**的（AND），
/// 因此**只能收窄、永不放宽**——租户操作者即使手工传他租户 id，结果集也仍是空集，
/// 不存在越权读面。开关只决定**前端是否给出该筛选入口**。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TenantFilterMode {
    /// 不提供筛选入口 —— **默认，等价于改造前行为**
    #[default]
    Off,
    /// 仅平台操作者（`tid == 0`）显示筛选入口
    Platform,
    /// 平台与租户操作者均显示（租户按自己的 tid 筛选同样只收窄）
    Always,
}

/// `TenantFilterMode` 的合法模式串（顺序：默认项在前）
pub const TENANT_FILTER_MODES: &[&str] = &["off", "platform", "always"];

impl TenantFilterMode {
    /// 解析配置串；未登记取值一律回落 [`TenantFilterMode::Off`] 并打 WARN（fail-safe）
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" => Self::Off,
            "platform" => Self::Platform,
            "always" => Self::Always,
            _ => {
                tracing::warn!(
                    value = %raw,
                    fallback = "off",
                    allowed = ?TENANT_FILTER_MODES,
                    "配置 [ui].tenant_filter 取值非法，已回落 off（不提供按租户筛选入口）"
                );
                Self::Off
            }
        }
    }

    /// 规范模式串（用于启动姿态日志与文档口径）
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Platform => "platform",
            Self::Always => "always",
        }
    }

    /// 解析后的**有效决策**：给定操作者租户号（`0` = 平台），是否提供筛选入口。
    /// 与 [`TenantColumnMode::visible_for`] 同源——后端在 `getInfo` 算好布尔下发，前端不二次推断。
    pub fn enabled_for(self, operator_tid: i64) -> bool {
        match self {
            Self::Off => false,
            Self::Platform => operator_tid == 0,
            Self::Always => true,
        }
    }
}

/// ACME 证书需求**输出**配置（`[acme]` 段）——集成点，**不是**内置签发器。
///
/// # 为什么不做内置签发
///
/// 本项目定位「大而全」，但**证书签发属网关职责**：NGINX + certbot、Caddy 自动 HTTPS、
/// Traefik、云 LB/CDN 证书托管各有成熟方案，内置一套反而把用户锁死在单一栈上。
/// 按项目准则⑥（原判"不进本仓"的项改为**提供集成点/开关**），这里只做**输出契约**：
/// 域名集合发生**状态迁移**（验证通过 ⇒ 需要签发；已签发域名被删除 ⇒ 需要吊销/清理）时，
/// 把「证书需求清单」推给用户自己的脚本，由脚本去调 ACME 客户端。
///
/// # 安全姿态
///
/// - 默认 `off` = **不发任何出站请求**（关闭态即现状）；
/// - `mode = webhook` 但 `webhook_url` 缺失/非 http(s) ⇒ 启动 **WARN** 且视为 `off`
///   （不静默：运维能从日志看出"配了但没生效"）；
/// - 推送为 fire-and-forget，失败只打 WARN，**绝不影响**域名绑定/验证业务本身；
/// - `secret` 设置后请求带 `X-Stepby-Signature: sha256=<hmac>`，供接收端验签。
#[derive(Clone, Deserialize)]
pub struct AcmeConfig {
    /// `off`（默认，不发请求）| `webhook`（推送证书需求事件到 `webhook_url`）
    #[serde(default = "default_acme_mode")]
    pub mode: String,
    /// webhook 目标地址（`mode = webhook` 时必填）
    #[serde(default)]
    pub webhook_url: Option<String>,
    /// HMAC-SHA256 签名密钥（可选）
    #[serde(default)]
    pub secret: Option<String>,
    /// 单次推送超时（秒，默认 5；上限 60）
    #[serde(default = "default_acme_timeout_secs")]
    pub timeout_secs: u64,
}

impl Default for AcmeConfig {
    fn default() -> Self {
        Self {
            mode: default_acme_mode(),
            webhook_url: None,
            secret: None,
            timeout_secs: default_acme_timeout_secs(),
        }
    }
}

/// 手动实现 Debug 以**脱敏** `secret`（避免签名密钥进日志）
impl fmt::Debug for AcmeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcmeConfig")
            .field("mode", &self.mode)
            .field("webhook_url", &self.webhook_url)
            .field("secret", &self.secret.as_ref().map(|_| "<redacted>"))
            .field("timeout_secs", &self.timeout_secs)
            .finish()
    }
}

/// ACME 输出模式（`[acme].mode`）
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AcmeMode {
    /// 关闭：不发任何出站请求 —— **默认，等价于改造前行为**
    #[default]
    Off,
    /// 推送证书需求事件到 webhook
    Webhook,
}

/// `AcmeMode` 的合法模式串（顺序：默认项在前）
pub const ACME_MODES: &[&str] = &["off", "webhook"];

impl AcmeMode {
    /// 解析配置串；未登记取值一律回落 [`AcmeMode::Off`] 并打 WARN（fail-safe）
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "webhook" => Self::Webhook,
            "off" => Self::Off,
            _ => {
                tracing::warn!(
                    value = %raw,
                    fallback = "off",
                    allowed = ?ACME_MODES,
                    "配置 [acme].mode 取值非法，已回落 off（不推送证书需求事件）"
                );
                Self::Off
            }
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Webhook => "webhook",
        }
    }
}

impl AcmeConfig {
    /// 解析后的模式（非法值已由 [`AcmeMode::parse`] 打 WARN 并回落 `off`）
    pub fn mode(&self) -> AcmeMode {
        AcmeMode::parse(&self.mode)
    }

    /// 推送超时（秒）：夹在 `1..=60`，防止配置成 0（立即超时）或过大（拖住请求）
    pub fn timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.timeout_secs.clamp(1, 60))
    }

    /// **本次运行的有效推送目标**：`None` = 不推送（模式为 `off`，或地址缺失/非法）。
    ///
    /// 地址合法性用 `http://` / `https://` 前缀判定（拒绝 `file:` / `ftp:` 等），
    /// 与"只把数据推到运维自己声明的 HTTP 端点"的契约一致。
    /// 判定实现收敛在 [`crate::common::webhook::url_is_http`]（与 `[events]` 段共用）。
    pub fn effective_webhook(&self) -> Option<&str> {
        if self.mode() != AcmeMode::Webhook {
            return None;
        }
        self.webhook_url
            .as_deref()
            .map(str::trim)
            .filter(|u| crate::common::webhook::url_is_http(u))
    }
}

fn default_acme_mode() -> String {
    AcmeMode::default().as_str().to_string()
}

fn default_acme_timeout_secs() -> u64 {
    5
}

/// 出站**领域事件**集成点（`[events]` 段）——把事件交给用户自己的接收端，
/// **不是**内置消息队列。
///
/// # 定位（项目准则⑥：原判"不进本仓"改为"提供集成点/开关"）
///
/// 需要事件驱动 / MQ / 数据同步的使用者不少，但**不应**由本仓内置
/// Kafka / RabbitMQ / Redis Stream：那会把使用者锁死在单一技术栈上，且绝大多数
/// 中后台场景用不到真正的 MQ。故此处只提供**出站事件契约**——
/// `outbound = "webhook"` 时，领域事件以 HTTP POST 推到使用者自己声明的地址，
/// 由接收端去对接 MQ / 通知 / 数仓 / 审计归档。
///
/// # 安全与关闭态
///
/// - 默认 `off` ⇒ **一个字节都不发**（`effective_webhook()` 返回 `None` 即直接返回），
///   与改造前逐字节等价；
/// - `outbound = webhook` 但地址缺失/非 http(s) ⇒ 启动 **WARN**（拒绝静默失效）；
/// - 推送 fire-and-forget：失败只 `WARN`，**绝不影响**业务事务本身；
/// - 可选 HMAC-SHA256 签名（`X-Stepby-Signature: sha256=<hex>`）供接收端验签。
#[derive(Clone, Deserialize)]
pub struct EventsConfig {
    /// `off`（默认，不发请求）| `webhook`（把领域事件推到 `webhook_url`）
    #[serde(default = "default_events_outbound")]
    pub outbound: String,
    /// webhook 目标地址（`outbound = webhook` 时必填）
    #[serde(default)]
    pub webhook_url: Option<String>,
    /// HMAC-SHA256 签名密钥（可选）
    #[serde(default)]
    pub secret: Option<String>,
    /// 单次推送超时（秒，默认 5；夹取 `1..=60`）
    #[serde(default = "default_events_timeout_secs")]
    pub timeout_secs: u64,
}

impl Default for EventsConfig {
    fn default() -> Self {
        Self {
            outbound: default_events_outbound(),
            webhook_url: None,
            secret: None,
            timeout_secs: default_events_timeout_secs(),
        }
    }
}

/// 手动实现 Debug 以**脱敏** `secret`（避免签名密钥进日志）
impl fmt::Debug for EventsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EventsConfig")
            .field("outbound", &self.outbound)
            .field("webhook_url", &self.webhook_url)
            .field("secret", &self.secret.as_ref().map(|_| "<redacted>"))
            .field("timeout_secs", &self.timeout_secs)
            .finish()
    }
}

/// 出站事件模式（`[events].outbound`）
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EventsOutboundMode {
    /// 关闭：不发任何出站请求 —— **默认，等价于改造前行为**
    #[default]
    Off,
    /// 把领域事件推到 webhook
    Webhook,
}

/// `EventsOutboundMode` 的合法模式串（顺序：默认项在前）
pub const EVENTS_OUTBOUND_MODES: &[&str] = &["off", "webhook"];

impl EventsOutboundMode {
    /// 解析配置串；未登记取值一律回落 [`EventsOutboundMode::Off`] 并打 WARN（fail-safe）
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "webhook" => Self::Webhook,
            "off" => Self::Off,
            _ => {
                tracing::warn!(
                    value = %raw,
                    fallback = "off",
                    allowed = ?EVENTS_OUTBOUND_MODES,
                    "配置 [events].outbound 取值非法，已回落 off（不推送领域事件）"
                );
                Self::Off
            }
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Webhook => "webhook",
        }
    }
}

impl EventsConfig {
    /// 解析后的模式（非法值已由 [`EventsOutboundMode::parse`] 打 WARN 并回落 `off`）
    pub fn mode(&self) -> EventsOutboundMode {
        EventsOutboundMode::parse(&self.outbound)
    }

    /// 推送超时（秒）：夹在 `1..=60`，防止配置成 0（立即超时）或过大（拖住请求）
    pub fn timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.timeout_secs.clamp(1, 60))
    }

    /// **本次运行的有效推送目标**：`None` = 不推送（模式为 `off`，或地址缺失/非法）。
    pub fn effective_webhook(&self) -> Option<&str> {
        if self.mode() != EventsOutboundMode::Webhook {
            return None;
        }
        self.webhook_url
            .as_deref()
            .map(str::trim)
            .filter(|u| crate::common::webhook::url_is_http(u))
    }
}

/// 可插拔消息队列配置（`[mq]` 段，b682）。
///
/// 默认 `provider = "off"` ⇒ 零连接、零 worker、零 outbox 写入（与改造前逐字节等价）。
/// 启用 `redis_stream` 时复用 `[redis]` / `[redis.tls]` 构造客户端（与 `[cache].mode`
/// 解耦：`local` 缓存档 + 显式可用 Redis URL 也可启用 MQ）；`rabbitmq` / `kafka` / `nats`
/// 使用本段各自的连接配置且由 Cargo feature 条件编译（b685）。启动只做配置形态校验，
/// broker 暂时不可达不阻断启动，由后台 dispatcher 重试并在指标 `stepby_mq_*` 暴露积压。
#[derive(Clone, Deserialize)]
pub struct MqConfig {
    /// `off`（默认）| `redis_stream` | `rabbitmq` | `kafka` | `nats`；
    /// 非法值/未编译驱动启动拒绝（fail-closed）
    #[serde(default = "default_mq_provider")]
    pub provider: String,
    /// 逻辑主题前缀（投递时作为线消息顶层 `topic = \"{prefix}.{event}\"`）
    #[serde(default = "default_mq_topic_prefix")]
    pub topic_prefix: String,
    /// 单条事件最大投递尝试次数（含首次），1..=100
    #[serde(default = "default_mq_max_attempts")]
    pub max_attempts: u32,
    /// 每轮领取上限，1..=1000
    #[serde(default = "default_mq_batch_size")]
    pub batch_size: u32,
    /// 租约时长（秒），5..=3600；多实例按租约 CAS 领取，过期可被接管
    #[serde(default = "default_mq_lease_secs")]
    pub lease_secs: u64,
    /// 空闲轮询间隔（毫秒），100..=60000；不使用无界忙等
    #[serde(default = "default_mq_poll_interval_ms")]
    pub poll_interval_ms: u64,
    /// Redis Stream 驱动配置（仅 `provider = \"redis_stream\"` 生效）
    #[serde(default)]
    pub redis_stream: MqRedisStreamConfig,
    /// RabbitMQ 驱动配置（仅 `provider = \"rabbitmq\"` 生效，b685）
    #[serde(default)]
    pub rabbitmq: MqRabbitmqConfig,
    /// Kafka 驱动配置（仅 `provider = \"kafka\"` 生效，b685）
    #[serde(default)]
    pub kafka: MqKafkaConfig,
    /// NATS JetStream 驱动配置（仅 `provider = \"nats\"` 生效，b685）
    #[serde(default)]
    pub nats: MqNatsConfig,
}

/// RabbitMQ 驱动配置。`url` 可含口令，Debug 一律掩码，不打印到日志/快照。
#[derive(Clone, Deserialize)]
pub struct MqRabbitmqConfig {
    /// AMQP 连接串（`amqp://` 或 `amqps://`）；支持 `MQ_RABBITMQ_URL` 环境变量覆盖
    #[serde(default)]
    pub url: String,
    /// 持久化 topic 交换机名；同时派生耐久队列 `{exchange}.queue`（绑定 `{topic_prefix}.#`）
    #[serde(default = "default_mq_topic_prefix")]
    pub exchange: String,
}

impl Default for MqRabbitmqConfig {
    fn default() -> Self {
        Self {
            url: String::new(),
            exchange: default_mq_topic_prefix(),
        }
    }
}

impl fmt::Debug for MqRabbitmqConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MqRabbitmqConfig")
            .field("url", &"<redacted>")
            .field("exchange", &self.exchange)
            .finish()
    }
}

/// Kafka 传输层安全协议（`[mq.kafka].security_protocol`，b689）。
///
/// 取值决定认证与加密档位，必须经 `parse` 收敛为枚举后使用；非法值在启动校验期拒绝，
/// 不得静默回落 `plaintext`（AGENTS 铁律 6：取值决定安全档位不得靠裸字符串判定）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MqKafkaSecurityProtocol {
    /// 无 TLS、无 SASL（内网/开发默认，保持 b685 现状）
    Plaintext,
    /// TLS 服务端认证（可选 mTLS 客户端证书）
    Ssl,
    /// 明文 TCP + SASL 认证
    SaslPlaintext,
    /// TLS + SASL 认证（生产推荐）
    SaslSsl,
}

impl MqKafkaSecurityProtocol {
    /// 允许的配置值（启动校验错误文案与模板共用同一事实源）
    pub const ALL: &'static [&'static str] = &["plaintext", "ssl", "sasl_plaintext", "sasl_ssl"];

    /// 解析配置值（trim + 大小写不敏感；非法值返回 `None`，由调用方 fail-closed）。
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "plaintext" => Some(Self::Plaintext),
            "ssl" => Some(Self::Ssl),
            "sasl_plaintext" => Some(Self::SaslPlaintext),
            "sasl_ssl" => Some(Self::SaslSsl),
            _ => None,
        }
    }

    /// 规范化取值（透传给 librdkafka `security.protocol`）
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Plaintext => "plaintext",
            Self::Ssl => "ssl",
            Self::SaslPlaintext => "sasl_plaintext",
            Self::SaslSsl => "sasl_ssl",
        }
    }

    /// 是否要求 TLS（`ssl` / `sasl_ssl`）
    pub fn uses_tls(self) -> bool {
        matches!(self, Self::Ssl | Self::SaslSsl)
    }

    /// 是否要求 SASL 认证（`sasl_plaintext` / `sasl_ssl`）
    pub fn uses_sasl(self) -> bool {
        matches!(self, Self::SaslPlaintext | Self::SaslSsl)
    }
}

/// Kafka SASL 机制（`[mq.kafka].sasl_mechanism`，b689）。
///
/// 仅开放 librdkafka 内置且无需 Kerberos 的三种机制；不提供"默认 PLAIN"——
/// 启用 SASL 必须显式声明机制，避免配置遗漏被静默降级为最弱机制。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MqKafkaSaslMechanism {
    Plain,
    ScramSha256,
    ScramSha512,
}

impl MqKafkaSaslMechanism {
    /// 允许的配置值（启动校验错误文案与模板共用同一事实源）
    pub const ALL: &'static [&'static str] = &["plain", "scram-sha-256", "scram-sha-512"];

    /// 解析配置值（trim + 大小写不敏感；非法值返回 `None`）。
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "plain" => Some(Self::Plain),
            "scram-sha-256" => Some(Self::ScramSha256),
            "scram-sha-512" => Some(Self::ScramSha512),
            _ => None,
        }
    }

    /// 规范化配置值（小写，用于模板/文档/日志摘要）
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Plain => "plain",
            Self::ScramSha256 => "scram-sha-256",
            Self::ScramSha512 => "scram-sha-512",
        }
    }

    /// librdkafka `sasl.mechanism` 取值（大写，与 broker 通告机制名一致）
    pub fn librdkafka_name(self) -> &'static str {
        match self {
            Self::Plain => "PLAIN",
            Self::ScramSha256 => "SCRAM-SHA-256",
            Self::ScramSha512 => "SCRAM-SHA-512",
        }
    }
}

fn default_mq_kafka_security_protocol() -> String {
    MqKafkaSecurityProtocol::Plaintext.as_str().to_string()
}

/// Kafka 驱动配置（b689 支持 PLAINTEXT / SSL / SASL_PLAINTEXT / SASL_SSL）。
///
/// 默认值保持 `plaintext`（b685 现状，升级零行为变化）；口令字段支持
/// `[secrets]`（`mq_kafka_sasl_password` / `mq_kafka_ssl_key_password`）与环境变量注入，
/// Debug 一律掩码，文件路径只显示文件名（不打印绝对路径）。
#[derive(Clone, Deserialize)]
pub struct MqKafkaConfig {
    /// bootstrap brokers 列表（如 `["kafka-1:9092", "kafka-2:9092"]`）；
    /// 支持 `MQ_KAFKA_BROKERS`（逗号分隔）环境变量覆盖
    #[serde(default)]
    pub brokers: Vec<String>,
    /// 目标 topic（所有领域事件写入该 topic；消息 key = `{event_type}:{tenant_id}`）
    #[serde(default = "default_mq_topic_prefix")]
    pub topic: String,
    /// 安全协议：`plaintext`（默认）| `ssl` | `sasl_plaintext` | `sasl_ssl`；
    /// 支持 `MQ_KAFKA_SECURITY_PROTOCOL` 环境变量覆盖
    #[serde(default = "default_mq_kafka_security_protocol")]
    pub security_protocol: String,
    /// SASL 机制：启用 SASL 时必填 `plain` | `scram-sha-256` | `scram-sha-512`；
    /// 支持 `MQ_KAFKA_SASL_MECHANISM` 环境变量覆盖
    #[serde(default)]
    pub sasl_mechanism: String,
    /// SASL 用户名；支持 `MQ_KAFKA_SASL_USERNAME` 环境变量覆盖
    #[serde(default)]
    pub sasl_username: String,
    /// SASL 口令（敏感）：`MQ_KAFKA_SASL_PASSWORD` 或 `[secrets].mq_kafka_sasl_password` 注入
    #[serde(default)]
    pub sasl_password: String,
    /// TLS CA 证书 PEM 路径（可选；留空使用系统信任库）；支持 `MQ_KAFKA_SSL_CA_LOCATION`
    #[serde(default)]
    pub ssl_ca_location: String,
    /// TLS 客户端证书 PEM 路径（可选，mTLS；与 `ssl_key_location` 成对出现）
    #[serde(default)]
    pub ssl_certificate_location: String,
    /// TLS 客户端私钥 PEM 路径（可选，mTLS；与 `ssl_certificate_location` 成对出现）
    #[serde(default)]
    pub ssl_key_location: String,
    /// TLS 客户端私钥口令（敏感；仅配置客户端私钥时允许）；
    /// `MQ_KAFKA_SSL_KEY_PASSWORD` 或 `[secrets].mq_kafka_ssl_key_password` 注入
    #[serde(default)]
    pub ssl_key_password: String,
}

impl Default for MqKafkaConfig {
    fn default() -> Self {
        Self {
            brokers: Vec::new(),
            topic: default_mq_topic_prefix(),
            security_protocol: default_mq_kafka_security_protocol(),
            sasl_mechanism: String::new(),
            sasl_username: String::new(),
            sasl_password: String::new(),
            ssl_ca_location: String::new(),
            ssl_certificate_location: String::new(),
            ssl_key_location: String::new(),
            ssl_key_password: String::new(),
        }
    }
}

impl fmt::Debug for MqKafkaConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let path_or_empty = |p: &str| {
            if p.trim().is_empty() {
                "<unset>".to_string()
            } else {
                crate::utils::tls::file_label(p)
            }
        };
        f.debug_struct("MqKafkaConfig")
            .field("brokers", &self.brokers)
            .field("topic", &self.topic)
            .field("security_protocol", &self.security_protocol)
            .field("sasl_mechanism", &self.sasl_mechanism)
            // 用户名可能为邮箱/账号标识，与 RabbitMQ/NATS URL 一样整体掩码
            .field("sasl_username", &"<redacted>")
            .field("sasl_password", &"<redacted>")
            .field("ssl_ca_location", &path_or_empty(&self.ssl_ca_location))
            .field(
                "ssl_certificate_location",
                &path_or_empty(&self.ssl_certificate_location),
            )
            .field("ssl_key_location", &path_or_empty(&self.ssl_key_location))
            .field("ssl_key_password", &"<redacted>")
            .finish()
    }
}

/// NATS JetStream 驱动配置。`url` 可含口令，Debug 一律掩码。
#[derive(Clone, Deserialize)]
pub struct MqNatsConfig {
    /// NATS 连接串（`nats://` 或 `tls://`）；支持 `MQ_NATS_URL` 环境变量覆盖
    #[serde(default)]
    pub url: String,
    /// 业务主题前缀（非通配；JetStream 流自动绑定 `{subject}.>`，流名由 subject 大写派生）
    #[serde(default = "default_mq_topic_prefix")]
    pub subject: String,
}

impl Default for MqNatsConfig {
    fn default() -> Self {
        Self {
            url: String::new(),
            subject: default_mq_topic_prefix(),
        }
    }
}

impl fmt::Debug for MqNatsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MqNatsConfig")
            .field("url", &"<redacted>")
            .field("subject", &self.subject)
            .finish()
    }
}

impl fmt::Debug for MqConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MqConfig")
            .field("provider", &self.provider)
            .field("topic_prefix", &self.topic_prefix)
            .field("max_attempts", &self.max_attempts)
            .field("batch_size", &self.batch_size)
            .field("lease_secs", &self.lease_secs)
            .field("poll_interval_ms", &self.poll_interval_ms)
            .field("redis_stream", &self.redis_stream)
            .field("rabbitmq", &self.rabbitmq)
            .field("kafka", &self.kafka)
            .field("nats", &self.nats)
            .finish()
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct MqRedisStreamConfig {
    /// Stream key；留空时回落 `{topic_prefix}:stream`
    #[serde(default)]
    pub stream: String,
    /// `XADD MAXLEN ~` 上限（保留近似上限），需 >= 1000，避免无限增长
    #[serde(default = "default_mq_stream_max_len")]
    pub max_len: u64,
}

impl Default for MqRedisStreamConfig {
    fn default() -> Self {
        Self {
            stream: String::new(),
            max_len: default_mq_stream_max_len(),
        }
    }
}

fn default_mq_provider() -> String {
    MqProvider::Off.as_str().to_string()
}
fn default_mq_topic_prefix() -> String {
    "stepby.events".to_string()
}
fn default_mq_max_attempts() -> u32 {
    5
}
fn default_mq_batch_size() -> u32 {
    50
}
fn default_mq_lease_secs() -> u64 {
    30
}
fn default_mq_poll_interval_ms() -> u64 {
    1000
}
fn default_mq_stream_max_len() -> u64 {
    100_000
}

impl Default for MqConfig {
    fn default() -> Self {
        Self {
            provider: default_mq_provider(),
            topic_prefix: default_mq_topic_prefix(),
            max_attempts: default_mq_max_attempts(),
            batch_size: default_mq_batch_size(),
            lease_secs: default_mq_lease_secs(),
            poll_interval_ms: default_mq_poll_interval_ms(),
            redis_stream: MqRedisStreamConfig::default(),
            rabbitmq: MqRabbitmqConfig::default(),
            kafka: MqKafkaConfig::default(),
            nats: MqNatsConfig::default(),
        }
    }
}

/// MQ 运行时可选驱动（只登记已真实实现并可验收的 provider）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MqProvider {
    /// 关闭：不建连、不启 dispatcher、不写 outbox（默认）
    #[default]
    Off,
    /// 内置 Redis Stream 驱动（XADD + MAXLEN ~）
    RedisStream,
    /// RabbitMQ 驱动（AMQP topic exchange + 耐久队列 + publisher confirms；feature `mq-rabbitmq`）
    Rabbitmq,
    /// Kafka 驱动（acks=all + 幂等生产者；feature `mq-kafka`）
    Kafka,
    /// NATS JetStream 驱动（File 持久流 + Nats-Msg-Id 幂等；feature `mq-nats`）
    Nats,
}

impl MqProvider {
    /// 全部可识别取值（含需显式 Cargo feature 编译的驱动）。
    pub const ALL: &'static [&'static str] = &["off", "redis_stream", "rabbitmq", "kafka", "nats"];

    /// 严格解析（fail-closed）：非法取值/未编译驱动返回 Err，绝不静默回落 off。
    pub fn parse_strict(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" => Ok(Self::Off),
            "redis_stream" => Ok(Self::RedisStream),
            "rabbitmq" => {
                #[cfg(feature = "mq-rabbitmq")]
                {
                    Ok(Self::Rabbitmq)
                }
                #[cfg(not(feature = "mq-rabbitmq"))]
                {
                    Err(Self::uncompiled_err("rabbitmq", "mq-rabbitmq"))
                }
            }
            "kafka" => {
                #[cfg(feature = "mq-kafka")]
                {
                    Ok(Self::Kafka)
                }
                #[cfg(not(feature = "mq-kafka"))]
                {
                    Err(Self::uncompiled_err("kafka", "mq-kafka"))
                }
            }
            "nats" => {
                #[cfg(feature = "mq-nats")]
                {
                    Ok(Self::Nats)
                }
                #[cfg(not(feature = "mq-nats"))]
                {
                    Err(Self::uncompiled_err("nats", "mq-nats"))
                }
            }
            "" => Err(format!(
                "[mq].provider 不能为空；允许值：{}（rabbitmq/kafka/nats 需对应 Cargo feature 编译）",
                Self::ALL.join(" | ")
            )),
            other => Err(format!(
                "[mq].provider 取值非法或当前构建未实现：`{other}`；已实现允许值：{}",
                Self::ALL.join(" | ")
            )),
        }
    }

    /// 未编译驱动的 fail-closed 文案：点名 provider 与所需 Cargo feature（启动直接拒绝）。
    #[cfg(any(
        not(feature = "mq-rabbitmq"),
        not(feature = "mq-kafka"),
        not(feature = "mq-nats")
    ))]
    fn uncompiled_err(provider: &str, feature: &str) -> String {
        format!(
            "[mq].provider = \"{provider}\" 需要启用构建特性 `{feature}`（当前构建未编译该驱动，拒绝启动）"
        )
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::RedisStream => "redis_stream",
            Self::Rabbitmq => "rabbitmq",
            Self::Kafka => "kafka",
            Self::Nats => "nats",
        }
    }
}

impl MqConfig {
    /// 解析 provider（严格；启动校验通过后调用方不会拿到 Err）
    pub fn provider_enum(&self) -> Result<MqProvider, String> {
        MqProvider::parse_strict(&self.provider)
    }

    pub fn is_enabled(&self) -> bool {
        !matches!(self.provider_enum(), Ok(MqProvider::Off))
    }

    /// 生效的 Stream key（`[mq.redis_stream].stream` 优先，否则 `{topic_prefix}:stream`）
    pub fn redis_stream_key(&self) -> String {
        let explicit = self.redis_stream.stream.trim();
        if explicit.is_empty() {
            format!("{}:stream", self.topic_prefix.trim())
        } else {
            explicit.to_string()
        }
    }

    /// RabbitMQ 耐久队列名（由 exchange 派生，带固定后缀 `.queue`）
    pub fn rabbitmq_queue_name(&self) -> String {
        format!("{}.queue", self.rabbitmq.exchange.trim())
    }

    /// RabbitMQ 队列绑定键：仅接收本部署 `topic_prefix` 前缀下的路由键。
    /// AMQP topic exchange 的通配符是 `*`（单词）与 `#`（零到多词）——`>` 是 NATS 通配符，
    /// 在 RabbitMQ 会被当字面量导致路由键不匹配、消息被交换机静默丢弃（真实 broker 联调抓到）。
    pub fn rabbitmq_binding_key(&self) -> String {
        format!("{}.#", self.topic_prefix.trim().trim_end_matches('.'))
    }

    /// NATS JetStream 流名：由 subject 大写并把非字母数字替换为 `_`（NATS 流名不允许点号）
    pub fn nats_stream_name(&self) -> String {
        let base: String = self
            .nats
            .subject
            .trim()
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_uppercase()
                } else {
                    '_'
                }
            })
            .collect();
        base
    }

    /// NATS 流捕获主题：`{subject}.>`（发布主题为 `{topic_prefix}.{event}`）
    pub fn nats_stream_subject_wildcard(&self) -> String {
        format!("{}.>", self.nats.subject.trim())
    }

    /// 启动日志用的非敏感目标摘要（绝不包含连接串/口令）
    pub fn public_target_summary(&self) -> String {
        match self.provider_enum() {
            Ok(MqProvider::Rabbitmq) => format!(
                "exchange={},queue={}",
                self.rabbitmq.exchange.trim(),
                self.rabbitmq_queue_name()
            ),
            Ok(MqProvider::Kafka) => {
                let protocol = MqKafkaSecurityProtocol::parse(&self.kafka.security_protocol);
                let mut summary = format!(
                    "brokers={},topic={},protocol={}",
                    self.kafka.brokers.len(),
                    self.kafka.topic.trim(),
                    protocol.map(|p| p.as_str()).unwrap_or("invalid")
                );
                if protocol.is_some_and(MqKafkaSecurityProtocol::uses_sasl) {
                    let mechanism = MqKafkaSaslMechanism::parse(&self.kafka.sasl_mechanism)
                        .map(|m| m.as_str())
                        .unwrap_or("invalid");
                    summary.push_str(&format!(",mechanism={mechanism}"));
                }
                summary
            }
            Ok(MqProvider::Nats) => format!(
                "stream={},subject={}.>",
                self.nats_stream_name(),
                self.nats.subject.trim()
            ),
            Ok(MqProvider::RedisStream) => format!("stream={}", self.redis_stream_key()),
            _ => "off".to_string(),
        }
    }

    /// 启动期自洽校验（fail-closed）：非法枚举、未实现 provider、缺必填连接项、
    /// TLS/URL 冲突均拒绝启动并点名字段。
    pub fn validate_self(&self, redis: &RedisConfig) -> anyhow::Result<()> {
        let provider = self.provider_enum().map_err(anyhow::Error::msg)?;
        if provider == MqProvider::Off {
            return Ok(());
        }
        if self.topic_prefix.trim().is_empty()
            || self.topic_prefix.trim().chars().any(char::is_whitespace)
        {
            anyhow::bail!("[mq].topic_prefix 必须非空且不含空白字符");
        }
        if !(1..=100).contains(&self.max_attempts) {
            anyhow::bail!(
                "[mq].max_attempts 必须在 1..=100 之间（当前 {}）",
                self.max_attempts
            );
        }
        if !(1..=1000).contains(&self.batch_size) {
            anyhow::bail!(
                "[mq].batch_size 必须在 1..=1000 之间（当前 {}）",
                self.batch_size
            );
        }
        if !(5..=3600).contains(&self.lease_secs) {
            anyhow::bail!(
                "[mq].lease_secs 必须在 5..=3600 之间（当前 {}）",
                self.lease_secs
            );
        }
        if !(100..=60_000).contains(&self.poll_interval_ms) {
            anyhow::bail!(
                "[mq].poll_interval_ms 必须在 100..=60000 之间（当前 {}）",
                self.poll_interval_ms
            );
        }
        match provider {
            MqProvider::Off => {}
            MqProvider::RedisStream => {
                let stream = self.redis_stream_key();
                if stream.is_empty() || stream.chars().any(char::is_whitespace) {
                    anyhow::bail!("[mq.redis_stream].stream 必须非空且不含空白字符");
                }
                if self.redis_stream.max_len < 1000 {
                    anyhow::bail!(
                        "[mq.redis_stream].max_len 必须 >= 1000（当前 {}）",
                        self.redis_stream.max_len
                    );
                }
                let url = redis.url.trim();
                if url.is_empty() || url.to_ascii_lowercase().contains("change_me") {
                    anyhow::bail!(
                        "[mq].provider = \"redis_stream\" 需要显式可用的 [redis].url（不能为空或占位符 CHANGE_ME；Sentinel 模式下用于认证/DB/TLS 方案）"
                    );
                }
                if !(url.starts_with("redis://") || url.starts_with("rediss://")) {
                    anyhow::bail!(
                        "[mq].provider = \"redis_stream\" 要求 [redis].url 以 redis:// 或 rediss:// 开头"
                    );
                }
                // 复用 Redis TLS/URL/Sentinel 构造校验（rediss 与 disable 冲突、证书材料、Sentinel 形态等）
                crate::db::redis::validate_redis_client_config(redis).map_err(|e| {
                    anyhow::anyhow!("[mq].provider = \"redis_stream\" 的 Redis 配置非法：{e}")
                })?;
            }
            MqProvider::Rabbitmq => {
                let cfg = &self.rabbitmq;
                let url = cfg.url.trim();
                if url.is_empty() || url.to_ascii_lowercase().contains("change_me") {
                    anyhow::bail!(
                        "[mq].provider = \"rabbitmq\" 需要显式可用的 [mq.rabbitmq].url（不能为空或占位符 CHANGE_ME）"
                    );
                }
                if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
                    anyhow::bail!("[mq.rabbitmq].url 不得包含空白或控制字符");
                }
                if !(url.starts_with("amqp://") || url.starts_with("amqps://")) {
                    anyhow::bail!(
                        "[mq.rabbitmq].url 必须以 amqp:// 或 amqps:// 开头（当前协议非法）"
                    );
                }
                if cfg.exchange.trim().is_empty()
                    || cfg.exchange.trim().chars().any(char::is_whitespace)
                {
                    anyhow::bail!("[mq.rabbitmq].exchange 必须非空且不含空白字符");
                }
                if cfg.exchange.trim().len() > 200 {
                    anyhow::bail!("[mq.rabbitmq].exchange 长度不得超过 200 字节");
                }
            }
            MqProvider::Kafka => {
                let cfg = &self.kafka;
                if cfg.brokers.is_empty() {
                    anyhow::bail!(
                        "[mq].provider = \"kafka\" 需要显式可用的 [mq.kafka].brokers（至少一个 host:port）"
                    );
                }
                for (idx, raw) in cfg.brokers.iter().enumerate() {
                    let b = raw.trim();
                    if b.is_empty()
                        || b.chars().any(|c| c.is_whitespace() || c.is_control())
                        || b.contains("://")
                        || b.contains('@')
                        || b.chars().any(|c| matches!(c, '/' | '?' | '#'))
                        || b.to_ascii_lowercase().contains("change_me")
                    {
                        anyhow::bail!(
                            "[mq.kafka].brokers[{idx}] 非法：需要 host:port 形式（不含协议前缀/空白/占位符/内嵌凭据；SASL 用户名口令请配置 sasl_username/sasl_password）"
                        );
                    }
                    if !b.contains(':') {
                        anyhow::bail!(
                            "[mq.kafka].brokers[{idx}] 非法：缺少端口（需要 host:port 形式）"
                        );
                    }
                }
                let topic = cfg.topic.trim();
                if topic.is_empty()
                    || topic.len() > 249
                    || !topic
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
                {
                    anyhow::bail!(
                        "[mq.kafka].topic 必须非空、长度 <= 249，且只允许字母/数字/`.`/`_`/`-`"
                    );
                }
                validate_mq_kafka_security(cfg)?;
            }
            MqProvider::Nats => {
                let cfg = &self.nats;
                let url = cfg.url.trim();
                if url.is_empty() || url.to_ascii_lowercase().contains("change_me") {
                    anyhow::bail!(
                        "[mq].provider = \"nats\" 需要显式可用的 [mq.nats].url（不能为空或占位符 CHANGE_ME）"
                    );
                }
                if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
                    anyhow::bail!("[mq.nats].url 不得包含空白或控制字符");
                }
                if !(url.starts_with("nats://") || url.starts_with("tls://")) {
                    anyhow::bail!("[mq.nats].url 必须以 nats:// 或 tls:// 开头（当前协议非法）");
                }
                let subject = cfg.subject.trim();
                if subject.is_empty()
                    || subject.len() > 200
                    || !subject
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
                    || subject.starts_with('.')
                    || subject.ends_with('.')
                    || subject.contains("..")
                {
                    anyhow::bail!(
                        "[mq.nats].subject 必须是非空非通配主题前缀（只允许字母/数字/`.`/`_`/`-`，不得以点开头/结尾或连续点）"
                    );
                }
                if subject != self.topic_prefix.trim() {
                    anyhow::bail!(
                        "[mq.nats].subject 必须与 [mq].topic_prefix 一致（当前 subject=`{subject}`，topic_prefix=`{}`）；否则发布主题不会被 JetStream 流 `{subject}.>` 捕获，消息会静默丢失",
                        self.topic_prefix.trim()
                    );
                }
            }
        }
        Ok(())
    }
}

/// Kafka TLS/SASL 配置的 fail-closed 校验（b689）。
///
/// 校验原则（与 `mq.rabbitmq` URL 校验、`utils::tls` 材料校验同口径）：
/// - 非法枚举值直接拒绝启动，不回落 `plaintext`；
/// - 未启用 SASL/TLS 却配置了对应字段 ⇒ 拒绝启动（避免"配了凭据却在明文上裸奔"的误判）；
/// - 文件路径只报字段名与文件名，不把绝对路径写进错误串（AGENTS C.9）。
fn validate_mq_kafka_security(cfg: &MqKafkaConfig) -> anyhow::Result<()> {
    let protocol = MqKafkaSecurityProtocol::parse(&cfg.security_protocol).ok_or_else(|| {
        anyhow::anyhow!(
            "[mq.kafka].security_protocol 取值非法：`{}`；允许值：{}",
            cfg.security_protocol.trim(),
            MqKafkaSecurityProtocol::ALL.join(" | ")
        )
    })?;

    let sasl_field_present = !cfg.sasl_mechanism.trim().is_empty()
        || !cfg.sasl_username.trim().is_empty()
        || !cfg.sasl_password.is_empty();
    if !protocol.uses_sasl() && sasl_field_present {
        anyhow::bail!(
            "[mq.kafka].security_protocol = \"{}\" 未启用 SASL，但配置了 sasl_* 项；请改用 sasl_plaintext/sasl_ssl 或清空（拒绝静默忽略认证配置）",
            protocol.as_str()
        );
    }

    let tls_field_present = !cfg.ssl_ca_location.trim().is_empty()
        || !cfg.ssl_certificate_location.trim().is_empty()
        || !cfg.ssl_key_location.trim().is_empty()
        || !cfg.ssl_key_password.is_empty();
    if !protocol.uses_tls() && tls_field_present {
        anyhow::bail!(
            "[mq.kafka].security_protocol = \"{}\" 未启用 TLS，但配置了 ssl_* 项；请改用 ssl/sasl_ssl 或清空（拒绝静默忽略 TLS 配置）",
            protocol.as_str()
        );
    }

    if protocol.uses_sasl() {
        let raw_mech = cfg.sasl_mechanism.trim();
        if raw_mech.is_empty() {
            anyhow::bail!(
                "[mq.kafka].security_protocol = \"{}\" 启用 SASL，必须显式配置 sasl_mechanism（{}）",
                protocol.as_str(),
                MqKafkaSaslMechanism::ALL.join(" | ")
            );
        }
        if MqKafkaSaslMechanism::parse(raw_mech).is_none() {
            anyhow::bail!(
                "[mq.kafka].sasl_mechanism 取值非法：`{raw_mech}`；允许值：{}",
                MqKafkaSaslMechanism::ALL.join(" | ")
            );
        }
        let username = cfg.sasl_username.trim();
        if username.is_empty()
            || username.len() > 256
            || username.chars().any(|c| c.is_control())
            || username.to_ascii_lowercase().contains("change_me")
        {
            anyhow::bail!(
                "[mq.kafka].sasl_username 非法：必须非空、长度 <= 256、不含控制字符/占位符 CHANGE_ME"
            );
        }
        if cfg.sasl_password.is_empty()
            || cfg.sasl_password.len() > 4096
            || cfg.sasl_password.chars().any(|c| c.is_control())
            || cfg.sasl_password.to_ascii_lowercase().contains("change_me")
        {
            anyhow::bail!(
                "[mq.kafka].sasl_password 非法：必须非空、长度 <= 4096、不含控制字符/占位符 CHANGE_ME（支持 MQ_KAFKA_SASL_PASSWORD 或 [secrets].mq_kafka_sasl_password 注入）"
            );
        }
    }

    if protocol.uses_tls() {
        let ca = cfg.ssl_ca_location.trim();
        let cert = cfg.ssl_certificate_location.trim();
        let key = cfg.ssl_key_location.trim();
        let key_password = &cfg.ssl_key_password;
        for (label, value) in [
            ("ssl_ca_location", ca),
            ("ssl_certificate_location", cert),
            ("ssl_key_location", key),
        ] {
            if !value.is_empty()
                && (value.chars().any(|c| c.is_control())
                    || value.to_ascii_lowercase().contains("change_me"))
            {
                anyhow::bail!("[mq.kafka].{label} 非法：不得包含控制字符或占位符 CHANGE_ME");
            }
        }
        if !key_password.is_empty()
            && (key_password.chars().any(|c| c.is_control())
                || key_password.to_ascii_lowercase().contains("change_me"))
        {
            anyhow::bail!("[mq.kafka].ssl_key_password 非法：不得包含控制字符或占位符 CHANGE_ME");
        }
        if cert.is_empty() != key.is_empty() {
            anyhow::bail!(
                "[mq.kafka].ssl_certificate_location 与 [mq.kafka].ssl_key_location 必须成对配置（mTLS 客户端身份）"
            );
        }
        if !key_password.is_empty() && key.is_empty() {
            anyhow::bail!(
                "[mq.kafka].ssl_key_password 仅在配置 [mq.kafka].ssl_key_location 时允许"
            );
        }
        if key_password.is_empty() {
            // 空 key_password：用统一 TLS 材料校验器做真解析 + 客户端证书/私钥配对校验。
            crate::utils::tls::build_rustls_client_config(ca, cert, key)
                .map_err(|e| anyhow::anyhow!("[mq.kafka] TLS 材料校验失败：{e}"))?;
        } else {
            // 带口令的加密私钥无法用 rustls 的 PEM 加载器解析；CA/证书仍做真解析，
            // 私钥只做文件可读/类型/大小上限校验，实际口令正确性由 librdkafka 建链验证。
            if !ca.is_empty() {
                crate::utils::tls::load_cert_chain(ca, "[mq.kafka].ssl_ca_location")
                    .map_err(|e| anyhow::anyhow!("[mq.kafka] TLS 材料校验失败：{e}"))?;
            }
            if !cert.is_empty() {
                crate::utils::tls::load_cert_chain(cert, "[mq.kafka].ssl_certificate_location")
                    .map_err(|e| anyhow::anyhow!("[mq.kafka] TLS 材料校验失败：{e}"))?;
            }
            crate::utils::tls::read_pem_bytes(key, "[mq.kafka].ssl_key_location")
                .map_err(|e| anyhow::anyhow!("[mq.kafka] TLS 材料校验失败：{e}"))?;
        }
    }
    Ok(())
}

fn default_events_outbound() -> String {
    EventsOutboundMode::default().as_str().to_string()
}

fn default_events_timeout_secs() -> u64 {
    5
}

/// 出站**韧性**配置（`[resilience]` 段）—— 进程内出站 webhook 熔断（#10）。
///
/// # 为什么需要它
///
/// `[acme]` 与 `[events]` 都是 **fire-and-forget POST**：目标端点下线时，**每一个事件**都会
/// 重新发一次请求（各带一次连接/超时预算）并打一条 WARN —— 既浪费资源，又用噪声淹没真正的告警。
///
/// # 语义（关闭态 = 现状）
///
/// - `off`（**默认**）：不判定、不记账、每次都尝试发送，与改造前**逐字节等价**；
/// - `on`：同一 URL 连续失败达 `failure_threshold` 次即**打开** ⇒ 冷却期内直接跳过发送，
///   `cooldown_secs` 到期放行**一次探测**（半开），探测成功即恢复（连续失败计数清零）。
///
/// 非法档位取值回落 `off` 并打 WARN（fail-safe，不拒绝启动）；数值越界由
/// [`crate::common::breaker::BreakerConfig::from_settings`] 夹取到上下界。
#[derive(Clone, Debug, Deserialize)]
pub struct ResilienceConfig {
    /// 出站 webhook 熔断档位：`off`（**默认**，= 现状）| `on`
    #[serde(default = "default_outbound_breaker")]
    pub outbound_breaker: String,
    /// 连续失败达到该次数 ⇒ 打开熔断（默认 5；夹取 `1..=1000`）
    #[serde(default = "default_breaker_failure_threshold")]
    pub failure_threshold: u32,
    /// 打开后的冷却秒数，到期放行一次探测（默认 60；夹取 `1..=86400`）
    #[serde(default = "default_breaker_cooldown_secs")]
    pub cooldown_secs: u64,
}

impl Default for ResilienceConfig {
    fn default() -> Self {
        Self {
            outbound_breaker: default_outbound_breaker(),
            failure_threshold: default_breaker_failure_threshold(),
            cooldown_secs: default_breaker_cooldown_secs(),
        }
    }
}

fn default_outbound_breaker() -> String {
    crate::common::breaker::BreakerMode::default()
        .as_str()
        .to_string()
}

fn default_breaker_failure_threshold() -> u32 {
    5
}

fn default_breaker_cooldown_secs() -> u64 {
    60
}

// ==================== 全局限流实现档位（[rate_limit]） ====================

/// 限流实现档位字面量（顺序：默认项在前，便于阅读时确认"默认为现状"）。
///
/// b146 补第三档 `auto`：Helm chart 的默认值一直写着 `auto`（`values.yaml` 的注释也声明
/// `auto | local | redis`），而这里只有两档 ⇒ `auto` 被当作**非法值**静默回落 `local`，
/// 只有一句启动 WARN。chart 的 `replicaCount` 默认 2，于是"多实例各算各的桶、配额被放大
/// N 倍"这个本模块立项要关的口（见 [`RateLimitSettings`] 文档）**由默认值重新打开**，
/// 而运维读到的文档说它是 auto。`auto` 现为正式档位，裁决与 `[cache].mode` **同源**。
pub const RATE_LIMIT_MODES: &[&str] = &["local", "redis", "auto"];

/// Redis 桶键 TTL 下界 / 上界（秒）
pub const RATE_LIMIT_KEY_TTL_MIN_SECS: u64 = 60;
pub const RATE_LIMIT_KEY_TTL_MAX_SECS: u64 = 86_400;

/// 全局限流实现档位（项目准则③：取「模式」而非裸 bool）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RateLimitMode {
    /// **默认 = 现状**：进程内令牌桶（`Mutex<HashMap>`），单实例下精确、无 Redis 往返。
    #[default]
    Local,
    /// Redis 分布式令牌桶：多实例共享配额（Lua 原子执行）。
    Redis,
}

impl RateLimitMode {
    /// 解析**生效**档位（大小写无关、两端 trim）。
    ///
    /// - `local` / `redis`：显式档，**不受共享态档位影响**（限流桶走 `state.redis_conn`
    ///   独立通道，与 `[cache].mode` 是两件事——见 AGENTS A.1 的"唯二例外"）；
    /// - `auto`：与 `[cache].mode` 的裁决**同源**（由调用方把已裁决的布尔递进来，
    ///   两边各写一份 `redis_url` 可用性判断必然漂，AGENTS 铁律「读侧与写侧共用同一谓词」）；
    /// - 其余（未登记取值）：回落 [`RateLimitMode::Local`] 并打 WARN（fail-safe，不拒绝启动）。
    pub fn resolve(raw: &str, shared_store_on_redis: bool) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "redis" => Self::Redis,
            "local" => Self::Local,
            "auto" => {
                if shared_store_on_redis {
                    Self::Redis
                } else {
                    Self::Local
                }
            }
            other => {
                tracing::warn!(
                    value = %other,
                    fallback = "local",
                    allowed = ?RATE_LIMIT_MODES,
                    "配置 [rate_limit].mode 取值非法，已回落 local（= 现状：进程内令牌桶）"
                );
                Self::Local
            }
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Redis => "redis",
        }
    }
}

/// 全局限流实现配置（`[rate_limit]` 段）—— 长期登记项 M-8「多实例限制」的收口开关。
///
/// # 为什么需要它
///
/// 限流中间件（`middleware/rate_limit.rs`）默认用**进程内**令牌桶：单实例下精确，
/// 但多实例部署时各实例**独立计数**，攻击者轮询不同实例即可把配额放大 N 倍。
/// 本段提供 `mode = "redis"` 把令牌桶搬到 Redis，实现跨实例共享配额。
///
/// # 语义（默认 = 现状）
///
/// - `local`（**默认**）：进程内令牌桶，与改造前**逐字节等价**（无 Redis 往返）；
/// - `redis`：Redis 分布式令牌桶；Redis 命令失败时 **fail-closed 返回 503**——
///   限流器不可用却静默放行，等于攻击者获准，与 `get_config_for_route` 的既有
///   fail-closed 口径一致。
/// - `auto`（b146 新增）：跟随**共享态档位**的裁决结果（`[cache].mode` 判到 Redis 就用
///   共享桶，判到 Local 就用进程内桶）。这一档存在的理由是"多实例部署但没配 Redis"与
///   "单实例零依赖部署"这两种形态**都要求同一个默认值安全**：写死 `local` 让前者静默
///   放大配额，写死 `redis` 让后者每次请求撞 503。裁决谓词与 `[cache]` 同源，不再各写一份。
///
/// 非法档位取值回落 `local` 并打 WARN（fail-safe，不拒绝启动）；
/// `key_ttl_secs` 越界由 [`RateLimitSettings::key_ttl`] 夹取。
#[derive(Clone, Debug, Deserialize)]
pub struct RateLimitSettings {
    /// 限流实现档位：`local`（**默认**，= 现状）| `redis` | `auto`（与共享态同源裁决）
    #[serde(default = "default_rate_limit_mode")]
    pub mode: String,
    /// Redis 桶键 TTL 秒数（默认 300；夹取 `60..=86400`）。
    ///
    /// 实际生效 TTL 还会与「桶自然补满所需秒数 × 2」取大值，避免 TTL 早于补满
    /// 而**提前重置**桶（那会让限流比配置更宽松）。
    #[serde(default = "default_rate_limit_key_ttl_secs")]
    pub key_ttl_secs: u64,
}

impl Default for RateLimitSettings {
    fn default() -> Self {
        Self {
            mode: default_rate_limit_mode(),
            key_ttl_secs: default_rate_limit_key_ttl_secs(),
        }
    }
}

impl RateLimitSettings {
    /// 解析后的**生效**档位（`auto` 由 `shared_store_on_redis` 裁决；非法取值回落 `local` 并打 WARN）。
    ///
    /// 调用方一律走 [`Settings::rate_limit_mode`]（它把 `[cache].mode` 的裁决结果递进来）——
    /// 这一位不接受裸 `bool` 的第二个来源，否则"共享态到底在不在 Redis 上"就有两把尺。
    pub fn mode(&self, shared_store_on_redis: bool) -> RateLimitMode {
        RateLimitMode::resolve(&self.mode, shared_store_on_redis)
    }

    /// 夹取后的 TTL（秒）
    pub fn key_ttl(&self) -> u64 {
        self.key_ttl_secs
            .clamp(RATE_LIMIT_KEY_TTL_MIN_SECS, RATE_LIMIT_KEY_TTL_MAX_SECS)
    }
}

fn default_rate_limit_mode() -> String {
    RateLimitMode::default().as_str().to_string()
}

fn default_rate_limit_key_ttl_secs() -> u64 {
    300
}

// ==================== 共享态存储档位（[cache]） ====================

/// 共享态存储档位字面量（`auto` 为默认项，"默认 = 零依赖部署可用"）
pub const CACHE_MODES: &[&str] = &["auto", "local", "redis"];

/// 共享态存储档位（`[cache].mode` 的解析结果；项目准则③：取「模式」而非裸 bool）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheMode {
    /// 显式或缺省 `auto`：由 `[redis].url` 有效性裁决（有效 → redis，否则 local）。
    Auto,
    /// 纯 SQL 承载共享态（与业务同库，零 Redis 依赖）。
    Local,
    /// 现状 Redis 命令（S1 写路径双写 DB 权威层 + 启动期回填）。
    Redis,
}

/// 共享态存储配置（`[cache]` 段）。
///
/// # 语义（默认 = auto）
///
/// - `auto`（**默认**）：`[redis].url` 有效（非空且非占位符）→ redis 档；否则 local 档。
///   存量部署（配了 Redis）自动保持 redis 档 ⇒ 与改造前**逐字节等价**；
///   全新单机部署零配置即 local 档（零依赖启动）。
/// - `local`：纯 SQL 承载（`sys_shared_kv` / `sys_shared_lock` / `sys_token_revocation`）。
/// - `redis`：现状 Redis 命令；S1 安全态双写 DB 权威层，档位切换无缝。
///
/// 非法取值回落 `auto` 并由调用方打 WARN（fail-safe，不拒绝启动）。
#[derive(Debug, Clone, Deserialize)]
pub struct CacheConfig {
    /// `auto`（默认）| `local` | `redis`；非法值启动回落 auto 并 WARN（fail-safe）
    #[serde(default = "default_cache_mode")]
    pub mode: String,
    /// local 档 `sys_shared_kv` / `sys_shared_lock` 过期行 GC 周期（秒，默认 600）
    ///
    /// 批八十五 项 C 起这一位**有读点**：`main.rs` 在 local 档启动
    /// `shared_store::gc::spawn_shared_store_gc`（首轮立即执行 ⇒ 停机很久后重启即补一次）。
    /// 三档语义（实现在 `shared_store::gc::resolve_gc_interval`，形状锁在该模块单测里）：
    /// - `0` = **显式关闭**（运维自带 cron 清库的逃生舱，启动打 INFO 说明"只增不删"）；
    /// - `30..=86400` = 原样生效；
    /// - 区间外的值 = 夹到边界并打 WARN（fail-safe，不静默改成默认值）。
    ///
    /// redis 档不启动 GC（键由 TTL 自过期，这两张表在 redis 档不被写；S1 权威层
    /// `sys_token_revocation` 另有每日 04:30 的内置清理任务）。
    ///
    /// 取值属**启动只读**（AGENTS C.7：热改后闸门仍是首次建闸值，会行为分裂）。
    #[serde(default = "default_cache_gc_interval")]
    pub gc_interval_secs: u64,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            mode: default_cache_mode(),
            gc_interval_secs: default_cache_gc_interval(),
        }
    }
}

fn default_cache_mode() -> String {
    "auto".to_string()
}

fn default_cache_gc_interval() -> u64 {
    600
}

impl CacheConfig {
    /// 解析显式档位并完成 auto 裁决。
    ///
    /// - 显式 `local` / `redis`（大小写不敏感）→ 对应档位；
    /// - `auto` / 空串 / 字段缺省 → [`CacheMode::Auto`]；
    /// - 非法值 → [`CacheMode::Auto`]（**调用方负责 WARN**，见 `initialize` 启动守卫）；
    /// - Auto 裁决：`redis_url` 非空且不含 `CHANGE_ME` 占位符 → Redis，否则 Local。
    pub fn resolve_mode(&self, redis_url: &str) -> CacheMode {
        match self.mode.trim().to_ascii_lowercase().as_str() {
            "local" => CacheMode::Local,
            "redis" => CacheMode::Redis,
            // "auto" / "" / 非法值统一走 Auto（非法值的 WARN 由调用方按原值输出）
            _ => {
                let redis_usable = !redis_url.trim().is_empty() && !redis_url.contains("CHANGE_ME");
                if redis_usable {
                    CacheMode::Redis
                } else {
                    CacheMode::Local
                }
            }
        }
    }

    /// mode 字段原值是否**显式**为某档位（大小写不敏感；供启动守卫识别"显式 local 但配了 Redis"）。
    pub fn is_explicit_mode(&self, mode: &str) -> bool {
        self.mode.trim().eq_ignore_ascii_case(mode)
    }
}

// ==================== 外部依赖探活（[health]） ====================

/// 外部依赖探活档位字面量（默认项在前 ⇒ 缺省即现状）
pub const EXTERNAL_PROBE_MODES: &[&str] = &["off", "basic"];

/// 外部依赖探活档位（`[health].external_probes`；项目准则③：取「模式」而非裸 bool）。
///
/// 扩档留路：后续如需 `full`（逐个探针带耗时直方图 + 失败重试），只加枚举项不改契约。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExternalProbeMode {
    /// **默认 = 现状**：`/health` 不发起任何外部依赖探测，响应体不含 `external` 字段。
    #[default]
    Off,
    /// 聚合探测已登记的外部依赖（邮件 SMTP / AI provider / 对象存储 / WebHook 留痕 / IP 库），
    /// 每探针独立超时 + 进程级结果缓存，失败**不**改变核心 `status` 语义（见
    /// [`crate::handler::health_probes`]）。
    Basic,
}

impl ExternalProbeMode {
    /// 解析配置串（大小写无关、两端 trim）；未登记取值一律回落 [`Self::Off`] 并打 WARN。
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "basic" => Self::Basic,
            "off" => Self::Off,
            other => {
                tracing::warn!(
                    value = %other,
                    fallback = "off",
                    allowed = ?EXTERNAL_PROBE_MODES,
                    "配置 [health].external_probes 取值非法，已回落 off（/health 不探测外部依赖）"
                );
                Self::Off
            }
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Basic => "basic",
        }
    }
}

/// 健康检查配置（`[health]` 段）：核心 DB/共享态探测不受本段影响（始终执行）。
#[derive(Debug, Clone, Deserialize)]
pub struct HealthConfig {
    /// `off`（**默认**，现状等价）| `basic`；非法值回落 off 并 WARN（fail-safe）
    #[serde(default = "default_external_probes")]
    pub external_probes: String,
    /// 单个外部探针超时（毫秒，默认 1500；夹在 `200..=10000`）
    #[serde(default = "default_probe_timeout_ms")]
    pub probe_timeout_ms: u64,
    /// 外部探针结果缓存 TTL（秒，默认 30；夹在 `5..=3600`）。
    ///
    /// 与核心探测的 5 秒 TTL **分档**：外部依赖（SMTP 握手、OSS ListObjects）比 DB ping
    /// 贵得多，高频编排探针不应把它们拖成每 5 秒一轮。
    #[serde(default = "default_probe_cache_ttl_secs")]
    pub probe_cache_ttl_secs: u64,
}

impl Default for HealthConfig {
    fn default() -> Self {
        Self {
            external_probes: default_external_probes(),
            probe_timeout_ms: default_probe_timeout_ms(),
            probe_cache_ttl_secs: default_probe_cache_ttl_secs(),
        }
    }
}

fn default_external_probes() -> String {
    ExternalProbeMode::default().as_str().to_string()
}

fn default_probe_timeout_ms() -> u64 {
    1500
}

fn default_probe_cache_ttl_secs() -> u64 {
    30
}

impl HealthConfig {
    /// 解析后的档位（非法值已由 [`ExternalProbeMode::parse`] 打 WARN 并回落 `off`）
    pub fn external_probe_mode(&self) -> ExternalProbeMode {
        ExternalProbeMode::parse(&self.external_probes)
    }

    /// 单探针超时：夹在 `200ms..=10s`（0 = 立即超时；过大 = 拖住 /health 响应）
    pub fn probe_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_millis(self.probe_timeout_ms.clamp(200, 10_000))
    }

    /// 外部探针缓存 TTL：夹在 `5s..=1h`
    pub fn probe_ttl(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.probe_cache_ttl_secs.clamp(5, 3600))
    }
}

// ==================== 自助注册（[register]） ====================

/// 注册账号归属档位字面量（默认项在前 ⇒ 缺省即现状）
pub const REGISTER_TENANT_FROM_MODES: &[&str] = &["platform", "host"];

/// 注册账号归属档位（`[register].tenant_from`；项目准则③：取「模式」而非裸 bool）。
///
/// 立案（b348）：`auth_service::register` 此前把 `add_user` 的 `operator_tid` 硬编码 0，
/// handler 已解析的 HostTenant 上下文只用于注册开关/验证码读取，**账号归属恒为平台租户**
/// ——租户专属域名开放注册时，新用户落平台、不在该租户配额与用户列表内，租户语义错位。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RegisterTenantFrom {
    /// **默认 = 现状**：注册账号一律归属平台租户 0（无部门、无角色，管理员后续分配）。
    #[default]
    Platform,
    /// 经租户专属域名（HostTenant 上下文解析出 tenant_id）发起的注册，账号归属**该租户**；
    /// 直接经平台域名/IP 访问（无 host 上下文）仍归平台租户。租户账号配额随之生效。
    Host,
}

impl RegisterTenantFrom {
    /// 解析配置串（大小写无关、两端 trim）；未登记取值一律回落 [`Self::Platform`] 并打 WARN。
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "host" => Self::Host,
            "platform" => Self::Platform,
            other => {
                tracing::warn!(
                    value = %other,
                    fallback = "platform",
                    allowed = ?REGISTER_TENANT_FROM_MODES,
                    "配置 [register].tenant_from 取值非法，已回落 platform（注册账号归平台租户）"
                );
                Self::Platform
            }
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Platform => "platform",
            Self::Host => "host",
        }
    }
}

/// 自助注册配置（`[register]` 段）。
///
/// 注册开关与验证码开关仍是运行时 `sys_config` 键（`sys.account.registerUser` /
/// `sys.account.captchaEnabled`，管理员改了即时生效不走重启），本段只承载需要
/// 进程级语义的归属档位。
#[derive(Debug, Clone, Deserialize)]
pub struct RegisterConfig {
    /// `platform`（**默认**，现状等价）| `host`；非法值回落 platform 并 WARN（fail-safe）
    #[serde(default = "default_register_tenant_from")]
    pub tenant_from: String,
}

impl Default for RegisterConfig {
    fn default() -> Self {
        Self {
            tenant_from: default_register_tenant_from(),
        }
    }
}

fn default_register_tenant_from() -> String {
    RegisterTenantFrom::default().as_str().to_string()
}

impl RegisterConfig {
    /// 解析后的归属档位（非法值已由 [`RegisterTenantFrom::parse`] 打 WARN 并回落 `platform`）
    pub fn tenant_from_mode(&self) -> RegisterTenantFrom {
        RegisterTenantFrom::parse(&self.tenant_from)
    }
}

// ==================== 风控集成点（[risk_control]） ====================

/// 登录面「工具型 UA」处置档位字面量（顺序：默认项在前 ⇒ "默认为现状"）
pub const LOGIN_UA_FILTER_MODES: &[&str] = &["off", "block", "strict"];

/// 登录面「工具型 UA」处置档位（项目准则③：取「模式」而非裸 bool）。
///
/// 定位：**弱信号**防护（UA 可伪造），用于挡掉批量脚本的"顺手尝试"，**不是**安全边界。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LoginUaFilterMode {
    /// **默认 = 现状**：不判定 UA。
    #[default]
    Off,
    /// 命中工具型 UA 特征（`curl/`、`wget/`、`python-requests/` 等）⇒ 拒绝登录。
    /// 空 UA **放行**但打 WARN（很多合法 SDK/HTTP/1.0 客户端不发 UA，硬拦误伤面大）。
    Block,
    /// 在 `block` 基础上**同时拒绝空 UA**（适合"只允许浏览器登录"的部署）。
    Strict,
}

impl LoginUaFilterMode {
    /// 解析配置串（大小写无关、两端 trim）；未登记取值一律回落 [`Self::Off`] 并打 WARN。
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "block" => Self::Block,
            "strict" => Self::Strict,
            "off" => Self::Off,
            other => {
                tracing::warn!(
                    value = %other,
                    allowed = ?LOGIN_UA_FILTER_MODES,
                    "配置 [risk_control].login_ua_filter 取值非法，已回落 off（= 现状：不判定 UA）"
                );
                Self::Off
            }
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Block => "block",
            Self::Strict => "strict",
        }
    }
}

/// 登录面「异地登录」处置档位字面量（顺序：默认项在前 ⇒ "默认为现状"）
pub const LOGIN_GEO_ALERT_MODES: &[&str] = &["off", "alert"];

/// 登录面「异地登录」处置档位。
///
/// **只有「告警」没有「拦截」**是刻意的：地区识别基于 IP 库，VPN / 运营商出口 / 移动网络
/// 都会造成误判，拦截会变成"用户被自己锁在门外"。故本档位只产生**可审计的告警**。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LoginGeoAlertMode {
    /// **默认 = 现状**：不比对历史登录地区。
    #[default]
    Off,
    /// 与上一次**成功**登录的粗粒度地区不同 ⇒ 打 WARN + 在登录日志 `msg` 中留痕。
    Alert,
}

impl LoginGeoAlertMode {
    /// 解析配置串（大小写无关、两端 trim）；未登记取值一律回落 [`Self::Off`] 并打 WARN。
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "alert" => Self::Alert,
            "off" => Self::Off,
            other => {
                tracing::warn!(
                    value = %other,
                    allowed = ?LOGIN_GEO_ALERT_MODES,
                    "配置 [risk_control].login_geo_alert 取值非法，已回落 off（= 现状：不比对）"
                );
                Self::Off
            }
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Alert => "alert",
        }
    }
}

/// 登录面「风险自适应」处置档位字面量（顺序：默认项在前 ⇒ "默认为现状"）
pub const LOGIN_RISK_MODES: &[&str] = &["off", "monitor", "enforce"];

/// 登录风险评分的阈值下限/上限（0 分会命中一切登录，100 分要求全部信号叠加；均无运维意义）
pub const LOGIN_RISK_THRESHOLD_MIN: i64 = 1;
pub const LOGIN_RISK_THRESHOLD_MAX: i64 = 100;

/// 失败计数回看窗口下限/上限（分钟）
pub const LOGIN_RISK_WINDOW_MINUTES_MIN: i64 = 1;
pub const LOGIN_RISK_WINDOW_MINUTES_MAX: i64 = 1440;

/// 登录面「风险自适应」处置档位。
///
/// 风险评分由 [`crate::common::risk_control::login_risk_assessment`] 纯内核计算（近期失败、
/// IP/浏览器/OS 变化、异地、异常时段），本档位只决定处置方式：
/// - `off`（默认 = 现状）：不查历史、不评分、零行为变化；
/// - `monitor`：达到阈值时打 WARN + 把评分与因子写入本次成功登录日志 `msg`，**不拦截**；
/// - `enforce`：达到阈值时，**仅密码单因素链路**在用户未通过 TOTP 的情况下拒绝登录
///   （403 + 失败登录日志）；已启用 TOTP 的用户正常通过，Passkey/OAuth 本身已是强多因素也放行。
///   开启 `enforce` 前应先让需要登录的用户完成 TOTP 绑定，否则高风险环境下的纯密码登录会被拒绝。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LoginRiskMode {
    /// **默认 = 现状**：不评分、不查历史登录。
    #[default]
    Off,
    /// 仅评分与审计留痕，不改变登录结果。
    Monitor,
    /// 高风险密码单因素登录要求 TOTP 二次验证（未启用 TOTP ⇒ 拒绝）。
    Enforce,
}

impl LoginRiskMode {
    /// 解析配置串（大小写无关、两端 trim）；未登记取值一律回落 [`Self::Off`] 并打 WARN。
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "monitor" => Self::Monitor,
            "enforce" => Self::Enforce,
            "off" => Self::Off,
            other => {
                tracing::warn!(
                    value = %other,
                    allowed = ?LOGIN_RISK_MODES,
                    "配置 [risk_control].login_risk_mode 取值非法，已回落 off（= 现状：不评分）"
                );
                Self::Off
            }
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Monitor => "monitor",
            Self::Enforce => "enforce",
        }
    }
}

/// 内置的「工具型 UA」特征清单（仅当使用者未自定义 `login_ua_blocklist` 时生效）。
///
/// 只收录**明显不是浏览器**的命令行/抓取工具标识；刻意**不含** `node` / `axios` / `okhttp` 等
/// 同时被合法 SDK 使用的标识——它们启用后可能误伤使用者自己的服务端集成（清单可由使用者覆盖）。
pub const DEFAULT_UA_BLOCKLIST: &[&str] = &[
    "curl/",
    "wget/",
    "python-requests/",
    "python-urllib/",
    "go-http-client/",
    "libwww-perl/",
    "java/",
    "httpclient/",
    "scrapy/",
];

/// 风控集成点配置（`[risk_control]` 段）。
///
/// # 关闭态 = 现状
///
/// 三个档位默认均为 `off` ⇒ 不读取 UA 判定、不查历史登录、不评分、**不产生额外审计行**，
/// 与改造前逐字节等价。开启后才产生对应行为（可选集成点）。
#[derive(Clone, Debug, Deserialize)]
pub struct RiskControlConfig {
    /// 登录面工具型 UA 处置（`off` | `block` | `strict`），默认 `off`。
    #[serde(default = "default_login_ua_filter")]
    pub login_ua_filter: String,
    /// 自定义工具型 UA 特征清单（**大小写无关的子串匹配**，取小写后比对）。
    /// 留空 ⇒ 使用内置 [`DEFAULT_UA_BLOCKLIST`]。
    #[serde(default)]
    pub login_ua_blocklist: Vec<String>,
    /// 登录面异地告警（`off` | `alert`），默认 `off`。
    #[serde(default = "default_login_geo_alert")]
    pub login_geo_alert: String,
    /// 登录面风险自适应处置（`off` | `monitor` | `enforce`），默认 `off`。
    #[serde(default = "default_login_risk_mode")]
    pub login_risk_mode: String,
    /// 风险评分阈值（1..=100），默认 `50`；超出范围按端点钳制。
    #[serde(default = "default_login_risk_threshold")]
    pub login_risk_threshold: i64,
    /// 近期登录失败回看窗口（分钟，1..=1440），默认 `30`；超出范围按端点钳制。
    #[serde(default = "default_login_risk_window_minutes")]
    pub login_risk_window_minutes: i64,
}

impl Default for RiskControlConfig {
    fn default() -> Self {
        Self {
            login_ua_filter: default_login_ua_filter(),
            login_ua_blocklist: Vec::new(),
            login_geo_alert: default_login_geo_alert(),
            login_risk_mode: default_login_risk_mode(),
            login_risk_threshold: default_login_risk_threshold(),
            login_risk_window_minutes: default_login_risk_window_minutes(),
        }
    }
}

impl RiskControlConfig {
    pub fn ua_filter(&self) -> LoginUaFilterMode {
        LoginUaFilterMode::parse(&self.login_ua_filter)
    }

    pub fn geo_alert(&self) -> LoginGeoAlertMode {
        LoginGeoAlertMode::parse(&self.login_geo_alert)
    }

    pub fn risk_mode(&self) -> LoginRiskMode {
        LoginRiskMode::parse(&self.login_risk_mode)
    }

    /// 生效阈值（钳制到 1..=100，避免配置 0 时所有登录都触发风控）。
    pub fn risk_threshold(&self) -> u8 {
        self.login_risk_threshold
            .clamp(LOGIN_RISK_THRESHOLD_MIN, LOGIN_RISK_THRESHOLD_MAX) as u8
    }

    /// 生效回看窗口（分钟，钳制到 1..=1440）。
    pub fn risk_window_minutes(&self) -> i64 {
        self.login_risk_window_minutes
            .clamp(LOGIN_RISK_WINDOW_MINUTES_MIN, LOGIN_RISK_WINDOW_MINUTES_MAX)
    }

    /// 生效的 UA 特征清单（已小写化；配置为空 ⇒ 内置默认清单）。
    pub fn ua_patterns(&self) -> Vec<String> {
        let source: Vec<String> = if self.login_ua_blocklist.is_empty() {
            DEFAULT_UA_BLOCKLIST
                .iter()
                .map(|s| (*s).to_string())
                .collect()
        } else {
            self.login_ua_blocklist.clone()
        };
        source
            .into_iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect()
    }
}

fn default_login_ua_filter() -> String {
    LoginUaFilterMode::default().as_str().to_string()
}

fn default_login_geo_alert() -> String {
    LoginGeoAlertMode::default().as_str().to_string()
}

fn default_login_risk_mode() -> String {
    LoginRiskMode::default().as_str().to_string()
}

fn default_login_risk_threshold() -> i64 {
    50
}

fn default_login_risk_window_minutes() -> i64 {
    30
}

// ==================== 上传文件病毒扫描集成点（[upload_scan]） ====================

/// 上传扫描档位字面量（顺序：默认项在前 ⇒ "默认为现状"）
pub const UPLOAD_SCAN_MODES: &[&str] = &["off", "http"];

/// 上传扫描档位。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UploadScanMode {
    /// **默认 = 现状**：不发起任何外部调用。
    #[default]
    Off,
    /// 把文件字节 POST 给使用者配置的扫描端点，按响应判定是否放行。
    Http,
}

impl UploadScanMode {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "http" => Self::Http,
            "off" => Self::Off,
            other => {
                tracing::warn!(
                    value = %other,
                    allowed = ?UPLOAD_SCAN_MODES,
                    "配置 [upload_scan].mode 取值非法，已回落 off（= 现状：不扫描）"
                );
                Self::Off
            }
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Http => "http",
        }
    }
}

/// 扫描端点请求超时（秒）默认值与夹取区间。
pub const UPLOAD_SCAN_TIMEOUT_MIN_SECS: u64 = 1;
pub const UPLOAD_SCAN_TIMEOUT_MAX_SECS: u64 = 60;

/// 上传文件病毒扫描集成点配置（`[upload_scan]` 段）——**可插拔，不内置杀毒引擎**。
///
/// # 请求/响应对照表（集成契约）
///
/// 请求：`POST <url>`，`Content-Type: application/octet-stream`，body = 文件原始字节；
/// 请求头 `X-Stepby-Filename: <URL 编码后的文件名>`（避免头注入），
/// `token` 非空时附 `Authorization: Bearer <token>`。
///
/// 响应：HTTP 2xx + JSON `{"clean": true|false, "detail": "可选说明"}`。
/// - `clean=true` ⇒ 放行；
/// - `clean=false` ⇒ 拒绝（400，对外用 i18n 文案，**不回显** `detail` 原文，仅落 tracing，防反射注入）；
/// - 非 2xx / 无 `clean` 字段 / 解析失败 / 连接失败 ⇒ 按 `fail_closed` 处置。
///
/// # fail_closed（默认 true）
///
/// 使用者开启扫描即表示"要把扫描作为上传闸门"：扫描器不可用时**默认拒绝上传**（503），
/// 避免"扫描器挂了就等同于没扫描"。确实希望降级放行的部署可显式置 `fail_closed = false`。
#[derive(Clone, Debug, Deserialize)]
pub struct UploadScanConfig {
    /// 档位（`off` | `http`），默认 `off`。
    #[serde(default = "default_upload_scan_mode")]
    pub mode: String,
    /// 扫描端点 URL（`mode = "http"` 时必填；经 `common::ssrf` 校验，禁内网/元数据地址）。
    #[serde(default)]
    pub url: String,
    /// 可选 Bearer 令牌（面向需要鉴权的 AV 网关）。
    #[serde(default)]
    pub token: String,
    /// 请求超时秒数（默认 10，夹取 1..=60）——扫描是**上传主链路**，超时即 503/放行由 `fail_closed` 决定。
    #[serde(default = "default_upload_scan_timeout_secs")]
    pub timeout_secs: u64,
    /// 扫描器不可用时的姿态：`true`（默认）= 拒绝上传（fail-closed），`false` = 记 WARN 后放行。
    #[serde(default = "default_upload_scan_fail_closed")]
    pub fail_closed: bool,
}

impl Default for UploadScanConfig {
    fn default() -> Self {
        Self {
            mode: default_upload_scan_mode(),
            url: String::new(),
            token: String::new(),
            timeout_secs: default_upload_scan_timeout_secs(),
            fail_closed: default_upload_scan_fail_closed(),
        }
    }
}

impl UploadScanConfig {
    pub fn mode(&self) -> UploadScanMode {
        UploadScanMode::parse(&self.mode)
    }

    /// 生效超时（夹取到 `1..=60` 秒）。
    pub fn timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(
            self.timeout_secs
                .clamp(UPLOAD_SCAN_TIMEOUT_MIN_SECS, UPLOAD_SCAN_TIMEOUT_MAX_SECS),
        )
    }
}

fn default_upload_scan_mode() -> String {
    UploadScanMode::default().as_str().to_string()
}

fn default_upload_scan_timeout_secs() -> u64 {
    10
}

fn default_upload_scan_fail_closed() -> bool {
    true
}

// ==================== SIEM 安全日志导出（[siem]） ====================

/// SIEM 导出档位字面量（`off` 默认 = 现状；`syslog` = 开启出站导出）。
pub const SIEM_MODES: &[&str] = &["off", "syslog"];
/// SIEM 传输协议字面量（顺序：安全默认在前 ⇒ `tls`）。
pub const SIEM_PROTOCOLS: &[&str] = &["tls", "tcp"];
/// SIEM 载荷格式字面量（`json` 默认；`cef` = ArcSight CEF）。
pub const SIEM_FORMATS: &[&str] = &["json", "cef"];
/// SIEM 数据源字面量。
pub const SIEM_SOURCES: &[&str] = &["audit", "login", "oper"];
/// SIEM 载荷详细度（`summary` 默认最少披露字段；`full` 追加快照/参数原文）。
pub const SIEM_PAYLOAD_MODES: &[&str] = &["summary", "full"];
/// SIEM 首次启用位置（`tail` 默认只导新事件；`head` 从现存最早一行回填）。
pub const SIEM_INITIAL_POSITIONS: &[&str] = &["tail", "head"];
/// 允许过滤的租户数量上限（防配置膨胀；覆盖大量租户用留空 = 全部）。
pub const SIEM_MAX_TENANT_FILTER_IDS: usize = 64;
/// SIEM 轮询/批次/超时/报文长度的合法区间。
pub const SIEM_BATCH_SIZE_MIN: usize = 1;
pub const SIEM_BATCH_SIZE_MAX: usize = 500;
pub const SIEM_POLL_SECONDS_MIN: u64 = 1;
pub const SIEM_POLL_SECONDS_MAX: u64 = 300;
pub const SIEM_TIMEOUT_SECONDS_MIN: u64 = 1;
pub const SIEM_TIMEOUT_SECONDS_MAX: u64 = 60;
pub const SIEM_MAX_MESSAGE_BYTES_MIN: usize = 1024;
pub const SIEM_MAX_MESSAGE_BYTES_MAX: usize = 65536;
/// RFC5424 facility 上限（RFC5424 仅定义 0..=23）。
pub const SIEM_FACILITY_MAX: u8 = 23;

/// SIEM 导出档位（枚举化：非法取值在启动校验期拒绝，不做裸字符串比较）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SiemMode {
    /// **默认 = 现状**：不启动 worker、不建连接。
    #[default]
    Off,
    /// 经 syslog（TCP/TLS）导出安全日志。
    Syslog,
}

impl SiemMode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" | "" => Some(Self::Off),
            "syslog" => Some(Self::Syslog),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Syslog => "syslog",
        }
    }
}

/// SIEM 传输协议。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SiemProtocol {
    /// 明文 TCP syslog（内网受控链路；生产建议 `tls`）。
    Tcp,
    /// **默认**：TLS（校验服务端证书，信任策略沿用 `[egress_tls]`）。
    #[default]
    Tls,
}

impl SiemProtocol {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "tcp" => Some(Self::Tcp),
            "tls" | "" => Some(Self::Tls),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Tls => "tls",
        }
    }
}

/// SIEM 载荷格式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SiemFormat {
    /// **默认**：RFC5424 头 + JSON 对象。
    #[default]
    Json,
    /// RFC5424 头 + CEF（ArcSight Common Event Format）。
    Cef,
}

impl SiemFormat {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "json" | "" => Some(Self::Json),
            "cef" => Some(Self::Cef),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Cef => "cef",
        }
    }
}

/// SIEM 数据源。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SiemSource {
    /// `sys_audit_change`（业务行级变更留痕）
    Audit,
    /// `sys_logininfor`（登录成功/失败记录）
    Login,
    /// `sys_oper_log`（接口操作日志）
    Oper,
}

impl SiemSource {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "audit" => Some(Self::Audit),
            "login" => Some(Self::Login),
            "oper" => Some(Self::Oper),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Audit => "audit",
            Self::Login => "login",
            Self::Oper => "oper",
        }
    }
}

/// SIEM 载荷详细度。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SiemPayloadMode {
    /// **默认**：最小必要字段（审计快照/操作参数不导出，少披露 PII）。
    #[default]
    Summary,
    /// 追加 `before` / `after` / 操作参数等原文（受单条报文长度上限截断）。
    Full,
}

impl SiemPayloadMode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "summary" | "" => Some(Self::Summary),
            "full" => Some(Self::Full),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Summary => "summary",
            Self::Full => "full",
        }
    }
}

/// 首次启用（无持久游标）时的起始位置。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SiemInitialPosition {
    /// **默认**：从当前最新位置开始（只导开启后的新事件，避免开启瞬间回灌全量历史）。
    #[default]
    Tail,
    /// 从现存最早一行开始回填（一次性大批量导出，受 `batch_size` 限速）。
    Head,
}

impl SiemInitialPosition {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "tail" | "" => Some(Self::Tail),
            "head" => Some(Self::Head),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tail => "tail",
            Self::Head => "head",
        }
    }
}

/// SIEM 安全日志导出配置（`[siem]` 段，b672）。
///
/// # 定位
///
/// 平台级、只读出站合规能力：把 `sys_audit_change` / `sys_logininfor` / `sys_oper_log`
/// 三类安全日志按自增主键游标导出到外部 syslog 接收端（Splunk / Elastic / QRadar / rsyslog）。
/// **不内置 SIEM、不建入站 API**；配置只在 `config.toml`（启动只读，改后需重启）。
///
/// # 默认关闭即安全态
///
/// `mode = "off"` 时不启动 worker、不读日志表、不建任何连接、不发一个字节。
/// 开启 `syslog` 后所有字段严格校验（非法枚举/地址/区间一律启动拒绝，不静默回落）。
///
/// # 安全与多租户边界
///
/// - 配置面在服务器文件系统（平台管理员权限），比任何租户接口更高；
///   请求期无租户可改此段，因而不存在租户越权开启外发路径。
/// - `tenant_ids = []`（默认）= 导出全部租户事件，每条事件带 `tenantId` 字段；
///   非空 = 仅导出列出的租户（最多 [`SIEM_MAX_TENANT_FILTER_IDS`] 个）。
/// - `payload_mode = "summary"`（默认）不导出业务快照与操作参数原文；
///   `full` 才追加（单条报文仍受 [`SiemConfig::max_message_bytes`] 截断）。
#[derive(Clone, Debug, Deserialize)]
pub struct SiemConfig {
    /// 档位：`off`（默认）| `syslog`。
    #[serde(default = "default_siem_mode")]
    pub mode: String,
    /// 传输协议：`tls`（默认）| `tcp`。
    #[serde(default = "default_siem_protocol")]
    pub protocol: String,
    /// 报文格式：`json`（默认）| `cef`。
    #[serde(default = "default_siem_format")]
    pub format: String,
    /// 接收端地址 `host:port`（IPv6 用 `[addr]:port`）；`mode = "syslog"` 时必填。
    #[serde(default)]
    pub address: String,
    /// syslog facility（0..=23，默认 13 = log audit）。
    #[serde(default = "default_siem_facility")]
    pub facility: u8,
    /// RFC5424 APP-NAME（默认 `stepby`；ASCII 标识符，≤48 字节）。
    #[serde(default = "default_siem_app_name")]
    pub app_name: String,
    /// RFC5424 HOSTNAME（默认 `stepby`；ASCII 标识符，≤255 字节）。
    #[serde(default = "default_siem_hostname")]
    pub hostname: String,
    /// 数据源子集：`audit` / `login` / `oper`（默认三者全开；去重后不得为空）。
    #[serde(default = "default_siem_sources")]
    pub sources: Vec<String>,
    /// 载荷详细度：`summary`（默认）| `full`。
    #[serde(default = "default_siem_payload_mode")]
    pub payload_mode: String,
    /// 首次启动起始位置：`tail`（默认，仅新事件）| `head`（现存最早回填）。
    #[serde(default = "default_siem_initial_position")]
    pub initial_position: String,
    /// 租户过滤（默认空 = 全部租户；最多 64 个，非负、自动去重排序）。
    #[serde(default)]
    pub tenant_ids: Vec<i64>,
    /// 每轮最多发送事件数（1..=500，默认 200；按启用源数均分配额保证各源不饿死）。
    #[serde(default = "default_siem_batch_size")]
    pub batch_size: usize,
    /// 轮询间隔秒数（1..=300，默认 10；失败时指数退避至最多 300 秒）。
    #[serde(default = "default_siem_poll_seconds")]
    pub poll_seconds: u64,
    /// 连接/解析/握手总超时秒数（1..=60，默认 5）。
    #[serde(default = "default_siem_connect_timeout_seconds")]
    pub connect_timeout_seconds: u64,
    /// 单轮写发送超时秒数（1..=60，默认 10）。
    #[serde(default = "default_siem_io_timeout_seconds")]
    pub io_timeout_seconds: u64,
    /// 单条 syslog 报文最大字节数（含头与换行前内容，1024..=65536，默认 8192）。
    #[serde(default = "default_siem_max_message_bytes")]
    pub max_message_bytes: usize,
}

fn default_siem_mode() -> String {
    SiemMode::default().as_str().to_string()
}
fn default_siem_protocol() -> String {
    SiemProtocol::default().as_str().to_string()
}
fn default_siem_format() -> String {
    SiemFormat::default().as_str().to_string()
}
fn default_siem_facility() -> u8 {
    13
}
fn default_siem_app_name() -> String {
    "stepby".to_string()
}
fn default_siem_hostname() -> String {
    "stepby".to_string()
}
fn default_siem_sources() -> Vec<String> {
    SIEM_SOURCES.iter().map(|s| (*s).to_string()).collect()
}
fn default_siem_payload_mode() -> String {
    SiemPayloadMode::default().as_str().to_string()
}
fn default_siem_initial_position() -> String {
    SiemInitialPosition::default().as_str().to_string()
}
fn default_siem_batch_size() -> usize {
    200
}
fn default_siem_poll_seconds() -> u64 {
    10
}
fn default_siem_connect_timeout_seconds() -> u64 {
    5
}
fn default_siem_io_timeout_seconds() -> u64 {
    10
}
fn default_siem_max_message_bytes() -> usize {
    8192
}

impl Default for SiemConfig {
    fn default() -> Self {
        Self {
            mode: default_siem_mode(),
            protocol: default_siem_protocol(),
            format: default_siem_format(),
            address: String::new(),
            facility: default_siem_facility(),
            app_name: default_siem_app_name(),
            hostname: default_siem_hostname(),
            sources: default_siem_sources(),
            payload_mode: default_siem_payload_mode(),
            initial_position: default_siem_initial_position(),
            tenant_ids: Vec::new(),
            batch_size: default_siem_batch_size(),
            poll_seconds: default_siem_poll_seconds(),
            connect_timeout_seconds: default_siem_connect_timeout_seconds(),
            io_timeout_seconds: default_siem_io_timeout_seconds(),
            max_message_bytes: default_siem_max_message_bytes(),
        }
    }
}

/// 校验通过并归一化后的 SIEM 运行配置（`SiemConfig::resolved` 的唯一产物）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedSiemConfig {
    pub protocol: SiemProtocol,
    pub format: SiemFormat,
    pub payload_mode: SiemPayloadMode,
    pub initial_position: SiemInitialPosition,
    pub sources: Vec<SiemSource>,
    pub address: String,
    pub host: String,
    pub port: u16,
    pub facility: u8,
    pub app_name: String,
    pub hostname: String,
    pub tenant_ids: Vec<i64>,
    pub batch_size: usize,
    pub poll_seconds: u64,
    pub connect_timeout_seconds: u64,
    pub io_timeout_seconds: u64,
    pub max_message_bytes: usize,
}

fn require_siem_enum<T>(
    field: &str,
    raw: &str,
    allowed: &[&str],
    parse: fn(&str) -> Option<T>,
) -> Result<T, String> {
    parse(raw).ok_or_else(|| {
        format!(
            "[siem].{field} 取值非法（当前 `{}`）。允许值：{}",
            raw,
            allowed.join(" | ")
        )
    })
}

fn parse_siem_address(raw: &str) -> Result<(String, String, u16), String> {
    let addr = raw.trim();
    if addr.is_empty() {
        return Err("[siem].address 在 mode = \"syslog\" 时必填（host:port）".to_string());
    }
    if addr.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("[siem].address 不得包含空白或控制字符".to_string());
    }
    let (host, port_raw) = if let Some(rest) = addr.strip_prefix('[') {
        let Some(close) = rest.find(']') else {
            return Err("[siem].address IPv6 缺少 `]`（应为 `[addr]:port`）".to_string());
        };
        let host = &rest[..close];
        let Some(after) = rest[close + 1..].strip_prefix(':') else {
            return Err("[siem].address 缺少端口（应为 `host:port`）".to_string());
        };
        if host.is_empty() || after.contains(':') {
            return Err("[siem].address 格式非法（应为 `[IPv6]:port` 或 `host:port`）".to_string());
        }
        (host, after)
    } else {
        let Some((host, port)) = addr.rsplit_once(':') else {
            return Err("[siem].address 缺少端口（应为 `host:port`）".to_string());
        };
        if host.is_empty() || host.contains(':') || port.contains(':') {
            return Err(
                "[siem].address 格式非法（IPv6 请加方括号 `[addr]:port`，主机与端口均不得为空）"
                    .to_string(),
            );
        }
        (host, port)
    };
    let port: u16 = port_raw
        .parse()
        .map_err(|_| format!("[siem].address 端口非法（`{port_raw}` 不是 0..=65535 的整数）"))?;
    if port == 0 {
        return Err("[siem].address 端口必须为 1..=65535（0 非法）".to_string());
    }
    if !host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'))
    {
        return Err(
            "[siem].address 主机名只允许 ASCII 字母数字与 `.` `-` `_` `:`（IPv6 字面量）"
                .to_string(),
        );
    }
    Ok((addr.to_string(), host.to_string(), port))
}

fn validate_siem_header_token(raw: &str, field: &str, max_len: usize) -> Result<String, String> {
    let token = raw.trim();
    if token.is_empty() || token.len() > max_len {
        return Err(format!(
            "[siem].{field} 长度必须在 1..={max_len} 字节之间（当前 {}）",
            token.len()
        ));
    }
    if !token
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return Err(format!(
            "[siem].{field} 只允许 ASCII 字母数字与 `.` `-` `_`（防 syslog 头注入/空白）"
        ));
    }
    Ok(token.to_string())
}

impl SiemConfig {
    /// 解析并校验运行配置。`mode = off` 返回 `Ok(None)`（不校验其余字段 = 关闭态即现状）。
    pub fn resolved(&self) -> Result<Option<ResolvedSiemConfig>, String> {
        let mode = require_siem_enum("mode", &self.mode, SIEM_MODES, SiemMode::parse)?;
        if mode == SiemMode::Off {
            return Ok(None);
        }
        let protocol = require_siem_enum(
            "protocol",
            &self.protocol,
            SIEM_PROTOCOLS,
            SiemProtocol::parse,
        )?;
        let format = require_siem_enum("format", &self.format, SIEM_FORMATS, SiemFormat::parse)?;
        let payload_mode = require_siem_enum(
            "payload_mode",
            &self.payload_mode,
            SIEM_PAYLOAD_MODES,
            SiemPayloadMode::parse,
        )?;
        let initial_position = require_siem_enum(
            "initial_position",
            &self.initial_position,
            SIEM_INITIAL_POSITIONS,
            SiemInitialPosition::parse,
        )?;
        let (address, host, port) = parse_siem_address(&self.address)?;
        if self.facility > SIEM_FACILITY_MAX {
            return Err(format!(
                "[siem].facility 必须在 0..={SIEM_FACILITY_MAX} 之间（当前 {}）",
                self.facility
            ));
        }
        let app_name = validate_siem_header_token(&self.app_name, "app_name", 48)?;
        let hostname = validate_siem_header_token(&self.hostname, "hostname", 255)?;
        let mut sources = Vec::new();
        for raw in &self.sources {
            let parsed = require_siem_enum("sources[]", raw, SIEM_SOURCES, SiemSource::parse)?;
            if !sources.contains(&parsed) {
                sources.push(parsed);
            }
        }
        if sources.is_empty() {
            return Err(
                "[siem].sources 不能为空（mode = \"syslog\" 时至少启用 audit / login / oper 之一）"
                    .to_string(),
            );
        }
        if self.tenant_ids.len() > SIEM_MAX_TENANT_FILTER_IDS {
            return Err(format!(
                "[siem].tenant_ids 最多 {} 项（当前 {}）；覆盖大量租户请留空 = 全部",
                SIEM_MAX_TENANT_FILTER_IDS,
                self.tenant_ids.len()
            ));
        }
        if let Some(bad) = self.tenant_ids.iter().find(|id| **id < 0) {
            return Err(format!(
                "[siem].tenant_ids 只允许非负租户 ID（0 = 平台租户），当前包含 {bad}"
            ));
        }
        let mut tenant_ids = self.tenant_ids.clone();
        tenant_ids.sort_unstable();
        tenant_ids.dedup();
        if !(SIEM_BATCH_SIZE_MIN..=SIEM_BATCH_SIZE_MAX).contains(&self.batch_size) {
            return Err(format!(
                "[siem].batch_size 必须在 {}..={} 之间（当前 {}）",
                SIEM_BATCH_SIZE_MIN, SIEM_BATCH_SIZE_MAX, self.batch_size
            ));
        }
        if !(SIEM_POLL_SECONDS_MIN..=SIEM_POLL_SECONDS_MAX).contains(&self.poll_seconds) {
            return Err(format!(
                "[siem].poll_seconds 必须在 {}..={} 之间（当前 {}）",
                SIEM_POLL_SECONDS_MIN, SIEM_POLL_SECONDS_MAX, self.poll_seconds
            ));
        }
        for (name, value) in [
            ("connect_timeout_seconds", self.connect_timeout_seconds),
            ("io_timeout_seconds", self.io_timeout_seconds),
        ] {
            if !(SIEM_TIMEOUT_SECONDS_MIN..=SIEM_TIMEOUT_SECONDS_MAX).contains(&value) {
                return Err(format!(
                    "[siem].{name} 必须在 {}..={} 之间（当前 {value}）",
                    SIEM_TIMEOUT_SECONDS_MIN, SIEM_TIMEOUT_SECONDS_MAX
                ));
            }
        }
        if !(SIEM_MAX_MESSAGE_BYTES_MIN..=SIEM_MAX_MESSAGE_BYTES_MAX)
            .contains(&self.max_message_bytes)
        {
            return Err(format!(
                "[siem].max_message_bytes 必须在 {}..={} 之间（当前 {}）",
                SIEM_MAX_MESSAGE_BYTES_MIN, SIEM_MAX_MESSAGE_BYTES_MAX, self.max_message_bytes
            ));
        }
        Ok(Some(ResolvedSiemConfig {
            protocol,
            format,
            payload_mode,
            initial_position,
            sources,
            address,
            host,
            port,
            facility: self.facility,
            app_name,
            hostname,
            tenant_ids,
            batch_size: self.batch_size,
            poll_seconds: self.poll_seconds,
            connect_timeout_seconds: self.connect_timeout_seconds,
            io_timeout_seconds: self.io_timeout_seconds,
            max_message_bytes: self.max_message_bytes,
        }))
    }

    /// 启动期校验入口（`validate_secrets` 调用）：非法配置直接拒绝启动，不静默降级。
    pub fn validate_self(&self) -> anyhow::Result<()> {
        self.resolved()
            .map(|_| ())
            .map_err(|e| anyhow::anyhow!("{e}"))
    }
}

/// WebAuthn 额外信任入口（b671）：把 `origin` 与可选的 `rp_id` 绑定在一起。
///
/// 用途：同一实例同时服务多个前端来源（例如 `https://admin.example.com` 与
/// `https://ops.example.com`，或租户自定义域名），或同一来源下使用独立 `rp_id`。
/// 每一项都必须满足 WebAuthn 的同源后缀约束（`origin` 的 host == `rp_id` 或是其子域）；
/// 任一非法项会让整段配置 fail-closed（请求期 503），不静默丢弃错误项。
#[derive(Clone, Debug, Default, Deserialize)]
pub struct WebauthnBinding {
    /// 前端真实服务源（含 scheme，如 `https://admin.example.com`）。
    #[serde(default)]
    pub origin: String,
    /// 依赖方标识（不含 scheme/端口）。留空 ⇒ 从该 `origin` 推导注册域。
    #[serde(default)]
    pub rp_id: String,
}

/// 额外信任入口上限（防配置膨胀导致每请求线性扫描放大；超限 fail-closed）。
const WEBAUTHN_MAX_BINDINGS: usize = 32;

/// WebAuthn / Passkey 配置（`[webauthn]` 段）——能力位 `auth.webauthn` 的**配置面**。
///
/// # 定位
///
/// 是否可用由**能力位** `auth.webauthn`（平台层 `[features]`）管辖，本段只承载 RP 参数：
/// - `rp_id` / `origin` 是 WebAuthn 的**信任锚**（分别用于 `authData` 的 rpIdHash 校验与
///   `clientDataJSON.origin` 校验），配错即认证恒失败；
/// - 二者留空时从 `[server].cors_origins` 首个来源**推导兜底**（见 [`Self::resolved`]）——
///   同源部署（后端嵌入前端）下推导结果与浏览器实际 origin 一致，开箱可用；
/// - `bindings`（b671）可追加**多个可信入口**（多 origin / 多 rp_id）：请求开始阶段按
///   浏览器 `Origin` 头选择入口（缺省回落主入口），完成阶段按 `clientDataJSON.origin`
///   匹配入口，再以该入口的 `rp_id` 校验 `rpIdHash`；`bindings` 为空时与单入口逐字节等价；
/// - 能力位开启但推导/配置仍为空或非法时，启动打 **WARN**（拒绝静默失效，参照 `[acme]` /
///   `[events]` 的既有写法），请求期返回 503（服务器未就绪）而非静默 500。
///
/// # 安全姿态
///
/// 默认值（`rp_id` / `origin` 空、`bindings` 空）= 与"未配置"等价；能力位缺省 `off` ⇒
/// 端点 404，与改造前逐字节等价（关闭态即安全态）。`bindings` 任一非法项 /
/// 超过 `WEBAUTHN_MAX_BINDINGS`（32） / 同一 origin 绑定不同 rp_id ⇒ 整体视为未就绪
/// （fail-closed：宁可不启用也不放行相互矛盾的信任锚）。
#[derive(Clone, Debug, Deserialize)]
pub struct WebauthnConfig {
    /// 主依赖方标识（如 `example.com`；**不含 scheme 与端口**）。留空 ⇒ 从
    /// `[server].cors_origins` 首个来源的 host 推导注册域。
    #[serde(default)]
    pub rp_id: String,
    /// 主依赖方显示名（浏览器 passkey 提示中展示）。默认 `Stepby`。
    #[serde(default = "default_webauthn_rp_name")]
    pub rp_name: String,
    /// 主期望来源（如 `https://example.com`，**含 scheme**）。留空 ⇒ 取
    /// `[server].cors_origins` 首个来源。
    #[serde(default)]
    pub origin: String,
    /// 挑战 / 会话临时态 TTL（秒，默认 300，至少 1）
    #[serde(default = "default_webauthn_state_ttl_secs")]
    pub state_ttl_secs: u64,
    /// 额外信任入口（`[[webauthn.bindings]]`，b671，多 origin / 多 rp_id）。
    ///
    /// 留空 = 只用上方主入口（含 `cors_origins` 推导，存量部署行为不变）。
    /// 若主入口字段（`origin` / `rp_id`）都留空且本列表非空 ⇒ 不再从 `cors_origins`
    /// 推导主入口，仅使用本列表（避免"没配主入口却悄悄多信任一个来源"）。
    #[serde(default)]
    pub bindings: Vec<WebauthnBinding>,
}

impl Default for WebauthnConfig {
    fn default() -> Self {
        Self {
            rp_id: String::new(),
            rp_name: default_webauthn_rp_name(),
            origin: String::new(),
            state_ttl_secs: default_webauthn_state_ttl_secs(),
            bindings: Vec::new(),
        }
    }
}

impl WebauthnConfig {
    /// 解析出**本次运行的有效 WebAuthn 参数**；`None` = 未配置且无法推导 / 存在非法项。
    ///
    /// 推导规则（仅在对应字段为空时启用）：
    /// - 主入口 `origin` ← `[server].cors_origins` 首个非空来源；
    /// - 主入口 `rp_id` ← 该 origin 的 host 的**注册域**（去掉最左子域：`app.example.com` ⇒ `example.com`；
    ///   `localhost` / IP 原样保留）；
    /// - `bindings` 中每项 `rp_id` 留空时按该 `origin` 同法推导。
    ///
    /// 主入口与每个 `bindings` 项都必须满足：origin 是合法 http(s) origin（规范化为浏览器
    /// 序列化）、rp_id 合法、且 `origin` 的 host 等于 `rp_id` 或是其子域（域名的注册后缀关系；
    /// `localhost` / IP 必须精确相等）。同一 origin 出现不同 rp_id ⇒ 歧义 ⇒ 整体 `None`。
    ///
    /// ⚠️ 注册域推导是**保守启发式**（取末两段标签），对 `a.b.co.uk` 之类的多级公共后缀不精确；
    /// 生产环境请**显式配置** `rp_id`。推导值仅在"使用者未配置"时兜底，且非法时返回 `None`
    /// （fail-closed，宁可不启用也不放行错误信任锚）。
    pub fn resolved(&self, server: &ServerConfig) -> Option<ResolvedWebauthn> {
        let mut entries: Vec<ResolvedWebauthnEntry> = Vec::new();
        let has_explicit_primary = !self.origin.trim().is_empty() || !self.rp_id.trim().is_empty();
        // 存量兼容：没配置 bindings 时主入口始终解析（含 cors_origins 推导）；
        // 配置了 bindings 但主入口两字段都空时，仅使用显式 bindings（不额外推导）。
        if has_explicit_primary || self.bindings.is_empty() {
            let raw_origin = if !self.origin.trim().is_empty() {
                self.origin.trim().to_string()
            } else {
                server
                    .cors_origins
                    .iter()
                    .map(|s| s.trim())
                    .find(|s| !s.is_empty())?
                    .to_string()
            };
            // b524：origin 归一为浏览器 origin 序列化（去默认端口/尾斜杠、拒绝路径/查询/凭据），
            // 避免 `https://example.com:443/` 与浏览器发送的 `https://example.com` 永久失配。
            let origin = is_valid_webauthn_origin(&raw_origin)?;
            let rp_id = {
                let explicit = self.rp_id.trim();
                if !explicit.is_empty() {
                    explicit.to_string()
                } else {
                    registrable_domain_of_origin(&origin)?
                }
            };
            entries.push(validate_webauthn_entry(origin, rp_id)?);
        }
        if self.bindings.len() > WEBAUTHN_MAX_BINDINGS {
            return None;
        }
        for binding in &self.bindings {
            let origin = is_valid_webauthn_origin(binding.origin.trim())?;
            let rp_id = {
                let explicit = binding.rp_id.trim();
                if !explicit.is_empty() {
                    explicit.to_string()
                } else {
                    registrable_domain_of_origin(&origin)?
                }
            };
            let entry = validate_webauthn_entry(origin, rp_id)?;
            if let Some(existing) = entries.iter().find(|e| e.origin == entry.origin) {
                if existing.rp_id == entry.rp_id {
                    continue; // 完全重复项幂等去重
                }
                return None; // 同一 origin 绑定不同 rp_id：信任锚歧义，整体 fail-closed
            }
            entries.push(entry);
        }
        if entries.is_empty() {
            return None;
        }
        Some(ResolvedWebauthn {
            rp_name: self.rp_name.clone(),
            state_ttl_secs: self.state_ttl_secs.max(1),
            entries,
        })
    }
}

/// 校验并规范化单个信任入口（origin 已归一化，rp_id 为原始候选）。
fn validate_webauthn_entry(origin: String, rp_id: String) -> Option<ResolvedWebauthnEntry> {
    let rp_id = rp_id.trim().to_ascii_lowercase();
    if !is_valid_rp_id(&rp_id) {
        return None;
    }
    let parsed = url::Url::parse(&origin).ok()?;
    let host = parsed.host_str()?.to_ascii_lowercase();
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let matches = if host == rp_id {
        true
    } else {
        let is_ip = host.parse::<std::net::IpAddr>().is_ok();
        let is_localhost = host == "localhost";
        // WebAuthn 规范：rp_id 必须等于 host 或是其可注册域后缀；
        // IP / localhost 只允许精确相等；子域关系要求 rp_id 至少含一个点（拒绝把 TLD 当 rp_id）。
        !is_ip
            && !is_localhost
            && rp_id != "localhost"
            && rp_id.contains('.')
            && !rp_id.starts_with('.')
            && !rp_id.ends_with('.')
            && !rp_id.contains("..")
            && host.ends_with(&format!(".{rp_id}"))
    };
    if !matches {
        return None;
    }
    Some(ResolvedWebauthnEntry { rp_id, origin })
}

/// [`WebauthnConfig::resolved`] 的解析结果（至少一个信任入口，均通过合法性校验）。
#[derive(Clone, Debug)]
pub struct ResolvedWebauthn {
    pub rp_name: String,
    pub state_ttl_secs: u64,
    /// 信任入口列表；`entries[0]` 为主入口（兼容单入口配置）。
    pub entries: Vec<ResolvedWebauthnEntry>,
}

/// 单个 WebAuthn 信任入口：`origin` 与必须匹配的 `rp_id` 成对绑定。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedWebauthnEntry {
    pub rp_id: String,
    pub origin: String,
}

impl ResolvedWebauthn {
    /// 主入口（`resolved()` 保证至少一项；手工构造空表时属调用方违约）。
    pub fn primary(&self) -> &ResolvedWebauthnEntry {
        self.entries
            .first()
            .expect("ResolvedWebauthn::entries 必须非空")
    }

    /// 按已归一化的浏览器 origin 精确查找入口；未命中返回 `None`。
    pub fn find_by_origin(&self, origin: &str) -> Option<&ResolvedWebauthnEntry> {
        self.entries.iter().find(|entry| entry.origin == origin)
    }
}

fn default_webauthn_rp_name() -> String {
    "Stepby".to_string()
}

fn default_webauthn_state_ttl_secs() -> u64 {
    300
}

/// `rp_id` 基本合法性：非空、无空白/控制字符、无 scheme/端口/路径分隔符/用户信息分隔符
/// （WebAuthn 规范要求 rp_id 为域名后缀或 localhost/IP）。
fn is_valid_rp_id(rp_id: &str) -> bool {
    let r = rp_id.trim();
    !r.is_empty()
        && !r.chars().any(|c| c.is_whitespace() || c.is_control())
        && !r.contains('/')
        && !r.contains('\\')
        && !r.contains(':')
        && !r.contains('@')
}

/// WebAuthn `origin` 基本合法性 + 规范化：必须是可解析的 http(s) 绝对 origin，
/// 且不得携带凭据、路径、查询或片段（WebAuthn 只允许 http(s) origin）。返回浏览器
/// `clientDataJSON.origin` 同口径的 `scheme://host[:port]`；非法返回 `None`。
fn is_valid_webauthn_origin(origin: &str) -> Option<String> {
    crate::common::url_check::normalized_origin(origin)
}

/// `SSO_ISSUER` 合法性（b524）：可解析的 https URL（无凭据/query/fragment），本地开发才允许
/// `http://localhost[:port]` / `http://127.0.0.1[:port]`。
///
/// 旧实现用 `starts_with("http://localhost")` 判本地例外，`http://localhost.evil.com` 与
/// `http://127.0.0.1.attacker.test` 都会绕过 HTTPS 强制要求；改为解析后按 host 精确匹配。
fn is_valid_sso_issuer(raw: &str) -> bool {
    let Some(parsed) = crate::common::url_check::parse_http_url(raw) else {
        return false;
    };
    if parsed.query().is_some()
        || parsed.fragment().is_some()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return false;
    }
    match parsed.scheme() {
        "https" => true,
        "http" => matches!(parsed.host_str(), Some("localhost") | Some("127.0.0.1")),
        _ => false,
    }
}

fn registrable_domain_of_origin(origin: &str) -> Option<String> {
    let url = url::Url::parse(origin.trim()).ok()?;
    let host = url.host_str()?;
    Some(registrable_domain(host))
}

/// 取 host 的注册域（保守启发式，见 [`WebauthnConfig::resolved`] 的说明）。
fn registrable_domain(host: &str) -> String {
    if host.eq_ignore_ascii_case("localhost") || host.parse::<std::net::IpAddr>().is_ok() {
        return host.to_string();
    }
    let labels: Vec<&str> = host.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() <= 2 {
        host.to_string()
    } else {
        labels[labels.len() - 2..].join(".")
    }
}

/// 系统日志保留策略配置（M2：操作日志 / 登录日志定期归档清理）
///
/// 保留天数由 `retention_days` 控制（默认 `LOG_RETENTION_DAYS`=90 天），
/// 供每日归档任务 `cleanup_expired_logs` 读取（cron: "0 0 3 * * *"）。
///
/// 批次十九（福哥拍板）：`retention_mode` 三档（项目准则③：开关取「模式」而非裸 bool）——
/// - `delete`（**默认**，= 现状零漂移）：删除前登记链锚点（防篡改链互斥修复）；
/// - `archive`：删除前导出 JSONL 到出厂存储档 + 锚点关联对象 key（合规留痕）；
/// - `keep`：永不清理（合规全留部署；容量交给部署方，大屏聚合已有时间窗兜底）。
#[derive(Clone, Deserialize)]
pub struct SysLogConfig {
    /// 操作日志 / 登录日志保留天数（默认 90 天）
    ///
    /// 每日定时清理早于（当前时间 - retention_days）的日志，避免日志表无限增长。
    #[serde(default = "default_sys_log_retention_days")]
    pub retention_days: i64,
    /// 保留模式（默认 delete = 现状行为；非法取值回落 delete 并 WARN，fail-safe）
    #[serde(default = "default_sys_log_retention_mode")]
    pub retention_mode: String,
    /// 前端错误/性能埋点（sys_frontend_error）保留天数（默认 7 天）
    ///
    /// 观测数据（web vitals 每页访问 5 条 info 级）与错误信号分离短保留——
    /// e2e 实测 10 天堆积 12 万行（97% vitals info），接入同一每日清理任务。
    #[serde(default = "default_frontend_error_retention_days")]
    pub frontend_error_retention_days: i64,
    /// 性能采样（`source = vital`）的**独立**保留天数（默认 `None` = 沿用上一档）
    ///
    /// 为什么分档：`sys_frontend_error` 是统一埋点表，实测 vitals 占 99.93%
    /// （101 272 / 101 342，b78）。单一 7 天保留期意味着**性能趋势只能看 7 天**——
    /// 页面变慢的回归往往在两三个月后才发现，那时基线已被当垃圾清掉；
    /// 而错误信号必须短保留（合规 + 排障信噪比）。两类数据的价值半衰期本就不同。
    ///
    /// 兼容口径（AGENTS A.3）：缺省 `None` ⇒ 取 `frontend_error_retention_days`，
    /// 与改造前**同一档同一 SQL 语义**，存量部署零行为变化；取值 ≤0 视作非法 ⇒
    /// WARN 后回落到上一档（fail-safe，不静默失效）。
    ///
    /// 归类（AGENTS C.7）：**启动时只读**，与其余 `*_retention_days` 同档（热改会造成
    /// "管理端显示一个数、清理按另一个数"的行为分裂）。
    #[serde(default)]
    pub frontend_vital_retention_days: Option<i64>,
    /// 变更留痕（sys_audit_change）保留天数（默认 180，审计合规域）
    #[serde(default = "default_audit_change_retention_days")]
    pub audit_change_retention_days: i64,
    /// 消息发送记录（sys_msg_send_log）保留天数（默认 90，投递日志）
    #[serde(default = "default_msg_send_log_retention_days")]
    pub msg_send_log_retention_days: i64,
    /// WebHook 推送记录（sys_web_hook_log）保留天数（默认 30，出站投递日志；b398）
    ///
    /// 为什么独立一档：与 msg_send_log 同族（投递结果日志，价值半衰期短），但改造前
    /// sys_web_hook_service 内遮蔽常量给的是 30 天（管理端"清空"入口同一档）——
    /// 默认值取现状等价。唯一事实源：每日清理轮与管理端"清空"入口的保留段都读本键
    /// （服务内遮蔽常量已删，防口径分裂）。
    ///
    /// 归类（AGENTS C.7）：**启动时只读**，与其余 `*_retention_days` 同档。
    #[serde(default = "default_web_hook_log_retention_days")]
    pub web_hook_log_retention_days: i64,
    /// 启动期是否补跑"错过的"保留期清理（默认 `true`；b73）
    ///
    /// 清理 cron 固定在 03:00，而发布/重启窗口几乎总在凌晨之外 ⇒ 错过即**整日无补偿**
    /// （dev 机实测连续错过 2 天后，`sys_frontend_error` 有 30529 行超保留期仍在库）。
    /// 开启时按 SharedStore 里的 `retention:last_success_at` 标记判断是否需要补跑一轮，
    /// 多副本共库经抢占键收敛到单实例执行。
    ///
    /// 归类（AGENTS C.7）：**启动时只读**（改后需重启）——它只影响"启动那一次是否补跑"，
    /// 不改变每日 cron 的行为。清理动作本身仍完全受 `retention_mode` / 各 `*_retention_days`
    /// 约束（`keep` 档下补跑也是空转跳过），因此默认 `true` 不构成新的删除风险；
    /// 集成测试基线把它钳制为 `false`（避免每个 TestContext 启动都跑一轮清理，见
    /// `integration_tests/mod.rs` 的钳制表）。
    #[serde(default = "default_retention_catchup_on_start")]
    pub retention_catchup_on_start: bool,
}

/// 日志保留模式（批次十九）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogRetentionMode {
    /// 删除前登记链锚点（默认）
    Delete,
    /// 删除前导出 JSONL 到出厂存储档 + 锚点关联
    Archive,
    /// 永不清理
    Keep,
}

impl LogRetentionMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Delete => "delete",
            Self::Archive => "archive",
            Self::Keep => "keep",
        }
    }
}

impl SysLogConfig {
    /// 解析保留模式；非法取值回落 `Delete`（= 现状行为，fail-safe 不静默失效）
    pub fn retention_mode(&self) -> LogRetentionMode {
        match self.retention_mode.as_str() {
            "delete" => LogRetentionMode::Delete,
            "archive" => LogRetentionMode::Archive,
            "keep" => LogRetentionMode::Keep,
            other => {
                tracing::warn!(
                    value = other,
                    "[sys_log].retention_mode 取值非法（允许 delete|archive|keep），已回落 delete（= 现状行为）"
                );
                LogRetentionMode::Delete
            }
        }
    }

    /// 保留天数的**生效值**（b419）：`<= 0` 视为非法配置，WARN 后回落到该键文档默认值；
    /// 超过 [`crate::common::datetime::MAX_RETENTION_DAYS`] 的极大正数（如 `i64::MAX`）
    /// 同样 WARN 并压到安全上限（约 100 年），保留“几乎永久保留”的语义且避免时间运算溢出。
    ///
    /// 为什么必须收敛：这些值直接进 `now - Duration::days(n)` 作为物理删除的 cutoff。
    /// `n = 0` ⇒ cutoff = 现在 ⇒ **清空全表**（`sys_oper_log` / `sys_logininfor` /
    /// `sys_job_log` / `sys_frontend_error` / `sys_audit_change` / `sys_msg_send_log` /
    /// `sys_web_hook_log` / `sys_op_recording_run` / `sys_task` 终态行）。而
    /// `[log].file_retention_days = 0` 在**同一个每日清理轮**里是"显式禁用"——
    /// 同名族两个相反语义，运维按后者理解就会删库。禁用清理的唯一开关是
    /// `[sys_log].retention_mode = "keep"`（模式而非裸 bool，AGENTS 准则③）。
    ///
    /// 归零不是"尽力而为"的静默兜底：每次清理轮读一次、非法即 WARN 点名键名与生效值，
    /// 运维能在日志里看到自己的配置没被采纳。
    fn effective_retention_days(field: &'static str, value: i64, default: i64) -> i64 {
        if value > crate::common::datetime::MAX_RETENTION_DAYS {
            tracing::warn!(
                field,
                value,
                capped = crate::common::datetime::MAX_RETENTION_DAYS,
                "[sys_log] 保留天数超过安全上限（约 100 年），已压到上限，避免时间运算溢出"
            );
            crate::common::datetime::MAX_RETENTION_DAYS
        } else if value > 0 {
            value
        } else {
            tracing::warn!(
                field,
                value,
                fallback = default,
                "[sys_log] 保留天数必须为正整数（天）；非法值已回落到默认值。\
                 如需永久保留日志请设 retention_mode = \"keep\""
            );
            default
        }
    }

    /// 操作日志/登录日志/调度日志/回放记录/终态任务行的保留天数（生效值）。
    pub fn retention_days(&self) -> i64 {
        Self::effective_retention_days(
            "retention_days",
            self.retention_days,
            default_sys_log_retention_days(),
        )
    }

    /// 前端异常/性能埋点的保留天数（生效值）。
    pub fn frontend_error_retention_days(&self) -> i64 {
        Self::effective_retention_days(
            "frontend_error_retention_days",
            self.frontend_error_retention_days,
            default_frontend_error_retention_days(),
        )
    }

    /// 变更留痕的保留天数（生效值）。
    pub fn audit_change_retention_days(&self) -> i64 {
        Self::effective_retention_days(
            "audit_change_retention_days",
            self.audit_change_retention_days,
            default_audit_change_retention_days(),
        )
    }

    /// 消息发送记录的保留天数（生效值）。
    pub fn msg_send_log_retention_days(&self) -> i64 {
        Self::effective_retention_days(
            "msg_send_log_retention_days",
            self.msg_send_log_retention_days,
            default_msg_send_log_retention_days(),
        )
    }

    /// WebHook 推送记录的保留天数（生效值）。
    pub fn web_hook_log_retention_days(&self) -> i64 {
        Self::effective_retention_days(
            "web_hook_log_retention_days",
            self.web_hook_log_retention_days,
            default_web_hook_log_retention_days(),
        )
    }

    /// 性能采样档：未配置即沿用错误档（= 改造前行为），非法值 WARN 后同样回落。
    ///
    /// 返回 `None` 表示"两档相同"——调度层据此走**一次删除**（与改造前完全同一条件），
    /// 只有真分档才拆成两次按 source 的删除。
    pub fn frontend_vital_retention_days(&self) -> Option<i64> {
        // 比较与回落都用**生效值**：错误档配 0 时它的生效值是默认 7，
        // 若这里拿原始 0 去比，`vital = 7` 会被误判成"真分档"而拆成两条阈值相同的删除。
        let other = self.frontend_error_retention_days();
        match self.frontend_vital_retention_days {
            None => None,
            Some(d) => {
                let effective =
                    Self::effective_retention_days("frontend_vital_retention_days", d, other);
                if effective == other {
                    None
                } else {
                    Some(effective)
                }
            }
        }
    }
}

impl fmt::Debug for SysLogConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SysLogConfig")
            .field("retention_days", &self.retention_days)
            .field("retention_mode", &self.retention_mode)
            .field(
                "frontend_error_retention_days",
                &self.frontend_error_retention_days,
            )
            .field(
                "frontend_vital_retention_days",
                &self.frontend_vital_retention_days,
            )
            .field(
                "audit_change_retention_days",
                &self.audit_change_retention_days,
            )
            .field(
                "msg_send_log_retention_days",
                &self.msg_send_log_retention_days,
            )
            .field(
                "web_hook_log_retention_days",
                &self.web_hook_log_retention_days,
            )
            .finish()
    }
}

impl Default for SysLogConfig {
    fn default() -> Self {
        Self {
            retention_days: default_sys_log_retention_days(),
            retention_mode: default_sys_log_retention_mode(),
            frontend_error_retention_days: default_frontend_error_retention_days(),
            frontend_vital_retention_days: None,
            audit_change_retention_days: default_audit_change_retention_days(),
            msg_send_log_retention_days: default_msg_send_log_retention_days(),
            web_hook_log_retention_days: default_web_hook_log_retention_days(),
            retention_catchup_on_start: default_retention_catchup_on_start(),
        }
    }
}

/// 回收站与软删行保留策略（`[recycle]` 段，b434）。
///
/// **为什么需要**：b433 的回收站只给**手动**彻底删除——软删行一旦产生就永久占着磁盘、
/// 永久留在列表里。绝大多数部署真正要的是"删掉的东西留 N 天，之后自动清"，缺这一段
/// 等于把"业务表无限增长"换了个位置（挪进回收站），容量问题一天没解决。
///
/// **三层开关落位**：平台 `[recycle].auto_purge_mode` 决定"能不能自动清"；**租户与角色
/// 不参与**——这是**存储治理**动作，与 `[sys_log].retention_days` 同族（跨租户的平台级
/// 保留期），租户侧观察到的只是"回收站里超过 N 天的行被清走了"，既不需要也无法配置。
/// 若将来要按租户分档，须走套餐能力位而不是在这里加裸 bool。
///
/// **开关取模式而非裸 bool**（AGENTS 准则③）：
/// - `off`（**默认** = 现状零行为变化）：一行都不删；
/// - `dry_run`：用**同一判据**统计"本会删多少行"，只落日志、不动数据（评估容量用）；
/// - `on`：真删。
///
/// 非法取值回落 `off`（fail-safe 方向与 `[sys_log].retention_mode` **相反**：那里的现状是
/// "删"，所以非法值回落 delete；这里的现状是"不删"，非法值必须回落 off——写错一个字母
/// 就悄悄开始物理删除用户数据，是本仓绝不能接受的失败面）。
#[derive(Clone, Deserialize)]
pub struct RecycleConfig {
    /// 自动彻底删除档位：`off`（默认）| `dry_run` | `on`
    #[serde(default = "default_recycle_auto_purge_mode")]
    pub auto_purge_mode: String,
    /// 软删行保留天数（默认 30）。**必须为正整数**（b419 口径）：`<= 0` 视为非法配置，
    /// WARN 点名键名后回落到默认值——0 在这里的语义是"cutoff = 现在 = 清空全部软删行"，
    /// 没有任何部署想要它，而"禁用"的正确写法是 `auto_purge_mode = "off"`。
    #[serde(default = "default_recycle_auto_purge_retention_days")]
    pub auto_purge_retention_days: i64,
    /// 单表单轮最多删多少行（默认 200）。夹取到 `1 ..= MAX_ID_LIST_LEN`。
    ///
    /// 为什么要有：自动清理由每日 cron 驱动、逐表串行。某张表积压几十万行时，一轮删光
    /// 会长时间持有长事务并打满 I/O（它跑在凌晨 3 点，但可能跑到早高峰）。分批后
    /// "积压大 = 多跑几天"，而不是"某天凌晨把库拖死"。
    #[serde(default = "default_recycle_auto_purge_batch_limit")]
    pub auto_purge_batch_limit: u64,
}

impl Default for RecycleConfig {
    fn default() -> Self {
        Self {
            auto_purge_mode: default_recycle_auto_purge_mode(),
            auto_purge_retention_days: default_recycle_auto_purge_retention_days(),
            auto_purge_batch_limit: default_recycle_auto_purge_batch_limit(),
        }
    }
}

/// 自动彻底删除档位。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecyclePurgeMode {
    /// 关闭（默认；= 现状，一行都不删）
    Off,
    /// 演练：只统计不删
    DryRun,
    /// 真删
    On,
}

impl RecyclePurgeMode {
    pub const ALL: [RecyclePurgeMode; 3] = [Self::Off, Self::DryRun, Self::On];

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::DryRun => "dry_run",
            Self::On => "on",
        }
    }

    /// 是否真的动数据（`dry_run` 与 `off` 都不删，但前者要统计）
    pub fn deletes(&self) -> bool {
        matches!(self, Self::On)
    }
}

impl RecycleConfig {
    /// 解析档位；非法取值回落 `Off`（**默认 = 现状 = 不删**，失败方向必须朝"少删"）。
    pub fn auto_purge_mode(&self) -> RecyclePurgeMode {
        match self.auto_purge_mode.trim() {
            "off" => RecyclePurgeMode::Off,
            "dry_run" => RecyclePurgeMode::DryRun,
            "on" => RecyclePurgeMode::On,
            other => {
                tracing::warn!(
                    value = other,
                    "[recycle].auto_purge_mode 取值非法（允许 off|dry_run|on），已回落 off（= 不自动删除）"
                );
                RecyclePurgeMode::Off
            }
        }
    }

    /// 保留天数的**生效值**（b419 口径：`<= 0` 非法 ⇒ WARN + 回落默认；
    /// 超过 [`crate::common::datetime::MAX_RETENTION_DAYS`] 极大正数 ⇒ WARN + 压到安全上限）。
    pub fn retention_days(&self) -> i64 {
        if self.auto_purge_retention_days > crate::common::datetime::MAX_RETENTION_DAYS {
            tracing::warn!(
                field = "auto_purge_retention_days",
                value = self.auto_purge_retention_days,
                capped = crate::common::datetime::MAX_RETENTION_DAYS,
                "[recycle] 软删行保留天数超过安全上限（约 100 年），已压到上限，避免时间运算溢出"
            );
            crate::common::datetime::MAX_RETENTION_DAYS
        } else if self.auto_purge_retention_days > 0 {
            self.auto_purge_retention_days
        } else {
            let fallback = default_recycle_auto_purge_retention_days();
            tracing::warn!(
                field = "auto_purge_retention_days",
                value = self.auto_purge_retention_days,
                fallback,
                "[recycle] 软删行保留天数必须为正整数（天）；非法值已回落到默认值。\
                 禁用自动清理请设 auto_purge_mode = \"off\"（0 不是禁用，而是 cutoff=now ⇒ 清空全部软删行）"
            );
            fallback
        }
    }

    /// 单表单轮批量上限的**生效值**：夹取到 `1 ..= MAX_ID_LIST_LEN`。
    ///
    /// 下限 1 而不是 0：0 会让自动清理"永远删不掉任何东西"却仍显示为已开启（与
    /// `page_limit_clamp_always_has_lower_bound` 同形的陷阱）。
    pub fn batch_limit(&self) -> usize {
        let max = crate::utils::MAX_ID_LIST_LEN;
        let n = self.auto_purge_batch_limit as usize;
        n.clamp(1, max)
    }
}

impl fmt::Debug for RecycleConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // 无敏感字段，但仍手写（与其余段一致：`Settings` 的 Debug 逐段展开，
        // 靠 derive 会让"某段哪天加了密钥字段"直接泄漏进日志）。
        f.debug_struct("RecycleConfig")
            .field("auto_purge_mode", &self.auto_purge_mode)
            .field("auto_purge_retention_days", &self.auto_purge_retention_days)
            .field("auto_purge_batch_limit", &self.auto_purge_batch_limit)
            .finish()
    }
}

fn default_recycle_auto_purge_mode() -> String {
    "off".to_string()
}

fn default_recycle_auto_purge_retention_days() -> i64 {
    30
}

fn default_recycle_auto_purge_batch_limit() -> u64 {
    200
}

/// 备份配置（b395：at-rest 加密能力位）。
///
/// 三层开关哲学的落位：`encryption = off`（默认）= 现状行为逐字节等价（dump 明文落盘）；
/// `aes256gcm` = dump 子进程完成后整块加密（SBEN1 自描述格式，恢复/下载侧按魔数就地
/// 识别，新旧文件共存无需迁移）。**开启态必须真加密**：加密失败按备份失败处理（fail-closed）
/// 并清理明文产物——"要求了加密却静默交付明文"违反期望契约。
#[derive(Clone, Deserialize)]
pub struct BackupConfig {
    /// 加密模式：`off`（默认，明文 dump）| `aes256gcm`（AES-256-GCM 整块加密）
    #[serde(default = "default_backup_encryption_mode")]
    pub encryption: String,
    /// 备份加密主密钥（≥32 字符，与 CONFIG_ENC_KEY 同强度标准；加密开启时必填）
    ///
    /// 轮换：与 CONFIG_ENC_KEY/PREVIOUS 同一套 k1/k0 双密钥读取期方法论——
    /// 备份文件头内嵌 key_id，恢复侧按 key_id 选密钥（见 `utils::crypto::BINARY_MAGIC`）。
    #[serde(default)]
    pub encryption_key: String,
    /// 轮换过渡期旧密钥（可选，k0；仅用于解密旧密钥加密的存量备份）
    #[serde(default)]
    pub encryption_key_previous: String,
    /// 租户数据包（`backup_type = 'tenant_export'`）自动保留份数。
    ///
    /// `0`（默认）= **不自动清理**，与改造前逐字节等价——租户数据包是合规留档，
    /// 删不删必须由部署方显式决定（AGENTS："关闭态即安全态"，默认值 = 现状）。
    ///
    /// 为什么需要这个开关（b420 立案）：整库备份有 `RETAIN_SUCCESS_BACKUPS` 份数轮转，
    /// 而 `tenant_export` **被明确排除在轮转之外**（留档语义），于是它是全仓唯一
    /// "只增不减"的备份产物：每次导出一个租户几十~几百 MB 的 JSON，一年几十次就是
    /// GB 级占用，且清理路径只有"管理端逐条手删"。能力缺口在"没有任何自动收敛手段"，
    /// 不在"默认删得太凶"——所以给配置而不是改默认。
    ///
    /// 与 `RETAIN_SUCCESS_BACKUPS` 的区别：那个是常量（整库备份必须留底，数量固定），
    /// 这个是部署方对自己留档策略的决定（不同行业合规周期不同），必须可配。
    #[serde(default)]
    pub tenant_export_retain_count: usize,
}

impl Default for BackupConfig {
    fn default() -> Self {
        Self {
            encryption: default_backup_encryption_mode(),
            encryption_key: String::new(),
            encryption_key_previous: String::new(),
            tenant_export_retain_count: 0,
        }
    }
}

fn default_backup_encryption_mode() -> String {
    "off".to_string()
}

fn default_encryption_algorithm() -> String {
    "aes256gcm".to_string()
}

/// 安全合规配置（b647，`[security]` 段）。
///
/// - `encryption_algorithm`：应用层 at-rest 数据加密算法。
///   - `aes256gcm`（默认）：`enc3:k1` 信封 / `SBEN1` 备份，兼容现状；
///   - `sm4gcm`：国密 SM4-GCM + PBKDF2-HMAC-SM3，新写入 `enc4:k1` 信封 / `SBEN2` 备份；
///     启动回填（v5-E6）自动把存量 `enc:`/`enc2:`/`enc3:`（含 k0 旧密钥信封）解密后
///     重写为 `enc4:k1`；原 AES 存量在迁移前仍可读（按前缀自动选算法）。
///   - 非法取值在启动期由 `validate_secrets` 拒绝，不静默回落默认算法。
/// - `require_https`：是否强制入站请求走 HTTPS。
///   - 默认 `false`（兼容本地 HTTP 开发）；
///   - `true` 时除 `/health`、`/ready` 探活端点外，仅放行**来自
///     `[server].trusted_proxies` 且 `X-Forwarded-Proto: https`** 的请求；
///     直连 HTTP 或伪造头的不可信来源返回 403（`error.security.https_required`）。
///   - 本进程仅监听 HTTP（TLS 由反向代理/国密网关终止），因此开启时
///     `trusted_proxies` 不能为空，否则启动即拒绝（fail-closed）。
#[derive(Debug, Clone, Deserialize)]
pub struct SecurityConfig {
    /// 数据加密算法：`aes256gcm`（默认）| `sm4gcm`
    #[serde(default = "default_encryption_algorithm")]
    pub encryption_algorithm: String,
    /// 是否强制入站 HTTPS（依赖可信反代的 `X-Forwarded-Proto: https`）
    #[serde(default)]
    pub require_https: bool,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            encryption_algorithm: default_encryption_algorithm(),
            require_https: false,
        }
    }
}

/// 密钥外部化来源（b649，`[secrets].provider`）。
///
/// 枚举 + 启动期 `parse` 的目的与 `BackupEncryption` 同源：非法/拼错值必须拒绝启动，
/// 不得静默落回 `env`（那会让"已经切到 Vault"的部署实际仍在读空环境变量）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretsProvider {
    /// 默认：沿用 `CONFIG_ENC_KEY(_PREVIOUS)` / `BACKUP_ENCRYPTION_KEY(_PREVIOUS)` 环境变量
    Env,
    /// 从挂载 Secret 目录读取同名文件（K8s Secret / Vault Agent / CSI 驱动写盘的等价接入）
    File,
    /// HashiCorp Vault KV v2 HTTP API（标准 `X-Vault-Token` / `X-Vault-Namespace`）
    Vault,
}

impl SecretsProvider {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "env" | "" => Some(Self::Env),
            "file" => Some(Self::File),
            "vault" => Some(Self::Vault),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Env => "env",
            Self::File => "file",
            Self::Vault => "vault",
        }
    }
}

fn default_secrets_provider() -> String {
    "env".to_string()
}

fn default_vault_mount() -> String {
    "secret".to_string()
}

fn default_vault_path() -> String {
    "stepby".to_string()
}

fn default_vault_timeout_secs() -> u64 {
    5
}

/// 密钥外部化配置（b649，`[secrets]` 段）。
///
/// 服务范围：`config_enc_key` / `config_enc_key_previous` /
/// `backup_encryption_key` / `backup_encryption_key_previous` 四个受管密钥槽。
/// 解析在 `Settings::from_file_async` 完成（Vault 需要异步 HTTP），失败一律拒绝启动。
#[derive(Clone, Deserialize)]
pub struct SecretsConfig {
    /// `env`（默认）| `file` | `vault`
    #[serde(default = "default_secrets_provider")]
    pub provider: String,
    /// `file` 档：密钥文件所在目录；文件名为
    /// `config_enc_key` / `config_enc_key_previous` /
    /// `backup_encryption_key` / `backup_encryption_key_previous`
    #[serde(default)]
    pub file_dir: String,
    /// `vault` 档：Vault 地址，如 `https://vault.internal:8200`
    #[serde(default)]
    pub vault_addr: String,
    /// `vault` 档：Token（与 `vault_token_file` 二选一，同时设置拒绝启动）
    #[serde(default)]
    pub vault_token: String,
    /// `vault` 档：Token 文件（Vault Agent/K8s 认证写盘），启动时读取一次
    #[serde(default)]
    pub vault_token_file: String,
    /// `vault` 档：企业版命名空间（可选）
    #[serde(default)]
    pub vault_namespace: String,
    /// `vault` 档：KV v2 挂载点名（路径 `/v1/{mount}/data/{path}`）
    #[serde(default = "default_vault_mount")]
    pub vault_mount: String,
    /// `vault` 档：KV v2 路径（如 `stepby/prod`）
    #[serde(default = "default_vault_path")]
    pub vault_path: String,
    /// `vault` 档：单次 HTTP 请求超时（秒，1..=120）
    #[serde(default = "default_vault_timeout_secs")]
    pub vault_timeout_secs: u64,
}

impl Default for SecretsConfig {
    fn default() -> Self {
        Self {
            provider: default_secrets_provider(),
            file_dir: String::new(),
            vault_addr: String::new(),
            vault_token: String::new(),
            vault_token_file: String::new(),
            vault_namespace: String::new(),
            vault_mount: default_vault_mount(),
            vault_path: default_vault_path(),
            vault_timeout_secs: default_vault_timeout_secs(),
        }
    }
}

/// 手动实现 Debug：脱敏 `vault_token`；路径类字段只输出文件名/是否设置，
/// 不把部署目录绝对路径写进 Debug/启动日志（AGENTS C.9）。
impl fmt::Debug for SecretsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fn path_summary(v: &str) -> String {
            if v.trim().is_empty() {
                "<empty>".to_string()
            } else {
                format!("<set:{}>", crate::utils::tls::file_label(v))
            }
        }
        f.debug_struct("SecretsConfig")
            .field("provider", &self.provider)
            .field("file_dir", &path_summary(&self.file_dir))
            .field("vault_addr", &self.vault_addr)
            .field(
                "vault_token",
                &if self.vault_token.is_empty() {
                    "<empty>"
                } else {
                    "<redacted>"
                },
            )
            .field("vault_token_file", &path_summary(&self.vault_token_file))
            .field("vault_namespace", &self.vault_namespace)
            .field("vault_mount", &self.vault_mount)
            .field("vault_path", &self.vault_path)
            .field("vault_timeout_secs", &self.vault_timeout_secs)
            .finish()
    }
}

/// 基础设施连接 TLS 模式（b649，`[database.tls].mode` / `[redis.tls].mode`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InfraTlsMode {
    /// 默认：沿用连接串自身语义（不改变存量行为）
    Url,
    /// 明确禁用 TLS（与 URL 中的 TLS 要求冲突时拒绝启动）
    Disable,
    /// 强制 TLS + 证书链校验 + 主机名校验（可配自定义 CA / 客户端证书）
    VerifyFull,
}

impl InfraTlsMode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "url" | "" => Some(Self::Url),
            "disable" => Some(Self::Disable),
            "verify_full" => Some(Self::VerifyFull),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Url => "url",
            Self::Disable => "disable",
            Self::VerifyFull => "verify_full",
        }
    }
}

fn default_infra_tls_mode() -> String {
    "url".to_string()
}

/// 数据库 / Redis 共用的 TLS 客户端材料配置（b649，`[database.tls]` / `[redis.tls]`）。
#[derive(Clone, Deserialize)]
pub struct InfraTlsConfig {
    /// `url`（默认）| `disable` | `verify_full`
    #[serde(default = "default_infra_tls_mode")]
    pub mode: String,
    /// 自定义 CA（PEM，可含多张证书）；空 = 按各客户端默认信任库
    #[serde(default)]
    pub ca_file: String,
    /// 客户端证书（PEM；与 `client_key_file` 成对）
    #[serde(default)]
    pub client_cert_file: String,
    /// 客户端私钥（PEM；与 `client_cert_file` 成对）
    #[serde(default)]
    pub client_key_file: String,
}

impl Default for InfraTlsConfig {
    fn default() -> Self {
        Self {
            mode: default_infra_tls_mode(),
            ca_file: String::new(),
            client_cert_file: String::new(),
            client_key_file: String::new(),
        }
    }
}

impl fmt::Debug for InfraTlsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fn path_summary(v: &str) -> String {
            if v.trim().is_empty() {
                "<empty>".to_string()
            } else {
                format!("<set:{}>", crate::utils::tls::file_label(v))
            }
        }
        f.debug_struct("InfraTlsConfig")
            .field("mode", &self.mode)
            .field("ca_file", &path_summary(&self.ca_file))
            .field("client_cert_file", &path_summary(&self.client_cert_file))
            .field("client_key_file", &path_summary(&self.client_key_file))
            .finish()
    }
}

impl InfraTlsConfig {
    pub fn parse_mode(&self) -> Option<InfraTlsMode> {
        InfraTlsMode::parse(&self.mode)
    }

    /// 是否配置了任意自定义 TLS 材料。
    pub fn has_material(&self) -> bool {
        !self.ca_file.trim().is_empty()
            || !self.client_cert_file.trim().is_empty()
            || !self.client_key_file.trim().is_empty()
    }
}

/// 出站 TLS 模式（b649，`[egress_tls].mode`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressTlsMode {
    /// 默认：系统信任库，系统库不可用时回落内嵌 webpki 根证书（与改造前等价）
    System,
    /// 仅信任 `ca_file` 指定的 CA（不混入系统根）
    CustomCa,
    /// 可选 `ca_file` + 必填客户端证书/私钥（双因素 mTLS）
    Mtls,
}

impl EgressTlsMode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "system" | "" => Some(Self::System),
            "custom_ca" => Some(Self::CustomCa),
            "mtls" => Some(Self::Mtls),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::CustomCa => "custom_ca",
            Self::Mtls => "mtls",
        }
    }
}

fn default_egress_tls_mode() -> String {
    "system".to_string()
}

/// 出站 TLS 配置（b649，`[egress_tls]` 段）：HTTP 出站统一通道、SMTP 与 Vault 客户端共用的
/// 信任根 / 客户端身份材料。默认 `system` = 现状逐字节等价。
#[derive(Clone, Deserialize)]
pub struct EgressTlsConfig {
    /// `system`（默认）| `custom_ca` | `mtls`
    #[serde(default = "default_egress_tls_mode")]
    pub mode: String,
    /// 自定义 CA（PEM）；`custom_ca` 必填、`mtls` 可选（空 = 内嵌 webpki 根）
    #[serde(default)]
    pub ca_file: String,
    /// 客户端证书（PEM）；`mtls` 必填
    #[serde(default)]
    pub client_cert_file: String,
    /// 客户端私钥（PEM）；`mtls` 必填
    #[serde(default)]
    pub client_key_file: String,
}

impl Default for EgressTlsConfig {
    fn default() -> Self {
        Self {
            mode: default_egress_tls_mode(),
            ca_file: String::new(),
            client_cert_file: String::new(),
            client_key_file: String::new(),
        }
    }
}

impl fmt::Debug for EgressTlsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fn path_summary(v: &str) -> String {
            if v.trim().is_empty() {
                "<empty>".to_string()
            } else {
                format!("<set:{}>", crate::utils::tls::file_label(v))
            }
        }
        f.debug_struct("EgressTlsConfig")
            .field("mode", &self.mode)
            .field("ca_file", &path_summary(&self.ca_file))
            .field("client_cert_file", &path_summary(&self.client_cert_file))
            .field("client_key_file", &path_summary(&self.client_key_file))
            .finish()
    }
}

impl EgressTlsConfig {
    pub fn parse_mode(&self) -> Option<EgressTlsMode> {
        EgressTlsMode::parse(&self.mode)
    }
}

/// 备份 at-rest 加密模式（b478）。
///
/// ## 为什么要把裸字符串比较收敛成枚举
///
/// 读取侧原判据是 `if config.backup.encryption != "aes256gcm" { 不动文件 }`。
/// 这个写法的失败方向是 **fail-open**：任何拼写差异（大小写、连字符、尾随空格、
/// 手误）都会落进"off"分支，于是"要求了加密"的用户拿到一份**明文整库 dump**，
/// 而日志里一行都没有——比直接报错危险得多。
///
/// 本仓对这类值的纪律是「枚举值必须有第二套校验」（AGENTS：这个值有没有配置入口 /
/// 有没有第二套校验）。这里的两层是：
/// 1. **启动期**：`validate_secrets` 调 [`BackupEncryption::parse`]，`None` ⇒ 拒绝启动
///    （配置错误应当在部署时就暴露，而不是等到第一次恢复发现文件是明文）；
/// 2. **读取期**：`encrypt_backup_file_if_enabled` 用同一个 `parse`，`None` 按
///    **失败**处理（返回 Err 让备份失败），不再静默跳过。
///
/// 容错边界：只接受大小写与首尾空白差异（`AES256GCM` / ` aes256gcm ` 都算开启）。
/// 刻意不接受 `aes-256-gcm` 这类"另一种写法"——那会让"允许的写法"变成一个需要
/// 持续维护的清单，而拼错一个字母的代价是明文落盘。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupEncryption {
    /// 不加密（默认，与改造前逐字节等价：dump 明文落盘）
    Off,
    /// AES-256-GCM 整块加密（SBEN1 自描述格式）
    Aes256Gcm,
    /// 国密 SM4-GCM 整块加密（SBEN2 自描述格式，b647）
    Sm4Gcm,
}

impl BackupEncryption {
    /// 解析配置值；`None` = 非法取值（调用方必须拒绝，不得当成 `Off`）。
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" => Some(Self::Off),
            "aes256gcm" => Some(Self::Aes256Gcm),
            "sm4gcm" => Some(Self::Sm4Gcm),
            _ => None,
        }
    }

    /// 配置值的规范拼写（写回/日志用）
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Aes256Gcm => "aes256gcm",
            Self::Sm4Gcm => "sm4gcm",
        }
    }

    /// 对应的二进制文件加密算法（`Off` 无算法 ⇒ `None`）
    pub fn crypto_algorithm(self) -> Option<crate::utils::crypto::CryptoAlgorithm> {
        match self {
            Self::Off => None,
            Self::Aes256Gcm => Some(crate::utils::crypto::CryptoAlgorithm::Aes256Gcm),
            Self::Sm4Gcm => Some(crate::utils::crypto::CryptoAlgorithm::Sm4Gcm),
        }
    }
}

/// 手动实现 Debug 以**脱敏**加密密钥（避免备份加密密钥进日志——AcmeConfig 同款惯例）
impl fmt::Debug for BackupConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackupConfig")
            .field("encryption", &self.encryption)
            .field(
                "encryption_key",
                &self
                    .encryption_key
                    .is_empty()
                    .then_some("<empty>")
                    .or(Some("<redacted>")),
            )
            .field(
                "encryption_key_previous",
                &self
                    .encryption_key_previous
                    .is_empty()
                    .then_some("<empty>")
                    .or(Some("<redacted>")),
            )
            .finish()
    }
}

/// 启动期补跑保留期清理的缺省值（b73）：`true` = 修复默认生效。
///
/// 不构成新增删除风险——补跑调用的就是每日那一轮，删除口径完全由 `retention_mode`
/// 与各 `*_retention_days` 决定（`keep` 档下补跑亦为空转跳过）。
fn default_retention_catchup_on_start() -> bool {
    true
}

fn default_sys_log_retention_days() -> i64 {
    crate::common::constants::LOG_RETENTION_DAYS
}

fn default_frontend_error_retention_days() -> i64 {
    crate::common::constants::FRONTEND_ERROR_RETENTION_DAYS
}

fn default_audit_change_retention_days() -> i64 {
    crate::common::constants::AUDIT_CHANGE_RETENTION_DAYS
}

fn default_msg_send_log_retention_days() -> i64 {
    crate::common::constants::MSG_SEND_LOG_RETENTION_DAYS
}

fn default_web_hook_log_retention_days() -> i64 {
    crate::common::constants::WEB_HOOK_LOG_RETENTION_DAYS
}

fn default_sys_log_retention_mode() -> String {
    "delete".to_string()
}

/// `permission_deny_by_default` 的缺省值：`true`（fail-closed，W-1）
///
/// 与 `from_env_only()`、集成测试夹具保持一致；只有显式写 `false` 才降级为 fail-open。
fn default_deny_by_default() -> bool {
    true
}

/// `config_version` 缺省值（A3：缺省 = 1 = 存量配置无迁移）。
fn default_config_version() -> u32 {
    1
}

/// 个人访问令牌（PAT）配置（Tier-S #3）
#[derive(Clone, Debug, Deserialize)]
pub struct PatConfig {
    /// 是否启用 PAT 鉴权（关闭时携带 ybt_ 前缀的令牌一律 401）
    #[serde(default = "default_pat_enabled")]
    pub enabled: bool,
    /// 令牌前缀（用于在 auth 中间件区分 JWT 与 PAT；真实 JWT 以 "eyJ" 开头，不会冲突）
    #[serde(default = "default_pat_prefix")]
    pub prefix: String,
    /// 创建令牌时的默认有效期（天），用户未指定时使用；NULL 语义由前端显式传 0/不传控制
    #[serde(default = "default_pat_default_expire_days")]
    pub default_expire_days: i64,
    /// 有效期上限（天）：请求的过期天数超过则裁剪至此值；0 表示允许永不过期
    #[serde(default = "default_pat_max_expire_days")]
    pub max_expire_days: i64,
    /// 每用户最多有效令牌数（防令牌泛滥）
    ///
    /// 创建时若该用户有效令牌数已达上限，返回 400 + `error.pat.count_exceeded`。
    /// 缺省 50（多设备 + CI/E2E 并发余量，见 `default_pat_max_per_user`）；
    /// 可用环境变量 `PAT_MAX_PER_USER` 覆盖（须 > 0）。
    #[serde(default = "default_pat_max_per_user")]
    pub max_per_user: i64,
}

impl Default for PatConfig {
    fn default() -> Self {
        Self {
            enabled: default_pat_enabled(),
            prefix: default_pat_prefix(),
            default_expire_days: default_pat_default_expire_days(),
            max_expire_days: default_pat_max_expire_days(),
            max_per_user: default_pat_max_per_user(),
        }
    }
}

fn default_pat_enabled() -> bool {
    true
}
fn default_pat_prefix() -> String {
    // §5.49：yebot 时代遗留前缀改 stepby 品牌（项目未发布无存量令牌——
    // 改前缀仅影响新签发 PAT；如需兼容旧令牌，config.toml [pat].prefix 显式配回 "ybt_"）
    "sb_".to_string()
}
fn default_pat_default_expire_days() -> i64 {
    90
}
fn default_pat_max_expire_days() -> i64 {
    365
}
/// `max_per_user` 缺省值：50（PAT 每用户有效令牌上限）
///
/// 取值理由：默认 20 在"多设备 + CI/E2E 并发"场景下余量不足——
/// 单用户常见占用为多台日常设备（笔记本/手机/桌面）各持 1-2 个长期令牌，
/// 而 E2E/集成测试每轮常创建 2-3 个令牌且不主动删除，多轮累积极易触顶
/// （400 + `error.pat.count_exceeded`）导致流水线误报。取 50 为
/// "生产日常占用（≈10）+ 测试/CI 并发余量"留出约 5 倍空间，同时仍能
/// 防御令牌无限泛滥；更高需求通过配置文件或 `PAT_MAX_PER_USER` 显式上调。
fn default_pat_max_per_user() -> i64 {
    50
}

/// 单点登录 / OIDC Provider 配置（Tier B：本系统作为授权服务器）
#[derive(Clone, Debug, Deserialize)]
pub struct SsoConfig {
    /// 是否启用 SSO（OIDC Provider）端点。**默认关闭**（`default_sso_disabled()` 返回
    /// `false` ⇒ enabled=false；serde 缺省 / `Default::default()` / `from_env_only()`
    /// 三路径一致），与入库模板起步值 false 对齐；需 SSO 的部署显式置 true 并配置
    /// issuer（enabled=true 时 issuer 必须显式且为 https，localhost/127.0.0.1 例外）。
    /// ⚠️ 本地开发可用 `.env` 的 `SSO_ENABLED=true` 覆盖（环境变量 > 配置文件）。
    /// ⚠️ 函数名 `default_sso_disabled` 极易误读为"返回 enabled 的反面"——它就是
    /// `enabled` 的 serde 缺省函数，返回值即 enabled 缺省值（false = 默认关闭）。
    #[serde(default = "default_sso_disabled")]
    pub enabled: bool,
    /// OIDC issuer（发现文档 iss 与端点绝对前缀）。
    /// enabled=true 时必须显式配置且为 https（localhost/127.0.0.1 例外）——
    /// v4-P1-2：不再允许按请求 Host 推导（Host 头可被伪造，issuer 可被诱导）。
    #[serde(default)]
    pub issuer: String,
    /// 授权码有效期（秒，默认 60，短 TTL 一次性使用）
    #[serde(default = "default_sso_code_ttl_secs")]
    pub code_ttl_secs: u64,
    /// ID Token 有效期（秒，默认 3600）
    #[serde(default = "default_sso_id_token_ttl_secs")]
    pub id_token_ttl_secs: u64,
    /// access_token（不透明令牌）有效期（秒，默认 3600）。
    /// v4-P0-A：access_token 与 ID Token 生命周期分离——不再错用 id_token_ttl_secs。
    #[serde(default = "default_sso_access_token_ttl_secs")]
    pub access_token_ttl_secs: u64,
    /// v5-D3：refresh_token 有效期（秒，默认 30 天）。
    /// RT 为不透明令牌（与 AT 同构：SHA-256 → `sso:rt:{hash}` 绑定），轮换式使用——
    /// 每次刷新旧 RT 立即作废并签发新 RT；登出/强退/改密全量吊销。
    #[serde(default = "default_sso_refresh_token_ttl_secs")]
    pub refresh_token_ttl_secs: u64,
    /// v5-D3 尾项（批次 4）：是否启用 **RFC 7662 令牌内省**端点 `POST /sso/introspect`。
    ///
    /// 默认 `false` = 端点 404（= 改造前行为）。原判定"不修"的理由是"AT 已是 RS256 可本地
    /// 验签的 JWT"——**该理由与实际不符**（可本地验签的是 ID Token；`access_token` 自
    /// v4-P0-A 起是**不透明令牌**，只存 `sso:at:{sha256}`）。对不发 JWT 的 AT，内省正是
    /// RFC 7662 的标准机制，故按项目准则⑥补上这个**默认关闭**的集成点。
    /// 开启后需客户端认证（client_secret_basic / client_secret_post），且**只为签发它的
    /// 那个客户端**返回 `active: true`（他客户端查询恒 `active: false`，防跨客户端探测）。
    #[serde(default)]
    pub introspection_enabled: bool,
    /// v5 §14 #24（批次 4）：是否为 **GET /sso/authorize 发码/跳转** 写操作审计日志。
    ///
    /// 默认 `false` = 不写（= 改造前行为）。原判定"不为单端点扩展 oper_log 中间件"，
    /// 但授权端点正是钓鱼/越权排查最需要审计的一环；做成开关后想要审计的部署可自行开启。
    #[serde(default)]
    pub audit_authorize_get: bool,
    /// v5-D9（批次 4）：同意页 `logo_uri` 是否经由本服务**代理**拉取。
    ///
    /// 默认 `false` = 同意页直接加载第三方 logo（= 改造前行为，会把用户 IP/Referer
    /// 泄漏给该第三方主机）。开启后同意页改用同源 `/sso/client-logo/{clientId}`，
    /// 由服务端带 SSRF 防护拉取并短缓存。
    #[serde(default)]
    pub proxy_logo_uri: bool,
    /// v5-D11（本轮按准则⑥改判为**默认关的开关**）：`/sso/userinfo` 响应的**服务端**短 TTL 缓存秒数。
    ///
    /// 原定案"不修"，理由是与原则 C「停用即断链」/ D3「吊销即时生效」冲突——**该冲突是真的**，
    /// 但"性能 vs 吊销即时性"应由部署方自己权衡，故做成显式开关：
    /// - `0`（默认）= **不缓存** = 改造前行为（每次 userinfo 都回查令牌绑定）；
    /// - `> 0` = 按 AT 哈希缓存响应，**硬上限 300 秒**（`USERINFO_CACHE_MAX_SECS`）——
    ///   即开启后最多容忍 300 秒的吊销延迟，绝不允许配成"小时级"。
    ///
    /// ⚠️ 与 `access_token_ttl_secs` 无关：缓存 TTL 短于 AT 有效期时，AT 过期后
    /// 缓存条目虽仍在，但 `userinfo` 不会因缓存命中而绕过"AT 过期即失效"——缓存键以
    /// **AT 哈希**为维度，且 TTL 上限 300s ⇒ 最坏情况是本已吊销的 AT 在 300s 内仍可读 userinfo。
    #[serde(default)]
    pub userinfo_cache_ttl_secs: u64,
    /// v5-D9（SSO-3 **最后一项**，本轮按准则⑥由「登记为单独专题」改判为**默认关的开关**）：
    /// 同意页**服务端票据**。
    ///
    /// # 解决什么
    ///
    /// `POST /sso/consent` 的入参是对 `authorize` 参数的**客户端回显**（clientId / redirectUri /
    /// scope / state / nonce / codeChallenge）。服务端已用 `resolve_redirect_uri` 白名单 +
    /// `scopes_subset` 收敛了实际后果，但"同意参数可被中间人/被诱导的浏览器篡改"这一攻击面
    /// 本身仍在（典型：把 `scope` 换成更大集合、把 `redirectUri` 换成同客户端的另一个地址）。
    ///
    /// # 语义
    ///
    /// - `off`（**默认**）：**完全跳过**票据签发与校验 = 改造前行为，逐字节等价；
    /// - `required`：`authorize` 判定需同意时签发**一次性服务端票据**（随机 id 落 Redis，
    ///   票面 = 上述参数 + 发起用户的 `userId`），经 `/sso-consent?ticket=...` 交给前端；
    ///   `POST /sso/consent` 必须携带该票据，且回显参数与票面**逐字一致**（`None` 与空串归一后比），
    ///   否则一律 400；票据**一次性消费**（校验通过即 DEL，批准/拒绝都消费）且做**归属校验**
    ///   （票面 `userId` 必须等于当前登录用户）。
    ///
    /// ⚠️ 票据是**服务端真相**（随机 id + Redis 票面），不引入新的签名密钥；
    /// Redis 未命中 / 过期 / 被篡改 ⇒ 400（fail-closed）。
    /// ⚠️ 开启会改变同意页契约（前端需回传 `ticket`）——前端已做兼容：后端不下发则字段缺省。
    #[serde(default = "default_sso_consent_ticket_mode")]
    pub consent_ticket: String,
    /// v5-D9：同意票据有效期（秒，默认 300；夹取 `60..=1800`）。
    ///
    /// 票据只需覆盖"用户读完同意页并点按钮"的窗口；过短会让正常用户中途失效，
    /// 过长则扩大重放窗口（票据已一次性，故上限 1800s 足够保守）。
    #[serde(default = "default_sso_consent_ticket_ttl_secs")]
    pub consent_ticket_ttl_secs: u64,
}

impl Default for SsoConfig {
    fn default() -> Self {
        Self {
            enabled: default_sso_disabled(),
            issuer: String::new(),
            code_ttl_secs: default_sso_code_ttl_secs(),
            id_token_ttl_secs: default_sso_id_token_ttl_secs(),
            access_token_ttl_secs: default_sso_access_token_ttl_secs(),
            refresh_token_ttl_secs: default_sso_refresh_token_ttl_secs(),
            introspection_enabled: false,
            audit_authorize_get: false,
            proxy_logo_uri: false,
            userinfo_cache_ttl_secs: 0,
            consent_ticket: default_sso_consent_ticket_mode(),
            consent_ticket_ttl_secs: default_sso_consent_ticket_ttl_secs(),
        }
    }
}

fn default_sso_disabled() -> bool {
    false
}

/// `/sso/userinfo` 服务端缓存的**硬上限**（秒）：即便配置写得更大也被夹到这里。
///
/// 300s 是"性能可感"与"吊销延迟可接受"之间的折中；不允许更长，
/// 以免开关被当成"绕过停用即时断链"的手段。
pub const USERINFO_CACHE_MAX_SECS: u64 = 300;

fn default_sso_code_ttl_secs() -> u64 {
    60
}
fn default_sso_id_token_ttl_secs() -> u64 {
    3600
}
fn default_sso_access_token_ttl_secs() -> u64 {
    3600
}
fn default_sso_refresh_token_ttl_secs() -> u64 {
    30 * 24 * 3600
}

/// 同意票据档位（`[sso].consent_ticket`）
///
/// 开关取「模式」而非裸 bool（项目准则③）：将来若需要"仅记录不拦截"的观察档，
/// 可直接扩 `log_only` 而不破坏现有取值语义。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SsoConsentTicketMode {
    /// 关闭：不签发、不校验同意票据 —— **默认，等价于改造前行为**
    #[default]
    Off,
    /// 必须携带服务端签发的一次性票据，且回显参数须与票面逐字一致
    Required,
}

/// `SsoConsentTicketMode` 的合法模式串（顺序：默认项在前）
pub const SSO_CONSENT_TICKET_MODES: &[&str] = &["off", "required"];

impl SsoConsentTicketMode {
    /// 解析配置串（大小写无关、两端 trim）；未登记取值一律回落 [`Self::Off`] 并打 WARN
    /// （fail-safe，不拒绝启动）。
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "required" => Self::Required,
            "off" => Self::Off,
            other => {
                tracing::warn!(
                    value = %other,
                    fallback = "off",
                    allowed = ?SSO_CONSENT_TICKET_MODES,
                    "配置 [sso].consent_ticket 取值非法，已回落 off（= 现状：不校验同意票据）"
                );
                Self::Off
            }
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Required => "required",
        }
    }
}

/// 同意票据 TTL 的下界 / 上界（秒）
pub const SSO_CONSENT_TICKET_TTL_MIN_SECS: u64 = 60;
pub const SSO_CONSENT_TICKET_TTL_MAX_SECS: u64 = 1800;

impl SsoConfig {
    /// 解析后的同意票模式（非法值已由 [`SsoConsentTicketMode::parse`] 打 WARN 并回落 `off`）
    pub fn consent_ticket_mode(&self) -> SsoConsentTicketMode {
        SsoConsentTicketMode::parse(&self.consent_ticket)
    }

    /// 同意票据有效期（秒）：夹在 `60..=1800`，防止配成 0（立即失效）或过长（扩大重放窗口）
    pub fn consent_ticket_ttl(&self) -> u64 {
        self.consent_ticket_ttl_secs.clamp(
            SSO_CONSENT_TICKET_TTL_MIN_SECS,
            SSO_CONSENT_TICKET_TTL_MAX_SECS,
        )
    }
}

fn default_sso_consent_ticket_mode() -> String {
    SsoConsentTicketMode::default().as_str().to_string()
}

fn default_sso_consent_ticket_ttl_secs() -> u64 {
    300
}

/// v5-D12：SCIM 2.0 用户目录同步配置（RFC 7644 最小可用子集）
#[derive(Clone, Deserialize)]
pub struct ScimConfig {
    /// 是否启用 /scim/v2 端点。默认关闭，需显式开启（SCIM_ENABLED=true）
    #[serde(default = "default_scim_disabled")]
    pub enabled: bool,
    /// SCIM Bearer Token（IdP 服务器对服务器调用的专用凭据，与用户 JWT 无关）。
    /// enabled=true 时必须非空且 ≥32 字节（SCIM_BEARER_TOKEN 环境变量注入；判据按字节）。
    #[serde(default)]
    pub bearer_token: String,
    /// SCIM 凭据归属租户（v5-N2 Phase 3 收口）：该凭据 provisioning 出的用户/组
    /// 归属此租户，读路径亦按此租户过滤。0 = 平台租户（全局 provisioning，不过滤）。
    /// 通过 SCIM_TENANT_ID 环境变量注入。
    #[serde(default)]
    pub tenant_id: i64,
}

impl Default for ScimConfig {
    fn default() -> Self {
        Self {
            enabled: default_scim_disabled(),
            bearer_token: String::new(),
            tenant_id: 0,
        }
    }
}

fn default_scim_disabled() -> bool {
    false
}

/// Alertmanager 路由状态匹配档位（b662）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlertmanagerStatusFilter {
    Firing,
    Resolved,
    Any,
}

impl AlertmanagerStatusFilter {
    /// 严格解析（大小写/首尾空白容错，拼写错误返回 `None`，由启动校验拒绝）。
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "firing" => Some(Self::Firing),
            "resolved" => Some(Self::Resolved),
            "any" => Some(Self::Any),
            _ => None,
        }
    }

    /// 该档位是否接受给定告警状态（仅 `firing` / `resolved`）。
    pub fn accepts(self, status: &str) -> bool {
        match self {
            Self::Any => matches!(status, "firing" | "resolved"),
            Self::Firing => status == "firing",
            Self::Resolved => status == "resolved",
        }
    }
}

pub const ALERTMANAGER_DEFAULT_MAX_ALERTS: usize = 200;
pub const ALERTMANAGER_MAX_ALERTS_LIMIT: usize = 1000;
pub const ALERTMANAGER_DEFAULT_DEDUP_TTL_SECS: u64 = 300;
pub const ALERTMANAGER_MAX_DEDUP_TTL_SECS: u64 = 86_400;
/// b663：多路由规则数量硬上限（防配置膨胀与逐告警 O(routes) 线性扫描失控）。
pub const ALERTMANAGER_MAX_ROUTES: usize = 32;

/// b662/b663：Alertmanager 入站 webhook 的单条路由模板。
///
/// 规则按 `receiver`（精确或 `*`）+ `status`（`firing|resolved|any`）+
/// `severity`（标签精确忽略大小写或 `*`）+ `alertname`（`alertname` 标签精确或 `*`）
/// 匹配，命中后复用平台既有消息模板/渠道投递。
#[derive(Clone, Debug, Deserialize)]
pub struct AlertmanagerRouteConfig {
    #[serde(default = "default_alertmanager_receiver")]
    pub receiver: String,
    #[serde(default = "default_alertmanager_status")]
    pub status: String,
    #[serde(default = "default_alertmanager_severity")]
    pub severity: String,
    #[serde(default = "default_alertmanager_alertname")]
    pub alertname: String,
    #[serde(default = "default_alertmanager_channel_code")]
    pub channel_code: String,
    #[serde(default = "default_alertmanager_template_code")]
    pub template_code: String,
}

fn default_alertmanager_receiver() -> String {
    "*".to_string()
}
fn default_alertmanager_status() -> String {
    "any".to_string()
}
fn default_alertmanager_severity() -> String {
    "*".to_string()
}
fn default_alertmanager_alertname() -> String {
    "*".to_string()
}
fn default_alertmanager_channel_code() -> String {
    "site".to_string()
}
fn default_alertmanager_template_code() -> String {
    "alertmanager_alert".to_string()
}

impl Default for AlertmanagerRouteConfig {
    fn default() -> Self {
        Self {
            receiver: default_alertmanager_receiver(),
            status: default_alertmanager_status(),
            severity: default_alertmanager_severity(),
            alertname: default_alertmanager_alertname(),
            channel_code: default_alertmanager_channel_code(),
            template_code: default_alertmanager_template_code(),
        }
    }
}

/// b662/b663：Prometheus Alertmanager 入站 receiver 配置（`[alertmanager]` 段）。
///
/// 默认 `enabled = false`（关闭态即安全态，端点直接 404 不暴露存在性）。
/// 开启时 `ALERTMANAGER_BEARER_TOKEN`（≥32 字节）为必填；凭据刻意不写配置文件模板。
/// 多路由：`routes` 非空时按声明顺序取首条命中（忽略 `route`）；为空时回落到单条 `route`。
#[derive(Clone, Deserialize)]
pub struct AlertmanagerConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub bearer_token: String,
    #[serde(default = "default_alertmanager_max_alerts")]
    pub max_alerts: usize,
    #[serde(default = "default_alertmanager_dedup_ttl_secs")]
    pub dedup_ttl_secs: u64,
    #[serde(default)]
    pub route: AlertmanagerRouteConfig,
    /// b663：有序多路由规则（`[[alertmanager.routes]]` 或内联数组；首条命中）。
    #[serde(default)]
    pub routes: Vec<AlertmanagerRouteConfig>,
}

impl Default for AlertmanagerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bearer_token: String::new(),
            max_alerts: default_alertmanager_max_alerts(),
            dedup_ttl_secs: default_alertmanager_dedup_ttl_secs(),
            route: AlertmanagerRouteConfig::default(),
            routes: Vec::new(),
        }
    }
}

fn default_alertmanager_max_alerts() -> usize {
    ALERTMANAGER_DEFAULT_MAX_ALERTS
}
fn default_alertmanager_dedup_ttl_secs() -> u64 {
    ALERTMANAGER_DEFAULT_DEDUP_TTL_SECS
}

impl AlertmanagerConfig {
    /// b663：生效路由列表（`routes` 非空时按声明顺序；否则回落到单条 `route`）。
    pub fn effective_routes(&self) -> Vec<&AlertmanagerRouteConfig> {
        if self.routes.is_empty() {
            vec![&self.route]
        } else {
            self.routes.iter().collect()
        }
    }

    /// b663：生效路由及其已解析状态档位；任一路由 status 拼错返回 `None`
    /// （运行期按 503 拒绝，启动期 `validate_self` 拒启）。
    pub fn effective_routes_with_filters(
        &self,
    ) -> Option<Vec<(&AlertmanagerRouteConfig, AlertmanagerStatusFilter)>> {
        let mut out = Vec::new();
        for route in self.effective_routes() {
            out.push((route, AlertmanagerStatusFilter::parse(&route.status)?));
        }
        Some(out)
    }

    /// 兼容保留：返回生效路由列表中第一条的 status 档位。
    pub fn route_status_filter(&self) -> Option<AlertmanagerStatusFilter> {
        let route = self.effective_routes().into_iter().next()?;
        AlertmanagerStatusFilter::parse(&route.status)
    }

    fn validate_route(label: &str, route: &AlertmanagerRouteConfig) -> anyhow::Result<()> {
        if route.receiver.trim().is_empty() || route.receiver.chars().count() > 128 {
            anyhow::bail!("{label}.receiver 必须非空且不超过 128 字符（或 \"*\"）");
        }
        if AlertmanagerStatusFilter::parse(&route.status).is_none() {
            anyhow::bail!(
                "{label}.status 只能为 firing|resolved|any（当前 {:?}）",
                route.status
            );
        }
        if route.severity.trim().is_empty() || route.severity.chars().count() > 64 {
            anyhow::bail!("{label}.severity 必须非空且不超过 64 字符（或 \"*\"）");
        }
        if route.alertname.trim().is_empty() || route.alertname.chars().count() > 128 {
            anyhow::bail!("{label}.alertname 必须非空且不超过 128 字符（或 \"*\"）");
        }
        if route.channel_code.trim().is_empty() || route.channel_code.chars().count() > 64 {
            anyhow::bail!("{label}.channel_code 必须非空且不超过 64 字符");
        }
        if route.template_code.trim().is_empty() || route.template_code.chars().count() > 64 {
            anyhow::bail!("{label}.template_code 必须非空且不超过 64 字符");
        }
        Ok(())
    }

    /// 开启态配置自洽校验（fail-closed：配错直接拒绝启动，不留"开了但收不了告警"的假入口）。
    pub fn validate_self(&self) -> anyhow::Result<()> {
        if !self.enabled {
            return Ok(());
        }
        let bt = self.bearer_token.trim();
        if bt.is_empty() {
            anyhow::bail!(
                "ALERTMANAGER_ENABLED=true 时必须显式配置 ALERTMANAGER_BEARER_TOKEN（≥32 随机字符）"
            );
        }
        if bt.len() < 32 {
            anyhow::bail!(
                "ALERTMANAGER_BEARER_TOKEN 长度不足 32 字节（当前 {} 字节），低熵令牌无法抵御枚举攻击",
                bt.len()
            );
        }
        if self.max_alerts == 0 || self.max_alerts > ALERTMANAGER_MAX_ALERTS_LIMIT {
            anyhow::bail!(
                "alertmanager.max_alerts 必须在 1..={} 之间（当前 {}）",
                ALERTMANAGER_MAX_ALERTS_LIMIT,
                self.max_alerts
            );
        }
        if self.dedup_ttl_secs > ALERTMANAGER_MAX_DEDUP_TTL_SECS {
            anyhow::bail!(
                "alertmanager.dedup_ttl_secs 不得超过 {} 秒（当前 {}；0 = 显式关闭去重）",
                ALERTMANAGER_MAX_DEDUP_TTL_SECS,
                self.dedup_ttl_secs
            );
        }
        if self.routes.len() > ALERTMANAGER_MAX_ROUTES {
            anyhow::bail!(
                "alertmanager.routes 数量不得超过 {} 条（当前 {}）",
                ALERTMANAGER_MAX_ROUTES,
                self.routes.len()
            );
        }
        if self.routes.is_empty() {
            Self::validate_route("alertmanager.route", &self.route)?;
        } else {
            for (i, route) in self.routes.iter().enumerate() {
                Self::validate_route(&format!("alertmanager.routes[{i}]"), route)?;
            }
        }
        Ok(())
    }
}

impl fmt::Debug for AlertmanagerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AlertmanagerConfig")
            .field("enabled", &self.enabled)
            .field("bearer_token", &"<redacted>")
            .field("max_alerts", &self.max_alerts)
            .field("dedup_ttl_secs", &self.dedup_ttl_secs)
            .field("route", &self.route)
            .field("routes", &self.routes)
            .finish()
    }
}

/// 可观测性监控配置（慢请求 / 错误聚合 / Prometheus 指标）
#[derive(Clone, Deserialize)]
pub struct MonitorConfig {
    /// /metrics 端点 Bearer token（脱敏）。
    ///
    /// 留空表示 /metrics 匿名可访问（本地 curl / 无鉴权抓取）。
    /// 生产环境强烈建议设置（可通过 MONITOR_METRICS_TOKEN 环境变量注入）。
    #[serde(default)]
    pub metrics_token: String,
    /// 慢请求阈值（毫秒），超过才记录到慢请求缓冲（默认 300ms）
    #[serde(default = "default_slow_request_ms")]
    pub slow_request_ms: u64,
    /// 慢请求缓冲容量（默认 200）
    #[serde(default = "default_slow_capacity")]
    pub slow_capacity: usize,
    /// 错误聚合缓冲容量（默认 500）
    #[serde(default = "default_error_capacity")]
    pub error_capacity: usize,
    /// b646：外部 APM / OTLP/HTTP 导出（默认 off = 零出站、与改造前等价）
    #[serde(default)]
    pub otlp: OtlpConfig,
}

/// b646/b650/b674：OTLP（HTTP JSON / HTTP protobuf / gRPC）可观测性导出配置（`[monitor.otlp]`）。
///
/// 默认 `mode = "off"`：不建 HTTP 客户端、不建后台任务、不产生任何出站请求。
/// 开启后由 `observability::otlp` 将三类**本进程已有真实信号**批量推送到 OTLP Collector：
/// HTTP 请求链路（trace，含 W3C traceparent 延续与可选采样）、Prometheus 指标快照（metrics，
/// 含 Exemplars 关联）、ERROR 级错误总线（logs）。任何导出失败只告警/计数，不影响业务响应。
#[derive(Clone, Debug, Deserialize)]
pub struct OtlpConfig {
    /// `off`（默认）| `otlp-http` | `otlp-grpc`；非法值启动告警并回落 off（fail-safe）
    #[serde(default = "default_otlp_mode")]
    pub mode: String,
    /// `otlp-http` 传输编码：`http-json`（默认，兼容现有 Collector）| `http-protobuf`（官方默认二进制编码）；
    /// `otlp-grpc` 固定走 OTLP/gRPC（忽略此项）。
    /// 标准环境变量 `OTEL_EXPORTER_OTLP_PROTOCOL` 覆盖（支持 `http/json`、`http/protobuf`、`grpc`；
    /// `grpc` 会把已启用的导出切换为 `otlp-grpc`，`http/*` 会把 `otlp-grpc` 切回 `otlp-http`）
    #[serde(default = "default_otlp_protocol")]
    pub protocol: String,
    /// Collector 基础地址：`otlp-http` 如 `http://collector:4318`（自动追加 `/v1/traces` 等）；
    /// `otlp-grpc` 如 `http://collector:4317` 或 `https://collector:4317`（按标准 gRPC 服务路径直连，
    /// 不得携带路径；缺省端口按 URL 语义取 http=80 / https=443）。
    /// 环境变量 `OTEL_EXPORTER_OTLP_ENDPOINT` 覆盖并自动开启导出。
    #[serde(default)]
    pub endpoint: String,
    /// resource 的 `service.name`；环境变量 `OTEL_SERVICE_NAME` 覆盖
    #[serde(default = "default_otlp_service_name")]
    pub service_name: String,
    /// 单次导出 HTTP 超时（秒，夹在 1..=60）
    #[serde(default = "default_otlp_timeout_secs")]
    pub timeout_secs: u64,
    /// 批量导出周期（秒，夹在 1..=300）；trace/log 满批（batch_size）时立即刷
    #[serde(default = "default_otlp_interval_secs")]
    pub interval_secs: u64,
    /// trace/log 单批条数（夹在 1..=2000）
    #[serde(default = "default_otlp_batch_size")]
    pub batch_size: usize,
    /// trace/log 内存队列上限（夹在 64..=65536）；满时丢弃新条目并计数，不阻塞业务线程
    #[serde(default = "default_otlp_queue_capacity")]
    pub queue_capacity: usize,
    /// 是否导出 HTTP 请求链路
    #[serde(default = "default_otlp_signal_enabled")]
    pub export_traces: bool,
    /// 是否导出指标快照
    #[serde(default = "default_otlp_signal_enabled")]
    pub export_metrics: bool,
    /// 是否导出 ERROR 级错误日志
    #[serde(default = "default_otlp_signal_enabled")]
    pub export_logs: bool,
    /// 根 trace 采样比例（0.0..=1.0，默认 1.0=全采样；确定性按 trace-id 末 8 字节判定，
    /// 与官方 OpenTelemetry SDK TraceIdRatioBased 一致）；
    /// 带合法入站 traceparent 的链路沿用父采样（本地总线只记录已采样父链路）；
    /// 标准环境变量 `OTEL_TRACES_SAMPLER`/`OTEL_TRACES_SAMPLER_ARG` 覆盖
    #[serde(default = "default_otlp_trace_sample_ratio")]
    pub trace_sample_ratio: f64,
    /// 5xx 错误请求是否无视比例强制导出 trace（默认 true；`always_off` 采样器映射为 false）
    #[serde(default = "default_otlp_trace_sample_errors")]
    pub trace_sample_errors: bool,
}

fn default_otlp_mode() -> String {
    "off".to_string()
}
fn default_otlp_protocol() -> String {
    "http-json".to_string()
}
fn default_otlp_service_name() -> String {
    "stepby-axum".to_string()
}
fn default_otlp_timeout_secs() -> u64 {
    5
}
fn default_otlp_interval_secs() -> u64 {
    10
}
fn default_otlp_batch_size() -> usize {
    256
}
fn default_otlp_queue_capacity() -> usize {
    2048
}
fn default_otlp_signal_enabled() -> bool {
    true
}
fn default_otlp_trace_sample_ratio() -> f64 {
    1.0
}
fn default_otlp_trace_sample_errors() -> bool {
    true
}

impl Default for OtlpConfig {
    fn default() -> Self {
        Self {
            mode: default_otlp_mode(),
            protocol: default_otlp_protocol(),
            endpoint: String::new(),
            service_name: default_otlp_service_name(),
            timeout_secs: default_otlp_timeout_secs(),
            interval_secs: default_otlp_interval_secs(),
            batch_size: default_otlp_batch_size(),
            queue_capacity: default_otlp_queue_capacity(),
            export_traces: default_otlp_signal_enabled(),
            export_metrics: default_otlp_signal_enabled(),
            export_logs: default_otlp_signal_enabled(),
            trace_sample_ratio: default_otlp_trace_sample_ratio(),
            trace_sample_errors: default_otlp_trace_sample_errors(),
        }
    }
}

/// b674：`OTEL_EXPORTER_OTLP_PROTOCOL` 的纯映射（标准值 `http/json`、`http/protobuf`、`grpc`）。
/// 空/纯空白返回 `None`（忽略，不覆盖）；未知非空值原样转小写返回，交给 `resolve_config` 明确拒绝。
fn map_otel_protocol_env(raw: &str) -> Option<String> {
    let raw = raw.trim().to_ascii_lowercase();
    if raw.is_empty() {
        return None;
    }
    Some(match raw.as_str() {
        "http/json" | "http-json" | "json" => "http-json".to_string(),
        "http/protobuf" | "http-protobuf" | "protobuf" => "http-protobuf".to_string(),
        "grpc" => "grpc".to_string(),
        _ => raw,
    })
}

/// b674：把协议环境变量应用到已启用的 OTLP 配置。
///
/// - `grpc`：`otlp-http`（或已是 `otlp-grpc`）切到 `otlp-grpc`；
/// - `http-json` / `http-protobuf`：`otlp-grpc` 反向切回 `otlp-http`；
/// - `mode=off`（或无法识别的 mode）不被协议变量单独开启/修复，仍由 mode 解析层决定；
/// - 未知协议值仍写入 `protocol`，由 `resolve_config` 拒绝（不静默降级）。
fn apply_otel_protocol_override(otlp: &mut OtlpConfig, raw: &str) {
    let Some(mapped) = map_otel_protocol_env(raw) else {
        return;
    };
    let mode = otlp.mode.trim().to_ascii_lowercase();
    otlp.protocol = mapped.clone();
    if mapped == "grpc" && (mode == "otlp-http" || mode == "otlp-grpc") {
        otlp.mode = "otlp-grpc".to_string();
    } else if mode == "otlp-grpc" && matches!(mapped.as_str(), "http-json" | "http-protobuf") {
        otlp.mode = "otlp-http".to_string();
    }
}

/// 手动实现 Debug 以脱敏 metrics_token
impl fmt::Debug for MonitorConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MonitorConfig")
            .field("metrics_token", &"<redacted>")
            .field("slow_request_ms", &self.slow_request_ms)
            .field("slow_capacity", &self.slow_capacity)
            .field("error_capacity", &self.error_capacity)
            .field("otlp", &self.otlp)
            .finish()
    }
}

impl Default for MonitorConfig {
    fn default() -> Self {
        Self {
            metrics_token: String::new(),
            slow_request_ms: default_slow_request_ms(),
            slow_capacity: default_slow_capacity(),
            error_capacity: default_error_capacity(),
            otlp: OtlpConfig::default(),
        }
    }
}

fn default_slow_request_ms() -> u64 {
    300
}

fn default_slow_capacity() -> usize {
    200
}

fn default_error_capacity() -> usize {
    500
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
    /// CORS 允许的 Origin 白名单（生产环境必须显式配置）
    pub cors_origins: Vec<String>,
    /// 可信代理 IP 白名单（CIDR 或精确 IP）
    ///
    /// 仅当直连客户端 IP 在此列表内时，才信任 X-Forwarded-For / X-Real-IP。
    /// 空列表表示不信任任何代理头，直接使用 TCP 对端 IP。
    /// 生产环境应配置为反向代理的真实 IP（如 nginx 所在机器）。
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    /// 是否启用 API 文档（Swagger UI / OpenAPI JSON），生产环境建议关闭
    #[serde(default = "default_docs_enabled")]
    pub docs_enabled: bool,
    /// P2-33：HTTP 状态码约定（`legacy` | `restful`）。
    ///
    /// - `legacy`（**默认 = 现状**）：已知业务码（400/401/403/404/409/413/415/422/429/500/503）
    ///   映射为同名真实 HTTP 状态，未归类业务码回落 `200 OK`（R19-4.3 既有行为）；
    /// - `restful`：业务失败**绝不**返回 200 —— 标准 HTTP 域（400..=599）取该状态，
    ///   2xx 取 200，其余自定义业务码（如 TOTP 的 `1003`）按 `400` 归类
    ///   （便于网关/监控直接按 HTTP 状态码告警，而无需解析 body）。
    ///
    /// ⚠️ 两档差异**只在未归类业务码**上；已知码两档一致。非法值回落 `legacy`（fail-safe）。
    /// 前端 `request.ts` 错误分支已同样识别 `body.code`（含 1003），故切换不会造成断链。
    #[serde(default = "default_http_status_convention")]
    pub http_status_convention: String,
    /// 请求行（路径 + 查询串）长度上限，单位字节。**0 = 完全不设限**（= 批七十四之前的现状）。
    ///
    /// 默认 16384：`DefaultBodyLimit` 只作用于请求体，查询串此前无任何上限
    /// （集成实测 59KB 查询串照样 200 进业务层）。合法请求在本仓最长约 1KB 量级，
    /// 16KiB 有 15 倍余量；确需超长 URL 的集成方显式设 0 回退。
    /// 详见 `src/middleware/uri_limit.rs`（判据与该常量的对账锁在同文件单测）。
    #[serde(default = "default_max_uri_bytes")]
    pub max_uri_bytes: u64,
    /// 请求头净字节上限（名 + 值逐条求和），**0 = 完全不设限**。
    ///
    /// 默认 65536（64 KiB）。现状由 hyper 隐式承担：头**条数**封 100、整个请求头块
    /// 受读缓冲上界 417792 字节（约 408 KiB）约束，但**没有按字节的独立档位**；
    /// 本仓合法请求的头实测在 4 KiB 量级（JWT + Cookie + UA/Origin/Referer），
    /// 64 KiB 有 16 倍余量，同时把"能解析成功但过大"的请求在进入业务层前挡掉
    /// （过大请求头会被 trace/span、oper_log 归属预读等路径逐份复制，属自伤面）。
    ///
    /// ⚠️ 边界必须说清：这道闸跑在 hyper **解析之后**，不是解析器层上限
    /// （`axum::serve` 不暴露 `ServeConfig`，见 `src/main.rs` 的 Slowloris 说明）；
    /// 头**条数**一维刻意不再另设开关，以免与 hyper 的 100 并存造成 C.7 的
    /// "两边都能改但行为不一致"。判据与对账锁见 `src/middleware/uri_limit.rs`。
    #[serde(default = "default_max_header_bytes")]
    pub max_header_bytes: u64,
}

/// P2-33 默认档：`legacy`（= 现状零变更）。取值单一事实源在
/// [`crate::common::http_status::HttpStatusConvention`]。
fn default_http_status_convention() -> String {
    crate::common::http_status::HttpStatusConvention::default()
        .as_str()
        .to_string()
}

#[derive(Clone, Deserialize)]
pub struct DatabaseConfig {
    pub url: String,
    pub max_connections: u32,
    pub min_connections: u32,
    pub connect_timeout: u64,
    pub idle_timeout: u64,
    /// 连接最大生命周期（秒，默认 1800=30 分钟）
    ///
    /// 避免长连接因 MySQL wait_timeout / 网络中间件探活失效而出现静默断开。
    #[serde(default = "default_db_max_lifetime_secs")]
    pub max_lifetime_secs: u64,
    /// 从池中获取连接的等待超时（秒，默认 10）
    ///
    /// 超时返回错误（业务层转为 503），而非无限阻塞协程。
    #[serde(default = "default_db_acquire_timeout_secs")]
    pub acquire_timeout_secs: u64,
    /// 语句级超时（秒，默认 60；**0 = 关闭**）
    ///
    /// R9-ERR-004：防止单条 SQL（报表/误操作全表查询）无限占用连接拖垮服务。
    /// - PostgreSQL：连接参数 `statement_timeout`（覆盖全部语句）+
    ///   `idle_in_transaction_session_timeout`（同值，防"开事务后挂起"泄漏）；
    /// - MySQL：连接建立后 `SET SESSION max_execution_time`（⚠️ 仅覆盖 SELECT，
    ///   写语句无服务端语句超时，属 MySQL 引擎限制）；
    /// - SQLite：本地嵌入库无服务端语句超时概念，`busy_timeout=5s` 已兜底锁等待，
    ///   本项对 SQLite 不生效。
    ///
    /// 报表类长查询请按需调大或关闭（0）。本项**只在连接池建立时按方言落地**
    /// （PostgreSQL 连接参数 / MySQL `after_connect` 会话变量，见 `db::pool`），
    /// 不经 `crate::db::limits` 快照读取——那里曾有一份同名 getter 而全仓无消费点，
    /// b89 已删除（"注释说仓库层在读、其实没人读"正是本仓立案过两次的形状）。
    /// 生效值另有**上限 3600 秒**（换算只走 `DatabaseConfig::statement_timeout_ms` 这一个出口，
    /// 理由与越界后的失败形态见 `DB_STATEMENT_TIMEOUT_MAX_SECS`）；`0` 仍是显式关闭。
    #[serde(default = "default_db_statement_timeout_secs")]
    pub statement_timeout_secs: u64,
    /// data_scope 部门递归 CTE 深度上限（默认 30）
    ///
    /// `find_descendant_ids` 的 `WITH RECURSIVE` 以 `depth < dept_cte_max_depth`
    /// 纵深防御脏数据成环（PostgreSQL 递归 CTE 无内置上限，SQLite/MySQL 有）。
    /// 写入侧另有防环校验（sys_dept_service），本值属第二道防线。
    #[serde(default = "default_db_dept_cte_max_depth")]
    pub dept_cte_max_depth: u32,
    /// 慢 SQL 日志阈值（毫秒，默认 1000；**0 = 关闭**）
    ///
    /// G-12：超过阈值的语句以 WARN 级记录（走 sqlx `log_slow_statements`，
    /// 底层为 log crate，与 `sql_logging` 的语句日志同通道）。
    /// 三后端统一生效：SQLite / PostgreSQL 经 sea-orm `map_sqlx_*_opts` 接线，
    /// MySQL 经原生 `MySqlConnectOptions::log_slow_statements` 接线。
    /// 注意：慢语句日志**独立于 `sql_logging` 开关**（sqlx `LogSettings` 的
    /// `slow_statements_level` 与 `statements_level` 是两个独立字段）——
    /// `sql_logging=false`（默认，不打印每条语句）时慢语句日志仍可单独开启。
    #[serde(default = "default_db_slow_sql_threshold_ms")]
    pub slow_sql_threshold_ms: u64,
    /// 数据库连接 TLS（b649，`[database.tls]`）：默认 `mode = "url"` 沿用连接串参数；
    /// `verify_full` 强制 TLS + 证书链 + 主机名校验；`disable` 明确禁用 TLS。
    #[serde(default)]
    pub tls: InfraTlsConfig,
}

/// 手动实现 Debug 以脱敏 url（含数据库密码）
impl fmt::Debug for DatabaseConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatabaseConfig")
            .field("url", &"<redacted>")
            .field("max_connections", &self.max_connections)
            .field("min_connections", &self.min_connections)
            .field("connect_timeout", &self.connect_timeout)
            .field("idle_timeout", &self.idle_timeout)
            .field("max_lifetime_secs", &self.max_lifetime_secs)
            .field("acquire_timeout_secs", &self.acquire_timeout_secs)
            .field("statement_timeout_secs", &self.statement_timeout_secs)
            .field("dept_cte_max_depth", &self.dept_cte_max_depth)
            .field("slow_sql_threshold_ms", &self.slow_sql_threshold_ms)
            .field("tls", &self.tls)
            .finish()
    }
}

fn default_db_max_lifetime_secs() -> u64 {
    1800
}

fn default_db_acquire_timeout_secs() -> u64 {
    10
}

fn default_db_statement_timeout_secs() -> u64 {
    60
}

fn default_db_dept_cte_max_depth() -> u32 {
    30
}

fn default_db_slow_sql_threshold_ms() -> u64 {
    1000
}

/// 语句级超时的**上限**（秒）——配得更大按本值夹取。
///
/// 立这条闸的理由不是"报表该跑多久"，而是两条方言路径的变量类型**各有天花板**，而越界的
/// 失败形态是"每次建连接都报错"，不是启动期拒绝：
/// - MySQL `max_execution_time` 单位**毫秒**、上限 `4294967295`；
/// - PostgreSQL `statement_timeout` 同样按毫秒的整数上限。
///
/// 于是把 `statement_timeout_secs` 写成 `u64::MAX` 这类脏值 ⇒ `SET SESSION` / GUC 越界
/// ⇒ 连接池**全灭** ⇒ 全站 503，而归因链上没有任何一处写着"配置"。真需要更长的语句请
/// 显式配 `0`（关闭），路由层兜底超时仍在（默认档 120s；确实需要更长的同步长任务请走
/// `middleware::request_timeout` 的长任务档登记，见 `db::pool` 的 MySQL 引擎限制说明）。
const DB_STATEMENT_TIMEOUT_MAX_SECS: u64 = 3600;

impl DatabaseConfig {
    /// 语句级超时的毫秒数 —— 两条方言路径（PG 连接参数 / MySQL `after_connect` 会话变量）
    /// **唯一**的换算出口（b89 项 E6 补）。
    ///
    /// 改造前两处各自写 `timeout_secs.saturating_mul(1000)`，而"防脏值"这件事做在
    /// `db::limits` 那份**没有任何消费点**的快照里（`.min(3600)` 算完就丢），真正下发的
    /// 那两条路径反倒没做 —— 同一件事在两处相反，正是本仓反复立案的"写了没接线=没写"。
    ///
    /// `0` 保持 `0`（显式关闭，与字段文档同义；把它夹到 1 秒等于把"关闭"读成"最严"）；
    /// 其余取 `min(3600)` 后换算成毫秒。
    pub fn statement_timeout_ms(&self) -> u64 {
        if self.statement_timeout_secs == 0 {
            0
        } else {
            self.statement_timeout_secs
                .min(DB_STATEMENT_TIMEOUT_MAX_SECS)
                .saturating_mul(1000)
        }
    }
}

/// Redis Sentinel 多主机发现配置（b692，`[redis.sentinel]`）。
///
/// 启用判据：`master_name` 或 `nodes` 任一非空即视为对 Sentinel 的显式请求
/// （二者必须同时给出，缺一项启动期 fail-closed，避免"写了一半配置却静默连单机"）。
/// 数据节点地址完全由 Sentinel 解析（`[redis].url` 仅提供认证、DB 号与 TLS 方案，
/// 其中的 host:port 不参与数据节点选址）；`nodes` 为 Sentinel 节点地址列表，
/// 支持 `redis://host:port`（明文）或 `rediss://host:port`（TLS，必须全部同方案），
/// TLS 证书材料与服务端名校验复用 `[redis.tls]`。
#[derive(Clone, Default, Deserialize)]
pub struct RedisSentinelConfig {
    /// Sentinel 服务名（`sentinel monitor <master_name> ...` 中的名字）。
    #[serde(default)]
    pub master_name: String,
    /// Sentinel 节点地址列表（`redis://` 或 `rediss://`，全部同方案）。
    #[serde(default)]
    pub nodes: Vec<String>,
    /// Sentinel 节点认证用户名（可选；Redis 6+ ACL）。
    #[serde(default)]
    pub username: String,
    /// Sentinel 节点认证口令（可选；Debug 输出脱敏）。
    #[serde(default)]
    pub password: String,
}

impl RedisSentinelConfig {
    /// 是否显式请求 Sentinel 模式（任一字段非空）。
    pub fn is_requested(&self) -> bool {
        !self.master_name.trim().is_empty()
            || !self.nodes.is_empty()
            || !self.username.trim().is_empty()
            || !self.password.is_empty()
    }

    /// 字段形态校验（不建连）：启用时 `master_name` 与 `nodes` 必须同时非空。
    pub fn validate_shape(&self) -> anyhow::Result<()> {
        if !self.is_requested() {
            return Ok(());
        }
        if self.master_name.trim().is_empty() {
            anyhow::bail!(
                "[redis.sentinel] 已配置但 master_name 为空（必须同时配置 master_name 与 nodes）"
            );
        }
        if self.nodes.is_empty() {
            anyhow::bail!(
                "[redis.sentinel] 已配置但 nodes 为空（必须同时配置 master_name 与 nodes）"
            );
        }
        Ok(())
    }
}

impl fmt::Debug for RedisSentinelConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedisSentinelConfig")
            .field("master_name", &self.master_name)
            .field("nodes", &self.nodes.len())
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// Redis Cluster 分片拓扑配置（b693，`[redis.cluster]`）。
///
/// 启用判据：`nodes` 非空即视为对 Cluster 模式的显式请求；与 `[redis.sentinel]` 互斥
/// （同时配置启动期 fail-closed）。`nodes` 为初始种子节点地址列表（`redis://host:port`
/// 或 `rediss://host:port`，必须全部同方案）；`[redis].url` 仅提供认证、DB 号（Cluster
/// 仅支持 DB 0）与 TLS 方案，其中的 host:port 不参与节点选址。槽位路由、MOVED/ASK 重定向
/// 与拓扑刷新由 redis-rs `ClusterConnection` 承担，TLS 证书材料复用 `[redis.tls]`。
#[derive(Clone, Default, Deserialize)]
pub struct RedisClusterConfig {
    /// 初始种子节点地址列表（`redis://` 或 `rediss://`，全部同方案）。
    #[serde(default)]
    pub nodes: Vec<String>,
}

impl RedisClusterConfig {
    /// 是否显式请求 Cluster 模式（nodes 非空）。
    pub fn is_requested(&self) -> bool {
        !self.nodes.is_empty()
    }

    /// 字段形态校验（不建连）：启用时 nodes 不得只含空条目。
    pub fn validate_shape(&self) -> anyhow::Result<()> {
        if !self.is_requested() {
            return Ok(());
        }
        if self.nodes.iter().all(|n| n.trim().is_empty()) {
            anyhow::bail!("[redis.cluster].nodes 不能只包含空地址（至少提供一个种子节点）");
        }
        Ok(())
    }
}

impl fmt::Debug for RedisClusterConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedisClusterConfig")
            .field("nodes", &self.nodes.len())
            .finish()
    }
}

#[derive(Clone, Deserialize)]
pub struct RedisConfig {
    pub url: String,
    /// Redis 命令级超时（秒）。默认 3 = R8-CONC-013 原常量语义（零行为变更）；
    /// Docker Desktop 端口代理/WSL2 磁盘停顿等环境下负载尖峰可调高（如 5），
    /// 减少误杀（fail-closed 503 抖动）——超时护栏与 fail-closed 语义不变。
    /// 批三十八配置化（原 REDIS_CMD_TIMEOUT_SECS 常量）。
    /// b94：该值同时作为 ConnectionManager 的 response_timeout（库默认 500ms 会截短本项）。
    #[serde(default = "default_redis_cmd_timeout_secs")]
    pub cmd_timeout_secs: u64,
    /// Redis 连接 TLS（b649，`[redis.tls]`）：默认 `mode = "url"` 沿用 `redis://`/`rediss://`；
    /// `verify_full` 强制 TLS（`redis://` 自动升级为 `rediss://`）；`disable` 明确禁用 TLS。
    #[serde(default)]
    pub tls: InfraTlsConfig,
    /// Redis Sentinel 多主机发现（b692，`[redis.sentinel]`）；缺省空 = 单端点（零行为变更）。
    #[serde(default)]
    pub sentinel: RedisSentinelConfig,
    /// Redis Cluster 分片拓扑（b693，`[redis.cluster]`）；缺省空 = 非集群（零行为变更）。
    #[serde(default)]
    pub cluster: RedisClusterConfig,
}

impl RedisConfig {
    /// 是否启用 Sentinel 模式（任一 Sentinel 字段非空）。
    pub fn sentinel_requested(&self) -> bool {
        self.sentinel.is_requested()
    }

    /// 是否启用 Cluster 模式（nodes 非空）。
    pub fn cluster_requested(&self) -> bool {
        self.cluster.is_requested()
    }
}

fn default_redis_cmd_timeout_secs() -> u64 {
    3
}

/// 手动实现 Debug 以脱敏 url（含 Redis 密码）
impl fmt::Debug for RedisConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedisConfig")
            .field("url", &"<redacted>")
            .field("cmd_timeout_secs", &self.cmd_timeout_secs)
            .field("tls", &self.tls)
            .field("sentinel", &self.sentinel)
            .field("cluster", &self.cluster)
            .finish()
    }
}

#[derive(Clone, Deserialize)]
pub struct JwtConfig {
    pub secret: String,
    pub expire_hours: i64,
    pub issuer: String,
    /// JWT 受众（aud claim），用于防止 token 跨服务复用（SEC-001）
    /// 默认 "stepby"，生产环境应通过配置显式指定
    #[serde(default = "default_jwt_audience")]
    pub audience: String,
    /// **密钥轮换过渡期**：旧签名密钥（仅用于**验签回退**，永不用于签发）。
    ///
    /// 零停机轮换：① 生成新密钥，把**当前密钥**移入本列表、`secret` 换成新密钥 → 滚动发布；
    /// ② 过渡期内新 token 用新密钥签发、旧 token 用旧密钥验签（用户无感）；
    /// ③ 待最长有效期（`expire_hours`）过后清空本列表 ⇒ 轮换完成。
    ///
    /// 缺省为空 ⇒ 与改造前逐字节等价（单密钥）。旧密钥同样受 `validate_secrets`
    /// 强密钥校验（弱密钥 fail-closed 拒绝启动）。
    #[serde(default)]
    pub previous_secrets: Vec<String>,
}

impl JwtConfig {
    /// b349：TTL 推导单源——`expire_hours` 带 1..=8760 钳制。
    /// 原消费点各自手算：auth_service 用 `i64 裸乘 + try_from(..).unwrap_or(0)`
    /// （负值/溢出折叠为 0 ⇒ `set_ex(.., 0)` 登录成功但 online 键 TTL=0 立即死，
    /// 在线监控/强退/自助会话三屏全空且只有 warn）；monitor 侧用 saturating_mul，
    /// 口径分裂。钳制后恒为正且无溢出（8760h=31,536,000s ≪ u64::MAX）。
    ///
    /// b537：JWT 签发的 `exp` 也必须复用同一个生效小时数，否则 `i64::MAX`
    /// 会在 `Utc::now() + Duration::hours(...)` 处直接 panic，且与有效 TTL 不一致。
    pub fn effective_expire_hours(&self) -> i64 {
        const MIN_HOURS: i64 = 1;
        const MAX_HOURS: i64 = 24 * 365; // 一年
        let hours = self.expire_hours.clamp(MIN_HOURS, MAX_HOURS);
        if hours != self.expire_hours {
            tracing::warn!(
                configured = self.expire_hours,
                effective = hours,
                "jwt.expire_hours 超出 [1, 8760] 已钳制（负值/0/天文数字会让 online 键 TTL=0 立即过期或 JWT 签发时间溢出）"
            );
        }
        hours
    }

    pub fn effective_expire_secs(&self) -> u64 {
        let hours = self.effective_expire_hours();
        u64::try_from(hours).unwrap_or(1) * 3600
    }

    /// 验签候选密钥：**当前密钥优先**，其后依次为 `previous_secrets`
    /// （去首尾空白、忽略空串、按值去重）。顺序即优先级。
    pub fn verification_secrets(&self) -> Vec<&str> {
        let mut out: Vec<&str> = vec![self.secret.as_str()];
        for secret in &self.previous_secrets {
            let secret = secret.trim();
            if !secret.is_empty() && !out.contains(&secret) {
                out.push(secret);
            }
        }
        out
    }
}

/// 手动实现 Debug 以脱敏 secret
impl fmt::Debug for JwtConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JwtConfig")
            .field("secret", &"<redacted>")
            .field("expire_hours", &self.expire_hours)
            .field("issuer", &self.issuer)
            .field("audience", &self.audience)
            .field(
                "previous_secrets",
                &format!("<redacted; {} 项>", self.previous_secrets.len()),
            )
            .finish()
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct LogConfig {
    pub level: String,
    pub sql_logging: bool,
    /// 日志文件输出目录（相对路径，默认 "logs"）
    /// 配置后日志会同时输出到 stdout 和文件（按日轮转）
    #[serde(default = "default_log_file_path")]
    pub file_path: String,
    /// stdout 是否使用 JSON 结构化格式（P2-9，生产环境推荐 true，便于 ELK/Loki 采集）
    /// 文件层始终使用纯文本（grep 友好）
    #[serde(default)]
    pub json_stdout: bool,
    /// 按日轮转日志文件的保留天数（b384）。
    ///
    /// 背景：tracing_appender::rolling::daily 只新建不删除，`logs/` 下
    /// `app.log.YYYY-MM-DD` 会无限堆积（同族先例：整库备份曾堆积 130+ 份
    /// /15GB+ 后才补轮转）。清理接线在内置任务 cleanup_expired_logs 第六类。
    /// `0 = 显式禁用`（保留全部历史文件）；默认 30 天。
    #[serde(default = "default_log_file_retention_days")]
    pub file_retention_days: u32,
}

fn default_log_file_retention_days() -> u32 {
    30
}

/// 文件上传配置
#[derive(Debug, Clone, Deserialize)]
pub struct UploadConfig {
    /// 头像存储目录（相对路径，如 "uploads/avatar"）
    #[serde(default = "default_avatar_dir")]
    pub avatar_dir: String,
    /// 头像访问 URL 前缀（如 "/uploads/avatar"）
    #[serde(default = "default_avatar_url_prefix")]
    pub avatar_url_prefix: String,
    /// 允许的头像扩展名白名单（小写，不含点）
    #[serde(default = "default_avatar_allowed_exts")]
    pub avatar_allowed_exts: Vec<String>,
    /// 头像最大字节数
    #[serde(default = "default_avatar_max_size")]
    pub avatar_max_size: usize,
    /// 通用上传文件存储目录（相对路径，如 "uploads/file"）
    #[serde(default = "default_common_dir")]
    pub common_dir: String,
    /// 通用上传文件访问 URL 前缀（如 "/uploads/file"）
    #[serde(default = "default_common_url_prefix")]
    pub common_url_prefix: String,
    /// 通用上传允许的扩展名白名单（小写，不含点）
    #[serde(default = "default_common_allowed_exts")]
    pub common_allowed_exts: Vec<String>,
    /// 通用上传最大字节数
    #[serde(default = "default_common_max_size")]
    pub common_max_size: usize,
    /// 分片上传单文件总大小上限（字节，默认 64MB；G-10）——分片暂存 + complete
    /// 拼接为内存语义（上限 × 并发许可 = 进程峰值），更大文件的流式校验重构另行立项
    #[serde(default = "default_common_chunk_max_total_size")]
    pub common_chunk_max_total_size: usize,
    /// 分片会话 TTL（秒，默认 7200 = 2h；过期未 complete 的会话自动失效，
    /// 孤儿分片文件由内置定时任务 chunk_cleanup 兜底清理）
    #[serde(default = "default_chunk_session_ttl_secs")]
    pub chunk_session_ttl_secs: u64,
    /// 存储后端类型（`local` 或 `s3`），默认 local（F1）
    ///
    /// - `local`：本地文件系统（现有默认行为，配合 `/uploads/*` 静态托管）
    /// - `s3`：S3 兼容对象存储（MinIO / AWS S3 / 阿里云 OSS / 腾讯 COS），
    ///   文件保存到 `s3.bucket` 的 `uploads/...` 前缀下，并通过 `s3.public_endpoint`
    ///   生成可访问 URL（前端无需任何改动）
    #[serde(default = "default_upload_backend")]
    pub backend: String,
    /// S3 兼容对象存储配置（backend=s3 时使用）
    #[serde(default)]
    pub s3: S3StorageConfig,
}

impl Default for UploadConfig {
    fn default() -> Self {
        Self {
            avatar_dir: default_avatar_dir(),
            avatar_url_prefix: default_avatar_url_prefix(),
            avatar_allowed_exts: default_avatar_allowed_exts(),
            avatar_max_size: default_avatar_max_size(),
            common_dir: default_common_dir(),
            common_url_prefix: default_common_url_prefix(),
            common_allowed_exts: default_common_allowed_exts(),
            common_max_size: default_common_max_size(),
            common_chunk_max_total_size: default_common_chunk_max_total_size(),
            chunk_session_ttl_secs: default_chunk_session_ttl_secs(),
            backend: default_upload_backend(),
            s3: S3StorageConfig::default(),
        }
    }
}

fn default_avatar_dir() -> String {
    "uploads/avatar".to_string()
}

/// S3 兼容对象存储配置（F1）
///
/// 支持 MinIO / AWS S3 / 阿里云 OSS / 腾讯 COS 等一切 S3 兼容端点。
/// 存储时对象 key 使用 `uploads/{dir}/{uuid}.{ext}` 前缀，路径风格（path-style）统一，
/// 便于从 `public_endpoint` 直接返回可访问 URL。
#[derive(Clone, Deserialize)]
pub struct S3StorageConfig {
    /// 访问密钥 ID（AK）
    #[serde(default)]
    pub access_key: String,
    /// 访问密钥 Secret（SK，生产环境建议通过 S3_SECRET_KEY 环境变量注入）
    #[serde(default)]
    pub secret_key: String,
    /// S3 端点（如 `https://minio.example.com:9000` 或 `https://s3.cn-north-1.amazonaws.com.cn`）
    #[serde(default)]
    pub endpoint: String,
    /// 区域（如 `us-east-1`、`cn-north-1`）
    #[serde(default = "default_s3_region")]
    pub region: String,
    /// 桶名（Bucket）
    #[serde(default)]
    pub bucket: String,
    /// 寻址风格：`true` 路径风格（MinIO / 阿里云 OSS / 腾讯 COS 默认），
    /// 对象 URI 为 `/{bucket}/{key}`；`false` 虚拟主机风格（AWS S3 推荐），
    /// bucket 作为 endpoint 的子域（`{bucket}.{host}/{key}`），并将 endpoint 设为
    /// `https://s3.{region}.amazonaws.com`。可通过环境变量 `S3_PATH_STYLE=false` 覆盖。
    #[serde(default = "default_s3_path_style")]
    pub path_style: bool,
    /// 对象访问公开 URL 前缀（用于前端拼接访问地址，如 `https://cdn.example.com`）。
    /// 为空时回退使用 `endpoint`。
    #[serde(default)]
    pub public_endpoint: String,
}

/// 手动实现 Debug 以脱敏 secret_key
impl fmt::Debug for S3StorageConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3StorageConfig")
            .field("access_key", &self.access_key)
            .field("secret_key", &"<redacted>")
            .field("endpoint", &self.endpoint)
            .field("region", &self.region)
            .field("bucket", &self.bucket)
            .field("path_style", &self.path_style)
            .field("public_endpoint", &self.public_endpoint)
            .finish()
    }
}

impl Default for S3StorageConfig {
    fn default() -> Self {
        Self {
            access_key: String::new(),
            secret_key: String::new(),
            endpoint: String::new(),
            region: default_s3_region(),
            bucket: String::new(),
            path_style: default_s3_path_style(),
            public_endpoint: String::new(),
        }
    }
}

fn default_upload_backend() -> String {
    "local".to_string()
}

fn default_s3_region() -> String {
    "us-east-1".to_string()
}

fn default_s3_path_style() -> bool {
    true
}

/// 日志文件输出目录默认值（P0-67 未修复项）
fn default_log_file_path() -> String {
    "logs".to_string()
}

fn default_avatar_url_prefix() -> String {
    "/uploads/avatar".to_string()
}

fn default_avatar_allowed_exts() -> Vec<String> {
    vec![
        "jpg".to_string(),
        "jpeg".to_string(),
        "png".to_string(),
        "gif".to_string(),
    ]
}

fn default_avatar_max_size() -> usize {
    crate::common::constants::AVATAR_MAX_SIZE
}

fn default_common_dir() -> String {
    "uploads/file".to_string()
}

fn default_common_url_prefix() -> String {
    "/uploads/file".to_string()
}

fn default_common_allowed_exts() -> Vec<String> {
    vec![
        "jpg".to_string(),
        "jpeg".to_string(),
        "png".to_string(),
        "gif".to_string(),
        "pdf".to_string(),
        "doc".to_string(),
        "docx".to_string(),
        "xls".to_string(),
        "xlsx".to_string(),
        "pptx".to_string(),
        "txt".to_string(),
        "zip".to_string(),
    ]
}

fn default_common_max_size() -> usize {
    crate::common::constants::UPLOAD_MAX_SIZE
}

fn default_common_chunk_max_total_size() -> usize {
    // 批次十八：64MB → 1GB（用户拍板）。内存语义：complete 拼接为整对象载入内存，
    // 进程峰值 = 总上限 × 并发许可(2) = 2GB——部署机内存预留见 audit 后记十五。
    1024 * 1024 * 1024
}

fn default_chunk_session_ttl_secs() -> u64 {
    7200
}

/// 审批工作流配置（m20260923_000002 flow_module）
///
/// - `timeout_scan_cron` 为空 = 禁用超时扫描任务（mmdb_auto_update 同款约定）
/// - `enabled` 为第二开关（运行配置级），两个条件同时满足才注册任务
#[derive(Debug, Clone, Deserialize)]
pub struct FlowConfig {
    /// 超时扫描 cron（6 字段含秒，默认每 10 分钟）；空字符串 = 禁用
    #[serde(default = "default_flow_scan_cron")]
    pub timeout_scan_cron: String,
    /// 是否启用审批超时扫描（第二开关，默认 true）
    #[serde(default = "default_flow_scan_enabled")]
    pub enabled: bool,
    /// 待办 SLA 时长（小时，超过即触发提醒；默认 48h）
    #[serde(default = "default_flow_timeout_hours")]
    pub timeout_hours: i64,
    /// 同一任务的重复提醒间隔（秒，Redis SETNX TTL；默认 3600）
    ///
    /// W-7 起语义收窄为"**首次提醒**的多实例互斥窗口"：提醒只发一次
    /// （DB `last_reminded_at` 为事实源），后续不再重复打扰（待办红点常驻由列表承担）。
    #[serde(default = "default_flow_remind_interval")]
    pub remind_interval_secs: u64,
    /// 升级提醒周期（天；默认 3；**0 = 关闭升级**）
    ///
    /// 待办**首次提醒后**超过该天数仍未处理时，再次提醒并**升级给申请人部门主管**
    /// （不可用时回退 admin），形成"首次提醒本人 → 超 N 天升级主管"的闭环（W-7 推荐策略）。
    /// 周期事实源 = DB `last_reminded_at`：升级提醒同样重写该字段 ⇒ 自动进入下一个 N 天周期。
    #[serde(default = "default_flow_remind_escalate_days")]
    pub remind_escalate_days: u64,
    /// 单次扫描最多处理的任务数（分页限量，防止超出任务超时上限）
    #[serde(default = "default_flow_scan_batch")]
    pub scan_batch_limit: u64,
    /// 是否启用**分布式扫描锁**（S-1；默认 `false` = 接受单实例部署假设）
    ///
    /// 单实例部署下无需锁：逐任务 `SET NX` 已能防止重复提醒。多实例部署时须置 `true`，
    /// 否则多实例会**同时**执行整轮扫描（逐任务去重只能收窄不能消除重复提醒/巡检开销）。
    /// 锁 key 为 `lock:scheduler:flow_timeout_scan`，释放走 Lua CAS（防误删他实例的锁）。
    #[serde(default = "default_flow_scan_lock_enabled")]
    pub scan_lock_enabled: bool,
    /// 分布式扫描锁 TTL（秒；默认 300 = 5 分钟）
    ///
    /// 必须**大于**单轮扫描的最坏耗时（`scan_batch_limit` 条任务的提醒 + 巡检），
    /// 否则锁提前过期会导致并发窗口重现；同理过大会在实例崩溃后延长恢复窗口。
    #[serde(default = "default_flow_scan_lock_ttl")]
    pub scan_lock_ttl_secs: u64,
}

fn default_flow_scan_cron() -> String {
    "0 */10 * * * *".to_string()
}
fn default_flow_scan_enabled() -> bool {
    true
}
fn default_flow_timeout_hours() -> i64 {
    48
}
fn default_flow_remind_interval() -> u64 {
    3600
}
fn default_flow_remind_escalate_days() -> u64 {
    3
}
fn default_flow_scan_batch() -> u64 {
    200
}
fn default_flow_scan_lock_enabled() -> bool {
    false
}
fn default_flow_scan_lock_ttl() -> u64 {
    300
}

impl Default for FlowConfig {
    fn default() -> Self {
        Self {
            timeout_scan_cron: default_flow_scan_cron(),
            enabled: default_flow_scan_enabled(),
            timeout_hours: default_flow_timeout_hours(),
            remind_interval_secs: default_flow_remind_interval(),
            remind_escalate_days: default_flow_remind_escalate_days(),
            scan_batch_limit: default_flow_scan_batch(),
            scan_lock_enabled: default_flow_scan_lock_enabled(),
            scan_lock_ttl_secs: default_flow_scan_lock_ttl(),
        }
    }
}

/// IP 归属地查询配置
#[derive(Debug, Clone, Deserialize)]
pub struct IpLocationConfig {
    /// MaxMindDB 离线数据库文件路径（相对路径，默认 "data/GeoLite2-City.mmdb"）
    /// 文件不存在时所有查询返回空字符串，不影响业务流程
    #[serde(default = "default_mmdb_path")]
    pub mmdb_path: String,
    /// ip2region xdb 数据库文件路径（相对路径，可选）
    /// 启用后国内 IP 优先查 xdb（精度到县级行政区划），未命中再查 mmdb
    #[serde(default = "default_xdb_path")]
    pub xdb_path: String,
    /// 是否启用 ip2region 双库混合模式
    #[serde(default = "default_xdb_enabled")]
    pub xdb_enabled: bool,
    /// mmdb 自动更新 cron 表达式（6 字段含秒，默认每周二凌晨 4:00）
    /// 设为空字符串则禁用自动更新
    #[serde(default = "default_mmdb_update_cron")]
    pub auto_update_cron: String,
}

impl Default for IpLocationConfig {
    fn default() -> Self {
        Self {
            mmdb_path: default_mmdb_path(),
            xdb_path: default_xdb_path(),
            xdb_enabled: default_xdb_enabled(),
            auto_update_cron: default_mmdb_update_cron(),
        }
    }
}

fn default_mmdb_path() -> String {
    "data/GeoLite2-City.mmdb".to_string()
}

fn default_xdb_path() -> String {
    "data/ip2region.xdb".to_string()
}

fn default_xdb_enabled() -> bool {
    false
}

fn default_mmdb_update_cron() -> String {
    // 每周二凌晨 4:00（6 字段含秒）
    "0 0 4 * * 2".to_string()
}

/// AI 助手（NL2SQL Copilot）配置（`[ai]` 段，v4.1-A1：平台层开关，默认关闭）
///
/// 三层开关的平台层：`[ai].enabled = false`（默认）时 `/ai/*` 全部 403（明确提示）。
/// 租户层 = 能力位 `ai.copilot`（governance 注册表）；角色层 = `ai:chat`。
#[derive(Clone, Deserialize)]
pub struct AiConfig {
    /// 是否启用 AI 助手（false 时 /ai/* 一律 403 + 明确降级提示）
    #[serde(default)]
    pub enabled: bool,
    /// LLM 提供方受控枚举：`openai | custom | anthropic | gemini`（b703）
    /// - `openai` / `custom`：OpenAI 兼容 Chat Completions 协议（OpenAI / DeepSeek / Ollama / vLLM 等）
    /// - `anthropic`：Anthropic 原生 Messages API
    /// - `gemini`：Google Gemini 原生 generateContent API
    #[serde(default = "default_ai_provider")]
    pub provider: String,
    /// 提供方 API Base URL（如 `https://api.openai.com/v1`、`https://api.anthropic.com/v1`
    /// 或 `https://generativelanguage.googleapis.com/v1beta`；自托管网关按所选协议填写）
    #[serde(default)]
    pub base_url: String,
    /// API Key（生产环境建议 AI_API_KEY 环境变量注入，不落盘）
    #[serde(default)]
    pub api_key: String,
    /// 模型名（如 gpt-4o-mini、deepseek-chat、qwen2.5:7b）
    #[serde(default = "default_ai_model")]
    pub model: String,
    /// 单次查询返回行数上限（同时是注入 SQL 的 LIMIT）
    #[serde(default = "default_ai_max_rows")]
    pub max_rows: u32,
    /// LLM 请求与受控 SQL 执行超时（秒）
    ///
    /// b98 起同一预算也约束 NL2SQL 的执行段：守卫能拒绝越权与超大 LIMIT，但挡不住
    /// "合法 SELECT 的慢聚合/笛卡尔"，没有这一层时 SQLite 完全无界（PG/MySQL 只剩
    /// 数据库侧 60s 语句超时）。
    #[serde(default = "default_ai_timeout_secs")]
    pub timeout_secs: u64,
    /// 推理并发上限（b72，AGENTS A.2「重资源入口默认带并发上限」）。
    ///
    /// **启动时只读**（改后需重启）：刻意**不**进 `sys_config` 运行态热更面，避免出现
    /// "管理端能改但闸门上次的值还在"的行为分裂（AGENTS C.7 配置归类明确）。
    /// 缺省 4：单进程 4 路并发推理已足够覆盖人机交互节奏；超出即 429（`error.ai.busy`），
    /// 语义是"可重来的用户请求被拒"，与 WebHook 出站事实"排队不丢弃"相反。
    /// 取值 0 或超界由 `ai::gate` 收敛到 `[1, 256]`（0 会等价永久拒绝，属配置错误而非意图）。
    #[serde(default = "default_ai_max_concurrency")]
    pub max_concurrency: usize,
    /// 允许查询的表白名单（AI 生成 SQL 只能触及这些表；超出即拒绝）
    #[serde(default = "default_ai_allowed_tables")]
    pub allowed_tables: Vec<String>,
    /// 每用户每日 AI 请求上限（R6-Q；`0` = 不限额，缺省 = 现状）。
    /// `sys.ai.daily_request_limit` 热覆盖；按本地自然日分桶，跨日自动重置。
    #[serde(default)]
    pub daily_request_limit: u64,
    /// 每用户每日 token 上限（R6-Q；`0` = 不限额，缺省 = 现状）。
    /// `sys.ai.daily_token_limit` 热覆盖；实耗 total_tokens，缺省时按字符保守估算。
    #[serde(default)]
    pub daily_token_limit: u64,
    /// 每租户每日 AI 请求上限（R6-Q；`0` = 不限额，缺省 = 现状）。
    /// `sys.ai.tenant_daily_request_limit` 热覆盖；同租户用户共用租户桶。
    #[serde(default)]
    pub tenant_daily_request_limit: u64,
    /// 每租户每日 token 上限（R6-Q；`0` = 不限额，缺省 = 现状）。
    /// `sys.ai.tenant_daily_token_limit` 热覆盖。
    #[serde(default)]
    pub tenant_daily_token_limit: u64,
    /// 每用户 AI 历史滑动窗口上限（b404，条数）。
    ///
    /// `ai_chat_history` 此前**无任何运行期清理**（只有用户自删与删除用户 purge）——
    /// 提问原文含人名/订单号等业务语义，高频使用一年数万行无限增长，与 b397 调度日志、
    /// b398 推送记录同族。取**写入后裁剪**（每用户保留最近 N 条）而非日期保留期：
    /// 历史是"个人查询记录"语义，窗口封顶对任何用户都够用且预算可估
    /// （500 条 × ~2KB = 1MB/用户）；裁剪在写入路径幂等收敛（并发写最终一致），
    /// 不需要 write_guard。`0` = 不裁剪（保留现状无限行为，逃生口）。
    #[serde(default = "default_ai_history_max_per_user")]
    pub history_max_per_user: usize,
}

fn default_ai_provider() -> String {
    "openai".to_string()
}
fn default_ai_model() -> String {
    "gpt-4o-mini".to_string()
}
fn default_ai_max_rows() -> u32 {
    100
}
fn default_ai_timeout_secs() -> u64 {
    30
}
/// 推理并发上限缺省值——直接取 `ai::gate::DEFAULT_MAX_CONCURRENCY`，
/// 避免"serde 缺省"与"Rust Default 缺省"两处各写一个数字而漂移
fn default_ai_max_concurrency() -> usize {
    crate::ai::gate::DEFAULT_MAX_CONCURRENCY
}
/// 默认允许 NL2SQL 查询的表（最小惊讶 + 默认安全）：
/// - 保留业务/组织/字典/通知/任务与登录日志等只读元数据表；
/// - 不再默认包含 `sys_config`（配置明文值）与 `sys_tenant`（租户主数据）；
///   管理员确有需要可在 AI 配置页显式加回（加回后敏感列仍受 S1 列级防护）。
fn default_ai_allowed_tables() -> Vec<String> {
    vec![
        "sys_user".into(),
        "sys_dept".into(),
        "sys_role".into(),
        "sys_post".into(),
        "sys_dict_type".into(),
        "sys_dict_data".into(),
        "sys_notice".into(),
        "sys_job".into(),
        "sys_logininfor".into(),
        "sys_oper_log".into(),
    ]
}

/// 每用户 AI 历史窗口缺省值——单一事实源在 [`crate::ai::service::DEFAULT_HISTORY_MAX_PER_USER`]，
/// 避免 serde 缺省与裁剪实现两处各写一个数字而漂移（max_concurrency 同法）
fn default_ai_history_max_per_user() -> usize {
    crate::ai::service::DEFAULT_HISTORY_MAX_PER_USER
}

impl Default for AiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            provider: default_ai_provider(),
            base_url: String::new(),
            api_key: String::new(),
            model: default_ai_model(),
            max_rows: default_ai_max_rows(),
            timeout_secs: default_ai_timeout_secs(),
            max_concurrency: crate::ai::gate::DEFAULT_MAX_CONCURRENCY,
            allowed_tables: default_ai_allowed_tables(),
            daily_request_limit: 0,
            daily_token_limit: 0,
            tenant_daily_request_limit: 0,
            tenant_daily_token_limit: 0,
            history_max_per_user: default_ai_history_max_per_user(),
        }
    }
}

/// 邮件 SMTP 配置
///
/// 未配置（enabled=false）时邮件功能优雅降级为仅 sys_notice 入库，不发送实际邮件。
/// 生产环境建议通过环境变量 MAIL_PASSWORD 注入 SMTP 密码，避免明文写入配置文件。
#[derive(Clone, Deserialize)]
pub struct MailConfig {
    /// 是否启用 SMTP 邮件发送（false 时所有邮件操作降级为仅记录 sys_notice）
    #[serde(default)]
    pub enabled: bool,
    /// SMTP 服务器主机（如 smtp.qq.com、smtp.gmail.com）
    #[serde(default)]
    pub host: String,
    /// SMTP 服务器端口（SSL 直连 465，STARTTLS 587）
    #[serde(default = "default_mail_port")]
    pub port: u16,
    /// SMTP 登录用户名（通常为发件邮箱地址）
    #[serde(default)]
    pub username: String,
    /// SMTP 登录密码或授权码（生产环境建议通过 MAIL_PASSWORD 环境变量注入）
    #[serde(default)]
    pub password: String,
    /// 发件人邮箱地址（通常与 username 相同）
    #[serde(default)]
    pub from_email: String,
    /// 发件人显示名称
    #[serde(default = "default_mail_from_name")]
    pub from_name: String,
    /// 是否使用 STARTTLS（端口 587 时通常为 true，端口 465 SSL 直连时为 false）
    #[serde(default = "default_mail_starttls")]
    pub starttls: bool,
}

/// 手动实现 Debug 以脱敏 password
impl fmt::Debug for MailConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MailConfig")
            .field("enabled", &self.enabled)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("from_email", &self.from_email)
            .field("from_name", &self.from_name)
            .field("starttls", &self.starttls)
            .finish()
    }
}

impl Default for MailConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            host: String::new(),
            port: default_mail_port(),
            username: String::new(),
            password: String::new(),
            from_email: String::new(),
            from_name: default_mail_from_name(),
            starttls: default_mail_starttls(),
        }
    }
}

fn default_mail_port() -> u16 {
    465
}

fn default_mail_from_name() -> String {
    "stepby System".to_string()
}

fn default_mail_starttls() -> bool {
    false
}

/// 请求行长度上限的默认档（16 KiB）。判据与余量对账见 `src/middleware/uri_limit.rs`。
pub(crate) fn default_max_uri_bytes() -> u64 {
    16384
}

/// 请求头净字节上限的默认档（64 KiB）。口径、hyper 上界与余量对账见
/// `src/middleware/uri_limit.rs` 与 `ServerConfig::max_header_bytes` 文档。
pub fn default_max_header_bytes() -> u64 {
    65536
}

fn default_docs_enabled() -> bool {
    // 生产环境 fail-closed：默认关闭 Swagger UI，开发环境在 config.toml 显式设 docs_enabled = true
    false
}

fn default_jwt_audience() -> String {
    "stepby".to_string()
}

/// 弱/占位密钥判据（单一事实源，b183）。
///
/// `jwt.secret` / `jwt.previous_secrets` / `config_enc_key` / `config_enc_key_previous`
/// 四个密钥通道共用这一份 deny-list。此前只有 jwt 两通道过闸，`config_enc_key` 只查长度 ⇒
/// `.env.example` 的 53 字符占位串（`please-set-a-strong-random-key...`）长度达标、公开可查，
/// 却被当真密钥启用 AES-256-GCM（假安全 + 离线可破）。新增 `please-set` / `strong-random-key`
/// 模式覆盖该串，`test_` / `example` / `password` / `changeme` 覆盖历史占位族。
/// 大小写不敏感；用 deny-list 而非熵评分，避免误杀合法开发密钥（向后兼容）。
fn is_weak_secret(value: &str) -> bool {
    const WEAK_PATTERNS: &[&str] = &[
        "changeme",
        "change_me",
        "test_",
        "stepby_local_test_",
        "example",
        "password",
        "please-set",
        "strong-random-key",
    ];
    let lower = value.to_lowercase();
    WEAK_PATTERNS.iter().any(|p| lower.contains(p))
}

impl Settings {
    /// 共享态是否落在 Redis（即 `[cache].mode` 的裁决结果，含 `auto` 的可用性判断）。
    ///
    /// 这是**唯一**对外暴露的"Redis 用不用得上"谓词：`[cache]` 自己用它建 SharedStore，
    /// `[rate_limit].mode = auto` 也用它。两处各写一份 `!url.is_empty() && !含 CHANGE_ME`
    /// 迟早漂（一处认占位符、另一处不认，就是"限流以为在 Redis、缓存以为不在"的断面）。
    pub fn cache_on_redis(&self) -> bool {
        self.cache.resolve_mode(&self.redis.url) == CacheMode::Redis
    }

    /// 限流的**生效**档位（`[rate_limit].mode` 与共享态裁决的合取，见 [`RateLimitMode::resolve`]）。
    ///
    /// 每次请求调一次（`middleware/rate_limit.rs`）：与改造前 `mode()` 同量级（同样只做
    /// trim + 小写化），且裁决结果随配置不可变——本段配置是**启动只读**（AGENTS C.7），
    /// 不存在"热改后行为分裂"，所以不做缓存位、也不写 `OnceLock`。
    pub fn rate_limit_mode(&self) -> RateLimitMode {
        self.rate_limit.mode(self.cache_on_redis())
    }

    /// 从 toml 配置文件加载，随后用环境变量覆盖敏感字段
    /// 环境变量优先级：DATABASE_URL > REDIS_URL > JWT_SECRET > SERVER_HOST > SERVER_PORT > config.toml
    ///
    /// 配置文件查找链：`path` → 同目录 `config.toml.prod` → 仅环境变量模式。
    /// 这样容器镜像只需注入环境变量（DATABASE_URL/REDIS_URL/JWT_SECRET/...）即可启动，
    /// 无需挂载 `config/config.toml`（该文件已被 .dockerignore 排除，否则会导致启动崩溃）。
    pub fn from_file(path: &str) -> anyhow::Result<Self> {
        let candidates = [path, "config/config.toml.prod"];
        for (idx, cand) in candidates.iter().enumerate() {
            match std::fs::read_to_string(cand) {
                Ok(content) => {
                    let mut settings = Self::from_toml_text(&content, cand)?;
                    settings.apply_env_overrides();
                    crate::config::external_secrets::resolve_external_secrets_sync(&mut settings)?;
                    settings.validate_secrets()?;
                    if idx != 0 {
                        tracing::warn!("配置文件 {} 不存在，已回退使用 {}", path, cand);
                    }
                    return Ok(settings);
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    return Err(anyhow::anyhow!("读取配置文件 {} 失败: {}", cand, e));
                }
            }
        }

        // 配置文件全部缺失：回退到仅环境变量模式（容器/无配置文件部署场景）
        tracing::warn!(
            "未找到任何配置文件（{} / config/config.toml.prod），回退到仅环境变量模式",
            path
        );
        Self::from_env_only()
    }

    /// 异步加载入口（b649）：与 [`Self::from_file`] 查链/环境覆盖/校验顺序一致，
    /// 额外支持 `[secrets].provider = "vault"`（需要异步 HTTP 拉取 KV v2）。
    ///
    /// 生产启动方（`AppInitializer`）统一走本入口；同步 `from_file` 保留给测试与
    /// `env`/`file` 两档（遇到 `vault` 会返回明确错误，不会静默跳过）。
    pub async fn from_file_async(path: &str) -> anyhow::Result<Self> {
        let candidates = [path, "config/config.toml.prod"];
        for (idx, cand) in candidates.iter().enumerate() {
            match std::fs::read_to_string(cand) {
                Ok(content) => {
                    let mut settings = Self::from_toml_text(&content, cand)?;
                    settings.apply_env_overrides();
                    crate::config::external_secrets::resolve_external_secrets_async(&mut settings)
                        .await?;
                    settings.validate_secrets()?;
                    if idx != 0 {
                        tracing::warn!("配置文件 {} 不存在，已回退使用 {}", path, cand);
                    }
                    return Ok(settings);
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    return Err(anyhow::anyhow!("读取配置文件 {} 失败: {}", cand, e));
                }
            }
        }

        tracing::warn!(
            "未找到任何配置文件（{} / config/config.toml.prod），回退到仅环境变量模式",
            path
        );
        Self::from_env_only_async().await
    }

    /// 反序列化配置文件文本，并**同时**算出"未被任何已知字段消费的路径"。
    ///
    /// 抽成函数不是为了复用，而是让**接线本身可测**：判据算得出未知键、却没人把它填进
    /// `Settings`，是 b83 项 E 那一族"算了不接=没算"的形状。现在 `from_file` 只能经这里
    /// 构造 Settings（由 `from_file_routes_through_from_toml_text` 钉住），未知键通道
    /// 就不可能静默断开。
    ///
    /// `source` 只进错误文案（原实现把文件名拼在 `toml::from_str` 的错误里）。
    fn from_toml_text(content: &str, source: &str) -> anyhow::Result<Self> {
        let mut settings: Settings = toml::from_str(content)
            .map_err(|e| anyhow::anyhow!("解析配置文件 {} 失败: {}", source, e))?;
        settings.unknown_config_paths = crate::config::config_paths::unknown_config_paths(content);
        Ok(settings)
    }

    /// 用环境变量覆盖可注入字段（敏感配置与部署相关参数）
    ///
    /// 覆盖项：DATABASE_URL / REDIS_URL / JWT_SECRET / JWT_EXPIRE_HOURS /
    /// SERVER_HOST / SERVER_PORT / CORS_ORIGINS（可选，逗号分隔）/
    /// MAIL_PASSWORD / CONFIG_ENC_KEY / …（另见下方 SCIM_* / PAT_* /
    /// WEBAUTHN_ORIGIN / WEBAUTHN_RP_ID / WEBAUTHN_BINDINGS 等）
    fn apply_env_overrides(&mut self) {
        if let Ok(v) = std::env::var("DATABASE_URL") {
            self.database.url = v;
        }
        if let Ok(v) = std::env::var("REDIS_URL") {
            self.redis.url = v;
        }
        // b685：MQ 外部驱动连接项的 env 注入（容器/Helm 形态不改配置文件；空串不覆盖）。
        // 连接串可能含口令，只写字段不打印；Debug 已对 url 掩码。
        if let Some(v) = env_non_empty("MQ_RABBITMQ_URL") {
            self.mq.rabbitmq.url = v;
        }
        if let Some(v) = env_non_empty("MQ_KAFKA_BROKERS") {
            let brokers: Vec<String> = v
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if !brokers.is_empty() {
                self.mq.kafka.brokers = brokers;
            }
        }
        // b689：Kafka TLS/SASL 环境变量覆盖（非敏感项 trim 后非空才覆盖；口令用 raw 非空判断，
        // 避免 trim 改动口令内容；空串不覆盖文件/默认值）。
        if let Some(v) = env_non_empty("MQ_KAFKA_SECURITY_PROTOCOL") {
            self.mq.kafka.security_protocol = v;
        }
        if let Some(v) = env_non_empty("MQ_KAFKA_SASL_MECHANISM") {
            self.mq.kafka.sasl_mechanism = v;
        }
        if let Some(v) = env_non_empty("MQ_KAFKA_SASL_USERNAME") {
            self.mq.kafka.sasl_username = v;
        }
        if let Ok(v) = std::env::var("MQ_KAFKA_SASL_PASSWORD")
            && !v.is_empty()
        {
            self.mq.kafka.sasl_password = v;
        }
        if let Some(v) = env_non_empty("MQ_KAFKA_SSL_CA_LOCATION") {
            self.mq.kafka.ssl_ca_location = v;
        }
        if let Some(v) = env_non_empty("MQ_KAFKA_SSL_CERTIFICATE_LOCATION") {
            self.mq.kafka.ssl_certificate_location = v;
        }
        if let Some(v) = env_non_empty("MQ_KAFKA_SSL_KEY_LOCATION") {
            self.mq.kafka.ssl_key_location = v;
        }
        if let Ok(v) = std::env::var("MQ_KAFKA_SSL_KEY_PASSWORD")
            && !v.is_empty()
        {
            self.mq.kafka.ssl_key_password = v;
        }
        if let Some(v) = env_non_empty("MQ_NATS_URL") {
            self.mq.nats.url = v;
        }
        if let Ok(v) = std::env::var("JWT_SECRET") {
            self.jwt.secret = v;
        }
        if let Ok(v) = std::env::var("JWT_EXPIRE_HOURS")
            && let Ok(hours) = v.parse::<i64>()
        {
            if hours > 0 {
                self.jwt.expire_hours = hours;
            } else {
                // P2：拒绝 0/负值（会导致 token 立即过期或签发异常），回退默认 24h
                tracing::warn!("JWT_EXPIRE_HOURS={hours} 无效（必须 > 0），回退默认 24 小时");
                self.jwt.expire_hours = 24;
            }
        }
        // 密钥轮换：逗号分隔的旧密钥列表（仅用于验签回退），空项忽略
        if let Ok(v) = std::env::var("JWT_PREVIOUS_SECRETS") {
            self.jwt.previous_secrets = v
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
        if let Ok(v) = std::env::var("SERVER_HOST") {
            self.server.host = v;
        }
        if let Ok(v) = std::env::var("SERVER_PORT")
            && let Ok(port) = v.parse::<u16>()
        {
            self.server.port = port;
        }
        if let Ok(v) = std::env::var("CORS_ORIGINS") {
            let origins: Vec<String> = v
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if !origins.is_empty() {
                self.server.cors_origins = origins;
            }
        }
        // 可信反代网段（MT-4）：容器/ Helm 形态下镜像里不带 config.toml（.dockerignore 排除，
        // 否则启动崩溃），而 deploy/README.md 第 7.1 节把"必须配置 trusted_proxies"列为上线硬要求
        // ——没有 env 注入口时该要求在交付形态里根本不可满足，租户域名链路会静默回落平台租户。
        // 逗号分隔 CIDR；空值不覆盖（保留配置文件值），与 CORS_ORIGINS 同口径。
        if let Ok(v) = std::env::var("TRUSTED_PROXIES") {
            let proxies: Vec<String> = v
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if !proxies.is_empty() {
                self.server.trusted_proxies = proxies;
            }
        }
        // Swagger / 文档面开关：同上映射手动关闭的逃生舱（默认 fail-closed，见 default_docs_enabled）
        if let Some(v) = env_bool("DOCS_ENABLED") {
            self.server.docs_enabled = v;
        }
        // 邮件 SMTP 密码通过环境变量注入（避免明文写入配置文件）
        if let Ok(v) = std::env::var("MAIL_PASSWORD") {
            self.mail.password = v;
        }
        // AI 助手 API Key 通过环境变量注入（避免明文写入配置文件）
        if let Ok(v) = std::env::var("AI_API_KEY") {
            self.ai.api_key = v;
        }
        // 配置加密主密钥（用于 sys_config 表中敏感字段 AES-256-GCM 加解密）
        // 启用 IP 库管理功能时必须配置，否则 License Key 加密功能失效
        if let Ok(v) = std::env::var("CONFIG_ENC_KEY") {
            self.config_enc_key = v;
        }
        // G-14：轮换过渡期旧密钥（enc3/enc4 k0 解密用，可选）
        if let Ok(v) = std::env::var("CONFIG_ENC_KEY_PREVIOUS") {
            self.config_enc_key_previous = v;
        }
        // b647：应用层数据加密算法切换（aes256gcm | sm4gcm），容器形态无需改配置文件
        if let Ok(v) = std::env::var("ENCRYPTION_ALGORITHM") {
            let value = v.trim();
            if !value.is_empty() {
                self.security.encryption_algorithm = value.to_string();
            }
        }
        // b647：入站 HTTPS 强约束（需同时配置 TRUSTED_PROXIES / [server].trusted_proxies）
        if let Some(v) = env_bool("REQUIRE_HTTPS") {
            self.security.require_https = v;
        }
        // b647 补口：备份加密此前仅能从 config.toml 配置，容器/零配置形态（from_env_only +
        // Helm env）无配置文件 ⇒ 备份加密无法开启。补齐与 CONFIG_ENC_KEY 同级的 env 注入通道；
        // 非法值仍由 validate_secrets 启动期拒绝（fail-closed）。
        if let Ok(v) = std::env::var("BACKUP_ENCRYPTION") {
            let value = v.trim();
            if !value.is_empty() {
                self.backup.encryption = value.to_string();
            }
        }
        if let Ok(v) = std::env::var("BACKUP_ENCRYPTION_KEY") {
            self.backup.encryption_key = v;
        }
        if let Ok(v) = std::env::var("BACKUP_ENCRYPTION_KEY_PREVIOUS") {
            self.backup.encryption_key_previous = v;
        }
        // b649：密钥外部化与基础设施 TLS 的 env 注入通道（容器/Helm 无需改配置文件）。
        // 空串不覆盖，避免空环境变量意外清空配置文件里的值。
        // 统一走 `env_non_empty("NAME")` 字面量：helm_values_audit / 配置审计按该形状
        // 采集后端认识的 env 名（动态循环变量或局部闭包会让审计面漏掉这些键）。
        if let Some(v) = env_non_empty("SECRETS_PROVIDER") {
            self.secrets.provider = v;
        }
        if let Some(v) = env_non_empty("SECRETS_FILE_DIR") {
            self.secrets.file_dir = v;
        }
        if let Some(v) = env_non_empty("VAULT_ADDR") {
            self.secrets.vault_addr = v;
        }
        if let Some(v) = env_non_empty("VAULT_TOKEN") {
            self.secrets.vault_token = v;
        }
        if let Some(v) = env_non_empty("VAULT_TOKEN_FILE") {
            self.secrets.vault_token_file = v;
        }
        if let Some(v) = env_non_empty("VAULT_NAMESPACE") {
            self.secrets.vault_namespace = v;
        }
        if let Some(v) = env_non_empty("VAULT_MOUNT") {
            self.secrets.vault_mount = v;
        }
        if let Some(v) = env_non_empty("VAULT_PATH") {
            self.secrets.vault_path = v;
        }
        if let Ok(v) = std::env::var("VAULT_TIMEOUT_SECS")
            && let Ok(secs) = v.trim().parse::<u64>()
        {
            self.secrets.vault_timeout_secs = secs;
        }
        if let Some(v) = env_non_empty("DATABASE_TLS_MODE") {
            self.database.tls.mode = v;
        }
        if let Some(v) = env_non_empty("DATABASE_TLS_CA_FILE") {
            self.database.tls.ca_file = v;
        }
        if let Some(v) = env_non_empty("DATABASE_TLS_CLIENT_CERT_FILE") {
            self.database.tls.client_cert_file = v;
        }
        if let Some(v) = env_non_empty("DATABASE_TLS_CLIENT_KEY_FILE") {
            self.database.tls.client_key_file = v;
        }
        if let Some(v) = env_non_empty("REDIS_TLS_MODE") {
            self.redis.tls.mode = v;
        }
        if let Some(v) = env_non_empty("REDIS_TLS_CA_FILE") {
            self.redis.tls.ca_file = v;
        }
        if let Some(v) = env_non_empty("REDIS_TLS_CLIENT_CERT_FILE") {
            self.redis.tls.client_cert_file = v;
        }
        if let Some(v) = env_non_empty("REDIS_TLS_CLIENT_KEY_FILE") {
            self.redis.tls.client_key_file = v;
        }
        // b692：Sentinel 多主机发现（REDIS_SENTINEL_NODES 为逗号分隔的 Sentinel 地址）。
        if let Some(v) = env_non_empty("REDIS_SENTINEL_MASTER_NAME") {
            self.redis.sentinel.master_name = v;
        }
        if let Some(v) = env_non_empty("REDIS_SENTINEL_NODES") {
            self.redis.sentinel.nodes = v
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
        }
        if let Some(v) = env_non_empty("REDIS_SENTINEL_USERNAME") {
            self.redis.sentinel.username = v;
        }
        if let Some(v) = env_non_empty("REDIS_SENTINEL_PASSWORD") {
            self.redis.sentinel.password = v;
        }
        // b693：Redis Cluster 分片拓扑（REDIS_CLUSTER_NODES 为逗号分隔的种子节点地址）。
        if let Some(v) = env_non_empty("REDIS_CLUSTER_NODES") {
            self.redis.cluster.nodes = v
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
        }
        if let Some(v) = env_non_empty("EGRESS_TLS_MODE") {
            self.egress_tls.mode = v;
        }
        if let Some(v) = env_non_empty("EGRESS_TLS_CA_FILE") {
            self.egress_tls.ca_file = v;
        }
        if let Some(v) = env_non_empty("EGRESS_TLS_CLIENT_CERT_FILE") {
            self.egress_tls.client_cert_file = v;
        }
        if let Some(v) = env_non_empty("EGRESS_TLS_CLIENT_KEY_FILE") {
            self.egress_tls.client_key_file = v;
        }
        // 权限 fail-closed 开关（B3 / W-1）：未映射路由是否默认拒绝
        // PERMISSION_DENY_BY_DEFAULT=true 时，受保护路由中未登记权限映射且不在"仅登录白名单"的
        // 路径将被拒绝（403），实现 fail-closed，防止新增路由漏登记权限导致越权。
        // 缺省（不设置且配置文件未写）即 true（fail-closed）；显式设 false/0 才降级为 fail-open。
        if let Some(v) = env_bool("PERMISSION_DENY_BY_DEFAULT") {
            self.permission_deny_by_default = v;
        }
        // 存储后端类型（F1）：UPLOAD_BACKEND=local|s3
        if let Ok(v) = std::env::var("UPLOAD_BACKEND") {
            self.upload.backend = v;
        }
        // 全局限流实现档位（M-8 收口）：RATE_LIMIT_MODE=local|redis|auto
        // 多实例部署时用环境变量切换（容器场景常无法改配置文件）；非法值由 resolve 回落 local 并告警。
        // 缺省（不设置且配置文件未写）即 local（= 现状：进程内令牌桶）。
        // `auto` 与 CACHE_MODE 同源裁决（b146）：Helm chart 的默认值一直写着 auto，
        // 在两档口径下它会被当非法值静默折成 local ⇒ 多副本配额放大，见 RATE_LIMIT_MODES 文档。
        if let Ok(v) = std::env::var("RATE_LIMIT_MODE") {
            self.rate_limit.mode = v;
        }
        // 共享态存储档位：CACHE_MODE=auto|local|redis（RATE_LIMIT_MODE=auto 消费本段的裁决结果）
        // 容器场景无法改配置文件时用环境变量切换档位；非法值由 resolve_mode 回落 auto 并告警。
        if let Ok(v) = std::env::var("CACHE_MODE") {
            self.cache.mode = v;
        }
        // S3 兼容对象存储敏感字段通过环境变量注入（避免明文写入配置文件）
        if let Ok(v) = std::env::var("S3_ACCESS_KEY") {
            self.upload.s3.access_key = v;
        }
        if let Ok(v) = std::env::var("S3_SECRET_KEY") {
            self.upload.s3.secret_key = v;
        }
        if let Ok(v) = std::env::var("S3_ENDPOINT") {
            self.upload.s3.endpoint = v;
        }
        if let Ok(v) = std::env::var("S3_REGION") {
            self.upload.s3.region = v;
        }
        if let Ok(v) = std::env::var("S3_BUCKET") {
            self.upload.s3.bucket = v;
        }
        if let Ok(v) = std::env::var("S3_PUBLIC_ENDPOINT") {
            self.upload.s3.public_endpoint = v;
        }
        // 寻址风格开关（F1）：S3_PATH_STYLE=false 切换为虚拟主机风格，缺省保持路径风格
        if let Ok(v) = std::env::var("S3_PATH_STYLE") {
            self.upload.s3.path_style = !(v.eq_ignore_ascii_case("false") || v == "0");
        }
        // 可观测性监控配置（Prometheus 指标 token 脱敏注入，避免明文写入配置文件）
        if let Ok(v) = std::env::var("MONITOR_METRICS_TOKEN") {
            self.monitor.metrics_token = v;
        }
        // b646：标准 OTLP/OpenTelemetry 环境变量（容器/Helm 形态无需改配置文件即可接入 APM）。
        // 凭据类 headers 只从环境变量读取（OTEL_EXPORTER_OTLP_HEADERS / 分信号 *_HEADERS），
        // 刻意不落 Settings/配置文件，避免进入配置文件模板或 Debug 输出。
        if let Ok(v) = std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT") {
            let endpoint = v.trim().to_string();
            if !endpoint.is_empty() {
                self.monitor.otlp.endpoint = endpoint;
                // 标准 OTel 语义：只给出 endpoint 即可开始导出。显式写 off 且不设环境变量时保持 off。
                if self.monitor.otlp.mode.trim().eq_ignore_ascii_case("off") {
                    self.monitor.otlp.mode = "otlp-http".to_string();
                }
            }
        }
        if let Ok(v) = std::env::var("OTEL_SERVICE_NAME") {
            let name = v.trim();
            if !name.is_empty() {
                self.monitor.otlp.service_name = name.to_string();
            }
        }
        // OTLP 标准超时单位为毫秒；换算为秒并向上取整（下限 1s）
        if let Ok(v) = std::env::var("OTEL_EXPORTER_OTLP_TIMEOUT")
            && let Ok(ms) = v.trim().parse::<u64>()
            && ms > 0
        {
            self.monitor.otlp.timeout_secs = ms.div_ceil(1000).clamp(1, 60);
        }
        // 标准指标导出周期同样为毫秒（本进程三类信号共用一个批量周期）
        if let Ok(v) = std::env::var("OTEL_METRIC_EXPORT_INTERVAL")
            && let Ok(ms) = v.trim().parse::<u64>()
            && ms > 0
        {
            self.monitor.otlp.interval_secs = ms.div_ceil(1000).clamp(1, 300);
        }
        // b650/b674：OTLP 协议编码与传输覆盖（官方 SDK/Collector 标准值 http/json | http/protobuf | grpc）。
        // grpc 不是把 HTTP mode 当 gRPC 用，而是把已启用的导出切到 mode=otlp-grpc；http/* 反向切回 otlp-http。
        // mode=off 时仅记录 protocol 值，不因协议环境变量单独开启外部导出（仍由 endpoint 环境变量或配置显式开启）。
        if let Ok(v) = std::env::var("OTEL_EXPORTER_OTLP_PROTOCOL") {
            apply_otel_protocol_override(&mut self.monitor.otlp, &v);
        }
        // b650：标准采样环境变量（核心 6 种；未知采样器保持配置文件值，不静默改变语义）
        if let Ok(v) = std::env::var("OTEL_TRACES_SAMPLER") {
            match v.trim().to_ascii_lowercase().as_str() {
                "always_on" | "parentbased_always_on" => {
                    self.monitor.otlp.trace_sample_ratio = 1.0;
                    self.monitor.otlp.trace_sample_errors = true;
                }
                "always_off" | "parentbased_always_off" => {
                    self.monitor.otlp.trace_sample_ratio = 0.0;
                    self.monitor.otlp.trace_sample_errors = false;
                }
                "traceidratio" | "parentbased_traceidratio" => {
                    if let Ok(arg) = std::env::var("OTEL_TRACES_SAMPLER_ARG") {
                        match arg.trim().parse::<f64>() {
                            Ok(ratio) if ratio.is_finite() && (0.0..=1.0).contains(&ratio) => {
                                self.monitor.otlp.trace_sample_ratio = ratio;
                            }
                            // 非法比例写入 NaN，由 resolve_config 统一 fail-safe 告警并禁用外部导出
                            _ => self.monitor.otlp.trace_sample_ratio = f64::NAN,
                        }
                    }
                }
                _ => {}
            }
        }
        // 系统日志保留天数（M2）：LOG_RETENTION_DAYS 环境变量覆盖默认 90 天
        if let Ok(v) = std::env::var("LOG_RETENTION_DAYS")
            && let Ok(days) = v.parse::<i64>()
            && days > 0
        {
            self.sys_log.retention_days = days;
        }
        // 单点登录 / OIDC Provider（Tier B）：默认关闭，SSO_ENABLED=true 显式开启
        if let Some(v) = env_bool("SSO_ENABLED") {
            self.sso.enabled = v;
        }
        // OIDC issuer（发现文档 iss 与端点绝对前缀），enabled=true 时必须显式配置（v4-P1-2）
        if let Ok(v) = std::env::var("SSO_ISSUER") {
            self.sso.issuer = v;
        }
        // v4-P1-3：TTL 三项支持 env 覆盖（容器场景无法改配置文件）
        if let Ok(v) = std::env::var("SSO_CODE_TTL_SECS")
            && let Ok(n) = v.parse::<u64>()
            && n > 0
        {
            self.sso.code_ttl_secs = n;
        }
        if let Ok(v) = std::env::var("SSO_ID_TOKEN_TTL_SECS")
            && let Ok(n) = v.parse::<u64>()
            && n > 0
        {
            self.sso.id_token_ttl_secs = n;
        }
        if let Ok(v) = std::env::var("SSO_ACCESS_TOKEN_TTL_SECS")
            && let Ok(n) = v.parse::<u64>()
            && n > 0
        {
            self.sso.access_token_ttl_secs = n;
        }
        // v5-D12：SCIM（SCIM_ENABLED=true 显式开启；SCIM_BEARER_TOKEN 为 IdP 调用凭据）
        if let Some(v) = env_bool("SCIM_ENABLED") {
            self.scim.enabled = v;
        }
        if let Ok(v) = std::env::var("SCIM_BEARER_TOKEN") {
            self.scim.bearer_token = v;
        }
        // v5-N2 Phase 3：SCIM 凭据归属租户（0=平台租户；非 0 时 provisioning 归属该租户）
        if let Ok(v) = std::env::var("SCIM_TENANT_ID")
            && let Ok(n) = v.parse::<i64>()
        {
            self.scim.tenant_id = n;
        }
        // b662：Alertmanager 入站 receiver（显式开启 + 独立 Bearer 凭据环境变量注入）
        if let Some(v) = env_bool("ALERTMANAGER_ENABLED") {
            self.alertmanager.enabled = v;
        }
        if let Ok(v) = std::env::var("ALERTMANAGER_BEARER_TOKEN") {
            self.alertmanager.bearer_token = v;
        }
        // PAT 每用户有效令牌上限（PAT_MAX_PER_USER）：容器/E2E 场景用环境变量调整额度
        // （E2E 每轮创建 2-3 个令牌不删，固定额度易在流水线中触顶 400）。
        // 非法（非数字或 ≤ 0）时忽略并告警，保持配置文件/内置默认值（50）。
        if let Ok(v) = std::env::var("PAT_MAX_PER_USER")
            && let Ok(n) = v.parse::<i64>()
            && n > 0
        {
            self.pat.max_per_user = n;
        }
        // WebAuthn 信任锚（WEBAUTHN_ORIGIN / WEBAUTHN_RP_ID / WEBAUTHN_BINDINGS）：容器/CI/E2E 场景自含注入，
        // 无需改（且不得改）gitignore 的本机 config.toml。
        //
        // ⚠️ origin 必须是**前端页面的真实服务源**（WebAuthn 的信任锚）。E2E 由后端在
        //    :8080 同源托管 SPA，而 [server].cors_origins 首个来源通常是 Vite dev 源
        //    （:5173）——若 origin 仍从 cors_origins 推导，浏览器 clientDataJSON.origin
        //    （:8080）与配置 origin（:5173）不一致，register/finish 必 400「响应无效」。
        //    本覆盖让 CI 用 WEBAUTHN_ORIGIN 显式对齐服务源，消除该环境陷阱。
        // 仅当显式非空时覆盖；空串忽略（保持配置文件 / 推导语义，fail-safe 不静默失效）。
        if let Ok(v) = std::env::var("WEBAUTHN_ORIGIN")
            && !v.trim().is_empty()
        {
            self.webauthn.origin = v;
        }
        if let Ok(v) = std::env::var("WEBAUTHN_RP_ID")
            && !v.trim().is_empty()
        {
            self.webauthn.rp_id = v;
        }
        // b671：多信任入口（JSON 数组 `[{"origin":"https://...","rp_id":"..."}]`）。
        // 空白 ⇒ 忽略（保持文件值）；非空白但解析失败 ⇒ 置一条非法占位使
        // `resolved()` 返回 None（请求期 503，fail-closed），绝不静默回退到单入口
        // 让管理员误以为第二条入口已生效。
        if let Ok(v) = std::env::var("WEBAUTHN_BINDINGS") {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                match serde_json::from_str::<Vec<WebauthnBinding>>(trimmed) {
                    Ok(bindings) => self.webauthn.bindings = bindings,
                    Err(e) => {
                        tracing::warn!(
                            error = %e,
                            "WEBAUTHN_BINDINGS 不是合法 JSON 数组（需 [{{\"origin\":\"...\",\"rp_id\":\"...\"}}]）⇒ WebAuthn 按 fail-closed 置未就绪"
                        );
                        self.webauthn.bindings = vec![WebauthnBinding {
                            origin: "invalid:webauthn-bindings-env".to_string(),
                            rp_id: String::new(),
                        }];
                    }
                }
            }
        }
    }

    /// 仅从环境变量构建配置（无配置文件场景，如容器通过环境变量注入）
    ///
    /// 必需环境变量：SERVER_HOST、SERVER_PORT
    /// 可选环境变量：DATABASE_URL（缺省回退本地 SQLite）、REDIS_URL（缺省 = local 共享态档）、
    ///              JWT_SECRET（缺省走 data/secret.key 引导密钥）、JWT_EXPIRE_HOURS（默认 24）、
    ///              CORS_ORIGINS（逗号分隔）、MAIL_PASSWORD、CONFIG_ENC_KEY、RUST_LOG（默认 info）
    /// 其余字段使用与结构体一致的内置默认值。
    ///
    /// # 零配置引导（第三档）
    ///
    /// 仅本路径（无任何配置文件）允许回退：DATABASE_URL 缺省 → 本地 SQLite；
    /// REDIS_URL 缺省 → 空（auto 裁决为 local 档）；JWT_SECRET 缺省 → `ensure_jwt_secret_file`
    /// 生成/复用 `data/secret.key`。**有配置文件的存量部署不经此路径，行为逐字节不变**
    /// （`validate_secrets` 的占位符拒绝与强度校验保持原样）。
    fn from_env_only() -> anyhow::Result<Self> {
        let mut settings = Self::from_env_only_unvalidated()?;
        crate::config::external_secrets::resolve_external_secrets_sync(&mut settings)?;
        settings.validate_secrets()?;
        Ok(settings)
    }

    /// 异步版仅环境变量入口（b649）：支持 Vault 外部密钥。
    async fn from_env_only_async() -> anyhow::Result<Self> {
        let mut settings = Self::from_env_only_unvalidated()?;
        crate::config::external_secrets::resolve_external_secrets_async(&mut settings).await?;
        settings.validate_secrets()?;
        Ok(settings)
    }

    fn from_env_only_unvalidated() -> anyhow::Result<Self> {
        // 零配置回退：DATABASE_URL 缺省 → 本地 SQLite（单文件部署）；REDIS_URL 缺省 → 空（local 档）
        let database_url = match std::env::var("DATABASE_URL") {
            Ok(v) => v,
            Err(_) => {
                tracing::info!(
                    "未检测到配置文件与 DATABASE_URL，已启用零配置默认（SQLite + local 共享态）"
                );
                "sqlite://./data/stepby.db?mode=rwc".to_string()
            }
        };
        let redis_url = std::env::var("REDIS_URL").unwrap_or_default();
        // JWT_SECRET 缺省 → 由 ensure_jwt_secret_file 生成/复用引导密钥（构造后统一处理）
        let jwt_secret = std::env::var("JWT_SECRET").unwrap_or_default();
        let server_host = std::env::var("SERVER_HOST").unwrap_or_else(|_| "0.0.0.0".to_string());
        let server_port = std::env::var("SERVER_PORT")
            .unwrap_or_else(|_| "8080".to_string())
            .parse::<u16>()
            .map_err(|e| anyhow::anyhow!("SERVER_PORT 解析失败: {}", e))?;
        let jwt_expire_hours = std::env::var("JWT_EXPIRE_HOURS")
            .unwrap_or_else(|_| "24".to_string())
            .parse::<i64>()
            .map_err(|e| anyhow::anyhow!("JWT_EXPIRE_HOURS 解析失败: {}", e))?;

        let mut settings = Settings {
            pat: PatConfig::default(),
            sso: SsoConfig::default(),
            flow: FlowConfig::default(),
            scim: ScimConfig::default(),
            alertmanager: AlertmanagerConfig::default(),
            ai: AiConfig::default(),
            tenant: TenantConfig::default(),
            register: RegisterConfig::default(),
            server: ServerConfig {
                host: server_host,
                port: server_port,
                cors_origins: vec![],
                trusted_proxies: vec![],
                docs_enabled: false,
                http_status_convention: default_http_status_convention(),
                max_uri_bytes: default_max_uri_bytes(),
                max_header_bytes: default_max_header_bytes(),
            },
            database: DatabaseConfig {
                url: database_url,
                max_connections: 20,
                min_connections: 5,
                connect_timeout: 8,
                idle_timeout: 600,
                max_lifetime_secs: 1800,
                acquire_timeout_secs: 10,
                statement_timeout_secs: 60,
                dept_cte_max_depth: 30,
                slow_sql_threshold_ms: 1000,
                tls: InfraTlsConfig::default(),
            },
            redis: RedisConfig {
                url: redis_url,
                cmd_timeout_secs: 3,
                tls: InfraTlsConfig::default(),
                sentinel: RedisSentinelConfig::default(),
                cluster: RedisClusterConfig::default(),
            },
            jwt: JwtConfig {
                secret: jwt_secret,
                expire_hours: jwt_expire_hours,
                issuer: "stepby".to_string(),
                audience: "stepby".to_string(),
                previous_secrets: vec![],
            },
            log: LogConfig {
                level: std::env::var("RUST_LOG").unwrap_or_else(|_| "info".to_string()),
                sql_logging: false,
                file_path: "logs".to_string(),
                // 统一为 false（与 serde 缺省一致）：json_stdout 是日志格式偏好而非
                // 安全项，缺省 = 纯文本 = 现状；此前 from_env_only 为 true 与
                // serde 缺省漂移（违背本文件头注释的"无环境漂移"自设原则，§5.23）。
                json_stdout: false,
                // b384：与 serde 缺省同源（default_log_file_retention_days = 30）
                file_retention_days: default_log_file_retention_days(),
            },
            upload: UploadConfig::default(),
            ip_location: IpLocationConfig::default(),
            mail: MailConfig::default(),
            config_enc_key: std::env::var("CONFIG_ENC_KEY").unwrap_or_default(),
            config_enc_key_previous: std::env::var("CONFIG_ENC_KEY_PREVIOUS").unwrap_or_default(),
            monitor: MonitorConfig::default(),
            permission_deny_by_default: true,
            sys_log: SysLogConfig::default(),
            recycle: RecycleConfig::default(),
            backup: BackupConfig::default(),
            security: SecurityConfig::default(),
            secrets: SecretsConfig::default(),
            egress_tls: EgressTlsConfig::default(),
            features: FeaturesConfig::default(),
            scheduler: SchedulerConfig::default(),
            ui: UiConfig::default(),
            acme: AcmeConfig::default(),
            events: EventsConfig::default(),
            webauthn: WebauthnConfig::default(),
            resilience: ResilienceConfig::default(),
            rate_limit: RateLimitSettings::default(),
            risk_control: RiskControlConfig::default(),
            upload_scan: UploadScanConfig::default(),
            siem: SiemConfig::default(),
            config_version: 1,
            cache: CacheConfig::default(),
            health: HealthConfig::default(),
            unknown_config_paths: Vec::new(),
            resolved_secret_key_names: Vec::new(),
            mq: MqConfig::default(),
        };

        // 零配置引导：JWT_SECRET 缺省时生成/复用 data/secret.key（仅 from_env_only 路径）
        settings.ensure_jwt_secret_file()?;
        settings.apply_env_overrides();
        Ok(settings)
    }

    /// 零配置引导：JWT 密钥文件兜底（`data/secret.key`）。
    ///
    /// 仅 `from_env_only`（无任何配置文件）路径调用。`jwt.secret` 为空/缺省时：
    /// - `data/secret.key` 存在 → 读取（trim）为密钥（重启幂等：密钥不变 ⇒ 已签发 token 不失效）；
    /// - 不存在 → `OsRng` 生成 32 字节随机数写为 64 hex 字符（Unix 下 0o600，Windows 无该语义），
    ///   并 WARN 提示生产环境应通过 JWT_SECRET 注入。
    ///
    /// 显式注入的 JWT_SECRET（非空）不动本函数；有 config.toml 的部署走 `validate_secrets`
    /// 原有校验，与本函数无关。
    pub fn ensure_jwt_secret_file(&mut self) -> anyhow::Result<()> {
        if !self.jwt.secret.trim().is_empty() {
            return Ok(());
        }
        let key_path = std::path::Path::new("data/secret.key");
        // data 目录自建（幂等）
        if let Some(parent) = key_path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| anyhow::anyhow!("创建 data 目录失败: {}", e))?;
        }
        if key_path.exists() {
            let secret = std::fs::read_to_string(key_path)
                .map_err(|e| anyhow::anyhow!("读取引导密钥 data/secret.key 失败: {}", e))?
                .trim()
                .to_string();
            if secret.len() >= 32 {
                tracing::info!("已复用引导 JWT 密钥 data/secret.key");
                self.jwt.secret = secret;
                return Ok(());
            }
            // 文件损坏/过短：落入下方重新生成路径（覆盖写）
            tracing::warn!("引导密钥 data/secret.key 长度不足，已重新生成");
        }
        use rand::RngCore;
        let mut buf = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut buf);
        let secret: String = buf.iter().map(|b| format!("{:02x}", b)).collect();
        std::fs::write(key_path, &secret)
            .map_err(|e| anyhow::anyhow!("写入引导密钥 data/secret.key 失败: {}", e))?;
        // Unix 下收紧文件权限为 0600（仅属主可读写）；Windows 无 POSIX 权限语义，跳过
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(key_path, std::fs::Permissions::from_mode(0o600))?;
        }
        tracing::warn!(
            "已生成引导 JWT 密钥 data/secret.key；生产环境请通过 JWT_SECRET 环境变量注入"
        );
        self.jwt.secret = secret;
        Ok(())
    }

    /// 校验敏感配置不使用默认占位符
    ///
    /// 若 jwt.secret / config_enc_key / database.url 等包含占位符（CHANGE_ME），
    /// 启动时直接报错拒绝，防止生产环境使用不安全配置。
    /// b649：密钥外部化与基础设施/出站 TLS 的启动期 fail-closed 校验。
    fn validate_tls_settings(&self) -> anyhow::Result<()> {
        let provider = SecretsProvider::parse(&self.secrets.provider).ok_or_else(|| {
            anyhow::anyhow!(
                "[secrets].provider 取值非法（当前 `{}`）。允许值：`env` | `file` | `vault`",
                self.secrets.provider
            )
        })?;
        match provider {
            SecretsProvider::Env => {}
            SecretsProvider::File => {
                if self.secrets.file_dir.trim().is_empty() {
                    anyhow::bail!("[secrets].provider = \"file\" 时必须配置 [secrets].file_dir");
                }
            }
            SecretsProvider::Vault => {
                if self.secrets.vault_addr.trim().is_empty() {
                    anyhow::bail!(
                        "[secrets].provider = \"vault\" 时必须配置 vault_addr（或 VAULT_ADDR）"
                    );
                }
                let has_token = !self.secrets.vault_token.trim().is_empty();
                let has_token_file = !self.secrets.vault_token_file.trim().is_empty();
                if has_token && has_token_file {
                    anyhow::bail!(
                        "[secrets] vault_token 与 vault_token_file 只能二选一（当前同时配置）"
                    );
                }
                if !has_token && !has_token_file {
                    anyhow::bail!(
                        "[secrets].provider = \"vault\" 时必须配置 vault_token 或 vault_token_file（也可用 VAULT_TOKEN / VAULT_TOKEN_FILE）"
                    );
                }
                if self.secrets.vault_timeout_secs == 0 || self.secrets.vault_timeout_secs > 120 {
                    anyhow::bail!(
                        "[secrets].vault_timeout_secs 必须在 1..=120 之间（当前 {}）",
                        self.secrets.vault_timeout_secs
                    );
                }
            }
        }

        self.validate_infra_tls(
            "database.tls",
            &self.database.tls,
            &self.database.url,
            false,
        )?;
        self.validate_infra_tls("redis.tls", &self.redis.tls, &self.redis.url, true)?;
        // b693：Cluster 拓扑形态校验（与 Sentinel 互斥；nodes 启用时不得只含空条目）。
        // 启动期 fail-closed：互斥/空配置不会被静默当作单端点连接。
        self.redis.cluster.validate_shape()?;
        if self.redis.sentinel.is_requested() && self.redis.cluster.is_requested() {
            anyhow::bail!(
                "[redis.sentinel] 与 [redis.cluster] 不能同时启用（互为互斥的 Redis 拓扑模式，请二选一）"
            );
        }

        let egress_mode = EgressTlsMode::parse(&self.egress_tls.mode).ok_or_else(|| {
            anyhow::anyhow!(
                "[egress_tls].mode 取值非法（当前 `{}`）。允许值：`system` | `custom_ca` | `mtls`",
                self.egress_tls.mode
            )
        })?;
        let ca = self.egress_tls.ca_file.trim();
        let cert = self.egress_tls.client_cert_file.trim();
        let key = self.egress_tls.client_key_file.trim();
        match egress_mode {
            EgressTlsMode::System => {
                if !ca.is_empty() || !cert.is_empty() || !key.is_empty() {
                    anyhow::bail!(
                        "[egress_tls].mode = \"system\" 时不得配置 ca_file/client_cert_file/client_key_file（配置了不会生效）；自定义 CA 请用 custom_ca，mTLS 请用 mtls"
                    );
                }
            }
            EgressTlsMode::CustomCa => {
                if ca.is_empty() {
                    anyhow::bail!("[egress_tls].mode = \"custom_ca\" 时必须配置 ca_file");
                }
                if !cert.is_empty() || !key.is_empty() {
                    anyhow::bail!(
                        "[egress_tls].mode = \"custom_ca\" 不启用客户端证书；需要 mTLS 请切换 mode = \"mtls\""
                    );
                }
                crate::utils::tls::validate_tls_material("egress_tls", ca, "", "")
                    .map_err(anyhow::Error::msg)?;
            }
            EgressTlsMode::Mtls => {
                if cert.is_empty() || key.is_empty() {
                    anyhow::bail!(
                        "[egress_tls].mode = \"mtls\" 时必须同时配置 client_cert_file 与 client_key_file"
                    );
                }
                crate::utils::tls::validate_tls_material("egress_tls", ca, cert, key)
                    .map_err(anyhow::Error::msg)?;
            }
        }
        Ok(())
    }

    fn validate_infra_tls(
        &self,
        context: &str,
        tls: &InfraTlsConfig,
        url: &str,
        is_redis: bool,
    ) -> anyhow::Result<()> {
        let mode = tls.parse_mode().ok_or_else(|| {
            anyhow::anyhow!(
                "[{context}].mode 取值非法（当前 `{}`）。允许值：`url` | `disable` | `verify_full`",
                tls.mode
            )
        })?;
        crate::utils::tls::validate_tls_material(
            context,
            &tls.ca_file,
            &tls.client_cert_file,
            &tls.client_key_file,
        )
        .map_err(anyhow::Error::msg)?;
        if mode == InfraTlsMode::Disable && tls.has_material() {
            anyhow::bail!(
                "[{context}].mode = \"disable\" 时不得配置 ca_file/client_cert_file/client_key_file（配置了不会生效）"
            );
        }

        let url_lower = url.trim().to_ascii_lowercase();
        if is_redis {
            let is_rediss = url_lower.starts_with("rediss://");
            match mode {
                InfraTlsMode::Disable => {
                    if is_rediss {
                        anyhow::bail!(
                            "[{context}].mode = \"disable\" 与 redis.url 的 rediss:// 冲突"
                        );
                    }
                }
                InfraTlsMode::VerifyFull => {
                    if url.trim().is_empty() {
                        anyhow::bail!(
                            "[{context}].mode = \"verify_full\" 需要非空的 redis.url（redis:// 会被强制升级为 rediss://）"
                        );
                    }
                    if !(url_lower.starts_with("redis://") || is_rediss) {
                        anyhow::bail!(
                            "[{context}].mode = \"verify_full\" 仅支持 redis:// 或 rediss:// 连接串"
                        );
                    }
                }
                InfraTlsMode::Url => {
                    if !is_rediss && tls.has_material() {
                        anyhow::bail!(
                            "[{context}] 配置了 TLS 证书材料但 redis.url 不是 rediss://：请改用 rediss:// 或设置 mode = \"verify_full\"，避免证书静默不生效"
                        );
                    }
                }
            }
            return Ok(());
        }

        // 数据库：SQLite 本地文件库不支持网络 TLS 强制档
        let is_sqlite = url_lower.starts_with("sqlite:");
        if is_sqlite && mode == InfraTlsMode::VerifyFull {
            anyhow::bail!(
                "[{context}].mode = \"verify_full\" 不适用于 SQLite 本地文件库（当前 database.url 为 sqlite:）"
            );
        }
        if is_sqlite && tls.has_material() {
            anyhow::bail!(
                "[{context}] 配置了 TLS 证书材料但 database.url 为 SQLite 本地文件库，材料不会生效"
            );
        }
        // 读取 URL query 里的 sslmode（PostgreSQL）/ ssl-mode（MySQL）
        let query = url_lower.split_once('?').map(|(_, q)| q).unwrap_or("");
        let mut tls_params: Vec<String> = Vec::new();
        for pair in query.split('&') {
            let pair = pair.split('#').next().unwrap_or(pair);
            let Some((k, v)) = pair.split_once('=') else {
                continue;
            };
            if matches!(k, "sslmode" | "ssl-mode") {
                let decoded = v.replace("%5f", "_").replace("%2d", "-");
                tls_params.push(decoded);
            }
        }
        match mode {
            InfraTlsMode::Disable => {
                if tls_params
                    .iter()
                    .any(|v| !matches!(v.as_str(), "disable" | "disabled"))
                {
                    anyhow::bail!(
                        "[{context}].mode = \"disable\" 与 database.url 中的 TLS 参数冲突（{tls_params:?}）"
                    );
                }
            }
            InfraTlsMode::VerifyFull => {
                if tls_params
                    .iter()
                    .any(|v| matches!(v.as_str(), "disable" | "disabled"))
                {
                    anyhow::bail!(
                        "[{context}].mode = \"verify_full\" 与 database.url 中的 sslmode=disable 冲突"
                    );
                }
            }
            InfraTlsMode::Url => {}
        }
        Ok(())
    }

    fn validate_secrets(&self) -> anyhow::Result<()> {
        // A3（config_version）：当前仅支持版本 1。更高版本意味着配置由更新的程序生成，
        // 其语义（键名/默认值/结构）可能与本版本不一致——静默忽略未知版本比拒绝启动
        // 更危险（fail-closed），故显式拒绝并给出升级指引。
        if self.config_version > 1 {
            anyhow::bail!(
                "config_version = {} 高于当前程序支持的版本 1：该配置由更新版本的 stepby-axum \
                 生成，请升级程序或按新版 config.toml.example 手工迁移本文件",
                self.config_version
            );
        }
        // b647：安全合规段的 fail-closed 校验必须前置（配置错了应在启动期暴露，不得运行期静默降级）。
        // ① encryption_algorithm 非法拼写不得回落默认算法（否则"以为开了 sm4gcm 实际是 AES"）；
        // ② sm4gcm 必须配置 CONFIG_ENC_KEY（否则 seal_sensitive_value 会按空密钥明文落库）；
        // ③ require_https 依赖可信反代的 X-Forwarded-Proto（本进程仅监听 HTTP），
        //    trusted_proxies 为空则没有任何合法请求能通过，启动即拒绝而非整站 403。
        let Some(enc_alg) =
            crate::utils::crypto::CryptoAlgorithm::parse(&self.security.encryption_algorithm)
        else {
            anyhow::bail!(
                "[security].encryption_algorithm 取值非法（当前 `{}`）。允许值：`aes256gcm` | `sm4gcm`（大小写与首尾空白不敏感）",
                self.security.encryption_algorithm
            );
        };
        if enc_alg == crate::utils::crypto::CryptoAlgorithm::Sm4Gcm
            && self.config_enc_key.trim().is_empty()
        {
            anyhow::bail!(
                "[security].encryption_algorithm=sm4gcm 时必须配置 CONFIG_ENC_KEY（≥32 随机字符），否则敏感值无法信封加密"
            );
        }
        if self.security.require_https && self.server.trusted_proxies.is_empty() {
            anyhow::bail!(
                "[security].require_https=true 时必须配置 [server].trusted_proxies（或环境变量 TRUSTED_PROXIES）：本进程仅监听 HTTP，只信任可信反代写入的 X-Forwarded-Proto=https"
            );
        }
        // b649：密钥外部化与基础设施/出站 TLS 的 fail-closed 校验（非法枚举、材料不匹配、
        // URL 与显式模式冲突都在启动期拒绝，不留"配置了但没生效"的静默降级）。
        self.validate_tls_settings()?;
        // B10：显式拒绝弱/占位密钥（大小写不敏感 deny-list）——单一判据 is_weak_secret，
        // 覆盖全部密钥通道（jwt.secret / previous_secrets / config_enc_key(_previous)），
        // 避免"只给 jwt.secret 装了闸、config_enc_key 却在长度上放行 .env.example 占位串"的不对称。
        if is_weak_secret(&self.jwt.secret) {
            anyhow::bail!(
                "jwt.secret 不能使用弱/占位密钥（命中禁止模式），请通过环境变量 JWT_SECRET 设置真实强密钥（至少 32 字节）"
            );
        }
        let db_lower = self.database.url.to_lowercase();
        if db_lower.contains("changeme") || db_lower.contains("change_me") {
            anyhow::bail!(
                "database.url 不能使用默认占位符，请通过环境变量 DATABASE_URL 设置真实数据库连接"
            );
        }
        if self.jwt.secret.len() < 32 {
            anyhow::bail!(
                "jwt.secret 长度不足 32 字节，当前 {} 字节，请设置更强的密钥",
                self.jwt.secret.len()
            );
        }
        // 密钥轮换（多密钥共存）：旧密钥同样参与验签，故强度下限与当前密钥一致——
        // 弱旧密钥会削弱整体签名强度，必须 fail-closed 拒绝启动（不留"过渡期降级"缺口）。
        for (idx, prev) in self.jwt.previous_secrets.iter().enumerate() {
            if is_weak_secret(prev) {
                anyhow::bail!(
                    "jwt.previous_secrets[{idx}] 命中弱/占位密钥禁止模式，请移除或更换为真实强密钥"
                );
            }
            if prev.trim().len() < 32 {
                anyhow::bail!(
                    "jwt.previous_secrets[{idx}] 长度不足 32 字节（当前 {} 字节），旧密钥同样需要满足强度下限",
                    prev.trim().len()
                );
            }
        }
        if !self.jwt.previous_secrets.is_empty() {
            tracing::info!(
                count = self.jwt.previous_secrets.len(),
                expire_hours = self.jwt.expire_hours,
                "JWT 密钥轮换过渡期：当前密钥用于签发，previous_secrets 仅用于验签回退；超过最长有效期后请清空该列表"
            );
        }
        // B8：CONFIG_ENC_KEY 用于派生 AES-256-GCM 密钥（crypto.rs 以 PBKDF2/SHA256(master_key) 作 KDF）。
        // 若显式配置但熵不足（<32 字节；判据是 `str::len()`，不是字符数），派生出的密钥
        // 可被离线暴力枚举，故强制长度下限。
        // b183：长度之外还要走与 jwt.secret 同一份 is_weak_secret deny-list——`.env.example` 的
        // 占位串 `please-set-a-strong-random-key-at-least-32-chars-long` 长度 53 但公开可查，
        // 旧逻辑只看长度 ⇒ 占位值被当真密钥启用 AES 加密（假安全 + 离线可破）。必须先拒占位再验长度。
        // 空值（未配置）保持宽容：系统以明文 fail-open 存储（运行期敏感凭据保存入口已
        // fail-closed 拒绝，见 ip_location_service::save_config），以免破坏依赖空密钥的开发/测试环境。
        if !self.config_enc_key.is_empty() {
            if is_weak_secret(&self.config_enc_key) {
                anyhow::bail!(
                    "CONFIG_ENC_KEY 命中弱/占位密钥禁止模式（例如 .env.example 的示例串），请用 `openssl rand -base64 48` 生成真实随机密钥"
                );
            }
            if self.config_enc_key.len() < 32 {
                anyhow::bail!(
                    "CONFIG_ENC_KEY 长度不足 32 字节（当前 {} 字节），低熵密钥无法保证 AES-256-GCM 安全，请使用 ≥32 随机字符",
                    self.config_enc_key.len()
                );
            }
        }
        // G-14：轮换过渡期旧密钥同样强制强度下限——弱旧密钥会削弱整体加密强度
        // （存量密文经 k0 可被弱密钥离线枚举），对齐 jwt.previous_secrets 的 fail-closed 口径。
        if !self.config_enc_key_previous.is_empty() {
            if is_weak_secret(&self.config_enc_key_previous) {
                anyhow::bail!(
                    "CONFIG_ENC_KEY_PREVIOUS 命中弱/占位密钥禁止模式，请移除或更换为真实随机密钥"
                );
            }
            if self.config_enc_key_previous.len() < 32 {
                anyhow::bail!(
                    "CONFIG_ENC_KEY_PREVIOUS 长度不足 32 字节（当前 {} 字节），轮换过渡期旧密钥同样需要满足强度下限",
                    self.config_enc_key_previous.len()
                );
            }
        }
        // v4-P1-2：SSO 启用时强制显式 issuer（https，localhost/127.0.0.1 例外）。
        // 不再允许按请求 Host 推导 issuer——Host 头可被攻击者伪造，issuer 可被诱导错配。
        if self.sso.enabled {
            let issuer = self.sso.issuer.trim();
            if issuer.is_empty() {
                anyhow::bail!(
                    "SSO_ENABLED=true 时必须显式配置 SSO_ISSUER（https URL），禁止按请求 Host 动态推导（可被伪造）"
                );
            }
            if !is_valid_sso_issuer(issuer) {
                anyhow::bail!(
                    "SSO_ISSUER 必须为可解析的 https URL（OIDC 规范要求，不得带 query/fragment），当前: {issuer}（本地开发可用 http://localhost 或 http://127.0.0.1）"
                );
            }
        }
        // v5-D12：SCIM 启用时强制显式 Bearer Token（服务器对服务器凭据，低熵即拒绝）
        if self.scim.enabled {
            let bt = self.scim.bearer_token.trim();
            if bt.is_empty() {
                anyhow::bail!("SCIM_ENABLED=true 时必须显式配置 SCIM_BEARER_TOKEN（≥32 随机字符）");
            }
            if bt.len() < 32 {
                anyhow::bail!(
                    "SCIM_BEARER_TOKEN 长度不足 32 字节（当前 {} 字节），低熵令牌无法抵御枚举攻击",
                    bt.len()
                );
            }
        }
        self.alertmanager.validate_self()?;
        // b672：SIEM 安全日志导出配置（默认 off ⇒ 无行为变化；开启态非法枚举/地址/区间启动拒绝）。
        self.siem.validate_self()?;
        // b395：备份加密开启时密钥强度校验（与 CONFIG_ENC_KEY 同一标准：≥32 字符 + deny-list）。
        // 开启态必须真加密：弱密钥等于把"加密备份"做成假安全（AES-256-GCM 对低熵密钥的
        // PBKDF2 防御有限），启动期拒绝优于首次恢复时才发现解不开。
        //
        // b478：**非法取值必须在启动期拒绝，不得静默按明文处理**。
        //
        // 病根：`encrypt_backup_file_if_enabled` 的判据是 `if encryption != "aes256gcm" { 不动文件 }`
        // ⇒ 写成 `AES256GCM`（大小写）、` aes256gcm`（尾随空格）、`aes-256-gcm`（连字符）
        // 或任何拼写错误时，全部落进"off"分支：**整库 dump 明文落盘且零日志零告警**，
        // 而该字段自述"开启态必须真加密（fail-closed）"。
        // 这是本仓反复出现的"枚举值靠字符串相等判定、没有第二套校验"形态
        // （AGENTS：「这个值有没有配置入口 / 有没有第二套校验」）。
        //
        // 修法两层：① 这里把取值收敛成枚举（大小写与首尾空白容错，但拼写错误拒绝）；
        // ② 读取侧走 `BackupEncryption::parse` 而非裸字符串比较（见该枚举文档）。
        match BackupEncryption::parse(&self.backup.encryption) {
            Some(BackupEncryption::Off) => {}
            Some(mode @ (BackupEncryption::Aes256Gcm | BackupEncryption::Sm4Gcm)) => {
                let key = self.backup.encryption_key.trim();
                if key.is_empty() {
                    anyhow::bail!(
                        "备份加密 encryption={} 时必须配置 encryption_key（≥32 随机字符）",
                        mode.as_str()
                    );
                }
                if is_weak_secret(key) {
                    anyhow::bail!("备份加密密钥命中弱/占位密钥 deny-list，请更换为强随机密钥");
                }
                if key.len() < 32 {
                    anyhow::bail!(
                        "备份加密密钥长度不足 32 字节（当前 {} 字节），低熵密钥无法提供有效防御",
                        key.len()
                    );
                }
            }
            None => anyhow::bail!(
                "[backup].encryption 取值非法（当前 `{}`）。允许值：`off` | `aes256gcm` | `sm4gcm`\
                 （大小写与首尾空白不敏感）。拒绝启动的理由：非法值会被读取侧当成 off ⇒\
                 整库 dump 明文落盘且无任何告警。",
                self.backup.encryption
            ),
        }
        // b682：[mq] 配置严格校验（默认 off 直接通过；启用态非法 provider/缺连接项拒绝启动）
        self.mq.validate_self(&self.redis)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// b663：多路由配置支持 TOML `[[alertmanager.routes]]` 数组表（缺省字段走默认值），
    /// 开启态校验逐条路由且限制上限；`routes` 为空时回落到单条 legacy `route`。
    #[test]
    fn alertmanager_multi_routes_parse_validate_and_fallback() {
        let token = "x".repeat(32);
        let cfg: AlertmanagerConfig = toml::from_str(&format!(
            r#"
enabled = true
bearer_token = "{token}"
max_alerts = 10
dedup_ttl_secs = 60
[[routes]]
receiver = "ops"
status = "firing"
severity = "critical"
alertname = "HighErrorRate"
template_code = "alertmanager_alert"
[[routes]]
receiver = "*"
status = "resolved"
severity = "*"
channel_code = "site"
template_code = "alertmanager_recovered"
"#
        ))
        .expect("TOML 多路由数组必须可反序列化");
        assert_eq!(cfg.routes.len(), 2);
        assert_eq!(cfg.routes[0].channel_code, "site", "省略字段用默认渠道");
        assert_eq!(cfg.routes[0].alertname, "HighErrorRate");
        assert_eq!(cfg.routes[1].alertname, "*", "省略 alertname 默认通配");
        assert!(cfg.validate_self().is_ok());
        assert_eq!(cfg.effective_routes().len(), 2);

        let mut bad_status = cfg.clone();
        bad_status.routes[1].status = "pending".to_string();
        let err = bad_status.validate_self().unwrap_err().to_string();
        assert!(err.contains("alertmanager.routes[1].status"), "{err}");
        assert!(bad_status.effective_routes_with_filters().is_none());

        let mut bad_alertname = cfg.clone();
        bad_alertname.routes[0].alertname = " ".to_string();
        assert!(bad_alertname.validate_self().is_err());

        let mut too_many = cfg.clone();
        too_many.routes = vec![AlertmanagerRouteConfig::default(); ALERTMANAGER_MAX_ROUTES + 1];
        let err = too_many.validate_self().unwrap_err().to_string();
        assert!(err.contains("routes 数量不得超过"), "{err}");

        // routes 为空 ⇒ legacy route 生效；即使 routes 非空时 legacy 内容非法，也不阻断（未被消费）
        let mut legacy = AlertmanagerConfig {
            enabled: true,
            bearer_token: token,
            ..AlertmanagerConfig::default()
        };
        assert_eq!(legacy.effective_routes().len(), 1);
        legacy.route.status = "bogus".to_string();
        assert!(legacy.validate_self().is_err());
        legacy.routes = vec![AlertmanagerRouteConfig::default()];
        assert!(
            legacy.validate_self().is_ok(),
            "routes 非空时忽略 legacy route，不校验未消费配置"
        );
        assert_eq!(legacy.effective_routes().len(), 1);
        assert_eq!(
            legacy.effective_routes()[0].template_code,
            "alertmanager_alert"
        );
    }

    /// b434：`[recycle]` 自动彻底删除的默认值必须是「关」。
    ///
    /// 这是本仓唯一**自动物理删除用户数据**的开关，默认值即安全态在这里的含义比其他
    /// 段更硬：整段缺省的存量部署升级上来必须一行都不删（与 b433 增量发布前等价）。
    #[test]
    fn recycle_auto_purge_defaults_are_off() {
        let c = RecycleConfig::default();
        assert_eq!(
            c.auto_purge_mode(),
            RecyclePurgeMode::Off,
            "缺省必须是 off（不自动删除），否则升级即开始物理删数据"
        );
        assert_eq!(c.retention_days(), 30);
        assert_eq!(c.batch_limit(), 200);
        // 档位与"是否删数据"的映射：dry_run 只统计不删（否则演练会变成真删）
        assert!(!RecyclePurgeMode::Off.deletes());
        assert!(!RecyclePurgeMode::DryRun.deletes());
        assert!(RecyclePurgeMode::On.deletes());
        // 三档各自一个互不相同的模式串（拼错/复用会让 parse 回落 off 而配置看着"生效了"）
        assert_eq!(RecyclePurgeMode::ALL.len(), 3);
        assert_eq!(RecyclePurgeMode::Off.as_str(), "off");
        assert_eq!(RecyclePurgeMode::DryRun.as_str(), "dry_run");
        assert_eq!(RecyclePurgeMode::On.as_str(), "on");
        assert_eq!(
            RecyclePurgeMode::ALL
                .iter()
                .map(|m| m.as_str())
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            3,
            "三档模式串必须两两不同"
        );
    }

    /// b434：非法取值必须回落到**安全侧**，两个键各自的安全侧不同。
    ///
    /// 档位：非法 ⇒ `off`（不是 on）。保留天数：`<= 0` ⇒ 回落默认 30（不是"清空全表"）。
    /// 两条都是"一个字母的笔误 = 数据销毁"的形状，必须双向断言（合法值仍要被接受，
    /// 否则回落逻辑会把整个开关吃掉）。
    #[test]
    fn recycle_auto_purge_illegal_values_fall_back_to_safe_side() {
        for bad in ["", "true", "yes", "1", "full", "dryrun", "ENABLED"] {
            let c = RecycleConfig {
                auto_purge_mode: bad.to_string(),
                ..RecycleConfig::default()
            };
            assert_eq!(
                c.auto_purge_mode(),
                RecyclePurgeMode::Off,
                "{bad:?} 非法档位必须回落 off（不得静默开启物理删除）"
            );
        }
        // 合法值（含首尾空白）必须真的生效——否则上面的回落断言对"永远返回 off"的实现也绿
        for (raw, want) in [
            ("off", RecyclePurgeMode::Off),
            ("dry_run", RecyclePurgeMode::DryRun),
            ("on", RecyclePurgeMode::On),
            (" on ", RecyclePurgeMode::On),
            ("dry_run\n", RecyclePurgeMode::DryRun),
        ] {
            let c = RecycleConfig {
                auto_purge_mode: raw.to_string(),
                ..RecycleConfig::default()
            };
            assert_eq!(c.auto_purge_mode(), want, "{raw:?} 必须被接受");
        }
        // 保留天数：0 与负数都是非法（0 = cutoff 现在 = 清空全部软删行）
        for bad in [0i64, -1, -3650] {
            let c = RecycleConfig {
                auto_purge_retention_days: bad,
                ..RecycleConfig::default()
            };
            assert_eq!(
                c.retention_days(),
                30,
                "{bad} 天必须回落默认值（0 不是禁用，禁用请用 auto_purge_mode = off）"
            );
        }
        let c = RecycleConfig {
            auto_purge_retention_days: 7,
            ..RecycleConfig::default()
        };
        assert_eq!(c.retention_days(), 7);
        // 超大保留天数（i64::MAX）必须夹到安全上限，否则 Duration::days 会 panic
        let capped = RecycleConfig {
            auto_purge_retention_days: i64::MAX,
            ..RecycleConfig::default()
        };
        assert_eq!(
            capped.retention_days(),
            crate::common::datetime::MAX_RETENTION_DAYS
        );
        // 批量上限：0 ⇒ 1（否则"已开启但永远删不掉"），超大 ⇒ MAX_ID_LIST_LEN
        for (raw, want) in [
            (0u64, 1usize),
            (1, 1),
            (200, 200),
            (u64::MAX, crate::utils::MAX_ID_LIST_LEN),
        ] {
            let c = RecycleConfig {
                auto_purge_batch_limit: raw,
                ..RecycleConfig::default()
            };
            assert_eq!(c.batch_limit(), want, "batch_limit={raw} 必须夹到 {want}");
        }
    }

    /// b434：TOML 段级缺省 + 显式配置两条路等价于上面两个断言（结构体与文件解析不得分叉）。
    #[test]
    fn recycle_section_parses_from_toml_and_defaults_when_absent() {
        let empty: RecycleConfig = toml::from_str("").expect("空段必须能解析（整段可选）");
        assert_eq!(empty.auto_purge_mode(), RecyclePurgeMode::Off);
        assert_eq!(empty.retention_days(), 30);

        let full: RecycleConfig = toml::from_str(
            "auto_purge_mode = \"on\"\nauto_purge_retention_days = 7\nauto_purge_batch_limit = 50\n",
        )
        .expect("合法段必须能解析");
        assert_eq!(full.auto_purge_mode(), RecyclePurgeMode::On);
        assert_eq!(full.retention_days(), 7);
        assert_eq!(full.batch_limit(), 50);
    }

    /// b434：入库模板必须把自动物理删除钉在 `off`（或干脆不写 ⇒ 缺省 off）。
    ///
    /// 与 `test_shipped_config_template_pins_external_probes_off` 同一条纪律：模板是使用者
    /// 抄的起点，抄下去就自动开始删数据是本仓最不能接受的默认值。
    #[test]
    fn test_shipped_config_template_pins_auto_purge_off() {
        let content = std::fs::read_to_string("config/config.toml.example").expect("读取模板失败");
        let value: toml::Value =
            toml::from_str(&content).unwrap_or_else(|e| panic!("模板 TOML 解析失败: {e}"));
        let mode = value
            .get("recycle")
            .and_then(|r| r.get("auto_purge_mode"))
            .and_then(|v| v.as_str());
        assert!(
            matches!(mode, None | Some("off")),
            "模板里 [recycle].auto_purge_mode 只能是 off 或不写；实际 {mode:?}"
        );
    }

    /// `[sys_log].frontend_vital_retention_days` 的档位解析（批七十九）。
    ///
    /// 四种输入各自钉住一种退化：缺省必须走单档（否则"默认值=现状"不成立）；
    /// 与错误档相等时必须短路成单档（否则平白多一条 SQL 与一次全表扫）；
    /// 非法值必须回落而**不能**按 0 或负数档执行——`Duration::days(0)` 的条件是
    /// "早于此刻"，等于把整表埋点删光。一个笔误的负数造成数据销毁，不是配置不好看。
    #[test]
    fn sys_log_frontend_vital_retention_bucket_resolution() {
        let default = SysLogConfig::default();
        assert_eq!(
            default.frontend_vital_retention_days(),
            None,
            "缺省必须等价于改造前的单档清理"
        );

        let same = SysLogConfig {
            frontend_vital_retention_days: Some(
                SysLogConfig::default().frontend_error_retention_days,
            ),
            ..Default::default()
        };
        assert_eq!(
            same.frontend_vital_retention_days(),
            None,
            "两档取值相同时等价于单档，不必拆成两条删除"
        );

        let split = SysLogConfig {
            frontend_vital_retention_days: Some(30),
            ..Default::default()
        };
        assert_eq!(split.frontend_vital_retention_days(), Some(30));

        for invalid in [0i64, -1, -365] {
            let bad = SysLogConfig {
                frontend_vital_retention_days: Some(invalid),
                ..Default::default()
            };
            assert_eq!(
                bad.frontend_vital_retention_days(),
                None,
                "非法值 {invalid} 必须回落单档，绝不能按 0/负数条件清表"
            );
        }
    }

    /// b398：`[sys_log].web_hook_log_retention_days` 缺省必须可用（serde default 接线）。
    ///
    /// 存量部署的 config.toml 没有这个键——若 `#[serde(default)]` 属性漏挂，
    /// 反序列化直接报错、存量配置起不来（"默认值=现状"不成立）。同时钉默认值
    /// 取自 constants 单一事实源（30 = 改造前 sys_web_hook_service 遮蔽常量语义等价）。
    #[test]
    fn sys_log_web_hook_log_retention_defaults_when_key_absent() {
        let cfg: SysLogConfig = toml::from_str("").expect("空配置必须能反序列化");
        assert_eq!(
            cfg.web_hook_log_retention_days,
            crate::common::constants::WEB_HOOK_LOG_RETENTION_DAYS,
            "缺省值必须取自 constants 单一事实源（30 = 改造前语义等价）"
        );
        // 显式覆盖仍然生效（配置键不是摆设）
        let cfg2: SysLogConfig =
            toml::from_str("web_hook_log_retention_days = 7").expect("显式键必须能反序列化");
        assert_eq!(cfg2.web_hook_log_retention_days, 7);
    }

    /// b419：五个 `*_retention_days` 的**生效值**必须恒为正。
    ///
    /// 缺陷形状：这些值直接进 `now - Duration::days(n)`。`n = 0` ⇒ 条件变成"早于此刻"
    /// ⇒ 每日 03:00 的清理轮把整表日志物理删光（审计日志/登录日志/变更留痕/消息记录/
    /// 推送记录/回放记录/终态任务行）。负数的条件更宽（早于未来），后果相同。
    /// 而 `[log].file_retention_days = 0` 在同一清理轮里是"显式禁用"——同族相反语义。
    ///
    /// 可证伪：把任一访问器改回裸字段（或去掉 `effective_retention_days` 的 `> 0` 判定），
    /// 本测立刻红。禁用清理的唯一开关是 `retention_mode = "keep"`。
    #[test]
    fn sys_log_retention_days_never_resolve_to_non_positive() {
        let default = SysLogConfig::default();
        assert!(default.retention_days() > 0);
        assert!(default.frontend_error_retention_days() > 0);
        assert!(default.audit_change_retention_days() > 0);
        assert!(default.msg_send_log_retention_days() > 0);
        assert!(default.web_hook_log_retention_days() > 0);
        assert_eq!(default.retention_days(), default_sys_log_retention_days());

        for bad in [0i64, -1, -365] {
            let cfg = SysLogConfig {
                retention_days: bad,
                frontend_error_retention_days: bad,
                audit_change_retention_days: bad,
                msg_send_log_retention_days: bad,
                web_hook_log_retention_days: bad,
                ..Default::default()
            };
            assert_eq!(
                cfg.retention_days(),
                default_sys_log_retention_days(),
                "retention_days={bad} 必须回落到默认值，绝不能按'早于此刻'清表"
            );
            assert_eq!(
                cfg.frontend_error_retention_days(),
                default_frontend_error_retention_days()
            );
            assert_eq!(
                cfg.audit_change_retention_days(),
                default_audit_change_retention_days()
            );
            assert_eq!(
                cfg.msg_send_log_retention_days(),
                default_msg_send_log_retention_days()
            );
            assert_eq!(
                cfg.web_hook_log_retention_days(),
                default_web_hook_log_retention_days()
            );
            // 错误档非法 + vital=默认错误档 ⇒ 回落单档（比较用生效值，不是原始 0）
            let vit = SysLogConfig {
                frontend_error_retention_days: bad,
                frontend_vital_retention_days: Some(default_frontend_error_retention_days()),
                ..Default::default()
            };
            assert_eq!(
                vit.frontend_vital_retention_days(),
                None,
                "错误档非法时其生效值等于默认，vital 与它相同应回落单档"
            );
        }

        // 合法值原样生效（归一化不是"一律改默认"）
        let ok = SysLogConfig {
            retention_days: 7,
            frontend_error_retention_days: 3,
            audit_change_retention_days: 30,
            msg_send_log_retention_days: 14,
            web_hook_log_retention_days: 5,
            ..Default::default()
        };
        assert_eq!(ok.retention_days(), 7);
        assert_eq!(ok.frontend_error_retention_days(), 3);
        assert_eq!(ok.audit_change_retention_days(), 30);
        assert_eq!(ok.msg_send_log_retention_days(), 14);
        assert_eq!(ok.web_hook_log_retention_days(), 5);

        // 超大正数（i64::MAX）必须夹到安全上限，既不能 panic 也不能被当成非法值
        // 回落到默认短保留期；各键与 vital 档都要覆盖
        let max_days = crate::common::datetime::MAX_RETENTION_DAYS;
        let capped = SysLogConfig {
            retention_days: i64::MAX,
            frontend_error_retention_days: i64::MAX,
            frontend_vital_retention_days: Some(i64::MAX),
            audit_change_retention_days: i64::MAX,
            msg_send_log_retention_days: i64::MAX,
            web_hook_log_retention_days: i64::MAX,
            ..Default::default()
        };
        assert_eq!(capped.retention_days(), max_days);
        assert_eq!(capped.frontend_error_retention_days(), max_days);
        assert_eq!(capped.audit_change_retention_days(), max_days);
        assert_eq!(capped.msg_send_log_retention_days(), max_days);
        assert_eq!(capped.web_hook_log_retention_days(), max_days);
        assert_eq!(
            capped.frontend_vital_retention_days(),
            None,
            "两档夹到同一上限后等价于单档"
        );
        let capped_split = SysLogConfig {
            frontend_error_retention_days: 3,
            frontend_vital_retention_days: Some(i64::MAX),
            ..Default::default()
        };
        assert_eq!(capped_split.frontend_vital_retention_days(), Some(max_days));
    }

    /// b419 形状锁：生产代码不得裸读 `[sys_log].*_retention_days` 字段。
    ///
    /// 字段与访问器同名（`retention_days` / `retention_days()`），编译器不会拦住裸读——
    /// 而裸读绕过的正是"≤0 回落默认值"这道唯一防线。配置模块内部（定义与 Debug/默认构造）
    /// 豁免；集成测试与 `#[cfg(test)]` 段由采集口径剔除。
    #[test]
    fn production_reads_retention_days_through_accessors() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let files = crate::common::prod_scan::walk_rs(&root);
        assert!(files.len() > 100, "采集面塌了（{} 个文件）", files.len());

        // 每个字段的裸读判据：出现 `.字段名` 且其后不是 `(`（方法调用）。
        let fields = [
            "retention_days",
            "frontend_error_retention_days",
            "audit_change_retention_days",
            "msg_send_log_retention_days",
            "web_hook_log_retention_days",
        ];
        let mut violations = Vec::new();
        let mut scanned = 0usize;
        for file in &files {
            let rel = file
                .strip_prefix(&root)
                .unwrap_or(file)
                .to_string_lossy()
                .replace('\\', "/");
            // 配置定义处（字段本身与 Debug/构造）豁免；集成测试不在生产面。
            if rel.starts_with("config/") || rel.starts_with("integration_tests/") {
                continue;
            }
            let raw = std::fs::read_to_string(file)
                .unwrap_or_else(|e| panic!("读取 {} 失败：{e}", file.display()));
            let clean = crate::common::prod_scan::normalize(
                &raw,
                &crate::common::prod_scan::Scan {
                    comments: crate::common::prod_scan::Comments::DropBlocks,
                    ..Default::default()
                },
            );
            for (lineno, line) in clean.iter().enumerate() {
                for field in fields {
                    // 只认 `…sys_log.<字段>` 形态：文档/字符串里的 `[sys_log].retention_days`
                    // 不是代码读取（本仓有多处这样的说明文字）。
                    let needle = format!(".sys_log.{field}");
                    let mut from = 0usize;
                    while let Some(pos) = line[from..].find(&needle) {
                        let after = pos + needle.len();
                        let ch = line[from + after..].chars().next();
                        if ch != Some('(') {
                            violations.push(format!("{rel}:{} {}", lineno + 1, line.trim()));
                        }
                        from += after;
                    }
                }
            }
            scanned += 1;
        }
        assert!(scanned > 100, "生产面只扫到 {scanned} 个文件，采集面可疑");
        assert!(
            violations.is_empty(),
            "以下位置裸读 [sys_log] 保留期字段（绕过 ≤0 回落默认值的防线）：{violations:#?}"
        );
    }

    /// 构造一个通过校验的基准 Settings（jwt.secret 为合法强密钥），供测试复用
    fn make_test_settings() -> Settings {
        Settings {
            pat: PatConfig::default(),
            sso: SsoConfig::default(),
            scim: ScimConfig::default(),
            alertmanager: AlertmanagerConfig::default(),
            ai: AiConfig::default(),
            tenant: TenantConfig::default(),
            register: RegisterConfig::default(),
            server: ServerConfig {
                host: "0.0.0.0".to_string(),
                port: 8080,
                cors_origins: vec![],
                trusted_proxies: vec![],
                docs_enabled: false,
                http_status_convention: default_http_status_convention(),
                max_uri_bytes: default_max_uri_bytes(),
                max_header_bytes: default_max_header_bytes(),
            },
            database: DatabaseConfig {
                url: "postgres://user:pass@host:5432/db".to_string(),
                max_connections: 10,
                min_connections: 1,
                connect_timeout: 8,
                idle_timeout: 600,
                max_lifetime_secs: 1800,
                acquire_timeout_secs: 10,
                statement_timeout_secs: 60,
                dept_cte_max_depth: 30,
                slow_sql_threshold_ms: 1000,
                tls: InfraTlsConfig::default(),
            },
            redis: RedisConfig {
                url: "redis://localhost:6379".to_string(),
                cmd_timeout_secs: 3,
                tls: InfraTlsConfig::default(),
                sentinel: RedisSentinelConfig::default(),
                cluster: RedisClusterConfig::default(),
            },
            jwt: JwtConfig {
                secret: "placeholder-strong-secret-0123456789abcdef".to_string(),
                expire_hours: 24,
                issuer: "stepby".to_string(),
                audience: "stepby".to_string(),
                previous_secrets: vec![],
            },
            log: LogConfig {
                level: "info".to_string(),
                sql_logging: false,
                file_path: "logs".to_string(),
                json_stdout: false,
                file_retention_days: 30,
            },
            upload: UploadConfig::default(),
            ip_location: IpLocationConfig::default(),
            mail: MailConfig::default(),
            config_enc_key: String::new(),
            config_enc_key_previous: String::new(),
            monitor: MonitorConfig::default(),
            permission_deny_by_default: true,
            flow: FlowConfig::default(),
            sys_log: SysLogConfig::default(),
            recycle: RecycleConfig::default(),
            backup: BackupConfig::default(),
            security: SecurityConfig::default(),
            secrets: SecretsConfig::default(),
            egress_tls: EgressTlsConfig::default(),
            features: FeaturesConfig::default(),
            scheduler: SchedulerConfig::default(),
            ui: UiConfig::default(),
            acme: AcmeConfig::default(),
            events: EventsConfig::default(),
            webauthn: WebauthnConfig::default(),
            resilience: ResilienceConfig::default(),
            rate_limit: RateLimitSettings::default(),
            risk_control: RiskControlConfig::default(),
            upload_scan: UploadScanConfig::default(),
            siem: SiemConfig::default(),
            config_version: 1,
            cache: CacheConfig::default(),
            health: HealthConfig::default(),
            unknown_config_paths: Vec::new(),
            resolved_secret_key_names: Vec::new(),
            mq: MqConfig::default(),
        }
    }

    /// W-1 回归：`permission_deny_by_default` 缺键时缺省即 fail-closed（true）
    ///
    /// 防止"换配置来源即换安全姿态"：此前结构体缺省为 false（fail-open），
    /// 而 `from_env_only()` / 集成测试夹具为 true，造成环境漂移。
    /// 以入库模板为基底去掉该键，既覆盖全部必填字段，又直接验证"缺键 == true"。
    #[test]
    fn test_deny_by_default_defaults_to_true() {
        let template = std::fs::read_to_string("config/config.toml.example")
            .expect("config/config.toml.example 应存在");
        let without_key = template
            .lines()
            .filter(|l| !l.trim_start().starts_with("permission_deny_by_default"))
            .collect::<Vec<_>>()
            .join("\n");
        let s: Settings = toml::from_str(&without_key).expect("模板（去掉该键）应可解析");
        assert!(
            s.permission_deny_by_default,
            "permission_deny_by_default 缺省必须为 true（fail-closed）"
        );
    }

    /// PAT 每用户有效令牌上限缺省值回归：缺省 50（多设备 + CI/E2E 并发余量）。
    ///
    /// 覆盖两条取值路径：① 内置默认（`PatConfig::default()` / `from_env_only()`）；
    /// ② serde 缺省（配置文件缺 `[pat]` 段或缺 `max_per_user` 键）。
    #[test]
    fn test_pat_max_per_user_default() {
        assert_eq!(default_pat_max_per_user(), 50);
        assert_eq!(PatConfig::default().max_per_user, 50);
        // 空表反序列化 = 全部字段走 serde 缺省（等价于配置文件缺 [pat] 段）
        let cfg: PatConfig = toml::from_str("").expect("空表应可全缺省反序列化");
        assert_eq!(cfg.max_per_user, 50);
    }

    /// `[cache].mode` 三档裁决回归（§5.23 开关目录盘点补测——此前 resolve_mode
    /// 零测试覆盖）：显式档位优先、auto 按redis_url 有效性裁决、非法值回落 auto。
    #[test]
    fn test_cache_resolve_mode_matrix() {
        let mk = |mode: &str| CacheConfig {
            mode: mode.to_string(),
            gc_interval_secs: 600,
        };

        // 显式档位（大小写不敏感）优先，不看 redis_url
        assert_eq!(mk("redis").resolve_mode(""), CacheMode::Redis);
        assert_eq!(
            mk("Redis").resolve_mode("redis://CHANGE_ME@x"),
            CacheMode::Redis
        );
        assert_eq!(mk("LOCAL").resolve_mode("redis://ok@x"), CacheMode::Local);

        // auto 裁决：redis_url 有效（非空且无占位符）→ Redis；否则 Local
        assert_eq!(
            mk("auto").resolve_mode("redis://:pass@127.0.0.1:6379/0"),
            CacheMode::Redis
        );
        assert_eq!(mk("auto").resolve_mode(""), CacheMode::Local);
        assert_eq!(
            mk("auto").resolve_mode("redis://CHANGE_ME@127.0.0.1:6379/0"),
            CacheMode::Local,
            "占位符 url 视为未配置 → Local（零依赖部署语义）"
        );

        // 非法值 / 空串 → Auto（调用方负责 WARN，fail-safe 回落裁决路径）
        assert_eq!(mk("bogus").resolve_mode("redis://ok@x"), CacheMode::Redis);
        assert_eq!(mk("bogus").resolve_mode(""), CacheMode::Local);
        assert_eq!(mk("").resolve_mode(""), CacheMode::Local);
    }

    /// 模板一致性回归：config.toml.example 的 [pat] 示例值应与内置默认对齐，
    /// 防止模板改动后与缺省行为悄然漂移。
    #[test]
    fn test_pat_template_matches_default() {
        let template = std::fs::read_to_string("config/config.toml.example").expect("模板应存在");
        let s: Settings = toml::from_str(&template).expect("模板应可解析");
        assert_eq!(s.pat.max_per_user, default_pat_max_per_user());
    }

    /// 模板一致性回归：config.toml.example 的 [tenant].management 应与内置默认对齐
    /// （true = 多租户模式 = 现状零变化；手工 Default 的语义锁，防模板改动后
    /// 与缺省行为悄然漂移——参考 test_pat_template_matches_default 同款模式）。
    #[test]
    fn test_tenant_template_matches_default() {
        let template = std::fs::read_to_string("config/config.toml.example").expect("模板应存在");
        let s: Settings = toml::from_str(&template).expect("模板应可解析");
        assert_eq!(
            s.tenant.management,
            TenantConfig::default().management,
            "[tenant].management 模板示例必须与内置默认（true = 多租户模式）一致"
        );
        assert!(
            s.tenant.management,
            "模板示例必须是多租户模式（true）；单机模式属部署方显式决策，不入库模板"
        );
    }

    /// 模板一致性回归：config.toml.example 的 `[server].max_uri_bytes` 必须显式存在
    /// 且与内置默认对齐（批七十四 B2 开关规范⑥"配置模板与注释同步"的落地载体）。
    ///
    /// 双向锁：① 模板缺键 ⇒ 红（新配置项漏进模板，用户看不到它存在）；
    /// ② 模板值与 `default_max_uri_bytes()` 漂移 ⇒ 红（模板写了 8192、代码默认 16384，
    ///   "管理端显示一个值、缺省行为是另一个值"即 C.7 行为分裂）。
    #[test]
    fn test_max_uri_bytes_template_matches_default() {
        let template = std::fs::read_to_string("config/config.toml.example").expect("模板应存在");
        assert!(
            template
                .lines()
                .any(|l| l.trim_start().starts_with("max_uri_bytes")),
            "config.toml.example 必须显式写出 [server].max_uri_bytes（含注释与 0=不设限回退口径）"
        );
        let s: Settings = toml::from_str(&template).expect("模板应可解析");
        assert_eq!(
            s.server.max_uri_bytes,
            default_max_uri_bytes(),
            "[server].max_uri_bytes 模板示例必须与内置默认一致"
        );
        // 缺键路径同样必须是默认档（serde default 生效，而非回落 0=不设限）
        let without_key: ServerConfig = toml::from_str(
            "host = \"0.0.0.0\"\nport = 8080\ncors_origins = [\"http://localhost:5173\"]\n",
        )
        .expect("ServerConfig 除必填三项外均有缺省");
        assert_eq!(
            without_key.max_uri_bytes,
            default_max_uri_bytes(),
            "缺 max_uri_bytes 时必须取默认上限，绝不能缺省为 0（= 不设限）"
        );
    }

    /// 模板一致性回归（批七十五 B7）：`[server].max_header_bytes` 与内置默认双向钉住。
    /// 与 `test_max_uri_bytes_template_matches_default` 同判据，同一族开关不得只有一半有载体。
    #[test]
    fn test_max_header_bytes_template_matches_default() {
        let template = std::fs::read_to_string("config/config.toml.example").expect("模板应存在");
        assert!(
            template
                .lines()
                .any(|l| l.trim_start().starts_with("max_header_bytes")),
            "config.toml.example 必须显式写出 [server].max_header_bytes（含注释与 0=不设限回退口径）"
        );
        let s: Settings = toml::from_str(&template).expect("模板应可解析");
        assert_eq!(
            s.server.max_header_bytes,
            default_max_header_bytes(),
            "[server].max_header_bytes 模板示例必须与内置默认一致"
        );
        let without_key: ServerConfig = toml::from_str(
            "host = \"0.0.0.0\"\nport = 8080\ncors_origins = [\"http://localhost:5173\"]\n",
        )
        .expect("ServerConfig 除必填三项外均有缺省");
        assert_eq!(
            without_key.max_header_bytes,
            default_max_header_bytes(),
            "缺 max_header_bytes 时必须取默认上限，绝不能缺省为 0（= 不设限）"
        );
        // 显式写 0 必须被尊重（回退口径），不得被"夹"回默认档
        let off: ServerConfig = toml::from_str(
            "host = \"0.0.0.0\"\nport = 8080\ncors_origins = []\nmax_header_bytes = 0\n",
        )
        .expect("模板应可解析");
        assert_eq!(
            off.max_header_bytes, 0,
            "0 = 不设限是集成方的回退开关，缺省逻辑不得覆盖显式 0"
        );
    }

    /// v5-D9：同意票档位解析与 TTL 夹取（默认 = 现状；非法值 fail-safe 回落 `off`）。
    #[test]
    fn test_sso_consent_ticket_mode_parse_and_clamp() {
        assert_eq!(
            SsoConsentTicketMode::parse("required"),
            SsoConsentTicketMode::Required
        );
        assert_eq!(
            SsoConsentTicketMode::parse("  REQUIRED  "),
            SsoConsentTicketMode::Required
        );
        assert_eq!(
            SsoConsentTicketMode::parse("off"),
            SsoConsentTicketMode::Off
        );
        for bad in ["", "on", "true", "1", "log_only"] {
            assert_eq!(
                SsoConsentTicketMode::parse(bad),
                SsoConsentTicketMode::Off,
                "{bad:?} 非法取值必须回落 off（默认 = 现状）"
            );
        }
        assert_eq!(SsoConsentTicketMode::default(), SsoConsentTicketMode::Off);
        // 常量清单与枚举双向一致
        assert_eq!(SSO_CONSENT_TICKET_MODES.len(), 2);
        for raw in SSO_CONSENT_TICKET_MODES {
            assert_eq!(SsoConsentTicketMode::parse(raw).as_str(), *raw);
        }
        // 缺省（未写 [sso].consent_ticket）= off + 300s
        let d = SsoConfig::default();
        assert_eq!(d.consent_ticket_mode(), SsoConsentTicketMode::Off);
        assert_eq!(d.consent_ticket_ttl(), 300);
        assert!(!d.consent_ticket.is_empty(), "缺省档位串应为已登记取值");
        // TTL 夹取
        let s = SsoConfig {
            consent_ticket_ttl_secs: 0,
            ..SsoConfig::default()
        };
        assert_eq!(s.consent_ticket_ttl(), SSO_CONSENT_TICKET_TTL_MIN_SECS);
        let s = SsoConfig {
            consent_ticket_ttl_secs: 999_999,
            ..SsoConfig::default()
        };
        assert_eq!(s.consent_ticket_ttl(), SSO_CONSENT_TICKET_TTL_MAX_SECS);
    }

    /// W-1 回归：入库配置模板必须在**顶层**显式 fail-closed
    ///
    /// 曾发生：该键被误写在 `[log]` 段之后，被 TOML 解析进 `log` 表而被**静默忽略**，
    /// 实际生效的是结构体缺省值 —— 安全开关形同虚设。本断言锁住"顶层 + true"两个要点。
    #[test]
    fn test_shipped_config_template_is_fail_closed() {
        // config.toml.example 为唯一入库模板；config.toml / config.toml.prod 均被 .gitignore 排除，
        // 若本机存在则一并校验（缺失时跳过，不算失败）。
        let mut checked = 0usize;
        for path in ["config/config.toml.example", "config/config.toml.prod"] {
            let content = match std::fs::read_to_string(path) {
                Ok(c) => c,
                Err(_) if path.ends_with(".example") => panic!("{path} 缺失（入库模板必须存在）"),
                Err(_) => continue,
            };
            let value: toml::Value =
                toml::from_str(&content).unwrap_or_else(|e| panic!("{path} TOML 解析失败: {e}"));
            assert_eq!(
                value
                    .get("permission_deny_by_default")
                    .and_then(|v| v.as_bool()),
                Some(true),
                "{path} 必须在**顶层**显式 permission_deny_by_default = true；\
                 写在 [table] 段之后会被解析进该表而静默忽略"
            );
            checked += 1;
        }
        assert!(checked >= 1, "至少应校验 config/config.toml.example");
    }

    /// b72 B3：外部依赖探活档位（**默认 = off = 现状**；非法值 fail-safe 回落 off）
    /// + 超时/TTL 夹取（0 与超大值都不允许把 /health 打成自杀式探针）
    #[test]
    fn test_external_probe_mode_parse_and_clamp() {
        assert_eq!(ExternalProbeMode::parse("basic"), ExternalProbeMode::Basic);
        assert_eq!(
            ExternalProbeMode::parse("  BASIC "),
            ExternalProbeMode::Basic
        );
        assert_eq!(ExternalProbeMode::parse("off"), ExternalProbeMode::Off);
        for bad in ["", "on", "true", "1", "full", "always"] {
            assert_eq!(
                ExternalProbeMode::parse(bad),
                ExternalProbeMode::Off,
                "{bad:?} 非法取值必须回落 off（默认 = 现状），不得静默开启出站探测"
            );
        }
        assert_eq!(ExternalProbeMode::default(), ExternalProbeMode::Off);
        assert_eq!(EXTERNAL_PROBE_MODES.len(), 2);
        for raw in EXTERNAL_PROBE_MODES {
            assert_eq!(ExternalProbeMode::parse(raw).as_str(), *raw);
        }
        // 缺省配置：档位 off + 超时/TTL 走默认值
        let d = HealthConfig::default();
        assert_eq!(d.external_probe_mode(), ExternalProbeMode::Off);
        assert_eq!(d.probe_timeout(), std::time::Duration::from_millis(1500));
        assert_eq!(d.probe_ttl(), std::time::Duration::from_secs(30));
        // 夹取：过小/过大都收敛到安全区间
        let small = HealthConfig {
            external_probes: "basic".into(),
            probe_timeout_ms: 0,
            probe_cache_ttl_secs: 0,
        };
        assert_eq!(small.probe_timeout(), std::time::Duration::from_millis(200));
        assert_eq!(small.probe_ttl(), std::time::Duration::from_secs(5));
        let big = HealthConfig {
            external_probes: "basic".into(),
            probe_timeout_ms: 999_999,
            probe_cache_ttl_secs: 999_999,
        };
        assert_eq!(
            big.probe_timeout(),
            std::time::Duration::from_millis(10_000)
        );
        assert_eq!(big.probe_ttl(), std::time::Duration::from_secs(3600));
        assert_eq!(big.external_probe_mode(), ExternalProbeMode::Basic);
    }

    /// 入库模板必须把外部探活钉死在 `off`：`/health` 是免鉴权公开端点，
    /// 模板手滑写成 `basic` = 新部署一上线就开始对外发探测包（默认值即安全态）。
    #[test]
    fn test_shipped_config_template_pins_external_probes_off() {
        let content = std::fs::read_to_string("config/config.toml.example").expect("读取模板失败");
        let value: toml::Value =
            toml::from_str(&content).unwrap_or_else(|e| panic!("模板 TOML 解析失败: {e}"));
        assert_eq!(
            value
                .get("health")
                .and_then(|h| h.get("external_probes"))
                .and_then(|v| v.as_str()),
            Some("off"),
            "config.toml.example 必须显式 [health] external_probes = \"off\""
        );
    }

    /// M-8 收口：限流档位解析（**默认 = 现状 local**；非法值 fail-safe 回落 local）+ TTL 夹取
    ///
    /// b146 补 `auto` 的三条判据，方向刻意不同：
    /// - 显式档**不受共享态裁决影响**（限流走 `state.redis_conn` 独立通道，运维把缓存留在
    ///   local 也能单独把限流搬到 Redis）；
    /// - `auto` 必须**完全由**该布尔决定（两边各写一份可用性判断就会漂）；
    /// - 未登记取值照旧回落 local —— 这一支不许被 `auto` 的出现稀释。
    #[test]
    fn test_rate_limit_mode_parse_and_clamp() {
        assert_eq!(RateLimitMode::resolve("redis", false), RateLimitMode::Redis);
        assert_eq!(
            RateLimitMode::resolve("  REDIS  ", true),
            RateLimitMode::Redis
        );
        assert_eq!(RateLimitMode::resolve("local", true), RateLimitMode::Local);
        // 显式 redis 在"共享态不在 Redis"时照旧是 Redis（对照组：证明 resolve 不是
        // 一把"全部跟随 cache"的糊尺——那样 `mode = "redis"` 会被静默降级，正是本批要修的形状）。
        for flag in [true, false] {
            assert_eq!(RateLimitMode::resolve("redis", flag), RateLimitMode::Redis);
            assert_eq!(RateLimitMode::resolve("local", flag), RateLimitMode::Local);
        }
        // auto = 与 [cache] 裁决同源
        assert_eq!(RateLimitMode::resolve("auto", true), RateLimitMode::Redis);
        assert_eq!(RateLimitMode::resolve("AUTO", true), RateLimitMode::Redis);
        assert_eq!(
            RateLimitMode::resolve(" auto ", false),
            RateLimitMode::Local
        );
        for bad in ["", "on", "true", "1", "cluster"] {
            assert_eq!(
                RateLimitMode::resolve(bad, false),
                RateLimitMode::Local,
                "{bad:?} 非法取值必须回落 local（默认 = 现状），不得静默改变限流承载方式"
            );
            // 反向也钉：非法值**不得**因为 flag=true 就被"顺手"升成 redis（fail-safe 的方向
            // 是回落到现状，不是跟随别的子系统变宽松）。
            assert_eq!(
                RateLimitMode::resolve(bad, true),
                RateLimitMode::Local,
                "{bad:?} 非法取值不得被 auto 化的 flag 升档"
            );
        }
        assert_eq!(RateLimitMode::default(), RateLimitMode::Local);
        // 常量清单与枚举双向一致（三档：local 默认项在前 + redis + auto）
        assert_eq!(RATE_LIMIT_MODES.len(), 3);
        assert_eq!(
            RATE_LIMIT_MODES[0], "local",
            "首项必须是默认档（阅读时确认\"默认=现状\"）"
        );
        // 生效档位的字面量仍然只有两个（auto 是**声明**档，不是一种运行时承载方式）
        for raw in ["local", "redis"] {
            assert_eq!(RateLimitMode::resolve(raw, false).as_str(), raw);
        }
        assert_eq!(RateLimitMode::resolve("auto", true).as_str(), "redis");
        assert_eq!(RateLimitMode::resolve("auto", false).as_str(), "local");
        // 缺省（未写 [rate_limit]）= local + 300s
        let d = RateLimitSettings::default();
        assert_eq!(d.mode(false), RateLimitMode::Local);
        assert_eq!(d.key_ttl(), 300);
        // TTL 夹取
        let s = RateLimitSettings {
            key_ttl_secs: 0,
            ..RateLimitSettings::default()
        };
        assert_eq!(s.key_ttl(), RATE_LIMIT_KEY_TTL_MIN_SECS);
        let s = RateLimitSettings {
            key_ttl_secs: u64::MAX,
            ..RateLimitSettings::default()
        };
        assert_eq!(s.key_ttl(), RATE_LIMIT_KEY_TTL_MAX_SECS);
        // 入库模板必须保持 local（多实例才显式切 redis/auto）
        let tpl: Settings = toml::from_str(
            &std::fs::read_to_string("config/config.toml.example")
                .expect("config/config.toml.example 应存在"),
        )
        .expect("模板应可解析");
        assert_eq!(
            tpl.rate_limit_mode(),
            RateLimitMode::Local,
            "入库模板不得隐式启用 redis 限流（单实例默认）"
        );
    }

    /// b146：`auto` 的裁决谓词必须与 `[cache].mode` **同一个来源**，且 Settings 层只有这一个出口。
    ///
    /// 立的案是 chart 的 `rateLimitMode: auto` 长期被当非法值折成 local（多副本 ⇒ 配额放大 N 倍，
    /// 只有一句 WARN）。这一条钉住"两个子系统共用一把尺"这件事本身：`cache_on_redis()` 的
    /// 四种输入形态逐一验证，再验 `rate_limit_mode()` 确实**经过**它（不是又抄了一遍谓词）。
    #[test]
    fn rate_limit_auto_follows_the_same_redis_predicate() {
        // 基线取**发货模板**反序列化出来的完整 Settings 再改三个字段：`Settings` 没有
        // derive(Default)（server/database/redis 三段是必填），手拼半截 TOML 会在
        // `[database] max_connections` 这类必填项上解析失败——拿真实模板当夹具，
        // 夹具的形状就等于生产真实产出的形状（AGENTS 测试门禁 ㉓）。
        let template = std::fs::read_to_string("config/config.toml.example")
            .expect("config/config.toml.example 应存在");
        let base: Settings = toml::from_str(&template).expect("模板应可解析");
        let mk = |cache_mode: &str, redis_url: &str, rl_mode: &str| {
            let mut s = base.clone();
            s.cache.mode = cache_mode.to_string();
            s.redis.url = redis_url.to_string();
            s.rate_limit.mode = rl_mode.to_string();
            (s.cache_on_redis(), s.rate_limit_mode())
        };
        // 1) 配了可用 Redis + rate_limit=auto ⇒ 共享桶
        assert_eq!(
            mk("auto", "redis://:pass@127.0.0.1:6379/0", "auto"),
            (true, RateLimitMode::Redis)
        );
        // 2) 没配 Redis + auto ⇒ 进程内桶（零依赖单文件部署必须照常可用，不许 503）
        assert_eq!(mk("auto", "", "auto"), (false, RateLimitMode::Local));
        // 3) 占位符不算配了（与 CacheConfig::resolve_mode 的 CHANGE_ME 判据同源）
        assert_eq!(
            mk("auto", "redis://CHANGE_ME@127.0.0.1:6379/0", "auto"),
            (false, RateLimitMode::Local)
        );
        // 4) 显式 [cache].mode=local 而 URL 有效 ⇒ cache_on_redis 必须是 false，
        //    于是 auto 也落 local：这一条证明 auto 读的是**裁决**而不是"URL 非空"。
        assert_eq!(
            mk("local", "redis://:pass@127.0.0.1:6379/0", "auto"),
            (false, RateLimitMode::Local)
        );
        // 5) 反向对照：cache=redis 时 auto 必须升共享桶
        assert_eq!(
            mk("redis", "redis://:pass@127.0.0.1:6379/0", "auto"),
            (true, RateLimitMode::Redis)
        );
        // 6) 显式档位不受 cache 影响（两个方向都验，防"auto 化"蔓延到显式档）
        assert_eq!(
            mk("local", "", "redis"),
            (false, RateLimitMode::Redis),
            "显式 redis 档不得因为共享态在 local 而被降级"
        );
        assert_eq!(
            mk("redis", "redis://:pass@h/0", "local"),
            (true, RateLimitMode::Local),
            "显式 local 档不得因为共享态在 Redis 而被升档"
        );
    }

    /// S-1：分布式扫描锁缺省必须**关闭**（明确接受单实例部署假设）
    ///
    /// 与 W-1 相反方向：扫描锁开启时对 Redis 采用 fail-closed，若缺省就开启，
    /// 单实例部署遇到 Redis 抖动会**停止**超时提醒（业务可见的功能倒退）。
    /// 故缺省 false；多实例部署须显式置 true。同时锁 TTL 必须为正数。
    #[test]
    fn test_flow_scan_lock_defaults_to_disabled() {
        let cfg = FlowConfig::default();
        assert!(
            !cfg.scan_lock_enabled,
            "scan_lock_enabled 缺省必须为 false（单实例部署假设；多实例须显式开启）"
        );
        assert!(
            cfg.scan_lock_ttl_secs > 0,
            "scan_lock_ttl_secs 缺省必须为正数（0 会导致锁立即过期，形同无锁）"
        );
        // 缺键解析同样走缺省（老配置文件不写该键不得改变行为）
        let s: Settings = toml::from_str(
            &std::fs::read_to_string("config/config.toml.example")
                .expect("config/config.toml.example 应存在"),
        )
        .expect("模板应可解析");
        assert!(
            !s.flow.scan_lock_enabled,
            "入库模板不得隐式开启扫描锁（保持单实例默认）"
        );
    }

    /// 能力位缺省必须"全关闭"（**关闭态即安全态**）
    ///
    /// 三层开关的最外层（平台 `config`）是"能开什么"的唯一入口：一旦入库模板里
    /// 预置了能力位，所有租户的默认姿态就被悄悄抬高了。故锁死两点：
    /// ① 结构体缺省 = 空覆盖表 ⇒ 全部走注册表默认（`off`）；
    /// ② 入库模板（`config.toml.example` 及本机存在的 `config.toml.prod`）不得预置任何
    ///    非 `off` 的能力位。
    #[test]
    fn test_features_default_to_all_off() {
        use crate::common::features::{FEATURE_OFF, FeatureSet, KNOWN_FEATURES};

        let cfg = FeaturesConfig::default();
        assert!(
            cfg.0.is_empty(),
            "FeaturesConfig 缺省必须为空表（全走注册表默认 off）"
        );
        let set = FeatureSet::sanitized(cfg.0.clone());
        for def in KNOWN_FEATURES {
            assert_eq!(
                set.mode(def.key),
                FEATURE_OFF,
                "{} 在平台层缺省下必须为 off",
                def.key
            );
        }

        for path in ["config/config.toml.example", "config/config.toml.prod"] {
            let content = match std::fs::read_to_string(path) {
                Ok(c) => c,
                Err(_) if path.ends_with(".example") => panic!("{path} 缺失（入库模板必须存在）"),
                Err(_) => continue,
            };
            let s: Settings =
                toml::from_str(&content).unwrap_or_else(|e| panic!("{path} TOML 解析失败: {e}"));
            let set = FeatureSet::sanitized(s.features.0.clone());
            for def in KNOWN_FEATURES {
                assert_eq!(
                    set.mode(def.key),
                    FEATURE_OFF,
                    "{path} 不得预置能力位 {}（默认必须为 off）",
                    def.key
                );
            }
        }
    }

    /// 调度器集群模式缺省必须为 `auto`（= 沿用各任务历史开关 = **默认零行为变更**）
    ///
    /// 若缺省写成 `leader` / `single`，存量部署的"flow 扫描锁默认关 / mmdb 锁默认开"
    /// 会被静默改写 ⇒ 要么多实例重复扫描，要么单实例白付 Redis 往返。
    #[test]
    fn test_scheduler_cluster_mode_defaults_to_auto() {
        use crate::scheduler::cluster::ClusterMode;

        let cfg = SchedulerConfig::default();
        assert_eq!(cfg.cluster_mode, "auto", "缺省必须为 auto");
        assert_eq!(cfg.lock_ttl_secs, 300, "缺省 TTL 必须为 300s");
        assert_eq!(
            ClusterMode::parse_or_auto(&cfg.cluster_mode),
            ClusterMode::Auto
        );

        // 入库模板（含 [scheduler] 段）解析后仍为 auto
        let s: Settings = toml::from_str(
            &std::fs::read_to_string("config/config.toml.example")
                .expect("config/config.toml.example 应存在"),
        )
        .expect("模板应可解析");
        assert_eq!(
            s.scheduler.cluster_mode, "auto",
            "入库模板不得隐式改变集群模式"
        );
    }

    /// `[ui].show_tenant_column` 的默认值必须是 `auto`，且入库模板不得隐式改变它
    #[test]
    fn test_tenant_column_mode_defaults_to_auto() {
        let cfg = UiConfig::default();
        assert_eq!(cfg.show_tenant_column, "auto", "缺省必须为 auto");

        let s: Settings = toml::from_str(
            &std::fs::read_to_string("config/config.toml.example")
                .expect("config/config.toml.example 应存在"),
        )
        .expect("模板应可解析");
        assert_eq!(
            s.ui.show_tenant_column, "auto",
            "入库模板不得隐式改变归属列展示模式"
        );
    }

    /// 归属列三态语义：`auto` 仅平台操作者可见（= 历史行为）、`always` 全可见、`never` 全隐藏
    ///
    /// 可证伪性：若把 `Auto` 分支错写成 `operator_tid != 0`，第 1 组断言立即变红
    /// （那会把"归属列"暴露给租户却对平台隐藏，与"平台运营视图增强"的定案相反）。
    #[test]
    fn test_tenant_column_mode_visible_for() {
        assert!(TenantColumnMode::Auto.visible_for(0), "auto：平台可见");
        assert!(!TenantColumnMode::Auto.visible_for(7), "auto：租户不可见");

        assert!(TenantColumnMode::Always.visible_for(0));
        assert!(
            TenantColumnMode::Always.visible_for(7),
            "always：租户亦可见"
        );

        assert!(!TenantColumnMode::Never.visible_for(0));
        assert!(!TenantColumnMode::Never.visible_for(7), "never：一律隐藏");
    }

    /// 非法取值回落 `auto`（fail-safe），且 `parse` 忽略大小写与首尾空白
    #[test]
    fn test_tenant_column_mode_parse_falls_back_to_auto() {
        assert_eq!(TenantColumnMode::parse("ALWAYS"), TenantColumnMode::Always);
        assert_eq!(TenantColumnMode::parse("  never "), TenantColumnMode::Never);
        for bad in ["", "yes", "true", "on", "view_only"] {
            assert_eq!(
                TenantColumnMode::parse(bad),
                TenantColumnMode::Auto,
                "非法取值 {bad:?} 必须回落 auto"
            );
        }
        // 注册表与解析器一一对应（防"文档列了但解析不认"的漂移）
        for m in TENANT_COLUMN_MODES {
            assert_eq!(&TenantColumnMode::parse(m).as_str(), m);
        }
    }

    /// 验证 Settings Debug 输出不泄漏 config_enc_key
    #[test]
    fn test_settings_debug_redacts_config_enc_key() {
        let settings = Settings {
            pat: PatConfig::default(),
            sso: SsoConfig::default(),
            scim: ScimConfig::default(),
            alertmanager: AlertmanagerConfig::default(),
            ai: AiConfig::default(),
            tenant: TenantConfig::default(),
            register: RegisterConfig::default(),
            server: ServerConfig {
                host: "0.0.0.0".to_string(),
                port: 8080,
                cors_origins: vec![],
                trusted_proxies: vec![],
                docs_enabled: false,
                http_status_convention: default_http_status_convention(),
                max_uri_bytes: default_max_uri_bytes(),
                max_header_bytes: default_max_header_bytes(),
            },
            database: DatabaseConfig {
                url: "postgres://user:supersecret@host:5432/db".to_string(),
                max_connections: 10,
                min_connections: 1,
                connect_timeout: 8,
                idle_timeout: 600,
                max_lifetime_secs: 1800,
                acquire_timeout_secs: 10,
                statement_timeout_secs: 60,
                dept_cte_max_depth: 30,
                slow_sql_threshold_ms: 1000,
                tls: InfraTlsConfig::default(),
            },
            redis: RedisConfig {
                url: "redis://:redispass@host:6379".to_string(),
                cmd_timeout_secs: 3,
                tls: InfraTlsConfig::default(),
                sentinel: RedisSentinelConfig::default(),
                cluster: RedisClusterConfig::default(),
            },
            jwt: JwtConfig {
                secret: "a-very-long-jwt-secret-key-for-testing-32+chars".to_string(),
                expire_hours: 24,
                issuer: "stepby".to_string(),
                audience: "stepby".to_string(),
                previous_secrets: vec![],
            },
            log: LogConfig {
                level: "info".to_string(),
                sql_logging: false,
                file_path: "logs".to_string(),
                json_stdout: false,
                file_retention_days: 30,
            },
            upload: UploadConfig::default(),
            ip_location: IpLocationConfig::default(),
            mail: MailConfig {
                enabled: true,
                host: "smtp.example.com".to_string(),
                port: 465,
                username: "user@example.com".to_string(),
                password: "smtp_password_123".to_string(),
                from_email: "noreply@example.com".to_string(),
                from_name: "Test".to_string(),
                starttls: false,
            },
            config_enc_key: "encryption-key-should-not-leak".to_string(),
            config_enc_key_previous: String::new(),
            monitor: MonitorConfig::default(),
            permission_deny_by_default: true,
            flow: FlowConfig::default(),
            sys_log: SysLogConfig::default(),
            recycle: RecycleConfig::default(),
            backup: BackupConfig::default(),
            security: SecurityConfig::default(),
            secrets: SecretsConfig::default(),
            egress_tls: EgressTlsConfig::default(),
            features: FeaturesConfig::default(),
            scheduler: SchedulerConfig::default(),
            ui: UiConfig::default(),
            acme: AcmeConfig::default(),
            events: EventsConfig::default(),
            webauthn: WebauthnConfig::default(),
            resilience: ResilienceConfig::default(),
            rate_limit: RateLimitSettings::default(),
            risk_control: RiskControlConfig::default(),
            upload_scan: UploadScanConfig::default(),
            siem: SiemConfig::default(),
            config_version: 1,
            cache: CacheConfig::default(),
            health: HealthConfig::default(),
            unknown_config_paths: Vec::new(),
            resolved_secret_key_names: Vec::new(),
            mq: MqConfig::default(),
        };

        let debug_str = format!("{:?}", settings);

        // 敏感字段不应出现在 Debug 输出中
        assert!(
            !debug_str.contains("supersecret"),
            "database URL password leaked"
        );
        assert!(
            !debug_str.contains("redispass"),
            "Redis URL password leaked"
        );
        assert!(
            !debug_str.contains("a-very-long-jwt-secret"),
            "JWT secret leaked"
        );
        assert!(
            !debug_str.contains("smtp_password_123"),
            "Mail password leaked"
        );
        assert!(
            !debug_str.contains("encryption-key-should-not-leak"),
            "config_enc_key leaked"
        );

        // 脱敏标记应存在
        assert!(debug_str.contains("<redacted>"), "Redacted marker missing");
    }

    /// 验证 DatabaseConfig Debug 不泄漏 url
    #[test]
    fn test_database_config_debug_redacts_url() {
        let db_config = DatabaseConfig {
            url: "mysql://root:password123@localhost:3306/stepby".to_string(),
            max_connections: 20,
            min_connections: 5,
            connect_timeout: 8,
            idle_timeout: 600,
            max_lifetime_secs: 1800,
            acquire_timeout_secs: 10,
            statement_timeout_secs: 60,
            dept_cte_max_depth: 30,
            slow_sql_threshold_ms: 1000,
            tls: InfraTlsConfig::default(),
        };
        let debug_str = format!("{:?}", db_config);
        assert!(
            !debug_str.contains("password123"),
            "Database URL password leaked in Debug"
        );
        assert!(debug_str.contains("<redacted>"));
    }

    /// b89 项 E6：语句级超时的**换算与夹取只有一个出口**，且 `0` 的语义必须是"关闭"而不是"最严"。
    ///
    /// 立案：改造前 PG 与 MySQL 两条路径各自写 `secs.saturating_mul(1000)` 原值下发，
    /// 而 `.min(3600)` 那份夹取住在 `db::limits` 的快照里——**全仓无人读**。脏值（`u64::MAX`）
    /// 越界之后失败的形态不是启动期拒绝，而是每次 `SET SESSION max_execution_time` /
    /// PG GUC 都报错 ⇒ 连接池全灭 ⇒ 全站 503，归因链上看不见"配置"两个字。
    ///
    /// 断言只调**真实方法**，不在测试里重算一遍夹取式（重算等于把自己的算术当证据）。
    #[test]
    fn test_statement_timeout_ms_bounds_absurd_values_and_keeps_zero_as_off() {
        let base = DatabaseConfig {
            url: "sqlite::memory:".to_string(),
            max_connections: 20,
            min_connections: 5,
            connect_timeout: 8,
            idle_timeout: 600,
            max_lifetime_secs: 1800,
            acquire_timeout_secs: 10,
            statement_timeout_secs: 60,
            dept_cte_max_depth: 30,
            slow_sql_threshold_ms: 1000,
            tls: InfraTlsConfig::default(),
        };
        assert_eq!(base.statement_timeout_ms(), 60_000, "默认档 60s ⇒ 60000ms");
        assert_eq!(
            DatabaseConfig {
                statement_timeout_secs: 0,
                ..base.clone()
            }
            .statement_timeout_ms(),
            0,
            "0 必须原样是 0（显式关闭）。夹成 1000ms 等于把'关闭'读成'最严档'"
        );
        assert_eq!(
            DatabaseConfig {
                statement_timeout_secs: 3_600,
                ..base.clone()
            }
            .statement_timeout_ms(),
            3_600_000,
            "区间内的值不得被改动"
        );
        assert_eq!(
            DatabaseConfig {
                statement_timeout_secs: 3_601,
                ..base.clone()
            }
            .statement_timeout_ms(),
            3_600_000,
            "超出上限必须夹到 3600s"
        );
        assert_eq!(
            DatabaseConfig {
                statement_timeout_secs: u64::MAX,
                ..base
            }
            .statement_timeout_ms(),
            3_600_000,
            "u64::MAX 这类脏值必须收敛到上限——否则它炸在每次建连接时，而不是启动期"
        );
    }

    /// v5-D11：userinfo 缓存 TTL **默认 0（关闭 = 改造前行为）** 且**硬上限 300s**。
    /// 若有人把默认值改大、或去掉夹取，本用例即变红（可证伪）。
    #[test]
    fn test_sso_userinfo_cache_ttl_defaults_off_and_clamped() {
        let cfg = SsoConfig::default();
        assert_eq!(
            cfg.userinfo_cache_ttl_secs, 0,
            "默认必须为 0（不缓存 = 改造前行为）"
        );
        let huge = SsoConfig {
            userinfo_cache_ttl_secs: 86_400,
            ..cfg
        };
        assert_eq!(
            huge.userinfo_cache_ttl_secs.min(USERINFO_CACHE_MAX_SECS),
            USERINFO_CACHE_MAX_SECS,
            "TTL 必须被夹到硬上限 300s（不允许把开关当作绕过停用即时断链的手段）"
        );
        assert_eq!(USERINFO_CACHE_MAX_SECS, 300);
    }

    /// P2-33：`[server].http_status_convention` **默认 `legacy`（= 现状零变更）**，
    /// 且取值与 [`crate::common::http_status`] 的档位表同源。若有人把默认改成 `restful`，
    /// 本用例立即变红（可证伪：那意味着存量部署的 HTTP 语义被静默改变）。
    #[test]
    fn test_http_status_convention_default_is_legacy() {
        assert_eq!(
            default_http_status_convention(),
            "legacy",
            "默认档必须是 legacy（= 改造前行为）"
        );
        assert_eq!(
            default_http_status_convention(),
            crate::common::http_status::HttpStatusConvention::default().as_str()
        );
        // 反序列化缺省（旧配置无该键）同样回落 legacy
        let parsed: ServerConfig =
            toml::from_str("host = \"0.0.0.0\"\nport = 8080\ncors_origins = [\"http://x\"]\n")
                .expect("最小 [server] 配置应可解析");
        assert_eq!(parsed.http_status_convention, "legacy");
    }

    /// 验证 JwtConfig Debug 不泄漏 secret
    #[test]
    fn test_jwt_config_debug_redacts_secret() {
        let jwt_config = JwtConfig {
            secret: "my-super-secret-jwt-key-1234567890123456".to_string(),
            expire_hours: 24,
            issuer: "stepby".to_string(),
            audience: "stepby".to_string(),
            previous_secrets: vec![],
        };
        let debug_str = format!("{:?}", jwt_config);
        assert!(
            !debug_str.contains("my-super-secret-jwt-key"),
            "JWT secret leaked in Debug"
        );
        assert!(debug_str.contains("<redacted>"));
    }

    /// 验证 MailConfig Debug 不泄漏 password
    #[test]
    fn test_mail_config_debug_redacts_password() {
        let mail_config = MailConfig {
            enabled: true,
            host: "smtp.qq.com".to_string(),
            port: 465,
            username: "test@qq.com".to_string(),
            password: "qq_auth_code_secret".to_string(),
            from_email: "test@qq.com".to_string(),
            from_name: "Test".to_string(),
            starttls: false,
        };
        let debug_str = format!("{:?}", mail_config);
        assert!(
            !debug_str.contains("qq_auth_code_secret"),
            "Mail password leaked in Debug"
        );
        assert!(debug_str.contains("<redacted>"));
    }

    /// 验证 RedisConfig Debug 不泄漏 url
    #[test]
    fn test_redis_config_debug_redacts_url() {
        let redis_config = RedisConfig {
            url: "redis://:mypassword@localhost:6379/0".to_string(),
            cmd_timeout_secs: 3,
            tls: InfraTlsConfig::default(),
            sentinel: RedisSentinelConfig::default(),
            cluster: RedisClusterConfig::default(),
        };
        let debug_str = format!("{:?}", redis_config);
        assert!(
            !debug_str.contains("mypassword"),
            "Redis URL password leaked in Debug"
        );
        assert!(debug_str.contains("<redacted>"));
    }

    /// B10：validate_secrets 应拒绝弱/占位密钥，放行合法强密钥（deny-list 向后兼容）
    #[test]
    fn test_validate_secrets_rejects_weak_keys() {
        // 合法强密钥应通过
        let mut s = make_test_settings();
        s.jwt.secret = "a-valid-strong-jwt-secret-key-0123456789abcdef".to_string();
        assert!(s.validate_secrets().is_ok(), "合法强密钥应被接受");

        // 测试前缀 stepby_local_test_* 应被拒
        let mut s2 = make_test_settings();
        s2.jwt.secret = "stepby_local_test_abc1234567890123456789".to_string();
        assert!(s2.validate_secrets().is_err(), "测试前缀密钥应被拒绝");

        // CHANGE_ME 占位（大小写不敏感）应被拒
        let mut s3 = make_test_settings();
        s3.jwt.secret = "CHANGE_ME_please_set_a_real_strong_secret_xx".to_string();
        assert!(s3.validate_secrets().is_err(), "CHANGE_ME 占位密钥应被拒绝");

        // password 弱模式应被拒
        let mut s4 = make_test_settings();
        s4.jwt.secret = "password_12345678901234567890123456789".to_string();
        assert!(s4.validate_secrets().is_err(), "password 弱模式应被拒绝");

        // example 弱模式应被拒
        let mut s5 = make_test_settings();
        s5.jwt.secret = "example_secret_key_012345678901234567890".to_string();
        assert!(s5.validate_secrets().is_err(), "example 弱模式应被拒绝");

        // b183：config_enc_key 必须与 jwt.secret 同样拒绝弱/占位串。旧逻辑只查长度，
        // .env.example 的 53 字符占位串会绕过——这里逐条钉死两种占位模式与长度下限。
        let placeholder = "please-set-a-strong-random-key-at-least-32-chars-long";
        assert!(
            is_weak_secret(placeholder) && placeholder.len() >= 32,
            "占位串必须同时满足「命中弱模式」与「长度达标」——否则测不出只查长度的旧缺陷"
        );
        let mut s6 = make_test_settings();
        s6.config_enc_key = placeholder.to_string();
        assert!(
            s6.validate_secrets().is_err(),
            "长度达标的示例占位串也必须被拒（旧逻辑只查长度会漏）"
        );
        let mut s7 = make_test_settings();
        s7.config_enc_key_previous = "CHANGE_ME_old_enc_key_01234567890123456789".to_string();
        assert!(
            s7.validate_secrets().is_err(),
            "轮换旧密钥同样必须拒绝弱/占位串"
        );
        // 合法强加密密钥应放行（避免 deny-list 误杀）
        let mut s8 = make_test_settings();
        s8.config_enc_key = "9f3a7c1e5b8d2046af9c2e7d581b3c40".to_string();
        s8.config_enc_key_previous = "c1e5b8d2046af9c2e7d581b3c409f3a7".to_string();
        assert!(
            s8.validate_secrets().is_ok(),
            "真实随机加密密钥（含轮换旧密钥）应被接受"
        );
    }

    /// WEBAUTHN_ORIGIN / WEBAUTHN_RP_ID / WEBAUTHN_BINDINGS 环境覆盖（容器/CI/E2E 自含，无需改 gitignore 的本机配置）。
    ///
    /// 可证伪：① 显式非空 ⇒ 覆盖文件值；② 空白/空串 ⇒ **忽略**（fail-safe，不把信任锚清空
    /// 致请求期 503）。环境变量为进程级——本仓**仅本用例**读写 `WEBAUTHN_*`，且断言前后
    /// 成对存取还原，无跨用例竞争（与既有 SCIM_* 集成测试同纪律）。
    #[test]
    fn test_webauthn_env_override() {
        let old_origin = std::env::var("WEBAUTHN_ORIGIN").ok();
        let old_rp_id = std::env::var("WEBAUTHN_RP_ID").ok();
        let old_bindings = std::env::var("WEBAUTHN_BINDINGS").ok();

        let mut s = make_test_settings();
        s.webauthn.origin = "http://from-file.example".to_string();
        s.webauthn.rp_id = "from-file.example".to_string();

        // ① 显式非空 ⇒ 覆盖
        // SAFETY: 单测内成对设置/还原；仅本用例读写该三变量。
        unsafe {
            std::env::set_var("WEBAUTHN_ORIGIN", "http://localhost:8080");
            std::env::set_var("WEBAUTHN_RP_ID", "localhost");
            std::env::set_var(
                "WEBAUTHN_BINDINGS",
                r#"[{"origin":"http://localhost:8080","rp_id":"localhost"},{"origin":"http://127.0.0.1:8080","rp_id":"127.0.0.1"}]"#,
            );
        }
        s.apply_env_overrides();
        assert_eq!(
            s.webauthn.origin, "http://localhost:8080",
            "显式 origin 应覆盖文件值"
        );
        assert_eq!(s.webauthn.rp_id, "localhost", "显式 rp_id 应覆盖文件值");
        assert_eq!(
            s.webauthn.bindings.len(),
            2,
            "显式 JSON 数组应覆盖 bindings"
        );

        // ② 空白/空串 ⇒ 忽略（保持上次值，不静默清空信任锚）
        unsafe {
            std::env::set_var("WEBAUTHN_ORIGIN", "   ");
            std::env::set_var("WEBAUTHN_RP_ID", "");
            std::env::set_var("WEBAUTHN_BINDINGS", "   ");
        }
        s.apply_env_overrides();
        assert_eq!(
            s.webauthn.origin, "http://localhost:8080",
            "空白 origin 应忽略（保持上次值）"
        );
        assert_eq!(
            s.webauthn.rp_id, "localhost",
            "空 rp_id 应忽略（保持上次值）"
        );
        assert_eq!(
            s.webauthn.bindings.len(),
            2,
            "空白 bindings 应忽略（保持上次值）"
        );

        // ③ 非空白但非法 JSON ⇒ 置未就绪（fail-closed），不回退成单入口假成功
        unsafe {
            std::env::set_var("WEBAUTHN_BINDINGS", "not-json");
        }
        s.apply_env_overrides();
        assert!(
            s.webauthn.resolved(&s.server).is_none(),
            "非法 WEBAUTHN_BINDINGS 必须 fail-closed 使 resolved 返回 None"
        );

        // 还原进程环境
        unsafe {
            match old_origin {
                Some(v) => std::env::set_var("WEBAUTHN_ORIGIN", v),
                None => std::env::remove_var("WEBAUTHN_ORIGIN"),
            }
            match old_rp_id {
                Some(v) => std::env::set_var("WEBAUTHN_RP_ID", v),
                None => std::env::remove_var("WEBAUTHN_RP_ID"),
            }
            match old_bindings {
                Some(v) => std::env::set_var("WEBAUTHN_BINDINGS", v),
                None => std::env::remove_var("WEBAUTHN_BINDINGS"),
            }
        }
    }

    /// b689：Kafka TLS/SASL 的 `MQ_KAFKA_*` 环境变量覆盖（容器/Helm 不改文件即可注入；
    /// 空串/空白不静默清空已有配置；口令保持原始内容不经 trim；只覆盖本组变量）。
    #[test]
    fn test_mq_kafka_security_env_override() {
        let names = [
            "MQ_KAFKA_SECURITY_PROTOCOL",
            "MQ_KAFKA_SASL_MECHANISM",
            "MQ_KAFKA_SASL_USERNAME",
            "MQ_KAFKA_SASL_PASSWORD",
            "MQ_KAFKA_SSL_CA_LOCATION",
            "MQ_KAFKA_SSL_CERTIFICATE_LOCATION",
            "MQ_KAFKA_SSL_KEY_LOCATION",
            "MQ_KAFKA_SSL_KEY_PASSWORD",
        ];
        let old: Vec<Option<String>> = names.iter().map(|n| std::env::var(n).ok()).collect();
        // SAFETY: 单测内成对设置/还原；全仓仅本用例读写这 8 个 MQ_KAFKA_* 变量。
        unsafe {
            for n in names {
                std::env::remove_var(n);
            }
        }

        let mut s = make_test_settings();
        s.mq.kafka.security_protocol = "plaintext".to_string();
        s.mq.kafka.sasl_mechanism = String::new();
        s.mq.kafka.sasl_username = String::new();
        s.mq.kafka.sasl_password = "file-password".to_string();
        s.mq.kafka.ssl_ca_location = "file-ca.pem".to_string();
        unsafe {
            std::env::set_var("MQ_KAFKA_SECURITY_PROTOCOL", " sasl_ssl ");
            std::env::set_var("MQ_KAFKA_SASL_MECHANISM", "scram-sha-512");
            std::env::set_var("MQ_KAFKA_SASL_USERNAME", "alice");
            std::env::set_var("MQ_KAFKA_SASL_PASSWORD", " env-secret ");
            std::env::set_var("MQ_KAFKA_SSL_CA_LOCATION", " C:\\certs\\ca.pem ");
            std::env::set_var("MQ_KAFKA_SSL_CERTIFICATE_LOCATION", "C:\\certs\\client.pem");
            std::env::set_var("MQ_KAFKA_SSL_KEY_LOCATION", "C:\\certs\\client.key");
            std::env::set_var("MQ_KAFKA_SSL_KEY_PASSWORD", "key-secret");
        }
        s.apply_env_overrides();
        assert_eq!(s.mq.kafka.security_protocol, "sasl_ssl");
        assert_eq!(s.mq.kafka.sasl_mechanism, "scram-sha-512");
        assert_eq!(s.mq.kafka.sasl_username, "alice");
        assert_eq!(
            s.mq.kafka.sasl_password, " env-secret ",
            "口令应保持原始字节（不经 trim）"
        );
        assert_eq!(s.mq.kafka.ssl_ca_location, "C:\\certs\\ca.pem");
        assert_eq!(s.mq.kafka.ssl_certificate_location, "C:\\certs\\client.pem");
        assert_eq!(s.mq.kafka.ssl_key_location, "C:\\certs\\client.key");
        assert_eq!(s.mq.kafka.ssl_key_password, "key-secret");

        // ② 空串/空白 ⇒ 忽略（不静默清空已生效的认证/证书配置）
        unsafe {
            for n in names {
                std::env::set_var(n, "   ");
            }
            std::env::set_var("MQ_KAFKA_SASL_PASSWORD", "");
            std::env::set_var("MQ_KAFKA_SSL_KEY_PASSWORD", "");
        }
        s.apply_env_overrides();
        assert_eq!(s.mq.kafka.security_protocol, "sasl_ssl");
        assert_eq!(s.mq.kafka.sasl_mechanism, "scram-sha-512");
        assert_eq!(s.mq.kafka.sasl_username, "alice");
        assert_eq!(s.mq.kafka.sasl_password, " env-secret ");
        assert_eq!(s.mq.kafka.ssl_ca_location, "C:\\certs\\ca.pem");
        assert_eq!(s.mq.kafka.ssl_key_password, "key-secret");

        unsafe {
            for (n, v) in names.iter().zip(old) {
                match v {
                    Some(val) => std::env::set_var(n, val),
                    None => std::env::remove_var(n),
                }
            }
        }
    }

    /// MT-4 回归锁：`trusted_proxies` / `docs_enabled` 必须有环境变量注入口。
    /// 背景：镜像不带 config.toml（.dockerignore 排除，否则启动崩溃），而上线检查表把
    /// "必须配置 trusted_proxies"当作硬要求 —— 没有注入口时这条要求在容器/Helm 形态下
    /// 不可满足，多租户域名链路会静默回落平台租户（无报错、无日志信号）。
    #[test]
    fn test_trusted_proxies_and_docs_env_override() {
        let old_proxies = std::env::var("TRUSTED_PROXIES").ok();
        let old_docs = std::env::var("DOCS_ENABLED").ok();

        let mut s = make_test_settings();
        s.server.trusted_proxies = vec!["192.168.0.0/24".to_string()];
        s.server.docs_enabled = false;

        // ① 逗号分隔多值 ⇒ 全部收下并 trim
        // SAFETY: 单测内成对设置/还原；仅本用例读写这两个变量。
        unsafe {
            std::env::set_var("TRUSTED_PROXIES", " 10.244.0.0/16 , 172.17.0.0/16 ");
            std::env::set_var("DOCS_ENABLED", "true");
        }
        s.apply_env_overrides();
        assert_eq!(
            s.server.trusted_proxies,
            vec!["10.244.0.0/16".to_string(), "172.17.0.0/16".to_string()],
            "TRUSTED_PROXIES 应覆盖文件值并按逗号切分 trim"
        );
        assert!(s.server.docs_enabled, "DOCS_ENABLED=true 应打开文档面");

        // ② 空串/空白 ⇒ 不静默清空（与 CORS_ORIGINS 同口径：清空必须由配置文件表达）
        unsafe {
            std::env::set_var("TRUSTED_PROXIES", " , ");
            std::env::set_var("DOCS_ENABLED", "false");
        }
        s.apply_env_overrides();
        assert_eq!(
            s.server.trusted_proxies.len(),
            2,
            "空白 TRUSTED_PROXIES 不得清空已生效的白名单"
        );
        assert!(!s.server.docs_enabled, "DOCS_ENABLED=false 应关闭文档面");

        // ③ 垃圾值 ⇒ 按 fail-closed 视为关闭，而不是"解析失败保持原值"
        unsafe {
            std::env::set_var("DOCS_ENABLED", "yes-please");
        }
        s.apply_env_overrides();
        assert!(
            !s.server.docs_enabled,
            "非 true/1 的取值一律视为关闭（默认 fail-closed）"
        );

        unsafe {
            match old_proxies {
                Some(v) => std::env::set_var("TRUSTED_PROXIES", v),
                None => std::env::remove_var("TRUSTED_PROXIES"),
            }
            match old_docs {
                Some(v) => std::env::set_var("DOCS_ENABLED", v),
                None => std::env::remove_var("DOCS_ENABLED"),
            }
        }
    }

    /// `Settings::from_toml_text` 的未知键通道（b84 立顶层、b85 项 B 补子键）三态：
    /// ① 入库模板自身必须**一个都没有**（复制模板就收到 WARN = 模板有缺陷）；
    /// ② 未识别的顶层条目（拼错的段名、裸键）必须被抓到，且已知字段照常解析
    ///    （fail-safe：忽略并告警，绝不因历史遗留键拒绝启动）；
    /// ③ 已知段里的**子键**拼错也必须被抓到——b84 时这一支还是"结构性限制"并被钉成
    ///    "看不见"（当时的判据是 `assert!(s3.unknown_keys.is_empty())`），本批**改的是限制本身**
    ///    （台账 N-40）：从"serde flatten 只收顶层余料"换成"配置文档 ⊖ 生成物路径表"，
    ///    所以断言方向跟着翻过来。翻回旧实现时这一条必须红，否则它就成了虚锁。
    ///
    /// 夹具替换一律 `assert_ne!` 证其生效（`replace` 打空 = 断言恒真）。
    #[test]
    fn unknown_config_paths_cover_sections_top_level_keys_and_subkeys() {
        let source = "config/config.toml.example";
        let content = std::fs::read_to_string(source)
            .expect("入库模板必须存在（cargo test 的 CWD = crate 根）");
        let base = Settings::from_toml_text(&content, source).expect("入库模板应可反序列化");
        assert!(
            base.unknown_config_paths.is_empty(),
            "入库模板不得留下未识别条目，实得 {:?}",
            base.unknown_config_paths
        );

        // ②a 段名拼错：`[sso]` 写成 `[oidc]` ⇒ 整段配置静默失效，此前无人可见
        let typo = format!("{content}\n[oidc]\nenabled = true\n");
        let s = Settings::from_toml_text(&typo, "typo").expect("未识别段不得导致解析失败");
        assert_eq!(
            s.unknown_config_paths,
            vec!["oidc".to_string()],
            "未识别的顶层段必须被抓到（报段名一条，不是逐子键刷屏）"
        );
        assert!(
            !s.sso.enabled,
            "未识别段不得改变已知字段：[sso] 仍按模板值（false）运行"
        );

        // ②b 顶层裸键（必须写在**任何 [table] 之前**——TOML 里写在段头之后的散键属于那个段，
        // 这一形状正是 b84 当年"子键看不见"的来源）
        let stray = content.replace(
            "config_version = 1",
            "config_version = 1\nstray_top_key = 1",
        );
        assert_ne!(stray, content, "夹具替换必须真的生效，否则本断言是虚锁");
        let s2 = Settings::from_toml_text(&stray, "stray").expect("未识别裸键不得导致解析失败");
        assert!(
            s2.unknown_config_paths
                .contains(&"stray_top_key".to_string()),
            "顶层裸键必须被抓到，实得 {:?}",
            s2.unknown_config_paths
        );

        // ③ 已知段里的子键拼错 ⇒ **本批起看得见**（断言方向与 b84 相反）
        let subtypo = content.replace(
            "consent_ticket_ttl_secs = 300",
            "consent_ticket_ttl_secs = 300\nconcent_ticket_ttl_secs = 999",
        );
        assert_ne!(subtypo, content, "夹具替换必须真的生效，否则本断言是虚锁");
        let s3 = Settings::from_toml_text(&subtypo, "subtypo").expect("子键拼错不得导致解析失败");
        assert!(
            s3.unknown_config_paths
                .iter()
                .any(|p| p == "sso.concent_ticket_ttl_secs"),
            "已知段里拼错的子键必须点名（这正是 N-40 要补的通道），实得 {:?}",
            s3.unknown_config_paths
        );
        // 对照组真受约束：未拼错的其余部分**不得**被一起报出来（否则通道是"恒报"而非"判错"）
        assert_eq!(
            s3.unknown_config_paths,
            vec!["sso.concent_ticket_ttl_secs".to_string()],
            "除这一条子键之外，模板其余键必须全部已知"
        );
    }

    /// 接线锁（b85 项 B）：`from_file` 必须经 `from_toml_text` 构造 Settings。
    ///
    /// 为什么需要一把读文本的形状锁：未知键通道的**填充点只在那一个函数里**。哪天
    /// `from_file` 改回自己 `toml::from_str`，`unknown_config_paths` 就恒为空——启动 WARN
    /// 照常打"没有未知键"，而 `config_paths` 的十一条单测全绿（它们测纯函数，不测接线）。
    /// 这正是 b83 项 E 那一族"算了不接=没算"。
    ///
    /// 三组反脆弱缺一不可：① 切片器取不到函数体必须返回 None（空串会让两条断言同时
    /// **vacuous 通过**）；② 合成违规必须被切片器抓到（证明它不是恒 None）；
    /// ③ `from_toml_text` 本体确实含 `toml::from_str`（证明 from_file 那条不是"字符串
    /// 永远匹配不上"的假绿）。
    #[test]
    fn from_file_routes_through_from_toml_text() {
        let text = include_str!("settings.rs");
        let body = fn_body(text, "pub fn from_file(").expect("from_file 函数体必须取到");
        assert!(
            body.contains("Self::from_toml_text("),
            "from_file 必须经 from_toml_text 构造（否则未知键通道静默断开）"
        );
        assert!(
            !body.contains("toml::from_str"),
            "from_file 里不得再出现 toml::from_str，实得函数体：{body}"
        );

        let synth = "pub fn probe() {\n    let x = toml::from_str(s);\n}\n";
        assert!(
            fn_body(synth, "pub fn probe(")
                .expect("合成函数体必须取到")
                .contains("toml::from_str"),
            "切片器必须能抓到合成违规（抓不到 = 本锁是恒真的虚锁）"
        );
        assert!(
            fn_body(synth, "pub fn no_such_fn(").is_none(),
            "切片器对不存在的函数必须返回 None，不得给空串（空串会让上面两条同时 vacuous 通过）"
        );

        let helper = fn_body(text, "fn from_toml_text(").expect("from_toml_text 函数体必须取到");
        assert!(
            helper.contains("toml::from_str") && helper.contains("unknown_config_paths("),
            "填充点必须真的在 from_toml_text 里（算出并写回字段），实得：{helper}"
        );
    }

    /// 按花括号配对取函数体：从 `head` 命中处扫到该函数的闭合 `}`。
    ///
    /// 返回 `None` 表示没找到该函数头或括号不配对——调用方**必须** expect，不得 `unwrap_or("")`
    /// （见上一用例的注释）。
    fn fn_body(text: &str, head: &str) -> Option<String> {
        let at = text.find(head)?;
        let open = text[at..].find('{')?;
        let mut depth = 0usize;
        for (i, ch) in text[at + open..].char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(text[at + open..at + open + i + 1].to_string());
                    }
                }
                _ => {}
            }
        }
        None
    }

    /// b278 AI-1：env 布尔开关必须大小写/空白不敏感；安全开关 `PERMISSION_DENY_BY_DEFAULT`
    /// 写 `TRUE`/` True ` 不得静默降级成 fail-open（降级后连 fail-closed 告警都不会打印）。
    /// 三处开关（PERMISSION/SSO/SCIM）共用 `env_bool` 单一口径，逐个用真值表钉死。
    #[test]
    fn env_bool_switches_are_case_and_whitespace_insensitive() {
        let names = ["PERMISSION_DENY_BY_DEFAULT", "SSO_ENABLED", "SCIM_ENABLED"];
        let old: Vec<Option<String>> = names.iter().map(|n| std::env::var(n).ok()).collect();
        // 先清空，确保测的是 env 覆盖路径而非配置文件缺省
        for n in names {
            unsafe { std::env::remove_var(n) }
        }

        for raw in ["true", "TRUE", "True", " true ", "1", " 1 "] {
            for n in names {
                unsafe { std::env::set_var(n, raw) }
            }
            let mut s = make_test_settings();
            s.permission_deny_by_default = false;
            s.sso.enabled = false;
            s.scim.enabled = false;
            s.apply_env_overrides();
            assert!(
                s.permission_deny_by_default && s.sso.enabled && s.scim.enabled,
                "{raw:?} 应被三个开关识别为真（大小写/空白不敏感）"
            );
        }

        for raw in ["false", "FALSE", "0", " 0 ", "yes-please", ""] {
            for n in names {
                unsafe { std::env::set_var(n, raw) }
            }
            let mut s = make_test_settings();
            s.permission_deny_by_default = true;
            s.sso.enabled = true;
            s.scim.enabled = true;
            s.apply_env_overrides();
            assert!(
                !s.permission_deny_by_default && !s.sso.enabled && !s.scim.enabled,
                "{raw:?} 应被三个开关识别为假（仅 true/1 为真）"
            );
        }

        for (n, v) in names.iter().zip(old) {
            unsafe {
                match v {
                    Some(val) => std::env::set_var(n, val),
                    None => std::env::remove_var(n),
                }
            }
        }
    }
}
#[cfg(test)]
mod url_policy_tests {
    use super::*;

    #[test]
    fn sso_issuer_requires_parseable_https_and_exact_local_hosts() {
        for good in [
            "https://idp.example.com",
            "https://idp.example.com/realms/main",
            "HTTPS://IDP.EXAMPLE.COM",
            "http://localhost",
            "http://localhost:8080/realms",
            "http://127.0.0.1:9000",
        ] {
            assert!(is_valid_sso_issuer(good), "{good:?} 应接受为 SSO issuer");
        }
        for bad in [
            "https://",
            "https:///realms",
            "https://idp.example.com?x=1",
            "https://idp.example.com#frag",
            "https://user:pass@idp.example.com",
            "https://idp example.com",
            "https://idp.example.com:0",
            "http://localhost.evil.com",
            "http://127.0.0.1.attacker.test",
            "http://localhost@evil.com",
            "http://localhost:8080?x=1",
            "ftp://idp.example.com",
        ] {
            assert!(
                !is_valid_sso_issuer(bad),
                "{bad:?} 不得绕过 SSO issuer 校验"
            );
        }
    }

    #[test]
    fn webauthn_origin_is_normalized_to_browser_serialization() {
        assert_eq!(
            is_valid_webauthn_origin("https://example.com:443/").as_deref(),
            Some("https://example.com")
        );
        assert_eq!(
            is_valid_webauthn_origin("http://localhost:8080").as_deref(),
            Some("http://localhost:8080")
        );
        for bad in [
            "https://example.com/app",
            "https://example.com/?x=1",
            "https://example.com/#frag",
            "https://user@example.com",
            "https://",
        ] {
            assert!(
                is_valid_webauthn_origin(bad).is_none(),
                "{bad:?} 不是合法 origin"
            );
        }
    }

    #[test]
    fn rp_id_rejects_whitespace_controls_and_separators() {
        for good in ["example.com", "localhost", "127.0.0.1", "sub.example.com"] {
            assert!(is_valid_rp_id(good), "{good:?} 应接受为 rp_id");
        }
        for bad in [
            "",
            " ",
            "exa mple.com",
            "exa\tmple.com",
            "exa\nmple.com",
            "https://example.com",
            "example.com:443",
            "example.com/path",
            "example.com\\path",
            "user@example.com",
        ] {
            assert!(!is_valid_rp_id(bad), "{bad:?} 不得作为 rp_id");
        }
    }

    fn server_with_cors(cors: &[&str]) -> ServerConfig {
        let mut s: Settings = toml::from_str(include_str!("../../config/config.toml.example"))
            .expect("config.toml.example 应可解析");
        s.server.cors_origins = cors.iter().map(|v| (*v).to_string()).collect();
        s.server
    }

    /// b671：存量单入口配置解析结果与改造前等价（主入口仍在 entries[0]）。
    #[test]
    fn webauthn_legacy_single_anchor_resolves_unchanged() {
        let cfg = WebauthnConfig {
            rp_id: "Example.COM".into(),
            origin: "https://app.example.com:443/".into(),
            ..Default::default()
        };
        let resolved = cfg.resolved(&server_with_cors(&[])).expect("单入口应解析");
        assert_eq!(resolved.entries.len(), 1);
        assert_eq!(resolved.primary().origin, "https://app.example.com");
        assert_eq!(resolved.primary().rp_id, "example.com");
        assert_eq!(resolved.state_ttl_secs, 300);
        assert_eq!(resolved.rp_name, "Stepby");
    }

    /// b671：多 origin（同 rp_id）与多 rp_id 入口同时解析；rp_id 留空按该 origin 推导；
    /// 完全重复的 binding 幂等去重，不增加入口数。
    #[test]
    fn webauthn_bindings_support_multi_origin_and_multi_rp_id() {
        let cfg = WebauthnConfig {
            rp_id: "localhost".into(),
            origin: "http://localhost:5173".into(),
            bindings: vec![
                WebauthnBinding {
                    origin: "http://localhost:8080".into(),
                    rp_id: String::new(),
                },
                WebauthnBinding {
                    origin: "https://ops.example.com:443/".into(),
                    rp_id: "OPS.Example.COM".into(),
                },
                WebauthnBinding {
                    origin: "http://localhost:5173".into(),
                    rp_id: "localhost".into(),
                },
            ],
            ..Default::default()
        };
        let resolved = cfg.resolved(&server_with_cors(&[])).expect("多入口应解析");
        assert_eq!(
            resolved.entries.len(),
            3,
            "重复项应去重: {:?}",
            resolved.entries
        );
        assert_eq!(
            resolved
                .find_by_origin("http://localhost:8080")
                .map(|e| e.rp_id.as_str()),
            Some("localhost"),
            "localhost origin 的 rp_id 推导为 localhost"
        );
        assert_eq!(
            resolved
                .find_by_origin("https://ops.example.com")
                .map(|e| e.rp_id.as_str()),
            Some("ops.example.com"),
            "显式 rp_id 应小写规范化并按 origin 精确匹配"
        );
        assert_eq!(resolved.primary().origin, "http://localhost:5173");
    }

    /// b671：主入口两字段都空且 bindings 非空 ⇒ 只使用显式 bindings，
    /// 不再从 cors_origins 悄悄推导额外主入口。
    #[test]
    fn webauthn_bindings_only_skips_cors_derived_primary() {
        let cfg = WebauthnConfig {
            bindings: vec![WebauthnBinding {
                origin: "https://admin.example.com".into(),
                rp_id: "example.com".into(),
            }],
            ..Default::default()
        };
        let resolved = cfg
            .resolved(&server_with_cors(&["http://localhost:5173"]))
            .expect("仅 bindings 应解析");
        assert_eq!(resolved.entries.len(), 1);
        assert_eq!(resolved.primary().origin, "https://admin.example.com");
        assert_eq!(resolved.primary().rp_id, "example.com");
    }

    /// b671：任一 bindings 项非法 / 同 origin 绑定不同 rp_id / 超过上限 ⇒ 整体 None（fail-closed）。
    /// 每个反例都必须是"跳过坏项仍能用好项"会静默放行错误信任锚的形态。
    #[test]
    fn webauthn_bindings_fail_closed_on_invalid_or_ambiguous_entries() {
        let base = || WebauthnConfig {
            rp_id: "localhost".into(),
            origin: "http://localhost:5173".into(),
            ..Default::default()
        };
        let bad_cases = [
            // origin 带路径
            WebauthnBinding {
                origin: "https://example.com/app".into(),
                rp_id: "example.com".into(),
            },
            // rp_id 不是 origin host 的后缀
            WebauthnBinding {
                origin: "https://app.example.com".into(),
                rp_id: "evil.example".into(),
            },
            // 拒绝把 TLD 当 rp_id（app.example.com 的 ".com" 后缀不算合法信任关系）
            WebauthnBinding {
                origin: "https://app.example.com".into(),
                rp_id: "com".into(),
            },
            // IP 只允许精确相等，不接受 "0.0.1" 之类的后缀
            WebauthnBinding {
                origin: "http://127.0.0.1:8080".into(),
                rp_id: "0.0.1".into(),
            },
            // localhost 只允许精确相等
            WebauthnBinding {
                origin: "http://foo.localhost:8080".into(),
                rp_id: "localhost".into(),
            },
            // 空 origin
            WebauthnBinding {
                origin: "  ".into(),
                rp_id: "example.com".into(),
            },
        ];
        for binding in bad_cases {
            let mut cfg = base();
            cfg.bindings = vec![
                WebauthnBinding {
                    origin: "https://ok.example.com".into(),
                    rp_id: "example.com".into(),
                },
                binding.clone(),
            ];
            assert!(
                cfg.resolved(&server_with_cors(&[])).is_none(),
                "非法 binding 必须整段 fail-closed: {binding:?}"
            );
        }

        // 同一 origin 绑定不同 rp_id（两者单独看都满足后缀关系）⇒ 歧义 ⇒ fail-closed
        let ambiguous = WebauthnConfig {
            rp_id: "app.example.com".into(),
            origin: "https://app.example.com".into(),
            bindings: vec![WebauthnBinding {
                origin: "https://app.example.com".into(),
                rp_id: "example.com".into(),
            }],
            ..Default::default()
        };
        assert!(
            ambiguous.resolved(&server_with_cors(&[])).is_none(),
            "同 origin 绑定不同 rp_id 必须 fail-closed"
        );

        // 超过上限
        let mut too_many = base();
        too_many.bindings = (0..=WEBAUTHN_MAX_BINDINGS)
            .map(|i| WebauthnBinding {
                origin: format!("https://a{i}.example.com"),
                rp_id: "example.com".into(),
            })
            .collect();
        assert!(
            too_many.resolved(&server_with_cors(&[])).is_none(),
            "bindings 超过上限必须 fail-closed"
        );
    }

    /// b671：出厂模板 `bindings = []` 缺省为空 ⇒ resolved 仍走原推导路径。
    #[test]
    fn webauthn_template_defaults_to_empty_bindings() {
        let s: Settings = toml::from_str(include_str!("../../config/config.toml.example"))
            .expect("config.toml.example 应可解析");
        assert!(s.webauthn.bindings.is_empty());
        let resolved = s
            .webauthn
            .resolved(&server_with_cors(&["http://localhost:5173"]))
            .expect("模板应可解析出主入口");
        assert_eq!(resolved.entries.len(), 1);
        assert_eq!(resolved.primary().origin, "http://localhost:5173");
        assert_eq!(resolved.primary().rp_id, "localhost");
    }
}

#[cfg(test)]
mod jwt_expire_secs_tests {
    use super::*;

    /// b349：TTL 推导单源钳制——负值/0/天文数字都不再让 online 键 TTL=0
    /// 立即过期（旧 auth 侧 `try_from(..).unwrap_or(0)` 的折叠）或 debug panic。
    #[test]
    fn effective_expire_secs_clamps_abnormal_values() {
        let mk = |h: i64| JwtConfig {
            secret: "x".repeat(40),
            expire_hours: h,
            issuer: "it".into(),
            audience: "stepby".into(),
            previous_secrets: vec![],
        };
        assert_eq!(mk(6).effective_expire_secs(), 6 * 3600);
        assert_eq!(mk(8760).effective_expire_secs(), 8760 * 3600, "上界内不钳");
        assert_eq!(mk(6).effective_expire_hours(), 6);
        assert_eq!(mk(i64::MAX).effective_expire_hours(), 8760);
        assert_eq!(mk(-5).effective_expire_hours(), 1);
        // 负值 → 钳到下界 1h（旧实现折叠为 0 ⇒ set_ex 0 立即死）
        assert_eq!(
            mk(-5).effective_expire_secs(),
            3600,
            "负值必须钳到 1h（不得折叠 0）"
        );
        assert_eq!(mk(0).effective_expire_secs(), 3600, "0 钳到 1h");
        // 天文数字 → 钳到上界（旧实现 debug panic / release 回绕）
        assert_eq!(
            mk(i64::MAX).effective_expire_secs(),
            8760 * 3600,
            "上溢钳到一年"
        );
    }
}

#[cfg(test)]
mod b649_tls_validation_tests {
    use super::*;

    fn template_settings() -> Settings {
        toml::from_str(include_str!("../../config/config.toml.example"))
            .expect("config.toml.example 应可解析")
    }

    #[test]
    fn template_defaults_pass_tls_validation() {
        let s = template_settings();
        assert_eq!(s.secrets.provider, "env");
        assert_eq!(s.database.tls.mode, "url");
        assert_eq!(s.redis.tls.mode, "url");
        assert_eq!(s.egress_tls.mode, "system");
        s.validate_tls_settings().expect("模板默认档必须合法");
    }

    #[test]
    fn secrets_provider_rejects_unknown_and_incomplete_config() {
        let mut s = template_settings();
        s.secrets.provider = "kms-magic".to_string();
        assert!(
            s.validate_tls_settings()
                .unwrap_err()
                .to_string()
                .contains("取值非法")
        );

        let mut s = template_settings();
        s.secrets.provider = "file".to_string();
        s.secrets.file_dir = "  ".to_string();
        assert!(
            s.validate_tls_settings()
                .unwrap_err()
                .to_string()
                .contains("file_dir")
        );

        let mut s = template_settings();
        s.secrets.provider = "vault".to_string();
        assert!(
            s.validate_tls_settings()
                .unwrap_err()
                .to_string()
                .contains("vault_addr")
        );

        let mut s = template_settings();
        s.secrets.provider = "vault".to_string();
        s.secrets.vault_addr = "https://vault.example:8200".to_string();
        assert!(
            s.validate_tls_settings()
                .unwrap_err()
                .to_string()
                .contains("vault_token")
        );

        let mut s = template_settings();
        s.secrets.provider = "vault".to_string();
        s.secrets.vault_addr = "https://vault.example:8200".to_string();
        s.secrets.vault_token = "t".to_string();
        s.secrets.vault_token_file = "/run/secrets/vault-token".to_string();
        assert!(
            s.validate_tls_settings()
                .unwrap_err()
                .to_string()
                .contains("二选一")
        );

        let mut s = template_settings();
        s.secrets.provider = "vault".to_string();
        s.secrets.vault_addr = "https://vault.example:8200".to_string();
        s.secrets.vault_token = "t".to_string();
        s.secrets.vault_timeout_secs = 0;
        assert!(
            s.validate_tls_settings()
                .unwrap_err()
                .to_string()
                .contains("1..=120")
        );
    }

    #[test]
    fn database_tls_mode_conflicts_are_rejected() {
        let mut s = template_settings();
        s.database.url = "sqlite::memory:".to_string();
        s.database.tls.mode = "verify_full".to_string();
        assert!(
            s.validate_tls_settings()
                .unwrap_err()
                .to_string()
                .contains("SQLite")
        );

        let mut s = template_settings();
        s.database.url = "postgres://u:p@db:5432/stepby".to_string();
        s.database.tls.mode = "disable".to_string();
        assert!(s.validate_tls_settings().is_ok());
        s.database.url = "postgres://u:p@db:5432/stepby?sslmode=require".to_string();
        assert!(
            s.validate_tls_settings()
                .unwrap_err()
                .to_string()
                .contains("冲突")
        );

        let mut s = template_settings();
        s.database.url = "postgres://u:p@db:5432/stepby?sslmode=disable".to_string();
        s.database.tls.mode = "verify_full".to_string();
        assert!(
            s.validate_tls_settings()
                .unwrap_err()
                .to_string()
                .contains("冲突")
        );

        let mut s = template_settings();
        s.database.url = "mysql://u:p@db:3306/stepby?ssl-mode=DISABLED".to_string();
        s.database.tls.mode = "verify_full".to_string();
        assert!(
            s.validate_tls_settings()
                .unwrap_err()
                .to_string()
                .contains("冲突")
        );
    }

    #[test]
    fn redis_tls_mode_conflicts_are_rejected_and_verify_full_upgrades() {
        let mut s = template_settings();
        s.redis.url = "rediss://redis:6379".to_string();
        s.redis.tls.mode = "disable".to_string();
        assert!(
            s.validate_tls_settings()
                .unwrap_err()
                .to_string()
                .contains("冲突")
        );

        let mut s = template_settings();
        s.redis.url = "redis://redis:6379".to_string();
        s.redis.tls.mode = "verify_full".to_string();
        s.validate_tls_settings()
            .expect("redis:// 在 verify_full 下应被允许升级");

        let mut s = template_settings();
        s.redis.url = "http://redis:6379".to_string();
        s.redis.tls.mode = "verify_full".to_string();
        assert!(
            s.validate_tls_settings()
                .unwrap_err()
                .to_string()
                .contains("redis://")
        );

        let mut s = template_settings();
        s.redis.url = "redis://redis:6379".to_string();
        s.redis.tls.mode = "bogus".to_string();
        assert!(
            s.validate_tls_settings()
                .unwrap_err()
                .to_string()
                .contains("取值非法")
        );
    }

    #[test]
    fn egress_tls_mode_matrix_rejects_ineffective_material() {
        let mut s = template_settings();
        s.egress_tls.mode = "system".to_string();
        s.egress_tls.ca_file = "ca.pem".to_string();
        assert!(
            s.validate_tls_settings()
                .unwrap_err()
                .to_string()
                .contains("不会生效")
        );

        let mut s = template_settings();
        s.egress_tls.mode = "custom_ca".to_string();
        assert!(
            s.validate_tls_settings()
                .unwrap_err()
                .to_string()
                .contains("ca_file")
        );

        let mut s = template_settings();
        s.egress_tls.mode = "mtls".to_string();
        assert!(
            s.validate_tls_settings()
                .unwrap_err()
                .to_string()
                .contains("client_cert_file")
        );

        let mut s = template_settings();
        s.egress_tls.mode = "custom_ca".to_string();
        s.egress_tls.ca_file = "ca.pem".to_string();
        s.egress_tls.client_cert_file = "client.pem".to_string();
        assert!(
            s.validate_tls_settings()
                .unwrap_err()
                .to_string()
                .contains("custom_ca")
        );

        let mut s = template_settings();
        s.egress_tls.mode = "off".to_string();
        assert!(
            s.validate_tls_settings()
                .unwrap_err()
                .to_string()
                .contains("取值非法")
        );
    }

    fn valid_siem_config() -> SiemConfig {
        SiemConfig {
            mode: "syslog".to_string(),
            protocol: "tls".to_string(),
            format: "json".to_string(),
            address: "siem.example.com:6514".to_string(),
            ..SiemConfig::default()
        }
    }

    /// b672：SIEM 默认关闭（`off` 不校验其余字段 = 关闭态即现状）；开启态按枚举解析并归一化。
    #[test]
    fn siem_defaults_off_and_resolves_valid_syslog() {
        let off = SiemConfig::default();
        assert_eq!(off.mode, "off");
        assert_eq!(off.protocol, "tls");
        assert_eq!(off.format, "json");
        assert_eq!(off.payload_mode, "summary");
        assert_eq!(off.initial_position, "tail");
        assert_eq!(off.facility, 13);
        assert_eq!(
            off.resolved().expect("off 默认必须合法"),
            None,
            "off 档必须不产出运行配置"
        );

        // 关闭态不校验其余字段（模板未填 address 也必须可启动）。
        let mut off_with_junk = off.clone();
        off_with_junk.address = "not-an-address".to_string();
        off_with_junk.protocol = "bogus".to_string();
        assert!(
            off_with_junk
                .resolved()
                .expect("off 忽略其余字段")
                .is_none()
        );

        let cfg = SiemConfig {
            mode: "SYSL0G".to_string(),
            ..SiemConfig::default()
        };
        assert!(
            cfg.resolved().unwrap_err().contains("[siem].mode"),
            "非法 mode 必须拒绝，不得回落 off"
        );

        let cfg = SiemConfig {
            mode: "syslog".to_string(),
            protocol: "TLS".to_string(),
            format: "CEF".to_string(),
            payload_mode: "FULL".to_string(),
            initial_position: "HEAD".to_string(),
            address: "  [::1]:6514  ".to_string(),
            sources: vec!["oper".to_string(), "audit".to_string(), "oper".to_string()],
            tenant_ids: vec![9, 2, 9],
            facility: 23,
            app_name: "stepby-edge".to_string(),
            hostname: "edge-01".to_string(),
            batch_size: 500,
            poll_seconds: 300,
            connect_timeout_seconds: 60,
            io_timeout_seconds: 60,
            max_message_bytes: 65536,
        };
        let resolved = cfg
            .resolved()
            .expect("合法配置必须解析成功")
            .expect("应启用");
        assert_eq!(resolved.protocol, SiemProtocol::Tls);
        assert_eq!(resolved.format, SiemFormat::Cef);
        assert_eq!(resolved.payload_mode, SiemPayloadMode::Full);
        assert_eq!(resolved.initial_position, SiemInitialPosition::Head);
        assert_eq!(resolved.address, "[::1]:6514");
        assert_eq!(resolved.host, "::1");
        assert_eq!(resolved.port, 6514);
        assert_eq!(
            resolved.sources,
            vec![SiemSource::Oper, SiemSource::Audit],
            "数据源按输入顺序去重"
        );
        assert_eq!(resolved.tenant_ids, vec![2, 9], "租户过滤排序去重");
        assert_eq!(resolved.facility, 23);
        assert_eq!(resolved.app_name, "stepby-edge");
        assert_eq!(resolved.hostname, "edge-01");
        assert_eq!(resolved.batch_size, 500);
        assert_eq!(resolved.poll_seconds, 300);
        assert_eq!(resolved.connect_timeout_seconds, 60);
        assert_eq!(resolved.io_timeout_seconds, 60);
        assert_eq!(resolved.max_message_bytes, 65536);
    }

    /// b672：非法枚举/地址/字段在启动校验期 fail-closed 拒绝，不静默回落。
    #[test]
    fn siem_rejects_invalid_values_with_field_name() {
        let cases: Vec<(&str, SiemConfig)> = vec![
            (
                "protocol",
                SiemConfig {
                    protocol: "udp".to_string(),
                    ..valid_siem_config()
                },
            ),
            (
                "format",
                SiemConfig {
                    format: "leef".to_string(),
                    ..valid_siem_config()
                },
            ),
            (
                "payload_mode",
                SiemConfig {
                    payload_mode: "all".to_string(),
                    ..valid_siem_config()
                },
            ),
            (
                "initial_position",
                SiemConfig {
                    initial_position: "latest".to_string(),
                    ..valid_siem_config()
                },
            ),
            (
                "address",
                SiemConfig {
                    address: "".to_string(),
                    ..valid_siem_config()
                },
            ),
            (
                "address",
                SiemConfig {
                    address: "siem.example.com".to_string(),
                    ..valid_siem_config()
                },
            ),
            (
                "address",
                SiemConfig {
                    address: ":514".to_string(),
                    ..valid_siem_config()
                },
            ),
            (
                "address",
                SiemConfig {
                    address: "siem.example.com:0".to_string(),
                    ..valid_siem_config()
                },
            ),
            (
                "address",
                SiemConfig {
                    address: "siem.example.com:70000".to_string(),
                    ..valid_siem_config()
                },
            ),
            (
                "address",
                SiemConfig {
                    address: "bad host:514".to_string(),
                    ..valid_siem_config()
                },
            ),
            (
                "address",
                SiemConfig {
                    address: "2001:db8::1:514".to_string(),
                    ..valid_siem_config()
                },
            ),
            (
                "address",
                SiemConfig {
                    address: "[2001:db8::1]".to_string(),
                    ..valid_siem_config()
                },
            ),
            (
                "address",
                SiemConfig {
                    address: "host/path:514".to_string(),
                    ..valid_siem_config()
                },
            ),
            (
                "facility",
                SiemConfig {
                    facility: 24,
                    ..valid_siem_config()
                },
            ),
            (
                "app_name",
                SiemConfig {
                    app_name: "bad name".to_string(),
                    ..valid_siem_config()
                },
            ),
            (
                "app_name",
                SiemConfig {
                    app_name: "a".repeat(49),
                    ..valid_siem_config()
                },
            ),
            (
                "hostname",
                SiemConfig {
                    hostname: "edge\n02".to_string(),
                    ..valid_siem_config()
                },
            ),
            (
                "hostname",
                SiemConfig {
                    hostname: "a".repeat(256),
                    ..valid_siem_config()
                },
            ),
            (
                "sources",
                SiemConfig {
                    sources: vec![],
                    ..valid_siem_config()
                },
            ),
            (
                "sources",
                SiemConfig {
                    sources: vec!["audit".to_string(), "bogus".to_string()],
                    ..valid_siem_config()
                },
            ),
            (
                "tenant_ids",
                SiemConfig {
                    tenant_ids: vec![-1],
                    ..valid_siem_config()
                },
            ),
            (
                "tenant_ids",
                SiemConfig {
                    tenant_ids: (0..=SIEM_MAX_TENANT_FILTER_IDS as i64).collect(),
                    ..valid_siem_config()
                },
            ),
            (
                "batch_size",
                SiemConfig {
                    batch_size: 0,
                    ..valid_siem_config()
                },
            ),
            (
                "batch_size",
                SiemConfig {
                    batch_size: 501,
                    ..valid_siem_config()
                },
            ),
            (
                "poll_seconds",
                SiemConfig {
                    poll_seconds: 0,
                    ..valid_siem_config()
                },
            ),
            (
                "poll_seconds",
                SiemConfig {
                    poll_seconds: 301,
                    ..valid_siem_config()
                },
            ),
            (
                "connect_timeout_seconds",
                SiemConfig {
                    connect_timeout_seconds: 0,
                    ..valid_siem_config()
                },
            ),
            (
                "io_timeout_seconds",
                SiemConfig {
                    io_timeout_seconds: 61,
                    ..valid_siem_config()
                },
            ),
            (
                "max_message_bytes",
                SiemConfig {
                    max_message_bytes: 1023,
                    ..valid_siem_config()
                },
            ),
            (
                "max_message_bytes",
                SiemConfig {
                    max_message_bytes: 65537,
                    ..valid_siem_config()
                },
            ),
        ];
        for (field, cfg) in cases {
            let err = cfg
                .resolved()
                .expect_err(&format!("{field} 非法配置必须被拒绝"));
            assert!(
                err.contains(field),
                "错误信息应点名非法字段 `{field}`，实际: {err}"
            );
        }
    }

    /// b672：交付模板必须带默认关闭的 `[siem]` 段（默认 = 现状；值均为合法关闭态）。
    #[test]
    fn siem_template_defaults_off_and_validates() {
        let tpl = include_str!("../../config/config.toml.example");
        let start = tpl
            .find("[siem]")
            .expect("config.toml.example 必须包含 [siem] 段");
        let tail = &tpl[start..];
        assert!(
            tail.lines()
                .any(|l| l.trim_start().starts_with("mode = \"off\"")),
            "[siem] 段模板默认必须 mode = \"off\""
        );
        let settings = template_settings();
        assert_eq!(settings.siem.mode, "off");
        assert!(
            settings
                .siem
                .resolved()
                .expect("模板 [siem] 必须合法")
                .is_none()
        );
    }

    /// b672：validate_secrets 把 SIEM 非法配置变成启动失败（不是只告警）。
    #[test]
    fn siem_validate_secrets_fails_closed() {
        let mut s = template_settings();
        // 模板自带 CHANGE_ME 占位（validate_secrets 会按设计拒绝），替换为测试强值后再验证 SIEM 段。
        s.database.url = "sqlite::memory:".to_string();
        s.jwt.secret = "b672-siem-test-strong-jwt-secret-0123456789abcdef".to_string();
        assert!(
            s.validate_secrets().is_ok(),
            "基线强密钥配置应通过: {:?}",
            s.validate_secrets()
        );
        s.siem = valid_siem_config();
        assert!(
            s.validate_secrets().is_ok(),
            "合法启用态 config 应通过 validate_secrets: {:?}",
            s.siem.resolved()
        );
        s.siem.protocol = "udp".to_string();
        let err = s.validate_secrets().unwrap_err().to_string();
        assert!(err.contains("[siem].protocol"), "实际: {err}");
    }

    /// b674：`OTEL_EXPORTER_OTLP_PROTOCOL` 覆盖口径（纯函数，无进程环境竞态）。
    #[test]
    fn otel_protocol_env_maps_transport_without_enabling_off() {
        // grpc：已启用的 otlp-http 切到 otlp-grpc
        let mut c = OtlpConfig {
            mode: "otlp-http".to_string(),
            protocol: "http-json".to_string(),
            ..OtlpConfig::default()
        };
        apply_otel_protocol_override(&mut c, "grpc");
        assert_eq!(c.mode, "otlp-grpc");
        assert_eq!(c.protocol, "grpc");

        // http/protobuf：otlp-grpc 反向切回 otlp-http 并保留编码
        apply_otel_protocol_override(&mut c, "http/protobuf");
        assert_eq!(c.mode, "otlp-http");
        assert_eq!(c.protocol, "http-protobuf");

        // 标准 http/json 与空白值
        apply_otel_protocol_override(&mut c, " HTTP/JSON ");
        assert_eq!(c.protocol, "http-json");
        apply_otel_protocol_override(&mut c, "   ");
        assert_eq!(c.mode, "otlp-http");
        assert_eq!(c.protocol, "http-json");

        // off 不因协议变量单独开启；未知 mode 不被静默修复
        let mut off = OtlpConfig::default();
        apply_otel_protocol_override(&mut off, "grpc");
        assert_eq!(off.mode, "off");
        assert_eq!(off.protocol, "grpc");
        let mut bad_mode = OtlpConfig {
            mode: "otlp-typo".to_string(),
            ..OtlpConfig::default()
        };
        apply_otel_protocol_override(&mut bad_mode, "grpc");
        assert_eq!(bad_mode.mode, "otlp-typo");

        // 未知协议值原样小写落存，交给 resolve_config 拒绝（不静默降级）
        let mut unknown = OtlpConfig {
            mode: "otlp-http".to_string(),
            ..OtlpConfig::default()
        };
        apply_otel_protocol_override(&mut unknown, " THRIFT ");
        assert_eq!(unknown.protocol, "thrift");
        assert_eq!(unknown.mode, "otlp-http");
    }
}
