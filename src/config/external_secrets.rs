// stepby-axum/src/config/external_secrets.rs
//! 密钥外部化解析（b649）：`[secrets].provider = env | file | vault`。
//!
//! ## 设计取舍
//! - **单点解析、消费点不变**：外部密钥最终写回 `Settings` 既有字段
//!   （`config_enc_key` / `config_enc_key_previous` / `backup.encryption_key` /
//!   `backup.encryption_key_previous` / `mq.rabbitmq.url` / `mq.nats.url` /
//!   `mq.kafka.sasl_password` / `mq.kafka.ssl_key_password`），
//!   crypto 注入、启动回填、备份加解密、MQ 驱动连接全部沿用既有逻辑；
//!   不在各消费点二次读取 Vault/文件，避免"两处读两个来源"的口径分裂。
//! - **默认零变更**：`provider = "env"`（缺省）不走本模块任何 I/O，与改造前逐字节等价。
//! - **启动期 fail-closed**：
//!   - `file`：目录/文件缺失、空文件、超限一律拒绝启动；
//!   - `vault`：仅允许 https（回环地址允许 http 便于本地联调），token 与 token_file 同时配置
//!     拒绝启动，响应缺 `data.data`、非字符串、空值、超过大小上限一律拒绝启动；
//!   - `file`/`vault` 档若一个受管密钥都没解析到 ⇒ 拒绝启动（防止"切到 Vault 但配置没生效"）。
//! - **KMS/HSM 等价接入**：Vault KV v2 覆盖主流集中密钥托管；云 KMS 密钥 / HSM 私钥不直接
//!   暴露给应用进程，生产上由云厂商 CSI / Vault Agent / secret-sync 写盘到挂载文件，再用
//!   `provider = "file"` 接入（文档中给出该等价路径，不伪造不存在的 KMS SDK 调用）。
//! - **日志脱敏**：只记录 provider 与解析到的**键名**，永不打印密钥值/token/响应正文。

use crate::config::settings::{SecretsConfig, SecretsProvider, Settings};
use crate::observability::metrics::OutboundGuard;
use std::fs;
use std::time::Duration;

/// 单个密钥文件读取上限（密钥文件应远小于 1 KiB）。
const MAX_SECRET_FILE_BYTES: u64 = 64 * 1024;
/// Vault 响应体上限：KV v2 资产远小于 256 KiB。
const MAX_VAULT_BODY_BYTES: usize = 256 * 1024;

const SECRET_FILE_NAMES: [&str; 8] = [
    "config_enc_key",
    "config_enc_key_previous",
    "backup_encryption_key",
    "backup_encryption_key_previous",
    "mq_rabbitmq_url",
    "mq_nats_url",
    "mq_kafka_sasl_password",
    "mq_kafka_ssl_key_password",
];

/// 同步入口（`Settings::from_file` / `from_env_only`）：支持 `env` 与 `file`；
/// `vault` 需要异步 HTTP，必须走 [`resolve_external_secrets_async`]。
pub fn resolve_external_secrets_sync(settings: &mut Settings) -> anyhow::Result<()> {
    let provider = parse_provider(settings)?;
    match provider {
        SecretsProvider::Env => {
            ensure_no_static_mix_hint(settings, provider);
            Ok(())
        }
        SecretsProvider::File => {
            let resolved = load_file_provider(settings)?;
            apply_resolved(settings, provider, resolved)
        }
        SecretsProvider::Vault => anyhow::bail!(
            "[secrets].provider = \"vault\" 需要异步启动路径（Settings::from_file_async / AppInitializer），同步加载入口不支持"
        ),
    }
}

/// 异步入口（`Settings::from_file_async` / `from_env_only_async`）：支持全部三档。
pub async fn resolve_external_secrets_async(settings: &mut Settings) -> anyhow::Result<()> {
    let provider = parse_provider(settings)?;
    match provider {
        SecretsProvider::Env => {
            ensure_no_static_mix_hint(settings, provider);
            Ok(())
        }
        SecretsProvider::File => {
            let resolved = load_file_provider(settings)?;
            apply_resolved(settings, provider, resolved)
        }
        SecretsProvider::Vault => {
            let resolved = fetch_vault_secrets(settings).await?;
            apply_resolved(settings, provider, resolved)
        }
    }
}

fn parse_provider(settings: &Settings) -> anyhow::Result<SecretsProvider> {
    SecretsProvider::parse(&settings.secrets.provider).ok_or_else(|| {
        anyhow::anyhow!(
            "[secrets].provider 取值非法（当前 `{}`）。允许值：`env` | `file` | `vault`",
            settings.secrets.provider
        )
    })
}

/// `provider = env` 时不产生任何 I/O；这里只做一次可见的非阻断提示：
/// 若同时配置了 file/vault 字段，运维可能误以为已经外部化。
fn ensure_no_static_mix_hint(settings: &Settings, provider: SecretsProvider) {
    if provider == SecretsProvider::Env
        && (!settings.secrets.file_dir.trim().is_empty()
            || !settings.secrets.vault_addr.trim().is_empty())
    {
        tracing::warn!(
            "[secrets].provider = \"env\"，但 file_dir/vault_addr 非空；这些外部化字段在当前档位不会生效"
        );
    }
}

/// 解析结果（只保存非空槽位）。键名固定，避免外部响应塞入任意字段。
#[derive(Default, Debug)]
struct ResolvedSecrets {
    config_enc_key: Option<String>,
    config_enc_key_previous: Option<String>,
    backup_encryption_key: Option<String>,
    backup_encryption_key_previous: Option<String>,
    mq_rabbitmq_url: Option<String>,
    mq_nats_url: Option<String>,
    mq_kafka_sasl_password: Option<String>,
    mq_kafka_ssl_key_password: Option<String>,
}

impl ResolvedSecrets {
    fn set(&mut self, key: &str, value: String) -> anyhow::Result<()> {
        let value = value.trim().to_string();
        if value.is_empty() {
            anyhow::bail!("外部密钥 `{key}` 为空，拒绝以空值覆盖");
        }
        match key {
            "config_enc_key" => self.config_enc_key = Some(value),
            "config_enc_key_previous" => self.config_enc_key_previous = Some(value),
            "backup_encryption_key" => self.backup_encryption_key = Some(value),
            "backup_encryption_key_previous" => self.backup_encryption_key_previous = Some(value),
            "mq_rabbitmq_url" => self.mq_rabbitmq_url = Some(value),
            "mq_nats_url" => self.mq_nats_url = Some(value),
            "mq_kafka_sasl_password" => self.mq_kafka_sasl_password = Some(value),
            "mq_kafka_ssl_key_password" => self.mq_kafka_ssl_key_password = Some(value),
            _ => {}
        }
        Ok(())
    }

    fn is_empty(&self) -> bool {
        self.config_enc_key.is_none()
            && self.config_enc_key_previous.is_none()
            && self.backup_encryption_key.is_none()
            && self.backup_encryption_key_previous.is_none()
            && self.mq_rabbitmq_url.is_none()
            && self.mq_nats_url.is_none()
            && self.mq_kafka_sasl_password.is_none()
            && self.mq_kafka_ssl_key_password.is_none()
    }
}

fn apply_resolved(
    settings: &mut Settings,
    provider: SecretsProvider,
    resolved: ResolvedSecrets,
) -> anyhow::Result<()> {
    if resolved.is_empty() {
        anyhow::bail!(
            "[secrets].provider = \"{}\" 未解析到任何受管密钥（config_enc_key / backup_encryption_key 等），拒绝静默启动",
            provider.as_str()
        );
    }
    let mut names: Vec<&'static str> = Vec::with_capacity(8);
    if let Some(v) = resolved.config_enc_key {
        settings.config_enc_key = v;
        names.push("config_enc_key");
    }
    if let Some(v) = resolved.config_enc_key_previous {
        settings.config_enc_key_previous = v;
        names.push("config_enc_key_previous");
    }
    if let Some(v) = resolved.backup_encryption_key {
        settings.backup.encryption_key = v;
        names.push("backup_encryption_key");
    }
    if let Some(v) = resolved.backup_encryption_key_previous {
        settings.backup.encryption_key_previous = v;
        names.push("backup_encryption_key_previous");
    }
    if let Some(v) = resolved.mq_rabbitmq_url {
        settings.mq.rabbitmq.url = v;
        names.push("mq_rabbitmq_url");
    }
    if let Some(v) = resolved.mq_nats_url {
        settings.mq.nats.url = v;
        names.push("mq_nats_url");
    }
    if let Some(v) = resolved.mq_kafka_sasl_password {
        settings.mq.kafka.sasl_password = v;
        names.push("mq_kafka_sasl_password");
    }
    if let Some(v) = resolved.mq_kafka_ssl_key_password {
        settings.mq.kafka.ssl_key_password = v;
        names.push("mq_kafka_ssl_key_password");
    }
    // b649：解析发生在 logger 初始化之前，此处只暂存键名，由 initialize::run 在日志
    // 订阅者就绪后统一输出（否则启动日志会丢失）；不得把密钥值写入任何日志/字段。
    settings.resolved_secret_key_names = names.iter().map(|s| (*s).to_string()).collect();
    Ok(())
}

fn read_secret_file(path: &std::path::Path, label: &str) -> anyhow::Result<Option<String>> {
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            anyhow::bail!("密钥文件 {label} 不可访问（{}）", e.kind());
        }
    };
    if !meta.is_file() {
        anyhow::bail!("密钥文件 {label} 不是普通文件");
    }
    if meta.len() > MAX_SECRET_FILE_BYTES {
        anyhow::bail!("密钥文件 {label} 超过 {} 字节上限", MAX_SECRET_FILE_BYTES);
    }
    let raw = fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("密钥文件 {label} 读取失败（{}）", e.kind()))?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        anyhow::bail!("密钥文件 {label} 为空，拒绝以空值覆盖");
    }
    Ok(Some(trimmed.to_string()))
}

fn load_file_provider(settings: &Settings) -> anyhow::Result<ResolvedSecrets> {
    let dir = settings.secrets.file_dir.trim();
    if dir.is_empty() {
        anyhow::bail!("[secrets].provider = \"file\" 时必须配置 [secrets].file_dir");
    }
    let meta = fs::metadata(dir)
        .map_err(|e| anyhow::anyhow!("[secrets].file_dir 不可访问（{}）", e.kind()))?;
    if !meta.is_dir() {
        anyhow::bail!("[secrets].file_dir 不是目录");
    }
    let base = std::path::Path::new(dir);
    let mut resolved = ResolvedSecrets::default();
    for name in SECRET_FILE_NAMES {
        let path = base.join(name);
        if let Some(value) = read_secret_file(&path, name)? {
            resolved.set(name, value)?;
        }
    }
    Ok(resolved)
}

/// 校验 Vault 地址：https 必选；http 仅允许回环主机（本地联调），禁止带 userinfo。
fn validate_vault_addr(raw: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        anyhow::bail!("[secrets].provider = \"vault\" 时必须配置 vault_addr（或 VAULT_ADDR）");
    }
    let url = reqwest::Url::parse(trimmed)
        .map_err(|_| anyhow::anyhow!("[secrets].vault_addr 不是合法 URL"))?;
    if !url.username().is_empty() || url.password().is_some() {
        anyhow::bail!(
            "[secrets].vault_addr 不得包含用户名或密码（Token 请走 vault_token/vault_token_file）"
        );
    }
    if url.query().is_some() || url.fragment().is_some() {
        anyhow::bail!("[secrets].vault_addr 不得带 query 或 fragment");
    }
    match url.scheme() {
        "https" => Ok(trimmed.to_string()),
        "http" => {
            let host = url.host_str().unwrap_or("");
            let loopback = matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]");
            if !loopback {
                anyhow::bail!(
                    "[secrets].vault_addr 使用 http 仅允许回环地址（localhost/127.0.0.1/::1）；远程 Vault 必须走 https，以免 Token 明文外发"
                );
            }
            Ok(trimmed.to_string())
        }
        other => {
            anyhow::bail!("[secrets].vault_addr 不支持的协议 `{other}`（仅 https；回环允许 http）")
        }
    }
}

fn validate_vault_component(label: &str, raw: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim().trim_matches('/');
    if trimmed.is_empty() {
        anyhow::bail!("[secrets].{label} 不能为空");
    }
    let ok_chars = trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/'));
    let bad_segment = trimmed
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..");
    if !ok_chars || bad_segment {
        anyhow::bail!("[secrets].{label} 只允许字母/数字/`_`/`-`/`.`/`/`，且不得含空段或 `..`");
    }
    Ok(trimmed.to_string())
}

fn resolve_vault_token(cfg: &SecretsConfig) -> anyhow::Result<String> {
    let token = cfg.vault_token.trim();
    let token_file = cfg.vault_token_file.trim();
    if !token.is_empty() && !token_file.is_empty() {
        anyhow::bail!("[secrets] vault_token 与 vault_token_file 只能二选一（当前同时配置）");
    }
    if !token.is_empty() {
        return Ok(token.to_string());
    }
    if token_file.is_empty() {
        anyhow::bail!(
            "[secrets].provider = \"vault\" 时必须配置 vault_token 或 vault_token_file（也可用 VAULT_TOKEN / VAULT_TOKEN_FILE）"
        );
    }
    let meta = fs::metadata(token_file)
        .map_err(|e| anyhow::anyhow!("vault_token_file 不可访问（{}）", e.kind()))?;
    if !meta.is_file() {
        anyhow::bail!("vault_token_file 不是普通文件");
    }
    if meta.len() > MAX_SECRET_FILE_BYTES {
        anyhow::bail!("vault_token_file 超过 {} 字节上限", MAX_SECRET_FILE_BYTES);
    }
    let raw = fs::read_to_string(token_file)
        .map_err(|e| anyhow::anyhow!("vault_token_file 读取失败（{}）", e.kind()))?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        anyhow::bail!("vault_token_file 内容为空");
    }
    Ok(trimmed.to_string())
}

/// 从 Vault KV v2 响应 JSON 提取受管密钥（缺省槽位保持 None；b685 起含 MQ broker URL）。
fn parse_vault_kv_v2_body(body: &[u8]) -> anyhow::Result<ResolvedSecrets> {
    if body.len() > MAX_VAULT_BODY_BYTES {
        anyhow::bail!("Vault 响应体超过 {} 字节上限", MAX_VAULT_BODY_BYTES);
    }
    let json: serde_json::Value =
        serde_json::from_slice(body).map_err(|_| anyhow::anyhow!("Vault 响应不是合法 JSON"))?;
    let data = json
        .get("data")
        .and_then(|d| d.get("data"))
        .and_then(|d| d.as_object())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "Vault KV v2 响应缺少 data.data 对象（请确认 vault_mount 为 KV v2 挂载）"
            )
        })?;
    let mut resolved = ResolvedSecrets::default();
    for name in SECRET_FILE_NAMES {
        match data.get(name) {
            None | Some(serde_json::Value::Null) => {}
            Some(serde_json::Value::String(s)) => resolved.set(name, s.clone())?,
            Some(_) => anyhow::bail!("Vault 返回的 `{name}` 不是字符串"),
        }
    }
    Ok(resolved)
}

async fn fetch_vault_secrets(settings: &Settings) -> anyhow::Result<ResolvedSecrets> {
    let cfg = &settings.secrets;
    let addr = validate_vault_addr(&cfg.vault_addr)?;
    let token = resolve_vault_token(cfg)?;
    let mount = validate_vault_component("vault_mount", &cfg.vault_mount)?;
    let path = validate_vault_component("vault_path", &cfg.vault_path)?;
    if cfg.vault_timeout_secs == 0 || cfg.vault_timeout_secs > 120 {
        anyhow::bail!(
            "[secrets].vault_timeout_secs 必须在 1..=120 之间（当前 {}）",
            cfg.vault_timeout_secs
        );
    }
    let url = format!("{addr}/v1/{mount}/data/{path}");

    let client = crate::common::outbound_client::build_with_policy(
        "secrets:vault",
        &settings.egress_tls,
        |b| {
            b.timeout(Duration::from_secs(cfg.vault_timeout_secs))
                // 禁止跟随重定向：X-Vault-Token 是长期凭据，不能被 302 带去别的主机
                .redirect(reqwest::redirect::Policy::none())
        },
    )
    .map_err(|e| anyhow::anyhow!("Vault 客户端构造失败: {e}"))?;

    let mut req = client
        .get(&url)
        .header(reqwest::header::ACCEPT, "application/json")
        .header("X-Vault-Token", token);
    let namespace = cfg.vault_namespace.trim();
    if !namespace.is_empty() {
        req = req.header("X-Vault-Namespace", namespace);
    }

    let mut guard = OutboundGuard::start("secrets:vault");
    let mut resp = req.send().await.map_err(|e| {
        // 不把 URL（可能含内网主机名）与 token 带进错误文案
        if e.is_timeout() {
            anyhow::anyhow!("读取 Vault 密钥超时（>{}s）", cfg.vault_timeout_secs)
        } else {
            anyhow::anyhow!("读取 Vault 密钥失败（网络错误）")
        }
    })?;
    let status = resp.status();
    if !status.is_success() {
        anyhow::bail!(
            "读取 Vault 密钥失败（HTTP {}；请检查 vault_token 权限与 mount/path）",
            status.as_u16()
        );
    }
    if let Some(len) = resp.content_length()
        && len > MAX_VAULT_BODY_BYTES as u64
    {
        anyhow::bail!("Vault 响应体超过 {} 字节上限", MAX_VAULT_BODY_BYTES);
    }
    // 按块累积并在累积过程中限流：仅检查 Content-Length 挡不住 chunked / 无长度头的
    // 超大响应（恶意或配置错误的 Vault 端点可把进程内存打满）。
    let mut body: Vec<u8> = Vec::new();
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                if body.len().saturating_add(chunk.len()) > MAX_VAULT_BODY_BYTES {
                    anyhow::bail!("Vault 响应体超过 {} 字节上限", MAX_VAULT_BODY_BYTES);
                }
                body.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(e) => {
                if e.is_timeout() {
                    anyhow::bail!("读取 Vault 响应超时（>{}s）", cfg.vault_timeout_secs);
                }
                anyhow::bail!("读取 Vault 响应失败（网络错误）");
            }
        }
    }
    guard.succeeded();
    parse_vault_kv_v2_body(&body)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(dir: &std::path::Path, name: &str, content: &str) {
        fs::write(dir.join(name), content).expect("write secret fixture");
    }

    fn unique_tmp_dir(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("stepby-b649-{tag}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn base_settings() -> Settings {
        toml::from_str(include_str!("../../config/config.toml.example"))
            .expect("config.toml.example 应可解析")
    }

    #[test]
    fn file_provider_reads_all_four_slots_and_trims_newlines() {
        let dir = unique_tmp_dir("file-ok");
        write(
            &dir,
            "config_enc_key",
            "  file-master-key-0123456789abcdef  \n",
        );
        write(
            &dir,
            "config_enc_key_previous",
            "prev-master-key-0123456789abcdef\n",
        );
        write(
            &dir,
            "backup_encryption_key",
            "backup-key-0123456789abcdef-xyz\n",
        );
        let mut settings = base_settings();
        settings.secrets = SecretsConfig {
            provider: "file".to_string(),
            file_dir: dir.to_string_lossy().to_string(),
            ..Default::default()
        };
        settings.config_enc_key = "env-should-be-overridden".to_string();

        resolve_external_secrets_sync(&mut settings).expect("file provider should resolve");

        assert_eq!(settings.config_enc_key, "file-master-key-0123456789abcdef");
        assert_eq!(
            settings.config_enc_key_previous,
            "prev-master-key-0123456789abcdef"
        );
        assert_eq!(
            settings.backup.encryption_key,
            "backup-key-0123456789abcdef-xyz"
        );
        assert!(settings.backup.encryption_key_previous.is_empty());
        // b649：解析结果只暂存键名，供 initialize 在 logger 就绪后输出启动日志；
        // 顺序与 apply_resolved 的固定顺序一致，且不含任何密钥值。
        assert_eq!(
            settings.resolved_secret_key_names,
            vec![
                "config_enc_key".to_string(),
                "config_enc_key_previous".to_string(),
                "backup_encryption_key".to_string(),
            ]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_provider_reads_mq_broker_urls_without_logging_values() {
        let dir = unique_tmp_dir("file-mq");
        write(
            &dir,
            "mq_rabbitmq_url",
            "amqp://user:file-rabbit-secret@mq.local:5672/%2f\n",
        );
        write(
            &dir,
            "mq_nats_url",
            "nats://user:file-nats-secret@nats.local:4222\n",
        );
        write(&dir, "mq_kafka_sasl_password", "file-kafka-sasl-secret\n");
        write(&dir, "mq_kafka_ssl_key_password", "file-kafka-key-secret\n");
        let mut settings = base_settings();
        settings.secrets = SecretsConfig {
            provider: "file".to_string(),
            file_dir: dir.to_string_lossy().to_string(),
            ..Default::default()
        };
        resolve_external_secrets_sync(&mut settings).expect("file provider should resolve MQ URLs");
        assert_eq!(
            settings.mq.rabbitmq.url,
            "amqp://user:file-rabbit-secret@mq.local:5672/%2f"
        );
        assert_eq!(
            settings.mq.nats.url,
            "nats://user:file-nats-secret@nats.local:4222"
        );
        assert_eq!(settings.mq.kafka.sasl_password, "file-kafka-sasl-secret");
        assert_eq!(settings.mq.kafka.ssl_key_password, "file-kafka-key-secret");
        assert_eq!(
            settings.resolved_secret_key_names,
            vec![
                "mq_rabbitmq_url".to_string(),
                "mq_nats_url".to_string(),
                "mq_kafka_sasl_password".to_string(),
                "mq_kafka_ssl_key_password".to_string(),
            ]
        );
        let dbg = format!("{:?}", settings.mq);
        assert!(
            !dbg.contains("file-rabbit-secret")
                && !dbg.contains("file-nats-secret")
                && !dbg.contains("file-kafka-sasl-secret")
                && !dbg.contains("file-kafka-key-secret")
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_provider_without_any_key_fails_closed() {
        let dir = unique_tmp_dir("file-empty");
        let mut settings = base_settings();
        settings.secrets = SecretsConfig {
            provider: "file".to_string(),
            file_dir: dir.to_string_lossy().to_string(),
            ..Default::default()
        };
        let err = resolve_external_secrets_sync(&mut settings).unwrap_err();
        assert!(
            err.to_string().contains("未解析到任何受管密钥"),
            "err={err}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_provider_rejects_empty_secret_file() {
        let dir = unique_tmp_dir("file-blank");
        write(&dir, "config_enc_key", "  \n");
        let mut settings = base_settings();
        settings.secrets = SecretsConfig {
            provider: "file".to_string(),
            file_dir: dir.to_string_lossy().to_string(),
            ..Default::default()
        };
        let err = resolve_external_secrets_sync(&mut settings).unwrap_err();
        assert!(err.to_string().contains("为空"), "err={err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn vault_addr_requires_tls_except_loopback() {
        assert!(validate_vault_addr("https://vault.example:8200").is_ok());
        assert!(validate_vault_addr("http://127.0.0.1:8200").is_ok());
        assert!(validate_vault_addr("http://localhost:8200").is_ok());
        let err = validate_vault_addr("http://vault.internal:8200").unwrap_err();
        assert!(err.to_string().contains("https"), "err={err}");
        assert!(validate_vault_addr("https://user:pass@vault.example").is_err());
        assert!(validate_vault_addr("https://vault.example/?x=1").is_err());
    }

    #[test]
    fn vault_component_rejects_path_traversal() {
        assert_eq!(
            validate_vault_component("vault_path", "stepby/prod").unwrap(),
            "stepby/prod"
        );
        assert!(validate_vault_component("vault_path", "../secret").is_err());
        assert!(validate_vault_component("vault_path", "a//b").is_err());
        assert!(validate_vault_component("vault_mount", "").is_err());
    }

    #[test]
    fn vault_kv_v2_body_parses_only_known_slots() {
        let body = br#"{"data":{"data":{"config_enc_key":"k1-strong-0123456789abcdef-012345","backup_encryption_key":"k2-strong-0123456789abcdef-012345","extra":"ignored"}}}"#;
        let parsed = parse_vault_kv_v2_body(body).expect("valid kv v2 body");
        assert_eq!(
            parsed.config_enc_key.as_deref(),
            Some("k1-strong-0123456789abcdef-012345")
        );
        assert_eq!(
            parsed.backup_encryption_key.as_deref(),
            Some("k2-strong-0123456789abcdef-012345")
        );
        assert!(parsed.config_enc_key_previous.is_none());
    }

    #[test]
    fn vault_kv_v2_body_rejects_missing_data_object() {
        let err = parse_vault_kv_v2_body(br#"{"data":{"config_enc_key":"x"}}"#).unwrap_err();
        assert!(err.to_string().contains("data.data"), "err={err}");
    }

    #[test]
    fn vault_kv_v2_body_rejects_non_string_secret() {
        let err =
            parse_vault_kv_v2_body(br#"{"data":{"data":{"config_enc_key":123}}}"#).unwrap_err();
        assert!(err.to_string().contains("不是字符串"), "err={err}");
    }

    #[test]
    fn vault_kv_v2_body_rejects_oversized_body() {
        let mut body = vec![b' '; MAX_VAULT_BODY_BYTES + 1];
        body[0] = b'{';
        let err = parse_vault_kv_v2_body(&body).unwrap_err();
        assert!(err.to_string().contains("超过"), "err={err}");
    }

    /// 起一个只接受 1 个连接的本地 HTTP 服务，返回 `(base_url, JoinHandle<原始请求文本>)`。
    async fn spawn_one_shot_http_server(
        response_head: &'static str,
        response_body: &'static str,
    ) -> (String, tokio::task::JoinHandle<String>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let handle = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut buf = vec![0u8; 16 * 1024];
            let n = stream.read(&mut buf).await.expect("read request");
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let resp = format!(
                "HTTP/1.1 {response_head}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
                response_body.len()
            );
            stream.write_all(resp.as_bytes()).await.expect("write");
            stream.shutdown().await.ok();
            req
        });
        (format!("http://{addr}"), handle)
    }

    fn vault_settings(addr: String) -> Settings {
        let mut settings = base_settings();
        settings.secrets = SecretsConfig {
            provider: "vault".to_string(),
            vault_addr: addr,
            vault_token: "test-vault-token".to_string(),
            vault_namespace: "team-a".to_string(),
            vault_mount: "secret".to_string(),
            vault_path: "stepby".to_string(),
            vault_timeout_secs: 5,
            ..Default::default()
        };
        settings
    }

    #[tokio::test]
    async fn vault_provider_fetches_kv_v2_over_real_http_and_sends_token() {
        let body = r#"{"data":{"data":{"config_enc_key":"vault-master-0123456789abcdef-xyz","backup_encryption_key":"vault-backup-0123456789abcdef-xyz"}}}"#;
        let (addr, server) = spawn_one_shot_http_server("200 OK", body).await;
        let mut settings = vault_settings(addr);

        resolve_external_secrets_async(&mut settings)
            .await
            .expect("vault provider should fetch and parse");

        let req = server.await.expect("server join");
        let lower = req.to_ascii_lowercase();
        assert!(
            req.starts_with("GET /v1/secret/data/stepby HTTP/1.1"),
            "请求行不符: {req}"
        );
        assert!(
            lower.contains("\r\nx-vault-token: test-vault-token"),
            "缺少 token 头: {req}"
        );
        assert!(
            lower.contains("\r\nx-vault-namespace: team-a"),
            "缺少 namespace 头: {req}"
        );
        assert_eq!(settings.config_enc_key, "vault-master-0123456789abcdef-xyz");
        assert_eq!(
            settings.backup.encryption_key,
            "vault-backup-0123456789abcdef-xyz"
        );
    }

    #[tokio::test]
    async fn vault_provider_does_not_follow_redirects() {
        let (addr, server) = spawn_one_shot_http_server(
            "302 Found\r\nLocation: http://127.0.0.1:1/steal\r\nX-Error: redirect",
            "",
        )
        .await;
        let mut settings = vault_settings(addr);

        let err = resolve_external_secrets_async(&mut settings)
            .await
            .unwrap_err();

        let req = server.await.expect("server join");
        assert!(req.starts_with("GET /v1/secret/data/stepby "), "{req}");
        assert!(
            err.to_string().contains("HTTP 302"),
            "重定向必须被当作失败而不是跟随: {err}"
        );
        assert!(settings.config_enc_key.is_empty());
    }

    #[tokio::test]
    async fn vault_provider_reports_non_2xx_as_error() {
        let (addr, server) = spawn_one_shot_http_server(
            "403 Forbidden\r\nX-Error: denied",
            "{\"errors\":[\"denied\"]}",
        )
        .await;
        let mut settings = vault_settings(addr);

        let err = resolve_external_secrets_async(&mut settings)
            .await
            .unwrap_err();

        let _ = server.await.expect("server join");
        assert!(err.to_string().contains("HTTP 403"), "err={err}");
    }
}
