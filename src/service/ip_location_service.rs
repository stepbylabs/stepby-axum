//! IP 归属地库管理服务
//!
//! 职责：
//! - 从 MaxMind 官方或 P3TERX 镜像下载 mmdb 文件
//! - 解压 tar.gz 并提取 .mmdb 文件
//! - SHA256 校验文件完整性
//! - 验证 mmdb 文件有效性（尝试打开）
//! - 原子替换旧文件（备份 → rename）
//! - 调用 IpLocator::reload() 热加载
//! - 记录更新日志到 sys_ip_location_log 表
//!
//! 依赖：reqwest（HTTP 下载）、flate2 + tar（解压）、sha2（校验）、aes-gcm（License Key 加解密）

use std::sync::Arc;

use sea_orm::{DatabaseConnection, TransactionTrait};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use utoipa::ToSchema;

use crate::common::error::ServiceError;
use crate::config::Settings;
use crate::shared_store::SharedStore;
use crate::utils::crypto::{decrypt_config_value, encrypt_config_value};
use crate::utils::ip_location::{IpLocator, file_label};

/// IP 库更新源类型
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum UpdateSource {
    /// MaxMind 官方下载（需 Account ID + License Key）
    Maxmind,
    /// P3TERX GitHub 镜像（免 License Key）
    P3terx,
}

impl std::fmt::Display for UpdateSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UpdateSource::Maxmind => write!(f, "maxmind"),
            UpdateSource::P3terx => write!(f, "p3terx"),
        }
    }
}

impl std::str::FromStr for UpdateSource {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "maxmind" => Ok(UpdateSource::Maxmind),
            "p3terx" => Ok(UpdateSource::P3terx),
            _ => Err(crate::tr!("error.ip_location.unknown_source_type", s = s)),
        }
    }
}

/// IP 库状态信息
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IpLocationStatus {
    /// mmdb 文件是否存在
    pub mmdb_loaded: bool,
    /// mmdb 文件路径
    pub mmdb_path: String,
    /// mmdb 文件大小（字节）
    pub mmdb_size: u64,
    /// mmdb 文件最后修改时间（Unix 时间戳，秒）
    pub mmdb_modified: i64,
    /// 是否已启用双库模式（ip2region xdb）
    pub xdb_enabled: bool,
    /// xdb 文件是否存在
    pub xdb_loaded: bool,
    /// xdb 文件路径
    pub xdb_path: String,
    /// xdb 文件大小（字节）
    pub xdb_size: u64,
    /// xdb 文件最后修改时间
    pub xdb_modified: i64,
    /// 自动更新 cron 表达式
    pub auto_update_cron: String,
    /// 当前配置的更新源（maxmind / p3terx）
    pub current_source: String,
    /// MaxMind Account ID 是否已配置
    pub maxmind_account_id_configured: bool,
    /// MaxMind License Key 是否已配置
    pub maxmind_license_key_configured: bool,
    /// 管理配置**是否真的读到了**（b145 · N-144-I）。
    ///
    /// `false` 时下面的更新源与四个凭据字段全是默认值，界面**不得**据此显示"未启用/未配置"——
    /// 那是把"读不出来"显示成"没有这件事"（AGENTS ㊷）。
    pub config_available: bool,
    /// 库里是否有 Account ID 密文
    pub account_id_present: bool,
    /// Account ID 有密文但解不开
    pub account_id_unreadable: bool,
    /// 库里是否有 License Key 密文
    pub license_key_present: bool,
    /// License Key 有密文但解不开
    pub license_key_unreadable: bool,
}

/// 更新结果
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UpdateResult {
    /// 是否成功
    pub success: bool,
    /// 耗时（秒）
    pub elapsed_seconds: f64,
    /// 更新源
    pub source: String,
    /// 新文件大小（字节）
    pub new_size: u64,
    /// 新文件 SHA256
    pub new_sha256: String,
    /// 旧文件大小（字节，0 表示之前无文件）
    pub old_size: u64,
    /// 消息
    pub message: String,
    /// 时间戳
    pub timestamp: String,
}

/// IP 库管理配置（从 sys_config 表读取）
#[derive(Debug, Clone)]
pub struct IpLocationConfig {
    /// 更新源（maxmind / p3terx）
    pub update_source: String,
    /// MaxMind Account ID（明文，从加密存储解密）
    pub maxmind_account_id: String,
    /// MaxMind License Key（明文，从加密存储解密）
    pub maxmind_license_key: String,
    /// 是否启用自动更新
    pub auto_update_enabled: bool,
    /// 库里**有** Account ID 密文。与"能不能解密出来"是两件事（b145 · N-144-I）。
    pub account_id_present: bool,
    /// Account ID 有密文但解不开：`CONFIG_ENC_KEY` 缺失 / 主密钥已轮换 / 密文损坏。
    ///
    /// 改造前它与"从来没配过"逐字段同形（解密失败折成空串 ⇒ 界面显示"未配置"），
    /// 于是运维会去重填一个本来就在库里的凭据，而真故障（主密钥不匹配）没人看见。
    /// 按字段分开而不是合并成一位：一个坏不代表两个坏，界面不得连带报另一个。
    pub account_id_unreadable: bool,
    /// 库里**有** License Key 密文
    pub license_key_present: bool,
    /// License Key 有密文但解不开
    pub license_key_unreadable: bool,
}

impl IpLocationConfig {
    /// 任一凭据"存了但解不开"。保存与更新两条闸都用它：写侧必须判这个事实，
    /// 不得拿空串当"用户没配"（AGENTS b133 ①：读失败不得驱动一次写）。
    pub fn any_credential_unreadable(&self) -> bool {
        self.account_id_unreadable || self.license_key_unreadable
    }
}

/// 凭据三态的判据（b145 · N-144-I）：`(可用明文, 库里有密文, 有密文但解不开)`。
///
/// 之所以单独成函数：`read_config` 需要 DB 与主密钥，三态本身却只由两个事实决定
/// （密文在不在、解不解得开）。让它可被直接喂进单测，而不是"看起来对"。
/// 方向取 fail-closed：解不开 ⇒ 可用明文为空（写路径必须自己判 unreadable 那一位，
/// 不得拿空串当"用户没配"）。
fn credential_outcome(
    cipher: &str,
    master_key: &str,
    decrypt: fn(&str, &str) -> anyhow::Result<String>,
) -> (String, bool, bool) {
    if cipher.is_empty() {
        return (String::new(), false, false);
    }
    if master_key.is_empty() {
        return (String::new(), true, true);
    }
    match decrypt(cipher, master_key) {
        Ok(value) => (value, true, false),
        Err(_) => (String::new(), true, true),
    }
}

/// 默认配置值
impl Default for IpLocationConfig {
    fn default() -> Self {
        Self {
            update_source: "p3terx".to_string(),
            maxmind_account_id: String::new(),
            maxmind_license_key: String::new(),
            auto_update_enabled: false,
            account_id_present: false,
            account_id_unreadable: false,
            license_key_present: false,
            license_key_unreadable: false,
        }
    }
}

/// sys_config 表中的 key 常量
/// `sys_config.config_value` 的列宽上限（迁移 `m20250711_000001_init.rs:1512`）。
///
/// 加密信封（`enc3:k1:` + base64(salt+nonce+ct+tag)）约为明文的 1.7 倍，200 字符的
/// MaxMind License Key 会到 330+ 字符 ⇒ PG/MySQL 直接 22001/1406。保存前必须按加密后
/// 长度判定（SQLite 不校验列宽，只有真实库才暴露）。
pub const MAX_CONFIG_VALUE_LEN: usize = 255;

pub const CONFIG_KEY_UPDATE_SOURCE: &str = "ip_location.update_source";
pub const CONFIG_KEY_MAXMIND_ACCOUNT_ID: &str = "ip_location.maxmind_account_id";
pub const CONFIG_KEY_MAXMIND_LICENSE_KEY: &str = "ip_location.maxmind_license_key";
pub const CONFIG_KEY_AUTO_UPDATE_ENABLED: &str = "ip_location.auto_update_enabled";

/// 镜像下载（mmdb / GeoLite 归档）的客户端超时（秒）。
///
/// 与 [`crate::service::sys_backup_service::BACKUP_TIMEOUT_SECS`] 同属"服务端同步长任务"，
/// 因此同样是 `middleware::request_timeout` 长任务档的派生输入；两处下载共用这一个常量，
/// 不再各写一个 `300`（同一件事写两遍就有两个严格度，AGENTS ㉘）。
pub const IP_DOWNLOAD_TIMEOUT_SECS: u64 = 300;

/// 下载响应的内存硬上限（256 MiB，b544）：GeoLite2-City 归档约 70 MiB；超限说明镜像
/// 异常或恶意，必须在流式读取阶段中止，不能先读进内存再判断。
pub const IP_DB_DOWNLOAD_MAX_BYTES: usize = 256 * 1024 * 1024;
/// 单个 `.mmdb` 条目解压后的硬上限（128 MiB，b544）：防御 tar.gz 解压炸弹。
pub const MAX_MMDB_EXTRACT_BYTES: usize = 128 * 1024 * 1024;
/// tar.gz 解压流累计字节硬上限（512 MiB，b544）：防归档里塞入海量无关条目耗尽 CPU/IO。
pub const MAX_TAR_GZ_UNPACKED_BYTES: usize = 512 * 1024 * 1024;

/// P3TERX 镜像下载 URL（直接提供 .mmdb 文件，无需解压）
const P3TERX_URL: &str =
    "https://github.com/P3TERX/GeoLite.mmdb/releases/latest/download/GeoLite2-City.mmdb";

/// MaxMind 官方下载 URL 模板（tar.gz 格式，需解压）
/// 实际请求使用 HTTP Basic Auth：username=account_id, password=license_key
const MAXMIND_URL: &str =
    "https://download.maxmind.com/geoip/databases/GeoLite2-City/download?suffix=tar.gz";

/// IP 归属地库管理服务
#[derive(Clone)]
pub struct IpLocationService {
    db: DatabaseConnection,
    store: Arc<dyn SharedStore>,
    config: Arc<Settings>,
    ip_locator: Arc<IpLocator>,
}

impl IpLocationService {
    pub fn new(
        db: DatabaseConnection,
        store: Arc<dyn SharedStore>,
        config: Arc<Settings>,
        ip_locator: Arc<IpLocator>,
    ) -> Self {
        Self {
            db,
            store,
            config,
            ip_locator,
        }
    }

    /// 获取自动更新 cron 表达式（供调度器注册时使用）
    pub fn auto_update_cron(&self) -> &str {
        &self.config.ip_location.auto_update_cron
    }

    /// 从 sys_config 表读取 IP 库管理配置（自动解密敏感字段）
    ///
    /// 若 CONFIG_ENC_KEY 未配置，加密字段返回空字符串（fail-closed）
    pub async fn read_config(&self) -> anyhow::Result<IpLocationConfig> {
        let master_key = &self.config.config_enc_key;

        let source = self.read_config_value(CONFIG_KEY_UPDATE_SOURCE).await?;
        let account_id_enc = self
            .read_config_value(CONFIG_KEY_MAXMIND_ACCOUNT_ID)
            .await?;
        let license_key_enc = self
            .read_config_value(CONFIG_KEY_MAXMIND_LICENSE_KEY)
            .await?;
        let auto_update = self
            .read_config_value(CONFIG_KEY_AUTO_UPDATE_ENABLED)
            .await?;

        // b145（N-144-I）：凭据是**三态**，不是布尔。单独抽成纯函数是为了让三态可被证伪——
        // 改造前"解不开"与"没存"都落成同一个空串，界面上便只剩"未配置"一种读法。
        let (account_id, acc_present, acc_unreadable) =
            credential_outcome(&account_id_enc, master_key, decrypt_config_value);
        let (license_key, lic_present, lic_unreadable) =
            credential_outcome(&license_key_enc, master_key, decrypt_config_value);
        if acc_unreadable {
            tracing::warn!("MaxMind Account ID 已存储但无法解密（主密钥缺失、已轮换或密文损坏）");
        }
        if lic_unreadable {
            tracing::warn!("MaxMind License Key 已存储但无法解密（主密钥缺失、已轮换或密文损坏）");
        }

        Ok(IpLocationConfig {
            update_source: if source.is_empty() {
                "p3terx".to_string()
            } else {
                source
            },
            maxmind_account_id: account_id,
            maxmind_license_key: license_key,
            auto_update_enabled: auto_update == "true",
            account_id_present: acc_present,
            account_id_unreadable: acc_unreadable,
            license_key_present: lic_present,
            license_key_unreadable: lic_unreadable,
        })
    }

    /// 保存 IP 库管理配置到 sys_config 表（自动加密敏感字段）
    ///
    /// b145 把两个凭据参数改成 `Option<&str>`，因为改造前它们只有一个语义（空串＝清空），
    /// 而调用方其实有两种完全不同的意图：
    /// - `None` ⇒ **这一列不碰**。读侧（[`Self::read_config`]）交回的是**解密后的明文**，
    ///   密文解不开时它是空串——于是旧写法里"字段留空就沿用原值"这句话，在密文损坏或主密钥
    ///   轮换过的库里恰好会把唯一还有救的密文覆盖成空：**读失败驱动了一次写**（AGENTS b133 ①）。
    ///   现在"不动"是一条真实的写路径，不再是一句假设。
    /// - `Some("")` ⇒ 显式清空（管理端勾了"清空已存储凭据"）。
    /// - `Some(v)`（非空）⇒ 加密后写入。
    pub async fn save_config(
        &self,
        source: &str,
        account_id: Option<&str>,
        license_key: Option<&str>,
        auto_update: bool,
    ) -> Result<(), ServiceError> {
        let master_key = &self.config.config_enc_key;

        // G-14 fail-closed 收口：CONFIG_ENC_KEY 未配置时**拒绝保存**敏感凭据（此前
        // 为明文落库 + WARN 的 fail-open）。运行期保存是管理员主动操作，给出明确
        // 错误比静默明文更安全（"关闭态即安全态"）；启动回填（v5-E6）只兜底存量
        // 明文行，不构成对继续产生明文的许可。
        // b145 把这道闸收窄到"真的要写一份非空凭据"：`None`（不动）与 `Some("")`（清空）
        // 都不产生明文，原先连"只翻自动更新开关"也要先配密钥，是把安全闸用成了挡路闸，
        // 反而逼人绕过管理端去手改参数表。
        let storing_credential = matches!(account_id, Some(v) if !v.is_empty())
            || matches!(license_key, Some(v) if !v.is_empty());
        if storing_credential && master_key.is_empty() {
            return Err(anyhow::anyhow!(
                "CONFIG_ENC_KEY 未配置：拒绝以明文存储 MaxMind 凭据。请先在环境变量配置 ≥32 字符的 CONFIG_ENC_KEY 后重试"
            )
            .into());
        }

        // 加密敏感字段（v3 信封，enc3:k1）；None 一律不写这一列
        let account_id_stored = match account_id {
            None => None,
            Some("") => Some(String::new()),
            Some(v) => Some(encrypt_config_value(v, master_key)?),
        };

        let license_key_stored = match license_key {
            None => None,
            Some("") => Some(String::new()),
            Some(v) => Some(encrypt_config_value(v, master_key)?),
        };

        // b584：与 `SysConfigService::set_platform_values` 共用参数配置写闸——IP 库保存与
        // 管理面参数新增/编辑/删除、其它平台键批量写互斥，避免改名/删除交错或旧快照覆盖。
        let _config_guard = crate::common::write_guard::acquire_config_write(&self.store).await?;

        // b284：4 个键的 upsert 必须同事务。原实现各自独立提交，中途失败留下
        // "update_source 已是 maxmind、account_id 已换新、license_key 还是旧值"
        // 的半保存配置——界面两项都显示已配置，实际凭据不是一对，IP 库更新持续 401，
        // 且重试保存会再次失败在同一处。事务让四项同生共死。
        let txn = self.db.begin().await?;
        let mut written_keys: Vec<&str> =
            vec![CONFIG_KEY_UPDATE_SOURCE, CONFIG_KEY_AUTO_UPDATE_ENABLED];
        self.upsert_config_value_conn(&txn, CONFIG_KEY_UPDATE_SOURCE, source, "IP 库更新源")
            .await?;
        if let Some(stored) = &account_id_stored {
            self.upsert_config_value_conn(
                &txn,
                CONFIG_KEY_MAXMIND_ACCOUNT_ID,
                stored,
                "MaxMind Account ID（加密）",
            )
            .await?;
            written_keys.push(CONFIG_KEY_MAXMIND_ACCOUNT_ID);
        }
        if let Some(stored) = &license_key_stored {
            self.upsert_config_value_conn(
                &txn,
                CONFIG_KEY_MAXMIND_LICENSE_KEY,
                stored,
                "MaxMind License Key（加密）",
            )
            .await?;
            written_keys.push(CONFIG_KEY_MAXMIND_LICENSE_KEY);
        }
        self.upsert_config_value_conn(
            &txn,
            CONFIG_KEY_AUTO_UPDATE_ENABLED,
            if auto_update { "true" } else { "false" },
            "是否启用自动更新",
        )
        .await?;
        txn.commit().await?;

        // b584：平台层键直接落库后必须走统一的精确缓存失效（立即 DEL + 延迟二次删除），
        // 与参数配置管理面保持同一读后一致性，避免旧值继续服务到 300s TTL。
        crate::service::sys_config_service::SysConfigService::new(
            self.db.clone(),
            self.store.clone(),
        )
        .invalidate_platform_cache_keys(&written_keys)
        .await;

        Ok(())
    }

    /// 凭据加密信封是否放得进 `sys_config.config_value`（VARCHAR(255)）（b284）
    ///
    /// 必须在写库前判定：SQLite 不校验列宽，PG/MySQL 会在**第 3 条** upsert 上抛
    /// 22001/1406；即使有事务，用户看到的也只是通用 500，说不清"密钥太长"。
    /// 加密失败（如未配密钥）不在此拦截——交给 `save_config` 的 fail-closed 闸给出
    /// 更准确的原因。
    pub fn assert_credential_envelope_fits(
        &self,
        label: &str,
        plaintext: &str,
    ) -> Result<(), String> {
        ensure_envelope_fits(label, plaintext, &self.config.config_enc_key)
    }

    /// 查询当前 IP 库状态
    pub async fn get_status(&self) -> anyhow::Result<IpLocationStatus> {
        let mmdb_path = self.config.ip_location.mmdb_path.clone();
        let xdb_path = self.config.ip_location.xdb_path.clone();

        // 使用 spawn_blocking 包装同步 metadata 调用
        let mmdb_path_clone = mmdb_path.clone();
        let (_mmdb_exists, mmdb_size, mmdb_modified) =
            tokio::task::spawn_blocking(move || file_info(&mmdb_path_clone)).await?;
        let xdb_path_clone = xdb_path.clone();
        let (_xdb_exists, xdb_size, xdb_modified) =
            tokio::task::spawn_blocking(move || file_info(&xdb_path_clone)).await?;

        // b145（N-144-I）：配置读不出来时**不得**折成默认档。
        // 默认档与"确实没配"逐字段同形（auto_update_enabled=false、凭据全空），
        // 于是运维在状态页看到的是"功能未启用"，而真故障（sys_config 读失败）一个字都看不见。
        // 修法不是 `?` 上抛——那会把"文件信息"这一半**有用的**数据一起扔掉；
        // 而是带着"配置未取到"这个可区分标记返回，由界面分开展示。
        let (cfg, config_available) = match self.read_config().await {
            Ok(cfg) => (cfg, true),
            Err(e) => {
                tracing::warn!(
                    "IP 库状态：管理配置读取失败，本轮凭据/源字段按「未取到」呈现（原因：{e}）"
                );
                (IpLocationConfig::default(), false)
            }
        };

        Ok(IpLocationStatus {
            mmdb_loaded: self.ip_locator.is_loaded(),
            mmdb_path,
            mmdb_size,
            mmdb_modified,
            xdb_enabled: self.config.ip_location.xdb_enabled,
            xdb_loaded: self.ip_locator.is_xdb_loaded(),
            xdb_path,
            xdb_size,
            xdb_modified,
            auto_update_cron: self.config.ip_location.auto_update_cron.clone(),
            current_source: cfg.update_source,
            maxmind_account_id_configured: !cfg.maxmind_account_id.is_empty(),
            maxmind_license_key_configured: !cfg.maxmind_license_key.is_empty(),
            config_available,
            account_id_present: cfg.account_id_present,
            account_id_unreadable: cfg.account_id_unreadable,
            license_key_present: cfg.license_key_present,
            license_key_unreadable: cfg.license_key_unreadable,
        })
    }

    /// 将已校验的临时 mmdb 文件替换到正式路径（b588）。
    ///
    /// - `try_exists` 失败显式报错（不再 `unwrap_or(false)` 把探测失败折成「原文件不存在」）；
    /// - 旧文件存在时先清掉上次残留的 `.bak` 再备份（Windows 上 rename 目标已存在会失败）；
    /// - 替换失败只在**确实备份过旧文件**时恢复备份，避免把陈旧 `.bak` 误恢复成正式库；
    /// - 所有失败分支都会清理 `.tmp`，错误文案/日志只带文件名标签（C.9）。
    async fn swap_in_mmdb_file(mmdb_path: &str, temp_path: &str) -> anyhow::Result<()> {
        let backup_path = format!("{}.bak", mmdb_path);
        let had_existing = match tokio::fs::try_exists(mmdb_path).await {
            Ok(exists) => exists,
            Err(e) => {
                Self::cleanup_mmdb_temp_file(temp_path).await;
                anyhow::bail!(
                    "failed to inspect existing mmdb file {}: {}",
                    file_label(mmdb_path),
                    io_error_detail(&e)
                );
            }
        };

        if had_existing {
            match tokio::fs::try_exists(&backup_path).await {
                Ok(true) => {
                    if let Err(e) = tokio::fs::remove_file(&backup_path).await {
                        Self::cleanup_mmdb_temp_file(temp_path).await;
                        anyhow::bail!(
                            "failed to remove stale mmdb backup {}: {}",
                            file_label(&backup_path),
                            io_error_detail(&e)
                        );
                    }
                }
                Ok(false) => {}
                Err(e) => {
                    Self::cleanup_mmdb_temp_file(temp_path).await;
                    anyhow::bail!(
                        "failed to inspect mmdb backup {}: {}",
                        file_label(&backup_path),
                        io_error_detail(&e)
                    );
                }
            }
            if let Err(e) = tokio::fs::rename(mmdb_path, &backup_path).await {
                Self::cleanup_mmdb_temp_file(temp_path).await;
                anyhow::bail!(
                    "failed to backup old mmdb file {}: {}",
                    file_label(mmdb_path),
                    io_error_detail(&e)
                );
            }
        }

        // 原子替换：rename 临时文件 → 正式文件
        if let Err(e) = tokio::fs::rename(temp_path, mmdb_path).await {
            let detail = io_error_detail(&e);
            if had_existing
                && let Err(restore_err) = tokio::fs::rename(&backup_path, mmdb_path).await
            {
                tracing::error!(
                    backup = %file_label(&backup_path),
                    target = %file_label(mmdb_path),
                    error = %io_error_detail(&restore_err),
                    "恢复 mmdb 备份失败（原文件可能已丢失）"
                );
            }
            Self::cleanup_mmdb_temp_file(temp_path).await;
            anyhow::bail!(
                "failed to replace mmdb file {}: {}",
                file_label(mmdb_path),
                detail
            );
        }

        // 删除备份（更新成功；清理失败只告警，不影响主流程）
        if had_existing {
            match tokio::fs::try_exists(&backup_path).await {
                Ok(true) => {
                    if let Err(e) = tokio::fs::remove_file(&backup_path).await {
                        tracing::warn!(
                            file = %file_label(&backup_path),
                            error = %io_error_detail(&e),
                            "清理 mmdb 备份文件失败（不影响主流程）"
                        );
                    }
                }
                Ok(false) => {}
                Err(e) => {
                    tracing::warn!(
                        file = %file_label(&backup_path),
                        error = %io_error_detail(&e),
                        "清理阶段检查 mmdb 备份存在性失败（不影响主流程）"
                    );
                }
            }
        }
        Ok(())
    }

    /// 清理临时 mmdb 文件；不存在视为已清理，其它失败只留告警（文件名脱敏）。
    async fn cleanup_mmdb_temp_file(temp_path: &str) {
        match tokio::fs::remove_file(temp_path).await {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                tracing::warn!(
                    file = %file_label(temp_path),
                    error = %io_error_detail(&e),
                    "清理 mmdb 临时文件失败"
                );
            }
        }
    }

    /// 热加载 xdb 文件（用于后台管理触发 ip2region 库更新）
    ///
    /// xdb 文件通常数 MB，`XdbReader::from_file` 内部使用 `std::fs::read` 同步读取整文件，
    /// 在 async 上下文中直接调用会阻塞 Tokio worker。通过 `spawn_blocking` 将同步 IO 转移到
    /// 阻塞线程池执行。
    pub async fn reload_xdb(&self) -> anyhow::Result<()> {
        let xdb_path = self.config.ip_location.xdb_path.clone();
        let ip_locator = self.ip_locator.clone();
        tokio::task::spawn_blocking(move || ip_locator.reload_xdb(&xdb_path))
            .await
            .map_err(|e| anyhow::anyhow!("热加载 xdb 任务 join 失败: {}", e))??;
        Ok(())
    }

    /// 触发 IP 库更新（手动或定时任务调用）
    ///
    /// 流程：
    /// 1. 读取配置（更新源 + 凭据）
    /// 2. 根据 source 选择下载 URL 和认证方式
    /// 3. 下载到临时文件
    /// 4. 若为 tar.gz（MaxMind 官方），解压提取 .mmdb
    /// 5. 计算 SHA256
    /// 6. 校验并装载 mmdb 文件（阻塞线程池单次读取，产出新 Reader）
    /// 7. 备份旧文件 → rename 临时文件 → 删除备份（失败恢复旧文件并清理临时文件）
    /// 8. 用第 6 步的 Reader 原子替换运行态（不二次读盘、不把热加载失败吞成成功）
    pub async fn update_now(&self, force_source: Option<&str>) -> anyhow::Result<UpdateResult> {
        let start = std::time::Instant::now();
        let cfg = self.read_config().await?;
        let source_str = force_source.unwrap_or(&cfg.update_source);
        let source: UpdateSource = source_str.parse().map_err(|e: String| anyhow::anyhow!(e))?;

        tracing::info!("开始更新 IP 库，更新源: {}", source);

        let mmdb_path = self.config.ip_location.mmdb_path.clone();
        let mmdb_path_for_info = mmdb_path.clone();
        let old_size =
            tokio::task::spawn_blocking(move || file_info(&mmdb_path_for_info).1).await?;

        // 根据更新源选择下载方式
        let (new_mmdb_bytes, sha256_hex) = match source {
            UpdateSource::Maxmind => {
                if cfg.maxmind_account_id.is_empty() || cfg.maxmind_license_key.is_empty() {
                    // b145：先分"存了但解不开"与"根本没存"。旧写法一律报"需要配置凭据"，
                    // 于是主密钥不匹配时运维会去重填一个库里本来就有的凭据（治标，且掩盖真故障）
                    if cfg.any_credential_unreadable() {
                        anyhow::bail!("{}", crate::tr!("error.ip_location.credentials_unreadable"));
                    }
                    anyhow::bail!(
                        "MaxMind update source requires Account ID and License Key to be configured"
                    );
                }
                self.download_from_maxmind(&cfg.maxmind_account_id, &cfg.maxmind_license_key)
                    .await?
            }
            UpdateSource::P3terx => self.download_from_p3terx().await?,
        };

        // 验证并装载 mmdb 文件（b588）：整文件读取是同步阻塞 IO（GeoLite2-City 约数十 MB），
        // 放进阻塞线程池；产出的 Reader 直接用于替换后的运行态，避免 rename 后第二次读盘。
        let temp_path = format!("{}.tmp", mmdb_path);
        if let Err(e) = tokio::fs::write(&temp_path, &new_mmdb_bytes).await {
            anyhow::bail!(
                "failed to write temp mmdb file {}: {}",
                file_label(&temp_path),
                io_error_detail(&e)
            );
        }

        let temp_for_load = temp_path.clone();
        let loaded_reader =
            match tokio::task::spawn_blocking(move || IpLocator::load_reader(&temp_for_load)).await
            {
                Ok(Ok(reader)) => reader,
                Ok(Err(e)) => {
                    Self::cleanup_mmdb_temp_file(&temp_path).await;
                    anyhow::bail!("downloaded mmdb file is invalid (cannot open): {}", e);
                }
                Err(join_err) => {
                    Self::cleanup_mmdb_temp_file(&temp_path).await;
                    anyhow::bail!(
                        "failed to run mmdb validation task: {}",
                        crate::common::redact::fold_abs_paths(&join_err.to_string())
                    );
                }
            };

        // 备份旧文件 → 原子替换 → 清理备份；任一失败分支恢复旧文件并清理临时文件。
        Self::swap_in_mmdb_file(&mmdb_path, &temp_path).await?;

        // 运行态与磁盘原子对齐：装入的是上面已校验成功的同一个 Reader，不会失败，
        // 不再存在「文件已更新但热加载失败仍报成功」的分叉（b588）。
        self.ip_locator.replace_reader(loaded_reader);
        tracing::info!(file = %file_label(&mmdb_path), "mmdb 文件热加载成功");

        let new_size = new_mmdb_bytes.len() as u64;
        let elapsed = start.elapsed().as_secs_f64();

        let result = UpdateResult {
            success: true,
            elapsed_seconds: elapsed,
            source: source.to_string(),
            new_size,
            new_sha256: sha256_hex,
            old_size,
            message: crate::tr!(
                "msg.success.ip_location_update",
                source = source.to_string(),
                size = new_size
            ),
            timestamp: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        };

        tracing::info!(
            "IP 库更新成功: source={}, size={}B, elapsed={:.2}s",
            source,
            new_size,
            elapsed
        );

        Ok(result)
    }

    /// 从 P3TERX 镜像下载（直接是 .mmdb 文件，无需解压）
    async fn download_from_p3terx(&self) -> anyhow::Result<(Vec<u8>, String)> {
        tracing::info!("从 P3TERX 镜像下载 mmdb 文件: {}", P3TERX_URL);

        // b144：走 `outbound_client::build_with`（内嵌根证书回落）。裸构造在缺
        // `ca-certificates` 的宿主上直接返回 Err ⇒ "更新 IP 库"这项能力对自托管用户整块消失，
        // 而症状只是一句下载失败。label 与出站指标同名，故障面不分裂。
        let client = crate::common::outbound_client::build_with("ip_geo:p3terx", |b| {
            b.timeout(std::time::Duration::from_secs(IP_DOWNLOAD_TIMEOUT_SECS))
                .user_agent("stepby-backend/0.1")
        })
        .map_err(anyhow::Error::msg)?;

        // b74（AGENTS B.4）：两家镜像是**不同故障面**（P3TERX 为公共镜像、MaxMind 需账号凭据），
        // 分开打标签；本函数有 `?`/`bail!` 多条出口 ⇒ RAII 守卫。
        let mut outbound = crate::observability::metrics::OutboundGuard::start("ip_geo:p3terx");
        let response = client
            .get(P3TERX_URL)
            .send()
            .await
            .map_err(|e| anyhow::anyhow!("P3TERX download request failed: {}", e))?;

        if !response.status().is_success() {
            anyhow::bail!("P3TERX download failed, HTTP status: {}", response.status());
        }

        let bytes = crate::common::http_body_limit::read_response_limited(
            response,
            IP_DB_DOWNLOAD_MAX_BYTES,
        )
        .await
        .map_err(|e| anyhow::anyhow!("failed to read P3TERX response body: {}", e))?;

        if bytes.len() < crate::common::constants::MMDB_MIN_FILE_SIZE {
            anyhow::bail!(
                "P3TERX downloaded file too small ({} bytes), download may have failed",
                bytes.len()
            );
        }
        outbound.succeeded();

        let sha256 = calculate_sha256(&bytes);
        tracing::info!("P3TERX 下载完成: {} bytes, SHA256={}", bytes.len(), sha256);

        Ok((bytes, sha256))
    }

    /// 从 MaxMind 官方下载（tar.gz 格式，需解压提取 .mmdb）
    async fn download_from_maxmind(
        &self,
        account_id: &str,
        license_key: &str,
    ) -> anyhow::Result<(Vec<u8>, String)> {
        tracing::info!(
            "从 MaxMind 官方下载 mmdb 文件（Account ID: {}）",
            account_id
        );

        // b144：同 P3TERX 一支（内嵌根证书回落 + label 与出站指标同名）
        let client = crate::common::outbound_client::build_with("ip_geo:maxmind", |b| {
            b.timeout(std::time::Duration::from_secs(IP_DOWNLOAD_TIMEOUT_SECS))
                .user_agent("stepby-backend/0.1")
        })
        .map_err(anyhow::Error::msg)?;

        // b74（AGENTS B.4）：MaxMind 与 P3TERX 是不同故障面，各自成桶（见上处注释）。
        // `succeeded()` 打在**取到响应体之后、解压之前**：解压失败是本地格式问题，
        // 记进出站指标会把"归档解析坏了"冒充"上游挂了"。
        let mut outbound = crate::observability::metrics::OutboundGuard::start("ip_geo:maxmind");
        let response = client
            .get(MAXMIND_URL)
            .basic_auth(account_id, Some(license_key))
            .send()
            .await
            .map_err(|e| anyhow::anyhow!("MaxMind download request failed: {}", e))?;

        if !response.status().is_success() {
            let status = response.status();
            // b145：旧写法把"读不到"折成空串，且**完全不截断** —— MaxMind 的 4xx 页面可以
            // 是一整页 HTML，整段进 anyhow 消息（既撑爆日志，又把"什么都没读到"写成"上游说了空话"）
            let body =
                crate::common::outbound_error_body::read_error_body(response, "ip_geo:maxmind")
                    .await;
            anyhow::bail!("MaxMind download failed, HTTP status: {status}, response: {body}");
        }

        let bytes = crate::common::http_body_limit::read_response_limited(
            response,
            IP_DB_DOWNLOAD_MAX_BYTES,
        )
        .await
        .map_err(|e| anyhow::anyhow!("failed to read MaxMind response body: {}", e))?;
        outbound.succeeded();

        // 解压 tar.gz 并提取 .mmdb 文件。解压是同步 CPU/IO 密集操作，放到 blocking 线程池，
        // 避免恶意或超大归档卡住 Tokio worker（b544）。
        let mmdb_bytes = tokio::task::spawn_blocking(move || extract_mmdb_from_tar_gz(&bytes))
            .await
            .map_err(|e| anyhow::anyhow!("failed to run tar.gz extraction task: {}", e))?
            .map_err(|e| anyhow::anyhow!("failed to extract tar.gz: {}", e))?;

        let sha256 = calculate_sha256(&mmdb_bytes);
        tracing::info!(
            "MaxMind 下载并解压完成: {} bytes, SHA256={}",
            mmdb_bytes.len(),
            sha256
        );

        Ok((mmdb_bytes, sha256))
    }

    /// 触发 mmdb 热加载（不下载新文件，仅重新加载现有文件）
    ///
    /// mmdb 会被整文件读入内存（GeoLite2-City 可达数十 MB），`IpLocator::reload` 是同步阻塞 IO；
    /// 与 `reload_xdb` 同口径用 `spawn_blocking` 移出 Tokio worker（b588）。
    pub async fn reload(&self) -> anyhow::Result<()> {
        let mmdb_path = self.config.ip_location.mmdb_path.clone();
        let ip_locator = self.ip_locator.clone();
        tokio::task::spawn_blocking(move || ip_locator.reload(&mmdb_path))
            .await
            .map_err(|e| anyhow::anyhow!("热加载 mmdb 任务 join 失败: {}", e))??;
        Ok(())
    }

    // ==================== sys_config 表 CRUD 辅助方法 ====================

    // b272：这四个键（见 IP_LOCATION_CONFIG_KEYS 一带）在 `governance` 里全部
    // `Coverage::Locked`/platform_only——生效层恒为**平台默认层**（tenant_id=0），
    // 租户经 `ensure_tenant_can_write` 无法写同键行。读取/回写必须显式锁在平台层：
    // `uk_sys_config_tenant_key (tenant_id, config_key)` 是**复合**唯一键，裸按 key
    // 查询在"租户同键行"出现时（锁降档/包备份导入旁路）会 LIMIT 1 取到不确定的层，
    // 且 upsert 会把更新打到错误层——与 `sys_config.rs:68` 声明的
    // "config 值的唯一生效读取入口是 `find_effective_by_key`（本方法族的平台层对应
    // `find_platform_by_key`）"相违。调度链路无操作者租户上下文，平台层即唯一正确层。

    async fn read_config_value(&self, key: &str) -> anyhow::Result<String> {
        let repo = crate::repository::sys_config::SysConfigRepository::new(self.db.clone());
        let model = repo
            .find_platform_by_key(key)
            .await
            .map_err(|e| anyhow::anyhow!("查询 sys_config 失败: {}", e))?;
        Ok(model
            .map(|m| m.config_value.unwrap_or_default())
            .unwrap_or_default())
    }

    /// 写入单个平台配置项（b584）：借助 `(tenant_id, config_key)` 复合唯一键做数据库
    /// 原生原子 upsert，只更新值/时间/操作者，不再先 SELECT 后整行 update；插入缺失行
    /// 时保留完整展示元数据与 fail-closed 治理列。
    async fn upsert_config_value_conn<C: sea_orm::ConnectionTrait>(
        &self,
        conn: &C,
        key: &str,
        value: &str,
        name: &str,
    ) -> Result<(), sea_orm::DbErr> {
        let row = crate::repository::sys_config::PlatformConfigWrite {
            key,
            value,
            name,
            config_type: "Y",
            operator: "admin",
            remark: Some("IP 库管理配置"),
        };
        crate::repository::sys_config::SysConfigRepository::upsert_platform_value_conn(
            conn,
            &row,
            crate::common::datetime::now_naive(),
        )
        .await
    }
}

// ==================== 辅助函数 ====================

/// 文件 IO 错误文本脱敏：绝对路径属 C.9 敏感字段，日志与 anyhow 文案统一折叠。
fn io_error_detail(e: &std::io::Error) -> String {
    crate::common::redact::fold_abs_paths(&e.to_string())
}

/// 凭据加密信封是否放得进 `sys_config.config_value`（VARCHAR(255)）（b284）
///
/// 判据必须问"**加密后**多长"：明文 200 字符经 `enc3:k1:` + base64(salt+nonce+ct+tag)
/// 变成 330+ 字符，而列宽是 255。SQLite 不校验列宽（开发环境看不见），PG/MySQL 在
/// 第 3 条 upsert 上抛 22001/1406——即使有事务，用户也只能看到通用 500。
///
/// 加密失败（如 CONFIG_ENC_KEY 未配置）**不在此拦截**：那是 `save_config` 的
/// fail-closed 闸该给出的更准确原因，这里越权只会把两个错误混成一个。
pub fn ensure_envelope_fits(label: &str, plaintext: &str, master_key: &str) -> Result<(), String> {
    // 未配密钥：不抢跑（`save_config` 的 fail-closed 闸会给出"未配置"这个准确原因；
    // 空密钥在这里也能算出信封，若不短路就会把它误报成"密钥太长"）
    if master_key.is_empty() {
        return Ok(());
    }
    let Ok(envelope) = encrypt_config_value(plaintext, master_key) else {
        return Ok(());
    };
    let len = envelope.chars().count();
    if len > MAX_CONFIG_VALUE_LEN {
        return Err(format!(
            "{label} 加密后长度 {len} 超过配置表列宽上限 {MAX_CONFIG_VALUE_LEN}，请缩短该凭据后重试"
        ));
    }
    Ok(())
}

/// 计算字节数组的 SHA256 哈希（hex 编码）
fn calculate_sha256(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex_encode_digest(&hasher.finalize())
}

/// 从 tar.gz 字节流中提取 .mmdb 文件（使用默认硬上限）
fn extract_mmdb_from_tar_gz(tar_gz_bytes: &[u8]) -> anyhow::Result<Vec<u8>> {
    extract_mmdb_from_tar_gz_limited(
        tar_gz_bytes,
        MAX_MMDB_EXTRACT_BYTES,
        MAX_TAR_GZ_UNPACKED_BYTES,
    )
}

/// 从 tar.gz 字节流中提取 .mmdb 文件（带上限的纯函数，供单测注入小上限）
///
/// 两层上限（b544）：
/// - 解压流总字节 `max_total_bytes`：`GzDecoder.take(..)` 限制整个归档解压量；
/// - 目标 `.mmdb` 条目 `max_mmdb_bytes`：`entry.take(max + 1)` 读满即判超限，
///   不会把解压炸弹整段读进内存。
fn extract_mmdb_from_tar_gz_limited(
    tar_gz_bytes: &[u8],
    max_mmdb_bytes: usize,
    max_total_bytes: usize,
) -> anyhow::Result<Vec<u8>> {
    use flate2::read::GzDecoder;
    use std::io::Read;

    let gz = GzDecoder::new(tar_gz_bytes).take(max_total_bytes as u64);
    let mut archive = tar::Archive::new(gz);

    for entry in archive.entries()? {
        let entry = entry?;
        let path = entry.path()?;
        let path_str = path.to_string_lossy();

        // 查找 .mmdb 文件（通常路径形如 GeoLite2-City_YYYYMMDD/GeoLite2-City.mmdb）
        if path_str.ends_with(".mmdb") {
            if !entry.header().entry_type().is_file() {
                // 跳过符号链接/目录等特殊条目，避免把非普通文件当数据读取
                continue;
            }
            let read_cap = max_mmdb_bytes.saturating_add(1) as u64;
            let mut buffer = Vec::new();
            entry.take(read_cap).read_to_end(&mut buffer)?;
            if buffer.len() > max_mmdb_bytes {
                anyhow::bail!(
                    ".mmdb entry exceeds decompressed limit ({} bytes), possible decompression bomb",
                    max_mmdb_bytes
                );
            }
            if buffer.is_empty() {
                anyhow::bail!(".mmdb file is empty in tar.gz archive");
            }
            return Ok(buffer);
        }
    }

    anyhow::bail!(".mmdb file not found in tar.gz archive")
}

/// 获取文件信息（存在性、大小、修改时间）
fn file_info(path: &str) -> (bool, u64, i64) {
    match std::fs::metadata(path) {
        Ok(meta) => {
            let size = meta.len();
            let modified = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
                .unwrap_or(0);
            (true, size, modified)
        }
        Err(_) => (false, 0, 0),
    }
}

/// sha2 0.11 的 finalize() 返回 Array<u8, N>（无 LowerHex），统一 hex 编码辅助
fn hex_encode_digest(digest: &[u8]) -> String {
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{:02x}", b);
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;

    /// b284 形状锁：4 个配置键必须同一事务（`update_source` / account / license / 开关）
    ///
    /// 行为级注入"第 3 条 upsert 失败"要造 PG 列宽溢出，测试库（SQLite）不校验列宽；
    /// 这里锁结构：一个 begin、四条 `_conn` 写入、一个 commit，且不得残留非事务版。
    #[test]
    fn save_config_writes_all_keys_in_one_transaction() {
        let src = include_str!("ip_location_service.rs");
        let prod = src.split("#[cfg(test)]").next().unwrap_or(src);
        let start = prod
            .find("pub async fn save_config(")
            .expect("save_config 必须存在");
        let rest = &prod[start..];
        let end = rest
            .find("pub async fn get_status(")
            .expect("save_config 结束锚点必须存在");
        let body = &rest[..end];
        assert!(body.contains(".begin()"), "必须显式开事务");
        assert_eq!(
            body.matches("upsert_config_value_conn(").count(),
            4,
            "四个键（源/账号/密钥/开关）必须各走一次事务连接：{body}"
        );
        assert!(
            body.contains("txn.commit()"),
            "必须提交事务（否则四项全部丢失）"
        );
        assert!(
            !body.contains("self.upsert_config_value("),
            "非事务版调用不得残留（两套实现）"
        );
    }

    /// b284：凭据长度按**加密后**判定，且未配密钥时不抢跑（交给 save_config 的闸）
    #[test]
    fn credential_envelope_length_is_checked_against_column_width() {
        let key = "0123456789abcdef0123456789abcdef"; // 32 字符，满足 encrypt 的最小要求
        // 短凭据：信封远小于 255
        assert!(
            ensure_envelope_fits("MaxMind Account ID", "123456", key).is_ok(),
            "短凭据必须放行"
        );
        // 200 字符（DTO 上限）：信封 > 255 ⇒ 必须拦下并点名列宽
        let err = ensure_envelope_fits("MaxMind License Key", &"k".repeat(200), key)
            .expect_err("200 字符凭据加密后必然超过 255 列宽");
        assert!(err.contains("255"), "错误文案必须点名列宽上限：{err}");
        assert!(
            err.contains("MaxMind License Key"),
            "错误文案必须点名字段：{err}"
        );
        // 未配密钥：不在此拦截（否则把"没配密钥"报成"密钥太长"）
        assert!(
            ensure_envelope_fits("MaxMind License Key", &"k".repeat(200), "").is_ok(),
            "未配密钥时长度闸不得抢先报错"
        );
    }

    /// 构造单条目 tar.gz 字节流（供解压上限测试）。
    fn build_tar_gz(entry_name: &str, data: &[u8]) -> Vec<u8> {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use std::io::Write;

        let mut tar_bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_bytes);
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, entry_name, data)
                .expect("写入 tar 条目");
            builder.finish().expect("完成 tar 归档");
        }
        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        gz.write_all(&tar_bytes).expect("压缩 tar 归档");
        gz.finish().expect("完成 gzip 流")
    }

    #[test]
    fn extract_mmdb_from_tar_gz_returns_entry_bytes_within_limits() {
        let payload = b"fake-mmdb-payload-123";
        let archive = build_tar_gz("GeoLite2-City_20261216/GeoLite2-City.mmdb", payload);
        let extracted = extract_mmdb_from_tar_gz(&archive).expect("合法归档必须正常解压");
        assert_eq!(extracted, payload);
    }

    #[test]
    fn extract_mmdb_from_tar_gz_rejects_oversized_mmdb_entry() {
        let archive = build_tar_gz("GeoIP.mmdb", b"0123456789");
        let err = extract_mmdb_from_tar_gz_limited(&archive, 4, 1024 * 1024)
            .expect_err(".mmdb 条目超过上限必须拒绝");
        assert!(
            err.to_string().contains("exceeds decompressed limit"),
            "错误必须点名解压上限：{err}"
        );
    }

    #[test]
    fn extract_mmdb_from_tar_gz_rejects_total_unpacked_limit_and_missing_entry() {
        let archive = build_tar_gz("GeoIP.mmdb", &[b'x'; 256]);
        assert!(
            extract_mmdb_from_tar_gz_limited(&archive, 1024, 16).is_err(),
            "解压流总量超限必须拒绝"
        );
        let no_mmdb = build_tar_gz("README.txt", b"hello");
        let err = extract_mmdb_from_tar_gz(&no_mmdb).expect_err("没有 .mmdb 条目必须报错");
        assert!(
            err.to_string().contains(".mmdb file not found"),
            "错误必须点名缺少 .mmdb：{err}"
        );
        let empty = build_tar_gz("GeoIP.mmdb", b"");
        assert!(
            extract_mmdb_from_tar_gz(&empty).is_err(),
            "空 .mmdb 条目不得当作有效库返回"
        );
    }

    #[test]
    fn test_calculate_sha256() {
        let bytes = b"hello world";
        let hash = calculate_sha256(bytes);
        assert_eq!(
            hash,
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
        );
    }

    #[test]
    fn test_update_source_parse() {
        assert_eq!(
            "maxmind".parse::<UpdateSource>().unwrap(),
            UpdateSource::Maxmind
        );
        assert_eq!(
            "P3TERX".parse::<UpdateSource>().unwrap(),
            UpdateSource::P3terx
        );
        assert!("invalid".parse::<UpdateSource>().is_err());
    }

    #[test]
    fn test_file_info_nonexistent() {
        let (exists, size, modified) = file_info("/nonexistent/path/file.mmdb");
        assert!(!exists);
        assert_eq!(size, 0);
        assert_eq!(modified, 0);
    }

    /// b145（N-144-I）三态判据本体：没存 / 存了但主密钥缺失 / 存了但解密失败 / 存了且可用。
    #[test]
    fn credential_outcome_keeps_absent_and_unreadable_apart() {
        fn ok(_: &str, _: &str) -> anyhow::Result<String> {
            Ok("plain".to_string())
        }
        fn boom(_: &str, _: &str) -> anyhow::Result<String> {
            anyhow::bail!("mac mismatch")
        }

        // ① 没存：present=false，且**不得**被读成"解不开"（否则界面提示重填一个不存在的凭据）
        assert_eq!(
            credential_outcome("", "K", ok),
            (String::new(), false, false),
            "空密文必须落『没配』这一态"
        );
        // ② 有密文但没有主密钥：present=true、unreadable=true
        assert_eq!(
            credential_outcome("ENC:xxxx", "", ok),
            (String::new(), true, true),
            "主密钥缺失时必须落『解不开』而不是『没配』"
        );
        // ③ 有密文、解密失败（轮换过密钥 / 密文损坏）
        assert_eq!(
            credential_outcome("ENC:xxxx", "K", boom),
            (String::new(), true, true),
            "解密失败必须落『解不开』"
        );
        // ④ 正常可用
        assert_eq!(
            credential_outcome("ENC:xxxx", "K", ok),
            ("plain".to_string(), true, false),
            "可用时 present=true、unreadable=false"
        );
        // 反向对照：②③ 与 ① 的 present 必须不同——这正是改造前被折叠掉的那一位
        assert_ne!(
            credential_outcome("ENC:xxxx", "", ok).1,
            credential_outcome("", "K", ok).1,
            "『有密文解不开』与『没存』被折成了同一件事 ⇒ 本批的案没修"
        );
    }

    /// 状态响应必须真的把三个新字段带给前端（线上名逐字符钉住，防 camelCase 漂移）。
    #[test]
    fn status_serializes_the_three_new_online_names() {
        let status = IpLocationStatus {
            mmdb_loaded: true,
            mmdb_path: "data/a.mmdb".into(),
            mmdb_size: 1,
            mmdb_modified: 2,
            xdb_enabled: false,
            xdb_loaded: false,
            xdb_path: "data/a.xdb".into(),
            xdb_size: 0,
            xdb_modified: 0,
            auto_update_cron: "0 3 * * *".into(),
            current_source: "p3terx".into(),
            maxmind_account_id_configured: false,
            maxmind_license_key_configured: false,
            config_available: false,
            account_id_present: true,
            account_id_unreadable: true,
            license_key_present: true,
            license_key_unreadable: false,
        };
        let v: serde_json::Value = serde_json::to_value(&status).unwrap();
        assert_eq!(v["configAvailable"], serde_json::json!(false));
        assert_eq!(v["accountIdPresent"], serde_json::json!(true));
        assert_eq!(v["accountIdUnreadable"], serde_json::json!(true));
        assert_eq!(v["licenseKeyPresent"], serde_json::json!(true));
        assert_eq!(v["licenseKeyUnreadable"], serde_json::json!(false));
        // 反向：一个坏不代表两个坏——界面必须能只把 Account ID 报成"解不开"
        assert_ne!(v["accountIdUnreadable"], v["licenseKeyUnreadable"]);
        // 旧字段一个都不能少（前端仍在读）
        for key in [
            "mmdbLoaded",
            "currentSource",
            "maxmindAccountIdConfigured",
            "autoUpdateCron",
        ] {
            assert!(v.get(key).is_some(), "线上字段丢失：{key}");
        }
    }

    /// b584 形状锁：IP 库配置保存必须共用参数配置写闸、原子 upsert（禁止先查后整行 update）
    /// 与统一平台缓存失效；仓库层的平台键 upsert 必须使用 `(tenant_id, config_key)` 冲突目标。
    #[test]
    fn b584_ip_location_config_save_uses_shared_atomic_upsert_guard_and_cache_invalidation() {
        let src = include_str!("ip_location_service.rs");
        let prod = src.split("#[cfg(test)]").next().unwrap_or(src);
        let save = crate::common::prod_scan::fn_body(prod, "pub async fn save_config")
            .expect("save_config 函数体采集失败");
        let guard = save
            .find("write_guard::acquire_config_write(&self.store)")
            .expect("save_config 必须抢参数配置写闸");
        let tx = save.find(".begin()").expect("save_config 必须开事务");
        assert!(guard < tx, "抢配置写闸必须早于事务开始");
        assert!(
            save.contains("invalidate_platform_cache_keys(&written_keys)"),
            "提交后必须失效实际写入键的平台默认层缓存"
        );
        assert!(
            !save.contains("find_platform_by_key_conn"),
            "save_config 不得残留先查后写的旧路径"
        );

        let helper = crate::common::prod_scan::fn_body(prod, "async fn upsert_config_value_conn")
            .expect("upsert_config_value_conn 函数体采集失败");
        assert!(
            helper.contains("upsert_platform_value_conn("),
            "单键写入必须委托共享原子 upsert"
        );
        assert!(
            !helper.contains("active.update(conn)") && !helper.contains("model.into()"),
            "禁止整行旧快照 ActiveModel 回写"
        );

        let repo_src = include_str!("../repository/sys_config.rs");
        let repo_prod = repo_src.split("#[cfg(test)]").next().unwrap_or(repo_src);
        let upsert =
            crate::common::prod_scan::fn_body(repo_prod, "pub async fn upsert_platform_value_conn")
                .expect("upsert_platform_value_conn 采集失败");
        assert!(upsert.contains("OnConflict::columns([Column::TenantId, Column::ConfigKey])"));
        assert!(upsert.contains(
            "update_columns([Column::ConfigValue, Column::UpdateTime, Column::UpdateBy])"
        ));
        assert!(
            !upsert.contains("am.update(conn)"),
            "平台配置原子写禁止回退整行 update"
        );
    }

    /// b584 真迁移 SQLite 回归：配置写闸占用时 429 且不落库；释放后保存成功，
    /// 既有行元数据不被旧快照覆盖、缺失行按完整元数据补建、平台默认层缓存被失效。
    #[tokio::test]
    async fn b584_save_config_preserves_metadata_invalidates_cache_and_respects_write_guard() {
        use crate::entity::sys_config::{Column as ConfigCol, Entity as ConfigEntity};
        use crate::repository::test_support::migrated_db;
        use crate::shared_store::{LocalStore, SharedStore};
        use sea_orm::{
            ColumnTrait, ConnectionTrait, DatabaseBackend, EntityTrait, QueryFilter, Statement,
        };

        let db = migrated_db().await.expect("迁移后的临时库");
        let store: Arc<dyn SharedStore> = Arc::new(LocalStore::new(db.clone()));
        let settings_path = format!("{}/config/config.toml", env!("CARGO_MANIFEST_DIR"));
        let mut settings = Settings::from_file(&settings_path).expect("加载测试配置");
        settings.config_enc_key = "0123456789abcdef0123456789abcdef".to_string();
        let settings = Arc::new(settings);
        let locator = Arc::new(IpLocator::new_with_xdb(
            &settings.ip_location.mmdb_path,
            &settings.ip_location.xdb_path,
            settings.ip_location.xdb_enabled,
        ));
        let svc = IpLocationService::new(db.clone(), store.clone(), settings, locator);

        let old: chrono::NaiveDateTime =
            chrono::NaiveDateTime::parse_from_str("2020-01-01 00:00:00", "%Y-%m-%d %H:%M:%S")
                .expect("构造旧时间");
        db.execute_raw(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "UPDATE sys_config SET config_name = ?, config_type = ?, remark = ?, \
             scope = ?, tenant_editable = ?, visible_to_tenant = ?, update_time = ? \
             WHERE tenant_id = 0 AND config_key = ?",
            vec![
                "自定义 IP 源名".into(),
                "N".into(),
                "保留备注".into(),
                "platform_only".into(),
                "0".into(),
                "0".into(),
                old.into(),
                CONFIG_KEY_UPDATE_SOURCE.into(),
            ],
        ))
        .await
        .expect("预置既有行元数据");
        // 删掉一个种子键，覆盖缺失行插入分支的元数据与治理列。
        ConfigEntity::delete_many()
            .filter(ConfigCol::TenantId.eq(0))
            .filter(ConfigCol::ConfigKey.eq(CONFIG_KEY_AUTO_UPDATE_ENABLED))
            .exec(&db)
            .await
            .expect("删除自动更新键种子");

        let cache_key = format!("config:def:{CONFIG_KEY_UPDATE_SOURCE}");
        store
            .set_ex(&cache_key, "stale-value", 300)
            .await
            .expect("预置旧缓存");

        // 1) 配置写闸被占用：save_config 必须拒绝（429）且不产生任何写入/缓存失效。
        let held = crate::common::write_guard::acquire_config_write(&store)
            .await
            .expect("抢占配置写闸");
        let err = svc
            .save_config("maxmind", Some("acct-1"), Some("lic-1"), true)
            .await
            .expect_err("写闸占用时保存必须被拒绝");
        assert_eq!(
            err.code, 429,
            "写闸占用必须透传 429，实际: {} {}",
            err.code, err.message
        );
        assert_eq!(
            store.get(&cache_key).await.expect("读缓存").as_deref(),
            Some("stale-value"),
            "被拒绝的保存不得提前清缓存"
        );
        let unchanged = ConfigEntity::find()
            .filter(ConfigCol::TenantId.eq(0))
            .filter(ConfigCol::ConfigKey.eq(CONFIG_KEY_UPDATE_SOURCE))
            .one(&db)
            .await
            .expect("回查既有行")
            .expect("既有行存在");
        assert_eq!(unchanged.config_value.as_deref(), Some("p3terx"));
        drop(held);

        // 2) 释放写闸后保存成功：值/凭据生效，既有元数据保留，缺失行完整补建，缓存失效。
        svc.save_config("maxmind", Some("acct-1"), Some("lic-1"), true)
            .await
            .expect("保存配置成功");
        let cfg = svc.read_config().await.expect("读回配置");
        assert_eq!(cfg.update_source, "maxmind");
        assert_eq!(cfg.maxmind_account_id, "acct-1");
        assert_eq!(cfg.maxmind_license_key, "lic-1");
        assert!(cfg.auto_update_enabled);

        let row = ConfigEntity::find()
            .filter(ConfigCol::TenantId.eq(0))
            .filter(ConfigCol::ConfigKey.eq(CONFIG_KEY_UPDATE_SOURCE))
            .one(&db)
            .await
            .expect("回查既有行")
            .expect("既有行存在");
        assert_eq!(
            row.config_name.as_deref(),
            Some("自定义 IP 源名"),
            "既有行展示名不得被旧快照覆盖"
        );
        assert_eq!(row.config_type.as_deref(), Some("N"));
        assert_eq!(row.remark.as_deref(), Some("保留备注"));
        assert_eq!(row.scope.as_deref(), Some("platform_only"));
        assert_eq!(row.tenant_editable.as_deref(), Some("0"));
        assert_eq!(row.visible_to_tenant.as_deref(), Some("0"));
        assert!(
            row.update_time.expect("update_time 已推进") > old,
            "保存必须推进 update_time"
        );

        let inserted = ConfigEntity::find()
            .filter(ConfigCol::TenantId.eq(0))
            .filter(ConfigCol::ConfigKey.eq(CONFIG_KEY_AUTO_UPDATE_ENABLED))
            .one(&db)
            .await
            .expect("回查补建行")
            .expect("缺失键必须补建");
        assert_eq!(inserted.config_name.as_deref(), Some("是否启用自动更新"));
        assert_eq!(inserted.config_type.as_deref(), Some("Y"));
        assert_eq!(inserted.remark.as_deref(), Some("IP 库管理配置"));
        assert_eq!(inserted.create_by.as_deref(), Some("admin"));
        assert_eq!(inserted.scope.as_deref(), Some("platform_only"));
        assert_eq!(inserted.tenant_editable.as_deref(), Some("0"));
        assert_eq!(inserted.visible_to_tenant.as_deref(), Some("0"));
        assert!(
            store.get(&cache_key).await.expect("读缓存").is_none(),
            "保存成功后必须立即失效平台默认层缓存"
        );
    }

    /// b588：更新链路必须「阻塞线程池单次装载 Reader → 落盘替换 → 用同一 Reader 原子替换」；
    /// 不得在 rename 后调用会二次同步读盘且失败被吞的 `self.ip_locator.reload(...)`；
    /// 文件探测不得再 `unwrap_or(false)` 折叠错误。形状锁配合下方行为回归，锁结构不变量。
    #[test]
    fn b588_ip_location_update_reload_are_blocking_single_load_and_sanitized() {
        let src = include_str!("ip_location_service.rs");
        let prod = src.split("#[cfg(test)]").next().unwrap_or(src);
        let update = crate::common::prod_scan::fn_body(prod, "pub async fn update_now")
            .expect("update_now 函数体采集失败");
        let load_pos = update
            .find("IpLocator::load_reader(&temp_for_load)")
            .expect("update_now 必须在阻塞任务中校验并装载 Reader");
        let blocking_pos = update
            .find("tokio::task::spawn_blocking(move ||")
            .expect("update_now 必须把 mmdb 整文件装载放进 spawn_blocking");
        let swap_pos = update
            .find("Self::swap_in_mmdb_file(&mmdb_path, &temp_path).await?")
            .expect("update_now 必须走备份/替换/失败清理助手");
        let replace_pos = update
            .find("self.ip_locator.replace_reader(loaded_reader)")
            .expect("update_now 必须在替换文件后装入同一个已校验 Reader");
        assert!(
            blocking_pos < load_pos,
            "load_reader 必须位于 spawn_blocking 闭包内（不得阻塞 Tokio worker）"
        );
        assert!(
            load_pos < swap_pos && swap_pos < replace_pos,
            "顺序必须是：装载 Reader → 落盘替换 → 替换运行态 Reader"
        );
        assert!(
            !update.contains("self.ip_locator.reload("),
            "update_now 不得在 rename 后二次读盘并忽略热加载失败"
        );
        assert!(
            !update.contains("try_exists"),
            "文件探测已收口到 swap_in_mmdb_file，update_now 不得再自行 try_exists"
        );

        let reload = crate::common::prod_scan::fn_body(prod, "pub async fn reload(")
            .expect("reload 函数体采集失败");
        assert!(
            reload.contains("spawn_blocking(move || ip_locator.reload(&mmdb_path))"),
            "手动 mmdb 热加载必须在阻塞线程池内读整文件"
        );
        assert!(
            !reload.contains("self.ip_locator.reload(mmdb_path)?"),
            "不得在 async 上下文直接同步读 mmdb"
        );

        let swap = crate::common::prod_scan::fn_body(prod, "async fn swap_in_mmdb_file")
            .expect("swap_in_mmdb_file 函数体采集失败");
        assert!(
            swap.contains("tokio::fs::try_exists(mmdb_path).await"),
            "旧文件存在性探测必须显式 match（失败上抛，不得折成 false）"
        );
        assert!(
            !prod.contains(".await.unwrap_or(false)"),
            "生产码不得再把 try_exists/异步探测失败折成 false"
        );
        assert!(
            !swap.contains("self.ip_locator.reload("),
            "文件替换助手不得接触运行态 Reader"
        );

        let utils_src = include_str!("../utils/ip_location.rs");
        let utils_prod = utils_src.split("#[cfg(test)]").next().unwrap_or(utils_src);
        let utils_reload = crate::common::prod_scan::fn_body(utils_prod, "pub fn reload(")
            .expect("IpLocator::reload 函数体采集失败");
        assert!(
            utils_reload.contains("Self::load_reader(mmdb_path)?"),
            "IpLocator::reload 必须复用单次装载入口"
        );
        assert!(
            utils_reload.contains("self.replace_reader(new_reader)"),
            "IpLocator::reload 必须走不触碰文件系统的原子替换"
        );

        let handler_src = include_str!("../handler/ip_location_handler.rs");
        let handler_prod = handler_src
            .split("#[cfg(test)]")
            .next()
            .unwrap_or(handler_src);
        let handler_reload =
            crate::common::prod_scan::fn_body(handler_prod, "pub async fn reload(")
                .expect("handler reload 函数体采集失败");
        let handler_reload_xdb =
            crate::common::prod_scan::fn_body(handler_prod, "pub async fn reload_xdb(")
                .expect("handler reload_xdb 函数体采集失败");
        for (name, body) in [
            ("reload", &handler_reload),
            ("reload_xdb", &handler_reload_xdb),
        ] {
            assert!(
                body.contains("tokio::fs::try_exists("),
                "{name} 必须在 async handler 中异步探测文件存在性"
            );
            assert!(
                !body.contains("std::path::Path::new") && !body.contains(".exists()"),
                "{name} 不得在 async handler 中同步 stat"
            );
            assert!(
                body.contains("file_label("),
                "{name} 日志必须只用文件名标签，不得输出绝对路径"
            );
        }
    }

    /// 构造本测专用临时目录（进程号 + 纳秒，避免并行测试互踩）。
    fn b588_temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "stepby_b588_mmdb_{}_{}_{}",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("系统时钟")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        dir
    }

    /// b588 真文件回归：替换助手成功路径（含清理陈旧 `.bak`、无旧文件首次安装），
    /// 替换失败必须恢复旧文件、清理 `.tmp`，且不得把陈旧 `.bak` 误恢复成正式库，错误文案不含绝对路径。
    #[tokio::test]
    async fn b588_swap_in_mmdb_file_handles_backup_restore_and_sanitized_errors() {
        // ① 已有正式库 + 上次残留 .bak：陈旧备份先清理，再备份旧库、换入新库、删备份与临时文件
        let dir = b588_temp_dir("replace");
        let mmdb = dir.join("GeoLite2-City.mmdb");
        let mmdb_str = mmdb.to_string_lossy().to_string();
        let temp_str = format!("{mmdb_str}.tmp");
        let backup = format!("{mmdb_str}.bak");
        std::fs::write(&mmdb, b"old-db").expect("写旧库");
        std::fs::write(&backup, b"stale-backup").expect("写陈旧备份");
        std::fs::write(&temp_str, b"new-db").expect("写临时新库");
        IpLocationService::swap_in_mmdb_file(&mmdb_str, &temp_str)
            .await
            .expect("替换应成功");
        assert_eq!(std::fs::read(&mmdb).expect("读正式库"), b"new-db");
        assert!(
            !std::path::Path::new(&temp_str).exists(),
            "临时文件应被移走/清理"
        );
        assert!(!std::path::Path::new(&backup).exists(), "备份应被清理");
        let _ = std::fs::remove_dir_all(&dir);

        // ② 首次安装（无旧库）：临时文件直接落位，不产生备份
        let dir = b588_temp_dir("fresh");
        let mmdb = dir.join("GeoLite2-City.mmdb");
        let mmdb_str = mmdb.to_string_lossy().to_string();
        let temp_str = format!("{mmdb_str}.tmp");
        std::fs::write(&temp_str, b"fresh-db").expect("写临时新库");
        IpLocationService::swap_in_mmdb_file(&mmdb_str, &temp_str)
            .await
            .expect("首次安装应成功");
        assert_eq!(std::fs::read(&mmdb).expect("读正式库"), b"fresh-db");
        assert!(!std::path::Path::new(&temp_str).exists());
        assert!(!std::path::Path::new(&format!("{mmdb_str}.bak")).exists());
        let _ = std::fs::remove_dir_all(&dir);

        // ③ 替换失败（临时文件不存在）：恢复旧库、清理临时文件、错误文案只带文件名
        let dir = b588_temp_dir("restore");
        let mmdb = dir.join("GeoLite2-City.mmdb");
        let mmdb_str = mmdb.to_string_lossy().to_string();
        let temp_str = format!("{mmdb_str}.tmp");
        let backup = format!("{mmdb_str}.bak");
        std::fs::write(&mmdb, b"keep-old").expect("写旧库");
        let err = IpLocationService::swap_in_mmdb_file(&mmdb_str, &temp_str)
            .await
            .expect_err("临时文件缺失必须失败")
            .to_string();
        assert!(
            err.contains("GeoLite2-City.mmdb"),
            "错误应点明文件名供定位: {err}"
        );
        assert!(
            !err.contains(&dir.to_string_lossy().to_string()),
            "错误不得泄露绝对目录: {err}"
        );
        assert_eq!(std::fs::read(&mmdb).expect("旧库应恢复"), b"keep-old");
        assert!(
            !std::path::Path::new(&backup).exists(),
            "恢复后备份不应残留"
        );
        assert!(!std::path::Path::new(&temp_str).exists());
        let _ = std::fs::remove_dir_all(&dir);

        // ④ 无旧库且存在陈旧 .bak：替换失败不得把陈旧备份改名成正式库
        let dir = b588_temp_dir("norestore");
        let mmdb = dir.join("GeoLite2-City.mmdb");
        let mmdb_str = mmdb.to_string_lossy().to_string();
        let temp_str = format!("{mmdb_str}.tmp");
        let backup = format!("{mmdb_str}.bak");
        std::fs::write(&backup, b"stale-only").expect("写陈旧备份");
        let err = IpLocationService::swap_in_mmdb_file(&mmdb_str, &temp_str)
            .await
            .expect_err("临时文件缺失必须失败")
            .to_string();
        assert!(!err.contains(&dir.to_string_lossy().to_string()), "{err}");
        assert!(!mmdb.exists(), "不得把陈旧 .bak 误恢复成正式库");
        assert!(std::path::Path::new(&backup).exists(), "陈旧备份应原样保留");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
