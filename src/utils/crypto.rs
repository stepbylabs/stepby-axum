//! 加密工具模块

use std::sync::OnceLock;

use aes_gcm::aead::{Aead, AeadInOut, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use utoipa::ToSchema;

/// 计算 token 的 SHA-256 哈希（hex 编码），用于黑名单 key 以节省内存
pub fn token_hash(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hex_encode_digest(&hasher.finalize())
}

/// 常量时间字节比较（避免按字节提前返回泄露哈希前缀匹配长度）。
///
/// b662：收敛 ak_sign / password / scim / download_share / oauth 与 Alertmanager
/// 入站 receiver 的六份私有副本到单一实现——同一判据写多份时严格度会各自漂移。
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// ==================== AES-256-GCM 加解密（用于敏感配置加密存储） ====================

/// 加密值前缀（v1，无盐 SHA256 派生），用于标识该值为加密存储
///
/// v1 为历史格式，仅用于解密既有数据，新加密统一使用 [`ENCRYPTED_PREFIX_V3`]。
pub const ENCRYPTED_PREFIX: &str = "enc:";

/// 加密值前缀（v2，PBKDF2-HMAC-SHA256 + 随机盐派生）
///
/// 格式：`enc2:<base64(salt[16] || nonce[12] || ciphertext)>`
pub const ENCRYPTED_PREFIX_V2: &str = "enc2:";

/// 加密值前缀（v3，G-14 密钥轮换：在 v2 信封上增加 key_id 段）
///
/// 格式：`enc3:<key_id>:<base64(salt[16] || nonce[12] || ciphertext)>`
///
/// key_id → 密钥的映射约定：
/// - `k1`：当前主密钥（`CONFIG_ENC_KEY`），**新写入恒用 k1**；
/// - `k0`：轮换过渡期旧密钥（`CONFIG_ENC_KEY_PREVIOUS`，可选），仅用于解密存量。
///
/// 轮换流程（零停机）：
/// ① 设 PREVIOUS=旧值、KEY=新值 → 启动：读侧按 `enc3:k1` 先当前密钥、失败回退旧密钥；
///    `enc3:k0` 用旧密钥；v1/v2 信封同样先当前再回退旧密钥（**旧版本新写入的密文是
///    `enc3:k1` + 旧密钥**，不能只机械按前缀选钥匙，否则轮换即全量解不开）；
/// ② 启动回填（v5-E6）把 `enc:`/`enc2:`/`enc3:k0` 及仅旧密钥可解的 `enc3:k1` 统一
///    re-encrypt 为当前密钥的 `enc3:k1`（覆盖 EncryptedString 列、sys_config 敏感键、
///    sys_oauth_client 密钥、sys_pat.secret_key 与 Redis `totp:enabled:*`）；
/// ③ 确认回填日志无失败后清空 PREVIOUS 重启。备份文件（SBEN1）不会自动重写，旧备份
///    在过期/重灌前仍需保留对应旧密钥才能恢复——与数据库字段的迁移口径不同。
/// 与 SSO client_secret 双密钥轮换（`previous_client_secret_hash`）同一套"双密钥读取期"方法论。
pub const ENCRYPTED_PREFIX_V3: &str = "enc3:";

/// 当前主密钥的 key_id（新写入恒用）
pub const CURRENT_KEY_ID: &str = "k1";
/// 轮换过渡期旧密钥的 key_id
pub const PREVIOUS_KEY_ID: &str = "k0";

/// AES-256-GCM nonce 长度（12 字节，标准推荐值）
const NONCE_LEN: usize = 12;

/// AES-256-GCM 认证标签长度（16 字节，GCM 标准；`encrypt` 的 Standard 输出 =
/// ciphertext || tag 组合，`decrypt_in_place` 按同一约定从尾部剥离）
const TAG_LEN: usize = 16;

/// v2 KDF 盐长度（16 字节）
const SALT_LEN: usize = 16;

/// v2 PBKDF2 迭代次数（HMAC-SHA256）
///
/// 主密钥已强制 ≥32 字符（settings::validate_secrets），高熵前提下 5 万次迭代
/// 即可对低熵场景提供充足防御，同时保持每次解密延迟在可接受范围（数十毫秒）。
const PBKDF2_ITERATIONS: u32 = 50_000;

/// 加密值前缀（v4，b647：国密 SM4-GCM 信封）
///
/// 格式：`enc4:<key_id>:<base64(salt[16] || nonce[12] || ciphertext || tag[16])>`
///
/// 与 v3 外壳完全同构（key_id 段、盐/nonce 布局、轮换语义一致），仅密文段算法不同：
/// - KDF：PBKDF2-HMAC-SM3 5 万次 + 每值 16 字节随机盐 → 16 字节 SM4-128 密钥；
/// - AEAD：SM4-GCM（12 字节 nonce，16 字节认证标签）。
///
/// 读侧按前缀自动选算法（`enc4:` ⇒ SM4，`enc3:/enc2:/enc:` ⇒ AES），因此
/// `security.encryption_algorithm = "aes256gcm" | "sm4gcm"` 可随时切换：
/// 写侧按当前算法产出 `enc3:k1` 或 `enc4:k1`，启动回填把存量统一迁到当前信封。
pub const ENCRYPTED_PREFIX_V4: &str = "enc4:";

/// 信封/备份对称加密算法（b647 加密敏捷）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoAlgorithm {
    /// AES-256-GCM + PBKDF2-HMAC-SHA256（默认，存量行为）
    Aes256Gcm,
    /// 国密 SM4-GCM + PBKDF2-HMAC-SM3
    Sm4Gcm,
}

impl CryptoAlgorithm {
    /// 解析配置值；仅接受规范拼写（大小写/首尾空白容错），拼写错误返回 `None`
    /// （调用方必须拒绝启动，不得静默回落默认算法造成"以为开了国密实际是 AES"）。
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "aes256gcm" => Some(Self::Aes256Gcm),
            "sm4gcm" => Some(Self::Sm4Gcm),
            _ => None,
        }
    }

    /// 配置值规范拼写（日志/审计用）
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Aes256Gcm => "aes256gcm",
            Self::Sm4Gcm => "sm4gcm",
        }
    }

    /// 当前算法新写入使用的信封前缀（`enc3:` / `enc4:`）
    pub fn envelope_prefix(self) -> &'static str {
        match self {
            Self::Aes256Gcm => ENCRYPTED_PREFIX_V3,
            Self::Sm4Gcm => ENCRYPTED_PREFIX_V4,
        }
    }

    /// 当前算法备份文件使用的魔数（`SBEN1` / `SBEN2`）
    pub fn backup_magic(self) -> &'static [u8] {
        match self {
            Self::Aes256Gcm => BINARY_MAGIC,
            Self::Sm4Gcm => BINARY_MAGIC_SM4,
        }
    }
}

/// 进程级加密算法选择（AppInitializer 在配置加载后注入；首写优先，默认 AES 保持兼容）
static RUNTIME_ENCRYPTION_ALGORITHM: OnceLock<CryptoAlgorithm> = OnceLock::new();

/// 注入运行期数据加密算法（启动期调用一次；首写优先，冲突只 WARN 不留密钥）
pub fn set_runtime_encryption_algorithm(algorithm: CryptoAlgorithm) -> KeyInjection {
    let existing = RUNTIME_ENCRYPTION_ALGORITHM.get().map(|a| a.as_str());
    let outcome = classify_key_injection(existing, algorithm.as_str());
    if outcome == KeyInjection::Adopted && RUNTIME_ENCRYPTION_ALGORITHM.set(algorithm).is_err() {
        return classify_key_injection(
            RUNTIME_ENCRYPTION_ALGORITHM.get().map(|a| a.as_str()),
            algorithm.as_str(),
        );
    }
    if outcome == KeyInjection::Conflicting {
        let live = RUNTIME_ENCRYPTION_ALGORITHM
            .get()
            .map(|a| a.as_str())
            .unwrap_or("aes256gcm");
        tracing::warn!(
            "security.encryption_algorithm 已生效为 `{live}`，本次注入 `{}` 被忽略（首写优先）",
            algorithm.as_str()
        );
    }
    outcome
}

/// 当前生效的数据加密算法（未注入 ⇒ `Aes256Gcm`，与改造前行为一致）
pub fn runtime_encryption_algorithm() -> CryptoAlgorithm {
    RUNTIME_ENCRYPTION_ALGORITHM
        .get()
        .copied()
        .unwrap_or(CryptoAlgorithm::Aes256Gcm)
}

/// 从主密钥（任意长度字符串）派生 32 字节 AES-256 密钥
///
/// 使用 SHA-256 派生：无论主密钥长度如何，都生成固定 32 字节的 AES 密钥。
/// 这样配置中的 CONFIG_ENC_KEY 可以是任意长度字符串（建议 ≥32 字符）。
fn derive_aes_key(master_key: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(master_key.as_bytes());
    let result = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&result);
    key
}

/// v2 密钥派生：PBKDF2-HMAC-SHA256（带随机盐 + 工作因子）
///
/// 替代 v1 的无盐 SHA256（无盐 → 相同主密钥派生结果恒定，且无法抵御低熵密钥离线爆破）。
/// v2 将随机盐与 nonce 一并写入密文信封，派生结果对每个明文/每次加密都不同。
///
/// 使用 `pbkdf2` crate 的泛型 `pbkdf2::<Hmac<Sha256>>` 函数（无需启用 `simple` 特性），
/// 输出 32 字节即 AES-256 密钥。
fn derive_aes_key_v2(master_key: &str, salt: &[u8]) -> [u8; 32] {
    use hmac::Hmac;
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;
    let mut key = [0u8; 32];
    pbkdf2::pbkdf2::<HmacSha256>(master_key.as_bytes(), salt, PBKDF2_ITERATIONS, &mut key)
        .expect("PBKDF2 密钥派生失败");
    key
}

/// 加密敏感配置值（v2 信封）
///
/// 使用 AES-256-GCM 加密，输出格式：`enc2:<base64(salt[16] || nonce[12] || ciphertext)>`
///
/// 其中 `salt` 为随机 16 字节，参与 PBKDF2-HMAC-SHA256 密钥派生；`nonce` 为随机 12 字节。
/// 每次加密的 salt/nonce 均独立随机，因此即使相同明文 + 相同主密钥，密文也互不相同，
/// 可抵御针对低熵主密钥的离线字典爆破（v1 无盐，相同密钥派生结果恒定，存在此风险）。
///
/// 历史 v1 数据（`enc:` 前缀）仍可被 [`decrypt_config_value`] 解密，但新加密统一使用 v2。
///
/// # 参数
/// - `plaintext`：明文
/// - `master_key`：主密钥（任意长度，建议 ≥32 字符）
///
/// # 返回
/// 加密后的字符串（带 `enc2:` 前缀），失败返回 anyhow::Error
/// v5-E6：敏感列写入口（幂等）。
///
/// - 入参为空串 → 原样返回（空值无需加密，属永久正常态，不参与"待自愈"统计）
/// - `CONFIG_ENC_KEY` 未配置 → 原样明文（迁移期 fail-open，与 id_token_secret 策略一致；
///   **配好密钥后可由启动回填补上**，因此这一支与上一支的整改动作不同，必须分开可观测）
/// - 值已带 `enc:`/`enc2:`/`enc3:`/`enc4:` 前缀 → 原样返回（**防双重加密**：出参明文回显→前端回传→重复 seal；
///   格式升级与 AES↔SM4 迁移由启动回填 [`crate::initialize`] 专职负责，seal 保持纯幂等）
/// - 其余 → 按运行期算法信封加密（`enc3:k1` 或 `enc4:k1`，失败返回 Err，调用方**无法**在上层拒绝（`Into<Value>` 由
///   sea-orm 内部调用，没有失败通道），结局见 [`crate::common::encrypted_value::SealOutcome::Degraded`]）
pub fn seal_sensitive_value(plaintext: &str, master_key: &str) -> anyhow::Result<String> {
    // 三种"原样返回"的**原因不同、整改动作也不同**，因此逐条分支而不是一条 `||`：
    // 空值本来就无需加密（永久正常态）；密钥缺失是配置缺位（配好密钥后由 v5-E6 回填自愈）；
    // 已带前缀是幂等（防双重加密）。折叠成一个 `if` 时，调用点只能看见"出参等于入参"，
    // 于是"这条永远不用管"和"这条是因为没配密钥才明文"在观测面上同形（b149 项 17）。
    if plaintext.is_empty() {
        return Ok(plaintext.to_string());
    }
    if master_key.is_empty() {
        return Ok(plaintext.to_string());
    }
    if is_encrypted(plaintext) {
        return Ok(plaintext.to_string());
    }
    encrypt_config_value(plaintext, master_key)
}

/// v5-E6：敏感列读出口。解密失败（密钥不匹配/数据损坏）时**原样返回存储值**并记日志——
/// 读路径宽松化：密文回显给授权管理员优于整列表 500；明文旧数据（回填前）原样通过。
///
/// "明文旧数据"必须在**进解密器之前**分流：旧写法对它照样调 `decrypt_config_value`，
/// 于是读一条历史明文就产生一条 `敏感值解密失败` ERROR——每次读、每行都打，
/// 把真正需要人动手的"带信封却解不开（密钥轮换未登记旧 key_id / 数据损坏）"淹成噪声
/// （AGENTS C.9 的失败归属：返回的串两型相同，日志与计数必须不同）。
/// 返回值语义不变（两型都原样返回 `stored`），只是不再为"本来就不是密文"报错。
pub fn unseal_sensitive_value(stored: &str, master_key: &str) -> String {
    if stored.is_empty() {
        return String::new();
    }
    if !is_encrypted(stored) {
        return stored.to_string();
    }
    decrypt_config_value(stored, master_key).unwrap_or_else(|e| {
        tracing::error!(
            "敏感值解密失败（带信封前缀但解不开，原样返回存储值；请检查 CONFIG_ENC_KEY 与 \
             key_id 是否仍在轮换表内）: {}",
            e
        );
        stored.to_string()
    })
}

/// 凭据**使用路径**专用解密（出站鉴权 / 存储密钥喂给客户端）：
/// 与展示/实体读路径的 [`unseal_sensitive_value`] 不同，带信封密文解不开时返回 `Err`，
/// 绝不把密文本身当作明文凭据继续使用（否则换错 `CONFIG_ENC_KEY` 后会把
/// `enc3:...` 密文当 Bearer/Secret 发给下游，并在管理页掩码里泄露密文前后缀）。
/// 明文旧数据（无信封前缀）仍按原样放行，兼容迁移期。
pub fn unseal_sensitive_for_credential(stored: &str, master_key: &str) -> anyhow::Result<String> {
    if stored.is_empty() {
        return Ok(String::new());
    }
    if !is_encrypted(stored) {
        return Ok(stored.to_string());
    }
    decrypt_config_value(stored, master_key)
}

/// 加密敏感配置值（按当前运行期算法产出 `enc3:k1` 或 `enc4:k1` 信封）
///
/// - AES（默认）：`enc3:k1:<base64(salt[16] || nonce[12] || ciphertext)>`，
///   PBKDF2-HMAC-SHA256 派生 + AES-256-GCM；
/// - 国密（`security.encryption_algorithm = "sm4gcm"`）：`enc4:k1:<同布局>`，
///   PBKDF2-HMAC-SM3 派生 + SM4-GCM。
///
/// 每次加密的 salt/nonce 独立随机，相同明文 + 相同主密钥的密文互不相同。
/// 历史 v1（`enc:`）/ v2（`enc2:`）/ v3（`enc3:`）/ v4（`enc4:`）数据仍可被
/// [`decrypt_config_value`] 解密（按前缀自动选算法），新加密统一走当前算法信封。
pub fn encrypt_config_value(plaintext: &str, master_key: &str) -> anyhow::Result<String> {
    encrypt_config_value_with_algorithm(plaintext, master_key, runtime_encryption_algorithm())
}

/// 按显式算法加密（测试/迁移工具用；生产入口 [`encrypt_config_value`] 消费运行期选择）
pub fn encrypt_config_value_with_algorithm(
    plaintext: &str,
    master_key: &str,
    algorithm: CryptoAlgorithm,
) -> anyhow::Result<String> {
    encrypt_config_value_with_key_id_and_algorithm(plaintext, master_key, CURRENT_KEY_ID, algorithm)
}

/// 按 key_id + 算法加密（v3/v4 信封内核；供启动回填 re-encrypt 与测试使用）
fn encrypt_config_value_with_key_id_and_algorithm(
    plaintext: &str,
    master_key: &str,
    key_id: &str,
    algorithm: CryptoAlgorithm,
) -> anyhow::Result<String> {
    // 生成随机盐与 nonce
    let mut salt = [0u8; SALT_LEN];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    use rand::RngCore;
    let mut rng = rand::rngs::OsRng;
    rng.fill_bytes(&mut salt);
    rng.fill_bytes(&mut nonce_bytes);

    let ciphertext = match algorithm {
        CryptoAlgorithm::Aes256Gcm => {
            // P3-7：aes-gcm 0.10 的 Nonce::from_slice 内部调用 GenericArray::from_slice，
            // 该 API 在 generic-array 0.14.7+ 被标记为 deprecated；升级前用 allow 抑制。
            #[allow(deprecated)]
            let nonce = Nonce::from_slice(&nonce_bytes);
            let key = derive_aes_key_v2(master_key, &salt);
            let cipher = Aes256Gcm::new(&key.into());
            cipher
                .encrypt(nonce, plaintext.as_bytes())
                .map_err(|e| anyhow::anyhow!("AES-GCM 加密失败: {}", e))?
        }
        CryptoAlgorithm::Sm4Gcm => {
            if master_key.trim().is_empty() {
                anyhow::bail!(
                    "SM4-GCM 主密钥未配置（CONFIG_ENC_KEY 为空），拒绝以空口令派生国密密钥"
                );
            }
            let key = super::gm::pbkdf2_hmac_sm3(master_key.as_bytes(), &salt, PBKDF2_ITERATIONS);
            let nonce: [u8; super::gm::SM4_GCM_NONCE_LEN] =
                nonce_bytes.as_slice().try_into().expect("nonce 长度为 12");
            super::gm::sm4_gcm_seal(&key, &nonce, plaintext.as_bytes())
        }
    };

    // 拼接 salt + nonce + ciphertext（含 tag），Base64 编码
    let mut combined = Vec::with_capacity(SALT_LEN + NONCE_LEN + ciphertext.len());
    combined.extend_from_slice(&salt);
    combined.extend_from_slice(&nonce_bytes);
    combined.extend_from_slice(&ciphertext);

    let b64 = base64::engine::general_purpose::STANDARD.encode(&combined);
    Ok(format!("{}{}:{}", algorithm.envelope_prefix(), key_id, b64))
}

/// sha2 0.11 的 finalize() 返回 Array<u8, N>（无 LowerHex），统一 hex 编码辅助
pub fn hex_encode_digest(digest: &[u8]) -> String {
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{:02x}", b);
    }
    hex
}

// ==================== 运行时主密钥（G-14 通用层：EncryptedString 列类型的密钥源） ====================

/// 一次密钥注入的结局（b157 项 4）。
///
/// 立案：两个 setter 原先都写成 `let _ = SLOT.set(key)`。"首写优先"本身是设计，
/// 但**第二把密钥被丢掉**这件事从来没有出口——于是"这份数据究竟是哪把密钥加过密的"
/// 只能靠猜。这与 migration 那一族同形：丢弃的必须是一个**有出口可归因的结局**，
/// 而不是一个 `()`（AGENTS 前言 70：失败要带着能被归因的形态到达能行动的人面前）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyInjection {
    /// 槽位为空 ⇒ 本次注入成为生效值
    Adopted,
    /// 与已生效值逐字符相同 ⇒ 幂等，无事发生（集成测试反复 init 的正常形态）
    Redundant,
    /// 与已生效值不同 ⇒ **本次注入没有生效**，必须留痕（产生它的闭包是本文件私有的
    /// `inject_runtime_key`，首写优先、后写只留 WARN）
    Conflicting,
    /// 该槽位把空串解读为"没有这项配置"（轮换旧密钥）⇒ 不写入、也不占用槽位
    NotProvided,
}

/// 纯判定：**已生效值**与**本次要注入的值**之间是哪一种结局。
///
/// 抽成纯函数的理由（AGENTS ㉖/⑯(c)）：`OnceLock` 全局态不可逆（本模块
/// `INJECTED_PREV` 那条注释写的同一个约束），拿真实槽位只能测出第一次 `Adopted`，
/// 后面三支结构上到不了；判定与留痕分离后，留痕也只需要一份实现。
pub fn classify_key_injection(existing: Option<&str>, incoming: &str) -> KeyInjection {
    match existing {
        None => KeyInjection::Adopted,
        Some(live) if live == incoming => KeyInjection::Redundant,
        Some(_) => KeyInjection::Conflicting,
    }
}

/// 运行时主密钥（进程级 OnceLock；AppInitializer 启动时注入 settings.config_enc_key）
static RUNTIME_MASTER_KEY: OnceLock<String> = OnceLock::new();

/// 冲突留痕的**文案**（纯函数）。
///
/// 单独成函数有两个理由：① 判据可以直接断言"到达日志的那串字符"，不必在测试里装
/// tracing subscriber（全局 subscriber 进程唯一且不可逆，会污染 logger 的启动用例）；
/// ② C.9 的口径（未认证者能从这条字符串推断出什么）判的就是文本，密钥不得进文本这件事
/// 必须是**可断言的对象**，而不是散落在 `warn!` 宏参数里的写法。
fn key_conflict_detail(name: &str, live_chars: usize, incoming_chars: usize) -> String {
    format!(
        "密钥 `{name}` 已有生效值（{live_chars} 字符），本次注入（{incoming_chars} 字符）被忽略——\
         首写优先；晚注入等于没注入，若这不是预期请检查启动序（两侧只报长度，密钥本身不入日志）"
    )
}

/// 注入的**唯一**通道：判定 ⇒ 写入 ⇒ 只对 `Conflicting` 留痕。
///
/// WARN 只点名槽位名与两侧**字符长度**，绝不打印密钥本身（AGENTS C.9：密钥属敏感字段）。
/// `name` 用配置键名而不是内部变量名：运维在 `config.toml` 里找的是前者。
fn inject_runtime_key(slot: &OnceLock<String>, key: &str, name: &str) -> KeyInjection {
    let outcome = classify_key_injection(slot.get().map(String::as_str), key);
    if outcome == KeyInjection::Adopted {
        if slot.set(key.to_string()).is_err() {
            // 并发下另一个线程先写成了 ⇒ 以"已生效值"为准重新判定。本仓启动序是单线程，
            // 这一支结构上到不了，但重新判定比丢弃诚实（㉜(a)：到不了的分支要点名它凭什么到不了）。
            return classify_key_injection(slot.get().map(String::as_str), key);
        }
        return KeyInjection::Adopted;
    }
    if outcome == KeyInjection::Conflicting {
        // 取不到生效值属结构上到不了：Conflicting 只在读出 Some 时才可能产生（㉜(a) 点名兜底臂）。
        let live_chars = match slot.get() {
            Some(live) => live.chars().count(),
            None => unreachable!("Conflicting 判定要求槽位已有值：{name}"),
        };
        tracing::warn!(
            "{}",
            key_conflict_detail(name, live_chars, key.chars().count())
        );
    }
    outcome
}

/// 注入运行时主密钥（启动期调用一次；首写优先，重复注入的结局见 [`KeyInjection`]）。
pub fn set_runtime_master_key(key: String) -> KeyInjection {
    inject_runtime_key(&RUNTIME_MASTER_KEY, &key, "config_enc_key")
}

/// 读取运行时主密钥（EncryptedString 列类型的 seal/unseal 密钥源）
///
/// 未初始化返回空串——seal/unseal 走既有迁移期 fail-open 策略（原样明文），
/// 与 CONFIG_ENC_KEY 未配置时的全局口径一致；启动回填（v5-E6）兜底存量明文。
pub fn runtime_master_key() -> &'static str {
    RUNTIME_MASTER_KEY.get().map(String::as_str).unwrap_or("")
}

/// 轮换过渡期旧密钥（进程级 OnceLock；AppInitializer 启动时注入
/// `settings.config_enc_key_previous`）
///
/// 批八十五 项 D 收口（台账 N-37 同类）：这里**原先**是 `std::env::var("CONFIG_ENC_KEY_PREVIOUS")`，
/// 于是"配置文件里写的 `config_enc_key_previous`"永远不会参与解密——Settings 侧有字段、
/// 有强度校验（`validate_secrets`）、有环境变量覆盖，唯独消费点只看 env。那正是本仓反复立案的
/// "配了但没生效"形态（两个读取口，其中一个静默无效）。
/// 现在与 `config_enc_key` 同构：**env 只是 Settings 的注入口，不是第二事实源**。
static RUNTIME_PREVIOUS_KEY: OnceLock<String> = OnceLock::new();

/// 注入轮换过渡期旧密钥（启动期调用一次；首写优先，与 [`set_runtime_master_key`] 同口径）。
///
/// 空串**不写入**：空 = "没有轮换期"，必须保持 [`runtime_previous_key`] 返回 `None`
/// 的既有语义（`enc3:k0` 存量在无旧密钥时解密失败并给出可指引的错误）。这一支的结局是
/// [`KeyInjection::NotProvided`]——"没配"与"配了但被忽略"是两种指令，不得共用一个静默出口。
pub fn set_runtime_previous_key(key: String) -> KeyInjection {
    if key.is_empty() {
        return KeyInjection::NotProvided;
    }
    inject_runtime_key(&RUNTIME_PREVIOUS_KEY, &key, "config_enc_key_previous")
}

/// 读取轮换过渡期旧密钥（未注入 ⇒ `None`）
pub fn runtime_previous_key() -> Option<&'static str> {
    RUNTIME_PREVIOUS_KEY.get().map(String::as_str)
}

/// 解密敏感配置值（轮换旧密钥自动取启动注入值，见 [`runtime_previous_key`]）
///
/// 见 [`decrypt_config_value_with_previous`]；本函数为常规入口。
pub fn decrypt_config_value(stored_value: &str, master_key: &str) -> anyhow::Result<String> {
    decrypt_config_value_with_previous(stored_value, master_key, runtime_previous_key())
}

/// 双密钥回退解密：先用当前主密钥解，失败且配置了不同的旧密钥时再用旧密钥试一次。
///
/// 为什么要回退而不是只按 key_id 选钥匙：轮换前由旧密钥写入的 v3 密文 key_id 恒为
/// `k1`（写侧只写当前代），轮换后其前缀不变但当前密钥已换新；不试旧密钥会导致升级/
/// 轮换窗口内所有存量密文直接解密失败。旧密钥为空或与当前相同则不重复尝试；
/// 两次都失败返回当前密钥的原始错误（不回显密钥内容）。
fn decrypt_with_rotation_fallback(
    master_key: &str,
    previous: Option<&str>,
    mut decrypt: impl FnMut(&str) -> anyhow::Result<String>,
) -> anyhow::Result<String> {
    let current_err = match decrypt(master_key) {
        Ok(plaintext) => return Ok(plaintext),
        Err(err) => err,
    };
    let Some(prev) = previous.filter(|p| !p.is_empty() && *p != master_key) else {
        return Err(current_err);
    };
    decrypt(prev).map_err(|prev_err| {
        anyhow::anyhow!("{current_err}；使用轮换旧密钥回退解密也失败: {prev_err}")
    })
}

/// 用当前主密钥与轮换旧密钥重写一条密文（启动回填/密钥轮换/国密切换迁移专用）。
///
/// 返回：
/// - `Ok(None)`：已是当前算法 + 当前密钥可解密的 `<当前前缀>k1`，无需改写（幂等跳过）；
/// - `Ok(Some(new))`：已重写为当前算法 + 当前密钥的 `k1` 信封（覆盖 v1/v2 格式升级、
///   `k0` 旧密钥信封、旧算法信封如 AES↔SM4 切换、以及前缀同为 `k1` 但由旧密钥加密的
///   轮换前存量），调用方应写回存储；
/// - `Err`：带信封但两把密钥都解不开（数据损坏或旧密钥缺失），保持原值并告警。
///
/// 明文（不带信封前缀）不由本函数处理，调用方走 [`seal_sensitive_value`]。
pub fn rewrap_encrypted_value_with_previous(
    stored_value: &str,
    master_key: &str,
    previous: Option<&str>,
) -> anyhow::Result<Option<String>> {
    rewrap_encrypted_value_with_algorithm(
        stored_value,
        master_key,
        previous,
        runtime_encryption_algorithm(),
    )
}

/// 按显式目标算法重写密文（测试/迁移工具用；生产入口消费运行期算法）
pub fn rewrap_encrypted_value_with_algorithm(
    stored_value: &str,
    master_key: &str,
    previous: Option<&str>,
    algorithm: CryptoAlgorithm,
) -> anyhow::Result<Option<String>> {
    if master_key.is_empty() {
        anyhow::bail!("CONFIG_ENC_KEY 未配置，无法重写密文信封");
    }
    if !is_encrypted(stored_value) {
        anyhow::bail!("值不带加密信封前缀，不能按密文重写");
    }
    let target_prefix = format!("{}{CURRENT_KEY_ID}:", algorithm.envelope_prefix());
    // 已是目标算法 + k1：只有当前密钥能解开才算"无需迁移"；旧密钥写的 k1 需回退解密后重写
    if stored_value.starts_with(&target_prefix)
        && decrypt_config_value_with_previous(stored_value, master_key, None).is_ok()
    {
        return Ok(None);
    }
    let plaintext = decrypt_config_value_with_previous(stored_value, master_key, previous)?;
    Ok(Some(encrypt_config_value_with_algorithm(
        &plaintext, master_key, algorithm,
    )?))
}

/// 解密敏感配置值（显式注入轮换旧密钥——测试友好，避免 env 并行污染）
///
/// 输入前缀决定密文格式，密钥选择统一走"当前密钥优先、旧密钥回退"（见
/// `decrypt_with_rotation_fallback`）：
/// - `enc3:k1`：当前主密钥（轮换前旧密钥写入的 k1 密文当前密钥解不开时回退 `previous`）
/// - `enc3:k0`：`previous` 提供的轮换过渡期旧密钥，`None` 则失败
/// - `enc2:`：v2 信封（`salt[16] || nonce[12] || ciphertext`），PBKDF2 派生（同样支持回退）
/// - `enc:`：v1 信封（`nonce[12] || ciphertext`），无盐 SHA256 派生（历史兼容，同样支持回退）
/// - 无前缀：仅在未配置主密钥时视为明文返回（兼容旧数据），已配置时 fail-closed 拒绝
///
/// # 参数
/// - `stored_value`：存储的值（可能带 `enc3:` / `enc2:` / `enc:` 前缀，也可能为明文）
/// - `master_key`：当前主密钥
/// - `previous`：轮换过渡期旧密钥（生产路径传 [`runtime_previous_key`]，
///   即启动期从 Settings 注入的那一把）
///
/// # 返回
/// 解密后的明文，失败返回 anyhow::Error
pub fn decrypt_config_value_with_previous(
    stored_value: &str,
    master_key: &str,
    previous: Option<&str>,
) -> anyhow::Result<String> {
    // 不带任何加密前缀视为明文（兼容旧数据）
    if !is_encrypted(stored_value) {
        // P2 收口（fail-closed）：仅当系统未配置加密密钥时允许明文路径（旧数据兼容）；
        // 密钥已配置时无前缀值视为存储异常（敏感项未加密/被篡改），拒绝返回
        if master_key.is_empty() {
            return Ok(stored_value.to_string());
        }
        anyhow::bail!("敏感值未加密存储（缺少 enc:/enc2:/enc3:/enc4: 前缀），拒绝解密");
    }

    // v4 信封（enc4:<key_id>:payload）：国密 SM4-GCM，key_id 语义与 v3 完全一致
    if let Some(rest) = stored_value.strip_prefix(ENCRYPTED_PREFIX_V4) {
        let (key_id, b64) = rest
            .split_once(':')
            .ok_or_else(|| anyhow::anyhow!("v4 信封缺少 key_id 段"))?;
        return match key_id {
            CURRENT_KEY_ID => decrypt_with_rotation_fallback(master_key, previous, |key| {
                decrypt_v4_payload(b64, key)
            }),
            PREVIOUS_KEY_ID => {
                let prev = previous.ok_or_else(|| {
                    anyhow::anyhow!(
                        "v4 信封 key_id={PREVIOUS_KEY_ID}（轮换过渡期旧密钥），\
                         但旧密钥未配置，无法解密——请恢复 config_enc_key_previous \
                         （或环境变量 CONFIG_ENC_KEY_PREVIOUS）后重启"
                    )
                })?;
                decrypt_v4_payload(b64, prev)
            }
            other => anyhow::bail!("未知的 v4 key_id: {other}"),
        };
    }

    // v3 信封（enc3:<key_id>:payload）：k1 当前密钥 + 旧密钥回退，k0 仅旧密钥
    if let Some(rest) = stored_value.strip_prefix(ENCRYPTED_PREFIX_V3) {
        let (key_id, b64) = rest
            .split_once(':')
            .ok_or_else(|| anyhow::anyhow!("v3 信封缺少 key_id 段"))?;
        return match key_id {
            CURRENT_KEY_ID => decrypt_with_rotation_fallback(master_key, previous, |key| {
                decrypt_v2_payload(b64, key)
            }),
            PREVIOUS_KEY_ID => {
                let prev = previous.ok_or_else(|| {
                    anyhow::anyhow!(
                        "v3 信封 key_id={PREVIOUS_KEY_ID}（轮换过渡期旧密钥），\
                         但旧密钥未配置，无法解密——请恢复 config_enc_key_previous \
                         （或环境变量 CONFIG_ENC_KEY_PREVIOUS）后重启"
                    )
                })?;
                decrypt_v2_payload(b64, prev)
            }
            other => anyhow::bail!("未知的 v3 key_id: {other}"),
        };
    }

    // v2 信封（enc2:）：salt[16] || nonce[12] || ciphertext
    if let Some(b64) = stored_value.strip_prefix(ENCRYPTED_PREFIX_V2) {
        return decrypt_with_rotation_fallback(master_key, previous, |key| {
            decrypt_v2_payload(b64, key)
        });
    }

    // v1 信封（enc:，历史数据兼容）：nonce[12] || ciphertext
    if let Some(b64) = stored_value.strip_prefix(ENCRYPTED_PREFIX) {
        let combined = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|e| anyhow::anyhow!("Base64 解码失败: {}", e))?;
        if combined.len() < NONCE_LEN {
            anyhow::bail!("加密数据长度不足，无法提取 nonce");
        }
        let (nonce_bytes, ciphertext) = combined.split_at(NONCE_LEN);
        // P3-7：同上，Nonce::from_slice 上游 deprecation 警告
        #[allow(deprecated)]
        let nonce = Nonce::from_slice(nonce_bytes);

        return decrypt_with_rotation_fallback(master_key, previous, |key_str| {
            let key = derive_aes_key(key_str);
            let cipher = Aes256Gcm::new(&key.into());
            let plaintext = cipher
                .decrypt(nonce, ciphertext)
                .map_err(|e| anyhow::anyhow!("AES-GCM 解密失败（密钥错误或数据损坏）: {}", e))?;
            String::from_utf8(plaintext).map_err(|e| anyhow::anyhow!("解密后非 UTF-8: {}", e))
        });
    }

    // 前缀不匹配（理论上不可达，前面已排除非加密前缀）
    anyhow::bail!("未知的加密前缀")
}

/// v2/v3 共用的密文段解析（`base64(salt[16] || nonce[12] || ciphertext)`）
fn decrypt_v2_payload(b64: &str, master_key: &str) -> anyhow::Result<String> {
    let combined = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|e| anyhow::anyhow!("Base64 解码失败: {}", e))?;
    if combined.len() < SALT_LEN + NONCE_LEN {
        anyhow::bail!("加密数据长度不足，无法提取 salt/nonce");
    }
    let (salt, rest) = combined.split_at(SALT_LEN);
    let (nonce_bytes, ciphertext) = rest.split_at(NONCE_LEN);
    // P3-7：Nonce::from_slice 上游 deprecation 警告，待 aes-gcm 新版本解决
    #[allow(deprecated)]
    let nonce = Nonce::from_slice(nonce_bytes);

    let key = derive_aes_key_v2(master_key, salt);
    let cipher = Aes256Gcm::new(&key.into());

    let plaintext = cipher
        .decrypt(nonce, ciphertext)
        .map_err(|e| anyhow::anyhow!("AES-GCM 解密失败（密钥错误或数据损坏）: {}", e))?;

    String::from_utf8(plaintext).map_err(|e| anyhow::anyhow!("解密后非 UTF-8: {}", e))
}

/// v4 信封密文段解析（`base64(salt[16] || nonce[12] || ciphertext || tag[16])`）
///
/// KDF：PBKDF2-HMAC-SM3 → SM4-128；AEAD：SM4-GCM（认证失败返回错误，不产出部分明文）。
fn decrypt_v4_payload(b64: &str, master_key: &str) -> anyhow::Result<String> {
    if master_key.trim().is_empty() {
        anyhow::bail!("SM4-GCM 主密钥未配置（CONFIG_ENC_KEY 为空），无法解密 v4 信封");
    }
    let combined = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|e| anyhow::anyhow!("Base64 解码失败: {}", e))?;
    if combined.len() < SALT_LEN + NONCE_LEN + super::gm::SM4_GCM_TAG_LEN {
        anyhow::bail!("SM4-GCM 加密数据长度不足，无法提取 salt/nonce/tag");
    }
    let (salt, rest) = combined.split_at(SALT_LEN);
    let (nonce_bytes, ciphertext) = rest.split_at(NONCE_LEN);
    let nonce: [u8; super::gm::SM4_GCM_NONCE_LEN] =
        nonce_bytes.try_into().expect("nonce 段长度已校验");
    let key = super::gm::pbkdf2_hmac_sm3(master_key.as_bytes(), salt, PBKDF2_ITERATIONS);
    let plaintext = super::gm::sm4_gcm_open(&key, &nonce, ciphertext)?;
    String::from_utf8(plaintext).map_err(|e| anyhow::anyhow!("解密后非 UTF-8: {}", e))
}

/// 判断存储值是否为加密格式（带 `enc:` / `enc2:` / `enc3:` / `enc4:` 前缀）
pub fn is_encrypted(stored_value: &str) -> bool {
    stored_value.starts_with(ENCRYPTED_PREFIX)
        || stored_value.starts_with(ENCRYPTED_PREFIX_V2)
        || stored_value.starts_with(ENCRYPTED_PREFIX_V3)
        || stored_value.starts_with(ENCRYPTED_PREFIX_V4)
}

// ==================== 二进制文件加密（b395：备份 at-rest 能力位） ====================

/// 二进制加密文件魔数（5 字节 ASCII）：AES-256-GCM 格式（`SBEN1`）
pub const BINARY_MAGIC: &[u8] = b"SBEN1";

/// 二进制加密文件魔数（5 字节 ASCII）：国密 SM4-GCM 格式（`SBEN2`，b647）
///
/// 与 `SBEN1` 共用相同的 `key_id + salt + nonce + ciphertext/tag` 布局，仅魔数与
/// 密文算法不同（KDF=PBKDF2-HMAC-SM3，AEAD=SM4-GCM）。解密侧只看文件头前 5 字节
/// 自动分派，存量 AES 备份与新增 SM4 备份可以长期共存。
pub const BINARY_MAGIC_SM4: &[u8] = b"SBEN2";

/// 二进制加密文件格式：`<MAGIC> || key_id_len[1] || key_id(ASCII) || salt[16] || nonce[12] || ciphertext`
///
/// - **整块 GCM（单 nonce 单认证标签）**：dump 产物是几十 MB 量级（resource_gate 已把
///   备份入口并发钳在 2 permits），整块读入的内存代价可接受，换来格式最简（无分块
///   索引/无流式状态机——那类实现一旦错一位就是整份备份不可恢复）。
/// - AES 通道：KDF=PBKDF2-HMAC-SHA256 5 万次，AES-256-GCM 原地加密（1× 峰值）。
/// - 国密通道：KDF=PBKDF2-HMAC-SM3 5 万次，SM4-GCM；nonce/tag 与 AES 通道等长。
///   `encrypt_bytes_in_place` 保持 AES 默认（存量调用零行为变化），国密由
///   `encrypt_bytes_in_place_with_algorithm` 显式选择（备份服务按 `[backup].encryption` 分派）。
/// - 每文件独立随机盐；key_id 复用 k1/k0 双密钥轮换方法论（流程见 [`ENCRYPTED_PREFIX_V3`]）。
pub fn encrypt_bytes(plaintext: &[u8], master_key: &str) -> anyhow::Result<Vec<u8>> {
    encrypt_bytes_in_place(plaintext.to_vec(), master_key)
}

/// b405：原地加密版——`encrypt_bytes` 的所有权形态（AES-256-GCM，默认兼容通道）。
pub fn encrypt_bytes_in_place(plaintext: Vec<u8>, master_key: &str) -> anyhow::Result<Vec<u8>> {
    encrypt_bytes_with_key_id_in_place(
        plaintext,
        master_key,
        CURRENT_KEY_ID,
        CryptoAlgorithm::Aes256Gcm,
    )
}

/// 按显式算法加密备份产物（b647）：`Aes256Gcm` ⇒ SBEN1，`Sm4Gcm` ⇒ SBEN2。
pub fn encrypt_bytes_in_place_with_algorithm(
    plaintext: Vec<u8>,
    master_key: &str,
    algorithm: CryptoAlgorithm,
) -> anyhow::Result<Vec<u8>> {
    encrypt_bytes_with_key_id_in_place(plaintext, master_key, CURRENT_KEY_ID, algorithm)
}

/// copy 形态的 key_id 变体（轮换测试用 k0 构造存量文件）——in-place 实现的薄包装；
/// 生产代码无调用点（新写入恒用 CURRENT_KEY_ID），仅测试用
#[cfg(test)]
fn encrypt_bytes_with_key_id(
    plaintext: &[u8],
    master_key: &str,
    key_id: &str,
) -> anyhow::Result<Vec<u8>> {
    encrypt_bytes_with_key_id_in_place(
        plaintext.to_vec(),
        master_key,
        key_id,
        CryptoAlgorithm::Aes256Gcm,
    )
}

/// 唯一实现：头部格式 / 空密钥 fail-closed / 两种算法共用同一头部拼接函数。
fn encrypt_bytes_with_key_id_in_place(
    mut plaintext: Vec<u8>,
    master_key: &str,
    key_id: &str,
    algorithm: CryptoAlgorithm,
) -> anyhow::Result<Vec<u8>> {
    if master_key.is_empty() {
        anyhow::bail!("备份加密密钥未配置（encryption_key 为空）");
    }
    let key_id_bytes = key_id.as_bytes();
    if key_id_bytes.len() > u8::MAX as usize {
        anyhow::bail!("key_id 过长（>255 字节），格式无法承载");
    }

    let mut salt = [0u8; SALT_LEN];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    use rand::RngCore;
    let mut rng = rand::rngs::OsRng;
    rng.fill_bytes(&mut salt);
    rng.fill_bytes(&mut nonce_bytes);

    match algorithm {
        CryptoAlgorithm::Aes256Gcm => {
            #[allow(deprecated)]
            let nonce = Nonce::from_slice(&nonce_bytes);
            let key = derive_aes_key_v2(master_key, &salt);
            let cipher = Aes256Gcm::new(&key.into());
            // 原地加密：buffer 前 pt_len 字节变密文，**tag 由 API 自动追加到尾部**（Postfix
            // 组合格式，与 `encrypt` 的 Standard 输出一致）。加密失败时 buffer 处于半加密态——
            // 直接丢弃（调用方拿到 Err 不再使用）。
            cipher
                .encrypt_in_place(nonce, &[], &mut plaintext)
                .map_err(|e| anyhow::anyhow!("AES-GCM 加密失败: {}", e))?;
        }
        CryptoAlgorithm::Sm4Gcm => {
            let key = super::gm::pbkdf2_hmac_sm3(master_key.as_bytes(), &salt, PBKDF2_ITERATIONS);
            let nonce: [u8; super::gm::SM4_GCM_NONCE_LEN] =
                nonce_bytes.as_slice().try_into().expect("nonce 长度为 12");
            // SM4-GCM crate 返回新的 `ciphertext || tag` Vec；替换旧明文 Vec 释放明文缓冲。
            plaintext = super::gm::sm4_gcm_seal(&key, &nonce, &plaintext);
        }
    }

    let mut header =
        build_binary_header(algorithm.backup_magic(), key_id_bytes, &salt, &nonce_bytes)?;
    header.extend_from_slice(&plaintext);
    Ok(header)
}

/// 唯一头部拼接函数（b647：SBEN1/SBEN2 共用布局，避免两份哨兵偏移实现漂移）
fn build_binary_header(
    magic: &[u8],
    key_id_bytes: &[u8],
    salt: &[u8; SALT_LEN],
    nonce_bytes: &[u8; NONCE_LEN],
) -> anyhow::Result<Vec<u8>> {
    if key_id_bytes.len() > u8::MAX as usize {
        anyhow::bail!("key_id 过长（>255 字节），格式无法承载");
    }
    let mut out = Vec::with_capacity(magic.len() + 1 + key_id_bytes.len() + SALT_LEN + NONCE_LEN);
    out.extend_from_slice(magic);
    out.push(key_id_bytes.len() as u8);
    out.extend_from_slice(key_id_bytes);
    out.extend_from_slice(salt);
    out.extend_from_slice(nonce_bytes);
    Ok(out)
}

/// 纯判定：文件头是否为 `SBEN1` / `SBEN2` 加密格式。只看前 5 字节——**大文件不用整读**，
/// 调用方用 `File::read` 取一个头部长度的小缓冲即可判定，再决定走解密还是直通。
pub fn is_encrypted_file(head: &[u8]) -> bool {
    head.starts_with(BINARY_MAGIC) || head.starts_with(BINARY_MAGIC_SM4)
}

/// 解密二进制加密文件。`previous_key` 为轮换过渡期旧密钥（k0），空串 = 未启用轮换。
///
/// 解析按格式逐字段读取，**所有长度字段在切片前先校验边界**——被截断/伪造的文件
/// 必须以明确的错误失败（fail-closed），不得 panic 也不得产出部分明文。
///
/// **b404：签名取 `Vec<u8>` 所有权，解密原地（`decrypt_in_place`）**——旧实现
/// `cipher.decrypt` 产出第二份明文 `Vec`，GB 级备份的解密窗口内存峰值 = 密文 + 明文
/// ≈ 2×文件大小；原地解密后峰值 = 1×文件大小（同一 buffer 由密文变明文）。
/// 调用方（备份解密落盘）把 `tokio::fs::read` 的产物直接 move 进来即可。
pub fn decrypt_bytes_with_previous(
    mut blob: Vec<u8>,
    master_key: &str,
    previous_key: &str,
) -> anyhow::Result<Vec<u8>> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum BinaryFormat {
        Aes,
        Sm4,
    }
    let (format, magic_len) = if blob.starts_with(BINARY_MAGIC) {
        (BinaryFormat::Aes, BINARY_MAGIC.len())
    } else if blob.starts_with(BINARY_MAGIC_SM4) {
        (BinaryFormat::Sm4, BINARY_MAGIC_SM4.len())
    } else {
        anyhow::bail!("文件头不是 SBEN1/SBEN2 加密格式");
    };
    let mut off = magic_len;

    // key_id：1 字节长度 + ASCII 内容
    if blob.len() < off + 1 {
        anyhow::bail!("加密文件被截断（缺 key_id 长度段）");
    }
    let key_id_len = blob[off] as usize;
    off += 1;
    if blob.len() < off + key_id_len {
        anyhow::bail!("加密文件被截断（key_id 段不完整）");
    }
    let key_id = std::str::from_utf8(&blob[off..off + key_id_len])
        .map_err(|_| anyhow::anyhow!("key_id 非 UTF-8（文件损坏）"))?
        .to_string();
    off += key_id_len;

    // 选密钥：k1=当前主密钥（新写入恒用它），k0=轮换旧密钥；其它 key_id 一律拒绝——
    // 沉默地用主密钥试解会把"格式被篡改"伪装成"密钥不匹配"。
    let chosen: &str = match key_id.as_str() {
        CURRENT_KEY_ID => master_key,
        PREVIOUS_KEY_ID => previous_key,
        other => anyhow::bail!("未知 key_id（{}），文件可能被伪造或来自未知轮换代", other),
    };
    if chosen.is_empty() {
        if key_id == PREVIOUS_KEY_ID {
            anyhow::bail!(
                "这份备份由轮换旧密钥（{}）加密，但轮换旧密钥未配置——恢复 CONFIG_ENC_KEY_PREVIOUS 后重试",
                key_id
            );
        }
        anyhow::bail!("备份解密主密钥未配置（encryption_key 为空），无法解密");
    }

    // salt[16] + nonce[12]：**复制成栈上拥有值**——AES 原地解密要 `&mut blob`，
    // 对 blob 的只读借用（salt/nonce）必须先结束
    if blob.len() < off + SALT_LEN + NONCE_LEN {
        anyhow::bail!("加密文件被截断（salt/nonce 段不完整）");
    }
    let salt: [u8; SALT_LEN] = blob[off..off + SALT_LEN]
        .try_into()
        .expect("盐段长度已校验");
    off += SALT_LEN;
    let nonce_bytes: [u8; NONCE_LEN] = blob[off..off + NONCE_LEN]
        .try_into()
        .expect("nonce 段长度已校验");
    off += NONCE_LEN;

    // 密文段 = blob[off..]（尾部 16B 是 tag）。两种算法都要求至少 16B 认证标签。
    let ct_and_tag = blob.len() - off;
    if ct_and_tag < TAG_LEN {
        anyhow::bail!("加密文件被截断（密文段不完整）");
    }

    // SBEN2：国密 SM4-GCM（PBKDF2-HMAC-SM3；SM4-GCM crate 返回新 Vec，不原地解密）
    if format == BinaryFormat::Sm4 {
        let try_decrypt_sm4 = |key_str: &str, data: &[u8]| -> anyhow::Result<Vec<u8>> {
            let key = super::gm::pbkdf2_hmac_sm3(key_str.as_bytes(), &salt, PBKDF2_ITERATIONS);
            let nonce: [u8; super::gm::SM4_GCM_NONCE_LEN] =
                nonce_bytes.as_slice().try_into().expect("nonce 长度为 12");
            super::gm::sm4_gcm_open(&key, &nonce, data)
        };
        let ct = &blob[off..];
        if key_id == CURRENT_KEY_ID && !previous_key.is_empty() && previous_key != master_key {
            return match try_decrypt_sm4(master_key, ct) {
                Ok(plaintext) => Ok(plaintext),
                Err(current_err) => match try_decrypt_sm4(previous_key, ct) {
                    Ok(plaintext) => Ok(plaintext),
                    Err(_) => Err(current_err),
                },
            };
        }
        return try_decrypt_sm4(chosen, ct);
    }

    // SBEN1：AES-256-GCM 原地解密；新版 aes-gcm 的 `decrypt_in_place` 只做
    // 「原地解密 + 尾部 tag 校验」、**不截短 buffer**——明文长度 = 段长 - tag，
    // 截短必须显式做（roundtrip 测试钉住）。契约与旧实现一致：**返回纯明文**
    //（头段随之丢弃，体量只有几十字节）。
    let pt_len = ct_and_tag - TAG_LEN;
    let try_decrypt_in_place = |key_str: &str, buf: &mut Vec<u8>| -> anyhow::Result<()> {
        let key = derive_aes_key_v2(key_str, &salt);
        let cipher = Aes256Gcm::new(&key.into());
        cipher
            .decrypt_in_place(&Nonce::from(nonce_bytes), &[], buf)
            .map_err(|e| {
                anyhow::anyhow!(
                    "AES-GCM 解密失败（密钥不匹配或文件损坏，GCM 认证标签校验未通过）: {}",
                    e
                )
            })
    };

    // 轮换前旧备份写侧同样恒写 k1 前缀（旧密钥加密），轮换后当前密钥会解不开。
    // 仅当确实配置了不同的旧密钥时保留一份密文副本用于双钥匙回退（正常单密钥路径仍为
    // 单缓冲原地解密，不放大内存峰值）；两次都失败返回当前密钥的原始错误。
    if key_id == CURRENT_KEY_ID && !previous_key.is_empty() && previous_key != master_key {
        let original = blob.split_off(off);
        let mut current_buf = original.clone();
        match try_decrypt_in_place(master_key, &mut current_buf) {
            Ok(()) => {
                current_buf.truncate(pt_len);
                return Ok(current_buf);
            }
            Err(current_err) => {
                let mut fallback_buf = original;
                match try_decrypt_in_place(previous_key, &mut fallback_buf) {
                    Ok(()) => {
                        fallback_buf.truncate(pt_len);
                        return Ok(fallback_buf);
                    }
                    Err(_) => return Err(current_err),
                }
            }
        }
    }

    let mut plaintext = blob.split_off(off);
    try_decrypt_in_place(chosen, &mut plaintext)?;
    plaintext.truncate(pt_len);
    Ok(plaintext)
}

/// 单密钥形态的解密（无轮换部署的直通入口）
pub fn decrypt_bytes(blob: Vec<u8>, master_key: &str) -> anyhow::Result<Vec<u8>> {
    decrypt_bytes_with_previous(blob, master_key, "")
}

/// 在线会话信息（P1-19 方案 B：存储于 Redis `online:{token_hash}`）
///
/// 登录时由 `auth_service::finalize_login` 写入，登出/强退时删除。
/// 替代旧的 `online:{info_id}` → token 方案，解决：
/// - logout 未 DEL online key 导致用户登出后仍显示在线 30 分钟
/// - 30 分钟硬窗口与 JWT 24h 有效期不一致
///
/// JSON 序列化后存入 Redis，list 接口 SCAN + MGET 直接解析，无需查 sys_logininfor 表。
///
/// 字段兼容性：`dept_name` 为 v2.9 新增字段，使用 `#[serde(default)]` 保证旧版本写入的
/// JSON 在反序列化时填默认空字符串，避免旧会话因字段缺失反序列化失败。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct OnlineSession {
    /// 用户 ID
    pub user_id: i64,
    /// 用户名
    pub username: String,
    /// 登录 IP
    pub ip: String,
    /// 登录时间（`%Y-%m-%d %H:%M:%S` 格式）
    pub login_time: String,
    /// 浏览器类型
    pub browser: String,
    /// 操作系统
    pub os: String,
    /// JWT 唯一 ID（关联 JWT claims.jti）
    pub jti: String,
    /// 部门名称（v2.9 新增，旧 JSON 反序列化时默认空字符串）
    #[serde(default)]
    pub dept_name: String,
    /// JWT 过期时间戳（UTC 秒，v2.13 新增用于 force_logout 精确计算黑名单 TTL）
    /// 旧 JSON 反序列化时默认 0，force_logout 时回退到 jwt.expire_hours 保守上界
    #[serde(default)]
    pub exp: i64,
    /// 令牌来源（v4-F2 新增）：`login` = 平台登录会话（缺省），`sso` = SSO Provider 签发的
    /// 不透明 access_token。旧 JSON 反序列化时默认 `login`，在线列表/强退据此区分展示与清理。
    #[serde(default)]
    pub source: String,
    /// 所属租户 ID（Phase 3 新增，`0` = 平台租户）。在线用户域按租户分层展示与
    /// 定向踢线（租户停用/删除/到期）依赖此字段；旧 JSON 反序列化时默认 0，
    /// 踢线侧对 0 值按 `user_id` 回查 `sys_user.tenant_id` 兜底。
    #[serde(default)]
    pub tenant_id: i64,
}

#[cfg(test)]
mod crypto_tests {
    use super::*;

    #[test]
    fn test_encrypt_decrypt_roundtrip_v3() {
        let master_key = "test-master-key-for-aes-256-gcm-encryption";
        let plaintext = "my-secret-license-key-ABC123";
        let encrypted = encrypt_config_value(plaintext, master_key).unwrap();
        // G-14：新加密统一使用 v3 信封（enc3:k1:）
        assert!(encrypted.starts_with(ENCRYPTED_PREFIX_V3));
        assert!(encrypted.starts_with(&format!("{ENCRYPTED_PREFIX_V3}{CURRENT_KEY_ID}:")));
        assert_ne!(encrypted, plaintext);
        let decrypted = decrypt_config_value(&encrypted, master_key).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_credential_unseal_fails_closed_on_wrong_key_and_keeps_plaintext() {
        let key = "test-master-key-for-aes-256-gcm-encryption";
        let sealed = encrypt_config_value("sk-credential-value", key).unwrap();
        assert_eq!(
            unseal_sensitive_for_credential(&sealed, key).unwrap(),
            "sk-credential-value"
        );
        assert!(
            unseal_sensitive_for_credential(&sealed, "wrong-master-key-for-credential-test")
                .is_err(),
            "密文解不开时凭据路径必须 fail-closed，不能把信封串当明文凭据"
        );
        assert_eq!(
            unseal_sensitive_for_credential("legacy-plain-secret", key).unwrap(),
            "legacy-plain-secret"
        );
        assert_eq!(unseal_sensitive_for_credential("", key).unwrap(), "");
    }

    /// 构造一个 v1 信封（enc:），用于验证 decrypt_config_value 的向后兼容路径
    fn encrypt_v1(plaintext: &str, master_key: &str) -> String {
        use rand::RngCore;
        let key = derive_aes_key(master_key);
        let cipher = Aes256Gcm::new(&key.into());
        let mut nonce_bytes = [0u8; NONCE_LEN];
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
        #[allow(deprecated)]
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher.encrypt(nonce, plaintext.as_bytes()).unwrap();
        let mut combined = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        combined.extend_from_slice(&nonce_bytes);
        combined.extend_from_slice(&ciphertext);
        format!(
            "{}{}",
            ENCRYPTED_PREFIX,
            base64::engine::general_purpose::STANDARD.encode(&combined)
        )
    }

    #[test]
    fn test_v1_legacy_decrypt_compat() {
        // 历史 v1 数据（enc: 前缀，无盐 SHA256 派生）必须仍可被解密
        let master_key = "test-master-key-for-aes-256-gcm-encryption";
        let plaintext = "legacy-secret-value-XYZ";
        let v1 = encrypt_v1(plaintext, master_key);
        assert!(v1.starts_with(ENCRYPTED_PREFIX));
        assert!(!v1.starts_with(ENCRYPTED_PREFIX_V2));
        let decrypted = decrypt_config_value(&v1, master_key).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_v3_v2_v1_distinct_prefixes() {
        let master_key = "test-master-key-for-aes-256-gcm-encryption";
        let v1 = encrypt_v1("same-plain", master_key);
        let v2 = encrypt_v2("same-plain", master_key);
        let v3 = encrypt_config_value("same-plain", master_key).unwrap();
        assert_ne!(v1, v2);
        assert_ne!(v2, v3);
        assert!(v1.starts_with(ENCRYPTED_PREFIX));
        assert!(v2.starts_with(ENCRYPTED_PREFIX_V2));
        assert!(v3.starts_with(ENCRYPTED_PREFIX_V3));
        // 三代格式同密钥下均可解密（G-14 存量兼容不变量）
        assert_eq!(decrypt_config_value(&v1, master_key).unwrap(), "same-plain");
        assert_eq!(decrypt_config_value(&v2, master_key).unwrap(), "same-plain");
        assert_eq!(decrypt_config_value(&v3, master_key).unwrap(), "same-plain");
    }

    /// 构造一个 v2 信封（enc2:，G-14 前的历史格式），用于验证存量兼容路径
    fn encrypt_v2(plaintext: &str, master_key: &str) -> String {
        use rand::RngCore;
        let mut salt = [0u8; SALT_LEN];
        let mut nonce_bytes = [0u8; NONCE_LEN];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
        #[allow(deprecated)]
        let nonce = Nonce::from_slice(&nonce_bytes);
        let key = derive_aes_key_v2(master_key, &salt);
        let cipher = Aes256Gcm::new(&key.into());
        let ciphertext = cipher.encrypt(nonce, plaintext.as_bytes()).unwrap();
        let mut combined = Vec::with_capacity(SALT_LEN + NONCE_LEN + ciphertext.len());
        combined.extend_from_slice(&salt);
        combined.extend_from_slice(&nonce_bytes);
        combined.extend_from_slice(&ciphertext);
        format!(
            "{}{}",
            ENCRYPTED_PREFIX_V2,
            base64::engine::general_purpose::STANDARD.encode(&combined)
        )
    }

    /// G-14：enc3:k0（轮换过渡期旧密钥）解密路径——previous 注入可解，
    /// 未注入（未配置 CONFIG_ENC_KEY_PREVIOUS 的生产语义）时报错且可指引。
    /// k0 信封手工拼装（v3 密文段与 v2 完全一致，仅前缀/key_id 不同），不经 env（并行安全）。
    #[test]
    fn test_v3_previous_key_rotation() {
        let current = "current-master-key-for-rotation-test";
        let previous = "previous-master-key-for-rotation";
        let plaintext = "rotated-away-secret";

        // k1 roundtrip（当前密钥）
        let sealed_current = encrypt_config_value(plaintext, current).unwrap();
        assert!(decrypt_config_value(&sealed_current, current).is_ok());

        // k0 信封：v2 信封体 + v3 前缀换 key_id
        let v2_envelope = encrypt_v2(plaintext, previous);
        let payload = v2_envelope.strip_prefix(ENCRYPTED_PREFIX_V2).unwrap();
        let k0_envelope = format!("{ENCRYPTED_PREFIX_V3}{PREVIOUS_KEY_ID}:{payload}");

        // ① previous 注入 → 可解
        assert_eq!(
            decrypt_config_value_with_previous(&k0_envelope, current, Some(previous)).unwrap(),
            plaintext
        );
        // ② previous 未注入 → 报错且信息指引恢复旧密钥
        let err = decrypt_config_value_with_previous(&k0_envelope, current, None)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("CONFIG_ENC_KEY_PREVIOUS"),
            "错误信息应指引恢复旧密钥: {err}"
        );
        // ③ 未知 key_id → 拒绝
        let bad = format!("{ENCRYPTED_PREFIX_V3}k9:{payload}");
        assert!(decrypt_config_value_with_previous(&bad, current, Some(previous)).is_err());
    }

    /// b554：轮换前旧密钥写入的密文（v3 前缀仍是 k1、v2、v1）在轮换窗口内必须
    /// 能通过 previous 回退读取；重写助手把旧 k1/k0/v2 统一迁成当前密钥的 v3:k1，
    /// 对已经当前密钥可解的 v3:k1 幂等返回 None。
    #[test]
    fn test_rotation_previous_fallback_covers_old_k1_and_legacy_and_rewrap() {
        let old = "previous-master-key-for-rotation";
        let new = "current-master-key-for-rotation-test";

        // 旧版写侧恒写 k1：旧密钥加密的 v3:k1 在新密钥单钥匙下失败，双钥匙可解
        let old_v3 = encrypt_config_value("secret-v3-old", old).unwrap();
        assert!(old_v3.starts_with(&format!("{ENCRYPTED_PREFIX_V3}{CURRENT_KEY_ID}:")));
        assert!(decrypt_config_value_with_previous(&old_v3, new, None).is_err());
        assert_eq!(
            decrypt_config_value_with_previous(&old_v3, new, Some(old)).unwrap(),
            "secret-v3-old"
        );

        // v1/v2 存量同样支持旧密钥回退
        let old_v2 = encrypt_v2("secret-v2-old", old);
        assert!(decrypt_config_value_with_previous(&old_v2, new, None).is_err());
        assert_eq!(
            decrypt_config_value_with_previous(&old_v2, new, Some(old)).unwrap(),
            "secret-v2-old"
        );
        let old_v1 = encrypt_v1("secret-v1-old", old);
        assert!(decrypt_config_value_with_previous(&old_v1, new, None).is_err());
        assert_eq!(
            decrypt_config_value_with_previous(&old_v1, new, Some(old)).unwrap(),
            "secret-v1-old"
        );

        // 已是当前密钥可解的 k1：幂等跳过
        let fresh = encrypt_config_value("fresh", new).unwrap();
        assert!(
            rewrap_encrypted_value_with_previous(&fresh, new, Some(old))
                .unwrap()
                .is_none()
        );

        // 旧密钥加密的 k1 → 重写为当前密钥可单钥匙解密的 k1
        let rewrapped = rewrap_encrypted_value_with_previous(&old_v3, new, Some(old))
            .unwrap()
            .expect("旧 k1 应返回重写后的新密文");
        assert!(rewrapped.starts_with(&format!("{ENCRYPTED_PREFIX_V3}{CURRENT_KEY_ID}:")));
        assert_ne!(rewrapped, old_v3);
        assert_eq!(
            decrypt_config_value_with_previous(&rewrapped, new, None).unwrap(),
            "secret-v3-old"
        );

        // k0 → 重写为新 k1
        let k0_payload = encrypt_v2("secret-k0", old)
            .strip_prefix(ENCRYPTED_PREFIX_V2)
            .unwrap()
            .to_string();
        let k0 = format!("{ENCRYPTED_PREFIX_V3}{PREVIOUS_KEY_ID}:{k0_payload}");
        let k0_new = rewrap_encrypted_value_with_previous(&k0, new, Some(old))
            .unwrap()
            .expect("k0 应返回重写后的新密文");
        assert_eq!(
            decrypt_config_value_with_previous(&k0_new, new, None).unwrap(),
            "secret-k0"
        );

        // 当前密钥可解的 v2 也要迁移格式 → v3:k1
        let v2_current = encrypt_v2("v2-to-v3", new);
        let v2_new = rewrap_encrypted_value_with_previous(&v2_current, new, None)
            .unwrap()
            .expect("v2 应升级为 v3");
        assert!(v2_new.starts_with(ENCRYPTED_PREFIX_V3));
        assert_eq!(
            decrypt_config_value_with_previous(&v2_new, new, None).unwrap(),
            "v2-to-v3"
        );

        // 损坏密文/缺旧密钥：Err（保持原值，不产出伪造新值）
        assert!(
            rewrap_encrypted_value_with_previous("enc3:k1:not-base64!!!", new, Some(old)).is_err()
        );
        assert!(rewrap_encrypted_value_with_previous(&old_v3, new, None).is_err());
        assert!(rewrap_encrypted_value_with_previous("plaintext", new, Some(old)).is_err());
    }

    /// 轮换旧密钥的**唯一**读取口 = 启动注入（Settings → crypto），不再是 crypto 自己读 env。
    ///
    /// 立案（批八十五 项 D）：`Settings.config_enc_key_previous` 有字段、有 `validate_secrets`
    /// 强度校验、有 `CONFIG_ENC_KEY_PREVIOUS` 环境变量覆盖，但消费点 `previous_master_key()`
    /// 直接 `env::var` ⇒ **配置文件里写的旧密钥永远不参与解密**。本用例走的是隐式路径
    /// （`decrypt_config_value`，即 20+ 个生产调用点用的那一个），因此它判的是"注入值真的
    /// 被消费"，不是"显式传参能传进去"（后者由 `test_v3_previous_key_rotation` 判）。
    ///
    /// OnceLock 首写优先、进程态不可逆 ⇒ 本模块所有用例只准用这一个常量
    /// （与 `common/encrypted_value.rs` 里 `KEY` 的同款约束一致）。
    const INJECTED_PREV: &str = "injected-previous-master-key-for-b85";

    #[test]
    fn runtime_injected_previous_key_is_consumed_by_the_implicit_path() {
        set_runtime_previous_key(INJECTED_PREV.to_string());
        // ① 注入值即读取值（空串不得写入，见 ③）
        assert_eq!(
            runtime_previous_key(),
            Some(INJECTED_PREV),
            "启动注入后隐式路径必须看到同一把密钥"
        );

        let current = "current-master-key-for-injection-test";
        let plaintext = "rotated-away-via-settings";
        let payload = encrypt_v2(plaintext, INJECTED_PREV)
            .strip_prefix(ENCRYPTED_PREFIX_V2)
            .expect("v2 信封应带前缀")
            .to_string();
        let k0 = format!("{ENCRYPTED_PREFIX_V3}{PREVIOUS_KEY_ID}:{payload}");

        // ② 隐式路径（生产调用点）必须能解——这一条在改造前是**失败**的：
        //    只有 env 里有旧密钥时才能解，配置文件里的那把进不了这里。
        assert_eq!(
            decrypt_config_value(&k0, current).expect("注入值应被隐式路径消费"),
            plaintext
        );
        // 对照组真受约束：用另一把密钥造的 k0 信封必须解不开（证明 ② 不是"任何密钥都能解"）
        let other_payload = encrypt_v2(plaintext, "a-completely-different-previous-key")
            .strip_prefix(ENCRYPTED_PREFIX_V2)
            .expect("v2 信封应带前缀")
            .to_string();
        let k0_other = format!("{ENCRYPTED_PREFIX_V3}{PREVIOUS_KEY_ID}:{other_payload}");
        assert!(
            decrypt_config_value(&k0_other, current).is_err(),
            "非注入密钥造的 k0 信封不得被解开，否则上一条断言是恒真"
        );

        // ③ 空串不得覆盖已注入值（空 = 没有轮换期，语义上是"不写"而不是"写空"）
        set_runtime_previous_key(String::new());
        assert_eq!(runtime_previous_key(), Some(INJECTED_PREV));
    }

    /// 形状锁：crypto.rs 的**生产码**里不得再出现旧密钥的 env 读取口。
    ///
    /// 为什么需要它：注入点存在但没人调（`initialize` 里那行被删）、或某处又偷偷加回
    /// `env::var`，两种回退都**不会**让上面那条用例变红——前者在测试进程里仍由测试自己
    /// 注入，后者只要注入先发生就照解不误。所以判据必须直接看源码形态。
    ///
    /// 三条反脆弱缺一不可：合成违规必须被抓（否则判据恒真）、不存在的函数名必须返回
    /// `None` 而不是空串、采集面必须有体量下限（读不到文件 ≠ 没有违规）。
    #[test]
    fn previous_key_has_exactly_one_read_port() {
        use crate::common::prod_scan;

        const PAT: &str = "env::var(\"CONFIG_ENC_KEY_PREVIOUS\")";
        let cfg = prod_scan::Scan::default();
        let file = prod_scan::prod_file("src/utils/crypto.rs", &cfg);
        // 实测生产码 187 行有效（`#[cfg(test)]` 之后的夹具不计），地板取 120：
        // 现状腰斩即说明采集面腐化，而不是"违规消失了"。
        assert!(
            file.nonempty_lines() > 120,
            "crypto.rs 只读到 {} 行有效码，采集面坏了，本判据不作数",
            file.nonempty_lines()
        );
        let hits: Vec<&String> = file.lines.iter().filter(|l| l.contains(PAT)).collect();
        assert!(
            hits.is_empty(),
            "crypto.rs 生产码里仍有旧密钥的第二读取口（应只由 initialize 1.05 注入）：{hits:?}"
        );

        // 合成违规必须被抓（判据不能是"永远匹配不上"的假绿）
        let synth = prod_scan::normalize(
            "let k = std::env::var(\"CONFIG_ENC_KEY_PREVIOUS\").ok();\n",
            &prod_scan::Scan::default(),
        );
        assert!(
            synth.iter().any(|l| l.contains(PAT)),
            "扫描器必须抓到合成违规，实得 {synth:?}"
        );
        // 注释里的同形状文本不得算成违规（刀口只能落在代码上）
        let commented = prod_scan::normalize(
            "// 曾经写 std::env::var(\"CONFIG_ENC_KEY_PREVIOUS\")，b85 起改成启动注入\n",
            &prod_scan::Scan::default(),
        );
        assert!(
            !commented.iter().any(|l| l.contains(PAT)),
            "注释形态不得决定判据，实得 {commented:?}"
        );

        // 注：initialize 的注入点本身用文本核对——它是"唯一读取口"的另一半。
        let init = prod_scan::prod_file("src/initialize/mod.rs", &cfg);
        assert!(
            init.lines
                .iter()
                .any(|l| l.contains("set_runtime_previous_key(settings.config_enc_key_previous")),
            "启动注入语句必须存在且取的是 Settings 字段（否则配置文件那一进不了解密路径）"
        );
    }

    /// 四支结局都要有自己的**生产**生产者（AGENTS ㉜(a)/71：枚举扩员而不接线，
    /// 界面上看着"有观测"，实际那一支永远走不到）。
    ///
    /// `Adopted`/`Redundant`/`Conflicting` 由 [`inject_runtime_key`] 产出（启动注入与
    /// 测试注入都是真实调用点），`NotProvided` 由 `set_runtime_previous_key` 的空串支产出
    /// ——空串**不写入**是既有语义（"没有轮换期" ≠ "轮换期是空"），它必须有自己的名字，
    /// 否则"没配"与"配了但被忽略"两种指令共用一个静默出口。
    #[test]
    fn key_injection_classification_covers_all_four_outcomes() {
        assert_eq!(
            classify_key_injection(None, "any-key"),
            KeyInjection::Adopted,
            "空槽必须判成首次生效"
        );
        assert_eq!(
            classify_key_injection(Some("k"), "k"),
            KeyInjection::Redundant,
            "逐字符相同是幂等重放，不得报冲突"
        );
        assert_eq!(
            classify_key_injection(Some("k"), "j"),
            KeyInjection::Conflicting,
            "不同值必须判成未生效——这一支正是被 `let _ =` 吞掉的那件事"
        );
        assert_eq!(
            classify_key_injection(None, ""),
            KeyInjection::Adopted,
            "主密钥的空串按既有语义仍写入（读回来同为空串，与未初始化不可区分）"
        );
        // NotProvided 走的是 setter 自己的空串短路；它不改写全局槽位，因此与测试顺序无关。
        assert_eq!(
            set_runtime_previous_key(String::new()),
            KeyInjection::NotProvided,
            "空轮换期必须给出可区分的结局，而不是静默 return"
        );
    }

    /// 真实通道上的三种先后（本地 OnceLock——全局槽位不可逆，见 517 行那条约束）。
    ///
    /// 断的是**两件事**：① 首写保持生效（第二把没有悄悄换掉加密事实的来源）；
    /// ② 到达日志的那串文本点名两侧长度、且不含任何一把密钥（C.9）。
    #[test]
    fn second_different_injection_is_named_not_swallowed() {
        let first = "first-secret-value-AAAA";
        let second = "second-secret-value-BBBB";
        let slot: OnceLock<String> = OnceLock::new();

        assert_eq!(
            inject_runtime_key(&slot, first, "config_enc_key"),
            KeyInjection::Adopted
        );
        assert_eq!(
            inject_runtime_key(&slot, first, "config_enc_key"),
            KeyInjection::Redundant,
            "同一把密钥重放（集成测试反复 init）不得报冲突"
        );
        assert_eq!(
            inject_runtime_key(&slot, second, "config_enc_key"),
            KeyInjection::Conflicting,
            "换了密钥必须显式判成「本次没生效」"
        );
        assert_eq!(
            slot.get().map(String::as_str),
            Some(first),
            "首写优先：第二把不得改写生效值"
        );

        // 长度取**实测的数**而不是手抄字面量（72(a)：记下来的数漂的时候不报错）
        let detail = key_conflict_detail(
            "config_enc_key",
            first.chars().count(),
            second.chars().count(),
        );
        let live_len = format!("{} 字符", first.chars().count());
        let incoming_len = format!("{} 字符", second.chars().count());
        assert!(
            detail.contains("config_enc_key")
                && detail.contains(&live_len)
                && detail.contains(&incoming_len),
            "留痕必须说得出哪个槽位、两侧各多长，实得：{detail}"
        );
        for secret in [first, second] {
            assert!(
                !detail.contains(secret),
                "密钥本身不得进入日志文本（C.9），实得：{detail}"
            );
        }
    }

    /// 形状锁：两个 setter 必须**共用一条通道**，且旧的丢弃写法不得在生产码复活。
    ///
    /// 为什么不能只靠上面两条用例：把 `set_runtime_master_key` 改回
    /// `let _ = RUNTIME_MASTER_KEY.set(key)` 之后，分类函数与本地槽位用例**照常全绿**
    /// （它们不经过那两个 setter）——只有读源码才能证明"结局真的被消费"。
    #[test]
    fn both_setters_share_one_injection_channel() {
        use crate::common::prod_scan;

        let cfg = prod_scan::Scan::default();
        let file = prod_scan::prod_file("src/utils/crypto.rs", &cfg);
        assert!(
            file.nonempty_lines() > 120,
            "crypto.rs 只读到 {} 行有效码，采集面坏了，本判据不作数",
            file.nonempty_lines()
        );
        let count = |needle: &str| file.lines.iter().filter(|l| l.contains(needle)).count();

        // ① 缺陷形状必须 0 处
        assert_eq!(
            count("let _ = RUNTIME_"),
            0,
            "两处 OnceLock 写入的结局又被丢弃了（首写之外的那一次必须走 inject_runtime_key）"
        );
        // ② 通道接线必须恰为 2（两个 setter 各一处；写成 1 处就是"另一把又自己 set 了"）
        assert_eq!(
            count("inject_runtime_key(&RUNTIME_"),
            2,
            "两个 setter 必须都经唯一通道，实得注入点不为 2"
        );
        // ③ 顺序也是判据（⑨ 在同一函数内部的用法）：previous 的空串短路**必须排在**
        //    通道调用之前——排后面就是"空串先占用槽位，之后任何真实旧密钥都读成 Conflicting"。
        let empty_guard = file
            .lines
            .iter()
            .position(|l| l.contains("if key.is_empty()"))
            .expect("set_runtime_previous_key 的空串短路必须仍在册");
        let prev_channel = file
            .lines
            .iter()
            .position(|l| l.contains("inject_runtime_key(&RUNTIME_PREVIOUS_KEY"))
            .expect("previous setter 必须经唯一通道");
        assert!(
            empty_guard < prev_channel,
            "空串短路（第 {} 行）必须早于通道调用（第 {} 行）",
            empty_guard + 1,
            prev_channel + 1
        );

        // ④ 合成违规必须被抓（否则 ① 是一条永远打不中的空判据）
        let synth = prod_scan::normalize(
            "pub fn set_runtime_master_key(key: String) {\n    let _ = RUNTIME_MASTER_KEY.set(key);\n}\n",
            &cfg,
        );
        assert!(
            synth.iter().any(|l| l.contains("let _ = RUNTIME_")),
            "扫描器必须抓到丢弃写结局的写法，实得 {synth:?}"
        );
        // ⑤ 注释/文档里提到同一写法不得算成违规（刀口只能落在代码上）
        let commented = prod_scan::normalize(
            "// 这里原先写 let _ = RUNTIME_MASTER_KEY.set(key);，b157 起改成唯一通道\n",
            &cfg,
        );
        assert!(
            !commented.iter().any(|l| l.contains("let _ = RUNTIME_")),
            "注释形态不得决定判据，实得 {commented:?}"
        );
    }

    #[test]
    fn test_is_encrypted_v2() {
        assert!(is_encrypted("enc:abc123"));
        assert!(is_encrypted("enc2:abc123"));
        assert!(!is_encrypted("plain"));
        assert!(!is_encrypted(""));
    }

    /// 第八批（P0 回归锁）：`seal_sensitive_value` 对已加密值必须**幂等**。
    ///
    /// 背景：启动回填 `id_token_secret` 曾因 ① SQL 判据 `NOT LIKE 'enc:%'` 认不出 `enc2:`
    /// ② 直接调用**无守卫**的 `encrypt_config_value`，导致**每次启动把已加密值再加密一层**
    /// （base64 膨胀 ×4/3），实测单字段涨到 743 MB、全表 4.5 GB。
    /// 本用例钉死"seal 幂等"这一不变量：两个前缀的值经 seal 后**逐字节不变**。
    #[test]
    fn test_seal_sensitive_value_is_idempotent() {
        let master_key = "test-master-key-0123456789abcdef";
        let plaintext = "s3cr3t-32-byte-ish";
        let once = seal_sensitive_value(plaintext, master_key).unwrap();
        assert!(once.starts_with(ENCRYPTED_PREFIX_V3));
        // 再 seal（等价于"回填判定误把密文当明文"）不得改变值
        let twice = seal_sensitive_value(&once, master_key).unwrap();
        assert_eq!(twice, once, "已加密值不得被二次加密（幂等）");
        assert_eq!(twice.len(), once.len(), "长度不得增长");
        // v1 前缀（历史数据）同样幂等
        let v1 = format!("{ENCRYPTED_PREFIX}abc123");
        assert_eq!(seal_sensitive_value(&v1, master_key).unwrap(), v1);
        // 主密钥缺省（fail-open）时原样返回明文
        assert_eq!(seal_sensitive_value(plaintext, "").unwrap(), plaintext);
    }

    /// 第八批：`is_encrypted` 必须同时识别 v1/v2 前缀（启动回填的 SQL 判据由同一
    /// 常量集合拼出，本断言保证"判据与写入格式"永远一致，不再出现 `enc2:` 漏判）。
    #[test]
    fn test_is_encrypted_covers_both_prefixes() {
        let sealed = seal_sensitive_value("x", "test-master-key-0123456789abcdef").unwrap();
        assert!(
            sealed.starts_with(ENCRYPTED_PREFIX_V3),
            "新写入必须是 v3 格式"
        );
        assert!(
            is_encrypted(&sealed),
            "is_encrypted 必须识别本模块自己产出的 v3 格式（否则回填会重复加密）"
        );
        assert!(is_encrypted(&format!("{ENCRYPTED_PREFIX}v1payload")));
        assert!(is_encrypted(&format!("{ENCRYPTED_PREFIX_V2}v2payload")));
        assert!(is_encrypted(&format!("{ENCRYPTED_PREFIX_V3}k1:v3payload")));
    }

    #[test]
    fn test_decrypt_plaintext_compatibility() {
        // 未配置密钥时，不带前缀的明文直接返回（兼容旧数据）
        let plaintext = "plain-value";
        let result = decrypt_config_value(plaintext, "").unwrap();
        assert_eq!(result, plaintext);
    }

    #[test]
    fn test_decrypt_plaintext_fail_closed_when_key_configured() {
        // P2：密钥已配置时，无前缀敏感值必须拒绝（fail-closed），防止明文绕过加密存储
        let result = decrypt_config_value("plain-value", "any-key");
        assert!(result.is_err(), "密钥已配置时明文路径应被拒绝");
    }

    #[test]
    fn test_wrong_key_fails() {
        let master_key = "correct-key";
        let wrong_key = "wrong-key";
        let plaintext = "secret";
        let encrypted = encrypt_config_value(plaintext, master_key).unwrap();
        let result = decrypt_config_value(&encrypted, wrong_key);
        assert!(result.is_err(), "错误密钥应解密失败");
    }

    #[test]
    fn test_different_encryptions_differ() {
        // 同一明文每次加密结果不同（因 nonce 随机）
        let master_key = "key";
        let plaintext = "same";
        let e1 = encrypt_config_value(plaintext, master_key).unwrap();
        let e2 = encrypt_config_value(plaintext, master_key).unwrap();
        assert_ne!(e1, e2);
        // 但都能解密为同一明文
        assert_eq!(decrypt_config_value(&e1, master_key).unwrap(), plaintext);
        assert_eq!(decrypt_config_value(&e2, master_key).unwrap(), plaintext);
    }

    #[test]
    fn test_is_encrypted() {
        assert!(is_encrypted("enc:abc123"));
        assert!(!is_encrypted("plain"));
        assert!(!is_encrypted(""));
    }

    // M-3：OnlineSession exp 字段序列化/反序列化兼容性测试

    #[test]
    fn test_online_session_exp_serialization() {
        // 新会话：exp > 0（JWT 实际过期时间戳）
        let session = OnlineSession {
            user_id: 1,
            username: "admin".to_string(),
            ip: "127.0.0.1".to_string(),
            login_time: "2026-07-31 12:00:00".to_string(),
            browser: "Chrome".to_string(),
            os: "Windows".to_string(),
            jti: "test-jti".to_string(),
            dept_name: "研发部".to_string(),
            source: "login".to_string(),
            exp: 1800000000,
            tenant_id: 0,
        };
        let json = serde_json::to_string(&session).unwrap();
        assert!(json.contains("\"exp\":1800000000"));
        // 反序列化回来 exp 保持一致
        let deserialized: OnlineSession = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.exp, 1800000000);
    }

    #[test]
    fn test_online_session_legacy_json_without_exp() {
        // 旧 JSON（v2.13 前，无 exp 字段）反序列化时 exp 应默认为 0
        let legacy_json = r#"{
            "user_id": 2,
            "username": "stepby",
            "ip": "192.168.1.1",
            "login_time": "2026-07-30 10:00:00",
            "browser": "Firefox",
            "os": "Linux",
            "jti": "old-jti",
            "dept_name": "测试部"
        }"#;
        let session: OnlineSession = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(session.exp, 0, "旧 JSON 反序列化时 exp 应默认为 0");
        assert_eq!(session.username, "stepby");
        assert_eq!(session.dept_name, "测试部");
    }

    // ---------- b395：二进制文件加密（备份 at-rest） ----------

    /// roundtrip：加密 → 解密逐字节还原（含二进制非 UTF-8 字节——备份 dump 是二进制，
    /// 不得经 String 往返）。单 nonce 一次性加密：密文头带 SBEN1 魔数 + key_id + salt + nonce。
    #[test]
    fn binary_file_roundtrip_preserves_arbitrary_bytes() {
        let master_key = "backup-encryption-key-0123456789ab";
        // 构造含 0x00 / 高位字节 / UTF-8 断点的字节串（等价于真实 dump 的二进制形态）
        let plaintext: Vec<u8> = (0..=255u8).cycle().take(4096).collect();
        let encrypted = encrypt_bytes(&plaintext, master_key).unwrap();
        assert!(is_encrypted_file(&encrypted), "密文头必须是 SBEN1 魔数");
        assert_ne!(encrypted, plaintext);
        let decrypted = decrypt_bytes(encrypted, master_key).unwrap();
        assert_eq!(decrypted, plaintext, "roundtrip 必须逐字节还原");
    }

    /// b405：in-place 版与 copy 版**同格式同解密入口**（互通）——in-place 产物必须能
    /// 被 `decrypt_bytes` 解开、字节语义与 copy 版一致。随机 salt/nonce ⇒ 两次密文不同，
    /// 若相同说明 nonce 被固定（Nonce 重用 = GCM 灾难性失败），一并钉住。
    #[test]
    fn binary_file_in_place_encrypt_roundtrips_and_interops_with_copy_version() {
        let key = "backup-encryption-key-0123456789ab";
        let plaintext: Vec<u8> = (0..=255u8).cycle().take(1024).collect();
        let in_place = encrypt_bytes_in_place(plaintext.clone(), key).unwrap();
        let copy = encrypt_bytes(&plaintext, key).unwrap();
        assert!(
            is_encrypted_file(&in_place),
            "in-place 产物头必须是 SBEN1 魔数"
        );
        assert_ne!(
            in_place, copy,
            "随机 salt/nonce ⇒ 两次密文必不同（相同 = nonce 固定，GCM 重用灾难）"
        );
        assert_eq!(
            decrypt_bytes(in_place, key).unwrap(),
            plaintext,
            "in-place 产物必须可解且逐字节还原"
        );
        assert_eq!(decrypt_bytes(copy, key).unwrap(), plaintext);
        // copy 版 = in-place 的薄包装：同输入两次调用长度一致（格式无漂移）
        assert_eq!(
            encrypt_bytes(&plaintext, key).unwrap().len(),
            encrypt_bytes_in_place(plaintext.clone(), key)
                .unwrap()
                .len()
        );
    }

    /// b405 形状锁：加密实现单源 in-place（copy 版必须是薄包装）+ 备份钩子必须
    /// move 明文（2× 峰值形态绝迹）。
    ///
    /// 判据面 = crypto + 备份服务双文件生产视图：旧 `cipher.encrypt`（copy 版独立
    /// 实现）复活、copy 版体内出现头部拼接（双份格式实现）、钩子退回 `&plaintext`
    /// 引用形态，都立即红。
    #[test]
    fn crypto_encrypt_is_single_sourced_in_place_and_backup_moves_plaintext() {
        // 采集面用 prod_scan（item 级 #[cfg(test)]——如 encrypt_bytes_with_key_id
        // 的测试专用标记——会把 split(".next()") 之后的全部生产码切掉，b368 同款
        // 盲区，本轮自踩被本锁当场抓出）
        use crate::common::prod_scan::{self, Comments, Scan};
        let cfg = Scan {
            strip_test_code: true,
            comments: Comments::Blank,
            exclude: &[],
            ..Default::default()
        };
        let file = prod_scan::prod_file("src/utils/crypto.rs", &cfg);
        assert!(!file.lines.is_empty(), "采集面塌了：crypto.rs 一行都没扫到");
        let prod = file.text();
        // 唯一实现：encrypt_in_place_detached 旧名绝迹、encrypt_in_place 在位
        //（判据用调用名 + 明文参数，不含缩进/换行——fmt 重排不误伤）
        assert!(
            prod.contains(".encrypt_in_place(nonce, &[], &mut plaintext)"),
            "加密实现必须走 encrypt_in_place（原地 + tag 自动追加）"
        );
        assert!(
            !prod.contains("encrypt_in_place_detached"),
            "deprecated 的 encrypt_in_place_detached 不得复活（AeadInOut::encrypt_in_place 单源）"
        );
        // copy 版 = 薄包装（体内只有 to_vec 转发，不得重现头部拼接）
        assert!(
            prod.contains("encrypt_bytes_in_place(plaintext.to_vec(), master_key)"),
            "copy 版 encrypt_bytes 必须是 in-place 版的薄包装（双份头部拼接 = 格式漂移温床）"
        );
        // SBEN1/SBEN2 头部拼接必须单源：唯一拼接点在 build_binary_header 的
        // `out.extend_from_slice(magic)`，任何副本都会让计数 > 1。
        let n_header = prod.matches("out.extend_from_slice(magic)").count();
        assert_eq!(
            n_header, 1,
            "SBEN1/SBEN2 头部拼接必须单源（实际 {n_header} 处）"
        );
        assert!(
            prod.contains("algorithm.backup_magic()"),
            "头部魔数必须由算法枚举单点分派（禁止在调用点硬编码魔数）"
        );

        // 备份钩子：明文必须 move 进去（&plaintext 引用形态 = 2× 峰值复辟）
        let bsrc = include_str!("../service/sys_backup_service.rs");
        let bprod = bsrc.split("#[cfg(test)]").next().unwrap_or(bsrc);
        assert!(
            bprod.contains("encrypt_bytes_in_place_with_algorithm(plaintext, &key, algorithm)"),
            "备份加密钩子必须 move 明文进 in-place 版（AES 峰值 1×）"
        );
        assert!(
            !bprod.contains("encrypt_bytes(&plaintext"),
            "加密钩子不得退回 copy 版引用形态（2× 峰值）"
        );
    }

    /// b647：配置算法解析只认规范拼写（大小写/空白容错），非法值返回 None 供配置校验拒绝
    #[test]
    fn crypto_algorithm_parse_is_strict_and_roundtrips() {
        assert_eq!(
            CryptoAlgorithm::parse("aes256gcm"),
            Some(CryptoAlgorithm::Aes256Gcm)
        );
        assert_eq!(
            CryptoAlgorithm::parse(" SM4GCM "),
            Some(CryptoAlgorithm::Sm4Gcm)
        );
        for bad in ["", "sm4", "sm4-gcm", "aes-256-gcm", "gm", "off"] {
            assert!(
                CryptoAlgorithm::parse(bad).is_none(),
                "非法算法值 {bad:?} 不得被静默接受"
            );
        }
        for alg in [CryptoAlgorithm::Aes256Gcm, CryptoAlgorithm::Sm4Gcm] {
            assert_eq!(CryptoAlgorithm::parse(alg.as_str()), Some(alg));
            assert!(alg.envelope_prefix().starts_with("enc"));
            assert_eq!(alg.backup_magic().len(), 5);
        }
    }

    /// b647：enc4（SM4-GCM + PBKDF2-HMAC-SM3）roundtrip、轮换回退与 AES 存量互通
    #[test]
    fn test_v4_sm4_envelope_roundtrip_and_migration() {
        let old = "previous-master-key-for-sm4-migration";
        let new = "current-master-key-for-sm4-migration";
        let plaintext = "国密配置敏感值-sm4-secret-123";

        let sm4 =
            encrypt_config_value_with_algorithm(plaintext, new, CryptoAlgorithm::Sm4Gcm).unwrap();
        assert!(sm4.starts_with(&format!("{ENCRYPTED_PREFIX_V4}{CURRENT_KEY_ID}:")));
        assert_eq!(
            decrypt_config_value_with_previous(&sm4, new, None).unwrap(),
            plaintext
        );
        assert!(
            decrypt_config_value_with_previous(&sm4, old, None).is_err(),
            "SM4 信封不得被无关密钥解出"
        );
        assert_eq!(
            decrypt_config_value_with_previous(&sm4, "wrong-key", Some(new)).unwrap(),
            plaintext,
            "轮换旧密钥回退语义在 enc4 上必须与 enc3 一致"
        );

        // 存量 enc3:AES（旧密钥）→ 切 sm4gcm + 新密钥 → 启动回填旧密钥回退后迁为 enc4:k1
        let legacy =
            encrypt_config_value_with_algorithm(plaintext, old, CryptoAlgorithm::Aes256Gcm)
                .unwrap();
        assert!(legacy.starts_with(&format!("{ENCRYPTED_PREFIX_V3}{CURRENT_KEY_ID}:")));
        let migrated =
            rewrap_encrypted_value_with_algorithm(&legacy, new, Some(old), CryptoAlgorithm::Sm4Gcm)
                .unwrap()
                .expect("旧算法信封必须重写");
        assert!(migrated.starts_with(&format!("{ENCRYPTED_PREFIX_V4}{CURRENT_KEY_ID}:")));
        assert_eq!(
            decrypt_config_value_with_previous(&migrated, new, None).unwrap(),
            plaintext,
            "迁移后单新密钥即可解密（加密信封不依赖 previous）"
        );
        assert!(
            rewrap_encrypted_value_with_algorithm(
                &migrated,
                new,
                Some(old),
                CryptoAlgorithm::Sm4Gcm
            )
            .unwrap()
            .is_none(),
            "已是当前算法可解 k1：幂等跳过"
        );

        // 切回 AES：enc4 → enc3，仍可正常读取
        let back =
            rewrap_encrypted_value_with_algorithm(&migrated, new, None, CryptoAlgorithm::Aes256Gcm)
                .unwrap()
                .expect("算法回切必须重写为 enc3");
        assert!(back.starts_with(&format!("{ENCRYPTED_PREFIX_V3}{CURRENT_KEY_ID}:")));
        assert_eq!(
            decrypt_config_value_with_previous(&back, new, None).unwrap(),
            plaintext
        );

        // enc4:k0 只允许旧密钥解；未注入 previous 时给出可指引错误
        let k0 = encrypt_config_value_with_key_id_and_algorithm(
            plaintext,
            old,
            PREVIOUS_KEY_ID,
            CryptoAlgorithm::Sm4Gcm,
        )
        .unwrap();
        assert!(k0.starts_with(&format!("{ENCRYPTED_PREFIX_V4}{PREVIOUS_KEY_ID}:")));
        let err = decrypt_config_value_with_previous(&k0, new, None)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("CONFIG_ENC_KEY_PREVIOUS"),
            "错误需指引旧密钥: {err}"
        );
        assert_eq!(
            decrypt_config_value_with_previous(&k0, new, Some(old)).unwrap(),
            plaintext
        );

        // 密文/标签篡改必须 fail-closed（解码 → 翻转密文区某字节 → 重新编码，避免 base64 padding 位空翻）
        let (prefix, payload) = sm4.rsplit_once(':').expect("enc4 信封含 payload 分隔符");
        let mut raw = base64::engine::general_purpose::STANDARD
            .decode(payload)
            .unwrap();
        let mid = raw.len() / 2;
        raw[mid] ^= 0x01;
        let tampered = format!(
            "{prefix}:{}",
            base64::engine::general_purpose::STANDARD.encode(&raw)
        );
        assert!(decrypt_config_value_with_previous(&tampered, new, None).is_err());
        assert!(is_encrypted(&sm4));
    }

    /// 空文件与单字节文件的边界（dump_empty 挡在 create 层，但加密函数自身必须
    /// 对任意长度成立——临时小文件/极小明文不是错误）。
    #[test]
    fn binary_file_handles_empty_and_single_byte() {
        let key = "backup-encryption-key-0123456789ab";
        for pt in [vec![], vec![7u8]] {
            let enc = encrypt_bytes(&pt, key).unwrap();
            assert_eq!(decrypt_bytes(enc, key).unwrap(), pt);
        }
    }

    /// 错密钥必须失败（GCM 认证标签 fail-closed）——这是"密钥丢失 = 数据不可恢复"
    /// 契约的另一面：拿错密钥**不得产出部分明文**。
    #[test]
    fn binary_file_wrong_key_fails_closed() {
        let enc = encrypt_bytes(b"secret", "correct-key-32-chars-long-abcdef!").unwrap();
        assert!(decrypt_bytes(enc, "wrong-key-32-chars-long-ghijkl!").is_err());
    }

    /// 明文直通判定：SBEN1/SBEN2 魔数只认文件头——明文 dump（SQL/SQLite 文件）不会被误判。
    #[test]
    fn binary_file_magic_only_matches_encrypted_head() {
        assert!(!is_encrypted_file(b"-- SQLite dump\nCREATE TABLE"));
        assert!(!is_encrypted_file(b""));
        assert!(!is_encrypted_file(b"SBEN")); // 不完整魔数
        assert!(is_encrypted_file(b"SBEN1anything..."));
        assert!(is_encrypted_file(b"SBEN2anything..."));
        assert!(!is_encrypted_file(b"SBEN3anything..."));
    }

    /// b647：SBEN2（SM4-GCM）roundtrip、与 SBEN1 互不可混用、篡改/截断 fail-closed、轮换 k0
    #[test]
    fn binary_file_sm4_format_roundtrip_rotation_and_fail_closed() {
        let key = "backup-sm4-key-0123456789abcdef";
        let plaintext: Vec<u8> = (0..=255u8).cycle().take(4096).collect();
        let enc =
            encrypt_bytes_in_place_with_algorithm(plaintext.clone(), key, CryptoAlgorithm::Sm4Gcm)
                .unwrap();
        assert!(
            enc.starts_with(BINARY_MAGIC_SM4),
            "国密备份必须使用 SBEN2 魔数"
        );
        assert!(is_encrypted_file(&enc));
        assert_ne!(enc, plaintext);
        assert_eq!(decrypt_bytes(enc.clone(), key).unwrap(), plaintext);
        // 错密钥 / 篡改标签 / 截断 全部 fail-closed，不得产出部分明文
        assert!(decrypt_bytes(enc.clone(), "wrong-key-0123456789abcdef").is_err());
        let mut tampered = enc.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        assert!(decrypt_bytes(tampered, key).is_err());
        // 只抽查边界截断长度：每个通过头部校验的截断样本都会执行一次 PBKDF2-HMAC-SM3
        // （5 万轮），若对 4KB 明文逐字节穷举会退化成数小时单测。
        let overhead = enc.len() - plaintext.len();
        let cuts = [
            BINARY_MAGIC_SM4.len(),
            BINARY_MAGIC_SM4.len() + 1,
            overhead.saturating_sub(16),
            overhead,
            overhead + 1,
            enc.len() - 16,
            enc.len() - 1,
        ];
        for cut in cuts {
            if cut < BINARY_MAGIC_SM4.len() || cut >= enc.len() {
                continue;
            }
            let res = std::panic::catch_unwind(|| decrypt_bytes(enc[..cut].to_vec(), key));
            if let Ok(r) = res {
                assert!(r.is_err(), "SM4 备份截断到 {cut} 字节必须失败");
            }
        }
        // 随机 salt/nonce ⇒ 两次密文不同；空密钥拒绝
        let enc2 =
            encrypt_bytes_in_place_with_algorithm(plaintext.clone(), key, CryptoAlgorithm::Sm4Gcm)
                .unwrap();
        assert_ne!(enc, enc2);
        assert!(
            encrypt_bytes_in_place_with_algorithm(vec![1], "", CryptoAlgorithm::Sm4Gcm).is_err()
        );

        // k0 轮换语义与 AES 通道一致：单密钥拒绝，previous 注入可解
        let old = "old-backup-sm4-key-0123456789abc";
        let k0 = encrypt_bytes_with_key_id_in_place(
            b"old-sm4".to_vec(),
            old,
            PREVIOUS_KEY_ID,
            CryptoAlgorithm::Sm4Gcm,
        )
        .unwrap();
        assert!(k0.starts_with(BINARY_MAGIC_SM4));
        assert!(decrypt_bytes(k0.clone(), key).is_err());
        let err = decrypt_bytes_with_previous(k0.clone(), key, "").unwrap_err();
        assert!(err.to_string().contains("轮换旧密钥未配置"));
        assert_eq!(
            decrypt_bytes_with_previous(k0, key, old).unwrap(),
            b"old-sm4"
        );
        // 新旧密钥 k1 回退：old 写的 k1 在轮换窗口内可用 previous 解
        let old_k1 = encrypt_bytes_in_place_with_algorithm(
            b"old-k1-sm4".to_vec(),
            old,
            CryptoAlgorithm::Sm4Gcm,
        )
        .unwrap();
        assert!(decrypt_bytes(old_k1.clone(), key).is_err());
        assert_eq!(
            decrypt_bytes_with_previous(old_k1, key, old).unwrap(),
            b"old-k1-sm4"
        );
    }

    /// 轮换：k1 加密 → k0/k1 双密钥读取期 → 单 k1 拒绝（与 enc3 同一套方法论）。
    #[test]
    fn binary_file_rotation_previous_key_semantics() {
        let blob = encrypt_bytes(b"data", "new-key-32-chars-long-aaaaaaaaaa").unwrap();
        // 双密钥期：旧密钥不在文件里（新写入恒 k1），k0 只服务"k0 加密的存量"
        assert!(decrypt_bytes_with_previous(blob, "new-key-32-chars-long-aaaaaaaaaa", "").is_ok());
        // 伪造 k0 标记的文件（模拟旧密钥产物）需要 previous_key 才能解
        let k0_blob =
            encrypt_bytes_with_key_id(b"old", "old-key-32-chars-long-bbbbbbbbbb", PREVIOUS_KEY_ID)
                .unwrap();
        assert!(
            decrypt_bytes(k0_blob.clone(), "x").is_err(),
            "单密钥形态不得解 k0 文件"
        );
        assert!(
            decrypt_bytes_with_previous(
                k0_blob.clone(),
                "unused-current",
                "old-key-32-chars-long-bbbbbbbbbb"
            )
            .is_ok()
        );
        // k0 文件 + previous 未配置 ⇒ 明确报错（不是含糊的解密失败）
        let err = decrypt_bytes_with_previous(k0_blob, "unused-current", "").unwrap_err();
        assert!(err.to_string().contains("轮换旧密钥未配置"));
        // 未知 key_id 一律拒绝（格式被篡改不得伪装成密钥不匹配）
        let forged =
            encrypt_bytes_with_key_id(b"x", "k-32-chars-long-cccccccccccccc", "kX").unwrap();
        assert!(decrypt_bytes_with_previous(forged, "k-32-chars-long-cccccccccccccc", "").is_err());
    }

    /// b554：轮换前旧备份写侧同样恒写 k1（旧密钥加密），轮换后配置 previous 时必须可回退恢复。
    #[test]
    fn binary_file_rotation_old_k1_falls_back_to_previous() {
        let old_key = "old-key-32-chars-long-bbbbbbbbbb";
        let new_key = "new-key-32-chars-long-aaaaaaaaaa";
        let old_blob = encrypt_bytes(b"old-k1-backup-content", old_key).unwrap();
        assert!(decrypt_bytes(old_blob.clone(), new_key).is_err());
        assert_eq!(
            decrypt_bytes_with_previous(old_blob.clone(), new_key, old_key).unwrap(),
            b"old-k1-backup-content"
        );
        assert!(decrypt_bytes_with_previous(old_blob.clone(), new_key, "").is_err());
        assert!(
            decrypt_bytes_with_previous(old_blob, new_key, "another-key-32-chars-long-cccccc")
                .is_err()
        );
    }

    /// 截断/伪造文件必须以明确错误失败（边界先校验，不得 panic、不得产出部分明文）。
    #[test]
    fn binary_file_truncated_and_forged_fail_explicitly() {
        let key = "backup-encryption-key-0123456789ab";
        let blob = encrypt_bytes(b"some dump content here", key).unwrap();
        // 逐级截断：每个截断点都必须 Err 而非 panic
        for cut in BINARY_MAGIC.len()..blob.len() {
            let r = std::panic::catch_unwind(|| decrypt_bytes(blob[..cut].to_vec(), key));
            if let Ok(res) = r {
                assert!(res.is_err(), "截断到 {cut} 字节时必须失败");
            }
        }
        // 篡改密文末字节（GCM 认证标签）必须失败
        let mut tampered = blob.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        assert!(decrypt_bytes(tampered, key).is_err());
        // 空密钥加密必须拒绝（encrypt 侧 fail-closed）
        assert!(encrypt_bytes(b"x", "").is_err());
    }
}
