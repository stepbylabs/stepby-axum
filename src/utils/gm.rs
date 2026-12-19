//! 国密算法薄封装（b647）：SM3 摘要 / HMAC-SM3 / PBKDF2-HMAC-SM3 / SM4-GCM。
//!
//! 仅提供标准算法的确定性封装，不保存全局密钥、不做配置读取：
//! - 摘要：GB/T 32905-2016 SM3，输出 32 字节；
//! - 对称认证加密：SM4（GB/T 32907-2016）块密码 + GCM 认证模式（`sm4-gcm` crate，
//!   nonce 12 字节、tag 16 字节，输出 `ciphertext || tag`）；
//! - 密钥派生：PBKDF2-HMAC-SM3（Output 16 字节 = SM4-128 密钥）。
//!
//! 调用方：[`super::crypto`] 的 `enc4:` 信封与 `SBEN2` 备份格式；密码学参数
//! （盐长、nonce、迭代次数、密钥长度）全部由 `crypto` 模块单点决定。

use hmac::{Hmac, Mac as _};
use sha2_digest::Digest;
use sm3::Sm3;
use sm4_gcm::{Sm4Key, sm4_gcm_decrypt, sm4_gcm_encrypt};

/// SM3 摘要长度（字节）
pub const SM3_DIGEST_LEN: usize = 32;
/// SM4-128 密钥长度（字节）
pub const SM4_KEY_LEN: usize = 16;
/// SM4-GCM nonce 长度（字节，标准推荐值）
pub const SM4_GCM_NONCE_LEN: usize = 12;
/// SM4-GCM 认证标签长度（字节）
pub const SM4_GCM_TAG_LEN: usize = 16;

// digest 0.11 的 trait 由 sm3 内部依赖提供；直接经 sm3 重导出引用，
// 避免在 Cargo.toml 里为 trait 再显式声明一份 digest 版本。
use sm3::digest as sha2_digest;

/// 计算 SM3 摘要（32 字节）
pub fn sm3_digest(data: &[u8]) -> [u8; SM3_DIGEST_LEN] {
    let out = Sm3::digest(data);
    let mut digest = [0u8; SM3_DIGEST_LEN];
    digest.copy_from_slice(out.as_slice());
    digest
}

/// 计算 SM3 摘要的十六进制编码（小写 64 字符）
pub fn sm3_hex(data: &[u8]) -> String {
    super::crypto::hex_encode_digest(&sm3_digest(data))
}

/// 计算 HMAC-SM3（32 字节）
pub fn hmac_sm3(key: &[u8], data: &[u8]) -> [u8; SM3_DIGEST_LEN] {
    type HmacSm3 = Hmac<Sm3>;
    let mut mac =
        <HmacSm3 as hmac::KeyInit>::new_from_slice(key).expect("HMAC-SM3 接受任意长度密钥");
    mac.update(data);
    let out = mac.finalize().into_bytes();
    let mut digest = [0u8; SM3_DIGEST_LEN];
    digest.copy_from_slice(out.as_slice());
    digest
}

/// PBKDF2-HMAC-SM3 密钥派生（输出 16 字节 SM4-128 密钥）
///
/// `iterations` 由调用方传入（与 AES 通道共用同一迭代次数配置，避免两套 KDF 工作因子漂移）。
pub fn pbkdf2_hmac_sm3(password: &[u8], salt: &[u8], iterations: u32) -> [u8; SM4_KEY_LEN] {
    type HmacSm3 = Hmac<Sm3>;
    let mut key = [0u8; SM4_KEY_LEN];
    pbkdf2::pbkdf2::<HmacSm3>(password, salt, iterations, &mut key)
        .expect("PBKDF2-HMAC-SM3 密钥派生失败");
    key
}

/// SM4-GCM 加密：返回 `ciphertext || tag`（tag 16 字节）
pub fn sm4_gcm_seal(
    key: &[u8; SM4_KEY_LEN],
    nonce: &[u8; SM4_GCM_NONCE_LEN],
    plaintext: &[u8],
) -> Vec<u8> {
    let key = Sm4Key(*key);
    sm4_gcm_encrypt(&key, nonce, plaintext)
}

/// SM4-GCM 解密：校验并剥离尾部 16 字节 tag；认证失败/密文过短返回错误
pub fn sm4_gcm_open(
    key: &[u8; SM4_KEY_LEN],
    nonce: &[u8; SM4_GCM_NONCE_LEN],
    ciphertext_and_tag: &[u8],
) -> anyhow::Result<Vec<u8>> {
    if ciphertext_and_tag.len() < SM4_GCM_TAG_LEN {
        anyhow::bail!("SM4-GCM 密文长度不足（缺少认证标签）");
    }
    let key = Sm4Key(*key);
    sm4_gcm_decrypt(&key, nonce, ciphertext_and_tag)
        .map_err(|e| anyhow::anyhow!("SM4-GCM 认证解密失败（密钥不匹配或数据损坏）: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// GB/T 32905-2016 示例 1：SM3("abc")
    #[test]
    fn sm3_matches_gb_t_32905_vector() {
        assert_eq!(
            sm3_hex(b"abc"),
            "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"
        );
        assert_eq!(
            sm3_hex(b"abcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcd"),
            "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732"
        );
    }

    /// GB/T 32905-2016 示例 2 + HMAC-SM3 RFC 2104 结构自洽性
    #[test]
    fn hmac_sm3_is_deterministic_and_key_sensitive() {
        let a = hmac_sm3(b"key-1", b"payload");
        let b = hmac_sm3(b"key-1", b"payload");
        let c = hmac_sm3(b"key-2", b"payload");
        assert_eq!(a, b);
        assert_ne!(a, c);
        // HMAC 定义（RFC 2104）：H((K' xor opad) || H((K' xor ipad) || data))，
        // K' 为 key 右侧补零到块长 64 字节。
        let mut key_block = [0u8; 64];
        key_block[..b"key-1".len()].copy_from_slice(b"key-1");
        let mut inner: Vec<u8> = key_block.iter().map(|b| b ^ 0x36).collect();
        inner.extend_from_slice(b"payload");
        let inner_hash = sm3_digest(&inner);
        let mut outer: Vec<u8> = key_block.iter().map(|b| b ^ 0x5c).collect();
        outer.extend_from_slice(&inner_hash);
        assert_eq!(a, sm3_digest(&outer));
    }

    /// GB/T 32907-2016 示例 1：SM4 单块加密向量（确认底层块密码实现标准一致）
    #[test]
    fn sm4_block_matches_gb_t_32907_vector() {
        use sm4::cipher::{BlockEncrypt, KeyInit};
        let key = [
            0x01u8, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
            0x32, 0x10,
        ];
        let plaintext = key;
        let expected = [
            0x68u8, 0x1e, 0xdf, 0x34, 0xd2, 0x06, 0x96, 0x5e, 0x86, 0xb3, 0xe9, 0x4f, 0x53, 0x6e,
            0x42, 0x46,
        ];
        let cipher = sm4::Sm4::new_from_slice(&key).expect("SM4 密钥长度固定 16 字节");
        let mut block = sm4::cipher::Block::<sm4::Sm4>::default();
        block.copy_from_slice(&plaintext);
        cipher.encrypt_block(&mut block);
        assert_eq!(&block[..], &expected);
    }

    /// SM4-GCM 标准向量（BC 向量集，与 sm4-gcm crate 自测同源）：加密/解密/tag 篡改失败
    #[test]
    fn sm4_gcm_matches_known_vector_and_rejects_tamper() {
        let key = [0u8; 16];
        let nonce = [0u8; 12];
        let ct = sm4_gcm_seal(&key, &nonce, b"hello world");
        assert_eq!(
            super::super::crypto::hex_encode_digest(&ct),
            "1587c6137e306fed6a6a5f49539b6dd6fe2b7872c3279636db07c2"
        );
        assert_eq!(sm4_gcm_open(&key, &nonce, &ct).unwrap(), b"hello world");
        let mut tampered = ct.clone();
        tampered[0] ^= 0x01;
        assert!(sm4_gcm_open(&key, &nonce, &tampered).is_err());
        assert!(sm4_gcm_open(&key, &nonce, &ct[..15]).is_err());
    }

    #[test]
    fn pbkdf2_hmac_sm3_is_salted_and_deterministic() {
        let a = pbkdf2_hmac_sm3(b"master", b"salt-1", 100);
        let b = pbkdf2_hmac_sm3(b"master", b"salt-1", 100);
        let c = pbkdf2_hmac_sm3(b"master", b"salt-2", 100);
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.len(), SM4_KEY_LEN);
    }
}
