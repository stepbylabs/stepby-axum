// stepby-axum/src/utils/captcha.rs

use captcha::Captcha;
use captcha::filters::{Dots, Noise, Wave};
use uuid::Uuid;

/// 验证码结果
pub struct CaptchaResult {
    /// 验证码 key（存 Redis，TTL 5 分钟）
    pub uuid: String,
    /// Base64 图片（不含 data:image/png;base64, 前缀）
    pub img_base64: String,
    /// 验证码明文（存 Redis 用于校验）
    pub code: String,
}

/// 验证码结果是否可用于下发与入库校验。
///
/// 极端字体/编码器失败时 `generate_captcha` 的兜底可能得到空 `code` 或空图片；
/// 空明文一旦写入存储，请求方提交空验证码即可通过校验，空图片也无法让用户识别。
/// 服务层必须在下发与写存储前拒绝这种不可用结果（fail-closed）。
pub fn is_usable_captcha(code: &str, img_base64: &str) -> bool {
    !code.is_empty() && !img_base64.is_empty()
}

/// 生成 5 位字母数字验证码（使用 captcha 1.0 API）
///
/// 安全加固：
/// - 字符集排除易混淆字符（0/O、1/I/L），32 字符
/// - 长度 5 位（组合空间 32^5 ≈ 3300 万）
/// - 多重滤镜叠加：Noise(0.5) + Wave 扭曲 + Dots 干扰点，有效抵御 OCR 识别
/// - captcha 1.0 关键变化：
///   - add_chars(n) 返回 &mut Self（不再返回 String），通过 chars_as_string() 获取明文
///   - view(w, h) 需要指定宽高
///   - as_base64() 直接返回 `Option<String>`（无需手动 base64 编码）
///   - Noise::new(strength) 需要强度参数
///
/// 已知 bug 修复：captcha 1.0 的 `add_char()` 在字体不支持某字符的 PNG 时静默跳过
/// （`random_char_as_image` 返回 None 时 `chars.push` 不执行），导致 `add_chars(5)`
/// 实际添加的字符数可能少于 5。修复方式：循环添加直到达到目标长度，最多重试 20 次；
/// 若整轮仍不足 5 位则整张重新生成（b521），绝不向 code 补齐图片里不存在的字符。
pub fn generate_captcha() -> CaptchaResult {
    const CHARSET: &str = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    const TARGET_LEN: usize = 5;
    const MAX_ROUNDS: usize = 3;
    const MAX_RETRIES_PER_ROUND: usize = 20;

    let mut fallback: Option<(String, String)> = None;
    for _ in 0..MAX_ROUNDS {
        let mut captcha = Captcha::new();
        captcha.set_chars(&CHARSET.chars().collect::<Vec<_>>());

        // 修复 captcha 1.0 bug：add_chars(5) 可能因字体不支持某些字符而少于 5 位
        let mut retries = 0;
        while captcha.chars_as_string().len() < TARGET_LEN && retries < MAX_RETRIES_PER_ROUND {
            captcha.add_char();
            retries += 1;
        }

        // 多重滤镜叠加，增强抗 OCR 能力
        captcha.apply_filter(Noise::new(0.5));
        captcha.apply_filter(Wave::new(2.0, 8.0).horizontal());
        captcha.apply_filter(Wave::new(3.0, 6.0).vertical());
        captcha.apply_filter(Dots::new(5).min_radius(2).max_radius(4));
        captcha.view(
            crate::common::constants::CAPTCHA_IMG_WIDTH,
            crate::common::constants::CAPTCHA_IMG_HEIGHT,
        );

        let code = captcha.chars_as_string();
        let img_base64 = captcha.as_base64().unwrap_or_default();
        if code.len() == TARGET_LEN && !img_base64.is_empty() {
            return CaptchaResult {
                uuid: Uuid::new_v4().to_string(),
                img_base64,
                code,
            };
        }
        if !code.is_empty() && !img_base64.is_empty() {
            fallback = Some((code, img_base64));
        }
    }

    // 极端兜底（字体/编码器异常）：返回最后一轮实际渲染出的字符与图片，保持两者严格同源；
    // 旧实现向 code 随机补字符但图片未同步渲染，用户按图片输入必然校验失败。
    let (code, img_base64) = fallback.unwrap_or_default();
    CaptchaResult {
        uuid: Uuid::new_v4().to_string(),
        img_base64,
        code,
    }
}

#[cfg(test)]
mod tests {
    use super::{generate_captcha, is_usable_captcha};

    #[test]
    fn test_usable_captcha_rejects_empty_code_or_image() {
        assert!(is_usable_captcha("ABCDE", "iVBORw0KGgo="));
        assert!(!is_usable_captcha("", "iVBORw0KGgo="));
        assert!(!is_usable_captcha("ABCDE", ""));
        assert!(!is_usable_captcha("", ""));
    }

    #[test]
    fn test_captcha_code_length() {
        // 验证修复后验证码长度始终为 5
        for _ in 0..crate::common::constants::CAPTCHA_NOISE_DOTS {
            let result = generate_captcha();
            assert_eq!(
                result.code.len(),
                5,
                "验证码长度应为 5，实际为 {}：{}",
                result.code.len(),
                result.code
            );
            assert!(!result.img_base64.is_empty(), "图片 base64 不应为空");
            assert!(!result.uuid.is_empty(), "uuid 不应为空");
        }
    }

    #[test]
    fn test_captcha_charset() {
        // 验证验证码只包含允许的字符
        let allowed = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
        for _ in 0..50 {
            let result = generate_captcha();
            for c in result.code.chars() {
                assert!(
                    allowed.contains(c),
                    "验证码包含不允许的字符 {}：{}",
                    c,
                    result.code
                );
            }
        }
    }
}
