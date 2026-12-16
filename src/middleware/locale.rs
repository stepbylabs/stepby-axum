// stepby-axum/src/middleware/locale.rs
//! Locale 中间件（T-05）
//!
//! 解析 `Accept-Language` → 协商到支持的语言 → 经 task-local `LOCALE` 注入，
//! 并回写 `Content-Language` 响应头。
//!
//! 协商规则（仅支持 zh-CN / en-US）：
//! 1. 按 q-value 降序解析请求头
//! 2. **`q=0` 视为"明确不接受"直接跳过**；q 越界钳到 `0..=1`（RFC 7231）
//! 3. 精确匹配支持集 → 命中
//! 4. 语言前缀回退（zh-* → zh-CN；en-* → en-US）
//! 5. 都不中 → 默认 zh-CN
//!
//! 响应头：`Content-Language` 回写实际生效语言，`Vary: Accept-Language` 声明内容协商
//! （`append` 而非 `insert`，不覆盖 CorsLayer 的 `Vary: Origin`）。
//!
//! 与 request_id_middleware 同款 `from_fn` 风格。

use axum::extract::Request;
use axum::http::{HeaderValue, header};
use axum::middleware::Next;
use axum::response::Response;

use crate::common::i18n::{DEFAULT_LOCALE, LOCALE, SUPPORTED_LOCALES};

/// 解析 Accept-Language 头并协商出支持的语言
///
/// q 值的两条 HTTP 语义（RFC 7231 §5.3.1 / §5.3.5）：
/// - `q=0` 表示**明确不接受**该语言（"not acceptable"），必须跳过而不是排在末尾；
/// - q 合法区间是 `0..=1`，越界值按非法处理（钳到边界，不因一个畸形 q 抛掉整条语言项）。
///
/// 旧实现只按 q 降序排，`q=0` 的条目照样参与命中——一条
/// `Accept-Language: en-US;q=0, zh-CN`（"别给我英文"）会被协商成 `en-US`，与本意相反。
/// 该行为此前被单测 `test_negotiate_q_zero_still_matched` 写成了契约（本轮反转，见测试注释）。
pub fn negotiate(accept: &str) -> String {
    // 解析并按 q-value 降序排序（q=0 直接丢弃：见函数文档）
    let mut entries: Vec<(String, f32)> = accept
        .split(',')
        .filter_map(|part| {
            let part = part.trim();
            if part.is_empty() {
                return None;
            }
            let (tag, q) = match part.split_once(';') {
                Some((t, rest)) => {
                    // 参数名大小写不敏感（RFC 7231），且 q 不一定紧跟语言标签：
                    // `en-US;level=1;q=0.5` 里的 q 才是权重。旧实现 `rest.split('=').nth(1)`
                    // 会取到 `1;q` 解析失败 ⇒ 抬成 1.0，把"次要语言"错排成首选。
                    let q = rest
                        .split(';')
                        .find_map(|param| {
                            let (name, value) = param.split_once('=')?;
                            if name.trim().eq_ignore_ascii_case("q") {
                                value.trim().parse::<f32>().ok()
                            } else {
                                None
                            }
                        })
                        // b546：parse 可能产出 NaN/Infinity（非有限值不满足 q 值语义，
                        // 且 NaN 会让排序比较器退化成 Equal）。按畸形 q 同样回退 1.0。
                        .filter(|q| q.is_finite())
                        .map(|q| q.clamp(0.0, 1.0))
                        .unwrap_or(1.0);
                    (t.trim().to_lowercase(), q)
                }
                None => (part.to_lowercase(), 1.0),
            };
            // `q=0` = 明确不接受：跳过。非有限 q 已在上方 filter 掉并回退 1.0。
            if q <= 0.0 {
                return None;
            }
            Some((tag, q))
        })
        .collect();
    entries.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));

    for (tag, _q) in &entries {
        // 精确匹配
        if let Some(matched) = SUPPORTED_LOCALES.iter().find(|s| s.to_lowercase() == *tag) {
            return matched.to_string();
        }
        // 前缀回退：按语言子标签边界匹配（zh / zh-*、en / en-*）。
        // b546：旧实现 starts_with("en") 会把 "enx" 当英文、把 "zhx" 当中文，
        // 而 RFC 4647 的前缀匹配只允许整标签相等或紧跟 `-`。
        if tag == "zh" || tag.starts_with("zh-") {
            return "zh-CN".to_string();
        }
        if tag == "en" || tag.starts_with("en-") {
            return "en-US".to_string();
        }
    }

    DEFAULT_LOCALE.to_string()
}

/// locale 中间件：解析头 → 协商 → task-local 注入 → 回写 Content-Language / Vary
///
/// `Vary` 为什么必须有：响应体（错误文案、导出表头、成功提示）随 `Accept-Language`
/// 变化，属于**内容协商**的结果。不下 `Vary: Accept-Language`，任何共享缓存
/// （CDN / 带 proxy_cache 的反代）都可能把某个语言的响应复用给另一个语言的客户端——
/// 本项目自带的 nginx 模板没有开 proxy_cache，但开源自托管用户在前面挂一层 CDN
/// 是常见形态，响应头是唯一能让缓存区分变体的地方。
///
/// 用 `append` 而不是 `insert`：CORS 层的 `Vary: Origin` 由 CorsLayer 写入，
/// 覆盖式 `insert` 会把它抹掉，导致按 Origin 区分的 CORS 响应被缓存串用（比缺 Vary 更糟）。
pub async fn locale_middleware(req: Request, next: Next) -> Response {
    let accept = req
        .headers()
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let locale = negotiate(accept);

    let locale_for_header = locale.clone();
    let resp = LOCALE.scope(locale, next.run(req)).await;

    let mut resp = resp;
    if let Ok(val) = HeaderValue::from_str(&locale_for_header) {
        resp.headers_mut().insert(header::CONTENT_LANGUAGE, val);
    }
    resp.headers_mut()
        .append(header::VARY, HeaderValue::from_static("Accept-Language"));
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::i18n::current_locale;

    #[test]
    fn test_negotiate_exact() {
        assert_eq!(negotiate("zh-CN"), "zh-CN");
        assert_eq!(negotiate("en-US"), "en-US");
    }

    #[test]
    fn test_negotiate_prefix() {
        assert_eq!(negotiate("zh-TW"), "zh-CN");
        assert_eq!(negotiate("zh"), "zh-CN");
        assert_eq!(negotiate("en-GB"), "en-US");
        assert_eq!(negotiate("en"), "en-US");
    }

    #[test]
    fn test_negotiate_qvalue_order() {
        // en 优先级更高时应选 en
        assert_eq!(negotiate("zh-CN;q=0.8,en-US;q=0.9"), "en-US");
        assert_eq!(negotiate("en;q=0.5,zh-CN;q=0.9"), "zh-CN");
    }

    #[test]
    fn test_negotiate_empty() {
        assert_eq!(negotiate(""), "zh-CN");
    }

    #[test]
    fn test_negotiate_unsupported() {
        assert_eq!(negotiate("fr-FR"), "zh-CN");
        assert_eq!(negotiate("ja-JP,de-DE"), "zh-CN");
    }

    #[test]
    fn test_default_locale_fallback() {
        // 无 task-local 时 current_locale 回退默认
        assert_eq!(current_locale(), "zh-CN");
    }

    // ---------- 边缘用例：大小写 / 非法 q / 空白 / 特殊标记 ----------

    #[test]
    fn test_negotiate_case_insensitive() {
        // 大写语言标签经 to_lowercase 归一化后精确匹配
        assert_eq!(negotiate("ZH-CN"), "zh-CN");
        assert_eq!(negotiate("EN-US"), "en-US");
        assert_eq!(negotiate("Zh-Tw"), "zh-CN"); // zh-* 前缀回退
    }

    #[test]
    fn test_negotiate_malformed_q_defaults_to_1() {
        // q 值非数字时回退 1.0（unwrap_or(1.0) 分支）
        assert_eq!(negotiate("en-US;q=abc"), "en-US");
        assert_eq!(negotiate("zh-CN;q="), "zh-CN");
        // b546：NaN 不是合法 q 值，同样按畸形值回退 1.0，而不是破坏排序比较器
        assert_eq!(negotiate("zh-CN;q=0.9, en-US;q=NaN"), "en-US");
    }

    #[test]
    fn test_negotiate_prefix_requires_subtag_boundary() {
        // b546：前缀回退只认 zh / zh-*、en / en-*；"enx"/"zhx" 不是对应语言
        assert_eq!(negotiate("enx"), "zh-CN");
        assert_eq!(negotiate("zhx, en-US"), "en-US");
        // 真实的子标签前缀仍然命中
        assert_eq!(negotiate("en-Latn"), "en-US");
        assert_eq!(negotiate("zh-Hant"), "zh-CN");
    }

    /// b360 反转契约：`q=0` 是 RFC 7231 的"明确不接受"，必须跳过。
    ///
    /// 旧用例 `test_negotiate_q_zero_still_matched` 断言 `en-US;q=0` ⇒ `en-US`——把
    /// "实现只排序不过滤"这件事写成了契约。影响面只在显式拒绝某语言的客户端
    /// （浏览器正常不发 q=0），但这类客户端恰恰是在表达"别给我这个语言"，
    /// 照旧返回等于语义相反；且它会让 `Vary` 缓存键的变体判断同样失真。
    #[test]
    fn test_negotiate_q_zero_is_not_acceptable() {
        assert_eq!(negotiate("en-US;q=0"), "zh-CN", "唯一候选被拒 ⇒ 回默认语言");
        assert_eq!(negotiate("en-US;q=0, zh-CN"), "zh-CN");
        assert_eq!(negotiate("en-US;q=0, zh-CN;q=0.1"), "zh-CN");
        // 全部候选都 q=0 ⇒ 没有可接受语言，回默认
        assert_eq!(negotiate("en-US;q=0, zh-CN;q=0"), "zh-CN");
    }

    /// 越界 q 钳到 `0..=1`（RFC：q 只允许 0~1），不因畸形值丢掉整条语言项。
    #[test]
    fn test_negotiate_q_out_of_range_is_clamped() {
        assert_eq!(negotiate("en-US;q=1.5, zh-CN;q=0.9"), "en-US");
        assert_eq!(negotiate("en-US;q=-1, zh-CN;q=0.5"), "zh-CN");
    }

    /// q 参数不一定是第一个参数，参数名大小写不敏感。
    ///
    /// 旧实现 `rest.split('=').nth(1)` 在 `en-US;level=1;q=0.5` 上取到 `1;q` ⇒ 解析失败
    /// ⇒ 抬成 1.0，于是"次要语言"被当成首选（与客户端意图相反）。
    #[test]
    fn test_negotiate_q_after_other_params() {
        assert_eq!(negotiate("en-US;level=1;q=0.5, zh-CN;q=0.9"), "zh-CN");
        assert_eq!(negotiate("en-US;Q=0.9, zh-CN;q=0.1"), "en-US");
        assert_eq!(negotiate("en-US;level=1;Q=0.5, zh-CN;q=0.4"), "en-US");
    }

    /// b360：内容协商的**响应头契约**。
    ///
    /// `Content-Language` 必须回写实际生效语言；`Vary` 必须声明 `Accept-Language`
    /// （响应体随它变化），且只能 **append**——内层 CorsLayer 写的 `Vary: Origin`
    /// 一旦被覆盖，按 Origin 区分的 CORS 响应会被共享缓存串用。
    #[tokio::test]
    async fn middleware_sets_content_language_and_appends_vary() {
        use axum::Router;
        use axum::body::Body;
        use axum::http::Request;
        use axum::routing::get;
        use tower::ServiceExt;

        async fn handler() -> axum::response::Response {
            // 模拟内层（CORS）已写过 Vary: Origin
            let mut resp = axum::response::Response::new(Body::from("ok"));
            resp.headers_mut().insert(
                axum::http::header::VARY,
                axum::http::HeaderValue::from_static("Origin"),
            );
            resp
        }

        let app = Router::new()
            .route("/x", get(handler))
            .layer(axum::middleware::from_fn(locale_middleware));

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/x")
                    .header("accept-language", "en-US")
                    .body(Body::empty())
                    .expect("构造请求失败"),
            )
            .await
            .expect("请求执行失败");
        assert_eq!(
            resp.headers()
                .get(axum::http::header::CONTENT_LANGUAGE)
                .and_then(|v| v.to_str().ok()),
            Some("en-US")
        );
        let vary: Vec<String> = resp
            .headers()
            .get_all(axum::http::header::VARY)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .map(|v| v.to_ascii_lowercase())
            .collect();
        assert!(
            vary.iter().any(|v| v.contains("accept-language")),
            "Vary 必须声明 Accept-Language（内容协商的响应体随它变化）：{vary:?}"
        );
        assert!(
            vary.iter().any(|v| v.contains("origin")),
            "Vary 只能用 append：覆盖式 insert 会把内层 CORS 的 Origin 抹掉：{vary:?}"
        );

        // 无语言头 ⇒ 回默认 zh-CN（并仍带两份 Vary）
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/x")
                    .body(Body::empty())
                    .expect("构造请求失败"),
            )
            .await
            .expect("请求执行失败");
        assert_eq!(
            resp.headers()
                .get(axum::http::header::CONTENT_LANGUAGE)
                .and_then(|v| v.to_str().ok()),
            Some("zh-CN")
        );
    }

    #[test]
    fn test_negotiate_whitespace_tolerance() {
        // 逗号/分号周围空白应被容忍（trim 处理）
        assert_eq!(negotiate(" zh-CN , en-US "), "zh-CN");
        assert_eq!(negotiate("en-US; q=0.5"), "en-US");
        assert_eq!(negotiate("  en  ; q = 0.4 "), "en-US");
    }

    #[test]
    fn test_negotiate_wildcard_and_empty_parts() {
        // * 通配符不支持 → 默认；空分段（连续逗号）被过滤
        assert_eq!(negotiate("*"), "zh-CN");
        assert_eq!(negotiate(",,,en-US,,,"), "en-US");
        assert_eq!(negotiate("  ,  , "), "zh-CN");
    }

    #[test]
    fn test_negotiate_prefix_fallback_respects_q_order() {
        // 多个同前缀语言按 q 值选最优先者；前缀回退在精确匹配失败后生效
        assert_eq!(negotiate("zh-TW;q=0.9,zh-HK;q=0.8"), "zh-CN");
        // en 前缀回退在 zh 之后时才选中（顺序无关，q 决定优先级）
        assert_eq!(negotiate("en-GB;q=0.9,zh-CN;q=0.8"), "en-US");
    }

    #[test]
    fn test_negotiate_supported_locale_with_q_value() {
        // 精确匹配不受 q 值影响（只要排在第一位）
        assert_eq!(negotiate("en-US;q=0.7,zh-CN;q=0.6"), "en-US");
        assert_eq!(negotiate("zh-CN;q=0.6,en-US;q=0.7"), "en-US");
    }

    #[test]
    fn test_negotiate_mixed_unsupported_and_prefix() {
        // 不支持的标签跳过，前缀回退在后续标签生效
        assert_eq!(negotiate("fr-FR;q=0.9,zh;q=0.5"), "zh-CN");
        assert_eq!(negotiate("ja-JP;q=0.9,en;q=0.5"), "en-US");
    }
}
