//! CORS 契约（b363）：浏览器**实际发送**与**实际读取**的自定义头必须在两份清单里。
//!
//! 为什么要有这条真机用例：`[server].cors_origins` 是受支持的分离部署形态，而 CORS 的
//! `allow_headers` / `expose_headers` 与前端代码是**两份各自演进的字面量**——
//!
//! - 前端 `utils/request.ts` 给每个请求注入 `X-Request-Id`，录制采集再注入 `X-Record-Into`；
//!   两者都不在 CORS-safelisted 请求头里，预检不放行时浏览器会拦下**整条请求**
//!   （同源部署完全无感，跨域部署下所有 API 调用失败）。
//! - 前端读取 `x-export-truncated`（导出截断提示）、`download-filename`（保存名）、
//!   `retry-after`（429 倒计时）、`x-request-id`（报障追踪号）；不 `expose` 时浏览器
//!   把它们藏起来，表现为"静默降级"而不是报错——最难发现的一类。
//!
//! 本用例直接在完整 app 上打预检与普通请求，任何一边漏配都会红。

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use tower::ServiceExt;

use super::TestContext;

/// 测试专属允许来源：**不读部署态 `config.toml`**（b694：CI fresh checkout 没有
/// 被 gitignore 的 config/config.toml ⇒ `cors_origins` 为空，用例在
/// `allowed_origin().expect(...)` 处必红）。实例级注入与部署配置解耦。
const TEST_CORS_ORIGIN: &str = "https://spa.cors-test.example";

async fn cors_ctx() -> TestContext {
    TestContext::new_with(&[], |s| {
        s.server.cors_origins = vec![TEST_CORS_ORIGIN.to_string()];
    })
    .await
}

/// 预检：前端发送的自定义请求头必须全部在 `access-control-allow-headers` 里。
#[tokio::test]
async fn preflight_allows_every_custom_request_header_the_spa_sends() {
    let ctx = cors_ctx().await;
    let origin = TEST_CORS_ORIGIN.to_string();

    let req = Request::builder()
        .method(Method::OPTIONS)
        .uri("/health")
        .header("origin", &origin)
        .header("access-control-request-method", "GET")
        .header(
            "access-control-request-headers",
            "x-request-id,x-record-into",
        )
        .body(Body::empty())
        .expect("构造预检请求失败");
    let resp = ctx.app.clone().oneshot(req).await.expect("预检执行失败");
    assert!(
        resp.status().is_success(),
        "预检应成功，实际 {}",
        resp.status()
    );
    let allow = resp
        .headers()
        .get("access-control-allow-headers")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_ascii_lowercase();
    for header in [
        "x-request-id",
        "x-record-into",
        "idempotency-key",
        "authorization",
    ] {
        assert!(
            allow.contains(header),
            "预检未放行 {header} ⇒ 跨域下浏览器会拦下带该头的请求：{allow:?}"
        );
    }
}

/// 普通请求：前端读取的自定义响应头必须全部出现在 `access-control-expose-headers`。
#[tokio::test]
async fn responses_expose_every_custom_header_the_spa_reads() {
    let ctx = cors_ctx().await;
    let origin = TEST_CORS_ORIGIN.to_string();

    let req = Request::builder()
        .uri("/health")
        .header("origin", &origin)
        .body(Body::empty())
        .expect("构造请求失败");
    let resp = ctx.app.clone().oneshot(req).await.expect("请求执行失败");
    assert_eq!(resp.status(), StatusCode::OK, "/health 应可用");

    let expose = resp
        .headers()
        .get("access-control-expose-headers")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_ascii_lowercase();
    for header in [
        "x-request-id",
        "x-export-truncated",
        "download-filename",
        "retry-after",
    ] {
        assert!(
            expose.contains(header),
            "响应头 {header} 未 expose ⇒ 跨域下前端读不到（表现为静默降级）：{expose:?}"
        );
    }
}
