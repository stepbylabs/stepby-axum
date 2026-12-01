// stepby-axum/src/middleware/query_normalize.rs
//! 查询串「空值归一」中间件（b431）——把 `?a=` / `?a=%20` 在**进入任何提取器之前**
//! 归一成"该参数未提交"。
//!
//! ## 为什么必须在这一层做
//!
//! 判据口径与纯函数在 [`crate::common::query_norm`]（本模块只负责接线）。选中间件
//! 而不是逐 DTO 加 `deserialize_with`，理由是**采集面**：本仓有 200+ 处
//! `Query<T>` 提取点、80+ 个查询 DTO，逐字段标注既无法穷举也无法防止新增——
//! 而"归一"只依赖 `(键, 值)` 的形状，与业务 DTO 无关。放在这一层，**新增接口默认继承**。
//!
//! ## 位置与不变量
//!
//! - 必须**晚于** `uri_limit`（长度闸量的是原始请求行；先归一等于允许用空参数撑爆
//!   URI 却不被计入）——故挂在全局层且源码位置在 `uri_length_guard` **之后**
//!   （`.layer()` 后添加者在外层，见 `router::build_app` 的层序注释）。
//! - 必须**早于**一切 `FromRequestParts` 提取器（`Query`/`ValidatedQuery`/`Path`），
//!   全局层天然满足：`route_layer` 全部在它内层。
//! - **AK 开放接口跳过**：`ak_sign` 对"带 query 的请求"是 fail-closed 拒绝
//!   （`error.ak.query_not_covered`，协议只签 PATH）。若把 `?a=` 归一成"无 query"，
//!   同一个请求就会从"拒绝"变成"放行"——归一会**放宽**验签闸的判定面。故携带
//!   `x-ca-key` 的请求原样透传，由 `ak_sign` 自己决定。
//! - 归一只影响**查询串**，不碰请求体（表单体的同族问题由
//!   [`crate::common::extract::LenientForm`] 承担，二者共用同一纯函数）。
//! - 重写失败**不得**变成 5xx：解析不出新 URI 就原样放行并 WARN（归一失败时旧行为
//!   仍然成立——最坏结果退化为 b431 之前）。

use axum::extract::Request;
use axum::http::uri::PathAndQuery;
use axum::http::{Method, Uri};
use axum::middleware::Next;
use axum::response::Response;

use crate::common::query_norm::normalize_query_pairs;

/// AK 开放接口的签名头（`ak_sign` 用同一头名判定"这是签名请求"）。
const AK_KEY_HEADER: &str = "x-ca-key";

/// 把 `(原路径, 归一后的参数串)` 拼成新的 `PathAndQuery`。
///
/// 归一后为空时**保留 `?` 占位**：`/a?` 与 `/a` 在 RFC 3986 里语义等价
/// （均为"查询分量为空"），但保留占位能让 `uri.query()` 仍是 `Some("")`，
/// 与"请求确实带了查询串"这一事实一致——AK 闸与缓存键都不必为"归一是否清空了
/// 整个查询串"分支。**这是刻意的**，不是顺手。
fn rebuild(path: &str, normalized: &str) -> Option<PathAndQuery> {
    let mut s = String::with_capacity(path.len() + normalized.len() + 1);
    s.push_str(path);
    s.push('?');
    s.push_str(normalized);
    PathAndQuery::try_from(s).ok()
}

pub async fn query_normalize_middleware(mut req: Request, next: Next) -> Response {
    let method_ok = matches!(
        *req.method(),
        Method::GET | Method::HEAD | Method::DELETE | Method::OPTIONS
    );
    if method_ok
        // AK 签名请求：query 归一不得改变 `ak_sign` 的 fail-closed 判定
        && !req.headers().contains_key(AK_KEY_HEADER)
        && let Some(raw) = req.uri().query()
    {
        let normalized = normalize_query_pairs(raw);
        if normalized != raw {
            let path = req.uri().path().to_string();
            match rebuild(&path, &normalized) {
                Some(pq) => {
                    let mut parts = req.uri().clone().into_parts();
                    parts.path_and_query = Some(pq);
                    match Uri::from_parts(parts) {
                        Ok(uri) => {
                            let count = |s: &str| s.split('&').filter(|p| !p.is_empty()).count();
                            tracing::debug!(
                                dropped = count(raw).saturating_sub(count(&normalized)),
                                "查询串空值参数已归一（值为空的参数等同未提交）"
                            );
                            *req.uri_mut() = uri;
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "查询串归一后重建 URI 失败，按原样放行");
                        }
                    }
                }
                None => {
                    tracing::warn!("查询串归一后无法构造 path_and_query，按原样放行");
                }
            }
        }
    }
    next.run(req).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rebuild_keeps_empty_query_marker() {
        let pq = rebuild("/system/user/list", "").expect("`/a?` 必须是合法 PathAndQuery");
        assert_eq!(pq.as_str(), "/system/user/list?");
        assert_eq!(pq.query(), Some(""));
    }

    #[test]
    fn rebuild_keeps_encoded_keys() {
        let pq = rebuild("/x", "params%5BbeginTime%5D=2026-01-01").expect("合法");
        assert_eq!(pq.query(), Some("params%5BbeginTime%5D=2026-01-01"));
    }

    /// 形状锁：本中间件必须挂在全局层，且**晚于** uri_limit（源码位置在其后）。
    ///
    /// 判据读 `router/mod.rs` 生产码：`query_normalize_middleware` 的 `.layer(` 行
    /// 必须存在于 `uri_length_guard` 的 `.layer(` 行**之后**（后添加者在外层 ⇒
    /// 先量长度再归一）。
    #[test]
    fn middleware_is_wired_after_uri_limit() {
        let src = include_str!("../router/mod.rs");
        let norm_at = src
            .find("query_normalize_middleware")
            .expect("query_normalize_middleware 未接线 —— 空值归一形同不存在");
        let uri_at = src
            .find("uri_length_guard")
            .expect("uri_length_guard 必须存在（层序判据的锚点）");
        assert!(
            norm_at > uri_at,
            "空值归一必须晚于 URI 长度闸（否则超长查询串先被归一掉一部分再量长度，闸失效）"
        );
        // 反向活性：锚点确实在 `.layer(` 链上，不是文档注释
        let tail = &src[uri_at..];
        assert!(
            tail.contains(".layer("),
            "uri_length_guard 必须在 .layer( 链上（否则层序断言没有意义）"
        );
    }
}
