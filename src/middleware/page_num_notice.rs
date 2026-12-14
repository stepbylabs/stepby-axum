// stepby-axum/src/middleware/page_num_notice.rs
//! 分页钳制的**可见化**（b432 页码 / b482 每页条数 / b483 信号同源）。
//!
//! ## 立案（真机取证）
//!
//! `common::page::offset_of` 把 `page_num` 钳到 [`crate::common::page::MAX_PAGE_NUM`]（1000），理由是
//! `OFFSET deep × limit` 的扫描代价必须有上界。钳制本身没问题，问题是**没有任何
//! 信号回到调用方**：
//!
//! ```text
//! /monitor/logininfor/list?pageNum=1000&pageSize=10  -> first3=[21253, 21252, 21251]
//! /monitor/logininfor/list?pageNum=2000&pageSize=10  -> first3=[21253, 21252, 21251]
//! /monitor/logininfor/list?pageNum=999999&pageSize=10-> first3=[21253, 21252, 21251]
//! ```
//!
//! 三行数据的 `first3` **逐字相同**，而响应里既没有回显实际页码、也没有任何头。
//! 前端 `el-pagination` 按 `total` 算出 3093 页，用户可以点"最后一页"或直接跳页，
//! 于是界面上写着"第 3093 页"、表格里是第 1000 页的数据——**页码与数据错位，且
//! 用户无从得知**。做数据核对/审计的人会据此得出错误结论（"这段时间没有记录了"）。
//!
//! b482 补上同族的另一半：`PageDomain::limit()` 把 `pageSize` 钳到
//! [`crate::common::page::MAX_PAGE_SIZE`]（100）同样静默——真机 `pageSize=1000` 返回 `rows.length === 100`，
//! 响应里没有任何头，分页器仍写"每页 1000 条"。用户按"我选了 1000 条"估算覆盖面
//! （例如核对"这 300 条都在不在"），实际只拿到前 100 条。
//!
//! b483 修的是**信号来源**：b432 的实现从原始查询串里挑 `pageNum` 猜"这次是不是被钳了"，
//! 于是同一条钳制在两类端点上表现相反——
//! - `?page=2000&size=500`（`system/dataRule/list` 用 `page/size`）被 `offset_of`
//!   钳到第 1000 页、条数钳到 100，响应里**一个头都没有**（前端处理了
//!   `__pageNumClamped` 却永远收不到）；
//! - 接受 `pageNum` 但**不真正分页**的端点也会被加头——信号说的不是事实。
//!
//! 现在两条记录都由**真正执行 `clamp` 的代码**上报（`offset_of` / `PageDomain::limit`），
//! 中间件只负责把记录挂到响应头：参数名（`pageNum` / `page` / `size`）不再参与判定。
//!
//! ## 为什么用响应头而不是改响应体
//!
//! 与**既有的** `X-Export-Truncated` 同范式（`common::excel` 设置、前端 `download()`
//! 消费）：这是在**不改变既有 JSON 契约**的前提下给调用方一条侧道信号。改响应体
//! （加 `pageNum` 字段）要动所有列表 DTO 与所有既有消费方，而"页码被钳"是
//! 偶发事件，不值得为它扩大主契约面。
//!
//! ## 判据
//!
//! - 只在**确实发生钳制**时设置（两条记录均由钳制点上报，不是按请求参数猜）；
//! - 只在 **2xx** 响应上设置（4xx/5xx 的语义已经由状态码表达，再挂一条"页码被钳"
//!   只会误导——那类请求根本没走到分页查询）；
//! - 值就是**实际使用的值**（页码 = `MAX_PAGE_NUM`；每页条数 = 真正传给 SQL 的
//!   `LIMIT`，对 `page_args_capped(..., 200)` 的自有上限端点就是 200）；条数钳制还会
//!   成对下发 `x-page-size-requested`，让前端能判断信号归属（b484）；
//! - `pageNum` 缺失、非数字、为 0 或负数 ⇒ 不设置（这些由提取器/`offset_of` 各自
//!   归一，本中间件不重复判定它们的合法性，只回答一个问题："这次请求被钳了吗"）。
//!
//! ## 位置
//!
//! 挂在全局层、`query_normalize` **之内**（源码位置在其后 ⇒ 先归一再判）：
//! `?pageNum=` 归一后该参数消失 ⇒ 相应端点自然不会拿到越界页码，无需本层重复判定。
//! 响应侧读 `next.run()` 的返回值，故必须包住整个内层栈；两条 task-local 的作用域
//! 由 [`crate::common::page::run_with_clamp_report`] 统一建立——**这一层如果被挪走，
//! 两个头会一起失效**。

use axum::extract::Request;
use axum::http::{HeaderValue, header::HeaderName};
use axum::middleware::Next;
use axum::response::Response;

use crate::common::page;

/// 页码被钳制时回显**实际使用页码**的响应头。
pub const PAGE_NUM_CLAMPED_HEADER: HeaderName = HeaderName::from_static("x-page-num-clamped");

/// 每页条数被钳制时回显**实际使用条数**的响应头（b482）。
pub const PAGE_SIZE_CLAMPED_HEADER: HeaderName = HeaderName::from_static("x-page-size-clamped");

/// 每页条数被钳制时回显**请求值**的响应头（b484）。
///
/// 前端 `Pagination` 是全局注册组件（50 个页面共用），它只能靠这个值判断
/// "这条钳制信号是不是我发起的请求产生的"：只看实际值会让一个页面的钳制
/// 把其它 keep-alive 页面的分页器一起改写（10 条被改成 100 条，或 200 条被
/// 别人的 100 条上限压回 100）。值来自真正的钳制点，不是中间件猜参数名。
pub const PAGE_SIZE_REQUESTED_HEADER: HeaderName = HeaderName::from_static("x-page-size-requested");

pub async fn page_num_notice_middleware(req: Request, next: Next) -> Response {
    // 作用域必须包住**整个内层栈**：`offset_of` / `PageDomain::limit()` 在 handler 里
    // 执行时上报的记录，只能在这个作用域内读到。`run_with_clamp_report` 把
    // "建作用域 + 执行 + 取记录"收成一个函数，避免只包一半（b482 的坑）。
    let (mut resp, report) = page::run_with_clamp_report(next.run(req)).await;

    if resp.status().is_success() {
        if let Some((_requested, actual)) = report.page_num
            && let Ok(v) = HeaderValue::try_from(actual.to_string())
        {
            resp.headers_mut().insert(PAGE_NUM_CLAMPED_HEADER, v);
        }
        if let Some((requested, actual)) = report.page_size
            && requested > actual
            && let Ok(v) = HeaderValue::try_from(actual.to_string())
            && let Ok(r) = HeaderValue::try_from(requested.to_string())
        {
            resp.headers_mut().insert(PAGE_SIZE_CLAMPED_HEADER, v);
            resp.headers_mut().insert(PAGE_SIZE_REQUESTED_HEADER, r);
        }
    } else if report.any() {
        tracing::debug!(
            status = %resp.status(),
            page_num = ?report.page_num,
            page_size = ?report.page_size,
            "请求发生分页钳制但响应非 2xx，不追加钳制提示头"
        );
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::page::{ClampReport, MAX_PAGE_NUM, MAX_PAGE_SIZE, offset_of, page_args};

    /// 判据本体的双向自证：钳制阈值两侧必须给出不同结论。
    ///
    /// 只断言"超限时有头"是不够的——一个恒真的实现（无论多少页都加头）同样能过。
    /// 故对 `MAX_PAGE_NUM` 与 `MAX_PAGE_NUM + 1` 走**同一判据表达式**
    /// （`requested > MAX_PAGE_NUM`，与 `offset_of` 里那一句逐字同形），结果必须一假一真。
    #[tokio::test]
    async fn clamp_threshold_is_exclusive_on_the_boundary() {
        let (_, at_limit) = page::run_with_clamp_report(async {
            let _ = offset_of(MAX_PAGE_NUM, 10);
        })
        .await;
        assert_eq!(
            at_limit.page_num, None,
            "边界页不得被算作钳制（否则每一页都弹提示）"
        );

        let (_, over) = page::run_with_clamp_report(async {
            let _ = offset_of(MAX_PAGE_NUM + 1, 10);
        })
        .await;
        assert_eq!(
            over.page_num,
            Some((MAX_PAGE_NUM + 1, MAX_PAGE_NUM)),
            "边界 + 1 必须被算作钳制，且头值必须是实际使用的页"
        );
    }

    /// 头名与值形状锁：前端按字面量读 `x-page-num-clamped`，改名等于静默失效。
    #[test]
    fn header_name_and_value_shape() {
        assert_eq!(PAGE_NUM_CLAMPED_HEADER.as_str(), "x-page-num-clamped");
        let v = HeaderValue::try_from(MAX_PAGE_NUM.to_string()).expect("必须可解析");
        assert_eq!(v.to_str().unwrap(), "1000");
    }

    /// b482：每页条数的头名同样是前后端契约的字面量。
    #[test]
    fn page_size_header_name_shape() {
        assert_eq!(
            PAGE_SIZE_CLAMPED_HEADER.as_str(),
            "x-page-size-clamped",
            "前端 request.ts 按这个字面量读头，改名等于信号静默丢失"
        );
        assert_eq!(
            PAGE_SIZE_REQUESTED_HEADER.as_str(),
            "x-page-size-requested",
            "前端 Pagination 按这个字面量判断钳制信号归属，改名会让跨页改写回归"
        );
    }

    /// b482：task-local 作用域内的上报能被读到，且**边界值不触发**。
    #[tokio::test]
    async fn page_size_clamp_is_recorded_inside_scope_only() {
        let (_, at_limit) = page::run_with_clamp_report(async {
            let (_, limit) = page_args(1, MAX_PAGE_SIZE);
            assert_eq!(limit, MAX_PAGE_SIZE);
        })
        .await;
        assert_eq!(at_limit.page_size, None, "边界值不得被算作钳制");

        let (_, over) = page::run_with_clamp_report(async {
            let (_, limit) = page_args(1, MAX_PAGE_SIZE + 1);
            assert_eq!(limit, MAX_PAGE_SIZE);
        })
        .await;
        assert_eq!(over.page_size, Some((MAX_PAGE_SIZE + 1, MAX_PAGE_SIZE)));

        // 作用域外静默忽略：没有响应可挂头，不得 panic
        page::note_page_size_clamp(1000, 100);
        assert_eq!(page::take_page_size_clamp(), None);
    }

    /// b482：**两条钳制通道都要上报**——`PageDomain::limit()` 才是列表端点的主通道。
    ///
    /// 变异实证（b482 §5.5 M2-a）：删掉 `limit()` 里的 `note_page_size_clamp` 调用，
    /// 上面那条只覆盖 `page_args` 的判据**全绿** —— 主通道的信号能在判据眼前静默消失。
    /// 这条补上主通道：边界值不记录、超限记录实际值（与 `page_args` 一侧同口径）。
    #[tokio::test]
    async fn page_size_clamp_is_reported_by_page_domain_limit() {
        use crate::common::page::PageDomain;

        let (_, over) = page::run_with_clamp_report(async {
            // clippy `field_reassign_with_default`：直接构造，不在 Default 上回填字段
            let d = PageDomain {
                page_size: MAX_PAGE_SIZE + 1,
                ..Default::default()
            };
            assert_eq!(d.limit(), MAX_PAGE_SIZE, "limit() 必须把条数钳到上限");
        })
        .await;
        assert_eq!(
            over.page_size,
            Some((MAX_PAGE_SIZE + 1, MAX_PAGE_SIZE)),
            "PageDomain::limit() 必须上报被替换的事实（否则列表端点全部静默）"
        );

        let (_, at_limit) = page::run_with_clamp_report(async {
            let d = PageDomain {
                page_size: MAX_PAGE_SIZE,
                ..Default::default()
            };
            assert_eq!(d.limit(), MAX_PAGE_SIZE);
        })
        .await;
        assert_eq!(at_limit.page_size, None, "边界值不得被算作钳制");

        // b484：`pageSize=0` 是 b431 的非法值归一（下限 1），不是"越过上限"。
        // 若这里上报 `(0, 1)`，前端 `Pagination` 会把所有分页器拉到每页 1 条。
        let (_, zero) = page::run_with_clamp_report(async {
            let d = PageDomain {
                page_size: 0,
                ..Default::default()
            };
            assert_eq!(d.limit(), 1, "pageSize=0 仍必须归一到下限 1");
        })
        .await;
        assert_eq!(
            zero.page_size, None,
            "pageSize=0→1 是下限归一，不是钳制：不得产生 x-page-size-clamped 信号"
        );
    }

    /// b483：信号必须与钳制同源——源码里不得再存在"按请求参数猜页码"的解析。
    ///
    /// 这条是形状锁：把 `parse_page_num` 加回来（或重新按 `pageNum` 字面量判钳制）会红。
    /// 反过来，`run_with_clamp_report` 必须仍在接线里——两个条件缺一，中间件就会退化成
    /// "看起来有提示、实际上永远不会触发"或"按参数名假报"。
    #[test]
    fn signal_is_not_derived_from_query_text() {
        let src = include_str!("page_num_notice.rs");
        // 反例锚点必须**拼**出来：直接写完整的旧函数名会让这个字面量本身出现在被扫源码里
        // ⇒ 判据恒红/恒真（b481 的"判据扫到自己"同族）。
        let forbidden = concat!("fn ", "parse_", "page_num");
        assert!(
            !src.contains(forbidden),
            "页码钳制信号不得再从请求串里解析（旧实现看不见 `?page=…`，还会给未分页端点假报）"
        );
        assert!(
            src.contains("run_with_clamp_report"),
            "中间件必须通过 run_with_clamp_report 建立/读取两条 task-local 作用域"
        );
    }

    /// 接线锁：中间件必须真的挂在**全局** layer 链上。
    ///
    /// 与本仓既有 `query_normalize::tests::middleware_is_wired_after_uri_limit` 同形：
    /// 一个只在测试里被调用的中间件等于不存在（b124/b365 反复立过的"写了没接线"）。
    /// 另钉一条顺序：它必须出现在 `query_normalize_middleware` **之前**的源码位置——
    /// `.layer()` 后添加者在外层，故"在前"= 在内层 = 归一之后才判页码。
    #[test]
    fn middleware_is_wired_inside_query_normalize() {
        let src = include_str!("../router/mod.rs");
        let me = src
            .find("page_num_notice_middleware")
            .expect("page_num_notice_middleware 未接线 —— 深翻页钳制仍然静默");
        let norm = src
            .find("query_normalize_middleware")
            .expect("query_normalize_middleware 必须存在（层序判据的锚点）");
        assert!(
            me < norm,
            "页码提示必须写在 query_normalize 之前（源码在前 ⇒ 在它内层 ⇒ 先归一后判页码）；\
             反过来会让 `?pageNum=` 的原始形态被当成一次钳制"
        );
        // 反向活性：锚点确实在 `.layer(` 链上，不是文档注释里提到这个名字
        let tail = &src[me..me + 200];
        assert!(
            tail.contains(".layer(") || src[..me].rfind(".layer(").is_some(),
            "page_num_notice_middleware 必须出现在 .layer( 调用里"
        );
    }

    /// b483：整条中间件栈的**端到端契约**——handler 里真实的 `page_args` 越界，
    /// 响应必须带两个头且值等于实际使用的值；非 2xx 不追加提示头。
    ///
    /// 只测 `ClampReport` 不够：作用域建错位置、头写错响应、2xx 判断写反，
    /// 都能让报告本身正确而用户收不到信号。
    #[tokio::test]
    async fn middleware_writes_headers_from_actual_clamp_and_skips_non_2xx() {
        use axum::Router;
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use axum::routing::get;
        use tower::ServiceExt;

        let ok = Router::new()
            .route(
                "/probe",
                get(|| async {
                    let _ = page_args(MAX_PAGE_NUM + 1, MAX_PAGE_SIZE + 1);
                    "ok"
                }),
            )
            .layer(axum::middleware::from_fn(page_num_notice_middleware));
        let resp = ok
            .oneshot(
                Request::builder()
                    .uri("/probe")
                    .body(Body::empty())
                    .expect("请求构造失败"),
            )
            .await
            .expect("中间件栈执行失败");
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(PAGE_NUM_CLAMPED_HEADER)
                .and_then(|v| v.to_str().ok()),
            Some(MAX_PAGE_NUM.to_string().as_str()),
            "页码头必须回显实际使用的边界页"
        );
        assert_eq!(
            resp.headers()
                .get(PAGE_SIZE_CLAMPED_HEADER)
                .and_then(|v| v.to_str().ok()),
            Some(MAX_PAGE_SIZE.to_string().as_str()),
            "条数头必须回显实际使用的上限"
        );
        assert_eq!(
            resp.headers()
                .get(PAGE_SIZE_REQUESTED_HEADER)
                .and_then(|v| v.to_str().ok()),
            Some((MAX_PAGE_SIZE + 1).to_string().as_str()),
            "条数请求值头必须回显请求值：前端据此判断信号属于哪个分页器（b484）"
        );

        let err = Router::new()
            .route(
                "/probe",
                get(|| async {
                    let _ = page_args(MAX_PAGE_NUM + 1, MAX_PAGE_SIZE + 1);
                    StatusCode::INTERNAL_SERVER_ERROR
                }),
            )
            .layer(axum::middleware::from_fn(page_num_notice_middleware));
        let resp = err
            .oneshot(
                Request::builder()
                    .uri("/probe")
                    .body(Body::empty())
                    .expect("请求构造失败"),
            )
            .await
            .expect("中间件栈执行失败");
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(
            resp.headers().get(PAGE_NUM_CLAMPED_HEADER).is_none()
                && resp.headers().get(PAGE_SIZE_CLAMPED_HEADER).is_none(),
            "非 2xx 响应没有分页数据，追加钳制头会误导调用方"
        );

        // b484：pageSize=0 归一到 1 不是钳制，端到端不得出现两个条数头
        // （否则前端分页器会把"上限 1"当成事实，把所有页面的每页条数拉到 1）。
        let zero = Router::new()
            .route(
                "/probe",
                get(|| async {
                    let (_, limit) = page_args(1, 0);
                    assert_eq!(limit, 1);
                    "ok"
                }),
            )
            .layer(axum::middleware::from_fn(page_num_notice_middleware));
        let resp = zero
            .oneshot(
                Request::builder()
                    .uri("/probe")
                    .body(Body::empty())
                    .expect("请求构造失败"),
            )
            .await
            .expect("中间件栈执行失败");
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(
            resp.headers().get(PAGE_SIZE_CLAMPED_HEADER).is_none()
                && resp.headers().get(PAGE_SIZE_REQUESTED_HEADER).is_none(),
            "pageSize=0 的下限归一不得伪装成钳制信号"
        );
    }

    /// b483：`ClampReport::any()` 只用于日志分支，但语义必须与两条记录一致。
    #[test]
    fn clamp_report_any_reflects_both_channels() {
        assert!(!ClampReport::default().any());
        let page_only = ClampReport {
            page_num: Some((2000, 1000)),
            page_size: None,
        };
        assert!(page_only.any());
        let size_only = ClampReport {
            page_num: None,
            page_size: Some((500, 100)),
        };
        assert!(size_only.any());
    }
}
