// stepby-axum/src/middleware/page_num_notice.rs
//! 分页钳制的**可见化**（b432 页码 / b482 每页条数）。
//!
//! ## 立案（真机取证）
//!
//! `common::page::offset_of` 把 `page_num` 钳到 [`MAX_PAGE_NUM`]（1000），理由是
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
//! ## 为什么用响应头而不是改响应体
//!
//! 与**既有的** `X-Export-Truncated` 同范式（`common::excel` 设置、前端 `download()`
//! 消费）：这是在**不改变既有 JSON 契约**的前提下给调用方一条侧道信号。改响应体
//! （加 `pageNum` 字段）要动所有列表 DTO 与所有既有消费方，而"页码被钳"是
//! 偶发事件，不值得为它扩大主契约面。
//!
//! ## 判据
//!
//! - 只在**确实发生钳制**时设置（页码：解析出的 `pageNum > MAX_PAGE_NUM`；
//!   每页条数：`common::page` 的 task-local 记录存在，即 `clamp` 真的换了值）；
//! - 只在 **2xx** 响应上设置（4xx/5xx 的语义已经由状态码表达，再挂一条"页码被钳"
//!   只会误导——那类请求根本没走到分页查询）；
//! - 值就是**实际使用的值**（页码 = `MAX_PAGE_NUM`；每页条数 = 真正传给 SQL 的
//!   `LIMIT`，对 `page_args_capped(..., 200)` 的自有上限端点就是 200）；
//! - `pageNum` 缺失、非数字、为 0 或负数 ⇒ 不设置（这些由提取器/`offset_of` 各自
//!   归一，本中间件不重复判定它们的合法性，只回答一个问题："这次请求被钳了吗"）。
//!
//! ## 位置
//!
//! 挂在全局层、`query_normalize` **之内**（源码位置在其后 ⇒ 先归一再判）：
//! `?pageNum=` 归一后该参数消失 ⇒ 本中间件自然不触发，无需自己再实现一遍空值判定。
//! 响应侧读 `next.run()` 的返回值，故必须包住整个内层栈。pageSize 的信号还依赖这层
//! 包裹提供 task-local 作用域——**这一层如果被挪走，两个头会一起失效**。

use axum::extract::Request;
use axum::http::{HeaderValue, header::HeaderName};
use axum::middleware::Next;
use axum::response::Response;
use std::cell::Cell;

use crate::common::page::{self, MAX_PAGE_NUM};

/// 页码被钳制时回显**实际使用页码**的响应头。
pub const PAGE_NUM_CLAMPED_HEADER: HeaderName = HeaderName::from_static("x-page-num-clamped");

/// 每页条数被钳制时回显**实际使用条数**的响应头（b482）。
pub const PAGE_SIZE_CLAMPED_HEADER: HeaderName = HeaderName::from_static("x-page-size-clamped");

/// 从原始查询串里取 `pageNum`（**只认这一个键**，且值必须是纯 ASCII 数字）。
///
/// 不做 URL 解码：`pageNum` 的合法值域是十进制数字，任何百分号编码都不是合法页码，
/// 直接当"没提交"处理——与 `common::query_norm` 的"空白即未提交"同向（都不放宽）。
fn parse_page_num(raw: &str) -> Option<u64> {
    for pair in raw.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        if k != "pageNum" {
            continue;
        }
        if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        return v.parse::<u64>().ok();
    }
    None
}

pub async fn page_num_notice_middleware(req: Request, next: Next) -> Response {
    let clamped = req
        .uri()
        .query()
        .and_then(parse_page_num)
        .filter(|n| *n > MAX_PAGE_NUM);
    // 作用域必须包住**整个内层栈**：`PageDomain::limit()` / `page_args_capped` 在
    // handler 里执行时上报的记录，只能在这个作用域内读到（出了 scope task-local 就被弹栈）。
    let mut resp = page::PAGE_SIZE_CLAMP
        .scope(Cell::new(None), async move {
            let mut resp = next.run(req).await;
            if resp.status().is_success()
                && let Some((requested, actual)) = page::take_page_size_clamp()
                && requested != actual
                && let Ok(v) = HeaderValue::try_from(actual.to_string())
            {
                resp.headers_mut().insert(PAGE_SIZE_CLAMPED_HEADER, v);
            }
            resp
        })
        .await;
    if clamped.is_some() && resp.status().is_success() {
        // `MAX_PAGE_NUM` 是编译期常量，格式化结果必然可解析成 HeaderValue。
        if let Ok(v) = HeaderValue::try_from(MAX_PAGE_NUM.to_string()) {
            resp.headers_mut().insert(PAGE_NUM_CLAMPED_HEADER, v);
        }
    } else if clamped.is_some() {
        tracing::debug!(
            status = %resp.status(),
            "页码超上限但响应非 2xx，不追加钳制提示头"
        );
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_page_num_reads_only_exact_key() {
        assert_eq!(parse_page_num("pageNum=2000&pageSize=10"), Some(2000));
        assert_eq!(parse_page_num("pageSize=10&pageNum=7"), Some(7));
        // 只认精确键名：别的键里带同样子串不得被当成 pageNum
        assert_eq!(parse_page_num("xpageNum=2000"), None);
        assert_eq!(parse_page_num("pageNum2=2000"), None);
    }

    #[test]
    fn parse_page_num_rejects_non_numeric_and_empty() {
        assert_eq!(parse_page_num("pageNum="), None, "空值 ⇒ 未提交");
        assert_eq!(parse_page_num("pageNum=abc"), None);
        assert_eq!(parse_page_num("pageNum=-5"), None, "负号不是合法页码");
        assert_eq!(parse_page_num("pageNum=%20"), None, "空白编码不是合法页码");
        assert_eq!(parse_page_num("pageNum=1.5"), None);
        assert_eq!(
            parse_page_num("pageNum=0"),
            Some(0),
            "0 由 offset_of 归一，本层照实返回"
        );
    }

    /// 判据本体的双向自证：钳制阈值两侧必须给出不同结论。
    ///
    /// 只断言"超限时有头"是不够的——一个恒真的实现（无论多少页都加头）同样能过。
    /// 故对 `MAX_PAGE_NUM` 与 `MAX_PAGE_NUM + 1` 走**同一判据表达式**
    /// （`n > MAX_PAGE_NUM`，与中间件里 `filter` 的那一句逐字同形），结果必须一假一真。
    /// 注意 `parse_page_num` 对 0/负数/空白返回 `None`（那是"未提交"而非"被钳"），
    /// 所以这里必须用 `expect` 拿到**解析成功**的值再判，不能把 `None` 混进结论。
    #[test]
    fn clamp_threshold_is_exclusive_on_the_boundary() {
        let is_clamped = |n: u64| n > MAX_PAGE_NUM;
        let at_limit = parse_page_num(&format!("pageNum={MAX_PAGE_NUM}"))
            .expect("边界页是合法页码，必须能解析");
        let over = parse_page_num(&format!("pageNum={}", MAX_PAGE_NUM + 1))
            .expect("边界 + 1 也是合法页码（只是超限），必须能解析");
        assert!(!is_clamped(at_limit), "边界页不得被算作钳制");
        assert!(is_clamped(over), "边界 + 1 必须被算作钳制");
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
    }

    /// b482：task-local 作用域内的上报能被读到，且**边界值不触发**。
    ///
    /// 只断言"超限有记录"挡不住恒真实现——`MAX_PAGE_SIZE` 本身必须不记录，
    /// `MAX_PAGE_SIZE + 1` 必须记录，且记录的实际值等于上限。
    #[tokio::test]
    async fn page_size_clamp_is_recorded_inside_scope_only() {
        use crate::common::page::{MAX_PAGE_SIZE, page_args};
        let at_limit = page::PAGE_SIZE_CLAMP
            .scope(Cell::new(None), async {
                let (_, limit) = page_args(1, MAX_PAGE_SIZE);
                assert_eq!(limit, MAX_PAGE_SIZE);
                page::take_page_size_clamp()
            })
            .await;
        assert_eq!(at_limit, None, "边界值不得被算作钳制");
        let over = page::PAGE_SIZE_CLAMP
            .scope(Cell::new(None), async {
                let (_, limit) = page_args(1, MAX_PAGE_SIZE + 1);
                assert_eq!(limit, MAX_PAGE_SIZE);
                page::take_page_size_clamp()
            })
            .await;
        assert_eq!(over, Some((MAX_PAGE_SIZE + 1, MAX_PAGE_SIZE)));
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
        use crate::common::page::{MAX_PAGE_SIZE, PageDomain};

        let over = {
            // clippy `field_reassign_with_default`：直接构造，不在 Default 上回填字段
            let d = PageDomain {
                page_size: MAX_PAGE_SIZE + 1,
                ..Default::default()
            };
            page::PAGE_SIZE_CLAMP
                .scope(Cell::new(None), async move {
                    (d.limit(), page::take_page_size_clamp())
                })
                .await
        };
        assert_eq!(over.0, MAX_PAGE_SIZE, "limit() 必须把条数钳到上限");
        assert_eq!(
            over.1,
            Some((MAX_PAGE_SIZE + 1, MAX_PAGE_SIZE)),
            "PageDomain::limit() 必须上报被替换的事实（否则列表端点全部静默）"
        );

        let at_limit = {
            let d = PageDomain {
                page_size: MAX_PAGE_SIZE,
                ..Default::default()
            };
            page::PAGE_SIZE_CLAMP
                .scope(Cell::new(None), async move {
                    (d.limit(), page::take_page_size_clamp())
                })
                .await
        };
        assert_eq!(at_limit.1, None, "边界值不得被算作钳制");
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
}
