//! 重资源入口的全局并发闸门（b89 项 E2，AGENTS 工程硬基线 A-2）——端到端那一腿。
//!
//! 闸的形状、拒绝文案、槽位划分、handler 接线与顺序都由 `common::resource_gate`
//! 里的单元测试锁；本文件只补**真实请求链路**上的一件事：
//! 闸满时 handler 真的把 429 + `Retry-After` 送回客户端（而不是 500、不是排队等到超时）。
//!
//! ⚠️ 只用 `ComplianceReport` 这一个入口：其余四个在全仓集成测试里是**真实业务链路**
//! （`sys_backup.rs` 真跑 `POST /system/backup`），测试占住全局许可会让那条链路偶发 429
//! ——"门禁绿红由并行时序决定"是 AGENTS 前言 ㉒ 明令禁止的形态。

use super::TestContext;
use crate::common::resource_gate::{HeavyEntry, available_permits, try_enter};
use axum::http::{Method, StatusCode};

/// 占满合规报表闸 ⇒ 请求 429 + Retry-After；释放后同一请求必须恢复 200
/// （前后配对，否则"永远 429"的实现也能满足上半句——b83 那条"两种相反状态同时满足判据"的形状）
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compliance_report_rejects_when_gate_is_full_then_recovers() {
    let ctx = TestContext::new().await;
    let entry = HeavyEntry::ComplianceReport;

    // 先证"空闸可进、进得去也能出 200"（对照组：闸门不能把正常请求也挡掉）
    let first = try_enter(entry).expect("空闸必须取得许可");
    drop(first);
    let (status, _headers, body) = ctx
        .send_with_headers(ctx.request(
            Method::GET,
            "/monitor/operlog/compliance-report?days=1",
            None,
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "空闸时合规报表必须照常可用（否则闸门是把功能关掉了，不是背压）: {body}"
    );

    // 占满两路 ⇒ 第三路（真实请求）必须当场被拒
    let held = (
        try_enter(entry).expect("第一路必须进得去"),
        try_enter(entry).expect("第二路必须进得去"),
    );
    assert_eq!(
        available_permits(entry),
        0,
        "占满后可用量必须为 0（否则 try_enter 没在动同一把闸）"
    );
    let (status, headers, body) = ctx
        .send_with_headers(ctx.request(
            Method::GET,
            "/monitor/operlog/compliance-report?days=1",
            None,
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "闸满必须 429，实际 {status}（body: {body}）"
    );
    assert_eq!(body["code"], 429, "业务码必须与 HTTP 状态同向: {body}");
    let retry = headers
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert!(
        !retry.is_empty(),
        "429 必须带非空 Retry-After（客户端只能靠猜的退避不算背压），实际头: {headers:?}"
    );
    assert!(
        body["msg"]
            .as_str()
            .unwrap_or_default()
            .contains("operlog:compliance-report"),
        "拒绝文案必须点名是哪个入口忙，实际: {body}"
    );

    drop(held);
    assert_eq!(
        available_permits(entry),
        2,
        "许可必须随请求结束归还（不得泄漏）"
    );
    let (status, _headers, body) = ctx
        .send_with_headers(ctx.request(
            Method::GET,
            "/monitor/operlog/compliance-report?days=1",
            None,
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "释放后同一请求必须恢复可用: {body}");

    // 拒绝必须**在 /metrics 里看得见**（AGENTS B-4：组件自带指标）。
    // 只有客户端收到 429 而服务端无痕 = 背压被藏起来，运维侧的表现是
    // "备份有时候点不动"这种归不了因的一句话（本文件上半段那条 WARN 是日志面，
    // 日志会被窗口/采样淹掉，指标才是给监控用的通道）。
    let (status, text) = ctx
        .send_text(ctx.request(Method::GET, "/metrics", None))
        .await;
    assert_eq!(status, StatusCode::OK, "/metrics 必须可用");
    let line = text
        .lines()
        .find(|l| {
            l.starts_with(
                "stepby_resource_gate_decisions_total{entry=\"operlog:compliance-report\",outcome=\"rejected\"} ",
            )
        })
        .unwrap_or_else(|| panic!("指标里没有合规报表这一档的拒绝计数 ⇒ 渲染未接入 /metrics:\n{text}"));
    let count: u64 = line
        .rsplit(' ')
        .next()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or_else(|| panic!("指标行尾不是数字: {line}"));
    assert!(
        count >= 1,
        "刚才那一次 429 必须被记进指标（读到 0 = 计数点与拒绝点不是同一条路径）"
    );
    assert!(
        text.contains(
            "stepby_resource_gate_available_permits{entry=\"operlog:compliance-report\"} 2"
        ),
        "释放后可用量必须回到 2（指标口径与闸口径同源）:\n{text}"
    );
}

/// b91 N-90-1：导出路由挂上前置背压层之后，空闸时必须照常返回 xlsx。
///
/// 只判"闸门没把功能关掉"这一半；429 的形状与 `try_enter` 共用同一个 `rejected()`，
/// 由 `precheck_rejects_with_the_same_429_contract_without_taking_a_permit` 锁。
/// 刻意**不占满** `ExcelExport`：并行跑着的导出用例（flow / 日志 / 任务 / 登录四条链）
/// 会因此偶发 429，正是本文件头注释与 AGENTS 前言 ㉒ 禁止的"绿红由并行度决定"。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn export_route_is_not_broken_by_the_precheck_layer() {
    let ctx = TestContext::new().await;
    let (status, headers, body) = ctx
        .send_with_headers(ctx.request(Method::GET, "/system/ai/history/admin/export", None))
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "前置闸不得挡住正常导出（非 200 说明把功能关掉了，不是背压）: {body}"
    );
    assert_eq!(
        headers.get("content-type").and_then(|v| v.to_str().ok()),
        Some("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
        "导出响应必须是 xlsx，实际头: {headers:?}"
    );
}

/// 第二个入口的端到端形状：证明扩员不是只改了枚举（所有会真实进入 `report:snapshot`
/// 闸的测试共用 `REPORT_SNAPSHOT_TEST_LOCK` 串行化，因此本用例可以安全地把两路许可全部
/// 占住）。释放后同一个请求必须穿过闸门落到业务层（报表不存在 ⇒ 400/404 都算诚实结局），
/// 而不是恢复成 200。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn report_preview_rejects_when_gate_is_full_then_reaches_business_layer() {
    let _snapshot_guard = crate::common::resource_gate::REPORT_SNAPSHOT_TEST_LOCK
        .lock()
        .await;
    let ctx = TestContext::new().await;
    let entry = HeavyEntry::ReportSnapshot;
    let uri = "/system/report/999999/preview";

    let (status, _headers, body) = ctx
        .send_with_headers(ctx.request(Method::POST, uri, None))
        .await;
    assert_ne!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "空闸时预览必须能进入业务层（不存在的报表由业务层给 400/404）: {body}"
    );

    let held = (
        try_enter(entry).expect("第一路必须进得去"),
        try_enter(entry).expect("第二路必须进得去"),
    );
    let (status, headers, body) = ctx
        .send_with_headers(ctx.request(Method::POST, uri, None))
        .await;
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "闸满必须 429，实际 {status}（body: {body}）"
    );
    assert!(
        headers
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| !v.is_empty()),
        "429 必须带非空 Retry-After，实际头: {headers:?}"
    );
    assert!(
        body["msg"]
            .as_str()
            .unwrap_or_default()
            .contains("report:snapshot"),
        "拒绝文案必须点名是哪个入口忙，实际: {body}"
    );

    drop(held);
    let (status, _headers, body) = ctx
        .send_with_headers(ctx.request(Method::POST, uri, None))
        .await;
    assert_ne!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "释放后必须回到业务结局，而不是继续 429: {body}"
    );
}
