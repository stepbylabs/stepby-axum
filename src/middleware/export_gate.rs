// stepby-axum/src/middleware/export_gate.rs
//! 导出路由的前置背压（b91 N-90-1）。
//!
//! 立项事实：`common::resource_gate` 的 `export:excel` 许可原本只在
//! `common::excel::export_to_excel_with_fields` 的**构造点**获取——那时 handler 已经
//! 把最多 `EXPORT_MAX_ROWS` 行读进内存了。闸门保护了 xlsx 构建，却让"闸满时的一次
//! 全量 DB 读"照常发生；一串并发导出会先把连接池与内存打满，再在构造点被 429。
//!
//! 本中间件只做**前置拒绝**：趁闸已经为空时在入口返回 429，重活（DB 读）根本不开始。
//! 它刻意**不持有许可**——真正的许可仍由构造点 `try_enter` 获取并覆盖 xlsx 构建段。
//! 这样不改变既有闸的并发语义（`export:excel` 仍是 8 路），也不会把请求占用时间
//! 拉长到整条链路（那会让并行集成测试里的导出用例互相 429，绿红由线程调度决定，
//! 正是 AGENTS 前言 ㉒ 禁止的形态）。竞态窗口内通过的请求会在构造点被同一把闸拒绝，
//! 两种结局都是 fail-closed，没有"放行到无上限"的分支。
//!
//! 路径判据取"以 `/export` 结尾"而不是硬编码清单：新增导出端点沿用既有命名即自动
//! 进闸；不沿用命名的会被 `export_path_predicate_covers_registered_routes` 从全部生产
//! `.route("…")` 注册里逐条抓出来（判据的采集面由事实派生，不是名字清单）。

use crate::common::error::AppError;
use crate::common::resource_gate::{HeavyEntry, precheck};
use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;

/// 导出族路径判据（`/export` 后缀；见模块文档的"为什么不是硬编码清单"）。
pub fn is_export_path(path: &str) -> bool {
    path.ends_with("/export")
}

/// 导出路由前置闸：闸已满 ⇒ 429 + `Retry-After`，否则原样进入下游。
pub async fn export_gate_middleware(req: Request, next: Next) -> Result<Response, AppError> {
    if is_export_path(req.uri().path()) {
        let _trace_stage = crate::observability::trace::stage("export_gate");
        precheck(HeavyEntry::ExcelExport)?;
        return Ok(next.run(req).await);
    }
    Ok(next.run(req).await)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 路由表是**唯一采集面**：从**全部生产 `.rs`** 的 `.route("…")` 注册里抓路由，
    /// 逐条过判据；少于 17 条 `/export` 即拒绝判据（扫不全 ≠ 没缺口）。
    ///
    /// 采集面为什么不是 `src/router/*.rs`：b98 新增的 `/system/audit-change/export`
    /// 注册在 `src/audit/router.rs`——按目录枚举的旧采集面看不见它，而"新增导出端点
    /// 沿用命名即自动进闸"这条承诺正是靠这份采集面兑现的。
    ///
    /// b245：原实现只把 `ends_with("/export")` 的路由收进 `paths`，再逐条
    /// `assert!(is_export_path(p))`——`is_export_path` 就是 `ends_with("/export")`，
    /// 这条断言**恒真**，永远抓不到"新增了一个导出端点但没按 `/export` 命名"这条它
    /// 声称要防的情况。改为收集**所有含 export 的路由**，要求每条要么符合 `/export`
    /// 后缀（自动进闸）、要么在具名豁免表里带理由——这样任何新增的非规范导出端点
    /// 都会在测试里显式fail，逼其要么改命名、要么登记理由。
    #[test]
    fn export_path_predicate_covers_registered_routes() {
        use crate::common::prod_scan::{Scan, prod_files};
        let mut paths = Vec::new();
        for f in prod_files(&Scan::default()) {
            let text = f.text();
            for (idx, _) in text.match_indices(".route(") {
                // 两种合法排版：`.route("/x", …)` 与 rustfmt 折行后的
                // `.route(\n    "/x",\n    …\n)`。只认前一种会漏掉 8 条多行注册
                // （本仓实测 17 条导出路由里 8 条是折行形态）——判据的采集面
                // 必须跟着代码的真实写法走，不能只认自己方便的那种。
                let rest = text[idx + ".route(".len()..].trim_start();
                let Some(rest) = rest.strip_prefix('"') else {
                    continue;
                };
                let Some(end) = rest.find('"') else { continue };
                let p = &rest[..end];
                // b245：收全部含 export 的路由（不再只收 /export 后缀）——否则下面
                // 的断言恒真。非规范命名正是要被这条测试抓出来的东西。
                if p.to_ascii_lowercase().contains("export") {
                    paths.push(p.to_string());
                }
            }
        }
        paths.sort();
        paths.dedup();
        let conforming: Vec<&String> = paths.iter().filter(|p| is_export_path(p)).collect();
        assert!(
            conforming.len() >= 17,
            "导出路由采集面只有 {} 条（<17 ⇒ 扫描器走偏，不得据此判通过）: {paths:?}",
            conforming.len()
        );
        // 采集面必须真的伸到 `src/router/` 之外（否则下限一改就退回旧盲区）。
        assert!(
            paths.iter().any(|p| p == "/system/audit-change/export"),
            "`src/audit/router.rs` 的导出端点不在采集面里: {paths:?}"
        );

        // 非规范命名的 export 路由必须逐条登记理由。两类合法例外：
        //  - backup 导出是流式 JSON 数据包，走自己的 `backup:{tid}:{uid}` 写锁与
        //    request_timeout 流式档，不是 ExcelExport 资源族，不该进 excel 前置闸；
        //  - 导出模板/定时订阅与共享选项族（`/system/profile/export-templates*`、
        //    `/system/profile/export-subscriptions*`、`/system/profile/export-presets/share-options`）
        //    是配置 CRUD / 只读候选查询 / 触发入口：同步请求不读业务数据、不构建 xlsx；
        //    实际导出交给异步任务队列（`/system/profile/export-subscriptions/{subId}/run` 只入队），
        //    因此不属于 `export:excel` 同步重活闸的资源族；
        // 其余任何含 export 却不以 /export 结尾的路由都会在这里 fail，逼新增端点
        // 要么改命名进闸、要么带着理由显式登记（假入口不得静默溜过前置背压）。
        const NONCONFORMING_EXEMPT: &[&str] = &[
            "/system/backup/self-export",
            "/system/backup/tenant-export/{tenantId}",
            "/system/profile/export-presets/share-options",
            "/system/profile/export-templates",
            "/system/profile/export-templates/shared",
            "/system/profile/export-templates/{templateId}",
            "/system/profile/export-subscriptions",
            "/system/profile/export-subscriptions/shared",
            "/system/profile/export-subscriptions/{subId}",
            "/system/profile/export-subscriptions/{subId}/run",
        ];
        let nonconforming: Vec<&String> = paths.iter().filter(|p| !is_export_path(p)).collect();
        for p in &nonconforming {
            assert!(
                NONCONFORMING_EXEMPT.contains(&p.as_str()),
                "含 export 却未以 /export 结尾、且未登记豁免的路由：{p}；请改名为 /export 后缀，或在 NONCONFORMING_EXEMPT 登记理由"
            );
        }
        // 豁免表不得腐化：登记的每条都必须在真实路由面里（删了端点仍留豁免 = 假登记）。
        for &p in NONCONFORMING_EXEMPT {
            assert!(
                paths.iter().any(|x| x == p),
                "NONCONFORMING_EXEMPT 登记的路由已不存在（豁免腐化）：{p}"
            );
        }

        // 反证：相似但非导出路径不得被误伤（后缀判据只认 `/export` 整段）
        for p in [
            "/system/user",
            "/system/user/exportAll",
            "/system/exporters",
            "/uploads/1/file.png",
        ] {
            assert!(!is_export_path(p), "不得把非导出路径纳入前置闸: {p}");
        }
    }

    /// 接线反查：中间件必须真的挂在受保护路由上，且 `precheck` 排在 `next.run` 之前。
    /// 只测"函数存在"等于没测——挂没挂、先后顺序才是这条判据要回答的问题。
    #[test]
    fn export_gate_is_mounted_and_runs_before_the_handler() {
        fn has_code_line(src: &str, needle: &str) -> bool {
            src.lines().any(|line| {
                let t = line.trim_start();
                !t.starts_with("//") && t.contains(needle)
            })
        }
        fn precheck_is_after_handler(text: &str) -> bool {
            match (text.find("precheck("), text.find("next.run(req)")) {
                (Some(gate), Some(work)) => gate > work,
                _ => false,
            }
        }

        let router_src = include_str!("../router/mod.rs");
        assert!(
            has_code_line(router_src, ".route_layer(from_fn(export_gate_middleware))"),
            "router/mod.rs 没有把 export_gate_middleware 挂上受保护路由 ⇒ 前置闸是死代码"
        );
        // 正控：同一句写在注释里不得被当成接线；真实代码行必须放行
        assert!(!has_code_line(
            "// .route_layer(from_fn(export_gate_middleware))",
            ".route_layer(from_fn(export_gate_middleware))"
        ));
        assert!(has_code_line(
            "        .route_layer(from_fn(export_gate_middleware))",
            ".route_layer(from_fn(export_gate_middleware))"
        ));

        let text = crate::common::prod_scan::prod_file(
            "src/middleware/export_gate.rs",
            &crate::common::prod_scan::Scan::default(),
        )
        .text();
        let gate = text
            .find("precheck(")
            .expect("生产码里没有 precheck 调用点（前置闸被删了）");
        let work = text
            .find("next.run(req)")
            .expect("生产码里没有 next.run（本锁的对照失效）");
        assert!(
            gate < work,
            "前置拒绝必须排在 next.run 之前，否则请求已经进 handler 才被拒"
        );
        assert!(
            !precheck_is_after_handler("precheck(x); next.run(req);"),
            "合规顺序不得被误报"
        );
        assert!(
            precheck_is_after_handler("next.run(req); precheck(x);"),
            "顺序反例必须能被同一条判据抓到"
        );
    }
}
