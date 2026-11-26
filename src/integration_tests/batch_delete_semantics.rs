// stepby-axum/src/integration_tests/batch_delete_semantics.rs
//! 批量删除语义守卫（b342）。
//!
//! ## 立的案
//!
//! 批量删除对"不存在/已软删 id"的处置在本仓有**两种形状**，混用会让用户看到错误结论：
//!
//! - **整体拒绝**（主流，本轮把遗漏的补齐）：任一 id 缺失 ⇒ 404 点名、零删除。
//!   适用于"用户勾选的具体行"（参数配置 / 字典类型与数据 / 角色 / 用户 / 岗位 / 公告 /
//!   消息渠道与模板 / OAuth 提供商 / 报表与订阅 / WebHook / 流程定义 / 限流规则 / 定时任务）。
//!   静默跳过的后果是"勾 3 条删 3 条"实际只删 2 条——用户以为已删，刷新后才发现
//!   （静默部分成功，比整批拒绝或整批成功都坏）。
//! - **幂等跳过**（登记例外）：物理删除的日志/记录类，删不存在的行无副作用，重试友好
//!   （如登录日志、操作日志、任务记录、前端错误、备份记录、SSO 客户端删除——后者还要
//!   吊销令牌，重复点击返回 404 反而制造困扰）。
//!
//! ## 判据
//!
//! `src/service/**` 里签名含 `Vec<i64>` 的 `pub async fn delete_*` / `remove`，
//! 函数体必须含 `not_found`，或在 [`IDEMPOTENT`] 登记表里。
//!
//! 登记项**必须真实存在**：函数被删除/改名后这条登记就是悬空豁免（b341 R10 同族），
//! 本锁对此单独报红——白名单不得腐化。

use regex::Regex;
use std::collections::HashSet;

/// 幂等跳过（物理删除 + 无副作用）**已复核**的入口：`(相对路径, 函数签名前缀)`。
///
/// 理由逐条（顺序同下方数组）：
/// 1. `delete_tasks` —— 任务表物理删除，注释已声明"不存在的 id 放行"；且有"未结束不得删"
///    的业务约束（那条用 400），删不存在的行无副作用。
/// 2. `delete_backups` —— 备份记录（含磁盘文件）清理，重复删除目标状态已达成。
/// 3. `remove`(frontend_error) —— 前端错误上报记录，纯日志。
/// 4. `delete_job_logs` —— 调度日志，纯日志。
/// 5. `delete_logininfors` —— 登录日志，纯日志。
/// 6. `delete_oper_logs` —— 操作日志（有哈希链锚点，链式删除自身的租户收敛由
///    独立用例覆盖；此处只判"缺行是否该 404"——日志缺行无需点名）。
/// 7. `delete_clients`(sso) —— OAuth 客户端删除要做令牌吊销，事务提交后两阶段执行；
///    幂等语义让"用户重复点击/网络重试"仍能收敛，返回 404 会让人以为没删掉。
const IDEMPOTENT: &[(&str, &str)] = &[
    (
        "src/service/sys_task_service.rs",
        "pub async fn delete_tasks(",
    ),
    (
        "src/service/sys_backup_service.rs",
        "pub async fn delete_backups(",
    ),
    (
        "src/service/sys_frontend_error_service.rs",
        "pub async fn remove(",
    ),
    (
        "src/service/sys_job_service.rs",
        "pub async fn delete_job_logs(",
    ),
    (
        "src/service/sys_logininfor_service.rs",
        "pub async fn delete_logininfors(",
    ),
    (
        "src/service/sys_oper_log_service.rs",
        "pub async fn delete_oper_logs(",
    ),
    ("src/service/sso_service.rs", "pub async fn delete_clients("),
];

/// 扫描 `src/service` 下全部 .rs，返回 `(相对路径, 函数签名前缀, 函数体)`。
///
/// 函数体的切分口径：从签名起到下一个行首缩进四格的 `pub `/`async fn `/`fn ` 为止。
/// 与 `dead_face_guard` 同族（不截断 `#[cfg(test)]`——生产码里的删除入口不会写在测试里）。
fn collect_entries() -> Vec<(String, String, String)> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/service");
    let mut files: Vec<std::path::PathBuf> = Vec::new();
    let mut stack = vec![root];
    while let Some(dir) = stack.pop() {
        for e in std::fs::read_dir(&dir).expect("读不到 src/service 子目录") {
            let p = e.expect("目录项").path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().is_some_and(|x| x == "rs") {
                files.push(p);
            }
        }
    }
    let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    // 正则提在循环外（clippy::regex_creation_in_loops）：构造一次，所有文件共用
    let re = Regex::new(r"pub async fn (\w+)\(").expect("正则固定");
    let mut out = Vec::new();
    for p in files {
        let rel = p
            .strip_prefix(manifest)
            .expect("文件必须在 manifest 下")
            .to_string_lossy()
            .replace('\\', "/");
        let src = std::fs::read_to_string(&p).expect("读不到源文件");
        let starts: Vec<(usize, String)> = re
            .captures_iter(&src)
            .map(|c| {
                let m = c.get(0).expect("整体匹配");
                (m.start(), m.as_str().to_string())
            })
            .collect();
        for (i, (start, sig)) in starts.iter().enumerate() {
            let end = starts.get(i + 1).map(|(s, _)| *s).unwrap_or(src.len());
            out.push((rel.clone(), sig.clone(), src[*start..end].to_string()));
        }
    }
    out
}

/// 判一个入口是否需要"整体存在性判定"。返回违规描述（None = 合规/不适用）。
fn audit_entry(sig: &str, body: &str) -> Option<String> {
    let name = sig
        .trim_start_matches("pub async fn ")
        .trim_end_matches('(');
    let is_delete = name.starts_with("delete_") || name == "remove";
    if !is_delete {
        return None;
    }
    // 只看签名区（签名到 `->` 之间）是否接收 id 集合
    let arrow = body.find("->")?;
    if !body[..arrow].contains("Vec<i64>") {
        return None;
    }
    if body.contains("not_found") {
        return None;
    }
    Some(format!(
        "{sig} 既没有整体存在性判定（`not_found`）也不在幂等登记表里"
    ))
}

#[test]
fn batch_delete_entries_reject_missing_ids_unless_registered() {
    let entries = collect_entries();
    assert!(
        entries.len() > 100,
        "采集面异常：只扫到 {} 个 service 函数（应远大于 100），判据没挂上",
        entries.len()
    );

    let allow: HashSet<(&str, &str)> = IDEMPOTENT.iter().copied().collect();
    let mut problems = Vec::new();
    for (rel, sig, body) in &entries {
        let Some(bad) = audit_entry(sig, body) else {
            continue;
        };
        if allow.contains(&(rel.as_str(), sig.as_str())) {
            continue;
        }
        problems.push(format!("{rel} {bad}"));
    }
    assert!(
        problems.is_empty(),
        "批量删除存在静默部分成功（缺行必须 404 点名；物理删/日志类请在 IDEMPOTENT 登记并写理由）：\n{}",
        problems.join("\n")
    );

    // 登记项必须真实存在（白名单腐化 = 悬空豁免，b341 R10 同族）
    let present: HashSet<(String, String)> = entries
        .iter()
        .map(|(rel, sig, _)| (rel.clone(), sig.clone()))
        .collect();
    let dangling: Vec<String> = IDEMPOTENT
        .iter()
        .filter(|(rel, sig)| !present.contains(&(rel.to_string(), sig.to_string())))
        .map(|(rel, sig)| format!("{rel}::{sig}"))
        .collect();
    assert!(
        dangling.is_empty(),
        "幂等登记表已腐化（函数被删除/改名，登记成了悬空豁免）：\n{}",
        dangling.join("\n")
    );
}

#[test]
fn audit_entry_detects_both_shapes() {
    // 违规：物理/软删都无所谓——只要收 Vec<i64> 且体内无 not_found
    let bad = "pub async fn delete_gadgets(&self, ids: Vec<i64>) -> Result<(), E> {\n self.repo.delete_by_ids(ids).await?; Ok(()) }";
    assert!(audit_entry("pub async fn delete_gadgets(", bad).is_some());

    // 合规：整体存在性判定
    let good = "pub async fn delete_gadgets(&self, ids: Vec<i64>) -> Result<(), E> {\n let m = self.repo.find_by_ids(&ids).await?;\n if m.len() != ids.len() { return Err(not_found()); } Ok(()) }";
    assert!(audit_entry("pub async fn delete_gadgets(", good).is_none());

    // 不适用：单个 id（不是批量）
    let single = "pub async fn delete_gadget(&self, id: i64) -> Result<(), E> { Ok(()) }";
    assert!(audit_entry("pub async fn delete_gadget(", single).is_none());

    // 不适用：读接口
    let read = "pub async fn find_gadgets(&self, ids: Vec<i64>) -> Result<(), E> { Ok(()) }";
    assert!(audit_entry("pub async fn find_gadgets(", read).is_none());
}
