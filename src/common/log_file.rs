// stepby-axum/src/common/log_file.rs
//!
//! 按日轮转日志文件（`app.log.YYYY-MM-DD`）的**判据单源**与保留期清理。
//!
//! 背景（b384）：`tracing_appender::rolling::daily` 只按日**新建**文件，
//! 从不删除旧文件——长期运行下 `logs/` 目录无限堆积（同族先例：整库备份
//! 曾堆积 130+ 份 / 15GB+ 后才补轮转清理，见 `sys_backup_service` 的
//! `BACKUP_KEEP_COUNT` 注释）。`cleanup_expired_logs` 内置任务此前只清
//! **数据库表**（oper_log/logininfor/frontend_error/audit_change/msg_send
//! 五类），文件面零覆盖。
//!
//! 单源化（四维同类检索的"同一判据"维度）：文件名白名单判据原本只在
//! `handler/monitor_log_handler.rs` 有一份私有副本（只读展示的防穿越
//! 白名单）；清理侧引入后如果各自维护，两份判据必然漂移（b375 实证：
//! 同名判据双副本 = 语义分叉温床）。故统一收敛到本模块：
//! - **格式判据** [`is_valid_log_file_name`]：`app.log.` 前缀 + 严格
//!   `YYYY-MM-DD` 数字段（长度 4-2-2、纯数字）。handler 与清理共用。
//! - **日期语义** [`parse_log_file_date`]：格式判据之上再过
//!   `NaiveDate::from_ymd_opt`（拒绝 `2026-13-99` 这类"格式合法但
//!   不是日期"的名字）。**只读展示不需要它**（展示场景多余严格无害），
//!   **清理必须用它**——解析失败的文件名一律跳过不删（安全侧默认：
//!   误删比漏删不可逆）。
//! - **目录解析** [`resolve_log_root`]：相对路径基于进程 CWD，与
//!   tracing_appender 写入侧同一口径（否则清理会扫错目录）。
//!
//! 清理入口 [`cleanup_expired_log_files`] 的安全边界：
//! - **白名单外不删**：只删"格式合法 + 日期可解析 + 日期早于保留期"三类
//!   同时成立的文件；目录里用户放的其它任何文件（含子目录）一律不动。
//! - **`retention_days == 0` = 显式禁用**（保留历史行为档，默认开启 30 天）。
//! - **单文件失败不中断**：逐文件容错，失败计数入返回值，由调用方决定
//!   是否登记进本轮 failures（清理体六类 failures 语义一致）。
//! - **幂等**：多实例同目录重复触发安全（目标文件已不存在时按已删计数）。

use std::path::PathBuf;

use chrono::{Duration, NaiveDate};

/// 轮转文件名固定前缀（tracing_appender::rolling::daily(dir, "app.log") 的产物）。
pub const LOG_FILE_PREFIX: &str = "app.log.";

/// 文件名格式判据：`app.log.` 前缀 + 恰好 `YYYY-MM-DD`（三段、4-2-2、纯数字）。
///
/// 注意这是**纯格式**判据：`app.log.2026-13-99` 也通过（数字段形状正确）。
/// 需要"是真实日期"语义的调用方（清理侧）必须再过 [`parse_log_file_date`]。
/// 防穿越属性（拒绝 `/`、`\`、`..`、首尾空白）同样由本判据承担。
pub fn is_valid_log_file_name(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.len() != name.len()
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
    {
        return false;
    }
    if !name.starts_with(LOG_FILE_PREFIX) {
        return false;
    }
    let mid = &name[LOG_FILE_PREFIX.len()..];
    let parts: Vec<&str> = mid.split('-').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
        && parts[0].len() == 4
        && parts[1].len() == 2
        && parts[2].len() == 2
}

/// 从文件名解析轮转日期（格式判据通过后调用；格式非法或非真实日期均 `None`）。
pub fn parse_log_file_date(name: &str) -> Option<NaiveDate> {
    if !is_valid_log_file_name(name) {
        return None;
    }
    NaiveDate::parse_from_str(&name[LOG_FILE_PREFIX.len()..], "%Y-%m-%d").ok()
}

/// 解析日志根目录为绝对路径（相对路径基于进程 CWD，与写入侧 tracing_appender 同口径）。
pub fn resolve_log_root(log_dir: &str) -> PathBuf {
    let dir = PathBuf::from(log_dir);
    if dir.is_absolute() {
        return dir;
    }
    std::env::current_dir()
        .map(|cwd| cwd.join(&dir))
        .unwrap_or_else(|_| dir)
}

/// 单轮清理统计（供调用方打日志/登记失败）。
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CleanupStats {
    /// 实际删除（或已不存在视为幂等已删）的文件数。
    pub removed: u32,
    /// 白名单内但仍在保留期内的文件数。
    pub kept: u32,
    /// 目录里白名单外的条目数（文件/子目录都不动，只计数）。
    pub skipped: u32,
    /// 删除时出错的文件数（不中断，由调用方登记 failures）。
    pub failed: u32,
}

/// 清理 `log_dir` 下早于保留期的按日轮转日志文件。
///
/// - `retention_days == 0`：显式禁用（返回 `Ok(None)` 语义——用 `Err` 会把
///   "管理员故意关掉"误报成清理失败）。
/// - `today_utc` 由调用方传入（UTC 今日，与 tracing_appender 的文件名日期
///   同一时区口径），测试可注入固定日期。
/// - 返回 `Err` 仅当目录不可读（I/O 级失败）；单文件删除失败走 `failed`
///   计数不置 `Err`。
pub fn cleanup_expired_log_files(
    log_dir: &str,
    retention_days: u32,
    today_utc: NaiveDate,
) -> Result<Option<CleanupStats>, String> {
    if retention_days == 0 {
        return Ok(None);
    }
    // 超大保留天数（配置异常/恶意值）可能让 chrono 日期减法下溢 panic；
    // 此时 cutoff 早于所有可能日期，等价于"全部保留"，清理任务不得崩。
    let cutoff = today_utc
        .checked_sub_signed(Duration::days(i64::from(retention_days)))
        .unwrap_or(NaiveDate::MIN);
    let root = resolve_log_root(log_dir);
    let entries = match std::fs::read_dir(&root) {
        Ok(entries) => entries,
        // 目录不存在 = 从未写过日志，零文件可清，不算失败
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Some(CleanupStats::default()));
        }
        // b589：错误串会进调度器失败列表/日志，只回目录名并把底层 io 文案中的
        // 绝对路径折叠掉（不得把部署目录结构交给观测面）。
        Err(e) => {
            return Err(format!(
                "读取日志目录 {}: {}",
                crate::common::redact::file_name_of(&root),
                crate::common::redact::fold_abs_paths(&e.to_string())
            ));
        }
    };

    let mut stats = CleanupStats::default();
    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => {
                stats.skipped += 1;
                continue;
            }
        };
        // 子目录一律不动（白名单语义：只处理"文件"形态的轮转产物）
        if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
            stats.skipped += 1;
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(date) = parse_log_file_date(&name) else {
            stats.skipped += 1;
            continue;
        };
        if date >= cutoff {
            stats.kept += 1;
            continue;
        }
        match std::fs::remove_file(entry.path()) {
            Ok(()) => {
                stats.removed += 1;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // 并发清理者已删，幂等按已删计
                stats.removed += 1;
            }
            Err(e) => {
                stats.failed += 1;
                tracing::warn!(
                    file = %crate::common::redact::file_name_of(&entry.path()),
                    error = %crate::common::redact::fold_abs_paths(&e.to_string()),
                    "清理日志文件失败"
                );
            }
        }
    }
    Ok(Some(stats))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "stepby_logfile_test_{tag}_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("时钟应晚于 epoch")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("建临时目录");
        dir
    }

    #[test]
    fn format_gate_rejects_traversal_and_malformed_names() {
        assert!(is_valid_log_file_name("app.log.2026-08-18"));
        assert!(!is_valid_log_file_name("app.log.2026-8-18"));
        assert!(!is_valid_log_file_name("app.log.2026-08-18.txt"));
        assert!(!is_valid_log_file_name("../app.log.2026-08-18"));
        assert!(!is_valid_log_file_name("app.log.20260818"));
        assert!(!is_valid_log_file_name("x.log"));
        assert!(!is_valid_log_file_name("app.2026-08-18.log"));
        assert!(!is_valid_log_file_name("app.log.2026-08-18.log"));
    }

    #[test]
    fn date_parse_rejects_shape_valid_but_impossible_dates() {
        // 格式合法但不是真实日期：清理侧必须跳过（不删）
        assert_eq!(parse_log_file_date("app.log.2026-13-99"), None);
        assert_eq!(parse_log_file_date("app.log.2026-02-30"), None);
        // 真实日期正常解析
        assert_eq!(
            parse_log_file_date("app.log.2026-08-18"),
            NaiveDate::from_ymd_opt(2026, 8, 18)
        );
    }

    #[test]
    fn cleanup_removes_only_expired_whitelisted_files() {
        let dir = temp_dir("expired");
        let today = NaiveDate::from_ymd_opt(2026, 11, 29).expect("固定日期");
        let mk = |name: &str| {
            std::fs::write(dir.join(name), b"x").expect("写夹具文件");
        };
        mk("app.log.2026-11-20"); // 9 天前 → 保留期（30 天）内，保留
        mk("app.log.2026-10-30"); // 30 天前 = cutoff 当天 → 保留（>= cutoff）
        mk("app.log.2026-10-29"); // 31 天前 → 删
        mk("app.log.2026-11-29"); // 今天 → 保留
        mk("app.log.2026-12-01"); // 未来日期（时钟回拨场景）→ 保留
        mk("app.log.2026-13-99"); // 格式合法假日期 → 跳过不删
        mk("keepme.txt"); // 白名单外 → 跳过
        std::fs::create_dir_all(dir.join("subdir")).expect("建子目录"); // 子目录 → 跳过

        let stats = cleanup_expired_log_files(dir.to_str().expect("utf8"), 30, today)
            .expect("清理不应失败")
            .expect("非禁用档必有统计");

        assert_eq!(stats.removed, 1, "应恰删 10-29（cutoff=10-30，早于它才删）");
        assert_eq!(stats.kept, 4, "11-20/10-30/11-29/12-01 四个保留");
        assert_eq!(stats.skipped, 3, "假日期 + 白名单外文件 + 子目录");
        assert_eq!(stats.failed, 0);

        assert!(!dir.join("app.log.2026-10-29").exists());
        assert!(dir.join("app.log.2026-11-20").exists());
        assert!(dir.join("app.log.2026-10-30").exists());
        assert!(dir.join("app.log.2026-11-29").exists());
        assert!(dir.join("app.log.2026-12-01").exists());
        assert!(dir.join("app.log.2026-13-99").exists());
        assert!(dir.join("keepme.txt").exists());
        assert!(dir.join("subdir").exists());
        std::fs::remove_dir_all(&dir).expect("清临时目录");
    }

    #[test]
    fn huge_retention_days_saturates_to_keep_all_without_panic() {
        let dir = temp_dir("huge_retention");
        let today = NaiveDate::from_ymd_opt(2026, 11, 29).expect("固定日期");
        std::fs::write(dir.join("app.log.2020-01-01"), b"x").expect("写旧日志");
        let stats = cleanup_expired_log_files(dir.to_str().expect("utf8"), u32::MAX, today)
            .expect("超大保留期不应 panic/失败")
            .expect("非禁用档必有统计");
        assert_eq!(stats.removed, 0);
        assert_eq!(stats.kept, 1);
        assert!(dir.join("app.log.2020-01-01").exists());
        std::fs::remove_dir_all(&dir).expect("清临时目录");
    }

    #[test]
    fn retention_zero_disables_and_missing_dir_is_noop() {
        let today = NaiveDate::from_ymd_opt(2026, 11, 29).expect("固定日期");
        // 0 = 禁用：目录里有过期文件也不删
        let dir = temp_dir("disabled");
        std::fs::write(dir.join("app.log.2020-01-01"), b"x").expect("写过期文件");
        let stats = cleanup_expired_log_files(dir.to_str().expect("utf8"), 0, today)
            .expect("禁用档不应失败");
        assert!(stats.is_none(), "禁用档返回 None");
        assert!(
            dir.join("app.log.2020-01-01").exists(),
            "禁用档不得删任何文件"
        );
        std::fs::remove_dir_all(&dir).expect("清临时目录");

        // 目录不存在 = noop 零统计（不算失败）
        let missing = temp_dir("missing_dir");
        std::fs::remove_dir_all(&missing).expect("先删掉制造不存在场景");
        let stats = cleanup_expired_log_files(missing.to_str().expect("utf8"), 30, today)
            .expect("目录不存在不应失败")
            .expect("非禁用档必有统计");
        assert_eq!(stats, CleanupStats::default());
    }

    #[test]
    fn idempotent_under_concurrent_remover() {
        // 语义锁：目标文件已被并发删除时按已删计数（NotFound 不入 failed）
        let dir = temp_dir("idempotent");
        let today = NaiveDate::from_ymd_opt(2026, 11, 29).expect("固定日期");
        std::fs::write(dir.join("app.log.2020-01-01"), b"x").expect("写过期文件");
        // 先删一次
        let first = cleanup_expired_log_files(dir.to_str().expect("utf8"), 30, today)
            .expect("首轮")
            .expect("非禁用档");
        assert_eq!(first.removed, 1);
        // 再跑一轮（文件已不在）：NotFound 幂等按已删计——等等，文件已删后
        // read_dir 里根本没有这个条目了，第二轮 removed=0 才是真幂等语义。
        let second = cleanup_expired_log_files(dir.to_str().expect("utf8"), 30, today)
            .expect("次轮")
            .expect("非禁用档");
        assert_eq!(second.removed, 0, "第二轮无可清理条目");
        assert_eq!(second.failed, 0);
        std::fs::remove_dir_all(&dir).expect("清临时目录");
    }

    /// b589：目录级读取失败返回的错误串不得含绝对路径；日志侧生产视图也不得再
    /// 出现 `.display()` 或裸路径插值。
    #[test]
    fn cleanup_error_is_sanitized_and_prod_never_logs_abs_path() {
        let base = temp_dir("err_sanitized");
        let not_dir = base.join("not_a_dir");
        std::fs::write(&not_dir, b"x").expect("写普通文件");
        let today = NaiveDate::from_ymd_opt(2026, 11, 29).expect("固定日期");
        let err = cleanup_expired_log_files(not_dir.to_str().expect("utf8"), 30, today)
            .expect_err("普通文件路径不是目录，必须报错");
        assert!(
            err.contains("not_a_dir"),
            "错误应保留目录名便于排障，实际: {err}"
        );
        let parent = base.to_string_lossy().to_string();
        assert!(
            !err.contains(&parent),
            "错误串不得泄露绝对路径，实际: {err}"
        );

        use crate::common::prod_scan::{self, Comments, Scan};
        let cfg = Scan {
            strip_test_code: true,
            comments: Comments::Blank,
            exclude: &[],
            ..Default::default()
        };
        let view = prod_scan::prod_file("src/common/log_file.rs", &cfg).text();
        assert!(!view.is_empty(), "采集面塌了：log_file.rs 一行都没扫到");
        assert!(
            !view.contains(".display()"),
            "日志清理生产段不得直接输出路径 display"
        );
        assert!(
            view.matches("file_name_of(").count() >= 2,
            "目录错误与单文件告警都应使用 file_name_of 脱敏"
        );
        assert!(
            view.matches("fold_abs_paths(").count() >= 2,
            "错误串应经 fold_abs_paths 折叠底层绝对路径"
        );

        std::fs::remove_dir_all(&base).expect("清临时目录");
    }
}
