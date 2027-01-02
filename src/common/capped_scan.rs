// stepby-axum/src/common/capped_scan.rs
//! 有界扫描与截断判定的单一事实源（b710）。
//!
//! ## 立的是什么事
//! 多个在线会话读点各自写了一份 `store.scan(pattern, Some(5000))`：
//! - `dashboard_service::count_online_sessions` 与 `monitor_online_handler::list_sessions`
//!   用 `len() >= CAP` 判断截断 ⇒ 恰好 5000 条（真实就是 5000）也会误报"达到上限"；
//! - `sys_report_board_service::src_online_count`、`sys_alert_service::metric_value`
//!   连警告都没有，超过 5000 后静默停在 5000；
//! - `monitor_online_handler` 对 `user_sessions:*` 同样截断，截断后的**不完整指针集**
//!   被当成完整集合做幽灵过滤，会把指针落在外面的真实在线会话从列表里删掉；
//! - 更有甚者，租户操作者 / 自助本人 / 带筛选条件的平台查询先截断再过滤：
//!   全局前 5000 个任意 key 里没有本租户（或本人/匹配筛选）的会话时，
//!   页面显示"没有在线会话"——列表、在线数、告警同时少算。
//!
//! ## 两条语义
//! 1. **精确探测上界**：`scan_capped` 用 `Some(cap + 1)` 扫描，多取一条用于区分
//!    「恰好 cap 条」与「多于 cap 条」；只有后者才标记 `truncated`。
//! 2. **需要按租户/属主/筛选收敛的视图必须全量扫描**：截断子集上的过滤结果不代表
//!    真实结果。`scan_pattern(..., require_exact = true)` 走 `scan(pattern, None)`；
//!    只有"平台全量无筛选展示"这一种可以接受有界下限，并把 `truncated` 显式交给调用方留痕。

use crate::shared_store::{SharedStore, StoreError};

/// 平台全量在线展示的扫描上限（沿用既有 5000 口径）。
pub const ONLINE_SCAN_CAP: usize = 5000;

/// 扫描结果 + 是否被截断（`truncated = true` 表示 `keys` 是下限，不是完整集合）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScannedKeys {
    pub keys: Vec<String>,
    pub truncated: bool,
}

/// 只保留前 `cap` 条并报告是否发生过截断。
///
/// 只有 `len > cap` 才是截断：`len == cap` 是完整集合的「恰好 cap 条」，
/// 不得判成截断（b474/b708 的 `>=` 误报族）。
pub fn truncate_to_cap<T>(items: &mut Vec<T>, cap: usize) -> bool {
    if items.len() > cap {
        items.truncate(cap);
        true
    } else {
        false
    }
}

/// 对 `scan` 返回的原始 key 列表做截断判定（纯函数，便于边界单测）。
pub fn cap_scanned_keys(keys: Vec<String>, cap: usize) -> ScannedKeys {
    let mut keys = keys;
    let truncated = truncate_to_cap(&mut keys, cap);
    ScannedKeys { keys, truncated }
}

/// 有界扫描：多取一条精确判定是否被截断。
pub async fn scan_capped(
    store: &dyn SharedStore,
    pattern: &str,
    cap: usize,
) -> Result<ScannedKeys, StoreError> {
    let raw = store.scan(pattern, Some(cap.saturating_add(1))).await?;
    Ok(cap_scanned_keys(raw, cap))
}

/// 扫描一个模式：
/// - `require_exact = true`：全量扫描（`None`），`truncated` 恒为 false；
/// - `require_exact = false`：有界扫描到 [`ONLINE_SCAN_CAP`]，精确报告是否截断。
pub async fn scan_pattern(
    store: &dyn SharedStore,
    pattern: &str,
    require_exact: bool,
) -> Result<ScannedKeys, StoreError> {
    if require_exact {
        let keys = store.scan(pattern, None).await?;
        Ok(ScannedKeys {
            keys,
            truncated: false,
        })
    } else {
        scan_capped(store, pattern, ONLINE_SCAN_CAP).await
    }
}

/// 在线会话键（`online:*`）扫描。
///
/// `require_exact` 必须由调用方按「这个结果是否还要按租户/属主/筛选条件收敛」判定：
/// 只要还要过滤，就必须传 `true`——在截断子集上过滤会把真实命中丢掉。
pub async fn scan_online_keys(
    store: &dyn SharedStore,
    require_exact: bool,
) -> Result<ScannedKeys, StoreError> {
    scan_pattern(store, "online:*", require_exact).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(n: usize) -> Vec<String> {
        (0..n).map(|i| format!("online:{i}")).collect()
    }

    #[test]
    fn exact_cap_is_not_truncated() {
        let got = cap_scanned_keys(keys(ONLINE_SCAN_CAP), ONLINE_SCAN_CAP);
        assert_eq!(got.keys.len(), ONLINE_SCAN_CAP);
        assert!(!got.truncated, "恰好等于上限是完整集合，不得误报截断");
        assert!(get_last(&got.keys) == "online:4999");
    }

    #[test]
    fn cap_plus_one_is_truncated_to_cap() {
        let got = cap_scanned_keys(keys(ONLINE_SCAN_CAP + 1), ONLINE_SCAN_CAP);
        assert_eq!(got.keys.len(), ONLINE_SCAN_CAP);
        assert!(got.truncated, "上限 + 1 才是真截断");
        assert!(get_last(&got.keys) == "online:4999");
    }

    #[test]
    fn below_cap_is_untouched() {
        let mut raw = keys(3);
        let truncated = truncate_to_cap(&mut raw, ONLINE_SCAN_CAP);
        assert!(!truncated);
        assert_eq!(raw, keys(3));
    }

    #[test]
    fn generic_row_cap_uses_strict_greater_than() {
        let mut exact = vec![1, 2, 3];
        assert!(
            !truncate_to_cap(&mut exact, 3),
            "租户列表等批量读取走同一严格大于判据：恰好 cap 行不告警"
        );
        assert_eq!(exact, vec![1, 2, 3]);

        let mut overflow = vec![1, 2, 3, 4];
        assert!(truncate_to_cap(&mut overflow, 3));
        assert_eq!(overflow, vec![1, 2, 3]);
    }

    fn get_last(keys: &[String]) -> &str {
        keys.last().map(String::as_str).unwrap_or("")
    }

    /// 形状锁（b710）：在线会话展示面必须走共享扫描入口，避免再各写一份
    /// `scan("online:*", Some(...))`；告警指标必须精确全量扫描（拒绝有界下限）。
    #[test]
    fn online_surfaces_use_the_shared_scan_contract() {
        use crate::common::prod_scan::{self, Scan};

        let scan = Scan::default();
        for rel in [
            "src/service/dashboard_service.rs",
            "src/handler/monitor_online_handler.rs",
            "src/service/sys_report_board_service.rs",
        ] {
            let text = prod_scan::prod_file(rel, &scan).text();
            assert!(
                text.contains("capped_scan::scan_online_keys("),
                "{rel} 必须走 common::capped_scan::scan_online_keys"
            );
            assert!(
                !text.contains("scan(\"online:*\""),
                "{rel} 不得再直接 scan(\"online:*\")（截断语义会再次漂移）"
            );
            assert!(
                !text.contains("Some(5000)"),
                "{rel} 不得残留硬编码 5000 截断"
            );
        }
        let online_handler =
            prod_scan::prod_file("src/handler/monitor_online_handler.rs", &scan).text();
        assert!(
            online_handler.contains("capped_scan::scan_pattern("),
            "幽灵过滤的 user_sessions:* 扫描同样必须走共享入口并可识别截断"
        );
        let alert = prod_scan::prod_file("src/service/sys_alert_service.rs", &scan).text();
        assert!(
            alert.contains("self.store.scan(\"online:*\", None)"),
            "online_users 告警指标必须全量扫描取精确值（阈值 >5000 不得静默不触发）"
        );
    }
}
