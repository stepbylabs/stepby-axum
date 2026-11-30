//! 清理入口「是否按时间区间清理」的**单一事实源**（b419）。
//!
//! ## 立案
//!
//! 三个日志清理入口（操作日志 / 登录日志 / 前端异常）各自实现了一遍同一件事：
//! 「有 begin/end 就走区间清理，否则走保留期清理」。三份判据的严格度不同：
//!
//! - `sys_oper_log_handler` 已经是**修过的版本**：空白串不算"提供"，且 service 层要求两侧齐备
//!   （其注释记录了旧缺陷：`params[beginTime]=&params[endTime]=` 会被当成区间模式，
//!   走到 `range_condition(None, None)` ⇒ **清空本租户全部日志**）。
//! - `sys_logininfor_handler` / `sys_frontend_error_handler` 仍是 `begin_time.is_some() || …`：
//!   两侧都传空串时进入区间模式，而对应 service 把空白解析成 `None`，最后落到
//!   `delete_by_time_range(None, None, scope)` ⇒ **删除该租户全部行**。前者"清空"本就等于
//!   全删、后果与契约同形；后者文档契约是"删除保留期之外"（默认 7 天），空串却把它变成全删。
//!   此外单侧传值在三处的行为也不一致：operlog 400，另外两处按"从该侧到无穷"删除。
//!
//! ## 语义（本模块即契约）
//!
//! - 两侧空白/缺省 ⇒ `Ok(None)`：调用方走保留期清理分支；
//! - 恰好一侧有效 ⇒ `Err(400)`：区间必须是成对的（避免"只给开始"被理解成"从开始删到现在"）；
//! - 两侧有效 ⇒ 解析后比较，起止倒置 `Err(400)`；
//! - 解析口径复用 `datetime::parse_query_date` / `parse_cleanup_end`（结束日含全天，
//!   完整时刻含该秒），不在这里另写一份。
//!
//! 服务层的 `*_by_range` 入口也调用本函数（拿不到区间即 400），于是**即使调用方绕过
//! handler 直接调 service**，也不可能出现 `delete_by_time_range(None, None)` 的全表删除。
//! 两层同源，判据只有这一份。

use chrono::NaiveDateTime;

use crate::common::error::ServiceError;

/// 已校验的清理区间（闭区间，`end` 已按"纯日期含全天"展开）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CleanupRange {
    pub begin: NaiveDateTime,
    pub end: NaiveDateTime,
}

/// 解析清理区间；`Ok(None)` = 调用方未提供区间（走保留期清理）。
///
/// 判据细节见模块文档。错误一律 400：这是**用户输入**问题，不是系统故障。
pub fn parse_cleanup_range(
    begin: Option<&str>,
    end: Option<&str>,
) -> Result<Option<CleanupRange>, ServiceError> {
    let begin = begin.map(str::trim).filter(|s| !s.is_empty());
    let end = end.map(str::trim).filter(|s| !s.is_empty());
    match (begin, end) {
        (None, None) => Ok(None),
        (Some(_), None) | (None, Some(_)) => Err(ServiceError::bad_request(&crate::tr!(
            "error.common.cleanup_range_both_required"
        ))),
        (Some(begin_raw), Some(end_raw)) => {
            let begin = crate::common::datetime::parse_query_date(begin_raw)?;
            // 结束边界与 operlog/frontendError/logininfor 的既有口径同源：
            // 纯日期 ⇒ 含当天整天；完整时刻 ⇒ 含该秒。
            let end = crate::common::datetime::parse_cleanup_end(end_raw)?;
            if begin > end {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.common.cleanup_range_invalid"
                )));
            }
            Ok(Some(CleanupRange { begin, end }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 两侧都缺省/空白 ⇒ 未提供区间（调用方必须走保留期清理，不得当成"全表"）。
    #[test]
    fn both_absent_or_blank_means_no_range() {
        assert!(parse_cleanup_range(None, None).unwrap().is_none());
        assert!(parse_cleanup_range(Some(""), Some("")).unwrap().is_none());
        assert!(
            parse_cleanup_range(Some("   "), Some("\t"))
                .unwrap()
                .is_none()
        );
        // 空白串 trim 后等同"未提供"：单侧空白 + 另一侧缺省仍是未提供，不是单侧区间。
        assert!(parse_cleanup_range(Some(" "), None).unwrap().is_none());
        assert!(parse_cleanup_range(None, Some("  ")).unwrap().is_none());
    }

    /// 恰好一侧有效 ⇒ 400（旧实现里这是"从该侧删到无穷"，是数据丢失面）。
    #[test]
    fn single_sided_range_is_rejected() {
        for (b, e, label) in [
            (Some("2026-10-01"), None, "只给开始"),
            (None, Some("2026-10-01"), "只给结束"),
            (Some("2026-10-01"), Some("   "), "结束为空白"),
            (Some(""), Some("2026-10-01"), "开始为空白"),
        ] {
            let err = parse_cleanup_range(b, e).expect_err(label);
            assert_eq!(err.code, 400, "{label} 必须 400，实际: {err:?}");
        }
    }

    /// 起止倒置 ⇒ 400（物理删除不可逆，不能靠 `lte < gte` 静默删 0 行伪装成功）。
    #[test]
    fn inverted_range_is_rejected() {
        let err = parse_cleanup_range(Some("2026-10-05"), Some("2026-10-04")).expect_err("倒置");
        assert_eq!(err.code, 400);
        // 同一天必须合法（闭区间）
        let same = parse_cleanup_range(Some("2026-10-04"), Some("2026-10-04"))
            .unwrap()
            .expect("同一天应合法");
        assert!(same.begin < same.end, "同一天的闭区间必须非空");
        let span = same.end - same.begin;
        assert!(
            span >= chrono::Duration::hours(23) && span <= chrono::Duration::hours(25),
            "纯日期闭区间应覆盖约一天，实际 {span}"
        );
    }

    /// 纯日期结束含全天；完整时刻结束只含该秒——与既有清理口径逐字对齐。
    #[test]
    fn end_boundary_follows_shared_datetime_semantics() {
        // `parse_query_date` 按本机时区把本地零点换成 UTC naive（UTC+8 ⇒ 前一日 16:00），
        // 所以断言只比"与次日零点的距离"，不假定 naive 的日期部分等于本地日期。
        let day = parse_cleanup_range(Some("2026-10-04 00:00:00"), Some("2026-10-04"))
            .unwrap()
            .unwrap();
        let next_midnight = crate::common::datetime::parse_query_date("2026-10-05").unwrap();
        assert!(day.end < next_midnight, "纯日期不得越过次日零点");
        assert!(
            next_midnight - day.end <= chrono::Duration::seconds(1),
            "纯日期必须覆盖到当天最后一刻（距次日零点 ≤1s），实际: {}",
            day.end
        );

        let exact = parse_cleanup_range(Some("2026-10-04 00:00:00"), Some("2026-10-04 23:59:59"))
            .unwrap()
            .unwrap();
        // 完整时刻 end：口径是"含该秒"（同一秒内的小数部分也被包含），
        // 但绝不能越过次日零点。断言只钉这两条，不假定纳秒精度。
        assert!(
            exact.end < next_midnight,
            "完整时刻不得越过次日零点，实际: {}",
            exact.end
        );
        assert!(
            next_midnight - exact.end <= chrono::Duration::seconds(1),
            "完整时刻应落在当天最后一秒内，实际: {}",
            exact.end
        );
    }

    /// 非法日期沿用 datetime 的 400，不得折叠成"没提供区间"（否则会转去全量/保留期清理）。
    #[test]
    fn malformed_date_is_400_not_silently_absent() {
        let err =
            parse_cleanup_range(Some("2026-13-40"), Some("2026-10-04")).expect_err("非法日期");
        assert_eq!(err.code, 400);
    }

    /// 生产面形状锁：三个 `*_by_range` 服务入口必须经本函数解析，
    /// 不得各自保留"两侧 None ⇒ 不限制"的旧实现（那正是全表删除面）。
    #[test]
    fn all_range_cleanup_services_use_the_single_parser() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let files = [
            (
                "src/service/sys_oper_log_service.rs",
                "clean_oper_logs_by_range",
            ),
            (
                "src/service/sys_logininfor_service.rs",
                "clean_logininfors_by_range",
            ),
            (
                "src/service/sys_frontend_error_service.rs",
                "clean_by_range",
            ),
        ];
        let mut checked = 0usize;
        for (rel, fname) in files {
            let path = root.join(rel);
            let raw = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("读取 {} 失败：{e}", path.display()));
            let masked = crate::common::prod_scan::normalize(
                &raw,
                &crate::common::prod_scan::Scan {
                    comments: crate::common::prod_scan::Comments::DropBlocks,
                    ..Default::default()
                },
            )
            .join("\n");
            let body = crate::common::prod_scan::fn_body(&masked, fname)
                .unwrap_or_else(|| panic!("{rel} 必须存在 {fname}"));
            assert!(
                body.contains("cleanup_range::parse_cleanup_range("),
                "{rel}::{fname} 必须经 common::cleanup_range 解析（两侧缺省不得落到 delete_by_time_range(None, None)）"
            );
            checked += 1;
        }
        assert_eq!(checked, 3, "采集面塌了");
    }
}
