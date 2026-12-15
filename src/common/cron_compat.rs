//! cron 表达式兼容层（b81 / §10 N-23）。
//!
//! 背景：种子任务沿用 RuoYi/Quartz 风格 `0/10 * * * * ?`，而调度器用
//! `croner` + `Seconds::Required` 解析，明确拒绝"单值步长"（`0/10` 会报
//! `single number steps like "0/10" are not allowed`）。结果是默认任务一旦被启用，
//! `change_status` 只把 DB 改成运行态，`add_job` 失败并留下
//! "DB 已更新为运行，重启后生效" 的 WARN——重启后同样失败。
//!
//! 更早的口径分裂：`sys_job_service::calc_next_valid_time` 用 `Cron::from_str`
//! （默认 5 字段），而调度器要求 6 字段 ⇒ 5 字段表达式能通过 API 校验、却无法被装载。
//! 本模块收敛为**唯一解析入口**：先做 Quartz→croner 归一，再用与调度器相同的
//! `Seconds::Required + dom_and_dow(true)` 解析。service 与 scheduler 都调这里，
//! 不再各自 builder。
//!
//! 归一规则（只做语义等价变换，不做"宽松接受"）：
//! - `?` 仅当位于 day-of-month / day-of-week 字段时换成 `*`（Quartz 的 `?` 只在这两处合法）；
//! - 带 `?` 的 Quartz 表达式里，周字段数字 `1..=7`（1=周日…7=周六）归一为
//!   croner 语义 `0..=6`（0=周日…6=周六）；不含 `?` 的 croner 表达式保持原数字语义不变；
//! - 单值步长 `0/N` ⇒ `*/N`；`N/M` ⇒ `N-<字段上限>/M`（Quartz 的"从 N 起每 M 一次"）。
//!   周字段上限按归一后的 0..=6 取 6，年字段上限取 croner 的 5000；其余字段（`*`、
//!   `a-b`、`a,b`、名字）原样保留；无法识别的形态仍交给 croner 拒绝。

use croner::parser::{CronParser, Seconds};

/// 字段上限（6/7 字段：秒 分 时 日 月 周，可带年字段）。
fn field_max(index: usize, quartz_dow: bool) -> u32 {
    match index {
        0 | 1 => 59,
        2 => 23,
        3 => 31,
        4 => 12,
        5 => {
            if quartz_dow {
                6
            } else {
                7
            }
        }
        6 => 5000,
        _ => 0,
    }
}

/// Quartz 周字段数字（1=周日…7=周六）→ croner 数字（0=周日…6=周六）。
///
/// 只改写数字 token，保留列表/区间/步长/`#`/`L` 等语法结构与英文星期名；
/// 0 和 8 以上的非法值原样留下，让 croner 的解析器继续负责拒绝。
fn convert_quartz_dow_numbers(field: &str) -> String {
    let chars: Vec<char> = field.chars().collect();
    let mut out = String::with_capacity(field.len());
    let mut i = 0;
    while i < chars.len() {
        if chars[i].is_ascii_digit() {
            let start = i;
            while i < chars.len() && chars[i].is_ascii_digit() {
                i += 1;
            }
            let token: String = chars[start..i].iter().collect();
            // `#` 之后是“第几周”的序数（1..=5）、`/` 之后是步长，都不是星期数字，不能平移。
            let value_position = start == 0 || !matches!(chars[start - 1], '#' | '/');
            if value_position && let Ok(n @ 1..=7) = token.parse::<u32>() {
                out.push_str(&(n - 1).to_string());
            } else {
                out.push_str(&token);
            }
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    out
}

/// 将 Quartz/RuoYi 风格 cron 归一为 croner 可解析的等价形态。
///
/// 对无法识别的输入只做 trim，不在这里判合法性——非法表达式必须继续由解析器响亮拒绝。
pub fn normalize_quartz_cron(raw: &str) -> String {
    let fields: Vec<&str> = raw.split_whitespace().collect();
    if !(5..=7).contains(&fields.len()) {
        return raw.trim().to_string();
    }
    // Quartz 的 `?` 只允许出现在"日/周"两字段；5 字段时位置是 2/4，6/7 字段时是 3/5。
    let (dom, dow) = if fields.len() >= 6 { (3, 5) } else { (2, 4) };
    let quartz_dow = fields.len() >= 6 && (fields[dom] == "?" || fields[dow] == "?");
    let normalized: Vec<String> = fields
        .iter()
        .enumerate()
        .map(|(index, field)| {
            let mut value = if (index == dom || index == dow) && *field == "?" {
                "*".to_string()
            } else {
                (*field).to_string()
            };
            if index == dow && quartz_dow {
                value = convert_quartz_dow_numbers(&value);
            }
            if let Some((start, step)) = value.split_once('/') {
                let simple_start =
                    !start.contains('*') && !start.contains('-') && !start.contains(',');
                let numeric_step = !step.is_empty() && step.chars().all(|c| c.is_ascii_digit());
                if let (true, Ok(n)) = (simple_start && numeric_step, start.parse::<u32>()) {
                    let max = field_max(index, quartz_dow);
                    if n == 0 {
                        value = format!("*/{}", step);
                    } else if max >= n {
                        value = if n == max {
                            n.to_string()
                        } else {
                            format!("{}-{}/{}", n, max, step)
                        };
                    }
                }
            }
            value
        })
        .collect();
    normalized.join(" ")
}

/// 全仓唯一的 cron 解析入口：调度器装载、任务下次执行时间、报表订阅共用。
pub fn parse_cron(raw: &str) -> Result<croner::Cron, String> {
    let expression = normalize_quartz_cron(raw);
    CronParser::builder()
        .seconds(Seconds::Required)
        .dom_and_dow(true)
        .build()
        .parse(&expression)
        .map_err(|e| format!("{}", e))
}

/// 解析 `[scheduler].timezone` 为 chrono-tz 时区（b321）。
///
/// - `"utc"`（默认）= 历史行为（`Job::new_async` 恒按 UTC 求值字段）；
/// - 其它取值按 **IANA 名**解析（`Asia/Shanghai` / `Europe/Berlin` …）；
/// - 非法取值回落 `UTC` 并告警（fail-safe，与 `cluster_mode` 同款三态）。
///
/// 只在启动路径调用（配置只读一次），WARN 不限频。
pub fn parse_timezone(raw: &str) -> chrono_tz::Tz {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("utc") {
        return chrono_tz::UTC;
    }
    match trimmed.parse::<chrono_tz::Tz>() {
        Ok(tz) => tz,
        Err(_) => {
            tracing::warn!(
                timezone = trimmed,
                "[scheduler].timezone 取值不是合法 IANA 时区名（示例：Asia/Shanghai），已回落 UTC——cron 字段将按 UTC 解释"
            );
            chrono_tz::UTC
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seed_quartz_crons_are_normalized_and_parse() {
        for (raw, want) in [
            ("0/10 * * * * ?", "*/10 * * * * *"),
            ("0/15 * * * * ?", "*/15 * * * * *"),
            ("0/20 * * * * ?", "*/20 * * * * *"),
        ] {
            assert_eq!(
                normalize_quartz_cron(raw),
                want,
                "归一结果不符合预期：{raw}"
            );
            assert!(
                parse_cron(raw).is_ok(),
                "种子 cron 必须可被调度器解析：{raw}"
            );
        }
    }

    #[test]
    fn day_question_mark_only_normalized_in_day_fields() {
        assert_eq!(
            normalize_quartz_cron("0 0 3 * * ?"),
            "0 0 3 * * *",
            "day-of-week 的 ? 必须归一"
        );
        assert_eq!(
            normalize_quartz_cron("0 0 0 ? * 1"),
            "0 0 0 * * 0",
            "day-of-month 的 ? 必须归一，且 Quartz 的 1（周日）→ croner 0"
        );
        // 分钟位的 ? 不是合法 Quartz，不得被静默宽恕成 *
        assert_eq!(normalize_quartz_cron("0 ? 3 * * *"), "0 ? 3 * * *");
        assert!(
            parse_cron("0 ? 3 * * *").is_err(),
            "非法位置的 ? 必须继续报错"
        );
    }

    #[test]
    fn explicit_start_step_is_expanded_with_field_bound() {
        assert_eq!(normalize_quartz_cron("5/15 * * * * *"), "5-59/15 * * * * *");
        assert_eq!(normalize_quartz_cron("0 0 0 1/10 * ?"), "0 0 0 1-31/10 * *");
        assert!(parse_cron("5/15 * * * * *").is_ok());
        assert!(parse_cron("0 0 0 1/10 * ?").is_ok());
    }

    #[test]
    fn already_compatible_cron_is_byte_identical() {
        for raw in [
            "0 0 3 * * *",
            "0 */5 * * * *",
            "0 0 4 * * 2",
            "30 5,35 * * * *",
        ] {
            assert_eq!(normalize_quartz_cron(raw), raw);
            assert!(
                parse_cron(raw).is_ok(),
                "既有合法 cron 不得被归一破坏：{raw}"
            );
        }
    }

    #[test]
    fn five_field_cron_stays_rejected() {
        // 调度器要求秒字段；5 字段若在解析入口被接受，会重复 b81 前的口径分裂。
        assert_eq!(normalize_quartz_cron("0 3 * * *"), "0 3 * * *");
        assert!(parse_cron("0 3 * * *").is_err());
    }

    #[test]
    fn quartz_weekday_numbers_are_shifted_only_with_question_mark() {
        // 前端 Crontab 组件按 Quartz 口径生成数字周字段（1=周日、2=周一…7=周六），
        // 且日/周互斥时必有一个 `?`；这里必须转成 croner 数字，否则周一任务会跑到周二。
        for (raw, want) in [
            ("0 0 0 ? * 1", "0 0 0 * * 0"),
            ("0 0 0 ? * 2", "0 0 0 * * 1"),
            ("0 0 0 ? * 7", "0 0 0 * * 6"),
            ("0 0 0 ? * 2-6", "0 0 0 * * 1-5"),
            ("0 0 0 ? * 1,3,5", "0 0 0 * * 0,2,4"),
            ("0 0 0 ? * 2#2", "0 0 0 * * 1#2"),
            ("0 0 0 ? * 6L", "0 0 0 * * 5L"),
            ("0 0 0 ? * 1/2", "0 0 0 * * */2"),
            ("0 0 0 ? * 2/2", "0 0 0 * * 1-6/2"),
            ("0 0 0 ? * 7/2", "0 0 0 * * 6"),
            ("0 0 0 ? * MON-FRI", "0 0 0 * * MON-FRI"),
        ] {
            assert_eq!(normalize_quartz_cron(raw), want, "Quartz 周字段归一：{raw}");
            assert!(parse_cron(raw).is_ok(), "归一结果必须可解析：{raw}");
        }
        // 不含 `?` 的 croner 表达式（如配置默认 0 0 4 * * 2，文档语义周二）不得平移。
        assert_eq!(normalize_quartz_cron("0 0 4 * * 2"), "0 0 4 * * 2");
    }

    #[test]
    fn quartz_weekday_semantics_match_next_occurrence() {
        use chrono::{Datelike as _, TimeZone as _, Weekday};
        // 2026-06-14 是周日；Quartz `2`（周一 00:00）下一次触发必须是 06-15（周一），
        // 而不是 croner 默认语义的周二 06-16。
        let base = chrono::Utc.with_ymd_and_hms(2026, 6, 14, 0, 0, 0).unwrap();
        let next = parse_cron("0 0 0 ? * 2")
            .expect("parse")
            .find_next_occurrence(&base, false)
            .expect("next");
        assert_eq!(next.weekday(), Weekday::Mon);
        assert_eq!(next.format("%Y-%m-%d").to_string(), "2026-06-15");
    }

    #[test]
    fn quartz_year_step_is_expanded_with_croner_year_limit() {
        assert_eq!(
            normalize_quartz_cron("0 0 0 1 1 ? 2026/2"),
            "0 0 0 1 1 * 2026-5000/2"
        );
        assert!(parse_cron("0 0 0 1 1 ? 2026/2").is_ok());
        use chrono::TimeZone as _;
        let base = chrono::Utc
            .with_ymd_and_hms(2025, 12, 31, 23, 59, 59)
            .unwrap();
        let next = parse_cron("0 0 0 1 1 ? 2026/2")
            .expect("parse")
            .find_next_occurrence(&base, false)
            .expect("next");
        assert_eq!(next.format("%Y-%m-%d").to_string(), "2026-01-01");
    }

    #[test]
    fn malformed_step_still_fails() {
        assert!(parse_cron("0/abc * * * * *").is_err());
        assert!(parse_cron("*/0 * * * * *").is_err());
    }
}

#[cfg(test)]
mod timezone_tests {
    use super::*;

    /// b321：`parse_timezone` 三态——默认 utc、合法 IANA 名解析、非法回落 UTC 并告警。
    #[test]
    fn parse_timezone_handles_default_iana_and_invalid() {
        assert!(matches!(parse_timezone("utc"), chrono_tz::Tz::UTC));
        assert!(matches!(parse_timezone(""), chrono_tz::Tz::UTC));
        assert!(matches!(parse_timezone("  "), chrono_tz::Tz::UTC));
        assert!(
            matches!(
                parse_timezone("Asia/Shanghai"),
                chrono_tz::Tz::Asia__Shanghai
            ),
            "IANA 名必须原样解析（中国部署的墙钟语义入口）"
        );
        // 非法取值回落 UTC（fail-safe）而非 panic/拒绝启动
        assert!(matches!(parse_timezone("Not/AZone"), chrono_tz::Tz::UTC));
    }

    /// 时区落地的端到端语义锁：同一表达式在 UTC 与 Asia/Shanghai 下的"下一次触发"
    /// 必须按各自墙钟解释（"凌晨 3:00"= 各时区的 03:00，不再是恒 UTC 03:00）。
    #[test]
    fn next_occurrence_honors_configured_timezone() {
        use chrono::TimeZone as _;
        let cron = parse_cron("0 0 3 * * *").expect("parse");
        // 固定参照时刻：2026-06-15 00:00 UTC
        let base: chrono::DateTime<chrono::Utc> =
            chrono::Utc.with_ymd_and_hms(2026, 6, 15, 0, 0, 0).unwrap();
        let next_utc = cron.find_next_occurrence(&base, false).expect("utc next");
        let next_cst = cron
            .find_next_occurrence(&base.with_timezone(&chrono_tz::Asia::Shanghai), false)
            .expect("cst next");
        // UTC 解释：base 之后的下一个 03:00（UTC 墙钟）= 06-15 03:00 UTC；
        // 上海解释：base（当地 08:00）之后的下一个 03:00（上海墙钟）= 06-16 03:00 CST
        // = 06-15 19:00 UTC ⇒ 相差 16 小时。断言锁的是"字段按配置时区墙钟解释"，
        // 而不是某个具体的 8 小时偏移（偏移量随参照时刻变化）。
        let diff = next_cst.signed_duration_since(next_utc);
        assert_eq!(
            diff,
            chrono::Duration::hours(16),
            "上海解释的下一次触发应为当地 06-16 03:00（= UTC 06-15 19:00），比 UTC 解释晚 16h，实际 {diff}"
        );
        // 双向锚点：两个触发时刻各自的墙钟必须都是 03:00（字段语义随配置走）
        assert_eq!(next_utc.format("%H").to_string(), "03");
        assert_eq!(
            next_cst
                .with_timezone(&chrono_tz::Asia::Shanghai)
                .format("%H")
                .to_string(),
            "03"
        );
    }
}
