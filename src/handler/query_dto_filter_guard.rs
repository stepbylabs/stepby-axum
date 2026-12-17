//! 查询 DTO 过滤/排序接线护栏（b601）。
//!
//! 背景：列表查询 DTO 声明了 `begin_time` / `end_time` 或 `order_by_column` 后，
//! 如果服务层没有真正调用 `parse_query_range` / 排序白名单解析，serde 会静默接收参数，
//! 页面看上去有筛选/排序控件却完全无效（b591 文件管理、b592 岗位、b595 定时任务同族缺陷）。
//! 本锁按生产码扫描所有 `*Query*` 结构体：声明时间过滤字段必须伴随统一区间解析，
//! 声明排序字段必须伴随白名单列解析，防止新增列表接口再次出现“假控件”。

#[cfg(test)]
mod query_dto_filter_guard_lock {
    use crate::common::prod_scan::{self, Comments, Scan};

    const SELF: &str = "src/handler/query_dto_filter_guard.rs";

    fn scan_cfg() -> Scan<'static> {
        Scan {
            strip_test_code: true,
            comments: Comments::Blank,
            exclude: &[SELF],
            ..Default::default()
        }
    }

    /// 提取生产源码中所有 `pub struct <Name> { ... }` 的名称与字段体。
    fn extract_query_structs(text: &str) -> Vec<(String, String)> {
        let mut out = Vec::new();
        let mut rest = text;
        while let Some(pos) = rest.find("pub struct ") {
            let after = &rest[pos + "pub struct ".len()..];
            let Some(name_end) = after.find(|c: char| c.is_whitespace() || c == '{') else {
                break;
            };
            let name = &after[..name_end];
            if !name.contains("Query") {
                rest = after;
                continue;
            }
            let Some(open_rel) = after[name_end..].find('{') else {
                break;
            };
            let open = name_end + open_rel;
            let body_rest = &after[open + 1..];
            let Some(close) = body_rest.find('}') else {
                break;
            };
            out.push((name.to_string(), body_rest[..close].to_string()));
            rest = &body_rest[close + 1..];
        }
        out
    }

    fn has_field(body: &str, field: &str) -> bool {
        body.lines().any(|line| {
            line.trim_start()
                .strip_prefix("pub ")
                .and_then(|rest| rest.split_once(':'))
                .is_some_and(|(name, _)| name.trim() == field)
        })
    }

    fn audit_file(rel: &str, text: &str) -> Vec<String> {
        let mut hits = Vec::new();
        for (name, body) in extract_query_structs(text) {
            let has_begin = has_field(&body, "begin_time");
            let has_end = has_field(&body, "end_time");
            if has_begin || has_end {
                if has_begin != has_end {
                    hits.push(format!(
                        "{rel} `{name}` 只声明了 begin_time/end_time 其中之一，区间过滤必须成对"
                    ));
                }
                // 列表筛选统一走 parse_query_range；日志清理类端点走 parse_cleanup_range（含保留期语义）
                if !text.contains("parse_query_range(") && !text.contains("parse_cleanup_range(") {
                    hits.push(format!(
                        "{rel} `{name}` 声明了 begin_time/end_time 但未调用 parse_query_range/parse_cleanup_range，时间筛选会静默失效"
                    ));
                }
            }
            if has_field(&body, "order_by_column")
                && !text.contains("resolve_column::")
                && !text.contains("camel_to_snake(")
            {
                hits.push(format!(
                    "{rel} `{name}` 声明了 order_by_column 但未做白名单列解析（resolve_column/camel_to_snake）"
                ));
            }
        }
        hits
    }

    #[test]
    fn query_filter_dto_fields_are_really_wired() {
        let mut all = Vec::new();
        let mut scanned_files = 0usize;
        for rel in prod_scan::rel_paths("src") {
            if !rel.ends_with(".rs") || rel.starts_with("src/entity/") {
                continue;
            }
            let file = prod_scan::prod_file(&rel, &scan_cfg());
            let text = file.text();
            if !text.contains("Query") {
                continue;
            }
            scanned_files += 1;
            all.extend(audit_file(&rel, &text));
        }
        assert!(scanned_files >= 20, "采集面不足，扫描器可能失效");
        assert!(
            all.is_empty(),
            "查询 DTO 存在声明但未接线的过滤/排序字段：\n  {}",
            all.join("\n  ")
        );
    }

    #[test]
    fn guard_catches_synthetic_unwired_query_struct() {
        let bad = r#"
            pub struct DemoQueryDto {
                pub page_num: u64,
                pub begin_time: Option<String>,
                pub end_time: Option<String>,
                pub order_by_column: Option<String>,
            }
        "#;
        let hits = audit_file("src/service/demo.rs", bad);
        assert_eq!(
            hits.len(),
            2,
            "合成违规必须分别命中时间与排序两条判据: {hits:?}"
        );

        let good = r#"
            // parse_query_range( 与 resolve_column:: 均已接线
            pub struct DemoQueryDto {
                pub begin_time: Option<String>,
                pub end_time: Option<String>,
                pub order_by_column: Option<String>,
            }
            fn wire() { parse_query_range(None, None); sort::resolve_column::<X>(None, &[]); }
        "#;
        assert!(
            audit_file("src/service/demo.rs", good).is_empty(),
            "已接线 DTO 不得被误伤"
        );
    }
}
