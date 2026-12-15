//! OpenAPI `operationId` 唯一化。
//!
//! ## 为什么单独成 crate
//!
//! `operationId` 是**生成物**而不是业务语义：本仓大量 handler 都叫 `list` / `add` /
//! `edit` / `remove`，逐个改 `#[utoipa::path(operation_id = ...)]` 既重复、又会随新增
//! handler 漏掉。唯一正确的收敛点是"文档生成之后"，即 `docs.rs` 里的 `openapi_spec()`。
//!
//! 这段逻辑只依赖 `utoipa` 的数据模型（不碰 axum、不碰数据库），因此抽成独立小 crate：
//!
//! 1. 它能被**独立编译与测试**——主 crate 体量很大，部分开发机（含本次 b488 的
//!    Windows 环境）在 commit 上限紧张时无法完成 `cargo test` 的代码生成，但本 crate
//!    可以在秒级完成 `cargo test`，使这段逻辑拥有可真实执行的判据，而不是"写完没跑过"。
//! 2. 它把"什么是合法 operationId"收敛到唯一实现，主 crate 只负责调用，
//!    新增文档出口时不会各写一份规则。
//!
//! ## 规则
//!
//! - 原本**唯一且非空**的 ID 一律不改写（避免无谓破坏已生成的客户端）；
//! - 缺失、空串、重复的 ID 才按 `method + path` 派生：`GET /system/user/list` →
//!   `get_system_user_list`，`POST /system/role` → `post_system_role`；
//! - 派生值若与已占用值冲突，追加 `_2`、`_3`…（`utoipa` 的 `PathsMap` 是
//!   `BTreeMap`，遍历顺序确定，因此派生结果稳定、可复现）。

use std::collections::{BTreeMap, BTreeSet};
use utoipa::openapi::OpenApi;
use utoipa::openapi::path::{Operation, PathItem};

/// OpenAPI 3.0 允许出现在 `PathItem` 上的八种方法，顺序固定以保证遍历确定性。
pub const OPERATION_METHODS: [&str; 8] = [
    "get", "put", "post", "delete", "options", "head", "patch", "trace",
];

/// 就地消歧整份文档的 `operationId`，使其全局唯一。
///
/// 调用点：`stepby-axum/src/docs.rs::openapi_spec()`（在导出分页参数裁剪之后，
/// 这样派生出的 ID 与最终暴露的路径一致）。
pub fn disambiguate_operation_ids(doc: &mut OpenApi) {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for item in doc.paths.paths.values() {
        for method in OPERATION_METHODS {
            if let Some(operation) = operation_ref(item, method) {
                *counts
                    .entry(operation.operation_id.clone().unwrap_or_default())
                    .or_default() += 1;
            }
        }
    }

    let mut used: BTreeSet<String> = counts
        .iter()
        .filter(|(id, count)| **count == 1 && !id.is_empty())
        .map(|(id, _)| id.clone())
        .collect();

    for (path, item) in doc.paths.paths.iter_mut() {
        for method in OPERATION_METHODS {
            let Some(operation) = operation_mut(item, method) else {
                continue;
            };
            let needs_disambiguation = match operation.operation_id.as_deref() {
                Some(id) => id.is_empty() || counts.get(id).copied().unwrap_or_default() > 1,
                None => true,
            };
            if !needs_disambiguation {
                continue;
            }
            let base = operation_id_from_path(method, path);
            operation.operation_id = Some(unique_operation_id(&base, &mut used));
        }
    }
}

fn operation_ref<'a>(item: &'a PathItem, method: &str) -> Option<&'a Operation> {
    match method {
        "get" => item.get.as_ref(),
        "put" => item.put.as_ref(),
        "post" => item.post.as_ref(),
        "delete" => item.delete.as_ref(),
        "options" => item.options.as_ref(),
        "head" => item.head.as_ref(),
        "patch" => item.patch.as_ref(),
        "trace" => item.trace.as_ref(),
        _ => None,
    }
}

fn operation_mut<'a>(item: &'a mut PathItem, method: &str) -> Option<&'a mut Operation> {
    match method {
        "get" => item.get.as_mut(),
        "put" => item.put.as_mut(),
        "post" => item.post.as_mut(),
        "delete" => item.delete.as_mut(),
        "options" => item.options.as_mut(),
        "head" => item.head.as_mut(),
        "patch" => item.patch.as_mut(),
        "trace" => item.trace.as_mut(),
        _ => None,
    }
}

/// 把 `method + path` 变成稳定的 snake_case `operationId`。
///
/// 路径参数的花括号去掉，camelCase 边界转下划线，非法字符折叠成一个下划线：
/// `put /monitor/webHook/{id}/status` → `put_monitor_web_hook_id_status`。
pub fn operation_id_from_path(method: &str, path: &str) -> String {
    let mut id = String::from(method);
    for segment in path.split('/').filter(|segment| !segment.is_empty()) {
        id.push('_');
        let segment = segment.trim_start_matches('{').trim_end_matches('}');
        let mut previous_was_lower_or_digit = false;
        for ch in segment.chars() {
            if ch.is_ascii_uppercase() {
                if previous_was_lower_or_digit && !id.ends_with('_') {
                    id.push('_');
                }
                id.push(ch.to_ascii_lowercase());
                previous_was_lower_or_digit = false;
            } else if ch.is_ascii_lowercase() || ch.is_ascii_digit() {
                id.push(ch);
                previous_was_lower_or_digit = true;
            } else {
                if !id.ends_with('_') {
                    id.push('_');
                }
                previous_was_lower_or_digit = false;
            }
        }
    }
    while id.ends_with('_') {
        id.pop();
    }
    id
}

fn unique_operation_id(base: &str, used: &mut BTreeSet<String>) -> String {
    if used.insert(base.to_string()) {
        return base.to_string();
    }
    let mut suffix = 2usize;
    loop {
        let candidate = format!("{base}_{suffix}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
        suffix += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set_operation(item: &mut PathItem, method: &str, operation: Operation) {
        match method {
            "get" => item.get = Some(operation),
            "put" => item.put = Some(operation),
            "post" => item.post = Some(operation),
            "delete" => item.delete = Some(operation),
            "options" => item.options = Some(operation),
            "head" => item.head = Some(operation),
            "patch" => item.patch = Some(operation),
            "trace" => item.trace = Some(operation),
            other => panic!("unsupported method {other}"),
        }
    }

    fn op(id: Option<&str>) -> Operation {
        // `Operation` 是 `#[non_exhaustive]`，只能用 Default + 字段赋值构造。
        let mut operation = Operation::default();
        operation.operation_id = id.map(str::to_string);
        operation
    }

    #[test]
    fn derives_readable_ids_from_method_and_path() {
        assert_eq!(
            operation_id_from_path("get", "/system/user/list"),
            "get_system_user_list"
        );
        assert_eq!(
            operation_id_from_path("post", "/system/role"),
            "post_system_role"
        );
        assert_eq!(operation_id_from_path("get", "/getInfo"), "get_get_info");
        assert_eq!(
            operation_id_from_path("get", "/system/user/{id}"),
            "get_system_user_id"
        );
        assert_eq!(
            operation_id_from_path("put", "/monitor/webHook/{id}/status"),
            "put_monitor_web_hook_id_status"
        );
        // 连续非法字符折叠成一个下划线，且结果不以 `_` 结尾
        assert_eq!(
            operation_id_from_path("delete", "/a//b/{x}."),
            "delete_a_b_x"
        );
    }

    #[test]
    fn duplicate_candidates_get_numeric_suffixes() {
        let mut used = BTreeSet::new();
        assert_eq!(unique_operation_id("get_a_list", &mut used), "get_a_list");
        assert_eq!(unique_operation_id("get_a_list", &mut used), "get_a_list_2");
        assert_eq!(unique_operation_id("get_a_list", &mut used), "get_a_list_3");
    }

    #[test]
    fn document_level_disambiguation_keeps_unique_ids_and_fills_missing() {
        let mut doc = OpenApi::default();

        let mut a = PathItem::default();
        set_operation(&mut a, "get", op(Some("list")));
        doc.paths.paths.insert("/a/list".to_string(), a);

        let mut b = PathItem::default();
        set_operation(&mut b, "get", op(Some("list")));
        doc.paths.paths.insert("/b/list".to_string(), b);

        let mut login = PathItem::default();
        set_operation(&mut login, "post", op(Some("login")));
        doc.paths.paths.insert("/login".to_string(), login);

        let mut missing = PathItem::default();
        set_operation(&mut missing, "patch", op(None));
        doc.paths.paths.insert("/c/{id}".to_string(), missing);

        disambiguate_operation_ids(&mut doc);

        let mut ids = Vec::new();
        for item in doc.paths.paths.values() {
            for method in OPERATION_METHODS {
                if let Some(operation) = operation_ref(item, method) {
                    ids.push(operation.operation_id.clone().expect("must be filled"));
                }
            }
        }
        ids.sort();
        assert_eq!(
            ids,
            vec!["get_a_list", "get_b_list", "login", "patch_c_id",]
        );
    }

    /// 真实文档的 operationId 清单（b487 快照，330 个操作 / 17 组重复）。
    ///
    /// 这份 fixture 只保留 `(method, path, operationId)` 三元组，不含 schema，
    /// 因此它钉住的是"消歧算法在真实重名分布上的结果"，而不是某次文档全文。
    const B487_INVENTORY: &str = include_str!("../fixtures/operation_ids_b487.json");

    fn build_document(rows: &[(String, String, Option<String>)]) -> OpenApi {
        let mut doc = OpenApi::default();
        for (method, path, id) in rows {
            let item = doc.paths.paths.entry(path.clone()).or_default();
            let mut operation = Operation::default();
            operation.operation_id = id.clone();
            set_operation(item, method, operation);
        }
        doc
    }

    fn collect_ids(doc: &OpenApi) -> Vec<String> {
        let mut ids = Vec::new();
        for item in doc.paths.paths.values() {
            for method in OPERATION_METHODS {
                if let Some(operation) = operation_ref(item, method) {
                    ids.push(operation.operation_id.clone().unwrap_or_default());
                }
            }
        }
        ids
    }

    #[test]
    fn real_inventory_becomes_globally_unique_without_touching_unique_ids() {
        let rows: Vec<(String, String, Option<String>)> =
            serde_json::from_str(B487_INVENTORY).expect("fixture must be valid JSON");

        let original_counts: BTreeMap<String, usize> = {
            let mut counts = BTreeMap::new();
            for (_, _, id) in &rows {
                *counts.entry(id.clone().unwrap_or_default()).or_default() += 1;
            }
            counts
        };
        let original_unique: BTreeMap<(String, String), String> = rows
            .iter()
            .filter(|(_, _, id)| {
                id.as_deref()
                    .is_some_and(|id| !id.is_empty() && original_counts[id] == 1)
            })
            .map(|(method, path, id)| ((method.clone(), path.clone()), id.clone().unwrap()))
            .collect();

        let mut doc = build_document(&rows);
        disambiguate_operation_ids(&mut doc);

        let ids = collect_ids(&doc);
        assert_eq!(ids.len(), 330, "fixture 的操作数变了，先确认采集面");
        assert!(ids.iter().all(|id| !id.is_empty()), "不允许空 operationId");

        let mut sorted = ids.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), ids.len(), "消歧后仍存在重复 operationId");

        // 原本唯一的 ID 必须原样保留（只对重复/缺失者改写）
        for ((method, path), expected) in &original_unique {
            let item = doc.paths.paths.get(path).expect("path must exist");
            let actual = operation_ref(item, method)
                .and_then(|operation| operation.operation_id.as_deref())
                .expect("operation must exist");
            assert_eq!(actual, expected, "{method} {path} 的唯一 ID 被改写了");
        }

        // 真实快照上的改写面：330 - 217 = 113
        let changed = rows
            .iter()
            .filter(|(method, path, id)| {
                let item = doc.paths.paths.get(path).expect("path must exist");
                let actual = operation_ref(item, method)
                    .and_then(|operation| operation.operation_id.as_deref())
                    .unwrap_or_default();
                actual != id.as_deref().unwrap_or_default()
            })
            .count();
        assert_eq!(changed, 113, "改写面与 b487 实测不符");

        // 固定样例：派生值可读且稳定
        let sample = |method: &str, path: &str| -> String {
            operation_ref(doc.paths.paths.get(path).expect("path must exist"), method)
                .and_then(|operation| operation.operation_id.clone())
                .expect("operation must exist")
        };
        assert_eq!(sample("get", "/system/user/list"), "get_system_user_list");
        assert_eq!(sample("post", "/system/role"), "post_system_role");
        assert_eq!(sample("get", "/getInfo"), "get_get_info");
        assert_eq!(sample("get", "/system/user/{id}"), "get_system_user_id");
        assert_eq!(
            sample("put", "/monitor/webHook/{id}/status"),
            "put_monitor_web_hook_id_status"
        );
        // 原本唯一：不得被改写
        assert_eq!(sample("post", "/login"), "login");
    }
}
