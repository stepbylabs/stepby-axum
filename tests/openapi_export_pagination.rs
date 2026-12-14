//! b487：导出端点的 OpenAPI 契约必须与运行时一致。
//!
//! 导出族只把 `PageDomain` 用于排序，`LenientForm` 会忽略 `pageNum/pageSize`。
//! 这里直接调用对外服务的 `openapi_json()`（而不是内部 `ApiDoc::openapi()`），
//! 因而同时覆盖文档生成、参数裁剪、JSON 序列化与缓存路径。

use axum::body::to_bytes;
use axum::response::IntoResponse;
use serde_json::Value;
use std::collections::BTreeMap;

const METHODS: [&str; 8] = [
    "get", "put", "post", "delete", "options", "head", "patch", "trace",
];

async fn fetch_doc() -> Value {
    let response = stepby_axum::docs::openapi_json().await.into_response();
    assert_eq!(response.status(), 200, "OpenAPI 端点必须返回 200");
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("读取 OpenAPI 响应体失败");
    serde_json::from_slice(&body).expect("OpenAPI 必须是合法 JSON")
}

fn parameter_names(parameters: &Value) -> Vec<&str> {
    parameters
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|parameter| parameter.get("name").and_then(Value::as_str))
        .collect()
}

fn operation_parameter_names(item: &Value) -> Vec<&str> {
    let mut names = parameter_names(&item["parameters"]);
    for method in METHODS {
        if let Some(operation) = item.get(method) {
            names.extend(parameter_names(&operation["parameters"]));
        }
    }
    names
}

#[tokio::test]
async fn export_paths_do_not_advertise_pagination() {
    let doc = fetch_doc().await;
    let paths = doc["paths"].as_object().expect("OpenAPI 缺少 paths");
    let mut export_operations = 0usize;
    for (path, item) in paths {
        if !path.ends_with("/export") {
            continue;
        }
        for method in METHODS {
            if item.get(method).is_none() {
                continue;
            }
            export_operations += 1;
            let names = operation_parameter_names(item);
            assert!(
                !names
                    .iter()
                    .any(|name| *name == "pageNum" || *name == "pageSize"),
                "{path} 的 OpenAPI 仍暴露分页参数 {names:?}；\
                 导出运行时不会分页，文档不得让客户端误以为会"
            );
        }
    }
    assert!(
        export_operations >= 15,
        "采集面塌陷：只检查到 {export_operations} 个已文档化导出操作\
         （应覆盖全部已文档化 /export 路径）"
    );

    let list = paths
        .get("/system/user/list")
        .expect("列表端点必须仍在文档中");
    let list_names = operation_parameter_names(list);
    assert!(
        list_names.contains(&"pageNum") && list_names.contains(&"pageSize"),
        "裁剪误伤了列表端点：/system/user/list 仍必须保留分页参数，当前 {list_names:?}"
    );
}

#[tokio::test]
async fn operation_ids_are_unique_and_stable() {
    let doc = fetch_doc().await;
    let paths = doc["paths"].as_object().expect("OpenAPI 缺少 paths");
    let mut by_id: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut total = 0usize;

    for (path, item) in paths {
        for method in METHODS {
            let Some(operation) = item.get(method) else {
                continue;
            };
            total += 1;
            let operation_id = operation
                .get("operationId")
                .and_then(Value::as_str)
                .filter(|id| !id.is_empty())
                .unwrap_or_else(|| panic!("{method} {path} 缺少 operationId"));
            by_id
                .entry(operation_id.to_string())
                .or_default()
                .push(format!("{method} {path}"));
        }
    }

    assert!(total >= 300, "采集面塌陷：只检查到 {total} 个 OpenAPI 操作");
    let duplicates: Vec<_> = by_id
        .iter()
        .filter(|(_, operations)| operations.len() > 1)
        .collect();
    assert!(
        duplicates.is_empty(),
        "operationId 必须全局唯一，仍重复：{duplicates:?}"
    );

    assert_eq!(
        paths["/system/user/list"]["get"]["operationId"],
        "get_system_user_list"
    );
    assert_eq!(
        paths["/system/role"]["post"]["operationId"],
        "post_system_role"
    );
    assert_eq!(paths["/getInfo"]["get"]["operationId"], "get_get_info");
    assert_eq!(
        paths["/system/user/{id}"]["get"]["operationId"],
        "get_system_user_id"
    );
    assert_eq!(
        paths["/monitor/webHook/{id}"]["get"]["operationId"],
        "get_monitor_web_hook_id"
    );
    assert_eq!(
        paths["/login"]["post"]["operationId"], "login",
        "原本唯一的 operationId 必须保持不变，避免无谓破坏已生成的客户端"
    );
}
