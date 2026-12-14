//! b487：导出端点的 OpenAPI 契约必须与运行时一致。
//!
//! 导出族只把 `PageDomain` 用于排序，`LenientForm` 会忽略 `pageNum/pageSize`。
//! 这里直接调用对外服务的 `openapi_json()`（而不是内部 `ApiDoc::openapi()`），
//! 因而同时覆盖文档生成、参数裁剪、JSON 序列化与缓存路径。

use axum::body::to_bytes;
use axum::response::IntoResponse;
use serde_json::Value;

const METHODS: [&str; 8] = [
    "get", "put", "post", "delete", "options", "head", "patch", "trace",
];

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
    let response = stepby_axum::docs::openapi_json().await.into_response();
    assert_eq!(response.status(), 200, "OpenAPI 端点必须返回 200");
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("读取 OpenAPI 响应体失败");
    let doc: Value = serde_json::from_slice(&body).expect("OpenAPI 必须是合法 JSON");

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
