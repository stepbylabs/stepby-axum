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

fn is_pagination_field(name: &str) -> bool {
    matches!(name, "pageNum" | "pageSize" | "page_num" | "page_size")
}

/// 请求体（可能有多条 content-type）的 schema 属性名。
///
/// 内联 schema 直接把 `properties` 摊在 media type 下；`$ref`（如 flow 导出的
/// 专用 `FlowExportDto`）则到 `components.schemas` 里解析——只查内联会让 `$ref`
/// 请求体在“无分页字段”的断言里恒真（判据看不见它要审的对象）。
fn request_body_property_names(doc: &Value, operation: &Value) -> Vec<String> {
    let mut names = Vec::new();
    let Some(content) = operation
        .get("requestBody")
        .and_then(|body| body.get("content"))
        .and_then(Value::as_object)
    else {
        return names;
    };
    for media in content.values() {
        let Some(schema) = media.get("schema") else {
            continue;
        };
        if let Some(properties) = schema.get("properties").and_then(Value::as_object) {
            names.extend(properties.keys().cloned());
        } else if let Some(reference) = schema.get("$ref").and_then(Value::as_str) {
            let name = reference.rsplit('/').next().unwrap_or_default();
            if let Some(properties) = doc
                .pointer(&format!("/components/schemas/{name}/properties"))
                .and_then(Value::as_object)
            {
                names.extend(properties.keys().cloned());
            }
        }
    }
    names
}

/// 不是 LenientForm 列表导出的 POST `/export`：脚本导出只从查询串读 `format`，
/// 前端固定以 `?format=...` 调用（`src/api/tool/recording.ts`），OpenAPI 已正确声明
/// query 参数。判据不能要求它虚构表单请求体（b670 全量集成测试首次暴露）。
const QUERY_DRIVEN_EXPORTS: &[(&str, &str)] = &[(
    "/tool/recording/{recordingId}/export",
    "脚本导出：Query<ExportQuery>.format，无列表过滤器/分页，前端走 ?format=",
)];

#[tokio::test]
async fn post_export_operations_document_form_body_instead_of_query_filters() {
    let doc = fetch_doc().await;
    let paths = doc["paths"].as_object().expect("OpenAPI 缺少 paths");
    let mut post_exports = 0usize;
    let mut query_driven_seen = 0usize;

    for (path, item) in paths {
        if !path.ends_with("/export") {
            continue;
        }
        let Some(operation) = item.get("post") else {
            continue;
        };
        if let Some((_, reason)) = QUERY_DRIVEN_EXPORTS.iter().find(|(p, _)| p == path) {
            let names = parameter_names(&operation["parameters"]);
            assert!(
                names.contains(&"format"),
                "{path} 是查询串驱动的脚本导出（{reason}），必须声明 format query 参数，实际 {names:?}"
            );
            assert!(
                !names.iter().any(|n| is_pagination_field(n)),
                "{path} 不得暴露分页 query 字段：{names:?}"
            );
            query_driven_seen += 1;
            continue;
        }
        post_exports += 1;

        let content = operation
            .get("requestBody")
            .and_then(|body| body.get("content"))
            .and_then(Value::as_object)
            .unwrap_or_else(|| {
                panic!("{path} 未声明请求体：运行时用 LenientForm 读表单体，Swagger 无法调用")
            });
        assert!(
            content.contains_key("application/x-www-form-urlencoded"),
            "{path} 的请求体必须声明表单 content-type，实际 media types: {:?}",
            content.keys().collect::<Vec<_>>()
        );

        let body_fields = request_body_property_names(&doc, operation);
        assert!(
            !body_fields.iter().any(|name| is_pagination_field(name)),
            "{path} 的表单体仍暴露分页字段 {body_fields:?}；导出不消费它们"
        );
    }

    assert!(
        post_exports >= 14,
        "采集面塌陷：只检查到 {post_exports} 个已文档化表单 POST 导出（应覆盖全部表单导出）"
    );
    assert_eq!(
        query_driven_seen,
        QUERY_DRIVEN_EXPORTS.len(),
        "查询串驱动导出的例外表有腐化条目（对应 doc 路径不存在或不是 POST）"
    );

    // 具体样例：过滤器必须在 body 里，而不是继续伪装成 query 参数。
    let user_export = paths
        .get("/system/user/export")
        .and_then(|item| item.get("post"))
        .expect("/system/user/export 必须仍在文档中");
    let body_fields = request_body_property_names(&doc, user_export);
    assert!(
        body_fields.iter().any(|name| name == "userName"),
        "用户导出必须把 userName 等过滤器写进表单体，实际字段 {body_fields:?}"
    );
    let query_names = parameter_names(&user_export["parameters"]);
    assert!(
        !query_names.contains(&"userName"),
        "用户导出的过滤器不得再声明成 query 参数（运行时只读表单体），当前 {query_names:?}"
    );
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
