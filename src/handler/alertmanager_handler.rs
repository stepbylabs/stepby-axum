//! b662：Prometheus Alertmanager 入站 webhook handler。
//!
//! 公开端点（免平台 JWT）：关闭态先于鉴权返回 404；开启态校验独立 Bearer
//! （`common::bearer_auth` 与 SCIM 同一实现）、读取有界请求体并交给
//! `AlertmanagerService::process`。所有错误响应保持 `{code,msg}` 统一契约
//! （Alertmanager 只看状态码；4xx 不重试、5xx 重试）。

use std::sync::Arc;

use axum::Json;
use axum::body::to_bytes;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::json;

use crate::service::alertmanager_service::{
    AlertmanagerService, AlertmanagerWebhookError, AlertmanagerWebhookPayload,
    AlertmanagerWebhookResult,
};
use crate::state::AppState;

/// 单次入站 webhook 请求体硬上限（1 MiB）。超过直接 413，不解析、不落库。
pub const ALERTMANAGER_WEBHOOK_MAX_BODY_BYTES: usize = 1024 * 1024;

fn json_response(status: StatusCode, body: impl serde::Serialize) -> Response {
    (status, Json(body)).into_response()
}

fn error_response(status: StatusCode, msg: &str) -> Response {
    json_response(status, json!({ "code": status.as_u16(), "msg": msg }))
}

fn reject(state: &AppState, status: StatusCode, msg: &str) -> Response {
    state
        .observability
        .metrics
        .record_alertmanager_event("rejected");
    error_response(status, msg)
}

/// POST /public/alertmanager/webhook
#[utoipa::path(
    post,
    path = "/public/alertmanager/webhook",
    tag = "alertmanager",
    request_body = AlertmanagerWebhookPayload,
    responses(
        (status = 200, description = "告警已受理（含 sent/duplicates/ignored/queued 摘要）", body = AlertmanagerWebhookResult),
        (status = 400, description = "payload 不合规（Alertmanager 不重试）"),
        (status = 401, description = "Bearer 凭据无效"),
        (status = 404, description = "功能关闭（不暴露端点存在性）"),
        (status = 413, description = "请求体超过 1 MiB 上限"),
        (status = 503, description = "共享态存储或路由模板/渠道不可用（Alertmanager 重试）")
    )
)]
pub async fn webhook(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    request: Request,
) -> Response {
    if !state.config.alertmanager.enabled {
        // 关闭态在凭据校验前短路：不向未认证访问者暴露端点是否存在。
        return (StatusCode::NOT_FOUND, Json(json!({}))).into_response();
    }
    if !crate::common::bearer_auth::bearer_token_matches(
        &headers,
        &state.config.alertmanager.bearer_token,
    ) {
        return reject(
            &state,
            StatusCode::UNAUTHORIZED,
            "invalid alertmanager bearer token",
        );
    }
    if let Some(len) = headers
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
        && len > ALERTMANAGER_WEBHOOK_MAX_BODY_BYTES
    {
        return reject(&state, StatusCode::PAYLOAD_TOO_LARGE, "payload too large");
    }
    let body = match to_bytes(request.into_body(), ALERTMANAGER_WEBHOOK_MAX_BODY_BYTES).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return reject(&state, StatusCode::PAYLOAD_TOO_LARGE, "payload too large");
        }
    };
    let payload: AlertmanagerWebhookPayload = match serde_json::from_slice(&body) {
        Ok(payload) => payload,
        Err(_) => {
            return reject(
                &state,
                StatusCode::BAD_REQUEST,
                "invalid alertmanager webhook payload",
            );
        }
    };

    let service = AlertmanagerService::new(
        state.db.clone(),
        state.store.clone(),
        state.config.clone(),
        state.observability.metrics.clone(),
    )
    .with_ws_hub(state.ws_hub.clone());
    match service.process(payload).await {
        Ok(result) => json_response(StatusCode::OK, result),
        Err(AlertmanagerWebhookError::InvalidPayload(reason)) => {
            error_response(StatusCode::BAD_REQUEST, reason)
        }
        Err(AlertmanagerWebhookError::Misconfigured) => error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "alertmanager route unavailable",
        ),
        Err(AlertmanagerWebhookError::StorageUnavailable) => error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "alertmanager storage unavailable",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_body_limit_constant_matches_doc_contract() {
        assert_eq!(ALERTMANAGER_WEBHOOK_MAX_BODY_BYTES, 1024 * 1024);
    }
}
