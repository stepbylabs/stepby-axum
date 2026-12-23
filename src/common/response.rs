// stepby-axum/src/common/response.rs

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use ts_rs::TS;
use utoipa::ToSchema;

/// 普通接口响应（对齐前端 AjaxResult）
/// JSON: { "code": 200, "msg": "操作成功", "data": `<T>` }
///
/// 注：泛型类型不直接 export（ts-rs 12 不支持导出泛型 TS 文件），
/// 仅 derive TS 以便其他具体类型引用时能正确推导。
#[derive(Debug, Clone, Serialize, Deserialize, TS, ToSchema)]
pub struct AjaxResult<T> {
    pub code: i32,
    pub msg: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub data: Option<T>,
    /// 请求追踪 ID（G-13a：与响应头 `X-Request-Id` 同源同值，用户报障时直接贴给
    /// 运维 grep 结构化日志即可定位整条请求链路）。仅在错误响应出口填充；
    /// 成功响应缺省不输出（`skip_serializing_if`，老客户端不读不报错，兼容口径）。
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub trace_id: Option<String>,
}

impl<T> AjaxResult<T> {
    /// 成功响应（带数据）
    pub fn success(data: T) -> Self {
        Self {
            code: 200,
            msg: crate::tr!("msg.success.default"),
            data: Some(data),
            trace_id: None,
        }
    }

    /// 成功响应（显式消息 + 数据；用于需保持既有线上 msg 文案的接口）
    pub fn success_with_msg(msg: &str, data: T) -> Self {
        Self {
            code: 200,
            msg: msg.to_string(),
            data: Some(data),
            trace_id: None,
        }
    }

    /// 成功响应（仅消息）
    pub fn success_msg(msg: &str) -> Self {
        Self {
            code: 200,
            msg: msg.to_string(),
            data: None,
            trace_id: None,
        }
    }

    /// 错误响应
    pub fn error(code: i32, msg: &str) -> Self {
        Self {
            code,
            msg: msg.to_string(),
            data: None,
            trace_id: None,
        }
    }

    /// 链式附加请求追踪 ID（G-13a：错误出口 `AppError::into_response` 调用）
    pub fn with_trace_id(mut self, trace_id: String) -> Self {
        self.trace_id = Some(trace_id);
        self
    }
}

/// 无响应数据的占位类型：仅用于 OpenAPI 注解 `AjaxResult<NoData>`。
///
/// utoipa 的 `#[utoipa::path]` 无法解析单元类型 `()`（会 panic: Type::Tuple），
/// 因此所有仅返回消息、`data` 缺省的接口统一用该命名类型标注；运行时仍走
/// `AjaxResult::success_msg`（`data: None`，序列化时该字段省略，线上报文不变）。
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct NoData;

/// 清空类端点统一响应体：`{ "cleared": N }`（内存观测缓冲清空）。
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ClearedVo {
    pub cleared: usize,
}

/// 清理类端点统一响应体：`{ "affected": N }`（日志按时间范围/保留期清理）。
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AffectedVo {
    pub affected: u64,
}

/// 计数类端点统一响应体：`{ "count": N }`（WebHook 重试条数等）。
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct CountVo {
    pub count: usize,
}

/// 前端异常上报响应体：`{ "reported": N }`。
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ReportedVo {
    pub reported: u64,
}

/// 空对象 data：`{}`（删除类接口保持既有 wire 形态）。
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct EmptyVo {}

/// AjaxResult 直接实现 IntoResponse
/// handler 可直接返回 `Result<AjaxResult<T>, AppError>`，无需手动包 Json
/// HTTP 状态码统一 200，业务错误由 body.code 表达
impl<T: Serialize> IntoResponse for AjaxResult<T> {
    fn into_response(self) -> Response {
        (StatusCode::OK, Json(self)).into_response()
    }
}

/// **边界层拒绝**的统一错误体（C.8）：HTTP 状态与 `body.code` 恒等，msg 为本地化文本，
/// **在请求作用域内附带 `trace_id`**（与响应头 `X-Request-Id` 同源同值，b124 口径）。
///
/// 用在"请求还没进到业务层就被拒"的出口：408（超时层）、414/431（`middleware::uri_limit`）、
/// 404/405（路由兜底）、提取器拒绝（`middleware::extractor_contract`，b143）。
///
/// 为何**刻意不走** [`crate::common::http_status::map_status`]：`legacy` 档（默认档）的
/// 已知码表里没有 408/414/431，`map_status(414, Legacy)` 返回的是 **200**——那会把
/// "网关与监控能按真实状态码告警"这一维直接洗掉，而这些请求本就没产生业务码。
/// 边界层拒绝因此与档位约定解耦：两档都给真实 HTTP 状态。
/// 该取舍由 `uri_limit::tests::transport_rejection_status_is_convention_independent` 钉住。
pub fn status_error(status: StatusCode, msg: String) -> Response {
    let mut body = AjaxResult::<()>::error(status.as_u16() as i32, &msg);
    if let Some(trace_id) = crate::middleware::request_id::current_request_id() {
        body = body.with_trace_id(trace_id);
    }
    (status, Json(body)).into_response()
}

/// 传输层拒绝的统一错误体（C.8）—— [`status_error`] 的语义别名，保留既有调用点名字。
pub fn transport_error(status: StatusCode, msg: String) -> Response {
    status_error(status, msg)
}

/// 下拉树节点（对齐前端 TreeSelect 类型）
///
/// 用于菜单下拉树、部门下拉树等场景。字段挂在响应根对象上：
/// `{ id, label, disabled, children }`
///
/// `children` 是自引用递归字段，使用 `#[schema(no_recursion)]` 属性
/// 让 utoipa 生成 `$ref` 自引用，打破递归（utoipa 5.1.0+ 官方方案）。
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TreeSelectVo {
    pub id: i64,
    pub label: String,
    pub disabled: bool,
    #[schema(no_recursion)]
    pub children: Vec<TreeSelectVo>,
}

/// 分页接口响应（对齐前端 TableDataInfo）
/// JSON: { "code": 200, "msg": "查询成功", "total": 100, "rows": [...] }
///
/// 注：泛型类型不直接 export，仅 derive TS 以便具体类型引用时正确推导。
#[derive(Debug, Clone, Serialize, Deserialize, TS, ToSchema)]
pub struct TableDataInfo<T> {
    pub code: i32,
    pub msg: String,
    pub total: u64,
    pub rows: Vec<T>,
}

impl<T> TableDataInfo<T> {
    /// 构造分页响应
    pub fn new(total: u64, rows: Vec<T>) -> Self {
        Self {
            code: 200,
            msg: crate::tr!("msg.success.query"),
            total,
            rows,
        }
    }
}

/// TableDataInfo 直接实现 IntoResponse
impl<T: Serialize> IntoResponse for TableDataInfo<T> {
    fn into_response(self) -> Response {
        (StatusCode::OK, Json(self)).into_response()
    }
}
