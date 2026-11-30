//! 自定义请求提取器
//!
//! 当前提供：
//! - [`ValidatedJson`]：自动校验的 JSON 提取器（P1-24）
//!
//! T-01：校验框架由 validator 迁移为 garde，
//! 校验经 `common::i18n::validate` 按请求 locale 生成错误消息。
//!
//! ## b408：提取器拒绝必须保留 HTTP 状态语义
//!
//! 立案事实（真机取证）：同一份 11MB JSON 打 `/system/config`（`ValidatedJson`）回
//! **400 请求参数解析失败**，打 `/login`（裸 `Json`，经 `middleware::extractor_contract`
//! 改写）回 **413 请求体过大**。同一个失败原因在两条提取路径上给出两种结论：客户端
//! 无法区分"内容畸形"与"体积超限"，代理/SDK 对 400（可修正后重试）与 413（不要重试）
//! 的处理也不同；而 `ValidatedJson` 覆盖了绝大多数写接口，等于**主流路径一直是错的**。
//!
//! 根因是同一个判据写了两份实现（`ValidatedJson` 内一次、全局中间件一次），且前者把
//! 一切拒绝折叠成 400。现在 `rejection_message` / [`rejection_to_app_error`] 是唯一
//! 映射，中间件与两个提取器都调用它——新增拒绝档位只需改这一处。

use axum::Json;
use axum::extract::FromRequest;
use axum::extract::Request;
use axum::http::StatusCode;
use serde::de::DeserializeOwned;

use crate::common::AppError;
use crate::common::i18n;

/// 提取器拒绝的本地化文案（**单一事实源**：中间件与 `ValidatedJson`/`ValidatedQuery` 共用）。
///
/// 状态码决定语义档位：413 = 体积超限（提示压缩/拆分）、415 = 内容类型不支持、
/// 其余解析类拒绝统一"参数解析失败"。刻意不把提取器内部英文措辞（含字段路径与
/// 解析位置）交给客户端（C.8/C.9）。
pub fn rejection_message(status: StatusCode) -> String {
    match status {
        StatusCode::PAYLOAD_TOO_LARGE => crate::tr!("error.common.payload_too_large"),
        StatusCode::UNSUPPORTED_MEDIA_TYPE => crate::tr!("error.common.unsupported_media_type"),
        _ => crate::tr!("error.common.parse_failed"),
    }
}

/// 提取器拒绝 → `AppError`：**状态码原样保留**（413/415 不得被洗成 400）。
///
/// 形状锁 `extractor_rejections_keep_status_semantics` 钉住两个提取器与中间件都走本函数，
/// 且 `ValidatedJson` 里不再出现"无条件 bad_request"的旧形态。
pub fn rejection_to_app_error(status: StatusCode) -> AppError {
    AppError::new(i32::from(status.as_u16()), rejection_message(status))
}

/// 自动校验的 JSON 提取器（P1-24）
///
/// 在解析 JSON 后自动调用 garde 校验，校验失败返回 400。
/// 替代 handler 层 `Json(dto): Json<T>` + 手动校验的样板代码。
///
/// # 示例
/// ```ignore
/// pub async fn add(
///     State(state): State<Arc<AppState>>,
///     ValidatedJson(dto): ValidatedJson<NoticeAddDto>,
/// ) -> Result<AjaxResult<()>, AppError> {
///     // 无需手动调用 dto.validate()
///     state.notice_service.add_notice(dto, ...).await?;
///     Ok(AjaxResult::success_msg("新增成功"))
/// }
/// ```
#[derive(Debug)]
pub struct ValidatedJson<T>(pub T);

impl<T, S> FromRequest<S> for ValidatedJson<T>
where
    T: DeserializeOwned + garde::Validate<Context = ()>,
    S: Send + Sync,
{
    type Rejection = AppError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let Json(value) = Json::<T>::from_request(req, state).await.map_err(|e| {
            // P3 修复: JSON 解析错误可能包含字段路径/类型等内部细节，仅写日志。
            // b408：拒绝的 **HTTP 语义原样保留**（413 体积超限 / 415 内容类型不支持），
            // 不得再折叠成 400——那会让"太大"与"畸形"在客户端与代理层同形。
            let status = e.status();
            tracing::warn!(status = %status, error = %e, "JSON 请求体解析失败");
            rejection_to_app_error(status)
        })?;
        i18n::validate(&value).map_err(AppError::from)?;
        Ok(ValidatedJson(value))
    }
}

/// 自动校验的**查询串**提取器（批七十四 B2）
///
/// 与 [`ValidatedJson`] 同源同口径：反序列化后调用 garde，失败返回 400（错误消息按
/// 请求 locale 生成）。存在的理由是一个**形状缺陷**：`#[derive(Validate)]` + `#[garde(..)]`
/// 只是声明，只有提取器真的调用 `validate()` 才生效——本仓 `ValidatedJson` 早已接线，
/// 而 `Query<T>` 侧此前**一处都没有**，于是挂在查询 DTO 上的约束等于注释
/// （实测唯一命中点：`AssignAuthRoleDto.user_id` 的 `range(min = 1)`，`user_id=0/-5`
/// 会一路打到仓储层）。
///
/// 反向差集由 `handler::api_contract_guard::guarded_dtos_are_extracted_through_validated_extractors`
/// 钉住：凡带 `#[garde(..)]` 的 DTO，其提取点必须全部是 `ValidatedJson`/`ValidatedQuery`。
#[derive(Debug)]
pub struct ValidatedQuery<T>(pub T);

impl<T, S> FromRequest<S> for ValidatedQuery<T>
where
    T: DeserializeOwned + garde::Validate<Context = ()>,
    S: Send + Sync,
{
    type Rejection = AppError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let value = axum::extract::Query::<T>::from_request(req, state)
            .await
            .map_err(|e| {
                // 与 JSON 侧同口径：解析细节只进日志，对外统一文案（C.8/C.9）；
                // 状态码同样取自拒绝本身（查询串拒绝恒 400，但映射不在这里另写一份）
                let status = e.status();
                tracing::warn!(status = %status, error = %e, "查询串解析失败");
                rejection_to_app_error(status)
            })?;
        i18n::validate(&value.0).map_err(AppError::from)?;
        Ok(ValidatedQuery(value.0))
    }
}

#[cfg(test)]
mod tests {
    //! 覆盖意图：`ValidatedJson` 提取器三条路径——合法 JSON 且校验通过（Ok）、
    //! JSON 解析失败（400 parse_failed）、合法 JSON 但 garde 校验失败（400）。
    use super::*;
    use axum::body::Body;
    use axum::extract::FromRequest;
    use axum::http::{Request, header};
    use serde::Deserialize;

    #[derive(Debug, Deserialize, garde::Validate)]
    struct TestDto {
        #[garde(length(min = 2, max = 8))]
        name: String,
        #[garde(range(min = 1, max = 120))]
        age: i32,
    }

    fn json_request(body: &str) -> Request<Body> {
        Request::builder()
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .expect("构造请求失败")
    }

    #[tokio::test]
    async fn valid_json_and_validation_ok() {
        let req = json_request(r#"{"name":"Alice","age":30}"#);
        let ValidatedJson(dto) = ValidatedJson::<TestDto>::from_request(req, &())
            .await
            .expect("合法 JSON 且校验通过应成功");
        assert_eq!(dto.name, "Alice");
        assert_eq!(dto.age, 30);
    }

    #[tokio::test]
    async fn malformed_json_returns_bad_request() {
        // 非法 JSON（缺少闭合）→ 400 parse_failed，不泄漏解析细节
        let req = json_request(r#"{"name":"Alice","age":}"#);
        let err = ValidatedJson::<TestDto>::from_request(req, &())
            .await
            .expect_err("非法 JSON 应失败");
        assert_eq!(err.code, 400);
        assert_eq!(err.message, crate::tr!("error.common.parse_failed"));
    }

    #[tokio::test]
    async fn missing_content_type_is_rejected() {
        // 无 Content-Type → axum Json 拒绝（`MissingJsonContentType`）→ **415**
        // b408 修正：改造前这里断言 400，等于把"提取器折叠一切拒绝"的缺陷固化成契约；
        // 而裸 `Json` 经中间件对同一拒绝回 415（`error.common.unsupported_media_type`）。
        let req = Request::builder()
            .body(Body::from(r#"{"name":"Alice","age":30}"#))
            .expect("构造请求失败");
        let err = ValidatedJson::<TestDto>::from_request(req, &())
            .await
            .expect_err("缺少 Content-Type 应失败");
        assert_eq!(err.code, 415);
        assert_eq!(
            err.message,
            crate::tr!("error.common.unsupported_media_type"),
            "415 必须给内容类型文案（不得复用'参数解析失败'）"
        );
    }

    #[tokio::test]
    async fn validation_failure_returns_400() {
        // 结构合法但校验不过（name 过短、age 超界）→ 400
        let req = json_request(r#"{"name":"A","age":200}"#);
        let err = ValidatedJson::<TestDto>::from_request(req, &())
            .await
            .expect_err("校验失败应返回错误");
        assert_eq!(err.code, 400);
        // 消息包含字段路径与失败原因（默认 locale zh-CN）
        assert!(err.message.contains("name"), "实际消息: {}", err.message);
        assert!(err.message.contains("age"), "实际消息: {}", err.message);
    }

    // ---------- ValidatedQuery（b74 B2）：与 JSON 侧三条路径同判据 ----------

    fn query_request(qs: &str) -> Request<Body> {
        Request::builder()
            .method("GET")
            .uri(format!("/x?{qs}"))
            .body(Body::empty())
            .expect("构造请求失败")
    }

    #[tokio::test]
    async fn valid_query_passes_validation() {
        let ValidatedQuery(dto) =
            ValidatedQuery::<TestDto>::from_request(query_request("name=Alice&age=30"), &())
                .await
                .expect("合法查询串且校验通过应成功");
        assert_eq!(dto.name, "Alice");
        assert_eq!(dto.age, 30);
    }

    #[tokio::test]
    async fn query_validation_failure_returns_400() {
        // 对照组的反面：age 越界必须被拒（若这里放行，说明查询侧仍是"声明即校验"的假象）
        let err = ValidatedQuery::<TestDto>::from_request(query_request("name=Alice&age=999"), &())
            .await
            .expect_err("越界查询参数应被校验拒绝");
        assert_eq!(err.code, 400);
        assert!(err.message.contains("age"), "实际消息: {}", err.message);
    }

    #[tokio::test]
    async fn query_type_error_returns_400_without_leaking_parser_detail() {
        // age 传非数字 → serde 失败 → 统一文案，且不得把 serde 细节（字段类型/路径）带进响应
        let err = ValidatedQuery::<TestDto>::from_request(query_request("name=Alice&age=abc"), &())
            .await
            .expect_err("类型不符应失败");
        assert_eq!(err.code, 400);
        assert_eq!(err.message, crate::tr!("error.common.parse_failed"));
    }

    #[tokio::test]
    async fn missing_query_field_is_rejected() {
        // 缺 required 字段 → serde 失败（不是"静默用默认值"）
        let err = ValidatedQuery::<TestDto>::from_request(query_request("name=Alice"), &())
            .await
            .expect_err("缺字段应失败");
        assert_eq!(err.code, 400);
    }

    // ---------- b408：拒绝的 HTTP 状态语义 ----------

    /// 映射本体：413/415 必须保留，其余解析类拒绝才是 400。
    ///
    /// 可证伪性：改造前两个提取器一律 `AppError::bad_request(...)`，
    /// 无论传入什么拒绝都只有 400——本用例对 413/415 的断言在旧实现下不可能通过。
    #[test]
    fn rejection_mapping_preserves_status_code() {
        let too_large = rejection_to_app_error(StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(too_large.code, 413, "体积超限必须保留 413（不得洗成 400）");
        assert_eq!(
            too_large.message,
            crate::tr!("error.common.payload_too_large"),
            "413 必须是体积超限文案，而不是笼统的解析失败"
        );

        let media = rejection_to_app_error(StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_eq!(media.code, 415);
        assert_eq!(
            media.message,
            crate::tr!("error.common.unsupported_media_type")
        );

        for parse_status in [StatusCode::BAD_REQUEST, StatusCode::UNPROCESSABLE_ENTITY] {
            let e = rejection_to_app_error(parse_status);
            assert_eq!(e.code, i32::from(parse_status.as_u16()));
            assert_eq!(e.message, crate::tr!("error.common.parse_failed"));
        }
    }

    /// 形状锁：两个提取器与全局中间件必须共用同一映射（禁再写第二份 match）。
    ///
    /// 为什么需要：本轮的缺陷就是"同一判据两份实现"——提取器把一切折叠成 400，中间件
    /// 按状态码分档，于是同一份超大请求在两条路径上得到两种结论。只修行为不锁形状，
    /// 下一个人"顺手"在提取器里再写一个 match 就复发。
    #[test]
    fn extractor_rejections_keep_status_semantics() {
        use crate::common::prod_scan;
        let extract = prod_scan::squeezed_prod_view("src/common/extract.rs");
        assert_eq!(
            extract.matches("rejection_to_app_error(status)").count(),
            2,
            "ValidatedJson 与 ValidatedQuery 都必须经同一映射（各 1 处）"
        );
        assert!(
            !extract.contains(r#"AppError::bad_request(&crate::tr!("error.common.parse_failed"))"#),
            "提取器不得再无条件折叠成 400（这就是被修掉的缺陷形态）"
        );

        let mw = prod_scan::squeezed_prod_view("src/middleware/extractor_contract.rs");
        assert_eq!(
            mw.matches("crate::common::extract::rejection_message(status)")
                .count(),
            1,
            "中间件必须调用共享映射，而不是自己再写一份状态码分档"
        );
        assert!(
            !mw.contains(r#"StatusCode::PAYLOAD_TOO_LARGE => crate::tr!"#),
            "中间件里不得出现第二份 413 文案映射（单一事实源在 common::extract）"
        );
    }
}
