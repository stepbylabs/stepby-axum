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
/// ) -> Result<AjaxResult<crate::common::NoData>, AppError> {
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

/// 归一空值后的**表单体**提取器（b431）。
///
/// ## 为什么需要它
///
/// `Query<T>` 的空值问题已经由全局中间件 [`crate::middleware::query_normalize`] 解决，
/// 但 **POST + `application/x-www-form-urlencoded`** 的导出/清理入口走的是 `Form<T>`：
/// 真机实测 `POST /system/user/export` 带 `deptId=`（`Option<i64>` 收到 `""`）回
/// **422 请求参数解析失败**，带 `status=` 回 **200 但导出恒空**（`eq("")`）。
/// 同一条契约（"值为空 ⇒ 未提交"）在两种载体上必须同源，所以两者共用
/// [`crate::common::query_norm::normalize_query_pairs`]，本提取器只负责搬运字节。
///
/// ## 为什么不是"再写一遍解析"
///
/// 归一后**仍委托 `axum::Form`**：内容类型检查（415）、体积上限（413）、
/// 畸形编码（422）这些拒绝语义必须与仓内其它表单入口逐条一致，自己解析会造出
/// 第二套拒绝映射——正是 b408 在 JSON 侧刚修过的同类缺陷（同一失败原因两种结论）。
///
/// ## 不改变的部分
///
/// - 非 `x-www-form-urlencoded` 的请求体**逐字节原样**交给 `axum::Form`（由其决定 415）；
/// - 非法 UTF-8 的请求体**逐字节原样**交给 `axum::Form`（不得用 `from_utf8_lossy`
///   替换字节后送进去——那会把"畸形"变成"另一个合法串"）；
/// - 归一前后文本相同 ⇒ 直接复用原字节（零拷贝路径，导出体虽小但不必多一次分配）。
#[derive(Debug)]
pub struct LenientForm<T>(pub T);

impl<T, S> FromRequest<S> for LenientForm<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = AppError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let (parts, body) = req.into_parts();
        // 与全局 `DefaultBodyLimit` 同值：`to_bytes` 自己也必须带上限，
        // 否则 form 体在提取器里可以无界读入（全局 layer 只管 axum 的提取器）。
        let bytes = axum::body::to_bytes(body, crate::router::DEFAULT_BODY_LIMIT_BYTES)
            .await
            .map_err(|e| {
                // 体积超限必须仍是 413（b408 的教训：把"太大"折成"畸形"会让客户端与
                // 代理对"能否重试"给出相反判断）。判据取自错误链里的 `LengthLimitError`，
                // 与 axum 文档给出的标准检测方式一致；其余读取失败归 400。
                let source = std::error::Error::source(&e);
                let too_large = source
                    .as_ref()
                    .is_some_and(|s| s.is::<http_body_util::LengthLimitError>());
                let status = if too_large {
                    axum::http::StatusCode::PAYLOAD_TOO_LARGE
                } else {
                    axum::http::StatusCode::BAD_REQUEST
                };
                tracing::warn!(status = %status, error = %e, "表单体读取失败");
                rejection_to_app_error(status)
            })?;
        let rewritten = match std::str::from_utf8(&bytes) {
            Ok(text) => {
                let normalized = crate::common::query_norm::normalize_query_pairs(text);
                if normalized == text {
                    bytes
                } else {
                    axum::body::Bytes::from(normalized)
                }
            }
            Err(_) => bytes,
        };
        let rebuilt = Request::from_parts(parts, axum::body::Body::from(rewritten));
        let axum::Form(value) = axum::Form::<T>::from_request(rebuilt, state)
            .await
            .map_err(|e| {
                let status = e.status();
                tracing::warn!(status = %status, error = %e, "表单体解析失败");
                rejection_to_app_error(status)
            })?;
        Ok(LenientForm(value))
    }
}

/// 空体宽容表单提取器（b641）：空请求体/无 Content-Type 时返回 `T::default()`，
/// 非空时沿用 [`LenientForm`] 同一套空值归一与错误映射。
///
/// 用于「旧调用方无 body，新调用方可选传表单字段」的向后兼容端点（导入模板下载）。
#[derive(Debug)]
pub struct OptionalLenientForm<T>(pub T);

impl<T, S> FromRequest<S> for OptionalLenientForm<T>
where
    T: DeserializeOwned + Default,
    S: Send + Sync,
{
    type Rejection = AppError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let (parts, body) = req.into_parts();
        let bytes = axum::body::to_bytes(body, crate::router::DEFAULT_BODY_LIMIT_BYTES)
            .await
            .map_err(|e| {
                let source = std::error::Error::source(&e);
                let too_large = source
                    .as_ref()
                    .is_some_and(|s| s.is::<http_body_util::LengthLimitError>());
                let status = if too_large {
                    axum::http::StatusCode::PAYLOAD_TOO_LARGE
                } else {
                    axum::http::StatusCode::BAD_REQUEST
                };
                tracing::warn!(status = %status, error = %e, "表单体读取失败");
                rejection_to_app_error(status)
            })?;
        if bytes.is_empty() {
            return Ok(OptionalLenientForm(T::default()));
        }
        let rewritten = match std::str::from_utf8(&bytes) {
            Ok(text) => {
                let normalized = crate::common::query_norm::normalize_query_pairs(text);
                if normalized == text {
                    bytes
                } else {
                    axum::body::Bytes::from(normalized)
                }
            }
            Err(_) => bytes,
        };
        let rebuilt = Request::from_parts(parts, axum::body::Body::from(rewritten));
        let axum::Form(value) = axum::Form::<T>::from_request(rebuilt, state)
            .await
            .map_err(|e| {
                let status = e.status();
                tracing::warn!(status = %status, error = %e, "表单体解析失败");
                rejection_to_app_error(status)
            })?;
        Ok(OptionalLenientForm(value))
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
        // 消息包含字段展示名与失败原因（默认 locale zh-CN）：b482 起 `name` 映射为
        // 「名称」；`age` 不在共享字段展示名表中，保留原字段名。
        assert!(err.message.contains("名称"), "实际消息: {}", err.message);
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
            6,
            "六个拒绝出口都必须经同一映射：ValidatedJson 1 + ValidatedQuery 1 + \
             LenientForm 2（读体失败 / 表单解析失败）+ OptionalLenientForm 2（读体失败 / 表单解析失败）\
             ——每新增一个提取器就要在这里加一"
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

    /// b431 形状锁：**查询型表单体**的提取点必须走 `LenientForm`。
    ///
    /// 判据：`src/handler/*.rs` 生产码里每个"裸 `Form<`"提取点都必须落在白名单内；
    /// 白名单只允许 OAuth token 端点（理由见下）。同时钉 `LenientForm` 的接线数量下限，
    /// 防止"把 `Form<` 全删了"这种退化让判据恒绿。
    ///
    /// 为什么盯"提取点"而不是"某几个 handler"：b431 立案的两条真机缺陷
    /// （`deptId=` ⇒ 422、`status=` ⇒ 200 恒空）分别来自 `Option<i64>` 与 `Option<String>`，
    /// 任何新增的导出/清理入口都会继承——只有**默认必须走 LenientForm**才能止住新副本。
    #[test]
    fn query_form_points_must_go_through_lenient_form() {
        use crate::common::prod_scan;
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let dir = root.join("src/handler");
        let files = prod_scan::walk_rs(&dir);
        assert!(
            files.len() >= 50,
            "handler 采集面塌了（{} 个文件）",
            files.len()
        );

        // 白名单：文件 ⇒ (期望命中数, 理由)
        const ALLOW: &[(&str, usize, &str)] = &[(
            "sso_handler.rs",
            3,
            "OAuth2 token 端点：client_id/client_secret/code 的空值语义由 RFC 6749 与第三方\
             客户端决定，服务端改写凭据载体等于替协议做假设",
        )];

        let mut lenient = 0usize;
        let mut violations: Vec<(String, String)> = Vec::new();
        for file in &files {
            let name = file
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string();
            let raw = std::fs::read_to_string(file)
                .unwrap_or_else(|e| panic!("读取 {} 失败：{e}", file.display()));
            let lines = prod_scan::normalize(
                &raw,
                &prod_scan::Scan {
                    comments: prod_scan::Comments::DropBlocks,
                    ..Default::default()
                },
            );
            let mut hits = 0usize;
            for (i, line) in lines.iter().enumerate() {
                lenient += line.matches("LenientForm<").count();
                // 裸 Form：排除 LenientForm（`LenientForm<` 内含 `Form<`）
                let mut rest: &str = line;
                let mut bare = 0usize;
                while let Some(p) = rest.find("Form<") {
                    if !rest[..p].ends_with("Lenient") {
                        bare += 1;
                    }
                    rest = &rest[p + 5..];
                }
                if bare > 0 {
                    hits += bare;
                    violations.push((name.clone(), format!("{name}:{} {}", i + 1, line.trim())));
                }
            }
            if let Some((_, expected, _)) = ALLOW.iter().find(|(f, _, _)| *f == name) {
                assert_eq!(
                    hits, *expected,
                    "{name} 的白名单期望 {expected} 处裸 Form，实际 {hits} 处——白名单本身要跟着改"
                );
            }
        }
        let bad: Vec<&String> = violations
            .iter()
            .filter(|(f, _)| !ALLOW.iter().any(|(a, _, _)| a == f))
            .map(|(_, msg)| msg)
            .collect();
        assert!(
            bad.is_empty(),
            "查询型表单体必须用 LenientForm（空值参数等同未提交）：\n{}",
            bad.iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join("\n")
        );
        assert!(
            lenient >= 15,
            "LenientForm 接线只有 {lenient} 处（预期 ≥15：14 个导出/清理入口 + monitor_alert），\
             扫描器或改造被回退了"
        );
    }

    // ---------- b431：LenientForm 的行为判据 ----------

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct QueryDto {
        #[serde(default)]
        dept_id: Option<i64>,
        #[serde(default)]
        status: Option<String>,
        #[serde(default = "default_size")]
        page_size: u64,
    }
    fn default_size() -> u64 {
        10
    }

    /// 构造 form 请求。**必须是 POST**：`axum::Form` 走 `RawForm`，而 `RawForm` 在
    /// `GET` 分支里读的是 `uri.query()` 而非请求体（axum 0.8 `extract/raw_form.rs:39`）。
    /// 首版夹具没写方法 ⇒ 默认 GET ⇒ 体被完全忽略、断言"全默认值"却看着像通过——
    /// 正是"夹具与生产不同源"的典型假绿。
    fn form_request(body: &str) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri("/probe")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body.to_string()))
            .expect("构造请求失败")
    }

    /// 空值/空白值参数必须表现为"未提交"：`deptId=` 不再让 `Option<i64>` 解析失败，
    /// `status=` 不再变成 `Some("")`（后者会让仓储追加 `status = ''` ⇒ 恒空）。
    #[tokio::test]
    async fn lenient_form_treats_blank_values_as_absent() {
        for body in [
            "deptId=&status=&pageSize=",
            "deptId=%20&status=+&pageSize=%20",
        ] {
            let LenientForm(dto) = LenientForm::<QueryDto>::from_request(form_request(body), &())
                .await
                .unwrap_or_else(|e| panic!("{body} 应解析成功，实际拒绝: {e:?}"));
            assert_eq!(dto.dept_id, None, "{body}：空 deptId 必须等同未提交");
            assert_eq!(dto.status, None, "{body}：空白 status 必须等同未提交");
            assert_eq!(dto.page_size, 10, "{body}：空 pageSize 必须回退默认值");
        }
    }

    /// 非空值必须逐字节保留（归一不得吞掉真实筛选条件）。
    #[tokio::test]
    async fn lenient_form_keeps_real_values() {
        let LenientForm(dto) = LenientForm::<QueryDto>::from_request(
            form_request("deptId=103&status=0&pageSize=50"),
            &(),
        )
        .await
        .expect("合法表单应解析成功");
        assert_eq!(dto.dept_id, Some(103));
        assert_eq!(dto.status.as_deref(), Some("0"));
        assert_eq!(dto.page_size, 50);
    }

    /// 拒绝语义不得被归一化改写：缺内容类型仍是 **415**，与 `axum::Form` 同档。
    #[tokio::test]
    async fn lenient_form_preserves_unsupported_media_type() {
        let req = Request::builder()
            .method("POST")
            .uri("/probe")
            .body(Body::from("deptId=1".to_string()))
            .expect("构造请求失败");
        let err = LenientForm::<QueryDto>::from_request(req, &())
            .await
            .expect_err("缺 Content-Type 应拒绝");
        assert_eq!(err.code, 415, "缺内容类型必须仍是 415（不得折成 400）");
    }
}
