// stepby-axum/src/router/mod.rs
//
// ==================== 零前端调用端点保留清单（b71 契约审计） ====================
//
// b71 前后端契约审计（全部已注册路由 × 前端 `src/api/**` + `src/views/**` +
// `src/plugins/**` 调用面比对）确认以下端点当前**没有前端调用方**。
// 经评估**全部保留**，理由分三类；每条在本清单与**各自注册处注释**双向登记
// （注册处注释以 `b71 契约审计` 起头，可 grep 对账）。
//
// 判据口径（首轮清单曾把 4 条写错，本版按实测订正）：
// - **按"路径 + 方法"判定**，不按路径判定——`/system/backup/{id}` 这类 REST 路径
//   的 GET 详情无调用方，但同路径的 DELETE/PUT **在前端在用**，写成"无前端调用"是错的；
// - 端点必须**确实注册**——首轮误列的 `GET /system/user`（空路径只注册 POST/PUT）与
//   `/system/post/optionselect`（不存在，与 `dict/type/optionselect` 混淆）已删除；
// - 必须有**真实调用方**就不进清单——`GET /tool/gen/batchGenCode`
//   （`api/tool/gen.ts:131` → `views/tool/gen/index.vue:331` 批量下载 ZIP）与
//   `GET /common/download/resource`（`plugins/download.ts:51`）已删除。
//
// ① REST 完整性 + 测试级消费方（删除需重写集成/e2e 测试并削弱权限边界覆盖，
//    且本系统带 ak_sign 开放 API 面，外部消费者可能存在）：
//   - GET  /system/backup/{backupId}        （同路径 DELETE 前端在用；详情面留 API）
//   - GET  /system/audit-change/{id}        （变更留痕详情；前端只有 list/export）
//   - GET  /system/task/{taskId}            （同路径 DELETE 前端在用）
//   - GET  /tool/report-board/{boardId}     （同路径 PUT/DELETE 前端在用）
//   - GET  /monitor/frontendError/{id}      （同路径 DELETE 前端在用）
//   - GET  /monitor/webHook/log/{logId}     （同路径 DELETE/retry 前端在用）
// ② RuoYi 模板兼容（保留开放 API 兼容面）：
//   - GET  /system/dept/treeselect          （前端用 /system/dept/list 自行组树；
//                                            menu/dict 侧的 treeselect/optionselect 前端在用，不在此列）
// ③ 后端编排能力预留（管理/运维脚本可用，UI 暂无入口）：
//   - POST /system/msg/send                     （直接发送，UI 走模板发送面）
//   - POST /system/msg/log/retryPending/{batch} （待重试批次批量重试；调度器每轮
//                                                已自动执行同一 service.retry_pending，
//                                                UI 无"批次"概念可选）
//   - POST /system/uploadConfig/switchBackend   （存储后端切换编排）
//
// 批七十六出清单（三条从 ③ 转为前端在用，注册处注释同步改写）：
//   - POST /system/flow/task/{taskId}/countersign-del
//                                               （审批页会签节点行「减签」按钮，
//                                                 api/flow.ts countersignDelFlowTask）
//   - POST /report/dataset/{datasetId}/sql      （数据集编辑对话框明文回填，
//                                                 api/report.ts getDatasetSql）
//   - POST /system/msg/log/markPending/{logIds} （发送记录页多选工具条「标记待重试」，
//                                                 api/system/msg.ts markPendingSendLog；
//                                                 同批修掉"无条件置 2"的重复投递缺陷）
//
// 处置纪律：后续批次若删除上述任一端点，必须同步清理 handler/service/docs.rs/
// 集成测试/e2e 断言全链（参照 b70 死代码清理三层标准），并回写本清单与注册处注释。

pub mod ai_router;
pub mod alertmanager_router;
pub mod auth_router;
pub mod common_router;
pub mod data_rule_router;
pub mod download_share_router;
pub mod file_router;
pub mod flow_definition_router;
pub mod flow_router;
pub mod ip_location_router;
pub mod monitor_alert_router;
pub mod monitor_cache_router;
pub mod monitor_log_router;
pub mod monitor_mq_router;
pub mod monitor_observability_router;
pub mod monitor_online_router;
pub mod monitor_server_router;
pub mod op_recording_router;
pub mod public;
pub mod recording_command_router;
pub mod recycle_router;
pub mod report_dataset_router;
pub mod scim_router;
pub mod sso_router;
pub mod sys_backup_router;
pub mod sys_config_router;
pub mod sys_dept_router;
pub mod sys_dict_router;
pub mod sys_frontend_error_router;
pub mod sys_http_debug_router;
pub mod sys_job_router;
pub mod sys_logininfor_router;
pub mod sys_menu_router;
pub mod sys_msg_router;
pub mod sys_notice_router;
pub mod sys_oauth_router;
pub mod sys_oper_log_router;
pub mod sys_pat_router;
pub mod sys_post_router;
pub mod sys_rate_limit_router;
pub mod sys_report_board_router;
pub mod sys_report_router;
pub mod sys_role_field_perm_router;
pub mod sys_role_router;
pub mod sys_scim_group_router;
pub mod sys_task_router;
pub mod sys_tenant_domain_router;
pub mod sys_tenant_nav_router;
pub mod sys_tenant_router;
pub mod sys_user_pref_router;
pub mod sys_user_router;
pub mod sys_web_hook_router;
pub mod tool_gen_router;
pub mod totp_router;
pub mod webauthn_router;

use crate::config::settings::ServerConfig;
use crate::docs;
use crate::embedded_assets;
use crate::middleware::auth_middleware;
use crate::middleware::export_gate_middleware;
use crate::middleware::idempotency_middleware;
use crate::middleware::locale_middleware;
use crate::middleware::op_recording::op_recording_middleware;
use crate::middleware::oper_log_middleware;
use crate::middleware::permission_middleware;
use crate::middleware::pwd_gate_middleware;
use crate::middleware::rate_limit_middleware;
use crate::middleware::request_id_middleware;
use crate::middleware::response_cache::response_cache_middleware;
use crate::middleware::security_headers;
use crate::middleware::spa_fallback_middleware;
use crate::middleware::tenant_host_middleware;
use crate::observability::monitoring_middleware;
use crate::state::AppState;
use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::{HeaderName, HeaderValue, Method};
use axum::middleware::{from_fn, from_fn_with_state};
use axum::routing::get;
use std::sync::Arc;
use tower_http::compression::CompressionLayer;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::trace::TraceLayer;

/// 全局默认请求体大小上限（10MB，对齐 oper_log 中间件 BODY_READ_LIMIT）
pub(crate) const DEFAULT_BODY_LIMIT_BYTES: usize = 10 * 1024 * 1024;

/// 构建完整应用路由
///
/// 路由结构：
/// - public_routes：免鉴权（/health、/captchaImage、/login）
/// - protected：需 auth_middleware + permission_middleware（/logout、/getInfo、/getRouters、/system/*）
/// - 上传文件预览：`GET /uploads/{tid}/{kind}/{filename}`（受鉴权，替代此前的无鉴权静态直出）
/// - 全局中间件（由外到内执行顺序，与下方 app.layer 链一致）：
///   security_headers → locale → request_id → monitoring → Timeout → Trace → Cors
///   → DefaultBodyLimit → Compression → CatchPanic（最内层），其后进入 api 路由的
///   tenant_host →
///   （protected 的 spa_fallback → auth → rate_limit → idempotency → permission → oper_log → response_cache）
pub fn build_app(state: Arc<AppState>) -> Router {
    build_app_with_embedded_mode(state, embedded_assets::is_embedded_mode())
}

/// b393：handler/service panic 的统一响应出口——`CatchPanicLayer::custom` 的回调。
///
/// 为什么提成具名函数而不是内联闭包：这条 500 的**形状**（状态码、body 契约、
/// i18n 键）是可测判据；闭包内联在 layer 链上时测试只能靠文本形状锁，函数化后
/// 行为测试直接调用同一份实现（layer 与测试共享，不存在"锁住 A、跑的是 B"）。
///
/// 契约细节：
/// - 状态码固定 500（panic 是程序性错误，客户端无从区分"哪种 panic"，不给细分）；
/// - body 走 [`crate::common::response::transport_error`]——与提取器拒绝/超时同源
///   的 JSON 错误契约（code == HTTP 状态、带 trace_id——catch_unwind 边界内
///   request_id 的 task-local 仍存活），回程穿过外层 security_headers/monitoring，
///   于是 panic 计入 5xx 指标且响应带安全头（改造前两者全无）；
/// - msg 复用 `error.common.internal`（panic 与 AppError::internal 对调用方是同一
///   语义：服务端内部错误，联系管理员并给 trace_id）；locale 在 unwind 后仍可读
///   （catch_unwind 边界内 task 未销毁，`current_locale` 另有 zh-CN 兜底）。
pub(crate) fn b393_panic_to_response(
    _panic_payload: Box<dyn std::any::Any + Send>,
) -> axum::response::Response {
    crate::common::response::transport_error(
        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        crate::tr!("error.common.internal"),
    )
}

/// 与 [`build_app`] **同一实现**，仅把"是否嵌入前端"作为显式输入。
///
/// 为什么要有这个入口：`is_embedded_mode()` 在 debug 构建下恒为 false，
/// 而集成测试就运行在 debug 下 ⇒ 嵌入模式的两条兜底分支（`spa_or_api_not_found` /
/// `spa_or_method_not_allowed`）在判据里**永远走不到**。让测试显式传入模式，
/// 测到的仍是同一份 `build_app` 代码（不是复制品），只是档位不同。
pub(crate) fn build_app_with_embedded_mode(state: Arc<AppState>, embedded_mode: bool) -> Router {
    // 进程启动打点（b72）：路由装配 = 进程启动路径（main 与集成测试 TestContext 都经过这里），
    // `/metrics` 的 stepby_uptime_seconds 由此起算；旧实现等到首次抓取才计时 ⇒ 首抓恒 0。
    crate::handler::health::mark_process_start();

    // 受鉴权保护的业务路由
    let protected = Router::new()
        .merge(auth_router::protected_auth_routes())
        .merge(sys_user_router::user_routes())
        .merge(sys_scim_group_router::scim_group_routes())
        .merge(sys_user_pref_router::user_pref_routes())
        .merge(sys_pat_router::pat_routes())
        .merge(sys_role_router::role_routes())
        .merge(flow_definition_router::flow_definition_routes())
        .merge(sys_role_field_perm_router::role_field_perm_routes())
        .merge(sys_menu_router::menu_routes())
        .merge(sys_msg_router::msg_routes())
        .merge(sys_oauth_router::oauth_routes())
        .merge(sso_router::sso_routes())
        .merge(sys_notice_router::notice_routes())
        .merge(sys_report_router::report_routes())
        .merge(sys_report_board_router::report_board_routes())
        // G-01 M1：报表数据集与大屏（dataset CRUD/试跑 + dashboard 存取）
        .merge(report_dataset_router::report_routes())
        .merge(sys_web_hook_router::web_hook_routes())
        .merge(sys_dept_router::dept_routes())
        .merge(sys_tenant_router::tenant_routes())
        .merge(sys_tenant_domain_router::tenant_domain_routes())
        .merge(sys_tenant_nav_router::tenant_nav_routes())
        .merge(sys_job_router::job_routes())
        .merge(sys_dict_router::dict_routes())
        .merge(sys_http_debug_router::http_debug_routes())
        .merge(sys_config_router::config_routes())
        .merge(ai_router::ai_routes())
        .merge(sys_post_router::post_routes())
        .merge(recycle_router::recycle_routes())
        .merge(data_rule_router::data_rule_routes())
        .merge(sys_rate_limit_router::rate_limit_routes())
        .merge(sys_oper_log_router::oper_log_routes())
        .merge(sys_frontend_error_router::frontend_error_routes())
        .merge(sys_logininfor_router::logininfor_routes())
        .merge(monitor_online_router::online_routes())
        .merge(monitor_cache_router::cache_routes())
        .merge(monitor_server_router::server_routes())
        .merge(monitor_log_router::log_routes())
        .merge(monitor_observability_router::observability_routes())
        .merge(monitor_alert_router::monitor_alert_routes())
        .merge(monitor_mq_router::monitor_mq_routes())
        .merge(crate::audit::router::audit_change_routes())
        .merge(sys_backup_router::backup_routes())
        .merge(ip_location_router::ip_location_routes())
        .merge(sys_task_router::task_routes())
        .merge(op_recording_router::op_recording_routes())
        .merge(recording_command_router::recording_command_routes())
        .merge(flow_router::flow_routes())
        .merge(tool_gen_router::gen_routes())
        .merge(common_router::common_routes())
        .merge(totp_router::totp_routes())
        .merge(webauthn_router::webauthn_routes())
        .merge(file_router::file_routes())
        // oper_log_middleware 记录写操作日志（POST/PUT/DELETE），最内层
        // response_cache_middleware（P3-6）：对白名单「幂等只读 GET」做进程内 TTL 缓存。
        // §5.34 挂载位置调整：cache 必须在 permission **内层**（route_layer 先挂载）——
        //   此前 cache 在 permission 外层，缓存命中直接返回、RBAC 从未执行（旁路：
        //   无 system:dict:query 权限的用户也能经缓存拿到 optionselect）。
        //   调整后执行序：auth → rate_limit → idempotency → permission → oper_log → cache
        //   ⇒ RBAC 恒在缓存之前执行，命中必先过权限闸门。
        // 安全理由：白名单仅含纯静态元数据接口（字典类型下拉 optionselect），缓存内容
        //   对不同登录用户完全一致，归属无用户差异，不泄露个人信息；
        //   首个请求仍走 auth+permission 校验与真实 DB 查询，续访问命中缓存直接返回。
        // b91 N-90-1：导出族前置背压。route_layer 的**第一条**是最内层 ⇒ 它在
        // auth → rate_limit → idempotency → pwd_gate → permission → oper_log → cache
        // 全部通过之后、handler 之前执行；闸已满时 429 在 DB 全量读之前返回。
        // 真正的 `export:excel` 许可仍由 `common::excel` 构造点获取并覆盖 xlsx 构建段
        // （本层刻意不持有许可，理由见 middleware/export_gate.rs 模块文档）。
        // b147 操作录制采集：`route_layer` 的**第一条**是最内层 ⇒ 它在 auth →
        // rate_limit → idempotency → pwd_gate → permission → oper_log → cache 全部通过
        // 之后、handler 之前执行。放在这里而不是更外层，是因为它需要 `Claims`（租户/用户）
        // 与已完成的权限判定；自己再验一次令牌/权限就会与中间件形成两把尺。
        // b631 链路追踪：route_layer 第一条最内层 ⇒ handler_stage 仅包裹真实 handler，
        // 生成 `handler` span；其余中间件阶段 span 由各自 RAII guard 记录。
        .route_layer(from_fn(
            crate::observability::trace::handler_stage_middleware,
        ))
        .route_layer(from_fn_with_state(state.clone(), op_recording_middleware))
        .route_layer(from_fn(export_gate_middleware))
        .route_layer(from_fn_with_state(
            // b304c：改用 AppState 里的同一实例——字典类型写路径与备份恢复收尾
            // 要调 invalidate_all，独立实例（default）会让失效打在没人读的缓存上
            state.response_cache.clone(),
            response_cache_middleware,
        ))
        .route_layer(from_fn_with_state(state.clone(), oper_log_middleware))
        // permission_middleware 使用 route_layer（路由匹配后执行，可访问 MatchedPath）
        .route_layer(from_fn_with_state(state.clone(), permission_middleware))
        // 批八十四 项 A：强改密服务端闸门。
        // 层序（外→内）：auth → rate_limit → idempotency → **pwd_gate** → permission → oper_log → cache。
        // 刻意排在 permission **之前**（即更外层）：处于"必须改密"状态的用户访问业务接口时，
        // 应当拿到 403「请先修改口令」这条**有恢复指引**的文案，而不是被 RBAC 报成
        // 「无权限」——后者会把人支使去找管理员开权限，实际缺的是改一次密码。
        // 白名单复用 permission::is_login_only_path（同一张表），闸门关闭时零库查询。
        .route_layer(from_fn_with_state(state.clone(), pwd_gate_middleware))
        // idempotency_middleware 幂等性校验（R5-IDEMP-33）：基于 Idempotency-Key 头去重
        // 执行顺序：auth → rate_limit → idempotency → permission → oper_log → cache
        // 仅对 POST/PUT/DELETE 生效，缺失 Idempotency-Key 头时放行（可选特性）
        .route_layer(from_fn_with_state(state.clone(), idempotency_middleware))
        // rate_limit_middleware 限流（P1-34）：per-IP 令牌桶，覆盖所有受保护业务接口
        .route_layer(from_fn_with_state(state.clone(), rate_limit_middleware))
        // auth_middleware 使用 route_layer（仅当 path+method 完全匹配时执行）
        // 重要：若改用 .layer()，路径匹配但 method 不匹配时（如 GET /system/rateLimit），
        // 鉴权会先返回 401，导致 SPA fallback 无法触发，前端页面加载失败。
        // 使用 route_layer 确保 405/404 由路由层处理，未匹配的请求进入 SPA fallback。
        .route_layer(from_fn_with_state(state.clone(), auth_middleware))
        // spa_fallback_middleware：浏览器导航请求（Sec-Fetch-Mode: navigate）且无 token 时
        // 直接返回 SPA HTML，解决 /monitor/cache、/monitor/server 等路径与 API 完全重叠导致的
        // 浏览器访问返回 401 JSON 问题。
        // 关键：必须最后添加（最先执行/最外层），在 auth_middleware 之前拦截浏览器导航请求。
        // axum 0.8 layer 执行顺序：后添加的先执行（最外层）。
        // 安全性：仅返回 SPA HTML，不返回 API 数据；Sec-Fetch-Mode 浏览器自动设置无法伪造。
        .layer(axum::middleware::from_fn(spa_fallback_middleware));

    // B3：权限 fail-closed 模式告警
    // 开启 permission_deny_by_default 后，受保护路由中未登记权限映射且不在仅登录白名单的
    // 接口将返回 403。启动时明确告警，提醒运维确认 LOGIN_ONLY 白名单（permission.rs）完整，
    // 否则合法仅登录接口（下拉树、个人资料、标记已读等）会被误拦截。
    if state.config.permission_deny_by_default {
        tracing::warn!(
            "权限 fail-closed 模式已启用（permission_deny_by_default=true）：未登记权限映射且不在仅登录白名单的受保护路由将返回 403。请确认 middleware/permission.rs 的 is_login_only_path 白名单完整，否则合法仅登录接口会被拦截。"
        );
    }

    // b321 深审 #3：host→tid 一致性闸门（tenant_host + auth 的 host_mismatch 校验）
    // 依赖可信反代来源注入/透传 host 头。trusted_proxies 为空 ⇒ 来源恒不可信 ⇒
    // HostTenant 恒 None ⇒ 该闸门**常关**（数据隔离仍由 JWT tid 兜底，但域名一致性
    // 约束整体失效）。多租户域名部署漏配这条会静默退化，启动期点名。
    if state.config.tenant.management && state.config.server.trusted_proxies.is_empty() {
        tracing::warn!(
            "host→租户 一致性闸门处于关闭状态：[server].trusted_proxies 为空（来源不可信 ⇒ 不解析 host/租户码）。仅本机直连/单域名部署可忽略；多租户域名绑定部署必须配置可信反代网段，否则 tenant:host 与 X-Tenant-Code 解析不会发生。"
        );
    }

    // CORS 配置（从配置文件读取 Origin 白名单）
    let cors = build_cors_layer(&state.config.server);

    // 前端静态资源服务模式（场景2：开发/生产双模式）
    // - 生产模式（release）：rust-embed 嵌入资源，单可执行文件部署
    // - 开发模式（debug）：从 frontend-dist/ 目录读取，前端修改后无需重编译 Rust
    // 档位由 `build_app` 从 embedded_assets::is_embedded_mode() 解析后传入（基于
    // cfg(debug_assertions) + 环境变量覆盖）；`build_app_with_embedded_mode` 供集成测试显式指定。

    // 组装 API 路由（公开 + 受保护），并设置显式 JSON 404 fallback。
    // 该 fallback 会随 Router::nest 一起嵌套到各前缀下，使未匹配的 API 路径返回
    // JSON 404（而非落入 SPA fallback 返回 HTML，避免前端把 HTML 当 JSON 解析报错）。
    let api = public::public_routes(state.clone())
        .merge(uploads_routes(state.clone()))
        // AK/SK 签名开放 API（/open/v1/*）：无 Bearer，必须与公开路由同层 merge，
        // 不得落入 protected 的 auth_middleware route_layer 覆盖范围（否则 401）。
        // 自带 ak_sign 验签中间件（X-CA-* 签名 + 防重放 + 组件 metrics）。
        .merge(crate::middleware::ak_sign::ak_protected_routes(
            state.clone(),
        ))
        .merge(protected)
        // tenant_host 中间件（多租户 Phase 3 域名链路）：解析请求 host / 网关注入的
        // `X-Tenant-Code` → 租户上下文，注入 HostTenant 供 auth_middleware 做一致性校验。
        // 关键：以 `Router::layer` 挂在 api 整体（在所有业务 route_layer 之外、更外层），
        // 因此对**公开路由**（登录页 / 公开页 / SSO 回调）同样生效。
        // 执行顺序（外→内）：tenant_host → spa_fallback → auth → rate_limit →
        //   idempotency → permission → oper_log → response_cache → handler。
        .layer(from_fn_with_state(state.clone(), tenant_host_middleware))
        .fallback(api_not_found);

    // 根路径挂载 API 路由，并在各前端 baseURL 前缀下重复挂载：
    // 生产构建 baseURL=/prod-api、开发 /dev-api、预发 /stage-api（见 stepby-vue/.env.*）。
    // 「后端嵌入前端」同源部署（embedded_assets）时浏览器直达后端，需命中带前缀的 API 路径。
    //
    // 为何用 Router::nest 而非 URI 改写中间件：
    // axum 0.8 中 Router::layer 的中间件在「路由匹配之后」才执行，URI 改写无法影响已完成的
    // 路径匹配（曾实现 middleware/api_prefix.rs，经验证无效已移除）。Router::nest 将前缀直接
    // 注册进路由表，并在进入子路由器前用 StripPrefix 剥离前缀，因此 handler 与中间件看到的
    // 请求路径与根路径完全一致（oper_log/rate_limit/权限匹配均不受影响）。
    let mut app = Router::new()
        .merge(api.clone())
        .nest("/prod-api", api.clone())
        .nest("/dev-api", api.clone())
        .nest("/stage-api", api.clone());

    // Swagger UI 与 OpenAPI JSON（免鉴权，供开发调试用）
    // 必须在 fallback 之前注册，否则会被 SPA fallback 吞掉
    // 生产环境可通过 server.docs_enabled = false 关闭
    if state.config.server.docs_enabled {
        app = app
            .route("/swagger-ui", get(docs::swagger_ui))
            .route("/swagger-ui/index.html", get(docs::swagger_ui))
            // Swagger UI 静态资源（本地自托管，替代 unpkg CDN）
            // 路径格式：/swagger-ui-static/swagger-ui.css, /swagger-ui-static/swagger-ui-bundle.js
            .route("/swagger-ui-static/{filename}", get(docs::swagger_assets))
            .route("/api-docs/openapi.json", get(docs::openapi_json));
    }

    // 上传文件预览：由上方 api 中的 uploads_routes 提供受鉴权路由（GET /uploads/{tid}/{kind}/{file}），
    // 不再使用无鉴权的 ServeDir 静态直出。文件物理隔离在 `uploads/{tid}/...`，
    // 由 handler 校验请求者租户与路径租户的归属关系（越权 403）。

    // 根路径 handler：返回前端 index.html
    if embedded_mode {
        app = app.route("/", get(embedded_assets::serve_index));
    }

    // fallback handler：统一使用 serve_spa（自动根据编译模式切换读取源）
    // - 生产模式：从 rust-embed 嵌入资源读取
    // - 开发模式：从 frontend-dist/ 文件系统读取
    if embedded_mode {
        // b143：兜底必须按"这次请求是不是浏览器导航"分流。
        // 改造前这里是**无条件** `serve_spa`：未匹配路径（`GET /system/nope`）与方法不匹配
        // （`PATCH /system/user/list`）一律回 `index.html` + 200——API 消费者与前端 XHR
        // 拿到的是一张 HTML 冒充的成功响应（`data.code` 读出 undefined ⇒ 调用方按空数据渲染）。
        // 同一份 `api_not_found_fallback` 在 `Router::nest` 的前缀下一直是 JSON 404，
        // 只有同源部署所用的根挂载点没接上（"写了没接线"）。
        app = app.fallback(spa_or_api_not_found);
        // method_not_allowed_fallback：path 匹配但 method 不匹配时调用。
        // 浏览器导航（用户直接访问 `/system/backup` 这类 POST-only 页面路径）仍回 SPA HTML
        // 让前端路由接管；XHR/API 请求回 JSON 405（C.8），不再伪装成 200。
        app = app.method_not_allowed_fallback(spa_or_method_not_allowed);
        if cfg!(debug_assertions) {
            tracing::info!(
                "前端开发模式已启用：从 frontend-dist/ 目录读取静态资源（ServeDir 风格）"
            );
        } else {
            tracing::info!("前端嵌入模式已启用：单可执行文件部署（前端资源已编译进二进制）");
        }
    } else {
        // §5.55 收散点：两处手写 404 JSON 字面量收敛为共享常量（消除旁路副本）
        app = app.fallback(api_not_found_fallback);
        // b143：405 的契约不该随"是否嵌入前端"改变——分离模式下 axum 默认回 text/plain
        // 英文文案，与 404 的 JSON 契约不一致（同一族缺陷）。分离模式浏览器导航不经本服务，
        // 故直接给 JSON 405。
        app = app.method_not_allowed_fallback(api_method_not_allowed);
        tracing::info!("前端分离模式：未匹配路由返回 JSON 404（开发模式）");
    }

    // `uri_length_guard` 要读 `[server].max_uri_bytes`，而 `state` 下一行就被 `with_state` 消费
    let uri_state = Arc::clone(&state);
    // b647：入站 HTTPS 强约束配置快照（不把 AppState 当 layer state，便于中间件单测独立构造）
    let https_guard = Arc::new(crate::middleware::HttpsGuardConfig {
        require_https: state.config.security.require_https,
        trusted_proxies: state.config.server.trusted_proxies.clone(),
    });
    let app = app.with_state(state);

    // 叠加全局中间件（顺序：后添加的先执行）
    // T-02：压缩谓词修正——xlsx/zip 等已是压缩格式，跳过二次 gzip（默认谓词仅豁免 gRPC/image/SSE/<32B）
    // 需引入 Predicate trait 才能调用 .and() 组合谓词
    use tower_http::compression::predicate::Predicate;
    let compression_predicate = tower_http::compression::predicate::SizeAbove::new(1024)
        .and(tower_http::compression::predicate::NotForContentType::GRPC)
        .and(tower_http::compression::predicate::NotForContentType::IMAGES)
        .and(tower_http::compression::predicate::NotForContentType::SSE)
        .and(
            tower_http::compression::predicate::NotForContentType::const_new(
                "application/vnd.openxmlformats",
            ),
        )
        .and(tower_http::compression::predicate::NotForContentType::const_new("application/zip"))
        .and(
            tower_http::compression::predicate::NotForContentType::const_new(
                "application/octet-stream",
            ),
        );
    // b393：panic 响应面收口（CatchPanicLayer，栈内**最内层**——第一个 .layer() 离
    // handler 最近）。为什么必须存在：handler/service 的 panic（unwrap/unreachable/
    // 上游库防御性炸断）在此前会沿 tokio 任务炸穿整条中间件链，客户端拿到的是
    // **连接重置**而非结构化响应，且 observability 的 record 永不执行 ⇒ 5xx 指标
    // 对 panic 频发**完全失明**（只能翻 panic hook 的日志，无指标可告警）。
    // 现在的语义：panic → catch_unwind → transport_error(INTERNAL_SERVER_ERROR)，
    // 与 b355 监控中间件的口径对齐（回程穿过 request_id/monitoring/locale/
    // security_headers，500 计入指标、带 trace_id 与安全头）。
    // 取舍：只覆盖业务层 panic（占绝对多数）；中间件自身的 panic 不在本层射程内
    // （它们的代码路径极简且无业务状态，炸断连接与 500 对调用方都可辨认为服务端故障）。
    // i18n：panic unwind 到 catch_unwind 边界时 task-local locale 仍存活（同一 task
    // 未销毁），tr! 可用；即便极端情况下读失败，current_locale 自带 zh-CN 兜底。
    // 复用既有键 error.common.internal（与 AppError::internal 同源），不新造文案。
    app.layer(tower_http::catch_panic::CatchPanicLayer::custom(
        b393_panic_to_response,
    ))
    // b432：深翻页钳制**可见化**——页码越过 `MAX_PAGE_NUM` 时回 `x-page-num-clamped`，
    // 让调用方知道"你拿到的是第 1000 页，不是你请求的那一页"。
    //
    // 为什么必须有这一条：`offset_of` 的钳制是**扫描代价上界**，语义上刻意返回边界页
    // 而不是空集；但真机上 `pageNum=1000/2000/999999` 三个请求的 `first3` 逐字相同，
    // 响应既无回显也无头，前端 `el-pagination` 仍按 `total` 显示 3093 页 ⇒ 界面写
    // "第 3093 页"、表格是第 1000 页的数据。做数据核对的人会据此得出错误结论。
    //
    // 位置：写在 `query_normalize` 的 `.layer()` **之前**（后添加者在外层 ⇒ 它在其内层），
    // 即先归一空值再判页码——`?pageNum=` 归一后该键消失，本层不必自己再实现一遍
    // 空值判定（判据单一事实源仍在 `common::query_norm`）。
    // 只对 2xx 设置：4xx/5xx 根本没走到分页查询，挂"页码被钳"只会误导。
    .layer(axum::middleware::from_fn(
        crate::middleware::page_num_notice_middleware,
    ))
    // b431：查询串空值归一（`?a=` / `?a=%20` ⇒ 等同未提交）。
    //
    // 位置的两条不变式：
    // - **在 `uri_length_guard` 之后**（源码位置在其后 ⇒ 它在外层）：长度闸量的是
    //   原始请求行，不能先归一后量——否则一长串 `?a=&a=&…` 会在被丢弃后才计数；
    // - **在全部 `route_layer` 之外**：handler 的 `Query<T>` 提取全部发生在其内层，
    //   故任何提取器看到的都已是归一后的查询串（新增接口默认继承，不需要逐个接线）。
    // 细节与 AK 签名请求的豁免理由见 `middleware::query_normalize` 模块文档。
    .layer(axum::middleware::from_fn(
        crate::middleware::query_normalize_middleware,
    ))
    .layer(CompressionLayer::new().compress_when(compression_predicate))
    // b143：提取器拒绝（Query/Path/Json/Form/Multipart/413/415）统一成 JSON 契约。
    // 位置：在 request_id **之内**（写在其之前 ⇒ 改写时 `current_request_id()` 可读到，
    // 错误体带 trace_id）、在全部路由与 handler **之外**（任何提取器拒绝都经过它）。
    // 只认 400/413/415/422 的 `text/plain`，200 的 /metrics 与静态资源 404 不受影响。
    .layer(axum::middleware::from_fn(
        crate::middleware::extractor_contract::extractor_contract_middleware,
    ))
    .layer(DefaultBodyLimit::max(DEFAULT_BODY_LIMIT_BYTES))
    .layer(cors)
    .layer(TraceLayer::new_for_http())
    // Slowloris / 慢速攻击防护 + 长任务放行：**按路由分档**的超时中间件（b140）。
    //
    // 改造前这里是固定 120s 的 `tower::timeout`，把备份 dump/restore（子进程预算 300s）
    // 与 IP 库热更新（下载预算 300s）**砍在半截**：`kill_on_drop(true)` 的外部进程在灌
    // 了一半 SQL 时被杀，而 handler 里紧随其后的 `lock_release` 永不执行。
    // 档位、派生关系与不登记会怎样，全部写在 `middleware::request_timeout` 模块文档里。
    //
    // §5.55 收散点：408 补 JSON body 的形状不变——仍由 `common::response::transport_error`
    // 产出（与 414/431 同源，HTTP 状态 == body.code，刻意不经 map_status）。
    // 层级可行性：locale 中间件写在本层**之外**（`.layer` 后添加的先执行），
    // 故超时时 `crate::tr!` 已能吃到协商好的 locale。
    .layer(axum::middleware::from_fn(
        crate::middleware::request_timeout::request_timeout_guard,
    ))
    // 可观测性监控中间件（metrics + 慢请求）：
    // b355 层序调整后位于 request_id **之外**、locale **之内**：既能在 request span
    // 作用域外统计全部流量（含 uri_length_guard 的 414/431 短路），
    // 又覆盖到真实处理耗时（Timeout 以内的全部中间件 + handler）。
    // 注意：位于全局 layer，故 /health、/metrics 等公开端点同样被统计。
    .layer(axum::middleware::from_fn(request_id_middleware))
    // 请求行 / 请求头长度上限（批七十四 B2 起，批七十五 B7 扩到请求头）：挂在 locale
    // **之内**（locale 在更外层 ⇒ 414/431 的 msg 是本地化的——这一条
    // 由 `integration_tests::i18n_keys::middleware_rejection_messages_follow_negotiated_locale`
    // 在真机上取证，不再只是注释），挂在 request_id **之外**（在其内层 ⇒ 被拒请求
    // 不生成 trace_id）。后者是刻意取舍：这类请求本就是异常流量，且超长 URL 不应
    // 被复制进任何链路标识；拒绝本身经 monitoring 以 414/431 计入全局 HTTP 指标
    //（b355 层序修正后成立）。
    // `DefaultBodyLimit` 只管请求体，管不到查询串，也管不到请求头。
    .layer(axum::middleware::from_fn_with_state(
        uri_state,
        crate::middleware::uri_limit::uri_length_guard,
    ))
    .layer(axum::middleware::from_fn(monitoring_middleware))
    // b647 入站 HTTPS 强约束：挂在 locale **之内**（403 文案按协商语言输出）、
    // monitoring **之外**（被拒的明文请求不进入业务监控/操作日志；避免攻击流量刷爆指标，
    // 且 TCP 对端 ConnectInfo 仍由 axum serve 注入）；security_headers 在更外层，
    // 被拒响应同样带 HSTS 等安全头。默认 require_https=false 时本层零开销直通。
    .layer(axum::middleware::from_fn_with_state(
        https_guard,
        crate::middleware::https_enforcement_middleware,
    ))
    // locale 中间件（T-05）：Accept-Language → 协商 → task-local 注入（包裹全部内层，handler/AppError 均可读）
    .layer(axum::middleware::from_fn(locale_middleware))
    // 安全响应头中间件（最外层，确保所有响应都带安全头）
    .layer(axum::middleware::from_fn(security_headers))
}

/// 上传文件预览路由（`GET /uploads/{tid}/{kind}/{filename}`）
///
/// 取代此前的 `ServeDir` 无鉴权静态直出：
/// - 请求先经 cookie→Authorization 桥接（浏览器 `<img>` 无法自定义请求头，但前端 token
///   已存入 Cookie `Admin-Token`），再走 `auth_middleware` 强制鉴权
/// - 作用域严格限定本路由，避免全局 cookie 鉴权扩大 CSRF 攻击面
/// - 批次十八影响面修复：**无条件挂载**——原启动期 `supports_static()` 分支导致
///   s3 档启动后切回 local 档时新上传的本地文件无法预览（路由已定型无法运行时增删）。
///   档位判定移入 serve_upload 请求期（resolve_storage 动态解析），切换即时生效
fn uploads_routes(state: Arc<AppState>) -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/uploads/{*path}",
            get(crate::handler::common_handler::serve_upload),
        )
        // 后添加先执行：cookie 桥接（补 Authorization 头）→ auth_middleware（校验）
        .route_layer(from_fn_with_state(state.clone(), auth_middleware))
        .route_layer(axum::middleware::from_fn(cookie_token_bridge))
}

/// Cookie → Authorization 请求头桥接（仅用于 `/uploads/*` 预览路由）
///
/// 前端 token 存于 Cookie `Admin-Token`（非 HttpOnly，js-cookie 写入）。
/// 浏览器在 `<img src>` 等场景无法附加自定义请求头，故此处从 Cookie 提取 token
/// 并补成 `Authorization: Bearer <token>`，使后续 `auth_middleware` 正常工作。
/// 若请求已带 Authorization 头则不覆盖（保持既有优先级）。
async fn cookie_token_bridge(
    mut req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    if !req
        .headers()
        .contains_key(axum::http::header::AUTHORIZATION)
        && let Some(token) = extract_cookie_token(req.headers(), "Admin-Token")
        && let Ok(val) = HeaderValue::from_str(&format!("Bearer {token}"))
    {
        req.headers_mut()
            .insert(axum::http::header::AUTHORIZATION, val);
    }
    next.run(req).await
}

/// 从 Cookie 头中提取指定名称的值（简单实现，返回首个匹配项）
fn extract_cookie_token(headers: &axum::http::HeaderMap, name: &str) -> Option<String> {
    let cookies = headers.get(axum::http::header::COOKIE)?.to_str().ok()?;
    cookies.split(';').find_map(|part| {
        let (key, value) = part.trim().split_once('=')?;
        (key == name && !value.is_empty()).then(|| value.to_string())
    })
}

/// API 未匹配路径的统一 JSON 404 响应
///
/// 作为嵌套挂载的前缀路由（/prod-api、/dev-api、/stage-api）的 fallback：
/// 未匹配的 API 请求返回 JSON 错误，而非落入 SPA fallback 返回 HTML，
/// 避免前端响应拦截器把 HTML 当 JSON 解析而报错。
///
/// §5.55 收散点：原 L277-280 / L390-393 两份手写字面量收敛为本单一实现
/// （此前属裸 json! 旁路、与 AppError 契约关系未声明；现文案与既有
/// `error.common.not_found` 键对齐的语义一致，保持 404 专指"路径不存在"）。
///
/// 批七十五 B7：改走 `common::response::transport_error` + i18n 键
/// `error.common.route_not_found`。此前 msg 是**硬编码中文**，英文用户拿到的是
/// "请求的资源不存在"——同一族缺陷（408/414/431/404 四个中间件级出口）在本批一次收齐，
/// 由 `transport_error` 做成唯一形状、由 i18n 键查锁保证两语种都有文案。
async fn api_not_found_fallback() -> axum::response::Response {
    crate::common::response::transport_error(
        axum::http::StatusCode::NOT_FOUND,
        crate::tr!("error.common.route_not_found"),
    )
}

/// API 未匹配路径的统一 JSON 404 响应（嵌套前缀路由 fallback 共享同一实现）
async fn api_not_found() -> impl axum::response::IntoResponse {
    api_not_found_fallback().await
}

/// path 命中但 method 不匹配的统一 JSON 405 响应（分离/嵌入两档共用同一实现）。
async fn api_method_not_allowed() -> axum::response::Response {
    crate::common::response::status_error(
        axum::http::StatusCode::METHOD_NOT_ALLOWED,
        crate::tr!("error.common.method_not_allowed"),
    )
}

/// 同源嵌入部署的根挂载点兜底（b143）：浏览器导航 → SPA；真实静态资源 → 照发；其余 → JSON 404。
///
/// 三支顺序都有理由：
/// 1. 导航先判：深链（`/system/user` 刷新、`/monitor/cache` 直达）必须拿到 index.html，
///    否则前端路由无法接管——这是 `spa_fallback_middleware` 与既有注释保护的既有能力；
/// 2. 真实资源先于 404：`frontend-dist/` 里的 JS/CSS/图标由本兜底统一服务
///    （生产走嵌入、开发走文件系统），不是"未匹配路径"；
/// 3. 其余一律 JSON 404：XHR/API 消费者拿到的未知路径必须遵守 C.8，不再被 HTML 200 冒充成功。
async fn spa_or_api_not_found(req: axum::extract::Request) -> axum::response::Response {
    if crate::middleware::spa_fallback::is_browser_navigation(&req) {
        return embedded_assets::serve_spa(req).await;
    }
    if let Some(resp) = embedded_assets::try_serve_asset(req.uri().path()).await {
        return resp;
    }
    api_not_found_fallback().await
}

/// path 命中但 method 不匹配（b143）：导航仍回 SPA（前端路由接管），API 请求回 JSON 405。
async fn spa_or_method_not_allowed(req: axum::extract::Request) -> axum::response::Response {
    if crate::middleware::spa_fallback::is_browser_navigation(&req) {
        return embedded_assets::serve_index().await;
    }
    api_method_not_allowed().await
}

/// 构建 CORS 层（从配置读取 Origin 白名单）
///
/// - allow_methods: GET/POST/PUT/DELETE/OPTIONS
/// - allow_headers: authorization/content-type/accept/idempotency-key
/// - allow_credentials: true（支持 Cookie 传递）
/// - allow_origin: 从 config.toml 的 server.cors_origins 读取
fn build_cors_layer(server_config: &ServerConfig) -> CorsLayer {
    // 过滤通配符 "*"：allow_credentials(true) 与 allow_origin: * 不兼容
    // 若运维误配置 "*"，浏览器会拒绝所有带凭据的跨域请求
    let origins: Vec<HeaderValue> = server_config
        .cors_origins
        .iter()
        .filter(|o| o.as_str() != "*")
        .filter_map(|o| o.parse().ok())
        .collect();
    if origins.is_empty() {
        tracing::warn!("CORS origins 为空或仅含通配符，CORS 将拒绝所有跨域请求");
    }

    CorsLayer::new()
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([
            HeaderName::from_static("authorization"),
            HeaderName::from_static("content-type"),
            HeaderName::from_static("accept"),
            // R5-IDEMP-33：幂等性中间件依赖的自定义请求头（CORS 预检必须放行，
            // 否则跨域写操作的 Idempotency-Key 头会被浏览器拦截）
            HeaderName::from_static("idempotency-key"),
            // b363：前端 `request.ts` 给**每个请求**都注入 X-Request-Id（前后端日志关联），
            // 录制采集另注入 X-Record-Into。两者都不在 CORS 安全清单里，预检不放行时
            // 浏览器会拦下**整条请求**（跨域部署下所有 API 调用失败，同源部署无感）。
            // `accept-language` 不用列：它属 CORS-safelisted 请求头，浏览器不需要预检许可。
            HeaderName::from_static("x-request-id"),
            HeaderName::from_static("x-record-into"),
            // b631：W3C Trace Context 入站头（网关/上游透传 traceparent）
            HeaderName::from_static("traceparent"),
        ])
        .allow_credentials(true)
        .allow_origin(AllowOrigin::list(origins))
        // b363：浏览器只把 CORS-safelisted 响应头暴露给 JS，前端读的这几个必须显式 expose，
        // 否则跨域部署下：导出截断提示静默消失（用户以为拿到全量）、下载文件名回退成通用名、
        // 429 的 Retry-After 倒计时丢失、报障用的 X-Request-Id 读不到。
        // b482：`x-page-num-clamped`（b432）与 `x-page-size-clamped`（b482）同属前端必读的
        // 侧道头——此前只加进响应侧、**没进这个清单**，同源部署下测不出来（浏览器不设限），
        // 跨域部署时两条钳制提示会一起静默消失。
        .expose_headers([
            HeaderName::from_static("x-request-id"),
            HeaderName::from_static("x-export-truncated"),
            HeaderName::from_static("download-filename"),
            HeaderName::from_static("retry-after"),
            HeaderName::from_static("x-page-num-clamped"),
            HeaderName::from_static("x-page-size-clamped"),
            HeaderName::from_static("x-page-size-requested"),
            // b631：链路追踪响应头（浏览器侧报障/跨系统关联需要读取）
            HeaderName::from_static("x-trace-id"),
            HeaderName::from_static("traceparent"),
        ])
}

#[cfg(test)]
mod tests {
    use super::{b393_panic_to_response, extract_cookie_token};
    use axum::http::{HeaderMap, HeaderValue};

    /// Cookie 提取：命中 / 缺失 / 多 cookie / 空值 / 无 Cookie 头
    #[test]
    fn extract_cookie_token_parses_admin_token() {
        let mut h = HeaderMap::new();
        h.insert(
            axum::http::header::COOKIE,
            HeaderValue::from_static("theme=dark; Admin-Token=abc.def.ghi; other=1"),
        );
        assert_eq!(
            extract_cookie_token(&h, "Admin-Token").as_deref(),
            Some("abc.def.ghi")
        );
        // 名称不匹配
        assert_eq!(extract_cookie_token(&h, "Admin-Token-Missing"), None);
        // 空值视为未提供
        let mut empty = HeaderMap::new();
        empty.insert(
            axum::http::header::COOKIE,
            HeaderValue::from_static("Admin-Token=; a=b"),
        );
        assert_eq!(extract_cookie_token(&empty, "Admin-Token"), None);
        // 无 Cookie 头
        assert_eq!(extract_cookie_token(&HeaderMap::new(), "Admin-Token"), None);
    }

    // ---------- b393：panic 响应面收口 ----------

    /// 行为判据：panic → 500 JSON 契约（与 AppError/transport_error 同源形状）。
    /// code == HTTP 状态 == 500、msg 复用 error.common.internal 的中文文案、
    /// content-type 是 application/json——客户端拿到的是结构化响应而非连接重置。
    #[test]
    fn b393_panic_to_response_returns_structured_500() {
        let resp = b393_panic_to_response(Box::new("synthetic panic payload"));
        assert_eq!(resp.status(), axum::http::StatusCode::INTERNAL_SERVER_ERROR);

        let (parts, body) = resp.into_parts();
        let ct = parts
            .headers
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        assert!(
            ct.starts_with("application/json"),
            "panic 响应必须是 JSON（实测: {ct}）"
        );

        let bytes = tokio::runtime::Runtime::new()
            .expect("test runtime")
            .block_on(async { axum::body::to_bytes(body, 4096).await })
            .expect("body read");
        let json: serde_json::Value = serde_json::from_slice(&bytes).expect("body must be JSON");
        assert_eq!(
            json["code"],
            serde_json::json!(500),
            "code 必须等于 HTTP 状态（错误契约统一性）"
        );
        let msg = json["msg"].as_str().expect("msg must be a string");
        assert!(
            msg.contains("内部错误"),
            "msg 必须复用 error.common.internal 文案（实测: {msg}）"
        );
    }

    /// 形状锁：接线存在 + 层序正确（CatchPanic 是 layer 链**第一个** = 离 handler
    /// 最近的最内层；且必须在 request_timeout 之前添加 ⇒ panic 转出的 500 会穿过
    /// monitoring 回程计入指标）。删接线/挪层序都会在这里红。
    #[test]
    fn b393_catch_panic_wiring_is_innermost_before_monitoring() {
        let src = include_str!("mod.rs");
        // 1. 接线存在，且引用的是具名函数（layer 与行为测试共享同一份实现）
        assert!(
            src.contains("CatchPanicLayer::custom(\n        b393_panic_to_response,\n    )"),
            "CatchPanicLayer 接线缺失或不再引用 b393_panic_to_response"
        );
        // 2. 层序：CatchPanic 行号必须早于（更内层于）Compression 与 request_timeout。
        //    axum 的 .layer() 后加的在外层，所以**源码顺序在前 = 更内层**。
        let panic_pos = src
            .find("CatchPanicLayer::custom(")
            .expect("CatchPanic wiring");
        let compression_pos = src
            .find(".layer(CompressionLayer::new()")
            .expect("Compression wiring");
        let timeout_pos = src
            .find("request_timeout::request_timeout_guard")
            .expect("timeout wiring");
        assert!(
            panic_pos < compression_pos,
            "CatchPanic 必须在 Compression 之前添加（更内层）——被挪到外层意味着 panic 转出的 500 会再被压缩层处理，层序契约破坏"
        );
        assert!(
            panic_pos < timeout_pos,
            "CatchPanic 必须在 request_timeout 之前添加（更内层）——否则 panic 500 无法穿过 monitoring 回程，5xx 指标对 panic 重新失明"
        );
        // 3. 依赖特性：catch-panic feature 必须登记（删 feature = 编译失败，此断言
        //    是给"有人改回默认响应形态"留的显式红点）
        let cargo = include_str!("../../Cargo.toml");
        assert!(
            cargo.contains("\"catch-panic\""),
            "tower-http 的 catch-panic 特性必须登记在 Cargo.toml"
        );
    }

    /// b482/b484：三个分页钳制头必须在 CORS `expose_headers` 清单里。
    ///
    /// 前端 `request.ts` 按字面量读它们；只写响应头、不放进 expose 清单 ⇒ 跨域部署下
    /// 浏览器不给 JS 看，提示**静默消失**——而同源部署（本地 dev）永远测不出来。
    /// b432 的 `x-page-num-clamped` 当时就漏了这一条；b484 的归属头同样不能漏。
    #[test]
    fn cors_exposes_pagination_clamp_headers() {
        let src = include_str!("mod.rs");
        // b538：统一走 `prod_scan::cut_at_test_attr` 剥生产视图，禁止裸 `find("#[cfg(test)]")`
        // （item 级标记会把其后的生产码一并切掉，形状锁 `bare_cfg_test_stripping_is_not_used_in_judges` 钉住）。
        let prod = crate::common::prod_scan::cut_at_test_attr(src);
        let at = prod
            .find(".expose_headers([")
            .expect("CORS expose_headers 清单必须存在（判据锚点）");
        let block = &prod[at..(at + 900).min(prod.len())];
        for h in [
            "x-page-num-clamped",
            "x-page-size-clamped",
            "x-page-size-requested",
        ] {
            assert!(
                block.contains(h),
                "CORS expose_headers 缺 {h}：跨域部署下前端读不到该头，钳制提示会静默消失"
            );
        }
    }
}
