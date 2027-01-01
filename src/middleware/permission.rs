// stepby-axum/src/middleware/permission.rs
//! 权限校验中间件（Axum 原生 Tower Layer，from_fn_with_state 模式）
//!
//! 设计要点：
//! - 从 request extensions 提取 Claims（由 auth_middleware 注入）
//! - 从 request extensions 提取 MatchedPath（由 axum 路由匹配注入）
//! - 根据 HTTP 方法 + 匹配路径查表获取所需权限标识
//! - 无权限要求时直接放行（说明该路由仅需登录，不需细粒度权限）
//! - 超管短路：权限列表含 `*:*:*` 时放行
//! - 权限匹配：用户权限列表包含目标权限标识时放行，否则 403
//!
//! M-1：权限拒绝事件写入 sys_oper_log 审计日志（best-effort，不阻断 403 响应）。
//! 原方案 permission_middleware 拒绝时仅 tracing::warn，oper_log_middleware 因挂在
//! permission 之后而无法记录，导致权限越权尝试无审计痕迹。现拒绝时直接 spawn 写入。
//!
//! 实现方式：
//! - 使用 route_layer 挂载（路由匹配后执行，可访问 MatchedPath）
//! - 权限映射集中在 get_required_perm 函数中维护

use std::net::SocketAddr;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{ConnectInfo, MatchedPath, Request, State};
use axum::middleware::Next;
use axum::response::Response;
use futures::FutureExt;

use crate::common::AppError;
use crate::jwt::Claims;
use crate::middleware::normalize_api_prefix;
use crate::middleware::oper_log::infer_module_title;
use crate::service::sys_oper_log_service::OperLogRecord;
use crate::state::AppState;
use crate::utils::ip::extract_client_ip;

/// 审计日志异步写入的超时上限（与 oper_log_middleware 对齐，R6-RUST-13）
const PERMISSION_AUDIT_LOG_TIMEOUT: Duration = Duration::from_secs(5);

/// 权限校验中间件
///
/// 校验流程：
/// 1. 从 extensions 提取 Claims（无则 401，说明 auth_middleware 未执行）
/// 2. 从 extensions 提取 MatchedPath，结合 HTTP 方法查表获取所需权限
/// 3. 无权限要求则放行（profile、treeselect 等仅需登录的路由）
/// 4. 解析 user_id，查询用户权限标识列表
/// 5. 超管短路：权限列表含 `*:*:*` 时放行
/// 6. 权限匹配：包含目标权限标识则放行，否则 403
pub async fn permission_middleware(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Result<Response, AppError> {
    let _trace_stage = crate::observability::trace::stage("permission");
    // 1. 从 extensions 提取 Claims
    let claims = req
        .extensions()
        .get::<Claims>()
        .cloned()
        .ok_or_else(|| AppError::unauthorized(&crate::tr!("error.auth.login_info_missing")))?;

    // 2. 获取匹配的路由路径和 HTTP 方法
    //
    // 同源部署时 `/prod-api`、`/dev-api`、`/stage-api` 通过 `Router::nest` 挂载，
    // axum 会把 nest 前缀并入 `MatchedPath`（如 `/prod-api/getInfo`）；而权限映射表
    // 与仅登录白名单均以**去前缀**的路由模板登记 ⇒ 必须先归一化，否则查表必然失败。
    //
    // 历史缺陷（本轮修复）：此前未归一化，叠加 deny_by_default=false 时，带前缀请求会走
    // "未登记权限映射即放行"分支，导致 `/prod-api/*` 下的请求**整体绕过 RBAC**
    // （超管判定与细粒度权限均不生效）；deny_by_default=true 时则全部 403。
    let method = req.method().clone();
    let matched_path = req
        .extensions()
        .get::<MatchedPath>()
        .cloned()
        .map(|p| normalize_api_prefix(p.as_str()).to_string());

    // 3. 查表获取所需权限（无匹配路径或无权限要求则放行）
    let required_perm = match matched_path.as_deref() {
        Some(path) => get_required_perm(method.as_str(), path),
        None => None,
    };

    // Tier-S #3：令牌管理类接口禁止由 PAT 调用（防止作用域令牌自我签发 / 扩权 / 续期）。
    // 该检查置于“无权限要求即放行”之前，因为自助令牌接口本身是“仅登录”路由。
    if claims.pat_scopes.is_some()
        && let Some(p) = matched_path.as_deref()
        && is_pat_management_path(p)
    {
        tracing::warn!(
            user_id = claims.sub,
            method = %method,
            path = p,
            "拒绝：访问令牌不得管理令牌本身"
        );
        return Err(AppError::new(
            403,
            crate::tr!("error.pat.forbidden_pat_usage"),
        ));
    }

    // 租户管理开关（[tenant].management，默认 true = 现状零变化）：
    // 单机模式（false）下 /system/tenant* 全端点 403——**含超管**（"功能已关"语义，
    // 明确拒绝优于假入口）；存量租户用户的业务登录/使用不受影响。
    // 置于 perms 匹配之前：无论权限标识如何，开关关闭即硬拒。
    if !state.config.tenant.management
        && let Some(path) = matched_path.as_deref()
        && is_tenant_management_path(path)
    {
        tracing::warn!(
            user_id = claims.sub,
            method = %method,
            path,
            "拒绝：租户管理开关已关闭（[tenant].management = false）"
        );
        return Err(AppError::new(
            403,
            crate::tr!("error.tenant.management_disabled"),
        ));
    }

    let required_perm = match required_perm {
        Some(p) => p,
        None => {
            // 未登记权限映射的路由：依据 deny_by_default 策略处置
            match matched_path.as_deref() {
                Some(path) if state.config.permission_deny_by_default => {
                    if is_login_only_path(method.as_str(), path) {
                        // 合法"仅登录"路由（下拉树、个人资料、标记已读、登录态接口等）放行
                        tracing::debug!(
                            user_id = claims.sub,
                            method = %method,
                            path,
                            "仅登录路由放行（deny_by_default 模式）"
                        );
                        return Ok(next.run(req).await);
                    }
                    // 受保护路由未登记权限映射且不在仅登录白名单：拒绝（403）+ 审计
                    // 防止新增路由漏登记权限导致越权（fail-closed）。
                    tracing::warn!(
                        user_id = claims.sub,
                        method = %method,
                        path,
                        "权限拒绝（deny_by_default）：受保护路由未登记权限映射，不在仅登录白名单"
                    );
                    spawn_permission_denied_audit(
                        &state,
                        &claims,
                        &method,
                        path,
                        "<unmapped>",
                        &req,
                    );
                    return Err(AppError::new(
                        403,
                        crate::tr!("error.auth.permission_denied"),
                    ));
                }
                _ => {
                    // 默认 fail-open：放行（保持现有默认行为，零破坏性）
                    return Ok(next.run(req).await);
                }
            }
        }
    };

    // 4. 解析 user_id，查询用户权限标识列表
    let user_id: i64 = claims
        .sub
        .parse()
        .map_err(|_| AppError::internal(&crate::tr!("error.auth.user_id_parse_failed")))?;

    let permissions = state
        .menu_service
        .get_permissions_by_user_id(user_id)
        .await?;

    // 5. 超管语义（b346 收口）：**不再有独立的短路分支，也不在这里判断"是不是超管"**。
    //
    // 改造前这里有一条 `if !is_pat && is_superadmin { return Ok(next.run(req).await) }`——
    // 与第 6 步的谓词当时等价（`*:*:*` 在 `effective_perm_allows` 内部已命中），所以行为
    // 上看不出问题；但它留下了一条**绕过单一事实源的路径**：任何人把第 6 步的谓词改严
    // （例如给 PAT 增加维度约束、给超管加租户边界），第 5 步的早退就会原样放行，
    // 成为无人复审的后门。这正是 b320 "谓词收敛到单一事实源"要消灭的形状，
    // 只是当时只改了第 6 步、把这条早退留了下来。
    //
    // 连"本请求是不是超管"这个判断本身也一并交出：留着它（哪怕只喂日志）就会成为
    // 下一轮形状锁要抓的裸判定，而"超管"这个概念只应在 `effective_perm_allows` 内存在。
    // 超管语义由该函数的单测钉住（`effective_perm_allows_non_pat_superadmin_*`）。
    let is_pat = claims.pat_scopes.is_some();

    // 6. 权限匹配（b320：谓词收敛到 effective_perm_allows 单一事实源——
    //    用户维度超管或显式命中；PAT 额外要求 scope 按段通配覆盖，取交集）
    //
    // b637：异步导入路由模板含 `{module}`，中间件读不到真实模块值，只能按
    // `AsyncImportModule::route_permissions()` 的模块基础权限集合作 any-of；
    // 精确模块权限与覆盖更新所需的 `:edit` 权限由 async_import_service 再判一次。
    let required_alternatives =
        async_import_route_alternatives(method.as_str(), matched_path.as_deref());
    let allowed = match required_alternatives {
        Some(alts) => alts
            .iter()
            .any(|perm| effective_perm_allows(claims.pat_scopes.as_deref(), &permissions, perm)),
        None => effective_perm_allows(claims.pat_scopes.as_deref(), &permissions, required_perm),
    };
    if allowed {
        Ok(next.run(req).await)
    } else {
        let required_perm_display = match required_alternatives {
            Some(alts) => alts.join("|"),
            None => required_perm.to_string(),
        };
        tracing::warn!(
            user_id,
            method = %method,
            path = ?matched_path,
            required_perm,
            required_any_of = ?required_alternatives,
            via_pat = is_pat,
            "权限拒绝：用户缺少所需权限或超出令牌 scope"
        );

        // M-1：权限拒绝写入审计日志（best-effort，不阻断 403 响应）
        // 原 oper_log_middleware 挂在 permission 之后，拒绝时无法记录，导致越权尝试无审计痕迹。
        // 现在 permission_middleware 内直接 spawn 写入 sys_oper_log。
        spawn_permission_denied_audit(
            &state,
            &claims,
            &method,
            matched_path.as_deref().unwrap_or(""),
            &required_perm_display,
            &req,
        );

        Err(AppError::new(
            403,
            crate::tr!("error.auth.permission_denied"),
        ))
    }
}

/// 异步导入路由的模块级 any-of 权限集合（b637）。
///
/// 路由模板是 `/system/async-import/{module}/...`，`MatchedPath` 不含真实模块值；
/// 由 `AsyncImportModule::route_permissions()` 保持单一事实源，真实模块判定在 service。
fn async_import_route_alternatives(
    method: &str,
    path: Option<&str>,
) -> Option<&'static [&'static str]> {
    let path = path?;
    let method = normalize_method_for_perm(method);
    match (method, path) {
        ("POST", "/system/async-import/{module}/template")
        | ("GET", "/system/async-import/{module}/template-fields")
        | ("POST", "/system/async-import/{module}/precheck")
        | ("POST", "/system/async-import/{module}/submit")
        | ("GET", "/system/async-import/report/{taskId}") => {
            Some(crate::service::async_import_service::AsyncImportModule::route_permissions())
        }
        _ => None,
    }
}

/// 异步写入权限拒绝审计日志（best-effort，不阻断 403 响应）
///
/// 与 oper_log_middleware 写入路径对齐：
/// - 使用 AssertUnwindSafe + catch_unwind 防 panic 击溃 worker
/// - tokio::time::timeout 5s 保护，避免日志写入卡死导致 spawn 任务累积
/// - 部门名称在 spawn 内查询（与 oper_log_middleware 一致）
pub(crate) fn spawn_permission_denied_audit(
    state: &Arc<AppState>,
    claims: &Claims,
    method: &axum::http::Method,
    matched_path: &str,
    required_perm: &str,
    req: &Request,
) {
    // 提取客户端真实 IP（含可信代理白名单 + XFF 链校验）
    let peer_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip())
        .unwrap_or_else(|| std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
    let headers = req.headers().clone();
    let oper_ip = extract_client_ip(&headers, peer_ip, &state.config.server.trusted_proxies);
    let oper_location = state.ip_locator.locate(&oper_ip);
    // b349：UA 随权限拒绝审计落库（512B 截断，同中间件口径）
    let user_agent = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .map(|ua| crate::middleware::oper_log::safe_truncate(ua, 512))
        .unwrap_or_default();

    // 构造审计日志记录（business_type=0 其他，status=1 失败）
    let title = infer_module_title(matched_path);
    // b292：权限拒绝（越权尝试）路径此前把 path_and_query() 原文直写 sys_oper_log.oper_url，
    // 绕过 b280 建立的 sanitize_oper_url 单源——越权请求恰恰最可能带 token/password/code 等
    // 凭据 query，落进可导出审计表即泄露。与正常操作日志同口径：只删凭据键参数对、保留其余
    // 参数维系审计目的。这是同一 oper_url 落库入口的第二个副本，必须同源脱敏。
    let oper_url = crate::common::redact::sanitize_oper_url(
        &req.uri()
            .path_and_query()
            .map(|s| s.to_string())
            .unwrap_or_else(|| req.uri().path().to_string()),
    );
    let error_msg = crate::tr!("log.auth.permission_denied", perm = required_perm);

    let record = OperLogRecord {
        title,
        business_type: 0, // 0=其他（权限拒绝非业务写操作）
        method: matched_path.to_string(),
        request_method: method.to_string(),
        operator_type: 1, // 1=后台用户
        oper_name: claims.username.clone(),
        tenant_id: claims.tid,
        target_tenant_id: None, // 权限拒绝未进入 handler，无目标资源租户上下文
        dept_name: String::new(), // spawn 内查询后填入
        oper_url,
        oper_ip,
        user_agent,
        oper_location,
        oper_param: String::new(), // permission_middleware 不读请求体
        oper_before: String::new(),
        oper_diff: String::new(),
        json_result: String::new(),
        status: "1".to_string(), // 1=失败
        error_msg,
        cost_time: 0, // 权限拒绝未执行业务，耗时无意义
    };

    let oper_log_service = state.oper_log_service.clone();
    let dept_service = state.dept_service.clone();
    let user_id_str = claims.sub.clone();
    tokio::spawn(async move {
        let result = AssertUnwindSafe(async {
            if let Err(_elapsed) = tokio::time::timeout(PERMISSION_AUDIT_LOG_TIMEOUT, async {
                // 查询操作人部门名称（通过 user_id → dept_id → dept_name）
                let dept_name = if !user_id_str.is_empty() {
                    match user_id_str.parse::<i64>() {
                        Ok(uid) => match dept_service.get_dept_name_by_user_id(uid).await {
                            Ok(name) => name,
                            Err(e) => {
                                tracing::warn!(
                                    user_id = uid,
                                    error = %e,
                                    "查询操作人部门名称失败（权限拒绝审计日志）"
                                );
                                String::new()
                            }
                        },
                        Err(_) => String::new(),
                    }
                } else {
                    String::new()
                };

                let mut record = record;
                record.dept_name = dept_name;
                oper_log_service.record_oper_log(record).await;
            })
            .await
            {
                tracing::warn!(
                    timeout_secs = PERMISSION_AUDIT_LOG_TIMEOUT.as_secs(),
                    "权限拒绝审计日志写入超时，已放弃本次记录"
                );
            }
        })
        .catch_unwind()
        .await;

        if let Err(panic_err) = result {
            tracing::error!("权限拒绝审计日志 spawn 内发生 panic: {:?}", panic_err);
        }
    });
}

/// 路由权限映射表（method, path, perm 三元组）。
///
/// 每个条目表示：访问 `method + path` 路由时需要 `perm` 权限。
/// 与前端 sys_menu 表的 perms 字段逐一对齐；不在表中的路由视为仅需登录。
///
/// 采用 const 表存储，作为权限映射的单一数据源：
/// - `get_required_perm` 在表内线性查找返回所需权限；
/// - `all_required_perm_keys` 汇总全部权限标识，供集成测试与 sys_menu.perms 比对，
///   实现「后端所需权限 ⊆ 菜单可授予权限」契约，杜绝权限键漂移。
#[rustfmt::skip]
pub(crate) const PERM_ROUTE_TABLE: &[(&str, &str, &str)] = &[
    // ===== AI 助手（NL2SQL v4.1：能力位 ai.copilot + ai:chat）=====
    ("POST", "/ai/chat", "ai:chat"),
    // b702（R6-X2）：SSE 流式问数与 /ai/chat 同权（同一业务流程的两种传输方式）
    ("POST", "/ai/chat/stream", "ai:chat"),
    ("GET", "/ai/tables", "ai:chat"),
    // ===== 用户管理 =====
    ("GET", "/system/user/list", "system:user:list"),
    ("GET", "/system/user/{id}", "system:user:query"),
    ("GET", "/system/user/", "system:user:query"),
    ("GET", "/system/user/authRole/{userId}", "system:user:query"),
    ("POST", "/system/user", "system:user:add"),
    ("PUT", "/system/user", "system:user:edit"),
    ("PUT", "/system/user/changeStatus", "system:user:edit"),
    ("PUT", "/system/user/resetPwd", "system:user:resetPwd"),
    ("PUT", "/system/user/authRole", "system:user:edit"),
    ("DELETE", "/system/user/{id}", "system:user:remove"),
    ("POST", "/system/user/export", "system:user:export"),
    ("POST", "/system/user/importTemplate", "system:user:import"),
    ("POST", "/system/user/importData", "system:user:import"),
    // GDPR 被遗忘权 / 用户匿名化：**复用既有** `system:user:remove`（不新造 perm、不新增菜单
    // 迁移，避免"菜单可见但请求 403"的假入口）；`privacy.user_erasure` 能力位与服务层
    // 平台归属守卫在 **服务层** 收口（能力位关/非平台 ⇒ 404）。路由参数名须与
    // router/sys_user_router.rs 注册**逐字一致**（`{userId}`）。
    ("GET", "/system/user/{userId}/anonymize/precheck", "system:user:remove"),
    ("POST", "/system/user/{userId}/anonymize", "system:user:remove"),
    // profile / 个人改密 / 角色下拉：仅需登录，不在此表

    // ===== SCIM 组管理（v5-D12 Group） =====
    ("GET", "/system/scimGroup/list", "system:scimgroup:list"),
    ("GET", "/system/scimGroup/{id}", "system:scimgroup:query"),
    ("PUT", "/system/scimGroup/{id}", "system:scimgroup:edit"),
    ("DELETE", "/system/scimGroup/{id}", "system:scimgroup:remove"),

    // ===== 角色管理 =====
    ("GET", "/system/flow/definition/list", "flow:definition:list"),
    ("GET", "/system/flow/definition/{flowId}", "flow:definition:query"),
    ("POST", "/system/flow/definition", "flow:definition:add"),
    ("PUT", "/system/flow/definition", "flow:definition:edit"),
    ("POST", "/system/flow/definition/publish/{flowId}", "flow:definition:publish"),
    ("DELETE", "/system/flow/definition/{flowId}", "flow:definition:remove"),

    // ===== 报表数据集与大屏（G-01 M1；save/view 同权限键为设计文档 §2.3 决策）=====
    ("GET", "/report/dataset/list", "report:dataset:list"),
    ("GET", "/report/dataset/{datasetId}", "report:dataset:list"),
    ("POST", "/report/dataset", "report:dataset:edit"),
    ("PUT", "/report/dataset", "report:dataset:edit"),
    ("DELETE", "/report/dataset/{datasetId}", "report:dataset:edit"),
    ("POST", "/report/dataset/preview", "report:dataset:edit"),
    ("POST", "/report/dataset/{datasetId}/sql", "report:dataset:edit"),
    ("GET", "/report/dashboard/list", "report:dashboard:view"),
    ("GET", "/report/dashboard/{dashboardId}", "report:dashboard:view"),
    ("POST", "/report/dashboard", "report:dashboard:edit"),
    ("DELETE", "/report/dashboard/{dashboardId}", "report:dashboard:remove"),
    ("GET", "/system/role/list", "system:role:list"),
    ("GET", "/system/role/optionselect", "system:role:query"),
    ("GET", "/system/role/{id}", "system:role:query"),
    ("POST", "/system/role", "system:role:add"),
    ("PUT", "/system/role", "system:role:edit"),
    ("PUT", "/system/role/changeStatus", "system:role:edit"),
    ("PUT", "/system/role/dataScope", "system:role:edit"),
    ("DELETE", "/system/role/{id}", "system:role:remove"),
    ("POST", "/system/role/export", "system:role:export"),
    // 字段级权限 M2：角色字段权限矩阵（菜单 4120/4121；tableKey 为 query 参数不参与匹配）。
    // 开关链（sys.fieldPerm.enabled → role.field_perm 能力位 → 角色矩阵行）在服务层收口，
    // 关闭态接口 403 返回配置关闭提示，路由/权限登记始终生效（能力全备、默认安全）。
    ("GET", "/system/role/field-perm/{roleId}", "system:role:fieldPerm"),
    ("PUT", "/system/role/field-perm/{roleId}", "system:role:fieldPermSave"),
    // authUser 系列接口：授权用户管理，使用 system:role:edit
    ("GET", "/system/role/authUser/allocatedList", "system:role:list"),
    ("GET", "/system/role/authUser/unallocatedList", "system:role:list"),
    ("PUT", "/system/role/authUser/cancel", "system:role:edit"),
    ("PUT", "/system/role/authUser/cancelAll", "system:role:edit"),
    ("PUT", "/system/role/authUser/selectAll", "system:role:edit"),
    // deptTree：仅需登录，不在此表

    // ===== 菜单管理 =====
    ("GET", "/system/menu/list", "system:menu:list"),
    ("GET", "/system/menu/{id}", "system:menu:query"),
    ("POST", "/system/menu", "system:menu:add"),
    ("PUT", "/system/menu", "system:menu:edit"),
    ("PUT", "/system/menu/updateSort", "system:menu:edit"),
    ("DELETE", "/system/menu/{id}", "system:menu:remove"),
    // treeselect / roleMenuTreeselect：仅需登录，不在此表

    // ===== 部门管理 =====
    ("GET", "/system/dept/list", "system:dept:list"),
    ("GET", "/system/dept/list/exclude/{deptId}", "system:dept:list"),
    ("GET", "/system/dept/{deptId}", "system:dept:query"),
    ("POST", "/system/dept", "system:dept:add"),
    ("PUT", "/system/dept", "system:dept:edit"),
    ("PUT", "/system/dept/updateSort", "system:dept:edit"),
    ("DELETE", "/system/dept/{deptId}", "system:dept:remove"),
    // treeselect：仅需登录，不在此表

    // ===== 租户管理（多租户 Phase 3：主键 tenantId，事实源 sys_tenant） =====
    ("GET", "/system/tenant/list", "system:tenant:list"),
    ("GET", "/system/tenant/package/options", "system:tenant:list"),
    // 套餐能力位（三层开关中间层）：读写走租户管理权限，服务层再校验仅平台操作者
    (
        "GET",
        "/system/tenant/package/{packageId}/features",
        "system:tenant:list",
    ),
    (
        "PUT",
        "/system/tenant/package/features",
        "system:tenant:edit",
    ),
    ("GET", "/system/tenant/{tenantId}", "system:tenant:query"),
    ("POST", "/system/tenant", "system:tenant:add"),
    ("PUT", "/system/tenant", "system:tenant:edit"),
    ("PUT", "/system/tenant/changeStatus", "system:tenant:edit"),
    ("PUT", "/system/tenant/restore/{tenantId}", "system:tenant:edit"),
    ("DELETE", "/system/tenant/{tenantId}", "system:tenant:remove"),

    // ===== 租户域名管理（多租户 Phase 3 域名链路：仅平台操作者可写，RBAC 之外服务层再校验） =====
    ("GET", "/system/tenant/domain/list", "system:tenant:domain:list"),
    ("POST", "/system/tenant/domain", "system:tenant:domain:add"),
    ("POST", "/system/tenant/domain/verify/{domainId}", "system:tenant:domain:verify"),
    ("PUT", "/system/tenant/domain/primary", "system:tenant:domain:edit"),
    ("PUT", "/system/tenant/domain/changeStatus", "system:tenant:domain:edit"),
    ("DELETE", "/system/tenant/domain/{domainId}", "system:tenant:domain:remove"),

    // ===== 租户自建导航 L3（批次 3 / MT-1：能力位 nav.l3 门控，服务层按档位+租户收窄） =====
    // perms 属平台专属前缀 `system:tenantMenu:`，仅由能力位 `nav.l3` 逐条解锁
    // （注册表 `governance::Item::unlocked`：view_only ⇒ list；full ⇒ add/edit/remove）。
    ("GET", "/system/tenant/menu/list", "system:tenantMenu:list"),
    ("GET", "/system/tenant/menu/options", "system:tenantMenu:list"),
    ("POST", "/system/tenant/menu", "system:tenantMenu:add"),
    ("PUT", "/system/tenant/menu", "system:tenantMenu:edit"),
    ("DELETE", "/system/tenant/menu/{l3Id}", "system:tenantMenu:remove"),

    // ===== 定时任务管理 =====
    ("GET", "/monitor/job/list", "monitor:job:list"),
    ("GET", "/monitor/job/{jobId}", "monitor:job:query"),
    ("POST", "/monitor/job", "monitor:job:add"),
    ("PUT", "/monitor/job", "monitor:job:edit"),
    ("PUT", "/monitor/job/changeStatus", "monitor:job:changeStatus"),
    ("PUT", "/monitor/job/run", "monitor:job:changeStatus"),
    ("DELETE", "/monitor/job/{jobId}", "monitor:job:remove"),
    ("POST", "/monitor/job/export", "monitor:job:export"),

    // ===== 定时任务日志 =====
    ("GET", "/monitor/jobLog/list", "monitor:job:list"),
    // G-09：运行统计报表（同 monitor:job:list 权限——报表是调度日志的聚合视图）
    ("GET", "/monitor/jobLog/stats", "monitor:job:list"),
    ("DELETE", "/monitor/jobLog/{jobLogIds}", "monitor:job:remove"),
    ("DELETE", "/monitor/jobLog/clean", "monitor:job:remove"),
    ("POST", "/monitor/jobLog/export", "monitor:job:export"),

    // ===== 字典管理 =====
    ("GET", "/system/dict/type/list", "system:dict:list"),
    ("GET", "/system/dict/type/optionselect", "system:dict:query"),
    ("GET", "/system/dict/type/{dictId}", "system:dict:query"),
    ("POST", "/system/dict/type", "system:dict:add"),
    ("PUT", "/system/dict/type", "system:dict:edit"),
    ("DELETE", "/system/dict/type/refreshCache", "system:dict:remove"),
    ("POST", "/system/dict/type/export", "system:dict:export"),
    ("DELETE", "/system/dict/type/{dictId}", "system:dict:remove"),
    ("GET", "/system/dict/data/list", "system:dict:list"),
    ("GET", "/system/dict/data/type/{dictType}", "system:dict:query"),
    ("GET", "/system/dict/data/{dictCode}", "system:dict:query"),
    ("POST", "/system/dict/data", "system:dict:add"),
    ("PUT", "/system/dict/data", "system:dict:edit"),
    ("DELETE", "/system/dict/data/{dictCode}", "system:dict:remove"),
    ("POST", "/system/dict/data/export", "system:dict:export"),

    // ===== 通知公告 =====
    ("GET", "/system/notice/list", "system:notice:list"),
    ("GET", "/system/notice/listTop", "system:notice:list"),
    ("GET", "/system/notice/readUsers/list", "system:notice:list"),
    ("GET", "/system/notice/{noticeId}", "system:notice:query"),
    ("POST", "/system/notice", "system:notice:add"),
    // markRead / markReadAll / markAllUnreadRead：标记本人已读为自助操作，仅需登录认证
    // 权限粒度由前端 v-hasPermi 控制按钮可见性，后端不做 RBAC 校验
    ("PUT", "/system/notice", "system:notice:edit"),
    ("DELETE", "/system/notice/{noticeId}", "system:notice:remove"),

    // ===== AI-01：AI 助手运行时配置（平台专属，handler 内 tenant_id==0 门控）=====
    // GET/PUT/test 同权限（管理页单权限模型）；GET 回显 api_key 掩码不泄露明文
    ("GET", "/system/aiConfig", "system:aiConfig:edit"),
    ("PUT", "/system/aiConfig", "system:aiConfig:edit"),
    ("POST", "/system/aiConfig/test", "system:aiConfig:edit"),
    // ===== G-11：OSS 存储配置（平台专属，handler 内 tenant_id==0 门控）=====
    // GET/PUT/test 同权限（管理页单权限模型）；GET 回显 secret_key 掩码不泄露明文
    ("GET", "/system/uploadConfig", "system:uploadConfig:edit"),
    ("PUT", "/system/uploadConfig", "system:uploadConfig:edit"),
    ("POST", "/system/uploadConfig/test", "system:uploadConfig:edit"),
    ("POST", "/system/uploadConfig/switchBackend", "system:uploadConfig:edit"),
    // DP-01：数据权限规则管理（挂角色生效——perms 与菜单 4117-4120 对齐）
    ("GET", "/system/dataRule/list", "system:dataRule:list"),
    ("GET", "/system/ai/history/admin/export", "monitor:aiHistory:list"),
    ("POST", "/system/dataRule", "system:dataRule:add"),
    // b239：编辑走 PUT（此前复用 POST ⇒ 只认 add，`edit` 角色的按钮是假入口）
    ("PUT", "/system/dataRule/{id}", "system:dataRule:edit"),
    ("DELETE", "/system/dataRule/{id}", "system:dataRule:remove"),    // AI-02：查询历史（本人=ai:chat 自查；管理视图=monitor:aiHistory:list 平台+租户管理员）
    ("GET", "/system/ai/history", "ai:chat"),
    ("DELETE", "/system/ai/history/{id}", "ai:chat"),
    ("GET", "/system/ai/history/admin", "monitor:aiHistory:list"),
    // AI-02 决策 2：重放本人历史（同 ai:chat——重放是面板子功能）
    ("POST", "/ai/replay", "ai:chat"),

    // ===== 参数配置 =====
    ("GET", "/system/config/list", "system:config:list"),
    // E-04 参数治理 UI：锁定键清单（平台专属，handler tenant_id=0 双保险）
    ("GET", "/system/config/governance-locked", "system:config:list"),
    ("GET", "/system/config/{configId}", "system:config:query"),
    // /system/config/configKey/{configKey} 需 system:config:query 权限，防止任意已登录用户读取敏感配置（P0-R81-003）
    ("GET", "/system/config/configKey/{configKey}", "system:config:query"),
    ("POST", "/system/config", "system:config:add"),
    ("PUT", "/system/config", "system:config:edit"),
    ("DELETE", "/system/config/refreshCache", "system:config:remove"),
    ("DELETE", "/system/config/{configId}", "system:config:remove"),
    ("POST", "/system/config/export", "system:config:export"),

    // ===== 岗位管理 =====
    ("GET", "/system/post/list", "system:post:list"),
    ("GET", "/system/post/{postId}", "system:post:query"),
    ("POST", "/system/post", "system:post:add"),
    ("PUT", "/system/post", "system:post:edit"),
    ("DELETE", "/system/post/{postId}", "system:post:remove"),
    ("POST", "/system/post/export", "system:post:export"),
    // ===== 回收站（b433）：软删恢复。===
    // 三个写/读入口各一键；**purge（物理删除）刻意独立成键**——它与 restore 的风险
    // 不同量级（restore 可被再次删除撤销，purge 不可逆），合成一个 `system:recycle:edit`
    // 会让"只该恢复"的角色顺手具备彻底删除能力。`common` 角色默认只拿 list。
    ("GET", "/system/recycle/tables", "system:recycle:list"),
    ("GET", "/system/recycle/policy", "system:recycle:list"),
    ("GET", "/system/recycle/list", "system:recycle:list"),
    ("POST", "/system/recycle/restore", "system:recycle:restore"),
    ("POST", "/system/recycle/purge", "system:recycle:purge"),
    // optionselect：仅需登录，不在此表

    // ===== 操作日志 =====
    ("GET", "/monitor/operlog/list", "monitor:operlog:list"),
    // 防篡改链校验（审计巡检）：批次十九收尾收紧为平台专属——校验返回全平台链
    // 统计（跨租户全局串联），租户可见即泄漏面；按钮 4181 平台专属前缀
    ("GET", "/monitor/operlog/verify-chain", "monitor:operlogArchive:verify"),
    // 归档锚点列表 + 归档下载（批次十九链感知保留）：平台专属前缀
    // monitor:operlogArchive:，PLATFORM_ONLY_PERM_PREFIXES 收口租户授权 +
    // handler 内 tenant_id=0 双保险
    (
        "GET",
        "/monitor/operlog/archive-anchors",
        "monitor:operlogArchive:verify",
    ),
    (
        "GET",
        "/monitor/operlog/archive/{anchorId}",
        "monitor:operlogArchive:download",
    ),
    ("DELETE", "/monitor/operlog/{operIds}", "monitor:operlog:remove"),
    ("DELETE", "/monitor/operlog/clean", "monitor:operlog:remove"),
    ("POST", "/monitor/operlog/export", "monitor:operlog:export"),

    // ===== 前端异常监控（Tier-S #1）=====
    // report 端点仅需登录（见 is_login_only_path），不在此表
    ("GET", "/monitor/frontendError/list", "monitor:frontendError:list"),
    ("GET", "/monitor/frontendError/stats", "monitor:frontendError:list"),
    ("GET", "/monitor/frontendError/{id}", "monitor:frontendError:list"),
    ("DELETE", "/monitor/frontendError/{id}", "monitor:frontendError:remove"),
    ("DELETE", "/monitor/frontendError/clean", "monitor:frontendError:remove"),

    // ===== 登录日志 =====
    ("GET", "/monitor/logininfor/list", "monitor:logininfor:list"),
    // logininfor/stats 为首页/仪表盘/工作台的登录统计聚合图表接口，
    // 权限对齐看板菜单口径 monitor:dashboard:list（m132）——普通用户可见首页图表（§5.34 F-T-05）
    ("GET", "/monitor/logininfor/stats", "monitor:dashboard:list"),
    ("DELETE", "/monitor/logininfor/{infoIds}", "monitor:logininfor:remove"),
    // 路由定义见 sys_logininfor_router.rs：实际方法为 POST（解锁操作有副作用，GET 不规范）
    ("POST", "/monitor/logininfor/unlock/{userName}", "monitor:logininfor:unlock"),
    ("DELETE", "/monitor/logininfor/clean", "monitor:logininfor:remove"),
    ("POST", "/monitor/logininfor/export", "monitor:logininfor:export"),

    // ===== 在线用户 =====
    // 路由定义见 monitor_online_router.rs：参数名为 {tokenHash}（P1-19 改造后从 tokenId 改为 tokenHash）
    ("GET", "/monitor/online/list", "monitor:online:list"),
    ("DELETE", "/monitor/online/{tokenHash}", "monitor:online:forceLogout"),
    // 批量强退：权限种子 monitor:online:batchLogout（按钮级权限，与单个强退同菜单）
    ("POST", "/monitor/online/batchLogout", "monitor:online:batchLogout"),

    // ===== 缓存监控 =====
    ("GET", "/monitor/cache", "monitor:cache:list"),
    ("GET", "/monitor/cache/getNames", "monitor:cache:list"),
    // hotKeys / prefixStats 与 getNames 同权（内存统计属只读监控，绑定列表查看权限）
    ("GET", "/monitor/cache/hotKeys", "monitor:cache:list"),
    ("GET", "/monitor/cache/prefixStats", "monitor:cache:list"),
    ("GET", "/monitor/cache/getKeys/{cacheName}", "monitor:cache:list"),
    ("GET", "/monitor/cache/getValue/{cacheName}/{cacheKey}", "monitor:cache:query"),
    // 缓存清除权限与 sys_menu 按钮种子 3022/3023 对齐（monitor:cache:clearName / clearKey）
    ("DELETE", "/monitor/cache/clearCacheName/{cacheName}", "monitor:cache:clearName"),
    ("DELETE", "/monitor/cache/clearCacheKey/{cacheKey}", "monitor:cache:clearKey"),
    // clearCacheAll 端点已从路由中移除（FLUSHDB 会误清业务键），权限映射随之删除

    // ===== 服务器监控 =====
    // 服务监控菜单(m112)已并入健康检查(m133)，该 API 由健康检查页面调用，权限对齐 monitor:health:list
    ("GET", "/monitor/server", "monitor:health:list"),
    // 数据库连接池监控：与 /monitor/server 同属平台运维面（健康检查页调用），
    // 复用同一权限键 monitor:health:list（种子已存在，菜单契约测试自动覆盖）
    ("GET", "/monitor/db-pool", "monitor:health:list"),
    // 管理端指标摘要（b138）：/metrics 走运维令牌（浏览器拿不到），健康页改读本端点，
    // 同属平台运维面与同一菜单，权限键沿用 monitor:health:list
    ("GET", "/monitor/metrics-summary", "monitor:health:list"),

    // ===== 可观测性监控（慢请求 / 错误聚合 / Redis 指标）=====
    // 慢请求面板（列表 + 聚合 + 清空）：查看共用 list，清空走写权限 remove（b93 N-92-1）。
    // 注意：MatchedPath 模板中连字符 "-" 原样保留（axum 不做 shell 转义）。
    ("GET", "/monitor/slow-sql/list", "monitor:slowSql:list"),
    ("GET", "/monitor/slow-sql/stats", "monitor:slowSql:list"),
    ("DELETE", "/monitor/slow-sql/clear", "monitor:slowSql:remove"),
    // 错误聚合面板（列表 + 统计 + 清空）与慢请求同属"运行监控"单一面板：
    // 查看共用 monitor:slowSql:list，清空与慢请求共用写权限 monitor:slowSql:remove。
    ("GET", "/monitor/error-log/list", "monitor:slowSql:list"),
    ("GET", "/monitor/error-log/stats", "monitor:slowSql:list"),
    ("DELETE", "/monitor/error-log/clear", "monitor:slowSql:remove"),
    // b631：链路追踪沿用运行监控观测面权限族（查看 list / 清空 remove）
    ("GET", "/monitor/trace/list", "monitor:slowSql:list"),
    ("GET", "/monitor/trace/{traceId}", "monitor:slowSql:list"),
    ("DELETE", "/monitor/trace/clear", "monitor:slowSql:remove"),
    // Redis 运行指标：与缓存监控同权（monitor:cache:list），复用缓存菜单入口
    ("GET", "/monitor/redis/stats", "monitor:cache:list"),

    // ===== 实时日志监控 =====
    // 菜单 menu_id=135 (实时日志) 在系统监控目录下，perms=monitor:log:list
    ("GET", "/monitor/log/files", "monitor:log:list"),
    ("GET", "/monitor/log/tail", "monitor:log:list"),

    // ===== 代码生成 =====
    ("GET", "/tool/gen/list", "tool:gen:list"),
    ("GET", "/tool/gen/db/list", "tool:gen:list"),
    ("GET", "/tool/gen/{tableId}", "tool:gen:query"),
    ("POST", "/tool/gen/importTable", "tool:gen:import"),
    ("POST", "/tool/gen/createTable", "tool:gen:edit"),
    ("PUT", "/tool/gen", "tool:gen:edit"),
    ("DELETE", "/tool/gen/{tableId}", "tool:gen:remove"),
    ("GET", "/tool/gen/preview/{tableId}", "tool:gen:preview"),
    ("GET", "/tool/gen/genCode/{tableName}", "tool:gen:code"),
    // P0-4 修复：synchDb 路由实际注册为 POST（见 tool_gen_router.rs:37），
    // 原映射为 GET 导致权限校验被绕过（get_required_perm 返回 None）
    ("POST", "/tool/gen/synchDb/{tableName}", "tool:gen:edit"),
    // P1-6 修复：batchGenCode 批量生成代码未映射权限，任意登录用户可调用
    ("GET", "/tool/gen/batchGenCode", "tool:gen:code"),

    // ===== 在线 HTTP 调试器 =====
    // 权限对齐 sys_menu 迁移种子（tool/http-debugger/index 页面，perms=tool:httpDebug:list，
    // 见 m20260819_000002_http_debugger_menu）。执行与查看同权，避免开发/运维自行加按钮。
    ("POST", "/tool/http-debug/execute", "tool:httpDebug:list"),

    // ===== 报表看板（配置化只读报表 v1）=====
    // 权限对齐 sys_menu 迁移种子（tool/reportBoard/index 页面，C 4130 / F 4131，
    // 见 m20261003_000006_report_board）。读操作统一 list 权限，写操作统一 save 权限。
    ("GET", "/tool/report-board/list", "tool:reportBoard:list"),
    ("GET", "/tool/report-board/{boardId}", "tool:reportBoard:list"),
    ("GET", "/tool/report-board/sources", "tool:reportBoard:list"),
    ("GET", "/tool/report-board/data/{sourceKey}", "tool:reportBoard:list"),
    ("POST", "/tool/report-board", "tool:reportBoard:save"),
    ("PUT", "/tool/report-board/{boardId}", "tool:reportBoard:save"),
    ("DELETE", "/tool/report-board/{boardId}", "tool:reportBoard:save"),

    // ===== 文件管理 =====
    ("GET", "/system/file/list", "system:file:list"),
    // 上传权限对齐 sys_menu 按钮种子 3012（system:file:upload，见 m20260802_000004），
    // 此前用 system:file:add 但菜单只有 upload，导致该权限永远无法被角色授予
    ("POST", "/system/file/upload", "system:file:upload"),
    ("DELETE", "/system/file/delete", "system:file:remove"),
    // 批量打包下载与单文件下载同一权限（本质同属读取存储对象并回传）
    ("POST", "/system/file/batch-download", "system:file:download"),
    // Office 在线预览（b629）：同样属"读取存储对象内容"，沿用下载权限，不新增权限点
    ("GET", "/system/file/preview", "system:file:download"),

    // ===== 数据备份恢复 =====
    ("GET", "/system/backup/list", "system:backup:list"),
    ("GET", "/system/backup/{backupId}", "system:backup:query"),
    ("POST", "/system/backup", "system:backup:add"),
    ("POST", "/system/backup/restore/{backupId}", "system:backup:edit"),
    // 批次 2（MT-7 权限粒度化）：下载**独立**成 perms。
    // 原与"详情查询"共用 `system:backup:query` ⇒ 授予 query 等于授予整库下载；
    // 拆分后能力位 `backup.visibility` 才能安全地把只读子集（`view_only` 档）下放给租户、
    // 并把下载面单独留在 `full` 档（服务层再按
    // `backup_type='tenant_export' AND tenant_id=自己` 行级收窄）。
    ("GET", "/system/backup/download/{backupId}", "system:backup:download"),
    // 租户数据包导出（F-2）：平台为**指定租户**导出，独立 perms（不复用只读 query）
    (
        "POST",
        "/system/backup/tenant-export/{tenantId}",
        "system:backup:export",
    ),
    // 租户**自助**导出（批次 2）：无租户参数，服务层强制用操作者所属租户
    // ⇒ 不存在"传他租户 id"的越权面；由能力位 `backup.tenant_self_export` 门控
    (
        "POST",
        "/system/backup/self-export",
        "system:backup:export",
    ),
    ("DELETE", "/system/backup/{backupId}", "system:backup:remove"),

    // ===== 任务进度中心 =====
    ("GET", "/system/task/list", "system:task:list"),
    ("GET", "/system/task/{taskId}", "system:task:query"),
    ("DELETE", "/system/task/{taskId}", "system:task:remove"),
    // b172：回放任务→录制引用。挂 system:task:list——能看见任务行的人就能拿引用
    // （引用只含指路四字段；步骤明细仍由 tool:recording 族另行把关）
    (
        "GET",
        "/system/task/{taskId}/replay-ref",
        "system:task:list",
    ),
    // b640：异步任务取消/重试。取消/重试是写操作，路由挂任务管理写权限
    // system:task:remove（只读观察者不可操作）；归属（创建者或非 PAT 超管）与重试时
    // 当前操作者的模块权限/字段白名单在 async_task_control 服务层精确判定。
    (
        "POST",
        "/system/task/{taskId}/cancel",
        "system:task:remove",
    ),
    (
        "POST",
        "/system/task/{taskId}/retry",
        "system:task:remove",
    ),
    // b632：通用异步大导出。路由权限只挂 system:task:list（任务中心可见性）；
    // 提交接口的真正模块导出权限（monitor:operlog:export 等）在 service 内按模块键
    // 走 effective_perm_allows 判定，下载接口另在 handler 内验任务创建者/超管归属。
    ("POST", "/system/async-task/submit", "system:task:list"),
    (
        "GET",
        "/system/async-task/{taskId}/download",
        "system:task:list",
    ),
    // b636/b637/b638/b639：通用异步导入。四个端点覆盖多模块（user/post/dict_type/dict_data/dept/role/config），
    // 路由模板无法携带真实模块值 ⇒ PERM_ROUTE_TABLE 仍登记一个代表键满足契约测试，
    // 中间件实际按 `AsyncImportModule::route_permissions()` 的模块基础权限集合作
    // any-of 放行（用户导入 / 岗位新增 / 字典新增 / 部门新增 / 角色新增）；service 内再按真实
    // 模块与覆盖更新所需的 `:edit` 权限精确判定 + PAT scope。报告下载另在 handler 内验
    // 任务创建者/超管归属。
    (
        "POST",
        "/system/async-import/{module}/template",
        "system:user:import",
    ),
    (
        "GET",
        "/system/async-import/{module}/template-fields",
        "system:user:import",
    ),
    (
        "POST",
        "/system/async-import/{module}/precheck",
        "system:user:import",
    ),
    (
        "POST",
        "/system/async-import/{module}/submit",
        "system:user:import",
    ),
    (
        "GET",
        "/system/async-import/report/{taskId}",
        "system:user:import",
    ),

    // ===== API 限流配置 =====
    // P0-3 修复：原完全缺失权限映射，任意登录用户可增删改限流规则，
    // 可禁用登录接口限流导致暴力破解。权限标识对齐 sys_menu 表 rateLimit 菜单 perms 字段。
    ("GET", "/system/rateLimit/list", "system:rateLimit:list"),
    ("GET", "/system/rateLimit/{id}", "system:rateLimit:query"),
    ("POST", "/system/rateLimit", "system:rateLimit:add"),
    ("PUT", "/system/rateLimit", "system:rateLimit:edit"),
    ("DELETE", "/system/rateLimit/{id}", "system:rateLimit:remove"),
    ("POST", "/system/rateLimit/export", "system:rateLimit:export"),

    // ===== 消息渠道与模板管理 =====
    // 权限标识对齐 sys_menu 迁移种子（140 目录 / 141 渠道 / 142 模板 / 143 记录 及按钮 3101-3123，见 m20260818_000002_msg_module）
    ("GET", "/system/msg/channel/list", "system:msg:channel:list"),
    // 渠道详情与列表同权（msg 菜单仅注册 add/edit/remove/test，无独立 query 按钮）
    ("GET", "/system/msg/channel/{channelId}", "system:msg:channel:list"),
    ("POST", "/system/msg/channel", "system:msg:channel:add"),
    ("PUT", "/system/msg/channel", "system:msg:channel:edit"),
    ("DELETE", "/system/msg/channel/{channelId}", "system:msg:channel:remove"),
    ("POST", "/system/msg/channel/test/{channelId}", "system:msg:channel:test"),
    ("GET", "/system/msg/template/list", "system:msg:template:list"),
    // 模板详情与列表同权（msg 菜单仅注册 add/edit/remove，无独立 query 按钮）
    ("GET", "/system/msg/template/{templateId}", "system:msg:template:list"),
    ("POST", "/system/msg/template", "system:msg:template:add"),
    ("PUT", "/system/msg/template", "system:msg:template:edit"),
    ("DELETE", "/system/msg/template/{templateId}", "system:msg:template:remove"),
    ("GET", "/system/msg/log/list", "system:msg:log:list"),
    ("POST", "/system/msg/log/export", "system:msg:log:list"),
    ("DELETE", "/system/msg/log/{logIds}", "system:msg:log:remove"),
    ("DELETE", "/system/msg/log/clean", "system:msg:log:clean"),
    // 直接发送 / 重试 / 标记重试 / 批量重试均为"消息发出"类操作，统一对齐 log:retry 按钮权限（3123）
    ("POST", "/system/msg/send", "system:msg:log:retry"),
    ("POST", "/system/msg/log/retry/{logIds}", "system:msg:log:retry"),
    ("POST", "/system/msg/log/retryPending/{batch}", "system:msg:log:retry"),
    ("POST", "/system/msg/log/markPending/{logIds}", "system:msg:log:retry"),

    // ===== 第三方登录 / OAuth2 / OIDC =====
    // 权限对齐 sys_menu 迁移种子（145 目录 / 146 页面 perms=system:oauth:provider:list，
    // 按钮 3261-3264 分别为 add/edit/remove/toggle，见 m20260819_000001_oauth_module）
    ("GET", "/system/oauth/provider/list", "system:oauth:provider:list"),
    // 详情查询与列表查看同权（无独立 query 按钮，页面以 list 为准）
    ("GET", "/system/oauth/provider/{providerId}", "system:oauth:provider:list"),
    ("POST", "/system/oauth/provider", "system:oauth:provider:add"),
    ("PUT", "/system/oauth/provider", "system:oauth:provider:edit"),
    // 参数名须与 router/sys_oauth_router.rs 注册**逐字一致**：该行曾误写 `{providerIds}`（复数），
    // 与路由 `{providerId}` 不匹配 ⇒ 查表失败静默 fail-open（deny_by_default=false 时整体绕过 RBAC）
    ("DELETE", "/system/oauth/provider/{providerId}", "system:oauth:provider:remove"),
    ("PUT", "/system/oauth/provider/{providerId}/status", "system:oauth:provider:toggle"),

    // ===== 单点登录 / OIDC Provider 客户端管理 =====
    // 权限对齐 sys_menu 迁移种子（145 目录 / 147 页面 perms=system:oauth:client:list，
    // 按钮 3265-3268 分别为 add/edit/remove/toggle，见 m20260922_000001_sso_module）。
    // 路由参数名与 sso_router 完全一致：详情/删除均为 /system/oauth/client/{id}。
    ("GET", "/system/oauth/client/list", "system:oauth:client:list"),
    ("GET", "/system/oauth/client/{id}", "system:oauth:client:list"),
    ("POST", "/system/oauth/client", "system:oauth:client:add"),
    ("PUT", "/system/oauth/client", "system:oauth:client:edit"),
    ("DELETE", "/system/oauth/client/{id}", "system:oauth:client:remove"),
    ("PUT", "/system/oauth/client/{id}/status", "system:oauth:client:toggle"),
    // SSO D9：client_secret 轮换与"结束读取期"均属**凭据编辑**语义，复用 `edit` 权限，
    // 不新造 perm ⇒ 不会产生"菜单无此按钮但接口可用"或"菜单可见但 403"的假入口。
    (
        "POST",
        "/system/oauth/client/{id}/rotate-secret",
        "system:oauth:client:edit",
    ),
    (
        "DELETE",
        "/system/oauth/client/{id}/rotate-secret",
        "system:oauth:client:edit",
    ),

    // ===== 报表中心 + 定时订阅推送 =====
    // 权限标识与 sys_menu 迁移种子（m20260819_000003_report_module）对齐：
    // 报表定义 system:report:list/query/add/edit/remove/status/preview
    // 报表订阅 system:report:sub:list/query/add/edit/remove/status/run
    ("GET", "/system/report/list", "system:report:list"),
    // 详情与列表查看同权（无独立 query 按钮，页面以 list 为准）
    ("GET", "/system/report/{reportId}", "system:report:list"),
    ("POST", "/system/report", "system:report:add"),
    ("PUT", "/system/report", "system:report:edit"),
    ("DELETE", "/system/report/{reportId}", "system:report:remove"),
    ("PUT", "/system/report/{reportId}/status", "system:report:status"),
    ("POST", "/system/report/{reportId}/preview", "system:report:preview"),
    ("GET", "/system/report/sub/list", "system:report:sub:list"),
    // 订阅详情与列表同权
    ("GET", "/system/report/sub/{subId}", "system:report:sub:list"),
    ("POST", "/system/report/sub", "system:report:sub:add"),
    ("PUT", "/system/report/sub", "system:report:sub:edit"),
    ("DELETE", "/system/report/sub/{subId}", "system:report:sub:remove"),
    ("PUT", "/system/report/sub/{subId}/status", "system:report:sub:status"),
    ("POST", "/system/report/sub/{subId}/run", "system:report:sub:run"),

    // ===== WebHook 事件订阅 =====
    // 权限标识与 sys_menu 迁移种子（m20260820_000002_web_hook_module）对齐：
    // 回调配置 system:webHook:list/query/add/edit/remove/status/test
    // 推送记录 system:webHook:log:list/query/remove/clean/retry
    ("GET", "/monitor/webHook/list", "system:webHook:list"),
    // 导出与回调查询同权（无独立导出按钮，复用 3531 query）
    ("POST", "/monitor/webHook/export", "system:webHook:query"),
    ("PUT", "/monitor/webHook/{id}/status", "system:webHook:status"),
    ("POST", "/monitor/webHook/{id}/test", "system:webHook:test"),
    // 详情与列表查看同权（无独立 query 按钮，页面以 list 为准）
    ("GET", "/monitor/webHook/{id}", "system:webHook:list"),
    ("DELETE", "/monitor/webHook/{id}", "system:webHook:remove"),
    ("POST", "/monitor/webHook", "system:webHook:add"),
    ("PUT", "/monitor/webHook", "system:webHook:edit"),
    ("GET", "/monitor/webHook/log/list", "system:webHook:log:list"),
    // 推送记录导出与记录查询同权
    ("POST", "/monitor/webHook/log/export", "system:webHook:log:query"),
    ("DELETE", "/monitor/webHook/log/clean", "system:webHook:log:clean"),
    ("POST", "/monitor/webHook/log/dead-letter/retry", "system:webHook:log:retry"),
    ("POST", "/monitor/webHook/log/{ids}/retry", "system:webHook:log:retry"),
    // 记录详情与列表同权
    ("GET", "/monitor/webHook/log/{id}", "system:webHook:log:list"),
    ("DELETE", "/monitor/webHook/log/{id}", "system:webHook:log:remove"),

    // ===== WebHook 事件目录（开放域 m20261003_000002_webhook_event）=====
    // 权限标识与 sys_menu 种子 menu_id 3562/3563/3564 对齐：
    // 事件目录 system:webhook:event:list、测试发送 system:webhook:test-send、
    // 目录停用启用 system:webhook:event:edit（m20261004_000002_webhook_event_edit）
    ("GET", "/system/webhook/event/list", "system:webhook:event:list"),
    (
        "PUT",
        "/system/webhook/event/{id}/enabled",
        "system:webhook:event:edit",
    ),
    ("POST", "/system/webhook/{id}/test-send", "system:webhook:test-send"),

    // ===== 告警规则引擎（m20261003_000003_alert_rule）=====
    // 权限标识与 sys_menu 种子 menu_id 4110-4114 对齐：
    // monitor:alert:list/query/add/edit/remove（平台专属面，整组 platform_only_guard）
    ("GET", "/monitor/alert/list", "monitor:alert:list"),
    // 导出与列表同权（无独立导出按钮，复用 4110 list）
    ("POST", "/monitor/alert/export", "monitor:alert:list"),
    ("GET", "/monitor/alert/{id}", "monitor:alert:query"),
    ("POST", "/monitor/alert", "monitor:alert:add"),
    ("PUT", "/monitor/alert", "monitor:alert:edit"),
    // 启停切换与手动评估均为编辑语义（复用 4113 edit）
    ("PUT", "/monitor/alert/changeEnabled", "monitor:alert:edit"),
    ("POST", "/monitor/alert/{id}/evaluate", "monitor:alert:edit"),
    ("DELETE", "/monitor/alert/{id}", "monitor:alert:remove"),

    // ===== 可插拔 MQ 管理面（b684 / 路线图 M5，m20261230_000002_mq_menu）=====
    // 权限标识与 sys_menu 种子 menu_id 4220-4221 对齐：
    // monitor:mq:list（概览/列表）、monitor:mq:replay（死信人工重放）；
    // monitor:mq: 前缀在 PLATFORM_ONLY_PERM_PREFIXES 内（平台专属面，整组 platform_only_guard）。
    ("GET", "/monitor/mq/overview", "monitor:mq:list"),
    ("GET", "/monitor/mq/outbox/list", "monitor:mq:list"),
    ("POST", "/monitor/mq/outbox/replay", "monitor:mq:replay"),

    // ===== 审计变更留痕（m20261003_000001_audit_change）=====
    // 权限标识与 sys_menu 种子 menu_id 4000-4002 对齐：
    // 变更留痕 system:audit-change:list、变更查询 query、变更导出 export
    ("GET", "/system/audit-change/list", "system:audit-change:list"),
    ("GET", "/system/audit-change/{id}", "system:audit-change:query"),
    ("GET", "/system/audit-change/export", "system:audit-change:export"),

    // ===== 审计日志大屏 =====
    // 权限标识与 sys_menu 菜单 120 (审计大屏) 的 perms=monitor:audit:list 对齐
    ("GET", "/monitor/operlog/stats", "monitor:audit:list"),
    // 合规报告与审计大屏共享 monitor:audit:list 权限
    ("GET", "/monitor/operlog/compliance-report", "monitor:audit:list"),
    // 异常操作告警状态检测，与审计大屏共享监控查看权限
    ("GET", "/monitor/operlog/alarm-status", "monitor:audit:list"),
    // 操作日志类型统计（dashboard 首页图表专用聚合接口，与 /dashboard/stats 一致使用看板查看权限）
    ("GET", "/monitor/operlog/stats-by-type", "monitor:dashboard:list"),

    // ===== IP 归属地库管理 =====
    // 菜单 menu_id=121 (IP 库管理) 在系统监控目录下，perms=monitor:iplocation:list
    ("GET", "/system/ipLocation/status", "monitor:iplocation:list"),
    ("GET", "/system/ipLocation/config", "monitor:iplocation:list"),
    ("PUT", "/system/ipLocation/config", "monitor:iplocation:edit"),
    ("POST", "/system/ipLocation/update", "monitor:iplocation:edit"),
    ("POST", "/system/ipLocation/reload", "monitor:iplocation:edit"),
    ("POST", "/system/ipLocation/reloadXdb", "monitor:iplocation:edit"),

    // ===== 通用文件上传/下载 =====
    // /common/upload 权限对齐文件管理按钮 system:file:upload（种子 3012），避免任意登录用户可上传
    ("POST", "/common/upload", "system:file:upload"),
    // G-10：分片上传/断点续传（与单文件上传同权限——同一能力入口的两种传输形态）
    ("POST", "/common/upload/chunk/init", "system:file:upload"),
    ("POST", "/common/upload/chunk/part", "system:file:upload"),
    ("GET", "/common/upload/chunk/session/{sessionId}", "system:file:upload"),
    ("POST", "/common/upload/chunk/complete", "system:file:upload"),
    ("DELETE", "/common/upload/chunk/{sessionId}", "system:file:upload"),
    // E2-c：/common/download 收紧为 system:file:download（种子 3013，m20260802_000004
    // 已插入且授权 common 角色，存量库不会 403）。文件管理页下载按钮（前端
    // v-hasPermi=['system:file:download']）实际走本端点（download.name() 插件唯一调用点），
    // 此前仅登录即可访问，与前端按钮权限门控脱节（越权下载窗口）。
    ("GET", "/common/download", "system:file:download"),
    // /common/download/resource 前端无调用点（download.resource() 插件保留），维持仅登录
    // E2-c 备注：system:file:copy（种子 3014）为纯前端能力——复制链接走
    // navigator.clipboard，不发起后端请求，无路由可登记校验；若未来出现
    // copy 相关后端端点，须同步登记该 perm。

    // ===== 仪表盘统计 =====
    // 数据看板为所有登录用户默认首页，权限对齐看板菜单 perms=monitor:dashboard:list（m132）
    // 此前误用已删除的 monitor:server:list，导致非超管用户看板统计全部 403
    ("GET", "/dashboard/stats", "monitor:dashboard:list"),
    ("GET", "/dashboard/user-stats", "monitor:dashboard:list"),

    // ===== 个人访问令牌管理（Tier-S #3，管理员统一查看 / 吊销）=====
    ("GET", "/monitor/pat/list", "monitor:pat:list"),
    ("DELETE", "/monitor/pat/{patId}", "monitor:pat:revoke"),

    // ===== 审批工作流（方案 B′；管理视图；个人数据接口走仅登录白名单）=====
    ("GET", "/system/flow/list", "system:flow:list"),
    // 导出（W-11）：复用列表权限键——可见范围与 list 完全一致（租户 + data_scope），
    // 避免"列表看不到但导出能拿到"的数据泄露旁路
    ("POST", "/system/flow/export", "system:flow:list"),
    // ===== 操作录制与回放（b147）=====
    //
    // 权限切分口径：
    // - `list` / `query`：看。录制内容含真实业务请求体，看得见就等于看得见业务数据形状，
    //   因此详情单独一个键，不与 list 复用。
    // - `edit`：改步骤（追加/删除/清空）。**回放用的是编辑后的内容**，所以编辑权实质
    //   等于"决定下一跑会执行什么"，必须与 `replay` 分开授予。
    // - `replay`：真执行。这是唯一会改变业务数据的键。
    // - `export`：把步骤导出成脚本带走（数据出口，与 `system:backup:` 同一性质的判断）。
    ("GET", "/tool/recording/list", "tool:recording:list"),
    ("GET", "/tool/recording/{recordingId}", "tool:recording:query"),
    ("POST", "/tool/recording", "tool:recording:add"),
    // 导入 = 新增一条录制；它写的是"将来会被真执行"的内容，故沿用 add 而不是 edit
    ("POST", "/tool/recording/import", "tool:recording:add"),
    ("PUT", "/tool/recording", "tool:recording:edit"),
    ("DELETE", "/tool/recording/{recordingId}", "tool:recording:remove"),
    ("POST", "/tool/recording/{recordingId}/steps", "tool:recording:edit"),
    ("DELETE", "/tool/recording/{recordingId}/steps", "tool:recording:edit"),
    (
        "PUT",
        "/tool/recording/{recordingId}/steps/{stepId}",
        "tool:recording:edit",
    ),
    (
        "DELETE",
        "/tool/recording/{recordingId}/steps/{stepId}",
        "tool:recording:edit",
    ),
    (
        "POST",
        "/tool/recording/{recordingId}/replay",
        "tool:recording:replay",
    ),
    // 命令 execute = 触发一次回放，与直接回放同键；走 middleware 而非 handler 手动判定，
    // 保证 PAT scope 交集 / 非 PAT 超管短路口径与直接回放逐字一致（b320 PAT 绕过修复）。
    (
        "POST",
        "/tool/recording-command/{commandId}/execute",
        "tool:recording:replay",
    ),
    (
        "POST",
        "/tool/recording/{recordingId}/export",
        "tool:recording:export",
    ),
    ("GET", "/tool/recording/{recordingId}/runs", "tool:recording:query"),
    (
        "GET",
        "/tool/recording/{recordingId}/runs/{runId}",
        "tool:recording:query",
    ),
];

/// 根据 HTTP 方法和匹配路径返回所需权限标识。
/// 不在此表中的路由视为仅需登录，不需细粒度权限。
///
/// 权限标识对齐前端菜单表的 perms 字段。
///
/// **HEAD 归一（b478）**：axum 的 `get()` 同时服务 `GET` 与 `HEAD`（`HEAD` 语义上就是
/// "GET 但不回 body"，框架在 handler 返回后丢弃 body）。但本表与
/// [`is_login_only_path`] 只登记了 `GET` ⇒ 一条 `HEAD /getInfo` 在
/// `deny_by_default=true`（生产默认）下会落进"未登记 + 不在白名单"分支被 **403**，
/// 且每条都刷一条 `<unmapped>` 审计。存活探测 / CDN 预检 / 部分 HTTP 客户端
/// 会用 HEAD，表现为"GET 正常、HEAD 全 403"——一个只影响探测器的诡异故障。
///
/// 归一而不是在两张表里各加一遍 HEAD 条目：后者的维护成本是两倍，且新增路由
/// 只会写 GET（没人会想到补 HEAD），缺陷必然复发。
fn normalize_method_for_perm(method: &str) -> &str {
    if method == "HEAD" { "GET" } else { method }
}

pub(crate) fn get_required_perm(method: &str, path: &str) -> Option<&'static str> {
    let method = normalize_method_for_perm(method);
    PERM_ROUTE_TABLE
        .iter()
        .find_map(|(m, p, perm)| (*m == method && *p == path).then_some(*perm))
}

/// handler 层逐键权限判定的**单一事实源**（b320）。
///
/// middleware §5-6 与"仅登录白名单 + handler 内手动判权限"的读侧入口（global-search
/// 逐域、flow task_detail 管理视图）共用同一谓词：
/// - 非 PAT：超管 `*:*:*` 短路，否则精确命中；
/// - PAT：**不享超管短路**——用户权限命中 **且** 令牌 scope 按段通配覆盖（两者取交集），
///   否则超管属主的受限令牌可借 handler 手动判定绕过自身 scope（与 execute 入
///   PERM_ROUTE_TABLE 同一修复判据，读侧副本在此一并收口）。
///
/// middleware 侧 `permission_middleware` 的最终闸直接调用本函数，保证两侧口径
/// 不可能漂移（改判据只改这一处）。
pub(crate) fn effective_perm_allows(
    pat_scopes: Option<&[String]>,
    permissions: &[String],
    perm: &str,
) -> bool {
    let user_has = permissions.iter().any(|p| p == "*:*:*" || p == perm);
    let scope_ok = match pat_scopes {
        Some(scopes) => crate::service::sys_pat_service::scope_allows(scopes, perm),
        None => true,
    };
    user_has && scope_ok
}

/// 非 PAT 平台超管判定（异步导出/导入的任务归属旁路单一事实源：仅任务创建者或
/// 平台超管可下载/取消/重试，PAT 一律不享该旁路）。
///
/// 超管语义仍只由 [`effective_perm_allows`] 承载；三处任务归属入口（异步导出下载、
/// 导入报告下载、任务取消/重试）统一调用本函数，避免各自手写权限串比较绕过 PAT scope。
pub(crate) fn is_platform_superadmin(
    pat_scopes: Option<&[String]>,
    permissions: &[String],
) -> bool {
    pat_scopes.is_none() && effective_perm_allows(None, permissions, "*:*:*")
}

/// 返回路由权限映射表中出现的全部权限标识（去重、排序），供契约测试与 sys_menu.perms 比对。
///
/// 这是权限契约测试（integration_tests/menu_perm_contract.rs）的单一数据源：
/// 断言「后端所需权限订阅 ⊆ sys_menu.perms」，确保每个受保护能力都能被菜单/角色授予。
/// 仅测试构建使用（integration_tests 挂在 `#[cfg(test)]`），避免正常构建 dead_code 告警。
#[cfg(test)]
pub(crate) fn all_required_perm_keys() -> std::collections::BTreeSet<&'static str> {
    PERM_ROUTE_TABLE.iter().map(|(_, _, perm)| *perm).collect()
}

/// 仅登录白名单（deny_by_default 模式下用于区分"合法仅登录路由"与"漏登记权限映射"）
///
/// 这些路由在 `get_required_perm` 中返回 `None`（仅需登录认证，无细粒度 RBAC 权限），
/// 属于既有设计：下拉树、个人中心、标记已读、登录态相关接口等。
///
/// 当 `permission_deny_by_default=true`（生产 fail-closed）时，未登记权限映射的受保护路由
/// 默认拒绝（403），仅本表所列"明确仅登录"路由放行，防止新增路由漏登记权限导致越权。
///
/// 维护约定：若某路由确为"仅登录"（无需 RBAC），必须同时在此登记，
/// 否则开启 `deny_by_default` 后该接口会被误拦截（403）。
///
/// **HEAD 归一（b478）**：与 [`get_required_perm`] 同一理由——`HEAD` 由 axum 的
/// `get()` 服务，但本表只登记 `GET`。不归一的话 `HEAD /getInfo` 在
/// `deny_by_default=true` 下 403。归一点收敛在 [`normalize_method_for_perm`]，
/// 两张表共用同一份判据（不各写一遍）。
pub(crate) fn is_login_only_path(method: &str, path: &str) -> bool {
    let method = normalize_method_for_perm(method);
    matches!(
        (method, path),
        // ===== 登录态相关（protected_auth_routes，需 auth 无需 RBAC）=====
        ("POST", "/logout")
            | ("GET", "/getInfo")
            | ("GET", "/getRouters")
            | ("POST", "/unlockscreen")
        // ===== 通用下载（E2-c：/common/download 已收紧为 system:file:download，
        // 移出仅登录白名单；resource 版本前端无调用点，维持仅登录）=====
            | ("GET", "/common/download/resource")
        // ===== 全局搜索（跨 10 个白名单实体域：单一 RBAC 键语义不成立，故仅登录；
        // 数据安全由 handler 内逐域权限检查（对齐各域 *:list）+ 租户隔离兜底，
        // 取舍说明见 handler/common_search_handler.rs 模块注释）=====
            | ("GET", "/common/global-search")
        // ===== 字段级权限：当前操作者生效的隐藏字段集（每个登录用户都要拿自己的
        // 隐藏集驱动列表动态列；fail-safe 语义=关闭/白名单外/管理员恒空数组，
        // 见 handler/sys_role_field_perm_handler.rs get_field_hidden）=====
            | ("GET", "/system/user/field-hidden")
        // ===== 个人中心（仅本人操作，仅需登录）=====
            | ("GET", "/system/user/profile")
            | ("PUT", "/system/user/profile")
            | ("PUT", "/system/user/profile/updatePwd")
            | ("POST", "/system/user/profile/avatar")
            | ("GET", "/system/user/deptTree")
        // ===== 个人消息偏好 / 免打扰 / 筛选方案（仅本人操作，仅需登录）=====
            | ("GET", "/system/profile/pref")
            | ("PUT", "/system/profile/pref")
            | ("GET", "/system/profile/filter-schemes")
            | ("POST", "/system/profile/filter-schemes")
            | ("GET", "/system/profile/filter-schemes/shared")
            | ("GET", "/system/profile/filter-schemes/share-options")
            | ("POST", "/system/profile/filter-schemes/transfer")
            | ("DELETE", "/system/profile/filter-schemes/{schemeId}")
            | ("GET", "/system/profile/ai-favorites")
            | ("POST", "/system/profile/ai-favorites")
            | ("DELETE", "/system/profile/ai-favorites/{favoriteId}")
            | ("GET", "/system/profile/import-template-prefs")
            | ("PUT", "/system/profile/import-template-prefs/{module}")
            | ("GET", "/system/profile/export-templates")
            | ("GET", "/system/profile/export-templates/shared")
            | ("POST", "/system/profile/export-templates")
            | ("DELETE", "/system/profile/export-templates/{templateId}")
            | ("GET", "/system/profile/export-presets/share-options")
            | ("GET", "/system/profile/export-subscriptions")
            | ("GET", "/system/profile/export-subscriptions/shared")
            | ("POST", "/system/profile/export-subscriptions")
            | ("DELETE", "/system/profile/export-subscriptions/{subId}")
            | ("POST", "/system/profile/export-subscriptions/{subId}/run")
            // b645：公开下载分享链接（仅当前登录用户本人签发/撤销；任务归属/超管在服务层复核）
            | ("GET", "/system/profile/download-shares")
            | ("POST", "/system/profile/download-shares")
            | ("DELETE", "/system/profile/download-shares/{shareId}")
            // b678：站内信收件人收件箱（仅当前登录用户本人；收件人由登录态决定，无 RBAC 权限键）
            | ("GET", "/system/profile/messages")
            | ("GET", "/system/profile/messages/unread-count")
            | ("POST", "/system/profile/messages/read/{logIds}")
            | ("POST", "/system/profile/messages/read-all")
        // ===== 录制快捷命令（仅个人 CRUD 仅登录；execute 走 PERM_ROUTE_TABLE
        //       的 tool:recording:replay——它触发真实回放写操作，必须与直接回放
        //       同一套 middleware 判定：非 PAT 超管短路 + PAT scope 交集，避免
        //       PAT 借"仅登录"白名单绕过 scope 约束）=====
            | ("GET", "/tool/recording-command/list")
            | ("POST", "/tool/recording-command")
            | ("PUT", "/tool/recording-command/{commandId}")
            | ("DELETE", "/tool/recording-command/{commandId}")
        // ===== 个人访问令牌自助管理（仅本人操作，仅需登录；PAT 本身被禁，见 is_pat_management_path）=====
            | ("GET", "/system/user/profile/tokens")
            | ("GET", "/system/user/profile/tokens/scopes")
            | ("GET", "/system/user/profile/tokens/policy")
            | ("POST", "/system/user/profile/tokens")
            | ("DELETE", "/system/user/profile/tokens/{patId}")
        // ===== 开放 API AK/SK 自助管理（仅本人 PAT；敏感操作另受独立限流约束）=====
            | ("POST", "/system/pat/{patId}/rotate-ak")
            | ("POST", "/system/pat/{patId}/revoke-ak")
        // ===== 下拉树 / 选项（仅登录）=====
            | ("GET", "/system/role/deptTree/{roleId}")
            | ("GET", "/system/menu/treeselect")
            | ("GET", "/system/menu/roleMenuTreeselect/{roleId}")
            | ("GET", "/system/dept/treeselect")
            | ("GET", "/system/post/optionselect")
        // ===== TOTP 多因子认证（个人自助操作，仅登录）=====
            | ("POST", "/system/user/totp/setup")
            | ("POST", "/system/user/totp/verify")
            | ("GET", "/system/user/totp/status")
            | ("POST", "/system/user/totp/disable")
        // ===== WebAuthn / Passkey 自助（本人操作，仅登录；能力位 auth.webauthn 门控）=====
        // 参数名须与 router/webauthn_router.rs 注册逐字一致（`{credId}`），
        // 否则 fail-closed 下自助删除会被误拦为 403。
            | ("POST", "/system/user/webauthn/register/start")
            | ("POST", "/system/user/webauthn/register/finish")
            | ("GET", "/system/user/webauthn/credentials")
            | ("DELETE", "/system/user/webauthn/credentials/{credId}")
        // ===== 公告标记已读（自助，仅登录）=====
            | ("POST", "/system/notice/markRead")
            | ("POST", "/system/notice/markReadAll")
            | ("POST", "/system/notice/markAllUnreadRead")
        // ===== 第三方登录绑定（自助管理本人绑定，仅登录）=====
            | ("GET", "/oauth2/my-bindings")
            | ("POST", "/oauth2/bind")
            | ("DELETE", "/oauth2/unbind")
        // ===== 单点登录授权同意（本人登录态下批准/拒绝，仅登录，无需 RBAC）=====
            | ("POST", "/sso/consent")
        // ===== 用户自助管理本人 SSO 授权（v2-I7：查看已授权应用 / 撤销同意，仅本人，无需 RBAC）=====
            | ("GET", "/system/user/profile/sso-grants")
            // 参数名须与 router/sso_router.rs 注册逐字一致（`{client_id}`，非 `{clientId}`），
            // 否则 fail-closed 下自助撤销授权会被误拦为 403
            | ("DELETE", "/system/user/profile/sso-grants/{client_id}")
        // ===== 前端异常/性能上报（任何已登录用户皆可上报，无需 RBAC，Tier-S #1）=====
            | ("POST", "/monitor/frontendError/report")
        // ===== 审批工作流个人数据接口（归属校验在 service 层：待办=assignee、我发起=applicant；V2-P0-2）=====
            | ("GET", "/system/flow/todo")
            | ("GET", "/system/flow/mine")
            | ("GET", "/system/flow/done")
            | ("GET", "/system/flow/pending-count")
            | ("GET", "/system/flow/task/{taskId}")
            | ("POST", "/system/flow/demo/submit")
            | ("POST", "/system/flow/graph/submit")
            | ("POST", "/system/flow/demo/{docId}/resubmit")
            | ("POST", "/system/flow/demo/{docId}/withdraw")
            | ("POST", "/system/flow/task/{taskId}/action")
            // 加签（W-3）：写动作，与 action 同口径（service 层归属 + PAT 校验）
            | ("POST", "/system/flow/task/{taskId}/countersign-add")
            | ("POST", "/system/flow/task/{taskId}/countersign-del")
        // ===== 个人会话管理（v5-N5：自助查看/注销本人会话，属主校验在 handler；仅登录）=====
            | ("GET", "/monitor/my-session/list")
            | ("DELETE", "/monitor/my-session/{tokenHash}")
        // ===== 个人登录记录（b426：自助查看本人登录历史，属主校验在 service；
        //       仅登录。与 my-session 对称——管理员面 `/monitor/logininfor/list`
        //       要求 monitor:logininfor:list 且按租户全量返回，低权用户既看不到自己的
        //       记录，复用又会把全租户日志下发到浏览器）=====
            | ("GET", "/monitor/my-login/list")
    )
}

/// Tier-S #3：判断某路径是否为“令牌管理类”路径（自助 + 管理端）。
///
/// 无论是否已登记权限映射，PAT 认证的请求一律禁止访问这些路径，防止一枚被窃的作用域令牌
/// 自我签发更宽的令牌、吊销他人令牌或续期。匹配使用路径前缀（覆盖 `{patId}` 参数化模板）。
fn is_pat_management_path(path: &str) -> bool {
    // v2-P0-C：`/sso/*` 受保护面（授权同意等）对 PAT 一律禁止——窄作用域的 PAT 不得代表用户
    // 批准 SSO 授权（否则等于用作用域令牌为第三方签发完整身份令牌，scope 逃逸）。
    // 公开的协议端点（/sso/authorize 等）不经过本中间件，不受影响。
    path.starts_with("/sso/")
        || path.starts_with("/system/user/profile/tokens")
        || path.starts_with("/system/pat")
        || path.starts_with("/monitor/pat")
        // b478：**认证器绑定面**同样是"凭证管理"，PAT 一律禁止。
        //
        // 病根：这几个端点在 `is_login_only_path` 里是"仅需登录"（不需要 RBAC 键），
        // 而 PAT 的作用域只约束 RBAC 键、不约束"仅登录"路由 ⇒ 一枚被缩权到
        // `["system:user:list"]` 的 PAT 照样能调它们。造成的链是：
        //   PAT（低权）→ POST /system/user/webauthn/register/finish 绑攻击者自己的 passkey
        //   → POST /login/webauthn/finish（公开端点）→ 拿到**该用户全权 JWT**
        // 即"作用域令牌自我扩权到完整会话"，正是本函数要防的事。
        // `/oauth2/bind` 同形：绑定第三方身份后可用该身份登录，绕过全部 scope。
        // TOTP 自助面（setup/verify/disable）同理——PAT 不得改第二因素。
        || path.starts_with("/system/user/webauthn/")
        || path.starts_with("/system/user/totp/")
        // b642：导出模板/定时订阅是「仅登录」自助入口，模块权限按账号当前 RBAC 复核；
        // PAT 的作用域只约束 RBAC 键，若不禁止，一枚被缩权到 user:list 的 PAT 可通过
        // `POST /system/profile/export-subscriptions/{id}/run` 触发 operlog 等超作用域导出。
        // 个人导出配置/触发面与凭证管理同口径，一律禁止 PAT 访问。
        || path.starts_with("/system/profile/export-")
        // b645：公开下载分享链接签发后可被任意匿名持有者下载，PAT 不得代签/扩大外带面
        || path.starts_with("/system/profile/download-shares")
        || path == "/oauth2/bind"
        || path == "/oauth2/unbind"
}

/// 租户管理开关（`[tenant].management` = false，单机模式）作用路径判定。
///
/// **语义演进（§5.21，2026-10-05）**：单机部署不存在租户概念 ⇒ `/system/tenant`
/// 前缀下的**全部**租户语义端点一律 403（含超管）——覆盖平台侧管理面
/// （list/package/changeStatus/restore/{id} CRUD）**以及**域名绑定
/// （`/system/tenant/domain/*`）与 L3 自建导航（`/system/tenant/menu/*`）：
/// 三者都绑定 tenant_id，单机模式下均无意义（此前的"自助面由能力位独立管控"
/// 定案只适用于多租户模式；本判定仅在 management = false 分支被调用，
/// 多租户模式下自助面仍由 `tenant.domain_self_service` / `nav.l3` 独立管控）。
fn is_tenant_management_path(path: &str) -> bool {
    path.starts_with("/system/tenant")
}

#[cfg(test)]
mod tests {
    use super::{
        async_import_route_alternatives, effective_perm_allows, get_required_perm,
        is_login_only_path, is_pat_management_path, is_platform_superadmin,
        is_tenant_management_path,
    };

    // ===== b478：PAT 不得触碰认证器 / 第二因素 / 第三方绑定 =====

    /// 这几类端点必须对 PAT 一律禁止。判据逐条**正向**断言（不是"有一个命中就行"）——
    /// 每条都对应一条独立的自我扩权链，漏掉任何一条都能让低权 PAT 升成全权会话。
    #[test]
    fn pat_cannot_manage_authenticators_or_second_factors() {
        for p in [
            // 绑 passkey → 用 passkey 登录（公开端点）绕过 TOTP 拿全权 JWT
            "/system/user/webauthn/register/start",
            "/system/user/webauthn/register/finish",
            "/system/user/webauthn/credentials",
            "/system/user/webauthn/credentials/abc123",
            // 改/关第二因素 → 直接解除 TOTP
            "/system/user/totp/setup",
            "/system/user/totp/verify",
            "/system/user/totp/disable",
            "/system/user/totp/status",
            // 绑第三方身份 → 用该身份登录，绕过全部 scope
            "/oauth2/bind",
            "/oauth2/unbind",
            // 既有：令牌自我签发 / SSO 授权同意
            "/system/user/profile/tokens",
            "/system/pat/1/rotate-ak",
            "/monitor/pat/list",
            "/sso/consent",
            // b642：个人导出模板/定时订阅（触发按账号全权 RBAC 复核，会绕过 PAT scope）
            // b644：共享列表与共享候选同样走 `/system/profile/export-` 前缀阻断
            "/system/profile/export-templates",
            "/system/profile/export-templates/shared",
            "/system/profile/export-templates/et_1",
            "/system/profile/export-presets/share-options",
            "/system/profile/export-subscriptions",
            "/system/profile/export-subscriptions/shared",
            "/system/profile/export-subscriptions/es_1/run",
            // b645：公开下载分享链接（签发匿名 bearer 级外带凭证，必须禁 PAT）
            "/system/profile/download-shares",
            "/system/profile/download-shares/dl_0123456789abcdef",
        ] {
            assert!(
                is_pat_management_path(p),
                "PAT 必须被禁止访问 {p}（否则作用域令牌可自我扩权到完整会话）"
            );
        }
    }

    /// 反方向：**普通业务端点不得**被这条判据误伤。
    ///
    /// 这条腿比正向更重要：判据一旦过宽（例如把 `starts_with("/system/user/")` 全包），
    /// 所有 PAT 调用业务接口都会 403——PAT 的核心用途（机器调用业务 API）直接失效，
    /// 而现场表现是"令牌明明有效却全 403"，排查成本极高。
    #[test]
    fn pat_can_still_call_ordinary_business_endpoints() {
        for p in [
            "/system/user/list",
            "/system/user/1",
            "/system/dict/data/type/sys_normal_disable",
            "/monitor/operlog/list",
            "/system/role/list",
            "/oauth2/my-bindings",
        ] {
            assert!(
                !is_pat_management_path(p),
                "{p} 是普通业务端点，不得被 PAT 禁止（否则机器调用全 403）"
            );
        }
    }

    // ===== b478：HEAD 必须与 GET 同权 =====

    /// `HEAD /getInfo` 不得在 `deny_by_default=true` 下被 403。
    ///
    /// axum 的 `get()` 同时服务 HEAD；两张表只登记 GET ⇒ 不归一则"GET 正常、
    /// HEAD 全 403"（存活探测/预检全红，且每条刷一条 `<unmapped>` 审计）。
    #[test]
    fn head_is_treated_as_get_for_permission_lookup() {
        // 仅登录白名单：HEAD 与 GET 结论一致
        assert!(is_login_only_path("GET", "/getInfo"));
        assert!(
            is_login_only_path("HEAD", "/getInfo"),
            "HEAD /getInfo 必须与 GET 同权（否则探测类请求全 403）"
        );
        // 权限映射：HEAD 查到与 GET 同一个 perms
        let get_perm = get_required_perm("GET", "/system/user/list");
        assert!(
            get_perm.is_some(),
            "GET /system/user/list 应有 perms（判据前提）"
        );
        assert_eq!(
            get_required_perm("HEAD", "/system/user/list"),
            get_perm,
            "HEAD 必须查到与 GET 相同的 perms（不得落进未登记分支被 403）"
        );
        // 反方向：POST 不得被当成 GET（写操作不能借读权限通过）
        assert_ne!(
            get_required_perm("POST", "/system/user/list"),
            get_perm,
            "POST 不得复用 GET 的 perms"
        );
    }

    // ===== 租户管理开关路径判定（[tenant].management）=====
    #[test]
    fn test_tenant_management_paths_match() {
        // 平台侧租户管理端点（sys_tenant_router）——开关关闭时应 403
        assert!(is_tenant_management_path("/system/tenant/list"));
        assert!(is_tenant_management_path("/system/tenant"));
        assert!(is_tenant_management_path("/system/tenant/package/options"));
        assert!(is_tenant_management_path("/system/tenant/package/features"));
        assert!(is_tenant_management_path("/system/tenant/changeStatus"));
        assert!(is_tenant_management_path("/system/tenant/restore/1"));
        assert!(is_tenant_management_path("/system/tenant/1"));
    }

    #[test]
    fn test_tenant_self_service_paths_also_matched_in_standalone_mode() {
        // §5.21 单机模式全收敛语义：域名自助与 L3 导航同挂 /system/tenant 前缀
        // 且绑定 tenant_id ⇒ 单机模式下一并 403（自助面"由能力位独立管控"只适用
        // 于多租户模式——本判定仅在 management=false 分支被调用，不影响多租户模式）。
        assert!(is_tenant_management_path("/system/tenant/domain/list"));
        assert!(is_tenant_management_path("/system/tenant/domain"));
        assert!(is_tenant_management_path("/system/tenant/domain/verify/1"));
        assert!(is_tenant_management_path("/system/tenant/menu/list"));
        assert!(is_tenant_management_path("/system/tenant/menu/1"));
        // 非 tenant 前缀路径恒不命中
        assert!(!is_tenant_management_path("/system/user/list"));
    }

    // ===== 用户管理权限映射 =====
    #[test]
    fn test_user_list_perm() {
        assert_eq!(
            get_required_perm("GET", "/system/user/list"),
            Some("system:user:list")
        );
    }

    /// b426：两条自助入口必须在"仅登录"白名单里，且**不得**同时出现在
    /// `PERM_ROUTE_TABLE`（前者会让无 RBAC 的用户被 403，后者会让所有人被要求
    /// 一个不存在的权限键）。两者是互斥的两种归属，写错一条就有一条功能不可达。
    #[test]
    fn self_service_monitor_entries_are_login_only_and_not_in_rbac_table() {
        for path in ["/monitor/my-session/list", "/monitor/my-login/list"] {
            assert!(
                is_login_only_path("GET", path),
                "{path} 必须在仅登录白名单里（否则 deny_by_default 下自助入口 403）"
            );
            assert_eq!(
                get_required_perm("GET", path),
                None,
                "{path} 不得进 PERM_ROUTE_TABLE（自助入口无 RBAC 键，登记了就等于要求一个不存在的权限）"
            );
        }
        // 管理员面仍要求 RBAC，不得被"仅登录"吞掉
        assert!(!is_login_only_path("GET", "/monitor/logininfor/list"));
        assert_eq!(
            get_required_perm("GET", "/monitor/logininfor/list"),
            Some("monitor:logininfor:list")
        );
        assert!(!is_login_only_path("GET", "/monitor/online/list"));
    }

    /// b637：异步导入路由按模块基础权限 any-of 放行（MatchedPath 只有 `{module}` 模板）；
    /// 精确模块权限与覆盖更新 `:edit` 权限由 service 再判。
    #[test]
    fn async_import_route_alternatives_cover_all_modules() {
        let alts =
            async_import_route_alternatives("POST", Some("/system/async-import/{module}/submit"))
                .expect("submit 路由必须返回 any-of 集合");
        for code in [
            "user",
            "post",
            "dict_type",
            "dict_data",
            "dept",
            "role",
            "config",
        ] {
            let module = crate::service::async_import_service::AsyncImportModule::parse(code)
                .expect("模块代码必须可解析");
            assert!(
                alts.contains(&module.permission()),
                "模块 {code} 的基础权限必须覆盖：{}",
                module.permission()
            );
        }
        for path in [
            "/system/async-import/{module}/template",
            "/system/async-import/{module}/template-fields",
            "/system/async-import/{module}/precheck",
            "/system/async-import/report/{taskId}",
        ] {
            assert!(
                async_import_route_alternatives("POST", Some(path)).is_some()
                    || async_import_route_alternatives("GET", Some(path)).is_some(),
                "路由 {path} 必须走 any-of 权限校验"
            );
        }
        assert!(
            async_import_route_alternatives(
                "GET",
                Some("/system/async-import/{module}/template-fields")
            )
            .is_some()
        );
        assert!(async_import_route_alternatives("POST", Some("/system/user")).is_none());
        assert!(async_import_route_alternatives("POST", None).is_none());
    }

    // ===== effective_perm_allows（b320 单一事实源：middleware 与 handler 读侧共用的谓词）=====
    #[test]
    fn effective_perm_allows_non_pat_superadmin_short_circuits() {
        let perms = vec!["*:*:*".to_string()];
        assert!(effective_perm_allows(None, &perms, "anything:at:any"));
        assert!(effective_perm_allows(None, &perms, "system:flow:list"));
    }

    #[test]
    fn effective_perm_allows_non_pat_exact_key() {
        let perms = vec!["system:flow:list".to_string()];
        assert!(effective_perm_allows(None, &perms, "system:flow:list"));
        assert!(!effective_perm_allows(None, &perms, "system:user:list"));
    }

    #[test]
    fn effective_perm_allows_pat_needs_user_perm_and_scope() {
        // 超管属主的 PAT：用户侧有 *:*:*，但 scope 不含目标键 ⇒ 必须拒绝
        //（这正是 b320 修复的绕过形状：PAT 不享超管短路）
        let perms = vec!["*:*:*".to_string()];
        let scopes = vec!["system:user:list".to_string()];
        assert!(!effective_perm_allows(
            Some(&scopes),
            &perms,
            "system:flow:list"
        ));
        // scope 覆盖（精确或通配）⇒ 放行
        assert!(effective_perm_allows(
            Some(&scopes),
            &perms,
            "system:user:list"
        ));
        let wildcard = vec!["system:*:*".to_string()];
        assert!(effective_perm_allows(
            Some(&wildcard),
            &perms,
            "system:flow:list"
        ));
    }

    #[test]
    fn effective_perm_allows_pat_scope_cannot_replace_missing_user_perm() {
        // scope 覆盖但用户权限没有该键（scope ∩ 用户权限取交集，scope 不能单独授权）
        let perms = vec!["system:user:list".to_string()];
        let scopes = vec!["*:*:*".to_string()];
        assert!(!effective_perm_allows(
            Some(&scopes),
            &perms,
            "system:flow:list"
        ));
    }

    #[test]
    fn effective_perm_allows_empty_scope_denies_everything_for_pat() {
        let perms = vec!["*:*:*".to_string()];
        let scopes: Vec<String> = Vec::new();
        assert!(!effective_perm_allows(
            Some(&scopes),
            &perms,
            "system:user:list"
        ));
    }

    #[test]
    fn platform_superadmin_bypass_rejects_pat_even_with_full_scope() {
        let super_perms = vec!["*:*:*".to_string()];
        assert!(is_platform_superadmin(None, &super_perms));
        assert!(!is_platform_superadmin(
            None,
            &["system:task:list".to_string()]
        ));
        let full_scope = vec!["*:*:*".to_string()];
        assert!(
            !is_platform_superadmin(Some(&full_scope), &super_perms),
            "任务归属旁路仅面向非 PAT 平台超管，PAT 一律不得借属主超管身份越权"
        );
    }

    #[test]
    fn test_user_add_perm() {
        assert_eq!(
            get_required_perm("POST", "/system/user"),
            Some("system:user:add")
        );
    }

    #[test]
    fn test_user_edit_perm() {
        assert_eq!(
            get_required_perm("PUT", "/system/user"),
            Some("system:user:edit")
        );
    }

    #[test]
    fn test_user_reset_pwd_perm() {
        assert_eq!(
            get_required_perm("PUT", "/system/user/resetPwd"),
            Some("system:user:resetPwd")
        );
    }

    #[test]
    fn test_user_delete_perm() {
        assert_eq!(
            get_required_perm("DELETE", "/system/user/{id}"),
            Some("system:user:remove")
        );
    }

    #[test]
    fn test_user_export_perm() {
        assert_eq!(
            get_required_perm("POST", "/system/user/export"),
            Some("system:user:export")
        );
    }

    /// GDPR 用户匿名化：复用 `system:user:remove`，且参数名与 router 注册逐字一致（`{userId}`）
    #[test]
    fn test_user_erasure_perms_and_param_names() {
        assert_eq!(
            get_required_perm("GET", "/system/user/{userId}/anonymize/precheck"),
            Some("system:user:remove")
        );
        assert_eq!(
            get_required_perm("POST", "/system/user/{userId}/anonymize"),
            Some("system:user:remove")
        );
        // 参数名不匹配 ⇒ 查表失败（fail-closed 下 404/403 错判），故钉死
        assert_eq!(
            get_required_perm("GET", "/system/user/{id}/anonymize/precheck"),
            None
        );
        // 方法混淆不应命中
        assert_eq!(
            get_required_perm("POST", "/system/user/{userId}/anonymize/precheck"),
            None
        );
        assert_eq!(
            get_required_perm("GET", "/system/user/{userId}/anonymize"),
            None
        );
    }

    // ===== 仅需登录的路由（返回 None） =====
    #[test]
    fn test_profile_route_no_perm() {
        // profile 路由仅需登录，不在权限表中
        assert_eq!(get_required_perm("GET", "/system/user/profile"), None);
        assert_eq!(get_required_perm("PUT", "/system/user/profile"), None);
    }

    #[test]
    fn test_treeselect_no_perm() {
        assert_eq!(get_required_perm("GET", "/system/dept/treeselect"), None);
    }

    // ===== 角色管理权限映射 =====
    #[test]
    fn test_role_list_perm() {
        assert_eq!(
            get_required_perm("GET", "/system/role/list"),
            Some("system:role:list")
        );
    }

    #[test]
    fn test_role_add_perm() {
        assert_eq!(
            get_required_perm("POST", "/system/role"),
            Some("system:role:add")
        );
    }

    // ===== 监控模块权限映射 =====
    #[test]
    fn test_online_force_logout_perm() {
        assert_eq!(
            get_required_perm("DELETE", "/monitor/online/{tokenHash}"),
            Some("monitor:online:forceLogout")
        );
    }

    #[test]
    fn test_cache_clear_perm() {
        // clearCacheAll 端点已移除；清除权限与 sys_menu 按钮种子 3022/3023 对齐（P0-10）
        assert_eq!(
            get_required_perm("DELETE", "/monitor/cache/clearCacheName/{cacheName}"),
            Some("monitor:cache:clearName")
        );
        assert_eq!(
            get_required_perm("DELETE", "/monitor/cache/clearCacheKey/{cacheKey}"),
            Some("monitor:cache:clearKey")
        );
    }

    #[test]
    fn test_cache_stats_perm() {
        // hotKeys / prefixStats 为只读监控统计，与 getNames 同权 monitor:cache:list
        assert_eq!(
            get_required_perm("GET", "/monitor/cache/getNames"),
            Some("monitor:cache:list")
        );
        assert_eq!(
            get_required_perm("GET", "/monitor/cache/hotKeys"),
            Some("monitor:cache:list")
        );
        assert_eq!(
            get_required_perm("GET", "/monitor/cache/prefixStats"),
            Some("monitor:cache:list")
        );
        // 方法混淆不应命中（POST 不应获取热 key）
        assert_eq!(get_required_perm("POST", "/monitor/cache/hotKeys"), None);
        assert_eq!(
            get_required_perm("DELETE", "/monitor/cache/prefixStats"),
            None
        );
    }

    #[test]
    fn test_operlog_list_perm() {
        assert_eq!(
            get_required_perm("GET", "/monitor/operlog/list"),
            Some("monitor:operlog:list")
        );
    }

    // ===== 可观测性监控权限映射 =====
    #[test]
    fn test_observability_perms() {
        assert_eq!(
            get_required_perm("GET", "/monitor/slow-sql/list"),
            Some("monitor:slowSql:list")
        );
        assert_eq!(
            get_required_perm("GET", "/monitor/slow-sql/stats"),
            Some("monitor:slowSql:list")
        );
        assert_eq!(
            get_required_perm("DELETE", "/monitor/slow-sql/clear"),
            Some("monitor:slowSql:remove")
        );
        assert_eq!(
            get_required_perm("GET", "/monitor/error-log/list"),
            Some("monitor:slowSql:list")
        );
        assert_eq!(
            get_required_perm("GET", "/monitor/error-log/stats"),
            Some("monitor:slowSql:list")
        );
        assert_eq!(
            get_required_perm("DELETE", "/monitor/error-log/clear"),
            Some("monitor:slowSql:remove")
        );
        assert_eq!(
            get_required_perm("GET", "/monitor/redis/stats"),
            Some("monitor:cache:list")
        );
        assert_eq!(
            get_required_perm("GET", "/monitor/trace/list"),
            Some("monitor:slowSql:list")
        );
        assert_eq!(
            get_required_perm("GET", "/monitor/trace/{traceId}"),
            Some("monitor:slowSql:list")
        );
        assert_eq!(
            get_required_perm("DELETE", "/monitor/trace/clear"),
            Some("monitor:slowSql:remove")
        );
        // 方法混淆不应命中（GET clear、DELETE list 均不匹配）
        assert_eq!(get_required_perm("GET", "/monitor/slow-sql/clear"), None);
        assert_eq!(get_required_perm("DELETE", "/monitor/error-log/list"), None);
        // 服务器监控已并入健康检查，权限对齐 monitor:health:list
        assert_eq!(
            get_required_perm("GET", "/monitor/server"),
            Some("monitor:health:list")
        );
    }

    /// 破坏性 clear/clean 端点**不得挂读权限**（b93 N-92-1 的形状锁）。
    ///
    /// 判据直接读 `governance::COMMON_ROLE_READONLY_PERM_SUFFIXES`（与 common 授权策略、
    /// 能力位 view 档共用同一份读面定义），而不是在测试里再抄一份后缀表。
    fn destructive_clear_perm_violations<'a>(
        table: &'a [(&'a str, &'a str, &'a str)],
    ) -> Vec<(&'a str, &'a str, &'a str)> {
        table
            .iter()
            .copied()
            .filter(|(method, path, perm)| {
                *method == "DELETE"
                    && (path.contains("/clear") || path.contains("/clean"))
                    && governance::COMMON_ROLE_READONLY_PERM_SUFFIXES
                        .iter()
                        .any(|suffix| perm.ends_with(suffix))
            })
            .collect()
    }

    #[test]
    fn destructive_clear_routes_must_not_use_read_only_perms() {
        // 真实表必须 0 违规；采集面自证：clear/clean 端点确实被数到了
        let real = destructive_clear_perm_violations(super::PERM_ROUTE_TABLE);
        assert!(
            real.is_empty(),
            "以下 DELETE clear/clean 端点仍挂在读权限下（只读观察者可以清空数据）：{real:?}"
        );
        let clear_clean_count = super::PERM_ROUTE_TABLE
            .iter()
            .filter(|(m, p, _)| *m == "DELETE" && (p.contains("/clear") || p.contains("/clean")))
            .count();
        assert!(
            clear_clean_count >= 6,
            "采集面异常：只数到 {clear_clean_count} 个 DELETE clear/clean 端点（下限 6）"
        );

        // 正向：读权限 + clear 必须被点名；反向：写权限、非 DELETE 均不得误报
        let synthetic = [
            ("DELETE", "/monitor/x/clear", "monitor:x:list"),
            ("DELETE", "/monitor/y/clean", "monitor:y:query"),
            ("DELETE", "/monitor/x/clear", "monitor:x:remove"),
            ("GET", "/monitor/x/clear", "monitor:x:list"),
        ];
        assert_eq!(
            destructive_clear_perm_violations(&synthetic),
            vec![
                ("DELETE", "/monitor/x/clear", "monitor:x:list"),
                ("DELETE", "/monitor/y/clean", "monitor:y:query"),
            ],
            "形状锁必须抓住读权限的两支、放过写权限与非 DELETE 两支"
        );
    }

    // ===== 非 GET 路由不得挂在只读权限下（b94） =====
    //
    // b93 只锁了 DELETE /clear|/clean；报告大屏的 POST/DELETE 写面仍挂在
    // `report:dashboard:view` 下（同类缺陷换一个模块就复发）。这里把判据扩到全部
    // 非 GET 路由，并显式登记两类**语义上确实是读**的例外：
    // - 导出族（`/export`）：只读数据、资源闸限并发；
    // - HTTP 调试器：平台专属诊断能力，页面唯一动作就是转发请求（SSRF 防护 +
    //   无本地状态），用页面权限即可，拆写权限反而会造出一个"页面可见但按钮 403"的假入口；
    // - 通用异步大导出提交（b632/b634 预存守卫欠账修复）：语义是有权限的只读导出，
    //   路由只验任务中心可见性；真正的模块导出权限（如 `system:user:export` /
    //   `system:flow:list`）在 service 内逐模块走 effective_perm_allows，提交仅建任务与产物。
    // - 消息发送记录导出（b670 补登 b666 新增端点）：只读导出失败终态（死信）归档，
    //   与列表共用 `system:msg:log:list` 及 `SendLogQueryDto` 过滤/租户口径，无写副作用。
    const NON_GET_READ_PERM_ALLOW: &[(&str, &str)] = &[
        ("POST", "/monitor/webHook/export"),
        ("POST", "/monitor/webHook/log/export"),
        ("POST", "/monitor/alert/export"),
        ("POST", "/system/flow/export"),
        ("POST", "/system/msg/log/export"),
        ("POST", "/tool/http-debug/execute"),
        ("POST", "/system/async-task/submit"),
    ];

    fn non_get_read_perm_violations<'a>(
        table: &'a [(&'a str, &'a str, &'a str)],
    ) -> Vec<(&'a str, &'a str, &'a str)> {
        table
            .iter()
            .copied()
            .filter(|(method, path, perm)| {
                *method != "GET"
                    && governance::COMMON_ROLE_READONLY_PERM_SUFFIXES
                        .iter()
                        .any(|suffix| perm.ends_with(suffix))
                    && !NON_GET_READ_PERM_ALLOW
                        .iter()
                        .any(|(m, p)| m == method && p == path)
            })
            .collect()
    }

    #[test]
    fn non_get_routes_must_not_use_read_only_perms() {
        let real = non_get_read_perm_violations(super::PERM_ROUTE_TABLE);
        assert!(
            real.is_empty(),
            "以下非 GET 写路由仍挂在读权限下（只读观察者可改/删数据）：{real:?}"
        );

        // 采集面自证：非 GET + 读权限的端点必须恰好等于显式例外表（多一条=未分类写面，
        // 少一条=例外表腐化）。b634 补登异步导出提交后为 6 条，b670 补登消息日志导出后为 7 条。
        let non_get_read_count = super::PERM_ROUTE_TABLE
            .iter()
            .filter(|(m, _, perm)| {
                *m != "GET"
                    && governance::COMMON_ROLE_READONLY_PERM_SUFFIXES
                        .iter()
                        .any(|suffix| perm.ends_with(suffix))
            })
            .count();
        assert_eq!(
            non_get_read_count,
            NON_GET_READ_PERM_ALLOW.len(),
            "非 GET 读权限端点数与例外表不一致（新增写面未分类，或例外表有腐化条目）"
        );
        for (method, path) in NON_GET_READ_PERM_ALLOW {
            assert!(
                super::PERM_ROUTE_TABLE
                    .iter()
                    .any(|(m, p, _)| m == method && p == path),
                "例外表条目 {method} {path} 不在真实路由表中（条目腐化）"
            );
        }

        // 双向：读权限 + 写路径必须被点名；写权限、导出例外、GET 均不得误报
        let synthetic = [
            ("POST", "/report/dashboard", "report:dashboard:view"),
            ("DELETE", "/report/dashboard/{id}", "report:dashboard:view"),
            ("POST", "/report/dashboard", "report:dashboard:edit"),
            ("POST", "/monitor/webHook/export", "system:webHook:query"),
            ("POST", "/system/msg/log/export", "system:msg:log:list"),
            ("GET", "/report/dashboard", "report:dashboard:view"),
        ];
        assert_eq!(
            non_get_read_perm_violations(&synthetic),
            vec![
                ("POST", "/report/dashboard", "report:dashboard:view"),
                ("DELETE", "/report/dashboard/{id}", "report:dashboard:view"),
            ],
            "形状锁必须抓住写面读权限两支、放过写权限/导出例外/GET 三支"
        );
    }

    // ===== 安全关键路由权限映射 =====
    #[test]
    fn test_rate_limit_add_perm() {
        // P0-3 修复：限流配置必须有权限校验
        assert_eq!(
            get_required_perm("POST", "/system/rateLimit"),
            Some("system:rateLimit:add")
        );
    }

    #[test]
    fn test_backup_restore_perm() {
        assert_eq!(
            get_required_perm("POST", "/system/backup/restore/{backupId}"),
            Some("system:backup:edit")
        );
    }

    #[test]
    fn test_ip_location_update_perm() {
        assert_eq!(
            get_required_perm("POST", "/system/ipLocation/update"),
            Some("monitor:iplocation:edit")
        );
    }

    #[test]
    fn test_gen_synchdb_perm() {
        // P0-4 修复：synchDb 必须为 POST 且有权限校验
        assert_eq!(
            get_required_perm("POST", "/tool/gen/synchDb/{tableName}"),
            Some("tool:gen:edit")
        );
        // GET 请求应返回 None（防止方法混淆绕过）
        assert_eq!(
            get_required_perm("GET", "/tool/gen/synchDb/{tableName}"),
            None
        );
    }

    #[test]
    fn test_config_configkey_perm() {
        // P0-R81-003: configKey 路由必须有权限校验
        assert_eq!(
            get_required_perm("GET", "/system/config/configKey/{configKey}"),
            Some("system:config:query")
        );
    }

    // ===== 未匹配路由返回 None =====
    #[test]
    fn test_unknown_route_no_perm() {
        assert_eq!(get_required_perm("GET", "/unknown/path"), None);
        assert_eq!(get_required_perm("POST", "/unknown"), None);
    }

    #[test]
    fn test_wrong_method_no_perm() {
        // DELETE /system/user/list 不在表中（list 仅 GET）
        assert_eq!(get_required_perm("DELETE", "/system/user/list"), None);
    }

    // ===== 通用上传权限 =====
    #[test]
    fn test_common_upload_perm() {
        assert_eq!(
            get_required_perm("POST", "/common/upload"),
            Some("system:file:upload")
        );
        assert_eq!(
            get_required_perm("POST", "/system/file/upload"),
            Some("system:file:upload")
        );
    }

    // ===== E2-c：通用下载权限（对齐文件管理按钮 system:file:download，种子 3013）=====
    #[test]
    fn test_common_download_perm() {
        assert_eq!(
            get_required_perm("GET", "/common/download"),
            Some("system:file:download")
        );
        assert_eq!(
            get_required_perm("POST", "/system/file/batch-download"),
            Some("system:file:download")
        );
        assert_eq!(
            get_required_perm("GET", "/system/file/preview"),
            Some("system:file:download")
        );
        // resource 版本前端无调用点，维持仅登录（无权限映射）
        assert_eq!(get_required_perm("GET", "/common/download/resource"), None);
    }

    // ===== 仪表盘统计权限 =====
    #[test]
    fn test_dashboard_stats_perm() {
        assert_eq!(
            get_required_perm("GET", "/dashboard/stats"),
            Some("monitor:dashboard:list")
        );
        assert_eq!(
            get_required_perm("GET", "/dashboard/user-stats"),
            Some("monitor:dashboard:list")
        );
    }

    // ===== 审计大屏权限 =====
    #[test]
    fn test_audit_stats_perm() {
        assert_eq!(
            get_required_perm("GET", "/monitor/operlog/stats"),
            Some("monitor:audit:list")
        );
        assert_eq!(
            get_required_perm("GET", "/monitor/operlog/alarm-status"),
            Some("monitor:audit:list")
        );
        assert_eq!(
            get_required_perm("POST", "/monitor/operlog/alarm-status"),
            None
        );
    }

    // ===== deny_by_default 仅登录白名单 =====
    #[test]
    fn test_login_only_paths_recognized() {
        // 登录态相关（protected_auth_routes）
        assert!(is_login_only_path("POST", "/logout"));
        assert!(is_login_only_path("GET", "/getInfo"));
        assert!(is_login_only_path("GET", "/getRouters"));
        assert!(is_login_only_path("POST", "/unlockscreen"));
        // 通用下载（E2-c：/common/download 已收紧为权限映射，不再仅登录）
        assert!(!is_login_only_path("GET", "/common/download"));
        assert!(is_login_only_path("GET", "/common/download/resource"));
        // 个人中心
        assert!(is_login_only_path("GET", "/system/user/profile"));
        assert!(is_login_only_path("PUT", "/system/user/profile"));
        assert!(is_login_only_path("PUT", "/system/user/profile/updatePwd"));
        assert!(is_login_only_path("POST", "/system/user/profile/avatar"));
        assert!(is_login_only_path("GET", "/system/user/deptTree"));
        // 下拉树 / 选项
        assert!(is_login_only_path("GET", "/system/role/deptTree/{roleId}"));
        assert!(is_login_only_path("GET", "/system/menu/treeselect"));
        assert!(is_login_only_path(
            "GET",
            "/system/menu/roleMenuTreeselect/{roleId}"
        ));
        assert!(is_login_only_path("GET", "/system/dept/treeselect"));
        assert!(is_login_only_path("GET", "/system/post/optionselect"));
        // 公告标记已读
        assert!(is_login_only_path("POST", "/system/notice/markRead"));
        assert!(is_login_only_path("POST", "/system/notice/markReadAll"));
        assert!(is_login_only_path(
            "POST",
            "/system/notice/markAllUnreadRead"
        ));
    }

    #[test]
    fn test_login_only_paths_reject_wrong_method() {
        // 方法不匹配不应误判为仅登录（如 GET /logout 不存在）
        assert!(!is_login_only_path("GET", "/logout"));
        assert!(!is_login_only_path("POST", "/getInfo"));
    }

    #[test]
    fn test_login_only_paths_reject_unmapped() {
        // 未登记权限映射且不在白名单的路由（如新增漏登记路由）应被判定为非仅登录
        assert!(!is_login_only_path("GET", "/unknown/path"));
        assert!(!is_login_only_path("POST", "/system/user"));
        assert!(!is_login_only_path("GET", "/system/user/list"));
    }

    #[test]
    fn test_totp_routes_login_only() {
        // TOTP 为个人自助操作，仅需登录（deny_by_default=true 时也不应被 403 误伤）
        assert!(is_login_only_path("POST", "/system/user/totp/setup"));
        assert!(is_login_only_path("POST", "/system/user/totp/verify"));
        assert!(is_login_only_path("GET", "/system/user/totp/status"));
        assert!(is_login_only_path("POST", "/system/user/totp/disable"));
    }

    #[test]
    fn test_pref_routes_login_only() {
        // 个人消息偏好 / 免打扰 / 筛选方案为本人自助操作，仅需登录
        assert!(is_login_only_path("GET", "/system/profile/pref"));
        assert!(is_login_only_path("PUT", "/system/profile/pref"));
        assert!(!is_login_only_path("POST", "/system/profile/pref"));
        assert!(is_login_only_path("GET", "/system/profile/filter-schemes"));
        assert!(is_login_only_path("POST", "/system/profile/filter-schemes"));
        assert!(is_login_only_path(
            "GET",
            "/system/profile/filter-schemes/shared"
        ));
        assert!(is_login_only_path(
            "DELETE",
            "/system/profile/filter-schemes/{schemeId}"
        ));
        // b635：自定义共享目标候选与所有权转移同为本人自助协作操作，仅需登录
        assert!(is_login_only_path(
            "GET",
            "/system/profile/filter-schemes/share-options"
        ));
        assert!(is_login_only_path(
            "POST",
            "/system/profile/filter-schemes/transfer"
        ));
        assert!(!is_login_only_path(
            "GET",
            "/system/profile/filter-schemes/transfer"
        ));
        assert!(!is_login_only_path("PUT", "/system/profile/filter-schemes"));
        // b701：AI 常用问题收藏仅当前登录用户本人
        assert!(is_login_only_path("GET", "/system/profile/ai-favorites"));
        assert!(is_login_only_path("POST", "/system/profile/ai-favorites"));
        assert!(is_login_only_path(
            "DELETE",
            "/system/profile/ai-favorites/{favoriteId}"
        ));
        assert!(!is_login_only_path("PUT", "/system/profile/ai-favorites"));
        assert!(!is_login_only_path(
            "DELETE",
            "/system/profile/ai-favorites"
        ));
        // b641：导入模板字段偏好仅为本人保存的界面偏好，仅需登录
        assert!(is_login_only_path(
            "GET",
            "/system/profile/import-template-prefs"
        ));
        assert!(is_login_only_path(
            "PUT",
            "/system/profile/import-template-prefs/{module}"
        ));
        assert!(!is_login_only_path(
            "POST",
            "/system/profile/import-template-prefs"
        ));
        // b642：导出模板/定时订阅为本人自助配置（模块权限由 service 复核），仅需登录
        for (method, path) in [
            ("GET", "/system/profile/export-templates"),
            ("GET", "/system/profile/export-templates/shared"),
            ("POST", "/system/profile/export-templates"),
            ("DELETE", "/system/profile/export-templates/{templateId}"),
            ("GET", "/system/profile/export-presets/share-options"),
            ("GET", "/system/profile/export-subscriptions"),
            ("GET", "/system/profile/export-subscriptions/shared"),
            ("POST", "/system/profile/export-subscriptions"),
            ("DELETE", "/system/profile/export-subscriptions/{subId}"),
            ("POST", "/system/profile/export-subscriptions/{subId}/run"),
            ("GET", "/system/profile/download-shares"),
            ("POST", "/system/profile/download-shares"),
            ("DELETE", "/system/profile/download-shares/{shareId}"),
        ] {
            assert!(
                is_login_only_path(method, path),
                "{method} {path} 必须在仅登录白名单里（否则 deny_by_default 下不可达）"
            );
            assert_eq!(
                get_required_perm(method, path),
                None,
                "{method} {path} 不得进 PERM_ROUTE_TABLE（模块权限在 service 复核）"
            );
        }
        assert!(!is_login_only_path(
            "PUT",
            "/system/profile/download-shares"
        ));
        assert!(!is_login_only_path(
            "PUT",
            "/system/profile/export-templates"
        ));
        assert!(!is_login_only_path(
            "GET",
            "/system/profile/export-subscriptions/{subId}/run"
        ));
        assert!(!is_login_only_path(
            "DELETE",
            "/system/profile/export-subscriptions"
        ));
        // b678：站内信收件箱为本人自助读取/标已读，仅需登录，不得进 RBAC 路由表
        for (method, path) in [
            ("GET", "/system/profile/messages"),
            ("GET", "/system/profile/messages/unread-count"),
            ("POST", "/system/profile/messages/read/{logIds}"),
            ("POST", "/system/profile/messages/read-all"),
        ] {
            assert!(
                is_login_only_path(method, path),
                "{method} {path} 必须在仅登录白名单里（否则普通用户读不到自己的站内信）"
            );
            assert_eq!(
                get_required_perm(method, path),
                None,
                "{method} {path} 不得进 PERM_ROUTE_TABLE（否则无该权限键的普通用户被 403）"
            );
        }
        assert!(!is_login_only_path("POST", "/system/profile/messages"));
        assert!(!is_login_only_path("DELETE", "/system/profile/messages"));
    }

    #[test]
    fn test_recording_command_routes_auth() {
        // 录制快捷命令：CRUD 为个人数据仅登录；execute 触发真实回放，必须与直接
        // replay 走同一 RBAC 键（b320 PAT 绕过修复）——参数名与 router 逐字一致。
        assert!(is_login_only_path("GET", "/tool/recording-command/list"));
        assert!(is_login_only_path("POST", "/tool/recording-command"));
        assert!(is_login_only_path(
            "PUT",
            "/tool/recording-command/{commandId}"
        ));
        assert!(is_login_only_path(
            "DELETE",
            "/tool/recording-command/{commandId}"
        ));
        // execute 不得在仅登录白名单（否则 PAT 借超管属主绕过 scope）
        assert!(!is_login_only_path(
            "POST",
            "/tool/recording-command/{commandId}/execute"
        ));
        // execute 与直接 replay 同键：口径单一事实源
        assert_eq!(
            get_required_perm("POST", "/tool/recording-command/{commandId}/execute"),
            get_required_perm("POST", "/tool/recording/{recordingId}/replay"),
        );
        assert_eq!(
            get_required_perm("POST", "/tool/recording-command/{commandId}/execute"),
            Some("tool:recording:replay"),
        );
    }

    #[test]
    fn test_stats_by_type_perm_mapped() {
        // dashboard 首页操作日志类型统计需看板查看权限（P0-1 补充映射，此前 fail-open 裸奔）
        assert_eq!(
            get_required_perm("GET", "/monitor/operlog/stats-by-type"),
            Some("monitor:dashboard:list")
        );
    }

    /// 受保护路由全量覆盖断言（P0-1 防回归）
    ///
    /// 清单与 src/router/*.rs 中注册的受保护路由逐一对应（方法 + MatchedPath 模板）。
    /// 断言：每个受保护路由要么有权限映射（get_required_perm 返回 Some），
    /// 要么显式登记为"仅登录"（is_login_only_path 为 true）。
    /// 该测试保证 permission_deny_by_default=true（fail-closed）不会误伤任何已登记路由，
    /// 同时防止新增路由漏登记权限导致 fail-open 越权。
    #[test]
    fn test_all_protected_routes_covered() {
        // (method, path) —— 与 router/mod.rs protected 子树各 router 注册保持一致
        const PROTECTED_ROUTES: &[(&str, &str)] = &[
            // auth_router::protected_auth_routes（仅登录）
            ("POST", "/logout"),
            ("GET", "/getInfo"),
            ("GET", "/getRouters"),
            ("POST", "/unlockscreen"),
            // common_router
            ("POST", "/common/upload"),
            // G-10：分片上传/断点续传（与单文件上传同暴露面）
            ("POST", "/common/upload/chunk/init"),
            ("POST", "/common/upload/chunk/part"),
            ("GET", "/common/upload/chunk/session/{sessionId}"),
            ("POST", "/common/upload/chunk/complete"),
            ("DELETE", "/common/upload/chunk/{sessionId}"),
            ("GET", "/common/download"),
            ("GET", "/common/download/resource"),
            ("GET", "/common/global-search"),
            // dashboard
            ("GET", "/dashboard/stats"),
            ("GET", "/dashboard/user-stats"),
            // sys_user_router
            ("GET", "/system/user/list"),
            ("GET", "/system/user/{id}"),
            ("GET", "/system/user/"),
            ("GET", "/system/user/authRole/{userId}"),
            ("POST", "/system/user"),
            ("PUT", "/system/user"),
            ("PUT", "/system/user/changeStatus"),
            ("PUT", "/system/user/resetPwd"),
            ("PUT", "/system/user/authRole"),
            ("DELETE", "/system/user/{id}"),
            ("GET", "/system/user/{userId}/anonymize/precheck"),
            ("POST", "/system/user/{userId}/anonymize"),
            ("POST", "/system/user/export"),
            ("GET", "/system/user/profile"),
            ("PUT", "/system/user/profile"),
            ("PUT", "/system/user/profile/updatePwd"),
            ("POST", "/system/user/profile/avatar"),
            ("GET", "/system/user/deptTree"),
            // totp_router（仅登录）
            ("POST", "/system/user/totp/setup"),
            ("POST", "/system/user/totp/verify"),
            ("GET", "/system/user/totp/status"),
            ("POST", "/system/user/totp/disable"),
            // sys_role_router
            ("GET", "/system/role/list"),
            ("GET", "/system/role/{id}"),
            ("POST", "/system/role"),
            ("PUT", "/system/role"),
            ("PUT", "/system/role/changeStatus"),
            ("PUT", "/system/role/dataScope"),
            ("DELETE", "/system/role/{id}"),
            ("POST", "/system/role/export"),
            ("GET", "/system/role/authUser/allocatedList"),
            ("GET", "/system/role/authUser/unallocatedList"),
            ("PUT", "/system/role/authUser/cancel"),
            ("PUT", "/system/role/authUser/cancelAll"),
            ("PUT", "/system/role/authUser/selectAll"),
            ("GET", "/system/role/deptTree/{roleId}"),
            // sys_menu_router
            ("GET", "/system/menu/list"),
            ("GET", "/system/menu/{id}"),
            ("POST", "/system/menu"),
            ("PUT", "/system/menu"),
            ("PUT", "/system/menu/updateSort"),
            ("DELETE", "/system/menu/{id}"),
            ("GET", "/system/menu/treeselect"),
            ("GET", "/system/menu/roleMenuTreeselect/{roleId}"),
            // sys_notice_router
            ("GET", "/system/notice/list"),
            ("GET", "/system/notice/listTop"),
            ("GET", "/system/notice/readUsers/list"),
            ("GET", "/system/notice/{noticeId}"),
            ("POST", "/system/notice"),
            ("PUT", "/system/notice"),
            ("DELETE", "/system/notice/{noticeId}"),
            ("POST", "/system/notice/markRead"),
            ("POST", "/system/notice/markReadAll"),
            ("POST", "/system/notice/markAllUnreadRead"),
            // sys_dept_router
            ("GET", "/system/dept/list"),
            ("GET", "/system/dept/list/exclude/{deptId}"),
            ("GET", "/system/dept/{deptId}"),
            ("POST", "/system/dept"),
            ("PUT", "/system/dept"),
            ("PUT", "/system/dept/updateSort"),
            ("DELETE", "/system/dept/{deptId}"),
            ("GET", "/system/dept/treeselect"),
            // sys_tenant_router
            ("GET", "/system/tenant/list"),
            ("GET", "/system/tenant/package/options"),
            ("GET", "/system/tenant/package/{packageId}/features"),
            ("PUT", "/system/tenant/package/features"),
            ("GET", "/system/tenant/{tenantId}"),
            ("POST", "/system/tenant"),
            ("PUT", "/system/tenant"),
            ("PUT", "/system/tenant/changeStatus"),
            ("PUT", "/system/tenant/restore/{tenantId}"),
            ("DELETE", "/system/tenant/{tenantId}"),
            // sys_tenant_domain_router（多租户 Phase 3 域名链路）
            ("GET", "/system/tenant/domain/list"),
            ("POST", "/system/tenant/domain"),
            ("POST", "/system/tenant/domain/verify/{domainId}"),
            ("PUT", "/system/tenant/domain/primary"),
            ("PUT", "/system/tenant/domain/changeStatus"),
            ("DELETE", "/system/tenant/domain/{domainId}"),
            // sys_tenant_nav_router（批次 3：L3 租户自建导航）
            ("GET", "/system/tenant/menu/list"),
            ("GET", "/system/tenant/menu/options"),
            ("POST", "/system/tenant/menu"),
            ("PUT", "/system/tenant/menu"),
            ("DELETE", "/system/tenant/menu/{l3Id}"),
            // sys_job_router
            ("GET", "/monitor/job/list"),
            ("GET", "/monitor/job/{jobId}"),
            ("POST", "/monitor/job"),
            ("PUT", "/monitor/job"),
            ("PUT", "/monitor/job/changeStatus"),
            ("PUT", "/monitor/job/run"),
            ("DELETE", "/monitor/job/{jobId}"),
            ("POST", "/monitor/job/export"),
            // sys_job_log_router
            ("GET", "/monitor/jobLog/list"),
            // G-09：运行统计报表（与 list 同暴露面，聚合视图）
            ("GET", "/monitor/jobLog/stats"),
            ("DELETE", "/monitor/jobLog/{jobLogIds}"),
            ("DELETE", "/monitor/jobLog/clean"),
            ("POST", "/monitor/jobLog/export"),
            // sys_dict_router
            ("GET", "/system/dict/type/list"),
            ("GET", "/system/dict/type/optionselect"),
            ("GET", "/system/dict/type/{dictId}"),
            ("POST", "/system/dict/type"),
            ("PUT", "/system/dict/type"),
            ("DELETE", "/system/dict/type/{dictId}"),
            ("DELETE", "/system/dict/type/refreshCache"),
            ("POST", "/system/dict/type/export"),
            ("GET", "/system/dict/data/list"),
            ("GET", "/system/dict/data/type/{dictType}"),
            ("GET", "/system/dict/data/{dictCode}"),
            ("POST", "/system/dict/data"),
            ("PUT", "/system/dict/data"),
            ("DELETE", "/system/dict/data/{dictCode}"),
            ("POST", "/system/dict/data/export"),
            // sys_config_router
            ("GET", "/system/config/list"),
            ("GET", "/system/config/governance-locked"),
            ("GET", "/system/config/{configId}"),
            // AI-01：AI 助手运行时配置（平台专属，handler 内 tenant_id==0 门控）
            ("GET", "/system/aiConfig"),
            ("PUT", "/system/aiConfig"),
            ("POST", "/system/aiConfig/test"),
            // G-11：OSS 存储配置（平台专属，handler 内 tenant_id==0 门控）
            ("GET", "/system/uploadConfig"),
            ("PUT", "/system/uploadConfig"),
            ("POST", "/system/uploadConfig/test"),
            ("POST", "/system/uploadConfig/switchBackend"),
            // DP-01：数据权限规则管理（挂角色生效——perms 与菜单 4117-4120 对齐）
            // b239：本族四条路由此前**整族漏登记**（注释在、条目不在）⇒ 权限映射被删/改也测不出来；
            // 补登时一并覆盖新增的 PUT（编辑与新增拆开后走 `system:dataRule:edit`）。
            ("GET", "/system/dataRule/list"),
            ("POST", "/system/dataRule"),
            ("PUT", "/system/dataRule/{id}"),
            ("DELETE", "/system/dataRule/{id}"),
            ("GET", "/system/ai/history"),
            ("DELETE", "/system/ai/history/{id}"),
            ("GET", "/system/ai/history/admin"),
            ("POST", "/ai/chat/stream"),
            ("POST", "/ai/replay"),
            ("GET", "/system/config/configKey/{configKey}"),
            ("POST", "/system/config"),
            ("PUT", "/system/config"),
            ("DELETE", "/system/config/{configId}"),
            ("DELETE", "/system/config/refreshCache"),
            ("POST", "/system/config/export"),
            // sys_post_router
            ("GET", "/system/post/list"),
            ("GET", "/system/post/{postId}"),
            ("POST", "/system/post"),
            ("PUT", "/system/post"),
            ("DELETE", "/system/post/{postId}"),
            ("POST", "/system/post/export"),
            ("GET", "/system/post/optionselect"),
            // sys_rate_limit_router
            ("GET", "/system/rateLimit/list"),
            ("GET", "/system/rateLimit/{id}"),
            ("POST", "/system/rateLimit"),
            ("PUT", "/system/rateLimit"),
            ("DELETE", "/system/rateLimit/{id}"),
            ("POST", "/system/rateLimit/export"),
            // sys_oper_log_router
            ("GET", "/monitor/operlog/list"),
            ("DELETE", "/monitor/operlog/{operIds}"),
            ("DELETE", "/monitor/operlog/clean"),
            ("POST", "/monitor/operlog/export"),
            ("GET", "/monitor/operlog/stats"),
            ("GET", "/monitor/operlog/compliance-report"),
            ("GET", "/monitor/operlog/alarm-status"),
            ("GET", "/monitor/operlog/stats-by-type"),
            ("GET", "/monitor/operlog/verify-chain"),
            ("GET", "/monitor/operlog/archive-anchors"),
            ("GET", "/monitor/operlog/archive/{anchorId}"),
            // sys_logininfor_router
            ("GET", "/monitor/logininfor/list"),
            ("GET", "/monitor/logininfor/stats"),
            ("DELETE", "/monitor/logininfor/{infoIds}"),
            ("POST", "/monitor/logininfor/unlock/{userName}"),
            ("DELETE", "/monitor/logininfor/clean"),
            ("POST", "/monitor/logininfor/export"),
            // monitor_online_router
            ("GET", "/monitor/online/list"),
            ("DELETE", "/monitor/online/{tokenHash}"),
            // v5-N5：个人会话管理（仅登录白名单）
            ("GET", "/monitor/my-session/list"),
            ("DELETE", "/monitor/my-session/{tokenHash}"),
            // monitor_cache_router
            ("GET", "/monitor/cache"),
            ("GET", "/monitor/cache/getNames"),
            ("GET", "/monitor/cache/hotKeys"),
            ("GET", "/monitor/cache/prefixStats"),
            ("GET", "/monitor/cache/getKeys/{cacheName}"),
            ("GET", "/monitor/cache/getValue/{cacheName}/{cacheKey}"),
            ("DELETE", "/monitor/cache/clearCacheName/{cacheName}"),
            ("DELETE", "/monitor/cache/clearCacheKey/{cacheKey}"),
            // monitor_server_router
            ("GET", "/monitor/server"),
            ("GET", "/monitor/db-pool"),
            // monitor_log_router
            ("GET", "/monitor/log/files"),
            ("GET", "/monitor/log/tail"),
            // monitor_observability_router
            ("GET", "/monitor/slow-sql/list"),
            ("GET", "/monitor/slow-sql/stats"),
            ("DELETE", "/monitor/slow-sql/clear"),
            ("GET", "/monitor/error-log/list"),
            ("GET", "/monitor/error-log/stats"),
            ("DELETE", "/monitor/error-log/clear"),
            ("GET", "/monitor/trace/list"),
            ("GET", "/monitor/trace/{traceId}"),
            ("DELETE", "/monitor/trace/clear"),
            ("GET", "/monitor/redis/stats"),
            // monitor_mq_router（b684 / 路线图 M5）
            ("GET", "/monitor/mq/overview"),
            ("GET", "/monitor/mq/outbox/list"),
            ("POST", "/monitor/mq/outbox/replay"),
            // sys_backup_router
            ("GET", "/system/backup/list"),
            ("GET", "/system/backup/{backupId}"),
            ("POST", "/system/backup"),
            ("POST", "/system/backup/restore/{backupId}"),
            ("GET", "/system/backup/download/{backupId}"),
            ("POST", "/system/backup/tenant-export/{tenantId}"),
            ("POST", "/system/backup/self-export"),
            ("DELETE", "/system/backup/{backupId}"),
            // sys_task_router
            ("GET", "/system/task/list"),
            ("GET", "/system/task/{taskId}"),
            ("DELETE", "/system/task/{taskId}"),
            ("GET", "/system/task/{taskId}/replay-ref"),
            ("POST", "/system/async-task/submit"),
            ("GET", "/system/async-task/{taskId}/download"),
            ("POST", "/system/async-import/{module}/template"),
            ("GET", "/system/async-import/{module}/template-fields"),
            ("POST", "/system/async-import/{module}/precheck"),
            ("POST", "/system/async-import/{module}/submit"),
            ("GET", "/system/async-import/report/{taskId}"),
            // op_recording_router（b148 补齐：b147 只登记了权限映射，没进这份清单 ⇒ 那把
            // "受保护路由必须有权映射"的锁当时**看不到**这 10 条路，等于少锁了一层）
            ("GET", "/tool/recording/list"),
            ("GET", "/tool/recording/{recordingId}"),
            ("POST", "/tool/recording"),
            ("POST", "/tool/recording/import"),
            ("PUT", "/tool/recording"),
            ("DELETE", "/tool/recording/{recordingId}"),
            ("POST", "/tool/recording/{recordingId}/steps"),
            ("PUT", "/tool/recording/{recordingId}/steps/{stepId}"),
            ("DELETE", "/tool/recording/{recordingId}/steps"),
            ("DELETE", "/tool/recording/{recordingId}/steps/{stepId}"),
            ("POST", "/tool/recording/{recordingId}/replay"),
            ("POST", "/tool/recording-command/{commandId}/execute"),
            ("POST", "/tool/recording/{recordingId}/export"),
            ("GET", "/tool/recording/{recordingId}/runs"),
            ("GET", "/tool/recording/{recordingId}/runs/{runId}"),
            // ip_location_router
            ("GET", "/system/ipLocation/status"),
            ("GET", "/system/ipLocation/config"),
            ("PUT", "/system/ipLocation/config"),
            ("POST", "/system/ipLocation/update"),
            ("POST", "/system/ipLocation/reload"),
            ("POST", "/system/ipLocation/reloadXdb"),
            // tool_gen_router
            ("GET", "/tool/gen/list"),
            ("GET", "/tool/gen/db/list"),
            ("GET", "/tool/gen/{tableId}"),
            ("POST", "/tool/gen/importTable"),
            ("POST", "/tool/gen/createTable"),
            ("PUT", "/tool/gen"),
            ("DELETE", "/tool/gen/{tableId}"),
            ("GET", "/tool/gen/preview/{tableId}"),
            ("GET", "/tool/gen/genCode/{tableName}"),
            ("POST", "/tool/gen/synchDb/{tableName}"),
            ("GET", "/tool/gen/batchGenCode"),
            // file_router
            ("GET", "/system/file/list"),
            ("POST", "/system/file/upload"),
            ("DELETE", "/system/file/delete"),
            ("GET", "/system/file/preview"),
            ("POST", "/system/file/batch-download"),
            // sys_msg_router
            ("GET", "/system/msg/channel/list"),
            ("GET", "/system/msg/channel/{channelId}"),
            ("POST", "/system/msg/channel"),
            ("PUT", "/system/msg/channel"),
            ("DELETE", "/system/msg/channel/{channelId}"),
            ("POST", "/system/msg/channel/test/{channelId}"),
            ("GET", "/system/msg/template/list"),
            ("GET", "/system/msg/template/{templateId}"),
            ("POST", "/system/msg/template"),
            ("PUT", "/system/msg/template"),
            ("DELETE", "/system/msg/template/{templateId}"),
            ("GET", "/system/msg/log/list"),
            ("POST", "/system/msg/log/export"),
            ("DELETE", "/system/msg/log/{logIds}"),
            ("DELETE", "/system/msg/log/clean"),
            ("POST", "/system/msg/send"),
            ("POST", "/system/msg/log/retry/{logIds}"),
            ("POST", "/system/msg/log/retryPending/{batch}"),
            ("POST", "/system/msg/log/markPending/{logIds}"),
            // sys_report_router
            ("GET", "/system/report/list"),
            ("GET", "/system/report/{reportId}"),
            ("POST", "/system/report"),
            ("PUT", "/system/report"),
            ("DELETE", "/system/report/{reportId}"),
            ("PUT", "/system/report/{reportId}/status"),
            ("POST", "/system/report/{reportId}/preview"),
            ("GET", "/system/report/sub/list"),
            ("GET", "/system/report/sub/{subId}"),
            ("POST", "/system/report/sub"),
            ("PUT", "/system/report/sub"),
            ("DELETE", "/system/report/sub/{subId}"),
            ("PUT", "/system/report/sub/{subId}/status"),
            ("POST", "/system/report/sub/{subId}/run"),
            // report_dataset_router（G-01 M1：报表数据集与大屏）
            ("GET", "/report/dataset/list"),
            ("GET", "/report/dataset/{datasetId}"),
            ("POST", "/report/dataset"),
            ("PUT", "/report/dataset"),
            ("DELETE", "/report/dataset/{datasetId}"),
            ("POST", "/report/dataset/preview"),
            ("POST", "/report/dataset/{datasetId}/sql"),
            ("GET", "/report/dashboard/list"),
            ("GET", "/report/dashboard/{dashboardId}"),
            ("POST", "/report/dashboard"),
            ("DELETE", "/report/dashboard/{dashboardId}"),
            // sys_web_hook_router
            ("GET", "/monitor/webHook/list"),
            ("POST", "/monitor/webHook/export"),
            ("PUT", "/monitor/webHook/{id}/status"),
            ("POST", "/monitor/webHook/{id}/test"),
            ("GET", "/monitor/webHook/{id}"),
            ("DELETE", "/monitor/webHook/{id}"),
            ("POST", "/monitor/webHook"),
            ("PUT", "/monitor/webHook"),
            ("GET", "/monitor/webHook/log/list"),
            ("POST", "/monitor/webHook/log/export"),
            ("DELETE", "/monitor/webHook/log/clean"),
            ("POST", "/monitor/webHook/log/dead-letter/retry"),
            ("POST", "/monitor/webHook/log/{ids}/retry"),
            ("GET", "/monitor/webHook/log/{id}"),
            ("DELETE", "/monitor/webHook/log/{id}"),
            // sys_web_hook_router（事件目录，开放域 m20261003_000002）
            ("GET", "/system/webhook/event/list"),
            ("POST", "/system/webhook/{id}/test-send"),
            // sys_flow_router（审批工作流：管理视图走权限表，个人数据走仅登录白名单）
            ("GET", "/system/flow/list"),
            ("GET", "/system/flow/todo"),
            ("GET", "/system/flow/mine"),
            ("GET", "/system/flow/done"),
            ("GET", "/system/flow/pending-count"),
            ("GET", "/system/flow/task/{taskId}"),
            ("POST", "/system/flow/demo/submit"),
            ("POST", "/system/flow/graph/submit"),
            ("POST", "/system/flow/demo/{docId}/resubmit"),
            ("POST", "/system/flow/demo/{docId}/withdraw"),
            ("POST", "/system/flow/task/{taskId}/action"),
            ("POST", "/system/flow/task/{taskId}/countersign-add"),
            ("POST", "/system/flow/export"),
            // flow_definition_router（G-02 M1：可视化流程定义 CRUD/发布）
            ("GET", "/system/flow/definition/list"),
            ("GET", "/system/flow/definition/{flowId}"),
            ("POST", "/system/flow/definition"),
            ("PUT", "/system/flow/definition"),
            ("POST", "/system/flow/definition/publish/{flowId}"),
            ("DELETE", "/system/flow/definition/{flowId}"),
        ];

        let mut uncovered: Vec<(&str, &str)> = Vec::new();
        for &(method, path) in PROTECTED_ROUTES {
            if get_required_perm(method, path).is_none() && !is_login_only_path(method, path) {
                uncovered.push((method, path));
            }
        }
        assert!(
            uncovered.is_empty(),
            "以下受保护路由未登记权限映射且不在仅登录白名单（deny_by_default=true 下会被 403 误伤，fail-open 下存在越权风险）: {:?}",
            uncovered
        );
    }

    /// W-15：flow 带参路径的参数名必须与 router 注册**逐字一致**
    ///
    /// V6-E3 的失效模式：参数名不一致 ⇒ 查表失败 ⇒ fail-open 静默放行 / fail-closed 误拦 403。
    /// 本用例把 flow 全部带参路由钉在测试里，后续改名会立即红。
    #[test]
    fn test_flow_param_names_match_router() {
        for (method, path) in [
            ("GET", "/system/flow/task/{taskId}"),
            ("POST", "/system/flow/demo/{docId}/resubmit"),
            ("POST", "/system/flow/demo/{docId}/withdraw"),
            ("POST", "/system/flow/task/{taskId}/action"),
            ("POST", "/system/flow/task/{taskId}/countersign-add"),
            ("POST", "/system/flow/task/{taskId}/countersign-del"),
        ] {
            assert!(
                is_login_only_path(method, path),
                "flow 仅登录路由未登记或参数名与 router 不一致（静默 fail-open/403 风险）: {method} {path}"
            );
        }
    }

    #[test]
    fn test_delete_param_names_match_router() {
        // P0-1 回归：10 个 DELETE 接口的路径参数名必须与 router 注册一致（MatchedPath 精确匹配），
        // 否则 get_required_perm 返回 None，fail-open 下仅需登录即可删除。
        assert_eq!(
            get_required_perm("DELETE", "/system/role/{id}"),
            Some("system:role:remove")
        );
        assert_eq!(
            get_required_perm("DELETE", "/monitor/job/{jobId}"),
            Some("monitor:job:remove")
        );
        assert_eq!(
            get_required_perm("DELETE", "/system/dict/type/{dictId}"),
            Some("system:dict:remove")
        );
        assert_eq!(
            get_required_perm("DELETE", "/system/dict/data/{dictCode}"),
            Some("system:dict:remove")
        );
        assert_eq!(
            get_required_perm("DELETE", "/system/notice/{noticeId}"),
            Some("system:notice:remove")
        );
        assert_eq!(
            get_required_perm("DELETE", "/system/config/{configId}"),
            Some("system:config:remove")
        );
        assert_eq!(
            get_required_perm("DELETE", "/system/post/{postId}"),
            Some("system:post:remove")
        );
        assert_eq!(
            get_required_perm("DELETE", "/tool/gen/{tableId}"),
            Some("tool:gen:remove")
        );
        assert_eq!(
            get_required_perm("DELETE", "/system/backup/{backupId}"),
            Some("system:backup:remove")
        );
        assert_eq!(
            get_required_perm("DELETE", "/system/task/{taskId}"),
            Some("system:task:remove")
        );
    }

    /// O-5：源码级"路由注册 ⊆ 权限登记"守卫（权威完整性检查）
    ///
    /// 与 `test_all_protected_routes_covered`（手写清单，便于人读）不同，本用例**直接扫描源码**：
    /// `router/mod.rs` 的 `protected` 子树 merge 清单 → 各 router 函数体 → 全部 `.route(...)`。
    /// 由此消除"新增路由漏登记 ⇒ 测试假绿 + 运行时 403（fail-closed）/ 越权（fail-open）"的结构性弱点。
    #[test]
    fn test_scanned_protected_routes_are_registered() {
        let scanned = scan_protected_routes();
        assert!(
            scanned.len() > 250,
            "扫描到的受保护路由数异常偏少（{}），疑似解析器失效",
            scanned.len()
        );
        let mut uncovered: Vec<String> = Vec::new();
        for (method, path) in &scanned {
            if get_required_perm(method, path).is_none() && !is_login_only_path(method, path) {
                uncovered.push(format!("{method} {path}"));
            }
        }
        uncovered.sort();
        uncovered.dedup();
        assert!(
            uncovered.is_empty(),
            "以下受保护路由未登记权限映射且不在仅登录白名单（fail-closed 下 403 生产事故 / fail-open 下越权）：{uncovered:#?}"
        );
    }

    /// 扫描 `src/router` 中注册于 `protected` 子树内的全部 `.route(...)`，返回 (METHOD, path)
    ///
    /// axum 的 `Router` 不支持运行时枚举，故以源码解析代替 ⇒ 解析口径见
    /// [`scan_protected_routes_detailed`]（① `router/mod.rs` 取 `.merge()` 目标；
    /// ② 函数体花括号配平截取；③ 括号内首字符串字面量为路径、`get/post/put/delete/patch` 为方法）。
    /// 薄封装：判据全部在 [`scan_protected_routes_detailed`]，本函数只摊平。
    /// **不得**另写第二个 router 解析器——两处解析口径必然漂移（b74 §3.1 反向锁即复用此管线）。
    fn scan_protected_routes() -> Vec<(String, String)> {
        scan_protected_routes_detailed()
            .into_iter()
            .flat_map(|(_, _, _, routes)| routes)
            .collect()
    }

    /// 同上，但**按 router 构建函数分组**保留归属信息，返回
    /// `(module, fn 名, 该函数是否挂 platform_only_guard, [(METHOD, path)])`。
    ///
    /// 为什么要"按函数分组"：`platform_only_guard` 是以 `.route_layer(...)` 挂在
    /// **某个 Router 构建函数**的链尾，作用域即该函数产出的路由集合。只有拿到函数粒度，
    /// 才能问"挂了守卫的这些路径，它们的 perms 前缀是否都登记进了
    /// `PLATFORM_ONLY_PERM_PREFIXES`"（B3 反向锁）。按整文件判定会把同文件里
    /// **未受守卫**的路由一并算进来，得出比真实约束更宽的集合 ⇒ 误红或漏红。
    fn scan_protected_routes_detailed() -> Vec<(String, String, bool, Vec<(String, String)>)> {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/src/router");
        let mod_rs =
            std::fs::read_to_string(format!("{dir}/mod.rs")).expect("读取 router/mod.rs 失败");
        let seg_start = mod_rs
            .find("let protected = Router::new()")
            .expect("未找到 protected 子树起始");
        let seg_rest = &mod_rs[seg_start..];
        let seg_end = seg_rest
            .find("oper_log_middleware")
            .expect("未找到 protected 子树结束标记");
        let seg = &seg_rest[..seg_end];

        // ① 抽取 `.merge(<module>::<fn>())` 目标
        let mut targets: Vec<(String, String)> = Vec::new();
        let mut rest = seg;
        while let Some(i) = rest.find(".merge(") {
            rest = &rest[i + ".merge(".len()..];
            let close = rest.find(')').expect("merge 调用未闭合");
            let arg = rest[..close].trim();
            if let Some(path) = arg.strip_prefix("crate::") {
                // 形如 `crate::audit::router::audit_change_routes(`：
                // 去掉 crate:: 前缀后，末段为函数名（去尾随 '('），前段为 src/ 下的模块文件路径
                if let Some((file_path, f)) = path.rsplit_once("::") {
                    targets.push((
                        file_path.replace("::", "/"),
                        f.trim().trim_end_matches('(').trim().to_string(),
                    ));
                }
            } else if let Some((m, f)) = arg.split_once("::") {
                // arg 形如 `auth_router::protected_auth_routes(`（首个 ')' 前的调用前缀）
                targets.push((
                    m.trim().to_string(),
                    f.trim().trim_end_matches('(').trim().to_string(),
                ));
            }
        }
        assert!(
            targets.len() > 30,
            "protected 子树 merge 清单解析异常（{} 项）",
            targets.len()
        );

        let mut out: Vec<(String, String, bool, Vec<(String, String)>)> = Vec::new();
        let src_root = concat!(env!("CARGO_MANIFEST_DIR"), "/src");
        for (module, func) in targets {
            // module 含 '/' 说明是 src/ 下的跨目录模块（如 audit/router），
            // 否则按惯例解析为 src/router/ 下的平级路由文件
            let src = if module.contains('/') {
                std::fs::read_to_string(format!("{src_root}/{module}.rs"))
            } else {
                std::fs::read_to_string(format!("{dir}/{module}.rs"))
            }
            .unwrap_or_else(|e| panic!("读取 {module}.rs 失败: {e}"));
            let body = extract_fn_body(&src, &func)
                .unwrap_or_else(|| panic!("在 {module}.rs 中未找到函数 {func}"));
            // 守卫挂载判定只看**函数体**（含 `.route_layer(...platform_only_guard)`）
            let guarded = body.contains("platform_only_guard");
            let mut routes: Vec<(String, String)> = Vec::new();
            let mut r = body.as_str();
            while let Some(i) = r.find(".route(") {
                let from_call = &r[i + ".route(".len() - 1..];
                let (args, consumed) = take_balanced_parens(from_call)
                    .unwrap_or_else(|| panic!("{module}::{func} 的 .route( 未闭合"));
                let path = first_string_literal(args).unwrap_or_else(|| {
                    panic!("{module}::{func} 的 .route 首参不是字符串字面量: {args}")
                });
                let methods = extract_http_methods(args);
                assert!(
                    !methods.is_empty(),
                    "{module}::{func} 路由 {path} 未识别到 HTTP 方法: {args}"
                );
                for m in methods {
                    routes.push((m, path.clone()));
                }
                r = &from_call[consumed..];
            }
            out.push((module, func, guarded, routes));
        }
        out
    }

    /// 取 `src` 的函数体（`fn <name>` 起第一个 `{` 到配平 `}`），支持 `pub`/`pub(crate)` 前缀
    fn extract_fn_body(src: &str, name: &str) -> Option<String> {
        let needle = format!("fn {name}(");
        let start = src.find(&needle)?;
        let after = &src[start..];
        let brace = after.find('{')?;
        let body = &after[brace..];
        let bytes = body.as_bytes();
        let mut depth = 0usize;
        let mut in_str = false;
        let mut i = 0usize;
        while i < bytes.len() {
            let b = bytes[i];
            // 行注释：跳到行尾（避免注释里的括号干扰配平）
            if !in_str && b == b'/' && bytes.get(i + 1) == Some(&b'/') {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            match b {
                b'"' => in_str = !in_str,
                b'{' if !in_str => depth += 1,
                b'}' if !in_str => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(body[..=i].to_string());
                    }
                }
                _ => {}
            }
            i += 1;
        }
        None
    }

    /// 取以 `(` 起始的平衡括号内容，返回 (内部文本, 含括号总长度)
    fn take_balanced_parens(s: &str) -> Option<(&str, usize)> {
        let bytes = s.as_bytes();
        if bytes.first() != Some(&b'(') {
            return None;
        }
        let mut depth = 0usize;
        let mut in_str = false;
        for (i, &b) in bytes.iter().enumerate() {
            match b {
                b'"' => in_str = !in_str,
                b'(' if !in_str => depth += 1,
                b')' if !in_str => {
                    depth -= 1;
                    if depth == 0 {
                        return Some((&s[1..i], i + 1));
                    }
                }
                _ => {}
            }
        }
        None
    }

    /// 取首个双引号字符串字面量内容
    fn first_string_literal(s: &str) -> Option<String> {
        let start = s.find('"')?;
        let rest = &s[start + 1..];
        let end = rest.find('"')?;
        Some(rest[..end].to_string())
    }

    /// 抽取 axum 方法路由器标识符（`get(...)` / `post(...)` / `put(...)` / `delete(...)` / `patch(...)`）
    fn extract_http_methods(args: &str) -> Vec<String> {
        const METHODS: [&str; 5] = ["get", "post", "put", "delete", "patch"];
        let bytes = args.as_bytes();
        let mut out: Vec<String> = Vec::new();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i].is_ascii_alphabetic() {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let word = &args[start..i];
                let mut j = i;
                while j < bytes.len() && (bytes[j] as char).is_whitespace() {
                    j += 1;
                }
                if j < bytes.len()
                    && bytes[j] == b'('
                    && METHODS.contains(&word)
                    && !out.iter().any(|x| x.eq_ignore_ascii_case(word))
                {
                    out.push(word.to_ascii_uppercase());
                }
                continue;
            }
            i += 1;
        }
        out
    }

    // ===== 消息渠道与模板管理权限映射 =====
    #[test]
    fn test_msg_channel_perms() {
        assert_eq!(
            get_required_perm("GET", "/system/msg/channel/list"),
            Some("system:msg:channel:list")
        );
        assert_eq!(
            get_required_perm("GET", "/system/msg/channel/{channelId}"),
            Some("system:msg:channel:list")
        );
        assert_eq!(
            get_required_perm("POST", "/system/msg/channel"),
            Some("system:msg:channel:add")
        );
        assert_eq!(
            get_required_perm("PUT", "/system/msg/channel"),
            Some("system:msg:channel:edit")
        );
        assert_eq!(
            get_required_perm("DELETE", "/system/msg/channel/{channelId}"),
            Some("system:msg:channel:remove")
        );
        assert_eq!(
            get_required_perm("POST", "/system/msg/channel/test/{channelId}"),
            Some("system:msg:channel:test")
        );
    }

    #[test]
    fn test_msg_template_perms() {
        assert_eq!(
            get_required_perm("GET", "/system/msg/template/list"),
            Some("system:msg:template:list")
        );
        assert_eq!(
            get_required_perm("GET", "/system/msg/template/{templateId}"),
            Some("system:msg:template:list")
        );
        assert_eq!(
            get_required_perm("POST", "/system/msg/template"),
            Some("system:msg:template:add")
        );
        assert_eq!(
            get_required_perm("PUT", "/system/msg/template"),
            Some("system:msg:template:edit")
        );
        assert_eq!(
            get_required_perm("DELETE", "/system/msg/template/{templateId}"),
            Some("system:msg:template:remove")
        );
    }

    #[test]
    fn test_msg_log_perms() {
        assert_eq!(
            get_required_perm("GET", "/system/msg/log/list"),
            Some("system:msg:log:list")
        );
        assert_eq!(
            get_required_perm("POST", "/system/msg/log/export"),
            Some("system:msg:log:list"),
            "导出复用列表权限，不新增权限键"
        );
        assert_eq!(
            get_required_perm("DELETE", "/system/msg/log/{logIds}"),
            Some("system:msg:log:remove")
        );
        assert_eq!(
            get_required_perm("DELETE", "/system/msg/log/clean"),
            Some("system:msg:log:clean")
        );
        // 发送 / 重试 / 标记重试 / 批量重试对齐 log:retry 按钮权限
        assert_eq!(
            get_required_perm("POST", "/system/msg/send"),
            Some("system:msg:log:retry")
        );
        assert_eq!(
            get_required_perm("POST", "/system/msg/log/retry/{logIds}"),
            Some("system:msg:log:retry")
        );
        assert_eq!(
            get_required_perm("POST", "/system/msg/log/retryPending/{batch}"),
            Some("system:msg:log:retry")
        );
        assert_eq!(
            get_required_perm("POST", "/system/msg/log/markPending/{logIds}"),
            Some("system:msg:log:retry")
        );
    }

    #[test]
    fn test_msg_wrong_method_no_perm() {
        // 方法混淆不应命中（如 DELETE channel/list、GET channel 新增），防绕过
        assert_eq!(
            get_required_perm("DELETE", "/system/msg/channel/list"),
            None
        );
        assert_eq!(get_required_perm("POST", "/system/msg/channel/list"), None);
        assert_eq!(get_required_perm("GET", "/system/msg/log/clean"), None);
        assert_eq!(get_required_perm("GET", "/system/msg/send"), None);
    }

    /// 批次 3：L3 租户自建导航的权限映射 + 参数名逐字一致（`{l3Id}` 与 router 注册一致）
    #[test]
    fn test_tenant_nav_perms_and_param_names() {
        assert_eq!(
            get_required_perm("GET", "/system/tenant/menu/list"),
            Some("system:tenantMenu:list")
        );
        assert_eq!(
            get_required_perm("GET", "/system/tenant/menu/options"),
            Some("system:tenantMenu:list")
        );
        assert_eq!(
            get_required_perm("POST", "/system/tenant/menu"),
            Some("system:tenantMenu:add")
        );
        assert_eq!(
            get_required_perm("PUT", "/system/tenant/menu"),
            Some("system:tenantMenu:edit")
        );
        assert_eq!(
            get_required_perm("DELETE", "/system/tenant/menu/{l3Id}"),
            Some("system:tenantMenu:remove")
        );
        // 参数名不匹配 ⇒ 查表失败 ⇒ fail-open 下越权 / fail-closed 下误拦，故钉死
        assert_eq!(
            get_required_perm("DELETE", "/system/tenant/menu/{id}"),
            None,
            "参数名必须与 router 注册逐字一致（{{l3Id}}）"
        );
        // 方法混淆不应命中
        assert_eq!(get_required_perm("GET", "/system/tenant/menu"), None);
        assert_eq!(get_required_perm("POST", "/system/tenant/menu/list"), None);
    }

    // ==================== 批七十四 B3：平台专属归属的**反向**形状锁 ====================
    //
    // 既有契约锁（menu_perm_contract / PROTECTED_ROUTES）只能证明"登记的都是对的"，
    // 证明不了"该登记的都登记了"。告警规则族正是从锁的背面漏出去：请求层整组挂了
    // `platform_only_guard`（租户一律 403），但 `PLATFORM_ONLY_PERM_PREFIXES` 漏登记
    // ⇒ `is_grantable_perm` 判"可授" ⇒ 菜单 4110 随 `common` 模板复制给租户管理员
    // ⇒ 租户看得见"告警规则"、点进去必然 403（AGENTS 落地准则 2 点名的假入口）。
    // 本组锁把"守卫挂载 ⇒ 必须进注册表"这个方向钉死。

    /// 反向锁①：**挂了 `platform_only_guard` 的路由，其 perms 必须被注册表判为平台专属**。
    ///
    /// 判据按 (方法, 路径模板) **逐字**反查 `PERM_ROUTE_TABLE`（复用 `get_required_perm`），
    /// 不用路径字符串前缀匹配——后者会把 `/monitor/logininfor/*` 误归进 `/monitor/log` 组
    /// （本批 §3.0 剔除过的同类工具错误），一旦误归类，锁会因"看起来已覆盖"而漏红。
    ///
    /// 归属判定**直接复用运行时的同一个谓词** `is_platform_only_perm`，不在锁里二次推导
    /// "perms 前缀"：注册表本身是前缀表，自行截段既脆弱（首轮实测就把
    /// `monitor:alert:list` 截成 `monitor:`，三个族被压成一种 ⇒ 判据退化）又等于造出
    /// 第二份判据（AGENTS 单一事实源）。
    #[test]
    fn guarded_platform_routes_have_registered_perm_prefixes() {
        let detail = scan_protected_routes_detailed();
        let mut unregistered: Vec<String> = Vec::new();
        let mut unmapped: Vec<String> = Vec::new();
        let mut guarded_perms: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
        let mut guarded_route_count = 0usize;

        for (module, func, guarded, routes) in &detail {
            if !*guarded {
                continue;
            }
            for (method, path) in routes {
                guarded_route_count += 1;
                match get_required_perm(method, path) {
                    Some(perm) => {
                        guarded_perms.insert(perm);
                        if !crate::common::tenant::is_platform_only_perm(perm) {
                            unregistered.push(format!(
                                "{module}::{func} {method} {path} ⇒ perm={perm} 未被注册表判为平台专属"
                            ));
                        }
                    }
                    None => unmapped.push(format!("{module}::{func} {method} {path}")),
                }
            }
        }

        // 控制组（防"解析器退化 ⇒ 空集合 ⇒ 虚锁"）：守卫面必须真实被看见。
        // 这些下标取自本轮实测；若哪天 router 组织形式变了导致扫描数骤降，本行先红，
        // 而不是让上面那条判据在"0 条待检"上绿过去（同 §3.9 的"看不见目标必须响亮失败"）。
        assert!(
            guarded_route_count >= 20 && guarded_perms.len() >= 20,
            "platform_only_guard 扫描面异常（路由 {guarded_route_count} 条 / perms {} 种），\
             反向锁①即将空转 ⇒ 请先修 scan_protected_routes_detailed 的解析口径",
            guarded_perms.len()
        );
        assert!(
            guarded_perms
                .iter()
                .any(|p| p.starts_with("monitor:alert:")),
            "反向锁①必须覆盖到告警规则族（本轮真缺陷的回归对象）；实际 perms 集合：{guarded_perms:?}"
        );

        assert!(
            unregistered.is_empty(),
            "以下路由在请求层被 platform_only_guard 封为平台专属（租户一律 403），\
             但其 perms 未登记进 PLATFORM_ONLY_PERM_PREFIXES ⇒ is_grantable_perm 判可授、\
             菜单随 common 模板流入租户 ⇒ 假入口：\n{}",
            unregistered.join("\n")
        );
        assert!(
            unmapped.is_empty(),
            "以下平台专属路由在 PERM_ROUTE_TABLE 中查不到 perms（仅需登录），\
             反向锁对它**无从判定** ⇒ 请登记 perms 或显式加入仅登录白名单并说明理由：\n{}",
            unmapped.join("\n")
        );
    }

    /// 反向锁②：注册表里每条前缀必须**确有其键**（防止条目腐化成死条款/错别字）。
    #[test]
    fn platform_only_prefixes_are_all_live() {
        let perms: std::collections::BTreeSet<&str> =
            super::PERM_ROUTE_TABLE.iter().map(|(_, _, p)| *p).collect();
        let mut dead: Vec<&str> = Vec::new();
        for prefix in crate::common::tenant::PLATFORM_ONLY_PERM_PREFIXES {
            if !perms.iter().any(|p| p.starts_with(prefix)) {
                dead.push(*prefix);
            }
        }
        assert!(
            dead.is_empty(),
            "PLATFORM_ONLY_PERM_PREFIXES 中以下前缀在 PERM_ROUTE_TABLE 里找不到任何 perms，\
             属死条款或拼写漂移（该条判据实际不生效）：{dead:?}"
        );
    }

    /// 自检：反向锁①的判据必须**能红**——告警族 perms 在"去掉 `monitor:alert:` 的注册表"
    /// 下必须被判为非平台专属（证明本锁不是恒真断言，同 view_reachability_selftest 的纪律）。
    #[test]
    fn reverse_lock_is_falsifiable() {
        let alert_perms: Vec<&str> = super::PERM_ROUTE_TABLE
            .iter()
            .filter(|(_, _, p)| p.starts_with("monitor:alert:"))
            .map(|(_, _, p)| *p)
            .collect();
        assert!(
            !alert_perms.is_empty(),
            "告警族在 PERM_ROUTE_TABLE 中无条目 ⇒ 本自检失去约束对象"
        );
        // 合成"注册表漏登记"态：只留三条无关前缀
        let stripped: &[&str] = &["system:tenant:domain:", "tool:gen:", "monitor:cache:"];
        for perm in &alert_perms {
            assert!(
                !stripped.iter().any(|p| perm.starts_with(p)),
                "合成实验失败：去掉 monitor:alert: 后 {perm} 仍被判已登记 ⇒ 反向锁①恒真，无判据力"
            );
            // 同时确认真实注册表**确实**覆盖了它（否则上一行只是在测空气）
            assert!(
                crate::common::tenant::is_platform_only_perm(perm),
                "{perm} 未被真实注册表判为平台专属 ⇒ B3 修复未落地"
            );
        }
    }
}
