//! 登录日志 Handler（Axum 原生实现）
//!
//! 接口路径对齐前端调用规范：
//! - GET    /monitor/logininfor/list            分页查询登录日志
//! - DELETE /monitor/logininfor/{infoIds}       批量删除登录日志
//! - GET    /monitor/logininfor/unlock/{userName} 解锁用户（清除登录失败日志）
//! - DELETE /monitor/logininfor/clean           清空登录日志
//! - POST   /monitor/logininfor/export          导出登录日志列表

use crate::common::extract::LenientForm;
use axum::extract::{Path, Query, State};
use axum::response::Response;
use std::sync::Arc;

use crate::common::constants::{MAX_BATCH_DELETE_SIZE, SUPER_ADMIN_USER_ID};
use crate::common::excel::{CellValue, ExcelColumn, export_to_excel};
use crate::common::{AjaxResult, AppError, TableDataInfo};
use crate::entity::sys_logininfor::Model as SysLogininforModel;
use crate::middleware::Operator;
use crate::service::sys_logininfor_service::{LoginDailyStat, LogininforQueryDto};
use crate::shared_store::lockout;
use crate::state::AppState;
use crate::utils::parse_id_list;

/// GET /monitor/logininfor/list
/// 分页查询登录日志
#[utoipa::path(
    get,
    path = "/monitor/logininfor/list",
    params(LogininforQueryDto),
    responses(
        (status = 200, description = "查询成功", body = TableDataInfo<SysLogininforModel>),
        (status = 500, description = "服务器错误"),
    ),
    tag = "monitor-logininfor"
)]
pub async fn list(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Query(query): Query<LogininforQueryDto>,
) -> Result<TableDataInfo<SysLogininforModel>, AppError> {
    let (rows, total) = state
        .logininfor_service
        .get_logininfor_page(
            query,
            crate::common::tenant::tenant_scope(operator.tenant_id()),
        )
        .await?;
    Ok(TableDataInfo::new(total, rows))
}

/// GET /monitor/my-login/list
/// 分页查询**本人**登录记录（自助入口，仅登录，无需 RBAC）
///
/// 与 [`list`] 的差别只有数据范围：属主谓词恒由登录态给出（`user_name` 精确相等），
/// 调用方传入的 `userName` 一律忽略——前端「我的登录」面板不得指定他人。
///
/// 为什么必须有独立端点（而不是复用 `list` + 前端筛选）：`sys_logininfor` 没有 user_id 列，
/// 复用管理员接口意味着**全租户日志先下发到浏览器**再在前端筛，低权用户拿到的响应里
/// 就带着他人的 IP、失败原因与登录时刻；且 `list` 要求 `monitor:logininfor:list`，
/// 无该键的用户连自己的记录都看不到（前端 tab 的权限键 `monitor:mylogin:list` 已随
/// `m20260802_000003_merge_session_login_menus` 删除 ⇒ 恒不可见）。这与 v5-N5 为
/// 「我的会话」新增 `/monitor/my-session/list` 是同一形状，两条自助入口必须对称。
#[utoipa::path(
    get,
    path = "/monitor/my-login/list",
    params(LogininforQueryDto),
    responses(
        (status = 200, description = "查询成功", body = TableDataInfo<SysLogininforModel>),
        (status = 500, description = "服务器错误"),
    ),
    tag = "monitor-logininfor"
)]
pub async fn my_login_list(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Query(query): Query<LogininforQueryDto>,
) -> Result<TableDataInfo<SysLogininforModel>, AppError> {
    // b427：属主身份必须带 **user_id**（`user_id_i64()` 严格解析，畸形令牌 fail-closed）。
    // 只按用户名匹配有两个真实后果：改名后查不到改名前的历史、同名换人会看到前者的记录
    // （`sys_logininfor` 的 user_id 列由 m20260926_000003 加了并已回填）。
    let owner_id = operator.user_id_i64()?;
    let (rows, total) = state
        .logininfor_service
        .get_my_logininfor_page(
            query,
            crate::common::tenant::tenant_scope(operator.tenant_id()),
            (owner_id, operator.username()),
        )
        .await?;
    Ok(TableDataInfo::new(total, rows))
}

/// DELETE /monitor/logininfor/{infoIds}
/// 批量删除登录日志（infoIds 为逗号分隔的 ID 字符串）
#[utoipa::path(
    delete,
    path = "/monitor/logininfor/{infoIds}",
    params(
        ("infoIds" = String, Path, description = "登录日志 ID 列表（逗号分隔）")
    ),
    responses(
        (status = 200, description = "删除成功", body = AjaxResult<serde_json::Value>),
        (status = 400, description = "日志 ID 不合法"),
    ),
    tag = "monitor-logininfor"
)]
pub async fn remove(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(info_ids): Path<String>,
) -> Result<AjaxResult<()>, AppError> {
    let ids: Vec<i64> = parse_id_list::<i64>(&info_ids)?;

    if ids.is_empty() {
        return Err(AppError::bad_request(&crate::tr!(
            "error.login_log.id_invalid"
        )));
    }
    if ids.len() > MAX_BATCH_DELETE_SIZE {
        return Err(AppError::bad_request(&crate::tr!(
            "error.common.batch_size_exceeded",
            max = MAX_BATCH_DELETE_SIZE
        )));
    }

    // 多租户：租户操作者仅能删除本租户日志；平台（tenant_id=0）全量
    state
        .logininfor_service
        .delete_logininfors(
            ids,
            crate::common::tenant::tenant_scope(operator.tenant_id()),
        )
        .await?;
    Ok(AjaxResult::success_msg(&crate::tr!("msg.success.delete")))
}

/// 解锁目标是否在操作者可见范围内（b339）。
///
/// - 平台操作者（`tid = 0`）恒放行；
/// - 租户操作者只能解锁**本租户**用户；
/// - `None`（用户名不存在）保持既有幂等语义：放行（DB 删 0 行，store 清理一个不存在的
///   用户名对应的计数不会影响任何真实用户）。
///
/// 入参取 `Option<tenant_id>` 而不是整行 Model：判定只依赖归属这一个事实，
/// 单测也不需要构造完整用户行。判定本身复用 `common::tenant::tenant_allowed`。
fn unlock_target_allowed(operator_tid: i64, target_tenant_id: Option<i64>) -> bool {
    target_tenant_id.is_none_or(|tid| crate::common::tenant::tenant_allowed(operator_tid, tid))
}

/// POST /monitor/logininfor/unlock/{userName}
/// 解锁用户（删除该用户的登录失败日志）
#[utoipa::path(
    post,
    path = "/monitor/logininfor/unlock/{userName}",
    params(
        ("userName" = String, Path, description = "用户名")
    ),
    responses(
        (status = 200, description = "解锁成功", body = AjaxResult<serde_json::Value>),
        (status = 404, description = "用户不存在"),
    ),
    tag = "monitor-logininfor"
)]
pub async fn unlock(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(user_name): Path<String>,
) -> Result<AjaxResult<()>, AppError> {
    // 超管保护（P0-R81-006）：禁止解锁超级管理员账号（M-2 + M-3 Major：使用常量替代硬编码）
    // 防止通过解锁接口重置超管的登录失败计数。
    // b71 吞错治理：原写法 `if let Ok(Some(user)) = …await` 把**数据库故障**折叠成"不是超管"，
    // 令这道守卫在 DB 抖动时静默失效（fail-open）——守卫所依赖的读取必须 fail-closed。
    let target = state.user_service.get_user_by_username(&user_name).await?;
    if target
        .as_ref()
        .is_some_and(|u| u.user_id == SUPER_ADMIN_USER_ID)
    {
        return Err(AppError::new(
            403,
            crate::tr!("error.login_log.admin_unlock_forbidden"),
        ));
    }

    // b339：跨租户清零修复。登录失败计数键是 `login_fail:{user_name}`，**没有租户维度**；
    // 旧实现无条件 `del`：A 租管理员对 B 租用户调用时，DB 侧 `unlock_user` 按 tenant_scope
    // 删 0 行仍返回 Ok，随后把 B 租的爆破锁定计数清掉 ⇒ 5 次/5 分钟锁定被静默重置。
    // 归属判定必须先于 DB 删除与 store 清理（否则"删 0 行"看起来像成功）。
    if !unlock_target_allowed(operator.tenant_id(), target.as_ref().map(|u| u.tenant_id)) {
        return Err(AppError::new(403, crate::tr!("error.common.forbidden")));
    }

    // 多租户：租户操作者仅能解锁本租户用户（不跨租户清除登录失败日志）。
    //
    // b416：目标存在时以**账号本名**为准，而不是管理员传进来的那串字符。SQLite 的
    // 用户名比较是 BINARY（大小写敏感）：路径参数 `Admin` 与账号 `admin` 不是同一串，
    // 按原始参数删日志会留下该账号的失败行（解锁"生效"但日志没清干净）；账号不存在时
    // 退回原始参数，保持"删 0 行也算成功"的幂等语义。
    let target_name = target
        .as_ref()
        .map(|u| u.user_name.clone())
        .unwrap_or_else(|| user_name.clone());
    state
        .logininfor_service
        .unlock_user(
            &target_name,
            crate::common::tenant::tenant_scope(operator.tenant_id()),
        )
        .await?;
    // 同步重置共享态存储中的登录失败计数，否则用户仍会被锁定。
    //
    // b416：键**必须**走 `shared_store::lockout` 的同一派生（trim + 小写折叠）。
    // 改造前这里是拿原始路径参数直接拼 `login_fail:` 键：
    // MySQL 默认 `*_ci` 排序规则下 `Admin` 与 `admin` 解析到同一账号、日志行保留
    // 用户输入的原始大小写 ⇒ 管理员对着日志行点「解锁」，删的是
    // `login_fail:Admin`（不存在），计数实际在 `login_fail:admin`：
    // 接口 200「解锁成功」、DB 失败日志被删、**账号仍然锁定**（真机复现见 b416 台账）。
    //
    // 同时清 `totp:login_fail`：界面承诺是"解锁用户"，而被 TOTP 验证码锁定
    // （连续错 5 次 / 10 分钟）的账号在只清密码一族时**解锁后依然登不进去**。
    match lockout::clear_account_lockouts(state.store.as_ref(), &target_name).await {
        Ok(0) => {
            // 两个键都不存在：账号本来就没被锁定（或锁定窗口已过）。
            // 不是错误，但要能与"清掉了"区分开——否则"没锁"和"解锁成功"同形。
            tracing::debug!(user_name = %target_name, "解锁：该账号当前无锁定计数可清");
        }
        Ok(n) => {
            tracing::info!(user_name = %target_name, cleared = n, "解锁：已清零账号锁定计数");
        }
        Err(e) => {
            // best-effort：DB 侧失败日志已删，计数清零失败只影响"立即生效"，
            // 不能因此把整个请求判失败（管理员可重试）。但必须留痕——
            // 静默失败会让界面继续显示"解锁成功"而账号仍被锁。
            tracing::warn!(
                user_name = %target_name,
                error = %e,
                "解锁：账号锁定计数清零失败（接口仍返回成功，账号可能在 TTL 内继续被锁定）"
            );
        }
    }
    Ok(AjaxResult::success_msg(&crate::tr!("msg.success.unlock")))
}

/// 登录日志清理查询参数（兼容前端 addDateRange 嵌套格式 `params[beginTime]`/`params[endTime]`）
#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
#[serde(rename_all = "camelCase")]
pub struct LogininforCleanQuery {
    /// 清理时间范围起点（`%Y-%m-%d`），与 endTime 同时提供时执行按时间范围清理
    #[serde(alias = "params[beginTime]", default)]
    pub begin_time: Option<String>,
    /// 清理时间范围终点（`%Y-%m-%d`），与 beginTime 同时提供时执行按时间范围清理
    #[serde(alias = "params[endTime]", default)]
    pub end_time: Option<String>,
}

/// DELETE /monitor/logininfor/clean
/// 清空登录日志（可选按时间范围清理）
///
/// - 不传时间参数：清空全部登录日志（物理删除）。
/// - 传入 `params[beginTime]`/`params[endTime]`（`%Y-%m-%d`）：仅清理 `[begin, end]` 区间的日志。
#[utoipa::path(
    delete,
    path = "/monitor/logininfor/clean",
    params(LogininforCleanQuery),
    responses(
        (status = 200, description = "清空成功", body = AjaxResult<serde_json::Value>),
        (status = 500, description = "服务器错误"),
    ),
    tag = "monitor-logininfor"
)]
pub async fn clean(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Query(query): Query<LogininforCleanQuery>,
) -> Result<AjaxResult<serde_json::Value>, AppError> {
    let _gate = crate::common::resource_gate::try_enter(
        crate::common::resource_gate::HeavyEntry::BulkDelete,
    )?;
    // 多租户：租户操作者仅清理本租户日志；平台（tenant_id=0）全量
    let tenant_scope = crate::common::tenant::tenant_scope(operator.tenant_id());
    // 参数判定与 service 侧同一口径（b419 收敛到 `common::cleanup_range`）：
    // 空白串不算"提供"；恰好一侧提供 ⇒ 400。旧实现用 `is_some()` 判区间模式，
    // `params[beginTime]=&params[endTime]=` 会走 `delete_by_time_range(None, None)`
    // ⇒ 删除本租户全部登录日志。
    let has_range = crate::common::cleanup_range::parse_cleanup_range(
        query.begin_time.as_deref(),
        query.end_time.as_deref(),
    )?
    .is_some();
    let affected = if has_range {
        tracing::warn!(
            "登录日志清理（按时间范围）：begin={:?} end={:?}，操作者 = {}",
            query.begin_time,
            query.end_time,
            operator.username()
        );
        state
            .logininfor_service
            .clean_logininfors_by_range(
                query.begin_time.clone(),
                query.end_time.clone(),
                tenant_scope,
            )
            .await?
    } else {
        state
            .logininfor_service
            .clean_logininfors(tenant_scope)
            .await?;
        0 // 全量清空不返回具体数量，兼容既有契约
    };
    Ok(AjaxResult::success(
        serde_json::json!({ "affected": affected }),
    ))
}

/// POST /monitor/logininfor/export
/// 导出登录日志列表为 Excel
///
/// 前端 download() 发送 application/x-www-form-urlencoded，使用 Form 提取器
#[utoipa::path(
    post,
    path = "/monitor/logininfor/export",
    request_body(content = inline(LogininforQueryDto), content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 200, description = "导出成功", content_type = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
        (status = 500, description = "服务器错误"),
    ),
    tag = "monitor-logininfor"
)]
pub async fn export(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    LenientForm(query): LenientForm<LogininforQueryDto>,
) -> Result<Response, AppError> {
    let rows = state
        .logininfor_service
        .export_logininfors(
            query,
            crate::common::tenant::tenant_scope(operator.tenant_id()),
        )
        .await?;

    // b444：`status` 在界面走 `sys_common_status` 字典（`views/monitor/logininfor/index.vue`
    // 用 `useDict('sys_common_status')` 渲染状态列），导出却手写
    // `if status == "0" { 成功 } else { 失败 }`——b439/b440 立过案的同一族：
    // 未知值一律被说成「失败」（字典版未命中显示原 code），且字典改名后列表变、导出不变。
    let status_map = crate::common::excel::dict_label_map(
        &state.dict_service,
        "sys_common_status",
        crate::common::tenant::tenant_scope(operator.tenant_id()),
    )
    .await;
    let rows: Vec<SysLogininforModel> = rows
        .into_iter()
        .map(|mut r| {
            if let Some(s) = r.status.as_deref() {
                r.status = Some(crate::common::excel::dict_label_or_code(&status_map, s));
            }
            r
        })
        .collect();

    let columns = [
        ExcelColumn {
            key: "operId",
            header: ("日志编号", "Log ID"),
            getter: |r: &SysLogininforModel| CellValue::Number(r.info_id as f64),
        },
        ExcelColumn {
            key: "userName",
            header: ("用户名称", "Username"),
            getter: |r: &SysLogininforModel| {
                CellValue::Text(r.user_name.clone().unwrap_or_default().into())
            },
        },
        ExcelColumn {
            key: "ipaddr",
            header: ("IP地址", "IP Address"),
            getter: |r: &SysLogininforModel| {
                CellValue::Text(r.ipaddr.clone().unwrap_or_default().into())
            },
        },
        ExcelColumn {
            key: "loginLocation",
            header: ("登录地点", "Login Location"),
            getter: |r: &SysLogininforModel| {
                CellValue::Text(r.login_location.clone().unwrap_or_default().into())
            },
        },
        ExcelColumn {
            key: "browser",
            header: ("浏览器", "Browser"),
            getter: |r: &SysLogininforModel| {
                CellValue::Text(r.browser.clone().unwrap_or_default().into())
            },
        },
        ExcelColumn {
            key: "os",
            header: ("操作系统", "OS"),
            getter: |r: &SysLogininforModel| {
                CellValue::Text(r.os.clone().unwrap_or_default().into())
            },
        },
        ExcelColumn {
            key: "status",
            header: ("状态", "Status"),
            // b444：值已在上方 per-row 翻译成 `sys_common_status` 的标签
            getter: |r: &SysLogininforModel| {
                CellValue::Text(r.status.clone().unwrap_or_default().into())
            },
        },
        ExcelColumn {
            key: "msg",
            header: ("操作信息", "Message"),
            getter: |r: &SysLogininforModel| {
                CellValue::Text(r.msg.clone().unwrap_or_default().into())
            },
        },
        ExcelColumn {
            key: "loginTime",
            header: ("登录时间", "Login Time"),
            getter: |r: &SysLogininforModel| CellValue::from_opt_datetime(r.login_time),
        },
    ];

    export_to_excel(
        &crate::tr!("excel.sheet.logininfor"),
        &crate::tr!("excel.sheet.logininfor"),
        &columns,
        &rows,
    )
    .await
}

/// GET /monitor/logininfor/stats?days=7
/// 登录统计：最近 N 天每天成功/失败次数（首页仪表盘用）
///
/// days 参数范围 1-90，默认 7 天
#[utoipa::path(
    get,
    path = "/monitor/logininfor/stats",
    params(
        ("days" = Option<i64>, Query, description = "统计天数（1-90，默认 7）")
    ),
    responses(
        (status = 200, description = "查询成功", body = AjaxResult<Vec<LoginDailyStat>>),
        (status = 500, description = "服务器错误"),
    ),
    tag = "monitor-logininfor"
)]
pub async fn stats(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Query(params): Query<StatsQuery>,
) -> Result<AjaxResult<Vec<LoginDailyStat>>, AppError> {
    let days = params.days.unwrap_or(7).clamp(1, 90);
    let data = state
        .logininfor_service
        .daily_stats(
            days,
            crate::common::tenant::tenant_scope(operator.tenant_id()),
        )
        .await?;
    Ok(AjaxResult::success(data))
}

/// 统计查询参数
#[derive(Debug, Clone, serde::Deserialize, utoipa::IntoParams)]
pub struct StatsQuery {
    pub days: Option<i64>,
}

#[cfg(test)]
mod tests {
    use super::unlock_target_allowed;

    /// b339：解锁的归属判定必须"平台放行、同租放行、异租拒绝、不存在放行"。
    /// 第三档是本次修复的缺陷：旧实现直接清 `login_fail:{user_name}`，
    /// 异租用户的爆破锁定会被一条 200 响应静默重置。
    #[test]
    fn unlock_target_scope_is_tenant_aware() {
        assert!(
            unlock_target_allowed(0, Some(7)),
            "平台操作者（tid=0）必须能解锁任意租户用户"
        );
        assert!(unlock_target_allowed(7, Some(7)), "同租户必须放行");
        assert!(
            !unlock_target_allowed(7, Some(8)),
            "跨租户必须拒绝（否则全局失败计数被清零）"
        );
        assert!(
            unlock_target_allowed(7, None),
            "用户名不存在时保持幂等语义（删 0 行，无真实计数可清）"
        );
    }

    /// b416：解锁口的计数键必须走 `shared_store::lockout` 的同一派生，且两族一次清。
    ///
    /// 反证（双向）：把清零改回"原始路径参数直接拼 `login_fail:` 键"的形态后，第一条
    /// 断言变红——那正是"接口 200 但账号仍锁定"的根因；只清密码一族、漏掉
    /// `totp:login_fail` 时，第二条断言仍绿但 `account_lockout_keys` 的用例会红，
    /// 两者合起来钉住"解锁 = 真的解锁"。
    #[test]
    fn unlock_clears_lockouts_via_single_source() {
        use crate::common::prod_scan::{Scan, prod_file};
        let text = prod_file("src/handler/sys_logininfor_handler.rs", &Scan::default()).text();
        assert!(
            !text.contains(r#"format!("login_fail:"#),
            "解锁口不得自行拼 login_fail 键（必须走 shared_store::lockout，否则变体名解锁无效）"
        );
        assert!(
            text.contains("lockout::clear_account_lockouts"),
            "解锁必须调用 clear_account_lockouts（密码 + 登录 TOTP 两族一次清零）"
        );
    }
}
