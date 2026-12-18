// stepby-axum/src/handler/sys_user_handler.rs
//! 用户模块 Handler（Axum 原生实现）
//!
//! 接口路径与返回格式对齐 stepby-vue 前端调用规范：
//! - GET    /system/user/list                       分页查询用户
//! - POST   /system/user                            新增用户
//! - PUT    /system/user                            修改用户
//! - DELETE /system/user/{id}                       删除用户
//! - GET    /system/user/{id}                       查询用户详情
//! - PUT    /system/user/changeStatus               启停用户
//! - PUT    /system/user/resetPwd                   重置密码
//! - PUT    /system/user/profile/updatePwd          个人改密
//! - GET    /system/user/profile                    个人信息
//! - PUT    /system/user/profile                    修改个人信息
//! - POST   /system/user/profile/avatar             头像上传（multipart，imgUrl 在顶层）
//! - GET    /system/user/                           获取角色和部门（角色下拉用）
//! - PUT    /system/user/authRole                   分配用户角色
//! - GET    /system/user/authRole/{userId}          查询授权角色（user/roles 在顶层）
//! - GET    /system/user/deptTree                   部门下拉树

use crate::common::extract::LenientForm;
use axum::Json;
use axum::extract::{ConnectInfo, Multipart, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::Response;
use garde::Validate;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::Arc;
use utoipa::{IntoParams, ToSchema};

use crate::common::ValidatedJson;

use crate::common::constants::MAX_BATCH_DELETE_SIZE;
use crate::common::excel::{
    CellValue, ExcelColumn, ImportColumn, build_import_template_bytes, export_to_excel,
};
use crate::common::{AjaxResult, AppError, ServiceError, TableDataInfo, TreeSelectVo};
use crate::entity::sys_post::Model as SysPostModel;
use crate::entity::sys_role::Model as SysRoleModel;
use crate::entity::sys_user::Model as SysUserModel;
use crate::middleware::{Operator, TargetTenant};
use crate::service::sys_user_service::{
    ImportResultVo, ProfileUpdateDto, UserAddDto, UserAuthRoleVo, UserEditDto, UserPwdResetDto,
    UserPwdUpdateDto, UserQueryDto, UserVo,
};
use crate::service::user_erasure_service::UserErasureReport;
use crate::state::AppState;
use crate::utils::parse_id_list;

/// 导入文件大小上限（5 MB，足够承载数百行用户数据）
const MAX_IMPORT_SIZE: usize = 5 * 1024 * 1024;

// ==================== 辅助 DTO ====================

/// 启停用户请求体
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ChangeStatusDto {
    #[garde(skip)]
    pub user_id: i64,
    #[garde(length(chars, min = 1, max = 1))]
    pub status: String,
}

/// 分配用户角色请求体（对齐前端 PUT /system/user/authRole?userId=&roleIds=）
/// 本接口字段走 Query，这里同样走 Query 以保持兼容
#[derive(Debug, Deserialize, Validate, IntoParams)]
#[serde(rename_all = "camelCase")]
pub struct AssignAuthRoleDto {
    #[garde(range(min = 1))]
    pub user_id: i64,
    /// 逗号分隔的角色 ID 字符串（对齐前端 params.roleIds）
    #[garde(skip)]
    pub role_ids: String,
}

/// 个人改密请求体
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProfilePwdDto {
    #[garde(length(chars, max = 20), length(min = 5))]
    pub old_password: String,
    #[garde(length(chars, max = 20), length(min = 5))]
    pub new_password: String,
}

// ==================== Handler 实现 ====================

/// GET /system/user/list
/// 分页查询用户
#[utoipa::path(
    get,
    path = "/system/user/list",
    params(UserQueryDto),
    responses(
        (status = 200, description = "分页用户列表", body = TableDataInfo<UserVo>),
        (status = 500, description = "服务器错误"),
    ),
    tag = "system-user"
)]
pub async fn list(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Query(query): Query<UserQueryDto>,
) -> Result<TableDataInfo<UserVo>, AppError> {
    // 数据权限（P0-R81-004）：传入 operator_user_id 进行 data_scope 过滤
    // P1 修复: fail-closed — JWT sub 解析失败时拒绝访问，防止绕过数据权限过滤
    let operator_user_id = operator.user_id_i64()?;
    // M2 字段级权限：裁剪判定单一入口（三层开关收敛；关闭态恒空集合 = 零行为变化）
    let hidden_user_fields = state
        .field_perm_service
        .hidden_fields(Some(operator_user_id), operator.tenant_id(), "sys_user")
        .await?;
    let (rows, total) = state
        .user_service
        .get_user_page(
            query,
            Some(operator_user_id),
            crate::common::tenant::tenant_scope(operator.tenant_id()),
            &hidden_user_fields,
        )
        .await?;
    Ok(TableDataInfo::new(total, rows))
}

/// POST /system/user/export
/// 导出用户列表为 Excel
///
/// 前端 download() 发送 application/x-www-form-urlencoded，使用 Form 提取器
/// P0-1 修复：增加 Operator 参数，应用数据权限过滤，防止越权导出
#[utoipa::path(
    post,
    path = "/system/user/export",
    request_body(content = inline(UserQueryDto), content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 200, description = "用户列表 xlsx", content_type = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
        (status = 500, description = "服务器错误"),
    ),
    tag = "system-user"
)]
pub async fn export(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    LenientForm(query): LenientForm<UserQueryDto>,
) -> Result<Response, AppError> {
    // P1 修复: fail-closed — JWT sub 解析失败时拒绝访问
    let operator_user_id = operator.user_id_i64()?;
    // M2 字段级权限：导出与列表同口径裁剪（判定单一入口；关闭态恒空集合 = 零行为变化）
    let hidden_user_fields = state
        .field_perm_service
        .hidden_fields(Some(operator_user_id), operator.tenant_id(), "sys_user")
        .await?;
    let rows = state
        .user_service
        .export_users(
            query,
            Some(operator_user_id),
            crate::common::tenant::tenant_scope(operator.tenant_id()),
            &hidden_user_fields,
        )
        .await?;

    // b442：性别列。详情页 (`view.vue`) 一直在显示它、新增/编辑表单也收这个字段，
    // 只有导出把它漏了——"界面有、导出没有"族（与 b439 的 `dict_label_en`、
    // b440 的 `jobGroup` 同形）。导出是数据交换的载体，少一列意味着下游拿到的人员表
    // **没有性别**，而用户从界面完全看不出这件事。
    //
    // 取字典而不是静态映射：`sys_user_sex` 是可被管理员编辑的展示字典（b439 已给它
    // 补了英文），写死 `0=>男` 会在字典改名后让导出与界面再次分裂。
    //
    // 为什么在这里改写行数据而不是在 `getter` 里查：`ExcelColumn::getter` 是
    // `for<'a> fn(&'a T) -> CellValue<'a>`（函数指针，捕获不到环境），编译期拿不到字典表
    // ——b440 的 `jobGroup` 也是这个约束。故导出前一次性 per-row 翻译。
    //
    // 字段级权限：隐藏 `sex` 时 `export_users` 通过 `omit_columns` 在 SQL 层就不取该列
    // ⇒ 这里的 `sex` 是 `None`，翻译后为空单元格。**不会**因为"多导一列"而泄露
    // 被隐藏的字段。
    let sex_map = crate::common::excel::dict_label_map(
        &state.dict_service,
        "sys_user_sex",
        crate::common::tenant::tenant_scope(operator.tenant_id()),
    )
    .await;
    // b444：`status` 与 `sex` 同一形状——界面 `views/system/user/index.vue` 用
    // `sys_normal_disable` 字典渲染状态列，导出却手写
    // `if status == "0" { 正常 } else { 停用 }`（b439/b440 立过案的同一族：
    // 未知值一律被说成「停用」，且字典改名后列表变、导出不变）。
    // 与 `sex` 合并到同一次遍历，避免两次全量 map。
    let status_map = crate::common::excel::dict_label_map(
        &state.dict_service,
        "sys_normal_disable",
        crate::common::tenant::tenant_scope(operator.tenant_id()),
    )
    .await;
    let rows: Vec<UserVo> = rows
        .into_iter()
        .map(|mut r| {
            // 未命中回退原始 code（而非空白）：字典里没有这一档时，`0`/`1`/`2`
            // 比空单元格更可诊断——与 `dict_label_or_code` 的语义逐字一致。
            r.user.sex = r
                .user
                .sex
                .as_deref()
                .map(|s| crate::common::excel::dict_label_or_code(&sex_map, s));
            r.user.status = r
                .user
                .status
                .as_deref()
                .map(|s| crate::common::excel::dict_label_or_code(&status_map, s));
            r
        })
        .collect();

    let columns = [
        ExcelColumn {
            key: "userId",
            header: ("用户编号", "User ID"),
            getter: |r: &UserVo| CellValue::Number(r.user.user_id as f64),
        },
        ExcelColumn {
            key: "loginName",
            header: ("登录名称", "Login Name"),
            getter: |r: &UserVo| CellValue::Text(r.user.user_name.clone().into()),
        },
        ExcelColumn {
            key: "nickName",
            header: ("用户姓名", "Nickname"),
            getter: |r: &UserVo| CellValue::Text(r.user.nick_name.clone().into()),
        },
        ExcelColumn {
            key: "dept.deptName",
            header: ("部门", "Department"),
            getter: |r: &UserVo| {
                CellValue::Text(
                    r.dept
                        .as_ref()
                        .map(|d| d.dept_name.clone())
                        .unwrap_or_default()
                        .into(),
                )
            },
        },
        ExcelColumn {
            key: "phonenumber",
            header: ("手机号码", "Phone"),
            getter: |r: &UserVo| {
                CellValue::Text(r.user.phonenumber.clone().unwrap_or_default().into())
            },
        },
        ExcelColumn {
            key: "email",
            header: ("邮箱", "Email"),
            getter: |r: &UserVo| CellValue::Text(r.user.email.clone().unwrap_or_default().into()),
        },
        ExcelColumn {
            key: "sex",
            header: ("性别", "Gender"),
            // 值已在上方 per-row 翻译进 `r.user.sex`（字典标签，或未命中时的原始 code）
            getter: |r: &UserVo| CellValue::Text(r.user.sex.clone().unwrap_or_default().into()),
        },
        ExcelColumn {
            key: "status",
            header: ("状态", "Status"),
            // b444：值已在上方 per-row 翻译进 `r.user.status`（字典标签或原始 code）
            getter: |r: &UserVo| CellValue::Text(r.user.status.clone().unwrap_or_default().into()),
        },
        ExcelColumn {
            key: "createTime",
            header: ("创建时间", "Create Time"),
            getter: |r: &UserVo| CellValue::from_opt_datetime(r.user.create_time),
        },
    ];

    export_to_excel(
        &crate::tr!("excel.sheet.user"),
        &crate::tr!("excel.sheet.user"),
        &columns,
        &rows,
    )
    .await
}

/// 导入查询参数（对齐前端 ElUpload ?updateSupport=0|1）
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportQuery {
    /// 1=已存在用户则更新资料；0=已存在则报错跳过
    #[serde(default)]
    pub update_support: u8,
}

/// POST /system/user/importTemplate
/// 下载用户导入模板 xlsx（表头 + 示例行）
///
/// 模板列：登录名称* / 用户姓名* / 部门名称 / 手机号码 / 邮箱 / 性别 / 状态
#[utoipa::path(
    post,
    path = "/system/user/importTemplate",
    responses(
        (status = 200, description = "导入模板 xlsx", content_type = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
        (status = 500, description = "服务器错误"),
    ),
    tag = "system-user"
)]
pub async fn import_template(State(state): State<Arc<AppState>>) -> Result<Response, AppError> {
    let locale_zh = crate::common::i18n::is_zh();
    // 示例值随界面语言变化（b361）：英文界面下给 "Male"/"Enabled"，否则用户会照抄中文示例、
    // 或在英文语境下填 "Male" 却被旧解析落成"未知性别 + 启用"（静默错值）。
    let columns = [
        ImportColumn {
            header: ("登录名称", "Login Name"),
            sample: "zhangsan",
            width: 18.0,
        },
        ImportColumn {
            header: ("用户姓名", "Nickname"),
            sample: if locale_zh { "张三" } else { "Zhang San" },
            width: 14.0,
        },
        ImportColumn {
            header: ("部门名称", "Department"),
            sample: if locale_zh { "研发部" } else { "R&D" },
            width: 16.0,
        },
        ImportColumn {
            header: ("手机号码", "Phone"),
            sample: "13800138000",
            width: 18.0,
        },
        ImportColumn {
            header: ("邮箱", "Email"),
            sample: "zhangsan@example.com",
            width: 26.0,
        },
        ImportColumn {
            header: ("性别", "Gender"),
            sample: if locale_zh { "男" } else { "Male" },
            width: 10.0,
        },
        ImportColumn {
            header: ("状态", "Status"),
            sample: if locale_zh { "正常" } else { "Enabled" },
            width: 10.0,
        },
    ];
    let bytes =
        build_import_template_bytes(&crate::tr!("excel.sheet.user_import"), &columns, locale_zh)?;
    let _ = state;
    let mut response = Response::new(bytes.into());
    *response.status_mut() = StatusCode::OK;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        ),
    );
    // b365：下载响应头对（导入模板的保存名此前只有 Content-Disposition，SPA 读不到）
    crate::common::http_download::apply_download_headers(
        response.headers_mut(),
        "user_import_template.xlsx",
        "user_import_template.xlsx",
    );
    Ok(response)
}

/// 批量导入的初始口令兜底值（与迁移种子 `sys.user.initPassword` 的播种值一致，
/// 见 `migration/src/migrations/m20250711_000001_init.rs`）。
///
/// 它只在**配置行缺失/为空**时使用——那是"管理员没配"这一合法状态；
/// 读取本身失败（`Err`）走 `resolve_import_default_password` 的 503 分支。
pub(crate) const IMPORT_DEFAULT_PASSWORD: &str = "123456";

/// 解析批量导入用的初始口令（b144 A2）。
///
/// 三条来源三种结局，改造前 `.ok().flatten()` 把第一条折进了第二条：
/// - `Ok(Some(非空白))` ⇒ 用配置值（管理员显式设定的初始口令）；
/// - `Ok(None)` / `Ok(Some(空白))` ⇒ 用 [`IMPORT_DEFAULT_PASSWORD`]**兜底**——"没配"是合法状态；
/// - `Err` ⇒ **503，导入不执行**——读不出来时拿兜底值当答案，等于把一批用户的口令设成
///   管理员以为早已改掉的那个：导入结果照常报"成功 N 条"，而通知里写的口令与配置页
///   显示的不一致，且已经落库、无法由用户自行修复（AGENTS A.1「存储不可用一律
///   fail-closed」+ C.8 错误契约）。
///
/// 判据不是"这算不算严重错误"，而是**失败之后谁能看见什么**：兜底路径静默落库时，
/// 管理端显示的是配置值、库里是兜底值，两边都"看起来正常"。
pub(crate) fn resolve_import_default_password(
    fetched: Result<Option<String>, ServiceError>,
) -> Result<String, AppError> {
    match fetched {
        Ok(Some(v)) if !v.trim().is_empty() => Ok(v),
        Ok(_) => Ok(IMPORT_DEFAULT_PASSWORD.to_string()),
        Err(e) => {
            tracing::warn!(error = %e, "导入初始口令读取失败（fail-closed：不拿兜底值冒充配置）");
            Err(AppError::new(
                503,
                crate::tr!("error.user.import_init_password_unavailable"),
            ))
        }
    }
}

/// POST /system/user/importData
/// 上传 xlsx 批量导入用户（multipart 字段名 file）
///
/// 逐行校验，失败行不中断整批；返回成功数 + 错误行回显。
#[utoipa::path(
    post,
    path = "/system/user/importData",
    responses(
        (status = 200, description = "导入结果（成功数 + 错误回显）", body = AjaxResult<ImportResultVo>),
        (status = 400, description = "文件缺失/格式错误"),
        (status = 503, description = "初始口令配置读取失败（导入未执行）"),
        (status = 500, description = "服务器错误"),
    ),
    tag = "system-user"
)]
pub async fn import_data(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Query(query): Query<ImportQuery>,
    mut multipart: Multipart,
) -> Result<AjaxResult<ImportResultVo>, AppError> {
    // 全局并发上限（A-2）：导入是**逐行 upsert**，行图由上传文件决定 ⇒ 单个请求的
    // 写放大没有上界（`MAX_IMPORT_SIZE` 只封文件字节，不封行数成本），
    // 多路同时导入会把连接池占满。上限 4 的理由见 `resource_gate::HeavyEntry::UserImport`。
    let _gate = crate::common::resource_gate::try_enter(
        crate::common::resource_gate::HeavyEntry::UserImport,
    )?;
    // 从 multipart 提取 file 字段并限定长度读取
    let mut file_bytes: Option<Vec<u8>> = None;
    let mut file_name: Option<String> = None;
    while let Some(mut field) = multipart.next_field().await.map_err(|e| {
        AppError::bad_request(&crate::tr!("error.file.multipart_parse_failed", e = e))
    })? {
        if field.name() == Some("file") {
            let (bytes, _, original) =
                crate::common::upload::read_field_limited(&mut field, MAX_IMPORT_SIZE).await?;
            file_name = original;
            file_bytes = Some(bytes);
        }
    }
    let bytes = file_bytes.ok_or_else(|| {
        AppError::bad_request(&crate::tr!("error.common_handler.field_not_found_file"))
    })?;
    // 仅允许 xlsx（前端 accept 已限制，后端二次校验）
    if let Some(name) = file_name.as_deref()
        && !name.to_lowercase().ends_with(".xlsx")
    {
        return Err(AppError::bad_request(&crate::tr!("excel.tip_import_xlsx")));
    }

    // 默认初始密码（多租户 Phase 3：显式传入操作者租户，租户级覆盖优先于平台默认层）
    // b144 A2：读失败不再静默回退兜底值——见 `resolve_import_default_password`。
    let default_password = resolve_import_default_password(
        state
            .config_service
            .get_config_value_by_key_cached("sys.user.initPassword", Some(operator.tenant_id()))
            .await,
    )?;

    let result = state
        .user_service
        .import_users(
            bytes,
            query.update_support == 1,
            operator.username(),
            operator.user_id_i64()?,
            operator.tenant_id(),
            &default_password,
        )
        .await?;

    let msg = crate::tr!("msg.success.user_import", n = result.success);
    Ok(AjaxResult {
        code: 200,
        msg,
        data: Some(result),
        trace_id: None,
    })
}

/// GET /system/user/{id}
/// 查询用户详情（对齐前端 UserFormDataResult，data/roleIds/postIds/roles/posts 在顶层）
///
/// 返回结构：`{ code, msg, data, roleIds, postIds, roles, posts }`
/// - data: 用户信息
/// - roleIds: 用户已绑定的角色 ID 列表
/// - postIds: 用户已绑定的岗位 ID 列表
/// - roles: 全部可用角色列表（下拉选择用）
/// - posts: 全部可用岗位列表（下拉选择用）
#[utoipa::path(
    get,
    path = "/system/user/{id}",
    params(
        ("id" = i64, Path, description = "用户 ID")
    ),
    responses(
        (status = 200, description = "用户详情（含角色和岗位列表）", body = UserFormResult),
        (status = 404, description = "用户不存在"),
    ),
    tag = "system-user"
)]
pub async fn get_info_by_id(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(user_id): Path<i64>,
) -> Result<UserFormResult, AppError> {
    // P0-6：传入 operator_user_id 校验目标用户在数据范围内（此前可越权读取他人 PII）
    let operator_user_id = Some(operator.user_id_i64()?);
    // b348：M2 隐藏集合与 list/export 同一判定入口——详情面此前只做 M1 掩码，
    // 列表被隐藏的手机号点开详情仍返回掩码形态（违反"隐藏连形态都不给"）
    let hidden_user_fields = state
        .field_perm_service
        .hidden_fields(operator_user_id, operator.tenant_id(), "sys_user")
        .await?;
    let vo = state
        .user_service
        .get_user_form_data(
            Some(user_id),
            operator_user_id,
            crate::common::tenant::tenant_scope(operator.tenant_id()),
            &hidden_user_fields,
        )
        .await?;
    Ok(UserFormResult {
        code: 200,
        msg: crate::tr!("msg.success.default"),
        data: vo.data,
        role_ids: vo.role_ids,
        post_ids: vo.post_ids,
        roles: vo.roles,
        posts: vo.posts,
    })
}

/// POST /system/user
/// 新增用户
#[utoipa::path(
    post,
    path = "/system/user",
    request_body = UserAddDto,
    responses(
        (status = 200, description = "新增成功", body = AjaxResult<serde_json::Value>),
        (status = 400, description = "参数错误或用户名重复"),
    ),
    tag = "system-user"
)]
pub async fn add(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Json(dto): Json<UserAddDto>,
) -> Result<AjaxResult<serde_json::Value>, AppError> {
    let user = state
        .user_service
        .add_user(
            dto,
            operator.username(),
            operator.tenant_id(),
            operator.user_id_i64().ok(),
        )
        .await?;
    // Webhook 事件目录（开放域）：新增事务已提交，派发 user.created（火后即忘，失败仅留日志）
    // P0 跨租户修复：tenant_id 取事件主体（新用户）租户（与 payload tenantId 同源）
    crate::service::sys_web_hook_service::emit_event(
        &state,
        "user.created",
        serde_json::json!({
            "userId": user.user_id,
            "userName": user.user_name,
            "nickName": user.nick_name,
            "tenantId": user.tenant_id,
            "operator": operator.username(),
        }),
        user.tenant_id,
    )
    .await;
    // 对齐前端：新增返回提示消息
    Ok(AjaxResult::success_msg(&crate::tr!(
        "msg.success.add_user",
        name = user.user_name
    )))
}

/// PUT /system/user
/// 修改用户
#[utoipa::path(
    put,
    path = "/system/user",
    request_body = UserEditDto,
    responses(
        (status = 200, description = "修改成功", body = AjaxResult<serde_json::Value>),
        (status = 400, description = "参数错误"),
        (status = 404, description = "用户不存在"),
    ),
    tag = "system-user"
)]
pub async fn edit(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    target_tenant: TargetTenant,
    Json(dto): Json<UserEditDto>,
) -> Result<AjaxResult<serde_json::Value>, AppError> {
    let operator_user_id: i64 = operator.user_id_i64()?;
    // 多租户 Phase 3：记录被操作用户所属租户，供审计 target_tenant_id（平台代管场景）
    // 安全审查轮修复：user.updated 事件的租户口径 = **事件主体租户**（目标用户所属租户）
    // 而非操作者租户——平台管理员（tid=0）代管编辑租户用户时，事件应投递给该租户的回调组。
    //
    // b71 同族收散点（一处读取供两个消费者，且改 fail-closed）：
    // ① 原实现对**同一用户连查两次**（事件租户一次 + 审计归属一次），纯浪费一轮往返；
    // ② 两处都把读取失败折叠成"回落操作者租户"——于是平台代管场景下 `user.updated` 事件
    //    可能被投给**另一个租户**的回调组（跨租户信息投递），而审计留痕也张冠李戴。
    //    读取失败时后续 `edit_user` 本就会失败，故 fail-closed 不改变用户可见结果，
    //    只是把"错误归属的事件"从可能变成不可能。
    let target_vo = state.user_service.get_user_by_id(dto.user_id).await?;
    let event_tenant_id = target_vo.user.tenant_id;
    target_tenant.set(event_tenant_id);
    // 提前取出目标用户 ID（dto 将被 edit_user 按值消费）
    let target_user_id = dto.user_id;
    state
        .user_service
        .edit_user(
            dto,
            operator.username(),
            operator_user_id,
            operator.tenant_id(),
        )
        .await?;
    // Webhook 事件目录（开放域）：编辑事务已提交，派发 user.updated
    // tenant_id 取事件主体（目标用户）租户——平台代管场景事件投递给该租户回调组
    crate::service::sys_web_hook_service::emit_event(
        &state,
        "user.updated",
        serde_json::json!({
            "userId": target_user_id,
            "tenantId": event_tenant_id,
            "operator": operator.username(),
        }),
        event_tenant_id,
    )
    .await;
    Ok(AjaxResult::success_msg(&crate::tr!("msg.success.edit")))
}

/// DELETE /system/user/{ids}
/// 删除用户（支持批量逗号分隔，R8-API-002）
///
/// 路径参数 ids 接受单个 ID 或逗号分隔的多个 ID（如 `1` 或 `1,2,3`）。
/// 批量删除在 service 层包装在单个事务中，保证原子性（部分失败回滚）。
#[utoipa::path(
    delete,
    path = "/system/user/{ids}",
    params(
        ("ids" = String, Path, description = "用户 ID 列表（逗号分隔）")
    ),
    responses(
        (status = 200, description = "删除成功", body = AjaxResult<serde_json::Value>),
        (status = 400, description = "不允许删除超级管理员或 ID 不合法"),
        (status = 404, description = "用户不存在"),
        (status = 500, description = "会话吊销失败，已取消删除（可重试）"),
    ),
    tag = "system-user"
)]
pub async fn remove(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    target_tenant: TargetTenant,
    Path(ids): Path<String>,
) -> Result<AjaxResult<serde_json::Value>, AppError> {
    let operator_user_id: i64 = operator.user_id_i64()?;

    // R8-API-002：解析逗号分隔的 ID 列表
    let user_ids: Vec<i64> = parse_id_list::<i64>(&ids)?;
    if user_ids.is_empty() {
        return Err(AppError::bad_request(&crate::tr!("error.user.id_empty")));
    }
    // R8-API-005：批量上限校验
    if user_ids.len() > MAX_BATCH_DELETE_SIZE {
        return Err(AppError::bad_request(&crate::tr!(
            "error.common.batch_size_exceeded",
            max = MAX_BATCH_DELETE_SIZE
        )));
    }

    // 单个 ID 走原路径（保持现有垂直越权校验语义）
    // 批量 ID 调用新增的 delete_users 事务方法（原子性保证）
    // 多租户 Phase 3：解析被删用户所属租户，全部可解析且唯一时记录审计 target_tenant_id
    // （跨多个租户或存在解析失败时保持 NULL，避免误标归属）
    //
    // b71 N+1 治理：这段**只为读一个 tenant_id** 的审计归属预解析，原先逐 ID 调
    // `get_user_by_id`（每次 = 用户+角色集+部门+oauth 绑定+兼职 ≈5 次往返），
    // 100 个 ID 的批量删除要先打 ≈500 次查询。改走 service 既有的批量口径
    // （`tenant_ids_by_user_ids` 单条 `is_in` SELECT user_id,tenant_id）。
    // "可解析"判定不变：`get_user_by_id` 对 del_flag='2' 返回 not_found，
    // 而批量方法过滤 del_flag='0'，两者对"存在行"的定义一致。
    // b198：审计归属与 WebHook 事件租户共用同一份"唯一主体租户"决议——
    // 平台代管删除单一租户的用户时，事件应投给该租户回调组；跨多租户/解析失败时
    // 无单一主体，回落操作者租户（与审计 target_tenant_id 保持 NULL 的口径一致）。
    let event_tenant_id = {
        let tid_map = state.user_service.tenant_ids_by_user_ids(&user_ids).await?;
        let distinct_ids: std::collections::HashSet<i64> = user_ids.iter().copied().collect();
        let all_resolved = distinct_ids.iter().all(|id| tid_map.contains_key(id));
        let mut resolved: Vec<i64> = distinct_ids
            .iter()
            .filter_map(|id| tid_map.get(id).copied())
            .collect();
        resolved.sort_unstable();
        resolved.dedup();
        let subject = (all_resolved && resolved.len() == 1).then(|| resolved[0]);
        if let Some(tid) = subject {
            target_tenant.set(tid);
        }
        crate::service::sys_web_hook_service::event_tenant_id(subject, operator.tenant_id())
    };

    // b104：撤权必须排在删除**之前**——删除是破坏性且不可重放的操作（用户行已软删后
    // 重试只会拿到 404），而 `pwd_ver` 递增与 SSO 令牌索引都以"用户行仍在"为前提。
    // 原先的"先删后撤权 + 撤权失败 return Err"是一条走不通的路：错误已报出，用户已删除，
    // 管理员重试得到 404，旧令牌却仍在 TTL 内可用。
    // 预校验先跑一遍（超管保护 / 垂直越权 / 租户归属）：被拒绝的删除不得顺带把目标踢下线。
    state
        .user_service
        .validate_delete_targets(&user_ids, operator_user_id, operator.tenant_id())
        .await?;
    for uid in &user_ids {
        if let Err(e) = state.store.revoke_credentials(&uid.to_string()).await {
            tracing::error!(
                user_ids = ?user_ids,
                user_id = *uid,
                error = %e,
                "删除用户前会话吊销失败（尚未执行删除；fail-closed 上抛，可重试）"
            );
            return Err(AppError::internal(&crate::tr!(
                "error.user.delete_revoke_failed"
            )));
        }
    }

    let deleted_user_ids = user_ids.clone();
    state
        .user_service
        .delete_users(user_ids, operator_user_id, operator.tenant_id())
        .await?;

    // v5-D12 Group：用户删除联动清理 SCIM 组成员记录与 scim 来源授权/兼职
    // （失败不阻断删除主流程——成员记录悬挂仅影响组详情展示，grant 引擎对
    // 软删用户天然拒绝）
    // b339：批删从逐 id 独立事务收敛成一次批量清理（一个事务 + 一次缓存失效）
    if let Err(e) = state
        .scim_group_service
        .cleanup_users_membership(&deleted_user_ids)
        .await
    {
        tracing::warn!(
            count = deleted_user_ids.len(),
            "用户删除 SCIM 成员批量清理失败: {}",
            e.detail
        );
    }

    // W-4：用户离岗（删除）→ 其 pending 审批待办自动转办（部门主管 → admin 回退）
    // 非阻断：删除已生效，转办失败仅告警（待办保持 pending，可由管理员人工转办）
    for uid in &deleted_user_ids {
        auto_reassign_flow_tasks(&state, *uid).await;
    }

    // Webhook 事件目录（开放域）：删除及联动清理已完成，派发 user.deleted（含批量 ID 列表）
    // b198 跨租户修复：tenant_id 与 payload tenantId 同源取事件主体（被删用户）租户
    crate::service::sys_web_hook_service::emit_event(
        &state,
        "user.deleted",
        serde_json::json!({
            "userIds": deleted_user_ids,
            "tenantId": event_tenant_id,
            "operator": operator.username(),
        }),
        event_tenant_id,
    )
    .await;

    Ok(AjaxResult::success_msg(&crate::tr!("msg.success.delete")))
}

/// W-4：离岗用户的 pending 审批待办自动转办 + 通知新审批人
///
/// 失败不阻断调用方主流程（用户停用/删除已生效），仅记录告警。
async fn auto_reassign_flow_tasks(state: &AppState, user_id: i64) {
    match state.flow_service.handle_user_disabled(user_id).await {
        Ok(items) => {
            for item in items {
                // WS 定向推送"新待办"（严禁全局广播：待办含他人单据标题）
                state.broadcast_to_user(
                    item.to_user_id,
                    "flowTodo",
                    serde_json::json!({
                        "bizType": crate::service::sys_flow_service::BIZ_TYPE_DEMO,
                        "taskId": item.task_id,
                        "title": item.title,
                        "message": crate::tr!("msg.flow.todo_created"),
                    }),
                );
                state
                    .flow_service
                    .send_flow_audit(item.to_user_id, "flow_todo", &item.title)
                    .await;
            }
        }
        Err(e) => {
            tracing::warn!(
                user_id,
                error = %e.message,
                "离岗自动转办失败（待办保持 pending，需人工转办）"
            );
        }
    }
}

/// GET /system/user/{userId}/anonymize/precheck
///
/// GDPR 被遗忘权 / 用户匿名化**只读预检**（dry-run）：返回将被置换的字段清单 + 受影响
/// 关系计数（PAT / 第三方绑定 / 在线会话），**不产生任何写入**。
///
/// 能力位 `privacy.user_erasure` 需 ≥ `precheck`，且操作者必须为平台管理员（`tenantId == 0`）；
/// 任一不满足以 **404** 隐藏端点存在性（与 `[sso].introspection_enabled` 同口径）。
#[utoipa::path(
    get,
    path = "/system/user/{userId}/anonymize/precheck",
    params(("userId" = i64, Path, description = "用户 ID")),
    responses(
        (status = 200, description = "匿名化预检报告", body = UserErasureReport),
        (status = 404, description = "能力位未开启 / 非平台操作者 / 用户不存在"),
        (status = 400, description = "平台用户或超级管理员不可匿名化"),
    ),
    tag = "system-user"
)]
pub async fn anonymize_precheck(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(user_id): Path<i64>,
) -> Result<AjaxResult<UserErasureReport>, AppError> {
    let report = state
        .user_erasure_service
        .anonymize_precheck(user_id, operator.tenant_id())
        .await?;
    Ok(AjaxResult {
        code: 200,
        msg: crate::tr!("msg.success.default"),
        data: Some(report),
        trace_id: None,
    })
}

/// POST /system/user/{userId}/anonymize
///
/// GDPR 被遗忘权 / 用户匿名化**执行**（**不可逆**）：置换 PII 字段、释放全局唯一登录键、
/// 停用并软删除，并吊销该用户全部会话 / PAT / SSO 令牌；审计留痕保留。
///
/// 能力位 `privacy.user_erasure` 需达 `full`，且操作者必须为平台管理员（`tenantId == 0`）；
/// 任一不满足以 **404** 隐藏端点存在性。幂等：目标已匿名化 ⇒ 直接返回报告。
/// 匿名化动作本身由 `oper_log_middleware` 记录（写操作留痕）。
#[utoipa::path(
    post,
    path = "/system/user/{userId}/anonymize",
    params(("userId" = i64, Path, description = "用户 ID")),
    responses(
        (status = 200, description = "匿名化完成报告", body = UserErasureReport),
        (status = 404, description = "能力位未开启 / 非平台操作者 / 用户不存在"),
        (status = 400, description = "平台用户或超级管理员不可匿名化"),
    ),
    tag = "system-user"
)]
pub async fn anonymize_user(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    target_tenant: TargetTenant,
    Path(user_id): Path<i64>,
) -> Result<AjaxResult<UserErasureReport>, AppError> {
    // 审计 target_tenant_id：记录被匿名化用户的租户归属（平台代管场景）。
    // b71：改为"容忍缺失 + 必须留痕"而非 fail-closed——erasure 的**幂等契约**是二次调用
    // 返回 200 + 零计数报告，而 `get_user_by_id` 对已匿名化用户返回 not_found；
    // 若在此上抛会把合法的幂等重放变成 404（集成测试 test_erasure_full_executes_and_is_idempotent 实测抓到）。
    // 但归属预读失败不得静默：平台代管留痕会回落操作者租户，必须 WARN 可追。
    match state.user_service.get_user_by_id(user_id).await {
        Ok(vo) => target_tenant.set(vo.user.tenant_id),
        Err(e) => {
            tracing::warn!(user_id, error = %e, "匿名化审计归属预读未命中（幂等重放/已匿名化属预期路径），target_tenant_id 回落操作者租户")
        }
    }
    let report = state
        .user_erasure_service
        .anonymize_user(user_id, operator.username(), operator.tenant_id())
        .await?;
    Ok(AjaxResult {
        code: 200,
        msg: crate::tr!("msg.success.erasure_done"),
        data: Some(report),
        trace_id: None,
    })
}

/// PUT /system/user/changeStatus
/// 启停用户
#[utoipa::path(
    put,
    path = "/system/user/changeStatus",
    request_body = ChangeStatusDto,
    responses(
        (status = 200, description = "修改成功", body = AjaxResult<serde_json::Value>),
        (status = 400, description = "参数错误或不允许停用超管"),
        (status = 500, description = "状态已更新但会话吊销失败（可重试）"),
    ),
    tag = "system-user"
)]
pub async fn change_status(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    ValidatedJson(dto): ValidatedJson<ChangeStatusDto>,
) -> Result<AjaxResult<serde_json::Value>, AppError> {
    let operator_user_id: i64 = operator.user_id_i64()?;

    // P0-C1 / P0-R81-007：停用后旧 token 立即失效（版本号机制），
    // 用户重新启用后需重新登录（安全行为）；启用时不需要递增。
    //
    // SharedStore 迁移后的 R2 级联修复：原"先 INCR pwd_ver → UPDATE DB → 失败 DECR 回滚"
    // 两阶段补偿随 `store.pwd_ver_incr` 内部双写（Redis INCR + DB password_version 列
    // 同步均在实现内）而简化——新顺序 = 先 UPDATE DB 用户状态，成功后递增版本号。
    //
    // b104：撤权失败**不得静默**。auth 中间件不查 `sys_user.status`，"已停用"的账号
    // 是否真的失去访问能力，完全取决于撤权那两条腿（pwd_ver 递增 + SSO 令牌吊销）。
    // 现已收进 `update_user_status` 服务层（所有停用入口共用，失败上抛）——
    // 放在服务层而不是 handler，是为了让编辑表单 / 批量导入 / 未来入口自动继承同一约束。
    let needs_pwd_changed = dto.status == "1";

    // 步骤1：更新 DB 用户状态 + 撤权（服务层单一出口）
    state
        .user_service
        .update_user_status(
            dto.user_id,
            &dto.status,
            operator.username(),
            operator_user_id,
            operator.tenant_id(),
        )
        .await?;

    // 步骤2：停用后的离岗联动（转办非阻断：停用已生效，失败仅告警）
    if needs_pwd_changed {
        // W-4：停用即离岗 → 其 pending 审批待办自动转办（部门主管 → admin 回退）
        auto_reassign_flow_tasks(&state, dto.user_id).await;
    }

    Ok(AjaxResult::success_msg(&crate::tr!("msg.success.edit")))
}

/// PUT /system/user/resetPwd
/// 管理员重置密码
#[utoipa::path(
    put,
    path = "/system/user/resetPwd",
    request_body = UserPwdResetDto,
    responses(
        (status = 200, description = "重置成功", body = AjaxResult<serde_json::Value>),
        (status = 400, description = "参数错误"),
        (status = 404, description = "用户不存在"),
        (status = 500, description = "密码已重置但会话吊销失败（可重试）"),
    ),
    tag = "system-user"
)]
pub async fn reset_pwd(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Json(dto): Json<UserPwdResetDto>,
) -> Result<AjaxResult<serde_json::Value>, AppError> {
    // P0-R81-007：捕获 user_id 用于改密后递增 pwd_ver 标记
    let user_id = dto.user_id;
    let operator_user_id: i64 = operator.user_id_i64()?;

    // P0-C1 / P0-R81-007：版本号单调递增，无需 TTL（auth 中间件据此使旧 token 立即失效）。
    //
    // SharedStore 迁移后的 R2 级联修复（同 change_status）：先更新 DB 密码，成功后调
    // `store.revoke_credentials`（版本号递增 + SSO 令牌吊销，单一出口）。
    //
    // b104：撤权失败改 fail-closed（原先仅 WARN 后返回"重置成功"——旧会话仍然可用）。
    // 密码已落库；管理员重试同一请求（同一新口令）即会重试撤权，属可重放操作。
    //
    // 步骤1：更新 DB 密码
    state
        .user_service
        .reset_user_pwd(
            dto,
            operator.username(),
            operator_user_id,
            operator.tenant_id(),
        )
        .await?;

    // 步骤2：撤权（pwd_ver 递增 + 吊销全部 SSO 令牌）
    if let Err(e) = state.store.revoke_credentials(&user_id.to_string()).await {
        tracing::error!(
            user_id,
            error = %e,
            "重置密码后会话吊销失败（密码已落库，撤权未完成；fail-closed 上抛，可重试）"
        );
        return Err(AppError::internal(&crate::tr!(
            "error.user.pwd_reset_token_invalidate_failed"
        )));
    }

    Ok(AjaxResult::success_msg(&crate::tr!(
        "msg.success.password_reset"
    )))
}

/// PUT /system/user/profile/updatePwd
/// 个人中心改密
///
/// 前端通过 JSON body 传递 oldPassword/newPassword（避免密码泄露到 URL/日志/浏览器历史）
#[utoipa::path(
    put,
    path = "/system/user/profile/updatePwd",
    request_body = ProfilePwdDto,
    responses(
        (status = 200, description = "改密成功", body = AjaxResult<serde_json::Value>),
        (status = 400, description = "参数错误或旧密码错误"),
        (status = 429, description = "旧密码错误次数过多（账号临时锁定）"),
        (status = 500, description = "密码已修改但会话吊销失败（请重新登录）"),
    ),
    tag = "system-user"
)]
pub async fn update_profile_pwd(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    operator: Operator,
    ValidatedJson(dto): ValidatedJson<ProfilePwdDto>,
) -> Result<AjaxResult<serde_json::Value>, AppError> {
    let user_id: i64 = operator.user_id_i64()?;
    // b624：改密口的旧口令失败要落 `login_fail:` 计数与登录日志，来源信息必须与
    // `/login`、`/unlockscreen` 同源提取（否则审计里看到的 IP/UA 是空的）。
    let login_ip = crate::utils::ip::extract_client_ip(
        &headers,
        peer_addr.ip(),
        &state.config.server.trusted_proxies,
    );
    let user_agent = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let pwd_dto = UserPwdUpdateDto {
        old_password: dto.old_password,
        new_password: dto.new_password,
    };

    // P0-C1 / P0-R81-007：版本号机制使旧 token 立即失效。
    //
    // SharedStore 迁移后的 R2 级联修复（同 change_status）：先更新 DB 密码，成功后调
    // `store.revoke_credentials`（版本号递增 + SSO 令牌吊销，单一出口）。
    //
    // b104：撤权失败改 fail-closed。本人的旧口令已经不存在，重试同一请求不再可行，
    // 因此错误文案直接指向"重新登录"——但**不得**降级成成功提示：其它设备上被窃的
    // 旧令牌是否已失效，正是这一步在保证。
    //
    // 步骤1：更新 DB 密码
    state
        .user_service
        .update_user_password(user_id, pwd_dto, &login_ip, user_agent)
        .await?;

    // 步骤2：撤权（pwd_ver 递增 + 吊销本人全部 SSO 令牌）
    if let Err(e) = state.store.revoke_credentials(&user_id.to_string()).await {
        tracing::error!(
            user_id,
            error = %e,
            "改密后会话吊销失败（密码已落库，撤权未完成；fail-closed 上抛）"
        );
        return Err(AppError::internal(&crate::tr!(
            "error.user.pwd_change_token_invalidate_failed"
        )));
    }

    Ok(AjaxResult::success_msg(&crate::tr!(
        "msg.success.password_change"
    )))
}

/// GET /system/user/profile
/// 个人信息（含 roleGroup / postGroup）
///
/// 返回结构对齐前端 UserProfileResult extends AjaxResult：
/// `{ code, msg, data, roleGroup, postGroup }`（roleGroup/postGroup 在根对象，非 data 内）
#[utoipa::path(
    get,
    path = "/system/user/profile",
    responses(
        (status = 200, description = "个人信息（含角色组/岗位组）", body = ProfileResult),
        (status = 401, description = "未授权"),
    ),
    tag = "system-user"
)]
pub async fn get_profile(
    State(state): State<Arc<AppState>>,
    operator: Operator,
) -> Result<ProfileResult, AppError> {
    let user_id: i64 = operator.user_id_i64()?;
    let vo = state.user_service.get_profile(user_id).await?;
    Ok(ProfileResult {
        code: 200,
        msg: crate::tr!("msg.success.default"),
        data: vo.user,
        role_group: vo.role_group,
        post_group: vo.post_group,
    })
}

/// PUT /system/user/profile
/// 修改个人信息（nickName / phonenumber / email / sex）
///
/// 对齐前端 userInfo.vue 提交的 updateUserProfile(data) 请求。
#[utoipa::path(
    put,
    path = "/system/user/profile",
    request_body = ProfileUpdateDto,
    responses(
        (status = 200, description = "修改成功", body = AjaxResult<serde_json::Value>),
        (status = 400, description = "参数错误"),
    ),
    tag = "system-user"
)]
pub async fn update_profile(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    ValidatedJson(dto): ValidatedJson<ProfileUpdateDto>,
) -> Result<AjaxResult<serde_json::Value>, AppError> {
    let user_id: i64 = operator.user_id_i64()?;
    state.user_service.update_profile(user_id, dto).await?;
    Ok(AjaxResult::success_msg(&crate::tr!("msg.success.edit")))
}

/// GET /system/user/
/// 获取角色和岗位列表（用于新增用户表单的下拉选择）
///
/// 对齐前端 getUser()（无 userId 参数）调用：返回 UserFormResult，data 为 None，
/// roleIds/postIds 为空数组，roles/posts 为全部可用列表。
#[utoipa::path(
    get,
    path = "/system/user/",
    responses(
        (status = 200, description = "角色/岗位下拉数据（新增用户表单用）", body = UserFormResult),
        (status = 401, description = "未授权"),
    ),
    tag = "system-user"
)]
pub async fn get_roles_for_user_form(
    State(state): State<Arc<AppState>>,
    operator: Operator,
) -> Result<UserFormResult, AppError> {
    // 新增表单场景（None）：不校验目标用户（无目标），roles/posts 下拉按操作者租户过滤。
    // b348：None 分支不触碰目标用户行，M2 隐藏集合不参与判定（空集合 = 零查询零变化）。
    let vo = state
        .user_service
        .get_user_form_data(
            None,
            None,
            crate::common::tenant::tenant_scope(operator.tenant_id()),
            &std::collections::HashSet::new(),
        )
        .await?;
    Ok(UserFormResult {
        code: 200,
        msg: crate::tr!("msg.success.default"),
        data: vo.data,
        role_ids: vo.role_ids,
        post_ids: vo.post_ids,
        roles: vo.roles,
        posts: vo.posts,
    })
}

/// PUT /system/user/authRole
/// 分配用户角色（对齐前端：Query 参数 userId + roleIds）
#[utoipa::path(
    put,
    path = "/system/user/authRole",
    params(AssignAuthRoleDto),
    responses(
        (status = 200, description = "分配成功", body = AjaxResult<serde_json::Value>),
        (status = 400, description = "参数错误或角色层级越权"),
    ),
    tag = "system-user"
)]
pub async fn auth_role(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Query(dto): Query<AssignAuthRoleDto>,
) -> Result<AjaxResult<serde_json::Value>, AppError> {
    crate::common::i18n::validate(&dto)?;
    // 垂直越权校验（P0-R81-005）：传入 operator_user_id 进行角色层级校验
    let operator_user_id: i64 = operator.user_id_i64()?;
    // role_ids 是逗号分隔字符串，解析为 Vec<i64>
    let role_ids: Vec<i64> = if dto.role_ids.is_empty() {
        vec![]
    } else {
        parse_id_list::<i64>(&dto.role_ids)?
    };
    state
        .user_service
        .assign_user_roles(
            dto.user_id,
            role_ids,
            operator_user_id,
            operator.tenant_id(),
            operator.username(),
        )
        .await?;
    Ok(AjaxResult::success_msg(&crate::tr!(
        "msg.success.assign_role"
    )))
}

/// GET /system/user/deptTree
/// 部门下拉树（对齐前端 deptTreeSelect，返回 `AjaxResult<Vec<TreeSelectVo>>`）
#[utoipa::path(
    get,
    path = "/system/user/deptTree",
    responses(
        (status = 200, description = "部门下拉树", body = AjaxResult<Vec<TreeSelectVo>>),
        (status = 500, description = "服务器错误"),
    ),
    tag = "system-user"
)]
pub async fn dept_tree_select(
    State(state): State<Arc<AppState>>,
    operator: Operator,
) -> Result<AjaxResult<Vec<TreeSelectVo>>, AppError> {
    // P0-6 / 多租户：走 dept_service 统一入口，同时应用 data_scope 与租户过滤
    // （此前调用 user_service.get_dept_tree 无任何过滤，可枚举全平台部门）
    let operator_user_id = Some(operator.user_id_i64()?);
    let tree = state
        .dept_service
        .build_dept_tree_select(
            operator_user_id,
            crate::common::tenant::tenant_scope(operator.tenant_id()),
        )
        .await?;
    Ok(AjaxResult::success(tree))
}

/// GET /system/user/authRole/{userId}
/// 查询用户授权角色信息（对齐前端 UserAuthRoleResult，user/roles 在顶层）
///
/// 返回结构与 AjaxResult 不同：user 和 roles 字段直接挂在响应根对象上，
/// 故使用自定义 AuthRoleResult 而非 `AjaxResult<UserAuthRoleVo>`。
#[utoipa::path(
    get,
    path = "/system/user/authRole/{userId}",
    params(("userId" = i64, Path, description = "用户 ID")),
    responses(
        (status = 200, description = "用户授权角色信息", body = AuthRoleResult),
        (status = 404, description = "用户不存在"),
    ),
    tag = "system-user"
)]
pub async fn auth_role_get(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(user_id): Path<i64>,
) -> Result<AuthRoleResult, AppError> {
    let operator_user_id: i64 = operator.user_id_i64()?;
    let vo: UserAuthRoleVo = state
        .user_service
        .get_auth_role(
            user_id,
            operator_user_id,
            crate::common::tenant::tenant_scope(operator.tenant_id()),
        )
        .await?;
    Ok(AuthRoleResult {
        code: 200,
        msg: crate::tr!("msg.success.default"),
        user: vo.user,
        roles: vo.roles,
    })
}

/// POST /system/user/profile/avatar
/// 个人头像上传（multipart/form-data，字段名 avatarfile）
///
/// 实现要点：
/// - 使用 axum::extract::Multipart 读取 avatarfile 字段
/// - 保存到本地 uploads/avatar/{uuid}.{ext} 目录
/// - 更新 sys_user.avatar 字段为可访问的 URL 路径
/// - 返回 { code, msg, imgUrl }（imgUrl 在顶层，对齐前端 UserProfileAvatarResult）
#[utoipa::path(
    post,
    path = "/system/user/profile/avatar",
    responses(
        (status = 200, description = "头像上传成功（返回 imgUrl）", body = AvatarUploadResult),
        (status = 400, description = "缺少 avatarfile 字段或文件类型/大小非法"),
    ),
    tag = "system-user"
)]
pub async fn avatar_upload(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    mut multipart: Multipart,
) -> Result<AvatarUploadResult, AppError> {
    let user_id: i64 = operator.user_id_i64()?;

    // 从 multipart 中提取 avatarfile 字段（P0-3：流式限长读取，不再整读内存）
    let upload_cfg = &state.config.upload;
    let mut file_bytes: Option<Vec<u8>> = None;
    let mut file_ext: Option<String> = None;
    while let Some(mut field) = multipart.next_field().await.map_err(|e| {
        AppError::bad_request(&crate::tr!("error.file.multipart_parse_failed", e = e))
    })? {
        if field.name() == Some("avatarfile") {
            let (bytes, ext, _original) =
                crate::common::upload::read_field_limited(&mut field, upload_cfg.avatar_max_size)
                    .await?;
            file_ext = ext;
            file_bytes = Some(bytes);
        }
    }

    // 上传扫描集成点（`[upload_scan]`，默认 off ⇒ **零出站**、逐字节等价于改造前）
    if let Some(bytes) = file_bytes.as_deref() {
        crate::common::upload_scan::ensure_clean(&state.config.upload_scan, "avatar", bytes)
            .await?;
    }

    // P0-3：统一校验 + 保存（头像白名单、危险类型拒绝、magic bytes 以实际类型为准、UUID 文件名、写盘）
    let saved = crate::common::upload::save_upload_bytes(
        // G-11：运行时解析存储后端（s3 档 + sys.upload.s3.* 覆盖生效时用运行时后端）
        state.resolve_storage().await?.as_ref(),
        file_bytes.as_deref().ok_or_else(|| {
            AppError::bad_request(&crate::tr!("error.common_handler.field_not_found_avatar"))
        })?,
        file_ext.as_deref(),
        None,
        upload_cfg,
        operator.tenant_id(),
        crate::common::upload::UploadKind::Avatar,
    )
    .await?;
    let img_url = saved.url;
    let filename = saved.new_filename;

    // 更新用户 avatar 字段，并获取旧 avatar 路径用于文件清理
    let old_avatar = state.user_service.update_avatar(user_id, &img_url).await?;

    // P2 修复: 删除旧头像文件（best-effort，失败仅记录日志，不影响上传流程；F1：统一走存储后端，含路径校验）
    if let Some(old_url) = old_avatar
        && let Some(old_filename) = old_url.rsplit('/').next()
        && !old_filename.is_empty()
        && old_filename != filename
    {
        // 旧头像文件位于同一租户目录内（URL 形如 /uploads/{tid}/avatar/xxx.png）
        // 批次十八影响面修复：必须走 resolve_storage()——直用 state.storage 会绕过
        // ArcSwap 热切换层，切档后删除落在旧后端（写新配置删旧对象撕裂纪律的教科书场景）。
        // resolve 失败时保持原 best-effort 语义：warn + 跳过删除，不影响上传主流程
        let delete_result = match state.resolve_storage().await {
            Ok(backend) => {
                backend
                    .delete(&upload_cfg.avatar_dir, operator.tenant_id(), old_filename)
                    .await
            }
            Err(e) => Err(e.into()),
        };
        if let Err(e) = &delete_result {
            tracing::warn!(
                error = %e,
                old_filename = %old_filename,
                "删除旧头像文件失败（best-effort，不影响业务）"
            );
        }
    }

    Ok(AvatarUploadResult {
        code: 200,
        msg: crate::tr!("msg.success.default"),
        img_url,
    })
}

// detect_image_ext / normalize_ext 已抽到 crate::common::image（C13），此处不再重复定义。

// ==================== 顶层响应类型 ====================

/// 个人信息响应（对齐前端 UserProfileResult extends AjaxResult）
///
/// roleGroup / postGroup 字段直接挂在响应根对象上（非 data 字段内），
/// data 为用户信息。
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProfileResult {
    pub code: i32,
    pub msg: String,
    pub data: SysUserModel,
    pub role_group: String,
    pub post_group: String,
}

/// 用户表单数据响应（对齐前端 UserFormDataResult extends AjaxResult）
///
/// data/roleIds/postIds/roles/posts 字段直接挂在响应根对象上。
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UserFormResult {
    pub code: i32,
    pub msg: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<SysUserModel>,
    pub role_ids: Vec<i64>,
    pub post_ids: Vec<i64>,
    pub roles: Vec<SysRoleModel>,
    pub posts: Vec<SysPostModel>,
}

/// 用户授权角色查询响应（对齐前端 UserAuthRoleResult extends AjaxResult）
///
/// user 和 roles 字段直接挂在响应根对象上（非 data 字段），
/// 故需自定义类型而非使用 `AjaxResult<T>`。
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuthRoleResult {
    pub code: i32,
    pub msg: String,
    pub user: crate::entity::sys_user::Model,
    /// 角色行带 flag（已授权标记，对齐前端 SysRoleWithFlag 预勾选契约）
    pub roles: Vec<crate::service::sys_user_service::SysRoleWithFlagVo>,
}

/// 头像上传响应（对齐前端 UserProfileAvatarResult extends AjaxResult）
///
/// imgUrl 字段直接挂在响应根对象上。
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AvatarUploadResult {
    pub code: i32,
    pub msg: String,
    pub img_url: String,
}

crate::impl_into_response!(
    ProfileResult,
    UserFormResult,
    AuthRoleResult,
    AvatarUploadResult
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::prod_scan::{Scan, prod_file};

    /// b144 A2：三条来源三种结局——兜底值只属于"没配"，不属于"读不出来"。
    #[test]
    fn import_default_password_distinguishes_absent_from_unreadable() {
        // 1) 配置值原样采用
        assert_eq!(
            resolve_import_default_password(Ok(Some("Passw0rd!".into()))).unwrap(),
            "Passw0rd!"
        );
        // 2) 空白值按"没配"处理（管理员清空输入框 ⇒ 回落兜底，而不是把空格当口令）
        assert_eq!(
            resolve_import_default_password(Ok(Some("   ".into()))).unwrap(),
            IMPORT_DEFAULT_PASSWORD
        );
        assert_eq!(
            resolve_import_default_password(Ok(None)).unwrap(),
            IMPORT_DEFAULT_PASSWORD
        );
        // 3) 读失败 ⇒ 503 且导入不执行（改造前这一支返回兜底值并照常批量落库）
        let err =
            resolve_import_default_password(Err(ServiceError::internal("db down"))).unwrap_err();
        assert_eq!(err.code, 503, "存储故障必须是服务态 503，实际 {}", err.code);
        assert!(!err.message.is_empty(), "错误响应必须有文案（C.8）");
        assert!(
            !err.message.contains("db down"),
            "内部错误串不得外显给调用方，实际: {}",
            err.message
        );
    }

    /// 兜底常量必须与迁移种子一致——否则"没配"这一合法状态下导入出的口令，与配置页
    /// 播种显示的值不同（两处事实源必然漂；b134 的"跨仓同一常量必须由判据去读另一侧"）。
    #[test]
    fn import_default_password_matches_the_seeded_value() {
        // migration crate 就在本包目录下（stepby-axum/migration），不是上一级。
        let migration = std::fs::read_to_string(format!(
            "{}/migration/src/migrations/m20250711_000001_init.rs",
            env!("CARGO_MANIFEST_DIR")
        ))
        .expect("迁移文件必须可读（读不到即判据输入坏了，不得当成通过）");
        let flat: String = migration.chars().filter(|c| !c.is_whitespace()).collect();
        assert!(
            flat.contains(&format!(
                "'sys.user.initPassword','{IMPORT_DEFAULT_PASSWORD}'"
            )),
            "种子里的初始口令必须等于兜底常量 {IMPORT_DEFAULT_PASSWORD}"
        );
    }

    /// 接线反查：导入链上的口令解析必须走单一出口，旧的静默兜底形状必须不存在。
    #[test]
    fn import_password_site_goes_through_the_single_resolver() {
        let text = prod_file("src/handler/sys_user_handler.rs", &Scan::default()).text();
        assert_eq!(
            text.matches("resolve_import_default_password(").count(),
            2,
            "定义 1 + 调用 1；多处各自解析就会各自漂"
        );
        assert_eq!(
            text.matches(".unwrap_or_else(|| \"123456\"").count(),
            0,
            "旧的「读失败也回退兜底」形状必须绝迹"
        );
        // 活性正控：缺陷形状确实会被上面两条抓到（否则这是虚锁）
        let defective =
            "let p = fetch().await.ok().flatten().unwrap_or_else(|| \"123456\".to_string());";
        assert_eq!(
            defective.matches(".unwrap_or_else(|| \"123456\"").count(),
            1
        );
        assert!(
            !defective.contains("resolve_import_default_password("),
            "探针形状不得自带合规调用，否则计数器对不上"
        );
    }
}

#[cfg(test)]
mod b442_export_columns {
    //! 用户导出列完整性形状锁（b442）。
    //!
    //! 缺陷本体：`export` 的列清单里**没有** `sex`，而用户详情页 (`view.vue:78`)
    //! 一直在显示性别、新增/编辑表单也收这个字段 ⇒ "界面有、导出没有"。
    //! 导出是数据交换的载体，少一列意味着下游拿到的人员表没有性别，
    //! 而用户从界面上完全看不出这件事（导出是异步落盘的，没人会去对比少了哪列）。
    //!
    //! 为什么用源码判据而不是调用导出函数：真正的取值发生在 `getter` 闭包里，
    //! 只有把整张表导成 xlsx 再解析才能观测——那需要 DB + 权限 + 文件 IO。
    //! 这里观测的是**声明面**，与缺陷形态（声明里就没有这一列）严格对应。

    const SRC: &str = include_str!("sys_user_handler.rs");

    /// 取某个 `pub async fn <name>` 的函数体（到下一个顶层 `}` 为止，按大括号配平）。
    fn fn_body<'a>(src: &'a str, name: &str) -> &'a str {
        let anchor = format!("pub async fn {name}(");
        let start = src
            .find(&anchor)
            .unwrap_or_else(|| panic!("找不到函数 {name} —— 名称变了要同步本判据"));
        let rest = &src[start..];
        let open = rest.find('{').expect("函数体缺 {");
        let mut depth = 0usize;
        let mut end = None;
        for (i, c) in rest.char_indices().skip(open) {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(i);
                        break;
                    }
                }
                _ => {}
            }
        }
        &rest[..end.expect("函数体括号不配平") + 1]
    }

    /// 性别列必须在，且必须**经字典翻译**而不是静态映射。
    ///
    /// 三条缺一不可，且后两条必须观测**同一次调用**：
    /// - 只断言"有 sex 列" ⇒ 一个写死 `0=>男` 的实现在字典被改名后会与界面分裂；
    /// - 只断言"文件里出现了 dict_label_map / sys_user_sex" ⇒ **静态映射照样绿**
    ///   （b442 实证：把翻译换成 `if s == "0" { "男" }` 后本判据仍然通过，
    ///   因为 `sex_map` 的**定义处**仍有那两个字面量，而取用处已经不碰它了）；
    /// - 所以必须钉住"取值那一行真的用了 sex_map"。
    #[test]
    fn user_export_carries_gender_translated_by_dict() {
        let body = fn_body(SRC, "export");

        assert!(
            body.contains("key: \"sex\""),
            "用户导出缺「性别」列：详情页在显示它、编辑表单在收它，只有导出把它漏了 —— \
             导出是数据交换载体，少一列等于下游拿到的名单没有性别"
        );
        assert!(
            body.contains("dict_label_map") && body.contains("sys_user_sex"),
            "性别列必须经 `sys_user_sex` 字典翻译（写死 0=>男 会在字典改名后与界面分裂）"
        );
        // 关键一条：翻译调用必须**引用 sex_map**，不能是另一个固化了标签的实现。
        assert!(
            body.contains("dict_label_or_code(&sex_map"),
            "性别取值必须真的走 `dict_label_or_code(&sex_map, ..)` —— \
             换成静态映射（if s == \"0\" {{ \"男\" }}）会让管理员改字典后导出与界面分裂，\
             而只看『文件里有 dict_label_map』是抓不到这种替换的"
        );
    }

    /// 反向控制组：确认 `fn_body` 真的切到了 `export` 函数，而不是某个同名片段。
    #[test]
    fn fn_body_really_is_the_export_function() {
        let body = fn_body(SRC, "export");
        assert!(
            body.contains("ExcelColumn"),
            "函数体解析没拿到列清单 —— 判据本身失效，上面的断言不可信"
        );
        assert!(
            body.contains("export_to_excel"),
            "函数体解析没覆盖到导出调用 —— 说明截断位置不对"
        );
    }
}
