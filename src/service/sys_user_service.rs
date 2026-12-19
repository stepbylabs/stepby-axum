//! 用户模块 Service 层
//!
//! 职责：
//! - 用户 CRUD、密码加密校验、用户角色分配、状态启停
//! - 不依赖任何 Web 框架类型（axum / tower / tower-http）
//! - 多表操作使用 SeaORM 事务保证一致性
//! - 参数校验使用 garde crate（经 common::i18n::validate 统一入口）
//! - 数据访问通过 Repository 层委托

use futures::future::FutureExt;
use garde::Validate;
use regex::Regex;
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseConnection, EntityTrait, NotSet, QueryFilter, Set,
    Statement, TransactionTrait,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use ts_rs::TS;
use utoipa::{IntoParams, ToSchema};

use crate::common::constants::SUPER_ADMIN_USER_ID;
use crate::common::contact::{
    DEFAULT_PHONE_REGION, PhoneUpdate, is_valid_email, normalize_phone_update,
};
use crate::common::custom_scope::{self, CustomCondition};
use crate::common::error::ServiceError;
use crate::common::i18n::pick_owned;
use crate::common::page::{PageDomain, default_page_num, default_page_size};
use crate::common::sort::{self, SortOrder};
use crate::entity::sys_dept::Model as SysDeptModel;
use crate::entity::sys_logininfor;
use crate::entity::sys_post::Model as SysPostModel;
use crate::entity::sys_role::Model as SysRoleModel;
use crate::entity::sys_user::{
    ActiveModel as SysUserActiveModel, Column as UserColumn, Model as SysUserModel,
};
use crate::entity::sys_user_post::ActiveModel as SysUserPostActiveModel;
use crate::repository::sys_dept::SysDeptRepository;
use crate::repository::sys_logininfor::SysLogininforRepository;
use crate::repository::sys_post::SysPostRepository;
use crate::repository::sys_role::SysRoleRepository;
use crate::repository::sys_role_dept::SysRoleDeptRepository;
use crate::repository::sys_user::SysUserRepository;
use crate::repository::sys_user_dept::SysUserDeptRepository;
use crate::repository::sys_user_post::SysUserPostRepository;
use crate::repository::sys_user_role::SysUserRoleRepository;
use crate::shared_store::SharedStore;
use crate::shared_store::lockout::{
    LOGIN_FAIL_PREFIX, LOGIN_FAIL_TTL, MAX_LOGIN_FAIL_COUNT, fail_count_from_store, login_fail_key,
};
use crate::utils::masking;
use crate::utils::password::{
    encrypt_password, validate_password_complexity, verify_password_with_upgrade_hint,
};

// ==================== 字段级权限 M1：PII 掩码（phonenumber / email） ====================
//
// 口径（三口径，详见 AGENTS.md C9 日志脱敏强制与 masking 模块 rustdoc）：
// 1. 本人查自己（operator == 目标 user）：原值（看自己的手机号不应被掩码）；
// 2. 超管（user_id==1 或权限列表含 `*:*:*`，同源判定见 `is_super_viewer`）：原值
//    （管理员运维需要全值）；
// 3. 其它 operator：任何用户的 mobile/email 均掩码。
//
// 掩码值带可识别形态（含 `****`），编辑回显场景前端未改动直接回传时，
// `edit_user` 依据 `masking::is_masked` 识别并跳过该字段，防止掩码串覆盖真实值。

/// 三口径判定（纯函数，可单测）：返回 `true` 表示需要对目标用户的 PII 字段掩码。
///
/// - `operator_user_id`：当前操作者；`None` 表示无操作者上下文（fail-closed，一律掩码）；
/// - `operator_is_super`：操作者是否超管视角（`is_super_viewer` 的结果，由调用方
///   每次请求计算一次，避免列表逐行重复查询）。
///
/// `pub(crate)`：M1 脱敏影响面补齐（字段级权限 M2 登记）——公告已读用户列表
/// （`sys_notice_service`）的 phonenumber 出口复用同一三口径判定，杜绝口径漂移。
pub(crate) fn should_mask_pii(
    operator_user_id: Option<i64>,
    target_user_id: i64,
    operator_is_super: bool,
) -> bool {
    // 口径 2：超管看任何人都原值
    if operator_is_super {
        return false;
    }
    // 口径 1：本人查自己原值；口径 3：其余一律掩码
    operator_user_id != Some(target_user_id)
}

/// 判定 operator 是否为「超管视角」（可看 PII 原值）（纯函数，可单测）。
///
/// 判定口径与 `sys_menu_service::get_permissions_by_user_id` 的超管短路（`*:*:*`
/// 的唯一来源）同源：
/// - `user_id == SUPER_ADMIN_USER_ID`（内置 admin）；
/// - 或 operator 拥有平台超管角色（`is_system && tenant_id == 0`，即
///   `SysRoleModel::is_platform_super_admin`）——该角色在权限解析中被直接授予
///   `*:*:*` 通配权限。
fn is_super_viewer(operator_user_id: i64, operator_roles: &[SysRoleModel]) -> bool {
    operator_user_id == SUPER_ADMIN_USER_ID
        || operator_roles.iter().any(|r| r.is_platform_super_admin())
}

/// 就地对 `SysUserModel` 的 PII 字段（phonenumber / email）做展示型掩码（纯函数，可单测）。
///
/// 使用 `utils::masking` 的业务展示口径：手机号 `138****5678`、邮箱 `a****@example.com`。
/// 掩码值必然含 `*`，与 `masking::is_masked` 的编辑回显识别约定配套。
fn mask_user_pii_in_place(model: &mut SysUserModel) {
    if let Some(phone) = model.phonenumber.as_deref() {
        model.phonenumber = Some(masking::mask_phone(phone));
    }
    if let Some(email) = model.email.as_deref() {
        model.email = Some(masking::mask_email(email));
    }
}

/// M2 字段级权限：对单行 `SysUserModel` 应用「隐藏列优先」的展示策略（纯函数，可单测）。
///
/// - hidden 集合内的字段直接置 `None`（**优先级高于掩码**：隐藏 = 数据整体不可见，
///   而非掩码形态——掩码串仍保留形态信息，隐藏连形态都不给）；
/// - 未隐藏字段走 M1 三口径掩码（`should_mask` 为 true 时）。
///
/// 关闭态：`hidden` 为空集合且 `should_mask` 为 false ⇒ 零变化（可证伪单测锁死）。
/// `pub(crate)`：字段级权限服务（sys_role_field_perm_service）的单测复用同一实现。
pub(crate) fn apply_field_perm_and_mask(
    model: &mut SysUserModel,
    hidden: &std::collections::HashSet<String>,
    should_mask: bool,
) {
    let hide_phone = hidden.contains("phonenumber");
    let hide_email = hidden.contains("email");
    if hide_phone {
        model.phonenumber = None;
    }
    if hide_email {
        model.email = None;
    }
    if should_mask {
        if !hide_phone && let Some(phone) = model.phonenumber.as_deref() {
            model.phonenumber = Some(masking::mask_phone(phone));
        }
        if !hide_email && let Some(email) = model.email.as_deref() {
            model.email = Some(masking::mask_email(email));
        }
    }
}

/// M2：hidden 字段集合 → repository 列裁剪枚举（封闭白名单映射，纯函数）。
///
/// 集合内未知的字段名被静默忽略（白名单外字段本就不参与裁剪，fail-closed 不放大）。
pub(crate) fn hidden_field_set_to_omit_columns(
    hidden: &std::collections::HashSet<String>,
) -> Vec<crate::repository::sys_user::UserOmitColumn> {
    let mut out = Vec::new();
    if hidden.contains("phonenumber") {
        out.push(crate::repository::sys_user::UserOmitColumn::Phonenumber);
    }
    if hidden.contains("email") {
        out.push(crate::repository::sys_user::UserOmitColumn::Email);
    }
    out
}

// ==================== 可选枚举字段归一化（R6-VAL-16 / R6-VAL-17） ====================

/// 归一化 + 校验用户「性别」：`None` / 空串 / 纯空白 ⇒ `None`（视为"未提供"）；
/// 仅允许 `"0"`(男) / `"1"`(女) / `"2"`(未知)。
///
/// # 为什么在 Service 层收口
///
/// `sex` 在 DTO 上是 `#[garde(skip)]` 的**自由字符串**，历史实现把 `dto.sex` 原样 `Set(...)`
/// 写库，导致两个真实问题（R6-VAL-16）：
/// 1. **枚举不受约束**：`"9"` / `"male"` 等非法值可直接落库，后续按 `sex='0'/'1'` 统计或
///    前端映射时口径分裂；
/// 2. **空串与 NULL 混用**：`""` 与 `NULL` 是两种"未设置"表示，任何 `WHERE sex IS NULL`
///    之类的判断都会漏掉一半数据。
///
/// 写入口不止一处（管理面表单 `add_user`/`edit_user`、个人中心 `update_profile`），
/// 且项目分层约定「参数校验归 Service 层」，故在此统一收口，保证**任何入口**都无法绕过。
fn normalize_sex(value: Option<String>) -> Result<Option<String>, ServiceError> {
    match value.as_deref().map(str::trim) {
        None | Some("") => Ok(None),
        Some(v) if matches!(v, "0" | "1" | "2") => Ok(Some(v.to_string())),
        Some(_) => Err(ServiceError::bad_request(&crate::tr!(
            "error.user.sex_invalid"
        ))),
    }
}

/// 归一化 + 校验用户「状态」：`None` / 空串 / 纯空白 ⇒ `None`（视为"未提供"）；
/// 仅允许 `"0"`(正常) / `"1"`(停用)。
///
/// 与 [`normalize_sex`] 同源缺陷（R6-VAL-17）：`status` 亦为 `#[garde(skip)]` 自由字符串。
/// 注意 `None` 的语义按调用点区分——新增时回落默认启用态，编辑时表示"不修改"。
fn normalize_user_status(value: Option<String>) -> Result<Option<String>, ServiceError> {
    match value.as_deref().map(str::trim) {
        None | Some("") => Ok(None),
        Some(v) if matches!(v, "0" | "1") => Ok(Some(v.to_string())),
        Some(_) => Err(ServiceError::bad_request(&crate::tr!(
            "error.user.status_invalid"
        ))),
    }
}

// ==================== DTO 定义 ====================

/// 新增用户 DTO
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UserAddDto {
    #[garde(skip)]
    pub dept_id: Option<i64>,
    #[garde(length(chars, max = 30), length(min = 2))]
    pub user_name: String,
    #[garde(length(chars, min = 2, max = 30))]
    pub nick_name: String,
    // b429：`sys_user.email` 是 `varchar(50)`，此前只有 `#[garde(email)]`（只校格式、不校长度）
    // ⇒ 63 字邮箱真机 200 通过并完整落库。SQLite 的动态类型不拦，于是 dev/test 全绿；
    // 任何严格方言（MySQL 1406 / PG 22001）会在 INSERT 时 500，用户拿不到"邮箱太长"这种
    // 可据此修改的 400。与前端 `maxlength="50"`、与 `sys_dept` 侧同款写法对齐。
    #[garde(length(chars, max = 50))]
    #[garde(email)]
    pub email: Option<String>,
    // 手机号校验改为按地区（方案 D，G18）：移除固定中国号段正则，改由 validate_phone_by_region 统一校验
    #[garde(skip)]
    pub phonenumber: Option<String>,
    /// 手机号国家/地区代码（ISO 3166-1 alpha-2，如 CN/HK/US）。None 回退 CN。
    #[garde(skip)]
    pub country_code: Option<String>,
    #[garde(skip)]
    pub sex: Option<String>,
    #[garde(length(chars, max = 20), length(min = 5))]
    pub password: String,
    #[garde(skip)]
    pub status: Option<String>,
    #[garde(skip)]
    pub role_ids: Option<Vec<i64>>,
    /// 岗位 ID 列表（None 不绑定，Some(vec![]) 清空）
    #[garde(skip)]
    pub post_ids: Option<Vec<i64>>,
    /// 兼职部门 ID 列表（多部门任职最小侵入版：主部门=dept_id，本列表=兼职；
    /// None 不绑定，Some(vec![]) 清空兼职；服务层自动排除与 dept_id 重复项）
    #[garde(skip)]
    pub dept_ids: Option<Vec<i64>>,
    #[garde(length(chars, max = 500))]
    pub remark: Option<String>,
}

/// 修改用户 DTO
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UserEditDto {
    #[garde(skip)]
    pub user_id: i64,
    #[garde(skip)]
    pub dept_id: Option<i64>,
    #[garde(length(chars, min = 2, max = 30))]
    pub nick_name: Option<String>,
    /// b429：长度上限与列宽 50、前端 `maxlength="50"` 对齐（理由见 `UserAddDto::email`）。
    #[garde(length(chars, max = 50))]
    #[garde(email)]
    pub email: Option<String>,
    #[garde(skip)]
    pub phonenumber: Option<String>,
    /// 手机号国家/地区代码（ISO 3166-1 alpha-2，如 CN/HK/US）。None 回退 CN。
    #[garde(skip)]
    pub country_code: Option<String>,
    #[garde(skip)]
    pub sex: Option<String>,
    #[garde(skip)]
    pub status: Option<String>,
    /// None 不修改角色绑定，Some(vec![]) 清空角色绑定
    #[garde(skip)]
    pub role_ids: Option<Vec<i64>>,
    /// None 不修改岗位绑定，Some(vec![]) 清空岗位绑定
    #[garde(skip)]
    pub post_ids: Option<Vec<i64>>,
    /// 兼职部门 ID 列表（None 不修改兼职绑定，Some(vec![]) 全量替换 admin 来源兼职；
    /// SCIM 同步的兼职记录（source='scim:{gid}'）不受影响）
    #[garde(skip)]
    pub dept_ids: Option<Vec<i64>>,
    #[garde(length(chars, max = 500))]
    pub remark: Option<String>,
}

// ==================== 批量导入（B3） ====================

/// 导入用户行（模板列：登录名称* / 用户姓名* / 部门名称 / 手机号码 / 邮箱 / 性别 / 状态）
#[derive(Debug, Clone)]
pub struct ImportUserRow {
    pub row_num: u32,
    pub login_name: String,
    pub nick_name: String,
    pub dept_name: Option<String>,
    pub phonenumber: Option<String>,
    pub email: Option<String>,
    /// 性别：规范化后的 `"0"`(男) / `"1"`(女) / `"2"`(未知)
    pub sex: Option<String>,
    /// 状态：规范化后的 `"0"`(正常) / `"1"`(停用)
    pub status: String,
    /// 性别单元格**非空但无法识别**时的原文（逐行报错用；`None` = 合法或留空）
    pub invalid_sex_value: Option<String>,
    /// 状态单元格**非空但无法识别**时的原文（逐行报错用；`None` = 合法或留空）
    pub invalid_status_value: Option<String>,
}

/// 性别取值归一（模板可能来自中文或英文界面，两种写法都必须认）。
///
/// 为什么必须双语：导入模板的表头与示例值随界面语言变化（`import_template` 按
/// `is_zh()` 出中/英两套）。旧解析只认 `男/女/0/1`，英文用户按模板填 `Male`/`Female`
/// 会落进 `_ => "2"`（未知），而且**不报错**——静默错值比报错更难发现。
///
/// 无法识别返回 `None`，由 [`validate_import_row`] 变成该行的显式错误。
pub fn normalize_import_sex(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "男" | "male" | "m" | "0" => Some("0"),
        "女" | "female" | "f" | "1" => Some("1"),
        "未知" | "unknown" | "2" => Some("2"),
        _ => None,
    }
}

/// 状态取值归一（同 [`normalize_import_sex`]：中/英/数字三种写法都认）。
///
/// 旧解析的 `_ => "0"` 把"看不懂的值"落成**启用**——把本该停用的账号静默放行，
/// 是这条链路上危害最大的一支。现在无法识别即该行失败，空单元格才默认启用。
pub fn normalize_import_status(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "正常" | "启用" | "enabled" | "active" | "0" => Some("0"),
        "停用" | "禁用" | "disabled" | "inactive" | "1" => Some("1"),
        _ => None,
    }
}

/// 导入结果项（回显前端：行号 + 错误信息）
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ImportErrorItem {
    pub row_num: u32,
    pub error: String,
}

/// 导入结果 VO
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ImportResultVo {
    /// 本次导入新增/更新的用户数
    pub success: u32,
    /// 校验失败、被跳过的行
    pub error_list: Vec<ImportErrorItem>,
}

/// 异步导入提交前的结构预检结果（b636）。
///
/// 预检只做文件解析 + 纯行级校验 + 批内重复（登录名/邮箱），不触库、不落任何数据；
/// 数据库冲突（部门不存在、邮箱占用、角色越权等）在真正导入时由同一套
/// [`SysUserService::import_users`] 校验并以失败行报告呈现。
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ImportPrecheckVo {
    /// 文件内的数据行数（不含表头与空行）
    pub total_rows: u32,
    /// 结构校验通过、可进入导入阶段的行数
    pub valid_rows: u32,
    /// 结构校验失败的行数
    pub invalid_rows: u32,
    /// 失败行明细（按物理行号升序）
    pub error_list: Vec<ImportErrorItem>,
}

/// 用户导入模板（同步模板端点与异步导入模板端点共用同一份列定义）。
///
/// 示例值随界面语言变化（b361）：英文界面下给 "Male"/"Enabled"，避免照抄中文示例
/// 或在英文语境下填 "Male" 却被旧解析落成"未知性别 + 启用"。
pub fn build_user_import_template(locale_zh: bool) -> Result<Vec<u8>, crate::common::AppError> {
    use crate::common::excel::{ImportColumn, build_import_template_bytes};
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
    build_import_template_bytes(&crate::tr!("excel.sheet.user_import"), &columns, locale_zh)
}

/// 解析 xlsx 并做纯结构校验（同步导入与异步导入预检/执行共用同一条判定）。
///
/// 返回 `(结构合法的行, 失败行清单)`；文件损坏、超过行数硬顶或缺必需表头时返回
/// `ServiceError::bad_request`（调用方直接 400，不产生任务）。
pub fn parse_and_validate_import_rows(
    xlsx_bytes: &[u8],
) -> Result<(Vec<ImportUserRow>, Vec<ImportErrorItem>), ServiceError> {
    let raw_rows = crate::common::excel::read_xlsx_rows_limited(
        xlsx_bytes,
        crate::common::excel::MAX_IMPORT_ROWS,
    )
    .map_err(|e| ServiceError::bad_request(&e.message))?;
    let parsed = parse_import_rows(&raw_rows).map_err(|msg| ServiceError::bad_request(&msg))?;
    let mut error_list: Vec<ImportErrorItem> = Vec::new();
    let mut valid_rows: Vec<ImportUserRow> = Vec::new();
    for mut row in parsed {
        if let Err(e) = validate_import_row(&mut row) {
            error_list.push(ImportErrorItem {
                row_num: row.row_num,
                error: e,
            });
        } else {
            valid_rows.push(row);
        }
    }
    Ok((valid_rows, error_list))
}

/// 用户导入结构预检（b636）：解析 + 行级校验 + 批内登录名/邮箱重复检查。
pub fn precheck_import_xlsx(xlsx_bytes: &[u8]) -> Result<ImportPrecheckVo, ServiceError> {
    use std::collections::HashSet;
    let (valid_rows, mut error_list) = parse_and_validate_import_rows(xlsx_bytes)?;
    let total_rows = (valid_rows.len() + error_list.len()) as u32;
    let mut seen_login: HashSet<String> = HashSet::new();
    let mut seen_email: HashSet<String> = HashSet::new();
    let mut valid_count: u32 = 0;
    for row in &valid_rows {
        let login = row.login_name.trim().to_string();
        if !seen_login.insert(login) {
            error_list.push(ImportErrorItem {
                row_num: row.row_num,
                error: crate::tr!("error.user.import_duplicate_in_file"),
            });
            continue;
        }
        if let Some(email) = row
            .email
            .as_deref()
            .map(str::trim)
            .filter(|e| !e.is_empty())
            && !seen_email.insert(email.to_string())
        {
            error_list.push(ImportErrorItem {
                row_num: row.row_num,
                error: crate::tr!("error.user.import_email_duplicate_in_file"),
            });
            continue;
        }
        valid_count += 1;
    }
    error_list.sort_by_key(|e| e.row_num);
    Ok(ImportPrecheckVo {
        total_rows,
        valid_rows: valid_count,
        invalid_rows: total_rows.saturating_sub(valid_count),
        error_list,
    })
}

/// 管理员重置密码 DTO
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UserPwdResetDto {
    #[garde(skip)]
    pub user_id: i64,
    #[garde(length(chars, max = 20), length(min = 5))]
    pub password: String,
}

/// 个人中心改密 DTO
#[derive(Debug, Deserialize, Validate)]
#[serde(rename_all = "camelCase")]
pub struct UserPwdUpdateDto {
    #[garde(length(chars, max = 20), length(min = 5))]
    pub old_password: String,
    #[garde(length(chars, max = 20), length(min = 5))]
    pub new_password: String,
}

/// 个人信息修改 DTO（对齐前端 PUT /system/user/profile）
///
/// 前端 userInfo.vue 提交 { nickName, phonenumber, email, sex }，
/// 所有字段可选，仅更新提供的字段。
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProfileUpdateDto {
    #[garde(length(chars, min = 2, max = 30))]
    pub nick_name: Option<String>,
    /// b429：长度上限与列宽 50、前端 `maxlength="50"` 对齐（理由见 `UserAddDto::email`）。
    #[garde(length(chars, max = 50))]
    #[garde(email)]
    pub email: Option<String>,
    // 手机号校验改为按地区（方案 D，G18）
    #[garde(skip)]
    pub phonenumber: Option<String>,
    /// 手机号国家/地区代码（ISO 3166-1 alpha-2，如 CN/HK/US）。None 回退 CN。
    #[garde(skip)]
    pub country_code: Option<String>,
    #[garde(skip)]
    pub sex: Option<String>,
}

// ==================== 批量导入纯函数（B3，可独立单测） ====================

/// 导入列语义（表头名 → 字段），**不绑定列位置**
///
/// b283：旧实现按固定下标取列（`COL_LOGIN=0`…`COL_STATUS=6`），用户在 Excel 里
/// 拖动列顺序后数据会错位落库——手机号进邮箱列、姓名进登录名列。部分错位会被
/// 单行格式校验挡住（报"格式不正确"但用户看不出是列顺序问题），而**同类型列**
/// 互换（如姓名与部门名）能静默写错。改为按表头名映射：列顺序随意、列名必须匹配。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ImportCol {
    Login,
    Nick,
    Dept,
    Phone,
    Email,
    Sex,
    Status,
}

/// 表头名归一（中英文模板、常见别名；英文不区分大小写）
fn import_col_of(header: &str) -> Option<ImportCol> {
    let h = header.trim().trim_start_matches('\u{feff}');
    match h {
        "登录名称" | "登录名" => Some(ImportCol::Login),
        "用户姓名" | "姓名" => Some(ImportCol::Nick),
        "部门名称" | "部门" => Some(ImportCol::Dept),
        "手机号码" | "手机号" | "手机" => Some(ImportCol::Phone),
        "邮箱" | "电子邮箱" => Some(ImportCol::Email),
        "性别" => Some(ImportCol::Sex),
        "状态" => Some(ImportCol::Status),
        _ => {
            let low = h.to_ascii_lowercase();
            match low.as_str() {
                "login name" | "loginname" | "login" => Some(ImportCol::Login),
                "nickname" | "nick name" | "name" => Some(ImportCol::Nick),
                "department" | "dept" => Some(ImportCol::Dept),
                "phone" | "phonenumber" | "mobile" => Some(ImportCol::Phone),
                "email" | "e-mail" => Some(ImportCol::Email),
                "gender" | "sex" => Some(ImportCol::Sex),
                "status" => Some(ImportCol::Status),
                _ => None,
            }
        }
    }
}

fn cell_str(row: &[String], idx: Option<usize>) -> Option<String> {
    idx.and_then(|i| row.get(i))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// 解析 xlsx 行矩阵为导入行对象（第 1 行为表头，**按表头名映射列**；空行跳过）
///
/// 必需列：登录名称、用户姓名。缺必需列 ⇒ `Err`（点名缺哪几列），不再"按位置硬读"。
pub fn parse_import_rows(rows: &[Vec<String>]) -> Result<Vec<ImportUserRow>, String> {
    if rows.is_empty() {
        return Err(crate::tr!(
            "error.user.import_header_invalid",
            headers = "登录名称/用户姓名"
        )
        .to_string());
    }
    // 表头 → 列下标（重复表头取首个出现；未知列忽略）
    let mut idx_of: std::collections::HashMap<ImportCol, usize> = std::collections::HashMap::new();
    for (i, cell) in rows[0].iter().enumerate() {
        if let Some(col) = import_col_of(cell) {
            idx_of.entry(col).or_insert(i);
        }
    }
    let missing: Vec<&str> = [ImportCol::Login, ImportCol::Nick]
        .iter()
        .filter(|c| !idx_of.contains_key(c))
        .map(|c| match c {
            ImportCol::Login => "登录名称",
            ImportCol::Nick => "用户姓名",
            _ => "",
        })
        .collect();
    if !missing.is_empty() {
        return Err(crate::tr!(
            "error.user.import_header_invalid",
            headers = missing.join("、")
        )
        .to_string());
    }
    let mut out = Vec::new();
    for (i, row) in rows.iter().enumerate().skip(1) {
        if row.iter().all(|c| c.trim().is_empty()) {
            continue;
        }
        // 性别/状态：双语归一。空单元格取默认（sex=None、status="0"），
        // **非空但看不懂**则记下原文交给逐行校验报错——不得静默落默认值。
        let sex_cell = cell_str(row, idx_of.get(&ImportCol::Sex).copied())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let (sex, invalid_sex_value) = match sex_cell.as_deref() {
            None => (None, None),
            Some(v) => match normalize_import_sex(v) {
                Some(code) => (Some(code.to_string()), None),
                None => (None, Some(v.to_string())),
            },
        };
        let status_cell = cell_str(row, idx_of.get(&ImportCol::Status).copied())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let (status, invalid_status_value) = match status_cell.as_deref() {
            None => ("0".to_string(), None),
            Some(v) => match normalize_import_status(v) {
                Some(code) => (code.to_string(), None),
                None => ("0".to_string(), Some(v.to_string())),
            },
        };
        out.push(ImportUserRow {
            row_num: (i + 1) as u32,
            login_name: cell_str(row, idx_of.get(&ImportCol::Login).copied()).unwrap_or_default(),
            nick_name: cell_str(row, idx_of.get(&ImportCol::Nick).copied()).unwrap_or_default(),
            dept_name: cell_str(row, idx_of.get(&ImportCol::Dept).copied()),
            phonenumber: cell_str(row, idx_of.get(&ImportCol::Phone).copied())
                .map(|e| e.trim().to_string()),
            email: cell_str(row, idx_of.get(&ImportCol::Email).copied()),
            sex,
            status,
            invalid_sex_value,
            invalid_status_value,
        });
    }
    Ok(out)
}

/// 导入行目标解析失败的两条结局（都只让**该行**失败，不中断整批）
#[derive(Debug, PartialEq, Eq)]
pub enum ImportTargetError {
    /// 部门名在本操作者可见范围内不存在
    DeptNotFound,
    /// 部门名在本操作者可见范围内重名（同名部门分属多个可见租户 / 同租户重名）
    DeptAmbiguous(Vec<i64>),
}

/// 批量导入更新分支的拒绝原因（纯函数判定，便于脱离 DB 单测）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportUpdateDeny {
    Allow,
    /// 目标含平台超管角色 / 就是超管账号本身（与 edit_user 的 admin_* 保护同口径）
    SuperAdmin,
    /// 目标角色的优先级高于操作者（role_sort 更小）
    HigherRole,
}

/// 导入更新分支的垂直越权判定（b283）
///
/// 与 `check_vertical_auth_by_role_ids` 同一判据：超管豁免由调用方预先短路（平台操作者
/// 不进入本函数）；操作者无任何角色 ⇒ 不得管理有角色的用户（safe-fail）；目标最小
/// `role_sort` 小于操作者最小 `role_sort` ⇒ 拒绝。
pub fn import_update_denied(
    op_min_sort: Option<i32>,
    target_role_sorts: &[i32],
    target_is_super_admin: bool,
) -> ImportUpdateDeny {
    if target_is_super_admin {
        return ImportUpdateDeny::SuperAdmin;
    }
    let target_min = target_role_sorts.iter().min().copied();
    match (op_min_sort, target_min) {
        (None, Some(_)) => ImportUpdateDeny::HigherRole,
        (Some(op), Some(target)) if target < op => ImportUpdateDeny::HigherRole,
        _ => ImportUpdateDeny::Allow,
    }
}

/// 解析导入行的「目标部门 + 归属租户」。
///
/// 判据（三条，缺一条都会造出"用户跑到别的租户"或"整批无故失败"）：
/// 1. 部门名留空 ⇒ `(None, operator_tid)`：**归属操作者自己的租户**，不是平台租户 0。
///    原实现写死 0 ⇒ 租户管理员导入"不填部门"的行时每行都被 `tenant_allowed(租户, 0)`
///    判成越权（模板里"部门名称"本来就不是必填项），整批 100% 失败。
/// 2. 候选必须先按 `scope_allows(tenant_scope(operator_tid), row_tid)` 收窄再匹配：
///    原实现全量加载所有租户的部门后"先到先赢"⇒ 同名部门分属两租户时，
///    租户管理员可能命中别人的部门（然后被越权检查拒掉，报"无权限"），
///    平台管理员则会把用户**静默写进排序靠前的那个租户**。
/// 3. 收窄后仍多于一个 ⇒ 显式歧义错误（点名租户），不允许静默挑一个。
pub fn resolve_import_target(
    operator_tid: i64,
    dept_name: Option<&str>,
    candidates: &[(String, i64, i64)],
) -> Result<(Option<i64>, i64), ImportTargetError> {
    let scope = crate::common::tenant::tenant_scope(operator_tid);
    let Some(name) = dept_name.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok((None, operator_tid));
    };
    let mut hits: Vec<(i64, i64)> = candidates
        .iter()
        .filter(|(candidate, _, tid)| {
            candidate == name && crate::common::tenant::scope_allows(scope, *tid)
        })
        .map(|(_, dept_id, tid)| (*dept_id, *tid))
        .collect();
    hits.sort_unstable();
    hits.dedup();
    match hits.as_slice() {
        [] => Err(ImportTargetError::DeptNotFound),
        [one] => Ok((Some(one.0), one.1)),
        many => {
            // 报错文案里的租户列表按 tid 升序（提示是给人看的，不能随 dept_id 排序漂移）
            let mut tids: Vec<i64> = many.iter().map(|(_, tid)| *tid).collect();
            tids.sort_unstable();
            Err(ImportTargetError::DeptAmbiguous(tids))
        }
    }
}

/// 结构级校验（纯函数，不触库）；返回 Err(错误文案) 表示该行不通过
///
/// b430：参数从 `&ImportUserRow` 改为 `&mut`——手机号要在这里**就归一成写库形态**
/// 写回该行，而不是到写入段再算一遍（两次算法一定会漂移）。
/// 同时补上**列宽**判据：旧实现对 `nick_name` 只判非空、对 `email` 只判格式，
/// 而两列列宽是 30 / 50——真机导入 68 字邮箱与 40 字姓名时
/// **200 通过并完整落库**（SQLite 不拦，MySQL 1406 / PG 22001 会 500）。
pub fn validate_import_row(row: &mut ImportUserRow) -> Result<(), String> {
    let login = row.login_name.trim();
    if login.is_empty() {
        return Err(crate::tr!("error.user.import_login_required").to_string());
    }
    if login.len() < 2 || login.len() > 30 {
        return Err(crate::tr!("error.user.import_login_length").to_string());
    }
    // b71 性能治理：原实现每行导入 Regex::new（千行导入即千次编译），提为 LazyLock 单次编译
    static LOGIN_RE: std::sync::LazyLock<Regex> =
        std::sync::LazyLock::new(|| Regex::new(r"^[a-zA-Z0-9_]+$").expect("登录名正则编译失败"));
    if !LOGIN_RE.is_match(login) {
        return Err(crate::tr!("error.user.import_login_format").to_string());
    }
    if row.nick_name.trim().is_empty() {
        return Err(crate::tr!("error.user.import_nick_required").to_string());
    }
    // 列宽 30（`sys_user.nick_name` varchar(30)）：按**字符**数判，不是字节数
    let nick_len = row.nick_name.trim().chars().count();
    if nick_len > USER_NICK_MAX_CHARS {
        return Err(crate::tr!(
            "error.user.import_nick_length",
            max = USER_NICK_MAX_CHARS,
            len = nick_len
        )
        .to_string());
    }
    // 手机号：归一化（校验 + 抽国内号码 + 按列宽拒收）并**写回该行**。
    // 导入表格没有「国家/地区」列，因此按缺省地区判（与手动新增时不选区域同一语义）。
    match normalize_phone_update(row.phonenumber.as_deref(), Some(DEFAULT_PHONE_REGION)) {
        Ok(PhoneUpdate::Set { national, .. }) => row.phonenumber = Some(national),
        Ok(_) => row.phonenumber = None,
        Err(e) => return Err(e.message),
    }
    if let Some(e) = row.email.as_deref().filter(|e| !e.trim().is_empty()) {
        if !is_valid_email(e.trim()) {
            return Err(crate::tr!("error.user.email_invalid").to_string());
        }
        let len = e.trim().chars().count();
        if len > USER_EMAIL_MAX_CHARS {
            return Err(crate::tr!(
                "error.user.import_email_length",
                max = USER_EMAIL_MAX_CHARS,
                len = len
            )
            .to_string());
        }
    }
    // 性别/状态：解析阶段只做了归一，看不懂的值必须在这里变成**该行的显式错误**
    //（旧实现把未知状态落成"启用"、未知性别落成"未知"，整批静默错值）。
    if let Some(raw) = row.invalid_sex_value.as_deref() {
        return Err(crate::tr!("error.user.import_sex_invalid", value = raw).to_string());
    }
    if let Some(raw) = row.invalid_status_value.as_deref() {
        return Err(crate::tr!("error.user.import_status_invalid", value = raw).to_string());
    }
    Ok(())
}

/// 简单邮箱格式校验（与 garde email 规则一致的宽松校验）
/// W9（NL2SQL v4 升格项）：LIKE 查询参数约束
///
/// - 截断到 50 字符：防"超长 LIKE 模式逐行回溯"的 CPU 消耗（无索引 LIKE 全表扫描，扫描行数不受分页限制）
/// - trim：去除首尾空白，避免"全空格"这类无意义模式
/// - 不做字符集黑名单：`like_escape` 已在 repository 层处理通配符转义，此处不重复
fn clamp_like_param(v: Option<String>) -> Option<String> {
    v.map(|s| s.trim().chars().take(50).collect())
}

/// `sys_user.nick_name` 的声明列宽（varchar(30)）。
///
/// 由 `tests::user_columns_width_match_constants` 与迁移 DDL 对账——
/// 改列宽必须同时改这里，否则导入校验会放行超宽值。
pub const USER_NICK_MAX_CHARS: usize = 30;

/// `sys_user.email` 的声明列宽（varchar(50)），同 `USER_NICK_MAX_CHARS`。
pub const USER_EMAIL_MAX_CHARS: usize = 50;

/// 用户分页查询 DTO
#[derive(Debug, Clone, Deserialize, ToSchema, IntoParams)]
#[serde(rename_all = "camelCase")]
pub struct UserQueryDto {
    #[serde(default = "default_page_num")]
    pub page_num: u64,
    #[serde(default = "default_page_size")]
    pub page_size: u64,
    /// 排序字段（前端表头 prop，camelCase/snake_case 均可；经列白名单映射后生效，
    /// 未命中白名单回退默认排序，绝不透传任意列）
    #[serde(default)]
    pub order_by_column: Option<String>,
    /// 排序方向 asc / ascending / desc / descending（缺省 desc）
    #[serde(default)]
    pub is_asc: Option<String>,
    pub dept_id: Option<i64>,
    pub user_name: Option<String>,
    pub phonenumber: Option<String>,
    pub status: Option<String>,
    /// 开始时间（兼容前端 addDateRange 嵌套格式 `params[beginTime]`）
    #[serde(alias = "params[beginTime]", default)]
    pub begin_time: Option<String>,
    /// 结束时间（兼容前端 addDateRange 嵌套格式 `params[endTime]`）
    #[serde(alias = "params[endTime]", default)]
    pub end_time: Option<String>,
    /// 游标（keyset 深分页）：上一页最后一条 user_id。存在时启用深分页（PK < last_id），
    /// 不存在时沿用 pageNum/pageSize 的 OFFSET 分页，向后兼容。
    pub last_id: Option<i64>,
    /// 显式「按租户筛选」（`[ui].tenant_filter` 决定前端是否给出入口）。
    ///
    /// 服务层把它与 `tenant_scope` **相与**（AND）⇒ 只能收窄、永不放宽：
    /// 租户操作者即便手工传他租户 id，结果集也只是空集，不存在越权读面。
    pub tenant_id: Option<i64>,
}

impl From<&UserQueryDto> for PageDomain {
    fn from(dto: &UserQueryDto) -> Self {
        // 动态排序透传：先 sanitize（格式白名单），列级白名单在 service 查询时解析
        let mut page = PageDomain {
            page_num: dto.page_num,
            page_size: dto.page_size,
            order_by_column: dto.order_by_column.clone(),
            is_asc: dto.is_asc.clone(),
        };
        page.sanitize_order_fields();
        page
    }
}

/// 用户视图对象（含角色 ID 列表 + 部门信息）
#[derive(Debug, Clone, serde::Serialize, TS, ToSchema)]
#[serde(rename_all = "camelCase")]
#[ts(export, rename_all = "camelCase")]
pub struct UserVo {
    #[serde(flatten)]
    #[ts(flatten)]
    pub user: SysUserModel,
    pub role_ids: Vec<i64>,
    /// 部门信息（对齐前端 prop="dept.deptName"）
    pub dept: Option<SysDeptModel>,
    /// v5-E4：是否已绑定第三方登录身份（sys_oauth_user 存在该 user_id 的绑定；
    /// 管理员识别账号来源，绑定明细见用户个人中心的"第三方绑定"页签）
    #[serde(default)]
    pub oauth_bound: bool,
    /// 多部门任职（最小侵入版）：兼职部门 ID 列表（sys_user_dept 全部行；
    /// 主部门 = dept_id 不在此列）
    #[serde(default)]
    pub dept_ids: Vec<i64>,
}

/// 用户授权角色视图对象（对齐前端 UserAuthRoleResult）
#[derive(Debug, Clone, serde::Serialize, TS)]
#[serde(rename_all = "camelCase")]
#[ts(export, rename_all = "camelCase")]
pub struct UserAuthRoleVo {
    pub user: SysUserModel,
    pub roles: Vec<SysRoleWithFlagVo>,
}

/// 授权角色行（SysRoleModel 平铺 + flag 已授权标记，对齐前端 SysRoleWithFlag）：
/// 前端 authRole 页依赖每行 flag 做「已授权角色预勾选」——此前 roles 裸返回
/// SysRoleModel（无 flag、user 亦无 roleIds）导致预勾选在真实 UI 中完全失效。
#[derive(Debug, Clone, serde::Serialize, TS, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
#[ts(export, rename_all = "camelCase")]
pub struct SysRoleWithFlagVo {
    #[serde(flatten)]
    #[ts(flatten)]
    pub role: SysRoleModel,
    /// 当前用户是否已持有该角色（sys_user_role 存在关联行）
    pub flag: bool,
}

/// 个人信息视图对象（对齐前端 GET /system/user/profile 响应）
///
/// - roleGroup: 用户所属角色名称列表，逗号拼接（如 "管理员,普通用户"）
/// - postGroup: 用户所属岗位名称列表，逗号拼接
/// - user: 用户信息
#[derive(Debug, Clone, serde::Serialize, TS)]
#[serde(rename_all = "camelCase")]
#[ts(export, rename_all = "camelCase")]
pub struct ProfileVo {
    pub role_group: String,
    pub post_group: String,
    pub user: SysUserModel,
}

/// 用户表单数据视图对象（对齐前端 UserFormDataResult）
///
/// 字段挂在响应根对象上（非 data 内）：
/// - data: 用户信息（新增时为 None）
/// - post_ids: 用户已绑定的岗位 ID 列表（新增时为空）
/// - role_ids: 用户已绑定的角色 ID 列表（新增时为空）
/// - roles: 全部可用角色列表（下拉选择用）
/// - posts: 全部可用岗位列表（下拉选择用）
#[derive(Debug, Clone, serde::Serialize, TS)]
#[serde(rename_all = "camelCase")]
#[ts(export, rename_all = "camelCase")]
pub struct UserFormVo {
    #[ts(optional)]
    pub data: Option<SysUserModel>,
    pub post_ids: Vec<i64>,
    pub role_ids: Vec<i64>,
    pub roles: Vec<SysRoleModel>,
    pub posts: Vec<SysPostModel>,
    /// 多部门任职：兼职部门 ID 列表（**仅 admin 来源**，编辑可改）
    pub dept_ids: Vec<i64>,
    /// v5-D12 Group：SCIM 组联动角色 id 集合（source like 'scim:%'）——前端
    /// 角色树上禁选并标记"来自组"，提交不包含（防止误转 admin 行）
    pub scim_role_ids: Vec<i64>,
    /// v5-D12 Group：SCIM 组同步兼职部门 id 集合（只读标记，提交不包含）
    pub scim_dept_ids: Vec<i64>,
}

// ==================== 辅助函数 ====================

// ==================== Service 实现 ====================

/// 允许排序的列白名单（数据库列名 snake_case；前端 prop 经 camel_to_snake 归一后匹配）。
///
/// 覆盖用户业务展示列；`password`（凭据哈希）、`login_ip`（审计）、`tenant_id`、
/// `scim_external_id` 等内部/敏感列一律不开放动态排序。
const SORTABLE_COLUMNS: &[(&str, UserColumn)] = &[
    ("user_id", UserColumn::UserId),
    ("dept_id", UserColumn::DeptId),
    ("user_name", UserColumn::UserName),
    ("nick_name", UserColumn::NickName),
    ("email", UserColumn::Email),
    ("phonenumber", UserColumn::Phonenumber),
    ("status", UserColumn::Status),
    ("create_time", UserColumn::CreateTime),
    ("login_date", UserColumn::LoginDate),
];

/// 权限缓存 key 前缀（单一事实源 = `common::constants::PERM_CACHE_PREFIX`）
use crate::common::constants::PERM_CACHE_PREFIX;

/// 用户模块 Service
///
/// 数据访问通过 Repository 层委托：
/// - user_repo: sys_user 表 CRUD
/// - user_role_repo: sys_user_role 关联表 CRUD
/// - user_post_repo: sys_user_post 关联表 CRUD
/// - dept_repo: sys_dept 表查询（部门树）
/// - post_repo: sys_post 表查询（岗位下拉）
/// - role_repo: sys_role 表查询（角色下拉）
/// - store: 共享态存储（SharedStore），用于权限缓存失效
/// - 事务通过 user_repo.base().db() 获取连接
#[derive(Clone)]
pub struct SysUserService {
    user_repo: SysUserRepository,
    user_role_repo: SysUserRoleRepository,
    user_post_repo: SysUserPostRepository,
    user_dept_repo: SysUserDeptRepository,
    dept_repo: SysDeptRepository,
    post_repo: SysPostRepository,
    role_repo: SysRoleRepository,
    role_dept_repo: SysRoleDeptRepository,
    /// 租户套餐/配额服务（多租户 §27.1 决策 10：账号配额校验）
    tenant_service: crate::service::SysTenantService,
    /// 登录日志仓库（个人改密的旧口令失败要进管理员可见的审计面，b624）
    logininfor_repo: SysLogininforRepository,
    /// 共享态存储（权限缓存失效）
    store: Arc<dyn SharedStore>,
}

impl SysUserService {
    pub fn new(db: DatabaseConnection, store: Arc<dyn SharedStore>) -> Self {
        Self {
            user_repo: SysUserRepository::new(db.clone()),
            user_role_repo: SysUserRoleRepository::new(db.clone()),
            user_post_repo: SysUserPostRepository::new(db.clone()),
            user_dept_repo: SysUserDeptRepository::new(db.clone()),
            dept_repo: SysDeptRepository::new(db.clone()),
            post_repo: SysPostRepository::new(db.clone()),
            role_repo: SysRoleRepository::new(db.clone()),
            tenant_service: crate::service::SysTenantService::new(db.clone(), store.clone()),
            role_dept_repo: SysRoleDeptRepository::new(db.clone()),
            logininfor_repo: SysLogininforRepository::new(db),
            store,
        }
    }

    /// 账号配额校验（事务内权威版本，§27.1 决策 10）：所有插入 `sys_user` 的写路径
    /// （新增用户 / OAuth 自动建号 / SCIM 预置）必须在自己事务内调用本方法。
    pub async fn ensure_account_quota_txn<C: sea_orm::ConnectionTrait>(
        &self,
        txn: &C,
        tenant_id: i64,
    ) -> Result<(), sea_orm::DbErr> {
        self.tenant_service
            .ensure_account_quota_txn(txn, tenant_id)
            .await
    }

    /// 获取数据库连接引用（用于事务）
    fn db(&self) -> &DatabaseConnection {
        self.user_repo.base().db()
    }

    // ==================== 权限缓存失效 ====================

    /// 失效指定用户的权限缓存（best-effort，失败仅记日志不阻断业务）
    pub async fn invalidate_perm_cache(&self, user_id: i64) {
        let key = format!("{}{}", PERM_CACHE_PREFIX, user_id);
        if let Err(e) = self.store.del(std::slice::from_ref(&key)).await {
            tracing::warn!("失效权限缓存 {} 失败: {}", key, e);
        }
    }

    /// 垂直越权校验：基于 operator 拥有的角色与目标角色集合的层级关系（P0-R81-005 / REGRESS-002）
    ///
    /// 规则：
    /// - 超管（user_id==1）豁免
    /// - 其他 operator：取 operator 角色中最小 role_sort（最高优先级）
    ///   取目标角色集合中最小 role_sort（最高优先级）
    ///   若 目标最小 role_sort < operator 最小 role_sort（即目标含更高优先级角色），拒绝 403
    ///
    /// 目标角色为空时不拒绝（删除关联等场景）。
    async fn check_vertical_auth_by_role_ids(
        &self,
        operator_user_id: i64,
        target_role_ids: &[i64],
    ) -> Result<(), ServiceError> {
        if operator_user_id == SUPER_ADMIN_USER_ID || target_role_ids.is_empty() {
            return Ok(());
        }
        let op_roles = self.role_repo.find_by_user_id(operator_user_id).await?;
        let op_min_sort = op_roles.iter().map(|r| r.role_sort).min();

        // 垂直越权 safe-fail（P1）：operator 自身无任何角色时，不允许分配/管理任何角色
        // （target 非空），防止无角色操作者越权提权。仅清空角色（target 为空）时允许。
        if op_min_sort.is_none() && !target_role_ids.is_empty() {
            return Err(ServiceError::new(
                403,
                crate::tr!("error.user.higher_role_forbidden"),
            ));
        }

        let target_roles = self.role_repo.find_by_ids(target_role_ids).await?;
        let target_min_sort = target_roles.iter().map(|r| r.role_sort).min();

        if let (Some(target_min), Some(op_min)) = (target_min_sort, op_min_sort)
            && target_min < op_min
        {
            return Err(ServiceError::new(
                403,
                crate::tr!("error.user.higher_role_forbidden"),
            ));
        }
        Ok(())
    }

    /// 垂直越权校验：基于目标用户当前绑定的角色（REGRESS-002）
    ///
    /// 用于 edit_user/delete_user/reset_user_pwd/update_user_status：
    /// 取目标用户当前绑定的角色集合，复用 check_vertical_auth_by_role_ids 逻辑。
    async fn check_vertical_auth_by_user_id(
        &self,
        operator_user_id: i64,
        target_user_id: i64,
    ) -> Result<(), ServiceError> {
        if operator_user_id == SUPER_ADMIN_USER_ID {
            return Ok(());
        }
        let target_roles = self.role_repo.find_by_user_id(target_user_id).await?;
        let target_role_ids: Vec<i64> = target_roles.iter().map(|r| r.role_id).collect();
        self.check_vertical_auth_by_role_ids(operator_user_id, &target_role_ids)
            .await
    }

    /// M1 字段级权限：operator 是否为「超管视角」（可看 PII 原值）。
    ///
    /// 查询 operator 的角色集合后交由纯函数 [`is_super_viewer`] 判定
    /// （user_id==1 或拥有平台超管角色 ⇒ 权限列表含 `*:*:*`）。
    /// 查询失败时 fail-closed（视为非超管，PII 掩码）。
    async fn viewer_is_super(&self, operator_user_id: i64) -> bool {
        match self.role_repo.find_by_user_id(operator_user_id).await {
            Ok(roles) => is_super_viewer(operator_user_id, &roles),
            Err(e) => {
                tracing::warn!(
                    operator_user_id,
                    "PII 掩码判定：查询 operator 角色失败，fail-closed 按非超管处理: {}",
                    e
                );
                false
            }
        }
    }

    /// 分页查询用户（仅未删除）
    ///
    /// 使用批量查询优化 N+1 问题：
    /// 1. 查询用户列表（1 次 DB）
    /// 2. 批量查询所有用户的角色关联（1 次 DB）
    /// 3. 批量查询所有部门信息（1 次 DB）
    /// 4. 在内存中组装 UserVo
    ///
    /// 数据权限（P0-R81-004）：当传入 operator_user_id 时，按 operator 角色的 data_scope 过滤：
    /// - data_scope=1（全部）：不过滤
    /// - data_scope=2（自定义）：filter by sys_role_dept 中角色绑定的 dept_ids
    /// - data_scope=3（本部门）：filter by operator.dept_id
    /// - data_scope=4（本部门及以下）：filter by operator.dept_id 及其所有后代部门
    /// - data_scope=5（仅本人）：filter by operator_user_id
    ///
    /// 取 operator 所有角色中 data_scope 值最小者（最宽松）生效。
    /// 超管（user_id==1）短路：直接返回全部。
    ///
    /// M2 字段级权限：`hidden_user_fields` 为裁剪判定单一入口
    /// （`SysRoleFieldPermService::hidden_fields`）的判定结果，作用于列表/展示面：
    /// - repository 层按集合做列裁剪（隐藏字段不参与 SELECT，数据在查询层即不外泄）；
    /// - VO 组装层「隐藏列优先」叠加 M1 掩码（隐藏字段直接 None，掩码只对未隐藏字段生效）。
    ///
    /// 关闭态（空集合）时两者均零行为变化。详情/编辑回显 `get_user_form_data` 同口径
    /// 接入同一隐藏集合（b348：GET /system/user/{id} 兼任详情查看与编辑回显两个面，
    /// 只裁列表会让 M2"隐藏连形态都不给"被详情页穿透；隐藏字段回 None 与
    /// edit_user 的"None = 不修改"语义天然兼容）。
    pub async fn get_user_page(
        &self,
        mut query: UserQueryDto,
        operator_user_id: Option<i64>,
        tenant_scope: Option<i64>,
        hidden_user_fields: &std::collections::HashSet<String>,
    ) -> Result<(Vec<UserVo>, u64), ServiceError> {
        // W9（现存 P1）：LIKE 查询参数约束 —— 截断超长输入，防"超长 LIKE 模式逐行回溯"的 CPU 消耗
        // （MAX_PAGE_SIZE 只限返回行数，不限扫描行数；like_escape 已防注入，此处补长度与字符整洁）
        query.user_name = clamp_like_param(query.user_name);
        query.phonenumber = clamp_like_param(query.phonenumber);
        let page = PageDomain::from(&query);
        let offset = page.offset();
        let limit = page.limit();
        // 动态排序：白名单命中才生效，未命中/缺省由 repository 回退默认排序
        let sort = page.order_by_column.as_deref().and_then(|prop| {
            sort::resolve_column::<crate::entity::sys_user::Entity>(prop, SORTABLE_COLUMNS)
                .map(|col| SortOrder::new(col, sort::parse_direction(page.is_asc.as_deref())))
        });

        let __time_range = crate::common::datetime::parse_query_range(
            query.begin_time.as_deref(),
            query.end_time.as_deref(),
        )?;
        let begin = __time_range.begin;
        let end = __time_range.end;

        // 数据权限过滤参数（C10：抽取到 resolve_data_scope，保持行为一致）
        let (scope_dept_ids, scope_user_id, custom_conds) =
            self.resolve_data_scope(operator_user_id).await?;

        // DP-01 数据权限规则引擎接入（示范点：sys_user 列表——规则挂角色，opt-in）：
        // 超管短路（与 data_scope 同口径）；无适用规则返回 None 不注入（零行为变化）。
        // 与 data_scope（部门维度）为 AND 叠加：规则决定"行值满足什么业务条件"。
        let mut rule_cond: Option<sea_orm::Condition> = None;
        if let Some(op_uid) = operator_user_id.filter(|id| *id != SUPER_ADMIN_USER_ID) {
            let op_roles = self.role_repo.find_by_user_id(op_uid).await?;
            let rule_role_ids: Vec<i64> = op_roles.iter().map(|r| r.role_id).collect();
            let op_user = self.user_repo.base().find_by_id(op_uid).await?;
            let dept_id = op_user.as_ref().and_then(|u| u.dept_id);
            let dept_children = if let Some(d) = dept_id {
                // b144 A3：读失败一律上抛，不再折成"空子树"。空子树在
                // `data_rule_service::build_conditions` 里会让**整条部门维度规则被跳过**
                // （`current_dept_children.is_empty() ⇒ continue`）——跳过规则 = 不追加
                // 收窄条件 = 可见面**变宽**。一次 DB 抖动于是把"只能看本部门及以下"
                // 变成"能看全表"，且没有任何提示（方向与保护相反）。
                self.dept_repo.find_descendant_ids(d).await?
            } else {
                vec![]
            };
            let rule_ctx = crate::service::data_rule_service::DataRuleContext {
                tenant_id: tenant_scope.unwrap_or(0),
                user_id: op_uid,
                dept_id,
                dept_children,
            };
            let rule_service = crate::service::data_rule_service::DataRuleService::new(
                std::sync::Arc::new(self.db().clone()),
            );
            rule_cond = rule_service
                .build_conditions(&rule_ctx, "sys_user", &rule_role_ids)
                .await?;
        }

        let scope_dept_ref = scope_dept_ids.as_deref();
        let custom_ref = custom_conds.as_deref();
        // M2 字段级权限：hidden 集合 → repository 列裁剪枚举（封闭白名单映射）
        let omit_columns = hidden_field_set_to_omit_columns(hidden_user_fields);
        let (rows, total) = self
            .user_repo
            .find_page_with_data_scope(
                offset,
                limit,
                query.user_name.as_deref(),
                query.phonenumber.as_deref(),
                query.status.as_deref(),
                query.dept_id,
                scope_dept_ref,
                scope_user_id,
                custom_ref,
                begin,
                end,
                query.last_id,
                tenant_scope,
                query.tenant_id,
                sort,
                &omit_columns,
                rule_cond,
            )
            .await?;

        // 2. 收集所有 user_id，批量查询角色关联（1 次 DB 查询）
        let user_ids: Vec<i64> = rows.iter().map(|u| u.user_id).collect();
        let role_ids_map = self
            .user_role_repo
            .find_role_ids_by_user_ids(&user_ids)
            .await?;

        // 3. 收集所有 dept_id，批量查询部门信息（1 次 DB 查询）
        let dept_ids: Vec<i64> = rows
            .iter()
            .filter_map(|u| u.dept_id)
            .collect::<std::collections::HashSet<_>>()
            .into_iter()
            .collect();
        let depts = self.dept_repo.find_by_ids(dept_ids).await?;
        let dept_map: std::collections::HashMap<i64, SysDeptModel> =
            depts.into_iter().map(|d| (d.dept_id, d)).collect();

        // 3.5 v5-E4：批量查询第三方登录绑定集合（1 次 DB 查询；账号来源标识）
        let oauth_bound_set = self.oauth_bound_user_ids(&user_ids).await;

        // 3.6 多部门任职：批量查询兼职部门映射（1 次 DB 查询）
        let dept_ids_map = self
            .user_dept_repo
            .find_dept_ids_by_user_ids(&user_ids)
            .await?;

        // M1 字段级权限：每次请求计算一次超管视角（避免逐行重复查角色），
        // None = 无操作者上下文，fail-closed 按非超管处理（掩码）
        let op_is_super = match operator_user_id {
            Some(op) => self.viewer_is_super(op).await,
            None => false,
        };

        // 4. 在内存中组装 UserVo
        let mut vos = Vec::with_capacity(rows.len());
        for user in rows {
            let role_ids = role_ids_map.get(&user.user_id).cloned().unwrap_or_default();
            let dept = user.dept_id.and_then(|did| dept_map.get(&did).cloned());
            let oauth_bound = oauth_bound_set.contains(&user.user_id);
            let dept_ids = dept_ids_map.get(&user.user_id).cloned().unwrap_or_default();
            // M2 隐藏列优先 + M1 三口径掩码叠加：本人查自己 / 超管 → 原值；
            // 隐藏字段直接 None（优先级高于掩码）；未隐藏字段非本人非超管 → 掩码
            let mut user = user;
            let should_mask = should_mask_pii(operator_user_id, user.user_id, op_is_super);
            apply_field_perm_and_mask(&mut user, hidden_user_fields, should_mask);
            vos.push(UserVo {
                user,
                role_ids,
                dept,
                oauth_bound,
                dept_ids,
            });
        }
        Ok((vos, total))
    }

    /// v5-E4：查询一批 user_id 中已绑定第三方登录身份（sys_oauth_user 存在记录）的集合。
    /// 查询失败时返回空集合并记 warn（标记降级为未绑定，不阻断列表主流程）。
    async fn oauth_bound_user_ids(&self, user_ids: &[i64]) -> std::collections::HashSet<i64> {
        if user_ids.is_empty() {
            return std::collections::HashSet::new();
        }
        let id_list = user_ids
            .iter()
            .map(|id| id.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let sql =
            format!("SELECT DISTINCT user_id FROM sys_oauth_user WHERE user_id IN ({id_list})");
        let backend = self.db().get_database_backend();
        match self
            .db()
            .query_all_raw(Statement::from_string(backend, sql))
            .await
        {
            // 逐行走 `common::raw_cell` 的解码通道：解不出来的那一行会少标记一个用户
            // （界面上显示"未绑定"，是**少报**方向、不越权），但必须留下可归因的痕迹——
            // 此前 `.ok()` + `filter_map` 让"第三方绑定整片消失"读起来像"这些人本来就没绑"。
            Ok(rows) => {
                let mut bound = std::collections::HashSet::with_capacity(rows.len());
                for r in &rows {
                    if let Some(id) = crate::common::raw_cell::cell_json(r, "user_id").as_i64() {
                        bound.insert(id);
                    }
                }
                bound
            }
            Err(e) => {
                tracing::warn!("查询第三方绑定集合失败（标记降级为未绑定）: {}", e);
                std::collections::HashSet::new()
            }
        }
    }

    /// 解析数据权限过滤参数（C10：从 get_user_page / export_users 抽出的公共方法）
    ///
    /// 返回 `(scope_dept_ids, scope_user_id, custom_conds)`：
    /// - `scope_dept_ids`：按部门过滤的部门 ID 集合（None = 不过滤）
    /// - `scope_user_id`：仅本人过滤（Some(uid)；None = 不过滤）
    /// - `custom_conds`：data_scope=2（自定义）角色带来的 `custom_sql` 白名单条件
    ///   （None = 无；此项与 dept_ids 是「与」关系：自定义模式仍先按部门限定，再叠加字段过滤）
    ///
    /// 规则与两个调用方完全一致：
    /// - 超管（user_id==1）短路，直接返回 (None, None, None)（全部数据）
    /// - 取 operator 所有角色中 data_scope 值最小者（最宽松）生效
    /// - 无角色 / data_scope 缺失 / 未知值：安全失败，限定为本人
    async fn resolve_data_scope(
        &self,
        op_uid: Option<i64>,
    ) -> Result<(Option<Vec<i64>>, Option<i64>, Option<Vec<CustomCondition>>), ServiceError> {
        let mut scope_dept_ids: Option<Vec<i64>> = None;
        let mut scope_user_id: Option<i64> = None;
        let mut custom_conds: Option<Vec<CustomCondition>> = None;

        if let Some(op_uid) = op_uid {
            // 超管短路
            if op_uid != SUPER_ADMIN_USER_ID {
                // 查询 operator 的角色，取最小 data_scope（最宽松）
                let op_roles = self.role_repo.find_by_user_id(op_uid).await?;
                let min_scope = crate::common::data_scope::min_data_scope(&op_roles);

                if let Some(scope) = min_scope {
                    match scope {
                        1 => {
                            // 全部数据：不追加过滤
                        }
                        2 => {
                            // 自定义：聚合 operator 所有角色的 sys_role_dept 部门
                            let role_ids: Vec<i64> = op_roles
                                .iter()
                                .filter(|r| r.data_scope.as_deref() == Some("2"))
                                .map(|r| r.role_id)
                                .collect();
                            let rids = self.role_dept_repo.find_by_role_ids(&role_ids).await?;
                            scope_dept_ids = Some(rids.into_iter().map(|rd| rd.dept_id).collect());
                            // 自定义模式下额外附加 custom_sql 白名单条件；
                            // 解析失败 → 拒绝本次请求（fail-closed，5-1 修复）
                            custom_conds = custom_scope::derive_user_custom_conditions(&op_roles)
                                .map_err(|e| {
                                ServiceError::bad_request(&pick_owned(
                                    format!("custom_sql 解析失败，已拒绝本次请求: {}", e),
                                    format!("Failed to parse custom_sql; request rejected: {}", e),
                                ))
                            })?;
                        }
                        3 => {
                            // 本部门：filter by operator.dept_id
                            let op_user = self.user_repo.base().find_by_id(op_uid).await?;
                            if let Some(u) = op_user {
                                if let Some(did) = u.dept_id {
                                    scope_dept_ids = Some(vec![did]);
                                } else {
                                    // 无部门 → 不可见任何用户
                                    scope_dept_ids = Some(vec![]);
                                }
                            } else {
                                scope_dept_ids = Some(vec![]);
                            }
                        }
                        4 => {
                            // 本部门及以下：operator.dept_id + 所有后代部门
                            let op_user = self.user_repo.base().find_by_id(op_uid).await?;
                            let op_dept_id = op_user.and_then(|u| u.dept_id).unwrap_or(0);
                            let descendant_ids =
                                self.dept_repo.find_descendant_ids(op_dept_id).await?;
                            scope_dept_ids = Some(descendant_ids);
                        }
                        5 => {
                            // 仅本人
                            scope_user_id = Some(op_uid);
                        }
                        _ => {
                            // 未知 data_scope 值，安全失败：限定为本人
                            scope_user_id = Some(op_uid);
                        }
                    }
                } else {
                    // operator 无角色或 data_scope 缺失：安全失败，仅本人
                    scope_user_id = Some(op_uid);
                }
            }
        }

        Ok((scope_dept_ids, scope_user_id, custom_conds))
    }

    /// 导出用户列表（受 EXPORT_MAX_ROWS 限制，绕过 PageDomain 的 100 行截断）
    ///
    /// 与 `get_user_page` 的差异：使用 EXPORT_MAX_ROWS 作为 limit，
    /// 而非 PageDomain.limit()（受 MAX_PAGE_SIZE=100 限制），避免静默截断导出数据。
    ///
    /// M2 字段级权限：导出与列表**同口径**裁剪（`hidden_user_fields` 来自同一判定入口）。
    /// 导出是比列表更宽的数据出口，绝不能比列表宽松（否则形成"列表隐藏、导出可见"的绕行口子）。
    pub async fn export_users(
        &self,
        mut query: UserQueryDto,
        operator_user_id: Option<i64>,
        tenant_scope: Option<i64>,
        hidden_user_fields: &std::collections::HashSet<String>,
    ) -> Result<Vec<UserVo>, ServiceError> {
        // W9：同 get_user_page，导出入口同样约束 LIKE 参数（导出扫描行数更大，更需防护）
        query.user_name = clamp_like_param(query.user_name);
        query.phonenumber = clamp_like_param(query.phonenumber);
        let offset = 0u64;
        let limit = crate::common::page::EXPORT_MAX_ROWS;
        // 导出与页面列表同序：动态排序白名单解析口径一致
        let page = PageDomain::from(&query);
        let sort = page.order_by_column.as_deref().and_then(|prop| {
            sort::resolve_column::<crate::entity::sys_user::Entity>(prop, SORTABLE_COLUMNS)
                .map(|col| SortOrder::new(col, sort::parse_direction(page.is_asc.as_deref())))
        });

        let __time_range = crate::common::datetime::parse_query_range(
            query.begin_time.as_deref(),
            query.end_time.as_deref(),
        )?;
        let begin = __time_range.begin;
        let end = __time_range.end;

        // P0-1 修复：导出接口需应用与 list 相同的数据权限过滤，防止越权导出
        //（C10：抽取到 resolve_data_scope，保持行为一致）
        let (scope_dept_ids, scope_user_id, custom_conds) =
            self.resolve_data_scope(operator_user_id).await?;

        // DP-01 规则引擎接入（导出与列表同口径——P0-1 防"列表隐藏、导出可见"绕行）
        let mut rule_cond: Option<sea_orm::Condition> = None;
        if let Some(op_uid) = operator_user_id.filter(|id| *id != SUPER_ADMIN_USER_ID) {
            let op_roles = self.role_repo.find_by_user_id(op_uid).await?;
            let rule_role_ids: Vec<i64> = op_roles.iter().map(|r| r.role_id).collect();
            let op_user = self.user_repo.base().find_by_id(op_uid).await?;
            let dept_id = op_user.as_ref().and_then(|u| u.dept_id);
            let dept_children = if let Some(d) = dept_id {
                // b144 A3：读失败一律上抛，不再折成"空子树"。空子树在
                // `data_rule_service::build_conditions` 里会让**整条部门维度规则被跳过**
                // （`current_dept_children.is_empty() ⇒ continue`）——跳过规则 = 不追加
                // 收窄条件 = 可见面**变宽**。一次 DB 抖动于是把"只能看本部门及以下"
                // 变成"能看全表"，且没有任何提示（方向与保护相反）。
                self.dept_repo.find_descendant_ids(d).await?
            } else {
                vec![]
            };
            let rule_ctx = crate::service::data_rule_service::DataRuleContext {
                tenant_id: tenant_scope.unwrap_or(0),
                user_id: op_uid,
                dept_id,
                dept_children,
            };
            let rule_service = crate::service::data_rule_service::DataRuleService::new(
                std::sync::Arc::new(self.db().clone()),
            );
            rule_cond = rule_service
                .build_conditions(&rule_ctx, "sys_user", &rule_role_ids)
                .await?;
        }

        // 1. 通过 Repository 多条件查询用户列表（受 EXPORT_MAX_ROWS 限制 + 数据权限过滤）
        let omit_columns = hidden_field_set_to_omit_columns(hidden_user_fields);
        let (rows, _) = self
            .user_repo
            .find_page_with_data_scope(
                offset,
                limit,
                query.user_name.as_deref(),
                query.phonenumber.as_deref(),
                query.status.as_deref(),
                query.dept_id,
                scope_dept_ids.as_deref(),
                scope_user_id,
                custom_conds.as_deref(),
                begin,
                end,
                None, // 导出固定走 OFFSET 全量路径，不走 keyset
                tenant_scope,
                query.tenant_id,
                sort,
                &omit_columns,
                rule_cond,
            )
            .await?;

        // 2. 批量查询角色关联 + 部门信息（与 get_user_page 同款优化）
        //
        // b283：导出上限是 `EXPORT_MAX_ROWS`（50_000），行集的 id 直接进 `IN (...)` 会超过
        // SQLite 的绑定参数上限（32766）⇒ 大导出整页 500。三处批量读统一按
        // `batch_ids::IN_CHUNK` 分片后合并。
        let user_ids: Vec<i64> = rows.iter().map(|u| u.user_id).collect();
        let mut role_ids_map: std::collections::HashMap<i64, Vec<i64>> =
            std::collections::HashMap::new();
        for chunk in user_ids.chunks(crate::common::batch_ids::IN_CHUNK) {
            role_ids_map.extend(self.user_role_repo.find_role_ids_by_user_ids(chunk).await?);
        }

        let dept_ids: Vec<i64> = rows
            .iter()
            .filter_map(|u| u.dept_id)
            .collect::<std::collections::HashSet<_>>()
            .into_iter()
            .collect();
        let depts = self.dept_repo.find_by_ids(dept_ids).await?;
        let dept_map: std::collections::HashMap<i64, SysDeptModel> =
            depts.into_iter().map(|d| (d.dept_id, d)).collect();

        // 3. 组装 UserVo（v5-E4：绑定标记随导出/列表一致）
        let mut oauth_bound_set: std::collections::HashSet<i64> = std::collections::HashSet::new();
        for chunk in user_ids.chunks(crate::common::batch_ids::IN_CHUNK) {
            oauth_bound_set.extend(self.oauth_bound_user_ids(chunk).await);
        }
        // 多部门任职：批量查询兼职部门映射
        let mut dept_ids_map: std::collections::HashMap<i64, Vec<i64>> =
            std::collections::HashMap::new();
        for chunk in user_ids.chunks(crate::common::batch_ids::IN_CHUNK) {
            dept_ids_map.extend(self.user_dept_repo.find_dept_ids_by_user_ids(chunk).await?);
        }
        // M1 字段级权限：导出与列表同口径（超管/本人 → 原值，其它 → 掩码）
        let op_is_super = match operator_user_id {
            Some(op) => self.viewer_is_super(op).await,
            None => false,
        };
        let mut vos = Vec::with_capacity(rows.len());
        for user in rows {
            let role_ids = role_ids_map.get(&user.user_id).cloned().unwrap_or_default();
            let dept = user.dept_id.and_then(|did| dept_map.get(&did).cloned());
            let oauth_bound = oauth_bound_set.contains(&user.user_id);
            let dept_ids = dept_ids_map.get(&user.user_id).cloned().unwrap_or_default();
            // M2 隐藏列优先 + M1 三口径掩码叠加（与列表同口径）
            let mut user = user;
            let should_mask = should_mask_pii(operator_user_id, user.user_id, op_is_super);
            apply_field_perm_and_mask(&mut user, hidden_user_fields, should_mask);
            vos.push(UserVo {
                user,
                role_ids,
                dept,
                oauth_bound,
                dept_ids,
            });
        }
        Ok(vos)
    }

    /// 查询用户详情（含 role_ids）
    pub async fn get_user_by_id(&self, user_id: i64) -> Result<UserVo, ServiceError> {
        let user = self
            .user_repo
            .base()
            .find_by_id(user_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.user.not_found")))?;

        if user.del_flag.as_deref() == Some("2") {
            return Err(ServiceError::not_found(&crate::tr!("error.user.not_found")));
        }

        let role_ids = self.get_role_ids_by_user_id(user_id).await?;
        // 查询部门信息
        let dept = if let Some(dept_id) = user.dept_id {
            self.dept_repo
                .base()
                .find_by_id(dept_id)
                .await
                .map_err(|e| {
                    tracing::warn!("查询用户部门信息失败（不阻断主流程）: {}", e);
                    e
                })
                .ok()
                .flatten()
        } else {
            None
        };
        let oauth_bound_set = self
            .oauth_bound_user_ids(std::slice::from_ref(&user_id))
            .await;
        // 多部门任职：兼职部门列表
        let dept_ids = self
            .user_dept_repo
            .find_by_user_id(user_id)
            .await?
            .into_iter()
            .map(|ud| ud.dept_id)
            .collect();
        Ok(UserVo {
            user,
            role_ids,
            dept,
            oauth_bound: oauth_bound_set.contains(&user_id),
            dept_ids,
        })
    }

    /// 查询个人信息（对齐前端 GET /system/user/profile）
    ///
    /// 返回用户信息 + roleGroup（角色名称逗号拼接）+ postGroup（岗位名称逗号拼接）
    pub async fn get_profile(&self, user_id: i64) -> Result<ProfileVo, ServiceError> {
        let user = self
            .user_repo
            .base()
            .find_by_id(user_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.user.not_found")))?;
        if user.del_flag.as_deref() == Some("2") {
            return Err(ServiceError::not_found(&crate::tr!("error.user.not_found")));
        }

        // 查询用户角色列表（通过 Repository），拼接 roleGroup
        let roles = self.role_repo.find_by_user_id(user_id).await?;
        let role_group = roles
            .iter()
            .map(|r| r.role_name.clone())
            .collect::<Vec<_>>()
            .join(",");

        // 查询用户岗位 ID 列表，再查岗位详情，拼接 postGroup
        let post_ids = self.get_post_ids_by_user_id(user_id).await?;
        let posts = self.post_repo.find_by_ids(post_ids).await?;
        let post_group = posts
            .iter()
            .map(|p| p.post_name.clone())
            .collect::<Vec<_>>()
            .join(",");

        Ok(ProfileVo {
            role_group,
            post_group,
            user,
        })
    }

    /// b347：邮箱占用统一校验（写侧与 OAuth 受害读侧共用同一谓词 `find_by_email`）。
    ///
    /// `sys_user.email` 无唯一索引，占用判定只能靠这条**全局、含软删行**的谓词；
    /// OAuth 自动建号（`sys_oauth_service::auto_create_and_bind`）以同一谓词判
    /// `email_conflict`。任何写侧绕过它写 email，都会把"该邮箱从此无法 OAuth 自动建号"
    /// 的状态留给用户且**不可自修复**（自助资料页即可触达：把 email 改成他人或第三方
    /// 账号的邮箱，此后携带该邮箱的第三方身份登录永远 400）。
    /// `except_user_id`：编辑/自助修改自身时放行（占用者就是自己不算冲突）。
    pub async fn ensure_email_available(
        &self,
        email: Option<&str>,
        except_user_id: Option<i64>,
    ) -> Result<(), ServiceError> {
        let Some(email) = email.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(());
        };
        if let Some(owner) = self.user_repo.find_by_email(email).await?
            && Some(owner.user_id) != except_user_id
        {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.user.email_occupied"
            )));
        }
        Ok(())
    }

    /// 修改个人信息（对齐前端 PUT /system/user/profile）
    ///
    /// 仅更新提供的字段（nick_name / email / phonenumber / sex），
    /// 不允许通过此接口修改密码、角色、部门等敏感字段。
    pub async fn update_profile(
        &self,
        user_id: i64,
        dto: ProfileUpdateDto,
    ) -> Result<(), ServiceError> {
        crate::common::i18n::validate(&dto)?;

        // G18 + b430：手机号写入边界归一化（三态语义同 `edit_user`）。
        let phone_update =
            normalize_phone_update(dto.phonenumber.as_deref(), dto.country_code.as_deref())?;

        // R6-VAL-16：性别归一化 + 枚举校验（空串/空白 ⇒ 视为未提供，不修改）
        let normalized_sex = normalize_sex(dto.sex.clone())?;

        let existing = self
            .user_repo
            .base()
            .find_by_id(user_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.user.not_found")))?;
        if existing.del_flag.as_deref() == Some("2") {
            return Err(ServiceError::not_found(&crate::tr!("error.user.not_found")));
        }

        // b347：email 写前占用校验（见 ensure_email_available 文档；此前无条件 Set，
        // 自助资料页即可把邮箱改成他人/第三方账号的邮箱并永久阻断其 OAuth 自动建号）。
        self.ensure_email_available(dto.email.as_deref(), Some(user_id))
            .await?;

        // L-5：若所有提交值与现有值完全相同，跳过无意义的 UPDATE（减少 DB 写入与 binlog 噪声）
        //      None 字段视为"不修改"，不参与比较；仅当所有提交字段都等于现值时短路返回。
        let nick_same = dto
            .nick_name
            .as_deref()
            .is_none_or(|v| existing.nick_name == v);
        let email_same = dto
            .email
            .as_deref()
            .is_none_or(|v| existing.email.as_deref() == Some(v));
        // b430：短路比对必须看**归一化后的目标值**——拿原始入参比会把
        // `+8613800138000` 与库里的 `13800138000` 判成"有变化"（每次保存都写一次无用 UPDATE），
        // 反过来清空（目标 NULL）在旧比对里恒为"有变化"，也无法识别"本来就是空"。
        let (phone_target, region_target): (Option<Option<String>>, Option<Option<String>>) =
            match &phone_update {
                PhoneUpdate::Absent => (None, None),
                PhoneUpdate::Clear => (Some(None), Some(None)),
                PhoneUpdate::Set { national, region } => {
                    (Some(Some(national.clone())), Some(Some(region.clone())))
                }
            };
        let phone_same = phone_target
            .as_ref()
            .is_none_or(|v| existing.phonenumber.as_deref() == v.as_deref());
        let country_same = region_target
            .as_ref()
            .is_none_or(|v| existing.country_code.as_deref() == v.as_deref());
        let sex_same = normalized_sex
            .as_deref()
            .is_none_or(|v| existing.sex.as_deref() == Some(v));
        if nick_same && email_same && phone_same && country_same && sex_same {
            return Ok(());
        }

        let existing_update_time = existing.update_time;
        let now = crate::common::datetime::now_naive();
        // b579：显式列 + update_time 快照 CAS；并发编辑/删除先提交时落败，绝不静默覆盖
        // 对方刚写入的字段；只在存活行上落笔，避免改写并发软删行。
        let user_am = SysUserActiveModel {
            nick_name: dto
                .nick_name
                .as_ref()
                .map(|nick| Set(nick.clone()))
                .unwrap_or(NotSet),
            email: dto
                .email
                .as_ref()
                .map(|email| Set(Some(email.clone())))
                .unwrap_or(NotSet),
            phonenumber: phone_target
                .as_ref()
                .map(|value| Set(value.clone()))
                .unwrap_or(NotSet),
            country_code: region_target
                .as_ref()
                .map(|value| Set(value.clone()))
                .unwrap_or(NotSet),
            sex: normalized_sex.map(|sex| Set(Some(sex))).unwrap_or(NotSet),
            update_by: Set(Some(user_id.to_string())),
            update_time: Set(Some(now)),
            ..Default::default()
        };
        let changed =
            update_user_if_snapshot_unchanged(self.db(), user_id, existing_update_time, user_am)
                .await?;
        if changed != 1 {
            return Err(user_write_miss_error(self.db(), user_id, false).await?);
        }

        Ok(())
    }

    /// 查询用户表单数据（对齐前端 UserFormDataResult）
    ///
    /// 返回用户信息 + 用户已绑定角色/岗位 ID + 全部角色/岗位列表（下拉选择用）。
    /// 用于新增/编辑用户表单回显。
    /// 用户表单数据（新增/编辑共用）
    ///
    /// P0-6：`operator_user_id` 传入且目标用户存在时，校验目标用户是否在操作人数据范围内，
    /// 不在则返回 404（防止低权限管理员越权读取他人 PII；此前与 list 的数据范围不一致）。
    /// 多租户：`tenant_scope` 透传至角色/岗位下拉查询，避免跨租户枚举。
    ///
    /// b348：`hidden_user_fields`（M2 隐藏集合，与 list/export 同一判定入口）接入详情面。
    /// 立案：GET /system/user/{id} 同时服务**详情查看**与编辑回显，此前只做 M1 掩码
    /// ——列表里被 M2 隐藏的手机号，点开详情仍返回 `138****5678`（掩码形态，前 3 后 4
    /// 泄漏），违反 M2 自己写明的"隐藏连形态都不给"。原登记口径"编辑回显不裁剪"与此
    /// 冲突，按契约更强的一侧收敛：隐藏字段在详情/回显直接 None——**编辑流不受影响**
    /// （edit_user 的 None 字段语义就是"不修改"，且掩码值本就经 `is_masked` 剥离）。
    pub async fn get_user_form_data(
        &self,
        user_id: Option<i64>,
        operator_user_id: Option<i64>,
        tenant_scope: Option<i64>,
        hidden_user_fields: &std::collections::HashSet<String>,
    ) -> Result<UserFormVo, ServiceError> {
        // 查询全部可用角色（通过 Repository，按租户过滤）
        let all_roles: Vec<SysRoleModel> = self.role_repo.find_active_all(tenant_scope).await?;
        // 查询全部可用岗位（通过 Repository，按租户过滤）
        let all_posts: Vec<SysPostModel> = self.post_repo.find_active_all(tenant_scope).await?;

        // 若 user_id 为 None（新增场景），返回空 role_ids/post_ids/dept_ids 和 None 的 data
        // M1 字段级权限：每次请求计算一次超管视角；None = 无操作者上下文，
        // fail-closed 按非超管处理（掩码）
        let op_is_super = match operator_user_id {
            Some(op) => self.viewer_is_super(op).await,
            None => false,
        };
        let (user, role_ids, post_ids, dept_ids, scim_role_ids, scim_dept_ids) = match user_id {
            None => (None, vec![], vec![], vec![], vec![], vec![]),
            Some(uid) => {
                let user_model = self
                    .user_repo
                    .base()
                    .find_by_id(uid)
                    .await?
                    .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.user.not_found")))?;
                if user_model.del_flag.as_deref() == Some("2") {
                    return Err(ServiceError::not_found(&crate::tr!("error.user.not_found")));
                }
                // b328：**租户边界**（此前只有数据范围、没有租户谓词）。
                // `resolve_data_scope` 回答的是"这个人我管不管得到"，它的"全部数据"分支
                // 对**任何** uid 都放行；跨租户目标因此能读到（掩码后的）昵称/手机号
                // 与真实 role_ids/post_ids/dept_id——同租户管理员据此可枚举他租用户归属。
                // `edit_user`（2210）与 `delete_user` 都已有这条判据，读侧是唯一漏网点。
                // 平台操作者（tenant_scope=None）走 `unwrap_or(0)`，tenant_allowed(0, x) 恒真。
                if !crate::common::tenant::tenant_allowed(
                    tenant_scope.unwrap_or(0),
                    user_model.tenant_id,
                ) {
                    // 与"不存在"同形：不给出"这个 id 属于别的租户"这一信息
                    return Err(ServiceError::not_found(&crate::tr!("error.user.not_found")));
                }
                // P0-6 数据范围校验（超管短路由 resolve_data_scope 处理）
                if let Some(op_uid) = operator_user_id {
                    let (scope_dept_ids, scope_user_id, _custom) =
                        self.resolve_data_scope(Some(op_uid)).await?;
                    let visible = match (scope_dept_ids, scope_user_id) {
                        (None, None) => true,                           // 全部数据
                        (Some(_), Some(scope_uid)) => uid == scope_uid, // 仅本人
                        (Some(dept_ids), None) => match user_model.dept_id {
                            Some(did) => dept_ids.contains(&did),
                            None => false,
                        },
                        (None, Some(scope_uid)) => uid == scope_uid, // 仅本人
                    };
                    if !visible {
                        return Err(ServiceError::not_found(&crate::tr!("error.user.not_found")));
                    }
                }
                // M2 隐藏列优先 + M1 三口径掩码叠加（b348：详情面与列表同口径——
                // 隐藏字段直接 None，掩码只对未隐藏字段生效）
                let mut user_model = user_model;
                let should_mask = should_mask_pii(operator_user_id, uid, op_is_super);
                apply_field_perm_and_mask(&mut user_model, hidden_user_fields, should_mask);
                let rids = self.get_role_ids_by_user_id(uid).await?;
                let pids = self.get_post_ids_by_user_id(uid).await?;
                // 编辑回显语义：dept_ids 仅 admin 来源（可改）；scim 来源单独只读标记
                let dids = self
                    .user_dept_repo
                    .find_dept_ids_by_user_and_source(uid, "admin")
                    .await?;
                let scim_dids = self
                    .user_dept_repo
                    .find_dept_ids_by_user_and_source(uid, "scim:")
                    .await;
                // scim 来源前缀查询（scim:{gid}）：用 like 兜底（source='scim:' 精确
                // 匹配不命中），走 repo find_by_user_id 后内存过滤更简单
                let scim_dids = match scim_dids {
                    Ok(v) if !v.is_empty() => v,
                    _ => self
                        .user_dept_repo
                        .find_by_user_id(uid)
                        .await?
                        .into_iter()
                        .filter(|ud| ud.source.starts_with("scim:"))
                        .map(|ud| ud.dept_id)
                        .collect(),
                };
                let scim_rids = self
                    .user_role_repo
                    .find_by_user_id(uid)
                    .await?
                    .into_iter()
                    .filter(|ur| ur.source.starts_with("scim:"))
                    .map(|ur| ur.role_id)
                    .collect();
                (Some(user_model), rids, pids, dids, scim_rids, scim_dids)
            }
        };

        Ok(UserFormVo {
            data: user,
            post_ids,
            role_ids,
            roles: all_roles,
            posts: all_posts,
            dept_ids,
            scim_role_ids,
            scim_dept_ids,
        })
    }

    /// 用户的归属租户：有主部门 ⇒ 该部门所属租户；无主部门 ⇒ `fallback_tid`
    /// （多租户 Phase 2：租户归属单一来源 = `sys_dept.tenant_id`）。
    ///
    /// **为什么不能写死 0**（b225）：`fallback_tid = 0` 意味着"无部门 = 平台用户"，
    /// 于是租户管理员创建/导入**不选主部门**的用户时，算出的归属是平台租户，紧接着的
    /// `tenant_allowed(租户, 0)` 判越权 ⇒ 整个请求 403（导入则是每行报"无权限"）。
    /// 主部门本来就不是必填项，这条链路对租户管理员等于永久不可用。
    ///
    /// 口径统一为"谁建的归谁"：新增/导入传**操作者租户**；编辑传**用户当前租户**
    /// （清空主部门不得把用户搬去平台）。
    pub async fn resolve_user_tenant(
        &self,
        dept_id: Option<i64>,
        fallback_tid: i64,
    ) -> Result<i64, ServiceError> {
        let Some(dept_id) = dept_id else {
            return Ok(fallback_tid);
        };
        // b284：必须过滤软删（复用 `find_by_ids` 的 del_flag 判据，不另写一份）。
        // 旧实现走 `base().find_by_id`，已删部门的 tenant_id 仍合法 ⇒ 放行，
        // 结果是用户的 dept_id 指向一行读侧查不到的部门（详情 dept 为空、
        // 按部门子树的数据权限也查不到该用户）。
        let dept = self
            .dept_repo
            .find_by_ids(vec![dept_id])
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| {
                ServiceError::bad_request(&crate::tr!(
                    "error.common.dept_missing_or_deleted",
                    count = 1,
                    ids = dept_id.to_string()
                ))
            })?;
        Ok(dept.tenant_id)
    }

    /// 批量 user_id → tenant_id（在线会话旧 JSON 缺 `tenant_id` 时的兜底回填，
    /// §27.13.2 分层视图与租户踢线共用同一口径）
    pub async fn tenant_ids_by_user_ids(
        &self,
        user_ids: &[i64],
    ) -> Result<std::collections::HashMap<i64, i64>, ServiceError> {
        let rows = self.user_repo.find_tenant_ids_by_user_ids(user_ids).await?;
        Ok(rows.into_iter().collect())
    }

    /// 批量 user_name → tenant_id（Redis 降级路径的租户过滤）
    pub async fn tenant_ids_by_user_names(
        &self,
        user_names: &[String],
    ) -> Result<std::collections::HashMap<String, i64>, ServiceError> {
        let rows = self
            .user_repo
            .find_tenant_ids_by_user_names(user_names)
            .await?;
        Ok(rows.into_iter().collect())
    }

    fn assert_tenant_allowed(operator_tid: i64, tenant_ids: &[i64]) -> Result<(), ServiceError> {
        for tid in tenant_ids {
            if !crate::common::tenant::tenant_allowed(operator_tid, *tid) {
                return Err(ServiceError::forbidden(&crate::tr!(
                    "error.common.forbidden"
                )));
            }
        }
        Ok(())
    }

    /// 越权防护：批量角色 ID 必须与 operator 同租户（operator_tid=0 平台管理员放行）
    async fn ensure_roles_tenant_allowed(
        &self,
        operator_tid: i64,
        role_ids: Option<&[i64]>,
    ) -> Result<(), ServiceError> {
        let Some(ids) = role_ids else {
            return Ok(());
        };
        // B-3：一次批量查询取回 (id, tenant_id) 配对，替代逐条 find_by_id
        let pairs = self.role_repo.active_id_tenant_pairs(ids).await?;
        // 判据必须比**资源 id**：只比 tenant_id 会把"role_id=2 属租户 0"误判成缺失
        let resolved: Vec<i64> = pairs.iter().map(|(id, _)| *id).collect();
        let tids: Vec<i64> = pairs.iter().map(|(_, tid)| *tid).collect();
        // b284：不存在的 / 已软删的 id 必须显式拒绝——静默接受 = 写一条读侧看不见的授权，
        // 用户以为自己有该角色，实际没有；文案点名缺失 id，管理员可直接对照表单修正
        let missing = crate::common::batch_ids::unresolved_ids(ids, &resolved);
        if !missing.is_empty() {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.common.role_missing_or_deleted",
                count = missing.len(),
                ids = crate::common::batch_ids::format_ids_for_error(&missing)
            )));
        }
        Self::assert_tenant_allowed(operator_tid, &tids)
    }

    /// 授权一致性收敛（b153 项 1 / N-152-C）：把「不属于用户所在租户」的角色**收敛成
    /// 该租户自己的普通角色**，而不是整批拒绝。
    ///
    /// 为什么 `ensure_roles_tenant_allowed` 不够，两条腿都必须存在：
    /// - `operator` 腿只回答「这个操作者能不能碰这个角色」。平台操作者（tid=0）
    ///   对它**恒放行**（`tenant_allowed(0, x) == true`），于是平台侧可以把
    ///   租户 7 的角色挂到租户 5 的用户身上——写侧完全不拦，而读侧一旦按租户收敛，
    ///   这条授权就**静默失效**（用户拿不到本该拿到的档位），两边都不报错。
    /// - `user` 腿回答「这次授权本身合不合法」，与操作者是谁无关。
    ///
    /// 「不合法」的判定取**严格相等**（`common::tenant::role_grant_is_consistent`），
    /// 而非 `tenant_allowed`——差异恰好落在「平台 + 非零租户」这一格（`common::tenant::
    /// tests::the_two_predicates_differ_exactly_on_the_platform_side` 钉住）。既有定案同源：
    /// OAuth 自动注册建默认角色时明确「绝不回退平台角色以免跨租户引用」（`sys_oauth_service`），
    /// 本函数把同一条口径铺到人工授权三入口，并复用**同一条**解析路径。
    ///
    /// 为什么是**收敛**而不是拒绝（这条是本函数形状的全部理由）：本仓租户自己的普通角色
    /// **可能尚未创建**——只有 OAuth 自动建号那条通道会按需创建它。一刀切拒绝的实测后果是
    /// 「平台管理员给租户新建用户并授普通角色」结构上永远走不通（b153 权威轮 main F69 三条红
    /// 就是这么来的），而项目定位禁止"收益低就把功能砍掉"。收敛同时满足三件事：不产生跨租
    /// 引用（与读侧同一条判据）、不越权（拿普通角色而非管理员角色）、能力仍齐——且下一次
    /// 保存顺带把存量脏关联修好（收窄是安全方向，b128「修复不回溯存量」在这里由写侧自然补齐）。
    ///
    /// **`sys_role_service` 的「把这 N 个人接到角色 R 上」不做收敛**（同一判据、相反结局，
    /// 是刻意的）：那里的操作对象**就是那个角色**，把它换成另一个角色等于替用户改掉了他要
    /// 操作的东西，只能响亮拒绝；本函数的操作对象是**用户的授权面**，收敛到本租档位恰是
    /// 该入口想要的结果。两处共同守住的是「不产生跨租引用」，不是「结局必须一样」。
    ///
    /// 结局：返回**应当写入**的角色集合（未触发收敛时就等于入参的去重结果）。
    /// 「入参没带角色 ⇒ 授权面不动」这一支留在调用方表达（三个入口各自的 `Option` 语义
    /// 不同：add/edit 由 DTO 决定、assign 恒有集合），本函数不留一条结构上走不到的分支。
    /// 两类缺口分别点名——「角色不存在」与「解析不到本租普通角色」需要的动作完全相反
    /// （前者查入参/数据，后者查租户配置与角色创建），折叠成一句话就让人去查错方向（AGENTS ⑨）。
    async fn converge_roles_to_user_tenant(
        &self,
        user_tid: i64,
        role_ids: &[i64],
    ) -> Result<Vec<i64>, ServiceError> {
        let ids = crate::common::batch_ids::dedupe_preserving_order(role_ids);
        if ids.is_empty() {
            return Ok(ids);
        }
        // 一次批查取 (role_id, tenant_id)；含软删角色（软删行仍占着授权语义，
        // 且「删除后同名重建」由软删让位策略管理，不在本函数职责内）。
        let known: std::collections::BTreeMap<i64, i64> = self
            .role_repo
            .id_tenant_pairs_by_ids(&ids)
            .await?
            .into_iter()
            .collect();
        let plan = crate::common::tenant::plan_role_grant(user_tid, &ids, &known);
        if !plan.missing.is_empty() {
            let missing: Vec<String> = plan.missing.iter().map(|id| id.to_string()).collect();
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.user.role_grant_target_missing",
                ids = missing.join(", ")
            )));
        }
        if plan.is_noop() {
            return Ok(ids);
        }
        // 收敛目标 = 用户所在租户自己的普通角色（与 OAuth 自动建号同一条解析路径，
        // 差别只在 `create_by` / `remark` 的留痕来源）。取不到 ⇒ 明确拒绝：
        // **不得**回退平台角色（那正是要消除的跨租引用），也**不得**静默丢掉这次授权
        // 后仍报「保存成功」（那是把「没补上」说成「已经补好」）。
        let default_role_id = crate::service::sys_tenant_service::resolve_default_role_for_tenant(
            self.db(),
            user_tid,
            crate::service::sys_tenant_service::DefaultRoleOrigin::UserGrant,
        )
        .await?
        .ok_or_else(|| {
            ServiceError::bad_request(&crate::tr!(
                "error.user.role_grant_no_tenant_default",
                tenant_id = user_tid.to_string()
            ))
        })?;
        tracing::info!(
            user_tid,
            converged = ?plan.converged,
            to_role_id = default_role_id,
            "授权收敛：跨租角色已换成本租户普通角色（不产生跨租引用）"
        );
        Ok(crate::common::tenant::apply_grant_plan(
            &plan,
            default_role_id,
        ))
    }

    /// 越权防护：批量部门 ID（主/兼职）必须与 operator 同租户（operator_tid=0 平台管理员放行）
    async fn ensure_depts_tenant_allowed(
        &self,
        operator_tid: i64,
        dept_ids: Option<&[i64]>,
    ) -> Result<(), ServiceError> {
        let Some(ids) = dept_ids else {
            return Ok(());
        };
        // B-3：一次批量查询取回 (id, tenant_id) 配对，替代逐条 find_by_id
        let pairs = self.dept_repo.active_id_tenant_pairs(ids).await?;
        // 判据必须比**资源 id**：只比 tenant_id 会把"role_id=2 属租户 0"误判成缺失
        let resolved: Vec<i64> = pairs.iter().map(|(id, _)| *id).collect();
        let tids: Vec<i64> = pairs.iter().map(|(_, tid)| *tid).collect();
        // b284：缺失/已软删 ⇒ 400（否则绑定行照写、读侧不显示，部门与数据权限静默失效）
        let missing = crate::common::batch_ids::unresolved_ids(ids, &resolved);
        if !missing.is_empty() {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.common.dept_missing_or_deleted",
                count = missing.len(),
                ids = crate::common::batch_ids::format_ids_for_error(&missing)
            )));
        }
        Self::assert_tenant_allowed(operator_tid, &tids)
    }

    /// 越权防护：批量岗位 ID 必须与 operator 同租户（operator_tid=0 平台管理员放行）
    ///
    /// 第十批（MT-2 复核发现）：`sys_user_post` 是**无 `tenant_id` 的关联表**，
    /// §27.13.1 对其"依赖父表 JOIN 安全"的前提是**写入时校验父资源归属**；
    /// 角色 / 部门已有该校验（`ensure_roles_tenant_allowed` / `ensure_depts_tenant_allowed`），
    /// **岗位漏了** ⇒ 租户操作者可在 add/edit 用户时绑定**他租户或平台岗位**：
    /// ① 用户详情/列表的 `postGroup` 会**回显他租户岗位名**（跨租户信息泄漏）；
    /// ② 形成跨租户外键引用（数据完整性破坏）。
    async fn ensure_posts_tenant_allowed(
        &self,
        operator_tid: i64,
        post_ids: Option<&[i64]>,
    ) -> Result<(), ServiceError> {
        let Some(ids) = post_ids else {
            return Ok(());
        };
        // B-3：一次批量查询取回 (id, tenant_id) 配对，替代逐条 find_by_id
        let pairs = self.post_repo.active_id_tenant_pairs(ids).await?;
        // 判据必须比**资源 id**：只比 tenant_id 会把"role_id=2 属租户 0"误判成缺失
        let resolved: Vec<i64> = pairs.iter().map(|(id, _)| *id).collect();
        let tids: Vec<i64> = pairs.iter().map(|(_, tid)| *tid).collect();
        // b284：缺失/已软删 ⇒ 400（岗位绑定静默失效同部门）
        let missing = crate::common::batch_ids::unresolved_ids(ids, &resolved);
        if !missing.is_empty() {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.common.post_missing_or_deleted",
                count = missing.len(),
                ids = crate::common::batch_ids::format_ids_for_error(&missing)
            )));
        }
        Self::assert_tenant_allowed(operator_tid, &tids)
    }

    pub async fn add_user(
        &self,
        mut dto: UserAddDto,
        operator: &str,
        operator_tid: i64,
        operator_uid: Option<i64>,
    ) -> Result<SysUserModel, ServiceError> {
        // b370：身份字段先归一化（去首尾空白/零宽），**再**进 garde——顺序反了等于按
        // 未归一化值判长度：`"  "` 长度 2 会通过 `min = 2`，建出列表里看不见的账号；
        // `"admin "` 会与 `"admin"` 并存成两个肉眼不可分的账号（仿冒面）。
        crate::utils::text_norm::trim_in_place(&mut dto.user_name);
        crate::utils::text_norm::trim_in_place(&mut dto.nick_name);
        crate::utils::text_norm::trim_opt_in_place(&mut dto.email);
        crate::utils::text_norm::trim_opt_in_place(&mut dto.phonenumber);
        crate::common::i18n::validate(&dto)?;
        // b366：`role_ids/post_ids/dept_ids` 是 JSON 数组，绕过 `parse_id_list` 的解析期上限。
        // 不设界时超量 id 会一路进 `is_in(...)`（SQLite 超绑定变量上限 ⇒ 500），
        // 且批量读未分片；这里与逗号列表共用 `MAX_ID_LIST_LEN` 与同一句 400 文案。
        crate::utils::ensure_id_list_len(dto.role_ids.as_ref().map_or(0, Vec::len))?;
        crate::utils::ensure_id_list_len(dto.post_ids.as_ref().map_or(0, Vec::len))?;
        crate::utils::ensure_id_list_len(dto.dept_ids.as_ref().map_or(0, Vec::len))?;

        // G18 + b430：手机号在**写入边界**归一化（校验 + 抽国内号码 + 按列宽拒收）。
        // 只调 `validate_phone_by_region` 是「校验通过就地写原值」，而原值可以是
        // `+8613800138000`（14 字）⇒ 落进 `varchar(11)`。见 `contact::normalize_phone_update`。
        let (phone_value, region_value) = match normalize_phone_update(
            dto.phonenumber.as_deref(),
            dto.country_code.as_deref(),
        )? {
            PhoneUpdate::Set { national, region } => (Some(national), Some(region)),
            // 新建时「没填」与「显式清空」等价：两列都留空
            PhoneUpdate::Absent | PhoneUpdate::Clear => (None, None),
        };

        // R6-VAL-16/17：性别 / 状态（DTO 上为 garde(skip) 自由字符串）必须归一化 + 枚举校验，
        // 否则 `"9"` / `""` 会直接落库（空串与 NULL 混用、非法枚举破坏后续口径）。
        let normalized_sex = normalize_sex(dto.sex.clone())?;
        let normalized_status = normalize_user_status(dto.status.clone())?;

        // R19-1.3：密码复杂度校验（拦截纯数字/纯字母等弱口令）
        validate_password_complexity(&dto.password).map_err(|e| ServiceError::bad_request(&e))?;

        // 用户名查重（含已软删除的，避免恢复后冲突）
        //
        // b346：查重必须与"插入主行"在同一把闸内（原实现位置在 `acquire_rbac_bind` **之前**，
        // 两个并发同名创建都能通过预检，后者靠 `uk_sys_user_name` 兜底——结果正确，但白付了
        // 一次 Argon2（spawn_blocking，约百毫秒 CPU）与一次租户配额事务后才回滚）。
        // 这里只搬位置、不搬 Argon2：hash 留在闸外是为了不让"创建用户"整体串行化
        // （批量导入会逐条走本函数），同名并发极罕见，多算一次 hash 的代价远小于锁内做 CPU 密集活。

        // Argon2 hash 是 CPU 密集型同步操作，用 spawn_blocking 包裹避免阻塞 Tokio runtime（P0-31）
        let password_for_hash = dto.password.clone();
        let hashed = tokio::task::spawn_blocking(move || encrypt_password(&password_for_hash))
            .await
            .map_err(|e| {
                tracing::error!("密码加密 spawn_blocking 失败: {}", e);
                ServiceError::internal(&crate::tr!("error.common.password_encrypt_failed"))
            })??;
        // 多租户 Phase 2：tenant_id 随主部门自动解析（dept 树根=租户）
        let user_tenant_id = self.resolve_user_tenant(dto.dept_id, operator_tid).await?;
        // 越权防护：租户管理员不得把用户建到其它租户的部门下
        if !crate::common::tenant::tenant_allowed(operator_tid, user_tenant_id) {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }
        // b338：**关联写闸必须早于所有"父行存在性/归属"校验**——校验读到的父行在
        // 抢闸之前可能已被并发删除，那种"先校验后抢闸"等于把同一竞态又搬回闸外。
        // 闸覆盖「角色/岗位/部门校验 → 插入主行 → 写三类关联 → 提交」。
        let _rbac_guard = crate::common::write_guard::acquire_rbac_bind(&self.store).await?;
        // b346：查重进闸（双检）。闸外的预检只是"提前失败"，真正决定唯一性的是这里——
        // 否则两个并发同名创建会各自通过预检、各自算完 hash、各自进事务，后到者才撞唯一索引。
        if self
            .user_repo
            .find_by_user_name(&dto.user_name)
            .await?
            .is_some()
        {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.user.name_duplicate"
            )));
        }
        // b347：email 占用进闸（与用户名查重同位——email 无唯一索引，闸内判定是
        // 唯一防线；占用谓词与 OAuth 受害读侧共用 `find_by_email`，见 ensure_email_available）。
        self.ensure_email_available(dto.email.as_deref(), None)
            .await?;
        // 越权防护：不允许跨租户授角色 / 绑定兼职部门 / 绑定岗位
        self.ensure_roles_tenant_allowed(operator_tid, dto.role_ids.as_deref())
            .await?;
        // b153 项 1：新建用户的归属就是 `user_tenant_id`，被授角色必须与它一致；
        // 跨租角色**收敛**成本租普通角色，查无此角色则整批不执行。收敛结果必须由写入侧
        // 真正消费——只校验不改写等于「闸是摆设，脏行照常落库」。
        let granted_role_ids = match dto.role_ids.as_deref() {
            Some(ids) => Some(
                self.converge_roles_to_user_tenant(user_tenant_id, ids)
                    .await?,
            ),
            // 入参没带角色集合 ⇒ 授权面一字不动
            None => None,
        };
        self.ensure_depts_tenant_allowed(operator_tid, dto.dept_ids.as_deref())
            .await?;
        self.ensure_posts_tenant_allowed(operator_tid, dto.post_ids.as_deref())
            .await?;
        let user_repo = self.user_repo.clone();
        let user_role_repo = self.user_role_repo.clone();
        let user_post_repo = self.user_post_repo.clone();
        let user_dept_repo = self.user_dept_repo.clone();
        let tenant_service = self.tenant_service.clone();
        let txn_result = self
            .db()
            .transaction::<_, SysUserModel, sea_orm::DbErr>(|txn| {
                let now = crate::common::datetime::now_naive();
                let mut user_am = SysUserActiveModel {
                    ..Default::default()
                };
                user_am.dept_id = Set(dto.dept_id);
                user_am.user_name = Set(dto.user_name.clone());
                user_am.nick_name = Set(dto.nick_name.clone());
                user_am.email = Set(dto.email.clone());
                user_am.phonenumber = Set(phone_value.clone());
                user_am.country_code = Set(region_value.clone());
                // R6-VAL-16/17：已归一化 + 枚举校验（见函数头部 helper）
                user_am.sex = Set(normalized_sex.clone());
                user_am.password = Set(Some(hashed.clone()));
                // 批八十四 项 A：口令年龄起点。凡"把口令作为知识交付给了某个知道它的人"
                // （管理员设的初始口令 / 用户自设 / 管理员重置下发）都必须刷新，
                // 否则那一次变更对过期策略不可见（有效期形同虚设且无人报红——
                // 由 common::pwd_policy::tests::password_write_sites_must_record_pwd_age 钉住）。
                user_am.pwd_update_time = Set(Some(now));
                // B4 一致化（§5.23）：管理员经表单设置初始密码 ⇒ 标记首登待改——
                // 与导入路径（import_users 插入分支）同口径；开关 forceFirstLoginChangePwd=false 时
                // 仅软提示（mustChangePassword 布场 false），开启则强改。
                user_am.must_change_pwd = Set(Some("1".to_string()));
                user_am.status = Set(normalized_status.clone().or_else(|| Some("0".to_string())));
                user_am.del_flag = Set(Some("0".to_string()));
                user_am.create_by = Set(Some(operator.to_string()));
                user_am.create_time = Set(Some(now));
                user_am.update_by = Set(Some(operator.to_string()));
                user_am.update_time = Set(Some(now));
                user_am.remark = Set(dto.remark.clone());
                // 多租户 Phase 2：tenant_id 随主部门自动解析（闭包外已算好）
                user_am.tenant_id = Set(user_tenant_id);

                let role_ids = granted_role_ids.clone();
                let post_ids = dto.post_ids.clone();
                let dept_ids = dto.dept_ids.clone().map(|ids| {
                    // 兼职部门：排除与主部门重复项（主部门唯一事实源 = dept_id）
                    match dto.dept_id {
                        Some(main) => ids.into_iter().filter(|d| *d != main).collect::<Vec<_>>(),
                        None => ids,
                    }
                });
                // 审计留痕块为 boxed()（需 'static），operator 为 &str 引用生命周期不足，
                // 克隆为 owned String 移入 async move 块
                let operator_owned = operator.to_string();
                async move {
                    // 0. 多租户 §27.1 决策 10：账号配额（事务内锁租户行 → 计数 → 插入），
                    //    口径：含停用用户、不含软删、含管理员；account_count<=0 不限
                    tenant_service
                        .ensure_account_quota_txn(txn, user_tenant_id)
                        .await?;

                    // 1. 插入 sys_user（通过 Repository）
                    let new_user = user_repo.base().insert_conn(txn, user_am).await?;

                    // 1.5 审计合规域：INSERT 变更留痕（同事务提交/回滚，失败令业务一并回滚；
                    //     敏感列 password 由 record_change 内部统一打码）
                    let after =
                        crate::common::audit_snapshot::snapshot_or_null(&new_user, "add_user");
                    let audit_operator =
                        crate::service::sys_audit_change_service::resolve_operator(
                            txn,
                            operator_uid,
                            Some(operator_owned.as_str()),
                        )
                        .await;
                    crate::service::sys_audit_change_service::record_change(
                        txn,
                        "sys_user",
                        &new_user.user_id.to_string(),
                        crate::service::sys_audit_change_service::ACTION_INSERT,
                        None,
                        Some(after),
                        audit_operator,
                    )
                    .await?;

                    // 2. 角色授权（幂等抢占式：无行插 admin 行；scim 行抢占为 admin；admin 行跳过，
                    //    防止管理员勾选 SCIM 已授角色时撞 UNIQUE(user_id, role_id)）
                    if let Some(ids) = role_ids {
                        user_role_repo
                            .upsert_admin_grants_conn(txn, new_user.user_id, ids)
                            .await?;
                    }

                    // 3. 若 post_ids 非空，批量插入 sys_user_post（通过 Repository）
                    // SEC-005：补全用户-岗位关联写操作，与角色关联同事务保证原子性
                    if let Some(ids) = post_ids {
                        // b131：同一岗位写两遍会撞 UNIQUE(user_id, post_id)，先归一再去空
                        let ids = crate::common::batch_ids::dedupe_preserving_order(&ids);
                        if !ids.is_empty() {
                            let models: Vec<SysUserPostActiveModel> = ids
                                .into_iter()
                                .map(|pid| SysUserPostActiveModel {
                                    user_id: Set(new_user.user_id),
                                    post_id: Set(pid),
                                })
                                .collect();
                            user_post_repo.insert_many_conn(txn, models).await?;
                        }
                    }

                    // 4. 多部门任职（幂等抢占式：防与 SCIM 组兼职绑定撞 UNIQUE(user_id, dept_id)）
                    if let Some(ids) = dept_ids {
                        user_dept_repo
                            .upsert_admin_depts_conn(txn, new_user.user_id, ids)
                            .await?;
                    }
                    Ok(new_user)
                }
                .boxed()
            })
            .await;

        // 配额/租户不可用业务标记 → 带状态的 ServiceError；其余（真实 DB 错误）走通用转换
        let result = match txn_result {
            Ok(user) => user,
            Err(sea_orm::TransactionError::Transaction(db_err)) => {
                match crate::service::SysTenantService::quota_violation_to_service_error(&db_err) {
                    Some(service_err) => return Err(service_err),
                    None => {
                        return Err(ServiceError::from(sea_orm::TransactionError::Transaction(
                            db_err,
                        )));
                    }
                }
            }
            Err(other) => return Err(ServiceError::from(other)),
        };

        Ok(result)
    }

    /// 修改用户（事务：更新用户 + 重分配角色）
    ///
    /// 安全校验（REGRESS-002）：垂直越权防护
    /// - 超管保护：user_id==1 不允许停用、不允许修改角色绑定
    /// - 其他 operator：若修改角色绑定，校验待分配角色是否比 operator 自己角色更高
    ///   若目标用户当前角色比 operator 更高，拒绝（避免低权限者修改高权限者信息）
    pub async fn edit_user(
        &self,
        dto: UserEditDto,
        operator: &str,
        operator_user_id: i64,
        operator_tid: i64,
    ) -> Result<SysUserModel, ServiceError> {
        // M1 字段级权限连带：非超管 operator 编辑他人时，详情/编辑回显返回的
        // phonenumber/email 是掩码值（含 `****`）。前端未改动直接回传时必须视为
        // "不修改该字段"，否则掩码串会覆盖真实值；且手机号掩码含 `*` 无法通过
        // 号码格式校验，故必须在校验之前剥离（掩码识别见 `utils::masking::is_masked`）。
        let mut dto = dto;
        // b370：先归一化再判掩码——两者互不影响（掩码串本身无首尾空白），
        // 但归一化必须早于 garde，否则 `"   "` 会以 min = 2 通过（同 add_user）。
        crate::utils::text_norm::trim_opt_in_place(&mut dto.nick_name);
        crate::utils::text_norm::trim_opt_in_place(&mut dto.email);
        crate::utils::text_norm::trim_opt_in_place(&mut dto.phonenumber);
        if dto.phonenumber.as_deref().is_some_and(masking::is_masked) {
            dto.phonenumber = None;
        }
        if dto.email.as_deref().is_some_and(masking::is_masked) {
            dto.email = None;
        }

        crate::common::i18n::validate(&dto)?;
        // b366：与 add_user 同一上限（JSON 数组入口，见其注释）
        crate::utils::ensure_id_list_len(dto.role_ids.as_ref().map_or(0, Vec::len))?;
        crate::utils::ensure_id_list_len(dto.post_ids.as_ref().map_or(0, Vec::len))?;
        crate::utils::ensure_id_list_len(dto.dept_ids.as_ref().map_or(0, Vec::len))?;

        // G18 + b430：手机号写入边界归一化（三态：未提交 / 显式清空 / 设值）。
        // 旧实现把 `Some("")`（用户清空输入框）当非法号码 400 ⇒ **填过一次就再也删不掉**；
        // 且 `+8613800138000` 会原样写进 `varchar(11)`。
        let phone_update =
            normalize_phone_update(dto.phonenumber.as_deref(), dto.country_code.as_deref())?;

        // R6-VAL-16/17：性别 / 状态归一化 + 枚举校验（`None` = 不修改，空串视为未提供）
        let normalized_sex = normalize_sex(dto.sex.clone())?;
        let normalized_status = normalize_user_status(dto.status.clone())?;

        // 查询用户是否存在
        let existing = self
            .user_repo
            .base()
            .find_by_id(dto.user_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.user.not_found")))?;
        if existing.del_flag.as_deref() == Some("2") {
            return Err(ServiceError::not_found(&crate::tr!("error.user.not_found")));
        }

        // 越权防护：租户管理员不得跨租户修改用户
        if !crate::common::tenant::tenant_allowed(operator_tid, existing.tenant_id) {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }

        // 超管保护：user_id==1 不允许停用、不允许修改角色绑定
        if dto.user_id == SUPER_ADMIN_USER_ID {
            if let Some(ref status) = dto.status
                && status == "1"
            {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.user.admin_disable_forbidden"
                )));
            }
            if dto.role_ids.is_some() {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.user.admin_role_forbidden"
                )));
            }
            if dto.post_ids.is_some() {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.user.admin_post_forbidden"
                )));
            }
        }

        // 垂直越权校验（REGRESS-002）
        // 1. 校验目标用户当前角色层级
        self.check_vertical_auth_by_user_id(operator_user_id, dto.user_id)
            .await?;
        // 2. 若修改角色绑定，校验待分配角色层级
        if let Some(ref ids) = dto.role_ids {
            self.check_vertical_auth_by_role_ids(operator_user_id, ids)
                .await?;
        }

        // 多租户 Phase 2：主部门变更时 tenant_id 联动重算（dept 树根=租户）
        // 编辑：无主部门时维持用户现有归属（清空部门不得把用户搬去平台租户）
        //
        // b284：主部门**没换**就不重解析。历史数据可能挂在已删部门上——重解析会让
        // "改昵称/停用"这类与部门无关的编辑一起失败，而它并没有产生新的坏绑定。
        let new_tenant_id = if dto.dept_id == existing.dept_id {
            existing.tenant_id
        } else {
            self.resolve_user_tenant(dto.dept_id, existing.tenant_id)
                .await?
        };
        // 越权防护：主部门变更后的新归属必须与 operator 同租户
        if dto.dept_id.is_some()
            && !crate::common::tenant::tenant_allowed(operator_tid, new_tenant_id)
        {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }
        // b338：**关联写闸必须早于所有"父行存在性/归属"校验**——校验读到的父行在
        // 抢闸之前可能已被并发删除，那种"先校验后抢闸"等于把同一竞态又搬回闸外。
        // 闸覆盖「角色/岗位/部门校验 → 插入主行 → 写三类关联 → 提交」。
        let _rbac_guard = crate::common::write_guard::acquire_rbac_bind(&self.store).await?;
        // b347：email 占用进闸（except = 目标用户自身；掩码回传已在上方剥离为 None）。
        self.ensure_email_available(dto.email.as_deref(), Some(dto.user_id))
            .await?;
        // 越权防护：不允许跨租户授角色 / 绑定兼职部门 / 绑定岗位
        self.ensure_roles_tenant_allowed(operator_tid, dto.role_ids.as_deref())
            .await?;
        // b153 项 1：授权一致性看的是**用户改完之后的归属**，不是操作者的归属。
        // 主部门变更时 tenant_id 会随 dept 树根重算（上一段刚判过 `tenant_allowed`），
        // 所以本次要用的租户是 `new_tenant_id`；未变更主部门则维持 `existing.tenant_id`。
        // 这里若取错边（用 operator_tid），平台操作者改租户用户时会放行平台角色，
        // 而改完的用户仍属原租户 ⇒ 脏关联照常落库。
        let effective_user_tid = if dto.dept_id.is_some() {
            new_tenant_id
        } else {
            existing.tenant_id
        };
        let granted_role_ids = match dto.role_ids.as_deref() {
            Some(ids) => Some(
                self.converge_roles_to_user_tenant(effective_user_tid, ids)
                    .await?,
            ),
            None => None,
        };
        self.ensure_depts_tenant_allowed(operator_tid, dto.dept_ids.as_deref())
            .await?;
        self.ensure_posts_tenant_allowed(operator_tid, dto.post_ids.as_deref())
            .await?;
        // 审计合规域：变更前快照（显式列构建不消费 existing，快照仍以读取时为准）
        let existing_update_time = existing.update_time;
        let before_snapshot =
            crate::common::audit_snapshot::snapshot_or_null(&existing, "edit_user");
        // b342：status 与独立入口 `update_user_status` 共享，只有"真的改了"才写。
        // 编辑表单是全量提交（读到的 status 原样回传），无条件 `Set` 会把并发停用静默
        // 撤销：A 打开编辑框（status='0'）→ B 停用（status='1' 且已撤权）→ A 保存昵称
        // → status 被写回 '0'，停用失效（经典 lost update，且是安全操作被普通编辑覆盖）。
        let status_edited = normalized_status
            .as_deref()
            .is_some_and(|s| Some(s) != existing.status.as_deref());
        // b579：显式列 + update_time 快照 CAS；未提交字段保持 NotSet，不借旧快照回写。
        let now = crate::common::datetime::now_naive();
        let user_am = SysUserActiveModel {
            dept_id: match dto.dept_id {
                Some(dept_id) => Set(Some(dept_id)),
                None => NotSet,
            },
            tenant_id: if dto.dept_id.is_some() {
                Set(new_tenant_id)
            } else {
                NotSet
            },
            nick_name: dto
                .nick_name
                .as_ref()
                .map(|nick| Set(nick.clone()))
                .unwrap_or(NotSet),
            email: dto
                .email
                .as_ref()
                .map(|email| Set(Some(email.clone())))
                .unwrap_or(NotSet),
            phonenumber: match &phone_update {
                PhoneUpdate::Absent => NotSet,
                PhoneUpdate::Clear => Set(None),
                PhoneUpdate::Set { national, .. } => Set(Some(national.clone())),
            },
            country_code: match &phone_update {
                PhoneUpdate::Absent => NotSet,
                PhoneUpdate::Clear => Set(None),
                PhoneUpdate::Set { region, .. } => Set(Some(region.clone())),
            },
            sex: normalized_sex
                .as_ref()
                .map(|sex| Set(Some(sex.clone())))
                .unwrap_or(NotSet),
            status: if status_edited {
                normalized_status
                    .as_ref()
                    .map(|status| Set(Some(status.clone())))
                    .unwrap_or(NotSet)
            } else {
                NotSet
            },
            remark: dto
                .remark
                .as_ref()
                .map(|remark| Set(Some(remark.clone())))
                .unwrap_or(NotSet),
            update_by: Set(Some(operator.to_string())),
            update_time: Set(Some(now)),
            ..Default::default()
        };
        let user_role_repo = self.user_role_repo.clone();
        let user_post_repo = self.user_post_repo.clone();
        let user_dept_repo = self.user_dept_repo.clone();
        let user_id = dto.user_id;
        let role_ids_for_tx = granted_role_ids.clone();
        let post_ids_for_tx = dto.post_ids.clone();
        let dept_ids_for_tx = dto.dept_ids.clone().map(|ids| match dto.dept_id {
            // 兼职部门：排除与主部门重复项
            Some(main) => ids.into_iter().filter(|d| *d != main).collect::<Vec<_>>(),
            None => ids,
        });
        let operator_owned = operator.to_string();
        let result = self
            .db()
            .transaction::<_, SysUserModel, ServiceError>(|txn| {
                let user_am = user_am.clone();
                let before_snapshot = before_snapshot.clone();
                let role_ids = role_ids_for_tx.clone();
                let post_ids = post_ids_for_tx.clone();
                let dept_ids = dept_ids_for_tx.clone();
                let operator_owned = operator_owned.clone();
                async move {
                    // 1. 更新 sys_user：快照 CAS + 存活过滤，落败在事务内重读裁决 409/404
                    let changed = update_user_if_snapshot_unchanged(
                        txn,
                        user_id,
                        existing_update_time,
                        user_am,
                    )
                    .await?;
                    if changed != 1 {
                        return Err(user_write_miss_error(txn, user_id, false).await?);
                    }
                    let updated = crate::entity::sys_user::Entity::find_by_id(user_id)
                        .filter(crate::common::alive::user_alive_condition())
                        .one(txn)
                        .await?
                        .ok_or_else(|| {
                            ServiceError::conflict(&crate::tr!("error.user.conflict"))
                        })?;

                    // 2. 若 role_ids 为 Some（非 None），重分配角色（幂等抢占式插入）
                    if let Some(ids) = role_ids {
                        // 先删除旧关联（v5-D12 Group：仅删管理员手授行，保留
                        // SCIM 组联动行 source='scim:{gid}'——消除回写抖动）
                        user_role_repo
                            .delete_admin_by_user_id_conn(txn, user_id)
                            .await?;
                        // 再写入新关联（scim 已有行抢占为 admin，防撞唯一约束）
                        user_role_repo
                            .upsert_admin_grants_conn(txn, user_id, ids)
                            .await?;
                    }

                    // 3. 若 post_ids 为 Some（非 None），重分配岗位（通过 Repository）
                    // SEC-005：补全用户-岗位关联写操作，与角色关联同事务保证原子性
                    if let Some(ids) = post_ids {
                        // 先删除旧关联
                        user_post_repo.delete_by_user_id_conn(txn, user_id).await?;
                        // b131：重复岗位 id 会撞 UNIQUE(user_id, post_id)，先归一再去空
                        let ids = crate::common::batch_ids::dedupe_preserving_order(&ids);
                        // 若非空，再插入新关联
                        if !ids.is_empty() {
                            let models: Vec<SysUserPostActiveModel> = ids
                                .into_iter()
                                .map(|pid| SysUserPostActiveModel {
                                    user_id: Set(user_id),
                                    post_id: Set(pid),
                                })
                                .collect();
                            user_post_repo.insert_many_conn(txn, models).await?;
                        }
                    }

                    // 4. 多部门任职：dept_ids 为 Some（非 None）时全量替换 admin 来源
                    // 兼职记录（SCIM 同步行 source='scim:{gid}' 不受影响；幂等抢占式插入）
                    if let Some(ids) = dept_ids {
                        user_dept_repo
                            .delete_admin_by_user_id_conn(txn, user_id)
                            .await?;
                        user_dept_repo
                            .upsert_admin_depts_conn(txn, user_id, ids)
                            .await?;
                    }

                    // 5. 审计合规域：UPDATE 变更留痕（同事务提交/回滚，失败令业务一并回滚；
                    //     敏感列 password 由 record_change 内部统一打码）
                    let after =
                        crate::common::audit_snapshot::snapshot_or_null(&updated, "edit_user");
                    let audit_operator =
                        crate::service::sys_audit_change_service::resolve_operator(
                            txn,
                            Some(operator_user_id),
                            Some(operator_owned.as_str()),
                        )
                        .await;
                    crate::service::sys_audit_change_service::record_change(
                        txn,
                        "sys_user",
                        &updated.user_id.to_string(),
                        crate::service::sys_audit_change_service::ACTION_UPDATE,
                        Some(before_snapshot),
                        Some(after),
                        audit_operator,
                    )
                    .await?;
                    Ok(updated)
                }
                .boxed()
            })
            .await
            .map_err(|e| match e {
                sea_orm::TransactionError::Transaction(se) => se,
                sea_orm::TransactionError::Connection(db_err) => {
                    tracing::error!(user_id, error = %db_err, "编辑用户事务连接错误");
                    ServiceError::internal(&crate::tr!("error.common.tx_failed"))
                }
            })?;
        // 用户角色绑定变更时，失效该用户的权限缓存
        if dto.role_ids.is_some() {
            self.invalidate_perm_cache(dto.user_id).await;
        }

        // b104：编辑表单可以直接把 status 改成 '1'（与 `changeStatus` 是**两条**入口）。
        // 停用必须同样立即撤权——否则"保存成功"而旧会话仍可用到 TTL 结束
        // （auth 中间件不查 `sys_user.status`）。判据取结果状态而非跃迁：
        // 撤权失败时 status 已落库，按跃迁判会让重试跳过撤权。
        if result.status.as_deref() == Some("1") {
            self.store
                .revoke_credentials(&dto.user_id.to_string())
                .await
                .map_err(|e| {
                    tracing::error!(
                        user_id = dto.user_id,
                        error = %e,
                        "编辑用户停用后会话吊销失败（fail-closed 上抛，可重试）"
                    );
                    ServiceError::internal(&crate::tr!("error.user.status_change_revoke_failed"))
                })?;
        }

        Ok(result)
    }

    /// 删除用户（事务：软删除用户 + 物理删除角色关联）
    ///
    /// 安全校验（REGRESS-002）：垂直越权防护
    /// - 超管保护：禁止删除超级管理员
    /// - 其他 operator：若目标用户当前角色比 operator 更高，拒绝
    pub async fn delete_user(
        &self,
        user_id: i64,
        operator_user_id: i64,
        operator_tid: i64,
    ) -> Result<(), ServiceError> {
        // 超管保护
        if user_id == SUPER_ADMIN_USER_ID {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.user.admin_delete_forbidden"
            )));
        }
        // b579：删除会物理清理 sys_user_role / sys_user_post / sys_user_dept，与 RBAC 关联写
        // 共用 rbac_bind 闸；抢闸后重读目标并做越权校验，避免授权与删除交错留下孤儿关联。
        let _rbac_guard = crate::common::write_guard::acquire_rbac_bind(&self.store).await?;

        let existing = self
            .user_repo
            .base()
            .find_by_id(user_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.user.not_found")))?;
        if existing.del_flag.as_deref() == Some("2") {
            return Err(ServiceError::not_found(&crate::tr!("error.user.not_found")));
        }

        // 越权防护：租户管理员不得跨租户删除用户
        if !crate::common::tenant::tenant_allowed(operator_tid, existing.tenant_id) {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }

        // 垂直越权校验（REGRESS-002）
        self.check_vertical_auth_by_user_id(operator_user_id, user_id)
            .await?;

        // 释放唯一字段值，避免软删除后唯一索引冲突（uk_sys_user_name）
        // 软删除记录仍占用 user_name 唯一索引，导致无法重新创建同名用户
        let deleted_user_name =
            crate::common::soft_delete_key::freed_key(&existing.user_name, user_id, 30);
        // 同一事务里一并释放 `uk_sys_user_tenant_scim`：SCIM 反配（软删）后 IdP 常用同一个
        // externalId 重新下发，占用不放会让 create 恒 409"已存在"（该用户又已不可见）。
        let deleted_scim_external_id = existing
            .scim_external_id
            .as_deref()
            .map(|ext| crate::common::soft_delete_key::freed_key(ext, user_id, 255));

        // 审计合规域：变更前快照（显式列构建不消费 existing）
        let existing_update_time = existing.update_time;
        let before_snapshot =
            crate::common::audit_snapshot::snapshot_or_null(&existing, "delete_user");
        self.db()
            .transaction::<_, (), ServiceError>(|txn| {
                async move {
                    // 1. 软删除 sys_user：显式列 + 快照 CAS + 存活过滤；
                    //    并发编辑/重复删除先提交时落败，在事务内重读裁决 409/404。
                    let user_am = SysUserActiveModel {
                        del_flag: Set(Some("2".to_string())),
                        user_name: Set(deleted_user_name),
                        // b456：软删落删除时刻（回收站/到期清理的唯一依据）
                        update_time: Set(Some(crate::common::datetime::now_naive())),
                        scim_external_id: match deleted_scim_external_id {
                            Some(ext) => Set(Some(ext)),
                            None => NotSet,
                        },
                        ..Default::default()
                    };
                    let changed = update_user_if_snapshot_unchanged(
                        txn,
                        user_id,
                        existing_update_time,
                        user_am,
                    )
                    .await?;
                    if changed != 1 {
                        return Err(user_write_miss_error(txn, user_id, false).await?);
                    }

                    // 1.5 审计合规域：DELETE 变更留痕（同事务提交/回滚，失败令业务一并回滚；
                    //     after 传 None 表示行已删除；敏感列 password 由内部统一打码）
                    let audit_operator =
                        crate::service::sys_audit_change_service::resolve_operator(
                            txn,
                            Some(operator_user_id),
                            None, // delete_user 签名仅携带操作人 ID，用户名由回查补齐
                        )
                        .await;
                    crate::service::sys_audit_change_service::record_change(
                        txn,
                        "sys_user",
                        &user_id.to_string(),
                        crate::service::sys_audit_change_service::ACTION_DELETE,
                        Some(before_snapshot),
                        None,
                        audit_operator,
                    )
                    .await?;

                    // 2. 私有数据清理（b400：唯一事实源 `service::user_private_data`）
                    //
                    //    改造前这里是 6 段各自写死的 delete_many，批量删除路径另有一份
                    //    同样的清单——两份清单没有任何判据钉住"同一集合"，于是
                    //    ai_chat_history / sys_oauth_consent / sys_scim_group_member /
                    //    sys_report_board 四张用户私属表两条路径都漏了（前两张是隐私与
                    //    存储残留，SCIM 组成员漏删会让 IdP 看到幽灵成员）。
                    //    现在清单只住在 purge()，新增私有表由形状锁逼作者登记。
                    crate::service::user_private_data::purge(txn, &[user_id]).await?;
                    Ok(())
                }
                .boxed()
            })
            .await
            .map_err(|e| match e {
                sea_orm::TransactionError::Transaction(se) => se,
                sea_orm::TransactionError::Connection(db_err) => {
                    tracing::error!(user_id, error = %db_err, "删除用户事务连接错误");
                    ServiceError::internal(&crate::tr!("error.common.tx_failed"))
                }
            })?;
        // 用户删除后失效其权限缓存（清理缓存条目）
        self.invalidate_perm_cache(user_id).await;

        Ok(())
    }

    /// 批量删除目标的**只读**预校验（b104）。
    ///
    /// 为什么单独成方法：handler 必须把"凭据撤权"排在删除**之前**（删除是破坏性且不可
    /// 重放的操作——用户行已软删后重试会 404，而 `pwd_ver` 递增与 SSO 令牌索引都以用户行
    /// 仍在为前提），但被拒绝的删除请求不得顺带把目标用户踢下线，所以撤权前要先跑完整
    /// 校验。校验口径与 [`Self::delete_users`] **共用本方法**，不另写一套。
    pub async fn validate_delete_targets(
        &self,
        user_ids: &[i64],
        operator_user_id: i64,
        operator_tid: i64,
    ) -> Result<(), ServiceError> {
        // b131：本方法同时被 handler 在撤权前单独调用，入参同样可能重复；
        // 去重后下面的按 id 查表与逐条校验才不会被同一目标重复打一遍。
        let user_ids = crate::common::batch_ids::dedupe_preserving_order(user_ids);
        // 预校验：超管保护（事务外快速失败，避免无效事务开销）
        if user_ids.contains(&SUPER_ADMIN_USER_ID) {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.user.admin_delete_forbidden"
            )));
        }

        // C-2：批量垂直越权校验（全部通过后才进入事务）
        //      与 delete_user 的 check_vertical_auth_by_user_id 行为一致，
        //      避免 handler 层 for 循环调用 delete_user 时漏校验的安全漏洞。
        //
        // N+1 消除（B-3）：operator 角色 / target 用户 / target 角色关联各查 1 次，
        // 全部在内存中比对；语义与原逐条调用完全等价（超管仍短路豁免）。
        let mut target_roles_by_uid: std::collections::HashMap<i64, Vec<i64>> =
            std::collections::HashMap::new();
        if operator_user_id != SUPER_ADMIN_USER_ID {
            target_roles_by_uid = self
                .user_role_repo
                .find_role_ids_by_user_ids(&user_ids)
                .await?;
        }
        // 一次 IN 查回所有目标用户（user_id → tenant_id，用于存在性与租户归属校验）。
        // b341：改用**存活版**批查（`find_tenant_ids_by_user_ids` 过滤 `del_flag='2'`），
        // 并把"查无此人"从静默跳过改成 404。原实现用不过滤软删的 `tenant_ids_by_user_ids`
        // 且 `if let Some(tid)` 对缺失静默放行 ⇒ 已被删除/不存在的 id 一路通过预校验，
        // handler 随即逐个 `revoke_credentials`（**强制下线**），最后事务内才发现不存在、
        // 以 `DbErr::Custom` 冒成 500「系统内部错误」：人被踢了，管理员看到的是系统故障。
        // 事务内 `delete_users` 对 `del_flag='2'` 的判定同样是 not_found（口径一致），
        // 这里把它提前到撤权之前——b104「被拒绝的删除不得顺带把目标踢下线」的同一面。
        let target_tids: std::collections::HashMap<i64, i64> = self
            .user_repo
            .find_tenant_ids_by_user_ids(&user_ids)
            .await?
            .into_iter()
            .collect();
        for target_user_id in &user_ids {
            let Some(target_tid) = target_tids.get(target_user_id).copied() else {
                return Err(ServiceError::not_found(&format!(
                    "{}: {}",
                    crate::tr!("error.user.not_found"),
                    target_user_id
                )));
            };
            // 垂直越权：复用 role_ids 版本的判定（超管已在上面短路）
            if operator_user_id != SUPER_ADMIN_USER_ID {
                let role_ids = target_roles_by_uid
                    .get(target_user_id)
                    .cloned()
                    .unwrap_or_default();
                self.check_vertical_auth_by_role_ids(operator_user_id, &role_ids)
                    .await?;
            }
            // 越权防护：租户管理员不得跨租户删除用户（按 id 列表删除必须逐个收敛归属）
            if !crate::common::tenant::tenant_allowed(operator_tid, target_tid) {
                return Err(ServiceError::forbidden(&crate::tr!(
                    "error.common.forbidden"
                )));
            }
        }
        Ok(())
    }

    /// 批量删除用户（原子事务，R8-API-002 + R8-API-008）
    ///
    /// 所有用户删除操作包装在单个事务中：
    /// - 任一用户校验失败（超管保护/垂直越权/不存在）→ 整个事务回滚，无任何用户被删除
    /// - 任一 DB 操作失败 → 整个事务回滚
    ///
    /// 对比 handler 层 for 循环调用 delete_user：
    /// - 旧方案：第 2 个用户删除失败时第 1 个已删，第 3 个未删，数据状态不一致
    /// - 新方案：全部成功才提交，部分失败回滚到操作前状态
    ///
    /// 注意：垂直越权校验基于现有角色数据，事务内不会重新检查（与 delete_user 的
    /// check_vertical_auth_by_user_id 一致），依赖 sys_user_role 的外键约束保证一致性。
    pub async fn delete_users(
        &self,
        user_ids: Vec<i64>,
        operator_user_id: i64,
        operator_tid: i64,
    ) -> Result<(), ServiceError> {
        // b131：重复 id 是合法的幂等入参（前端重复拼参 / 脚本重试），归一到存在性
        // 校验之前——否则第二轮循环读到上一轮刚软删的行，整批 404 + 零删除。
        let user_ids = crate::common::batch_ids::dedupe_preserving_order(&user_ids);

        // 单个 ID 直接走 delete_user（保持原有事务行为，避免嵌套事务开销；
        // delete_user 自行抢 RBAC 写闸并完成校验/删除）。预校验先跑一次以保留
        // 单条路径「not_found: {id}」错误文案与撤权前快速失败语义。
        if user_ids.len() == 1 {
            self.validate_delete_targets(&user_ids, operator_user_id, operator_tid)
                .await?;
            return self
                .delete_user(user_ids[0], operator_user_id, operator_tid)
                .await;
        }
        // b579：批量路径同样在 RBAC 写闸内重新校验并写入，避免 handler 预检之后
        // 角色/归属被并发改动，也避免与角色绑定写入交错留下孤儿关联。
        let _rbac_guard = crate::common::write_guard::acquire_rbac_bind(&self.store).await?;
        self.validate_delete_targets(&user_ids, operator_user_id, operator_tid)
            .await?;

        // 批量删除：单个事务包装所有操作
        // b273：关联清理已合并为 is_in 批删（直接走实体 delete_many），不再需要
        // user_role/user_post/user_dept 三个 repo 的闭包捕获。
        let user_repo = self.user_repo.clone();
        let db = self.db().clone();

        // b341：事务错误通道改为 `ServiceError`（b336 已确立的范式）。原先把「用户不存在」
        // 塞进 `DbErr::Custom` 再 `?` 出去，`From<DbErr> for ServiceError` 的兜底分支会把它
        // 折成 500「系统内部错误」——与单条 `delete_user` 的 404 不一致，管理员也无法区分
        // "选错了行"和"服务坏了"。改成业务错误原样带出（Transaction 档），只有连接/提交
        // 失败才折成 500（Connection 档）。
        db.transaction::<_, (), ServiceError>(|txn| {
            async move {
                // b273（N+1 合并）：原逐 id 点查存在性（批量上限 100 ⇒ 最多 100 次事务内
                // 往返）改为一次 IN 批查建 map；关联清理从"每用户 8 条 DELETE"（800 条）
                // 合并为 8 条 is_in 批删。审计留痕与软删 update 逐行内容不同（freed_key
                // 依赖 user_id），保持循环执行；同一事务内顺序无关（全部按 user_id 删除）。
                let all_ids = user_ids.clone();
                let mut found: std::collections::HashMap<i64, SysUserModel> = user_repo
                    .base()
                    .find_many_conn(
                        txn,
                        crate::entity::sys_user::Entity::find()
                            .filter(UserColumn::UserId.is_in(user_ids.iter().copied())),
                    )
                    .await?
                    .into_iter()
                    .map(|m| (m.user_id, m))
                    .collect();

                for user_id in user_ids {
                    // 1. 查询用户存在性（事务内批查结果，防 TOCTOU 语义与原逐条点查一致：
                    //    本事务内先批读后写，同一事务可见自己的写 ⇒ 与逐条点查等价）
                    let existing = found.remove(&user_id).ok_or_else(|| {
                        ServiceError::not_found(&format!(
                            "{}: {}",
                            crate::tr!("error.user.not_found"),
                            user_id
                        ))
                    })?;
                    if existing.del_flag.as_deref() == Some("2") {
                        return Err(ServiceError::not_found(&format!(
                            "{}: {}",
                            crate::tr!("error.user.not_found"),
                            user_id
                        )));
                    }

                    // 2. 垂直越权校验已在事务前完成（见上方 C-2 修复），
                    //    事务内不再重复校验，依赖 sys_user_role 的外键约束保证一致性。

                    // 3. 释放唯一字段值（避免软删除后唯一索引冲突）
                    let deleted_user_name =
                        crate::common::soft_delete_key::freed_key(&existing.user_name, user_id, 30);
                    let deleted_scim_external_id = existing
                        .scim_external_id
                        .as_deref()
                        .map(|ext| crate::common::soft_delete_key::freed_key(ext, user_id, 255));

                    // 4. 软删除 sys_user：显式列 + 快照 CAS + 存活过滤；任一行落败即整批回滚。
                    let user_am = SysUserActiveModel {
                        del_flag: Set(Some("2".to_string())),
                        user_name: Set(deleted_user_name),
                        // b456：软删落删除时刻（回收站/到期清理的唯一依据）
                        update_time: Set(Some(crate::common::datetime::now_naive())),
                        scim_external_id: match deleted_scim_external_id {
                            Some(ext) => Set(Some(ext)),
                            None => NotSet,
                        },
                        ..Default::default()
                    };
                    let changed = update_user_if_snapshot_unchanged(
                        txn,
                        user_id,
                        existing.update_time,
                        user_am,
                    )
                    .await?;
                    if changed != 1 {
                        return Err(user_write_miss_error(txn, user_id, true).await?);
                    }

                    // 5. 审计合规域：DELETE 变更留痕（b131 批量路径补齐——与 delete_user
                    //    单条路径同口径，同事务提交/回滚；操作人 ID 由回查补用户名）。
                    //    排在 CAS 命中之后，落败分支不会留下不实审计（事务回滚亦兜底）。
                    crate::service::sys_audit_change_service::audit_delete(
                        txn,
                        "sys_user",
                        &user_id.to_string(),
                        &existing,
                        Some(operator_user_id),
                        None,
                    )
                    .await?;
                }

                // 6. 私有数据清理（b400：与单条删除共用 `user_private_data::purge`
                //    这一个事实源；改造前此处与单条路径各维护一份 8 条 delete_many 清单，
                //    两张清单无人对账 ⇒ 四张用户私属表两条路径都漏）。
                //    批量语义：一条 `IN (…)` 语句覆盖全部目标（原 8N → 8，现在仍是每条表 1 条）。
                crate::service::user_private_data::purge(txn, &all_ids).await?;
                Ok(())
            }
            .boxed()
        })
        .await
        .map_err(|e| match e {
            sea_orm::TransactionError::Transaction(se) => se,
            sea_orm::TransactionError::Connection(db_err) => {
                tracing::error!(error = %db_err, "批量删除用户事务连接错误");
                ServiceError::internal(&crate::tr!("error.common.tx_failed"))
            }
        })?;

        Ok(())
    }

    /// 管理员重置密码（无需校验旧密码）
    ///
    /// 安全校验（REGRESS-002）：垂直越权防护
    /// - 超管保护：禁止重置超级管理员密码
    /// - 其他 operator：若目标用户当前角色比 operator 更高，拒绝
    pub async fn reset_user_pwd(
        &self,
        dto: UserPwdResetDto,
        operator: &str,
        operator_user_id: i64,
        operator_tid: i64,
    ) -> Result<(), ServiceError> {
        crate::common::i18n::validate(&dto)?;

        // R19-1.3：密码复杂度校验（拦截纯数字/纯字母等弱口令）
        validate_password_complexity(&dto.password).map_err(|e| ServiceError::bad_request(&e))?;

        // 超管保护：禁止重置超级管理员密码
        if dto.user_id == SUPER_ADMIN_USER_ID {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.user.admin_pwd_forbidden"
            )));
        }

        let existing = self
            .user_repo
            .base()
            .find_by_id(dto.user_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.user.not_found")))?;
        if existing.del_flag.as_deref() == Some("2") {
            return Err(ServiceError::not_found(&crate::tr!("error.user.not_found")));
        }

        // 越权防护：租户管理员不得跨租户重置用户密码
        if !crate::common::tenant::tenant_allowed(operator_tid, existing.tenant_id) {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }

        // Argon2 hash 是 CPU 密集型同步操作，用 spawn_blocking 包裹避免阻塞 Tokio runtime（P0-31）
        let password_for_hash = dto.password.clone();
        let hashed = tokio::task::spawn_blocking(move || encrypt_password(&password_for_hash))
            .await
            .map_err(|e| {
                tracing::error!("密码加密 spawn_blocking 失败: {}", e);
                ServiceError::internal(&crate::tr!("error.common.password_encrypt_failed"))
            })??;
        // b579：垂直越权判定依赖角色绑定，与 assign_user_roles 共用 rbac_bind 闸；
        // 抢闸放在昂贵哈希之后、角色校验之前，避免持闸做 CPU 密集计算。
        let _rbac_guard = crate::common::write_guard::acquire_rbac_bind(&self.store).await?;
        // 垂直越权校验（REGRESS-002）
        self.check_vertical_auth_by_user_id(operator_user_id, dto.user_id)
            .await?;

        // b416：清零锁定计数需要用户名。
        let target_user_name = existing.user_name.clone();
        let existing_update_time = existing.update_time;
        // b473：管理员重置口令 = 下发新凭据 = 「改谁能登录」，`sys_user` 台账
        // Governance 覆盖 UPDATE，而此前本入口零 audit。快照不含口令明文
        //（record_change 内部对敏感列统一打码）。
        let before_snapshot =
            crate::common::audit_snapshot::snapshot_or_null(&existing, "reset_user_pwd_before");
        let now = crate::common::datetime::now_naive();
        // b579：显式列 + update_time 快照 CAS；并发重置/改密/删除先提交时落败。
        let user_am = SysUserActiveModel {
            password: Set(Some(hashed)),
            // 批八十四 项 A：管理员重置 = 新口令交付给"下一个知道它的人"，口令年龄归零重算
            pwd_update_time: Set(Some(now)),
            // B4（m20261004_000003）：管理员重置密码 = 下发新初始密码，
            // 标志置回 '1'（用户下次登录被强制改密——开关开启时）
            must_change_pwd: Set(Some("1".to_string())),
            update_time: Set(Some(now)),
            ..Default::default()
        };
        let operator_owned = operator.to_string();
        let user_id = dto.user_id;
        self.db()
            .transaction::<_, SysUserModel, ServiceError>(|txn| {
                let user_am = user_am.clone();
                let before_snapshot = before_snapshot.clone();
                let operator_owned = operator_owned.clone();
                async move {
                    let changed = update_user_if_snapshot_unchanged(
                        txn,
                        user_id,
                        existing_update_time,
                        user_am,
                    )
                    .await?;
                    if changed != 1 {
                        return Err(user_write_miss_error(txn, user_id, false).await?);
                    }
                    let saved = crate::entity::sys_user::Entity::find_by_id(user_id)
                        .filter(crate::common::alive::user_alive_condition())
                        .one(txn)
                        .await?
                        .ok_or_else(|| {
                            ServiceError::conflict(&crate::tr!("error.user.conflict"))
                        })?;
                    let after = crate::common::audit_snapshot::snapshot_or_null(
                        &saved,
                        "reset_user_pwd_after",
                    );
                    crate::service::sys_audit_change_service::record_change(
                        txn,
                        "sys_user",
                        &saved.user_id.to_string(),
                        crate::service::sys_audit_change_service::ACTION_UPDATE,
                        Some(before_snapshot),
                        Some(after),
                        crate::service::sys_audit_change_service::resolve_operator(
                            txn,
                            Some(operator_user_id),
                            Some(operator_owned.as_str()),
                        )
                        .await,
                    )
                    .await?;
                    Ok(saved)
                }
                .boxed()
            })
            .await
            .map_err(|e| match e {
                sea_orm::TransactionError::Transaction(se) => se,
                sea_orm::TransactionError::Connection(db_err) => {
                    tracing::error!(user_id, error = %db_err, "重置用户密码事务连接错误");
                    ServiceError::internal(&crate::tr!("error.common.tx_failed"))
                }
            })?;

        // b416：管理员重置口令 = 该账号已换新凭据，针对**旧口令**的失败锁定不再有任何
        // 意义。此前这条路径不清计数：管理员把新口令交给用户，用户登录仍被
        // 429「密码错误次数过多，请 5 分钟后再试」——而这 5 分钟内旧口令已经不存在，
        // 锁定挡住的只有合法用户。best-effort（清零失败不推翻已落库的重置，记 WARN 留痕，
        // 管理员仍可在登录日志页点「解锁」补救）。
        if let Err(e) = crate::shared_store::lockout::clear_account_lockouts(
            self.store.as_ref(),
            &target_user_name,
        )
        .await
        {
            tracing::warn!(
                user = %target_user_name,
                error = %e,
                "重置密码后清零账号锁定计数失败（口令已落库；账号可能在 TTL 内仍被锁定）"
            );
        }

        Ok(())
    }

    /// 个人中心改密（需校验旧密码，支持 MD5→Argon2 自动升级）
    pub async fn update_user_password(
        &self,
        user_id: i64,
        dto: UserPwdUpdateDto,
        login_ip: &str,
        user_agent: &str,
    ) -> Result<(), ServiceError> {
        crate::common::i18n::validate(&dto)?;

        // R19-1.3：密码复杂度校验（拦截纯数字/纯字母等弱口令）
        validate_password_complexity(&dto.new_password)
            .map_err(|e| ServiceError::bad_request(&e))?;

        // 新旧密码不能相同
        if dto.old_password == dto.new_password {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.user.same_password"
            )));
        }

        let existing = self
            .user_repo
            .base()
            .find_by_id(user_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.user.not_found")))?;
        if existing.del_flag.as_deref() == Some("2") {
            return Err(ServiceError::not_found(&crate::tr!("error.user.not_found")));
        }
        let username = existing.user_name.clone();

        // b624：旧口令再认证与登录 / 锁屏解锁共用**同一枚** `login_fail:{username}` 计数。
        //
        // 改造前这里是"第五条验密路径"：只受令牌桶约束，失败不计数、不写登录日志，
        // 也不受账号锁定约束——拿着一枚被窃会话的攻击者可以在这个端点慢慢猜口令，
        // 猜中即可改密接管账号；管理员在登录日志里看不到任何痕迹，账号锁定也不会触发。
        // 闸门放在 Argon2 之前：已锁定时不再付一次昂贵的哈希（与 unlock 同序）。
        self.ensure_password_recheck_allowed(
            &username,
            existing.tenant_id,
            user_id,
            login_ip,
            user_agent,
        )
        .await?;
        let fail_key = login_fail_key(LOGIN_FAIL_PREFIX, &username);

        // 校验旧密码（支持 MD5→Argon2 自动升级）
        // Argon2 verify 是 CPU 密集型同步操作，用 spawn_blocking 包裹避免阻塞 Tokio runtime（P0-31）
        let old_hashed = existing
            .password
            .as_deref()
            .ok_or_else(|| ServiceError::internal(&crate::tr!("error.user.password_missing")))?
            .to_string();
        let old_password_for_verify = dto.old_password.clone();
        let verify_result = tokio::task::spawn_blocking(move || {
            verify_password_with_upgrade_hint(&old_password_for_verify, &old_hashed)
        })
        .await
        .map_err(|e| {
            tracing::error!("密码验证 spawn_blocking 失败: {}", e);
            ServiceError::internal(&crate::tr!("error.auth.password_verify_failed"))
        })?;
        if !verify_result.is_valid {
            // 记账失败必须 fail-closed：否则"计数写不进去"就等于"锁定不存在"，
            // 攻击者只要让存储报错就能继续无限试（与登录链同一取值方向）。
            let _: i64 = self
                .store
                .incr_with_ttl(&fail_key, u64::try_from(LOGIN_FAIL_TTL).unwrap_or(0))
                .await
                .map_err(|e| {
                    tracing::error!("个人改密失败计数更新失败（fail-closed）: {}", e);
                    ServiceError::new(503, crate::tr!("error.auth.auth_unavailable"))
                })?;
            self.write_login_log_best_effort(
                &username,
                login_ip,
                user_agent,
                "1",
                &crate::tr!("log.auth.update_pwd_failed"),
                existing.tenant_id,
                user_id,
            )
            .await;
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.auth.old_password_wrong"
            )));
        }

        // Argon2 hash 是 CPU 密集型同步操作，用 spawn_blocking 包裹（P0-31）
        let new_password_for_hash = dto.new_password.clone();
        let hashed = tokio::task::spawn_blocking(move || encrypt_password(&new_password_for_hash))
            .await
            .map_err(|e| {
                tracing::error!("密码加密 spawn_blocking 失败: {}", e);
                ServiceError::internal(&crate::tr!("error.common.password_encrypt_failed"))
            })??;
        let existing_update_time = existing.update_time;
        let now = crate::common::datetime::now_naive();
        // b579：显式列 + update_time 快照 CAS；等待验密/哈希期间若发生管理员重置或
        // 并发改密，陈旧提交必须落败，不能把新口令盖回旧口令的升级哈希。
        let user_am = SysUserActiveModel {
            password: Set(Some(hashed)),
            // 批八十四 项 A：用户自设新口令 ⇒ 口令年龄从此刻起算
            pwd_update_time: Set(Some(now)),
            // B4（m20261004_000003）：个人改密成功即清除强制首登改密标志
            // （所有个人改密路径统一经由本函数，标志自然收敛）
            must_change_pwd: Set(Some("0".to_string())),
            update_time: Set(Some(now)),
            ..Default::default()
        };
        let changed =
            update_user_if_snapshot_unchanged(self.db(), user_id, existing_update_time, user_am)
                .await?;
        if changed != 1 {
            return Err(user_write_miss_error(self.db(), user_id, false).await?);
        }

        // 成功后再清零：与登录成功同口径（错 4 次后输对，不应把余额留给下一次手误）。
        // best-effort——口令已经落库，清计数失败只影响下一次的严格度，不应让用户看到失败。
        if let Err(e) = self.store.del(&[fail_key]).await {
            tracing::warn!("个人改密成功后失败计数清除失败（不阻断改密）: {}", e);
        }

        Ok(())
    }

    /// 旧口令重认证闸：与登录/锁屏解锁共用 `login_fail:` 账号配额（b624）。
    ///
    /// 读取口径走 [`fail_count_from_store`]（畸形/负值 fail-closed 按已锁定）；
    /// 存储查询失败返回 503 而非放行——否则"存储故障"就等于"锁定不存在"。
    async fn ensure_password_recheck_allowed(
        &self,
        username: &str,
        tenant_id: i64,
        user_id: i64,
        login_ip: &str,
        user_agent: &str,
    ) -> Result<(), ServiceError> {
        let fail_key = login_fail_key(LOGIN_FAIL_PREFIX, username);
        let (fail_count, malformed) = fail_count_from_store(
            self.store.get(&fail_key).await.map_err(|e| {
                tracing::error!("个人改密失败计数查询失败（fail-closed）: {}", e);
                ServiceError::new(503, crate::tr!("error.auth.auth_unavailable"))
            })?,
            MAX_LOGIN_FAIL_COUNT,
        );
        if malformed {
            tracing::warn!(
                "个人改密失败计数存储值不可解析（或为负），按已锁定处理（fail-closed，TTL 后自动收敛）"
            );
        }
        if fail_count >= MAX_LOGIN_FAIL_COUNT {
            self.write_login_log_best_effort(
                username,
                login_ip,
                user_agent,
                "1",
                &crate::tr!("log.auth.password_locked"),
                tenant_id,
                user_id,
            )
            .await;
            return Err(
                ServiceError::new(429, crate::tr!("error.auth.password_locked")).with_retry_after(
                    crate::shared_store::lockout_retry_after_secs(
                        self.store.as_ref(),
                        &fail_key,
                        LOGIN_FAIL_TTL as u64,
                    )
                    .await,
                ),
            );
        }
        Ok(())
    }

    /// 个人改密的审计落点（best-effort：日志写失败只 WARN，不掩盖 400/429）。
    ///
    /// b624：与 `AuthService::write_login_log_best_effort` 同一张 `sys_logininfor` 表、
    /// 同一组浏览器/OS 解析口径，管理员的「登录日志」页面能看到改密口的失败尝试。
    async fn write_login_log_best_effort(
        &self,
        username: &str,
        login_ip: &str,
        user_agent: &str,
        status: &str,
        msg: &str,
        tenant_id: i64,
        user_id: i64,
    ) {
        let browser = crate::service::auth_service::parse_browser(user_agent);
        let os = crate::service::auth_service::parse_os(user_agent);
        let mut am = sys_logininfor::ActiveModel {
            ..Default::default()
        };
        am.tenant_id = Set(tenant_id);
        am.user_id = Set(user_id);
        am.user_name = Set(Some(username.to_string()));
        am.ipaddr = Set(Some(login_ip.to_string()));
        am.browser = Set(Some(browser));
        am.os = Set(Some(os));
        am.status = Set(Some(status.to_string()));
        am.msg = Set(Some(msg.to_string()));
        am.login_time = Set(Some(crate::common::datetime::now_naive()));
        if let Err(e) = self.logininfor_repo.insert(am).await {
            tracing::warn!(
                username,
                status,
                error = %e,
                "个人改密登录日志写入失败（best-effort，不影响改密结果）"
            );
        }
    }

    /// 启停用户
    ///
    /// 安全校验（REGRESS-002）：垂直越权防护
    /// - 超管保护：不允许停用超级管理员
    /// - 其他 operator：若目标用户当前角色比 operator 更高，拒绝
    pub async fn update_user_status(
        &self,
        user_id: i64,
        status: &str,
        operator: &str,
        operator_user_id: i64,
        operator_tid: i64,
    ) -> Result<(), ServiceError> {
        // R6-VAL-17：状态必须为已登记枚举（"0"=正常 / "1"=停用）。
        // 该接口的 status 直接来自请求体字符串，此前**原样写库**——非法值（如 "9"）会让
        // 「按 status 判定账号可用性」的既有口径失效（登录、列表过滤、统计各判一套）。
        // 注意：本接口是「显式设置状态」，故空串同样属非法（不能像表单那样当作"未提供"）。
        let status = normalize_user_status(Some(status.to_string()))?
            .ok_or_else(|| ServiceError::bad_request(&crate::tr!("error.user.status_invalid")))?;
        let status = status.as_str();

        // 超管保护
        if user_id == SUPER_ADMIN_USER_ID && status == "1" {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.user.admin_disable_forbidden"
            )));
        }

        let existing = self
            .user_repo
            .base()
            .find_by_id(user_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.user.not_found")))?;
        if existing.del_flag.as_deref() == Some("2") {
            return Err(ServiceError::not_found(&crate::tr!("error.user.not_found")));
        }

        // 越权防护：租户管理员不得跨租户启停用户
        if !crate::common::tenant::tenant_allowed(operator_tid, existing.tenant_id) {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }
        // b579：垂直越权判定依赖角色绑定，与 assign_user_roles 共用 rbac_bind 闸；
        // 抢闸后重算角色层级，避免校验与落库之间角色被并发改写。
        let _rbac_guard = crate::common::write_guard::acquire_rbac_bind(&self.store).await?;

        // 垂直越权校验（REGRESS-002）
        self.check_vertical_auth_by_user_id(operator_user_id, user_id)
            .await?;

        let now = crate::common::datetime::now_naive();
        // b416：停用分支要在 `existing` 被移走前留下用户名（锁定计数按用户名分键）。
        let target_user_name = existing.user_name.clone();
        let existing_update_time = existing.update_time;
        // b473：启停 = 「改谁能登录」，`sys_user` 台账登记为 Governance，
        // 而此前本入口的 status 变更**零 audit**（与 edit_user 那条路径不对称）。
        let before_snapshot =
            crate::common::audit_snapshot::snapshot_or_null(&existing, "update_user_status_before");
        // b579：显式列 + update_time 快照 CAS；并发编辑/启停/删除先提交时落败。
        let user_am = SysUserActiveModel {
            status: Set(Some(status.to_string())),
            update_by: Set(Some(operator.to_string())),
            update_time: Set(Some(now)),
            ..Default::default()
        };
        let operator_owned = operator.to_string();
        let _applied: SysUserModel = self
            .db()
            .transaction::<_, SysUserModel, ServiceError>(|txn| {
                let user_am = user_am.clone();
                let before_snapshot = before_snapshot.clone();
                let operator_owned = operator_owned.clone();
                async move {
                    let changed = update_user_if_snapshot_unchanged(
                        txn,
                        user_id,
                        existing_update_time,
                        user_am,
                    )
                    .await?;
                    if changed != 1 {
                        return Err(user_write_miss_error(txn, user_id, false).await?);
                    }
                    let saved = crate::entity::sys_user::Entity::find_by_id(user_id)
                        .filter(crate::common::alive::user_alive_condition())
                        .one(txn)
                        .await?
                        .ok_or_else(|| {
                            ServiceError::conflict(&crate::tr!("error.user.conflict"))
                        })?;
                    // 审计与业务写同事务：留痕失败 ⇒ 整笔回滚，不留"状态已改但无痕"。
                    let after = crate::common::audit_snapshot::snapshot_or_null(
                        &saved,
                        "update_user_status_after",
                    );
                    crate::service::sys_audit_change_service::record_change(
                        txn,
                        "sys_user",
                        &saved.user_id.to_string(),
                        crate::service::sys_audit_change_service::ACTION_UPDATE,
                        Some(before_snapshot),
                        Some(after),
                        crate::service::sys_audit_change_service::resolve_operator(
                            txn,
                            Some(operator_user_id),
                            Some(operator_owned.as_str()),
                        )
                        .await,
                    )
                    .await?;
                    Ok(saved)
                }
                .boxed()
            })
            .await
            .map_err(|e| match e {
                sea_orm::TransactionError::Transaction(se) => se,
                sea_orm::TransactionError::Connection(db_err) => {
                    tracing::error!(user_id, error = %db_err, "启停用户事务连接错误");
                    ServiceError::internal(&crate::tr!("error.common.tx_failed"))
                }
            })?;

        // b104：停用即撤权（`pwd_ver` 递增 + SSO 令牌全量吊销，单一出口），放在服务层
        // 而不是 handler —— 这是**所有**调用方都必须满足的授权边界（auth 中间件不查
        // `sys_user.status`，只改 status 等于把旧令牌留到 TTL）。失败上抛：状态已落库，
        // 重复提交同一请求（幂等）即会重试撤权。判据取结果状态而非跃迁（同 edit_user）。
        if status == "1" {
            self.store
                .revoke_credentials(&user_id.to_string())
                .await
                .map_err(|e| {
                    tracing::error!(
                        user_id,
                        error = %e,
                        "停用用户后会话吊销失败（fail-closed 上抛，可重试）"
                    );
                    ServiceError::internal(&crate::tr!("error.user.status_change_revoke_failed"))
                })?;
            // b416：停用即撤权，顺带清零该账号的登录失败计数。
            //
            // 场景：管理员用"停用再启用"踢掉某人的全部会话（本系统没有单独的"踢全部会话"，
            // 这是常见替代操作）。计数若不清，重新启用后用户只剩 1 次尝试就再次被锁 5 分钟
            // ——而他在停用期间根本不可能失败。窗口本来就短（5 分钟 / TOTP 10 分钟），
            // 清零不构成安全放宽：攻击者等待同窗口即可获得同样的配额。
            // best-effort：状态与撤权都已生效，清零失败只影响"立即重新登录"，记 WARN 留痕。
            if let Err(e) = crate::shared_store::lockout::clear_account_lockouts(
                self.store.as_ref(),
                &target_user_name,
            )
            .await
            {
                tracing::warn!(
                    user = %target_user_name,
                    error = %e,
                    "停用后清零账号锁定计数失败（状态与撤权已生效；重新启用后可能仍被计数锁定）"
                );
            }
        }

        Ok(())
    }

    /// 分配用户角色（事务：先清空再插入，全量覆盖）
    ///
    /// 安全校验（P0-R81-005）：垂直越权防护
    /// - 超管（user_id==1）豁免
    /// - 其他 operator：校验待分配角色是否比 operator 自己角色更高（REGRESS-002：复用通用辅助方法）
    /// - 同时校验目标用户当前角色是否比 operator 更高（P0-H3：防止降级高权限用户）
    pub async fn assign_user_roles(
        &self,
        user_id: i64,
        role_ids: Vec<i64>,
        operator_user_id: i64,
        operator_tid: i64,
        operator_name: &str,
    ) -> Result<(), ServiceError> {
        // 超管保护：禁止修改超级管理员角色绑定
        if user_id == SUPER_ADMIN_USER_ID {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.user.admin_role_forbidden"
            )));
        }

        // b338：角色绑定写入与 `delete_role` 共用一把闸（否则"查无绑定 → 软删 → 提交"与
        // 本入口的"删旧绑定 → 插新绑定"可交错，留下指向已删角色的孤儿行）。
        // 抢闸必须早于下面所有"角色层级/归属"校验——那些校验读的正是父行。
        let _rbac_guard = crate::common::write_guard::acquire_rbac_bind(&self.store).await?;

        // 垂直越权校验（P0-R81-005 / REGRESS-002）：待分配角色不得高于 operator
        self.check_vertical_auth_by_role_ids(operator_user_id, &role_ids)
            .await?;

        // 垂直越权校验（P0-H3）：目标用户当前角色不得高于 operator，防止降级高权限用户
        self.check_vertical_auth_by_user_id(operator_user_id, user_id)
            .await?;

        let existing = self
            .user_repo
            .base()
            .find_by_id(user_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.user.not_found")))?;
        if existing.del_flag.as_deref() == Some("2") {
            return Err(ServiceError::not_found(&crate::tr!("error.user.not_found")));
        }

        // 越权防护：租户管理员不得跨租户为用户分配角色
        if !crate::common::tenant::tenant_allowed(operator_tid, existing.tenant_id) {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }

        // 越权防护（第十批 MT-2 复核发现）：**被授角色本身**也须与 operator 同租户。
        // 原先只校验"目标用户归属"（上一段），漏校验"角色归属"——而 `add_user`/`edit_user`
        // 两条同类路径都已校验（`ensure_roles_tenant_allowed`）⇒ 本路径是唯一缺口：
        // 租户操作者可借此把**平台角色或他租户角色**授给本租户用户，该用户随即按该角色的
        // `sys_role_menu` 获得授权面（跨租户提权 / 越界可见）。
        self.ensure_roles_tenant_allowed(operator_tid, Some(&role_ids))
            .await?;
        // b153 项 1：目标用户的归属就是 `existing.tenant_id`（本入口不改主部门，
        // 所以不存在 edit_user 那种"改完之后归属变了"的分支）。收敛结果必须由下面的
        // 写入消费：只校验不改写，脏关联照样落库，读侧的收窄就变成"用户少了档位"。
        let granted_role_ids = self
            .converge_roles_to_user_tenant(existing.tenant_id, &role_ids)
            .await?;

        let user_role_repo = self.user_role_repo.clone();
        let operator_name = operator_name.to_string();
        self.db()
            .transaction::<_, (), sea_orm::DbErr>(|txn| {
                let role_ids = granted_role_ids.clone();
                let operator_name = operator_name.clone();
                async move {
                    // b473：用户角色集合 diff 必须在变更前读——`sys_user_role` 的改一行
                    // 就等于"谁能访问什么"变了（授权表的信任关系）。审计台账此前把它登记为
                    // Infra 并声称"由 sys_user / sys_role 的写事务同时留痕"，但本入口
                    // 改的是关联表本身、`sys_user` 行一个字段都不动 ⇒ 真机 `sys_audit_change`
                    // 里"谁被加了什么角色"一行都没有（假声明）。
                    let before_role_ids = user_role_repo
                        .find_role_ids_by_user_id_conn(txn, user_id)
                        .await?;
                    // 先删除旧关联（通过 Repository；v5-D12 Group：仅删管理员手授行
                    // source='admin'，保留 SCIM 组联动行——消除回写抖动）
                    user_role_repo
                        .delete_admin_by_user_id_conn(txn, user_id)
                        .await?;
                    // 再写入新关联（幂等抢占式：scim 已有行抢占为 admin，防撞唯一约束）
                    user_role_repo
                        .upsert_admin_grants_conn(txn, user_id, role_ids.clone())
                        .await?;
                    // b473：审计留痕（同事务）。快照以用户行为抬头（记事主），
                    // `_roleIds` 记录授权集合的前后态——只有集合 diff 才答得出
                    // "这次授权加了/减了哪个角色"。
                    let after_role_ids = user_role_repo
                        .find_role_ids_by_user_id_conn(txn, user_id)
                        .await?;
                    let before = crate::common::audit_snapshot::snapshot_with_list(
                        &serde_json::json!({ "userId": user_id }),
                        "_roleIds",
                        &before_role_ids,
                        "assign_user_roles_before",
                    );
                    let after = crate::common::audit_snapshot::snapshot_with_list(
                        &serde_json::json!({ "userId": user_id }),
                        "_roleIds",
                        &after_role_ids,
                        "assign_user_roles_after",
                    );
                    crate::service::sys_audit_change_service::record_change(
                        txn,
                        "sys_user_role",
                        &user_id.to_string(),
                        crate::service::sys_audit_change_service::ACTION_UPDATE,
                        Some(before),
                        Some(after),
                        crate::service::sys_audit_change_service::resolve_operator(
                            txn,
                            Some(operator_user_id),
                            Some(operator_name.as_str()),
                        )
                        .await,
                    )
                    .await?;
                    Ok(())
                }
                .boxed()
            })
            .await?;
        // 用户角色绑定变更，失效该用户的权限缓存
        self.invalidate_perm_cache(user_id).await;

        Ok(())
    }

    /// 登录认证用：按用户名查询（不过滤 del_flag）
    ///
    /// Handler 层根据返回的 del_flag / status 字段判断登录场景：
    /// - None → "用户不存在"
    /// - del_flag == "2" → "账号已删除，请联系管理员"
    /// - status == "1" → "账号已停用，请联系管理员"
    /// - 其他 → 正常进入密码校验
    pub async fn get_user_by_username(
        &self,
        user_name: &str,
    ) -> Result<Option<SysUserModel>, ServiceError> {
        let user = self.user_repo.find_by_user_name(user_name).await?;
        Ok(user)
    }

    /// 登录认证用：按用户名查询未删除用户（del_flag = '0'）
    ///
    /// H-2：登录流程使用此方法，Repository 层已过滤 del_flag='0'，
    /// 调用方无需再判断 `del_flag == "2"`，避免冗余检查。
    /// 返回 None 包含两种语义：用户不存在 / 用户已软删除（统一对外返回"用户名或密码错误"）。
    pub async fn get_active_user_by_username(
        &self,
        user_name: &str,
    ) -> Result<Option<SysUserModel>, ServiceError> {
        let user = self.user_repo.find_active_by_user_name(user_name).await?;
        Ok(user)
    }

    /// 按用户 ID 查询未删除用户（del_flag = '0'），OAuth 绑定校验用
    ///
    /// 返回 None 包含两种语义：用户不存在 / 用户已软删除。
    pub async fn get_active_user_by_username_by_id(
        &self,
        user_id: i64,
    ) -> Result<Option<SysUserModel>, ServiceError> {
        let user = self.user_repo.find_active_by_user_id(user_id).await?;
        Ok(user)
    }

    /// 更新登录信息（login_ip / login_date）
    pub async fn update_login_info(
        &self,
        user_id: i64,
        login_ip: &str,
    ) -> Result<(), ServiceError> {
        self.user_repo.update_login_info(user_id, login_ip).await?;
        Ok(())
    }

    /// 升级密码哈希（MD5→Argon2 迁移用，登录时若检测到旧哈希则自动升级）
    ///
    /// 仅在密码验证成功且 needs_upgrade=true 时调用。
    /// 失败不阻断登录（best-effort），仅记日志。
    pub async fn upgrade_password_hash(
        &self,
        user_id: i64,
        new_hashed: &str,
    ) -> Result<(), ServiceError> {
        let existing = self
            .user_repo
            .base()
            .find_by_id(user_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.user.not_found")))?;
        if existing.del_flag.as_deref() == Some("2") {
            return Err(ServiceError::not_found(&crate::tr!("error.user.not_found")));
        }
        let existing_update_time = existing.update_time;
        // b579：显式列 + 快照 CAS；等待登录验密期间若用户改密/被删除，陈旧哈希升级
        // 必须落败（否则会把新口令覆盖成旧口令的升级哈希）。
        // 批八十四 项 A：**刻意不**刷新 pwd_update_time——本函数只在登录时把 MD5 哈希
        // 原地升级成 Argon2，用户输入的口令一个字没变。在这里刷新等于"登录一次就把
        // 过期时钟归零"，有效期对老用户永久失效。豁免由 pwd_policy 的写站点锁按函数名登记。
        let user_am = SysUserActiveModel {
            password: Set(Some(new_hashed.to_string())),
            update_time: Set(Some(crate::common::datetime::now_naive())),
            ..Default::default()
        };
        let changed =
            update_user_if_snapshot_unchanged(self.db(), user_id, existing_update_time, user_am)
                .await?;
        if changed != 1 {
            return Err(user_write_miss_error(self.db(), user_id, false).await?);
        }
        Ok(())
    }

    /// 更新用户头像
    ///
    /// 将头像文件路径写入 sys_user.avatar 字段
    pub async fn update_avatar(
        &self,
        user_id: i64,
        avatar_path: &str,
    ) -> Result<Option<String>, ServiceError> {
        let existing = self
            .user_repo
            .base()
            .find_by_id(user_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.user.not_found")))?;
        if existing.del_flag.as_deref() == Some("2") {
            return Err(ServiceError::not_found(&crate::tr!("error.user.not_found")));
        }
        // P2 修复: 保存旧 avatar 路径，供 handler 删除旧文件，避免文件系统泄漏
        let old_avatar = existing.avatar.clone();
        let existing_update_time = existing.update_time;
        // b579：显式列 + 快照 CAS；并发头像上传/资料编辑先提交时落败，
        // 避免用旧快照覆盖并发变更或改写已删用户。
        let user_am = SysUserActiveModel {
            avatar: Set(Some(avatar_path.to_string())),
            update_time: Set(Some(crate::common::datetime::now_naive())),
            ..Default::default()
        };
        let changed =
            update_user_if_snapshot_unchanged(self.db(), user_id, existing_update_time, user_am)
                .await?;
        if changed != 1 {
            return Err(user_write_miss_error(self.db(), user_id, false).await?);
        }
        Ok(old_avatar)
    }

    /// 根据 user_id 查询用户所属部门名称（用于在线会话填充 dept_name）
    ///
    /// 流程：sys_user.dept_id → sys_dept.dept_name
    /// 用户或部门不存在/已删除时返回空字符串（不阻断登录流程）
    pub async fn get_dept_name_by_user_id(&self, user_id: i64) -> Result<String, ServiceError> {
        let user = self
            .user_repo
            .base()
            .find_by_id(user_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.user.not_found")))?;
        let Some(dept_id) = user.dept_id else {
            return Ok(String::new());
        };
        let dept = self.dept_repo.base().find_by_id(dept_id).await?;
        match dept {
            Some(d) if d.del_flag.as_deref() != Some("2") => Ok(d.dept_name),
            _ => Ok(String::new()),
        }
    }

    /// 查询用户授权角色信息（对齐前端 UserAuthRoleResult）
    ///
    /// 返回用户信息 + 全部可用角色列表（前端用于勾选用户已绑定的角色）
    /// 多租户：`tenant_scope` 透传至角色查询，避免跨租户枚举他人角色。
    pub async fn get_auth_role(
        &self,
        user_id: i64,
        operator_user_id: i64,
        tenant_scope: Option<i64>,
    ) -> Result<UserAuthRoleVo, ServiceError> {
        // 超管用户保护：禁止查看超管用户的授权信息（防止信息收集）
        if user_id == SUPER_ADMIN_USER_ID && operator_user_id != SUPER_ADMIN_USER_ID {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.user.admin_role_forbidden"
            )));
        }

        // 垂直越权校验：operator 不得查看比自己更高优先级用户的授权信息
        self.check_vertical_auth_by_user_id(operator_user_id, user_id)
            .await?;

        let user = self
            .user_repo
            .base()
            .find_by_id(user_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.user.not_found")))?;
        if user.del_flag.as_deref() == Some("2") {
            return Err(ServiceError::not_found(&crate::tr!("error.user.not_found")));
        }

        // b329（同 b328 get_user_form_data 的读侧租户边界）：上方
        // `check_vertical_auth_by_user_id` 只判**角色优先级**（垂直越权），与租户
        // 归属是两件事——租户 A 管理员优先级高于租户 B 用户时能通过，随后便能读到
        // 他租用户的（掩码后）手机号/邮箱与真实 role_ids。`edit_user`/`delete_user`
        // 与本文件 get_user_form_data 都已有这条判据，授权回显读侧是唯一漏网点。
        // 平台操作者（tenant_scope=None）走 unwrap_or(0)，tenant_allowed(0, x) 恒真。
        // 与"不存在"同形回 404，不泄漏"这个 id 属于别的租户"。
        if !crate::common::tenant::tenant_allowed(tenant_scope.unwrap_or(0), user.tenant_id) {
            return Err(ServiceError::not_found(&crate::tr!("error.user.not_found")));
        }

        // 查询全部未删除角色（通过 Repository，按租户过滤），并按 sys_user_role
        // 关联行填充 flag（已授权标记）——前端 authRole 页按 row.flag 预勾选
        let all_roles: Vec<SysRoleModel> = self.role_repo.find_active_all(tenant_scope).await?;
        let user_role_ids = self
            .user_role_repo
            .find_role_ids_by_user_ids(&[user_id])
            .await?
            .remove(&user_id)
            .unwrap_or_default();
        let roles_with_flag: Vec<SysRoleWithFlagVo> = all_roles
            .into_iter()
            .map(|role| SysRoleWithFlagVo {
                flag: user_role_ids.contains(&role.role_id),
                role,
            })
            .collect();

        // M1 脱敏影响面补齐（字段级权限 M2 登记）：authRole VO 内嵌 user 的
        // phonenumber/email 按三口径掩码（本人查自己 / 超管 → 原值；其它 → 掩码）。
        // 口径与 get_user_form_data 一致：本接口是**编辑回显面**（前端勾选角色时
        // 带出用户信息），不参与 M2 列表裁剪，但掩码必须补齐——此前该出口裸奔原值。
        let mut user = user;
        let op_is_super = self.viewer_is_super(operator_user_id).await;
        if should_mask_pii(Some(operator_user_id), user.user_id, op_is_super) {
            mask_user_pii_in_place(&mut user);
        }

        Ok(UserAuthRoleVo {
            user,
            roles: roles_with_flag,
        })
    }

    // ==================== 内部辅助方法 ====================

    /// 批量导入用户（B3）
    ///
    /// 流程：解析 xlsx → 逐行结构校验（纯函数）→ 唯一性 / 部门存在性校验
    /// → 事务内批量写入。任一行失败不中断整批，仅将该行计入 error_list 回显前端。
    pub async fn import_users(
        &self,
        xlsx_bytes: Vec<u8>,
        update_support: bool,
        operator: &str,
        operator_user_id: i64,
        operator_tid: i64,
        default_password: &str,
    ) -> Result<ImportResultVo, ServiceError> {
        use std::collections::{HashMap, HashSet};

        // 阶段 1：解析 + 结构校验（b225 行数硬顶 / b283 表头名校验；与异步预检共用
        // [`parse_and_validate_import_rows`] 单一判据，避免两处校验严格度漂移）。
        let (valid_rows, mut error_list) = parse_and_validate_import_rows(&xlsx_bytes)?;
        if valid_rows.is_empty() {
            return Ok(ImportResultVo {
                success: 0,
                error_list,
            });
        }

        // 阶段 2：批量收集需要查询的部门名 / 登录名，一次性读取减少 RTT
        let dept_names: HashSet<String> = valid_rows
            .iter()
            .filter_map(|r| r.dept_name.as_deref().map(str::trim))
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        let login_names: HashSet<String> = valid_rows
            .iter()
            .map(|r| r.login_name.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        // 部门候选：(名字, dept_id, tenant_id)（仅取未删除且精确同名）
        // 多租户 Phase 2：租户归属单一来源 = sys_dept.tenant_id，随部门一次读回避免逐行查库
        //
        // b71 N+1 治理：原实现"每个部门名一次 LIKE 点查"（千行导入 = 千次往返）。改为
        // 一次加载未删除部门后内存精确匹配。b225：加载范围按**操作者可见租户**收窄
        // （`tenant_scope`），且保留全部同名命中交给 `resolve_import_target` 判歧义——
        // 原来 `find_active_all(None)` + `or_insert`（先到先赢）会把用户静默写进别的租户。
        let mut dept_candidates: Vec<(String, i64, i64)> = Vec::new();
        if !dept_names.is_empty() {
            let scope = crate::common::tenant::tenant_scope(operator_tid);
            let depts = self.dept_repo.find_active_all(scope).await?;
            for dept in depts {
                let trimmed = dept.dept_name.trim();
                if dept_names.contains(trimmed) {
                    dept_candidates.push((trimmed.to_string(), dept.dept_id, dept.tenant_id));
                }
            }
        }

        // 登录名 → 是否已存在（未删除口径，del_flag = '0'，与逐行点查历史语义一致）
        // b71 N+1 治理：一次 `is_in` 批查替代逐登录名点查
        let login_name_list: Vec<String> = login_names.iter().cloned().collect();
        let existing_users: HashMap<String, SysUserModel> = self
            .user_repo
            .find_active_by_user_names(&login_name_list)
            .await?
            .into_iter()
            .map(|u| (u.user_name.clone(), u))
            .collect();

        // b349：邮箱占用预检——与 [`Self::ensure_email_available`] 同一谓词
        // （`find_email_owners` 含软删行，即 OAuth 自动建号判 email_conflict 的
        // 受害读侧谓词）。原实现只批内查重 login_name，email 无批内去重、无占用
        // 预检：持 `system:user:import` 即可把他人/第三方身份的邮箱写进新账号，
        // 此后该邮箱的 OAuth 自动建号被 `email_conflict` 永久阻断且不可自修复
        // （b347 五面收口的漏网第六面）。命中行走 error_list 回显，不中断整批。
        let import_emails: Vec<String> = valid_rows
            .iter()
            .filter_map(|r| {
                r.email
                    .as_deref()
                    .map(str::trim)
                    .filter(|e| !e.is_empty())
                    .map(str::to_string)
            })
            .collect();
        let email_owners: HashMap<String, i64> =
            self.user_repo.find_email_owners(&import_emails).await?;

        // b283（P1）：批量导入的**更新分支**与单条 `edit_user` 的防护口径对齐。
        // 旧实现只有"跨租户"一条判断，缺单条入口已有的两条：① 平台超管保护
        // （admin_disable/admin_role/admin_post）；② 垂直越权（目标角色优先级高于
        // 操作者 ⇒ 403）。后果：持 `system:user:import` 的租户操作者可用一份 xlsx
        // 把比自己更高的用户（含平台超管）停用或搬走部门，绕开单条入口。
        // 平台操作者（operator_tid == 0）按既有语义不受租户层级约束（与 ensure_* 的
        // tid=0 放行同口径）；读取失败一律上抛（fail-closed，不得当成"无需校验"）。
        // 目标用户角色集**始终**预取：超管保护对平台操作者也成立（与 edit_user 一致）。
        // `op_min` 三态：None=平台操作者（不做层级比较）；Some(None)=租户操作者但无角色
        // （safe-fail：不得管理任何有角色的用户）；Some(Some)=租户操作者的最高优先级 role_sort。
        let target_user_ids: Vec<i64> = existing_users.values().map(|u| u.user_id).collect();
        let user_roles = self
            .user_role_repo
            .find_role_ids_by_user_ids(&target_user_ids)
            .await?;
        let mut role_ids: Vec<i64> = user_roles.values().flatten().copied().collect();
        role_ids.sort_unstable();
        role_ids.dedup();
        let roles = self.role_repo.find_by_ids(&role_ids).await?;
        let op_min: Option<Option<i32>> = if operator_tid == 0 {
            None
        } else {
            let op_roles = self.role_repo.find_by_user_id(operator_user_id).await?;
            Some(op_roles.iter().map(|r| r.role_sort).min())
        };

        // 阶段 3：逐行做唯一性/部门/状态解析，生成待插入 DTO 或累积错误
        // update_support=true 时，已存在的用户走更新（仅更新资料字段，不重置密码/角色）
        #[derive(Clone)]
        struct PendingInsert {
            row_num: u32,
            dept_id: Option<i64>,
            tenant_id: i64,
            user_name: String,
            nick_name: String,
            phonenumber: Option<String>,
            email: Option<String>,
            sex: Option<String>,
            status: String,
        }
        let mut to_insert: Vec<PendingInsert> = Vec::new();
        let mut to_update: Vec<(i64, Option<chrono::NaiveDateTime>, PendingInsert)> = Vec::new();
        let mut seen_login: HashSet<String> = HashSet::new();
        let mut seen_email: HashSet<String> = HashSet::new();

        for row in valid_rows {
            let login = row.login_name.trim().to_string();
            // 批内重复登录名：仅保留首行，其余报错
            if !seen_login.insert(login.clone()) {
                error_list.push(ImportErrorItem {
                    row_num: row.row_num,
                    error: crate::tr!("error.user.import_duplicate_in_file"),
                });
                continue;
            }
            let row_email = row
                .email
                .as_deref()
                .map(str::trim)
                .filter(|e| !e.is_empty())
                .map(str::to_string);
            // 批内重复 email：同文件两行填同一邮箱会让两个账号同邮箱落库
            //（sys_user.email 无唯一索引），第二行起报错（与 seen_login 同构）
            if let Some(e) = row_email.as_ref()
                && !seen_email.insert(e.clone())
            {
                error_list.push(ImportErrorItem {
                    row_num: row.row_num,
                    error: crate::tr!("error.user.import_email_duplicate_in_file"),
                });
                continue;
            }
            // "部门名称留空"对**新增**与**更新**是两种语义：
            // - 新增：归操作者租户（主部门非必填）；
            // - 更新（updateSupport）：维持该用户现有部门与租户——登录名全局唯一，身份已经确定，
            //   "不填部门"只能读成"不改部门"。否则平台管理员重传租户用户时会被
            //   "已存在 + 租户不一致"挡住（b201 的"修正后重传"闭环对租户用户走不通）。
            let dept_name = row
                .dept_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let (dept_id, row_tenant_id) = if dept_name.is_none()
                && let Some(existing_user) = existing_users.get(&login).filter(|_| update_support)
            {
                if !crate::common::tenant::tenant_allowed(operator_tid, existing_user.tenant_id) {
                    error_list.push(ImportErrorItem {
                        row_num: row.row_num,
                        error: crate::tr!("error.common.forbidden"),
                    });
                    continue;
                }
                (existing_user.dept_id, existing_user.tenant_id)
            } else {
                match resolve_import_target(
                    operator_tid,
                    row.dept_name.as_deref(),
                    &dept_candidates,
                ) {
                    Ok(v) => v,
                    Err(ImportTargetError::DeptNotFound) => {
                        error_list.push(ImportErrorItem {
                            row_num: row.row_num,
                            error: crate::tr!(
                                "error.user.import_dept_not_found",
                                name = row.dept_name.as_deref().unwrap_or("").trim()
                            ),
                        });
                        continue;
                    }
                    Err(ImportTargetError::DeptAmbiguous(tids)) => {
                        error_list.push(ImportErrorItem {
                            row_num: row.row_num,
                            error: crate::tr!(
                                "error.user.import_dept_ambiguous",
                                name = row.dept_name.as_deref().unwrap_or("").trim(),
                                tids = tids
                                    .iter()
                                    .map(|t| t.to_string())
                                    .collect::<Vec<_>>()
                                    .join(", ")
                                    .as_str()
                            ),
                        });
                        continue;
                    }
                }
            };
            // 越权防护：该行归属租户必须与 operator 同租户，否则仅该行失败、不中断整批
            if !crate::common::tenant::tenant_allowed(operator_tid, row_tenant_id) {
                error_list.push(ImportErrorItem {
                    row_num: row.row_num,
                    error: crate::tr!("error.common.forbidden"),
                });
                continue;
            }
            // b349：邮箱占用判定（谓词同 ensure_email_available）。更新分支放行
            // "owner 就是本行用户"的行（= 改回自己现有邮箱，与 edit_user 的
            // except_user_id 同语义），其余命中一律回显报错不中断整批。
            if let Some(e) = row_email.as_ref()
                && let Some(&owner_id) = email_owners.get(e)
                && existing_users
                    .get(&login)
                    .map(|u| u.user_id)
                    .is_none_or(|own| own != owner_id)
            {
                error_list.push(ImportErrorItem {
                    row_num: row.row_num,
                    error: crate::tr!("error.user.import_email_occupied"),
                });
                continue;
            }

            let pending = PendingInsert {
                row_num: row.row_num,
                dept_id,
                tenant_id: row_tenant_id,
                user_name: login.clone(),
                nick_name: row.nick_name.trim().to_string(),
                phonenumber: row
                    .phonenumber
                    .as_deref()
                    .map(|p| p.trim().to_string())
                    .filter(|p| !p.is_empty()),
                email: row
                    .email
                    .as_deref()
                    .map(|e| e.trim().to_string())
                    .filter(|e| !e.is_empty()),
                sex: row.sex,
                status: row.status,
            };

            if let Some(existing) = existing_users.get(&login) {
                if update_support {
                    // 跨租户更新防护：已存在用户归属租户必须与本行目标租户一致，
                    // 否则拒绝该行（禁止借批量导入把其它租户的用户"搬运"到本租户）
                    if existing.tenant_id != row_tenant_id {
                        error_list.push(ImportErrorItem {
                            row_num: row.row_num,
                            error: crate::tr!("error.user.name_duplicate"),
                        });
                        continue;
                    }
                    // b283：超管保护**始终**生效（平台操作者同样不得改超管）；
                    // 角色层级比较只在租户操作者时进行（平台操作者是层级顶端）。
                    {
                        let target_role_ids: Vec<i64> = user_roles
                            .get(&existing.user_id)
                            .cloned()
                            .unwrap_or_default();
                        let target_roles: Vec<&crate::entity::sys_role::Model> = roles
                            .iter()
                            .filter(|r| target_role_ids.contains(&r.role_id))
                            .collect();
                        let target_sorts: Vec<i32> =
                            target_roles.iter().map(|r| r.role_sort).collect();
                        let decision = if existing.user_id == SUPER_ADMIN_USER_ID
                            || target_roles.iter().any(|r| r.is_platform_super_admin())
                        {
                            ImportUpdateDeny::SuperAdmin
                        } else {
                            match op_min {
                                None => ImportUpdateDeny::Allow,
                                Some(op) => import_update_denied(op, &target_sorts, false),
                            }
                        };
                        match decision {
                            ImportUpdateDeny::Allow => {}
                            ImportUpdateDeny::SuperAdmin => {
                                error_list.push(ImportErrorItem {
                                    row_num: row.row_num,
                                    error: crate::tr!("error.user.import_admin_forbidden"),
                                });
                                continue;
                            }
                            ImportUpdateDeny::HigherRole => {
                                error_list.push(ImportErrorItem {
                                    row_num: row.row_num,
                                    error: crate::tr!("error.user.higher_role_forbidden"),
                                });
                                continue;
                            }
                        }
                    }
                    to_update.push((existing.user_id, existing.update_time, pending));
                } else {
                    error_list.push(ImportErrorItem {
                        row_num: row.row_num,
                        error: crate::tr!("error.user.name_duplicate"),
                    });
                }
            } else {
                to_insert.push(pending);
            }
        }

        // 阶段 4：事务内批量写入（插入新用户 + 更新已存在用户资料）
        // 密码 hash 为 CPU 密集型同步操作，先行一次阿甘 hash 经 spawn_blocking 完成，
        // 结果在事务内复用（所有新用户共享同一初始密码 hash），避免阻塞 Tokio worker。
        let password_for_hash = default_password.to_string();
        let hashed = tokio::task::spawn_blocking(move || encrypt_password(&password_for_hash))
            .await
            .map_err(|e| {
                tracing::error!("密码加密 spawn_blocking 失败: {}", e);
                ServiceError::internal(&crate::tr!("error.common.password_encrypt_failed"))
            })??;
        let inserted_count = {
            let user_repo = self.user_repo.clone();
            let tenant_service = self.tenant_service.clone();
            let now = crate::common::datetime::now_naive();
            let created_by = operator.to_string();
            self.db()
                .transaction::<_, (i64, Vec<ImportErrorItem>, Vec<i64>), sea_orm::DbErr>(|txn| {
                    let to_insert = to_insert.clone();
                    let mut to_update = to_update.clone();
                    let hashed = hashed.clone();
                    async move {
                        let mut count = 0i64;
                        let mut quota_errors: Vec<ImportErrorItem> = Vec::new();
                        let mut row_errors: Vec<ImportErrorItem> = Vec::new();
                        // b104/b579：仅对 CAS 成功且确实落入停用态的行收集撤权集合，
                        // 冲突/已删行未更新成功，不得基于陈旧快照把目标踢下线。
                        let mut deactivated_user_ids: Vec<i64> = Vec::new();

                        // 多租户配额（§27.4）：按租户分组，每组仅加锁/计数一次；
                        // 超限行不落库、逐行回显错误（不中断整批导入）。
                        let mut groups: Vec<(i64, Vec<PendingInsert>)> = Vec::new();
                        for p in to_insert {
                            match groups.iter_mut().find(|(tid, _)| *tid == p.tenant_id) {
                                Some((_, rows)) => rows.push(p),
                                None => groups.push((p.tenant_id, vec![p])),
                            }
                        }

                        for (tid, rows) in groups {
                            let availability = tenant_service
                                .lock_and_available_quota_txn(txn, tid)
                                .await?;
                            let (remaining, limit, unavailable) = match availability {
                                crate::service::sys_tenant_service::TenantQuotaAvailability::Unlimited => {
                                    (usize::MAX, 0u64, false)
                                }
                                crate::service::sys_tenant_service::TenantQuotaAvailability::Limited {
                                    limit,
                                    remaining,
                                } => (remaining as usize, limit, false),
                                crate::service::sys_tenant_service::TenantQuotaAvailability::Unavailable => {
                                    (0, 0, true)
                                }
                            };
                            for (idx, p) in rows.into_iter().enumerate() {
                                if unavailable {
                                    quota_errors.push(ImportErrorItem {
                                        row_num: p.row_num,
                                        error: crate::tr!("error.tenant.disabled"),
                                    });
                                    continue;
                                }
                                if idx >= remaining {
                                    quota_errors.push(ImportErrorItem {
                                        row_num: p.row_num,
                                        error: crate::tr!(
                                            "error.tenant.account_quota_exceeded",
                                            max = limit
                                        ),
                                    });
                                    continue;
                                }
                                let am = SysUserActiveModel {
                                    dept_id: Set(p.dept_id),
                                    tenant_id: Set(p.tenant_id),
                                    user_name: Set(p.user_name),
                                    nick_name: Set(p.nick_name),
                                    phonenumber: Set(p.phonenumber.clone()),
                                    // b430：导入表没有地区列，手机号按缺省地区（CN）解释
                                    // ⇒ 地区一并落库，否则这行是「有号码没区码」的半截状态
                                    country_code: Set(
                                        p.phonenumber
                                            .as_ref()
                                            .map(|_| DEFAULT_PHONE_REGION.to_string()),
                                    ),
                                    email: Set(p.email),
                                    sex: Set(p.sex),
                                    password: Set(Some(hashed.clone())),
                                    // 批八十四 项 A：导入用的是 `sys.user.initPassword` 共享初始口令
                                    // （管理员下发、用户可知）⇒ 与 add_user 完全同口径：标记待改 +
                                    // 记口令年龄。此前注释声称"同口径"却没写 must_change_pwd，
                                    // 强改密开关对导入账号静默不生效（假入口的反方向缺口）。
                                    must_change_pwd: Set(Some("1".to_string())),
                                    pwd_update_time: Set(Some(now)),
                                    status: Set(Some(p.status)),
                                    del_flag: Set(Some("0".to_string())),
                                    create_by: Set(Some(created_by.clone())),
                                    create_time: Set(Some(now)),
                                    update_by: Set(Some(created_by.clone())),
                                    update_time: Set(Some(now)),
                                    ..Default::default()
                                };
                                user_repo.base().insert_conn(txn, am).await?;
                                count += 1;
                            }
                        }
                        for (user_id, snapshot_update_time, p) in to_update.drain(..) {
                            let row_num = p.row_num;
                            let row_was_disabled = p.status == "1";
                            let am = SysUserActiveModel {
                                user_id: Set(user_id),
                                dept_id: Set(p.dept_id),
                                tenant_id: Set(p.tenant_id),
                                nick_name: Set(p.nick_name),
                                phonenumber: Set(p.phonenumber.clone()),
                                country_code: Set(
                                    p.phonenumber
                                        .as_ref()
                                        .map(|_| DEFAULT_PHONE_REGION.to_string()),
                                ),
                                email: Set(p.email),
                                sex: Set(p.sex),
                                status: Set(Some(p.status)),
                                update_by: Set(Some(created_by.clone())),
                                update_time: Set(Some(now)),
                                ..Default::default()
                            };
                            // b579：导入更新与单条编辑同口径走 update_time 快照 CAS +
                            // 存活过滤；若预读后目标被并发编辑/删除，本行计入 error_list
                            // 而不覆盖对方，也不计入 success。
                            let changed = update_user_if_snapshot_unchanged(
                                txn,
                                user_id,
                                snapshot_update_time,
                                am,
                            )
                            .await?;
                            if changed != 1 {
                                let error = match classify_user_write_miss(txn, user_id).await? {
                                    UserWriteMiss::Conflict => crate::tr!("error.user.conflict"),
                                    UserWriteMiss::NotFound => {
                                        crate::tr!("error.user.not_found")
                                    }
                                };
                                row_errors.push(ImportErrorItem { row_num, error });
                                continue;
                            }
                            count += 1;
                            if row_was_disabled {
                                deactivated_user_ids.push(user_id);
                            }
                        }
                        quota_errors.extend(row_errors);
                        Ok((count, quota_errors, deactivated_user_ids))
                    }
                    .boxed()
                })
                .await?
        };
        let (inserted_count, quota_errors, deactivated_user_ids) = inserted_count;
        error_list.extend(quota_errors);

        // b104：导入把既有用户改成停用 ⇒ 撤权与单条入口同口径（失败上抛；导入是幂等覆盖，
        // 重跑同一份文件即会重试）。新插入行不在本集合内——它们没有既有会话。
        for uid in &deactivated_user_ids {
            self.store
                .revoke_credentials(&uid.to_string())
                .await
                .map_err(|e| {
                    tracing::error!(
                        user_id = *uid,
                        error = %e,
                        "批量导入停用用户后会话吊销失败（fail-closed 上抛，可重试）"
                    );
                    ServiceError::internal(&crate::tr!("error.user.status_change_revoke_failed"))
                })?;
        }

        Ok(ImportResultVo {
            success: inserted_count as u32,
            error_list,
        })
    }

    /// 查询用户的角色 ID 列表
    async fn get_role_ids_by_user_id(&self, user_id: i64) -> Result<Vec<i64>, ServiceError> {
        let user_roles = self.user_role_repo.find_by_user_id(user_id).await?;
        let role_ids: Vec<i64> = user_roles.into_iter().map(|ur| ur.role_id).collect();
        Ok(role_ids)
    }

    /// 查询用户的岗位 ID 列表
    async fn get_post_ids_by_user_id(&self, user_id: i64) -> Result<Vec<i64>, ServiceError> {
        let user_posts = self.user_post_repo.find_by_user_id(user_id).await?;
        let post_ids: Vec<i64> = user_posts.into_iter().map(|up| up.post_id).collect();
        Ok(post_ids)
    }
}

/// b579：用户行快照 CAS 落败后的状态分类。
pub(crate) enum UserWriteMiss {
    /// 存活行仍存在 ⇒ 并发修改导致 409。
    Conflict,
    /// 行不存在或已软删（`del_flag='2'`）⇒ 404。
    NotFound,
}

/// b579：重读用户行区分「并发冲突」与「已删除」。
///
/// 调用方必须只在条件 UPDATE 影响行数 != 1 时调用——用权威重读裁决 409/404，
/// 避免把并发覆盖写成成功，也避免把软删目标错误报成冲突。
pub(crate) async fn classify_user_write_miss(
    conn: &impl ConnectionTrait,
    user_id: i64,
) -> Result<UserWriteMiss, sea_orm::DbErr> {
    let latest = crate::entity::sys_user::Entity::find_by_id(user_id)
        .one(conn)
        .await?;
    Ok(match latest {
        Some(row) if row.del_flag.as_deref() != Some("2") => UserWriteMiss::Conflict,
        _ => UserWriteMiss::NotFound,
    })
}

/// b579：单条用户写入口的冲突错误构造（批量删除沿用带 ID 的 404 文案）。
async fn user_write_miss_error(
    conn: &impl ConnectionTrait,
    user_id: i64,
    include_id_in_not_found: bool,
) -> Result<ServiceError, sea_orm::DbErr> {
    Ok(match classify_user_write_miss(conn, user_id).await? {
        UserWriteMiss::Conflict => ServiceError::conflict(&crate::tr!("error.user.conflict")),
        UserWriteMiss::NotFound => {
            if include_id_in_not_found {
                ServiceError::not_found(&format!(
                    "{}: {}",
                    crate::tr!("error.user.not_found"),
                    user_id
                ))
            } else {
                ServiceError::not_found(&crate::tr!("error.user.not_found"))
            }
        }
    })
}

/// b579：用户行显式列 + 快照 CAS。
///
/// 仅在目标行仍存活（`del_flag` 为 NULL 或非 `'2'`，复用全仓 `user_alive_condition`）
/// 且 `update_time` 与读取快照一致（含 NULL 快照）时落笔，返回影响行数供调用方裁决
/// 409 冲突 / 404 已删。`update_many` 不触发实体 `before_save`，调用方必须显式 Set
/// 新的 `update_time` 以推进下一次 CAS 版本。
pub(crate) async fn update_user_if_snapshot_unchanged(
    conn: &impl ConnectionTrait,
    user_id: i64,
    snapshot_update_time: Option<chrono::NaiveDateTime>,
    am: SysUserActiveModel,
) -> Result<u64, sea_orm::DbErr> {
    let mut query = crate::entity::sys_user::Entity::update_many()
        .set(am)
        .filter(UserColumn::UserId.eq(user_id))
        .filter(crate::common::alive::user_alive_condition());
    query = match snapshot_update_time {
        Some(t) => query.filter(UserColumn::UpdateTime.eq(t)),
        None => query.filter(UserColumn::UpdateTime.is_null()),
    };
    Ok(query.exec(conn).await?.rows_affected)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// b624：改密闸的行为测试（不是形状锁）——5 次失败后必须 429 且带 Retry-After，
    /// 畸形计数按已锁定处理，清零后恢复放行。
    #[tokio::test]
    async fn password_recheck_gate_locks_at_threshold_and_recovers_after_clear() {
        let path = std::env::temp_dir().join(format!(
            "b624_pwd_gate_{}.db",
            uuid::Uuid::new_v4().simple()
        ));
        let url = format!(
            "sqlite://{}?mode=rwc",
            path.to_string_lossy().replace('\\', "/")
        );
        let db = sea_orm::Database::connect(&url)
            .await
            .expect("连接临时测试库失败");
        crate::initialize::schema::create_shared_store_tables(&db)
            .await
            .expect("建共享态表失败");
        let store = Arc::new(crate::shared_store::local_store::LocalStore::new(
            db.clone(),
        ));
        let svc = SysUserService::new(db.clone(), store.clone());
        let key = login_fail_key(LOGIN_FAIL_PREFIX, "ProbeUser");

        // 未失败：放行
        svc.ensure_password_recheck_allowed("ProbeUser", 0, 1, "127.0.0.1", "UA")
            .await
            .expect("零失败必须放行");

        // 4 次仍放行，第 5 次达到阈值即锁（与登录链 `>= MAX` 同口径）
        for _ in 0..(MAX_LOGIN_FAIL_COUNT - 1) {
            let _: i64 = store
                .incr_with_ttl(&key, LOGIN_FAIL_TTL as u64)
                .await
                .unwrap();
        }
        svc.ensure_password_recheck_allowed("ProbeUser", 0, 1, "127.0.0.1", "UA")
            .await
            .expect("未达上限必须放行");
        let _: i64 = store
            .incr_with_ttl(&key, LOGIN_FAIL_TTL as u64)
            .await
            .unwrap();
        let err = svc
            .ensure_password_recheck_allowed("ProbeUser", 0, 1, "127.0.0.1", "UA")
            .await
            .expect_err("达到上限必须拒绝");
        assert_eq!(err.code, 429, "锁定必须是 429（前端据此起倒计时）");
        let retry = err.retry_after.expect("429 必须带 Retry-After");
        assert!(
            (1..=LOGIN_FAIL_TTL as u64).contains(&retry),
            "Retry-After 必须落在窗口内: {retry}"
        );

        // 畸形值 fail-closed：当成已锁定，而不是"从未失败"
        store.set_ex(&key, "not-a-number", 60).await.unwrap();
        let malformed = svc
            .ensure_password_recheck_allowed("ProbeUser", 0, 1, "127.0.0.1", "UA")
            .await
            .expect_err("畸形计数必须按已锁定处理");
        assert_eq!(malformed.code, 429);

        // 管理员解锁/成功改密走的清零出口：恢复放行
        store.del(&[key]).await.unwrap();
        svc.ensure_password_recheck_allowed("ProbeUser", 0, 1, "127.0.0.1", "UA")
            .await
            .expect("清零后必须放行");

        drop(svc);
        drop(store);
        drop(db);
        let _ = std::fs::remove_file(path);
    }

    /// 数据规则上下文里的部门子树读取：返回"没有上抛"的调用点个数。
    ///
    /// 判据必须**逐点**查而不是"文件里出现过 `.await?`"——存在一处上抛不能证明另一处也上抛
    /// （b134 的"存在一次 ≠ 每个入口"）。文本先剔注释行、再把换行压平，
    /// 于是 rustfmt 怎么折行都不影响结论（⑰"只能判语义不能判字节"）。
    fn subtree_reads_that_do_not_propagate(text: &str) -> usize {
        let flat: String = text
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join(" ")
            .chars()
            .map(|c| if c.is_whitespace() { ' ' } else { c })
            .collect();
        let needle = "find_descendant_ids(";
        let mut bad = 0usize;
        let mut from = 0usize;
        while let Some(rel) = flat[from..].find(needle) {
            let abs = from + rel;
            let window: String = flat[abs..].chars().take(60).collect();
            if !window.contains(".await?") {
                bad += 1;
            }
            from = abs + needle.len();
        }
        bad
    }

    /// b144 A3：子树读失败不得折成"空集合"——空集合会让 `build_conditions` 跳过整条
    /// 部门维度规则（`current_dept_children.is_empty() ⇒ continue`），即**可见面变宽**。
    #[test]
    fn data_rule_dept_subtree_reads_propagate_failures() {
        use crate::common::prod_scan::{Scan, prod_file};
        let text = prod_file("src/service/sys_user_service.rs", &Scan::default()).text();
        let sites = text.matches("find_descendant_ids(").count();
        assert!(
            sites >= 3,
            "采集面必须覆盖两处规则上下文 + 一处闸门判定，实际 {sites}"
        );
        assert_eq!(
            subtree_reads_that_do_not_propagate(&text),
            0,
            "每一处子树读取都必须上抛（折成空集合 = DB 抖动时放宽数据权限）"
        );

        // 活性正控：缺陷形状必须被这条判据抓到，否则它是虚锁
        let defective = "let c = self.dept_repo find_descendant_ids(d) await unwrap_or_default();";
        assert_eq!(subtree_reads_that_do_not_propagate(defective), 1);
        // 反证：合规形状不得报
        let compliant = "let c = self.dept_repo find_descendant_ids(d) .await?;";
        assert_eq!(subtree_reads_that_do_not_propagate(compliant), 0);
    }

    // ---------- R6-VAL-16 / R6-VAL-17：性别 / 状态归一化 + 枚举校验 ----------
    //
    // 可证伪性：修复前 `dto.sex` / `dto.status` 是 `#[garde(skip)]` 自由字符串并被**原样写库**，
    // 故下列"非法值必须 400"的断言在旧实现下不可能通过（旧实现没有这条校验路径）。

    #[test]
    fn test_normalize_sex_accepts_registered_enum_only() {
        for ok in ["0", "1", "2"] {
            assert_eq!(
                normalize_sex(Some(ok.to_string())).expect("已登记取值应放行"),
                Some(ok.to_string())
            );
        }
        // 空 / 纯空白 / None ⇒ 视为"未提供"（不写库）
        assert_eq!(normalize_sex(None).unwrap(), None);
        assert_eq!(normalize_sex(Some(String::new())).unwrap(), None);
        assert_eq!(normalize_sex(Some("   ".to_string())).unwrap(), None);
        // 两端空白应被 trim 后判定（" 1 " ⇒ Some("1")）
        assert_eq!(
            normalize_sex(Some(" 1 ".to_string())).unwrap(),
            Some("1".to_string())
        );
        // 非法取值一律 400
        for bad in ["9", "male", "M", "男", "-1", "0.0"] {
            let err = normalize_sex(Some(bad.to_string()))
                .expect_err(&format!("{bad:?} 非法取值必须被拒绝"));
            assert_eq!(err.code, 400, "{bad:?} 应返回 400");
        }
    }

    /// R6-VAL-13 复核：`nick_name` 是 `Option<String>` 且带 `#[garde(length(min = 2, max = 30))]`，
    /// 而 garde 对 `Option<T>` 的规则作用于**内层值**（`impl<T: Validate> Validate for Option<T>` 委托内层）
    /// ⇒ `Some("")` 会被 `length(min = 2)` 拦下（400），**并不会**"空串直接入库"。
    /// 本用例把该语义固化为可证伪断言（若未来有人误把规则改成只校验外层，这条会变红）。
    #[test]
    fn test_user_dto_rejects_empty_nick_name() {
        let dto = UserAddDto {
            dept_id: None,
            user_name: "it_nick_check".to_string(),
            nick_name: String::new(),
            email: None,
            phonenumber: None,
            country_code: None,
            sex: Some("0".to_string()),
            password: "Abcd1234".to_string(),
            status: Some("0".to_string()),
            role_ids: None,
            post_ids: None,
            dept_ids: None,
            remark: None,
        };
        assert!(
            crate::common::i18n::validate(&dto).is_err(),
            "nick_name 传空串必须被 garde 拒绝（Option 规则作用于内层值）"
        );
    }

    #[test]
    fn test_normalize_user_status_accepts_registered_enum_only() {
        for ok in ["0", "1"] {
            assert_eq!(
                normalize_user_status(Some(ok.to_string())).expect("已登记取值应放行"),
                Some(ok.to_string())
            );
        }
        assert_eq!(normalize_user_status(None).unwrap(), None);
        assert_eq!(normalize_user_status(Some("".to_string())).unwrap(), None);
        for bad in ["2", "9", "enabled", "正常", "-1"] {
            let err = normalize_user_status(Some(bad.to_string()))
                .expect_err(&format!("{bad:?} 非法取值必须被拒绝"));
            assert_eq!(err.code, 400, "{bad:?} 应返回 400");
        }
    }

    /// b225：导入行目标解析——缺部门归操作者租户、跨租部门不可见、同名歧义必须显式报错
    #[test]
    fn resolve_import_target_scopes_depts_to_operator() {
        let candidates = vec![
            ("研发部".to_string(), 11_i64, 9054_i64),
            ("研发部".to_string(), 12_i64, 9053_i64),
            ("平台部".to_string(), 13_i64, 0_i64),
        ];
        // 1) 部门留空 ⇒ 操作者自己的租户（不是 0）
        assert_eq!(
            resolve_import_target(9053, None, &candidates),
            Ok((None, 9053))
        );
        assert_eq!(
            resolve_import_target(9053, Some("   "), &candidates),
            Ok((None, 9053))
        );
        // 2) 租户只能命中自己的同名部门（他租同名被 scope 隐藏，不得"先到先赢"）
        assert_eq!(
            resolve_import_target(9053, Some("研发部"), &candidates),
            Ok((Some(12), 9053))
        );
        // 3) 平台可见全部 ⇒ 同名跨租无法确定归属，必须报歧义并点名租户
        assert_eq!(
            resolve_import_target(0, Some("研发部"), &candidates),
            Err(ImportTargetError::DeptAmbiguous(vec![9053, 9054]))
        );
        // 4) 租户看不到平台部门；平台命中唯一部门正常
        assert_eq!(
            resolve_import_target(9053, Some("平台部"), &candidates),
            Err(ImportTargetError::DeptNotFound)
        );
        assert_eq!(
            resolve_import_target(0, Some("平台部"), &candidates),
            Ok((Some(13), 0))
        );
        assert_eq!(
            resolve_import_target(9053, Some("不存在的部门"), &candidates),
            Err(ImportTargetError::DeptNotFound)
        );
    }

    fn row(
        login: &str,
        nick: &str,
        dept: &str,
        phone: &str,
        email: &str,
        sex: &str,
        status: &str,
    ) -> ImportUserRow {
        ImportUserRow {
            row_num: 1,
            login_name: login.to_string(),
            nick_name: nick.to_string(),
            dept_name: (!dept.is_empty()).then(|| dept.to_string()),
            phonenumber: (!phone.is_empty()).then(|| phone.to_string()),
            email: (!email.is_empty()).then(|| email.to_string()),
            sex: Some(sex.to_string()),
            status: status.to_string(),
            invalid_sex_value: None,
            invalid_status_value: None,
        }
    }

    #[test]
    fn parse_import_rows_skips_header_and_blanks() {
        let rows = vec![
            vec!["登录名称".to_string(), "用户姓名".to_string()],
            vec!["zhangsan".to_string(), "张三".to_string()],
            vec!["".to_string(), "".to_string()], // 空行应跳过
            vec!["lisi".to_string(), "李四".to_string()],
        ];
        let parsed = parse_import_rows(&rows).expect("表头合法");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].login_name, "zhangsan");
        // row_num 为物理行号（含表头行）：表头=1，张三=2，跳过空行，李四=4
        assert_eq!(parsed[1].row_num, 4);
    }

    /// b283：导入更新分支的垂直越权判定（与单条 edit_user 同判据）
    #[test]
    fn import_update_denied_matches_vertical_auth_rules() {
        use ImportUpdateDeny::*;
        // 平台超管目标：无论操作者层级一律拒绝
        assert_eq!(import_update_denied(Some(1), &[1], true), SuperAdmin);
        assert_eq!(import_update_denied(None, &[], true), SuperAdmin);
        // 同级允许（role_sort 相等）
        assert_eq!(import_update_denied(Some(5), &[5], false), Allow);
        // 目标更高（sort 更小）拒绝
        assert_eq!(import_update_denied(Some(5), &[3], false), HigherRole);
        // 目标更低允许
        assert_eq!(import_update_denied(Some(5), &[9], false), Allow);
        // 操作者无角色：目标有角色 ⇒ 拒绝；目标无角色 ⇒ 允许
        assert_eq!(import_update_denied(None, &[9], false), HigherRole);
        assert_eq!(import_update_denied(None, &[], false), Allow);
        // 多角色取最小（最高优先级）
        assert_eq!(import_update_denied(Some(5), &[9, 2, 7], false), HigherRole);
    }

    /// b283 形状锁：导入更新分支必须**接线**到垂直越权判定
    ///
    /// 纯函数测试只证明"判定对"，不证明"调用点还在"——把 update 分支里的
    /// `import_update_denied(...)` 整段删掉，纯函数测试照样全绿（本轮 P1 的形态正是
    /// "单条入口有校验、批量入口没有"）。这里按生产视图反查调用与两条拒绝文案。
    #[test]
    fn import_update_branch_is_wired_to_vertical_guard() {
        let src = include_str!("sys_user_service.rs");
        // b481：生产视图剥离收敛到 `prod_scan::cut_at_test_attr` 单一实现。
        // 裸 `find` 会把 item 级 `#[cfg(test)]` 之后的全部生产码一起切掉（b362/b368/b472）。
        let prod = crate::common::prod_scan::cut_at_test_attr(src);
        // 采集面自证：抓不到入口说明刀口坏了，不是"接好了"
        assert!(
            prod.contains("pub async fn import_users"),
            "采集面异常：生产视图里找不到 import_users"
        );
        // 生产视图里该符号恰好两处：定义一处 + 更新分支调用一处。
        // 删掉调用 ⇒ 1；另起一套判据 ⇒ ≥3。
        assert_eq!(
            prod.matches("import_update_denied(").count(),
            2,
            "导入更新分支必须调用一次垂直越权判定（定义 1 + 调用 1；多一处=两套判据，少一处=绕过）"
        );
        assert!(
            prod.contains("error.user.import_admin_forbidden"),
            "超管目标拒绝文案必须出现在导入更新分支"
        );
        assert!(
            prod.contains("error.user.higher_role_forbidden"),
            "更高角色拒绝文案必须出现在导入更新分支"
        );
    }

    /// b624 形状锁：个人改密必须接入 `login_fail:` 账号锁定族。
    ///
    /// 纯函数测试证明不了接线：把闸门、计数与清零整段删掉，`cargo test` 依旧全绿，
    /// 而端点会退回"可无限猜旧口令、失败不进登录日志"的状态。这里按生产视图锁定
    /// 四件事：闸门读取、失败自增、429 的 Retry-After、成功清零。
    #[test]
    fn update_user_password_is_wired_to_login_lockout() {
        let src = include_str!("sys_user_service.rs");
        let prod = crate::common::prod_scan::cut_at_test_attr(src);
        let start = prod
            .find("pub async fn update_user_password")
            .expect("采集面异常：生产视图里找不到 update_user_password");
        let rest = &prod[start..];
        let end = rest
            .find("/// 个人改密的审计落点")
            .expect("采集面异常：找不到 update_user_password 的结束边界");
        let body = &rest[..end];

        assert!(
            body.contains("login_fail_key(LOGIN_FAIL_PREFIX"),
            "改密口必须使用与登录/解锁同一枚 login_fail 键"
        );
        assert_eq!(
            body.matches("fail_count_from_store(").count(),
            1,
            "锁定闸必须读一次失败计数（多一处=两套判据，少一处=可无限试）"
        );
        assert_eq!(
            body.matches("incr_with_ttl(&fail_key").count(),
            1,
            "旧口令错误必须自增同一枚计数"
        );
        assert!(
            body.contains("with_retry_after"),
            "锁定响应必须带 Retry-After，前端倒计时才有依据"
        );
        assert!(
            body.contains("log.auth.update_pwd_failed"),
            "失败尝试必须写入登录日志（管理员可见的审计面）"
        );
        assert!(
            body.contains("store.del(&[fail_key])"),
            "校验成功后必须清零，与登录成功同口径"
        );
    }

    /// b283：列顺序可变——按表头名映射，不得按位置硬读
    #[test]
    fn parse_import_rows_maps_by_header_name_not_position() {
        let rows = vec![
            vec![
                "邮箱".to_string(),
                "用户姓名".to_string(),
                "登录名称".to_string(),
                "手机".to_string(),
            ],
            vec![
                "a@x.com".to_string(),
                "张三".to_string(),
                "zhangsan".to_string(),
                "13800138000".to_string(),
            ],
        ];
        let parsed = parse_import_rows(&rows).expect("表头合法");
        assert_eq!(parsed[0].login_name, "zhangsan");
        assert_eq!(parsed[0].nick_name, "张三");
        assert_eq!(parsed[0].email.as_deref(), Some("a@x.com"));
        assert_eq!(parsed[0].phonenumber.as_deref(), Some("13800138000"));
    }

    /// b283：缺必需列必须响亮失败，而不是按位置读出错位数据
    #[test]
    fn parse_import_rows_rejects_missing_required_header() {
        let rows = vec![
            vec!["邮箱".to_string(), "手机".to_string()],
            vec!["a@x.com".to_string(), "13800138000".to_string()],
        ];
        let err = parse_import_rows(&rows).expect_err("缺登录名称/用户姓名必须报错");
        assert!(
            err.contains("登录名称") && err.contains("用户姓名"),
            "错误信息要点名缺失列: {err}"
        );
        // 空表（连表头都没有）同样拒绝
        assert!(parse_import_rows(&[]).is_err());
    }

    #[test]
    fn parse_import_rows_maps_sex_and_status() {
        let rows = vec![
            vec![
                "登录名称".to_string(),
                "用户姓名".to_string(),
                "部门".to_string(),
                "手机".to_string(),
                "邮箱".to_string(),
                "性别".to_string(),
                "状态".to_string(),
            ],
            vec![
                "a".to_string(),
                "A".to_string(),
                "研发部".to_string(),
                "13800138000".to_string(),
                "a@x.com".to_string(),
                "男".to_string(),
                "停用".to_string(),
            ],
            vec![
                "b".to_string(),
                "B".to_string(),
                "".to_string(),
                "".to_string(),
                "".to_string(),
                "0".to_string(),
                "1".to_string(),
            ],
        ];
        let parsed = parse_import_rows(&rows).expect("表头合法");
        assert_eq!(parsed[0].sex.as_deref(), Some("0"));
        assert_eq!(parsed[0].status, "1");
        assert_eq!(parsed[0].dept_name.as_deref(), Some("研发部"));
        // 数字 "0" / "1" 同样被识别
        assert_eq!(parsed[1].sex.as_deref(), Some("0"));
        assert_eq!(parsed[1].status, "1");
        assert_eq!(parsed[1].dept_name, None);
    }

    /// b361：性别/状态取值必须双语归一——英文模板（示例值 Male/Enabled）回导不能错值。
    #[test]
    fn normalize_import_sex_and_status_accept_both_languages() {
        for raw in ["男", "male", "M", "0", " Male "] {
            assert_eq!(normalize_import_sex(raw), Some("0"), "{raw} 应归为男");
        }
        for raw in ["女", "female", "F", "1"] {
            assert_eq!(normalize_import_sex(raw), Some("1"), "{raw} 应归为女");
        }
        for raw in ["未知", "unknown", "2"] {
            assert_eq!(normalize_import_sex(raw), Some("2"), "{raw} 应归为未知");
        }
        assert_eq!(normalize_import_sex("gibberish"), None);

        for raw in ["正常", "启用", "enabled", "ACTIVE", "0"] {
            assert_eq!(normalize_import_status(raw), Some("0"), "{raw} 应归为正常");
        }
        for raw in ["停用", "禁用", "disabled", "inactive", "1"] {
            assert_eq!(normalize_import_status(raw), Some("1"), "{raw} 应归为停用");
        }
        assert_eq!(normalize_import_status("gibberish"), None);
    }

    /// 英文模板回导：表头英文 + 取值英文必须与中文模板等价。
    #[test]
    fn parse_import_rows_accepts_english_template_values() {
        let rows = vec![
            vec![
                "Login Name".to_string(),
                "Nickname".to_string(),
                "Department".to_string(),
                "Phone".to_string(),
                "Email".to_string(),
                "Gender".to_string(),
                "Status".to_string(),
            ],
            vec![
                "zhangsan".to_string(),
                "Zhang San".to_string(),
                "R&D".to_string(),
                "13800138000".to_string(),
                "z@x.com".to_string(),
                "Male".to_string(),
                "Disabled".to_string(),
            ],
        ];
        let parsed = parse_import_rows(&rows).expect("英文表头必须可解析");
        assert_eq!(parsed[0].sex.as_deref(), Some("0"), "Male 必须归为男");
        assert_eq!(parsed[0].status, "1", "Disabled 必须归为停用");
        assert!(parsed[0].invalid_sex_value.is_none());
        assert!(parsed[0].invalid_status_value.is_none());
        assert!(validate_import_row(&mut parsed.clone()[0]).is_ok());
    }

    /// 看不懂的取值必须变成**该行显式错误**，不得静默落默认（未知性别/启用）。
    #[test]
    fn validate_import_row_rejects_unrecognized_sex_and_status() {
        let rows = vec![
            vec![
                "登录名称".to_string(),
                "用户姓名".to_string(),
                "性别".to_string(),
                "状态".to_string(),
            ],
            vec![
                "lisi".to_string(),
                "李四".to_string(),
                "gibberish-sex".to_string(),
                "正常".to_string(),
            ],
            vec![
                "wangwu".to_string(),
                "王五".to_string(),
                "男".to_string(),
                "gibberish-status".to_string(),
            ],
        ];
        let parsed = parse_import_rows(&rows).expect("表头合法");
        let e1 = validate_import_row(&mut parsed.clone()[0]).expect_err("非法性别必须报错");
        assert!(e1.contains("gibberish-sex"), "错误要点名原文: {e1}");
        let mut p1 = parsed[1].clone();
        let e2 = validate_import_row(&mut p1).expect_err("非法状态必须报错");
        assert!(e2.contains("gibberish-status"), "错误要点名原文: {e2}");
    }

    #[test]
    fn validate_import_row_rejects_bad_login_and_missing_nick() {
        let cases: &[(&str, &str)] = &[
            ("", "张三"),        // 空登录名
            ("a", "张三"),       // 过短
            ("合法_名", "张三"), // 含非法字符（中文/点）
        ];
        for (login, nick) in cases {
            let mut r = row(login, nick, "", "", "", "", "");
            assert!(validate_import_row(&mut r).is_err(), "应拒绝 login={login}");
        }
        // 缺昵称
        let mut r = row("zhangsan", "", "", "", "", "", "");
        assert!(validate_import_row(&mut r).is_err());
    }

    #[test]
    fn validate_import_row_accepts_valid_and_rejects_bad_phone_email() {
        let mut ok = row(
            "zhangsan",
            "张三",
            "研发部",
            "13800138000",
            "a@example.com",
            "男",
            "0",
        );
        assert!(validate_import_row(&mut ok).is_ok());
        // b430：合法号码在这里就被归一成**国内号码**（写库形态），
        // 而不是保留 `+86…` 之类会撑破 varchar(11) 的原值。
        assert_eq!(ok.phonenumber.as_deref(), Some("13800138000"));

        let mut bad_phone = row("lisi", "李四", "", "not-a-phone", "", "", "0");
        assert!(validate_import_row(&mut bad_phone).is_err());

        let mut bad_email = row("wangwu", "王五", "", "", "not-an-email", "", "0");
        assert!(validate_import_row(&mut bad_email).is_err());
    }

    /// b430：三个列宽常量必须等于迁移里的 DDL 字面量。
    ///
    /// 为什么需要这把锁：`varchar(N)` 在 SQLite 上只是**类型亲和性**，写超长一声不吭
    /// ⇒ "常量与 schema 脱钩"在任何本地测试里都看不出来（b429 的教训在列宽腿里已记）。
    /// 本锁把三个常量钉在迁移源码的 `string_len(N)` 上：改列宽必须同时改常量，
    /// 否则校验按旧上限放行、写入侧按新上限拒收（或反之）——两处各自"正确"却互相矛盾。
    #[test]
    fn user_column_widths_match_migration_ddl() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("migration/src/migrations/m20250711_000001_init.rs");
        let src = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("读不到 {}：{e}", path.display()));
        // 逐列：`ColumnDef::new(Alias::new("<col>"))` 紧跟 `.string_len(<N>)`
        for (col, want) in [
            ("nick_name", USER_NICK_MAX_CHARS),
            ("email", USER_EMAIL_MAX_CHARS),
            ("phonenumber", crate::common::contact::USER_PHONE_MAX_CHARS),
        ] {
            let needle = format!(
                "ColumnDef::new(Alias::new(\"{col}\"))\n                        .string_len({want})"
            );
            assert!(
                src.contains(&needle),
                "迁移里 `{col}` 的列宽与常量不符（期望 string_len({want})）——\
                 列宽变了就必须同步常量，否则校验放行、写入被严格方言拒收"
            );
        }
    }

    /// b430（导入链的**列宽**判据）：`nick_name` 30 / `email` 50 是列宽，
    /// 旧实现只判"非空"与"格式" ⇒ 真机 40 字姓名 + 68 字邮箱 **200 通过并完整落库**。
    /// 这里逐列钉住上限与
    /// "按字符数不是字节数"（中文姓名 30 个汉字 = 90 字节，按字节判会误拒）。
    #[test]
    fn import_row_enforces_column_widths_by_chars() {
        let mut at_limit = row(
            "zhangsan",
            &"名".repeat(USER_NICK_MAX_CHARS),
            "",
            "",
            &format!("{}@e.com", "a".repeat(USER_EMAIL_MAX_CHARS - 6)),
            "",
            "0",
        );
        // 邮箱恰好 50 字符（44 + 6）
        assert_eq!(
            at_limit.email.as_deref().map(|e| e.chars().count()),
            Some(USER_EMAIL_MAX_CHARS)
        );
        assert!(
            validate_import_row(&mut at_limit).is_ok(),
            "恰好等于列宽必须放行（上限是闭区间）"
        );

        let mut long_nick = row(
            "zhangsan",
            &"名".repeat(USER_NICK_MAX_CHARS + 1),
            "",
            "",
            "",
            "",
            "0",
        );
        let e = validate_import_row(&mut long_nick).expect_err("超宽姓名必须报错");
        assert!(e.contains("31"), "错误要点名实长: {e}");

        let mut long_email = row(
            "zhangsan",
            "张三",
            "",
            "",
            &format!("{}@e.com", "a".repeat(USER_EMAIL_MAX_CHARS - 5)),
            "",
            "0",
        );
        let e = validate_import_row(&mut long_email).expect_err("超宽邮箱必须报错");
        assert!(e.contains("51"), "错误要点名实长: {e}");
    }

    // ---------- 字段级权限 M1：PII 掩码三口径（纯函数单测） ----------

    /// 口径 1：本人查自己 → 原值（不掩码）
    #[test]
    fn should_mask_pii_self_view_is_plain() {
        assert!(!should_mask_pii(Some(9001), 9001, false));
    }

    /// 口径 2：超管（含 user_id==1 与 `*:*:*` 角色两种来源）看任何人都原值
    #[test]
    fn should_mask_pii_super_view_is_plain() {
        assert!(!should_mask_pii(Some(9002), 9001, true));
        // user_id==1 在 is_super_viewer 中短路为超管，此处验证标志位路径
        assert!(!should_mask_pii(Some(SUPER_ADMIN_USER_ID), 9999, true));
    }

    /// 口径 3：其它 operator 查任何人都掩码；无操作者上下文 fail-closed 也掩码
    #[test]
    fn should_mask_pii_other_and_missing_operator_are_masked() {
        assert!(should_mask_pii(Some(9002), 9001, false));
        assert!(should_mask_pii(None, 9001, false));
        // 注：(None, _, true) 组合在真实调用中不可能出现——op_is_super 仅在
        // operator_user_id 为 Some 时才可能为 true，此处不为其固化行为
    }

    /// is_super_viewer：user_id==1 短路 + 平台超管角色（is_system && tid==0）
    /// 判定与非平台超管角色（is_system 但 tid!=0、或 tid==0 但非 is_system）不误判
    #[test]
    fn is_super_viewer_matches_role_source_of_wildcard_perm() {
        // user_id==1（内置 admin）：无条件超管视角
        assert!(is_super_viewer(SUPER_ADMIN_USER_ID, &[]));

        // 平台超管角色：is_system=true 且 tenant_id==0（*:*:* 的唯一角色来源）
        let mut platform_super = minimal_role();
        platform_super.is_system = true;
        platform_super.tenant_id = 0;
        assert!(is_super_viewer(9001, &[platform_super.clone()]));

        // is_system 但非平台租户：不构成超管视角
        let mut system_other_tenant = minimal_role();
        system_other_tenant.is_system = true;
        system_other_tenant.tenant_id = 9010;
        assert!(!is_super_viewer(9001, &[system_other_tenant]));

        // 平台租户但非 is_system：不构成超管视角
        let mut platform_normal = minimal_role();
        platform_normal.is_system = false;
        platform_normal.tenant_id = 0;
        assert!(!is_super_viewer(9001, &[platform_normal]));
    }

    /// 构造最小可用 SysRoleModel（其余字段取工程默认语义的安全值）
    fn minimal_role() -> SysRoleModel {
        SysRoleModel {
            tenant_id: 0,
            role_id: 9001,
            role_name: "it_role".to_string(),
            role_key: "it_role_key".to_string(),
            role_sort: 0,
            data_scope: Some("1".to_string()),
            custom_sql: None,
            menu_check_strictly: None,
            dept_check_strictly: None,
            status: "0".to_string(),
            is_system: false,
            del_flag: Some("0".to_string()),
            create_by: None,
            create_time: None,
            update_by: None,
            update_time: None,
            remark: None,
        }
    }

    /// 构造最小可用 SysUserModel（与 entity 单测同款完整构造，Model 未派生 Default）
    fn minimal_user(user_id: i64) -> SysUserModel {
        SysUserModel {
            user_id,
            dept_id: None,
            user_name: format!("it_user_{user_id}"),
            nick_name: "IT".to_string(),
            user_type: None,
            email: None,
            phonenumber: None,
            country_code: None,
            sex: None,
            avatar: None,
            password: None,
            status: Some("0".to_string()),
            del_flag: Some("0".to_string()),
            must_change_pwd: Some("0".to_string()),
            pwd_update_time: None,
            login_ip: None,
            login_date: None,
            create_by: None,
            create_time: None,
            update_by: None,
            update_time: None,
            remark: None,
            tenant_id: 0,
            scim_external_id: None,
        }
    }

    /// 掩码应用：phonenumber/email 就地变为掩码形态（含 `*`），None 字段保持 None
    #[test]
    fn mask_user_pii_in_place_masks_phone_and_email_only() {
        let mut model = minimal_user(9001);
        model.email = Some("alice@example.com".to_string());
        model.phonenumber = Some("13812345678".to_string());
        mask_user_pii_in_place(&mut model);
        assert_eq!(model.phonenumber.as_deref(), Some("138****5678"));
        assert_eq!(model.email.as_deref(), Some("a****@example.com"));
        // 其余字段不受影响
        assert_eq!(model.user_name, "it_user_9001");

        // None 字段：保持 None，不产生空串掩码
        let mut empty = minimal_user(9002);
        mask_user_pii_in_place(&mut empty);
        assert!(empty.phonenumber.is_none());
        assert!(empty.email.is_none());
    }

    /// 掩码形态值可被 is_masked 识别（edit_user 剥离逻辑的判据）
    #[test]
    fn masked_values_are_recognizable_for_edit_skip() {
        assert!(masking::is_masked("138****5678"));
        assert!(masking::is_masked("a****@example.com"));
        // 真实值不含 *：不会误伤正常提交
        assert!(!masking::is_masked("13812345678"));
        assert!(!masking::is_masked("alice@example.com"));
    }

    /// b579：真库验证用户快照 CAS 的四类边界——匹配快照命中、陈旧快照落败、
    /// 已软删/非存活行不落笔、NULL 快照与 NULL del_flag 按全仓存活口径处理。
    #[tokio::test]
    async fn b579_user_write_snapshot_cas_only_hits_matching_row() {
        use sea_orm::ConnectionTrait as _;

        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let snapshot_ts = chrono::NaiveDate::from_ymd_opt(2026, 12, 5)
            .unwrap()
            .and_hms_opt(0, 0, 0)
            .unwrap();
        let newer_ts = chrono::NaiveDate::from_ymd_opt(2026, 12, 5)
            .unwrap()
            .and_hms_opt(1, 0, 0)
            .unwrap();
        db.execute_unprepared(
            "INSERT INTO sys_user (user_id, user_name, nick_name, password, status, del_flag, tenant_id, create_by, update_time) VALUES \
             (990601, 'b579_active', 'old_active', 'x', '0', '0', 0, 'admin', '2026-12-05 00:00:00'), \
             (990602, 'b579_deleted', 'old_deleted', 'x', '0', '2', 0, 'admin', '2026-12-05 00:00:00'), \
             (990603, 'b579_null_time', 'old_null_time', 'x', '0', '0', 0, 'admin', NULL), \
             (990604, 'b579_null_flag', 'old_null_flag', 'x', '0', NULL, 0, 'admin', '2026-12-05 00:00:00')",
        )
        .await
        .expect("造 b579 用户夹具");

        // 1) 匹配快照的存活行命中，且显式推进 update_time
        let hit = update_user_if_snapshot_unchanged(
            &db,
            990601,
            Some(snapshot_ts),
            SysUserActiveModel {
                nick_name: Set("new_active".to_string()),
                update_time: Set(Some(newer_ts)),
                ..Default::default()
            },
        )
        .await
        .expect("CAS 更新");
        assert_eq!(hit, 1);

        // 2) 用旧快照再次提交 → 0 行命中，不覆盖刚写入的昵称
        let stale = update_user_if_snapshot_unchanged(
            &db,
            990601,
            Some(snapshot_ts),
            SysUserActiveModel {
                nick_name: Set("stale_write".to_string()),
                update_time: Set(Some(newer_ts)),
                ..Default::default()
            },
        )
        .await
        .expect("陈旧 CAS 更新");
        assert_eq!(stale, 0);
        let active = crate::entity::sys_user::Entity::find_by_id(990601)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(active.nick_name, "new_active");
        assert_eq!(active.update_time, Some(newer_ts));

        // 3) 已软删行即便快照一致也不得被写活/改写
        let deleted_hit = update_user_if_snapshot_unchanged(
            &db,
            990602,
            Some(snapshot_ts),
            SysUserActiveModel {
                nick_name: Set("resurrect".to_string()),
                update_time: Set(Some(newer_ts)),
                ..Default::default()
            },
        )
        .await
        .expect("已删行 CAS 更新");
        assert_eq!(deleted_hit, 0);
        let deleted = crate::entity::sys_user::Entity::find_by_id(990602)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(deleted.nick_name, "old_deleted");

        // 4) NULL 快照只命中 update_time IS NULL 的存活行
        let null_time_hit = update_user_if_snapshot_unchanged(
            &db,
            990603,
            None,
            SysUserActiveModel {
                nick_name: Set("new_null_time".to_string()),
                update_time: Set(Some(newer_ts)),
                ..Default::default()
            },
        )
        .await
        .expect("NULL 快照 CAS 更新");
        assert_eq!(null_time_hit, 1);
        let null_time_row = crate::entity::sys_user::Entity::find_by_id(990603)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(null_time_row.nick_name, "new_null_time");

        // 5) del_flag IS NULL 按全仓存活谓词视为存活，可被快照 CAS 命中
        let null_flag_hit = update_user_if_snapshot_unchanged(
            &db,
            990604,
            Some(snapshot_ts),
            SysUserActiveModel {
                nick_name: Set("new_null_flag".to_string()),
                update_time: Set(Some(newer_ts)),
                ..Default::default()
            },
        )
        .await
        .expect("NULL del_flag CAS 更新");
        assert_eq!(null_flag_hit, 1);

        // 6) 软删动作同样按 CAS 推进；重复删除命中 0 行
        let soft_delete = update_user_if_snapshot_unchanged(
            &db,
            990601,
            Some(newer_ts),
            SysUserActiveModel {
                del_flag: Set(Some("2".to_string())),
                update_time: Set(Some(snapshot_ts)),
                ..Default::default()
            },
        )
        .await
        .expect("软删 CAS 更新");
        assert_eq!(soft_delete, 1);
        let repeat_delete = update_user_if_snapshot_unchanged(
            &db,
            990601,
            Some(snapshot_ts),
            SysUserActiveModel {
                user_name: Set("b579_active_deleted_again".to_string()),
                update_time: Set(Some(newer_ts)),
                ..Default::default()
            },
        )
        .await
        .expect("重复软删 CAS 更新");
        assert_eq!(repeat_delete, 0);

        // 7) 落败裁决：存活行 = 409 冲突，软删/缺失 = 404
        assert!(matches!(
            classify_user_write_miss(&db, 990603).await.unwrap(),
            UserWriteMiss::Conflict
        ));
        assert!(matches!(
            classify_user_write_miss(&db, 990602).await.unwrap(),
            UserWriteMiss::NotFound
        ));
        assert!(matches!(
            classify_user_write_miss(&db, 999999).await.unwrap(),
            UserWriteMiss::NotFound
        ));
        assert_eq!(
            user_write_miss_error(&db, 990603, false)
                .await
                .unwrap()
                .code,
            409
        );
        assert_eq!(
            user_write_miss_error(&db, 990602, false)
                .await
                .unwrap()
                .code,
            404
        );
        assert_eq!(
            user_write_miss_error(&db, 990602, true).await.unwrap().code,
            404
        );
    }

    /// b579：形状锁——所有 sys_user 行写入口必须走快照 CAS，生产代码不得回退到
    /// 仅按主键的 update_conn / repo.update / am.update，且冲突文案与 RBAC 闸到位。
    #[test]
    fn b579_sys_user_writes_use_snapshot_cas_and_conflict_guards() {
        let full = include_str!("sys_user_service.rs");
        let prod = full.split("#[cfg(test)]").next().unwrap_or("");
        for fn_name in [
            "edit_user",
            "delete_user",
            "delete_users",
            "update_profile",
            "reset_user_pwd",
            "update_user_password",
            "update_user_status",
            "upgrade_password_hash",
            "update_avatar",
            "import_users",
        ] {
            let needle = format!("pub async fn {fn_name}(");
            let start = prod
                .find(&needle)
                .unwrap_or_else(|| panic!("找不到 {fn_name} 生产入口"));
            let rest = &prod[start..];
            let end = rest[1..]
                .find("\n    pub async fn ")
                .map(|idx| idx + 1)
                .unwrap_or(rest.len());
            let body = &rest[..end];
            assert!(
                body.contains("update_user_if_snapshot_unchanged("),
                "{fn_name} 必须走 update_time 快照 CAS"
            );
        }
        assert!(
            !prod.contains("base().update_conn("),
            "不得回退 pk-only update_conn"
        );
        assert!(!prod.contains("user_repo.update("), "不得回退 repo.update");
        assert!(
            !prod.contains("am.update(txn)"),
            "不得回退 ActiveModelTrait::update"
        );
        assert_eq!(
            prod.matches("update_user_if_snapshot_unchanged(").count(),
            11,
            "10 个写入口 + 1 个 helper 定义"
        );
        let helper_start = prod
            .find("async fn update_user_if_snapshot_unchanged(")
            .expect("缺少快照 CAS helper");
        let helper = &prod[helper_start..(helper_start + 1200).min(prod.len())];
        assert!(helper.contains("user_alive_condition()"));
        assert!(helper.contains("UpdateTime.eq(t)"));
        assert!(helper.contains("UpdateTime.is_null()"));
        assert!(helper.contains("rows_affected"));
        assert!(prod.contains("error.user.conflict"));
        for fn_name in ["delete_user", "delete_users"] {
            let start = prod
                .find(&format!("pub async fn {fn_name}("))
                .expect("找不到删除入口");
            let rest = &prod[start..];
            let tx_pos = rest.find("transaction::<").expect("删除入口缺事务");
            let guard_pos = rest.find("acquire_rbac_bind(").expect("删除入口缺 RBAC 闸");
            assert!(guard_pos < tx_pos, "{fn_name} 必须先抢 RBAC 写闸再进入事务");
        }
        let zh = include_str!("../../locales/zh-CN.yml");
        let en = include_str!("../../locales/en-US.yml");
        assert!(zh.contains("conflict: 用户信息已被其他操作修改，请刷新后重试"));
        assert!(en.contains("conflict: User information has been modified by another operation"));
    }
}
