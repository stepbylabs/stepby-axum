// stepby-axum/src/common/i18n.rs
//! 国际化（i18n）基础设施
//!
//! 分层设计：
//! - garde 校验消息：通过 [`garde::i18n::I18n`] trait 实现（[`ZhCn`]），
//!   由 [`validate`] 统一入口按当前 locale 经 `with_i18n` 执行校验
//! - 业务/通用文案：rust-i18n（t! 宏），经 `t!` 宏按当前 locale 翻译
//! - 模块标题等少量"动态 key"：[`MODULE_TITLES`] 表 + [`module_title`]（本地查表，无 YAML）
//!
//! locale 传递：locale_middleware 读取 `Accept-Language` → 协商 → 经
//! [`LOCALE`]（task-local）作用域注入，[`current_locale`] 在任意位置读取；
//! `tokio::spawn` 逃逸 task-local 后回退默认值（zh-CN），故 spawn 内需显式传 locale。

use std::borrow::Cow;
use std::cell::RefCell;
use std::fmt::Display;

use garde::Report;
use garde::i18n::{I18n, InvalidCreditCard, InvalidEmail, InvalidPhoneNumber, InvalidUrl, IpKind};

tokio::task_local! {
    /// 当前请求的语言（locale_middleware 按作用域注入）
    pub static LOCALE: String;
}

// 阻塞线程同步 locale 回退（用于 spawn_blocking 内的 Excel 生成等场景）
//
// task-local 不跨 spawn_blocking 传播，故在此类同步上下文中通过 thread-local
// 注入 locale，使 [`current_locale`] 能正确返回请求 locale。
thread_local! {
    static SYNC_LOCALE: RefCell<Option<String>> = const { RefCell::new(None) };
}

/// 默认语言（无 locale 头 / 未注入时回退）
pub const DEFAULT_LOCALE: &str = "zh-CN";
/// 支持的语言
pub const SUPPORTED_LOCALES: &[&str] = &["zh-CN", "en-US"];

/// 当前 locale（任务级；task-local 外回退 SYNC_LOCALE thread-local，再回退 DEFAULT_LOCALE）
///
/// 返回 `&'static str`：仅支持两种语言，按 task-local / thread-local 值匹配到 'static 字面量，
/// 使 `rust_i18n::t!(... locale=)` 的 `&str` 参数无临时值借用问题。
///
/// 查找顺序：
/// 1. `LOCALE` task-local（locale_middleware 异步作用域注入）
/// 2. `SYNC_LOCALE` thread-local（[`with_locale_sync`] 同步作用域注入，用于 spawn_blocking）
/// 3. `DEFAULT_LOCALE`（zh-CN）
pub fn current_locale() -> &'static str {
    // 1. task-local（异步上下文）
    if let Ok(loc) = LOCALE.try_with(|l| l.as_str().to_string()) {
        return match loc.as_str() {
            "en-US" => "en-US",
            _ => "zh-CN",
        };
    }
    // 2. thread-local（spawn_blocking 同步上下文）
    SYNC_LOCALE.with(|tl| {
        let borrow = tl.borrow();
        match borrow.as_deref() {
            Some("en-US") => "en-US",
            Some("zh-CN") => "zh-CN",
            _ => "zh-CN", // None 或其他值 → 默认
        }
    })
}

/// 同步作用域注入 locale（用于 spawn_blocking 等无法使用 task-local 的场景）
///
/// 在闭包执行期间设置 thread-local locale，执行完毕后清除，避免线程复用污染。
///
/// # 示例
/// ```ignore
/// let locale = "en-US".to_string();
/// tokio::task::spawn_blocking(move || {
///     i18n::with_locale_sync(&locale, || {
///         // 此处 current_locale() 返回 "en-US"
///         build_xlsx_inner(...)
///     })
/// });
/// ```
/// 进入同步 locale 作用域时的 RAII 守卫：保存进入前的 thread-local 值，离开作用域
/// （包括闭包 panic 展开）时恢复。b524：旧实现只有顺序语句清理，panic 时不会执行，
/// `spawn_blocking` 捕获 panic 后线程回到池里仍带着上一个请求的 locale，污染后续任务。
struct SyncLocaleGuard(Option<String>);

impl Drop for SyncLocaleGuard {
    fn drop(&mut self) {
        SYNC_LOCALE.with(|tl| {
            *tl.borrow_mut() = self.0.take();
        });
    }
}

pub fn with_locale_sync<R>(locale: &str, f: impl FnOnce() -> R) -> R {
    let previous = SYNC_LOCALE.with(|tl| tl.borrow_mut().replace(locale.to_string()));
    let _guard = SyncLocaleGuard(previous);
    f()
}

/// 是否为中文（默认语言）
pub fn is_zh() -> bool {
    current_locale().starts_with("zh")
}

/// 简易双语选择：按当前 locale 返回中文或英文文案
///
/// 用于自定义校验函数等不便走 garde I18n / rust-i18n 的 colocated 场景。
pub fn pick<'a>(zh: &'a str, en: &'a str) -> &'a str {
    if is_zh() { zh } else { en }
}

/// [`pick`] 的 owned 版本：文案里需要插入运行时值（`format!`）时用。
///
/// 为什么需要单独一个：`pick` 收 `&'a str`，而 `&format!(...)` 是临时值——写成
/// `pick(&format!("zh {e}"), &format!("en {e}"))` 借不到临时量的生命周期。这里直接吃
/// `String`，调用形态是 `pick_owned(format!(...), format!(...))`。
///
/// 典型用法是"本地化前缀 + 运行时原因"：`pick_owned(format!("base_url 不被允许: {e}"),
/// format!("base_url is not allowed: {e}"))`——前提是 `e` 自己也已本地化（当前 locale
/// 的文案），否则英文界面会出现"英文前缀 + 中文原因"的混排。
pub fn pick_owned(zh: String, en: String) -> String {
    if is_zh() { zh } else { en }
}

/// 业务文案翻译：rust-i18n 按**当前 locale** 查找固定 key（T-07）
///
/// 用法：`tr!("error.common.not_found")` —— 返回 String。
/// key 必须是字符串字面量（rust-i18n t! 宏要求，便于编译期提取/嵌入）。
/// locale 取当前请求 locale（task-local，无则回退 zh-CN）。
///
/// L-3：扩展支持插值参数 `tr!("msg.hello", name = "Alice")`，
/// 转发给 `rust_i18n::t!` 的 named args 语法，对应 YAML 中 **`%{name}`** 占位符。
///
/// ⚠️ 写成裸 `{name}` **不报错也不警告**——rust_i18n 只替换 `%{name}`，于是用户原样看到
/// `分片 {index} 缺失`。批七十五实测 4 条分片上传文案正是这个形态（`chunk_part_missing` /
/// `chunk_parts_missing` / `chunk_part_too_large` / `chunk_total_too_large`），判据由
/// `tests::i18n_placeholders_match_tr_call_args` 常驻钉住。
#[macro_export]
macro_rules! tr {
    ($key:literal) => {
        rust_i18n::t!($key, locale = $crate::common::i18n::current_locale()).to_string()
    };
    ($key:literal, $($k:ident = $v:expr),+ $(,)?) => {
        rust_i18n::t!($key, locale = $crate::common::i18n::current_locale(), $($k = $v),+).to_string()
    };
}

/// 统一校验入口：按当前 locale 执行 garde 校验
///
/// 所有 `dto.validate()` 调用点统一替换为本函数，
/// 使校验错误消息随请求 locale 变化（zh-CN → 中文，其他 → garde 默认英文）。
///
/// 注意：`with_i18n` 使用 thread-local，闭包内**禁止 await**（校验本身为同步纯函数，安全）。
pub fn validate<T>(dto: &T) -> Result<(), Report>
where
    T: garde::Validate<Context = ()>,
{
    if is_zh() {
        garde::i18n::with_i18n(ZhCn, || dto.validate())
    } else {
        // en-US 及其他：garde DefaultI18n 即英文，无需包装
        dto.validate()
    }
}

/// 操作日志业务类型表：(code, zh, en)，与 `sys_oper_type` 字典逐项对应。
///
/// b437：导出（xlsx）此前把 `business_type` 原样输出成 `1/2/3/5…`——同一张表里
/// "状态"列已经翻译成"正常/异常"，唯独业务类型要读者自己去查字典。
/// 审计报告是给人看的，数字码不算可读（这也是"导出即外带面"的基本要求）。
///
/// 与 `middleware::oper_log::infer_business_type` 的产出一一对应，由
/// `business_types_cover_every_inferable_code` 逐码对账。
pub const OPER_BUSINESS_TYPES: &[(i32, &str, &str)] = &[
    (0, "其他", "Other"),
    (1, "新增", "Insert"),
    (2, "修改", "Update"),
    (3, "删除", "Delete"),
    (4, "授权", "Grant"),
    (5, "导出", "Export"),
    (6, "导入", "Import"),
    (7, "强退", "Force Logout"),
    (8, "生成代码", "Code Generation"),
    (9, "清空数据", "Clean Data"),
];

/// 按 code 翻译业务类型；未登记的 code 回退成数字串（旧数据/将来的新码不得被吞掉）。
pub fn oper_business_type(code: i32) -> Cow<'static, str> {
    OPER_BUSINESS_TYPES
        .iter()
        .find(|(c, _, _)| *c == code)
        .map(|(_, zh, en)| Cow::Borrowed(pick(zh, en)))
        .unwrap_or_else(|| Cow::Owned(code.to_string()))
}

/// 操作日志模块标题表：(key, zh, en)
///
/// 与 `middleware::oper_log::infer_module_title` 一一对应；
/// 供 oper_log.title 列展示/导出翻译（T-11）与按标题搜索匹配 key（T-11）。
pub const MODULE_TITLES: &[(&str, &str, &str)] = &[
    ("module.user", "用户管理", "User Management"),
    ("module.profile", "个人中心", "Profile Center"),
    ("module.role", "角色管理", "Role Management"),
    ("module.menu", "菜单管理", "Menu Management"),
    ("module.dict", "字典管理", "Dict Management"),
    ("module.dept", "部门管理", "Dept Management"),
    ("module.post", "岗位管理", "Post Management"),
    ("module.config", "参数设置", "Parameter Settings"),
    ("module.notice", "公告管理", "Announcements"),
    ("module.job", "定时任务", "Scheduled Tasks"),
    ("module.operlog", "操作日志", "Operation Log"),
    ("module.logininfor", "登录日志", "Login Log"),
    ("module.online", "在线用户", "Online Users"),
    ("module.gen", "代码生成", "Code Generation"),
    ("module.common", "通用接口", "Common APIs"),
    ("module.auth", "认证管理", "Authentication"),
    ("module.backup", "数据备份", "Data Backup"),
    ("module.auditChange", "变更留痕", "Audit Trail"),
    ("module.ai", "AI 助手", "AI Copilot"),
    ("module.task", "任务管理", "Task Management"),
    ("module.rateLimit", "限流配置", "Rate Limit"),
    ("module.cache", "缓存监控", "Cache Monitor"),
    ("module.server", "服务器监控", "Server Monitor"),
    ("module.auditDashboard", "审计仪表盘", "Audit Dashboard"),
    ("module.webHook", "WebHook 订阅", "WebHook Subscription"),
    ("module.flow", "审批中心", "Approval Center"),
    (
        "module.oauthClient",
        "SSO 客户端管理",
        "SSO Client Management",
    ),
    ("module.ssoConsent", "SSO 授权同意", "SSO Consent"),
    // b437：此前 104 个写端点的模块列在日志里全是"其他"，下表与
    // `middleware::oper_log::MODULE_PREFIXES` 由
    // `oper_log::tests::module_titles_cover_every_inferable_key` 逐键对账。
    ("module.recycle", "回收站", "Recycle Bin"),
    ("module.tenant", "租户管理", "Tenant Management"),
    ("module.msg", "消息中心", "Messages"),
    ("module.report", "报表管理", "Reports"),
    ("module.dataset", "数据集", "Datasets"),
    ("module.reportBoard", "数据大屏", "Data Board"),
    ("module.dataRule", "数据权限", "Data Permissions"),
    ("module.scim", "SCIM 同步", "SCIM Provisioning"),
    ("module.ipLocation", "IP 归属地", "IP Geolocation"),
    ("module.uploadConfig", "上传配置", "Upload Settings"),
    ("module.pat", "访问令牌", "Access Tokens"),
    ("module.file", "文件管理", "Files"),
    ("module.oauth", "OAuth 客户端", "OAuth Providers"),
    ("module.alert", "告警规则", "Alert Rules"),
    ("module.frontendError", "前端错误", "Frontend Errors"),
    ("module.observability", "可观测性", "Observability"),
    ("module.recording", "操作录制", "Op Recording"),
    ("module.httpDebug", "HTTP 调试", "HTTP Debug"),
    ("module.sso", "SSO 协议端点", "SSO Endpoints"),
    ("module.mq", "消息队列", "Message Queue"),
    ("module.other", "其他", "Other"),
];

/// 按 key 翻译模块标题；查无回退 key 原文（兼容旧中文数据）
///
/// L-6 说明：fallback 分支返回 `Cow::Owned(key.to_string())`，生命周期上看似与
/// 函数签名 `Cow<'static, str>` 冲突（Owned 持有新分配的 String），但实际上
/// `Cow::Owned` 的变体本身允许持有任意生命周期的数据，`'static` 约束的是
/// `Cow::Borrowed` 分支所借用的 `'static` 字面量。两条分支类型统一为
/// `Cow<'static, str>`，调用方拿到的 Cow 可向下传递或转 `String`，逻辑正确。
pub fn module_title(key: &str) -> Cow<'static, str> {
    MODULE_TITLES
        .iter()
        .find(|(k, _, _)| *k == key)
        .map(|(_, zh, en)| {
            let s = pick(zh, en);
            Cow::Borrowed(s)
        })
        .unwrap_or_else(|| Cow::Owned(key.to_string()))
}

/// 搜索辅助：返回显示名包含 text 的模块 key（中英文均匹配，英文大小写不敏感）
///
/// 用于 oper_log 按标题搜索时同时匹配旧中文数据与新 key 数据（T-11）。
pub fn module_keys_matching(text: &str) -> Vec<&'static str> {
    let lower = text.to_lowercase();
    MODULE_TITLES
        .iter()
        .filter(|(_, zh, en)| zh.contains(text) || en.to_lowercase().contains(&lower))
        .map(|(k, _, _)| *k)
        .collect()
}

/// 参数校验错误的**字段显示名**表：(DTO 字段名 snake_case, zh, en)。
///
/// ## 立案（b482 真机取证）
///
/// `impl From<garde::Report>` 此前把 garde 的字段路径原样拼进消息：
///
/// ```text
/// POST /system/notice  noticeTitle 超 50 字
///   -> {"code":400,"msg":"notice_title: 长度不能超过 50"}
/// ```
///
/// `notice_title` 是数据库列名/JSON 键名，**不是给用户看的文案**。它出现在所有
/// 表单的 toast 里：中文用户看到一列英文蛇形标识，英文用户看到同一串标识 + 英文规则；
/// 而同一个字段在界面上明明写作"公告标题"。用户据此无法判断该改哪个输入框。
///
/// ## 为什么是静态表而不是 `tr!`
///
/// `tr!` 只接受**字符串字面量** key（见宏注释），而字段名是运行时值（`Report` 的
/// `Path`）。与 [`OPER_BUSINESS_TYPES`] / [`MODULE_TITLES`] 同一形态：静态表 + 双语 +
/// 由判据逐项对账。
///
/// ## 判据
///
/// - `every_garde_field_has_a_display_label`：扫生产码里**带实际规则**（非 `skip`）
///   的 `#[garde(...)]` 后紧跟的 `pub <field>:`，每个字段都必须在本表登记。
///   新增校验字段不登记 ⇒ 判据红（而不是等真机再看到一次 snake_case）。
/// - `validation_field_labels_are_unique_and_translated`：键唯一、两种语言均非空。
pub const VALIDATION_FIELD_LABELS: &[(&str, &str, &str)] = &[
    // ---- 通用 ----
    ("id", "ID", "ID"),
    ("ids", "ID 列表", "IDs"),
    ("name", "名称", "Name"),
    ("title", "标题", "Title"),
    ("code", "编码", "Code"),
    ("status", "状态", "Status"),
    ("enabled", "启用状态", "Enabled"),
    ("remark", "备注", "Remark"),
    ("description", "描述", "Description"),
    ("sort", "排序", "Sort"),
    ("total", "合计", "Total"),
    ("mode", "模式", "Mode"),
    ("action", "动作", "Action"),
    ("comment", "意见", "Comment"),
    ("reason", "事由", "Reason"),
    ("days", "天数", "Days"),
    ("payload", "载荷", "Payload"),
    ("options", "选项", "Options"),
    ("fields", "字段列表", "Fields"),
    ("config", "配置", "Config"),
    // ---- 用户 / 权限 ----
    ("username", "用户名", "Username"),
    ("nick_name", "昵称", "Nickname"),
    ("password", "密码", "Password"),
    ("old_password", "当前密码", "Current Password"),
    ("new_password", "新密码", "New Password"),
    ("email", "邮箱", "Email"),
    ("phone", "手机号", "Phone"),
    ("user_id", "用户 ID", "User ID"),
    ("user_name", "用户名", "User Name"),
    ("role_name", "角色名称", "Role Name"),
    ("role_key", "权限字符", "Role Key"),
    ("role_sort", "角色排序", "Role Sort"),
    ("dept_name", "部门名称", "Department Name"),
    ("dept_ids", "部门 ID 列表", "Department IDs"),
    ("leader", "负责人", "Leader"),
    ("data_scope", "数据范围", "Data Scope"),
    ("menu_name", "菜单名称", "Menu Name"),
    ("menu_type", "菜单类型", "Menu Type"),
    ("menu_ids", "菜单 ID 列表", "Menu IDs"),
    ("parent_id", "上级 ID", "Parent ID"),
    ("path", "路由地址", "Route Path"),
    ("component", "组件路径", "Component"),
    ("query", "路由参数", "Route Query"),
    ("route_name", "路由名称", "Route Name"),
    ("perms", "权限标识", "Permission Key"),
    ("icon", "图标", "Icon"),
    ("i18n_key", "国际化键", "I18n Key"),
    ("post_code", "岗位编码", "Post Code"),
    ("post_name", "岗位名称", "Post Name"),
    ("post_sort", "岗位排序", "Post Sort"),
    // ---- 字典 / 参数 ----
    ("dict_type", "字典类型", "Dictionary Type"),
    ("dict_name", "字典名称", "Dictionary Name"),
    ("dict_sort", "字典排序", "Dictionary Sort"),
    ("dict_label", "字典标签", "Dictionary Label"),
    (
        "dict_label_en",
        "字典标签（英文）",
        "Dictionary Label (English)",
    ),
    ("dict_value", "字典键值", "Dictionary Value"),
    ("css_class", "样式类", "CSS Class"),
    ("list_class", "标签样式", "Tag Style"),
    ("config_name", "参数名称", "Config Name"),
    ("config_key", "参数键名", "Config Key"),
    ("config_value", "参数值", "Config Value"),
    // ---- 公告 / 定时任务 ----
    ("notice_title", "公告标题", "Notice Title"),
    ("notice_type", "公告类型", "Notice Type"),
    ("job_name", "任务名称", "Job Name"),
    ("job_group", "任务分组", "Job Group"),
    ("invoke_target", "调用目标", "Invoke Target"),
    ("cron_expression", "Cron 表达式", "Cron Expression"),
    ("misfire_policy", "错失策略", "Misfire Policy"),
    ("concurrent", "并发执行", "Concurrent"),
    // ---- 日志 / 在线 ----
    ("oper_id", "日志 ID", "Operation Log ID"),
    ("login_id", "登录日志 ID", "Login Log ID"),
    // ---- 限流 / 告警 / WebHook ----
    ("route_pattern", "路由模式", "Route Pattern"),
    ("capacity", "容量", "Capacity"),
    ("refill_per_second", "每秒补充", "Refill Per Second"),
    ("metric", "指标", "Metric"),
    ("comparator", "比较符", "Comparator"),
    ("silent_minutes", "静默时长（分钟）", "Silent Minutes"),
    ("hook_name", "WebHook 名称", "WebHook Name"),
    ("event_type", "事件类型", "Event Type"),
    ("event_key", "事件键", "Event Key"),
    ("event_types", "事件类型列表", "Event Types"),
    ("target_url", "目标地址", "Target URL"),
    ("content_type", "内容类型", "Content Type"),
    // ---- 报表 / 数据集 / 大屏 ----
    ("report_code", "报表编码", "Report Code"),
    ("report_name", "报表名称", "Report Name"),
    ("report_type", "报表类型", "Report Type"),
    ("dataset_code", "数据集编码", "Dataset Code"),
    ("dataset_name", "数据集名称", "Dataset Name"),
    ("sql_template", "SQL 模板", "SQL Template"),
    ("dashboard_code", "看板编码", "Dashboard Code"),
    ("dashboard_name", "看板名称", "Dashboard Name"),
    // ---- 订阅 ----
    ("sub_name", "订阅名称", "Subscription Name"),
    ("cron", "Cron 表达式", "Cron Expression"),
    ("push_email", "邮件推送", "Push Email"),
    ("receive_email", "接收邮箱", "Receive Email"),
    ("push_sys_msg", "站内信推送", "Push In-app Message"),
    ("receive_user_ids", "接收用户", "Receive Users"),
    // ---- 消息渠道 / 短信模板 ----
    ("channel_code", "渠道编码", "Channel Code"),
    ("channel_name", "渠道名称", "Channel Name"),
    ("channel_type", "渠道类型", "Channel Type"),
    ("sms_template_code", "短信模板编码", "SMS Template Code"),
    ("template_code", "模板编码", "Template Code"),
    ("template_content", "模板内容", "Template Content"),
    ("template_name", "模板名称", "Template Name"),
    ("template_subject", "模板主题", "Template Subject"),
    ("to_addr", "收件地址", "Recipient Address"),
    // ---- AI ----
    ("provider", "AI 提供商", "AI Provider"),
    ("base_url", "接口地址", "Base URL"),
    ("api_key", "API 密钥", "API Key"),
    ("model", "模型", "Model"),
    ("allowed_tables", "允许的表", "Allowed Tables"),
    ("question", "问题", "Question"),
    ("history_id", "会话 ID", "History ID"),
    // ---- IP 归属地 / 存储 ----
    ("update_source", "更新来源", "Update Source"),
    (
        "maxmind_account_id",
        "MaxMind 账户 ID",
        "MaxMind Account ID",
    ),
    (
        "maxmind_license_key",
        "MaxMind 许可密钥",
        "MaxMind License Key",
    ),
    ("endpoint", "服务地址", "Endpoint"),
    ("region", "区域", "Region"),
    ("bucket", "存储桶", "Bucket"),
    ("public_endpoint", "公网地址", "Public Endpoint"),
    ("access_key", "Access Key", "Access Key"),
    ("secret_key", "Secret Key", "Secret Key"),
    // ---- 代码生成 ----
    ("table", "表名", "Table"),
    ("table_name", "表名", "Table Name"),
    ("table_comment", "表说明", "Table Comment"),
    ("columns", "字段列表", "Columns"),
    ("column_name", "字段名", "Column Name"),
    ("column_comment", "字段说明", "Column Comment"),
    ("class_name", "类名", "Class Name"),
    ("function_name", "方法名", "Function Name"),
    ("function_author", "作者", "Author"),
    ("tpl_category", "模板类型", "Template Category"),
    ("tpl_web_type", "前端类型", "Frontend Type"),
    ("package_name", "包名", "Package Name"),
    ("module_name", "模块名", "Module Name"),
    ("business_name", "业务名", "Business Name"),
    ("gen_type", "生成方式", "Generation Type"),
    ("gen_path", "生成路径", "Generation Path"),
    ("sub_table_name", "子表名", "Sub Table Name"),
    ("sub_table_fk_name", "子表外键", "Sub Table Foreign Key"),
    ("column_type", "字段类型", "Column Type"),
    ("rust_type", "Rust 类型", "Rust Type"),
    ("rust_field", "Rust 字段", "Rust Field"),
    ("is_pk", "主键", "Primary Key"),
    ("is_increment", "自增", "Auto Increment"),
    ("is_required", "必填", "Required"),
    ("is_insert", "插入", "Insert"),
    ("is_edit", "编辑", "Edit"),
    ("is_list", "列表", "List"),
    ("is_query", "查询", "Query"),
    ("query_type", "查询方式", "Query Type"),
    ("html_type", "显示类型", "HTML Type"),
    ("length", "长度", "Length"),
    ("precision", "精度", "Precision"),
    // ---- 审批流 ----
    ("flow_code", "流程编码", "Flow Code"),
    ("flow_name", "流程名称", "Flow Name"),
    ("graph_json", "流程图 JSON", "Graph JSON"),
    ("leave_type", "请假类型", "Leave Type"),
    ("flow_mode", "流程模式", "Flow Mode"),
    ("to_user_id", "接收人", "Receiver"),
    // ---- SSO / OAuth ----
    ("provider_code", "提供商编码", "Provider Code"),
    ("provider_name", "提供商名称", "Provider Name"),
    ("provider_type", "提供商类型", "Provider Type"),
    ("client_id", "客户端 ID", "Client ID"),
    ("client_secret", "客户端密钥", "Client Secret"),
    ("authorize_url", "授权地址", "Authorize URL"),
    ("token_url", "令牌地址", "Token URL"),
    ("user_info_url", "用户信息地址", "User Info URL"),
    ("scope", "授权范围", "Scope"),
    ("redirect_uri", "回调地址", "Redirect URI"),
    ("display_order", "展示顺序", "Display Order"),
    ("redirect", "跳转地址", "Redirect"),
    ("handoff", "交接地址", "Handoff"),
    ("secret", "密钥", "Secret"),
    ("uuid", "UUID", "UUID"),
    // ---- 个人中心 / 消息 ----
    ("task_type", "任务类型", "Task Type"),
    ("task_name", "任务名称", "Task Name"),
    ("dnd_start", "免打扰开始", "Do Not Disturb Start"),
    ("dnd_end", "免打扰结束", "Do Not Disturb End"),
    ("tour_seen_version", "引导版本", "Tour Version"),
    ("order_num", "排序", "Sort Order"),
    ("order_nums", "排序数组", "Sort Orders"),
    ("file_names", "文件列表", "File Names"),
];

/// 按 DTO 字段名取**用户可读**的字段标签（按当前 locale）。
///
/// 未登记字段返回 `None`——调用方回退 [`camel_case`]（至少不再是 snake_case）。
pub fn validation_field_label(field: &str) -> Option<&'static str> {
    VALIDATION_FIELD_LABELS
        .iter()
        .find(|(key, _, _)| *key == field)
        .map(|(_, zh, en)| pick(zh, en))
}

/// `snake_case` → `camelCase`：未登记字段的**兜底显示形态**。
///
/// 为什么不是原样输出：`notice_title` 是数据库列名，直接给用户看等于暴露实现细节；
/// `noticeTitle` 与前端 DTO / JSON 契约同名，至少能让开发者对上号，普通用户看到的
/// 也是一串不含下划线的标识（视觉上不再是"SQL 列"）。
pub fn camel_case(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut upper_next = false;
    for ch in s.chars() {
        if ch == '_' {
            upper_next = true;
            continue;
        }
        if upper_next {
            out.extend(ch.to_uppercase());
            upper_next = false;
        } else {
            out.push(ch);
        }
    }
    out
}

/// garde 中文校验消息
///
/// 实现 `garde::i18n::I18n` trait，覆盖项目实际使用的规则；
/// 未覆盖的规则回落 trait 默认实现（英文），随需要逐步补全。
pub struct ZhCn;

impl I18n for ZhCn {
    fn length_lower_than(&self, min: usize) -> Cow<'static, str> {
        format!("长度不能少于 {min}").into()
    }

    fn length_greater_than(&self, max: usize) -> Cow<'static, str> {
        format!("长度不能超过 {max}").into()
    }

    fn range_lower_than(&self, min: &dyn Display) -> Cow<'static, str> {
        format!("数值不能小于 {min}").into()
    }

    fn range_greater_than(&self, max: &dyn Display) -> Cow<'static, str> {
        format!("数值不能大于 {max}").into()
    }

    fn email_invalid(&self, reason: InvalidEmail) -> Cow<'static, str> {
        let detail = match reason {
            InvalidEmail::Empty => "邮箱不能为空",
            InvalidEmail::MissingAt => "邮箱缺少 @ 符号",
            InvalidEmail::UserLengthExceeded => "邮箱用户名部分过长",
            InvalidEmail::InvalidUser => "邮箱用户名含非法字符",
            InvalidEmail::DomainLengthExceeded => "邮箱域名过长",
            InvalidEmail::InvalidDomain => "邮箱域名含非法字符",
            _ => "邮箱格式不正确",
        };
        detail.into()
    }

    fn url_invalid(&self, reason: InvalidUrl) -> Cow<'static, str> {
        let detail = match reason {
            InvalidUrl::EmptyHost => "URL 缺少主机名",
            InvalidUrl::InvalidPort => "URL 端口号无效",
            InvalidUrl::RelativeUrlWithoutBase => "相对 URL 缺少基础地址",
            _ => "URL 格式不正确",
        };
        detail.into()
    }

    fn pattern_no_match(&self, _pattern: &dyn Display) -> Cow<'static, str> {
        "格式不正确".into()
    }

    fn contains_missing(&self, pattern: &dyn Display) -> Cow<'static, str> {
        format!("必须包含 {pattern}").into()
    }

    fn prefix_missing(&self, pattern: &dyn Display) -> Cow<'static, str> {
        format!("必须以 {pattern} 开头").into()
    }

    fn suffix_missing(&self, pattern: &dyn Display) -> Cow<'static, str> {
        format!("必须以 {pattern} 结尾").into()
    }

    fn required_not_set(&self) -> Cow<'static, str> {
        "不能为空".into()
    }

    fn ascii_invalid(&self) -> Cow<'static, str> {
        "仅允许 ASCII 字符".into()
    }

    fn alphanumeric_invalid(&self) -> Cow<'static, str> {
        "仅允许字母和数字".into()
    }

    fn matches_field_mismatch(&self, field: &dyn Display) -> Cow<'static, str> {
        format!("与字段 {field} 不一致").into()
    }

    fn ip_invalid(&self, kind: IpKind) -> Cow<'static, str> {
        let detail = match kind {
            IpKind::V4 => "IPv4 地址格式不正确",
            IpKind::V6 => "IPv6 地址格式不正确",
            _ => "IP 地址格式不正确",
        };
        detail.into()
    }

    fn phone_number_invalid(&self, _reason: InvalidPhoneNumber) -> Cow<'static, str> {
        "手机号格式不正确".into()
    }

    fn credit_card_invalid(&self, _reason: InvalidCreditCard) -> Cow<'static, str> {
        "银行卡号格式不正确".into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(garde::Validate)]
    struct DemoDto {
        #[garde(length(min = 2, max = 5))]
        name: String,
        #[garde(range(min = 1, max = 100))]
        age: i32,
    }

    #[test]
    fn test_validate_zh_messages() {
        let dto = DemoDto {
            name: "a".to_string(),
            age: 200,
        };
        let report = validate(&dto).unwrap_err();
        let msgs: Vec<String> = report.iter().map(|(p, e)| format!("{p}: {e}")).collect();
        let joined = msgs.join("; ");
        assert!(
            joined.contains("长度不能少于 2"),
            "应包含长度下限中文消息: {joined}"
        );
        assert!(
            joined.contains("数值不能大于 100"),
            "应包含范围上限中文消息: {joined}"
        );
        assert!(joined.contains("name"), "应包含字段路径: {joined}");
    }

    #[test]
    fn test_validate_ok() {
        let dto = DemoDto {
            name: "abcd".to_string(),
            age: 50,
        };
        assert!(validate(&dto).is_ok());
    }

    /// b437：业务类型表必须覆盖 `infer_business_type` 的**每一个**产出码。
    ///
    /// 这一条是双向的：表里有但推断不出来的码（死配置）也报——否则导出里会出现
    /// "某种永不发生的类型"，下一个人删表项时不知道它其实没被用。
    #[test]
    fn business_types_cover_every_inferable_code() {
        use crate::middleware::oper_log::infer_business_type;
        use axum::http::Method;

        // 每个 code 至少有一条真实形状能推断出来
        let samples: &[(&str, i32)] = &[
            ("/system/user", 1),            // POST → 新增
            ("/system/user/2", 2),          // PUT → 修改
            ("/system/user/2", 3),          // DELETE → 删除
            ("/monitor/operlog/export", 5), // */export → 导出
            ("/system/user/import", 6),     // */import → 导入
            ("/monitor/online/abc", 7),     // 强退（DELETE）
            ("/tool/gen/code", 8),          // 生成代码（POST）
            ("/monitor/operlog/clean", 9),  // 清空
            ("/logout", 0),                 // 其他
        ];
        for (path, want) in samples {
            let method = match *want {
                2 => Method::PUT,
                3 => Method::DELETE,
                _ => Method::POST,
            };
            // 强退只在 DELETE 上成立，清空/删除类按各自方法
            let method = match *want {
                7 => Method::DELETE,
                9 => Method::DELETE,
                _ => method,
            };
            assert_eq!(
                infer_business_type(method, path),
                *want,
                "样本 {path} 推断结果与预期不一致"
            );
            assert!(
                OPER_BUSINESS_TYPES.iter().any(|(c, _, _)| c == want),
                "业务类型 {want} 能推断出来但表里没有文案（导出会露出裸数字）"
            );
        }
        // 4（授权）当前没有推断路径，属字典里的历史档：允许存在但要显式登记理由。
        // 这里只断言"表里没有它推断不出来又没理由的码"——用白名单形式写死。
        const NO_INFERENCE_OK: &[i32] = &[4];
        let producible: Vec<i32> = {
            let mut v: Vec<i32> = samples.iter().map(|(_, c)| *c).collect();
            v.sort_unstable();
            v.dedup();
            v
        };
        for (code, _, _) in OPER_BUSINESS_TYPES {
            assert!(
                producible.contains(code) || NO_INFERENCE_OK.contains(code),
                "业务类型 {code} 在表里但没有任何推断路径能产出它，也没登记豁免理由"
            );
        }
        // 回退：未登记的码不得被吞成空串
        assert_eq!(oper_business_type(99), "99");
        assert_eq!(oper_business_type(3), "删除");
    }

    #[test]
    fn test_module_title_lookup() {
        assert_eq!(module_title("module.user"), "用户管理");
        assert_eq!(module_title("module.other"), "其他");
        // G5 WebHook 模块操作日志标题
        assert_eq!(module_title("module.webHook"), "WebHook 订阅");
    }

    #[test]
    fn test_module_title_fallback_raw() {
        // 旧中文数据：key 查无 → 原样返回
        assert_eq!(module_title("用户管理"), "用户管理");
    }

    #[test]
    fn test_module_keys_matching_zh() {
        // "用户" 命中"用户管理"(user) 与"在线用户"(online)
        let keys = module_keys_matching("用户");
        assert!(keys.contains(&"module.user"), "应匹配用户管理: {keys:?}");
        assert!(keys.contains(&"module.online"), "应匹配在线用户: {keys:?}");
    }

    #[test]
    fn test_module_keys_matching_en() {
        // "user" 命中 "User Management"(user) 与 "Online Users"(online，子串)
        let keys = module_keys_matching("USER");
        assert!(keys.contains(&"module.user"), "应匹配 user: {keys:?}");
        assert!(
            keys.contains(&"module.online"),
            "应匹配 online users: {keys:?}"
        );
    }

    #[test]
    fn test_locale_default() {
        // 无 task-local 时回退 zh-CN
        assert_eq!(current_locale(), "zh-CN");
        assert!(is_zh());
    }

    // ---------- 以下为补充覆盖：task-local / sync 注入 / tr! / ZhCn 文案 ----------

    #[tokio::test]
    async fn current_locale_uses_task_local() {
        // task-local 注入 en-US → 作用域内 current_locale 返回 en-US 且非中文
        let got = LOCALE
            .scope("en-US".to_string(), async {
                assert!(!is_zh(), "作用域内应已切换为英文");
                current_locale()
            })
            .await;
        assert_eq!(got, "en-US");
    }

    #[tokio::test]
    async fn current_locale_falls_back_for_unknown_task_local() {
        // task-local 注入未知语言（fr-FR）→ 回退 zh-CN
        let got = LOCALE
            .scope("fr-FR".to_string(), async { current_locale() })
            .await;
        assert_eq!(got, "zh-CN");
    }

    #[test]
    fn with_locale_sync_sets_and_clears() {
        // 默认 zh-CN
        assert_eq!(current_locale(), "zh-CN");
        // 注入 en-US 生效
        let r = with_locale_sync("en-US", || {
            assert_eq!(current_locale(), "en-US");
            assert!(!is_zh());
            assert_eq!(pick("中文", "English"), "English");
            "done"
        });
        assert_eq!(r, "done");
        // 闭包结束后 thread-local 被清除，回退默认
        assert_eq!(current_locale(), "zh-CN");
        assert!(is_zh());
        assert_eq!(pick("中文", "English"), "中文");
    }

    /// b524：嵌套调用离开内层时恢复外层值，而不是一律清成 None。
    #[test]
    fn with_locale_sync_restores_previous_locale_when_nested() {
        let got = with_locale_sync("en-US", || {
            assert_eq!(current_locale(), "en-US");
            let inner = with_locale_sync("zh-CN", current_locale);
            assert_eq!(inner, "zh-CN");
            current_locale()
        });
        assert_eq!(got, "en-US", "内层退出后必须恢复外层 en-US");
        assert_eq!(current_locale(), "zh-CN", "外层退出后恢复默认");
    }

    /// b524：闭包 panic 展开时也必须恢复进入前的 locale，不能把本次请求的语言
    /// 残留在复用的工作线程上污染后续请求。
    #[test]
    fn with_locale_sync_restores_previous_locale_on_panic() {
        let observed_after_inner_panic = with_locale_sync("en-US", || {
            let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                with_locale_sync("zh-CN", || {
                    assert_eq!(current_locale(), "zh-CN");
                    panic!("模拟 spawn_blocking 闭包 panic");
                })
            }));
            assert!(panicked.is_err(), "内层闭包应 panic");
            current_locale()
        });
        assert_eq!(
            observed_after_inner_panic, "en-US",
            "内层 panic 后必须恢复外层 en-US，而不是残留 zh-CN/None"
        );
        assert_eq!(
            current_locale(),
            "zh-CN",
            "外层退出后 thread-local 必须恢复默认"
        );
    }

    #[test]
    fn tr_macro_translates_with_interpolation() {
        // 无插值：取到非空翻译
        let msg = crate::tr!("error.common.not_found");
        assert!(!msg.is_empty());
        // 插值：{{max}} 被替换
        let too_large = crate::tr!("error.file.too_large", max = 10);
        assert!(too_large.contains("10"), "实际: {too_large}");
        assert!(too_large.contains("MB"), "实际: {too_large}");
    }

    #[test]
    fn module_titles_keys_are_unique_and_nonempty() {
        let mut seen = std::collections::HashSet::new();
        for (k, zh, en) in MODULE_TITLES {
            assert!(!k.is_empty());
            assert!(!zh.is_empty());
            assert!(!en.is_empty());
            assert!(seen.insert(*k), "模块 key 重复: {k}");
        }
    }

    #[test]
    fn zhcn_i18n_messages() {
        use garde::i18n::{InvalidEmail, InvalidUrl, IpKind};
        let zh = ZhCn;
        assert_eq!(zh.length_lower_than(2), "长度不能少于 2");
        assert_eq!(zh.length_greater_than(5), "长度不能超过 5");
        assert_eq!(zh.range_lower_than(&1), "数值不能小于 1");
        assert_eq!(zh.range_greater_than(&100), "数值不能大于 100");
        assert_eq!(zh.email_invalid(InvalidEmail::Empty), "邮箱不能为空");
        assert_eq!(zh.email_invalid(InvalidEmail::MissingAt), "邮箱缺少 @ 符号");
        assert_eq!(
            zh.email_invalid(InvalidEmail::UserLengthExceeded),
            "邮箱用户名部分过长"
        );
        assert_eq!(
            zh.email_invalid(InvalidEmail::InvalidUser),
            "邮箱用户名含非法字符"
        );
        assert_eq!(
            zh.email_invalid(InvalidEmail::DomainLengthExceeded),
            "邮箱域名过长"
        );
        assert_eq!(
            zh.email_invalid(InvalidEmail::InvalidDomain),
            "邮箱域名含非法字符"
        );
        assert_eq!(zh.url_invalid(InvalidUrl::EmptyHost), "URL 缺少主机名");
        assert_eq!(zh.url_invalid(InvalidUrl::InvalidPort), "URL 端口号无效");
        assert_eq!(
            zh.url_invalid(InvalidUrl::RelativeUrlWithoutBase),
            "相对 URL 缺少基础地址"
        );
        assert_eq!(zh.pattern_no_match(&"x"), "格式不正确");
        assert_eq!(zh.contains_missing(&"A"), "必须包含 A");
        assert_eq!(zh.prefix_missing(&"A"), "必须以 A 开头");
        assert_eq!(zh.suffix_missing(&"A"), "必须以 A 结尾");
        assert_eq!(zh.required_not_set(), "不能为空");
        assert_eq!(zh.ascii_invalid(), "仅允许 ASCII 字符");
        assert_eq!(zh.alphanumeric_invalid(), "仅允许字母和数字");
        assert_eq!(zh.matches_field_mismatch(&"pwd"), "与字段 pwd 不一致");
        assert_eq!(zh.ip_invalid(IpKind::V4), "IPv4 地址格式不正确");
        assert_eq!(zh.ip_invalid(IpKind::V6), "IPv6 地址格式不正确");
        assert_eq!(
            zh.phone_number_invalid(garde::i18n::InvalidPhoneNumber::Invalid),
            "手机号格式不正确"
        );
        assert_eq!(
            zh.credit_card_invalid(garde::i18n::InvalidCreditCard::InvalidFormat),
            "银行卡号格式不正确"
        );
    }

    #[test]
    fn validate_en_locale_uses_english_messages() {
        // en-US 注入下 validate 走默认英文文案（非中文）
        let dto = DemoDto {
            name: "a".to_string(),
            age: 200,
        };
        let err = with_locale_sync("en-US", || validate(&dto)).unwrap_err();
        let joined: Vec<String> = err.iter().map(|(p, e)| format!("{p}: {e}")).collect();
        let joined = joined.join("; ");
        assert!(!joined.contains("长度不能少于"), "不应含中文: {joined}");
        assert!(joined.contains("lower than"), "应含英文长度消息: {joined}");
    }

    // ==================== 批七十四 B2：i18n 键必须真的解析得出来 ====================
    //
    // 缺陷形状（本批实测抓到 8 条，`error.dataRule.*` 全部）：新键被追加到 yml **文件末尾**，
    // 而末尾那一段的顶层节是 `alert:` ⇒ 实际路径是 `alert.dataRule.*`。rust_i18n 查不到时
    // **把键名原样返回**（实测 `t!("error.dataRule.value_too_long")` 返回
    // `"error.dataRule.value_too_long"`），于是：
    // - 接口照常 400，消息体是键名 ⇒ 用户看到 `error.dataRule.name_invalid`；
    // - `assert_eq!(err.message, crate::tr!("同一条键"))` 形状的既有单测**两边同时是键名**，恒真；
    // - e2e 只看 `code` 时同样看不见。
    // ⇒ 唯一不虚的判据是直接对账 yml 本体：键路径必须在**每一份** locale 里作为叶子存在。
    //
    // 第二把锁是双语对称性：`fallback = "zh-CN"` 下 en 缺键 ⇒ 英文用户静默收中文，
    // zh 缺键 ⇒ 中文用户收英文。两侧都"看起来正常"，只有集合相等判据能看见。

    /// 缩进式 yml → 叶子键路径集合。
    ///
    /// 只支持本仓 `locales/*.yml` 的规则形态（`indent + key:` 后跟标量或更深一层）；
    /// 注释行、空行、列表项不参与。**刻意不引 serde_yaml**：判据要能独立成立，
    /// 不能依赖运行时加载器——那正是本锁要检验的对象。
    fn yml_leaf_paths(text: &str) -> std::collections::BTreeSet<String> {
        yml_leaf_texts(text).into_keys().collect()
    }

    /// 与 [`yml_leaf_paths`] **同一个**缩进栈解析器，只是把叶子**文本**也带出来。
    ///
    /// 分成两份实现就会漂移：占位符对账需要值，键集对账需要路径——两份解析器一旦
    /// 对"`|` 块算不算叶子"这类边界判断不一致，两把锁看到的语言包就不是同一份文件。
    fn yml_leaf_texts(text: &str) -> std::collections::BTreeMap<String, String> {
        let mut leaves = std::collections::BTreeMap::new();
        // (缩进, 键名) 栈：遇到不深于当前的键就回退到它的兄弟层
        let mut stack: Vec<(usize, String)> = Vec::new();
        for raw in text.lines() {
            let s = raw.trim();
            if s.is_empty() || s.starts_with('#') || s.starts_with("- ") {
                continue;
            }
            let indent = raw.len() - raw.trim_start().len();
            let Some(colon) = s.find(':') else { continue };
            let key = s[..colon].trim();
            if key.is_empty()
                || key.contains(' ')
                || !key
                    .chars()
                    .all(|c| c.is_alphanumeric() || c == '_' || c == '.')
            {
                continue;
            }
            let value = s[colon + 1..].trim();
            while stack.last().is_some_and(|(i, _)| *i >= indent) {
                stack.pop();
            }
            let mut path: Vec<String> = stack.iter().map(|(_, k)| k.clone()).collect();
            path.push(key.to_string());
            // 有值 = 叶子；`|` / `>` 多行块本仓未使用，出现即按叶子处理（保守：宁可多纳入）
            if !value.is_empty() && value != "|" && value != ">" {
                leaves.insert(path.join("."), value.to_string());
            }
            stack.push((indent, key.to_string()));
        }
        leaves
    }

    /// 抽取一个叶子文本里的占位符名。
    ///
    /// 返回 `(百分号形态集合, 裸花括号形态集合)`：后者**恒应为空**（rust_i18n 不认 `{x}`，
    /// 会把字面量显示给用户），单独返回是为了让判据能给出可定位的失败信息。
    fn placeholders(text: &str) -> (std::collections::BTreeSet<String>, Vec<String>) {
        let mut pct = std::collections::BTreeSet::new();
        let mut bare = Vec::new();
        let chars: Vec<char> = text.chars().collect();
        let mut i = 0usize;
        while i < chars.len() {
            if chars[i] == '{' {
                let mut j = i + 1;
                let mut buf = String::new();
                while j < chars.len() && (chars[j].is_alphanumeric() || chars[j] == '_') {
                    buf.push(chars[j]);
                    j += 1;
                }
                if j < chars.len() && chars[j] == '}' && !buf.is_empty() {
                    let preceded_by_pct = i > 0 && chars[i - 1] == '%';
                    if preceded_by_pct {
                        pct.insert(buf);
                    } else {
                        bare.push(buf);
                    }
                    i = j + 1;
                    continue;
                }
            }
            i += 1;
        }
        (pct, bare)
    }

    /// 全仓 `tr!("key", a = …, b = …)` 调用点：`(文件, 行号, 键, 实参名列表)`。
    ///
    /// 括号深度计数找配对右括号（实参表达式里可能有嵌套括号与字符串内的逗号），再按
    /// **顶层逗号**切分（[`split_top_level_commas`]）——不能按行切，`tr!` 常跨行书写。
    fn tr_call_sites(files: &[(String, String)]) -> Vec<(String, usize, String, Vec<String>)> {
        let mut out = Vec::new();
        for (rel, text) in files {
            let chars: Vec<char> = text.chars().collect();
            let needle: Vec<char> = "tr!(".chars().collect();
            let mut i = 0usize;
            while i + needle.len() <= chars.len() {
                if chars[i..i + needle.len()] != needle[..] {
                    i += 1;
                    continue;
                }
                // 词边界：`include_str!(` / `concat!(` 之类宏名以 `tr!(` 结尾，
                // 不掐边界会把它们的字面量参数当成 i18n 键（首轮实测正是如此，
                // 报出 `tr!("../../templates/entity.tera")` 这种假违规）。
                if i > 0 && (chars[i - 1].is_alphanumeric() || chars[i - 1] == '_') {
                    i += 1;
                    continue;
                }
                let start = i + needle.len();
                let mut depth = 1usize;
                let mut j = start;
                while j < chars.len() && depth > 0 {
                    match chars[j] {
                        '(' | '[' | '{' => depth += 1,
                        ')' | ']' | '}' => depth -= 1,
                        _ => {}
                    }
                    if depth == 0 {
                        break;
                    }
                    j += 1;
                }
                if depth != 0 {
                    i += 1;
                    continue;
                }
                let args_text: String = chars[start..j].iter().collect();
                let parts = split_top_level_commas(&args_text);
                if let Some(first) = parts.first() {
                    let key = strip_string_literal(first);
                    if !key.is_empty() {
                        let arg_names = parts[1..]
                            .iter()
                            .filter_map(|p| {
                                let name = p.split('=').next()?.trim();
                                if name.is_empty()
                                    || !name.chars().all(|c| c.is_alphanumeric() || c == '_')
                                {
                                    None
                                } else {
                                    Some(name.to_string())
                                }
                            })
                            .collect();
                        let line = chars[..i].iter().filter(|c| **c == '\n').count() + 1;
                        out.push((rel.clone(), line, key, arg_names));
                    }
                }
                i = j;
            }
        }
        out
    }

    /// 按顶层逗号切分（忽略嵌套 `()`/`[]`/`{}` 与字符串字面量内的逗号）
    fn split_top_level_commas(s: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut cur = String::new();
        let mut depth = 0i32;
        let mut in_str = false;
        let mut prev_backslash = false;
        for c in s.chars() {
            if in_str {
                cur.push(c);
                if c == '"' && !prev_backslash {
                    in_str = false;
                }
                prev_backslash = c == '\\' && !prev_backslash;
                continue;
            }
            match c {
                '"' => {
                    in_str = true;
                    prev_backslash = false;
                    cur.push(c);
                }
                '(' | '[' | '{' => {
                    depth += 1;
                    cur.push(c);
                }
                ')' | ']' | '}' => {
                    depth -= 1;
                    cur.push(c);
                }
                ',' if depth == 0 => {
                    out.push(cur.trim().to_string());
                    cur = String::new();
                }
                _ => cur.push(c),
            }
        }
        if !cur.trim().is_empty() {
            out.push(cur.trim().to_string());
        }
        out
    }

    /// `"error.a.b"` ⇒ `error.a.b`；非字符串字面量 ⇒ 空串
    fn strip_string_literal(s: &str) -> String {
        let t = s.trim();
        let core = t.strip_prefix("r#\"").or(t.strip_prefix('"'));
        match core {
            Some(c) => {
                let c = c.strip_suffix("\"#").unwrap_or(c);
                let c = c.strip_suffix('"').unwrap_or(c);
                c.to_string()
            }
            None => String::new(),
        }
    }

    /// 字面量的 i18n 键形态：首段 ∈ 某份 yml 的顶层节，且 ≥2 段、每段是非空 ASCII 标识符。
    /// 返回**段数**（供"两段必须来自 `tr!(`"的门槛使用），不匹配返回 None。
    fn i18n_key_shape(lit: &str, prefixes: &[String]) -> Option<usize> {
        let segs: Vec<&str> = lit.split('.').collect();
        if segs.len() < 2 || !prefixes.iter().any(|p| *p == segs[0]) {
            return None;
        }
        if segs
            .iter()
            .any(|s| s.is_empty() || !s.chars().all(|c| c.is_alphanumeric() || c == '_'))
        {
            return None;
        }
        Some(segs.len())
    }

    /// 该开引号之前（跨过换行与空白）是否为 `tr!(` —— 即这个字面量是 `tr!` 的第一个实参
    fn follows_tr_call(chars: &[char], quote_idx: usize) -> bool {
        let mut k = quote_idx;
        while k > 0 && chars[k - 1].is_whitespace() {
            k -= 1;
        }
        k >= 4
            && chars[k - 4] == 't'
            && chars[k - 3] == 'r'
            && chars[k - 2] == '!'
            && chars[k - 1] == '('
    }

    /// 收集生产码里的 i18n 键字面量，**两路并集**（缺一各有盲区）：
    /// A. `tr!("…")` 的第一实参——任意段数（本仓有 7 条两段键，如 `common.enabled`、
    ///    `websocket.connected`，只按形状门槛会全部漏）；
    /// B. 三段以上的点号字面量——**不要求文本上出现 `tr!(`**：本仓有 7 条键经 `macro_rules!`
    ///    以 `$key` 形式传进 `tr!`（`error.ak.*`），只按 A 会全部漏。
    ///
    /// 两段串必须来自 A 才收：`"notice.published"` 是 **WebHook 事件名**而不是键
    /// （`sys_notice_handler.rs` 实撞形状），只看形状就会把它误判成"缺文案的键"。
    fn key_literals(files: &[(String, String)], prefixes: &[String]) -> Vec<String> {
        let mut out = std::collections::BTreeSet::new();
        for (_, text) in files {
            let chars: Vec<char> = text.chars().collect();
            let mut i = 0usize;
            while i < chars.len() {
                if chars[i] != '"' {
                    i += 1;
                    continue;
                }
                let mut j = i + 1;
                let mut buf = String::new();
                let mut closed = false;
                let mut escaped = false;
                while j < chars.len() {
                    match chars[j] {
                        // 含转义（`\"`、`\\`）的串一律不当键：键名里没有反斜杠
                        '\\' => {
                            escaped = true;
                            j += 2;
                        }
                        '"' => {
                            closed = true;
                            break;
                        }
                        '\n' => break,
                        c => {
                            buf.push(c);
                            j += 1;
                        }
                    }
                }
                if closed
                    && !escaped
                    && i18n_key_shape(&buf, prefixes)
                        .is_some_and(|segs| segs >= 3 || follows_tr_call(&chars, i))
                {
                    out.insert(buf);
                }
                i = j + 1;
            }
        }
        out.into_iter().collect()
    }

    /// 在每一份 locale 里查不到的键 ⇒ `"键 缺席于 [文件名…]"`
    fn unresolved_i18n_keys(
        keys: &[String],
        sets: &[(&String, &std::collections::BTreeSet<String>)],
    ) -> Vec<String> {
        keys.iter()
            .filter_map(|k| {
                let absent: Vec<String> = sets
                    .iter()
                    .filter(|(_, set)| !set.contains(k))
                    .map(|(name, _)| name.to_string())
                    .collect();
                (!absent.is_empty()).then(|| format!("{k} 缺席于 {absent:?}"))
            })
            .collect()
    }

    /// 语言包清单来自 **readdir**，不是写死的两份文件名。
    ///
    /// 写死时新增第三语言（`ja-JP.yml`）**完全不进任何锁**：键集对等、占位符对账、
    /// 键可解析三把全部只比 zh/en，新语言可以整文件缺键而 CI 全绿。rust_i18n 会把
    /// locales 目录整体编进来，所以扫描面也必须跟着目录走。
    fn locale_files() -> Vec<(String, String)> {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("locales");
        let mut names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap_or_else(|e| panic!("读取 locales 目录失败: {e}"))
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                (p.extension().and_then(|x| x.to_str()) == Some("yml")).then(|| {
                    p.file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .to_string()
                })
            })
            .collect();
        names.sort();
        assert!(
            names.len() >= 2,
            "locales 目录只剩 {} 份语言包（{names:?}）——目录定位失效不是\"语言包被精简\"",
            names.len()
        );
        for must in ["zh-CN.yml", "en-US.yml"] {
            assert!(
                names.iter().any(|n| n == must),
                "语言包清单里少了 {must}（实际 {names:?}），三把 i18n 锁的比较基准会一起错位"
            );
        }
        names
            .into_iter()
            .map(|name| {
                let p = dir.join(&name);
                (
                    name,
                    std::fs::read_to_string(&p)
                        .unwrap_or_else(|e| panic!("读取 {} 失败: {e}", p.display())),
                )
            })
            .collect()
    }

    /// 采集面改走共享扫描器（批七十五 B9）：`#[cfg(test)]` 截断 + 注释行置空这两条语义
    /// 与 `handler/api_contract_guard.rs` 必须同源，否则同一份源码在两个锁里形态不同。
    /// 本锁**含**集成测试目录——`tr!` 也出现在集成用例里，漏掉就是半边覆盖。
    fn src_prod_files() -> Vec<(String, String)> {
        let files = crate::common::prod_scan::prod_files(&crate::common::prod_scan::Scan {
            include_integration_tests: true,
            ..Default::default()
        });
        // 采集面地板（本轮实测：全仓 .rs 上百个）——扫描器扫不到东西时本锁必须红，
        // 不能靠"键数量也一起掉了"间接暴露（那是把 A 的失效洗成 B 的失败信息）
        crate::common::prod_scan::require_volume(&files, 80, 20_000, "i18n 键锁采集面");
        files
            .into_iter()
            .map(|f| {
                let text = f.text();
                (f.rel, text)
            })
            .collect()
    }

    #[test]
    fn every_i18n_key_literal_resolves_in_all_locales() {
        let locales = locale_files();
        let sets: Vec<(String, std::collections::BTreeSet<String>)> = locales
            .iter()
            .map(|(name, text)| (name.clone(), yml_leaf_paths(text)))
            .collect();
        // 顶层节前缀取自 yml 自身：新增一节自动进入扫描面，不需要改锁
        let mut prefixes: Vec<String> = Vec::new();
        for (_, set) in sets.iter() {
            for k in set {
                let top = k.split('.').next().unwrap_or("").to_string();
                if !prefixes.contains(&top) {
                    prefixes.push(top);
                }
            }
        }
        prefixes.sort();
        let keys = key_literals(&src_prod_files(), &prefixes);
        // 非零探针：生产码里应有数百个键字面量，过小说明扫描器或前缀集合坏了（否则下面的 0 是虚零）
        assert!(
            keys.len() > 400,
            "生产码 i18n 键字面量异常偏少（实际 {}，前缀集 {prefixes:?}）",
            keys.len()
        );
        let refs: Vec<(&String, &std::collections::BTreeSet<String>)> =
            sets.iter().map(|(n, s)| (n, s)).collect();
        let missing = unresolved_i18n_keys(&keys, &refs);
        assert!(
            missing.is_empty(),
            "存在查不到文案的 i18n 键（rust_i18n 会把键名原样返回给用户，\
             而 `assert_eq!(msg, tr!(同键))` 形状的锁对此恒真）:\n{}",
            missing.join("\n")
        );
    }

    #[test]
    fn locale_files_have_identical_key_sets() {
        let locales = locale_files();
        let sets: Vec<(String, std::collections::BTreeSet<String>)> = locales
            .iter()
            .map(|(n, t)| (n.clone(), yml_leaf_paths(t)))
            .collect();
        for (n, s) in &sets {
            assert!(
                s.len() > 400,
                "{n} 叶子数异常（{}），解析器可能失效",
                s.len()
            );
        }
        // 逐份与第一份比（不是"只比 [0] 与 [1]"）：第三语言加入后自动进比较面
        let base = &sets[0];
        let mut drift = Vec::new();
        for (n, s) in sets.iter().skip(1) {
            let only_base: Vec<&String> = base.1.difference(s).collect();
            let only_other: Vec<&String> = s.difference(&base.1).collect();
            if !only_base.is_empty() || !only_other.is_empty() {
                drift.push(format!(
                    "{n}: 仅 {b} = {ob:?}；仅 {n} = {oo:?}",
                    b = base.0,
                    ob = only_base,
                    oo = only_other
                ));
            }
        }
        assert!(
            drift.is_empty(),
            "语言包键集不对称（fallback=zh-CN 下 en 缺键＝英文用户静默收中文，\
             zh 缺键＝中文用户收英文）:\n{}",
            drift.join("\n")
        );
    }

    /// 每个 `tr!("…")` 的键**首段**必须是某份语言包的顶层节。
    ///
    /// 这条补的是原 `i18n_key_shape` 的反面：它按"首段 ∈ 顶层节"来判断一个字符串像不像
    /// i18n 键，于是**首段整体写错**（`oauth.xxx` 而语言包只有 `login`）或**新节忘了建**
    /// 的键会被判成"不像键"而静默跳过——恰好是"键名原样吐给用户"那条路径看不见。
    /// 改用调用点做输入：`tr!` 的第一个参数按定义就是一次 i18n 查找，没有"不像键"的余地。
    #[test]
    fn every_tr_call_key_root_is_a_real_locale_section() {
        let locales = locale_files();
        let mut roots: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        for (_, text) in locales.iter() {
            for k in yml_leaf_paths(text) {
                if let Some(top) = k.split('.').next() {
                    roots.insert(top.to_string());
                }
            }
        }
        assert!(
            roots.len() >= 2,
            "语言包顶层节只剩 {roots:?}——解析器或文件定位失效"
        );
        let sites = tr_call_sites(&src_prod_files());
        let bad: Vec<String> = sites
            .iter()
            .filter(|(_, _, key, _)| {
                let segs: Vec<&str> = key.split('.').collect();
                segs.len() < 2 || !roots.contains(segs[0])
            })
            .map(|(rel, line, key, _)| format!("{rel}:{line} tr!(\"{key}\")"))
            .collect();
        assert!(
            bad.is_empty(),
            "存在首段不是任何语言包顶层节的 tr! 键（这类键在旧判据下被判成\"不像键\"而跳过，\
             实际运行时会把键名原样返回给用户）:\n{}",
            bad.join("\n")
        );
    }

    /// b427：**完整路径**必须是真实叶子——上一条只校验首段，而 rust-i18n 在键不存在时
    /// 回退成**键名本身**：`error.excel.fields_unknown` 会原样出现在用户界面上（提示条里
    /// 一串 ASCII 点号，比任何文案错误都更显眼）。首段存在、叶子不存在是这类缺陷的
    /// **全部形态**，而它此前的可见性为零（判据绿、界面烂）。
    ///
    /// 两条判据分工：上一条报"连 section 都不是"（拼错大类），本条报"section 对、key 不存在"
    /// （改名/删文案没同步）。保留两条而不是合并，是因为错误提示指向不同的人为动作。
    #[test]
    fn every_tr_call_key_resolves_to_a_real_localized_text() {
        let texts: Vec<(String, std::collections::BTreeMap<String, String>)> = locale_files()
            .into_iter()
            .map(|(loc, t)| (loc, yml_leaf_texts(&t)))
            .collect();
        assert!(
            texts.len() >= 2,
            "只找到 {} 个语言包（至少 zh-CN / en-US）——文件定位失效，本判据不得据此判通过",
            texts.len()
        );
        for (loc, map) in &texts {
            assert!(
                map.len() >= 500,
                "{loc} 只解析出 {} 个叶子键（下限 500）——缩进栈解析器走偏，本轮不作数",
                map.len()
            );
        }
        let sites = tr_call_sites(&src_prod_files());
        assert!(
            sites.len() >= 500,
            "只采到 {} 个 tr! 调用点（下限 500）——采集面走偏，本轮不作数",
            sites.len()
        );
        let mut missing: Vec<String> = Vec::new();
        for (rel, line, key, _) in &sites {
            for (loc, map) in &texts {
                if !map.contains_key(key) {
                    missing.push(format!("{rel}:{line} [{loc}] tr!(\"{key}\")"));
                }
            }
        }
        assert!(
            missing.is_empty(),
            "存在语言包里不存在的 tr! 键（rust-i18n 会把键名原样返回，用户界面直接显示 \
             `error.xxx.yyy`）:\n{}",
            missing.join("\n")
        );
    }

    /// 判据（纯函数，真实数据与控制组共用）：`tr!` 实参与文案占位符必须**双向**对得上。
    ///
    /// 四条方向各对应一种"用户看得见的坏"：
    /// ① 文案里有裸 `{x}` ⇒ rust_i18n 只替换 `%{x}`，用户**原样看到** `{x}`
    ///    （批七十五实测 4 条分片上传文案正是此形：`分片未收齐（已收 {received}/{total}）`）；
    /// ② 文案要 `%{x}` 而调用侧没传 ⇒ 用户看到 `%{x}` 字面；
    /// ③ 调用侧传了 `x = …` 而文案没有 `%{x}` ⇒ 参数被静默丢弃（"超过 %{max}MB" 变成没有数字）；
    /// ④ 双语占位符集合不等 ⇒ 中文正常、英文带字面量（或反之），只在切换语言时暴露。
    fn placeholder_problems(
        sites: &[(String, usize, String, Vec<String>)],
        texts: &[(String, std::collections::BTreeMap<String, String>)],
    ) -> Vec<String> {
        let mut out = Vec::new();
        for (rel, line, key, args) in sites {
            // 同一键在不同 locale 的占位符集合（用于 ④）
            let mut per_locale: Vec<(&String, std::collections::BTreeSet<String>)> = Vec::new();
            let mut referenced = false;
            for (loc, map) in texts {
                let Some(leaf) = map.get(key) else { continue };
                referenced = true;
                let (pct, bare) = placeholders(leaf);
                for b in &bare {
                    out.push(format!(
                        "{rel}:{line} [{loc}] {key}: 文案含裸花括号占位符 {{{b}}}——rust_i18n 只替换 \
                         %{{…}}，用户会原样看到 {b}（正确写法：%{{{b}}}）"
                    ));
                }
                for p in &pct {
                    if !args.iter().any(|a| a == p) {
                        out.push(format!(
                            "{rel}:{line} [{loc}] {key}: 文案要 %{{{p}}}，但调用侧未传参数 {p}"
                        ));
                    }
                }
                for a in args {
                    if !pct.contains(a) {
                        out.push(format!(
                            "{rel}:{line} [{loc}] {key}: 调用侧传了 {a} = …，但文案没有 %{{{a}}} \
                             ⇒ 该值被静默丢弃，用户看不到它"
                        ));
                    }
                }
                per_locale.push((loc, pct));
            }
            if referenced && per_locale.len() >= 2 {
                for i in 1..per_locale.len() {
                    if per_locale[0].1 != per_locale[i].1 {
                        out.push(format!(
                            "{rel}:{line} {key}: 双语占位符集合不等（[{}] {:?} vs [{}] {:?}）\
                             ⇒ 一种语言正常、另一种带字面量",
                            per_locale[0].0, per_locale[0].1, per_locale[i].0, per_locale[i].1
                        ));
                    }
                }
            }
        }
        out
    }

    #[test]
    fn i18n_placeholders_match_tr_call_args() {
        let locales = locale_files();
        let texts: Vec<(String, std::collections::BTreeMap<String, String>)> = locales
            .iter()
            .map(|(n, t)| (n.clone(), yml_leaf_texts(t)))
            .collect();
        let sites = tr_call_sites(&src_prod_files());
        // 非零探针：全仓 tr! 调用点是千级（实测 1500+），个位数说明采集器或解析器坏了
        assert!(
            sites.len() > 300,
            "tr! 调用点异常偏少（实际 {}）——采集面坏了，下面的 0 是虚零",
            sites.len()
        );
        let with_args = sites.iter().filter(|s| !s.3.is_empty()).count();
        assert!(
            with_args > 30,
            "带插值参数的 tr! 调用点只有 {with_args} 处，判据即将退化成恒真"
        );
        let problems = placeholder_problems(&sites, &texts);
        assert!(
            problems.is_empty(),
            "i18n 插值参数与文案占位符不符（四种形态都是用户看得见的坏）:\n{}",
            problems.join("\n")
        );
    }

    /// 控制组：四条方向**各**必须能失败，且正确写法不得报。
    #[test]
    fn placeholder_guard_catches_synthetic_violations() {
        let mut zh = std::collections::BTreeMap::new();
        let mut en = std::collections::BTreeMap::new();
        let sites: Vec<(String, usize, String, Vec<String>)> = vec![
            // ① 裸花括号
            (
                "src/a.rs".into(),
                1,
                "error.k.bare".into(),
                vec!["x".into()],
            ),
            // ② 文案要 %{y} 但没传
            ("src/a.rs".into(), 2, "error.k.missing_arg".into(), vec![]),
            // ③ 传了 z 但文案没有 %{z}
            (
                "src/a.rs".into(),
                3,
                "error.k.unused_arg".into(),
                vec!["z".into()],
            ),
            // ④ 双语占位符不等
            (
                "src/a.rs".into(),
                4,
                "error.k.locale_drift".into(),
                vec!["n".into()],
            ),
            // 正例：完全对齐
            ("src/a.rs".into(), 5, "error.k.ok".into(), vec!["n".into()]),
        ];
        zh.insert("error.k.bare".to_string(), "值 {x} 非法".to_string());
        en.insert("error.k.bare".to_string(), "value {x} invalid".to_string());
        zh.insert("error.k.missing_arg".to_string(), "上限 %{y}".to_string());
        en.insert("error.k.missing_arg".to_string(), "limit %{y}".to_string());
        zh.insert("error.k.unused_arg".to_string(), "没有占位符".to_string());
        en.insert(
            "error.k.unused_arg".to_string(),
            "no placeholder".to_string(),
        );
        zh.insert("error.k.locale_drift".to_string(), "共 %{n} 条".to_string());
        en.insert(
            "error.k.locale_drift".to_string(),
            "total items".to_string(),
        );
        zh.insert("error.k.ok".to_string(), "共 %{n} 条".to_string());
        en.insert("error.k.ok".to_string(), "%{n} items".to_string());
        let texts = vec![("zh-CN".to_string(), zh), ("en-US".to_string(), en)];

        let problems = placeholder_problems(&sites, &texts);
        // 每个坏形态至少贡献一条，正例不贡献 ⇒ 恰好 4 个键名出现在报告里
        for key in [
            "error.k.bare",
            "error.k.missing_arg",
            "error.k.unused_arg",
            "error.k.locale_drift",
        ] {
            assert!(
                problems.iter().any(|p| p.contains(key)),
                "{key} 的坏形态必须被抓到，实际报告:\n{}",
                problems.join("\n")
            );
        }
        assert!(
            !problems.iter().any(|p| p.contains("error.k.ok")),
            "对齐的写法不得被报，否则下一步就是有人把判据调松"
        );

        // 占位符抽取器自身：JSON 形态的花括号不是占位符（否则会大量误报）
        let (pct, bare) = placeholders(r#"响应形如 {"code":200} 且空对象 {} 与 %{real}"#);
        assert_eq!(
            pct.into_iter().collect::<Vec<_>>(),
            vec!["real".to_string()]
        );
        assert!(
            bare.is_empty(),
            "JSON 字面量与空花括号不得被当成占位符: {bare:?}"
        );
    }

    /// 控制组：两把锁不是虚锁（能抓"键写在错的节下"与"双语单边键"两种形状）
    #[test]
    fn i18n_key_guards_catch_synthetic_violations() {
        // ① 本批真实缺陷形状：`error:` 下没有 dataRule，整段被追加到了 `alert:` 末尾
        let misplaced = concat!(
            "error:\n",
            "  common:\n",
            "    parse_failed: 解析失败\n",
            "alert:\n",
            "  evaluate:\n",
            "    fired: 触发\n",
            "  dataRule:\n",
            "    name_invalid: 规则名非法\n",
        );
        let set = yml_leaf_paths(misplaced);
        assert!(
            set.contains("alert.dataRule.name_invalid"),
            "解析器必须把错位键归到它实际所在的节: {set:?}"
        );
        assert!(
            !set.contains("error.dataRule.name_invalid"),
            "错位键不得被算作存在于 error 节下，否则本锁对这个缺陷是瞎的"
        );
        let keys = vec![
            "error.common.parse_failed".to_string(),
            "error.dataRule.name_invalid".to_string(),
        ];
        let ok: std::collections::BTreeSet<String> =
            ["error.common.parse_failed", "error.dataRule.name_invalid"]
                .iter()
                .map(|s| s.to_string())
                .collect();
        let zh_name = "zh-CN.yml".to_string();
        let en_name = "en-US.yml".to_string();
        let refs: Vec<(&String, &std::collections::BTreeSet<String>)> =
            vec![(&zh_name, &set), (&en_name, &ok)];
        let missing = unresolved_i18n_keys(&keys, &refs);
        assert_eq!(missing.len(), 1, "只应报出错位的那一条，实际: {missing:?}");
        assert!(
            missing[0].starts_with("error.dataRule.name_invalid")
                && missing[0].contains("zh-CN.yml"),
            "缺失报告必须点名缺它的那一份文件: {missing:?}"
        );
        // ② 单边键：两个方向都必须可见（集合相等判据不是只查一边）
        let zh: std::collections::BTreeSet<String> =
            std::collections::BTreeSet::from(["error.a.b".to_string()]);
        let en: std::collections::BTreeSet<String> =
            std::collections::BTreeSet::from(["error.a.b".to_string(), "error.c.d".to_string()]);
        assert_eq!(zh.difference(&en).count(), 0);
        assert_eq!(en.difference(&zh).count(), 1, "en 单边键必须被抓到");
        // ③ 形状判据本身：段数与前缀的裁决
        let prefixes = vec!["error".to_string(), "msg".to_string(), "notice".to_string()];
        assert_eq!(
            i18n_key_shape("error.auth.token_invalid", &prefixes),
            Some(3)
        );
        assert_eq!(i18n_key_shape("msg.success.default", &prefixes), Some(3));
        assert_eq!(i18n_key_shape("error.single", &prefixes), Some(2));
        assert_eq!(
            i18n_key_shape("db.user.name", &prefixes),
            None,
            "非 yml 顶层节的前缀不得进入扫描面"
        );
        assert_eq!(
            i18n_key_shape("error.a.b/c", &prefixes),
            None,
            "含路径分隔符的串（如路由模板）不得误判为键"
        );
        assert_eq!(i18n_key_shape("error..b", &prefixes), None, "空段不得误判");
        // ④ 两路并集各自都必须有效（少一路就是盲区）
        let files = vec![(
            "src/x.rs".to_string(),
            concat!(
                // A 路：两段键只能靠 `tr!(` 认定
                "tr!(\"error.single\");\n",
                // B 路：三段键即使不经 `tr!(`（macro 以 $key 转发）也要收到
                "ak_err!(\"error.ak.ak_not_found\");\n",
                // 噪声形状：两段的 WebHook 事件名，裸字面量不得当键
                "emit_event(&state, \"notice.published\").await;\n",
                // 转义与跨行形态不得被切成键
                "let esc = \"error.a.c\\\"d\";\n",
                "let multi = \"error.a.\n",
                "d\";\n",
            )
            .to_string(),
        )];
        let got = key_literals(&files, &prefixes);
        assert_eq!(
            got,
            vec![
                "error.ak.ak_not_found".to_string(),
                "error.single".to_string()
            ],
            "A 路（tr! 两段）与 B 路（三段裸字面量）都必须生效，\
             且事件名 `notice.published`、转义串、跨行串都不得进入扫描面: {got:?}"
        );
    }

    // ---------------- b482：校验字段显示名 ----------------

    /// 属性体里是否含**实际规则**（不是仅有 `skip`）。
    ///
    /// 按顶层逗号切规则：`length(chars, min = 1, max = 50), custom(f)` 里逗号在括号内，
    /// 不能被当成分隔符（第一版用 regex 正是在这里被嵌套括号骗过，只抽到 `skip` 字段）。
    fn garde_body_has_real_rule(body: &str) -> bool {
        let mut depth = 0i32;
        let mut cur = String::new();
        let mut rules: Vec<String> = Vec::new();
        for ch in body.chars() {
            match ch {
                '(' => {
                    depth += 1;
                    cur.push(ch);
                }
                ')' => {
                    depth -= 1;
                    cur.push(ch);
                }
                ',' if depth == 0 => {
                    rules.push(std::mem::take(&mut cur));
                }
                _ => cur.push(ch),
            }
        }
        rules.push(cur);
        rules.iter().any(|r| {
            let name = r
                .trim()
                .split(['(', '='])
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
            !name.is_empty() && name != "skip"
        })
    }

    /// 属性结束后跳过空白/注释/其它属性，取 `pub <field>:` 的字段名。
    fn following_pub_field(after: &str) -> Option<String> {
        let mut s = after.strip_prefix(']').unwrap_or(after);
        loop {
            s = s.trim_start();
            if s.starts_with("///") || s.starts_with("//") {
                s = &s[s.find('\n')? + 1..];
                continue;
            }
            if s.starts_with("#[") {
                let end = s.find(']')?;
                s = &s[end + 1..];
                continue;
            }
            break;
        }
        let rest = s.strip_prefix("pub ")?;
        let name: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if name.is_empty() {
            return None;
        }
        if rest[name.len()..].trim_start().starts_with(':') {
            Some(name)
        } else {
            None
        }
    }

    /// 抽取生产码里带**实际 garde 规则**的字段名（括号配对，不依赖 regex）。
    fn garde_validated_fields(files: &[(String, String)]) -> Vec<String> {
        let mut out = Vec::new();
        for (_, text) in files {
            let bytes = text.as_bytes();
            let mut i = 0usize;
            while let Some(pos) = text[i..].find("#[garde(") {
                let body_start = i + pos + "#[garde(".len();
                let mut depth = 1i32;
                let mut k = body_start;
                while k < bytes.len() && depth > 0 {
                    match bytes[k] {
                        b'(' => depth += 1,
                        b')' => depth -= 1,
                        _ => {}
                    }
                    k += 1;
                }
                if depth != 0 {
                    break;
                }
                let body = &text[body_start..k - 1];
                if garde_body_has_real_rule(body)
                    && let Some(name) = following_pub_field(&text[k..])
                {
                    out.push(name);
                }
                i = k;
            }
        }
        out
    }

    /// b482 覆盖率锁：**每个**带实际 garde 规则的 DTO 字段都必须有用户可读标签。
    ///
    /// 立案：`From<garde::Report>` 曾把 `path`（snake_case 列名）原样拼进 4xx 消息。
    /// 修好当前字段不等于修好这一类——新增一个校验字段时没人会记得回来补标签，
    /// 于是下一次又出现 `some_new_field: 长度不能超过 50`。本锁按生产码**派生**字段表，
    /// 与 [`VALIDATION_FIELD_LABELS`] 双向对账：漏登记即红。
    #[test]
    fn every_garde_field_has_a_display_label() {
        let prod_files =
            crate::common::prod_scan::prod_files(&crate::common::prod_scan::Scan::default());
        crate::common::prod_scan::require_volume(
            &prod_files,
            200,
            40_000,
            "garde 字段标签锁采集面",
        );
        let files: Vec<(String, String)> = prod_files
            .into_iter()
            .map(|f| {
                let text = f.text();
                (f.rel, text)
            })
            .collect();
        let fields = garde_validated_fields(&files);
        // 采集面自检：本轮实测 165 个。抽取器一旦回归（例如只认出 `skip`），
        // 下面的"缺失为空"会变成虚绿——地板必须挡住这种塌陷。
        assert!(
            fields.len() >= 120,
            "garde 字段抽取异常偏少（实际 {}）——判据采集面可能已塌陷",
            fields.len()
        );
        let missing: Vec<&str> = {
            let mut v: Vec<&str> = fields
                .iter()
                .filter(|f| validation_field_label(f).is_none())
                .map(String::as_str)
                .collect();
            v.sort_unstable();
            v.dedup();
            v
        };
        assert!(
            missing.is_empty(),
            "以下带 garde 校验的字段没有用户可读标签（用户会看到数据库列名）:\n{}\n\
             请在 `VALIDATION_FIELD_LABELS` 登记（zh/en 都要给）",
            missing.join("\n")
        );
    }

    /// 标签表自身的一致性：键唯一、两种语言都非空、中文标签不得只是原名的拷贝。
    #[test]
    fn validation_field_labels_are_unique_and_translated() {
        let mut seen = std::collections::BTreeSet::new();
        for (key, zh, en) in VALIDATION_FIELD_LABELS {
            assert!(seen.insert(*key), "字段标签重复登记: {key}");
            assert!(!zh.is_empty(), "{key} 缺中文标签");
            assert!(!en.is_empty(), "{key} 缺英文标签");
            assert!(!key.contains(' '), "字段名不得含空格: {key}");
            assert!(
                !zh.contains('_') || zh.contains("Access Key") || zh.contains("Secret Key"),
                "{key} 的中文标签疑似未翻译（含下划线）: {zh}"
            );
        }
        assert!(
            VALIDATION_FIELD_LABELS.len() >= 150,
            "标签表规模异常偏小（{}）",
            VALIDATION_FIELD_LABELS.len()
        );
    }
}
