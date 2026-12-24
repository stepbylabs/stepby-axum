//! 认证服务层（Auth Service）
//!
//! 职责：
//! - 登录认证（验证码校验 + 密码校验 + JWT 签发 + 登录日志）
//! - 登出（token 吊销登记进黑名单，fail-closed）
//! - 验证码生成与共享态存储（SharedStore）
//! - 获取用户信息（user + roles + permissions）
//! - 获取路由树（菜单转路由）
//! - 登录安全：失败次数限制 + IP 限流 + GETDEL 原子化验证码
//! - 密码升级：登录时检测旧 MD5 哈希，自动升级为 Argon2
//!
//! 约束：
//! - 不依赖任何 Web 框架类型（axum / tower / tower-http）
//! - 错误统一使用 ServiceError
//! - Service 层返回 Vo（不含 code/msg），Handler 层负责包装为 Result

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use garde::Validate;
use sea_orm::Set;
use serde::{Deserialize, Serialize};
use totp_rs::{Algorithm, Builder, Secret};
use utoipa::ToSchema;

use crate::common::config_policy::{self, PolicySlot};
use crate::common::error::ServiceError;
use crate::config::{JwtConfig, Settings, TenantColumnMode, TenantFilterMode};
use crate::entity::sys_logininfor;
use crate::entity::sys_menu::Model as SysMenuModel;
use crate::entity::sys_tenant_menu::Model as SysTenantMenuModel;
use crate::entity::sys_user::Model as SysUserModel;
use crate::jwt::JwtUtils;
use crate::repository::sys_logininfor::SysLogininforRepository;
use crate::repository::sys_tenant_menu::SysTenantMenuRepository;
use crate::service::sys_config_service::SysConfigService;
use crate::service::sys_menu_service::SysMenuService;
use crate::service::sys_user_service::{SysUserService, UserAddDto};
use crate::shared_store::SharedStore;
use crate::utils::captcha::{generate_captcha, is_usable_captcha};
use crate::utils::ip_location::IpLocator;
use crate::utils::password::{
    PasswordVerifyResult, encrypt_password, validate_password_complexity,
    verify_password_with_upgrade_hint,
};

/// 同 IP 登录尝试上限（1 分钟窗口）
///
/// L-4：从 10 提升至 20，避免企业 NAT/校园网出口 IP 共享场景下正常用户被误限流。
/// 单 IP 仍受令牌桶中间件 + Redis 失败计数双重约束，提升上限不会显著放宽暴力破解防护。
const MAX_LOGIN_IP_COUNT: i64 = 20;
/// IP 限流计数 TTL（秒，1 分钟）
const LOGIN_IP_TTL: i64 = 60;

/// b416：失败计数键的派生与读取口径已迁入 [`crate::shared_store::lockout`]（单一事实源）。
///
/// b348 曾在登录链内部把归一化收敛成"四处共用"，但「解锁用户」handler 是第五处、
/// 当时没有检索到：它用原始路径参数拼键，于是变体写法（MySQL `*_ci` 下 `Admin`
/// 与 `admin` 同账号）解锁返回成功而账号仍然锁定。迁移后调用点只剩导入，结构上
/// 不再有第二份 `format!` 的机会。
use crate::shared_store::lockout::{
    LOGIN_FAIL_PREFIX, LOGIN_FAIL_TTL, MAX_LOGIN_FAIL_COUNT, TOTP_LOGIN_FAIL_PREFIX,
    fail_count_from_store, login_fail_key,
};

// ==================== DTO / Vo 定义 ====================

/// 校验验证码会话 UUID 格式（ERR-29 防注入）
///
/// 安全说明：uuid 用于拼接 Redis key `captcha:{uuid}:{ip}`，
/// 若不校验格式，攻击者可注入换行符或特殊字符构造恶意 key。
///
/// 规则：
/// - 空字符串允许通过（验证码开关关闭时前端回传空 uuid）
/// - 非空字符串必须为合法 UUID 格式（由 uuid::Uuid::parse_str 校验）
fn validate_captcha_uuid_format(uuid: &str, _ctx: &()) -> garde::Result {
    if !uuid.is_empty() && uuid::Uuid::parse_str(uuid).is_err() {
        return Err(garde::Error::new(crate::tr!(
            "error.auth.captcha_uuid_invalid"
        )));
    }
    Ok(())
}

/// 下发验证码前确认生成结果可用（b543）：空码会写入存储并被空输入匹配，空图片也无法识别。
fn ensure_usable_captcha(code: &str, img_base64: &str) -> Result<(), ServiceError> {
    if !is_usable_captcha(code, img_base64) {
        tracing::error!(
            code_len = code.len(),
            img_len = img_base64.len(),
            "验证码生成结果不可用（明文或图片为空），拒绝下发并返回 captcha_gen_failed"
        );
        return Err(ServiceError::internal(&crate::tr!(
            "error.auth.captcha_gen_failed"
        )));
    }
    Ok(())
}

/// 验证码恒等校验（b543）：空存储码/空输入永不匹配，其余不区分 ASCII 大小写。
fn captcha_matches(stored: &str, input: &str) -> bool {
    !stored.is_empty() && !input.is_empty() && stored.eq_ignore_ascii_case(input)
}

/// 登录请求 DTO（对齐前端 login 函数参数）
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LoginDto {
    #[garde(length(chars, max = 30), length(min = 2))]
    pub username: String,
    #[garde(length(chars, max = 20), length(min = 5))]
    pub password: String,
    /// 验证码（captchaEnabled=false 时前端/API 调用方可省略；serde default 兼容）
    #[serde(default)]
    #[garde(skip)]
    pub code: String,
    /// 验证码会话 UUID（ERR-29：校验格式防 Redis key 注入；captcha 关闭时可省略）
    #[serde(default)]
    #[garde(custom(validate_captcha_uuid_format))]
    pub uuid: String,
    /// TOTP 多因子验证码（可选，仅已启用 TOTP 的用户登录时必填，P0-4 登录链路集成）
    #[serde(default)]
    #[garde(skip)]
    pub totp_code: Option<String>,
}

/// 注册请求 DTO（对齐前端 register 函数参数）
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RegisterDto {
    #[garde(length(chars, max = 30), length(min = 2))]
    pub username: String,
    #[garde(length(chars, max = 20), length(min = 5))]
    pub password: String,
    /// 验证码（captchaEnabled=false 时可省略；serde default 兼容）
    #[serde(default)]
    #[garde(skip)]
    pub code: String,
    /// 验证码会话 UUID（ERR-29：校验格式防 Redis key 注入；captcha 关闭时可省略）
    #[serde(default)]
    #[garde(custom(validate_captcha_uuid_format))]
    pub uuid: String,
}

/// 锁屏解锁请求 DTO（对齐前端 unlockScreen 函数参数）
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UnlockScreenDto {
    #[garde(length(chars, max = 20), length(min = 5))]
    pub password: String,
}

/// 登录响应 Vo（Service 层返回，Handler 包装为 LoginResult）
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginVo {
    pub token: String,
    /// 登录用户所属租户（多租户：供 WebHook 事件分发按租户投递；不序列化给前端）
    #[serde(skip)]
    pub tenant_id: i64,
}

/// 验证码响应 Vo（Service 层返回，Handler 包装为 CaptchaResult）
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CaptchaVo {
    /// 验证码开关（从 sys_config.sys.account.captchaEnabled 读取）
    pub captcha_enabled: bool,
    /// 验证码图片 Base64（不含 data:image/png;base64, 前缀；开关关闭时为空）
    pub img: String,
    /// 验证码会话 UUID（登录时回传；开关关闭时为空）
    pub uuid: String,
    /// 注册开关（从 sys_config.sys.account.registerUser 读取）
    /// 前端据此控制"立即注册"链接显示，避免探测 /register 触发 403 控制台错误
    pub register_enabled: bool,
    /// WebAuthn / Passkey 登录开关（能力位 `auth.webauthn` 在**本 host 租户的生效档位**）
    ///
    /// 与 `register_enabled` 同一动机：前端据此控制登录页"通行密钥登录"入口显示，
    /// 避免探测 `/login/webauthn/*` 触发 404 控制台错误与"入口可见但请求 404"的假入口。
    /// 无 host 租户上下文时按**平台层**判定（与 `is_captcha_enabled` 的 `None` 口径一致）；
    /// 查库失败按关闭态处理（fail-closed：不明确的姿态不下发入口）。
    pub webauthn_enabled: bool,
}

/// 用户信息响应 Vo（Service 层返回，Handler 包装为 GetInfoResult）
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GetInfoVo {
    /// 用户信息（password 字段已清空为 None）
    pub user: SysUserModel,
    /// 主部门名称（`sys_dept.dept_name`；无部门 / 部门读取失败 ⇒ None）
    ///
    /// 工作台的「所属部门」此前读前端 `userStore.deptName`，而本字段从未下发
    /// ⇒ 有部门的用户也恒显示"未分配部门"（b174：字段一直存在、链路却断在契约上）。
    pub dept_name: Option<String>,
    /// 角色 key 列表（超管为 ["admin"]）
    pub roles: Vec<String>,
    /// 权限标识列表（超管为 ["*:*:*"]）
    pub permissions: Vec<String>,
    /// 密码加密类型（对齐前端 pwdChrtype）
    pub pwd_chrtype: Option<String>,
    /// 是否初始密码未修改（对齐前端 isDefaultModifyPwd）
    pub is_default_modify_pwd: bool,
    /// 密码是否已过期（对齐前端 isPasswordExpired）
    pub is_password_expired: bool,
    /// B4 强制改密判定（服务端判定结果，对齐 showTenantColumn 单点范式）：
    /// 强改开关 `sys.user.forceFirstLoginChangePwd`（默认 false）开启 **且**
    /// （初始密码未修改 || 密码过期）。开关关闭时恒 false，前端零行为变化。
    pub must_change_password: bool,
    /// 业务列表页是否显示「所属租户」归属列（`[ui].show_tenant_column` 的**服务端判定结果**）
    ///
    /// 后端算好布尔再下发，前端不做二次推断：`auto` 需操作者租户上下文
    /// （`tid == 0` 才显示），若让前端自行判断"平台/租户"，判定口径会散落两处而漂移。
    pub show_tenant_column: bool,
    /// 业务列表页是否提供「按租户筛选」入口（`[ui].tenant_filter` 的**服务端判定结果**）
    ///
    /// 与 `show_tenant_column` 同源的"单点判定"：后端算好布尔下发，前端只消费不推断。
    /// 注意它只是**展示入口开关**——数据面收窄由服务层 `tenant_scope ∩ tenantId` 承担，
    /// 筛选参数只能收窄，不是安全边界。
    pub show_tenant_filter: bool,
    /// 用户管理页是否提供「匿名化（GDPR）」入口（能力位 `privacy.user_erasure` 的**服务端判定结果**）
    ///
    /// 与 `show_tenant_column` / `show_tenant_filter` 同源的"单点判定"：后端算好布尔下发，
    /// 前端只消费不推断。判定 = 平台层能力位非 `off` **且** 操作者为平台（`tenant_id == 0`）：
    /// 匿名化是平台级不可逆治理动作，只有平台管理员可触发（服务层另有 404 守卫兜底）。
    pub show_user_erasure: bool,
    /// 个人中心是否提供「通行密钥（Passkey）」入口（能力位 `auth.webauthn` 的**服务端判定结果**）
    ///
    /// 与 `show_user_erasure` 同源的"单点判定"，但判定面不同：WebAuthn 是**登录面自助能力**
    /// （可随租户套餐收敛），故取**本租户的生效档位**（平台天花板 ∩ 套餐 `features`）而非仅平台层。
    /// 前端只消费不推断 —— 否则会造出"入口可见但请求 404"的假入口（能力位关闭时后端不注册该路由）。
    pub show_passkey: bool,
    /// 个人中心是否提供「API 访问令牌（PAT）」入口（`[pat].enabled` 的**服务端判定结果**）
    ///
    /// 与 `show_passkey` 同源的"单点判定"：进程静态配置，PAT 关闭时鉴权层对 `ybt_` 令牌
    /// 一律 401，PAT 自助端点失去意义——入口必须同步隐藏，否则即"页签可见但请求 401"
    /// 的假入口。前端只消费不推断。
    pub show_pat: bool,
    /// 个人中心是否提供「已授权应用（SSO Grants）」入口（`[sso].enabled` 的**服务端判定结果**）
    ///
    /// SSO Provider 关闭时 OIDC 端点不注册，授权记录查询必然失败——入口同步隐藏。
    /// 前端只消费不推断。
    pub show_sso_grants: bool,
    /// 角色管理是否提供「字段权限」入口（fieldperm 开关链的**服务端判定结果**）
    ///
    /// 与 `sys_role_field_perm_service::ensure_enabled` 开关链**同源**（平台 `sys_config`
    /// 开关 + 租户能力位 `role.field_perm`），任一层关闭 ⇒ false。前端只消费不推断，
    /// 避免"按钮可见但点击 403"。
    pub show_field_perm: bool,
}

/// 路由节点 Vo（对齐前端 RouterVo）
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RouterVo {
    pub name: String,
    pub path: String,
    pub hidden: bool,
    pub redirect: Option<String>,
    pub component: String,
    pub always_show: Option<bool>,
    pub meta: MetaVo,
    pub query: Option<String>,
    #[schema(no_recursion)]
    pub children: Option<Vec<RouterVo>>,
}

/// 路由 meta 信息（对齐前端 MetaVo）
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MetaVo {
    pub title: String,
    pub icon: String,
    pub no_cache: bool,
    pub link: Option<String>,
    /// i18n 翻译 key（可选）：前端优先用 t(i18nKey) 翻译，回退到 title 原文
    pub i18n_key: Option<String>,
}

/// 登录流程共享上下文（减少子方法参数数量）
///
/// 封装登录流程中多个子方法共享的字符串参数（username, login_ip, login_location, browser, os），
/// 避免 check_rate_limit / verify_captcha / verify_user_credentials / finalize_login / write_login_log
/// 等方法各自接收 5 个 &str 参数（clippy too_many_arguments）。
pub struct LoginContext<'a> {
    pub username: &'a str,
    pub login_ip: &'a str,
    pub login_location: &'a str,
    pub browser: &'a str,
    pub os: &'a str,
}

// ==================== Service 实现 ====================

/// 登录/注册面三个策略键的快照槽位（b157 项 1：读不出来 ⇒ 沿用本作用域最后一次成功读取的值）。
///
/// 为什么这三个也走通道：
/// - `sys.login.blackIPList` 读不出来时旧形状 `return Ok(())` ⇒ **名单整条不生效**，被拉黑的
///   IP 照常登录（AGENTS 铁律「范围读失败不得回退成不限制」在登录面上的断面）；
/// - `sys.account.captchaEnabled` 读不出来 ⇒ 折成"缺行"落默认 `true`，方向偏安全但**管理员
///   显式关掉的验证码会在一次抖动后自己回来**（用户侧症状：突然要多输一次验证码，无人能归因）；
/// - `sys.account.registerUser` 读不出来 ⇒ 折成默认 `false`，方向偏安全，但已开放的注册入口
///   会随抖动忽开忽关（同一份配置，两种结局，界面不报错）。
///
/// 快照按作用域分片，所以抖动中的租户 B 不会沿用租户 A 的开关（见 `common::config_policy` 模块注释）。
static CAPTCHA_SLOT: PolicySlot<bool> = PolicySlot::new();
static REGISTER_SLOT: PolicySlot<bool> = PolicySlot::new();
static BLACK_IP_SLOT: PolicySlot<Option<String>> = PolicySlot::new();
static FIELD_PERM_SLOT: PolicySlot<bool> = PolicySlot::new();

/// 验证码开关键名（默认开 = 安全态）。
const CAPTCHA_ENABLED_CONFIG_KEY: &str = "sys.account.captchaEnabled";
/// 注册开关键名（默认关 = 安全态）。
const REGISTER_USER_CONFIG_KEY: &str = "sys.account.registerUser";

/// 一个布尔型策略开关的解析口径：`explicit_true` 决定"什么算开"。
///
/// 两条既有规则逐字保留（`!eq_ignore_ascii_case("false")` 与 `eq_ignore_ascii_case("true")`）——
/// 验证码是"非 false 即开"，注册是"非 true 即关"。这不是风格差异而是**默认方向差异**，
/// 所以做成参数而不是统一成一个。
fn parse_bool_flag(raw: Option<&str>, explicit_true: bool) -> bool {
    match (raw, explicit_true) {
        (Some(v), true) => v.trim().eq_ignore_ascii_case("true"),
        (Some(v), false) => !v.trim().eq_ignore_ascii_case("false"),
        // 读出来了但没有这一行 ⇒ 各自的文档默认档（与改造前的 `_ =>` 分支同值）
        (None, true) => false,
        (None, false) => true,
    }
}

/// 黑名单原文 → 生效名单：`None`（没这一行，或值为空白）= **没有名单**；`Some` = 名单原文。
///
/// 抽成纯函数的理由：`Some("")` 与 `None` 在下游必须同形（都放行），而"空串被当成一份
/// 名单"会让 `split` 出来零条规则、命中判定恒 false——结果一样但形状不同，判据只能由
/// 直接喂两种输入来钉（AGENTS ㉓：夹具的形状必须等于生产码真实产出的形状）。
fn blacklist_list(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string)
}

/// 认证服务（不依赖任何 Web 类型）
///
/// 持有 4 个 Service/Repository：
/// - user_service: 用户查询（登录认证、getInfo、密码升级）
/// - menu_service: 菜单树/权限查询（getInfo、getRouters，含角色+权限合并缓存）
/// - logininfor_repo: 登录日志写入
/// - config_service: 参数配置查询（验证码开关等，H-4 走 Redis cache-aside 缓存）
pub struct AuthService {
    user_service: SysUserService,
    menu_service: SysMenuService,
    logininfor_repo: SysLogininforRepository,
    config_service: SysConfigService,
    /// 全局配置（P0-4：TOTP secret 加解密需要 config_enc_key）
    config: Arc<Settings>,
    /// 租户服务（Phase 3：登录闸门三态判定 + 运行时键同步，事实源 = sys_tenant）
    tenant_service: crate::service::SysTenantService,
    /// L3 租户自建导航仓储（批次 3：`get_routers` 加载期重组的唯一数据源）
    tenant_menu_repo: SysTenantMenuRepository,
}

impl AuthService {
    /// 构造 AuthService（依赖注入：复用 state 层已实例化的 Service / Repository）
    ///
    /// 修复 P0-R81-014：原本在内部重复实例化 user_service / role_service / menu_service，
    /// 导致与 AppState 中的同名实例各自独立（15 个重复 Repository 实例）。
    /// 现由调用方传入已实例化的 Service，确保单实例共享。
    ///
    /// 优化：role_service 已移除，角色查询合并到 menu_service.get_roles_and_permissions_by_user_id
    pub fn new(
        user_service: SysUserService,
        menu_service: SysMenuService,
        logininfor_repo: SysLogininforRepository,
        config_service: SysConfigService,
        config: Arc<Settings>,
        tenant_service: crate::service::SysTenantService,
        tenant_menu_repo: SysTenantMenuRepository,
    ) -> Self {
        Self {
            user_service,
            menu_service,
            logininfor_repo,
            config_service,
            config,
            tenant_service,
            tenant_menu_repo,
        }
    }

    /// 读取验证码开关（sys_config.sys.account.captchaEnabled）
    ///
    /// H-4：通过 SysConfigService 的 Redis cache-aside 缓存读取，减少登录流程 DB 查询。
    ///
    /// 返回规则：
    /// - 配置不存在：默认 true（安全失败，偏向开启验证码）
    /// - 配置值为 "false"（不区分大小写）：返回 false
    /// - 其他值：返回 true
    /// - **读不出来**：沿用本作用域最后一次成功读取的值（`common::config_policy`）——
    ///   管理员显式关掉的验证码不得被一次抖动打开，反之亦然。
    ///
    /// 多租户 Phase 3：`tenant_id` 为 host 解析出的租户上下文（匿名路径无登录态）。
    /// 该键属 platform_only，租户层无覆盖行，实际回落平台默认层；传租户 ID 保证语义一致。
    async fn is_captcha_enabled(&self, tenant_id: Option<i64>) -> bool {
        config_policy::read(
            &CAPTCHA_SLOT,
            CAPTCHA_ENABLED_CONFIG_KEY,
            &self.config_service,
            tenant_id,
            parse_bool_flag(None, false),
            |raw| parse_bool_flag(raw, false),
        )
        .await
        .value
    }

    /// 读取注册开关（sys_config.sys.account.registerUser）
    ///
    /// H-4：通过 SysConfigService 的 Redis cache-aside 缓存读取，减少注册流程 DB 查询。
    ///
    /// 返回规则（P0-R12-001）：
    /// - 配置不存在：默认 false（安全失败：配置缺失时禁止注册）
    /// - 配置值为 "true"（不区分大小写）：返回 true
    /// - 其他值：返回 false
    /// - **读不出来**：沿用本作用域最后一次成功读取的值（同上，开关不随抖动翻转）。
    ///
    /// 多租户 Phase 3：`tenant_id` 为 host 解析出的租户上下文；该键属 platform_only，
    /// 租户层无覆盖行，实际回落平台默认层。
    async fn is_register_enabled(&self, tenant_id: Option<i64>) -> bool {
        config_policy::read(
            &REGISTER_SLOT,
            REGISTER_USER_CONFIG_KEY,
            &self.config_service,
            tenant_id,
            parse_bool_flag(None, true),
            |raw| parse_bool_flag(raw, true),
        )
        .await
        .value
    }

    /// 能力位 `auth.webauthn` 的**平台层**姿态（与 `WebauthnService::ensure_enabled` 同一判据）。
    ///
    /// 为什么按平台层而不是"租户生效层"：WebAuthn 的**端点守卫**（`WebauthnService::ensure_enabled`）
    /// 与登录/自助路由都只按平台层 `[features]` 判定。若 UI 入口改按租户层隐藏而端点仍可用，
    /// 二者立刻漂移（入口消失但接口还能调）。故此处**唯一口径 = 端点口径**，保证
    /// "可见即可用、不可见即 404"：既不造假入口，也不藏掉真入口。
    ///
    /// 判据表达式与端点守卫逐字同源（`mode_reaches(..., "on")`）而非 `is_on`：后者在将来为
    /// 该能力位新增中间档位时会与端点守卫分叉。
    fn webauthn_capability_on(&self) -> bool {
        crate::common::features::mode_reaches(
            &crate::common::features::FeatureSet::sanitized(self.config.features.0.clone()),
            crate::service::webauthn_service::FEATURE_WEBAUTHN,
            "on",
        )
    }

    /// 生成验证码并存入 Redis（绑定客户端 IP）
    ///
    /// 流程：
    /// 1. 读取 sys_config.sys.account.captchaEnabled 开关
    /// 2. 若开关关闭：返回 captcha_enabled=false，不生成图片（前端隐藏验证码输入框）
    /// 3. 若开关开启：
    ///    a. 调用 utils::captcha::generate_captcha() 生成验证码
    ///    b. Redis 写入 captcha:{uuid}:{ip} → 小写验证码，TTL 300s
    ///    c. 返回 CaptchaVo { captcha_enabled: true, img, uuid }
    ///
    /// 安全说明：验证码 key 绑定客户端 IP，防止跨 IP 重放（验证时同样校验 IP）。
    pub async fn generate_captcha(
        &self,
        store: &Arc<dyn SharedStore>,
        ip: &str,
        tenant_id: Option<i64>,
    ) -> Result<CaptchaVo, ServiceError> {
        // 1. 读取验证码开关（多租户 Phase 3：透传 host 租户上下文）
        let captcha_enabled = self.is_captcha_enabled(tenant_id).await;
        // 同时读取注册开关，前端据此控制"立即注册"链接显示，
        // 避免前端探测 /register 触发 403 控制台错误（P0 优化）
        let register_enabled = self.is_register_enabled(tenant_id).await;
        // 登录页「通行密钥登录」入口开关：与 WebAuthn 端点守卫同一判据（见 webauthn_capability_on）
        let webauthn_enabled = self.webauthn_capability_on();
        if !captcha_enabled {
            return Ok(CaptchaVo {
                // 字段简写 = 直接用算出来的那一个值，不再重述一遍常量
                //（重述的 `false` 与上方分支条件分叉时不会有任何编译错误）
                captcha_enabled,
                img: String::new(),
                uuid: String::new(),
                register_enabled,
                webauthn_enabled,
            });
        }

        // 2. 生成验证码
        // 验证码图片生成是 CPU 密集型同步操作，用 spawn_blocking 包裹避免阻塞 Tokio runtime（P0-32）
        let captcha = tokio::task::spawn_blocking(generate_captcha)
            .await
            .map_err(|e| {
                tracing::error!("验证码生成 spawn_blocking 失败: {}", e);
                ServiceError::internal(&crate::tr!("error.auth.captcha_gen_failed"))
            })?;
        ensure_usable_captcha(&captcha.code, &captcha.img_base64)?;

        // 3. 存入共享态存储，TTL 300s（5 分钟）
        //    key 绑定 IP：captcha:{uuid}:{ip}，防止验证码跨 IP 重放
        //    （R11 命令级超时由 store 内部统一管理；fail-closed：写入失败则验证码未存储，用户无法登录）
        let captcha_key = format!("captcha:{}:{}", captcha.uuid, ip);
        store
            .set_ex(&captcha_key, &captcha.code.to_lowercase(), 300)
            .await
            .map_err(|e| {
                tracing::error!("验证码写入失败（fail-closed）: {}", e);
                ServiceError::new(503, crate::tr!("error.auth.auth_unavailable"))
            })?;

        Ok(CaptchaVo {
            captcha_enabled,
            img: captcha.img_base64,
            uuid: captcha.uuid,
            register_enabled,
            webauthn_enabled,
        })
    }

    /// 登录认证全流程
    ///
    /// 流程：
    /// 1. 参数校验
    /// 2. IP 限流校验（同 IP 1 分钟内 ≤10 次）
    /// 3. 用户失败次数校验（同用户 5 分钟内 ≤5 次）
    /// 4. 验证码校验（GETDEL 原子化，防重放攻击）
    /// 5. 用户查询 + 状态校验（del_flag / status）+ 密码校验
    /// 6. 密码升级（MD5 → Argon2，best-effort）
    /// 7. JWT 签发 + 登录日志（成功）+ 在线映射 + 更新登录信息 + 清除失败计数
    ///
    /// 修复 P0-R81-013：原 login() 长达 211 行、圈复杂度 20+，拆分为 6 个职责单一的私有子方法，
    /// 主函数仅负责参数校验、UA 解析、IP 归属地查询与流程编排。
    ///
    /// 安全说明：密码错误时返回"用户不存在/密码错误"，避免枚举攻击。
    /// 登录业务错误统一返回 code=500（对齐前端调用约定）。
    pub async fn login(
        &self,
        mut dto: LoginDto,
        login_ip: &str,
        user_agent: &str,
        store: &Arc<dyn SharedStore>,
        jwt_config: &JwtConfig,
        ip_locator: &IpLocator,
        tenant_id: Option<i64>,
    ) -> Result<LoginVo, ServiceError> {
        // b370：用户名归一化（去首尾空白与零宽字符）必须早于 `i18n::validate` 与所有
        // 以用户名为键的判定（限流计数 / 失败次数 / 查库）——否则从网页复制带出的
        // 尾随空格或 U+200B 会让用户拿到"用户名或密码错误"，而库里根本没有那个字符串。
        // 原串保留给 `verify_user_credentials` 做一次历史数据回退（修复前可能已存在
        // 带首尾空白的账号，不回退会把它们永久锁在门外）。
        let raw_username = dto.username.clone();
        crate::utils::text_norm::trim_in_place(&mut dto.username);
        crate::common::i18n::validate(&dto)?;

        let browser = parse_browser(user_agent);
        let os = parse_os(user_agent);
        // 查询 IP 归属地（mmdb 文件不存在或查询失败时返回空字符串）
        let login_location = ip_locator.locate(login_ip);

        let ctx = LoginContext {
            username: &dto.username,
            login_ip,
            login_location: &login_location,
            browser: &browser,
            os: &os,
        };

        // L-2：调整执行顺序为 captcha → rate_limit → fail_count → verify。
        // 原顺序（rate_limit → fail_count → captcha → verify）存在两个问题：
        // 1. 验证码放在限流之后，攻击者可消耗 IP 限流额度后才被验证码拦截，浪费限流配额
        // 2. 验证码 GETDEL 是幂等消耗操作，应在更早阶段拦截明显错误的请求
        // 新顺序：先验证码（无 Redis 计数副作用），再限流（IP/用户计数），最后密码校验
        //
        // 0. 登录 IP 黑名单（sys.login.blackIPList，最廉价拦截：sys_config 缓存读取，
        //    无 Redis 计数副作用；命中即拒，不进入后续任何校验）
        self.enforce_ip_blacklist(&ctx).await?;

        // 风控集成点（`[risk_control]`，默认 `off` ⇒ 不判定，逐字节等价于改造前）：
        // 工具型 UA 处置放在最前 —— 脚本化尝试最廉价地被挡掉，且**不**消耗/写入密码失败计数
        // （它不是"密码错误"，不应影响账号锁定语义）。此刻尚未查库 ⇒ 日志归属传 (0, 0)。
        self.enforce_login_ua(user_agent, &ctx, 0, 0).await?;

        // 1. 验证码校验（GETDEL 原子化，防重放攻击）
        // 多租户 Phase 3：透传 host 租户上下文，验证码开关按租户上下文读取
        self.verify_captcha(store, &ctx, &dto.uuid, &dto.code, tenant_id)
            .await?;

        // 2. IP 限流校验
        self.check_rate_limit(store, &ctx).await?;

        // 3. 用户失败次数校验 → 4. 凭据校验 → 失败计数，三步必须在**同一个互斥窗口**内。
        //
        // b478 立案：原实现是 `check_fail_count`（读计数）→ `verify_user_credentials`
        // （Argon2 校验，失败时 `incr_with_ttl`）。三段之间没有任何互斥，于是：
        // 20 个并发错误口令请求全部在计数为 0/4 时通过 check（此时还没人自增），
        // 全部进入 Argon2 校验，计数随后才各自 +1 ⇒ 300s 窗口内的**实际尝试次数
        // 不受 5 次上限约束**。IP 限流按 IP 分桶，跨 IP（肉鸡/代理池）完全无效，
        // 因此这道用户维度的锁定是唯一的账号级防线，必须真正原子。
        //
        // 为什么用闸而不是"先自增再校验"：后者会让**成功登录**也消耗配额
        // （正常用户一天登 5 次就被锁），语义错误。正确的不变式是"同一账号的
        // 「读计数→判定→校验→计数」串行执行"，这正是 `write_guard` 的形状。
        //
        // 锁键按**归一化用户名**分片（与失败计数键同一派生函数 `login_fail_key`）：
        // 分片粒度错了就等于没有互斥（按 IP 分片挡不住跨 IP、按全局分片会串行化
        // 全部登录）。TTL 取 30s：Argon2 校验约 18ms，正常路径远小于此；TTL 只是
        // 进程崩溃时的兜底（`HeldLock` 的 Drop 与显式 release 覆盖正常路径）。
        const LOGIN_CREDENTIAL_GUARD_TTL_SECS: u64 = 30;
        // 锁键必须与失败计数键**同源归一化**（trim + 小写折叠）：否则 `Admin` 与 `admin`
        // 各自持有一把锁，变体爆破重新获得两倍并发度——正是 b348/b416 收敛过的那类缺陷。
        // 前缀单独给（不复用 login_fail 前缀），避免与计数键共用命名空间时被误当计数读。
        let guard_key = login_fail_key("login_verify", ctx.username);
        let (user, verify_result) = crate::common::write_guard::with_write_guard(
            store,
            &guard_key,
            LOGIN_CREDENTIAL_GUARD_TTL_SECS,
            || {
                ServiceError::new(429, crate::tr!("error.auth.login_busy"))
                    .with_retry_after(LOGIN_CREDENTIAL_GUARD_TTL_SECS)
            },
            async {
                // 闸内重读计数（不得用闸外的快照：那正是本缺陷的形态）
                self.check_fail_count(store, &ctx).await?;
                // 4. 用户查询 + 状态校验 + 密码校验（失败时在闸内自增计数）
                self.verify_user_credentials(&ctx, &raw_username, &dto.password, store)
                    .await
            },
        )
        .await?;

        // 5. 密码升级（MD5 → Argon2，best-effort）
        self.upgrade_password_if_needed(&user, &dto.password, verify_result)
            .await?;

        // 5.5 TOTP 多因子校验（P0-4 登录链路集成）
        // 用户启用 TOTP 后必须提供有效验证码；未提供/错误返回业务码 1003，
        // 前端据此进入 TOTP 输入步骤二次提交。
        let totp_verified = self
            .verify_totp_if_enabled(store, &ctx, &user, dto.totp_code.as_deref())
            .await?;

        // 风控集成点（`[risk_control].login_risk_mode`，默认 `off` ⇒ 不查库、零行为变更）：
        // 必须在 finalize_login 写入本次成功日志之前评估（历史基线取"上一跳"）。
        // 高风险密码单因素且未通过 TOTP ⇒ enforce 档直接拒绝，不签发 token。
        let risk_note = self
            .enforce_login_risk(
                &ctx,
                &user,
                crate::common::risk_control::LoginRiskPath::Password,
                totp_verified,
            )
            .await?;

        // 风控集成点（`[risk_control].login_geo_alert`，默认 `off` ⇒ 不查库、零行为变更）：
        // 必须在 finalize_login 写入本次成功日志**之前**取"上一跳"，否则会读到本次记录。
        let geo_note = self.evaluate_login_geo(&ctx, user.tenant_id).await;
        let audit_note = combine_login_notes(geo_note, risk_note);

        // 6. JWT 签发 + 登录日志（成功）+ 在线映射 + 更新登录信息 + 清除失败计数
        self.finalize_login(&user, store, jwt_config, &ctx, audit_note)
            .await
    }

    /// 登录 IP 黑名单校验（`sys.login.blackIPList`，Locked，全平台共用）。
    ///
    /// 此前该键仅登记治理表 + 参数页可配置但**无任何运行时消费**（"登记死键"，
    /// 管理员配置不生效——§5.23 盘点发现）。现补齐真实消费：登录链路最前段
    /// （先于 UA 风控/验证码/限流——黑名单是最廉价的拦截）按**精确 IP 匹配**判定，
    /// 命中 ⇒ 写失败登录日志 + 拒绝。
    ///
    /// - 分隔符：逗号 / 分号 / 换行 / 空白（对齐参数页多值录入习惯）；
    /// - **键缺失** ⇒ 放行（黑名单是附加防线，密码校验/限流/账号锁定仍生效；与 RuoYi
    ///   原版语义一致）；**读不出来** ⇒ 沿用本作用域最后一次成功读取的名单（b157 项 1）：
    ///   旧形状 `_ => return Ok(())` 让一次 Redis 抖动把黑名单整层关掉，被拉黑的 IP 照常
    ///   登录而界面、日志、`/metrics` 三层同时全绿——AGENTS 铁律「范围读失败不得回退成
    ///   不限制」在登录面上的断面（前两处是 b74 B5 的删除请求集与保留期清理）；
    /// - 对外文案 `error.auth.ip_blacklisted`（"网络环境不允许"——不给攻击者
    ///   确认名单命中的信号），日志侧用 `log.auth.ip_blacklisted`（可诊断）。
    async fn enforce_ip_blacklist(&self, ctx: &LoginContext<'_>) -> Result<(), ServiceError> {
        let list = config_policy::read(
            &BLACK_IP_SLOT,
            governance::SYS_LOGIN_BLACK_IP_LIST,
            &self.config_service,
            None,
            None,
            blacklist_list,
        )
        .await
        .value;
        let Some(list) = list else { return Ok(()) };
        // b349：精确 + CIDR 双匹配（`ip_matches_entry`）——此前只做精确字符串
        // 比对，运维按网段拉黑（203.0.113.0/24）时该网段每个 IP 照常登录
        let blocked = list.split([',', ';', '\n', '\r', ' ']).any(|entry| {
            ctx.login_ip
                .parse::<std::net::IpAddr>()
                .map(|ip| crate::utils::ip::ip_matches_entry(&ip, entry))
                .unwrap_or_else(|_| entry.trim().eq_ignore_ascii_case(ctx.login_ip))
        });
        if !blocked {
            return Ok(());
        }
        tracing::warn!(
            username = ctx.username,
            login_ip = ctx.login_ip,
            "登录被拒绝：来源 IP 命中黑名单（sys.login.blackIPList）"
        );
        self.write_login_log_best_effort(ctx, "1", &crate::tr!("log.auth.ip_blacklisted"), 0, 0)
            .await;
        Err(ServiceError::forbidden(&crate::tr!(
            "error.auth.ip_blacklisted"
        )))
    }

    /// 风控集成点：工具型 UA 处置（`[risk_control].login_ua_filter`）。
    ///
    /// 关闭态（默认 `off`）恒放行 ⇒ **零行为变更**。命中时写一条**失败**登录日志并返回 403：
    /// - `tenant_id` / `user_id`：密码登录路径此刻尚未查库 ⇒ 传 `(0, 0)`
    ///   （与"查库前的验证码/限流拦截"同一语义：平台级审计）；WebAuthn / OAuth 路径
    ///   已识别用户 ⇒ 传真实归属，保证日志可追溯。
    /// - 对外文案用 `error.auth.ua_blocked`：本判定**不依赖用户名是否存在**，不构成用户枚举面，
    ///   故可给出比 `login_failed` 更可诊断的提示（这是弱信号防护，不是安全边界）。
    ///
    /// 三条登录链路（密码 / WebAuthn / OAuth）共用本方法，保证同一判据、不出现"某条链路漏判"。
    async fn enforce_login_ua(
        &self,
        user_agent: &str,
        ctx: &LoginContext<'_>,
        tenant_id: i64,
        user_id: i64,
    ) -> Result<(), ServiceError> {
        use crate::common::risk_control::{UaVerdict, ua_verdict};

        let cfg = &self.config.risk_control;
        let hit = match ua_verdict(cfg.ua_filter(), &cfg.ua_patterns(), user_agent) {
            UaVerdict::Allow => return Ok(()),
            UaVerdict::BlockTool(pattern) => format!("tool:{pattern}"),
            UaVerdict::BlockEmpty => "empty-ua".to_string(),
        };
        tracing::warn!(
            username = ctx.username,
            login_ip = ctx.login_ip,
            user_agent,
            hit = %hit,
            "登录被风控拒绝（工具型 UA / 空 UA；弱信号防护，非安全边界）"
        );
        self.write_login_log_best_effort(
            ctx,
            "1",
            &crate::tr!("log.auth.ua_blocked"),
            tenant_id,
            user_id,
        )
        .await;
        Err(ServiceError::forbidden(&crate::tr!(
            "error.auth.ua_blocked"
        )))
    }

    /// 风控集成点：异地登录告警（`[risk_control].login_geo_alert`）。
    ///
    /// 关闭态（默认 `off`）⇒ **不查库**、返回 `None`。开启后取本租户内同用户名最近一次
    /// **成功**登录的归属地，与本次做粗粒度（国家 + 省份）比对；不同 ⇒ 打 WARN 并把对比结果
    /// 作为本次成功登录日志的 `msg`（可审计）。
    ///
    /// **从不拦截登录**：地区识别基于 IP 库，VPN / 运营商出口 / 移动网络都会造成误判，
    /// 拦截会变成"用户被自己锁在门外"。查库失败也只降级为不告警（不阻断登录）。
    async fn evaluate_login_geo(&self, ctx: &LoginContext<'_>, tenant_id: i64) -> Option<String> {
        use crate::common::risk_control::geo_alert;
        use crate::config::settings::LoginGeoAlertMode;

        let mode = self.config.risk_control.geo_alert();
        if mode == LoginGeoAlertMode::Off {
            return None;
        }
        // 只在**本租户内**比对：同一用户名可能存在于不同租户，
        // 跨租户比对既会误报，也是跨租户信息泄漏。
        let previous = match self
            .logininfor_repo
            .find_latest_success_location(ctx.username, Some(tenant_id))
            .await
        {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "异地登录比对的历史记录查询失败（跳过告警，不影响登录）"
                );
                return None;
            }
        };
        let (prev, now) = geo_alert(mode, previous.as_deref(), ctx.login_location)?;
        tracing::warn!(
            username = ctx.username,
            login_ip = ctx.login_ip,
            previous_region = %prev,
            current_region = %now,
            "异地登录告警（仅告警不拦截；基于 IP 归属地粗粒度比对）"
        );
        Some(crate::tr!("log.auth.geo_alert", prev = prev, now = now).to_string())
    }

    /// 风控集成点：登录风险评分与自适应处置（`[risk_control].login_risk_mode`）。
    ///
    /// 关闭态（默认 `off`）**不查库、不评分、零行为变更**。开启后从本租户登录日志提取证据：
    /// 回看窗口内失败次数、与最近一次成功登录相比的 IP/浏览器/OS/粗粒度归属地变化、异常时段。
    /// 评分与处置策略分别由 [`crate::common::risk_control::login_risk_assessment`] /
    /// [`crate::common::risk_control::login_risk_action`] 纯函数给出，本方法只负责取数与落地：
    /// - 未达阈值 / `off` ⇒ `Ok(None)`；
    /// - `monitor` 或强认证入口达到阈值 ⇒ 打 WARN，返回风险说明供成功登录日志留痕；
    /// - `enforce` 下密码单因素且未通过 TOTP 达到阈值 ⇒ 写失败登录日志并返回 403。
    ///
    /// 历史查询失败按"不评分"降级并打 WARN（与异地告警同一可用性口径：登录日志是补充防线，
    /// 不应因审计表抖动把所有用户拒之门外；验证码/限流/失败锁定/TOTP 仍正常生效）。
    async fn enforce_login_risk(
        &self,
        ctx: &LoginContext<'_>,
        user: &SysUserModel,
        path: crate::common::risk_control::LoginRiskPath,
        totp_verified: bool,
    ) -> Result<Option<String>, ServiceError> {
        use crate::common::risk_control::{
            LoginRiskAction, LoginRiskEvidence, login_risk_action, login_risk_assessment,
        };
        use crate::config::settings::LoginRiskMode;

        let cfg = &self.config.risk_control;
        let mode = cfg.risk_mode();
        if mode == LoginRiskMode::Off {
            return Ok(None);
        }

        let window_start = crate::common::datetime::now_naive()
            - chrono::Duration::minutes(cfg.risk_window_minutes());
        let previous = match self
            .logininfor_repo
            .find_latest_success(ctx.username, Some(user.tenant_id))
            .await
        {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    username = ctx.username,
                    "登录风险评分：历史成功登录查询失败（降级为不评分，不阻断登录）"
                );
                return Ok(None);
            }
        };
        let recent_failures = match self
            .logininfor_repo
            .count_failures_since(ctx.username, Some(user.tenant_id), window_start)
            .await
        {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    username = ctx.username,
                    "登录风险评分：窗口失败次数查询失败（降级为不评分，不阻断登录）"
                );
                return Ok(None);
            }
        };

        let prev_location = previous.as_ref().and_then(|m| m.login_location.as_deref());
        let evidence = LoginRiskEvidence {
            recent_failures: u32::try_from(recent_failures).unwrap_or(u32::MAX),
            ip_changed: login_field_changed(
                previous.as_ref().and_then(|m| m.ipaddr.as_deref()),
                ctx.login_ip,
            ),
            browser_changed: login_field_changed(
                previous.as_ref().and_then(|m| m.browser.as_deref()),
                ctx.browser,
            ),
            os_changed: login_field_changed(
                previous.as_ref().and_then(|m| m.os.as_deref()),
                ctx.os,
            ),
            geo_changed: prev_location
                .map(|prev| {
                    crate::common::risk_control::geo_alert(
                        crate::config::settings::LoginGeoAlertMode::Alert,
                        Some(prev),
                        ctx.login_location,
                    )
                    .is_some()
                })
                .unwrap_or(false),
            off_hours: {
                use chrono::Timelike;
                chrono::Local::now().hour() < 6
            },
        };
        let assessment = login_risk_assessment(&evidence);
        let action =
            login_risk_action(mode, path, &assessment, cfg.risk_threshold(), totp_verified);
        let factors = assessment.factors.join(",");

        match action {
            LoginRiskAction::Allow => Ok(None),
            LoginRiskAction::Monitor => {
                let note = format!(
                    "{} [score={} factors={}]",
                    crate::tr!("log.auth.risk_prefix"),
                    assessment.score,
                    factors
                );
                tracing::warn!(
                    username = ctx.username,
                    login_ip = ctx.login_ip,
                    score = assessment.score,
                    factors = %factors,
                    path = ?path,
                    mode = mode.as_str(),
                    "登录风险评分命中（仅留痕，不拦截）"
                );
                Ok(Some(note))
            }
            LoginRiskAction::BlockStepUpRequired => {
                let detail = format!(
                    "{} [score={} factors={}]",
                    crate::tr!("log.auth.risk_step_up_required"),
                    assessment.score,
                    factors
                );
                tracing::warn!(
                    username = ctx.username,
                    login_ip = ctx.login_ip,
                    score = assessment.score,
                    factors = %factors,
                    path = ?path,
                    mode = mode.as_str(),
                    "登录风险评分命中：密码单因素且未通过 TOTP，拒绝登录并要求双因素认证"
                );
                self.write_login_log_best_effort(ctx, "1", &detail, user.tenant_id, user.user_id)
                    .await;
                Err(ServiceError::forbidden(&crate::tr!(
                    "error.auth.risk_step_up_required"
                )))
            }
        }
    }

    /// TOTP 多因子校验（P0-4 登录链路集成）
    ///
    /// 登录时若用户已启用 TOTP（Redis key `totp:enabled:{user_id}` 存在），
    /// 必须提供有效验证码，否则返回业务码 1003（不签发 token）：
    /// - 未提供验证码 → 1003 "需要 TOTP 验证码"（前端展示 TOTP 输入步骤）
    /// - 验证码错误 → 1003 "验证码错误"（前端停留在 TOTP 步骤）
    /// - 验证码正确 → 放行并清除该用户名下的 TOTP 登录失败计数
    ///
    /// 防暴力：TOTP 验证码错误计入 `totp:login_fail:{username}`（10 分钟内 ≥5 次锁定）。
    async fn verify_totp_if_enabled(
        &self,
        store: &Arc<dyn SharedStore>,
        ctx: &LoginContext<'_>,
        user: &SysUserModel,
        totp_code: Option<&str>,
    ) -> Result<bool, ServiceError> {
        let redis_key = format!("totp:enabled:{}", user.user_id);
        let encrypted: Option<String> = store
            .get(&redis_key)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, user_id = user.user_id, "TOTP 状态查询失败（fail-closed 503）");
                ServiceError::new(503, crate::tr!("error.auth.auth_unavailable"))
            })?;

        let Some(encrypted) = encrypted else {
            // 未启用 TOTP：直接放行（返回 false 供风险自适应策略判断是否具备第二因素）
            return Ok(false);
        };

        // 已启用 TOTP：先做失败限流检查（防暴力枚举验证码）
        const MAX_TOTP_FAIL: i64 = 5;
        const TOTP_FAIL_TTL: i64 = 600;
        let fail_key = login_fail_key(TOTP_LOGIN_FAIL_PREFIX, ctx.username);
        let (fail_count, malformed) = fail_count_from_store(
            store.get(&fail_key).await.map_err(|e| {
                tracing::error!(error = %e, "TOTP 失败计数查询失败（fail-closed 503）");
                ServiceError::new(503, crate::tr!("error.auth.auth_unavailable"))
            })?,
            MAX_TOTP_FAIL,
        );
        if malformed {
            tracing::warn!(
                "TOTP 失败计数存储值不可解析（或为负），按已锁定处理（fail-closed，TTL 后自动收敛）"
            );
        }
        if fail_count >= MAX_TOTP_FAIL {
            self.write_login_log_best_effort(
                ctx,
                "1",
                &crate::tr!("log.auth.totp_locked"),
                user.tenant_id,
                user.user_id,
            )
            .await;
            // b83（AGENTS C.8/C.10 + N-24）：与密码锁定分支（下方 429）同语义同码。
            // 此前同一文案键 `error.totp.login_locked` 在本文件是 1003（映射 400）、
            // 在 totp_handler 是 400、而文案写"请 10 分钟后再试"——三处两种码，
            // 客户端无法按状态码判"被锁定 vs 参数错"，监控也无法按 429 聚合频率类失败。
            let retry = crate::shared_store::lockout_retry_after_secs(
                store.as_ref(),
                &fail_key,
                TOTP_FAIL_TTL as u64,
            )
            .await;
            return Err(
                ServiceError::new(429, crate::tr!("error.totp.login_locked"))
                    .with_retry_after(retry),
            );
        }

        let code = totp_code.unwrap_or("");
        if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ServiceError::new(
                1003,
                crate::tr!("error.totp.login_required"),
            ));
        }

        // 解密已绑定的 TOTP secret 并校验验证码
        let master_key = &self.config.config_enc_key;
        if master_key.is_empty() {
            tracing::error!("CONFIG_ENC_KEY 未配置，无法解密 TOTP secret（fail-closed 拒绝登录）");
            return Err(ServiceError::new(
                503,
                crate::tr!("error.totp.enc_key_missing"),
            ));
        }
        let secret_str = crate::utils::crypto::decrypt_config_value(&encrypted, master_key)
            .map_err(|e| {
                tracing::error!(error = %e, user_id = user.user_id, "TOTP secret 解密失败");
                ServiceError::new(500, crate::tr!("error.totp.decrypt_failed"))
            })?;
        let secret = Secret::try_from_base32(&secret_str)
            .map_err(|_| ServiceError::new(500, crate::tr!("error.totp.secret_decode_failed")))?;
        let totp = Builder::new()
            .with_algorithm(Algorithm::SHA1)
            .with_digits(6)
            .with_skew(1)
            .with_step_duration(30)
            .with_secret(secret)
            .with_issuer(Some("Stepby"))
            .with_account_name("stepby-user")
            .build()
            .map_err(|_| ServiceError::new(500, crate::tr!("error.totp.totp_build_failed")))?;

        if totp.check_current(code).is_none() {
            // 验证码错误：计数 + 写登录日志（fail 提示，不区分具体原因）
            // （原 INCR+EXPIRE Lua 的原子语义由 store.incr_with_ttl 承载）
            store
                .incr_with_ttl(&fail_key, u64::try_from(TOTP_FAIL_TTL).unwrap_or(0))
                .await
                .map_err(|e| {
                    tracing::error!(error = %e, "TOTP 失败计数写入失败");
                    ServiceError::new(503, crate::tr!("error.auth.auth_unavailable"))
                })?;
            self.write_login_log_best_effort(
                ctx,
                "1",
                &crate::tr!("log.auth.totp_failed"),
                user.tenant_id,
                user.user_id,
            )
            .await;
            return Err(ServiceError::new(
                1003,
                crate::tr!("error.totp.code_invalid"),
            ));
        }

        // b354：防重放。30s 步长 × skew 1 ⇒ 一个 code 在 ±90s 窗口内持续有效，此前校验
        // 通过后不消耗——窃得密码 + 嗅探到验证码的攻击者可在窗口内反复登录。原子认领
        //（`set_nx_ex`，b129 既有原子原语）：抢不到 = 该 code 已被消费，按验证码错误
        // 同分支处理（计数 + 1003），让嗅探重放在第一次复用即失效。
        let used_key = format!("totp:used:{}:{}", user.user_id, code);
        let claimed = store
            .set_nx_ex(&used_key, "1", 90)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, user_id = user.user_id, "TOTP 重放认领写入失败（fail-closed 503）");
                ServiceError::new(503, crate::tr!("error.auth.auth_unavailable"))
            })?;
        if !claimed {
            store
                .incr_with_ttl(&fail_key, u64::try_from(TOTP_FAIL_TTL).unwrap_or(0))
                .await
                .map_err(|e| {
                    tracing::error!(error = %e, "TOTP 重放失败计数写入失败");
                    ServiceError::new(503, crate::tr!("error.auth.auth_unavailable"))
                })?;
            self.write_login_log_best_effort(
                ctx,
                "1",
                &crate::tr!("log.auth.totp_failed"),
                user.tenant_id,
                user.user_id,
            )
            .await;
            tracing::warn!(
                user_id = user.user_id,
                "TOTP 验证码命中重放（窗口内已被消费）"
            );
            return Err(ServiceError::new(
                1003,
                crate::tr!("error.totp.code_invalid"),
            ));
        }

        // 验证通过：清除失败计数（best-effort，失败不阻断登录）
        // 清除失败会使下次失败累计在旧计数上，更早触发锁定 → 需可观测
        if let Err(e) = store.del(&[fail_key]).await {
            tracing::warn!(error = %e, "TOTP 失败计数清除失败，后续失败可能提前触发账号锁定")
        }
        Ok(true)
    }

    /// IP 限流校验（同 IP 1 分钟内 ≤10 次）
    ///
    /// 使用 Lua 脚本原子化 INCR + EXPIRE，防止计数永不过期。
    /// 超限时写入登录日志（status=1，msg="IP 请求频率超限"）并返回错误。
    async fn check_rate_limit(
        &self,
        store: &Arc<dyn SharedStore>,
        ctx: &LoginContext<'_>,
    ) -> Result<(), ServiceError> {
        let ip_key = format!("login_ip:{}", ctx.login_ip);
        // 原 INCR+EXPIRE Lua 的原子语义由 store.incr_with_ttl 承载（首次自增时设置 TTL）
        let ip_count: i64 = store
            .incr_with_ttl(&ip_key, u64::try_from(LOGIN_IP_TTL).unwrap_or(0))
            .await
            .map_err(|e| {
                tracing::error!("IP 限流计数失败（fail-closed）: {}", e);
                ServiceError::new(503, crate::tr!("error.auth.auth_unavailable"))
            })?;
        if ip_count > MAX_LOGIN_IP_COUNT {
            // 用户尚未识别（限流发生在查库前）→ 平台租户 0 / user_id 0（平台级审计）
            self.write_login_log_best_effort(
                ctx,
                "1",
                &crate::tr!("log.auth.ip_rate_limited"),
                0,
                0,
            )
            .await;
            return Err(ServiceError::new(
                429,
                crate::tr!("error.auth.rate_limited"),
            ));
        }
        Ok(())
    }

    /// 用户失败次数校验（同用户 5 分钟内 ≤5 次）
    ///
    /// 超限时写入登录日志（status=1，msg="密码错误次数过多"）并返回错误。
    async fn check_fail_count(
        &self,
        store: &Arc<dyn SharedStore>,
        ctx: &LoginContext<'_>,
    ) -> Result<(), ServiceError> {
        let fail_key = login_fail_key(LOGIN_FAIL_PREFIX, ctx.username);
        // R11：命令级超时由 store 内部统一管理（fail-closed 503）
        let (fail_count, malformed) = fail_count_from_store(
            store.get(&fail_key).await.map_err(|e| {
                tracing::error!("登录失败计数查询失败（fail-closed）: {}", e);
                ServiceError::new(503, crate::tr!("error.auth.auth_unavailable"))
            })?,
            MAX_LOGIN_FAIL_COUNT,
        );
        if malformed {
            tracing::warn!(
                "登录失败计数存储值不可解析（或为负），按已锁定处理（fail-closed，TTL 后自动收敛）"
            );
        }
        if fail_count >= MAX_LOGIN_FAIL_COUNT {
            // 用户尚未识别（失败计数发生在查库前）→ 平台租户 0 / user_id 0（平台级审计）
            self.write_login_log_best_effort(
                ctx,
                "1",
                &crate::tr!("log.auth.password_locked"),
                0,
                0,
            )
            .await;
            return Err(
                ServiceError::new(429, crate::tr!("error.auth.password_locked")).with_retry_after(
                    crate::shared_store::lockout_retry_after_secs(
                        store.as_ref(),
                        &fail_key,
                        LOGIN_FAIL_TTL as u64,
                    )
                    .await,
                ),
            );
        }
        Ok(())
    }

    /// 验证码校验（GETDEL 原子化，防重放攻击）
    ///
    /// 若 sys.account.captchaEnabled=false，则跳过验证码校验。
    /// captcha key 绑定 IP：captcha:{uuid}:{ip}，防止跨 IP 重放。
    /// 失败时写入登录日志并返回错误。
    ///
    /// M-6：区分 Redis 错误（fail-closed 返回 503）和 key 不存在（返回 captcha_expired）。
    /// 原实现用 `.ok().flatten()` 静默吞掉 Redis 错误，导致 Redis 故障时所有验证码均被
    /// 判定为"已过期"，既掩盖了基础设施故障，又误伤了正常用户。
    async fn verify_captcha(
        &self,
        store: &Arc<dyn SharedStore>,
        ctx: &LoginContext<'_>,
        uuid: &str,
        code: &str,
        tenant_id: Option<i64>,
    ) -> Result<(), ServiceError> {
        if self.is_captcha_enabled(tenant_id).await {
            let captcha_key = format!("captcha:{}:{}", uuid, ctx.login_ip);
            // M-6：显式 match 区分存储错误（fail-closed 503）与 key 不存在（captcha_expired）
            // （原 GETDEL 原子消费语义由 store.consume 承载；R11 命令级超时由 store 内部管理）
            let stored_code: Option<String> = match store.consume(&captcha_key).await {
                Ok(v) => v,
                Err(e) => {
                    tracing::error!("验证码读取失败（fail-closed）: {}", e);
                    return Err(ServiceError::new(
                        503,
                        crate::tr!("error.auth.auth_unavailable"),
                    ));
                }
            };

            let stored = match stored_code {
                Some(c) => c,
                None => {
                    // 用户尚未识别（验证码发生在查库前）→ 平台租户 0 / user_id 0（平台级审计）
                    self.write_login_log_best_effort(
                        ctx,
                        "1",
                        &crate::tr!("log.auth.captcha_expired"),
                        0,
                        0,
                    )
                    .await;
                    return Err(ServiceError::bad_request(&crate::tr!(
                        "error.auth.captcha_expired"
                    )));
                }
            };

            if !captcha_matches(&stored, code) {
                // 用户尚未识别（验证码发生在查库前）→ 平台租户 0 / user_id 0（平台级审计）
                self.write_login_log_best_effort(
                    ctx,
                    "1",
                    &crate::tr!("log.auth.captcha_wrong"),
                    0,
                    0,
                )
                .await;
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.auth.captcha_wrong"
                )));
            }
        }
        Ok(())
    }

    /// 用户查询 + 状态校验 + 密码校验
    ///
    /// 流程：
    /// 1. 用户查询（不存在则写日志 + 返回错误；H-2：Repository 已过滤 del_flag，无需重复判断）
    /// 2. status 校验（账号停用）
    /// 3. 密码校验（支持 MD5→Argon2 自动升级提示；不匹配则记录失败次数 + 写日志 + 返回错误）
    ///
    /// 返回 (user, verify_result)：verify_result 携带 needs_upgrade 标志，供 upgrade_password_if_needed 复用，
    /// 避免重复执行 Argon2 verify（每次约 50ms）。
    ///
    /// 安全说明：密码错误时返回"用户不存在/密码错误"，避免枚举攻击。
    ///
    /// H-2：Repository 层 `find_active_by_user_name` 已过滤 del_flag='0'，故删除原
    /// `del_flag == "2"` 检查。已删除用户会以 None 返回，与"用户不存在"走同一分支。
    ///
    /// L-1：用户不存在时不再调用 `record_login_failure`。原实现对任意用户名均计数，
    /// 攻击者可枚举不存在用户名将真实用户失败计数顶满导致其被锁；同时不存在的用户
    /// 也无对应密码，本就不会通过密码校验，无需计数。
    async fn verify_user_credentials(
        &self,
        ctx: &LoginContext<'_>,
        raw_username: &str,
        password: &str,
        store: &Arc<dyn SharedStore>,
    ) -> Result<(SysUserModel, PasswordVerifyResult), ServiceError> {
        // 1. 用户查询（H-2：Repository 已过滤 del_flag='0'，已删除用户以 None 返回）
        //
        // b370：`ctx.username` 已归一化（去首尾空白/零宽）。未命中且原串与归一化串不同时，
        // 再按**原串**查一次——修复前可能已存在带首尾空白的账号（如 `"admin "`），
        // 只有归一化一刀切会把它们永久锁在门外。
        // 额外这次查询只发生在"归一化名查不到"的分支，且与紧随其后的失败分支同一出口，
        // 不存在"存在性可被探测"的额外信号（两条路径最终都返回同一句 login_failed）。
        let mut found = self
            .user_service
            .get_active_user_by_username(ctx.username)
            .await?;
        if found.is_none() && raw_username != ctx.username {
            found = self
                .user_service
                .get_active_user_by_username(raw_username)
                .await?;
        }
        let user = match found {
            Some(u) => u,
            None => {
                // L-1：用户不存在时不计数（避免无效用户名污染失败计数导致真实用户被锁）
                // 用户不可识别 → 平台租户 0 / user_id 0（平台级审计）
                //
                // b478：**必须与存在用户消耗同样的时间**，否则用户名可枚举。
                //
                // 病根：不存在分支只走 1~2 次 SELECT 就返回，而存在用户还要付一次
                // Argon2id（实测基线 17.7ms，`benches/hot_paths.rs`）⇒ 响应时间差
                // 一个数量级以上，攻击者用一次计时就能把"用户存在"筛出来。文案已统一
                // （都是 `login_failed`）、状态码已统一（都是 401），**时序没统一**——
                // 反枚举只做了一半，等于没做。
                //
                // 修法：跑一次**真实的** Argon2 校验（对固定 dummy 摘要），使两条路径
                // 的 CPU 开销一致。不用 `sleep`：睡眠时间与真实校验耗时不等，机器负载
                // 一变就又分出高下；而做同样的计算，两侧耗时天然同步。
                // dummy 摘要在**运行时惰性生成**（不是硬编码常量）：硬编码的 PHC 串会把
                // argon2 参数（m/t/p）钉死在源码里，配置一变就与实际校验耗时脱钩，
                // 而反枚举判据看不见这件事。
                let dummy = dummy_argon2_phc();
                let _ = tokio::task::spawn_blocking(move || {
                    verify_password_with_upgrade_hint("timing-equalizer-dummy-input", &dummy)
                })
                .await;
                self.write_login_log_best_effort(
                    ctx,
                    "1",
                    &crate::tr!("log.auth.login_failed"),
                    0,
                    0,
                )
                .await;
                return Err(ServiceError::unauthorized(&crate::tr!(
                    "error.auth.login_failed"
                )));
            }
        };

        // 2. 用户状态校验（H-2：del_flag 已在 Repository 过滤，此处仅校验 status）
        // C-1：账号停用统一返回 login_failed，避免攻击者通过差异错误消息枚举有效用户名。
        // 细分原因仅写入 sys_logininfor 日志（不返回客户端），供管理员审计。
        if user.status.as_deref() == Some("1") {
            self.write_login_log_best_effort(
                ctx,
                "1",
                &crate::tr!("log.auth.account_disabled"),
                user.tenant_id,
                user.user_id,
            )
            .await;
            return Err(ServiceError::unauthorized(&crate::tr!(
                "error.auth.login_failed"
            )));
        }

        // 2.1 多租户 Phase 3：租户闸门（事实源 = sys_tenant；对外统一 login_failed，
        //     细分原因仅写登录日志——与账号停用同款反枚举策略）。
        //     三态：停用/不存在/超宽限期 → 拒绝；宽限期 → 放行但仅读（鉴权中间件按
        //     `tenant:state:{tid}` 拦截写请求）；正常 → 放行。同时重置运行时键，
        //     使已登录会话的中间件判定与本次登录一致。
        if user.tenant_id != 0 {
            match self
                .tenant_service
                .resolve_login_state(user.tenant_id)
                .await
            {
                Ok(crate::service::sys_tenant_service::TenantLoginState::Active) => {}
                Ok(crate::service::sys_tenant_service::TenantLoginState::Grace) => {
                    self.write_login_log_best_effort(
                        ctx,
                        "0",
                        &crate::tr!("log.auth.tenant_grace"),
                        user.tenant_id,
                        user.user_id,
                    )
                    .await;
                }
                Err(e) => {
                    tracing::warn!(
                        tenant_id = user.tenant_id,
                        user = %ctx.username,
                        error = %e,
                        "租户闸门拒绝登录（停用/超期/已删除）"
                    );
                    self.write_login_log_best_effort(
                        ctx,
                        "1",
                        &crate::tr!("log.auth.tenant_disabled"),
                        user.tenant_id,
                        user.user_id,
                    )
                    .await;
                    return Err(ServiceError::unauthorized(&crate::tr!(
                        "error.auth.login_failed"
                    )));
                }
            }
        }

        // 3. 密码校验（支持 MD5→Argon2 自动升级）
        // Argon2 verify 是 CPU 密集型同步操作，用 spawn_blocking 包裹避免阻塞 Tokio runtime（P0-31）
        let stored_password = user.password.as_deref().unwrap_or("").to_string();
        let password_for_verify = password.to_string();
        let verify_result = tokio::task::spawn_blocking(move || {
            verify_password_with_upgrade_hint(&password_for_verify, &stored_password)
        })
        .await
        .map_err(|e| {
            tracing::error!("密码验证 spawn_blocking 失败: {}", e);
            ServiceError::internal(&crate::tr!("error.auth.password_verify_failed"))
        })?;
        if !verify_result.is_valid {
            self.record_login_failure(ctx.username, store).await?;
            self.write_login_log_best_effort(
                ctx,
                "1",
                &crate::tr!("log.auth.login_failed"),
                user.tenant_id,
                user.user_id,
            )
            .await;
            return Err(ServiceError::unauthorized(&crate::tr!(
                "error.auth.login_failed"
            )));
        }

        Ok((user, verify_result))
    }

    /// 密码升级（MD5 → Argon2，best-effort）
    ///
    /// 若 verify_result.needs_upgrade 为 true（旧 MD5 哈希），重新用 Argon2 加密并存储。
    /// 失败不阻断登录（仅记录警告日志）。
    /// Argon2 hash 是 CPU 密集型同步操作，用 spawn_blocking 包裹（P0-31）。
    ///
    /// 注：verify_result 由 verify_user_credentials 返回，避免在此处重复执行 Argon2 verify。
    async fn upgrade_password_if_needed(
        &self,
        user: &SysUserModel,
        password: &str,
        verify_result: PasswordVerifyResult,
    ) -> Result<(), ServiceError> {
        if !verify_result.needs_upgrade {
            return Ok(());
        }

        // Argon2 hash 是 CPU 密集型同步操作，用 spawn_blocking 包裹（P0-31）
        let password_for_hash = password.to_string();
        let hash_result = tokio::task::spawn_blocking(move || encrypt_password(&password_for_hash))
            .await
            .map_err(|e| {
                tracing::error!("密码加密 spawn_blocking 失败: {}", e);
                ServiceError::internal(&crate::tr!("error.common.password_encrypt_failed"))
            })?;
        match hash_result {
            Ok(new_hash) => {
                if let Err(e) = self
                    .user_service
                    .upgrade_password_hash(user.user_id, &new_hash)
                    .await
                {
                    tracing::warn!(
                        "用户 {} 密码哈希升级失败（不阻断登录）: {}",
                        user.user_id,
                        e
                    );
                } else {
                    tracing::info!("用户 {} 密码哈希已从 MD5 升级为 Argon2", user.user_id);
                }
            }
            Err(e) => {
                tracing::warn!(
                    "用户 {} 密码哈希升级失败（加密失败，不阻断登录）: {}",
                    user.user_id,
                    e
                );
            }
        }
        Ok(())
    }

    /// JWT 签发 + 登录日志（成功）+ 在线用户映射 + 更新登录信息 + 清除失败计数
    ///
    /// 流程：
    /// 1. JWT 签发
    /// 2. 写入登录成功日志并获取 info_id
    /// 3. 存储 `online:{token_hash}` → `OnlineSession` JSON 到 Redis（用于在线用户列表 + 强退）
    /// 4. 更新 login_ip / login_date（失败不阻断登录）
    /// 5. 清除登录失败计数
    ///
    /// P1-19 方案 B：online key 由 `online:{info_id}` 改为 `online:{token_hash}`，
    /// value 由裸 token 改为 JSON（含 user_id/username/ip/login_time/browser/os/jti）。
    /// 解决旧方案两个 Bug：
    /// - logout 未 DEL online key，用户登出后仍显示在线 30 分钟
    /// - 30 分钟硬窗口与 JWT 24h 有效期不一致
    ///
    /// `audit_note`：风控集成点产出的**登录审计补充说明**（异地告警 + 风险评分留痕；
    /// 关闭态恒 `None` ⇒ 日志消息仍是 `log.auth.login_success`，逐字节等价于改造前）。
    async fn finalize_login(
        &self,
        user: &SysUserModel,
        store: &Arc<dyn SharedStore>,
        jwt_config: &JwtConfig,
        ctx: &LoginContext<'_>,
        audit_note: Option<String>,
    ) -> Result<LoginVo, ServiceError> {
        // 1. JWT 签发（M-7：generate_token 同时返回 claims，避免后续重复 verify）
        //    P0-R81-007：签发时读取当前密码版本号写入 claim，
        //    auth 中间件据此判定 token 是否在密码变更前签发（旧 token 立即失效）。
        //    b104：**必须经 SharedStore 读取**——那是闸门下一请求要比较的同一事实源
        //    （redis 档 = `pwd_ver:{uid}`、local 档 = `sys_user.password_version`）。
        //    此前直读 DB 列：redis 档双写失败一次后 DB 列永久落后，新令牌当场被闸门拒绝，
        //    该账号此后每次登录都 401（见 `RedisStore::pwd_ver_incr` 的收敛订正）。
        //    读取失败 fail-closed：签一个注定被拒的令牌比明确报错更糟。
        let user_id = user.user_id.to_string();
        let pwd_ver: u64 = store
            .pwd_ver_read(&user_id)
            .await
            .map_err(|e| {
                tracing::error!(
                    user_id = %user_id,
                    error = %e,
                    "登录签发：密码版本号读取失败（fail-closed 拒绝签发）"
                );
                ServiceError::new(503, crate::tr!("error.auth.auth_unavailable"))
            })?
            .unwrap_or(0);
        let (token, claims) = JwtUtils::generate_token(
            &user_id,
            ctx.username,
            jwt_config,
            pwd_ver,
            // v5-N2 Phase 2：登录查库带出真实 tid（当前存量用户恒 0 = 平台单租户）
            user.tenant_id,
        )?;

        // 2. 登录日志写入（成功，best-effort）
        //    H-1/H-2 修复：日志写入失败不应阻断登录响应，仅记录警告日志
        //    info_id 仍保留用于登录日志关联，但不再作为 online key
        //    H-3：日志消息改用 tr!("log.auth.login_success") 支持多语言
        //    风控集成点：命中异地告警时用告警说明替换成功文案（`off` 档下 geo_note 恒 None）
        let login_msg =
            audit_note.unwrap_or_else(|| crate::tr!("log.auth.login_success").to_string());
        self.write_login_log_best_effort(ctx, "0", &login_msg, user.tenant_id, user.user_id)
            .await;

        // 3. 存储 `online:{token_hash}` → `OnlineSession` JSON，用于在线用户列表与强退
        //    - key 用 token_hash（与 blacklist:{token_hash} 对齐，强退时同一 key 命名空间）
        //    - value 改为 JSON（含 user_id/username/ip/login_time/browser/os/jti），
        //      list 接口可直接 SCAN + MGET 解析，无需查 sys_logininfor 表
        //    - TTL = jwt_config.expire_hours * SECS_PER_HOUR（与 JWT 过期时间对齐，避免硬编码 7200）
        //    - SETEX 失败不阻断登录（best-effort）：online key 不影响鉴权，仅影响在线列表展示
        let token_hash = crate::utils::crypto::token_hash(&token);
        let online_key = format!("online:{}", token_hash);
        // TTL = jwt_config.expire_hours * SECS_PER_HOUR（与 JWT 过期时间对齐，避免硬编码 7200）
        // b349：改走 `effective_expire_secs` 单源（裸乘 + unwrap_or(0) 会把负值/溢出
        // 折叠成 TTL=0 ⇒ online 键立即过期，在线监控/强退/自助会话三屏全空）
        let online_ttl = jwt_config.effective_expire_secs();
        // M-7：claims 已由 generate_token 返回，无需 verify_token 重新解码
        // 查询用户部门名称（失败时填空字符串，不阻断登录）
        // 复用 user_service 的 dept 查询能力，避免 AuthService 直接依赖 SysDeptRepository
        let dept_name = self
            .user_service
            .get_dept_name_by_user_id(user.user_id)
            .await
            .unwrap_or_default();
        // M-3：记录 JWT exp（UTC 秒）用于 force_logout 精确计算黑名单 TTL
        //   旧方案用 jwt.expire_hours * SECS_PER_HOUR 作为黑名单 TTL（保守上界），
        //   导致用户登录 1 小时后被强退，黑名单仍保留 24 小时（多 23 小时内存浪费）。
        //   现写入 claims.exp（token 实际过期时间戳），force_logout 时用 exp - now 计算精确剩余 TTL。
        let session = crate::utils::crypto::OnlineSession {
            user_id: user.user_id,
            username: ctx.username.to_string(),
            ip: ctx.login_ip.to_string(),
            login_time: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            browser: ctx.browser.to_string(),
            os: ctx.os.to_string(),
            jti: claims.jti,
            dept_name,
            // v4-P0-A：会话来源标识（login=平台登录；sso=SSO 签发的 access_token）
            source: "login".to_string(),
            // R11：防 usize→i64 溢出（与 jwt/claims.rs:106 的 try_from 防御保持一致）
            exp: i64::try_from(claims.exp).unwrap_or(0),
            // Phase 3：在线会话携带租户 ID（在线用户域按租户分层展示 + 定向踢线）
            tenant_id: user.tenant_id,
        };
        let session_json = serde_json::to_string(&session)?;

        // 3.5 同用户同 IP+Browser 旧会话清理（P1-ONLINE-DEDUP）
        //   问题：原实现每次登录都创建新的 online:{token_hash} key，TTL=JWT 有效期，
        //   同一用户在相同浏览器重复登录会产生多个会话记录，污染在线用户列表。
        //   测试中 admin 反复登录导致列表显示 10 条 admin 记录，明显不合理。
        //
        //   方案：维护 `user_sessions:{user_id}:{ip}:{browser}` → 最新 token_hash
        //   - 同 IP+Browser 视为同一设备/浏览器会话，新登录替代旧会话
        //   - 不同 IP 或不同 Browser 视为多设备登录，互不影响（保留多设备共存能力）
        //   - 旧会话的 online key 立即删除，从在线列表消失；JWT 自身仍有效（不强制踢出）
        //     （如果立即让 JWT 失效需写黑名单，会破坏用户在旧标签页的会话，故仅清理展示）
        //
        //   失败处理：best-effort，不阻断登录
        let normalized_browser = ctx.browser.to_lowercase().replace(' ', "");
        let user_session_key = format!(
            "user_sessions:{}:{}:{}",
            user.user_id, ctx.login_ip, normalized_browser
        );

        // M-5：将原 5 次独立 Redis 往返（SETEX online / GET user_sessions / DEL old_online
        //   / SETEX user_sessions / DEL login_fail）合并为 2 次：
        //   1) 单独 GET user_sessions（需要结果判断是否 DEL 旧 online key）
        //   2) pipeline 批量执行 4 个写操作（SETEX online / 条件 DEL old_online / SETEX
        //      user_sessions / DEL login_fail），单次网络往返
        // GET 旧 token_hash（如有）——读取结果决定是否 DEL 旧 online key。
        // b149 项 18：走结局三态通道。`Miss` 与 `Unavailable` 的**动作**相同（都不知道旧哈希，
        // 因而都不删旧 online 键），但**必须可区分**：共享态故障时在线列表里那条残留
        // 是"我们清理不了"，不是"用户真的还登着"——此前 `unwrap_or(None)` 把两者洗成同形，
        // 于是故障的可见后果只剩"列表里莫名其妙多了一条"。
        let old_token_hash_opt = match crate::common::store_outcome::read_key(
            store.as_ref(),
            &user_session_key,
            crate::common::store_outcome::Site::SessionOldHashRead,
        )
        .await
        {
            crate::common::store_outcome::CacheRead::Hit(hash) => Some(hash),
            crate::common::store_outcome::CacheRead::Miss
            | crate::common::store_outcome::CacheRead::Unavailable => None,
        };
        let need_del_old = match old_token_hash_opt.as_ref() {
            Some(old) if old != &token_hash => {
                tracing::info!(
                    "用户 {} 在相同浏览器(IP={})重复登录，将清理旧会话 {}",
                    ctx.username,
                    ctx.login_ip,
                    old
                );
                true
            }
            _ => false,
        };
        let old_online_key = old_token_hash_opt
            .as_ref()
            .filter(|old| *old != &token_hash)
            .map(|old| format!("online:{}", old));

        // 原 4 写 pipeline（SETEX online / 条件 DEL old_online / SETEX user_sessions /
        // DEL login_fail）best-effort：迁移后逐调用 best-effort 等价——每步失败仅 warn
        // 不阻断登录（原 pipeline 也是整体 best-effort，逐调用不改变失败语义，仅多日志粒度）。
        // (a) SETEX online:{token_hash} session_json (TTL=online_ttl)
        if let Err(e) = store.set_ex(&online_key, &session_json, online_ttl).await {
            tracing::warn!(
                "online 会话写入失败（不阻断登录，仅影响在线列表展示）: {}",
                e
            );
        }
        // (b) 若旧 token_hash 存在且与新不同，DEL 旧 online key
        if need_del_old
            && let Some(ref old_key) = old_online_key
            && let Err(e) = store.del(std::slice::from_ref(old_key)).await
        {
            tracing::warn!(
                "旧 online 会话清理失败（不阻断登录，key 会自然过期）: {}",
                e
            );
        }
        // (c) SETEX user_sessions:{...} token_hash (TTL=online_ttl)
        if let Err(e) = store
            .set_ex(&user_session_key, &token_hash, online_ttl)
            .await
        {
            tracing::warn!(
                "user_sessions 索引写入失败（不阻断登录，仅影响会话去重）: {}",
                e
            );
        }
        // (d) DEL login_fail:{username}（清除失败计数；b348：与计数同源归一化键）
        let fail_key = login_fail_key(LOGIN_FAIL_PREFIX, ctx.username);
        if let Err(e) = store.del(&[fail_key]).await {
            tracing::warn!("登录失败计数清除失败（不阻断登录）: {}", e);
        }

        // 4. 更新 login_ip / login_date（失败不阻断登录）
        if let Err(e) = self
            .user_service
            .update_login_info(user.user_id, ctx.login_ip)
            .await
        {
            tracing::warn!("更新用户登录信息失败（不阻断登录）: {}", e);
        }

        Ok(LoginVo {
            token,
            tenant_id: user.tenant_id,
        })
    }

    /// **WebAuthn / Passkey 登录的完成链路复用点**（能力位 `auth.webauthn`）。
    ///
    /// 入参 `user` 已由 `WebauthnService` 完成断言校验与"可用性 / 租户闸门"校验；本方法只做
    /// **与密码登录完全一致**的收尾——签发 JWT（含 `pwd_ver`）、写登录成功日志、登记在线会话、
    /// 更新 `login_ip` / `login_date`、清除失败计数——即直接调用 `Self::finalize_login`
    /// 的同一实现，**不另写一套令牌签发**（避免双份令牌逻辑漂移）。
    ///
    /// 说明：passkey 本身即"持有+用户验证"的强多因子，故本路径**不再**要求 TOTP 二次验证
    /// （密码登录才需要，因为密码是单因子）。
    pub async fn finalize_webauthn_login(
        &self,
        user: &SysUserModel,
        login_ip: &str,
        user_agent: &str,
        store: &Arc<dyn SharedStore>,
        jwt_config: &JwtConfig,
        ip_locator: &IpLocator,
    ) -> Result<LoginVo, ServiceError> {
        let browser = parse_browser(user_agent);
        let os = parse_os(user_agent);
        let login_location = ip_locator.locate(login_ip);
        let ctx = LoginContext {
            username: &user.user_name,
            login_ip,
            login_location: &login_location,
            browser: &browser,
            os: &os,
        };
        // 风控集成点：与密码登录**同一判据**（三条登录链路一致，不出现某条链路漏判）。
        // 本路径已识别用户 ⇒ 日志归属传真实 tenant_id / user_id。
        self.enforce_login_ua(user_agent, &ctx, user.tenant_id, user.user_id)
            .await?;
        // 风险自适应：Passkey 本身已是强多因素，达到阈值只留痕不拦截。
        let risk_note = self
            .enforce_login_risk(
                &ctx,
                user,
                crate::common::risk_control::LoginRiskPath::Webauthn,
                true,
            )
            .await?;
        let geo_note = self.evaluate_login_geo(&ctx, user.tenant_id).await;
        let audit_note = combine_login_notes(geo_note, risk_note);
        self.finalize_login(user, store, jwt_config, &ctx, audit_note)
            .await
    }

    /// 登出：token 加入黑名单（吊销登记，fail-closed）+ 删除 online 会话映射
    ///
    /// 流程：
    /// 1. 验证 token 获取 claims（计算剩余 TTL）
    /// 2. 计算剩余有效期 = exp - now
    /// 3. 若剩余 > 0：store.revocation_add 登记 blacklist:{token_hash}（TTL=剩余秒数，fail-closed；
    ///    redis 档 = SETEX + DB 权威层幂等落库双写，local 档 = INSERT DB）
    /// 4. DEL online:{token_hash}（best-effort：失败仅记日志，因 online key 会自然过期）
    ///
    /// P1-19 方案 B：新增步骤 4，修复旧方案 logout 未 DEL online key 的 Bug
    /// （旧方案用户登出后仍显示在线 30 分钟）。
    pub async fn logout(
        &self,
        token: &str,
        store: &Arc<dyn SharedStore>,
        jwt_config: &JwtConfig,
    ) -> Result<(), ServiceError> {
        // 验证 token 获取 claims（计算剩余 TTL）
        let claims = JwtUtils::verify_token(token, jwt_config)?;

        // 计算剩余有效期
        // R5-TYPE-13：使用 try_from 替代 `as usize`，避免 32 位系统回绕
        let now = usize::try_from(chrono::Utc::now().timestamp()).unwrap_or(0);
        let remaining = claims.exp.saturating_sub(now);

        // token_hash：blacklist key 与 online key 共用同一哈希命名空间
        let token_hash = crate::utils::crypto::token_hash(token);

        // 若 token 仍有效，登记吊销（fail-closed：失败返回错误）
        // exp_at = claims.exp（UTC 秒）；TTL 由 store 实现按 exp_at - now 计算（与原 SETEX remaining 等价）
        if remaining > 0 {
            store
                .revocation_add(
                    &token_hash,
                    i64::try_from(claims.exp).unwrap_or(0),
                    "logout",
                )
                .await
                .map_err(|e| {
                    tracing::error!("登出黑名单写入失败（fail-closed）: {}", e);
                    ServiceError::internal(&crate::tr!("error.auth.logout_failed"))
                })?;
        }

        // DEL online:{token_hash}（best-effort：失败不阻断 logout）
        //   修复 P1-19 Bug：旧方案 logout 仅写黑名单未 DEL online key，
        //   导致用户登出后仍显示在线 30 分钟。online key 会自然过期，DEL 失败仅影响展示及时性。
        let online_key = format!("online:{}", token_hash);
        if let Err(e) = store.del(&[online_key]).await {
            tracing::warn!(
                "DEL online:{} 失败（不阻断 logout，key 会自然过期）: {}",
                token_hash,
                e
            );
        }

        // 清理 user_sessions 索引（H-3 修复：不再批量删除所有 user_sessions:{user_id}:* ）
        //   原实现 SCAN + 批量 DEL 会误删其他设备（不同 IP/Browser）的索引，导致其他设备
        //   下次登录时 finalize_login GET 不到旧 token_hash，无法清理旧 online key，产生孤儿会话。
        //   修复方案：完全不删 user_sessions 索引，让它自然过期（TTL 与 online 一致）。
        //   下次同浏览器登录时，finalize_login 会用新 token_hash 覆盖旧索引，并 DEL 旧 online key。
        //   不同浏览器的索引互不干扰，自然过期即可。
        //
        //   如果未来需要精确删除当前会话的索引，可在 OnlineSession 中存储 ip/browser，
        //   logout 时从 online:{token_hash} 读取 session，构造精确 key 后 DEL。

        Ok(())
    }

    /// 获取用户信息（user + roles + permissions）
    ///
    /// 优化：合并查询角色+权限（缓存命中时 0 次 DB），避免分别调用
    /// get_role_keys_by_user_id 和 get_permissions_by_user_id 导致的冗余 DB 往返
    /// （原 8 次 DB → 缓存命中时 3 次 DB + 1 次 Redis GET）
    pub async fn get_info(
        &self,
        user_id: i64,
        operator_tid: i64,
    ) -> Result<GetInfoVo, ServiceError> {
        let vo = self.user_service.get_user_by_id(user_id).await?;
        // 部门名与 user 来自同一次 get_user_by_id（`UserVo.dept` 已按 dept_id 查回），
        // 不在这里另查一次——同一份事实读两遍就是两个失败面（b150）。
        let dept_name = vo.dept.as_ref().map(|d| d.dept_name.clone());
        let mut user = vo.user;
        // 清空密码，避免泄露密文（双重保险，entity 已 #[serde(skip_serializing)]）
        user.password = None;

        // 合并查询角色+权限（缓存命中时 0 次 DB，消除 4 次冗余 DB 查询）
        let (roles, permissions) = self
            .menu_service
            .get_roles_and_permissions_by_user_id(user_id)
            .await?;

        // 密码安全策略字段
        // pwd_chrtype：密码加密类型（当前固定为 "argon2"）
        let pwd_chrtype = Some("argon2".to_string());
        // is_default_modify_pwd：是否仍使用初始密码
        // B4（m20261004_000003）：真实计算替代历史恒 false——must_change_pwd='1'
        // （初始密码未修改）即触发；个人改密成功由 update_user_password 统一清除标志，
        // 此处自然归 false。开关关闭时该标志仍下发（前端软提示），但不会驱动强改流程。
        let is_default_modify_pwd = user.must_change_pwd.as_deref() == Some("1");
        // is_password_expired：口令是否过期（批八十四 项 A：由 `false` 常量改为真实判定）。
        // 判据 = `sys.user.pwdExpireDays`（0=永不过期=现状）× `sys_user.pwd_update_time`
        // （口令最后一次"作为知识交付给用户"的时刻；随机不可知口令的账号该列为 NULL ⇒ 不过期）。
        // 这一位**只报事实**，是否据此强制由下面的总闸 `forceFirstLoginChangePwd` 决定，
        // 因此运维可以先开天数观察下发情况，再开强闸门禁（三段台阶，默认全关）。
        //
        // 读侧走 `common::pwd_policy` 的**共享槽位**（与 `middleware/pwd_gate.rs` 同一个
        // `PolicySlot<i64>`）：这里与闸门读的是同一个键，两份槽位 = 两份真相——一次抖动就可能
        // 让闸门按 90 天拦人、而这里按 0 天说"不必改密"（b157 项 1）。
        let expire_days = crate::common::pwd_policy::resolve_expire_days(
            &self.config_service,
            Some(operator_tid),
        )
        .await;
        let is_password_expired = crate::common::pwd_policy::password_expired(
            crate::common::datetime::now_naive(),
            user.pwd_update_time,
            expire_days,
        );
        // B4：must_change_password（服务端判定，对齐 showTenantColumn 单点范式）——
        // 强改开关 `sys.user.forceFirstLoginChangePwd`（默认 false）开启 **且**
        // （初始密码未修改 || 口令过期）时置 true，前端据此强制跳转改密页；
        // 服务端是否据此**拦截**另由 `sys.user.pwdChangeGate` 决定
        // （middleware/pwd_gate.rs，与这里共用 `common::pwd_policy` 判据，不抄第二份口径）。
        // 读不出来 ⇒ 沿用本租户最后一次已生效的姿态（共享槽位，同上一条）：旧注释写的
        // "查询失败按关闭态处理（fail-safe：不明确的姿态不拦截用户）"是**折成默认**的说法，
        // 它让一次抖动把管理员显式开启的强改密整层关掉而 `/getInfo` 照常返回 200。
        let force_pwd_change_enabled = crate::common::pwd_policy::resolve_force_change(
            &self.config_service,
            Some(operator_tid),
        )
        .await;
        let must_change_password = crate::common::pwd_policy::must_change_password(
            force_pwd_change_enabled,
            user.must_change_pwd.as_deref(),
            crate::common::datetime::now_naive(),
            user.pwd_update_time,
            expire_days,
        );
        // 「所属租户」归属列展示决策：`[ui].show_tenant_column`（默认 auto）在服务端解析，
        // 结合操作者租户上下文算出布尔下发（`auto` ⇒ 仅平台操作者可见 = 历史行为）。
        // ⚠️ 单机模式（`[tenant].management = false`）**强制隐藏**：单机部署不存在
        //    租户语义，归属列/筛选入口连同租户管理面整体收敛（§5.20）。
        let show_tenant_column = self.config.tenant.management
            && TenantColumnMode::parse(&self.config.ui.show_tenant_column)
                .visible_for(operator_tid);
        // 「按租户筛选」入口决策：`[ui].tenant_filter`（默认 off）同源在服务端解析
        // （单机模式强制隐藏，同上）。
        let show_tenant_filter = self.config.tenant.management
            && TenantFilterMode::parse(&self.config.ui.tenant_filter).enabled_for(operator_tid);
        // 「匿名化（GDPR）」入口决策：平台层能力位 `privacy.user_erasure` 非 off **且**
        // 操作者为平台（tid == 0）。能力集按 `config [features]` 净化解析（与启动注入同源）；
        // 判定口径只此一处，前端不做二次推断（服务层另有同名档位 + 平台归属守卫兜底）。
        let platform_features =
            crate::common::features::FeatureSet::sanitized(self.config.features.0.clone());
        let show_user_erasure = operator_tid == 0
            && platform_features.is_on(crate::service::user_erasure_service::FEATURE_USER_ERASURE);
        // 个人中心「通行密钥（Passkey）」入口决策：能力位 `auth.webauthn`，
        // **与 WebAuthn 端点守卫同一判据**（见 `webauthn_capability_on`）——
        // 关闭态后端对 `/system/user/webauthn/*` 一律 404，故入口必须同步隐藏，
        // 否则即"入口可见但请求 404"的假入口（第二十批实测正是这里打出了 404）。
        let show_passkey = self.webauthn_capability_on();
        // 个人中心「API 访问令牌（PAT）」入口决策：`[pat].enabled`（进程静态配置）。
        // PAT 关闭时鉴权层对 ybt_ 令牌一律 401 ⇒ 入口同步隐藏（消除假入口）。
        let show_pat = self.config.pat.enabled;
        // 个人中心「已授权应用（SSO Grants）」入口决策：`[sso].enabled`（进程静态配置）。
        // SSO 关闭时 OIDC 端点不注册 ⇒ 入口同步隐藏。
        let show_sso_grants = self.config.sso.enabled;
        // 角色管理「字段权限」入口决策：与 `sys_role_field_perm_service::ensure_enabled`
        // 开关链**同源同判据**——第一层平台 `sys_config` 开关 + 第二层租户能力位
        // `role.field_perm`（平台操作者恒可用，由平台开关统一管姿态）。
        //
        // 第一层的失败姿态与写侧**刻意不同**，这不是口径漂移而是两个动作的代价不对称：
        // - 写侧（`platform_switch` 上抛 `Err` ⇒ `Unreadable` ⇒ 500）：读不出来时**不得**让人
        //   改动一份"是否裁剪"的授权矩阵，拒绝是唯一诚实的结局；
        // - 这里（入口显隐）：读不出来时沿用平台层最后一次成功读取的值 ⇒ 管理员开着的入口
        //   不因一次抖动消失（旧形状 `_ => false` 正是把"读不出来"折成"功能没开"，
        //   用户会去提工单要求开启一个本来已经开启的功能——AGENTS 条目 68(f)）。
        let show_field_perm = {
            let platform_on = config_policy::read(
                &FIELD_PERM_SLOT,
                crate::service::sys_role_field_perm_service::FIELD_PERM_ENABLED_CONFIG_KEY,
                &self.config_service,
                None,
                false,
                |raw| raw.is_some_and(|v| v.trim().eq_ignore_ascii_case("true")),
            )
            .await
            .value;
            if !platform_on {
                false
            } else if operator_tid == 0 {
                true
            } else {
                match self.tenant_service.tenant_features(operator_tid).await {
                    Ok(f) => {
                        f.mode(crate::service::sys_role_field_perm_service::FIELD_PERM_FEATURE_KEY)
                            != crate::common::features::FEATURE_OFF
                    }
                    // 能力集读不出来 ⇒ 不下发入口。这一支**不**走快照：能力位由套餐写路径
                    // 实时收敛（改套餐即失效本缓存），沿用旧值可能把已被收回的能力继续放出，
                    // 而入口消失的代价只是一次刷新——方向取"少给一个入口"而不是"多给一个"。
                    Err(_) => false,
                }
            }
        };

        Ok(GetInfoVo {
            user,
            dept_name,
            roles,
            permissions,
            pwd_chrtype,
            is_default_modify_pwd,
            is_password_expired,
            must_change_password,
            show_tenant_column,
            show_tenant_filter,
            show_user_erasure,
            show_passkey,
            show_pat,
            show_sso_grants,
            show_field_perm,
        })
    }

    /// 获取用户路由树
    ///
    /// 流程：
    /// 1. 查询用户菜单树（menu_service 已过滤 F 类型 + 组装树形结构）
    /// 2. **租户管理开关（单机模式）**：`[tenant].management = false` 时剪除**全部**
    ///    租户语义菜单（`system:tenant` 前缀：3700 管理页 / 3900 我的域名 /
    ///    3627 导航设置及按钮——单机无租户语义，§5.21 全收敛；与 permission_middleware
    ///    的 `/system/tenant*` 全前缀 403 硬拒对称，含超管）
    /// 3. **能力位门控剪除（假入口消除）**：
    ///    - AI：`[ai].enabled = false`（进程级）⇒ 所有人剪 AI 菜单；租户用户
    ///      `ai.copilot = off` ⇒ 同样剪除（与 ai handler 三层守卫同口径）；
    ///    - 平台专属下放项（`nav.l3` / `tenant.domain_self_service` / `backup.*` 等）：
    ///      租户用户按**有效能力集**（平台天花板 ∩ 套餐）剪除不可授予菜单——平台层
    ///      `[features]` on→off 重启后无授权回收触发点（收敛只在套餐变更时跑），
    ///      此处为**展示层兜底**，数据层授权回收见方案 §5.17 登记分析；
    ///      平台操作者不受能力位限制（平台层是天花板而非禁区）。
    /// 4. **§27.6 生效点②**：租户用户（`caller_tid != 0`）按 `套餐 ∩ 角色授权` 求交
    ///    ——套餐白名单（L2）裁剪角色授权菜单（L1），平台租户 / 无套餐租户不裁剪
    /// 5. **批次 3（L3 租户自建导航）**：租户用户再叠加本租户**生效**的 L3 行
    ///    （`del_flag='0'` + `status='0'`）做视图层重组（换父 / 排序 / 显隐）；
    ///    只在**已钳制**的菜单树上重组 ⇒ 不新建节点、不新增 component/perms，不扩权
    /// 6. 递归转换为 RouterVo（menu_to_router）
    pub async fn get_routers(
        &self,
        user_id: i64,
        caller_tid: i64,
    ) -> Result<Vec<RouterVo>, ServiceError> {
        let menu_tree = self.menu_service.get_menu_tree_by_user_id(user_id).await?;
        // 租户管理开关关闭（单机模式）：隐藏平台侧租户管理菜单。对超管/普通用户
        // 均生效（此处为 getRouters 单一出口，权限缓存中的 perms 发放不受影响）。
        let menu_tree = if !self.config.tenant.management {
            prune_tenant_management_menus(menu_tree)
        } else {
            menu_tree
        };
        // 能力位门控剪除：租户有效能力集只查一次（AI 判定与 is_grantable 共用）。
        let tenant_features = if caller_tid != 0 {
            Some(self.tenant_service.tenant_features(caller_tid).await?)
        } else {
            None
        };
        let ai_copilot_on = match &tenant_features {
            // 平台操作者不受租户能力位限制（与 ai handler tid==0 短路同口径）
            None => true,
            Some(f) => f.is_on(crate::ai::FEATURE_AI_COPILOT),
        };
        let menu_tree = prune_capability_gated_menus(
            menu_tree,
            self.config.ai.enabled,
            ai_copilot_on,
            tenant_features.as_ref(),
        );
        // 套餐白名单裁剪：`None` = 该租户未绑定套餐（不限制）
        let menu_tree = if caller_tid != 0 {
            match self
                .tenant_service
                .package_menu_whitelist(caller_tid)
                .await?
            {
                Some(whitelist) => prune_menu_tree_by_whitelist(menu_tree, &whitelist),
                None => menu_tree,
            }
        } else {
            menu_tree
        };
        // L3 视图层重组（批次 3）：**仅在能力位 `nav.l3` 非 off 时生效**
        // （关闭态即现状：即使库中残留 L3 行，也不得改变导航）。
        // 平台租户（tid=0）无 L3 行，恒为空 ⇒ 行为与改造前一致。
        // 能力集复用上方剪除处的单次查询（`tenant_features`），不再重复查库。
        let menu_tree = if tenant_features
            .as_ref()
            .is_some_and(|f| f.is_on(crate::service::sys_tenant_nav_service::FEATURE_NAV_L3))
        {
            let l3_rows = self.tenant_menu_repo.list_effective(caller_tid).await?;
            apply_l3_overrides(menu_tree, &l3_rows)
        } else {
            menu_tree
        };
        let routers: Vec<RouterVo> = menu_tree
            .iter()
            .map(|m| {
                let router = menu_to_router(m, "");
                use crate::common::constants::menu_type;
                // 顶级 C 菜单包装为 Layout + 单 child（对齐标准后台 RouterVo 结构）。
                // 缺陷背景（用户实测）：顶级 C（如 数据看板/导航设置/我的域名）此前生成
                // `{path:'/x', component:'x/index'}` 单层路由，前端注册为**顶层路由**
                // ⇒ 点击菜单整页替换渲染（脱离侧边栏/Tab 框架），页面内栅格布局
                // 因缺容器上下文而竖排。包装后与其他菜单一致地在 Tab 内容区渲染。
                // 外链（meta.link 存在，is_frame=0）不包装——它由 Link 组件以 <a> 打开。
                let is_top_level_page = m.parent_id == Some(0)
                    && m.menu_type.as_deref() == Some(menu_type::MENU)
                    && router.meta.link.is_none();
                if is_top_level_page && router.component != "Layout" {
                    wrap_top_level_page_router(router)
                } else {
                    router
                }
            })
            .collect();
        Ok(routers)
    }

    /// 用户注册（公开接口，免鉴权）
    ///
    /// 流程：
    /// 1. 参数校验
    /// 2. 验证码校验（GETDEL 原子化，防重放攻击；开关关闭时跳过）
    /// 3. 用户名查重
    /// 4. Argon2 加密密码
    /// 5. 创建用户（默认昵称同用户名，状态正常，不分配角色/部门）
    /// 6. 返回成功
    ///
    /// 安全说明：注册成功后不自动登录，前端引导用户去登录页。
    pub async fn register(
        &self,
        mut dto: RegisterDto,
        ip: &str,
        store: &Arc<dyn SharedStore>,
        tenant_id: Option<i64>,
    ) -> Result<(), ServiceError> {
        // b370：用户名归一化早于 garde（`"  "` 会以 min = 2 通过，见 utils::text_norm）
        crate::utils::text_norm::trim_in_place(&mut dto.username);
        crate::common::i18n::validate(&dto)?;

        // R19-1.3：密码复杂度校验（注册入口拦截弱口令）
        validate_password_complexity(&dto.password).map_err(|e| ServiceError::bad_request(&e))?;

        // 0. 注册开关校验（P0-R12-001）
        //    sys.account.registerUser 默认 false（安全失败：配置缺失时禁止注册）
        //    管理员需显式在 sys_config 中将 registerUser 设为 true 才开放注册
        //    状态码：403 Forbidden（业务策略禁止，非系统错误）
        if !self.is_register_enabled(tenant_id).await {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.auth.register_disabled"
            )));
        }

        // 1. 验证码校验（GETDEL 原子化，防重放攻击）
        //    若 sys.account.captchaEnabled=false，则跳过验证码校验
        //    captcha key 绑定 IP：captcha:{uuid}:{ip}，防止跨 IP 重放
        //    状态码：400 Bad Request（客户端输入问题，非系统错误）
        if self.is_captcha_enabled(tenant_id).await {
            let captcha_key = format!("captcha:{}:{}", dto.uuid, ip);
            // C-1：显式 match 区分存储错误（fail-closed 503）与 key 不存在（captcha_expired）
            //      与 verify_captcha 保持一致，避免静默吞错掩盖基础设施故障。
            //      （原 GETDEL 原子消费语义由 store.consume 承载；R11 超时由 store 内部管理）
            let stored_code: Option<String> = match store.consume(&captcha_key).await {
                Ok(v) => v,
                Err(e) => {
                    tracing::error!("验证码读取失败（fail-closed）: {}", e);
                    return Err(ServiceError::new(
                        503,
                        crate::tr!("error.auth.auth_unavailable"),
                    ));
                }
            };

            let stored = match stored_code {
                Some(c) => c,
                None => {
                    return Err(ServiceError::bad_request(&crate::tr!(
                        "error.auth.captcha_expired"
                    )));
                }
            };

            if !captcha_matches(&stored, &dto.code) {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.auth.captcha_wrong"
                )));
            }
        }

        // 2. 用户名查重
        //    状态码：400 Bad Request（客户端输入冲突，非系统错误）
        let existing = self
            .user_service
            .get_user_by_username(&dto.username)
            .await?;
        if existing.is_some() {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.auth.register_exists"
            )));
        }

        // 3. 创建用户（复用 user_service.add_user，昵称默认同用户名）
        let add_dto = UserAddDto {
            dept_id: None,
            user_name: dto.username.clone(),
            nick_name: dto.username,
            email: None,
            phonenumber: None,
            country_code: None,
            sex: None,
            password: dto.password,
            status: Some("0".to_string()),
            role_ids: None,
            post_ids: None,
            dept_ids: None,
            remark: None,
        };
        //
        // b348：账号归属档位 `[register].tenant_from`（默认 platform = 现状等价）。
        // 此前 operator_tid 硬编码 0：HostTenant 上下文只用于开关/验证码读取，
        // 租户专属域名开放注册时新账号仍落平台租户（不在租户配额与用户列表内）。
        // `host` 档让 handler 解析出的 host 租户成为归属（配额随之生效）；
        // 无 host 上下文（平台域名/IP 直访）归平台租户，两档语义一致。
        let operator_tid = match self.config.register.tenant_from_mode() {
            crate::config::settings::RegisterTenantFrom::Host => tenant_id.unwrap_or(0),
            crate::config::settings::RegisterTenantFrom::Platform => 0,
        };
        // 自助注册：此刻账号尚未创建，操作人 user_id 还不存在 ⇒ 传 None。
        // 这是**语义正确**的 None，不是"忘了传"——`operator_name` 记 "register"
        // 已足以回答「这个账号是谁建的（他本人）」。判据的白名单要求逐条登记。
        self.user_service
            .add_user(add_dto, "register", operator_tid, None)
            .await?;

        Ok(())
    }

    /// OAuth/SSO 登录完成（第三方已校验身份后，直接为该本地账号签发会话）
    ///
    /// 复用密码登录的 `finalize_login`：JWT 签发 + 登录日志（成功）+ 在线用户映射 +
    /// 同 IP+浏览器旧会话清理 + 清除失败计数，保证第三方登录与会话链路行为一致。
    /// `username` 为已通过 OAuth 身份校验的本地账号登录名。
    pub async fn oauth_finalize_login(
        &self,
        username: &str,
        login_ip: &str,
        user_agent: &str,
        store: &Arc<dyn SharedStore>,
        jwt_config: &JwtConfig,
        ip_locator: &IpLocator,
    ) -> Result<LoginVo, ServiceError> {
        // 重新按用户名取活跃用户（沿用 Repository 已过滤 del_flag='0' 的语义）
        let user = self
            .user_service
            .get_active_user_by_username(username)
            .await?
            .ok_or_else(|| {
                ServiceError::unauthorized(&crate::tr!("error.oauth.local_user_not_found"))
            })?;
        // 账号停用统一拒绝（与密码登录 C-1 一致，不暴露细分原因）
        if user.status.as_deref() == Some("1") {
            return Err(ServiceError::unauthorized(&crate::tr!(
                "error.oauth.local_user_not_found"
            )));
        }
        // b655：租户运行时登录闸门——与密码登录/WebAuthn 同口径（停用/到期/已删除 ⇒ 拒绝，
        // 宽限期只读 ⇒ 允许登录），对外统一 local_user_not_found 不暴露租户状态。
        if user.tenant_id != 0 {
            match self
                .tenant_service
                .resolve_login_state(user.tenant_id)
                .await
            {
                Ok(_) => {}
                Err(err) if err.code == 403 => {
                    return Err(ServiceError::unauthorized(&crate::tr!(
                        "error.oauth.local_user_not_found"
                    )));
                }
                Err(err) => return Err(err),
            }
        }

        let browser = parse_browser(user_agent);
        let os = parse_os(user_agent);
        // IP 归属地查询（mmdb 文件不存在或查询失败时返回空字符串）
        let login_location = ip_locator.locate(login_ip);
        let ctx = LoginContext {
            username: &user.user_name,
            login_ip,
            login_location: &login_location,
            browser: &browser,
            os: &os,
        };
        // 复用 finalize_login（JWT 签发 + 登录成功日志 + 在线映射 + 旧会话清理），
        // 正常路径仅一条登录日志，避免重复写入。
        // 风控集成点：与密码登录**同一判据**（本路径已识别用户 ⇒ 日志归属传真实值）。
        self.enforce_login_ua(user_agent, &ctx, user.tenant_id, user.user_id)
            .await?;
        // 风险自适应：OAuth 已完成外部 IdP 强认证，达到阈值只留痕不拦截。
        let risk_note = self
            .enforce_login_risk(
                &ctx,
                &user,
                crate::common::risk_control::LoginRiskPath::Oauth,
                true,
            )
            .await?;
        let geo_note = self.evaluate_login_geo(&ctx, user.tenant_id).await;
        let audit_note = combine_login_notes(geo_note, risk_note);
        self.finalize_login(&user, store, jwt_config, &ctx, audit_note)
            .await
    }

    /// Passkey 登录的第二因素校验（b478）。
    ///
    /// 为什么需要这个包装：`verify_totp_if_enabled` 是私有的、且需要 `LoginContext`
    /// （含 login_ip / browser / os，供失败审计落库）。passkey 链路在 handler 层
    /// 才有这些信息，故在此提供一个只暴露"用户 + 码 + 审计上下文"的入口，
    /// **内部仍走同一个 `verify_totp_if_enabled`**——判定、限流、锁定、日志全同源，
    /// 不另写第二份（两份必然漂移）。
    ///
    /// 语义：用户未启用 TOTP ⇒ 直接 Ok（passkey 单因素足够）；已启用 ⇒ 必须给出有效码，
    /// 缺失/错误按既有 1003/429 契约返回（与密码登录逐字段一致）。
    pub async fn verify_totp_for_webauthn_login(
        &self,
        user: &SysUserModel,
        totp_code: Option<&str>,
        login_ip: &str,
        user_agent: &str,
        store: &Arc<dyn SharedStore>,
    ) -> Result<(), ServiceError> {
        let browser = parse_browser(user_agent);
        let os = parse_os(user_agent);
        // 位置信息在此不是判定依据（只进日志），取空串即可避免再查一次 IP 库；
        // `LoginContext` 的 login_location 仅用于写 `sys_logininfor`。
        let ctx = LoginContext {
            username: &user.user_name,
            login_ip,
            login_location: "",
            browser: &browser,
            os: &os,
        };
        self.verify_totp_if_enabled(store, &ctx, user, totp_code)
            .await?;
        Ok(())
    }

    /// 锁屏解锁（需登录态，校验当前用户密码）
    ///
    /// 流程：
    /// 1. 参数校验
    /// 2. 查询用户
    /// 3. Argon2 校验密码（spawn_blocking 避免阻塞 Tokio runtime，P0-31）
    /// 4. 匹配成功返回 Ok(())，失败返回密码错误
    pub async fn unlock_screen(
        &self,
        user_id: i64,
        dto: UnlockScreenDto,
        store: &Arc<dyn SharedStore>,
        login_ip: &str,
        user_agent: &str,
    ) -> Result<(), ServiceError> {
        crate::common::i18n::validate(&dto)?;

        let vo = self.user_service.get_user_by_id(user_id).await?;
        let user = vo.user;

        // b478：**锁屏解锁必须与登录同受失败计数约束**。
        //
        // 病根：原实现只做一次 Argon2 校验，失败直接 401——没有失败计数、没有独立限流、
        // 不写 `sys_logininfor`。攻击者接触一台未锁屏的终端（或窃得 token）后可以
        // **无限次**猜密码，而这条链连"有人正在爆破"这件事都留不下痕迹
        // （`initialize/rate_limit.rs` 的敏感档只登记了管理员解锁端点
        // `/monitor/logininfor/unlock/{userName}`，不是本端点）。
        //
        // 锁屏的语义本来就是"离开后要重新证明是你"——它是登录的第二形态，
        // 因此必须复用**同一套**计数键与锁定窗口（`login_fail:` 族）：这样
        // ① 两处共享配额（不能靠换端点拿双倍尝试次数）；
        // ② 管理员"解锁用户"一处操作同时解除两边的锁；
        // ③ 锁定文案与登录逐字相同（不泄露"这条链也计数"）。
        //
        // 锁键同样按归一化用户名分片（与登录闸同一派生），防止变体绕过。
        const UNLOCK_GUARD_TTL_SECS: u64 = 30;
        let guard_key = login_fail_key("login_verify", &user.user_name);
        let username = user.user_name.clone();
        let password = dto.password;
        // b625：口令要同时交给 spawn_blocking 校验与成功后的哈希升级（F4），这里留一份副本。
        let password_for_verify = password.clone();
        let stored_password = user.password.as_deref().unwrap_or("").to_string();
        let login_ip = login_ip.to_string();
        let user_agent = user_agent.to_string();
        let verify_result = crate::common::write_guard::with_write_guard(
            store,
            &guard_key,
            UNLOCK_GUARD_TTL_SECS,
            || {
                ServiceError::new(429, crate::tr!("error.auth.login_busy"))
                    .with_retry_after(UNLOCK_GUARD_TTL_SECS)
            },
            async {
                // 闸内先读计数：已锁则不再做 Argon2（否则锁定形同虚设——每次请求仍付一次校验）
                let fail_key = login_fail_key(LOGIN_FAIL_PREFIX, &username);
                let (fail_count, _malformed) = fail_count_from_store(
                    store.get(&fail_key).await.map_err(|e| {
                        tracing::error!("锁屏解锁失败计数查询失败（fail-closed）: {}", e);
                        ServiceError::new(503, crate::tr!("error.auth.auth_unavailable"))
                    })?,
                    MAX_LOGIN_FAIL_COUNT,
                );
                if fail_count >= MAX_LOGIN_FAIL_COUNT {
                    return Err(
                        ServiceError::new(429, crate::tr!("error.auth.password_locked"))
                            .with_retry_after(
                                crate::shared_store::lockout_retry_after_secs(
                                    store.as_ref(),
                                    &fail_key,
                                    LOGIN_FAIL_TTL as u64,
                                )
                                .await,
                            ),
                    );
                }
                // Argon2 verify 是 CPU 密集型同步操作，用 spawn_blocking 包裹（P0-31）
                let verify_result = tokio::task::spawn_blocking(move || {
                    verify_password_with_upgrade_hint(&password_for_verify, &stored_password)
                })
                .await
                .map_err(|e| {
                    tracing::error!("密码验证 spawn_blocking 失败: {}", e);
                    ServiceError::internal(&crate::tr!("error.auth.password_verify_failed"))
                })?;
                if !verify_result.is_valid {
                    // 与登录失败同一记账路径：计数 + 登录日志（`sys_logininfor` 的
                    // `msg` 点名锁屏场景，管理员在登录日志里就能看到这类尝试）
                    let _: i64 = store
                        .incr_with_ttl(&fail_key, u64::try_from(LOGIN_FAIL_TTL).unwrap_or(0))
                        .await
                        .map_err(|e| {
                            tracing::error!("锁屏解锁失败计数更新失败（fail-closed）: {}", e);
                            ServiceError::new(503, crate::tr!("error.auth.auth_unavailable"))
                        })?;
                    let browser = parse_browser(&user_agent);
                    let os = parse_os(&user_agent);
                    let ctx = LoginContext {
                        username: &username,
                        login_ip: &login_ip,
                        login_location: "",
                        browser: &browser,
                        os: &os,
                    };
                    self.write_login_log_best_effort(
                        &ctx,
                        "1",
                        &crate::tr!("log.auth.unlock_failed"),
                        user.tenant_id,
                        user_id,
                    )
                    .await;
                    // b625（F1）：错误口令必须是 400，不是 401。
                    //
                    // 本端点由 Operator 提取器守住（令牌无效/过期/撤销在中间件层就 401 了），
                    // 进入服务层后 401 只剩"会话失效"一种语义。此前这里返回 401 与三处契约同时冲突：
                    // ① 本 handler 的 OpenAPI 声明写的是 `400 密码错误 / 401 未授权`；
                    // ② 前端 request.ts 的 /lock 分支按"401 恒=会话失效"处理（b322），
                    //    错误口令于是弹出"登录已过期，请重新登录"——与事实相反，误导用户点退出；
                    // ③ 同族的 TOTP 关闭二次验密（totp_handler::disable）也是 400。
                    // 错误口令是输入凭据错误，不是会话失效；改回 400 后走前端 400 分支直接提示
                    // "用户名或密码错误"（error.auth.login_failed），锁定/限流仍是 429。
                    return Err(ServiceError::bad_request(&crate::tr!(
                        "error.auth.login_failed"
                    )));
                }
                // b624：成功解锁与登录成功同口径清零。b623 只做了"锁定闸"，未做"成功后
                // 复位"——错 4 次再输对，计数仍停在 4，下一次手误就直接锁 5 分钟；同一枚
                // `login_fail:` 键在登录链成功时会 DEL，解锁链不清零就是第二种复位策略。
                if let Err(e) = store.del(&[fail_key]).await {
                    tracing::warn!("锁屏解锁成功后失败计数清除失败（不阻断解锁）: {}", e);
                }
                Ok(verify_result)
            },
        )
        .await?;
        // b625（F4）：与登录链同口径升级遗留哈希（MD5 → Argon2）。
        // 登录在 verify 通过后调用 `upgrade_password_if_needed`，解锁此前把 `needs_upgrade`
        // 直接丢掉：旧令牌（或迁移期写入的 MD5 哈希）持有者在锁屏页解锁成功后仍停在旧算法上，
        // 只有再登一次才会升级。升级只是存储强度收敛（不改口令、不刷新 pwd_update_time），
        // 失败不阻断解锁（方法内部把 DB/加密失败降级为 WARN；这里再兜一层 join 失败）。
        if let Err(e) = self
            .upgrade_password_if_needed(&user, &password, verify_result)
            .await
        {
            tracing::warn!(
                user_id,
                error = %e,
                "锁屏解锁成功后密码哈希升级失败（不阻断解锁）"
            );
        }
        Ok(())
    }

    // ==================== 内部辅助方法 ====================

    /// 记录登录失败次数（原 INCR + EXPIRE Lua 原子语义由 store.incr_with_ttl 承载，防止计数永不过期）
    async fn record_login_failure(
        &self,
        username: &str,
        store: &Arc<dyn SharedStore>,
    ) -> Result<(), ServiceError> {
        let fail_key = login_fail_key(LOGIN_FAIL_PREFIX, username);
        // R11：命令级超时由 store 内部统一管理（fail-closed 503）
        let _: i64 = store
            .incr_with_ttl(&fail_key, u64::try_from(LOGIN_FAIL_TTL).unwrap_or(0))
            .await
            .map_err(|e| {
                tracing::error!("登录失败计数更新失败（fail-closed）: {}", e);
                ServiceError::new(503, crate::tr!("error.auth.auth_unavailable"))
            })?;
        Ok(())
    }

    /// 写入登录日志
    ///
    /// 参数：
    /// - status: "0" 成功 / "1" 失败
    /// - msg: 日志消息
    /// - tenant_id: 被登录用户的租户；用户不可识别时记为平台租户 0（平台级审计）
    /// - user_id: 被登录用户主键（台账 F-8）；查库前拦截（限流/验证码/用户不存在）记 0
    /// - browser / os: 从 User-Agent 解析
    /// - login_location: IP 归属地（由 IpLocator 查询得到）
    async fn write_login_log(
        &self,
        ctx: &LoginContext<'_>,
        status: &str,
        msg: &str,
        tenant_id: i64,
        user_id: i64,
    ) -> Result<i64, ServiceError> {
        let now = crate::common::datetime::now_naive();
        let mut am = sys_logininfor::ActiveModel {
            ..Default::default()
        };
        am.tenant_id = Set(tenant_id);
        am.user_id = Set(user_id);
        am.user_name = Set(Some(ctx.username.to_string()));
        am.ipaddr = Set(Some(ctx.login_ip.to_string()));
        am.login_location = Set(if ctx.login_location.is_empty() {
            None
        } else {
            Some(ctx.login_location.to_string())
        });
        am.browser = Set(Some(ctx.browser.to_string()));
        am.os = Set(Some(ctx.os.to_string()));
        am.status = Set(Some(status.to_string()));
        am.msg = Set(Some(msg.to_string()));
        am.login_time = Set(Some(now));
        let model = self.logininfor_repo.insert(am).await?;
        Ok(model.info_id)
    }

    /// best-effort 版本的 write_login_log：失败仅记录警告日志，不传播错误
    ///
    /// 用于认证失败路径：日志写入失败不应掩盖原始的认证错误（如 401），
    /// 用户应看到 401 而非 500。同时避免同步 DB 写入阻塞响应（H-2）。
    async fn write_login_log_best_effort(
        &self,
        ctx: &LoginContext<'_>,
        status: &str,
        msg: &str,
        tenant_id: i64,
        user_id: i64,
    ) {
        if let Err(e) = self
            .write_login_log(ctx, status, msg, tenant_id, user_id)
            .await
        {
            tracing::warn!(
                username = ctx.username,
                status,
                error = %e,
                "登录日志写入失败（best-effort，不影响认证结果）"
            );
        }
    }
}

// ==================== 辅助函数 ====================

/// 判断登录上下文字段相对历史成功登录是否发生变化。
///
/// 任一侧为空/空白（历史数据缺失、UA 未解析出值）一律返回 `false`，避免把"没有基线"
/// 误报成"发生变化"；比较忽略 ASCII 大小写（IP 十六进制、浏览器/OS 名称稳定）。
fn login_field_changed(previous: Option<&str>, current: &str) -> bool {
    let Some(prev) = previous.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let cur = current.trim();
    if cur.is_empty() {
        return false;
    }
    !prev.eq_ignore_ascii_case(cur)
}

/// 合并异地告警与风险评分两类登录审计说明（均为 `None` ⇒ `None`，保持原成功文案）。
fn combine_login_notes(geo_note: Option<String>, risk_note: Option<String>) -> Option<String> {
    match (geo_note, risk_note) {
        (Some(a), Some(b)) => Some(format!("{a} | {b}")),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

/// 从 User-Agent 简单提取浏览器名称
///
/// 注意：Edge 判断必须在 Chrome 之前（Edge UA 含 "Chrome" 字符串）。
/// 现代 Edge（Chromium 内核）UA 使用 "Edg/"，旧版 Edge 使用 "Edge/"，
/// 统一用 "Edg" 子串匹配覆盖两者。
///
/// L-5 已知限制（低优先级，保留现状）：
/// - 仅做子串匹配，无法识别版本号、引擎分支、移动端浏览器（如 Chrome Mobile / Samsung Internet / Opera）
/// - UA 伪装场景下结果不准确（curl/Postman 自定义 UA 会被归类为 Unknown 或误判）
/// - 仅用于登录日志展示，不影响鉴权安全；如需精确解析请引入 `ua-parser` 等专门 crate
pub(crate) fn parse_browser(ua: &str) -> String {
    if ua.contains("Edg") {
        "Edge".to_string()
    } else if ua.contains("Chrome") {
        "Chrome".to_string()
    } else if ua.contains("Firefox") {
        "Firefox".to_string()
    } else if ua.contains("Safari") {
        "Safari".to_string()
    } else {
        "Unknown".to_string()
    }
}

/// 从 User-Agent 简单提取操作系统名称
///
/// 注意：iPhone/iPad UA 含 "Mac OS" 字符串，iOS 判断必须在 macOS 之前。
///
/// L-5 已知限制（低优先级，保留现状）：
/// - 无法区分 Windows 10 / 11、macOS 各版本、Android 各版本
/// - 无法识别 HarmonyOS、ChromeOS、各类 Linux 发行版
/// - 仅用于登录日志展示，不影响鉴权安全
pub(crate) fn parse_os(ua: &str) -> String {
    if ua.contains("Windows") {
        "Windows".to_string()
    } else if ua.contains("iPhone") || ua.contains("iPad") {
        "iOS".to_string()
    } else if ua.contains("Android") {
        "Android".to_string()
    } else if ua.contains("Mac OS") {
        "macOS".to_string()
    } else if ua.contains("Linux") {
        "Linux".to_string()
    } else {
        "Unknown".to_string()
    }
}

/// 按租户套餐白名单裁剪菜单树（§27.6 生效点②：`套餐 ∩ 角色授权`）
///
/// 保留规则：
/// - 节点自身在白名单内 → 保留（其子节点仍逐个按本规则处理）；
/// - 节点自身不在白名单，但**任一后代**在白名单内 → 保留该父目录骨架，否则其后代
///   菜单在前端路由树中无处挂载（Vue Router 需要父级 Layout/ParentView）；
/// - 自身与全部后代都不在白名单 → 整棵子树裁掉。
///
/// 白名单已由套餐实体解析（空/NULL 表示不限制 → 调用方不会进入本函数）。
///
/// 批次 3：改为 `pub(crate)`，供 `service::sys_tenant_nav_service` 的「可选菜单池」复用
/// （两处必须同一口径，否则页面可选菜单与登录后的实际导航会不一致）。
pub(crate) fn prune_menu_tree_by_whitelist(
    menus: Vec<SysMenuModel>,
    whitelist: &std::collections::HashSet<i64>,
) -> Vec<SysMenuModel> {
    menus
        .into_iter()
        .filter_map(|mut menu| {
            let children = menu
                .children
                .take()
                .map(|children| prune_menu_tree_by_whitelist(children, whitelist))
                .unwrap_or_default();
            if whitelist.contains(&menu.menu_id) || !children.is_empty() {
                menu.children = if children.is_empty() {
                    None
                } else {
                    Some(children)
                };
                Some(menu)
            } else {
                None
            }
        })
        .collect()
}

/// 租户管理开关关闭（`[tenant].management` = false，**单机模式**）时剪除全部租户语义
/// 菜单（纯函数，便于单测；与 API 侧 `is_tenant_management_path` 403 硬拒对称，
/// 消除"菜单可见但请求 403"的体验瑕疵）。
///
/// ## 判定口径（§5.21 单机模式全收敛语义）
///
/// 单机部署不存在租户概念 ⇒ `system:tenant` 前缀的菜单**全部**剪除——涵盖：
/// - `system:tenant:*`（3700 租户管理页 + 3701-3704 管理按钮）；
/// - `system:tenant:domain:*`（3900 我的域名页 + 3800-3804 域名按钮）；
/// - `system:tenantMenu:*`（3627 导航设置页）。
///
/// 三者都绑定 tenant_id，单机模式下均无意义。此前的"自助面由能力位独立管控"
/// 定案只适用于多租户模式（本函数仅在 management = false 分支被调用，
/// 多租户模式下自助面仍由 `tenant.domain_self_service` / `nav.l3` 独立管控）。
///
/// ## perms 发放不受影响
///
/// `get_permissions_by_user_id` 独立按 `sys_role_menu ∩ sys_menu` 查询按钮 perms，
/// 与路由树无关——本函数只影响**导航可见性**。
///
/// 空目录清理：目录子节点全部被剪后目录一并移除（对齐
/// `prune_menu_tree_by_whitelist` 的骨架保留语义，方向相反：不命中即剪）。
pub(crate) fn prune_tenant_management_menus(menus: Vec<SysMenuModel>) -> Vec<SysMenuModel> {
    menus
        .into_iter()
        .filter_map(|mut menu| {
            if is_tenant_management_menu(&menu) {
                return None;
            }
            // 区分"原本有子节点（目录）"与"叶子"：目录子节点全部被剪 → 目录一并
            // 移除（避免前端渲染空目录）；叶子（children=None）必须保留。
            let had_children = menu.children.is_some();
            let children = menu
                .children
                .take()
                .map(prune_tenant_management_menus)
                .unwrap_or_default();
            if had_children && children.is_empty() {
                return None;
            }
            menu.children = if children.is_empty() {
                None
            } else {
                Some(children)
            };
            Some(menu)
        })
        .collect()
}

/// 是否租户语义菜单节点（纯函数；判定依据见
/// [`prune_tenant_management_menus`] 文档——§5.21 单机模式全收敛：
/// `system:tenant` 前缀全剪，涵盖管理页/域名自助/L3 导航）。
fn is_tenant_management_menu(menu: &SysMenuModel) -> bool {
    menu.perms
        .as_deref()
        .is_some_and(|perms| perms.starts_with("system:tenant"))
}

/// 能力位门控菜单剪除（纯函数，便于单测；**假入口消除的展示层兜底**）。///
/// ## 剪除范围
///
/// 1. **AI 入口**（perms = `crate::ai::AI_CHAT_PERM`）：保留当且仅当
///    `ai_enabled && ai_copilot_on`——与 `ai::handler` 的三层守卫**同口径**
///    （进程级 `[ai].enabled` + 租户能力位 `ai.copilot`；平台操作者不受租户位限制）。
/// 2. **平台专属下放项**（`nav.l3` / `tenant.domain_self_service` / `backup.*` 等，
///    即 `PLATFORM_ONLY_PERM_PREFIXES` 中由能力位解锁的部分）：租户用户按
///    **有效能力集**（平台天花板 ∩ 套餐）经 `is_grantable_perm_with_features` 判定，
///    不可授予 ⇒ 剪除。与角色授权门禁同源 ⇒ 判定口径只有一处。
///
/// 平台操作者（`tenant_features = None`）不受能力位限制（平台层是天花板而非禁区），
/// 仅 AI 进程级开关对其生效。
///
/// ## 与数据层收敛的分工（方案 §5.17）
///
/// 授权回收（删 `sys_role_menu` 行）只在套餐变更时触发；平台层 `[features]`
/// on→off 重启后存量授权仍残留——本函数在 getRouters 出口剪除展示，**不删数据**
/// （开关重开即恢复，可回滚）；数据层启动期收敛为登记待拍板项（涉及删除，见 §5.17）。
///
/// 空 perms（目录/无权限标识菜单）恒保留；空目录清理语义同
/// [`prune_tenant_management_menus`]（目录子节点全被剪 ⇒ 目录一并移除，叶子保留）。
pub(crate) fn prune_capability_gated_menus(
    menus: Vec<SysMenuModel>,
    ai_enabled: bool,
    ai_copilot_on: bool,
    tenant_features: Option<&crate::common::features::FeatureSet>,
) -> Vec<SysMenuModel> {
    menus
        .into_iter()
        .filter_map(|mut menu| {
            if is_capability_gated_menu(&menu, ai_enabled, ai_copilot_on, tenant_features) {
                return None;
            }
            let had_children = menu.children.is_some();
            let children = menu
                .children
                .take()
                .map(|c| {
                    prune_capability_gated_menus(c, ai_enabled, ai_copilot_on, tenant_features)
                })
                .unwrap_or_default();
            if had_children && children.is_empty() {
                // 只剪**空目录**：C 菜单的 perms 在自己身上，按钮全被能力位剪掉
                // 仍应保留页面入口（否则"只能看不能改"的角色会连页面一起丢）。
                if menu.menu_type.as_deref() == Some(crate::common::constants::menu_type::DIR) {
                    return None;
                }
            }
            menu.children = if children.is_empty() {
                None
            } else {
                Some(children)
            };
            Some(menu)
        })
        .collect()
}

/// 单节点能力位门控判定（纯函数；依据见 [`prune_capability_gated_menus`]）。
fn is_capability_gated_menu(
    menu: &SysMenuModel,
    ai_enabled: bool,
    ai_copilot_on: bool,
    tenant_features: Option<&crate::common::features::FeatureSet>,
) -> bool {
    let Some(perms) = menu.perms.as_deref().filter(|p| !p.is_empty()) else {
        return false;
    };
    // AI 入口：进程级开关 + 租户能力位（与 ai::handler 守卫同口径）
    if perms == crate::ai::AI_CHAT_PERM {
        return !(ai_enabled && ai_copilot_on);
    }
    // 平台专属下放项：租户用户按有效能力集判定（与授权门禁同源）
    match tenant_features {
        None => false,
        Some(f) => {
            // 设计器面（b89 项 6）：`off` 整面剪除、`view` 只剪写按钮——判据与端点守卫
            // 共用 governance 那一把尺，所以"看得见"与"打得通"不会分家。
            if crate::common::features::designer_menu_hidden(perms, f) {
                return true;
            }
            !crate::common::features::is_grantable_perm_with_features(perms, f)
        }
    }
}

/// L3 导航层级深度上限（防畸形配置把前端路由树打成超深链）
pub(crate) const L3_MAX_DEPTH: usize = 64;

/// **L3 租户自建导航的视图层重组**（批次 3；纯函数，便于单测）。
///
/// ## 输入契约
///
/// `tree` 必须是**已被套餐白名单钳制**的菜单树（`套餐 ∩ 角色授权`），`l3_rows` 必须是
/// 调用方按 `del_flag='0' AND status='0'` 过滤后的**生效**行。
///
/// ## 语义（L3 只表达"导航结构"）
///
/// - 只对**树中已存在**的节点生效：`ref_menu_id` 不在树上 ⇒ 忽略该行（不新建节点）；
/// - `parent_id == 0` ⇒ 提升为顶层；`parent_id == <其它 L3 id>` ⇒ 挂到该行引用节点之下；
/// - `order_num` ⇒ 覆盖排序；`visible == '1'` ⇒ 置 `status='1'`（落到既有
///   `menu_to_router` 的 `hidden: status == "1"` 口径，前端无需改动）；
/// - **绝不**修改 `menu_type` / `component` / `perms` / `path` ⇒ 不存在"借 L3 扩权"面。
///
/// ## 回退（保守：宁可不动，也不产出畸形导航）
///
/// - 父级 L3 行不存在、其引用节点不在树上、或引用节点被停用 ⇒ **该行整体忽略**
///   （不移动、不改序、不改显隐），节点留在平台默认位置；
/// - 自父 / 环 / 深度 > [`L3_MAX_DEPTH`] ⇒ 该行回退到平台默认父级；
/// - 顶层（`parent_id == 0`）恒可解，不受上述回退影响。
pub(crate) fn apply_l3_overrides(
    tree: Vec<SysMenuModel>,
    l3_rows: &[SysTenantMenuModel],
) -> Vec<SysMenuModel> {
    if l3_rows.is_empty() {
        return tree;
    }

    // 1) 展平（丢弃 children，记录原始父级），保持 DFS 顺序以保证输出确定性
    let mut nodes: Vec<SysMenuModel> = Vec::new();
    let mut original_parent: HashMap<i64, i64> = HashMap::new();
    flatten_menu_tree(tree, 0, &mut nodes, &mut original_parent);
    let present: HashSet<i64> = nodes.iter().map(|n| n.menu_id).collect();

    // 2) L3 行索引（生效行；同一 ref 的重复挂载由服务层写入时拒绝）
    let by_l3: HashMap<i64, &SysTenantMenuModel> = l3_rows.iter().map(|r| (r.l3_id, r)).collect();
    let by_ref: HashMap<i64, &SysTenantMenuModel> =
        l3_rows.iter().map(|r| (r.ref_menu_id, r)).collect();

    // 3) 期望父级：不可解 / 自父 ⇒ 该行整体不参与（回退平台默认）
    let mut desired: HashMap<i64, i64> = HashMap::new();
    for row in l3_rows {
        if !present.contains(&row.ref_menu_id) {
            continue;
        }
        let Some(target) = resolve_l3_parent(row, &by_l3, &present) else {
            continue;
        };
        if target == row.ref_menu_id {
            continue;
        }
        desired.insert(row.ref_menu_id, target);
    }

    // 4) 环 / 深度钳制（违规行回退平台默认父级）
    let mut final_parent: HashMap<i64, i64> = HashMap::new();
    for &ref_id in desired.keys() {
        if l3_parent_chain_ok(ref_id, &desired, &original_parent) {
            final_parent.insert(ref_id, desired[&ref_id]);
        }
    }
    let active: HashSet<i64> = final_parent.keys().copied().collect();

    // 5) 应用排序 / 显隐（仅"整行生效"的节点；回退行保持平台默认）
    for node in nodes.iter_mut() {
        let Some(row) = by_ref.get(&node.menu_id) else {
            continue;
        };
        if !active.contains(&node.menu_id) {
            continue;
        }
        if let Some(order_num) = row.order_num {
            node.order_num = Some(order_num);
        }
        if row.visible.as_deref() == Some("1") {
            node.status = Some("1".to_string());
        }
    }

    // 6) 按最终父级分桶（父级恒为 0 或树内节点）并按 (order_num, menu_id) 排序后重建
    let mut children_of: HashMap<i64, Vec<i64>> = HashMap::new();
    for node in &nodes {
        let parent = final_parent
            .get(&node.menu_id)
            .copied()
            .or_else(|| original_parent.get(&node.menu_id).copied())
            .unwrap_or(0);
        children_of.entry(parent).or_default().push(node.menu_id);
    }
    let mut by_id: HashMap<i64, SysMenuModel> = nodes.into_iter().map(|n| (n.menu_id, n)).collect();
    for ids in children_of.values_mut() {
        ids.sort_by_key(|id| {
            by_id
                .get(id)
                .map(|n| (n.order_num.unwrap_or(0), n.menu_id))
                .unwrap_or((0, *id))
        });
    }
    rebuild_menu_tree(0, &children_of, &mut by_id)
}

/// 展平菜单树：DFS 顺序收集节点（清空 `children`）并记录原始父级。
fn flatten_menu_tree(
    menus: Vec<SysMenuModel>,
    parent: i64,
    out: &mut Vec<SysMenuModel>,
    original_parent: &mut HashMap<i64, i64>,
) {
    for mut menu in menus {
        let id = menu.menu_id;
        let kids = menu.children.take().unwrap_or_default();
        original_parent.insert(id, parent);
        out.push(menu);
        flatten_menu_tree(kids, id, out, original_parent);
    }
}

/// 解析 L3 行期望挂载的父级 `menu_id`；不可解返回 `None`（该行整体忽略）。
fn resolve_l3_parent(
    row: &SysTenantMenuModel,
    by_l3: &HashMap<i64, &SysTenantMenuModel>,
    present: &HashSet<i64>,
) -> Option<i64> {
    if row.parent_id == 0 {
        return Some(0);
    }
    let parent_ref = by_l3.get(&row.parent_id)?.ref_menu_id;
    present.contains(&parent_ref).then_some(parent_ref)
}

/// 沿"期望父级 ∪ 原始父级"向上走，检查是否成环或超过深度上限。
fn l3_parent_chain_ok(
    menu_id: i64,
    desired: &HashMap<i64, i64>,
    original_parent: &HashMap<i64, i64>,
) -> bool {
    let mut seen: HashSet<i64> = HashSet::new();
    seen.insert(menu_id);
    let mut cur = menu_id;
    for _ in 0..L3_MAX_DEPTH {
        let next = desired
            .get(&cur)
            .copied()
            .or_else(|| original_parent.get(&cur).copied())
            .unwrap_or(0);
        if next == 0 {
            return true;
        }
        if !seen.insert(next) {
            return false;
        }
        cur = next;
    }
    false
}

/// 按 `children_of` 自顶向下重建树（已按 order_num 排好序）。
fn rebuild_menu_tree(
    parent: i64,
    children_of: &HashMap<i64, Vec<i64>>,
    by_id: &mut HashMap<i64, SysMenuModel>,
) -> Vec<SysMenuModel> {
    let Some(ids) = children_of.get(&parent) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        let Some(mut node) = by_id.remove(id) else {
            continue;
        };
        let kids = rebuild_menu_tree(*id, children_of, by_id);
        node.children = if kids.is_empty() { None } else { Some(kids) };
        out.push(node);
    }
    out
}

/// 将 SysMenuModel 转换为 RouterVo（递归转换子节点）
///
/// 转换规则（按现有接口契约）：
/// - name: 优先 route_name，其次 path；子路由添加父路径前缀确保全局唯一
/// - path: 顶级目录（parent_id==0 且 type=="M"）加 `/` 前缀；其他原样
/// - hidden: status == "1"（禁用状态隐藏）
/// - redirect: is_frame==1 && type=="M" → "noRedirect"；否则 None
/// - component: None/空 → 顶级 "Layout" / 子级目录 "ParentView"；否则原样
/// - alwaysShow: visible=="0" && type!="C" && is_frame==1 → Some(true)
/// - meta.title: menu_name
/// - meta.icon: icon（默认空字符串）
/// - meta.noCache: is_cache == 1
/// - meta.link: is_frame == 0（外链）→ Some(path)
/// - children: 递归转换，过滤 F 类型，空则 None
///
/// name 唯一性：Vue Router 要求路由 name 全局唯一，后注册的同名路由会覆盖先注册的。
/// 之前 `/dashboard`(name=dashboard) 和 `/system/dashboard`(name=dashboard) 冲突，
/// 导致 `/dashboard` 路由被覆盖，其子路由全部 404。
/// 修复：子路由 name 添加父路径前缀，如 `system-dashboard`、`dashboard-workbench`。
fn menu_to_router(menu: &SysMenuModel, parent_path: &str) -> RouterVo {
    use crate::common::constants::menu_type;

    // R6-RUST-10：局部变量改名 `menu_kind`，避免与 `menu_type` 常量模块同名遮蔽
    let menu_kind = menu.menu_type.as_deref().unwrap_or(menu_type::MENU);
    let is_frame = menu.is_frame.as_deref().unwrap_or("1");
    let is_cache = menu.is_cache.as_deref().unwrap_or("0");
    let visible = menu.visible.as_deref().unwrap_or("0");
    let status = menu.status.as_deref().unwrap_or("0");
    let parent_id = menu.parent_id.unwrap_or(0);

    // path 转换：顶级菜单（parent_id==0）一律加 / 前缀
    // 原因：Vue Router 要求顶层路由 path 必须以 "/" 开头，否则抛出
    // "Route paths should start with a '/': "xxx" should be "/xxx""
    // 修复前仅 type=="M" 加前缀，导致顶级 type=="C" 菜单（如数据看板 dashboard）缺斜杠
    // 例外：外链（is_frame=="0"）的 path 是完整 URL，不加前缀
    let path = if parent_id == 0 && is_frame != "0" {
        let raw = menu.path.as_deref().unwrap_or("");
        if raw.starts_with('/') || raw.starts_with("http") {
            raw.to_string()
        } else {
            format!("/{}", raw)
        }
    } else {
        menu.path.clone().unwrap_or_default()
    };

    // component 转换
    let component = match menu.component.as_deref() {
        None | Some("") => {
            if parent_id == 0 && menu_kind == menu_type::DIR {
                "Layout".to_string()
            } else if parent_id != 0 && menu_kind == menu_type::DIR {
                "ParentView".to_string()
            } else {
                String::new()
            }
        }
        Some(c) => c.to_string(),
    };

    // redirect 转换
    let redirect = if is_frame == "1" && menu_kind == menu_type::DIR {
        Some("noRedirect".to_string())
    } else {
        None
    };

    // alwaysShow 转换
    let always_show = if visible == "0" && menu_kind != menu_type::MENU && is_frame == "1" {
        Some(true)
    } else {
        None
    };

    // meta 转换
    let meta = MetaVo {
        title: menu.menu_name.clone(),
        icon: menu.icon.clone().unwrap_or_default(),
        no_cache: is_cache == "1",
        link: if is_frame == "0" {
            menu.path.clone()
        } else {
            None
        },
        i18n_key: menu.i18n_key.clone(),
    };

    // name 生成：优先 route_name，其次 path
    // 子路由添加父路径前缀确保全局唯一（避免 Vue Router name 冲突覆盖）
    let base_name = menu
        .route_name
        .clone()
        .filter(|s| !s.is_empty())
        .or_else(|| menu.path.clone())
        .unwrap_or_default();
    let name = if parent_path.is_empty() {
        base_name.clone()
    } else {
        format!("{}-{}", parent_path, base_name)
    };

    // 用 name 作为子路由的 parent_path 传参
    // 这样嵌套层级越深，name 前缀越长，确保唯一
    let child_parent_path = name.clone();
    // children 递归转换（过滤 F 类型，防御性二次过滤）
    let children = if let Some(ref kids) = menu.children {
        let router_kids: Vec<RouterVo> = kids
            .iter()
            .filter(|k| k.menu_type.as_deref() != Some(menu_type::BUTTON))
            .map(|k| menu_to_router(k, &child_parent_path))
            .collect();
        if router_kids.is_empty() {
            None
        } else {
            Some(router_kids)
        }
    } else {
        None
    };

    RouterVo {
        name,
        path,
        hidden: status == "1",
        redirect,
        component,
        always_show,
        meta,
        query: menu.query.clone(),
        children,
    }
}

/// 顶级 C 菜单的 Layout 包装（纯函数，便于单测；调用点 `get_routers` 组装层）
///
/// 输入：`menu_to_router` 对顶级 C 菜单产出的单层路由
/// `{path:'/x', component:'x/index', name:'x', meta}`；
/// 输出：标准后台结构
/// `{path:'/x', component:'Layout', redirect:'/x/index', name:'x', meta,
///   children:[{path:'index', component:'x/index', name:'x-index', meta, query}]}`。
///
/// child path 用 `index`（框架惯例）；redirect 指向 child 使裸 `/x` 也可达；
/// child name 追加 `-index` 后缀保证全局唯一（见 menu_to_router 的 name 冲突注释）。
fn wrap_top_level_page_router(router: RouterVo) -> RouterVo {
    let child = RouterVo {
        name: format!("{}-index", router.name),
        path: "index".to_string(),
        hidden: false,
        redirect: None,
        component: router.component.clone(),
        always_show: None,
        meta: router.meta.clone(),
        query: router.query.clone(),
        children: None,
    };
    RouterVo {
        name: router.name,
        path: router.path.clone(),
        hidden: router.hidden,
        redirect: Some(format!("{}/index", router.path)),
        component: "Layout".to_string(),
        always_show: None,
        meta: router.meta,
        query: None,
        children: Some(vec![child]),
    }
}

// ==================== 单元测试 ====================

/// 反枚举用的 dummy Argon2 摘要（进程内只生成一次）。
///
/// **用途**：用户名不存在时也要消耗与真实校验相当的 CPU，否则响应时间可区分
/// 用户是否存在（见 `verify_user_credentials` 的 None 分支）。
///
/// **为什么惰性生成而不是硬编码 PHC 串**：argon2 的 m/t/p 参数由
/// `utils::password::argon2_inst()` 决定；硬编码的串会把参数钉死在源码里，
/// 参数一变（或换成更强档）两侧耗时就不再同步，而这件事在判据里看不见。
/// 惰性生成保证 dummy 与真实摘要**同参数**——这正是不变式的关键。
///
/// 生成失败（理论上不会：内存充足时 `hash_password` 不会失败）退化成空串，
/// 此时 verify 立即返回 invalid（比真实校验便宜），但**不会** panic——
/// 反枚举是加固项，不该让登录整体不可用。
fn dummy_argon2_phc() -> String {
    use std::sync::OnceLock;
    static CACHE: OnceLock<String> = OnceLock::new();
    CACHE
        .get_or_init(|| {
            encrypt_password("timing-equalizer-dummy-password").unwrap_or_else(|e| {
                tracing::warn!(error = %e, "反枚举 dummy 摘要生成失败（时序均衡退化）");
                String::new()
            })
        })
        .clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entity::sys_menu::Model as SysMenuModel;

    /// b624 形状锁：锁屏解锁成功后必须清零 `login_fail:` 计数。
    ///
    /// b623 只补了"锁定闸"，没补"成功后复位"：错 4 次再输对，计数仍停在 4，
    /// 下一次手误就直接锁 5 分钟。登录链成功会 DEL 同一枚键，解锁链也必须同口径。
    #[test]
    fn unlock_success_clears_login_fail_counter() {
        let src = include_str!("auth_service.rs");
        let prod = crate::common::prod_scan::cut_at_test_attr(src);
        let start = prod
            .find("pub async fn unlock_screen")
            .expect("采集面异常：生产视图里找不到 unlock_screen");
        let rest = &prod[start..];
        let end = rest
            .find("// ==================== 内部辅助方法")
            .expect("采集面异常：找不到 unlock_screen 的结束边界");
        let body = &rest[..end];
        assert!(
            body.contains("store.del(&[fail_key])"),
            "解锁成功后必须清零同一枚 login_fail 计数（否则成功不重置，余额留给下一次手误）"
        );
    }

    /// b625 形状锁：解锁链两处与登录/OpenAPI 的对齐。
    ///
    /// F1：错误口令必须是 400（`error.auth.login_failed`），不得再是 401——
    /// 本端点由 Operator 守住，服务层 401 只剩"会话失效"语义；前端 request.ts 的
    /// /lock 分支据此把 401 统一当会话过期，错误口令会被提示成"登录已过期"。
    /// 且 handler 的 OpenAPI 声明写的就是 `400 密码错误`。
    ///
    /// F4：验证通过后必须与登录链同口径调用 `upgrade_password_if_needed`，
    /// 否则遗留 MD5 哈希在解锁成功后仍不会升级（`needs_upgrade` 被丢弃）。
    #[test]
    fn unlock_wrong_password_is_400_and_success_upgrades_legacy_hash() {
        let src = include_str!("auth_service.rs");
        let prod = crate::common::prod_scan::cut_at_test_attr(src);
        let start = prod
            .find("pub async fn unlock_screen")
            .expect("采集面异常：生产视图里找不到 unlock_screen");
        let rest = &prod[start..];
        let end = rest
            .find("// ==================== 内部辅助方法")
            .expect("采集面异常：找不到 unlock_screen 的结束边界");
        // 压平空白：断言不绑定 rustfmt 的换行/缩进
        let squashed = rest[..end].split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(
            squashed
                .contains("ServiceError::bad_request(&crate::tr!( \"error.auth.login_failed\" ))"),
            "错误口令必须返回 400（error.auth.login_failed）：{squashed}"
        );
        assert!(
            !squashed.contains("ServiceError::unauthorized("),
            "unlock_screen 不得再产出 401——服务层 401 只代表会话失效，错误口令会误导 /lock 分支"
        );
        assert!(
            squashed.contains("let password_for_verify = password.clone();"),
            "校验用的口令副本必须保留一份给成功后的哈希升级"
        );
        assert!(
            squashed.contains("upgrade_password_if_needed(&user, &password, verify_result)"),
            "解锁成功后必须调用 upgrade_password_if_needed（与登录链同口径升级遗留 MD5 哈希）"
        );
    }

    /// 构造测试用菜单模型
    #[allow(clippy::too_many_arguments)]
    fn make_menu(
        menu_id: i64,
        parent_id: i64,
        menu_type: &str,
        path: &str,
        component: Option<&str>,
        is_frame: &str,
        is_cache: &str,
        status: &str,
        visible: &str,
        route_name: Option<&str>,
    ) -> SysMenuModel {
        SysMenuModel {
            menu_id,
            menu_name: format!("菜单{}", menu_id),
            parent_id: Some(parent_id),
            order_num: Some(0),
            path: Some(path.to_string()),
            component: component.map(|s| s.to_string()),
            query: None,
            route_name: route_name.map(|s| s.to_string()),
            is_frame: Some(is_frame.to_string()),
            is_cache: Some(is_cache.to_string()),
            menu_type: Some(menu_type.to_string()),
            visible: Some(visible.to_string()),
            status: Some(status.to_string()),
            perms: None,
            i18n_key: None,
            icon: Some("test-icon".to_string()),
            create_by: None,
            create_time: None,
            update_by: None,
            update_time: None,
            remark: None,
            del_flag: Some("0".to_string()),
            children: None,
        }
    }

    /// 设置 perms 的便捷封装（make_menu 默认 perms=None）
    fn with_perms(mut menu: SysMenuModel, perms: &str) -> SysMenuModel {
        menu.perms = Some(perms.to_string());
        menu
    }

    // ===== 验证码空结果兜底（b543）=====

    #[test]
    fn test_captcha_matches_rejects_empty_and_accepts_case_insensitive() {
        assert!(captcha_matches("abcde", "abcde"));
        assert!(captcha_matches("abcde", "ABCDE"));
        assert!(captcha_matches("ABCDE", "abcde"));
        assert!(!captcha_matches("abcde", "abcdf"));
        assert!(!captcha_matches("abcde", ""));
        assert!(!captcha_matches("", ""));
        assert!(!captcha_matches("", "abcde"));
        assert!(!captcha_matches("abcde", "abcde "));
    }

    #[test]
    fn test_ensure_usable_captcha_rejects_empty_code_or_image() {
        assert!(ensure_usable_captcha("ABCDE", "iVBORw0KGgo=").is_ok());
        for (code, img) in [("", "iVBORw0KGgo="), ("ABCDE", ""), ("", "")] {
            let err = ensure_usable_captcha(code, img).expect_err("空明文或空图片必须 fail-closed");
            assert_eq!(err.code, 500, "生成不可用应映射为 500，实际 {err:?}");
        }
    }

    // ===== 租户管理开关关闭时的菜单剪除（prune_tenant_management_menus）=====

    #[test]
    fn test_prune_tenant_management_cuts_all_tenant_surfaces_in_standalone_mode() {
        // §5.21 单机模式全收敛：3700 租户管理 / 3900 我的域名 / 3627 导航设置全部剪除
        // （都绑定 tenant_id，单机无意义）；系统管理目录与用户管理保留。
        let sys_dir = {
            let mut dir = make_menu(1, 0, "M", "system", None, "1", "0", "0", "0", None);
            dir.children = Some(vec![
                with_perms(
                    make_menu(
                        100,
                        1,
                        "C",
                        "user",
                        Some("system/user/index"),
                        "1",
                        "0",
                        "0",
                        "0",
                        None,
                    ),
                    "system:user:list",
                ),
                with_perms(
                    make_menu(
                        3700,
                        1,
                        "C",
                        "tenant",
                        Some("system/tenant/index"),
                        "1",
                        "0",
                        "0",
                        "0",
                        None,
                    ),
                    "system:tenant:list",
                ),
            ]);
            dir
        };
        let tree = vec![
            sys_dir,
            with_perms(
                make_menu(
                    3900,
                    0,
                    "C",
                    "my-domain",
                    Some("system/tenant/domain/index"),
                    "1",
                    "0",
                    "0",
                    "0",
                    None,
                ),
                "system:tenant:domain:list",
            ),
            with_perms(
                make_menu(
                    3627,
                    0,
                    "C",
                    "my-nav",
                    Some("system/tenant/nav/index"),
                    "1",
                    "0",
                    "0",
                    "0",
                    None,
                ),
                "system:tenantMenu:list",
            ),
        ];

        let pruned = prune_tenant_management_menus(tree);
        assert_eq!(
            pruned.len(),
            1,
            "顶层仅剩系统管理目录（3900/3627 一并剪除）"
        );

        // 系统管理目录保留，但仅剩用户管理（3700 被剪）
        let sys = &pruned[0];
        let children = sys.children.as_ref().expect("系统管理目录仍有子节点");
        assert_eq!(children.len(), 1);
        assert_eq!(children[0].menu_id, 100);
    }

    #[test]
    fn test_prune_tenant_management_prunes_empty_directory() {
        // 目录下只有租户管理 → 剪除后目录变空 → 目录一并移除
        let mut sys_dir = make_menu(1, 0, "M", "system", None, "1", "0", "0", "0", None);
        sys_dir.children = Some(vec![with_perms(
            make_menu(
                3700,
                1,
                "C",
                "tenant",
                Some("system/tenant/index"),
                "1",
                "0",
                "0",
                "0",
                None,
            ),
            "system:tenant:list",
        )]);
        let pruned = prune_tenant_management_menus(vec![sys_dir]);
        assert!(pruned.is_empty(), "空目录应一并剪除");
    }

    #[test]
    fn test_prune_tenant_management_node_hit_cuts_subtree_but_keeps_siblings() {
        // 命中节点整枝剪除（含子节点）；同级兄弟不命中则保留。
        // F 按钮 perms（如 3800 域名查询 system:tenant:domain:add，挂在 3700 下）
        // 不进路由树且 perms 发放独立查询，不受本剪除影响。
        let mut tenant = with_perms(
            make_menu(
                3700,
                1,
                "C",
                "tenant",
                Some("system/tenant/index"),
                "1",
                "0",
                "0",
                "0",
                None,
            ),
            "system:tenant:list",
        );
        tenant.children = Some(vec![with_perms(
            make_menu(3800, 3700, "F", "", None, "1", "0", "0", "0", None),
            "system:tenant:domain:add",
        )]);
        let user = with_perms(
            make_menu(
                100,
                1,
                "C",
                "user",
                Some("system/user/index"),
                "1",
                "0",
                "0",
                "0",
                None,
            ),
            "system:user:list",
        );
        let mut dir = make_menu(1, 0, "M", "system", None, "1", "0", "0", "0", None);
        dir.children = Some(vec![tenant, user]);

        let pruned = prune_tenant_management_menus(vec![dir]);
        let children = pruned[0].children.as_ref().unwrap();
        assert_eq!(children.len(), 1, "3700 整枝剪除，100 保留");
        assert_eq!(children[0].menu_id, 100);
    }

    #[test]
    fn test_prune_tenant_management_noop_when_management_menu_absent() {
        // 无租户语义菜单时原样保留（含空 perms / None perms 节点）——
        // 3900（domain）在 §5.21 后属于租户语义面会被剪，此处用非租户菜单做反例。
        let tree = vec![
            with_perms(
                make_menu(1, 0, "M", "system", None, "1", "0", "0", "0", None),
                "",
            ),
            with_perms(
                make_menu(
                    100,
                    0,
                    "C",
                    "user",
                    Some("system/user/index"),
                    "1",
                    "0",
                    "0",
                    "0",
                    None,
                ),
                "system:user:list",
            ),
        ];
        let pruned = prune_tenant_management_menus(tree.clone());
        assert_eq!(pruned.len(), 2);
        assert_eq!(pruned[0].menu_id, 1);
        assert_eq!(pruned[1].menu_id, 100);
    }

    // ===== 能力位门控菜单剪除（prune_capability_gated_menus）=====

    use crate::common::features::FeatureSet;

    /// AI 菜单节点（menu_id=4100，perms=ai:chat）便捷构造
    fn ai_menu() -> SysMenuModel {
        with_perms(
            make_menu(
                4100,
                0,
                "C",
                "ai",
                Some("ai/panel/index"),
                "1",
                "0",
                "0",
                "0",
                None,
            ),
            crate::ai::AI_CHAT_PERM,
        )
    }

    #[test]
    fn test_prune_capability_ai_disabled_cuts_for_everyone() {
        // [ai].enabled=false（进程级）：平台与租户用户的 AI 菜单都剪除
        let tree = vec![ai_menu()];
        assert!(prune_capability_gated_menus(tree.clone(), false, true, None).is_empty());
        assert!(
            prune_capability_gated_menus(tree, false, true, Some(&FeatureSet::default()))
                .is_empty()
        );
    }

    #[test]
    fn test_prune_capability_ai_tenant_off_cuts_tenant_only() {
        // [ai].enabled=true + 租户 ai.copilot=off：租户用户剪、平台用户保留
        let tree = vec![ai_menu()];
        assert!(
            prune_capability_gated_menus(tree.clone(), true, false, Some(&FeatureSet::default()))
                .is_empty()
        );
        let kept = prune_capability_gated_menus(tree.clone(), true, true, None);
        assert_eq!(kept.len(), 1);
        // 能力位开启的租户同样保留
        assert_eq!(
            prune_capability_gated_menus(tree, true, true, Some(&FeatureSet::default())).len(),
            1
        );
    }

    #[test]
    fn test_prune_capability_platform_only_perm_follows_grantable() {
        // 平台专属下放项（system:backup:list，backup.visibility=off）：
        // 租户用户剪、平台用户保留；能力位开启后租户保留。
        let backup = with_perms(
            make_menu(
                4200,
                0,
                "C",
                "backup",
                Some("monitor/backup/index"),
                "1",
                "0",
                "0",
                "0",
                None,
            ),
            "system:backup:list",
        );
        let tree = vec![backup];

        // 租户（默认全 off 能力集）→ 剪
        assert!(
            prune_capability_gated_menus(tree.clone(), true, true, Some(&FeatureSet::default()))
                .is_empty()
        );
        // 平台 → 保留
        assert_eq!(
            prune_capability_gated_menus(tree.clone(), true, true, None).len(),
            1
        );
        // 租户（backup.visibility=view_only 解锁 list/query）→ 保留
        let f = FeatureSet::from_json(Some(r#"{"backup.visibility":"view_only"}"#));
        assert_eq!(
            prune_capability_gated_menus(tree, true, true, Some(&f)).len(),
            1
        );
    }

    #[test]
    fn test_prune_capability_keeps_normal_and_empty_perms() {
        // 普通 perms（system:user:list）与空/None perms 一律保留
        let mut dir = make_menu(1, 0, "M", "system", None, "1", "0", "0", "0", None);
        dir.children = Some(vec![
            with_perms(
                make_menu(
                    100,
                    1,
                    "C",
                    "user",
                    Some("system/user/index"),
                    "1",
                    "0",
                    "0",
                    "0",
                    None,
                ),
                "system:user:list",
            ),
            with_perms(
                make_menu(
                    101,
                    1,
                    "C",
                    "cfg",
                    Some("system/config/index"),
                    "1",
                    "0",
                    "0",
                    "0",
                    None,
                ),
                "",
            ),
            make_menu(
                102,
                1,
                "C",
                "plain",
                Some("x/index"),
                "1",
                "0",
                "0",
                "0",
                None,
            ),
        ]);
        let pruned =
            prune_capability_gated_menus(vec![dir], true, true, Some(&FeatureSet::default()));
        assert_eq!(pruned.len(), 1);
        assert_eq!(pruned[0].children.as_ref().unwrap().len(), 3);
    }

    #[test]
    fn test_prune_capability_prunes_empty_directory() {
        // 目录下仅 AI 菜单且 AI 关闭 → 目录一并剪除
        let mut dir = make_menu(1, 0, "M", "ai", None, "1", "0", "0", "0", None);
        dir.children = Some(vec![ai_menu()]);
        assert!(prune_capability_gated_menus(vec![dir], false, true, None).is_empty());
    }

    /// 菜单（C）的按钮被能力位全部剪掉时，菜单本身必须保留：
    /// 页面访问由 C 自己的 perms 决定，按钮只是写操作授权。
    ///
    /// 可证伪：把"子节点全空 ⇒ 剪"重新套到 C 上，本用例会从 1 层返回 0 层。
    #[test]
    fn test_prune_capability_keeps_menu_whose_buttons_are_all_gated() {
        let mut page = with_perms(
            make_menu(
                100,
                1,
                "C",
                "user",
                Some("system/user/index"),
                "1",
                "0",
                "0",
                "0",
                None,
            ),
            "system:user:list",
        );
        page.children = Some(vec![with_perms(
            make_menu(1001, 100, "F", "", None, "1", "0", "0", "0", None),
            "system:backup:list", // 平台专属下放项：默认租户能力集下不可授予
        )]);
        let mut dir = make_menu(1, 0, "M", "system", None, "1", "0", "0", "0", None);
        dir.children = Some(vec![page]);

        let pruned =
            prune_capability_gated_menus(vec![dir], true, true, Some(&FeatureSet::default()));
        assert_eq!(pruned.len(), 1, "目录应保留（其下有可用页面）");
        let kept_pages = pruned[0].children.as_ref().expect("目录应有子节点");
        assert_eq!(kept_pages.len(), 1, "C 菜单必须保留，即使按钮全被剪掉");
        assert_eq!(kept_pages[0].menu_id, 100);
        assert!(
            kept_pages[0].children.is_none(),
            "被剪光的按钮不应留下空数组"
        );
    }

    #[test]
    fn test_parse_browser_chrome() {
        let ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";
        assert_eq!(parse_browser(ua), "Chrome");
    }

    #[test]
    fn test_parse_browser_edge_priority() {
        // Edge UA 含 "Chrome" 字符串，Edge 判断必须优先
        let ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0";
        assert_eq!(parse_browser(ua), "Edge");
    }

    #[test]
    fn test_parse_browser_firefox() {
        let ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:120.0) Gecko/20100101 Firefox/120.0";
        assert_eq!(parse_browser(ua), "Firefox");
    }

    #[test]
    fn test_parse_browser_safari() {
        let ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15";
        assert_eq!(parse_browser(ua), "Safari");
    }

    #[test]
    fn test_parse_browser_unknown() {
        let ua = "SomeUnknownBrowser/1.0";
        assert_eq!(parse_browser(ua), "Unknown");
    }

    #[test]
    fn test_parse_os_windows() {
        let ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)";
        assert_eq!(parse_os(ua), "Windows");
    }

    #[test]
    fn test_parse_os_macos() {
        let ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)";
        assert_eq!(parse_os(ua), "macOS");
    }

    #[test]
    fn test_parse_os_android() {
        let ua = "Mozilla/5.0 (Linux; Android 13; Pixel 7)";
        assert_eq!(parse_os(ua), "Android");
    }

    #[test]
    fn test_parse_os_ios() {
        let ua = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)";
        assert_eq!(parse_os(ua), "iOS");
    }

    #[test]
    fn test_parse_os_linux() {
        let ua = "Mozilla/5.0 (X11; Linux x86_64)";
        assert_eq!(parse_os(ua), "Linux");
    }

    #[test]
    fn test_menu_to_router_top_directory() {
        // 顶级目录：parent_id=0, type=M
        let menu = make_menu(1, 0, "M", "system", None, "1", "0", "0", "0", None);
        let router = menu_to_router(&menu, "");

        assert_eq!(router.path, "/system"); // 顶级目录 path 加 / 前缀
        assert_eq!(router.component, "Layout"); // 顶级目录 component 默认 Layout
        assert_eq!(router.redirect, Some("noRedirect".to_string())); // M + is_frame=1
        assert!(!router.hidden); // status=0
        assert_eq!(router.always_show, Some(true)); // visible=0 && M && is_frame=1
        assert!(!router.meta.no_cache); // is_cache=0
        assert_eq!(router.meta.link, None); // is_frame=1 不是外链
        assert_eq!(router.name, "system"); // 无 route_name，用 path
    }

    #[test]
    fn test_menu_to_router_top_directory_with_route_name() {
        // name 优先使用 route_name
        let menu = make_menu(1, 0, "M", "system", None, "1", "0", "0", "0", Some("sys"));
        let router = menu_to_router(&menu, "");
        assert_eq!(router.name, "sys"); // route_name 优先
    }

    #[test]
    fn test_menu_to_router_sub_directory() {
        // 子级目录：parent_id!=0, type=M
        let menu = make_menu(2, 1, "M", "config", None, "1", "0", "0", "0", None);
        let router = menu_to_router(&menu, "");

        assert_eq!(router.path, "config"); // 非顶级目录不加 / 前缀
        assert_eq!(router.component, "ParentView"); // 子级目录默认 ParentView
    }

    #[test]
    fn test_menu_to_router_menu_type_c() {
        // 菜单类型 C：保留 component
        let menu = make_menu(
            3,
            1,
            "C",
            "user",
            Some("system/user/index"),
            "1",
            "0",
            "0",
            "0",
            None,
        );
        let router = menu_to_router(&menu, "");

        assert_eq!(router.component, "system/user/index"); // 原样保留
        assert_eq!(router.redirect, None); // 非 M 类型无 redirect
        assert_eq!(router.always_show, None); // C 类型无 alwaysShow
    }

    #[test]
    fn test_menu_to_router_external_link() {
        // 外链：is_frame=0
        let menu = make_menu(
            4,
            0,
            "C",
            "https://example.com",
            None,
            "0",
            "0",
            "0",
            "0",
            None,
        );
        let router = menu_to_router(&menu, "");

        assert_eq!(router.meta.link, Some("https://example.com".to_string())); // is_frame=0 → link
        assert_eq!(router.redirect, None); // is_frame=0 不满足 is_frame==1
        // 外链 path 不加 / 前缀（path 是完整 URL）
        assert_eq!(router.path, "https://example.com");
    }

    #[test]
    fn test_menu_to_router_top_level_c_menu_has_slash_prefix() {
        // 顶级 C 类型菜单（如数据看板）：path 应加 / 前缀
        // 修复前：仅 type=="M" 加前缀，导致顶级 C 菜单 path="dashboard" 缺斜杠
        // Vue Router 抛出 "Route paths should start with a "/": "dashboard" should be "/dashboard""
        let menu = make_menu(
            132,
            0,
            "C",
            "dashboard",
            Some("dashboard/index"),
            "1",
            "0",
            "0",
            "0",
            None,
        );
        let router = menu_to_router(&menu, "");
        assert_eq!(router.path, "/dashboard"); // 顶级 C 菜单也需 / 前缀
        assert_eq!(router.component, "dashboard/index"); // component 原样保留
    }

    #[test]
    fn test_wrap_top_level_page_router_layout_structure() {
        // 用户实测缺陷回归锁：顶级 C 菜单必须包装为 Layout + 单 child，
        // 否则前端整页渲染（脱离侧边栏/Tab 框架）且栅格竖排
        let menu = make_menu(
            132,
            0,
            "C",
            "dashboard",
            Some("dashboard/index"),
            "1",
            "0",
            "0",
            "0",
            None,
        );
        let single = menu_to_router(&menu, "");
        let wrapped = wrap_top_level_page_router(single);

        assert_eq!(wrapped.path, "/dashboard");
        assert_eq!(wrapped.component, "Layout");
        assert_eq!(wrapped.redirect, Some("/dashboard/index".to_string()));
        let kids = wrapped.children.as_ref().expect("必须有单 child");
        assert_eq!(kids.len(), 1);
        assert_eq!(kids[0].path, "index");
        assert_eq!(kids[0].component, "dashboard/index");
        assert_eq!(kids[0].name, "dashboard-index");
        assert_eq!(kids[0].meta.title, wrapped.meta.title);
        assert!(wrapped.meta.link.is_none());
    }

    #[test]
    fn test_menu_to_router_hidden_status() {
        // status=1 → hidden=true
        let menu = make_menu(5, 0, "M", "hidden-dir", None, "1", "0", "1", "0", None);
        let router = menu_to_router(&menu, "");
        assert!(router.hidden);
    }

    #[test]
    fn test_menu_to_router_no_cache() {
        // is_cache=1 → no_cache=true
        let menu = make_menu(6, 0, "M", "cached-dir", None, "1", "1", "0", "0", None);
        let router = menu_to_router(&menu, "");
        assert!(router.meta.no_cache);
    }

    #[test]
    fn test_menu_to_router_with_children() {
        // 带子菜单的顶级目录
        let child = make_menu(
            8,
            7,
            "C",
            "user",
            Some("system/user/index"),
            "1",
            "0",
            "0",
            "0",
            None,
        );
        let mut parent = make_menu(7, 0, "M", "system", None, "1", "0", "0", "0", None);
        parent.children = Some(vec![child]);

        let router = menu_to_router(&parent, "");
        assert!(router.children.is_some());
        let children = router.children.unwrap();
        assert_eq!(children.len(), 1);
        assert_eq!(children[0].name, "system-user"); // 子路由 name 添加父路径前缀
    }

    #[test]
    fn test_menu_to_router_filter_button_children() {
        // 子菜单含 F 类型（按钮），应被过滤
        let button = make_menu(9, 7, "F", "btn", None, "1", "0", "0", "0", None);
        let menu_c = make_menu(
            10,
            7,
            "C",
            "role",
            Some("system/role/index"),
            "1",
            "0",
            "0",
            "0",
            None,
        );
        let mut parent = make_menu(7, 0, "M", "system", None, "1", "0", "0", "0", None);
        parent.children = Some(vec![button, menu_c]);

        let router = menu_to_router(&parent, "");
        let children = router.children.unwrap();
        assert_eq!(children.len(), 1); // F 被过滤，只剩 C
        assert_eq!(children[0].name, "system-role"); // 子路由 name 添加父路径前缀
    }

    #[test]
    fn test_menu_to_router_empty_children_returns_none() {
        // 子菜单全为 F 类型 → children 为 None
        let button = make_menu(11, 7, "F", "btn", None, "1", "0", "0", "0", None);
        let mut parent = make_menu(7, 0, "M", "system", None, "1", "0", "0", "0", None);
        parent.children = Some(vec![button]);

        let router = menu_to_router(&parent, "");
        assert!(router.children.is_none()); // 全过滤后为 None
    }

    // ==================== 批次 3：L3 导航视图层重组 ====================

    /// 构造测试用 L3 行
    fn make_l3(
        l3_id: i64,
        ref_menu_id: i64,
        parent_id: i64,
        order_num: Option<i32>,
        visible: &str,
    ) -> SysTenantMenuModel {
        SysTenantMenuModel {
            l3_id,
            tenant_id: 7,
            ref_menu_id,
            parent_id,
            order_num,
            visible: Some(visible.to_string()),
            status: Some("0".to_string()),
            del_flag: Some("0".to_string()),
            create_by: None,
            create_time: None,
            update_by: None,
            update_time: None,
        }
    }

    /// 构造 1 > [100 > [101], 102] 的测试菜单树
    fn l3_test_tree() -> Vec<SysMenuModel> {
        let mut dir_100 = make_menu(100, 1, "M", "monitor", None, "1", "0", "0", "0", None);
        dir_100.order_num = Some(1);
        dir_100.children = Some(vec![{
            let mut c = make_menu(
                101,
                100,
                "C",
                "operlog",
                Some("monitor/operlog/index"),
                "1",
                "0",
                "0",
                "0",
                None,
            );
            c.order_num = Some(1);
            c
        }]);
        let mut dir_102 = make_menu(
            102,
            1,
            "C",
            "user",
            Some("system/user/index"),
            "1",
            "0",
            "0",
            "0",
            None,
        );
        dir_102.order_num = Some(2);
        let mut root = make_menu(1, 0, "M", "system", None, "1", "0", "0", "0", None);
        root.order_num = Some(1);
        root.children = Some(vec![dir_100, dir_102]);
        vec![root]
    }

    fn find_menu(tree: &[SysMenuModel], menu_id: i64) -> Option<&SysMenuModel> {
        for node in tree {
            if node.menu_id == menu_id {
                return Some(node);
            }
            if let Some(kids) = &node.children
                && let Some(found) = find_menu(kids, menu_id)
            {
                return Some(found);
            }
        }
        None
    }

    fn top_level_ids(tree: &[SysMenuModel]) -> Vec<i64> {
        let mut ids: Vec<i64> = tree.iter().map(|m| m.menu_id).collect();
        ids.sort_unstable();
        ids
    }

    #[test]
    fn test_apply_l3_no_rows_is_identity() {
        let tree = l3_test_tree();
        let out = apply_l3_overrides(tree, &[]);
        assert_eq!(top_level_ids(&out), vec![1]);
        assert!(
            find_menu(&out, 101).unwrap().children.is_none(),
            "101 是叶子，不应凭空多出子节点"
        );
        // 102 仍在 1 之下
        assert_eq!(
            find_menu(&out, 1).unwrap().children.as_ref().unwrap().len(),
            2
        );
    }

    #[test]
    fn test_apply_l3_move_to_top_level_and_reorder() {
        // 101 提升为顶层，order_num = 0（应排在根 1 之前）
        let rows = vec![make_l3(5000, 101, 0, Some(0), "0")];
        let out = apply_l3_overrides(l3_test_tree(), &rows);
        assert_eq!(top_level_ids(&out), vec![1, 101], "101 应被提升为顶层");
        // 101 已从 100 下移除
        let dir_100 = find_menu(&out, 100).unwrap();
        assert!(dir_100.children.is_none(), "100 的唯一子节点已被移走");
        assert_eq!(find_menu(&out, 101).unwrap().order_num, Some(0));
    }

    #[test]
    fn test_apply_l3_reparent_under_other_l3_ref() {
        // 100 保持顶层(L3 5000)，102 挂到 100 之下(L3 5001) 且序为 3
        let rows = vec![
            make_l3(5000, 100, 0, Some(1), "0"),
            make_l3(5001, 102, 5000, Some(3), "0"),
        ];
        let out = apply_l3_overrides(l3_test_tree(), &rows);
        let dir_100 = find_menu(&out, 100).unwrap();
        let kids: Vec<i64> = dir_100
            .children
            .as_ref()
            .unwrap()
            .iter()
            .map(|m| m.menu_id)
            .collect();
        assert_eq!(kids, vec![101, 102], "102 应换父到 100 之下且排在 101 之后");
        assert_eq!(top_level_ids(&out), vec![1, 100], "100 被显式提升为顶层");
        assert!(
            find_menu(&out, 1).unwrap().children.is_none(),
            "原属 1 的两个子节点都已迁出"
        );
    }

    #[test]
    fn test_apply_l3_visible_one_maps_to_hidden() {
        // visible='1' ⇒ status='1' ⇒ menu_to_router 的 hidden=true
        let rows = vec![make_l3(5000, 102, 0, Some(2), "1")];
        let out = apply_l3_overrides(l3_test_tree(), &rows);
        let node_102 = find_menu(&out, 102).unwrap();
        assert_eq!(node_102.status.as_deref(), Some("1"));
        let router = menu_to_router(node_102, "");
        assert!(router.hidden, "L3 隐藏必须落到 hidden 口径");
    }

    #[test]
    fn test_apply_l3_unresolvable_parent_row_is_fully_ignored() {
        // 父 L3 行不存在 ⇒ 该行整体忽略：不移动、不改序、不改显隐
        let rows = vec![make_l3(5000, 101, 5999, Some(99), "1")];
        let out = apply_l3_overrides(l3_test_tree(), &rows);
        let dir_100 = find_menu(&out, 100).unwrap();
        let kids: Vec<i64> = dir_100
            .children
            .as_ref()
            .unwrap()
            .iter()
            .map(|m| m.menu_id)
            .collect();
        assert_eq!(kids, vec![101], "父级不可解时不得移动");
        let node_101 = find_menu(&out, 101).unwrap();
        assert_eq!(node_101.order_num, Some(1), "忽略行不得改序");
        assert_eq!(node_101.status.as_deref(), Some("0"), "忽略行不得改显隐");
        assert_eq!(top_level_ids(&out), vec![1], "不得产生新的顶层节点");
    }

    #[test]
    fn test_apply_l3_parent_ref_absent_from_tree_is_ignored() {
        // 父 L3 行的引用节点不在（被套餐/角色钳制的）树上 ⇒ 不可解 ⇒ 整行忽略
        let rows = vec![
            make_l3(5000, 900, 0, Some(0), "0"),
            make_l3(5001, 102, 5000, Some(1), "0"),
        ];
        let out = apply_l3_overrides(l3_test_tree(), &rows);
        assert_eq!(
            find_menu(&out, 900),
            None,
            "L3 绝不允许新建节点（ref 不在树上一律忽略）"
        );
        let dir_1 = find_menu(&out, 1).unwrap();
        let kids: Vec<i64> = dir_1
            .children
            .as_ref()
            .unwrap()
            .iter()
            .map(|m| m.menu_id)
            .collect();
        assert_eq!(kids, vec![100, 102], "102 应留在平台默认位置");
    }

    #[test]
    fn test_apply_l3_cycle_falls_back_to_original_layout() {
        // 100 要求挂到 101 之下、101 要求挂到 100 之下 ⇒ 成环 ⇒ 双双回退
        let rows = vec![
            make_l3(5000, 100, 5001, None, "0"),
            make_l3(5001, 101, 5000, None, "0"),
        ];
        let out = apply_l3_overrides(l3_test_tree(), &rows);
        assert_eq!(
            top_level_ids(&out),
            vec![1],
            "成环时 100 应留在平台默认父级"
        );
        let kids: Vec<i64> = find_menu(&out, 100)
            .unwrap()
            .children
            .as_ref()
            .unwrap()
            .iter()
            .map(|m| m.menu_id)
            .collect();
        assert_eq!(kids, vec![101], "成环时 101 应留在 100 之下");
    }

    #[test]
    fn test_apply_l3_self_parent_falls_back() {
        // 自父（parent_id 指向引用自身的 L3 行）⇒ 该行回退，不得形成自环
        let rows = vec![make_l3(5000, 102, 5000, Some(9), "0")];
        let out = apply_l3_overrides(l3_test_tree(), &rows);
        assert_eq!(
            find_menu(&out, 1).unwrap().children.as_ref().unwrap().len(),
            2,
            "自父行必须回退，102 仍在根目录之下"
        );
    }

    /// 失败计数读取的 fail-closed 用例已随实现迁入 `shared_store::lockout` 的测试模块
    /// （b416：同一判据只能有一份测试，否则两份会各自漂移）。
    /// b157 项 1：两个布尔开关的解析口径**各自保留**——验证码是"非 `false` 即开"，
    /// 注册是"非 `true` 即关"。这两条方向相反且都不该被"统一"掉：统一成显式 true 会让
    /// 存量部署的验证码在一次抖动后自己关掉（等于把安全态关掉），统一成非 false 会把
    /// 注册入口默认放开。缺行 ⇒ 各自的文档默认档。
    #[test]
    fn bool_flags_keep_their_own_default_direction() {
        // 显式 true 档（注册开关）：只有字面 true 算开
        assert!(parse_bool_flag(Some("true"), true));
        assert!(
            parse_bool_flag(Some(" TRUE "), true),
            "大小写与空白都算显式开"
        );
        assert!(
            !parse_bool_flag(Some("1"), true),
            "非字面 true 一律关：注册默认不开"
        );
        assert!(!parse_bool_flag(Some("false"), true));
        assert!(
            !parse_bool_flag(None, true),
            "缺行 ⇒ 该开关的文档默认档 = 关"
        );
        // 非显式 false 档（验证码开关）：除字面 false 之外都算开
        assert!(!parse_bool_flag(Some("false"), false));
        assert!(!parse_bool_flag(Some(" FALSE "), false));
        assert!(parse_bool_flag(Some("true"), false));
        assert!(
            parse_bool_flag(Some("1"), false),
            "既有语义：非 false 即开，垃圾值不得关掉防线"
        );
        assert!(parse_bool_flag(None, false), "缺行 ⇒ 验证码默认开 = 安全态");
    }

    /// b157 项 1：黑名单原文的三种输入必须给出两种**可区分**的结论——
    /// 没这一行与空白值都是"没有名单"，有值是"名单原文"。判据不是"结果对不对"而是
    /// "空串会不会被当成一份名单传下去"：那样的话 `split` 出零条规则、命中恒 false，
    /// 结局与放行同形但形状不同，下一次改动就可能把它读成"名单里有东西"。
    #[test]
    fn blacklist_list_separates_absent_blank_and_value() {
        assert_eq!(blacklist_list(None), None);
        assert_eq!(blacklist_list(Some("")), None);
        assert_eq!(blacklist_list(Some("   ")), None, "纯空白不得成为一份名单");
        assert_eq!(
            blacklist_list(Some(" 10.0.0.1,10.0.0.2 ")).as_deref(),
            Some("10.0.0.1,10.0.0.2"),
            "有值必须原样交出去（两端空白清掉、中间分隔不动）"
        );
    }

    // ===== b478：反枚举时序均衡的 dummy 摘要 =====

    /// dummy 摘要必须是**合法 PHC 串**，且能真的进入 Argon2 校验。
    ///
    /// 判据为什么不能只看"非空"：`verify_password_with_upgrade_hint` 对非法哈希
    /// 会立刻返回 invalid（不进 KDF）⇒ 那条路径比真实校验便宜得多，时序均衡失效。
    /// 这里的证伪方式就是"拿它跑一次真校验"，它必须能返回一个确定的结果而不 panic、
    /// 且这条路径确实构建成功（哈希前缀以 `$argon2` 开头 ⇒ 走的是 Argon2 分支
    /// 而非 MD5 回退）。
    #[test]
    fn dummy_argon2_digest_is_a_real_phc_string() {
        let phc = dummy_argon2_phc();
        assert!(!phc.is_empty(), "dummy 摘要生成失败（时序均衡会退化）");
        assert!(
            phc.starts_with("$argon2"),
            "dummy 摘要必须是 PHC 形态，否则 verify 不进 KDF、两侧耗时不齐: {phc}"
        );
        // 拿它跑一次真实校验：必须返回"不匹配"而不是 panic / 报错
        let r = verify_password_with_upgrade_hint("timing-equalizer-dummy-input", &phc);
        assert!(
            !r.is_valid,
            "dummy 的口令与摘要不该匹配（否则等于埋了一个可用凭据）"
        );
        // 同一进程内两次取必须是**同一个值**（OnceLock 缓存），否则每次登录都重算 KDF
        assert_eq!(phc, dummy_argon2_phc(), "dummy 摘要必须进程内复用一个实例");
    }

    /// 登录闸的锁键必须与失败计数键**同源归一化**（b478）。
    ///
    /// 判据：同一用户的不同大小写/首尾空白变体必须落到**同一把锁**上。
    /// 分成两把锁等价于变体爆破获得双倍并发度——而并发度正是本轮修的缺陷
    /// （`check→verify→incr` 三段非原子）。
    #[test]
    fn login_guard_key_normalizes_variants_to_one_lock() {
        let base = login_fail_key("login_verify", "admin");
        for variant in ["Admin", "ADMIN", " admin ", "\tadmin\n"] {
            assert_eq!(
                login_fail_key("login_verify", variant),
                base,
                "变体 {variant:?} 必须与 admin 落同一把锁（否则锁定可被变体绕过）"
            );
        }
        // 反方向：不同用户不得共锁（那会把无关用户串行化，制造假 429）
        assert_ne!(login_fail_key("login_verify", "alice"), base);
    }
}
