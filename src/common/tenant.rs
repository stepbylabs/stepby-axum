// stepby-axum/src/common/tenant.rs
//! v5-N2 Phase 2：多租户过滤基建。
//!
//! 语义约定（Phase 2 立项默认规则，随实现固化）：
//! - `tid = 0`：平台租户/平台管理员 —— **不过滤**（全量可见，含各租户数据）；
//! - `tid != 0`：租户管理员/租户用户 —— **仅本租户**（读过滤 + 写归属校验）。
//!
//! 单租户现状（所有数据 tid=0、所有用户 tid=0）下行为完全等价，立项后无需
//! 再改过滤规则，只需租户管理功能维护 sys_user.tenant_id 与数据归属。

use chrono::NaiveDateTime;

/// 计算租户过滤值：返回 Some(tid) 表示查询需附加 `tenant_id = tid` 条件；
/// None 表示平台管理员（tid=0）不过滤。
pub fn tenant_scope(tid: i64) -> Option<i64> {
    (tid != 0).then_some(tid)
}

/// [`tenant_scope`] 的**内存侧等价谓词**：批量读回候选集后逐行收窄用这一句。
///
/// 为什么必须有它：把 N 次"单键 + 租户条件"的 SELECT 收成一次批量读时，SQL 里那句
/// `WHERE tenant_id = ?` 不会跟着搬进循环——于是"批查"很容易长成"顺手把租户过滤丢了"
/// （AGENTS 铁律「多租户」：先读后派生的编排里，读侧与写侧必须共用同一租户谓词）。
/// 有了这一句，两侧各自表达的是**同一条**规则，且能被同一对用例双向钉住：
/// `scope=None` 放行一切、`Some(t)` 只放行 `row_tid == t`。
pub fn scope_allows(scope: Option<i64>, row_tid: i64) -> bool {
    match scope {
        None => true,
        Some(tid) => tid == row_tid,
    }
}

// ==================== Phase 3：租户运行时状态（会话吊销/到期三态）====================
//
// 设计（§27.4）：**不**在 JWT 中新增租户版本声明，而是把租户生命周期状态投影为
// 两个 Redis 运行时键，由鉴权中间件逐请求求值：
// - `tenant:state:{tid}`：`'0'` 正常 / `'1'` 宽限只读 / `'2'` 停用；
// - `tenant:exp:{tid}`：到期 UTC 秒（`'0'` = 永不过期）。
//
// 收益：① 存量 JWT 无需改结构即随租户停用/删除立即失效；
// ② 天然支持「宽限期只读」这一非二值状态；③ 平台租户（tid=0）零开销（不读写键）。

/// `tenant:state:{tid}` 取值：正常
pub const TENANT_STATE_ACTIVE: &str = "0";
/// `tenant:state:{tid}` 取值：宽限期只读（已到期但仍在宽限期内）
pub const TENANT_STATE_GRACE: &str = "1";
/// `tenant:state:{tid}` 取值：停用（或超期出宽限期）
pub const TENANT_STATE_DISABLED: &str = "2";

/// 到期宽限天数（到期后仅读、可续费；超出即停用）
pub const TENANT_EXPIRE_GRACE_DAYS: i64 = 7;

/// `tenant:state:{tid}` 键名（运行时状态）
pub fn tenant_state_key(tid: i64) -> String {
    format!("tenant:state:{}", tid)
}

/// `tenant:exp:{tid}` 键名（到期 UTC 秒，0 = 永不过期）
pub fn tenant_expire_key(tid: i64) -> String {
    format!("tenant:exp:{}", tid)
}

/// 租户运行时状态（鉴权中间件逐请求判定结果）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TenantRuntimeState {
    /// 正常：放行全部请求
    Active,
    /// 宽限只读：放行读请求，拒绝写请求
    Grace,
    /// 停用/超期：拒绝全部请求
    Disabled,
}

/// b657：租户运行时门禁判定所在的**通道**（指标标签白名单）。
///
/// 用枚举而不是字符串传参，是为了让「租户 id / 用户名 / 错误原文进标签」在类型层面
/// 不可能发生（Prometheus 标签一旦带上租户 id，基数随租户数增长，且把内部 id 暴露在
/// `/metrics` 面；错误原文更会把可变文本变成无限系列）。新增通道必须在此显式加一支，
/// 由 `exhaustive` 的 `as_str` 映射保证标签值与枚举同步。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TenantGateChannel {
    /// 报表订阅定时/手动执行
    ReportSubscription,
    /// sys_job 定时触发/手动执行
    SchedulerJob,
    /// 消息发送记录定时/人工重试
    MsgRetry,
    /// 流程超时扫描
    FlowTimeoutScan,
    /// WebHook 失败日志人工重试
    WebhookRetry,
    /// 异步导出后台 worker
    AsyncExport,
    /// 异步导入后台 worker
    AsyncImport,
    /// 导出订阅定时/手动运行
    ExportPreset,
    /// 导出订阅结果通知投递
    ExportNotify,
    /// OAuth 回调/自动建号
    OauthCallback,
    /// SCIM 服务器间通道
    ScimAccess,
    /// 公开分享下载
    PublicDownload,
}

impl TenantGateChannel {
    pub const ALL: &'static [TenantGateChannel] = &[
        Self::ReportSubscription,
        Self::SchedulerJob,
        Self::MsgRetry,
        Self::FlowTimeoutScan,
        Self::WebhookRetry,
        Self::AsyncExport,
        Self::AsyncImport,
        Self::ExportPreset,
        Self::ExportNotify,
        Self::OauthCallback,
        Self::ScimAccess,
        Self::PublicDownload,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReportSubscription => "report_subscription",
            Self::SchedulerJob => "scheduler_job",
            Self::MsgRetry => "msg_retry",
            Self::FlowTimeoutScan => "flow_timeout_scan",
            Self::WebhookRetry => "webhook_retry",
            Self::AsyncExport => "async_export",
            Self::AsyncImport => "async_import",
            Self::ExportPreset => "export_preset",
            Self::ExportNotify => "export_notify",
            Self::OauthCallback => "oauth_callback",
            Self::ScimAccess => "scim_access",
            Self::PublicDownload => "public_download",
        }
    }
}

/// b657：门禁判定（指标标签白名单）：
/// `allowed` 放行 / `skipped` 后台通道跳过 / `rejected` 人工或 HTTP 旁路拒绝。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TenantGateDecision {
    Allowed,
    Skipped,
    Rejected,
}

impl TenantGateDecision {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Skipped => "skipped",
            Self::Rejected => "rejected",
        }
    }
}

/// b657：判定原因（固定枚举，脱敏；不携带租户状态原文/错误消息）。
/// `active` 正常 / `grace` 宽限期只读 / `disabled` 停用或脏状态 /
/// `missing` 行不存在或已软删 / `read_error` 租户事实读取失败（fail-closed）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TenantGateReason {
    Active,
    Grace,
    Disabled,
    Missing,
    ReadError,
}

impl TenantGateReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Grace => "grace",
            Self::Disabled => "disabled",
            Self::Missing => "missing",
            Self::ReadError => "read_error",
        }
    }
}

/// 求值租户运行时状态（纯函数，便于单测；键缺失时视为 Active——
/// 事实源仍是库表，登录闸门与任何租户变更都会重写这两个键）。
///
/// - `state_raw`：`tenant:state:{tid}` 的值（None = 键不存在）；
/// - `expire_epoch`：`tenant:exp:{tid}` 的值（0 = 永不过期）；
/// - `now_epoch`：当前 UTC 秒。
pub fn eval_tenant_runtime_state(
    state_raw: Option<&str>,
    expire_epoch: i64,
    now_epoch: i64,
) -> TenantRuntimeState {
    if state_raw == Some(TENANT_STATE_DISABLED) {
        return TenantRuntimeState::Disabled;
    }
    if expire_epoch > 0 {
        let grace_secs = TENANT_EXPIRE_GRACE_DAYS * 24 * 3600;
        if now_epoch >= expire_epoch + grace_secs {
            return TenantRuntimeState::Disabled;
        }
        if now_epoch >= expire_epoch {
            return TenantRuntimeState::Grace;
        }
        return TenantRuntimeState::Active;
    }
    if state_raw == Some(TENANT_STATE_GRACE) {
        return TenantRuntimeState::Grace;
    }
    TenantRuntimeState::Active
}

/// `sys_tenant.status` 值域（与投影键的 `tenant:state` 是**两套编码**，不可混用：
/// 前者 '0' 正常 / '1' 停用，后者 '0' 正常 / '1' 宽限只读 / '2' 停用）。
pub const TENANT_STATUS_NORMAL: &str = "0";
/// `sys_tenant.status`：停用
pub const TENANT_STATUS_DISABLED: &str = "1";

/// 由 `sys_tenant.status` 与到期时间求 `tenant:state` 的取值（**状态机唯一出口**：
/// 登录闸门、逐次变更、启动全量重建、local 档逐请求查库求值四处共用）。
/// 写成纯函数是为了能被单测驱动到每一个档位。
///
/// 值域外的 status **fail-closed 判停用**：这一层把未知值读成"正常"就等于漏放行，
/// 而读成"停用"最坏是管理员看见一条 WARN 后改回数据（可自愈），不会造成跨租户面。
///
/// 为什么住在 `common` 而不是某个 service：`shared_store`（存储层）与 `service`（业务层）
/// 都要消费它，而存储层反向依赖 service 会把"存储可调业务"变成先例。它与上面的
/// [`eval_tenant_runtime_state`] 是同一个键编码的两半（写侧投影 / 读侧求值），必须同源。
pub fn project_runtime_state(
    status: Option<&str>,
    expire_time: Option<NaiveDateTime>,
    now: NaiveDateTime,
) -> &'static str {
    if status == Some(TENANT_STATUS_DISABLED) {
        return TENANT_STATE_DISABLED;
    }
    if let Some(other) = status
        && other != TENANT_STATUS_NORMAL
    {
        tracing::warn!(
            status = other,
            "租户状态值不在已知值域（'0'/'1'）：按停用处理，请核对 sys_tenant.status 的来源"
        );
        return TENANT_STATE_DISABLED;
    }
    match expire_time {
        Some(exp) => {
            let grace_end = exp
                .checked_add_signed(chrono::Duration::days(TENANT_EXPIRE_GRACE_DAYS))
                .unwrap_or(chrono::NaiveDateTime::MAX);
            if now >= grace_end {
                TENANT_STATE_DISABLED
            } else if now >= exp {
                TENANT_STATE_GRACE
            } else {
                TENANT_STATE_ACTIVE
            }
        }
        None => TENANT_STATE_ACTIVE,
    }
}

/// 平台专属能力 perms 前缀（台账 §3.1 原则 B：平台能力不进租户可授集合）。
///
/// 语义：这些 perms 对应的功能仅平台操作者可用（handler 层另有平台守卫兜底），
/// 因此**不得**随平台普通角色继承或经套餐白名单下放给租户角色，否则形成
/// "菜单可见但请求一律 403"的假入口，或造成跨租户可观测/枚举面（如
/// `/tool/gen/db/list` 可枚举全库表名、`/monitor/cache/*` 可读跨租户会话元数据）。
///
/// - `system:tenant:domain:`：租户域名管理（服务层对租户一律 403）
/// - `tool:gen:`：代码生成（开发期工具，平台专属）
/// - `tool:httpDebug:`：HTTP 调试器（服务端代理发起任意请求，SSRF 面，平台专属）
/// - `monitor:cache:`：缓存监控（平台运维面，含跨租户键名与会话元数据）
/// - `monitor:log:`：实时日志（宿主应用日志，含全平台请求/SQL 日志）
/// - `monitor:slowSql:`：可观测性（慢请求/错误聚合/Redis 指标，跨租户聚合）
/// - `monitor:health:`：健康检查（DB/Redis/磁盘等宿主依赖状态，无租户语义）
/// - `system:backup:`：备份管理（整库 pg_dump/mysqldump 与恢复覆盖现库，
///   下载面即全库数据 ⇒ 授给租户等于跨租户数据外泄；租户级备份粒度见 §27.12-5 待决）
/// - `system:rateLimit:`：API 限流配置（**宿主级安全配置**，`sys_rate_limit` 无 `tenant_id`
///   列且限流中间件在租户解析**之前**执行 ⇒ 本质无租户维度。若授给租户，其可改/删
///   `/login`、`*`（全局默认）等规则 ⇒ **关闭全平台登录爆破防护**；导出面亦会泄漏全平台
///   路由清单。2026-09-26 复核发现并收敛）
/// - `system:tenantMenu:`：租户自建导航 L3 管理（批次 3）。**语义与 `system:tenant:domain:`
///   同类**——功能面向租户（管理的是本租户的导航结构），但**必须经能力位 `nav.l3` 才可下放**：
///   能力位关闭时若已授菜单，会形成"菜单可见但请求 403"的假入口。故登记在此（默认整面
///   不下放），由共享注册表（`governance::Item::unlocked`）在能力位开启时逐条解锁。
///
/// # 重要：本清单的准确语义
///
/// 不是"这些功能只有平台能用"，而是"**这些 perms 默认不得授予租户角色**"——它同时覆盖
/// 两类：①真正的平台专属能力（`tool:gen:` / `monitor:cache:` …）；②**面向租户但须经
/// 能力位门控才可下放**的能力（`system:tenant:domain:` / `system:tenantMenu:`，两者都由
/// 服务层按 `tenant_id` 收窄，关闭态租户一律 403）。两者共用同一套治理机制
/// （授权拒绝 / 复制剔除 / 启动治理剔除+回填）⇒ 关闭态无假入口、开启态可下放。
/// - `system:aiConfig:`：AI 配置与推理（平台侧模型凭据与全平台对话留痕，无租户维度）
/// - `monitor:alert:`：告警规则（批七十四 B3 补登记）。**请求层早已整组封平台专属**
///   （`router/monitor_alert_router.rs` 给 `/monitor/alert/*` 挂 `platform_only_guard`），
///   但注册表漏了这一族 ⇒ `is_grantable_perm` 判"可授"，而菜单 4110 又发给了 `common`
///   （新租户默认管理员的**模板源**）⇒ 租户操作者看得见"告警规则"菜单、点进去
///   `GET /monitor/alert/list` 必然 403，正是"菜单可见但请求 403"的假入口，
///   且绕开三层开关收敛（授权层放行、请求层拒绝）。
///   指标面为 cpu/mem/disk/全局登录失败（非租户维度）⇒ 真要下放须先做租户级指标采集，另立项。
/// - `system:menu:`（批九十五补登记）：菜单**定义**是全局表（`sys_menu` 无 tenant_id），
///   租户一旦可写就能改 perms（`*:*:*` 直接命中超管短路）或把平台专属菜单挂进自己的
///   授权面，影响所有租户 ⇒ 菜单定义面（列表/详情/增删改/排序）整组挂 `platform_only_guard`。
///   **角色授权用的只读菜单树不在此列**：租户管理员给本租角色分配菜单必须读它，
///   服务层按可授予面过滤后开放（见 `router/sys_menu_router.rs` 的拆分口径）——
///   一刀切会把角色页的树静默变空，保存时清空角色授权。
pub const PLATFORM_ONLY_PERM_PREFIXES: &[&str] = &[
    "system:tenant:domain:",
    "system:tenantMenu:",
    "tool:gen:",
    "tool:httpDebug:",
    "monitor:cache:",
    "monitor:log:",
    "monitor:slowSql:",
    "monitor:health:",
    "monitor:operlogArchive:",
    "monitor:alert:",
    // b684：MQ outbox 管理面（概览/列表/死信重放）是平台运维基础设施，租户不可见；
    // 路由层 platform_only_guard + handler/service tid==0 已双保险，此处收口授权面防假入口。
    "monitor:mq:",
    // b328：IP 归属地库管理暴露 `mmdb_path`（服务器文件路径）、可改下载源并触发服务端
    // 出网抓取（`POST /system/ipLocation/update`）——与已在表内的 cache/health/slowSql 同类，
    // 是**平台级运维能力**，不是租户能力。此前漏登记 ⇒ 租户管理员可读路径、可把下载源
    // 指向内网地址（SSRF 面）并让服务端去取。
    "monitor:iplocation:",
    "system:backup:",
    "system:rateLimit:",
    "system:aiConfig:",
    // b478：OSS 存储配置（菜单 4103，perms `system:uploadConfig:edit`）。
    //
    // 该族三个端点（GET/PUT `/system/uploadConfig`、POST `.../test`）在 handler 内
    // 都有 `ensure_platform`（`tenant_id == 0`）门控——语义上已经是平台专属，
    // 但 perms 不在本清单 ⇒ `is_grantable_perm` 判"可授予"、
    // `prune_unassignable_menus` 不剪 ⇒ 租户管理员可被授予该菜单，
    // 菜单可见、点开恒 403（本仓明令禁止的"假入口"）。
    //
    // 与 `system:aiConfig:`（4102）同形：那一项早已在册，4103 是同一批的漏登记。
    "system:uploadConfig:",
    // b478：WebHook **事件目录**（`system:webhook:` 全小写）与回调本体
    // （`system:webHook:` 驼峰）是**两张不同的表、两个不同的租户归属**：
    //
    // - `system:webHook:` → `sys_web_hook` / `sys_web_hook_log`，两表都有 `tenant_id`
    //   ⇒ 已在 `TENANT_FILTER_MATRIX` 里按 Covered 覆盖，租户可自管自己的回调；
    // - `system:webhook:` → `sys_webhook_event`，**无 tenant_id、无 operator 入参**
    //   （`change_event_enabled(id, enabled)` 全平台共用一张事件目录）
    //   ⇒ 它是平台级元数据，租户改一次就下架**所有租户**的事件订阅与测试发送。
    //
    // 病根：本清单只有驼峰形态，而前缀匹配**区分大小写** ⇒ 查表 None ⇒
    // 既非平台专属也非 Tier2 ⇒ `is_grantable_perm` 判"可授予"。
    // 租户管理员可经 `system:role:edit` 给自己授 `system:webhook:event:edit`，
    // 然后 `PUT /system/webhook/event/{id}/enabled` 停掉全平台事件目录。
    //
    // 三个键都登记（不只 edit）：`event:list` 会暴露平台级事件清单（含 payload 样例），
    // `test-send` 会以平台身份向 hook 投递真实请求——同一族能力，一并收口。
    "system:webhook:event:",
    "system:webhook:test-send",
    // 菜单定义是**全局表**（`sys_menu` 无 tenant_id）：租户一旦可写菜单，就能改 perms
    // 或把平台专属菜单挂进自己的授权面。菜单管理因此与租户管理同属平台面。
    "system:menu:",
];

/// 判断 perms 是否属于平台专属能力（前缀匹配，大小写敏感——perms 统一小写）
pub fn is_platform_only_perm(perms: &str) -> bool {
    PLATFORM_ONLY_PERM_PREFIXES
        .iter()
        .any(|p| perms.starts_with(p))
}

/// **无 `tenant_id` 表的租户归属台账**（b479）。
///
/// # 为什么需要这张台账
///
/// b478 的两条 P1 是同一形态：**表无 `tenant_id` + perms 未入平台专属清单**
/// ⇒ 租户管理员可自授菜单、改全平台数据。
/// - `sys_webhook_event`：`enabled` 全平台共用，改一次下架**所有租户**的事件订阅；
/// - `system:uploadConfig:`：handler 内恒 `ensure_platform`，但 perms 不在清单
///   ⇒ 菜单可见、点开恒 403（假入口）。
///
/// 这两条都是"事后发现"，**没有任何判据保证下一张新表不会漏**。本台账补的正是这一环。
///
/// # 为什么不用「schema 全集 ∩ 无 tenant_id 者」求差
///
/// 首版设想是「`schema_scan` 全集 ∩ 无 `tenant_id` 者，与
/// `PLATFORM_ONLY_PERM_PREFIXES` ∪ `TENANT_FILTER_MATRIX` 求差」。实测发现它
/// **几乎恒为空**：清单里 `system:user:` / `system:role:` / `system:tenant:` 这些大族
/// 会顺带"覆盖"掉它们的关联表（`sys_user_role` / `sys_role_menu` / `sys_tenant_package`），
/// 但那是**巧合**而非判定——关联表不需要平台专属，是因为它们只随主体表写入，
/// 不是因为 perms 前缀碰上了。求差只剩 `sys_webhook_event` 一张，而它已修 ⇒ 判据恒绿。
///
/// 而且"表名 → perms"这层映射在代码里**没有任何事实源**（`sys_role_menu` 归
/// `system:role:` 是人的推断），把推断写成求差逻辑就是又一份需要持续维护的清单。
///
/// # 台账形态
///
/// 逐表登记**为什么它不需要平台专属**。三分类（与 `audit_tables` 同形）：
/// - [`TenantSurface::PlatformOnly`]：有菜单面且必须平台专属（perms 已入清单）
/// - [`TenantSurface::SubjectScoped`]：只随主体表写入，租户不可直接触达
/// - [`TenantSurface::Infra`]：共享态/迁移映射等，无菜单面
///
/// **新增一张无 `tenant_id` 的表而不登记 ⇒ 判据红**（见
/// `every_table_without_tenant_id_is_classified`）。这是本台账唯一的作用：
/// 让"漏登记"在 CI 里当场可见，而不是等到线上被租户改掉全平台数据。
pub struct TenantSurfaceEntry {
    /// 表名（与建表语句一致）
    pub table: &'static str,
    pub class: TenantSurface,
    /// **为什么归这一类**。`SubjectScoped` / `Infra` 必须写清"租户如何触达不到它"。
    pub why: &'static str,
    /// 平台专属的**落实方式**（`PlatformOnly` 必填一个，其余必须为 `None`）。
    ///
    /// 为什么必须区分：本仓有两条互不重叠的平台专属落法，混为一谈会造出假矛盾——
    /// - [`TenantGate::PermPrefix`]：perms 进 `PLATFORM_ONLY_PERM_PREFIXES`
    ///   （`sys_menu` / `sys_webhook_event` 等"有菜单面"的表）
    /// - [`TenantGate::ServiceGuard`]：写入口在 handler/service 里做 `ensure_platform`
    ///   或 `ensure_platform_operator` 校验（`sys_tenant_package` 即此：
    ///   它的 perms 族 `system:tenant:` **故意**下放给租户看自己的租户信息，
    ///   因此**不能**整族进清单，只能靠写入口门控）
    pub gate: Option<TenantGate>,
    /// 该表关联的 perms 族（`PermPrefix` 方式必填；`ServiceGuard` 可填用于留档）。
    pub perms: &'static [&'static str],
    /// `SubjectScoped` 表**赖以安全的父资源校验函数名**（其余分类为空）。
    ///
    /// # 为什么必须登记这个
    ///
    /// `SubjectScoped` 的安全性**完全依赖**"写入时校验父资源同租户"这件事：
    /// 关联表自己没有 `tenant_id`，它之所以安全，只是因为**没有别的路径能写它**，
    /// 而唯一那条路径在写之前校验了两侧主体。
    ///
    /// 这句话在代码里原本只存在于注释里 ⇒ **删掉校验函数，没有任何判据会红**。
    /// b479 逐表取证时确认：8 张 `SubjectScoped` 表各自依赖
    /// `ensure_roles_tenant_allowed` / `ensure_depts_tenant_allowed` /
    /// `ensure_posts_tenant_allowed` / `ensure_role_ids_tenant_allowed` /
    /// `ensure_role_tenant_allowed` / `validate_members_batch` /
    /// `grant_ends_match` 等**七个不同**的函数——没有一份清单把它们和表对应起来。
    ///
    /// 判据 `subject_scoped_tables_name_a_live_enforcement_fn` 会检查每个登记的名字
    /// **真的存在于生产代码里**（`include_str!` 静态扫，不依赖运行时）。名字写错
    /// 或函数被删 ⇒ 红。
    pub enforced_by: &'static [&'static str],
}

/// 平台专属判定的落实方式（见 [`TenantSurfaceEntry::gate`]）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TenantGate {
    /// perms 前缀进 [`PLATFORM_ONLY_PERM_PREFIXES`]：`is_grantable_perm` 判不可授予，
    /// 菜单根本不出现在租户的可授权面里
    PermPrefix,
    /// 写入口守门（`ensure_platform*`）：perms 可下放，但服务层拒绝跨租户写
    ServiceGuard,
}

/// 无 `tenant_id` 表的租户归属分类（见 [`TenantSurfaceEntry`]）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TenantSurface {
    /// 有菜单面且必须平台专属：perms 必须在 [`PLATFORM_ONLY_PERM_PREFIXES`] 里
    PlatformOnly,
    /// 只随主体表写入（关联表 / 从表）：租户经主体表间接受限，不能单独触达
    SubjectScoped,
    /// 基础设施：共享态、迁移映射、撤销名单等，无菜单面
    Infra,
}

/// 无 `tenant_id` 表的完整台账（b479）。判据见
/// `tests::every_table_without_tenant_id_is_classified`。
///
/// 维护约定：新增无 `tenant_id` 的表时**必须**在此登记并写清 `why`；
/// 若它有菜单面，perms 必须同时进 `PLATFORM_ONLY_PERM_PREFIXES`。
pub const TENANT_SURFACE_LEDGER: &[TenantSurfaceEntry] = &[
    // ===== 平台专属：有菜单面，租户不得触达 =====
    TenantSurfaceEntry {
        table: "sys_menu",
        class: TenantSurface::PlatformOnly,
        why: "菜单定义是全局表：租户可写就能改 perms（*:*:* 直接命中超管短路）或把平台专属菜单挂进自己的授权面",
        gate: Some(TenantGate::PermPrefix),
        perms: &["system:menu:"],
        enforced_by: &[],
    },
    TenantSurfaceEntry {
        table: "sys_webhook_event",
        class: TenantSurface::PlatformOnly,
        why: "WebHook 事件目录全平台共用（无 tenant_id、change_event_enabled 无 operator 入参）：改一行下架所有租户的事件订阅与测试发送",
        gate: Some(TenantGate::PermPrefix),
        perms: &["system:webhook:event:", "system:webhook:test-send"],
        enforced_by: &[],
    },
    TenantSurfaceEntry {
        table: "sys_rate_limit",
        class: TenantSurface::PlatformOnly,
        why: "限流档位是全局策略：租户可改就能放宽自己的限流（等于关掉防爆破）或把别人限死",
        gate: Some(TenantGate::PermPrefix),
        perms: &["system:rateLimit:"],
        enforced_by: &[],
    },
    TenantSurfaceEntry {
        table: "sys_alert_rule",
        class: TenantSurface::PlatformOnly,
        why: "告警规则按全局指标评估（cpu/mem/disk/全局登录失败），租户可改就能改所有租户的告警阈值",
        gate: Some(TenantGate::PermPrefix),
        perms: &["monitor:alert:"],
        enforced_by: &[],
    },
    TenantSurfaceEntry {
        table: "sys_log_archive_anchor",
        class: TenantSurface::PlatformOnly,
        why: "日志归档锚点是全平台日志链的连续性凭证：租户可改就能伪造/切断归档链",
        gate: Some(TenantGate::PermPrefix),
        perms: &["monitor:operlogArchive:"],
        enforced_by: &[],
    },
    TenantSurfaceEntry {
        table: "gen_table",
        class: TenantSurface::PlatformOnly,
        why: "代码生成表定义（表名/列/模板）是平台开发面：租户可改就能生成读写任意表的代码",
        gate: Some(TenantGate::PermPrefix),
        perms: &["tool:gen:"],
        enforced_by: &[],
    },
    TenantSurfaceEntry {
        table: "gen_table_column",
        class: TenantSurface::PlatformOnly,
        why: "代码生成列定义同 gen_table（从表，随主体表一并受控）",
        gate: Some(TenantGate::PermPrefix),
        perms: &["tool:gen:"],
        enforced_by: &[],
    },
    TenantSurfaceEntry {
        table: "sys_tenant_package",
        class: TenantSurface::PlatformOnly,
        why: "租户套餐定义能力位与配额：租户可改就能给自己加能力（越权到平台功能）。写入口（edit_package/add_package）守 ensure_platform_operator；perms 族 system:tenant: **故意**下放（租户要看自己的租户信息，tenant.rs:1419 有判据钉住），因此不能整族进清单",
        gate: Some(TenantGate::ServiceGuard),
        perms: &["system:tenant:"],
        enforced_by: &[],
    },
    // ===== 主体受限：只随主体表写入，租户不能单独触达 =====
    TenantSurfaceEntry {
        table: "sys_user_role",
        class: TenantSurface::SubjectScoped,
        why: "用户-角色关联：只经 system:user:/system:role: 的授权入口写入，写前已校验双方同租户（role_grant_is_consistent）",
        gate: None,
        perms: &[],
        enforced_by: &["ensure_roles_tenant_allowed", "role_grant_is_consistent"],
    },
    TenantSurfaceEntry {
        table: "sys_user_post",
        class: TenantSurface::SubjectScoped,
        why: "用户-岗位关联：只经用户保存入口写入，岗位与用户均按租户过滤",
        gate: None,
        perms: &[],
        enforced_by: &["ensure_posts_tenant_allowed"],
    },
    TenantSurfaceEntry {
        table: "sys_user_dept",
        class: TenantSurface::SubjectScoped,
        why: "用户-部门关联：只经用户保存入口写入，部门与用户均按租户过滤",
        gate: None,
        perms: &[],
        enforced_by: &["ensure_depts_tenant_allowed"],
    },
    TenantSurfaceEntry {
        table: "sys_role_menu",
        class: TenantSurface::SubjectScoped,
        why: "角色-菜单关联：只经角色授权入口写入，且写入前按可授予面过滤（prune_unassignable_menus）",
        gate: None,
        perms: &[],
        enforced_by: &["ensure_menus_exist"],
    },
    TenantSurfaceEntry {
        table: "sys_role_dept",
        class: TenantSurface::SubjectScoped,
        why: "角色-部门数据权限关联：只经角色保存入口写入，部门按租户过滤",
        gate: None,
        perms: &[],
        enforced_by: &["active_id_tenant_pairs"],
    },
    TenantSurfaceEntry {
        table: "sys_role_data_rule",
        class: TenantSurface::SubjectScoped,
        why: "角色-数据规则关联：只经角色保存入口写入，规则本体按租户过滤",
        gate: None,
        perms: &[],
        enforced_by: &["ensure_role_ids_tenant_allowed"],
    },
    TenantSurfaceEntry {
        table: "sys_role_field_perm",
        class: TenantSurface::SubjectScoped,
        why: "角色-字段权限关联：只经角色保存入口写入，字段所属表按租户过滤",
        gate: None,
        perms: &[],
        enforced_by: &["ensure_role_tenant_allowed"],
    },
    TenantSurfaceEntry {
        table: "sys_scim_group_binding",
        class: TenantSurface::SubjectScoped,
        why: "SCIM 组授权目标关联：只经 SCIM 组保存入口写入，写前校验目标与组同租户",
        gate: None,
        perms: &[],
        enforced_by: &["grant_ends_match"],
    },
    TenantSurfaceEntry {
        table: "sys_scim_group_member",
        class: TenantSurface::SubjectScoped,
        why: "SCIM 组成员关联：只经 SCIM 组同步入口写入，成员与组均按租户过滤",
        gate: None,
        perms: &[],
        enforced_by: &["validate_members_batch"],
    },
    // ===== 基础设施：无菜单面 =====
    TenantSurfaceEntry {
        table: "sys_shared_kv",
        class: TenantSurface::Infra,
        why: "共享态键值（token 黑名单/验证码/幂等键）：无菜单面、无 perms，仅由内部服务按已知键读写",
        gate: None,
        perms: &[],
        enforced_by: &[],
    },
    TenantSurfaceEntry {
        table: "sys_shared_lock",
        class: TenantSurface::Infra,
        why: "共享态分布式锁：无菜单面、无 perms，仅由 common::write_guard 内部使用",
        gate: None,
        perms: &[],
        enforced_by: &[],
    },
    TenantSurfaceEntry {
        table: "sys_token_revocation",
        class: TenantSurface::Infra,
        why: "令牌撤销名单：无菜单面、无 perms，仅由鉴权链写入与查询",
        gate: None,
        perms: &[],
        enforced_by: &[],
    },
    TenantSurfaceEntry {
        table: "sys_tenant_migration_map",
        class: TenantSurface::Infra,
        why: "租户迁移映射（旧 tid → 新 tid）：无菜单面，仅由迁移逻辑读写",
        gate: None,
        perms: &[],
        enforced_by: &[],
    },
];

/// 归属校验：operator_tid 为 0（平台管理员）放行任意资源；否则资源必须属于
/// 同一租户。用于按主键操作（update/delete/toggle）前的越权防护。
pub fn tenant_allowed(operator_tid: i64, resource_tid: i64) -> bool {
    operator_tid == 0 || operator_tid == resource_tid
}

/// 授权一致性判据的**唯一实现**：任何一条「把 A 端的权限接到 B 端」的关联行，
/// 只有 **A 与 B 同租户**才是合法授权。
///
/// 与 [`tenant_allowed`] 的区别是必须存在的：`tenant_allowed` 问「这个操作者能不能碰
/// 这条资源」，平台操作者（`tid = 0`）恒放行；而一条**已经落库**的授权是否合法，
/// 与此刻谁在读写无关。用 `tenant_allowed` 做读侧过滤 ⇒ 平台侧一次抖动就等价于
/// 「不过滤」，正是本仓反复禁止的「取不到限制读成不限制」（AGENTS 铁律「多租户」读侧断面）。
///
/// 具名包装 [`role_grant_is_consistent`] 是给「用户 ↔ 角色」这一对用的（名字即语义），
/// 「成员 ↔ 组」「绑定目标 ↔ 组」两对直接用本函数。**不要再另写一份 `==`**——
/// 同一句纪律写几遍就有几个严格度（AGENTS ㉘）。
pub fn grant_ends_match(left_tid: i64, right_tid: i64) -> bool {
    left_tid == right_tid
}

/// [`grant_ends_match`] 在「用户 ↔ 角色」这一对上的具名包装。
///
/// 为什么平台角色（`tenant_id = 0`）挂给租户用户也**不合法**（这条不是保守，是本仓既有定案）：
/// 角色的两条授权面都按**角色自己的租户**定义——`data_scope = 2`（自定义）指向
/// `sys_role_dept` 的部门集合、`sys_role_menu` 指向该租户菜单集合下的 perms；把它挂给另一租户
/// 的用户，等于让 A 租的部门集合与授权面参与 B 租用户的可见范围计算。
/// `sys_oauth_service` 的第三方自动注册路径早就按这条写（注释原文：「绝不回退平台角色以免跨租户
/// 引用」，取不到本租普通角色时宁可**不绑定**）；平台用户（`tenant_id = 0`）持平台角色是本式的
/// 特例（两侧同租），不受影响。
pub fn role_grant_is_consistent(user_tid: i64, role_tid: i64) -> bool {
    grant_ends_match(user_tid, role_tid)
}

/// 授权收敛计划里**单个槽位**的结局。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantSlot {
    /// 两端同租 ⇒ 原样保留该角色。
    Keep(i64),
    /// 跨租 ⇒ 换成**用户所在租户自己的**普通角色（id 由调用方解析，见
    /// `service::sys_tenant_service::resolve_default_role_for_tenant`）。
    ConvergeToTenantDefault,
}

/// [`plan_role_grant`] 的产出：三类结局**分开计数**，不得折叠。
///
/// 「角色查不到」与「角色不属于本租」的处置动作完全相反：前者是入参/数据问题
/// ⇒ 整批不执行并点名（b127/b130 的批量语义）；后者是授权语义问题 ⇒ 有合法收敛解，
/// 拦下来等于砍掉「给租户用户授角色」这项能力。折叠成一句话就让人去查错方向（AGENTS ⑨）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleGrantPlan {
    /// 与入参**同序**的槽位（入参须已由调用方去重）。
    pub slots: Vec<GrantSlot>,
    /// 入参里查无此角色的 id（按首次出现序）。
    pub missing: Vec<i64>,
    /// 因跨租被收敛掉的**原始**角色 id（按首次出现序）——记原 id 不记新 id，
    /// 否则日志里"授权收敛到了哪个档位"会被当成用户原本要的那个。
    pub converged: Vec<i64>,
}

impl RoleGrantPlan {
    /// 是否一个字都不必改（零缺失且全部同租）。
    pub fn is_noop(&self) -> bool {
        self.missing.is_empty()
            && self
                .slots
                .iter()
                .all(|slot| matches!(slot, GrantSlot::Keep(_)))
    }
}

/// 人工授权入口的**收敛规划**（纯函数，b153 项 1）。
///
/// 为什么不"一律拒绝"：本仓的角色面里，租户自己的普通角色**可能尚未创建**（只有
/// OAuth 自动建号那条通道会按需创建它），而平台用户/租户用户在管理端能选到的角色列表
/// 含平台角色。一刀切拒绝会让「平台管理员给租户新建用户并授普通角色」这条路
/// 结构上永远走不通（b153 权威轮 main F69 实测），而项目定位禁止"收益低就砍功能"。
/// 收敛到**本租普通角色**同时满足两侧：不产生跨租户角色引用（与
/// `role_grant_is_consistent` 同一条判据）、不越权（普通角色而非管理员角色）、
/// 能力仍齐（用户拿到角色，且这条授权在下一次保存时把存量脏关联一并修好）。
///
/// `known` 是 `role_id → tenant_id` 的一次批查结果（含软删行，语义同
/// `SysUserServiceImpl::ensure_roles_match_user_tenant` 的旧实现）。
pub fn plan_role_grant(
    user_tid: i64,
    role_ids: &[i64],
    known: &std::collections::BTreeMap<i64, i64>,
) -> RoleGrantPlan {
    let mut slots = Vec::with_capacity(role_ids.len());
    let mut missing = Vec::new();
    let mut converged = Vec::new();
    for id in role_ids {
        match known.get(id) {
            None => missing.push(*id),
            Some(role_tid) => {
                if role_grant_is_consistent(user_tid, *role_tid) {
                    slots.push(GrantSlot::Keep(*id));
                } else {
                    slots.push(GrantSlot::ConvergeToTenantDefault);
                    converged.push(*id);
                }
            }
        }
    }
    RoleGrantPlan {
        slots,
        missing,
        converged,
    }
}

/// 把计划落成实际要写入的角色 id：`Keep` 原样、`Converge` 换成解析到的本租默认角色，
/// 再按首次出现序去重（多个跨租槽位必然收敛到同一个 id）。
pub fn apply_grant_plan(plan: &RoleGrantPlan, tenant_default_role_id: i64) -> Vec<i64> {
    let ids = plan
        .slots
        .iter()
        .map(|slot| match slot {
            GrantSlot::Keep(id) => *id,
            GrantSlot::ConvergeToTenantDefault => tenant_default_role_id,
        })
        .collect::<Vec<_>>();
    crate::common::batch_ids::dedupe_preserving_order(&ids)
}

// ==================== §27.13.1/§27.13.4「表 → 过滤接入」矩阵与授予前门禁 ====================

/// 租户表读路径的过滤接入档位（§27.13.1 矩阵的代码侧登记口径）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TenantFilterTier {
    /// 已接：列表/分页等集合读路径带租户过滤（或按主体键精确收窄，语义等价）。
    Covered,
    /// 未接：表带 `tenant_id` 列但集合读路径未过滤 ⇒ 其 perms **不得**授予租户角色，
    /// 否则形成"先授菜单后补过滤"的跨租户读窗口。
    Tier2,
}

/// perms 前缀 → (承载表, 档位)。与
/// `docs/optimization/tier2-filter-matrix-2026-09-25.md` 同步维护（单测保证双向一致）。
///
/// 说明：仅登记"有菜单面（可由角色授权触达）"的租户表；无菜单面的表
/// （`sys_oauth_consent` / `sys_oauth_user` / `sys_user_pref` 等，仅按主体键查询）
/// 见矩阵文档"按主体键收窄"一节。
pub const TENANT_FILTER_MATRIX: &[(&str, &str, TenantFilterTier)] = &[
    ("system:user:", "sys_user", TenantFilterTier::Covered),
    ("system:dept:", "sys_dept", TenantFilterTier::Covered),
    ("system:role:", "sys_role", TenantFilterTier::Covered),
    ("system:post:", "sys_post", TenantFilterTier::Covered),
    ("system:config:", "sys_config", TenantFilterTier::Covered),
    (
        "system:dict:",
        "sys_dict_type/sys_dict_data",
        TenantFilterTier::Covered,
    ),
    ("system:notice:", "sys_notice", TenantFilterTier::Covered),
    (
        "system:msg:",
        "sys_msg_template/sys_msg_channel/sys_msg_send_log",
        TenantFilterTier::Covered,
    ),
    (
        "system:report:",
        "sys_report/sys_report_sub",
        TenantFilterTier::Covered,
    ),
    (
        "system:webHook:",
        "sys_web_hook/sys_web_hook_log",
        TenantFilterTier::Covered,
    ),
    ("system:task:", "sys_task", TenantFilterTier::Covered),
    (
        "system:flow:",
        "sys_flow_task/sys_flow_log",
        TenantFilterTier::Covered,
    ),
    (
        "flow:definition:",
        "flow_definition",
        TenantFilterTier::Covered,
    ),
    (
        "report:",
        "report_dataset/report_dashboard",
        TenantFilterTier::Covered,
    ),
    (
        "system:scimgroup:",
        "sys_scim_group",
        TenantFilterTier::Covered,
    ),
    ("system:pat:", "sys_pat", TenantFilterTier::Covered),
    ("monitor:pat:", "sys_pat", TenantFilterTier::Covered),
    (
        "monitor:job:",
        "sys_job/sys_job_log",
        TenantFilterTier::Covered,
    ),
    (
        "monitor:operlog:",
        "sys_oper_log",
        TenantFilterTier::Covered,
    ),
    (
        "monitor:logininfor:",
        "sys_logininfor",
        TenantFilterTier::Covered,
    ),
    (
        "monitor:frontendError:",
        "sys_frontend_error",
        TenantFilterTier::Covered,
    ),
    (
        "monitor:dashboard:",
        "sys_user/sys_role/sys_oper_log/sys_logininfor/redis online:*",
        TenantFilterTier::Covered,
    ),
    (
        "monitor:online:",
        "redis online:* (OnlineSession)",
        TenantFilterTier::Covered,
    ),
    (
        "system:tenant:domain:",
        "sys_tenant_domain",
        TenantFilterTier::Covered,
    ),
    (
        "system:tenant:",
        "sys_tenant/sys_tenant_package",
        TenantFilterTier::Covered,
    ),
    (
        "system:tenantMenu:",
        "sys_tenant_menu",
        TenantFilterTier::Covered,
    ),
    ("system:backup:", "sys_backup_log", TenantFilterTier::Tier2),
    // 以下三条为批七十四 B3 反向对账补登记：**判据不变，只补事实源**——
    // 三条的集合读路径早已按 `tenant_scope`/`operator_tid` 收窄（逐条实测见台账 §3.1），
    // 此前只是没写进矩阵，导致"矩阵里没有 ⇒ 归类不明"的审计盲区。
    (
        "system:dataRule:",
        "sys_data_rule",
        TenantFilterTier::Covered,
    ),
    (
        "system:audit-change:",
        "sys_audit_change",
        TenantFilterTier::Covered,
    ),
    (
        "system:oauth:client:",
        "sys_oauth_client",
        TenantFilterTier::Covered,
    ),
];

/// 查表：按最长前缀匹配返回 (承载表, 档位)（`system:tenant:domain:` 等更长前缀优先）。
pub fn tenant_filter_lookup(perms: &str) -> Option<(&'static str, TenantFilterTier)> {
    TENANT_FILTER_MATRIX
        .iter()
        .filter(|(prefix, _, _)| perms.starts_with(prefix))
        .max_by_key(|(prefix, _, _)| prefix.len())
        .map(|(_, table, tier)| (*table, *tier))
}

/// **有 `tenant_id` 但不在 [`TENANT_FILTER_MATRIX`] 的表**（b480）。
///
/// # 为什么需要这份台账
///
/// `TENANT_FILTER_MATRIX` 只登记**有菜单面**的表（可由角色授权触达）——那才是
/// `is_grantable_perm` 需要裁决的对象。但仓里还有一批表**带 `tenant_id` 却无菜单面**：
/// 它们由服务内部按主体键（`user_id` / `client_id` / 录制 id）精确查询，
/// 语义上等价于租户隔离，因此不需要出现在矩阵里。
///
/// 问题在于：**「哪些表属于这一类」此前只写在文档里**
/// （`docs/optimization/tier2-filter-matrix-2026-09-25.md` §4，且只列了 7 张）。
/// b480 实测：48 张带 `tenant_id` 的表里，13 张不在矩阵，其中 **10 张连文档都没登记**。
///
/// 更关键的是：文档登记**改动代码时不会红**。新增一张带 `tenant_id` 但集合读漏过滤的表，
/// 矩阵不会变、文档不会变、判据不会红——这正是 b478/b479 反复修的同一形态
/// （"承诺写在文档里，没有生效路径"）。
///
/// # 判据
///
/// `every_tenant_id_table_is_either_matrixed_or_registered`：
/// ① 带 `tenant_id` 的表必须在矩阵里，或在本台账登记；
/// ② 本台账登记的表**不得**同时在矩阵里（两份台账说不一样的话）；
/// ③ 每条登记必须写 `why` + `read_path`（可核对的具体函数名，不是"仅按主体键查询"这种空话）。
///
/// # 与 `TENANT_SURFACE_LEDGER` 的分工（别混）
///
/// | 台账 | 覆盖 | 判据问题 |
/// |---|---|---|
/// | [`TENANT_SURFACE_LEDGER`] | **无** `tenant_id` 的表 | "这张表凭什么不需要 `tenant_id`" |
/// | 本台账 | **有** `tenant_id` 但**不在矩阵**的表 | "这张表凭什么不进授权矩阵" |
///
/// 两张表的并集 + 矩阵 = 全库所有表，可双向对账（见判据 ①）。
pub struct TenantIdOffMatrixEntry {
    /// 表名（与实体 `table_name` 一致）
    pub table: &'static str,
    /// **为什么不需要进授权矩阵**。必须说明它无菜单面（租户不可经角色授权触达）。
    pub why: &'static str,
    /// **具体读路径收窄键**：点名函数名或列名，供人工核对。
    ///
    /// 写"仅按主体键查询"这种话不够——换成"`find_by_user_id` 按 user_id"才能核对。
    pub read_path: &'static str,
}

/// 有 `tenant_id` 但**不在**授权矩阵的表（b480）。判据见
/// `tests::every_tenant_id_table_is_either_matrixed_or_registered`。
///
/// 维护约定：新增带 `tenant_id` 的表时——
/// - 若它有菜单面 ⇒ **必须**进 `TENANT_FILTER_MATRIX`（否则授权越权或假入口）；
/// - 若它无菜单面（仅服务内部按主体键查询）⇒ **必须**在此登记并写清 `read_path`。
///
/// 两条路都不走的表会让判据红。
pub const TENANT_ID_OFF_MATRIX: &[TenantIdOffMatrixEntry] = &[
    // ===== flow 文档族：按租户 + data_scope 双层过滤，但无独立菜单面 =====
    // （菜单入口在 `flow:definition:`，文档表随主表一起授权，不单独设 perms）
    TenantIdOffMatrixEntry {
        table: "flow_demo_doc",
        why: "流程文档附属表：无独立菜单面（入口在 flow:definition:），随主流程定义一起授权",
        read_path: "`find_all_page(tenant_scope, data_scope)` —— 租户 + 操作者数据范围双层过滤",
    },
    TenantIdOffMatrixEntry {
        table: "flow_graph_doc",
        why: "流程图形文档：无独立菜单面，随 flow_demo_doc 一起读",
        read_path: "随 `flow_demo_doc::find_all_page` 的租户范围一起收取（同一次查询的关联行）",
    },
    // ===== 通知已读：按 (notice_id, user_id) 复合键，user_id 全局唯一 =====
    TenantIdOffMatrixEntry {
        table: "sys_notice_read",
        why: "通知已读记录：无独立菜单面（入口在 system:notice:），且读路径按 user_id 精确收窄",
        read_path: "`Column::TenantId.eq(tid)` 显式过滤（`repository/sys_notice_read.rs:296`）+ 按 (notice_id, user_id)",
    },
    // ===== OAuth 族：provider 是平台级第三方登录配置 =====
    TenantIdOffMatrixEntry {
        table: "sys_oauth_provider",
        why: "第三方登录 provider 配置：无独立菜单面（入口在 system:oauth:），租户不直连",
        read_path: "`Column::TenantId.eq(...)` 过滤（`repository/sys_oauth_provider.rs`）",
    },
    TenantIdOffMatrixEntry {
        table: "sys_oauth_consent",
        why: "OAuth 授权同意记录：有 tenant_id 但无菜单面，按 (user_id, client_id) 精确收窄",
        read_path: "`find_by_user_client` / `find_by_user` / `user_ids_by_client`（client_id 全局唯一）",
    },
    TenantIdOffMatrixEntry {
        table: "sys_oauth_user",
        why: "OAuth 第三方身份绑定：无菜单面，按 provider 身份键 / user_id 精确收窄",
        read_path: "`find_by_provider_identity` / `find_by_user_id`",
    },
    // ===== 录制族：按操作者主体键，无菜单面的跨角色访问 =====
    TenantIdOffMatrixEntry {
        table: "sys_op_recording",
        why: "操作录制主体：菜单入口在 tool:recording:，但录制本身按创建者主体键查询",
        read_path: "`Column::TenantId.eq(t)` + 按录制 id（`repository/op_recording.rs:91/186/236`）",
    },
    TenantIdOffMatrixEntry {
        table: "sys_op_recording_run",
        why: "录制回放运行记录：无独立菜单面，按录制 id 关联读取",
        read_path: "`RunColumn::TenantId.eq(tid)`（`repository/op_recording.rs:570/643`）",
    },
    TenantIdOffMatrixEntry {
        table: "sys_op_recording_step",
        why: "录制步骤：无独立菜单面，按录制 id 关联读取",
        read_path: "`StepColumn::TenantId.eq(t)`（`repository/op_recording.rs:482`）",
    },
    TenantIdOffMatrixEntry {
        table: "sys_recording_command",
        why: "快捷命令：无独立菜单面，按录制/命令 id 关联读取",
        read_path: "`Column::TenantId.eq(...)`（`repository/recording_command.rs`，3 处）",
    },
    // ===== 报表看板：租户 + 共享标记 =====
    TenantIdOffMatrixEntry {
        table: "sys_report_board",
        why: "报表看板：无独立菜单面（入口在 system:report:），含租户内共享语义",
        read_path: "`Column::TenantId.eq(tid)` + 共享标记（`service/sys_report_board_service.rs:696`）",
    },
    // ===== 用户附属：按 user_id 精确收窄 =====
    TenantIdOffMatrixEntry {
        table: "sys_user_credential",
        why: "用户凭据（passkey/TOTP）：无菜单面，按 user_id 精确收窄",
        read_path: "`Column::TenantId.eq(tenant_id)`（`repository/sys_user_credential.rs:52/68/146/171`）+ user_id",
    },
    TenantIdOffMatrixEntry {
        table: "sys_user_pref",
        why: "用户偏好：无菜单面，按 user_id 精确收窄",
        read_path: "`find_by_user_id` / `find_by_user_ids`",
    },
];

/// 判断 perms 是否**可授予**给租户角色/平台普通角色（原则 B 的统一判定，单一事实源）。
///
/// 不可授予的两种情况：
/// ① 平台专属能力前缀（[`is_platform_only_perm`]）——授了即"菜单可见但请求 403"；
/// ② 命中 tier2（表带 `tenant_id` 列但集合读路径未接过滤）——授了即形成跨租户读窗口。
///
/// 三条写入路径共用本判定，保证语义一致（§27.13.4）：
/// - 角色授权（用户主动授予）：[`ensure_menu_filter_coverage`] → 命中即 **拒绝**；
/// - 租户初始化复制平台角色菜单：命中即 **剔除**（否则复制即造出假入口）；
/// - 套餐变更收敛：命中即 **移除**（不只按白名单收敛）。
///
/// 平台角色（tid = 0）不在此判定范围，由调用方按 `effective_tid` 早退。
pub fn is_grantable_perm(perms: &str) -> bool {
    if is_platform_only_perm(perms) {
        return false;
    }
    !matches!(
        tenant_filter_lookup(perms),
        Some((_, TenantFilterTier::Tier2))
    )
}

/// 授予前门禁（§27.13.4）：校验待授予租户角色的 perms 是否可授予。
///
/// 返回 `Err(perms)` 即首个不可授予项，两种情况见 [`is_grantable_perm`]
/// （① 平台专属能力前缀；② 命中 tier2 表，防"先授菜单后补过滤"）。
///
/// 平台角色（operator tid = 0）不调用本门禁，由调用方按 `effective_tid` 早退。
pub fn ensure_menu_filter_coverage<'a>(
    perms_list: impl IntoIterator<Item = &'a str>,
) -> Result<(), &'a str> {
    for perms in perms_list {
        if !is_grantable_perm(perms) {
            return Err(perms);
        }
    }
    Ok(())
}

/// 构造 `perms LIKE <占位符>` 的 SQL 片段（**集中生成，禁止各调用点手拼**）。
///
/// ⚠️ **2026-09-26 事故与教训**：`initialize::ensure_tenant_role_menu_governance` 原实现只把
/// 占位符拼成 `? OR ? OR …`（**漏写 `perms LIKE`**），生成的 SQL 退化为
/// `SELECT menu_id FROM sys_menu WHERE ? OR ? OR …`——字符串常量在 SQLite 布尔上下文中恒为假
/// ⇒ 子查询返回空集 ⇒ `DELETE` 影响 0 行 ⇒ **存量库的平台专属菜单治理从未生效**（且因日志只在
/// `rows_affected() > 0` 时打印而完全静默；实测 role2 仍持 13 个平台专属菜单，含 3800/3802）。
/// 故把该片段的生成收敛到此函数，并由单测 `perms_like_clause_always_has_column` 锁死"必带列名"。
///
/// - `ph(i)`：第 i 个（**1 起**）占位符文本，由调用方按方言提供（Postgres `$i`，其余 `?`）。
pub fn perms_like_clause<F>(prefixes: &[&str], ph: F) -> String
where
    F: Fn(usize) -> String,
{
    prefixes
        .iter()
        .enumerate()
        .map(|(idx, _)| format!("perms LIKE {}", ph(idx + 1)))
        .collect::<Vec<_>>()
        .join(" OR ")
}

/// 按 tenant_id 分组（升序），供后台批量任务"逐组带 tid 上下文执行"。
///
/// 语义：后台任务（WebHook 事件分发 / 报表订阅推送等）**不得**跨租户批量触达，
/// 必须先按租户分组，再对每一组以该组 tid 为上下文独立执行（生成/投递上下文携带该组 tid）。
pub fn group_by_tenant<T>(items: Vec<T>, key: impl Fn(&T) -> i64) -> Vec<(i64, Vec<T>)> {
    let mut map: std::collections::BTreeMap<i64, Vec<T>> = std::collections::BTreeMap::new();
    for item in items {
        let tid = key(&item);
        map.entry(tid).or_default().push(item);
    }
    map.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tenant_scope() {
        assert_eq!(tenant_scope(0), None, "平台管理员不过滤");
        assert_eq!(tenant_scope(5), Some(5), "租户用户按 tid 过滤");
    }

    #[test]
    fn test_tenant_allowed() {
        assert!(tenant_allowed(0, 7), "平台管理员可操作任意租户资源");
        assert!(tenant_allowed(5, 5), "本租户资源可操作");
        assert!(!tenant_allowed(5, 7), "跨租户资源拒绝");
    }

    /// 授权一致性判据与操作者判据**必须可区分**（b153 项 1）。
    ///
    /// 关键一条：`tenant_allowed(0, 7)` 为真而 `role_grant_is_consistent(0, 7)` 为假——
    /// 平台操作者不能碰的从来不是「这条授权」，而是「这次改写能不能替别的租户落授权」。
    /// 拿前者当读侧过滤，平台侧读到的就是「全不过滤」，那正是本仓禁止的失效形态。
    #[test]
    fn role_grant_consistency_is_stricter_than_operator_permission() {
        assert!(role_grant_is_consistent(5, 5), "同租户授权合法");
        assert!(
            role_grant_is_consistent(0, 0),
            "平台用户持平台角色（同租特例）"
        );
        assert!(
            !role_grant_is_consistent(5, 7),
            "他租户角色不得参与本租用户的权限计算"
        );
        assert!(
            !role_grant_is_consistent(5, 0),
            "平台角色不得挂给租户用户（`sys_oauth_service` 已按这条写）"
        );
        assert!(
            !role_grant_is_consistent(0, 5),
            "反向同理：租户角色不得挂给平台用户"
        );
    }

    /// 两条判据不得被「统一」成一个：这条断言专门钉住「只有平台+同租这一格是重合的」。
    #[test]
    fn the_two_predicates_differ_exactly_on_the_platform_side() {
        let operator_allows = |t: i64| tenant_allowed(0, t);
        let grant_ok = |t: i64| role_grant_is_consistent(0, t);
        assert!(operator_allows(0) && grant_ok(0), "平台+平台：两侧都放行");
        assert!(
            operator_allows(7) && !grant_ok(7),
            "平台操作者能改这条资源，不代表这条授权合法"
        );
    }

    /// 一致性判据**只有一个实现**：具名包装必须逐格等于 `grant_ends_match`。
    /// 立的形状是 AGENTS ㉘——同一句纪律写几遍就有几个严格度；本仓有三对使用面
    /// （用户↔角色、成员↔组、绑定目标↔组），任何一格自己内联 `==` 都会成为第四份实现。
    #[test]
    fn the_named_wrapper_and_the_base_judge_agree_on_every_pair() {
        let sides = [-1_i64, 0, 5, 7];
        for a in sides {
            for b in sides {
                assert_eq!(
                    role_grant_is_consistent(a, b),
                    grant_ends_match(a, b),
                    "({a},{b}) 两侧不一致 ⇒ 有人另写了一份判据"
                );
            }
        }
    }

    // ==================== b153 项 1：授权收敛规划（纯函数）的方向全覆盖 ====================

    fn known(pairs: &[(i64, i64)]) -> std::collections::BTreeMap<i64, i64> {
        pairs.iter().copied().collect()
    }

    /// 六个方向逐一钉死：同租保留（① ②）、跨租收敛（③ ④ ⑤）、查无此角色（⑥）。
    /// 「一律保留」与「一律收敛」两种坏实现各自只会红其中几条，互不顶班；
    /// 「把缺失也当成收敛」则红在 ⑥——那正是让人去"换角色"而不是查数据的错方向。
    #[test]
    fn plan_role_grant_covers_every_direction() {
        // 平台普通角色 = 2（tenant 0）；租户 5 自己的普通角色 = 11；租户 7 的角色 = 21
        let map = known(&[(2, 0), (11, 5), (21, 7)]);

        // ① 平台用户 + 平台角色 ⇒ 保留（两侧同租，这是判据的特例而不是例外）
        let p = plan_role_grant(0, &[2], &map);
        assert_eq!(
            p.slots,
            vec![GrantSlot::Keep(2)],
            "① 平台用户持平台角色必须原样保留（收敛它就是无谓改写）"
        );
        assert!(
            p.is_noop(),
            "① 没有任何改写时计划必须是空操作，否则每次保存都白跑一次角色解析"
        );

        // ② 租户用户 + 本租角色 ⇒ 保留
        let p = plan_role_grant(5, &[11], &map);
        assert_eq!(
            p.slots,
            vec![GrantSlot::Keep(11)],
            "② 本租授权不得被「收敛」成别的东西"
        );
        assert!(p.is_noop(), "② 合法授权必须零改写");

        // ③ 租户用户 + 平台角色（b153 权威轮 main F69 的真实形状）⇒ 收敛
        let p = plan_role_grant(5, &[2], &map);
        assert_eq!(
            p.slots,
            vec![GrantSlot::ConvergeToTenantDefault],
            "③ 跨租引用必须收敛到本租普通角色，而不是原样落库"
        );
        assert_eq!(
            p.converged,
            vec![2],
            "③ 收敛明细必须记**原始**角色 id；记成新 id 就看不出用户原本要什么"
        );
        assert!(!p.is_noop(), "③ 有收敛的计划不得读成空操作");

        // ④ 租户用户 + 他租角色 ⇒ 同样收敛
        let p = plan_role_grant(5, &[21], &map);
        assert_eq!(
            p.slots,
            vec![GrantSlot::ConvergeToTenantDefault],
            "④ 他租角色同样不能挂给本租用户"
        );
        assert_eq!(p.converged, vec![21], "④ 收敛明细必须点名那个他租角色");

        // ⑤ 反方向（他租角色 → 平台用户）⇒ 同等处理：判据不分方向
        let p = plan_role_grant(0, &[11], &map);
        assert_eq!(
            p.slots,
            vec![GrantSlot::ConvergeToTenantDefault],
            "⑤ 只拦「租户用户拿平台角色」而放行反方向，等于留着一条对称的脏写法"
        );

        // ⑥ 查无此角色 ⇒ 只进 missing，不进 slots，也不进 converged
        let p = plan_role_grant(5, &[99], &map);
        assert!(
            p.slots.is_empty(),
            "⑥ 缺失的角色不得出现在写入集合里（当成同租保留就是凭空授权）"
        );
        assert_eq!(
            p.missing,
            vec![99],
            "⑥ 缺失必须点名，需要的动作是查入参/数据"
        );
        assert!(
            p.converged.is_empty(),
            "⑥ 缺失不是收敛：两类结局折叠就没人去查数据"
        );
        assert!(!p.is_noop(), "⑥ 有缺失的计划必须判红，不是空操作");
    }

    /// 混合批：保留位与收敛位**同序共存**，缺失位单独点名。
    #[test]
    fn plan_role_grant_keeps_slot_order_and_separates_missing() {
        let map = known(&[(2, 0), (11, 5), (21, 7)]);
        let p = plan_role_grant(5, &[2, 99, 11, 21], &map);
        assert_eq!(
            p.slots,
            vec![
                GrantSlot::ConvergeToTenantDefault,
                GrantSlot::Keep(11),
                GrantSlot::ConvergeToTenantDefault,
            ],
            "槽位必须与入参同序：写入集合按它落成，乱序就是把 A 的授权写到 B 上"
        );
        assert_eq!(p.missing, vec![99]);
        assert_eq!(p.converged, vec![2, 21]);
        assert_eq!(
            p.slots.len() + p.missing.len(),
            4,
            "每个入参必须恰好落进一个槽位或缺失集合（既不重复计数也不静默丢弃）"
        );
    }

    /// 收敛槽位由调用方解析出本租默认角色后填入；多个跨租槽位必然收敛到同一个 id ⇒ 再去重。
    #[test]
    fn apply_grant_plan_fills_converged_slots_and_dedupes() {
        let map = known(&[(2, 0), (3, 0), (11, 5), (21, 7)]);
        let p = plan_role_grant(5, &[2, 11, 3, 21], &map);
        assert_eq!(
            apply_grant_plan(&p, 11),
            vec![11],
            "两个平台角色 + 一个他租角色全部收敛到本租 11，并与本来就在列表里的 11 合成一条"
        );

        // 对照组：全 Keep 的批一个 id 都不动，顺序保持——「拿默认角色顶掉一切」在这里红
        let same = plan_role_grant(5, &[11, 12], &known(&[(11, 5), (12, 5)]));
        assert_eq!(
            apply_grant_plan(&same, 999),
            vec![11, 12],
            "全部同租时不得被默认角色改写"
        );

        // 空输入 ⇒ 空写入，且 `is_noop` 为真（调用方据此连角色解析都省掉）
        let empty = plan_role_grant(5, &[], &map);
        assert!(
            empty.is_noop() && apply_grant_plan(&empty, 11).is_empty(),
            "空授权必须既是空操作也落不成任何角色"
        );
    }

    // ==================== b153 项 1（台账 b152 N-152-C）：两侧实现形状锁 ====================
    //
    // 这条判据有**两份**实现：Rust 侧（`grant_ends_match` / `role_grant_is_consistent`）与
    // SQL 侧（`SysMenuRepository::find_by_user_id` 里的 `AND r.tenant_id = su.tenant_id`）。
    // 不能合并成一份的原因是 DB-21：按用户取菜单是 `getRouters` 热路径，单次 JOIN 是刻意的
    // （退回"先取角色再两跳"是性能回归，AGENTS D.11）。所以这里的锁只判一件事：
    // **两支 SQL 都带着谓词，且每个 Rust 侧消费点都还接在判据上**。
    // 「两份实现会不会算出不同结果」由集成用例 `data_scope_tenant` 判**用户真的看得见什么**
    // 来兜住，而不是由这里的文本匹配兜住。

    /// SQL 侧：按用户取菜单的那一支的识别锚点。
    const MENU_SQL_BRANCH: &str = "WHERE ur.user_id =";
    /// SQL 侧：谓词本身（折叠空白后的形态）。
    const MENU_SQL_PREDICATE: &str = "r.tenant_id = su.tenant_id";

    /// 取「折叠视图」里每一支按用户取菜单的 SQL，返回（支数，缺谓词的支号）。
    ///
    /// 支尾取「下一支锚点」与 raw string 结束符 `"#` 里**更早**的那个：谓词必须写在**本支
    /// SQL 之内**。不这么切的后果是真实缺陷形状打不中——把谓词从某一支删掉、只要它在文件
    /// 别处（另一支、或下一支的 SQL 里）还出现一次，`text.contains(..)` 就恒成立。
    /// 真实树与合成夹具走**同一个函数**（㉘：两份实现必漂）。
    fn menu_sql_predicate_scan(text: &str) -> (usize, Vec<usize>) {
        let mut branches = 0usize;
        let mut missing = Vec::new();
        let mut rest = text;
        while let Some(pos) = rest.find(MENU_SQL_BRANCH) {
            branches += 1;
            let tail = &rest[pos + MENU_SQL_BRANCH.len()..];
            let end = match (tail.find("\"#"), tail.find(MENU_SQL_BRANCH)) {
                (Some(a), Some(b)) => a.min(b),
                (Some(a), None) => a,
                (None, Some(b)) => b,
                (None, None) => tail.len(),
            };
            if !tail[..end].contains(MENU_SQL_PREDICATE) {
                missing.push(branches);
            }
            rest = tail;
        }
        (branches, missing)
    }

    /// 接线反查的**计数**形态：锚点在视图里出现 `< at_least` 次即给出可行动文案。
    ///
    /// 为什么不写"文件里出现过一次就算接上"（b134(c) 的同一课）：一个判据有多个消费点时，
    /// 撤掉其中一处、另一处仍满足"存在"，于是门禁照常绿而实际少了一条腿。
    fn wiring_gaps(text: &str, anchor: &str, at_least: usize) -> Option<String> {
        let n = text.matches(anchor).count();
        if n >= at_least {
            return None;
        }
        Some(format!("锚点「{anchor}」实际 {n} 处 / 至少 {at_least} 处"))
    }

    /// 生产码视图（`src/**` 全量）里的锚点计数口径：只看 `Comments::Drop` 之后的行。
    /// 抽出来是为了让"注释里提一句不算接线"这条反证与真实树用同一把尺。
    fn squeezed_lines(text: &str) -> String {
        crate::common::prod_scan::normalize(
            text,
            &crate::common::prod_scan::Scan {
                comments: crate::common::prod_scan::Comments::Drop,
                ..Default::default()
            },
        )
        .join(" ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
    }

    #[test]
    fn sys_menu_sql_carries_the_tenant_predicate() {
        let menu = crate::common::prod_scan::squeezed_prod_view("src/repository/sys_menu.rs");
        let (branches, missing) = menu_sql_predicate_scan(&menu);
        // 支数下限是"输入没坏"的自证：改名/搬文件让锚点一个都取不到时，缺谓词集合也是空的，
        // 于是"扫不到"与"干净"逐字节同形（前言 ⑥）。当前实测两支（MySQL 占位符 `?` + 通用 `$1`）。
        assert!(
            branches >= 2,
            "按用户取菜单的 SQL 只取到 {branches} 支（应至少两支）⇒ 采集面坏了，\
             本条判据的『缺谓词 0』不成立，不得当作通过"
        );
        assert!(
            missing.is_empty(),
            "SQL 侧少了租户一致性谓词 `{MENU_SQL_PREDICATE}` 的支号：{missing:?}（共 {branches} 支）\
             ——脏 `sys_user_role` 关联会照常下发他租菜单与 perms"
        );
    }

    /// Rust 侧：判据的每一个消费点都必须**还在**（按文件计数，不按"文件里提过一句"）。
    /// 下限由实测给出（b153 落地当轮）：
    /// `sys_role.rs` 读侧 1 / `sys_user_service.rs` 三个授权入口 + 规划器 + 落地器各 1 /
    /// `sys_role_service.rs` 批量授权（**刻意保持拒绝**：换角色等于换掉操作对象）1 /
    /// `scim_group_service.rs` 成员与双向绑定 4 / `sys_flow_service.rs` 审批人解析（第三条读侧）1。
    ///
    /// 锚点形状有两条约束，方向相反，都承重：
    /// ① **不得写完整的 `self.名字(`**——`cargo fmt` 会把长调用折成 `self` 换行 `.名字(`，
    ///    按完整字面量匹配就会**因为排版而失配**（b140(e) 那把"格式无关"的尺在锚点侧的断面）；
    /// ② **不得写裸的 `名字(`**——函数**定义**那一行自己就把计数顶住，删掉一个调用点照常绿
    ///    （⑤b 专门钉这一支）。带前导点的末段形状同时满足两条。
    #[test]
    fn every_rust_side_consumer_stays_wired_to_the_grant_predicate() {
        let table: &[(&str, &str, usize)] = &[
            ("src/repository/sys_role.rs", "role_grant_is_consistent(", 1),
            (
                "src/service/sys_user_service.rs",
                ".converge_roles_to_user_tenant(",
                3,
            ),
            (
                "src/service/sys_user_service.rs",
                "tenant::plan_role_grant(",
                1,
            ),
            (
                "src/service/sys_user_service.rs",
                "tenant::apply_grant_plan(",
                1,
            ),
            (
                "src/service/sys_role_service.rs",
                "role_grant_is_consistent(",
                1,
            ),
            ("src/service/scim_group_service.rs", "grant_ends_match(", 4),
            ("src/service/sys_flow_service.rs", "grant_ends_match(", 1),
        ];
        let mut gaps = Vec::new();
        for (rel, anchor, at_least) in table {
            let view = crate::common::prod_scan::squeezed_prod_view(rel);
            if let Some(g) = wiring_gaps(&view, anchor, *at_least) {
                gaps.push(format!("{rel}：{g}"));
            }
        }
        assert!(
            gaps.is_empty(),
            "授权一致性判据的接线塌了（读侧或写侧少一条腿，跨租关联就能落库或生效）：{}",
            gaps.join("；")
        );
    }

    /// 上面两把锁的**可证伪性**：真实形状必须放行，缺陷形状必须被抓，且
    /// "谓词写在 SQL 之外"不得算数（否则删掉一支的谓词照样绿）。
    #[test]
    fn grant_predicate_lock_is_falsifiable_on_both_sides() {
        // 两支各写成一段，形状与真实文件同构（MySQL 用 `?`、通用用 `$1`）。
        let join = "INNER JOIN sys_user_role ur ON rm.role_id = ur.role_id";
        let pred = format!("AND {MENU_SQL_PREDICATE}");
        let branch1 = format!(
            "MySql => {{ r#\"SELECT m.* FROM sys_menu m {join} \
             WHERE ur.user_id = ? AND m.del_flag = '0' {pred} ORDER BY m.order_num ASC\"# }}"
        );
        let branch2 = format!(
            "_ => {{ r#\"SELECT m.* FROM sys_menu m {join} \
             WHERE ur.user_id = $1 {pred} ORDER BY m.order_num ASC\"# }}"
        );
        let ok = format!("let sql = match backend {{ {branch1} {branch2} }}");
        assert_eq!(
            menu_sql_predicate_scan(&squeezed_lines(&ok)),
            (2, Vec::new()),
            "① 合规形状必须恰好取出两支且零缺口（取到 0 支时的『零缺口』是假绿）"
        );

        // ② 第一支有、第二支没有 ⇒ 只点名第 2 支（两支互不顶班）
        let branch2_no_pred = branch2.replace(&pred, "");
        let one_missing = ok.replace(&branch2, &branch2_no_pred);
        assert_ne!(
            one_missing, ok,
            "② 夹具必须先证明第二支真的被改掉了，否则这条断言是空跑"
        );
        assert_eq!(
            menu_sql_predicate_scan(&squeezed_lines(&one_missing)),
            (2, vec![2]),
            "② 删掉一支的谓词必须被点名，且不牵连另一支"
        );

        // ③ 谓词写在 SQL **之外**（raw string 结束之后的代码里）⇒ 仍必须判缺
        let outside = format!(
            "let sql = r#\"SELECT * FROM sys_menu m WHERE ur.user_id = ?\"#;\n\
             // 注释里写了也没用\nlet _ = \"{pred}\";"
        );
        assert_eq!(
            menu_sql_predicate_scan(&squeezed_lines(&outside)).1,
            vec![1],
            "③ 谓词出现在本支 SQL 之外不得洗白这一支（否则删谓词照样绿）"
        );
        // ④ 锚点整体取不到（改名/搬走）⇒ 支数为 0，由支数下限那条判红，不得读成"没有问题"
        assert_eq!(
            menu_sql_predicate_scan("fn unrelated() {}").0,
            0,
            "④ 一支都没取到必须报 0，交给下限闸"
        );

        // ⑤ 计数型接线反查：少一处必须点名并打出两个数（"实际 N / 至少 M"）。
        //    夹具用**当前生产锚点**的形状（改函数名时这条必须跟着改，否则它测的是旧名字）。
        let three = ".converge_roles_to_user_tenant(a); .converge_roles_to_user_tenant(b); \
                     .converge_roles_to_user_tenant(c);";
        assert!(
            wiring_gaps(three, ".converge_roles_to_user_tenant(", 3).is_none(),
            "⑤ 夹具自身必须先证明三处都满足，否则后面的『少一处必红』是空跑"
        );
        let two = three.replace(".converge_roles_to_user_tenant(c);", "");
        assert_ne!(
            two, three,
            "⑤ 夹具必须真的被改掉一处，否则断言的是自己的算术"
        );
        let gap = wiring_gaps(&two, ".converge_roles_to_user_tenant(", 3)
            .expect("⑤ 少一个调用点必须判缺口，不是\"文件里出现过就算接上\"");
        assert!(
            gap.contains("实际 2 处") && gap.contains("至少 3 处"),
            "⑤ 缺口文案必须打出实测数与要求数：{gap}"
        );

        // ⑤b 函数**定义**那一行不得算作接线（否则删掉一个调用点仍被定义顶住 ⇒ 恒绿）。
        let def_only = "async fn converge_roles_to_user_tenant(a: i64) -> i64 { a }";
        assert_eq!(
            def_only.matches("converge_roles_to_user_tenant(").count(),
            1,
            "⑤b 正控：裸名形状**确实**命中定义行 ⇒ 证明『带前导点』这一维是承重的，不是巧合"
        );
        assert!(
            wiring_gaps(def_only, ".converge_roles_to_user_tenant(", 3).is_some(),
            "⑤b 只有定义、零调用点时必须判缺口"
        );

        // ⑤c 排版换行（`self` 与 `.名字(` 分居两行）经折叠视图后必须照常计数——
        //    这一支专门钉上一把锁的约束①：锚点若写成完整字面量，`cargo fmt` 一折行
        //    真实树就当场红（红在排版上而不是红在代码上，b140(e) 的同一课）。
        let broken = "let x = self\n    .converge_roles_to_user_tenant(t, ids)\n    .await?;";
        let broken_view = squeezed_lines(broken);
        assert!(
            wiring_gaps(&broken_view, ".converge_roles_to_user_tenant(", 1).is_none(),
            "⑤c 换行折叠后的调用必须算作接线：{broken_view}"
        );
        assert!(
            wiring_gaps(&broken_view, "self.converge_roles_to_user_tenant(", 1).is_some(),
            "⑤c 对照组：完整字面量在这份输入上确实打不中 ⇒ 锚点形状不是随便选的：{broken_view}"
        );

        // ⑥ 只在注释里出现 ⇒ 折叠视图里一个都不剩（"写了没接线=没写"的反面）
        let only_comment = "// TODO 这里应该调 grant_ends_match(grant_ends_match(\nfn f() {}";
        assert!(
            wiring_gaps(&squeezed_lines(only_comment), "grant_ends_match(", 1).is_some(),
            "⑥ 注释里提到判据不得算作接线"
        );
    }

    #[test]
    fn test_eval_tenant_runtime_state() {
        // 键缺失 → Active（事实源为库表）
        assert_eq!(
            eval_tenant_runtime_state(None, 0, 1_000),
            TenantRuntimeState::Active
        );
        // 显式停用 → Disabled（无视到期时间）
        assert_eq!(
            eval_tenant_runtime_state(Some(TENANT_STATE_DISABLED), 0, 1_000),
            TenantRuntimeState::Disabled
        );
        // 到期前 → Active；到期后宽限期内 → Grace；超宽限 → Disabled
        assert_eq!(
            eval_tenant_runtime_state(Some(TENANT_STATE_ACTIVE), 2_000, 1_000),
            TenantRuntimeState::Active
        );
        assert_eq!(
            eval_tenant_runtime_state(Some(TENANT_STATE_ACTIVE), 1_000, 1_000),
            TenantRuntimeState::Grace,
            "到达到期时刻即进入宽限只读"
        );
        let beyond = 1_000 + TENANT_EXPIRE_GRACE_DAYS * 24 * 3600;
        assert_eq!(
            eval_tenant_runtime_state(Some(TENANT_STATE_GRACE), 1_000, beyond),
            TenantRuntimeState::Disabled,
            "超出宽限期必须停用"
        );
        // 无到期时间但状态位为宽限（理论不出现，兜底为 Grace）
        assert_eq!(
            eval_tenant_runtime_state(Some(TENANT_STATE_GRACE), 0, 1_000),
            TenantRuntimeState::Grace
        );
    }

    #[test]
    fn test_tenant_runtime_keys() {
        assert_eq!(tenant_state_key(9), "tenant:state:9");
        assert_eq!(tenant_expire_key(9), "tenant:exp:9");
    }

    /// 值域外的 status（'2'、'9'、空串）一律 fail-closed 判停用——把未知读成"正常"是漏放行，
    /// 读成"停用"最坏是一条 WARN 后可自愈。
    #[test]
    fn project_runtime_state_falls_closed_on_unknown_status() {
        let now = chrono::Utc::now().naive_utc();
        for unknown in ["2", "9", "", "x"] {
            assert_eq!(
                project_runtime_state(Some(unknown), None, now),
                TENANT_STATE_DISABLED,
                "值域外 status {unknown} 必须按停用处理"
            );
        }
        // 对照组：已知两档 + NULL（NULL = 没填，按正常走到期判定，不是值域外）
        assert_eq!(
            project_runtime_state(Some(TENANT_STATUS_NORMAL), None, now),
            TENANT_STATE_ACTIVE
        );
        assert_eq!(
            project_runtime_state(Some(TENANT_STATUS_DISABLED), None, now),
            TENANT_STATE_DISABLED
        );
        assert_eq!(project_runtime_state(None, None, now), TENANT_STATE_ACTIVE);
    }

    /// 到期三档 + 「已停用且 expire 为 NULL」这条真实库形状（存量令牌复活事故的形状）。
    #[test]
    fn project_runtime_state_covers_all_expiry_tiers() {
        let now = chrono::Utc::now().naive_utc();
        // 未到期 → Active
        assert_eq!(
            project_runtime_state(
                Some(TENANT_STATUS_NORMAL),
                Some(now + chrono::Duration::days(1)),
                now
            ),
            TENANT_STATE_ACTIVE
        );
        // 到期 1 天（宽限期内）→ Grace 只读
        assert_eq!(
            project_runtime_state(
                Some(TENANT_STATUS_NORMAL),
                Some(now - chrono::Duration::days(1)),
                now
            ),
            TENANT_STATE_GRACE
        );
        // 超出宽限期 → Disabled
        assert_eq!(
            project_runtime_state(
                Some(TENANT_STATUS_NORMAL),
                Some(now - chrono::Duration::days(TENANT_EXPIRE_GRACE_DAYS + 1)),
                now
            ),
            TENANT_STATE_DISABLED
        );
        // 已停用 + expire 为 NULL：必须仍是停用（停用优先于到期判定，与状态列是否填到期时间无关）
        assert_eq!(
            project_runtime_state(Some(TENANT_STATUS_DISABLED), None, now),
            TENANT_STATE_DISABLED
        );
        // 极大到期时间不能因 `exp + 宽限期` 溢出 panic：接近上界时按宽限/停用规则饱和
        assert_eq!(
            project_runtime_state(
                Some(TENANT_STATUS_NORMAL),
                Some(chrono::NaiveDateTime::MAX),
                now
            ),
            TENANT_STATE_ACTIVE
        );
        let near_max_now = chrono::NaiveDateTime::MAX - chrono::Duration::days(1);
        let near_max_exp = chrono::NaiveDateTime::MAX - chrono::Duration::days(2);
        assert_eq!(
            project_runtime_state(Some(TENANT_STATUS_NORMAL), Some(near_max_exp), near_max_now),
            TENANT_STATE_GRACE,
            "宽限期加法饱和到 MAX 后，未超过 MAX 的时刻仍处于宽限期而非 panic"
        );
    }

    /// 「第二份状态机」的形状签名：谁自己拼宽限算式或手写 `'0'/'1'/'2'` 编码，谁就不会
    /// 与唯一出口同严格度。本批实测 local 档少一条 fail-closed 分支（脏 status 被读成
    /// "正常"⇒ 已停用租户的存量令牌照常放行），就是这个形状在两个文件里各活了一份。
    fn hand_rolled_machine(lines: &[String]) -> Vec<&'static str> {
        const FORBIDDEN: &[&str] = &[
            "TENANT_EXPIRE_GRACE_DAYS",
            "TENANT_STATE_ACTIVE",
            "TENANT_STATE_GRACE",
            "TENANT_STATE_DISABLED",
        ];
        let mut hits: Vec<&'static str> = FORBIDDEN
            .iter()
            .copied()
            .filter(|needle| lines.iter().any(|l| l.contains(needle)))
            .collect();
        if !lines.iter().any(|l| l.contains("project_runtime_state(")) {
            hits.push("<未调用唯一出口 project_runtime_state>");
        }
        hits
    }

    /// 接线反查 + 可证伪：local 档的逐请求求值必须走唯一出口，且合成违规必须被抓。
    ///
    /// 采集面是**单个文件**（`prod_file`），不是目录，所以判据源码里的字面 needle
    /// 不会被自己扫到（前言 ㊴② 那条"反向 needle 不得出现在判据源码里"成立于"判据与
    /// 被检对象同文件"的形态；这里扩面到目录之前必须先把 needle 拼起来）。
    #[test]
    fn local_store_uses_the_single_tenant_state_machine() {
        use crate::common::prod_scan::{ProdFile, Scan, prod_file};
        let ProdFile { lines, .. } = prod_file("src/shared_store/local_store.rs", &Scan::default());
        // 采集面自证：这文件的生产视图不可能只有几十行（读空了必须响亮失败，前言 ⑥）
        assert!(
            lines.len() > 400,
            "local_store 生产视图只剩 {} 行 ⇒ 采集面坏了，不是「没有第二份状态机」",
            lines.len()
        );
        assert!(
            hand_rolled_machine(&lines).is_empty(),
            "local 档不得自带第二份租户状态机：{:?}",
            hand_rolled_machine(&lines)
        );

        // 正控：把缺陷形状（本批修前的真实代码）塞进去，必须被抓
        let synthetic = vec![
            "let state = if status.as_deref() == Some(\"1\") {".to_string(),
            "TENANT_STATE_DISABLED".to_string(),
            "} else if now >= exp + TENANT_EXPIRE_GRACE_DAYS * 24 * 3600 {".to_string(),
            "Some(exp) if now >= exp => TENANT_STATE_GRACE,".to_string(),
            "_ => TENANT_STATE_ACTIVE,".to_string(),
        ];
        let hits = hand_rolled_machine(&synthetic);
        assert!(
            hits.len() >= 4,
            "合成违规（旧的内联状态机 + 缺出口调用）必须逐条点名，实际 {hits:?}"
        );
        // 合规反例：只有出口调用，不得报
        let ok = vec![
            "let state = project_runtime_state(status.as_deref(), expire_time, now_naive());"
                .to_string(),
        ];
        assert!(
            hand_rolled_machine(&ok).is_empty(),
            "唯一出口的调用点不得被误报"
        );
    }

    #[test]
    fn test_is_platform_only_perm() {
        assert!(is_platform_only_perm("tool:gen:list"), "代码生成平台专属");
        assert!(
            is_platform_only_perm("monitor:cache:query"),
            "缓存监控平台专属"
        );
        assert!(
            is_platform_only_perm("system:tenant:domain:list"),
            "域名管理平台专属"
        );
        assert!(
            !is_platform_only_perm("system:tenant:list"),
            "租户管理非平台专属"
        );
        assert!(
            !is_platform_only_perm("system:config:edit"),
            "config 自助能力可下放"
        );
        assert!(!is_platform_only_perm(""), "空 perms 非平台专属");
    }

    #[test]
    fn test_is_platform_only_perm_batch_p2_4() {
        // P2-4 新增前缀：跨租户可观测面 / 整库备份面 / SSRF 面
        for perms in [
            "tool:httpDebug:list",
            "monitor:log:list",
            "monitor:slowSql:list",
            "monitor:health:list",
            "system:backup:list",
            "system:backup:query",
            "system:backup:add",
            "system:backup:remove",
            "system:backup:edit",
        ] {
            assert!(is_platform_only_perm(perms), "{perms} 应为平台专属");
        }
        // 2026-09-26 复核新增：限流配置为**宿主级安全配置**（表无 tenant_id、中间件早于租户
        // 解析执行），授给租户可关闭全平台 `/login` 爆破防护 ⇒ 收敛为平台专属
        for perms in [
            "system:rateLimit:list",
            "system:rateLimit:export",
            "system:rateLimit:edit",
            "system:rateLimit:remove",
        ] {
            assert!(is_platform_only_perm(perms), "{perms} 应为平台专属");
        }
        // 租户可用的看板/在线监控自助不受影响
        assert!(!is_platform_only_perm("monitor:dashboard:list"));
        assert!(!is_platform_only_perm("monitor:online:list"));
    }

    #[test]
    fn test_tenant_filter_lookup() {
        assert_eq!(
            tenant_filter_lookup("system:user:list").map(|(_, t)| t),
            Some(TenantFilterTier::Covered)
        );
        assert_eq!(
            tenant_filter_lookup("monitor:online:list").map(|(_, t)| t),
            Some(TenantFilterTier::Covered)
        );
        assert_eq!(
            tenant_filter_lookup("system:backup:query").map(|(_, t)| t),
            Some(TenantFilterTier::Tier2),
            "备份日志集合读路径未接过滤 ⇒ tier2"
        );
        assert_eq!(
            tenant_filter_lookup("unknown:perm").map(|(_, t)| t),
            None,
            "未登记前缀（如第三方/新模块）不触发门禁"
        );
    }

    #[test]
    fn test_ensure_menu_filter_coverage() {
        // Covered 能力放行
        assert!(ensure_menu_filter_coverage(["system:user:list", "system:config:edit"]).is_ok());
        // 平台专属拦截（返回首个不可授予 perms）
        assert_eq!(
            ensure_menu_filter_coverage(["system:user:list", "system:backup:list"]),
            Err("system:backup:list")
        );
        assert_eq!(
            ensure_menu_filter_coverage(["tool:gen:list"]),
            Err("tool:gen:list")
        );
        // 空集合放行（目录菜单无 perms 的场景）
        assert!(ensure_menu_filter_coverage(Vec::<&str>::new()).is_ok());
    }

    #[test]
    fn test_is_grantable_perm() {
        // 业务面 perms 可授予（Covered）；空 perms（目录菜单）视为可授予
        assert!(is_grantable_perm("system:user:list"));
        assert!(is_grantable_perm("system:config:edit"));
        assert!(is_grantable_perm(""));
        // 平台专属前缀不可授予（含域名管理——2026-09-26 复核缺陷所在）
        assert!(!is_grantable_perm("tool:gen:list"));
        assert!(!is_grantable_perm("monitor:cache:query"));
        assert!(!is_grantable_perm("system:tenant:domain:add"));
        assert!(!is_grantable_perm("system:backup:list"));
        // tier2 表 perms 不可授予（备份日志集合读路径未接过滤）
        assert!(!is_grantable_perm("system:backup:query"));
        // 与门禁同源（单一事实源）：不可授予 ⇔ 门禁拒绝
        for p in [
            "system:user:list",
            "system:backup:list",
            "system:tenant:domain:list",
            "unknown:perm",
        ] {
            assert_eq!(
                is_grantable_perm(p),
                ensure_menu_filter_coverage([p]).is_ok(),
                "`{p}` 的判定应与门禁一致（同一事实源）"
            );
        }
    }

    /// §8.7-B 一致性断言（防"常量与迁移清单只改一处"再次发生）。
    ///
    /// 背景：2026-09-26 复核实证 —— `m20260926_000002`（硬编码菜单 ID）与
    /// `m20260926_000005`（5 项前缀）**都不含 `system:tenant:domain:`**，导致走迁移的
    /// 新库中平台普通角色仍持有菜单 3800/3802（域名查询/验证）⇒ 假入口。
    /// 修复 = 新增 `m20260926_000006`（按完整 8 项前缀全量剔除）；本测试锁死该一致性。
    ///
    /// 2026-09-26 第二批：新增 `system:rateLimit:` ⇒ 令 **最新**全量迁移（`m000007`，9 项）
    /// 承担"常量全量"断言，历史迁移只断言"其项仍在常量中（未被删）"。
    /// 2026-09-26 第三批（批次 3）：新增 `system:tenantMenu:` ⇒ 最新全量迁移推进到
    /// `m20260926_000013`（10 项），`m000007` 随之降级为"历史迁移"。
    /// **约束**：今后每新增一个平台专属前缀，都必须同步开一个新迁移（含完整清单），
    /// 否则本测试失败 ⇒ 新库路径不会漏剔。
    ///
    /// `include_str!` 在编译期嵌入源码文本 ⇒ 路径错误即刻暴露，且无运行时 IO。
    #[test]
    fn platform_only_prefixes_match_migration_lists() {
        // 最新全量治理点（必须含**全部**平台专属前缀）
        // 批七十四 B3：新增 `monitor:alert:` ⇒ 最新全量迁移推进到
        // `m20261017_000002_platform_only_alert`（13 项），`m000001` 随之降级为历史迁移。
        // 批九十五：新增 `system:menu:`（菜单定义是全局表）⇒ 最新全量迁移推进到
        // `m20261026_000003_platform_only_menu_manage`（14 项）。
        // 批 328：新增 `monitor:iplocation:`（服务器文件路径 + 服务端出网抓取）⇒ 最新全量
        // 迁移推进到 `m20261125_000001_platform_only_iplocation`（15 项）。
        // 批 478：新增 `system:uploadConfig:`（4103 三端点 handler 恒平台门控，perms 漏登记
        // ⇒ 租户可见的假入口）⇒ 最新全量迁移推进到
        // `m20261205_000001_platform_only_upload_config`（16 项）。
        // b684/b694：新增 `monitor:mq:`（MQ outbox 管理面平台专属）⇒ 最新全量迁移推进到
        // `m20270101_000001_platform_only_mq`（19 项；b684 漏开迁移，b694 CI 首跑补迁）。
        const LATEST_SRC: &str =
            include_str!("../../migration/src/migrations/m20270101_000001_platform_only_mq.rs");
        // 历史迁移（其项必须仍在常量中，防"常量删了但迁移还留着"的漂移）
        const M000001_SRC: &str =
            include_str!("../../migration/src/migrations/m20261008_000001_log_archive_anchor.rs");
        const M000013_SRC: &str = include_str!(
            "../../migration/src/migrations/m20260926_000013_platform_only_tenant_menu.rs"
        );
        const M000007_SRC: &str = include_str!(
            "../../migration/src/migrations/m20260926_000007_platform_only_ratelimit.rs"
        );
        const M000006_SRC: &str = include_str!(
            "../../migration/src/migrations/m20260926_000006_platform_only_prefix_full.rs"
        );
        const M000005_SRC: &str = include_str!(
            "../../migration/src/migrations/m20260926_000005_platform_only_prefix_governance.rs"
        );

        // ① 常量每一项都必须出现在**最新**迁移清单中
        for p in PLATFORM_ONLY_PERM_PREFIXES {
            assert!(
                LATEST_SRC.contains(p),
                "平台专属前缀 `{p}` 未出现在最新迁移清单（LATEST_SRC = \
                 m20270101_000001_platform_only_mq）—— 新增前缀必须同步开一个携带\
                 完整清单的新迁移并把 LATEST_SRC 推进过去，否则走迁移的新库不会剔除\
                 对应菜单（假入口）"
            );
        }
        // ①' 历史迁移 m000001（批次十九，12 项）的项必须都还在常量中
        for p in [
            "system:tenant:domain:",
            "system:tenantMenu:",
            "tool:gen:",
            "tool:httpDebug:",
            "monitor:cache:",
            "monitor:log:",
            "monitor:slowSql:",
            "monitor:health:",
            "monitor:operlogArchive:",
            "system:backup:",
            "system:rateLimit:",
            "system:aiConfig:",
        ] {
            assert!(M000001_SRC.contains(p), "m000001 清单项 `{p}` 丢失");
            assert!(
                PLATFORM_ONLY_PERM_PREFIXES.contains(&p),
                "m000001 使用了未在 PLATFORM_ONLY_PERM_PREFIXES 声明的前缀 `{p}`"
            );
        }
        // ①' 历史迁移 m000013（11 项）的项必须都还在常量中
        for p in [
            "system:tenant:domain:",
            "system:tenantMenu:",
            "tool:gen:",
            "tool:httpDebug:",
            "monitor:cache:",
            "monitor:log:",
            "monitor:slowSql:",
            "monitor:health:",
            "system:backup:",
            "system:rateLimit:",
            "system:aiConfig:",
        ] {
            assert!(M000013_SRC.contains(p), "m000013 清单项 `{p}` 丢失");
            assert!(
                PLATFORM_ONLY_PERM_PREFIXES.contains(&p),
                "m000013 使用了未在 PLATFORM_ONLY_PERM_PREFIXES 声明的前缀 `{p}`"
            );
        }
        // ①' 历史迁移 m000007（9 项）的项必须都还在常量中
        for p in [
            "system:tenant:domain:",
            "tool:gen:",
            "tool:httpDebug:",
            "monitor:cache:",
            "monitor:log:",
            "monitor:slowSql:",
            "monitor:health:",
            "system:backup:",
            "system:rateLimit:",
        ] {
            assert!(M000007_SRC.contains(p), "m000007 清单项 `{p}` 丢失");
            assert!(
                PLATFORM_ONLY_PERM_PREFIXES.contains(&p),
                "m000007 使用了未在 PLATFORM_ONLY_PERM_PREFIXES 声明的前缀 `{p}`"
            );
        }
        // ② 历史迁移（m000006，8 项）的项必须都还在常量中
        for p in [
            "system:tenant:domain:",
            "tool:gen:",
            "tool:httpDebug:",
            "monitor:cache:",
            "monitor:log:",
            "monitor:slowSql:",
            "monitor:health:",
            "system:backup:",
        ] {
            assert!(M000006_SRC.contains(p), "m000006 清单项 `{p}` 丢失");
            assert!(
                PLATFORM_ONLY_PERM_PREFIXES.contains(&p),
                "m000006 使用了未在 PLATFORM_ONLY_PERM_PREFIXES 声明的前缀 `{p}`"
            );
        }
        // ③ m000005 的清单项必须都在常量中（迁移不得使用未声明的前缀）
        for p in [
            "tool:httpDebug:",
            "monitor:log:",
            "monitor:slowSql:",
            "monitor:health:",
            "system:backup:",
        ] {
            assert!(M000005_SRC.contains(p), "m000005 清单项 `{p}` 丢失");
            assert!(
                PLATFORM_ONLY_PERM_PREFIXES.contains(&p),
                "m000005 使用了未在 PLATFORM_ONLY_PERM_PREFIXES 声明的前缀 `{p}`"
            );
        }
    }

    /// 2026-09-26 事故回归防线：LIKE 片段**必须**带 `perms LIKE` 列名。
    ///
    /// 原 `initialize` 实现只把占位符拼成 `? OR ? …`，使 SQL 退化为
    /// `WHERE ? OR ? …`（字符串常量作布尔值恒假）⇒ 子查询空集 ⇒ DELETE 0 行 ⇒
    /// **存量库治理静默失效**。本单测锁死"列名存在 + 条件条数与前缀数一致 + 方言占位符编号"。
    #[test]
    fn perms_like_clause_always_has_column() {
        let clause = perms_like_clause(PLATFORM_ONLY_PERM_PREFIXES, |_| "?".to_string());
        assert!(
            clause.contains("perms LIKE"),
            "LIKE 片段必须带列名，否则 `WHERE ? OR ?` 恒为假、治理静默失效"
        );
        assert_eq!(
            clause.matches("perms LIKE").count(),
            PLATFORM_ONLY_PERM_PREFIXES.len(),
            "每个平台专属前缀都要有独立的 LIKE 条件"
        );
        assert_eq!(
            clause.matches('?').count(),
            PLATFORM_ONLY_PERM_PREFIXES.len(),
            "占位符个数应与前缀数一致"
        );
        // Postgres 方言：占位符按 1 起编号
        assert_eq!(
            perms_like_clause(&["tool:gen:"], |i| format!("${i}")),
            "perms LIKE $1"
        );
        // 空前缀集：产出空串（调用方不应据此拼出非法 SQL）
        assert_eq!(perms_like_clause(&[], |_| "?".to_string()), "");
    }

    // ============ 批七十四 B3：矩阵 ↔ 台账文档 **双向**对账锁 ============
    //
    // `TENANT_FILTER_MATRIX` 的文档注释一直声称"与 tier2-filter-matrix-2026-09-25.md
    // 同步维护（单测保证双向一致）"，但全仓**没有**这条单测（本轮实测：该常量的消费点
    // 只有 `features.rs` 的 tier2 判定与本文件的查表函数）。属"注释声明了一条不存在的锁"——
    // 读者会以为漂移会被 CI 拦住，实际不会。本锁补齐该承诺。
    //
    // 对账口径：**前缀集合 ⊆ 双向 + 档位逐条一致**。承载表/接入点两列不参与
    // （代码里是 `sys_dict_type/sys_dict_data`，文档写成 `sys_dict_type / sys_dict_data`
    // 且夹带中文说明——散文格式强判必然漂，那不是契约）。
    #[test]
    fn matrix_matches_ledger_doc() {
        let doc = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../docs/optimization/tier2-filter-matrix-2026-09-25.md");
        let text = std::fs::read_to_string(&doc)
            .unwrap_or_else(|e| panic!("读取矩阵台账 {} 失败: {e}", doc.display()));
        let start = text
            .find("## 2. 矩阵")
            .expect("台账文档缺少「## 2. 矩阵」小节 ⇒ 对账面无从定位（不是通过）");
        let end = text[start..]
            .find("## 3. ")
            .map(|i| start + i)
            .expect("台账文档「## 2」之后没有「## 3」⇒ 小节边界无法确定（不是通过）");
        let seg = &text[start..end];

        // 文档行：| `prefix` | 承载表 | 档位 | 接入点 |
        // 一个单元格可并写多个前缀（`system:pat:/monitor:pat:`），按 '/' 拆分后逐个收。
        let mut doc_rows: Vec<(String, String)> = Vec::new();
        for line in seg.lines() {
            let line = line.trim();
            if !line.starts_with('|') || line.contains("perms 前缀") || line.contains("---") {
                continue;
            }
            let cells: Vec<&str> = line.split('|').map(|c| c.trim()).collect();
            if cells.len() < 4 {
                continue;
            }
            let tier = cells[3].replace('*', "").trim().to_string();
            if tier != "Covered" && tier != "Tier2" {
                continue; // 非矩阵行（说明段/表头残留）
            }
            for token in cells[1].split('/') {
                let prefix = token.trim().trim_matches('`').trim().to_string();
                if prefix.ends_with(':') && prefix.contains(':') {
                    doc_rows.push((prefix, tier.clone()));
                }
            }
        }

        // 控制组：两侧都必须**真看见**内容，否则本锁退化成"0 == 0"的虚锁。
        assert!(
            doc_rows.len() >= 25,
            "台账文档 §2 表格只解析出 {} 行 ⇒ 文档格式变了或小节定位失效，对账没有真跑",
            doc_rows.len()
        );
        assert!(
            TENANT_FILTER_MATRIX.len() >= 25,
            "代码矩阵仅 {} 条 ⇒ 与本批实测基线不符，请先核对常量是否被误删",
            TENANT_FILTER_MATRIX.len()
        );

        let mut only_in_doc: Vec<String> = Vec::new();
        let mut tier_mismatch: Vec<String> = Vec::new();
        for (prefix, doc_tier) in &doc_rows {
            match TENANT_FILTER_MATRIX
                .iter()
                .find(|(p, _, _)| *p == prefix.as_str())
            {
                None => only_in_doc.push(prefix.clone()),
                Some((_, _, tier)) => {
                    let code_tier = match tier {
                        TenantFilterTier::Covered => "Covered",
                        TenantFilterTier::Tier2 => "Tier2",
                    };
                    if code_tier != *doc_tier {
                        tier_mismatch.push(format!("{prefix}: 文档={doc_tier} 代码={code_tier}"));
                    }
                }
            }
        }
        let only_in_code: Vec<&str> = TENANT_FILTER_MATRIX
            .iter()
            .filter(|(p, _, _)| !doc_rows.iter().any(|(dp, _)| dp == p))
            .map(|(p, _, _)| *p)
            .collect();

        assert!(
            only_in_doc.is_empty(),
            "台账文档有、代码矩阵无：{only_in_doc:?} ⇒ 文档声称已接入，事实源没有（必须二选一定性）"
        );
        assert!(
            only_in_code.is_empty(),
            "代码矩阵有、台账文档无：{only_in_code:?} ⇒ 新增前缀未同步文档（AGENTS 开关规范⑥）"
        );
        assert!(
            tier_mismatch.is_empty(),
            "档位两侧不一致：{tier_mismatch:?}"
        );
    }

    /// 反向锁：矩阵里**每一条**前缀都必须能被 `tenant_filter_lookup` 按最长前缀命中自身
    /// （防止出现"更长前缀把短前缀吃掉"导致 tier2 判定失效——`system:tenant:` 与
    /// `system:tenant:domain:` 同挂时，后者必须胜出）。
    #[test]
    fn matrix_lookup_prefers_longest_prefix() {
        for (prefix, table, tier) in TENANT_FILTER_MATRIX {
            let (hit_table, hit_tier) = tenant_filter_lookup(prefix)
                .unwrap_or_else(|| panic!("{prefix} 查表落空 ⇒ 自身前缀都不命中，判据失效"));
            assert_eq!(
                (hit_table, hit_tier),
                (*table, *tier),
                "{prefix} 被更长前缀抢占或档位漂移（矩阵内部前缀包含关系已改变 tier2 判定）"
            );
        }
    }

    /// 平台专属注册表与矩阵的**交集必须有明确语义**：登记为平台专属的前缀若同时出现在
    /// 矩阵中，必须是 Tier2 或被能力位解锁清单覆盖的部分下放前缀（`system:backup:`），
    /// 否则等于两处各说各话。
    #[test]
    fn platform_only_registry_and_matrix_agree() {
        let overlapping: Vec<&str> = PLATFORM_ONLY_PERM_PREFIXES
            .iter()
            .copied()
            .filter(|p| TENANT_FILTER_MATRIX.iter().any(|(mp, _, _)| mp == p))
            .collect();
        // 本轮实测交集：`system:tenant:domain:` / `system:tenantMenu:`（Covered，服务层已按
        // tenant_scope 收窄，但默认整面不下放）与 `system:backup:`（Tier2）。
        // 交集**允许存在**（下放与否由能力位决定，与"表是否接过滤"正交），
        // 但必须逐条在册——新增交集项未审视即红，逼后来者定性。
        const ALLOWED: [&str; 3] = [
            "system:tenant:domain:",
            "system:tenantMenu:",
            "system:backup:",
        ];
        for p in &overlapping {
            assert!(
                ALLOWED.contains(p),
                "平台专属前缀 {p} 新落入矩阵交集，需先定性：它是「表已接租户过滤但默认不下放」\
                 还是「tier2 未接」？两者在授权层的语义不同，不得默认并存"
            );
        }
    }

    /// b479：**无 `tenant_id` 的每一张表都必须在本台账里登记**。
    ///
    /// # 这条判据挡的是什么
    ///
    /// b478 的两条 P1 是同一形态：表无 `tenant_id` + perms 未入平台专属清单
    /// ⇒ 租户可改全平台数据（`sys_webhook_event` 的事件目录、
    /// `system:uploadConfig:` 的假入口）。两次都是**事后发现**，
    /// 没有任何机制保证下一张新表不会漏。
    ///
    /// # 判据形状（为什么是"登记"而不是"求差"）
    ///
    /// 首版设想「schema 全集 ∩ 无 tenant_id 者，与
    /// `PLATFORM_ONLY_PERM_PREFIXES` ∪ `TENANT_FILTER_MATRIX` 求差」，
    /// 实测**几乎恒为空**：`system:user:` / `system:role:` 这些大族会顺带"覆盖"
    /// 掉它们的关联表，但那是巧合而非判定（关联表不需要平台专属，是因为它们
    /// 只随主体表写入）。差集只剩 `sys_webhook_event`，而它已修 ⇒ 判据永远绿。
    ///
    /// 所以改成**台账 + 双向对账**（与 `audit_tables` 同一方法论）：
    /// ① 实体里没有 `tenant_id` 列的表，必须在本台账里出现；
    /// ② 本台账里的表，必须真的没有 `tenant_id` 列（否则台账在说假话——
    ///    一张有 `tenant_id` 的表被登记成"无 tenant_id"，会让真正的分类问题被掩盖）。
    ///
    /// 采集面 = `src/entity/*.rs`（`include_str!` 静态读，不依赖数据库状态）。
    /// **不是**迁移源码：判"有没有 `tenant_id` 列"要看实体定义，迁移里可能只
    /// `ALTER TABLE ADD COLUMN`。
    #[test]
    fn every_table_without_tenant_id_is_classified() {
        // 采集面自检：实体数量下限。目录/形态一错就恒绿（AGENTS：采集面自检必配）。
        const ENTITY_FILES: &[(&str, &str)] = &[
            // 无 tenant_id（应全部登记在台账里）
            ("sys_menu", include_str!("../entity/sys_menu.rs")),
            ("sys_user_role", include_str!("../entity/sys_user_role.rs")),
            ("sys_role_menu", include_str!("../entity/sys_role_menu.rs")),
            (
                "sys_webhook_event",
                include_str!("../entity/sys_webhook_event.rs"),
            ),
            ("sys_shared_kv", include_str!("../entity/sys_shared_kv.rs")),
            ("gen_table", include_str!("../entity/gen_table.rs")),
            (
                "sys_rate_limit",
                include_str!("../entity/sys_rate_limit.rs"),
            ),
            (
                "sys_alert_rule",
                include_str!("../entity/sys_alert_rule.rs"),
            ),
            // 有 tenant_id（必须**不**在"无 tenant_id"台账里）
            // 样本必须同时含两类，否则判定逻辑恒真/恒假（自检会红，见下方断言）
            ("sys_user", include_str!("../entity/sys_user.rs")),
            ("sys_role", include_str!("../entity/sys_role.rs")),
            ("sys_dept", include_str!("../entity/sys_dept.rs")),
            ("sys_tenant", include_str!("../entity/sys_tenant.rs")),
            ("sys_config", include_str!("../entity/sys_config.rs")),
            ("sys_web_hook", include_str!("../entity/sys_web_hook.rs")),
        ];
        assert!(
            ENTITY_FILES.len() >= 8,
            "采集面塌陷：实体样本少于 8 份，判据在空面上恒绿"
        );

        // ① 逐份实体判定，收集"真的没有 tenant_id 列"的表
        let mut no_tid: Vec<&str> = Vec::new();
        let mut with_tid: Vec<&str> = Vec::new();
        for (table, src) in ENTITY_FILES {
            // 剥注释：注释里写 `tenant_id` 不得让判定翻转
            let code: String = src
                .lines()
                .filter(|l| !l.trim_start().starts_with("//"))
                .collect::<Vec<_>>()
                .join("\n");
            // 字段形态：`pub tenant_id: i64`（允许中间有属性行）
            let has = code.lines().any(|l| {
                let t = l.trim();
                t.starts_with("pub tenant_id:") || t.starts_with("pub tenant_id :")
            });
            if has {
                with_tid.push(table);
            } else {
                no_tid.push(table);
            }
        }
        // 自检：样本里必须**同时**出现两类，否则说明判定逻辑恒真/恒假
        assert!(
            !no_tid.is_empty() && !with_tid.is_empty(),
            "判定退化：样本里没有同时出现「有 tenant_id」与「无 tenant_id」两种实体\
             （no={no_tid:?} with={with_tid:?}）"
        );

        // ② 双向对账
        let ledger: Vec<&str> = TENANT_SURFACE_LEDGER.iter().map(|e| e.table).collect();
        for t in &no_tid {
            assert!(
                ledger.contains(t),
                "实体 `{t}` 没有 tenant_id 列，但未在 TENANT_SURFACE_LEDGER 登记。\
                 必须登记并写清 why：它是平台专属（perms 要进 PLATFORM_ONLY_PERM_PREFIXES）、\
                 还是只随主体表写入（SubjectScoped）、还是无菜单面的基础设施（Infra）。\
                 不登记的后果：租户可能经角色授权触达它并改掉全平台数据（b478 两条 P1 即此）。"
            );
        }
        for t in &ledger {
            assert!(
                !with_tid.contains(t),
                "台账登记 `{t}` 为「无 tenant_id」，但它**有** tenant_id 列\
                 ⇒ 台账在说假话，会掩盖真正的分类问题"
            );
        }
    }

    /// b479：`PlatformOnly` 登记的表，其 perms **必须**已在平台专属清单里。
    ///
    /// 这条判据守的是"登记了分类却没落实"这个中间态——b478 的
    /// `system:uploadConfig:` 正是如此：handler 内恒 `ensure_platform`（语义上
    /// 早已平台专属），但 perms 不在清单 ⇒ `is_grantable_perm` 判"可授予"
    /// ⇒ 菜单可见、点开恒 403（本仓明令禁止的假入口）。
    ///
    /// 反过来也要判：`SubjectScoped` / `Infra` **不得**登记 perms
    /// （登记了说明分类本身就错了——一个"只随主体表写入"的表不需要自己的 perms）。
    #[test]
    fn platform_only_entries_are_wired_into_the_perm_prefix_list() {
        let mut by_prefix = 0usize;
        let mut by_guard = 0usize;
        for e in TENANT_SURFACE_LEDGER {
            match e.class {
                TenantSurface::PlatformOnly => {
                    let Some(gate) = e.gate else {
                        panic!(
                            "`{}` 登记为 PlatformOnly 却没写 gate —— 必须说明平台专属是怎么落实的\
                             （PermPrefix = 进清单 / ServiceGuard = 写入口 ensure_platform），\
                             否则无从验证它到底有没有生效",
                            e.table
                        )
                    };
                    assert!(
                        !e.perms.is_empty(),
                        "`{}` 登记为 PlatformOnly 却没有任何 perms 记录 —— \
                         至少应写明它经哪个 perms 族暴露（便于核对清单/门控是否落实）",
                        e.table
                    );
                    match gate {
                        TenantGate::PermPrefix => {
                            by_prefix += 1;
                            for p in e.perms {
                                assert!(
                                    is_platform_only_perm(p),
                                    "`{}` 的 gate=PermPrefix，但 perms `{p}` 未进 \
                                     PLATFORM_ONLY_PERM_PREFIXES —— 租户管理员可经 \
                                     system:role:edit 自授该菜单，菜单可见但请求恒 403（假入口），\
                                     或更糟：真能改全平台数据（b478 的 system:uploadConfig: 即此）",
                                    e.table
                                );
                            }
                        }
                        TenantGate::ServiceGuard => {
                            by_guard += 1;
                            // 反方向：走 ServiceGuard 的族**不得**整族进清单。
                            // `system:tenant:` 若整族进清单，租户就看不到自己的租户信息
                            // （tenant.rs:1419 有既有判据钉住"租户管理非平台专属"）——
                            // 两种落法混用会把功能砍掉。
                            for p in e.perms {
                                assert!(
                                    !is_platform_only_perm(p),
                                    "`{}` 的 gate=ServiceGuard，但 perms `{p}` 同时在 \
                                     PLATFORM_ONLY_PERM_PREFIXES 里 —— 两种落法混用：\
                                     整族禁授会把租户必须能看的入口一起砍掉（如 system:tenant:list）",
                                    e.table
                                );
                            }
                        }
                    }
                }
                TenantSurface::SubjectScoped | TenantSurface::Infra => {
                    assert!(
                        e.gate.is_none(),
                        "`{}` 登记为 {:?} 却带了 gate —— 分类与门控自相矛盾：\
                         只随主体表写入/无菜单面的表不需要平台专属门控",
                        e.table,
                        e.class
                    );
                    assert!(
                        e.perms.is_empty(),
                        "`{}` 登记为 {:?} 却带了 perms {:?} —— \
                         分类与 perms 自相矛盾：只随主体表写入/无菜单面的表不该有自己的 perms 族",
                        e.table,
                        e.class,
                        e.perms
                    );
                }
            }
        }
        // 采集面自检：两种落法都必须有实例（否则判据会退化成只验一种）
        assert!(
            by_prefix >= 5,
            "PermPrefix 落法只剩 {by_prefix} 项（下限 5）——分类被大范围改写时判据不得静默通过"
        );
        assert!(
            by_guard >= 1,
            "ServiceGuard 落法一项都没有（下限 1）——它是最容易被误判成 \
             PermPrefix 的那一类（perms 故意下放），必须至少留一个实例"
        );
    }

    /// b479：`SubjectScoped` 表登记的安全校验函数必须**真的存在**于生产代码里。
    ///
    /// # 这条判据挡的是什么
    ///
    /// 8 张 `SubjectScoped` 关联表**自己没有 `tenant_id`**，它们之所以安全，完全依赖
    /// "写入前校验两侧主体同租户"这件事。而这句话在改造前只存在于**注释**里:
    /// 删掉 `ensure_posts_tenant_allowed`（或把它改成空实现）不会有任何判据变红，
    /// 关联表照样能被写入，只是不再校验父资源归属 ⇒ 租户可把平台/他租对象绑进自己的行。
    ///
    /// 本轮逐表取证后发现这 8 张表依赖**七个不同**的函数，且分散在四个服务文件里，
    /// 没有任何一处把它们与表对应起来。台账 + 本条判据补的就是这个缺口。
    ///
    /// # 判据形状
    ///
    /// ① 每个 `SubjectScoped` 条目必须有 `enforced_by`（不能只写"只随主体表写入"这句
    ///    无法证伪的话）；
    /// ② 登记的名字必须在**生产源码**里以 `fn <name>` 形态出现（`include_str!` 静态扫）；
    /// ③ 其余分类**不得**登记（它们的安全不依赖父资源校验，登记了说明分类错了）。
    ///
    /// 采集面自检：函数数量下限 + 名字必须能在源码里找到。
    #[test]
    fn subject_scoped_tables_name_a_live_enforcement_fn() {
        // 采集面：校验函数所在的文件（缺文件直接编译失败，不会静默变空）。
        //
        // ⚠ **必须包含本文件**：`role_grant_is_consistent` 就定义在这里（`tenant.rs:554`），
        // 它是 `sys_user_role` 的第二道腿（判"这次改写能不能替别的租户落授权"）。
        // 首版漏了本文件，判据当场红并点名 `sys_user_role` 的
        // `role_grant_is_consistent` 找不到 —— 这正是"采集面按函数名建面、
        // 但文件清单凭印象写"的典型失效（AGENTS：采集面自检必配）。
        const GUARD_SOURCES: &[(&str, &str)] = &[
            ("common/tenant", include_str!("tenant.rs")),
            (
                "sys_user_service",
                include_str!("../service/sys_user_service.rs"),
            ),
            (
                "sys_role_service",
                include_str!("../service/sys_role_service.rs"),
            ),
            (
                "sys_role_field_perm_service",
                include_str!("../service/sys_role_field_perm_service.rs"),
            ),
            (
                "data_rule_service",
                include_str!("../service/data_rule_service.rs"),
            ),
            (
                "scim_group_service",
                include_str!("../service/scim_group_service.rs"),
            ),
            ("sys_menu", include_str!("../repository/sys_menu.rs")),
            // `active_id_tenant_pairs` 是"批量取 (id, tenant_id) 对再逐对判归属"的
            // 统一形状，在三个 repository 里各有一份（dept / post / role）。
            // `sys_role_dept` 的校验直接用它，所以三个文件都进采集面。
            (
                "repository/sys_dept",
                include_str!("../repository/sys_dept.rs"),
            ),
            (
                "repository/sys_post",
                include_str!("../repository/sys_post.rs"),
            ),
            (
                "repository/sys_role",
                include_str!("../repository/sys_role.rs"),
            ),
        ];
        assert!(
            GUARD_SOURCES.len() >= 9,
            "采集面塌陷：校验函数来源文件少于 9 份"
        );

        let mut named = 0usize;
        let mut subject_scoped = 0usize;
        for e in TENANT_SURFACE_LEDGER {
            match e.class {
                TenantSurface::SubjectScoped => {
                    subject_scoped += 1;
                    assert!(
                        !e.enforced_by.is_empty(),
                        "`{}` 登记为 SubjectScoped 却没写 enforced_by —— \
                         这类表没有 tenant_id，安全性**完全**依赖写入时校验父资源。\
                         必须点名是哪个函数在守（否则删掉校验不会有任何判据变红）",
                        e.table
                    );
                    for fn_name in e.enforced_by {
                        named += 1;
                        // 必须出现 `fn <name>` 形态：钉调用形态而不是裸名，
                        // 裸名会被注释/文档满足（本仓"判据自吞"已踩 5 次）
                        let needle = format!("fn {fn_name}");
                        assert!(
                            GUARD_SOURCES.iter().any(|(_, src)| src.contains(&needle)),
                            "`{}` 登记的校验函数 `{}` 在采集面里找不到 `fn {}` —— \
                             两种可能：① 名字写错（台账说假话）；\
                             ② 函数被删除/改名（关联表失去唯一的父资源校验）。\
                             两者都会让这张表变成「没有 tenant_id 且无人守」的可写表",
                            e.table,
                            fn_name,
                            fn_name
                        );
                    }
                }
                TenantSurface::PlatformOnly | TenantSurface::Infra => {
                    assert!(
                        e.enforced_by.is_empty(),
                        "`{}` 登记为 {:?} 却带了 enforced_by {:?} —— \
                         分类与校验自相矛盾：平台专属靠 perms 清单/门控守，\
                         基础设施无业务主体，都不依赖父资源校验",
                        e.table,
                        e.class,
                        e.enforced_by
                    );
                }
            }
        }
        // 采集面自检：SubjectScoped 必须是实打实的一批（少于 8 说明分类被大范围改写）
        assert!(
            subject_scoped >= 8,
            "SubjectScoped 分类只剩 {subject_scoped} 项（下限 8）"
        );
        assert!(
            named >= 10,
            "登记的安全校验函数只有 {named} 个（下限 10）——\
             说明台账被简化成「一句话带过」，失去了可验证性"
        );
    }

    /// b479：平台专属清单里的每个前缀都必须**真能命中**某个 perms 字面量。
    ///
    /// 守的是"登记了但拼写不对"这一族——b478 的 `system:webhook:` 正是如此：
    /// 清单里只有驼峰 `system:webHook:`，而 `sys_webhook_event` 的 perms 是全小写，
    /// 前缀匹配**区分大小写** ⇒ 查表 None ⇒ 判"可授予"。
    ///
    /// 采集面 = 全部生产 `.rs` 里的 perms 字面量（迁移种子 + 初始化 + handler）。
    /// **不是** `initialize/menu.rs` 单文件：实测那里只有 22 处 `system:`，
    /// 大部分菜单来自迁移文件，只扫它会漏掉大半（采集面塌陷）。
    #[test]
    fn every_platform_only_prefix_hits_a_real_perm_literal() {
        // 采集面：逐份 `include_str!`（编译期固定，缺文件直接编译失败，不会静默变空）
        const PERM_SOURCES: &[&str] = &[
            include_str!("../initialize/menu.rs"),
            include_str!("../middleware/permission.rs"),
            include_str!("../handler/upload_config_handler.rs"),
            include_str!("../handler/sys_webhook_event_handler.rs"),
            include_str!("../service/sys_web_hook_service.rs"),
        ];
        let mut literals: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
        for src in PERM_SOURCES {
            // 只取形如 "system:xxx:yyy" 的字符串字面量；跳过注释行
            for line in src.lines() {
                let t = line.trim_start();
                if t.starts_with("//") {
                    continue;
                }
                for (i, _) in line.match_indices('"') {
                    let rest = &line[i + 1..];
                    let Some(end) = rest.find('"') else { continue };
                    let cand = &rest[..end];
                    if cand.contains(':')
                        && cand.chars().next().is_some_and(|c| c.is_ascii_lowercase())
                        && !cand.contains(' ')
                        && !cand.contains('%')
                    {
                        literals.insert(cand);
                    }
                }
            }
        }
        // 采集面自检：字面量数量下限（实测 200+；跌破说明解析逻辑坏了）
        assert!(
            literals.len() >= 50,
            "采集面塌陷：只解析出 {} 个 perms 字面量（下限 50）——\
             解析逻辑或文件清单出了问题，判据会在空面上恒绿",
            literals.len()
        );

        for p in PLATFORM_ONLY_PERM_PREFIXES {
            let hits = literals.iter().filter(|x| x.starts_with(p)).count();
            assert!(
                hits > 0,
                "平台专属前缀 `{p}` 命中 0 个 perms 字面量 —— \
                 两种可能：① 拼写与真实 perms 不符（如驼峰 vs 全小写，b478 实证）；\
                 ② 对应菜单已删除但清单没跟着清。\
                 两种都会让这条前缀**永远不生效**（等于没登记）。\
                 采集面：{} 份源码 / {} 个字面量",
                PERM_SOURCES.len(),
                literals.len()
            );
        }
    }

    /// b480：**有 `tenant_id` 的表必须在矩阵里，或在本台账登记**。
    ///
    /// # 这条判据挡的是什么
    ///
    /// `TENANT_FILTER_MATRIX` 只登记有菜单面的表。带 `tenant_id` 但无菜单面的表
    /// （仅服务内部按主体键查询）此前**只在文档里**有一份登记
    /// （`tier2-filter-matrix-2026-09-25.md` §4，且只列了 7 张）。
    ///
    /// b480 实测：48 张带 `tenant_id` 的表里 13 张不在矩阵，其中 **10 张连文档都没登记**。
    /// 更关键的是文档登记**改动代码时不会红**——新增一张带 `tenant_id` 但集合读漏过滤的表，
    /// 矩阵不变、文档不变、判据不红。这正是 b478/b479 反复修的同一形态。
    ///
    /// # 判据形状（三向）
    ///
    /// ① 带 `tenant_id` 的表必须在矩阵里 **或** 在本台账登记（不漏）；
    /// ② 本台账登记的表**不得**同时在矩阵里（两份台账不能打架）；
    /// ③ 每条登记必须写 `why` + `read_path`，且 `read_path` 必须点名**具体函数或列**
    ///    （"仅按主体键查询"这种话无法核对，不许通过）。
    #[test]
    fn every_tenant_id_table_is_either_matrixed_or_registered() {
        // 采集面：逐份 `include_str!` 实体（缺文件编译失败，不会静默变空）
        const ENTITIES: &[(&str, &str)] = &[
            ("sys_user", include_str!("../entity/sys_user.rs")),
            ("sys_role", include_str!("../entity/sys_role.rs")),
            ("sys_dept", include_str!("../entity/sys_dept.rs")),
            ("sys_config", include_str!("../entity/sys_config.rs")),
            ("sys_notice", include_str!("../entity/sys_notice.rs")),
            (
                "sys_notice_read",
                include_str!("../entity/sys_notice_read.rs"),
            ),
            (
                "sys_oauth_client",
                include_str!("../entity/sys_oauth_client.rs"),
            ),
            (
                "sys_oauth_provider",
                include_str!("../entity/sys_oauth_provider.rs"),
            ),
            (
                "sys_oauth_user",
                include_str!("../entity/sys_oauth_user.rs"),
            ),
            (
                "sys_oauth_consent",
                include_str!("../entity/sys_oauth_consent.rs"),
            ),
            (
                "sys_op_recording",
                include_str!("../entity/sys_op_recording.rs"),
            ),
            (
                "sys_op_recording_run",
                include_str!("../entity/sys_op_recording_run.rs"),
            ),
            (
                "sys_op_recording_step",
                include_str!("../entity/sys_op_recording_step.rs"),
            ),
            (
                "sys_recording_command",
                include_str!("../entity/sys_recording_command.rs"),
            ),
            (
                "sys_report_board",
                include_str!("../entity/sys_report_board.rs"),
            ),
            (
                "sys_user_credential",
                include_str!("../entity/sys_user_credential.rs"),
            ),
            ("sys_user_pref", include_str!("../entity/sys_user_pref.rs")),
            ("flow_demo_doc", include_str!("../entity/flow_demo_doc.rs")),
            (
                "flow_graph_doc",
                include_str!("../entity/flow_graph_doc.rs"),
            ),
            ("sys_web_hook", include_str!("../entity/sys_web_hook.rs")),
            // 对照组：**无** tenant_id 的表（判据只应管"有 tenant_id"的那些）。
            // 必须同时含两类，否则判定恒真/恒假（下方自检会红）。
            ("sys_menu", include_str!("../entity/sys_menu.rs")),
            ("sys_role_menu", include_str!("../entity/sys_role_menu.rs")),
        ];
        assert!(ENTITIES.len() >= 15, "采集面塌陷：实体样本少于 15 份");

        // ① 判断哪些表真有 tenant_id 列
        let mut with_tid: Vec<&str> = Vec::new();
        let mut without_tid: Vec<&str> = Vec::new();
        for (table, src) in ENTITIES {
            let code: String = src
                .lines()
                .filter(|l| !l.trim_start().starts_with("//"))
                .collect::<Vec<_>>()
                .join("\n");
            let has = code.lines().any(|l| {
                let t = l.trim();
                t.starts_with("pub tenant_id:") || t.starts_with("pub tenant_id :")
            });
            if has {
                with_tid.push(table)
            } else {
                without_tid.push(table)
            }
        }
        // 自检：样本必须含两类，否则判定恒真/恒假
        assert!(
            !with_tid.is_empty() && !without_tid.is_empty(),
            "判定退化：样本没有同时含「有 tenant_id」与「无 tenant_id」（with={with_tid:?} without={without_tid:?}）"
        );

        // 矩阵承载的表集合
        let matrixed: std::collections::BTreeSet<&str> = TENANT_FILTER_MATRIX
            .iter()
            .flat_map(|(_, tables, _)| tables.split('/'))
            .map(|s| s.trim())
            .collect();
        assert!(
            matrixed.len() >= 30,
            "矩阵采集面塌陷：只解析出 {} 张表（下限 30）",
            matrixed.len()
        );

        let off_matrix: std::collections::BTreeSet<&str> =
            TENANT_ID_OFF_MATRIX.iter().map(|e| e.table).collect();

        for t in &with_tid {
            assert!(
                matrixed.contains(t) || off_matrix.contains(t),
                "`{t}` 有 tenant_id 列，但既不在 TENANT_FILTER_MATRIX，也不在 \
                 TENANT_ID_OFF_MATRIX —— 两条路必须走一条：\
                 ① 有菜单面 ⇒ 进矩阵（否则租户授权后集合读跨租户，或形成假入口）；\
                 ② 无菜单面（仅按主体键查询）⇒ 进 TENANT_ID_OFF_MATRIX 并写清 read_path。\
                 都不做 = 这张表的租户语义无人负责"
            );
        }

        // ② 两份台账不得打架
        for e in TENANT_ID_OFF_MATRIX {
            assert!(
                !matrixed.contains(e.table),
                "`{}` 同时登记在 TENANT_ID_OFF_MATRIX 与 TENANT_FILTER_MATRIX —— \
                 两份台账说不一样的话（要么它进矩阵，要么它算 off-matrix，不能都是）",
                e.table
            );
        }

        // ③ 登记必须可核对：why 非空 + read_path 必须点名具体函数/列
        for e in TENANT_ID_OFF_MATRIX {
            assert!(
                e.why.len() >= 10,
                "`{}` 的 why 太短或为空（{} 字符）——必须写清为什么它无菜单面",
                e.table,
                e.why.len()
            );
            // read_path 必须含「反引号包住的函数名/列名」或 `::` 或 `(`,否则是空话
            let concrete = e.read_path.contains('`')
                || e.read_path.contains("::")
                || e.read_path.contains('(');
            assert!(
                concrete,
                "`{}` 的 read_path 没有点名具体函数/列（`{}`）—— \
                 「仅按主体键查询」这种话无法核对，必须写成「`find_by_user_id` 按 user_id」",
                e.table, e.read_path
            );
        }
        assert!(
            TENANT_ID_OFF_MATRIX.len() >= 10,
            "off-matrix 台账只剩 {} 项（下限 10）—— 分类被大范围改写时不得静默通过",
            TENANT_ID_OFF_MATRIX.len()
        );
    }
}
