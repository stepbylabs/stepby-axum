//! 敏感操作独立限流的**单一事实源**与幂等播种（AGENTS 工程硬基线 C.10）。
//!
//! 为什么需要这一层（b72 实测起点）：`sys_rate_limit` 里只有 6 条种子
//! ——全局 `*`（100 突发 / 10·s⁻¹）+ 5 条 SSO 分档。也就是说，改密、重置他人密码、
//! TOTP 绑定/校验/解绑、WebAuthn 注册、PAT AK 轮换/吊销、OAuth client secret 轮换、
//! 第三方账号解绑、会话吊销、备份恢复/自导出、租户恢复、用户匿名化、批量导入
//! 这些**高危写操作全部只靠全局限流兜底**。全局限流的语义是"别把服务打爆"，
//! 不是"别把某个凭据爆破成功"——二者差 1~2 个数量级。
//!
//! 设计口径：
//! - **模式取档而非裸 bool**：每条 = `(路由模板, 桶容量, 每秒补充, 描述)`，容量与速率
//!   都是管理端可改的运行态数据（`sys_rate_limit` 表 + 管理界面），本矩阵只提供**初始档位**；
//!   已存在的 `route_pattern` **不覆盖**（管理员调过的配额优先，播种只补不覆盖）。
//! - **不新增配置键**：沿用"DB 权威 + 5 分钟缓存 + fail-closed 503"的既有限流面，
//!   避免"两边都能改但行为不一致"（AGENTS C.7）。
//! - **档位必须打得断爆破、又打不断业务**：桶容量按"一次正常人工操作的实际请求数"上取整
//!   （改密/绑定 TOTP 一次流程 ≤ 5 次），补充速率保证 20 分钟窗口内累计额度远大于
//!   任何 UI 流程（e2e 全量 40 分钟对同一端点最多 5 次调用，实测口径见台账）。
//! - **`route_pattern` 必须是路由模板**（`{id}` 形态，与 axum `MatchedPath` 同口径）：
//!   写成真实路径会**静默失配并回落 `*`**，规则形同虚设——故下方有形状锁逐条对账 router 注册表。

use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter,
};

use crate::common::datetime;
use crate::entity::sys_rate_limit::{ActiveModel, Column, Entity};

/// 敏感操作独立限流档位矩阵（路由模板须与 `src/router/*.rs` 注册逐字一致）。
///
/// 字段：`(route_pattern, capacity, refill_per_second, description)`
/// 分档原则：凭证/密钥类最严（防在线爆破），破坏性/重资源类次严（防误操作与批量滥用），
/// 自助批量类（会话注销、分片初始化）留足突发额度避免打断正常操作。
pub const SENSITIVE_LIMIT_TIERS: &[(&str, i32, f64, &str)] = &[
    // ===== 凭证变更与密钥轮换：防在线爆破、防凭据枚举 =====
    (
        "/system/user/profile/updatePwd",
        5,
        0.05,
        "本人改密（b72 敏感操作独立限流；正常一次流程 ≤3 次，突发 5 后每 20s 一个额度）",
    ),
    (
        "/system/user/resetPwd",
        5,
        0.1,
        "管理员重置他人密码（防越权批量重置；审计与操作日志同链路留痕）",
    ),
    (
        "/system/user/totp/setup",
        5,
        0.1,
        "TOTP 绑定初始化（防反复取密钥轮换种子）",
    ),
    (
        "/system/user/totp/verify",
        10,
        0.2,
        "TOTP 校验（6 位码暴力枚举面：桶 10 + 每 5s 一个额度，叠加服务侧失败锁定）",
    ),
    (
        "/system/user/totp/disable",
        5,
        0.1,
        "TOTP 解绑（高危关闭动作，低频严档）",
    ),
    (
        "/system/user/webauthn/register/start",
        10,
        0.2,
        "Passkey 注册挑战（浏览器导航需一定突发额度，严档会误伤正常注册）",
    ),
    (
        "/system/user/webauthn/register/finish",
        10,
        0.2,
        "Passkey 注册完成（与 start 同档，防挑战重放刷写）",
    ),
    (
        "/system/pat/{patId}/rotate-ak",
        5,
        0.05,
        "PAT AK/SK 轮换（SK 明文仅返回一次，属最高危面之一）",
    ),
    (
        "/system/pat/{patId}/revoke-ak",
        5,
        0.1,
        "PAT AK 吊销（可逆破坏性操作，防批量吊销他人凭据）",
    ),
    (
        "/system/oauth/client/{id}/rotate-secret",
        5,
        0.05,
        "SSO 客户端 secret 轮换（泄露即等同授权服务器失守）",
    ),
    (
        "/oauth2/unbind",
        10,
        0.2,
        "第三方账号解绑（自我锁定面：解绑后可能无法再登录，故限而非禁）",
    ),
    // ===== 会话与令牌吊销：防枚举 tokenHash =====
    (
        "/monitor/my-session/{tokenHash}",
        10,
        0.5,
        "本人会话吊销（正常用户可能一次清多台设备，留突发额度）",
    ),
    (
        "/sso/revoke",
        20,
        1.0,
        "OIDC 令牌吊销端点（RP 侧批量轮换属正常流量，过严会造成集成故障）",
    ),
    // ===== 破坏性 / 重资源：防误操作与批量滥用 =====
    (
        "/system/backup/restore/{backupId}",
        3,
        0.02,
        "备份恢复（覆盖性操作，一分钟内连续恢复即视为异常）",
    ),
    (
        "/system/backup/self-export",
        3,
        0.05,
        "全库自导出（整库外带：数据防泄露面，须与 oper_log 留痕配套）",
    ),
    (
        "/system/backup/download/{backupId}",
        5,
        0.05,
        "整库/整租户快照下载（数据外带面：与自导出同一防线，留出失败重试额度但一分钟内多次下载即异常）",
    ),
    (
        "/system/async-task/{taskId}/download",
        10,
        0.1,
        "异步导出产物下载（b632 数据外带面：产物含全量操作/登录日志或变更留痕，独立限流并出站审计）",
    ),
    (
        "/system/async-import/report/{taskId}",
        10,
        0.1,
        "异步导入失败行报告下载（b636 数据外带面：含原始用户行字段，独立限流并出站审计）",
    ),
    (
        "/system/async-import/{module}/template",
        20,
        1.0,
        "异步导入模板下载（b636：模块权限校验后返回 xlsx 模板）",
    ),
    (
        "/system/async-import/{module}/precheck",
        20,
        0.5,
        "异步导入结构预检（b636：解析/校验重资源入口，配合 HeavyEntry::UserImport 并发闸）",
    ),
    (
        "/system/async-import/{module}/submit",
        5,
        0.1,
        "异步导入任务提交（b636：重资源 + 权限发放面，与同步用户导入同档位）",
    ),
    (
        "/system/tenant/restore/{tenantId}",
        5,
        0.05,
        "租户恢复（平台代管高危操作，配合平台专属守卫）",
    ),
    // ---- b433：回收站写面 ----
    (
        "/system/recycle/restore",
        10,
        0.1,
        "回收站批量恢复（写面：单次最多 100 行，恢复会重占唯一键；\"
            一分钟内连续恢复视为脚本批量操作）",
    ),
    (
        "/system/recycle/purge",
        10,
        0.05,
        "回收站彻底删除（不可逆的物理删除面）。b435 把容量从 3 提到 10、补充速率从 0.02 提到 0.05：\
            本端点是**按分类**调用的（回收站一次只能清一个数据分类，共 22 类），原档位下\
            第 4 个分类就会拿到 429、且补充要等 50 秒——而它同时已有三条约束（只作用于软删行、\
            前端二次确认、需 `system:recycle:purge` 平台权限），3 个令牌挡的不是攻击面而是正常运维\
            （真机取证：一次 5 次调用的正常清理会话被限流 3 次）",
    ),
    (
        "/system/user/{userId}/anonymize",
        5,
        0.05,
        "用户匿名化（GDPR 被遗忘权，不可逆；重复触发即异常）",
    ),
    (
        "/system/user/importData",
        5,
        0.1,
        "批量导入用户（重资源 + 权限发放面，配合解析前的容量上限）",
    ),
    (
        "/common/upload/chunk/init",
        20,
        1.0,
        "分片上传初始化（大文件分片数天然多，过严会打断正常上传；与 complete 信号量互补）",
    ),
    // ===== 批七十六：补齐 `sensitive_route_audit.py` 反向差集（40 条缺口 → 0）=====
    // b74 台账把这一批缺口记为"遗留到下一轮"，并明确"不登记成豁免，逐条登记档位"。
    // 限流匹配只看 MatchedPath（路由模板，不含方法），故同一模板的 POST/PUT 共用一条
    // 档位（下面 `/system/menu`、`/system/role`、`/system/dataRule`、`/system/rateLimit`
    // 各覆盖注册表里的两条写路由）。
    //
    // ---- 审计销毁面（各 `*/clean`：清空即销毁留痕，重复触发本身就该视为异常）----
    (
        "/monitor/frontendError/clean",
        3,
        0.02,
        "前端错误日志清空（审计销毁面；正常运维一天不超过几次，3 次突发后每 50s 一个额度）",
    ),
    (
        "/monitor/jobLog/clean",
        3,
        0.02,
        "调度日志清空（审计销毁面，同上口径）",
    ),
    (
        "/monitor/logininfor/clean",
        3,
        0.02,
        "登录记录清空（爆破取证线索的唯一来源，销毁必须刺眼）",
    ),
    (
        "/monitor/operlog/clean",
        3,
        0.02,
        "操作日志清空（审计销毁面；与链式归档锚点配套，清空后无法重放校验）",
    ),
    (
        "/monitor/webHook/log/clean",
        3,
        0.02,
        "WebHook 投递日志清空（外部回执证据面）",
    ),
    (
        "/system/msg/log/clean",
        3,
        0.02,
        "消息发送记录清空（投递证据面；重试/幂等排查依赖它）",
    ),
    // ---- 批量删除（前端一次勾选把 id 拼进一条请求，故按"次"而非"行"计额度）----
    (
        "/system/user/{id}",
        10,
        0.2,
        "删除用户（账号整理常一次连删 5~10 个，留突发；权限发放面故严于普通治理写）",
    ),
    (
        "/system/role/{id}",
        10,
        0.2,
        "删除角色（连带角色-菜单/用户授权关系收敛，误删放大面广）",
    ),
    (
        "/system/menu/{id}",
        20,
        0.5,
        "删除菜单（树形整理逐节点删除是正常节奏，20 次突发 + 每 2s 一个额度）",
    ),
    // ---- 治理写面（权限/导航/限流自配置）----
    (
        "/system/dataRule",
        30,
        0.5,
        "数据权限规则新增/修改（写坏即全局越权面，但表单编辑节奏低）",
    ),
    (
        "/system/menu",
        30,
        0.5,
        "菜单新增/修改（导航与权限点单一事实源；正常整理一批节点在数十次内）",
    ),
    (
        "/system/menu/updateSort",
        60,
        1.0,
        "菜单批量改排序（拖拽逐条保存，突发额度必须容下一轮完整整理，否则整理到一半被 429 打断且顺序半应用）",
    ),
    (
        "/system/rateLimit",
        10,
        0.1,
        "限流规则新增/修改（限流面自身的配置入口：改坏会放大到全站，且是攻击者试图放宽约束时的直接目标）",
    ),
    (
        "/system/rateLimit/export",
        10,
        0.1,
        "限流规则导出（当前生效档位即防护拓扑情报）",
    ),
    (
        "/system/role",
        30,
        0.5,
        "角色新增/修改（权限集合的直接写入面）",
    ),
    (
        "/system/role/authUser/cancel",
        20,
        0.3,
        "取消单个用户角色（授权收敛，逐人操作节奏）",
    ),
    (
        "/system/role/authUser/cancelAll",
        10,
        0.1,
        "批量取消用户角色（一次作用整批人，误用/滥用影响面大）",
    ),
    (
        "/system/role/authUser/selectAll",
        10,
        0.1,
        "批量发放角色（提权面：一次把整批人挂上某角色）",
    ),
    (
        "/system/role/changeStatus",
        20,
        0.3,
        "角色停用/启用（停用即批量剥夺权限，应急时确实需要反复切换，故中等档）",
    ),
    (
        "/system/role/dataScope",
        20,
        0.3,
        "角色数据范围调整（越权边界写入面）",
    ),
    ("/system/role/export", 10, 0.1, "角色导出（权限拓扑外带）"),
    (
        "/system/tenant/domain",
        10,
        0.2,
        "租户域名新增（域名绑定即租户解析入口，配错/抢注都需刺眼）",
    ),
    (
        "/system/tenant/domain/changeStatus",
        10,
        0.2,
        "租户域名停用/启用（停用即该租户入口失效）",
    ),
    (
        "/system/tenant/domain/primary",
        5,
        0.05,
        "租户主域名切换（直接改变解析入口，一分钟内连续切换必属异常）",
    ),
    (
        "/system/tenant/domain/verify/{domainId}",
        5,
        0.05,
        "租户域名归属校验（触发真实 DNS 查询：既是治理写也是出站探测面）",
    ),
    (
        "/system/tenant/domain/{domainId}",
        10,
        0.2,
        "删除租户域名（解绑即入口消失）",
    ),
    // ---- b102：平台代理写面（此前只有 restore 有档）----
    (
        "/system/tenant",
        5,
        0.05,
        "租户开户/编辑（一次开户级联写部门+角色+菜单+管理员，属平台代管重写面；\
         一分钟内连续开户必属脚本行为）",
    ),
    (
        "/system/config",
        10,
        0.1,
        "参数新增/修改（可写安全相关开关与密钥类配置；改坏即全站行为漂移，\
         且是攻击者试图放宽约束时的直接目标）",
    ),
    // ---- 出站探测面（目标由管理员给定 ⇒ SSRF / 成本 / 元数据读取）----
    (
        "/monitor/webHook/{id}/test",
        5,
        0.05,
        "WebHook 连通性测试（向管理员填写的 URL 发起真实出站请求 = SSRF 面，也是外部靶场的打点入口）",
    ),
    (
        "/system/webhook/{id}/test-send",
        5,
        0.05,
        "WebHook 测试发送（同上出站面，且会真实投递一条事件）",
    ),
    (
        "/system/aiConfig/test",
        5,
        0.05,
        "AI 配置连通性测试（出站调用推理服务：成本 + SSRF 双面，测试按钮不该被脚本刷）",
    ),
    (
        "/system/msg/channel/test/{channelId}",
        5,
        0.05,
        "消息渠道测试（按渠道配置真实调用网关/SMTP，凭据错误时反复重试会触发云厂商封禁）",
    ),
    (
        "/system/uploadConfig/test",
        5,
        0.05,
        "对象存储配置测试（真实写探针到远端桶）",
    ),
    (
        "/system/uploadConfig/switchBackend",
        5,
        0.05,
        "存储后端切换（一次调用即改变所有后续落盘位置，运维编排动作必须低频且留痕）",
    ),
    (
        "/tool/gen/synchDb/{tableName}",
        10,
        0.2,
        "代码生成按表同步库结构（逐表读元数据，批量同步是正常流程但每张表一次点击）",
    ),
    // ---- 整库/整租户外带 ----
    (
        "/system/backup/tenant-export/{tenantId}",
        3,
        0.02,
        "整租户导出（数据防泄露面：与自导出同档，配合操作日志留痕）",
    ),
    (
        "/monitor/operlog/archive/{anchorId}",
        3,
        0.02,
        "合规归档下载（单卷上限 512MB 的全租户审计数据外带；并发闸只封同时、本档封反复）",
    ),
    (
        "/system/audit-change/export",
        5,
        0.05,
        "变更留痕 CSV 导出（全量变更数据的合规外带；导出并发闸不封频率，故单列一档）",
    ),
    (
        "/system/ai/history/admin/export",
        5,
        0.05,
        "AI 历史管理导出（跨租户问答与 SQL 的批量外带；导出并发闸不封频率）",
    ),
    // ---- 凭据吊销 ----
    (
        "/system/user/profile/tokens/{patId}",
        10,
        0.1,
        "本人令牌吊销（可逆破坏性操作；批量吊销他人凭据是典型越权试探面）",
    ),
    // ---- 会话闸门 ----
    (
        "/monitor/logininfor/unlock/{userName}",
        5,
        0.05,
        "解锁被锁定的账号（它本身就是爆破闸门，因此自己必须更严——否则成为绕过锁定的旁路）",
    ),
    (
        "/monitor/online/batchLogout",
        10,
        0.2,
        "批量强制下线（一次作用于多台在线设备，误用即大面积打断）",
    ),
    // ---- b200：sensitive_route_audit 正则盲区收口（链式/全限定名写法漏采 5 条）----
    // 限流按 MatchedPath 精确匹配路由模板、未命中回落全局 `*`；这 5 条写端点此前因审计
    // 正则只认"参数首位的裸方法名"而漏采，实际一直回落到宽松的 `*` 全局档位。补齐自有档位。
    (
        "/system/dataRule/{id}",
        10,
        0.1,
        "删除数据权限规则（治理写面；写坏/删光即全局越权面，严于同族的新增/修改）",
    ),
    (
        "/system/rateLimit/{id}",
        10,
        0.1,
        "删除限流规则（限流面自配置的删除入口：一次删除即放宽全站约束，平台专属高危）",
    ),
    (
        "/system/role/field-perm/{roleId}",
        10,
        0.1,
        "保存角色字段权限矩阵（改这些等于改「谁能看哪些字段」，属治理写面）",
    ),
    (
        "/system/backup/{backupId}",
        3,
        0.02,
        "删除备份（审计销毁面：备份一旦删掉无法重放校验，重复删除本身就该视为异常）",
    ),
    (
        "/system/user/profile/tokens",
        5,
        0.05,
        "自助新建 PAT（签发 AK/SK：明文仅返回一次，与 rotate-ak 同属最高危凭据面）",
    ),
    // ---- b640：异步任务人工控制（取消排队任务 / 重试失败或取消任务）----
    (
        "/system/task/{taskId}/cancel",
        20,
        0.5,
        "取消排队中的异步导入/导出任务（写面：状态机 CAS + 唤醒 worker，防连点与批量扫任务）",
    ),
    (
        "/system/task/{taskId}/retry",
        10,
        0.1,
        "重试失败/取消的异步任务（写面：读源文件+新建任务+写幂等槽，重活入口须防批量重放）",
    ),
    // ---- b645：公开下载分享链接（签发/撤销/匿名领取）----
    (
        "/system/profile/download-shares",
        20,
        0.2,
        "签发异步任务产物的公开分享链接（写面：生成 bearer 级下载令牌，防批量签发与探测）",
    ),
    (
        "/system/profile/download-shares/{shareId}",
        20,
        0.2,
        "撤销公开下载分享链接（写面：立即失效匿名外带入口，防批量扫链接 id）",
    ),
    (
        "/public/async-download/{token}",
        30,
        0.5,
        "公开分享链接匿名下载（免鉴权外带出口：随机令牌防枚举 + 独立桶防高频拖取）",
    ),
    // ---- b684 / 路线图 M5：MQ outbox 死信人工重放（平台运维写面）----
    (
        "/monitor/mq/outbox/replay",
        5,
        0.05,
        "MQ outbox 死信人工重放（平台运维写操作：批量 100 上限外再加独立桶，防连点与批量扫死信）",
    ),
];

/// 敏感限流档位的 HTTP 方法范围**例外表**。
///
/// `sys_rate_limit` 只按 `route_pattern` 匹配、没有 method 列；当同一路由模板同时承载
/// **读接口**与敏感写接口（例如 `GET /system/user/profile/tokens` 列表 + `POST` 新建、
/// `GET /system/backup/{backupId}` 详情 + `DELETE` 删除）时，若 read 请求也命中紧档位，
/// 正常浏览（进个人中心子页、连看几条备份详情）会被误伤成 429。
///
/// 口径：只有登记在此表的路由按方法命中；表外的路由保持原语义（所有方法都走独立档位，
/// 例如纯 GET 数据外带接口 `/monitor/operlog/archive/{anchorId}`、纯写端点）。
/// 未登记路由默认放行所有方法，登记路由不在方法白名单内时由中间件回落 `*` 全局档。
pub const SENSITIVE_TIER_METHOD_SCOPES: &[(&str, &[&str])] = &[
    ("/system/user/profile/tokens", &["POST"]),
    ("/system/user/{id}", &["DELETE"]),
    ("/system/role/{id}", &["DELETE"]),
    ("/system/menu/{id}", &["DELETE"]),
    ("/system/role/field-perm/{roleId}", &["PUT"]),
    ("/system/rateLimit/{id}", &["DELETE"]),
    ("/system/backup/{backupId}", &["DELETE"]),
    ("/system/dataRule/{id}", &["PUT", "DELETE"]),
    (
        "/system/oauth/client/{id}/rotate-secret",
        &["POST", "DELETE"],
    ),
    // b645：同一路径模板同时承载 GET 列表与 POST 签发，只有写方法命中紧档位
    ("/system/profile/download-shares", &["POST"]),
];

/// 判断请求方法是否应命中该路由的敏感档位。
///
/// 未在 [`SENSITIVE_TIER_METHOD_SCOPES`] 登记 ⇒ 所有方法照旧命中独立档位；
/// 已登记 ⇒ 仅登记的方法命中，其余方法（典型是 GET/HEAD 读接口）回落 `*` 全局档。
pub fn sensitive_tier_method_allowed(route: &str, method: &str) -> bool {
    match SENSITIVE_TIER_METHOD_SCOPES
        .iter()
        .find(|(pattern, _)| *pattern == route)
    {
        Some((_, methods)) => methods
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(method)),
        None => true,
    }
}

/// 幂等播种敏感操作限流档位。
///
/// 只补**缺失**的 `route_pattern`：已存在则保持现值（运行态优先，管理员在管理端调过的
/// 配额不得被启动流程悄悄改回去）。返回新插入条数，供启动日志与测试断言。
pub async fn ensure_sensitive_rate_limit_tiers(db: &DatabaseConnection) -> anyhow::Result<usize> {
    // 先读后派生写：一次 IN 查询取回"已存在的 route_pattern 集合"，替代逐条点查。
    // b89 由 `rust_hygiene_scan` 在新采集面上抓回这一处 N+1（19 条 = 19 次往返）。
    // 谓词形状与改造前**逐字相同**（`route_pattern ∈ 矩阵`，无租户过滤——本表是平台级
    // 限流档位表），所以读侧与写侧共用同一集合，不引入新的作用域口径。
    let patterns: Vec<String> = SENSITIVE_LIMIT_TIERS
        .iter()
        .map(|(p, _, _, _)| (*p).to_string())
        .collect();
    let existing: std::collections::HashSet<String> = Entity::find()
        .filter(Column::RoutePattern.is_in(patterns))
        .all(db)
        .await?
        .into_iter()
        .map(|m| m.route_pattern)
        .collect();
    let mut inserted = 0usize;
    for (pattern, capacity, refill, description) in SENSITIVE_LIMIT_TIERS {
        if existing.contains(*pattern) {
            continue;
        }
        let now = datetime::now_naive();
        ActiveModel {
            route_pattern: Set((*pattern).to_string()),
            capacity: Set(*capacity),
            refill_per_second: Set(*refill),
            enabled: Set(true),
            description: Set(Some((*description).to_string())),
            create_by: Set(Some("system".to_string())),
            create_time: Set(Some(now)),
            update_by: Set(Some("system".to_string())),
            update_time: Set(Some(now)),
            ..Default::default()
        }
        .insert(db)
        .await?;
        inserted += 1;
    }
    if inserted > 0 {
        tracing::info!("已为 {inserted} 个敏感操作插入独立限流档位（b72，AGENTS C.10）");
    }
    Ok(inserted)
}

#[cfg(test)]
mod tests {
    use super::*;

    // 路由注册面的采集（文件清单 / 去注释文本 / `.route(...)` 拆分）**不在这里**——
    // 它与 `middleware::request_timeout` 的档位形状锁是同一类判据（登记表必须与 router
    // 逐字对账），两份实现必漂（AGENTS ㉘"同一句纪律写几遍就有几个严格度"）。
    // b140 起统一走 `common::prod_scan` 的单源采集器。
    use crate::common::prod_scan::{route_blocks, router_registry};

    /// GET 数据外带路径形态：`…/download`、`…/download/{id}`、`…/export`、
    /// `…/archive/{id}`。列表/详情（`/archive-anchors`、`/…/{id}`）不算外带。
    fn is_egress_route(path: &str) -> bool {
        path.ends_with("/download")
            || path.contains("/download/")
            || path.ends_with("/export")
            || (path.contains("/archive/") && path.contains('{'))
    }

    /// 数据外带 GET 路由的豁免表：**只能放"不是整库/全量审计外带面"的入口**，逐条带理由。
    const EGRESS_LIMIT_EXEMPT: &[(&str, &str)] = &[
        (
            "/common/download",
            "通用附件下载：逐文件权限校验、单文件体积受限，且每页每次点击都会触发——给它加独立档位等于把附件下载变成低频操作；非整库/全量审计外带面",
        ),
        (
            "/common/download/resource",
            "单资源下载（头像/预览等）：按 uploads/ 前缀与请求者租户读存储，越权 403；它是页面渲染路径上的逐资源请求，加档会直接打断正常浏览而非拦住外带",
        ),
    ];

    /// 形状锁：矩阵里每条 `route_pattern` **必须**是 router 已注册的路由模板。
    ///
    /// 为什么单独锁这一条：限流匹配是"`MatchedPath` 模板**精确**相等，未命中静默回落 `*`"。
    /// 于是写错一个字符（漏 `{id}`、多一段前缀、用了 `:id` 老语法）不会报错、不会变红，
    /// 只会让这条规则**永久不生效**——看起来"已配限流"，实际全靠全局兜底。
    /// 这类"静默失效"正是 AGENTS C.10 要防的形态，必须机械对账。
    #[test]
    fn every_sensitive_pattern_is_a_registered_route_template() {
        let registry = router_registry();
        let mut missing = Vec::new();
        for (pattern, _, _, _) in SENSITIVE_LIMIT_TIERS {
            // router 里以 `.route("/x/{id}", …)` 注册，故按"带引号的完整模板"检索
            let needle = format!("\"{pattern}\"");
            if !registry.contains(&needle) {
                missing.push(*pattern);
            }
        }
        assert!(
            missing.is_empty(),
            "以下敏感操作限流规则在 router 中找不到同字面量的路由模板（将静默回落 `*`）：{missing:?}"
        );
    }

    /// 反向锁（b137）：**每一条 GET 数据外带路由都必须有独立限流档，或带理由豁免**。
    ///
    /// 只锁"档位 ⊆ 路由表"是单向的：新增一条 `GET /xx/download` 不登记档位，
    /// 既有三把锁全绿，而这条出口只剩全局默认（100 突发 / 10·s⁻¹）兜底——
    /// 这正是备份下载、合规归档下载、变更留痕导出长期的状态（AGENTS C.10）。
    /// 采集面由路由注册派生（`is_egress_route` 判形态），豁免必须仍命中且理由自足。
    #[test]
    fn get_egress_routes_are_rate_limited_or_exempt() {
        let registry = router_registry();
        let blocks = route_blocks(&registry);
        assert!(
            blocks.len() >= 200,
            "路由注册解析面异常（只有 {} 块，解析器或采集面坏了）",
            blocks.len()
        );
        let derived: Vec<String> = blocks
            .iter()
            .filter(|(p, body)| body.contains("get(") && is_egress_route(p))
            .map(|(p, _)| p.clone())
            .collect();
        for must in [
            "/system/backup/download/{backupId}",
            "/monitor/operlog/archive/{anchorId}",
            "/system/audit-change/export",
            "/system/ai/history/admin/export",
            "/common/download",
            "/common/download/resource",
        ] {
            assert!(
                derived.iter().any(|p| p == must),
                "派生面漏掉了已知 GET 外带路由 {must}（采集面失效，不是通过）"
            );
        }
        let mut missing = Vec::new();
        for p in &derived {
            let tiered = SENSITIVE_LIMIT_TIERS.iter().any(|(r, ..)| r == p);
            let exempt = EGRESS_LIMIT_EXEMPT.iter().any(|(r, _)| r == p);
            if !tiered && !exempt {
                missing.push(p.clone());
            }
        }
        assert!(
            missing.is_empty(),
            "以下 GET 数据外带路由既没有独立限流档、也未被豁免（新增加档位或登记豁免理由）：{missing:?}"
        );
        for (p, why) in EGRESS_LIMIT_EXEMPT {
            assert!(
                derived.iter().any(|d| d == p),
                "豁免条目 {p} 已不再命中 GET 外带面，必须撤销这条豁免"
            );
            assert!(
                why.chars().count() >= 12 && !why.contains("同上"),
                "豁免 {p} 的理由必须逐条自足（≥12 字符、禁跨条目指代）"
            );
        }
    }

    /// 反脆弱：解析器与谓词必须能区分"外带 GET"与"列表/写操作"两种形状。
    #[test]
    fn egress_surface_parsers_are_falsifiable() {
        let sample = "Router::new()\n\
             .route(\"/x/download/{id}\", get(h::download))\n\
             .route(\"/y/export\", get(h::export))\n\
             .route(\"/z\", post(h::z))\n\
             .route(\"/w/archive/{id}\", post(h::w))\n\
             .route(\"/v\", get(h::v));\n";
        let blocks = route_blocks(sample);
        assert_eq!(blocks.len(), 5, "多行注册必须逐块解析：{blocks:?}");
        let derived: Vec<String> = blocks
            .iter()
            .filter(|(p, body)| body.contains("get(") && is_egress_route(p))
            .map(|(p, _)| p.clone())
            .collect();
        assert_eq!(
            derived,
            vec!["/x/download/{id}", "/y/export"],
            "只有 GET 的外带形态进面（POST 导出走并发闸，不在此锁）"
        );
        assert!(!is_egress_route("/monitor/operlog/archive-anchors"));
        assert!(!is_egress_route("/system/audit-change/list"));
        assert!(!is_egress_route("/system/backup/list"));
        assert!(is_egress_route("/monitor/operlog/archive/{anchorId}"));
        assert!(is_egress_route("/system/backup/download/{backupId}"));
        assert!(is_egress_route("/common/download"));
    }

    /// 档位单调性：敏感操作必须**严格严于**全局默认（100 / 10·s⁻¹），否则"配了等于没配"。
    #[test]
    fn sensitive_tiers_are_strictly_tighter_than_global_default() {
        const GLOBAL_CAPACITY: i32 = 100;
        const GLOBAL_REFILL: f64 = 10.0;
        for (pattern, capacity, refill, _) in SENSITIVE_LIMIT_TIERS {
            assert!(
                *capacity < GLOBAL_CAPACITY && *refill < GLOBAL_REFILL,
                "{pattern} 档位 (capacity={capacity}, refill={refill}) 未严格严于全局默认 \
                 ({GLOBAL_CAPACITY}, {GLOBAL_REFILL})，独立限流形同虚设"
            );
            assert!(*capacity >= 1 && *refill > 0.0, "{pattern} 档位非法");
        }
    }

    /// 模板参数名必须与 router 的 `{}` 风格一致（axum 0.8；`:id` 是 0.6 老语法，
    /// 混用会既匹配不上又看不出错误）。
    #[test]
    fn sensitive_patterns_use_axum_curly_placeholders() {
        for (pattern, _, _, _) in SENSITIVE_LIMIT_TIERS {
            assert!(
                !pattern.contains(':'),
                "{pattern} 含 `:`，疑似旧的 `:id` 路径参数写法；本仓路由模板用 `{{id}}`"
            );
        }
    }

    /// 方法范围判定：读方法不消耗严格写档位，写方法仍按独立档位限流。
    #[test]
    fn sensitive_tier_method_scope_is_explicit_and_falsifiable() {
        assert!(sensitive_tier_method_allowed(
            "/system/user/profile/tokens",
            "POST"
        ));
        assert!(sensitive_tier_method_allowed(
            "/system/user/profile/tokens",
            "post"
        ));
        assert!(!sensitive_tier_method_allowed(
            "/system/user/profile/tokens",
            "GET"
        ));
        assert!(!sensitive_tier_method_allowed(
            "/system/backup/{backupId}",
            "GET"
        ));
        assert!(sensitive_tier_method_allowed(
            "/system/backup/{backupId}",
            "DELETE"
        ));
        assert!(!sensitive_tier_method_allowed(
            "/system/role/field-perm/{roleId}",
            "GET"
        ));
        assert!(sensitive_tier_method_allowed(
            "/system/role/field-perm/{roleId}",
            "PUT"
        ));
        // 表外路由保持原语义：纯 GET 外带接口也命中独立档位
        assert!(sensitive_tier_method_allowed(
            "/monitor/operlog/archive/{anchorId}",
            "GET"
        ));
        assert!(sensitive_tier_method_allowed(
            "/system/user/resetPwd",
            "GET"
        ));
    }

    /// 反向锁：敏感档位路由若同时注册了 `get(...)` 与写方法，必须登记方法范围且不得把
    /// GET 放进白名单——否则新增一条详情/列表 GET 就会静默被严格写档误伤成 429。
    #[test]
    fn mixed_read_write_sensitive_routes_declare_method_scopes() {
        let registry = router_registry();
        let blocks = route_blocks(&registry);
        for (path, body) in &blocks {
            let is_sensitive = SENSITIVE_LIMIT_TIERS.iter().any(|(r, ..)| r == path);
            if !is_sensitive {
                continue;
            }
            let has_get = body.contains("get(");
            let has_write = ["post(", "put(", "delete(", "patch("]
                .iter()
                .any(|m| body.contains(m));
            if has_get && has_write {
                let (_, methods) = SENSITIVE_TIER_METHOD_SCOPES
                    .iter()
                    .find(|(r, _)| r == path)
                    .unwrap_or_else(|| {
                        panic!(
                            "敏感路由 {path} 同时承载 GET 与写方法，必须在 SENSITIVE_TIER_METHOD_SCOPES 声明写方法白名单"
                        )
                    });
                assert!(
                    !methods.iter().any(|m| m.eq_ignore_ascii_case("GET")),
                    "敏感路由 {path} 的方法白名单不得包含 GET（读请求必须回落全局档）"
                );
            }
        }
        for (pattern, methods) in SENSITIVE_TIER_METHOD_SCOPES {
            assert!(
                SENSITIVE_LIMIT_TIERS.iter().any(|(r, ..)| r == pattern),
                "SENSITIVE_TIER_METHOD_SCOPES 中的 {pattern} 不在 SENSITIVE_LIMIT_TIERS 内（陈旧条目）"
            );
            assert!(!methods.is_empty(), "{pattern} 的方法白名单不得为空");
            for method in *methods {
                assert!(
                    matches!(*method, "POST" | "PUT" | "DELETE" | "PATCH"),
                    "{pattern} 的方法白名单含非写方法 {method}"
                );
            }
        }
    }
}
