// stepby-axum/src/common/audit_tables.rs
//! 治理面审计台账（b467）：**哪些表的写操作必须留痕**的唯一事实源。
//!
//! ## 为什么必须有这个文件
//!
//! b459–b466 六轮都是**逐表**补审计 + **逐文件**形状锁
//! （`include_str!("本文件")` + 方法名清单）。这条路解决了一个个存量缺陷，
//! 但留下一个结构性缺口：
//!
//! > **新增一张治理表时，没有任何判据会红。**
//!
//! 每轮挂账里都写着这一条，却一直没做。根因是"治理面"缺一个**可执行的判定口径**——
//! 每轮都在临场讨论"这张表算不算治理面"，讨论结果散落在注释里，没人能对账。
//!
//! 本文件把口径固化成三分类 + 一张表，并配一条双向对账锁：
//! **代码里出现的审计表名 ⊆ 本台账，且本台账里标 `Governance` 的表必须真的被审计**。
//!
//! ## 判定口径（AGENTS 第 21 条的可执行版本）
//!
//! 问：**「这张表的某一行被改掉之后，谁的能力变了？」**
//!
//! - 答"某个主体能访问的东西变了" ⇒ [`AuditClass::Governance`]，**必须留痕**；
//! - 答"没人能力变"（进度、心跳、`last_used`、日志正文、记账）⇒ [`AuditClass::Data`]，
//!   **不得留痕**（加了就是用噪声淹没真实信号）；
//! - 表本身是审计/共享态/关联表的承载 ⇒ [`AuditClass::Infra`]，不适用。
//!
//! ## 三分类为什么必须存在
//!
//! 只有"要审计"和"不审计"两分类时，**"漏登记"与"明确不需要"在报告里同形**——
//! 这正是 b459–b466 六轮反复踩的根源。`Data` 必须显式登记且带理由，
//! 才能让"这张表没审计"成为一个**被写下来的决定**，而不是一个疏漏。

/// 一张表在审计面上的归类。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditClass {
    /// 治理面：改一行就换掉一个信任关系 ⇒ **必须**留痕。
    Governance,
    /// 数据面：改一行不改变任何人的能力 ⇒ **不得**留痕（噪声比缺失更贵）。
    Data,
    /// 基础设施：审计链自身 / 共享态 / 纯关联表 ⇒ 不适用。
    Infra,
}

/// 审计动作位（b468 追加）。
///
/// 只断言"这张表至少被审计过一次"是**不够的**：一张表若有 4 处审计
/// （INSERT/UPDATE/DELETE/状态变更），删掉其中任意一处，另外三处仍在
/// ⇒ "出现过"依然成立。b468 的变异验证正是这么绿的（M1/M2/M3 全绿）。
///
/// 所以 `Governance` 表必须声明**它需要覆盖哪些动作**，判据按
/// (表名, 动作) 二维对账。这与 b463 在 `sys_data_rule` 上立的 MULTI_BRANCH
/// 是同一个修法，只是从"逐文件"提升到了"台账级"。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuditAct {
    Insert,
    Update,
    Delete,
}

/// 治理面/数据面台账的一条登记。
pub struct AuditTable {
    /// 表名（与 `audit_*` 调用里的字面量一致）。
    pub table: &'static str,
    pub class: AuditClass,
    /// **为什么**归这一类。`Data` / `Infra` 必须写清"改一行谁的能力变了 = 没人"。
    pub why: &'static str,
    /// 该表**必须覆盖**的动作集合（仅 `Governance` 生效；其余为空）。
    pub acts: &'static [AuditAct],
}

use AuditClass::{Data, Governance, Infra};

/// 治理面审计台账 —— **唯一事实源**。
///
/// 新增一张表时：先按 `AuditClass` 文档里的问法判类，再登记到这里。
/// 判据 `audit_ledger_matches_code` 会双向对账：
/// - 代码里出现、台账里没有 ⇒ 红（"加了审计但没登记理由"）；
/// - 台账标 `Governance`、代码里没有 ⇒ 红（"登记了必须留痕但没做"）。
pub const AUDIT_TABLES: &[AuditTable] = &[
    // ==================== 治理面（必须留痕） ====================
    AuditTable {
        table: "sys_user",
        class: Governance,
        why: "用户账号：改密码/状态/部门 = 改谁能登录、能看哪些数据",
        acts: &[AuditAct::Insert, AuditAct::Update, AuditAct::Delete],
    },
    AuditTable {
        table: "sys_role",
        class: Governance,
        why: "角色：改权限字符串/数据范围 = 改一组人的能力边界",
        acts: &[AuditAct::Insert, AuditAct::Update, AuditAct::Delete],
    },
    AuditTable {
        table: "sys_dept",
        class: Governance,
        why: "部门：数据权限的部门维度，改父子关系 = 改可见数据面",
        acts: &[AuditAct::Insert, AuditAct::Update, AuditAct::Delete],
    },
    AuditTable {
        table: "sys_post",
        class: Governance,
        why: "岗位：用户归属维度之一",
        acts: &[AuditAct::Insert, AuditAct::Update, AuditAct::Delete],
    },
    AuditTable {
        table: "sys_menu",
        class: Governance,
        why: "菜单/按钮：perms 键的载体，改它 = 改谁能看到/点到什么",
        acts: &[AuditAct::Insert, AuditAct::Update, AuditAct::Delete],
    },
    AuditTable {
        table: "sys_config",
        class: Governance,
        why: "系统参数：部分键直接控制安全开关（是否强制 2FA 等）",
        acts: &[AuditAct::Insert, AuditAct::Update, AuditAct::Delete],
    },
    AuditTable {
        table: "sys_dict_type",
        class: Governance,
        why: "字典类型：枚举值的定义面，改它会让下游精确匹配静默失效",
        acts: &[AuditAct::Insert, AuditAct::Update, AuditAct::Delete],
    },
    AuditTable {
        table: "sys_dict_data",
        class: Governance,
        why: "字典数据：同上（值域与展示口径）",
        acts: &[AuditAct::Insert, AuditAct::Update, AuditAct::Delete],
    },
    AuditTable {
        table: "sys_notice",
        class: Governance,
        why: "公告：全站可见内容，改正文 = 以官方名义发布任意内容",
        acts: &[AuditAct::Insert, AuditAct::Update, AuditAct::Delete],
    },
    AuditTable {
        table: "sys_job",
        class: Governance,
        why: "定时任务：改 cron/调用目标 = 让系统在指定时刻执行指定逻辑",
        acts: &[AuditAct::Insert, AuditAct::Update, AuditAct::Delete],
    },
    AuditTable {
        table: "sys_tenant",
        class: Governance,
        why: "租户：改状态/套餐 = 改整个租户的可用能力",
        acts: &[AuditAct::Insert, AuditAct::Update, AuditAct::Delete],
    },
    AuditTable {
        table: "sys_tenant_domain",
        class: Governance,
        why: "域名绑定决定「哪个域名把请求路由进哪个租户」= 登录入口归属（b459）",
        acts: &[AuditAct::Insert, AuditAct::Update, AuditAct::Delete],
    },
    AuditTable {
        table: "sys_pat",
        class: Governance,
        why: "长期 API 凭证：签发即可绕过密码/2FA 以该用户身份调用（b459）",
        acts: &[AuditAct::Insert, AuditAct::Update],
    },
    AuditTable {
        table: "sys_oauth_client",
        class: Governance,
        why: "SSO 客户端：改 redirect_uris = 把授权码引导到自己地址（b460）",
        acts: &[AuditAct::Insert, AuditAct::Update, AuditAct::Delete],
    },
    AuditTable {
        table: "sys_user_credential",
        class: Governance,
        why: "WebAuthn 凭据：增删一行 = 增删一台能免密登录的设备（b461）",
        acts: &[AuditAct::Insert, AuditAct::Delete],
    },
    AuditTable {
        table: "sys_rate_limit",
        class: Governance,
        why: "限流阈值：调大 capacity = 直接放开暴力破解/撞库的速率上限（b462）",
        acts: &[AuditAct::Insert, AuditAct::Update, AuditAct::Delete],
    },
    AuditTable {
        table: "sys_data_rule",
        class: Governance,
        why: "数据权限规则：改 rule_value/op = 直接改某角色的行可见范围（b463）",
        acts: &[AuditAct::Insert, AuditAct::Update, AuditAct::Delete],
    },
    AuditTable {
        table: "sys_oauth_provider",
        class: Governance,
        why: "登录信任锚：改 authorize/token/userinfo URL = 把登录链指向攻击者（b464）",
        acts: &[AuditAct::Insert, AuditAct::Update, AuditAct::Delete],
    },
    AuditTable {
        table: "sys_msg_channel",
        class: Governance,
        why: "通知渠道：改 SMTP 主机/短信网关 = 系统通知（含验证码）经过攻击者（b465）",
        acts: &[AuditAct::Insert, AuditAct::Update, AuditAct::Delete],
    },
    AuditTable {
        table: "sys_msg_template",
        class: Governance,
        why: "通知模板：改正文 = 以官方身份发出伪造通知（b466）",
        acts: &[AuditAct::Insert, AuditAct::Update, AuditAct::Delete],
    },
    AuditTable {
        table: "sys_web_hook",
        class: Governance,
        why: "出站 WebHook：改 URL/密钥/事件订阅 = 把内部事件推给任意外部地址",
        acts: &[AuditAct::Insert, AuditAct::Update, AuditAct::Delete],
    },
    AuditTable {
        table: "gen_table",
        class: Governance,
        why: "代码生成配置：改表/列配置 = 生成出的代码形态（含权限键）",
        acts: &[AuditAct::Insert, AuditAct::Update, AuditAct::Delete],
    },
    AuditTable {
        table: "sys_report",
        class: Governance,
        why: "报表定义：改数据集/筛选条件 = 改「谁能看到哪些统计口径的数据」\
              （报表可跨表聚合，改它等于绕过行级数据权限取数）",
        acts: &[AuditAct::Insert, AuditAct::Update, AuditAct::Delete],
    },
    AuditTable {
        table: "sys_report_sub",
        class: Governance,
        why: "报表订阅：改接收人/频率 = 把报表内容定期发给任意人（含租户外邮箱），\
              是数据外流的一条常设通道",
        acts: &[AuditAct::Insert, AuditAct::Update, AuditAct::Delete],
    },
    AuditTable {
        table: "sys_scim_group",
        class: Governance,
        why: "SCIM 组：改组成员 = 通过身份供给把用户放进某个权限集合，\
              是「谁能访问什么」的间接授予路径",
        acts: &[AuditAct::Insert, AuditAct::Update, AuditAct::Delete],
    },
    // ==================== 数据面（不得留痕） ====================
    //
    // 这一组的存在本身就是本文件的主要价值：让"不审计"成为一个**写下来的决定**，
    // 而不是一个没人注意到的疏漏。
    AuditTable {
        table: "sys_oper_log",
        class: Data,
        why: "操作日志本身：每次请求都写，再审计它就是拿流水淹没信号",
        acts: &[],
    },
    AuditTable {
        table: "sys_logininfor",
        class: Data,
        why: "登录日志：每次登录都写（含失败），属记账不属能力变更",
        acts: &[],
    },
    AuditTable {
        table: "sys_job_log",
        class: Data,
        why: "调度日志：每次跑任务都写",
        acts: &[],
    },
    AuditTable {
        table: "sys_msg_send_log",
        class: Data,
        why: "发送记录：每次投递都写",
        acts: &[],
    },
    AuditTable {
        table: "sys_web_hook_log",
        class: Data,
        why: "WebHook 投递记录：每次投递都写",
        acts: &[],
    },
    AuditTable {
        table: "sys_frontend_error",
        class: Data,
        why: "前端错误遥测：高频机器通道（保留期 7 天），审计它等于审计遥测流水",
        acts: &[],
    },
    AuditTable {
        table: "sys_user_pref",
        class: Data,
        why: "用户偏好（主题/语言/通知开关）本身只影响本人界面；b635 起共享筛选方案的创建共享/改共享/取消共享/删除/所有权转移在写路径显式写入 sys_audit_change（仅共享治理动作留痕，普通私有偏好与未共享方案不逐次审计）",
        acts: &[],
    },
    AuditTable {
        table: "sys_notice_read",
        class: Data,
        why: "公告已读标记：用户自己点一下，不改变任何能力",
        acts: &[],
    },
    AuditTable {
        table: "sys_oauth_consent",
        class: Data,
        why: "OAuth 同意记录：用户在同意页点一次即写，属用户自身的授权动作记录；\
              真正的治理动作（client 配置）已在 sys_oauth_client 留痕",
        acts: &[],
    },
    AuditTable {
        table: "sys_oauth_user",
        class: Data,
        why: "第三方身份绑定：绑/解绑由用户自己在 profile 触发（`bind_oauth` /\
              `unbind_oauth`，均按 operator 本人收敛），它不授予任何本系统能力——\
              能不能用某个 IdP 登录由 sys_oauth_provider 的 `auto_create_user` /\
              `enabled` 决定，而那张表的三个治理动作已在其写路径留痕。\
              改一条绑定只影响「这个用户用哪个第三方账号登录」，\
              不改变任何人对本系统的访问范围",
        acts: &[],
    },
    AuditTable {
        table: "sys_flow_log",
        class: Data,
        why: "流程流转日志：每步审批都写，属过程记录",
        acts: &[],
    },
    AuditTable {
        table: "sys_op_recording_run",
        class: Data,
        why: "录制回放运行记录：每次回放都写",
        acts: &[],
    },
    AuditTable {
        table: "sys_op_recording",
        class: Governance,
        why: "操作录制脚本抬头：改 `status=draft` 让它不再可追加、改 `owner`/`name` 换掉\
              脚本归属与用途，而脚本本身会被「录制命令」拿去驱动真实 UI 操作 ⇒ \
              **改一行等于换掉一段能被重放的自动化能力**。\
              刻意按通道分：`touch_meta`（改名/说明/状态）与 `delete`（连同步骤/运行记录清空）\
              必须留痕；`mark_run`（写 last_run_status，每次回放都写）是派生列、\
              不改变任何人的能力，**不得留痕**——否则用回放流水淹没真实信号。",
        acts: &[AuditAct::Update, AuditAct::Delete],
    },
    AuditTable {
        table: "sys_op_recording_step",
        class: Data,
        why: "录制步骤明细：脚本的组成部分，随主体一起变更。\
              ⚠ b469 修正：原文用一句「覆盖已由主体完成」的免责声明，而\
              `sys_op_recording` 主体当时零 audit_ —— 那个前提是假的。\
              台账里的理由必须能被判据验证，否则「写下的决定」会变成\
              「看起来有决定、实际是空话」。\
              现在主体已按通道分（`touch_meta` 审计 / `mark_run` 不审计），\
              本表仍随主体走，故维持 Data。",
        acts: &[],
    },
    AuditTable {
        table: "sys_task",
        class: Data,
        why: "任务进度中心：每条记录是「某次导出/回放跑到第几步」，\
              改它只影响进度条的显示数字，不改变任何人的访问能力",
        acts: &[],
    },
    // ==================== b469 补登记：迁移里有、台账里缺的 7 张 ====================
    //
    // 立的案：把「迁移 + initialize 里 CREATE 出来的 sys_/gen_ 表全集」与
    // 「AUDIT_TABLES 已登记集合」做差集，得到 8 张（含下方 sys_op_recording）。
    // 这些表此前**既不算漏审计、也不算明确不审计**——它们根本没进台账，
    // 于是双向对账锁永远看不见它们。这正是 b468 §7 挂账①的真实规模：
    // 不是「判据口径不够严」，是「判据的采集面压根没有这张表」。
    //
    // 现在把它们逐张判类写下来，让「不审计」成为决定而不是疏漏；
    // 新增判据 `audit_ledger_covers_schema` 会持续比对，再漏一张就红。
    AuditTable {
        table: "gen_table_column",
        class: Data,
        why: "代码生成的列配置：是 gen_table 的子明细，跟着 gen_table 一起导入/同步。\
              改一列只影响生成出来的字段形态，而「生成/改表/删表」三个治理动作\
              已在 gen_table 上留痕（含 before/after 快照，列配置就在快照里）",
        acts: &[],
    },
    AuditTable {
        table: "sys_alert_rule",
        class: Governance,
        why: "告警规则：改 `enabled=false` 等于**关掉这条监控**、改 `threshold` 抬高\
              触发门槛、改 `notify_channel_id` 把告警改投到别处 ⇒ 安全事件侦测能力被\
              单行改掉且没人会察觉。运维面最典型的「静默削弱防护」",
        acts: &[AuditAct::Insert, AuditAct::Update, AuditAct::Delete],
    },
    AuditTable {
        table: "sys_report_board",
        class: Governance,
        why: "自定义看板：`config` 里是数据源取数配置。菜单权限关得住「哪个页面」\
              但关不住「这个页面取哪些数据」——改 config 等于在权限体系外重新划定\
              一次可见数据面（与 sys_report 同族，b468 已按此判类）",
        acts: &[AuditAct::Insert, AuditAct::Update, AuditAct::Delete],
    },
    AuditTable {
        table: "sys_role_field_perm",
        class: Governance,
        why: "角色字段权限：`hidden_fields` 直接决定这个角色**看不看得见某个字段**\
              （手机号/身份证/薪资）。改一行 = 改「谁能看到哪个字段的具体值」，\
              是脱敏策略的唯一落点；删掉一行等于该字段重新变成明文可见。\
              只声明 Update：本表没有独立 DELETE 入口，删除只发生在\
              `replace_role_fields` 的「先清空再重建」里 —— 那是一次**替换**，\
              审计记的是前后集合 diff（`ACTION_UPDATE`），不是逐行 DELETE。\
              沿用它才能答出「这次把哪些字段从隐藏改成可见」。",
        acts: &[AuditAct::Update],
    },
    AuditTable {
        table: "sys_event_outbox",
        class: Governance,
        why: "MQ 事务型 outbox：`status` 决定一条领域事件是待投递、已投递还是死信；\
              b684 起人工死信重放（`POST /monitor/mq/outbox/replay`）把 dead 行重置回 \
              pending 并清零 attempts = 改变出站补投决定、让事件重新对外可见，属运维治理动作，\
              该路径逐行写 `audit_update`（before/after 取不含 payload 的状态机字段视图）。\
              dispatcher 自动状态流转（pending→published/dead、重试计数）是数据面流水，\
              **不逐条留痕**——否则每条事件两次以上状态更新会淹没真实人工操作信号。\
              只声明 Update：本表没有面向 API 的 DELETE 入口，INSERT 由业务事务写入\
              （domain_events 的出站副本，非治理动作）。",
        acts: &[AuditAct::Update],
    },
    AuditTable {
        table: "sys_scim_group_binding",
        class: Infra,
        why: "SCIM 组→角色绑定：由 sys_scim_group 的写路径联动产生。\
              单独审计会产生大量无上下文的裸关联行，难以回答「谁授权了什么」。\
              ⚠ b470 核实修正：原文声称「组快照含成员与绑定」——**那是假的**。\
              组的审计快照是**组抬头**（`&group`，`sys_scim_group` 的 Model），\
              **不含成员列表也不含绑定列表**。真正成立的是：\
              ① 成员/绑定的**全部变更入口**都在 `scim_group_service` 的\
              create/put/patch/delete 事务内（已逐入口回码核实），\
              ② 这些入口在同一事务里对组抬头留痕 ⇒「这个组在什么时候被谁改过」\
              答得出，但「改前有哪些成员」答不出。\
              ✅ **b472 已补齐**：组审计改为**复合快照**（抬头 + `_members` 成员 id 列表），\
              四条写路径（create / put / patch / delete）全覆盖，且 before 的成员\
              在变更动作**之前**读。现在「这个组改前/改后有哪些成员」答得出。\
              绑定列表仍未进快照——绑定的变更由管理端 `admin_put_bindings` 触发，\
              它与组成员变更走同一事务，时间点与操作者可回溯；\
              若要连绑定集合同步，需把 `_bindings` 也并入复合快照（当前无需求）。",
        acts: &[],
    },
    AuditTable {
        table: "sys_scim_group_member",
        class: Infra,
        why: "SCIM 组成员：同一张表的成员关系。\
              ⚠ b470 核实修正：原文声称「组快照里能读出成员的前后差异」——\
              **那是假的**。组的快照是组抬头（`&group`），不含成员。\
              成立的部分：成员的全部变更入口（create 的 insert_members_batch、\
              put/patch 的 diff_members、delete 的 delete_many、用户删除时的派生清理）\
              都在**各自所属事务**内，而这些事务同时写了组抬头的留痕 ⇒\
              变更**时间点与操作者**可回溯，成员**集合 diff** 不可回溯。\
              取舍理由：组是身份集合的语义主体，成员是它的组成部分；\
              单独为成员逐行留痕会在一次 500 人同步里产生 500 条裸关联记录，\
              反而淹没「哪个组被谁改过」这个真信号。\
              ✅ **b472 已补齐集合 diff**：组审计改复合快照后，\
              改前/改后的成员 id 全在 `sys_scim_group` 的快照里（`_members`），\
              所以本表**仍然不需要逐行留痕** —— 集合信息已经在父表里，\
              而逐行留痕会在 500 人同步时写 500 条裸关联记录。\
              这条取舍从数据缺失变成了数据已在别处，性质不同。",
        acts: &[],
    },
    AuditTable {
        table: "sys_tenant_package",
        class: Governance,
        why: "租户套餐：`features` 是能力位天花板、`menu_ids` 是菜单集合、\
              `default_account_count` 是账号配额 ⇒ 改一行等于改**整个租户**能用什么、\
              能开多少账号。它走 `update_package_features` 而非独立 CRUD，\
              但写的是同一张表",
        acts: &[AuditAct::Update],
    },
    AuditTable {
        table: "sys_recording_command",
        class: Governance,
        why: "录制命令：一条命令 = 把某段录制挂到工作台/上下文菜单上供一键执行，\
              并带 `options_json`（回放目标与参数）。`enabled=false` 等于停用入口，\
              改 `recording_id` 等于把入口指向另一段脚本、改 `scope` 等于换掉\
              **谁能看到并执行它** ⇒ 是「谁能触发哪段自动化」的授予面",
        acts: &[AuditAct::Insert, AuditAct::Update, AuditAct::Delete],
    },
    AuditTable {
        table: "sys_backup_log",
        class: Data,
        why: "备份执行记录：每次备份写一行（成功/失败/大小），\
              是运维结果的事实记录，不是「谁能访问什么」的凭据",
        acts: &[],
    },
    AuditTable {
        table: "sys_flow_task",
        class: Data,
        why: "流程待办任务：审批人处理时改变状态（pending→done），\
              属业务流程数据；流程定义（谁能发起哪条流程）才是治理面",
        acts: &[],
    },
    // （`sys_recording_command` 已在上方判为 Governance —— 它是「谁能触发哪段
    //   自动化」的授予面，不是纯元数据。原 Data 登记已合并到 Governance 条目。）
    // ==================== 基础设施（不适用） ====================
    AuditTable {
        table: "sys_audit_change",
        class: Infra,
        why: "审计链自身：自审计会无限递归",
        acts: &[],
    },
    AuditTable {
        table: "sys_shared_kv",
        class: Infra,
        why: "共享态键值（缓存/标记）：技术设施，不承载业务语义",
        acts: &[],
    },
    AuditTable {
        table: "sys_shared_lock",
        class: Infra,
        why: "分布式锁：技术设施",
        acts: &[],
    },
    AuditTable {
        table: "sys_token_revocation",
        class: Infra,
        why: "令牌吊销表：安全机制的实现细节，吊销动作本身由调用方记日志",
        acts: &[],
    },
    AuditTable {
        table: "flow_definition",
        class: Governance,
        why: "流程定义：`graph_json` 决定谁能发起哪条流程、走哪些审批节点、由谁审批——\
              改图 = 改一条业务的授权与流转路径（b473 补登记；此前 is_schema_table 的\
              `sys_`/`gen_` 前缀白名单把它排除在第三向对账之外，既没审计也没登记）",
        acts: &[AuditAct::Insert, AuditAct::Update, AuditAct::Delete],
    },
    AuditTable {
        table: "flow_demo_doc",
        class: Data,
        why: "示例业务单据（请假申请）：审批人处理时改状态（pending→done），\
              属业务流程数据；改一行不改变任何人的访问能力（\"谁能发起哪条流程\"由 \
              flow_definition 定义并留痕）。b473 补登记——原按 `sys_`/`gen_` 前缀\
              白名单把它排除在第三向对账之外，既没审计也没写明「不需要」",
        acts: &[],
    },
    AuditTable {
        table: "flow_graph_doc",
        class: Data,
        why: "图驱动业务单据：任意已发布流程图的审批实例，处理时改状态/轮次/当前节点，\
              属过程记录；改一行不改变任何人的访问能力（流程图本身由 flow_definition 留痕）。\
              b473 补登记，与 flow_demo_doc 同口径",
        acts: &[],
    },
    AuditTable {
        table: "report_dataset",
        class: Governance,
        why: "报表数据集：`sql_template` 决定这张报表能取哪些原始数据（租户行级作用域是\
              唯一收窄，改模板 = 改取数面）。b473 补登记——`report_dashboard` 引用它，\
              数据集被改等于所有引用它的图表换了数据源",
        acts: &[AuditAct::Insert, AuditAct::Update, AuditAct::Delete],
    },
    AuditTable {
        table: "report_dashboard",
        class: Governance,
        why: "报表看板：`layout_json` 决定每张图引用哪个数据集、展示哪些口径——改一行就是\
              改「谁能看到哪些统计」。b473 补登记（与 sys_report_board 同族）",
        acts: &[AuditAct::Insert, AuditAct::Update, AuditAct::Delete],
    },
    AuditTable {
        table: "ai_chat_history",
        class: Data,
        why: "AI 查询历史：每次提问写一行（问题/SQL/行数/耗时/token 用量），属该用户自己的\
              交互记录，不改变任何人的访问能力。b473 补登记——本表由 AI 模块**裸 SQL**\
              维护（无 SeaORM 实体），迁移经 `create_ai_chat_history(manager)`，此前被\
              `sys_`/`gen_` 前缀白名单排除在第三向对账之外",
        acts: &[],
    },
    AuditTable {
        table: "sys_user_role",
        class: Governance,
        why: "用户-角色关联：这一行的增删直接改变某用户的能力边界（谁能访问什么）。\
              b473 更正：原登记为 Infra，理由声称「用户的角色集合变更全部发生在 sys_user /\
              sys_role 的写事务内、两表同时留痕」——可回码核实为假：assign_user_roles /\
              select_all_auth_users / cancel_auth_user / cancel_all_auth_users 四条入口\
              只改本表，父行一个字段都不动 ⇒ 真机零留痕。现四个入口均改在同一事务内\
              按「用户为行主 + `_roleIds` 前后集合」留痕",
        acts: &[AuditAct::Insert, AuditAct::Update, AuditAct::Delete],
    },
    AuditTable {
        table: "sys_role_menu",
        class: Infra,
        why: "角色-菜单关联：同上（角色授权是治理动作，由 sys_role 留痕）",
        acts: &[],
    },
    AuditTable {
        table: "sys_role_dept",
        class: Infra,
        why: "角色-部门关联（数据范围）：同上",
        acts: &[],
    },
    AuditTable {
        table: "sys_user_post",
        class: Infra,
        why: "用户-岗位关联：同上",
        acts: &[],
    },
    AuditTable {
        table: "sys_user_dept",
        class: Infra,
        why: "用户-部门关联：同上",
        acts: &[],
    },
    AuditTable {
        table: "sys_role_data_rule",
        class: Infra,
        why: "角色-规则关联：`data_rule_service` 的 save/remove 在同事务里\
              **先删后建**整组关联（`data_rule_service.rs` 的 delete_many + ActiveModel\
              insert，已回码核实），且同一事务对 sys_data_rule 写 audit_update/delete ⇒\
              改「哪个角色看哪些行」这件事答得出。它自己没有独立写入口，\
              单独留痕只会重复「规则被改过」这个已知事实",
        acts: &[],
    },
    AuditTable {
        table: "sys_tenant_menu",
        class: Governance,
        why: "租户自建导航（L3）：`visible` / `status` / `parent_id` 决定某个菜单在**该租户**\
              是否出现、出现在哪个分组——改一行 = 改这个租户能点到什么。b473 更正：原登记\
              为 Infra 且理由写「随租户套餐/角色授权派生」，但 L3 的显隐与排序并不由套餐\
              或角色派生（`sys_tenant_nav_service` 的 add/edit/remove 是独立写入口），\
              该理由与实现相反。三写口现均同事务留痕",
        acts: &[AuditAct::Insert, AuditAct::Update, AuditAct::Delete],
    },
    AuditTable {
        table: "sys_log_archive_anchor",
        class: Infra,
        why: "日志归档锚点：内部防篡改链，技术设施",
        acts: &[],
    },
    AuditTable {
        table: "sys_tenant_migration_map",
        class: Infra,
        why: "租户迁移映射：一次性历史操作的回滚凭据，无业务写路径",
        acts: &[],
    },
    AuditTable {
        table: "sys_webhook_event",
        // b478：原登记为 `Infra` + `why: "WebHook 事件流水：出站投递的中间态"` + 无动作。
        // 两处都错：① 它不是"流水"，是**事件目录**（出站投递流水是 `sys_web_hook_log`，
        // 另有登记）；② 它的 `enabled` 列是**全平台共用**的（表无 `tenant_id`），
        // 改一行的效果是"所有租户都不能再订阅/测试发送该事件"——按 AGENTS 的判定问法
        // 「这张表的某一行被改掉之后，谁的能力变了？」，答案是"全部租户"，
        // 因此它是 Governance，且 `UPDATE` 必须留痕。
        class: Governance,
        why: "WebHook 事件目录（全平台共用）：enabled 决定所有租户能否订阅/测试该事件",
        acts: &[AuditAct::Update],
    },
];

/// 按表名查登记（`None` = 台账缺登记 ⇒ 判据应红）。
pub fn lookup(table: &str) -> Option<&'static AuditTable> {
    AUDIT_TABLES.iter().find(|t| t.table == table)
}

/// 所有 `Governance` 表名（判据用）。
pub fn governance_tables() -> impl Iterator<Item = &'static str> {
    AUDIT_TABLES
        .iter()
        .filter(|t| t.class == AuditClass::Governance)
        .map(|t| t.table)
}

// 下面两个是 `audit_ledger_covers_schema` 的采集辅助函数。
// 它们只在测试里被调用，但是**测试需要它们**（判据要读迁移源码），
// 所以用 `#[cfg(test)]` 而非 `#[allow(dead_code)]`——后者会掩盖
// 生产代码里真正的死代码。
#[cfg(test)]
// 采集辅助函数：只在 `audit_ledger_covers_schema` 里被调用。
//
// 用模块级 `#[cfg(test)]` 而不是给每个函数加 `#[allow(dead_code)]`：
// 后者会同时掩盖生产代码里真正的死代码，而这个模块的用途是明确的——
// 判据要读迁移源码，所以它们本来就只属于测试。
#[cfg(test)]
mod schema_scan {
    /// 从一段源码里抽出所有「被建出来的表名」。
    ///
    /// 两种形态（见 `audit_ledger_covers_schema` 文档）：
    /// - `CREATE TABLE [IF NOT EXISTS] [`]"name`
    /// - `create_name(manager`（SeaORM SchemaManager）
    ///
    /// 只保留 `sys_` / `gen_` 前缀：其余不是被审计的业务表。
    pub(super) fn collect_schema_tables(src: &str, out: &mut std::collections::BTreeSet<String>) {
        const NEEDLE: &str = "CREATE TABLE";
        let mut from = 0usize;
        while let Some(pos) = src[from..].find(NEEDLE) {
            let at = from + pos + NEEDLE.len();
            from = at;
            let tail = &src[at..];
            // 窗口内找表名（跳过 IF NOT EXISTS / 反引号 / 双引号）。
            // ⚠ 不能用 `&tail[..120]`：源码含中文注释，按字节截断会切在 UTF-8
            // 字符中间而 panic（b467 首版就是这么崩的，这是同类第二次）。
            let window = match tail.char_indices().nth(120) {
                Some((idx, _)) => &tail[..idx],
                None => tail,
            };
            let mut rest = window.trim_start();
            for kw in ["IF NOT EXISTS", "if not exists"] {
                if let Some(r) = rest.strip_prefix(kw) {
                    rest = r.trim_start();
                }
            }
            let rest = rest.trim_start_matches(['`', '"', ' ']);
            let name: String = rest
                .chars()
                .take_while(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '_')
                .collect();
            if is_schema_table(&name) {
                out.insert(name);
            }
        }

        // SeaORM SchemaManager：`create_sys_role(manager)`
        const FN: &str = "create_";
        let mut from = 0usize;
        while let Some(pos) = src[from..].find(FN) {
            let at = from + pos;
            let after = at + FN.len();
            from = after;
            let tail = &src[after..];
            let name: String = tail
                .chars()
                .take_while(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '_')
                .collect();
            // 必须紧跟 "(manager" 才算建表函数，排除 create_time / create_index 这类
            if !tail[name.len()..].starts_with("(manager") {
                continue;
            }
            if is_schema_table(&name) {
                out.insert(name);
            }
        }
    }

    /// 只关心被审计的业务表。
    ///
    /// **不得按前缀白名单筛**（b473 更正）：原先只认 `sys_` / `gen_`，于是
    /// `flow_definition` / `report_dataset` / `report_dashboard` 这三张真实建出来、
    /// 且决定「谁能取哪些数据 / 谁能审批什么」的治理表**结构上永远进不了第三向对账**
    /// —— 它们在报告里与"明确不需要审计"完全同形（正是本判据要治的那类盲区）。
    ///
    /// 排除项有两类，都是**采集面自身的假阳性**而非业务表：
    /// - `seaql_migrations`：SeaORM 自带的迁移元数据表；
    /// - `table` / `tables`：`up_create_tables(manager)` / `up_create_table(manager)`
    ///   这类**聚合建表辅助函数**被 `create_` 分支误当表名（b473 实测：不加排除会
    ///   报两张不存在的表，而"报不存在"和"真的漏登记"在输出里同形）。
    fn is_schema_table(name: &str) -> bool {
        name.len() > 4 && !matches!(name, "seaql_migrations" | "table" | "tables")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    /// b467 双向对账锁（**这是本轮的核心交付**）。
    ///
    /// 两向都必须成立：
    /// 1. **代码 → 台账**：任何 `audit_*` 调用里的表名字面量，必须在台账里登记。
    ///    防"加了审计但没登记为什么"（无法对账，下次没人知道该不该留）。
    /// 2. **台账 → 代码**：任何标 `Governance` 的表，代码里必须**真的**有它的
    ///    `audit_*` 调用。防"登记了必须留痕但实际没做"——这正是 b459–b466
    ///    六轮手工排查的那类缺口，现在由这条锁自动覆盖。
    ///
    /// ⚠ 采集面自检：代码里扫到的表名数量必须 ≥ 15，
    /// 否则"一条都没扫到"会伪装成"全部合规"。
    #[test]
    fn audit_ledger_matches_code() {
        use std::fs;
        use std::path::Path;

        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut in_code: HashSet<String> = HashSet::new();
        // b468：同时记录 (表名, 动作) 二元组 —— 只知"这张表被审计过"不够，
        // 还要知"哪些动作被审计了"。见 AuditAct 的文档。
        let mut in_code_pairs: HashSet<(String, AuditAct)> = HashSet::new();
        let mut files = 0usize;

        fn walk(
            dir: &Path,
            out: &mut HashSet<String>,
            pairs: &mut HashSet<(String, AuditAct)>,
            files: &mut usize,
        ) {
            let Ok(rd) = fs::read_dir(dir) else { return };
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    walk(&p, out, pairs, files);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    let Ok(raw_full) = fs::read_to_string(&p) else {
                        continue;
                    };
                    // ⚠ **必须剥离 `#[cfg(test)]` 段**（b472 修的采集面缺口）。
                    //
                    // 判据是「代码里的审计调用 ↔ 台账登记」对账，测试段不是生产代码。
                    // 但测试里会写站点名字面量（例如 b472 加的
                    // `for site in ["scim_group_delete", "scim_group_batch_delete"]`），
                    // 而本扫描器把 `audit_*(` / `record_change(` 之后窗口内**第一个字符串**
                    // 当表名 —— 于是测试段里的 `"scim_group_delete",` 被当成一张表，
                    // 报「代码里有 audit_* 调用但没登记」（假红）。
                    //
                    // 这与 b458 的「按数据流出口建面」同族：**采集面必须只覆盖生产代码**。
                    // ⚠ 截断点必须钉 **`#[cfg(test)]` + `mod`**，不能只钉 `#[cfg(test)]`：
                    // 本仓有 item 级 `#[cfg(test)]`（例如
                    // `sys_msg_service.rs:129` 的一个测试专用包装），按裸标记切会把
                    // **129 行之后的全部生产代码**从采集面里删掉 ⇒ 判据谎报
                    // 「sys_msg_channel / sys_msg_template 代码里没有审计调用」。
                    // 这正是 b368 记过的同一个坑（那次漏改 23 处），第二次踩，故钉死形态。
                    let raw = match raw_full.find("\n#[cfg(test)]\nmod ") {
                        Some(i) => raw_full[..i].to_string(),
                        None => raw_full.clone(),
                    };
                    *files += 1;
                    // 粗扫：审计写入有**四条通道**，全部必须进采集面：
                    //   audit_insert( / audit_update( / audit_delete(   ← 便捷封装
                    //   record_change(                                  ← 底层入口（表名在参数位置）
                    // 首版只扫前三个，于是 `sys_web_hook`（用 record_change）被判成
                    // "登记了 Governance 但代码里没有" —— 判据的采集面漏了一条通道，
                    // 而报告看起来像"发现了真缺陷"。这正是 b458 立过的
                    // "按数据流出口建面，不要按某个函数名建面"。
                    for (marker, act) in [
                        ("audit_insert(", Some(AuditAct::Insert)),
                        ("audit_update(", Some(AuditAct::Update)),
                        ("audit_delete(", Some(AuditAct::Delete)),
                        // record_change 的动作是第 4 个参数（ACTION_INSERT 等），
                        // 粗扫拿不到 ⇒ 传 None（只记表名，不记动作）。
                        ("record_change(", None),
                    ] {
                        let mut from = 0usize;
                        while let Some(pos) = raw[from..].find(marker) {
                            let at = from + pos;
                            let tail = &raw[at..];
                            // 取 marker 之后 ~240 字节内的第一个 "xxx"。
                            // ⚠ 不能直接 `&tail[..240]`：源码含中文注释，
                            // 按字节截断会切在 UTF-8 字符中间而 panic
                            // （本判据首跑就是这么崩的 —— 又一个"判据自己先错"）。
                            let window = match tail.char_indices().nth(240) {
                                Some((idx, _)) => &tail[..idx],
                                None => tail,
                            };
                            if let Some(q1) = window.find('"')
                                && let Some(q2) = window[q1 + 1..].find('"')
                            {
                                let name = &window[q1 + 1..q1 + 1 + q2];
                                // 表名形如 a-z_ 且长度 > 3，排除 "error.xxx" 之类
                                if name.len() > 3
                                    && name.chars().all(|c| c.is_ascii_lowercase() || c == '_')
                                {
                                    out.insert(name.to_string());
                                    // 动作识别：便捷封装由 marker 决定；
                                    // record_change 的动作是**第 4 个参数**（`ACTION_INSERT`
                                    // 等常量），要在同一窗口里找。
                                    let act_resolved = match act {
                                        Some(a) => Some(a),
                                        None => {
                                            if window.contains("ACTION_INSERT") {
                                                Some(AuditAct::Insert)
                                            } else if window.contains("ACTION_UPDATE") {
                                                Some(AuditAct::Update)
                                            } else if window.contains("ACTION_DELETE") {
                                                Some(AuditAct::Delete)
                                            } else {
                                                None
                                            }
                                        }
                                    };
                                    if let Some(a) = act_resolved {
                                        pairs.insert((name.to_string(), a));
                                    }
                                }
                            }
                            from = at + marker.len();
                        }
                    }
                }
            }
        }

        walk(
            &root.join("src"),
            &mut in_code,
            &mut in_code_pairs,
            &mut files,
        );

        // ---- 采集面自检 ----
        assert!(
            files > 100,
            "采集面塌陷：只扫到 {files} 个 .rs 文件（下限 100）—— 不是「全部合规」"
        );
        assert!(
            in_code.len() >= 15,
            "采集面塌陷：只抽到 {} 个审计表名（下限 15）—— 扫描逻辑坏了，不是「没有违规」",
            in_code.len()
        );

        // ---- 方向 1：代码 → 台账 ----
        let known: HashSet<&str> = AUDIT_TABLES.iter().map(|t| t.table).collect();
        let mut unregistered: Vec<&String> = in_code
            .iter()
            .filter(|t| !known.contains(t.as_str()))
            .collect();
        unregistered.sort();
        assert!(
            unregistered.is_empty(),
            "以下表在代码里有 audit_* 调用，但**没在 AUDIT_TABLES 登记**（无法对账）：\\n{}\n\
             处置：在 src/common/audit_tables.rs 登记它属于 Governance / Data / Infra 并写明理由。",
            unregistered
                .iter()
                .map(|s| format!("  - {s}"))
                .collect::<Vec<_>>()
                .join("\\n")
        );

        // ---- 方向 2：台账（Governance）→ 代码 ----
        let mut missing: Vec<&str> = governance_tables()
            .filter(|t| !in_code.contains(*t))
            .collect();
        missing.sort();
        assert!(
            missing.is_empty(),
            "以下表在台账里标了 Governance（必须留痕），但**代码里没有 audit_* 调用**：\\n{}\n\
             这正是 b459–b466 六轮手工排查的那类缺口 —— 现在由这条锁自动覆盖。",
            missing
                .iter()
                .map(|s| format!("  - {s}"))
                .collect::<Vec<_>>()
                .join("\\n")
        );

        // ---- 方向 2b：**动作覆盖**（b468 追加）----
        //
        // 只断言"这张表至少被审计过一次"是**不够的**：一张表若有 4 处审计，
        // 删掉其中一处，另外三处仍在 ⇒ "出现过"依然成立。b468 的变异验证
        // 正是这么绿的（M1/M2/M3 三处全绿）。所以按 (表名, 动作) 二维对账。
        let mut act_missing: Vec<String> = Vec::new();
        for t in AUDIT_TABLES.iter().filter(|t| t.class == Governance) {
            for want in t.acts {
                if !in_code_pairs.contains(&(t.table.to_string(), *want)) {
                    let act_name = match want {
                        AuditAct::Insert => "INSERT",
                        AuditAct::Update => "UPDATE",
                        AuditAct::Delete => "DELETE",
                    };
                    act_missing.push(format!("{} 缺少 {} 动作的审计", t.table, act_name));
                }
            }
        }
        assert!(
            act_missing.is_empty(),
            "以下治理表的**动作覆盖不完整**（声明要覆盖但代码里没有对应动作的审计）：\n{}\n\
             处置：补上该动作的 audit_*；若该表确实没有这条写路径，\
             把 acts 里对应的动作去掉并在 why 里说明。",
            act_missing
                .iter()
                .map(|s| format!("  - {s}"))
                .collect::<Vec<_>>()
                .join("\n")
        );

        // ---- 每个 Data/Infra 登记必须有非空理由 ----
        for t in AUDIT_TABLES {
            assert!(
                !t.why.trim().is_empty(),
                "表 {} 的 why 不得为空 —— Data/Infra 的存在意义就是「把不审计写成决定」",
                t.table
            );
            if t.class != Governance {
                assert!(
                    t.why.len() > 15,
                    "表 {} 属于 {:?}，理由过短（{} 字）—— \
                     必须写清「改一行谁的能力变了 = 没人」",
                    t.table,
                    t.class,
                    t.why.len()
                );
            }
        }

        // ---- 台账不得有重复登记 ----
        let mut seen = HashSet::new();
        for t in AUDIT_TABLES {
            assert!(seen.insert(t.table), "表 {} 在台账里重复登记", t.table);
        }
    }

    /// b470：**审计必须能归因到人**——禁止显式传 `(None, None)` 的操作人。
    ///
    /// ## 立的案（真机取证，不是推测）
    ///
    /// `sys_audit_change` 的 `operator_id` / `operator_name` 都是可空列，
    /// 所以"忘了传 operator"编译器不会拦。真机统计：
    ///
    /// | 表 | 总行 | 无 operator_id | 全在哪个动作 |
    /// |---|---|---|---|
    /// | `sys_web_hook` | 2517 | 1128 | **全部 DELETE** |
    /// | `sys_role` | 2230 | 295 | **全部 DELETE** |
    /// | `gen_table` | 905 | 363 | import/delete（签名只带用户名） |
    ///
    /// 两处根因都是同一句话：「remove 签名无操作人信息，操作人两列留空（列可空）」。
    /// 而 handler 明明拿到了 `Operator`（含 `user_id` / `username`）——
    /// **是服务层签名把它丢了，不是拿不到**。
    ///
    /// 审计的目的是答「谁在什么时候改了什么」。答不出「谁」，那行留痕的价值
    /// 就只剩「有过一次变更」，而**「有过变更」恰恰是最不需要审计提供的信息**
    /// （业务表本身就有 update_time）。b131 已经在单条 `delete_role` 上修过一次
    /// （注释原文：「原实现传 None/None，删除留痕无法归因到人」），但**批量路径漏了**
    /// —— 同一个缺陷修一半，比没修更危险，因为「单条有、批量没有」看着像有意设计。
    ///
    /// ## 判据形态
    ///
    /// 扫源码里的 `record_change(` 调用，取它最后三个实参里是否出现
    /// `None, None`（before/after 之外的 operator 位置）。允许的豁免只有一类：
    /// **系统动作**（定时任务/回放/身份供给），它们没有登录用户，
    /// 必须显式登记在 [`SYSTEM_ACTOR_ALLOW`] 里并写清是哪个系统动作。
    #[test]
    fn audit_calls_must_carry_an_attributable_operator() {
        use std::fs;
        use std::path::Path;

        // 系统动作白名单：写路径由后台任务/回放触发，没有登录用户。
        const SYSTEM_ACTOR_ALLOW: &[(&str, &str)] = &[];

        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut offenders: Vec<String> = Vec::new();
        let mut scanned = 0usize;
        let mut operator_sites = 0usize;

        let mut stack = vec![root.join("src")];
        while let Some(dir) = stack.pop() {
            let Ok(rd) = fs::read_dir(&dir) else { continue };
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                    continue;
                }
                if !p.extension().is_some_and(|x| x == "rs") {
                    continue;
                }
                let Ok(src) = fs::read_to_string(&p) else {
                    continue;
                };
                scanned += 1;
                // 只看生产段：测试里故意构造 (None, None) 的夹具不该被判红。
                // b481：生产视图剥离收敛到 `prod_scan::cut_at_test_attr` 单一实现。
                // 裸 `find` 会把 **item 级** `#[cfg(test)]` 之后的全部生产码一起切掉
                // （b362/b368/b472 同一坑已踩三次）；今天安全只是因为首个标记恰好是 mod 级。
                let prod = crate::common::prod_scan::cut_at_test_attr(&src);

                // ---- 判据对象是 `resolve_operator(` 的**前两个实参** ----
                //
                // 为什么不是 `record_change(` 的实参：record_change 收到的 operator
                // 是个**局部变量**（`audit_operator`），源码里根本没有 `None` 字面量
                // —— 扫它永远扫不到问题。operator 的真实来源是 `resolve_operator`
                // 的 `(user_id, user_name)` 两个实参。这是本轮第三次修正判据的
                // 采集面：前两次分别是"漏便捷封装"与"嵌套括号截断"，
                // 而这一次是**判据对象整个选错了**（该看上游，不该看下游）。
                let mut from = 0usize;
                while let Some(pos) = prod[from..].find("resolve_operator(") {
                    let at = from + pos;
                    from = at + 1;
                    // 跳过定义处
                    if prod[..at].trim_end().ends_with("fn") {
                        continue;
                    }
                    operator_sites += 1;
                    let tail = &prod[at..];
                    let window = match tail.char_indices().nth(300) {
                        Some((i, _)) => &tail[..i],
                        None => tail,
                    };
                    // 按括号深度配对找到本次调用的收尾 `)`
                    let mut depth = 0i32;
                    let mut end = window.len();
                    for (i, c) in window.char_indices() {
                        match c {
                            '(' => depth += 1,
                            ')' => {
                                depth -= 1;
                                if depth == 0 {
                                    end = i;
                                    break;
                                }
                            }
                            _ => {}
                        }
                    }
                    // ⚠ `end` 是**收尾 `)` 的位置**，但窗口从 `resolve_operator`
                    // 这个名字开始 —— 直接取 `window[..end]` 会带进函数名，
                    // 收尾成了 `..., None,None`（末尾有逗号）⇒
                    // `ends_with("None,None")` 恒 false，M2 变异静默逃逸。
                    // 必须从 `(` 之后开始取实参。
                    let args_start = window.find('(').map(|i| i + 1).unwrap_or(0);
                    let mut args: String = window[args_start..end]
                        .chars()
                        .filter(|c| !c.is_whitespace())
                        .collect();
                    // ⚠ Rust 多行实参**允许尾逗号**（本仓全是这种写法）：
                    // 去掉空白后是 `txn,None,None,` —— 末尾那个逗号让
                    // `ends_with("None,None")` 恒 false，M2 变异静默逃逸了 4 次。
                    // 判据第 5 次错在同一个位置：**判的是文本形状，而文本有写法变体**。
                    while args.ends_with(',') {
                        args.pop();
                    }
                    if args.ends_with("None,None") {
                        let file = p
                            .strip_prefix(root)
                            .unwrap_or(&p)
                            .to_string_lossy()
                            .replace('\\', "/");
                        let line = prod[..at].matches('\n').count() + 1;
                        if SYSTEM_ACTOR_ALLOW.iter().any(|(f, _)| *f == file) {
                            continue;
                        }
                        offenders.push(format!(
                            "{file}:{line} 的 resolve_operator 传了 (None, None)"
                        ));
                    }
                }
            }
        }

        assert!(
            scanned > 100,
            "采集面塌陷：只扫到 {scanned} 个 .rs（下限 100）"
        );
        assert!(
            operator_sites >= 3,
            "采集面塌陷：只找到 {operator_sites} 处 resolve_operator 调用（下限 3）—— \
             找不到就说明扫描坏了，不是「全部合规」"
        );
        assert!(
            offenders.is_empty(),
            "以下审计写入**无法归因到人**（operator 两列都传 None）：\n{}\n\
             审计要答的是「谁在什么时候改了什么」；答不出「谁」时，\
             那行留痕只剩「有过一次变更」——而业务表自己的 update_time 就够了。\n\
             处置：把 handler 里的 `Operator`（`user_id_i64()` / `username()`）\
             透传到服务层签名。若是后台系统动作，登记 SYSTEM_ACTOR_ALLOW 并写清是哪个。",
            offenders
                .iter()
                .map(|s| format!("  - {s}"))
                .collect::<Vec<_>>()
                .join("\n")
        );
    }

    /// b470：`why` 里**不得出现不可验证的断言**。
    ///
    /// ## 立的案
    ///
    /// b469 发现 `sys_op_recording_step` 的 `why` 写「随主体一起变更（主体已审计）」
    /// 而主体零 `audit_` —— 豁免继承了一个不存在的审计。
    /// b470 复核剩下的四句「已审计」断言，又抓到两条假的
    /// （`sys_scim_group_binding` / `sys_scim_group_member` 声称「组的快照含成员集合」，
    /// 实际组的快照是组抬头，**不含成员**）。
    ///
    /// ## 为什么是"禁止断言"而不是"校验断言"
    ///
    /// 「XX 已审计」这句话里有两个自由变量：**XX 是哪张表**、**"已审计"指哪个动作**。
    /// 在自然语言里解析它们需要一套引用语法，而引用语法一旦定下来，
    /// 台账的写法就被判据绑架了（写理由变成填表格）。
    ///
    /// 更根本的问题：**这个断言本身不承载信息**。「表 A 随表 B 一起变更」这件事，
    /// 判据无法从理由文本里验证；能验证它的是**代码结构**（表 A 的写入口是否都在
    /// 表 B 的写事务里）。所以正确的落点是让理由写**实质判断**：
    /// 「改一行之后，谁的能力变了 = 没人，因为 ……」。
    ///
    /// 本判据禁止的是一小撮**特定断言短语**，不是禁止提到表名。
    #[test]
    fn audit_ledger_reasons_must_not_assert_unverifiable_coverage() {
        // 这些短语都在说「另一张表已经覆盖了我」，而这句话台账自己证不了。
        // 允许的替代写法：「全部变更入口都在 X 的事务内（已逐入口核实）」——
        // 那是可回码核实的事实陈述，不是"X 已审计"这种免责声明。
        const BANNED: &[&str] = &[
            "主体已审计",
            "两者已审计",
            "组本身已审计",
            "那条已审计",
            "已记录成员集合",
            "含成员集合",
        ];

        let mut hits: Vec<String> = Vec::new();
        for t in AUDIT_TABLES {
            for phrase in BANNED {
                if t.why.contains(phrase) {
                    hits.push(format!(
                        "{} 的 why 含「{phrase}」——这句话台账自己证不了 \
                         （哪张表？哪个动作？），改成可回码核实的实质陈述",
                        t.table
                    ));
                }
            }
        }
        assert!(
            hits.is_empty(),
            "以下台账理由含**不可验证的覆盖断言**：\n{}\n\
             这类断言已经两次被证伪（b469 的 sys_op_recording_step、\
             b470 的两个 SCIM 关联表）。改成写「改一行谁的能力变了 = 没人」的实质理由。",
            hits.iter()
                .map(|s| format!("  - {s}"))
                .collect::<Vec<_>>()
                .join("\n")
        );
    }

    /// b469 第三向对账：**schema → 台账**。
    ///
    /// 前两向（代码→台账、台账→代码）都有同一个前提：**这张表已经在台账里**。
    /// 一张表如果既没审计、也没登记，两向都看不见它 —— 它在报告里与「明确不需要审计」
    /// 完全同形。b468 §7 挂账①写的就是这件事，当时只有口径没有判据。
    ///
    /// 本判据把权威全集定成 **迁移与 initialize 里真实 CREATE 出来的表**，
    /// 与台账求差集：schema 里有、台账里没有 ⇒ 红。
    ///
    /// ## 采集面为什么必须同时认两种建表形态
    ///
    /// 本仓的建表有两种写法，只认一种就会漏：
    /// 1. 字面 DDL：`CREATE TABLE sys_xxx (...)` —— 主要在 `src/initialize/`；
    /// 2. SeaORM SchemaManager：`create_sys_xxx(manager).await?` —— 主要在
    ///    `migration/src/migrations/m20250711_000001_init.rs`。
    ///
    /// 首版只认字面 DDL，得到 40 张；补上 `create_xxx(manager` 后变成 64 张。
    /// **只认字面 DDL 时差集是 7 张，最终结论是 8 张** —— 采集面每少一种形态，
    /// 就会把一批真实的漏登记藏起来。
    ///
    /// ## 这个判据发现的第一个真问题
    ///
    /// `sys_op_recording_step` 登记为 `Data`，`why` 写「随主体一起变更（主体已审计）」，
    /// 而 `sys_op_recording` 主体**当时零 audit_** ⇒ 那条理由的前提是假的。
    /// 台账能写下理由，但**没人验证过理由**，这正是本判据存在的价值。
    #[test]
    /// b472：台账判据的**采集面**必须只覆盖生产代码，且不得登记不存在的表。
    ///
    /// ## 两条独立的坑，都在 b472 一次暴露
    ///
    /// ### ① 测试段必须被剥离，但剥离点不能错
    ///
    /// `audit_ledger_matches_code` 扫的是源码里的 `audit_*(` / `record_change(`
    /// 调用，取其后窗口内**第一个字符串**当表名。测试里写站点名
    /// （`for site in ["scim_group_delete", ...]`）会被当成一张表 ⇒ 报
    /// 「代码里有 audit_* 调用但没登记」（假红）。所以必须剥离 `#[cfg(test)]`。
    ///
    /// **但剥离点必须是 `#[cfg(test)]` + `mod`**：本仓有 item 级
    /// `#[cfg(test)]`（`sys_msg_service.rs:129` 一个测试专用包装），
    /// 按裸标记切会把**129 行之后的全部生产代码**从采集面删掉 ⇒ 反过来谎报
    /// 「`sys_msg_channel` / `sys_msg_template` 代码里没有审计调用」。
    /// 这是 b368 记过的同一个坑（那次漏改 23 处），第二次踩。
    ///
    /// ### ② 台账不得登记 schema 里不存在的表
    ///
    /// `sys_demo` 曾被登记为 `Governance` 且断言 INSERT/UPDATE/DELETE 全覆盖，
    /// 而它**没有实体、没有迁移、真机库里也没有这张表** —— 唯一的"证据"是
    /// `sys_audit_change_service.rs` 里测试段的一段夹具调用。
    /// 剥离测试段后立刻暴露：这条登记是**假的**（已删）。
    ///
    /// 这类假登记的危害与 b469 那条假豁免同族：台账是**事实源**，
    /// 一条假记录会让后续所有对账在错误前提下通过。
    fn b472_ledger_must_not_register_nonexistent_tables() {
        use std::collections::BTreeSet;
        use std::fs;
        use std::path::Path;

        let root = Path::new(env!("CARGO_MANIFEST_DIR"));

        // ⚠ 复用**已有的唯一实现** `schema_scan::collect_schema_tables`，
        // 不要在这里再手写一套解析（首版手写了两处错：
        // ① 路径写成 `src/migration`，实际是仓根的 `migration/src`；
        // ② SchemaManager 分支无条件拼 `sys_` 前缀，而 `create_sys_role`
        //    已经带前缀 ⇒ 拼出 `sys_sys_role`，一张都匹配不上，
        //    于是判据一次报 40+ 张"不存在"的表 —— 典型的"判据自己先错"）。
        let mut real: BTreeSet<String> = BTreeSet::new();
        let mut stack: Vec<std::path::PathBuf> = vec![
            root.join("migration").join("src"),
            root.join("src").join("initialize"),
        ];
        while let Some(d) = stack.pop() {
            let Ok(rd) = fs::read_dir(&d) else { continue };
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    let Ok(src) = fs::read_to_string(&p) else {
                        continue;
                    };
                    schema_scan::collect_schema_tables(&src, &mut real);
                }
            }
        }
        assert!(
            real.len() >= 50,
            "采集面塌陷：只认出 {} 张真实表（下限 50，实有约 64）—— 解析坏了，\
             不是「台账全都对」",
            real.len()
        );

        // 台账里登记的每一张表都必须在 schema 里存在
        let mut ghosts: Vec<&str> = Vec::new();
        for t in super::AUDIT_TABLES {
            if !real.contains(t.table) {
                ghosts.push(t.table);
            }
        }
        assert!(
            ghosts.is_empty(),
            "以下表在台账里登记了，但**schema 里不存在这张表**：\n{}\n\
             台账是事实源；一条指向不存在表的登记会让后续所有对账在错误前提下通过。\n\
             先确认它是不是只存在于测试夹具里（`sys_demo` 就是这样），\
             是的话删掉登记，不要留着让判据「看起来覆盖了」。",
            ghosts
                .iter()
                .map(|s| format!("  - {s}"))
                .collect::<Vec<_>>()
                .join("\n")
        );
    }

    /// b469：**schema → 台账的第三向对账**。
    ///
    /// ## 为什么必须有第三向
    ///
    /// `audit_ledger_matches_code`（代码 ↔ 台账）两个方向都以「这张表已经在台账里」
    /// 为前提：一张表**既没审计、也没登记**时，两个方向都看不见它。
    /// 只有把 schema（建表的权威全集）拉进来做第三向，才能抓到「压根没想到要审计」。
    ///
    /// ## 采集面为什么必须同时认两种建表形态
    ///
    /// 本仓的建表有两种写法，只认一种就会漏：
    /// 1. 字面 DDL：`CREATE TABLE sys_xxx (...)` —— 主要在 `src/initialize/`；
    /// 2. SeaORM SchemaManager：`create_sys_xxx(manager).await?` —— 主要在
    ///    `migration/src/migrations/m20250711_000001_init.rs`。
    ///
    /// 首版只认字面 DDL，得到 40 张；补上 `create_xxx(manager` 后变成 64 张。
    /// **只认字面 DDL 时差集是 7 张，最终结论是 8 张** —— 采集面每少一种形态，
    /// 就会把一批真实的漏登记藏起来。
    ///
    /// ## 这个判据发现的第一个真问题
    ///
    /// `sys_op_recording_step` 登记为 `Data`，`why` 写「随主体一起变更（主体已审计）」，
    /// 而 `sys_op_recording` 主体**当时零 audit_** ⇒ 那条理由的前提是假的。
    /// 台账能写下理由，但**没人验证过理由**，这正是本判据存在的价值。
    #[test]
    fn audit_ledger_covers_schema() {
        use std::collections::BTreeSet;
        use std::fs;
        use std::path::Path;

        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut schema_tables: BTreeSet<String> = BTreeSet::new();
        let mut scanned = 0usize;

        // 只看两处：迁移（含 SeaORM SchemaManager 形态）与 initialize（字面 DDL）。
        // 其余目录里的 "CREATE TABLE" 都是测试内联建表，不是产品 schema ——
        // 把它们算进来会要求为临时表登记，那是噪声。
        let mut stack: Vec<std::path::PathBuf> = vec![
            root.join("migration").join("src"),
            root.join("src").join("initialize"),
        ];
        while let Some(dir) = stack.pop() {
            let Ok(rd) = fs::read_dir(&dir) else { continue };
            for e in rd.flatten() {
                let q = e.path();
                if q.is_dir() {
                    stack.push(q);
                } else if q.extension().is_some_and(|x| x == "rs") {
                    let Ok(src) = fs::read_to_string(&q) else {
                        continue;
                    };
                    scanned += 1;
                    schema_scan::collect_schema_tables(&src, &mut schema_tables);
                }
            }
        }

        // 采集面自检：本仓实有约 64 张、50+ 个源文件。
        assert!(
            scanned >= 20,
            "采集面塌陷：只扫到 {scanned} 个迁移/initialize 源文件（下限 20）"
        );
        assert!(
            schema_tables.len() >= 50,
            "采集面塌陷：只认出 {} 张表（下限 50，实有约 64）—— \
             两种建表形态（字面 DDL / create_xxx(manager)）至少要认全",
            schema_tables.len()
        );

        let registered: BTreeSet<&str> = AUDIT_TABLES.iter().map(|t| t.table).collect();
        let missing: Vec<&str> = schema_tables
            .iter()
            .map(String::as_str)
            .filter(|t| !registered.contains(t))
            .collect();

        assert!(
            missing.is_empty(),
            "以下表在迁移/initialize 里**真实建出来了**，但 AUDIT_TABLES 里没有登记：\n{}\n\
             这意味着它既没被审计、也没被明确判为不需要审计 —— \
             在报告里与「明确不需要」完全同形（b468 §7 挂账①）。\n\
             处置：在 src/common/audit_tables.rs 登记它属于 Governance / Data / Infra，\
             并写清「改一行之后，谁的能力变了」。",
            missing
                .iter()
                .map(|s| format!("  - {s}"))
                .collect::<Vec<_>>()
                .join("\n")
        );
    }
}
