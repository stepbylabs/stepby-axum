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
        table: "sys_demo",
        class: Governance,
        why: "演示数据表：作为审计链路的集成测试夹具，需覆盖 INSERT/UPDATE/DELETE 三形态",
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
        why: "用户偏好（主题/语言）：只影响该用户自己的界面，不改变任何访问能力",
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
        why: "第三方身份绑定：绑/解绑由用户自己在 profile 触发，且绑定的能力\
              由 provider 的 auto_create_user 决定（那条已审计）",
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
        table: "sys_op_recording_step",
        class: Data,
        why: "录制步骤明细：脚本的组成部分，随主体一起变更（主体已审计）",
        acts: &[],
    },
    AuditTable {
        table: "sys_task",
        class: Data,
        why: "任务进度中心：每条记录是「某次导出/回放跑到第几步」，\
              改它只影响进度条的显示数字，不改变任何人的访问能力",
        acts: &[],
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
    AuditTable {
        table: "sys_recording_command",
        class: Data,
        why: "录制命令元数据：录制的命令行的索引信息，\
              改它只影响回放时的步骤还原，不改变访问能力",
        acts: &[],
    },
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
        table: "sys_user_role",
        class: Infra,
        why: "用户-角色关联：随 sys_user / sys_role 的写路径一起变更，\
              两者已审计（关联表单独审计会产生大量无上下文的裸关联记录）",
        acts: &[],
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
        why: "角色-规则关联：随 sys_data_rule 的 save/remove 同事务覆盖写入，\
              主体已审计",
        acts: &[],
    },
    AuditTable {
        table: "sys_tenant_menu",
        class: Infra,
        why: "租户-菜单：随租户套餐/角色授权派生",
        acts: &[],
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
        class: Infra,
        why: "WebHook 事件流水：出站投递的中间态",
        acts: &[],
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
                    let Ok(raw) = fs::read_to_string(&p) else {
                        continue;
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
}
