// stepby-axum/src/common/config_policy.rs
//! 策略类配置键读取结局的单一通道（b157 项 1）。
//!
//! ## 立的是什么事
//!
//! `sys_config` 的读取一律走 `SysConfigService::get_config_value_by_key_cached`，它返回
//! `Result<Option<String>, ServiceError>`——**三件事**：读出来了有值、读出来了没这行、
//! 读不出来。而消费侧长期把它当**两件事**用，写法是 `.ok().flatten()` 或
//! `match .. { Ok(Some(v)) => .., _ => 默认 }`，于是「存储抖动」与「管理员把这个开关关了」
//! 产出同一个值。本批照亮的是这条链上后果最重的两处：
//!
//! - `middleware/pwd_gate.rs`：`sys.user.pwdChangeGate` 读不出来 ⇒ 折成 `Off` ⇒ **立即放行、
//!   一次库都不查**，而管理端写着"强制改密已开启"；`sys.user.pwdExpireDays` 同样折成"缺行"
//!   ⇒ 折成 0 天 = 永不过期。一次 Redis 抖动就把口令有效期与强改闸门整层关掉，而界面、
//!   日志、`/metrics` 三层同时全绿。
//! - `service/auth_service.rs::enforce_ip_blacklist`：`sys.login.blackIPList` 读不出来 ⇒
//!   `return Ok(())` ⇒ **名单整条不生效**，被拉黑的 IP 照常登录。AGENTS 铁律「范围读失败
//!   不得回退成不限制」在登录面上的断面（前两处是 b74 B5 的删除请求集与保留期清理）。
//!
//! 同族还有 `sys.audit.alarm.*` 三个告警阈值：读不出来 ⇒ 悄悄退回 `5 分钟 / 5 次 / 50%`，
//! 运维看到的"告警灵敏度"与管理端设置的不是同一个数（方向偏保守，危害低于闸门，但
//! "设置的值没生效"同样不可观测）。
//!
//! ## 为什么是「沿用最后一次已知值」而不是「抛 500」
//!
//! 这些读点都在**每一个请求**或**每一次登录**上。把"读不出来"上抛成 500 等于用共享态的
//! 可用性绑架整站——AGENTS A.1 的 fail-closed 针对的是「读-判断-写」的**不可逆写路径**
//! （抢闸、配额、授权变更），而这里是**准入判定**，三个方向的代价并不对称：
//!
//! - 抛 ⇒ 存储抖一下，全管理端 500，用户以为系统坏了；
//! - 折成默认 ⇒ 闸门悄悄关掉，没人以为系统坏了——**这一支才是本批要消除的**；
//! - **沿用最后一次成功读取的值** ⇒ 保持"上一次已经在执行的那条策略"继续执行。它既不会
//!   凭空发明一条更严的策略（快照只可能来自系统真的按它跑过的那段时间），也不会凭空放弃策略。
//!
//! 因此三态的落点是：`Set` / `Absent` 都是"读出来了"，照常解析并把结果记成该作用域的快照；
//! `Unavailable` 取快照，**没有快照**（本进程从未成功读过这个作用域）才落回文档默认档，
//! 且这两支**必须分流计数并各自留痕**——"从未配过"与"配过但现在读不出来"给运维的动作
//! 完全不同（b149：两种失败做同一件事，不等于两种失败是同一种）。
//!
//! ## 快照必须按作用域分片（这条决定它能不能用）
//!
//! 档位与阈值都是**租户可覆盖**的（`Some(claims.tid)`）。若快照只按 config_key 存，
//! 租户 A 把闸门调到 `deny_all` 之后，租户 B 赶上一次读失败就会**沿用 A 的策略**——
//! 那等于用一个别的租户的事实给本租户定罪，比折成默认档更坏（AGENTS 铁律「多租户」：
//! 读侧与写侧必须共用同一租户谓词；派生记录的成立前提不得只在注释里声明）。
//! 所以 `resolve` 强制要求调用方交出 `scope`，快照表按 `(scope)` 分片，
//! 而 `scope` 的取值口径由各消费者自己负责（本模块只保证"不同 scope 绝不互相顶班"）。
//!
//! ## 判据不是"这算不算错误"，而是"失败之后谁能看见什么"
//!
//! `/metrics` 上两条族（AGENTS B.4：采集面由 `ReadOutcome::ALL × FallbackKind::ALL`
//! **派生**渲染，漏一支 = "有闸、没观测"）：`stepby_config_policy_read_total{outcome}` 与
//! `stepby_config_policy_fallback_total{kind}`；WARN 按 `(键, 结局, held)` 去重（首告），
//! 因为闸门在每个请求上跑，逐条 WARN 会把真实信号刷成流水（AGENTS C.9 / b69 那条纪律）。
//! 留痕只报**哪个键**与**为什么**，不带租户/用户标识；错误串先折叠绝对路径
//! （`local` 档是 SQLite，`DbErr` 串里带库文件全路径）。

use std::collections::{BTreeMap, HashSet};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::common::error::ServiceError;
use crate::common::redact::fold_abs_paths;

/// 一次策略读的结局。方向取「能不能证明」，不取「有没有值」。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadOutcome {
    /// 读出来了且有这一行。
    Set,
    /// 读出来了，而这个键在该作用域确实没有值（回落默认档是**有据的**）。
    Absent,
    /// 读不出来：存储抖动 / 解码失败 / 超时。**不得**据此声称"策略是关的"。
    Unavailable,
}

impl ReadOutcome {
    /// 渲染与判据的采集面。漏一支 = `/metrics` 出一行恒 0 的档，看着像有观测（b149）。
    pub const ALL: [ReadOutcome; 3] = [
        ReadOutcome::Set,
        ReadOutcome::Absent,
        ReadOutcome::Unavailable,
    ];

    pub fn label(self) -> &'static str {
        match self {
            ReadOutcome::Set => "set",
            ReadOutcome::Absent => "absent",
            ReadOutcome::Unavailable => "unavailable",
        }
    }
}

/// `Unavailable` 之内的两种取值来源——它们给运维的动作相反，故必须分开数。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FallbackKind {
    /// 沿用了本进程上一次成功读取的值：策略**继续生效**，只是这一刻读不到。
    StaleSnapshot,
    /// 从未成功读过 ⇒ 落回代码里的文档默认档：这一段时间该策略**没有生效路径**。
    NeverRead,
}

impl FallbackKind {
    pub const ALL: [FallbackKind; 2] = [FallbackKind::StaleSnapshot, FallbackKind::NeverRead];

    pub fn label(self) -> &'static str {
        match self {
            FallbackKind::StaleSnapshot => "stale_snapshot",
            FallbackKind::NeverRead => "never_read",
        }
    }
}

/// 结局累计。`static`（不是 `const`）——`const` 数组每次取值都重新实例化，
/// 计数会永远停在 0（b149 立案的那一族：写了但每次重置）。
static READ_COUNTS: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
static FALLBACK_COUNTS: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

/// 首告去重表：键 = `{config_key}|{outcome}|held={0|1}`。
///
/// 为什么把 `held` 放进键：同一支 `Unavailable` 的两种结局给人的动作相反
/// （沿用策略 vs 策略没生效），只按 `(键, 结局)` 去重会让第二种永远不发声——
/// 那正是"恒 0 档看着像有观测"的另一个形态（b149 ㉜(a)）。
///
/// `LazyLock` 而不是 `const`：`HashSet::new` 要 `RandomState`，不是 const fn（同模块里
/// `PolicySlot` 的 `BTreeMap` 反而是 const-callable，所以槽位仍能做成静态常量）。
static WARNED: std::sync::LazyLock<Mutex<HashSet<String>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashSet::new()));

fn outcome_index(outcome: ReadOutcome) -> usize {
    ReadOutcome::ALL
        .iter()
        .position(|o| *o == outcome)
        .unwrap_or(ReadOutcome::ALL.len() - 1)
}

fn fallback_index(kind: FallbackKind) -> usize {
    FallbackKind::ALL
        .iter()
        .position(|k| *k == kind)
        .unwrap_or(FallbackKind::ALL.len() - 1)
}

fn record(outcome: ReadOutcome) {
    READ_COUNTS[outcome_index(outcome)].fetch_add(1, Ordering::Relaxed);
}

fn record_fallback(kind: FallbackKind) {
    FALLBACK_COUNTS[fallback_index(kind)].fetch_add(1, Ordering::Relaxed);
}

/// 按 `(键, 结局, held)` 只留痕一次；`detail` 必须已经过脱敏。
///
/// 中毒的 `Mutex` 仍持有合法集合（中毒只说明上一个持锁线程 panic 过），取内值继续用；
/// 这里刻意**不**让"记日志这件事失败了"再把业务带倒——留痕通道坏了不能让请求跟着 500。
fn warn_once(config_key: &str, outcome: ReadOutcome, held: bool, detail: &str) {
    let slot = format!("{config_key}|{}|held={}", outcome.label(), u8::from(held));
    let fresh = match WARNED.lock() {
        Ok(mut set) => set.insert(slot),
        Err(poisoned) => poisoned.into_inner().insert(slot),
    };
    if !fresh {
        return;
    }
    tracing::warn!(
        config_key,
        outcome = outcome.label(),
        held,
        "策略配置读不出来的处置留痕：held=true ⇒ 沿用本作用域最后一次成功读取的值（策略继续生效）；\
         held=false ⇒ 落回代码默认档（这一段时间该策略在本进程内没有生效路径）"
    );
    // 原因单独一行：DbErr 串可能很长且含路径，混进结构化字段会影响检索（串已折叠绝对路径）。
    tracing::warn!(config_key, detail, "策略配置读失败原因（绝对路径已折叠）");
}

/// 一个策略键的读通道实例：按作用域持有"最后一次成功读取的值"。
///
/// `T` 是解析后的策略值（`PwdChangeGate` / `bool` / `i64` / `Option<String>`），不是原始串——
/// 值域外的解析失败在 `parse` 里自己按 fail-safe 档处理，与开关规范②"非法取值回落默认档并
/// WARN"同口径；本通道只负责"读得出来 / 读不出来"这一维。
///
/// 快照表用 `BTreeMap` 而不是 `HashMap`，是为了让 `new()` 保持 `const`（静态槽位无需
/// `LazyLock`）；条目数 = 本进程真正碰过这些键的作用域数，量级与租户数同阶，查找成本可接受。
pub struct PolicySlot<T> {
    last: Mutex<BTreeMap<String, T>>,
}

/// 一次读的决定与其来源。
///
/// 结局的**观测**由通道自己完成（计数 + 首告留痕），所以只取 `value` 的调用方并没有"漏掉
/// 分流"——`outcome` / `held` 是给需要**据此改变行为**的调用方用的（例如"读不出来就跳过本轮
/// 评估"），不是必须消费的第二个字段。刻意不把这两个字段做成私有：私有 = 调用方无法按结局
/// 分流，只能再自己读一次 `Result`，那正是本通道要消除的形状。
pub struct PolicyValue<T> {
    /// 本次生效的策略值。
    pub value: T,
    /// 读取结局三态。
    pub outcome: ReadOutcome,
    /// `true` = 本次取的是快照（仅 `Unavailable` 且该作用域确有快照时可能为真）。
    pub held: bool,
}

impl<T: Clone + PartialEq> PolicySlot<T> {
    pub const fn new() -> Self {
        Self {
            last: Mutex::new(BTreeMap::new()),
        }
    }

    /// 把一次 `Result<Option<String>, ServiceError>` 读折叠成一个可归因的策略值。
    ///
    /// - `scope` 必须是**该次读所依据的边界**（例如 `"t{tid}"` 或 `"platform"`）。传错就等于
    ///   跨作用域沿用策略，故本参数不给默认值。
    /// - `parse` 只在 `Ok(..)` 两支被调用；`default` 只在「读不出来且该作用域没有快照」时使用。
    ///   这个分工是刻意的：`default` 属"从未配过"，不属"读不出来"（AGENTS 69(a)）。
    /// - 读出来了（`Set` / `Absent`）一律更新该作用域的快照——于是"管理员真的把开关关了"
    ///   会把快照刷成关，下一次抖动沿用的仍是最后一次真实生效的策略。
    pub fn resolve(
        &self,
        config_key: &str,
        scope: &str,
        raw: Result<Option<String>, ServiceError>,
        default: T,
        parse: impl FnOnce(Option<&str>) -> T,
    ) -> PolicyValue<T> {
        match raw {
            Ok(value) => {
                let outcome = if value.is_some() {
                    ReadOutcome::Set
                } else {
                    ReadOutcome::Absent
                };
                let parsed = parse(value.as_deref());
                record(outcome);
                let mut last = match self.last.lock() {
                    Ok(guard) => guard,
                    Err(poisoned) => poisoned.into_inner(),
                };
                last.insert(scope.to_string(), parsed.clone());
                PolicyValue {
                    value: parsed,
                    outcome,
                    held: false,
                }
            }
            Err(err) => {
                record(ReadOutcome::Unavailable);
                let snapshot = match self.last.lock() {
                    Ok(guard) => guard.get(scope).cloned(),
                    Err(poisoned) => poisoned.into_inner().get(scope).cloned(),
                };
                let (value, held, kind) = match snapshot {
                    Some(known) => (known, true, FallbackKind::StaleSnapshot),
                    None => (default, false, FallbackKind::NeverRead),
                };
                record_fallback(kind);
                let detail = fold_abs_paths(&err.to_string());
                warn_once(config_key, ReadOutcome::Unavailable, held, &detail);
                PolicyValue {
                    value,
                    outcome: ReadOutcome::Unavailable,
                    held,
                }
            }
        }
    }

    /// 某作用域当前快照（只读取证与单测用；生产判定一律走 `resolve`）。
    pub fn snapshot(&self, scope: &str) -> Option<T> {
        match self.last.lock() {
            Ok(guard) => guard.get(scope).cloned(),
            Err(poisoned) => poisoned.into_inner().get(scope).cloned(),
        }
    }
}

/// 空槽 = "还没有任何作用域被读过"，与 `new()` 同一事实（clippy `new_without_default`：
/// 有 `new()` 而无 `Default` 时，静态初始化处只能写 `PolicySlot::new()` 而 `Default::default()`
/// 这条路不存在，两类写法并存就是两个入口）。
impl<T: Clone + PartialEq> Default for PolicySlot<T> {
    fn default() -> Self {
        Self::new()
    }
}

fn read_count(outcome: ReadOutcome) -> u64 {
    READ_COUNTS[outcome_index(outcome)].load(Ordering::Relaxed)
}

fn fallback_count(kind: FallbackKind) -> u64 {
    FALLBACK_COUNTS[fallback_index(kind)].load(Ordering::Relaxed)
}

/// 已留痕的去重槽位数（与 `unavailable` 累计一起看：前者远小于后者 = 首告在生效）。
pub fn warned_len() -> usize {
    match WARNED.lock() {
        Ok(set) => set.len(),
        Err(poisoned) => poisoned.into_inner().len(),
    }
}

/// 渲染进 `/metrics`（挂载点由 `metrics_endpoint_mounts_the_config_policy_family` 钉住）。
///
/// 两条族的采集面**由枚举派生**而不是名字枚举（AGENTS B.4 / b89）。
pub fn render_prometheus() -> String {
    let mut s = String::new();
    s.push_str(
        "# HELP stepby_config_policy_read_total 策略类配置键读取结局累计（unavailable 非零 ⇒ \
         有策略正靠快照或默认档在跑）\n\
         # TYPE stepby_config_policy_read_total counter\n",
    );
    for outcome in ReadOutcome::ALL {
        s.push_str(&format!(
            "stepby_config_policy_read_total{{outcome=\"{}\"}} {}\n",
            outcome.label(),
            read_count(outcome)
        ));
    }
    s.push_str(
        "# HELP stepby_config_policy_fallback_total 读不出来时的取值来源分流（never_read 非零 \
         ⇒ 该策略在本进程内从未有过生效路径）\n\
         # TYPE stepby_config_policy_fallback_total counter\n",
    );
    for kind in FallbackKind::ALL {
        s.push_str(&format!(
            "stepby_config_policy_fallback_total{{kind=\"{}\"}} {}\n",
            kind.label(),
            fallback_count(kind)
        ));
    }
    s.push_str(
        "# HELP stepby_config_policy_warned_slots 已留痕的去重 (键,结局,held) 槽位数（与 \
         unavailable 累计一起看：远小于即首告在生效）\n\
         # TYPE stepby_config_policy_warned_slots gauge\n",
    );
    s.push_str(&format!(
        "stepby_config_policy_warned_slots {}\n",
        warned_len()
    ));
    s
}

/// 作用域标签的**唯一**拼法（两个消费者各拼一套就会有跨租户顶班的那一支）。
///
/// `None` = 平台层（`get_config_value_by_key_cached` 的 `tid` 传 `None` 时落平台默认层）。
pub fn scope_label(tenant_id: Option<i64>) -> String {
    match tenant_id {
        Some(tid) => format!("t{tid}"),
        None => "platform".to_string(),
    }
}

/// 策略类配置键的**唯一读取入口**：读 + 三态折叠 + 快照 + 计数 + 留痕，一次做完。
///
/// 为什么把"读"也收进来（而不是让调用方自己交出 `Result`）：折叠事故的形状就是
/// `..get_config_value_by_key_cached(..).await.ok().flatten()`——**读与折叠写在同一条表达式里**，
/// 所以只要读点暴露在消费侧，"忘了处理 `Err`"就一直是一个可写出来的形状。这里让消费侧
/// 拿不到 `Result`，`Err` 分支由本函数交给 [`PolicySlot::resolve`] 裁决，形状层面无从折叠。
///
/// `scope` 由 `tenant_id` 派生（[`scope_label`] 是唯一拼法），调用方无法传错作用域。
pub async fn read<T, F>(
    slot: &PolicySlot<T>,
    config_key: &str,
    service: &crate::service::sys_config_service::SysConfigService,
    tenant_id: Option<i64>,
    default: T,
    parse: F,
) -> PolicyValue<T>
where
    T: Clone + PartialEq,
    F: FnOnce(Option<&str>) -> T,
{
    let scope = scope_label(tenant_id);
    let raw = service
        .get_config_value_by_key_cached(config_key, tenant_id)
        .await;
    slot.resolve(config_key, &scope, raw, default, parse)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 测试专用槽位与唯一 scope：本模块的静态计数器是进程级共享的，
    /// 快照表必须按测试各自的作用域分片，否则并行用例互相污染（AGENTS ㉒）。
    fn slot<T: Clone + PartialEq>() -> PolicySlot<T> {
        PolicySlot::new()
    }

    #[test]
    fn set_outcome_parses_the_value_and_records_the_snapshot() {
        let s: PolicySlot<i64> = slot();
        let got = s.resolve("test.set.key", "t1", Ok(Some("42".to_string())), 0, |raw| {
            raw.and_then(|v| v.parse().ok()).unwrap_or(0)
        });
        assert_eq!(got.value, 42);
        assert_eq!(got.outcome, ReadOutcome::Set);
        assert!(!got.held, "读出来了不得被标成沿用快照");
        assert_eq!(s.snapshot("t1"), Some(42));
    }

    /// `Absent`（读出来了但没这一行）与 `Unavailable` 必须给出**不同**的结局标签。
    #[test]
    fn absent_and_unavailable_are_not_the_same_outcome() {
        let s: PolicySlot<String> = slot();
        let absent = s.resolve(
            "test.absent.key",
            "t2",
            Ok(None),
            "默认".to_string(),
            |raw| raw.unwrap_or("默认").to_string(),
        );
        assert_eq!(absent.outcome, ReadOutcome::Absent);
        assert_eq!(absent.value, "默认");

        let unavailable = s.resolve(
            "test.absent.key",
            "t2",
            Err(ServiceError::internal("存储抖动")),
            "默认".to_string(),
            |raw| raw.unwrap_or("默认").to_string(),
        );
        assert_eq!(unavailable.outcome, ReadOutcome::Unavailable);
        assert_ne!(
            absent.outcome.label(),
            unavailable.outcome.label(),
            "两种失败被折成同一句话就是本批立案的形状"
        );
        // Absent 已经证明了"这个作用域没有这一行"，快照即默认档 ⇒ 抖动时沿用"关"是有据的。
        assert!(unavailable.held, "上一步 Absent 已把默认档记成快照");
        assert_eq!(unavailable.value, "默认");
    }

    /// 关键的一条：抖动**不得**把已生效的策略换成代码默认档。
    #[test]
    fn unavailable_keeps_the_last_known_policy_instead_of_the_default() {
        let s: PolicySlot<bool> = slot();
        s.resolve(
            "test.gate.key",
            "t3",
            Ok(Some("true".to_string())),
            false,
            |raw| raw == Some("true"),
        );
        let got = s.resolve(
            "test.gate.key",
            "t3",
            Err(ServiceError::internal("boom")),
            false,
            |raw| raw == Some("true"),
        );
        assert!(got.value, "闸门必须继续按上一次已生效的「开」执行");
        assert!(got.held);
        assert_eq!(got.outcome, ReadOutcome::Unavailable);
    }

    /// **租户之间绝不互相顶班**（这一条是本模块存在的理由之一，方向与上一条相反）。
    #[test]
    fn snapshots_are_partitioned_by_scope() {
        let s: PolicySlot<i64> = slot();
        s.resolve(
            "test.scope.key",
            "t9",
            Ok(Some("5".to_string())),
            0,
            |raw| raw.and_then(|v| v.parse().ok()).unwrap_or(0),
        );
        // 另一个租户从未成功读过 ⇒ 不得沿用 t9 的 5，只能落回默认 0 并说清 held=false。
        let other = s.resolve(
            "test.scope.key",
            "t10",
            Err(ServiceError::internal("抖")),
            0,
            |_| 0,
        );
        assert_eq!(other.value, 0, "跨租户沿用等于替别的租户定罪");
        assert!(!other.held);
        assert_eq!(s.snapshot("t9"), Some(5), "t9 自己的快照不受影响");
        assert_eq!(s.snapshot("t10"), None);
    }

    /// 从未成功读过才允许落回默认档，且 `held=false` 把这一支与前一支分家。
    #[test]
    fn never_read_falls_back_to_default_and_says_so() {
        let s: PolicySlot<i64> = slot();
        let got = s.resolve(
            "test.cold.key",
            "platform",
            Err(ServiceError::internal("启动即断存储")),
            7,
            |raw| raw.and_then(|v| v.parse().ok()).unwrap_or(7),
        );
        assert_eq!(got.value, 7);
        assert!(!got.held, "没有快照时不得谎称「沿用了策略」");
        assert_eq!(s.snapshot("platform"), None);
    }

    /// 同一档连记两次必须前进（b149：`const` 数组当计数器 = 每处各得一份副本，恒 0）。
    ///
    /// 判据取**下限**而不是"恰好 +2"：这两个计数器是进程级的，`--lib` 里并行跑的集成用例
    /// 每次登录都会经通道读 `sys.login.captchaEnabled` 等键 ⇒ 同一档随时被别人顶一下。
    /// 要求恰好会让绿红由并行度决定（AGENTS ④ 禁止的形态）。下限仍然证伪得了立项的那件事：
    /// 副本型计数器一次都不前进（`0 > 0` 不成立）、"两次合并成一次"也过不了 `+2`。
    #[test]
    fn counters_move_forward_for_repeated_outcomes() {
        let before = read_count(ReadOutcome::Set);
        let s: PolicySlot<i64> = slot();
        for i in 0..2 {
            s.resolve("test.count.key", "t11", Ok(Some(i.to_string())), 0, |raw| {
                raw.and_then(|v| v.parse().ok()).unwrap_or(0)
            });
        }
        assert!(
            read_count(ReadOutcome::Set) >= before + 2,
            "计数器没有按次前进 ⇒ 声明写成了 const 数组或取数口换了（before={before}）"
        );
    }

    /// 分流的两档必须**各有自己的格子**，且各自都有生效路径。
    ///
    /// 三个方向分开证，谁也不顶谁：
    /// ① 结构性——两档映射到同一个下标 = 两档合并成一个数，这条判据直接红；
    /// ② 行为性——冷读那一次让 `never_read` 前进；
    /// ③ 行为性——有快照那一次让 `stale_snapshot` 前进。
    /// 刻意不断言"另一档纹丝不动"：进程级计数器在并行轮里由不得自己（同上一条注释），
    /// 而"两档合并"这件事已由 ① 精确证伪，不需要靠"对方不动"来间接推。
    #[test]
    fn fallback_kinds_are_counted_apart() {
        assert_ne!(
            fallback_index(FallbackKind::StaleSnapshot),
            fallback_index(FallbackKind::NeverRead),
            "两档落在同一个格子 = 把「沿用了策略」和「策略没生效」记成同一个数"
        );
        assert_ne!(
            FallbackKind::StaleSnapshot.label(),
            FallbackKind::NeverRead.label()
        );

        let cold_before = fallback_count(FallbackKind::NeverRead);
        let s: PolicySlot<i64> = slot();
        let cold = s.resolve(
            "test.split.key",
            "t12",
            Err(ServiceError::internal("a")),
            1,
            |_| 1,
        );
        assert!(
            fallback_count(FallbackKind::NeverRead) > cold_before,
            "冷读没有记进 never_read ⇒ 这一档没有生效路径"
        );
        assert!(!cold.held, "从未成功读过却声称沿用了快照");

        let held_before = fallback_count(FallbackKind::StaleSnapshot);
        s.resolve(
            "test.split.key",
            "t12",
            Ok(Some("9".to_string())),
            1,
            |raw| raw.and_then(|v| v.parse().ok()).unwrap_or(1),
        );
        let held = s.resolve(
            "test.split.key",
            "t12",
            Err(ServiceError::internal("b")),
            1,
            |_| 1,
        );
        assert!(
            fallback_count(FallbackKind::StaleSnapshot) > held_before,
            "有快照那一次没有记进 stale_snapshot ⇒ 分流合并回了同一档"
        );
        assert_eq!(held.value, 9, "快照没被沿用");
        assert!(held.held);
    }

    /// 渲染的采集面必须与枚举同数，且每个变体都有一行（缺行 = 有闸没观测）。
    #[test]
    fn render_covers_every_variant() {
        let text = render_prometheus();
        assert!(text.contains("# TYPE stepby_config_policy_read_total counter"));
        assert!(text.contains("# TYPE stepby_config_policy_fallback_total counter"));
        assert!(text.contains("# TYPE stepby_config_policy_warned_slots gauge"));
        for outcome in ReadOutcome::ALL {
            let series = format!(
                "stepby_config_policy_read_total{{outcome=\"{}\"}}",
                outcome.label()
            );
            assert!(
                text.lines().any(|l| l.starts_with(series.as_str())),
                "结局族缺一行：{series}"
            );
        }
        for kind in FallbackKind::ALL {
            let series = format!(
                "stepby_config_policy_fallback_total{{kind=\"{}\"}}",
                kind.label()
            );
            assert!(
                text.lines().any(|l| l.starts_with(series.as_str())),
                "分流族缺一行：{series}"
            );
        }
        assert_eq!(
            text.lines()
                .filter(|l| l.starts_with("stepby_config_policy_read_total{"))
                .count(),
            ReadOutcome::ALL.len(),
            "渲染行数与枚举数不等 ⇒ 有人加了枚举没加渲染，或反之"
        );
    }

    /// 标签与计数同源：渲染出来的数必须落在"渲染前后两次直接读计数器"的区间之内（AGENTS ⑧）。
    ///
    /// 为什么不是 `assert_eq!`：计数器是**进程级**的，`--lib` 的并行轮里别的用例随时可能再记一笔，
    /// 而 `render_prometheus()` 与"再读一次计数器"之间天然有一个时间窗——要求恰好相等会把绿红
    /// 交给并行度（AGENTS ④）。夹逼仍然证伪得了立项的那件事：渲染若读的是**另一份**数组
    /// （`const` 副本、或将来给某档单开一个静态），它要么恒 0（低于下限）、要么与本轮的任何增长无关
    /// （越出上限）。
    ///
    /// 下限非零由本用例**自己驱动一遍**保证：否则"某一档从没被记过"时 0 == 0 会让同源性判据
    /// 变成空判据（⑥：反脆弱必须配一条确实成立的前置）。
    fn parse_i64(raw: Option<&str>) -> i64 {
        raw.and_then(|v| v.parse::<i64>().ok()).unwrap_or(0)
    }

    #[test]
    fn rendered_counts_agree_with_the_counters() {
        let drive: PolicySlot<i64> = slot();
        drive.resolve(
            "test.render.key",
            "t13",
            Ok(Some("1".to_string())),
            0,
            parse_i64,
        );
        drive.resolve("test.render.key", "t14", Ok(None), 0, parse_i64);
        drive.resolve(
            "test.render.key",
            "t15",
            Err(ServiceError::internal("冷")),
            0,
            |_| 0,
        );
        let held: PolicySlot<i64> = slot();
        held.resolve(
            "test.render.key",
            "t16",
            Ok(Some("3".to_string())),
            0,
            parse_i64,
        );
        held.resolve(
            "test.render.key",
            "t16",
            Err(ServiceError::internal("抖")),
            0,
            |_| 0,
        );

        let read_before: Vec<u64> = ReadOutcome::ALL.iter().map(|o| read_count(*o)).collect();
        let fb_before: Vec<u64> = FallbackKind::ALL
            .iter()
            .map(|k| fallback_count(*k))
            .collect();
        let text = render_prometheus();
        let read_after: Vec<u64> = ReadOutcome::ALL.iter().map(|o| read_count(*o)).collect();
        let fb_after: Vec<u64> = FallbackKind::ALL
            .iter()
            .map(|k| fallback_count(*k))
            .collect();

        for (i, outcome) in ReadOutcome::ALL.iter().enumerate() {
            let rendered = parse_rendered_line(
                &text,
                &format!(
                    "stepby_config_policy_read_total{{outcome=\"{}\"}}",
                    outcome.label()
                ),
            );
            assert!(
                read_before[i] >= 1,
                "{outcome:?} 的下限为 0 ⇒ 这一档没有生效路径，同源性判据会退化成空判据"
            );
            assert!(
                rendered >= read_before[i] && rendered <= read_after[i],
                "渲染值 {rendered} 不在本轮两次读数 [{}, {}] 之间 ⇒ 渲染与计数器不同源：{outcome:?}（标签 = {}）",
                read_before[i],
                read_after[i],
                outcome.label()
            );
        }
        for (i, kind) in FallbackKind::ALL.iter().enumerate() {
            let rendered = parse_rendered_line(
                &text,
                &format!(
                    "stepby_config_policy_fallback_total{{kind=\"{}\"}}",
                    kind.label()
                ),
            );
            assert!(fb_before[i] >= 1, "{kind:?} 的下限为 0 ⇒ 分流档没被记过");
            assert!(
                rendered >= fb_before[i] && rendered <= fb_after[i],
                "渲染值 {rendered} 不在 [{}, {}] 之间 ⇒ 分流族渲染与计数器不同源：{kind:?}（标签 = {}）",
                fb_before[i],
                fb_after[i],
                kind.label()
            );
        }
    }

    /// 从渲染文本里取某一序列的数值；取不到数字一律 panic（"取不到"不得读成 0，AGENTS ⑧）。
    fn parse_rendered_line(text: &str, series: &str) -> u64 {
        text.lines()
            .find(|l| l.starts_with(series))
            .and_then(|l| l.split_whitespace().last())
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or_else(|| panic!("渲染文本里取不到 {series} 的数字值 ⇒ 判据的输入已坏"))
    }

    /// 作用域标签：平台层与租户层不得撞同一个键。
    #[test]
    fn scope_labels_are_distinct_between_platform_and_tenant() {
        assert_eq!(scope_label(None), "platform");
        assert_eq!(scope_label(Some(0)), "t0");
        assert_ne!(scope_label(None), scope_label(Some(0)));
        assert_ne!(scope_label(Some(1)), scope_label(Some(11)));
    }

    /// 挂载锁：本族必须接进 `/metrics` 的出口函数**之内**（写了没接线 = 没写）。
    ///
    /// 锚点取 `config_policy::render_prometheus()` 全名而不是短名：`raw_cell` /
    /// `store_outcome` / `dashboard_outcome` 各有一把同名挂载锁，按短名归因会互相顶班。
    #[test]
    fn metrics_endpoint_mounts_the_config_policy_family() {
        use crate::common::prod_scan::{Scan, prod_file};
        let text = prod_file("src/handler/health.rs", &Scan::default()).text();
        let mount = "config_policy::render_prometheus()";
        let at = text.find(mount).unwrap_or_else(|| {
            panic!("health.rs 的 metrics 出口必须渲染 `{mount}`，否则三档结局只有日志、没有指标")
        });
        let head = text.find("pub async fn metrics(").unwrap_or_else(|| {
            panic!("找不到 `pub async fn metrics(` ⇒ 出口签名变了，本锁的输入已坏")
        });
        assert!(
            at > head,
            "`{mount}` 出现在 metrics 出口之前 ⇒ 没接进 `/metrics`，结局计数只有日志、没有指标"
        );
    }

    /// 策略键的读点必须**逐处**经本通道（把"每个站点各自记得"换成一张可对账的表）。
    ///
    /// 五条腿，方向各不相同：
    /// ① 登记表里每个 (文件, 键) 都有一次读挂在通道上——判据取「**任一**命中挂在窗口内」
    ///    而不是「首个命中」：键名在生产码里同时出现在 `const` 定义、`use` 导入与调用点，
    ///    按首个命中判等于把判据钉在导入行上（b157 实测第一版就是这么红的）；
    /// ② 走**已登记包装**的间接读点，包装自己的函数体内确有 `config_policy::read(`——
    ///    只在站点旁认包装名，"包装还在、通道被摘掉"这一支会照常绿（b149 锚点在场而语义错位）；
    /// ③ 每个键的通道读点**恰一处**且落在登记文件里——同一个键两份槽位 = 两份真相
    ///    （同一时刻闸门按快照拦人、下发展示按默认档说话）；新增第二处读点必须先在
    ///    这张表里说清为什么，而不是让它在"0 违规"里静默生效；
    /// ④ 全生产码不得残留折叠形态的裸读（[`fold_sites`] 判零违规），并配"合成缺陷必须被抓"
    ///    的正控——否则"0 违规"与"扫描器什么都没看见"同形（AGENTS ⑥）；
    /// ⑤ **反向**：每一处通道调用点都必须被登记表解释（[`unexplained_read_sites`]）——
    ///    登记表只是输入，删一行不产生红；这一腿才让"新增了读点而忘了登记"转红。
    #[test]
    fn policy_reads_go_through_the_channel() {
        use crate::common::prod_scan::{Comments, Scan, prod_files};
        // 被约束的读点：(文件, 键名标识) —— 方向是"这张表就是全部欠债"，新增策略键读点必须登记。
        const SITES: &[(&str, &str)] = &[
            ("src/common/pwd_policy.rs", "PWD_CHANGE_GATE_CONFIG_KEY"),
            ("src/common/pwd_policy.rs", "FORCE_PWD_CHANGE_CONFIG_KEY"),
            ("src/common/pwd_policy.rs", "PWD_EXPIRE_DAYS_CONFIG_KEY"),
            ("src/service/auth_service.rs", "CAPTCHA_ENABLED_CONFIG_KEY"),
            ("src/service/auth_service.rs", "REGISTER_USER_CONFIG_KEY"),
            (
                "src/service/auth_service.rs",
                "governance::SYS_LOGIN_BLACK_IP_LIST",
            ),
            (
                "src/service/auth_service.rs",
                "sys_role_field_perm_service::FIELD_PERM_ENABLED_CONFIG_KEY",
            ),
            (
                "src/handler/sys_oper_log_handler.rs",
                "ALARM_WINDOW_MINUTES_CONFIG_KEY",
            ),
            (
                "src/handler/sys_oper_log_handler.rs",
                "ALARM_FAIL_THRESHOLD_CONFIG_KEY",
            ),
            (
                "src/handler/sys_oper_log_handler.rs",
                "ALARM_FAIL_RATE_THRESHOLD_CONFIG_KEY",
            ),
        ];
        // 间接读点的包装：(文件, 站点上可见的调用, 包装定义)。`alarm_status` 读三个阈值走的是
        // 同一个包装而不是各写一次通道调用——三个站点少接一个也照样"看着都读了配置"。
        const CHANNEL_WRAPPERS: &[(&str, &str, &str)] = &[(
            "src/handler/sys_oper_log_handler.rs",
            "alarm_threshold(",
            "async fn alarm_threshold(",
        )];

        let cfg = Scan {
            strip_test_code: true,
            comments: Comments::Blank,
            include_integration_tests: false,
            exclude: &["src/common/config_policy.rs"],
            roots: &["src"],
        };
        let files = prod_files(&cfg);
        let lines: usize = files.iter().map(|f| f.nonempty_lines()).sum();
        assert!(
            files.len() >= 300 && lines >= 40_000,
            "策略读通道锁的生产码采集面只剩 {} 文件 / {lines} 行 ⇒ 扫描器坏了，不得据此判干净",
            files.len()
        );
        let by_rel: BTreeMap<&str, Vec<String>> = files
            .iter()
            .map(|f| (f.rel.as_str(), f.lines.clone()))
            .collect();

        // 某个文件里"什么算挂在通道上"：直接读点 + 本文件登记的包装调用。
        let markers_for = |file: &str| -> Vec<&'static str> {
            let mut m = vec!["config_policy::read("];
            m.extend(
                CHANNEL_WRAPPERS
                    .iter()
                    .filter(|(f, _, _)| *f == file)
                    .map(|(_, call, _)| *call),
            );
            m
        };
        // 该键在这一行是否挂在一次通道读上（向前/向后各 4 行内出现通道标记）。
        // 4 行是 rustfmt 的实际形状：`config_policy::read(` 与键名分占两行，槽位与
        // service 各占一行，再远就不是同一次调用了（不设界会把隔壁函数的标记算进来）。
        let is_channel_hit = |rows: &[String], at: usize, markers: &[&str]| -> bool {
            let head = rows[at.saturating_sub(4)..at].join("\n");
            let tail = rows[at..(at + 4).min(rows.len())].join("\n");
            markers.iter().any(|m| head.contains(m) || tail.contains(m))
        };

        // 腿 ① + ③：逐键核对"通道读点恰一处，且就在登记的那个文件里"。
        for (file, key) in SITES {
            let rows = by_rel
                .get(*file)
                .unwrap_or_else(|| panic!("{file} 不在生产码采集面里 ⇒ 本条登记的输入已坏"));
            let markers = markers_for(file);
            let local: Vec<usize> = rows
                .iter()
                .enumerate()
                .filter(|(_, l)| l.contains(key))
                .map(|(i, _)| i)
                .filter(|i| is_channel_hit(rows, *i, &markers))
                .collect();
            assert!(
                !local.is_empty(),
                "{file} 里 {key} 没有任何一次读挂在通道上（键名出现处全是导入/定义）⇒ \
                 读不出来会被折成默认档"
            );
            let everywhere: Vec<String> = files
                .iter()
                .flat_map(|f| {
                    let markers = markers_for(&f.rel);
                    let mut hits = Vec::new();
                    for (i, line) in f.lines.iter().enumerate() {
                        if line.contains(key) && is_channel_hit(&f.lines, i, &markers) {
                            hits.push(format!("{}:{}", f.rel, i + 1));
                        }
                    }
                    hits
                })
                .collect();
            let found = everywhere.len();
            assert_eq!(
                found, 1,
                "{key} 在生产码里有 {found} 处通道读点：{everywhere:?} ⇒ 同一键两份快照 = 两份真相，\
                 新增一处必须先在 SITES 里带理由登记（并说清两份快照怎么不互相顶班）"
            );
            assert!(
                everywhere[0].starts_with(file),
                "{key} 的唯一通道读点不在登记文件 {file} 里，而是 {everywhere:?} ⇒ 读点搬家了，\
                 登记与判据必须同批改"
            );
        }

        // 腿 ②：包装自己必须走通道——判定在 [`wrapper_body_gaps`]（体内确有 `config_policy::read(`，
        // 且不绕过通道直接摸 service），真实树与下面的合成夹具共用同一份实现。
        for (file, _call, sig) in CHANNEL_WRAPPERS {
            let rows = by_rel
                .get(*file)
                .unwrap_or_else(|| panic!("{file} 不在生产码采集面里 ⇒ 包装登记的输入已坏"));
            assert_eq!(
                wrapper_body_gaps(&fn_body(rows, sig)),
                Vec::<&str>::new(),
                "{file} 的 `{sig}` 没有把配置读收进三态通道：{:?} ⇒ 缺通道 = 站点旁认到的只是包装名，\
                 裸摸 service = 读不出来的那一支没有归属",
                wrapper_body_gaps(&fn_body(rows, sig))
            );
        }
        // 这一腿的牙（⑥：反脆弱必须配确实成立的前置）。两条要求方向相反，各配一对双向：
        // 只验"缺通道"会放过"绕过通道"，只验后者同理——两个方向共用一条断言时才互为顶包。
        let no_channel = "async fn alarm_threshold(config_key: String) -> f64 {\n    1.0\n}";
        assert_eq!(
            wrapper_body_gaps(no_channel),
            vec!["体内没有通道调用"],
            "摘掉通道的包装体必须被判违规 ⇒ 否则腿 ② 只认名字不认实现，包装可以整段换成裸算"
        );
        // 夹具形状必须等于真实缺陷形状：包装里**真的有**通道调用，但另起一处仍裸摸 service——
        // 这才是"绕过通道"的真实样子（第一支不报、只有第二支受力）。
        let bare_read = "async fn alarm_threshold(config_key: String) -> f64 {\n    let v = config_policy::read(&SLOT, config_key, service, None, 0.0, parse).await.value;\n    let also = get_config_value_by_key_cached(\"sys.alarm.threshold\").await;\n    v + also\n}";
        assert_eq!(
            wrapper_body_gaps(bare_read),
            vec!["体内裸读配置 service"],
            "通道在场不代表整段都走通道 ⇒ 只判\"有没有通道\"会让一处裸读继续藏在包装名下，\
             而\"读不出来\"那一支正是从这一处漏出去的"
        );
        let compliant = "async fn alarm_threshold(config_key: String) -> f64 {\n    config_policy::read(&SLOT, config_key, service, None, 0.0, parse).await.value\n}";
        assert!(
            wrapper_body_gaps(compliant).is_empty(),
            "合规包装被判欠债 ⇒ 唯一的修法变成\"别写包装\"，判据过严必然被放宽"
        );
        let both_bad = "async fn alarm_threshold(config_key: String) -> f64 {\n    let _ = config_key;\n    get_config_value_by_key_cached(\"sys.other.key\").await\n}";
        assert_eq!(
            wrapper_body_gaps(both_bad),
            vec!["体内没有通道调用", "体内裸读配置 service"],
            "两条要求必须**各自**上报（先判通道、再判裸读，命中一条不得提前返回）⇒ \
             否则摘掉通道这一维在包装同时裸读时不再受力，两腿互为盲区"
        );

        // 腿 ⑤：反向对账——每一处通道调用点都必须被登记表解释（要么它自己带某个登记键，
        // 要么它落在已登记包装的函数体内）。
        let wrapper_spans: Vec<(String, (usize, usize))> = CHANNEL_WRAPPERS
            .iter()
            .map(|(file, _, sig)| {
                let rows = by_rel
                    .get(*file)
                    .unwrap_or_else(|| panic!("{file} 不在生产码采集面里 ⇒ 包装登记的输入已坏"));
                ((*file).to_string(), fn_body_span(rows, sig))
            })
            .collect();
        let registered_keys: Vec<&str> = SITES.iter().map(|(_, key)| *key).collect();
        let mut unexplained: Vec<String> = Vec::new();
        let mut channel_sites = 0usize;
        for f in &files {
            let spans: Vec<(usize, usize)> = wrapper_spans
                .iter()
                .filter(|(file, _)| *file == f.rel)
                .map(|(_, span)| *span)
                .collect();
            channel_sites += f
                .lines
                .iter()
                .filter(|l| l.contains("config_policy::read("))
                .count();
            for row in unexplained_read_sites(&f.lines, &registered_keys, &spans) {
                unexplained.push(format!("{}:{row}", f.rel));
            }
        }
        assert!(
            unexplained.is_empty(),
            "有通道读点没有登记在 SITES 里：{unexplained:?} ⇒ 登记表只约束「已登记的键有没有读点」，\
             不约束「是否还有更多读点」；新增一处读点必须同批登记（并说清它凭什么走这个通道）"
        );
        // 这一腿的牙（⑥：反脆弱必须配一条确实成立的前置）。三种形状各判一次，
        // 加上"窗口那一维必须承重"，四条合起来才排除"恒报"与"恒不报"两种相反坏实现。
        let unregistered = [
            "    let v = config_policy::read(".to_string(),
            "        &SLOT,".to_string(),
            "        BRAND_NEW_POLICY_KEY,".to_string(),
            "        service,".to_string(),
            "    )".to_string(),
        ];
        assert_eq!(
            unexplained_read_sites(&unregistered, &registered_keys, &[]),
            vec![1],
            "没登记的新读点必须被点名 ⇒ 这一腿不承重，则整张表退化成'删了也没人管'（b157 立项形状）"
        );
        let registered = [
            "    let v = config_policy::read(".to_string(),
            "        &GATE_SLOT,".to_string(),
            "        PWD_CHANGE_GATE_CONFIG_KEY,".to_string(),
            "        service,".to_string(),
            "    )".to_string(),
        ];
        assert!(
            unexplained_read_sites(&registered, &registered_keys, &[]).is_empty(),
            "登记过的读点被判成欠债 ⇒ 唯一的修法变成'别走通道'，判据过严必然被放宽"
        );
        assert!(
            unexplained_read_sites(&unregistered, &registered_keys, &[(0, 4)]).is_empty(),
            "落在已登记包装区间内的调用点不得报 ⇒ 否则三个阈值共用一个包装这件事永远登记不上"
        );
        let beyond_window = [
            "    let v = config_policy::read(".to_string(),
            "        &SLOT,".to_string(),
            "        a,".to_string(),
            "        b,".to_string(),
            "        c,".to_string(),
            "        d,".to_string(),
            "        e,".to_string(),
            "        PWD_CHANGE_GATE_CONFIG_KEY,".to_string(),
        ];
        assert_eq!(
            unexplained_read_sites(&beyond_window, &registered_keys, &[]),
            vec![1],
            "键名落在窗口之外必须仍被点名 ⇒ 窗口这一维不承重就等于不设界，\
             隔壁函数的合法键名会替新读点顶班"
        );

        // 腿 ②：全生产码零折叠站点（采集面由事实派生，不是逐文件记得）。
        let mut bare: Vec<String> = Vec::new();
        for f in &files {
            for row in fold_sites(&f.lines) {
                bare.push(format!("{}:{row}", f.rel));
            }
        }
        assert!(
            bare.is_empty(),
            "配置读把「读不出来」折成了值（Err 与\"没配\"不可区分）：{bare:?}"
        );

        // 正控 A：两种缺陷形状必须被抓（否则上面的"0 违规"不承重）。
        let flattened = [
            "    let v = svc".to_string(),
            "        .get_config_value_by_key_cached(\"sys.x\", tid)".to_string(),
            "        .await".to_string(),
            "        .ok()".to_string(),
            "        .flatten();".to_string(),
        ];
        assert_eq!(
            fold_sites(&flattened),
            vec![2],
            "折叠形状没被抓到 ⇒ 本锁的判据不承重"
        );
        let match_shape = [
            "    let on = match self".to_string(),
            "        .get_config_value_by_key_cached(\"sys.y\", None)".to_string(),
            "        .await".to_string(),
            "    {".to_string(),
            "        Ok(Some(v)) => v == \"true\",".to_string(),
            "        _ => false,".to_string(),
        ];
        assert_eq!(
            fold_sites(&match_shape),
            vec![2],
            "match 的 `_ =>` 折叠支没被抓到 ⇒ pwd_gate/黑名单那一族的形状仍在面上之外"
        );

        // 正控 B：三种合法形状必须**不**报（把正确修法也禁掉的判据，结局是被放宽）。
        let through_channel = [
            "    let gate = config_policy::read(".to_string(),
            "        &GATE_SLOT,".to_string(),
            "        KEY,".to_string(),
            "        &state.config_service,".to_string(),
            "        Some(tid),".to_string(),
            "        PwdChangeGate::Off,".to_string(),
            "        |raw| raw.unwrap_or(\"off\").to_string(),".to_string(),
            "    )".to_string(),
            "    .await;".to_string(),
        ];
        assert!(
            fold_sites(&through_channel).is_empty(),
            "走通道的写法（解析闭包里合法使用 unwrap_or）被判红 ⇒ 判据过严，修法只剩全仓改写"
        );
        let propagating = [
            "    async fn raw(&self, key: &str) -> Result<Option<String>, ServiceError> {"
                .to_string(),
            "        self.config_service".to_string(),
            "            .get_config_value_by_key_cached(key, None)".to_string(),
            "            .await".to_string(),
            "    }".to_string(),
        ];
        assert!(
            fold_sites(&propagating).is_empty(),
            "`?` 上抛的透传读点被判红 ⇒ 本锁会把\"上抛\"这个正确修法一并禁掉"
        );
        let definition = [
            "    pub async fn get_config_value_by_key_cached(".to_string(),
            "        &self,".to_string(),
            "        config_key: &str,".to_string(),
            "        tenant_id: Option<i64>,".to_string(),
            "    ) -> Result<Option<String>, ServiceError> {".to_string(),
            "        let tid = tenant_id.unwrap_or(0);".to_string(),
        ];
        assert!(
            fold_sites(&definition).is_empty(),
            "函数定义本身（入参归一的 unwrap_or）进了面 ⇒ 采集口径坏了"
        );

        println!(
            "策略读通道锁：登记键 {} 条 / 包装 {} 个 / 通道调用点 {} 处 / 未解释 {} 处 / 折叠站点 {} 处",
            SITES.len(),
            CHANNEL_WRAPPERS.len(),
            channel_sites,
            unexplained.len(),
            bare.len()
        );
    }

    /// 取"签名行起、花括号配平止"的**行区间**（输入已按 `Comments::Blank` 归一）。
    ///
    /// 为什么不取固定行数：包装函数的长度会随参数与夹取规则变，固定窗口要么漏掉后半段
    /// （"通道调用写在最后一行"就判不到），要么把下一个函数的合法标记算进来（每轮噪声）。
    /// 取不到签名 ⇒ 抛（本锁的输入坏了不得读成"包装不违规"）。
    ///
    /// 返回 `(签名行, 函数体末行)`（0-based，含端点）：腿 ② 只要文本、腿 ⑤ 要区间，
    /// "什么叫做落在这个函数里"这一维必须同源（㉘：同一件事写两份必然漂）。
    fn fn_body_span(rows: &[String], sig: &str) -> (usize, usize) {
        let start = rows
            .iter()
            .position(|l| l.contains(sig))
            .unwrap_or_else(|| panic!("找不到 `{sig}` ⇒ 包装被搬家或改名，本锁的输入已坏"));
        let mut depth = 0i32;
        let mut seen_open = false;
        for (offset, row) in rows[start..].iter().enumerate() {
            for c in row.chars() {
                match c {
                    '{' => {
                        depth += 1;
                        seen_open = true;
                    }
                    '}' => depth -= 1,
                    _ => {}
                }
            }
            if seen_open && depth <= 0 {
                return (start, start + offset);
            }
        }
        panic!("`{sig}` 的花括号未配平 ⇒ 输入形状坏了，不得据此判包装走了通道");
    }

    /// [`fn_body_span`] 的文本视图（腿 ② 判"函数体内确有通道调用"）。
    fn fn_body(rows: &[String], sig: &str) -> String {
        let (start, end) = fn_body_span(rows, sig);
        rows[start..=end].join("\n")
    }

    /// 包装函数体的合规判定（**纯判定**，真实树与合成夹具共用同一份实现）。
    ///
    /// 两条要求方向**相反**，必须同时成立才叫"这个包装真的走通道"：
    /// 体内**有** `config_policy::read(`（否则通道被摘掉，站点旁认到的只剩包装名），
    /// 体内**没有**裸读 `get_config_value_by_key_cached`（否则绕过三态通道，
    /// "读不出来"那一支没有归属）。返回违规项的名字，空表 = 合规。
    ///
    /// 为什么抽出来：真实树上 `alarm_threshold` 只有一个函数体，盘上变异要同时造出
    /// 这两种相反的坏形状、还得逐支归因并还原，代价高于收益（本仓
    /// `probe_count_signature_gap` 同例）。抽成纯函数后，两条腿各有一条**合成双向**，
    /// 而"恒报"与"恒不报"两种坏实现由同一组用例分别排除（⑥）。
    fn wrapper_body_gaps(body: &str) -> Vec<&'static str> {
        let mut gaps = Vec::new();
        if !body.contains("config_policy::read(") {
            gaps.push("体内没有通道调用");
        }
        if body.contains("get_config_value_by_key_cached") {
            gaps.push("体内裸读配置 service");
        }
        gaps
    }

    /// 通道调用点的"没被登记表解释"判定（**纯判定**，真实树与合成夹具共用同一份实现）。
    ///
    /// 方向与 [`fold_sites`] 相反：那一把判"该走通道的没走"，这一把判"走了通道的没登记"。
    /// 少了这一把，`SITES` **只是输入**——删掉一行不产生任何红（腿 ①③ 只会少判一个键），
    /// "新增一处读点而忘了登记"就整条落在锁的视野之外（b157 实测：本批第一版正是这样，
    /// 66(c)/67(c) 那条"接线反查要计数不要存在"在登记表方向上的同一个断面）。
    ///
    /// - `keys`：登记表里的键名标识。"调用点行起 4 行内出现某个键名"即算被解释——4 行与腿 ①
    ///   的 `is_channel_hit` **同口径**（实测本仓键名实参恒在 `config_policy::read(` 之后第 2 行；
    ///   两处窗口不一致，"同一次调用"在两把腿上就不是同一件事）。
    /// - `wrappers`：已登记包装的行区间。包装里的通道调用把键名当**形参**收
    ///   （`alarm_threshold(config_key, ..)`），字面量在它的三个调用点上，所以它结构上不可能被
    ///   `keys` 解释——由"落在这个区间里"解释；该包装为哪些键服务仍由腿 ① 逐键核对，
    ///   两个方向互为补偿，缺一个方向都能被绕过。
    ///
    /// 返回未被解释的站点行号（1-based）。
    fn unexplained_read_sites(
        rows: &[String],
        keys: &[&str],
        wrappers: &[(usize, usize)],
    ) -> Vec<usize> {
        const MARK: &str = "config_policy::read(";
        let mut out = Vec::new();
        for (i, line) in rows.iter().enumerate() {
            if !line.contains(MARK) {
                continue;
            }
            let explained_by_key = keys
                .iter()
                .any(|k| rows[i..(i + 4).min(rows.len())].join("\n").contains(k));
            let explained_by_wrapper = wrappers.iter().any(|(s, e)| i >= *s && i <= *e);
            if !explained_by_key && !explained_by_wrapper {
                out.push(i + 1);
            }
        }
        out
    }

    /// 读点折叠形态的**纯判定**（真实树与合成夹具共用同一份实现，两份实现必漂）。
    ///
    /// 输入是已按 `Comments::Blank` 归一的行集；返回把"读不出来"折成值的站点行号（1-based）。
    /// 三条口径各自承重，缺一即假绿或每轮噪声：
    /// ① **定义本身不进面**：`pub async fn get_config_value_by_key_cached(` 是被调用的那一处，
    ///    它下面的 `tenant_id.unwrap_or(0)` 是**入参**归一，不是读结局折叠；
    /// ② **只看读之后的窗口**：折叠一定写在读之后（`.ok()` + `.flatten()` / `_ =>` 支 /
    ///    `unwrap_or(默认)`）；通道写法把 `Result` 整个交给 `config_policy::read(`，
    ///    其解析闭包里合法地含 `unwrap_or`，所以窗口出现 `config_policy::read(` 或 `.resolve(`
    ///    即认已走通道；
    /// ③ **窗口有界**（读点行起 6 行）：不设界会把隔壁函数的合法 `unwrap_or` 算进来（每轮噪声），
    ///    设得太小会漏掉换行写法（本仓 `.await` 与 `.ok()` 各占一行是 rustfmt 的结果）。
    fn fold_sites(lines: &[String]) -> Vec<usize> {
        const NAME: &str = "get_config_value_by_key_cached";
        let mut hits = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            if !line.contains(NAME) {
                continue;
            }
            let t = line.trim_start();
            let is_definition = (t.starts_with("fn ")
                || t.starts_with("pub fn ")
                || t.starts_with("async fn ")
                || t.starts_with("pub async fn "))
                && t.contains(NAME);
            if is_definition {
                continue;
            }
            let window = lines[i..(i + 6).min(lines.len())].join("\n");
            if window.contains("config_policy::read(") || window.contains(".resolve(") {
                continue;
            }
            let folded = (window.contains(".ok()") && window.contains(".flatten()"))
                || window.contains("unwrap_or")
                || window.lines().any(|l| l.trim_start().starts_with("_ =>"));
            if folded {
                hits.push(i + 1);
            }
        }
        hits
    }
}
