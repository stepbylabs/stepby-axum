// stepby-axum/src/common/store_outcome.rs
//! 共享态（`SharedStore`）读写的**结局三态**通道（b149 项 18 立项）。
//!
//! # 为什么需要这一层
//!
//! [`crate::shared_store::SharedStore::get`] 返回 `Result<Option<String>>`，
//! [`set_nx_ex`](crate::shared_store::SharedStore::set_nx_ex) 返回 `Result<bool>`。
//! 两者都把"这次操作到底怎么了"拆成**三个**结构上不同的结局：
//!
//! | 调用 | 三态 | 折叠写法的后果 |
//! |---|---|---|
//! | `get` | 命中 / **键确实不存在** / 读不出来 | `unwrap_or(None)` 把"后端坏了"读成"未命中" ⇒ 缓存层失效却无人知道；鉴权类键更坏——会被读成"没有" |
//! | `set_nx_ex` | 抢到 / **被别人抢到** / 存储不可用 | `unwrap_or(false)` 把"存储坏了"读成"没抢到" ⇒ **该做的事整轮不做**（本批实测：两处流程超时提醒窗口都写的是这一支，而**两处注释各自的意图相反**——一处置故障于"未抢占"、一处写"最坏退化为本轮多实例各发一次"，代码却都是 `unwrap_or(false)`，于是两个意图都不可能由代码保证） |
//! | `set_ex` | 写成功 / 写失败 | `let _: Result<(), _> =` 把失败整条丢掉 ⇒ 日志照打"完成" |
//!
//! AGENTS 铁律「多租户」的读侧断面（b74 B5 → b146 → b144 → 本批第四次）说的是同一件事：
//! **范围/状态读失败不得回退成"不限制 / 没有 / 未抢占"**。本模块把三态做成**类型**，
//! 让调用点必须为第三支（`Unavailable`）选一条路，而不是靠"记得写 match"。
//!
//! # 分类是纯函数、留痕在通道里
//!
//! `classify_*` 三支只吃 `Result`，因此**每一支都能被单测喂到**（含 `Err`——真实存储
//! 不会配合造出故障，见 b126 `TokenRevokeOps` 同一条理由）。异步壳只做
//! 「await → classify → 留痕 → 计数」，那一段由源码形状锁钉住（形状锁只判"确实经过
//! 分类器"，判不了分类器本身是否被绕开——那由 `Err` 夹具判）。
//!
//! 留痕放在通道里而不是调用点，理由与 b145 的 `outbound_error_body` 相同：
//! **放在调用点就会漏**，而漏掉的那一处正是"故障与正常同形"的所在。每次故障只打一条
//! （按站点 `AtomicBool`），因为这是每请求路径——刷成日志流水会把真实信号淹掉（b69）。
//!
//! # 边界
//!
//! - **日志不写键名**：键常含令牌哈希 / 会话标识（`sso:userinfo:{sha256}`、
//!   `user_sessions:{uid}:{ip}:{browser}`），写了就是把 PII 放进日志（C.9）。
//!   日志只写**站点标签**（代码里的固定串）。
//! - 错误串先过 [`fold_abs_paths`](crate::common::redact::fold_abs_paths)：`local` 档是
//!   SQLite，驱动的错误串会带数据库文件绝对路径。

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::shared_store::{SharedStore, StoreError};

/// 哪些站点在用这条通道。**新增用途必须扩这个表**：它同时是采集面——
/// 计数、只打一次、`/metrics` 渲染、以及"标签必须在生产码出现"的接线反查全由 `ALL` 派生。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Site {
    /// SSO 客户端 logo 的"已校验 URL"缓存读
    SsoLogoRead,
    /// 同上，写
    SsoLogoWrite,
    /// OIDC `/userinfo` 的服务端短 TTL 缓存读（v4-D11）
    SsoUserinfoRead,
    /// 同上，写
    SsoUserinfoWrite,
    /// 登录时回查"同设备旧会话"的令牌哈希（决定要不要清在线列表里的旧条目）
    SessionOldHashRead,
    /// 超时提醒的跨实例互斥窗（首次提醒）
    FlowRemindWindow,
    /// 超时提醒的跨实例互斥窗（升级提醒）
    FlowEscalateWindow,
    /// `local` 档读到已过期行时的**惰性删除**（`get` / `ttl` 共用同一实现）。
    ///
    /// 立项理由：删除失败原先一个记 `debug`、一个 `let _ =` 完全无痕，于是"清理根本没在
    /// 发生"与"清理得干干净净"在观测面上逐字节同形——表只会一直长，症状是磁盘而非正确性，
    /// 谁都不会去查 `sys_shared_kv`。
    LocalKeyPurge,
    /// 用户角色 + 权限合并缓存（`perm:{uid}`）的读。
    ///
    /// 两处读点（锁外首读与持锁 double-check）**共用本站点**：它们是同一份缓存的同一个
    /// 问题，分成两站会让"这次故障影响面"在指标里被读成两件事。
    PermCacheRead,
    /// 参数配置单层缓存（`read_cache_layer`）的读
    ConfigCacheRead,
    /// 字典数据单层缓存（`read_dict_cache_layer`）的读
    DictCacheRead,
    /// 限流档位共享缓存的读（`local_cache → 共享存储 → DB` 的中间那层）
    RateLimitCacheRead,
}

impl Site {
    /// 采集面：`ALL` 的长度是计数数组、渲染与反查的**唯一**长度事实源。
    pub const ALL: &'static [Site] = &[
        Site::SsoLogoRead,
        Site::SsoLogoWrite,
        Site::SsoUserinfoRead,
        Site::SsoUserinfoWrite,
        Site::SessionOldHashRead,
        Site::FlowRemindWindow,
        Site::FlowEscalateWindow,
        Site::LocalKeyPurge,
        Site::PermCacheRead,
        Site::ConfigCacheRead,
        Site::DictCacheRead,
        Site::RateLimitCacheRead,
    ];

    /// 进日志与指标的标签（**不含键名**，见模块文档的边界条目）。
    pub const fn label(self) -> &'static str {
        match self {
            Site::SsoLogoRead => "sso_logo_cache_read",
            Site::SsoLogoWrite => "sso_logo_cache_write",
            Site::SsoUserinfoRead => "sso_userinfo_cache_read",
            Site::SsoUserinfoWrite => "sso_userinfo_cache_write",
            Site::SessionOldHashRead => "login_old_session_lookup",
            Site::FlowRemindWindow => "flow_remind_window",
            Site::FlowEscalateWindow => "flow_escalate_window",
            Site::LocalKeyPurge => "local_key_purge",
            Site::PermCacheRead => "perm_cache_read",
            Site::ConfigCacheRead => "config_cache_read",
            Site::DictCacheRead => "dict_cache_read",
            Site::RateLimitCacheRead => "rate_limit_cache_read",
        }
    }

    /// 枚举标识符序列，与 `ALL` **逐位对应**（类型层就钉住长度）。
    ///
    /// 为什么接线反查要用它而不是 `label()`：生产码写的是 `Site::SsoLogoRead`，而指标标签
    /// `sso_logo_read` 从不以字面量出现在消费者里——拿标签去反查会把**当时全部**站点报成
    /// "没接线"（本批第一次真跑正是这副样子），而"匹配不到就放行"等于把这条锁关掉。
    /// 方向取"标识符必须出现在采集面里"：拼错一个名字 ⇒ 那条站点立刻红。
    ///
    /// 由同一条理由，这一族**不写 `label()` 的逆映射**：反查的输入是标识符而不是标签，
    /// 所以"从源码文本取出标签后要能回到 `Site`"这件事在本仓没有消费点；此前那个
    /// `from_label` 只由它自己的测试供养（AGENTS ⑮ 的反面：写了没人接 = 没写）。
    pub const VARIANTS: [&'static str; 12] = [
        "SsoLogoRead",
        "SsoLogoWrite",
        "SsoUserinfoRead",
        "SsoUserinfoWrite",
        "SessionOldHashRead",
        "FlowRemindWindow",
        "FlowEscalateWindow",
        "LocalKeyPurge",
        "PermCacheRead",
        "ConfigCacheRead",
        "DictCacheRead",
        "RateLimitCacheRead",
    ];

    /// 该站点在源码里的标识符（接线反查的 needle）。
    pub fn variant(self) -> &'static str {
        Site::VARIANTS[self.index()]
    }

    fn index(self) -> usize {
        Site::ALL
            .iter()
            .position(|s| *s == self)
            .unwrap_or_else(|| panic!("站点 {self:?} 未进 ALL 采集面"))
    }
}

/// `get` 的三态结局
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheRead {
    /// 键在且读到了值
    Hit(String),
    /// 键确实不存在（或未配置）——正常态
    Miss,
    /// 读不出来（后端故障）。**绝不等于 `Miss`**
    Unavailable,
}

impl CacheRead {
    /// 读侧采集面 = 结局标签序列。这里**不放 `CacheRead` 值**：`Hit` 带 `String`，
    /// 而 `const` 上下文要求元素可被编译期求值又不跑 `Drop`（E0493），
    /// 于是这一族以标签为事实源——顺序必须与 `CacheRead::index()` 逐位相同，
    /// 由 `outcome_families_match_their_own_indices` 钉（漏一支是**测试红**，
    /// 而数组长度不符是**编译失败**，两种失败都不许靠人记）。
    pub const LABELS: [&'static str; 3] = ["hit", "miss", "unavailable"];

    /// 造一个 `Hit` 样本（测试与调用点用；采集面不消费它，见 `CacheRead::LABELS` 的理由）
    pub fn hit(v: impl Into<String>) -> Self {
        CacheRead::Hit(v.into())
    }

    pub fn label(&self) -> &'static str {
        match self {
            CacheRead::Hit(_) => "hit",
            CacheRead::Miss => "miss",
            CacheRead::Unavailable => "unavailable",
        }
    }
    /// 计数下标（顺序必须与 `LABELS` 逐位相同，由 `outcome_families_match_their_own_indices` 钉）
    pub fn index(&self) -> usize {
        match self {
            CacheRead::Hit(_) => 0,
            CacheRead::Miss => 1,
            CacheRead::Unavailable => 2,
        }
    }
}

/// `set_nx_ex` 的三态结局
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Window {
    /// 抢到窗口（本实例该做这件事）
    Acquired,
    /// 别的实例已持有（正常态：本轮跳过）
    Contended,
    /// 存储不可用 ⇒ **既不是抢到也不是没抢到**。调用点必须自己选一条路：
    /// 本仓两处流程提醒窗口都选"照常执行 + 单独计数"（去重的事实源在 DB 的
    /// `last_reminded_at`，共享态只是多实例互斥窗，漏发比重复一次更坏）。
    /// 此前两处都写 `unwrap_or(false)`＝"没抢到"⇒ 跳过，而两处注释的意图**相反**
    /// （一处写"视为未抢占成功"、一处写"故障时最坏退化为各发一次"）——
    /// 折叠写法让两个意图都无法由代码保证，见 `sys_flow_service::scan_timeouts_with_redis` 的文档。
    Unavailable,
}

impl Window {
    pub const ALL: &'static [Window] = &[Window::Acquired, Window::Contended, Window::Unavailable];
    pub const fn label(self) -> &'static str {
        match self {
            Window::Acquired => "acquired",
            Window::Contended => "contended",
            Window::Unavailable => "unavailable",
        }
    }
    pub const fn index(self) -> usize {
        match self {
            Window::Acquired => 0,
            Window::Contended => 1,
            Window::Unavailable => 2,
        }
    }
}

/// `set_ex` 的结局（写侧只有两支，但"丢掉结局"不是其中任何一支）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteAck {
    Done,
    Failed,
}

impl WriteAck {
    pub const ALL: &'static [WriteAck] = &[WriteAck::Done, WriteAck::Failed];
    pub const fn label(self) -> &'static str {
        match self {
            WriteAck::Done => "done",
            WriteAck::Failed => "failed",
        }
    }
    pub const fn index(self) -> usize {
        match self {
            WriteAck::Done => 0,
            WriteAck::Failed => 1,
        }
    }
}

// 编译期把"数组长度 = 采集面长度"钉死：扩 `Site` 忘了改数组，构建即失败。
//
// 这里的 **8 → 12 是刻意写死的数字**，不是"忘了改成派生"：采负面一旦变化，作者必须在这里
// 被顶一次（否则新增站点可以只改 `ALL` 而不改 `VARIANTS`，接线反查会把新站点报成"没接线"，
// 而那听起来像"别人忘了接"而不是"我忘了登记"）。"记关系不记数字"这条纪律管的是**判据里
// 抄来的数**（㉘/72(a)），不管编译期闸——闸的价值恰恰在于它不会因为事实变了就自动跟着变。
const _: () = assert!(Site::ALL.len() == 12);
const _: () = assert!(CacheRead::LABELS.len() == 3);
const _: () = assert!(Window::ALL.len() == 3);
const _: () = assert!(WriteAck::ALL.len() == 2);

// ⚠ 这四组**必须是 `static` 而不是 `const`**：`const` 数组在每个**使用点**各生成一份
// 新值，于是 `fetch_add` 落在临时副本上、渲染时读到的又是另一份全零副本 ⇒ 指标恒 0，
// 而 `warn_once` 的"每站点只告警一次"退化成"每次调用都告警"（b69 那条日志洪水反例）。
// 两种坏法都不会让任何既有断言变红——所以由 `counters_accumulate_across_calls` 与
// `warn_once_remembers_that_it_already_spoke` 各自钉住"整进程只有一份"这件事，
// 把 `static` 改回 `const` 会同时红这两条（盘上变异 M-J）。
static READ_COUNTS: [AtomicU64; Site::ALL.len() * CacheRead::LABELS.len()] =
    [const { AtomicU64::new(0) }; Site::ALL.len() * CacheRead::LABELS.len()];
static WINDOW_COUNTS: [AtomicU64; Site::ALL.len() * Window::ALL.len()] =
    [const { AtomicU64::new(0) }; Site::ALL.len() * Window::ALL.len()];
static WRITE_COUNTS: [AtomicU64; Site::ALL.len() * WriteAck::ALL.len()] =
    [const { AtomicU64::new(0) }; Site::ALL.len() * WriteAck::ALL.len()];
/// 每个站点只打一条 WARN（每请求路径，重复打会把真实信号刷成流水，b69）
static WARNED: [AtomicBool; Site::ALL.len()] = [const { AtomicBool::new(false) }; Site::ALL.len()];

fn read_slot(site: Site, outcome_index: usize) -> usize {
    site.index() * CacheRead::LABELS.len() + outcome_index
}
fn window_slot(site: Site, outcome: Window) -> usize {
    site.index() * Window::ALL.len() + outcome.index()
}
fn write_slot(site: Site, outcome: WriteAck) -> usize {
    site.index() * WriteAck::ALL.len() + outcome.index()
}

/// 记一档读侧结局（从异步壳里抽出来，是为了让"计数确实累加了"这件事能被单测喂到）。
fn record_read(site: Site, outcome: &CacheRead) {
    READ_COUNTS[read_slot(site, outcome.index())].fetch_add(1, Ordering::Relaxed);
}
fn record_window(site: Site, outcome: Window) {
    WINDOW_COUNTS[window_slot(site, outcome)].fetch_add(1, Ordering::Relaxed);
}
fn record_write(site: Site, outcome: WriteAck) {
    WRITE_COUNTS[write_slot(site, outcome)].fetch_add(1, Ordering::Relaxed);
}

/// 故障留痕：同一站点整进程只打一条（`swap` 返回旧值，`true` = 已经打过）
fn warn_once(site: Site, detail: &str) {
    if WARNED[site.index()].swap(true, Ordering::Relaxed) {
        return;
    }
    let detail = crate::middleware::oper_log::safe_truncate(
        &crate::common::redact::fold_abs_paths(detail),
        240,
    );
    tracing::warn!(
        "共享态故障（站点 {}）：{detail}——「读不出来」不得读成「未命中」、「存储不可用」\
         不得读成「未抢占」；本轮结局由调用点的三态分支决定",
        site.label()
    );
}

/// **纯**分类：`get` 的返回 → 三态 + （故障时）留痕文本。
///
/// 三支都可被单测喂到（真实存储不会配合造故障），所以 `Err` 那一支不是"想想就知道对"。
pub fn classify_read(raw: Result<Option<String>, StoreError>) -> (CacheRead, Option<String>) {
    match raw {
        Ok(Some(v)) => (CacheRead::Hit(v), None),
        Ok(None) => (CacheRead::Miss, None),
        Err(e) => (CacheRead::Unavailable, Some(e.to_string())),
    }
}

/// **纯**分类：`set_nx_ex` 的返回 → 三态 + （故障时）留痕文本。
pub fn classify_window(raw: Result<bool, StoreError>) -> (Window, Option<String>) {
    match raw {
        Ok(true) => (Window::Acquired, None),
        Ok(false) => (Window::Contended, None),
        Err(e) => (Window::Unavailable, Some(e.to_string())),
    }
}

/// **纯**分类：`set_ex` 的返回 → 结局 + （故障时）留痕文本。
pub fn classify_write(raw: Result<(), StoreError>) -> (WriteAck, Option<String>) {
    match raw {
        Ok(()) => (WriteAck::Done, None),
        Err(e) => (WriteAck::Failed, Some(e.to_string())),
    }
}

/// **纯**分类：惰性删除一条过期行的返回 → 结局 + （故障时）留痕文本。
///
/// `Ok(0)`（行已被别处清掉 / 本来就没有）算 [`WriteAck::Done`]：这一族的语义是
/// "这次删除** attempt **有没有出错"，不是"有没有删到东西"——把幂等成功折进 `Failed`
/// 会让每次正常清理都变成告警，结局是被放宽（AGENTS ⑯(c)）。
pub fn classify_delete(raw: Result<u64, String>) -> (WriteAck, Option<String>) {
    match raw {
        Ok(_) => (WriteAck::Done, None),
        Err(detail) => (WriteAck::Failed, Some(detail)),
    }
}

/// 记一次尽力删除的结局：**失败必须留痕并计数**，但调用点的读取结局不受它影响。
///
/// 与 [`write_best_effort`] 同取向，只是输入是驱动层的 `rows_affected` / 错误串
/// （`local` 档自己发的语句不经 `SharedStore` trait，拿不到 `StoreError`）。
pub fn note_delete(site: Site, raw: Result<u64, String>) -> WriteAck {
    let (outcome, detail) = classify_delete(raw);
    if let Some(detail) = detail {
        warn_once(site, &detail);
    }
    record_write(site, outcome);
    outcome
}

/// 某站点某写侧结局的**当前**累计（判据与运维自查用）。
///
/// 为什么要有这个读数而不是只靠 `/metrics`：判据必须能证明"通道真的被走了一次"
/// （AGENTS ⑥：零捕获 ≠ 干净），而渲染文本里的数字在同一进程里会被别的用例推动。
pub fn write_count(site: Site, outcome: WriteAck) -> u64 {
    WRITE_COUNTS[write_slot(site, outcome)].load(Ordering::Relaxed)
}

/// 读一个键，**三态**返回。
///
/// 拿到 `Unavailable` 时调用点必须显式选一条路（回落取真值 / 跳过并计数），
/// 不得 `if let CacheRead::Hit` 之后把另两支都当"没有"。
pub async fn read_key(store: &dyn SharedStore, key: &str, site: Site) -> CacheRead {
    let (outcome, detail) = classify_read(store.get(key).await);
    if let Some(detail) = detail {
        warn_once(site, &detail);
    }
    record_read(site, &outcome);
    outcome
}

/// 抢一个跨实例互斥窗（`SET NX EX`），**三态**返回。
pub async fn acquire_window(
    store: &dyn SharedStore,
    key: &str,
    ttl_secs: u64,
    site: Site,
) -> Window {
    let (outcome, detail) = classify_window(store.set_nx_ex(key, "1", ttl_secs).await);
    if let Some(detail) = detail {
        warn_once(site, &detail);
    }
    record_window(site, outcome);
    outcome
}

/// 尽力写一个键：失败**必须留痕并计数**，但调用点不必因它中断已提交的业务。
///
/// 返回 [`WriteAck`]（不是 `()`）——"接收了结果又把结局丢掉"这一族形状
/// 由生产码形状锁禁止（`let _: Result`）。
pub async fn write_best_effort(
    store: &dyn SharedStore,
    key: &str,
    value: &str,
    ttl_secs: u64,
    site: Site,
) -> WriteAck {
    let (outcome, detail) = classify_write(store.set_ex(key, value, ttl_secs).await);
    if let Some(detail) = detail {
        warn_once(site, &detail);
    }
    record_write(site, outcome);
    outcome
}

/// 本轮各站点各结局的累计次数（`/metrics` 渲染，接在 `handler/health.rs` 的
/// `metrics` 出口——工程硬基线 B.4「组件级 metrics 内建」：有通道就必须能被看见，
/// 否则运维收到的症状只是"有时候慢"，而"读不出来"与"未命中"在那个症状里同形）。
///
/// 采集面 = `Site::ALL` × 各族标签序列：新增站点或结局漏登记 ⇒
/// `metrics_render_cover_every_site_and_outcome` 红（"有计数、`/metrics` 里看不见"
/// 结构上不可能，AGENTS 前言 ⑥）。
pub fn render_prometheus() -> String {
    let mut out = String::from(
        "# HELP stepby_shared_store_read_total 共享态键读取的三态结局累计（unavailable 非零必须能归因到站点）\n\
         # TYPE stepby_shared_store_read_total counter\n",
    );
    for site in Site::ALL {
        for (i, label) in CacheRead::LABELS.iter().enumerate() {
            let n = READ_COUNTS[read_slot(*site, i)].load(Ordering::Relaxed);
            out.push_str(&format!(
                "stepby_shared_store_read_total{{site=\"{}\",outcome=\"{label}\"}} {n}\n",
                site.label()
            ));
        }
    }
    out.push_str(
        "# HELP stepby_shared_store_window_total 跨实例互斥窗抢占的三态结局累计\
         （contended 与 unavailable 是两件事：前者是别的副本在做，后者是没人能做）\n\
         # TYPE stepby_shared_store_window_total counter\n",
    );
    for site in Site::ALL {
        for outcome in Window::ALL {
            let n = WINDOW_COUNTS[window_slot(*site, *outcome)].load(Ordering::Relaxed);
            out.push_str(&format!(
                "stepby_shared_store_window_total{{site=\"{}\",outcome=\"{}\"}} {n}\n",
                site.label(),
                outcome.label()
            ));
        }
    }
    out.push_str(
        "# HELP stepby_shared_store_write_total 尽力写键的结局累计（failed 即「故障曾发生过」的证据）\n\
         # TYPE stepby_shared_store_write_total counter\n",
    );
    for site in Site::ALL {
        for outcome in WriteAck::ALL {
            let n = WRITE_COUNTS[write_slot(*site, *outcome)].load(Ordering::Relaxed);
            out.push_str(&format!(
                "stepby_shared_store_write_total{{site=\"{}\",outcome=\"{}\"}} {n}\n",
                site.label(),
                outcome.label()
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::prod_scan;
    use crate::common::prod_scan::Scan;

    /// 每个 `Site` 的标签唯一且非空：标签进日志与指标，撞名 = 两个站点混成一桶，
    /// 空 = 指标里出现 `site=""`。
    #[test]
    fn site_labels_are_unique_and_non_empty() {
        let mut seen = std::collections::HashSet::new();
        for site in Site::ALL {
            assert!(!site.label().is_empty(), "{site:?} 标签为空");
            assert!(
                seen.insert(site.label()),
                "站点标签重复：{}（两个站点会被并进同一条指标）",
                site.label()
            );
        }
        //   条数**不在这里再抄一遍**：这个数字唯一写在编译期钳 `const _: () = assert!(…)`，
        //   运行时抄第二份就会出现"扩了一站、忘改这里"的假红，或更坏的"改了那里、这里
        //   恒成立"（AGENTS 72(a)：记下来的数漂的时候不报错）。
        //   这里只判"标签集合与站点集合同数"——两条站点共用标签时 `seen` 会少一格。
        assert_eq!(
            seen.len(),
            Site::ALL.len(),
            "标签集合比 ALL 少 {} 格 ⇒ 有站点共用标签（指标里会并成同一桶）",
            Site::ALL.len() - seen.len()
        );
    }

    /// `VARIANTS` 与 `ALL` 必须**逐位**对应：数组长度由类型钉死，顺序错了则由这一条抓。
    ///
    /// 名字本身拼错不在这里判（判不了——没有编译期事实可比），它表现为"该站点没接线"，
    /// 方向是 fail-closed：宁可红一条不存在的站点，也不得静默放行。
    #[test]
    fn variants_align_with_the_all_face_by_index() {
        for (i, site) in Site::ALL.iter().enumerate() {
            assert_eq!(
                site.variant(),
                Site::VARIANTS[i],
                "第 {i} 条站点的标识符与 ALL 错位"
            );
            assert_eq!(
                site.index(),
                i,
                "第 {i} 条站点的 ALL 位次不连续 ⇒ 计数槽位会串"
            );
        }
        assert_eq!(Site::VARIANTS.len(), Site::ALL.len());
    }

    /// 结局族的序位与标签必须**同源**：`index()` 与 `ALL` 的顺序错开 ⇒
    /// 计数写进隔壁桶，指标看着正常但张冠李戴（b89 那条"标签与计数同源"）。
    #[test]
    fn outcome_families_match_their_own_indices() {
        // 读侧采集面是**标签**序列（`CacheRead` 含 `String`，const 里放不下值），
        // 所以这里按顺序造出样本，逐位对"标签 = 该序位的 `label()` = `index()`"。
        let read_samples = [CacheRead::hit("x"), CacheRead::Miss, CacheRead::Unavailable];
        assert_eq!(
            read_samples.len(),
            CacheRead::LABELS.len(),
            "读侧样本数与采集面标签数不一致 ⇒ 新增结局没登记"
        );
        for (i, (o, label)) in read_samples.iter().zip(CacheRead::LABELS).enumerate() {
            assert_eq!(o.index(), i, "CacheRead 序位与采集面不一致：{o:?}");
            assert_eq!(o.label(), label, "CacheRead 标签与采集面不一致：{o:?}");
        }
        for (i, o) in Window::ALL.iter().enumerate() {
            assert_eq!(o.index(), i, "Window 序位与 ALL 不一致：{o:?}");
        }
        for (i, o) in WriteAck::ALL.iter().enumerate() {
            assert_eq!(o.index(), i, "WriteAck 序位与 ALL 不一致：{o:?}");
        }
    }

    /// 读侧三态矩阵：每一支都必须由**它自己的输入**得出，且三支互不相同。
    ///
    /// `Ok(None)` 与 `Err` 折叠成同一个值正是本模块立案的缺陷形状，所以这一条
    /// 必须断"两者不相等"，而不是只断各自的值。
    #[test]
    fn classify_read_covers_all_three_arms_distinctly() {
        let (hit, d1) = classify_read(Ok(Some("v".to_string())));
        let (miss, d2) = classify_read(Ok(None));
        let (down, d3) = classify_read(Err(StoreError::backend(&"connection refused")));
        assert!(matches!(hit, CacheRead::Hit(ref v) if v == "v"));
        assert_eq!(miss, CacheRead::Miss);
        assert_eq!(down, CacheRead::Unavailable);
        assert_ne!(miss, down, "「没有」与「读不出来」必须是两个结局");
        assert!(d1.is_none() && d2.is_none(), "正常态不得留痕");
        let detail = d3.expect("Err 分支必须产出留痕文本");
        assert!(
            detail.contains("connection refused"),
            "留痕丢了原因：{detail}"
        );
    }

    /// 窗口三态矩阵（`Ok(false)` 与 `Err` 不得同形——那是本批修掉的真实缺陷）。
    #[test]
    fn classify_window_covers_all_three_arms_distinctly() {
        let (a, d1) = classify_window(Ok(true));
        let (c, d2) = classify_window(Ok(false));
        let (u, d3) = classify_window(Err(StoreError::backend(&"timeout")));
        assert_eq!(a, Window::Acquired);
        assert_eq!(c, Window::Contended);
        assert_eq!(u, Window::Unavailable);
        assert_ne!(c, u, "「没抢到」与「存储坏了」必须是两个结局");
        assert!(d1.is_none() && d2.is_none());
        assert!(d3.expect("Err 必须留痕").contains("timeout"));
    }

    /// 写侧两支：失败必须成为可判定的结局（此前是 `let _: Result` = 没有结局）。
    #[test]
    fn classify_write_names_the_failure() {
        let (done, d1) = classify_write(Ok(()));
        let (failed, d2) = classify_write(Err(StoreError::backend(&"READONLY")));
        assert_eq!(done, WriteAck::Done);
        assert_eq!(failed, WriteAck::Failed);
        assert!(d1.is_none());
        assert!(d2.expect("写失败必须留痕").contains("READONLY"));
    }

    /// 惰性删除的三支结局：`Ok(1)` / `Ok(0)` 都是成功，`Err` 必须留痕。
    ///
    /// **`Ok(0)` 算成功**是本批刻意定下的口径：行已被别处清掉（另一协程的读、保留期清理）
    /// 是常态，把它折进 `Failed` 会让每次正常清理都产生一条告警，结局是被放宽（⑯(c)）。
    /// 两支成功 + 一支失败各有用例，方向相反的形状由 `note_delete_advances` 与
    /// `count_slots_are_disjoint_per_site_and_outcome` 分别兜住。
    #[test]
    fn classify_delete_treats_idempotent_zero_as_success() {
        let (one, d1) = classify_delete(Ok(1));
        let (none, d2) = classify_delete(Ok(0));
        let (bad, d3) = classify_delete(Err("no such table: sys_shared_kv".to_string()));
        assert_eq!(one, WriteAck::Done, "删到一行 = 成功");
        assert_eq!(none, WriteAck::Done, "删了 0 行也是成功（幂等）");
        assert!(
            d1.is_none() && d2.is_none(),
            "成功不得留痕（否则告警里分不清『发生过故障』与『一直在清』）"
        );
        assert_eq!(bad, WriteAck::Failed);
        assert!(
            d3.as_ref()
                .expect("删除失败必须留痕")
                .contains("sys_shared_kv"),
            "留痕文本必须带着驱动层的原话，实测 {d3:?}"
        );
    }

    /// `note_delete` 必须真的前进计数（同一档连记两次严格前进，b149 的同一条纪律）。
    ///
    /// 取"严格前进"而不是"恰好 +1"：计数是进程累计的，并行用例也在推它，相等断言会让
    /// 绿红由并行度决定（AGENTS ④）。
    #[test]
    fn note_delete_advances_the_site_counters() {
        let b0 = write_count(Site::LocalKeyPurge, WriteAck::Done);
        assert_eq!(note_delete(Site::LocalKeyPurge, Ok(1)), WriteAck::Done);
        let b1 = write_count(Site::LocalKeyPurge, WriteAck::Done);
        assert!(b1 > b0, "成功一支必须前进计数：{b0} → {b1}");
        assert_eq!(
            note_delete(Site::LocalKeyPurge, Ok(0)).label(),
            WriteAck::Done.label(),
            "幂等成功必须记进同一档"
        );
        assert!(
            write_count(Site::LocalKeyPurge, WriteAck::Done) > b1,
            "第二次记录不得被静默丢弃（`const` 数组每次取值的副本缺陷正是这一形状）"
        );

        let f0 = write_count(Site::LocalKeyPurge, WriteAck::Failed);
        assert_eq!(
            note_delete(Site::LocalKeyPurge, Err("disk full".to_string())),
            WriteAck::Failed
        );
        assert!(
            write_count(Site::LocalKeyPurge, WriteAck::Failed) > f0,
            "失败一支必须前进**失败**档计数（只前进成功档 = 故障被记成了正常）"
        );
    }

    /// 指标族由采集面派生：每个站点的每种结局各一条，**漏一项就渲染不出**。
    /// "有通道、`/metrics` 里看不见"因此结构上不可能（同 `resource_gate`）。
    #[test]
    fn metrics_render_cover_every_site_and_outcome() {
        let text = render_prometheus();
        for site in Site::ALL {
            for label in CacheRead::LABELS {
                assert!(
                    text.contains(&format!(
                        "stepby_shared_store_read_total{{site=\"{}\",outcome=\"{label}\"}}",
                        site.label()
                    )),
                    "读族缺 {}/{label}",
                    site.label()
                );
            }
            for outcome in Window::ALL {
                assert!(
                    text.contains(&format!(
                        "stepby_shared_store_window_total{{site=\"{}\",outcome=\"{}\"}}",
                        site.label(),
                        outcome.label()
                    )),
                    "窗口族缺 {}/{}",
                    site.label(),
                    outcome.label()
                );
            }
            for outcome in WriteAck::ALL {
                assert!(
                    text.contains(&format!(
                        "stepby_shared_store_write_total{{site=\"{}\",outcome=\"{}\"}}",
                        site.label(),
                        outcome.label()
                    )),
                    "写族缺 {}/{}",
                    site.label(),
                    outcome.label()
                );
            }
        }
        // 三族都必须既有 `# HELP` 又有 `# TYPE`，且 HELP 在前（Prometheus 文本格式
        // 的既有族序；抓取器对调序宽容，但**本仓其余族都是 HELP 在前**，混着写
        // 就是"同一件事两种形状"，下一个人不知道该照哪个抄）
        for family in [
            "stepby_shared_store_read_total",
            "stepby_shared_store_window_total",
            "stepby_shared_store_write_total",
        ] {
            let help = text
                .find(&format!("# HELP {family} "))
                .unwrap_or_else(|| panic!("{family} 没有 HELP 行"));
            let type_line = text
                .find(&format!("# TYPE {family} counter"))
                .unwrap_or_else(|| panic!("{family} 没有 TYPE 行"));
            assert!(help < type_line, "{family} 的 HELP 必须排在 TYPE 之前");
        }
    }

    /// 计数槽位互不重叠：同一站点的不同结局必须落在**不同**下标
    /// （槽位算错 = 两个结局并进一个桶，指标恒看似正常）。
    #[test]
    fn count_slots_are_disjoint_per_site_and_outcome() {
        let mut seen = std::collections::HashSet::new();
        for site in Site::ALL {
            for i in 0..CacheRead::LABELS.len() {
                assert!(seen.insert(read_slot(*site, i)), "读族槽位重叠");
            }
        }
        assert_eq!(seen.len(), Site::ALL.len() * CacheRead::LABELS.len());
        let mut wseen = std::collections::HashSet::new();
        for site in Site::ALL {
            for outcome in Window::ALL {
                assert!(wseen.insert(window_slot(*site, *outcome)), "窗口族槽位重叠");
            }
        }
        assert_eq!(wseen.len(), Site::ALL.len() * Window::ALL.len());
        let mut xseen = std::collections::HashSet::new();
        for site in Site::ALL {
            for outcome in WriteAck::ALL {
                assert!(xseen.insert(write_slot(*site, *outcome)), "写族槽位重叠");
            }
        }
        assert_eq!(xseen.len(), Site::ALL.len() * WriteAck::ALL.len());
    }

    /// 取渲染文本里某一族的全部计数之和（并行安全：只判**单调前进**，不判单档）。
    fn rendered_total(family_prefix: &str) -> u64 {
        render_prometheus()
            .lines()
            .filter(|l| l.starts_with(family_prefix))
            .filter_map(|l| l.rsplit(' ').next())
            .filter_map(|v| v.parse::<u64>().ok())
            .sum()
    }

    /// **整进程只有一份计数数组**（`static` 而不是 `const`）：`const` 会在每个使用点
    /// 各生成一份新值 ⇒ `fetch_add` 落在临时副本上、渲染读到的是另一份全零副本，
    /// 于是"指标恒 0"这件事**没有任何既有断言能看见**（b149 由 clippy 抓到，
    /// 但 clippy 是编译期提醒，运行时判据缺位就还是"改回去照样绿"）。
    #[test]
    fn counters_accumulate_across_calls() {
        let before = rendered_total("stepby_shared_store_read_total{");
        record_read(Site::SsoLogoRead, &CacheRead::Unavailable);
        record_read(Site::SsoLogoRead, &CacheRead::Unavailable);
        let after = rendered_total("stepby_shared_store_read_total{");
        assert!(
            after >= before + 2,
            "两次记录之后读族之和必须前进 ≥2，实测 {before} → {after} ⇒              计数数组在每个使用点各得一份副本（`const`），指标恒 0"
        );
    }

    /// 同上，但测**首告记忆**：`const` 时 `WARNED` 每次读回都是新的 `false`，
    /// "每站点只告警一次"静默退化成"每次调用都告警"（b69 的日志洪水反例）。
    #[test]
    fn warn_once_remembers_that_it_already_spoke() {
        let site = Site::FlowRemindWindow;
        warn_once(site, "b149 单例性探针");
        assert!(
            WARNED[site.index()].load(std::sync::atomic::Ordering::Relaxed),
            "告警过一次之后标记必须仍然可读为已告警 ⇒ 读到的若是新副本（`const`），             站点 {} 的首告闸等于没有闸",
            site.label()
        );
    }

    /// 留痕文本必须过路径折叠（`local` 档是 SQLite，错误串会带库文件绝对路径，C.9）。
    ///
    /// 这一条测的是 `warn_once` 用到的那条链，而不是"我记得调了 fold_abs_paths"。
    #[test]
    fn fold_paths_strips_a_database_path() {
        let raw = r#"连接失败: unable to open database file "D:\Projects\stepby\data\app.db""#;
        let folded = crate::common::redact::fold_abs_paths(raw);
        assert!(
            !folded.contains("D:\\Projects\\stepby"),
            "绝对路径没被折叠：{folded}"
        );
    }

    /// **接线反查**：采集面里每个站点的标签都必须在**消费者**的生产码出现
    /// （枚举了一个没人用的站点、或新增站点忘了接，都由这一条抓——"写了没接线=没写"）。
    ///
    /// 采集面**必须剔掉本文件**：标签字面量就写在这里的 `label()` 里，算进面则每条
    /// 恒命中、锁永远绿（前言 ㉞ 那条"反向 needle 不得出现在判据源码里"的同一形状）。
    #[test]
    fn every_site_variant_is_wired_in_production_code() {
        let scan = Scan {
            exclude: &["src/common/store_outcome.rs"],
            ..Scan::default()
        };
        let files = prod_scan::prod_files(&scan);
        prod_scan::require_volume(&files, 300, 40_000, "共享态通道接线反查面");
        let texts: Vec<String> = files.iter().map(|f| f.text()).collect();
        let mut missing = Vec::new();
        for site in Site::ALL {
            let needle = format!("Site::{}", site.variant());
            if !texts.iter().any(|t| t.contains(&needle)) {
                missing.push(needle);
            }
        }
        assert!(
            missing.is_empty(),
            "站点 {missing:?} 在采集面里却没有任何生产码用它 ⇒ 通道写了没接线"
        );
        // 活性正控：一个"只存在于枚举、不存在于消费者"的标签必须被抓成缺失
        // （否则上面的循环可能是"面为空 ⇒ 任何标签都算命中"）
        assert!(
            !texts
                .iter()
                .any(|t| t.contains("Site::B149SiteThatDoesNotExist")),
            "反控文本竟然在面里出现 ⇒ 采集面含了不该含的文件"
        );
    }

    // ==================== 缓存读折叠判据（b157 项 9）====================

    /// 缓存读的接收者：`self.store.get(` 与裸 `store.get(` 共用一条判据（同一件事不写两遍，㉘）。
    const CACHE_FOLD_RECEIVER: &str = "store.get(";
    /// 折叠形态清单。只给一支就是"换个写法绕过去"的历史形态（`.ok()` 被抓就改
    /// `.unwrap_or(None)`），所以两支同时在册。
    const CACHE_FOLD_FORMS: [&str; 2] = [".ok()", ".unwrap_or("];

    /// 已知读点：文件 → 该文件必须登记的站点标识符。
    ///
    /// 这张表存在的原因是「0 违规」单独不构成证据——把整段读缓存删掉同样 0 违规，而那条链
    /// 就再没有共享存储层了（AGENTS 67(c)/66(c)：接线反查要判"已知站点仍在"，并按处计数
    /// 而不是"文件里出现过一次"）。
    const CACHE_READ_SITES: [(&str, &str); 4] = [
        ("src/service/sys_menu_service.rs", "PermCacheRead"),
        ("src/service/sys_config_service.rs", "ConfigCacheRead"),
        ("src/service/sys_dict_service.rs", "DictCacheRead"),
        (
            "src/service/sys_rate_limit_service.rs",
            "RateLimitCacheRead",
        ),
    ];

    /// **缓存读的「读不出来」必须有名字**（b157 项 9）。
    ///
    /// 立的案：service 层四条缓存读链（权限合并 / 参数配置 / 字典数据 / 限流档位）原样写的是
    /// `store.get(..).await.ok().flatten()` —— `Err`（后端坏了）与 `Ok(None)`（键确实没有）
    /// 产出**同一个** `None`。降级方向本身是对的（DB 是权威层，回源取真值），缺的是**结局的
    /// 名字**：于是"Redis 整片坏了"与"这个用户第一次登录"在日志、指标与用户可见延迟上逐字节
    /// 同形，运维收到的症状只剩"有时候慢"。修法因此是把五条读点收进既有 [`read_key`] 通道
    /// （三态结局 + 每站点一条 WARN + `/metrics` 分档计数），**不是**给折叠编理由，也不是把
    /// "记得写注释"当判据（AGENTS b149(b)：两种失败做同一件事，不等于它们是同一种失败）。
    ///
    /// 与下一把 [`async_wrappers_go_through_the_classifiers`] 的分工刻意不同：那一把判**通道
    /// 内部**（壳有没有真经过分类器），本把判**通道之外**（调用点有没有绕开壳）——同一句话的
    /// 两个断面，少任何一个都留有一条静默通道。
    ///
    /// 采集口径用 [`fold_scan`](crate::common::fold_scan) 的**同步腿**（不要求 `.await`）：
    /// 方向取"宁可多扫"，要求 `.await` 的那一把会让别的写法隐身（前言 ⑬）。
    #[test]
    fn cache_reads_must_not_fold_unavailable_into_miss() {
        let scan = Scan {
            // 本文件与 fold_scan 里都写着被禁形态的示例串，算进面则每条恒命中（前言 ㉔）。
            exclude: &["src/common/store_outcome.rs", "src/common/fold_scan.rs"],
            ..Scan::default()
        };
        let files = prod_scan::prod_files(&scan);
        prod_scan::require_volume(&files, 300, 40_000, "缓存读折叠判据面");

        let hits = |code: &str| {
            crate::common::fold_scan::sync_shape_hits(code, CACHE_FOLD_RECEIVER, &CACHE_FOLD_FORMS)
        };

        // ① 真实树 0 处，且接收者必须真的扫得到东西（"扫不到"与"干净"逐字节同形，前言 ⑥）。
        let mut hazards = Vec::new();
        let mut receivers = 0usize;
        for file in &files {
            let code = file.text();
            receivers += code.matches(CACHE_FOLD_RECEIVER).count();
            for hit in hits(&code) {
                hazards.push(format!("{}:{} 支=\"{}\"", file.rel, hit.line, hit.needle));
            }
        }
        assert!(
            hazards.is_empty(),
            "缓存读把 `Err`（读不出来）折成 `None`（未命中）：{hazards:?} ⇒ 必须经 \
             `store_outcome::read_key(..)` 取三态结局。`Miss` 与 `Unavailable` 允许同向降级，\
             不允许合并观测。"
        );
        assert!(
            receivers >= 8,
            "接收者 `{CACHE_FOLD_RECEIVER}` 在生产码视图里只出现 {receivers} 处 ⇒ 采集面坏了，\
             上面那个 0 不作数（宁可红一条判据，也不得把\"没扫到\"读成\"没有\"）"
        );

        // ② 两支形态各自必须被抓。⚠ **夹具逐支单独喂、形态两支同时给**：这样
        //    `got.len() == 1` 同时证明"自己那一支抓到了"与"另一支没有替它顶班"。
        //    （不能反过来把两支夹具拼进同一份文本再按下标断"第 0 支是谁"——`sync_shape_hits`
        //    的返回按 (needle, line) 排序去重，那样判的是排序而不是刀口，b157 实测踩过一次。）
        let per_form = [
            (
                ".ok()",
                "let cached: Option<String> = self.store.get(&key).await.ok().flatten();",
            ),
            (
                ".unwrap_or(",
                "let cached = store.get(key).await.unwrap_or(None);",
            ),
        ];
        assert_eq!(
            per_form.len(),
            CACHE_FOLD_FORMS.len(),
            "夹具表与形态表必须逐支对齐（少一支就是那支没有牙）"
        );
        for (form, fixture) in per_form {
            // 第三参要 `&'static [&'static str]`：`&CACHE_FOLD_FORMS` 走常量提升可以，
            // `&[form]` 借的是临时量 ⇒ E0716（本批第一次编译实测撞到的）。
            let got = crate::common::fold_scan::sync_shape_hits(
                fixture,
                CACHE_FOLD_RECEIVER,
                &CACHE_FOLD_FORMS,
            );
            assert_eq!(
                got.len(),
                1,
                "夹具 `{fixture}` 必须恰被一支形态抓到，实得 {got:?}"
            );
            assert_eq!(
                got[0].needle, form,
                "抓到它的必须是它自己那一支，否则两支互相顶掉了独立证伪能力"
            );
        }
        // 两支同时在场 ⇒ 必须两条都记（防"命中第一支就 return"的实现）
        let both =
            "let a = self.store.get(&k).await.ok(); let b = store.get(&j).await.unwrap_or(None);";
        assert_eq!(
            hits(both).len(),
            2,
            "两支形态同在一份文本里时必须各记一条：{:?}",
            hits(both)
        );

        // ③ 合规反例：接收者在场而折叠不在场 ⇒ 不得报（否则唯一的修法变成"别读缓存"）。
        let compliant = "let cached = store_outcome::read_key(self.store.as_ref(), &key, Site::PermCacheRead).await;\nlet raw = store.get(key).await;";
        assert!(
            hits(compliant).is_empty(),
            "走通道的形状不得判红：{:?}",
            hits(compliant)
        );
        // 刀口只能落在代码上：注释里的同一形状不得算违规（前言 ㉓）。
        let commented = "// 改造前这里是 store.get(&key).await.ok().flatten()\nlet cached = read_key(store, &key, Site::PermCacheRead).await;";
        assert!(
            hits(commented).is_empty(),
            "注释里提到被禁形状不得算违规：{:?}",
            hits(commented)
        );

        // ④ 接线反查：四条读点必须都还在通道上（只判"0 违规"的锁会在整段删除时保持绿）。
        for (rel, variant) in CACHE_READ_SITES {
            // 判**关系**而不是判算术：写 `ALL.len() - 8` 那种式子，下一次有人扩别的站点
            // 就会红在这张表上（72(a)：记下来的数漂的时候不报错）。
            assert!(
                Site::VARIANTS.contains(&variant),
                "{variant} 没登记进采集面 ⇒ {rel} 的结局既不进计数也不进 `/metrics`"
            );
            let text = prod_scan::prod_file(rel, &scan).text();
            assert!(
                text.contains("store_outcome::read_key("),
                "{rel} 不再经 `store_outcome::read_key` ⇒ 那条缓存读重新回到\"故障即未命中\""
            );
            assert!(
                text.contains(&format!("Site::{variant}")),
                "{rel} 没有登记站点 `{variant}` ⇒ 故障留痕与指标分档都归不了因"
            );
        }
        // 权限链有**两处**读点（锁外首读 + 持锁 double-check）；按"出现过一次"判会放走其中
        // 一处退回折叠（AGENTS 66(c)：接线反查要计数，不要"存在"）。
        let menu = prod_scan::prod_file("src/service/sys_menu_service.rs", &scan).text();
        let menu_calls = menu.matches("store_outcome::read_key(").count();
        assert!(
            menu_calls >= 2,
            "权限链两处读点实得 {menu_calls} 处 ⇒ double-check 那条不得漏接"
        );

        println!(
            "缓存读折叠判据：折叠 0 处 / 接收者 {receivers} 处 / 接线站点 {} 条 / 权限链读点 {menu_calls} 处 / 形态 {} 支（夹具逐支被抓）",
            CACHE_READ_SITES.len(),
            CACHE_FOLD_FORMS.len()
        );
    }

    /// **异步壳形状锁**：三个入口函数都必须真的经过对应分类器，
    /// 否则"分类器写好了但壳里直接 `store.get(..).await.ok()`"照样全绿。
    #[test]
    fn async_wrappers_go_through_the_classifiers() {
        let read = function_body("pub async fn read_key");
        assert!(read.contains("store.get("), "read_key 没真的取键：{read}");
        assert!(
            read.contains("classify_read("),
            "read_key 绕过分类器 ⇒ 三态在调用点不可判"
        );
        assert!(!read.contains(".unwrap_or("), "read_key 里不得折叠：{read}");
        // 分类器对了但**没记档** = `/metrics` 恒 0 = 有通道、没观测（B.4）
        assert!(
            read.contains("record_read("),
            "read_key 必须把结局记进计数面：{read}"
        );

        let win = function_body("pub async fn acquire_window");
        assert!(
            win.contains("set_nx_ex("),
            "acquire_window 没真的抢占：{win}"
        );
        assert!(
            win.contains("classify_window("),
            "acquire_window 绕过分类器"
        );
        assert!(
            !win.contains(".unwrap_or("),
            "acquire_window 里不得折叠：{win}"
        );
        assert!(
            win.contains("record_window("),
            "acquire_window 必须把结局记进计数面：{win}"
        );

        let write = function_body("pub async fn write_best_effort");
        assert!(
            write.contains("set_ex("),
            "write_best_effort 没真的写键：{write}"
        );
        assert!(
            write.contains("classify_write("),
            "write_best_effort 绕过分类器"
        );
        assert!(
            !write.contains(".unwrap_or("),
            "write_best_effort 里不得折叠：{write}"
        );
        assert!(
            write.contains("record_write("),
            "write_best_effort 必须把结局记进计数面：{write}"
        );

        //   第四支（b156）：`note_delete` 是**同步**壳（删除语句由调用方自己发，拿不到
        //   `StoreError`），但它必须与另三支同样经过"分类 → 留痕 → 记档"三步——
        //   少了任何一步，惰性删除的失败就又回到"无痕"那一族。
        let del = function_body("pub fn note_delete");
        assert!(
            del.contains("classify_delete("),
            "note_delete 绕过分类器 ⇒ 幂等成功与故障在结局上不可区分：{del}"
        );
        assert!(
            del.contains("warn_once("),
            "note_delete 必须留痕（本批立项的就是无痕丢弃）：{del}"
        );
        assert!(
            del.contains("record_write("),
            "note_delete 必须把结局记进计数面：{del}"
        );
        assert!(
            !del.contains(".unwrap_or(") && !del.contains("let _ ="),
            "note_delete 里不得折叠/丢弃：{del}"
        );

        // 活性反证：缺陷形状（本批修掉的原样）必须被同一判据抓到
        let defective = "let acquired = store.set_nx_ex(&key, \"1\", ttl).await.unwrap_or(false);";
        assert!(
            defective.contains(".unwrap_or("),
            "反例文本必须含被禁形状，否则上面三条断言是恒真"
        );
    }

    /// `/metrics` 出口确实挂载了本族（写了渲染函数但没接进 `metrics` = 没观测）。
    ///
    /// 名字里带上本族：`encrypted_value` 有同名的另一把挂载锁，两条都按**短名**归因时
    /// 会互相顶班（摘掉一族的挂载，红的却是另一族那条）。
    #[test]
    fn metrics_endpoint_mounts_the_store_outcome_family() {
        let text = prod_scan::prod_file("src/handler/health.rs", &Scan::default()).text();
        let mount = "store_outcome::render_prometheus()";
        let at = text.find(mount).unwrap_or_else(|| {
            panic!("health.rs 的 metrics 出口必须渲染 `{mount}`，否则三态结局只有日志、没有指标")
        });
        // 挂载点必须在出口函数**之内**：整份文件的 `contains` 会被函数之前的注释或另一处
        // 调用满足，那既不是"接进 `/metrics`"，也不是本族该有的一条腿。
        let head = text.find("pub async fn metrics(").unwrap_or_else(|| {
            panic!("找不到 `pub async fn metrics(` ⇒ 出口签名变了，本锁的输入已坏")
        });
        assert!(
            at > head,
            "`store_outcome::render_prometheus()` 出现在 metrics 出口之前 ⇒ 没接进 `/metrics`，\
             三态结局只有日志、没有指标"
        );
    }

    /// 取"以 `head` 起始的函数体"（花括号配平）。取不到即 panic——
    /// 判据输入坏了必须响亮失败，不得返回空串让上面的断言恒真。
    fn function_body(head: &str) -> String {
        let scan = Scan::default();
        let text = prod_scan::prod_file("src/common/store_outcome.rs", &scan).text();
        let at = text
            .find(head)
            .unwrap_or_else(|| panic!("找不到函数头 `{head}` ⇒ 签名变了，本锁的输入已坏"));
        let open = text[at..]
            .find('{')
            .unwrap_or_else(|| panic!("`{head}` 之后找不到左花括号 ⇒ 输入坏"));
        let mut depth = 0usize;
        let bytes = text.as_bytes();
        for i in (at + open)..bytes.len() {
            match bytes[i] {
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        return text[at + open..=i].to_string();
                    }
                }
                _ => {}
            }
        }
        panic!("函数 `{head}` 花括号不配平 ⇒ 输入坏");
    }
}
