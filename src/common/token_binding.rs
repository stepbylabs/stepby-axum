// stepby-axum/src/common/token_binding.rs
//! 令牌绑定 JSON 的**归属判定结局**（b156 项 48）。
//!
//! ## 立的是什么事
//! SSO 的 access_token / refresh_token 都是**不透明令牌**，其唯一载体是 store 里那条
//! 绑定 JSON（`sso:at:{hash}` / `sso:rt:{hash}`；在线会话另有 `online:{hash}`）。
//! 凡是"按某个目标（客户端 / 租户）筛令牌"的地方，都要先把绑定解开来比字段。
//! 改造前三处站点写的是同一个形状（第四处是同一支的 `let Ok(…) else { continue }`
//! 变体，塌缩方向一模一样）：
//!
//! ```text
//! Ok(v) => v.and_then(|j| serde_json::from_str::<Binding>(&j).ok())
//!            .map(|b| b.client_id == client_id)
//!            .unwrap_or(false)
//! ```
//!
//! `false` 在这里同时表示**四件不同的事**：键不存在（已吊销/已过期，无事可做）、
//! 绑定确实属于别的客户端（正常不匹配）、**绑定解不开**、以及存储读失败。后两支是
//! "判不了"，却和"判过且不是它的"共用一个值 ⇒ 漏吊销既不进计数也不进日志：
//! 用户自助撤销授权、删除客户端、停用客户端三条级联都照常返回成功，界面写着"已撤销"，
//! 而那条归属不明的令牌**根本没被处置**，且没人知道有几条（AGENTS 69(a)
//! 「读不出来 ≠ 没有这件事」在吊销面上的断面；本仓已在 b144/b145/b152/b154 各修过一族）。
//!
//! ## 为什么"判不了"不删、也不报错
//! 解不开的绑定**结构上已经不可用**：内省对它返回 `inactive`（`introspect`）、
//! userinfo 对它返回 `invalid_request`（`userinfo`）、刷新对它返回 `invalid_grant`
//! （`token_refresh`）——三条消费路径各自都在"解不开 ⇒ 拒绝"这一支上，本模块的单测与
//! SSO 集成用例把这条前提钉住（㉘：派生结论的前提不得只写在注释里）。因此：
//!
//! - **不删**：删一条归属不明的绑定等于对**另一个客户端**的令牌做不可逆动作，
//!   而本次操作的对象是"这个客户端的授权"——替换掉用户要操作的东西是 AGENTS 78(a)
//!   明令禁止的方向。留着它至多让一个本来就不可用的键多活一个 TTL。
//! - **不报错**：授权记录已经删除、后续不可能再签发新令牌，安全结局已经达成；
//!   把"清理可能不完整"升级成 500 会让人重复点击撤销、并掩盖真正需要行动的
//!   那条信息（有几条判不了）。落法是**计数 + 首告 WARN + `/metrics`**：
//!   运维看得见，且不需要业务侧改结局。
//!
//! ## 判据不是"这算不算错误"，而是"失败之后谁能看见什么"
//! `/metrics` 上 `stepby_token_binding_total{site,verdict}`（采集面由 `Site::ALL ×
//! Verdict::LABELS` 的笛卡尔积**派生**渲染，AGENTS B.4），加一支按站点分槽的首告 WARN。
//! 留痕只报**哪个站点**与**为什么**（存储失败串先折叠绝对路径，C.9：`local` 档是
//! SQLite，`DbErr` 串里带库文件全路径）；**永不报键名 / 令牌哈希**——那本身就是会话标识。

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::shared_store::StoreError;

/// 一个消费绑定的站点。标签按**故障面**分桶而不是按代码归属（B.4）：
/// 前两支是"按客户端撤权"的 AT / RT 两条链，后两支是"租户停用踢线"的在线会话 / RT 两条扫描——
/// 它们在运维侧的症状完全不同（单个用户撤销 vs 整租户下线），合成一个数就会把
/// "这个客户端的绑定坏了"与"整库 Scan 抖动"混成同一句结论。
///
/// 每一支都必须有**生产消费点**（`every_site_variant_is_wired_in_production_code`）：
/// 枚举了没人用的变体会让 `/metrics` 渲染出一行恒 0 的档，看起来"有观测"（㉜(a)）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Site {
    /// 按客户端吊销 AT（用户自助撤销授权 / 删除客户端 / 停用客户端三条级联共用）。
    SsoRevokeAt,
    /// 按客户端吊销 RT（同上，RT 轮换链终止那一路）。
    SsoRevokeRt,
    /// 租户停用踢线时扫描 `sso:rt:*` 判定绑定归属。
    TenantKickRt,
    /// 租户停用踢线时扫描 `online:*` 判定会话归属（与 RT 同一种塌缩：解不开 ⇒ `continue`）。
    TenantKickOnline,
    /// b282 T1：租户停用踢线时扫描 `sso:at:*` 判定 AT 绑定归属。
    /// 必须有独立站点——online 写入失败 / 归属回查失败 / 绑定解不开这三支都不撤，
    /// 而 `/sso/userinfo` 公开端点只验绑定、不查租户状态，AT 仍能取身份声明。
    TenantKickAt,
}

impl Site {
    /// 新增站点一律**追加**到末尾：`index()` 是 `/metrics` 的稳定序号，
    /// 插到中间会让历史采样的 site 标签与含义静默错位。
    pub const ALL: &'static [Site] = &[
        Site::SsoRevokeAt,
        Site::SsoRevokeRt,
        Site::TenantKickRt,
        Site::TenantKickOnline,
        Site::TenantKickAt,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::SsoRevokeAt => "sso_revoke_at",
            Self::SsoRevokeRt => "sso_revoke_rt",
            Self::TenantKickRt => "tenant_kick_rt",
            Self::TenantKickOnline => "tenant_kick_online",
            Self::TenantKickAt => "tenant_kick_at",
        }
    }

    /// 变体名（与 `Self::ALL` 的写法无关，供接线反查用）。
    ///
    /// 反查之所以取**标识符**而不是 `label()`：生产码写的是 `Site::TenantKickRt`，
    /// 而指标标签 `"tenant_kick_rt"` 从不以字面量出现在消费者里——拿标签去反查会把
    /// 当时全部站点报成"没接线"（store_outcome 同一条纪律）。因此这一族**不写
    /// `from_label`**：它的"接线反查要用"这个理由在本仓不成立，而没有任何消费点的
    /// 逆映射只会由它自己的测试供养着（AGENTS ⑮ 的反面：写了没人接 = 没写）。
    pub const fn variant(self) -> &'static str {
        match self {
            Self::SsoRevokeAt => "SsoRevokeAt",
            Self::SsoRevokeRt => "SsoRevokeRt",
            Self::TenantKickRt => "TenantKickRt",
            Self::TenantKickOnline => "TenantKickOnline",
            Self::TenantKickAt => "TenantKickAt",
        }
    }

    pub const fn index(self) -> usize {
        match self {
            Self::SsoRevokeAt => 0,
            Self::SsoRevokeRt => 1,
            Self::TenantKickRt => 2,
            Self::TenantKickOnline => 3,
            Self::TenantKickAt => 4,
        }
    }
}

/// 一条绑定的判定结局。**五支不得互相同形**——尤其是 `Unreadable` 与 `NotTarget`：
/// 把前者折进后者就是本模块立案的原形。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// 键不存在（已吊销或已过期）：无事可做，**不是**漏吊销。
    Absent,
    /// 绑定可解且不指向本次目标：正常的不匹配。
    NotTarget,
    /// 绑定可解且指向本次目标：必须吊销。
    Target,
    /// **绑定解不开**：归属判不了。此前这一支被 `.ok().unwrap_or(false)` 折进
    /// `NotTarget`，于是漏吊销既不计数量也不留痕。
    Unreadable,
    /// 存储读失败：同样判不了，但原因可归因（只进日志，不进对外文案，C.8/C.9）。
    ReadFailed,
}

impl Verdict {
    /// 标签顺序**必须**与 [`Self::index`] 逐位相同，由
    /// `outcome_families_match_their_own_indices` 钉住。
    pub const LABELS: [&'static str; 5] = [
        "absent",
        "not_target",
        "target",
        "unreadable",
        "read_failed",
    ];

    pub fn label(&self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::NotTarget => "not_target",
            Self::Target => "target",
            Self::Unreadable => "unreadable",
            Self::ReadFailed => "read_failed",
        }
    }

    pub fn index(&self) -> usize {
        match self {
            Self::Absent => 0,
            Self::NotTarget => 1,
            Self::Target => 2,
            Self::Unreadable => 3,
            Self::ReadFailed => 4,
        }
    }

    /// "判不了"的两支：调用点据此把本次吊销标成**不完整**。
    ///
    /// `Absent` 刻意**不在**这一列里——键本来就不在，没有东西被漏掉；把它算成不完整
    /// 会让每一次正常过期都报成事故（⑯(c)：前置条件不成立的判定是每轮产出噪声的负资产）。
    pub fn is_unresolved(&self) -> bool {
        matches!(self, Self::Unreadable | Self::ReadFailed)
    }
}

/// 计数槽位下标（`Site × Verdict`）。
///
/// ⚠ `COUNTS` **必须是 `static` 而不是 `const`**：`const` 数组在每个使用点各生成一份
/// 副本，`fetch_add` 落在临时副本上 ⇒ `/metrics` 恒 0（b149 §8 那一族的第二条腿，
/// `counters_accumulate_across_calls` 专门证伪这一点）。
fn slot(site: Site, verdict: &Verdict) -> usize {
    site.index() * Verdict::LABELS.len() + verdict.index()
}

static COUNTS: [AtomicU64; Site::ALL.len() * Verdict::LABELS.len()] =
    [const { AtomicU64::new(0) }; Site::ALL.len() * Verdict::LABELS.len()];

/// 首告记忆闸：一次存储抖动会让每一轮撤销都判不了同一批绑定，逐条 WARN 会把
/// 真实信号刷成流水（b69 纪律，按站点分槽）。
static WARNED: [AtomicBool; Site::ALL.len()] = [const { AtomicBool::new(false) }; Site::ALL.len()];

/// 记一笔判定结局。
pub fn record(site: Site, verdict: Verdict) {
    COUNTS[slot(site, &verdict)].fetch_add(1, Ordering::Relaxed);
}

/// 读取某槽位当前计数（测试与自证用）。
pub fn count_of(site: Site, verdict: Verdict) -> u64 {
    COUNTS[slot(site, &verdict)].load(Ordering::Relaxed)
}

/// 一条绑定**读取 + 解码**的结局（[`classify`] 的底层，也是"归属要稍后才判"的消费点
/// 唯一能用的那一半）。
///
/// 为什么要有这一层而不让调用点直接 `serde_json::from_str`：租户踢线的"是否属于本租户"
/// 要等 legacy 归属批量回查之后才判得出来（见 `sys_tenant_service::kick_decision`），
/// 所以它的解码与归属天然分在两段；缺陷正发生在**解码**那一段的 `else { continue }` 上
/// ——解不开时连一次计数都没有。三档里除 `Binding` 外都必须进计数。
///
/// 这一族**只有三档**，且不写"读失败"那一档：它的入参是 `Option<String>`，即一次
/// **已经成功的**批量读所产出的值——批次层的失败由 [`record_batch_read_failure`] 记，
/// 单条读侧若哪天重新接管失败语义，改的是这个函数的签名（届时编译会要求补结局）。
/// 留一档"结构上到不了"的分支不是防御，而是把"四档齐全"变成一条永不进计数、
/// 也不被任何输入喂到的死臂（AGENTS ⑯(c)：前置条件在本层不成立的判定是负资产）。
pub enum BindingRead<T> {
    /// 键不存在（已吊销 / 已过期）：无事可做，**不是**漏吊销。
    Absent,
    /// 值解不开 ⇒ 归属判不了（**本模块立案的那一支**）。
    Unreadable,
    /// 解开了：归属由调用点判。
    Binding(T),
}

/// 读取 + 解码（不含归属判定）。入参是**已经从一次成功的批量读里拿到的值**
/// （`get_many` 的每一项），因此这一层没有"读失败"这一档——那件事发生在批次层，
/// 由 [`record_batch_read_failure`] 单独记。
pub fn decode_binding<T>(value: Option<String>) -> BindingRead<T>
where
    T: serde::de::DeserializeOwned,
{
    match value {
        None => BindingRead::Absent,
        Some(raw) => match serde_json::from_str::<T>(&raw) {
            // 刻意不带 serde 串：绑定 JSON 里有 username / email（PII），而 serde 的错误文本
            // 会包含出错位置附近的片段。这一族的结论已经足够定位到"哪一类坏"。
            Err(_) => BindingRead::Unreadable,
            Ok(binding) => BindingRead::Binding(binding),
        },
    }
}

/// 把一次绑定读取折算成判定。
///
/// 泛型 + 闭包而不是两个具体函数的原因不是复用：`AccessBinding` 与 `RefreshBinding` 都是
/// `pub(crate)`（前者 b282 T1 起供 `revoke_tenant_sessions` 按 tid 扫描），而**各处判定的
/// 形状必须逐字相同**——写成两份
/// 必然漂（㉘）。第二条返回值是**可归因的失败原因**，只有 `ReadFailed` 才有：
/// `Unreadable` 刻意不带 serde 串（PII 面，同上）。
pub fn classify<T, F>(
    read: Result<Option<String>, StoreError>,
    matches: F,
) -> (Verdict, Option<String>)
where
    T: serde::de::DeserializeOwned,
    F: FnOnce(&T) -> bool,
{
    match read {
        Err(e) => (Verdict::ReadFailed, Some(e.to_string())),
        Ok(value) => match decode_binding::<T>(value) {
            BindingRead::Absent => (Verdict::Absent, None),
            BindingRead::Unreadable => (Verdict::Unreadable, None),
            BindingRead::Binding(binding) => {
                if matches(&binding) {
                    (Verdict::Target, None)
                } else {
                    (Verdict::NotTarget, None)
                }
            }
        },
    }
}

/// 一批绑定**整体读失败**时记一笔（SCAN / MGET 失败会让"本来一条都没有"与
/// "一条都读不出来"在计数上同形——与单条层的塌缩是同一件事，只是发生在批次层）。
///
/// 计数取 1 而不是"未知"：这一档要回答的是"这条链有过几次读不出来的时刻"，而条目数
/// 在此处**结构上不可知**（连键集合都拿不到），编一个数比假装知道更坏（⑧）。
///
/// 本函数**不打日志**：调用点那条带原因的 WARN 才是可归因的那一句，重复打会把
/// 真实信号刷成流水（b69）。
pub fn record_batch_read_failure(site: Site) {
    record(site, Verdict::ReadFailed);
}

/// 一次"按目标筛令牌并吊销"的结局汇总（调用点必须消费，不得丢掉返回值）。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RevokeTally {
    /// 确实删除的令牌数（AT + RT）
    pub revoked: usize,
    /// 删除失败的令牌数（存储侧拒绝）
    pub delete_failed: usize,
    /// 判不了因而**未处置**的令牌数（`Unreadable`）
    pub unreadable: usize,
    /// 绑定读失败的令牌数（`ReadFailed`）
    pub binding_read_failed: usize,
    /// 索引集合读失败的次数（0 / 1 / 2：AT 与 RT 各一支）。失败 ⇒ 这一段**整条链**
    /// 无从枚举，比单条判不了更严重，必须单独计数而不是并进 `binding_read_failed`。
    pub index_read_failed: usize,
}

impl RevokeTally {
    /// 把一批撤销的结局累加进来（多用户级联时调用点汇总后**只打一条**日志）。
    pub fn merge(&mut self, other: &Self) {
        self.revoked += other.revoked;
        self.delete_failed += other.delete_failed;
        self.unreadable += other.unreadable;
        self.binding_read_failed += other.binding_read_failed;
        self.index_read_failed += other.index_read_failed;
    }

    /// 本次吊销是否**不完整**（有东西没被处置，而调用方刚告诉用户"已撤销"）。
    pub fn is_incomplete(&self) -> bool {
        self.delete_failed > 0
            || self.unreadable > 0
            || self.binding_read_failed > 0
            || self.index_read_failed > 0
    }

    /// 留痕用的一行事实（不含任何键名 / 哈希 / PII，C.9）。
    pub fn detail(&self) -> String {
        format!(
            "revoked={} delete_failed={} unreadable={} binding_read_failed={} index_read_failed={}",
            self.revoked,
            self.delete_failed,
            self.unreadable,
            self.binding_read_failed,
            self.index_read_failed
        )
    }
}

/// 判不了那一档的留痕文案（**不含**任何键名 / 哈希 / PII，C.9；绝对路径由 `warn_once`
/// 在落笔前统一折叠，所以这里可以直接带上存储失败原因）。
///
/// 两支必须给出**不同**的句子：`Unreadable`（绑定解不开，要查写入侧或密钥）与
/// `ReadFailed`（存储读不到，要查依赖连通性）的动作方向相反，折叠成一句话就让人
/// 去查错的地方（⑨）。
pub fn unresolved_detail(kind: &str, count: usize, last_storage_error: Option<&str>) -> String {
    match last_storage_error {
        Some(reason) => format!("{count} 条{kind}绑定判不了，其中含存储读失败；末次原因：{reason}"),
        None => format!("{count} 条{kind}绑定解不开 ⇒ 归属判不了，本次未处置"),
    }
}

/// 首告记忆闸的实际判据（纯函数，便于**确定性地**证伪）。
///
/// 抽出来而不是在 `warn_once` 里直接 swap：`WARNED` 是进程级全局量，而集成测试与单测
/// 同属一个二进制 ⇒ 直接断"某站点第一次返回 true、第二次返回 false"的绿红会被别的
/// 用例的执行顺序决定（AGENTS ④）。承重的是"闸门本身会不会记得"，那件事与站点无关。
fn take_first(flag: &AtomicBool) -> bool {
    !flag.swap(true, Ordering::Relaxed)
}

/// 按站点首告一次（已告过则静默；摘掉这道闸的后果是每轮自动刷新一条 WARN，b69）。
///
/// 返回"这次是否真的落笔"，让调用点可以在日志里区分首告与后续。
pub fn warn_once(site: Site, detail: &str) -> bool {
    if !take_first(&WARNED[site.index()]) {
        return false;
    }
    // 存储失败串在 local 档会带 SQLite 库文件绝对路径 ⇒ 先折叠再落笔（C.9）
    let folded = crate::common::redact::fold_abs_paths(detail);
    tracing::warn!(
        site = site.label(),
        detail = folded.as_str(),
        "令牌绑定归属判不了：本次吊销可能不完整（同一站点只首告一次，后续看 /metrics 的 stepby_token_binding_total）"
    );
    true
}

/// 渲染 Prometheus 文本（由 `Site::ALL × Verdict::LABELS` **派生**，不是名字枚举）。
pub fn render_prometheus() -> String {
    let mut s = String::new();
    s.push_str("# HELP stepby_token_binding_total SSO/踢线绑定归属判定结局计数（判不了的两支不得折成\"不是它的\"）\n");
    s.push_str("# TYPE stepby_token_binding_total counter\n");
    for site in Site::ALL {
        for (i, label) in Verdict::LABELS.iter().enumerate() {
            let value = COUNTS[site.index() * Verdict::LABELS.len() + i].load(Ordering::Relaxed);
            s.push_str(&format!(
                "stepby_token_binding_total{{site=\"{}\",verdict=\"{}\"}} {}\n",
                site.label(),
                label,
                value
            ));
        }
    }
    s
}

#[cfg(test)]
mod tests {
    //! 判据落在"五种结局不得互相同形"上：`Absent` / `NotTarget` / `Target` /
    //! `Unreadable` / `ReadFailed` 各给一条独立的输入，其中 `Unreadable` 与 `NotTarget`
    //! 必须给出**不同**结局——那正是改造前四处站点共同的塌缩点（⑥：反脆弱必须配正控，
    //! 这里五条各是正控，塌缩方向由 `unreadable_and_not_target_are_never_the_same_value`
    //! 单独判）。
    use super::*;
    use serde::Deserialize;

    #[derive(Debug, Deserialize)]
    struct Probe {
        client_id: String,
    }

    fn probe(client_id: &str) -> String {
        format!(r#"{{"client_id":"{client_id}"}}"#)
    }

    const TARGET: &str = "app-self";

    /// 五个结局各由一条**真实形状**的输入给（不是构造一个 enum 值自证）。
    ///
    /// 夹具形状必须等于生产码真实产出的形状（㉓）：`Ok(Some(...))` 的载荷就是 store
    /// 返回的那段 JSON 文本，`Err` 就是 `StoreError::Backend`。
    #[test]
    fn classify_keeps_all_five_outcomes_apart() {
        let hit = classify::<Probe, _>(Ok(Some(probe(TARGET))), |b| b.client_id == TARGET);
        assert_eq!(hit.0, Verdict::Target, "命中必须是 Target");
        assert_eq!(hit.1, None, "成功不产生失败原因");

        let miss = classify::<Probe, _>(Ok(Some(probe("other-app"))), |b| b.client_id == TARGET);
        assert_eq!(miss.0, Verdict::NotTarget, "别家客户端必须是不匹配");

        let gone = classify::<Probe, _>(Ok(None), |b| b.client_id == TARGET);
        assert_eq!(gone.0, Verdict::Absent, "键不存在必须是独立一支");

        // 本模块立案的原形：解不开的绑定**不是**"不是它的令牌"
        let broken = classify::<Probe, _>(Ok(Some("not-json-at-all".to_string())), |b| {
            b.client_id == TARGET
        });
        assert_eq!(broken.0, Verdict::Unreadable, "解不开必须单独成一支");
        assert_eq!(broken.1, None, "解不开不得携带绑定内容（PII 面）");

        // 原因串取**同一个错误的 Display**，不硬抄字面量：`StoreError` 的前缀是它自己的
        // 语义（"共享态后端操作失败: …"），把它写死在这里等于把判据建在别人的措辞上——
        // 对方措辞一改，本条红在无关处（⑰ 的同族：判据不得把工具链/上游的排版决定当事实）。
        let err = StoreError::Backend("connection reset by peer".into());
        let expected = err.to_string();
        let down = classify::<Probe, _>(Err(err), |b| b.client_id == TARGET);
        assert_eq!(down.0, Verdict::ReadFailed);
        assert_eq!(
            down.1.as_deref(),
            Some(expected.as_str()),
            "存储失败必须把原因交给调用点（否则运维只能按时间盲搜）"
        );
    }

    /// 批量读侧（租户踢线）用的解码层：三档各一条**真实形状**的输入，`Absent` 与
    /// `Unreadable` 必须不同值——那正是本族在批次层塌缩的位置。
    ///
    /// `decode_binding` 的入参已是"一次成功的批量读取出的值"，所以它**结构上**不产
    /// `ReadFailed`（那件事发生在 SCAN/MGET 层，由 [`record_batch_read_failure`] 记）。
    /// 而"这一族只有三档"这件事不由本条断言承重：本条用的是 `matches!`（缺臂不会红）。
    /// 真正的编译器信号在**穷尽 match** 的那三处——本模块的 `classify` 与租户踢线的
    /// online / RT 两个循环；哪天给它加一档，那三处先 `E0004`，于是新档必须被计数或被处置。
    #[test]
    fn decode_binding_keeps_absent_and_unreadable_apart() {
        assert!(
            matches!(decode_binding::<Probe>(None), BindingRead::Absent),
            "键不在必须是 Absent（它不是漏吊销）"
        );
        assert!(
            matches!(
                decode_binding::<Probe>(Some("}{ not json".to_string())),
                BindingRead::Unreadable
            ),
            "解不开必须是 Unreadable，而不是'不是它的'"
        );
        let decoded = decode_binding::<Probe>(Some(probe(TARGET)));
        assert!(
            matches!(&decoded, BindingRead::Binding(b) if b.client_id == TARGET),
            "解开了必须把值交回调用点——归属判定在那之后，不在这里"
        );
    }

    /// 解不开时**不得调用归属判定**。这是"单一实现"真正的承重处：`classify` 只是
    /// [`decode_binding`] 的包装，如果它在解不开时仍然跑一次 `matches`，五档就会又
    /// 塌回两支，而名字上还叫"经通道"（㉘：共用实现不等于共用语义）。
    #[test]
    fn unreadable_never_reaches_the_ownership_predicate() {
        let mut called = false;
        let (verdict, reason) = classify::<Probe, _>(Ok(Some("}{ not json".to_string())), |b| {
            called = true;
            b.client_id == TARGET
        });
        assert_eq!(verdict, Verdict::Unreadable);
        assert!(!called, "解不开时不得调用归属判定");
        assert_eq!(reason, None, "解不开不得携带绑定内容（PII 面）");

        // 对照：确实解开时谓词**必须**被跑到一次——否则上面那条"没调用"可以由
        // "永远不调用谓词"满足，而那是把判定关掉（⑥：反脆弱必须配期望成功的正控）
        let mut called_hit = false;
        let (verdict_hit, _) = classify::<Probe, _>(Ok(Some(probe(TARGET))), |b| {
            called_hit = true;
            b.client_id == TARGET
        });
        assert_eq!(verdict_hit, Verdict::Target);
        assert!(called_hit, "解开后必须真跑一次归属判定");
    }

    /// 两种"判不了"的留痕必须给出**两句话**，且必须带条数。
    ///
    /// 判产出而不是判文本：把两支折成同一句时，任何"文案里出现过某个词"的 needle
    /// 都照样绿（70(c) 的形状），而运维拿到的动作方向是相反的——一支要查存储连通性，
    /// 一支要查写入侧/密钥。条数缺失则"缺口有多大"无从判断。
    #[test]
    fn unresolved_detail_names_the_two_failure_axes_apart() {
        let storage = unresolved_detail("AT", 3, Some("connection reset by peer"));
        let broken = unresolved_detail("AT", 3, None);
        assert_ne!(storage, broken, "两种判不了的成因必须给出两句话");
        for detail in [&storage, &broken] {
            assert!(detail.contains("3"), "条数必须进文案，实测：{detail}");
            assert!(
                detail.contains("AT"),
                "文案必须点名是哪一段链，实测：{detail}"
            );
        }
    }

    /// 批次层读失败**必须有数可记**：SCAN / MGET 失败时键集合拿不到，如果只打日志
    /// 不计数，"这条链从来没失败过"与"这一轮它一次都没读出来"在 `/metrics` 上同形
    /// （⑮：写了没接线=没写；这里接的是计数，不是日志）。
    #[test]
    fn batch_read_failure_leaves_a_count() {
        record_batch_read_failure(Site::TenantKickOnline);
        assert!(
            count_of(Site::TenantKickOnline, Verdict::ReadFailed) > 0,
            "批次读失败必须落进 read_failed 档"
        );
    }

    /// 判不了的两支必须都被算进"不完整"，而 `Absent` / `NotTarget` 不得算——
    /// 否则每一次正常过期都会报成事故（⑯(c)）。
    #[test]
    fn only_unresolved_verdicts_make_the_revocation_incomplete() {
        assert!(Verdict::Unreadable.is_unresolved());
        assert!(Verdict::ReadFailed.is_unresolved());
        assert!(!Verdict::Absent.is_unresolved());
        assert!(!Verdict::NotTarget.is_unresolved());
        assert!(!Verdict::Target.is_unresolved());

        let mut clean = RevokeTally {
            revoked: 3,
            ..Default::default()
        };
        assert!(!clean.is_incomplete(), "全部命中并删除成功 ⇒ 不得报不完整");
        clean.unreadable = 1;
        assert!(clean.is_incomplete(), "有一条判不了就必须报不完整");

        // merge 是级联场景唯一的汇总通道：丢了字段等于把某一支静默清零
        let mut sum = RevokeTally::default();
        sum.merge(&RevokeTally {
            revoked: 2,
            delete_failed: 1,
            unreadable: 3,
            binding_read_failed: 4,
            index_read_failed: 5,
        });
        sum.merge(&RevokeTally {
            revoked: 1,
            delete_failed: 0,
            unreadable: 0,
            binding_read_failed: 2,
            index_read_failed: 1,
        });
        assert_eq!(
            sum,
            RevokeTally {
                revoked: 3,
                delete_failed: 1,
                unreadable: 3,
                binding_read_failed: 6,
                index_read_failed: 6,
            },
            "merge 必须逐字段累加"
        );
        assert_eq!(
            sum.detail(),
            "revoked=3 delete_failed=1 unreadable=3 binding_read_failed=6 index_read_failed=6",
            "留痕文本必须五个量都在（少一个数就少一类可归因的结局）"
        );
    }

    /// `detail()` 不得出现任何看起来像键名 / 哈希 / PII 的东西。
    ///
    /// 这条不是形式：调用点一旦把 token_hash 拼进日志，就等于把会话标识写进了
    /// 可跨租户可见的日志面（b90 §4 的"键名不落日志"）。
    #[test]
    fn tally_detail_carries_no_identifier_shaped_text() {
        let text = RevokeTally {
            revoked: 1,
            delete_failed: 2,
            unreadable: 3,
            binding_read_failed: 4,
            index_read_failed: 5,
        }
        .detail();
        for banned in ["sso:", "online:", "@", "D:\\", "hash"] {
            assert!(
                !text.contains(banned),
                "留痕文本含 {banned:?} 形状 ⇒ 可能泄露键名或绝对路径：{text}"
            );
        }
    }

    /// 五支结局各占一个**不同**槽位（折叠成两支就是原形在指标面上的复活）。
    #[test]
    fn outcome_families_match_their_own_indices() {
        assert_eq!(Verdict::LABELS.len(), 5);
        let all = [
            Verdict::Absent,
            Verdict::NotTarget,
            Verdict::Target,
            Verdict::Unreadable,
            Verdict::ReadFailed,
        ];
        for (i, v) in all.iter().enumerate() {
            assert_eq!(v.index(), i, "index 与 LABELS 必须逐位相同");
            assert_eq!(v.label(), Verdict::LABELS[i]);
        }
        for pair in all.iter() {
            for other in all.iter() {
                if std::mem::discriminant(pair) == std::mem::discriminant(other) {
                    continue;
                }
                assert_ne!(pair.label(), other.label());
                assert_ne!(
                    slot(Site::SsoRevokeAt, pair),
                    slot(Site::SsoRevokeAt, other),
                    "同一站点两支结局共用槽位 ⇒ 两种事实在计数上同形"
                );
            }
        }
    }

    /// 不同站点必须落在不同槽位（纯映射判据，不靠并发观察，AGENTS ④）。
    #[test]
    fn slots_are_injective_over_the_whole_face() {
        let mut seen = std::collections::HashSet::new();
        for site in Site::ALL {
            for verdict in [
                Verdict::Absent,
                Verdict::NotTarget,
                Verdict::Target,
                Verdict::Unreadable,
                Verdict::ReadFailed,
            ] {
                assert!(
                    seen.insert(slot(*site, &verdict)),
                    "槽位重叠：{} / {}",
                    site.label(),
                    verdict.label()
                );
            }
        }
        assert_eq!(
            seen.len(),
            Site::ALL.len() * Verdict::LABELS.len(),
            "槽位数必须等于采集面的笛卡尔积"
        );
    }

    /// 计数数组**必须整进程只有一份**：同一站点同一结局连记两次必须严格前进。
    ///
    /// 取 `>=` 而不是 `==`：`COUNTS` 是全局量，并行用例可能触及同一槽位，
    /// 承重的是"会不会前进"而不是"前进几"（AGENTS ④）。
    #[test]
    fn counters_accumulate_across_calls() {
        let site = Site::TenantKickRt;
        let before = count_of(site, Verdict::Unreadable);
        record(site, Verdict::Unreadable);
        record(site, Verdict::Unreadable);
        let after = count_of(site, Verdict::Unreadable);
        assert!(
            after >= before + 2,
            "两次记录后计数必须前进 ≥2，实测 {before} → {after} \
             ⇒ 计数数组在每个使用点各得一份副本（`const` 那一族）"
        );

        // 命中那一支同样必须记账：只记失败会让"这条链根本没跑"与"全都正常"同形
        let before_hit = count_of(site, Verdict::Target);
        record(site, Verdict::Target);
        assert!(
            count_of(site, Verdict::Target) > before_hit,
            "命中的结局也要记账"
        );
    }

    /// 首告记忆闸的机制（**确定性**：用本地旗标，不碰进程级 `WARNED`）。
    ///
    /// 为什么不在 `WARNED` 上直接断"第一次 true / 第二次 false"：集成测试与单测同属
    /// 一个二进制，别的用例可能先告过同一站点 ⇒ 绿红由执行顺序决定（AGENTS ④）。
    /// 承重的是闸门本身，那件事与站点无关。
    #[test]
    fn first_alert_gate_is_one_shot() {
        let flag = AtomicBool::new(false);
        assert!(take_first(&flag), "第一次必须落笔");
        assert!(
            !take_first(&flag),
            "第二次必须静默 ⇒ 摘掉闸门就是每轮撤销一条 WARN（b69 的洪水）"
        );
        // 对照：另一枚旗标不受影响——分槽的全部意义在这里
        assert!(
            take_first(&AtomicBool::new(false)),
            "别的站点必须仍然能首告（共用一把闸会把'AT 坏了'与'整租户 Scan 抖动'互相静音）"
        );
    }

    /// **接线反查**：`warn_once` 必须真的读那把按站点分槽的进程级旗标。
    ///
    /// 刀口取函数体而不是整份文件：注释里提一句 `take_first` 不算接上（㉔），
    /// 而"文件里提到过"在默认采集口径下也不会被文档注释满足（`Comments::Blank`）。
    #[test]
    fn warn_once_consults_the_per_site_gate() {
        let src = crate::common::prod_scan::prod_file(
            "src/common/token_binding.rs",
            &crate::common::prod_scan::Scan::default(),
        )
        .text();
        let body = crate::common::prod_scan::fn_body(&src, "pub fn warn_once")
            .expect("warn_once 函数体取不到 ⇒ 签名改名，本锁输入已坏");
        assert!(
            body.contains("take_first(&WARNED[site.index()])"),
            "warn_once 必须经按站点分槽的首告闸，实测函数体：{body}"
        );
        assert!(
            !body.contains("swap(true"),
            "函数体里又出现裸 swap ⇒ 首告闸绕过了 take_first，机制用例判不到这一支"
        );
        assert!(
            body.contains("fold_abs_paths"),
            "留痕必须先折叠绝对路径（C.9：local 档的 DbErr 串带库文件全路径）"
        );
        // 进程级标记置过就不再变 ⇒ 这条与执行顺序无关，可以安全断言
        let site = Site::SsoRevokeRt;
        let _ = warn_once(site, "b156 接线探针");
        assert!(
            WARNED[site.index()].load(Ordering::Relaxed),
            "首告之后标记必须仍可读为已告警 ⇒ 读到新副本（`const`）时『只告一次』等于没有闸"
        );
    }

    /// 留痕文本必须过路径折叠（`local` 档是 SQLite，`DbErr` 串会带库文件绝对路径，C.9）。
    #[test]
    fn failure_detail_folds_an_absolute_database_path() {
        let raw = r#"unable to open database file "D:\Projects\stepby\data\app.db""#;
        let folded = crate::common::redact::fold_abs_paths(raw);
        assert!(
            !folded.contains("D:\\Projects\\stepby"),
            "绝对路径没被折叠：{folded}"
        );
        // 同一形状走一遍通道：判不了的绑定必须能落到日志面，而不是被 unwrap_or(false) 吃掉
        let (verdict, reason) =
            classify::<Probe, _>(Err(StoreError::Backend(raw.to_string())), |b| {
                b.client_id == TARGET
            });
        assert_eq!(verdict, Verdict::ReadFailed);
        assert!(reason.is_some(), "存储失败必须带上可归因的原因");
    }

    /// 渲染覆盖面 = 站点 × 结局的**笛卡尔积**，且 `HELP` 排在 `TYPE` 之前。
    #[test]
    fn render_covers_every_site_and_verdict() {
        let text = render_prometheus();
        let mut lines = 0usize;
        for site in Site::ALL {
            for label in Verdict::LABELS {
                let needle = format!(
                    "stepby_token_binding_total{{site=\"{}\",verdict=\"{}\"}}",
                    site.label(),
                    label
                );
                assert!(text.contains(&needle), "渲染缺档：{needle}");
                lines += 1;
            }
        }
        assert_eq!(
            lines,
            Site::ALL.len() * Verdict::LABELS.len(),
            "标签族必须由两个 ALL 的笛卡尔积给"
        );
        let help = text
            .find("# HELP stepby_token_binding_total")
            .expect("HELP 缺失");
        let typ = text
            .find("# TYPE stepby_token_binding_total")
            .expect("TYPE 缺失");
        assert!(help < typ, "Prometheus 约定：HELP 必须排在 TYPE 之前");
    }

    /// **接线反查**：每个站点变体都必须在**消费者**的生产码里出现
    /// （⑮「写了没接线=没写」；㉜(a)：枚举扩员没接线 ⇒ `/metrics` 出一条恒 0 的档）。
    ///
    /// 采集面**必须剔掉本文件**：变体名就写在 `ALL` 表里，算进面则每条恒命中、
    /// 锁永远绿（㉔：参考集合不得包含被审对象自己）。
    #[test]
    fn every_site_variant_is_wired_in_production_code() {
        let scan = crate::common::prod_scan::Scan {
            exclude: &["src/common/token_binding.rs"],
            ..Default::default()
        };
        let files = crate::common::prod_scan::prod_files(&scan);
        crate::common::prod_scan::require_volume(&files, 300, 40_000, "绑定归属通道接线反查面");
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
        // 活性反控：一个"只存在于枚举、不存在于消费者"的名字不得被面里任何文本满足
        assert!(
            !texts
                .iter()
                .any(|t| t.contains("Site::B156SiteThatDoesNotExist")),
            "反控文本竟然在面里出现 ⇒ 采集面含了不该含的文件"
        );
    }

    /// `/metrics` 出口确实挂载了本族（写了渲染函数但没接进 metrics = 有通道、没观测）。
    ///
    /// 挂载点必须在出口函数**之内**：整份文件的 `contains` 会被函数之前的注释满足（⑮）。
    /// needle 分段拼装——本文件的源码里不得出现连续字面量（㉔）。
    #[test]
    fn metrics_endpoint_mounts_the_binding_family() {
        let text = crate::common::prod_scan::prod_file(
            "src/handler/health.rs",
            &crate::common::prod_scan::Scan::default(),
        )
        .text();
        let mount = concat!("token_binding::render_", "prometheus()");
        let at = text.find(mount).unwrap_or_else(|| {
            panic!("health.rs 的 metrics 出口必须渲染本族，否则判不了的绑定只有日志、没有指标")
        });
        let head = text
            .find("pub async fn metrics(")
            .expect("找不到 `pub async fn metrics(` ⇒ 出口签名变了，本锁的输入已坏");
        assert!(
            at > head,
            "`{mount}` 出现在 metrics 出口之前 ⇒ 没接进 `/metrics`"
        );
    }

    /// **接线 + 反形状锁**：四处"按目标筛令牌/筛会话"的读点都必须经本模块的解码通道，
    /// 并且**必须记一笔数**（只解码不计数 = 结局又回到只有日志、没有指标，⑮），
    /// 且不得再出现"解不开 → `None` → `unwrap_or(false)` → 折成不是它的"这一族。
    ///
    /// 刀口取**函数体**而不是整份文件：`revoke_token` / `introspect` / `token_userinfo`
    /// 里那些"解不开 ⇒ 拒绝"的合规写法同样含 `from_str`，按整文件判会恒红（㉔）。
    /// 比较一律先剥空白：`cargo fmt` 会把长调用折成多行，逐字节匹配的锚点会红在排版上
    /// （⑰/㉘ 那一族在本仓的第三次复发）。
    ///
    /// 两个站点的通道名**刻意不同**：撤权侧一次读取就要判完归属 ⇒ [`classify`]；
    /// 踢线侧的归属要等 legacy 批量回查之后才判得出来 ⇒ [`decode_binding`]。
    /// 两者共用同一段解码分支（`classify` 就是它的包装），所以"判不了"只有一处定义。
    #[test]
    fn binding_reads_go_through_the_channel_and_never_fold_unreadable() {
        let squash =
            |text: &str| -> String { text.chars().filter(|c| !c.is_whitespace()).collect() };
        // 原缺陷形状（拆成两半拼，判据源码里不得出现连续字面量——反向 needle 会被
        // 自己的文件满足，㉔）
        let banned = [
            format!(
                "{}{}",
                squash("and_then(|j| serde_json::from_str::<AccessBinding>(&j)"),
                squash(".ok())")
            ),
            format!(
                "{}{}",
                squash("and_then(|j| serde_json::from_str::<RefreshBinding>(&j)"),
                squash(".ok())")
            ),
            squash("Ok(binding)"),
        ];
        let channel_classify = squash(concat!("token_binding::", "classify"));
        let channel_decode = squash(concat!("token_binding::", "decode_binding"));
        let channel_record = squash(concat!("token_binding::", "record"));
        let cases = [
            (
                "src/service/sso_service.rs",
                "pub async fn revoke_user_client_tokens",
                &channel_classify,
            ),
            (
                "src/service/sys_tenant_service.rs",
                "pub async fn revoke_tenant_sessions",
                &channel_decode,
            ),
        ];
        let mut checked_bodies = 0usize;
        for (file, signature, channel) in cases {
            let src = crate::common::prod_scan::prod_file(
                file,
                &crate::common::prod_scan::Scan::default(),
            )
            .text();
            let body = crate::common::prod_scan::fn_body(&src, signature).unwrap_or_else(|| {
                panic!("{file} 里取不到 `{signature}` ⇒ 签名改名，本锁输入已坏")
            });
            let squashed = squash(&body);
            assert!(
                squashed.contains(channel.as_str()),
                "{signature} 必须经判定通道，否则五支结局重新塌成一支"
            );
            assert!(
                squashed.contains(channel_record.as_str()),
                "{signature} 解开了绑定却不记数 ⇒ 判不了的条数又只剩一句日志（⑮）"
            );
            for shape in &banned[0..2] {
                assert!(
                    !squashed.contains(shape.as_str()),
                    "{signature} 里又出现了把『解不开』折成『不是它的』的形状：{shape}"
                );
            }
            checked_bodies += 1;
        }
        // 面自证：两站确实各取到了一个体（一条都没取到与"全部合规"在报告里同形，⑥）
        assert_eq!(
            checked_bodies,
            cases.len(),
            "消费点反查必须逐站点取到函数体，否则本锁只是空转"
        );
        // 活性反证：`squash` 之后那个"合规写法"的形状 `Ok(binding)` 仍然会出现在真实
        // 消费者里（内省那一条），所以 banned[2] 只作为**注释里的说明**存在、
        // 不参与断言——把它列进 banned 会让每次合规重构都红（⑯(c)）。
        assert_eq!(banned.len(), 3, "第三条是反证说明，不参与断言");
    }

    /// **前提锁**（本模块"判不了不删"这一取舍成立的全部依据）：三条消费路径都必须在
    /// "绑定解不开"这一支上**拒绝**该令牌。任何一支被改宽，未删除的坏绑定就不再是
    /// 惰性等而是漏吊销 ⇒ 这条锁必须红。
    ///
    /// 判的是各函数体内"解不开 → 拒绝"的形状，不是注释里的那句话（⑮）。
    #[test]
    fn unreadable_bindings_are_inert_on_every_consumer_path() {
        let squash =
            |text: &str| -> String { text.chars().filter(|c| !c.is_whitespace()).collect() };
        // 每条都是"解不开 → 拒绝"的真实形状：前半是解绑定的调用，后半是拒绝结局。
        // needle 一律拆两段拼（㉔），且比较前剥空白（⑰）。
        let cases = [
            (
                "pub async fn introspect",
                // 针到 **else 分支本体**：只钉"解绑定的调用还在"的话，把那一支改成
                // `return Ok(serde_json::json!({"active": true}))` 也照样绿（`inactive`
                // 这个局部变量名仍出现在函数体里）——前提锁必须钉住"解不开 ⇒ 拒绝"这
                // 一整支，而不是钉住一个变量名（⑳ 的同一课：正向锚点要落在被真正执行
                // 的那一段）。
                concat!(
                    "let Ok(binding) = serde_json::from_str::<Acce",
                    "ssBinding>(&at_json) else { return Ok(inact",
                    "ive); }"
                ),
                "inactive",
            ),
            (
                "pub async fn userinfo",
                concat!("serde_json::from_str(&raw).map_err(|_| ", "invalid())?"),
                "invalid_request",
            ),
            (
                "async fn token_refresh",
                concat!(
                    "serde_json::from_str(&binding_json).map_err(|_| OidcError::new(",
                    "\"invalid_grant\"",
                    ","
                ),
                "rt_invalid",
            ),
        ];
        let src = crate::common::prod_scan::prod_file(
            "src/service/sso_service.rs",
            &crate::common::prod_scan::Scan::default(),
        )
        .text();
        let mut proven = 0usize;
        for (signature, shape, reject) in cases {
            let body = crate::common::prod_scan::fn_body(&src, signature)
                .unwrap_or_else(|| panic!("{signature} 取不到函数体 ⇒ 改名，本锁输入已坏"));
            let squashed = squash(&body);
            assert!(
                squashed.contains(&squash(shape)) && body.contains(reject),
                "{signature} 的『解不开 ⇒ 拒绝』这一支（{shape} → {reject}）不见了 ⇒ \
                 『判不了的绑定不删也没关系』这条前提不再成立，必须重新裁决（见本模块文档）"
            );
            proven += 1;
        }
        assert_eq!(proven, 3, "三条消费路径必须全部被证明，缺一即盲区");
    }

    /// 从**已归一视图**（注释与字符串已被折白，见 `prod_scan::masked_body_source`）里
    /// 派生"批量读调用点"，逐点检查它的失败臂有没有记档。
    ///
    /// 返回 `(派生到的腿数, [(调用点字节偏移, 缺口原因)])`。腿数与缺口分开返回，是因为
    /// "一条腿都没派生到"与"四条腿都记了档"在只返回缺口的报告里逐字节同形（⑥）——
    /// 调用方必须拿腿数做面自证。
    ///
    /// 只认本仓这一种真实形态：
    /// `let x = match store.<scan|get_many>(..).await { Ok(..) => .., Err(e) => { .. } }`。
    /// 形态换了（找不到臂块 / 没有 `Err` 臂）**也产出缺口**而不是静默放行：方向一律取
    /// "宁可多问一句"，不得把"我没看懂这段"读成"这里没有失败臂"。
    ///
    /// 已知边界（按实登记）：本函数只管 **SharedStore 批量读**（一次拿一批、任一失败整段
    /// 没有数据）这一族；单键读（`get` / `set_nx_ex`）的结局另走 `BindingRead` 三档，
    /// 由上面的 `binding_reads_go_through_the_channel_and_never_fold_unreadable` 钉。
    fn batch_leg_gaps(masked: &str) -> (usize, Vec<(usize, &'static str)>) {
        let mut legs = 0usize;
        let mut gaps = Vec::new();
        for token in [".scan(", ".get_many("] {
            let mut from = 0usize;
            while let Some(off) = masked[from..].find(token) {
                let at = from + off;
                legs += 1;
                from = at + token.len();
                // 调用点后第一个配平的 `{…}` 就是 match 的臂块；中途遇 `;` ⇒ 不是这一族
                let Some((bstart, bend)) = match_block_span(masked, from) else {
                    gaps.push((
                        at,
                        "调用点之后找不到配平的 match 臂块（形状换了，本锁的派生要重新对账）",
                    ));
                    continue;
                };
                let Some((_, arm_body)) = top_level_err_arm(masked, bstart, bend) else {
                    gaps.push((at, "臂块里没有顶层 `Err(..)` 臂 ⇒ 失败路径无处记档"));
                    continue;
                };
                let arm = &masked[arm_body.0..arm_body.1];
                if !arm.contains(BATCH_RECORD_NEEDLE) {
                    gaps.push((at, "失败臂只留日志、没记档（b156 改造前的形状）"));
                }
            }
        }
        (legs, gaps)
    }

    /// 记档调用的字面量。**必须拼出来**：本文件同时在"被审对象"的位置上写着这个函数名
    /// （`pub fn record_batch_read_failure` 的定义与被剔除的那份采集面），写成连续字面量
    /// 会让"整段删除记档调用"这一支被自身源码洗绿（㉔）。
    const BATCH_RECORD_NEEDLE: &str = concat!("record_batch_read", "_failure(");

    /// 从 `from` 起找第一个配平的花括号块，返回**内容**区间（不含左右括号）。
    /// 中途遇到 `;`（语句在臂块之前就结束）或不配平 ⇒ `None`。字符串字面量内的括号不参与。
    fn match_block_span(text: &str, from: usize) -> Option<(usize, usize)> {
        let b = text.as_bytes();
        let mut i = from;
        while i < b.len() {
            match b[i] {
                b'"' => {
                    i = skip_string(b, i + 1)?;
                }
                b';' => return None,
                b'{' => {
                    let mut depth = 0i32;
                    let mut j = i;
                    while j < b.len() {
                        match b[j] {
                            b'"' => j = skip_string(b, j + 1)?,
                            b'{' => {
                                depth += 1;
                                j += 1;
                            }
                            b'}' => {
                                depth -= 1;
                                if depth == 0 {
                                    return Some((i + 1, j));
                                }
                                j += 1;
                            }
                            _ => j += 1,
                        }
                    }
                    return None;
                }
                _ => i += 1,
            }
        }
        None
    }

    /// 跳过一个字符串字面量的**结尾引号之后**；未闭合 ⇒ `None`（输入坏了）。
    fn skip_string(b: &[u8], mut i: usize) -> Option<usize> {
        let mut escaped = false;
        while i < b.len() {
            if escaped {
                escaped = false;
            } else if b[i] == b'\\' {
                escaped = true;
            } else if b[i] == b'"' {
                return Some(i + 1);
            }
            i += 1;
        }
        None
    }

    /// 在臂块内容区间里按"相对深度 0 的逗号"切臂，返回第一支模式以 `Err` 开头的臂
    /// `(模式区间, 体区间)`。没有 ⇒ `None`。
    fn top_level_err_arm(
        text: &str,
        start: usize,
        end: usize,
    ) -> Option<((usize, usize), (usize, usize))> {
        let b = text.as_bytes();
        let mut depth = 0i32;
        let mut arm_start = start;
        let mut i = start;
        let mut arms: Vec<(usize, usize)> = Vec::new();
        while i < end {
            match b[i] {
                b'"' => i = skip_string(b, i + 1)?,
                b'(' | b'[' | b'{' => {
                    depth += 1;
                    i += 1;
                }
                b')' | b']' | b'}' => {
                    depth -= 1;
                    i += 1;
                }
                b',' if depth == 0 => {
                    arms.push((arm_start, i));
                    arm_start = i + 1;
                    i += 1;
                }
                _ => i += 1,
            }
        }
        arms.push((arm_start, end));
        for (a, c) in arms {
            // 臂内的 `=>` 也必须落在相对深度 0（`Err(e) => { … }` 的体里再出现 `=>` 不算）
            let Some(fat) = find_fat_arrow(text, a, c) else {
                continue;
            };
            if text[a..fat].trim_start().starts_with("Err") {
                return Some(((a, fat), (fat + 2, c)));
            }
        }
        None
    }

    fn find_fat_arrow(text: &str, start: usize, end: usize) -> Option<usize> {
        let b = text.as_bytes();
        let mut depth = 0i32;
        let mut i = start;
        while i < end {
            match b[i] {
                b'"' => i = skip_string(b, i + 1)?,
                b'(' | b'[' | b'{' => {
                    depth += 1;
                    i += 1;
                }
                b')' | b']' | b'}' => {
                    depth -= 1;
                    i += 1;
                }
                b'=' if depth == 0 && i + 1 < end && b[i + 1] == b'>' => return Some(i),
                _ => i += 1,
            }
        }
        None
    }

    /// 字节偏移 → 行号（掩码视图与原文**等长**，所以偏移可以直接映射回原文行）。
    fn line_of(text: &str, at: usize) -> usize {
        text[..at.min(text.len())]
            .bytes()
            .filter(|c| *c == b'\n')
            .count()
            + 1
    }

    /// 从原文取一段可展示的错误串（按字符边界收缩，中文注释/字符串不得把切片崩在半字符上）。
    fn excerpt(text: &str, at: usize) -> String {
        let line_start = text[..at.min(text.len())]
            .rfind('\n')
            .map(|o| o + 1)
            .unwrap_or(0);
        let line_end = text[line_start..]
            .find('\n')
            .map(|o| line_start + o)
            .unwrap_or(text.len());
        let mut s = text[line_start..line_end].trim().to_string();
        if s.chars().count() > 96 {
            s = s.chars().take(96).collect();
            s.push('…');
        }
        s
    }

    /// **每条可能失败的批量读，它的失败臂都必须记一档**（66(c)：接线反查要计数，
    /// 不要"存在过一次"）。
    ///
    /// 立项形状：`revoke_tenant_sessions` 有 **四** 条批量读腿（`SCAN online:*`、
    /// `MGET online`、`SCAN sso:rt:*`、`MGET sso:rt`），前一条 [`every_site_variant_is_wired_in_production_code`]
    /// 只证明"每个 `Site` 变体在采集面里被用过"——把 `MGET` 那两条的记档删掉，`Site::TenantKick*`
    /// 仍然各被用到一次，那条锁**照常绿**，而屏上的症状回到"这一段枚举失败与那一整段本来就
    /// 没有会话"同形（⑮ 的反面：接了线不等于接全）。本锁因此按**调用点派生**要判的对象，
    /// 而不是记一个数字：新增一条批量读会自动进面，少一条腿会体现在派生到的腿数上。
    #[test]
    fn batch_read_failures_are_recorded_at_every_leg() {
        let src = crate::common::prod_scan::prod_file(
            "src/service/sys_tenant_service.rs",
            &crate::common::prod_scan::Scan::default(),
        )
        .text();
        let body = crate::common::prod_scan::fn_body(&src, "pub async fn revoke_tenant_sessions")
            .unwrap_or_else(|| {
                panic!("取不到 `revoke_tenant_sessions` 的函数体 ⇒ 改名，本锁输入已坏")
            });
        // 判定读掩码、展示取原文（⑯(a)）：字符串字面量里的记档调用不得把缺口洗绿。
        let masked = crate::common::prod_scan::masked_body_source(&body);
        assert_eq!(
            masked.len(),
            body.len(),
            "掩码必须等长，否则行号映射不成立（⑬）"
        );
        // 函数体是视图里的**一段** ⇒ 段内行号 ≠ 文件行号。直接把段内行号打出来，人就会
        // 去翻文件的另一行（68(j) 那一课：实测报 703、真身 808）。视图按 `Comments::Blank`
        // 归一 ⇒ 视图行号与文件行号逐行相等，所以"体在视图里的起始行"就是它的文件起始行。
        let base_line = {
            let body_at = src.find(body.as_str()).unwrap_or_else(|| {
                panic!("函数体在它所属的视图里找不到 ⇒ 取体与视图两侧对不上，本锁输入已坏")
            });
            src[..body_at].bytes().filter(|c| *c == b'\n').count() + 1
        };
        let (legs, gaps) = batch_leg_gaps(&masked);
        // 面自证：派生确实跑起来了（一条腿都没派生到，与"全部记档"在报告里同形，⑥）
        assert!(
            legs >= 4,
            "本函数体里派生到的批量读腿数 = {legs} ⇒ 采集锚或形态已变，本锁不再约束任何站点：\
             要么批量读的调用写法换了（把新形态加进 batch_leg_gaps 的 token 表），\
             要么这一族的腿被整段删掉（那就撤掉本锁并重新裁决记档面），不得留着空转"
        );
        assert!(
            gaps.is_empty(),
            "有 {}/{} 条批量读失败臂没有记档 ⇒ 存储抖动又只剩一句日志（⑮）：{}",
            gaps.len(),
            legs,
            gaps.iter()
                .map(|(at, why)| {
                    format!(
                        "第 {} 行【{}】：{}",
                        base_line + line_of(&body, *at) - 1,
                        excerpt(&body, *at),
                        why
                    )
                })
                .collect::<Vec<_>>()
                .join("\n")
        );
    }

    /// 上一条判据的**合成双向**：三个相反方向（多记 / 少记 / 形状换了）各自必须
    /// 落在自己的那一支上，否则真实树那把绿着死。
    #[test]
    fn batch_leg_gap_detector_is_falsifiable() {
        let needle = BATCH_RECORD_NEEDLE;
        let leg = |token: &str, record: bool| -> String {
            let rec = if record {
                format!("            {needle}Site::TenantKickOnline);\n")
            } else {
                String::new()
            };
            format!(
                "async fn f(s: &Store) {{\n\
                 \x20   let keys = match s.{token}(\"online:*\", None).await {{\n\
                 \x20       Ok(k) => k,\n\
                 \x20       Err(e) => {{\n{rec}\
                 \x20           Vec::new()\n\
                 \x20       }}\n\
                 \x20   }};\n\
                 }}\n"
            )
        };
        // ① 合规：单腿有记档 ⇒ 腿数 1、缺口 0
        let one_ok = masked_of(&leg("scan", true));
        let (legs, gaps) = batch_leg_gaps(&one_ok);
        assert_eq!(
            (legs, gaps.len()),
            (1, 0),
            "合规夹具必须被放行，否则上面的锁是恒红"
        );
        // ② 摘掉记档（b156 之前的形状）⇒ 恰 1 条缺口，且原因点名"只留日志"
        let one_bad = masked_of(&leg("scan", false));
        let (legs2, gaps2) = batch_leg_gaps(&one_bad);
        assert_eq!((legs2, gaps2.len()), (1, 1), "摘掉记档必须被抓（正控）");
        assert!(
            gaps2[0].1.contains("没记档"),
            "缺口原因必须指到真实那一支，实测 {:?}",
            gaps2[0].1
        );
        // ③ 四条腿全在、只缺一半 ⇒ 恰 2 条缺口（"存在过一次"不得满足判据，66(c)）
        let four = masked_of(&format!(
            "{}{}{}",
            leg("scan", true),
            leg("get_many", false),
            leg("scan", false)
        ));
        let (legs4, gaps4) = batch_leg_gaps(&four);
        assert_eq!(
            (legs4, gaps4.len()),
            (3, 2),
            "逐臂判：三条腿里缺的两条都要点名"
        );
        // ④ 没有 `Err` 臂（失败路径整个不存在）⇒ 判缺口而不是判"没有批量读"
        let no_arm = masked_of(
            "async fn f(s: &Store) {\n    let keys = match s.scan(\"online:*\", None).await { Ok(k) => k };\n}\n",
        );
        let (legs5, gaps5) = batch_leg_gaps(&no_arm);
        assert_eq!((legs5, gaps5.len()), (1, 1), "没有失败臂同样必须报");
        assert!(
            gaps5[0].1.contains("Err"),
            "原因必须点名是哪一支坏了：{}",
            gaps5[0].1
        );
        // ⑤ 语句在臂块之前结束（形状不认识的写法）⇒ 报"派生要重新对账"而不是静默
        let no_block = masked_of(
            "async fn f(s: &Store) {\n    let keys = s.scan(\"online:*\", None).await;\n}\n",
        );
        let (legs6, gaps6) = batch_leg_gaps(&no_block);
        assert_eq!(
            (legs6, gaps6.len()),
            (1, 1),
            "找不到臂块必须响亮失败，不得读成\"没有失败臂\""
        );
        // ⑥ 记档调用只活在**注释**里 ⇒ 仍必须报（刀口不得被注释文本满足，㉓）
        let comment_only = masked_of(&format!(
            "async fn f(s: &Store) {{\n\
             \x20   let keys = match s.scan(\"online:*\", None).await {{\n\
             \x20       Ok(k) => k,\n\
             \x20       Err(e) => {{\n\
             \x20           // {needle}Site::TenantKickOnline);\n\
             \x20           Vec::new()\n\
             \x20       }}\n\
             \x20   }};\n\
             }}\n"
        ));
        let (legs7, gaps7) = batch_leg_gaps(&comment_only);
        assert_eq!(
            (legs7, gaps7.len()),
            (1, 1),
            "注释里提一句记档不算接了线（㉓）"
        );
        // ⑦ 记档调用只活在**字符串**里 ⇒ 同样必须报（⑯(a)：判定读掩码）
        let string_only = masked_of(&format!(
            "async fn f(s: &Store) {{\n\
             \x20   let keys = match s.scan(\"online:*\", None).await {{\n\
             \x20       Ok(k) => k,\n\
             \x20       Err(e) => {{\n\
             \x20           log(\"{needle}Site::TenantKickOnline\");\n\
             \x20           Vec::new()\n\
             \x20       }}\n\
             \x20   }};\n\
             }}\n"
        ));
        let (legs8, gaps8) = batch_leg_gaps(&string_only);
        assert_eq!(
            (legs8, gaps8.len()),
            (1, 1),
            "字符串里的调用不算记档（掩码这一维承重）"
        );
        // ⑧ 反证：掩码**不**剥落的裸调用必须被认成合规（否则 ⑦ 是假绿——它抓的
        // 可能只是"字符串一律被折白"这一实现细节，而不是"臂里没有裸调用"）
        let bare_in_code = masked_of(&leg("scan", true));
        assert!(
            bare_in_code.contains(needle),
            "合规夹具经过掩码后必须仍看得见那枚调用，否则上面三条对账没有意义（⑥）"
        );
    }

    /// 合成夹具走的必须与真实树走的**同一份**掩码实现（㉓：夹具的形状要等于产出形状）。
    fn masked_of(raw: &str) -> String {
        crate::common::prod_scan::masked_body_source(raw)
    }
}
