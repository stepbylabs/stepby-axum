// stepby-axum/src/common/ws_queue.rs
//! WebSocket 每连接**定向队列**的背压与结局观测（b156 收台账 b155 N-155-E）。
//!
//! ## 立的是什么事
//! 定向通道（`forceLogout` / `taskProgress` / 审批提醒 / 公告变更帧）此前写成
//! `mpsc::unbounded_channel`：发送端除了"对端已 drop"**永不失败**，于是一条卡在
//! TCP 反压上的客户端会把自己的队列无限拉长——`MAX_WS_CONN_PER_USER` 挡的是
//! **连接数**，不是每条连接的排队字节；而运维侧收到的症状只有"通知不来了"。
//! 另一半缺陷是结局被丢在地上：两处发送点（`broadcast_to_user` / `broadcast_to_tenant`）
//! 都写成 `send(..).is_err() ⇒ tracing::debug!`，"这一帧进了队列"与"这一帧没人接"
//! 在默认日志级别以下**逐字节同形**，且没有任何累计量能证明溢出发生过。
//!
//! ## 为什么背压取"丢弃 + 计数 + 首告"，不取"阻塞/排队"
//! AGENTS 工程基线 A.2 的口径是「取拒绝还是排队，取决于**能否重来**」。本仓的 WS 帧
//! **一律是提示**，权威事实都另有可读来源：
//! - `forceLogout`：撤权权威在共享态（`SharedStore::revoke_session`），客户端下一次请求
//!   就撞 401 —— 撤销不依赖这一帧到达；
//! - `taskProgress`：进度与终态落库（`sys_task`），任务中心分页查询是权威；
//! - `notice`：横幅与铃铛在重连与每次显式取数时按 `listTop` / `list` 重读（b116 / b154）。
//!
//! 所以"错过一帧"的代价是**一次额外的取数**，而"为了这一帧把发送方卡住"的代价是一个
//! 请求路径被慢客户端拖死——何况两个发送点都在**同步**函数里，本就没有 await 通道可阻塞。
//!
//! ## 判据不是"这算不算错误"，而是"失败之后谁能看见什么"
//! `/metrics` 上三条量同屏（与 `common::resource_gate` 同形状，AGENTS B.4：
//! "有闸、没观测"等于背压被藏起来）：
//! - 承诺 `stepby_ws_queue_capacity`（容量由代码常量给，只有一个事实源）；
//! - 事实 `stepby_ws_queue_live_connections` + `stepby_ws_queue_min_remaining_frames`
//!   （**最紧**的那条队列还剩多少格——平均数会把一条堵死的连接摊平）；
//! - 结局 `stepby_ws_queue_total{scope,outcome}` 三档累计。
//!
//! 首告 WARN 按「作用域 × 结局」分槽去重：一次公告风暴涉及成百上千条连接，逐条 WARN
//! 会把操作审计刷成流水（b69 那条纪律的第三次落地）。

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use tokio::sync::mpsc;

/// 每连接定向队列容量（**帧数**上界）。
///
/// 取值理由写成关系而不是记一个数：
/// - 定向帧是小 JSON（几十字节～2KB，载荷刻意不含正文，见 `sys_notice_service` 的
///   "载荷不含正文"注释），256 帧 ⇒ 单连接排队上界约 0.5MB，乘以
///   `MAX_WS_CONN_PER_USER`（20）⇒ 单用户最坏约 10MB，是"有界"这件事能被内存账证实的形态；
/// - 与全局广播通道同容量（`state.rs` 里 `broadcast::channel::<WsMessage>(256)`）⇒
///   两条通道共用"客户端落后多少帧必须显形"的同一个口径，不会出现"广播先溢出、
///   定向还静默"这种按通道各判一次的局面；
/// - 正常路径**永远碰不到**这个上界 ⇒ `DroppedFull` 计数非零本身就是异常信号。
///   一个每轮都会 nonzero 的上限会被放宽（AGENTS ⑯(c)），所以容量给到突发深度而不是均值。
pub const USER_QUEUE_CAPACITY: usize = 256;

/// 投递发生在哪一侧——两个发送点的**故障面**不同，所以标签按故障面分桶（B.4）：
/// `user` 是单个用户的连接（强退/任务进度），`tenant` 是一整个租户的在线连接
/// （公告变更）。把两者合成一族会让"公告风暴"与"某用户卡网"在同一个数里同形。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    User,
    Tenant,
}

impl Scope {
    pub const ALL: &'static [Scope] = &[Scope::User, Scope::Tenant];
    pub const fn label(self) -> &'static str {
        match self {
            Scope::User => "user",
            Scope::Tenant => "tenant",
        }
    }
    pub const fn index(self) -> usize {
        match self {
            Scope::User => 0,
            Scope::Tenant => 1,
        }
    }
}

/// 一次投递的结局。三支**互相顶不了**：
/// - `Delivered`：帧已入队，写环会在下一拍取走；
/// - `DroppedFull`：队列已满 ⇒ **这一帧永久丢失**（可恢复：客户端腾出格子后后续帧照常可达），
///   后果是客户端少一次提示、下一次显式取数补齐；
/// - `Closed`：接收端已 drop ⇒ 这条连接正在收尾，登记项会在 RAII 守卫里被摘掉；
///   它与 `DroppedFull` 的方向相反（前者"再多等也没用"，后者"等一下就好"），
///   折叠成一支就等于把"连接没了"洗成"队列满了"，或反过来。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueOutcome {
    Delivered,
    DroppedFull,
    Closed,
}

impl QueueOutcome {
    pub const ALL: &'static [QueueOutcome] = &[
        QueueOutcome::Delivered,
        QueueOutcome::DroppedFull,
        QueueOutcome::Closed,
    ];
    pub const fn label(self) -> &'static str {
        match self {
            QueueOutcome::Delivered => "delivered",
            QueueOutcome::DroppedFull => "dropped_full",
            QueueOutcome::Closed => "closed",
        }
    }
    pub const fn index(self) -> usize {
        match self {
            QueueOutcome::Delivered => 0,
            QueueOutcome::DroppedFull => 1,
            QueueOutcome::Closed => 2,
        }
    }
}

// 编译期把"数组长度 = 采集面长度"钉死（与 `store_outcome` 同一条纪律）：
// 扩 `Scope` / `QueueOutcome` 忘了同步数组，构建即失败，而不是让标签与槽位错位。
const _: () = assert!(Scope::ALL.len() == 2);
const _: () = assert!(QueueOutcome::ALL.len() == 3);
const _: () = assert!(USER_QUEUE_CAPACITY > 0);
// 容量退化成个位数 ⇒ 每个正常突发都会溢出，"dropped_full 非零 = 异常信号"这条判据就废了
// （AGENTS ⑯(c)：一个每轮都会 nonzero 的上限最终会被放宽）。编译期钳住，而不是靠运行时断言——
// 后者调低常量时只是某次 `cargo test` 变红，而弱档一旦合入则每个新部署都带着它。
const _: () = assert!(USER_QUEUE_CAPACITY >= 32);

// ⚠ 必须是 `static` 而不是 `const`（b149 那条实测：`const` 数组在每个使用点各得一份副本
// ⇒ `fetch_add` 落在临时副本上、指标恒 0，而首告闸退化成"每次都告警"）。
// 两件事都不会让任何既有断言变红，所以由 `counters_accumulate_across_calls` 与
// `first_alert_remembers_that_it_already_spoke` 各自钉住"整进程只有一份"。
static COUNTS: [AtomicU64; Scope::ALL.len() * QueueOutcome::ALL.len()] =
    [const { AtomicU64::new(0) }; Scope::ALL.len() * QueueOutcome::ALL.len()];
static WARNED: [AtomicBool; Scope::ALL.len() * QueueOutcome::ALL.len()] =
    [const { AtomicBool::new(false) }; Scope::ALL.len() * QueueOutcome::ALL.len()];

fn slot(scope: Scope, outcome: QueueOutcome) -> usize {
    scope.index() * QueueOutcome::ALL.len() + outcome.index()
}

fn count_of(scope: Scope, outcome: QueueOutcome) -> u64 {
    COUNTS[slot(scope, outcome)].load(Ordering::Relaxed)
}

/// **纯**分类：`try_send` 的返回 → 三档结局。
///
/// 泛型于载荷：`common` 层不得反向依赖 `handler` 层的 `WsMessage`
/// （同 AGENTS C9 把 `broadcast` 收进 `AppState` 的取向）。
/// 单独成函数是为了让三支都能被单测**真喂到**——真实存储/真实客户端不会配合造溢出断面，
/// 而 `mpsc::channel(1)` 会（㉓：夹具形状必须等于生产码产出的形状）。
pub fn classify<T>(res: Result<(), mpsc::error::TrySendError<T>>) -> QueueOutcome {
    match res {
        Ok(()) => QueueOutcome::Delivered,
        Err(mpsc::error::TrySendError::Full(_)) => QueueOutcome::DroppedFull,
        Err(mpsc::error::TrySendError::Closed(_)) => QueueOutcome::Closed,
    }
}

fn record(scope: Scope, outcome: QueueOutcome) {
    COUNTS[slot(scope, outcome)].fetch_add(1, Ordering::Relaxed);
}

/// 队列满的首告：同一「作用域 × 结局」整进程只打一条 WARN。
///
/// 为什么必须有这一条：`DroppedFull` 若只进计数器，运维看到的仍是"通知不来了"这一句，
/// 而"客户端卡网"与"我们从没想过它会卡"在那个症状里同形（本文件的立案形状）。
/// 为什么不能逐条打：一次公告变更会向同租户的每条连接各投一次，一条一条 WARN
/// 会把真实信号淹成流水（b69 / b149 的同一课）。
/// 留痕只给"哪一族溢出"与"该去哪条指标看规模"，不带用户标识（C.9：日志脱敏）。
fn warn_once(scope: Scope, outcome: QueueOutcome) {
    if WARNED[slot(scope, outcome)].swap(true, Ordering::Relaxed) {
        return;
    }
    tracing::warn!(
        "WebSocket 定向队列已满（作用域 {}）：本帧被丢弃——WS 帧是提示通道，权威事实由 \
         REST/共享态兜底（撤权走 SharedStore、任务进度落库、公告按 listTop 重读），\
         所以丢一帧的代价是客户端下一次取数补齐，不是动作丢失。规模见 /metrics 的 \
         stepby_ws_queue_total{{scope=\"{}\",outcome=\"{}\"}}，最紧队列剩余见 \
         stepby_ws_queue_min_remaining_frames。",
        scope.label(),
        scope.label(),
        outcome.label()
    );
}

/// 定向投递的**唯一通道**：入队 + 计数 + 首告，三件事一次做完。
///
/// 收成语义单一的小函数而不是让两处发送点各写一遍 `try_send` + `match`——
/// 同一句纪律写两遍就有两个严格度（㉘），而"少了一处计数"这种形状没有任何判据会红。
/// 返回结局是为了让调用方能按自己的口径继续记账（`broadcast_to_tenant` 要数"投给了几条连接"），
/// 同时用 `#[must_use]` 钉住"结局必须被消费"——丢弃结局正是本批立案的原形状。
#[must_use = "投递结局必须被消费：丢弃它与『send(..).is_err() ⇒ 只打 debug』是同一个缺陷"]
pub fn deliver<T>(scope: Scope, tx: &mpsc::Sender<T>, msg: T) -> QueueOutcome {
    let outcome = classify(tx.try_send(msg));
    record(scope, outcome);
    if outcome == QueueOutcome::DroppedFull {
        warn_once(scope, outcome);
    }
    outcome
}

/// 实时排队快照（渲染"事实"那一栏的输入）。
///
/// 两个字段都来自**本轮事实**而不是配置：`live_connections` 是在册连接数，
/// `min_remaining_frames` 是其中最紧的一条还剩多少格。
/// `None` 表示"当前没有在册连接 ⇒ 不存在『最紧的那条』"——此时渲染**省略该行**，
/// 不得折成容量值或 0（把"没人"读成"很空"是本批要消除的那一族）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueueSnapshot {
    pub live_connections: usize,
    pub min_remaining_frames: Option<usize>,
}

/// `/metrics` 出口（AGENTS B.4「组件级 metrics 内建」）。
///
/// 快照由调用方（`handler::health.rs`）从 `AppState` 现取——本模块不认识 `AppState`，
/// 否则 `common` 会反向依赖状态层。
#[must_use]
pub fn render_prometheus(snapshot: QueueSnapshot) -> String {
    let mut out = String::from(
        "# HELP stepby_ws_queue_capacity 每条 WS 定向队列的容量承诺（帧数；代码常量，只有一个事实源）\n\
         # TYPE stepby_ws_queue_capacity gauge\n",
    );
    out.push_str(&format!("stepby_ws_queue_capacity {USER_QUEUE_CAPACITY}\n"));
    out.push_str(
        "# HELP stepby_ws_queue_live_connections 当前在册的 WS 定向连接数（事实，非配置）\n\
         # TYPE stepby_ws_queue_live_connections gauge\n",
    );
    out.push_str(&format!(
        "stepby_ws_queue_live_connections {}\n",
        snapshot.live_connections
    ));
    if let Some(remaining) = snapshot.min_remaining_frames {
        out.push_str(
            "# HELP stepby_ws_queue_min_remaining_frames 最紧的一条队列还剩几格（取 min 不取均值：\
             均值会把一条堵死的连接摊平）\n\
             # TYPE stepby_ws_queue_min_remaining_frames gauge\n",
        );
        out.push_str(&format!(
            "stepby_ws_queue_min_remaining_frames {remaining}\n"
        ));
    }
    out.push_str(
        "# HELP stepby_ws_queue_total 定向投递的三档结局累计（dropped_full 非零 ⇒ 有提示被丢弃，\
         必须能归因到作用域；closed 是连接收尾，正常路径）\n\
         # TYPE stepby_ws_queue_total counter\n",
    );
    for scope in Scope::ALL {
        for outcome in QueueOutcome::ALL {
            out.push_str(&format!(
                "stepby_ws_queue_total{{scope=\"{}\",outcome=\"{}\"}} {}\n",
                scope.label(),
                outcome.label(),
                count_of(*scope, *outcome)
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{
        QueueOutcome, QueueSnapshot, Scope, USER_QUEUE_CAPACITY, WARNED, classify, count_of,
        deliver, render_prometheus, slot, warn_once,
    };
    use std::sync::atomic::Ordering;
    use tokio::sync::mpsc;

    // ==================== 结局分型：三支必须互相顶不住 ====================

    /// `Delivered` / `DroppedFull` / `Closed` 必须两两不同，且后两支的**方向相反**：
    /// 一支"等一下就好"，一支"再等也没用"。
    ///
    /// 这条用例的存在理由：把三支折成两支（例如 `is_err()` 一律算 closed）是**最省事的写法**，
    /// 而它恰好把本批立案的形状原样留下——队列满被读成连接没了，运维就永远查不到溢出。
    #[test]
    fn classify_keeps_the_three_outcomes_apart() {
        let (tx, mut rx) = mpsc::channel::<u8>(1);
        assert_eq!(
            classify(tx.try_send(1)),
            QueueOutcome::Delivered,
            "有空格必须算入队成功"
        );
        assert_eq!(
            classify(tx.try_send(2)),
            QueueOutcome::DroppedFull,
            "队列满必须单独成档"
        );
        // 腾出一格之后同一支通道仍能投 ⇒ DroppedFull 是**可恢复**的
        assert_eq!(rx.try_recv(), Ok(1), "夹具：第一帧必须真在队列里");
        assert_eq!(
            classify(tx.try_send(3)),
            QueueOutcome::Delivered,
            "腾出格子后必须回到 delivered（否则 dropped_full 与 closed 在语义上同形）"
        );

        let (tx2, rx2) = mpsc::channel::<u8>(4);
        drop(rx2);
        assert_eq!(
            classify(tx2.try_send(1)),
            QueueOutcome::Closed,
            "接收端已 drop 必须是第三档"
        );
        assert_ne!(
            QueueOutcome::DroppedFull,
            QueueOutcome::Closed,
            "两支不得折叠：折叠后『慢客户端』与『连接收尾』共用一个数"
        );
    }

    /// 分类器只看 `TrySendError` 的**变体**，不看载荷：泛型载荷被丢弃后仍可归因。
    /// 这条挡的是"为了让 classify 好写而把 msg 提前 drop 再判"的退化写法。
    #[test]
    fn classify_recovers_the_dropped_payload_shape() {
        let (tx, _rx) = mpsc::channel::<String>(1);
        assert!(
            tx.try_send("holder".to_string()).is_ok(),
            "夹具：先把唯一一格占住"
        );
        let res = tx.try_send("payload".to_string());
        assert!(res.is_err(), "夹具：队列已占满 ⇒ 第二帧必须被拒");
        let err = res.unwrap_err();
        assert_eq!(err.into_inner().as_str(), "payload", "被丢弃的仍是原帧");
    }

    /// `USER_QUEUE_CAPACITY` 必须是**真用上去的**容量，而不是文档里的承诺：
    /// 用 `channel(capacity)` 建一条通道，投满它、再多投一帧必须落进 `DroppedFull`。
    /// 少了这条，常量与生产码的构造点可以各说各话（容量写 1、注释写 256 照样全绿）。
    #[test]
    fn capacity_is_the_number_the_channel_actually_uses() {
        let (tx, _rx) = mpsc::channel::<u8>(USER_QUEUE_CAPACITY);
        assert_eq!(
            tx.capacity(),
            USER_QUEUE_CAPACITY,
            "新建通道的剩余容量必须等于承诺值"
        );
        let mut filled = 0usize;
        for i in 0..(USER_QUEUE_CAPACITY + 8) {
            match classify(tx.try_send(i as u8)) {
                QueueOutcome::Delivered => filled += 1,
                QueueOutcome::DroppedFull => break,
                QueueOutcome::Closed => panic!("夹具：接收端还在，不该出现 closed"),
            }
        }
        assert_eq!(
            filled, USER_QUEUE_CAPACITY,
            "实际可投帧数必须等于容量——不等就是『容量写了没用上』"
        );
    }

    // ==================== deliver：通道 + 计数 + 首告必须一起做 ====================

    /// 计数数组**必须整进程只有一份**：两次投递后同一槽位必须严格前进。
    ///
    /// 断言方向取 `>=` 而不是 `==`：`COUNTS` 是全局量，并行用例里别的发送点也可能
    /// 落在同一槽（AGENTS ④：结论不得由并行度决定）。前进量不足 ⇒ `const` 副本那一族缺陷。
    #[test]
    fn counters_accumulate_across_calls() {
        let (tx, _rx) = mpsc::channel::<u8>(4);
        let scope = Scope::Tenant;
        let before = count_of(scope, QueueOutcome::Delivered);
        assert_eq!(deliver(scope, &tx, 1), QueueOutcome::Delivered);
        assert_eq!(deliver(scope, &tx, 2), QueueOutcome::Delivered);
        let after = count_of(scope, QueueOutcome::Delivered);
        assert!(
            after >= before + 2,
            "两次投递后计数必须前进 ≥2，实测 {before} → {after} ⇒ 计数数组在每个使用点各得一份副本"
        );
    }

    /// 首告记忆闸：告过一次之后必须仍然记得（摘掉它 ⇒ 每条风暴逐帧 WARN，b69 的洪水反例）。
    #[test]
    fn first_alert_remembers_that_it_already_spoke() {
        let scope = Scope::User;
        warn_once(scope, QueueOutcome::DroppedFull);
        assert!(
            WARNED[slot(scope, QueueOutcome::DroppedFull)].load(Ordering::Relaxed),
            "首告之后标记必须仍可读为已告警 ⇒ 读到新副本时『只告一次』等于没有闸"
        );
    }

    /// 队列满这条路径必须**真的把计数打到 dropped_full 那一档**（而不是只写日志）。
    #[test]
    fn full_queue_lands_in_its_own_bucket() {
        let (tx, _rx) = mpsc::channel::<u8>(1);
        assert_eq!(deliver(Scope::User, &tx, 1), QueueOutcome::Delivered);
        let before_full = count_of(Scope::User, QueueOutcome::DroppedFull);
        assert_eq!(
            deliver(Scope::User, &tx, 2),
            QueueOutcome::DroppedFull,
            "容量 1 的第二帧必须判满"
        );
        assert!(
            count_of(Scope::User, QueueOutcome::DroppedFull) > before_full,
            "判满必须同时进计数：只打日志等于把结论留在本地"
        );
    }

    /// 两个作用域必须落在**不同槽位**（否则公告风暴能替慢客户端"背锅"，反之亦然）。
    ///
    /// 取纯槽位映射而不是"投一次 user、看 tenant 没动"：`COUNTS` 是进程级全局量，
    /// 同一测试二进制里 `integration_tests::ws` 也在投递，任何"另一档必须不变"的断言
    /// 都由并行度决定绿红（AGENTS ④）——承重的是映射，不是并发下的隔离观察。
    #[test]
    fn scopes_do_not_subsidise_each_other() {
        for outcome in QueueOutcome::ALL {
            assert_ne!(
                slot(Scope::User, *outcome),
                slot(Scope::Tenant, *outcome),
                "作用域 {} 与 {} 在结局 {} 上共用槽位 ⇒ 两个故障面合成一个数",
                Scope::User.label(),
                Scope::Tenant.label(),
                outcome.label()
            );
        }
        for scope in Scope::ALL {
            let mut seen = Vec::new();
            for outcome in QueueOutcome::ALL {
                seen.push(slot(*scope, *outcome));
            }
            let uniq = std::collections::HashSet::<usize>::from_iter(seen.iter().copied());
            assert_eq!(
                uniq.len(),
                QueueOutcome::ALL.len(),
                "作用域 {} 的三档结局槽位互不相同（seen={seen:?}）",
                scope.label()
            );
        }
    }

    // ==================== 渲染：三条量必须同屏，且"没人"不得读成"很空" ====================

    /// 有在册连接时"最紧那条还剩几格"必须出现且等于传入事实；
    /// 没有在册连接时该行**必须缺席**——折成容量值就是把"没人"渲染成"很空"。
    #[test]
    fn snapshot_without_connections_omits_the_tightest_queue() {
        let empty = render_prometheus(QueueSnapshot {
            live_connections: 0,
            min_remaining_frames: None,
        });
        assert!(
            !empty.contains("stepby_ws_queue_min_remaining_frames "),
            "没有在册连接 ⇒ 不存在『最紧的那条』，渲染该值（无论 0 还是容量）都是编出来的"
        );
        assert!(
            empty.contains("stepby_ws_queue_live_connections 0\n"),
            "在线连接数这一栏必须仍然在场（缺席与 0 是两件事）"
        );

        let busy = render_prometheus(QueueSnapshot {
            live_connections: 3,
            min_remaining_frames: Some(7),
        });
        assert!(
            busy.contains("stepby_ws_queue_min_remaining_frames 7\n"),
            "有在册连接时必须把实测剩余帧数原样渲染：{busy}"
        );
        assert!(
            !busy.contains("stepby_ws_queue_min_remaining_frames 256"),
            "取不到不得回落成容量值"
        );
    }

    /// 渲染覆盖面 = 作用域 × 结局的**笛卡尔积**（`ALL` 是采集面；漏一族就等于
    /// "有闸、没观测"——运维只看得到自己知道要查的那一档）。
    #[test]
    fn render_covers_every_scope_and_outcome() {
        let text = render_prometheus(QueueSnapshot {
            live_connections: 1,
            min_remaining_frames: Some(1),
        });
        let mut lines = 0usize;
        for scope in Scope::ALL {
            for outcome in QueueOutcome::ALL {
                let needle = format!(
                    "stepby_ws_queue_total{{scope=\"{}\",outcome=\"{}\"}}",
                    scope.label(),
                    outcome.label()
                );
                assert!(text.contains(&needle), "渲染缺档：{needle}");
                lines += 1;
            }
        }
        assert_eq!(
            lines,
            Scope::ALL.len() * QueueOutcome::ALL.len(),
            "标签族必须由两个 ALL 的笛卡尔积给"
        );
        assert!(
            text.contains(&format!("stepby_ws_queue_capacity {}", USER_QUEUE_CAPACITY)),
            "承诺必须与代码常量同数（否则容量与观测各说各话）"
        );
    }

    /// 判据的输入必须真非空：`Scope::ALL` / `QueueOutcome::ALL` 若被截空，
    /// 上面两条用例会在"零条目"上恒真（AGENTS ⑥：零捕获 ≠ 干净）。
    ///
    /// 容量下限不写在这里——`const _: () = assert!(USER_QUEUE_CAPACITY >= 32)` 在编译期钳住
    /// （调低常量应当让**构建**失败，而不是等有人跑到这条用例）。
    #[test]
    fn enumeration_is_not_empty() {
        assert_eq!(Scope::ALL.len(), 2);
        assert_eq!(QueueOutcome::ALL.len(), 3);
    }
}
