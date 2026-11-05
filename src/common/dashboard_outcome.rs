// stepby-axum/src/common/dashboard_outcome.rs
//! 工作台/用户统计**读点结局**的单一通道（b156 项 47）。
//!
//! ## 立的是什么事
//! `dashboard_service.rs` 的十三个聚合读点此前一律写成 `.. .await.unwrap_or(0)` /
//! `.ok().and_then(..).unwrap_or((0,0))` / `.all(db).await.unwrap_or_default()`。
//! 于是**一次数据库抖动**在首页上产出的症状是「用户总数 0 / 最近操作日志空表 / 创建趋势
//! 全是 0」——与"这个租户真的没有数据"逐像素同形，而界面、日志、`/metrics` 三层同时全绿
//! （AGENTS ㊷①「失败与没有必须在界面上可区分」在后端产出的断面上；本仓已在
//! b144（`totp` / 部门子树 / 字段权限）、b145（出站错误体）、b154（裸 SQL 解码）
//! 各修过一族，看板这一族从未被照亮）。
//!
//! 更贵的一处是 `count_online_sessions`：Redis `scan` / `get_many` 失败时 `return 0`，
//! 首页于是写着「当前 0 人在线」。这句话对租户管理员的含义是"我们的人都不在线"，
//! 而事实是共享态读不出来（同 AGENTS 铁律「多租户」的读侧断面：读失败不得回退成
//! 「没有这件事」）。
//!
//! ## 为什么是 Option 而不是抛
//! 看板是**多路并发聚合**：一次 `dashboard_stats` 里六条查询互不依赖。让任何一条
//! 失败把整块看板判成 500，等于用"最坏的那一路"绑架其余五路已经读到的事实
//! （用户会看到整页空白，而其中五个数本来是好的）。所以结局做成**逐点**的
//! `Option<T>`：读到的照常给，读不出来的那一格在界面上必须是"取不到"，
//! 由 `handler::common_handler` 原样序列化（`null` ⇔ 从未读到，`0` ⇔ 真的读了是 0）。
//!
//! ## 判据不是"这算不算错误"，而是"失败之后谁能看见什么"
//! `/metrics` 上一条 `stepby_dashboard_read_total{item,outcome}`（AGENTS B.4：
//! 采集面由 `Item::ALL × Outcome::ALL` **派生**渲染，漏一族 = "有通道、没观测"），
//! 加上按站点分槽的首告 WARN（一次数据库抖动会让首页每 30 秒重取一轮，逐条 WARN
//! 会把真实信号刷成流水——b69 那条纪律在同族第三次落地）。
//! 留痕只报**哪个读点**与**为什么**，不带租户/用户标识（C.9），错误串先折叠绝对路径
//! （`local` 档是 SQLite，`DbErr` 串里会带库文件全路径）。

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// 一个读点。标签按**故障面**分桶而不是按代码归属（B.4）：`dash_*` 是工作台首屏，
/// `ustat_*` 是用户统计页，`online_*` 是共享态那一路——三族在同一个首页上同时可见，
/// 合成一个数就会把"数据库慢了"与"Redis 挂了"混成同一句症状。
///
/// 每一支都必须有**生产消费点**（`every_item_variant_is_wired_in_production_code`），
/// 枚举了没人用的变体会让 `/metrics` 渲染出一行恒 0 的档，看起来"有观测"
/// （㉜(a) 的同一形状）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Item {
    /// 工作台：用户总数。
    TotalUsers,
    /// 工作台：本周新增用户数（此前**根本不存在**这个数 ⇒ 前端"本周新增"卡恒显示 0）。
    NewUsersThisWeek,
    /// 工作台：角色总数。
    TotalRoles,
    /// 工作台：启用角色数。
    ActiveRoles,
    /// 工作台：今日登录成败计数（`logininfor_service::daily_stats`）。
    TodayLogins,
    /// 工作台：最近操作日志列表。
    RecentOperLogs,
    /// 工作台：今日异常登录 IP 数。
    AnomalyIps,
    /// 在线数：`SCAN online:*`。
    OnlineScan,
    /// 在线数：`MGET` 会话体。
    OnlineMget,
    /// 用户统计：总数。
    UserStatsTotalUsers,
    /// 用户统计：最近 7 天新增。
    UserStatsNewUsersWeek,
    /// 用户统计：启用数。
    UserStatsActiveUsers,
    /// 用户统计：停用数。
    UserStatsDisabledUsers,
    /// 用户统计：近 30 天创建趋势的原始行集。
    UserStatsCreateTrend,
}

impl Item {
    pub const ALL: &'static [Item] = &[
        Item::TotalUsers,
        Item::NewUsersThisWeek,
        Item::TotalRoles,
        Item::ActiveRoles,
        Item::TodayLogins,
        Item::RecentOperLogs,
        Item::AnomalyIps,
        Item::OnlineScan,
        Item::OnlineMget,
        Item::UserStatsTotalUsers,
        Item::UserStatsNewUsersWeek,
        Item::UserStatsActiveUsers,
        Item::UserStatsDisabledUsers,
        Item::UserStatsCreateTrend,
    ];

    /// `/metrics` 的 `item` 标签值。
    pub const fn label(self) -> &'static str {
        match self {
            Item::TotalUsers => "dash_total_users",
            Item::NewUsersThisWeek => "dash_new_users_week",
            Item::TotalRoles => "dash_total_roles",
            Item::ActiveRoles => "dash_active_roles",
            Item::TodayLogins => "dash_today_logins",
            Item::RecentOperLogs => "dash_recent_oper_logs",
            Item::AnomalyIps => "dash_anomaly_ips",
            Item::OnlineScan => "online_scan",
            Item::OnlineMget => "online_mget",
            Item::UserStatsTotalUsers => "ustat_total_users",
            Item::UserStatsNewUsersWeek => "ustat_new_users_week",
            Item::UserStatsActiveUsers => "ustat_active_users",
            Item::UserStatsDisabledUsers => "ustat_disabled_users",
            Item::UserStatsCreateTrend => "ustat_create_trend",
        }
    }

    /// Rust 标识符名，按 `ALL` 的**下标**逐位对应。
    ///
    /// 单独成表而不是写一遍 `stringify!`：接线反查要拿它拼 `Item::{name}` 去生产码里
    /// 找消费点，而 `stringify!` 在 match 臂里不可枚举。代价是"表与枚举各写一次"，
    /// 所以 `variants_align_with_the_all_face_by_index` 与编译期长度断言同时钉住它。
    ///
    /// 由同一条理由，这一族**不写 `label()` 的逆映射**：反查的输入是标识符，"从源码文本
    /// 取出标签后要能回到 `Item`"在本仓没有消费点；此前那个 `from_label` 只由它自己的
    /// 测试供养（AGENTS ⑮ 的反面：写了没人接 = 没写）。标签唯一的判据留在
    /// `labels_are_unique_non_empty_and_match_the_face` 那条（两条读点共用标签才是本族真会坏的事）。
    pub const VARIANTS: [&'static str; 14] = [
        "TotalUsers",
        "NewUsersThisWeek",
        "TotalRoles",
        "ActiveRoles",
        "TodayLogins",
        "RecentOperLogs",
        "AnomalyIps",
        "OnlineScan",
        "OnlineMget",
        "UserStatsTotalUsers",
        "UserStatsNewUsersWeek",
        "UserStatsActiveUsers",
        "UserStatsDisabledUsers",
        "UserStatsCreateTrend",
    ];

    pub fn variant(self) -> &'static str {
        Item::VARIANTS[self.index()]
    }

    pub fn index(self) -> usize {
        Item::ALL
            .iter()
            .position(|i| *i == self)
            .unwrap_or_else(|| panic!("读点 {self:?} 未进 ALL 采集面"))
    }
}

/// 一次读的结局。两支**互相顶不了**，且方向是本模块存在的全部理由：
/// - `Read`：真的读到了。载荷可以是 `0`、可以是空集合——"读了，答案是没有"；
/// - `Failed`：读不出来。载荷**必须**在界面与指标上缺席，不得折成上两支的任何一种。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Read,
    Failed,
}

impl Outcome {
    pub const ALL: &'static [Outcome] = &[Outcome::Read, Outcome::Failed];
    pub const fn label(self) -> &'static str {
        match self {
            Outcome::Read => "read",
            Outcome::Failed => "failed",
        }
    }
    pub const fn index(self) -> usize {
        match self {
            Outcome::Read => 0,
            Outcome::Failed => 1,
        }
    }
}

// 编译期把"采集面 ↔ 数组 ↔ 表"三者的长度钉死：扩 `Item` 忘了同步 `VARIANTS` 或 `ALL`，
// **构建**失败，而不是让标签与槽位错位（㉘：同一件事写两遍就有两个严格度——这里让它
// 写成两遍，但由编译期与逐位断言同时守住）。
const _: () = assert!(Item::ALL.len() == 14);
const _: () = assert!(Item::VARIANTS.len() == Item::ALL.len());
const _: () = assert!(Outcome::ALL.len() == 2);

// ⚠ 必须是 `static` 而不是 `const`（b149 实测：`const` 数组在每个使用点各得一份副本
// ⇒ `fetch_add` 落在临时副本上、指标恒 0，而首告闸退化成"每次都告警"；
// 两种形状都不会让任何既有断言变红，所以由下面两条单例性用例各自钉住）。
static COUNTS: [AtomicU64; Item::ALL.len() * Outcome::ALL.len()] =
    [const { AtomicU64::new(0) }; Item::ALL.len() * Outcome::ALL.len()];
static WARNED: [AtomicBool; Item::ALL.len()] = [const { AtomicBool::new(false) }; Item::ALL.len()];

fn slot(item: Item, outcome: Outcome) -> usize {
    item.index() * Outcome::ALL.len() + outcome.index()
}

fn count_of(item: Item, outcome: Outcome) -> u64 {
    COUNTS[slot(item, outcome)].load(Ordering::Relaxed)
}

fn record(item: Item, outcome: Outcome) {
    COUNTS[slot(item, outcome)].fetch_add(1, Ordering::Relaxed);
}

/// **纯**分类：一次 `Result` → 「值」与「失败原因」两个独立槽位。
///
/// 单独成函数是为了让两支都能被单测**真喂到**：真实的库与 Redis 不会配合造一个
/// "读失败"的断面，而 `Err("…")` 会（㉓：夹具形状必须等于生产码真实产出的形状）。
/// `Ok(v)` 一律 `Some(v)`——**包括 `v = 0` 与空集合**，这一句是本模块的判据本体。
#[must_use = "两支结局都要消费：丢掉第二个返回值就是把『读不出来』留在本地"]
pub fn classify<T, E: std::fmt::Display>(raw: Result<T, E>) -> (Option<T>, Option<String>) {
    match raw {
        Ok(value) => (Some(value), None),
        Err(e) => (None, Some(e.to_string())),
    }
}

/// 读点的**唯一通道**：分类 + 计数 + 首告，三件事一次做完，返回值交给调用方分流。
///
/// 收成一处而不是让十三个读点各写一遍 `match`：同一句纪律写十三遍就有十三个严格度
/// （㉘），而"少记一次数""少告一次警"这两种形状没有任何判据会红。
/// `Option<T>` 的 `None` 会被 `handler` 原样序列化成 JSON `null`，前端因此
/// 能把"取不到"显示成"取不到"（㊷①）。
#[must_use = "读点结局必须被消费：把它折成 0 或空集合就是本模块立案的那个缺陷"]
pub fn resolve_read<T, E: std::fmt::Display>(item: Item, raw: Result<T, E>) -> Option<T> {
    let (value, detail) = classify(raw);
    match &detail {
        None => record(item, Outcome::Read),
        Some(reason) => {
            record(item, Outcome::Failed);
            warn_once(item, reason);
        }
    }
    value
}

/// 故障首告：同一读点整进程只打一条 WARN（`swap` 返回旧值，`true` = 已经打过）。
///
/// 为什么必须有这一条：`Failed` 若只进计数器，运维在日志里仍然看不到"今天某一次的
/// 首页数字是被抖动造出来的"，而 `/metrics` 是**累计**量、看不出**什么时候**发生过。
/// 为什么不能逐条打：首页每 30 秒自动刷新一次（`useAutoRefresh`），一次持续故障会
/// 把审计与日志刷成流水（b69 / b149 的同一课）。
fn warn_once(item: Item, detail: &str) {
    if WARNED[item.index()].swap(true, Ordering::Relaxed) {
        return;
    }
    let reason = crate::middleware::oper_log::safe_truncate(
        &crate::common::redact::fold_abs_paths(detail),
        240,
    );
    tracing::warn!(
        "看板聚合读失败（读点 {}）：{reason}——这一格在界面上显示为『取不到』而不是 0；\
         规模见 /metrics 的 stepby_dashboard_read_total{{item=\"{}\",outcome=\"failed\"}}",
        item.label(),
        item.label()
    );
}

/// `/metrics` 出口（AGENTS B.4「组件级 metrics 内建」）。
///
/// 标签族**由 `Item::ALL × Outcome::ALL` 派生**而不是手抄清单：漏一族（例如只渲
/// `read`）会让"有通道、没观测"这件事在 `/metrics` 上看着完全正常。
#[must_use]
pub fn render_prometheus() -> String {
    let mut out = String::from(
        "# HELP stepby_dashboard_read_total 看板/用户统计各读点的结局累计（read=真的读到了，\
         含 0 与空集合；failed=读不出来，界面上那一格必须是『取不到』）\n\
         # TYPE stepby_dashboard_read_total counter\n",
    );
    for item in Item::ALL {
        for outcome in Outcome::ALL {
            out.push_str(&format!(
                "stepby_dashboard_read_total{{item=\"{}\",outcome=\"{}\"}} {}\n",
                item.label(),
                outcome.label(),
                count_of(*item, *outcome)
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{
        Item, Outcome, WARNED, classify, count_of, render_prometheus, resolve_read, slot, warn_once,
    };

    /// 标签必须唯一且非空——重复标签会让 `/metrics` 的两行**共用一个名字**，
    /// 而两个故障面的计数在那个名字下同形（B.4 的"口径失真比缺指标更糟"）。
    #[test]
    fn labels_are_unique_non_empty_and_match_the_face() {
        let mut seen = std::collections::HashSet::new();
        for item in Item::ALL {
            assert!(!item.label().is_empty(), "存在空标签的读点：{item:?}");
            assert!(
                seen.insert(item.label()),
                "标签重复：{} ⇒ 两个故障面合成同一个数",
                item.label()
            );
        }
        assert_eq!(
            seen.len(),
            Item::ALL.len(),
            "标签数必须等于采集面数（少一个就是有变体忘了写 label）"
        );
        // 零捕获 ≠ 干净（⑥）：采集面本身必须是有体量的，否则上面两条在空集合上恒真
        assert_eq!(
            Item::ALL.len(),
            14,
            "采集面本轮实测 14 个读点（dashboard_stats 7 + online 2 + user_stats 5）"
        );
    }

    /// `VARIANTS` 表必须与 `ALL` **逐位对应**：接线反查靠它拼 needle，
    /// 错位会把"甲变体没接线"报成"乙变体没接线"——照着提示去改就是改错那个文件（⑨）。
    #[test]
    fn variants_align_with_the_all_face_by_index() {
        for (i, item) in Item::ALL.iter().enumerate() {
            assert_eq!(
                item.variant(),
                Item::VARIANTS[i],
                "第 {i} 条读点的标识符与 ALL 错位"
            );
        }
    }

    /// 两支结局必须各占一个槽位，且 `read` / `failed` 的**标签不同**——
    /// 折叠成一支（或两支同名）就是本模块立案原形在指标面上的复活。
    #[test]
    fn outcome_families_match_their_own_indices() {
        assert_eq!(Outcome::Read.index(), 0);
        assert_eq!(Outcome::Failed.index(), 1);
        assert_eq!(Outcome::ALL.len(), 2);
        assert_ne!(Outcome::Read.label(), Outcome::Failed.label());
        for item in Item::ALL {
            assert_ne!(
                slot(*item, Outcome::Read),
                slot(*item, Outcome::Failed),
                "读点 {} 的两支结局共用槽位 ⇒ 『读到了 0』与『读不出来』在计数上同形",
                item.label()
            );
        }
    }

    /// 不同读点必须落在不同槽位（纯映射判据，不靠并发观察——`COUNTS` 是进程级全局量，
    /// "另一档没动"这类断言的绿红由并行度决定，AGENTS ④）。
    #[test]
    fn slots_are_injective_over_the_whole_face() {
        let mut seen = std::collections::HashSet::new();
        for item in Item::ALL {
            for outcome in Outcome::ALL {
                assert!(
                    seen.insert(slot(*item, *outcome)),
                    "槽位重叠：{} / {}",
                    item.label(),
                    outcome.label()
                );
            }
        }
        assert_eq!(
            seen.len(),
            Item::ALL.len() * Outcome::ALL.len(),
            "槽位数必须等于采集面的笛卡尔积"
        );
    }

    /// **本模块存在的理由**：`Ok(0)` 与 `Err(…)` 必须是两种结局，且 `Ok(0)`
    /// 的载荷**必须**是 `Some(0)`。
    ///
    /// 这条不是形式断言：改造前的十三个读点写的就是 `unwrap_or(0)`，于是
    /// "真的 0 条"与"读不出来"在同一个 0 上同形——那是㊷① 那一族在后端产出侧的断面。
    #[test]
    fn classify_keeps_zero_and_failure_apart() {
        let (value, detail): (Option<i64>, Option<String>) = classify::<i64, &str>(Ok(0));
        assert_eq!(value, Some(0), "0 是读到的事实，不得被折成 None");
        assert_eq!(detail, None, "成功不产生失败原因");

        let (value, detail): (Option<i64>, Option<String>) = classify(Err("connection reset"));
        assert_eq!(value, None, "读不出来必须交 None 给调用点");
        let reason = detail.expect("失败必须带原因（否则运维只能按时间盲搜）");
        assert_eq!(reason, "connection reset");

        // 空集合同样是"读到了"：最近操作日志那一支的原缺陷形状就是把 `Err` 折成 `vec![]`
        let (rows, detail): (Option<Vec<u8>>, Option<String>) =
            classify::<Vec<u8>, &str>(Ok(Vec::<u8>::new()));
        assert_eq!(rows, Some(vec![]), "空集合是事实，不是失败");
        assert!(detail.is_none());
    }

    /// 计数数组**必须整进程只有一份**：同一读点连记两次，`failed` 那一档必须严格前进。
    ///
    /// 取 `>=` 而不是 `==`：`COUNTS` 是全局量，并行用例里同一读点可能被别的测试触及
    /// （AGENTS ④——结论不得由并行度决定，承重的是"会不会前进"而不是"前进几"）。
    #[test]
    fn counters_accumulate_across_calls() {
        let item = Item::UserStatsActiveUsers;
        let before_failed = count_of(item, Outcome::Failed);
        assert_eq!(resolve_read(item, Err::<i64, _>("探针一")), None);
        assert_eq!(resolve_read(item, Err::<i64, _>("探针二")), None);
        let after_failed = count_of(item, Outcome::Failed);
        assert!(
            after_failed >= before_failed + 2,
            "两次失败后计数必须前进 ≥2，实测 {before_failed} → {after_failed} \
             ⇒ 计数数组在每个使用点各得一份副本（`const` 那一族）"
        );

        // 成功那一支同样必须前进：否则 `/metrics` 上 `read` 恒 0，"这一格本来是好的"无从证明
        let before_read = count_of(item, Outcome::Read);
        assert_eq!(resolve_read::<i64, &str>(item, Ok(7i64)), Some(7));
        assert!(
            count_of(item, Outcome::Read) > before_read,
            "读到的结局也要记账：只记失败就等于『没记失败』与『一切正常』同形"
        );
    }

    /// 首告记忆闸：告过一次之后必须仍然记得（摘掉它 ⇒ 每次自动刷新一条 WARN，b69 的洪水）。
    #[test]
    fn first_alert_remembers_that_it_already_spoke() {
        let item = Item::OnlineScan;
        warn_once(item, "b156 单例性探针");
        assert!(
            WARNED[item.index()].load(std::sync::atomic::Ordering::Relaxed),
            "首告之后标记必须仍可读为已告警 ⇒ 读到新副本（`const`）时『只告一次』等于没有闸"
        );
    }

    /// 留痕文本必须过路径折叠（`local` 档是 SQLite，`DbErr` 串会带库文件绝对路径，C.9）。
    ///
    /// 测的是 `warn_once` 用到的那条链，而不是"我记得调了 `fold_abs_paths`"——
    /// 后者换成一句注释也照样绿（⑮）。
    #[test]
    fn failure_detail_folds_an_absolute_database_path() {
        let raw = r#"unable to open database file "D:\Projects\stepby\data\app.db""#;
        let folded = crate::common::redact::fold_abs_paths(raw);
        assert!(
            !folded.contains("D:\\Projects\\stepby"),
            "绝对路径没被折叠：{folded}"
        );
        // 同一形状走一遍通道：读失败的原因必须能落到日志面，而不是被 `unwrap_or` 吃掉
        assert_eq!(resolve_read(Item::TotalUsers, Err::<i64, _>(raw)), None);
    }

    /// 渲染覆盖面 = 读点 × 结局的**笛卡尔积**，且 `HELP` 在 `TYPE` 之前。
    #[test]
    fn render_covers_every_item_and_outcome() {
        let text = render_prometheus();
        let mut lines = 0usize;
        for item in Item::ALL {
            for outcome in Outcome::ALL {
                let needle = format!(
                    "stepby_dashboard_read_total{{item=\"{}\",outcome=\"{}\"}}",
                    item.label(),
                    outcome.label()
                );
                assert!(text.contains(&needle), "渲染缺档：{needle}");
                lines += 1;
            }
        }
        assert_eq!(
            lines,
            Item::ALL.len() * Outcome::ALL.len(),
            "标签族必须由两个 ALL 的笛卡尔积给"
        );
        let help = text
            .find("# HELP stepby_dashboard_read_total")
            .expect("HELP 缺失");
        let typ = text
            .find("# TYPE stepby_dashboard_read_total")
            .expect("TYPE 缺失");
        assert!(help < typ, "Prometheus 约定：HELP 必须排在 TYPE 之前");
    }

    /// **接线反查**：每个读点变体都必须在**消费者**的生产码里出现
    /// （枚举了没人用的变体、或新增读点忘了接，都由这一条抓——⑮「写了没接线=没写」）。
    ///
    /// 采集面**必须剔掉本文件**：变体名就写在 `VARIANTS` 表里，算进面则每条恒命中、
    /// 锁永远绿（㉔：参考集合不得包含被审对象自己）。
    #[test]
    fn every_item_variant_is_wired_in_production_code() {
        let scan = crate::common::prod_scan::Scan {
            exclude: &["src/common/dashboard_outcome.rs"],
            ..Default::default()
        };
        let files = crate::common::prod_scan::prod_files(&scan);
        crate::common::prod_scan::require_volume(&files, 300, 40_000, "看板读点通道接线反查面");
        let texts: Vec<String> = files.iter().map(|f| f.text()).collect();
        let mut missing = Vec::new();
        for item in Item::ALL {
            let needle = format!("Item::{}", item.variant());
            if !texts.iter().any(|t| t.contains(&needle)) {
                missing.push(needle);
            }
        }
        assert!(
            missing.is_empty(),
            "读点 {missing:?} 在采集面里却没有任何生产码用它 ⇒ 通道写了没接线"
        );
        // 活性反控：一个"只存在于枚举、不存在于消费者"的名字必须不会被面里任何文本满足
        // （否则"面为空 ⇒ 任何 needle 都算命中"这一支就没被排除）
        assert!(
            !texts
                .iter()
                .any(|t| t.contains("Item::B156ItemThatDoesNotExist")),
            "反控文本竟然在面里出现 ⇒ 采集面含了不该含的文件"
        );
    }

    /// `/metrics` 出口确实挂载了本族（写了渲染函数但没接进 `metrics` = 有通道、没观测）。
    ///
    /// 挂载点必须在出口函数**之内**：整份文件的 `contains` 会被函数之前的注释满足，
    /// 那不是"接进 `/metrics`"（⑮）。
    #[test]
    fn metrics_endpoint_mounts_the_dashboard_family() {
        let text = crate::common::prod_scan::prod_file(
            "src/handler/health.rs",
            &crate::common::prod_scan::Scan::default(),
        )
        .text();
        let mount = "dashboard_outcome::render_prometheus()";
        let at = text.find(mount).unwrap_or_else(|| {
            panic!("health.rs 的 metrics 出口必须渲染 `{mount}`，否则读点结局只有日志、没有指标")
        });
        let head = text
            .find("pub async fn metrics(")
            .expect("找不到 `pub async fn metrics(` ⇒ 出口签名变了，本锁的输入已坏");
        assert!(
            at > head,
            "`{mount}` 出现在 metrics 出口之前 ⇒ 没接进 `/metrics`"
        );
    }
}
