// stepby-axum/src/common/raw_cell.rs
//! 裸 SQL（`query_all_raw` / `query_one_raw`）的单元格解码口径。
//!
//! ## 为什么单独成模块
//!
//! sea-orm 的 `QueryResult::try_get` 返回 `Result`，而 `Result` 有**三种**事实：
//! 读到一个值、值本身是 NULL、**这一列定不了位**（列型与方言不符、列名写错、驱动
//! 返回了意料之外的形态）。`unwrap_or(0)` / `.ok().flatten()` 折叠掉的正是第三种。
//!
//! 折叠的后果按链路各有不同，但都指向"界面或协议在撒谎"：
//! - SCIM 列表把 `COUNT(*)` 读失败折成 `totalResults = 0`，而 `resources` 非空
//!   ⇒ 违反分页契约，IdP 据此认为"这个组不存在"并**漏建**同步对象；
//! - 逐行 `try_get(主键).unwrap_or(0)` 再 `.filter(!= 0)` ⇒ 整行被静默丢弃，
//!   响应照常 200 且零留痕；
//! - 租户投影把 `status` 读失败折成 NULL ⇒ 已停用租户被重建为 Active（见
//!   `service::sys_tenant_service::TenantCell`，AGENTS 铁律「范围读失败不得回退成不限制」）。
//!
//! 本模块只做一件事：**把 Err 原样带上列名交回调用方**。调用方决定结局（上抛 / 中止整轮 /
//! 分项计数），本模块不替它决定。
//!
//! ## 消费者（逐个点名，判据按此对账接线点数）
//! - `service::scim_service` / `service::scim_group_service`：分页计数与逐行主键；
//! - `initialize::tenant`：Phase 3 换源的 `sys_dept.dept_id` / `parent_id`（读失败**中止整轮**，
//!   因为唯一不可逆点的幂等判据会让"跑一半"永久不再被修）；
//! - `ai::service` / `service::report_dataset_service`：单元格 → JSON 的解码走这一份结局记账
//!   （[`cell_json`] 的逐型阶梯）。b154 之前它被写了四遍，
//!   且每一遍都把"驱动不认识这个列型"折成 `null`，界面上与"这格本来就是空"逐像素同形。
//! - `service::sys_backup_service`：租户归档的 `tenant_code` / `tenant_name` 走 [`required_str`]
//!   （缺省值会成为恢复动作的输入 ⇒ 上抛）；`service::sys_audit_change_service` 的操作人回查
//!   走 [`cell_text`]（缺省值只是少显示一个名字 ⇒ 空串 + 留痕）。这一对的分界就是本模块
//!   唯一需要人判断的地方，所以把它写成两条 API 而不是写在注释里。
//!
//! 上抛那一族刻意不写"伪造 `QueryResult`"的单测（AGENTS ㉓：夹具形状必须等于产出形状），
//! 判据落在形状锁 `handler::api_contract_guard::raw_sql_decoding_must_not_fold_errors`（四条腿：
//! SCIM 两份文件的**承诺面 0 处折叠**、各消费者的 **`raw_cell::` 接线点数下限**、
//! 全生产码**按文件登记**的欠账表（未登记必红 / 条数不符必红 / 未命中报撤销）、
//! 刀口自身的三支形态各由合成夹具钉住）与 SCIM 分页契约的集成用例
//! （`integration_tests::scim` / `scim_groups` 的 `totalResults`）上，两侧都由盘上变异证伪。
//! 阶梯的**裁决**一侧不同：[`settle`] 与私有的 `deliver` 是纯数据进、纯数据出，三种结局都能被
//! 单测直接喂到，所以它们有单测，而 `QueryResult` 相关的壳由集成用例作证。

use sea_orm::QueryResult;
use std::sync::atomic::{AtomicU64, Ordering};

/// 读取一个**必填**的整数列（主键、计数、外键）。
///
/// 文案带列名："哪一列读不出来"是运维唯一能据此行动的字段。
pub fn required_i64(row: &QueryResult, column: &str) -> Result<i64, String> {
    row.try_get::<i64>("", column)
        .map_err(|e| format!("列 `{column}` 读取失败（不是空值，是无法解码）：{e}"))
}

/// 读取一个**允许为空**的整数列：`Ok(None)` 只在该列语义上真的允许空值时使用
/// （例如 `expire_time`），聚合计数与主键应走 [`required_i64`]。
pub fn optional_i64(row: &QueryResult, column: &str) -> Result<Option<i64>, String> {
    row.try_get::<Option<i64>>("", column)
        .map_err(|e| format!("列 `{column}` 读取失败（不是 NULL，是无法解码）：{e}"))
}

/// 文本列的**可空**读法：`Ok(None)` 只在该列语义上真的允许 NULL 时使用（`perms`、`avatar`、
/// 部门名），解码失败一律上抛 —— 与 [`optional_i64`] 对称。
pub fn optional_str(row: &QueryResult, column: &str) -> Result<Option<String>, String> {
    row.try_get::<Option<String>>("", column)
        .map_err(|e| format!("列 `{column}` 读取失败（不是 NULL，是无法解码）：{e}"))
}

/// 文本列的**必需**读法：失败上抛，不折成空串。
///
/// 立项（b154）：租户导出把 `tenant_code` / `tenant_name` 写成
/// `try_get(...).unwrap_or_default()`——一次解码失败会产出一份"租户编码为空"的归档件，
/// 而归档是**恢复动作的唯一输入**，写坏之后不可自愈。它与 [`cell_text`] 的分工只有一条：
/// **这个缺省值会不会成为不可逆动作的输入**。会 ⇒ 上抛；不会（只是界面少显示一个名字）⇒ [`cell_text`]。
pub fn required_str(row: &QueryResult, column: &str) -> Result<String, String> {
    row.try_get::<String>("", column)
        .map_err(|e| required_read_fail(column, &e))
}

/// 必需列读取失败的统一文案（`required_i64` / `required_str` 共用一份措辞：
/// 两处各写一遍，将来只有一处会带上列名）。
fn required_read_fail(column: &str, e: &sea_orm::DbErr) -> String {
    format!("列 `{column}` 读取失败（不是空值，是无法解码）：{e}")
}

/// 文本列的**允许缺省**读法：解不出来 ⇒ 空串，并由私有的 `deliver` 那一侧留痕 + 计数。
///
/// 调用方不得再自己 `unwrap_or_default()`：那是把"故障"与"空值"的裁决搬到每一处，
/// 而搬过去的地方必然只写缺省、不写留痕（b144 那一族的第四个断面）。
pub fn cell_text(row: &QueryResult, column: &str) -> String {
    match cell_json(row, column) {
        serde_json::Value::String(s) => s,
        serde_json::Value::Null => String::new(),
        // 数字/布尔列被当文本读时给出其 JSON 形态：调用方要的是"能显示的字符串"，
        // 而这一档已经在计数里了，不该再把它折成空串。
        other => other.to_string(),
    }
}

/// 整数列的**允许缺省**读法（与 [`cell_text`] 同一取向，0 只是"这一格显示不出来"的占位）。
///
/// 为什么要有它：调用方写 `cell_json(..).as_i64().unwrap_or(0)` 时，缺省这一步就跑到了
/// 通道外面——那一行既不计入任何档，也让"解不出来"与"这格是 0"在下一次重构后无法区分。
pub fn cell_i64(row: &QueryResult, column: &str) -> i64 {
    cell_json(row, column).as_i64().unwrap_or(0)
}

/// 由聚合查询（`COUNT(*)` 之类）的单行结果求总数。
///
/// 聚合查询不可能没有行，所以"没有结果行"与"解码失败"同样属于读不出来，一律 `Err`：
/// 把它折成 `0` 会让"有内容但总数读失败"这种自相矛盾的响应合法地发出去。
pub fn aggregate_count(count_row: Option<QueryResult>, column: &str) -> Result<i64, String> {
    let row = count_row.ok_or_else(|| format!("聚合结果缺失数据行：列 `{column}` 无从读取"))?;
    required_i64(&row, column)
}

// ===================== 单元格 → JSON 的类型阶梯 =====================

/// 阶梯里**一次探测**的结局（纯数据，可被单测直接喂到）。
#[derive(Clone, Debug, PartialEq)]
pub enum CellStep {
    /// 这一型解出来了，附带它的 JSON 形态
    Hit(serde_json::Value),
    /// `Ok(None)`：这一格**真的是 NULL**（不是读不出来）
    Null,
    /// `Err`：驱动不认识这个列型 / 列名写错 / 方言不符，字符串是原始解码错误
    Miss(String),
}

/// 一整格（所有型都试过）的结局。
#[derive(Clone, Debug, PartialEq)]
pub enum CellVerdict {
    Value(serde_json::Value),
    Null,
    Unreadable,
}

/// 计数档：与 [`CellVerdict`] 一一对应，`/metrics` 的 `outcome` 取值就是这里的 label。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CellOutcome {
    Hit,
    Null,
    Unreadable,
}

impl CellOutcome {
    /// 采集面：新增一档必须同时扩 `CELL_COUNTS`、`label` 与渲染，否则下面的编译期钳先红。
    pub const ALL: [CellOutcome; 3] =
        [CellOutcome::Hit, CellOutcome::Null, CellOutcome::Unreadable];

    fn index(self) -> usize {
        match self {
            CellOutcome::Hit => 0,
            CellOutcome::Null => 1,
            CellOutcome::Unreadable => 2,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            CellOutcome::Hit => "hit",
            CellOutcome::Null => "null",
            CellOutcome::Unreadable => "unreadable",
        }
    }
}

/// 档数与计数器槽位数必须相等：漏扩数组的失败形态是**运行时越界 panic**，
/// 而这一族必须编译期失败（AGENTS B.6 的 `const _: () = assert!` 同一取向）。
const _: () = assert!(CellOutcome::ALL.len() == 3);

/// 累计计数。用 `static` 而不是 `const` 数组——`const [AtomicU64; N]` 每次取值**重新实例化**，
/// `fetch_add` 落在临时副本上、指标恒 0（b149 实测抓过的"写了但每次重置"形状）。
static CELL_COUNTS: [AtomicU64; CellOutcome::ALL.len()] =
    [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];

/// 首告记忆闸的登记表：列名 → 是否已经 WARN 过。
///
/// 用 `OnceLock` 而不是 `thread_local`：一次预览的多行可能在不同的 worker 线程上解码，
/// 线程局部表会让同一列每线程各 WARN 一次（AGENTS C.9 的反面：高频留痕把别的信号刷成流水）。
static WARNED_COLUMNS: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> =
    std::sync::OnceLock::new();

pub fn cell_count(outcome: CellOutcome) -> u64 {
    CELL_COUNTS[outcome.index()].load(Ordering::Relaxed)
}

fn bump(outcome: CellOutcome) {
    CELL_COUNTS[outcome.index()].fetch_add(1, Ordering::Relaxed);
}

/// 已 WARN 过的**去重列数**（留痕闸的可观测面）。
///
/// 它不是调试用的内部状态，而是 `/metrics` 上唯一能把"故障面有多宽"和"故障被打了多少次"
/// 分开的读数：`unreadable` 很高而这一项是 1 ⇒ 同一列被反复扫（一次坏查询、上万格）；
/// 这一项本身很大 ⇒ 有一批列都解不出来，是采集面坏了而不是某一次抖动。
pub fn warned_columns_len() -> usize {
    let table = WARNED_COLUMNS.get_or_init(Default::default);
    match table.lock() {
        Ok(g) => g.len(),
        Err(poisoned) => poisoned.into_inner().len(),
    }
}

/// 登记一个"已经留过痕"的列名；返回是否为**首次**登记。
///
/// 单独成函数是为了让首告闸可被**用唯一列名**直接测到——闸的效果若只能从进程级的
/// `warned_columns_len()` 变化里读，任何并行用例登记别的列都会把它顶成假红（AGENTS ④）。
fn remember_column(name: &str) -> bool {
    let table = WARNED_COLUMNS.get_or_init(Default::default);
    // 锁中毒不是"跳过留痕"的理由：`into_inner()` 拿回内容照常记账——把错误折成"不判"
    // 正是本模块要消灭的形状（b149 ㉑(c)）。
    let mut guard = match table.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    guard.insert(name.to_string())
}

/// 只读查询某列是否已登记（判据专用：`remember_column` 的返回值带"是否首次"的副作用语义，
/// 拿它做"不得留痕"的反证会先把那一行写进去，于是反证恒成立）。
#[cfg(test)]
pub(crate) fn column_registered(name: &str) -> bool {
    let table = WARNED_COLUMNS.get_or_init(Default::default);
    let guard = match table.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    guard.contains(name)
}

/// **纯**裁决：命中优先（按阶梯顺序取第一个 `Hit`）⇒ 没有命中但任一型给出 `Ok(None)`
/// ⇒ `Null`（这格本来就是空，**不得**计入故障）⇒ 所有型都 `Err` ⇒ `Unreadable`。
///
/// 顺序不能反：把 `Null` 排在 `Hit` 之前，`Option<String>` 对整数列给出 `Ok(None)` 时
/// 会把真有内容的格子显示成空；把 `Unreadable` 排在 `Null` 之前，合法空值会被刷成故障。
pub fn settle(steps: &[CellStep]) -> CellVerdict {
    for step in steps {
        if let CellStep::Hit(v) = step {
            return CellVerdict::Value(v.clone());
        }
    }
    if steps.iter().any(|s| matches!(s, CellStep::Null)) {
        return CellVerdict::Null;
    }
    CellVerdict::Unreadable
}

/// 把一次 `try_get` 折算成 [`CellStep`]；错误串原样保留，交留痕侧统一脱敏。
fn probe<T, F>(read: Result<Option<T>, sea_orm::DbErr>, conv: F) -> CellStep
where
    F: FnOnce(T) -> serde_json::Value,
{
    match read {
        Ok(Some(v)) => CellStep::Hit(conv(v)),
        Ok(None) => CellStep::Null,
        Err(e) => CellStep::Miss(e.to_string()),
    }
}

/// 按列名取一格，返回 JSON 值；读不出来返回 `null` **并留痕 + 计数**。
///
/// 阶梯顺序即优先级，且**不可重排**：SQLite 的动态类型下换序会改变显示结果——文本排在整数
/// 之前，存着 `'123'` 的列才不会被渲染成数字；整数排在浮点之前，`7` 才不会变成 `7.0`；
/// 四种 chrono 形态排在最后，才轮得到 PostgreSQL/MySQL 的原生时间列。
pub fn cell_json(row: &QueryResult, column: &str) -> serde_json::Value {
    use chrono::{NaiveDate, NaiveDateTime, NaiveTime, Utc};
    let steps = vec![
        probe(
            row.try_get::<Option<String>>("", column),
            serde_json::Value::String,
        ),
        probe(row.try_get::<Option<i64>>("", column), |v| {
            serde_json::json!(v)
        }),
        probe(row.try_get::<Option<f64>>("", column), |v| {
            serde_json::json!(v)
        }),
        probe(row.try_get::<Option<bool>>("", column), |v| {
            serde_json::json!(v)
        }),
        probe(
            row.try_get::<Option<chrono::DateTime<Utc>>>("", column),
            |v| serde_json::json!(v.to_rfc3339()),
        ),
        probe(row.try_get::<Option<NaiveDateTime>>("", column), |v| {
            // b352：库里的 naive 是 UTC 语义（now_naive 单源写入），此前裸 format 把 UTC
            // 裸串当"本地时间"交付给展示端（AI 问数表格 / 数据集预览，前端按本地解析
            // ⇒ 东八区整体早 8 小时）。经 format_utc_naive_local 换算成真本地墙钟；
            // NaiveDate/NaiveTime 无时区语义，保持原样。
            serde_json::json!(crate::common::datetime::format_utc_naive_local(v))
        }),
        probe(row.try_get::<Option<NaiveDate>>("", column), |v| {
            serde_json::json!(v.format("%Y-%m-%d").to_string())
        }),
        probe(row.try_get::<Option<NaiveTime>>("", column), |v| {
            serde_json::json!(v.format("%H:%M:%S").to_string())
        }),
    ];
    deliver(&steps, column)
}

/// 裁决 → 计数 → 留痕 → 值。三条腿各挡一种退化：只计数不留痕 = 故障不可归因；
/// 只留痕不计数 = 判断不了量级；把 `Null` 也计进故障 = 正常数据刷成告警。
fn deliver(steps: &[CellStep], column: &str) -> serde_json::Value {
    let verdict = settle(steps);
    bump(outcome_of(&verdict));
    if matches!(verdict, CellVerdict::Unreadable) {
        warn_unreadable(column, steps);
    }
    match verdict {
        CellVerdict::Value(v) => v,
        CellVerdict::Null | CellVerdict::Unreadable => serde_json::Value::Null,
    }
}

/// 结局 → 计数档：单独成函数是为了让"哪条裁决进哪个槽"这条映射可被**不碰全局计数**地测到
/// （计数器是进程级共享的，任何"等于 before + 1"的断言都会由并行度决定绿红，AGENTS ④）。
fn outcome_of(verdict: &CellVerdict) -> CellOutcome {
    match verdict {
        CellVerdict::Value(_) => CellOutcome::Hit,
        CellVerdict::Null => CellOutcome::Null,
        CellVerdict::Unreadable => CellOutcome::Unreadable,
    }
}

/// 同一列整进程只 WARN 一次（b149 的首告记忆闸同族：一次坏查询可能有上万格，逐格 WARN
/// 会把操作审计与错误日志一起刷成流水），计数照旧逐次累加。
fn warn_unreadable(column: &str, steps: &[CellStep]) {
    if !remember_column(column) {
        return;
    }
    let detail = steps
        .iter()
        .find_map(|s| match s {
            CellStep::Miss(e) if !e.is_empty() => Some(e.as_str()),
            _ => None,
        })
        .map(|e| {
            crate::middleware::oper_log::safe_truncate(
                &crate::common::redact::fold_abs_paths(e),
                200,
            )
        })
        .unwrap_or_else(|| "（无探测记录：阶梯一步都没走）".to_string());
    tracing::warn!(
        "裸 SQL 单元格读不出来：{detail}——「这一格是 NULL」与「驱动解不出这一型」在界面上本来\
         同形，本条 WARN 是唯一的区分处；累计数见 /metrics 的 stepby_raw_cell_total"
    );
}

/// `/metrics` 出口（工程硬基线 B.4「组件级 metrics 内建」）：三档结局必须能被看见，
/// 否则运维收到的症状只是"报表有些列是空的"，而"数据本来就空"与"方言不认识这个列型"
/// 在那个症状里逐字节同形。
pub fn render_prometheus() -> String {
    render_from(warned_columns_len())
}

/// 渲染体单独成函数：把"当前去重列数"当参数传进来，判据才不必和并行用例抢全局状态
/// （否则它只能写成"大概等于"，而大概等于的断言等于没有断言）。
fn render_from(warned_columns: usize) -> String {
    let mut out = String::from(
        "# HELP stepby_raw_cell_total 裸 SQL 单元格类型阶梯的结局累计（unreadable 非零 ⇒ 存在解\
         不出的列型，必须能归因到列）\n\
         # TYPE stepby_raw_cell_total counter\n\
         # HELP stepby_raw_cell_warned_columns 已留痕的去重列数（与 unreadable 累计一起看：\
         前者大 ⇒ 一批列都解不出，后者大而它小 ⇒ 同一列被反复扫）\n\
         # TYPE stepby_raw_cell_warned_columns gauge\n",
    );
    for outcome in CellOutcome::ALL {
        let n = cell_count(outcome);
        out.push_str(&format!(
            "stepby_raw_cell_total{{outcome=\"{}\"}} {n}\n",
            outcome.label()
        ));
    }
    out.push_str(&format!(
        "stepby_raw_cell_warned_columns {warned_columns}\n"
    ));
    out
}

/// 从渲染文本里取某个指标的数值（判据专用；取不到返回 `None`，不得折成 0）。
#[cfg(test)]
fn metric_value(text: &str, prefix: &str) -> Option<u64> {
    text.lines()
        .find(|l| l.starts_with(prefix))
        .and_then(|l| l.split_whitespace().last())
        .and_then(|v| v.parse::<u64>().ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn miss() -> CellStep {
        CellStep::Miss("不支持的 Postgres 二进制格式".to_string())
    }

    /// ① 命中优先：阶梯里第一个 `Hit` 就是答案，后面的型不得再参与。
    #[test]
    fn settle_takes_the_first_hit() {
        let steps = vec![
            miss(),
            CellStep::Hit(json!(7)),
            CellStep::Hit(json!("later")),
        ];
        assert_eq!(settle(&steps), CellVerdict::Value(json!(7)));
    }

    /// ② 真 NULL 与"读不出来"必须是两种结局——方向反过来就是本模块立案的那个缺陷。
    #[test]
    fn settle_separates_real_null_from_unreadable() {
        assert_eq!(settle(&[miss(), CellStep::Null, miss()]), CellVerdict::Null);
        assert_eq!(settle(&[miss(), miss()]), CellVerdict::Unreadable);
    }

    /// ③ 空阶梯按"读不出来"处理：调用方既拿不到 `unwrap` 的 panic，也拿不到假的 `Null`。
    #[test]
    fn empty_ladder_is_unreadable_not_null() {
        assert_eq!(settle(&[]), CellVerdict::Unreadable);
    }

    /// ④ 裁决 → 计数档的映射（纯判，不碰全局计数）：真 NULL **不得**进故障档。
    #[test]
    fn verdict_maps_to_its_own_slot() {
        assert_eq!(
            outcome_of(&settle(&[CellStep::Hit(json!(9))])),
            CellOutcome::Hit
        );
        assert_eq!(outcome_of(&settle(&[CellStep::Null])), CellOutcome::Null);
        assert_eq!(outcome_of(&settle(&[miss()])), CellOutcome::Unreadable);
    }

    /// ⑤ `deliver` 的返回值与计数**同源**（⑧），且同一档连记两次必须严格前进——
    /// 把 `static` 写成 `const` 数组（每取值重新实例化，b149 实测的"写了但每次重置"）
    /// 在这里必然红：`after > before` 拿不到。只判前进不判 `+1`：计数器进程级共享。
    #[test]
    fn deliver_returns_the_value_and_advances_its_slot() {
        assert_eq!(deliver(&[CellStep::Null], "c_ret"), json!(null));
        assert_eq!(deliver(&[miss(), miss()], "c_ret"), json!(null));
        assert_eq!(deliver(&[CellStep::Hit(json!(3))], "c_ret"), json!(3));

        let before = cell_count(CellOutcome::Hit);
        deliver(&[CellStep::Hit(json!(4))], "c_advance");
        assert!(
            cell_count(CellOutcome::Hit) > before,
            "命中档没有前进 ⇒ 计数器是 const 数组（每次重新实例化）或槽位映射错了"
        );
    }

    /// ⑥ 首告记忆闸必须承重：同列第二次不得再登记，换列必须登记。
    /// 用**本用例独占的列名**，因此结论与并行度无关。
    #[test]
    fn warn_gate_fires_once_per_column() {
        let col = "c_gate_unique";
        assert!(
            remember_column(col),
            "首次登记必须判定为'该留痕'——否则 WARN 永远不发"
        );
        assert!(
            !remember_column(col),
            "同列第二次必须被闸拦住——否则上万格逐格 WARN，把审计刷成流水"
        );
        assert!(
            remember_column("c_gate_other_unique"),
            "换列必须再告一次——否则一张表里 12 个坏列只看得见 1 个"
        );
    }

    /// ⑦ `/metrics` 渲染必须覆盖三档 + 去重列数，漏一档就是"有计数、界面看不见"
    /// （AGENTS ⑥ 同族）。
    #[test]
    fn metrics_render_cover_every_outcome() {
        let text = render_from(7);
        for outcome in CellOutcome::ALL {
            assert!(
                text.contains(&format!("outcome=\"{}\"", outcome.label())),
                "渲染缺档 {}",
                outcome.label()
            );
        }
        assert!(text.contains("# TYPE stepby_raw_cell_total counter"));
        assert!(
            text.contains("# TYPE stepby_raw_cell_warned_columns gauge"),
            "留痕面宽度没有类型声明 ⇒ Prometheus 侧按 untyped 处理"
        );
        assert_eq!(
            metric_value(&text, "stepby_raw_cell_warned_columns "),
            Some(7),
            "渲染体没有把去重列数写出去"
        );
    }

    /// ⑧ `render_prometheus()` 与 `warned_columns_len()` 必须读同一个事实源。
    /// 两侧之间用例仍可能登记新列，所以判"落在两次读数之间"——单调量用关系判，不用相等判
    /// （相等判会让它成为一条由并行度决定绿红的用例，AGENTS ④）。
    #[test]
    fn rendered_gauge_reads_the_same_source_as_the_accessor() {
        let before = warned_columns_len();
        let text = render_prometheus();
        let after = warned_columns_len();
        let gauge = metric_value(&text, "stepby_raw_cell_warned_columns ")
            .expect("取不到 gauge 数值：渲染体或解析器坏了");
        assert!(
            gauge >= before as u64 && gauge <= after as u64,
            "渲染的留痕面宽度 {gauge} 落在两次读数 [{before}, {after}] 之外 ⇒ 两处读的不是同一份表"
        );
        assert!(
            metric_value(
                "stepby_raw_cell_warned_columns 不是数字",
                "stepby_raw_cell_warned_columns "
            )
            .is_none(),
            "解析器把读不懂折成 0——与 Number(null) === 0 同族"
        );
    }

    /// ⑨ 档位枚举与计数器数组的长度关系必须在**运行前**成立；这里补一条反脆弱：
    /// `index()` 的三档必须两两不同，否则某一档的计数会被另一档顶掉（`fetch_add` 落在同一格）。
    #[test]
    fn outcome_slots_are_distinct() {
        let idx: Vec<usize> = CellOutcome::ALL.iter().map(|o| o.index()).collect();
        let uniq: std::collections::HashSet<usize> = idx.iter().copied().collect();
        assert_eq!(uniq.len(), idx.len(), "结局档位映射到同一槽位：{idx:?}");
    }

    /// ⑩ `/metrics` 出口确实挂载了本族（写了渲染函数但没接进 `metrics` = 没观测，AGENTS B.4）。
    ///
    /// 名字里带上本族：`store_outcome` / `encrypted_value` 各有一把同名挂载锁，按短名归因时
    /// 三族会互相顶班（摘掉一族的挂载，红的却是另一族那条）。
    #[test]
    fn metrics_endpoint_mounts_the_raw_cell_family() {
        use crate::common::prod_scan;
        use crate::common::prod_scan::Scan;
        let text = prod_scan::prod_file("src/handler/health.rs", &Scan::default()).text();
        let mount = "raw_cell::render_prometheus()";
        let at = text.find(mount).unwrap_or_else(|| {
            panic!("health.rs 的 metrics 出口必须渲染 `{mount}`，否则三档结局只有日志、没有指标")
        });
        // 挂载点必须在出口函数**之内**：整份文件的 `contains` 会被函数之前的说明或另一处
        // 调用满足，那既不是"接进 `/metrics`"，也不是本族该有的一条腿。
        let head = text.find("pub async fn metrics(").unwrap_or_else(|| {
            panic!("找不到 `pub async fn metrics(` ⇒ 出口签名变了，本锁的输入已坏")
        });
        assert!(
            at > head,
            "`{mount}` 出现在 metrics 出口之前 ⇒ 没接进 `/metrics`，结局计数只有日志、没有指标"
        );
    }
}
