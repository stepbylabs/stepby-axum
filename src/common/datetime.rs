//! NaiveDateTime 自定义序列化与时区工具模块
//!
//! ## 时区契约（C4/C5 UTC 迁移）
//! 全项目持久化时间戳统一以 **UTC** 语义写入（`now_naive()`）并存储于无时区 `NaiveDateTime`
//! 列；序列化到前端时输出 **ISO 8601（`T` 分隔，如 `2026-01-01T00:00:00`）**，前端/所有 JSON 消费者据此按 UTC 解析
//! 并展示为用户本地时间。空格分隔串仅用于"显示型本地字符串"（如文件名、会话登录时间、报告元数据），
//! 前端按本地解释，不参与存储时间戳比较。
//!
//! 使用方式：
//! ```ignore
//! #[serde(serialize_with = "crate::common::datetime::serialize",
//!         deserialize_with = "crate::common::datetime::deserialize")]
//! pub create_time: Option<NaiveDateTime>,
//! ```
//!
//! 反序列化兼容多种格式（前端回传 / 日期选择器可能给空格或 T）：
//! - `2026-01-01 00:00:00`（空格分隔，前端日期选择器）
//! - `2026-01-01T00:00:00`（ISO 8601）

use chrono::{DateTime, Local, LocalResult, NaiveDate, NaiveDateTime, NaiveTime, TimeZone, Utc};
use serde::{Deserialize, Deserializer, Serializer};

use crate::common::error::ServiceError;

const DATETIME_FORMAT: &str = "%Y-%m-%d %H:%M:%S";
/// 序列化（输出到前端）采用 RFC3339（带 `Z`），前端按 UTC 解析。
const DATETIME_ISO: &str = "%Y-%m-%dT%H:%M:%S";

/// 当前 UTC 时刻的 `NaiveDateTime`（语义为 UTC，不含时区信息）。
///
/// 全项目持久化时间戳（create_time / update_time / oper_time / login_time 等）统一经此入口写入，
/// 保证时区一致、与服务器本地时区无关，避免跨时区部署下时间戳错乱。
pub fn now_naive() -> NaiveDateTime {
    Utc::now().naive_local()
}

/// 种子/兜底**拼 SQL 字面量**时的当前时间表达式（批七十四 B1 归口）。
///
/// 定义在 `migration::seed_now_expr`（本函数只是再导出，使 app 侧与迁移侧共用
/// **同一个函数对象**，杜绝"两份判据"）：三方言统一返回带引号的 **UTC** 字面量。
/// 改造前 `src/initialize/` 有 5 份同构 helper（`flow_now` 等）、`migration` 有 40 份
/// `now_expr` 副本，且一律用 `chrono::Local::now()` ⇒ **种子行带本机挂钟、运行行带 UTC**，
/// 同一库两种口径并存；`seed_diff` 里长期被记成 "informational" 的
/// `sys_user.login_date` 8 小时差异即是其症状（不是运行态演进，是口径分裂）。
///
/// 与 [`now_naive`] 的分工：本函数产 SQL 片段（给种子 INSERT 用），`now_naive()` 产
/// `NaiveDateTime`（给 sea-orm `Set(...)` 用）——两者同为 UTC 语义，是同一口径的两种形态。
pub use migration::seed_now_expr;

/// 当前 UTC 日期（按"天"边界使用：清理截止、今日统计、注册周期等）。
///
/// 与 [`now_naive`] 同为 UTC 语义，确保"天"边界与 UTC 存储数据一致。
///
/// ⚠️ **面向用户的"今日/近 N 天"统计不得用它**（b346）：UTC 日界在 +08 部署下等于
/// 北京时间 08:00，dashboard 的"今日异常 IP"与登录日志按"今日"筛出的行数会永远差一段。
/// 用户可见的日界一律用 [`today_local`] + [`local_day_start_utc`]。
/// 本函数只留给**纯 UTC 语义**的场景（保留期截止、按 UTC 归桶的清理窗口）。
pub fn today_utc() -> NaiveDate {
    Utc::now().date_naive()
}

/// 用户日历意义上的"今天"（本地日界）——**所有用户可见的"今日/近 N 天"统计的唯一来源**。
///
/// 为什么必须与 [`today_utc`] 分开：
/// - 库内时间戳是 UTC（正确，跨时区一致），但"今天"是**日历概念**；
/// - +08 部署下 `today_utc()` 的窗口是「北京 08:00 … 次日 08:00」，而列表筛选
///   （`parse_local_date_to_utc_naive_with_bias`，按服务器本地时区解释）是「北京 00:00 … 24:00」。
///   两套口径并存 ⇒ 同一屏上"今日异常 IP 12"与按今日筛选的列表 30 行对不上（b346 立案）。
///
/// 时区取服务器本地（`TZ`）：本仓 Dockerfile / compose / helm 均置 `Asia/Shanghai`，
/// 与既有日期范围筛选单一入口同源；有 DST 的部署由 [`local_day_start_utc`] 的探测兜住。
pub fn today_local() -> NaiveDate {
    Local::now().date_naive()
}

/// 本地自然日 00:00 对应的 UTC 时刻（库内存储口径）。
///
/// 与 [`today_local`] 配对：`local_day_start_utc(today_local())` 即"今天零点"在库里的值。
/// DST 空档（前拨跳过午夜，如 America/Santiago）走逐分钟探测，与所有日期筛选同一实现。
pub fn local_day_start_utc(date: NaiveDate) -> Option<NaiveDateTime> {
    resolve_local_naive(date.and_time(NaiveTime::MIN), LocalBias::Earliest)
}

/// 当前本地时区相对 UTC 的偏移（分钟），供 SQL 侧"按本地日分桶"用。
///
/// 为什么需要它：趋势图的分桶此前是 `DATE(oper_time)`——库内是 UTC，于是每天 08:00 切日，
/// 与"今日"下界（本地 00:00）错位。三方言只能各自把时间戳先平移再格式化，平移量就是本函数。
///
/// 取"此刻"的偏移：无 DST 的部署（本仓默认 `Asia/Shanghai`）恒定正确；有 DST 的部署在
/// 切换当天的分桶可能偏 1 小时——已知近似，远好过"整表按 UTC 分桶、每天错一位"。
pub fn local_utc_offset_minutes() -> i32 {
    use chrono::Offset;
    Local::now().offset().fix().local_minus_utc() / 60
}

/// 把库内的 UTC 时间戳折算成"本地自然日"键（`YYYY-MM-DD`）。
///
/// Rust 侧按日分桶的**唯一实现**（不在 SQL 里的那些趋势统计走它）。与 [`today_local`]
/// 同一天界：一边按 UTC 日期、一边按本地日期时，图表会"少一天"且没有任何判据会红。
///
/// 走 `Local.from_utc_datetime` 而不是固定偏移，DST 切换日也正确；
/// SQL 侧（[`day_bucket_sql`]）拿不到逐时刻的时区规则，只能按当前偏移近似——
/// 中国部署（`Asia/Shanghai`，无 DST）两边完全一致。
pub fn local_day_key(utc: NaiveDateTime) -> String {
    local_day_date(utc).format("%Y-%m-%d").to_string()
}

/// 同 [`local_day_key`]，但返回 `NaiveDate`（按日分桶时直接当 map 键用）。
pub fn local_day_date(utc: NaiveDateTime) -> NaiveDate {
    use chrono::TimeZone;
    chrono::Local.from_utc_datetime(&utc).date_naive()
}

/// SQL 方言（只用于 [`day_bucket_sql`]，避免 `common/datetime` 依赖 sea-orm 的具体类型）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqlDialect {
    Sqlite,
    Postgres,
    MySql,
}

impl SqlDialect {
    /// sea-orm 方言 → 本枚举（**唯一映射点**，仓储层不各写一套 match）
    pub fn of(backend: sea_orm::DatabaseBackend) -> Self {
        match backend {
            sea_orm::DatabaseBackend::Sqlite => Self::Sqlite,
            sea_orm::DatabaseBackend::MySql => Self::MySql,
            // DatabaseBackend 是 #[non_exhaustive]：Postgres 走兜底（未知方言按 PG 语法，
            // 与既有 SQL 分支的 `unreachable!` 相反——宁可生成一条可能报错的语句，也不 panic）
            _ => Self::Postgres,
        }
    }
}

/// "按本地自然日分桶"的 SQL 表达式——趋势图每日一个桶的**唯一构造点**。
///
/// 为什么不能直接 `DATE(col)` / `strftime('%Y-%m-%d', col)`：库内时间戳是 UTC，
/// 那样切出来的"天"是 UTC 日（+08 部署下 08:00 换日），与"今日"下界
/// （[`local_day_start_utc`] 给的本地 00:00）错位，且 Rust 侧回填日期键时按本地日匹配，
/// 第一天的数据会挂到一个不存在的键上（图表少一天，而接口照常 200）。
///
/// 三方言的"给时间戳加偏移再格式化"写法各不相同，故集中在这里；新增趋势口径只允许走本函数
/// （`day_bucket_has_a_single_construction_site` 形状锁）。
pub fn day_bucket_sql(dialect: SqlDialect, column: &str) -> String {
    let off = local_utc_offset_minutes();
    match dialect {
        // SQLite 的 strftime 支持 `'+480 minutes'` 修饰符（负偏移写成 '-480 minutes'）
        SqlDialect::Sqlite => format!("strftime('%Y-%m-%d', {column}, '{off:+} minutes')"),
        SqlDialect::Postgres => {
            format!("TO_CHAR({column} + make_interval(mins => {off}), 'YYYY-MM-DD')")
        }
        SqlDialect::MySql => {
            format!("DATE_FORMAT(DATE_ADD({column}, INTERVAL {off} MINUTE), '%Y-%m-%d')")
        }
    }
}

/// 本地墙钟时刻落在歧义/空档时取哪一侧（b239）。
///
/// chrono 的 [`LocalResult`] 有**三**态，而"本地墙钟 → UTC 瞬间"这个动作只在 `Single`
/// 时才有唯一解。改造前两处解析都写成 `.single()?`，等于把 `Ambiguous` 与 `None` **一起**
/// 折叠成"解析失败" ⇒ 有夏令时的部署时区里，回拨日那一小时（同一墙钟出现两次）与
/// 前拨日被跳过的那一小时（墙钟不存在）都会被判成 400「时间格式非法」——
/// 用户选了一个**合法的本地时间**却被告知格式错。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalBias {
    /// `Ambiguous` 取**较早**一次出现：区间起点、单点查询的默认口径
    /// （回拨日从第一次出现起算，不跳过重复的那一小时里的前半段数据）。
    Earliest,
    /// `Ambiguous` 取**较晚**一次出现：区间终点口径。
    ///
    /// 回拨日同一墙钟出现两次，`lte(较晚)` 才能把两次出现之间的行一并纳入
    /// （取较早会漏掉第二段）。与 b229/b238 的"end 含用户指定最后一格"同一条语义。
    Latest,
}

/// 前拨空档向后探测的上限（分钟）。
///
/// 真实 IANA 空档最长 2 小时（多数 1 小时、Lord Howe 30 分钟），取 3 小时留余量；
/// 用完仍无解 ⇒ 该墙钟在当地**整天不存在**（如 Pacific/Apia 2011-12-30 被跳过），
/// 此时返回 `None` 让调用方报错才是诚实的。
const LOCAL_GAP_PROBE_MINUTES: i64 = 180;

/// 把"本地墙钟 → `LocalResult`"收敛成确定的 UTC 瞬间（b239 单一事实源）。
///
/// 三态处理：
/// - `Single`：唯一解，直接用；
/// - `Ambiguous(earliest, latest)`：按 `bias` 取一侧（chrono 保证参数顺序为"较早, 较晚"）；
/// - `None`（前拨空档 / 时区数据缺失）：**逐分钟向后探测**空档宽度，取第一个合法瞬间——
///   与 `java.time.ZonedDateTime.of` 对 gap 的处理同向（把不存在的墙钟推到空档结束处），
///   使"本地日起点落在空档里"的那一天仍能查询，而不是整条请求 400。
///
/// 探测按分钟步进：真实空档都是整小时/半小时边界，分钟粒度足够；上限见
/// [`LOCAL_GAP_PROBE_MINUTES`]。
fn resolve_local_naive_with<F>(
    naive: NaiveDateTime,
    bias: LocalBias,
    mut resolve: F,
) -> Option<NaiveDateTime>
where
    F: FnMut(NaiveDateTime) -> LocalResult<DateTime<Local>>,
{
    let mut probe = naive;
    for _ in 0..=LOCAL_GAP_PROBE_MINUTES {
        match resolve(probe) {
            LocalResult::Single(dt) => return Some(dt.with_timezone(&Utc).naive_local()),
            LocalResult::Ambiguous(earliest, latest) => {
                let picked = if bias == LocalBias::Latest {
                    latest
                } else {
                    earliest
                };
                return Some(picked.with_timezone(&Utc).naive_local());
            }
            LocalResult::None => probe += chrono::Duration::minutes(1),
        }
    }
    None
}

/// 生产解析器：服务器本地时区。
fn resolve_local_naive(naive: NaiveDateTime, bias: LocalBias) -> Option<NaiveDateTime> {
    resolve_local_naive_with(naive, bias, |n| n.and_local_timezone(Local))
}

/// 将"用户本地日期"字符串（`%Y-%m-%d`）转换为对应的 UTC `NaiveDateTime`
/// （即该本地日 00:00 对应的 UTC 瞬间）。
///
/// 用于日期范围搜索过滤（beginTime/endTime）：前端回传的是用户本地日（如 `2026-08-05`），
/// 而库内时间戳已统一以 UTC 存储。此处把本地日起点按**服务器本地时区**解释并换算为 UTC，
/// 使过滤边界与 UTC 数据一致。
///
/// 前提假设：服务器时区 ≈ 用户时区（标准单区域部署假设）。若服务器以 UTC 运行，
/// 则本函数等价于直接解析为 UTC 日起点（无偏移）。
///
/// 返回 `None` 表示字符串格式非法，或该本地日整天不存在（跨日时区跳变）。
/// 歧义/空档日的起点口径见 [`LocalBias::Earliest`]。
pub fn parse_local_date_to_utc_naive(s: &str) -> Option<NaiveDateTime> {
    parse_local_date_to_utc_naive_with_bias(s, LocalBias::Earliest)
}

/// [`parse_local_date_to_utc_naive`] 的带方向版本（区间终点要 `Latest`）。
pub fn parse_local_date_to_utc_naive_with_bias(s: &str, bias: LocalBias) -> Option<NaiveDateTime> {
    let d = NaiveDate::parse_from_str(s, "%Y-%m-%d").ok()?;
    resolve_local_naive(d.and_time(NaiveTime::MIN), bias)
}

/// 把**用户本地时刻**（无时区信息的 NaiveDateTime）按服务器本地时区解释为 UTC 瞬间。
///
/// b218 P1：与 [`parse_local_date_to_utc_naive`] 同一换算口径（本地 → UTC），只是入参是
/// 完整时刻而非日起点。两个函数共用这一支，杜绝"日期走本地换算、时刻走字面 UTC"的口径漂移。
/// b239：方向由调用方给（起点 `Earliest` / 终点 `Latest`），不再把歧义折叠成失败。
fn local_naive_to_utc_naive(naive: NaiveDateTime, bias: LocalBias) -> Option<NaiveDateTime> {
    resolve_local_naive(naive, bias)
}

/// 解析日期查询参数为对应的 UTC `NaiveDateTime`（**所有 time 范围过滤的唯一入口**）。
///
/// b218 P1 契约断裂修复：前端有两类日期选择器——
/// - `value-format="YYYY-MM-DD"`（user/dict/config/backup/task/role/gen 等）回传**纯日期**；
/// - `value-format="YYYY-MM-DD HH:mm:ss"`（operlog/logininfor/msg/webhook/frontendError/
///   auditChange/tenant 等 8 视图）回传**完整时刻**（含 `23:59:59`）。
///
/// 旧实现只认 `%Y-%m-%d`，`NaiveDate::parse_from_str` 对尾部完整时刻报 `TOO_LONG`
/// （chrono 0.4.45 `parse_internal`：`Ok(_) => Err(TOO_LONG)`）⇒ 这 8 类列表/导出只要选
/// 时间范围就 400。e2e 只校验搜索表单存在、从未提交日期范围，18 轮门禁全绿而缺陷一直在。
///
/// 修法：三种**用户本地**形态都接受，统一走"本地 → UTC"换算（与库内 UTC 存储对齐）：
/// 1. `%Y-%m-%d` 纯日期（日起点 00:00:00）；
/// 2. `%Y-%m-%d %H:%M:%S` 完整时刻（空格分隔，前端 value-format 默认值）；
/// 3. `%Y-%m-%dT%H:%M:%S` ISO-T 分隔（防御前端升级）。
///
/// 注意：这里**不**接受带 Z/偏移的 RFC3339 查询参数——那些是带时区语义的绝对时刻，
/// 与"用户本地日 → UTC"的筛选契约不同；实体字段反序列化走 `parse_flexible` 处理它们
/// （私有函数，此处不用 intra-doc 链接指向，避免公开文档的 private-intra-doc-links 告警）。
/// 解析失败返回 `400` `error.common.time_format_invalid`。
pub fn parse_query_date(s: &str) -> Result<NaiveDateTime, ServiceError> {
    parse_query_datetime_with(s, LocalBias::Earliest)
}

/// [`parse_query_date`] 的带方向版本（区间终点用 `LocalBias::Latest`）。
fn parse_query_datetime_with(s: &str, bias: LocalBias) -> Result<NaiveDateTime, ServiceError> {
    let parsed = NaiveDate::parse_from_str(s, "%Y-%m-%d")
        .ok()
        .map(|d| d.and_time(NaiveTime::MIN))
        .or_else(|| NaiveDateTime::parse_from_str(s, DATETIME_FORMAT).ok())
        .or_else(|| NaiveDateTime::parse_from_str(s, DATETIME_ISO).ok())
        .and_then(|naive| local_naive_to_utc_naive(naive, bias));
    parsed.ok_or_else(|| {
        ServiceError::bad_request(&crate::tr!("error.common.time_format_invalid", s = s))
    })
}

/// b238 P2：纯日期 end 的"日历日次日零点"计算，**可注入**日历步进与本地→UTC 解析。
///
/// 为什么不用固定 `Duration::days(1)`：`base` 是**UTC**瞬间，而用户选的是**本地日历日**。
/// 在有夏令时的部署时区，切换日只有 23/25 小时，`base + 86400s` 会落在次日本地 01:00 /
/// 23:00，而不是次日 00:00——`lte(end)` 于是多算/漏算一小时（查询串日、清理多删/漏删）。
/// 正解是按**日历**推进到次日零点，再用该日的本地时区偏移换 UTC；DST 由 chrono 的
/// `and_local_timezone(Local)` 正确吸收。
///
/// 注入 `next_day` 与 `to_utc` 两个闭包，是为了能在**无 DST 的机器**上用合成时钟
/// （下方 `dst_*` 测试）证伪"固定 +24h"的旧口径——否则本机 +08:00 恒等于 24h，
/// 任何测试都无法区分两种实现（假绿）。
fn end_of_local_date_with<F, G>(
    s: &str,
    next_day: F,
    to_utc: G,
) -> Result<NaiveDateTime, ServiceError>
where
    F: FnOnce(NaiveDate) -> Option<NaiveDate>,
    G: FnOnce(NaiveDate) -> Option<NaiveDateTime>,
{
    let date = NaiveDate::parse_from_str(s, "%Y-%m-%d").map_err(|_| {
        ServiceError::bad_request(&crate::tr!("error.common.time_format_invalid", s = s))
    })?;
    let next = next_day(date).ok_or_else(|| {
        ServiceError::bad_request(&crate::tr!("error.common.time_format_invalid", s = s))
    })?;
    // 次日零点的 UTC 瞬间 -1ns = 当日最后一格（lte 含尾上界）
    to_utc(next)
        .map(|t| t - chrono::Duration::nanoseconds(1))
        .ok_or_else(|| {
            ServiceError::bad_request(&crate::tr!("error.common.time_format_invalid", s = s))
        })
}

/// 生产入口：日历步进用 `succ_opt`，本地→UTC 复用 [`parse_local_date_to_utc_naive_with_bias`]
/// （同一换算口径；终点取 `Latest` 使回拨日重复的那一小时也落在"当日"内）。
fn calendar_next_day(date: NaiveDate) -> Option<NaiveDate> {
    date.succ_opt()
}

fn local_date_midnight_utc(date: NaiveDate) -> Option<NaiveDateTime> {
    parse_local_date_to_utc_naive_with_bias(&date.format("%Y-%m-%d").to_string(), LocalBias::Latest)
}

/// 入参**语法**是否为纯日期（`%Y-%m-%d`）。
///
/// b239：这是"纯日期 / 完整时刻"的分流判据，必须打在**输入形态**上。
/// 改造前用 `parse_local_date_to_utc_naive(s).is_some()` 判定，把"转换成功"当成"是纯日期"——
/// 于是在本地午夜落在 DST 空档/歧义里的时区，一个合法的纯日期被误判成"完整时刻"，
/// 再经同一支转换失败 ⇒ 整条请求 400（判据打在归一化结果上而不是输入形态上，b235 的镜像）。
fn is_pure_date(s: &str) -> bool {
    NaiveDate::parse_from_str(s, "%Y-%m-%d").is_ok()
}

/// 把**任意区间 end 入参**（查询过滤 / 清理删除）解析为"含用户指定最后一格"的 UTC 上界
/// （供 `lte(end)` 用）。这是所有 end 边界的**单一事实源**（b229 P1）。
///
/// 语义（对纯日期与完整时刻两种前端取值分别正确）：
/// - 用户传纯日期 `2026-10-02`（`value-format="YYYY-MM-DD"` 的 user/dict/config 等视图）：
///   意图是"筛到/处理 10-02 全天"，上界扩到当天末尾 `23:59:59.999…`；
/// - 用户传完整时刻 `2026-10-02 23:59:59`（operlog/logininfor 等视图）：
///   意图是"精确到这一秒"，上界扩到该秒末 `23:59:59.999…`。
///
/// b229 P1：此前只有**清理**入口走这套语义（`parse_cleanup_end`，b221 建），
/// **查询过滤**路径仍把 end 直连 `parse_query_date`——纯日期 end 被解析成当日零点，
/// `lte(零点)` 漏掉整个结束日（user/dict/config/backup/task/role/gen 等纯日期视图全部中招，
/// 导出复用同一路径同样漏数据）。查询 end 与清理 end 的语义本应一致：都是"用户指定的最后一格"，
/// 故把该实现提升为所有 end 入参的公共出口，查询侧不得再直连 `parse_query_date`。
///
/// b218 前 `parse_query_date` 只认纯日期，operlog 清理靠无条件 `+1day` 表达"含全天"；
/// b218 放宽它接受完整时刻后，`+1day` 会把完整时刻多延一整天 ⇒ 物理多删一天且不可逆。
/// 本函数按"纯日期 +1day / 完整时刻 +1s"区分，杜绝漂移。返回上界可直接喂 `lte()`；
/// 若调用方用 `lt()`，传 `上界 + 1ns`。
pub fn parse_query_end(s: &str) -> Result<NaiveDateTime, ServiceError> {
    // b238 P2：纯日期走**日历日次日零点**（本地时区换 UTC），DST 切换日的 23/25 小时正确；
    // 完整时刻保持"该秒 +1s -1ns"（绝对时刻，无日历日语义，不受 DST 影响）。
    // b239：分流判据改为**语法**判定（is_pure_date）——合法的纯日期不得因"本地转换失败"
    // 被误判成完整时刻（空档/歧义时区里那会把查询变成 400）。
    if is_pure_date(s) {
        return end_of_local_date_with(s, calendar_next_day, local_date_midnight_utc);
    }
    let base = parse_query_datetime_with(s, LocalBias::Latest)?;
    Ok(base + chrono::Duration::seconds(1) - chrono::Duration::nanoseconds(1))
}

/// 清理/删除区间的 end 入参——语义与查询 end 完全相同，委托 [`parse_query_end`] 单一事实源。
/// 保留此名字以兼容 b221 的三个清理入口，杜绝两套实现漂移。
pub fn parse_cleanup_end(s: &str) -> Result<NaiveDateTime, ServiceError> {
    parse_query_end(s)
}

/// 查询时间区间的解析结果（[`parse_query_range`] 的返回值）。
///
/// 两端都是 `Option`：只给一侧是合法请求（"从某天起" / "到某天止"），
/// 与清理区间（必须成对，见 [`crate::common::cleanup_range`]）是**两条不同契约**。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryTimeRange {
    /// 下界（`gte` 用；纯日期 = 该本地日 00:00 的 UTC 瞬间）
    pub begin: Option<NaiveDateTime>,
    /// 上界（`lte` 用；纯日期 = **次日**零点前 1ns，完整时刻 = 该秒末）
    pub end: Option<NaiveDateTime>,
}

/// 列表/导出筛选的**时间区间唯一入口**（b431）。
///
/// ## 立的案
///
/// 同一段 8 行代码（"空串当缺省 + 分别解析 begin/end"）在仓里被手抄了 **31 份**
/// （user / role / config / dict / backup / task / job / msg / notice / operlog /
/// logininfor / frontendError / auditChange / gen / webHook 的列表与导出）。
/// 32 份副本必然漂移，而漂移已经发生：
///
/// - 判据是 `!s.is_empty()` 而**不是** `!s.trim().is_empty()` ⇒ `?beginTime=%20`
///   会把一个空格送进解析器，得到 `400 时间格式不正确:  `（用户看到一条只有空白的报错）；
/// - **没有任何一份**校验两侧顺序 ⇒ `beginTime=2026-12-01&endTime=2026-01-01`
///   实测 `200 {"total":0,"rows":[]}`。用户把日期选反了，界面显示"没有数据"，
///   而真正原因（区间为空）没有任何一处说出来——这类"静默空结果"是本仓
///   反复立过案的同一族（b228 的 `status=''` 恒空、b418 的未知枚举推空报表）。
///
/// ## 口径（本函数即契约）
///
/// - 两端各自 `trim` 后为空 ⇒ 该端视为**未提供**（不报错、不参与过滤）；
/// - 格式非法 ⇒ 400 `error.common.time_format_invalid`（带原值，便于用户对照）；
/// - 两端齐备且 `begin > end` ⇒ 400 `error.common.time_range_inverted`（点名两端）；
/// - `begin == end` 的纯日期区间**合法**：`end` 是次日零点前 1ns，天然大于 `begin`。
pub fn parse_query_range(
    begin: Option<&str>,
    end: Option<&str>,
) -> Result<QueryTimeRange, ServiceError> {
    let begin_raw = begin.map(str::trim).filter(|s| !s.is_empty());
    let end_raw = end.map(str::trim).filter(|s| !s.is_empty());
    let begin = begin_raw.map(parse_query_date).transpose()?;
    let end = end_raw.map(parse_query_end).transpose()?;
    if let (Some(b), Some(e)) = (begin, end)
        && b > e
    {
        return Err(ServiceError::bad_request(&crate::tr!(
            "error.common.time_range_inverted",
            begin = begin_raw.unwrap_or_default(),
            end = end_raw.unwrap_or_default()
        )));
    }
    Ok(QueryTimeRange { begin, end })
}

/// epoch 秒 → 本地可读时间（`%Y-%m-%d %H:%M:%S`）。
///
/// b239（与 `resolve_local_naive_with` 同一判据的另一份副本；该助手是私有项，此处用行内代码
/// 而不是 intra-doc 链接——b236 的教训：公开文档链私有项会让 `cargo doc -D warnings` 失败）：改造前调用点按
/// `LocalResult::Single` 匹配、其余分支渲染**空串**——回拨日同一墙钟出现两次时
/// "启动时间"一栏直接变空白，且没有任何一处说出来。这里取**较早**一次（展示口径要确定，
/// 不因部署时区在这一小时里跳来跳去）；时区数据缺失/溢出仍返回 `None`（确实无法表示）。
pub fn format_local_epoch(epoch: i64) -> Option<String> {
    render_local_result(Local.timestamp_opt(epoch, 0))
}

/// b241：**本地墙钟字符串 → 毫秒时间戳**的单一事实源（与 [`format_local_epoch`] 反向的另一支）。
///
/// b239 只收口了 `epoch → 展示串`（`format_local_epoch`）与查询 end 的本地换算，
/// 在线会话列表的 `session.login_time`（`Local::now()` 写出的本地墙钟串）反向还原仍用
/// `.single()`：DST 回拨日同一墙钟出现两次 ⇒ `LocalResult::Ambiguous` ⇒ `.single()` 返回
/// `None` ⇒ `unwrap_or_default()` 折成 **epoch 0**，在线列表把当天登录显示成 1970-01-01；
/// 前拨日被跳过的那一小时同理。这里把三态交给 [`resolve_local_naive_with`]（起点取
/// `Earliest`，与展示口径一致），解析不了才返回 `None`（调用方按"缺失"显示 0）。
///
/// 注入 `resolve` 闭包是为了能在无 DST 的本机上喂合成 `LocalResult` 证伪（否则两种实现恒等）。
fn wallclock_to_millis_with<F>(naive: NaiveDateTime, resolve: F) -> Option<i64>
where
    F: FnMut(NaiveDateTime) -> LocalResult<DateTime<Local>>,
{
    resolve_local_naive_with(naive, LocalBias::Earliest, resolve)
        .map(|dt| dt.and_utc().timestamp_millis())
}

/// 生产入口：把本地墙钟 `NaiveDateTime` 按服务器时区还原为毫秒（DST 三态已收敛）。
pub fn wallclock_to_millis(naive: NaiveDateTime) -> Option<i64> {
    wallclock_to_millis_with(naive, |n| n.and_local_timezone(Local))
}

/// [`format_local_epoch`] 的纯函数内核（可注入合成 `LocalResult` 做可证伪测试）。
fn render_local_result(r: LocalResult<DateTime<Local>>) -> Option<String> {
    let dt = match r {
        LocalResult::Single(dt) => dt,
        LocalResult::Ambiguous(earliest, _) => earliest,
        LocalResult::None => return None,
    };
    Some(dt.format(DATETIME_FORMAT).to_string())
}

/// b273：**UTC NaiveDateTime → 本地墙钟展示串**（[`format_local_epoch`] 的同族另一支，
/// 从 UTC naive 出发）。
///
/// 合规报告的 `anomalies[].oper_time` 这类显示型字段：库值是 UTC（`now_naive` 写入），
/// 直接 `format("%Y-%m-%d %H:%M:%S")` 裸转会把 UTC 值以"本地时间"契约的形态交给前端
/// （+08 部署显示比实际早 8 小时，与同页 daily 趋势的 UTC 日界对不上）。换算用
/// `Local.from_utc_datetime`——每个 UTC 瞬间恰映射一个本地墙钟，**没有 DST 三态**
/// （回拨歧义只出现在"本地→UTC"方向），恒有值无需 `Option`。
pub fn format_utc_naive_local(dt: NaiveDateTime) -> String {
    Local
        .from_utc_datetime(&dt)
        .format(DATETIME_FORMAT)
        .to_string()
}

/// `Option` 版本：[`format_utc_naive_local`] 的 `None` 透传。
///
/// VO 里可空时间字段（`consented_at` / `create_time` / `expires_at` …）的唯一出口。
/// 存在的意义是让"空值分支"不必各写一遍 `.map(|t| t.format(..))`——那种写法正是
/// b288 漏网的形状：`to_string()` 被锁住了，`format("%Y-%m-%d %H:%M:%S")` 却没有，
/// 于是同一批 VO 里一半转本地、一半吐 UTC 裸串。
pub fn format_utc_naive_local_opt(dt: Option<NaiveDateTime>) -> Option<String> {
    dt.map(format_utc_naive_local)
}

/// **带时区时刻（`DateTime<Tz>`）→ 该时区的墙钟展示串**（b336）。
///
/// 与 [`format_utc_naive_local`] 是**两个来源，不得互换**：
/// - 后者把库里的 UTC naive（`now_naive` 写入）换成本地墙钟；
/// - 本函数用于"已经是某个具体时区墙钟"的时刻——croner 的
///   `find_next_occurrence(&dt_in_tz)` 返回 `DateTime<Tz>`（源码用
///   `timezone().from_local_datetime()` 落值），其 `.format()` 直接就是配置时区墙钟。
///
/// 为什么单独成函数而不是就地 `.format()`：`common::datetime` 的 VO 显示锁按
/// `.map(|t| t.format("%Y-%m-%d %H:%M:%S"))` 字形抓"UTC 裸串"，而这一支是合法形状；
/// 给它一个**带类型的名字**（参数只接受 `DateTime<Tz>`，DB naive 传不进来），
/// 既让锁保持零豁免，也让"两种来源"在调用点一眼可辨（b335 的 job 下次执行时间即此支）。
pub fn format_tz_wallclock(dt: &chrono::DateTime<chrono_tz::Tz>) -> String {
    dt.format(DATETIME_FORMAT).to_string()
}

/// 序列化 NaiveDateTime 为 RFC3339 `2026-01-01T00:00:00Z`（UTC 语义，补 Z 使所有 JSON 消费者按 UTC 解析）
pub fn serialize<S>(dt: &NaiveDateTime, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serializer.serialize_str(&format!("{}Z", dt.format(DATETIME_ISO)))
}

/// 兼容解析：优先 RFC3339（含 Z/偏移，按 UTC 语义还原），回退空格 / T 分隔格式。
///
/// 三个反序列化入口（[`deserialize`] / [`deserialize_opt`] / [`deserialize_double_opt`]）共用，
/// 避免解析逻辑三处漂移；失败时返回最后一次尝试的错误文本（由调用方包成 serde 错误）。
fn parse_flexible(s: &str) -> Result<NaiveDateTime, String> {
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Ok(dt.naive_utc());
    }
    if let Ok(dt) = NaiveDateTime::parse_from_str(s, DATETIME_FORMAT) {
        return Ok(dt);
    }
    NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S").map_err(|e| e.to_string())
}

/// 反序列化，兼容 RFC3339（含 Z/偏移）与空格/T 分隔格式
pub fn deserialize<'de, D>(deserializer: D) -> Result<NaiveDateTime, D::Error>
where
    D: Deserializer<'de>,
{
    let s = String::deserialize(deserializer)?;
    parse_flexible(&s).map_err(serde::de::Error::custom)
}

/// 序列化 `Option<NaiveDateTime>`，None 输出为 null
pub fn serialize_opt<S>(dt: &Option<NaiveDateTime>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    match dt {
        Some(t) => serialize(t, serializer),
        None => serializer.serialize_none(),
    }
}

/// 反序列化 `Option<NaiveDateTime>`，支持 null/空字符串/有效日期
pub fn deserialize_opt<'de, D>(deserializer: D) -> Result<Option<NaiveDateTime>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<String>::deserialize(deserializer)?;
    match opt {
        None => Ok(None),
        Some(ref s) if s.is_empty() => Ok(None),
        Some(s) => parse_flexible(&s)
            .map(Some)
            .map_err(serde::de::Error::custom),
    }
}

/// 反序列化「三态」`Option<Option<NaiveDateTime>>`（部分更新语义）：
/// - 字段缺省 → `None`（由 `#[serde(default)]` 提供，表示**不修改**）；
/// - 显式 `null` / 空字符串 → `Some(None)`（表示**清空**，如"到期时间置空 = 永不过期"）；
/// - 有效日期字符串 → `Some(Some(dt))`（表示**设置为该值**）。
pub fn deserialize_double_opt<'de, D>(
    deserializer: D,
) -> Result<Option<Option<NaiveDateTime>>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<String>::deserialize(deserializer)?;
    match opt {
        Some(s) if !s.is_empty() => parse_flexible(&s)
            .map(|dt| Some(Some(dt)))
            .map_err(serde::de::Error::custom),
        // null / 空字符串 → 显式清空
        _ => Ok(Some(None)),
    }
}

/// 生成 Entity 的 `ActiveModelBehavior::before_save` 实现：
/// 插入时维护 `create_time`，每次更新维护 `update_time`（统一 UTC 语义）。
///
/// 消除各 entity 中重复的 11 份时间戳样板（P2 去重）。
///
/// 用法：在 `#[async_trait::async_trait] impl ActiveModelBehavior for ActiveModel { ... }`
/// 体内调用 `crate::impl_timestamped_before_save!();` 即可。`DbErr` / `ConnectionTrait` /
/// `Set` 在调用方模块作用域内即可（entity 文件已 `use sea_orm::*` 或等价导入）。
/// 为 Entity 的 `ActiveModel` 生成完整的 `ActiveModelBehavior` 实现，
/// 在 `before_save` 中统一维护 `create_time` / `update_time`（UTC 语义）。
///
/// 消除各 entity 中重复的 11 份时间戳样板（P2 去重）。
///
/// 用法：在 entity 文件中（Relation 定义之后）直接写
/// `crate::impl_timestamped_active_model!();`
/// 宏会生成如下等价代码（整个 impl 块由宏产出，避免宏调用嵌套在
/// `#[async_trait]` impl 块内与 proc-macro 的交互问题）：
///
/// ```ignore
/// #[async_trait::async_trait]
/// impl ActiveModelBehavior for ActiveModel {
///     async fn before_save<C>(self, _db: &C, insert: bool) -> Result<Self, DbErr>
///     where C: ConnectionTrait {
///         let now = crate::common::datetime::now_naive();
///         let mut this = self;
///         if insert { this.create_time = Set(Some(now)); }
///         this.update_time = Set(Some(now));
///         Ok(this)
///     }
/// }
/// ```
///
/// 调用方需已 `use sea_orm::Set;`（entity 文件通常 `use sea_orm::entity::prelude::*`
/// 已包含 `Set`）。
#[macro_export]
macro_rules! impl_timestamped_active_model {
    () => {
        #[async_trait::async_trait]
        impl sea_orm::entity::prelude::ActiveModelBehavior for ActiveModel {
            async fn before_save<C>(
                self,
                _db: &C,
                insert: bool,
            ) -> ::core::result::Result<Self, sea_orm::entity::prelude::DbErr>
            where
                C: sea_orm::entity::prelude::ConnectionTrait,
            {
                let now = $crate::common::datetime::now_naive();
                let mut this = self;
                if insert {
                    this.create_time = Set(Some(now));
                }
                this.update_time = Set(Some(now));
                ::core::result::Result::Ok(this)
            }
        }
    };
}

/// 保留期配置的安全上限（约 100 年）。
///
/// 超过该值的配置在实际运维中没有语义差异（等价于永久保留），
/// 但若原样送入 `chrono::Duration::days(i64)` 会在超出 chrono 表示范围时 panic。
pub const MAX_RETENTION_DAYS: i64 = 36_500;

/// 以 `now` 为基准回溯 `days` 天；非正数或超出 chrono 可表示范围时饱和到
/// [`NaiveDateTime::MIN`]。
///
/// 清理截止点采用 fail-closed 语义：非法或过大的保留期既不应 panic，
/// 也不应把截止点推进到未来而误删整表，因此统一落到最小时间（不删任何行）。
pub fn days_ago_saturating(now: NaiveDateTime, days: i64) -> NaiveDateTime {
    if days <= 0 {
        return NaiveDateTime::MIN;
    }
    chrono::Duration::try_days(days)
        .and_then(|delta| now.checked_sub_signed(delta))
        .unwrap_or(NaiveDateTime::MIN)
}

/// 当前时刻的清理截止点（[`days_ago_saturating`] 的快捷入口）。
pub fn cutoff_days_ago(days: i64) -> NaiveDateTime {
    days_ago_saturating(now_naive(), days)
}

/// 以 `now` 为基准增加 `hours` 小时；溢出时饱和到 [`NaiveDateTime::MAX`]（未来方向）
/// 或 [`NaiveDateTime::MIN`]（负值下溢方向）。
///
/// 用于配置驱动的到期时间（如审批 SLA）：极大超时配置应表示“不会到期”而不是 panic，
/// 极小/负值配置保持原方向语义但不崩。
pub fn add_hours_saturating(now: NaiveDateTime, hours: i64) -> NaiveDateTime {
    chrono::Duration::try_hours(hours)
        .and_then(|delta| now.checked_add_signed(delta))
        .unwrap_or(if hours >= 0 {
            NaiveDateTime::MAX
        } else {
            NaiveDateTime::MIN
        })
}

/// 以 `now` 为基准回溯 `minutes` 分钟；`minutes <= 0` 返回 `now`，溢出时饱和到
/// [`NaiveDateTime::MIN`]。
pub fn minutes_ago_saturating(now: NaiveDateTime, minutes: i64) -> NaiveDateTime {
    if minutes <= 0 {
        return now;
    }
    chrono::Duration::try_minutes(minutes)
        .and_then(|delta| now.checked_sub_signed(delta))
        .unwrap_or(NaiveDateTime::MIN)
}

/// 以 `now` 为基准增加 `seconds` 秒；`u64` 超出 `i64`/chrono 可表示范围时返回
/// `None`（调用方将未知到期时间保留为空），避免外部 `expires_in` 触发 panic 或
/// `as i64` 回绕成过去时间。
pub fn checked_add_seconds(now: NaiveDateTime, seconds: u64) -> Option<NaiveDateTime> {
    let seconds = i64::try_from(seconds).ok()?;
    let delta = chrono::Duration::try_seconds(seconds)?;
    now.checked_add_signed(delta)
}

/// 判断 `earlier` 到 `now` 是否已满 `days` 天（`days == 0` 视为关闭）。
///
/// `u64` 天数超出 `i64` 或 chrono 可表示范围时返回 `false`（视为未到期），
/// 避免 `as i64` 回绕成负数后立刻触发升级提醒。
pub fn elapsed_at_least_days(earlier: NaiveDateTime, now: NaiveDateTime, days: u64) -> bool {
    if days == 0 {
        return false;
    }
    let Ok(days_i64) = i64::try_from(days) else {
        return false;
    };
    let Some(delta) = chrono::Duration::try_days(days_i64) else {
        return false;
    };
    match now.checked_sub_signed(delta) {
        Some(cutoff) => earlier <= cutoff,
        None => false,
    }
}

#[cfg(test)]
mod tests {
    /// 落库时间列的真实写入形态（ActiveModel 赋值 或 INSERT/UPDATE 文本含时间列）。
    /// 单独成函数：控制组要能脱离文件系统**直接**验证判据本身。
    fn db_time_write_re() -> regex::Regex {
        regex::Regex::new(
        r"(?s)(_time|_date)\s*:\s*Set\(|(INSERT INTO|UPDATE\s+\w+\s+SET)[\s\S]{0,400}?(create_time|update_time|oper_time|login_time)",
    )
    .expect("落库时间列正则编译失败")
    }

    /// 函数起始（含 `pub` / `pub(crate)` / `async` 变体），用于把源码切成函数窗口。
    /// **窗口止于下一个函数**（同 b72 spawn 扫描器口径）：否则隔壁合法用法会洗白违规项。
    fn fn_start_re() -> regex::Regex {
        regex::Regex::new(r"(?m)^\s{0,4}(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z0-9_]+)")
            .expect("函数起始正则编译失败")
    }
    // ==================== 批七十四 B1：落库时间口径的单一事实源锁 ====================

    /// 去注释：剥掉行首 `//` / `///` / `//!` 与块注释内容（简化为行级判断）。
    /// **为什么必须先剥**：本批修法在源码里留下了大量"原为 `chrono::Local::now()`"的
    /// 说明文字，不剥注释的锁会把自己的文档报成违规（假红 ⇒ 人们很快会把锁放宽，
    /// 那才是真正的失效）。
    fn strip_comments(text: &str) -> String {
        crate::common::prod_scan::normalize(
            text,
            &crate::common::prod_scan::Scan {
                strip_test_code: false,
                comments: crate::common::prod_scan::Comments::DropBlocks,
                ..Default::default()
            },
        )
        .join("\n")
    }

    /// 采集改走共享扫描器（批七十五 B9）；语义与本锁原实现一致（递归、跳过 `target`、排序）。
    fn collect_rs(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
        crate::common::prod_scan::walk_rs(dir)
    }

    /// 种子/兜底**写库路径**禁止出现本机挂钟；三方言统一由 `seed_now_expr` 产 UTC 字面量。
    ///
    /// 改造前的规模（本轮实测，非估算）：`migration/src/migrations/*.rs` 里
    /// **40 份**同构 `now_expr`（36 个 `fn now_expr` + 4 处 `up()` 内联 `match backend`），
    /// `src/initialize/` 里 **8 处**内联 + `flow_now` 一份，全部写 `chrono::Local::now()`；
    /// 另 `data_rule_service.rs:181` 用 `Local::now().naive_local()` 写 `create_time`。
    /// ⇒ 同一库内"种子行=本机挂钟 / 运行行=UTC"两种口径并存，`seed_diff` 里
    /// `sys_user.login_date` 的 8 小时差异长期被误记为 informational。
    ///
    /// **本轮（存量库逐条前推迁移时）补的第二半**：只禁 `Local::now()` 的判据漏掉了
    /// "分支里自产 `NOW()` / `CURRENT_TIMESTAMP`"这一族（6 个迁移、共 7 处，
    /// `m20261004_000002/3`、`m20261006_000001`(×2)/`000002`、`m20261008_000001`）。
    /// MySQL/PG 的 `NOW()` 取的是**会话时区**挂钟，与 `seed_now_expr` 的 UTC 字面量不同源
    /// ⇒ 台账 §3.5 说的"换库即换口径"这条漂移当时并没被消掉，因为源码里根本没有
    /// `Local::now()` 这个串。DDL 里的 `DEFAULT CURRENT_TIMESTAMP`（不带引号、不作分支值）
    /// 不在本判据内：那是"默认值兜底"的方言差异，台账已如实登记，写路径恒显式赋值。
    #[test]
    fn seed_paths_never_use_local_clock() {
        /// 自建方言时间来源：匹配分支里产出的 `NOW()` / `CURRENT_TIMESTAMP` 字面量。
        /// 抽成函数是为了让**真扫描与控制组走同一条判据**（本仓反复自曝的"锁与自己的
        /// 对照组不同源"缺陷，这里不留第二个机会）。
        fn dialect_time_source(line: &str) -> bool {
            line.contains("=> \"NOW()\"") || line.contains("=> \"CURRENT_TIMESTAMP\"")
        }

        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let dirs = [root.join("migration/src"), root.join("src/initialize")];
        let mut hits: Vec<String> = Vec::new();
        let mut dhits: Vec<String> = Vec::new();
        let mut scanned = 0usize;
        for dir in dirs {
            let files = collect_rs(&dir);
            assert!(
                !files.is_empty(),
                "{} 下没读到 .rs ⇒ 本锁没有跑，不是通过",
                dir.display()
            );
            for f in files {
                scanned += 1;
                let text = strip_comments(&std::fs::read_to_string(&f).unwrap_or_default());
                for (i, line) in text.lines().enumerate() {
                    if line.contains("Local::now()") {
                        hits.push(format!("{}:{} {}", f.display(), i + 1, line.trim()));
                    }
                    if dialect_time_source(line) {
                        dhits.push(format!("{}:{} {}", f.display(), i + 1, line.trim()));
                    }
                }
            }
        }
        // 控制组：扫描面必须真的看见过内容（文件数下标取本轮实测）
        assert!(
            scanned >= 60,
            "只扫了 {scanned} 个文件 ⇒ 目录定位失效，本锁即将空转（不是通过）"
        );
        // 控制组（双向）：新判据必须抓到合成违规，且不得把唯一事实源的委托形态抓成违规
        let synth = "let now = match backend {\n    MySql => \"NOW()\",\n    _ => \"CURRENT_TIMESTAMP\",\n};";
        assert_eq!(
            synth.lines().filter(|l| dialect_time_source(l)).count(),
            2,
            "方言时间判据抓不到合成违规 ⇒ 那个 0 是虚零"
        );
        let delegated = "let now = crate::seed_now_expr();";
        assert_eq!(
            delegated.lines().filter(|l| dialect_time_source(l)).count(),
            0,
            "委托形态被误判 ⇒ 唯一事实源自己会报红，判据写坏了"
        );
        assert!(
            dhits.is_empty(),
            "种子路径自建方言时间来源（NOW()/CURRENT_TIMESTAMP 取会话时区挂钟），换库即换口径：
{}",
            dhits.join(
                "
"
            )
        );
        assert!(
            hits.is_empty(),
            "种子/兜底写库路径仍使用本机挂钟，落库时间口径将随服务器时区漂移：
{}",
            hits.join(
                "
"
            )
        );

        // 唯一来源必须是 UTC：口径写错时全仓一起错，故单独钉一行。
        // **不用花括号配平切函数体**——`format!("'{}'", …)` 里的 `{}` 会把切分点提前，
        // 取到半截函数体（本轮首跑即因此报"未取 UTC"）；改用"止于下一个函数"的窗口，
        // 与 b72 spawn 扫描器、b74 顺序锁同一口径。
        let mig_lib = strip_comments(
            &std::fs::read_to_string(root.join("migration/src/lib.rs")).unwrap_or_default(),
        );
        let sig_at = mig_lib
            .find("pub fn seed_now_expr() -> String")
            .expect("seed_now_expr 不存在 ⇒ 单一事实源已被删除或改名，本锁失去约束对象");
        let after = &mig_lib[sig_at..];
        let body_end = ["\npub fn ", "\nfn ", "\nimpl ", "\npub use "]
            .iter()
            .filter_map(|n| after[1..].find(n).map(|p| p + 1))
            .min()
            .unwrap_or(after.len());
        let body = &after[..body_end];
        assert!(
            body.contains("Utc::now()"),
            "seed_now_expr 未取 UTC（函数体窗口：{body}）⇒ 换库/换时区即换口径"
        );
        assert!(
            !body.contains("Local::now()") && !body.contains("NOW()"),
            "seed_now_expr 仍含本机挂钟或方言 NOW() 分支（函数体窗口：{body}）"
        );

        // 合成违规必须被抓（证明上面那条不是恒真断言）
        let synth = "let now = chrono::Local::now().format(\"%Y-%m-%d %H:%M:%S\");
";
        assert!(
            strip_comments(synth)
                .lines()
                .any(|l| l.contains("Local::now()")),
            "合成违规未被抓到 ⇒ 判据失效（本锁是虚锁）"
        );
        // 而注释里的同款文本不得被抓（防止把文档报成违规）
        assert!(
            !strip_comments("// let now = chrono::Local::now();").contains("Local::now()"),
            "注释未被剥除 ⇒ 本锁会因自己的说明文字假红，很快被人放宽"
        );
    }

    /// **裸 SQL 里的时间来源**（b83 补的第三族）：DML 文本内直接写 `CURRENT_TIMESTAMP` /
    /// `NOW()` 一律禁止。SQLite 落 **UTC**，MySQL/PG 落**会话时区**——
    /// `deploy/docker-compose.db.yml` 给 PG 容器设 `TZ: Asia/Shanghai`，本机实测同一条语句
    /// 差 8 小时（`CURRENT_TIMESTAMP` = 18:05+08，而 UTC 侧 10:05）。
    ///
    /// **b309 补第二个入口**：`Expr::current_timestamp()`（sea-query 表达式）渲染出来的
    /// 就是同一句 `CURRENT_TIMESTAMP`，危害完全相同，但旧判据要求"同一行有 DML 关键字"
    /// 才认，于是 `sys_flow_task` 四张审批写（`acted_at`）长期漏网——审批时间在 +08 的
    /// MySQL/PG 上会比真实时间早 8 小时（或被写成未来），与 SLA 截止时间比较直接失真。
    /// 同一危害的两个入口必须同一把锁，否则"修了一处"只是把门换成窗。
    ///
    /// 与 `seed_paths_never_use_local_clock` 的分工（两把都要，缺一不可）：那把吃的是
    /// `match` 分支自产方言时间的形态（`=> "NOW()"`），**看不见拼在 SQL 字面量里的**这一族。
    /// b83 实测该族有 7 处在册外长期存在：`ai/config_service.rs:174`、`ai/service.rs:372`、
    /// `upload_config_service.rs`（两处 write_key + 一处 persist）、`initialize/menu.rs` 两处，
    /// 全部已改为显式绑定 `now_naive()`。
    ///
    /// **不在本判据内**：DDL 的 `DEFAULT CURRENT_TIMESTAMP`（仅当 INSERT 省略该列才生效）。
    /// 这类列里唯一真实存在的是 `sys_notice_read.read_time`，由
    /// `notice_read_inserts_always_set_read_time` 单独证明生产写路径恒显式赋值——
    /// "默认值不会被用到"必须是判据，不能是注释里的断言。
    #[test]
    fn naked_sql_time_source_banned_across_production_code() {
        fn sql_time_literal(line: &str) -> bool {
            let is_dml = ["INSERT ", "UPDATE ", "DELETE ", "SELECT "]
                .iter()
                .any(|k| line.contains(k));
            let has_db_clock = line.contains("CURRENT_TIMESTAMP") || line.contains("NOW()");
            // DDL 默认值走另一条锁（见模块注释），这里必须放过，否则判据会因为
            // 迁移里的建表语句假红——而"假红的锁"很快就被放宽成没有锁。
            is_dml && has_db_clock && !line.contains("DEFAULT CURRENT_TIMESTAMP")
        }

        /// sea-query 的数据库时钟表达式：不写在 SQL 文本里，但渲染结果与上面同一句
        fn expr_db_clock(line: &str) -> bool {
            line.contains("Expr::current_timestamp(")
                || line.contains("Expr::current_date(")
                || line.contains("Expr::current_time(")
                || line.contains("Expr::cust(\"CURRENT_TIMESTAMP\")")
        }

        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut hits: Vec<String> = Vec::new();
        let mut scanned = 0usize;
        for dir in [root.join("src"), root.join("migration/src")] {
            for f in collect_rs(&dir) {
                let rel = f
                    .strip_prefix(root)
                    .unwrap_or(f.as_path())
                    .to_string_lossy()
                    .replace('\\', "/");
                // 本文件是判据自己的家：控制组字面量必然含被禁形态（同 prod_scan 的 SCANNER_SELF）
                if rel.ends_with("src/common/datetime.rs")
                    || rel.contains("integration_tests")
                    || rel.ends_with("/tests.rs")
                {
                    continue;
                }
                scanned += 1;
                let raw = std::fs::read_to_string(f).unwrap_or_default();
                // 采集走共享管道，且**注释置空但保留行号**（`Comments::Blank`）：
                // 用 DropBlocks 会让上报行号与真实文件错位（本轮首跑实测偏移 33 行），
                // 而"照着行号去改"是这把锁唯一的用法。
                let lines = crate::common::prod_scan::normalize(
                    &raw,
                    &crate::common::prod_scan::Scan {
                        strip_test_code: true,
                        comments: crate::common::prod_scan::Comments::Blank,
                        ..Default::default()
                    },
                );
                for (i, line) in lines
                    .iter()
                    .enumerate()
                    .filter(|(_, l)| sql_time_literal(l) || expr_db_clock(l))
                {
                    hits.push(format!("{}:{} {}", rel, i + 1, line.trim()));
                }
            }
        }
        // 采集面探针：扫不到文件必须响亮失败，"没跑"不得读成"干净"
        assert!(
            scanned >= 400,
            "只扫了 {scanned} 个生产文件 ⇒ 采集面定位失效，本锁即将空转（不是通过）"
        );

        // 双向：合成违规必须被抓
        assert!(
            sql_time_literal(
                "                \"UPDATE sys_config SET config_value = ?, update_time = CURRENT_TIMESTAMP WHERE config_key = ?\","
            ),
            "拼在 SQL 字面量里的 CURRENT_TIMESTAMP 未被抓到 ⇒ 本锁是虚锁"
        );
        assert!(
            sql_time_literal("let sql = \"INSERT INTO t (a, create_time) VALUES (?, NOW())\";"),
            "MySQL 方言 NOW() 同族形态未被抓到 ⇒ 判据只覆盖了半个族"
        );
        // 双向：三类合法形态不得误报
        assert!(
            !sql_time_literal("read_time  DATETIME DEFAULT CURRENT_TIMESTAMP,"),
            "DDL 默认值被误判 ⇒ 该列属另一条锁的口径"
        );
        assert!(
            !sql_time_literal(
                "crate::common::sql_dialect::stmt(backend, \"UPDATE t SET update_time = ?\", [v.into()])"
            ),
            "已改绑参数的正确形态被误判 ⇒ 判据会把修法本身报成违规"
        );
        assert!(
            !sql_time_literal("// 历史上这里曾写 CURRENT_TIMESTAMP，现已收敛"),
            "注释被 strip_comments 剥除后仍含被禁形态 ⇒ 剥注环节失效"
        );
        // b309 第二个入口：sea-query 表达式形态（不带 DML 关键字）也必须被抓
        assert!(
            expr_db_clock(".col_expr(Column::ActedAt, Expr::current_timestamp());"),
            "Expr::current_timestamp() 未被抓到 ⇒ 第二个入口是窗不是门"
        );
        assert!(
            expr_db_clock("    .col_expr(Column::CreateTime, Expr::current_date()),"),
            "同族的 current_date/current_time 必须一并覆盖"
        );
        assert!(
            !expr_db_clock(
                ".col_expr(Column::ActedAt, Expr::value(crate::common::datetime::now_naive()));"
            ),
            "显式绑定 UTC 的正确修法被误判 ⇒ 判据会把修法本身报成违规"
        );

        assert!(
            hits.is_empty(),
            "生产裸 SQL 把时间来源交给数据库会话时区（换库即换口径，见本测试注释）：
{}",
            hits.join(
                "
"
            )
        );
    }

    /// `sys_notice_read.read_time` 的 DDL 带 `DEFAULT CURRENT_TIMESTAMP`（三档都建了）。
    /// 该默认值只在"INSERT 省略 read_time"时生效，而 PG/MySQL 下它取**会话时区**——
    /// 所以"生产写路径恒显式赋值"必须由代码逐点证明，不能停在注释里的断言。
    #[test]
    fn notice_read_inserts_always_set_read_time() {
        /// 取一段 `ActiveModel { … }` 文本，判断它是否显式赋了 read_time。
        /// 抽成函数是为了让**真扫描与对照组走同一条判据**（本仓反复自曝的"锁与对照组
        /// 不同源"缺陷形态，这里不留第二个机会）。
        fn model_sets_read_time(body: &str) -> bool {
            body.contains("read_time: Set(")
        }

        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let repo = root.join("src/repository/sys_notice_read.rs");
        let raw = std::fs::read_to_string(&repo).expect("sys_notice_read 仓储文件必须存在");
        // b481：生产视图剥离收敛到 `prod_scan::cut_at_test_attr` 单一实现。
        // 裸 `find` 今天恰好安全（sys_notice_read.rs 里 0 处该标记），但那是"碰巧"——
        // 加一个 item 级 `#[cfg(test)]` 就会静默切掉其后全部生产码（b362/b368/b472 同一坑）。
        let prod = crate::common::prod_scan::cut_at_test_attr(&raw);
        // 逐个写模型取窗口（止于下一个 `};`），逐点判"有没有赋 read_time"
        let mut models: Vec<String> = Vec::new();
        let mut from = 0usize;
        while let Some(rel_at) = prod[from..].find("ActiveModel {") {
            let start = from + rel_at;
            let end = prod[start..]
                .find("};")
                .map(|p| start + p + 2)
                .unwrap_or(prod.len());
            models.push(prod[start..end].to_string());
            from = end;
        }
        assert!(
            !models.is_empty(),
            "sys_notice_read 里一个写模型都没找到 ⇒ 本锁失去约束对象（不是通过）"
        );
        let missing: Vec<&str> = models
            .iter()
            .filter(|m| !model_sets_read_time(m))
            .map(|m| m.as_str())
            .collect();
        assert!(
            missing.is_empty(),
            "有 {} 个 sys_notice_read 写模型省略了 read_time ⇒ 该列将落到 DDL 默认值 \
             CURRENT_TIMESTAMP（PG/MySQL 取会话时区，与全仓 UTC 口径分裂）：
{}",
            missing.len(),
            missing.join(
                "
"
            )
        );
        // 双向：合成缺失形态必须被同一条判据抓到
        assert!(
            !model_sets_read_time("ActiveModel { notice_id: Set(1), user_id: Set(2), }"),
            "合成缺失形态未被抓到 ⇒ 上面的通过是恒真断言"
        );
        assert!(
            model_sets_read_time("ActiveModel { read_time: Set(Some(now)), }"),
            "合规形态被判缺 ⇒ 判据方向写反"
        );
    }

    /// **充分判据**：任何"函数体内既取本机挂钟、又写持久化时间列"的形态必须显式在册。
    ///
    /// 为什么还要这一把（`seed_paths_never_use_local_clock` 之外）：
    /// `db_state_audit.py` 的"未来时间"检查只在**本机比 UTC 快**的时区（dev 机 UTC+8）
    /// 暴露口径分裂；部署到 UTC-5 时同一缺陷写成"过去 5 小时"，该检查看不见
    /// ⇒ **静态锁才是充分判据**，运行时检查只是补充（登记于此，防下批误以为"没 WARN=没问题"）。
    ///
    /// 判据只认**真实落库形态**（`*_time/*_date: Set(…)` 或 INSERT/UPDATE 文本里的时间列），
    /// 不用宽泛的"出现 login_time 字样"——后者会把在线会话显示串（与
    /// `monitor_online_handler.rs` 的 `and_local_timezone(Local)` 成对还原）误报成缺陷。
    #[test]
    fn local_clock_never_feeds_persisted_time_columns() {
        // EXEMPT：函数内确有本机挂钟，但该值**不进时间列**（逐条带理由）
        const EXEMPT: &[(&str, &str, &str)] = &[
            (
                "src/service/sys_backup_service.rs",
                "create_backup",
                "`Local::now()` 仅用于备份**文件名**时间戳（人类可读、随运维所在时区）；\
                 同函数 :322/:332 的 create_time/update_time 已显式取 `now_naive()`（UTC）",
            ),
            (
                "src/service/sys_backup_service.rs",
                "export_tenant_package",
                "同上：`Local::now()` 仅拼导出包文件名；导出载荷里的 exportedAt 与\
                 落库 create_time 均取 `now_naive()`（UTC）",
            ),
        ];

        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let files = collect_rs(&root.join("src"));
        let db_write = db_time_write_re();
        let fn_start = fn_start_re();
        let mut hits: Vec<String> = Vec::new();
        let mut scanned = 0usize;
        for f in &files {
            let rel = f
                .strip_prefix(root)
                .unwrap_or(f.as_path())
                .to_string_lossy()
                .replace('\\', "/");
            // 测试面不约束（用例里造"未来/过去"时间是刻意的）
            if rel.contains("integration_tests") || rel.ends_with("/tests.rs") {
                continue;
            }
            scanned += 1;
            let raw = std::fs::read_to_string(f).unwrap_or_default();
            // 只约束**生产代码路径**：截掉 `#[cfg(test)]` 之后的内容。
            // 不这么做的话，本锁自己的控制组字面量（同一函数里既有 `Local::now()` 又有
            // `create_time: Set(`）会命中它自己 —— 首轮实测正是如此（锁抓到自己是好信号，
            // 但判据范围必须与"生产落库路径"这一命题一致）。
            // b481：收敛到 `prod_scan::cut_at_test_attr`（裸 find 会切掉 item 级标记之后的生产码）。
            let without_tests = crate::common::prod_scan::cut_at_test_attr(&raw).into_owned();
            let text = strip_comments(&without_tests);
            let starts: Vec<(usize, String)> = fn_start
                .find_iter(&text)
                .map(|m| {
                    let name = fn_start
                        .captures(m.as_str())
                        .and_then(|c| c.get(1))
                        .map(|x| x.as_str().to_string())
                        .unwrap_or_default();
                    (m.start(), name)
                })
                .collect();
            for (i, (pos, name)) in starts.iter().enumerate() {
                let end = starts.get(i + 1).map(|(p, _)| *p).unwrap_or(text.len());
                let body = &text[*pos..end];
                if body.contains("Local::now()") && db_write.is_match(body) {
                    if EXEMPT
                        .iter()
                        .any(|(ef, en, _)| *ef == rel.as_str() && *en == name.as_str())
                    {
                        continue;
                    }
                    hits.push(format!("{rel} :: fn {name}"));
                }
            }
        }
        assert!(
            scanned >= 200,
            "只扫了 {scanned} 个 src 文件 ⇒ 扫描面失效（不是通过）"
        );
        assert!(
            hits.is_empty(),
            "以下函数把**本机挂钟**与**持久化时间列**写在同一处，落库口径将随服务器时区漂移\
             （UTC- 时区下 db_state_audit 的未来时间检查看不见）：\n{}\n\
             修法：改 `common::datetime::now_naive()`；若该挂钟确实只用于文件名/显示，\
             在 EXEMPT 表逐条带理由登记。",
            hits.join("\n")
        );

        // 控制组一：合成违规必须被抓（证明判据不是恒真）
        let synth = "async fn fake(db: &X) {
    let now = chrono::Local::now().naive_local();
    let am = ActiveModel { create_time: Set(Some(now)) };
}
";
        assert!(
            synth.contains("Local::now()") && db_write.is_match(synth),
            "合成违规未被判为落库+挂钟同处 ⇒ 判据失效，本锁是虚锁"
        );
        // 控制组二：合法用法**不得**被误报（显示串、文件名与 DB 时间分写的形态）
        let ok_display = "fn show() -> String {
    chrono::Local::now().format(\"%H:%M\").to_string()
}
";
        assert!(
            !db_write.is_match(ok_display),
            "纯显示函数被误判 ⇒ 会逼人放宽判据"
        );
    }

    use super::*;

    #[test]
    fn test_parse_query_date_valid() {
        // 合法日期应成功解析为某个 UTC NaiveDateTime（具体值依赖服务器时区，仅验证 Ok）
        assert!(parse_query_date("2026-08-05").is_ok());
    }

    #[test]
    fn test_parse_query_date_invalid() {
        // 非法格式应返回 400 错误（与 timezone 无关，确定性断言）
        let err = parse_query_date("2026-13-40");
        assert!(err.is_err());
        let err = err.unwrap_err();
        assert_eq!(err.code, 400);
    }

    #[test]
    fn test_b218_query_date_accepts_full_datetime() {
        // b218 P1 回归锁：前端 8 个视图的 value-format="YYYY-MM-DD HH:mm:ss" 会回传完整
        // 时间串（含 23:59:59），旧实现只认纯日期 ⇒ 这 8 类列表/导出选时间范围必 400。
        // 三种用户本地形态都必须成功，且与纯日期共用同一"本地 → UTC"换算口径。
        assert!(parse_query_date("2026-12-31 23:59:59").is_ok());
        assert!(parse_query_date("2026-12-31T23:59:59").is_ok());
        // 纯日期仍兼容（回归保护，不得因新增形态破坏既有调用方）
        assert!(parse_query_date("2026-08-05").is_ok());
        // 完整时刻与同日日起点必须是不同瞬间（证明没有把时刻截断成日期）
        let day_start = parse_query_date("2026-08-05 00:00:00").unwrap();
        let day_end = parse_query_date("2026-08-05 23:59:59").unwrap();
        assert!(day_end > day_start);
        // 非法时刻仍须 400（不得放宽成"任何非空字符串都放行"）
        assert_eq!(
            parse_query_date("2026-13-40 99:99:99").unwrap_err().code,
            400
        );
    }

    #[test]
    fn test_parse_cleanup_end_two_shapes() {
        // b221：清理区间 end 的两种形态必须落在"用户指定最后一格"，且互不越界。
        // 纯日期 → 当天末尾（23:59:59.999999999），不是次日、不是当日零点。
        let pure = parse_cleanup_end("2026-10-04").unwrap();
        let day_start = parse_query_date("2026-10-04").unwrap();
        let next_day = parse_query_date("2026-10-05").unwrap();
        assert_eq!(pure, next_day - chrono::Duration::nanoseconds(1));
        assert!(pure > day_start);
        // 完整时刻 → 该秒末尾，绝不多延一天（b218 后无条件 +1day 会多删一整天）。
        let exact = parse_cleanup_end("2026-10-04 23:59:59").unwrap();
        assert_eq!(
            exact,
            parse_query_date("2026-10-04 23:59:59").unwrap() + chrono::Duration::seconds(1)
                - chrono::Duration::nanoseconds(1)
        );
        // 23:59:59 与纯日期等价于"含当天全天"（都落在当天末，绝不多延到次日）。
        assert_eq!(
            exact, pure,
            "当天最后一秒与纯日期的清理上界应相同，都不越界到次日"
        );
        // 反例：早于当天的完整时刻，上界严格更早（证明未把时刻扩成整天）。
        let early = parse_cleanup_end("2026-10-04 08:00:00").unwrap();
        assert!(early < pure && early > day_start);
        assert_eq!(parse_cleanup_end("2026-13-40").unwrap_err().code, 400);
    }

    /// b229 P1：查询 end 与清理 end 共用单一事实源。纯日期 end 必须落在当天末，
    /// 绝不是当日零点（否则 `lte(end)` 漏掉整个结束日）。
    #[test]
    fn test_parse_query_end_is_single_source_and_includes_whole_day() {
        let day_start = parse_query_date("2026-10-04").unwrap();
        let query_end = parse_query_end("2026-10-04").unwrap();
        // 与清理出口同值（单一事实源，摘掉委托立即红）
        assert_eq!(query_end, parse_cleanup_end("2026-10-04").unwrap());
        // 纯日期 end 必须 > 当日零点（D1 缺陷反面：`lte(零点)` 漏整天）
        assert!(query_end > day_start, "纯日期 end 必须含全天而非停在零点");
        // 恰好落在次日零点前一纳秒
        assert_eq!(
            query_end,
            parse_query_date("2026-10-05").unwrap() - chrono::Duration::nanoseconds(1)
        );
        // 完整时刻 end 该秒末，与纯日期 end 等价（都是当天末）
        assert_eq!(parse_query_end("2026-10-04 23:59:59").unwrap(), query_end);
        assert_eq!(parse_query_end("2026-13-40").unwrap_err().code, 400);
    }

    /// b238 P2 证伪：用合成"本地→UTC"模拟夏令时切换日，证明新口径按**日历次日零点**
    /// 取上界，而不是固定 `base + 86400s`。本机 +08:00 无 DST，两种实现恒等，
    /// 只有注入合成时钟才能区别——这也是把计算抽成 `end_of_local_date_with` 的原因。
    #[test]
    fn dst_fall_back_day_end_is_next_calendar_midnight_not_fixed_24h() {
        // 回拨日：本地 2026-11-01 是 25 小时。次日零点 UTC 比"当日零点+24h"晚 1 小时。
        let s = "2026-11-01";
        let next = NaiveDate::from_ymd_opt(2026, 11, 2).unwrap();
        // 合成 to_utc：次日零点映射到"某固定 UTC + 25h"（模拟回拨后偏移 -1h）
        let anchor = NaiveDate::from_ymd_opt(2026, 11, 1)
            .unwrap()
            .and_time(NaiveTime::MIN);
        let fake_to_utc = |d: NaiveDate| -> Option<NaiveDateTime> {
            assert_eq!(d, next, "必须按日历走到次日，不是当日+固定秒数");
            Some(anchor + chrono::Duration::hours(25))
        };
        let end = end_of_local_date_with(s, calendar_next_day, fake_to_utc).unwrap();
        // 正确：次日零点(25h) - 1ns；旧缺陷"当日零点 + 24h - 1ns"会少算最后一小时
        let want = anchor + chrono::Duration::hours(25) - chrono::Duration::nanoseconds(1);
        let old_wrong = anchor + chrono::Duration::hours(24) - chrono::Duration::nanoseconds(1);
        assert_eq!(end, want);
        assert_ne!(end, old_wrong, "固定 +24h 在回拨日会漏掉最后一小时");
    }

    #[test]
    fn dst_spring_forward_day_end_is_next_calendar_midnight_not_fixed_24h() {
        // 前拨日：本地 2026-03-08 是 23 小时。次日零点 UTC 比"当日零点+24h"早 1 小时。
        let s = "2026-03-08";
        let next = NaiveDate::from_ymd_opt(2026, 3, 9).unwrap();
        let anchor = NaiveDate::from_ymd_opt(2026, 3, 8)
            .unwrap()
            .and_time(NaiveTime::MIN);
        let fake_to_utc = |d: NaiveDate| -> Option<NaiveDateTime> {
            assert_eq!(d, next);
            Some(anchor + chrono::Duration::hours(23))
        };
        let end = end_of_local_date_with(s, calendar_next_day, fake_to_utc).unwrap();
        let want = anchor + chrono::Duration::hours(23) - chrono::Duration::nanoseconds(1);
        let old_wrong = anchor + chrono::Duration::hours(24) - chrono::Duration::nanoseconds(1);
        assert_eq!(end, want);
        assert_ne!(end, old_wrong, "固定 +24h 在前拨日会多算一小时到次日");
    }

    /// b239：`LocalResult` 三态收敛——`Ambiguous` 按方向取一侧，绝不折叠成失败。
    ///
    /// 证伪方式：旧实现 `and_local_timezone(Local).single()?` 对 `Ambiguous` 返回 `None`，
    /// 本测试喂合成的 `Ambiguous(earliest, latest)`，旧实现下两个断言都会失败（`None != Some`）。
    #[test]
    fn local_result_ambiguous_picks_by_bias() {
        let earliest = Local.timestamp_opt(1_000_000_000, 0).single().unwrap();
        let latest = Local.timestamp_opt(1_003_600_000, 0).single().unwrap();
        assert!(earliest < latest, "chrono 约定 Ambiguous(earliest, latest)");
        let naive = NaiveDate::from_ymd_opt(2026, 11, 1)
            .unwrap()
            .and_hms_opt(0, 30, 0)
            .unwrap();
        let pick = |bias: LocalBias| {
            resolve_local_naive_with(naive, bias, |_| LocalResult::Ambiguous(earliest, latest))
        };
        assert_eq!(
            pick(LocalBias::Earliest),
            Some(earliest.with_timezone(&Utc).naive_local())
        );
        assert_eq!(
            pick(LocalBias::Latest),
            Some(latest.with_timezone(&Utc).naive_local())
        );
        assert_ne!(
            pick(LocalBias::Earliest),
            pick(LocalBias::Latest),
            "回拨日两个方向必须给出不同瞬间，否则 end 会漏掉重复的那一小时"
        );
        // Single 分支不受方向影响
        let single =
            resolve_local_naive_with(naive, LocalBias::Latest, |_| LocalResult::Single(earliest));
        assert_eq!(single, Some(earliest.with_timezone(&Utc).naive_local()));
    }

    /// b241 变异实证：墙钟串 → 毫秒在 DST 回拨日必须取 Earliest，而不是 `.single()` 折成 None(=0)。
    /// 用合成 `LocalResult::Ambiguous` 喂入——本机无 DST，真实 Local 下两种实现恒等。
    #[test]
    fn wallclock_millis_resolves_ambiguous_to_earliest_not_zero() {
        let naive = NaiveDate::from_ymd_opt(2026, 11, 1)
            .unwrap()
            .and_hms_opt(1, 30, 0)
            .unwrap();
        let early = Local.timestamp_opt(1_700_000_000, 0).single().unwrap();
        let late = Local.timestamp_opt(1_700_003_600, 0).single().unwrap();
        let got = wallclock_to_millis_with(naive, |_| LocalResult::Ambiguous(early, late));
        // 旧实现 `.single().unwrap_or_default()` ⇒ 0；新实现必须给出真实毫秒（较早那次）。
        assert_eq!(got, Some(early.timestamp_millis()));
        assert_ne!(got, Some(0));
        let wrong_single = LocalResult::Ambiguous(early, late)
            .single()
            .map(|t| t.timestamp_millis());
        assert_eq!(wrong_single, None, "对照组：旧口径确实折成 None");
    }

    /// b241：前拨空档的墙钟串同样探测到第一个合法瞬间，不折成 0。
    #[test]
    fn wallclock_millis_probes_gap_instead_of_zero() {
        let naive = NaiveDate::from_ymd_opt(2026, 3, 8)
            .unwrap()
            .and_hms_opt(2, 30, 0)
            .unwrap();
        let valid = Local.timestamp_opt(1_000_000_000, 0).single().unwrap();
        let got = wallclock_to_millis_with(naive, |_| LocalResult::None);
        // LocalResult::None 无真实时刻可探测 ⇒ 返回 None（调用方按缺失显示），但绝不静默折 0 当作"登录时刻"。
        assert_eq!(got, None);
        assert_ne!(got, Some(0));
        // 对照组：探测一次后命中合法瞬间 ⇒ 返回该瞬间
        let mut calls = 0;
        let probed = wallclock_to_millis_with(naive, |_| {
            calls += 1;
            if calls <= 1 {
                LocalResult::None
            } else {
                LocalResult::Single(valid)
            }
        });
        assert_eq!(probed, Some(valid.timestamp_millis()));
    }

    /// b239：前拨空档（墙钟不存在）向后探测到第一个合法瞬间，而不是整条请求 400。
    #[test]
    fn local_gap_probes_forward_to_first_valid_instant() {
        let naive = NaiveDate::from_ymd_opt(2026, 3, 8)
            .unwrap()
            .and_hms_opt(0, 0, 0)
            .unwrap();
        let valid = Local.timestamp_opt(1_000_000_000, 0).single().unwrap();
        let mut calls = 0;
        let got = resolve_local_naive_with(naive, LocalBias::Earliest, |probe| {
            calls += 1;
            if calls <= 2 {
                assert_eq!(probe, naive + chrono::Duration::minutes(calls - 1));
                LocalResult::None
            } else {
                LocalResult::Single(valid)
            }
        });
        assert_eq!(calls, 3, "必须逐分钟探测，不能在第一次 None 就放弃");
        assert_eq!(got, Some(valid.with_timezone(&Utc).naive_local()));
    }

    /// b239：探测有上限——整天不存在的日期（跨日时区跳变）仍返回 `None`，不无限循环。
    #[test]
    fn local_gap_probe_is_bounded() {
        let naive = NaiveDate::from_ymd_opt(2011, 12, 30)
            .unwrap()
            .and_hms_opt(0, 0, 0)
            .unwrap();
        let mut calls = 0;
        let got = resolve_local_naive_with(naive, LocalBias::Earliest, |_| {
            calls += 1;
            LocalResult::None
        });
        assert_eq!(got, None);
        assert_eq!(
            calls,
            LOCAL_GAP_PROBE_MINUTES + 1,
            "探测次数必须恰为上限+1（0..=上限），既不完全放弃也不无界"
        );
    }

    /// b239：纯日期分流判据必须打在输入**语法**上——合法日历日即使本地转换失败也不算完整时刻。
    #[test]
    fn pure_date_predicate_is_syntactic() {
        assert!(is_pure_date("2026-10-04"));
        assert!(
            is_pure_date("2024-02-29"),
            "闰日语法合法（是否转换成功是另一回事）"
        );
        assert!(!is_pure_date("2026-10-04 23:59:59"));
        assert!(!is_pure_date("2026-10-04T23:59:59"));
        assert!(!is_pure_date("2026-13-40"), "非法日历日不是纯日期");
        assert!(!is_pure_date(""));
    }

    /// b239 形状锁：`parse_query_end` 不得再用"转换成功"当纯日期判据
    /// （回退成 `parse_local_date_to_utc_naive(s).is_some()` 立即红）。仅扫生产段。
    #[test]
    fn query_end_pure_date_predicate_is_syntactic_shape_lock() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let raw = std::fs::read_to_string(root.join("src/common/datetime.rs")).unwrap();
        let prod = raw.split("#[cfg(test)]").next().unwrap_or(&raw);
        let at = prod
            .find("pub fn parse_query_end")
            .expect("parse_query_end 必须存在");
        let fn_text = &prod[at..];
        let end_at = fn_text.find("\n}").unwrap_or(fn_text.len());
        let fn_text = &fn_text[..end_at];
        assert!(
            fn_text.contains("is_pure_date"),
            "纯日期分流必须用语法判据 is_pure_date"
        );
        assert!(
            !fn_text.contains("parse_local_date_to_utc_naive(s).is_some()"),
            "不得把本地转换成功当作纯日期判据（空档/歧义时区会把合法日期判成 400）"
        );
    }

    /// b239：`format_local_epoch` 的三态——`Ambiguous` 取较早一次（此前渲染空串），
    /// `None` 才返回 `None`。合成 `LocalResult` 使本机无 DST 也可证伪。
    #[test]
    fn format_local_epoch_renders_ambiguous_earliest() {
        let earliest = Local.timestamp_opt(1_000_000_000, 0).single().unwrap();
        let latest = Local.timestamp_opt(1_003_600_000, 0).single().unwrap();
        let got = render_local_result(LocalResult::Ambiguous(earliest, latest));
        assert_eq!(got, Some(earliest.format(DATETIME_FORMAT).to_string()));
        assert!(got.as_deref().is_some_and(|s| !s.is_empty()));
        assert_eq!(render_local_result(LocalResult::None), None);
        assert_eq!(
            render_local_result(LocalResult::Single(earliest)),
            Some(earliest.format(DATETIME_FORMAT).to_string())
        );
        // 生产入口与内核同一口径（不是"写了没接线"）
        assert_eq!(
            format_local_epoch(1_000_000_000),
            Some(earliest.format(DATETIME_FORMAT).to_string())
        );
    }

    /// b238 P2 形状锁：生产 `parse_query_end` 的纯日期分支必须委托日历辅助函数，
    /// 不得回退成 `base + Duration::days(1)`（回拨/前拨日错误口径）。仅扫生产段。
    #[test]
    fn query_end_pure_date_uses_calendar_helper() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let raw = std::fs::read_to_string(root.join("src/common/datetime.rs")).unwrap();
        let prod = raw.split("#[cfg(test)]").next().unwrap_or(&raw);
        let at = prod
            .find("pub fn parse_query_end")
            .expect("parse_query_end 必须存在");
        let fn_text = &prod[at..];
        let end_at = fn_text.find("\n}").unwrap_or(fn_text.len());
        let fn_text = &fn_text[..end_at];
        assert!(
            fn_text.contains("end_of_local_date_with"),
            "parse_query_end 的纯日期分支必须委托 end_of_local_date_with（日历日口径）"
        );
    }

    /// b229 P1 形状锁：所有**查询** end_time 分支必须走 `parse_query_end`（含尾上界），
    /// 不得直连 `parse_query_date`（纯日期会被截成当日零点、`lte` 漏掉整个结束日）。
    /// 清理路径的 end 走 `parse_cleanup_end`（现委托 parse_query_end），同族已收敛。
    /// 采集面 = service/*.rs 全部生产码；体量下限防止扫描器塌成"扫不到=没有违规"。
    #[test]
    fn query_end_branch_never_uses_parse_query_date() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/service");
        let files = collect_rs(&root);
        assert!(
            files.len() >= 50,
            "采集面塌了（service/*.rs 不足 50 个）：{:?}",
            files.len()
        );
        let mut hits = Vec::new();
        for f in &files {
            let text = std::fs::read_to_string(f).expect("service 源码必须可读");
            let lines = strip_comments(&text);
            let v: Vec<&str> = lines.lines().collect();
            for (i, line) in v.iter().enumerate() {
                if line.contains("end_time.as_deref()") && line.contains("match") {
                    // 该 match 块的分支体在随后 4 行内
                    for body in v.iter().skip(i + 1).take(4) {
                        if body.contains("parse_query_date") {
                            hits.push(format!("{}:{} {}", f.display(), i + 1, body.trim()));
                            break;
                        }
                    }
                }
            }
        }
        assert!(
            hits.is_empty(),
            "查询 end 分支必须走 parse_query_end（含全天/含该秒），不得直连 parse_query_date：\n{}",
            hits.join("\n")
        );
    }

    #[test]
    fn test_parse_local_date_to_utc_naive_invalid_none() {
        assert!(parse_local_date_to_utc_naive("not-a-date").is_none());
    }

    // ---------- b431：查询时间区间唯一入口 ----------

    /// 空白端必须等同"未提供"：旧实现用 `!s.is_empty()` 判空白，`%20` 会进解析器 ⇒ 400。
    #[test]
    fn query_range_treats_blank_ends_as_absent() {
        for (b, e) in [
            (None, None),
            (Some(""), Some("")),
            (Some("   "), Some("\t")),
            (Some(" "), None),
            (None, Some("  ")),
        ] {
            let r = parse_query_range(b, e).expect("空白端不得报错");
            assert_eq!((r.begin, r.end), (None, None), "{b:?}/{e:?} 应视为未提供");
        }
    }

    #[test]
    fn query_range_allows_single_sided() {
        let r = parse_query_range(Some("2026-10-01"), None).unwrap();
        assert!(r.begin.is_some() && r.end.is_none());
        let r = parse_query_range(None, Some("2026-10-01")).unwrap();
        assert!(r.begin.is_none() && r.end.is_some());
        // 单侧 + 另一侧空白 = 单侧（空白不是"给了值"）
        let r = parse_query_range(Some("2026-10-01"), Some("  ")).unwrap();
        assert!(r.begin.is_some() && r.end.is_none());
    }

    /// 倒置区间必须 400 且点名两端——改造前是 `200 {"total":0,"rows":[]}`。
    #[test]
    fn query_range_rejects_inverted_bounds() {
        let err = parse_query_range(Some("2026-12-01"), Some("2026-01-01"))
            .expect_err("倒置区间必须报错，不得静默返回空集");
        assert_eq!(err.code, 400);
        assert!(
            err.message.contains("2026-12-01") && err.message.contains("2026-01-01"),
            "错误消息必须点名两端（用户才知道自己选反了），实际: {}",
            err.message
        );
        // 完整时刻同样适用
        let err = parse_query_range(Some("2026-12-01 10:00:00"), Some("2026-12-01 09:00:00"))
            .expect_err("时刻倒置必须报错");
        assert_eq!(err.code, 400);
    }

    /// 同一天（闭区间）必须合法，且 end 覆盖到当天最后一刻。
    #[test]
    fn query_range_same_day_is_valid_and_covers_the_day() {
        let r = parse_query_range(Some("2026-10-04"), Some("2026-10-04")).unwrap();
        let (b, e) = (r.begin.unwrap(), r.end.unwrap());
        assert!(b < e, "同日闭区间必须非空");
        let next_midnight = parse_query_date("2026-10-05").unwrap();
        assert!(e < next_midnight, "纯日期 end 不得越过次日零点");
        assert!(
            next_midnight - e <= chrono::Duration::seconds(1),
            "纯日期 end 必须覆盖到当天最后一刻"
        );
    }

    /// 非法格式沿用既有 400（不得折成"未提供"——那会让筛选条件静默失效）。
    #[test]
    fn query_range_malformed_stays_400() {
        let err = parse_query_range(Some("2026-13-40"), Some("2026-12-01")).expect_err("非法日期");
        assert_eq!(err.code, 400);
        assert!(err.message.contains("2026-13-40"));
    }

    /// 形状锁：查询区间解析不得再出现"手抄 8 行"的副本。
    ///
    /// 判据：生产码里 `parse_query_date(` / `parse_query_end(` 只允许出现在
    /// `common/datetime.rs`（本函数与 cleanup_range 的委托链）与 `common/cleanup_range.rs`；
    /// 其余位置必须走 [`parse_query_range`]。同时钉 `parse_query_range` 的调用点数量下限——
    /// 只锁"旧形态消失"会让"把解析整段删掉"也通过。
    #[test]
    fn range_parsing_has_no_hand_rolled_copies() {
        use crate::common::prod_scan;
        const ALLOW: &[&str] = &["src/common/datetime.rs", "src/common/cleanup_range.rs"];
        let files = prod_scan::prod_files(&prod_scan::Scan::default());
        prod_scan::require_volume(&files, 80, 20_000, "时间区间形状锁");
        let mut hits = Vec::new();
        let mut callers = 0usize;
        for f in &files {
            callers += f.text().matches("parse_query_range(").count();
            if ALLOW.contains(&f.rel.as_str()) {
                continue;
            }
            for (i, line) in f.lines.iter().enumerate() {
                if line.contains("parse_query_date(") || line.contains("parse_query_end(") {
                    hits.push(format!("{}:{} {}", f.rel, i + 1, line.trim()));
                }
            }
        }
        assert!(
            hits.is_empty(),
            "查询时间区间必须走 datetime::parse_query_range（trim/空白/倒置三条判据只此一份）；\
             直连 parse_query_date/parse_query_end 会各自漂移：\n{}",
            hits.join("\n")
        );
        assert!(
            callers >= 24,
            "parse_query_range 调用点只有 {callers} 处（预期 ≥24：15 个 service 的列表+导出\
             共 25 处），扫描器或改造被回退了"
        );
    }

    #[test]
    fn test_parse_local_date_to_utc_naive_invalid_none_kept() {
        assert!(parse_local_date_to_utc_naive("2026-02-30").is_none());
    }

    #[test]
    fn test_parse_local_date_to_utc_naive_valid_some() {
        assert!(parse_local_date_to_utc_naive("2026-08-05").is_some());
    }

    // ---------- 以下为补充覆盖：now/today、序列化、反序列化全分支 ----------

    fn dt(y: i32, mo: u32, d: u32, h: u32, mi: u32, s: u32) -> NaiveDateTime {
        NaiveDateTime::new(
            NaiveDate::from_ymd_opt(y, mo, d).expect("合法日期"),
            NaiveTime::from_hms_opt(h, mi, s).expect("合法时间"),
        )
    }

    #[test]
    fn now_naive_is_close_to_utc_now() {
        // now_naive 语义为 UTC：与 Utc::now().naive_local() 相差应 < 5 秒
        let before = Utc::now().naive_local();
        let now = now_naive();
        let after = Utc::now().naive_local();
        assert!(now >= before && now <= after, "now_naive 应落在查询区间内");
    }

    #[test]
    fn today_utc_matches_utc_date() {
        let expected = Utc::now().date_naive();
        assert_eq!(today_utc(), expected);
    }

    #[test]
    fn serialize_outputs_rfc3339_with_z() {
        let dt = dt(2026, 1, 2, 3, 4, 5);
        // 直接调用 serialize（经 serde_json::Serializer）
        let out = serde_json::to_string(&SerializeProbe(dt)).expect("序列化失败");
        assert_eq!(out, r#""2026-01-02T03:04:05Z""#);
    }

    /// 包装类型：复用 datetime::serialize 走完整 serde_json 路径
    #[derive(serde::Serialize)]
    struct SerializeProbe(#[serde(serialize_with = "serialize")] NaiveDateTime);

    #[test]
    fn deserialize_accepts_various_formats() {
        use serde_json::Value;
        let cases = [
            r#""2026-01-02T03:04:05Z""#,
            r#""2026-01-02T03:04:05+00:00""#,
            r#""2026-01-02 03:04:05""#,
            r#""2026-01-02T03:04:05""#,
        ];
        for c in cases {
            let v: Value = serde_json::from_str(c).unwrap();
            let deser: NaiveDateTime = deserialize(&v).expect("应解析成功");
            assert_eq!(deser, dt(2026, 1, 2, 3, 4, 5), "输入: {c}");
        }
    }

    #[test]
    fn deserialize_applies_utc_offset() {
        use serde_json::Value;
        // +08:00 → naive_utc 为 2026-01-02 03:04:05（本地 11:04:05 前移 8 小时）
        let v: Value = serde_json::from_str(r#""2026-01-02T11:04:05+08:00""#).unwrap();
        let deser: NaiveDateTime = deserialize(&v).expect("带偏移应解析成功");
        assert_eq!(deser, dt(2026, 1, 2, 3, 4, 5));
    }

    #[test]
    fn deserialize_rejects_invalid() {
        use serde_json::Value;
        let v: Value = serde_json::from_str(r#""not-a-date""#).unwrap();
        assert!(deserialize(&v).is_err());
    }

    #[test]
    fn serialize_opt_none_is_null_and_some_serializes() {
        #[derive(serde::Serialize)]
        struct OptProbe(#[serde(serialize_with = "serialize_opt")] Option<NaiveDateTime>);
        let none = serde_json::to_string(&OptProbe(None)).unwrap();
        assert_eq!(none, r#"null"#);
        let some = serde_json::to_string(&OptProbe(Some(dt(2026, 1, 2, 3, 4, 5)))).unwrap();
        assert_eq!(some, r#""2026-01-02T03:04:05Z""#);
    }

    #[test]
    fn deserialize_opt_handles_null_empty_and_valid() {
        use serde_json::Value;
        // null → None
        let v: Value = serde_json::json!(null);
        assert_eq!(deserialize_opt(&v).unwrap(), None);
        // 空串 → None
        let v: Value = serde_json::json!("");
        assert_eq!(deserialize_opt(&v).unwrap(), None);
        // RFC3339 → Some
        let v: Value = serde_json::json!("2026-01-02T03:04:05Z");
        assert_eq!(deserialize_opt(&v).unwrap(), Some(dt(2026, 1, 2, 3, 4, 5)));
        // 空格分隔 → Some
        let v: Value = serde_json::json!("2026-01-02 03:04:05");
        assert_eq!(deserialize_opt(&v).unwrap(), Some(dt(2026, 1, 2, 3, 4, 5)));
        // T 分隔 → Some
        let v: Value = serde_json::json!("2026-01-02T03:04:05");
        assert_eq!(deserialize_opt(&v).unwrap(), Some(dt(2026, 1, 2, 3, 4, 5)));
        // 非法 → Err
        let v: Value = serde_json::json!("garbage");
        assert!(deserialize_opt(&v).is_err());
    }

    #[test]
    fn deserialize_opt_applies_utc_offset() {
        use serde_json::Value;
        let v: Value = serde_json::json!("2026-01-02T11:04:05+08:00");
        assert_eq!(deserialize_opt(&v).unwrap(), Some(dt(2026, 1, 2, 3, 4, 5)));
    }

    #[test]
    fn deserialize_double_opt_tri_state_semantics() {
        #[derive(serde::Deserialize)]
        struct Dto {
            #[serde(default, deserialize_with = "deserialize_double_opt")]
            expire_time: Option<Option<NaiveDateTime>>,
        }
        // 字段缺省 → None（不修改）
        let d: Dto = serde_json::from_str("{}").unwrap();
        assert_eq!(d.expire_time, None);
        // 显式 null → Some(None)（清空 = 永不过期）
        let d: Dto = serde_json::from_str(r#"{"expire_time":null}"#).unwrap();
        assert_eq!(d.expire_time, Some(None));
        // 空串 → Some(None)（兼容前端清空后传空串）
        let d: Dto = serde_json::from_str(r#"{"expire_time":""}"#).unwrap();
        assert_eq!(d.expire_time, Some(None));
        // 有效日期串（空格分隔 / RFC3339）→ Some(Some(dt))
        let d: Dto = serde_json::from_str(r#"{"expire_time":"2026-01-02 03:04:05"}"#).unwrap();
        assert_eq!(d.expire_time, Some(Some(dt(2026, 1, 2, 3, 4, 5))));
        let d: Dto =
            serde_json::from_str(r#"{"expire_time":"2026-01-02T11:04:05+08:00"}"#).unwrap();
        assert_eq!(d.expire_time, Some(Some(dt(2026, 1, 2, 3, 4, 5))));
        // 非法串 → 解析失败（不静默降级为清空）
        assert!(serde_json::from_str::<Dto>(r#"{"expire_time":"garbage"}"#).is_err());
    }

    /// b233 B1：所有查询日期解析点必须挡住空串。
    ///
    /// 前端 daterange 清空会发空串（同 `deserialize_double_opt` 的兼容语义），而
    /// `parse_query_date("")` 返回 400。历史上 36 处用 `Some(s) if !s.is_empty()` 守卫，
    /// 但 gen_table/dict×2/notice 共 8 处漏网 ⇒ 用户清空日期筛选就报 400。
    /// 判据取真源码：service 目录下任何 `Some(x) => Some(...parse_query_...)` 的无守卫
    /// match arm 一律判红；合法形态有三种——`if !x.is_empty()` 守卫、`.filter(|s| !s.trim()
    /// .is_empty())` 前置过滤、或测试夹具字符串。
    #[test]
    fn all_query_date_parse_arms_guard_empty_string() {
        let service_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/service");
        let mut offenders: Vec<String> = Vec::new();
        for entry in
            std::fs::read_dir(&service_dir).expect("service 目录必须可读（读不到不得当成没有违例）")
        {
            let path = entry.expect("目录项必须可读").path();
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("service 源码必须可读");
            // 只取生产段（排除 #[cfg(test)] 夹具里故意构造的坏形状）
            let prod = text.split("#[cfg(test)]").next().unwrap_or(&text);
            for (i, line) in prod.lines().enumerate() {
                let l = line.trim();
                // 无守卫的 match arm：Some(x) => Some(... parse_query_date/end(x) ...)
                if l.starts_with("Some(")
                    && l.contains("=> Some(")
                    && (l.contains("parse_query_date(") || l.contains("parse_query_end("))
                    && !l.contains("is_empty()")
                {
                    offenders.push(format!(
                        "{}:{}: {}",
                        path.file_name().unwrap().to_string_lossy(),
                        i + 1,
                        l
                    ));
                }
            }
        }
        assert!(
            offenders.is_empty(),
            "查询日期解析存在无空串守卫的 match arm（清空日期筛选会 400）：\n{}",
            offenders.join("\n")
        );
    }

    /// b288：VO 显示型时间字段（create_time/update_time/last_login_time: Option<String>）
    /// 必须经 `format_utc_naive_local` 把库里的 UTC naive 换成真本地墙钟。
    /// 曾经 13 处用 `t.to_string()` 输出"UTC 裸串"，前端 `parseTime` 按空格=本地串解析
    /// ⇒ +08 部署早 8 小时（sys_oper_log 早先已按本口径修过同类）。本锁扫全部 service，
    /// 禁止任何 `.map(|t| t.to_string())` 时间字段再次出现，并要求新口径有实际命中
    /// （采集面下限，防扫描器失效恒绿）。
    #[test]
    fn vo_display_time_fields_use_local_wallclock_not_raw_utc_string() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/service");
        let files = crate::common::prod_scan::walk_rs(&dir);
        assert!(
            files.len() >= 20,
            "service 采集面失效（只扫到 {} 个 .rs）",
            files.len()
        );

        let raw_re = regex::Regex::new(
            r#"(create_time|update_time|last_login_time):\s*[a-z_]+\.[a-z_]+\.map\(\|t\| t\.to_string\(\)\)"#,
        )
        .unwrap();
        // b309：同族的第二种形态——`.map(|t| t.format("%Y-%m-%d %H:%M:%S"))`。
        // 它和 `.to_string()` 输出**同一个 UTC 裸串**（前者默认格式恰好就是它），
        // 但 b288 的判据只认后者，于是 sso/pat/report_board/job 五处漏网。
        // 判据抓"同一个变量名出现在 |x| 与 x.format 两处"，逐条比对避免无反向引用的误报。
        let map_fmt_re =
            regex::Regex::new(r#"\.map\(\|([a-z_]+)\|\s*([a-z_]+)\.format\("%Y-%m-%d %H:%M:%S"\)"#)
                .unwrap();
        let fixed_re = regex::Regex::new(r#"format_utc_naive_local"#).unwrap();
        let mut offenders = Vec::new();
        let mut fixed_count = 0usize;
        for f in &files {
            let Ok(src) = std::fs::read_to_string(f) else {
                continue;
            };
            for m in raw_re.find_iter(&src) {
                offenders.push(format!("{}: {}", f.display(), m.as_str()));
            }
            // 只扫生产段：测试夹具里的坏形状是判据的自证素材，不是待修缺陷
            let prod = src.split("#[cfg(test)]").next().unwrap_or(&src);
            for cap in map_fmt_re.captures_iter(prod) {
                if cap[1] == cap[2] {
                    offenders.push(format!(
                        "{}: {}",
                        f.display(),
                        cap.get(0).map(|m| m.as_str()).unwrap_or("")
                    ));
                }
            }
            fixed_count += fixed_re.find_iter(&src).count();
        }
        assert!(
            offenders.is_empty(),
            "VO 显示型时间字段用 UTC 裸串 t.to_string()（前端早 8 小时）：\n{}",
            offenders.join("\n")
        );
        assert!(
            fixed_count >= 13,
            "format_utc_naive_local 命中有 {} < 13 ⇒ 采集面/修复失效，不得判绿",
            fixed_count
        );

        // 合成双向：坏写法必须被 raw_re 抓、好写法不得误报
        assert!(raw_re.is_match("create_time: m.create_time.map(|t| t.to_string()),"));
        assert!(!raw_re.is_match(
            "create_time: m.create_time.map(crate::common::datetime::format_utc_naive_local),"
        ));
        // b336：`map_fmt_re` 的双向 —— DB naive 的 `.format()` 必须抓，
        // 而「配置时区墙钟」那支（`format_tz_wallclock`，参数类型是 DateTime<Tz>）不是
        // UTC 裸串，不得误报（否则 b335 的 job 下次执行时间会被判成回归）。
        assert!(
            map_fmt_re
                .is_match("create_time: m.create_time.map(|t| t.format(\"%Y-%m-%d %H:%M:%S\")),")
        );
        assert!(
            !map_fmt_re.is_match(".map(|dt| crate::common::datetime::format_tz_wallclock(&dt)),")
        );
    }

    // ==================== b346：用户可见日界的单一入口锁 ====================

    /// 本地日界换算的自洽性：`local_day_start_utc(today_local())` 换回本地必须是当天 00:00。
    ///
    /// 为什么这条不能在 UTC 环境下失活：断言的是"往返一致"，任何时区都成立；
    /// 另外在非零偏移的时区额外断言"不等于 UTC 日界"——那正是本次修复要分开的两件事
    /// （CI 常跑在 UTC，仅靠"插一条凌晨数据"的行为断言会在那里假绿）。
    #[test]
    fn local_day_start_round_trips_to_local_midnight() {
        use chrono::TimeZone;
        let today = today_local();
        let start = local_day_start_utc(today).expect("本地日界换算必须有解");
        let back = chrono::Local.from_utc_datetime(&start);
        assert_eq!(back.date_naive(), today, "换回本地后必须还是同一天");
        assert_eq!(back.time(), NaiveTime::MIN, "换回本地后必须是 00:00:00");

        if local_utc_offset_minutes() != 0 {
            assert_ne!(
                start,
                today.and_time(NaiveTime::MIN),
                "非 UTC 时区下本地日界与 UTC 日界必须是两个不同的时刻（这就是本轮的缺陷面）"
            );
        }
        // `local_day_key` 与日界同源：起点那条记录必须落在今天的键上
        assert_eq!(local_day_key(start), today.format("%Y-%m-%d").to_string());
        assert_eq!(local_day_date(start), today);
    }

    /// 三方言的分桶表达式都必须带同一个偏移，且列名被原样嵌入（防 SQL 注入式的拼接失控）。
    #[test]
    fn day_bucket_sql_embeds_the_same_offset_in_all_dialects() {
        let off = local_utc_offset_minutes();
        for d in [SqlDialect::Sqlite, SqlDialect::Postgres, SqlDialect::MySql] {
            let sql = day_bucket_sql(d, "create_time");
            assert!(sql.contains("create_time"), "{d:?} 丢失了列名: {sql}");
            assert!(
                sql.contains(&format!("{off:+}"))
                    || sql.contains(&format!("mins => {off}"))
                    || sql.contains(&format!("INTERVAL {off} MINUTE")),
                "{d:?} 的分桶表达式没有带上本地偏移 {off}: {sql}"
            );
        }
        // 方言间必须真的不同（同一串返回三遍 = 其中两个方言语法必错）
        assert_ne!(
            day_bucket_sql(SqlDialect::Sqlite, "c"),
            day_bucket_sql(SqlDialect::Postgres, "c")
        );
        assert_ne!(
            day_bucket_sql(SqlDialect::Postgres, "c"),
            day_bucket_sql(SqlDialect::MySql, "c")
        );
    }

    /// 生产码里**不得**再用 `today_utc()` 做"今日/近 N 天"的窗口起点。
    ///
    /// 立的案：同一屏上三个数字用了两套日界——dashboard 的「今日异常 IP」「今日登录」
    /// 走 `today_utc()`（+08 部署下 = 北京 08:00…次日 08:00），而登录日志列表按"今日"
    /// 筛选、任务统计分桶走本地日（北京 00:00…24:00）。管理员把卡片数字与列表行数对账，
    /// 永远差一段，且凌晨的爆破完全不计入"今日"。
    ///
    /// 判据是**调用形态**而非某个变量名：`::today_utc()` 出现即违规（定义处 `fn today_utc()`
    /// 不含 `::`，天然不误伤）。用户可见口径只有两个入口：
    /// [`today_local`]（日界）与 [`local_day_key`] / [`day_bucket_sql`]（分桶）。
    ///
    /// 反方向的自检也在里面：本函数必须真实扫到足量文件，否则目录改名后锁会空转。
    #[test]
    fn user_visible_day_windows_never_use_the_utc_boundary() {
        let scan = crate::common::prod_scan::Scan::default();
        let files = crate::common::prod_scan::prod_files(&scan);
        crate::common::prod_scan::require_volume(&files, 200, 50_000, "用户可见日界锁");

        let mut hits: Vec<String> = Vec::new();
        for file in &files {
            for (i, line) in file.lines.iter().enumerate() {
                if line.contains("::today_utc()") {
                    hits.push(format!("{}:{} {}", file.rel, i + 1, line.trim()));
                }
            }
        }
        assert!(
            hits.is_empty(),
            "以下位置仍在用 UTC 日界（用户可见的\"今日/近 N 天\"必须走 today_local + \
             local_day_start_utc，分桶走 day_bucket_sql / local_day_key）：\n{}",
            hits.join("\n")
        );

        // 正向自证：口径函数确实存在且被判据覆盖面内（防止"锁扫的是空集而没人发现"）
        assert!(
            files
                .iter()
                .any(|f| f.rel == "src/common/datetime.rs"
                    && f.text().contains("pub fn today_local(")),
            "扫描面里看不到 today_local 的定义 ⇒ 采集口径失效"
        );
    }

    #[test]
    fn saturating_time_helpers_never_panic_on_extreme_values() {
        let now = NaiveDate::from_ymd_opt(2026, 12, 16)
            .expect("合法日期")
            .and_hms_opt(12, 0, 0)
            .expect("合法时刻");
        let three_days_ago = now - chrono::Duration::days(3);

        assert_eq!(days_ago_saturating(now, 1), now - chrono::Duration::days(1));
        assert_eq!(days_ago_saturating(now, 0), NaiveDateTime::MIN);
        assert_eq!(days_ago_saturating(now, -1), NaiveDateTime::MIN);
        assert_eq!(days_ago_saturating(now, i64::MAX), NaiveDateTime::MIN);
        assert_eq!(cutoff_days_ago(i64::MAX), NaiveDateTime::MIN);
        assert!(
            cutoff_days_ago(30) <= now_naive() - chrono::Duration::days(30),
            "快捷入口应真实按当前时间回溯"
        );

        assert_eq!(
            add_hours_saturating(now, 1),
            now + chrono::Duration::hours(1)
        );
        assert_eq!(add_hours_saturating(now, i64::MAX), NaiveDateTime::MAX);
        assert_eq!(add_hours_saturating(now, i64::MIN), NaiveDateTime::MIN);

        assert_eq!(
            minutes_ago_saturating(now, 5),
            now - chrono::Duration::minutes(5)
        );
        assert_eq!(minutes_ago_saturating(now, 0), now);
        assert_eq!(minutes_ago_saturating(now, -5), now);
        assert_eq!(minutes_ago_saturating(now, i64::MAX), NaiveDateTime::MIN);

        assert_eq!(
            checked_add_seconds(now, 60),
            Some(now + chrono::Duration::seconds(60))
        );
        assert_eq!(checked_add_seconds(now, 0), Some(now));
        assert_eq!(checked_add_seconds(now, u64::MAX), None);
        assert_eq!(
            checked_add_seconds(now, (i64::MAX as u64) + 1),
            None,
            "u64 超出 i64 不得回绕成负秒"
        );
        assert_eq!(
            checked_add_seconds(now, i64::MAX as u64),
            None,
            "chrono 秒数上限之外不得 panic"
        );

        assert!(elapsed_at_least_days(three_days_ago, now, 3));
        assert!(!elapsed_at_least_days(
            now - chrono::Duration::days(2),
            now,
            3
        ));
        assert!(!elapsed_at_least_days(three_days_ago, now, 0));
        assert!(!elapsed_at_least_days(three_days_ago, now, u64::MAX));
        assert!(!elapsed_at_least_days(
            three_days_ago,
            now,
            (i64::MAX as u64) + 1
        ));
    }
}
