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
//!   因为唯一不可逆点的幂等判据会让"跑一半"永久不再被修）。
//!
//! 它刻意不写单元测试——伪造 `QueryResult` 的夹具不等于生产码真实产出的形状（AGENTS ㉓），
//! 判据落在形状锁 `handler::api_contract_guard::raw_sql_decoding_must_not_fold_errors`（三条腿：
//! SCIM 两份文件的**承诺面 0 处折叠**、各消费者的 **`raw_cell::` 接线点数下限**、
//! 全生产码的**棘轮只许降**）与 SCIM 分页契约的集成用例
//! （`integration_tests::scim` / `scim_groups` 的 `totalResults`）上，两侧都由盘上变异证伪。

use sea_orm::QueryResult;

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

/// 由聚合查询（`COUNT(*)` 之类）的单行结果求总数。
///
/// 聚合查询不可能没有行，所以"没有结果行"与"解码失败"同样属于读不出来，一律 `Err`：
/// 把它折成 `0` 会让"有内容但总数读失败"这种自相矛盾的响应合法地发出去。
pub fn aggregate_count(count_row: Option<QueryResult>, column: &str) -> Result<i64, String> {
    let row = count_row.ok_or_else(|| format!("聚合结果缺失数据行：列 `{column}` 无从读取"))?;
    required_i64(&row, column)
}
