// stepby-axum/src/repository/sys_frontend_error.rs
//! sys_frontend_error 数据访问层（前端异常与性能监控，物理删除）
//!
//! 继承 BaseRepository 通用 CRUD，扩展前端异常特有查询：
//! - 多条件分页（level / source / name 模糊 / 时间范围，按 create_time 倒序）
//! - 批量插入（前端一次上报多条）
//! - 批量删除 / 保留期清理

use chrono::NaiveDateTime;
use sea_orm::*;

use crate::common::like_contains;
use crate::common::sort::SortOrder;
use crate::entity::sys_frontend_error::{ActiveModel, Column, Entity as SysFrontendError, Model};
use crate::repository::base::BaseRepository;

/// 保留期清理的来源口径（批七十九：性能采样与错误信号分档保留）
///
/// 刻意用枚举而不是 `include: bool`：布尔传反就是把"只清性能采样"执行成
/// "清掉所有错误日志"，而这类物理删除不可回滚。
#[derive(Debug, Clone, Copy)]
pub enum SourceFilter<'a> {
    /// 仅这些来源
    Only(&'a [String]),
    /// 除这些来源之外
    Except(&'a [String]),
}

/// 前端异常 Repository
#[derive(Clone)]
pub struct SysFrontendErrorRepository {
    base: BaseRepository<SysFrontendError>,
}

impl SysFrontendErrorRepository {
    /// 数据库句柄（服务层需要开启事务时使用）。
    pub fn db(&self) -> &DatabaseConnection {
        self.base.db()
    }

    pub fn new(db: DatabaseConnection) -> Self {
        Self {
            base: BaseRepository::new(db),
        }
    }

    /// 按 id 查询单条
    pub async fn find_by_id(&self, id: i64) -> Result<Option<Model>, DbErr> {
        SysFrontendError::find_by_id(id).one(self.base.db()).await
    }

    /// 多条件分页查询（level/source/device_type 精确，name 模糊，时间范围，按 id 倒序）
    ///
    /// `exclude_source`：来源**排除**列表（`NOT IN`）。与 `source` 互补——
    /// 表里 99.9% 是 `source='vital'` 的 Web Vitals 采样（实测 101 272 / 101 342），
    /// 而 `source` 只能等值命中，导致「前端错误」页首屏被性能采样占满、
    /// 想只看异常必须逐个来源查 8 次。这里给一个反向条件，让页面能"默认排除采样"。
    ///
    /// **两个参数由调用方裁决、本函数不做冲突判断**（b457）：`SourceScope::resolve`
    /// 是唯一裁决点（包含优先），仓储只按裁决结果二选一。若这里再判一次，
    /// 就出现了第二份冲突语义——而两份判据必然漂（本仓多次教训）。
    /// 维护约定：调用方必须传**互斥**的两个值（`source` 有值时 `exclude` 为 `None`）。
    /// 若两者都传了，本函数的行为是"`source` 优先"（与裁决点同向，但**不作为契约**）。
    ///
    /// `sort`：动态排序（方案 B，白名单已在 service 层解析为 `SortOrder`）；
    /// `None` 时回退默认 `id DESC`。
    #[allow(clippy::too_many_arguments)]
    pub async fn find_page_filtered(
        &self,
        offset: u64,
        limit: u64,
        level: Option<&str>,
        source: Option<&str>,
        exclude_source: Option<&[String]>,
        name: Option<&str>,
        device_type: Option<&str>,
        begin_time: Option<NaiveDateTime>,
        end_time: Option<NaiveDateTime>,
        tenant_scope: Option<i64>,
        tenant_filter: Option<i64>,
        sort: Option<SortOrder<Column>>,
    ) -> Result<(Vec<Model>, u64), DbErr> {
        let mut query = SysFrontendError::find();
        // 多租户：租户操作者仅见本租户记录；平台（None）不过滤
        if let Some(t) = tenant_scope {
            query = query.filter(Column::TenantId.eq(t));
        }
        // 显式「按租户筛选」（`[ui].tenant_filter`）：与 tenant_scope 相与 ⇒ 只收窄
        if let Some(tid) = tenant_filter {
            query = query.filter(Column::TenantId.eq(tid));
        }
        if let Some(l) = level {
            query = query.filter(Column::Level.eq(l));
        }
        // 来源维：**包含优先**（b457）。两者同时给时若都拼进谓词，
        // `source = ? AND source NOT IN (?)` 恒为空集，而界面把它显示成「没有数据」，
        // 与「确实没有」同形（真机：source=vital & excludeSource=vital 得 total=0，
        // 而表里有 6920 行 vital）。裁决点收在服务层 `SourceScope::resolve`，
        // 这里只按裁决结果二选一，不再各自判断。
        match source {
            Some(s) => {
                query = query.filter(Column::Source.eq(s));
            }
            None => {
                // 空切片视同不过滤。sea-query 把 `NOT IN (空)` 折成永真 `1 = 1`，
                // 与「不加这条谓词」同果——拦掉只为少一条恒真谓词，不是防非法 SQL。
                if let Some(ex) = exclude_source.filter(|v| !v.is_empty()) {
                    query = query.filter(Column::Source.is_not_in(ex.iter().cloned()));
                }
            }
        }
        if let Some(n) = name {
            query = query.filter(Column::Name.like(like_contains(n)));
        }
        // 设备类型分桶筛选（FCP-011）：mobile / tablet / desktop
        if let Some(d) = device_type {
            query = query.filter(Column::DeviceType.eq(d));
        }
        if let Some(begin) = begin_time {
            query = query.filter(Column::CreateTime.gte(begin));
        }
        if let Some(end) = end_time {
            query = query.filter(Column::CreateTime.lte(end));
        }
        let total = query.clone().count(self.base.db()).await?;
        // 动态排序（白名单已解析）或默认 id 倒序
        let rows = match sort {
            Some(s) => query.order_by(s.column, s.dir).order_by_desc(Column::Id),
            None => query.order_by_desc(Column::Id),
        }
        .offset(offset)
        .limit(limit)
        .all(self.base.db())
        .await?;
        Ok((rows, total))
    }

    /// 插入单条
    pub async fn insert(&self, model: ActiveModel) -> Result<Model, DbErr> {
        self.base.insert(model).await
    }

    /// 批量插入（前端一次上报多条）。返回插入条数（单语句批量插入，条数即入参长度）。
    pub async fn insert_many(&self, models: Vec<ActiveModel>) -> Result<u64, DbErr> {
        let n = models.len() as u64;
        if models.is_empty() {
            return Ok(0);
        }
        SysFrontendError::insert_many(models)
            .exec(self.base.db())
            .await?;
        Ok(n)
    }

    /// 批量删除（物理删除）
    ///
    /// 多租户：`tenant_scope = Some(tid)` → 仅删除本租户记录；`None`（平台）→ 不过滤。
    pub async fn delete_by_ids(
        &self,
        ids: Vec<i64>,
        tenant_scope: Option<i64>,
    ) -> Result<DeleteResult, DbErr> {
        let mut query = SysFrontendError::delete_many().filter(Column::Id.is_in(ids));
        if let Some(t) = tenant_scope {
            query = query.filter(Column::TenantId.eq(t));
        }
        query.exec(self.base.db()).await
    }

    /// 删除 N 天前的记录（保留期清理）
    ///
    /// 多租户：`tenant_scope = Some(tid)` → 仅删除本租户记录；`None`（平台）→ 不过滤。
    pub async fn delete_older_than(
        &self,
        cutoff: NaiveDateTime,
        tenant_scope: Option<i64>,
    ) -> Result<DeleteResult, DbErr> {
        let mut query = SysFrontendError::delete_many().filter(Column::CreateTime.lt(cutoff));
        if let Some(t) = tenant_scope {
            query = query.filter(Column::TenantId.eq(t));
        }
        query.exec(self.base.db()).await
    }

    /// 按时间 + 来源集合删除（保留期分档，批七十九），返回受影响行数。
    ///
    /// 多租户与其它删除口径同义：`tenant_scope = Some(tid)` → 仅本租户；`None`（平台）→ 不过滤。
    ///
    /// 空来源集合直接返回 0 且不执行删除。理由**不是**"非法 SQL"——sea-query 1.0.2 会把空集合的
    /// `IN` / `NOT IN` 折成常量谓词（`backend/query_builder.rs` 里 `if t.is_empty()` 那两条分支：
    /// `IN` ⇒ `1 = 2` 永假、`NOT IN` ⇒ `1 = 1` 永真），任何方言都能执行。
    /// 危险在 `Except(空)`：折成永真就是"没有要排除的来源 ⇒ 整表都是其余"，一次保留期清理会把
    /// 全部历史行删掉。今天唯一的调用点（`clean_split_vital`）传的是单元素数组，这一支结构上
    /// 不可达——短路的职责是把"将来有人传空切片"这个一眼就能犯的错拦在入口，而不是修当前行为。
    /// `Only(空)` 那一支两条路径同果（永假 ⇒ 零行），在那条路径上短路只是省一次往返。
    pub async fn delete_older_than_sources(
        &self,
        cutoff: NaiveDateTime,
        tenant_scope: Option<i64>,
        filter: SourceFilter<'_>,
    ) -> Result<u64, DbErr> {
        self.delete_older_than_sources_conn(self.base.db(), cutoff, tenant_scope, filter)
            .await
    }

    /// 按时间 + 来源集合删除（指定连接版，b271）：供「vital / 其余」两档清理在**同一事务**
    /// 内提交——改造前两条 DELETE 各自提交，第二条失败时第一条已落库而函数返回 Err，
    /// 清理结果不可重放，计数也与真实清理量不一致。
    ///
    /// 谓词与 [`Self::delete_older_than_sources`] 共用本实现（两条路径不得各写一份）。
    pub async fn delete_older_than_sources_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        cutoff: NaiveDateTime,
        tenant_scope: Option<i64>,
        filter: SourceFilter<'_>,
    ) -> Result<u64, DbErr> {
        let sources: &[String] = match filter {
            SourceFilter::Only(v) | SourceFilter::Except(v) => v,
        };
        if sources.is_empty() {
            return Ok(0);
        }
        let mut query = SysFrontendError::delete_many().filter(Column::CreateTime.lt(cutoff));
        query = match filter {
            SourceFilter::Only(v) => query.filter(Column::Source.is_in(v.iter().cloned())),
            SourceFilter::Except(v) => query.filter(Column::Source.is_not_in(v.iter().cloned())),
        };
        if let Some(t) = tenant_scope {
            query = query.filter(Column::TenantId.eq(t));
        }
        let result = query.exec(conn).await?;
        Ok(result.rows_affected)
    }

    /// 按时间范围删除（边界含端点，任一侧可为空）
    ///
    /// 多租户：`tenant_scope = Some(tid)` → 仅删除本租户记录；`None`（平台）→ 不过滤。
    pub async fn delete_by_time_range(
        &self,
        begin: Option<NaiveDateTime>,
        end: Option<NaiveDateTime>,
        tenant_scope: Option<i64>,
    ) -> Result<DeleteResult, DbErr> {
        let mut query = SysFrontendError::delete_many();
        if let Some(t) = tenant_scope {
            query = query.filter(Column::TenantId.eq(t));
        }
        if let Some(b) = begin {
            query = query.filter(Column::CreateTime.gte(b));
        }
        if let Some(e) = end {
            query = query.filter(Column::CreateTime.lte(e));
        }
        query.exec(self.base.db()).await
    }

    /// 聚合统计：按 source 分组计数（仪表盘/概览用）
    ///
    /// 多租户：`tenant_scope = Some(tid)` → 仅统计本租户；`None`（平台）→ 全量。
    ///
    /// `exclude_source`（b450）：与列表**同一份**来源排除集合。统计与列表各写一套口径，
    /// 就会出现"列表按默认排除采样只剩 0 条、上方来源分布却只显示 vital 一柱"这种
    /// 同屏自相矛盾的画面（b450 真机取证：`bySource=[{vital:6920}]` 而列表 total=0）。
    pub async fn stats_by_source(
        &self,
        begin: chrono::NaiveDateTime,
        end: chrono::NaiveDateTime,
        include_source: Option<&str>,
        exclude_source: Option<&[String]>,
        tenant_scope: Option<i64>,
    ) -> Result<Vec<(String, i64)>, DbErr> {
        use sea_orm::sea_query::Expr;
        // b338：来源分布与趋势线必须描述**同一个窗口**。原实现不带时间条件（全量），
        // 于是"最近 7 天趋势"旁边的"来源分布"实际统计的是建库以来所有错误——两个数字
        // 互相矛盾时，值班无法判断该信哪一个。
        let mut query = SysFrontendError::find()
            .select_only()
            .column(Column::Source)
            .column_as(Expr::col(Column::Id).count(), "cnt")
            .filter(Column::CreateTime.gte(begin))
            .filter(Column::CreateTime.lte(end));
        // 来源维：**包含优先**（与 `find_page_filtered` / `build_daily_sql` 同一裁决，
        // 裁决点在服务层 `SourceScope::resolve`）。b457 立案：统计此前完全不认 `source`，
        // 于是"选了来源"之后列表被收窄、分布图仍画全量，同屏两套口径。
        match include_source.map(str::trim).filter(|s| !s.is_empty()) {
            Some(src) => {
                query = query.filter(Column::Source.eq(src));
            }
            None => {
                // 空切片视同不过滤（sea-query 会把 `NOT IN (空)` 折成永真 `1=1`，
                // 与"不加这条谓词"同果；这里拦掉只为少一条恒真谓词）
                if let Some(ex) = exclude_source.filter(|v| !v.is_empty()) {
                    query = query.filter(Column::Source.is_not_in(ex.iter().cloned()));
                }
            }
        }
        if let Some(t) = tenant_scope {
            query = query.filter(Column::TenantId.eq(t));
        }
        let rows: Vec<(String, i64)> = query
            .group_by(Column::Source)
            .order_by_desc(Expr::col(Column::Id).count())
            .into_tuple::<(String, i64)>()
            .all(self.base.db())
            .await?;
        Ok(rows)
    }

    /// 聚合统计：最近 N 天每日条数（趋势图用）
    ///
    /// 多租户：`tenant_scope = Some(tid)` → 仅统计本租户；`None`（平台）→ 全量。
    ///
    /// `exclude_source`（b450）与 `stats_by_source` **同一份**排除集合：两条曲线画在
    /// 同一张卡片上，口径不一致就会出现"来源分布里 vital 占 99%，趋势线却全 0"。
    ///
    /// 原实现写死 `AND level='error'`（b450 真机取证）：vital 采样全部以 `level='info'`
    /// 落库 ⇒ 这个表在真实数据上**恒为 0**，而卡片标题是「每日异常趋势」，看图的人会
    /// 得出"7 天没有任何前端异常"的结论。采样本该由 `exclude_source` 排除，不该靠
    /// 一条把 info 级真实告警一并丢掉的 level 谓词来"顺带"实现。
    pub async fn stats_daily_errors(
        &self,
        begin_time: chrono::NaiveDateTime,
        end_time: chrono::NaiveDateTime,
        include_source: Option<&str>,
        exclude_source: Option<&[String]>,
        tenant_scope: Option<i64>,
    ) -> Result<Vec<(String, i64)>, DbErr> {
        use chrono::Duration;
        use std::collections::HashMap;
        // b346：窗口两端是**本地**日界对应的 UTC 瞬时（见 service 的默认窗口），
        // 所以"哪一天"必须按本地日折算，不能拿 UTC 的 `.date()`——+08 部署下 begin 的
        // UTC 日期是本地日期的前一天，序列会多出一天（实测 8 桶 vs 期望 7 桶）。
        let start = crate::common::datetime::local_day_date(begin_time);
        let days = (crate::common::datetime::local_day_date(end_time) - start).num_days() + 1;
        let db = self.base.db();
        let backend = db.get_database_backend();
        let bucket = crate::common::datetime::day_bucket_sql(
            crate::common::datetime::SqlDialect::of(backend),
            "create_time",
        );
        let (sql, values) = build_daily_sql(
            backend,
            &bucket,
            begin_time,
            end_time,
            include_source,
            exclude_source,
            tenant_scope,
        );
        let rows = db
            .query_all_raw(Statement::from_sql_and_values(backend, sql, values))
            .await?;
        let mut counts: HashMap<String, i64> = HashMap::with_capacity(rows.len());
        for row in rows {
            let d: String = row.try_get("", "d")?;
            // 折成 0 时趋势图上"那天没有前端错误"与"计数读不出来"同形 ⇒ 走通道缺省档（留痕 + 计数）
            let c = crate::common::raw_cell::cell_i64(&row, "c");
            counts.insert(d, c);
        }
        let mut result = Vec::with_capacity(days as usize);
        for i in 0..days {
            let date = start + Duration::days(i);
            let date_str = date.format("%Y-%m-%d").to_string();
            let count = counts.get(&date_str).copied().unwrap_or(0);
            result.push((date_str, count));
        }
        Ok(result)
    }
}

/// 构造「每日条数」趋势 SQL 与绑定值（纯函数：无 IO，可单测钉住谓词形状）。
///
/// 抽出来的理由（b450）：这段是**手写 SQL + 手排占位符**，最容易出错的两件事
/// ——"漏了排除来源谓词"和"参数顺序与占位符错位"——在集成测试里分别表现为
/// "数字偏大"和"三方言里只有一个炸"，都很难在小数据集上看出来。做成纯函数后
/// 可以逐方言断言 SQL 文本与 values 长度，不依赖任何数据库。
///
/// 谓词组成（顺序固定，改动必须同步 `assert`）：
/// 1. `create_time >= $1 AND create_time <= $2`
/// 2. `AND source NOT IN (…)`（仅当排除集合非空；空白元素视同未提供）
/// 3. `AND $n = tenant_id`（仅当租户受限）
///
/// **不得**出现 `level='error'`：vital 采样以 `level='info'` 落库，写死 level 会让
/// 真实数据上的趋势线恒为 0（b450 真机取证：6920 行全部 level='info'）。
fn build_daily_sql(
    backend: DatabaseBackend,
    bucket: &str,
    begin: chrono::NaiveDateTime,
    end: chrono::NaiveDateTime,
    include_source: Option<&str>,
    exclude_source: Option<&[String]>,
    tenant_scope: Option<i64>,
) -> (String, Vec<sea_orm::Value>) {
    let ph = |i: usize| -> String {
        if backend == DatabaseBackend::Postgres {
            format!("${i}")
        } else {
            "?".to_string()
        }
    };
    let mut values: Vec<sea_orm::Value> = vec![begin.into(), end.into()];
    let mut clauses = String::new();
    // 来源维：**包含优先**（与服务层 `SourceScope::resolve` 同一份裁决）。
    // 两者同时给时若都拼进 SQL，`source = ? AND source NOT IN (?)` 会恒为空集——
    // 而界面上那表现为"没有数据"，与"确实没有"同形（b457 立案）。
    let include = include_source.map(str::trim).filter(|s| !s.is_empty());
    match include {
        Some(src) => {
            clauses.push_str(&format!(" AND source = {}", ph(values.len() + 1)));
            values.push(src.to_string().into());
        }
        None => {
            // 空白元素视同未提供：与 `stats_by_source` 的 `filter(|v| !v.is_empty())` 同一口径
            let excluded: Vec<&String> = exclude_source
                .map(|v| v.iter().filter(|s| !s.trim().is_empty()).collect())
                .unwrap_or_default();
            if !excluded.is_empty() {
                let placeholders: Vec<String> = (0..excluded.len())
                    .map(|i| ph(values.len() + i + 1))
                    .collect();
                clauses.push_str(&format!(" AND source NOT IN ({})", placeholders.join(", ")));
                for s in &excluded {
                    values.push((*s).clone().into());
                }
            }
        }
    }
    if let Some(t) = tenant_scope {
        // 列在前、值在后：与全仓其余 SQL 同形。改造前写成 `{ph} = tenant_id`（值在左），
        // SQL 能跑但读起来像"用常量给列赋值"，且是与"列 = 值"约定相反的第二形态。
        clauses.push_str(&format!(" AND tenant_id = {}", ph(values.len() + 1)));
        values.push(t.into());
    }
    let sql = format!(
        "SELECT {bucket} AS d, COUNT(*) AS c \
         FROM sys_frontend_error WHERE create_time >= {} AND create_time <= {}{clauses} \
         GROUP BY {bucket} ORDER BY d ASC",
        ph(1),
        ph(2)
    );
    (sql, values)
}
#[cfg(test)]
mod b450_stats_sql {
    use super::*;

    fn dt() -> chrono::NaiveDateTime {
        chrono::NaiveDate::from_ymd_opt(2026, 12, 1)
            .expect("2026-12-01 合法")
            .and_hms_opt(0, 0, 0)
            .expect("00:00:00 合法")
    }

    fn sql_of(backend: DatabaseBackend, ex: Option<&[String]>, tid: Option<i64>) -> String {
        let (sql, _) = build_daily_sql(backend, "DATE(create_time)", dt(), dt(), None, ex, tid);
        sql
    }

    /// 缺陷本体：趋势 SQL 不得出现写死 `level='error'`。
    ///
    /// b450 真机取证：`sys_frontend_error` 全部 6920 行 `level='info'`（Web Vitals），
    /// 原实现带 `AND level='error'` ⇒ 每日趋势恒为 0，与同卡片上「来源分布」显示
    /// vital 占满自相矛盾，看图的人会得出"线上没有前端异常"的结论。
    #[test]
    fn daily_sql_has_no_hardcoded_level_predicate() {
        let sql = sql_of(DatabaseBackend::Sqlite, None, None);
        assert!(
            !sql.contains("level="),
            "趋势 SQL 不得写死 level 谓词（采样靠 exclude_source 排除）: {sql}"
        );
    }

    /// 排除来源必须真的进 SQL，且每个值各占一个占位符。
    #[test]
    fn daily_sql_includes_exclude_source_predicate() {
        let ex = vec!["vital".to_string()];
        let sql = sql_of(DatabaseBackend::Sqlite, Some(&ex), None);
        assert!(
            sql.contains("source NOT IN (?)"),
            "排除来源谓词缺失或占位符数量不对: {sql}"
        );
        let (_, values) = build_daily_sql(
            DatabaseBackend::Sqlite,
            "DATE(create_time)",
            dt(),
            dt(),
            None,
            Some(&ex),
            None,
        );
        // begin + end + vital
        assert_eq!(values.len(), 3, "绑定值数量与占位符必须一致");
    }

    /// 多来源排除：占位符个数随集合大小线性增长，且与 values 长度对得上。
    #[test]
    fn daily_sql_scales_placeholders_with_exclude_set() {
        let ex = vec!["vital".to_string(), "other".to_string()];
        let (sql, values) = build_daily_sql(
            DatabaseBackend::Sqlite,
            "DATE(create_time)",
            dt(),
            dt(),
            None,
            Some(&ex),
            None,
        );
        assert!(
            sql.contains("source NOT IN (?, ?)"),
            "两个来源应有两个占位符: {sql}"
        );
        assert_eq!(values.len(), 4, "begin + end + 2 个来源");
    }

    /// 空白元素视同未提供：不能生成 `NOT IN ()`（sea-query 那侧会折成永真谓词）。
    #[test]
    fn daily_sql_ignores_blank_exclude_entries() {
        let ex = vec!["   ".to_string(), String::new()];
        let sql = sql_of(DatabaseBackend::Sqlite, Some(&ex), None);
        assert!(
            !sql.contains("source NOT IN"),
            "全空白的排除集合不得生成谓词: {sql}"
        );
    }

    /// 租户谓词的占位符必须排在来源之后（顺序错位会把租户 id 绑到 source 上）。
    ///
    /// 判据不能只查"包含 `? = tenant_id`"：把整段子句**挪到**来源谓词前面时，
    /// `contains` 与 `values.len()` 双双照旧通过（b450 变异实测：3 条锁全绿）。
    /// 必须钉**子句出现顺序**——`source NOT IN` 的下标要小于 `tenant_id` 谓词的下标。
    #[test]
    fn daily_sql_tenant_placeholder_follows_exclude_placeholders() {
        let ex = vec!["vital".to_string()];
        let (sql, values) = build_daily_sql(
            DatabaseBackend::Sqlite,
            "DATE(create_time)",
            dt(),
            dt(),
            None,
            Some(&ex),
            Some(7),
        );
        // b457：列在前（`tenant_id = ?`）——与全仓其余 SQL 同形。改造前写成 `? = tenant_id`
        // （值在左），SQL 能跑但读起来像"用常量给列赋值"，且是与约定相反的第二形态。
        assert!(
            sql.contains("tenant_id = ?"),
            "租户谓词缺失或方向反了: {sql}"
        );
        // begin + end + vital + tenant
        assert_eq!(values.len(), 4, "租户绑定值必须排在来源之后");
        let src_at = sql.find("source NOT IN").expect("来源谓词必须在场");
        let tid_at = sql.find("tenant_id = ?").expect("租户谓词必须在场");
        assert!(
            src_at < tid_at,
            "来源谓词必须在租户谓词之前（否则 ? 编号与绑定值错位）: {sql}"
        );
    }

    /// 子句顺序锁的反向控制：把两段顺序对调必须能造出"租户在前"的形态。
    #[test]
    fn clause_order_assertion_is_not_vacuous() {
        let ex = vec!["vital".to_string()];
        let (sql, values) = build_daily_sql(
            DatabaseBackend::Sqlite,
            "DATE(create_time)",
            dt(),
            dt(),
            None,
            Some(&ex),
            Some(7),
        );
        // 交换两段子句，模拟「租户在前」的错位写法
        let swapped = sql
            .replace(" AND source NOT IN (?)", "__SRC__")
            .replace(" AND tenant_id = ?", " AND source NOT IN (?)")
            .replace("__SRC__", " AND tenant_id = ?");
        let src_at = swapped.find("source NOT IN").expect("来源谓词必须在场");
        let tid_at = swapped.find("tenant_id = ?").expect("租户谓词必须在场");
        assert!(
            src_at > tid_at,
            "反向控制组必须造出'租户在前'的形态，否则这条锁测不到顺序: {swapped}"
        );
        assert_eq!(values.len(), 4, "值数量与顺序无关，故只靠数量必漏");
    }

    /// PG 方言用 `$n` 编号，且编号连续（跳号会让 PG 报"参数未提供"）。
    #[test]
    fn daily_sql_postgres_uses_sequential_numbered_placeholders() {
        let ex = vec!["vital".to_string(), "other".to_string()];
        let (sql, values) = build_daily_sql(
            DatabaseBackend::Postgres,
            "DATE(create_time)",
            dt(),
            dt(),
            None,
            Some(&ex),
            Some(7),
        );
        for n in 1..=values.len() {
            assert!(sql.contains(&format!("${n}")), "缺 ${n}: {sql}");
        }
        assert!(
            !sql.contains(&format!("${}", values.len() + 1)),
            "占位符编号越界（多出来的编号会绑不到值）: {sql}"
        );
    }
}
