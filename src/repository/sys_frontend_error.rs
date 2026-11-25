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
        if let Some(s) = source {
            query = query.filter(Column::Source.eq(s));
        }
        // 排除来源：空切片视同不过滤。sea-query 把 `NOT IN (空)` 折成永真 `1 = 1`，与"不加这条
        // 谓词"同果——这里拦掉是为了少一条恒真谓词，而不是防非法 SQL。
        if let Some(ex) = exclude_source.filter(|v| !v.is_empty()) {
            query = query.filter(Column::Source.is_not_in(ex.iter().cloned()));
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
    pub async fn stats_by_source(
        &self,
        begin: chrono::NaiveDateTime,
        end: chrono::NaiveDateTime,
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

    /// 聚合统计：最近 N 天每日 error 数（趋势图用）
    ///
    /// 多租户：`tenant_scope = Some(tid)` → 仅统计本租户；`None`（平台）→ 全量。
    pub async fn stats_daily_errors(
        &self,
        begin_time: chrono::NaiveDateTime,
        end_time: chrono::NaiveDateTime,
        tenant_scope: Option<i64>,
    ) -> Result<Vec<(String, i64)>, DbErr> {
        use chrono::Duration;
        use std::collections::HashMap;
        let start = begin_time.date();
        let days = (end_time.date() - start).num_days() + 1;
        let db = self.base.db();
        let backend = db.get_database_backend();
        // 租户过滤后缀（单占位符，便于三方言复用）
        let tenant_clause = match (backend, tenant_scope) {
            (DatabaseBackend::Postgres, Some(_)) => " AND $3 = tenant_id",
            (_, Some(_)) => " AND ? = tenant_id",
            (_, None) => "",
        };
        let mut values: Vec<sea_orm::Value> = vec![begin_time.into(), end_time.into()];
        if let Some(t) = tenant_scope {
            values.push(t.into());
        }
        let sql = match backend {
            DatabaseBackend::Sqlite => format!(
                "SELECT strftime('%Y-%m-%d', create_time) AS d, COUNT(*) AS c \
                 FROM sys_frontend_error WHERE create_time >= ? AND create_time <= ? AND level='error'{tenant_clause} \
                 GROUP BY d ORDER BY d ASC"
            ),
            DatabaseBackend::Postgres => format!(
                "SELECT TO_CHAR(create_time, 'YYYY-MM-DD') AS d, COUNT(*) AS c \
                 FROM sys_frontend_error WHERE create_time >= $1 AND create_time <= $2 AND level='error'{tenant_clause} \
                 GROUP BY d ORDER BY d ASC"
            ),
            DatabaseBackend::MySql => format!(
                "SELECT DATE_FORMAT(create_time, '%Y-%m-%d') AS d, COUNT(*) AS c \
                 FROM sys_frontend_error WHERE create_time >= ? AND create_time <= ? AND level='error'{tenant_clause} \
                 GROUP BY d ORDER BY d ASC"
            ),
            backend => unreachable!("unknown backend: {backend:?}"),
        };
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
