// stepby-axum/src/repository/sys_oper_log.rs
//! sys_oper_log 数据访问层（操作日志表，物理删除）
//!
//! 继承 BaseRepository 通用 CRUD，扩展操作日志特有查询：
//! - 按操作人查询
//! - 按时间范围查询
//! - 按业务类型查询

use chrono::NaiveDateTime;
use sea_orm::*;

use crate::common::like_contains;
use crate::common::sort::SortOrder;
use crate::entity::sys_oper_log::{ActiveModel, Column, Entity as SysOperLog, Model};
use crate::repository::base::BaseRepository;

/// 一天的起始时刻（00:00:00）常量
///
/// 被删窗口统计（锚点登记前置查询结果，批次十九）
#[derive(Debug, Clone)]
pub struct DeleteWindowStats {
    /// 窗口内全行数（含 chain_hash 为 NULL 的行）
    pub total_rows: i64,
    /// 窗口内**参与链**的行数（chain_hash 非 NULL）
    ///
    /// 用途：与 [`SysOperLogRepository::count_chain_rows_in_range`] 比对即知"窗口首尾链行之间是否
    /// 夹着不会被删的幸存链行"——相等 ⇒ 删除集天然连续（单锚点成立，平台保留期清理
    /// 的典型形态）；不等 ⇒ 必须逐段登记（租户维度窗口，批七十四 B5 同族修复）。
    /// 用两次 COUNT 而不是先加载行来做这个判定，热路径（平台清理几十万行）零额外内存。
    pub chained_rows: i64,
    /// 窗口内首个链行 oper_id（None = 段内无链行，删除不影响链）
    pub first_chain_oper_id: Option<i64>,
    /// 窗口内最后一个链行 oper_id
    pub last_chain_oper_id: Option<i64>,
    /// 窗口内最后一个链行的 chain_hash（verify 续接种子）
    pub last_chain_hash: Option<String>,
}

/// 操作日志 Repository
#[derive(Clone)]
pub struct SysOperLogRepository {
    base: BaseRepository<SysOperLog>,
}

impl SysOperLogRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self {
            base: BaseRepository::new(db),
        }
    }

    pub fn base(&self) -> &BaseRepository<SysOperLog> {
        &self.base
    }

    /// 按 oper_id 查询单条操作日志
    pub async fn find_by_id(&self, oper_id: i64) -> Result<Option<Model>, DbErr> {
        SysOperLog::find_by_id(oper_id).one(self.base.db()).await
    }

    /// 多条件分页查询（title 模糊，business_type 精确，oper_name 模糊，status 精确，时间范围，按 oper_time 倒序）
    ///
    /// `last_id`：游标（keyset 深分页）参数。携带时按 `oper_id < last_id` 过滤 + `oper_id DESC`
    /// 排序，适用于深翻页（避免 OFFSET 线性扫描）；为 `None` 时沿用 `offset/limit` 分页路径。
    ///
    /// `sort`：动态排序（方案 B，白名单已在 service 层解析为 `SortOrder`）。
    /// 与 keyset 互斥——携带 `last_id` 时固定 `PK DESC`（keyset 语义要求单调主键序），
    /// 仅 OFFSET 分页路径应用 `sort`；`None` 时回退默认 `oper_time DESC`。
    #[allow(clippy::too_many_arguments)]
    pub async fn find_page_filtered(
        &self,
        offset: u64,
        limit: u64,
        title: Option<&str>,
        business_type: Option<i32>,
        oper_name: Option<&str>,
        status: Option<&str>,
        begin_time: Option<NaiveDateTime>,
        end_time: Option<NaiveDateTime>,
        last_id: Option<i64>,
        tenant_scope: Option<i64>,
        tenant_filter: Option<i64>,
        sort: Option<SortOrder<Column>>,
    ) -> Result<(Vec<Model>, u64), DbErr> {
        let mut query = SysOperLog::find();
        // 多租户 Phase 2/3：租户用户可见「本租户操作日志」与「目标资源属于本租户的代管操作日志」；
        // 平台 0（tenant_scope=None）不过滤
        if let Some(t) = tenant_scope {
            // 与 `tenant_scope_condition` 同一判据（本文件 10 处曾各自内联一份）
            if let Some(c) = Self::tenant_scope_condition(Some(t)) {
                query = query.filter(c);
            }
        }
        // 显式「按租户筛选」（`[ui].tenant_filter`）：与上面的 tenant_scope 相与 ⇒ 只收窄
        if let Some(tid) = tenant_filter {
            query = query.filter(Column::TenantId.eq(tid));
        }
        if let Some(t) = title {
            // T-11：title 新数据存 i18n key（module.*），旧数据为中文。
            // 搜索时同时匹配中文原文（LIKE）与对应的 key（精确），保证新旧均可搜到。
            let keys = crate::common::i18n::module_keys_matching(t);
            if keys.is_empty() {
                query = query.filter(Column::Title.like(like_contains(t)));
            } else {
                query = query.filter(
                    Condition::any()
                        .add(Column::Title.like(like_contains(t)))
                        .add(Column::Title.is_in(keys)),
                );
            }
        }
        if let Some(bt) = business_type {
            query = query.filter(Column::BusinessType.eq(bt));
        }
        if let Some(name) = oper_name {
            query = query.filter(Column::OperName.like(like_contains(name)));
        }
        if let Some(st) = status {
            query = query.filter(Column::Status.eq(st));
        }
        if let Some(begin) = begin_time {
            query = query.filter(Column::OperTime.gte(begin));
        }
        if let Some(end) = end_time {
            query = query.filter(Column::OperTime.lte(end));
        }

        // 过滤条件已齐备，统计总数（与分页模式无关，过滤后计数保持一致）
        let total = query.clone().count(self.base.db()).await?;

        // P1：keyset 深分页（PK < last_id）+ PK DESC；否则走原 OFFSET 深翻页路径
        let rows = if last_id.is_some() {
            crate::common::page::apply_keyset_filter(query, last_id, |id| Column::OperId.lt(id))
                .order_by_desc(Column::OperId)
                .limit(limit)
                .all(self.base.db())
                .await?
        } else {
            // OFFSET 分页路径：动态排序（白名单已解析）或默认 oper_time DESC
            // b283 稳定分页：oper_time 只到秒，批量操作同秒落库 ⇒ 主键兜底
            match sort {
                Some(s) => query
                    .order_by(s.column, s.dir)
                    .order_by_desc(Column::OperId),
                None => query
                    .order_by_desc(Column::OperTime)
                    .order_by_desc(Column::OperId),
            }
            .offset(offset)
            .limit(limit)
            .all(self.base.db())
            .await?
        };
        Ok((rows, total))
    }

    /// 构造"早于 cutoff"删除条件（含租户过滤语义：本租户 + 代管目标为本租户）
    pub fn cutoff_condition(cutoff: NaiveDateTime, tenant_scope: Option<i64>) -> Condition {
        let mut cond = Condition::all().add(Column::OperTime.lt(cutoff));
        if let Some(t) = tenant_scope {
            cond = Self::apply_tenant_scope(cond, Some(t));
        }
        cond
    }

    /// 构造"时间区间"删除条件（单侧可空；含租户过滤语义）
    pub fn range_condition(
        begin: Option<NaiveDateTime>,
        end: Option<NaiveDateTime>,
        tenant_scope: Option<i64>,
    ) -> Condition {
        let mut cond = Condition::all();
        if let Some(b) = begin {
            cond = cond.add(Column::OperTime.gte(b));
        }
        if let Some(e) = end {
            cond = cond.add(Column::OperTime.lte(e));
        }
        if let Some(t) = tenant_scope {
            cond = Self::apply_tenant_scope(cond, Some(t));
        }
        cond
    }

    /// 按条件物理删除（供删除路径与锚点登记编排共用，支持事务连接）
    pub async fn delete_by_condition<C: ConnectionTrait>(
        &self,
        conn: &C,
        cond: Condition,
    ) -> Result<DeleteResult, DbErr> {
        SysOperLog::delete_many().filter(cond).exec(conn).await
    }

    /// 被删窗口统计：全行数 + 链行数 + 段内链行（chain_hash 非 NULL）边界
    ///
    /// 锚点登记前置查询——verify 只关心链行序列；NULL 行删除不影响链，
    /// 但计入 `total_rows` 统计口径。
    pub async fn delete_window_stats<C: ConnectionTrait>(
        &self,
        conn: &C,
        cond: Condition,
    ) -> Result<DeleteWindowStats, DbErr> {
        let total_rows_u64 = SysOperLog::find().filter(cond.clone()).count(conn).await?;
        let total_rows = i64::try_from(total_rows_u64).unwrap_or(i64::MAX);
        let chained_rows_u64 = SysOperLog::find()
            .filter(cond.clone())
            .filter(Column::ChainHash.is_not_null())
            .count(conn)
            .await?;
        let chained_rows = i64::try_from(chained_rows_u64).unwrap_or(i64::MAX);
        let first_chain = SysOperLog::find()
            .filter(cond.clone())
            .filter(Column::ChainHash.is_not_null())
            .order_by_asc(Column::OperId)
            .select_only()
            .column(Column::OperId)
            .into_tuple::<i64>()
            .one(conn)
            .await?;
        let last_chain = SysOperLog::find()
            .filter(cond.clone())
            .filter(Column::ChainHash.is_not_null())
            .order_by_desc(Column::OperId)
            .select_only()
            .column(Column::OperId)
            .column(Column::ChainHash)
            .into_tuple::<(i64, String)>()
            .one(conn)
            .await?;
        Ok(DeleteWindowStats {
            total_rows,
            chained_rows,
            first_chain_oper_id: first_chain,
            last_chain_oper_id: last_chain.as_ref().map(|(id, _)| *id),
            last_chain_hash: last_chain.map(|(_, h)| h),
        })
    }

    /// 链行 oper_id 区间 `[min_id, max_id]` 内的链行数（**全局**，含不会被删的幸存行）
    ///
    /// 与 [`Self::delete_window_stats`] 的 `chained_rows` 比对即判定"删除集是否天然连续"，
    /// 不等价于加载行——平台保留期清理一次可涉及几十万行，热路径不得为判定读全量。
    pub async fn count_chain_rows_in_range<C: ConnectionTrait>(
        &self,
        conn: &C,
        min_id: i64,
        max_id: i64,
    ) -> Result<i64, DbErr> {
        let n = SysOperLog::find()
            .filter(Column::OperId.gte(min_id))
            .filter(Column::OperId.lte(max_id))
            .filter(Column::ChainHash.is_not_null())
            .count(conn)
            .await?;
        Ok(i64::try_from(n).unwrap_or(i64::MAX))
    }

    /// 窗口（cond，已含租户谓词）内**待删链行** `(oper_id, chain_hash)` 升序
    ///
    /// 仅在"区间内夹着幸存链行"（`chained_rows != count_chain_rows_in_range`）时才需要
    /// 加载全量做逐段登记；租户维度窗口天然远小于全库。
    pub async fn find_chained_rows_in_window<C: ConnectionTrait>(
        &self,
        conn: &C,
        cond: Condition,
    ) -> Result<Vec<(i64, String)>, DbErr> {
        SysOperLog::find()
            .filter(cond)
            .filter(Column::ChainHash.is_not_null())
            .order_by_asc(Column::OperId)
            .select_only()
            .column(Column::OperId)
            .column(Column::ChainHash)
            .into_tuple::<(i64, String)>()
            .all(conn)
            .await
    }

    /// 分批拉取被删窗口内的全行（归档导出用，按 oper_id 升序）
    pub async fn fetch_archive_batch<C: ConnectionTrait>(
        &self,
        conn: &C,
        cond: Condition,
        offset: u64,
        limit: u64,
    ) -> Result<Vec<Model>, DbErr> {
        SysOperLog::find()
            .filter(cond)
            .order_by_asc(Column::OperId)
            .offset(offset)
            .limit(limit)
            .all(conn)
            .await
    }

    /// 查 [min_id, max_id] 范围内全部链行 (oper_id, chain_hash) 升序
    ///
    /// 批量删除的散段切分基准（批次十九收尾）：锚点段按"链行序相邻且中间无幸存
    /// 链行"切分——范围查询取全集后内存切分，避免逐段查询。
    ///
    /// **刻意不带租户过滤**（与 `find_prev_chain_hash` / `find_chained_batch` 同类，
    /// 已按类登记在 `scripts/tenant-audit-allow.json` 的 R1 白名单，由 R9 调用点锁补偿）：
    /// 哈希链跨租户全局串联，段边界必须看见他租幸存行，否则会把"中间隔着他租链行"
    /// 误判成相邻段。租户语义由**调用方**保证——`min_id/max_id` 必须由授权集
    /// （[`Self::filter_ids_in_scope`]）导出，不得直接取调用方请求集（批七十四 B5）。
    pub async fn find_chain_rows_in_range<C: ConnectionTrait>(
        &self,
        conn: &C,
        min_id: i64,
        max_id: i64,
    ) -> Result<Vec<(i64, String)>, DbErr> {
        SysOperLog::find()
            .filter(Column::OperId.gte(min_id))
            .filter(Column::OperId.lte(max_id))
            .filter(Column::ChainHash.is_not_null())
            .order_by_asc(Column::OperId)
            .select_only()
            .column(Column::OperId)
            .column(Column::ChainHash)
            .into_tuple::<(i64, String)>()
            .all(conn)
            .await
    }

    /// 本租户可见性谓词（含"平台代管目标为本租户"的行）；`None` = 平台 ⇒ 不加过滤。
    ///
    /// 单独成函数并被 [`Self::apply_tenant_scope`] 复用，是因为批量删除路径需要
    /// **两处使用同一个谓词**：先筛"本次真正可删的 id"（决定锚点段），再执行 DELETE。
    /// 若两处各写一遍，一旦漂移就会出现"锚点按请求全集登记、删除按租户范围执行"的
    /// 跨租户写副作用（批七十四 B5 实测缺陷，见 service `delete_oper_logs`）。
    fn tenant_scope_condition(tenant_scope: Option<i64>) -> Option<Condition> {
        tenant_scope.map(|t| {
            Condition::any()
                .add(Column::TenantId.eq(t))
                .add(Column::TargetTenantId.eq(t))
        })
    }

    /// 把租户谓词挂到已有条件上（`None` 时原样返回，避免拼出空括号）。
    fn apply_tenant_scope(cond: Condition, tenant_scope: Option<i64>) -> Condition {
        match Self::tenant_scope_condition(tenant_scope) {
            Some(c) => cond.add(c),
            None => cond,
        }
    }

    /// 返回 `oper_ids` 中**当前操作者确实可删**的那一部分。
    ///
    /// 存在理由：链感知批量删除需要先在**全链行范围**上切连续段（链跨租户全局串联，
    /// 段边界必须看见幸存行），但锚点只能为"真的要删掉的行"登记。本方法把"请求集"
    /// 收敛为"授权集"，使锚点段与 DELETE 的影响面逐条一致。
    pub async fn filter_ids_in_scope<C: ConnectionTrait>(
        &self,
        conn: &C,
        oper_ids: &[i64],
        tenant_scope: Option<i64>,
    ) -> Result<Vec<i64>, DbErr> {
        if oper_ids.is_empty() {
            return Ok(Vec::new());
        }
        let cond = Self::apply_tenant_scope(
            Condition::all().add(Column::OperId.is_in(oper_ids.iter().copied())),
            tenant_scope,
        );
        SysOperLog::find()
            .filter(cond)
            .select_only()
            .column(Column::OperId)
            .into_tuple::<i64>()
            .all(conn)
            .await
    }

    /// 按 oper_id 集合物理删除（事务连接版；锚点编排见 service delete_oper_logs）
    ///
    /// 租户谓词与 [`Self::filter_ids_in_scope`] **同源**（同一 `apply_tenant_scope`），
    /// 保证"为哪些行登记锚点"与"删掉哪些行"不可能不一致。
    pub async fn delete_by_ids_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        oper_ids: &[i64],
        tenant_scope: Option<i64>,
    ) -> Result<DeleteResult, DbErr> {
        let cond = Self::apply_tenant_scope(
            Condition::all().add(Column::OperId.is_in(oper_ids.iter().copied())),
            tenant_scope,
        );
        SysOperLog::delete_many().filter(cond).exec(conn).await
    }

    /// 插入操作日志
    pub async fn insert(&self, model: ActiveModel) -> Result<Model, DbErr> {
        self.base.insert(model).await
    }

    /// 查询 `oper_id` 之前最近一条 chain_hash 非 NULL 的日志（防篡改链的前驱节点）
    ///
    /// 返回 `Some(chain_hash)`：链上前驱哈希；`None`：本条是链首（prev 取空串）。
    /// 链上跳过 NULL 行（锁竞争降级空洞），保证链在非 NULL 子序列上连续。
    pub async fn find_prev_chain_hash(&self, oper_id: i64) -> Result<Option<String>, DbErr> {
        let row = SysOperLog::find()
            .filter(Column::ChainHash.is_not_null())
            .filter(Column::OperId.lt(oper_id))
            .order_by_desc(Column::OperId)
            .one(self.base.db())
            .await?;
        Ok(row.and_then(|m| m.chain_hash))
    }

    /// 是否存在 oper_id 更大且已写链的日志（乱序守卫用）
    ///
    /// 链写入必须与 oper_id 严格同序：若更大 oper_id 的日志已抢先写入
    /// chain_hash，本条再按 `oper_id < 当前` 挂链将与该节点共享同一前驱
    /// （分支链），verify 按 id 升序重算必然误报断裂。守卫命中时调用方应
    /// 将本条降级为 NULL（链在非 NULL 子序列上续写）。
    pub async fn exists_later_chained(&self, oper_id: i64) -> Result<bool, DbErr> {
        let row = SysOperLog::find()
            .filter(Column::ChainHash.is_not_null())
            .filter(Column::OperId.gt(oper_id))
            .one(self.base.db())
            .await?;
        Ok(row.is_some())
    }

    /// 回写指定日志的 chain_hash（链计算完成后的第二次写）
    ///
    /// 仅更新 chain_hash 列；行不存在时静默成功（并发下被清理任务删除属于正常边界）。
    pub async fn set_chain_hash(&self, oper_id: i64, chain_hash: &str) -> Result<(), DbErr> {
        let am = ActiveModel {
            oper_id: Set(oper_id),
            chain_hash: Set(Some(chain_hash.to_string())),
            ..Default::default()
        };
        am.update(self.base.db()).await?;
        Ok(())
    }

    /// 统计 chain_hash 非 NULL 的行数（verify-chain 的 `checked` 总量口径）
    ///
    /// 分批校验无法一次性知道链节点总数；本计数用一次聚合查询给出与
    /// "全量一次载入"完全相同的 `checked` 口径（VO 契约不变）。
    pub async fn count_chained(&self) -> Result<i64, DbErr> {
        use sea_orm::sea_query::Expr;
        let res = SysOperLog::find()
            .filter(Column::ChainHash.is_not_null())
            .select_only()
            .column_as(Expr::col(Column::OperId).count(), "cnt")
            .into_tuple::<i64>()
            .one(self.base.db())
            .await?;
        Ok(res.unwrap_or(0))
    }

    /// 按 oper_id 升序拉取一批 chain_hash 非 NULL 的日志（verify-chain 分批校验用）
    ///
    /// b273：全链校验必须按 oper_id 升序整链重算（链哈希跨租户串联，任何子集校验
    /// 都会因缺失前驱而误报断裂）——但**一次性载入全表全列**（含 oper_param/json_result
    /// 等 detail 大字段）在几十万行量级是数百 MB 级内存放大。改为 keyset 分批：
    /// 调用方以 `oper_id > after_oper_id` 游标逐批拉取（`limit` 为批大小），
    /// 批间只携带 `prev` 哈希与 `prev_oper_id` 两个标量，校验语义与全量一次载入完全一致
    /// （顺序不变、前驱链不变），内存从 O(全量×整行) 降到 O(批×整行)。
    pub async fn find_chained_batch(
        &self,
        after_oper_id: i64,
        limit: u64,
    ) -> Result<Vec<Model>, DbErr> {
        SysOperLog::find()
            .filter(Column::ChainHash.is_not_null())
            .filter(Column::OperId.gt(after_oper_id))
            .order_by_asc(Column::OperId)
            .limit(limit)
            .all(self.base.db())
            .await
    }

    /// 清空操作日志（物理删除全部）
    pub async fn clean_all(&self) -> Result<DeleteResult, DbErr> {
        SysOperLog::delete_many().exec(self.base.db()).await
    }

    /// 按业务类型聚合统计（审计大屏用）
    ///
    /// 返回 Vec<(business_type, count)>，按 count 降序。
    ///
    /// 多租户：`tenant_scope = Some(tid)` → 仅统计本租户操作日志与目标资源属于本租户的
    /// 代管日志（与 `find_page_filtered` 语义一致）；`None`（平台操作者）→ 全量不过滤。
    ///
    /// `window_start`：统计窗口下界（`oper_time >=`）；`None` = 全历史。
    /// 批次十九 P2：大屏四路聚合统一加时间窗（默认 7 天，与前端 7/14/30 选择器对齐），
    /// 聚合数据量从"全表"收敛到"窗口内"，不再随保留窗总量线性恶化。
    pub async fn stats_by_business_type(
        &self,
        tenant_scope: Option<i64>,
        window_start: Option<NaiveDateTime>,
    ) -> Result<Vec<(Option<i32>, i64)>, DbErr> {
        use sea_orm::sea_query::Expr;
        let mut query = SysOperLog::find()
            .select_only()
            .column(Column::BusinessType)
            .column_as(Expr::col(Column::OperId).count(), "cnt");
        if let Some(t) = tenant_scope {
            // 与 `tenant_scope_condition` 同一判据（本文件 10 处曾各自内联一份）
            if let Some(c) = Self::tenant_scope_condition(Some(t)) {
                query = query.filter(c);
            }
        }
        if let Some(w) = window_start {
            query = query.filter(Column::OperTime.gte(w));
        }
        let rows: Vec<(Option<i32>, i64)> = query
            .group_by(Column::BusinessType)
            .order_by_desc(Expr::col(Column::OperId).count())
            .into_tuple::<(Option<i32>, i64)>()
            .all(self.base.db())
            .await?;
        Ok(rows)
    }

    /// 按操作人聚合 Top N（审计大屏用）
    ///
    /// 返回 Vec<(oper_name, count)>，按 count 降序，限制 N 条。
    ///
    /// 多租户：与 `stats_by_business_type` 同租户过滤语义（`tenant_scope`）。
    /// `window_start`：统计窗口下界（None = 全历史），语义见 `stats_by_business_type`。
    pub async fn stats_top_operators(
        &self,
        limit: u64,
        tenant_scope: Option<i64>,
        window_start: Option<NaiveDateTime>,
    ) -> Result<Vec<(String, i64)>, DbErr> {
        use sea_orm::sea_query::Expr;
        let mut query = SysOperLog::find()
            .filter(Column::OperName.is_not_null())
            .select_only()
            .column(Column::OperName)
            .column_as(Expr::col(Column::OperId).count(), "cnt");
        if let Some(t) = tenant_scope {
            // 与 `tenant_scope_condition` 同一判据（本文件 10 处曾各自内联一份）
            if let Some(c) = Self::tenant_scope_condition(Some(t)) {
                query = query.filter(c);
            }
        }
        if let Some(w) = window_start {
            query = query.filter(Column::OperTime.gte(w));
        }
        let rows: Vec<(String, i64)> = query
            .group_by(Column::OperName)
            .order_by_desc(Expr::col(Column::OperId).count())
            .limit(limit)
            .into_tuple::<(String, i64)>()
            .all(self.base.db())
            .await?;
        Ok(rows)
    }

    /// 按日聚合最近 N 天操作量（审计大屏用）
    ///
    /// 返回 Vec<(date_string, success_count, fail_count)>，按日期升序
    ///
    /// P1 优化: 原实现循环 N 天每天执行 2 次 COUNT（2N 次 RTT），
    /// 改为单次 GROUP BY DATE(oper_time) 聚合查询，再在 Rust 侧补齐无操作日期为零值。
    ///
    /// 多租户：`tenant_scope = Some(tid)` → 仅统计本租户相关（含平台代管目标为本租户的日志）；
    /// `None`（平台）→ 全量。
    pub async fn stats_daily(
        &self,
        days: i64,
        tenant_scope: Option<i64>,
    ) -> Result<Vec<(String, i64, i64)>, DbErr> {
        use chrono::Duration;
        use std::collections::HashMap;

        // b346：日界与分桶都改按**本地**自然日（与列表日期筛选同源）。
        // 改造前下界用 today_utc()、分桶用 UTC 的 oper_time ⇒ 窗口是「北京 08:00 … 次日 08:00」，
        // 且每天 08:00 换日，趋势图与"今日"卡片、与列表筛选三者互不相同。
        let today = crate::common::datetime::today_local();
        let start_date = today - Duration::days(days - 1);
        let begin_time =
            crate::common::datetime::local_day_start_utc(start_date).ok_or_else(|| {
                DbErr::Exec(RuntimeErr::Internal(
                    "本地日界换算失败（时区数据缺失）".to_string(),
                ))
            })?;

        // 单次聚合查询：按本地日期分组统计成功/失败数
        let db = self.base.db();
        let backend = db.get_database_backend();
        let bucket = crate::common::datetime::day_bucket_sql(
            crate::common::datetime::SqlDialect::of(backend),
            "oper_time",
        );

        // 租户过滤后缀（`t IN (tenant_id, target_tenant_id)` 单占位符，便于三方言复用）
        let tenant_clause = match (backend, tenant_scope) {
            (DatabaseBackend::Postgres, Some(_)) => " AND $2 IN (tenant_id, target_tenant_id)",
            (_, Some(_)) => " AND ? IN (tenant_id, target_tenant_id)",
            (_, None) => "",
        };
        let mut values: Vec<Value> = vec![begin_time.into()];
        if let Some(t) = tenant_scope {
            values.push(t.into());
        }

        let placeholder = match backend {
            DatabaseBackend::Postgres => "$1",
            _ => "?",
        };
        let sql = format!(
            "SELECT {bucket} AS d, \
             SUM(CASE WHEN status='0' THEN 1 ELSE 0 END) AS success, \
             SUM(CASE WHEN status='1' THEN 1 ELSE 0 END) AS fail \
             FROM sys_oper_log WHERE oper_time >= {placeholder}{tenant_clause} \
             GROUP BY {bucket} ORDER BY d ASC"
        );

        let rows = db
            .query_all_raw(Statement::from_sql_and_values(backend, sql, values))
            .await?;

        // 构建日期→计数映射
        let mut counts: HashMap<String, (i64, i64)> = HashMap::with_capacity(rows.len());
        for row in rows {
            let d: String = row.try_get("", "d")?;
            // 计数读不出来时走通道的缺省档（0 + WARN + 计数）而不是裸折：这一族喂的是操作趋势图，
            // 折成 0 与"那天真的没有操作"在图上逐像素同形，而日志里原本零条线索。
            let success = crate::common::raw_cell::cell_i64(&row, "success");
            let fail = crate::common::raw_cell::cell_i64(&row, "fail");
            counts.insert(d, (success, fail));
        }

        // 补齐无操作日期为零值，保持日期连续
        let mut result = Vec::with_capacity(days as usize);
        for i in 0..days {
            let date = start_date + Duration::days(i);
            let date_str = date.format("%Y-%m-%d").to_string();
            let (success, fail) = counts.get(&date_str).copied().unwrap_or((0, 0));
            result.push((date_str, success, fail));
        }
        Ok(result)
    }

    /// 统计操作日志总数和成功/失败数
    ///
    /// 返回 (total, success, fail)。
    ///
    /// 多租户：`tenant_scope = Some(tid)` → 仅统计本租户（含代管目标为本租户）日志；
    /// `None`（平台操作者）→ 全量不过滤。`window_start`：统计窗口下界（None = 全历史）。
    ///
    /// 批次十九 P1：原实现为三次独立 `COUNT`（total / success / fail 三次全索引遍历，
    /// RTT 3→1）——合并为单条 `COUNT + SUM(CASE ...)`，SUM 空表返回 NULL 用
    /// `COALESCE` 收 0（三方言通用）。
    pub async fn stats_summary(
        &self,
        tenant_scope: Option<i64>,
        window_start: Option<NaiveDateTime>,
    ) -> Result<(i64, i64, i64), DbErr> {
        use sea_orm::sea_query::Expr;
        let mut query = SysOperLog::find()
            .select_only()
            .column_as(Expr::col(Column::OperId).count(), "total")
            .column_as(
                Expr::cust("COALESCE(SUM(CASE WHEN status = '0' THEN 1 ELSE 0 END), 0)"),
                "success",
            )
            .column_as(
                Expr::cust("COALESCE(SUM(CASE WHEN status = '1' THEN 1 ELSE 0 END), 0)"),
                "fail",
            );
        if let Some(t) = tenant_scope {
            // 与 `tenant_scope_condition` 同一判据（本文件 10 处曾各自内联一份）
            if let Some(c) = Self::tenant_scope_condition(Some(t)) {
                query = query.filter(c);
            }
        }
        if let Some(w) = window_start {
            query = query.filter(Column::OperTime.gte(w));
        }
        let (total, success, fail) = query
            .into_tuple::<(i64, i64, i64)>()
            .one(self.base.db())
            .await?
            .unwrap_or((0, 0, 0));
        Ok((total, success, fail))
    }

    /// 查询最近的异常操作日志（status=1，失败），按 oper_time 倒序
    ///
    /// 用于审计合规报告 anomalies 列表。
    ///
    /// 多租户：`tenant_scope = Some(tid)` → 仅返回本租户相关异常；`None`（平台）→ 全量。
    pub async fn find_recent_anomalies(
        &self,
        limit: u64,
        tenant_scope: Option<i64>,
    ) -> Result<Vec<Model>, DbErr> {
        let mut query = SysOperLog::find().filter(Column::Status.eq("1"));
        if let Some(t) = tenant_scope {
            // 与 `tenant_scope_condition` 同一判据（本文件 10 处曾各自内联一份）
            if let Some(c) = Self::tenant_scope_condition(Some(t)) {
                query = query.filter(c);
            }
        }
        query
            .order_by_desc(Column::OperTime)
            .limit(limit)
            .all(self.base.db())
            .await
    }

    /// 按操作模块（title）聚合 Top N（审计大屏用）
    ///
    /// 返回 Vec<(module_name, count)>，按 count 降序，限制 N 条。
    /// title 可能为 NULL（旧数据）或 i18n key（module.*），这里按原文分组，
    /// 展示层统一走 module_title() 翻译。
    ///
    /// 多租户：与 `stats_by_business_type` 同租户过滤语义（`tenant_scope`）。
    /// `window_start`：统计窗口下界（None = 全历史），语义见 `stats_by_business_type`。
    pub async fn stats_top_modules(
        &self,
        limit: u64,
        tenant_scope: Option<i64>,
        window_start: Option<NaiveDateTime>,
    ) -> Result<Vec<(String, i64)>, DbErr> {
        use sea_orm::sea_query::Expr;
        let mut query = SysOperLog::find()
            .filter(Column::Title.is_not_null())
            .select_only()
            .column(Column::Title)
            .column_as(Expr::col(Column::OperId).count(), "cnt");
        if let Some(t) = tenant_scope {
            // 与 `tenant_scope_condition` 同一判据（本文件 10 处曾各自内联一份）
            if let Some(c) = Self::tenant_scope_condition(Some(t)) {
                query = query.filter(c);
            }
        }
        if let Some(w) = window_start {
            query = query.filter(Column::OperTime.gte(w));
        }
        let rows: Vec<(String, i64)> = query
            .group_by(Column::Title)
            .order_by_desc(Expr::col(Column::OperId).count())
            .limit(limit)
            .into_tuple::<(String, i64)>()
            .all(self.base.db())
            .await?;
        Ok(rows)
    }

    /// 统计最近 `window_minutes` 分钟内的操作总数与失败数
    ///
    /// 用于异常操作告警：失败率 = fail / total。
    ///
    /// 多租户：`tenant_scope = Some(tid)` → 仅统计本租户相关；`None`（平台）→ 全量。
    pub async fn failure_stats_in_window(
        &self,
        window_minutes: i64,
        tenant_scope: Option<i64>,
    ) -> Result<(i64, i64), DbErr> {
        let begin =
            crate::common::datetime::now_naive() - chrono::Duration::minutes(window_minutes);
        let mut base = SysOperLog::find().filter(Column::OperTime.gte(begin));
        if let Some(t) = tenant_scope
            && let Some(c) = Self::tenant_scope_condition(Some(t))
        {
            base = base.filter(c);
        }
        let total = base
            .clone()
            .count(self.base.db())
            .await
            .map(|c| i64::try_from(c).unwrap_or(i64::MAX))?;
        let fail = base
            .filter(Column::Status.eq("1"))
            .count(self.base.db())
            .await
            .map(|c| i64::try_from(c).unwrap_or(i64::MAX))?;
        Ok((total, fail))
    }

    /// 统计最近 `window_minutes` 分钟内失败操作次数 >= `min_count` 的操作人（Burst）
    ///
    /// 用于异常操作告警：同一账号在窗口内连续失败过多，疑似异常/被攻击。
    ///
    /// 多租户：`tenant_scope = Some(tid)` → 仅统计本租户相关；`None`（平台）→ 全量。
    pub async fn failure_burst_operators(
        &self,
        window_minutes: i64,
        min_count: i64,
        tenant_scope: Option<i64>,
    ) -> Result<Vec<(String, i64)>, DbErr> {
        use sea_orm::sea_query::{Expr, ExprTrait};
        let begin =
            crate::common::datetime::now_naive() - chrono::Duration::minutes(window_minutes);
        let mut query = SysOperLog::find()
            .filter(Column::Status.eq("1"))
            .filter(Column::OperTime.gte(begin))
            .filter(Column::OperName.is_not_null())
            .select_only()
            .column(Column::OperName)
            .column_as(Expr::col(Column::OperId).count(), "cnt");
        if let Some(t) = tenant_scope {
            // 与 `tenant_scope_condition` 同一判据（本文件 10 处曾各自内联一份）
            if let Some(c) = Self::tenant_scope_condition(Some(t)) {
                query = query.filter(c);
            }
        }
        let rows: Vec<(String, i64)> = query
            .group_by(Column::OperName)
            .having(Expr::col(Column::OperId).count().gte(min_count))
            .order_by_desc(Expr::col(Column::OperId).count())
            .into_tuple::<(String, i64)>()
            .all(self.base.db())
            .await?;
        Ok(rows)
    }

    /// 统计最近 `window_minutes` 分钟内失败操作次数 >= `min_count` 的模块（Burst）
    ///
    /// 用于异常操作告警：某模块在窗口内连续/大量失败，疑似接口故障或越权尝试。
    ///
    /// 多租户：`tenant_scope = Some(tid)` → 仅统计本租户相关；`None`（平台）→ 全量。
    pub async fn failure_burst_modules(
        &self,
        window_minutes: i64,
        min_count: i64,
        tenant_scope: Option<i64>,
    ) -> Result<Vec<(String, i64)>, DbErr> {
        use sea_orm::sea_query::{Expr, ExprTrait};
        let begin =
            crate::common::datetime::now_naive() - chrono::Duration::minutes(window_minutes);
        let mut query = SysOperLog::find()
            .filter(Column::Status.eq("1"))
            .filter(Column::OperTime.gte(begin))
            .filter(Column::Title.is_not_null())
            .select_only()
            .column(Column::Title)
            .column_as(Expr::col(Column::OperId).count(), "cnt");
        if let Some(t) = tenant_scope {
            // 与 `tenant_scope_condition` 同一判据（本文件 10 处曾各自内联一份）
            if let Some(c) = Self::tenant_scope_condition(Some(t)) {
                query = query.filter(c);
            }
        }
        let rows: Vec<(String, i64)> = query
            .group_by(Column::Title)
            .having(Expr::col(Column::OperId).count().gte(min_count))
            .order_by_desc(Expr::col(Column::OperId).count())
            .into_tuple::<(String, i64)>()
            .all(self.base.db())
            .await?;
        Ok(rows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::datetime;
    use chrono::{Duration, NaiveDateTime};

    /// b457 形状锁：**租户谓词只允许有一个构造点**（`tenant_scope_condition`）。
    ///
    /// 立案：本文件原有 10 处内联
    /// `Condition::any().add(Column::TenantId.eq(t)).add(Column::TargetTenantId.eq(t))`
    /// ——同一判据 10 份副本。它们的语义是「本条日志的**归属**或**目标**是本租户」，
    /// 这个"或"是刻意的（跨租户操作的日志两侧都该看见），但**没有任何东西保证**
    /// 新增查询会记得写两列：漏掉 `TargetTenantId` 的那一份会让"
    /// 我操作了 A 租户的数据"这类日志在 A 租户的审计页里看不见——而它照样返回数据，
    /// 只是少了一批，看起来完全正常。
    ///
    /// 改造后 `tenant_scope_condition` / `apply_tenant_scope` 是唯一入口。本锁机械扫描
    /// 生产段：除了那个构造器自己的定义处，不得再出现 `.add(Column::TenantId.eq(`
    /// 紧跟着 `TargetTenantId` 的内联块。
    ///
    /// 采集面自检：必须扫到构造器定义 + 至少 8 处调用方（否则目录/形态一错就恒绿）。
    #[test]
    fn tenant_predicate_has_a_single_construction_point() {
        let src = include_str!("sys_oper_log.rs");
        let prod = src
            .split("#[cfg(test)]\nmod tests")
            .next()
            .expect("测试模块边界必须存在");

        // ① 构造器定义必须在场
        assert!(
            prod.contains(
                "fn tenant_scope_condition(tenant_scope: Option<i64>) -> Option<Condition>"
            ),
            "采集面塌陷：`tenant_scope_condition` 的定义不在生产段"
        );

        // ② 调用点数量下限（收敛前是 2，收敛后应显著更多）
        let calls = prod.matches("tenant_scope_condition(").count()
            + prod.matches("apply_tenant_scope(").count();
        assert!(
            calls >= 10,
            "租户谓词构造器只有 {calls} 处调用（收敛时是 12 处：10 内联 + 2 既有）\
             ——新增查询又内联了一份？"
        );

        // ③ 反向：除构造器定义处外，不得再有 `TenantId.eq(` 与 `TargetTenantId.eq(`
        //    出现在同一个 `Condition::any()` 块里。
        //
        // 实现方式：把所有 `Condition::any()` 起的窗口切出来，找出同时含两列的块，
        // 只允许它出现在 `fn tenant_scope_condition` 的函数体内。
        //
        // **必须剔除注释行**：本判据的文档注释里就写着那段被禁的内联形状（用来解释
        // "禁的是什么"），不剔的话判据会把自己读成违规——本仓"判据自吞"已发生多次，
        // 通用问法：凡是**扫描源码 + contains 模式串**的判据，先想"这段文字会不会
        // 被自己读到"。这里把注释行整行置空（保留行号，便于报错定位到真实行）。
        let code_only: String = prod
            .lines()
            .map(|l| {
                let t = l.trim_start();
                if t.starts_with("//") { "" } else { l }
            })
            .collect::<Vec<_>>()
            .join("\n");
        let prod = code_only.as_str();

        let def_at = prod
            .find("fn tenant_scope_condition(tenant_scope: Option<i64>)")
            .expect("构造器定义");
        // 函数体结束：从定义处往后找**第一个顶格 4 空格的 `    }`**——
        // 该函数是单层块（`tenant_scope.map(|t| { ... })` 的闭包在同一缩进层里闭合），
        // 用 `\n    }\n` 而不是笼统的 `}`，避免被闭包的内层 `})` 提前截断。
        let def_end = prod[def_at..]
            .find("\n    }\n")
            .map(|i| def_at + i)
            .unwrap_or_else(|| {
                // 兜底：退到下一个 `fn ` 之前（结构变化时仍能工作，只是判据面稍宽）
                prod[def_at..]
                    .find("\n    fn ")
                    .map(|i| def_at + i)
                    .expect("构造器函数体边界无法确定（判据与源码形态失配，需人工核对）")
            });

        let bytes = prod.as_bytes();
        let mut idx = 0usize;
        let mut offenders: Vec<usize> = Vec::new();
        while let Some(pos) = prod[idx..].find("Condition::any()") {
            let at = idx + pos;
            // 取其后 260 字节作为窗口（足够覆盖两行 .add）
            let end = (at + 260).min(bytes.len());
            let window = &prod[at..end];
            if window.contains("Column::TenantId.eq(")
                && window.contains("Column::TargetTenantId.eq(")
                && !(at >= def_at && at <= def_end)
            {
                offenders.push(prod[..at].lines().count());
            }
            idx = at + "Condition::any()".len();
        }
        assert!(
            offenders.is_empty(),
            "以下行仍在**内联**租户谓词（应改走 `Self::tenant_scope_condition` / \
             `Self::apply_tenant_scope`）：行 {offenders:?}\n\
             同一判据多份副本的危险是：漏写 `TargetTenantId` 那一份会让\
             「跨租户操作」的日志在该租户审计页静默消失，而接口照样返回数据。"
        );
    }

    /// 构造一条指定 id/标题/状态/时间的操作日志（其余列取默认）。
    fn log_row(id: i64, title: &str, status: &str, t: NaiveDateTime) -> ActiveModel {
        ActiveModel {
            oper_id: Set(id),
            title: Set(Some(title.to_string())),
            status: Set(Some(status.to_string())),
            oper_time: Set(Some(t)),
            ..Default::default()
        }
    }

    async fn insert_7(db: &DatabaseConnection) -> SysOperLogRepository {
        let repo = SysOperLogRepository::new(db.clone());
        let base = datetime::now_naive();
        // 按 id 递增同时 oper_time 递增插入（使 OFFSET(按 time) 与 keyset(按 id) 顺序对齐）
        for i in 1..=7 {
            let title = if i % 2 == 0 { "更新" } else { "查询" };
            let status = if i == 6 { "1" } else { "0" };
            let t = base + Duration::minutes(i);
            let am = log_row(i, title, status, t);
            repo.insert(am).await.unwrap();
        }
        repo
    }

    #[tokio::test]
    async fn keyset_returns_strictly_decreasing_pages_no_duplicates() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .unwrap();
        let repo = insert_7(&db).await;
        let size = 3u64;

        let (p0, _) = repo
            .find_page_filtered(
                0, size, None, None, None, None, None, None, None, None, None, None,
            )
            .await
            .unwrap();
        assert_eq!(p0.len(), 3);
        let mut cursor = p0.last().unwrap().oper_id;

        let (p1, _) = repo
            .find_page_filtered(
                0,
                size,
                None,
                None,
                None,
                None,
                None,
                None,
                Some(cursor),
                None,
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(p1.len(), 3);
        // 严格递减
        assert!(
            p0.iter()
                .zip(p0.iter().skip(1))
                .all(|(a, b)| a.oper_id > b.oper_id)
        );
        assert!(
            p1.iter()
                .zip(p1.iter().skip(1))
                .all(|(a, b)| a.oper_id > b.oper_id)
        );
        // 无重复
        let mut all: Vec<i64> = p0.iter().chain(&p1).map(|m| m.oper_id).collect();
        all.sort_unstable();
        assert_eq!(
            all.len(),
            all.iter().collect::<std::collections::HashSet<_>>().len()
        );

        cursor = p1.last().unwrap().oper_id;
        let (p2, _) = repo
            .find_page_filtered(
                0,
                size,
                None,
                None,
                None,
                None,
                None,
                None,
                Some(cursor),
                None,
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(p2.len(), 1);
        let (p3, _) = repo
            .find_page_filtered(
                0,
                size,
                None,
                None,
                None,
                None,
                None,
                None,
                Some(p2[0].oper_id),
                None,
                None,
                None,
            )
            .await
            .unwrap();
        assert!(p3.is_empty(), "游标耗尽后应返回空页");
    }

    #[tokio::test]
    async fn keyset_works_alongside_existing_filters() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .unwrap();
        let repo = insert_7(&db).await;
        // 过滤 status='0'（i==6 被排除），keyset 仍应只命中过滤后的行
        let (first, total) = repo
            .find_page_filtered(
                0,
                10,
                None,
                None,
                None,
                Some("0"),
                None,
                None,
                None,
                None,
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(total, 6);
        let cursor = first.last().unwrap().oper_id;
        let (next, _) = repo
            .find_page_filtered(
                0,
                10,
                None,
                None,
                None,
                Some("0"),
                None,
                None,
                Some(cursor),
                None,
                None,
                None,
            )
            .await
            .unwrap();
        assert!(next.iter().all(|m| m.status.as_deref() == Some("0")));
    }

    #[tokio::test]
    async fn keyset_equals_offset_for_small_datasets() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .unwrap();
        let repo = insert_7(&db).await;
        let size = 3u64;

        // OFFSET 分页
        let (o0, _) = repo
            .find_page_filtered(
                0, size, None, None, None, None, None, None, None, None, None, None,
            )
            .await
            .unwrap();
        let (o1, _) = repo
            .find_page_filtered(
                3, size, None, None, None, None, None, None, None, None, None, None,
            )
            .await
            .unwrap();
        let (o2, _) = repo
            .find_page_filtered(
                6, size, None, None, None, None, None, None, None, None, None, None,
            )
            .await
            .unwrap();

        // keyset 连续翻页
        let (k0, _) = repo
            .find_page_filtered(
                0, size, None, None, None, None, None, None, None, None, None, None,
            )
            .await
            .unwrap();
        let (k1, _) = repo
            .find_page_filtered(
                0,
                size,
                None,
                None,
                None,
                None,
                None,
                None,
                Some(k0.last().unwrap().oper_id),
                None,
                None,
                None,
            )
            .await
            .unwrap();
        let (k2, _) = repo
            .find_page_filtered(
                0,
                size,
                None,
                None,
                None,
                None,
                None,
                None,
                Some(k1.last().unwrap().oper_id),
                None,
                None,
                None,
            )
            .await
            .unwrap();

        assert_eq!(o0, k0, "keyset 首页与 OFFSET 首页一致");
        assert_eq!(o1, k1, "keyset 第二页与 OFFSET 第二页一致");
        assert_eq!(o2, k2, "keyset 最后一页与 OFFSET 末页一致");
    }

    /// 构造一条带租户归属的操作日志（tenant_id = 归属租户；target_tenant_id = 平台代管目标）。
    fn log_row_tenant(
        id: i64,
        status: &str,
        t: NaiveDateTime,
        tenant_id: i64,
        target_tenant_id: Option<i64>,
    ) -> ActiveModel {
        ActiveModel {
            oper_id: Set(id),
            title: Set(Some("更新".to_string())),
            status: Set(Some(status.to_string())),
            oper_time: Set(Some(t)),
            tenant_id: Set(tenant_id),
            target_tenant_id: Set(target_tenant_id),
            ..Default::default()
        }
    }

    /// 多租户隔离：租户操作者仅统计本租户（含平台代管目标为本租户）日志；平台（None）全量。
    #[tokio::test]
    async fn stats_summary_and_business_type_are_tenant_scoped() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .unwrap();
        let repo = SysOperLogRepository::new(db.clone());
        let base = datetime::now_naive();
        // 租户 7：2 条（1 成功 1 失败）；租户 9：1 条成功；
        // 平台代管目标租户 7：1 条成功（tenant_id=0, target_tenant_id=7）
        repo.insert(log_row_tenant(1, "0", base, 7, None))
            .await
            .unwrap();
        repo.insert(log_row_tenant(2, "1", base, 7, None))
            .await
            .unwrap();
        repo.insert(log_row_tenant(3, "0", base, 9, None))
            .await
            .unwrap();
        repo.insert(log_row_tenant(4, "0", base, 0, Some(7)))
            .await
            .unwrap();

        // 平台（None）全量：4 条，成功 3 / 失败 1
        let (total, success, fail) = repo.stats_summary(None, None).await.unwrap();
        assert_eq!((total, success, fail), (4, 3, 1));

        // 租户 7：自身 2 条 + 平台代管 1 条 = 3 条，成功 2 / 失败 1
        let (total, success, fail) = repo.stats_summary(Some(7), None).await.unwrap();
        assert_eq!((total, success, fail), (3, 2, 1));

        // 租户 9：仅自身 1 条成功（看不到租户 7 的日志）
        let (total, success, fail) = repo.stats_summary(Some(9), None).await.unwrap();
        assert_eq!((total, success, fail), (1, 1, 0));

        // 业务类型分布同样按租户收敛（租户 7 共 3 条）
        let rows = repo.stats_by_business_type(Some(7), None).await.unwrap();
        assert_eq!(rows.iter().map(|(_, c)| *c).sum::<i64>(), 3);
    }
}
