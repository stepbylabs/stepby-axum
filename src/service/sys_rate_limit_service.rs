//! API 限流配置 Service 层
//!
//! 职责：
//! - 限流配置 CRUD、route_pattern 唯一性校验
//! - 按 route 获取限流配置（中间件调用，带 Redis 缓存）
//! - 修改/删除时失效缓存
//! - Excel 导出全量查询
//!
//! 不依赖任何 Web 框架类型（axum / tower / tower-http）
//! 但依赖 middleware::rate_limit::RateLimitConfig（仅数据结构，无循环依赖）

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use garde::Validate;
use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter, Set, TransactionTrait};
use serde::Deserialize;
use utoipa::{IntoParams, ToSchema};

use crate::common::error::ServiceError;
use crate::common::page::{PageDomain, default_page_num, default_page_size};
use crate::common::sort::{self, SortOrder};
use crate::common::store_outcome::{self, CacheRead, Site};
use crate::entity::sys_rate_limit::{
    ActiveModel as SysRateLimitActiveModel, Column as RateLimitColumn, Entity as SysRateLimit,
    Model as SysRateLimitModel,
};
use crate::middleware::rate_limit::RateLimitConfig;
use crate::repository::sys_rate_limit::SysRateLimitRepository;
use crate::shared_store::SharedStore;

/// 限流缓存 key 前缀（格式：rate_limit:config:{route}）
const RATE_LIMIT_CACHE_PREFIX: &str = "rate_limit:config:";
/// 限流缓存 TTL（秒，5 分钟）
const RATE_LIMIT_CACHE_TTL: i64 = 300;
/// 全局默认 route_pattern
const GLOBAL_DEFAULT_PATTERN: &str = "*";
/// M-2：进程内缓存 TTL（秒）
///
/// 限流中间件每个请求都会调用 get_config_for_route，若每次都走共享存储 GET 会引入
/// 额外往返开销。进程内缓存以短 TTL（10s）缓存最近配置，命中时直接返回，避免该往返。
/// 10s 窗口足以平滑突发请求，配置变更后最长 10s 生效（invalidate 时立即清空）。
const LOCAL_CACHE_TTL_SECS: u64 = 10;

/// R-2：进程内缓存最大条目数，超过时触发惰性清理（移除已过期条目）
///
/// route_pattern 集合通常有界（与 API 路由数量相当），此上限用于防御异常场景下的内存增长。
const LOCAL_CACHE_MAX_ENTRIES: usize = 1024;

// ==================== DTO ====================

/// 限流配置分页查询 DTO
#[derive(Debug, Clone, Deserialize, IntoParams, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RateLimitQueryDto {
    #[serde(default = "default_page_num")]
    pub page_num: u64,
    #[serde(default = "default_page_size")]
    pub page_size: u64,
    /// 排序字段（前端表头 prop，camelCase/snake_case 均可；经列白名单映射后生效，
    /// 未命中白名单回退默认排序，绝不透传任意列）
    #[serde(default)]
    pub order_by_column: Option<String>,
    /// 排序方向 asc / ascending / desc / descending（缺省 desc）
    #[serde(default)]
    pub is_asc: Option<String>,
    pub route_pattern: Option<String>,
    pub enabled: Option<bool>,
}

impl From<&RateLimitQueryDto> for PageDomain {
    fn from(dto: &RateLimitQueryDto) -> Self {
        // 动态排序透传：先 sanitize（格式白名单），列级白名单在 service 查询时解析
        let mut page = PageDomain {
            page_num: dto.page_num,
            page_size: dto.page_size,
            order_by_column: dto.order_by_column.clone(),
            is_asc: dto.is_asc.clone(),
        };
        page.sanitize_order_fields();
        page
    }
}

/// 新增限流配置 DTO
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RateLimitAddDto {
    #[garde(length(chars, min = 1, max = 200))]
    pub route_pattern: String,
    #[garde(range(min = 1, max = 10000))]
    pub capacity: i32,
    // b282：下限取初始化种子表的最小档 0.02（审计销毁面刻意每 50s 一个额度）。
    // 原 0.1 会让管理员打开这些种子行保存即 400；改校验而非抬种子值，避免削弱防护。
    #[garde(range(min = 0.02, max = 1000.0))]
    pub refill_per_second: f64,
    #[serde(default = "default_true")]
    #[garde(skip)]
    pub enabled: bool,
    #[garde(length(chars, max = 500))]
    pub description: Option<String>,
}

/// 修改限流配置 DTO
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RateLimitEditDto {
    #[garde(skip)]
    pub id: i64,
    #[garde(length(chars, min = 1, max = 200))]
    pub route_pattern: String,
    #[garde(range(min = 1, max = 10000))]
    pub capacity: i32,
    // b282：下限取初始化种子表的最小档 0.02（审计销毁面刻意每 50s 一个额度）。
    // 原 0.1 会让管理员打开这些种子行保存即 400；改校验而非抬种子值，避免削弱防护。
    #[garde(range(min = 0.02, max = 1000.0))]
    pub refill_per_second: f64,
    #[garde(skip)]
    pub enabled: bool,
    #[garde(length(chars, max = 500))]
    pub description: Option<String>,
}

/// serde 默认值函数：true
fn default_true() -> bool {
    true
}

// ==================== Service 实现 ====================

/// 允许排序的列白名单（数据库列名 snake_case；前端 prop 经 camel_to_snake 归一后匹配）。
///
/// 覆盖限流配置业务展示列（路由 pattern、容量/速率、启停、时间）；
/// `create_by` / `update_by` 等内部审计列不开放动态排序。
const SORTABLE_COLUMNS: &[(&str, RateLimitColumn)] = &[
    ("id", RateLimitColumn::Id),
    ("route_pattern", RateLimitColumn::RoutePattern),
    ("capacity", RateLimitColumn::Capacity),
    ("refill_per_second", RateLimitColumn::RefillPerSecond),
    ("enabled", RateLimitColumn::Enabled),
    ("create_time", RateLimitColumn::CreateTime),
    ("update_time", RateLimitColumn::UpdateTime),
];

/// 某路由解析出的**限流档位**（配置 + 分桶口径）。
///
/// `own_tier` 语义：`true` = DB 中存在 `route_pattern == 本路由` 且启用的行（该接口有
/// 自己的档位）；`false` = 回落 `*` 全局默认。中间件据此选择桶：
/// - `true` ⇒ 桶键含路由模板（各档位彼此隔离）；
/// - `false` ⇒ 沿用 `rate_limit:{tid}:{ip}` 共享桶（与改造前**逐字节等价**）。
///
/// 为什么必须分流：本表此前所有档位共用同一个 (租户,IP) 桶，桶参数取"当前这一次请求
/// 命中的行"——于是 5 次/20s 的敏感操作档位会把同客户端的无关接口一起掐断（b72 实证）。
#[derive(Debug, Clone, Copy)]
pub struct RateLimitTier {
    pub config: RateLimitConfig,
    pub own_tier: bool,
}

/// API 限流配置 Service
///
/// 数据访问通过 Repository 层委托：
/// - rate_limit_repo: sys_rate_limit 表 CRUD
/// - store: 共享态存储（SharedStore），用于限流配置缓存（cache-aside 模式）
///
/// M-2：增加进程内短 TTL 缓存（local_cache），减少限流中间件每请求一次的共享存储往返。
/// 缓存层次：local_cache (10s) → 共享存储 (300s) → DB。配置变更时 invalidate 同时清空 local_cache。
pub struct SysRateLimitService {
    rate_limit_repo: SysRateLimitRepository,
    store: Arc<dyn SharedStore>,
    /// M-2：进程内缓存（route → (config, fetched_at)），短 TTL 减少共享存储往返
    local_cache: Mutex<HashMap<String, (RateLimitTier, Instant)>>,
}

impl SysRateLimitService {
    pub fn new(db: DatabaseConnection, store: Arc<dyn SharedStore>) -> Self {
        Self {
            rate_limit_repo: SysRateLimitRepository::new(db),
            store,
            local_cache: Mutex::new(HashMap::new()),
        }
    }

    /// 构造限流缓存 key
    fn cache_key(route: &str) -> String {
        format!("{}{}", RATE_LIMIT_CACHE_PREFIX, route)
    }

    /// 失效所有限流缓存（best-effort，扫描并删除所有 rate_limit:config:* 键）
    ///
    /// 缓存以输入 route 为 key，单个 route_pattern 的变更可能影响多个缓存条目
    /// （例如修改 "*" 全局默认会影响所有未精确匹配的 route 缓存），
    /// 因此采用 SCAN + DEL 批量清除所有相关键。
    ///
    /// M-2：同时清空进程内 local_cache，确保配置变更后立即生效（最长延迟 0s）。
    pub async fn invalidate_all_cache(&self) {
        // M-2：先清空进程内缓存（同步、立即生效）
        // H-1：Mutex 中毒时恢复 Guard 而非忽略（避免中毒后缓存永久失效）
        {
            let mut cache = self.local_cache.lock().unwrap_or_else(|e| e.into_inner());
            cache.clear();
        }
        let pattern = format!("{}*", RATE_LIMIT_CACHE_PREFIX);
        // 全量扫描（原 cursor 循环至游标归零的语义）；失败仅 warn 后返回
        let keys = match self.store.scan(&pattern, None).await {
            Ok(k) => k,
            Err(e) => {
                tracing::warn!("扫描限流缓存键失败: {}", e);
                return;
            }
        };
        if !keys.is_empty() {
            // 批量删除（原 pipeline 语义——非事务允许部分成功，del 多键等价）
            if let Err(e) = self.store.del(&keys).await {
                tracing::warn!("批量删除限流缓存失败: {}", e);
            }
        }
    }

    /// 失效指定 route_pattern 的缓存（修改/删除时调用）
    ///
    /// 由于缓存以输入 route 为 key，单个 route_pattern 的变更可能影响多个缓存条目，
    /// 因此实际采用扫描清除所有 rate_limit:config:* 键的方式。
    pub async fn invalidate_cache(&self, _route_pattern: &str) {
        self.invalidate_all_cache().await;
    }

    /// R-2：惰性清理进程内缓存（移除已过期条目，防止内存无限增长）
    ///
    /// 在 local_cache 条目数超过 LOCAL_CACHE_MAX_ENTRIES 时触发，移除所有已过 TTL 的条目。
    /// 采用 `retain` 保留未过期条目，O(n) 遍历。H-1：Mutex 中毒时恢复 Guard。
    fn cleanup_local_cache(&self) {
        let mut cache = self.local_cache.lock().unwrap_or_else(|e| e.into_inner());
        if cache.len() <= LOCAL_CACHE_MAX_ENTRIES {
            return;
        }
        let now = Instant::now();
        let ttl = Duration::from_secs(LOCAL_CACHE_TTL_SECS);
        cache.retain(|_, (_, fetched_at)| now.duration_since(*fetched_at) <= ttl);
    }

    /// 分页查询限流配置
    ///
    /// 支持 route_pattern 模糊、enabled 精确筛选
    pub async fn list(
        &self,
        query: RateLimitQueryDto,
    ) -> Result<(Vec<SysRateLimitModel>, u64), ServiceError> {
        let page = PageDomain::from(&query);
        let offset = page.offset();
        let limit = page.limit();
        // 动态排序：白名单命中才生效，未命中/缺省由 repository 回退默认排序
        let sort = page.order_by_column.as_deref().and_then(|prop| {
            sort::resolve_column::<crate::entity::sys_rate_limit::Entity>(prop, SORTABLE_COLUMNS)
                .map(|col| SortOrder::new(col, sort::parse_direction(page.is_asc.as_deref())))
        });

        let (rows, total) = self
            .rate_limit_repo
            .find_page_filtered(
                offset,
                limit,
                query.route_pattern.as_deref(),
                query.enabled,
                sort,
            )
            .await?;
        Ok((rows, total))
    }

    /// 根据 id 查询限流配置详情
    pub async fn get_by_id(&self, id: i64) -> Result<SysRateLimitModel, ServiceError> {
        self.rate_limit_repo
            .find_by_id(id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.rate_limit.not_found")))
    }

    /// 新增限流配置
    ///
    /// 业务校验：route_pattern 唯一性
    pub async fn add(
        &self,
        dto: RateLimitAddDto,
        operator: &str,
    ) -> Result<SysRateLimitModel, ServiceError> {
        crate::common::i18n::validate(&dto)?;
        // b570：route_pattern 全局唯一 + 并发编辑/删除/审计一致性由全局配置写闸串行化；
        // 唯一索引冲突与 CAS 影响行数仍作租约失效/外部写入的兜底。
        let _config_guard =
            crate::common::write_guard::acquire_rate_limit_config(&self.store).await?;

        // route_pattern 唯一性校验
        let existing = self
            .rate_limit_repo
            .find_by_route_pattern(&dto.route_pattern)
            .await?;
        if existing.is_some() {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.rate_limit.pattern_exists"
            )));
        }

        let route_pattern_for_cache = dto.route_pattern.clone();
        let now = crate::common::datetime::now_naive();
        let am = SysRateLimitActiveModel {
            route_pattern: Set(dto.route_pattern),
            capacity: Set(dto.capacity),
            refill_per_second: Set(dto.refill_per_second),
            enabled: Set(dto.enabled),
            description: Set(dto.description),
            create_by: Set(Some(operator.to_string())),
            create_time: Set(Some(now)),
            update_by: Set(Some(operator.to_string())),
            update_time: Set(Some(now)),
            ..Default::default()
        };

        // b462：新增一条限流规则 = 给某个路由**定下防护强度**。必须留痕。
        let db_owned = self.rate_limit_repo.base().db().clone();
        let repo = self.rate_limit_repo.clone();
        let am_for_tx = am.clone();
        let operator_owned = operator.to_string();
        let model = db_owned
            .transaction::<_, SysRateLimitModel, ServiceError>(|txn| {
                let repo = repo.clone();
                let am = am_for_tx.clone();
                let operator_owned = operator_owned.clone();
                Box::pin(async move {
                    let saved = match repo.base().insert_conn(txn, am).await {
                        Ok(saved) => saved,
                        Err(e) if crate::common::db_error::is_unique_violation(&e) => {
                            return Err(ServiceError::bad_request(&crate::tr!(
                                "error.rate_limit.pattern_exists"
                            )));
                        }
                        Err(e) => return Err(e.into()),
                    };
                    crate::service::sys_audit_change_service::audit_insert(
                        txn,
                        "sys_rate_limit",
                        &saved.id.to_string(),
                        &saved,
                        None,
                        Some(operator_owned.as_str()),
                    )
                    .await?;
                    Ok(saved)
                })
            })
            .await
            .map_err(|e| match e {
                sea_orm::TransactionError::Transaction(se) => se,
                sea_orm::TransactionError::Connection(db_err) => {
                    tracing::error!("限流规则创建事务连接错误: {}", db_err);
                    ServiceError::internal(&crate::tr!("error.rate_limit.service_unavailable"))
                        .with_source(db_err)
                }
            })?;
        self.invalidate_cache(&route_pattern_for_cache).await;
        Ok(model)
    }

    /// 修改限流配置
    ///
    /// 业务校验：route_pattern 唯一性（排除自身）
    pub async fn edit(
        &self,
        dto: RateLimitEditDto,
        operator: &str,
    ) -> Result<SysRateLimitModel, ServiceError> {
        crate::common::i18n::validate(&dto)?;
        let _config_guard =
            crate::common::write_guard::acquire_rate_limit_config(&self.store).await?;

        let existing = self.get_by_id(dto.id).await?;

        // route_pattern 变更时校验唯一性（排除自身）
        let old_pattern = existing.route_pattern.clone();
        if dto.route_pattern != old_pattern {
            let conflict = self
                .rate_limit_repo
                .find_by_route_pattern(&dto.route_pattern)
                .await?;
            if conflict.is_some() {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.rate_limit.pattern_exists"
                )));
            }
        }

        let route_pattern_for_cache = dto.route_pattern.clone();
        let id = dto.id;
        let snapshot_update_time = existing.update_time;
        // b462：审计 before 快照必须在迁移前克隆
        let before = existing;
        let now = crate::common::datetime::now_naive();
        let am = SysRateLimitActiveModel {
            route_pattern: Set(dto.route_pattern),
            capacity: Set(dto.capacity),
            refill_per_second: Set(dto.refill_per_second),
            enabled: Set(dto.enabled),
            description: Set(dto.description),
            update_by: Set(Some(operator.to_string())),
            update_time: Set(Some(now)),
            ..Default::default()
        };

        // b462：这是**最需要归因的一处** —— capacity / refill_per_second / enabled
        // 直接决定该路由的防护强度。安全事件复盘的第一问是
        // "谁在什么时候把登录接口的限流从 5/min 调到 10000/min"。
        // b570：主体更新改为 update_time 快照 CAS 并校验影响行数；落空调阅存活区分
        // 404 已删 / 400 并发改，回滚整事务（含审计）；唯一索引冲突映射具体 400。
        let db_owned = self.rate_limit_repo.base().db().clone();
        let repo = self.rate_limit_repo.clone();
        let operator_owned = operator.to_string();
        let model = db_owned
            .transaction::<_, SysRateLimitModel, ServiceError>(|txn| {
                let repo = repo.clone();
                let am = am.clone();
                let before = before.clone();
                let operator_owned = operator_owned.clone();
                Box::pin(async move {
                    let updated_filter = match snapshot_update_time {
                        Some(t) => RateLimitColumn::UpdateTime.eq(t),
                        None => RateLimitColumn::UpdateTime.is_null(),
                    };
                    let changed = match SysRateLimit::update_many()
                        .set(am)
                        .filter(RateLimitColumn::Id.eq(id))
                        .filter(updated_filter)
                        .exec(txn)
                        .await
                    {
                        Ok(c) => c,
                        Err(e) if crate::common::db_error::is_unique_violation(&e) => {
                            return Err(ServiceError::bad_request(&crate::tr!(
                                "error.rate_limit.pattern_exists"
                            )));
                        }
                        Err(e) => return Err(e.into()),
                    };
                    if changed.rows_affected != 1 {
                        let alive = repo.find_by_id_conn(txn, id).await?.is_some();
                        return Err(if alive {
                            ServiceError::bad_request(&crate::tr!("error.rate_limit.conflict"))
                        } else {
                            ServiceError::not_found(&crate::tr!("error.rate_limit.not_found"))
                        });
                    }
                    let saved = repo.find_by_id_conn(txn, id).await?.ok_or_else(|| {
                        ServiceError::not_found(&crate::tr!("error.rate_limit.not_found"))
                    })?;
                    crate::service::sys_audit_change_service::audit_update(
                        txn,
                        "sys_rate_limit",
                        &saved.id.to_string(),
                        &before,
                        &saved,
                        None,
                        Some(operator_owned.as_str()),
                    )
                    .await?;
                    Ok(saved)
                })
            })
            .await
            .map_err(|e| match e {
                sea_orm::TransactionError::Transaction(se) => se,
                sea_orm::TransactionError::Connection(db_err) => {
                    tracing::error!("限流规则更新事务连接错误: {}", db_err);
                    ServiceError::internal(&crate::tr!("error.rate_limit.service_unavailable"))
                        .with_source(db_err)
                }
            })?;
        self.invalidate_cache(&route_pattern_for_cache).await;
        Ok(model)
    }

    /// 批量删除限流配置（物理删除）
    /// b474：`operator` 为真实操作人。此入口此前传 `None/None`，删掉一条限流规则
    /// 在审计里没有操作者——而删规则正是把某路由的防护强度回落到全局默认档的最彻底
    /// 方式（与 `sys_alert_service::remove` 同型，横向一并修复）。
    pub async fn remove(
        &self,
        ids: Vec<i64>,
        operator_user_id: Option<i64>,
        operator_name: &str,
    ) -> Result<(), ServiceError> {
        if ids.is_empty() {
            return Ok(());
        }
        let _config_guard =
            crate::common::write_guard::acquire_rate_limit_config(&self.store).await?;
        // b342：去重保序（`?ids=7,7` 是合法幂等入参）+ **整体存在性判定**。
        // 原形状对不存在/已删的 id 静默成功 ⇒ "勾 3 条删 3 条"实际只删 2 条，
        // 用户刷新后才发现（静默部分成功）。与 `delete_posts`/`delete_dict_types`
        // 同口径；限流规则是**配置**（不是日志），缺行必须点名。
        let ids = crate::common::batch_ids::dedupe_preserving_order(&ids);
        // 批量查询要删除的记录（单次查询替代 N 次 find_by_id）
        let models = self.rate_limit_repo.find_by_ids(ids.clone()).await?;
        if models.len() != ids.len() {
            return Err(ServiceError::not_found(&crate::tr!(
                "error.rate_limit.not_found"
            )));
        }
        let expected = models.len() as u64;

        // b462：删掉一行限流规则 ⇒ 该路由回落全局默认档（看起来"没改什么"，
        // 实际也改了防护强度）。逐行留痕，快照用上面已取回的 `models`
        // （删完再查就查不到了）。
        // b570：先删并校验实际影响行数，不足即 404 整批回滚不写审计，杜绝并发双删重复记账。
        let db_owned = self.rate_limit_repo.base().db().clone();
        let repo = self.rate_limit_repo.clone();
        let models_for_tx = models.clone();
        let ids_for_tx = ids.clone();
        db_owned
            .transaction::<_, (), ServiceError>(|txn| {
                // b474：操作人带进闭包
                let operator_name = operator_name.to_string();
                let repo = repo.clone();
                let models = models_for_tx.clone();
                let ids = ids_for_tx.clone();
                Box::pin(async move {
                    let deleted = repo.delete_by_ids_conn(txn, ids).await?;
                    if deleted.rows_affected != expected {
                        return Err(ServiceError::not_found(&crate::tr!(
                            "error.rate_limit.not_found"
                        )));
                    }
                    for m in &models {
                        crate::service::sys_audit_change_service::audit_delete(
                            txn,
                            "sys_rate_limit",
                            &m.id.to_string(),
                            m,
                            operator_user_id,
                            Some(operator_name.as_str()),
                        )
                        .await?;
                    }
                    Ok(())
                })
            })
            .await
            .map_err(|e| match e {
                sea_orm::TransactionError::Transaction(se) => se,
                sea_orm::TransactionError::Connection(db_err) => {
                    tracing::error!("限流规则删除事务连接错误: {}", db_err);
                    ServiceError::internal(&crate::tr!("error.rate_limit.service_unavailable"))
                        .with_source(db_err)
                }
            })?;

        // 失效缓存：invalidate_cache 实际调用 invalidate_all_cache（扫描全量 key），
        // 原实现按 pattern 循环调用会触发 N 次 SCAN，这里降为单次全量失效。
        // （判定后 models 必然非空，无条件失效——原 `if !models.is_empty()` 只因
        //  "可能一条都没选中"才需要，现在那条路径已在上面 404 掉）
        self.invalidate_all_cache().await;
        Ok(())
    }

    /// 获取指定路由的限流配置（中间件调用；只需参数时用本方法，需要分桶口径用
    /// [`Self::resolve_tier_for_route`]）。
    pub async fn get_config_for_route(&self, route: &str) -> Result<RateLimitConfig, ServiceError> {
        Ok(self.resolve_tier_for_route(route).await?.config)
    }

    /// 解析指定路由的**限流档位**（配置 + 该路由是否拥有独立档位）。
    ///
    /// `has_own_tier` 是分桶口径的关键：限流桶必须按档位隔离，否则"敏感操作 5 次/20s"
    /// 这类紧档位会把同客户端的无关接口一起掐断（b72 e2e 实证：租户恢复(桶 5)之后
    /// 的域名 verify 直接 429）。见 `middleware::rate_limit` 的分桶说明。
    ///
    /// M-2 缓存层次：local_cache (10s) → Redis (300s) → DB
    /// 流程：
    /// 0. M-2：先查进程内 local_cache（短 TTL 10s），命中则直接返回，避免 Redis 往返
    /// 1. 从 Redis 缓存读取（key: rate_limit:config:{route}）
    /// 2. 缓存未命中则查 DB：先精确匹配 route_pattern=route，未命中则用 "*" 全局默认
    /// 3. 将结果缓存到 Redis（TTL 300 秒）+ local_cache（TTL 10s）
    /// 4. 缓存或 DB 查询失败时返回默认值 (capacity=100, refill_per_second=10.0)
    ///
    /// 注意：本方法不会返回错误（中间件无法处理错误），任何异常都降级到默认配置。
    /// 中间件调用方应使用 `unwrap_or_default()` 或 `.unwrap_or(RateLimitConfig::default())`。
    pub async fn resolve_tier_for_route(&self, route: &str) -> Result<RateLimitTier, ServiceError> {
        let key = Self::cache_key(route);

        // 0. M-2：先查进程内 local_cache（短 TTL，命中则直接返回，避免 Redis 往返）
        //    限流中间件每个请求都调用本方法，local_cache 命中可显著降低 Redis 压力。
        //    H-1：Mutex 中毒时恢复 Guard 而非忽略（避免中毒后 local_cache 永久失效）。
        //    用块作用域限定 MutexGuard 生命周期，确保其在 await 点前 drop（future 满足 Send）。
        let now = Instant::now();
        {
            let cache = self.local_cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((cfg, fetched_at)) = cache.get(route)
                && now.duration_since(*fetched_at) <= Duration::from_secs(LOCAL_CACHE_TTL_SECS)
            {
                return Ok(*cfg);
            }
        }

        // 1. 尝试从共享存储读取（R8-CONC-013：命令级超时已内建于 store 实现层，
        //    防止存储挂起导致请求阻塞；错误/超时 → 回源 DB）。`Miss` 与 `Unavailable`
        //    在这一层同向降级，但**不得在观测面上合并**：档位读不出来时每个请求都退回查 DB，
        //    正确性还在、延迟与 DB 压力变了——运维必须能看见"这一轮共享存储没帮上忙"（b157 项 9）。
        let cached =
            store_outcome::read_key(self.store.as_ref(), &key, Site::RateLimitCacheRead).await;

        if let CacheRead::Hit(val) = cached
            && let Ok(cached_config) = serde_json::from_str::<RateLimitConfigCached>(&val)
        {
            let tier: RateLimitTier = cached_config.into();
            // M-2：回填 local_cache（best-effort）
            // H-1：Mutex 中毒时恢复 Guard，块作用域确保 await 前 drop
            {
                let mut cache = self.local_cache.lock().unwrap_or_else(|e| e.into_inner());
                cache.insert(route.to_string(), (tier, Instant::now()));
            }
            // R-2：惰性清理已过期的 local_cache 条目
            self.cleanup_local_cache();
            return Ok(tier);
        }
        // 反序列化失败、缓存未命中或**读不出来**，继续查 DB（缓存损坏时后续会覆盖）

        // 2. 查 DB：先精确匹配 route_pattern=route（且 enabled=true），未命中则用 "*"
        //    `own_tier` 记录**是否命中了本路由自己的档位**——中间件据此决定分桶口径：
        //    独立档位必须独立成桶，否则"敏感操作 5 次/20s"这类紧档位会与同客户端的
        //    无关接口共用一个桶并互相掐断（b72 e2e 实证：租户恢复后域名 verify 429）。
        let own = self
            .rate_limit_repo
            .find_by_route_pattern(route)
            .await?
            .filter(|m| m.enabled);

        let (model, own_tier) = match own {
            Some(m) => (Some(m), true),
            None => (
                self.rate_limit_repo
                    .find_by_route_pattern(GLOBAL_DEFAULT_PATTERN)
                    .await?
                    .filter(|m| m.enabled),
                false,
            ),
        };

        let config = match model {
            Some(m) => RateLimitConfig {
                capacity: u32::try_from(m.capacity.max(0)).unwrap_or(u32::MAX),
                refill_per_second: m.refill_per_second,
            },
            None => RateLimitConfig::default(),
        };
        let tier = RateLimitTier { config, own_tier };

        // 3. 缓存到共享存储（best-effort，失败仅记日志不影响业务）
        //    R8-CONC-013：命令级超时已内建于 store 实现层（快速降级，不挂起请求）
        //    序列化失败**不是**不可能事件：`refill_per_second: f64` 来自 DB，
        //    NaN/Infinity 时 `serde_json` 直接返回 Err（原 `if let Ok(val)` 把这一支
        //    连同后面的写入一起静默跳过 ⇒ 缓存永不写而日志一条没有，b89 项 13）。
        let cached_config = RateLimitConfigCached::from(&tier);
        match serde_json::to_string(&cached_config) {
            Ok(val) => {
                if let Err(e) = self
                    .store
                    .set_ex(&key, &val, RATE_LIMIT_CACHE_TTL as u64)
                    .await
                {
                    tracing::warn!("缓存限流配置到 Redis 失败 (key={}): {}", key, e);
                }
            }
            Err(e) => tracing::warn!("序列化限流配置失败，本轮跳过缓存写入 (key={}): {}", key, e),
        }

        // M-2：回填 local_cache（best-effort，即使 Redis 写入失败也回填本地，下次请求仍可命中）
        // H-1：Mutex 中毒时恢复 Guard，块作用域确保无跨 await 持有
        {
            let mut cache = self.local_cache.lock().unwrap_or_else(|e| e.into_inner());
            cache.insert(route.to_string(), (tier, Instant::now()));
        }
        // R-2：惰性清理已过期的 local_cache 条目
        self.cleanup_local_cache();

        Ok(tier)
    }

    /// 导出限流配置（全量查询不分页）
    pub async fn export(
        &self,
        query: RateLimitQueryDto,
    ) -> Result<Vec<SysRateLimitModel>, ServiceError> {
        // 导出与页面列表同序：动态排序白名单解析口径一致
        let page = PageDomain::from(&query);
        let sort = page.order_by_column.as_deref().and_then(|prop| {
            sort::resolve_column::<crate::entity::sys_rate_limit::Entity>(prop, SORTABLE_COLUMNS)
                .map(|col| SortOrder::new(col, sort::parse_direction(page.is_asc.as_deref())))
        });
        let rows = self
            .rate_limit_repo
            .find_all_filtered(query.route_pattern.as_deref(), query.enabled, sort)
            .await?;
        Ok(rows)
    }
}

/// 缓存序列化结构（与 RateLimitConfig 字段一致，用于 Redis JSON 存储）
///
/// 不直接序列化 RateLimitConfig 是因为该结构定义在 middleware 模块，
/// 未派生 Serialize/Deserialize，此处保持解耦。
#[derive(serde::Serialize, serde::Deserialize)]
struct RateLimitConfigCached {
    capacity: u32,
    refill_per_second: f64,
    /// b72：该路由是否拥有独立档位（分桶口径）。`#[serde(default)]` 保证升级期
    /// 存量缓存条目（无此字段）按 `false` 解读 = 沿用共享桶 = 与升级前行为一致，
    /// 最长 300s（Redis TTL）后自愈为正确口径。
    #[serde(default)]
    own_tier: bool,
}

impl From<&RateLimitTier> for RateLimitConfigCached {
    fn from(tier: &RateLimitTier) -> Self {
        Self {
            capacity: tier.config.capacity,
            refill_per_second: tier.config.refill_per_second,
            own_tier: tier.own_tier,
        }
    }
}

impl From<RateLimitConfigCached> for RateLimitTier {
    fn from(c: RateLimitConfigCached) -> Self {
        Self {
            config: RateLimitConfig {
                capacity: c.capacity,
                refill_per_second: c.refill_per_second,
            },
            own_tier: c.own_tier,
        }
    }
}

#[cfg(test)]
mod tests {
    /// b462 形状锁：`sys_rate_limit` 的**每一个写方法**都必须留审计痕迹，且同事务。
    ///
    /// 立的案（真机取证）：这张表是**全站限流配置**（真机 75 行），每行
    /// `route_pattern` + `capacity`（令牌桶容量）+ `refill_per_second`（补充速率）
    /// + `enabled`；中间件的 `resolve_tier_for_route` 按路由匹配它决定放不放行。
    ///
    /// 改它的后果是**直接改变防护强度**：
    /// - `capacity` / `refill_per_second` 调大 ⇒ 等同**放开限流**，
    ///   暴力破解 / 撞库 / 爬取的速率上限被静默抬高；
    /// - `enabled` 置 false ⇒ 该路由**完全不限流**；
    /// - 删掉一行 ⇒ 回落全局默认档（看起来"没改什么"，实际也改了强度）。
    ///
    /// 而这张表此前**零 audit_**。安全事件复盘的第一问是
    /// "谁在什么时候把登录接口的限流从 5/min 调到 10000/min"——没有审计就答不出来。
    ///
    /// 口径与 b459/b460/b461 同：有 `audit_*`，且调用点在 `transaction::<` 之后。
    #[test]
    fn every_rate_limit_write_audits_inside_its_transaction() {
        let raw = include_str!("sys_rate_limit_service.rs");
        let prod = match raw.find("\n#[cfg(test)]\nmod tests {") {
            Some(i) => &raw[..i],
            None => raw,
        };

        const WRITE_METHODS: &[&str] = &["add", "edit", "remove"];

        let mut checked = 0usize;
        let mut missing: Vec<String> = Vec::new();
        for name in WRITE_METHODS {
            let needle = format!(" async fn {name}(");
            let Some(at) = prod.find(&needle) else {
                missing.push(format!("{name}: 找不到该写方法（名字改了要同步本判据）"));
                continue;
            };
            let rest = &prod[at + needle.len()..];
            let end = ["\n    pub async fn ", "\n    async fn ", "\n    fn "]
                .iter()
                .filter_map(|m| rest.find(m))
                .min()
                .unwrap_or(rest.len());
            let body = &rest[..end];
            checked += 1;

            if !body.contains("audit_insert(")
                && !body.contains("audit_update(")
                && !body.contains("audit_delete(")
            {
                missing.push(format!(
                    "{name}: 限流配置写方法没有调用 audit_*（防护强度变更无人归因）"
                ));
                continue;
            }
            let Some(tx_at) = body.find("transaction::<") else {
                missing.push(format!(
                    "{name}: 有审计但**不在事务内**（audit 失败时配置变更已提交）"
                ));
                continue;
            };
            let audit_at = ["audit_insert(", "audit_update(", "audit_delete("]
                .iter()
                .filter_map(|m| body.find(m))
                .min()
                .unwrap_or(usize::MAX);
            if audit_at < tx_at {
                missing.push(format!(
                    "{name}: audit_* 出现在 transaction( 之前——它会在**事务外**执行"
                ));
            }
        }

        assert!(
            checked >= 3,
            "采集面塌陷：只扫到 {checked} 个写方法（本项目实有 3 个）——不是「全部合规」"
        );
        assert!(
            missing.is_empty(),
            "限流配置写方法必须同事务留痕：\n{}",
            missing.join("\n")
        );
    }

    /// b462：**安全参数必须在审计快照里可读**——这条是"上一轮教训"的反向检查。
    ///
    /// b461 立的案：脱敏清单按**序列化键名**匹配，而实体标了
    /// `#[serde(rename_all = "camelCase")]`。如果哪天有人把 `capacity` /
    /// `refillPerSecond` 之类安全参数也塞进 `SENSITIVE_KEY_MARKS`，
    /// 审计就会变成"记录了有人改过限流，但说不出改成了多少"——**比不留痕更误导**。
    ///
    /// 判据：本表的三个安全参数**不得**出现在脱敏清单里。
    #[test]
    fn rate_limit_security_params_must_stay_visible_in_audit() {
        let marks = include_str!("sys_audit_change_service.rs");
        // 只取清单常量那一段，避免扫到别处的同名字样
        let start = marks
            .find("const SENSITIVE_KEY_MARKS")
            .expect("脱敏清单常量必须存在");
        let end = marks[start..].find("];").unwrap_or(marks.len() - start) + start;
        let block = marks[start..end].to_ascii_lowercase();

        for param in ["capacity", "refill_per_second", "refillpersecond"] {
            assert!(
                !block.contains(param),
                "限流安全参数 {param} 不得进脱敏清单：审计必须答得出「限流被改成了多少」，打码后只能说有人改过，比不留痕更误导"
            );
        }
    }

    /// b570 形状锁：限流写入口共用配置写闸，编辑用 update_time 快照 CAS，删除校验
    /// 影响行数；唯一冲突映射具体 400；写闸键与错误文案存在。
    #[test]
    fn rate_limit_writes_share_config_guard_and_cas_contract() {
        let raw = include_str!("sys_rate_limit_service.rs");
        let prod = &raw[..raw.find("\n#[cfg(test)]\nmod tests {").unwrap()];
        let body = |name: &str| {
            let needle = format!(" async fn {name}(");
            let at = prod
                .find(&needle)
                .unwrap_or_else(|| panic!("{name} 必须存在"));
            let rest = &prod[at + needle.len()..];
            let end = ["\n    pub async fn ", "\n    async fn ", "\n    fn "]
                .iter()
                .filter_map(|m| rest.find(m))
                .min()
                .unwrap_or(rest.len());
            &rest[..end]
        };
        let guard = "write_guard::acquire_rate_limit_config(&self.store)";

        let add = body("add");
        let g = add.find(guard).expect("add 必须抢限流配置写闸");
        let check = add
            .find(".find_by_route_pattern(")
            .expect("add 需有编码预检锚点");
        assert!(g < check, "add 抢闸必须早于编码唯一性预检");
        assert!(
            add.contains("is_unique_violation") && add.contains("error.rate_limit.pattern_exists"),
            "add 唯一索引冲突必须映射具体 400 文案"
        );

        let edit = body("edit");
        let g = edit.find(guard).expect("edit 必须抢限流配置写闸");
        let check = edit.find("self.get_by_id(").expect("edit 需有读取锚点");
        assert!(g < check, "edit 抢闸必须早于读库");
        for needle in [
            "snapshot_update_time",
            "SysRateLimit::update_many()",
            "RateLimitColumn::UpdateTime.eq(t)",
            "RateLimitColumn::UpdateTime.is_null()",
            "changed.rows_affected != 1",
            "error.rate_limit.conflict",
            "is_unique_violation",
            "error.rate_limit.pattern_exists",
        ] {
            assert!(
                edit.contains(needle),
                "edit 缺少 CAS/冲突兜底锚点: {needle}"
            );
        }
        assert!(
            !edit.contains("update_conn(txn"),
            "edit 不得回退为无条件 update_conn"
        );

        let remove = body("remove");
        let g = remove.find(guard).expect("remove 必须抢限流配置写闸");
        let check = remove.find(".find_by_ids(").expect("remove 需有读取锚点");
        assert!(g < check, "remove 抢闸必须早于读库");
        assert!(
            remove.contains("delete_by_ids_conn")
                && remove.contains("deleted.rows_affected != expected")
                && remove.contains("error.rate_limit.not_found"),
            "remove 必须校验实际删除行数并在不足时返回 404 回滚"
        );

        let wg = include_str!("../common/write_guard.rs");
        assert!(wg.contains("pub fn rate_limit_config_key() -> String"));
        assert!(wg.contains("pub async fn acquire_rate_limit_config("));
        assert!(wg.contains("rate_limit:config"), "写闸键必须可读");
        let zh = include_str!("../../locales/zh-CN.yml");
        let en = include_str!("../../locales/en-US.yml");
        assert!(
            zh.contains("conflict: 限流配置已被其他操作修改或删除")
                && en.contains("conflict: The rate limit configuration was modified or deleted"),
            "中英文冲突文案必须存在"
        );
    }

    /// b570 真迁移库回归：重复编码/改名撞码具体 400；编辑 CAS 刷新快照并清缓存；
    /// 删除影响行数与审计幂等；删后编辑/重复删除 404。
    #[tokio::test]
    async fn rate_limit_admin_cas_unique_delete_and_cache_invalidation_work_on_migrated_db() {
        use super::{RateLimitAddDto, RateLimitEditDto, SysRateLimitService};
        use crate::entity::sys_audit_change::{Column as AuditCol, Entity as AuditEntity};
        use crate::entity::sys_rate_limit::{Column as RateCol, Entity as RateEntity};
        use crate::shared_store::{LocalStore, SharedStore};
        use sea_orm::{ColumnTrait, EntityTrait, PaginatorTrait, QueryFilter, sea_query::Expr};
        use std::sync::Arc;

        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let store: Arc<dyn SharedStore> = Arc::new(LocalStore::new(db.clone()));
        let svc = SysRateLimitService::new(db.clone(), store.clone());
        let add_dto = |pattern: &str, capacity: i32| RateLimitAddDto {
            route_pattern: pattern.into(),
            capacity,
            refill_per_second: 1.0,
            enabled: true,
            description: Some("b570".into()),
        };

        let saved = svc
            .add(add_dto("b570_route", 10), "b570_tester")
            .await
            .expect("新增限流配置");
        let dup = svc
            .add(add_dto("b570_route", 20), "b570_tester")
            .await
            .expect_err("重复路由新增必须 400");
        assert_eq!(dup.code, 400);
        assert_eq!(dup.message, crate::tr!("error.rate_limit.pattern_exists"));

        let other = svc
            .add(add_dto("b570_other", 15), "b570_tester")
            .await
            .expect("新增第二个限流配置");
        let before = RateEntity::find_by_id(saved.id)
            .one(&db)
            .await
            .expect("回查编辑前配置")
            .expect("行存在");
        let before_update = before.update_time;
        let collide = svc
            .edit(
                RateLimitEditDto {
                    id: saved.id,
                    route_pattern: "b570_other".into(),
                    capacity: 30,
                    refill_per_second: 2.0,
                    enabled: true,
                    description: None,
                },
                "b570_tester",
            )
            .await
            .expect_err("改名撞已有路由必须 400");
        assert_eq!(collide.code, 400);
        assert_eq!(
            collide.message,
            crate::tr!("error.rate_limit.pattern_exists")
        );
        let unchanged = RateEntity::find_by_id(saved.id)
            .one(&db)
            .await
            .expect("回查撞码后配置")
            .expect("行存在");
        assert_eq!(unchanged.route_pattern, "b570_route");
        assert_eq!(unchanged.update_time, before_update, "失败改名不得刷新时间");

        let old = chrono::NaiveDateTime::parse_from_str("2020-01-01 00:00:00", "%Y-%m-%d %H:%M:%S")
            .expect("构造旧时间");
        RateEntity::update_many()
            .col_expr(RateCol::UpdateTime, Expr::value(Some(old)))
            .filter(RateCol::Id.eq(saved.id))
            .exec(&db)
            .await
            .expect("拨旧 update_time");
        let stale_key = SysRateLimitService::cache_key("b570_route");
        store
            .set_ex(
                &stale_key,
                "{\"capacity\":1,\"refill_per_second\":1.0}",
                300,
            )
            .await
            .expect("预置旧缓存");

        let edited = svc
            .edit(
                RateLimitEditDto {
                    id: saved.id,
                    route_pattern: "b570_renamed".into(),
                    capacity: 25,
                    refill_per_second: 3.0,
                    enabled: false,
                    description: Some("b570 edited".into()),
                },
                "b570_tester",
            )
            .await
            .expect("编辑存活配置");
        assert_eq!(edited.route_pattern, "b570_renamed");
        assert_eq!(edited.capacity, 25);
        assert!(!edited.enabled);
        assert!(
            edited.update_time.map(|t| t > old).unwrap_or(false),
            "编辑后 update_time 必须推进"
        );
        assert!(
            store.get(&stale_key).await.expect("读旧缓存").is_none(),
            "编辑改名后必须清空旧路由缓存"
        );
        let _ = other;

        svc.remove(vec![saved.id], Some(1), "b570_tester")
            .await
            .expect("删除限流配置");
        assert!(
            RateEntity::find_by_id(saved.id)
                .one(&db)
                .await
                .expect("回查删除")
                .is_none(),
            "限流配置必须物理删除"
        );
        let audits = || {
            let db = db.clone();
            async move {
                AuditEntity::find()
                    .filter(AuditCol::TableName.eq("sys_rate_limit"))
                    .filter(AuditCol::RowPk.eq(saved.id.to_string()))
                    .filter(
                        AuditCol::Action
                            .eq(crate::service::sys_audit_change_service::ACTION_DELETE),
                    )
                    .count(&db)
                    .await
                    .expect("统计限流 DELETE 审计")
            }
        };
        assert_eq!(audits().await, 1, "一次删除只能留一条 DELETE 审计");
        let again = svc
            .remove(vec![saved.id], Some(1), "b570_tester")
            .await
            .expect_err("重复删除必须 404");
        assert_eq!(again.code, 404);
        assert_eq!(audits().await, 1, "重复删除不得追加审计");
        let gone = svc
            .edit(
                RateLimitEditDto {
                    id: saved.id,
                    route_pattern: "b570_gone".into(),
                    capacity: 10,
                    refill_per_second: 1.0,
                    enabled: true,
                    description: None,
                },
                "b570_tester",
            )
            .await
            .expect_err("已删配置不可编辑");
        assert_eq!(gone.code, 404);
    }
}
