//! 字典模块 Service 层
//!
//! 职责：
//! - 字典类型 CRUD、字典类型查重、按 dict_type 查询字典数据
//! - 字典数据 CRUD、按 dict_type 查询列表（前端下拉用）
//! - 不依赖任何 Web 框架类型（axum / tower / tower-http）
//! - 数据访问通过 Repository 层委托
//! - 多表操作（字典类型变更级联、字典类型删除级联）使用事务保证一致性

use garde::Validate;
use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter, Set, TransactionTrait};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tokio::sync::Mutex;
use utoipa::{IntoParams, ToSchema};

use crate::common::error::ServiceError;
use crate::common::page::{PageDomain, default_page_num, default_page_size};
use crate::common::sort::{self, SortOrder};
use crate::common::store_outcome::{self, CacheRead, Site};
use crate::entity::sys_dict_data::{
    ActiveModel as SysDictDataActiveModel, Column as DictDataColumn, Entity as SysDictDataEntity,
    Model as SysDictDataModel,
};
use crate::entity::sys_dict_type::{
    ActiveModel as SysDictTypeActiveModel, Column as DictTypeColumn, Entity as SysDictTypeEntity,
    Model as SysDictTypeModel,
};
use crate::repository::sys_dict_data::SysDictDataRepository;
use crate::repository::sys_dict_type::SysDictTypeRepository;
use crate::service::import_parse as ip;
use crate::service::import_parse::{ImportErrorItem, ImportPrecheckVo, ImportResultVo};
use crate::shared_store::SharedStore;

/// 字典缓存 key 前缀（格式：dict:{dict_type}）
const DICT_CACHE_PREFIX: &str = "dict:";
/// 字典缓存 TTL（秒，30 分钟）
const DICT_CACHE_TTL: i64 = 1800;

/// 空值缓存标记（R9-FLW-009：防穿透）
///
/// 当 dict_type 不存在时缓存此标记，避免恶意请求不存在的 dict_type 反复打 DB。
/// 空值缓存 TTL 较短（60 秒），平衡穿透防护与新增字典后及时生效。
const DICT_NULL_MARKER: &str = "__NULL__";
const DICT_NULL_TTL: i64 = 60;

// ==================== 字典类型 DTO ====================

/// 字典类型分页查询 DTO
#[derive(Debug, Clone, Deserialize, IntoParams, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DictTypeQueryDto {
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
    pub dict_name: Option<String>,
    pub dict_type: Option<String>,
    pub status: Option<String>,
    /// 开始时间（兼容前端 addDateRange 嵌套格式 `params[beginTime]`）
    #[serde(alias = "params[beginTime]", default)]
    pub begin_time: Option<String>,
    /// 结束时间（兼容前端 addDateRange 嵌套格式 `params[endTime]`）
    #[serde(alias = "params[endTime]", default)]
    pub end_time: Option<String>,
}

impl From<&DictTypeQueryDto> for PageDomain {
    fn from(dto: &DictTypeQueryDto) -> Self {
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

/// 新增字典类型 DTO
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DictTypeAddDto {
    #[garde(length(chars, min = 1, max = 100))]
    pub dict_name: String,
    #[garde(length(chars, min = 1, max = 100))]
    pub dict_type: String,
    #[garde(skip)]
    pub status: Option<String>,
    #[garde(length(chars, max = 500))]
    pub remark: Option<String>,
}

/// 修改字典类型 DTO
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DictTypeEditDto {
    #[garde(skip)]
    pub dict_id: i64,
    #[garde(length(chars, min = 1, max = 100))]
    pub dict_name: String,
    #[garde(length(chars, min = 1, max = 100))]
    pub dict_type: String,
    #[garde(skip)]
    pub status: Option<String>,
    #[garde(length(chars, max = 500))]
    pub remark: Option<String>,
}

// ==================== 字典数据 DTO ====================

/// 字典数据分页查询 DTO
#[derive(Debug, Clone, Deserialize, IntoParams, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DictDataQueryDto {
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
    pub dict_type: Option<String>,
    pub dict_label: Option<String>,
    pub status: Option<String>,
}

impl From<&DictDataQueryDto> for PageDomain {
    fn from(dto: &DictDataQueryDto) -> Self {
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

/// 新增字典数据 DTO
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DictDataAddDto {
    // 排序号边界与 `common::order_num::ORDER_NUM_MAX` 同一口径（b374；
    // 行为测试把字面量与常量钉在同一数上，改动必须同批）
    #[garde(range(min = 0, max = 999))]
    pub dict_sort: Option<i32>,
    #[garde(length(chars, min = 1, max = 100))]
    pub dict_label: String,
    /// 英文标签（国际化）
    ///
    /// b439：列宽 `varchar(100)`（SQLite 侧为 TEXT，MySQL/PG 侧才严格）。
    /// 此前 `#[garde(skip)]` 完全不校验 ⇒ 超 100 字的英文在 SQLite 上照存、
    /// 在严格方言上 INSERT 报 1406/22001 变 500，而**同一个字段**的中文列却拦得住。
    /// 与 `dict_label` 同口径校验（b368 全场纪律：写库 String 必带 `length(chars, max=列宽)`）。
    #[garde(length(chars, max = 100))]
    pub dict_label_en: Option<String>,
    #[garde(length(chars, min = 1, max = 100))]
    pub dict_value: String,
    #[garde(length(chars, min = 1, max = 100))]
    pub dict_type: String,
    // b429：`sys_dict_data.css_class` / `list_class` 都是 `varchar(100)`，此前 `#[garde(skip)]`
    // 完全不校验 ⇒ 超 100 字的类名在 SQLite 上照存，在严格方言上 INSERT 报 1406/22001 变 500。
    // 这两个字段最终只渲染进 `class` 属性（注入面为零），所以按列宽拒收比截断更直接。
    #[garde(length(chars, max = 100))]
    pub css_class: Option<String>,
    #[garde(length(chars, max = 100))]
    pub list_class: Option<String>,
    #[garde(skip)]
    pub is_default: Option<String>,
    #[garde(skip)]
    pub status: Option<String>,
    #[garde(length(chars, max = 500))]
    pub remark: Option<String>,
}

/// 修改字典数据 DTO
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DictDataEditDto {
    #[garde(skip)]
    pub dict_code: i64,
    // 排序号边界与 `common::order_num::ORDER_NUM_MAX` 同一口径（b374）
    #[garde(range(min = 0, max = 999))]
    pub dict_sort: Option<i32>,
    #[garde(length(chars, min = 1, max = 100))]
    pub dict_label: String,
    /// 英文标签（国际化）
    ///
    /// b439：列宽 `varchar(100)`（SQLite 侧为 TEXT，MySQL/PG 侧才严格）。
    /// 此前 `#[garde(skip)]` 完全不校验 ⇒ 超 100 字的英文在 SQLite 上照存、
    /// 在严格方言上 INSERT 报 1406/22001 变 500，而**同一个字段**的中文列却拦得住。
    /// 与 `dict_label` 同口径校验（b368 全场纪律：写库 String 必带 `length(chars, max=列宽)`）。
    #[garde(length(chars, max = 100))]
    pub dict_label_en: Option<String>,
    #[garde(length(chars, min = 1, max = 100))]
    pub dict_value: String,
    #[garde(length(chars, min = 1, max = 100))]
    pub dict_type: String,
    // b429：`sys_dict_data.css_class` / `list_class` 都是 `varchar(100)`，此前 `#[garde(skip)]`
    // 完全不校验 ⇒ 超 100 字的类名在 SQLite 上照存，在严格方言上 INSERT 报 1406/22001 变 500。
    // 这两个字段最终只渲染进 `class` 属性（注入面为零），所以按列宽拒收比截断更直接。
    #[garde(length(chars, max = 100))]
    pub css_class: Option<String>,
    #[garde(length(chars, max = 100))]
    pub list_class: Option<String>,
    #[garde(skip)]
    pub is_default: Option<String>,
    #[garde(skip)]
    pub status: Option<String>,
    #[garde(length(chars, max = 500))]
    pub remark: Option<String>,
}

// ==================== 辅助函数 ====================

// ==================== Service 实现 ====================

/// 允许排序的字典类型列白名单（数据库列名 snake_case；前端 prop 经 camel_to_snake 归一后匹配）。
///
/// 覆盖字典类型业务展示列；`create_by` / `update_by` / `remark` / `del_flag` / `tenant_id`
/// 等内部列不开放动态排序。
const DICT_TYPE_SORTABLE_COLUMNS: &[(&str, DictTypeColumn)] = &[
    ("dict_id", DictTypeColumn::DictId),
    ("dict_name", DictTypeColumn::DictName),
    ("dict_type", DictTypeColumn::DictType),
    ("status", DictTypeColumn::Status),
    ("create_time", DictTypeColumn::CreateTime),
    ("update_time", DictTypeColumn::UpdateTime),
];

/// 允许排序的字典数据列白名单（数据库列名 snake_case；前端 prop 经 camel_to_snake 归一后匹配）。
///
/// 覆盖字典数据业务展示列；`css_class` / `list_class` / `create_by` / `update_by` /
/// `remark` / `del_flag` / `tenant_id` 等内部列不开放动态排序。
const DICT_DATA_SORTABLE_COLUMNS: &[(&str, DictDataColumn)] = &[
    ("dict_code", DictDataColumn::DictCode),
    ("dict_sort", DictDataColumn::DictSort),
    ("dict_label", DictDataColumn::DictLabel),
    ("dict_value", DictDataColumn::DictValue),
    ("dict_type", DictDataColumn::DictType),
    ("is_default", DictDataColumn::IsDefault),
    ("status", DictDataColumn::Status),
    ("create_time", DictDataColumn::CreateTime),
    ("update_time", DictDataColumn::UpdateTime),
];

/// 字典模块 Service（字典类型 + 字典数据）
///
/// 数据访问通过 Repository 层委托：
/// - dict_type_repo: sys_dict_type 表 CRUD
/// - dict_data_repo: sys_dict_data 表 CRUD
/// - store: 共享态存储（SharedStore），用于字典数据缓存（cache-aside 模式）
///
/// R9-FLW-009：缓存穿透防护（空值缓存）+ 击穿防护（singleflight）
pub struct SysDictService {
    dict_type_repo: SysDictTypeRepository,
    dict_data_repo: SysDictDataRepository,
    store: Arc<dyn SharedStore>,
    /// singleflight 锁表：同 dict_type 的并发查询只允许一个查 DB，其他等待复用结果
    ///
    /// 防止热点 key 失效瞬间 N 个请求同时打 DB（缓存击穿）。
    /// 锁粒度为 dict_type 字符串，不同 dict_type 互不阻塞。
    inflight: Arc<Mutex<HashMap<String, Arc<Mutex<()>>>>>,
}

impl SysDictService {
    pub fn new(db: DatabaseConnection, store: Arc<dyn SharedStore>) -> Self {
        Self {
            dict_type_repo: SysDictTypeRepository::new(db.clone()),
            dict_data_repo: SysDictDataRepository::new(db),
            store,
            inflight: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn db(&self) -> &DatabaseConnection {
        self.dict_type_repo.base().db()
    }

    // ==================== 缓存辅助方法 ====================

    /// 构造字典数据缓存 key（两层：平台层 `dict:0:{dict_type}` / 租户层 `dict:{tid}:{dict_type}`）
    ///
    /// 多租户隔离：字典数据按**类型归属层**分缓存，`tid` 即数据归属层
    /// （平台类型数据=0 / 租户自建类型数据=租户 ID），杜绝跨租户串读。
    fn cache_key(tid: i64, dict_type: &str) -> String {
        format!("{}{}:{}", DICT_CACHE_PREFIX, tid, dict_type)
    }

    /// 失效指定层 + dict_type 的缓存（best-effort，失败仅记日志不阻断业务）
    ///
    /// b349：延迟二次删除（与 config 侧同族）——cache-aside 回填竞态：读请求在
    /// 写提交前查 DB 得旧值、提交后回填旧值 ⇒ 字典标签脏读最长 TTL 1800s（30 分钟
    /// 展示旧标签）。立即 DEL 覆盖早回填窗口，1s 延迟 DEL 覆盖慢回填窗口。
    async fn invalidate_cache(&self, tid: i64, dict_type: &str) {
        let key = Self::cache_key(tid, dict_type);
        if let Err(e) = self.store.del(std::slice::from_ref(&key)).await {
            tracing::warn!("失效字典缓存 {} 失败: {}", key, e);
        }
        let store = self.store.clone();
        let delayed = key.clone();
        // b349（fail_closed_guard 锁）：裸 spawn 必须 guard——延迟兜底走 spawn_tracked
        crate::common::background::spawn_tracked(
            "dict_cache_delayed_del",
            crate::common::background::LIGHT_DB_BUDGET,
            None,
            async move {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                if let Err(e) = store.del(&[delayed]).await {
                    tracing::debug!(error = %e, "字典缓存延迟二次 DEL 失败（回填窗口兜底落空，TTL 内或脏）");
                }
            },
        );
    }

    /// 失效指定层多个 dict_type 的缓存（P2-6：批量 DEL，一次往返）
    ///
    /// 原 Redis pipeline 语义保持：非事务，允许部分成功
    /// （local 档逐键 DELETE 天然部分成功；redis 档单条 DEL 多键等价）。
    /// 保持 best-effort 语义：失败仅 warn 不阻断业务。
    /// b349：延迟二次删除同 [`Self::invalidate_cache`]（回填竞态兜底）。
    async fn invalidate_caches(&self, tid: i64, dict_types: &[String]) {
        if dict_types.is_empty() {
            return;
        }
        let keys: Vec<String> = dict_types
            .iter()
            .map(|dt| Self::cache_key(tid, dt))
            .collect();
        if let Err(e) = self.store.del(&keys).await {
            tracing::warn!(
                "批量失效字典缓存失败（{} 个 dict_type）: {}",
                dict_types.len(),
                e
            );
        }
        let store = self.store.clone();
        let delayed = keys;
        // b349（fail_closed_guard 锁）：裸 spawn 必须 guard——延迟兜底走 spawn_tracked
        crate::common::background::spawn_tracked(
            "dict_cache_delayed_del_batch",
            crate::common::background::LIGHT_DB_BUDGET,
            None,
            async move {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                if let Err(e) = store.del(&delayed).await {
                    tracing::debug!(error = %e, "字典缓存批量延迟二次 DEL 失败（回填窗口兜底落空）");
                }
            },
        );
    }

    // ==================== 字典类型 ====================

    /// 归一化租户过滤域：`Some(0)`/`None`（平台操作者）→ None（不过滤）；其余 → Some(tid)。
    fn tenant_scope_of(tenant_id: Option<i64>) -> Option<i64> {
        tenant_id.filter(|t| *t != 0)
    }

    /// 分页查询字典类型
    ///
    /// 多租户（§27.8）：`tenant_id = None / Some(0)` → 平台全量；`Some(tid)` →
    /// 本租户自建类型 + 平台类型（`tenant_id IN (0, tid)`）。
    /// 支持 dict_name 模糊、dict_type 模糊、status 精确、时间范围筛选
    pub async fn get_dict_type_page(
        &self,
        query: DictTypeQueryDto,
        tenant_id: Option<i64>,
    ) -> Result<(Vec<SysDictTypeModel>, u64), ServiceError> {
        let page = PageDomain::from(&query);
        let offset = page.offset();
        let limit = page.limit();
        // 动态排序：白名单命中才生效，未命中/缺省由 repository 回退默认排序
        let sort = page.order_by_column.as_deref().and_then(|prop| {
            sort::resolve_column::<crate::entity::sys_dict_type::Entity>(
                prop,
                DICT_TYPE_SORTABLE_COLUMNS,
            )
            .map(|col| SortOrder::new(col, sort::parse_direction(page.is_asc.as_deref())))
        });

        let __time_range = crate::common::datetime::parse_query_range(
            query.begin_time.as_deref(),
            query.end_time.as_deref(),
        )?;
        let begin = __time_range.begin;
        let end = __time_range.end;

        let (rows, total) = self
            .dict_type_repo
            .find_page_filtered(
                offset,
                limit,
                Self::tenant_scope_of(tenant_id),
                query.dict_name.as_deref(),
                query.dict_type.as_deref(),
                query.status.as_deref(),
                begin,
                end,
                sort,
            )
            .await?;
        Ok((rows, total))
    }

    /// 导出字典类型列表（受 EXPORT_MAX_ROWS 限制，避免无上限查询导致 OOM）
    ///
    /// 多租户视图同 [`Self::get_dict_type_page`]。
    pub async fn export_dict_types(
        &self,
        query: DictTypeQueryDto,
        tenant_id: Option<i64>,
    ) -> Result<Vec<SysDictTypeModel>, ServiceError> {
        let offset = 0u64;
        let limit = crate::common::page::EXPORT_MAX_ROWS;
        // 导出与页面列表同序：动态排序白名单解析口径一致
        let page = PageDomain::from(&query);
        let sort = page.order_by_column.as_deref().and_then(|prop| {
            sort::resolve_column::<crate::entity::sys_dict_type::Entity>(
                prop,
                DICT_TYPE_SORTABLE_COLUMNS,
            )
            .map(|col| SortOrder::new(col, sort::parse_direction(page.is_asc.as_deref())))
        });

        let __time_range = crate::common::datetime::parse_query_range(
            query.begin_time.as_deref(),
            query.end_time.as_deref(),
        )?;
        let begin = __time_range.begin;
        let end = __time_range.end;

        let (rows, _) = self
            .dict_type_repo
            .find_page_filtered(
                offset,
                limit,
                Self::tenant_scope_of(tenant_id),
                query.dict_name.as_deref(),
                query.dict_type.as_deref(),
                query.status.as_deref(),
                begin,
                end,
                sort,
            )
            .await?;
        Ok(rows)
    }

    /// 查询可用的字典类型（前端下拉选择用）
    ///
    /// 多租户：`tenant_id = None / Some(0)` → 平台全量；`Some(tid)` → 本租户自建类型 + 平台类型。
    pub async fn get_all_dict_types(
        &self,
        tenant_id: Option<i64>,
    ) -> Result<Vec<SysDictTypeModel>, ServiceError> {
        let rows = self
            .dict_type_repo
            .find_active_all(Self::tenant_scope_of(tenant_id))
            .await?;
        Ok(rows)
    }

    /// 根据 dict_id 查询字典类型详情（治理视图）
    ///
    /// - 平台操作者（None / Some(0)）：全量可见；
    /// - 租户操作者（Some(tid)）：仅本租户行或平台行可见，否则 **403**（fail-closed）。
    pub async fn get_dict_type_by_id(
        &self,
        dict_id: i64,
        tenant_id: Option<i64>,
    ) -> Result<SysDictTypeModel, ServiceError> {
        let model = self
            .dict_type_repo
            .find_active_by_id(dict_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.dict.type_not_found")))?;
        if let Some(tid) = Self::tenant_scope_of(tenant_id)
            && model.tenant_id != 0
            && model.tenant_id != tid
        {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.dict.platform_row_forbidden"
            )));
        }
        Ok(model)
    }

    /// 新增字典类型（写治理，§27.8）
    ///
    /// - **平台操作者（operator_tid=0）**：全权，唯一性限于平台层（`tenant_id=0`）。
    /// - **租户操作者（operator_tid≠0）**：可创建自建类型（`tenant_id=operator_tid`）；
    ///   但与**平台既有类型同名** → **403**（显式检查，禁止覆盖平台类型；
    ///   不依赖唯一索引报错，避免 500/400 语义混淆）；与本租户既有类型同名 → 400。
    pub async fn add_dict_type(
        &self,
        mut dto: DictTypeAddDto,
        operator: &str,
        operator_tid: i64,
    ) -> Result<SysDictTypeModel, ServiceError> {
        // b370：标识字段先归一化（去首尾空白与零宽字符），再进 garde 与唯一性判定——
        // 顺序反了等于按未归一化值判 `min`：`" "` 长度 1 会通过 `min = 1`
        // 建出"看起来空白"的键；带尾随空格的键会与同名键并存（肉眼不可分）。
        crate::utils::text_norm::trim_in_place(&mut dto.dict_name);
        crate::utils::text_norm::trim_in_place(&mut dto.dict_type);
        crate::common::i18n::validate(&dto)?;

        // b572：字典管理写闸覆盖「唯一性/平台冲突预检 → INSERT → 审计 → 缓存失效」整窗，
        // 与字典类型改码/删除级联、字典数据增改删共用同一把闸。
        let _dict_guard = crate::common::write_guard::acquire_dict_refs(&self.store).await?;

        // 平台层同名校验（复合唯一域 (tenant_id, dict_type)）
        let platform_existing = self
            .dict_type_repo
            .find_platform_by_dict_type(&dto.dict_type)
            .await?;
        if platform_existing.is_some() {
            if operator_tid != 0 {
                // 租户不得创建与平台同名类型（显式 403，不覆盖平台类型）
                return Err(ServiceError::forbidden(&crate::tr!(
                    "error.dict.platform_type_exists"
                )));
            }
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.dict.type_exists"
            )));
        }
        // 本租户层同名校验（平台操作者 operator_tid=0 时上面已覆盖该层）
        if operator_tid != 0 {
            let own_existing = self
                .dict_type_repo
                .find_by_tenant_dict_type(operator_tid, &dto.dict_type)
                .await?;
            if own_existing.is_some() {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.dict.type_exists"
                )));
            }
        }

        // 提前克隆 dict_type，避免后续 move 后无法用于缓存失效
        let dict_type_for_cache = dto.dict_type.clone();

        let now = crate::common::datetime::now_naive();
        crate::common::yn_status::ensure_yn_status("status", dto.status.as_ref())?;
        let am = SysDictTypeActiveModel {
            // 多租户：字典类型归属操作者租户（平台管理员=0），租户自建类型打租户 ID
            tenant_id: Set(operator_tid),
            dict_name: Set(Some(dto.dict_name)),
            dict_type: Set(Some(dto.dict_type)),
            // b555：未传 status 时必须落默认启用 "0"；直写 None 会绕过列默认值落成 NULL，
            // 列表按 status='0' 过滤时该类型随即隐身（与 add_dict_data 的默认语义对齐）。
            status: Set(dto.status.or(Some("0".to_string()))),
            create_by: Set(Some(operator.to_string())),
            create_time: Set(Some(now)),
            update_by: Set(Some(operator.to_string())),
            update_time: Set(Some(now)),
            remark: Set(dto.remark),
            del_flag: Set(Some("0".to_string())),
            ..Default::default()
        };

        let dict_type_repo = self.dict_type_repo.clone();
        let operator_owned = operator.to_string();
        let model = self
            .db()
            .transaction::<_, SysDictTypeModel, ServiceError>(|txn| {
                let am = am.clone();
                let operator_owned = operator_owned.clone();
                Box::pin(async move {
                    let model = match dict_type_repo.base().insert_conn(txn, am).await {
                        Ok(model) => model,
                        Err(e) if crate::common::db_error::is_unique_violation(&e) => {
                            return Err(ServiceError::bad_request(&crate::tr!(
                                "error.dict.type_exists"
                            )));
                        }
                        Err(e) => return Err(e.into()),
                    };
                    // 审计合规域：INSERT 变更留痕（同事务提交/回滚，失败令业务一并回滚）
                    crate::service::sys_audit_change_service::audit_insert(
                        txn,
                        "sys_dict_type",
                        &model.dict_id.to_string(),
                        &model,
                        None,
                        Some(operator_owned.as_str()),
                    )
                    .await?;
                    Ok(model)
                })
            })
            .await
            .map_err(|e| match e {
                sea_orm::TransactionError::Transaction(se) => se,
                sea_orm::TransactionError::Connection(db_err) => {
                    tracing::error!("字典类型新增事务连接错误: {}", db_err);
                    ServiceError::internal(&crate::tr!("error.common.tx_failed"))
                        .with_source(db_err)
                }
            })?;
        // 新增字典类型后失效对应层缓存（防御性清理，正常情况下无数据）
        self.invalidate_cache(operator_tid, &dict_type_for_cache)
            .await;
        Ok(model)
    }

    /// 修改字典类型（事务：字典类型变更时同步更新 sys_dict_data.dict_type）
    ///
    /// 业务校验：
    /// - 目标存在且未删除
    /// - **租户不得改平台类型**（`tenant_id=0`）→ **403**
    /// - dict_type 若变更，校验新值在同层唯一；租户改名撞平台既有类型 → **403**
    /// - 若 dict_type 变更，事务内同步更新 sys_dict_data.dict_type
    pub async fn edit_dict_type(
        &self,
        mut dto: DictTypeEditDto,
        operator: &str,
        operator_tid: i64,
    ) -> Result<SysDictTypeModel, ServiceError> {
        // b370：标识字段先归一化（去首尾空白与零宽字符），再进 garde 与唯一性判定——
        // 顺序反了等于按未归一化值判 `min`：`" "` 长度 1 会通过 `min = 1`
        // 建出"看起来空白"的键；带尾随空格的键会与同名键并存（肉眼不可分）。
        crate::utils::text_norm::trim_in_place(&mut dto.dict_name);
        crate::utils::text_norm::trim_in_place(&mut dto.dict_type);
        crate::common::i18n::validate(&dto)?;

        // b572：与类型新增/删除、字典数据增改删共用字典写闸；防止改码级联与数据侧
        // 按旧 dict_type 校验落库交错产生孤儿数据，也串行化同码撞唯一索引。
        let _dict_guard = crate::common::write_guard::acquire_dict_refs(&self.store).await?;

        let existing = self
            .get_dict_type_by_id(dto.dict_id, Some(operator_tid))
            .await?;
        // 多租户越权防护：只能修改本租户字典类型（平台操作者放行；租户不得改平台类型）
        if !crate::common::tenant::tenant_allowed(operator_tid, existing.tenant_id) {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.dict.platform_row_forbidden"
            )));
        }

        // dict_type 变更时校验唯一性（限于本行归属层，避免撞唯一索引报 500）
        let old_dict_type = existing.dict_type.clone().unwrap_or_default();
        let dict_type_changed = dto.dict_type != old_dict_type;
        if dict_type_changed {
            if operator_tid != 0 {
                // 租户改名撞平台既有类型 → 403（禁止覆盖平台类型）
                let platform_conflict = self
                    .dict_type_repo
                    .find_platform_by_dict_type(&dto.dict_type)
                    .await?;
                if platform_conflict.is_some() {
                    return Err(ServiceError::forbidden(&crate::tr!(
                        "error.dict.platform_type_exists"
                    )));
                }
            }
            let conflict = self
                .dict_type_repo
                .find_by_tenant_dict_type(existing.tenant_id, &dto.dict_type)
                .await?;
            if conflict.is_some() {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.dict.type_exists"
                )));
            }
        }

        crate::common::yn_status::ensure_yn_status("status", dto.status.as_ref())?;
        let now = crate::common::datetime::now_naive();
        let row_tid = existing.tenant_id;
        let existing_status = existing.status.clone();
        let existing_remark = existing.remark.clone();
        let snapshot_update_time = existing.update_time;
        let before = existing;
        let next_status = dto.status.clone().or(existing_status);
        let next_remark = dto.remark.clone().or(existing_remark);
        let id = dto.dict_id;
        let new_dict_type = dto.dict_type.clone();
        let am = SysDictTypeActiveModel {
            dict_name: Set(Some(dto.dict_name.clone())),
            dict_type: Set(Some(new_dict_type.clone())),
            status: Set(next_status),
            update_by: Set(Some(operator.to_string())),
            update_time: Set(Some(now)),
            remark: Set(next_remark),
            ..Default::default()
        };

        // 事务：主体 update_time 快照 CAS → 改码级联数据 → 审计留痕，全部原子提交/回滚。
        let dict_type_repo = self.dict_type_repo.clone();
        let dict_data_repo = self.dict_data_repo.clone();
        let operator_owned = operator.to_string();
        let model = self
            .db()
            .transaction::<_, SysDictTypeModel, ServiceError>(|txn| {
                let dict_type_repo = dict_type_repo.clone();
                let dict_data_repo = dict_data_repo.clone();
                let old_dict_type = old_dict_type.clone();
                let new_dict_type = new_dict_type.clone();
                let before = before.clone();
                let am = am.clone();
                let operator_owned = operator_owned.clone();
                Box::pin(async move {
                    let updated_filter = match snapshot_update_time {
                        Some(t) => DictTypeColumn::UpdateTime.eq(t),
                        None => DictTypeColumn::UpdateTime.is_null(),
                    };
                    let changed = match SysDictTypeEntity::update_many()
                        .set(am)
                        .filter(DictTypeColumn::DictId.eq(id))
                        .filter(updated_filter)
                        .exec(txn)
                        .await
                    {
                        Ok(c) => c,
                        Err(e) if crate::common::db_error::is_unique_violation(&e) => {
                            return Err(ServiceError::bad_request(&crate::tr!(
                                "error.dict.type_exists"
                            )));
                        }
                        Err(e) => return Err(e.into()),
                    };
                    if changed.rows_affected != 1 {
                        let alive = dict_type_repo
                            .find_active_by_id_conn(txn, id)
                            .await?
                            .is_some();
                        return Err(if alive {
                            ServiceError::bad_request(&crate::tr!("error.dict.type_conflict"))
                        } else {
                            ServiceError::not_found(&crate::tr!("error.dict.type_not_found"))
                        });
                    }
                    // 若 dict_type 变更，同步更新 sys_dict_data.dict_type（限本归属层，防跨租户误改）
                    if dict_type_changed {
                        dict_data_repo
                            .update_dict_type_conn(txn, row_tid, &old_dict_type, &new_dict_type)
                            .await?;
                    }
                    let saved = dict_type_repo
                        .find_active_by_id_conn(txn, id)
                        .await?
                        .ok_or_else(|| {
                            ServiceError::not_found(&crate::tr!("error.dict.type_not_found"))
                        })?;
                    crate::service::sys_audit_change_service::audit_update(
                        txn,
                        "sys_dict_type",
                        &saved.dict_id.to_string(),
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
                    tracing::error!("字典类型更新事务连接错误: {}", db_err);
                    ServiceError::internal(&crate::tr!("error.common.tx_failed"))
                        .with_source(db_err)
                }
            })?;
        // 字典类型变更后失效新旧 dict_type 缓存（限本归属层）
        let mut to_invalidate = vec![dto.dict_type.clone()];
        if dict_type_changed {
            to_invalidate.push(old_dict_type);
        }
        self.invalidate_caches(row_tid, &to_invalidate).await;
        Ok(model)
    }

    /// 批量删除字典类型（事务：级联软删除关联字典数据）
    ///
    /// REGRESS-003：软删除时重命名 dict_type 为 `{original}_deleted_{dict_id}`，
    /// 释放 `uk_sys_dict_type_tenant (tenant_id, dict_type)` 唯一索引，避免无法重新创建同名字典类型。
    ///
    /// 多租户：租户不得删除平台类型（`tenant_id=0`）→ **403**；级联删除限本归属层。
    pub async fn delete_dict_types(
        &self,
        dict_ids: Vec<i64>,
        operator: &str,
        operator_tid: i64,
    ) -> Result<(), ServiceError> {
        // 预查询所有 dict_type 字符串与存在性/权限校验（事务内进行，b572）
        // 批量查询（单次 SELECT 替代 N 次），并校验全部存在
        // b130：先去重保序再判缺失——`?ids=3,3` 是完全合法的幂等请求，
        // 用原始长度当分母会把它判成「不存在」并零删除（台账 b130 §1）。
        let dict_ids = crate::common::batch_ids::dedupe_preserving_order(&dict_ids);
        if dict_ids.is_empty() {
            return Ok(());
        }
        // b572：读-改名软删-级联-审计-缓存失效整窗持字典写闸。
        let _dict_guard = crate::common::write_guard::acquire_dict_refs(&self.store).await?;
        let dict_type_repo = self.dict_type_repo.clone();
        let dict_data_repo = self.dict_data_repo.clone();
        let operator_owned = operator.to_string();
        let models = self
            .db()
            .transaction::<_, Vec<SysDictTypeModel>, ServiceError>(|txn| {
                let dict_type_repo = dict_type_repo.clone();
                let dict_data_repo = dict_data_repo.clone();
                let dict_ids = dict_ids.clone();
                let operator_owned = operator_owned.clone();
                Box::pin(async move {
                    let models = dict_type_repo
                        .find_active_by_ids_conn(txn, &dict_ids)
                        .await?;
                    if models.len() != dict_ids.len() {
                        return Err(ServiceError::not_found(&crate::tr!(
                            "error.dict.type_not_found"
                        )));
                    }
                    // 租户不得删除平台类型（fail-closed 403，先给出明确语义）
                    if operator_tid != 0 && models.iter().any(|m| m.tenant_id == 0) {
                        return Err(ServiceError::forbidden(&crate::tr!(
                            "error.dict.platform_row_forbidden"
                        )));
                    }
                    // 多租户越权防护：任一所选字典类型跨越操作者租户即整体拒绝（平台操作者放行）
                    if models
                        .iter()
                        .any(|m| !crate::common::tenant::tenant_allowed(operator_tid, m.tenant_id))
                    {
                        return Err(ServiceError::forbidden(&crate::tr!(
                            "error.common.forbidden"
                        )));
                    }
                    // 保持按 dict_ids 输入顺序处理，便于级联限层与审计顺序稳定
                    for dict_id in &dict_ids {
                        let m = models
                            .iter()
                            .find(|m| m.dict_id == *dict_id)
                            .ok_or_else(|| {
                                ServiceError::not_found(&crate::tr!("error.dict.type_not_found"))
                            })?;
                        let dict_type = m.dict_type.clone().unwrap_or_default();
                        let owner_tid = m.tenant_id;
                        // 软删除字典类型并重命名 dict_type（REGRESS-003）
                        // 列宽感知的单一是 [`soft_delete_key::freed_key`]（dict_type 为 VARCHAR(100)）
                        let renamed =
                            crate::common::soft_delete_key::freed_key(&dict_type, *dict_id, 100);
                        let deleted = dict_type_repo
                            .soft_delete_with_rename_conn(txn, *dict_id, renamed)
                            .await?;
                        // b572：只命中存活行才允许继续级联/审计，不足即整批回滚。
                        if deleted.rows_affected != 1 {
                            return Err(ServiceError::not_found(&crate::tr!(
                                "error.dict.type_not_found"
                            )));
                        }
                        // 级联软删除关联字典数据（限本归属层，dict_data 表无外键约束）
                        dict_data_repo
                            .soft_delete_by_dict_type_conn(txn, owner_tid, &dict_type)
                            .await?;
                        crate::service::sys_audit_change_service::audit_delete(
                            txn,
                            "sys_dict_type",
                            &dict_id.to_string(),
                            m,
                            None,
                            Some(operator_owned.as_str()),
                        )
                        .await?;
                    }
                    Ok(models)
                })
            })
            .await
            .map_err(|e| match e {
                sea_orm::TransactionError::Transaction(se) => se,
                sea_orm::TransactionError::Connection(db_err) => {
                    tracing::error!("字典类型删除事务连接错误: {}", db_err);
                    ServiceError::internal(&crate::tr!("error.common.tx_failed"))
                        .with_source(db_err)
                }
            })?;
        // 删除字典类型后失效所有相关 dict_type 缓存（按各类型归属层逐层失效）
        let mut invalidations: std::collections::HashMap<i64, Vec<String>> =
            std::collections::HashMap::new();
        for m in &models {
            if let Some(dt) = m.dict_type.clone() {
                invalidations.entry(m.tenant_id).or_default().push(dt);
            }
        }
        for (owner_tid, dts) in invalidations {
            self.invalidate_caches(owner_tid, &dts).await;
        }
        Ok(())
    }

    // ==================== 字典数据 ====================

    /// 分页查询字典数据
    ///
    /// 多租户：`tenant_id = None / Some(0)` → 平台全量；`Some(tid)` → `tenant_id IN (0, tid)`
    /// （平台类型数据 + 本租户自建类型数据）。
    /// 支持 dict_type 精确、dict_label 模糊、status 精确筛选
    pub async fn get_dict_data_page(
        &self,
        query: DictDataQueryDto,
        tenant_id: Option<i64>,
    ) -> Result<(Vec<SysDictDataModel>, u64), ServiceError> {
        let page = PageDomain::from(&query);
        let offset = page.offset();
        let limit = page.limit();
        // 动态排序：白名单命中才生效，未命中/缺省由 repository 回退默认排序
        let sort = page.order_by_column.as_deref().and_then(|prop| {
            sort::resolve_column::<crate::entity::sys_dict_data::Entity>(
                prop,
                DICT_DATA_SORTABLE_COLUMNS,
            )
            .map(|col| SortOrder::new(col, sort::parse_direction(page.is_asc.as_deref())))
        });

        let (rows, total) = self
            .dict_data_repo
            .find_page_filtered(
                offset,
                limit,
                Self::tenant_scope_of(tenant_id),
                query.dict_type.as_deref(),
                query.dict_label.as_deref(),
                query.status.as_deref(),
                sort,
            )
            .await?;
        Ok((rows, total))
    }

    /// 导出字典数据（受 EXPORT_MAX_ROWS 限制，避免无上限查询导致 OOM）
    ///
    /// 多租户视图同 [`Self::get_dict_data_page`]。
    pub async fn export_dict_data(
        &self,
        query: DictDataQueryDto,
        tenant_id: Option<i64>,
    ) -> Result<Vec<SysDictDataModel>, ServiceError> {
        let offset = 0u64;
        let limit = crate::common::page::EXPORT_MAX_ROWS;
        // 导出与页面列表同序：动态排序白名单解析口径一致
        let page = PageDomain::from(&query);
        let sort = page.order_by_column.as_deref().and_then(|prop| {
            sort::resolve_column::<crate::entity::sys_dict_data::Entity>(
                prop,
                DICT_DATA_SORTABLE_COLUMNS,
            )
            .map(|col| SortOrder::new(col, sort::parse_direction(page.is_asc.as_deref())))
        });

        let (rows, _) = self
            .dict_data_repo
            .find_page_filtered(
                offset,
                limit,
                Self::tenant_scope_of(tenant_id),
                query.dict_type.as_deref(),
                query.dict_label.as_deref(),
                query.status.as_deref(),
                sort,
            )
            .await?;
        Ok(rows)
    }

    /// 读单层字典数据缓存：
    /// - `Some(Some(rows))` = 命中数据；`Some(None)` = 命中空值 sentinel（该层无数据）；
    /// - `None` = 未命中 / 共享存储异常 / 反序列化失败（fail-open 降级 DB）。
    async fn read_dict_cache_layer(
        store: &Arc<dyn SharedStore>,
        key: &str,
    ) -> Option<Option<Vec<SysDictDataModel>>> {
        let cached = store_outcome::read_key(&**store, key, Site::DictCacheRead).await;
        match cached {
            CacheRead::Hit(json_str) if json_str == DICT_NULL_MARKER => Some(None),
            CacheRead::Hit(json_str) => {
                match serde_json::from_str::<Vec<SysDictDataModel>>(&json_str) {
                    Ok(rows) => Some(Some(rows)),
                    Err(e) => {
                        // 缓存数据损坏 → 视为未命中，回退查 DB（损坏与故障分两档：损坏是内容问题，
                        // 已在此点名；故障由通道按站点留痕，两者都不得静默）
                        tracing::warn!("字典缓存 {} 反序列化失败，回退查 DB: {}", key, e);
                        None
                    }
                }
            }
            // `Miss`（键确实没有）与 `Unavailable`（读不出来）在这里同向——都回源查 DB；
            // 但"Redis 坏了"与"这个字典类型没有缓存"必须是两条可归因的事实（b157 项 9）。
            CacheRead::Miss | CacheRead::Unavailable => None,
        }
    }

    /// 读取**某一归属层**的字典数据（cache-aside + singleflight）。
    ///
    /// 返回 `Some(rows)` 表示该层有数据；`None` 表示该层无数据（空值 sentinel）→ 调用方回落下一层。
    ///
    /// 缓存 key = `dict:{layer_tid}:{dict_type}`（两层缓存：平台层 0 / 租户层 tid）。
    /// R9-FLW-009 缓存防护：穿透（空值标记）+ 击穿（singleflight，锁粒度=缓存 key）。
    async fn load_dict_data_layer(
        &self,
        layer_tid: i64,
        dict_type: &str,
    ) -> Result<Option<Vec<SysDictDataModel>>, ServiceError> {
        let key = Self::cache_key(layer_tid, dict_type);

        // 1. 读缓存
        match Self::read_dict_cache_layer(&self.store, &key).await {
            Some(Some(rows)) => return Ok(Some(rows)),
            Some(None) => return Ok(None),
            None => {}
        }

        // 2. 未命中 → singleflight（锁粒度=缓存 key，层间不互相阻塞）
        let inflight_lock = {
            let mut map = self.inflight.lock().await;
            map.entry(key.clone())
                .or_insert_with(|| Arc::new(Mutex::new(())))
                .clone()
        };

        let result: Result<Option<Vec<SysDictDataModel>>, ServiceError> = async {
            let _guard = inflight_lock.lock().await;

            // double-check：持有锁后再次读缓存，可能已被前一个持锁请求填充
            match Self::read_dict_cache_layer(&self.store, &key).await {
                Some(Some(rows)) => return Ok(Some(rows)),
                Some(None) => return Ok(None),
                None => {}
            }

            // 3. 查 DB（限本归属层，避免跨层/跨租户混读）
            let rows = self
                .dict_data_repo
                .find_active_by_dict_type_in_tenant(layer_tid, dict_type)
                .await?;

            // 4. 写缓存（best-effort）：空结果写空值标记（防穿透），非空写完整 JSON
            //
            // b476：序列化失败**绝不能写空值标记**——那会在 DICT_NULL_TTL 内
            // 让该字典 `get_dict_data_by_type` 命中"无数据" sentinel ⇒ 前端下拉框变空
            // （连本可回落平台层的租户层也一并丢失），且无任何报错。序列化失败只 WARN、
            // 不写缓存（保持 miss，下一跳回源 DB），本次仍返回非空 rows。
            let cache_value: Option<(String, i64)> = if rows.is_empty() {
                Some((DICT_NULL_MARKER.to_string(), DICT_NULL_TTL))
            } else {
                match serde_json::to_string(&rows) {
                    Ok(json) => Some((json, DICT_CACHE_TTL)),
                    Err(e) => {
                        tracing::warn!(
                            "序列化字典数据失败，跳过缓存写入（不写空标记，避免 30 分钟内下拉变空）: {}",
                            e
                        );
                        None
                    }
                }
            };
            if let Some((value, ttl)) = cache_value
                && let Err(e) = self.store.set_ex(&key, &value, ttl as u64).await
            {
                tracing::warn!("写入字典缓存 {} 失败: {}", key, e);
            }

            Ok(if rows.is_empty() { None } else { Some(rows) })
        }
        .await;

        // R-1 修复：singleflight 完成后清理 inflight 条目，防止 HashMap 无限增长
        // 安全性：先 drop 本地 Arc 克隆，若 HashMap 中 strong_count == 1 说明仅 HashMap 持有引用，
        // 无其他请求在等待锁，可安全移除；若 strong_count > 1，说明有并发请求正在等待此锁，保留条目
        drop(inflight_lock);
        {
            let mut map = self.inflight.lock().await;
            if let Some(arc) = map.get(&key)
                && Arc::strong_count(arc) == 1
            {
                map.remove(&key);
            }
        }

        result
    }

    /// 按 dict_type 查询字典数据列表（前端下拉用，仅返回正常状态数据）
    ///
    /// 这是字典模块最核心的查询接口，供前端 select 组件使用。
    ///
    /// 多租户（§27.8）：字典数据按**类型归属层**隔离，读时合并、不缓存合并结果。
    /// - `tenant_id = None / Some(0)`：只读平台层；
    /// - `tenant_id = Some(tid)`（tid≠0）：本租户自建类型数据优先，无则回落平台类型数据。
    ///   由于禁止租户创建与平台同名类型，回落不会串读：租户自建类型必然在租户层有数据，
    ///   平台类型必然在平台层有数据，两层互斥。
    pub async fn get_dict_data_by_type(
        &self,
        dict_type: &str,
        tenant_id: Option<i64>,
    ) -> Result<Vec<SysDictDataModel>, ServiceError> {
        let tid = tenant_id.unwrap_or(0);
        // 1. 租户层（tid != 0）：本租户自建类型数据
        if tid != 0
            && let Some(rows) = self.load_dict_data_layer(tid, dict_type).await?
        {
            return Ok(rows);
        }
        // 2. 平台层（或回落）
        Ok(self
            .load_dict_data_layer(0, dict_type)
            .await?
            .unwrap_or_default())
    }

    /// 根据 dict_code 查询字典数据详情（治理视图）
    ///
    /// - 平台操作者（None / Some(0)）：全量可见；
    /// - 租户操作者（Some(tid)）：仅本租户行或平台行可见，否则 **403**（fail-closed）。
    pub async fn get_dict_data_by_id(
        &self,
        dict_code: i64,
        tenant_id: Option<i64>,
    ) -> Result<SysDictDataModel, ServiceError> {
        let model = self
            .dict_data_repo
            .find_active_by_id(dict_code)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.dict.data_not_found")))?;
        if let Some(tid) = Self::tenant_scope_of(tenant_id)
            && model.tenant_id != 0
            && model.tenant_id != tid
        {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.dict.platform_row_forbidden"
            )));
        }
        Ok(model)
    }

    /// 新增字典数据（写治理，§27.8）
    ///
    /// - 生效类型解析：本租户自建类型优先，否则平台类型（`find_effective_by_dict_type`）；
    ///   类型不存在 → 400。
    /// - 数据行归属层 = **类型归属层**（平台类型 → 0 / 租户自建类型 → 租户 ID）；
    /// - **租户不得给平台类型新增数据** → **403**（fail-closed）。
    pub async fn add_dict_data(
        &self,
        mut dto: DictDataAddDto,
        operator: &str,
        operator_tid: i64,
    ) -> Result<SysDictDataModel, ServiceError> {
        // b370：标识字段先归一化（去首尾空白与零宽字符），再进 garde 与唯一性判定——
        // 顺序反了等于按未归一化值判 `min`：`" "` 长度 1 会通过 `min = 1`
        // 建出"看起来空白"的键；带尾随空格的键会与同名键并存（肉眼不可分）。
        crate::utils::text_norm::trim_in_place(&mut dto.dict_label);
        crate::utils::text_norm::trim_opt_in_place(&mut dto.dict_label_en);
        crate::utils::text_norm::trim_in_place(&mut dto.dict_value);
        crate::utils::text_norm::trim_in_place(&mut dto.dict_type);
        crate::common::i18n::validate(&dto)?;

        // b572：数据新增与字典类型删除/改码共用字典写闸，保证「类型存活校验 → 数据
        // 按类型归属层落库」窗口内类型不会被删/改码，避免孤儿 dict_type 数据。
        let _dict_guard = crate::common::write_guard::acquire_dict_refs(&self.store).await?;

        // 校验 dict_type 存在（限操作者可见域：本租户自建类型优先，否则平台类型）
        let dict_type_model = self
            .dict_type_repo
            .find_effective_by_dict_type(&dto.dict_type, Some(operator_tid))
            .await?
            .ok_or_else(|| ServiceError::bad_request(&crate::tr!("error.dict.type_not_found")))?;
        // 租户不得给平台类型新增数据（只能维护自建类型）
        if operator_tid != 0 && dict_type_model.tenant_id != operator_tid {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.dict.platform_row_forbidden"
            )));
        }
        // 数据行归属层 = 类型归属层（保证与类型同层，杜绝跨层孤儿行）
        let row_tid = dict_type_model.tenant_id;

        // 提前克隆 dict_type，避免后续 move 后无法用于缓存失效
        let dict_type_for_cache = dto.dict_type.clone();

        let now = crate::common::datetime::now_naive();
        crate::common::yn_status::ensure_yn_status("status", dto.status.as_ref())?;
        crate::common::yn_status::ensure_yes_no_flag("is_default", dto.is_default.as_ref())?;
        let am = SysDictDataActiveModel {
            // 多租户：字典数据归属与其类型相同（平台类型=0 / 租户自建类型=租户 ID）
            tenant_id: Set(row_tid),
            dict_sort: Set(dto.dict_sort),
            dict_label: Set(Some(dto.dict_label)),
            dict_label_en: Set(dto.dict_label_en),
            dict_value: Set(Some(dto.dict_value)),
            dict_type: Set(Some(dto.dict_type)),
            css_class: Set(dto.css_class),
            list_class: Set(dto.list_class),
            is_default: Set(dto.is_default.or(Some("N".to_string()))),
            status: Set(dto.status.or(Some("0".to_string()))),
            create_by: Set(Some(operator.to_string())),
            create_time: Set(Some(now)),
            update_by: Set(Some(operator.to_string())),
            update_time: Set(Some(now)),
            remark: Set(dto.remark),
            del_flag: Set(Some("0".to_string())),
            ..Default::default()
        };

        let dict_data_repo = self.dict_data_repo.clone();
        let operator_owned = operator.to_string();
        let model = self
            .db()
            .transaction::<_, SysDictDataModel, sea_orm::DbErr>(|txn| {
                let dict_data_repo = dict_data_repo.clone();
                let am = am;
                let operator = operator_owned.clone();
                Box::pin(async move {
                    let model = dict_data_repo.base().insert_conn(txn, am).await?;
                    // 审计合规域：INSERT 变更留痕（同事务提交/回滚，失败令业务一并回滚）
                    crate::service::sys_audit_change_service::audit_insert(
                        txn,
                        "sys_dict_data",
                        &model.dict_code.to_string(),
                        &model,
                        None, // add_dict_data 签名仅携带操作人用户名，ID 由回查补齐
                        Some(operator.as_str()),
                    )
                    .await?;
                    Ok(model)
                })
            })
            .await?;
        // 数据变更后失效**本归属层**的 dict_type 缓存
        self.invalidate_cache(row_tid, &dict_type_for_cache).await;
        Ok(model)
    }

    /// 修改字典数据（写治理，§27.8）
    ///
    /// - 仅本租户行可改（平台操作者全权）；租户不得改平台类型数据 → **403**；
    /// - dict_type 变更时，新类型必须与数据行**同归属层**（不得跨层搬迁）。
    pub async fn edit_dict_data(
        &self,
        mut dto: DictDataEditDto,
        operator: &str,
        operator_tid: i64,
    ) -> Result<SysDictDataModel, ServiceError> {
        // b370：标识字段先归一化（去首尾空白与零宽字符），再进 garde 与唯一性判定——
        // 顺序反了等于按未归一化值判 `min`：`" "` 长度 1 会通过 `min = 1`
        // 建出"看起来空白"的键；带尾随空格的键会与同名键并存（肉眼不可分）。
        crate::utils::text_norm::trim_in_place(&mut dto.dict_label);
        crate::utils::text_norm::trim_opt_in_place(&mut dto.dict_label_en);
        crate::utils::text_norm::trim_in_place(&mut dto.dict_value);
        crate::utils::text_norm::trim_in_place(&mut dto.dict_type);
        crate::common::i18n::validate(&dto)?;

        // b572：数据编辑与字典类型改码/删除共用字典写闸，避免改挂类型与类型删除/改码
        // 交错产生跨码引用，并串行化同层数据编辑。
        let _dict_guard = crate::common::write_guard::acquire_dict_refs(&self.store).await?;

        let existing = self
            .get_dict_data_by_id(dto.dict_code, Some(operator_tid))
            .await?;
        // 多租户越权防护：只能修改本租户字典数据（平台操作者放行；租户不得改平台数据）
        if !crate::common::tenant::tenant_allowed(operator_tid, existing.tenant_id) {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.dict.platform_row_forbidden"
            )));
        }
        // 记录旧 dict_type（dict_type 可能变更，需同时失效新旧缓存）
        let old_dict_type = existing.dict_type.clone().unwrap_or_default();
        // 数据行归属层（平台数据=0 / 租户自建数据=租户 ID），用于缓存失效与同层校验
        let row_tid = existing.tenant_id;

        // 校验新 dict_type 与本数据行同归属层
        if dto.dict_type != old_dict_type {
            let type_model = self
                .dict_type_repo
                .find_by_tenant_dict_type(row_tid, &dto.dict_type)
                .await?;
            if type_model.is_none() {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.dict.type_not_found"
                )));
            }
        }

        let now = crate::common::datetime::now_naive();
        crate::common::yn_status::ensure_yn_status("status", dto.status.as_ref())?;
        crate::common::yn_status::ensure_yes_no_flag("is_default", dto.is_default.as_ref())?;
        // 部分更新语义快照与 CAS 版本快照（b572：不再整体 `.into()` 成 ActiveModel）
        let snapshot_update_time = existing.update_time;
        let before = existing.clone();
        let am = SysDictDataActiveModel {
            dict_sort: Set(dto.dict_sort.or(existing.dict_sort)),
            dict_label: Set(Some(dto.dict_label.clone())),
            dict_label_en: Set(dto.dict_label_en.clone().or(existing.dict_label_en.clone())),
            dict_value: Set(Some(dto.dict_value.clone())),
            dict_type: Set(Some(dto.dict_type.clone())),
            css_class: Set(dto.css_class.clone().or(existing.css_class.clone())),
            list_class: Set(dto.list_class.clone().or(existing.list_class.clone())),
            is_default: Set(dto.is_default.clone().or(existing.is_default.clone())),
            status: Set(dto.status.clone().or(existing.status.clone())),
            update_by: Set(Some(operator.to_string())),
            update_time: Set(Some(now)),
            remark: Set(dto.remark.clone().or(existing.remark.clone())),
            ..Default::default()
        };
        let id = dto.dict_code;

        // b572：主体 update_time 快照 CAS + 影响行数校验（落空回读区分 400 并发 /
        // 404 已删），成功回读 saved 写 UPDATE 审计；全部同事务提交/回滚。
        let dict_data_repo = self.dict_data_repo.clone();
        let operator_owned = operator.to_string();
        let model = self
            .db()
            .transaction::<_, SysDictDataModel, ServiceError>(|txn| {
                let dict_data_repo = dict_data_repo.clone();
                let am = am.clone();
                let before = before.clone();
                let operator_owned = operator_owned.clone();
                Box::pin(async move {
                    let updated_filter = match snapshot_update_time {
                        Some(t) => DictDataColumn::UpdateTime.eq(t),
                        None => DictDataColumn::UpdateTime.is_null(),
                    };
                    let changed = SysDictDataEntity::update_many()
                        .set(am)
                        .filter(DictDataColumn::DictCode.eq(id))
                        .filter(updated_filter)
                        .exec(txn)
                        .await?;
                    if changed.rows_affected != 1 {
                        let alive = dict_data_repo
                            .find_active_by_id_conn(txn, id)
                            .await?
                            .is_some();
                        return Err(if alive {
                            ServiceError::bad_request(&crate::tr!("error.dict.data_conflict"))
                        } else {
                            ServiceError::not_found(&crate::tr!("error.dict.data_not_found"))
                        });
                    }
                    let saved = dict_data_repo
                        .find_active_by_id_conn(txn, id)
                        .await?
                        .ok_or_else(|| {
                            ServiceError::not_found(&crate::tr!("error.dict.data_not_found"))
                        })?;
                    crate::service::sys_audit_change_service::audit_update(
                        txn,
                        "sys_dict_data",
                        &saved.dict_code.to_string(),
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
                    tracing::error!("字典数据更新事务连接错误: {}", db_err);
                    ServiceError::internal(&crate::tr!("error.common.tx_failed"))
                        .with_source(db_err)
                }
            })?;
        // 失效新旧 dict_type 缓存（限本归属层）
        let mut to_invalidate = vec![dto.dict_type.clone()];
        if dto.dict_type != old_dict_type {
            to_invalidate.push(old_dict_type);
        }
        self.invalidate_caches(row_tid, &to_invalidate).await;
        Ok(model)
    }

    /// 批量删除字典数据（软删除，事务：软删与审计留痕原子化）
    ///
    /// 多租户：租户不得删除平台类型数据（`tenant_id=0`）→ **403**；跨租户行 → 403。
    pub async fn delete_dict_data(
        &self,
        dict_codes: Vec<i64>,
        operator: &str,
        operator_tid: i64,
    ) -> Result<(), ServiceError> {
        if dict_codes.is_empty() {
            return Ok(());
        }
        // b342：先去重保序（`?ids=3,3` 是合法幂等入参，用原始长度当分母会误判缺失），
        // 再判**整体存在性**。原形状对"已被删除/不存在"的 id 静默忽略、只删剩下的 ⇒
        // 用户看到"删除成功"而少了行（静默部分成功，比整批拒绝或整批成功都坏），
        // 与同文件 `delete_dict_types` 的"任一不存在即整体拒绝"两套语义。
        // `error.dict.data_not_found` 文案早已就该条目备好，此前没有任何调用点。
        let dict_codes = crate::common::batch_ids::dedupe_preserving_order(&dict_codes);
        if dict_codes.is_empty() {
            return Ok(());
        }
        // b572：读-软删-审计-缓存失效整窗持字典写闸。
        let _dict_guard = crate::common::write_guard::acquire_dict_refs(&self.store).await?;
        // 事务：读取/存在性/租户校验 → 批量软删除（校验实际影响行数）→ 逐行 DELETE
        // 审计留痕，全部同事务提交/回滚。
        let dict_data_repo = self.dict_data_repo.clone();
        let operator_owned = operator.to_string();
        let models =
            self.db()
                .transaction::<_, Vec<SysDictDataModel>, ServiceError>(|txn| {
                    let dict_data_repo = dict_data_repo.clone();
                    let dict_codes = dict_codes.clone();
                    let operator_owned = operator_owned.clone();
                    Box::pin(async move {
                        // 批量查询所有记录，用于存在性校验、权限判定与删除后失效缓存
                        let models = dict_data_repo
                            .find_active_by_ids_conn(txn, &dict_codes)
                            .await?;
                        if models.len() != dict_codes.len() {
                            return Err(ServiceError::not_found(&crate::tr!(
                                "error.dict.data_not_found"
                            )));
                        }
                        // 租户不得删除平台类型数据（fail-closed 403，先给出明确语义）
                        if operator_tid != 0 && models.iter().any(|m| m.tenant_id == 0) {
                            return Err(ServiceError::forbidden(&crate::tr!(
                                "error.dict.platform_row_forbidden"
                            )));
                        }
                        // 多租户越权防护：任一所选字典数据跨越操作者租户即整体拒绝（平台操作者放行）
                        if models.iter().any(|m| {
                            !crate::common::tenant::tenant_allowed(operator_tid, m.tenant_id)
                        }) {
                            return Err(ServiceError::forbidden(&crate::tr!(
                                "error.common.forbidden"
                            )));
                        }
                        let expected = dict_codes.len() as u64;
                        // 批量软删除（单次 UPDATE 替代 N 次；仅存活行命中）
                        let deleted = dict_data_repo
                            .soft_delete_many_conn(txn, dict_codes)
                            .await?;
                        // b572：实际影响行数不足即 404 整批回滚（含审计），防并发双删重复记账。
                        if deleted.rows_affected != expected {
                            return Err(ServiceError::not_found(&crate::tr!(
                                "error.dict.data_not_found"
                            )));
                        }
                        for m in &models {
                            crate::service::sys_audit_change_service::audit_delete(
                                txn,
                                "sys_dict_data",
                                &m.dict_code.to_string(),
                                m,
                                None,
                                Some(operator_owned.as_str()),
                            )
                            .await?;
                        }
                        Ok(models)
                    })
                })
                .await
                .map_err(|e| match e {
                    sea_orm::TransactionError::Transaction(se) => se,
                    sea_orm::TransactionError::Connection(db_err) => {
                        tracing::error!("字典数据删除事务连接错误: {}", db_err);
                        ServiceError::internal(&crate::tr!("error.common.tx_failed"))
                            .with_source(db_err)
                    }
                })?;
        // 按归属层分组失效所有受影响的 dict_type 缓存
        let mut invalidations: std::collections::HashMap<i64, Vec<String>> =
            std::collections::HashMap::new();
        for m in &models {
            if let Some(dt) = m.dict_type.clone() {
                invalidations.entry(m.tenant_id).or_default().push(dt);
            }
        }
        for (owner_tid, dts) in invalidations {
            self.invalidate_caches(owner_tid, &dts).await;
        }
        Ok(())
    }

    /// 刷新全部字典缓存（删除所有 dict:* 的键）
    ///
    /// 使用 SCAN 遍历所有 dict:* 键并批量删除，避免 KEYS 命令阻塞 Redis。
    ///
    /// b339：键空间是 `dict:{tid}:{type}`，但旧实现无条件删 `dict:*` ⇒ 任一租户管理员
    /// （持 `system:dict:remove`）点一次「刷新缓存」就会清掉**所有租户**的字典缓存，
    /// 全站回源。租户操作者只清自己的命名空间；平台（`None`）保留全量语义。
    pub async fn refresh_all_dict_cache(
        &self,
        tenant_scope: Option<i64>,
    ) -> Result<(), ServiceError> {
        let pattern = match tenant_scope {
            Some(tid) => format!("{DICT_CACHE_PREFIX}{tid}:*"),
            None => format!("{DICT_CACHE_PREFIX}*"),
        };
        // 前缀扫描（原 cursor 循环至游标归零的语义 = scan_keys_all ⇒ scan(pattern, None)）
        let keys_to_delete = self
            .store
            .scan(&pattern, None)
            .await
            .map_err(|e| ServiceError::internal("扫描字典缓存键失败").with_source(e))?;

        if keys_to_delete.is_empty() {
            return Ok(());
        }

        // 批量删除所有 dict:* 键
        let count = self
            .store
            .del(&keys_to_delete)
            .await
            .map_err(|e| ServiceError::internal("删除字典缓存键失败").with_source(e))?;
        // R5-TRACE-17：字典缓存刷新属**高频常规**操作（每次字典变更都会触发），
        // 原 info 级会在多实例/批量导入场景刷屏；降为 debug，保留排障能力而不淹没告警。
        tracing::debug!("刷新字典缓存：删除 {} 个键", count);
        Ok(())
    }

    // ==================== 异步导入（b637） ====================

    /// 批量导入字典类型（b637 异步导入 `dict_type` 模块）。
    ///
    /// 分层语义与 `add_dict_type`/`edit_dict_type` 同源：
    /// - 平台操作者（`operator_tid=0`）只维护平台层；租户只能新增/更新自身层；
    /// - 租户撞同行平台类型直接报 `error.dict.platform_type_exists`（不覆盖平台层）；
    /// - `update_support=false` 时已存在类型进失败行，`true` 时按主体 `update_time`
    ///   快照 CAS 覆盖名称/状态/备注并同事务写 UPDATE 审计；
    /// - 预取-判定-写全窗持 `acquire_dict_refs` 字典写闸，提交后失效受影响类型缓存。
    pub async fn import_dict_types(
        &self,
        xlsx_bytes: &[u8],
        update_support: bool,
        operator: &str,
        operator_user_id: i64,
        operator_tid: i64,
    ) -> Result<ImportResultVo, ServiceError> {
        let raw_rows = crate::common::excel::read_xlsx_rows_limited(
            xlsx_bytes,
            crate::common::excel::MAX_IMPORT_ROWS,
        )
        .map_err(|e| ServiceError::bad_request(&e.message))?;
        let (rows, mut error_list) = parse_and_validate_dict_type_import_rows(&raw_rows)
            .map_err(|msg| ServiceError::bad_request(&msg))?;
        let valid_rows = dedupe_dict_type_rows(rows, &mut error_list);
        if valid_rows.is_empty() {
            error_list.sort_by_key(|e| e.row_num);
            return Ok(ImportResultVo {
                success: 0,
                error_list,
            });
        }

        let _dict_guard = crate::common::write_guard::acquire_dict_refs(&self.store).await?;
        let requested: Vec<String> = valid_rows.iter().map(|r| r.dict_type.clone()).collect();
        let platform_rows = self
            .dict_type_repo
            .find_active_by_tenant_types(0, &requested)
            .await?;
        let own_rows = if operator_tid == 0 {
            platform_rows.clone()
        } else {
            self.dict_type_repo
                .find_active_by_tenant_types(operator_tid, &requested)
                .await?
        };
        let mut platform_types: HashSet<String> = HashSet::new();
        for m in &platform_rows {
            if let Some(dt) = m.dict_type.clone() {
                platform_types.insert(dt);
            }
        }
        let mut own_by_type: HashMap<String, Vec<SysDictTypeModel>> = HashMap::new();
        for m in own_rows {
            if let Some(dt) = m.dict_type.clone() {
                own_by_type.entry(dt).or_default().push(m);
            }
        }

        let mut plans: Vec<DictTypeImportPlan> = Vec::new();
        let mut affected_types: Vec<String> = Vec::new();
        for row in valid_rows {
            if operator_tid != 0 && platform_types.contains(&row.dict_type) {
                error_list.push(ImportErrorItem {
                    row_num: row.row_num,
                    error: crate::tr!("error.dict.platform_type_exists").to_string(),
                });
                continue;
            }
            let existing = own_by_type.remove(&row.dict_type).unwrap_or_default();
            match existing.len() {
                0 => {
                    affected_types.push(row.dict_type.clone());
                    plans.push(DictTypeImportPlan::Insert(row));
                }
                1 => {
                    let target = existing.into_iter().next().expect("len=1");
                    if !update_support {
                        error_list.push(ImportErrorItem {
                            row_num: row.row_num,
                            error: crate::tr!(
                                "error.task.import_duplicate_record",
                                field = ip::field_label("字典类型", "Dict Type"),
                                value = row.dict_type
                            )
                            .to_string(),
                        });
                    } else {
                        affected_types.push(row.dict_type.clone());
                        plans.push(DictTypeImportPlan::Update(row, Box::new(target)));
                    }
                }
                _ => {
                    error_list.push(ImportErrorItem {
                        row_num: row.row_num,
                        error: crate::tr!(
                            "error.task.import_duplicate_record_ambiguous",
                            field = ip::field_label("字典类型", "Dict Type"),
                            value = row.dict_type
                        )
                        .to_string(),
                    });
                }
            }
        }

        let success = if plans.is_empty() {
            0
        } else {
            let dict_type_repo = self.dict_type_repo.clone();
            let operator_owned = operator.to_string();
            let plans_for_tx = plans.clone();
            self.db()
                .transaction::<_, u32, ServiceError>(move |txn| {
                    let dict_type_repo = dict_type_repo.clone();
                    let plans_inner = plans_for_tx.clone();
                    let operator_owned = operator_owned.clone();
                    Box::pin(async move {
                        let mut success = 0u32;
                        for plan in plans_inner {
                            let now = crate::common::datetime::now_naive();
                            match plan {
                                DictTypeImportPlan::Insert(row) => {
                                    let am = SysDictTypeActiveModel {
                                        tenant_id: Set(operator_tid),
                                        dict_name: Set(Some(row.dict_name)),
                                        dict_type: Set(Some(row.dict_type)),
                                        status: Set(Some(row.status)),
                                        create_by: Set(Some(operator_owned.clone())),
                                        create_time: Set(Some(now)),
                                        update_by: Set(Some(operator_owned.clone())),
                                        update_time: Set(Some(now)),
                                        remark: Set(row.remark),
                                        del_flag: Set(Some("0".to_string())),
                                        ..Default::default()
                                    };
                                    let model =
                                        match dict_type_repo.base().insert_conn(txn, am).await {
                                            Ok(m) => m,
                                            Err(e)
                                                if crate::common::db_error::is_unique_violation(
                                                    &e,
                                                ) =>
                                            {
                                                return Err(ServiceError::bad_request(
                                                    &crate::tr!("error.dict.type_exists"),
                                                ));
                                            }
                                            Err(e) => return Err(e.into()),
                                        };
                                    crate::service::sys_audit_change_service::audit_insert(
                                        txn,
                                        "sys_dict_type",
                                        &model.dict_id.to_string(),
                                        &model,
                                        Some(operator_user_id),
                                        Some(operator_owned.as_str()),
                                    )
                                    .await?;
                                    success += 1;
                                }
                                DictTypeImportPlan::Update(row, existing) => {
                                    let before_snapshot =
                                        crate::common::audit_snapshot::snapshot_or_null(
                                            existing.as_ref(),
                                            "import_dict_types",
                                        );
                                    let snapshot_update_time = existing.update_time;
                                    let dict_id = existing.dict_id;
                                    let am = SysDictTypeActiveModel {
                                        dict_name: Set(Some(row.dict_name)),
                                        status: Set(Some(row.status)),
                                        update_by: Set(Some(operator_owned.clone())),
                                        update_time: Set(Some(now)),
                                        remark: Set(row.remark),
                                        ..Default::default()
                                    };
                                    let time_filter = match snapshot_update_time {
                                        Some(t) => DictTypeColumn::UpdateTime.eq(t),
                                        None => DictTypeColumn::UpdateTime.is_null(),
                                    };
                                    let changed = match SysDictTypeEntity::update_many()
                                        .set(am)
                                        .filter(DictTypeColumn::DictId.eq(dict_id))
                                        .filter(time_filter)
                                        .filter(crate::common::alive::del_flag_alive_condition(
                                            DictTypeColumn::DelFlag,
                                        ))
                                        .exec(txn)
                                        .await
                                    {
                                        Ok(c) => c,
                                        Err(e)
                                            if crate::common::db_error::is_unique_violation(&e) =>
                                        {
                                            return Err(ServiceError::bad_request(&crate::tr!(
                                                "error.dict.type_exists"
                                            )));
                                        }
                                        Err(e) => return Err(e.into()),
                                    };
                                    if changed.rows_affected != 1 {
                                        return Err(ServiceError::bad_request(&crate::tr!(
                                            "error.dict.type_conflict"
                                        )));
                                    }
                                    let saved = dict_type_repo
                                        .find_active_by_id_conn(txn, dict_id)
                                        .await?
                                        .ok_or_else(|| {
                                            ServiceError::not_found(&crate::tr!(
                                                "error.dict.type_not_found"
                                            ))
                                        })?;
                                    crate::service::sys_audit_change_service::audit_update(
                                        txn,
                                        "sys_dict_type",
                                        &saved.dict_id.to_string(),
                                        &before_snapshot,
                                        &saved,
                                        Some(operator_user_id),
                                        Some(operator_owned.as_str()),
                                    )
                                    .await?;
                                    success += 1;
                                }
                            }
                        }
                        Ok(success)
                    })
                })
                .await
                .map_err(|e| match e {
                    sea_orm::TransactionError::Transaction(se) => se,
                    sea_orm::TransactionError::Connection(db_err) => {
                        tracing::error!("字典类型导入事务连接错误: {}", db_err);
                        ServiceError::internal(&crate::tr!("error.common.tx_failed"))
                            .with_source(db_err)
                    }
                })?
        };

        if !affected_types.is_empty() {
            self.invalidate_caches(operator_tid, &affected_types).await;
        }
        error_list.sort_by_key(|e| e.row_num);
        Ok(ImportResultVo {
            success,
            error_list,
        })
    }

    /// 批量导入字典数据（b637 异步导入 `dict_data` 模块）。
    ///
    /// 与 `add_dict_data`/`edit_dict_data` 同源：
    /// - 目标字典类型必须落在操作者归属层（平台操作者=0；租户=自建层），租户不得给
    ///   平台类型写数据（报 `error.task.import_dict_platform_type_forbidden`）；
    /// - 按 `(dict_type, dict_value)` 识别记录；`update_support=false` 时已存在进失败行，
    ///   `true` 时整行覆盖标签/排序/状态/默认标记/样式/备注并同事务写审计；
    /// - 预取-判定-写全窗持字典写闸，提交后失效受影响类型缓存。
    pub async fn import_dict_data(
        &self,
        xlsx_bytes: &[u8],
        update_support: bool,
        operator: &str,
        operator_user_id: i64,
        operator_tid: i64,
    ) -> Result<ImportResultVo, ServiceError> {
        let raw_rows = crate::common::excel::read_xlsx_rows_limited(
            xlsx_bytes,
            crate::common::excel::MAX_IMPORT_ROWS,
        )
        .map_err(|e| ServiceError::bad_request(&e.message))?;
        let (rows, mut error_list) = parse_and_validate_dict_data_import_rows(&raw_rows)
            .map_err(|msg| ServiceError::bad_request(&msg))?;
        let valid_rows = dedupe_dict_data_rows(rows, &mut error_list);
        if valid_rows.is_empty() {
            error_list.sort_by_key(|e| e.row_num);
            return Ok(ImportResultVo {
                success: 0,
                error_list,
            });
        }

        let _dict_guard = crate::common::write_guard::acquire_dict_refs(&self.store).await?;
        let mut requested: Vec<String> = Vec::new();
        let mut seen_types = HashSet::new();
        for r in &valid_rows {
            if seen_types.insert(r.dict_type.clone()) {
                requested.push(r.dict_type.clone());
            }
        }
        let platform_rows = self
            .dict_type_repo
            .find_active_by_tenant_types(0, &requested)
            .await?;
        let own_rows = if operator_tid == 0 {
            platform_rows.clone()
        } else {
            self.dict_type_repo
                .find_active_by_tenant_types(operator_tid, &requested)
                .await?
        };
        let mut platform_types: HashSet<String> = HashSet::new();
        for m in &platform_rows {
            if let Some(dt) = m.dict_type.clone() {
                platform_types.insert(dt);
            }
        }
        let mut own_types: HashSet<String> = HashSet::new();
        for m in &own_rows {
            if let Some(dt) = m.dict_type.clone() {
                own_types.insert(dt);
            }
        }
        // 目标归属层 = 操作者归属层（租户自建类型=租户 ID / 平台类型=0）。
        let target_tid = operator_tid;
        let eligible: Vec<String> = requested
            .iter()
            .filter(|dt| own_types.contains(*dt))
            .cloned()
            .collect();
        let existing_rows = self
            .dict_data_repo
            .find_active_by_tenant_types(target_tid, &eligible)
            .await?;
        let mut existing_by_key: HashMap<(String, String), Vec<SysDictDataModel>> = HashMap::new();
        for m in existing_rows {
            let key = (
                m.dict_type.clone().unwrap_or_default(),
                m.dict_value.clone().unwrap_or_default(),
            );
            existing_by_key.entry(key).or_default().push(m);
        }

        let mut plans: Vec<DictDataImportPlan> = Vec::new();
        let mut affected_types: Vec<String> = Vec::new();
        let mut affected_seen: HashSet<String> = HashSet::new();
        for row in valid_rows {
            if !own_types.contains(&row.dict_type) {
                let err = if operator_tid != 0 && platform_types.contains(&row.dict_type) {
                    crate::tr!(
                        "error.task.import_dict_platform_type_forbidden",
                        value = row.dict_type
                    )
                    .to_string()
                } else {
                    crate::tr!(
                        "error.task.import_dict_type_not_found",
                        value = row.dict_type
                    )
                    .to_string()
                };
                error_list.push(ImportErrorItem {
                    row_num: row.row_num,
                    error: err,
                });
                continue;
            }
            let key = (row.dict_type.clone(), row.dict_value.clone());
            let existing = existing_by_key.remove(&key).unwrap_or_default();
            match existing.len() {
                0 => {
                    if affected_seen.insert(row.dict_type.clone()) {
                        affected_types.push(row.dict_type.clone());
                    }
                    plans.push(DictDataImportPlan::Insert(row));
                }
                1 => {
                    let target = existing.into_iter().next().expect("len=1");
                    if !update_support {
                        error_list.push(ImportErrorItem {
                            row_num: row.row_num,
                            error: crate::tr!(
                                "error.task.import_duplicate_record",
                                field = ip::field_label("字典键值", "Dict Value"),
                                value = format!("{} / {}", row.dict_type, row.dict_value)
                            )
                            .to_string(),
                        });
                    } else {
                        if affected_seen.insert(row.dict_type.clone()) {
                            affected_types.push(row.dict_type.clone());
                        }
                        plans.push(DictDataImportPlan::Update(row, Box::new(target)));
                    }
                }
                _ => {
                    error_list.push(ImportErrorItem {
                        row_num: row.row_num,
                        error: crate::tr!(
                            "error.task.import_duplicate_record_ambiguous",
                            field = ip::field_label("字典键值", "Dict Value"),
                            value = format!("{} / {}", row.dict_type, row.dict_value)
                        )
                        .to_string(),
                    });
                }
            }
        }

        let success = if plans.is_empty() {
            0
        } else {
            let dict_data_repo = self.dict_data_repo.clone();
            let operator_owned = operator.to_string();
            let plans_for_tx = plans.clone();
            self.db()
                .transaction::<_, u32, ServiceError>(move |txn| {
                    let dict_data_repo = dict_data_repo.clone();
                    let plans_inner = plans_for_tx.clone();
                    let operator_owned = operator_owned.clone();
                    Box::pin(async move {
                        let mut success = 0u32;
                        for plan in plans_inner {
                            let now = crate::common::datetime::now_naive();
                            match plan {
                                DictDataImportPlan::Insert(row) => {
                                    let am = SysDictDataActiveModel {
                                        tenant_id: Set(target_tid),
                                        dict_sort: Set(Some(row.dict_sort)),
                                        dict_label: Set(Some(row.dict_label)),
                                        dict_label_en: Set(row.dict_label_en),
                                        dict_value: Set(Some(row.dict_value)),
                                        dict_type: Set(Some(row.dict_type)),
                                        css_class: Set(row.css_class),
                                        list_class: Set(row.list_class),
                                        is_default: Set(Some(row.is_default)),
                                        status: Set(Some(row.status)),
                                        create_by: Set(Some(operator_owned.clone())),
                                        create_time: Set(Some(now)),
                                        update_by: Set(Some(operator_owned.clone())),
                                        update_time: Set(Some(now)),
                                        remark: Set(row.remark),
                                        del_flag: Set(Some("0".to_string())),
                                        ..Default::default()
                                    };
                                    let model =
                                        match dict_data_repo.base().insert_conn(txn, am).await {
                                            Ok(m) => m,
                                            Err(e)
                                                if crate::common::db_error::is_unique_violation(
                                                    &e,
                                                ) =>
                                            {
                                                return Err(ServiceError::bad_request(
                                                    &crate::tr!("error.dict.data_exists"),
                                                ));
                                            }
                                            Err(e) => return Err(e.into()),
                                        };
                                    crate::service::sys_audit_change_service::audit_insert(
                                        txn,
                                        "sys_dict_data",
                                        &model.dict_code.to_string(),
                                        &model,
                                        Some(operator_user_id),
                                        Some(operator_owned.as_str()),
                                    )
                                    .await?;
                                    success += 1;
                                }
                                DictDataImportPlan::Update(row, existing) => {
                                    let before_snapshot =
                                        crate::common::audit_snapshot::snapshot_or_null(
                                            existing.as_ref(),
                                            "import_dict_data",
                                        );
                                    let snapshot_update_time = existing.update_time;
                                    let dict_code = existing.dict_code;
                                    let am = SysDictDataActiveModel {
                                        dict_sort: Set(Some(row.dict_sort)),
                                        dict_label: Set(Some(row.dict_label)),
                                        dict_label_en: Set(row.dict_label_en),
                                        css_class: Set(row.css_class),
                                        list_class: Set(row.list_class),
                                        is_default: Set(Some(row.is_default)),
                                        status: Set(Some(row.status)),
                                        update_by: Set(Some(operator_owned.clone())),
                                        update_time: Set(Some(now)),
                                        remark: Set(row.remark),
                                        ..Default::default()
                                    };
                                    let time_filter = match snapshot_update_time {
                                        Some(t) => DictDataColumn::UpdateTime.eq(t),
                                        None => DictDataColumn::UpdateTime.is_null(),
                                    };
                                    let changed = match SysDictDataEntity::update_many()
                                        .set(am)
                                        .filter(DictDataColumn::DictCode.eq(dict_code))
                                        .filter(time_filter)
                                        .filter(crate::common::alive::del_flag_alive_condition(
                                            DictDataColumn::DelFlag,
                                        ))
                                        .exec(txn)
                                        .await
                                    {
                                        Ok(c) => c,
                                        Err(e)
                                            if crate::common::db_error::is_unique_violation(&e) =>
                                        {
                                            return Err(ServiceError::bad_request(&crate::tr!(
                                                "error.dict.data_exists"
                                            )));
                                        }
                                        Err(e) => return Err(e.into()),
                                    };
                                    if changed.rows_affected != 1 {
                                        return Err(ServiceError::bad_request(&crate::tr!(
                                            "error.dict.data_conflict"
                                        )));
                                    }
                                    let saved = dict_data_repo
                                        .find_active_by_id_conn(txn, dict_code)
                                        .await?
                                        .ok_or_else(|| {
                                            ServiceError::not_found(&crate::tr!(
                                                "error.dict.data_not_found"
                                            ))
                                        })?;
                                    crate::service::sys_audit_change_service::audit_update(
                                        txn,
                                        "sys_dict_data",
                                        &saved.dict_code.to_string(),
                                        &before_snapshot,
                                        &saved,
                                        Some(operator_user_id),
                                        Some(operator_owned.as_str()),
                                    )
                                    .await?;
                                    success += 1;
                                }
                            }
                        }
                        Ok(success)
                    })
                })
                .await
                .map_err(|e| match e {
                    sea_orm::TransactionError::Transaction(se) => se,
                    sea_orm::TransactionError::Connection(db_err) => {
                        tracing::error!("字典数据导入事务连接错误: {}", db_err);
                        ServiceError::internal(&crate::tr!("error.common.tx_failed"))
                            .with_source(db_err)
                    }
                })?
        };

        if !affected_types.is_empty() {
            self.invalidate_caches(operator_tid, &affected_types).await;
        }
        error_list.sort_by_key(|e| e.row_num);
        Ok(ImportResultVo {
            success,
            error_list,
        })
    }
}

#[derive(Debug, Clone)]
enum DictTypeImportPlan {
    Insert(DictTypeImportRow),
    Update(DictTypeImportRow, Box<SysDictTypeModel>),
}

#[derive(Debug, Clone)]
enum DictDataImportPlan {
    Insert(DictDataImportRow),
    Update(DictDataImportRow, Box<SysDictDataModel>),
}

#[derive(Debug, Clone)]
struct DictTypeImportRow {
    row_num: u32,
    dict_name: String,
    dict_type: String,
    status: String,
    remark: Option<String>,
}

#[derive(Debug, Clone)]
struct DictDataImportRow {
    row_num: u32,
    dict_type: String,
    dict_label: String,
    dict_label_en: Option<String>,
    dict_value: String,
    dict_sort: i32,
    status: String,
    is_default: String,
    css_class: Option<String>,
    list_class: Option<String>,
    remark: Option<String>,
}

fn dict_type_import_col(header: &str) -> Option<&'static str> {
    match header {
        "字典名称" | "名称" => Some("dict_name"),
        "字典类型" | "类型" | "类型编码" => Some("dict_type"),
        "状态" => Some("status"),
        "备注" => Some("remark"),
        _ => match header.to_ascii_lowercase().as_str() {
            "dict name" | "dict_name" | "dictname" | "name" => Some("dict_name"),
            "dict type" | "dict_type" | "dicttype" | "type" => Some("dict_type"),
            "status" => Some("status"),
            "remark" | "remarks" | "note" => Some("remark"),
            _ => None,
        },
    }
}

fn dict_data_import_col(header: &str) -> Option<&'static str> {
    match header {
        "字典类型" | "类型" | "类型编码" => Some("dict_type"),
        "字典标签" | "标签" => Some("dict_label"),
        "英文标签" | "英文名称" => Some("dict_label_en"),
        "字典键值" | "键值" | "值" => Some("dict_value"),
        "显示顺序" | "排序" | "排序号" => Some("dict_sort"),
        "状态" => Some("status"),
        "是否默认" | "默认" => Some("is_default"),
        "样式类" | "CSS类" => Some("css_class"),
        "列表类" | "列表样式类" => Some("list_class"),
        "备注" => Some("remark"),
        _ => match header.to_ascii_lowercase().as_str() {
            "dict type" | "dict_type" | "dicttype" | "type" => Some("dict_type"),
            "dict label" | "dict_label" | "dictlabel" | "label" => Some("dict_label"),
            "label en" | "label (en)" | "dict label en" | "dict_label_en" | "en label" => {
                Some("dict_label_en")
            }
            "dict value" | "dict_value" | "dictvalue" | "value" => Some("dict_value"),
            "sort" | "dict sort" | "dict_sort" | "dictsort" | "order" => Some("dict_sort"),
            "status" => Some("status"),
            "default" | "is default" | "is_default" | "isdefault" => Some("is_default"),
            "css class" | "css_class" | "cssclass" => Some("css_class"),
            "list class" | "list_class" | "listclass" => Some("list_class"),
            "remark" | "remarks" | "note" => Some("remark"),
            _ => None,
        },
    }
}

/// 字典类型导入模板（双语表头 + 示例行）。
pub fn build_dict_type_import_template(
    locale_zh: bool,
) -> Result<Vec<u8>, crate::common::AppError> {
    use crate::common::excel::{ImportColumn, build_import_template_bytes};
    let columns = [
        ImportColumn {
            header: ("字典名称", "Dict Name"),
            sample: if locale_zh {
                "用户性别"
            } else {
                "User Gender"
            },
            width: 20.0,
        },
        ImportColumn {
            header: ("字典类型", "Dict Type"),
            sample: "user_gender",
            width: 24.0,
        },
        ImportColumn {
            header: ("状态", "Status"),
            sample: if locale_zh { "正常" } else { "Enabled" },
            width: 10.0,
        },
        ImportColumn {
            header: ("备注", "Remark"),
            sample: if locale_zh {
                "示例字典"
            } else {
                "Sample dictionary"
            },
            width: 28.0,
        },
    ];
    build_import_template_bytes(
        &crate::tr!("excel.sheet.dict_type_import"),
        &columns,
        locale_zh,
    )
}

/// 字典数据导入模板（双语表头 + 示例行）。
pub fn build_dict_data_import_template(
    locale_zh: bool,
) -> Result<Vec<u8>, crate::common::AppError> {
    use crate::common::excel::{ImportColumn, build_import_template_bytes};
    let columns = [
        ImportColumn {
            header: ("字典类型", "Dict Type"),
            sample: "user_gender",
            width: 22.0,
        },
        ImportColumn {
            header: ("字典标签", "Dict Label"),
            sample: if locale_zh { "男" } else { "Male" },
            width: 18.0,
        },
        ImportColumn {
            header: ("英文标签", "Label (EN)"),
            sample: "Male",
            width: 18.0,
        },
        ImportColumn {
            header: ("字典键值", "Dict Value"),
            sample: "0",
            width: 14.0,
        },
        ImportColumn {
            header: ("显示顺序", "Sort"),
            sample: "1",
            width: 10.0,
        },
        ImportColumn {
            header: ("状态", "Status"),
            sample: if locale_zh { "正常" } else { "Enabled" },
            width: 10.0,
        },
        ImportColumn {
            header: ("是否默认", "Default"),
            sample: "N",
            width: 10.0,
        },
        ImportColumn {
            header: ("样式类", "CSS Class"),
            sample: "",
            width: 14.0,
        },
        ImportColumn {
            header: ("列表类", "List Class"),
            sample: "default",
            width: 14.0,
        },
        ImportColumn {
            header: ("备注", "Remark"),
            sample: "",
            width: 24.0,
        },
    ];
    build_import_template_bytes(
        &crate::tr!("excel.sheet.dict_data_import"),
        &columns,
        locale_zh,
    )
}

fn is_blank_import_row(row: &[String]) -> bool {
    row.iter()
        .all(|c| crate::utils::text_norm::trim_identity(c).is_empty())
}

fn parse_and_validate_dict_type_import_rows(
    raw_rows: &[Vec<String>],
) -> Result<(Vec<DictTypeImportRow>, Vec<ImportErrorItem>), String> {
    let idx = ip::resolve_headers(
        raw_rows,
        dict_type_import_col,
        &[
            ("dict_name", "字典名称", "Dict Name"),
            ("dict_type", "字典类型", "Dict Type"),
        ],
    )?;
    let mut valid = Vec::new();
    let mut errors = Vec::new();
    for (i, row) in raw_rows.iter().enumerate().skip(1) {
        if is_blank_import_row(row) {
            continue;
        }
        let row_num = (i + 1) as u32;
        match validate_dict_type_import_row(row_num, row, &idx) {
            Ok(r) => valid.push(r),
            Err(e) => errors.push(ImportErrorItem { row_num, error: e }),
        }
    }
    Ok((valid, errors))
}

fn validate_dict_type_import_row(
    row_num: u32,
    row: &[String],
    idx: &HashMap<&'static str, usize>,
) -> Result<DictTypeImportRow, String> {
    let dict_name = ip::required_text(
        ip::cell(row, idx.get("dict_name").copied()),
        "字典名称",
        "Dict Name",
    )?;
    ip::ensure_max_chars(&dict_name, 100, "字典名称", "Dict Name")?;
    let dict_type = ip::required_text(
        ip::cell(row, idx.get("dict_type").copied()),
        "字典类型",
        "Dict Type",
    )?;
    ip::ensure_max_chars(&dict_type, 100, "字典类型", "Dict Type")?;
    let status = ip::parse_status(ip::cell(row, idx.get("status").copied()), "状态", "Status")?;
    let remark = ip::optional_text(ip::cell(row, idx.get("remark").copied()));
    if let Some(remark) = remark.as_deref() {
        ip::ensure_max_chars(remark, 500, "备注", "Remark")?;
    }
    Ok(DictTypeImportRow {
        row_num,
        dict_name,
        dict_type,
        status,
        remark,
    })
}

fn dedupe_dict_type_rows(
    rows: Vec<DictTypeImportRow>,
    errors: &mut Vec<ImportErrorItem>,
) -> Vec<DictTypeImportRow> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for row in rows {
        if !seen.insert(row.dict_type.clone()) {
            errors.push(ImportErrorItem {
                row_num: row.row_num,
                error: crate::tr!(
                    "error.task.import_duplicate_in_file",
                    field = ip::field_label("字典类型", "Dict Type"),
                    value = row.dict_type
                )
                .to_string(),
            });
        } else {
            out.push(row);
        }
    }
    out
}

fn parse_and_validate_dict_data_import_rows(
    raw_rows: &[Vec<String>],
) -> Result<(Vec<DictDataImportRow>, Vec<ImportErrorItem>), String> {
    let idx = ip::resolve_headers(
        raw_rows,
        dict_data_import_col,
        &[
            ("dict_type", "字典类型", "Dict Type"),
            ("dict_label", "字典标签", "Dict Label"),
            ("dict_value", "字典键值", "Dict Value"),
        ],
    )?;
    let mut valid = Vec::new();
    let mut errors = Vec::new();
    for (i, row) in raw_rows.iter().enumerate().skip(1) {
        if is_blank_import_row(row) {
            continue;
        }
        let row_num = (i + 1) as u32;
        match validate_dict_data_import_row(row_num, row, &idx) {
            Ok(r) => valid.push(r),
            Err(e) => errors.push(ImportErrorItem { row_num, error: e }),
        }
    }
    Ok((valid, errors))
}

fn validate_dict_data_import_row(
    row_num: u32,
    row: &[String],
    idx: &HashMap<&'static str, usize>,
) -> Result<DictDataImportRow, String> {
    let dict_type = ip::required_text(
        ip::cell(row, idx.get("dict_type").copied()),
        "字典类型",
        "Dict Type",
    )?;
    ip::ensure_max_chars(&dict_type, 100, "字典类型", "Dict Type")?;
    let dict_label = ip::required_text(
        ip::cell(row, idx.get("dict_label").copied()),
        "字典标签",
        "Dict Label",
    )?;
    ip::ensure_max_chars(&dict_label, 100, "字典标签", "Dict Label")?;
    let dict_label_en = ip::optional_text(ip::cell(row, idx.get("dict_label_en").copied()));
    if let Some(v) = dict_label_en.as_deref() {
        ip::ensure_max_chars(v, 100, "英文标签", "Label (EN)")?;
    }
    let dict_value = ip::required_text(
        ip::cell(row, idx.get("dict_value").copied()),
        "字典键值",
        "Dict Value",
    )?;
    ip::ensure_max_chars(&dict_value, 100, "字典键值", "Dict Value")?;
    let dict_sort = ip::parse_sort(
        ip::cell(row, idx.get("dict_sort").copied()),
        "显示顺序",
        "Sort",
    )?;
    let status = ip::parse_status(ip::cell(row, idx.get("status").copied()), "状态", "Status")?;
    let is_default = ip::parse_yes_no(
        ip::cell(row, idx.get("is_default").copied()),
        "是否默认",
        "Default",
    )?;
    let css_class = ip::optional_text(ip::cell(row, idx.get("css_class").copied()));
    if let Some(v) = css_class.as_deref() {
        ip::ensure_max_chars(v, 100, "样式类", "CSS Class")?;
    }
    let list_class = ip::optional_text(ip::cell(row, idx.get("list_class").copied()));
    if let Some(v) = list_class.as_deref() {
        ip::ensure_max_chars(v, 100, "列表类", "List Class")?;
    }
    let remark = ip::optional_text(ip::cell(row, idx.get("remark").copied()));
    if let Some(v) = remark.as_deref() {
        ip::ensure_max_chars(v, 500, "备注", "Remark")?;
    }
    Ok(DictDataImportRow {
        row_num,
        dict_type,
        dict_label,
        dict_label_en,
        dict_value,
        dict_sort,
        status,
        is_default,
        css_class,
        list_class,
        remark,
    })
}

fn dedupe_dict_data_rows(
    rows: Vec<DictDataImportRow>,
    errors: &mut Vec<ImportErrorItem>,
) -> Vec<DictDataImportRow> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for row in rows {
        let key = (row.dict_type.clone(), row.dict_value.clone());
        if !seen.insert(key) {
            errors.push(ImportErrorItem {
                row_num: row.row_num,
                error: crate::tr!(
                    "error.task.import_duplicate_in_file",
                    field = ip::field_label("字典键值", "Dict Value"),
                    value = format!("{} / {}", row.dict_type, row.dict_value)
                )
                .to_string(),
            });
        } else {
            out.push(row);
        }
    }
    out
}

/// 字典类型导入结构预检：解析 + 行级校验 + 批内类型重复检查（不触库）。
pub fn precheck_dict_type_import_xlsx(xlsx_bytes: &[u8]) -> Result<ImportPrecheckVo, ServiceError> {
    let raw_rows = crate::common::excel::read_xlsx_rows_limited(
        xlsx_bytes,
        crate::common::excel::MAX_IMPORT_ROWS,
    )
    .map_err(|e| ServiceError::bad_request(&e.message))?;
    let (rows, mut error_list) = parse_and_validate_dict_type_import_rows(&raw_rows)
        .map_err(|msg| ServiceError::bad_request(&msg))?;
    let total_rows = (rows.len() + error_list.len()) as u32;
    let valid_rows = dedupe_dict_type_rows(rows, &mut error_list);
    error_list.sort_by_key(|e| e.row_num);
    Ok(ImportPrecheckVo {
        total_rows,
        valid_rows: valid_rows.len() as u32,
        invalid_rows: error_list.len() as u32,
        error_list,
    })
}

/// 字典数据导入结构预检：解析 + 行级校验 + 批内 (类型, 键值) 重复检查（不触库）。
pub fn precheck_dict_data_import_xlsx(xlsx_bytes: &[u8]) -> Result<ImportPrecheckVo, ServiceError> {
    let raw_rows = crate::common::excel::read_xlsx_rows_limited(
        xlsx_bytes,
        crate::common::excel::MAX_IMPORT_ROWS,
    )
    .map_err(|e| ServiceError::bad_request(&e.message))?;
    let (rows, mut error_list) = parse_and_validate_dict_data_import_rows(&raw_rows)
        .map_err(|msg| ServiceError::bad_request(&msg))?;
    let total_rows = (rows.len() + error_list.len()) as u32;
    let valid_rows = dedupe_dict_data_rows(rows, &mut error_list);
    error_list.sort_by_key(|e| e.row_num);
    Ok(ImportPrecheckVo {
        total_rows,
        valid_rows: valid_rows.len() as u32,
        invalid_rows: error_list.len() as u32,
        error_list,
    })
}

#[cfg(test)]
mod b339_tests {
    use super::*;
    use crate::repository::test_support::migrated_db;
    use crate::shared_store::{LocalStore, SharedStore};

    /// b339：字典缓存刷新必须按租户命名空间收敛。
    ///
    /// 键空间是 `dict:{tid}:{type}`；旧实现无条件 `dict:*` ⇒ 任一持
    /// `system:dict:remove` 的租户管理员点一次「刷新缓存」就会清掉**所有租户**的
    /// 字典缓存（全站回源）。本用例同时钉住三档：本租户被删、平台层保留、
    /// 其它租户保留；平台全量刷新仍删全部。
    #[tokio::test]
    async fn dict_cache_refresh_is_tenant_scoped() {
        let db = migrated_db().await.expect("迁移后的临时库");
        let store: Arc<dyn SharedStore> = Arc::new(LocalStore::new(db.clone()));
        let svc = SysDictService::new(db.clone(), store.clone());

        for (k, v) in [
            ("dict:0:sys_normal_disable", "platform"),
            ("dict:7:sys_normal_disable", "tenant-7"),
            ("dict:8:sys_normal_disable", "tenant-8"),
            ("perm:user:1", "keep"),
        ] {
            store.set_ex(k, v, 300).await.expect("预置缓存键");
        }

        svc.refresh_all_dict_cache(Some(7))
            .await
            .expect("租户作用域刷新必须成功");
        assert_eq!(
            store.get("dict:7:sys_normal_disable").await.expect("读取"),
            None,
            "本租户键必须被删"
        );
        for (k, want) in [
            ("dict:0:sys_normal_disable", "platform"),
            ("dict:8:sys_normal_disable", "tenant-8"),
            ("perm:user:1", "keep"),
        ] {
            assert_eq!(
                store.get(k).await.expect("读取").as_deref(),
                Some(want),
                "{k} 不属于本租户字典命名空间，不得被波及"
            );
        }

        // 平台（None）保留全量语义
        svc.refresh_all_dict_cache(None)
            .await
            .expect("平台全量刷新必须成功");
        for k in ["dict:0:sys_normal_disable", "dict:8:sys_normal_disable"] {
            assert_eq!(store.get(k).await.expect("读取"), None, "{k} 必须被清");
        }
        assert_eq!(
            store.get("perm:user:1").await.expect("读取").as_deref(),
            Some("keep"),
            "非 dict 前缀不得被波及"
        );
    }
}

#[cfg(test)]
mod b439_dto_length_tests {
    //! 英文字段的列宽校验（b439）。
    //!
    //! 缺陷本体：`dict_label_en` 与 `dict_label` 是同一个 `varchar(100)` 列族，
    //! 但前者是 `#[garde(skip)]`、后者有 `length(chars, max = 100)`。结果是
    //! 超长英文在 SQLite 上照存、在 MySQL/PG 上变 500，而**中文那一侧拦得住**——
    //! 同一个字段的两种语言有不同契约（b368/b429 反复出现的形态）。
    //!
    //! 判据取"同一份 DTO 内两个语言列必须同尺"，而不是单独断言英文有 100 上限：
    //! 后者只能证明"现在写了个数"，前者能证明"两侧不会再次分叉"。

    use super::*;
    use garde::Validate;

    fn add_dto(label_en: Option<String>) -> DictDataAddDto {
        DictDataAddDto {
            dict_sort: Some(1),
            dict_label: "正常".to_string(),
            dict_label_en: label_en,
            dict_value: "0".to_string(),
            dict_type: "sys_normal_disable".to_string(),
            css_class: None,
            list_class: None,
            is_default: None,
            status: None,
            remark: None,
        }
    }

    fn edit_dto(label_en: Option<String>) -> DictDataEditDto {
        DictDataEditDto {
            dict_code: 1,
            dict_sort: Some(1),
            dict_label: "正常".to_string(),
            dict_label_en: label_en,
            dict_value: "0".to_string(),
            dict_type: "sys_normal_disable".to_string(),
            css_class: None,
            list_class: None,
            is_default: None,
            status: None,
            remark: None,
        }
    }

    #[test]
    fn english_label_is_rejected_beyond_column_width() {
        // 100 字（= 列宽）必须通过；101 字必须拒收。
        let ok = "E".repeat(100);
        let too_long = "E".repeat(101);

        assert!(
            add_dto(Some(ok.clone())).validate().is_ok(),
            "恰好等于列宽（100）必须通过 —— 边界不能提前一格拒收"
        );
        assert!(
            add_dto(Some(too_long.clone())).validate().is_err(),
            "新增：101 字英文未被拒收 ⇒ 严格方言上会变成 500"
        );
        assert!(
            edit_dto(Some(ok)).validate().is_ok(),
            "编辑：恰好等于列宽必须通过"
        );
        assert!(
            edit_dto(Some(too_long)).validate().is_err(),
            "编辑：101 字英文未被拒收 ⇒ 与新增侧不同契约"
        );
    }

    /// 反向控制组：`None` 必须仍然合法（英文是可选列）。
    ///
    /// 少了这条，把校验写成 `required` 也会让上面的断言通过，而那样会把
    /// "暂不填英文"变成硬性失败——与"英文缺失回退中文"的设计相反。
    #[test]
    fn english_label_stays_optional() {
        assert!(add_dto(None).validate().is_ok(), "新增：英文必须可选");
        assert!(edit_dto(None).validate().is_ok(), "编辑：英文必须可选");
    }

    /// 同尺：两个语言列的约束必须一致（上限值相同）。
    ///
    /// 用"中文超长也拒收"做对照——若将来有人把中文的上限改大而忘了英文，
    /// 本判据不会发现（它只比"都能拒 101"）；真正钉住"同尺"的是下面这条
    /// 源码判据，故两条并存。
    ///
    /// 实现要点：取**紧邻该字段**的属性块（上一个 `pub ` 之后到本字段之间），
    /// 不能"往回找最近一条 `#[garde(`"——那会跨过中间字段拿到别人的约束
    /// （b439 实测：第二个匹配点抓到的是 `remark` 的 `max = 500`，判据当场误报）。
    #[test]
    fn both_language_columns_share_the_same_limit() {
        // 必须读**生产码视图**：本测试自身就在同一文件里，`include_str!` 整文件会把
        // 下面这段判据代码里的字面量也当命中（观测对象包含自己 ⇒ 判据自吞，
        // b439 实测过一次：失败信息把整个 DTO 和测试代码一起打印出来）。
        // `squeezed_prod_view` 已折叠空白且剔除注释，故锚点写折叠后的形态。
        let view = crate::common::prod_scan::squeezed_prod_view("src/service/sys_dict_service.rs");
        let mut hits = 0;
        for (idx, _) in view.match_indices("pub dict_label_en: Option<String>") {
            hits += 1;
            // 字段块起点：本字段之前、最近的另一个字段声明
            let head = &view[..idx];
            let block_start = head.rfind(" pub ").map(|p| p + 1).unwrap_or(0);
            let block = &view[block_start..idx];
            assert!(
                block.contains("#[garde("),
                "dict_label_en 的声明块里没有 garde 属性 —— 块内容：{block:?}"
            );
            assert!(
                block.contains("max = 100") || block.contains("max=100"),
                "dict_label_en 的 garde 属性必须对齐列宽 100，实际块：{block:?} \
                 —— garde(skip) 等于把列宽约束交给数据库方言"
            );
            assert!(
                !block.contains("skip"),
                "dict_label_en 不得是 garde(skip)：与 dict_label 同列宽却零校验，\
                 严格方言上超长值是 500、宽松方言上照存"
            );
        }
        assert_eq!(
            hits, 2,
            "应恰好有 2 处 dict_label_en 声明（新增/编辑 DTO）；数量变了要同步本判据"
        );
    }
}

#[cfg(test)]
mod b555_tests {
    use super::*;
    use crate::repository::test_support::migrated_db;
    use crate::shared_store::{LocalStore, SharedStore};

    fn make_service(db: &DatabaseConnection) -> SysDictService {
        let store: Arc<dyn SharedStore> = Arc::new(LocalStore::new(db.clone()));
        SysDictService::new(db.clone(), store)
    }

    fn type_add_dto(dict_type: &str, remark: Option<&str>) -> DictTypeAddDto {
        DictTypeAddDto {
            dict_name: "b555 字典类型".to_string(),
            dict_type: dict_type.to_string(),
            status: None,
            remark: remark.map(str::to_string),
        }
    }

    fn data_add_dto(
        dict_type: &str,
        remark: Option<&str>,
        is_default: Option<&str>,
    ) -> DictDataAddDto {
        DictDataAddDto {
            dict_sort: Some(1),
            dict_label: "是".to_string(),
            dict_label_en: Some("Yes".to_string()),
            dict_value: "Y".to_string(),
            dict_type: dict_type.to_string(),
            css_class: None,
            list_class: None,
            is_default: is_default.map(str::to_string),
            status: Some("0".to_string()),
            remark: remark.map(str::to_string),
        }
    }

    /// b555：add_dict_type 未传 status 时必须落列默认语义 "0"，而不是显式 NULL。
    /// 显式 NULL 会绕过 DDL 默认值，导致按 status='0' 过滤时新建类型隐身。
    #[tokio::test]
    async fn add_dict_type_defaults_omitted_status_to_enabled() {
        let db = migrated_db().await.expect("迁移后的临时库");
        let svc = make_service(&db);
        let created = svc
            .add_dict_type(type_add_dto("b555_status_default", None), "admin", 0)
            .await
            .expect("新增字典类型应成功");
        assert_eq!(
            created.status.as_deref(),
            Some("0"),
            "未传 status 必须落默认启用 0，不得为 NULL；实际: {:?}",
            created.status
        );
    }

    /// b555：edit_dict_type 未传 remark 时保持原备注，显式传空串才清空。
    #[tokio::test]
    async fn edit_dict_type_preserves_remark_when_omitted() {
        let db = migrated_db().await.expect("迁移后的临时库");
        let svc = make_service(&db);
        let created = svc
            .add_dict_type(
                type_add_dto("b555_type_remark", Some("keep-type-remark")),
                "admin",
                0,
            )
            .await
            .expect("新增字典类型应成功");

        let edited = svc
            .edit_dict_type(
                DictTypeEditDto {
                    dict_id: created.dict_id,
                    dict_name: "改名后的字典类型".to_string(),
                    dict_type: "b555_type_remark".to_string(),
                    status: None,
                    remark: None,
                },
                "admin",
                0,
            )
            .await
            .expect("编辑字典类型应成功");
        assert_eq!(
            edited.remark.as_deref(),
            Some("keep-type-remark"),
            "部分更新未传 remark 不得把原备注置空"
        );
        assert_eq!(
            edited.status.as_deref(),
            Some("0"),
            "未传 status 应保持现值"
        );

        let cleared = svc
            .edit_dict_type(
                DictTypeEditDto {
                    dict_id: created.dict_id,
                    dict_name: "改名后的字典类型".to_string(),
                    dict_type: "b555_type_remark".to_string(),
                    status: None,
                    remark: Some(String::new()),
                },
                "admin",
                0,
            )
            .await
            .expect("显式空串清空备注应成功");
        assert_eq!(
            cleared.remark.as_deref(),
            Some(""),
            "显式传空串应可清空备注"
        );
    }

    /// b555：edit_dict_data 未传 remark 时保持原备注，其余部分更新字段口径不变。
    #[tokio::test]
    async fn edit_dict_data_preserves_remark_when_omitted() {
        let db = migrated_db().await.expect("迁移后的临时库");
        let svc = make_service(&db);
        let dict_type = "b555_data_remark";
        svc.add_dict_type(type_add_dto(dict_type, None), "admin", 0)
            .await
            .expect("新增字典类型应成功");
        let created = svc
            .add_dict_data(
                data_add_dto(dict_type, Some("keep-data-remark"), Some("Y")),
                "admin",
                0,
            )
            .await
            .expect("新增字典数据应成功");

        let edited = svc
            .edit_dict_data(
                DictDataEditDto {
                    dict_code: created.dict_code,
                    dict_sort: Some(2),
                    dict_label: "是（改）".to_string(),
                    dict_label_en: Some("Yes".to_string()),
                    dict_value: "Y".to_string(),
                    dict_type: dict_type.to_string(),
                    css_class: None,
                    list_class: None,
                    is_default: None,
                    status: None,
                    remark: None,
                },
                "admin",
                0,
            )
            .await
            .expect("编辑字典数据应成功");
        assert_eq!(
            edited.remark.as_deref(),
            Some("keep-data-remark"),
            "部分更新未传 remark 不得把原备注置空"
        );
        assert_eq!(
            edited.is_default.as_deref(),
            Some("Y"),
            "未传 is_default 应保持现值"
        );
        assert_eq!(
            edited.status.as_deref(),
            Some("0"),
            "未传 status 应保持现值"
        );
    }

    /// b555：is_default 是 char(1) 的 Y/N 列，新增/编辑都必须拒绝越界值，
    /// 而不是在 SQLite 照存、严格方言上 500。
    #[tokio::test]
    async fn dict_data_rejects_invalid_is_default_on_add_and_edit() {
        let db = migrated_db().await.expect("迁移后的临时库");
        let svc = make_service(&db);
        let dict_type = "b555_data_flag";
        svc.add_dict_type(type_add_dto(dict_type, None), "admin", 0)
            .await
            .expect("新增字典类型应成功");

        let err = svc
            .add_dict_data(data_add_dto(dict_type, None, Some("YES")), "admin", 0)
            .await
            .expect_err("is_default=YES 必须拒绝");
        assert_eq!(err.code, 400, "越界 is_default 应为 400: {err}");
        assert!(err.message.contains("is_default"), "错误应点名字段: {err}");

        let created = svc
            .add_dict_data(data_add_dto(dict_type, None, Some("Y")), "admin", 0)
            .await
            .expect("合法 is_default=Y 应成功");
        let err = svc
            .edit_dict_data(
                DictDataEditDto {
                    dict_code: created.dict_code,
                    dict_sort: Some(1),
                    dict_label: "是".to_string(),
                    dict_label_en: Some("Yes".to_string()),
                    dict_value: "Y".to_string(),
                    dict_type: dict_type.to_string(),
                    css_class: None,
                    list_class: None,
                    is_default: Some("true".to_string()),
                    status: None,
                    remark: None,
                },
                "admin",
                0,
            )
            .await
            .expect_err("is_default=true 必须拒绝");
        assert_eq!(err.code, 400, "越界 is_default 应为 400: {err}");
        assert!(err.message.contains("is_default"), "错误应点名字段: {err}");
    }
}

#[cfg(test)]
mod b572_tests {
    use super::*;
    use crate::entity::sys_audit_change::{Column as AuditCol, Entity as AuditEntity};
    use crate::entity::sys_dict_data::{Column as DictDataCol, Entity as DictDataEntity};
    use crate::entity::sys_dict_type::{Column as DictTypeCol, Entity as DictTypeEntity};
    use crate::repository::sys_dict_data::SysDictDataRepository;
    use crate::repository::sys_dict_type::SysDictTypeRepository;
    use crate::repository::test_support::migrated_db;
    use crate::shared_store::{LocalStore, SharedStore};
    use sea_orm::{ColumnTrait, EntityTrait, PaginatorTrait, QueryFilter, sea_query::Expr};
    use std::sync::Arc;

    fn type_add_dto(dict_type: &str, remark: Option<&str>) -> DictTypeAddDto {
        DictTypeAddDto {
            dict_name: format!("{dict_type} name"),
            dict_type: dict_type.to_string(),
            status: None,
            remark: remark.map(str::to_string),
        }
    }

    fn data_add_dto(dict_type: &str, remark: Option<&str>) -> DictDataAddDto {
        DictDataAddDto {
            dict_sort: Some(1),
            dict_label: "是".to_string(),
            dict_label_en: Some("Yes".to_string()),
            dict_value: "Y".to_string(),
            dict_type: dict_type.to_string(),
            css_class: None,
            list_class: None,
            is_default: Some("Y".to_string()),
            status: Some("0".to_string()),
            remark: remark.map(str::to_string),
        }
    }

    /// b572 形状锁：字典类型/数据六个写入口共用字典写闸；两类编辑走 update_time
    /// 快照 CAS + 行数校验；删除事务内读取并校验影响行数；冲突文案中英文齐备。
    #[test]
    fn dict_writes_share_guard_cas_and_delete_row_count_contract() {
        let raw = include_str!("sys_dict_service.rs");
        let prod = &raw[..raw.find("\n#[cfg(test)]").unwrap()];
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
        let guard = "write_guard::acquire_dict_refs(&self.store)";
        for name in [
            "add_dict_type",
            "edit_dict_type",
            "delete_dict_types",
            "add_dict_data",
            "edit_dict_data",
            "delete_dict_data",
        ] {
            assert!(
                body(name).contains(guard),
                "{name} 必须抢字典写闸，防类型改码/删除与数据写交错"
            );
        }

        let add_type = body("add_dict_type");
        let g = add_type.find(guard).expect("add_dict_type 必须抢字典写闸");
        let check = add_type
            .find(".find_platform_by_dict_type(")
            .expect("add_dict_type 需有唯一性预检锚点");
        assert!(g < check, "add_dict_type 抢闸必须早于唯一性预检");
        assert!(
            add_type.contains("is_unique_violation") && add_type.contains("error.dict.type_exists"),
            "add_dict_type 唯一索引冲突必须映射具体 400 文案"
        );

        let edit_type = body("edit_dict_type");
        let g = edit_type
            .find(guard)
            .expect("edit_dict_type 必须抢字典写闸");
        let read = edit_type
            .find(".get_dict_type_by_id(")
            .expect("edit_dict_type 需有读取锚点");
        assert!(g < read, "edit_dict_type 抢闸必须早于读库");
        for needle in [
            "snapshot_update_time",
            "SysDictTypeEntity::update_many()",
            "DictTypeColumn::UpdateTime.eq(t)",
            "DictTypeColumn::UpdateTime.is_null()",
            "changed.rows_affected != 1",
            "error.dict.type_conflict",
            "is_unique_violation",
            "error.dict.type_exists",
            "update_dict_type_conn",
        ] {
            assert!(
                edit_type.contains(needle),
                "edit_dict_type 缺少 CAS/级联/冲突锚点: {needle}"
            );
        }
        assert!(
            !edit_type.contains("base().update_conn(txn"),
            "edit_dict_type 不得回退为无条件 update_conn"
        );

        let del_types = body("delete_dict_types");
        assert!(
            del_types.contains(".find_active_by_ids_conn(")
                && del_types.contains("soft_delete_with_rename_conn")
                && del_types.contains("deleted.rows_affected != 1")
                && del_types.contains("soft_delete_by_dict_type_conn")
                && del_types.contains("error.dict.type_not_found"),
            "delete_dict_types 必须在事务内读取、校验软删行数并级联清理数据"
        );

        let edit_data = body("edit_dict_data");
        let g = edit_data
            .find(guard)
            .expect("edit_dict_data 必须抢字典写闸");
        let read = edit_data
            .find(".get_dict_data_by_id(")
            .expect("edit_dict_data 需有读取锚点");
        assert!(g < read, "edit_dict_data 抢闸必须早于读库");
        for needle in [
            "snapshot_update_time",
            "SysDictDataEntity::update_many()",
            "DictDataColumn::UpdateTime.eq(t)",
            "DictDataColumn::UpdateTime.is_null()",
            "changed.rows_affected != 1",
            "error.dict.data_conflict",
            "error.dict.data_not_found",
        ] {
            assert!(
                edit_data.contains(needle),
                "edit_dict_data 缺少 CAS/冲突锚点: {needle}"
            );
        }
        assert!(
            !edit_data.contains("base().update_conn(txn"),
            "edit_dict_data 不得回退为无条件 update_conn"
        );

        let del_data = body("delete_dict_data");
        assert!(
            del_data.contains(".find_active_by_ids_conn(")
                && del_data.contains("soft_delete_many_conn")
                && del_data.contains("deleted.rows_affected != expected")
                && del_data.contains("error.dict.data_not_found")
                && del_data.contains("audit_delete"),
            "delete_dict_data 必须在事务内读取、校验删除行数并写审计"
        );

        let wg = include_str!("../common/write_guard.rs");
        assert!(wg.contains("pub fn dict_refs_key() -> String"));
        assert!(wg.contains("pub async fn acquire_dict_refs("));
        assert!(wg.contains("dict:refs"), "字典写闸键必须可读");
        let zh = include_str!("../../locales/zh-CN.yml");
        let en = include_str!("../../locales/en-US.yml");
        assert!(
            zh.contains("type_conflict: 字典类型已被其他操作修改或删除")
                && zh.contains("data_conflict: 字典数据已被其他操作修改或删除")
                && en.contains("The dict type was modified or deleted by another operation")
                && en.contains("The dict data was modified or deleted by another operation"),
            "中英文类型/数据冲突文案必须存在"
        );
    }

    /// b572 真迁移库回归：重复类型 400；改名撞码 400 且原行不变；改码级联数据并失效
    /// 新旧缓存；数据编辑 CAS 保留缺省字段；类型删除级联软删、审计一条、重复删 404
    /// 且软删 SQL 命中 0 行；数据批量删除去重、审计幂等、重复删 404 且不留孤儿。
    #[tokio::test]
    async fn dict_admin_cas_unique_delete_cascade_and_cache_invalidation_work_on_migrated_db() {
        let db = migrated_db().await.expect("迁移后的临时库");
        let store: Arc<dyn SharedStore> = Arc::new(LocalStore::new(db.clone()));
        let svc = SysDictService::new(db.clone(), store.clone());
        let old = chrono::NaiveDateTime::parse_from_str("2020-01-01 00:00:00", "%Y-%m-%d %H:%M:%S")
            .expect("构造旧时间");

        // 1) 新增类型：缺省 status 落 "0"；重复类型映射具体 400。
        let type_a = svc
            .add_dict_type(
                type_add_dto("b572_type_a", Some("keep-type")),
                "b572_tester",
                0,
            )
            .await
            .expect("新增字典类型 A");
        assert_eq!(type_a.status.as_deref(), Some("0"));
        let dup = svc
            .add_dict_type(type_add_dto("b572_type_a", None), "b572_tester", 0)
            .await
            .expect_err("重复字典类型必须 400");
        assert_eq!(dup.code, 400);
        assert_eq!(dup.message, crate::tr!("error.dict.type_exists"));
        let type_b = svc
            .add_dict_type(type_add_dto("b572_type_b", None), "b572_tester", 0)
            .await
            .expect("新增字典类型 B");

        // 2) 新增数据：写前预置旧缓存，提交后必须失效。
        let cache_a = "dict:0:b572_type_a";
        let cache_renamed = "dict:0:b572_type_renamed";
        let cache_b = "dict:0:b572_type_b";
        store
            .set_ex(cache_a, "stale-add", 300)
            .await
            .expect("预置缓存");
        let data_a = svc
            .add_dict_data(
                data_add_dto("b572_type_a", Some("keep-data")),
                "b572_tester",
                0,
            )
            .await
            .expect("新增字典数据");
        assert!(
            store.get(cache_a).await.expect("读缓存").is_none(),
            "新增数据后必须失效对应类型缓存"
        );

        // 3) 改名撞已有类型：400 且原行 dict_type/update_time 不变。
        let type_a_before = DictTypeEntity::find_by_id(type_a.dict_id)
            .one(&db)
            .await
            .expect("回查类型 A")
            .expect("类型 A 存在");
        let collide = svc
            .edit_dict_type(
                DictTypeEditDto {
                    dict_id: type_a.dict_id,
                    dict_name: "collide".into(),
                    dict_type: "b572_type_b".into(),
                    status: None,
                    remark: None,
                },
                "b572_tester",
                0,
            )
            .await
            .expect_err("改名撞已有字典类型必须 400");
        assert_eq!(collide.code, 400);
        assert_eq!(collide.message, crate::tr!("error.dict.type_exists"));
        let type_a_after = DictTypeEntity::find_by_id(type_a.dict_id)
            .one(&db)
            .await
            .expect("回查类型 A")
            .expect("类型 A 存在");
        assert_eq!(type_a_after.dict_type.as_deref(), Some("b572_type_a"));
        assert_eq!(
            type_a_after.update_time, type_a_before.update_time,
            "失败改名不得刷新 update_time"
        );

        // 4) 改码：拨旧 update_time 走 CAS；保留缺省 status/remark；级联更新数据
        //    dict_type；新旧缓存均失效；恰好写一条 UPDATE 审计。
        DictTypeEntity::update_many()
            .col_expr(DictTypeCol::UpdateTime, Expr::value(Some(old)))
            .filter(DictTypeCol::DictId.eq(type_a.dict_id))
            .exec(&db)
            .await
            .expect("拨旧类型 update_time");
        store
            .set_ex(cache_a, "stale-old", 300)
            .await
            .expect("预置旧缓存");
        store
            .set_ex(cache_renamed, "stale-new", 300)
            .await
            .expect("预置新缓存");
        let renamed = svc
            .edit_dict_type(
                DictTypeEditDto {
                    dict_id: type_a.dict_id,
                    dict_name: "renamed".into(),
                    dict_type: "b572_type_renamed".into(),
                    status: None,
                    remark: None,
                },
                "b572_tester",
                0,
            )
            .await
            .expect("改码字典类型应成功");
        assert_eq!(renamed.dict_type.as_deref(), Some("b572_type_renamed"));
        assert_eq!(renamed.status.as_deref(), Some("0"));
        assert_eq!(renamed.remark.as_deref(), Some("keep-type"));
        assert!(
            renamed.update_time.map(|t| t > old).unwrap_or(false),
            "改码成功后 update_time 必须推进"
        );
        for key in [cache_a, cache_renamed] {
            assert!(
                store.get(key).await.expect("读缓存").is_none(),
                "改码后旧类型与新类型缓存都必须失效: {key}"
            );
        }
        let data_a_after_rename = DictDataEntity::find_by_id(data_a.dict_code)
            .one(&db)
            .await
            .expect("回查数据")
            .expect("数据存在");
        assert_eq!(
            data_a_after_rename.dict_type.as_deref(),
            Some("b572_type_renamed"),
            "类型改码必须级联更新字典数据 dict_type"
        );
        let type_update_audits = AuditEntity::find()
            .filter(AuditCol::TableName.eq("sys_dict_type"))
            .filter(AuditCol::RowPk.eq(type_a.dict_id.to_string()))
            .filter(AuditCol::Action.eq("UPDATE"))
            .count(&db)
            .await
            .expect("统计类型 UPDATE 审计");
        assert_eq!(type_update_audits, 1, "改码成功必须恰好写一条 UPDATE 审计");

        // 5) 编辑数据：拨旧 update_time 走 CAS；缺省字段保留现值；改挂到类型 B 后
        //    新旧类型缓存均失效。
        DictDataEntity::update_many()
            .col_expr(DictDataCol::UpdateTime, Expr::value(Some(old)))
            .filter(DictDataCol::DictCode.eq(data_a.dict_code))
            .exec(&db)
            .await
            .expect("拨旧数据 update_time");
        store
            .set_ex(cache_renamed, "stale-old", 300)
            .await
            .expect("预置旧数据缓存");
        store
            .set_ex(cache_b, "stale-new", 300)
            .await
            .expect("预置新数据缓存");
        let edited_data = svc
            .edit_dict_data(
                DictDataEditDto {
                    dict_code: data_a.dict_code,
                    dict_sort: None,
                    dict_label: "是（改）".into(),
                    dict_label_en: None,
                    dict_value: "B".into(),
                    dict_type: "b572_type_b".into(),
                    css_class: None,
                    list_class: None,
                    is_default: None,
                    status: None,
                    remark: None,
                },
                "b572_tester",
                0,
            )
            .await
            .expect("编辑字典数据应成功");
        assert_eq!(edited_data.dict_type.as_deref(), Some("b572_type_b"));
        assert_eq!(edited_data.dict_sort, Some(1));
        assert_eq!(edited_data.dict_label_en.as_deref(), Some("Yes"));
        assert_eq!(edited_data.is_default.as_deref(), Some("Y"));
        assert_eq!(edited_data.status.as_deref(), Some("0"));
        assert_eq!(edited_data.remark.as_deref(), Some("keep-data"));
        assert!(
            edited_data.update_time.map(|t| t > old).unwrap_or(false),
            "数据编辑成功后 update_time 必须推进"
        );
        for key in [cache_renamed, cache_b] {
            assert!(
                store.get(key).await.expect("读缓存").is_none(),
                "数据改挂类型后旧类型与新类型缓存都必须失效: {key}"
            );
        }

        // 6) 删除类型 B：去重后一次删除，级联软删数据 a，写一条 DELETE 审计并失效
        //    缓存；重复删除 404，审计不增；软删 SQL 对已删行命中 0 行。
        store
            .set_ex(cache_b, "stale-del", 300)
            .await
            .expect("预置待删缓存");
        svc.delete_dict_types(vec![type_b.dict_id, type_b.dict_id], "b572_tester", 0)
            .await
            .expect("删除字典类型 B 应成功");
        let type_b_deleted = DictTypeEntity::find_by_id(type_b.dict_id)
            .one(&db)
            .await
            .expect("回查类型 B")
            .expect("软删行仍存在");
        assert_eq!(type_b_deleted.del_flag.as_deref(), Some("2"));
        assert!(
            type_b_deleted
                .dict_type
                .as_deref()
                .map(|s| s.starts_with("b572_type_b_deleted_"))
                .unwrap_or(false),
            "软删必须重命名释放唯一索引: {:?}",
            type_b_deleted.dict_type
        );
        let data_a_deleted = DictDataEntity::find_by_id(data_a.dict_code)
            .one(&db)
            .await
            .expect("回查数据 a")
            .expect("数据行仍存在");
        assert_eq!(
            data_a_deleted.del_flag.as_deref(),
            Some("2"),
            "删除类型必须级联软删关联数据"
        );
        assert!(
            store.get(cache_b).await.expect("读缓存").is_none(),
            "删除类型后必须失效对应缓存"
        );
        let type_delete_audits = AuditEntity::find()
            .filter(AuditCol::TableName.eq("sys_dict_type"))
            .filter(AuditCol::RowPk.eq(type_b.dict_id.to_string()))
            .filter(AuditCol::Action.eq("DELETE"))
            .count(&db)
            .await
            .expect("统计类型 DELETE 审计");
        assert_eq!(type_delete_audits, 1, "删除成功必须恰好写一条 DELETE 审计");
        let err = svc
            .delete_dict_types(vec![type_b.dict_id], "b572_tester", 0)
            .await
            .expect_err("重复删除字典类型必须 404");
        assert_eq!(err.code, 404);
        assert_eq!(err.message, crate::tr!("error.dict.type_not_found"));
        let type_delete_audits_after = AuditEntity::find()
            .filter(AuditCol::TableName.eq("sys_dict_type"))
            .filter(AuditCol::RowPk.eq(type_b.dict_id.to_string()))
            .filter(AuditCol::Action.eq("DELETE"))
            .count(&db)
            .await
            .expect("复核类型 DELETE 审计");
        assert_eq!(type_delete_audits_after, 1, "重复删除不得重复写审计");
        let type_repo = SysDictTypeRepository::new(db.clone());
        let soft_again = type_repo
            .soft_delete_with_rename_conn(&db, type_b.dict_id, "b572_again".into())
            .await
            .expect("直调软删仓储");
        assert_eq!(
            soft_again.rows_affected, 0,
            "软删类型 SQL 必须带存活过滤，已删行不得再次命中"
        );

        // 7) 数据批量删除：去重后一次删除，缓存失效、审计一条；重复删除 404 且
        //    审计不增；软删 SQL 对已删行命中 0 行。
        let _type_c = svc
            .add_dict_type(type_add_dto("b572_type_c", None), "b572_tester", 0)
            .await
            .expect("新增字典类型 C");
        let data_c = svc
            .add_dict_data(data_add_dto("b572_type_c", None), "b572_tester", 0)
            .await
            .expect("新增字典数据 C");
        let cache_c = "dict:0:b572_type_c";
        store
            .set_ex(cache_c, "stale-del", 300)
            .await
            .expect("预置类型 C 缓存");
        svc.delete_dict_data(vec![data_c.dict_code, data_c.dict_code], "b572_tester", 0)
            .await
            .expect("删除字典数据 C 应成功");
        let data_c_deleted = DictDataEntity::find_by_id(data_c.dict_code)
            .one(&db)
            .await
            .expect("回查数据 C")
            .expect("数据 C 行仍存在");
        assert_eq!(data_c_deleted.del_flag.as_deref(), Some("2"));
        assert!(
            store.get(cache_c).await.expect("读缓存").is_none(),
            "删除数据后必须失效对应类型缓存"
        );
        let data_delete_audits = AuditEntity::find()
            .filter(AuditCol::TableName.eq("sys_dict_data"))
            .filter(AuditCol::RowPk.eq(data_c.dict_code.to_string()))
            .filter(AuditCol::Action.eq("DELETE"))
            .count(&db)
            .await
            .expect("统计数据 DELETE 审计");
        assert_eq!(
            data_delete_audits, 1,
            "删除数据成功必须恰好写一条 DELETE 审计"
        );
        let err = svc
            .delete_dict_data(vec![data_c.dict_code], "b572_tester", 0)
            .await
            .expect_err("重复删除字典数据必须 404");
        assert_eq!(err.code, 404);
        assert_eq!(err.message, crate::tr!("error.dict.data_not_found"));
        let data_delete_audits_after = AuditEntity::find()
            .filter(AuditCol::TableName.eq("sys_dict_data"))
            .filter(AuditCol::RowPk.eq(data_c.dict_code.to_string()))
            .filter(AuditCol::Action.eq("DELETE"))
            .count(&db)
            .await
            .expect("复核数据 DELETE 审计");
        assert_eq!(data_delete_audits_after, 1, "重复删除不得重复写审计");
        let data_repo = SysDictDataRepository::new(db.clone());
        let soft_many_again = data_repo
            .soft_delete_many_conn(&db, vec![data_c.dict_code])
            .await
            .expect("直调数据批量软删仓储");
        assert_eq!(
            soft_many_again.rows_affected, 0,
            "批量软删数据 SQL 必须带存活过滤，已删行不得再次命中"
        );
    }
}

#[cfg(test)]
mod b637_tests {
    use super::*;
    use crate::repository::test_support::migrated_db;
    use sea_orm::ConnectionTrait;

    fn workbook(sheet: &str, headers: &[&str], rows: &[&[&str]]) -> Vec<u8> {
        let mut wb = rust_xlsxwriter::Workbook::new();
        let ws = wb.add_worksheet();
        ws.set_name(sheet).unwrap();
        for (c, h) in headers.iter().enumerate() {
            ws.write_string(0, c as u16, *h).unwrap();
        }
        for (r, row) in rows.iter().enumerate() {
            for (c, v) in row.iter().enumerate() {
                ws.write_string((r + 1) as u32, c as u16, *v).unwrap();
            }
        }
        wb.save_to_buffer().unwrap()
    }

    fn dict_service(db: &DatabaseConnection) -> SysDictService {
        let store: std::sync::Arc<dyn SharedStore> =
            std::sync::Arc::new(crate::shared_store::LocalStore::new(db.clone()));
        SysDictService::new(db.clone(), store)
    }

    #[tokio::test]
    async fn dict_type_import_respects_layer_and_overwrite_permission() {
        let db = migrated_db().await.expect("迁移后的临时库");
        db.execute_unprepared(
            "INSERT INTO sys_dict_type (dict_id, tenant_id, dict_name, dict_type, status, del_flag) \
             VALUES (9621, 0, '平台类型', 'pf_type', '0', '0'), \
                    (9622, 7, '自建类型', 'own_type', '0', '0')",
        )
        .await
        .expect("播种字典类型");
        let svc = dict_service(&db);

        let bytes = workbook(
            "dict_type_import",
            &["字典名称", "字典类型", "状态", "备注"],
            &[
                &["自建类型改", "own_type", "停用", "更新备注"],
                &["撞平台名", "pf_type", "正常", ""],
                &["新类型", "new_type", "正常", ""],
                &["批内重复", "new_type", "正常", ""],
            ],
        );
        let checked = precheck_dict_type_import_xlsx(&bytes).expect("类型预检应成功");
        assert_eq!(checked.total_rows, 4);
        assert_eq!(checked.valid_rows, 3);
        assert_eq!(checked.invalid_rows, 1);
        assert_eq!(checked.error_list[0].row_num, 5, "批内重复为第 5 行");

        let result = svc
            .import_dict_types(&bytes, true, "tester", 99, 7)
            .await
            .expect("字典类型导入应成功执行");
        assert_eq!(result.success, 2, "own_type 更新 + new_type 新增");
        let rows: Vec<u32> = result.error_list.iter().map(|e| e.row_num).collect();
        assert_eq!(rows, vec![3, 5], "平台同名第 3 行 + 批内重复第 5 行");

        let own = svc
            .dict_type_repo
            .find_by_tenant_dict_type(7, "own_type")
            .await
            .unwrap()
            .expect("own_type 应存在");
        assert_eq!(own.dict_name.as_deref(), Some("自建类型改"));
        assert_eq!(own.status.as_deref(), Some("1"));
        assert_eq!(own.remark.as_deref(), Some("更新备注"));
        let created = svc
            .dict_type_repo
            .find_by_tenant_dict_type(7, "new_type")
            .await
            .unwrap()
            .expect("new_type 应写入租户 7 层");
        assert_eq!(created.tenant_id, 7);
        let platform = svc
            .dict_type_repo
            .find_platform_by_dict_type("pf_type")
            .await
            .unwrap()
            .expect("平台类型仍在");
        assert_eq!(platform.dict_name.as_deref(), Some("平台类型"));

        // 未开启覆盖更新：已存在类型不得被改
        let update_bytes = workbook(
            "dict_type_import",
            &["字典名称", "字典类型", "状态", "备注"],
            &[&["不应生效", "own_type", "正常", ""]],
        );
        let denied = svc
            .import_dict_types(&update_bytes, false, "tester", 99, 7)
            .await
            .expect("应返回逐行错误");
        assert_eq!(denied.success, 0);
        assert_eq!(denied.error_list.len(), 1);
        let unchanged = svc
            .dict_type_repo
            .find_by_tenant_dict_type(7, "own_type")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(unchanged.dict_name.as_deref(), Some("自建类型改"));
    }

    #[tokio::test]
    async fn dict_data_import_validates_type_scope_and_upserts() {
        let db = migrated_db().await.expect("迁移后的临时库");
        db.execute_unprepared(
            "INSERT INTO sys_dict_type (dict_id, tenant_id, dict_name, dict_type, status, del_flag) \
             VALUES (9631, 0, '平台类型', 'pf_type', '0', '0'), \
                    (9632, 7, '自建类型', 'own_type', '0', '0'); \
             INSERT INTO sys_dict_data (dict_code, tenant_id, dict_sort, dict_label, dict_value, dict_type, is_default, status, del_flag) \
             VALUES (9633, 7, 1, '旧标签', '1', 'own_type', 'N', '0', '0')",
        )
        .await
        .expect("播种字典类型与数据");
        let svc = dict_service(&db);

        let bytes = workbook(
            "dict_data_import",
            &[
                "字典类型",
                "字典标签",
                "英文标签",
                "字典键值",
                "显示顺序",
                "状态",
                "是否默认",
                "样式类",
                "列表类",
                "备注",
            ],
            &[
                &[
                    "own_type", "男", "Male", "0", "1", "正常", "是", "", "default", "",
                ],
                &[
                    "own_type",
                    "新标签",
                    "New",
                    "1",
                    "5",
                    "停用",
                    "否",
                    "warn",
                    "success",
                    "更新",
                ],
                &[
                    "pf_type",
                    "平台数据",
                    "",
                    "0",
                    "1",
                    "正常",
                    "否",
                    "",
                    "",
                    "",
                ],
                &[
                    "missing_type",
                    "缺失类型",
                    "",
                    "0",
                    "1",
                    "正常",
                    "否",
                    "",
                    "",
                    "",
                ],
                &[
                    "own_type",
                    "批内重复",
                    "",
                    "0",
                    "2",
                    "正常",
                    "否",
                    "",
                    "",
                    "",
                ],
            ],
        );
        let checked = precheck_dict_data_import_xlsx(&bytes).expect("数据预检应成功");
        assert_eq!(checked.total_rows, 5);
        assert_eq!(checked.valid_rows, 4);
        assert_eq!(checked.invalid_rows, 1);
        assert_eq!(
            checked.error_list[0].row_num, 6,
            "批内 (类型, 键值) 重复为第 6 行"
        );

        let result = svc
            .import_dict_data(&bytes, true, "tester", 99, 7)
            .await
            .expect("字典数据导入应成功执行");
        assert_eq!(result.success, 2, "新增 0 + 更新 1");
        let rows: Vec<u32> = result.error_list.iter().map(|e| e.row_num).collect();
        assert_eq!(rows, vec![4, 5, 6], "平台类型/缺失类型/批内重复");

        let created = svc
            .dict_data_repo
            .find_by_tenant_dict_type(7, "own_type")
            .await
            .unwrap();
        let by_value: HashMap<String, SysDictDataModel> = created
            .into_iter()
            .filter_map(|m| m.dict_value.clone().map(|v| (v, m)))
            .collect();
        let zero = by_value.get("0").expect("键值 0 应已新增");
        assert_eq!(zero.dict_label.as_deref(), Some("男"));
        assert_eq!(zero.dict_label_en.as_deref(), Some("Male"));
        assert_eq!(zero.is_default.as_deref(), Some("Y"));
        assert_eq!(zero.list_class.as_deref(), Some("default"));
        let one = by_value.get("1").expect("键值 1 应已更新");
        assert_eq!(one.dict_label.as_deref(), Some("新标签"));
        assert_eq!(one.dict_sort, Some(5));
        assert_eq!(one.status.as_deref(), Some("1"));
        assert_eq!(one.remark.as_deref(), Some("更新"));
        assert_eq!(one.is_default.as_deref(), Some("N"));

        // 未开启覆盖更新：已有键值必须进失败行且不改原值
        let update_bytes = workbook(
            "dict_data_import",
            &["字典类型", "字典标签", "字典键值"],
            &[&["own_type", "不应生效", "1"]],
        );
        let denied = svc
            .import_dict_data(&update_bytes, false, "tester", 99, 7)
            .await
            .expect("应返回逐行错误");
        assert_eq!(denied.success, 0);
        assert_eq!(denied.error_list.len(), 1);
        let one_after = svc
            .dict_data_repo
            .find_by_tenant_dict_type(7, "own_type")
            .await
            .unwrap()
            .into_iter()
            .find(|m| m.dict_value.as_deref() == Some("1"))
            .expect("键值 1 仍在");
        assert_eq!(one_after.dict_label.as_deref(), Some("新标签"));
    }

    #[test]
    fn dict_import_precheck_rejects_missing_required_headers() {
        let type_bytes = workbook("dict_type_import", &["字典名称"], &[&["只有名称"]]);
        assert_eq!(
            precheck_dict_type_import_xlsx(&type_bytes)
                .unwrap_err()
                .code,
            400
        );
        let data_bytes = workbook(
            "dict_data_import",
            &["字典类型", "字典标签"],
            &[&["own_type", "标签"]],
        );
        assert_eq!(
            precheck_dict_data_import_xlsx(&data_bytes)
                .unwrap_err()
                .code,
            400
        );
    }
}
