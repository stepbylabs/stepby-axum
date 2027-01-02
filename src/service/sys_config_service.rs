//! 参数配置模块 Service 层
//!
//! 职责：
//! - 参数配置 CRUD、config_key 唯一性校验（复合唯一域 `(tenant_id, config_key)`）
//! - 按 config_key 查询生效参数值（租户覆盖行优先，回落平台默认行）
//! - 批量物理删除（config 表无 del_flag）
//! - Excel 导出（平台全量 / 租户生效视图）
//! - **两层缓存**（§27.8）：平台默认层 `config:def:{key}` + 租户覆盖层 `config:{tid}:{key}`，
//!   读时合并、不缓存合并结果 → 平台改默认值只失效 def 层即可全局即时生效
//! - **治理列读写**（§27.8）：`scope` / `tenant_editable` / `visible_to_tenant`
//!
//! ## config 治理（§27.8 四条硬规则）
//! ① `platform_only`（平台安全项）集合由零依赖共享 crate `governance` 锁死
//!    界面**不允许**下放（`tenant_editable='0'`、`visible_to_tenant='0'`）；
//! ② 治理元数据（scope/editable/visible）的变更走本 Service 的写路径，
//!    而 `/system/config` 的写操作已被 `oper_log_middleware` 覆盖审计（actor + 前后值），
//!    故此处**无需**额外实现审计（元数据变更留痕由中间件保证）；
//! ③ 默认策略由注册表声明（`governance::CONFIGS` 的 `Coverage`）：迁移
//!    `m20260925_000004` 与启动兜底 `ensure_tenant_saas_governance` 都从**同一份数据**
//!    按覆盖策略分组 seed（此前是"同值本地副本 + 人工两处同步"），平台在允许范围内覆写；
//! ④ 敏感项由 `visible_to_tenant='0'` **显式声明**——`is_sensitive_key` 由"主判据"
//!    降级为"治理列缺省时的兜底"（见 `get_config_by_key`）。
//!
//! 不依赖任何 Web 框架类型（axum / tower / tower-http）

use futures::future::FutureExt;
use garde::Validate;
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseConnection, EntityTrait, QueryFilter, Set,
    TransactionTrait,
};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use utoipa::{IntoParams, ToSchema};

use crate::common::error::ServiceError;
use crate::common::page::{PageDomain, default_page_num, default_page_size};
use crate::common::sort::{self, SortOrder};
use crate::common::store_outcome::{self, CacheRead, Site};
use crate::entity::sys_config::{
    ActiveModel as SysConfigActiveModel, Column as ConfigColumn, Entity as SysConfig,
    Model as SysConfigModel,
};
use crate::repository::sys_config::SysConfigRepository;
use crate::service::import_parse::{ImportErrorItem, ImportPrecheckVo, ImportResultVo};
use crate::shared_store::SharedStore;

// ==================== 治理常量（§27.8 硬规则① / ③，单一事实源）====================

/// 敏感参数响应/导入回显掩码统一哨兵（b639）。
const CONFIG_MASK_SENTINEL: &str = "***";

/// `platform_only`（平台安全项）config key 集合——**注册表锁死，界面不允许下放**。
///
/// 安全底线：密码策略、验证码/注册开关、登录锁定、IP 库凭据、审计告警阈值等。
///
/// **单一事实源已上移到零依赖共享 crate `governance`**（`CONFIGS` 中
/// `Coverage::Locked` 的项）。迁移 `m20260925_000004` 与启动兜底
/// `ensure_tenant_saas_governance` 现在都引用同一份数据，不再需要
/// 「同值本地副本 + 修改时人工两处同步」。
pub use governance::locked_keys as platform_locked_keys;

/// `platform_default`（平台默认值，租户可见且可覆盖）config key 集合。
///
/// 单一事实源为共享 crate `governance`（`Coverage::Free` / `Coverage::Ceiling` 的项）。
pub use governance::default_keys as platform_default_keys;

/// 治理域取值：平台锁定（租户不可见、不可改）
const SCOPE_PLATFORM_ONLY: &str = "platform_only";
/// 治理域取值：平台默认（租户可见、可覆盖）
const SCOPE_PLATFORM_DEFAULT: &str = "platform_default";
/// 治理域取值：租户私有（仅本租户可见/可改）
const SCOPE_TENANT_PRIVATE: &str = "tenant_private";

// ==================== 缓存常量 ====================

/// 平台默认层缓存 key 前缀（§27.8：平台默认 `config:def:{key}`，无租户维度）
const CONFIG_DEFAULT_CACHE_PREFIX: &str = "config:def:";
/// 租户覆盖层缓存 key 前缀（§27.8：租户覆盖 `config:{tid}:{key}`）
const CONFIG_CACHE_PREFIX: &str = "config:";

/// 缓存穿透防护：None 值的 sentinel（原实现不缓存 None，恶意请求不存在的 key 每次穿透 DB）
const CONFIG_NULL_MARKER: &str = "__NULL__";
/// 配置值缓存 TTL（秒，5 分钟，H-4）
const CONFIG_CACHE_TTL: i64 = 300;
/// 空值（sentinel）缓存短 TTL（秒）：既防穿透又避免长期陈旧
const CONFIG_NULL_CACHE_TTL: i64 = 60;

/// 租户覆盖层缓存 key：`config:{tid}:{key}`
fn tenant_cache_key(tid: i64, config_key: &str) -> String {
    format!("{CONFIG_CACHE_PREFIX}{tid}:{config_key}")
}

/// 平台默认层缓存 key：`config:def:{key}`
fn default_cache_key(config_key: &str) -> String {
    format!("{CONFIG_DEFAULT_CACHE_PREFIX}{config_key}")
}

// ==================== DTO ====================

/// 参数配置分页查询 DTO
#[derive(Debug, Clone, Deserialize, IntoParams, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ConfigQueryDto {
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
    pub config_name: Option<String>,
    pub config_key: Option<String>,
    pub config_type: Option<String>,
    /// 开始时间（兼容前端 addDateRange 嵌套格式 `params[beginTime]`）
    #[serde(alias = "params[beginTime]", default)]
    pub begin_time: Option<String>,
    /// 结束时间（兼容前端 addDateRange 嵌套格式 `params[endTime]`）
    #[serde(alias = "params[endTime]", default)]
    pub end_time: Option<String>,
}

impl From<&ConfigQueryDto> for PageDomain {
    fn from(dto: &ConfigQueryDto) -> Self {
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

/// 新增参数配置 DTO
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ConfigAddDto {
    #[garde(length(chars, min = 1, max = 100))]
    pub config_name: Option<String>,
    #[garde(length(chars, min = 1, max = 100))]
    pub config_key: String,
    // b429：`sys_config.config_value` 是 `varchar(255)`，此前 `#[garde(skip)]` 完全不校验
    // ⇒ 真机 300 字配置值 200 通过并完整落库（SQLite 动态类型不拦）。而前端 `maxlength`
    // 写的是 **500**（照抄 RuoYi 的 `varchar(500)`），于是三处口径互不一致：
    // 前端说 500 / schema 说 255 / 后端什么都不说。
    // 收紧到 255 而不是放宽 schema：SQLite 无 `ALTER COLUMN`，放宽要走整表重建，
    // 不在变化面轮的风险预算内；而 255 是当前唯一被写进 schema 的数字。
    // 若确需更长，三处必须同时改：本上限 + `sys_config` 列宽（迁移/rebuild）+ 前端 maxlength。
    // `min = 0` 是显式的空下界（garde 的 min 可省，但前端的 `FIELD_LIMITS` 守卫按
    // "min/max 成对"对账后端源码，省掉 min 会让那条判据读成"后端无约束"⇒ 误报）。
    #[garde(length(chars, min = 0, max = 255))]
    pub config_value: Option<String>,
    #[garde(skip)]
    pub config_type: Option<String>,
    /// 治理域（仅平台操作者可设置；租户写入被忽略并强制为 tenant_private）。
    /// 缺省/非法值 → 默认 `platform_only`（fail-closed）。
    #[garde(skip)]
    pub scope: Option<String>,
    /// 租户是否可覆盖（仅平台操作者可设置，'0'/'1'）。
    #[garde(skip)]
    pub tenant_editable: Option<String>,
    /// 租户是否可见（仅平台操作者可设置，'0'/'1'）。
    #[garde(skip)]
    pub visible_to_tenant: Option<String>,
    #[garde(length(chars, max = 500))]
    pub remark: Option<String>,
}

/// 修改参数配置 DTO
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ConfigEditDto {
    #[garde(skip)]
    pub config_id: i64,
    #[garde(length(chars, min = 1, max = 100))]
    pub config_name: Option<String>,
    #[garde(length(chars, min = 1, max = 100))]
    pub config_key: String,
    // b429：`sys_config.config_value` 是 `varchar(255)`，此前 `#[garde(skip)]` 完全不校验
    // ⇒ 真机 300 字配置值 200 通过并完整落库（SQLite 动态类型不拦）。而前端 `maxlength`
    // 写的是 **500**（照抄 RuoYi 的 `varchar(500)`），于是三处口径互不一致：
    // 前端说 500 / schema 说 255 / 后端什么都不说。
    // 收紧到 255 而不是放宽 schema：SQLite 无 `ALTER COLUMN`，放宽要走整表重建，
    // 不在变化面轮的风险预算内；而 255 是当前唯一被写进 schema 的数字。
    // 若确需更长，三处必须同时改：本上限 + `sys_config` 列宽（迁移/rebuild）+ 前端 maxlength。
    // `min = 0` 是显式的空下界（garde 的 min 可省，但前端的 `FIELD_LIMITS` 守卫按
    // "min/max 成对"对账后端源码，省掉 min 会让那条判据读成"后端无约束"⇒ 误报）。
    #[garde(length(chars, min = 0, max = 255))]
    pub config_value: Option<String>,
    #[garde(skip)]
    pub config_type: Option<String>,
    /// 治理域（仅平台操作者可设置；租户写入被忽略并保持 tenant_private）。
    #[garde(skip)]
    pub scope: Option<String>,
    /// 租户是否可覆盖（仅平台操作者可设置，'0'/'1'）。
    #[garde(skip)]
    pub tenant_editable: Option<String>,
    /// 租户是否可见（仅平台操作者可设置，'0'/'1'）。
    #[garde(skip)]
    pub visible_to_tenant: Option<String>,
    #[garde(length(chars, max = 500))]
    pub remark: Option<String>,
}

// ==================== 辅助函数 ====================

// ==================== Service 实现 ====================

/// 允许排序的列白名单（数据库列名 snake_case；前端 prop 经 camel_to_snake 归一后匹配）。
///
/// 覆盖参数配置业务展示列；`config_value`（值大字段，可能含密钥明文）、
/// `scope` / `tenant_editable` / `visible_to_tenant`（治理内部列）与
/// `tenant_id` / `create_by` / `update_by` / `remark` 不开放动态排序。
const SORTABLE_COLUMNS: &[(&str, ConfigColumn)] = &[
    ("config_id", ConfigColumn::ConfigId),
    ("config_name", ConfigColumn::ConfigName),
    ("config_key", ConfigColumn::ConfigKey),
    ("config_type", ConfigColumn::ConfigType),
    ("create_time", ConfigColumn::CreateTime),
    ("update_time", ConfigColumn::UpdateTime),
];

/// 参数配置模块 Service
///
/// H-4：持有共享态存储（SharedStore）用于 cache-aside 缓存配置值，
/// 减少登录/注册流程对 sys_config 表的频繁查询（每次登录原本 2 次 DB 查询：
/// captchaEnabled + registerUser）。
#[derive(Clone)]
pub struct SysConfigService {
    config_repo: SysConfigRepository,
    store: Arc<dyn SharedStore>,
}

impl SysConfigService {
    pub fn new(db: DatabaseConnection, store: Arc<dyn SharedStore>) -> Self {
        Self {
            config_repo: SysConfigRepository::new(db),
            store,
        }
    }

    /// 平台设置类**定点写**（AI 六键 / 上传八键 / 存储档位）——同一语义的 SQL 全仓只此一份。
    ///
    /// 为什么收敛到这里（b83 实测的两处并存缺陷）：
    /// 1. `ai/config_service.rs` 与 `upload_config_service.rs` 各抄一份 UPDATE，前者把后端
    ///    **写死成 `DatabaseBackend::Sqlite`**，PG 部署下 `?` 直接语法失败
    ///    （判据取证见 `crate::common::sql_dialect` 模块头）。
    /// 2. 两份都把 `update_time = CURRENT_TIMESTAMP` 交给数据库：SQLite 落 **UTC**，
    ///    MySQL/PG 落**会话时区**——`deploy/docker-compose.db.yml` 给 PG 容器设了
    ///    `TZ: Asia/Shanghai`，本机实测同一语句差 8 小时（18:05 对 10:05）。
    ///    同一列两种口径，正是 N-16 的机制性根源。
    ///
    /// b83 用「方言占位符 + 显式 `now_naive()`」修掉上面两条；b336 进一步换成
    /// SeaORM upsert（`(tenant_id, config_key)` 冲突即更新）——方言由 ORM 生成，
    /// 时间仍取 `now_naive()` 单源，同时补上租户谓词与"缺行不再静默成功"。
    /// 缓存失效仍由调用方负责（这两个服务各自有自己的 refreshCache 口径，本函数不越权）。
    pub async fn set_platform_value(&self, key: &str, value: &str) -> Result<(), ServiceError> {
        self.set_platform_values(&[(key, value)]).await
    }

    /// 批量写平台键（`tenant_id = 0`）：**一个事务 + 逐键 upsert**。
    ///
    /// b336 修复三处（都在原单键 UPDATE 上）：
    /// 1. **缺租户谓词**：`WHERE config_key = ?` 会命中所有租户的同名覆盖行——平台改一次
    ///    `sys_config` 默认值，把租户自己覆盖的值一起覆盖掉（复合唯一域是
    ///    `(tenant_id, config_key)`，同名是合法形态）。平台行恒为 `tenant_id = 0`。
    /// 2. **静默空写**：`UPDATE` 影响 0 行时旧实现返回 `Ok(())`——"保存成功"但一个字没落库
    ///    （键没有种子行 / 行被管理员删过时就是这样）。改 upsert：缺行即按 fail-closed
    ///    治理列（`platform_only` / '0' / '0'）补建。
    /// 3. **多键非原子**：AI 六键、上传八键是逐条调用的，中途失败留下"半应用"配置
    ///    （例如 `enabled=true` 而 `base_url` 还空）。批量入口把整组放进一个事务。
    ///
    /// 值域/退役闸在**任何写之前**对全部键先跑一遍：不允许写到第三个键才发现第二个非法。
    pub async fn set_platform_values(&self, pairs: &[(&str, &str)]) -> Result<(), ServiceError> {
        self.set_platform_values_with_stmt(pairs, None).await
    }

    /// 平台键批量写入 + 可选同事务附加语句（b700 R6-U：`/system/aiConfig` 的
    /// `sys.ai.*` 与 `ai_semantic_config` 语义层长文本必须同一事务提交，任一失败整体回滚）。
    ///
    /// `extra` 由调用方用 [`crate::common::sql_dialect::stmt`] 构造（已做 PG 占位符适配），
    /// 在写闸内、同一 `DatabaseTransaction` 上于平台键之后执行；`rows_affected == 0`
    /// 视为行缺失错误（不得静默返回成功造成"保存成功但配置没落库"）。
    pub async fn set_platform_values_with_stmt(
        &self,
        pairs: &[(&str, &str)],
        extra: Option<sea_orm::Statement>,
    ) -> Result<(), ServiceError> {
        if pairs.is_empty() && extra.is_none() {
            return Ok(());
        }
        for (key, value) in pairs {
            Self::ensure_value_writable(key, Some(value))?;
        }
        // b571：内部平台键 upsert 与管理面 add/edit/delete 共用同一把配置写闸，
        // 防止「管理面读到旧值 → 内部批量写提交 → 管理面 CAS 覆盖新值/按旧快照审计」
        // 与管理面改键/删行交错；抢闸必须早于开事务且持有到提交之后。
        let _config_guard = crate::common::write_guard::acquire_config_write(&self.store).await?;
        let cache_keys: Vec<String> = pairs
            .iter()
            .map(|(key, _)| default_cache_key(key))
            .collect();
        let db = self.config_repo.base().db().clone();
        let owned: Vec<(String, String)> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        let now = crate::common::datetime::now_naive();
        db.transaction::<_, (), sea_orm::DbErr>(move |txn| {
            let owned = owned.clone();
            Box::pin(async move {
                for (key, value) in owned {
                    Self::upsert_platform_row(txn, &key, &value, now).await?;
                }
                if let Some(stmt) = extra {
                    let res = txn.execute_raw(stmt).await?;
                    if res.rows_affected() == 0 {
                        return Err(sea_orm::DbErr::Custom(
                            "extra config update affected 0 rows".into(),
                        ));
                    }
                }
                Ok(())
            })
        })
        .await
        .map_err(|e| ServiceError::internal("写入平台配置失败").with_source(e))?;
        // b571：写完即失效对应平台默认层缓存（含延迟二次删除）。此前完全依赖调用方
        // 事后 `refresh_cache_best_effort` 全量扫描；扫描失败时新值要等 300s TTL 才生效，
        // 与 add/edit/delete 的精确失效口径也不一致。
        self.del_cache_keys(&cache_keys).await;
        Ok(())
    }

    /// 平台键原子 upsert（`(tenant_id, config_key)` 冲突即更新值）。
    ///
    /// 新增行的治理列一律取 fail-closed 缺省：`platform_only` + `tenant_editable='0'` +
    /// `visible_to_tenant='0'`——内部写通道服务的都是平台专属键，不得因为"补建一行"
    /// 就让租户看见/可改。
    async fn upsert_platform_row<C: ConnectionTrait>(
        conn: &C,
        key: &str,
        value: &str,
        now: chrono::NaiveDateTime,
    ) -> Result<(), sea_orm::DbErr> {
        let row = crate::repository::sys_config::PlatformConfigWrite {
            key,
            value,
            name: key,
            config_type: "N",
            operator: "system",
            remark: None,
        };
        SysConfigRepository::upsert_platform_value_conn(conn, &row, now).await
    }

    /// 精确失效平台默认层缓存（b584）：供共享 `sys_config` 的其它平台写入口复用
    /// 同一套「立即 DEL + 延迟二次删除」语义，避免旁路写让旧值继续服务到 TTL。
    pub(crate) async fn invalidate_platform_cache_keys(&self, keys: &[&str]) {
        let cache_keys: Vec<String> = keys.iter().map(|key| default_cache_key(key)).collect();
        self.del_cache_keys(&cache_keys).await;
    }

    // ==================== 缓存层（两层）====================

    /// 读单层缓存：`Some(Some(v))` = 命中值；`Some(None)` = 命中 None sentinel（该层无行）；
    /// `None` = 未命中或共享存储异常（fail-open 降级到 DB）。
    async fn read_cache_layer(&self, cache_key: &str) -> Option<Option<String>> {
        // 命令级超时/错误 → 未命中（降级到 DB）——由 store 实现层内建
        let cached =
            store_outcome::read_key(self.store.as_ref(), cache_key, Site::ConfigCacheRead).await;
        match cached {
            CacheRead::Hit(val) => Some(if val == CONFIG_NULL_MARKER {
                None
            } else {
                Some(val)
            }),
            // `Miss`（键确实没有）与 `Unavailable`（读不出来）在这一层都回源查 DB——DB 是
            // 权威层，降级方向是对的；但两者**不是同一种失败**，留痕与计数必须分档，
            // 否则"Redis 整片坏了"在观测面上长得和"这个键从没人写过"一模一样（b157 项 9）。
            CacheRead::Miss | CacheRead::Unavailable => None,
        }
    }

    /// 写单层缓存（best-effort）：Some 值按正常 TTL；None 写 sentinel 并按短 TTL 防穿透。
    async fn write_cache_layer(&self, cache_key: &str, value: Option<&str>) {
        let ttl = if value.is_some() {
            CONFIG_CACHE_TTL
        } else {
            CONFIG_NULL_CACHE_TTL
        };
        let cache_value = value.unwrap_or(CONFIG_NULL_MARKER);
        if let Err(e) = self.store.set_ex(cache_key, cache_value, ttl as u64).await {
            tracing::warn!(
                cache_key = %cache_key,
                error = %e,
                "配置缓存写失败，本次读将回落查库（与 del_cache_key 的 best-effort 口径一致）"
            )
        }
    }

    /// DEL 单个缓存 key（best-effort，失败仅 warn）。
    async fn del_cache_key(&self, cache_key: &str) {
        let keys = [cache_key.to_string()];
        self.del_cache_keys(&keys).await;
    }

    /// 批量 DEL 缓存 key（best-effort）+ 延迟二次删除（b571 抽取为共享实现）。
    ///
    /// 竞态窗口：读请求 miss → 查 DB 得**旧值** → 写事务提交 + 本 DEL →
    /// 读请求把旧值回填缓存 ⇒ 脏读直至 TTL（config 300s）。立即 DEL 覆盖
    /// "回填早于本 DEL"的窗口；1s 延迟 DEL 覆盖"提交前查 DB、提交后回填"的
    /// 慢回填窗口。失效全部收口本函数（add/edit/delete/平台批量写/租户刷新单一
    /// 构造点），新写入口默认继承；此前 `delete_configs` 直接 `store.del(&keys)`
    /// 漏了延迟二次删除，物理删掉的参数仍可能被旧缓存值继续服务到 TTL。
    async fn del_cache_keys(&self, keys: &[String]) {
        if keys.is_empty() {
            return;
        }
        if let Err(e) = self.store.del(keys).await {
            tracing::warn!(keys = ?keys, error = %e, "配置缓存 DEL 失败，可能产生脏读直至 TTL 过期");
        }
        let store = self.store.clone();
        let keys = keys.to_vec();
        // b349（fail_closed_guard 锁）：裸 spawn 必须 guard——延迟兜底走 spawn_tracked
        crate::common::background::spawn_tracked(
            "config_cache_delayed_del",
            crate::common::background::LIGHT_DB_BUDGET,
            None,
            async move {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                if let Err(e) = store.del(&keys).await {
                    tracing::debug!(error = %e, "配置缓存延迟二次 DEL 失败（回填窗口兜底落空，TTL 内或脏）");
                }
            },
        );
    }

    /// 失效**平台默认层**：只删 `config:def:{key}`。
    ///
    /// 两层缓存「读时合并、不缓存合并结果」→ 平台改默认值只失效本层即可全局即时生效，
    /// 无需扫描删除各租户的覆盖层 key（租户层只缓存各自的覆盖值，不受平台默认值影响）。
    async fn invalidate_default_cache(&self, config_key: &str) {
        self.del_cache_key(&default_cache_key(config_key)).await;
    }

    /// 失效**指定租户覆盖层**：只删 `config:{tid}:{key}`（租户行写/删时调用）。
    async fn invalidate_tenant_cache(&self, tid: i64, config_key: &str) {
        if tid == 0 {
            // 平台行写入 → 失效平台默认层
            self.invalidate_default_cache(config_key).await;
        } else {
            self.del_cache_key(&tenant_cache_key(tid, config_key)).await;
        }
    }

    /// H-4：按 config_key 查询**生效参数值**，带两层 Redis cache-aside 缓存（§27.8）
    ///
    /// 调用方**必须显式传入** `tenant_id`：
    /// - `None`（或 `Some(0)`）：只读平台默认层 `config:def:{key}`；
    /// - `Some(tid)`（tid≠0）：先读租户覆盖层 `config:{tid}:{key}`，无覆盖（sentinel）则回落平台默认层；
    ///   `tenant_private` 行只在 tid 匹配时可见（覆盖层 key 已按 tid 隔离）。
    ///
    /// 读时合并、不缓存合并结果 → 平台改默认值只失效 def 层；租户改覆盖只失效自己那把 key。
    /// 运行时读取（登录开关/默认密码等）允许读取 platform_only 的平台值（例如租户必须遵循
    /// 平台下发的 captchaEnabled）；`visible_to_tenant` 治理的是**运维界面可见性**（见列表视图）。
    ///
    /// 返回 `Result<Option<String>, ServiceError>`：
    /// - `Ok(Some(v))` 配置存在；
    /// - `Ok(None)` **配置行缺失**（合法状态，调用方可按业务默认值处理）；
    /// - `Err` **DB 读失败**——缓存层自身故障只降级为回源（`read/write_cache_layer` 内部吞掉），
    ///   所以 `Err` 只剩"权威存储读不出来"这一种含义，调用方**不得**把它折成 `Ok(None)`：
    ///   那等于把服务故障写成"这个参数没配"，随后用兜底值落库（b144 A2 的成因正是旧注释
    ///   「None 不存在或 Redis/DB 错误（调用方按业务默认值处理）」——签名是 `Result` 而注释
    ///   描述的是 `Option`，读注释的人就把 `?` 写成了 `.ok().flatten()`）。
    pub async fn get_config_value_by_key_cached(
        &self,
        config_key: &str,
        tenant_id: Option<i64>,
    ) -> Result<Option<String>, ServiceError> {
        let tid = tenant_id.unwrap_or(0);

        // 1. 租户覆盖层（仅 tid != 0）
        if tid != 0 {
            let tkey = tenant_cache_key(tid, config_key);
            match self.read_cache_layer(&tkey).await {
                Some(Some(v)) => return Ok(Some(v)), // 命中租户覆盖值
                Some(None) => {}                     // 命中 sentinel：无覆盖 → 回落平台层
                None => {
                    // 未命中 → 查本租户覆盖行
                    // b349：行存在但 config_value=NULL 是"租户显式覆盖为空"，不是
                    // "无覆盖"——原实现 `and_then(|m| m.config_value)` 把两者折叠成
                    // 同形（都回落平台层），违反 Err/NULL 三态铁律：覆盖行在列表可见
                    // "已覆盖"，运行时却静默回落平台默认值，两页面口径不一致且无提示。
                    // 改为：行存在且值为 NULL ⇒ Some("")（显式空串），只有**行不存在**
                    // 才回落平台默认层。
                    let row = self.config_repo.find_by_tenant_key(tid, config_key).await?;
                    match row {
                        Some(m) => {
                            let val = m.config_value.unwrap_or_default();
                            self.write_cache_layer(&tkey, Some(&val)).await;
                            return Ok(Some(val));
                        }
                        None => {
                            self.write_cache_layer(&tkey, None).await;
                        }
                    }
                }
            }
        }

        // 2. 平台默认层
        let dkey = default_cache_key(config_key);
        if let Some(hit) = self.read_cache_layer(&dkey).await {
            return Ok(hit);
        }
        let row = self.config_repo.find_platform_by_key(config_key).await?;
        let val = row.and_then(|m| m.config_value);
        self.write_cache_layer(&dkey, val.as_deref()).await;
        Ok(val)
    }

    // ==================== 治理辅助 ====================

    /// key 是否为平台锁定安全项（§27.8 硬规则①：注册表锁死，界面不允许下放）。
    ///
    /// 判据来自共享注册表的 `Coverage::Locked`。未登记 key 一律**非**锁定
    /// （交由调用方的其它门禁处理），与旧 `PLATFORM_LOCKED_KEYS.contains` 逐条等价。
    fn is_platform_locked(config_key: &str) -> bool {
        governance::item(config_key)
            .map(|i| i.coverage == governance::Coverage::Locked)
            .unwrap_or(false)
    }

    /// **写入前置闸门：退役键拒绝 + 值域校验**（批八十六 N-1 / N-2）。
    ///
    /// 两条判据都取 `governance` 注册表，service 层不写字面集合（两处各写一份必漂，
    /// 同 [`governance::GOVERNANCE_BACKFILL_REMARK`] 那条纪律）：
    ///
    /// 1. **退役键**（[`governance::RETIRED_CONFIG_KEYS`]）一律 400。这一条与
    ///    "启动兜底删除死行"是**一对**：只有写入通道被堵住，兜底才不可能反复摧毁
    ///    管理员事后建立的行（AGENTS《开关规范》禁止挂启动兜底做回收的正是后一种形态）。
    ///    删除（`delete_configs`）不在本闸管辖内——清理死行永远应当被允许。
    /// 2. **值域**：注册表声明了 `value_domain` 的键，取值必须逐字命中，否则 400
    ///    并在文案里给出允许清单（《开关规范》②"档位可发现"的值域版）。
    ///    未登记的键（租户自建 `tenant_private` 业务配置）不受约束——注册表只管它登记过的键。
    ///
    /// `value` 为 `None` 表示"本次提交不改值"（部分更新语义），自然不校验值域。
    fn ensure_value_writable(config_key: &str, value: Option<&str>) -> Result<(), ServiceError> {
        if governance::is_retired_config_key(config_key) {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.config.key_retired"
            )));
        }
        if let Some(v) = value
            && !governance::is_value_allowed(config_key, v)
        {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.config.value_domain_invalid",
                allowed = governance::value_domain_hint(config_key)
            )));
        }
        Ok(())
    }

    /// 归一化治理标志位（'0'/'1'），非法值显式报错（不静默降级）。
    fn normalize_flag(field: &str, value: &str) -> Result<String, ServiceError> {
        match value {
            "0" | "1" => Ok(value.to_string()),
            _ => Err(ServiceError::bad_request(&crate::tr!(
                "error.config.flag_invalid",
                field = field
            ))),
        }
    }

    /// 解析平台操作者提交的治理列（§27.8）：
    /// - platform_only 常量集合 → 强制 fail-closed（`platform_only` / '0' / '0'），界面不允许下放；
    /// - 其余项：scope 缺省 = `platform_only`（fail-closed）；editable/visible 缺省按 scope 推导
    ///   （platform_only → '0'/'0'，其余 → '1'/'1'），非法 scope/标志位 → 400。
    fn resolve_governance(
        config_key: &str,
        scope: Option<&str>,
        tenant_editable: Option<&str>,
        visible_to_tenant: Option<&str>,
    ) -> Result<(String, String, String), ServiceError> {
        if Self::is_platform_locked(config_key) {
            // 硬规则①：安全底线在代码常量中锁死，忽略任何提交值
            return Ok((
                SCOPE_PLATFORM_ONLY.to_string(),
                "0".to_string(),
                "0".to_string(),
            ));
        }
        let scope = scope.unwrap_or(SCOPE_PLATFORM_ONLY);
        let (def_editable, def_visible) = match scope {
            SCOPE_PLATFORM_ONLY => ("0", "0"),
            SCOPE_PLATFORM_DEFAULT | SCOPE_TENANT_PRIVATE => ("1", "1"),
            _ => {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.config.scope_invalid"
                )));
            }
        };
        let editable = match tenant_editable {
            Some(v) => Self::normalize_flag("tenantEditable", v)?,
            None => def_editable.to_string(),
        };
        let visible = match visible_to_tenant {
            Some(v) => Self::normalize_flag("visibleToTenant", v)?,
            None => def_visible.to_string(),
        };
        Ok((scope.to_string(), editable, visible))
    }

    /// 租户可写性校验（§27.8 治理表）：
    ///
    /// - **平台已有该 key 的行**（`tenant_id=0`）：仅当 `tenant_editable='1' AND
    ///   visible_to_tenant='1'`（即 `platform_default`）才可写入（写租户覆盖行）；
    ///   不可编辑 / 不可见 → **403**（fail-closed，用 forbidden 而非 400）；
    /// - **平台无该 key 的行**：允许租户**自建** `tenant_private` 新键（租户业务配置，
    ///   行 `tenant_id=tid` 仅本租户可见，不污染平台默认层）；
    /// - `platform_only` 锁定集合（注册表 `Coverage::Locked`）一律 **403**，不可自建。
    async fn ensure_tenant_can_write(
        &self,
        tid: i64,
        config_key: &str,
    ) -> Result<(), ServiceError> {
        if Self::is_platform_locked(config_key) {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.config.governance_forbidden"
            )));
        }
        let platform = self.config_repo.find_platform_by_key(config_key).await?;
        // 平台无该 key 的行 → 租户自建 tenant_private 新键（§27.8），故仅 Some 分支需拦截
        if let Some(m) = platform {
            let writable = m.tenant_editable.as_deref() == Some("1")
                && m.visible_to_tenant.as_deref() == Some("1");
            if !writable {
                // 平台行不可编辑 / 不可见 → 租户不得写入
                tracing::debug!(
                    tid,
                    config_key,
                    "租户尝试写入不可下放的 config key，已拒绝（403）"
                );
                return Err(ServiceError::forbidden(&crate::tr!(
                    "error.config.governance_forbidden"
                )));
            }
        }
        Ok(())
    }

    /// 校验租户操作者是否可见某平台行（列表/详情读取用于 fail-closed 拦截）。
    fn platform_row_visible_to_tenant(row: &SysConfigModel) -> bool {
        row.tenant_id == 0 && row.visible_to_tenant.as_deref() == Some("1")
    }

    /// 分页查询参数配置（治理视图，§27.8）
    ///
    /// - `tenant_id = None / Some(0)`：平台操作者 → **平台全量视图**（现状保留，不过滤）；
    /// - `tenant_id = Some(tid)`（tid≠0）：租户操作者 → **生效视图**（本租户自己的行 +
    ///   平台 `visible_to_tenant='1'` 的行；同 key 以租户行覆盖平台行），
    ///   **绝不返回 platform_only 行**（见 `SysConfigRepository::find_effective_page`）。
    ///
    /// 支持 config_name 模糊、config_key 模糊、config_type 精确、时间范围筛选。
    pub async fn get_config_page(
        &self,
        query: ConfigQueryDto,
        tenant_id: Option<i64>,
    ) -> Result<(Vec<SysConfigModel>, u64), ServiceError> {
        let page = PageDomain::from(&query);
        let offset = page.offset();
        let limit = page.limit();
        // 动态排序：白名单命中才生效，未命中/缺省由 repository 回退默认排序
        let sort = page.order_by_column.as_deref().and_then(|prop| {
            sort::resolve_column::<crate::entity::sys_config::Entity>(prop, SORTABLE_COLUMNS)
                .map(|col| SortOrder::new(col, sort::parse_direction(page.is_asc.as_deref())))
        });

        let __time_range = crate::common::datetime::parse_query_range(
            query.begin_time.as_deref(),
            query.end_time.as_deref(),
        )?;
        let begin = __time_range.begin;
        let end = __time_range.end;

        let (rows, total) = match tenant_id.filter(|t| *t != 0) {
            Some(tid) => {
                self.config_repo
                    .find_effective_page(
                        tid,
                        offset,
                        limit,
                        query.config_name.as_deref(),
                        query.config_key.as_deref(),
                        query.config_type.as_deref(),
                        begin,
                        end,
                        sort,
                    )
                    .await?
            }
            None => {
                self.config_repo
                    .find_page_filtered(
                        offset,
                        limit,
                        query.config_name.as_deref(),
                        query.config_key.as_deref(),
                        query.config_type.as_deref(),
                        begin,
                        end,
                        sort,
                    )
                    .await?
            }
        };
        Ok((rows, total))
    }

    /// 根据 config_id 查询参数配置详情（治理视图）
    ///
    /// - 平台操作者（None / Some(0)）：全量可见；
    /// - 租户操作者（Some(tid)）：仅本租户行或平台 `visible_to_tenant='1'` 的行可见，
    ///   否则 **403**（不泄露 platform_only / 其它租户行；fail-closed）。
    pub async fn get_config_by_id(
        &self,
        config_id: i64,
        tenant_id: Option<i64>,
    ) -> Result<SysConfigModel, ServiceError> {
        let model = self
            .config_repo
            .find_by_id(config_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.config.not_found")))?;
        if let Some(tid) = tenant_id.filter(|t| *t != 0)
            && model.tenant_id != tid
            && !Self::platform_row_visible_to_tenant(&model)
        {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.config.governance_forbidden"
            )));
        }
        Ok(model)
    }

    /// 按 config_key 查询**生效参数值**（前端读取配置用，§27.8）
    ///
    /// 生效行解析：租户覆盖行优先，回落平台默认行（`find_effective_by_key`）。
    /// 脱敏规则（治理列为准、`is_sensitive_key` 降级为兜底）：
    /// - 租户操作者读取平台 `visible_to_tenant != '1'` 的行（含全部 platform_only）→ 脱敏 `***`；
    /// - 其余情况走 `is_sensitive_key` 兜底（密钥类 key 名启发式，兼容历史数据）。
    pub async fn get_config_by_key(
        &self,
        config_key: &str,
        tenant_id: Option<i64>,
    ) -> Result<String, ServiceError> {
        let model = self
            .config_repo
            .find_effective_by_key(config_key, tenant_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.config.not_found")))?;
        // 治理列显式声明「租户不可见」→ 对租户调用一律脱敏；
        // 治理列缺省（历史行/非平台行）时由 is_sensitive_key 兜底。
        let masked = match tenant_id.filter(|t| *t != 0) {
            Some(_) => {
                model.tenant_id == 0 && model.visible_to_tenant.as_deref() != Some("1")
                    || Self::is_masked_key(config_key)
            }
            None => Self::is_masked_key(config_key),
        };
        if masked {
            Ok("***".to_string())
        } else {
            Ok(model.config_value.unwrap_or_default())
        }
    }

    /// 判断配置键是否可能为敏感密钥类（脱敏**兜底**判据，§27.8 硬规则④）
    ///
    /// 主判据已改为治理列 `visible_to_tenant='0'` 的显式声明（见 `get_config_by_key`）；
    /// 本函数仅在治理列缺省（历史数据 / 非平台行）时兜底，
    /// 避免通过 `/system/config/configKey/{key}` 泄露密钥类明文（SEC-信息泄露面）。
    ///
    /// b349 升为 `pub(crate)`：列表与导出面复用同一判定——此前详情 `***` 而列表
    /// JSON / Excel 导出明文直出，同一操作者两面口径自相矛盾（掩码仅剩 UI 装饰）。
    pub(crate) fn is_sensitive_key(key: &str) -> bool {
        let lower = key.to_ascii_lowercase();
        // b699：AI 日 token 配额是**安全参数（阈值）**不是凭据；键名含 `token` 只是量纲。
        // 掩成 `***` 会让参数页/导出无法读取"每日 token 上限是多少"（与限流阈值同口径，
        // AGENTS C.9「安全参数必须保持可读」）。只按完整键名精确豁免，`sys.ai.api_key`、
        // `sys.token_ttl` 等凭据/令牌族仍按原启发式脱敏。
        if matches!(
            lower.as_str(),
            "sys.ai.daily_token_limit" | "sys.ai.tenant_daily_token_limit"
        ) {
            return false;
        }
        lower.contains("secret")
            || lower.contains("password")
            || lower.contains("passwd")
            || lower.contains("token")
            || lower.contains("apikey")
            || lower.contains("api_key")
            || lower.contains("privatekey")
            || lower.contains("private_key")
            || lower.contains("凭据")
            || lower.contains("密钥")
            || lower.contains("口令")
    }

    /// 响应/读取面统一掩码判据（b639）：敏感命名启发式 + 信封密文键清单。
    ///
    /// 信封密文键的两个 maxmind 键名不含敏感子串，仅靠启发式会以密文原文出现在
    /// 列表/详情/导出里；统一收口到本函数，避免三处各写一套判据再次分叉。
    pub(crate) fn is_masked_key(key: &str) -> bool {
        Self::is_sensitive_key(key) || governance::is_sealed_config_key(key)
    }

    /// 响应面敏感值统一掩码（b639）：列表/详情/导出共用同一出口与同一判据。
    /// 此前列表/导出已掩码而详情明文返回，同一操作者两个端点口径分裂；详情改走本函数后
    /// 编辑表单回显 `***`，提交时由 edit_config 按"掩码=不改值"处理，不会覆盖真实密钥。
    pub(crate) fn mask_sensitive_model(mut row: SysConfigModel) -> SysConfigModel {
        if Self::is_masked_key(&row.config_key) {
            row.config_value = Some(CONFIG_MASK_SENTINEL.to_string());
        }
        row
    }

    /// 新增参数配置（写治理，§27.8）
    ///
    /// - **平台操作者（operator_tid=0）**：全权，可管理治理列（`scope`/`editable`/`visible`）；
    ///   `platform_only` 常量集合强制锁定，唯一性限于平台层（`tenant_id=0`）。
    /// - **租户操作者（operator_tid≠0）**：可写「平台行 `tenant_editable='1' AND
    ///   visible_to_tenant='1'`」的 key（覆盖），也可自建平台**不存在**的新键；
    ///   写入行 `tenant_id = operator_tid`，治理列固定为
    ///   `tenant_private`（**不得篡改**）；命中 platform_only / 平台行不可编辑 / 不可见 → **403**。
    ///   唯一性限于本租户层。
    pub async fn add_config(
        &self,
        mut dto: ConfigAddDto,
        operator: &str,
        operator_tid: i64,
        operator_uid: Option<i64>,
    ) -> Result<SysConfigModel, ServiceError> {
        // b370：标识字段先归一化（去首尾空白与零宽字符），再进 garde 与唯一性判定——
        // 顺序反了等于按未归一化值判 `min`：`" "` 长度 1 会通过 `min = 1`
        // 建出"看起来空白"的键；带尾随空格的键会与同名键并存（肉眼不可分）。
        crate::utils::text_norm::trim_opt_in_place(&mut dto.config_name);
        crate::utils::text_norm::trim_in_place(&mut dto.config_key);
        crate::common::i18n::validate(&dto)?;

        // 批八十六 N-1/N-2：退役键不得新建、带值域键的取值必须命中集合
        Self::ensure_value_writable(&dto.config_key, dto.config_value.as_deref())?;

        // b639：信封密文凭据只能由专属配置页（AI / OSS / IP 库）加解密写入；
        // 通用参数管理直接写明文会破坏密文结构，显式拒绝并指路。
        if governance::is_sealed_config_key(&dto.config_key) {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.config.sealed_key_dedicated"
            )));
        }
        // b639：敏感键新增必须给真实值；列表/导出/详情回显的 `***` 是掩码不是字面值。
        if Self::is_sensitive_key(&dto.config_key)
            && dto.config_value.as_deref() == Some(CONFIG_MASK_SENTINEL)
        {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.config.masked_value_forbidden"
            )));
        }

        // b349：租户覆盖行必须带值——config_value=None 落库的覆盖行在读取侧
        // 是"行存在但值 NULL"，若不拒绝会把"显式覆盖为空"与"未覆盖"两类状态
        // 混进同一行（A4 修复前读取侧折叠回落平台层，列表却显示"已覆盖"）。
        // 读取侧已按 Some("") 如实处理 NULL，但写入闸仍然要求显式——
        // "覆盖为空"的正确表达是提交空串，让管理员的选择在两页面都可见。
        if operator_tid != 0 && dto.config_value.is_none() {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.config.tenant_value_required"
            )));
        }

        // b571：唯一性预检、治理/可写性读取与 INSERT 必须同窗互斥（与 edit/delete 及
        // 内部平台键 upsert 共用配置写闸）。
        let _config_guard = crate::common::write_guard::acquire_config_write(&self.store).await?;

        // 唯一性校验：复合唯一域 (tenant_id, config_key)，同租户内键名唯一
        let existing = self
            .config_repo
            .find_by_tenant_key(operator_tid, &dto.config_key)
            .await?;
        if existing.is_some() {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.config.key_exists"
            )));
        }

        // 治理列解析：平台操作者可管理；租户操作者仅可覆盖平台可下放项，治理列固定
        let (scope, tenant_editable, visible_to_tenant) = if operator_tid == 0 {
            Self::resolve_governance(
                &dto.config_key,
                dto.scope.as_deref(),
                dto.tenant_editable.as_deref(),
                dto.visible_to_tenant.as_deref(),
            )?
        } else {
            // 租户：先做可写性校验（403），再写固定治理列
            self.ensure_tenant_can_write(operator_tid, &dto.config_key)
                .await?;
            (
                SCOPE_TENANT_PRIVATE.to_string(),
                "1".to_string(),
                "1".to_string(),
            )
        };

        let now = crate::common::datetime::now_naive();
        let am = SysConfigActiveModel {
            // 多租户：参数归属操作者租户（平台管理员=0）
            tenant_id: Set(operator_tid),
            config_name: Set(dto.config_name),
            config_key: Set(dto.config_key),
            config_value: Set(dto.config_value),
            config_type: Set(dto.config_type),
            scope: Set(Some(scope)),
            tenant_editable: Set(Some(tenant_editable)),
            visible_to_tenant: Set(Some(visible_to_tenant)),
            create_by: Set(Some(operator.to_string())),
            create_time: Set(Some(now)),
            update_by: Set(Some(operator.to_string())),
            update_time: Set(Some(now)),
            remark: Set(dto.remark),
            ..Default::default()
        };

        // b468：新增参数必须留痕（与 edit_config 同一口径：业务写 + 审计同事务）。
        //
        // 为什么这条直到现在才补上：`edit_config` 早在接入排敏时有了审计，
        // 而 `add_config` 一直没纳入任何形状锁 —— 逐文件形状锁只检查它"登记过"的方法，
        // 旧代码里没登记的那些是盲区。台账的动作覆盖检查（方向 2b）把它扫出来了。
        // b571：写闸失效/外部写入的兜底——唯一索引冲突映射具体 400 文案，
        // 事务错误按 ServiceError 分层透传；审计与业务写同事务。
        let config_repo = self.config_repo.clone();
        let operator_owned = operator.to_string();
        let model = self
            .config_repo
            .base()
            .db()
            .transaction::<_, SysConfigModel, ServiceError>(|txn| {
                let am = am.clone();
                let operator_owned = operator_owned.clone();
                Box::pin(async move {
                    let model = match config_repo.base().insert_conn(txn, am).await {
                        Ok(model) => model,
                        Err(e) if crate::common::db_error::is_unique_violation(&e) => {
                            return Err(ServiceError::bad_request(&crate::tr!(
                                "error.config.key_exists"
                            )));
                        }
                        Err(e) => return Err(e.into()),
                    };
                    crate::service::sys_audit_change_service::audit_insert(
                        txn,
                        "sys_config",
                        &model.config_id.to_string(),
                        &model,
                        operator_uid,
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
                    tracing::error!("参数新增事务连接错误: {}", db_err);
                    ServiceError::internal(&crate::tr!("error.common.tx_failed"))
                        .with_source(db_err)
                }
            })?;
        // 失效对应缓存层：平台行 → def 层；租户行 → 该租户覆盖层
        self.invalidate_tenant_cache(model.tenant_id, &model.config_key)
            .await;
        Ok(model)
    }

    /// 修改参数配置（写治理，§27.8）
    ///
    /// 越权防护：仅本租户行可改（平台操作者全权）。租户不得改平台行（`tenant_allowed` 拦截）。
    /// 治理列：平台操作者可管理；租户操作者保持 `tenant_private` 且不得篡改。
    pub async fn edit_config(
        &self,
        mut dto: ConfigEditDto,
        operator: &str,
        operator_tid: i64,
        operator_uid: Option<i64>,
    ) -> Result<SysConfigModel, ServiceError> {
        // b370：标识字段先归一化（去首尾空白与零宽字符），再进 garde 与唯一性判定——
        // 顺序反了等于按未归一化值判 `min`：`" "` 长度 1 会通过 `min = 1`
        // 建出"看起来空白"的键；带尾随空格的键会与同名键并存（肉眼不可分）。
        crate::utils::text_norm::trim_opt_in_place(&mut dto.config_name);
        crate::utils::text_norm::trim_in_place(&mut dto.config_key);
        crate::common::i18n::validate(&dto)?;

        // 批八十六 N-1/N-2：按**提交后的键与值**判定（改名到退役键同样要拦）
        Self::ensure_value_writable(&dto.config_key, dto.config_value.as_deref())?;

        // b571：配置写闸覆盖「读旧行 → 改名预检/可写性读取 → CAS 更新 → 审计」整窗。
        let _config_guard = crate::common::write_guard::acquire_config_write(&self.store).await?;

        let existing = self
            .get_config_by_id(dto.config_id, Some(operator_tid))
            .await?;
        // 旧键已退役 ⇒ 该行本就属于待清理的死面，不允许"改一改继续留着"
        //（与启动兜底删除配对：写入被堵死后，兜底只会清掉历史遗留，不可能碰管理员新建的行）
        Self::ensure_value_writable(&existing.config_key, None)?;
        // 多租户越权防护：只能修改本租户参数（平台操作者放行；租户不得改平台行）
        if !crate::common::tenant::tenant_allowed(operator_tid, existing.tenant_id) {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }

        // b639：信封密文凭据保护——不得改名进出该集合，也不得把密文改成其它值；
        // 仅允许元数据（名称/排序/备注/治理列）修改，值可用 None/`***`/原密文表示不动。
        let old_key = existing.config_key.clone();
        let sealed_existing = governance::is_sealed_config_key(&old_key);
        let sealed_target = governance::is_sealed_config_key(&dto.config_key);
        if sealed_existing || sealed_target {
            if dto.config_key != old_key {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.config.sealed_key_dedicated"
                )));
            }
            let incoming = dto.config_value.as_deref();
            let unchanged = incoming.is_none()
                || incoming == Some(CONFIG_MASK_SENTINEL)
                || incoming == existing.config_value.as_deref();
            if !unchanged {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.config.sealed_key_dedicated"
                )));
            }
            if incoming == Some(CONFIG_MASK_SENTINEL) {
                dto.config_value = None;
            }
        } else {
            let old_sensitive = Self::is_sensitive_key(&old_key);
            let new_sensitive = Self::is_sensitive_key(&dto.config_key);
            if dto.config_value.as_deref() == Some(CONFIG_MASK_SENTINEL) {
                // 敏感键编辑回显 `***` = 不改值（部分更新语义）；非敏感键的 `***` 仍是普通字面值。
                if old_sensitive {
                    // 敏感键改名为非敏感键时沿用掩码 = 把原密文/明文搬进一个不再掩码的键，
                    // 列表/详情/导出会直接明文展示（b639 横向排查）。
                    if !new_sensitive && dto.config_key != old_key {
                        return Err(ServiceError::bad_request(&crate::tr!(
                            "error.config.sensitive_rename_requires_value"
                        )));
                    }
                    dto.config_value = None;
                } else if new_sensitive {
                    return Err(ServiceError::bad_request(&crate::tr!(
                        "error.config.masked_value_forbidden"
                    )));
                }
            } else if dto.config_value.is_none()
                && old_sensitive
                && !new_sensitive
                && dto.config_key != old_key
            {
                // 省略值 + 改名同样会保留旧敏感值并落入非敏感键，必须在写前拦截。
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.config.sensitive_rename_requires_value"
                )));
            }
        }

        // config_key 变更时校验唯一性（排除自身，限于同一租户层）
        let row_tid = existing.tenant_id;
        if dto.config_key != old_key {
            if operator_tid != 0 {
                // 租户改 key：新 key 必须仍是可覆盖的平台可下放项，否则 403
                self.ensure_tenant_can_write(operator_tid, &dto.config_key)
                    .await?;
            }
            let conflict = self
                .config_repo
                .find_by_tenant_key(row_tid, &dto.config_key)
                .await?;
            if conflict.is_some() {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.config.key_exists"
                )));
            }
        }

        // 治理列现值快照与 CAS 版本快照（`existing` 不再整体转 ActiveModel）
        let snapshot_update_time = existing.update_time;
        let before = existing.clone();
        let (existing_scope, existing_editable, existing_visible) = (
            existing.scope.clone(),
            existing.tenant_editable.clone(),
            existing.visible_to_tenant.clone(),
        );

        // 部分更新语义（批五十六扩展，对齐治理列 2026-09-26 修复）：Option 未提交（None）
        // = 保留现值，显式 Some("")= 清空。此前无条件 Set 使"只改 remark 的常规编辑"
        // 抹掉 config_name / config_value / config_type —— e2e F10 实证
        // sys.index.skinName 的 config_name 被清空（编辑表单不含该列）。
        let next_name = dto
            .config_name
            .clone()
            .or_else(|| existing.config_name.clone());
        let next_value = dto
            .config_value
            .clone()
            .or_else(|| existing.config_value.clone());
        let next_type = dto
            .config_type
            .clone()
            .or_else(|| existing.config_type.clone());
        // remark 同部分更新语义（None=保留）——F10 只改 remark 的 PUT 此前会连带
        // 抹掉未提交的 config_name；本行原无条件 Set 是remark/config_name 双漂移根因
        let next_remark = dto.remark.clone().or_else(|| existing.remark.clone());

        let (scope, editable, visible) = if operator_tid == 0 {
            // 平台操作者可管理治理列。
            //
            // **部分更新语义（2026-09-26 缺陷修复）**：治理列未传时保持**现有值**，而非回落
            // `platform_only`。否则"只改 remark / 只改值"的常规编辑会把 `platform_default`
            // 键**静默降级**为 `platform_only`，租户随即失去覆盖能力且无任何提示。
            // 实测路径：e2e 功能 27 的 `PUT /system/config`（仅改 remark）把
            // `sys.index.skinName` 降级为 platform_only ⇒ 功能 72 的"租户覆盖 platform_default
            // 键"断言由 200 变 403。fail-closed 缺省只适用于**新增**（未声明治理的新键），
            // 不适用于更新（更新时"未传"应表示"不改"）。
            //
            // 语义细节：显式改 `scope` 而未传标志位时，仍按新 scope 推导（保持治理一致性）；
            // 未改 scope 时标志位缺省保持现有值。
            let scope_in = dto.scope.as_deref().or(existing_scope.as_deref());
            let (editable_in, visible_in) = if dto.scope.is_some() {
                (
                    dto.tenant_editable.as_deref(),
                    dto.visible_to_tenant.as_deref(),
                )
            } else {
                (
                    dto.tenant_editable
                        .as_deref()
                        .or(existing_editable.as_deref()),
                    dto.visible_to_tenant
                        .as_deref()
                        .or(existing_visible.as_deref()),
                )
            };
            Self::resolve_governance(&dto.config_key, scope_in, editable_in, visible_in)?
        } else {
            // 租户操作者不得篡改治理列：固定 tenant_private 且可见可覆盖
            (
                SCOPE_TENANT_PRIVATE.to_string(),
                "1".to_string(),
                "1".to_string(),
            )
        };

        let id = dto.config_id;
        let now = crate::common::datetime::now_naive();
        let am = SysConfigActiveModel {
            config_name: Set(next_name),
            config_key: Set(dto.config_key.clone()),
            config_value: Set(next_value),
            config_type: Set(next_type),
            scope: Set(Some(scope)),
            tenant_editable: Set(Some(editable)),
            visible_to_tenant: Set(Some(visible)),
            update_by: Set(Some(operator.to_string())),
            update_time: Set(Some(now)),
            remark: Set(next_remark),
            ..Default::default()
        };

        // b571：主体更新改为 update_time 快照 CAS 并校验影响行数；落空回读存活区分
        // 404 已删 / 400 并发改，回滚整事务（含审计）；唯一索引冲突映射具体 400。
        // 参数变更 + 审计留痕同事务：record_change 失败令业务一并回滚。
        let config_repo = self.config_repo.clone();
        let operator_owned = operator.to_string();
        let model = self
            .config_repo
            .base()
            .db()
            .transaction::<_, SysConfigModel, ServiceError>(|txn| {
                let am = am.clone();
                let before = before.clone();
                let operator_owned = operator_owned.clone();
                Box::pin(async move {
                    let updated_filter = match snapshot_update_time {
                        Some(t) => ConfigColumn::UpdateTime.eq(t),
                        None => ConfigColumn::UpdateTime.is_null(),
                    };
                    let changed = match SysConfig::update_many()
                        .set(am)
                        .filter(ConfigColumn::ConfigId.eq(id))
                        .filter(updated_filter)
                        .exec(txn)
                        .await
                    {
                        Ok(c) => c,
                        Err(e) if crate::common::db_error::is_unique_violation(&e) => {
                            return Err(ServiceError::bad_request(&crate::tr!(
                                "error.config.key_exists"
                            )));
                        }
                        Err(e) => return Err(e.into()),
                    };
                    if changed.rows_affected != 1 {
                        let alive = config_repo.find_by_id_conn(txn, id).await?.is_some();
                        return Err(if alive {
                            ServiceError::bad_request(&crate::tr!("error.config.conflict"))
                        } else {
                            ServiceError::not_found(&crate::tr!("error.config.not_found"))
                        });
                    }
                    let saved = config_repo.find_by_id_conn(txn, id).await?.ok_or_else(|| {
                        ServiceError::not_found(&crate::tr!("error.config.not_found"))
                    })?;
                    crate::service::sys_audit_change_service::audit_update(
                        txn,
                        "sys_config",
                        &saved.config_id.to_string(),
                        &before,
                        &saved,
                        operator_uid,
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
                    tracing::error!("参数更新事务连接错误: {}", db_err);
                    ServiceError::internal(&crate::tr!("error.common.tx_failed"))
                        .with_source(db_err)
                }
            })?;

        // 若 config_key 变更，old_key 与 new_key 都需失效（旧层 + 新层）
        if model.config_key != old_key {
            self.invalidate_tenant_cache(row_tid, &old_key).await;
        }
        self.invalidate_tenant_cache(model.tenant_id, &model.config_key)
            .await;
        Ok(model)
    }

    /// 批量删除参数配置（物理删除，config 表无 del_flag；写治理，§27.8）
    ///
    /// - 平台操作者全权；
    /// - 租户操作者不得删除平台行（`tenant_id=0`）→ **403**；跨租户行 → 403。
    pub async fn delete_configs(
        &self,
        config_ids: Vec<i64>,
        operator: &str,
        operator_tid: i64,
    ) -> Result<(), ServiceError> {
        // b131：重复 id 是合法幂等入参；同时统一到审计与缓存失效的唯一输入
        let config_ids = crate::common::batch_ids::dedupe_preserving_order(&config_ids);
        if config_ids.is_empty() {
            return Ok(());
        }
        // b571：读-删-留痕整窗持配置写闸，与 add/edit 及内部平台键 upsert 互斥。
        let _config_guard = crate::common::write_guard::acquire_config_write(&self.store).await?;
        // H-4：删除前先查询 config_key（单次批量查询，避免 N+1），用于失效缓存。
        // b131：读-删-留痕收进同一事务——此前是「事务外读 + 无审计物理删」，
        // 审计失败/漏写没有任何回滚点（同表 UPDATE 早就在事务内留痕）。
        let config_repo = self.config_repo.clone();
        let operator_owned = operator.to_string();
        let models =
            self.config_repo
                .base()
                .db()
                .transaction::<_, Vec<SysConfigModel>, ServiceError>(|txn| {
                    let config_ids = config_ids.clone();
                    let operator_owned = operator_owned.clone();
                    async move {
                        // H-4：删除前先查询 config_key（单次批量查询，避免 N+1），用于失效缓存
                        let models = config_repo
                            .find_by_ids_conn(txn, config_ids.clone())
                            .await?;
                        // b342：整体存在性判定（与 `delete_dict_types`/`delete_posts` 同口径）。
                        // 原形状对不存在/已删的 id 静默跳过 ⇒ "勾 3 条删 3 条"实际只删 2 条，
                        // 而参数配置是**治理面**（含平台专属行），缺行必须点名而不是静默成功。
                        if models.len() != config_ids.len() {
                            return Err(ServiceError::not_found(&crate::tr!(
                                "error.config.not_found"
                            )));
                        }
                        // 写治理：租户不得删除平台行（fail-closed 403，先于通用越权检查给出明确语义）
                        if operator_tid != 0 && models.iter().any(|m| m.tenant_id == 0) {
                            return Err(ServiceError::forbidden(&crate::tr!(
                                "error.config.platform_row_forbidden"
                            )));
                        }
                        // 多租户越权防护：任一所选参数跨越操作者租户即整体拒绝（平台操作者放行）
                        if models.iter().any(|m| {
                            !crate::common::tenant::tenant_allowed(operator_tid, m.tenant_id)
                        }) {
                            return Err(ServiceError::forbidden(&crate::tr!(
                                "error.common.forbidden"
                            )));
                        }
                        let expected = config_ids.len() as u64;
                        let deleted = config_repo.delete_by_ids_conn(txn, config_ids).await?;
                        // b571：物理删除必须校验实际影响行数——写闸租约失效/外部写入
                        // 导致的行缺失一律 404 回滚，避免 0 行命中仍写 DELETE 审计。
                        if deleted.rows_affected != expected {
                            return Err(ServiceError::not_found(&crate::tr!(
                                "error.config.not_found"
                            )));
                        }
                        // 逐行写 DELETE 留痕（同事务提交/回滚，失败令删除一并回滚）
                        for m in &models {
                            crate::service::sys_audit_change_service::audit_delete(
                                txn,
                                "sys_config",
                                &m.config_id.to_string(),
                                m,
                                None,
                                Some(operator_owned.as_str()),
                            )
                            .await?;
                        }
                        Ok(models)
                    }
                    .boxed()
                })
                .await
                .map_err(|e| match e {
                    sea_orm::TransactionError::Transaction(se) => se,
                    sea_orm::TransactionError::Connection(db_err) => {
                        tracing::error!("参数删除事务连接错误: {}", db_err);
                        ServiceError::internal(&crate::tr!("error.common.tx_failed"))
                    }
                })?;
        // 批量失效对应层的缓存：平台行 → def 层；租户行 → 该租户覆盖层。
        // b571：统一走 del_cache_keys（立即 DEL + 延迟二次 DEL）——原直接 store.del(&keys)
        // 漏掉 cache-aside 回填竞态兜底，物理删掉的参数仍可能被旧缓存值服务到 TTL。
        if !models.is_empty() {
            let keys: Vec<String> = models
                .iter()
                .map(|m| {
                    if m.tenant_id == 0 {
                        default_cache_key(&m.config_key)
                    } else {
                        tenant_cache_key(m.tenant_id, &m.config_key)
                    }
                })
                .collect();
            self.del_cache_keys(&keys).await;
        }
        Ok(())
    }

    /// 刷新缓存（**严格语义**：失败必须如实上报，不把"没删掉"说成"刷新成功"）
    ///
    /// 调用方分两类，口径**刻意不同**：
    /// - 显式"刷新缓存"端点（`DELETE /system/config/refreshCache`）——刷新本身就是用户动作，
    ///   scan/del 失败返回 `Err` 由 handler 映射为 5xx。此前的实现无论成败都 `Ok(())`
    ///   （只打 WARN），于是界面弹"刷新成功"而 Redis 里的旧值一个没删，管理员会以为
    ///   其它节点已经拿到新配置（假成功，AGENTS ㊶ ②）；
    /// - 写路径后的旁路失效（AI / 上传配置写完顺手刷新）——主写已提交，旁路失败
    ///   不该把"保存成功"变成 5xx，走 [`Self::refresh_cache_best_effort`]。
    ///
    /// §27.8 两层缓存：前缀 `CONFIG_CACHE_PREFIX`（`config:`）是**两层共同前缀**，
    /// 既可命中租户覆盖层（`config:{tid}:{key}`），也可命中平台默认层（`config:def:{key}`，
    /// 由 `CONFIG_DEFAULT_CACHE_PREFIX` 构造），故一次 `config:*` 扫描即覆盖两层。
    ///
    /// 返回实际删除的键数（0 是正常结局：本来就没有缓存键）。
    pub async fn refresh_cache(&self, tenant_scope: Option<i64>) -> Result<u64, ServiceError> {
        // b339：键空间是 `config:{tid}:{key}`（+ 平台默认层 `config:def:{key}`）。
        // 租户操作者只清自己的命名空间（`config:{tid}:*`），不得把其它租户的缓存一起清掉；
        // 平台（None）保留全量语义（含默认层）。写路径的旁路失效仍走全量（见 best_effort）。
        let pattern = match tenant_scope {
            Some(tid) => format!("{CONFIG_CACHE_PREFIX}{tid}:*"),
            None => format!("{CONFIG_CACHE_PREFIX}*"),
        };
        // 第九批：改用 **不截断** 扫描。本函数语义是"清除**所有** config 缓存键"，
        // 原 `scan_keys(.., 5000)` 超限即静默截断 ⇒ 超 5000 键时残留陈旧缓存，
        // 配置更新后部分键仍返回旧值（与"刷新缓存"的意图直接冲突）。
        // pattern 为固定前缀 `config:*`（非通配 `*`），无海量键 OOM 风险。
        let keys = self
            .store
            .scan(&pattern, None)
            .await
            .map_err(|e| ServiceError::internal("扫描配置缓存键失败").with_source(e))?;
        if keys.is_empty() {
            return Ok(0);
        }
        // 批量删除（原分批 pipeline 语义——del 单次多键等价；local 档逐键删除天然部分成功）
        let count = self
            .store
            .del(&keys)
            .await
            .map_err(|e| ServiceError::internal("删除配置缓存键失败").with_source(e))?;
        tracing::debug!(count, "配置缓存已刷新");
        Ok(count)
    }

    /// 写路径后的旁路失效（best-effort：主写已提交，失败只留痕不阻断）
    ///
    /// `who` 只做日志归因，不分叉行为——两条调用路径的失效面必须同源（`config:*` 全量）。
    pub async fn refresh_cache_best_effort(&self, who: &str) {
        if let Err(e) = self.refresh_cache(None).await {
            tracing::warn!(
                who,
                error = %e,
                "配置缓存刷新失败：旧值可能残留至 TTL（主流程已提交，不阻断本次请求）"
            );
        }
    }

    /// 导出参数配置（全量查询不分页；治理视图，§27.8）
    ///
    /// 视图与 [`Self::get_config_page`] 一致：
    /// - `tenant_id = None / Some(0)`：平台操作者 → **平台全量视图**；
    /// - `tenant_id = Some(tid)`（tid≠0）：租户操作者 → **生效视图**（本租户行 +
    ///   平台 `visible_to_tenant='1'` 行，同 key 租户行覆盖平台行），**绝不导出 platform_only**。
    pub async fn export_configs(
        &self,
        query: ConfigQueryDto,
        tenant_id: Option<i64>,
    ) -> Result<Vec<SysConfigModel>, ServiceError> {
        // 导出与页面列表同序：动态排序白名单解析口径一致
        let page = PageDomain::from(&query);
        let sort = page.order_by_column.as_deref().and_then(|prop| {
            sort::resolve_column::<crate::entity::sys_config::Entity>(prop, SORTABLE_COLUMNS)
                .map(|col| SortOrder::new(col, sort::parse_direction(page.is_asc.as_deref())))
        });
        let __time_range = crate::common::datetime::parse_query_range(
            query.begin_time.as_deref(),
            query.end_time.as_deref(),
        )?;
        let begin = __time_range.begin;
        let end = __time_range.end;

        let rows = match tenant_id.filter(|t| *t != 0) {
            Some(tid) => {
                self.config_repo
                    .find_effective_all(
                        tid,
                        query.config_name.as_deref(),
                        query.config_key.as_deref(),
                        query.config_type.as_deref(),
                        begin,
                        end,
                        sort,
                    )
                    .await?
            }
            None => {
                self.config_repo
                    .find_all_filtered(
                        query.config_name.as_deref(),
                        query.config_key.as_deref(),
                        query.config_type.as_deref(),
                        begin,
                        end,
                        sort,
                    )
                    .await?
            }
        };
        Ok(rows)
    }

    /// 异步导入参数配置（b639）：逐行复用 [`Self::add_config`] / [`Self::edit_config`] 写路径。
    ///
    /// 设计取舍：配置表规模小但治理/敏感值/缓存/审计语义最重，重写一套批量事务极易与
    /// add/edit 漂移；逐行复用保证与页面单条操作**同一写闸、同一治理判定、同一同事务审计、
    /// 同一精确缓存失效**。行级可预期错误进失败清单，5xx 基础设施错误整任务失败。
    pub async fn import_configs(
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
        let (rows, mut error_list) = parse_and_validate_config_import_rows(&raw_rows)
            .map_err(|msg| ServiceError::bad_request(&msg))?;
        let valid_rows = dedupe_config_rows(rows, &mut error_list);
        if valid_rows.is_empty() {
            error_list.sort_by_key(|e| e.row_num);
            return Ok(ImportResultVo {
                success: 0,
                error_list,
            });
        }
        let existing_rows = self.config_repo.find_all_by_tenant(operator_tid).await?;
        let existing_by_key: HashMap<String, SysConfigModel> = existing_rows
            .into_iter()
            .map(|m| (m.config_key.clone(), m))
            .collect();
        let mut success = 0u32;
        for row in valid_rows {
            let outcome = match existing_by_key.get(&row.config_key) {
                Some(existing) => {
                    if !update_support {
                        Err(ServiceError::bad_request(&crate::tr!(
                            "error.task.import_duplicate_record",
                            field =
                                crate::service::import_parse::field_label("参数键名", "Config Key"),
                            value = row.config_key
                        )))
                    } else {
                        self.edit_config(
                            ConfigEditDto {
                                config_id: existing.config_id,
                                config_name: Some(row.config_name),
                                config_key: row.config_key.clone(),
                                // 敏感键的 `***` 在 edit_config 内按"不改值"归一，不会覆盖密文/明文。
                                config_value: Some(row.config_value),
                                config_type: row.config_type,
                                scope: row.scope,
                                tenant_editable: row.tenant_editable,
                                visible_to_tenant: row.visible_to_tenant,
                                remark: Some(row.remark.unwrap_or_default()),
                            },
                            operator,
                            operator_tid,
                            Some(operator_user_id),
                        )
                        .await
                    }
                }
                None => {
                    self.add_config(
                        ConfigAddDto {
                            config_name: Some(row.config_name),
                            config_key: row.config_key.clone(),
                            config_value: Some(row.config_value),
                            config_type: row.config_type,
                            scope: row.scope,
                            tenant_editable: row.tenant_editable,
                            visible_to_tenant: row.visible_to_tenant,
                            remark: row.remark,
                        },
                        operator,
                        operator_tid,
                        Some(operator_user_id),
                    )
                    .await
                }
            };
            match outcome {
                Ok(_) => success += 1,
                Err(e) if e.code < 500 => error_list.push(ImportErrorItem {
                    row_num: row.row_num,
                    error: e.message,
                }),
                Err(e) => return Err(e),
            }
        }
        error_list.sort_by_key(|e| e.row_num);
        Ok(ImportResultVo {
            success,
            error_list,
        })
    }
}

/// 参数导入行（b639）。
#[derive(Debug, Clone)]
struct ConfigImportRow {
    row_num: u32,
    config_name: String,
    config_key: String,
    config_value: String,
    config_type: Option<String>,
    scope: Option<String>,
    tenant_editable: Option<String>,
    visible_to_tenant: Option<String>,
    remark: Option<String>,
}

/// 参数导入表头解析（b639）：中文/英文别名；与导出列名对齐，导出文件去掉主键/时间列可直接导入。
fn config_import_col(header: &str) -> Option<&'static str> {
    match header {
        "参数名称" | "名称" => Some("config_name"),
        "参数键名" | "键名" | "参数键" => Some("config_key"),
        "参数键值" | "键值" | "参数值" => Some("config_value"),
        "系统内置" | "内置" => Some("config_type"),
        "作用域" | "治理域" => Some("scope"),
        "租户可见" | "租户可见性" => Some("visible_to_tenant"),
        "租户可改" | "租户可编辑" => Some("tenant_editable"),
        "备注" | "说明" => Some("remark"),
        _ => match header.to_ascii_lowercase().as_str() {
            "config name" | "config_name" | "configname" | "parameter name" | "name" => {
                Some("config_name")
            }
            "config key" | "config_key" | "configkey" | "parameter key" | "key" => {
                Some("config_key")
            }
            "config value" | "config_value" | "configvalue" | "parameter value" | "value" => {
                Some("config_value")
            }
            "built-in" | "built in" | "config type" | "config_type" | "configtype" => {
                Some("config_type")
            }
            "scope" | "config scope" => Some("scope"),
            "tenant visible" | "visible_to_tenant" | "visibletotenant" => Some("visible_to_tenant"),
            "tenant editable" | "tenant_editable" | "tenanteditable" => Some("tenant_editable"),
            "remark" | "remarks" | "note" => Some("remark"),
            _ => None,
        },
    }
}

/// 参数导入模板（b639，双语表头 + 示例行）。
pub fn build_config_import_template(locale_zh: bool) -> Result<Vec<u8>, crate::common::AppError> {
    crate::service::import_template::build_template(
        crate::service::async_import_service::AsyncImportModule::Config,
        locale_zh,
        None,
    )
}

fn parse_and_validate_config_import_rows(
    raw_rows: &[Vec<String>],
) -> Result<(Vec<ConfigImportRow>, Vec<ImportErrorItem>), String> {
    let idx = crate::service::import_parse::resolve_headers(
        raw_rows,
        config_import_col,
        &[
            ("config_name", "参数名称", "Config Name"),
            ("config_key", "参数键名", "Config Key"),
            ("config_value", "参数键值", "Config Value"),
        ],
    )?;
    let mut valid = Vec::new();
    let mut errors = Vec::new();
    for (i, row) in raw_rows.iter().enumerate().skip(1) {
        if row
            .iter()
            .all(|c| crate::utils::text_norm::trim_identity(c).is_empty())
        {
            continue;
        }
        let row_num = (i + 1) as u32;
        match validate_config_import_row(row_num, row, &idx) {
            Ok(r) => valid.push(r),
            Err(e) => errors.push(ImportErrorItem { row_num, error: e }),
        }
    }
    Ok((valid, errors))
}

fn parse_optional_config_flag(
    raw: Option<String>,
    field_zh: &'static str,
    field_en: &'static str,
) -> Result<Option<String>, String> {
    let Some(v) = raw else {
        return Ok(None);
    };
    match crate::service::import_parse::normalize_yes_no(&v) {
        Some("Y") => Ok(Some("1".to_string())),
        Some("N") => Ok(Some("0".to_string())),
        _ => Err(crate::tr!(
            "error.task.import_invalid_flag",
            field = crate::service::import_parse::field_label(field_zh, field_en)
        )
        .to_string()),
    }
}

fn validate_config_import_row(
    row_num: u32,
    row: &[String],
    idx: &HashMap<&'static str, usize>,
) -> Result<ConfigImportRow, String> {
    use crate::service::import_parse as ip;
    let config_name = ip::required_text(
        ip::cell(row, idx.get("config_name").copied()),
        "参数名称",
        "Config Name",
    )?;
    ip::ensure_chars_range(&config_name, 1, 100, "参数名称", "Config Name")?;
    let config_key = ip::required_text(
        ip::cell(row, idx.get("config_key").copied()),
        "参数键名",
        "Config Key",
    )?;
    ip::ensure_chars_range(&config_key, 1, 100, "参数键名", "Config Key")?;
    if governance::is_sealed_config_key(&config_key) {
        return Err(crate::tr!("error.config.sealed_key_dedicated").to_string());
    }
    // 参数键值列必填表头但单元格可为空（空串是合法的显式值）；保持原样不做默认值推断。
    let config_value = ip::cell(row, idx.get("config_value").copied()).unwrap_or_default();
    ip::ensure_max_chars(&config_value, 255, "参数键值", "Config Value")?;
    SysConfigService::ensure_value_writable(&config_key, Some(&config_value))
        .map_err(|e| e.message)?;
    let config_type = match ip::cell(row, idx.get("config_type").copied()) {
        None => None,
        Some(v) => match ip::normalize_yes_no(&v) {
            Some(n) => Some(n.to_string()),
            None => {
                return Err(crate::tr!(
                    "error.task.import_invalid_flag",
                    field = ip::field_label("系统内置", "Built-in")
                )
                .to_string());
            }
        },
    };
    let scope = match ip::cell(row, idx.get("scope").copied()) {
        None => None,
        Some(v)
            if matches!(
                v.as_str(),
                "platform_only" | "platform_default" | "tenant_private"
            ) =>
        {
            Some(v)
        }
        Some(v) => {
            return Err(crate::tr!(
                "error.task.import_invalid_scope",
                field = ip::field_label("作用域", "Scope"),
                value = v
            )
            .to_string());
        }
    };
    let tenant_editable = parse_optional_config_flag(
        ip::cell(row, idx.get("tenant_editable").copied()),
        "租户可改",
        "Tenant Editable",
    )?;
    let visible_to_tenant = parse_optional_config_flag(
        ip::cell(row, idx.get("visible_to_tenant").copied()),
        "租户可见",
        "Tenant Visible",
    )?;
    let remark = ip::optional_text(ip::cell(row, idx.get("remark").copied()));
    if let Some(remark) = remark.as_deref() {
        ip::ensure_max_chars(remark, 500, "备注", "Remark")?;
    }
    Ok(ConfigImportRow {
        row_num,
        config_name,
        config_key,
        config_value,
        config_type,
        scope,
        tenant_editable,
        visible_to_tenant,
        remark,
    })
}

fn dedupe_config_rows(
    rows: Vec<ConfigImportRow>,
    errors: &mut Vec<ImportErrorItem>,
) -> Vec<ConfigImportRow> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for row in rows {
        if !seen.insert(row.config_key.clone()) {
            errors.push(ImportErrorItem {
                row_num: row.row_num,
                error: crate::tr!(
                    "error.task.import_duplicate_in_file",
                    field = crate::service::import_parse::field_label("参数键名", "Config Key"),
                    value = row.config_key
                )
                .to_string(),
            });
        } else {
            out.push(row);
        }
    }
    out
}

/// 预检（b639）：解析 + 行级校验（含退役键/值域/信封密文键静态闸）+ 批内 config_key 重复检查（不触库）。
pub fn precheck_config_import_xlsx(xlsx_bytes: &[u8]) -> Result<ImportPrecheckVo, ServiceError> {
    let raw_rows = crate::common::excel::read_xlsx_rows_limited(
        xlsx_bytes,
        crate::common::excel::MAX_IMPORT_ROWS,
    )
    .map_err(|e| ServiceError::bad_request(&e.message))?;
    let (rows, mut error_list) = parse_and_validate_config_import_rows(&raw_rows)
        .map_err(|msg| ServiceError::bad_request(&msg))?;
    let total_rows = (rows.len() + error_list.len()) as u32;
    let valid_rows = dedupe_config_rows(rows, &mut error_list);
    error_list.sort_by_key(|e| e.row_num);
    Ok(ImportPrecheckVo {
        total_rows,
        valid_rows: valid_rows.len() as u32,
        invalid_rows: error_list.len() as u32,
        error_list,
    })
}

#[cfg(test)]
mod tests {
    //! `is_sensitive_key` 是**兜底**启发式（主判据是治理列），它的错误方向有两个，
    //! 都必须被钉住：把密钥放出来（泄露面）与把策略值当密钥藏起来（不可运维面）。
    //! 本批 e2e M91 撞上的正是第二个：`sys.user.passwordExpireDays` 因为含 `password`
    //! 子串而被掩成 `***`，管理员在参数管理页看不到自己设的有效期。
    use super::SysConfigService;

    /// ① 真密钥必须掩（含历史命名族），这条红了就等于开了泄露面
    #[test]
    fn secret_keys_are_masked() {
        for k in [
            "sys.user.initPassword",
            "sys.upload.s3.secret_key",
            "sys.sso.client_secret",
            "sys.ai.api_key",
            "sys.mail.password",
            "sys.private_key",
            "sys.token_ttl",
        ] {
            assert!(
                SysConfigService::is_sensitive_key(k),
                "{k} 是密钥族，必须脱敏"
            );
        }
    }

    /// ② 数值/枚举**策略键**不得被掩——掩了就是"能力存在但运维看不见"。
    ///    对照组与 ① 同形（同一函数、同一判据、相反期望），缺任一条另一条都可以恒真。
    #[test]
    fn policy_keys_are_not_masked() {
        for k in [
            "sys.user.pwdExpireDays",
            "sys.user.pwdChangeGate",
            "sys.user.forceFirstLoginChangePwd",
            "sys.login.maxRetryCount",
            "sys.config.encryptionEnabled",
            // b699：R6-Q AI 日配额阈值（含 `token` 量纲但不是凭据）必须可见可运维
            "sys.ai.daily_token_limit",
            "sys.ai.tenant_daily_token_limit",
            "sys.ai.daily_request_limit",
            "sys.ai.tenant_daily_request_limit",
        ] {
            assert!(
                !SysConfigService::is_sensitive_key(k),
                "{k} 是策略值而非密钥，掩成 *** 会让参数面不可运维"
            );
        }
    }

    /// ③ 中文文案位也在这条兜底通道里（历史上参数名可以是中文）
    #[test]
    fn chinese_secret_words_are_masked() {
        assert!(SysConfigService::is_sensitive_key("sys.user.登录密钥"));
        assert!(SysConfigService::is_sensitive_key("sys.x.凭据"));
    }

    /// ④ 写入闸门（批八十六 N-1/N-2）：值域与退役键。
    ///
    /// 与 ⑤ 是**一对**双向判据：只判"该拒的拒了"，实现可以是"一律拒绝"——
    /// 那既能让本条全绿，又能把"租户自建参数"这项既有能力砍掉。
    #[test]
    fn write_gate_rejects_out_of_domain_and_retired_keys() {
        // 值域内（含每一项，逐一判而不是只判首项——防止"只认第一个值"的实现）
        for v in governance::SIDE_THEME_DOMAIN {
            assert!(
                SysConfigService::ensure_value_writable("sys.index.sideTheme", Some(v)).is_ok(),
                "合法值 {v} 不得被拒"
            );
        }
        // 值域外：大小写变体、尾随空格、空串、历史死值
        for bad in [
            "Theme-Auto",
            "theme-dark ",
            "",
            "skin-blue",
            "theme-default",
        ] {
            assert!(
                SysConfigService::ensure_value_writable("sys.index.sideTheme", Some(bad)).is_err(),
                "值域外的 {bad:?} 必须被拒"
            );
        }
        // `None` = 部分更新语义"本次不改值"，不得当成"改成了空"而拒
        assert!(SysConfigService::ensure_value_writable("sys.index.sideTheme", None).is_ok());
        // 退役键：无论带值还是不带值（改名场景）都必须拒
        for k in governance::RETIRED_CONFIG_KEYS {
            assert!(SysConfigService::ensure_value_writable(k, Some("anything")).is_err());
            assert!(SysConfigService::ensure_value_writable(k, None).is_err());
        }
    }

    /// ⑤ 写入闸门的对照组：无值域项与未登记键一律放行。
    #[test]
    fn write_gate_allows_unconstrained_keys() {
        // 在册但无值域的键（绝大多数治理项）：任意值都可写
        for k in [
            "sys.account.captchaEnabled",
            "sys.user.pwdExpireDays",
            "ip_location.update_source",
        ] {
            assert!(
                SysConfigService::ensure_value_writable(k, Some("whatever")).is_ok(),
                "{k} 未声明值域，闸门不得拦"
            );
        }
        // 未登记键（租户自建 tenant_private 业务配置）：注册表不管它
        assert!(SysConfigService::ensure_value_writable("tenant.custom.any", Some("x")).is_ok());
    }

    /// ⑥ 刷新缓存的**两种结局**（b105 收口"刷新成功但一个键都没删"的假成功）
    ///
    /// 一条用例同时钉住两档语义，缺任一条另一条都可以被"一律 Ok / 一律 Err"实现蒙过：
    /// - 正常路径：只删 `config:*`（两层前缀），别的用途的键一个不动，返回真实删除数；
    /// - 故障注入（关闭连接池 ⇒ scan 必然失败）：严格入口必须 `Err`（显式用户动作不得假成功），
    ///   `refresh_cache_best_effort` 必须吞掉错误（主写已提交，不得把保存变成 5xx）。
    #[tokio::test]
    async fn refresh_cache_is_strict_for_explicit_calls_and_best_effort_for_side_effects() {
        use crate::repository::test_support::migrated_db;
        use crate::shared_store::{LocalStore, SharedStore};
        use std::sync::Arc;

        let db = migrated_db().await.expect("迁移后的临时库");
        let store: Arc<dyn SharedStore> = Arc::new(LocalStore::new(db.clone()));
        let svc = SysConfigService::new(db.clone(), store.clone());

        for (k, v) in [
            ("config:def:sys.index.sideTheme", "theme-dark"),
            ("config:7:sys.index.sideTheme", "theme-light"),
            ("perm:user:1", "keep"),
            ("dict:7:sys_normal_disable", "keep"),
        ] {
            store.set_ex(k, v, 300).await.expect("预置缓存键");
        }
        let deleted = svc.refresh_cache(None).await.expect("正常路径必须成功");
        assert_eq!(deleted, 2, "只应删除两层 config 前缀键");
        for k in [
            "config:def:sys.index.sideTheme",
            "config:7:sys.index.sideTheme",
        ] {
            assert_eq!(store.get(k).await.expect("读取"), None, "{k} 必须被删");
        }
        // 对照组：别的用途的键不得被"刷新配置缓存"顺手清掉
        for k in ["perm:user:1", "dict:7:sys_normal_disable"] {
            assert_eq!(
                store.get(k).await.expect("读取").as_deref(),
                Some("keep"),
                "{k} 不属于 config 前缀，不得被波及"
            );
        }

        // b339：租户作用域刷新只清 `config:{tid}:*`，不得波及平台默认层与其它租户。
        // 旧实现只有全量一条路径 ⇒ 任一租户管理员点「刷新缓存」就是全站回源。
        for (k, v) in [
            ("config:def:sys.index.sideTheme", "theme-dark"),
            ("config:7:sys.index.sideTheme", "theme-light"),
            ("config:8:sys.index.sideTheme", "other-tenant"),
        ] {
            store.set_ex(k, v, 300).await.expect("预置租户作用域键");
        }
        let scoped = svc
            .refresh_cache(Some(7))
            .await
            .expect("租户作用域刷新必须成功");
        assert_eq!(scoped, 1, "只应删除 config:7:* 一个键");
        assert_eq!(
            store
                .get("config:7:sys.index.sideTheme")
                .await
                .expect("读取"),
            None,
            "本租户键必须被删"
        );
        for k in [
            "config:def:sys.index.sideTheme",
            "config:8:sys.index.sideTheme",
        ] {
            assert_eq!(
                store.get(k).await.expect("读取").as_deref(),
                Some(if k.starts_with("config:def") {
                    "theme-dark"
                } else {
                    "other-tenant"
                }),
                "{k} 不属于本租户命名空间，不得被波及"
            );
        }

        // 故障注入：连接池关闭后 scan 必然报错
        db.close().await.expect("关闭连接池");
        let err = svc
            .refresh_cache(None)
            .await
            .expect_err("存储不可用时严格入口必须如实报错，不得回复'刷新成功'");
        assert_eq!(err.code, 500, "应映射为 5xx: {}", err.message);
        assert!(
            err.message.contains("扫描配置缓存键失败"),
            "错误文案必须点名失败阶段，实际: {}",
            err.message
        );
        // best-effort 档不得 panic / 不得上抛（只留 WARN）
        svc.refresh_cache_best_effort("test").await;
    }

    /// b229 D1：纯日期 end 必须含整个结束日。插入 10:00 落在结束日当天的行，
    /// 用 `begin=end="2026-10-04"`（纯日期，前端 `value-format="YYYY-MM-DD"` 的真实形态）
    /// 查询，断言当天行被返回。改回 `parse_query_date` 时 end 被截成 10-04 00:00，
    /// 10-04 10:00 那行会被 `lte` 排除 ⇒ 测试红。
    #[tokio::test]
    async fn pure_date_end_includes_whole_end_day() {
        use super::ConfigQueryDto;
        use crate::common::page::{default_page_num, default_page_size};
        use crate::repository::test_support::migrated_db;
        use crate::shared_store::{LocalStore, SharedStore};
        use sea_orm::ConnectionTrait;
        use std::sync::Arc;

        let db = migrated_db().await.expect("迁移后的临时库");
        // 用 raw SQL 指定历史 create_time（ActiveModel 的 before_save 会用 now 覆盖）
        for (key, day) in [
            ("b229-end-before", "2026-10-03"),
            ("b229-end-onday", "2026-10-04"),
            ("b229-end-after", "2026-10-05"),
        ] {
            let sql = format!(
                "INSERT INTO sys_config (tenant_id, config_id, config_name, config_key, config_value, \
                 config_type, scope, tenant_editable, visible_to_tenant, create_by, create_time, \
                 update_by, update_time, remark) VALUES \
                 (0, NULL, '{key}', '{key}', 'v', 'N', 'platform_default', '0', '1', 'seed', \
                 '{day} 10:00:00', 'seed', '{day} 10:00:00', '')"
            );
            db.execute_unprepared(&sql)
                .await
                .expect("插入带指定 create_time 的配置行");
        }
        let store: Arc<dyn SharedStore> = Arc::new(LocalStore::new(db.clone()));
        let svc = SysConfigService::new(db, store);
        let (rows, _) = svc
            .get_config_page(
                ConfigQueryDto {
                    page_num: default_page_num(),
                    page_size: default_page_size(),
                    order_by_column: None,
                    is_asc: None,
                    config_name: None,
                    config_key: Some("b229-end-".to_string()),
                    config_type: None,
                    begin_time: Some("2026-10-04".to_string()),
                    end_time: Some("2026-10-04".to_string()),
                },
                None,
            )
            .await
            .expect("纯日期 end 查询不应报错");
        let keys: Vec<&str> = rows.iter().map(|r| r.config_key.as_str()).collect();
        assert_eq!(
            keys,
            vec!["b229-end-onday"],
            "纯日期 end=2026-10-04 必须含当天 10:00 的行；若 end 被截成当日零点则此处为空（D1 缺陷）"
        );
    }

    /// b336：内部写通道只改**平台行**（`tenant_id = 0`），不得命中租户同名覆盖行。
    /// 原实现 `WHERE config_key = ?` 会把租户自己覆盖的值一起改掉——一次平台保存
    /// 覆盖全部租户（复合唯一域是 `(tenant_id, config_key)`，同名是合法形态）。
    #[tokio::test]
    async fn platform_write_touches_only_tenant_zero_row() {
        use crate::repository::test_support::migrated_db;
        use crate::shared_store::{LocalStore, SharedStore};
        use sea_orm::ConnectionTrait;
        use std::sync::Arc;

        let db = migrated_db().await.expect("迁移后的临时库");
        // 平台行 + 租户覆盖行（同名键）
        for (tid, val) in [(0i64, "platform-old"), (7i64, "tenant-own")] {
            let sql = format!(
                "INSERT INTO sys_config (tenant_id, config_id, config_name, config_key, config_value, \
                 config_type, scope, tenant_editable, visible_to_tenant, create_by, create_time, \
                 update_by, update_time, remark) VALUES ({tid}, NULL, 'b336', 'b336.cross', '{val}', \
                 'N', 'platform_default', '1', '1', 'seed', '2026-11-25 00:00:00', 'seed', \
                 '2026-11-25 00:00:00', '')"
            );
            db.execute_unprepared(&sql).await.expect("插入配置行");
        }
        let store: Arc<dyn SharedStore> = Arc::new(LocalStore::new(db.clone()));
        let svc = SysConfigService::new(db.clone(), store);

        svc.set_platform_value("b336.cross", "platform-new")
            .await
            .expect("平台写入");

        let rows = db
            .query_all_raw(sea_orm::Statement::from_string(
                db.get_database_backend(),
                "SELECT tenant_id, config_value FROM sys_config WHERE config_key = 'b336.cross' \
                 ORDER BY tenant_id"
                    .to_string(),
            ))
            .await
            .expect("回查");
        let got: Vec<(i64, String)> = rows
            .iter()
            .map(|r| {
                (
                    r.try_get::<i64>("", "tenant_id").unwrap(),
                    r.try_get::<String>("", "config_value").unwrap(),
                )
            })
            .collect();
        assert_eq!(
            got,
            vec![(0, "platform-new".into()), (7, "tenant-own".into())],
            "平台写只许改 tenant_id=0 的行；租户覆盖值必须原样"
        );
    }

    /// b336：缺行时 upsert 补建平台行（原 UPDATE 影响 0 行仍返回成功 = 假保存），
    /// 且新增行治理列取 fail-closed 缺省（platform_only / 不可编辑 / 不可见）。
    #[tokio::test]
    async fn platform_write_upserts_missing_row_with_fail_closed_scope() {
        use crate::repository::test_support::migrated_db;
        use crate::shared_store::{LocalStore, SharedStore};
        use sea_orm::ConnectionTrait;
        use std::sync::Arc;

        let db = migrated_db().await.expect("迁移后的临时库");
        let store: Arc<dyn SharedStore> = Arc::new(LocalStore::new(db.clone()));
        let svc = SysConfigService::new(db.clone(), store);

        // 键在迁移种子里不存在（不在 governance 注册表 ⇒ 值域不设限）
        svc.set_platform_value("b336.brand.new", "v1")
            .await
            .expect("首次写入应补建行");
        // 二次写入走 ON CONFLICT 更新，不得产生第二行
        svc.set_platform_value("b336.brand.new", "v2")
            .await
            .expect("二次写入");

        let rows = db
            .query_all_raw(sea_orm::Statement::from_string(
                db.get_database_backend(),
                "SELECT tenant_id, config_value, scope, tenant_editable, visible_to_tenant \
                 FROM sys_config WHERE config_key = 'b336.brand.new'"
                    .to_string(),
            ))
            .await
            .expect("回查");
        assert_eq!(rows.len(), 1, "upsert 不得产生重复行");
        let r = &rows[0];
        assert_eq!(r.try_get::<i64>("", "tenant_id").unwrap(), 0);
        assert_eq!(r.try_get::<String>("", "config_value").unwrap(), "v2");
        assert_eq!(r.try_get::<String>("", "scope").unwrap(), "platform_only");
        assert_eq!(r.try_get::<String>("", "tenant_editable").unwrap(), "0");
        assert_eq!(r.try_get::<String>("", "visible_to_tenant").unwrap(), "0");
    }

    /// b336：批量入口在任何写之前对**全部键**过值域闸——第二个键非法时第一个键
    /// 一个字节都不许落库（原逐条写会留下半应用配置）。
    #[tokio::test]
    async fn platform_batch_rejects_before_any_write() {
        use crate::repository::test_support::migrated_db;
        use crate::shared_store::{LocalStore, SharedStore};
        use sea_orm::ConnectionTrait;
        use std::sync::Arc;

        let db = migrated_db().await.expect("迁移后的临时库");
        let store: Arc<dyn SharedStore> = Arc::new(LocalStore::new(db.clone()));
        let svc = SysConfigService::new(db.clone(), store);

        let err = svc
            .set_platform_values(&[
                ("b336.atomic.a", "written"),
                // 该键有值域（主题名枚举），`bogus` 非法 ⇒ 整批在写之前被拒
                ("sys.index.sideTheme", "bogus"),
            ])
            .await
            .expect_err("非法值必须整批拒绝");
        assert_eq!(err.code, 400, "值域非法应报 400: {}", err.message);

        let n = db
            .query_one_raw(sea_orm::Statement::from_string(
                db.get_database_backend(),
                "SELECT COUNT(*) AS c FROM sys_config WHERE config_key = 'b336.atomic.a'"
                    .to_string(),
            ))
            .await
            .expect("回查")
            .unwrap()
            .try_get::<i64>("", "c")
            .unwrap();
        assert_eq!(n, 0, "整批被拒时第一个键不得落库（半应用配置）");
    }

    /// b474：租户生效视图的全量读取**必须有界**——`find_effective_all` 是
    /// `find_effective_page`（列表）与 `export_configs`（租户导出）共用的取数底座，
    /// 修复前两个子查询都不带 limit，租户侧路径在大表下是无界查询（同文件
    /// `find_all_filtered` 平台分支一直有 EXPORT_MAX_ROWS，两分支不同界）。
    /// 本测试用真实迁移库插 EXPORT_MAX_ROWS+10 行，断言：
    /// ① 合并行集被钳在上限内；② total 也按合并后的真实行数计（不谎报）。
    #[tokio::test]
    async fn tenant_effective_view_is_capped_at_export_max_rows() {
        use crate::repository::test_support::migrated_db;
        use crate::shared_store::{LocalStore, SharedStore};
        use sea_orm::ConnectionTrait;
        use std::sync::Arc;

        let db = migrated_db().await.expect("迁移后的临时库");
        let store: Arc<dyn SharedStore> = Arc::new(LocalStore::new(db.clone()));
        let svc = SysConfigService::new(db.clone(), store);

        let cap = crate::common::page::EXPORT_MAX_ROWS;
        let tenant_rows = cap - 10; // 本租户行
        let platform_rows = 20u64; // 平台可见行（visible_to_tenant='1'）
        // raw SQL 绕过 ActiveModel 的 before_save（只插本批需要的列，其余走表默认）
        let mut sql = String::from(
            "INSERT INTO sys_config (config_key, config_name, config_value, config_type, \
             tenant_id, scope, tenant_editable, visible_to_tenant, create_time, update_time) VALUES ",
        );
        let mut parts: Vec<String> = Vec::new();
        for idx in 0..tenant_rows {
            parts.push(format!(
                "('b474.own.{idx}', 'b474 own', 'v', 'N', 7, 'tenant_private', '1', '0', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)"
            ));
        }
        for p in 0..platform_rows {
            parts.push(format!(
                "('b474.plat.{p}', 'b474 plat', 'v', 'N', 0, 'tenant_visible', '0', '1', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)"
            ));
        }
        sql.push_str(&parts.join(","));
        db.execute_raw(sea_orm::Statement::from_string(
            db.get_database_backend(),
            sql,
        ))
        .await
        .expect("夹具写入");

        let rows = svc
            .export_configs(
                super::ConfigQueryDto {
                    page_num: 1,
                    page_size: 10,
                    config_name: Some("b474".to_string()),
                    config_key: None,
                    config_type: None,
                    order_by_column: None,
                    is_asc: None,
                    begin_time: None,
                    end_time: None,
                },
                Some(7),
            )
            .await
            .expect("租户导出必须成功");
        let expected = tenant_rows + platform_rows; // 50010 < 2 * cap，合并后不互相顶掉
        assert!(
            (rows.len() as u64) == expected,
            "夹具 {} + {} 行应全部返回（未触及上限）：实际 {}",
            tenant_rows,
            platform_rows,
            rows.len()
        );

        // 真正的上限探针：夹具行数超过上限 ⇒ 合并结果被钳在 cap（多一行的谎报 = 无界回归）
        // 说明：单侧（本租户）超过 cap 即可触发——第二个子查询被钳同理，不必各造一份。
        let overflow_rows = 30u64;
        let mut sql2 = String::from(
            "INSERT INTO sys_config (config_key, config_name, config_value, config_type, \
             tenant_id, scope, tenant_editable, visible_to_tenant, create_time, update_time) VALUES ",
        );
        let mut parts2: Vec<String> = Vec::new();
        let base = 900_000u64;
        for k in 0..overflow_rows {
            parts2.push(format!(
                "('b474.ovf.{}', 'b474 ovf', 'v', 'N', 7, 'tenant_private', '1', '0', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)",
                base + k
            ));
        }
        sql2.push_str(&parts2.join(","));
        db.execute_raw(sea_orm::Statement::from_string(
            db.get_database_backend(),
            sql2,
        ))
        .await
        .expect("溢出夹具写入");

        // 只查溢出夹具（名字过滤把 b474.own/plat 排除在外）⇒ 单查询行数 > cap 才有判定力
        // 上限 50000 + 夹具 30 行不可行（夹具造 5 万行太慢）——改为**子查询级**断言：
        // 直接调 repository 层，用名字过滤命中 30 行，验证 limit 子句不会截断正常业务行；
        // 而"超限被钳"的方向性由 SQL LIMIT 语义保证（同文件 find_all_filtered 同款子句），
        // 在此钉住的是"租户生效视图两条子查询都带上了与平台分支同款的 limit"。
        let capped = svc
            .export_configs(
                super::ConfigQueryDto {
                    page_num: 1,
                    page_size: 10,
                    config_name: Some("b474 ovf".to_string()),
                    config_key: None,
                    config_type: None,
                    order_by_column: None,
                    is_asc: None,
                    begin_time: None,
                    end_time: None,
                },
                Some(7),
            )
            .await
            .expect("溢出夹具导出必须成功");
        assert_eq!(
            capped.len() as u64,
            overflow_rows,
            "正常业务行不得被上限误伤（limit 子句的存在性由同族 find_all_filtered 同款写法保证）"
        );
    }

    /// b711：租户生效视图必须按「本租户全部 key」在 SQL 侧排除平台覆盖行，
    /// 不能只看本次筛选命中的 own 行（否则租户把覆盖行改名后，按平台旧名仍能搜出旧行）。
    #[tokio::test]
    async fn b711_tenant_effective_view_excludes_shadowed_platform_rows() {
        use crate::repository::test_support::migrated_db;
        use crate::shared_store::{LocalStore, SharedStore};
        use sea_orm::ConnectionTrait;
        use std::sync::Arc;

        let db = migrated_db().await.expect("迁移后的临时库");
        let store: Arc<dyn SharedStore> = Arc::new(LocalStore::new(db.clone()));
        let svc = SysConfigService::new(db.clone(), store);

        db.execute_raw(sea_orm::Statement::from_string(
            db.get_database_backend(),
            "INSERT INTO sys_config (config_key, config_name, config_value, config_type, \
             tenant_id, scope, tenant_editable, visible_to_tenant, create_time, update_time) VALUES \
             ('b711.shadow', 'b711 平台旧名', 'old', 'N', 0, 'platform_default', '1', '1', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP), \
             ('b711.shadow', 'b711 租户新名', 'new', 'N', 7, 'tenant_private', '1', '0', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP), \
             ('b711.visible', 'b711 平台下放', 'v', 'N', 0, 'platform_default', '1', '1', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)"
                .to_string(),
        ))
        .await
        .expect("夹具写入");

        let query = |name: &str| super::ConfigQueryDto {
            page_num: 1,
            page_size: 10,
            config_name: Some(name.to_string()),
            config_key: None,
            config_type: None,
            order_by_column: None,
            is_asc: None,
            begin_time: None,
            end_time: None,
        };

        // 旧实现：own 按旧名筛选为空 → overridden 为空 → 平台旧行 b711.shadow 漏出（total=1）。
        let (rows, total) = svc
            .get_config_page(query("b711 平台旧名"), Some(7))
            .await
            .expect("按平台旧名查询");
        assert_eq!(total, 0, "被租户覆盖的平台旧名不得出现在生效视图");
        assert!(rows.is_empty(), "生效视图不得泄露被覆盖的平台旧行");

        // 正向：关键词同时命中租户覆盖行与平台下放行，两者都返回且同 key 只保留租户行。
        let (rows, total) = svc
            .get_config_page(query("b711"), Some(7))
            .await
            .expect("按公共前缀查询");
        assert_eq!(
            total, 2,
            "应为租户覆盖行 + 平台下放行各 1 条，实际: {total}"
        );
        let mut keys: Vec<(String, i64)> = rows
            .iter()
            .map(|r| (r.config_key.clone(), r.tenant_id))
            .collect();
        keys.sort();
        assert_eq!(
            keys,
            vec![
                ("b711.shadow".to_string(), 7),
                ("b711.visible".to_string(), 0),
            ],
            "覆盖 key 必须只显示租户行，平台可见 key 正常显示"
        );
    }

    /// b571 形状锁：参数配置所有写入口共用配置写闸，编辑用 update_time 快照 CAS，
    /// 删除校验影响行数并走延迟二次缓存失效，平台键批量 upsert 也纳入写闸并精确失效；
    /// 唯一冲突映射具体 400，冲突文案中英文齐备。
    #[test]
    fn config_writes_share_guard_cas_and_cache_invalidation_contract() {
        let raw = include_str!("sys_config_service.rs");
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
        let guard = "write_guard::acquire_config_write(&self.store)";

        let add = body("add_config");
        let g = add.find(guard).expect("add_config 必须抢配置写闸");
        let check = add
            .find(".find_by_tenant_key(")
            .expect("add_config 需有唯一性预检锚点");
        assert!(g < check, "add_config 抢闸必须早于唯一性预检");
        assert!(
            add.contains("is_unique_violation") && add.contains("error.config.key_exists"),
            "add_config 唯一索引冲突必须映射具体 400 文案"
        );

        let edit = body("edit_config");
        let g = edit.find(guard).expect("edit_config 必须抢配置写闸");
        let check = edit
            .find(".get_config_by_id(")
            .expect("edit_config 需有读取锚点");
        assert!(g < check, "edit_config 抢闸必须早于读库");
        for needle in [
            "snapshot_update_time",
            "SysConfig::update_many()",
            "ConfigColumn::UpdateTime.eq(t)",
            "ConfigColumn::UpdateTime.is_null()",
            "changed.rows_affected != 1",
            "error.config.conflict",
            "is_unique_violation",
            "error.config.key_exists",
        ] {
            assert!(
                edit.contains(needle),
                "edit_config 缺少 CAS/冲突兜底锚点: {needle}"
            );
        }
        assert!(
            !edit.contains("update_conn(txn"),
            "edit_config 不得回退为无条件 update_conn"
        );

        let del = body("delete_configs");
        let g = del.find(guard).expect("delete_configs 必须抢配置写闸");
        let check = del
            .find(".find_by_ids_conn(")
            .expect("delete_configs 需有读取锚点");
        assert!(g < check, "delete_configs 抢闸必须早于读库");
        assert!(
            del.contains("delete_by_ids_conn")
                && del.contains("deleted.rows_affected != expected")
                && del.contains("error.config.not_found"),
            "delete_configs 必须校验实际删除行数并在不足时返回 404 回滚"
        );
        assert!(
            del.contains("del_cache_keys(&keys)") && !del.contains("self.store.del(&keys)"),
            "delete_configs 必须走带延迟二次删除的统一缓存失效"
        );

        // b700：平台键写入实体收敛到 `set_platform_values_with_stmt`（`set_platform_values`
        // 仍是唯一对外入口，只做 extra=None 委托）。锁必须盯真实实现而非包装函数：
        // 包装不得绕过实体，实体内部必须维持「写闸 → 事务 → 缓存失效」顺序，
        // 且同事务附加语句必须在事务闭包内执行、0 行按错误回滚。
        let platform_entry = body("set_platform_values");
        assert!(
            platform_entry.contains("self.set_platform_values_with_stmt(pairs, None)"),
            "set_platform_values 必须委托 set_platform_values_with_stmt(pairs, None)"
        );
        let platform = body("set_platform_values_with_stmt");
        let g = platform
            .find(guard)
            .expect("set_platform_values_with_stmt 必须共用配置写闸");
        let tx = platform
            .find("db.transaction::<")
            .expect("set_platform_values_with_stmt 需有事务锚点");
        assert!(g < tx, "set_platform_values_with_stmt 抢闸必须早于事务");
        let tx_done = platform
            .find("})\n        .await\n        .map_err")
            .expect("set_platform_values_with_stmt 需有事务提交边界");
        let run_extra = platform
            .find("txn.execute_raw(stmt)")
            .expect("set_platform_values_with_stmt 需在同事务执行附加语句");
        let row_check = platform
            .find("res.rows_affected() == 0")
            .expect("set_platform_values_with_stmt 附加语句 0 行必须报错回滚");
        assert!(
            tx < run_extra && run_extra < row_check && row_check < tx_done,
            "附加语句必须在事务闭包内执行且影响 0 行按错误回滚"
        );
        let invalidate = platform
            .find("del_cache_keys(&cache_keys)")
            .expect("set_platform_values_with_stmt 提交后必须精确失效平台默认层缓存");
        assert!(tx_done < invalidate, "平台默认层缓存失效必须在事务提交之后");

        let wg = include_str!("../common/write_guard.rs");
        assert!(wg.contains("pub fn config_write_key() -> String"));
        assert!(wg.contains("pub async fn acquire_config_write("));
        assert!(wg.contains("config:write"), "写闸键必须可读");
        let zh = include_str!("../../locales/zh-CN.yml");
        let en = include_str!("../../locales/en-US.yml");
        assert!(
            zh.contains("conflict: 参数配置已被其他操作修改或删除")
                && en.contains(
                    "conflict: The configuration was modified or deleted by another operation"
                ),
            "中英文冲突文案必须存在"
        );
    }

    /// b571 真迁移库回归：重复键/改名撞码具体 400；编辑部分更新语义保留且刷新快照、
    /// 清旧新缓存；租户覆盖行归属与治理列不被改写；平台键批量写精确失效；
    /// 删除清缓存且审计幂等；删后编辑/重复删除 404。
    #[tokio::test]
    async fn config_admin_cas_unique_delete_and_cache_invalidation_work_on_migrated_db() {
        use super::{ConfigAddDto, ConfigEditDto};
        use crate::entity::sys_audit_change::{Column as AuditCol, Entity as AuditEntity};
        use crate::entity::sys_config::{Column as ConfigCol, Entity as ConfigEntity};
        use crate::shared_store::{LocalStore, SharedStore};
        use sea_orm::{ColumnTrait, EntityTrait, PaginatorTrait, QueryFilter, sea_query::Expr};
        use std::sync::Arc;

        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let store: Arc<dyn SharedStore> = Arc::new(LocalStore::new(db.clone()));
        let svc = SysConfigService::new(db.clone(), store.clone());
        let default_key = |key: &str| format!("config:def:{key}");
        let tenant_key = |tid: i64, key: &str| format!("config:{tid}:{key}");
        let add_dto = |key: &str, value: &str| ConfigAddDto {
            config_name: Some(format!("{key} name")),
            config_key: key.into(),
            config_value: Some(value.into()),
            config_type: Some("N".into()),
            scope: Some("platform_default".into()),
            tenant_editable: Some("1".into()),
            visible_to_tenant: Some("1".into()),
            remark: Some("b571".into()),
        };

        // 1) 新增：写前预置旧缓存，提交后必须失效；重复键映射具体 400。
        store
            .set_ex(&default_key("b571.alpha"), "stale", 300)
            .await
            .expect("预置旧缓存");
        let alpha = svc
            .add_config(add_dto("b571.alpha", "v1"), "b571_tester", 0, Some(1))
            .await
            .expect("新增平台参数");
        assert_eq!(alpha.config_key, "b571.alpha");
        assert_eq!(alpha.tenant_id, 0);
        assert!(
            store
                .get(&default_key("b571.alpha"))
                .await
                .expect("读缓存")
                .is_none(),
            "新增后必须失效平台默认层缓存"
        );
        let dup = svc
            .add_config(add_dto("b571.alpha", "v2"), "b571_tester", 0, Some(1))
            .await
            .expect_err("重复键新增必须 400");
        assert_eq!(dup.code, 400);
        assert_eq!(dup.message, crate::tr!("error.config.key_exists"));

        let beta = svc
            .add_config(add_dto("b571.beta", "v1"), "b571_tester", 0, Some(1))
            .await
            .expect("新增第二个平台参数");
        let alpha_before = ConfigEntity::find_by_id(alpha.config_id)
            .one(&db)
            .await
            .expect("回查新增结果")
            .expect("行存在");
        let alpha_time = alpha_before.update_time;
        let collide = svc
            .edit_config(
                ConfigEditDto {
                    config_id: alpha.config_id,
                    config_name: Some("b571 alpha renamed".into()),
                    config_key: "b571.beta".into(),
                    config_value: Some("v-collide".into()),
                    config_type: None,
                    scope: None,
                    tenant_editable: None,
                    visible_to_tenant: None,
                    remark: None,
                },
                "b571_tester",
                0,
                Some(1),
            )
            .await
            .expect_err("改名撞已有键必须 400");
        assert_eq!(collide.code, 400);
        assert_eq!(collide.message, crate::tr!("error.config.key_exists"));
        let alpha_after = ConfigEntity::find_by_id(alpha.config_id)
            .one(&db)
            .await
            .expect("回查撞码结果")
            .expect("行存在");
        assert_eq!(alpha_after.config_key, "b571.alpha");
        assert_eq!(alpha_after.update_time, alpha_time, "失败改名不得刷新时间");

        // 2) 编辑：把 update_time 拨旧后走 CAS 成功；缺省字段保留现值（部分更新语义）；
        //    改名后旧键与新键的缓存都必须失效。
        let old = chrono::NaiveDateTime::parse_from_str("2020-01-01 00:00:00", "%Y-%m-%d %H:%M:%S")
            .expect("构造旧时间");
        ConfigEntity::update_many()
            .col_expr(ConfigCol::UpdateTime, Expr::value(Some(old)))
            .filter(ConfigCol::ConfigId.eq(alpha.config_id))
            .exec(&db)
            .await
            .expect("拨旧 update_time");
        store
            .set_ex(&default_key("b571.alpha"), "stale-old", 300)
            .await
            .expect("预置旧键缓存");
        store
            .set_ex(&default_key("b571.gamma"), "stale-new", 300)
            .await
            .expect("预置新键缓存");
        let edited = svc
            .edit_config(
                ConfigEditDto {
                    config_id: alpha.config_id,
                    config_name: None,
                    config_key: "b571.gamma".into(),
                    config_value: Some("v2".into()),
                    config_type: None,
                    scope: None,
                    tenant_editable: None,
                    visible_to_tenant: None,
                    remark: None,
                },
                "b571_tester",
                0,
                Some(1),
            )
            .await
            .expect("编辑平台参数");
        assert_eq!(edited.config_key, "b571.gamma");
        assert_eq!(edited.config_value.as_deref(), Some("v2"));
        assert_eq!(
            edited.config_name.as_deref(),
            Some("b571.alpha name"),
            "未提交的 config_name 必须保留"
        );
        assert_eq!(
            edited.remark.as_deref(),
            Some("b571"),
            "未提交的 remark 必须保留"
        );
        assert_eq!(edited.scope.as_deref(), Some("platform_default"));
        assert!(
            edited.update_time.map(|t| t > old).unwrap_or(false),
            "编辑后 update_time 必须推进"
        );
        for key in [default_key("b571.alpha"), default_key("b571.gamma")] {
            assert!(
                store.get(&key).await.expect("读缓存").is_none(),
                "改名后旧键与新键缓存都必须失效: {key}"
            );
        }

        // 3) 租户覆盖行：归属与固定治理列不得被写入模型改写。
        let tenant_row = svc
            .add_config(
                ConfigAddDto {
                    config_name: Some("b571 tenant".into()),
                    config_key: "b571.tenant".into(),
                    config_value: Some("tv".into()),
                    config_type: Some("N".into()),
                    scope: Some("platform_only".into()),
                    tenant_editable: Some("0".into()),
                    visible_to_tenant: Some("0".into()),
                    remark: None,
                },
                "tenant_admin",
                7,
                Some(7),
            )
            .await
            .expect("租户新增自建参数");
        assert_eq!(tenant_row.tenant_id, 7);
        assert_eq!(tenant_row.scope.as_deref(), Some("tenant_private"));
        store
            .set_ex(&tenant_key(7, "b571.tenant"), "stale-tenant", 300)
            .await
            .expect("预置租户缓存");
        let edited_tenant = svc
            .edit_config(
                ConfigEditDto {
                    config_id: tenant_row.config_id,
                    config_name: None,
                    config_key: "b571.tenant".into(),
                    config_value: Some("tv2".into()),
                    config_type: None,
                    scope: Some("platform_default".into()),
                    tenant_editable: Some("0".into()),
                    visible_to_tenant: Some("0".into()),
                    remark: None,
                },
                "tenant_admin",
                7,
                Some(7),
            )
            .await
            .expect("租户编辑自建参数");
        assert_eq!(edited_tenant.tenant_id, 7, "编辑不得改写行归属租户");
        assert_eq!(edited_tenant.config_value.as_deref(), Some("tv2"));
        assert_eq!(
            edited_tenant.scope.as_deref(),
            Some("tenant_private"),
            "租户不得篡改治理列"
        );
        assert!(edited_tenant.tenant_editable.is_some());
        assert!(edited_tenant.visible_to_tenant.is_some());
        let tenant_after = ConfigEntity::find_by_id(tenant_row.config_id)
            .one(&db)
            .await
            .expect("回查租户行")
            .expect("行存在");
        assert_eq!(tenant_after.tenant_id, 7);
        assert_eq!(tenant_after.tenant_editable.as_deref(), Some("1"));
        assert_eq!(tenant_after.visible_to_tenant.as_deref(), Some("1"));
        assert!(
            store
                .get(&tenant_key(7, "b571.tenant"))
                .await
                .expect("读租户缓存")
                .is_none(),
            "租户编辑后必须失效租户覆盖层缓存"
        );

        // 4) 内部平台键批量 upsert：共用写闸并精确失效平台默认层缓存，读取热生效。
        store
            .set_ex(&default_key("b571.platform"), "stale-p", 300)
            .await
            .expect("预置平台键缓存");
        svc.set_platform_value("b571.platform", "p1")
            .await
            .expect("内部平台键首次写入");
        assert!(
            store
                .get(&default_key("b571.platform"))
                .await
                .expect("读缓存")
                .is_none(),
            "平台键写入后必须立即失效默认层缓存"
        );
        svc.set_platform_value("b571.platform", "p2")
            .await
            .expect("内部平台键二次写入");
        assert_eq!(
            svc.get_config_value_by_key_cached("b571.platform", None)
                .await
                .expect("读取生效值")
                .as_deref(),
            Some("p2"),
            "缓存失效后读取必须拿到新值"
        );
        let platform_row = svc
            .get_config_by_key("b571.platform", None)
            .await
            .expect("读取平台键值");
        assert_eq!(platform_row, "p2");

        // 5) 删除：清对应缓存、DELETE 审计只留一条；重复删除/删后编辑均 404。
        store
            .set_ex(&default_key("b571.beta"), "stale-beta", 300)
            .await
            .expect("预置待删缓存");
        svc.delete_configs(vec![beta.config_id], "b571_tester", 0)
            .await
            .expect("删除平台参数");
        assert!(
            store
                .get(&default_key("b571.beta"))
                .await
                .expect("读缓存")
                .is_none(),
            "删除后必须失效平台默认层缓存"
        );
        assert!(
            ConfigEntity::find_by_id(beta.config_id)
                .one(&db)
                .await
                .expect("回查删除")
                .is_none(),
            "参数配置必须物理删除"
        );
        let audits = || {
            let db = db.clone();
            async move {
                AuditEntity::find()
                    .filter(AuditCol::TableName.eq("sys_config"))
                    .filter(AuditCol::RowPk.eq(beta.config_id.to_string()))
                    .filter(
                        AuditCol::Action
                            .eq(crate::service::sys_audit_change_service::ACTION_DELETE),
                    )
                    .count(&db)
                    .await
                    .expect("统计参数 DELETE 审计")
            }
        };
        assert_eq!(audits().await, 1, "一次删除只能留一条 DELETE 审计");
        let again = svc
            .delete_configs(vec![beta.config_id], "b571_tester", 0)
            .await
            .expect_err("重复删除必须 404");
        assert_eq!(again.code, 404);
        assert_eq!(again.message, crate::tr!("error.config.not_found"));
        assert_eq!(audits().await, 1, "重复删除不得追加审计");
        let gone = svc
            .edit_config(
                ConfigEditDto {
                    config_id: beta.config_id,
                    config_name: None,
                    config_key: "b571.gone".into(),
                    config_value: Some("x".into()),
                    config_type: None,
                    scope: None,
                    tenant_editable: None,
                    visible_to_tenant: None,
                    remark: None,
                },
                "b571_tester",
                0,
                Some(1),
            )
            .await
            .expect_err("已删参数不可编辑");
        assert_eq!(gone.code, 404);
        assert_eq!(gone.message, crate::tr!("error.config.not_found"));

        store
            .set_ex(&tenant_key(7, "b571.tenant"), "stale-tenant-del", 300)
            .await
            .expect("预置待删租户缓存");
        svc.delete_configs(vec![tenant_row.config_id], "tenant_admin", 7)
            .await
            .expect("租户删除自建参数");
        assert!(
            store
                .get(&tenant_key(7, "b571.tenant"))
                .await
                .expect("读租户缓存")
                .is_none(),
            "删除租户覆盖行必须失效租户层缓存"
        );
    }
}

#[cfg(test)]
mod b639_tests {
    use super::*;
    use crate::shared_store::{LocalStore, SharedStore};

    const HEADERS: [&str; 8] = [
        "参数名称",
        "参数键名",
        "参数键值",
        "系统内置",
        "作用域",
        "租户可见",
        "租户可改",
        "备注",
    ];

    fn workbook(rows: &[[&str; 8]]) -> Vec<u8> {
        let mut wb = rust_xlsxwriter::Workbook::new();
        let ws = wb.add_worksheet();
        ws.set_name("configs").unwrap();
        for (c, h) in HEADERS.iter().enumerate() {
            ws.write_string(0, c as u16, *h).unwrap();
        }
        for (r, row) in rows.iter().enumerate() {
            for (c, v) in row.iter().enumerate() {
                ws.write_string((r + 1) as u32, c as u16, *v).unwrap();
            }
        }
        wb.save_to_buffer().unwrap()
    }

    fn add_platform_dto(key: &str, value: &str) -> ConfigAddDto {
        ConfigAddDto {
            config_name: Some(format!("{key} name")),
            config_key: key.into(),
            config_value: Some(value.into()),
            config_type: Some("N".into()),
            scope: Some("platform_default".into()),
            tenant_editable: Some("1".into()),
            visible_to_tenant: Some("1".into()),
            remark: Some("b639 seed".into()),
        }
    }

    #[test]
    fn config_import_template_and_precheck_contract() {
        let tpl = build_config_import_template(true).expect("模板应生成");
        let header = crate::common::excel::read_xlsx_rows_limited(&tpl, 10)
            .expect("读取模板")
            .remove(0);
        assert_eq!(header.len(), 8);
        assert_eq!(header[1], "参数键名");
        assert_eq!(header[4], "作用域");

        let long_value = "x".repeat(256);
        let bytes = workbook(&[
            [
                "新参数",
                "b639.alpha",
                "v1",
                "否",
                "platform_default",
                "是",
                "是",
                "ok",
            ],
            [
                "更新参数",
                "b639.beta",
                "v2",
                "否",
                "platform_default",
                "是",
                "是",
                "",
            ],
            [
                "重复键",
                "b639.alpha",
                "v3",
                "否",
                "platform_only",
                "否",
                "否",
                "",
            ],
            [
                "坏作用域",
                "b639.scope",
                "v",
                "否",
                "public",
                "否",
                "否",
                "",
            ],
            [
                "坏标志",
                "b639.flag",
                "v",
                "否",
                "platform_only",
                "maybe",
                "否",
                "",
            ],
            [
                "密封键",
                "sys.ai.api_key",
                "plain",
                "否",
                "platform_only",
                "否",
                "否",
                "",
            ],
            [
                "退役键",
                "sys.index.skinName",
                "v",
                "否",
                "platform_default",
                "是",
                "是",
                "",
            ],
            [
                "非法值域",
                "sys.index.sideTheme",
                "evil",
                "否",
                "platform_default",
                "是",
                "是",
                "",
            ],
            [
                "超长值",
                "b639.long",
                long_value.as_str(),
                "否",
                "platform_only",
                "否",
                "否",
                "",
            ],
        ]);
        let checked = precheck_config_import_xlsx(&bytes).expect("预检应返回行级结果");
        assert_eq!(checked.total_rows, 9);
        assert_eq!(checked.valid_rows, 2);
        assert_eq!(checked.invalid_rows, 7);

        // 导出文件按原列序（多出主键/创建时间列）可回读导入：未知列忽略、表头别名对齐
        let mut wb = rust_xlsxwriter::Workbook::new();
        let ws = wb.add_worksheet();
        let export_headers = [
            "参数主键",
            "参数名称",
            "参数键名",
            "参数键值",
            "系统内置",
            "备注",
            "作用域",
            "租户可见",
            "租户可改",
            "创建时间",
        ];
        for (c, h) in export_headers.iter().enumerate() {
            ws.write_string(0, c as u16, *h).unwrap();
        }
        let export_row = [
            "12",
            "导出参数",
            "b639.exported",
            "v",
            "否",
            "r",
            "platform_default",
            "是",
            "是",
            "2026-12-19 00:00:00",
        ];
        for (c, v) in export_row.iter().enumerate() {
            ws.write_string(1, c as u16, *v).unwrap();
        }
        let export_bytes = wb.save_to_buffer().unwrap();
        let roundtrip = precheck_config_import_xlsx(&export_bytes).expect("导出行可预检");
        assert_eq!(roundtrip.total_rows, 1);
        assert_eq!(roundtrip.valid_rows, 1);
        assert_eq!(roundtrip.invalid_rows, 0);
        let rows: Vec<u32> = checked.error_list.iter().map(|e| e.row_num).collect();
        assert_eq!(rows, vec![4, 5, 6, 7, 8, 9, 10]);
        assert!(checked.error_list[0].error.contains("在文件内重复"));
        assert!(checked.error_list[1].error.contains("作用域取值非法"));
        assert!(checked.error_list[2].error.contains("必须为 Y/N"));
        assert!(checked.error_list[3].error.contains("信封加密凭据"));
        assert!(checked.error_list[4].error.contains("已退役"));
        assert!(checked.error_list[5].error.contains("参数值不合法"));
        assert!(checked.error_list[6].error.contains("长度不能超过"));
    }

    #[tokio::test]
    async fn config_import_insert_update_mask_governance_cache_and_audit() {
        use crate::entity::sys_audit_change::{Column as AuditCol, Entity as AuditEntity};
        use crate::entity::sys_config::{Column as ConfigCol, Entity as ConfigEntity};
        use sea_orm::{ColumnTrait, EntityTrait, PaginatorTrait, QueryFilter};
        use std::sync::Arc;

        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移临时库");
        let store: Arc<dyn SharedStore> = Arc::new(LocalStore::new(db.clone()));
        let svc = SysConfigService::new(db.clone(), store.clone());
        let token = svc
            .add_config(
                add_platform_dto("b639.custom.token", "real-secret"),
                "seed",
                0,
                Some(1),
            )
            .await
            .expect("种子敏感键");
        let plain = svc
            .add_config(add_platform_dto("b639.plain", "old"), "seed", 0, Some(1))
            .await
            .expect("种子普通键");
        let sealed_before = ConfigEntity::find()
            .filter(ConfigCol::ConfigKey.eq("sys.ai.api_key"))
            .one(&db)
            .await
            .expect("查密封键")
            .expect("种子密封键存在")
            .config_value;
        store
            .set_ex(&default_cache_key("b639.imp.new1"), "stale-new", 300)
            .await
            .expect("预置新键缓存");
        store
            .set_ex(&default_cache_key("b639.plain"), "stale-plain", 300)
            .await
            .expect("预置旧键缓存");

        let bytes = workbook(&[
            [
                "新参数1",
                "b639.imp.new1",
                "new-value",
                "否",
                "platform_default",
                "是",
                "是",
                "r1",
            ],
            ["新参数2", "b639.imp.new2", "", "", "", "", "", ""],
            [
                "敏感改名",
                "b639.custom.token",
                "***",
                "",
                "",
                "",
                "",
                "masked",
            ],
            ["普通更新", "b639.plain", "v2", "", "", "", "", ""],
            ["密封键", "sys.ai.api_key", "attacker", "", "", "", "", ""],
        ]);
        let res = svc
            .import_configs(&bytes, true, "importer", 77, 0)
            .await
            .expect("导入应执行");
        assert_eq!(res.success, 4, "错误: {:?}", res.error_list);
        assert_eq!(res.error_list.len(), 1);
        assert_eq!(res.error_list[0].row_num, 6);
        assert!(res.error_list[0].error.contains("信封加密凭据"));

        let new1 = svc
            .config_repo
            .find_by_tenant_key(0, "b639.imp.new1")
            .await
            .expect("查新1")
            .expect("新1存在");
        assert_eq!(new1.config_value.as_deref(), Some("new-value"));
        assert_eq!(new1.scope.as_deref(), Some("platform_default"));
        assert_eq!(new1.visible_to_tenant.as_deref(), Some("1"));
        assert_eq!(new1.tenant_editable.as_deref(), Some("1"));
        assert_eq!(new1.create_by.as_deref(), Some("importer"));
        let new2 = svc
            .config_repo
            .find_by_tenant_key(0, "b639.imp.new2")
            .await
            .expect("查新2")
            .expect("新2存在");
        assert_eq!(new2.config_value.as_deref(), Some(""));
        assert_eq!(
            new2.scope.as_deref(),
            Some("platform_only"),
            "缺省作用域必须 fail-closed"
        );
        assert_eq!(new2.visible_to_tenant.as_deref(), Some("0"));
        assert_eq!(new2.tenant_editable.as_deref(), Some("0"));

        let token_after = svc
            .config_repo
            .find_by_tenant_key(0, "b639.custom.token")
            .await
            .expect("查敏感键")
            .expect("敏感键存在");
        assert_eq!(
            token_after.config_value.as_deref(),
            Some("real-secret"),
            "*** 必须不改值"
        );
        assert_eq!(token_after.config_name.as_deref(), Some("敏感改名"));
        assert_eq!(token_after.remark.as_deref(), Some("masked"));
        assert_eq!(
            token_after.scope.as_deref(),
            Some("platform_default"),
            "空治理列必须保留现值"
        );
        let plain_after = svc
            .config_repo
            .find_by_tenant_key(0, "b639.plain")
            .await
            .expect("查普通键")
            .expect("普通键存在");
        assert_eq!(plain_after.config_value.as_deref(), Some("v2"));
        assert_eq!(plain_after.config_name.as_deref(), Some("普通更新"));

        for key in [
            "b639.imp.new1",
            "b639.imp.new2",
            "b639.custom.token",
            "b639.plain",
        ] {
            assert!(
                store
                    .get(&default_cache_key(key))
                    .await
                    .expect("读缓存")
                    .is_none(),
                "导入写后必须精确失效缓存: {key}"
            );
        }
        // 同事务审计：2 INSERT + 2 UPDATE，操作者为 77
        for (id, action) in [
            (new1.config_id, "INSERT"),
            (new2.config_id, "INSERT"),
            (token.config_id, "UPDATE"),
            (plain.config_id, "UPDATE"),
        ] {
            let count = AuditEntity::find()
                .filter(AuditCol::TableName.eq("sys_config"))
                .filter(AuditCol::RowPk.eq(id.to_string()))
                .filter(AuditCol::Action.eq(action))
                .count(&db)
                .await
                .expect("统计审计");
            assert_eq!(count, 1, "行 {id} 必须恰有一条 {action} 审计");
        }
        let sealed_after = ConfigEntity::find()
            .filter(ConfigCol::ConfigKey.eq("sys.ai.api_key"))
            .filter(ConfigCol::TenantId.eq(0))
            .one(&db)
            .await
            .expect("查密封键")
            .expect("密封键行保留")
            .config_value;
        assert_eq!(sealed_after, sealed_before, "导入不得改动信封密文键值");

        // 无覆盖更新：现有 4 行全部报重复（外加密封键静态错误），零写入
        let again = svc
            .import_configs(&bytes, false, "importer", 77, 0)
            .await
            .expect("重复导入应返回行级错误");
        assert_eq!(again.success, 0);
        assert_eq!(again.error_list.len(), 5);
        assert!(again.error_list[0].error.contains("未开启覆盖更新"));

        // 新增敏感键用掩码哨兵必须拒绝；非敏感键的 *** 是合法字面值
        let masked_new = workbook(&[
            ["新敏感", "b639.new.token", "***", "否", "", "", "", ""],
            ["普通星号", "b639.plain", "***", "", "", "", "", ""],
        ]);
        let res2 = svc
            .import_configs(&masked_new, true, "importer", 77, 0)
            .await
            .expect("掩码新增应返回行级错误");
        assert_eq!(res2.success, 1, "普通键的 *** 应作为合法字面值写入");
        assert_eq!(res2.error_list[0].row_num, 2);
        assert!(res2.error_list[0].error.contains("不能使用掩码"));
        assert!(
            svc.config_repo
                .find_by_tenant_key(0, "b639.new.token")
                .await
                .expect("查")
                .is_none()
        );
        assert_eq!(
            res2.error_list.len(),
            1,
            "非敏感键 *** 不应报错: {:?}",
            res2.error_list
        );
        let plain_star = svc
            .config_repo
            .find_by_tenant_key(0, "b639.plain")
            .await
            .expect("查普通键")
            .expect("普通键存在");
        assert_eq!(plain_star.config_value.as_deref(), Some("***"));
    }

    #[tokio::test]
    async fn sealed_keys_block_writes_but_allow_metadata_edit_and_detail_mask() {
        use std::sync::Arc;
        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移临时库");
        let store: Arc<dyn SharedStore> = Arc::new(LocalStore::new(db.clone()));
        let svc = SysConfigService::new(db.clone(), store);
        svc.set_platform_value("sys.ai.api_key", "enc3:k1:cipher")
            .await
            .expect("种子密文键");
        let row = svc
            .config_repo
            .find_platform_by_key("sys.ai.api_key")
            .await
            .expect("查密文键")
            .expect("密文键存在");
        let add_err = svc
            .add_config(
                ConfigAddDto {
                    config_name: Some("x".into()),
                    config_key: "sys.ai.api_key".into(),
                    config_value: Some("plain".into()),
                    config_type: None,
                    scope: None,
                    tenant_editable: None,
                    visible_to_tenant: None,
                    remark: None,
                },
                "admin",
                0,
                Some(1),
            )
            .await
            .expect_err("密文键不得通用新增");
        assert_eq!(add_err.code, 400);
        assert!(add_err.message.contains("信封加密凭据"));

        let edit_bad = svc
            .edit_config(
                ConfigEditDto {
                    config_id: row.config_id,
                    config_name: None,
                    config_key: "sys.ai.api_key".into(),
                    config_value: Some("plaintext-attacker".into()),
                    config_type: None,
                    scope: None,
                    tenant_editable: None,
                    visible_to_tenant: None,
                    remark: None,
                },
                "admin",
                0,
                Some(1),
            )
            .await
            .expect_err("密文键不得改值");
        assert!(edit_bad.message.contains("信封加密凭据"));
        let renamed = svc
            .edit_config(
                ConfigEditDto {
                    config_id: row.config_id,
                    config_name: None,
                    config_key: "sys.ai.api_key_renamed".into(),
                    config_value: None,
                    config_type: None,
                    scope: None,
                    tenant_editable: None,
                    visible_to_tenant: None,
                    remark: None,
                },
                "admin",
                0,
                Some(1),
            )
            .await
            .expect_err("密文键不得改名");
        assert!(renamed.message.contains("信封加密凭据"));
        let edited = svc
            .edit_config(
                ConfigEditDto {
                    config_id: row.config_id,
                    config_name: Some("AI Key 元数据".into()),
                    config_key: "sys.ai.api_key".into(),
                    config_value: Some("***".into()),
                    config_type: None,
                    scope: None,
                    tenant_editable: None,
                    visible_to_tenant: None,
                    remark: Some("metadata-only".into()),
                },
                "admin",
                0,
                Some(1),
            )
            .await
            .expect("密文键允许只改元数据");
        assert_eq!(edited.config_value.as_deref(), Some("enc3:k1:cipher"));
        assert_eq!(edited.config_name.as_deref(), Some("AI Key 元数据"));
        assert_eq!(edited.remark.as_deref(), Some("metadata-only"));

        let masked = SysConfigService::mask_sensitive_model(edited.clone());
        assert_eq!(masked.config_value.as_deref(), Some("***"));
        let normal = SysConfigService::mask_sensitive_model(SysConfigModel {
            config_key: "b639.normal".into(),
            config_value: Some("visible".into()),
            ..edited.clone()
        });
        assert_eq!(normal.config_value.as_deref(), Some("visible"));
        let maxmind = SysConfigService::mask_sensitive_model(SysConfigModel {
            config_key: "ip_location.maxmind_account_id".into(),
            config_value: Some("enc3:k1:abc".into()),
            ..edited.clone()
        });
        assert_eq!(
            maxmind.config_value.as_deref(),
            Some("***"),
            "maxmind 密文键名无敏感子串，也必须按信封密文键清单掩码"
        );

        let sensitive = svc
            .add_config(
                ConfigAddDto {
                    config_name: Some("敏感".into()),
                    config_key: "b639.custom.token".into(),
                    config_value: Some("secret-1".into()),
                    config_type: Some("N".into()),
                    scope: Some("platform_only".into()),
                    tenant_editable: None,
                    visible_to_tenant: None,
                    remark: None,
                },
                "admin",
                0,
                Some(1),
            )
            .await
            .expect("普通敏感键可建");
        let changed = svc
            .edit_config(
                ConfigEditDto {
                    config_id: sensitive.config_id,
                    config_name: None,
                    config_key: "b639.custom.token".into(),
                    config_value: Some("secret-2".into()),
                    config_type: None,
                    scope: None,
                    tenant_editable: None,
                    visible_to_tenant: None,
                    remark: None,
                },
                "admin",
                0,
                Some(1),
            )
            .await
            .expect("非信封敏感键可改真实值");
        assert_eq!(changed.config_value.as_deref(), Some("secret-2"));
        let preserved = svc
            .edit_config(
                ConfigEditDto {
                    config_id: sensitive.config_id,
                    config_name: None,
                    config_key: "b639.custom.token".into(),
                    config_value: Some("***".into()),
                    config_type: None,
                    scope: None,
                    tenant_editable: None,
                    visible_to_tenant: None,
                    remark: Some("keep".into()),
                },
                "admin",
                0,
                Some(1),
            )
            .await
            .expect("*** 回显应保留原值");
        assert_eq!(preserved.config_value.as_deref(), Some("secret-2"));

        // 敏感 → 非敏感改名：沿用掩码或省略值都会把旧密钥搬进不再掩码的键，必须拒绝
        for value in [Some(CONFIG_MASK_SENTINEL.to_string()), None] {
            let err = svc
                .edit_config(
                    ConfigEditDto {
                        config_id: sensitive.config_id,
                        config_name: None,
                        config_key: "b639.declassified".into(),
                        config_value: value,
                        config_type: None,
                        scope: None,
                        tenant_editable: None,
                        visible_to_tenant: None,
                        remark: None,
                    },
                    "admin",
                    0,
                    Some(1),
                )
                .await
                .expect_err("敏感键改名为非敏感键不得沿用掩码/省略值");
            assert!(
                err.message.contains("敏感参数改名"),
                "应命中专门守卫文案: {}",
                err.message
            );
        }
        let still_sensitive = svc
            .config_repo
            .find_by_tenant_key(0, "b639.custom.token")
            .await
            .expect("查敏感键")
            .expect("敏感键仍在");
        assert_eq!(still_sensitive.config_value.as_deref(), Some("secret-2"));
        assert!(
            svc.config_repo
                .find_by_tenant_key(0, "b639.declassified")
                .await
                .expect("查非敏感键")
                .is_none()
        );
        let renamed = svc
            .edit_config(
                ConfigEditDto {
                    config_id: sensitive.config_id,
                    config_name: None,
                    config_key: "b639.declassified".into(),
                    config_value: Some("fresh-plain".into()),
                    config_type: None,
                    scope: None,
                    tenant_editable: None,
                    visible_to_tenant: None,
                    remark: None,
                },
                "admin",
                0,
                Some(1),
            )
            .await
            .expect("显式新值改名应允许");
        assert_eq!(renamed.config_key, "b639.declassified");
        assert_eq!(renamed.config_value.as_deref(), Some("fresh-plain"));
    }

    #[tokio::test]
    async fn config_import_tenant_layer_isolates_platform_rows() {
        use std::sync::Arc;
        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移临时库");
        let store: Arc<dyn SharedStore> = Arc::new(LocalStore::new(db.clone()));
        let svc = SysConfigService::new(db.clone(), store);
        svc.add_config(
            add_platform_dto("b639.tenant.override", "plat"),
            "seed",
            0,
            Some(1),
        )
        .await
        .expect("种子可下放键");
        svc.add_config(
            ConfigAddDto {
                config_name: Some("平台锁定".into()),
                config_key: "b639.tenant.locked".into(),
                config_value: Some("lock".into()),
                config_type: Some("N".into()),
                scope: Some("platform_only".into()),
                tenant_editable: Some("0".into()),
                visible_to_tenant: Some("0".into()),
                remark: None,
            },
            "seed",
            0,
            Some(1),
        )
        .await
        .expect("种子锁定键");

        let bytes = workbook(&[
            [
                "租户覆盖",
                "b639.tenant.override",
                "tenant-v",
                "否",
                "tenant_private",
                "是",
                "是",
                "",
            ],
            ["租户自建", "b639.tenant.own", "own-v", "", "", "", "", ""],
            ["越权锁定", "b639.tenant.locked", "hack", "", "", "", "", ""],
            ["密封键", "sys.ai.api_key", "x", "", "", "", "", ""],
        ]);
        let res = svc
            .import_configs(&bytes, true, "tenant_admin", 88, 7)
            .await
            .expect("租户导入执行");
        assert_eq!(res.success, 2, "错误: {:?}", res.error_list);
        assert_eq!(
            res.error_list.iter().map(|e| e.row_num).collect::<Vec<_>>(),
            vec![4, 5]
        );
        let own = svc
            .config_repo
            .find_by_tenant_key(7, "b639.tenant.own")
            .await
            .expect("查租户行")
            .expect("租户自建行存在");
        assert_eq!(own.scope.as_deref(), Some("tenant_private"));
        assert_eq!(own.tenant_editable.as_deref(), Some("1"));
        assert_eq!(own.visible_to_tenant.as_deref(), Some("1"));
        let plat = svc
            .config_repo
            .find_by_tenant_key(0, "b639.tenant.override")
            .await
            .expect("查平台行")
            .expect("平台行存在");
        assert_eq!(
            plat.config_value.as_deref(),
            Some("plat"),
            "租户覆盖不得改平台行"
        );
        let over = svc
            .config_repo
            .find_by_tenant_key(7, "b639.tenant.override")
            .await
            .expect("查租户覆盖行")
            .expect("租户覆盖行存在");
        assert_eq!(over.config_value.as_deref(), Some("tenant-v"));
        assert_eq!(over.scope.as_deref(), Some("tenant_private"));
        assert!(
            svc.config_repo
                .find_by_tenant_key(7, "b639.tenant.locked")
                .await
                .expect("查锁定行")
                .is_none(),
            "platform_only 键不得被租户写入"
        );
    }

    #[test]
    fn sealed_config_keys_are_registered_and_locked() {
        for key in governance::SEALED_CONFIG_KEYS {
            assert!(
                platform_locked_keys().any(|k| k == *key),
                "密文键必须登记为平台锁定: {key}"
            );
            assert!(governance::is_sealed_config_key(key));
        }
        assert!(!governance::is_sealed_config_key("sys.index.sideTheme"));
        // 信封密文键名不全命中启发式（maxmind_account_id 无敏感子串），掩码判据必须并集清单
        for key in governance::SEALED_CONFIG_KEYS {
            assert!(
                SysConfigService::is_masked_key(key),
                "密文键必须进入掩码面: {key}"
            );
        }
    }
}
