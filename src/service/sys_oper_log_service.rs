//! 操作日志模块 Service 层
//!
//! 职责：
//! - 操作日志分页查询（多条件筛选）
//! - 操作日志详情查询
//! - 操作日志批量删除（物理删除）
//! - 操作日志清空
//! - 操作日志记录（供中间件调用，异步写入不阻断主流程）
//!
//! 不依赖任何 Web 框架类型（axum / tower / tower-http）

use std::sync::Arc;
use std::time::Duration;

use hmac::{Hmac, KeyInit, Mac};
use sea_orm::{
    DatabaseConnection, EntityTrait, NotSet, PaginatorTrait, QueryOrder, QuerySelect, Set,
    TransactionTrait,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use utoipa::{IntoParams, ToSchema};

use crate::common::error::ServiceError;
use crate::common::page::{PageDomain, default_page_num, default_page_size};
use crate::common::sort::{self, SortOrder};
use crate::config::settings::LogRetentionMode;
use crate::entity::sys_log_archive_anchor::{
    ActiveModel as AnchorActiveModel, Entity as SysLogArchiveAnchor,
};
use crate::entity::sys_oper_log::{
    ActiveModel as SysOperLogActiveModel, Column as OperLogColumn, Model as SysOperLogModel,
};
use crate::repository::base::BaseRepository;
use crate::repository::sys_oper_log::SysOperLogRepository;
use crate::service::oper_log_chain_seed::{
    ChainAnchorSnapshot, GENESIS_SEED, PrevSeed, chain_range, resolve_prev_seed, segment_chain_runs,
};
use crate::shared_store::SharedStore;
use crate::utils::retry::{RetryPolicy, retry_async};

/// 归档导出单卷字节上限（工程基线 D2"资源硬上限 + 背压"）：超出即中止清理并保留
/// 数据（fail-closed），提示改用外部归档工具或调大保留期——禁止无界内存导出。
const ARCHIVE_MAX_BYTES: usize = 512 * 1024 * 1024;

/// 归档导出分批行数（每批 SELECT 行数，控制单批内存峰值）
const ARCHIVE_BATCH_ROWS: u64 = 5000;

/// 归档对象存储目录（平台租户 0 归属；local 档落 `uploads/0/audit-archive/`）。
///
/// ⚠️ 必须带 `uploads/` 根前缀：`resolve_upload_dir` 对无父段的裸目录名会把根
/// 回落为 cwd（→ `<cwd>/0/audit-archive`，污染工作区且脱离 uploads 隔离语义）。
pub(crate) const ARCHIVE_STORAGE_DIR: &str = "uploads/audit-archive";

/// 操作日志写入的有界重试策略（R5-RATE-29）：3 次尝试 / 100ms 间隔。
///
/// DB 短暂抖动（连接重置、锁等待超时）多为毫秒级可恢复，固定短退避即可覆盖；
/// 次数硬上限确保 DB 长时间不可用时 spawn 任务不会被无限占用。
const OPER_LOG_WRITE_RETRY: RetryPolicy = RetryPolicy::new(3, Duration::from_millis(100));

// ==================== 防篡改 HMAC 链 ====================

/// 链锁键（SharedStore SETNX 互斥：同一时刻仅一个写入方延长链尾）
const OPER_CHAIN_LOCK_KEY: &str = "lock:oper_chain";

/// 链锁抢占间隔（毫秒）：SETNX 未命中后的重试等待
const OPER_CHAIN_LOCK_WAIT_MS: u64 = 300;

/// 链锁抢占尝试次数：重试耗尽即降级（本条 chain_hash 留 NULL，链在非 NULL 子序列上续写）
const OPER_CHAIN_LOCK_ATTEMPTS: u64 = 3;

/// 链锁 TTL（秒）：正常链计算毫秒级完成；TTL 兜底持有者崩溃后的死锁
const OPER_CHAIN_LOCK_TTL_SECS: u64 = 5;

/// 删除路径的链锁 TTL（秒）：临界区含"窗口统计 → 段切分 → 登记锚点 → 删除"。
///
/// b342：**本闸没有续期任务**（`HeldLock` 只在正常路径 CAS 释放，崩溃靠 TTL），
/// 所以 TTL 必须覆盖 p99 执行时间而不是"几秒"——原取值 30s 在"大表批量清理"（按时间
/// 区间删几十万行）上会被超过：锁一过期，并发的链写入立刻拿到闸 ⇒ 删除与链计算交错，
/// 链哈希按已删行/新增行算出前后不连续的值，`verify` 从此报 broken（真篡改被噪声淹没）。
/// 取 5 分钟：崩溃后最多 5 分钟不可写链（可接受的降级），远大于实测清理耗时。
const OPER_CHAIN_DELETE_LOCK_TTL_SECS: u64 = 300;

/// 链密钥派生盐（HMAC-SHA256(jwt_secret, 盐) → 32 字节链密钥，不落盘不入日志）
const OPER_CHAIN_KEY_INFO: &[u8] = b"stepby-oper-chain";

/// 链哈希字段拼接分隔符
const OPER_CHAIN_SEP: &str = "|";

/// 链校验/重算的批大小（b454 从 `verify_chain` 内的局部常量提到模块级）。
///
/// 单批内存 = 该行数 × 整行（含 `oper_param`/`json_result` 等 detail 大字段）
/// ≈ 数十 MB 上界；keyset 游标按主键推进，扫描全程不重不漏。
/// `verify_chain`（只读重算比对）与 `rebuild_chain_from`（重算并回填）必须用**同一个**
/// 批大小，否则两处的分批边界不同、断点定位会差一批——那是"同一件事两份参数"的漂移面。
const CHAIN_VERIFY_BATCH: u64 = 1000;

/// HMAC-SHA256 别名
type HmacSha256 = Hmac<Sha256>;

/// 从 JWT secret 派生链密钥（HMAC-SHA256(jwt_secret, "stepby-oper-chain")，32 字节）
fn derive_chain_key(jwt_secret: &str) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(jwt_secret.as_bytes())
        .expect("HMAC 接受任意长度密钥，此处不可能失败");
    mac.update(OPER_CHAIN_KEY_INFO);
    mac.finalize().into_bytes().into()
}

/// 计算 payload 的 SHA-256 指纹（hex）。JSON 序列化按 struct 字段声明序，输出确定性一致。
///
/// `None` = **指纹算不出来**，不得读成"指纹是空串的哈希"。此前这里折成
/// `serde_json::to_string(payload).unwrap_or_default()` ⇒ 空串 → SHA-256 →
/// `e3b0c442…` 这一枚**常量**：两条各自序列化失败的日志会拿到同一个 payload 指纹，
/// 于是链上写下的是一枚"看着像正常节点"的哈希，而它不携带任何内容事实——
/// 防篡改链最贵的失效不是断，是**假续接**（校验端只能报 valid，真篡改反而被这枚常量盖住）。
/// 结局分两路，两处都按本函数既有的保守取向走（见 `verify_chain` 里
/// "oper_time 缺失按删除前已存在处理"同一条方向选择）：
/// - 写入侧 `attach_chain_hash`（本模块 impl 内的私有方法）：`Ok(None)` 降级 NULL（与抢锁失败/乱序那两支同源，
///   校验端跳过 NULL 行 ⇒ 链在下一个非 NULL 节点续接，不会写假哈希）；
/// - 校验侧：`valid = false` 并报出该 `oper_id`（误报 broken 优于漏报篡改）。
///
/// 序列化在本形状上几乎不可能失败（字段全是 String/整数/NaiveDateTime），所以它是
/// ㉜(a) 那一类"结构上到不了但必须点名"的分支：通道自己按站点 WARN 交回 None。
fn payload_hex_digest(payload: &ChainPayload) -> Option<String> {
    let json = crate::common::json_text::to_json_text_opt(payload, "oper_chain_payload_digest")?;
    let mut hasher = Sha256::new();
    hasher.update(json.as_bytes());
    Some(crate::utils::crypto::hex_encode_digest(&hasher.finalize()))
}

/// 计算链节点哈希：HMAC-SHA256(key, prev || "|" || oper_id || "|" || payload_hash)
///
/// `prev`：前驱节点 hex（链首传空串）；`oper_id`：本条日志主键；
/// `payload_hash`：[`payload_hex_digest`] 输出。
fn compute_chain_hash(key: &[u8; 32], prev: &str, oper_id: i64, payload_hash: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC 接受 32 字节密钥");
    mac.update(prev.as_bytes());
    mac.update(OPER_CHAIN_SEP.as_bytes());
    mac.update(oper_id.to_string().as_bytes());
    mac.update(OPER_CHAIN_SEP.as_bytes());
    mac.update(payload_hash.as_bytes());
    crate::utils::crypto::hex_encode_digest(&mac.finalize().into_bytes())
}

/// 参与操作日志链哈希计算的最小负载（写入端与校验端共用，字段与顺序必须完全一致）
///
/// 两端**共用同一个构造器 `Self::from_model`、同一份数据源（库内模型）**：写入端 insert
/// 后查回 model 构造，校验端从库内读回构造。b326 B2 前写入端用的是内存 `now` 字符串，
/// MySQL `DATETIME` fsp=0 落库截断微秒 ⇒ 两端 oper_time 逐字节不同 ⇒ verify 首节点即误报
/// broken，且"遇错短路"会把断点之后的真篡改一并掩盖。现在"内存 now vs DB 往返"这条分叉
/// 在结构上不存在。
///
/// 两端构造口径统一执行「空串 → None」归一化（对齐 record_oper_log 写库时的
/// empty→None 行为），保证同一行日志经任一端构造出的序列化结果逐字节相同。
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChainPayload {
    title: Option<String>,
    business_type: Option<i32>,
    method: Option<String>,
    request_method: Option<String>,
    operator_type: Option<i32>,
    oper_name: Option<String>,
    dept_name: Option<String>,
    oper_url: Option<String>,
    oper_ip: Option<String>,
    oper_location: Option<String>,
    oper_param: Option<String>,
    oper_before: Option<String>,
    oper_diff: Option<String>,
    json_result: Option<String>,
    status: Option<String>,
    error_msg: Option<String>,
    /// 固定 `%Y-%m-%d %H:%M:%S%.6f` 格式（chrono 序列化格式有歧义，链哈希要求确定性）。
    /// 只由 [`Self::from_model`] 从**库内** `NaiveDateTime` 生成，绝不接收内存时钟串。
    oper_time: Option<String>,
    cost_time: Option<i64>,
    tenant_id: i64,
    target_tenant_id: Option<i64>,
}

impl ChainPayload {
    /// 「空串 → None」归一化（对齐 record_oper_log 写库口径）
    fn normalize(s: String) -> Option<String> {
        if s.is_empty() { None } else { Some(s) }
    }

    /// 唯一构造器：从 DB 读回的 [`SysOperLogModel`] 构造载荷。
    ///
    /// 写入端（insert 后查回的 model）与校验端（verify 读回的 model）都走这里，
    /// 因此"内存时钟串 vs DB 往返值"不再有两套口径（b326 B2）。
    /// `oper_time` 只以库内值为准：MySQL `DATETIME` fsp=0 截断的微秒在这里与 verify
    /// 端看到的是同一个值，链哈希才能闭合。
    fn from_model(m: &SysOperLogModel) -> Self {
        let oper_time = m
            .oper_time
            .map(|dt| dt.format("%Y-%m-%d %H:%M:%S%.6f").to_string());
        Self {
            title: Self::normalize(m.title.clone().unwrap_or_default()),
            business_type: m.business_type,
            method: Self::normalize(m.method.clone().unwrap_or_default()),
            request_method: Self::normalize(m.request_method.clone().unwrap_or_default()),
            operator_type: m.operator_type,
            oper_name: Self::normalize(m.oper_name.clone().unwrap_or_default()),
            dept_name: Self::normalize(m.dept_name.clone().unwrap_or_default()),
            oper_url: Self::normalize(m.oper_url.clone().unwrap_or_default()),
            oper_ip: Self::normalize(m.oper_ip.clone().unwrap_or_default()),
            oper_location: Self::normalize(m.oper_location.clone().unwrap_or_default()),
            oper_param: Self::normalize(m.oper_param.clone().unwrap_or_default()),
            oper_before: Self::normalize(m.oper_before.clone().unwrap_or_default()),
            oper_diff: Self::normalize(m.oper_diff.clone().unwrap_or_default()),
            json_result: Self::normalize(m.json_result.clone().unwrap_or_default()),
            status: Self::normalize(m.status.clone().unwrap_or_default()),
            error_msg: Self::normalize(m.error_msg.clone().unwrap_or_default()),
            oper_time,
            cost_time: m.cost_time,
            tenant_id: m.tenant_id,
            target_tenant_id: m.target_tenant_id,
        }
    }
}

/// HMAC 链上下文（链密钥 + 共享态存储）。`None` = 未启用（chain_hash 恒 NULL）。
#[derive(Clone)]
struct OperChainCtx {
    store: Arc<dyn SharedStore>,
    /// 链密钥（从 JWT secret 派生，32 字节；不落盘不入日志）
    key: [u8; 32],
}

// ==================== DTO ====================

/// 操作日志分页查询 DTO
#[derive(Debug, Clone, Deserialize, IntoParams, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OperLogQueryDto {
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
    pub title: Option<String>,
    pub business_type: Option<i32>,
    pub oper_name: Option<String>,
    pub status: Option<String>,
    /// 开始时间（兼容前端 addDateRange 嵌套格式 `params[beginTime]`）
    #[serde(alias = "params[beginTime]", default)]
    pub begin_time: Option<String>,
    /// 结束时间（兼容前端 addDateRange 嵌套格式 `params[endTime]`）
    #[serde(alias = "params[endTime]", default)]
    pub end_time: Option<String>,
    /// 游标（keyset 深分页）：上一页最后一条 oper_id。存在时启用深分页（PK < last_id），
    /// 不存在时沿用 pageNum/pageSize 的 OFFSET 分页，向后兼容。
    pub last_id: Option<i64>,
    /// 显式「按租户筛选」（`[ui].tenant_filter` 决定前端是否给出入口）。
    ///
    /// 服务层把它与 `tenant_scope` **相与**（AND）⇒ 只能收窄、永不放宽：
    /// 租户操作者即便手工传他租户 id，结果集也只是空集，不存在越权读面。
    pub tenant_id: Option<i64>,
}

impl From<&OperLogQueryDto> for PageDomain {
    fn from(dto: &OperLogQueryDto) -> Self {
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

/// 操作日志记录 DTO（供中间件调用）
#[derive(Debug, Clone)]
pub struct OperLogRecord {
    pub title: String,
    pub business_type: i32,
    pub method: String,
    pub request_method: String,
    pub operator_type: i32,
    pub oper_name: String,
    pub dept_name: String,
    pub oper_url: String,
    pub oper_ip: String,
    /// b349：审计完整性——终端指纹（512B 截断），与登录日志 UA 对账用
    pub user_agent: String,
    pub oper_location: String,
    pub oper_param: String,
    /// 变更前数据快照（JSON 字符串，仅 PUT/DELETE 记录）
    pub oper_before: String,
    /// 字段级变更差异（JSON 数组 [{field,old,new}]，仅 PUT 成功记录）
    pub oper_diff: String,
    pub json_result: String,
    pub status: String,
    pub error_msg: String,
    pub cost_time: i64,
    /// 操作人所属租户（多租户 Phase 2：随 JWT tid 带出；0=平台）
    pub tenant_id: i64,
    /// 被操作资源的目标租户（多租户 Phase 3）
    ///
    /// 仅当操作者租户与目标资源租户不一致（平台代管他租户资源）时由 handler 写入；
    /// 二者一致或无目标租户上下文时为 `None`（写库为 NULL）。
    pub target_tenant_id: Option<i64>,
}

// ==================== 辅助函数 ====================

// ==================== Service 实现 ====================

/// 允许排序的列白名单（数据库列名 snake_case；前端 prop 经 camel_to_snake 归一后匹配）。
///
/// 覆盖操作日志业务展示列；`oper_param` / `oper_before` / `json_result` 等大字段与
/// `tenant_id` / `target_tenant_id` 等内部列不开放动态排序。
const SORTABLE_COLUMNS: &[(&str, OperLogColumn)] = &[
    ("oper_id", OperLogColumn::OperId),
    ("title", OperLogColumn::Title),
    ("business_type", OperLogColumn::BusinessType),
    ("oper_name", OperLogColumn::OperName),
    ("operator_type", OperLogColumn::OperatorType),
    ("dept_name", OperLogColumn::DeptName),
    ("oper_ip", OperLogColumn::OperIp),
    ("status", OperLogColumn::Status),
    ("oper_time", OperLogColumn::OperTime),
    ("cost_time", OperLogColumn::CostTime),
];

/// 操作日志模块 Service
#[derive(Clone)]
pub struct SysOperLogService {
    oper_log_repo: SysOperLogRepository,
    /// HMAC 防篡改链上下文（`None` = 未启用；scheduler 等无共享态上下文的构造点保持降级）
    chain: Option<OperChainCtx>,
}

impl SysOperLogService {
    pub fn new(db: DatabaseConnection) -> Self {
        Self {
            oper_log_repo: SysOperLogRepository::new(db),
            chain: None,
        }
    }

    /// 构造带 HMAC 防篡改链能力的 Service（state 装配专用）
    ///
    /// `jwt_secret`：运行时 JWT 签名密钥，链密钥由其派生
    /// （HMAC-SHA256(jwt_secret, "stepby-oper-chain")），不落盘不入日志。
    pub fn with_chain(
        db: DatabaseConnection,
        store: Arc<dyn SharedStore>,
        jwt_secret: &str,
    ) -> Self {
        Self {
            oper_log_repo: SysOperLogRepository::new(db),
            chain: Some(OperChainCtx {
                store,
                key: derive_chain_key(jwt_secret),
            }),
        }
    }

    /// 分页查询操作日志
    ///
    /// 支持 title 模糊、business_type 精确、oper_name 模糊、status 精确、时间范围筛选
    pub async fn get_oper_log_page(
        &self,
        query: OperLogQueryDto,
        tenant_scope: Option<i64>,
    ) -> Result<(Vec<SysOperLogModel>, u64), ServiceError> {
        let page = PageDomain::from(&query);
        let offset = page.offset();
        let limit = page.limit();
        // 动态排序：白名单命中才生效，未命中/缺省由 repository 回退默认排序
        let sort = page.order_by_column.as_deref().and_then(|prop| {
            sort::resolve_column::<crate::entity::sys_oper_log::Entity>(prop, SORTABLE_COLUMNS)
                .map(|col| SortOrder::new(col, sort::parse_direction(page.is_asc.as_deref())))
        });

        let __time_range = crate::common::datetime::parse_query_range(
            query.begin_time.as_deref(),
            query.end_time.as_deref(),
        )?;
        let begin = __time_range.begin;
        let end = __time_range.end;

        let (rows, total) = self
            .oper_log_repo
            .find_page_filtered(
                offset,
                limit,
                query.title.as_deref(),
                query.business_type,
                query.oper_name.as_deref(),
                query.status.as_deref(),
                begin,
                end,
                query.last_id,
                tenant_scope,
                query.tenant_id,
                sort,
            )
            .await?;
        Ok((rows, total))
    }

    /// 导出操作日志（受 EXPORT_MAX_ROWS 限制，绕过 PageDomain 的 100 行截断）
    ///
    /// 与 `get_oper_log_page` 的差异：使用 EXPORT_MAX_ROWS 作为 limit，
    /// 而非 PageDomain.limit()（受 MAX_PAGE_SIZE=100 限制），避免静默截断。
    pub async fn export_oper_logs(
        &self,
        query: OperLogQueryDto,
        tenant_scope: Option<i64>,
    ) -> Result<Vec<SysOperLogModel>, ServiceError> {
        let page = PageDomain::from(&query);
        // 导出与页面列表同序：动态排序白名单解析口径一致
        let sort = page.order_by_column.as_deref().and_then(|prop| {
            sort::resolve_column::<crate::entity::sys_oper_log::Entity>(prop, SORTABLE_COLUMNS)
                .map(|col| SortOrder::new(col, sort::parse_direction(page.is_asc.as_deref())))
        });
        let __time_range = crate::common::datetime::parse_query_range(
            query.begin_time.as_deref(),
            query.end_time.as_deref(),
        )?;
        let begin = __time_range.begin;
        let end = __time_range.end;

        let (rows, _) = self
            .oper_log_repo
            .find_page_filtered(
                0,
                crate::common::page::EXPORT_MAX_ROWS,
                query.title.as_deref(),
                query.business_type,
                query.oper_name.as_deref(),
                query.status.as_deref(),
                begin,
                end,
                None, // 导出固定走 OFFSET 全量路径，不走 keyset
                tenant_scope,
                query.tenant_id,
                sort,
            )
            .await?;
        Ok(rows)
    }

    /// 批量删除操作日志（物理删除）
    ///
    /// 多租户：`tenant_scope = Some(tid)` → 仅删除本租户（含代管目标为本租户）日志；
    /// `None`（平台）→ 不过滤。
    ///
    /// 批次十九收尾（链感知保留）：**批量删除是第三个物理删除路径**（此前漏网——
    /// e2e 批量删除用例实测制造断链 #48021）。编排：待删链行按"链行序相邻且中间
    /// 无幸存链行"切连续段，**每段一个锚点**（散段删除需多锚点：单锚点会让不同
    /// 幸存行的种子判定错配），事务内先锚点们后删除原子提交。
    ///
    /// **不变式（批七十四 B5）**：锚点段只能为"本次确实会被 DELETE 影响"的行登记。
    /// 段切分需要在**全链行范围**上看见幸存行（链跨租户全局串联，边界判定必须完整），
    /// 但待删集合必须先经 `filter_ids_in_scope` 收敛到授权集——否则租户传他租 id 时
    /// 删除 0 行却仍写入"已删除"锚点，等于伪造他租日志的防篡改状态。
    /// 回归锁见 `integration_tests::sys_oper_log::it_opl_delete_anchor_follows_tenant_scope`。
    pub async fn delete_oper_logs(
        &self,
        mut oper_ids: Vec<i64>,
        tenant_scope: Option<i64>,
    ) -> Result<(), ServiceError> {
        if oper_ids.is_empty() {
            return Ok(());
        }
        oper_ids.sort_unstable();
        oper_ids.dedup();
        let db = self.base_db().clone();

        // **先收敛为"授权集"再切锚点段**（批七十四 B5 修的真缺陷）：
        // 原实现直接用调用方传入的 oper_ids 求 min/max、切段并登记锚点，而 DELETE
        // 却带 tenant_scope 过滤 ⇒ 租户操作者传入**他租的 oper_id** 时，删除被正确挡住
        // （0 行），锚点却照样按请求集 INSERT。锚点是 verify-chain 补缺口的种子，
        // 于是"删不掉任何行"反而**伪造了他租日志的防篡改状态**（跨租户写副作用 +
        // 审计完整性可被低权者污染）。
        // 谓词与 delete_by_ids_conn 同源（同一 apply_tenant_scope）⇒ 两者影响面不可能漂移。
        let oper_ids = self
            .oper_log_repo
            .filter_ids_in_scope(&db, &oper_ids, tenant_scope)
            .await
            .map_err(|e| ServiceError::internal("可删集合筛选失败").with_source(e))?;
        if oper_ids.is_empty() {
            // 请求的 id 全不在本租户范围内：既不删、也**不登记任何锚点**
            return Ok(());
        }
        // 区间端点由**值**导出（`chain_range`），不取 `first()/last()`：
        // 授权集来自 `filter_ids_in_scope` 那一查（无 ORDER BY ⇒ 顺序由 DB 扫描序决定），
        // 首尾不保证是两端。传反的 min/max 会让 `find_chain_rows_in_range` 的
        // `gte AND lte` **恒空** ⇒ 一段锚点都不登记而 DELETE 照跑 ⇒ 链上留下无人认领的
        // 缺口（b89 项 3；取证与单元锁见 `oper_log_chain_seed::chain_range`）。
        let Some((min_id, max_id)) = chain_range(&oper_ids) else {
            // 上面已判空集提前返回；这里取不到只可能是空集，**不得**用 expect/unwrap
            // 把"区间取不到"变成 panic（工程基线：宁可整条路径不做，也不留下半截副作用）。
            return Ok(());
        };

        // 待删链行与范围内全部链行（含幸存）——段切分基准。
        //
        // b337：**先持链锁再读**。段切分读到的快照必须是"挂链方不会再改"的那一份，
        // 否则会在锚点之外留下一个已挂链又已删除的 id（verify 误报 broken，见
        // `lock_chain_for_delete` 的交错序）。锁覆盖到事务提交为止（HeldLock 出作用域释放）。
        let _chain_lock = self.lock_chain_for_delete().await?;
        let all_chain = self
            .oper_log_repo
            .find_chain_rows_in_range(&db, min_id, max_id)
            .await
            .map_err(|e| ServiceError::internal("链行范围查询失败").with_source(e))?;
        // 散段切分：与按时间范围清理路径**同一纯函数**（判据不得两处各写一遍）
        let id_set: std::collections::HashSet<i64> = oper_ids.iter().copied().collect();
        let segments = segment_chain_runs(&all_chain, &id_set);

        // 无链行 ⇒ 删除不影响链，直接删（仍走事务保持路径一致）
        let anchor_repo = BaseRepository::<SysLogArchiveAnchor>::new(db.clone());
        let now = crate::common::datetime::now_naive();
        let tx = db
            .begin()
            .await
            .map_err(|e| ServiceError::internal("开启删除事务失败").with_source(e))?;
        for (first, last, last_hash) in &segments {
            let anchor = AnchorActiveModel {
                anchor_id: NotSet,
                first_oper_id: Set(*first),
                last_oper_id: Set(*last),
                last_chain_hash: Set(last_hash.clone()),
                deleted_count: Set(0), // 批量删除按行数统计口径无意义，置 0（锚点语义仅链行边界）
                mode: Set("manual".to_string()),
                archive_object_key: Set(None),
                deleted_at: Set(now),
            };
            anchor_repo
                .insert_conn(&tx, anchor)
                .await
                .map_err(|e| ServiceError::internal("删除锚点登记失败").with_source(e))?;
        }
        self.oper_log_repo
            .delete_by_ids_conn(&tx, &oper_ids, tenant_scope)
            .await
            .map_err(|e| ServiceError::internal("批量删除失败").with_source(e))?;
        tx.commit()
            .await
            .map_err(|e| ServiceError::internal("删除事务提交失败").with_source(e))?;
        if !segments.is_empty() {
            tracing::info!(
                segments = segments.len(),
                ids = oper_ids.len(),
                "批量删除完成（散段锚点已登记）"
            );
        }
        Ok(())
    }

    /// 清空操作日志（仅删除 N 天前的日志，保留最近 N 天用于审计）
    ///
    /// 修复 P0-R81-010：原 clean_oper_logs 物理删除全部日志，违反审计合规。
    /// 现仅删除 `days` 天前的日志，默认 30 天。
    /// 配合 handler 层 tracing::warn! 记录操作者信息。
    ///
    /// **批七十五 B3（链完整性）**：本路径原先直接 `delete_older_than` 裸物理删除，
    /// 与同端点的"带时间参数"分支（`delete_by_range` → `register_anchor_and_delete`）
    /// 行为不一致——删了链行却不登记锚点，verify-chain 会用错种子：先误报 broken，
    /// 而 broken 之后短路使**断点之后的真篡改永久不可见**。这是批七十四 B5 的同族第三例
    /// （前两例：批量删除的请求集未收敛成授权集、租户档时间范围只登记一条整区间锚点）。
    /// 现在两个分支共用同一编排，锚点谓词与删除谓词来自同一个 `cond`，不可能漂移。
    pub async fn clean_oper_logs(
        &self,
        days: i64,
        tenant_scope: Option<i64>,
    ) -> Result<u64, ServiceError> {
        let cutoff = crate::common::datetime::now_naive() - chrono::Duration::days(days);
        let cond = SysOperLogRepository::cutoff_condition(cutoff, tenant_scope);
        self.register_anchor_and_delete(cond, LogRetentionMode::Delete, None)
            .await
    }

    /// 清理 N 天前的操作日志（按 oper_time 过滤，保留最近 N 天）
    ///
    /// 供定时任务 cleanup_expired_logs 调用（P0-R81-019）。
    /// 默认保留 90 天，避免操作日志无限增长导致生产崩溃。
    ///
    /// 批次十九（链感知保留，福哥拍板）：`mode` 三档（`[sys_log].retention_mode`）——
    /// - `Keep`：显式保留档，清理空转（容量交给部署方，聚合性能由大屏时间窗兜底）；
    /// - `Delete`：删除前登记锚点（链行边界 + 被删尾行 hash），verify-chain 语义保持；
    /// - `Archive`：删除前导出被删行 JSONL 到存储后端（出厂档）+ 锚点关联对象 key。
    pub async fn cleanup_old_logs(
        &self,
        days: i64,
        mode: LogRetentionMode,
        archive_storage: Option<std::sync::Arc<dyn crate::storage::StorageBackend>>,
    ) -> Result<u64, ServiceError> {
        if mode == LogRetentionMode::Keep {
            return Ok(0);
        }
        let cutoff = crate::common::datetime::now_naive() - chrono::Duration::days(days);
        // 后台定时清理无操作人上下文，按平台视角（None）全量清理
        let cond = SysOperLogRepository::cutoff_condition(cutoff, None);
        self.register_anchor_and_delete(cond, mode, archive_storage)
            .await
    }

    /// 按显式 cutoff 清理（[`Self::cleanup_old_logs`] 的泛化形态）。
    ///
    /// 集成测试黄金路径与运维工具可直接指定时间切点；生产调度走 days 版本。
    pub async fn cleanup_before(
        &self,
        cutoff: chrono::NaiveDateTime,
        mode: LogRetentionMode,
        archive_storage: Option<std::sync::Arc<dyn crate::storage::StorageBackend>>,
    ) -> Result<u64, ServiceError> {
        if mode == LogRetentionMode::Keep {
            return Ok(0);
        }
        let cond = SysOperLogRepository::cutoff_condition(cutoff, None);
        self.register_anchor_and_delete(cond, mode, archive_storage)
            .await
    }

    /// 按时间范围清理操作日志（物理删除 `[begin, end]` 区间的日志，`end` 含当日）
    ///
    /// 供 `DELETE /monitor/operlog/clean?params[beginTime]=&params[endTime]=` 使用：
    /// 传入 `begin_time` / `end_time`（`%Y-%m-%d`）显式清理指定时间段的日志。
    /// **两个边界必须同时提供**：单侧缺省会被 `range_condition` 解释成"从该侧起的全部"，
    /// 只给 `begin` 等于删到今天、只给 `end` 等于删掉全部历史——两者都不是调用方
    /// 能表达的意图，属破坏性操作的输入必须整批可判定。解析失败返回 `bad_request`。
    ///
    /// 批次十九：手动区间清理**同样锚点登记**（防篡改链互斥修复的另一半——手动
    /// clean 删中间段与 cleanup 删尾段一样会断链）。归档导出仅挂在 cleanup job 的
    /// Archive 档（管理员显式区间清理视为知情操作，不重复归档）。
    pub async fn clean_oper_logs_by_range(
        &self,
        begin_time: Option<String>,
        end_time: Option<String>,
        tenant_scope: Option<i64>,
    ) -> Result<u64, ServiceError> {
        // b419：判据收敛到 `common::cleanup_range`（与 logininfor/frontendError 同一份）。
        // 本函数原有实现已要求"两侧齐备 + 空白串不算提供"，但另两处没有——三份判据
        // 迟早漂；现在只有一份，单侧/空白/倒置的 400 语义在全仓一致。
        let Some(range) = crate::common::cleanup_range::parse_cleanup_range(
            begin_time.as_deref(),
            end_time.as_deref(),
        )?
        else {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.common.cleanup_range_both_required"
            )));
        };
        let cond =
            SysOperLogRepository::range_condition(Some(range.begin), Some(range.end), tenant_scope);
        self.register_anchor_and_delete(cond, LogRetentionMode::Delete, None)
            .await
    }

    /// 链感知删除编排：锚点登记 + 物理删除（同一事务原子提交）
    ///
    /// 步骤：
    /// 1. 事务外窗口统计（条件指向过去时间，无并发写入竞态）；
    /// 2. `Archive` 模式：事务外导出 JSONL（导出失败 fail-closed 中止，数据保留）；
    /// 3. 事务内：**逐段**先写锚点行、后执行删除——锚点失败回滚（无锚点不可删，
    ///    否则断链），删除失败回滚（无孤儿锚点，否则 verify 会把幸存行误判为断裂）。
    ///    段判据与 `delete_oper_logs` 同源（`segment_chain_runs`），见下方"锚点段计算"注释。
    ///
    /// `archive_storage`：Archive 档导出后端（scheduler 注入出厂档；`None` + Archive
    /// = 配置矛盾，fail-closed 拒绝清理）。多段时各锚点指向**同一** JSONL
    /// （导出按窗口全量，段只是链相邻性边界，不是归档分卷）。
    async fn register_anchor_and_delete(
        &self,
        cond: sea_orm::Condition,
        mode: LogRetentionMode,
        archive_storage: Option<std::sync::Arc<dyn crate::storage::StorageBackend>>,
    ) -> Result<u64, ServiceError> {
        let db = self.oper_log_repo.base().db();
        let stats = self
            .oper_log_repo
            .delete_window_stats(db, cond.clone())
            .await
            .map_err(|e| ServiceError::internal("清理窗口统计失败").with_source(e))?;
        if stats.total_rows == 0 {
            return Ok(0);
        }

        // Archive 档导出（事务外）：需要存储后端；缺失即配置矛盾，拒绝删除
        //
        // b310：保留 (存储句柄, key)，供事务失败时**补偿删除**已写入的对象。
        // 原实现只留 key：锚点登记或删除在事务内失败（回滚）后，那份整窗口 JSONL
        // 仍留在存储里，而没有任何锚点指向它——下载端点按 anchor_id 取对象，这份文件
        // 永远读不到、也不会被任何轮转清理（孤儿），却实实在在占着磁盘并含完整操作日志。
        let mut archive: Option<(std::sync::Arc<dyn crate::storage::StorageBackend>, String)> =
            None;
        if mode == LogRetentionMode::Archive {
            let storage = archive_storage.ok_or_else(|| {
                ServiceError::internal(
                    "retention_mode=archive 但清理任务未注入存储后端（配置矛盾，fail-closed）",
                )
            })?;
            let key = self.export_archive_jsonl(&storage, &cond).await?;
            archive = Some((storage, key));
        }
        let archive_key: Option<String> = archive.as_ref().map(|(_, key)| key.clone());

        // b337：段切分与删除必须与挂链互斥（见 `lock_chain_for_delete`），且窗口统计要在
        // **持锁后重算**——首次统计发生在归档导出之前（大表可达数十秒），期间窗口内的
        // NULL 行可能已被挂链；用旧统计切段会把一个真实的锚点边界当成"无链行"跳过。
        // 锁覆盖到事务提交（HeldLock 出作用域时 CAS 释放）。
        let _chain_lock = self.lock_chain_for_delete().await?;
        let stats = self
            .oper_log_repo
            .delete_window_stats(db, cond.clone())
            .await
            .map_err(|e| ServiceError::internal("清理窗口统计（持锁重算）失败").with_source(e))?;
        if stats.total_rows == 0 {
            // 归档导出期间窗口已被别的清理方删空：本卷归档没有任何锚点会指向它，
            // 按与事务失败**同一条**补偿路径删掉（b310：无主归档不可下载、不受轮转清理）
            if let Some((storage, key)) = archive {
                match storage.delete(ARCHIVE_STORAGE_DIR, 0, &key).await {
                    Ok(()) => tracing::warn!(
                        archive_key = %key,
                        "清理窗口已被并发清空，已补偿删除本次归档（未删除任何行）"
                    ),
                    Err(del) => tracing::error!(
                        archive_key = %key,
                        error = %del,
                        "清理窗口已被并发清空且补偿删除归档失败——存储中留下无主归档对象，需人工清理"
                    ),
                }
            }
            return Ok(0);
        }

        // 锚点段计算：**段内不得含幸存链行**（批七十四 B5 同族修复，判据与批量删除
        // 路径同源 = `segment_chain_runs`）。
        // 连续性用两次 COUNT 比对判定，不为判定加载全量行（平台保留期清理一次可
        // 涉及几十万行，属热路径）：
        // - `chained_rows == 区间链行数` ⇒ 区间内链行**全部**会被删 ⇒ 天然单段（改造前行为）；
        // - 不等 ⇒ 区间内夹着不会被删的幸存链行（租户维度窗口必然如此）⇒ 必须逐段。
        //   单段冒充连续区间的后果不是"少一条锚点"而是**用错种子**：幸存行的真实前驱
        //   是被删掉的边界行，而 `resolve_prev_seed` 只在"段内无幸存行"时才敢用锚点，
        //   前提被踩破 ⇒ 误报 broken，且 verify 遇错即短路 ⇒ 断点之后的真篡改永久不可见。
        // `deleted_count` 记**本次清理操作影响的全行数**（窗口级统计口径）：多段时同一
        // 操作各段重复登记该值，跨段求和无意义（与 archive_object_key 指向同一整窗口
        // JSONL 同理）。
        let segments: Vec<(i64, i64, String)> = match (
            stats.first_chain_oper_id,
            stats.last_chain_oper_id,
            stats.last_chain_hash.clone(),
        ) {
            (Some(first), Some(last), Some(hash)) => {
                let in_range = self
                    .oper_log_repo
                    .count_chain_rows_in_range(db, first, last)
                    .await
                    .map_err(|e| ServiceError::internal("区间链行计数失败").with_source(e))?;
                if in_range == stats.chained_rows {
                    vec![(first, last, hash)]
                } else {
                    let deleted = self
                        .oper_log_repo
                        .find_chained_rows_in_window(db, cond.clone())
                        .await
                        .map_err(|e| ServiceError::internal("待删链行读取失败").with_source(e))?;
                    let all = self
                        .oper_log_repo
                        .find_chain_rows_in_range(db, first, last)
                        .await
                        .map_err(|e| ServiceError::internal("链行范围查询失败").with_source(e))?;
                    let ids: std::collections::HashSet<i64> =
                        deleted.iter().map(|(id, _)| *id).collect();
                    segment_chain_runs(&all, &ids)
                }
            }
            // 纯 NULL 行删除不影响链 ⇒ 不登记锚点（与改造前一致）
            _ => Vec::new(),
        };

        let anchor_repo = BaseRepository::<SysLogArchiveAnchor>::new(db.clone());
        // 事务段整体成为可失败的原子单元：失败时**先补偿删除已写对象**再上抛，
        // 否则留下的孤儿对象既不可下载也不受轮转清理（见上方 archive 注释）。
        let committed: Result<u64, ServiceError> = async {
            let tx = db
                .begin()
                .await
                .map_err(|e| ServiceError::internal("开启清理事务失败").with_source(e))?;

            for (first, last, last_hash) in &segments {
                let anchor = AnchorActiveModel {
                    anchor_id: NotSet,
                    first_oper_id: Set(*first),
                    last_oper_id: Set(*last),
                    last_chain_hash: Set(last_hash.clone()),
                    deleted_count: Set(stats.total_rows),
                    mode: Set(mode.as_str().to_string()),
                    archive_object_key: Set(archive_key.clone()),
                    deleted_at: Set(crate::common::datetime::now_naive()),
                };
                anchor_repo
                    .insert_conn(&tx, anchor)
                    .await
                    .map_err(|e| ServiceError::internal("清理锚点登记失败").with_source(e))?;
            }

            let result = self
                .oper_log_repo
                .delete_by_condition(&tx, cond.clone())
                .await
                .map_err(|e| ServiceError::internal("过期日志删除失败").with_source(e))?;
            tx.commit()
                .await
                .map_err(|e| ServiceError::internal("清理事务提交失败").with_source(e))?;
            Ok(result.rows_affected)
        }
        .await;

        let result_rows = match committed {
            Ok(n) => n,
            Err(e) => {
                if let Some((storage, key)) = archive {
                    // best-effort：补偿删除失败不掩盖原始错误（原始错误才是根因），
                    // 但必须留痕——这条 WARN 是"存储里多了一份无主归档"的唯一线索
                    match storage.delete(ARCHIVE_STORAGE_DIR, 0, &key).await {
                        Ok(()) => tracing::warn!(
                            archive_key = %key,
                            "归档事务失败，已补偿删除本次写入的归档对象（数据保留，清理中止）"
                        ),
                        Err(del) => tracing::error!(
                            archive_key = %key,
                            error = %del,
                            "归档事务失败且补偿删除失败——存储中留下无主归档对象，需人工清理"
                        ),
                    }
                }
                return Err(e);
            }
        };

        tracing::info!(
            deleted = result_rows,
            mode = mode.as_str(),
            segments = segments.len(),
            archive_key = archive_key.as_deref().unwrap_or("-"),
            "oper_log 清理完成（链感知锚点已登记）"
        );
        Ok(result_rows)
    }

    /// 导出被删窗口全行为 JSONL（逐行 serde 序列化，分批查询控制内存峰值）
    ///
    /// 对象 key：`anchor_{first}_{last}_{ts}.jsonl`；单卷超 [`ARCHIVE_MAX_BYTES`]
    /// 即 fail-closed（错误上抛，清理中止，数据保留）。
    async fn export_archive_jsonl(
        &self,
        storage: &std::sync::Arc<dyn crate::storage::StorageBackend>,
        cond: &sea_orm::Condition,
    ) -> Result<String, ServiceError> {
        let mut buf: Vec<u8> = Vec::new();
        let mut first_oper_id: Option<i64> = None;
        let mut last_oper_id: Option<i64> = None;
        let mut offset: u64 = 0;
        loop {
            let rows = self
                .oper_log_repo
                .fetch_archive_batch(
                    self.oper_log_repo.base().db(),
                    cond.clone(),
                    offset,
                    ARCHIVE_BATCH_ROWS,
                )
                .await
                .map_err(|e| ServiceError::internal("归档导出读取失败").with_source(e))?;
            if rows.is_empty() {
                break;
            }
            for row in &rows {
                if first_oper_id.is_none() {
                    first_oper_id = Some(row.oper_id);
                }
                last_oper_id = Some(row.oper_id);
                serde_json::to_writer(&mut buf, row)
                    .map_err(|e| ServiceError::internal("归档序列化失败").with_source(e))?;
                buf.push(b'\n');
            }
            offset += rows.len() as u64;
            if buf.len() > ARCHIVE_MAX_BYTES {
                // b475：fail-closed 提示走 i18n（口径：怎么改才能继续——缩窗口 / 外部归档），
                // 硬编码中文串对 en 使用者是乱码页面（i18n 形状锁同族）
                return Err(ServiceError::internal(&crate::tr!(
                    "error.oper_log.archive_overflow"
                )));
            }
            if (rows.len() as u64) < ARCHIVE_BATCH_ROWS {
                break;
            }
        }
        let (first, last) = (
            first_oper_id.ok_or_else(|| ServiceError::internal("归档窗口为空"))?,
            last_oper_id.unwrap_or_default(),
        );
        let key = format!(
            "anchor_{first}_{last}_{}.jsonl",
            chrono::Local::now().format("%Y%m%d%H%M%S")
        );
        storage
            .save(ARCHIVE_STORAGE_DIR, 0, &key, "", &buf)
            .await
            .map_err(|e| ServiceError::internal("归档对象写入失败").with_source(e))?;
        Ok(key)
    }

    /// 归档锚点分页列表（批次十九收尾：归档下载 UI 的数据源，平台专属）
    ///
    /// 返回 (锚点行, 总数)；按 anchor_id 倒序（最新清理在前）。
    pub async fn list_archive_anchors(
        &self,
        page_num: u64,
        page_size: u64,
    ) -> Result<(Vec<crate::entity::sys_log_archive_anchor::Model>, u64), ServiceError> {
        // b483：与其余列表端点同源——offset/limit 成对推导，越界时由 page_args 上报
        // `x-page-num-clamped` / `x-page-size-clamped`（旧实现的两次 clamp 静默替换）。
        let (offset, page_size) = crate::common::page::page_args(page_num, page_size);
        let selector = SysLogArchiveAnchor::find()
            .order_by_desc(crate::entity::sys_log_archive_anchor::Column::AnchorId);
        let total = selector
            .clone()
            .count(self.base_db())
            .await
            .map_err(|e| ServiceError::internal("锚点计数失败").with_source(e))?;
        let rows = selector
            .offset(offset)
            .limit(page_size)
            .all(self.base_db())
            .await
            .map_err(|e| ServiceError::internal("锚点查询失败").with_source(e))?;
        Ok((rows, total))
    }

    /// 归档对象读取（平台专属下载端点后端，字节流）
    pub async fn read_archive_object(
        &self,
        anchor_id: i64,
        storage: &std::sync::Arc<dyn crate::storage::StorageBackend>,
    ) -> Result<(String, Vec<u8>), ServiceError> {
        let anchor_repo = BaseRepository::<SysLogArchiveAnchor>::new(self.base_db().clone());
        let anchor = anchor_repo
            .find_by_id(anchor_id)
            .await
            .map_err(|e| ServiceError::internal("锚点查询失败").with_source(e))?
            .ok_or_else(|| {
                ServiceError::not_found(&crate::tr!("error.oper_log.anchor_not_found"))
            })?;
        let key = anchor.archive_object_key.ok_or_else(|| {
            ServiceError::bad_request(&crate::tr!("error.oper_log.archive_not_ready"))
        })?;
        let bytes = storage
            .read(ARCHIVE_STORAGE_DIR, 0, &key)
            .await
            .map_err(|e| ServiceError::internal("归档对象读取失败").with_source(e))?
            .ok_or_else(|| {
                ServiceError::not_found(&crate::tr!("error.oper_log.archive_object_missing"))
            })?;
        Ok((key, bytes))
    }

    fn base_db(&self) -> &sea_orm::DatabaseConnection {
        self.oper_log_repo.base().db()
    }

    /// 审计大屏统计：按业务类型聚合
    ///
    /// `tenant_scope`：租户操作者 → `Some(tid)` 仅统计本租户；平台 → `None` 全量。
    /// `window_start`：统计窗口下界（None = 全历史）——大屏链路统一传窗口，见
    /// `get_audit_stats`；仪表盘 stats-by-type 链路保持全历史。
    pub async fn stats_by_business_type(
        &self,
        tenant_scope: Option<i64>,
        window_start: Option<chrono::NaiveDateTime>,
    ) -> Result<Vec<AuditBusinessTypeStat>, ServiceError> {
        let rows = self
            .oper_log_repo
            .stats_by_business_type(tenant_scope, window_start)
            .await?;
        Ok(rows
            .into_iter()
            .map(|(bt, cnt)| AuditBusinessTypeStat {
                business_type: bt.unwrap_or(0),
                count: cnt,
            })
            .collect())
    }

    /// 操作日志业务类型分布（仪表盘饼图专用聚合接口，G5）
    ///
    /// 直接基于库内全量 GROUP BY business_type 聚合，替代前端拉取 pageSize=1000
    /// 全量明细后再在客户端分组的低效做法。
    /// 业务类型编码对齐既有约定：1=新增(insert) 2=修改(update) 3=删除(delete) 0/其他=其他(other)。
    pub async fn oper_log_type_stats(
        &self,
        tenant_scope: Option<i64>,
        days: Option<i64>,
    ) -> Result<OperLogTypeStatsVo, ServiceError> {
        // b437：`days` 与 `/monitor/operlog/stats` 的窗口同源（同一 `stats_window_start`）。
        //
        // 立案：大屏上六张图共用 7/14/30 选择器，唯独"操作类型分布"是全历史
        // （此端点没有窗口参数）。用户切到"近 7 天"后看这张图，会得出
        // "近一周导出 0 次"之外完全相反的结论——它不是"近一周"的数，是"上线以来"的数。
        // 传 `None` 保留旧的全历史语义（首页 widget 用，它没有窗口选择器）。
        let window_start = days.map(Self::stats_window_start);
        let rows = self
            .oper_log_repo
            .stats_by_business_type(tenant_scope, window_start)
            .await?;
        let mut vo = OperLogTypeStatsVo {
            insert: 0,
            update: 0,
            delete: 0,
            export: 0,
            import: 0,
            force_logout: 0,
            gen_code: 0,
            clean: 0,
            other: 0,
        };
        for (bt, cnt) in rows {
            match bt.unwrap_or(0) {
                1 => vo.insert += cnt,
                2 => vo.update += cnt,
                3 => vo.delete += cnt,
                // b437：5/6/7/8/9 此前全被折进 `other`——于是"操作类型分布"里
                // 导出、导入、强退、生成代码、清空五类共用同一个扇区，图上写着"其他"，
                // 而审计最关心的"谁在导出数据"根本点不出来。
                5 => vo.export += cnt,
                6 => vo.import += cnt,
                7 => vo.force_logout += cnt,
                8 => vo.gen_code += cnt,
                9 => vo.clean += cnt,
                _ => vo.other += cnt,
            }
        }
        Ok(vo)
    }

    /// 审计大屏统计：操作人 Top N
    pub async fn stats_top_operators(
        &self,
        limit: u64,
        tenant_scope: Option<i64>,
        window_start: Option<chrono::NaiveDateTime>,
    ) -> Result<Vec<AuditOperatorStat>, ServiceError> {
        let rows = self
            .oper_log_repo
            .stats_top_operators(limit, tenant_scope, window_start)
            .await?;
        Ok(rows
            .into_iter()
            .map(|(name, cnt)| AuditOperatorStat {
                oper_name: name,
                count: cnt,
            })
            .collect())
    }

    /// 审计大屏统计：操作模块（title）Top N
    ///
    /// title 可能是中文原文或 i18n key（module.*），这里统一经 module_title() 翻译后返回，
    /// 保证前端展示为可读模块名。
    pub async fn stats_top_modules(
        &self,
        limit: u64,
        tenant_scope: Option<i64>,
        window_start: Option<chrono::NaiveDateTime>,
    ) -> Result<Vec<AuditModuleStat>, ServiceError> {
        let rows = self
            .oper_log_repo
            .stats_top_modules(limit, tenant_scope, window_start)
            .await?;
        Ok(rows
            .into_iter()
            .map(|(name, cnt)| AuditModuleStat {
                module_name: crate::common::i18n::module_title(&name).into_owned(),
                count: cnt,
            })
            .collect())
    }

    /// 异常操作告警状态检测
    ///
    /// 在一个时间窗口内，检测：
    /// - 失败率是否超过 `fail_rate_threshold`（百分比）
    /// - 是否有操作人失败 Burst >= `fail_threshold`
    /// - 是否有模块失败 Burst >= `fail_threshold`
    ///
    /// 任一命中即 `alert_triggered = true`，供前端展示告警横幅。
    ///
    /// `tenant_scope`：租户操作者 → `Some(tid)` 仅统计本租户；平台 → `None` 全量。
    pub async fn get_alarm_status(
        &self,
        window_minutes: i64,
        fail_threshold: i64,
        fail_rate_threshold: i64,
        tenant_scope: Option<i64>,
    ) -> Result<AlarmStatusVo, ServiceError> {
        let (total, fail) = self
            .oper_log_repo
            .failure_stats_in_window(window_minutes, tenant_scope)
            .await?;
        let (fail_rate, fail_rate_alarm) = eval_fail_rate(total, fail, fail_rate_threshold);

        let operator_bursts: Vec<AlarmItem> = self
            .oper_log_repo
            .failure_burst_operators(window_minutes, fail_threshold, tenant_scope)
            .await?
            .into_iter()
            .map(|(name, cnt)| AlarmItem { name, count: cnt })
            .collect();

        let module_bursts: Vec<AlarmItem> = self
            .oper_log_repo
            .failure_burst_modules(window_minutes, fail_threshold, tenant_scope)
            .await?
            .into_iter()
            .map(|(name, cnt)| AlarmItem {
                name: crate::common::i18n::module_title(&name).into_owned(),
                count: cnt,
            })
            .collect();

        let alert_triggered =
            fail_rate_alarm || !operator_bursts.is_empty() || !module_bursts.is_empty();

        Ok(AlarmStatusVo {
            config: AlarmConfig {
                window_minutes,
                fail_threshold,
                fail_rate_threshold,
            },
            total_in_window: total,
            fail_in_window: fail,
            fail_rate: (fail_rate * 100.0).round() / 100.0,
            fail_rate_alarm,
            operator_bursts,
            module_bursts,
            alert_triggered,
        })
    }

    /// 审计大屏统计：最近 N 天每日成功/失败
    ///
    /// `tenant_scope`：租户操作者 → `Some(tid)` 仅统计本租户；平台 → `None` 全量。
    pub async fn stats_daily(
        &self,
        days: i64,
        tenant_scope: Option<i64>,
    ) -> Result<Vec<AuditDailyStat>, ServiceError> {
        let rows = self.oper_log_repo.stats_daily(days, tenant_scope).await?;
        Ok(rows
            .into_iter()
            .map(|(date, success, fail)| AuditDailyStat {
                date,
                success,
                fail,
            })
            .collect())
    }

    /// 审计大屏统计：汇总数据
    ///
    /// `tenant_scope`：租户操作者 → `Some(tid)` 仅统计本租户；平台 → `None` 全量。
    /// `window_start`：统计窗口下界（None = 全历史）。
    pub async fn stats_summary(
        &self,
        tenant_scope: Option<i64>,
        window_start: Option<chrono::NaiveDateTime>,
    ) -> Result<AuditSummary, ServiceError> {
        let (total, success, fail) = self
            .oper_log_repo
            .stats_summary(tenant_scope, window_start)
            .await?;
        Ok(AuditSummary {
            total,
            success,
            fail,
        })
    }

    /// 统计窗口起点（与 repository stats_daily 的公式严格一致）：
    /// today - (days-1) 的**本地** 0 点，保证 summary/分布/Top 与 daily 覆盖同一日期区间
    ///
    /// b346：日界从 UTC 改本地——三类产物（summary / 分布 / 趋势）必须同窗口，
    /// 而趋势的桶已按本地日切（`datetime::day_bucket_sql`）。
    fn stats_window_start(days: i64) -> chrono::NaiveDateTime {
        let start = crate::common::datetime::today_local() - chrono::Duration::days(days - 1);
        crate::common::datetime::local_day_start_utc(start)
            .unwrap_or_else(|| start.and_time(chrono::NaiveTime::MIN))
    }

    /// 综合审计统计（一次性返回所有大屏数据）
    ///
    /// `tenant_scope`：租户操作者 → `Some(tid)` 仅统计本租户；平台 → `None` 全量。
    ///
    /// 批次十九 P2（福哥拍板）：summary / 业务类型分布 / Top 操作人 / Top 模块统一
    /// 加 `days` 时间窗（与前端大屏 7/14/30 选择器同源），聚合数据量从"全表"收敛
    /// 到"窗口内"——保留期（`[sys_log].retention_days`）封顶总量后，窗口进一步把
    /// 聚合复杂度与窗口数据量挂钩，不再随保留窗总量线性上升。窗口起点公式与
    /// `stats_daily` 严格一致（today - (days-1) 的 0 点）。
    pub async fn get_audit_stats(
        &self,
        days: i64,
        tenant_scope: Option<i64>,
    ) -> Result<AuditStatsVo, ServiceError> {
        let window_start = Self::stats_window_start(days);
        // 批次十八性能修复：五路聚合查询并行化（原串行 sum → 并行 max）。
        // oper_log 随 e2e/生产持续增长（SQLite GROUP BY 全表扫 + 临时 B-tree），
        // 串行总耗时线性恶化并打破审计大屏 e2e 的 networkidle 窗口（F4 偶发 30s
        // goto 超时实证）；五查询相互独立，tokio::join! 语义不变。
        let (summary, business_types, top_operators, top_modules, daily) = tokio::join!(
            self.stats_summary(tenant_scope, Some(window_start)),
            self.stats_by_business_type(tenant_scope, Some(window_start)),
            self.stats_top_operators(10, tenant_scope, Some(window_start)),
            self.stats_top_modules(10, tenant_scope, Some(window_start)),
            self.stats_daily(days, tenant_scope),
        );
        Ok(AuditStatsVo {
            summary: summary?,
            business_types: business_types?,
            top_operators: top_operators?,
            top_modules: top_modules?,
            daily: daily?,
        })
    }

    /// 审计合规报告（比 stats 更详细，包含异常事件列表）
    ///
    /// 用于前端"导出合规报告 PDF"功能，一次性返回报告所需的全部数据：
    /// - summary：操作总数 / 成功 / 失败汇总
    /// - business_types：业务类型分布
    /// - top_operators：Top 10 活跃用户
    /// - daily：最近 N 天每日趋势
    /// - anomalies：最近 50 条异常操作（status=1 失败的写操作）
    /// - generated_at / period_from / period_to：报告周期元数据
    ///
    /// `tenant_scope`：租户操作者 → `Some(tid)` 仅统计本租户；平台 → `None` 全量。
    ///
    /// 批次十九：报告口径与审计大屏同步窗口化——原来 summary 全历史 / daily 窗口
    /// 的割裂口径统一为 days 窗口（报告周期语义本就是窗口）。
    pub async fn get_compliance_report(
        &self,
        days: i64,
        tenant_scope: Option<i64>,
    ) -> Result<ComplianceReportVo, ServiceError> {
        let window_start = Self::stats_window_start(days);
        let summary = self.stats_summary(tenant_scope, Some(window_start)).await?;
        let business_types = self
            .stats_by_business_type(tenant_scope, Some(window_start))
            .await?;
        let top_operators = self
            .stats_top_operators(10, tenant_scope, Some(window_start))
            .await?;
        let top_modules = self
            .stats_top_modules(10, tenant_scope, Some(window_start))
            .await?;
        let daily = self.stats_daily(days, tenant_scope).await?;
        let anomaly_models = self
            .oper_log_repo
            .find_recent_anomalies(50, tenant_scope)
            .await?;
        let anomalies = anomaly_models
            .into_iter()
            .map(|m| OperLogAnomaly {
                oper_id: m.oper_id,
                // 与 stats_top_modules / xlsx 导出一致：module.* 键翻成中文，避免报告露裸键
                title: anomaly_display_title(m.title.as_deref()),
                oper_name: m.oper_name.unwrap_or_default(),
                oper_url: m.oper_url.unwrap_or_default(),
                oper_ip: m.oper_ip.unwrap_or_default(),
                error_msg: m.error_msg.unwrap_or_default(),
                // b273（Q-1）：oper_time 是业务数据字段——库值 UTC，裸 format 会被前端按
                // "空格分隔串=本地时间"契约解析（+08 部署显示早 8 小时，与同页 daily 趋势
                // 的 UTC 日界对不上）。统一经 format_utc_naive_local 换算成真本地墙钟。
                // 注意：`ChainPayload::from_model` 里同形状的 format 是**链哈希载荷规范化
                // 输入**，绝不能跟着换算（会破全链历史哈希）。
                oper_time: m
                    .oper_time
                    .map(crate::common::datetime::format_utc_naive_local)
                    .unwrap_or_default(),
            })
            .collect();

        // b273（Q-1）立的"周期元数据与查询窗口同源"仍然成立，b346 把两侧的基准一起换成
        // **本地日**：原先两侧都用 today_utc（自洽但错位——窗口是「北京 08:00 … 次日 08:00」，
        // 报告头却按 UTC 日期声称周期）。现在 `stats_window_start` / `stats_daily` 的分桶
        // 与这里的 period 全部来自 `today_local`，三者同源。
        let today = crate::common::datetime::today_local();
        let period_to = today.format("%Y-%m-%d 23:59:59").to_string();
        let period_from = (today - chrono::Duration::days(days - 1))
            .format("%Y-%m-%d 00:00:00")
            .to_string();

        Ok(ComplianceReportVo {
            summary,
            business_types,
            top_operators,
            top_modules,
            daily,
            anomalies,
            // "报告生成时刻"属显示型字段，保持本地墙钟（datetime.rs 显示型契约，
            // `local_clock_never_feeds_persisted_time_columns` 形状锁的 EXEMPT 面）。
            generated_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            period_from,
            period_to,
        })
    }

    /// 记录操作日志（供中间件调用）
    ///
    /// 异步写入不阻断主流程，写入失败仅记日志不返回错误。
    /// 此方法为独立接口，中间件可选择调用。
    ///
    /// 修复 P0-R81-011 / R5-RATE-29：写入复用共享的有界重试助手
    /// （`utils::retry`，3 次尝试 / 100ms 间隔）；重试仍失败时记 `tracing::error!`，
    /// 并携带 oper_url / request_method / oper_name，避免审计记录从日志流中凭空消失。
    ///
    /// 防篡改链：启用链能力时（[`Self::with_chain`]），写入成功后在
    /// `lock:oper_chain` 互斥锁内计算链哈希并回写（insert → 查前驱 → HMAC → UPDATE）；
    /// 锁抢占重试耗尽或共享态后端异常时降级——本条 chain_hash 留 NULL，
    /// 后续日志在前一条非 NULL 节点上续链，校验端对称跳过 NULL 行。
    pub async fn record_oper_log(&self, record: OperLogRecord) {
        self.record_oper_log_at(record, crate::common::datetime::now_naive())
            .await;
    }

    /// [`Self::record_oper_log`] 的真实实现：`now` 由调用方注入，生产入口只传 `now_naive()`，
    /// 测试借此确定性地模拟"DB 落库时微秒被截断"（不改生产行为，也不靠手写字符串绕过）。
    ///
    /// b326 B2：链负载**不在 insert 前用内存 now 构造**，而是 insert 成功后按主键查回库内
    /// 模型，再走 [`ChainPayload::from_model`]——与 verify 端同一构造器、同一数据源，
    /// "内存时钟串 vs DB 往返值"的分叉在结构上消失。查回失败只降级 NULL，不丢已落库的日志。
    async fn record_oper_log_at(&self, record: OperLogRecord, now: chrono::NaiveDateTime) {
        // 重试耗尽后的 error 日志需要能定位到具体请求，故在字段被 move 进 ActiveModel 前留副本
        let oper_url = record.oper_url.clone();
        let request_method = record.request_method.clone();
        let oper_name = record.oper_name.clone();

        let chain_ctx = self.chain.clone();

        let am = SysOperLogActiveModel {
            title: Set(Some(record.title)),
            business_type: Set(Some(record.business_type)),
            method: Set(Some(record.method)),
            request_method: Set(Some(record.request_method)),
            operator_type: Set(Some(record.operator_type)),
            oper_name: Set(Some(record.oper_name)),
            dept_name: Set(Some(record.dept_name)),
            oper_url: Set(Some(record.oper_url)),
            oper_ip: Set(Some(record.oper_ip)),
            user_agent: Set(Some(record.user_agent).filter(|s| !s.is_empty())),
            oper_location: Set(Some(record.oper_location)),
            oper_param: Set(Some(record.oper_param)),
            oper_before: Set(if record.oper_before.is_empty() {
                None
            } else {
                Some(record.oper_before.clone())
            }),
            oper_diff: Set(if record.oper_diff.is_empty() {
                None
            } else {
                Some(record.oper_diff.clone())
            }),
            json_result: Set(Some(record.json_result)),
            status: Set(Some(record.status)),
            error_msg: Set(if record.error_msg.is_empty() {
                None
            } else {
                Some(record.error_msg)
            }),
            oper_time: Set(Some(now)),
            cost_time: Set(Some(record.cost_time)),
            tenant_id: Set(record.tenant_id),
            target_tenant_id: Set(record.target_tenant_id),
            ..Default::default()
        };

        // 有界重试：最多 OPER_LOG_WRITE_RETRY.max_attempts 次尝试，间隔 OPER_LOG_WRITE_RETRY.interval。
        // 闭包内自行 clone 数据库连接与 ActiveModel，构造所有权自足的 future，
        // 使重试观察不到借用关系（避免 `FnMut() -> Fut` 的借用生命周期问题）。
        let db = self.oper_log_repo.base().db().clone();
        let inserted = retry_async(OPER_LOG_WRITE_RETRY, || {
            let db = db.clone();
            let am = am.clone();
            async move { SysOperLogRepository::new(db).insert(am).await }
        })
        .await;

        match inserted {
            Ok(inserted_model) => {
                // 防篡改链：写入成功后计算并回写链哈希（失败仅告警降级，不阻断日志已落库的事实）
                if let Some(ctx) = &chain_ctx {
                    // 查回库内终态：MySQL DATETIME fsp=0 在落库时已把微秒截断，取回的模型
                    // 才是 verify 端也会看到的同一份数据。用 insert 返回的 Model 不够：
                    // MySQL 走 find_by_id 尚可，但 PG/SQLite 的 RETURNING 在 AFTER 触发器
                    // 之前取值（DB 往返截断的测试载体正是这种形状）。
                    match crate::entity::sys_oper_log::Entity::find_by_id(inserted_model.oper_id)
                        .one(&db)
                        .await
                    {
                        Ok(Some(model)) => {
                            let payload = ChainPayload::from_model(&model);
                            if let Err(e) =
                                self.attach_chain_hash(ctx, model.oper_id, &payload).await
                            {
                                tracing::warn!(
                                    oper_id = model.oper_id,
                                    "操作日志链哈希计算失败（本条降级为 NULL，链将在后续非 NULL 节点续写）: {}",
                                    e
                                );
                            }
                        }
                        Ok(None) => tracing::warn!(
                            oper_id = inserted_model.oper_id,
                            "操作日志写入后按主键查回不到（链负载无法构造，降级 NULL）"
                        ),
                        Err(e) => tracing::warn!(
                            oper_id = inserted_model.oper_id,
                            "操作日志写入后查回失败（链负载无法构造，降级 NULL）: {}",
                            e
                        ),
                    }
                }
            }
            Err(e) => {
                // 重试耗尽：记录错误日志，携带可定位信息（无法再恢复）
                tracing::error!(
                    oper_url = %oper_url,
                    request_method = %request_method,
                    oper_name = %oper_name,
                    "操作日志写入失败（已尝试 {} 次，放弃）: {}",
                    OPER_LOG_WRITE_RETRY.max_attempts,
                    e
                );
            }
        }
    }

    /// 删除路径与链写入的互斥闸（b337）：与 `attach_chain_hash` 共用 `lock:oper_chain`。
    ///
    /// 立案：给行 X 挂链（`attach_chain_hash` 的 UPDATE）与「删掉 X 并登记锚点」是**同一行**
    /// 的两个写者。交错序：删除方 SELECT 时 X 的 `chain_hash` 还是 NULL（判成无链行 ⇒
    /// 不登记锚点）→ 挂链方 UPDATE 成功（H_X 落库）→ 删除方提交，X 消失且无人认领 →
    /// 存活行 Y 的 `chain_hash` 是按 H_X 算的，verify 却从 X 的前驱 P 直接算到 Y ⇒
    /// **误报 broken**。verify 遇错即短路，断点之后的真篡改从此永久不可见——
    /// 审计链最贵的失效不是报错，而是"报了错以后再也发现不了真的"。
    ///
    /// 三档语义（与 `common::write_guard` 同口径）：
    /// - 链未启用 ⇒ `None`，删除照旧（`chain_hash` 恒 NULL，不存在需要认领的锚点）；
    /// - 存储不可用 ⇒ 503 fail-closed，不放行（故障期静默关掉保护是更坏的选择）；
    /// - 锁被占用 ⇒ 429 + 明确文案（本次**一行都没删**，可安全重试）。
    async fn lock_chain_for_delete(
        &self,
    ) -> Result<Option<crate::common::held_lock::HeldLock<dyn SharedStore>>, ServiceError> {
        let Some(ctx) = self.chain.as_ref() else {
            return Ok(None);
        };
        // 与 `attach_chain_hash` 同一套退避：链写入正常路径毫秒级完成，但**释放是 CAS 的
        // 异步收尾**（HeldLock 显式/Drop 释放），刚写完日志就点删除会撞上一个"还在收尾"的
        // 键。单次抢不到就 429 会让"记录 + 立即清理"这种正常操作假失败（集成链路实测），
        // 所以先按 3 × 300ms 等一轮，仍占用才拒绝。
        let mut handle = None;
        for _ in 0..OPER_CHAIN_LOCK_ATTEMPTS {
            match ctx
                .store
                .lock_acquire(OPER_CHAIN_LOCK_KEY, OPER_CHAIN_DELETE_LOCK_TTL_SECS)
                .await
            {
                Ok(Some(h)) => {
                    handle = Some(h);
                    break;
                }
                Ok(None) => {
                    tokio::time::sleep(Duration::from_millis(OPER_CHAIN_LOCK_WAIT_MS)).await;
                }
                Err(e) => {
                    tracing::error!(error = %e, "审计链锁不可用（删除请求 fail-closed 拒绝）");
                    return Err(ServiceError::new(
                        503,
                        crate::tr!("error.common.concurrent_guard_unavailable"),
                    ));
                }
            }
        }
        let Some(handle) = handle else {
            return Err(ServiceError::new(
                429,
                crate::tr!("error.oper_log.chain_busy"),
            ));
        };
        Ok(Some(crate::common::held_lock::HeldLock::new(
            ctx.store.clone(),
            handle,
        )))
    }

    /// 在互斥锁内计算并回写链哈希（锁：SharedStore SETNX `lock:oper_chain`）
    ///
    /// 流程：SETNX 抢锁（300ms 间隔 × 3 次）→ 查前驱非 NULL chain_hash →
    /// HMAC-SHA256(prev | oper_id | payload_hash) → UPDATE 回写 → 释放锁。
    /// 抢锁失败返回 `Ok(None)`（降级 NULL）；DB 错误向上传播由调用方告警。
    /// 载荷指纹算不出来同样返回 `Ok(None)`（见 [`payload_hex_digest`]）——宁可留一个
    /// 空位让后续节点续接，也不写一枚不携带内容事实的哈希。
    async fn attach_chain_hash(
        &self,
        ctx: &OperChainCtx,
        oper_id: i64,
        payload: &ChainPayload,
    ) -> Result<Option<String>, sea_orm::DbErr> {
        // 抢锁：SETNX + TTL 兜底（持有者崩溃后由 TTL 释放，正常路径毫秒级完成）
        let mut handle = None;
        for _ in 0..OPER_CHAIN_LOCK_ATTEMPTS {
            match ctx
                .store
                .lock_acquire(OPER_CHAIN_LOCK_KEY, OPER_CHAIN_LOCK_TTL_SECS)
                .await
            {
                Ok(Some(h)) => {
                    handle = Some(h);
                    break;
                }
                Ok(None) => {
                    // 锁被其他写入方持有：等待后重试
                    tokio::time::sleep(Duration::from_millis(OPER_CHAIN_LOCK_WAIT_MS)).await;
                }
                Err(e) => {
                    // 共享态后端异常：放弃抢锁（本条降级 NULL，不因链而丢日志）
                    tracing::warn!("链锁抢占异常（降级 NULL）: {}", e);
                    return Ok(None);
                }
            }
        }
        let Some(handle) = handle else {
            // 重试耗尽：降级 NULL（链在后续非 NULL 节点续写，校验端跳过 NULL 行）
            tracing::warn!(
                oper_id,
                "链锁抢占重试耗尽（{} 次 × {}ms），本条降级为 NULL",
                OPER_CHAIN_LOCK_ATTEMPTS,
                OPER_CHAIN_LOCK_WAIT_MS
            );
            return Ok(None);
        };

        // b141：RAII 持有——本函数有三处 `?` 早退（乱序探测 / 查前驱 / 回写失败），
        // 加上调用方超时/进程收尾导致的 future 丢弃，写在末尾的 release 都会跳过；
        // TTL 5s 只是兜底，不是清理保证。与恢复锁 / IP 库锁同一条实现（common::held_lock）。
        let mut chain_lock = crate::common::held_lock::HeldLock::new(ctx.store.clone(), handle);

        // 乱序守卫：更大 oper_id 已抢先写链 → 本条再挂链将与该节点共享前驱
        // （分支链），verify 按 id 升序重算会误报篡改。降级 NULL，链在非 NULL
        // 子序列上续写（与锁抢占耗尽的降级语义一致）。锁保证互斥但不保证写入
        // 顺序与 oper_id 同序，此处补齐顺序约束。
        if self.oper_log_repo.exists_later_chained(oper_id).await? {
            tracing::warn!(
                oper_id,
                "链写入乱序（更大 oper_id 已抢先写链），本条降级为 NULL"
            );
            chain_lock.release().await;
            return Ok(None);
        }

        // 锁内：查前驱 → 计算 → 回写
        let prev = self
            .oper_log_repo
            .find_prev_chain_hash(oper_id)
            .await?
            .unwrap_or_default();
        let payload_hash = match payload_hex_digest(payload) {
            Some(hash) => hash,
            None => {
                // 算不出指纹 ⇒ 不写哈希（本条降级 NULL，与上面两支降级同源）。
                // 绝不写"空载荷的哈希"——那会把一条内容未知的位置伪装成链上的合法节点。
                tracing::warn!(
                    oper_id,
                    "链载荷指纹无法计算，本条降级为 NULL（链将在后续非 NULL 节点续写）"
                );
                chain_lock.release().await;
                return Ok(None);
            }
        };
        let chain_hash = compute_chain_hash(&ctx.key, &prev, oper_id, &payload_hash);
        self.oper_log_repo
            .set_chain_hash(oper_id, &chain_hash)
            .await?;

        // 释放锁（CAS；释放失败仅由 TTL 兜底，不影响链正确性——锁已护住读改写窗口）
        chain_lock.release().await;
        Ok(Some(chain_hash))
    }

    /// 校验操作日志防篡改链完整性（全量，跨租户）
    ///
    /// 链哈希跨租户串联，任何子集校验都会因缺失前驱而误报断裂，故固定全量执行。
    /// 从链首（prev 为空串）起逐条重算 HMAC 并与库内 chain_hash 比对：
    /// - 全部匹配：`valid = true`，`checked` = 参与校验的节点数；
    /// - 首个不匹配：`valid = false`，`broken_at_oper_id` = 该节点 oper_id，立即终止。
    ///
    /// 未启用链能力（[`Self::new`] 构造）时返回 400——无链密钥无法重算 HMAC。
    pub async fn verify_chain(&self) -> Result<ChainVerifyVo, ServiceError> {
        let Some(ctx) = &self.chain else {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.oper_log.chain_disabled"
            )));
        };

        // b273：分批流式校验（keyset 游标）。`checked` 口径与旧"全量一次载入"完全一致
        // （= 链上 chain_hash 非 NULL 行数，由一次聚合查询给出）；批间只携带 prev 哈希
        // 与 prev_oper_id 两个标量，顺序/前驱链/锚点判定逻辑逐行不变。
        let checked = self
            .oper_log_repo
            .count_chained()
            .await
            .map_err(|e| ServiceError::internal("统计操作日志链失败").with_source(e))?;

        // 批次十九：锚点快照（链感知保留）——verify 从"链首起验"升级为
        // "锚点链 + 幸存链整体重算"。被物理删除的区间（cleanup / 手动 clean）
        // 由锚点登记被删尾行 hash；判定规则见 oper_log_chain_seed 模块文档。
        let anchor_repo = BaseRepository::<SysLogArchiveAnchor>::new(self.base_db().clone());
        let anchor_rows = anchor_repo
            .find_many(
                SysLogArchiveAnchor::find()
                    .order_by_asc(crate::entity::sys_log_archive_anchor::Column::AnchorId),
            )
            .await
            .map_err(|e| ServiceError::internal("读取清理锚点失败").with_source(e))?;
        let anchors: Vec<ChainAnchorSnapshot> = anchor_rows
            .into_iter()
            .map(|a| ChainAnchorSnapshot {
                first_oper_id: a.first_oper_id,
                last_oper_id: a.last_oper_id,
                last_chain_hash: a.last_chain_hash,
                deleted_at: a.deleted_at,
            })
            .collect();
        let gap_count = anchors.len() as i64;

        let mut prev = String::from(GENESIS_SEED);
        let mut prev_oper_id: Option<i64> = None;
        // b454：`verified` 是**实际逐行比对通过**的节点数，与 `checked`（链上总行数）分开报。
        //
        // 立案：`validate` 遇首个不匹配立即 `return`（短路，这是防篡改该有的保守方向——
        // 一旦发现断点，后续的"匹配"已不可信）。但响应里 `checked` 一直是
        // `count_chained()`（全表计数）⇒ 真机 `valid=false / brokenAt=153544 / checked=6201`
        // 时，用户看到的是"共校验 6201 条"，而实际只验到第 139 行就停了，
        // **6062 行（97.8%）从未被校验**。这个数字必须如实。
        let mut verified: i64 = 0;
        // 批大小见模块级 `CHAIN_VERIFY_BATCH`（verify 与 rebuild 共用同一档）。
        let mut cursor: i64 = 0;
        loop {
            let rows = self
                .oper_log_repo
                .find_chained_batch(cursor, CHAIN_VERIFY_BATCH)
                .await
                .map_err(|e| ServiceError::internal("读取操作日志链失败").with_source(e))?;
            if rows.is_empty() {
                break;
            }
            for m in &rows {
                let Some(stored) = m.chain_hash.as_deref() else {
                    // 查询已过滤 NULL，理论不可达；防御性跳过
                    continue;
                };
                cursor = cursor.max(m.oper_id);
                // 种子判定：当前行真实前驱 = 幸存前驱行（Carry）或被删尾行（Anchor）
                let seed_str: String = match resolve_prev_seed(
                    prev_oper_id,
                    m.oper_id,
                    // oper_time 理论必有；缺失时按"删除前已存在"处理（保守方向：误报
                    // broken 而非漏报篡改）
                    m.oper_time.unwrap_or(chrono::NaiveDateTime::MIN),
                    &anchors,
                ) {
                    PrevSeed::Carry => prev.clone(),
                    PrevSeed::Anchor(h) => h,
                };
                let payload = ChainPayload::from_model(m);
                let payload_hash = match payload_hex_digest(&payload) {
                    Some(hash) => hash,
                    None => {
                        // 取不到指纹 ≠ 校验通过：按"这一节点对不上"处理（与上面
                        // `oper_time` 缺失取 MIN 的保守方向同一条），并点名站点便于归因。
                        tracing::warn!(
                            oper_id = m.oper_id,
                            "链校验：本行载荷指纹无法计算，按 broken 处理（不是漏报篡改）"
                        );
                        return Ok(ChainVerifyVo {
                            checked,
                            verified,
                            broken_at_oper_id: Some(m.oper_id),
                            gap_count,
                            valid: false,
                        });
                    }
                };
                let expected = compute_chain_hash(&ctx.key, &seed_str, m.oper_id, &payload_hash);
                if expected != stored {
                    return Ok(ChainVerifyVo {
                        checked,
                        verified,
                        broken_at_oper_id: Some(m.oper_id),
                        gap_count,
                        valid: false,
                    });
                }
                verified += 1;
                prev = stored.to_string();
                prev_oper_id = Some(m.oper_id);
            }
            if (rows.len() as u64) < CHAIN_VERIFY_BATCH {
                break;
            }
        }
        Ok(ChainVerifyVo {
            checked,
            verified,
            broken_at_oper_id: None,
            gap_count,
            valid: true,
        })
    }

    /// 重算并回填 `chain_hash`（b454）。
    ///
    /// ## 立案
    ///
    /// b450 的 `m20261203_000001_oper_url_truncate` 把超列宽的 `oper_url` 截到 255
    /// 并补 `…`，**但没有重算 `chain_hash`**。而 `oper_url` 是 `ChainPayload` 的字段之一
    /// ⇒ 那几行的 payload 变了、hash 没变 ⇒ `verify_chain` 必然在第一个被截断行报 broken。
    ///
    /// 真机取证（2026-12-03）：`valid=false / brokenAtOperId=153544 / checked=6201`，
    /// 而 `153544` 正是 `oper_url` 末尾为 `,1…` 的截断行。**后果不止"一条断点"**：
    /// `verify_chain` 遇首个不匹配立即 `return`（短路），于是它后面 **6062 行
    /// （97.8%）从未被真正校验**，而响应里 `checked` 仍报全量 6201 —— 双重误导。
    ///
    /// ## 为什么必须在应用层重算而不是在迁移里
    ///
    /// 链密钥由 `jwt_secret` 派生（`derive_chain_key`，SM 不落盘），迁移层拿不到密钥，
    /// 合法地无法重算。本方法住在 Service（持有 `chain.key`），并在启动时由
    /// `initialize` 调用一次（每次启动先 verify、只在不通过时才重算，见调用点）。
    ///
    /// ## 为什么是"级联重算"而不是"只修那几行"
    ///
    /// `chain_hash = HMAC(key, prev, oper_id, payload_hash)` —— prev 是**上一行的 hash**。
    /// 改任何一行的 payload（或它自己的 hash），其后所有行的 prev 都变了 ⇒ 必须
    /// 从首个受影响行起一路重算到链尾。这也是"改一行等于改整条链"的数学含义：
    /// 篡改者若能在库内改数据，只有拿到密钥才能重建整链——这正是 HMAC 链的价值所在，
    /// 而本方法的前提是**我们持有密钥且这是一次已授权的归一化**。
    ///
    /// ## 边界
    ///
    /// - 只处理 `chain_hash IS NOT NULL` 的连续链行（NULL 行是乱序降级的旁路，不在链上）；
    /// - 从 `from_oper_id` 起按 `oper_id` 升序逐行重算，prev 递增传递，**不回头**；
    /// - `from_oper_id` 为 `None` ⇒ 返回 0（调用方拿不到断点时不猜，避免"全链重写"这种
    ///   不可逆动作被误触发）。
    ///
    /// 返回实际回填的行数（0 = 无事可做）。
    /// 断点行是否**可归因于已知的已授权归一化**（b455）。
    ///
    /// ## 为什么必须有这一层
    ///
    /// b454 的自愈逻辑是「verify 不通过 ⇒ 从断点重算」。真机实测出的严重问题：
    ///
    /// ```text
    /// 攻击者 update sys_oper_log set oper_url='/STEALTH-TAMPER' where oper_id=153771
    /// → verify: valid=false, brokenAt=153771        （正确发现）
    /// → 重启：自愈 rebuilt=1 → verify: valid=true   （篡改被洗白）
    /// ```
    ///
    /// 也就是说：**任何**断链都会被无条件"修好"，包括真实篡改。攻击者改完数据只需
    /// 等一次重启（或主动触发一次），防篡改链就变绿了——`valid=true` 从此不再是
    /// "未被篡改"的证据。这比原始缺陷更严重：它把一个**检测**能力变成了**掩盖**能力。
    ///
    /// ## 判定口径
    ///
    /// 只承认一类断点：**`oper_url` 被 `redact::sanitize_oper_url` 截断过的行**。
    /// 特征与写入侧/迁移侧同一个常量（`OPER_URL_MAX_CHARS`）与同一个标记（`…`）：
    /// 长度恰好 255 且以 `…` 结尾。这是**唯一的**已授权改写（b450 的存量归一化），
    /// 也是目前唯一会改动 `ChainPayload` 字段的迁移。
    ///
    /// 特征不匹配 ⇒ 不重算，返回 `None`，由调用方按"疑似篡改"处理
    /// （ERROR 日志 + 保持 `valid=false`）。方向与整个链设计一致：**宁可误报，不可漏报**。
    ///
    /// ## 边界（已知且有意）
    ///
    /// 若攻击者恰好把 `oper_url` 改成"长度 255 且以 `…` 结尾"的形态，本判定会放行。
    /// 这是**精度换可用性**的自觉取舍：不做这层鉴别时攻击完全无门槛（任意改动都洗白），
    /// 做了之后攻击者必须构造特定形态，且仍会在审计日志里留下"该行被重算"的 WARN
    /// （`rebuilt` 计数与 brokenAt 都会入日志，运营可回溯）。
    /// 彻底的做法是给每次已授权改写登记一条**签名锚点**（需新增表 + 迁移），
    /// 不在本轮风险预算内——已在台账挂为后续项。
    fn is_break_attributable_to_known_normalization(
        m: &crate::entity::sys_oper_log::Model,
    ) -> bool {
        let Some(url) = m.oper_url.as_deref() else {
            return false;
        };
        let chars = url.chars().count();
        chars == crate::common::redact::OPER_URL_MAX_CHARS && url.ends_with('…')
    }

    pub async fn rebuild_chain_from(&self, from_oper_id: Option<i64>) -> Result<u64, ServiceError> {
        let Some(from) = from_oper_id else {
            return Ok(0);
        };
        let Some(ctx) = &self.chain else {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.oper_log.chain_disabled"
            )));
        };

        // 断点的前驱取自**断点之前最后一个链行**（它本身是可信的：verify 走到断点才停，
        // 说明它之前全部匹配）。链首则用空串种子。
        let mut prev = self
            .oper_log_repo
            .find_prev_chain_hash(from)
            .await
            .map_err(|e| ServiceError::internal("读取断点前驱失败").with_source(e))?
            .unwrap_or_default();

        // b455：**先判可归因，再决定要不要动数据**。
        //
        // 这一步必须在任何 UPDATE 之前：一旦开了写，就无法区分"我修的"与"攻击者留的"。
        // 取断点行本身做判定（不是第一行可写的行——那正是 b454 踩过的"跳过断点"）。
        let break_row = self
            .oper_log_repo
            .find_by_id(from)
            .await
            .map_err(|e| ServiceError::internal("读取断点行失败").with_source(e))?;
        let Some(row) = break_row else {
            return Ok(0);
        };
        if !Self::is_break_attributable_to_known_normalization(&row) {
            tracing::error!(
                oper_id = from,
                oper_url_len = row.oper_url.as_deref().map(|u| u.chars().count()),
                "审计链断点**无法归因于已知归一化** ⇒ 疑似篡改，拒绝重算（保持 valid=false 供人工核查）"
            );
            return Ok(0);
        }

        let mut updated: u64 = 0;
        // ⚠️ `find_chained_batch` 的游标是 `oper_id > after`（严格大于），而 `from` 正是
        // **第一个需要重算的行**——直接传 `from` 会把断点行本身跳过，于是"修了整条链却
        // 唯独没修断点"（b454 首版实测：rebuilt=138 而非 139，复验仍报同一 brokenAt）。
        // 减 1 让游标落在断点之前，`from` 才会进入第一批。
        let mut cursor = from.saturating_sub(1);
        loop {
            let rows = self
                .oper_log_repo
                .find_chained_batch(cursor, CHAIN_VERIFY_BATCH)
                .await
                .map_err(|e| ServiceError::internal("读取待重算链行失败").with_source(e))?;
            if rows.is_empty() {
                break;
            }
            for m in &rows {
                // 指纹算不出来（序列化失败）时**跳过而不改写**：改一个算不出预期值的行
                // 等于把"无法判定"写成"已修复"，下一轮 verify 仍会在这里断，
                // 但至少不会把原本可能正确的 hash 覆盖成新的错误值。
                let Some(payload_hash) = payload_hex_digest(&ChainPayload::from_model(m)) else {
                    tracing::error!(
                        oper_id = m.oper_id,
                        "链重算：本行载荷指纹无法计算，跳过（不覆盖原值，需人工核查）"
                    );
                    prev = m.chain_hash.clone().unwrap_or_default();
                    cursor = m.oper_id;
                    continue;
                };
                let expected = compute_chain_hash(&ctx.key, &prev, m.oper_id, &payload_hash);
                if expected != m.chain_hash.clone().unwrap_or_default() {
                    self.oper_log_repo
                        .set_chain_hash(m.oper_id, &expected)
                        .await
                        .map_err(|e| ServiceError::internal("回填链哈希失败").with_source(e))?;
                    updated += 1;
                }
                // 无论是否改写，prev 都必须推进到**库内当前值**（未改的就是原值）
                prev = expected;
                cursor = m.oper_id;
            }
            if (rows.len() as u64) < CHAIN_VERIFY_BATCH {
                break;
            }
        }
        Ok(updated)
    }
}

// ==================== 审计大屏 VO ====================

/// 操作日志防篡改链校验响应
#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ChainVerifyVo {
    /// 链上节点**总数**（`chain_hash` 非 NULL 的日志条数）。
    ///
    /// ⚠️ 这不是"校验了多少条"——校验遇首个断点即短路，那时 `verified < checked`。
    /// b454 前本字段注释写着"参与校验的链节点数"，而实现是全表计数；
    /// 真机 `valid=false` 时两者相差 6062 行（97.8%），用户被误导。
    pub checked: i64,

    /// **实际逐行比对通过**的节点数（b454 新增）。
    ///
    /// `valid=true` 时等于 `checked`；`valid=false` 时是断点之前的行数——
    /// 这个数才回答"到底验了多少"。界面应与 `checked` 并列展示（`verified / checked`），
    /// 否则"共校验 6201 条"会让用户以为整条链都验过了。
    pub verified: i64,
    /// 首个校验失败节点的 oper_id（`valid = true` 时为 null）
    pub broken_at_oper_id: Option<i64>,
    /// 清理缺口段数（= 锚点行数；批次十九链感知保留——这些区间已被物理删除，
    /// 由锚点登记的被删尾行 hash 续接校验，不影响 valid 判定）
    pub gap_count: i64,
    /// 链是否完整（`valid = true` 且 `gap_count > 0` = 存在清理缺口但校验通过）
    pub valid: bool,
}

/// 审计大屏综合统计响应
#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditStatsVo {
    pub summary: AuditSummary,
    pub business_types: Vec<AuditBusinessTypeStat>,
    pub top_operators: Vec<AuditOperatorStat>,
    pub top_modules: Vec<AuditModuleStat>,
    pub daily: Vec<AuditDailyStat>,
}

/// 审计汇总
#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditSummary {
    pub total: i64,
    pub success: i64,
    pub fail: i64,
}

/// 业务类型统计项
#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditBusinessTypeStat {
    pub business_type: i32,
    pub count: i64,
}

/// 操作日志业务类型分布（仪表盘饼图用，G5）
///
/// 直接返回各业务类型计数（与 `sys_oper_type` 字典一一对应），避免前端拉取全量明细再分组。
///
/// b437：原来是 `insert/update/delete/other` 四桶，5~9 全折进 `other`——
/// 导出（5）在审计里是最该被单独看见的一类，折进"其他"等于把扇区图变成免责声明。
/// 现按字典逐项展开；字段名是 `forceLogout` / `genCode` 这类驼峰，与前端字典键一致。
#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OperLogTypeStatsVo {
    pub insert: i64,
    pub update: i64,
    pub delete: i64,
    pub export: i64,
    pub import: i64,
    pub force_logout: i64,
    pub gen_code: i64,
    pub clean: i64,
    pub other: i64,
}

/// 操作人统计项
#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditOperatorStat {
    pub oper_name: String,
    pub count: i64,
}

/// 操作模块统计项
#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditModuleStat {
    pub module_name: String,
    pub count: i64,
}

/// 异常操作告警状态响应
///
/// 为一个时间窗口内的操作失败行为做聚合告警判定，供审计大屏展示告警横幅。
#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AlarmStatusVo {
    /// 告警判定使用的阈值配置（取自参数，回退系统配置默认值）
    pub config: AlarmConfig,
    /// 窗口内操作总数
    pub total_in_window: i64,
    /// 窗口内失败操作数
    pub fail_in_window: i64,
    /// 窗口内失败率（百分比，保留两位小数）
    pub fail_rate: f64,
    /// 失败率是否超过阈值
    pub fail_rate_alarm: bool,
    /// 失败 Burst 的操作人（次数 >= fail_threshold）
    pub operator_bursts: Vec<AlarmItem>,
    /// 失败 Burst 的模块（次数 >= fail_threshold）
    pub module_bursts: Vec<AlarmItem>,
    /// 是否触发告警（失败率超阈值或存在任一 Burst）
    pub alert_triggered: bool,
}

/// 告警判定阈值配置
#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AlarmConfig {
    /// 时间窗口（分钟）
    pub window_minutes: i64,
    /// 同一对象失败次数阈值
    pub fail_threshold: i64,
    /// 失败率（百分比）阈值
    pub fail_rate_threshold: i64,
}

/// 告警聚合项（操作人 / 模块失败 Burst）
#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AlarmItem {
    /// 对象名（操作人 / 模块名）
    pub name: String,
    /// 窗口内失败次数
    pub count: i64,
}

/// 每日统计项
#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditDailyStat {
    pub date: String,
    pub success: i64,
    pub fail: i64,
}

// ==================== 审计合规报告 VO ====================

/// 审计合规报告响应（比 AuditStatsVo 更详细，包含异常事件列表与报告周期元数据）
#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ComplianceReportVo {
    pub summary: AuditSummary,
    pub business_types: Vec<AuditBusinessTypeStat>,
    pub top_operators: Vec<AuditOperatorStat>,
    pub top_modules: Vec<AuditModuleStat>,
    pub daily: Vec<AuditDailyStat>,
    /// 异常事件列表（失败的写操作，最近 50 条）
    pub anomalies: Vec<OperLogAnomaly>,
    /// 报告生成时间（本地时间，%Y-%m-%d %H:%M:%S）
    pub generated_at: String,
    /// 报告周期开始（%Y-%m-%d 00:00:00）
    pub period_from: String,
    /// 报告周期结束（%Y-%m-%d 23:59:59）
    pub period_to: String,
}

/// 异常操作日志项（用于合规报告 anomalies 列表）
#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OperLogAnomaly {
    pub oper_id: i64,
    pub title: String,
    pub oper_name: String,
    pub oper_url: String,
    pub oper_ip: String,
    pub error_msg: String,
    /// 操作时间——**服务器本地墙钟展示串**（`%Y-%m-%d %H:%M:%S`；b273 起由库内 UTC 值
    /// 经 `format_utc_naive_local` 换算，此前是 UTC 裸串被前端按本地解析 → 早 8 小时）。
    pub oper_time: String,
}

/// 计算时间窗口内失败率（百分比，保留两位小数）并判定是否触发失败率告警
///
/// - `total == 0` 视为失败率 0，不触发告警（避免除零）
/// - 告警判定基于原始失败率（未取整），避免取整导致阈值跨界误判；
///   返回的展示失败率则保留两位小数，供审计大屏显示。
pub(crate) fn eval_fail_rate(total: i64, fail: i64, threshold: i64) -> (f64, bool) {
    let raw = if total > 0 {
        (fail as f64) / (total as f64) * 100.0
    } else {
        0.0
    };
    let rounded = (raw * 100.0).round() / 100.0;
    (rounded, raw >= threshold as f64)
}

/// 合规报告 anomalies 的模块标题展示：T-11 新数据存 i18n key（module.*）须翻译，
/// 历史中文原文经 `module_title` 回退原样返回，报告/PDF 永不露裸键。
fn anomaly_display_title(raw: Option<&str>) -> String {
    crate::common::i18n::module_title(raw.unwrap_or_default()).into_owned()
}

#[cfg(test)]
mod tests {
    use super::{
        ChainPayload, OperLogRecord, compute_chain_hash, derive_chain_key, payload_hex_digest,
    };
    use super::{anomaly_display_title, eval_fail_rate};

    /// b455：断点可归因判定的**双向**判据。
    ///
    /// 这是审计链自愈的"守门人"：b454 的自愈对**任何**断链都无条件重算，真机实测
    /// 攻击者改完数据等一次重启，`valid` 就从 false 变 true——**检测能力变成了掩盖能力**。
    /// 本判据钉住"只放行已知归一化特征"这一条，两个方向都必须对：
    ///
    /// - 正向：长度恰好 `OPER_URL_MAX_CHARS(255)` 且以 `…` 结尾 ⇒ 放行（b450 的存量归一化）；
    /// - 反向：其余一切 ⇒ 拒绝（含 `None`、短串、恰好 255 但不带标记、带标记但长度不符）。
    ///
    /// 反向那一半是重点：只测正向时，"恒返回 true" 也能让判据变绿——那正是 b454 的缺陷形态。
    #[test]
    fn break_attribution_rejects_everything_except_truncation_marker() {
        use crate::entity::sys_oper_log::Model;
        // 构造最小 Model：只关心 oper_url，其余显式填空。
        // 不用 `..Default::default()`——entity 的 `Model` 没有派生 `Default`（它是
        // sea-orm 生成的产物，不手改），而为了一个判据去给 entity 加 derive 属于
        // "为测试改产品类型"，代价与风险都不对等。
        let mk = |url: Option<String>| Model {
            tenant_id: 0,
            target_tenant_id: None,
            oper_id: 1,
            title: None,
            business_type: None,
            method: None,
            request_method: None,
            operator_type: None,
            oper_name: None,
            dept_name: None,
            oper_url: url,
            oper_ip: None,
            user_agent: None,
            oper_location: None,
            oper_param: None,
            oper_before: None,
            oper_diff: None,
            json_result: None,
            status: None,
            error_msg: None,
            oper_time: None,
            cost_time: None,
            chain_hash: None,
        };
        let max = crate::common::redact::OPER_URL_MAX_CHARS;

        // 正向：恰好 max 长度且以 … 结尾
        let mut ok_url = "a".repeat(max - 1);
        ok_url.push('…');
        assert_eq!(ok_url.chars().count(), max, "夹具长度必须恰为列宽");
        assert!(
            super::SysOperLogService::is_break_attributable_to_known_normalization(&mk(Some(
                ok_url
            ))),
            "截断特征（len==255 且以 … 结尾）必须放行"
        );

        // 反向 1：正常短 URL（篡改后的常见形态）
        assert!(
            !super::SysOperLogService::is_break_attributable_to_known_normalization(&mk(Some(
                "/STEALTH-TAMPER".to_string()
            ))),
            "普通 URL 必须拒绝——否则任何篡改都会被自愈洗白"
        );

        // 反向 2：None
        assert!(
            !super::SysOperLogService::is_break_attributable_to_known_normalization(&mk(None)),
            "oper_url 为 NULL 必须拒绝（不在已知归一化面内）"
        );

        // 反向 3：恰好 max 长度但**不带**标记（长度对、形态不对）
        let no_marker = "b".repeat(max);
        assert!(
            !super::SysOperLogService::is_break_attributable_to_known_normalization(&mk(Some(
                no_marker
            ))),
            "长度恰好 255 但无 … 标记必须拒绝（长度不是判据，形态才是）"
        );

        // 反向 4：带标记但长度不符（截断标记可以被伪造，长度是第二道约束）
        assert!(
            !super::SysOperLogService::is_break_attributable_to_known_normalization(&mk(Some(
                "/short…".to_string()
            ))),
            "带 … 但长度不符必须拒绝"
        );

        // 反向 5：超长且带标记（不是本仓归一化的产物形态）
        let mut too_long = "c".repeat(max + 10);
        too_long.push('…');
        assert!(
            !super::SysOperLogService::is_break_attributable_to_known_normalization(&mk(Some(
                too_long
            ))),
            "超过列宽且带标记必须拒绝"
        );
    }

    /// b455：`rebuild_chain_from` 必须在**任何写操作之前**做可归因判定。
    ///
    /// 顺序不可交换：一旦先写入再判定，"我改的"与"攻击者留下的"就无法区分了。
    /// 这条判据钉源码里的**语句顺序**（判定出现位置必须早于第一次 `set_chain_hash`）。
    #[test]
    fn rebuild_checks_attribution_before_any_write() {
        let src = include_str!("sys_oper_log_service.rs");
        let at = src
            .find("pub async fn rebuild_chain_from")
            .expect("rebuild_chain_from 必须在场");
        let rest = &src[at..];
        let end = rest[1..]
            .find("\n    pub async fn ")
            .map(|i| i + 1)
            .unwrap_or(rest.len());
        let body = &rest[..end];

        let attr_at = body
            .find("is_break_attributable_to_known_normalization(&row)")
            .expect("必须调用可归因判定");
        let write_at = body
            .find("set_chain_hash")
            .expect("必须调用 set_chain_hash（否则整个重算无意义）");
        assert!(
            attr_at < write_at,
            "可归因判定必须早于第一次写链哈希（顺序反了就无法区分'我修的'与'攻击者改的'）"
        );
    }

    /// b454：`rebuild_chain_from` 的游标必须**包含断点行本身**。
    ///
    /// 立案（真机实测）：首版直接把 `from` 当游标初值（`let mut cursor = from`），而 `find_chained_batch` 的谓词是
    /// `oper_id > after`（严格大于）⇒ 断点行被跳过，于是"整条链重算完了，唯独断点那一行
    /// 没修"，复验仍报同一个 `brokenAtOperId`。日志证据：`rebuilt=138`（应为 139）。
    ///
    /// 这条判据钉的是**边界语义**而不是实现细节：断言源码里 cursor 初值经过
    /// `saturating_sub(1)`。为什么不写"跑一遍看结果"——要跑通得有链密钥 + 一条真链，
    /// 而这条错误的性质是"差一"，集成测试里也会因为随机构造的行数恰好命中而漏掉。
    #[test]
    fn rebuild_cursor_includes_the_break_row() {
        let src = include_str!("sys_oper_log_service.rs");
        let at = src
            .find("pub async fn rebuild_chain_from")
            .expect("rebuild_chain_from 必须在场");
        let rest = &src[at..];
        let end = rest[1..]
            .find("\n    pub async fn ")
            .map(|i| i + 1)
            .unwrap_or(rest.len());
        let body = &rest[..end];
        assert!(
            body.contains("from.saturating_sub(1)"),
            "游标初值必须落在断点之前（find_chained_batch 是 `oper_id > after`，\
             直接传 from 会跳过断点行本身）:\n{body}"
        );
        // 反向控制：不得直接以断点为游标初值（那正是首版的 bug 形态）。
        // 判据用 `format!` 拼出目标串，**不在源码里留下连续字面量**——否则
        // `include_str!` 会把本测试体自己读进来，`contains` 恒真 ⇒ 判据恒红
        // （本项目「判据自吞」第 5 次，前四次见 b446/b448/b450/b202）。
        let forbidden = format!("let mut cursor = {};", "from");
        assert!(
            !body.contains(&forbidden),
            "不得直接以断点为游标初值（会跳过断点行）:\n{body}"
        );
    }

    /// b454：`verified` 必须是"实际比对通过数"，与 `checked`（链上总数）分开赋值。
    ///
    /// 立案：`checked` 一直是 `count_chained()`（全表计数），而 `verify_chain` 遇首个
    /// 不匹配就 `return`（短路）⇒ 真机 `valid=false` 时响应说"共校验 6201 条"，
    /// 实际只验了 6062 条。两个字段必须**分别**出现在返回体里。
    #[test]
    fn verify_reports_verified_separately_from_checked() {
        let src = include_str!("sys_oper_log_service.rs");
        let at = src
            .find("pub async fn verify_chain")
            .expect("verify_chain 必须在场");
        let rest = &src[at..];
        let end = rest[1..]
            .find("\n    pub async fn ")
            .map(|i| i + 1)
            .unwrap_or(rest.len());
        let body = &rest[..end];
        // 三处 return（两处 broken + 一处 OK）都必须带上 verified
        assert_eq!(
            body.matches("verified,").count(),
            3,
            "三处返回体都必须填 verified（valid 一处 + broken 两处）:\n{body}"
        );
        assert!(
            body.contains("verified += 1"),
            "逐行通过时必须自增 verified:\n{body}"
        );
    }

    /// 构造一条最小可用的 OperLogRecord（空串字段走「空串 → None」归一化路径）
    fn sample_record() -> OperLogRecord {
        OperLogRecord {
            title: "module.user".into(),
            business_type: 2,
            method: "/system/user".into(),
            request_method: "PUT".into(),
            operator_type: 1,
            oper_name: "admin".into(),
            dept_name: String::new(),
            oper_url: "/system/user".into(),
            oper_ip: "127.0.0.1".into(),
            user_agent: "it-b349-ua/1.0".into(),
            oper_location: String::new(),
            oper_param: String::new(),
            oper_before: String::new(),
            oper_diff: String::new(),
            json_result: "{}".into(),
            status: "0".into(),
            error_msg: String::new(),
            cost_time: 12,
            tenant_id: 0,
            target_tenant_id: None,
        }
    }

    /// 测试对照构造器（**仅测试存在**，生产码已无此路径）：模拟 b326 B2 前用内存时钟串
    /// 构造写端 payload 的旧口径。它与 [`ChainPayload::from_model`] 的差异正是本轮要消除的
    /// 分叉，保留它以便"旧口径在 DB 往返截断下必红"可证伪；不会被生产代码调用。
    fn payload_from_parts(record: &OperLogRecord, oper_time: &str) -> ChainPayload {
        let norm = |s: String| if s.is_empty() { None } else { Some(s) };
        ChainPayload {
            title: norm(record.title.clone()),
            business_type: Some(record.business_type),
            method: norm(record.method.clone()),
            request_method: norm(record.request_method.clone()),
            operator_type: Some(record.operator_type),
            oper_name: norm(record.oper_name.clone()),
            dept_name: norm(record.dept_name.clone()),
            oper_url: norm(record.oper_url.clone()),
            oper_ip: norm(record.oper_ip.clone()),
            oper_location: norm(record.oper_location.clone()),
            oper_param: norm(record.oper_param.clone()),
            oper_before: norm(record.oper_before.clone()),
            oper_diff: norm(record.oper_diff.clone()),
            json_result: norm(record.json_result.clone()),
            status: norm(record.status.clone()),
            error_msg: norm(record.error_msg.clone()),
            oper_time: Some(oper_time.to_string()),
            cost_time: Some(record.cost_time),
            tenant_id: record.tenant_id,
            target_tenant_id: record.target_tenant_id,
        }
    }

    #[test]
    fn derive_chain_key_is_deterministic_and_secret_dependent() {
        let a = derive_chain_key("secret-A");
        let a2 = derive_chain_key("secret-A");
        let b = derive_chain_key("secret-B");
        assert_eq!(a, a2, "同一 secret 派生结果必须一致");
        assert_ne!(a, b, "不同 secret 派生结果必须不同");
    }

    #[test]
    fn chain_hash_changes_with_prev_and_payload() {
        let key = derive_chain_key("test-secret");
        let rec = sample_record();
        let p1 = payload_from_parts(&rec, "2026-10-03 10:00:00.000000");
        let p2 = payload_from_parts(&rec, "2026-10-03 10:00:01.000000");
        let h1 = payload_hex_digest(&p1).expect("合法载荷必须算得出指纹（None 即降级/判 broken）");
        let h1b = payload_hex_digest(&p1).expect("同上");
        assert_eq!(h1, h1b, "同一负载指纹必须确定");

        let c1 = compute_chain_hash(&key, "", 1, &h1);
        let c1b = compute_chain_hash(&key, "", 1, &h1);
        let c2 = compute_chain_hash(&key, &c1, 2, &h1);
        let c3 = compute_chain_hash(
            &key,
            "",
            1,
            &payload_hex_digest(&p2).expect("合法载荷必须算得出指纹"),
        );
        assert_eq!(c1, c1b, "同输入链哈希必须确定");
        assert_ne!(c1, c2, "前驱变化必须改变链哈希");
        assert_ne!(c1, c3, "负载变化必须改变链哈希");
        assert_eq!(c1.len(), 64, "HMAC-SHA256 hex 输出 64 字符");
    }

    #[test]
    fn payload_normalization_aligns_write_and_read_paths() {
        // 写入端 from_parts（空串→None）与读取端 from_model（Some("")→None 同款归一化）
        // 的序列化结果必须逐字节一致：写入端与写库 empty→None 口径对齐，
        // 读取端对历史遗留的库内空串行做同款归一化，两端负载才能逐字节可复算。
        let mut rec = sample_record();
        rec.dept_name = "研发部".into();
        rec.oper_param = r#"{"id":1}"#.into();
        let write_side = payload_from_parts(&rec, "2026-10-03 10:00:00.123456");

        // 手工构造"读回 Model"等价负载：None 字段与归一化后一致
        let mut m = crate::entity::sys_oper_log::Model {
            tenant_id: 0,
            target_tenant_id: None,
            oper_id: 1,
            title: Some(rec.title.clone()),
            business_type: Some(rec.business_type),
            method: Some(rec.method.clone()),
            request_method: Some(rec.request_method.clone()),
            operator_type: Some(rec.operator_type),
            oper_name: Some(rec.oper_name.clone()),
            dept_name: Some(rec.dept_name.clone()),
            oper_url: Some(rec.oper_url.clone()),
            oper_ip: Some(rec.oper_ip.clone()),
            user_agent: Some(rec.user_agent.clone()),
            oper_location: Some(rec.oper_location.clone()),
            oper_param: Some(rec.oper_param.clone()),
            oper_before: None,
            oper_diff: None,
            json_result: Some(rec.json_result.clone()),
            status: Some(rec.status.clone()),
            error_msg: None,
            oper_time: Some(
                chrono::NaiveDateTime::parse_from_str(
                    "2026-10-03 10:00:00.123456",
                    "%Y-%m-%d %H:%M:%S%.6f",
                )
                .unwrap(),
            ),
            cost_time: Some(rec.cost_time),
            chain_hash: None,
        };
        let read_side = ChainPayload::from_model(&m);
        assert_eq!(
            serde_json::to_string(&write_side).unwrap(),
            serde_json::to_string(&read_side).unwrap(),
            "写读两端负载必须逐字节一致"
        );

        // 空串字段：写入端归一化为 None；库内写的就是 NULL，读回也是 None，两端一致
        let read_empty = ChainPayload::from_model(&m);
        assert_eq!(read_empty.dept_name, Some("研发部".into()));
        // 反向验证：历史行 oper_param = Some("")（写库归一化生效前的遗留数据）
        // → 读取端同款归一化为 None，与「写入端空串归一化为 None → 库存 NULL」
        // 的等价行负载逐字节一致
        m.oper_param = Some(String::new());
        let read_side2 = ChainPayload::from_model(&m);
        assert_eq!(
            read_side2.oper_param, None,
            "历史行空串 oper_param 应归一化为 None"
        );
        let mut rec2 = rec.clone();
        rec2.oper_param = String::new();
        let write_side2 = payload_from_parts(&rec2, "2026-10-03 10:00:00.123456");
        assert_eq!(
            serde_json::to_string(&write_side2).unwrap(),
            serde_json::to_string(&read_side2).unwrap(),
            "空串归一化后写读两端必须一致"
        );
    }

    #[test]
    fn record_normalizes_empty_to_none() {
        let rec = sample_record();
        let p = payload_from_parts(&rec, "2026-10-03 10:00:00.000000");
        assert_eq!(p.dept_name, None, "空串 dept_name 必须归一化为 None");
        assert_eq!(p.oper_param, None);
        assert_eq!(p.title, Some("module.user".into()));
        assert_eq!(p.oper_time, Some("2026-10-03 10:00:00.000000".into()));
    }

    #[test]
    fn anomaly_display_title_translates_module_key() {
        // 轮2回归：module.* 键必须翻成中文，合规报告 PDF 不露裸键
        assert_eq!(anomaly_display_title(Some("module.user")), "用户管理");
        assert_eq!(anomaly_display_title(None), "");
    }

    #[test]
    fn anomaly_display_title_keeps_legacy_chinese_verbatim() {
        assert_eq!(anomaly_display_title(Some("用户管理")), "用户管理");
    }

    #[test]
    fn eval_fail_rate_zero_total_is_zero_no_alarm() {
        let (rate, alarm) = eval_fail_rate(0, 0, 10);
        assert_eq!(rate, 0.0);
        assert!(!alarm);
    }

    #[test]
    fn eval_fail_rate_below_threshold_no_alarm() {
        let (rate, alarm) = eval_fail_rate(1000, 50, 10);
        assert_eq!(rate, 5.0);
        assert!(!alarm);
    }

    #[test]
    fn eval_fail_rate_exactly_threshold_alarms() {
        let (rate, alarm) = eval_fail_rate(100, 10, 10);
        assert_eq!(rate, 10.0);
        assert!(alarm);
    }

    #[test]
    fn eval_fail_rate_exceeds_threshold_alarms() {
        let (rate, alarm) = eval_fail_rate(100, 33, 10);
        assert_eq!(rate, 33.0);
        assert!(alarm);
    }

    #[test]
    fn eval_fail_rate_rounds_to_two_decimals() {
        let (rate, alarm) = eval_fail_rate(3, 1, 25); // 1/3 ≈ 33.333…%
        assert_eq!(rate, 33.33);
        // 原始率 33.33… >= 25，触发告警
        assert!(alarm);
    }

    #[test]
    fn eval_fail_rate_rounding_edge_crossing() {
        // 阈值 25，原失败率 24.999…%（如 749/3000）不告警；取整后仍为 25.00
        let (rate, alarm) = eval_fail_rate(3000, 749, 25);
        assert_eq!(rate, 24.97);
        assert!(!alarm);
    }

    // ==================== 链写入集成（真实 sqlite 迁移库 + LocalStore） ====================
    // 覆盖安全审查轮加固的乱序守卫：锁保证互斥但不保证写入序 = oper_id 序，
    // 乱序时若不拦截会形成分支链（两条 prev 指向同一前驱），verify 按 id 升序
    // 重算必误报篡改。守卫命中 ⇒ 本条降级 NULL，链在非 NULL 子序列上续写。

    use super::SysOperLogService;
    use crate::repository::test_support::migrated_db;
    use crate::shared_store::LocalStore;
    use sea_orm::{ConnectionTrait, DatabaseConnection, EntityTrait};

    /// 隔离测试库 + 带链上下文的 Service（真实 LocalStore 共享态，密钥固定测试值）
    async fn chain_fixture() -> (DatabaseConnection, SysOperLogService) {
        let db = migrated_db().await.unwrap();
        let store: std::sync::Arc<dyn crate::shared_store::SharedStore> =
            std::sync::Arc::new(LocalStore::new(db.clone()));
        let svc = SysOperLogService::with_chain(db.clone(), store, "test-chain-secret");
        (db, svc)
    }

    /// 真实插入一条最小操作日志行（oper_id 显式指定，chain_hash 保持 NULL），返回库内模型
    ///
    /// 返回模型供 `ChainPayload::from_model` 构建 attach 端负载——verify 端重算
    /// 用的正是 from_model（读库路径），两端必须同口径，链哈希才能闭合。
    async fn insert_log_row(
        db: &DatabaseConnection,
        oper_id: i64,
    ) -> crate::entity::sys_oper_log::Model {
        insert_log_row_tenant(db, oper_id, 0).await
    }

    /// [`Self::insert_log_row`] 的租户维度版：`tenant_id` 可控，用于构造
    /// "他租链行在被删窗口内幸存"的交叉链场景（批七十四 B5 同族核查）。
    async fn insert_log_row_tenant(
        db: &DatabaseConnection,
        oper_id: i64,
        tenant_id: i64,
    ) -> crate::entity::sys_oper_log::Model {
        crate::entity::sys_oper_log::Entity::insert(crate::entity::sys_oper_log::ActiveModel {
            oper_id: sea_orm::Set(oper_id),
            tenant_id: sea_orm::Set(tenant_id),
            title: sea_orm::Set(Some("module.test".into())),
            oper_name: sea_orm::Set(Some("admin".into())),
            oper_time: sea_orm::Set(Some(
                chrono::NaiveDate::from_ymd_opt(2026, 10, 4)
                    .unwrap()
                    .and_hms_opt(9, 0, 0)
                    .unwrap(),
            )),
            ..Default::default()
        })
        .exec(db)
        .await
        .unwrap();
        crate::entity::sys_oper_log::Entity::find_by_id(oper_id)
            .one(db)
            .await
            .unwrap()
            .unwrap()
    }

    /// [`Self::insert_log_row_tenant`] 的时间维度版：`oper_time` 可控，用于构造
    /// "区间边界含不含当日"这类必须在真实时刻上验证的清理场景。
    async fn insert_log_row_at(
        db: &DatabaseConnection,
        oper_id: i64,
        oper_time: chrono::NaiveDateTime,
    ) -> crate::entity::sys_oper_log::Model {
        crate::entity::sys_oper_log::Entity::insert(crate::entity::sys_oper_log::ActiveModel {
            oper_id: sea_orm::Set(oper_id),
            tenant_id: sea_orm::Set(0),
            title: sea_orm::Set(Some("module.test".into())),
            oper_name: sea_orm::Set(Some("admin".into())),
            oper_time: sea_orm::Set(Some(oper_time)),
            ..Default::default()
        })
        .exec(db)
        .await
        .unwrap();
        crate::entity::sys_oper_log::Entity::find_by_id(oper_id)
            .one(db)
            .await
            .unwrap()
            .unwrap()
    }

    #[tokio::test]
    async fn chain_in_order_write_links_and_verifies() {
        let (db, svc) = chain_fixture().await;
        let ctx = svc.chain.as_ref().unwrap();
        let m1 = insert_log_row(&db, 1).await;
        let m2 = insert_log_row(&db, 2).await;
        let p1 = ChainPayload::from_model(&m1);
        let p2 = ChainPayload::from_model(&m2);

        // 顺序写链：1 → 2（2 的 prev 取自 1 的库内 hash）
        assert!(svc.attach_chain_hash(ctx, 1, &p1).await.unwrap().is_some());
        assert!(svc.attach_chain_hash(ctx, 2, &p2).await.unwrap().is_some());

        let vo = svc.verify_chain().await.unwrap();
        assert!(vo.valid, "顺序写链后全链校验必须通过");
        assert_eq!(vo.checked, 2, "两条非 NULL 节点都参与校验");
        assert_eq!(vo.broken_at_oper_id, None);
    }

    /// b326 B2 可证伪测试：模拟 MySQL `DATETIME` fsp=0 —— 落库时写端 now 的微秒被截成整秒。
    ///
    /// 旧实现（写端 payload 用内存 now 的 `%.6f` 串）在此必红：verify 从库内读回的是
    /// `.000000`，与写端 `.123456` 逐字节不同，首节点即报 broken，且遇错短路会把后面
    /// 的真篡改一并掩盖。现实现写端 insert 后查回 model 走 `from_model`，两端同源 ⇒ 有效。
    ///
    /// 必须经 `record_oper_log_at`（`record_oper_log` 的真实实现，仅注入确定性 now）真实
    /// 走 insert → 查回 → attach → verify 全链路；没有手写 payload 字符串绕过。
    #[tokio::test]
    async fn chain_write_survives_db_microsecond_truncation() {
        let (db, svc) = chain_fixture().await;
        // AFTER INSERT 触发器 = MySQL fsp=0 的落库截断。RETURNING 在 AFTER 触发器之前
        // 取值，所以写端必须显式查回 model 才看得到截断后的终态（正是修复要点）。
        db.execute_unprepared(
            "CREATE TRIGGER b326_trunc_oper_time AFTER INSERT ON sys_oper_log \
             BEGIN \
               UPDATE sys_oper_log \
                  SET oper_time = strftime('%Y-%m-%d %H:%M:%S', oper_time) \
                WHERE oper_id = NEW.oper_id; \
             END",
        )
        .await
        .unwrap();

        let fixed_now = chrono::NaiveDate::from_ymd_opt(2026, 10, 4)
            .unwrap()
            .and_hms_micro_opt(9, 0, 0, 123_456)
            .unwrap();
        svc.record_oper_log_at(sample_record(), fixed_now).await;

        // 断言截断真的生效（否则本测试对 B2 无鉴别力，是"怎么改都绿"的假测试）
        let stored = crate::entity::sys_oper_log::Entity::find()
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            stored
                .oper_time
                .unwrap()
                .and_utc()
                .timestamp_subsec_micros(),
            0,
            "触发器必须把微秒截掉，否则无法证伪旧实现"
        );

        let vo = svc.verify_chain().await.unwrap();
        assert!(
            vo.valid,
            "DB 往返截断后链必须有效，实际断点: {:?}",
            vo.broken_at_oper_id
        );
        assert_eq!(vo.checked, 1, "唯一一条非 NULL 链节点参与校验");

        // 反向对照：测试专用旧口径（内存 now 串）算出的指纹必须与库内口径不同 ——
        // 再次确认"旧实现必红"这一命题在这里可证伪，而不是两端碰巧相等。
        let old_payload = payload_from_parts(
            &sample_record(),
            &fixed_now.format("%Y-%m-%d %H:%M:%S%.6f").to_string(),
        );
        let db_model = crate::entity::sys_oper_log::Entity::find()
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_ne!(
            payload_hex_digest(&old_payload).unwrap(),
            payload_hex_digest(&ChainPayload::from_model(&db_model)).unwrap(),
            "旧口径与库内口径必须逐字节不同（否则本测试鉴别不出 B2）"
        );
    }

    /// 形状锁：写端 payload 只能由库内模型经 `from_model` 构造，绝不再用内存 now 串。
    /// 与物理删除锁同款——从生产源码抽出 `record_oper_log_at` 函数体（花括号配平），
    /// 同时查必需形态、禁用形态与正探针（防止抽取失效让上面的断言空转）。
    #[test]
    fn chain_write_payload_comes_from_reloaded_model() {
        fn fn_body(src: &str, name: &str) -> Option<String> {
            let start = src.find(&format!("fn {name}("))?;
            let open = start + src[start..].find('{')?;
            let mut depth = 0usize;
            for (i, c) in src[open..].char_indices() {
                match c {
                    '{' => depth += 1,
                    '}' if depth == 1 => return Some(src[open..open + i + 1].to_string()),
                    '}' => depth -= 1,
                    _ => {}
                }
            }
            None
        }

        let src = crate::common::prod_scan::prod_file(
            "src/service/sys_oper_log_service.rs",
            &crate::common::prod_scan::Scan::default(),
        )
        .text();
        let body = fn_body(&src, "record_oper_log_at")
            .expect("写端函数体必须定位到（改名/移动即红，不是通过）");
        assert!(
            body.contains("attach_chain_hash"),
            "抽取到的函数体必须含链写入动作（正探针，抽取失效会让下面全部空转）"
        );
        assert!(
            body.contains("ChainPayload::from_model"),
            "写端 payload 必须由 ChainPayload::from_model 构造"
        );
        assert!(
            body.contains("find_by_id"),
            "写端必须按主键查回库内 model（DB 往返后的值），不得直接用内存 now/insert 返回值"
        );
        for banned in ["from_parts", "%.6f", "now_naive"] {
            assert!(
                !body.contains(banned),
                "写端函数体不得再出现 `{banned}`（内存时钟串会与 verify 的库内口径分叉）"
            );
        }
    }

    #[tokio::test]
    async fn chain_out_of_order_write_degrades_to_null_and_verify_skips() {
        let (db, svc) = chain_fixture().await;
        let ctx = svc.chain.as_ref().unwrap();
        let m1 = insert_log_row(&db, 1).await;
        let m2 = insert_log_row(&db, 2).await;
        let p1 = ChainPayload::from_model(&m1);
        let p2 = ChainPayload::from_model(&m2);

        // 乱序模拟：oper_id=2 先写链（并发下 id 分配序与 attach 序反转的真实场景）
        assert!(svc.attach_chain_hash(ctx, 2, &p2).await.unwrap().is_some());

        // oper_id=1 后写 → 乱序守卫命中 → 降级 Ok(None)，不产生分支链
        assert!(
            svc.attach_chain_hash(ctx, 1, &p1).await.unwrap().is_none(),
            "更大 oper_id 已抢先写链时，本条必须降级 NULL"
        );

        // 库内真值：1 的 chain_hash 保持 NULL
        let m1_after = crate::entity::sys_oper_log::Entity::find_by_id(1)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert!(m1_after.chain_hash.is_none(), "降级后不得回写链哈希");

        // verify：NULL 行跳过，链在非 NULL 子序列续写且有效
        let vo = svc.verify_chain().await.unwrap();
        assert!(vo.valid, "降级 NULL 后剩余子链校验必须通过");
        assert_eq!(vo.checked, 1, "仅 oper_id=2 参与校验");
        assert_eq!(vo.broken_at_oper_id, None);
    }

    #[tokio::test]
    async fn chain_verify_detects_tampered_hash() {
        let (db, svc) = chain_fixture().await;
        let ctx = svc.chain.as_ref().unwrap();
        let m1 = insert_log_row(&db, 1).await;
        let m2 = insert_log_row(&db, 2).await;
        let p1 = ChainPayload::from_model(&m1);
        let p2 = ChainPayload::from_model(&m2);
        svc.attach_chain_hash(ctx, 1, &p1).await.unwrap().unwrap();
        svc.attach_chain_hash(ctx, 2, &p2).await.unwrap().unwrap();

        // 真实篡改库内 oper_id=2 的 chain_hash → verify 定位断点
        svc.oper_log_repo
            .set_chain_hash(
                2,
                "deadbeef-deadbeef-deadbeef-deadbeef-deadbeef-deadbeef-deadbeef-dead",
            )
            .await
            .unwrap();

        let vo = svc.verify_chain().await.unwrap();
        assert!(!vo.valid, "链哈希被篡改后校验必须失败");
        assert_eq!(vo.broken_at_oper_id, Some(2), "断点必须定位在被篡改节点");
    }

    /// 批七十四 B5 同族核查：**租户维度的按时间范围清理**必须逐段登记锚点。
    ///
    /// 平台档（`tenant_scope = None`）窗口删除天然覆盖区间内全部链行 ⇒ 单锚点成立；
    /// 租户档只删本租户行，**他租链行在窗口内幸存** ⇒ 单锚点把"部分删除"说成
    /// "整段 [first..last] 删除"，verify 的 `resolve_prev_seed` 判据
    /// （`anchor.first > 幸存前驱`）永不成立 ⇒ 幸存行只能用"上一幸存行 hash"续接，
    /// 而其真实前驱是被删掉的他租边界行 ⇒ **误报 broken**。verify 遇错即短路返回，
    /// 断点之后的真篡改从此不可见——等于把防篡改能力整体废掉。
    #[tokio::test]
    async fn tenant_range_cleanup_anchors_each_deleted_chain_run() {
        use sea_orm::EntityTrait;
        use sea_orm::QueryOrder;
        const TA: i64 = 7_780_001;
        const TB: i64 = 7_780_002;

        let (db, svc) = chain_fixture().await;
        let ctx = svc.chain.as_ref().unwrap();
        // 交替换租 5 行：1(A) 2(B) 3(A) 4(B) 5(A)，同一日 oper_time
        let mut rows = Vec::new();
        for id in 1..=5i64 {
            let tenant = if id % 2 == 1 { TA } else { TB };
            rows.push(insert_log_row_tenant(&db, id, tenant).await);
        }
        for m in &rows {
            let p = ChainPayload::from_model(m);
            svc.attach_chain_hash(ctx, m.oper_id, &p)
                .await
                .unwrap()
                .unwrap();
        }
        assert!(
            svc.verify_chain().await.unwrap().valid,
            "前置：5 行成链后校验必须通过"
        );

        // 租户 A 清理整月窗口 ⇒ 只删 1/3/5，B 的 2/4 在窗口内幸存
        let affected = svc
            .clean_oper_logs_by_range(
                Some("2026-10-01".to_string()),
                Some("2026-10-31".to_string()),
                Some(TA),
            )
            .await
            .unwrap();
        assert_eq!(affected, 3, "只应删除本租户 3 行");

        // 幸存行 2/4 必须仍能续接（真实前驱 1/3 已被删，靠**逐段锚点**续接）
        let vo = svc.verify_chain().await.unwrap();
        assert_eq!(vo.checked, 2, "幸存链行应为 2/4");
        assert!(
            vo.valid,
            "租户窗口清理后幸存行续接必须 valid（单锚点会误报 broken），实际断点: {:?}",
            vo.broken_at_oper_id
        );

        // 被删链行 1、3、5 之间各被一个幸存链行隔断 ⇒ 必须是 3 段，且 deleted_count 不重不漏
        let anchors = crate::entity::sys_log_archive_anchor::Entity::find()
            .order_by_asc(crate::entity::sys_log_archive_anchor::Column::AnchorId)
            .all(&db)
            .await
            .unwrap();
        assert_eq!(
            anchors.len(),
            3,
            "散段必须逐段登记（单锚点=伪造相邻性），实际: {anchors:?}"
        );
        let ids: Vec<(i64, i64)> = anchors
            .iter()
            .map(|a| (a.first_oper_id, a.last_oper_id))
            .collect();
        assert_eq!(
            ids,
            vec![(1, 1), (3, 3), (5, 5)],
            "每段边界应恰为一个被删链行"
        );
        assert_eq!(
            anchors.iter().map(|a| a.deleted_count).collect::<Vec<_>>(),
            vec![3, 3, 3],
            "deleted_count 是**本次清理操作**的窗口级统计（多段各记同一总数，跨段求和无意义）"
        );
    }

    /// 区间清理的两个边界**必须同时给**：单侧缺省不是"开放区间"，而是
    /// `range_condition` 里的"无该侧上/下界" ⇒ 只给 begin 会删到今天、
    /// 只给 end 会删掉全部历史。破坏性操作的畸形输入必须整批拒绝且一行不动。
    #[tokio::test]
    async fn range_cleanup_rejects_partial_bounds_without_deleting() {
        use sea_orm::{EntityTrait, PaginatorTrait};

        let (db, svc) = chain_fixture().await;
        insert_log_row(&db, 1).await;

        for (begin, end, label) in [
            (Some("2026-10-04".to_string()), None, "只给开始"),
            (None, Some("2026-10-04".to_string()), "只给结束"),
            (Some(String::new()), Some("   ".to_string()), "两端空白串"),
            (
                Some("2026-10-05".to_string()),
                Some("2026-10-04".to_string()),
                "起止倒置",
            ),
        ] {
            let err = svc
                .clean_oper_logs_by_range(begin, end, None)
                .await
                .expect_err(label);
            assert_eq!(err.code, 400, "{label} 必须 400，实际: {err:?}");
            let remaining = crate::entity::sys_oper_log::Entity::find()
                .count(&db)
                .await
                .unwrap();
            assert_eq!(remaining, 1, "{label} 被拒后不得删除任何行");
        }
    }

    /// `end` 是本地日：清理"到 10-04"必须含 10-04 全天。
    ///
    /// 旧实现把 end 当日**零点**当上界（`lte(end)`），于是 end 当天零点之后的行
    /// 全部幸存，而接口返回"清理成功"——用户以为删掉了整个区间，实际上只删了一瞬。
    #[tokio::test]
    async fn range_cleanup_includes_the_whole_end_day() {
        use sea_orm::EntityTrait;

        let (db, svc) = chain_fixture().await;
        // 以服务端自己的本地日换算为锚，避免测试机时区参与判定
        let day_start = crate::common::datetime::parse_query_date("2026-10-04").unwrap();
        let h = chrono::Duration::hours;
        insert_log_row_at(&db, 1, day_start + h(1)).await; // 当日 01:00
        insert_log_row_at(&db, 2, day_start + h(12)).await; // 当日 12:00
        insert_log_row_at(&db, 3, day_start + h(23)).await; // 当日 23:00
        insert_log_row_at(&db, 4, day_start + h(25)).await; // 次日 01:00（必须幸存）

        let affected = svc
            .clean_oper_logs_by_range(
                Some("2026-10-04".to_string()),
                Some("2026-10-04".to_string()),
                None,
            )
            .await
            .unwrap();
        assert_eq!(affected, 3, "end 当日全天的 3 行都必须被删");
        let ids: Vec<i64> = crate::entity::sys_oper_log::Entity::find()
            .all(&db)
            .await
            .unwrap()
            .into_iter()
            .map(|m| m.oper_id)
            .collect();
        assert_eq!(ids, vec![4], "次日行必须幸存，实际: {ids:?}");
    }

    /// b221 P1：b218 放宽 parse_query_date 接受完整时刻后，区间清理的 `+1day` 对
    /// `end=YYYY-MM-DD HH:mm:ss` 会多删一整天（物理删除 + 防篡改锚点，不可逆）。
    /// 用户已精确到秒时必须只删到那一秒，次日及 end 之后的当天余量都须幸存。
    #[tokio::test]
    async fn range_cleanup_full_datetime_end_does_not_delete_extra_day() {
        use sea_orm::EntityTrait;

        let (db, svc) = chain_fixture().await;
        let day_start = crate::common::datetime::parse_query_date("2026-10-04").unwrap();
        let h = chrono::Duration::hours;
        let s = chrono::Duration::seconds;
        // end 之前 1 秒：应删
        insert_log_row_at(&db, 1, day_start + h(23) + s(58)).await;
        // end 那一秒本身：应删（边界含该秒）
        insert_log_row_at(&db, 2, day_start + h(23) + s(59)).await;
        // end 之后 1 秒（同一天）：应幸存
        insert_log_row_at(&db, 3, day_start + h(24)).await;
        // 次日同一时刻：应幸存（b218 旧行为会把它连同整日一起删掉）
        insert_log_row_at(&db, 4, day_start + h(48) + s(59)).await;

        let end_raw = "2026-10-04 23:59:59".to_string();
        let affected = svc
            .clean_oper_logs_by_range(Some("2026-10-04 00:00:00".to_string()), Some(end_raw), None)
            .await
            .unwrap();
        assert_eq!(
            affected, 2,
            "只删 end 那一秒及之前（次日行绝不能被 +1day 吞掉）"
        );
        let ids: Vec<i64> = crate::entity::sys_oper_log::Entity::find()
            .all(&db)
            .await
            .unwrap()
            .into_iter()
            .map(|m| m.oper_id)
            .collect();
        assert_eq!(
            ids,
            vec![3, 4],
            "end 之后的当天行与次日行必须幸存，实际: {ids:?}"
        );
    }

    // ---------- 批七十五 B3：物理删除只能出自锚点编排（形状锁） ----------

    /// 允许对 `sys_oper_log` 执行物理删除的**唯一**两个函数体。
    ///
    /// 二者都在同一事务/同一 `cond` 里"先登记锚点、后删除"，因此"删了行但没登记锚点"
    /// 在这两条路径上结构上不可能发生。批七十四 B5 修掉两例、本批 `/clean` 分支又冒出
    /// 第三例，说明"靠人记得走编排"不成立——所以把它做成机械判据。
    const OPER_LOG_DELETE_ORCHESTRATIONS: &[&str] =
        &["register_anchor_and_delete", "delete_oper_logs"];

    /// 行首函数头 ⇒ 函数名（`pub`/`pub(crate)`/`async` 前缀都认；与 b74 顺序锁同口径）
    fn enc_fn_name(line: &str) -> Option<String> {
        let t = line.trim_start();
        let idx = t.find("fn ")?;
        let prefix = &t[..idx];
        if !prefix
            .chars()
            .all(|c| c.is_alphanumeric() || c == '_' || c == ' ' || c == '(' || c == ')')
        {
            return None;
        }
        let rest = &t[idx + 3..];
        let name: String = rest
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        (!name.is_empty()).then_some(name)
    }

    /// 从**字段声明**推导"哪些接收者是 oper_log 仓储"（`oper_log_repo: SysOperLogRepository`）。
    ///
    /// 为什么按类型而不是按方法名：`delete_by_ids_conn` / `delete_by_condition` 这类名字
    /// 在 GenTable、Notice、OAuth 等仓储上**同名**（本锁首版就是按方法名匹配的，结果把
    /// 三处删自己表的正常调用报成"绕过 oper_log 锚点"）。按名字判据的唯一后果是逼人改名
    /// 绕锁——那是把判据调松的另一种写法。按类型推导则要求：字段改名后本锁的**正探针**
    /// （必须看见编排内的合法调用）会掉到 0 而当场红，不会静默失明。
    fn oper_log_receivers(files: &[(String, Vec<String>)]) -> std::collections::BTreeSet<String> {
        static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        let re = RE.get_or_init(|| {
            regex::Regex::new(
                r"([a-z_][a-z0-9_]*)\s*:\s*(?:std::sync::)?(?:Arc<)?SysOperLogRepository",
            )
            .expect("正则必须可编译")
        });
        let mut out = std::collections::BTreeSet::new();
        for (_, lines) in files {
            for l in lines {
                for cap in re.captures_iter(l) {
                    out.insert(cap[1].to_string());
                }
            }
        }
        out
    }

    /// 判据：调用 oper_log 仓储删除方法、且**不在**允许编排函数体内的，全部报出。
    ///
    /// 返回 `(违规清单, 已归属到 oper_log 的删除调用数)`——第二个值给正探针用。
    fn deletes_outside_anchor_orchestration(
        files: &[(String, Vec<String>)],
        methods: &[String],
        receivers: &std::collections::BTreeSet<String>,
    ) -> (Vec<String>, usize) {
        let mut out = Vec::new();
        let mut attributed = 0usize;
        for (rel, lines) in files {
            let mut cur: Option<String> = None;
            for (i, l) in lines.iter().enumerate() {
                if let Some(name) = enc_fn_name(l) {
                    cur = Some(name);
                }
                for m in methods {
                    if !l.contains(&format!(".{m}(")) {
                        continue;
                    }
                    // 接收者窗口：当前行 + 上一条非空行（链式调用常把 `self.oper_log_repo`
                    // 单独写在一行上）
                    let prev = (0..i)
                        .rev()
                        .filter_map(|k| lines.get(k))
                        .find(|p| !p.trim().is_empty());
                    let window = match prev {
                        Some(p) => format!("{p}{l}"),
                        None => l.clone(),
                    };
                    if !receivers.iter().any(|r| window.contains(r.as_str())) {
                        continue;
                    }
                    attributed += 1;
                    let ok = cur
                        .as_ref()
                        .is_some_and(|f| OPER_LOG_DELETE_ORCHESTRATIONS.contains(&f.as_str()));
                    if !ok {
                        out.push(format!(
                            "{rel}:{} 在 `{}` 里对 oper_log 调用了 `.{m}()`（物理删除只能出自锚点编排 \
                             {:?}）",
                            i + 1,
                            cur.clone().unwrap_or_else(|| "<顶层>".to_string()),
                            OPER_LOG_DELETE_ORCHESTRATIONS
                        ));
                    }
                }
            }
        }
        (out, attributed)
    }

    /// 从仓储源码**枚举**删除方法名——新增一个 `pub async fn delete_*` 会自动进入命题，
    /// 不必有人记得回来改这张锁（清单手写＝迟早漂移）。
    fn oper_log_repo_delete_methods() -> Vec<String> {
        let text = crate::common::prod_scan::prod_file(
            "src/repository/sys_oper_log.rs",
            &crate::common::prod_scan::Scan {
                strip_test_code: false,
                ..Default::default()
            },
        )
        .text();
        let mut out: Vec<String> = text
            .lines()
            .filter_map(|l| {
                let t = l.trim_start();
                let rest = t.strip_prefix("pub async fn ")?;
                let rest = rest.strip_prefix("delete_")?;
                let name: String = rest
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect();
                Some(format!("delete_{name}"))
            })
            .collect();
        out.sort();
        out.dedup();
        out
    }

    #[test]
    fn oper_log_physical_deletes_happen_only_inside_anchor_orchestrations() {
        let methods = oper_log_repo_delete_methods();
        assert!(
            !methods.is_empty(),
            "仓储删除方法枚举结果为空——采集面或命题失效，本锁即将空转（不是通过）"
        );
        // 批七十五 B3 顺带根除的三处裸删除入口（可证死 + 危险）不得复活
        for dead in ["delete_by_ids", "delete_older_than", "delete_by_time_range"] {
            assert!(
                !methods.iter().any(|m| m == dead),
                "`{dead}` 是**无锚点**的裸物理删除入口且已无调用方，必须删除而不是留成装饰：{methods:?}"
            );
        }
        let scanned = crate::common::prod_scan::prod_files(&crate::common::prod_scan::Scan {
            exclude: &["src/repository/sys_oper_log.rs"],
            ..Default::default()
        });
        crate::common::prod_scan::require_volume(&scanned, 80, 20_000, "oper_log 删除编排锁");
        let files: Vec<(String, Vec<String>)> =
            scanned.into_iter().map(|f| (f.rel, f.lines)).collect();
        let receivers = oper_log_receivers(&files);
        assert!(
            !receivers.is_empty(),
            "无法从字段声明推导出 oper_log 仓储的接收者名（`x: SysOperLogRepository`）——\
             本锁即将失明，不是通过"
        );
        let (bad, attributed) = deletes_outside_anchor_orchestration(&files, &methods, &receivers);
        // 正探针：编排内的合法删除必须真的被看见。掉到 0 意味着字段改名/调用形态变化
        // 让本锁什么都看不见——那才是最危险的失效形态（与 §测试门禁"每个 0 都要有非零对账"同源）
        assert!(
            attributed >= 2,
            "本锁只归属到 {attributed} 处 oper_log 删除调用（实测应 ≥2：`delete_oper_logs` 与 \
             `register_anchor_and_delete` 各一处）——采集或推导失效"
        );
        assert!(
            bad.is_empty(),
            "存在绕过锚点编排的 oper_log 物理删除（删了链行却没登记锚点 ⇒ verify 用错种子、\
             误报 broken 后短路使断点之后的真篡改永久不可见）:\n{}",
            bad.join("\n")
        );
    }

    /// 控制组：本锁必须能失败，且不得误报编排内的合法调用或**别人的同名方法**。
    #[test]
    fn anchor_orchestration_lock_catches_synthetic_bypass() {
        let methods = vec![
            "delete_by_condition".to_string(),
            "delete_by_ids".to_string(),
        ];
        let receivers: std::collections::BTreeSet<String> =
            ["oper_log_repo".to_string()].into_iter().collect();
        let mk = |text: &str| -> Vec<(String, Vec<String>)> {
            vec![(
                "src/synth.rs".to_string(),
                crate::common::prod_scan::normalize(
                    text,
                    &crate::common::prod_scan::Scan::default(),
                ),
            )]
        };
        // ① 编排之外新增一处 oper_log 删除 ⇒ 必须报
        let rogue = concat!(
            "impl S {\n",
            "    pub async fn clean_thing(&self) -> Result<(), E> {\n",
            "        self.oper_log_repo\n",
            "            .delete_by_condition(&tx, cond).await\n",
            "    }\n",
            "}\n",
        );
        let (hits, attributed) =
            deletes_outside_anchor_orchestration(&mk(rogue), &methods, &receivers);
        assert_eq!(hits.len(), 1, "绕过编排的删除必须被抓到: {hits:?}");
        assert_eq!(attributed, 1, "跨行链式调用的接收者必须被归属上");
        // ② 写在编排函数体内 ⇒ 不报（判据不是"禁止删除"）
        let inside = rogue.replace(
            "pub async fn clean_thing(",
            "pub async fn register_anchor_and_delete(",
        );
        let (hits2, attr2) =
            deletes_outside_anchor_orchestration(&mk(&inside), &methods, &receivers);
        assert!(hits2.is_empty(), "编排内的合法删除不得被报: {hits2:?}");
        assert_eq!(attr2, 1, "编排内的调用同样要被归属（否则正探针会虚高）");
        // ③ **别的仓储**上的同名方法不得被报（本锁首版按方法名匹配，正是错在这里）
        let other_repo = concat!(
            "pub async fn delete_tables(&self) {\n",
            "    self.gen_table_repo.delete_by_ids_conn(txn, ids).await;\n",
            "    self.gen_table_repo.delete_by_ids(ids).await;\n",
            "}\n",
        );
        let (hits3, attr3) =
            deletes_outside_anchor_orchestration(&mk(other_repo), &methods, &receivers);
        assert!(
            hits3.is_empty() && attr3 == 0,
            "oper_log 之外的同名删除调用不得被归属或被报，否则下一个人会为了过锁去改方法名: {hits3:?}"
        );
        // ④ 注释里的形态不误伤
        let commented = "// self.oper_log_repo.delete_by_condition(&tx, cond).await\nlet x = 1;\n";
        let (hits4, _) = deletes_outside_anchor_orchestration(&mk(commented), &methods, &receivers);
        assert!(
            hits4.is_empty(),
            "注释里的被禁形态不得被当成代码（prod_scan 的 Blank 口径责任）"
        );
    }

    /// b337：清理/删除与链写入共用 `lock:oper_chain`。
    ///
    /// 判据是**行为**而不是"代码里出现了 lock_acquire"：预先占住同一把键（模拟挂链方
    /// 正在写），此时清理必须 429 且**一行不删**；释放后同一次调用必须正常完成并把锚点
    /// 登记上。只断言"调用了锁"无法证明锁在段切分之前拿到——而那正是本缺陷的要点。
    #[tokio::test]
    async fn clean_oper_logs_refuses_while_chain_lock_is_held() {
        use super::OPER_CHAIN_LOCK_KEY;
        use crate::shared_store::SharedStore;
        use sea_orm::ConnectionTrait;

        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let store: std::sync::Arc<dyn SharedStore> =
            std::sync::Arc::new(crate::shared_store::LocalStore::new(db.clone()));
        let svc = SysOperLogService::with_chain(db.clone(), store.clone(), "b337-chain-secret");

        // 两条已挂链 + 一条 NULL，覆盖"段切分"的真实形状（NULL 行不参与锚点）
        db.execute_unprepared(
            "INSERT INTO sys_oper_log (title, tenant_id, oper_time, chain_hash) VALUES              ('b337-a', 0, '2020-01-01 00:00:00', 'h-b337-a'),              ('b337-b', 0, '2020-01-01 00:00:01', NULL),              ('b337-c', 0, '2020-01-01 00:00:02', 'h-b337-c')",
        )
        .await
        .expect("插入过期日志");

        let count_rows = |db: sea_orm::DatabaseConnection| async move {
            db.query_one_raw(sea_orm::Statement::from_string(
                db.get_database_backend(),
                "SELECT COUNT(*) AS c FROM sys_oper_log WHERE title LIKE 'b337-%'".to_string(),
            ))
            .await
            .expect("计数")
            .expect("行存在")
            .try_get::<i64>("", "c")
            .expect("c")
        };

        // 模拟挂链方持锁：同一把键、同一套 lock_acquire 语义
        let held = store
            .lock_acquire(OPER_CHAIN_LOCK_KEY, 30)
            .await
            .expect("lock_acquire 不得报错")
            .expect("首次抢占必成功（LocalStore 同库表唯一键）");

        let err = svc
            .clean_oper_logs(1, None)
            .await
            .expect_err("链锁被持有时清理必须拒绝，不得裸删");
        assert_eq!(
            err.code, 429,
            "并发语义必须是 429（本次一行未删、可安全重试），实际 {err:?}"
        );
        assert_eq!(
            count_rows(db.clone()).await,
            3,
            "被拒绝的清理不得留下任何删除副作用"
        );

        // 释放也走 HeldLock：本文件受 `high_risk_lock_sites_use_the_guard_and_never_release_directly`
        // 钉住，裸 lock_release 会判红（该判据把测试源码也算在采集面内）
        let mut lease = crate::common::held_lock::HeldLock::new(store.clone(), held);
        lease.release().await;
        let deleted = svc
            .clean_oper_logs(1, None)
            .await
            .expect("锁释放后应正常清理");
        assert_eq!(deleted, 3, "两条链行 + 一条 NULL 行应全部删除");
        assert_eq!(count_rows(db.clone()).await, 0);

        // 锚点：两条链行构成一段（NULL 行不改变边界），必须登记且尾哈希是 h-b337-c
        let anchor = db
            .query_one_raw(sea_orm::Statement::from_string(
                db.get_database_backend(),
                "SELECT first_oper_id, last_oper_id, last_chain_hash, mode FROM sys_log_archive_anchor                  ORDER BY anchor_id DESC LIMIT 1"
                    .to_string(),
            ))
            .await
            .expect("回查锚点")
            .expect("锚点必须登记");
        assert_eq!(
            anchor.try_get::<String>("", "last_chain_hash").unwrap(),
            "h-b337-c",
            "锚点尾哈希必须是段内最后一个**已挂链**行的哈希"
        );
        assert_eq!(
            anchor.try_get::<String>("", "mode").unwrap(),
            "delete",
            "清理模式应记为 delete（区别于 archive）"
        );
    }
}
