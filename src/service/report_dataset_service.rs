//! 报表数据集与大屏 Service（G-01 M1）
//!
//! - dataset CRUD：sql_template 保存前经 `common/dataset_sql.rs` fail-closed 校验；
//! - preview：试跑（**LIMIT 100 硬顶** + A2 Semaphore 许可 4 fail-closed 429）+
//!   列元数据采样（`LIMIT 0` 取列名）；
//! - dashboard CRUD：layout_json 存取（schemaVersion 由前端维护）。
//!
//! 分层约束：不依赖 Web 框架类型；租户过滤走 `common::tenant::tenant_scope`。

use crate::common::like_contains;
use std::sync::Arc;

use garde::Validate;
use sea_orm::sea_query::Expr;
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseConnection, EntityTrait, PaginatorTrait, QueryFilter,
    QueryOrder, QuerySelect, Set, TransactionTrait,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use utoipa::{IntoParams, ToSchema};

use crate::common::error::ServiceError;
use crate::common::page::{default_page_num, default_page_size, page_args, page_args_capped};
use crate::entity::prelude::{ReportDashboardModel, ReportDatasetModel};
use crate::entity::report_dashboard::Column as ReportDashboardColumn;
use crate::entity::report_dashboard::{
    ActiveModel as ReportDashboardActiveModel, Entity as ReportDashboardEntity,
};
use crate::entity::report_dataset::Column as ReportDatasetColumn;
use crate::entity::report_dataset::{
    ActiveModel as ReportDatasetActiveModel, Entity as ReportDatasetEntity,
};

/// 数据集执行并发闸门（A2 铁律：许可 4，acquire 失败 → 429 fail-closed）
static DATASET_GATE: std::sync::OnceLock<Arc<Semaphore>> = std::sync::OnceLock::new();

fn dataset_gate() -> Arc<Semaphore> {
    DATASET_GATE
        .get_or_init(|| Arc::new(Semaphore::const_new(4)))
        .clone()
}

const PREVIEW_ROW_LIMIT: u64 = 100;

/// 能力位键（governance 注册表 `report.designer`：off | view | full，默认 off）
const DESIGNER_FEATURE_KEY: &str = "report.designer";
/// 试跑超时（秒）
const PREVIEW_TIMEOUT_SECS: u64 = 10;

// ==================== DTO / VO ====================

#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DatasetUpsertDto {
    #[serde(default)]
    #[garde(skip)]
    pub dataset_id: Option<i64>,
    #[garde(length(chars, min = 1, max = 64))]
    pub dataset_code: String,
    #[garde(length(chars, min = 1, max = 128))]
    pub dataset_name: String,
    // SQL 白名单由 common/dataset_sql.rs 校验器 fail-closed 承担（结构化错误带原因）；
    // b339：长度上限在此补 —— `sql_template` 是 TEXT，无上限时 10MB body 可整段落库。
    #[garde(length(chars, min = 1, max = 65536))]
    pub sql_template: String,
    #[serde(default)]
    #[garde(skip)]
    pub params_schema: Option<serde_json::Value>,
    #[serde(default)]
    #[garde(skip)]
    pub status: Option<String>,
    /// 备注（对齐列宽 VARCHAR(500)；原 `garde(skip)` ⇒ 501 字在 PG/MySQL 直接 500）
    #[serde(default)]
    #[garde(length(chars, max = 500))]
    pub remark: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DatasetVo {
    pub dataset_id: i64,
    pub tenant_id: i64,
    pub dataset_code: String,
    pub dataset_name: String,
    pub params_schema: Option<serde_json::Value>,
    pub columns_meta: Option<serde_json::Value>,
    pub status: String,
    pub remark: Option<String>,
    pub create_time: Option<String>,
    pub update_time: Option<String>,
}

impl DatasetVo {
    fn from_model(m: &ReportDatasetModel) -> Self {
        Self {
            dataset_id: m.dataset_id,
            tenant_id: m.tenant_id,
            dataset_code: m.dataset_code.clone(),
            dataset_name: m.dataset_name.clone(),
            params_schema: m
                .params_schema
                .as_deref()
                .and_then(|s| serde_json::from_str(s).ok()),
            columns_meta: m
                .columns_meta
                .as_deref()
                .and_then(|s| serde_json::from_str(s).ok()),
            status: m.status.clone(),
            remark: m.remark.clone(),
            create_time: m
                .create_time
                .map(crate::common::datetime::format_utc_naive_local),
            update_time: m
                .update_time
                .map(crate::common::datetime::format_utc_naive_local),
        }
    }
}

/// 试跑请求（参数按 params_schema 绑定）
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DatasetPreviewDto {
    #[garde(skip)]
    pub dataset_id: i64,
    #[serde(default)]
    #[garde(skip)]
    pub params: std::collections::HashMap<String, serde_json::Value>,
}

/// 试跑出参：列名 + 行数据（≤100 行）
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DatasetPreviewVo {
    pub columns: Vec<String>,
    pub rows: Vec<serde_json::Value>,
    pub truncated: bool,
}

#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DashboardUpsertDto {
    #[serde(default)]
    #[garde(skip)]
    pub dashboard_id: Option<i64>,
    #[garde(length(chars, min = 1, max = 64))]
    pub dashboard_code: String,
    #[garde(length(chars, min = 1, max = 128))]
    pub dashboard_name: String,
    /// 画布布局 JSON（前端生成；schemaVersion 校验 1..=10）
    #[garde(skip)]
    pub layout_json: serde_json::Value,
    #[serde(default)]
    #[garde(skip)]
    pub status: Option<String>,
    /// 备注（对齐列宽 VARCHAR(500)；原 `garde(skip)` ⇒ 501 字在 PG/MySQL STRICT 直接 500）
    #[serde(default)]
    #[garde(length(chars, max = 500))]
    pub remark: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DashboardVo {
    pub dashboard_id: i64,
    pub tenant_id: i64,
    pub dashboard_code: String,
    pub dashboard_name: String,
    pub layout_json: serde_json::Value,
    pub schema_version: i32,
    pub status: String,
    pub remark: Option<String>,
    pub create_time: Option<String>,
    pub update_time: Option<String>,
}

impl DashboardVo {
    fn from_model(m: &ReportDashboardModel) -> Self {
        Self {
            dashboard_id: m.dashboard_id,
            tenant_id: m.tenant_id,
            dashboard_code: m.dashboard_code.clone(),
            dashboard_name: m.dashboard_name.clone(),
            layout_json: serde_json::from_str(&m.layout_json).unwrap_or(serde_json::Value::Null),
            schema_version: m.schema_version,
            status: m.status.clone(),
            remark: m.remark.clone(),
            create_time: m
                .create_time
                .map(crate::common::datetime::format_utc_naive_local),
            update_time: m
                .update_time
                .map(crate::common::datetime::format_utc_naive_local),
        }
    }
}

// ==================== 列表查询 DTO（分页/过滤的单一事实源） ====================

/// `GET /report/dataset/list` 的查询参数。
///
/// b230：handler 此前把 `(0, 200)` 写死，前端的 `pageNum/pageSize/datasetName` 全部被吞掉——
/// 管理页搜索无效、翻页恒同一份数据；设计器的 `fetchAllPages` 拿到 `total` 后逐页请求，
/// 每页都收到同一批行，直到 1000 行上限才停，画布下拉出现重复数据集。
#[derive(Debug, Clone, Deserialize, IntoParams, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DatasetQueryDto {
    #[serde(default = "default_page_num")]
    pub page_num: u64,
    #[serde(default = "default_page_size")]
    pub page_size: u64,
    /// 数据集名称模糊匹配（空串按未过滤处理）
    pub dataset_name: Option<String>,
    /// 数据集编码模糊匹配
    pub dataset_code: Option<String>,
    /// 状态精确匹配（'0' 启用 / '1' 停用）
    pub status: Option<String>,
}

impl Default for DatasetQueryDto {
    fn default() -> Self {
        Self {
            page_num: default_page_num(),
            page_size: default_page_size(),
            dataset_name: None,
            dataset_code: None,
            status: None,
        }
    }
}

/// 大屏列表默认页大小：保持旧端点"一次给全"的行为（设计器/预览页不传参数）。
const DASHBOARD_DEFAULT_PAGE_SIZE: u64 = 200;
fn default_dashboard_page_size() -> u64 {
    DASHBOARD_DEFAULT_PAGE_SIZE
}

#[derive(Debug, Clone, Deserialize, IntoParams, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DashboardQueryDto {
    #[serde(default = "default_page_num")]
    pub page_num: u64,
    #[serde(default = "default_dashboard_page_size")]
    pub page_size: u64,
    pub dashboard_name: Option<String>,
}

impl Default for DashboardQueryDto {
    fn default() -> Self {
        Self {
            page_num: default_page_num(),
            page_size: default_dashboard_page_size(),
            dashboard_name: None,
        }
    }
}

// ==================== Service ====================

#[derive(Clone)]
pub struct ReportDatasetService {
    db: DatabaseConnection,
    /// 共享态存储（b338：数据集引用闸 `report_dataset_refs_key`）
    store: std::sync::Arc<dyn crate::shared_store::SharedStore>,
}

impl ReportDatasetService {
    pub fn new(
        db: DatabaseConnection,
        store: std::sync::Arc<dyn crate::shared_store::SharedStore>,
    ) -> Self {
        Self { db, store }
    }

    fn ensure_access(&self, tenant_id: i64, operator_tid: i64) -> Result<(), ServiceError> {
        if !crate::common::tenant::tenant_allowed(operator_tid, tenant_id) {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }
        Ok(())
    }

    /// 设计器写面守卫（能力位 `report.designer` 的端点消费——批次十二收口 M1 悬置项）。
    ///
    /// - 平台操作者（tid=0）不受能力位限制（平台内部由 role_menu 授权管，与 nav.l3 同语义）；
    /// - 租户操作者需**有效档位 = `full`**（`view` 只读：列表/详情/预览可用、写面 403；
    ///   `off`/非法值 fail-closed 拒绝）；
    /// - 有效能力集 = 平台 `[features]` 天花板 ∩ 租户套餐（`tenant_features_conn`）。
    async fn ensure_designer_write(&self, operator_tid: i64) -> Result<(), ServiceError> {
        if operator_tid == 0 {
            return Ok(());
        }
        let features =
            crate::service::sys_tenant_service::tenant_features_conn(&self.db, operator_tid)
                .await
                .map_err(|e| ServiceError::internal("tenant features").with_source(e))?;
        if crate::common::features::designer_write_allowed(
            operator_tid,
            features.mode(DESIGNER_FEATURE_KEY),
        ) {
            Ok(())
        } else {
            Err(ServiceError::forbidden(&crate::tr!(
                "error.report.designer_disabled"
            )))
        }
    }

    /// 设计器读面守卫（b89 项 6 补的第二半；与 [`Self::ensure_designer_write`] 同一把尺）。
    ///
    /// 原状：读面无守卫 ⇒ `off` 档租户照常列表/预览/看大屏，写按钮却 403。
    /// 这既让能力位在读面上形同虚设，也让 `getRouters` 的整面剪退化成"仅显示层隐藏"
    /// （《开关规范》③ 明确禁止）。
    async fn ensure_designer_read(&self, operator_tid: i64) -> Result<(), ServiceError> {
        if operator_tid == 0 {
            return Ok(());
        }
        let features =
            crate::service::sys_tenant_service::tenant_features_conn(&self.db, operator_tid)
                .await
                .map_err(|e| ServiceError::internal("tenant features").with_source(e))?;
        if crate::common::features::designer_read_allowed(
            operator_tid,
            features.mode(DESIGNER_FEATURE_KEY),
        ) {
            Ok(())
        } else {
            Err(ServiceError::forbidden(&crate::tr!(
                "error.report.designer_off"
            )))
        }
    }

    // ==================== 数据集 ====================

    pub async fn get_dataset_page(
        &self,
        query: DatasetQueryDto,
        operator_tid: i64,
    ) -> Result<(Vec<DatasetVo>, u64), ServiceError> {
        self.ensure_designer_read(operator_tid).await?;
        // 单一事实源：limit 先钳 100，offset 按同一 limit 推导，杜绝错位跳行 / i64 回绕。
        let (offset, limit) = page_args(query.page_num, query.page_size);
        let mut select = ReportDatasetEntity::find().filter(ReportDatasetColumn::DelFlag.eq("0"));
        if let Some(t) = crate::common::tenant::tenant_scope(operator_tid) {
            select = select.filter(ReportDatasetColumn::TenantId.eq(t));
        }
        if let Some(name) = query
            .dataset_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            // b239：`.contains()` 是 `LIKE '%v%'` 的**无转义**形态（SeaORM 不支持 ESCAPE），
            // 搜索框输入 `%` 会命中全表。全站口径统一走 like_escape（见 common::like_escape）。
            select = select.filter(ReportDatasetColumn::DatasetName.like(like_contains(name)));
        }
        if let Some(code) = query
            .dataset_code
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            select = select.filter(ReportDatasetColumn::DatasetCode.like(like_contains(code)));
        }
        if let Some(status) = query
            .status
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            select = select.filter(ReportDatasetColumn::Status.eq(status));
        }
        let total = select.clone().count(&self.db).await?;
        let rows = select
            .order_by_desc(ReportDatasetColumn::DatasetId)
            .offset(offset)
            .limit(limit)
            .all(&self.db)
            .await?;
        Ok((rows.iter().map(DatasetVo::from_model).collect(), total))
    }

    pub async fn get_dataset_by_id(
        &self,
        dataset_id: i64,
        operator_tid: i64,
    ) -> Result<DatasetVo, ServiceError> {
        self.ensure_designer_read(operator_tid).await?;
        let m = ReportDatasetEntity::find_by_id(dataset_id)
            .filter(ReportDatasetColumn::DelFlag.eq("0"))
            .one(&self.db)
            .await?
            .ok_or_else(|| {
                ServiceError::not_found(&crate::tr!("error.report.dataset_not_found"))
            })?;
        self.ensure_access(m.tenant_id, operator_tid)?;
        Ok(DatasetVo::from_model(&m))
    }

    /// 取 SQL 模板明文（编辑回填专用；仅持 report:dataset:edit 者可达——权限在路由键层把关）
    ///
    /// 按**写面**守卫：这一支的用途就是"编辑对话框回填 SQL"，路由键也挂 `report:dataset:edit`
    /// （b89 项 6：读面/写面的分类以路由键为准，不按方法名前缀猜）。
    pub async fn get_dataset_sql(
        &self,
        dataset_id: i64,
        operator_tid: i64,
    ) -> Result<String, ServiceError> {
        self.ensure_designer_write(operator_tid).await?;
        let m = ReportDatasetEntity::find_by_id(dataset_id)
            .filter(ReportDatasetColumn::DelFlag.eq("0"))
            .one(&self.db)
            .await?
            .ok_or_else(|| {
                ServiceError::not_found(&crate::tr!("error.report.dataset_not_found"))
            })?;
        self.ensure_access(m.tenant_id, operator_tid)?;
        Ok(m.sql_template)
    }

    pub async fn add_dataset(
        &self,
        dto: DatasetUpsertDto,
        operator: &str,
        operator_tid: i64,
    ) -> Result<DatasetVo, ServiceError> {
        self.ensure_designer_write(operator_tid).await?;
        // yn 状态闸（b377）：前端 radio 只发 0/1；任意串会让 eq("0") 过滤与
        // "!= \"0\"" 运行闸全部静默失真（行隐身/永远报已停用）
        crate::common::yn_status::ensure_yn_status("status", dto.status.as_ref())?;
        // 白名单校验器（fail-closed）
        crate::common::dataset_sql::validate_select_template(&dto.sql_template).map_err(|e| {
            ServiceError::bad_request(&format!("{}: {e}", crate::tr!("error.report.sql_invalid")))
        })?;
        // 行级作用域（b223）：租户数据集保存侧同判据 fail-closed——否则"保存成功、试跑 400"
        // 只是把缺陷搬到另一个面（b75-B4 的教训：校验器与执行侧的口径必须同一把尺）
        crate::common::dataset_scope::enforce(&self.db, &dto.sql_template, operator_tid)
            .await
            .map_err(|e| {
                ServiceError::bad_request(&format!(
                    "{}: {e}",
                    crate::tr!("error.report.scope_required")
                ))
            })?;
        ensure_params_declared(&dto.sql_template, dto.params_schema.as_ref())?;
        let dup = ReportDatasetEntity::find()
            .filter(ReportDatasetColumn::TenantId.eq(operator_tid))
            .filter(ReportDatasetColumn::DatasetCode.eq(dto.dataset_code.as_str()))
            .filter(ReportDatasetColumn::DelFlag.eq("0"))
            .one(&self.db)
            .await?;
        if dup.is_some() {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.report.dataset_code_duplicate"
            )));
        }
        let now = crate::common::datetime::now_naive();
        let am = ReportDatasetActiveModel {
            tenant_id: Set(operator_tid),
            dataset_code: Set(dto.dataset_code),
            dataset_name: Set(dto.dataset_name),
            sql_template: Set(dto.sql_template),
            params_schema: Set(dto.params_schema.map(|v| v.to_string())),
            columns_meta: Set(None),
            status: Set(dto.status.unwrap_or_else(|| "0".to_string())),
            remark: Set(dto.remark),
            create_by: Set(Some(operator.to_string())),
            create_time: Set(Some(now)),
            update_by: Set(Some(operator.to_string())),
            update_time: Set(Some(now)),
            del_flag: Set(Some("0".to_string())),
            ..Default::default()
        };
        // b473：数据集是治理表（`sql_template` 决定这张报表能取哪些原始数据），
        // insert 与审计同事务。此前 `report_dataset` 因 `is_schema_table` 的
        // `sys_`/`gen_` 前缀白名单被排除在第三向对账之外 ⇒ 既没审计也没登记。
        let operator_owned = operator.to_string();
        let model = self
            .db
            .transaction::<_, ReportDatasetModel, sea_orm::DbErr>(|txn| {
                let am = am.clone();
                let operator_owned = operator_owned.clone();
                Box::pin(async move {
                    let model = ReportDatasetEntity::insert(am)
                        .exec_with_returning(txn)
                        .await?;
                    let after = crate::common::audit_snapshot::snapshot_or_null(
                        &model,
                        "report_dataset_add",
                    );
                    crate::service::sys_audit_change_service::record_change(
                        txn,
                        "report_dataset",
                        &model.dataset_id.to_string(),
                        crate::service::sys_audit_change_service::ACTION_INSERT,
                        None,
                        Some(after),
                        crate::service::sys_audit_change_service::resolve_operator(
                            txn,
                            None,
                            Some(operator_owned.as_str()),
                        )
                        .await,
                    )
                    .await?;
                    Ok(model)
                })
            })
            .await?;
        Ok(DatasetVo::from_model(&model))
    }

    pub async fn edit_dataset(
        &self,
        dto: DatasetUpsertDto,
        operator: &str,
        operator_tid: i64,
    ) -> Result<DatasetVo, ServiceError> {
        let dataset_id = dto.dataset_id.ok_or_else(|| {
            ServiceError::bad_request(&crate::tr!("error.report.dataset_id_required"))
        })?;
        // yn 状态闸（b377）：与 add 同判据（编辑存量行同样不放行越界值）
        crate::common::yn_status::ensure_yn_status("status", dto.status.as_ref())?;
        self.ensure_designer_write(operator_tid).await?;
        let m = ReportDatasetEntity::find_by_id(dataset_id)
            .filter(ReportDatasetColumn::DelFlag.eq("0"))
            .one(&self.db)
            .await?
            .ok_or_else(|| {
                ServiceError::not_found(&crate::tr!("error.report.dataset_not_found"))
            })?;
        self.ensure_access(m.tenant_id, operator_tid)?;
        crate::common::dataset_sql::validate_select_template(&dto.sql_template).map_err(|e| {
            ServiceError::bad_request(&format!("{}: {e}", crate::tr!("error.report.sql_invalid")))
        })?;
        // 行级作用域按**行归属租户**判定（不是操作者租户）：平台操作者改写租户数据集时
        // 也必须留下作用域谓词，否则一次"平台代管编辑"就把租户数据集变成跨租读入口
        crate::common::dataset_scope::enforce(&self.db, &dto.sql_template, m.tenant_id)
            .await
            .map_err(|e| {
                ServiceError::bad_request(&format!(
                    "{}: {e}",
                    crate::tr!("error.report.scope_required")
                ))
            })?;
        ensure_params_declared(&dto.sql_template, dto.params_schema.as_ref())?;
        // b350：编辑口 CAS（与 save_dashboard b348 同款）。读行到落库之间没有互斥：
        // ① 双编辑并发 = 后写胜，先写者的修改静默丢失；② 编辑置 columns_meta=None
        // 与 preview 回写 CAS（本文件 744 行段）竞态——旧采样回写会把刚改的模板
        // 元数据又盖回去。CAS 判据 = 快照 update_time，落空 → 409 可归因。
        let snapshot_update_time = m.update_time;
        // b556：与看板保存同口径的局部更新保护——未传 status/remark 时保留现值，
        // 显式空串 remark 仍可清空；否则调用方只改 SQL/名称就会顺手清掉备注或重新启用。
        let existing_status = m.status.clone();
        let existing_remark = m.remark.clone();
        // b473：before 快照在改前读（同一份 CAS 快照即变更前态）。
        let before_snapshot =
            crate::common::audit_snapshot::snapshot_or_null(&m, "report_dataset_edit_before");
        let mut am: ReportDatasetActiveModel = m.into();
        am.dataset_name = Set(dto.dataset_name);
        am.sql_template = Set(dto.sql_template);
        am.params_schema = Set(dto.params_schema.map(|v| v.to_string()));
        am.status = Set(dto.status.unwrap_or(existing_status));
        am.remark = Set(dto.remark.or(existing_remark));
        am.update_by = Set(Some(operator.to_string()));
        am.update_time = Set(Some(crate::common::datetime::now_naive()));
        // SQL 变更 → 列元数据失效（下次 preview 重采样）
        am.columns_meta = Set(None);
        let mut upd = ReportDatasetEntity::update_many()
            .set(am)
            .filter(ReportDatasetColumn::DatasetId.eq(dataset_id))
            .filter(ReportDatasetColumn::DelFlag.eq("0"));
        upd = match snapshot_update_time {
            Some(t) => upd.filter(ReportDatasetColumn::UpdateTime.eq(t)),
            // 存量行 update_time 为 NULL：`= NULL` 恒假，必须用 IS NULL 保持可比对
            None => upd.filter(ReportDatasetColumn::UpdateTime.is_null()),
        };
        // b473：UPDATE 与审计同事务；CAS 落空（0 行）不留痕（条件更新只在真的改了时留）。
        let operator_owned = operator.to_string();
        self.db
            .transaction::<_, (), sea_orm::DbErr>(|txn| {
                let before_snapshot = before_snapshot.clone();
                let operator_owned = operator_owned.clone();
                let upd = upd.clone();
                Box::pin(async move {
                    let res = upd.exec(txn).await?;
                    if res.rows_affected == 0 {
                        return Err(sea_orm::DbErr::Custom(
                            "report_dataset_edit_cas_miss".to_string(),
                        ));
                    }
                    let updated = ReportDatasetEntity::find_by_id(dataset_id)
                        .one(txn)
                        .await?
                        .ok_or_else(|| {
                            sea_orm::DbErr::Custom("report_dataset_edit_row_missing".to_string())
                        })?;
                    let after = crate::common::audit_snapshot::snapshot_or_null(
                        &updated,
                        "report_dataset_edit_after",
                    );
                    crate::service::sys_audit_change_service::audit_update(
                        txn,
                        "report_dataset",
                        &updated.dataset_id.to_string(),
                        &before_snapshot,
                        &after,
                        None,
                        Some(operator_owned.as_str()),
                    )
                    .await?;
                    Ok(())
                })
            })
            .await
            .map_err(|e| match e {
                sea_orm::TransactionError::Transaction(sea_orm::DbErr::Custom(ref msg))
                    if msg == "report_dataset_edit_cas_miss" =>
                {
                    tracing::warn!(
                        dataset_id,
                        "数据集编辑 CAS 落空：并发更新过（后写覆盖已拦截）"
                    );
                    ServiceError::conflict(&crate::tr!("error.report.dataset_conflict"))
                }
                sea_orm::TransactionError::Transaction(sea_orm::DbErr::Custom(ref msg))
                    if msg == "report_dataset_edit_row_missing" =>
                {
                    ServiceError::not_found(&crate::tr!("error.report.dataset_not_found"))
                }
                other => ServiceError::from(other),
            })?;
        let updated = ReportDatasetEntity::find_by_id(dataset_id)
            .one(&self.db)
            .await?
            .ok_or_else(|| {
                ServiceError::not_found(&crate::tr!("error.report.dataset_not_found"))
            })?;
        Ok(DatasetVo::from_model(&updated))
    }

    pub async fn remove_dataset(
        &self,
        dataset_ids: Vec<i64>,
        operator: &str,
        operator_tid: i64,
    ) -> Result<(), ServiceError> {
        self.ensure_designer_write(operator_tid).await?;
        if dataset_ids.is_empty() {
            return Ok(());
        }
        // b338：引用扫描与删除必须与「大屏保存的校验 + 写入」互斥（见 write_guard 说明）。
        // 闸在事务之前抢、函数结束时释放——覆盖「扫描引用 → 级联 → 提交」整窗。
        let _refs_guard =
            crate::common::write_guard::acquire_report_dataset_refs(&self.store).await?;
        // B-1：批量软删收敛进单事务——中途失败不得留下"部分已删部分未删"的半成品。
        // b71 N+1 治理：原循环逐条 find_by_id + update（2N 次往返），收敛为事务内
        // 一次 is_in 批查 + 按入参顺序逐条 ensure_access（报错顺序不变）+ 单条批量 UPDATE。
        let txn = self
            .db
            .begin()
            .await
            .map_err(|e| ServiceError::internal("开启事务失败").with_source(e))?;
        let rows = ReportDatasetEntity::find()
            .filter(ReportDatasetColumn::DatasetId.is_in(dataset_ids.clone()))
            .all(&txn)
            .await?;
        let mut by_id: std::collections::HashMap<i64, ReportDatasetModel> =
            rows.into_iter().map(|m| (m.dataset_id, m)).collect();
        // (id, 原 code, 归属租户)：改名值必须逐行不同，故把原 code 一起带出来；租户用于
        // 删除前的引用扫描范围（平台看板可引用任意租户数据集）。
        // b473：同时带出**原始行**作为审计 before 快照——改名后 code 已释放成
        // `xxx_deleted_<id>`，快照里认不出删的是哪条数据集。
        let mut deletable: Vec<(i64, String, i64, ReportDatasetModel)> = Vec::new();
        for id in dataset_ids {
            if let Some(m) = by_id
                .remove(&id)
                .filter(|mm| mm.del_flag.as_deref() == Some("0"))
            {
                self.ensure_access(m.tenant_id, operator_tid)?;
                deletable.push((id, m.dataset_code.clone(), m.tenant_id, m));
            }
        }
        // 引用完整性（b224）：被大屏引用的数据集不得直接删——删了之后大屏每张图永久报
        // "数据集不存在"，而删除者当时看不到任何提示。级联删图表会把别人的画布悄悄改掉，
        // 因此选择拦下来并点名看板。判据在事务内，阻塞时一行都不改。
        let blocker_input: Vec<(i64, String, i64)> = deletable
            .iter()
            .map(|(id, code, tid, _)| (*id, code.clone(), *tid))
            .collect();
        if let Some(err) =
            dataset_in_use_error(dataset_delete_blockers(&txn, &blocker_input).await?)
        {
            return Err(err);
        }
        if !deletable.is_empty() {
            // 逐行 UPDATE 而非一次 `is_in`：软删必须**同时释放唯一键** `uq_report_dataset_code`
            // （唯一索引不含 del_flag），而每行要写入的改名值各不相同 ⇒ 批量语句拼不出。
            // 保留批量读（上方一次 is_in 批查）以维持"错误顺序按入参、无 2N 次往返"的既有语义。
            let now = crate::common::datetime::now_naive();
            for (id, code, _tid, original) in &deletable {
                let before_snapshot = crate::common::audit_snapshot::snapshot_or_null(
                    original,
                    "report_dataset_remove_before",
                );
                ReportDatasetEntity::update_many()
                    .col_expr(
                        ReportDatasetColumn::DelFlag,
                        Expr::value(Some("1".to_string())),
                    )
                    .col_expr(
                        ReportDatasetColumn::DatasetCode,
                        Expr::value(crate::common::soft_delete_key::freed_key(code, *id, 64)),
                    )
                    .col_expr(
                        ReportDatasetColumn::UpdateBy,
                        Expr::value(Some(operator.to_string())),
                    )
                    .col_expr(ReportDatasetColumn::UpdateTime, Expr::value(now))
                    .filter(ReportDatasetColumn::DatasetId.eq(*id))
                    .exec(&txn)
                    .await?;
                // 改后快照（del_flag='1' + 改名后的 code）：与 before 的差集即"删掉了哪条"。
                let after_snapshot =
                    ReportDatasetEntity::find_by_id(*id)
                        .one(&txn)
                        .await?
                        .map(|m| {
                            crate::common::audit_snapshot::snapshot_or_null(
                                &m,
                                "report_dataset_remove_after",
                            )
                        });
                crate::service::sys_audit_change_service::record_change(
                    &txn,
                    "report_dataset",
                    &id.to_string(),
                    crate::service::sys_audit_change_service::ACTION_DELETE,
                    Some(before_snapshot),
                    after_snapshot,
                    crate::service::sys_audit_change_service::resolve_operator(
                        &txn,
                        None,
                        Some(operator),
                    )
                    .await,
                )
                .await?;
            }
        }
        txn.commit()
            .await
            .map_err(|e| ServiceError::internal("提交事务失败").with_source(e))?;
        Ok(())
    }

    /// 试跑：LIMIT 100 硬顶 + Semaphore fail-closed + 超时保护 + 列元数据采样回写
    pub async fn preview_dataset(
        &self,
        dto: DatasetPreviewDto,
        operator_tid: i64,
    ) -> Result<DatasetPreviewVo, ServiceError> {
        self.ensure_designer_read(operator_tid).await?;
        let m = ReportDatasetEntity::find_by_id(dto.dataset_id)
            .filter(ReportDatasetColumn::DelFlag.eq("0"))
            .one(&self.db)
            .await?
            .ok_or_else(|| {
                ServiceError::not_found(&crate::tr!("error.report.dataset_not_found"))
            })?;
        self.ensure_access(m.tenant_id, operator_tid)?;
        if m.status != "0" {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.report.dataset_disabled"
            )));
        }
        // 白名单复验（运行期同样 fail-closed）
        let param_names = crate::common::dataset_sql::validate_select_template(&m.sql_template)
            .map_err(|e| {
                ServiceError::bad_request(&format!(
                    "{}: {e}",
                    crate::tr!("error.report.sql_invalid")
                ))
            })?;
        // 行级作用域（b223）：**执行侧**是兜底面——存量模板、以及绕过保存侧直接改库的行，
        // 都必须在这里被拦住（保存侧那道只为把错误提前到作者面前）
        crate::common::dataset_scope::enforce(&self.db, &m.sql_template, m.tenant_id)
            .await
            .map_err(|e| {
                ServiceError::bad_request(&format!(
                    "{}: {e}",
                    crate::tr!("error.report.scope_required")
                ))
            })?;
        // 参数核对：模板里的**每个**占位符都必须在请求里出现——缺一个就 400 点名。
        // 刻意不"缺失即绑 NULL"：静默绑 NULL 会让"忘了填"显示成"查不到数据"（与真实空结果同形），
        // 显式报错才是可行动的。保存期的大屏校验与这里同判（`runtime_params_of`）。
        // 保留参数 `:__scope_tid` 由服务端注入，不属于"客户端必填"。
        for name in &param_names {
            if name == crate::common::dataset_scope::SCOPE_PARAM {
                continue;
            }
            if !dto.params.contains_key(name) {
                return Err(ServiceError::bad_request(&format!(
                    "{}: {name}",
                    crate::tr!("error.report.param_missing")
                )));
            }
        }
        // A2：Semaphore fail-closed
        let gate = dataset_gate();
        let permit = gate
            .try_acquire()
            .map_err(|_| ServiceError::internal(&crate::tr!("error.report.busy")))?;
        let _permit = permit;

        // 参数绑定：:name → ? 占位符（按方言）+ 值序列。
        // 作用域值只由**数据集归属租户**决定：客户端同名传值一律覆盖（否则"谓词在、值由
        // 调用方给"等于没有过滤——这是本判据最容易漏的一侧）。
        let mut bound_params = dto.params.clone();
        if m.tenant_id != 0 {
            bound_params.insert(
                crate::common::dataset_scope::SCOPE_PARAM.to_string(),
                serde_json::json!(m.tenant_id),
            );
        }
        let backend = self.db.get_database_backend();
        let (sql_bound, values) = bind_named_params(&m.sql_template, &bound_params, backend)
            .map_err(|detail| {
                ServiceError::bad_request(&format!(
                    "{}: {detail}",
                    crate::tr!("error.report.param_type_invalid")
                ))
            })?;

        // LIMIT 100 硬顶（模板无括号/注释/子查询——校验器保证；直接追加 LIMIT 子句）。
        // ⚠️ 追加前必须剥掉末尾分号：校验器**放行** `SELECT … ;` 形态，而直接拼接会得到
        // `SELECT … ; LIMIT 100`——驱动视角是两条语句，请求期整体失败（批七十五 B4 变异
        // 实测：SQLite/sqlx 报多语句、MySQL·PG 报语法错，三档一律 500）。保存侧校验通过、
        // 试跑侧永久 500 的"口径漂移"就是本缺陷的用户可见面。
        let limited = preview_limited_sql(&sql_bound);
        let stmt = sea_orm::Statement::from_sql_and_values(backend, &limited, values);
        // 超时保护
        let query_fut = self.db.query_all_raw(stmt);
        let rows = tokio::time::timeout(
            std::time::Duration::from_secs(PREVIEW_TIMEOUT_SECS),
            query_fut,
        )
        .await
        .map_err(|_| ServiceError::internal(&crate::tr!("error.report.query_timeout")))?
        .map_err(ServiceError::from)?;

        // 列名提取（G-01 M3 优化）：临时视图探针取真实列名（表达式列含数据库默认命名）；
        // 探针失败（方言差异/权限）回退词法推断——fail-open 但结果恒为合法列名清单，
        // 下游按 `common::raw_cell::cell_json` 解码，解不出的列留痕 + 计数而不是静默成空。
        // ⚠️ 必须在遍历行**之前**做：此前它挂在 `idx == 0` 分支里，于是"合法但当前 0 行"
        // 的查询（新表、筛选无命中）拿到空 columns ⇒ 设计器字段选择器整块空，
        // 还把空清单当采样结果写进 columns_meta 缓存（批七十五 B4）。
        // b474：推断失败**不得**折成伪造列名 `col1`。
        //
        // 原实现 `.unwrap_or_else(|_| vec!["col1".to_string()])` 把一次纯函数错误
        // 静默折成"这一列叫 col1"，而该清单紧接着在下方被当作采样结果**持久化写进**
        // `columns_meta`——错误会被固化成数据库里的错误元数据，设计器字段选择器长期
        // 按 col1 展示，图表字段映射与真实结果集静默错位，且这一行把错误完全吞掉。
        //
        // 修法：探针与推断两条路都失败时，**不写** columns_meta（缓存只接受来自探针
        // 或成功推断的真实列），本次预览按空列返回并留 WARN 点名数据集。
        let columns = match probe_columns_via_temp_view(
            &self.db,
            &crate::common::dataset_sql::mask_params_as_null(&m.sql_template),
        )
        .await
        {
            Some(c) => c,
            None => match infer_columns(&m.sql_template, &self.db).await {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(
                        dataset_id = m.dataset_id,
                        error = %e,
                        "列推断失败且临时视图探针无结果：本次预览不写 columns_meta（避免把伪列值固化进缓存）"
                    );
                    // 空列：调用方据此返回"无列可展示"，而不是伪造成 col1
                    Vec::new()
                }
            },
        };
        let mut out_rows: Vec<serde_json::Value> = Vec::new();
        for row in &rows {
            let mut obj = serde_json::Map::new();
            for col in &columns {
                // 单一阶梯（`common::raw_cell`）：文本→整数→浮点→布尔→四种时间形态，
                // 且把"驱动解不出这一型"与"这格真的是 NULL"分成两种结局——前者留痕 + 计数。
                // 此前这里是一份四步 `.ok().flatten()` 的私有拷贝：PG 的 `BOOLEAN`/`TIMESTAMP`
                // 列一律折成 `null`，界面上与"这列没有值"逐像素同形，且没有任何地方能说
                // "是解码失败不是空值"（b154，AGENTS ㉘：同一句纪律写几遍就有几个严格度）。
                let v = crate::common::raw_cell::cell_json(row, col);
                obj.insert(col.clone(), v);
            }
            out_rows.push(serde_json::Value::Object(obj));
        }

        // 列元数据采样回写（columns_meta 缓存，供设计器）
        //
        // b474：**空列不写缓存**。探针与推断双双失败时 `columns` 为空，把 `{"columns":[]}`
        // 写进缓存等于用"确实没有列"覆盖掉上一份真实列清单——下次打开设计器时字段选择器
        // 整块空，而正确行为是"这次读不到，保留上一次的已知列"。
        if !columns.is_empty() {
            let meta = serde_json::json!({ "columns": columns });
            // b348：回写前复核模板未变 + update_time CAS。进入时加载数据集快照（本函数开头），
            // 慢查询期间另一设计者 edit_dataset 换了模板 ⇒ 旧模板采样出的列清单无条件覆盖
            // 新模板行的 columns_meta（此前按主键无条件整行覆盖）：设计器字段选择器按旧列
            // 展示，图表字段映射与真实结果集静默错位。模板已变或行被并发更新 ⇒ 放弃回写
            // （本次试跑结果照常返回；缓存由下一次对新模板的试跑刷新）。
            let reloaded = ReportDatasetEntity::find_by_id(m.dataset_id)
                .one(&self.db)
                .await?
                .ok_or_else(|| {
                    ServiceError::not_found(&crate::tr!("error.report.dataset_not_found"))
                })?;
            let template_unchanged = reloaded.sql_template == m.sql_template;
            let snapshot_update_time = reloaded.update_time;
            let mut am: ReportDatasetActiveModel = reloaded.into();
            am.columns_meta = Set(Some(meta.to_string()));
            am.update_time = Set(Some(crate::common::datetime::now_naive()));
            if template_unchanged {
                let mut upd = ReportDatasetEntity::update_many()
                    .set(am)
                    .filter(ReportDatasetColumn::DatasetId.eq(m.dataset_id));
                upd = match snapshot_update_time {
                    Some(t) => upd.filter(ReportDatasetColumn::UpdateTime.eq(t)),
                    // 存量行 update_time 为 NULL：`= NULL` 恒假，必须用 IS NULL 保持可比对
                    None => upd.filter(ReportDatasetColumn::UpdateTime.is_null()),
                };
                let res = upd.exec(&self.db).await?;
                if res.rows_affected == 0 {
                    tracing::info!(
                        dataset_id = m.dataset_id,
                        "columns_meta 回写 CAS 落空：模板已被并发更新（旧采样结果不覆盖）"
                    );
                }
            } else {
                tracing::info!(
                    dataset_id = m.dataset_id,
                    "columns_meta 回写放弃：模板在试跑期间被并发更新（旧采样结果不覆盖新模板行）"
                );
            }
        } else {
            // 空列（b474）：不写缓存，保留上一次已知列；本次预览照常返回空列
            tracing::info!(
                dataset_id = m.dataset_id,
                "columns_meta 回写放弃：本次探针与推断均为空列（不覆盖已有缓存）"
            );
        }

        // b474：**截断判定要看"是否真的还有下一条"**，不能用 `>= PREVIEW_ROW_LIMIT`。
        //
        // SQL 端是 `LIMIT {PREVIEW_ROW_LIMIT}`，恰好取满 N 行时有两种可能：确实只有 N 行
        // （未截断）或还有更多（截断）。用 `>= N` 判定会把前者误报成"结果被截断"，
        // 用户按提示去翻页却发现一条不少。与 `storage/local.rs`（b373）已纠正的口径统一：
        // 多取一行（`LIMIT N+1`）才能区分——这里改由**查询端多取一行**再据此裁掉。
        let truncated = out_rows.len() as u64 > PREVIEW_ROW_LIMIT;
        if truncated {
            out_rows.truncate(PREVIEW_ROW_LIMIT as usize);
        }
        Ok(DatasetPreviewVo {
            columns,
            rows: out_rows,
            truncated,
        })
    }

    // ==================== 大屏 ====================

    pub async fn get_dashboard_page(
        &self,
        query: DashboardQueryDto,
        operator_tid: i64,
    ) -> Result<(Vec<DashboardVo>, u64), ServiceError> {
        self.ensure_designer_read(operator_tid).await?;
        // 与数据集列表同一条分页判据；默认页大小 200 保持旧端点"一次给全"的契约。
        let (offset, limit) =
            page_args_capped(query.page_num, query.page_size, DASHBOARD_DEFAULT_PAGE_SIZE);
        let mut select =
            ReportDashboardEntity::find().filter(ReportDashboardColumn::DelFlag.eq("0"));
        if let Some(t) = crate::common::tenant::tenant_scope(operator_tid) {
            select = select.filter(ReportDashboardColumn::TenantId.eq(t));
        }
        if let Some(name) = query
            .dashboard_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            // b239：同 DatasetName 的口径（`.contains()` 无转义 ⇒ `%` 命中全表）
            select = select.filter(ReportDashboardColumn::DashboardName.like(like_contains(name)));
        }
        let total = select.clone().count(&self.db).await?;
        let rows = select
            .order_by_desc(ReportDashboardColumn::DashboardId)
            .offset(offset)
            .limit(limit)
            .all(&self.db)
            .await?;
        Ok((rows.iter().map(DashboardVo::from_model).collect(), total))
    }

    pub async fn get_dashboard_by_id(
        &self,
        dashboard_id: i64,
        operator_tid: i64,
    ) -> Result<DashboardVo, ServiceError> {
        self.ensure_designer_read(operator_tid).await?;
        let m = ReportDashboardEntity::find_by_id(dashboard_id)
            .filter(ReportDashboardColumn::DelFlag.eq("0"))
            .one(&self.db)
            .await?
            .ok_or_else(|| {
                ServiceError::not_found(&crate::tr!("error.report.dashboard_not_found"))
            })?;
        self.ensure_access(m.tenant_id, operator_tid)?;
        Ok(DashboardVo::from_model(&m))
    }

    pub async fn save_dashboard(
        &self,
        dto: DashboardUpsertDto,
        operator: &str,
        operator_tid: i64,
    ) -> Result<DashboardVo, ServiceError> {
        self.ensure_designer_write(operator_tid).await?;
        // yn 状态闸（b377）：dashboard 与 dataset 同族（"!= \"0\"" 预览闸 1261 消费）
        crate::common::yn_status::ensure_yn_status("status", dto.status.as_ref())?;
        // layout_json 校验：对象 + schemaVersion ∈ 1..=10
        if !dto.layout_json.is_object() {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.report.layout_invalid"
            )));
        }
        let sv = dto
            .layout_json
            .get("schemaVersion")
            .and_then(|v| v.as_i64())
            .unwrap_or(1);
        if !(1..=10).contains(&sv) {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.report.layout_invalid"
            )));
        }
        // 形态校验（与权限无关）：charts 必须是数组、每张图必须有正整数 datasetId
        let chart_refs = parse_chart_refs(&dto.layout_json)?;
        // b338：引用校验与写入必须与数据集删除互斥。校验是普通 SELECT，写入是另一条
        // 自动提交语句——中间没有事务，删除方可以在两者之间提交，让这块看板"生下来就
        // 引用一个已删数据集"（`layout_json` 是 JSON，数据库无法用外键兜底）。
        let _refs_guard =
            crate::common::write_guard::acquire_report_dataset_refs(&self.store).await?;
        let now = crate::common::datetime::now_naive();
        if let Some(dashboard_id) = dto.dashboard_id {
            let m = ReportDashboardEntity::find_by_id(dashboard_id)
                .filter(ReportDashboardColumn::DelFlag.eq("0"))
                .one(&self.db)
                .await?
                .ok_or_else(|| {
                    ServiceError::not_found(&crate::tr!("error.report.dashboard_not_found"))
                })?;
            self.ensure_access(m.tenant_id, operator_tid)?;
            // 引用完整性（b224）：先确认"这块看板归你"，再校验图表引用的数据集——
            // 顺序不能反，否则无权碰这块看板的人能借错误文案逐个探测数据集 id 是否存在
            self.validate_chart_refs(operator_tid, &chart_refs).await?;
            // b348：update_time 快照 CAS——此前主键无条件整行覆盖，设计者 A 基于 v1
            // 布局的后写会静默抹掉设计者 B 已提交的 v2（双方都收到 200，布局是纯 JSON
            // 无外键无 diff，事后无法发现）。0 行受影响 ⇒ 并发更新过 ⇒ 409 提示刷新。
            let snapshot_update_time = m.update_time;
            // b556：设计器保存载荷不含 remark/status（或三方调用只传布局）时，
            // 原实现无条件覆盖会把备注清空、把停用看板悄悄改回启用。与字典部分更新同口径：
            // 未传保留现值，显式空串仍可清空备注。
            let existing_status = m.status.clone();
            let existing_remark = m.remark.clone();
            // b473：before 快照在改前读（同一份 CAS 快照即变更前态）。
            let before_snapshot =
                crate::common::audit_snapshot::snapshot_or_null(&m, "report_dashboard_save_before");
            let mut am: ReportDashboardActiveModel = m.into();
            am.dashboard_name = Set(dto.dashboard_name);
            am.layout_json = Set(dto.layout_json.to_string());
            am.schema_version = Set(sv as i32);
            am.status = Set(dto.status.unwrap_or(existing_status));
            am.remark = Set(dto.remark.or(existing_remark));
            am.update_by = Set(Some(operator.to_string()));
            am.update_time = Set(Some(now));
            let mut upd = ReportDashboardEntity::update_many()
                .set(am)
                .filter(ReportDashboardColumn::DashboardId.eq(dashboard_id));
            upd = match snapshot_update_time {
                Some(t) => upd.filter(ReportDashboardColumn::UpdateTime.eq(t)),
                // 存量行 update_time 为 NULL：`= NULL` 恒假，必须用 IS NULL 保持可比对
                None => upd.filter(ReportDashboardColumn::UpdateTime.is_null()),
            };
            // b473：UPDATE 与审计同事务；CAS 落空（0 行）不留痕。
            let operator_owned = operator.to_string();
            self.db
                .transaction::<_, (), sea_orm::DbErr>(|txn| {
                    let before_snapshot = before_snapshot.clone();
                    let operator_owned = operator_owned.clone();
                    let upd = upd.clone();
                    Box::pin(async move {
                        let res = upd.exec(txn).await?;
                        if res.rows_affected == 0 {
                            return Err(sea_orm::DbErr::Custom(
                                "report_dashboard_save_cas_miss".to_string(),
                            ));
                        }
                        let updated = ReportDashboardEntity::find_by_id(dashboard_id)
                            .one(txn)
                            .await?
                            .ok_or_else(|| {
                                sea_orm::DbErr::Custom(
                                    "report_dashboard_save_row_missing".to_string(),
                                )
                            })?;
                        let after = crate::common::audit_snapshot::snapshot_or_null(
                            &updated,
                            "report_dashboard_save_after",
                        );
                        crate::service::sys_audit_change_service::audit_update(
                            txn,
                            "report_dashboard",
                            &updated.dashboard_id.to_string(),
                            &before_snapshot,
                            &after,
                            None,
                            Some(operator_owned.as_str()),
                        )
                        .await?;
                        Ok(())
                    })
                })
                .await
                .map_err(|e| match e {
                    sea_orm::TransactionError::Transaction(sea_orm::DbErr::Custom(ref msg))
                        if msg == "report_dashboard_save_cas_miss" =>
                    {
                        tracing::warn!(
                            dashboard_id,
                            "看板保存 CAS 落空：并发更新过（后写覆盖已拦截）"
                        );
                        ServiceError::conflict(&crate::tr!("error.report.dashboard_conflict"))
                    }
                    sea_orm::TransactionError::Transaction(sea_orm::DbErr::Custom(ref msg))
                        if msg == "report_dashboard_save_row_missing" =>
                    {
                        ServiceError::not_found(&crate::tr!("error.report.dashboard_not_found"))
                    }
                    other => ServiceError::from(other),
                })?;
            let updated = ReportDashboardEntity::find_by_id(dashboard_id)
                .one(&self.db)
                .await?
                .ok_or_else(|| {
                    ServiceError::not_found(&crate::tr!("error.report.dashboard_not_found"))
                })?;
            Ok(DashboardVo::from_model(&updated))
        } else {
            let dup = ReportDashboardEntity::find()
                .filter(ReportDashboardColumn::TenantId.eq(operator_tid))
                .filter(ReportDashboardColumn::DashboardCode.eq(dto.dashboard_code.as_str()))
                .filter(ReportDashboardColumn::DelFlag.eq("0"))
                .one(&self.db)
                .await?;
            if dup.is_some() {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.report.dashboard_code_duplicate"
                )));
            }
            // 引用完整性（b224）：新建路径没有"看板归属"可先验，直接校验图表引用
            self.validate_chart_refs(operator_tid, &chart_refs).await?;
            let am = ReportDashboardActiveModel {
                tenant_id: Set(operator_tid),
                dashboard_code: Set(dto.dashboard_code),
                dashboard_name: Set(dto.dashboard_name),
                layout_json: Set(dto.layout_json.to_string()),
                schema_version: Set(sv as i32),
                status: Set(dto.status.unwrap_or_else(|| "0".to_string())),
                remark: Set(dto.remark),
                create_by: Set(Some(operator.to_string())),
                create_time: Set(Some(now)),
                update_by: Set(Some(operator.to_string())),
                update_time: Set(Some(now)),
                del_flag: Set(Some("0".to_string())),
                ..Default::default()
            };
            // b473：新建看板 = 建立"谁能看到哪些统计"，insert 与审计同事务。
            let operator_owned = operator.to_string();
            let model = self
                .db
                .transaction::<_, ReportDashboardModel, sea_orm::DbErr>(|txn| {
                    let am = am.clone();
                    let operator_owned = operator_owned.clone();
                    Box::pin(async move {
                        let model = ReportDashboardEntity::insert(am)
                            .exec_with_returning(txn)
                            .await?;
                        let after = crate::common::audit_snapshot::snapshot_or_null(
                            &model,
                            "report_dashboard_add",
                        );
                        crate::service::sys_audit_change_service::record_change(
                            txn,
                            "report_dashboard",
                            &model.dashboard_id.to_string(),
                            crate::service::sys_audit_change_service::ACTION_INSERT,
                            None,
                            Some(after),
                            crate::service::sys_audit_change_service::resolve_operator(
                                txn,
                                None,
                                Some(operator_owned.as_str()),
                            )
                            .await,
                        )
                        .await?;
                        Ok(model)
                    })
                })
                .await?;
            Ok(DashboardVo::from_model(&model))
        }
    }

    /// 读图表引用涉及的数据集事实（存在性 / 归属 / 启用档位 / 必填参数）
    async fn load_chart_dataset_facts(
        &self,
        refs: &[ChartRef],
    ) -> Result<std::collections::HashMap<i64, ChartDatasetFacts>, ServiceError> {
        let mut ids: Vec<i64> = refs.iter().map(|r| r.dataset_id).collect();
        ids.sort_unstable();
        ids.dedup();
        let mut out = std::collections::HashMap::new();
        if ids.is_empty() {
            return Ok(out);
        }
        let rows = ReportDatasetEntity::find()
            .filter(ReportDatasetColumn::DatasetId.is_in(ids))
            .filter(ReportDatasetColumn::DelFlag.eq("0"))
            .all(&self.db)
            .await?;
        for m in rows {
            let parsed = runtime_params_of(&m.sql_template);
            let (required_params, template_error) = match parsed {
                Ok(names) => (names, None),
                Err(e) => (Vec::new(), Some(e)),
            };
            out.insert(
                m.dataset_id,
                ChartDatasetFacts {
                    tenant_id: m.tenant_id,
                    status: m.status,
                    required_params,
                    template_error,
                },
            );
        }
        Ok(out)
    }

    /// 保存期引用校验（DB 侧取事实 → 纯函数判据）
    async fn validate_chart_refs(
        &self,
        operator_tid: i64,
        refs: &[ChartRef],
    ) -> Result<(), ServiceError> {
        let facts = self.load_chart_dataset_facts(refs).await?;
        validate_chart_refs(operator_tid, refs, &facts)
    }

    pub async fn remove_dashboard(
        &self,
        dashboard_ids: Vec<i64>,
        operator: &str,
        operator_tid: i64,
    ) -> Result<(), ServiceError> {
        self.ensure_designer_write(operator_tid).await?;
        if dashboard_ids.is_empty() {
            return Ok(());
        }
        // b71：与同文件 `remove_dataset` 同族收散点（该批只改了 dataset 侧，dashboard 为遗漏项）。
        // 一次修两件事：① 循环逐条 find_by_id + update（2N 次往返）→ 事务内一次 is_in 批查 +
        // 单条批量 UPDATE；② 原实现**根本没有事务**，中途失败会留下"部分看板已软删、部分未删"
        // 的半成品且调用方无感知——补上与 dataset 侧一致的 B-1 单事务口径。
        let txn = self
            .db
            .begin()
            .await
            .map_err(|e| ServiceError::internal("开启事务失败").with_source(e))?;
        let rows = ReportDashboardEntity::find()
            .filter(ReportDashboardColumn::DashboardId.is_in(dashboard_ids.clone()))
            .filter(ReportDashboardColumn::DelFlag.eq("0"))
            .all(&txn)
            .await?;
        let mut by_id: std::collections::HashMap<i64, ReportDashboardModel> =
            rows.into_iter().map(|m| (m.dashboard_id, m)).collect();
        let mut deletable: Vec<(i64, String, ReportDashboardModel)> = Vec::new();
        for id in dashboard_ids {
            if let Some(m) = by_id.remove(&id) {
                self.ensure_access(m.tenant_id, operator_tid)?;
                deletable.push((id, m.dashboard_code.clone(), m));
            }
        }
        if !deletable.is_empty() {
            // 与 `remove_dataset` 同口径：软删同时释放 `uq_report_dashboard_code`
            // （唯一索引不含 del_flag，逐行改名值不同 ⇒ 只能逐行 UPDATE，仍在同一事务内）
            let now = crate::common::datetime::now_naive();
            for (id, code, original) in &deletable {
                // b473：before 必须是改名前的原始行（改名后 code 释放，认不出删的是哪块）。
                let before_snapshot = crate::common::audit_snapshot::snapshot_or_null(
                    original,
                    "report_dashboard_remove_before",
                );
                ReportDashboardEntity::update_many()
                    .col_expr(
                        ReportDashboardColumn::DelFlag,
                        Expr::value(Some("1".to_string())),
                    )
                    .col_expr(
                        ReportDashboardColumn::DashboardCode,
                        Expr::value(crate::common::soft_delete_key::freed_key(code, *id, 64)),
                    )
                    .col_expr(
                        ReportDashboardColumn::UpdateBy,
                        Expr::value(Some(operator.to_string())),
                    )
                    .col_expr(ReportDashboardColumn::UpdateTime, Expr::value(now))
                    .filter(ReportDashboardColumn::DashboardId.eq(*id))
                    .exec(&txn)
                    .await?;
                let after_snapshot =
                    ReportDashboardEntity::find_by_id(*id)
                        .one(&txn)
                        .await?
                        .map(|m| {
                            crate::common::audit_snapshot::snapshot_or_null(
                                &m,
                                "report_dashboard_remove_after",
                            )
                        });
                crate::service::sys_audit_change_service::record_change(
                    &txn,
                    "report_dashboard",
                    &id.to_string(),
                    crate::service::sys_audit_change_service::ACTION_DELETE,
                    Some(before_snapshot),
                    after_snapshot,
                    crate::service::sys_audit_change_service::resolve_operator(
                        &txn,
                        None,
                        Some(operator),
                    )
                    .await,
                )
                .await?;
            }
        }
        txn.commit()
            .await
            .map_err(|e| ServiceError::internal("提交事务失败").with_source(e))?;
        Ok(())
    }
}

// ==================== 大屏 → 数据集的引用完整性（b224） ====================
//
// 判据来源：`report_dashboard.layout_json.charts[].datasetId` 是**唯一**把大屏和数据集绑起来的
// 地方，而它此前没有任何校验——
//   ① 保存期：可以存进不存在的 / 已停用的 / 他租的数据集 ⇒ 运行态每张图永久报错，
//      作者在保存那一刻看不到任何提示（"保存成功"与"大屏可用"是两件事）；
//   ② 删除期：`remove_dataset` 不查引用 ⇒ 删掉被大屏引用的数据集，大屏静默坏掉。
// 同族的报表删除（`sys_report_service::delete_report`）走的是"级联软删订阅"，故数据集侧要么级联、
// 要么拦。级联会把用户的画布悄悄改掉（图表消失），因此选择**拦 + 点名**。

/// 单张图表对数据集的引用（保存期校验的输入，从 `layout_json` 解析而来）
#[derive(Debug, Clone)]
struct ChartRef {
    /// 展示用标识：`chartId` 缺失时退化为 `#序号`
    chart_id: String,
    dataset_id: i64,
    /// 图表自带的参数（键值对；非对象视为未提供）
    params: serde_json::Map<String, serde_json::Value>,
}

/// 数据集在校验时需要的事实（与 DB 行解耦，便于纯函数单测）
#[derive(Debug, Clone)]
struct ChartDatasetFacts {
    tenant_id: i64,
    status: String,
    /// **运行期**会要求的参数：模板里的**全部**占位符（剔除服务端保留参数）。
    ///
    /// 为什么不用 `params_schema.required`：`preview_dataset` 对每个占位符都要求"请求里必须有"
    /// （缺一个就 400），与 schema 的 `required` 标志无关——保存期若按 schema 判，一张"schema 标了
    /// optional、模板里却用到"的图会存得进去、渲染时永远 400，正是本批要消灭的"保存成功、运行必错"。
    required_params: Vec<String>,
    /// 模板自身不合法（存量坏行）的原因：保存期如实拒绝，而不是猜它要什么参数
    template_error: Option<String>,
}

/// 解析 `layout_json.charts` 的图表引用。
///
/// 形态校验与权限无关，故在 `save_dashboard` 最前面调用：`charts` 必须是数组、每个元素必须是
/// 对象、`datasetId` 必须是正整数——这三条前端 `sanitizeChart` 已保证，能在这里失败说明
/// 调用方绕过了设计器（或写坏了），fail-closed 比"静默跳过这张卡片"安全：
/// 静默跳过等于把作者以为存在的图表悄悄存丢。
fn parse_chart_refs(layout: &serde_json::Value) -> Result<Vec<ChartRef>, ServiceError> {
    let Some(charts) = layout.get("charts") else {
        return Ok(Vec::new());
    };
    let Some(items) = charts.as_array() else {
        return Err(ServiceError::bad_request(&crate::tr!(
            "error.report.chart_invalid"
        )));
    };
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            return Err(ServiceError::bad_request(&format!(
                "{}: #{}",
                crate::tr!("error.report.chart_invalid"),
                idx + 1
            )));
        };
        let chart_id = obj
            .get("chartId")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("#{}", idx + 1));
        let dataset_id = obj
            .get("datasetId")
            .and_then(|v| v.as_i64())
            .filter(|v| *v > 0)
            .ok_or_else(|| {
                ServiceError::bad_request(&format!(
                    "{}: {}",
                    crate::tr!("error.report.chart_dataset_required"),
                    chart_id
                ))
            })?;
        let params = obj
            .get("params")
            .and_then(|v| v.as_object())
            .cloned()
            .unwrap_or_default();
        out.push(ChartRef {
            chart_id,
            dataset_id,
            params,
        });
    }
    Ok(out)
}

/// 模板占位符必须全部在 `params_schema` 里声明：否则**任何界面都填不出这个参数**
/// （试跑对话框与设计器属性面板都按 schema 渲染输入）——数据集从保存那刻起就不可用，
/// 而作者只看到"缺少必填参数"却找不到输入框。保留参数不要求声明（服务端注入）。
fn undeclared_params(
    sql_template: &str,
    schema: Option<&serde_json::Value>,
) -> Result<Vec<String>, String> {
    let names = crate::common::dataset_sql::validate_select_template(sql_template)?;
    let mut declared: std::collections::HashSet<String> = Default::default();
    if let Some(items) = schema.and_then(|s| s.as_array()) {
        for item in items {
            if let Some(name) = item.get("name").and_then(|v| v.as_str()) {
                let name = name.trim();
                if !name.is_empty() {
                    declared.insert(name.to_string());
                }
            }
        }
    }
    Ok(names
        .into_iter()
        .filter(|n| n != crate::common::dataset_scope::SCOPE_PARAM && !declared.contains(n))
        .collect())
}

/// 覆盖判据的服务端接线：`Err` = 400（点名缺声明的占位符）
fn ensure_params_declared(
    sql_template: &str,
    schema: Option<&serde_json::Value>,
) -> Result<(), ServiceError> {
    let missing = undeclared_params(sql_template, schema).map_err(|e| {
        ServiceError::bad_request(&format!("{}: {e}", crate::tr!("error.report.sql_invalid")))
    })?;
    if missing.is_empty() {
        return Ok(());
    }
    Err(ServiceError::bad_request(&crate::tr!(
        "error.report.params_undeclared",
        names = missing.join(", ").as_str()
    )))
}

/// 模板 → **运行期必填**参数名（模型与 `preview_dataset` 同一判据：占位符全量，剔除保留参数）
///
/// `Err(原因)` = 模板本身不合法（存量坏行 / 手改库），保存期如实拒绝。
fn runtime_params_of(sql_template: &str) -> Result<Vec<String>, String> {
    let names = crate::common::dataset_sql::validate_select_template(sql_template)?;
    Ok(names
        .into_iter()
        .filter(|n| n != crate::common::dataset_scope::SCOPE_PARAM)
        .collect())
}

/// 参数值是否"填了"：缺失 / `null` / 空串都算没填（空串在 `bind_named_params` 里会被当值绑定，
/// 但界面上"留空"的语义是"没填"，两者必须同判，否则保存放行、运行期报参数缺失）
fn param_filled(params: &serde_json::Map<String, serde_json::Value>, name: &str) -> bool {
    match params.get(name) {
        None | Some(serde_json::Value::Null) => false,
        Some(serde_json::Value::String(s)) => !s.trim().is_empty(),
        Some(_) => true,
    }
}

/// 引用判据（纯函数）：每张图的 datasetId 必须存在、可见、未停用，且必填参数齐全。
fn validate_chart_refs(
    operator_tid: i64,
    refs: &[ChartRef],
    facts: &std::collections::HashMap<i64, ChartDatasetFacts>,
) -> Result<(), ServiceError> {
    for r in refs {
        let Some(f) = facts.get(&r.dataset_id) else {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.report.chart_dataset_missing",
                chart = r.chart_id.as_str(),
                id = r.dataset_id
            )));
        };
        // 与 `ensure_access` 同一把尺：平台（0）恒放行，租户只能引用自己的数据集
        if !crate::common::tenant::tenant_allowed(operator_tid, f.tenant_id) {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.report.chart_dataset_forbidden",
                chart = r.chart_id.as_str()
            )));
        }
        if f.status != "0" {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.report.chart_dataset_disabled",
                chart = r.chart_id.as_str()
            )));
        }
        if let Some(e) = &f.template_error {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.report.chart_dataset_sql_invalid",
                chart = r.chart_id.as_str(),
                reason = e.as_str()
            )));
        }
        for name in &f.required_params {
            if !param_filled(&r.params, name) {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.report.chart_param_missing",
                    chart = r.chart_id.as_str(),
                    param = name.as_str()
                )));
            }
        }
    }
    Ok(())
}

/// 扫描引用待删数据集的大屏，返回 `[(数据集编码, 引用它的看板名)]`（只含真有引用的项）。
///
/// 扫描范围必须覆盖**两个方向**：平台看板（`tenant_id = 0`）可引用任意租户的数据集，
/// 所以租户数据集被删时也要看平台看板；平台数据集若被历史数据里的租户看板引用
/// （保存侧 b224 起已不可能，但存量库可能有），则退化为全表扫描——宁多扫不漏判。
async fn dataset_delete_blockers<C: ConnectionTrait>(
    conn: &C,
    deletable: &[(i64, String, i64)],
) -> Result<Vec<(String, Vec<String>)>, ServiceError> {
    use std::collections::{HashMap, HashSet};
    if deletable.is_empty() {
        return Ok(Vec::new());
    }
    let targets: HashSet<i64> = deletable.iter().map(|(id, _, _)| *id).collect();
    let scan_all = deletable.iter().any(|(_, _, tid)| *tid == 0);
    let mut scope: Vec<i64> = deletable.iter().map(|(_, _, tid)| *tid).collect();
    scope.push(0);
    scope.sort_unstable();
    scope.dedup();

    let mut q = ReportDashboardEntity::find().filter(ReportDashboardColumn::DelFlag.eq("0"));
    if !scan_all {
        q = q.filter(ReportDashboardColumn::TenantId.is_in(scope));
    }
    let rows = q.all(conn).await?;

    let mut hits: HashMap<i64, Vec<String>> = HashMap::new();
    for row in rows {
        let layout: serde_json::Value =
            serde_json::from_str(&row.layout_json).unwrap_or(serde_json::Value::Null);
        let Some(charts) = layout.get("charts").and_then(|c| c.as_array()) else {
            continue;
        };
        let mut seen: HashSet<i64> = HashSet::new();
        for chart in charts {
            let Some(id) = chart.get("datasetId").and_then(|v| v.as_i64()) else {
                continue;
            };
            // 同一块看板里两张图用同一个数据集只记一次（报错文案要的是"哪块看板"）
            if targets.contains(&id) && seen.insert(id) {
                hits.entry(id).or_default().push(row.dashboard_name.clone());
            }
        }
    }
    let mut out = Vec::new();
    for (id, code, _) in deletable {
        if let Some(names) = hits.get(id) {
            out.push((code.clone(), names.clone()));
        }
    }
    Ok(out)
}

/// 引用阻塞 → 可行动的错误（`None` = 无引用，可继续删除）
fn dataset_in_use_error(blockers: Vec<(String, Vec<String>)>) -> Option<ServiceError> {
    let (code, names) = blockers.first()?;
    let mut shown = names
        .iter()
        .take(3)
        .map(|s| s.as_str())
        .collect::<Vec<_>>()
        .join("、");
    if names.len() > 3 {
        shown.push_str(&format!("… +{}", names.len() - 3));
    }
    let mut msg = crate::tr!(
        "error.report.dataset_in_use",
        name = code.as_str(),
        count = names.len(),
        dashboards = shown.as_str()
    );
    if blockers.len() > 1 {
        msg.push_str(&format!("；另有 {} 个数据集同样被引用", blockers.len() - 1));
    }
    Some(ServiceError::bad_request(&msg))
}

/// preview 的 `LIMIT` 硬顶拼接（本文件**唯一**的"往模板后追加子句"点）。
///
/// 收成一个具名函数是为了让形状锁能按"变量绑定"判定：追加点写成
/// `format!("{sql_bound} LIMIT …")` 这种直接拼接时，锁会红（见
/// `dataset_sql_append_lock_catches_synthetic_unnormalized_append`）。
/// 试跑语句追加的硬顶。
///
/// b474：**多取一行**（`LIMIT N+1`）——`LIMIT N` 取满 N 行时无法区分"恰好 N 行"
/// 与"还有更多"。多取的那一行只用于判 `truncated`，返回前裁掉（见试跑函数尾部）。
fn preview_limited_sql(sql_bound: &str) -> String {
    let body = crate::common::dataset_sql::strip_trailing_semicolon(sql_bound);
    format!("{body} LIMIT {}", PREVIEW_ROW_LIMIT + 1)
}

/// 把 `:name` 命名占位符替换为方言占位符并生成绑定值
/// （SQLite/MySQL = `?`，PG = `$n`）。
///
/// `Err(明细)` = 该参数的值**无法**映射成 SQL 标量（数组 / 对象 / 无法解析的数值 / 缺失）。
///
/// 立案（b89 项 4）：原实现把这些形状一律落成 `Value::String(None)`（= SQL NULL）。
/// 调用方传 `{"flag": true}` 得到的是 `WHERE flag = NULL` ⇒ **空结果 + HTTP 200 + 零提示**：
/// 错的是返回的数据而不是请求，而"数据集试跑"这一面的用户正是拿它判断 SQL 对不对的人，
/// 空集会被读成"库里确实没这条数据"。JSON `null` 仍按 SQL NULL 绑定（模板作者写
/// `IS NULL` 语义时使用），但**只有 null 这一种**映射到 NULL。
/// 参数缺失在更早的核对里就 400（`error.report.param_missing`）；这里返回 Err 是第二道，
/// 免得调用方漏判时又退回"洗成 NULL"的老形状。
fn bind_named_params(
    sql_template: &str,
    params: &std::collections::HashMap<String, serde_json::Value>,
    backend: sea_orm::DatabaseBackend,
) -> Result<(String, Vec<sea_orm::Value>), String> {
    // 逐字节搬运（b223 实测：`bytes[i] as char` 会把多字节 UTF-8 的每个字节扩成 2 字节再编码
    // ⇒ 模板里的中文字面量被静默改写，`WHERE remark = '中文'` 查的就不是那个值了）。
    // 本函数的契约是"只替换占位符，其余逐字节不变"。
    let mut out: Vec<u8> = Vec::with_capacity(sql_template.len() + 16);
    let mut values: Vec<sea_orm::Value> = Vec::new();
    let bytes = sql_template.as_bytes();
    let mut i = 0usize;
    let mut pg_index = 1usize;
    while i < bytes.len() {
        let c = bytes[i];
        match c {
            // 单引号字符串与双引号/反引号标识符内的冒号都不是命名参数（逐字保留整段）。
            quote @ (b'\'' | b'"' | b'`') => {
                let end = crate::common::dataset_sql::skip_quoted(sql_template, i, quote);
                out.extend_from_slice(&bytes[i..end]);
                i = end;
            }
            b':' => {
                // `::`（PG 类型转换）不是参数起点
                if i > 0 && bytes[i - 1] == b':' {
                    out.push(b':');
                    i += 1;
                    continue;
                }
                let start = i + 1;
                let mut end = start;
                while end < bytes.len() {
                    let ch = bytes[end] as char;
                    if ch.is_ascii_alphanumeric() || ch == '_' {
                        end += 1;
                    } else {
                        break;
                    }
                }
                if end > start {
                    let name = &sql_template[start..end];
                    let raw = match params.get(name) {
                        Some(v) => v.clone(),
                        None => return Err(format!("{name}（取值缺失）")),
                    };
                    let v: sea_orm::Value = match raw {
                        serde_json::Value::Number(n) => {
                            if let Some(iv) = n.as_i64() {
                                iv.into()
                            } else if let Some(fv) = n.as_f64() {
                                fv.into()
                            } else {
                                // 原先是 `as_f64().unwrap_or(0.0)`：把"解析不出数值"洗成 0
                                // 送进 WHERE ⇒ 结果集换了而请求照样 200。
                                return Err(format!("{name}（数值 {n} 无法解析）"));
                            }
                        }
                        serde_json::Value::String(sv) => sv.into(),
                        serde_json::Value::Bool(b) => sea_orm::Value::Bool(Some(b)),
                        // 唯一的 NULL 通道：JSON null 显式表达"这一位就是 SQL NULL"
                        serde_json::Value::Null => sea_orm::Value::String(None),
                        serde_json::Value::Array(_) | serde_json::Value::Object(_) => {
                            return Err(format!("{name}（数组/对象不能直接绑定）"));
                        }
                    };
                    values.push(v);
                    match backend {
                        sea_orm::DatabaseBackend::Postgres => {
                            out.extend_from_slice(format!("${pg_index}").as_bytes());
                            pg_index += 1;
                        }
                        _ => out.push(b'?'),
                    }
                    i = end;
                    continue;
                }
                out.push(b':');
                i += 1;
            }
            _ => {
                out.push(c);
                i += 1;
            }
        }
    }
    // 只把占位符换成 ASCII 串、其余字节原样搬运 ⇒ 结果恒为合法 UTF-8
    let sql = String::from_utf8(out)
        .map_err(|e| format!("模板编码非法（{} 字节）", e.as_bytes().len()))?;
    Ok((sql, values))
}

/// 列名推断：对模板 `SELECT a, b FROM t` 的**顶层投影列清单**做词法提取
/// （b223 起模板允许函数调用括号，切分走 `dataset_sql::split_top_level_commas`，
/// 不再假设"无括号"——`COUNT(a, b)` 的逗号不属于投影列分隔）
/// 列元数据采样（G-01 M3 优化）：**临时视图探针**取真实列名——
/// `CREATE TEMPORARY VIEW __rs_probe AS {template}` 后按方言读视图列
/// （sqlite `PRAGMA table_info` / mysql+pg `information_schema.columns`），
/// 表达式列也能拿到数据库引擎的默认命名；探针失败回退词法推断。
///
/// 为何安全：探针 SQL 只由**已过白名单校验的模板**拼成（运行时可信代码路径），
/// 临时视图会话结束自动清理（且显式 DROP）；`database_id` 仅用于日志。
///
/// b343（成立前提的代码保证）：TEMP VIEW 是**会话级对象**，而 `db.execute_raw` /
/// `db.query_all_raw` 每次都从连接池独立取连接——旧实现三条语句可能落在三条不同连接上：
/// CREATE 的连接 A 有视图、读列的连接 B 没有 ⇒ 0 行 ⇒ 静默回退词法推断（`SELECT *` 只推出
/// `col1`），MySQL 更甚（information_schema 根本不列 TEMP 对象）。SQLite 单连接恰好掩盖了
/// 这个前提（测试全绿），生产 MySQL/PG 多连接下必然失效。修法：开一个事务把三条语句绑在
/// **同一连接**上；视图名加 UUID 后缀避免并发试跑撞固定名；0 列时 WARN 留痕（诊断与
/// "合法空列"分开）。
async fn probe_columns_via_temp_view(
    db: &DatabaseConnection,
    sql_template: &str,
) -> Option<Vec<String>> {
    let backend = db.get_database_backend();
    // UUID simple 形式（无连字符）拼前缀 ⇒ 合法 SQL 标识符，且每次调用唯一（并发安全）
    let probe_name = format!(
        "__rs_probe_{}",
        uuid::Uuid::new_v4().to_string().replace('-', "")
    );
    // b355：MySQL 没有 `CREATE TEMPORARY VIEW`（语法错误 ⇒ 探针在 MySQL 上必然 None，
    // `SELECT *` 永远落到词法推断只推出 `col1`）。MySQL 分支改用 **TEMPORARY TABLE**：
    // 会话级对象（事务内不隐式提交，b343 的同连接前提照样成立）、`SHOW COLUMNS` 可读；
    // `AS {模板} LIMIT 0` 建 0 行表——LIMIT 0 由优化器短路，不执行全查询。
    // 读列/清理语句随对象类型分派（TEMPORARY TABLE 必须 DROP TABLE）。
    let (create_sql, read_sql, drop_sql, label) = match backend {
        sea_orm::DatabaseBackend::Sqlite => (
            format!("CREATE TEMPORARY VIEW {probe_name} AS {sql_template}"),
            format!("PRAGMA table_info({probe_name})"),
            format!("DROP VIEW IF EXISTS {probe_name}"),
            "name",
        ),
        sea_orm::DatabaseBackend::MySql => (
            format!(
                "CREATE TEMPORARY TABLE {probe_name} AS {} LIMIT 0",
                crate::common::dataset_sql::strip_trailing_semicolon(sql_template)
            ),
            format!("SHOW COLUMNS FROM {probe_name}"),
            format!("DROP TABLE IF EXISTS {probe_name}"),
            "Field",
        ),
        _ => (
            format!("CREATE TEMPORARY VIEW {probe_name} AS {sql_template}"),
            format!(
                "SELECT column_name FROM information_schema.columns WHERE table_name = '{probe_name}' \
                 ORDER BY ordinal_position"
            ),
            format!("DROP VIEW IF EXISTS {probe_name}"),
            "column_name",
        ),
    };
    // 三条语句必须同一连接：事务把连接钉住（TEMP VIEW 会话级语义的成立前提）。
    //
    // b416：开启失败**必须留痕**。改造前是 `db.begin().await.ok()?`——回池失败／连接
    // 不可用会静默退化成"探针没结果"，调用方随即回退词法推断（`SELECT *` 只推出 col1），
    // 而整条链路上没有任何一条日志能区分"数据库坏了"与"模板确实没有列"。同函数其它
    // 失败臂（读列失败、0 列）都留 WARN，只有最可能代表基础设施故障的这一条没有。
    let txn = match db.begin().await {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!(
                "列元数据探针开启事务失败（回退词法推断，`SELECT *` 可能只推出 col1）: {e}"
            );
            return None;
        }
    };
    if let Err(e) = txn
        .execute_raw(sea_orm::Statement::from_string(backend, create_sql))
        .await
    {
        // b474：与上方事务开启失败**同口径**留痕。此前这条臂直接 `return None` 无日志，
        // 运维侧无法区分"数据库坏了/权限不足"与"模板确实没有列"——而同函数其它失败臂
        // （读列失败、0 列）都留 WARN，唯独最可能代表基础设施故障的这一条静默。
        // 清理：`create_sql` 失败时临时对象未建立，无需 DROP；事务随 drop 回滚。
        tracing::warn!(
            "列元数据探针建临时视图失败（回退词法推断；backend={:?}）: {e}",
            backend
        );
        return None;
    }
    let query_result = txn
        .query_all_raw(sea_orm::Statement::from_string(backend, read_sql))
        .await;
    // 显式清理（TEMP 对象随连接归还自动消失，但池化连接复用——必须主动 DROP）。
    // ⚠️ 必须 `.await`（clippy::let_underscore_future 实证）：裸 `let _ =` 创建 future 后
    // 立即丢弃 ⇒ DROP 语句**从未发往数据库**，池化连接携带残留临时对象归还——
    // "池化连接必须主动清"的意图此前从未真正生效。清理失败不阻断探针（列已取到），
    // 但 b587 起必须留痕：否则池化连接残留临时对象时运维没有任何信号。
    let drop_result = txn
        .execute_raw(sea_orm::Statement::from_string(backend, drop_sql))
        .await;
    if let Err(e) = drop_result {
        let detail = crate::middleware::oper_log::safe_truncate(
            &crate::common::redact::fold_abs_paths(&e.to_string()),
            200,
        );
        tracing::warn!(
            probe = probe_name.as_str(),
            backend = ?backend,
            "列元数据探针清理临时对象失败（探针结果仍返回，临时对象随事务结束清理）: {detail}"
        );
    }
    // 事务提交：TEMP VIEW 是会话级对象、DDL 不写用户表，提交只为归还连接并结束事务上下文。
    // b587：提交失败同样留痕（不得静默丢弃）：连接回收/事务收尾异常必须可归因。
    if let Err(e) = txn.commit().await {
        let detail = crate::middleware::oper_log::safe_truncate(
            &crate::common::redact::fold_abs_paths(&e.to_string()),
            200,
        );
        tracing::warn!(
            probe = probe_name.as_str(),
            backend = ?backend,
            "列元数据探针提交事务失败（连接归还可能受影响，探针结果仍可用于本次预览）: {detail}"
        );
    }
    // b587：读列失败此前用 `.ok()?` 静默折成 None，既不留日志也跳过上面的显式 DROP。
    // 现改为与事务开启/建视图失败同口径 WARN 留痕，并确保清理与提交动作已经执行。
    let rows = match query_result {
        Ok(rows) => rows,
        Err(e) => {
            let detail = crate::middleware::oper_log::safe_truncate(
                &crate::common::redact::fold_abs_paths(&e.to_string()),
                200,
            );
            tracing::warn!(
                probe = probe_name.as_str(),
                backend = ?backend,
                "列元数据探针读列失败（回退词法推断）: {detail}"
            );
            return None;
        }
    };
    let mut cols = Vec::with_capacity(rows.len());
    // 列标签由分派出的读列 SQL 决定（SQLite=PRAGMA 的 `name` / MySQL=SHOW COLUMNS 的
    // `Field` / PG=information_schema 的 `column_name`）。此前这里还兜底试了一次
    // `COLUMN_NAME`——那条别名在本函数产出的 SQL 上结构上不可能出现，把"这一列根本
    // 不存在"与"驱动解不出"折成同一个 None ⇒ 少掉几列零信号（b343 已立案删除）。
    for (index, row) in rows.iter().enumerate() {
        match crate::common::raw_cell::optional_str(row, label) {
            Ok(Some(name)) if !name.is_empty() => cols.push(name),
            // 合法空值：这一行没有列名（探针取到了不该取到的行），跳过但不算故障。
            Ok(_) => {}
            Err(e) => {
                // 读不出来 ⇒ 整个探针的结论不可信：交回 `None` 让调用方走词法推断，
                // 并把"第几行、哪一列"留痕（缺省值只是少一列，但**必须能被归因**）。
                tracing::warn!(
                    "列元数据探针第 {index} 行的 `{label}` 读不出来，回退词法推断：{}",
                    crate::middleware::oper_log::safe_truncate(
                        &crate::common::redact::fold_abs_paths(&e),
                        200
                    )
                );
                return None;
            }
        }
    }
    if cols.is_empty() {
        // b343：0 列 = 探针没有取到任何列名，与"模板本来就没有列"不是一回事。
        // 静默回退会让 `SELECT *` 的预览整列变空（`infer_columns` 只推出 col1），
        // 且错误列清单还会被写进 columns_meta 缓存——必须留下可归因信号。
        tracing::warn!(
            probe = probe_name.as_str(),
            backend = ?backend,
            "列元数据探针取到 0 列，回退词法推断；若为 MySQL/PG 请检查 TEMP VIEW 是否在同连接会话内"
        );
        None
    } else {
        Some(cols)
    }
}

/// 去掉成对的引号标识符外壳并还原双写转义（`"a,b"` → `a,b`，`"a""b"` → `a"b`）。
fn normalize_projection_ident(raw: &str) -> String {
    let t = raw.trim();
    let bytes = t.as_bytes();
    if bytes.len() >= 2 {
        let quote = bytes[0];
        if (quote == b'"' || quote == b'`') && bytes[bytes.len() - 1] == quote {
            let inner = &t[1..t.len() - 1];
            let inner_bytes = inner.as_bytes();
            let mut out = Vec::with_capacity(inner_bytes.len());
            let mut i = 0usize;
            while i < inner_bytes.len() {
                if inner_bytes[i] == quote {
                    if i + 1 < inner_bytes.len() && inner_bytes[i + 1] == quote {
                        out.push(quote);
                        i += 2;
                    } else {
                        out.push(quote);
                        i += 1;
                    }
                } else {
                    out.push(inner_bytes[i]);
                    i += 1;
                }
            }
            return String::from_utf8(out).unwrap_or_else(|_| inner.to_string());
        }
    }
    t.to_string()
}

/// 列元数据探针失败时的词法回退（纯函数，便于单测）。
///
/// b534：旧实现用 `" FROM "` 裸子串定位关系源、用 `rfind(" AS ")` / `rfind('.')`
/// 解析投影，跨行/多空格 FROM 会漏定位，`EXTRACT(YEAR FROM d)`、字面量里的 FROM
/// 和函数参数里的点会被误命中，`AS "x,y"` 还会被裸逗号切成两列 ⇒ 缓存错误 columns_meta。
fn infer_columns_from_sql(sql_template: &str) -> Result<Vec<String>, ServiceError> {
    use crate::common::dataset_sql::{
        find_top_level_word, rfind_top_level_dot, rfind_top_level_word, split_top_level_commas,
    };
    let sel_pos = find_top_level_word(sql_template, "SELECT")
        .ok_or_else(|| ServiceError::bad_request(&crate::tr!("error.report.sql_must_select")))?;
    let proj_start = sel_pos + "SELECT".len();
    let from_pos = find_top_level_word(&sql_template[proj_start..], "FROM").map(|i| proj_start + i);
    let proj = match from_pos {
        Some(fp) => &sql_template[proj_start..fp],
        None => &sql_template[proj_start..],
    };
    let mut cols = Vec::new();
    // b223：模板允许函数调用括号（`COUNT(a, b)`），切分必须按**顶层**逗号
    for part in split_top_level_commas(proj) {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        // `expr AS alias` → alias；`table.col` → col；`*` → 跳过（回退为占位 colN）
        let name = if let Some(pos) = rfind_top_level_word(part, "AS") {
            normalize_projection_ident(&part[pos + "AS".len()..])
        } else if let Some(pos) = rfind_top_level_dot(part) {
            normalize_projection_ident(&part[pos + 1..])
        } else if part == "*" {
            String::new()
        } else {
            normalize_projection_ident(part)
        };
        cols.push(if name.is_empty() {
            format!("col{}", cols.len() + 1)
        } else {
            name
        });
    }
    if cols.is_empty() {
        cols.push("col1".to_string());
    }
    Ok(cols)
}

async fn infer_columns(
    sql_template: &str,
    _db: &DatabaseConnection,
) -> Result<Vec<String>, ServiceError> {
    infer_columns_from_sql(sql_template)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::prod_scan::{self, Scan};

    const FILE: &str = "src/service/report_dataset_service.rs";
    const NORMALIZER: &str = "strip_trailing_semicolon";

    /// 一个"往 SQL 后追加子句"的拼接点：行号 + 它插值的槽位内容。
    #[derive(Debug)]
    struct AppendSite {
        line_no: usize,
        text: String,
        /// ` LIMIT ` **之前**的插值槽（`{body}` → `"body"`，`{}` → `""`）
        slots: Vec<String>,
    }

    /// 采集追加点（生产码行视图，注释已按口径置空）。
    fn append_sites(lines: &[String]) -> Vec<AppendSite> {
        let mut out = Vec::new();
        for (idx, line) in lines.iter().enumerate() {
            let Some(pos) = line.find(" LIMIT ") else {
                continue;
            };
            if !line.contains("format!") {
                continue;
            }
            let head = &line[..pos];
            let mut slots = Vec::new();
            let bytes = head.as_bytes();
            let mut i = 0usize;
            while i < bytes.len() {
                if bytes[i] == b'{'
                    && bytes.get(i + 1) != Some(&b'{')
                    && let Some(close) = head[i + 1..].find('}')
                {
                    let inner = head[i + 1..i + 1 + close].to_string();
                    // `{x:?}` 之类的格式串取变量名部分
                    slots.push(inner.split(':').next().unwrap_or_default().to_string());
                    i += close + 2;
                    continue;
                }
                i += 1;
            }
            out.push(AppendSite {
                line_no: idx + 1,
                text: line.clone(),
                slots,
            });
        }
        out
    }

    /// 判据：追加点必须先归一语句终止符。两种合规形态——
    /// ① 该行自带 `strip_trailing_semicolon`（就地归一）；
    /// ② 它插值的每个具名槽都由一条 `let 名称 = … strip_trailing_semicolon(…)` 绑定。
    /// 裸 `{}` 位置槽无法归因 ⇒ 只允许形态①。
    fn violations(lines: &[String]) -> Vec<String> {
        let mut bad = Vec::new();
        for site in append_sites(lines) {
            if site.text.contains(NORMALIZER) {
                continue;
            }
            let attributed = !site.slots.is_empty()
                && site.slots.iter().all(|slot| {
                    let let_prefix = format!("let {slot} ");
                    let let_mut = format!("let mut {slot} ");
                    !slot.is_empty()
                        && lines.iter().any(|l| {
                            let t = l.trim_start();
                            (t.starts_with(let_prefix.as_str()) || t.starts_with(let_mut.as_str()))
                                && t.contains(NORMALIZER)
                        })
                });
            if !attributed {
                bad.push(format!("第 {} 行: {}", site.line_no, site.text.trim()));
            }
        }
        bad
    }

    #[test]
    fn preview_appends_limit_only_through_the_terminator_normalizer() {
        let file = prod_scan::prod_file(FILE, &Scan::default());
        let sites = append_sites(&file.lines);
        // 体量探针：本文件必须真的有一个追加点。为 0 说明函数被删/改名，
        // 那时"零违规"毫无意义（恒绿锁）。
        assert!(
            !sites.is_empty(),
            "{FILE} 里必须存在 LIMIT 追加点（否则本锁空转）"
        );
        let bad = violations(&file.lines);
        assert!(
            bad.is_empty(),
            "SQL 追加子句前必须剥末尾分号，否则拼出的是两条语句，请求期整体失败\
             （B4 实测三档方言一律 500）：\n{}",
            bad.join("\n")
        );
    }

    /// 变异证伪 + 对照组：合成源码必须被抓到，合规形态必须放过，注释不得误伤。
    #[test]
    fn dataset_sql_append_lock_catches_synthetic_unnormalized_append() {
        #[derive(Debug)]
        enum Expect {
            Violation,
            Clean,
            /// 采集口径把它当注释/非代码 ⇒ 连追加点都不该识别出来
            NotCode,
        }
        let cases: &[(&str, Expect)] = &[
            // ① B4 缺陷本体：直接拼绑定后的 SQL
            (
                "    let limited = format!(\"{sql_bound} LIMIT {PREVIEW_ROW_LIMIT}\");",
                Expect::Violation,
            ),
            // ② 位置槽无法归因
            (
                "    let limited = format!(\"{} LIMIT 100\", sql_bound);",
                Expect::Violation,
            ),
            // ③ 槽名有 let 绑定，但绑定没走归一函数（换成别的"看似归一"的清洗同样违规）
            (
                "    let body = sql_bound.trim();\n    let limited = format!(\"{body} LIMIT 100\");",
                Expect::Violation,
            ),
            // ④ 合规：具名槽由归一函数绑定
            (
                "    let body = crate::common::dataset_sql::strip_trailing_semicolon(sql);\n    \
                 let limited = format!(\"{body} LIMIT 100\");",
                Expect::Clean,
            ),
            // ⑤ 合规：就地归一（位置槽 + 行内归一函数）
            (
                "    let limited = format!(\"{} LIMIT 100\", \
                 crate::common::dataset_sql::strip_trailing_semicolon(sql));",
                Expect::Clean,
            ),
            // ⑥ 注释里的违规形态不是代码：采集口径置空注释，否则文档串会误伤锁
            (
                "    // let q = format!(\"{sql_bound} LIMIT 100\"); 历史缺陷说明",
                Expect::NotCode,
            ),
        ];
        for (src, expect) in cases {
            let lines = prod_scan::normalize(src, &Scan::default());
            let sites = append_sites(&lines);
            let bad = violations(&lines);
            match expect {
                Expect::NotCode => assert!(
                    sites.is_empty(),
                    "注释不应被识别为追加点: {src}\n实际: {sites:?}"
                ),
                Expect::Clean => {
                    assert!(!sites.is_empty(), "用例应至少被识别为一个追加点: {src}");
                    assert!(
                        bad.is_empty(),
                        "合规形态被误判为违规（锁会挡住正确写法）: {src}\n实际: {bad:?}"
                    );
                }
                Expect::Violation => {
                    assert!(!sites.is_empty(), "用例应至少被识别为一个追加点: {src}");
                    assert!(
                        !bad.is_empty(),
                        "违规形态未被抓到 ⇒ 本锁是虚锁: {src}\n行: {lines:?}"
                    );
                }
            }
        }
    }

    /// helper 的行为锁：分号被剥、硬顶恒为 `PREVIEW_ROW_LIMIT + 1`（多取一行判截断）、
    /// 无分号模板正文不被吞。
    ///
    /// b474：多取一行是"恰好 N 行不误报截断"的唯一可证伪做法——`LIMIT N` 取满 N 行时
    /// 无法区分"刚好 N 行"与"还有更多"。这里把 `+ 1` 钉住，并用一条反例证明
    /// `LIMIT 100` 的老写法确实做不到。
    #[test]
    fn preview_limited_sql_keeps_the_hard_cap_inside_the_statement_body() {
        let cap = PREVIEW_ROW_LIMIT + 1;
        assert_eq!(
            preview_limited_sql("SELECT user_id FROM sys_user WHERE status = ?;"),
            format!("SELECT user_id FROM sys_user WHERE status = ? LIMIT {cap}")
        );
        assert_eq!(
            preview_limited_sql("SELECT user_id FROM sys_user"),
            format!("SELECT user_id FROM sys_user LIMIT {cap}")
        );
        assert!(
            preview_limited_sql("SELECT 1;").ends_with(&format!("LIMIT {cap}")),
            "硬顶常量必须真的落到语句尾部"
        );
        // 反例：老写法 `LIMIT PREVIEW_ROW_LIMIT` 取满时无法判截断
        assert!(
            !preview_limited_sql("SELECT 1").ends_with(&format!("LIMIT {PREVIEW_ROW_LIMIT}")),
            "必须是 LIMIT N+1（多取一行），否则恰好 N 行会被误报成截断"
        );
    }

    /// b89 项 4 回归锁：绑定只看**能否映射成标量**，映射不了必须点名参数，
    /// 不得静默洗成 NULL（洗成 NULL 的请求照样 200，错的是返回的数据）。
    fn params(
        pairs: &[(&str, serde_json::Value)],
    ) -> std::collections::HashMap<String, serde_json::Value> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect()
    }

    /// 四类标量各绑各的形状；`null` 是**唯一**允许落成 SQL NULL 的一档
    #[test]
    fn bind_named_params_maps_scalars_and_keeps_null_explicit() {
        use sea_orm::DatabaseBackend;
        let p = params(&[
            ("id", serde_json::json!(7)),
            ("ratio", serde_json::json!(1.5)),
            ("name", serde_json::json!("bob")),
            ("flag", serde_json::json!(true)),
            ("maybe", serde_json::json!(null)),
        ]);
        let (sql, values) = bind_named_params(
            "SELECT 1 FROM t WHERE a = :id AND b = :ratio AND c = :name AND d = :flag AND e = :maybe",
            &p,
            DatabaseBackend::Sqlite,
        )
        .expect("标量必须全部可绑定");
        assert_eq!(
            sql,
            "SELECT 1 FROM t WHERE a = ? AND b = ? AND c = ? AND d = ? AND e = ?"
        );
        assert_eq!(values.len(), 5, "五个占位符必须五个绑定");
        assert!(
            matches!(values[0], sea_orm::Value::BigInt(Some(7))),
            "整数应绑成 BigInt，实际 {:?}",
            values[0]
        );
        assert!(
            matches!(values[3], sea_orm::Value::Bool(Some(true))),
            "布尔必须绑成 Bool，而不是 NULL（本项缺陷的原形）"
        );
        assert!(
            matches!(values[4], sea_orm::Value::String(None)),
            "JSON null 仍按 SQL NULL 绑定"
        );
    }

    /// PG 走 `$n` 且序号**按出现顺序**递增（同一名字出现两次 ⇒ 两个序号、两份值）
    #[test]
    fn bind_named_params_numbers_postgres_placeholders_per_occurrence() {
        use sea_orm::DatabaseBackend;
        let p = params(&[("lo", serde_json::json!(1)), ("hi", serde_json::json!(9))]);
        let (sql, values) = bind_named_params(
            "SELECT 1 FROM t WHERE a > :lo AND a < :hi AND b <> :lo",
            &p,
            DatabaseBackend::Postgres,
        )
        .expect("标量必须全部可绑定");
        assert_eq!(sql, "SELECT 1 FROM t WHERE a > $1 AND a < $2 AND b <> $3");
        assert_eq!(values.len(), 3, "重复出现的名字不得合并序号");
    }

    /// 数组 / 对象 / 缺失 ⇒ Err 且**点名是哪个参数**（只报"绑定失败"等于没报）
    #[test]
    fn bind_named_params_rejects_unmappable_values_and_names_them() {
        use sea_orm::DatabaseBackend;
        for (label, value, want_in_msg) in [
            ("数组", serde_json::json!([1, 2]), "ids"),
            ("对象", serde_json::json!({"a": 1}), "ids"),
        ] {
            let p = params(&[("ids", value)]);
            let err = bind_named_params(
                "SELECT 1 FROM t WHERE id IN (:ids)",
                &p,
                DatabaseBackend::Sqlite,
            )
            .expect_err(&format!("{label}不得被洗成 NULL"));
            assert!(
                err.contains(want_in_msg),
                "{label} 的错误必须点名参数 {want_in_msg}，实际：{err}"
            );
        }
        // 缺失：调用方本应在更早的核对里 400，这里是第二道，不得退回静默 NULL
        let err = bind_named_params(
            "SELECT 1 FROM t WHERE id = :ids",
            &std::collections::HashMap::new(),
            DatabaseBackend::Sqlite,
        )
        .expect_err("缺失参数不得静默绑成 NULL");
        assert!(err.contains("ids"), "必须点名缺哪个参数：{err}");
    }

    /// 引用名之外的字符串**不算**占位符（引号里的 `:not_a_param` 必须原样保留）
    ///
    /// 这条是采集面的对照组：掩码器一旦把引号内文本当占位符替换，绑定数就会超过参数数，
    /// "绑了没人用的值"与"该绑的没绑"在同一份 SQL 上同时发生。
    #[test]
    fn bind_named_params_ignores_colons_inside_string_literals() {
        use sea_orm::DatabaseBackend;
        let p = params(&[("id", serde_json::json!(3))]);
        let (sql, values) = bind_named_params(
            "SELECT 'a :not_a_param b' FROM t WHERE id = :id",
            &p,
            DatabaseBackend::Sqlite,
        )
        .expect("引号内的冒号不参与绑定");
        assert!(
            sql.contains("'a :not_a_param b'"),
            "字面量必须逐字保留，实际：{sql}"
        );
        assert_eq!(values.len(), 1, "只该有一个绑定，实际 {}", values.len());

        // b534：双引号/反引号标识符内的冒号同样不是参数，且整段逐字保留
        let (sql, values) = bind_named_params(
            "SELECT \"a:b\", `c:d` FROM t WHERE id = :id",
            &p,
            DatabaseBackend::Sqlite,
        )
        .expect("引号标识符内的冒号不参与绑定");
        assert!(
            sql.contains("\"a:b\"") && sql.contains("`c:d`"),
            "引号标识符必须逐字保留，实际：{sql}"
        );
        assert_eq!(values.len(), 1, "只该有一个绑定，实际 {}", values.len());
    }

    // ==================== b224：大屏 → 数据集引用完整性 ====================

    fn facts(tenant_id: i64, status: &str, required: &[&str]) -> ChartDatasetFacts {
        ChartDatasetFacts {
            tenant_id,
            status: status.to_string(),
            required_params: required.iter().map(|s| s.to_string()).collect(),
            template_error: None,
        }
    }

    fn map_of(
        items: &[(i64, ChartDatasetFacts)],
    ) -> std::collections::HashMap<i64, ChartDatasetFacts> {
        items.iter().cloned().collect()
    }

    /// 形态：缺 `charts` 视为无图表；`charts` 非数组 / 元素非对象 / 缺 datasetId 一律 400。
    ///
    /// 这三条是"静默丢图表"的反面：绕过设计器写进来的坏形态必须被拒，否则保存成功、
    /// 打开时卡片消失，作者无从知道是哪一步吃掉的。
    #[test]
    fn parse_chart_refs_rejects_malformed_layout() {
        assert!(
            parse_chart_refs(&serde_json::json!({ "schemaVersion": 2 }))
                .expect("无 charts 视为空画布")
                .is_empty()
        );
        assert_eq!(
            parse_chart_refs(&serde_json::json!({ "charts": {} }))
                .expect_err("charts 非数组必须拒")
                .code,
            400
        );
        assert_eq!(
            parse_chart_refs(&serde_json::json!({ "charts": ["x"] }))
                .expect_err("元素非对象必须拒")
                .code,
            400
        );
        let err = parse_chart_refs(&serde_json::json!({
            "charts": [{ "chartId": "chart_9", "chartType": "bar" }]
        }))
        .expect_err("缺 datasetId 必须拒");
        assert_eq!(err.code, 400);
        assert!(
            format!("{err:?}").contains("chart_9"),
            "必须点名是哪张图: {err:?}"
        );
    }

    /// 判据四条：存在 / 可见 / 未停用 / 必填参数齐全；合法画布必须放行（对照组）。
    #[test]
    fn validate_chart_refs_checks_existence_visibility_status_and_params() {
        let refs = parse_chart_refs(&serde_json::json!({
            "charts": [
                { "chartId": "c1", "datasetId": 1, "params": { "start": "2026-01-01" } }
            ]
        }))
        .expect("形态合法");

        // 1) 数据集不存在：400 且点名 chartId
        let err =
            validate_chart_refs(0, &refs, &map_of(&[])).expect_err("引用不存在的数据集必须拒");
        assert_eq!(err.code, 400);
        assert!(format!("{err:?}").contains("c1"), "{err:?}");

        // 2) 跨租户：租户操作者引用别人的数据集 ⇒ 403
        let err = validate_chart_refs(9053, &refs, &map_of(&[(1, facts(9054, "0", &[]))]))
            .expect_err("跨租户引用必须拒");
        assert_eq!(err.code, 403, "{err:?}");

        // 3) 已停用：400
        let err = validate_chart_refs(9053, &refs, &map_of(&[(1, facts(9053, "1", &[]))]))
            .expect_err("停用数据集必须拒");
        assert_eq!(err.code, 400);

        // 4) 必填参数：缺 / 空串 / null 都算没填
        let need = map_of(&[(1, facts(9053, "0", &["start"]))]);
        for bad in [
            serde_json::json!({}),
            serde_json::json!({ "start": "" }),
            serde_json::json!({ "start": null }),
        ] {
            let refs_bad = parse_chart_refs(&serde_json::json!({
                "charts": [{ "chartId": "c1", "datasetId": 1, "params": bad }]
            }))
            .expect("形态合法");
            let err = validate_chart_refs(9053, &refs_bad, &need).expect_err("必填参数未填必须拒");
            assert_eq!(err.code, 400, "params={bad} 应被拒");
            assert!(format!("{err:?}").contains("start"), "{err:?}");
        }

        // 5) 对照组：齐全 + 归属正确 + 启用 ⇒ 放行
        validate_chart_refs(9053, &refs, &map_of(&[(1, facts(9053, "0", &["start"]))]))
            .expect("合法引用必须放行");
        // 平台操作者（0）可引用任意租户的数据集（与 ensure_access 同一把尺）
        validate_chart_refs(0, &refs, &map_of(&[(1, facts(9054, "0", &["start"]))]))
            .expect("平台操作者必须放行");
    }

    /// 模板占位符必须声明在 `params_schema` 里（否则界面上没有输入框可填）；
    /// 保留参数、空名条目、非数组 schema 的口径逐条钉住
    #[test]
    fn undeclared_params_requires_schema_coverage() {
        let sql = "SELECT a FROM t WHERE a = :a AND b = :b AND tenant_id = :__scope_tid";
        assert_eq!(
            undeclared_params(sql, None).expect("模板合法"),
            vec!["a".to_string(), "b".to_string()],
            "无 schema 时占位符全部算未声明（保留参数除外）"
        );
        let partial = serde_json::json!([{ "name": "a" }, { "name": " " }, "junk", { "x": 1 }]);
        assert_eq!(
            undeclared_params(sql, Some(&partial)).expect("模板合法"),
            vec!["b".to_string()],
            "已声明的不报，空名/脏条目不得当成声明"
        );
        let full = serde_json::json!([{ "name": "a" }, { "name": "b" }]);
        assert!(
            undeclared_params(sql, Some(&full))
                .expect("模板合法")
                .is_empty()
        );
        assert!(
            undeclared_params("DELETE FROM t", Some(&full)).is_err(),
            "坏模板先报模板错（与保存侧校验器同一文案通道）"
        );
    }

    /// 模板 → 运行期必填参数：**全部**占位符（与 `preview_dataset` 同判），保留参数剔除；
    /// 坏模板给出原因而不是"猜它要什么参数"
    #[test]
    fn runtime_params_of_matches_preview_contract() {
        assert_eq!(
            runtime_params_of(
                "SELECT a FROM t WHERE tenant_id = :__scope_tid AND a = :a AND b = :b"
            )
            .expect("合法模板"),
            vec!["a".to_string(), "b".to_string()],
            "保留参数由服务端注入，不算客户端必填"
        );
        assert!(
            runtime_params_of("SELECT a FROM t")
                .expect("无占位符")
                .is_empty(),
            "无参数模板不得凭空要求参数"
        );
        assert!(
            runtime_params_of("DELETE FROM t").is_err(),
            "非 SELECT 模板必须给出错误（存量坏行）"
        );
    }

    /// 引用阻塞 → 错误文案：点名数据集 + 数量 + 看板名（>3 时截断），无引用返回 None
    #[test]
    fn dataset_in_use_error_names_dataset_and_dashboards() {
        assert!(dataset_in_use_error(Vec::new()).is_none());
        let err = dataset_in_use_error(vec![(
            "ds_a".to_string(),
            vec!["看板一".to_string(), "看板二".to_string()],
        )])
        .expect("有引用必须给错");
        assert_eq!(err.code, 400);
        let text = format!("{err:?}");
        assert!(text.contains("ds_a"), "{text}");
        assert!(text.contains("看板一"), "{text}");

        let many = dataset_in_use_error(vec![
            (
                "ds_b".to_string(),
                (1..=5).map(|i| format!("看板{i}")).collect::<Vec<_>>(),
            ),
            ("ds_c".to_string(), vec!["另一块".to_string()]),
        ])
        .expect("有引用必须给错");
        let text = format!("{many:?}");
        assert!(text.contains("+2"), "超过 3 块要截断计数: {text}");
        assert!(
            text.contains("另有 1 个数据集"),
            "多数据集要交代总量: {text}"
        );
    }

    /// b230 单测（不依赖 Redis/全量迁移）：列表方法必须真正消费 DTO 的页码与过滤条件。
    /// 平台操作者 tid=0 不过能力位守卫，故可在内存 SQLite 最小表上证伪。
    #[tokio::test]
    async fn list_query_dto_drives_paging_and_filter() {
        use sea_orm::{ConnectionTrait, Database, DatabaseBackend, Statement};

        let db = Database::connect("sqlite::memory:")
            .await
            .expect("内存库连接");
        db.execute_unprepared(
            "CREATE TABLE report_dataset (
                dataset_id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL,
                dataset_code TEXT NOT NULL, dataset_name TEXT NOT NULL,
                sql_template TEXT NOT NULL, params_schema TEXT, columns_meta TEXT,
                status TEXT NOT NULL, remark TEXT, create_by TEXT, create_time TEXT,
                update_by TEXT, update_time TEXT, del_flag TEXT)",
        )
        .await
        .expect("建表");
        for (id, code, name) in [
            (1, "ds_a", "it-alpha-one"),
            (2, "ds_b", "it-alpha-two"),
            (3, "ds_c", "it-beta"),
        ] {
            db.execute_raw(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "INSERT INTO report_dataset VALUES (?, ?, ?, ?, 'SELECT 1', NULL, NULL, '0', NULL, NULL, NULL, NULL, NULL, '0')",
                [id.into(), 0i64.into(), code.into(), name.into()],
            ))
            .await
            .expect("插入数据集");
        }
        let store: std::sync::Arc<dyn crate::shared_store::SharedStore> =
            std::sync::Arc::new(crate::shared_store::LocalStore::new(db.clone()));
        let svc = ReportDatasetService::new(db, store);

        let (rows, total) = svc
            .get_dataset_page(
                DatasetQueryDto {
                    page_num: 1,
                    page_size: 1,
                    dataset_name: Some("it-alpha".to_string()),
                    ..DatasetQueryDto::default()
                },
                0,
            )
            .await
            .expect("第一页");
        assert_eq!(total, 2, "过滤后 total 必须收敛");
        assert_eq!(rows.len(), 1, "pageSize=1 必须只回一行");
        assert!(rows[0].dataset_name.starts_with("it-alpha"));

        let (page2, _) = svc
            .get_dataset_page(
                DatasetQueryDto {
                    page_num: 2,
                    page_size: 1,
                    dataset_name: Some("it-alpha".to_string()),
                    ..DatasetQueryDto::default()
                },
                0,
            )
            .await
            .expect("第二页");
        assert_eq!(page2.len(), 1);
        assert_ne!(page2[0].dataset_id, rows[0].dataset_id, "两页不得重复");

        let (all, total_all) = svc
            .get_dataset_page(DatasetQueryDto::default(), 0)
            .await
            .expect("默认列表");
        assert_eq!(total_all, 3, "无过滤时 total 是未软删全集");
        assert_eq!(all.len(), 3, "默认 pageSize=10 应覆盖三行");

        let (far, _) = svc
            .get_dataset_page(
                DatasetQueryDto {
                    page_num: u64::MAX,
                    ..DatasetQueryDto::default()
                },
                0,
            )
            .await
            .expect("超大页码必须为空集而不是 500");
        assert!(far.is_empty(), "不存在页必须空集");
    }

    /// b556：数据集编辑与看板同口径，未传 status/remark 时保留现值；显式空串 remark 可清空。
    #[tokio::test]
    async fn dataset_edit_preserves_omitted_status_and_remark() {
        use crate::repository::test_support::migrated_db;

        let db = migrated_db().await.expect("迁移后的临时库");
        let store: std::sync::Arc<dyn crate::shared_store::SharedStore> =
            std::sync::Arc::new(crate::shared_store::LocalStore::new(db.clone()));
        let svc = ReportDatasetService::new(db, store);

        let created = svc
            .add_dataset(
                DatasetUpsertDto {
                    dataset_id: None,
                    dataset_code: "b556_dataset_remark".to_string(),
                    dataset_name: "原数据集".to_string(),
                    sql_template: "SELECT 1".to_string(),
                    params_schema: None,
                    status: Some("1".to_string()),
                    remark: Some("keep-dataset-remark".to_string()),
                },
                "admin",
                0,
            )
            .await
            .expect("新增停用数据集应成功");
        assert_eq!(created.status, "1");
        assert_eq!(created.remark.as_deref(), Some("keep-dataset-remark"));

        let edited = svc
            .edit_dataset(
                DatasetUpsertDto {
                    dataset_id: Some(created.dataset_id),
                    dataset_code: created.dataset_code.clone(),
                    dataset_name: "改名后的数据集".to_string(),
                    sql_template: "SELECT 1".to_string(),
                    params_schema: None,
                    status: None,
                    remark: None,
                },
                "admin",
                0,
            )
            .await
            .expect("部分更新数据集应成功");
        assert_eq!(edited.dataset_name, "改名后的数据集");
        assert_eq!(edited.status, "1", "未传 status 应保持停用现值");
        assert_eq!(
            edited.remark.as_deref(),
            Some("keep-dataset-remark"),
            "未传 remark 不得把原备注置空"
        );

        let cleared = svc
            .edit_dataset(
                DatasetUpsertDto {
                    dataset_id: Some(created.dataset_id),
                    dataset_code: created.dataset_code.clone(),
                    dataset_name: "改名后的数据集".to_string(),
                    sql_template: "SELECT 1".to_string(),
                    params_schema: None,
                    status: Some("0".to_string()),
                    remark: Some(String::new()),
                },
                "admin",
                0,
            )
            .await
            .expect("显式清空备注并启用应成功");
        assert_eq!(cleared.status, "0");
        assert_eq!(cleared.remark.as_deref(), Some(""), "显式空串应可清空备注");
    }

    /// b556：看板编辑部分更新不得清空既有备注或把停用看板意外改回启用；
    /// 新建未传 status 仍落默认启用 `0`，显式空串 remark 仍可清空。
    #[tokio::test]
    async fn dashboard_save_preserves_omitted_status_and_remark() {
        use crate::repository::test_support::migrated_db;

        let db = migrated_db().await.expect("迁移后的临时库");
        let store: std::sync::Arc<dyn crate::shared_store::SharedStore> =
            std::sync::Arc::new(crate::shared_store::LocalStore::new(db.clone()));
        let svc = ReportDatasetService::new(db, store);

        let defaulted = svc
            .save_dashboard(
                DashboardUpsertDto {
                    dashboard_id: None,
                    dashboard_code: "b556_default_status".to_string(),
                    dashboard_name: "默认启用看板".to_string(),
                    layout_json: serde_json::json!({ "schemaVersion": 2, "charts": [] }),
                    status: None,
                    remark: None,
                },
                "admin",
                0,
            )
            .await
            .expect("新建看板应成功");
        assert_eq!(defaulted.status, "0", "新建未传 status 必须落默认启用 0");

        let created = svc
            .save_dashboard(
                DashboardUpsertDto {
                    dashboard_id: None,
                    dashboard_code: "b556_dashboard_remark".to_string(),
                    dashboard_name: "原看板".to_string(),
                    layout_json: serde_json::json!({ "schemaVersion": 2, "charts": [] }),
                    status: Some("1".to_string()),
                    remark: Some("keep-dashboard-remark".to_string()),
                },
                "admin",
                0,
            )
            .await
            .expect("新建停用看板应成功");
        assert_eq!(created.status, "1");
        assert_eq!(created.remark.as_deref(), Some("keep-dashboard-remark"));

        let edited = svc
            .save_dashboard(
                DashboardUpsertDto {
                    dashboard_id: Some(created.dashboard_id),
                    dashboard_code: created.dashboard_code.clone(),
                    dashboard_name: "改名后的看板".to_string(),
                    layout_json: serde_json::json!({ "schemaVersion": 2, "charts": [] }),
                    status: None,
                    remark: None,
                },
                "admin",
                0,
            )
            .await
            .expect("部分更新看板应成功");
        assert_eq!(edited.dashboard_name, "改名后的看板");
        assert_eq!(edited.status, "1", "未传 status 应保持停用现值");
        assert_eq!(
            edited.remark.as_deref(),
            Some("keep-dashboard-remark"),
            "未传 remark 不得把原备注置空"
        );

        let cleared = svc
            .save_dashboard(
                DashboardUpsertDto {
                    dashboard_id: Some(created.dashboard_id),
                    dashboard_code: created.dashboard_code.clone(),
                    dashboard_name: "改名后的看板".to_string(),
                    layout_json: serde_json::json!({ "schemaVersion": 2, "charts": [] }),
                    status: Some("0".to_string()),
                    remark: Some(String::new()),
                },
                "admin",
                0,
            )
            .await
            .expect("显式清空备注并启用应成功");
        assert_eq!(cleared.status, "0");
        assert_eq!(cleared.remark.as_deref(), Some(""), "显式空串应可清空备注");
    }

    #[tokio::test]
    async fn dashboard_list_query_dto_keeps_default_page_size() {
        use sea_orm::{ConnectionTrait, Database, DatabaseBackend, Statement};

        let db = Database::connect("sqlite::memory:")
            .await
            .expect("内存库连接");
        db.execute_unprepared(
            "CREATE TABLE report_dashboard (
                dashboard_id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL,
                dashboard_code TEXT NOT NULL, dashboard_name TEXT NOT NULL,
                layout_json TEXT NOT NULL, schema_version INTEGER NOT NULL,
                status TEXT NOT NULL, remark TEXT, create_by TEXT, create_time TEXT,
                update_by TEXT, update_time TEXT, del_flag TEXT)",
        )
        .await
        .expect("建表");
        for (id, name) in [(1, "sales-board"), (2, "ops-board")] {
            db.execute_raw(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "INSERT INTO report_dashboard VALUES (?, 0, ?, ?, '{}', 2, '0', NULL, NULL, NULL, NULL, NULL, '0')",
                [id.into(), format!("code_{id}").into(), name.into()],
            ))
            .await
            .expect("插入大屏");
        }
        let store: std::sync::Arc<dyn crate::shared_store::SharedStore> =
            std::sync::Arc::new(crate::shared_store::LocalStore::new(db.clone()));
        let svc = ReportDatasetService::new(db, store);
        let (rows, total) = svc
            .get_dashboard_page(DashboardQueryDto::default(), 0)
            .await
            .expect("默认列表必须保持旧端点一次给全的契约");
        assert_eq!(total, 2);
        assert_eq!(rows.len(), 2, "默认 pageSize=200 不得把旧调用方截成 10 行");

        let (filtered, filtered_total) = svc
            .get_dashboard_page(
                DashboardQueryDto {
                    dashboard_name: Some("ops".to_string()),
                    ..DashboardQueryDto::default()
                },
                0,
            )
            .await
            .expect("名称过滤");
        assert_eq!(filtered_total, 1);
        assert_eq!(filtered[0].dashboard_name, "ops-board");
    }

    /// b343：TEMP VIEW 是会话级对象——列探针的 CREATE / 读列 / DROP 必须绑在
    /// **同一连接**（事务），否则池化连接下 MySQL/PG 读列取不到视图、静默回退成
    /// `col1` 占位列。守卫钉住三条语句都走事务对象、视图名每次唯一、0 列留痕。
    #[test]
    fn temp_view_probe_binds_all_statements_to_one_connection() {
        let text = prod_scan::prod_file(FILE, &Scan::default()).text();
        let body = prod_scan::fn_body(&text, "async fn probe_columns_via_temp_view(")
            .expect("列探针必须存在且花括号闭合");
        assert!(
            body.contains("let txn = ") && body.contains("db.begin().await"),
            "探针必须开事务把 TEMP VIEW 的三条语句绑到同一连接"
        );
        // b416：开启事务失败必须留痕。改造前是 `db.begin().await.ok()?`——连接池故障会
        // 静默退化成"探针没结果"，调用方回退词法推断，日志里与"模板确实没有列"同形。
        assert!(
            body.contains("开启事务失败"),
            "事务开启失败必须留 WARN（否则基础设施故障与\"模板无列\"在日志里同形）"
        );
        for stmt in ["CREATE TEMPORARY VIEW", "table_info", "DROP VIEW IF EXISTS"] {
            assert!(body.contains(stmt), "探针缺语句：{stmt}");
        }
        // 三条语句必须全部走 txn（不是裸 db）：数调用点而非逐条窗口——
        // 函数体内 `txn.execute_raw/query_all_raw` 出现 3 次，`db.` 直接调用 0 次。
        let txn_calls = body.matches("txn\n        .execute_raw(").count()
            + body.matches("txn\n        .query_all_raw(").count();
        assert_eq!(
            txn_calls, 3,
            "三条探针语句必须都在事务连接上（实际 {txn_calls}）"
        );
        assert!(
            !body.contains("db.execute_raw(") && !body.contains("db.query_all_raw("),
            "探针不得有裸 db 调用（TEMP VIEW 跨连接会静默失效）"
        );
        assert!(
            body.contains("Uuid::new_v4()"),
            "探针视图名必须每次唯一，否则并发试跑撞固定名"
        );
        assert!(
            body.contains("取到 0 列") && body.contains("tracing::warn"),
            "0 列必须与合法空列分开留痕"
        );
        // b355：MySQL 分支——`CREATE TEMPORARY VIEW` 在 MySQL 是语法错误（探针必然
        // None ⇒ `SELECT *` 只推出 col1），必须走 TEMPORARY TABLE + SHOW COLUMNS。
        // 变异实证：删掉 MySql 臂 ⇒ 以下断言红。
        for stmt in [
            "CREATE TEMPORARY TABLE",
            "SHOW COLUMNS FROM",
            "DROP TABLE IF EXISTS",
            "\"Field\"",
        ] {
            assert!(body.contains(stmt), "MySQL 探针分支缺语句：{stmt}");
        }
        // MySQL 的 LIMIT 0 追加必须先剥尾分号（校验器放行 `SELECT …;`，直接拼接
        // 会让 CREATE 语句变成两条 ⇒ MySQL 报语法错）。
        assert!(
            body.contains("strip_trailing_semicolon(sql_template)"),
            "MySQL TEMPORARY TABLE 追加 LIMIT 0 前必须剥尾分号"
        );
        // b587：读列失败不得用 `.ok()?` 折成 None 后直接返回（会跳过显式 DROP 且零日志）；
        // DROP / commit 的失败结果也不得静默丢弃，三条失败臂必须留 WARN。
        assert!(
            !body.contains(".ok()?"),
            "探针不得把读列错误折成 None（.ok()? 会跳过显式 DROP 且无日志）"
        );
        for marker in [
            "列元数据探针读列失败",
            "列元数据探针清理临时对象失败",
            "列元数据探针提交事务失败",
        ] {
            assert!(body.contains(marker), "探针失败臂必须留痕：{marker}");
        }
        assert!(
            !body.contains("let _drop_result") && !body.contains("let _ = txn.commit()"),
            "DROP / commit 结果不得静默丢弃（失败必须留痕）"
        );
    }

    /// b587：真实 SQLite 探针返回真实列名，并在返回前显式 DROP 临时视图。
    #[tokio::test]
    async fn b587_probe_columns_returns_columns_and_cleans_temp_view() {
        use sea_orm::{ConnectionTrait, Database, DatabaseBackend, Statement};

        let db = Database::connect("sqlite::memory:")
            .await
            .expect("内存库连接");
        let cols = probe_columns_via_temp_view(&db, "SELECT 1 AS alpha, 'x' AS beta")
            .await
            .expect("SQLite 临时视图探针应能拿到列名");
        assert_eq!(
            cols,
            vec!["alpha".to_string(), "beta".to_string()],
            "探针必须按 PRAGMA table_info 的真实列序返回列名"
        );
        let leaked = db
            .query_all_raw(Statement::from_string(
                DatabaseBackend::Sqlite,
                "SELECT name FROM sqlite_temp_master WHERE name LIKE '__rs_probe_%'".to_string(),
            ))
            .await
            .expect("查询临时视图清单");
        assert!(
            leaked.is_empty(),
            "探针必须显式 DROP 临时视图，不得在连接上残留"
        );
    }

    #[test]
    fn b534_infer_columns_handles_multiline_from_functions_and_quoted_commas() {
        let cols = infer_columns_from_sql(
            "SELECT a,\n  COALESCE(b, c) AS label,\n  EXTRACT(YEAR FROM d) AS y,\n  e AS \"from\",\n  \"x,y\" AS \"quoted,alias\",\n  t.\"user_id\",\n  COUNT(t.id)\nFROM sys_user",
        )
        .expect("应能回退推断列名");
        assert_eq!(
            cols,
            vec![
                "a",
                "label",
                "y",
                "from",
                "quoted,alias",
                "user_id",
                "COUNT(t.id)"
            ],
            "项目顶层 FROM/AS/点/逗号都必须按词法与括号引号语义解析"
        );
        // 对照：无 FROM 的单 SELECT 与非 SELECT 入参
        assert_eq!(
            infer_columns_from_sql("SELECT 1 AS one").expect("无 FROM 也应能推断"),
            vec!["one"]
        );
        assert!(infer_columns_from_sql("DELETE FROM sys_user").is_err());
    }

    /// b350 形状锁：本文件全部「读-写」写口必须带 update_time 快照 CAS（或明确豁免）。
    ///
    /// 覆盖三个 CAS 点：`save_dashboard`（b348）、`preview` 的 columns_meta 回写
    /// （落空只记日志不报错——试跑结果照常返回）、`edit_dataset`（b350，409）。
    /// 变异实证：拆掉任一处的快照比对 ⇒ 计数判据红。
    #[test]
    fn all_read_write_sites_carry_update_time_snapshot() {
        let src = include_str!("report_dataset_service.rs");
        let prod = &src[..src.find("mod tests {").expect("测试模块边界必须存在")];
        assert_eq!(
            prod.matches("let snapshot_update_time =").count(),
            3,
            "快照绑定必须恰好三处（save_dashboard / preview 回写 / edit_dataset）"
        );
        assert_eq!(
            prod.matches("UpdateTime.eq(t)").count(),
            3,
            "三处都必须有 eq(t) 分支（`= NULL` 恒假，NULL 行走 is_null 分支）"
        );
        assert_eq!(
            prod.matches("UpdateTime.is_null()").count(),
            3,
            "三处都必须有 is_null 分支（存量行 update_time 可为 NULL）"
        );
        assert_eq!(
            prod.matches("rows_affected == 0").count(),
            3,
            "三处都必须检查 rows_affected（落空必须可观测：409 或日志）"
        );
        // 禁回退：无条件单行写 = 读-写窗口内并发更新被静默覆盖
        assert!(
            !prod.contains(".update(&self.db)"),
            "禁回退：本文件不得出现无条件单行写（am.update(&self.db)）"
        );
    }
}
