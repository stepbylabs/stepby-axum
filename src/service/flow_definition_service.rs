//! 流程定义 Service（G-02 M1：存储 + 校验 + 版本发布）
//!
//! 分层约束：不依赖 Web 框架类型；graph_json 保存前经 `common/flow_graph.rs`
//! 白名单校验器**复验**（防绕过前端直投 API）。
//! M2 接入点：`FlowGraph` → `NodeSpec` 转换喂给 `sys_flow_service` 推进内核。

use crate::common::like_contains;
use std::collections::HashMap;

use garde::Validate;
use sea_orm::{
    ColumnTrait, DatabaseConnection, EntityTrait, PaginatorTrait, QueryFilter, QueryOrder,
    QuerySelect, Set, TransactionTrait,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::common::error::ServiceError;
use crate::common::flow_graph::FlowGraph;
use crate::entity::flow_definition::{
    ActiveModel as FlowDefActiveModel, Column as FlowDefColumn, Entity as FlowDefEntity,
};
use crate::entity::prelude::FlowDefinitionModel;

/// 能力位键（governance 注册表 `flow.designer`：off | view | full，默认 off）
const DESIGNER_FEATURE_KEY: &str = "flow.designer";

/// 流程定义出参 VO（graph_json 原样返回——结构已校验，非密文）
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FlowDefVo {
    pub flow_id: i64,
    pub tenant_id: i64,
    pub flow_code: String,
    pub flow_name: String,
    pub graph_json: String,
    pub version: i32,
    pub is_latest: String,
    pub status: String,
    pub remark: Option<String>,
    pub create_time: Option<String>,
    pub update_time: Option<String>,
}

impl FlowDefVo {
    fn from_model(m: &FlowDefinitionModel) -> Self {
        Self {
            flow_id: m.flow_id,
            tenant_id: m.tenant_id,
            flow_code: m.flow_code.clone(),
            flow_name: m.flow_name.clone(),
            graph_json: m.graph_json.clone(),
            version: m.version,
            is_latest: m.is_latest.clone(),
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

/// 新增/修改 DTO（graph_json 必须通过白名单校验器）
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FlowDefUpsertDto {
    #[serde(default)]
    #[garde(skip)]
    pub flow_id: Option<i64>,
    #[garde(length(chars, min = 1, max = 64))]
    pub flow_code: String,
    #[garde(length(chars, min = 1, max = 128))]
    pub flow_name: String,
    /// 流程图 JSON（白名单校验器另行 fail-closed；这里只拦"整段无上限"）
    #[garde(length(chars, min = 1, max = 262144))]
    pub graph_json: String,
    /// 备注（对齐列宽 VARCHAR(500)；原 `garde(skip)` ⇒ 超长在 PG/MySQL 直接 500）
    #[serde(default)]
    #[garde(length(chars, max = 500))]
    pub remark: Option<String>,
}

/// 发布结果（新版本号）
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FlowDefPublishVo {
    pub flow_id: i64,
    pub version: i32,
}

#[derive(Clone)]
pub struct FlowDefinitionService {
    db: DatabaseConnection,
}

impl FlowDefinitionService {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }

    /// 校验归属：operator_tid≠0 时仅本租户；0 = 平台全量
    fn ensure_access(
        &self,
        m: &FlowDefinitionModel,
        operator_tid: i64,
    ) -> Result<(), ServiceError> {
        if !crate::common::tenant::tenant_allowed(operator_tid, m.tenant_id) {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }
        Ok(())
    }

    /// 设计器写面守卫（能力位 `flow.designer` 的端点消费——批次十二随注册表同批接入）。
    ///
    /// - 平台操作者（tid=0）不受能力位限制（与 nav.l3 / report.designer 同语义）；
    /// - 租户操作者需**有效档位 = `full`**（`view` 只读：列表/详情/版本对比可用、
    ///   写面 403；`off`/非法值整面 fail-closed 拒绝——读面见 [`Self::ensure_designer_read`]）；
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
                "error.flow.def_designer_disabled"
            )))
        }
    }

    /// 设计器读面守卫（b89 项 6 补的第二半；与 [`Self::ensure_designer_write`] 同一把尺）。
    ///
    /// 原状：读面**无守卫**，`off` 档租户照常列表/看详情，写按钮却 403 ⇒
    /// "能力位只封了写、没封读"，与注册表里 `off（默认）：关闭态即安全态` 的语义不符，
    /// 也让 `getRouters` 那侧的整面剪除变成"仅显示层隐藏"（《开关规范》③ 禁止的形态）。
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
                "error.flow.def_designer_off"
            )))
        }
    }

    /// 分页查询（租户过滤；del_flag='0'）
    pub async fn get_page(
        &self,
        offset: u64,
        limit: u64,
        flow_code: Option<&str>,
        operator_tid: i64,
    ) -> Result<(Vec<FlowDefVo>, u64), ServiceError> {
        self.ensure_designer_read(operator_tid).await?;
        let mut select =
            FlowDefEntity::find().filter(crate::entity::flow_definition::Column::DelFlag.eq("0"));
        if let Some(t) = crate::common::tenant::tenant_scope(operator_tid) {
            select = select.filter(crate::entity::flow_definition::Column::TenantId.eq(t));
        }
        if let Some(code) = flow_code.filter(|c| !c.is_empty()) {
            select = select
                .filter(crate::entity::flow_definition::Column::FlowCode.like(like_contains(code)));
        }
        let total = select.clone().count(&self.db).await?;
        let rows = select
            .order_by_desc(crate::entity::flow_definition::Column::FlowId)
            .offset(offset)
            .limit(limit)
            .all(&self.db)
            .await?;
        Ok((rows.iter().map(FlowDefVo::from_model).collect(), total))
    }

    /// 详情
    pub async fn get_by_id(
        &self,
        flow_id: i64,
        operator_tid: i64,
    ) -> Result<FlowDefVo, ServiceError> {
        self.ensure_designer_read(operator_tid).await?;
        let m = FlowDefEntity::find_by_id(flow_id)
            .filter(crate::entity::flow_definition::Column::DelFlag.eq("0"))
            .one(&self.db)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.flow.def_not_found")))?;
        self.ensure_access(&m, operator_tid)?;
        Ok(FlowDefVo::from_model(&m))
    }

    /// 新增（draft，version=1；graph_json 复验 fail-closed）
    pub async fn add(
        &self,
        dto: FlowDefUpsertDto,
        operator: &str,
        operator_tid: i64,
    ) -> Result<FlowDefVo, ServiceError> {
        self.ensure_designer_write(operator_tid).await?;
        FlowGraph::parse_and_validate(&dto.graph_json).map_err(|e| {
            ServiceError::bad_request(&format!("{}: {e}", crate::tr!("error.flow.graph_invalid")))
        })?;
        // code 全租户查重（同租户下唯一）
        let dup = FlowDefEntity::find()
            .filter(crate::entity::flow_definition::Column::TenantId.eq(operator_tid))
            .filter(crate::entity::flow_definition::Column::FlowCode.eq(dto.flow_code.as_str()))
            .filter(crate::entity::flow_definition::Column::DelFlag.eq("0"))
            .one(&self.db)
            .await?;
        if dup.is_some() {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.flow.def_code_duplicate"
            )));
        }
        let now = crate::common::datetime::now_naive();
        let am = FlowDefActiveModel {
            tenant_id: Set(operator_tid),
            flow_code: Set(dto.flow_code),
            flow_name: Set(dto.flow_name),
            graph_json: Set(dto.graph_json),
            version: Set(1),
            is_latest: Set("0".to_string()),
            status: Set("0".to_string()),
            create_by: Set(Some(operator.to_string())),
            create_time: Set(Some(now)),
            update_by: Set(Some(operator.to_string())),
            update_time: Set(Some(now)),
            remark: Set(dto.remark),
            del_flag: Set(Some("0".to_string())),
            ..Default::default()
        };
        // b473：流程定义是治理表（改图 = 改谁能发起/审批什么），insert 与审计同事务。
        let operator_owned = operator.to_string();
        let model = self
            .db
            .transaction::<_, FlowDefinitionModel, sea_orm::DbErr>(|txn| {
                let am = am.clone();
                let operator_owned = operator_owned.clone();
                Box::pin(async move {
                    let model = FlowDefEntity::insert(am).exec_with_returning(txn).await?;
                    let after = crate::common::audit_snapshot::snapshot_or_null(
                        &model,
                        "flow_definition_add",
                    );
                    crate::service::sys_audit_change_service::record_change(
                        txn,
                        "flow_definition",
                        &model.flow_id.to_string(),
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
        Ok(FlowDefVo::from_model(&model))
    }

    /// 修改（草稿态改图/名称；已发布版本不可改图——改图请走"发布新版本"）
    pub async fn edit(
        &self,
        dto: FlowDefUpsertDto,
        operator: &str,
        operator_tid: i64,
    ) -> Result<FlowDefVo, ServiceError> {
        let flow_id = dto
            .flow_id
            .ok_or_else(|| ServiceError::bad_request(&crate::tr!("error.flow.def_id_required")))?;
        self.ensure_designer_write(operator_tid).await?;
        let m = FlowDefEntity::find_by_id(flow_id)
            .filter(crate::entity::flow_definition::Column::DelFlag.eq("0"))
            .one(&self.db)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.flow.def_not_found")))?;
        self.ensure_access(&m, operator_tid)?;
        if m.status == "1" && m.graph_json != dto.graph_json {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.flow.def_published_immutable"
            )));
        }
        if m.graph_json != dto.graph_json {
            FlowGraph::parse_and_validate(&dto.graph_json).map_err(|e| {
                ServiceError::bad_request(&format!(
                    "{}: {e}",
                    crate::tr!("error.flow.graph_invalid")
                ))
            })?;
        }
        // b350：编辑口 CAS。编辑是「读行 → 校验 → 无条件整行覆盖」，与 publish（事务内
        // 置旧行 is_latest='0' + update_time=now，再插新版本行）竞态时：编辑拿到的
        // published-immutable 检查基于陈旧快照，落库会把**已下线的历史行**的图定义改掉
        // （历史行被并发改写，回放/实例按 version 快照推进时读到的不再是发布时点的内容）。
        // CAS 判据 = 快照 update_time：publish 置旧行时必然改写 update_time ⇒ 编辑落库
        // 落空 → 409；纯双编辑并发同样由后写者落空拦截（与 save_dashboard b348 同款）。
        let snapshot_update_time = m.update_time;
        // b473：before 快照必须在改前读（同一把 CAS 快照即变更前态）。
        let before_snapshot =
            crate::common::audit_snapshot::snapshot_or_null(&m, "flow_definition_edit_before");
        let existing_remark = m.remark.clone();
        let mut am: FlowDefActiveModel = m.clone().into();
        am.flow_name = Set(dto.flow_name);
        am.graph_json = Set(dto.graph_json);
        am.remark = Set(dto.remark.or(existing_remark));
        am.update_by = Set(Some(operator.to_string()));
        am.update_time = Set(Some(crate::common::datetime::now_naive()));
        let mut upd = FlowDefEntity::update_many()
            .set(am)
            .filter(crate::entity::flow_definition::Column::FlowId.eq(flow_id))
            .filter(crate::entity::flow_definition::Column::DelFlag.eq("0"));
        upd = match snapshot_update_time {
            Some(t) => upd.filter(crate::entity::flow_definition::Column::UpdateTime.eq(t)),
            // 存量行 update_time 为 NULL：`= NULL` 恒假，必须用 IS NULL 保持可比对
            None => upd.filter(crate::entity::flow_definition::Column::UpdateTime.is_null()),
        };
        // b473：UPDATE 与审计同事务（改图即改授权/流转路径）。
        let operator_owned = operator.to_string();
        self.db
            .transaction::<_, (), sea_orm::DbErr>(|txn| {
                let before_snapshot = before_snapshot.clone();
                let operator_owned = operator_owned.clone();
                let upd = upd.clone();
                Box::pin(async move {
                    let res = upd.exec(txn).await?;
                    if res.rows_affected == 0 {
                        // 0 行 = CAS 落空（并发更新过），不是缺陷，也**不许留痕**：
                        // 条件更新只在真的改了时才留痕（AGENTS 第 20 条）。
                        return Err(sea_orm::DbErr::Custom(
                            "report_flow_edit_cas_miss".to_string(),
                        ));
                    }
                    let updated = FlowDefEntity::find_by_id(flow_id)
                        .one(txn)
                        .await?
                        .ok_or_else(|| {
                            sea_orm::DbErr::Custom("report_flow_edit_row_missing".to_string())
                        })?;
                    let after = crate::common::audit_snapshot::snapshot_or_null(
                        &updated,
                        "flow_definition_edit_after",
                    );
                    crate::service::sys_audit_change_service::record_change(
                        txn,
                        "flow_definition",
                        &updated.flow_id.to_string(),
                        crate::service::sys_audit_change_service::ACTION_UPDATE,
                        Some(before_snapshot),
                        Some(after),
                        crate::service::sys_audit_change_service::resolve_operator(
                            txn,
                            None,
                            Some(operator_owned.as_str()),
                        )
                        .await,
                    )
                    .await?;
                    Ok(())
                })
            })
            .await
            .map_err(|e| match e {
                sea_orm::TransactionError::Transaction(sea_orm::DbErr::Custom(ref m))
                    if m == "report_flow_edit_cas_miss" =>
                {
                    tracing::warn!(
                        flow_id,
                        "流程定义编辑 CAS 落空：并发更新过（后写覆盖已拦截）"
                    );
                    ServiceError::conflict(&crate::tr!("error.flow.def_conflict"))
                }
                sea_orm::TransactionError::Transaction(sea_orm::DbErr::Custom(ref m))
                    if m == "report_flow_edit_row_missing" =>
                {
                    ServiceError::not_found(&crate::tr!("error.flow.def_not_found"))
                }
                other => ServiceError::from(other),
            })?;
        let updated = FlowDefEntity::find_by_id(flow_id)
            .one(&self.db)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.flow.def_not_found")))?;
        Ok(FlowDefVo::from_model(&updated))
    }

    /// 发布：version+1 新行（原行 is_latest='0' 保留历史），新行 is_latest='1' + status='1'
    pub async fn publish(
        &self,
        flow_id: i64,
        operator: &str,
        operator_tid: i64,
    ) -> Result<FlowDefPublishVo, ServiceError> {
        self.ensure_designer_write(operator_tid).await?;
        let m = FlowDefEntity::find_by_id(flow_id)
            .filter(crate::entity::flow_definition::Column::DelFlag.eq("0"))
            .one(&self.db)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.flow.def_not_found")))?;
        self.ensure_access(&m, operator_tid)?;
        // 发布前复验图
        FlowGraph::parse_and_validate(&m.graph_json).map_err(|e| {
            ServiceError::bad_request(&format!("{}: {e}", crate::tr!("error.flow.graph_invalid")))
        })?;
        let now = crate::common::datetime::now_naive();
        let new_version = m.version + 1;
        // b102：旧版本下线与新版本插入必须同事务——原实现两步各自提交，插入失败
        // （如唯一索引 (tenant_id, flow_code, version) 冲突）会留下"无 latest"的定义
        // 仍在服务（新建实例取不到最新版）。
        // b564：只允许发布「当前最新已发布版」或「尚无已发布版时的最新草稿」：
        // - 历史版本 flow_id（或某 code 已有 latest 后的旧草稿）直接调用时，旧实现拿
        //   version+1 插新行，必然撞唯一索引抛 500；现在按业务语义 400 拦截。
        // - 认领可发布行走条件写并校验影响行数：latest 用 is_latest='1' 条件降级；
        //   草稿用 update_time 快照 CAS 认领，并发 publish 只有一个赢家，其余 409 且不写审计。
        let txn = self
            .db
            .begin()
            .await
            .map_err(|e| ServiceError::internal("开启事务失败").with_source(e))?;
        if m.is_latest == "1" {
            let old = FlowDefEntity::find()
                .filter(FlowDefColumn::FlowId.eq(m.flow_id))
                .filter(FlowDefColumn::IsLatest.eq("1"))
                .filter(FlowDefColumn::DelFlag.eq("0"))
                .one(&txn)
                .await?
                .ok_or_else(|| ServiceError::conflict(&crate::tr!("error.flow.def_conflict")))?;
            let mut old_am: FlowDefActiveModel = old.clone().into();
            old_am.is_latest = Set("0".to_string());
            old_am.update_time = Set(Some(now));
            let demoted = FlowDefEntity::update_many()
                .set(old_am)
                .filter(FlowDefColumn::FlowId.eq(old.flow_id))
                .filter(FlowDefColumn::IsLatest.eq("1"))
                .filter(FlowDefColumn::DelFlag.eq("0"))
                .exec(&txn)
                .await?;
            if demoted.rows_affected != 1 {
                return Err(ServiceError::conflict(&crate::tr!(
                    "error.flow.def_conflict"
                )));
            }
        } else if m.status == "0" {
            let has_latest = FlowDefEntity::find()
                .filter(FlowDefColumn::TenantId.eq(m.tenant_id))
                .filter(FlowDefColumn::FlowCode.eq(m.flow_code.as_str()))
                .filter(FlowDefColumn::DelFlag.eq("0"))
                .filter(FlowDefColumn::IsLatest.eq("1"))
                .one(&txn)
                .await?
                .is_some();
            if has_latest {
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.flow.def_not_latest"
                )));
            }
            let mut claim = FlowDefEntity::update_many()
                .col_expr(
                    FlowDefColumn::UpdateTime,
                    sea_orm::sea_query::Expr::value(now),
                )
                .col_expr(
                    FlowDefColumn::UpdateBy,
                    sea_orm::sea_query::Expr::value(Some(operator.to_string())),
                )
                .filter(FlowDefColumn::FlowId.eq(m.flow_id))
                .filter(FlowDefColumn::DelFlag.eq("0"))
                .filter(FlowDefColumn::Status.eq("0"))
                .filter(FlowDefColumn::IsLatest.eq("0"));
            claim = match m.update_time {
                Some(t) => claim.filter(FlowDefColumn::UpdateTime.eq(t)),
                None => claim.filter(FlowDefColumn::UpdateTime.is_null()),
            };
            let claimed = claim.exec(&txn).await?;
            if claimed.rows_affected != 1 {
                return Err(ServiceError::conflict(&crate::tr!(
                    "error.flow.def_conflict"
                )));
            }
        } else {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.flow.def_not_latest"
            )));
        }
        // 新版本行（从当前行复制图）
        let am = FlowDefActiveModel {
            tenant_id: Set(m.tenant_id),
            flow_code: Set(m.flow_code.clone()),
            flow_name: Set(m.flow_name.clone()),
            graph_json: Set(m.graph_json.clone()),
            version: Set(new_version),
            is_latest: Set("1".to_string()),
            status: Set("1".to_string()),
            create_by: Set(Some(operator.to_string())),
            create_time: Set(Some(now)),
            update_by: Set(Some(operator.to_string())),
            update_time: Set(Some(now)),
            remark: Set(m.remark.clone()),
            del_flag: Set(Some("0".to_string())),
            ..Default::default()
        };
        let inserted = FlowDefEntity::insert(am).exec_with_returning(&txn).await?;
        // b473：发布 = 生成新的生效版本（谁能发起/按哪条图审批），与审计同事务。
        let after_snapshot =
            crate::common::audit_snapshot::snapshot_or_null(&inserted, "flow_definition_publish");
        crate::service::sys_audit_change_service::record_change(
            &txn,
            "flow_definition",
            &inserted.flow_id.to_string(),
            crate::service::sys_audit_change_service::ACTION_INSERT,
            None,
            Some(after_snapshot),
            crate::service::sys_audit_change_service::resolve_operator(&txn, None, Some(operator))
                .await,
        )
        .await?;
        txn.commit()
            .await
            .map_err(|e| ServiceError::internal("提交事务失败").with_source(e))?;
        Ok(FlowDefPublishVo {
            flow_id: inserted.flow_id,
            version: inserted.version,
        })
    }

    /// 删除（软删；已发布版本同样可删——实例按 version 快照推进不受影响）
    pub async fn remove(
        &self,
        flow_ids: Vec<i64>,
        operator: &str,
        operator_tid: i64,
    ) -> Result<(), ServiceError> {
        self.ensure_designer_write(operator_tid).await?;
        if flow_ids.is_empty() {
            return Ok(());
        }
        // b342：去重保序（`?ids=3,3` 是合法幂等入参）+ 整体存在性判定（下面事务内判）。
        // 原形状逐条 `by_id.remove` 只处理存在的 ⇒ 缺失 id 静默跳过（"勾 3 条删 3 条"
        // 实际只删 2 条），而流程定义是**配置**，缺行必须点名。
        let flow_ids = crate::common::batch_ids::dedupe_preserving_order(&flow_ids);
        // B-1：批量软删收敛进单事务——逐条 update 无事务时，中途失败会留下
        // "部分流程已软删、部分未删"的不一致（调用方无法感知已生效的条目）。
        // b71 N+1 治理（与 `report_dataset_service::remove_dataset` 同族收散点，原为该批遗漏项）：
        // 循环逐条 find_by_id + update（2N 次往返）收敛为事务内一次 is_in 批查 +
        // 按入参顺序逐条 ensure_access（越权报错顺序不变）+ 单条批量 UPDATE。
        let txn = self
            .db
            .begin()
            .await
            .map_err(|e| ServiceError::internal("开启事务失败").with_source(e))?;
        let rows = FlowDefEntity::find()
            .filter(FlowDefColumn::FlowId.is_in(flow_ids.clone()))
            .filter(FlowDefColumn::DelFlag.eq("0"))
            .all(&txn)
            .await?;
        // b342：整体存在性判定（`del_flag='0'` 过滤 ⇒ 已软删也视为不存在）。
        // 必须在 `rows` 被 move 进 `by_id` 之前判，也必须在任何写之前。
        if rows.len() != flow_ids.len() {
            return Err(ServiceError::not_found(&crate::tr!(
                "error.flow.def_not_found"
            )));
        }
        let mut by_id: HashMap<i64, FlowDefinitionModel> =
            rows.into_iter().map(|m| (m.flow_id, m)).collect();
        // 软删行的 `flow_code` 必须改名释放 `uq_flow_def_code_ver (tenant_id, flow_code, version)`：
        // 唯一索引不看 `del_flag`，而 `add()` 的查重只看 del_flag='0' ⇒ 删光某个 code 后
        // 再建同名会撞索引报 500「数据重复」，管理端又看不到占用它的行（死路）。
        // 每行的新值各不相同（含 id），无法用一条 UPDATE 批量设置。
        // b473：before 快照取**改名前的原始行**——改名后 flow_code 已释放成
        // `xxx_deleted_<id>`，复盘时认不出删的是哪条流程。
        let mut deletable: Vec<(i64, String, FlowDefinitionModel)> = Vec::new();
        for fid in flow_ids {
            if let Some(m) = by_id.remove(&fid) {
                self.ensure_access(&m, operator_tid)?;
                let freed = crate::common::soft_delete_key::freed_key(&m.flow_code, fid, 64);
                deletable.push((fid, freed, m));
            }
        }
        if !deletable.is_empty() {
            let now = crate::common::datetime::now_naive();
            for (fid, freed, original) in deletable {
                let before_snapshot = crate::common::audit_snapshot::snapshot_or_null(
                    &original,
                    "flow_definition_remove_before",
                );
                let removed = FlowDefEntity::update_many()
                    .col_expr(
                        FlowDefColumn::DelFlag,
                        // b428 核实：本表软删写 `"1"`，与 `sys_*` 表的 `"2"` **不同**，
                        // 且是**既有事实**不是笔误——全仓读侧一律 `DelFlag.eq("0")`
                        // （非 `"0"` 即已删），两种写法功能等价；`residue-cleanup.mjs`
                        // 的 flow 步骤也按 `del_flag=1` 写。
                        // 不要"统一"成 `"2"`：存量已删行（`'1'`）会在"按 `'2'` 判删"的
                        // 新读法下复活。细节与三处联动清单见 `entity/flow_definition.rs`
                        // 的 `del_flag` 文档注释。
                        sea_orm::sea_query::Expr::value(Some("1".to_string())),
                    )
                    .col_expr(
                        FlowDefColumn::FlowCode,
                        sea_orm::sea_query::Expr::value(freed),
                    )
                    .col_expr(
                        FlowDefColumn::UpdateBy,
                        sea_orm::sea_query::Expr::value(Some(operator.to_string())),
                    )
                    .col_expr(
                        FlowDefColumn::UpdateTime,
                        sea_orm::sea_query::Expr::value(now),
                    )
                    .filter(FlowDefColumn::FlowId.eq(fid))
                    // b564：并发删除时第二请求可能也通过了事务前的存在性检查；
                    // 条件限定存活行并校验影响行数，落空回滚本批全部改名/审计，返回 404。
                    .filter(FlowDefColumn::DelFlag.eq("0"))
                    .exec(&txn)
                    .await?;
                if removed.rows_affected != 1 {
                    return Err(ServiceError::not_found(&crate::tr!(
                        "error.flow.def_not_found"
                    )));
                }
                // 改后快照（del_flag='1' + 改名后的 code）：与 before 的差集即"删掉了哪条"。
                let after_snapshot = FlowDefEntity::find_by_id(fid).one(&txn).await?.map(|m| {
                    crate::common::audit_snapshot::snapshot_or_null(
                        &m,
                        "flow_definition_remove_after",
                    )
                });
                crate::service::sys_audit_change_service::record_change(
                    &txn,
                    "flow_definition",
                    &fid.to_string(),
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

#[cfg(test)]
mod tests {
    use super::*;

    /// b350 形状锁：`edit` 编辑口必须走 update_time CAS。
    ///
    /// 立案：编辑是「读行 → published-immutable 校验 → 落库」，与 `publish`（事务内置
    /// 旧行 is_latest='0' + update_time=now 再插新版本行）竞态时，校验基于陈旧快照、
    /// 落库会改写**已下线历史行**的图定义（实例按 version 快照推进读到的不再是发布时点
    /// 内容）。CAS 判据 = 快照 update_time；publish 必然改写旧行 update_time ⇒ 编辑落库
    /// 落空 → 409。变异实证：改回无条件单行写（`am.update(&self.db)`）⇒ 本锁红。
    #[test]
    fn edit_uses_update_time_cas_against_publish_race() {
        let src = include_str!("flow_definition_service.rs");
        let start = src.find("pub async fn edit(").expect("edit 必须存在");
        let end = src[start..]
            .find("pub async fn publish(")
            .expect("edit 与 publish 的边界必须存在")
            + start;
        let body = &src[start..end];
        assert!(
            body.contains("let snapshot_update_time = m.update_time;"),
            "编辑必须先留 update_time 快照（CAS 判据）"
        );
        assert!(
            body.contains("FlowDefEntity::update_many()") && body.contains(".set(am)"),
            "落库必须走 update_many + 快照比对（无条件单行写挡不住发布竞态）"
        );
        assert!(
            body.contains("UpdateTime.eq(t)") && body.contains("UpdateTime.is_null()"),
            "快照比对必须双形态：有值 eq、存量 NULL 用 IS NULL（`= NULL` 恒假）"
        );
        assert!(
            body.contains("DelFlag.eq(\"0\")"),
            "WHERE 必须带 del_flag='0'（软删后的行不可被编辑复活/改写）"
        );
        assert!(
            body.contains("rows_affected == 0") && body.contains("ServiceError::conflict"),
            "落库落空必须 409 conflict（可归因的并发冲突，不是静默成功）"
        );
        assert!(
            !body.contains("am.update(&self.db)"),
            "禁回退：无条件单行写（am.update）在发布竞态下改写历史行"
        );
    }

    /// b564 形状锁：发布必须拒绝非最新版本，且认领最新版本要走带条件的更新并验影响行数；
    /// 删除必须只更新存活行并在影响行数不足时 404 回滚。
    #[test]
    fn publish_and_remove_guard_stale_and_concurrent_writes() {
        let src = include_str!("flow_definition_service.rs");
        let pub_at = src.find("pub async fn publish(").expect("publish 必须存在");
        let pub_end = src[pub_at..]
            .find("pub async fn remove(")
            .expect("publish 与 remove 边界必须存在")
            + pub_at;
        let pub_body = &src[pub_at..pub_end];
        assert!(
            pub_body.contains("m.is_latest == \"1\"")
                && pub_body.contains("m.status == \"0\"")
                && pub_body.contains("has_latest")
                && pub_body.contains("error.flow.def_not_latest"),
            "历史版本/已有 latest 的旧草稿必须 400 拦截，不能拿旧 version+1 撞唯一索引报 500"
        );
        assert!(
            pub_body.contains("m.update_time")
                && pub_body.contains("claim.exec(&txn)")
                && pub_body.contains("claimed.rows_affected != 1"),
            "草稿认领必须带 update_time 快照 CAS + 影响行数校验，防并发双发布"
        );
        assert!(
            pub_body.contains("IsLatest.eq(\"1\")")
                && pub_body.contains("demoted.rows_affected != 1")
                && pub_body.contains("error.flow.def_conflict"),
            "认领最新已发布版必须带 is_latest='1' 条件 + 影响行数校验，落空 409"
        );
        assert!(
            !pub_body.contains("old_am.update(&txn)"),
            "禁回退：按主键无条件 update 会覆盖并发发布的 is_latest"
        );
        let rem_at = src.find("pub async fn remove(").expect("remove 必须存在");
        let rem_end = src[rem_at..]
            .find("#[cfg(test)]")
            .expect("remove 与测试模块边界必须存在")
            + rem_at;
        let rem_body = &src[rem_at..rem_end];
        assert!(
            rem_body.contains("removed.rows_affected != 1")
                && rem_body.contains("error.flow.def_not_found"),
            "删除影响行数不足必须 404 回滚，不得写第二条 DELETE 审计"
        );
    }

    /// b564 真迁移库回归：发布 v2 后再用旧 v1 的 flow_id 直接调用发布，
    /// 必须 400 且库内仍只有 v1/v2 两行、v2 保持 latest。
    #[tokio::test]
    async fn publish_rejects_history_revision_and_keeps_latest() {
        use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let svc = FlowDefinitionService::new(db.clone());
        let graph = r#"{
            "nodes": [
                {"id":"start","type":"start"},
                {"id":"a1","type":"approve","name":"主管审批","assignees":["dept_leader"],"quorum":"any"},
                {"id":"end","type":"end"}
            ],
            "edges": [
                {"from":"start","to":"a1"},
                {"from":"a1","to":"end"}
            ]
        }"#;
        let v1 = svc
            .add(
                FlowDefUpsertDto {
                    flow_id: None,
                    flow_code: "b564_flow".into(),
                    flow_name: "v1".into(),
                    graph_json: graph.into(),
                    remark: None,
                },
                "tester",
                0,
            )
            .await
            .expect("新增草稿");
        let published = svc.publish(v1.flow_id, "tester", 0).await.expect("发布 v2");
        assert_eq!(published.version, 2);
        let err = svc
            .publish(v1.flow_id, "tester", 0)
            .await
            .expect_err("历史版本不可再发布");
        assert_eq!(err.code, 400, "历史版本发布应为 400 而非唯一索引 500");
        let v3 = svc
            .publish(published.flow_id, "tester", 0)
            .await
            .expect("最新已发布版可继续发布下一版本");
        assert_eq!(v3.version, 3, "v2 发布后应产生 v3");
        let rows = FlowDefEntity::find()
            .filter(FlowDefColumn::TenantId.eq(0))
            .filter(FlowDefColumn::FlowCode.eq("b564_flow"))
            .all(&db)
            .await
            .expect("回查流程定义");
        assert_eq!(rows.len(), 3, "被拒绝的发布不得插入新版本");
        let v3_row = rows
            .iter()
            .find(|r| r.flow_id == v3.flow_id)
            .expect("v3 必须存在");
        assert_eq!(v3_row.is_latest, "1", "v3 必须保持最新版本");
        assert_eq!(v3_row.status, "1", "v3 必须保持已发布状态");
        let v2_row = rows
            .iter()
            .find(|r| r.flow_id == published.flow_id)
            .expect("v2 必须存在");
        assert_eq!(v2_row.is_latest, "0", "v2 应降级为历史版本");
        let v1_row = rows
            .iter()
            .find(|r| r.flow_id == v1.flow_id)
            .expect("v1 必须存在");
        assert_eq!(v1_row.is_latest, "0", "v1 必须保持历史草稿");
        assert_eq!(v1_row.status, "0", "v1 必须保持草稿状态");
    }
}
