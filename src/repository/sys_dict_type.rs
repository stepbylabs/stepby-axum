// stepby-axum/src/repository/sys_dict_type.rs
//! sys_dict_type 数据访问层（字典类型表）
//!
//! 继承 BaseRepository 通用 CRUD，扩展字典类型特有查询：
//! - 按 dict_type 查询（唯一约束）
//! - 软删除过滤（del_flag = '0'）
//! - 软删除操作（del_flag = '2'）

use chrono::NaiveDateTime;
use sea_orm::sea_query::Expr;
use sea_orm::*;

use crate::common::like_contains;
use crate::common::sort::SortOrder;
use crate::entity::sys_dict_type::{ActiveModel, Column, Entity as SysDictType, Model};
use crate::repository::base::BaseRepository;

/// 字典类型 Repository
#[derive(Clone)]
pub struct SysDictTypeRepository {
    base: BaseRepository<SysDictType>,
}

impl SysDictTypeRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self {
            base: BaseRepository::new(db),
        }
    }

    pub fn base(&self) -> &BaseRepository<SysDictType> {
        &self.base
    }

    /// 按 (tenant_id, dict_type) 查询单行（复合唯一域 `uk_sys_dict_type_tenant`）。
    ///
    /// 用于精确定位某一层（平台 `tenant_id=0` 或某租户）的字典类型。
    pub async fn find_by_tenant_dict_type(
        &self,
        tenant_id: i64,
        dict_type: &str,
    ) -> Result<Option<Model>, DbErr> {
        SysDictType::find()
            .filter(Column::TenantId.eq(tenant_id))
            .filter(Column::DictType.eq(dict_type))
            .filter(crate::common::alive::del_flag_alive_condition(
                Column::DelFlag,
            ))
            .one(self.base.db())
            .await
    }

    /// 按 dict_type 查询平台行（`tenant_id = 0`）——平台层类型查询入口。
    pub async fn find_platform_by_dict_type(
        &self,
        dict_type: &str,
    ) -> Result<Option<Model>, DbErr> {
        self.find_by_tenant_dict_type(0, dict_type).await
    }

    /// **生效类型查询**：租户自建类型（`tenant_id = tid`）优先，无则回落平台类型（`tenant_id = 0`）。
    ///
    /// - `tenant_scope = None / Some(0)`：只读平台层；
    /// - `tenant_scope = Some(tid)`（tid≠0）：`tenant_id IN (0, tid)`，按 tenant_id 降序取首行。
    ///
    /// 这是 dict_type 的**唯一**按名生效读取入口，不存在"只按 dict_type 查、无租户条件"的路径。
    pub async fn find_effective_by_dict_type(
        &self,
        dict_type: &str,
        tenant_scope: Option<i64>,
    ) -> Result<Option<Model>, DbErr> {
        match tenant_scope.filter(|t| *t != 0) {
            Some(tid) => {
                SysDictType::find()
                    .filter(Column::DictType.eq(dict_type))
                    .filter(Column::TenantId.is_in([0i64, tid]))
                    .filter(crate::common::alive::del_flag_alive_condition(
                        Column::DelFlag,
                    ))
                    .order_by_desc(Column::TenantId)
                    .one(self.base.db())
                    .await
            }
            None => self.find_platform_by_dict_type(dict_type).await,
        }
    }

    /// 查询未删除字典类型（`del_flag = '0'`）。
    ///
    /// 多租户：`tenant_scope = Some(tid)` → 本租户自建类型 + 平台类型（`tenant_id IN (0, tid)`）；
    /// `None`（平台操作者）→ 全量不过滤。
    ///
    /// b474：加 EXPORT_MAX_ROWS 上限——本函数是无分页无过滤的全量读
    /// （`get_all_dict_types` 前端下拉入口），sys_config 同族修复（find_effective_all）
    /// 的横向；sys_config 为小表（运维元数据）的论证同样适用于字典类型。
    pub async fn find_active_all(&self, tenant_scope: Option<i64>) -> Result<Vec<Model>, DbErr> {
        let mut query = SysDictType::find().filter(crate::common::alive::del_flag_alive_condition(
            Column::DelFlag,
        ));
        if let Some(tid) = tenant_scope {
            query = query.filter(Column::TenantId.is_in([0i64, tid]));
        }
        query
            .limit(crate::common::page::EXPORT_MAX_ROWS)
            .all(self.base.db())
            .await
    }

    /// 按归属层 + dict_type 集合批量查询未删除字典类型（b637：导入预取）。
    ///
    /// 按 400 个一组分片，避免 SQLite 等方言的绑定参数上限；调用方不传空集合。
    pub async fn find_active_by_tenant_types(
        &self,
        tenant_id: i64,
        dict_types: &[String],
    ) -> Result<Vec<Model>, DbErr> {
        if dict_types.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for chunk in dict_types.chunks(400) {
            let rows = SysDictType::find()
                .filter(Column::TenantId.eq(tenant_id))
                .filter(Column::DictType.is_in(chunk.to_vec()))
                .filter(crate::common::alive::del_flag_alive_condition(
                    Column::DelFlag,
                ))
                .all(self.base.db())
                .await?;
            out.extend(rows);
        }
        Ok(out)
    }

    /// 软删除字典类型
    pub async fn soft_delete(&self, dict_id: i64) -> Result<UpdateResult, DbErr> {
        SysDictType::update_many()
            .col_expr(Column::DelFlag, Expr::value("2"))
            .filter(Column::DictId.eq(dict_id))
            .col_expr(
                Column::UpdateTime,
                crate::common::soft_delete_time::deleted_at_expr(),
            )
            .exec(self.base.db())
            .await
    }

    /// 插入字典类型
    pub async fn insert(&self, model: ActiveModel) -> Result<Model, DbErr> {
        self.base.insert(model).await
    }

    /// 更新字典类型
    pub async fn update(&self, model: ActiveModel) -> Result<Model, DbErr> {
        self.base.update(model).await
    }

    /// 按 dict_id 查询未删除字典类型
    pub async fn find_active_by_id(&self, dict_id: i64) -> Result<Option<Model>, DbErr> {
        self.find_active_by_id_conn(self.base.db(), dict_id).await
    }

    /// [`Self::find_active_by_id`] 的事务内版本（供 CAS 落空回读存活 / 成功回读）
    pub async fn find_active_by_id_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        dict_id: i64,
    ) -> Result<Option<Model>, DbErr> {
        SysDictType::find()
            .filter(Column::DictId.eq(dict_id))
            .filter(crate::common::alive::del_flag_alive_condition(
                Column::DelFlag,
            ))
            .one(conn)
            .await
    }

    /// 按 dict_id 列表批量查询未删除字典类型（单次 SELECT，替代循环 N 次）
    pub async fn find_active_by_ids(&self, dict_ids: &[i64]) -> Result<Vec<Model>, DbErr> {
        self.find_active_by_ids_conn(self.base.db(), dict_ids).await
    }

    /// [`Self::find_active_by_ids`] 的事务内版本（供删除事务内统一读取/校验）
    pub async fn find_active_by_ids_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        dict_ids: &[i64],
    ) -> Result<Vec<Model>, DbErr> {
        if dict_ids.is_empty() {
            return Ok(Vec::new());
        }
        SysDictType::find()
            .filter(Column::DictId.is_in(dict_ids.to_vec()))
            .filter(crate::common::alive::del_flag_alive_condition(
                Column::DelFlag,
            ))
            .all(conn)
            .await
    }

    /// 多条件分页查询（dict_name 模糊，dict_type 模糊，status 精确，时间范围）
    ///
    /// 多租户：`tenant_scope = Some(tid)` → 本租户自建类型 + 平台类型（`tenant_id IN (0, tid)`）；
    /// `None`（平台操作者）→ 全量不过滤。
    ///
    /// `sort`：动态排序（方案 B，白名单已在 service 层解析为 `SortOrder`）；
    /// `None` 时回退默认 `dict_id ASC`（原稳定排序语义不变）。
    #[allow(clippy::too_many_arguments)]
    pub async fn find_page_filtered(
        &self,
        offset: u64,
        limit: u64,
        tenant_scope: Option<i64>,
        dict_name: Option<&str>,
        dict_type: Option<&str>,
        status: Option<&str>,
        begin_time: Option<NaiveDateTime>,
        end_time: Option<NaiveDateTime>,
        sort: Option<SortOrder<Column>>,
    ) -> Result<(Vec<Model>, u64), DbErr> {
        let mut query = SysDictType::find().filter(crate::common::alive::del_flag_alive_condition(
            Column::DelFlag,
        ));
        if let Some(tid) = tenant_scope {
            query = query.filter(Column::TenantId.is_in([0i64, tid]));
        }
        if let Some(name) = dict_name {
            query = query.filter(Column::DictName.like(like_contains(name)));
        }
        if let Some(dt) = dict_type {
            query = query.filter(Column::DictType.like(like_contains(dt)));
        }
        if let Some(st) = status {
            query = query.filter(Column::Status.eq(st));
        }
        if let Some(begin) = begin_time {
            query = query.filter(Column::CreateTime.gte(begin));
        }
        if let Some(end) = end_time {
            query = query.filter(Column::CreateTime.lte(end));
        }
        // 稳定排序，防翻页重复/漏行；动态排序（白名单已解析）或默认 dict_id ASC
        match sort {
            Some(s) => query = query.order_by(s.column, s.dir).order_by_asc(Column::DictId),
            None => query = query.order_by_asc(Column::DictId),
        }

        let total = query.clone().count(self.base.db()).await?;
        let rows = query
            .offset(offset)
            .limit(limit)
            .all(self.base.db())
            .await?;
        Ok((rows, total))
    }

    /// 软删除字典类型（事务上下文；b572 加存活过滤，重复删除不再命中已删行改写删除时刻）
    pub async fn soft_delete_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        dict_id: i64,
    ) -> Result<UpdateResult, DbErr> {
        SysDictType::update_many()
            .col_expr(Column::DelFlag, Expr::value("2"))
            .filter(Column::DictId.eq(dict_id))
            .filter(crate::common::alive::del_flag_alive_condition(
                Column::DelFlag,
            ))
            .col_expr(
                Column::UpdateTime,
                crate::common::soft_delete_time::deleted_at_expr(),
            )
            .exec(conn)
            .await
    }

    /// 软删除字典类型并重命名 dict_type（REGRESS-003：释放唯一索引 uk_sys_dict_type）
    ///
    /// 软删除记录仍占用 dict_type 唯一索引，导致无法重新创建同 dict_type。
    /// 在同一 UPDATE 中将 dict_type 改为 `{original}_deleted_{dict_id}`，避免冲突。
    pub async fn soft_delete_with_rename_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        dict_id: i64,
        new_dict_type: String,
    ) -> Result<UpdateResult, DbErr> {
        SysDictType::update_many()
            .col_expr(Column::DelFlag, Expr::value("2"))
            .col_expr(Column::DictType, Expr::value(new_dict_type))
            .filter(Column::DictId.eq(dict_id))
            // b572：只允许存活行完成一次软删；返回 rows_affected 供调用方校验，
            // 并发/重复删除命中 0 行时不再改写删除时刻与重命名。
            .filter(crate::common::alive::del_flag_alive_condition(
                Column::DelFlag,
            ))
            .col_expr(
                Column::UpdateTime,
                crate::common::soft_delete_time::deleted_at_expr(),
            )
            .exec(conn)
            .await
    }
}
