// stepby-axum/src/repository/sys_dict_data.rs
//! sys_dict_data 数据访问层（字典数据表）
//!
//! 继承 BaseRepository 通用 CRUD，扩展字典数据特有查询：
//! - 按 dict_type 查询所有字典数据（前端字典下拉用）
//! - 软删除过滤（del_flag = '0'）
//! - 软删除操作（del_flag = '2'）

use sea_orm::sea_query::Expr;
use sea_orm::*;

use crate::common::like_contains;
use crate::common::sort::SortOrder;
use crate::entity::sys_dict_data::{ActiveModel, Column, Entity as SysDictData, Model};
use crate::repository::base::BaseRepository;

/// 字典数据 Repository
#[derive(Clone)]
pub struct SysDictDataRepository {
    base: BaseRepository<SysDictData>,
}

impl SysDictDataRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self {
            base: BaseRepository::new(db),
        }
    }

    pub fn base(&self) -> &BaseRepository<SysDictData> {
        &self.base
    }

    /// 按归属层 + dict_type 集合批量查询未删除字典数据（b637：导入预取）。
    ///
    /// 按 400 个类型一组分片，避免 SQLite 等方言的绑定参数上限；调用方不传空集合。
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
            let rows = SysDictData::find()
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

    /// 按 (tenant_id, dict_type) 查询未删除字典数据（指定归属层）。
    ///
    /// 多租户：字典数据按**类型归属层**隔离——平台类型的数据 `tenant_id=0`，
    /// 租户自建类型的数据 `tenant_id=租户 ID`，不存在跨层混读。
    pub async fn find_by_tenant_dict_type(
        &self,
        tenant_id: i64,
        dict_type: &str,
    ) -> Result<Vec<Model>, DbErr> {
        SysDictData::find()
            .filter(Column::TenantId.eq(tenant_id))
            .filter(Column::DictType.eq(dict_type))
            .filter(crate::common::alive::del_flag_alive_condition(
                Column::DelFlag,
            ))
            .all(self.base.db())
            .await
    }

    /// 软删除字典数据
    pub async fn soft_delete(&self, dict_code: i64) -> Result<UpdateResult, DbErr> {
        SysDictData::update_many()
            .col_expr(Column::DelFlag, Expr::value("2"))
            .filter(Column::DictCode.eq(dict_code))
            .col_expr(
                Column::UpdateTime,
                crate::common::soft_delete_time::deleted_at_expr(),
            )
            .exec(self.base.db())
            .await
    }

    /// 按 dict_code 列表批量软删除字典数据（单次 UPDATE，替代循环 N 次）
    pub async fn soft_delete_many(&self, dict_codes: Vec<i64>) -> Result<UpdateResult, DbErr> {
        if dict_codes.is_empty() {
            return Ok(UpdateResult::default());
        }
        SysDictData::update_many()
            .col_expr(Column::DelFlag, Expr::value("2"))
            .filter(Column::DictCode.is_in(dict_codes))
            .col_expr(
                Column::UpdateTime,
                crate::common::soft_delete_time::deleted_at_expr(),
            )
            .exec(self.base.db())
            .await
    }

    /// 按 dict_code 列表批量软删除字典数据（事务上下文，与审计留痕同事务）
    pub async fn soft_delete_many_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        dict_codes: Vec<i64>,
    ) -> Result<UpdateResult, DbErr> {
        if dict_codes.is_empty() {
            return Ok(UpdateResult::default());
        }
        SysDictData::update_many()
            .col_expr(Column::DelFlag, Expr::value("2"))
            .filter(Column::DictCode.is_in(dict_codes))
            // b572：只对存活行生效；调用方校验 rows_affected 以拦截并发双删重复审计。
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

    /// 插入字典数据
    pub async fn insert(&self, model: ActiveModel) -> Result<Model, DbErr> {
        self.base.insert(model).await
    }

    /// 更新字典数据
    pub async fn update(&self, model: ActiveModel) -> Result<Model, DbErr> {
        self.base.update(model).await
    }

    /// 按 dict_code 查询未删除字典数据
    pub async fn find_active_by_id(&self, dict_code: i64) -> Result<Option<Model>, DbErr> {
        self.find_active_by_id_conn(self.base.db(), dict_code).await
    }

    /// [`Self::find_active_by_id`] 的事务内版本（供 CAS 落空回读存活 / 成功回读）
    pub async fn find_active_by_id_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        dict_code: i64,
    ) -> Result<Option<Model>, DbErr> {
        SysDictData::find()
            .filter(Column::DictCode.eq(dict_code))
            .filter(crate::common::alive::del_flag_alive_condition(
                Column::DelFlag,
            ))
            .one(conn)
            .await
    }

    /// 按 dict_code 列表批量查询未删除字典数据（单次 SELECT，替代循环 N 次）
    pub async fn find_active_by_ids(&self, dict_codes: &[i64]) -> Result<Vec<Model>, DbErr> {
        self.find_active_by_ids_conn(self.base.db(), dict_codes)
            .await
    }

    /// [`Self::find_active_by_ids`] 的事务内版本（供删除事务内统一读取/校验）
    pub async fn find_active_by_ids_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        dict_codes: &[i64],
    ) -> Result<Vec<Model>, DbErr> {
        if dict_codes.is_empty() {
            return Ok(Vec::new());
        }
        SysDictData::find()
            .filter(Column::DictCode.is_in(dict_codes.to_vec()))
            .filter(crate::common::alive::del_flag_alive_condition(
                Column::DelFlag,
            ))
            .all(conn)
            .await
    }

    /// 按 dict_type 查询正常状态字典数据（指定归属层，status='0'，按 dict_sort 排序）
    ///
    /// 多租户：`tenant_id` 为**类型归属层**（平台类型=0 / 租户自建类型=租户 ID），
    /// 由调用方先解析生效类型的归属层再传入，避免跨层混读。
    ///
    /// b474：加 EXPORT_MAX_ROWS 上限——本函数是 `load_dict_data_layer` 的 DB 回源
    /// （结果整体进 Redis 缓存，前端 select 全量消费），无分页无租户内过滤；
    /// 单类型行数失控时缓存值与响应体同步膨胀。上限对齐 find_effective_all 同批修复。
    pub async fn find_active_by_dict_type_in_tenant(
        &self,
        tenant_id: i64,
        dict_type: &str,
    ) -> Result<Vec<Model>, DbErr> {
        SysDictData::find()
            .filter(Column::TenantId.eq(tenant_id))
            .filter(Column::DictType.eq(dict_type))
            .filter(crate::common::alive::del_flag_alive_condition(
                Column::DelFlag,
            ))
            .filter(Column::Status.eq("0"))
            .order_by_asc(Column::DictSort)
            .limit(crate::common::page::EXPORT_MAX_ROWS)
            .all(self.base.db())
            .await
    }

    /// 多条件分页查询（dict_type 精确，dict_label 模糊，status 精确）
    ///
    /// 多租户：`tenant_scope = Some(tid)` → `tenant_id IN (0, tid)`（平台类型数据 + 本租户自建类型数据）；
    /// `None`（平台操作者）→ 全量不过滤。
    ///
    /// `sort`：动态排序（方案 B，白名单已在 service 层解析为 `SortOrder`）；
    /// `None` 时回退默认 `dict_sort ASC`（原排序语义不变）。
    pub async fn find_page_filtered(
        &self,
        offset: u64,
        limit: u64,
        tenant_scope: Option<i64>,
        dict_type: Option<&str>,
        dict_label: Option<&str>,
        status: Option<&str>,
        sort: Option<SortOrder<Column>>,
    ) -> Result<(Vec<Model>, u64), DbErr> {
        let mut query = SysDictData::find().filter(crate::common::alive::del_flag_alive_condition(
            Column::DelFlag,
        ));
        if let Some(tid) = tenant_scope {
            query = query.filter(Column::TenantId.is_in([0i64, tid]));
        }
        if let Some(dt) = dict_type {
            query = query.filter(Column::DictType.eq(dt));
        }
        if let Some(label) = dict_label {
            query = query.filter(Column::DictLabel.like(like_contains(label)));
        }
        if let Some(st) = status {
            query = query.filter(Column::Status.eq(st));
        }

        let total = query.clone().count(self.base.db()).await?;
        // b283 稳定分页：dict_sort 非唯一（同字典内并列很常见）⇒ 主键兜底保证全序唯一，
        // 否则翻页会重复/漏行（同一 dict_type 下条目越多越明显）。
        let rows = match sort {
            Some(s) => query
                .order_by(s.column, s.dir)
                .order_by_desc(Column::DictCode),
            None => query
                .order_by_asc(Column::DictSort)
                .order_by_desc(Column::DictCode),
        }
        .offset(offset)
        .limit(limit)
        .all(self.base.db())
        .await?;
        Ok((rows, total))
    }

    /// 软删除字典数据（事务上下文）
    pub async fn soft_delete_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        dict_code: i64,
    ) -> Result<UpdateResult, DbErr> {
        SysDictData::update_many()
            .col_expr(Column::DelFlag, Expr::value("2"))
            .filter(Column::DictCode.eq(dict_code))
            .col_expr(
                Column::UpdateTime,
                crate::common::soft_delete_time::deleted_at_expr(),
            )
            .exec(conn)
            .await
    }

    /// 按 (tenant_id, dict_type) 批量更新字典数据的 dict_type（事务上下文，用于字典类型变更时级联同步）
    ///
    /// 多租户：必须带 `tenant_id` 归属层条件，否则会误改其它租户的同名自建类型数据。
    pub async fn update_dict_type_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        tenant_id: i64,
        old_dict_type: &str,
        new_dict_type: &str,
    ) -> Result<UpdateResult, DbErr> {
        SysDictData::update_many()
            .col_expr(Column::DictType, Expr::value(new_dict_type))
            .filter(Column::TenantId.eq(tenant_id))
            .filter(Column::DictType.eq(old_dict_type))
            .filter(crate::common::alive::del_flag_alive_condition(
                Column::DelFlag,
            ))
            .exec(conn)
            .await
    }

    /// 按 (tenant_id, dict_type) 批量软删除字典数据（事务上下文，用于删除字典类型时级联删除）
    ///
    /// 多租户：同样必须带 `tenant_id` 归属层条件，避免误删其它租户同名类型数据。
    pub async fn soft_delete_by_dict_type_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        tenant_id: i64,
        dict_type: &str,
    ) -> Result<UpdateResult, DbErr> {
        SysDictData::update_many()
            .col_expr(Column::DelFlag, Expr::value("2"))
            .filter(Column::TenantId.eq(tenant_id))
            .filter(Column::DictType.eq(dict_type))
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
