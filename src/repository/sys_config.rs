// stepby-axum/src/repository/sys_config.rs
//! sys_config 数据访问层（参数配置表，物理删除）
//!
//! 继承 BaseRepository 通用 CRUD，扩展参数配置特有查询：
//! - 生效行查询（租户覆盖行优先，回落平台默认行；复合唯一域 `uk_sys_config_tenant_key`）
//! - 租户生效视图（列表/导出：本租户行 + 平台可见行，绝不返回 platform_only）
//! - 多条件分页查询（config_name/config_key 模糊 + config_type 精确 + 时间范围）
//! - 多条件全量查询（导出用，不分页，但受 EXPORT_MAX_ROWS 限制）

use chrono::NaiveDateTime;
use sea_orm::sea_query::OnConflict;
use sea_orm::*;

use crate::common::like_contains;
use crate::common::page::EXPORT_MAX_ROWS;
use crate::common::sort::SortOrder;
use crate::entity::sys_config::{ActiveModel, Column, Entity as SysConfig, Model};
use crate::repository::base::BaseRepository;

/// 平台配置键的原子 upsert 载荷（b584）。
///
/// 把「插新行用完整元数据、撞唯一键只更新值/时间/操作者」这套形状收口到仓库层，
/// 供 `SysConfigService::set_platform_values` 与 `IpLocationService::save_config`
/// 共用，避免两处各写一份 upsert SQL 再次漂移。
pub struct PlatformConfigWrite<'a> {
    pub key: &'a str,
    pub value: &'a str,
    pub name: &'a str,
    pub config_type: &'a str,
    pub operator: &'a str,
    pub remark: Option<&'a str>,
}

/// 参数配置 Repository
#[derive(Clone)]
pub struct SysConfigRepository {
    base: BaseRepository<SysConfig>,
}

impl SysConfigRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self {
            base: BaseRepository::new(db),
        }
    }

    pub fn base(&self) -> &BaseRepository<SysConfig> {
        &self.base
    }

    /// 按 config_id 查询单条参数配置
    pub async fn find_by_id(&self, config_id: i64) -> Result<Option<Model>, DbErr> {
        SysConfig::find_by_id(config_id).one(self.base.db()).await
    }

    /// 按 config_id 查询单条参数配置（指定连接版，供事务内 CAS 落空后回读存活）
    pub async fn find_by_id_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        config_id: i64,
    ) -> Result<Option<Model>, DbErr> {
        SysConfig::find_by_id(config_id).one(conn).await
    }

    /// 按 (tenant_id, config_key) 查询单行（复合唯一域 `uk_sys_config_tenant_key`）。
    ///
    /// 用于租户覆盖层的精确查询：仅返回 `tenant_id = tenant_id` 的行。
    pub async fn find_by_tenant_key(
        &self,
        tenant_id: i64,
        config_key: &str,
    ) -> Result<Option<Model>, DbErr> {
        self.find_by_tenant_key_conn(self.base.db(), tenant_id, config_key)
            .await
    }

    /// 按 (tenant_id, config_key) 查询单行（指定连接版，b284）
    ///
    /// IP 库多键配置的保存改成单事务后，"判存在 + 写"必须与写同连接：SQLite 池
    /// `max_connections = 1`，事务内再取 `self.db` 会自锁。
    pub async fn find_by_tenant_key_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        tenant_id: i64,
        config_key: &str,
    ) -> Result<Option<Model>, DbErr> {
        SysConfig::find()
            .filter(Column::TenantId.eq(tenant_id))
            .filter(Column::ConfigKey.eq(config_key))
            .one(conn)
            .await
    }

    /// 查询某归属层的全部配置行（b639：配置异步导入一次性预取，避免逐行 N+1）。
    pub async fn find_all_by_tenant(&self, tenant_id: i64) -> Result<Vec<Model>, DbErr> {
        SysConfig::find()
            .filter(Column::TenantId.eq(tenant_id))
            .all(self.base.db())
            .await
    }

    /// 按 config_key 查询平台行（`tenant_id = 0`）——平台默认层的唯一事实来源。
    pub async fn find_platform_by_key(&self, config_key: &str) -> Result<Option<Model>, DbErr> {
        self.find_by_tenant_key(0, config_key).await
    }

    /// 按 config_key 查询平台行（指定连接版，b284）
    pub async fn find_platform_by_key_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        config_key: &str,
    ) -> Result<Option<Model>, DbErr> {
        self.find_by_tenant_key_conn(conn, 0, config_key).await
    }

    /// **生效行查询**（读时合并，§27.8）：租户覆盖行（`tenant_id = tid`）优先，
    /// 无覆盖行则回落平台行（`tenant_id = 0`）。
    ///
    /// - `tenant_id = None / Some(0)`：只读平台默认层；
    /// - `tenant_id = Some(tid)`（tid≠0）：`tenant_id IN (0, tid)`，按 tenant_id 降序取首行
    ///   → 租户行优先。`tenant_private` 行天然只在 tid 匹配时可见（查询条件为等值 tid）。
    ///
    /// 这是 config 值的**唯一**生效读取入口，不存在"只按 key 查、无租户条件"的路径。
    pub async fn find_effective_by_key(
        &self,
        config_key: &str,
        tenant_id: Option<i64>,
    ) -> Result<Option<Model>, DbErr> {
        match tenant_id.filter(|t| *t != 0) {
            Some(tid) => {
                SysConfig::find()
                    .filter(Column::ConfigKey.eq(config_key))
                    .filter(Column::TenantId.is_in([0i64, tid]))
                    .order_by_desc(Column::TenantId)
                    .one(self.base.db())
                    .await
            }
            // None / Some(0)：平台默认层
            None => self.find_platform_by_key(config_key).await,
        }
    }

    /// **租户生效视图**（列表 / 导出用，§27.8）：本租户自己的行 + 平台行中
    /// `visible_to_tenant = '1'`（租户可见）的行；同一 key 以本租户行覆盖平台行展示。
    ///
    /// fail-closed：
    /// - **绝不返回** `visible_to_tenant != '1'` 的平台行（含全部 `platform_only` 行）；
    /// - 绝不返回其它租户的行（仅 `tenant_id = tid` 与平台 `tenant_id = 0`）。
    ///
    /// 实现说明：平台行在 SQL 侧以 `config_key NOT IN (SELECT config_key ... 本租户)`
    /// 排除全部被覆盖 key 后再 `limit`，既避免被覆盖平台行占用 50000 名额挤掉
    /// 真正的平台下放行，也避免租户行改名/换类型后按旧值筛选仍命中原平台旧行；
    /// 两个有界查询的结果再在内存中排序合并（sys_config 为小表，运维元数据）。
    ///
    /// `sort`：动态排序（方案 B，白名单已在 service 层解析为 `SortOrder`）。合并后的行集
    /// 无法再走 SQL `ORDER BY`，在内存中按列排序（列覆盖与 service 白名单一致）；
    /// `None` 时保持原 `config_id ASC` 稳定排序。
    #[allow(clippy::too_many_arguments)]
    pub async fn find_effective_all(
        &self,
        tid: i64,
        config_name: Option<&str>,
        config_key: Option<&str>,
        config_type: Option<&str>,
        begin_time: Option<NaiveDateTime>,
        end_time: Option<NaiveDateTime>,
        sort: Option<SortOrder<Column>>,
    ) -> Result<Vec<Model>, DbErr> {
        // 1. 本租户自己的行（全量可见，含 tenant_private）
        // b339：显式 `ORDER BY config_id` —— 合并前的"输入序"必须是确定的，否则
        // `sort_models_by` 的比较器在同值行上保留的是 DB 任意序（PG heap 重排即变），
        // 翻页会出现同值行重复/漏显。
        // b474：两个子查询都必须带 EXPORT_MAX_ROWS 上限——同文件的 find_all_filtered
        // （平台导出分支）有，本函数（租户生效视图，被 find_effective_page 与
        // export_configs 租户分支共用）没有 ⇒ 租户侧全量路径无界，是大表下的 OOM 面。
        let mut own =
            Self::build_filter_query(config_name, config_key, config_type, begin_time, end_time)
                .filter(Column::TenantId.eq(tid))
                .order_by_asc(Column::ConfigId)
                .limit(EXPORT_MAX_ROWS)
                .all(self.base.db())
                .await?;

        // 2. 平台可见行（visible_to_tenant = '1'，已排除 platform_only）。
        // 覆盖判据取「本租户存在的全部 key」（不带筛选条件），并在 SQL 侧排除后再 limit：
        // - 若只按本次 own 命中行过滤，租户行改名/不匹配筛选时平台旧行会借旧值漏出；
        // - 若先 limit 再内存过滤，前 50000 条平台行若都被本租户覆盖，后续真正下放行会被截掉。
        let tenant_keys = SysConfig::find()
            .select_only()
            .column(Column::ConfigKey)
            .filter(Column::TenantId.eq(tid))
            .into_query();
        let platform =
            Self::build_filter_query(config_name, config_key, config_type, begin_time, end_time)
                .filter(Column::TenantId.eq(0))
                .filter(Column::VisibleToTenant.eq("1"))
                .filter(
                    sea_orm::sea_query::Expr::col(Column::ConfigKey).not_in_subquery(tenant_keys),
                )
                .order_by_asc(Column::ConfigId)
                .limit(EXPORT_MAX_ROWS)
                .all(self.base.db())
                .await?;

        // 3. 合并后统一排序（平台行已在 SQL 侧按覆盖 key 排除，不再需要内存去重）
        own.extend(platform);
        match sort {
            Some(s) => Self::sort_models_by(&mut own, s),
            None => own.sort_by_key(|m| m.config_id),
        }
        Ok(own)
    }

    /// 内存排序：租户生效视图为「两查询各自拉取后内存合并」，动态排序在此按列应用。
    ///
    /// 列覆盖与 service 层 `SORTABLE_COLUMNS` 白名单一致（白名单外的列不会传进来，
    /// 通配分支仅防御性保持原序）；`Order::Desc` 时反转比较结果（`Equal` 反转仍为 `Equal`）。
    ///
    /// b339：**每个分支都必须以 `config_id` 作为第二排序键**。`config_type` /
    /// `config_name` / `create_time` 都不是唯一列，单列比较在同值行上返回 `Equal`，
    /// 内存排序保持原序 —— 原序来自 DB（合并前）且不保证跨请求稳定 ⇒ 同一租户在
    /// 第 1 页与第 2 页之间会看到同一行两次、另一行缺失。主键兜底把比较器补成全序。
    fn sort_models_by(rows: &mut [Model], sort: SortOrder<Column>) {
        use std::cmp::Ordering;
        let asc = matches!(sort.dir, Order::Asc);
        rows.sort_by(|a, b| {
            let ord = match sort.column {
                Column::ConfigId => a.config_id.cmp(&b.config_id),
                Column::ConfigName => a
                    .config_name
                    .cmp(&b.config_name)
                    .then_with(|| a.config_id.cmp(&b.config_id)),
                Column::ConfigKey => a
                    .config_key
                    .cmp(&b.config_key)
                    .then_with(|| a.config_id.cmp(&b.config_id)),
                Column::ConfigType => a
                    .config_type
                    .cmp(&b.config_type)
                    .then_with(|| a.config_id.cmp(&b.config_id)),
                Column::CreateTime => a
                    .create_time
                    .cmp(&b.create_time)
                    .then_with(|| a.config_id.cmp(&b.config_id)),
                Column::UpdateTime => a
                    .update_time
                    .cmp(&b.update_time)
                    .then_with(|| a.config_id.cmp(&b.config_id)),
                _ => Ordering::Equal,
            };
            if asc { ord } else { ord.reverse() }
        });
    }

    /// 租户生效视图分页（见 `find_effective_all`）。total 为合并去重后的总数。
    #[allow(clippy::too_many_arguments)]
    pub async fn find_effective_page(
        &self,
        tid: i64,
        offset: u64,
        limit: u64,
        config_name: Option<&str>,
        config_key: Option<&str>,
        config_type: Option<&str>,
        begin_time: Option<NaiveDateTime>,
        end_time: Option<NaiveDateTime>,
        sort: Option<SortOrder<Column>>,
    ) -> Result<(Vec<Model>, u64), DbErr> {
        let merged = self
            .find_effective_all(
                tid,
                config_name,
                config_key,
                config_type,
                begin_time,
                end_time,
                sort,
            )
            .await?;
        let total = merged.len() as u64;
        let rows = merged
            .into_iter()
            .skip(offset as usize)
            .take(limit as usize)
            .collect();
        Ok((rows, total))
    }

    /// 按 config_id 批量查询（H-4：删除前查询 config_key 用于缓存失效，避免 N+1）
    pub async fn find_by_ids(&self, ids: Vec<i64>) -> Result<Vec<Model>, DbErr> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        SysConfig::find()
            .filter(Column::ConfigId.is_in(ids))
            .all(self.base.db())
            .await
    }

    /// 按 id 批量查询（使用指定连接，用于事务内「先读后删+留痕」的原子窗口）
    pub async fn find_by_ids_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        ids: Vec<i64>,
    ) -> Result<Vec<Model>, DbErr> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        SysConfig::find()
            .filter(Column::ConfigId.is_in(ids))
            .all(conn)
            .await
    }

    /// 多条件分页查询（config_name 模糊，config_key 模糊，config_type 精确，时间范围）
    ///
    /// `sort`：动态排序（方案 B，白名单已在 service 层解析为 `SortOrder`）；
    /// `None` 时回退默认 `config_id ASC`（原稳定排序语义不变）。
    #[allow(clippy::too_many_arguments)]
    pub async fn find_page_filtered(
        &self,
        offset: u64,
        limit: u64,
        config_name: Option<&str>,
        config_key: Option<&str>,
        config_type: Option<&str>,
        begin_time: Option<NaiveDateTime>,
        end_time: Option<NaiveDateTime>,
        sort: Option<SortOrder<Column>>,
    ) -> Result<(Vec<Model>, u64), DbErr> {
        // 稳定排序，防翻页重复/漏行；动态排序（白名单已解析）或默认 config_id ASC
        let query =
            Self::build_filter_query(config_name, config_key, config_type, begin_time, end_time);
        let query = match sort {
            Some(s) => query
                .order_by(s.column, s.dir)
                .order_by_asc(Column::ConfigId),
            None => query.order_by_asc(Column::ConfigId),
        };

        let total = query.clone().count(self.base.db()).await?;
        let rows = query
            .offset(offset)
            .limit(limit)
            .all(self.base.db())
            .await?;
        Ok((rows, total))
    }

    /// 多条件全量查询（导出用，不分页但受 EXPORT_MAX_ROWS 限制防 OOM）
    ///
    /// `sort` 与 `find_page_filtered` 同口径，保证导出与页面列表同序
    /// （`None` 时同为 `config_id ASC`）。
    #[allow(clippy::too_many_arguments)]
    pub async fn find_all_filtered(
        &self,
        config_name: Option<&str>,
        config_key: Option<&str>,
        config_type: Option<&str>,
        begin_time: Option<NaiveDateTime>,
        end_time: Option<NaiveDateTime>,
        sort: Option<SortOrder<Column>>,
    ) -> Result<Vec<Model>, DbErr> {
        let query =
            Self::build_filter_query(config_name, config_key, config_type, begin_time, end_time);
        let query = match sort {
            Some(s) => query
                .order_by(s.column, s.dir)
                .order_by_asc(Column::ConfigId),
            None => query.order_by_asc(Column::ConfigId),
        };
        query.limit(EXPORT_MAX_ROWS).all(self.base.db()).await
    }

    /// 构建多条件查询（分页与全量查询共用）
    fn build_filter_query(
        config_name: Option<&str>,
        config_key: Option<&str>,
        config_type: Option<&str>,
        begin_time: Option<NaiveDateTime>,
        end_time: Option<NaiveDateTime>,
    ) -> Select<SysConfig> {
        let mut query = SysConfig::find();
        if let Some(name) = config_name {
            query = query.filter(Column::ConfigName.like(like_contains(name)));
        }
        if let Some(key) = config_key {
            query = query.filter(Column::ConfigKey.like(like_contains(key)));
        }
        if let Some(ct) = config_type {
            query = query.filter(Column::ConfigType.eq(ct));
        }
        if let Some(begin) = begin_time {
            query = query.filter(Column::CreateTime.gte(begin));
        }
        if let Some(end) = end_time {
            query = query.filter(Column::CreateTime.lte(end));
        }
        query
    }

    /// 批量删除参数配置（物理删除）
    pub async fn delete_by_ids(&self, config_ids: Vec<i64>) -> Result<DeleteResult, DbErr> {
        SysConfig::delete_many()
            .filter(Column::ConfigId.is_in(config_ids))
            .exec(self.base.db())
            .await
    }

    /// 按 id 批量物理删除（使用指定连接，供事务内与审计留痕同批提交）
    pub async fn delete_by_ids_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        config_ids: Vec<i64>,
    ) -> Result<DeleteResult, DbErr> {
        SysConfig::delete_many()
            .filter(Column::ConfigId.is_in(config_ids))
            .exec(conn)
            .await
    }

    /// 插入参数配置
    pub async fn insert(&self, model: ActiveModel) -> Result<Model, DbErr> {
        self.base.insert(model).await
    }

    /// 平台层（`tenant_id = 0`）键的原子 upsert（b584）。
    ///
    /// 依赖复合唯一键 `(tenant_id, config_key)` 的数据库原生冲突处理：
    /// 插入新行时写完整元数据（治理列 fail-closed），已有行只更新
    /// `config_value/update_time/update_by`，不携带旧快照覆盖其它列；
    /// 同时消除「先查后插」在并发首写下撞唯一索引的 TOCTOU 失败。
    pub async fn upsert_platform_value_conn<C: ConnectionTrait>(
        conn: &C,
        row: &PlatformConfigWrite<'_>,
        now: NaiveDateTime,
    ) -> Result<(), DbErr> {
        let am = ActiveModel {
            tenant_id: Set(0),
            config_name: Set(Some(row.name.to_string())),
            config_key: Set(row.key.to_string()),
            config_value: Set(Some(row.value.to_string())),
            config_type: Set(Some(row.config_type.to_string())),
            scope: Set(Some("platform_only".to_string())),
            tenant_editable: Set(Some("0".to_string())),
            visible_to_tenant: Set(Some("0".to_string())),
            create_by: Set(Some(row.operator.to_string())),
            create_time: Set(Some(now)),
            update_by: Set(Some(row.operator.to_string())),
            update_time: Set(Some(now)),
            remark: Set(row.remark.map(str::to_string)),
            ..Default::default()
        };
        SysConfig::insert(am)
            .on_conflict(
                OnConflict::columns([Column::TenantId, Column::ConfigKey])
                    .update_columns([Column::ConfigValue, Column::UpdateTime, Column::UpdateBy])
                    .to_owned(),
            )
            .exec(conn)
            .await?;
        Ok(())
    }

    /// 更新参数配置
    pub async fn update(&self, model: ActiveModel) -> Result<Model, DbErr> {
        self.base.update(model).await
    }
}
