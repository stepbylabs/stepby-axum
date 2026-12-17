// stepby-axum/src/repository/sys_dept.rs
//! sys_dept 数据访问层
//!
//! 继承 BaseRepository 通用 CRUD，扩展部门特有查询：
//! - 软删除过滤（del_flag = '0'）
//! - 按状态查询
//! - 查询全部未删除部门（树形结构组装用）

use chrono::NaiveDateTime;
use sea_orm::sea_query::Expr;
use sea_orm::*;

use crate::common::like_contains;
use crate::entity::sys_dept::{ActiveModel, Column, Entity as SysDept, Model};
use crate::repository::base::BaseRepository;

/// 部门 Repository
#[derive(Clone)]
pub struct SysDeptRepository {
    base: BaseRepository<SysDept>,
}

impl SysDeptRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self {
            base: BaseRepository::new(db),
        }
    }

    pub fn base(&self) -> &BaseRepository<SysDept> {
        &self.base
    }

    /// 查询未删除部门（del_flag NULL-safe：NULL 与 '0' 均为存活，b326/b475 口径）。
    ///
    /// 多租户：`tenant_scope = Some(tid)` → 仅本租户部门（`tenant_id = tid`）；
    /// `None`（平台操作者）→ 全量不过滤。
    pub async fn find_active_all(&self, tenant_scope: Option<i64>) -> Result<Vec<Model>, DbErr> {
        let mut query = SysDept::find().filter(crate::common::alive::del_flag_alive_condition(
            Column::DelFlag,
        ));
        if let Some(tid) = tenant_scope {
            query = query.filter(Column::TenantId.eq(tid));
        }
        query.all(self.base.db()).await
    }

    /// 查询部门的所有后代部门 ID（含自身），使用递归 CTE（P0-R81-004 暂缓项）
    ///
    /// 替代原"加载全部部门到内存后过滤 ancestors CSV"的 O(n) 全表扫描实现，
    /// 改为数据库原生递归查询，仅返回所需后代 ID。
    /// PostgreSQL 17 / MySQL 8.0+ / SQLite 均原生支持 WITH RECURSIVE。
    ///
    /// 深度上限（R111-MIN-BE-CORR-002）：`depth < dept_cte_max_depth`，默认 30、
    /// 可经 `[database].dept_cte_max_depth` 配置（进程级快照 `db::limits`），
    /// 防止 sys_dept.parent_id 脏数据成环时 PostgreSQL 无限递归拖垮 DB
    /// （SQLite/MySQL 有内置上限，PG 无）。
    ///
    /// 占位符差异：MySQL 使用 `?`，PostgreSQL/SQLite 使用 `$1`。
    pub async fn find_descendant_ids(&self, dept_id: i64) -> Result<Vec<i64>, DbErr> {
        let backend = self.base.db().get_database_backend();
        // 深度上限来自配置快照（数值类型 u32，format! 注入无 SQL 注入面）
        // b475：下面 SQL 的 del_flag 判据已 NULL-safe（`sys_dept.del_flag` 可空，NULL = 存活，b326 口径）
        let max_depth = crate::db::limits::dept_cte_max_depth();
        let sql = match backend {
            DatabaseBackend::MySql => {
                format!(
                    r#"WITH RECURSIVE dept_tree AS (
                SELECT dept_id, 0 AS depth FROM sys_dept WHERE dept_id = ? AND (del_flag IS NULL OR del_flag = '0')
                UNION ALL
                SELECT d.dept_id, t.depth + 1 FROM sys_dept d
                INNER JOIN dept_tree t ON d.parent_id = t.dept_id
                WHERE (d.del_flag IS NULL OR d.del_flag = '0') AND t.depth < {max_depth}
            ) SELECT dept_id FROM dept_tree"#
                )
            }
            _ => {
                format!(
                    r#"WITH RECURSIVE dept_tree AS (
                SELECT dept_id, 0 AS depth FROM sys_dept WHERE dept_id = $1 AND (del_flag IS NULL OR del_flag = '0')
                UNION ALL
                SELECT d.dept_id, t.depth + 1 FROM sys_dept d
                INNER JOIN dept_tree t ON d.parent_id = t.dept_id
                WHERE (d.del_flag IS NULL OR d.del_flag = '0') AND t.depth < {max_depth}
            ) SELECT dept_id FROM dept_tree"#
                )
            }
        };
        let stmt = Statement::from_sql_and_values(backend, sql, [dept_id.into()]);
        let rows = self.base.db().query_all_raw(stmt).await?;
        // 逐行解码失败**上抛**，不得 `.ok()` 后 `filter_map` 丢掉那一行：这个集合既进数据
        // 权限的 `dept_id IN (…)`（少一个 ⇒ 管理员看不见自己本应看见的子树，且界面说不出原因），
        // 也进部门级联操作的受影响范围（少一个 ⇒ 级联漏部门，留下孤儿行）。
        // 采集面已经返回 `Result`，全部调用点都 `?` 透传，所以这里响亮失败不新增任何失败形态。
        rows.iter()
            .map(|r| {
                r.try_get_by_index::<i64>(0).map_err(|e| {
                    DbErr::Exec(sea_orm::RuntimeErr::Internal(format!(
                        "部门子树结果第 0 列解码失败: {e}"
                    )))
                })
            })
            .collect()
    }

    /// 按 dept_id 列表批量查询未删除部门（用于用户分页 N+1 优化；del_flag NULL-safe，b475）
    ///
    /// 一次性查询所有指定 ID 的部门信息，避免逐条查询。
    pub async fn find_by_ids(&self, dept_ids: Vec<i64>) -> Result<Vec<Model>, DbErr> {
        if dept_ids.is_empty() {
            return Ok(vec![]);
        }
        SysDept::find()
            .filter(Column::DeptId.is_in(dept_ids))
            .filter(crate::common::alive::del_flag_alive_condition(
                Column::DelFlag,
            ))
            .all(self.base.db())
            .await
    }

    /// 按 dept_id 查询**未删除**部门（b575：写路径统一走存活过滤，避免把旧快照 /
    /// 已软删行继续当作可写对象）。
    pub async fn find_active_by_id(&self, dept_id: i64) -> Result<Option<Model>, DbErr> {
        SysDept::find()
            .filter(Column::DeptId.eq(dept_id))
            .filter(crate::common::alive::del_flag_alive_condition(
                Column::DelFlag,
            ))
            .one(self.base.db())
            .await
    }

    /// 按 dept_id 查询未删除部门（事务内版本；CAS 落空后回读区分 404 与并发改）。
    pub async fn find_active_by_id_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        dept_id: i64,
    ) -> Result<Option<Model>, DbErr> {
        SysDept::find()
            .filter(Column::DeptId.eq(dept_id))
            .filter(crate::common::alive::del_flag_alive_condition(
                Column::DelFlag,
            ))
            .one(conn)
            .await
    }

    /// 批量查询给定 ID 中仍存活的部门（b575：批量排序预检只对活跃行做租户归属判定）。
    pub async fn find_active_by_ids(&self, dept_ids: &[i64]) -> Result<Vec<Model>, DbErr> {
        if dept_ids.is_empty() {
            return Ok(Vec::new());
        }
        SysDept::find()
            .filter(Column::DeptId.is_in(dept_ids.to_vec()))
            .filter(crate::common::alive::del_flag_alive_condition(
                Column::DelFlag,
            ))
            .all(self.base.db())
            .await
    }

    /// 按部门名称查询（模糊；del_flag NULL-safe，b475 口径）
    pub async fn find_by_name_like(&self, name: &str) -> Result<Vec<Model>, DbErr> {
        SysDept::find()
            .filter(crate::common::alive::del_flag_alive_condition(
                Column::DelFlag,
            ))
            .filter(Column::DeptName.like(like_contains(name)))
            .all(self.base.db())
            .await
    }

    /// 软删除部门
    pub async fn soft_delete(&self, dept_id: i64) -> Result<UpdateResult, DbErr> {
        SysDept::update_many()
            .col_expr(Column::DelFlag, Expr::value("2"))
            .filter(Column::DeptId.eq(dept_id))
            .col_expr(
                Column::UpdateTime,
                crate::common::soft_delete_time::deleted_at_expr(),
            )
            .exec(self.base.db())
            .await
    }

    /// 直接更新部门排序字段（避免 find_by_id + update 两轮 DB 往返）
    ///
    /// 仅更新 order_num / update_by / update_time 三个字段，通过 dept_id + 存活过滤定位。
    /// b575：补 `del_flag` 存活谓词——已软删行不得再被批量排序改写（此前 COUNT 为 1
    /// 却落在看不见的行上，既污染回收站快照，也让并发的 recreate 继承旧排序）。
    /// 若记录不存在/已删除则 affected_rows=0，由调用方按需跳过。
    pub async fn update_sort_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        dept_id: i64,
        order_num: i32,
        update_by: &str,
        update_time: NaiveDateTime,
    ) -> Result<UpdateResult, DbErr> {
        SysDept::update_many()
            .col_expr(Column::OrderNum, Expr::value(order_num))
            .col_expr(Column::UpdateBy, Expr::value(update_by))
            .col_expr(Column::UpdateTime, Expr::value(update_time))
            .filter(Column::DeptId.eq(dept_id))
            .filter(crate::common::alive::del_flag_alive_condition(
                Column::DelFlag,
            ))
            .exec(conn)
            .await
    }

    /// 插入部门
    pub async fn insert(&self, model: ActiveModel) -> Result<Model, DbErr> {
        self.base.insert(model).await
    }

    /// 更新部门
    pub async fn update(&self, model: ActiveModel) -> Result<Model, DbErr> {
        self.base.update(model).await
    }

    /// B-3 / b284：批量取给定部门 ID 中**实际存在且未删除**行的 `(id, tenant_id)` 配对。
    ///
    /// 供调用方的两道判据**共用一次查询**：① 存在性（`unresolved_ids` 比对 id 集合）；
    /// ② 租户归属（`tenant_allowed` 比对 tenant_id）。只回 `tenant_id` 的旧形态让
    /// ① 形同虚设——它拿资源 id 去比租户 id 集合，正常分配会被误判成"缺失"
    /// （b284 实测：`role_id=2 / tenant_id=0` ⇒ 2 不在 {0} 里 ⇒ 全量 400）。
    ///
    /// 过滤存活行（del_flag NULL-safe，b475 口径）：已删行的 tenant_id 仍然合法，
    /// 不过滤会把"分配一个已删除部门"放过去，绑定行照写、读侧不显示 ⇒ 管理员以为已分配、
    /// 实际静默失效。NULL 存活行同样要进配对（b326 口径）。不存在的 id 不出现在结果中，
    /// 由调用方按需求点名 400。
    pub async fn active_id_tenant_pairs(&self, ids: &[i64]) -> Result<Vec<(i64, i64)>, DbErr> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        SysDept::find()
            .select_only()
            .column(Column::DeptId)
            .column(Column::TenantId)
            .filter(crate::common::alive::del_flag_alive_condition(
                Column::DelFlag,
            ))
            .filter(Column::DeptId.is_in(ids.to_vec()))
            .into_tuple::<(i64, i64)>()
            .all(self.base.db())
            .await
    }
}
