// stepby-axum/src/repository/sys_report_board.rs
//! 报表看板（sys_report_board 表）数据访问层
//!
//! v1 语义：仅本人可读写（所有查询/写入按 user_id 过滤），租户隔离由服务层在
//! 写入时归 operator 租户、读取时按属主行收敛（属主行天然带本人租户）。

use chrono::NaiveDateTime;
use sea_orm::sea_query::Expr;
use sea_orm::*;

use crate::entity::sys_report_board::{ActiveModel, Column, Entity as SysReportBoard, Model};
use crate::repository::base::BaseRepository;

/// 报表看板 Repository
#[derive(Clone)]
pub struct SysReportBoardRepository {
    base: BaseRepository<SysReportBoard>,
}

impl SysReportBoardRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self {
            base: BaseRepository::new(db),
        }
    }

    pub fn base(&self) -> &BaseRepository<SysReportBoard> {
        &self.base
    }

    /// 连接访问器（b469：服务层要开事务把审计与业务写入绑在一起）。
    pub fn db(&self) -> &DatabaseConnection {
        self.base.db()
    }

    /// 查询某用户的全部看板（按更新时间倒序）
    pub async fn find_by_user_id(&self, user_id: i64) -> Result<Vec<Model>, DbErr> {
        SysReportBoard::find()
            .filter(Column::UserId.eq(user_id))
            .order_by_desc(Column::UpdateTime)
            .all(self.base.db())
            .await
    }

    /// 按 ID 查询看板（强制限定属主；他人/不存在的看板统一返回 None → 服务层 404 语义）
    pub async fn find_by_id_and_user(&self, id: i64, user_id: i64) -> Result<Option<Model>, DbErr> {
        self.find_by_id_and_user_conn(self.base.db(), id, user_id)
            .await
    }

    /// 事务版查找（b469：审计 before 快照必须在同一事务里读，否则读到的是
    /// 事务外的旧行，与将要删除的那一行可能不是同一版本）。
    pub async fn find_by_id_and_user_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        id: i64,
        user_id: i64,
    ) -> Result<Option<Model>, DbErr> {
        SysReportBoard::find()
            .filter(Column::Id.eq(id))
            .filter(Column::UserId.eq(user_id))
            .one(conn)
            .await
    }

    /// 检查同用户下同名看板是否已存在（创建时的唯一性预检；exclude_id 用于更新场景排除自身）
    pub async fn name_exists(
        &self,
        user_id: i64,
        name: &str,
        exclude_id: Option<i64>,
    ) -> Result<bool, DbErr> {
        let mut q = SysReportBoard::find()
            .filter(Column::UserId.eq(user_id))
            .filter(Column::Name.eq(name));
        if let Some(id) = exclude_id {
            q = q.filter(Column::Id.ne(id));
        }
        q.one(self.base.db()).await.map(|m| m.is_some())
    }

    /// 事务版插入（b469：审计与业务写入必须同事务，否则回滚时业务已落库而审计没写）。
    pub async fn insert_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        model: Model,
    ) -> Result<i64, DbErr> {
        let mut am: ActiveModel = model.into();
        am.id = NotSet;
        let inserted = am.insert(conn).await?;
        Ok(inserted.id)
    }

    /// 插入看板（返回自增 ID；create_time/update_time 由 ActiveModelBehavior 兜底填充）
    pub async fn insert(&self, model: Model) -> Result<i64, DbErr> {
        let mut am: ActiveModel = model.into();
        // 循环测试轮修复：Model→ActiveModel 转换会把 id=0 变成 Set(0)，SQLite 显式
        // 插入 0 覆盖自增 → 所有行 id=0，第二个看板触发 PRIMARY KEY 冲突（"数据重复"）。
        // id 必须置 NotSet 让自增生效（create_time 兜底仍由 before_save 填充）。
        am.id = sea_orm::NotSet;
        // 必须走 ActiveModelTrait::insert（内部触发 before_save 兜底时间戳）；
        // `Entity::insert(am).exec()` 不经过 ActiveModelBehavior，create_time 会以
        // NULL 入库并触发 NOT NULL 约束失败（Model→ActiveModel 转换把 None 变 Set(NULL)）。
        let saved = am.insert(self.base.db()).await?;
        Ok(saved.id)
    }

    /// 更新看板（按属主过滤，仅更新给定的列；update_time 同步刷新）
    ///
    /// 返回影响行数，0 = 看板不存在或非本人（404 语义）。
    /// b350：带 update_time CAS 的属主更新（与 save_dashboard b348 同款）。
    /// `snapshot_update_time` 是**读行时的 update_time 快照**：有值 → `= 快照`，
    /// NULL → `IS NULL`（`= NULL` 恒假，必须显式分支）。0 行受影响时调用方需区分
    /// "不存在"与"并发冲突"（服务层重读判定）。
    pub async fn update_by_id_and_user(
        &self,
        id: i64,
        user_id: i64,
        name: Option<String>,
        config: Option<String>,
        enabled: Option<String>,
        snapshot_update_time: Option<NaiveDateTime>,
    ) -> Result<u64, DbErr> {
        self.update_by_id_and_user_conn(
            self.base.db(),
            id,
            user_id,
            name,
            config,
            enabled,
            snapshot_update_time,
        )
        .await
    }

    /// 事务版更新（b469：审计要读 before 快照，且必须与业务写入同事务）。
    #[allow(clippy::too_many_arguments)]
    pub async fn update_by_id_and_user_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        id: i64,
        user_id: i64,
        name: Option<String>,
        config: Option<String>,
        enabled: Option<String>,
        snapshot_update_time: Option<NaiveDateTime>,
    ) -> Result<u64, DbErr> {
        let mut upd = SysReportBoard::update_many()
            .col_expr(
                Column::UpdateTime,
                Expr::value(crate::common::datetime::now_naive()),
            )
            .filter(Column::Id.eq(id))
            .filter(Column::UserId.eq(user_id));
        upd = match snapshot_update_time {
            Some(t) => upd.filter(Column::UpdateTime.eq(t)),
            None => upd.filter(Column::UpdateTime.is_null()),
        };
        if let Some(n) = name {
            upd = upd.col_expr(Column::Name, Expr::value(n));
        }
        if let Some(c) = config {
            upd = upd.col_expr(Column::Config, Expr::value(c));
        }
        if let Some(e) = enabled {
            upd = upd.col_expr(Column::Enabled, Expr::value(e));
        }
        let res = upd.exec(conn).await?;
        Ok(res.rows_affected)
    }

    /// 删除看板（按属主过滤；返回影响行数）
    /// 事务版删除（b469 审计用）。
    pub async fn delete_by_id_and_user_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        id: i64,
        user_id: i64,
    ) -> Result<u64, DbErr> {
        let res = SysReportBoard::delete_many()
            .filter(Column::Id.eq(id))
            .filter(Column::UserId.eq(user_id))
            .exec(conn)
            .await?;
        Ok(res.rows_affected)
    }

    pub async fn delete_by_id_and_user(&self, id: i64, user_id: i64) -> Result<u64, DbErr> {
        let res = SysReportBoard::delete_many()
            .filter(Column::Id.eq(id))
            .filter(Column::UserId.eq(user_id))
            .exec(self.base.db())
            .await?;
        Ok(res.rows_affected)
    }
}
