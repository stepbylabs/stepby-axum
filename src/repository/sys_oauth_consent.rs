// stepby-axum/src/repository/sys_oauth_consent.rs
//! sys_oauth_consent 数据访问层（OIDC Provider：用户对客户端的授权同意记录）
//!
//! - 按 (user_id, client_id) 查询已授予 scope；
//! - upsert：存在则更新 scopes/auth_time，不存在则插入（保证 user_id+client_id 唯一）。

use sea_orm::sea_query::OnConflict;
use sea_orm::*;

use crate::entity::sys_oauth_consent::{ActiveModel, Column, Entity, Model};
use crate::repository::base::BaseRepository;

/// SSO 授权同意 Repository
#[derive(Clone)]
pub struct SysOauthConsentRepository {
    base: BaseRepository<Entity>,
}

impl SysOauthConsentRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self {
            base: BaseRepository::new(db),
        }
    }

    pub fn base(&self) -> &BaseRepository<Entity> {
        &self.base
    }

    /// 按 (user_id, client_id) 查询**有效**授权记录（排除已撤销 del_flag='2'）
    pub async fn find_by_user_client(
        &self,
        user_id: i64,
        client_id: &str,
    ) -> Result<Option<Model>, DbErr> {
        Entity::find()
            .filter(Column::UserId.eq(user_id))
            .filter(Column::ClientId.eq(client_id))
            .filter(Column::DelFlag.ne("2"))
            .one(self.base.db())
            .await
    }

    /// 按 user_id 列出**有效**授权记录（自助"已授权应用"页，v2-I7）
    pub async fn find_by_user(&self, user_id: i64) -> Result<Vec<Model>, DbErr> {
        Entity::find()
            .filter(Column::UserId.eq(user_id))
            .filter(Column::DelFlag.ne("2"))
            .order_by_desc(Column::UpdateTime)
            .all(self.base.db())
            .await
    }

    /// 用户撤销对某 client 的授权。
    ///
    /// v5-E1 语义变更：由软删（del_flag='2'）改为**物理删除**——
    /// ① 组合唯一索引 (user_id, client_id) 要求撤销后可重新同意，软删的旧行会与
    ///    新授权行冲突（多次"同意→撤销"产生多行 del_flag='2' 使唯一键失效）；
    /// ② 审计痕迹由操作日志承接（撤销本身有 oper_log DELETE 记录），与
    ///    delete_clients 清理同意记录的物理删语义一致。
    /// 返回是否确实存在有效授权记录（不存在返回 Ok(false)）。
    pub async fn revoke(&self, user_id: i64, client_id: &str) -> Result<bool, DbErr> {
        let existing = self.find_by_user_client(user_id, client_id).await?;
        let Some(row) = existing else {
            return Ok(false);
        };
        row.delete(self.base.db()).await?;
        Ok(true)
    }

    /// 查询对某客户端存在**有效**授权的全部用户 ID（管理员删客户端时级联吊销其 SSO 令牌，v4-F2）
    pub async fn user_ids_by_client(&self, client_id: &str) -> Result<Vec<i64>, DbErr> {
        self.user_ids_by_client_conn(self.base.db(), client_id)
            .await
    }

    /// 查询对某客户端存在有效授权的全部用户 ID（事务上下文版本）。
    ///
    /// 用于 `delete_clients`：需在**同一事务内**先取出待吊销用户集合，
    /// 再删除同意记录，避免"读到的用户集与删除的记录集"错位（B-1）。
    pub async fn user_ids_by_client_conn<C: sea_orm::ConnectionTrait>(
        &self,
        conn: &C,
        client_id: &str,
    ) -> Result<Vec<i64>, DbErr> {
        let rows = Entity::find()
            .filter(Column::ClientId.eq(client_id))
            .filter(Column::DelFlag.ne("2"))
            .all(conn)
            .await?;
        Ok(rows.into_iter().map(|m| m.user_id).collect())
    }

    /// b351：批量版——一次 IN 查询取回多个 client 的 (client_id, user_id) 对，
    /// 替代批量吊销循环里的逐客户端往返（事务持锁时长随批规模线性放大）。
    pub async fn pairs_by_clients_conn<C: sea_orm::ConnectionTrait>(
        &self,
        conn: &C,
        client_ids: &[String],
    ) -> Result<Vec<(String, i64)>, DbErr> {
        if client_ids.is_empty() {
            return Ok(Vec::new());
        }
        let rows = Entity::find()
            .filter(Column::ClientId.is_in(client_ids.iter().cloned()))
            .filter(Column::DelFlag.ne("2"))
            .all(conn)
            .await?;
        Ok(rows.into_iter().map(|m| (m.client_id, m.user_id)).collect())
    }

    /// b351：批量版删除（一次 DELETE ... IN）。
    pub async fn delete_by_clients_conn<C: sea_orm::ConnectionTrait>(
        &self,
        conn: &C,
        client_ids: &[String],
    ) -> Result<(), DbErr> {
        if client_ids.is_empty() {
            return Ok(());
        }
        Entity::delete_many()
            .filter(Column::ClientId.is_in(client_ids.iter().cloned()))
            .exec(conn)
            .await?;
        Ok(())
    }

    /// 删除某 client 的全部授权记录（管理员删除客户端时级联清理，v2-K4）
    pub async fn delete_by_client(&self, client_id: &str) -> Result<(), DbErr> {
        self.delete_by_client_conn(self.base.db(), client_id).await
    }

    /// 删除某 client 的全部授权记录（事务上下文版本）：`conn` 可为 `DatabaseTransaction`。
    ///
    /// 用于 `delete_clients` 的原子化级联（B-1）：物理删同意记录与软删客户端
    /// 必须同事务，否则中途失败会留下"客户端仍在但授权记录已清"的不一致。
    pub async fn delete_by_client_conn<C: sea_orm::ConnectionTrait>(
        &self,
        conn: &C,
        client_id: &str,
    ) -> Result<(), DbErr> {
        Entity::delete_many()
            .filter(Column::ClientId.eq(client_id))
            .exec(conn)
            .await?;
        Ok(())
    }

    /// 写入/更新授权记录（b584：依据 `(user_id, client_id)` 组合唯一索引走数据库原生
    /// 原子 upsert；已有行只更新同意相关显式列，不再先查旧行再整行 update，消除并发
    /// 首写撞唯一索引 500 与陈旧快照覆盖其它列的风险；`del_flag` 重置为 '0' 以兼容
    /// 历史软删行重新同意）。
    /// `tenant_id`：consent 随 user 归属其租户（operator 的 tid，调用方带出）
    pub async fn upsert(
        &self,
        user_id: i64,
        tenant_id: i64,
        client_id: &str,
        client_name_snapshot: &str,
        scopes_json: &str,
        consented_at: chrono::NaiveDateTime,
    ) -> Result<(), DbErr> {
        let db = self.base.db();
        let am = ActiveModel {
            consent_id: NotSet,
            tenant_id: Set(tenant_id),
            user_id: Set(user_id),
            client_id: Set(client_id.to_string()),
            scopes: Set(scopes_json.to_string()),
            client_name_snapshot: Set(client_name_snapshot.to_string()),
            consented_at: Set(Some(consented_at)),
            del_flag: Set("0".to_string()),
            create_time: Set(Some(consented_at)),
            update_time: Set(Some(consented_at)),
        };
        Entity::insert(am)
            .on_conflict(
                OnConflict::columns([Column::UserId, Column::ClientId])
                    .update_columns([
                        Column::Scopes,
                        Column::ClientNameSnapshot,
                        Column::ConsentedAt,
                        Column::DelFlag,
                        Column::UpdateTime,
                    ])
                    .to_owned(),
            )
            .exec(db)
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::repository::test_support::migrated_db;
    use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};

    /// b584 形状锁：同意记录写入必须依赖 `(user_id, client_id)` 唯一索引做数据库原生
    /// 原子 upsert，只更新同意相关显式列；禁止先查旧值再整行 ActiveModel 回写。
    #[test]
    fn b584_consent_upsert_uses_on_conflict_and_explicit_columns() {
        let src = include_str!("sys_oauth_consent.rs");
        let prod = src.split("#[cfg(test)]").next().unwrap_or(src);
        let body = crate::common::prod_scan::fn_body(prod, "pub async fn upsert")
            .expect("upsert 函数体采集失败");
        assert!(body.contains("OnConflict::columns([Column::UserId, Column::ClientId])"));
        for col in [
            "Column::Scopes",
            "Column::ClientNameSnapshot",
            "Column::ConsentedAt",
            "Column::DelFlag",
            "Column::UpdateTime",
        ] {
            assert!(body.contains(col), "冲突更新列缺失: {col}");
        }
        assert!(!body.contains("am.update(db)"), "禁止整行 ActiveModel 回写");
        assert!(!body.contains(".one(db)"), "禁止先查后写");
    }

    /// b584 真迁移 SQLite 回归：首次插入、历史软删行重新同意复用同一 consent_id 并
    /// 重置 del_flag，create_time 保留；并发首写均成功且仅一行、字段成对来自同一写者。
    #[tokio::test]
    async fn b584_upsert_is_atomic_and_revives_legacy_soft_deleted_row() {
        let db = migrated_db().await.expect("迁移后的临时库");
        let repo = SysOauthConsentRepository::new(db.clone());
        let t1 = chrono::NaiveDateTime::parse_from_str("2026-01-01 01:02:03", "%Y-%m-%d %H:%M:%S")
            .expect("构造 t1");
        let t2 = chrono::NaiveDateTime::parse_from_str("2026-02-02 04:05:06", "%Y-%m-%d %H:%M:%S")
            .expect("构造 t2");

        // 1) 首次插入
        repo.upsert(201, 9, "client-a", "App Old", r#"["openid"]"#, t1)
            .await
            .expect("首次同意写入");
        let first = repo
            .find_by_user_client(201, "client-a")
            .await
            .expect("查首次记录")
            .expect("首次记录存在");
        let consent_id = first.consent_id;
        assert_eq!(first.tenant_id, 9);
        assert_eq!(first.client_name_snapshot, "App Old");
        assert_eq!(first.scopes, r#"["openid"]"#);
        assert_eq!(first.consented_at, Some(t1));
        assert_eq!(first.create_time, Some(t1));
        assert_eq!(first.update_time, Some(t1));
        assert_eq!(first.del_flag, "0");

        // 2) 模拟历史软删行（旧版本撤销语义）：重新同意必须复用原行并重置 del_flag
        db.execute_raw(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "UPDATE sys_oauth_consent SET del_flag = ? WHERE consent_id = ?",
            vec!["2".into(), consent_id.into()],
        ))
        .await
        .expect("拨成历史软删态");
        assert!(
            repo.find_by_user_client(201, "client-a")
                .await
                .expect("查软删后")
                .is_none(),
            "软删行不应对用户可见"
        );
        repo.upsert(201, 9, "client-a", "App New", r#"["openid","profile"]"#, t2)
            .await
            .expect("重新同意必须原子复活历史行");
        let revived = repo
            .find_by_user_client(201, "client-a")
            .await
            .expect("查复活记录")
            .expect("复活记录存在");
        assert_eq!(revived.consent_id, consent_id, "重新同意不得换 consent_id");
        assert_eq!(revived.tenant_id, 9);
        assert_eq!(revived.create_time, Some(t1), "create_time 必须保留");
        assert_eq!(revived.client_name_snapshot, "App New");
        assert_eq!(revived.scopes, r#"["openid","profile"]"#);
        assert_eq!(revived.consented_at, Some(t2));
        assert_eq!(revived.update_time, Some(t2));
        assert_eq!(revived.del_flag, "0");

        // 3) 并发首写同一 (user, client)：数据库原生 upsert 不得暴露唯一冲突 500，
        //    最终只有一行，且展示名与 scopes 必须来自同一个写者（不允许半覆盖混合态）。
        let repo2 = SysOauthConsentRepository::new(db.clone());
        let (r1, r2) = tokio::join!(
            repo.upsert(202, 9, "client-b", "App A", r#"["openid"]"#, t1),
            repo2.upsert(202, 9, "client-b", "App B", r#"["profile"]"#, t2),
        );
        assert!(r1.is_ok(), "并发首写1失败: {r1:?}");
        assert!(r2.is_ok(), "并发首写2失败: {r2:?}");
        let rows = Entity::find()
            .filter(Column::UserId.eq(202))
            .filter(Column::ClientId.eq("client-b"))
            .all(&db)
            .await
            .expect("回查并发行");
        assert_eq!(rows.len(), 1, "唯一索引必须保证仅一行");
        let final_row = &rows[0];
        let coherent = (final_row.client_name_snapshot == "App A"
            && final_row.scopes == r#"["openid"]"#)
            || (final_row.client_name_snapshot == "App B" && final_row.scopes == r#"["profile"]"#);
        assert!(
            coherent,
            "并发 upsert 终态字段必须成对一致，实际: {} / {}",
            final_row.client_name_snapshot, final_row.scopes
        );
    }
}
