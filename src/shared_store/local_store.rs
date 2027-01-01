// stepby-axum/src/shared_store/local_store.rs
//! SharedStore 的 local 档实现——**纯 SQL 承载，不引入任何 Redis 调用**
//!
//! # 承载表
//! - S2 一次性/短期态：`sys_shared_kv`（TTL = `expire_at` 列，NULL = 永不过期）
//! - 调度锁：`sys_shared_lock`（PK CAS，见实体头注释）
//! - S1 安全态权威层：`sys_token_revocation`（吊销）+ `sys_user.password_version`（密码版本）
//!   + `sys_tenant`（status / expire_time 求值投影）
//!
//! # 跨方言约束（sqlite / mysql / pg 三后端共用，SQL 仅用通用子集）
//! - 裸 SQL **禁用** `INSERT ... ON DUPLICATE KEY UPDATE` / `ON CONFLICT`（MySQL/PG 方言不通用）；
//!   无条件 UPSERT 走 SeaORM `OnConflict::columns(...).update_columns(...)`（由查询构造器
//!   按三方言生成对应语句，见 `upsert_kv`）；
//! - **禁用** `UPDATE/DELETE ... RETURNING`（MySQL 无）→ 受影响行数以 `rows_affected` 判定；
//! - **禁用** `SELECT ... FOR UPDATE`（SQLite 无）→ 并发正确性由「`UPDATE/DELETE WHERE`
//!   旧值 CAS 的 `rows_affected` 判定赢家」达成（READ COMMITTED 下后到者的条件写
//!   二次求值为 0 行；SQLite 串行写天然安全）。
//!
//! # S3 cache-aside 的裁定（重要）
//! mod.rs 把 S3 标为「直通 no-op（不缓存不算失败）」——那是**允许**不缓存，不是**禁止**
//! 缓存。而 S2 的 online/captcha 等与 S3 的 cache-aside 迁移后调用的是**同一组**
//! `get/set_ex`，本实现无法（也不应）感知调用点属于哪一级。故本实现**统一真实 KV**
//! （DB 点查，微秒级，带 TTL）：S2 必须真实，S3 顺带真实缓存无碍。不做 no-op 特判。
//!
//! # 键族语义对照
//! - `sso:user_at:{uid}` / `sso:user_rt:{uid}` / `sso:sess:{uid}`：local 档无 Set 类型
//!   → 以 **JSON 数组字符串** 存于 `sys_shared_kv`（读改写由本文件
//!   [`LocalStore::set_add`] / [`SharedStore::set_rem`] / [`SharedStore::set_members`]
//!   以旧值 CAS 重试封装，与 Redis 档 SMEMBERS 语义对齐，并发不丢成员）；
//! - `blacklist:{hash}` / `sso:at:{hash}` 的阻断语义统一由 `sys_token_revocation` 承载
//!   （source 归类，见 [`LocalStore::auth_gate_check`]）；
//! - `tenant:state:{tid}` / `tenant:exp:{tid}` 由 `sys_tenant` 现场投影求值，
//!   状态机走 [`crate::common::tenant::project_runtime_state`]（与登录闸门、逐次变更、
//!   启动全量重建**同一个出口**，此处不得自己再写一份）。

use async_trait::async_trait;
use chrono::NaiveDateTime;
use sea_orm::sea_query::OnConflict;
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseConnection, DbErr, EntityTrait, QueryFilter, Set,
    Statement, TransactionTrait, Value,
};

use crate::common::datetime::now_naive;
use crate::common::tenant::project_runtime_state;
use crate::entity::sys_shared_kv::{
    ActiveModel as KvActive, Column as KvColumn, Entity as KvEntity, Model as KvModel,
};
use crate::shared_store::{AuthGate, LockHandle, SharedStore, StoreError, glob_match};

/// 当前 UTC 秒
fn now_secs() -> i64 {
    chrono::Utc::now().timestamp()
}

/// 过期判定：`Some(t)` 且 `t <=` 当前 UTC 秒 = 过期；`None` = 永不过期
pub fn is_expired(expire_at: Option<i64>) -> bool {
    match expire_at {
        Some(t) => t <= now_secs(),
        None => false,
    }
}

/// 是否为唯一键/PK 冲突（b478：收敛到 `common::db_error` 的单一事实源）。
///
/// 三方言（PG「duplicate key ... unique constraint」/ MySQL「Duplicate entry ... 1062」/
/// SQLite「UNIQUE constraint failed」）的标记子串由 `common::db_error` 统一维护——
/// 本文件此前是"多判了 1062"的那一份副本，而其余三处没判，导致同一份判据在
/// MySQL 上只有这里有正确行为。
fn is_unique_conflict(e: &DbErr) -> bool {
    crate::common::db_error::is_unique_violation(e)
}

/// local 档共享态存储（与业务同库，S1/S2 天然持久且多实例可共享）
pub struct LocalStore {
    db: DatabaseConnection,
}

impl LocalStore {
    /// 构造（local/redis 两档由 initialize 的存储工厂接线）
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }

    /// 以本库方言构造参数化语句（占位符统一写 `?`）。
    ///
    /// **订正**：此处原文档写"sea-orm 负责 PG 端 `$n` 转译"，那是错的——sea-orm 2.0.4 只在
    /// `Display`（调试打印）里做 `inject_parameters`，执行路径把 SQL 原样交给 sqlx
    /// （取证与源码位置见 `crate::common::sql_dialect` 模块头）。PG 下 `?` 是语法错误，
    /// 而本方法是 local 档全部 31 条裸 SQL 的唯一出口，所以转译必须在这里做。
    fn stmt(&self, sql: &str, values: Vec<Value>) -> Statement {
        crate::common::sql_dialect::stmt_vec(self.db.get_database_backend(), sql, values)
    }

    /// 惰性清理一条**已过期**行（`get` / `ttl` 共用这一份实现）。
    ///
    /// 为什么必须是单一实现：原先两处各自手写同一条 DELETE，一处失败记 `debug`、一处
    /// `let _ =` 完全无痕（㉘：同一句纪律写两遍就有两个严格度）。删除失败的真实代价是
    /// **表只会长**——症状是磁盘占用而不是正确性，没人会去查 `sys_shared_kv`，所以
    /// "清理有没有在跑 / 有没有在失败"必须由
    /// [`crate::common::store_outcome::Site::LocalKeyPurge`] 的计数作证。
    ///
    /// 返回结局**不**影响调用点的读取语义（过期就是不存在），因此本函数**不返回结局**：
    /// 调用点对 `Failed` 能做的动作是"无"，而"无"正是通道自己已经做完的事（计数 + 首告）；
    /// 挂一个没有任何消费点的返回值，等于把"调用点会处置它"写成假承诺（AGENTS ⑮ 的反面，
    /// 与本批删掉 `BindingRead::ReadFailed` 死支同一族）。键名不落日志（可能含会话标识，C.9），
    /// 故障留痕由通道自己按站点标签打一条。
    async fn purge_expired_key(&self, key: &str) {
        let raw = self
            .db
            .execute_raw(self.stmt(
                "DELETE FROM sys_shared_kv WHERE kv_key = ?",
                vec![key.to_owned().into()],
            ))
            .await
            .map(|r| r.rows_affected())
            .map_err(|e| e.to_string());
        crate::common::store_outcome::note_delete(
            crate::common::store_outcome::Site::LocalKeyPurge,
            raw,
        );
    }

    /// UPSERT `sys_shared_kv`：单语句 `INSERT ... ON CONFLICT DO UPDATE`（由 SeaORM
    /// 查询构造器按 sqlite / mysql / pg 生成对应方言），语义对齐 Redis SETEX 的无条件覆盖。
    /// `expire_at = None` 表示永不过期（对应无 TTL 键，如 pwd_ver 一类键族）。
    ///
    /// b586：原实现「SELECT 整行 → `Model::into()` → `am.update()` 整行回写」存在竞态：
    /// 读到旧行后并发 `del`/过期清理把行删掉，UPDATE 0 行返回 `RecordNotUpdated`，
    /// 正常的无条件覆盖被误报为后端错误；首插撞唯一键回退路径同样会因为行再次消失而
    /// 报「插入竞态后消失」。单语句原子 upsert 不再读旧行，也从根上消除覆盖窗口。
    async fn upsert_kv(
        &self,
        key: &str,
        val: &str,
        expire_at: Option<i64>,
    ) -> Result<(), StoreError> {
        let am = KvActive {
            kv_key: Set(key.to_string()),
            kv_value: Set(val.to_string()),
            expire_at: Set(expire_at),
        };
        KvEntity::insert(am)
            .on_conflict(
                OnConflict::columns([KvColumn::KvKey])
                    .update_columns([KvColumn::KvValue, KvColumn::ExpireAt])
                    .to_owned(),
            )
            .exec(&self.db)
            .await
            .map_err(|e| StoreError::backend(&e))?;
        Ok(())
    }

    /// 旧值 CAS 覆盖 `sys_shared_kv` 行：仅当 `kv_value` 与 `expire_at` 均与读到的
    /// 旧值一致时更新为 `(new_value, new_expire)`，返回是否命中（`rows_affected == 1`）。
    /// 供 `set_add` / `set_rem` 的集合读改写使用；未命中即并发改写，
    /// 由调用方重读重试。
    async fn cas_replace_kv(
        &self,
        key: &str,
        old_value: &str,
        old_expire: Option<i64>,
        new_value: &str,
        new_expire: Option<i64>,
    ) -> Result<bool, StoreError> {
        let rows = match old_expire {
            Some(exp) => {
                self.db
                    .execute_raw(self.stmt(
                        "UPDATE sys_shared_kv SET kv_value = ?, expire_at = ? \
                         WHERE kv_key = ? AND kv_value = ? AND expire_at = ?",
                        vec![
                            new_value.to_owned().into(),
                            new_expire.into(),
                            key.to_owned().into(),
                            old_value.to_owned().into(),
                            exp.into(),
                        ],
                    ))
                    .await
            }
            None => {
                self.db
                    .execute_raw(self.stmt(
                        "UPDATE sys_shared_kv SET kv_value = ?, expire_at = ? \
                         WHERE kv_key = ? AND kv_value = ? AND expire_at IS NULL",
                        vec![
                            new_value.to_owned().into(),
                            new_expire.into(),
                            key.to_owned().into(),
                            old_value.to_owned().into(),
                        ],
                    ))
                    .await
            }
        }
        .map_err(|e| StoreError::backend(&e))?
        .rows_affected();
        Ok(rows == 1)
    }

    /// 旧值 CAS 删除 `sys_shared_kv` 行：仅当 `kv_value` 与 `expire_at` 均未变时删除，
    /// 返回是否命中。避免 `set_rem` 删空集合时误删并发 `set_add` 刚写入的新值。
    async fn cas_delete_kv(
        &self,
        key: &str,
        old_value: &str,
        old_expire: Option<i64>,
    ) -> Result<bool, StoreError> {
        let rows = match old_expire {
            Some(exp) => {
                self.db
                    .execute_raw(self.stmt(
                        "DELETE FROM sys_shared_kv \
                         WHERE kv_key = ? AND kv_value = ? AND expire_at = ?",
                        vec![
                            key.to_owned().into(),
                            old_value.to_owned().into(),
                            exp.into(),
                        ],
                    ))
                    .await
            }
            None => {
                self.db
                    .execute_raw(self.stmt(
                        "DELETE FROM sys_shared_kv \
                         WHERE kv_key = ? AND kv_value = ? AND expire_at IS NULL",
                        vec![key.to_owned().into(), old_value.to_owned().into()],
                    ))
                    .await
            }
        }
        .map_err(|e| StoreError::backend(&e))?
        .rows_affected();
        Ok(rows == 1)
    }
}

#[async_trait]
impl SharedStore for LocalStore {
    fn kind(&self) -> &'static str {
        "local"
    }

    /// 闸门快照：2-3 条 PK 点查（对齐 redis 档 pipe 5 键的语义，取数方式换 DB）
    async fn auth_gate_check(
        &self,
        token_hash: &str,
        uid: &str,
        tid: i64,
    ) -> Result<AuthGate, StoreError> {
        let now = now_secs();

        // ① S1 吊销权威层点查。blacklist:{hash} 与 sso:at:{hash} 两族键的 hash 段
        //    同为 token_hash → 在表中是同一 PK 行，source 决定归类：
        //    logout/kick → blacklisted；sso_legacy_at → sso_at_bound。
        //    同一行只承载一个 source 不损失安全性：任一归类为真都会被 auth 判定拒绝
        //    （logout 覆盖 sso_legacy_at 后仍被 blacklisted 拦截，反之被 sso_at_bound 拦截）。
        let revoked: Option<String> = match self
            .db
            .query_one_raw(self.stmt(
                "SELECT source FROM sys_token_revocation WHERE token_hash = ? AND expire_at > ?",
                vec![token_hash.to_owned().into(), now.into()],
            ))
            .await
            .map_err(|e| StoreError::backend(&e))?
        {
            Some(r) => Some(
                r.try_get::<String>("", "source")
                    .map_err(|e| StoreError::backend(&e))?,
            ),
            None => None,
        };
        let blacklisted = matches!(revoked.as_deref(), Some(s) if s != "sso_legacy_at");
        let sso_at_bound = revoked.as_deref() == Some("sso_legacy_at");

        // ② 密码版本（sys_user.password_version：启动兜底列保证存在；行不存在 = None = 未设置）
        //    与登录签发共用 `pwd_ver_read`（同一事实源）——两处各写一份 SQL 属于
        //    "同一语义两份实现必漂"，且漂移的后果是登录令牌被自己的闸门拒绝。
        let pwd_ver = self.pwd_ver_read(uid).await?;

        // ③ 租户运行时（tid=0 平台租户不查询，两字段恒 None——对齐 `middleware::auth`）
        //    状态机取 `common::tenant::project_runtime_state`（唯一出口）：
        //    DB status '1'（停用）与**值域外的脏 status** → 键值 '2'；expire_time 按宽限
        //    三态投影为 '0'/'1'/'2'；tenant:exp 键值 = 到期 UTC 秒（NULL → 0 = 永不过期）。
        //    此前这里内联了第二份状态机，且比出口少「脏 status fail-closed」那一支：
        //    同一句纪律写两遍就有两个严格度（AGENTS ㉘），后果是库里的 status 被写坏时
        //    local 档闸门照常放行（已停用租户的存量令牌复活），而 redis 档判停用——
        //    档位切换会改变安全语义，正是 SharedStore 双档设计禁止的形态。
        let (tenant_state, tenant_expire) = if tid == 0 {
            (None, None)
        } else {
            match self
                .db
                .query_one_raw(self.stmt(
                    "SELECT status, expire_time FROM sys_tenant WHERE tenant_id = ?",
                    vec![tid.into()],
                ))
                .await
                .map_err(|e| StoreError::backend(&e))?
            {
                // 行缺失 = Redis 键缺失语义（eval 端视为 Active；事实源仍是登录闸门查库）
                None => (None, None),
                Some(r) => {
                    let status: Option<String> = r
                        .try_get::<Option<String>>("", "status")
                        .map_err(|e| StoreError::backend(&e))?;
                    let expire_time: Option<NaiveDateTime> = r
                        .try_get::<Option<NaiveDateTime>>("", "expire_time")
                        .map_err(|e| StoreError::backend(&e))?;
                    let state = project_runtime_state(status.as_deref(), expire_time, now_naive());
                    let exp_ts = expire_time.map(|dt| dt.and_utc().timestamp()).unwrap_or(0);
                    (Some(state.to_string()), Some(exp_ts))
                }
            }
        };

        Ok(AuthGate {
            blacklisted,
            sso_at_bound,
            pwd_ver,
            tenant_state,
            tenant_expire,
        })
    }

    /// 吊销登记：INSERT，已有行取 expire_at 更大值（max 语义），source 同步为最后来源。
    /// b583：改走共享原子 max upsert（先条件 UPDATE 再缺失 INSERT，并发首插回退条件更新），
    /// 禁止 SELECT 旧值后整行更新（小 exp 后写会缩短大 exp 的吊销窗口）。
    async fn revocation_add(
        &self,
        token_hash: &str,
        exp_at: i64,
        source: &str,
    ) -> Result<(), StoreError> {
        crate::shared_store::upsert_revocation_max(&self.db, token_hash, exp_at, source)
            .await
            .map_err(|e| StoreError::backend(&e))
    }

    /// 密码版本递增（b583：单条原子 UPDATE 递增，再读回新值，消除并发丢失更新）。
    ///
    /// 原实现事务内 SELECT 当前值 → Rust 计算 +1 → 无条件 UPDATE：两个并发改密
    /// 都读到 cur=0 时都写 1，第二次改密未推进版本，期间签发的令牌不会被吊销。
    /// 现在由数据库按当前行做 `COALESCE(password_version,0)+1`，行锁串行化两次递增。
    async fn pwd_ver_incr(&self, uid: &str) -> Result<u64, StoreError> {
        let uid_i64 = uid.parse::<i64>().map_err(|_| {
            tracing::warn!(uid, "pwd_ver_incr：uid 非数值");
            StoreError::Backend(format!("pwd_ver_incr：非法 uid {uid}"))
        })?;
        let txn = self.db.begin().await.map_err(|e| StoreError::backend(&e))?;
        let res = txn
            .execute_raw(self.stmt(
                "UPDATE sys_user SET password_version = COALESCE(password_version, 0) + 1 WHERE user_id = ?",
                vec![uid_i64.into()],
            ))
            .await
            .map_err(|e| StoreError::backend(&e))?;
        if res.rows_affected() == 0 {
            txn.commit().await.map_err(|e| StoreError::backend(&e))?;
            // 保守：行不存在（用户并发删除后不再有 INCR 调用方）按 new=1 返回
            tracing::warn!(uid, "pwd_ver_incr：sys_user 行不存在，按 new=1 返回");
            return Ok(1);
        }
        let row = txn
            .query_one_raw(self.stmt(
                "SELECT password_version FROM sys_user WHERE user_id = ?",
                vec![uid_i64.into()],
            ))
            .await
            .map_err(|e| StoreError::backend(&e))?;
        let new: u64 = match row {
            Some(r) => {
                let stored: Option<i64> = r
                    .try_get::<Option<i64>>("", "password_version")
                    .map_err(|e| StoreError::backend(&e))?;
                stored.map(|v| v.max(0) as u64).unwrap_or(1)
            }
            None => 1,
        };
        txn.commit().await.map_err(|e| StoreError::backend(&e))?;
        Ok(new)
    }

    /// 当前密码版本号（与 `auth_gate_check` 同一条 SELECT，登录签发也走这里）
    async fn pwd_ver_read(&self, uid: &str) -> Result<Option<u64>, StoreError> {
        let Ok(id) = uid.parse::<i64>() else {
            tracing::warn!(uid, "pwd_ver_read：uid 非数值，按 None 处理");
            return Ok(None);
        };
        let row = self
            .db
            .query_one_raw(self.stmt(
                "SELECT password_version FROM sys_user WHERE user_id = ?",
                vec![id.into()],
            ))
            .await
            .map_err(|e| StoreError::backend(&e))?;
        match row {
            Some(r) => Ok(r
                .try_get::<Option<i64>>("", "password_version")
                .map_err(|e| StoreError::backend(&e))?
                .map(|v| std::cmp::max(v, 0) as u64)),
            None => Ok(None),
        }
    }

    /// 读取（S2 会话绑定 / S3 cache-aside 通用 GET）：过期视为 None 并惰性删除
    async fn get(&self, key: &str) -> Result<Option<String>, StoreError> {
        match KvEntity::find_by_id(key)
            .one(&self.db)
            .await
            .map_err(|e| StoreError::backend(&e))?
        {
            Some(m) if is_expired(m.expire_at) => {
                // 惰性清理：读时发现已过期即删除（等价 Redis 键自然过期后消失）。
                // 失败留痕与计数由 `purge_expired_key` 单一实现负责，本函数照常返回 None。
                self.purge_expired_key(key).await;
                Ok(None)
            }
            Some(m) => Ok(Some(m.kv_value)),
            None => Ok(None),
        }
    }

    /// 写入并带 TTL（对齐 Redis SETEX：值与 TTL 均无条件覆盖）
    async fn set_ex(&self, key: &str, val: &str, ttl_secs: u64) -> Result<(), StoreError> {
        let exp = now_secs() + ttl_secs as i64;
        self.upsert_kv(key, val, Some(exp)).await
    }

    /// b672：写入无过期时间的持久键（SIEM 导出游标等；`expire_at = NULL`）。
    /// 读路径 `get` 仅对 `Some(exp)` 判定过期；抢锁路径也以 `expire_at IS NOT NULL` 排除永久行。
    async fn set_persistent(&self, key: &str, val: &str) -> Result<(), StoreError> {
        self.upsert_kv(key, val, None).await
    }

    /// 原子抢占：事务内「惰性抢占过期行 → INSERT」，PK 冲突 = 已被未过期行占用
    async fn set_nx_ex(&self, key: &str, val: &str, ttl_secs: u64) -> Result<bool, StoreError> {
        let now = now_secs();
        let exp = now + ttl_secs as i64;
        let txn = self.db.begin().await.map_err(|e| StoreError::backend(&e))?;
        // ① 惰性抢占：仅删除同键**已过期**行（expire_at IS NOT NULL 排除永不过期行）
        txn.execute_raw(self.stmt(
            "DELETE FROM sys_shared_kv WHERE kv_key = ? AND expire_at IS NOT NULL AND expire_at <= ?",
            vec![key.to_owned().into(), now.into()],
        ))
        .await
        .map_err(|e| StoreError::backend(&e))?;
        // ② INSERT：PK 冲突 = 未过期行仍在 → 抢占失败（false）；真 DB 错误才 Err
        match txn
            .execute_raw(self.stmt(
                "INSERT INTO sys_shared_kv (kv_key, kv_value, expire_at) VALUES (?, ?, ?)",
                vec![key.to_owned().into(), val.to_owned().into(), exp.into()],
            ))
            .await
        {
            Ok(_) => {
                txn.commit().await.map_err(|e| StoreError::backend(&e))?;
                Ok(true)
            }
            Err(e) if is_unique_conflict(&e) => {
                let _ = txn.rollback().await;
                Ok(false)
            }
            Err(e) => Err(StoreError::backend(&e)),
        }
    }

    /// 原子取删：事务内 SELECT 备值 → DELETE，以 `rows_affected == 1` 判定赢家
    /// （并发 consume 只有一个删除成功；READ COMMITTED 下后到者的 DELETE WHERE
    /// 条件二次求值为 0 行；SQLite 串行写天然安全）
    async fn consume(&self, key: &str) -> Result<Option<String>, StoreError> {
        let txn = self.db.begin().await.map_err(|e| StoreError::backend(&e))?;
        let row = txn
            .query_one_raw(self.stmt(
                "SELECT kv_value, expire_at FROM sys_shared_kv WHERE kv_key = ?",
                vec![key.to_owned().into()],
            ))
            .await
            .map_err(|e| StoreError::backend(&e))?;
        let (value, valid) = match row {
            None => {
                txn.commit().await.map_err(|e| StoreError::backend(&e))?;
                return Ok(None);
            }
            Some(r) => {
                let v: String = r
                    .try_get::<String>("", "kv_value")
                    .map_err(|e| StoreError::backend(&e))?;
                let exp: Option<i64> = r
                    .try_get::<Option<i64>>("", "expire_at")
                    .map_err(|e| StoreError::backend(&e))?;
                // 过期行：值不返回，但仍走 DELETE 顺带清理
                (v, !is_expired(exp))
            }
        };
        let res = txn
            .execute_raw(self.stmt(
                "DELETE FROM sys_shared_kv WHERE kv_key = ?",
                vec![key.to_owned().into()],
            ))
            .await
            .map_err(|e| StoreError::backend(&e))?;
        txn.commit().await.map_err(|e| StoreError::backend(&e))?;
        Ok((valid && res.rows_affected() == 1).then_some(value))
    }

    /// 删除多键，返回实际删除条数
    async fn del(&self, keys: &[String]) -> Result<u64, StoreError> {
        if keys.is_empty() {
            return Ok(0);
        }
        let placeholders = vec!["?"; keys.len()].join(", ");
        let values: Vec<Value> = keys.iter().map(|k| k.clone().into()).collect();
        let res = self
            .db
            .execute_raw(self.stmt(
                &format!("DELETE FROM sys_shared_kv WHERE kv_key IN ({placeholders})"),
                values,
            ))
            .await
            .map_err(|e| StoreError::backend(&e))?;
        Ok(res.rows_affected())
    }

    /// 批量读：单条 `IN` 批查（b71：取代逐键点查——本文件 `delete_many` 已是同一形状）。
    /// 语义不变：缺失键 → None；已过期 → None（不做惰性删除，避免读放大写）；顺序跟随入参。
    async fn get_many(&self, keys: &[String]) -> Result<Vec<Option<String>>, StoreError> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let rows: Vec<KvModel> = KvEntity::find()
            .filter(KvColumn::KvKey.is_in(keys.iter().cloned()))
            .all(&self.db)
            .await
            .map_err(|e| StoreError::backend(&e))?;
        let by_key: std::collections::HashMap<&str, &KvModel> =
            rows.iter().map(|m| (m.kv_key.as_str(), m)).collect();
        Ok(keys
            .iter()
            .map(|k| {
                by_key
                    .get(k.as_str())
                    .filter(|m| !is_expired(m.expire_at))
                    .map(|m| m.kv_value.clone())
            })
            .collect())
    }

    /// 原子自增 + 首次 TTL（RATE_LIMIT_SCRIPT 语义：INCR 结果 1 时 EXPIRE；已有键不重置 TTL）
    async fn incr_with_ttl(&self, key: &str, ttl_secs: u64) -> Result<i64, StoreError> {
        // 并发首插竞态（两事务同时看到无键 → 双 INSERT 撞 PK）重试：重读后走 UPDATE 路径
        const MAX_RETRY: usize = 3;
        for _ in 0..MAX_RETRY {
            match self.try_incr_once(key, ttl_secs).await {
                Ok(n) => return Ok(n),
                Err(IncrErr::UniqueConflict) => continue,
                Err(IncrErr::Failed(e)) => return Err(e),
            }
        }
        // 文案**不带键名**：调用方会把这枚 `StoreError` 原样 `%e` 打进日志，而键名里含
        // 会话/用户标识（`online:{hash}`、`pwd_ver:{uid}`）——与 b90 那条"键名不落日志"
        // 同一条 C.9 口径。取数侧的归因不因此变模糊：调用点知道自己在增哪一个键，
        // 而"重试耗尽"本身已经是可行动的结局。
        Err(StoreError::Backend(
            "incr_with_ttl 并发冲突重试耗尽".to_string(),
        ))
    }

    /// 原子增量累加 + 首次 TTL（R6-Q AI 日配额；语义见 trait `add_with_ttl`）。
    async fn add_with_ttl(&self, key: &str, delta: i64, ttl_secs: u64) -> Result<i64, StoreError> {
        const MAX_RETRY: usize = 3;
        for _ in 0..MAX_RETRY {
            match self.try_add_once(key, delta, ttl_secs).await {
                Ok(n) => return Ok(n),
                Err(IncrErr::UniqueConflict) => continue,
                Err(IncrErr::Failed(e)) => return Err(e),
            }
        }
        Err(StoreError::Backend(
            "add_with_ttl 并发冲突重试耗尽".to_string(),
        ))
    }

    /// 剩余存活秒数。过期行按"键不存在"处理并惰性删除，与 `get` **同一判定口径**
    /// （两处不同源会出现"get 说没有、ttl 说还剩 5 秒"的自相矛盾响应）。
    async fn ttl(&self, key: &str) -> Result<Option<i64>, StoreError> {
        match KvEntity::find_by_id(key)
            .one(&self.db)
            .await
            .map_err(|e| StoreError::backend(&e))?
        {
            Some(m) if is_expired(m.expire_at) => {
                // 与 `get` 同一份清理实现：原先这里是 `let _ = …`，删除失败一次痕迹都不留
                self.purge_expired_key(key).await;
                Ok(None)
            }
            Some(m) => Ok(m.expire_at.map(|t| (t - now_secs()).max(0))),
            None => Ok(None),
        }
    }

    /// 原子自减（**连接计数专用**：ws_conn:{uid} 关闭侧递减，其它键族禁用——
    /// 本方法不携带 TTL 语义，减到 ≤0 即删行，对齐原 Lua `DECR + 条件 DEL`）。
    /// - 事务内 SELECT 当前值 → -1 → UPDATE；新值 ≤0 时 DELETE（等价 Redis 条件 DEL）；
    /// - 键不存在（或已过期）返回 -1 且不落行（对齐 Redis DECR 空键返回 -1、随后被 DEL 消失的语义）；
    /// - 串行化说明：同 set_nx_ex/consume 范式，SQLite 串行写天然安全；
    ///   MySQL/PG 下同键并发 DECR 由单条 UPDATE/DELETE 的行锁保证原子。
    /// 连接计数递减（b349 CAS 化：与 `try_incr_once` 同族——原 SELECT→Rust 算→
    /// UPDATE 字面量回写在并发下互相覆盖，连接断开事件被吞 ⇒ 计数虚高泄漏槽位）。
    /// 旧值比对 CAS 失败即回滚重读；decr 是"必须收敛"的计数语义（connect/disconnect
    /// 一一配对），重试上限放宽到 8 轮，耗尽 fail-closed 报错（调用方按存储故障处置）。
    async fn decr(&self, key: &str) -> Result<i64, StoreError> {
        const MAX_CAS_RETRY: usize = 8;
        // b349 形状锁约束：事务内删除/更新的错误必须以内联 `map_err(|e| StoreError::backend(&e))?`
        // 直上抛（expired_purge 锁的文本判据钉住该形态——事务结局与删除结局不得脱钩），
        // 不得提取共享闭包变量改变形状。
        for _ in 0..MAX_CAS_RETRY {
            let txn = self.db.begin().await.map_err(|e| StoreError::backend(&e))?;
            let row = txn
                .query_one_raw(self.stmt(
                    "SELECT kv_value, expire_at FROM sys_shared_kv WHERE kv_key = ?",
                    vec![key.to_owned().into()],
                ))
                .await
                .map_err(|e| StoreError::backend(&e))?;
            let cur: i64 = match row {
                None => {
                    txn.commit().await.map_err(|e| StoreError::backend(&e))?;
                    return Ok(-1);
                }
                Some(r) => {
                    let exp: Option<i64> = r
                        .try_get::<Option<i64>>("", "expire_at")
                        .map_err(|e| StoreError::backend(&e))?;
                    if is_expired(exp) {
                        // 过期行 = 键已消失（Redis 键自然过期语义）：按空键 -1 返回并顺带删行
                        txn.execute_raw(self.stmt(
                            "DELETE FROM sys_shared_kv WHERE kv_key = ?",
                            vec![key.to_owned().into()],
                        ))
                        .await
                        .map_err(|e| StoreError::backend(&e))?;
                        txn.commit().await.map_err(|e| StoreError::backend(&e))?;
                        return Ok(-1);
                    }
                    let val: String = r
                        .try_get::<String>("", "kv_value")
                        .map_err(|e| StoreError::backend(&e))?;
                    val.parse::<i64>().map_err(|_| {
                        StoreError::Corrupted(format!("decr：键 {key} 的值非整数: {val}"))
                    })?
                }
            };
            let new = cur.saturating_sub(1);
            let cas = if new <= 0 {
                // 归零即删行：CAS 条件同样要带旧值（并发 in/decr 交错时只有赢家删除）
                txn.execute_raw(self.stmt(
                    "DELETE FROM sys_shared_kv WHERE kv_key = ? AND kv_value = ?",
                    vec![key.to_owned().into(), cur.to_string().into()],
                ))
                .await
                .map_err(|e| StoreError::backend(&e))?
            } else {
                txn.execute_raw(self.stmt(
                    "UPDATE sys_shared_kv SET kv_value = ? WHERE kv_key = ? AND kv_value = ?",
                    vec![
                        new.to_string().into(),
                        key.to_owned().into(),
                        cur.to_string().into(),
                    ],
                ))
                .await
                .map_err(|e| StoreError::backend(&e))?
            };
            if cas.rows_affected() == 1 {
                txn.commit().await.map_err(|e| StoreError::backend(&e))?;
                return Ok(new);
            }
            // CAS 落空：并发改写，回滚重读重试
            let _ = txn.rollback().await;
        }
        Err(StoreError::Backend(format!(
            "decr：键 {key} 连续 CAS 竞争未收敛"
        )))
    }

    /// 续期既有键（连接计数专用，见 trait 契约）：UPDATE expire_at，行不存在或已过期
    /// = no-op 返回 false（过期行留给惰性清理，与本文件 get/ttl 同一口径）。
    async fn expire(&self, key: &str, ttl_secs: u64) -> Result<bool, StoreError> {
        let now = now_secs();
        let res = self
            .db
            .execute_raw(self.stmt(
                "UPDATE sys_shared_kv SET expire_at = ? \
                 WHERE kv_key = ? AND (expire_at IS NULL OR expire_at > ?)",
                vec![
                    (now + ttl_secs as i64).into(),
                    key.to_owned().into(),
                    now.into(),
                ],
            ))
            .await
            .map_err(|e| StoreError::backend(&e))?;
        Ok(res.rows_affected() > 0)
    }

    /// 分布式锁获取：事务内「抢占过期锁 → INSERT」，PK 冲突 = 仍被有效持有（返回 None）
    async fn lock_acquire(
        &self,
        key: &str,
        ttl_secs: u64,
    ) -> Result<Option<LockHandle>, StoreError> {
        let now = now_secs();
        let token = uuid::Uuid::new_v4().to_string();
        let exp = now + ttl_secs as i64;
        let txn = self.db.begin().await.map_err(|e| StoreError::backend(&e))?;
        // ① 抢占过期锁（对齐 Redis 键 TTL 到期后可被抢占的语义）
        //
        // ⚠️ §5.35 双轨契约（E-03 定性）：本段对 `sys_shared_lock` 使用**裸 SQL**
        // 而非 sea-orm 实体——**设计选择，勿"顺手统一"**：
        // 1. `shared_store` 是独立基础设施抽象（AGENTS.md A.1），禁止依赖
        //    `entity` 层，否则引入 entity ↔ shared_store 双向耦合；
        // 2. 本段为 CAS 抢占语义（DELETE 过期行 → INSERT NX → CAS 释放/续期），
        //    需要事务内精确控制语句顺序，ORM 封装反而增加间接层；
        // 3. **表结构演进须双维护**：`sys_shared_lock` 列变更时必须同步
        //    `src/entity/sys_shared_lock.rs`（ORM 侧消费：count/巡检）与本段
        //    裸 SQL（CAS 语义消费），两处均在集成测试覆盖下。
        txn.execute_raw(self.stmt(
            "DELETE FROM sys_shared_lock WHERE lock_key = ? AND expire_at <= ?",
            vec![key.to_owned().into(), now.into()],
        ))
        .await
        .map_err(|e| StoreError::backend(&e))?;
        // ② INSERT：PK 冲突 = 被持有（None）；并发两事务同时抢占过期锁时，
        //    后者 INSERT 撞 PK → 同样归为 None（前者赢得锁）
        match txn
            .execute_raw(self.stmt(
                "INSERT INTO sys_shared_lock (lock_key, lock_token, expire_at) VALUES (?, ?, ?)",
                vec![key.to_owned().into(), token.clone().into(), exp.into()],
            ))
            .await
        {
            Ok(_) => {
                txn.commit().await.map_err(|e| StoreError::backend(&e))?;
                Ok(Some(LockHandle {
                    key: key.to_string(),
                    token,
                }))
            }
            Err(e) if is_unique_conflict(&e) => {
                let _ = txn.rollback().await;
                Ok(None)
            }
            Err(e) => Err(StoreError::backend(&e)),
        }
    }

    /// 释放锁：CAS 删除（仅 token 匹配才删，防误删他实例的锁；幂等，0 行亦视为已释放）
    async fn lock_release(&self, handle: &LockHandle) -> Result<(), StoreError> {
        self.db
            .execute_raw(self.stmt(
                "DELETE FROM sys_shared_lock WHERE lock_key = ? AND lock_token = ?",
                vec![handle.key.clone().into(), handle.token.clone().into()],
            ))
            .await
            .map_err(|e| StoreError::backend(&e))?;
        Ok(())
    }

    /// 续期锁：CAS 更新（仅 token 匹配才延长；false = 锁已被他人持有/过期，应中止当前任务）
    async fn lock_renew(&self, handle: &LockHandle, ttl_secs: u64) -> Result<bool, StoreError> {
        let exp = now_secs() + ttl_secs as i64;
        let res = self
            .db
            .execute_raw(self.stmt(
                "UPDATE sys_shared_lock SET expire_at = ? WHERE lock_key = ? AND lock_token = ?",
                vec![
                    exp.into(),
                    handle.key.clone().into(),
                    handle.token.clone().into(),
                ],
            ))
            .await
            .map_err(|e| StoreError::backend(&e))?;
        Ok(res.rows_affected() == 1)
    }

    /// 强退/踢线单会话：**单事务**完成吊销登记 + online/sso:at 删除
    /// （S1/S2 同库真原子；对齐 monitor_online_handler.rs:475-505 /
    /// sys_tenant_service.rs:2447-2452 的 Lua 三键语义）
    async fn revoke_session(&self, token_hash: &str, blacklist_ttl: u64) -> Result<(), StoreError> {
        let now = now_secs();
        let exp = now + blacklist_ttl as i64;
        let online_key = format!("online:{token_hash}");
        let sso_at_key = format!("sso:at:{token_hash}");
        // 并发首插竞态（两事务同时看到无吊销行）重试：重读后走 UPDATE max 路径
        for _ in 0..3 {
            let txn = self.db.begin().await.map_err(|e| StoreError::backend(&e))?;
            // ① 吊销登记（S1 权威层）：已有行取 expire_at 更大值；trait 无 source 参数，
            //    monitor 强退/租户踢线统一按 'logout' 归类（均阻断，见 mod.rs trait 注释）。
            //    b583：条件 UPDATE 单语句完成「存在且新值更大才推进」，避免 SELECT 旧值后
            //    并发覆盖缩短 TTL；0 行时再判断缺失插入（并发首插冲突回滚重试）。
            let updated = txn
                .execute_raw(self.stmt(
                    "UPDATE sys_token_revocation SET expire_at = ?, source = ? \
                     WHERE token_hash = ? AND expire_at < ?",
                    vec![
                        exp.into(),
                        "logout".to_owned().into(),
                        token_hash.to_owned().into(),
                        exp.into(),
                    ],
                ))
                .await
                .map_err(|e| StoreError::backend(&e))?;
            if updated.rows_affected() == 0 {
                let existing = txn
                    .query_one_raw(self.stmt(
                        "SELECT expire_at FROM sys_token_revocation WHERE token_hash = ?",
                        vec![token_hash.to_owned().into()],
                    ))
                    .await
                    .map_err(|e| StoreError::backend(&e))?;
                if existing.is_none() {
                    match txn
                        .execute_raw(self.stmt(
                            "INSERT INTO sys_token_revocation (token_hash, expire_at, source) VALUES (?, ?, ?)",
                            vec![
                                token_hash.to_owned().into(),
                                exp.into(),
                                "logout".to_owned().into(),
                            ],
                        ))
                        .await
                    {
                        Ok(_) => {}
                        Err(e) if is_unique_conflict(&e) => {
                            let _ = txn.rollback().await;
                            continue; // 并发首插：重试后条件 UPDATE 可见，按 max 语义收敛
                        }
                        Err(e) => return Err(StoreError::backend(&e)),
                    }
                }
            }
            // ② online + sso:at 同生共死（Lua KEYS[2]/KEYS[3] 的 DEL）
            txn.execute_raw(self.stmt(
                "DELETE FROM sys_shared_kv WHERE kv_key IN (?, ?)",
                vec![online_key.clone().into(), sso_at_key.clone().into()],
            ))
            .await
            .map_err(|e| StoreError::backend(&e))?;
            txn.commit().await.map_err(|e| StoreError::backend(&e))?;
            return Ok(());
        }
        // 同 `incr_with_ttl` 那一支：**令牌哈希不得进错误文案**（AGENTS C.9）。
        // 这条错误会从租户踢线/监控强退两条路径被 `%e` 打进日志，而哈希是**稳定的**
        // 会话标识 —— 拿到日志的人能用它把同一条会话在多个批次里串起来，
        // 而"是哪一条"对处置没有增量（失败的这一条要么已被运行时键拦下，要么整批重试）。
        Err(StoreError::Backend(
            "revoke_session 并发冲突重试耗尽".to_string(),
        ))
    }

    /// 全量吊销某用户 SSO 令牌（sso_service.rs:2510-2572 revoke_user_sso_tokens 语义照搬，
    /// Set 集合以 sys_shared_kv 中的 JSON 数组字符串承载）：
    /// - AT 侧：读 `sso:user_at:{uid}` 数组 → 逐 hash 悬空自愈（绑定不存在跳过且不计数）
    ///   → 删 `sso:at:{hash}` + `online:{hash}` → DEL 整个索引键（原实现非逐成员 SREM）；
    /// - RT 侧：读 `sso:user_rt:{uid}` 数组 → 逐 hash 删 `sso:rt:{hash}` → DEL 索引键；
    /// - 返回真实吊销数。与原函数一致**不做 blacklist 拉黑**（不透明令牌删除即失效）。
    async fn revoke_all_for_user(&self, uid: &str) -> Result<u64, StoreError> {
        let mut count: u64 = 0;

        // AT 侧（对齐 sso_service.rs:2511-2544）；索引损坏/读取失败按原语义上抛（Corrupted/Backend）
        let at_set_key = format!("sso:user_at:{uid}");
        let mut at_hashes: Vec<String> = self.set_members(&at_set_key).await?;
        // b281：索引是加速结构而非权威事实源——并发 set_add 的读改写可丢成员，
        // 按绑定 user_id 全量扫描找回（两档共用同一判据，避免漏吊销已停用用户）。
        for hash in crate::shared_store::binding_hashes_for_user(self, "sso:at:", uid).await? {
            if !at_hashes.contains(&hash) {
                at_hashes.push(hash);
            }
        }
        for h in &at_hashes {
            let at_key = format!("sso:at:{h}");
            if self.get(&at_key).await?.is_some() {
                // 绑定存在才算真吊销（EXISTS 悬空自愈：绑定已自然过期的成员删除 no-op、跳过）
                self.del(&[at_key, format!("online:{h}")]).await?;
                count += 1;
            }
        }
        if !at_hashes.is_empty() {
            self.del(std::slice::from_ref(&at_set_key)).await?;
            // b102：打印实际吊销数，而非索引成员数（两者在悬空成员存在时不相等）
            tracing::info!(user_id = %uid, "已全量吊销用户 SSO access_token count={}", count);
        }

        // RT 侧（对齐 sso_service.rs:2547-2571；RT 轮换链必须与 AT 同生命周期终止）
        let rt_set_key = format!("sso:user_rt:{uid}");
        let mut rt_hashes: Vec<String> = self.set_members(&rt_set_key).await?;
        // b281：同 AT 侧，索引丢成员时按绑定归属扫描兜底（RT 轮换链必须与 AT 同生命周期终止）
        for hash in crate::shared_store::binding_hashes_for_user(self, "sso:rt:", uid).await? {
            if !rt_hashes.contains(&hash) {
                rt_hashes.push(hash);
            }
        }
        let mut rt_count: u64 = 0;
        for h in &rt_hashes {
            let rt_key = format!("sso:rt:{h}");
            if self.get(&rt_key).await?.is_some() {
                self.del(&[rt_key]).await?;
                rt_count += 1;
            }
        }
        if !rt_hashes.is_empty() {
            self.del(std::slice::from_ref(&rt_set_key)).await?;
            tracing::info!(user_id = %uid, "已全量吊销用户 SSO refresh_token count={}", rt_count);
        }
        Ok(count + rt_count)
    }

    /// 集合添加成员并刷新 TTL（对齐 Redis SADD+EXPIRE）。
    ///
    /// b586：原实现为 `get`→append→`set_ex` 两段读改写，同键并发 set_add 会互相覆盖
    /// 丢成员；`sso:sess:{uid}`（浏览器 SSO 登录会话索引）只认该集合，没有绑定扫描兜底，
    /// 丢成员会直接导致 `end_session` 跨端拉黑漏掉有效会话。现改为 CAS 重试闭环：
    /// 读旧值与旧过期时间 → 条件 UPDATE（或插入）→ 0 行视为并发改写并重读重试；
    /// 连续竞争耗尽 fail-closed 返回 Err，不静默丢成员。
    async fn set_add(&self, key: &str, member: &str, ttl_secs: u64) -> Result<(), StoreError> {
        for _ in 0..32u32 {
            let row = self
                .db
                .query_one_raw(self.stmt(
                    "SELECT kv_value, expire_at FROM sys_shared_kv WHERE kv_key = ?",
                    vec![key.to_owned().into()],
                ))
                .await
                .map_err(|e| StoreError::backend(&e))?;
            let Some(r) = row else {
                let exp = now_secs() + ttl_secs as i64;
                let json = serde_json::to_string(&[member])
                    .map_err(|e| StoreError::Corrupted(format!("集合序列化失败 {key}: {e}")))?;
                match self
                    .db
                    .execute_raw(self.stmt(
                        "INSERT INTO sys_shared_kv (kv_key, kv_value, expire_at) VALUES (?, ?, ?)",
                        vec![key.to_owned().into(), json.into(), exp.into()],
                    ))
                    .await
                {
                    Ok(_) => return Ok(()),
                    Err(e) if is_unique_conflict(&e) => continue,
                    Err(e) => return Err(StoreError::backend(&e)),
                }
            };
            let old_value: String = r
                .try_get::<String>("", "kv_value")
                .map_err(|e| StoreError::backend(&e))?;
            let old_expire: Option<i64> = r
                .try_get::<Option<i64>>("", "expire_at")
                .map_err(|e| StoreError::backend(&e))?;
            let mut members: Vec<String> = if is_expired(old_expire) {
                Vec::new()
            } else {
                serde_json::from_str(&old_value)
                    .map_err(|e| StoreError::Corrupted(format!("集合键损坏 {key}: {e}")))?
            };
            if !members.iter().any(|m| m == member) {
                members.push(member.to_string());
            }
            let json = serde_json::to_string(&members)
                .map_err(|e| StoreError::Corrupted(format!("集合序列化失败 {key}: {e}")))?;
            let new_exp = Some(now_secs() + ttl_secs as i64);
            if self
                .cas_replace_kv(key, &old_value, old_expire, &json, new_exp)
                .await?
            {
                return Ok(());
            }
        }
        Err(StoreError::Backend(
            "集合键 set_add 并发 CAS 重试耗尽".to_string(),
        ))
    }

    /// 集合移除成员：JSON 数组 remove→条件回写；移除后为空则条件删整键
    /// （等价 Redis「空集合键自动消失」）。键不存在/已过期/成员不在 = 幂等成功。
    /// 注意回写保留原 `expire_at`（对齐 SREM 不触碰 TTL 的语义，不续期）。
    ///
    /// b586：原实现先读行再无条件 `del`/`upsert_kv`，并发 `set_add` 的新成员会被
    /// 旧快照覆盖或整键误删。现改为与 `set_add` 同一套旧值 CAS 重试闭环。
    async fn set_rem(&self, key: &str, member: &str) -> Result<(), StoreError> {
        for _ in 0..32u32 {
            let row = self
                .db
                .query_one_raw(self.stmt(
                    "SELECT kv_value, expire_at FROM sys_shared_kv WHERE kv_key = ?",
                    vec![key.to_owned().into()],
                ))
                .await
                .map_err(|e| StoreError::backend(&e))?;
            let Some(r) = row else {
                return Ok(()); // 键不存在：成员必然不在，幂等
            };
            let old_value: String = r
                .try_get::<String>("", "kv_value")
                .map_err(|e| StoreError::backend(&e))?;
            let old_expire: Option<i64> = r
                .try_get::<Option<i64>>("", "expire_at")
                .map_err(|e| StoreError::backend(&e))?;
            if is_expired(old_expire) {
                return Ok(()); // 已过期 = 等价键已消失（惰性清理留给 get 路径），幂等成功
            }
            let members: Vec<String> = serde_json::from_str(&old_value)
                .map_err(|e| StoreError::Corrupted(format!("集合键损坏 {key}: {e}")))?;
            let original_len = members.len();
            let remaining: Vec<String> = members
                .into_iter()
                .filter(|x| x.as_str() != member)
                .collect();
            if remaining.len() == original_len {
                return Ok(());
            }
            if remaining.is_empty() {
                if self.cas_delete_kv(key, &old_value, old_expire).await? {
                    return Ok(());
                }
                continue;
            }
            let json = serde_json::to_string(&remaining)
                .map_err(|e| StoreError::Corrupted(format!("集合序列化失败 {key}: {e}")))?;
            if self
                .cas_replace_kv(key, &old_value, old_expire, &json, old_expire)
                .await?
            {
                return Ok(());
            }
        }
        Err(StoreError::Backend(
            "集合键 set_rem 并发 CAS 重试耗尽".to_string(),
        ))
    }

    /// 集合全量成员：JSON 数组解析；键不存在/已过期 = 空集（等价 SMEMBERS 空键语义）
    async fn set_members(&self, key: &str) -> Result<Vec<String>, StoreError> {
        match self.get(key).await? {
            Some(json) => serde_json::from_str(&json)
                .map_err(|e| StoreError::Corrupted(format!("集合键损坏 {key}: {e}"))),
            None => Ok(Vec::new()),
        }
    }

    /// 模式匹配键扫描：LIKE 前缀收窄（可选）+ glob_match 精确过滤，排除已过期行
    async fn scan(&self, pattern: &str, max: Option<usize>) -> Result<Vec<String>, StoreError> {
        if max == Some(0) {
            return Ok(Vec::new());
        }

        // 无通配符：退化为精确点查
        if !pattern.contains('*') {
            let row = self
                .db
                .query_one_raw(self.stmt(
                    "SELECT kv_key, expire_at FROM sys_shared_kv WHERE kv_key = ?",
                    vec![pattern.to_owned().into()],
                ))
                .await
                .map_err(|e| StoreError::backend(&e))?;
            return Ok(match row {
                Some(r) => {
                    let exp: Option<i64> = r
                        .try_get::<Option<i64>>("", "expire_at")
                        .map_err(|e| StoreError::backend(&e))?;
                    if is_expired(exp) {
                        Vec::new()
                    } else {
                        vec![pattern.to_string()]
                    }
                }
                None => Vec::new(),
            });
        }

        // 前缀优化：项目键规范均为 `前缀*` 形态（pattern 无前导 *）→ LIKE 'prefix%' 收窄。
        // 前缀含 LIKE 通配符（%/_/\）时放弃优化走全表（键为服务端生成、实际不会出现）。
        let prefix = pattern.split('*').next().unwrap_or("");
        let like_safe = !prefix.is_empty()
            && !prefix.contains('%')
            && !prefix.contains('_')
            && !prefix.contains('\\');
        let (sql, values) = if like_safe {
            (
                "SELECT kv_key, expire_at FROM sys_shared_kv WHERE kv_key LIKE ?".to_string(),
                vec![format!("{prefix}%").into()],
            )
        } else {
            (
                "SELECT kv_key, expire_at FROM sys_shared_kv".to_string(),
                Vec::new(),
            )
        };
        let rows = self
            .db
            .query_all_raw(self.stmt(&sql, values))
            .await
            .map_err(|e| StoreError::backend(&e))?;
        let mut keys: Vec<String> = Vec::new();
        for r in rows {
            let key: String = r
                .try_get::<String>("", "kv_key")
                .map_err(|e| StoreError::backend(&e))?;
            let exp: Option<i64> = r
                .try_get::<Option<i64>>("", "expire_at")
                .map_err(|e| StoreError::backend(&e))?;
            if is_expired(exp) {
                continue; // 排除已过期行（等价 Redis 键自然消失）
            }
            if glob_match(pattern, &key) {
                keys.push(key);
                if let Some(n) = max
                    && keys.len() >= n
                {
                    // 截断语义对齐 utils::redis::scan_keys：达硬上限即停 + warn（只读展示用）
                    tracing::warn!("scan 达到上限 {n}（pattern={pattern}），提前停止扫描（截断）");
                    keys.truncate(n);
                    break;
                }
            }
        }
        Ok(keys)
    }

    /// 存活探测：DB ping
    async fn ping(&self) -> Result<(), StoreError> {
        self.db.ping().await.map_err(|e| StoreError::backend(&e))
    }

    /// 运行摘要：三承载表行计数（redis 档为 INFO 文本，消费端按 kind 区分解析）
    async fn info_summary(&self) -> Result<String, StoreError> {
        let kv = self.count_table("sys_shared_kv").await?;
        let locks = self.count_table("sys_shared_lock").await?;
        let revocations = self.count_table("sys_token_revocation").await?;
        Ok(format!(
            "mode=local kv_entries={kv} shared_locks={locks} revocations={revocations}"
        ))
    }
}

impl LocalStore {
    /// 计数单表（表名仅由 info_summary 传入字面量，无注入面）
    async fn count_table(&self, table: &str) -> Result<i64, StoreError> {
        let sql = format!("SELECT COUNT(*) AS cnt FROM {table}");
        let row = self
            .db
            .query_one_raw(self.stmt(&sql, Vec::new()))
            .await
            .map_err(|e| StoreError::backend(&e))?;
        match row {
            Some(r) => r
                .try_get::<i64>("", "cnt")
                .map_err(|e| StoreError::backend(&e)),
            None => Err(StoreError::Backend(format!("COUNT 无行: {table}"))),
        }
    }

    /// incr_with_ttl 单次尝试（返回 UniqueConflict 供上层重试）。
    ///
    /// b349：原实现是 SELECT → Rust 计算 → UPDATE 字面量回写——两个并发事务
    /// 在 REPEATABLE READ / READ COMMITTED 下都读到 `cur=0`，各自回写 `1`
    /// （丢失更新），计数被稀释：登录失败锁定（≤5 次）与 `login_ip` 限流在
    /// local 档（默认零配置档，生产载体 MySQL/PG 池化连接）下被并发坏密码
    /// 请求绕过。Redis 档是原子 Lua 不受影响，唯独 local 档的 UPDATE 路径
    /// 漏了并发防护。修复为**旧值比对 CAS**：`UPDATE ... WHERE kv_value =
    /// <读到的旧值>`，`rows_affected == 0` 即并发改写，回滚重读重试；连续
    /// 竞争则 fail-closed 报错（消费方对 `Failed` 的处置是 503，绝不静默
    /// 放行）。所有 SQL 方言语义一致，不依赖 `kv_value + 1` 的隐式类型转换。
    async fn try_incr_once(&self, key: &str, ttl_secs: u64) -> Result<i64, IncrErr> {
        // 无捕获闭包为 Copy，可反复作为 map_err 的 FnOnce 消费
        let failed = |e: DbErr| IncrErr::Failed(StoreError::backend(&e));
        let now = now_secs();
        for _ in 0..4u32 {
            let txn = self.db.begin().await.map_err(failed)?;
            let row = txn
                .query_one_raw(self.stmt(
                    "SELECT kv_value, expire_at FROM sys_shared_kv WHERE kv_key = ?",
                    vec![key.to_owned().into()],
                ))
                .await
                .map_err(failed)?;
            if let Some(r) = row {
                let val: String = r.try_get::<String>("", "kv_value").map_err(failed)?;
                let exp: Option<i64> = r.try_get::<Option<i64>>("", "expire_at").map_err(failed)?;
                if !is_expired(exp) {
                    // 未过期：cur + 1，保留原 expire_at（对齐 Redis INCR 不重置 TTL）
                    let cur = val.parse::<i64>().map_err(|_| {
                        IncrErr::Failed(StoreError::Corrupted(format!(
                            "incr_with_ttl：键 {key} 的值非整数: {val}"
                        )))
                    })?;
                    // saturating：计数器溢出不应 panic（b348 TTL 口径同族）
                    let new = cur.saturating_add(1);
                    let cas = txn
                        .execute_raw(self.stmt(
                            "UPDATE sys_shared_kv SET kv_value = ? WHERE kv_key = ? AND kv_value = ?",
                            vec![
                                new.to_string().into(),
                                key.to_owned().into(),
                                val.clone().into(),
                            ],
                        ))
                        .await;
                    match cas {
                        Ok(res) if res.rows_affected() == 1 => {
                            txn.commit().await.map_err(failed)?;
                            return Ok(new);
                        }
                        // 旧值比对落空：并发改写，回滚重读重试
                        Ok(_) => {
                            let _ = txn.rollback().await;
                            continue;
                        }
                        Err(e) => return Err(failed(e)),
                    }
                }
                // 已过期：等价键已消失 → 删除后按首次自增处理
                txn.execute_raw(self.stmt(
                    "DELETE FROM sys_shared_kv WHERE kv_key = ?",
                    vec![key.to_owned().into()],
                ))
                .await
                .map_err(failed)?;
            }
            // 首次自增：new = 1 且设置 TTL（RATE_LIMIT_SCRIPT 的 INCR==1 → EXPIRE 分支）
            let exp = now + ttl_secs as i64;
            match txn
                .execute_raw(self.stmt(
                    "INSERT INTO sys_shared_kv (kv_key, kv_value, expire_at) VALUES (?, ?, ?)",
                    vec![key.to_owned().into(), "1".to_owned().into(), exp.into()],
                ))
                .await
            {
                Ok(_) => {
                    txn.commit().await.map_err(failed)?;
                    return Ok(1);
                }
                Err(e) if is_unique_conflict(&e) => {
                    let _ = txn.rollback().await;
                    return Err(IncrErr::UniqueConflict);
                }
                Err(e) => return Err(failed(e)),
            }
        }
        Err(IncrErr::Failed(StoreError::Backend(format!(
            "incr_with_ttl：键 {key} 连续 CAS 竞争未收敛（并发改写过热）"
        ))))
    }

    /// `add_with_ttl` 单次尝试：与 [`Self::try_incr_once`] 同一 CAS 防线，只是增量为
    /// 调用方给定的 `delta`（且支持负增量回滚与 0 读取）。
    async fn try_add_once(&self, key: &str, delta: i64, ttl_secs: u64) -> Result<i64, IncrErr> {
        let failed = |e: DbErr| IncrErr::Failed(StoreError::backend(&e));
        let now = now_secs();
        for _ in 0..4u32 {
            let txn = self.db.begin().await.map_err(failed)?;
            let row = txn
                .query_one_raw(self.stmt(
                    "SELECT kv_value, expire_at FROM sys_shared_kv WHERE kv_key = ?",
                    vec![key.to_owned().into()],
                ))
                .await
                .map_err(failed)?;
            if let Some(r) = row {
                let val: String = r.try_get::<String>("", "kv_value").map_err(failed)?;
                let exp: Option<i64> = r.try_get::<Option<i64>>("", "expire_at").map_err(failed)?;
                if !is_expired(exp) {
                    let cur = val.parse::<i64>().map_err(|_| {
                        IncrErr::Failed(StoreError::Corrupted(format!(
                            "add_with_ttl：键 {key} 的值非整数: {val}"
                        )))
                    })?;
                    let new = if delta < 0 {
                        cur.saturating_add(delta).max(0)
                    } else {
                        cur.saturating_add(delta)
                    };
                    if delta == 0 {
                        let _ = txn.rollback().await;
                        return Ok(cur);
                    }
                    let cas = txn
                        .execute_raw(self.stmt(
                            "UPDATE sys_shared_kv SET kv_value = ? WHERE kv_key = ? AND kv_value = ?",
                            vec![
                                new.to_string().into(),
                                key.to_owned().into(),
                                val.clone().into(),
                            ],
                        ))
                        .await;
                    match cas {
                        Ok(res) if res.rows_affected() == 1 => {
                            txn.commit().await.map_err(failed)?;
                            return Ok(new);
                        }
                        Ok(_) => {
                            let _ = txn.rollback().await;
                            continue;
                        }
                        Err(e) => return Err(failed(e)),
                    }
                }
                // 已过期：等价键已消失 → 删除后按首次写入处理
                txn.execute_raw(self.stmt(
                    "DELETE FROM sys_shared_kv WHERE kv_key = ?",
                    vec![key.to_owned().into()],
                ))
                .await
                .map_err(failed)?;
            }
            if delta <= 0 {
                let _ = txn.rollback().await;
                return Ok(0);
            }
            let exp = now + ttl_secs as i64;
            match txn
                .execute_raw(self.stmt(
                    "INSERT INTO sys_shared_kv (kv_key, kv_value, expire_at) VALUES (?, ?, ?)",
                    vec![key.to_owned().into(), delta.to_string().into(), exp.into()],
                ))
                .await
            {
                Ok(_) => {
                    txn.commit().await.map_err(failed)?;
                    return Ok(delta);
                }
                Err(e) if is_unique_conflict(&e) => {
                    let _ = txn.rollback().await;
                    return Err(IncrErr::UniqueConflict);
                }
                Err(e) => return Err(failed(e)),
            }
        }
        Err(IncrErr::Failed(StoreError::Backend(format!(
            "add_with_ttl：键 {key} 连续 CAS 竞争未收敛（并发改写过热）"
        ))))
    }
}

/// incr_with_ttl 单次尝试的错误分类（并发首插竞态可重试）
enum IncrErr {
    UniqueConflict,
    Failed(StoreError),
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 独立临时库构造（sqlite::memory: 在 sea-orm 连接池下会多连接多库，必须落盘文件）。
    /// 建表用生产同源 `ensure_shared_store_tables`（CREATE IF NOT EXISTS 幂等）；
    /// auth_gate 测试额外自建最小 sys_user / sys_tenant 投影表（仅含被查列）。
    async fn new_store() -> (LocalStore, DatabaseConnection, std::path::PathBuf) {
        let path =
            std::env::temp_dir().join(format!("lstore_test_{}.db", uuid::Uuid::new_v4().simple()));
        let url = format!(
            "sqlite://{}?mode=rwc",
            path.to_string_lossy().replace('\\', "/")
        );
        let db = sea_orm::Database::connect(&url)
            .await
            .expect("连接临时测试库失败");
        crate::initialize::schema::create_shared_store_tables(&db)
            .await
            .expect("建共享态三表失败");
        (LocalStore::new(db.clone()), db, path)
    }

    /// auth_gate_check 依赖的最小 sys_user / sys_tenant 表（仅被查列，方言 SQLite）
    async fn ensure_auth_projection_tables(db: &DatabaseConnection) {
        for ddl in [
            "CREATE TABLE IF NOT EXISTS sys_user (
                user_id BIGINT NOT NULL PRIMARY KEY,
                password_version BIGINT NULL
            )",
            "CREATE TABLE IF NOT EXISTS sys_tenant (
                tenant_id BIGINT NOT NULL PRIMARY KEY,
                status VARCHAR(8) NULL,
                expire_time DATETIME NULL
            )",
        ] {
            db.execute_raw(Statement::from_string(
                db.get_database_backend(),
                ddl.to_string(),
            ))
            .await
            .expect("建 auth 投影表失败");
        }
    }

    /// 读取 sys_shared_kv 行原始 expire_at（用于验证 set_rem 不触碰 TTL）
    async fn kv_expire_at(db: &DatabaseConnection, key: &str) -> Option<i64> {
        let row = db
            .query_one_raw(Statement::from_sql_and_values(
                db.get_database_backend(),
                "SELECT expire_at FROM sys_shared_kv WHERE kv_key = ?",
                vec![key.to_owned().into()],
            ))
            .await
            .expect("查询 expire_at 失败")
            .expect("sys_shared_kv 行应存在");
        row.try_get::<Option<i64>>("", "expire_at")
            .expect("读取 expire_at 失败")
    }

    fn past_exp() -> i64 {
        now_secs() - 3600
    }

    #[tokio::test]
    async fn kv_get_set_overwrite_and_ttl_expiry_lifecycle() {
        let (s, _db, path) = new_store().await;
        // 未知名 None
        assert_eq!(s.get("k:life").await.unwrap(), None);
        // 写入 + 读取
        s.set_ex("k:life", "v1", 100).await.unwrap();
        assert_eq!(s.get("k:life").await.unwrap().as_deref(), Some("v1"));
        // SETEX 语义：无条件覆盖值
        s.set_ex("k:life", "v2", 100).await.unwrap();
        assert_eq!(s.get("k:life").await.unwrap().as_deref(), Some("v2"));
        // ttl=0 → 立即过期：读为 None 且惰性删除（行消失）
        s.set_ex("k:dead", "x", 0).await.unwrap();
        assert_eq!(s.get("k:dead").await.unwrap(), None);
        assert_eq!(
            s.get("k:dead").await.unwrap(),
            None,
            "第二次读仍为 None（行已删）"
        );
        let _ = std::fs::remove_file(path);
    }

    /// 惰性清理必须**走通道**：`get` 与 `ttl` 两处共用 `purge_expired_key`，
    /// 该实现把结局交给 `store_outcome::note_delete`（失败留痕 + 计数）。
    ///
    /// 立项形状（本批实测）：原先两处各写一遍 DELETE，一处 `tracing::debug!`、一处
    /// `let _ =` —— 删除一直失败也不会有任何可见信号，代价是 `sys_shared_kv` 只增不减，
    /// 而"清理在跑"与"清理从未成功"在观测面上逐字节同形（AGENTS ⑥）。
    #[tokio::test]
    async fn expired_purge_is_observed_through_the_shared_channel() {
        use crate::common::store_outcome::{Site, WriteAck, write_count};

        let (s, _db, path) = new_store().await;
        let done_before = write_count(Site::LocalKeyPurge, WriteAck::Done);

        //   ① `get` 一支：读到过期行 ⇒ 通道前进，且行真的消失
        s.set_ex("k:purge:get", "x", 0).await.unwrap();
        assert_eq!(s.get("k:purge:get").await.unwrap(), None);
        let after_get = write_count(Site::LocalKeyPurge, WriteAck::Done);
        assert!(
            after_get > done_before,
            "`get` 的惰性删除没有走通道（计数一次都没前进）：前 {done_before} 后 {after_get}"
        );

        //   ② `ttl` 一支：**独立**前进一次——两处若共用实现漏了一处，这一条就红
        //     （盘上变异：把 `ttl` 换回 `let _ = …` ⇒ 本条与形状锁各红自己那条）
        s.set_ex("k:purge:ttl", "y", 0).await.unwrap();
        assert_eq!(s.ttl("k:purge:ttl").await.unwrap(), None);
        let after_ttl = write_count(Site::LocalKeyPurge, WriteAck::Done);
        assert!(
            after_ttl > after_get,
            "`ttl` 的惰性删除没有走通道（原先正是 `let _ =` 那一支）：① 后 {after_get} ② 后 {after_ttl}"
        );

        //   ③ 对照组：未过期键必须**不**走清理分支。判据取"读数本身"而不是全局计数
        //     ——计数是进程累计的，并行用例都在推动它，拿它做相等断言就是让绿红由并行度
        //     决定（AGENTS ④）；而 `ttl` 回了 `Some(n)` 就结构上证明没进过期分支。
        s.set_ex("k:purge:alive", "z", 600).await.unwrap();
        assert_eq!(s.get("k:purge:alive").await.unwrap().as_deref(), Some("z"));
        let live_ttl = s.ttl("k:purge:alive").await.unwrap();
        assert!(
            matches!(live_ttl, Some(n) if n > 0 && n <= 600),
            "未过期键的 ttl 必须返回剩余秒数而不是 None（None = 走了过期分支 ⇒ 行会被删）：{live_ttl:?}"
        );

        let _ = std::fs::remove_file(path);
    }

    /// 形状锁：两处读取点都只许经单一实现清理，清理实现只许经通道记结局。
    ///
    /// 行为用例证明"通了"，这一把证明"没有第二份实现"（㉘）——两者互相顶不了：
    /// 把 `ttl` 复制成第二条裸 DELETE 时行为用例仍然全绿（它只判自己那一支走没走通道）。
    #[test]
    fn expired_purge_has_exactly_one_implementation() {
        let cfg = crate::common::prod_scan::Scan {
            comments: crate::common::prod_scan::Comments::Drop,
            ..Default::default()
        };
        let file = crate::common::prod_scan::prod_file("src/shared_store/local_store.rs", &cfg);
        crate::common::prod_scan::require_volume(
            std::slice::from_ref(&file),
            1,
            300,
            "惰性清理单一实现锁",
        );
        let view = file.text();
        assert!(
            purge_route_gaps(&view).is_empty(),
            "惰性清理的接线不合规（{} 条）：\n{}",
            purge_route_gaps(&view).len(),
            purge_route_gaps(&view).join("\n")
        );

        //   反证一：把 ttl 换回缺陷形状（`let _ = …` 裸删）必须被点名
        let synth_letdrop = view.replace(
            "self.purge_expired_key(key).await;\n                Ok(None)\n            }\n            Some(m) => Ok(m.expire_at",
            "let _ = self.db.execute_raw(self.stmt(\"DELETE FROM sys_shared_kv WHERE kv_key = ?\", \
             vec![key.to_owned().into()])).await;\n                Ok(None)\n            }\n            Some(m) => Ok(m.expire_at",
        );
        assert_ne!(
            synth_letdrop, view,
            "合成夹具没换成功（生产码那一支的文本形状变了）⇒ 这条反证等于没跑（⑥）"
        );
        let g1 = purge_route_gaps(&synth_letdrop);
        assert!(
            g1.iter().any(|g| g.contains("ttl")),
            "`ttl` 退回裸删除必须被点名，实测 {g1:?}"
        );

        //   反证二：清理实现绕开通道（自己 `let _ =` / 只 debug 不留痕）必须被点名
        let synth_bypass = view.replace("note_delete(", "let _ = note_dead(");
        assert_ne!(synth_bypass, view, "合成夹具没换成功 ⇒ 这条反证等于没跑");
        let g2 = purge_route_gaps(&synth_bypass);
        assert!(
            g2.iter().any(|g| g.contains("通道")),
            "清理实现绕开通道必须被点名，实测 {g2:?}"
        );

        //   反证三：合规形状不得被报（否则每轮必红、结局是被放宽，⑯(c)）
        assert!(
            purge_route_gaps(&synth_bypass.replace("let _ = note_dead(", "note_delete("))
                .is_empty(),
            "还原后的合规形状仍被报 ⇒ 判据读的不是事实"
        );

        //   反证四：签名重新返回结局类型必须被点名（⑥ 的签名级负向锁）。
        //   这一支的成立前提是真的：本函数**曾经**返回 `WriteAck`，而两个调用点
        //   都是语句形、类型没有 `#[must_use]` ⇒ 丢掉结局在编译期无声。
        let synth_returns = view.replace(
            "async fn purge_expired_key(&self, key: &str) {",
            "async fn purge_expired_key(&self, key: &str) -> crate::common::store_outcome::WriteAck {",
        );
        assert_ne!(
            synth_returns, view,
            "合成夹具没换成功 ⇒ 这条反证等于没跑（⑥）"
        );
        let g4 = purge_route_gaps(&synth_returns);
        assert!(
            g4.iter().any(|g| g.contains("返回结局类型")),
            "签名重新返回结局必须被点名，实测 {g4:?}"
        );
        //   同一条腿的**方向相反**对照：真实视图不得报这一条（否则"不返回结局"也红）
        assert!(
            !purge_route_gaps(&view)
                .iter()
                .any(|g| g.contains("返回结局类型")),
            "当前实现不返回结局，却被这条负向锁点名 ⇒ 判据红在自己的输入上"
        );
        //   输入坏了的那一支：签名不在视图里 ⇒ 必须报"采集面坏了"，不得静默放行
        assert!(
            purge_route_gaps(&view.replace(
                "async fn purge_expired_key(&self",
                "async fn renamed_purge(&self"
            ))
            .iter()
            .any(|g| g.contains("签名段") || g.contains("找不到")),
            "找不到签名时必须响亮失败（零捕获 ≠ 干净，⑥）"
        );
    }

    /// 取 `purge_expired_key` 的**签名段**（从 `async fn …` 到第一个 `{` 之前）。
    ///
    /// 返回 `None` = 签名不在视图里 ⇒ 调用方必须把它读成"采集面坏了"，不得读成"没有违规"
    /// （前言 ⑥：零捕获与干净在报告里逐字节同形）。整段取而不取"那一行"，是为了让
    /// `cargo fmt` 把长签名折成多行时 `->` 仍落在窗口内（㉘：判语义不判字节）。
    fn purge_helper_head(view: &str) -> Option<&str> {
        let at = view.find("async fn purge_expired_key(&self")?;
        let rest = &view[at..];
        Some(match rest.find('{') {
            Some(b) => &rest[..b],
            None => rest,
        })
    }

    /// 惰性清理接线的判据（抽成纯函数，反证与真实树共用同一份实现，㉘）。
    fn purge_route_gaps(view: &str) -> Vec<String> {
        let mut gaps = Vec::new();
        let helper =
            match crate::common::prod_scan::fn_body(view, "async fn purge_expired_key(&self") {
                Some(b) => b,
                None => {
                    gaps.push(
                        "找不到 `purge_expired_key` ⇒ 单一实现被删或改名，下面三条都不成立"
                            .to_string(),
                    );
                    return gaps;
                }
            };
        if !helper.contains("note_delete(") {
            gaps.push("清理实现没有把结局交给通道（`note_delete(`）⇒ 失败重新变成无痕".to_string());
        }
        if !helper.contains("Site::LocalKeyPurge") {
            gaps.push(
                "清理实现没有登记站点 `Site::LocalKeyPurge` ⇒ 计数与指标里看不见这一族".to_string(),
            );
        }
        if !helper.contains("map_err") {
            gaps.push(
                "清理实现的错误必须被折叠成留痕文本（`map_err`）⇒ 否则只能静默丢弃".to_string(),
            );
        }
        //   ⑥（b156）签名级负向锁：这个 helper **不返回结局类型**。
        //   它返回 `WriteAck` 时，两个调用点都写成语句形 `self.purge_expired_key(key).await;`
        //   —— 类型不是 `#[must_use]` ⇒ rustc 一声不响，"接收了结果又把结果丢掉"这件事
        //   在编译期和测试面上都不留痕迹（AGENTS ⑮ 的签名版：没有消费点的返回值就是假承诺）。
        //   刀口取"签名起点到第一个 `{`"这一段而不是整行（㉘/⑰：判语义不判字节，
        //   `cargo fmt` 把长签名折成多行时 `->` 会落在续行上）。
        let signature_head = purge_helper_head(view);
        match signature_head {
            None => gaps.push(
                "找不到 `purge_expired_key` 的签名段 ⇒ 采集面坏了，这条负向锁等于没跑".to_string(),
            ),
            Some(head) if head.contains("->") => gaps.push(
                "`purge_expired_key` 又开始返回结局类型 ⇒ 调用点仍会把结局丢在原地，\
                 而没有任何编译期信号看得见（本批 ⑥）。要么让调用方真的消费结局并给类型加 \
                 `#[must_use]`，要么保持返回 `()`"
                    .to_string(),
            ),
            Some(_) => {}
        }
        for (name, head) in [
            ("get", "async fn get(&self"),
            ("ttl", "async fn ttl(&self"),
            ("consume", "async fn consume(&self"),
            ("decr", "async fn decr(&self"),
        ] {
            let Some(body) = crate::common::prod_scan::fn_body(view, head) else {
                gaps.push(format!("找不到 `{name}` 的函数体 ⇒ 采集面坏了"));
                continue;
            };
            if name == "consume" || name == "decr" {
                //   事务内的删除**必须**继续 `?` 上抛（它决定事务结局），不得被"顺手收进通道"
                //   改成尽力而为——那是把已提交的语义换成另一个语义。这里只钉"仍上抛"。
                if !body.contains("map_err(|e| StoreError::backend(&e))?")
                    && !body.contains("map_err(failed)?")
                {
                    gaps.push(format!(
                        "`{name}` 在事务内的删除不再上抛 ⇒ 事务结局与删除结局脱钩"
                    ));
                }
                continue;
            }
            if !body.contains("purge_expired_key(") {
                gaps.push(format!(
                    "`{name}` 没有走单一清理实现（自己手写 DELETE = 第二份实现，㉘）"
                ));
            }
            if body.contains("let _ = self") || body.contains("tracing::debug!") {
                gaps.push(format!(
                    "`{name}` 里仍有无痕丢弃（`let _ = self` / `tracing::debug!`）"
                ));
            }
        }
        gaps
    }

    #[tokio::test]
    async fn set_nx_ex_preemption_semantics() {
        let (s, _db, path) = new_store().await;
        assert!(
            s.set_nx_ex("k:nx", "first", 100).await.unwrap(),
            "首次抢占成功"
        );
        assert!(
            !s.set_nx_ex("k:nx", "second", 100).await.unwrap(),
            "未过期行占用中，抢占失败"
        );
        assert_eq!(
            s.get("k:nx").await.unwrap().as_deref(),
            Some("first"),
            "失败不覆盖"
        );
        // 已过期行被惰性抢占：ttl=0 过期后 NX 可再抢占
        s.set_ex("k:nx2", "old", 0).await.unwrap();
        assert!(
            s.set_nx_ex("k:nx2", "new", 100).await.unwrap(),
            "过期行可抢占"
        );
        assert_eq!(s.get("k:nx2").await.unwrap().as_deref(), Some("new"));
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn consume_is_atomic_take_and_delete() {
        let (s, _db, path) = new_store().await;
        assert_eq!(s.consume("k:cons").await.unwrap(), None, "键不存在");
        s.set_ex("k:cons", "ticket", 100).await.unwrap();
        assert_eq!(
            s.consume("k:cons").await.unwrap().as_deref(),
            Some("ticket")
        );
        assert_eq!(s.consume("k:cons").await.unwrap(), None, "一次性：取后即删");
        // 过期行：值不返回但顺带清理
        s.set_ex("k:cons2", "stale", 0).await.unwrap();
        assert_eq!(s.consume("k:cons2").await.unwrap(), None);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn del_and_get_many_batch_semantics() {
        let (s, _db, path) = new_store().await;
        for (k, v) in [("b:a", "1"), ("b:b", "2"), ("b:c", "3")] {
            s.set_ex(k, v, 100).await.unwrap();
        }
        let r = s
            .get_many(&["b:a".into(), "b:x".into(), "b:b".into()])
            .await
            .unwrap();
        assert_eq!(r.len(), 3);
        assert_eq!(r[0].as_deref(), Some("1"));
        assert_eq!(r[1], None, "缺键为 None 洞");
        assert_eq!(r[2].as_deref(), Some("2"));
        assert_eq!(
            s.del(&["b:a".into(), "b:b".into(), "b:zz".into()])
                .await
                .unwrap(),
            2
        );
        assert_eq!(s.del(&[]).await.unwrap(), 0, "空入参零删除");
        assert_eq!(s.get("b:a").await.unwrap(), None);
        assert_eq!(
            s.get("b:c").await.unwrap().as_deref(),
            Some("3"),
            "未列入 del 的键存活"
        );
        let _ = std::fs::remove_file(path);
    }

    /// b672：`set_persistent` 必须写 `expire_at = NULL` 的永久行，且重复写覆盖值不改变永久性
    /// （SIEM 游标一旦带 TTL 过期，重启后 tail 会静默跳过停摆期间的全部事件）。
    #[tokio::test]
    async fn set_persistent_writes_no_expiry_and_overwrites_value() {
        let (s, db, path) = new_store().await;
        s.set_persistent("siem:cursor:audit:all", r#"{"id":5}"#)
            .await
            .unwrap();
        let row = KvEntity::find_by_id("siem:cursor:audit:all")
            .one(&db)
            .await
            .unwrap()
            .expect("持久键必须落库");
        assert_eq!(row.kv_value, r#"{"id":5}"#);
        assert!(
            row.expire_at.is_none(),
            "set_persistent 必须写 expire_at=NULL（当前 {:?}）",
            row.expire_at
        );
        assert_eq!(
            s.get("siem:cursor:audit:all").await.unwrap().as_deref(),
            Some(r#"{"id":5}"#)
        );
        // 覆盖写：值更新，过期时间仍为 NULL（即使旧值曾由 set_ex 带 TTL 写入）。
        s.set_ex("siem:cursor:audit:all", r#"{"id":6}"#, 60)
            .await
            .unwrap();
        s.set_persistent("siem:cursor:audit:all", r#"{"id":7}"#)
            .await
            .unwrap();
        let row = KvEntity::find_by_id("siem:cursor:audit:all")
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.kv_value, r#"{"id":7}"#);
        assert!(row.expire_at.is_none());
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn incr_with_ttl_and_decr_connection_counter_semantics() {
        let (s, _db, path) = new_store().await;
        assert_eq!(
            s.incr_with_ttl("k:cnt", 100).await.unwrap(),
            1,
            "首次自增=1"
        );
        assert_eq!(s.incr_with_ttl("k:cnt", 100).await.unwrap(), 2);
        assert_eq!(s.incr_with_ttl("k:cnt", 100).await.unwrap(), 3);
        // decr：连接计数语义，减到 0 删行
        assert_eq!(s.decr("k:cnt").await.unwrap(), 2);
        assert_eq!(s.decr("k:cnt").await.unwrap(), 1);
        assert_eq!(s.decr("k:cnt").await.unwrap(), 0);
        assert_eq!(s.get("k:cnt").await.unwrap(), None, "减到 ≤0 行删除");
        assert_eq!(s.decr("k:cnt").await.unwrap(), -1, "空键 decr = -1 不落行");
        // 非整数值 decr → Corrupted（fail-fast，不静默当 0）
        s.set_ex("k:str", "abc", 100).await.unwrap();
        assert!(matches!(
            s.decr("k:str").await,
            Err(StoreError::Corrupted(_))
        ));
        // 过期行 decr = 空键语义
        s.set_ex("k:exp", "5", 0).await.unwrap();
        assert_eq!(s.decr("k:exp").await.unwrap(), -1);
        let _ = std::fs::remove_file(path);
    }

    /// b349：自增精确计数回归——CAS 在串行下与原实现等价（旧值比对恒命中），
    /// 20 次自增必须精确收敛到 20（CAS 重试路径误判会少计）。
    /// 注：SQLite 多连接并发下 sea-orm 强制单连接池（2.0.4 sqlx_sqlite.rs:91），
    /// 竞态本身无法在 SQLite 测试环境重现（生产载体是 MySQL/PG 池化连接）；
    /// 活性防线 = `try_incr_once_cas_shape` 形状锁（钉住 CAS 条件与判定的存在），
    /// 变异实证（本轮）：撤 CAS 条件即形状锁精确转红（生产 MySQL 无 busy 语义，
    /// 丢失更新是 REPEATABLE READ 快照读 + 当前读 UPDATE 的确定性竞态）。
    #[tokio::test]
    async fn incr_with_ttl_survives_repeated_increments_with_exact_count() {
        let (s, _db, path) = new_store().await;
        for expected in 1..=20i64 {
            assert_eq!(s.incr_with_ttl("cas:seq", 100).await.unwrap(), expected);
        }
        let _ = std::fs::remove_file(path);
    }

    /// R6-Q：`add_with_ttl` 原子加减（NL2SQL 配额桶用）——首次写入设 TTL、已有值累加、
    /// 负增量回滚不建键（不存在的键保持 0/None）、减到 0 收敛、零增量不改写。
    #[tokio::test]
    async fn add_with_ttl_accumulates_clamps_and_rolls_back() {
        let (s, _db, path) = new_store().await;
        // 不存在的键 + 非正增量：返回 0 且不得建键
        assert_eq!(s.add_with_ttl("ai:q:missing", -5, 60).await.unwrap(), 0);
        assert_eq!(s.get("ai:q:missing").await.unwrap(), None);
        assert_eq!(s.add_with_ttl("ai:q:missing", 0, 60).await.unwrap(), 0);
        assert_eq!(s.get("ai:q:missing").await.unwrap(), None);
        // 首次正增量建键并设 TTL
        assert_eq!(s.add_with_ttl("ai:q:u", 2, 60).await.unwrap(), 2);
        let ttl = s.ttl("ai:q:u").await.unwrap().unwrap_or(0);
        assert!(ttl > 0 && ttl <= 60, "首次写入必须设置 TTL（实际 {ttl}）");
        // 再次累加保留既有 TTL（不是续期成新窗口）
        assert_eq!(s.add_with_ttl("ai:q:u", 3, 600).await.unwrap(), 5);
        let ttl2 = s.ttl("ai:q:u").await.unwrap().unwrap_or(0);
        assert!(ttl2 <= 60, "已有键追加不得重置 TTL（实际 {ttl2}）");
        // 零增量读现值不改写；负增量回滚到 0；继续回滚仍为 0
        assert_eq!(s.add_with_ttl("ai:q:u", 0, 60).await.unwrap(), 5);
        assert_eq!(s.add_with_ttl("ai:q:u", -2, 60).await.unwrap(), 3);
        assert_eq!(s.add_with_ttl("ai:q:u", -100, 60).await.unwrap(), 0);
        assert_eq!(s.add_with_ttl("ai:q:u", -1, 60).await.unwrap(), 0);
        // 串行精确收敛（与 incr_with_ttl 同类的 CAS 重试活性）
        for expected in (2..=22i64).step_by(2) {
            assert_eq!(s.add_with_ttl("ai:q:seq", 2, 100).await.unwrap(), expected);
        }
        let _ = std::fs::remove_file(path);
    }

    /// b349：CAS 形态锁——`try_incr_once` 的 UPDATE 必须带旧值比对条件，
    /// 且判定 rows_affected==1 才提交（落空回滚重试）。防止未来"简化"回
    /// 无条件 UPDATE（字面量回写）——那是登录锁定/IP 限流被并发稀释绕过的
    /// 根源（MySQL 池化连接 + REPEATABLE READ 快照读下确定性丢失更新）。
    #[test]
    fn try_incr_once_cas_shape() {
        let src = include_str!("local_store.rs");
        // 生产体在测试模块之前（AGENTS ㊴：needle 不能被测试源码自己喂饱）
        let prod = src.split("#[cfg(test)]").next().expect("测试边界必须存在");
        assert!(
            prod.contains(
                "UPDATE sys_shared_kv SET kv_value = ? WHERE kv_key = ? AND kv_value = ?"
            ),
            "incr 的 UPDATE 必须带旧值比对 CAS 条件（丢失更新防线）"
        );
        assert!(
            prod.contains("Ok(res) if res.rows_affected() == 1"),
            "CAS 必须以 rows_affected==1 判定赢家（落空回滚重试）"
        );
        // decr 同族：递减更新与归零删除都必须带旧值条件。
        // b586：按函数体分别计数（不再全文件匹配），避免把同族集合 CAS 辅助函数
        // 的同形条件算进来，同时仍钉住 incr 1 处 + decr 2 处共 3 处旧值比对。
        let incr = crate::common::prod_scan::fn_body(prod, "async fn try_incr_once(")
            .expect("找不到 try_incr_once");
        let decr = crate::common::prod_scan::fn_body(prod, "async fn decr(").expect("找不到 decr");
        let needle = "WHERE kv_key = ? AND kv_value = ?";
        assert_eq!(
            incr.matches(needle).count(),
            1,
            "try_incr_once 必须保留 1 处旧值 CAS 条件"
        );
        assert_eq!(
            decr.matches(needle).count(),
            2,
            "decr(更新)/decr(归零删) 两处 CAS 条件必须齐备（少了=同族回退）"
        );
    }

    /// `expire` 续期契约（b321 连接计数专用）：存活键续期可查、键不存在 no-op、
    /// 已过期行 no-op（过期判定与 get 同口径）。禁用面（限流固定窗）由"只给
    /// ws_conn 调用"的文档契约约束，trait 层不做运行时限制。
    #[tokio::test]
    async fn expire_renews_live_keys_and_ignores_missing_or_expired() {
        let (s, _db, path) = new_store().await;
        // 键不存在：no-op false
        assert!(!s.expire("exp:nope", 100).await.unwrap());
        // 存活键：续上，且 ttl() 读数被重置到新窗口附近
        s.set_ex("exp:live", "1", 100).await.unwrap();
        let before = s.ttl("exp:live").await.unwrap().unwrap_or(0);
        assert!(
            s.expire("exp:live", 10_000).await.unwrap(),
            "存活键应续期成功"
        );
        let after = s.ttl("exp:live").await.unwrap().unwrap_or(0);
        assert!(
            after >= 9_000 && after > before,
            "续期后 TTL 应落入新窗口（before={before}, after={after}）"
        );
        // 已过期行：no-op false（与 get 的"键不存在"同一判定口径）
        s.set_ex("exp:dead", "1", 0).await.unwrap();
        assert!(!s.expire("exp:dead", 100).await.unwrap());
        assert_eq!(
            s.get("exp:dead").await.unwrap(),
            None,
            "过期行仍按不存在处理"
        );
        let _ = std::fs::remove_file(path);
    }

    /// `ttl` 的四态（它是 `Retry-After` 的事实源）：不存在 / 带 TTL / 永不过期 / 已过期。
    ///
    /// "永不过期"与"不存在"都返回 `None`，但**必须可用 `get` 区分**——若实现把两者混成
    /// "行不存在"，锁定键会被判成"窗口已结束"，用户刚被锁就能再试（漏放行）。
    /// 过期行必须与 `get` 同口径（惰性删除），否则出现"get 说没有、ttl 说还剩 5 秒"。
    #[tokio::test]
    async fn ttl_distinguishes_present_absent_and_eternal() {
        let (s, _db, path) = new_store().await;
        assert_eq!(s.ttl("ttl:nope").await.unwrap(), None, "键不存在 = None");

        s.set_ex("ttl:short", "v", 100).await.unwrap();
        let left = s
            .ttl("ttl:short")
            .await
            .unwrap()
            .expect("带 TTL 的键必须报剩余秒数");
        assert!(
            (90..=100).contains(&left),
            "剩余秒数应贴着写入值，实测 {left}"
        );

        // 永不过期（expire_at = NULL）：值仍可读，只是"没有倒计时"
        s.upsert_kv("ttl:eternal", "v", None).await.unwrap();
        assert_eq!(s.ttl("ttl:eternal").await.unwrap(), None);
        assert_eq!(
            s.get("ttl:eternal").await.unwrap().as_deref(),
            Some("v"),
            "None 不得被读成\"键不存在\""
        );

        // 已过期：None，且行被惰性清掉（与 get 同源判定）
        s.set_ex("ttl:dead", "v", 0).await.unwrap();
        assert_eq!(s.ttl("ttl:dead").await.unwrap(), None);
        assert_eq!(s.get("ttl:dead").await.unwrap(), None);
        // incr_with_ttl 起的窗口同样可读回（锁定计数走这条路）
        s.incr_with_ttl("ttl:cnt", 600).await.unwrap();
        let win = s.ttl("ttl:cnt").await.unwrap().expect("计数键应有剩余窗口");
        assert!((540..=600).contains(&win), "锁定窗口剩余值异常：{win}");
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn lock_acquire_release_renew_cas() {
        let (s, _db, path) = new_store().await;
        let h1 = s
            .lock_acquire("sched:lock", 100)
            .await
            .unwrap()
            .expect("首抢成功");
        assert!(
            s.lock_acquire("sched:lock", 100).await.unwrap().is_none(),
            "被持有时第二个获取者失败"
        );
        assert!(s.lock_renew(&h1, 100).await.unwrap(), "持有人续期成功");
        // 伪造他人 token：CAS 不得放行
        let fake = LockHandle {
            key: h1.key.clone(),
            token: "not-owner".into(),
        };
        assert!(
            !s.lock_renew(&fake, 100).await.unwrap(),
            "错误 token 续期被拒"
        );
        // 他人 token 的 release 是幂等 no-op（0 行删除），不影响真持有人的锁
        s.lock_release(&fake).await.unwrap();
        assert!(
            s.lock_renew(&h1, 100).await.unwrap(),
            "错误 token 的 release 不影响真持有人的锁"
        );
        s.lock_release(&h1).await.unwrap();
        assert!(!s.lock_renew(&h1, 100).await.unwrap(), "释放后续期 = false");
        assert!(
            s.lock_acquire("sched:lock", 100).await.unwrap().is_some(),
            "释放后可重抢"
        );
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn auth_gate_revocation_max_semantics_and_sso_source() {
        let (s, db, path) = new_store().await;
        ensure_auth_projection_tables(&db).await;
        let now = now_secs();
        // 基线：无吊销、无用户行、平台租户（tid=0）⇒ 全 None/false
        let g = s.auth_gate_check("h0", "1", 0).await.unwrap();
        assert!(!g.blacklisted && !g.sso_at_bound && g.pwd_ver.is_none());
        // logout 吊销 → blacklisted
        s.revocation_add("h1", now + 1000, "logout").await.unwrap();
        let g = s.auth_gate_check("h1", "1", 0).await.unwrap();
        assert!(g.blacklisted, "logout 登记必须拦截");
        // max 语义：更小的 exp 不降级已有行
        s.revocation_add("h1", now + 10, "sso_legacy_at")
            .await
            .unwrap();
        let g = s.auth_gate_check("h1", "1", 0).await.unwrap();
        assert!(
            g.blacklisted,
            "已有更大 exp 时小 exp 幂等跳过，source 不被改写"
        );
        // sso_legacy_at → 只 sso_at_bound，不 blacklisted
        s.revocation_add("h2", now + 1000, "sso_legacy_at")
            .await
            .unwrap();
        let g = s.auth_gate_check("h2", "1", 0).await.unwrap();
        assert!(!g.blacklisted && g.sso_at_bound, "SSO 旧 AT 绑定归类正确");
        // 过期吊销行不再拦截
        s.revocation_add("h3", past_exp(), "logout").await.unwrap();
        let g = s.auth_gate_check("h3", "1", 0).await.unwrap();
        assert!(!g.blacklisted, "吊销行过期后失效");
        let _ = std::fs::remove_file(path);
    }

    /// b102 回归锁：SSO 登出必须走 `revocation_add`（权威层），不得用通用 `set_ex`。
    ///
    /// 缺陷实证：local 档下 `set_ex("blacklist:…")` 只写 `sys_shared_kv`，而 auth 中间件的
    /// `auth_gate_check` 只读 `sys_token_revocation` ⇒ SSO 登出的拉黑对业务接口完全不可见
    /// （redis 档则少了 DB 权威层双写，重启即复活）。反向控制：通用 set_ex 写的键
    /// **必须**对闸门不可见，否则这条锁就抓不到"改回去"。
    #[tokio::test]
    async fn sso_blacklist_must_use_revocation_add_not_generic_set_ex() {
        let (s, db, path) = new_store().await;
        ensure_auth_projection_tables(&db).await;
        let now = now_secs();
        s.set_ex("blacklist:legacy", "1", 3600).await.unwrap();
        let g = s.auth_gate_check("legacy", "1", 0).await.unwrap();
        assert!(
            !g.blacklisted,
            "通用 set_ex 写黑名单不会进入权威层（这正是被修复的缺陷形状）"
        );
        s.revocation_add("fixed", now + 3600, "sso_logout")
            .await
            .unwrap();
        let g = s.auth_gate_check("fixed", "1", 0).await.unwrap();
        assert!(g.blacklisted, "revocation_add 必须对 auth 闸门可见");
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn auth_gate_pwd_ver_and_tenant_projection() {
        let (s, db, path) = new_store().await;
        ensure_auth_projection_tables(&db).await;
        let backend = db.get_database_backend();
        // 用户 7：password_version NULL；用户 8：=3
        db.execute_raw(Statement::from_sql_and_values(
            backend,
            "INSERT INTO sys_user (user_id, password_version) VALUES (7, NULL), (8, 3)",
            vec![],
        ))
        .await
        .unwrap();
        // 租户 10：启用 + 无到期（Active）；租户 11：停用 '1'；租户 12：已到期 8 天前（超宽限 → Disabled）
        let past = chrono::DateTime::from_timestamp(now_secs() - 8 * 24 * 3600, 0)
            .expect("时间戳合法")
            .naive_utc();
        db.execute_raw(Statement::from_sql_and_values(
            backend,
            "INSERT INTO sys_tenant (tenant_id, status, expire_time) VALUES (10, '0', NULL), (11, '1', NULL), (12, '0', ?)",
            vec![past.into()],
        ))
        .await
        .unwrap();
        let g = s.auth_gate_check("h", "7", 0).await.unwrap();
        assert_eq!(g.pwd_ver, None, "NULL password_version = 未设置（None）");
        // 显式 0：正常投影
        db.execute_raw(Statement::from_sql_and_values(
            backend,
            "INSERT INTO sys_user (user_id, password_version) VALUES (9, 0)",
            vec![],
        ))
        .await
        .unwrap();
        let g = s.auth_gate_check("h", "9", 0).await.unwrap();
        assert_eq!(g.pwd_ver, Some(0), "显式 0 投影为 Some(0)");
        let g = s.auth_gate_check("h", "8", 0).await.unwrap();
        assert_eq!(g.pwd_ver, Some(3));
        let g = s.auth_gate_check("h", "999", 0).await.unwrap();
        assert_eq!(g.pwd_ver, None, "用户行不存在 = None");
        let g = s.auth_gate_check("h", "abc", 0).await.unwrap();
        assert_eq!(g.pwd_ver, None, "非数值 uid fail-safe 为 None");
        // 租户投影
        let g = s.auth_gate_check("h", "7", 10).await.unwrap();
        assert_eq!(
            g.tenant_state.as_deref(),
            Some("0"),
            "启用且无到期 = Active"
        );
        assert_eq!(g.tenant_expire, Some(0), "无到期 = 0 = 永不过期");
        let g = s.auth_gate_check("h", "7", 11).await.unwrap();
        assert_eq!(g.tenant_state.as_deref(), Some("2"), "停用租户 = Disabled");
        let g = s.auth_gate_check("h", "7", 12).await.unwrap();
        assert_eq!(
            g.tenant_state.as_deref(),
            Some("2"),
            "超 7 天宽限 = Disabled"
        );
        let g = s.auth_gate_check("h", "7", 99).await.unwrap();
        assert_eq!(
            g.tenant_state, None,
            "租户行缺失 = None（eval 端视为 Active）"
        );
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn pwd_ver_incr_transactional_semantics() {
        let (s, db, path) = new_store().await;
        ensure_auth_projection_tables(&db).await;
        let backend = db.get_database_backend();
        db.execute_raw(Statement::from_sql_and_values(
            backend,
            "INSERT INTO sys_user (user_id, password_version) VALUES (5, NULL)",
            vec![],
        ))
        .await
        .unwrap();
        assert_eq!(s.pwd_ver_incr("5").await.unwrap(), 1, "NULL 视为 0 后 +1");
        assert_eq!(s.pwd_ver_incr("5").await.unwrap(), 2);
        assert_eq!(s.pwd_ver_incr("5").await.unwrap(), 3);
        // b104：登录签发与闸门必须读**同一事实源**（`pwd_ver_read` 是闸门那条 SELECT 的
        // 唯一实现，本地档两处读同一个列；分叉写成两份 SQL 就会漂）
        assert_eq!(s.pwd_ver_read("5").await.unwrap(), Some(3));
        assert_eq!(
            s.auth_gate_check("h", "5", 0).await.unwrap().pwd_ver,
            Some(3),
            "pwd_ver_read 与 auth_gate_check 必须给出同一个版本号"
        );
        assert_eq!(
            s.pwd_ver_read("424242").await.unwrap(),
            None,
            "行不存在 = 未设置（与闸门口径一致）"
        );
        assert_eq!(
            s.pwd_ver_read("not-a-number").await.unwrap(),
            None,
            "非数值 uid 按未设置处理（与闸门口径一致，不静默报错也无从比对）"
        );
        // 行不存在：保守按 new=1 返回且不 panic
        assert_eq!(s.pwd_ver_incr("424242").await.unwrap(), 1);
        // 非数值 uid → 显式 Err（不静默）
        assert!(s.pwd_ver_incr("not-a-number").await.is_err());
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn set_add_rem_members_and_revoke_all_for_user() {
        let (s, _db, path) = new_store().await;
        // 集合语义：add 去重、rem 幂等、空集删键
        s.set_add("sso:user_at:u1", "h1", 100).await.unwrap();
        s.set_add("sso:user_at:u1", "h1", 100).await.unwrap();
        s.set_add("sso:user_at:u1", "h2", 100).await.unwrap();
        let mut members = s.set_members("sso:user_at:u1").await.unwrap();
        members.sort();
        assert_eq!(members, vec!["h1", "h2"], "重复 add 去重");
        s.set_rem("sso:user_at:u1", "h1").await.unwrap();
        assert_eq!(s.set_members("sso:user_at:u1").await.unwrap(), vec!["h2"]);
        s.set_rem("sso:user_at:u1", "not-member").await.unwrap();
        s.set_rem("sso:user_at:missing", "x").await.unwrap();
        s.set_rem("sso:user_at:u1", "h2").await.unwrap();
        assert_eq!(
            s.get("sso:user_at:u1").await.unwrap(),
            None,
            "空集合键自动消失"
        );
        assert_eq!(
            s.set_members("sso:user_at:u1").await.unwrap(),
            Vec::<String>::new()
        );
        // revoke_all_for_user：AT + RT 双侧，悬空成员自愈跳过
        s.set_add("sso:user_at:u2", "a1", 100).await.unwrap();
        s.set_add("sso:user_at:u2", "a2", 100).await.unwrap();
        s.set_add("sso:user_rt:u2", "r1", 100).await.unwrap();
        s.set_ex("sso:at:a1", "bound", 100).await.unwrap(); // a1 绑定存在
        s.set_ex("sso:rt:r1", "bound", 100).await.unwrap(); // r1 绑定存在
        // a2 悬空（绑定不存在）→ 自愈跳过
        let n = s.revoke_all_for_user("u2").await.unwrap();
        assert_eq!(n, 2, "真吊销数 = 绑定存在的成员数（AT a1 + RT r1）");
        assert_eq!(s.get("sso:at:a1").await.unwrap(), None, "AT 绑定已删");
        assert_eq!(s.get("online:a1").await.unwrap(), None, "online 键同生共死");
        assert_eq!(s.get("sso:rt:r1").await.unwrap(), None, "RT 绑定已删");
        assert_eq!(
            s.get("sso:user_at:u2").await.unwrap(),
            None,
            "AT 索引键已删"
        );
        assert_eq!(
            s.get("sso:user_rt:u2").await.unwrap(),
            None,
            "RT 索引键已删"
        );
        // 无集合用户：0 且不报错
        assert_eq!(s.revoke_all_for_user("ghost").await.unwrap(), 0);
        let _ = std::fs::remove_file(path);
    }

    /// b281：索引在并发 set_add 下丢成员后，按绑定 user_id 的扫描兜底必须补上漏吊销。
    #[tokio::test]
    async fn revoke_all_for_user_covers_index_members_lost_to_concurrent_set_add() {
        let (s, _db, path) = new_store().await;
        let binding = |uid: i64| {
            format!(
                r#"{{"client_id":"c","user_id":{uid},"username":"u","scope":[],"auth_time":0,"tid":0}}"#
            )
        };
        // lost 的绑定真实存在，但索引只留 kept（模拟并发读改写的后写覆盖前写）
        s.set_ex("sso:at:lost", &binding(3), 100).await.unwrap();
        s.set_ex("sso:at:kept", &binding(3), 100).await.unwrap();
        s.set_ex("online:lost", "1", 100).await.unwrap();
        s.set_add("sso:user_at:3", "kept", 100).await.unwrap();
        // 他用户绑定必须保留：扫描按 user_id 精确过滤，不做无差别删除
        s.set_ex("sso:at:other", &binding(4), 100).await.unwrap();

        let n = s.revoke_all_for_user("3").await.unwrap();
        assert_eq!(n, 2, "索引外的同用户绑定也必须被全量吊销");
        assert_eq!(
            s.get("sso:at:lost").await.unwrap(),
            None,
            "丢成员的绑定必须被扫描兜底删掉"
        );
        assert_eq!(
            s.get("online:lost").await.unwrap(),
            None,
            "踢线键与绑定同生共死"
        );
        assert_eq!(s.get("sso:at:kept").await.unwrap(), None);
        assert!(
            s.get("sso:at:other").await.unwrap().is_some(),
            "不同 user_id 的绑定不得被误撤"
        );
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn scan_pattern_truncation_and_expired_exclusion() {
        let (s, _db, path) = new_store().await;
        for k in ["s:a1", "s:a2", "s:a3", "t:b1"] {
            s.set_ex(k, "v", 100).await.unwrap();
        }
        s.set_ex("s:expired", "v", 0).await.unwrap();
        let mut keys = s.scan("s:a*", None).await.unwrap();
        keys.sort();
        assert_eq!(keys, vec!["s:a1", "s:a2", "s:a3"], "glob 匹配 + 过期排除");
        assert_eq!(s.scan("s:a*", Some(2)).await.unwrap().len(), 2, "max 截断");
        assert_eq!(
            s.scan("s:a*", Some(0)).await.unwrap(),
            Vec::<String>::new(),
            "max=0 空集"
        );
        assert_eq!(
            s.scan("t:b1", None).await.unwrap(),
            vec!["t:b1"],
            "无通配符退化为点查"
        );
        assert_eq!(
            s.scan("t:missing", None).await.unwrap(),
            Vec::<String>::new()
        );
        assert_eq!(
            s.scan("s:expired", None).await.unwrap(),
            Vec::<String>::new(),
            "过期行不扫出"
        );
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn ping_info_summary_count_table() {
        let (s, _db, path) = new_store().await;
        s.ping().await.unwrap();
        s.set_ex("i:1", "v", 100).await.unwrap();
        s.lock_acquire("i:lock", 100).await.unwrap();
        s.revocation_add("i:rev", now_secs() + 100, "logout")
            .await
            .unwrap();
        let info = s.info_summary().await.unwrap();
        assert!(info.contains("mode=local"), "kind 标识：{info}");
        assert!(info.contains("kv_entries=1"), "{info}");
        assert!(info.contains("shared_locks=1"), "{info}");
        assert!(info.contains("revocations=1"), "{info}");
        let _ = std::fs::remove_file(path);
    }

    /// b583 真库回归：吊销 max 原子 upsert（小 exp / 相等 exp 不降级）、
    /// revoke_session 条件更新不降级、密码版本 NULL 收敛 SQL 与本地档并发递增不丢更新。
    #[tokio::test]
    async fn b583_revocation_and_pwd_ver_concurrent_writes_are_monotonic() {
        let (s, db, path) = new_store().await;
        ensure_auth_projection_tables(&db).await;
        let backend = db.get_database_backend();

        // 1) 原子 max upsert：先小后大、大后小、相等不覆盖 source
        let read_rev = |hash: &'static str| {
            let db = db.clone();
            async move {
                let row = db
                    .query_one_raw(Statement::from_sql_and_values(
                        db.get_database_backend(),
                        "SELECT expire_at, source FROM sys_token_revocation WHERE token_hash = ?",
                        vec![hash.to_owned().into()],
                    ))
                    .await
                    .unwrap()
                    .unwrap();
                (
                    row.try_get::<i64>("", "expire_at").unwrap(),
                    row.try_get::<String>("", "source").unwrap(),
                )
            }
        };
        crate::shared_store::upsert_revocation_max(&db, "b583-h", 1000, "logout")
            .await
            .unwrap();
        crate::shared_store::upsert_revocation_max(&db, "b583-h", 500, "short")
            .await
            .unwrap();
        assert_eq!(read_rev("b583-h").await, (1000, "logout".to_string()));
        crate::shared_store::upsert_revocation_max(&db, "b583-h", 2000, "long")
            .await
            .unwrap();
        assert_eq!(read_rev("b583-h").await, (2000, "long".to_string()));
        crate::shared_store::upsert_revocation_max(&db, "b583-h", 1500, "shorter")
            .await
            .unwrap();
        assert_eq!(read_rev("b583-h").await, (2000, "long".to_string()));
        crate::shared_store::upsert_revocation_max(&db, "b583-h", 2000, "equal")
            .await
            .unwrap();
        assert_eq!(read_rev("b583-h").await, (2000, "long".to_string()));

        // 2) revoke_session 同样 max 语义：更短 blacklist_ttl 不得缩短既有吊销窗口
        s.revoke_session("b583-h2", 1000).await.unwrap();
        let first = read_rev("b583-h2").await;
        s.revoke_session("b583-h2", 10).await.unwrap();
        assert_eq!(
            read_rev("b583-h2").await,
            first,
            "大会话吊销不得被短吊销降级"
        );

        // 3) redis 档 DB 收敛 SQL：NULL 行必须被更新，且不回退更大版本
        db.execute_raw(Statement::from_sql_and_values(
            backend,
            "INSERT INTO sys_user (user_id, password_version) VALUES (11, NULL), (12, 7)",
            vec![],
        ))
        .await
        .unwrap();
        let run_mono = |uid: i64, new: i64| {
            let db = db.clone();
            async move {
                db.execute_raw(crate::common::sql_dialect::stmt(
                    db.get_database_backend(),
                    crate::shared_store::PWD_VER_MONOTONIC_SQL,
                    [new.into(), uid.into(), new.into()],
                ))
                .await
                .unwrap()
                .rows_affected()
            }
        };
        assert_eq!(run_mono(11, 5).await, 1, "NULL 行必须收敛到新版本");
        assert_eq!(run_mono(11, 3).await, 0, "旧版本不得回退覆盖");
        assert_eq!(run_mono(12, 9).await, 1);
        let row = db
            .query_one_raw(Statement::from_sql_and_values(
                backend,
                "SELECT password_version FROM sys_user WHERE user_id = 11",
                vec![],
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.try_get::<i64>("", "password_version").unwrap(), 5);

        // 4) local 档并发改密：两次并发递增必须得到 1/2 且最终落库为 2
        db.execute_raw(Statement::from_sql_and_values(
            backend,
            "INSERT INTO sys_user (user_id, password_version) VALUES (13, NULL)",
            vec![],
        ))
        .await
        .unwrap();
        let s2 = LocalStore::new(db.clone());
        let (r1, r2) = tokio::join!(s.pwd_ver_incr("13"), s2.pwd_ver_incr("13"));
        let mut vals = [r1.expect("并发递增1"), r2.expect("并发递增2")];
        vals.sort_unstable();
        assert_eq!(vals, [1, 2], "并发改密必须各自推进一版，不得丢失更新");
        assert_eq!(s.pwd_ver_read("13").await.unwrap(), Some(2));
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn revoke_session_blacklists_and_clears_online_and_sso_at() {
        let (s, db, path) = new_store().await;
        // auth_gate_check 复核需要 sys_user 投影表
        ensure_auth_projection_tables(&db).await;
        s.set_ex("online:h9", "meta", 100).await.unwrap();
        s.set_ex("sso:at:h9", "bound", 100).await.unwrap();
        s.revoke_session("h9", 1000).await.unwrap();
        // 闸门复核：blacklist 拦截 + 两个会话键消失
        let g = s.auth_gate_check("h9", "1", 0).await.unwrap();
        assert!(g.blacklisted, "强退后 blacklist 生效");
        assert_eq!(s.get("online:h9").await.unwrap(), None);
        assert_eq!(s.get("sso:at:h9").await.unwrap(), None);
        // 幂等：重复 revoke 不炸（max 语义跳过）
        s.revoke_session("h9", 1000).await.unwrap();
        let _ = std::fs::remove_file(path);
    }

    /// b586 形状锁：`upsert_kv` 必须单语句原子 upsert（禁先查后整行回写），
    /// `set_add` / `set_rem` 必须走旧值 CAS 重试闭环（禁 get→set_ex 读改写、
    /// 禁无条件 `del` / `upsert_kv` 回写），CAS 条件必须同时比对值与过期时间
    /// （含 `expire_at IS NULL` 分支，防永不过期行被漏判/误判）。
    #[test]
    fn b586_kv_upsert_and_set_writes_are_atomic_and_shape_locked() {
        let src = include_str!("local_store.rs");
        let prod = src.split("#[cfg(test)]").next().expect("生产代码分界缺失");
        let body = |sig: &str| {
            crate::common::prod_scan::fn_body(prod, sig)
                .unwrap_or_else(|| panic!("找不到生产函数 {sig}"))
        };

        let upsert = body("async fn upsert_kv(");
        assert!(
            upsert.contains("OnConflict::columns([KvColumn::KvKey])"),
            "upsert_kv 必须走单语句 OnConflict upsert：{upsert}"
        );
        assert!(
            upsert.contains("update_columns([KvColumn::KvValue, KvColumn::ExpireAt])"),
            "upsert_kv 冲突分支只允许更新值/TTL 两列：{upsert}"
        );
        assert!(
            upsert.contains(".exec(&self.db)"),
            "upsert_kv 必须直接执行单语句：{upsert}"
        );
        for banned in [
            "find_by_id",
            ".update(&self.db)",
            "KvActive = m.into()",
            "行在插入竞态后消失",
        ] {
            assert!(
                !upsert.contains(banned),
                "upsert_kv 不得残留先查后写/整行回写形状 `{banned}`：{upsert}"
            );
        }

        let set_add = body("async fn set_add(&self");
        for required in [
            "cas_replace_kv(",
            "is_unique_conflict(",
            "for _ in 0..32u32",
        ] {
            assert!(
                set_add.contains(required),
                "set_add 缺 CAS/冲突重试要素 `{required}`：{set_add}"
            );
        }
        for banned in ["self.get(", "self.set_ex(", "upsert_kv(", "self.del("] {
            assert!(
                !set_add.contains(banned),
                "set_add 不得退回非原子读改写 `{banned}`：{set_add}"
            );
        }

        let set_rem = body("async fn set_rem(&self");
        for required in ["cas_replace_kv(", "cas_delete_kv(", "for _ in 0..32u32"] {
            assert!(
                set_rem.contains(required),
                "set_rem 缺 CAS 重试要素 `{required}`：{set_rem}"
            );
        }
        for banned in ["self.del(", "upsert_kv(", "find_by_id"] {
            assert!(
                !set_rem.contains(banned),
                "set_rem 不得退回无条件回写/整键删 `{banned}`：{set_rem}"
            );
        }

        let cas_replace = body("async fn cas_replace_kv(");
        for required in [
            "AND kv_value = ? AND expire_at = ?",
            "AND kv_value = ? AND expire_at IS NULL",
            "rows == 1",
        ] {
            assert!(
                cas_replace.contains(required),
                "cas_replace_kv 缺旧值 CAS 条件 `{required}`：{cas_replace}"
            );
        }
        let cas_delete = body("async fn cas_delete_kv(");
        for required in [
            "DELETE FROM sys_shared_kv",
            "AND kv_value = ? AND expire_at = ?",
            "AND kv_value = ? AND expire_at IS NULL",
        ] {
            assert!(
                cas_delete.contains(required),
                "cas_delete_kv 缺旧值 CAS 条件 `{required}`：{cas_delete}"
            );
        }
    }

    /// b586 真库回归：`upsert_kv` 单语句原子 upsert 在并发 set_ex/del 下不失败，
    /// 且覆盖写会同时替换值与 TTL（不能像旧整行回写那样受删行竞态影响）。
    #[tokio::test]
    async fn b586_upsert_kv_is_atomic_under_concurrent_set_and_delete() {
        let (s, db, path) = new_store().await;
        s.set_ex("b586:overwrite", "v1", 100).await.unwrap();
        let first_exp = kv_expire_at(&db, "b586:overwrite").await;
        s.set_ex("b586:overwrite", "v2", 30).await.unwrap();
        let second_exp = kv_expire_at(&db, "b586:overwrite").await;
        assert_eq!(
            s.get("b586:overwrite").await.unwrap().as_deref(),
            Some("v2")
        );
        assert!(
            matches!((first_exp, second_exp), (Some(a), Some(b)) if b < a),
            "覆盖写必须刷新 expire_at：{first_exp:?} -> {second_exp:?}"
        );

        let mut handles = Vec::new();
        for i in 0..8u32 {
            let store = LocalStore::new(db.clone());
            handles.push(tokio::spawn(async move {
                for j in 0..6u32 {
                    store
                        .set_ex("b586:race", &format!("v-{i}-{j}"), 100)
                        .await?;
                }
                Ok::<(), StoreError>(())
            }));
        }
        for _ in 0..4u32 {
            let store = LocalStore::new(db.clone());
            handles.push(tokio::spawn(async move {
                for _ in 0..12u32 {
                    store.del(&["b586:race".to_string()]).await?;
                }
                Ok::<(), StoreError>(())
            }));
        }
        for h in handles {
            h.await
                .expect("并发任务不得 panic")
                .expect("并发 set_ex/del 不得因删行竞态报错");
        }
        // 竞态结束后无条件覆盖仍可用
        s.set_ex("b586:race", "final", 100).await.unwrap();
        assert_eq!(s.get("b586:race").await.unwrap().as_deref(), Some("final"));
        let _ = std::fs::remove_file(path);
    }

    /// b586 真库回归：并发 `set_add` 不丢成员（覆盖 `sso:sess:{uid}` 多端登录索引）、
    /// 并发 `set_add`/`set_rem` 线性化不误删新成员、`set_rem` 不续期 TTL。
    #[tokio::test]
    async fn b586_concurrent_set_add_and_set_rem_keep_all_members() {
        let (s, db, path) = new_store().await;
        // 1) 8 路并发 set_add 同键：旧实现后写覆盖前写会丢成员
        let mut handles = Vec::new();
        for i in 0..8u32 {
            let store = LocalStore::new(db.clone());
            handles.push(tokio::spawn(async move {
                store.set_add("sso:sess:7", &format!("h{i}"), 600).await
            }));
        }
        for h in handles {
            h.await
                .expect("set_add 任务不得 panic")
                .expect("并发 set_add 不得失败");
        }
        let mut members = s.set_members("sso:sess:7").await.unwrap();
        members.sort();
        let mut expected: Vec<String> = (0..8).map(|i| format!("h{i}")).collect();
        expected.sort();
        assert_eq!(members, expected, "并发 set_add 不得丢失任何成员");
        let ttl = s.ttl("sso:sess:7").await.unwrap().expect("集合键应带 TTL");
        assert!((550..=600).contains(&ttl), "set_add 应刷新 TTL，实测 {ttl}");

        // 2) 并发 add 全部落定后再测并发 set_rem：set_add 的语义是刷新 TTL，
        // 若有 add 仍在飞就抓 expire_at 基线，快照后完成的 add 会把 TTL 合法顺延 1s
        // 并被误判成“set_rem 续期”（b670 全量并行实测 flaky：left=+1, right 基线）。
        // 并发 add/rem 的线性化竞态由下方第 3 步单独覆盖。
        let mut add_handles = Vec::new();
        for m in ["c", "d", "e", "f"] {
            let store = LocalStore::new(db.clone());
            add_handles.push(tokio::spawn(async move {
                store.set_add("sso:sess:8", m, 300).await
            }));
        }
        s.set_add("sso:sess:8", "a", 300).await.unwrap();
        s.set_add("sso:sess:8", "b", 300).await.unwrap();
        for h in add_handles {
            h.await
                .expect("集合写任务不得 panic")
                .expect("并发 set_add 不得失败");
        }
        let exp_before = kv_expire_at(&db, "sso:sess:8").await;
        let mut rem_handles = Vec::new();
        for m in ["a", "b"] {
            let store = LocalStore::new(db.clone());
            rem_handles.push(tokio::spawn(
                async move { store.set_rem("sso:sess:8", m).await },
            ));
        }
        for h in rem_handles {
            h.await
                .expect("集合写任务不得 panic")
                .expect("并发 set_rem 不得失败");
        }
        let mut members = s.set_members("sso:sess:8").await.unwrap();
        members.sort();
        assert_eq!(members, vec!["c", "d", "e", "f"], "混合增删不得丢成员");
        assert_eq!(
            kv_expire_at(&db, "sso:sess:8").await,
            exp_before,
            "set_rem 不续期，expire_at 必须保持不变"
        );

        // 3) 删最后一个成员与新增成员并发：排空删除不得误删并发写入的新成员
        for round in 0..8u32 {
            let key = format!("sso:sess:9:{round}");
            s.set_add(&key, "x", 300).await.unwrap();
            let rem = LocalStore::new(db.clone());
            let add = LocalStore::new(db.clone());
            let key_rem = key.clone();
            let key_add = key.clone();
            let (r_rem, r_add) =
                tokio::join!(rem.set_rem(&key_rem, "x"), add.set_add(&key_add, "y", 300));
            r_rem.expect("并发 set_rem 不得失败");
            r_add.expect("并发 set_add 不得失败");
            assert_eq!(
                s.set_members(&key).await.unwrap(),
                vec!["y".to_string()],
                "删除 x 与新增 y 并发后只允许留下 y"
            );
        }

        // 4) 过期/损坏键边界与旧语义一致：过期按空集重建，未过期损坏返回 Corrupted
        s.set_ex("sso:sess:10", "not-json", 0).await.unwrap();
        s.set_add("sso:sess:10", "ok", 100).await.unwrap();
        assert_eq!(s.set_members("sso:sess:10").await.unwrap(), vec!["ok"]);
        s.set_ex("sso:sess:11", "not-json", 100).await.unwrap();
        assert!(matches!(
            s.set_add("sso:sess:11", "x", 100).await,
            Err(StoreError::Corrupted(msg)) if msg.contains("集合键损坏")
        ));
        assert!(matches!(
            s.set_rem("sso:sess:11", "x").await,
            Err(StoreError::Corrupted(msg)) if msg.contains("集合键损坏")
        ));
        // 删空集合键应真正消失
        s.set_add("sso:sess:12", "only", 100).await.unwrap();
        s.set_rem("sso:sess:12", "only").await.unwrap();
        assert_eq!(s.get("sso:sess:12").await.unwrap(), None);
        assert_eq!(
            s.set_members("sso:sess:12").await.unwrap(),
            Vec::<String>::new()
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn test_is_expired() {
        let now = now_secs();
        assert!(!is_expired(None), "None = 永不过期");
        assert!(!is_expired(Some(now + 10)), "未来时间未过期");
        assert!(is_expired(Some(now - 10)), "过去时间已过期");
        assert!(is_expired(Some(now)), "当前时刻视为过期（TTL 边界）");
    }

    #[test]
    fn test_is_unique_conflict() {
        // 三方言典型唯一键冲突报文均可识别
        assert!(is_unique_conflict(&DbErr::Custom(
            "UNIQUE constraint failed: sys_shared_kv.kv_key".to_string()
        )));
        assert!(is_unique_conflict(&DbErr::Custom(
            "duplicate key value violates unique constraint".to_string()
        )));
        assert!(is_unique_conflict(&DbErr::Custom(
            "Duplicate entry 'x' for key 'PRIMARY'".to_string()
        )));
        assert!(
            !is_unique_conflict(&DbErr::Custom("connection refused".to_string())),
            "真 DB 错误不得误判为键冲突"
        );
    }
}
