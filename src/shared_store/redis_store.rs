// stepby-axum/src/shared_store/redis_store.rs
//! SharedStore 的 redis 档实现——语义与项目现有 Redis 调用**逐字节等价**
//!
//! 照搬来源清单（改动前必须核对原文，勿凭记忆改脚本）：
//! - [`RedisStore::auth_gate_check`]：`middleware/auth.rs:99-141` 单次 pipe
//!   （GET blacklist / pwd_ver / sso:at [+ tenant:state / tenant:exp]，tid!=0 才追加）；
//!   值语义：blacklist/sso:at 命中即 true；pwd_ver 解析 u64（失败按 None）；
//!   tenant 键缺失为 None。3s 命令级超时由 `utils::redis::cmd_timeout` 统一保证
//!   （`db::redis::REDIS_CMD_TIMEOUT_SECS`，与 auth.rs 的显式 tokio timeout 等价）。
//! - [`RedisStore::revoke_session`]：`handler/monitor_online_handler.rs:44-49`
//!   FORCE_LOGOUT_SCRIPT **原样复制**（Lua 三键：SETEX blacklist + DEL online + DEL sso:at）。
//! - [`RedisStore::incr_with_ttl`]：`service/auth_service.rs:64-70` RATE_LIMIT_SCRIPT
//!   **原样复制**（INCR + 首次 EXPIRE 原子化，防止计数永驻）。
//! - [`RedisStore::set_nx_ex`]：`middleware/idempotency.rs:147-156`（SET key val NX EX）。
//! - [`RedisStore::consume`]：GETDEL（`service/auth_service.rs:839` 验证码、
//!   `service/sso_service.rs:1463` RT 轮换同款，需 Redis ≥ 6.2）。
//! - 锁：`scheduler/cluster.rs:120-129`（SET NX EX + UUID fencing token）与
//!   `scheduler/mod.rs:1109-1157`（release = GET+DEL CAS / renew = GET+EXPIRE CAS，
//!   两段 Lua **原样复制**）。
//! - [`RedisStore::scan`]：直接复用 `utils/redis.rs` 的 `scan_keys`（截断版，
//!   达上限即停）/ `scan_keys_all`（全量版，扫到游标归零）。
//! - [`RedisStore::revoke_all_for_user`]：`service/sso_service.rs:2510-2572`
//!   `revoke_user_sso_tokens` 语义（SMEMBERS 两个集合 + EXISTS 悬空自愈 +
//!   逐键删除绑定与 online + DEL 整个索引键），返回真实吊销数。
//! - [`RedisStore::set_add`] / [`SharedStore::set_rem`] / [`SharedStore::set_members`]：SADD+EXPIRE /
//!   SREM / SMEMBERS（原 sso_service 签发点与吊销点的裸命令收敛进 trait）。
//!
//! # S1 双写（本档关键新语义，v5.1 方案）
//!
//! - `revocation_add` / `revoke_session` 在 SETEX blacklist 之外**幂等落库**
//!   `sys_token_revocation`（已有行取 expire_at 更大值）；`pwd_ver_incr` 在 INCR 之外
//!   把 `sys_user.password_version` **单调收敛到本次实时值**（b104：原 `+1` 会让一次失败的
//!   双写变成永久落差）；
//! - DB 写失败**仅 tracing::warn 不返回错误**——Redis 已保证当期安全，落库只为档位切换；
//! - 启动期调用 [`RedisStore::bootstrap_from_db`] 从 DB 权威层幂等回填 Redis
//!   （吊销行 → blacklist 键；password_version 列 → pwd_ver 键），实现双档无缝切换。

use async_trait::async_trait;
use futures::StreamExt;
use sea_orm::{ConnectionTrait, DatabaseConnection, Statement};

use crate::db::redis::{RedisClientProvider, RedisConnection};
use crate::shared_store::{AuthGate, LockHandle, RealtimeSubscription, SharedStore, StoreError};

/// 强退/踢线三键 Lua（原样复制自 `handler/monitor_online_handler.rs:44-49` FORCE_LOGOUT_SCRIPT）
///
/// `KEYS[1]` = blacklist:{token_hash}, `KEYS[2]` = online:{token_hash},
/// `KEYS[3]` = sso:at:{token_hash}（平台会话无该 key，DEL no-op 无害）；`ARGV[1]` = 黑名单 TTL
const FORCE_LOGOUT_SCRIPT: &str = r#"
redis.call("SETEX", KEYS[1], ARGV[1], "1")
redis.call("DEL", KEYS[2])
redis.call("DEL", KEYS[3])
return 1
"#;

/// 限流原子化脚本（原样复制自 `service/auth_service.rs:64-70` RATE_LIMIT_SCRIPT）：
/// INCR + 首次 EXPIRE 原子执行，防止计数永不过期
const RATE_LIMIT_SCRIPT: &str = r#"
local current = redis.call('INCR', KEYS[1])
if current == 1 then
    redis.call('EXPIRE', KEYS[1], ARGV[1])
end
return current
"#;

/// 原子增量累加 + 首次 TTL（R6-Q AI 日配额；语义同 trait `add_with_ttl`）：
/// 键不存在且 delta<=0 返回 0 不建键；首次正增量设 EXPIRE；已有键保留原 TTL；
/// 减到负数按 0 收敛并删键（对齐 local 档的归零语义）。
const ADD_WITH_TTL_SCRIPT: &str = r#"
local current = redis.call('EXISTS', KEYS[1])
local delta = tonumber(ARGV[1])
if current == 0 and delta <= 0 then
    return 0
end
local v = redis.call('INCRBY', KEYS[1], delta)
if current == 0 then
    redis.call('EXPIRE', KEYS[1], ARGV[2])
end
if v < 0 then
    redis.call('DEL', KEYS[1])
    return 0
end
return v
"#;

/// 连接计数自减 Lua（原样复制自 `handler/ws_handler.rs:156-162` decr_ws_conn_count）：
/// DECR → 判断 ≤0 → DEL 单次原子执行，避免并发关闭时的误删/漏删竞态
const CONN_DECR_SCRIPT: &str = r#"
local v = redis.call('DECR', KEYS[1])
if v <= 0 then
    redis.call('DEL', KEYS[1])
end
return v
"#;

/// 锁释放 Lua CAS（原样复制自 `scheduler/mod.rs:1109-1117` release_lock）：
/// 仅当锁 value 匹配本实例 fencing token 时才删除，防误删他实例的锁
const RELEASE_LOCK_SCRIPT: &str = r#"
if redis.call("GET", KEYS[1]) == ARGV[1] then
    return redis.call("DEL", KEYS[1])
else
    return 0
end
"#;

/// 锁续期 Lua CAS（原样复制自 `scheduler/mod.rs:1141-1148` renew_lock）：
/// 仅当锁 value 匹配时才延长 TTL，防止误续他实例的锁
const RENEW_LOCK_SCRIPT: &str = r#"
if redis.call("GET", KEYS[1]) == ARGV[1] then
    return redis.call("EXPIRE", KEYS[1], ARGV[2])
else
    return 0
end
"#;

/// SSO 键前缀（与 `service/sso_service.rs:42-52` 常量同源，勿单独改动）
const AT_KEY_PREFIX: &str = "sso:at:";
const RT_KEY_PREFIX: &str = "sso:rt:";
const USER_AT_KEY_PREFIX: &str = "sso:user_at:";
const USER_RT_KEY_PREFIX: &str = "sso:user_rt:";

/// 当前 UTC 秒
fn now_secs() -> i64 {
    chrono::Utc::now().timestamp()
}

/// redis 档共享态存储（Redis 当期安全 + DB 权威层双写 + 启动回填）
pub struct RedisStore {
    /// Redis 统一连接句柄（b692：直连 ConnectionManager / Sentinel 动态主节点；方法内 clone 后使用）
    conn: RedisConnection,
    /// DB 权威层连接（S1 双写 / 启动回填）
    db: DatabaseConnection,
    /// 实时消息总线专用 Redis 客户端（b680；`None` = 未接线，禁用跨实例发布订阅）
    ///
    /// 必须与 `conn` 从同一份 `[redis]` + `[redis.tls]`（及 `[redis.sentinel]`）配置构造
    /// （TLS 证书材料不能绕过）；订阅不从命令连接拆连接——Pub/Sub 独占连接，命令与订阅混用
    /// 会互相阻塞。b692：改存 `RedisClientProvider`，Sentinel 模式每次重连都解析当前主节点。
    pubsub_client: Option<RedisClientProvider>,
}

impl RedisStore {
    /// 构造（local/redis 两档由 initialize 的存储工厂接线）
    pub fn new(conn: RedisConnection, db: DatabaseConnection) -> Self {
        Self {
            conn,
            db,
            pubsub_client: None,
        }
    }

    /// 注入实时消息总线专用客户端（b680；由 `db::redis::build_redis_client` 按同一份
    /// `[redis]`/`[redis.tls]` 配置构造，确保 `rediss://` 与证书材料生效）。
    ///
    /// 保留 [`Self::new`] 签名不变：既有测试替身不接总线时 `supports_realtime_bus()`
    /// 为 `false`（单进程语义），业务调用点无需感知。
    pub fn with_pubsub_client(mut self, client: redis::Client) -> Self {
        self.pubsub_client = Some(RedisClientProvider::direct(client));
        self
    }

    /// 注入实时消息总线客户端提供器（b692：initialize 与 MQ 发布器共用同一构造路径，
    /// Sentinel 模式下每次订阅重连都向 Sentinel 解析当前主节点）。
    pub fn with_pubsub_provider(mut self, provider: RedisClientProvider) -> Self {
        self.pubsub_client = Some(provider);
        self
    }

    /// DB 权威层幂等落库（S1 双写核心）：`sys_token_revocation` 已有行取 expire_at 更大值
    ///
    /// - 失败仅 WARN 不上抛：Redis SETEX 已保证当期安全，落库只为档位切换后的回填源；
    /// - 仅在 expire_at 严格更大时同步更新 source（同一 hash 先后被 logout 与 sso_legacy_at
    ///   命中时，两个判定标志均导致拒绝，保留先到来源不损失安全性，见 mod.rs AuthGate 注释）。
    /// - b583：收敛到共享原子 max upsert（条件 UPDATE + 缺失 INSERT + 首插冲突回退），
    ///   不再 SELECT 旧值后整行 UPDATE（并发小 exp 会缩短大 exp 吊销窗口，首插冲突丢记录）。
    async fn upsert_revocation_db(&self, token_hash: &str, exp_at: i64, source: &str) {
        if let Err(e) =
            crate::shared_store::upsert_revocation_max(&self.db, token_hash, exp_at, source).await
        {
            tracing::warn!(
                token_hash,
                source,
                error = %e,
                "吊销记录 DB 权威层落库失败（Redis 已保证当期安全，仅告警不影响主流程）"
            );
        }
    }
}

#[async_trait]
impl SharedStore for RedisStore {
    fn kind(&self) -> &'static str {
        "redis"
    }

    /// 闸门快照：单次 Pipeline（现状等价，照搬 `middleware/auth.rs:99-177`）
    async fn auth_gate_check(
        &self,
        token_hash: &str,
        uid: &str,
        tid: i64,
    ) -> Result<AuthGate, StoreError> {
        let mut redis = self.conn.clone();
        let mut pipe = redis::pipe();
        // 前 3 键恒查：blacklist / pwd_ver / sso:at（token_hash 已由调用方算好，方法内不再 hash）
        pipe.cmd("GET")
            .arg(format!("blacklist:{token_hash}"))
            .cmd("GET")
            .arg(format!("pwd_ver:{uid}"))
            .cmd("GET")
            .arg(format!("{AT_KEY_PREFIX}{token_hash}"));
        // 租户键仅租户用户追加（tid=0 平台租户零开销）
        if tid != 0 {
            pipe.cmd("GET")
                .arg(crate::common::tenant::tenant_state_key(tid))
                .cmd("GET")
                .arg(crate::common::tenant::tenant_expire_key(tid));
        }
        // 命令级超时（3s，fail-closed 由调用方按 StoreError 判定）——与 auth.rs:114-126 等价
        let vals: Vec<Option<String>> =
            crate::utils::redis::cmd_timeout(pipe.query_async(&mut redis))
                .await
                .map_err(|e| {
                    tracing::error!(user_id = %uid, error = %e, "Redis 闸门查询失败（auth pipe）");
                    StoreError::backend(&e)
                })?;
        // 值语义照搬 auth.rs:136-177
        Ok(AuthGate {
            // blacklist 命中即拉黑（登出/踢线/租户停用）
            blacklisted: vals.first().cloned().flatten().is_some(),
            // 历史 JWT 型 SSO AT 绑定命中即过渡阻断（v4-F1 第二道）
            sso_at_bound: vals.get(2).cloned().flatten().is_some(),
            // pwd_ver 解析 u64，解析失败按 None（未设置）
            pwd_ver: vals
                .get(1)
                .cloned()
                .flatten()
                .and_then(|s| s.parse::<u64>().ok()),
            // 租户键缺失为 None；tid=0 恒 None
            tenant_state: (tid != 0).then(|| vals.get(3).cloned().flatten()).flatten(),
            // 不可解析按 None（调用端视为 0 = 永不过期，与 auth.rs:172-177 unwrap_or(0) 等价）
            tenant_expire: (tid != 0)
                .then(|| {
                    vals.get(4)
                        .cloned()
                        .flatten()
                        .and_then(|s| s.parse::<i64>().ok())
                })
                .flatten(),
        })
    }

    /// 登记吊销：SETEX `blacklist:{hash}`（现状）+ DB 权威层幂等落库（S1 双写）
    async fn revocation_add(
        &self,
        token_hash: &str,
        exp_at: i64,
        source: &str,
    ) -> Result<(), StoreError> {
        let mut redis = self.conn.clone();
        let ttl = (exp_at - now_secs()).max(1);
        let _: () = crate::utils::redis::cmd_timeout(
            redis::cmd("SETEX")
                .arg(format!("blacklist:{token_hash}"))
                .arg(ttl)
                .arg("1")
                .query_async(&mut redis),
        )
        .await
        .map_err(|e| StoreError::backend(&e))?;
        // S1 双写：DB 权威层（失败仅 WARN）
        self.upsert_revocation_db(token_hash, exp_at, source).await;
        Ok(())
    }

    /// 密码版本号递增：INCR Redis（现状）+ DB `password_version` 列**收敛到实时值**（S1 双写）
    ///
    /// b104 订正：DB 侧原先写 `password_version + 1`，于是任何一次 DB 双写失败都会让 DB 列
    /// **永久落后** Redis（后续每次 +1 只维持差距，永不相遇）。登录签发曾经直读 DB 列，
    /// 落后即意味着新签发的令牌当场被闸门判为"改密前的旧令牌"——该账号每次登录都 401。
    /// 现改为按本次 INCR 的实时值做**单调收敛**（只抬高不降低，方向与启动回填一致），
    /// 下一次成功双写就把历史欠账一并补齐。
    async fn pwd_ver_incr(&self, uid: &str) -> Result<u64, StoreError> {
        let mut redis = self.conn.clone();
        let new: i64 = crate::utils::redis::cmd_timeout(
            redis::cmd("INCR")
                .arg(format!("pwd_ver:{uid}"))
                .query_async(&mut redis),
        )
        .await
        .map_err(|e| StoreError::backend(&e))?;
        // S1 双写：DB 列同步（失败仅 WARN；uid 必为数值 user_id，parse 失败属异常仅告警跳过）
        match uid.parse::<i64>() {
            Ok(uid_i64) => {
                let new = std::cmp::max(new, 0);
                let stmt = crate::common::sql_dialect::stmt(
                    self.db.get_database_backend(),
                    // b583：历史 NULL 行原先被 `password_version < ?` 的 UNKNOWN 结果跳过，
                    // DB 列永远落后 Redis；COALESCE 视为 0 后单调收敛。
                    crate::shared_store::PWD_VER_MONOTONIC_SQL,
                    [new.into(), uid_i64.into(), new.into()],
                );
                if let Err(e) = self.db.execute_raw(stmt).await {
                    tracing::warn!(
                        uid,
                        error = %e,
                        "pwd_ver DB 列同步失败（Redis 已保证当期安全，仅告警；下次递增会收敛补齐）"
                    );
                }
            }
            Err(_) => {
                tracing::warn!(uid, "pwd_ver DB 列同步跳过：uid 非数值");
            }
        }
        Ok(std::cmp::max(new, 0) as u64)
    }

    /// 当前密码版本号（与 `auth_gate_check` 同一个键与同一条解析规则，登录签发也走这里）
    async fn pwd_ver_read(&self, uid: &str) -> Result<Option<u64>, StoreError> {
        let mut redis = self.conn.clone();
        let v: Option<String> = crate::utils::redis::cmd_timeout(
            redis::cmd("GET")
                .arg(format!("pwd_ver:{uid}"))
                .query_async(&mut redis),
        )
        .await
        .map_err(|e| StoreError::backend(&e))?;
        Ok(v.and_then(|s| s.parse::<u64>().ok()))
    }

    async fn get(&self, key: &str) -> Result<Option<String>, StoreError> {
        let mut redis = self.conn.clone();
        let v: Option<String> =
            crate::utils::redis::cmd_timeout(redis::cmd("GET").arg(key).query_async(&mut redis))
                .await
                .map_err(|e| StoreError::backend(&e))?;
        Ok(v)
    }

    /// SETEX（现状等价：`sys_tenant_service.rs:1918-1925` 同款参数序 key/ttl/value）
    async fn set_ex(&self, key: &str, val: &str, ttl_secs: u64) -> Result<(), StoreError> {
        let mut redis = self.conn.clone();
        let _: () = crate::utils::redis::cmd_timeout(
            redis::cmd("SETEX")
                .arg(key)
                .arg(ttl_secs)
                .arg(val)
                .query_async(&mut redis),
        )
        .await
        .map_err(|e| StoreError::backend(&e))?;
        Ok(())
    }

    /// b672：无 TTL 持久写入（裸 `SET`，不带 `EX`/`PX`）；供 SIEM 游标等跨重启状态使用。
    async fn set_persistent(&self, key: &str, val: &str) -> Result<(), StoreError> {
        let mut redis = self.conn.clone();
        let _: () = crate::utils::redis::cmd_timeout(
            redis::cmd("SET").arg(key).arg(val).query_async(&mut redis),
        )
        .await
        .map_err(|e| StoreError::backend(&e))?;
        Ok(())
    }

    /// SET NX EX（`middleware/idempotency.rs:147-156` 同款）：Some = 抢占成功
    async fn set_nx_ex(&self, key: &str, val: &str, ttl_secs: u64) -> Result<bool, StoreError> {
        let mut redis = self.conn.clone();
        let res: Option<String> = crate::utils::redis::cmd_timeout(
            redis::cmd("SET")
                .arg(key)
                .arg(val)
                .arg("NX")
                .arg("EX")
                .arg(ttl_secs)
                .query_async(&mut redis),
        )
        .await
        .map_err(|e| StoreError::backend(&e))?;
        Ok(res.is_some())
    }

    /// GETDEL 原子取删（`service/auth_service.rs:839` / `service/sso_service.rs:1463` 同款）
    async fn consume(&self, key: &str) -> Result<Option<String>, StoreError> {
        let mut redis = self.conn.clone();
        let v: Option<String> =
            crate::utils::redis::cmd_timeout(redis::cmd("GETDEL").arg(key).query_async(&mut redis))
                .await
                .map_err(|e| StoreError::backend(&e))?;
        Ok(v)
    }

    /// DEL 多键，返回实际删除条数
    async fn del(&self, keys: &[String]) -> Result<u64, StoreError> {
        if keys.is_empty() {
            return Ok(0);
        }
        let mut redis = self.conn.clone();
        let mut cmd = redis::cmd("DEL");
        for k in keys {
            cmd.arg(k);
        }
        let n: i64 = crate::utils::redis::cmd_timeout(cmd.query_async(&mut redis))
            .await
            .map_err(|e| StoreError::backend(&e))?;
        Ok(std::cmp::max(n, 0) as u64)
    }

    /// 批量读：单次 Pipeline 多 GET（现状等价，如 sso token_refresh 双键 GET）
    async fn get_many(&self, keys: &[String]) -> Result<Vec<Option<String>>, StoreError> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let mut redis = self.conn.clone();
        let mut pipe = redis::pipe();
        for k in keys {
            pipe.cmd("GET").arg(k);
        }
        let vals: Vec<Option<String>> =
            crate::utils::redis::cmd_timeout(pipe.query_async(&mut redis))
                .await
                .map_err(|e| StoreError::backend(&e))?;
        Ok(vals)
    }

    /// 原子自增 + 首次 TTL（RATE_LIMIT_SCRIPT 原样搬运，`auth_service.rs:60-67`）
    async fn incr_with_ttl(&self, key: &str, ttl_secs: u64) -> Result<i64, StoreError> {
        let mut redis = self.conn.clone();
        let n: i64 = redis::Script::new(RATE_LIMIT_SCRIPT)
            .key(key)
            .arg(ttl_secs)
            .invoke_async(&mut redis)
            .await
            .map_err(|e| StoreError::backend(&e))?;
        Ok(n)
    }

    /// 原子增量累加 + 首次 TTL（R6-Q AI 日配额：请求数/token 数 + 回滚）
    async fn add_with_ttl(&self, key: &str, delta: i64, ttl_secs: u64) -> Result<i64, StoreError> {
        let mut redis = self.conn.clone();
        let n: i64 = redis::Script::new(ADD_WITH_TTL_SCRIPT)
            .key(key)
            .arg(delta)
            .arg(ttl_secs)
            .invoke_async(&mut redis)
            .await
            .map_err(|e| StoreError::backend(&e))?;
        Ok(n)
    }

    /// 剩余存活秒数：`TTL` 命令。`-1`（永不过期）与 `-2`（键不存在）都归一成 `None`，
    /// 与 local 档口径一致（调用方只见"有秒数"或"不知道"两种结局）。
    async fn ttl(&self, key: &str) -> Result<Option<i64>, StoreError> {
        let mut redis = self.conn.clone();
        let raw: i64 =
            crate::utils::redis::cmd_timeout(redis::cmd("TTL").arg(key).query_async(&mut redis))
                .await
                .map_err(|e| StoreError::backend(&e))?;
        Ok(if raw < 0 { None } else { Some(raw) })
    }

    /// 原子自减（连接计数专用）：CONN_DECR_SCRIPT 原样搬运；键不存在返回 -1（Redis DECR 语义）
    async fn decr(&self, key: &str) -> Result<i64, StoreError> {
        let mut redis = self.conn.clone();
        let n: i64 = redis::Script::new(CONN_DECR_SCRIPT)
            .key(key)
            .invoke_async(&mut redis)
            .await
            .map_err(|e| StoreError::backend(&e))?;
        Ok(n)
    }

    /// 续期既有键（连接计数专用，见 trait 契约）：`EXPIRE`，键不存在 = no-op 返回 false。
    async fn expire(&self, key: &str, ttl_secs: u64) -> Result<bool, StoreError> {
        let mut redis = self.conn.clone();
        let renewed: i64 = crate::utils::redis::cmd_timeout(
            redis::cmd("EXPIRE")
                .arg(key)
                .arg(ttl_secs)
                .query_async(&mut redis),
        )
        .await
        .map_err(|e| StoreError::backend(&e))?;
        Ok(renewed == 1)
    }

    /// 分布式锁获取：SET NX EX + UUID fencing token（`scheduler/cluster.rs:120-129` 同款）
    async fn lock_acquire(
        &self,
        key: &str,
        ttl_secs: u64,
    ) -> Result<Option<LockHandle>, StoreError> {
        let mut redis = self.conn.clone();
        let token = uuid::Uuid::new_v4().to_string();
        let acquired: Option<String> = crate::utils::redis::cmd_timeout(
            redis::cmd("SET")
                .arg(key)
                .arg(&token)
                .arg("NX")
                .arg("EX")
                .arg(ttl_secs)
                .query_async(&mut redis),
        )
        .await
        .map_err(|e| StoreError::backend(&e))?;
        Ok(acquired.map(|_| LockHandle {
            key: key.to_string(),
            token,
        }))
    }

    /// 释放锁：Lua GET+DEL CAS（`scheduler/mod.rs:1109-1124` release_lock 同款）
    async fn lock_release(&self, handle: &LockHandle) -> Result<(), StoreError> {
        let mut redis = self.conn.clone();
        // 类型经 let 绑定推断（Script::invoke_async 为双泛型，不用 turbofish）
        let _: redis::Value = redis::Script::new(RELEASE_LOCK_SCRIPT)
            .key(&handle.key)
            .arg(&handle.token)
            .invoke_async(&mut redis)
            .await
            .map_err(|e| StoreError::backend(&e))?;
        Ok(())
    }

    /// 续期锁：Lua GET+EXPIRE CAS（`scheduler/mod.rs:1135-1157` renew_lock 同款）；
    /// 返回 false = 锁已被他人持有/过期（应中止当前任务）
    async fn lock_renew(&self, handle: &LockHandle, ttl_secs: u64) -> Result<bool, StoreError> {
        let mut redis = self.conn.clone();
        let result: i64 = redis::Script::new(RENEW_LOCK_SCRIPT)
            .key(&handle.key)
            .arg(&handle.token)
            .arg(ttl_secs)
            .invoke_async(&mut redis)
            .await
            .map_err(|e| StoreError::backend(&e))?;
        Ok(result == 1)
    }

    /// 强退/踢线单会话：Lua 三键原样搬运（`monitor_online_handler.rs:475-505` 同款调用形态）
    async fn revoke_session(&self, token_hash: &str, blacklist_ttl: u64) -> Result<(), StoreError> {
        let mut redis = self.conn.clone();
        let _: i64 = redis::Script::new(FORCE_LOGOUT_SCRIPT)
            .key(format!("blacklist:{token_hash}"))
            .key(format!("online:{token_hash}"))
            .key(format!("{AT_KEY_PREFIX}{token_hash}"))
            .arg(blacklist_ttl)
            .invoke_async(&mut redis)
            .await
            .map_err(|e| StoreError::backend(&e))?;
        // S1 双写：blacklist 变更同步落 DB 权威层（与 revocation_add 同源，档位切换无缝）
        self.upsert_revocation_db(
            token_hash,
            now_secs() + blacklist_ttl as i64,
            "logout", // trait 无 source 参数：monitor 强退/租户踢线统一按 logout 归类（均阻断）
        )
        .await;
        Ok(())
    }

    /// 全量吊销某用户 SSO 令牌（`sso_service.rs:2510-2572` revoke_user_sso_tokens 语义照搬）：
    /// - AT 侧：SMEMBERS `sso:user_at:{uid}` → 逐 hash EXISTS 悬空自愈 → DEL `sso:at:{hash}` +
    ///   `online:{hash}` → DEL 索引键；
    /// - RT 侧：SMEMBERS `sso:user_rt:{uid}` → 逐 hash EXISTS → DEL `sso:rt:{hash}` → DEL 索引键；
    /// - 返回真实吊销数（悬空成员不计——原实现仅日志计数，本 trait 有消费方故取真实值）。
    ///
    /// b281：任一 EXISTS / DEL（含索引键删除）失败必须上抛。旧实现只累加 `failed` 并以
    /// `Ok(count)` 收口：上层据此报"撤权成功"，而那枚 `sso:at:{hash}` 绑定仍留在 Redis；
    /// `userinfo` 只认绑定、不查 `status`/`pwd_ver` ⇒ 已停用/删除用户的 SSO 令牌在 TTL 内
    /// 仍可换取身份声明。失败时索引键保留，调用方重试可重放（吊销幂等），对齐 trait
    /// b104「登出成功但令牌仍有效与没登出同义，失败必须上抛」契约与 local 档 `?` 口径。
    async fn revoke_all_for_user(&self, uid: &str) -> Result<u64, StoreError> {
        let mut redis = self.conn.clone();
        let mut count: u64 = 0;

        // AT 侧（对齐 sso_service.rs:2511-2544）
        let user_at_key = format!("{USER_AT_KEY_PREFIX}{uid}");
        // b251：读索引失败必须上抛（fail-closed），与 local 档 `self.set_members(…).await?`
        // 同口径、与上层 revoke_user_sso_tokens 的 b104 契约（"登出成功但 RT/AT 仍有效
        // 与没登出同义，失败必须上抛"）一致。旧实现按空集继续 ⇒ Redis 读故障时用户被告知
        // "已登出"但令牌仍有效（fail-open）。索引键不存在时 set_members 返回 Ok(空集)，
        // 与本支路的"读失败"是两态，不可折叠（全局铁律：Err 与 NULL 分三态）。
        let mut at_hashes: Vec<String> = self.set_members(&user_at_key).await?;
        // b281：与 local 档同口径——索引只读不够，按绑定 user_id 扫描兜底。
        // Redis 档 SADD 本身原子，但两档共用同一撤权判据，避免将来索引侧演进时漂移。
        for hash in crate::shared_store::binding_hashes_for_user(self, AT_KEY_PREFIX, uid).await? {
            if !at_hashes.contains(&hash) {
                at_hashes.push(hash);
            }
        }
        for h in &at_hashes {
            let at_key = format!("{AT_KEY_PREFIX}{h}");
            let exists: i64 = match crate::utils::redis::cmd_timeout(
                redis::cmd("EXISTS").arg(&at_key).query_async(&mut redis),
            )
            .await
            {
                Ok(v) => v,
                Err(e) => {
                    tracing::error!(user_id = %uid, error = %e, "查询用户 SSO access_token 是否存在失败（fail-closed 中止全量吊销）");
                    return Err(StoreError::backend(&e));
                }
            };
            if exists == 1 {
                // 绑定存在才算真吊销；悬空成员（绑定已自然过期）跳过自愈、不计数。
                // b102：DEL 失败不得计入 count——原实现"失败也 +1"，日志与实际状态相反。
                match crate::utils::redis::cmd_timeout(
                    redis::cmd("DEL")
                        .arg(&at_key)
                        .arg(format!("online:{h}"))
                        .query_async::<i64>(&mut redis),
                )
                .await
                {
                    Ok(_) => count += 1,
                    Err(e) => {
                        tracing::error!(user_id = %uid, error = %e, "删除用户 SSO access_token 失败（fail-closed 中止全量吊销）");
                        return Err(StoreError::backend(&e));
                    }
                }
            }
        }
        if !at_hashes.is_empty() {
            // 索引键整体删除（原实现 DEL user_at_key，非逐成员 SREM）
            if let Err(e) = crate::utils::redis::cmd_timeout(
                redis::cmd("DEL")
                    .arg(&user_at_key)
                    .query_async::<i64>(&mut redis),
            )
            .await
            {
                tracing::error!(user_id = %uid, error = %e, "删除用户 SSO AT 索引失败（fail-closed 中止全量吊销，保留索引供重试）");
                return Err(StoreError::backend(&e));
            }
            tracing::info!(user_id = %uid, "已全量吊销用户 SSO access_token count={}", count);
        }

        // RT 侧（对齐 sso_service.rs:2547-2571；RT 轮换链必须与 AT 同生命周期终止）
        // b251：同 AT 侧，读索引失败上抛（fail-closed），与 local 档同构。
        let user_rt_key = format!("{USER_RT_KEY_PREFIX}{uid}");
        let mut rt_hashes: Vec<String> = self.set_members(&user_rt_key).await?;
        // b281：同 AT 侧，按绑定归属扫描兜底（两档共用 binding_hashes_for_user）
        for hash in crate::shared_store::binding_hashes_for_user(self, RT_KEY_PREFIX, uid).await? {
            if !rt_hashes.contains(&hash) {
                rt_hashes.push(hash);
            }
        }
        for h in &rt_hashes {
            let rt_key = format!("{RT_KEY_PREFIX}{h}");
            let exists: i64 = match crate::utils::redis::cmd_timeout(
                redis::cmd("EXISTS").arg(&rt_key).query_async(&mut redis),
            )
            .await
            {
                Ok(v) => v,
                Err(e) => {
                    tracing::error!(user_id = %uid, error = %e, "查询用户 SSO refresh_token 是否存在失败（fail-closed 中止全量吊销）");
                    return Err(StoreError::backend(&e));
                }
            };
            if exists == 1 {
                match crate::utils::redis::cmd_timeout(
                    redis::cmd("DEL")
                        .arg(&rt_key)
                        .query_async::<i64>(&mut redis),
                )
                .await
                {
                    Ok(_) => count += 1,
                    Err(e) => {
                        tracing::error!(user_id = %uid, error = %e, "删除用户 SSO refresh_token 失败（fail-closed 中止全量吊销）");
                        return Err(StoreError::backend(&e));
                    }
                }
            }
        }
        if !rt_hashes.is_empty() {
            if let Err(e) = crate::utils::redis::cmd_timeout(
                redis::cmd("DEL")
                    .arg(&user_rt_key)
                    .query_async::<i64>(&mut redis),
            )
            .await
            {
                tracing::error!(user_id = %uid, error = %e, "删除用户 SSO RT 索引失败（fail-closed 中止全量吊销，保留索引供重试）");
                return Err(StoreError::backend(&e));
            }
            // b102：打印**实际吊销数**而非索引成员数（原实现失败也报满数）
            tracing::info!(user_id = %uid, "已全量吊销用户 SSO refresh_token count={}", count);
        }
        Ok(count)
    }

    /// 集合添加成员 + 刷新 TTL：SADD + EXPIRE 单次 pipe
    /// （原 sso_service 签发点为两段式独立命令，语义等价且少一次往返）
    async fn set_add(&self, key: &str, member: &str, ttl_secs: u64) -> Result<(), StoreError> {
        let mut redis = self.conn.clone();
        let _: () = crate::utils::redis::cmd_timeout(
            redis::pipe()
                .cmd("SADD")
                .arg(key)
                .arg(member)
                .cmd("EXPIRE")
                .arg(key)
                .arg(ttl_secs)
                .query_async(&mut redis),
        )
        .await
        .map_err(|e| StoreError::backend(&e))?;
        Ok(())
    }

    /// 集合移除成员：SREM（Redis 空集合键自动消失，语义天然等价）
    async fn set_rem(&self, key: &str, member: &str) -> Result<(), StoreError> {
        let mut redis = self.conn.clone();
        let _: () = crate::utils::redis::cmd_timeout(
            redis::cmd("SREM")
                .arg(key)
                .arg(member)
                .query_async(&mut redis),
        )
        .await
        .map_err(|e| StoreError::backend(&e))?;
        Ok(())
    }

    /// 集合全量成员：SMEMBERS
    async fn set_members(&self, key: &str) -> Result<Vec<String>, StoreError> {
        let mut redis = self.conn.clone();
        let members: Vec<String> = crate::utils::redis::cmd_timeout(
            redis::cmd("SMEMBERS").arg(key).query_async(&mut redis),
        )
        .await
        .map_err(|e| StoreError::backend(&e))?;
        Ok(members)
    }

    /// 模式匹配键扫描：直接复用 utils 层 SCAN 实现（截断/全量双版语义一一对应）
    async fn scan(&self, pattern: &str, max: Option<usize>) -> Result<Vec<String>, StoreError> {
        let mut redis = self.conn.clone();
        match max {
            // 截断版：达上限即停（只读展示/列表语义）
            Some(n) => crate::utils::redis::scan_keys(&mut redis, pattern, n)
                .await
                .map_err(|e| StoreError::backend(&e)),
            // 全量版：扫到游标归零（安全吊销必须扫到尾，禁止用于展示）
            None => crate::utils::redis::scan_keys_all(&mut redis, pattern)
                .await
                .map_err(|e| StoreError::backend(&e)),
        }
    }

    /// 存活探测：PING
    async fn ping(&self) -> Result<(), StoreError> {
        let mut redis = self.conn.clone();
        let _: String =
            crate::utils::redis::cmd_timeout(redis::cmd("PING").query_async(&mut redis))
                .await
                .map_err(|e| StoreError::backend(&e))?;
        Ok(())
    }

    /// 运行摘要：INFO 原文（`/metrics` 消费端自行解析）
    async fn info_summary(&self) -> Result<String, StoreError> {
        let mut redis = self.conn.clone();
        let raw: redis::Value =
            crate::utils::redis::cmd_timeout(redis::cmd("INFO").query_async(&mut redis))
                .await
                .map_err(|e| StoreError::backend(&e))?;
        // b693：单端点/Sentinel 返回字符串；Cluster 下 INFO 广播到全部主节点后为
        // `Map<节点地址, 文本>`，统一由 `info_value_to_text` 规范化为单节点文本。
        crate::db::redis::info_value_to_text(&raw).ok_or_else(|| {
            StoreError::Backend("Redis INFO 响应格式不受支持（无法解析为文本）".to_string())
        })
    }

    fn supports_realtime_bus(&self) -> bool {
        self.pubsub_client.is_some()
    }

    async fn publish_realtime(&self, channel: &str, payload: &str) -> Result<usize, StoreError> {
        let mut redis = self.conn.clone();
        // PUBLISH 走普通命令连接（可复用连接池）并受统一命令级超时保护；
        // 失败由上层记日志，不阻塞业务写入（提示帧是 best-effort 通道，客户端可回源刷新）。
        crate::utils::redis::cmd_timeout(
            redis::cmd("PUBLISH")
                .arg(channel)
                .arg(payload)
                .query_async::<usize>(&mut redis),
        )
        .await
        .map_err(|e| StoreError::backend(&e))
    }

    async fn subscribe_realtime(&self, channel: &str) -> Result<RealtimeSubscription, StoreError> {
        let client = self.pubsub_client.as_ref().ok_or_else(|| {
            StoreError::Backend(
                "RedisStore 未注入 Pub/Sub 客户端（未接线实时消息总线）".to_string(),
            )
        })?;
        let deadline = std::time::Duration::from_secs(crate::db::redis::REDIS_CONN_TIMEOUT_SECS);
        let pubsub = tokio::time::timeout(deadline, async {
            // b692/b693：由提供器按拓扑建立订阅连接（Direct 固定 / Sentinel 解析当前主节点 /
            // Cluster 按种子节点顺序取任一可达节点；集群内经典 Pub/Sub 跨节点广播）。
            let mut ps = client.pubsub().await.map_err(|e| StoreError::backend(&e))?;
            ps.subscribe(channel)
                .await
                .map_err(|e| StoreError::backend(&e))?;
            Ok::<_, StoreError>(ps)
        })
        .await
        .map_err(|_| StoreError::Backend("Redis Pub/Sub 订阅建立超时".to_string()))??;
        // Pub/Sub 流产出非 UTF-8 载荷时丢弃并告警，不中断整条订阅（单帧损坏不应
        // 让该实例永久失去跨实例推送能力）。
        let stream = pubsub
            .into_on_message()
            .filter_map(|msg| async move {
                match msg.get_payload::<String>() {
                    Ok(payload) => Some(payload),
                    Err(e) => {
                        tracing::warn!(error = %e, "实时总线消息载荷非 UTF-8，已丢弃");
                        None
                    }
                }
            })
            .boxed();
        Ok(RealtimeSubscription::new(stream))
    }
}

impl RedisStore {
    /// 启动期回填（best-effort：任何失败 WARN 继续，不阻断启动）
    ///
    /// ① `sys_token_revocation` 未过期行 → SETEX `blacklist:{hash}`（先 EXISTS 再 SET，
    ///    幂等且不覆盖 Redis 上可能更新的 TTL；值 "1" 与 revocation_add/Lua 一致）；
    /// ② `sys_user.password_version > 0` 行 → Redis `pwd_ver:{uid}` 值小于 DB 列时
    ///    SET 为 DB 列值（**无 TTL**，与现状 pwd_ver 键由裸 INCR 写入、从不 EXPIRE 一致，
    ///    见 `sys_user_handler.rs:558-573` / `auth_service.rs:1113-1127`）。
    pub async fn bootstrap_from_db(&self, db: &DatabaseConnection) {
        let now = now_secs();
        let backend = db.get_database_backend();

        // ① 吊销权威层 → blacklist 键
        let mut rev_count: usize = 0;
        let mut rev_failed: usize = 0;
        match db
            .query_all_raw(crate::common::sql_dialect::stmt(
                backend,
                "SELECT token_hash, expire_at FROM sys_token_revocation WHERE expire_at > ?",
                [now.into()],
            ))
            .await
        {
            Ok(rows) => {
                for row in rows {
                    let (hash, exp) = match (
                        row.try_get::<String>("", "token_hash"),
                        row.try_get::<i64>("", "expire_at"),
                    ) {
                        (Ok(h), Ok(e)) => (h, e),
                        (Err(e), _) | (_, Err(e)) => {
                            tracing::warn!(error = %e, "吊销回填：行解析失败，跳过");
                            continue;
                        }
                    };
                    let mut redis = self.conn.clone();
                    let key = format!("blacklist:{hash}");
                    // EXISTS 失败**不得**读成“已存在”：键缺失意味着已吊销令牌重新可用
                    // （shared_store/mod.rs 的“复活”档）。SETEX 的 TTL 由 DB 权威行的
                    // 剩余有效期算出，重写幂等，故读失败时按缺失处理并尝试写入。
                    let exists: i64 = match crate::utils::redis::cmd_timeout(
                        redis::cmd("EXISTS").arg(&key).query_async(&mut redis),
                    )
                    .await
                    {
                        Ok(v) => v,
                        Err(e) => {
                            tracing::warn!(error = %e, "吊销回填：EXISTS 失败，按缺失处理并尝试 SETEX");
                            0
                        }
                    };
                    if exists == 0 {
                        let ttl = (exp - now).max(1);
                        match crate::utils::redis::cmd_timeout(
                            redis::cmd("SET")
                                .arg(&key)
                                .arg("1")
                                .arg("EX")
                                .arg(ttl)
                                .query_async(&mut redis),
                        )
                        .await
                        {
                            Ok(()) => rev_count += 1,
                            Err(e) => {
                                // 键名是令牌哈希，属凭据派生值：日志只打错误与聚合计数。
                                rev_failed += 1;
                                if rev_failed == 1 {
                                    tracing::warn!(
                                        error = %e,
                                        "吊销回填：SETEX 失败（后续同类失败只计数，不逐条打日志）"
                                    );
                                }
                            }
                        }
                    }
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "吊销回填：sys_token_revocation 读取失败（跳过该步）");
            }
        }

        // ② 密码版本列 → pwd_ver 键
        let mut ver_count: usize = 0;
        let mut ver_failed: usize = 0;
        match db
            .query_all_raw(Statement::from_sql_and_values(
                backend,
                "SELECT user_id, password_version FROM sys_user WHERE password_version > 0",
                [],
            ))
            .await
        {
            Ok(rows) => {
                for row in rows {
                    let (uid, db_ver) = match (
                        row.try_get::<i64>("", "user_id"),
                        row.try_get::<i64>("", "password_version"),
                    ) {
                        (Ok(u), Ok(v)) if v > 0 => (u, v),
                        (Ok(_), Ok(_)) => continue,
                        (Err(e), _) | (_, Err(e)) => {
                            tracing::warn!(error = %e, "pwd_ver 回填：行解析失败，跳过");
                            continue;
                        }
                    };
                    let mut redis = self.conn.clone();
                    let key = format!("pwd_ver:{uid}");
                    let redis_val: Option<String> = match crate::utils::redis::cmd_timeout(
                        redis::cmd("GET").arg(&key).query_async(&mut redis),
                    )
                    .await
                    {
                        Ok(v) => v,
                        Err(e) => {
                            // 读失败按 0（落后）处理：SET 幂等，宁可多写一次也不能让
                            // 旧口令版本继续放行（见 shared_store/mod.rs 的“复活”档）。
                            tracing::warn!(error = %e, "pwd_ver 回填：GET 失败，按落后处理并尝试 SET");
                            None
                        }
                    };
                    let cur = redis_val.and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
                    // 仅 Redis 值落后于 DB 列时回填（幂等；无 TTL，与现状一致）
                    if cur < std::cmp::max(db_ver, 0) as u64 {
                        match crate::utils::redis::cmd_timeout(
                            redis::cmd("SET")
                                .arg(&key)
                                .arg(db_ver.to_string())
                                .query_async(&mut redis),
                        )
                        .await
                        {
                            Ok(()) => ver_count += 1,
                            Err(e) => {
                                ver_failed += 1;
                                if ver_failed == 1 {
                                    tracing::warn!(
                                        error = %e,
                                        "pwd_ver 回填：SET 失败（后续同类失败只计数，不逐条打日志）"
                                    );
                                }
                            }
                        }
                    }
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "pwd_ver 回填：sys_user 读取失败（跳过该步）");
            }
        }
        if rev_failed > 0 || ver_failed > 0 {
            // 失败必须可归因：旧实现无论成败都打“回填完成”，运维据此认为共享态已恢复，
            // 而缺失的 blacklist / pwd_ver 恰是“吊销可复活”档（见 shared_store/mod.rs 分级）。
            tracing::warn!(
                revocations = rev_count,
                revocations_failed = rev_failed,
                pwd_versions = ver_count,
                pwd_versions_failed = ver_failed,
                "Redis 启动回填未完全成功：失败项会在下次启动重试，期间相关共享态可能缺失（安全态按 DB 权威层下次启动补回）"
            );
        } else {
            tracing::info!(
                revocations = rev_count,
                pwd_versions = ver_count,
                "Redis 启动回填完成（DB 权威层 → 共享态）"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    const SOURCE: &str = include_str!("redis_store.rs");

    /// 取 `fn <name>` 的函数体（花括号配平）。注释里出现的针不得决定判定。
    fn function_body(name: &str) -> String {
        let marker = format!("fn {name}");
        let start = SOURCE
            .find(&marker)
            .unwrap_or_else(|| panic!("找不到函数 {name}（改名后本锁必须同步）"));
        let open = SOURCE[start..]
            .find('{')
            .map(|i| start + i)
            .expect("函数签名后必须有花括号");
        let mut depth = 0usize;
        for (i, ch) in SOURCE[open..].char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        return SOURCE[open..=open + i].to_string();
                    }
                }
                _ => {}
            }
        }
        panic!("函数 {name} 花括号不配平");
    }

    /// 去掉整行注释（本函数自己的说明文字写着被禁的形状，按原文匹配会红在注释上）。
    fn code_only(body: &str) -> String {
        body.lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// b281：`revoke_all_for_user` 的六个错误出口（AT/RT 各自的 EXISTS、绑定 DEL、
    /// 索引 DEL）都必须上抛，不得折成 `failed += 1` 后 `Ok(count)` 收口。
    /// 只锚定各出口的建立动作首段（日志措辞可变，但出口位置与行为不可变）。
    fn revocation_is_fail_closed(body: &str) -> bool {
        let code = code_only(body);
        let exits = [
            "查询用户 SSO access_token 是否存在失败",
            "删除用户 SSO access_token 失败",
            "删除用户 SSO AT 索引失败",
            "查询用户 SSO refresh_token 是否存在失败",
            "删除用户 SSO refresh_token 失败",
            "删除用户 SSO RT 索引失败",
        ];
        if exits.iter().any(|needle| !code.contains(needle)) {
            return false;
        }
        if code.contains("failed += 1") || code.contains("continue;") {
            return false;
        }
        code.matches("return Err(StoreError::backend(&e))").count() == exits.len()
    }

    #[test]
    fn redis_revocation_failures_propagate_instead_of_returning_ok() {
        let body = function_body("revoke_all_for_user");
        assert!(
            revocation_is_fail_closed(&body),
            "revoke_all_for_user 吞掉了逐成员撤权失败：失败必须上抛，不得 Ok(count) 报成功（令牌仍活）"
        );
        // 活性实证：任一处上抛改回"计数后继续"必须判否（不是恒真的形状锁）。
        let mutated = body.replacen("return Err(StoreError::backend(&e))", "failed += 1", 1);
        assert!(
            !revocation_is_fail_closed(&mutated),
            "变异：把一处上抛改回计数后判据仍绿 ⇒ 锁失效"
        );
    }

    /// b321：`expire` 续期的形状锁——必须走 `cmd_timeout` 包裹的 `EXPIRE` 且以 `== 1`
    /// 判"续上了"。裸 `redis::cmd("EXPIRE")` 无超时（共享态故障拖死心跳路径）；
    /// 返回值不判 1 会把"键已过期消失"读成续期成功（计数 key 死了还装活着）。
    #[test]
    fn expire_uses_timeout_wrapped_expire_and_checks_result() {
        let body = code_only(&function_body("expire"));
        assert!(
            body.contains("cmd_timeout(") && body.contains("redis::cmd(\"EXPIRE\")"),
            "expire 必须经 cmd_timeout 执行 EXPIRE（裸命令在共享态故障窗口会拖死调用方）"
        );
        assert!(
            body.contains("Ok(renewed == 1)"),
            "expire 必须以 EXPIRE 返回 1 判成功：键不存在的 no-op 不得谎报续期成功"
        );
    }

    /// 判据：每一处写失败都必须被计数并最终分档报出。
    ///
    /// 逐条对应 HEAD 的真实缺陷：
    /// - `unwrap_or(1)`：EXISTS 失败被读成"键已存在" ⇒ 吊销键永不补回（令牌复活）；
    /// - `let _: Result<(), _>`：SET 结果被丢弃 ⇒ 日志照打"回填完成"；
    /// - 缺 `*_failed` 计数 / 缺分档 WARN：失败不可归因。
    ///
    /// 后另加**共用尺**一支（b149 项 27）：本地那两支字面量只认 `unwrap_or(1)` 与
    /// `let _: Result<(), _>`，`unwrap_or(false)` / `unwrap_or(true)` /
    /// `unwrap_or_default()` 都不在视野里。方向取**并集**而不是替换——
    /// 摘掉本地 clause 等于借统一之名放松既有那把锁（b87 §6）。
    fn reports_bootstrap_failures(body: &str) -> bool {
        let code = code_only(body);
        !code.contains("unwrap_or(1)")
            && !code.contains("let _: Result<(), _>")
            && crate::common::fold_scan::folds_errors_into_defaults(&code).is_empty()
            && code.contains("rev_failed += 1")
            && code.contains("ver_failed += 1")
            && code.contains("EXISTS 失败")
            && code.contains("GET 失败")
            && code.contains("SET 失败")
            && code.contains("回填未完全成功")
            && code.contains("revocations_failed = rev_failed")
            && code.contains("pwd_versions_failed = ver_failed")
    }

    #[test]
    fn bootstrap_failures_are_counted_and_reported() {
        let body = function_body("bootstrap_from_db");
        assert!(
            reports_bootstrap_failures(&body),
            "bootstrap_from_db 把失败折成了默认值/丢弃了失败：\n\
             - EXISTS 必须 WARN 并按缺失处理（不得 unwrap_or(1)）\n\
             - SET/GET 失败必须计数并在末尾分档 WARN（不得 `let _: Result`）"
        );
    }

    /// 判据活性：HEAD 的缺陷形状必须被判否，修好后的形状必须放行。
    #[test]
    fn bootstrap_failure_detector_is_falsifiable() {
        let original_shape = r#"
            let exists: i64 = cmd_timeout(redis::cmd("EXISTS").arg(&key).query_async(&mut redis))
                .await
                .unwrap_or(1);
            if exists == 0 {
                let _: Result<(), _> = cmd_timeout(redis::cmd("SET").arg(&key).query_async(&mut redis)).await;
            }
            let redis_val: Option<String> = cmd_timeout(...).await.unwrap_or(None);
            tracing::info!("Redis 启动回填完成（DB 权威层 → 共享态）");
        "#;
        assert!(
            !reports_bootstrap_failures(original_shape),
            "HEAD 的缺陷形状必须被判否"
        );

        let compliant = r#"
            let exists: i64 = match cmd_timeout(redis::cmd("EXISTS").arg(&key).query_async(&mut redis)).await {
                Ok(v) => v,
                Err(e) => { tracing::warn!(error = %e, "吊销回填：EXISTS 失败，按缺失处理并尝试 SETEX"); 0 }
            };
            match cmd_timeout(redis::cmd("SET").arg(&key).query_async(&mut redis)).await {
                Ok(()) => rev_count += 1,
                Err(e) => { rev_failed += 1; tracing::warn!(error = %e, "吊销回填：SET 失败"); }
            }
            let redis_val = match cmd_timeout(redis::cmd("GET").arg(&key).query_async(&mut redis)).await {
                Ok(v) => v,
                Err(e) => { tracing::warn!(error = %e, "pwd_ver 回填：GET 失败，按落后处理并尝试 SET"); None }
            };
            match set_result {
                Ok(()) => ver_count += 1,
                Err(e) => { ver_failed += 1; tracing::warn!(error = %e, "pwd_ver 回填：SET 失败"); }
            }
            tracing::warn!(revocations_failed = rev_failed, pwd_versions_failed = ver_failed,
                "Redis 启动回填未完全成功：失败项会在下次启动重试");
        "#;
        assert!(
            reports_bootstrap_failures(compliant),
            "修好后的形状必须放行（否则这把锁会在合规代码上红）"
        );
    }

    /// 共用尺那一支必须**独立承重**：本地两支字面量都不命中、只有共用尺看得见的
    /// 折叠形状，要让判据判否。少了这条，"并轨"扩大的那一半就从未被检验
    /// （AGENTS ⑥：反脆弱用例要有期望成功的正控对）。
    #[test]
    fn shared_strictness_leg_is_load_bearing_in_bootstrap() {
        let with_local_blind_fold = r#"
            let exists: i64 = match cmd(EXISTS).arg(&key).query_async(&mut redis).await {
                Ok(v) => v,
                Err(e) => { tracing::warn!(error = %e, "吊销回填：EXISTS 失败，按缺失处理"); 0 }
            };
            let taken = store.set_nx_ex(&arb_key, "1", ttl).await.unwrap_or(false);
            if taken {
                rev_failed += 1;
                tracing::warn!(error = %e, "pwd_ver 回填：GET 失败，按落后处理");
                tracing::warn!("SET 失败");
                ver_failed += 1;
                tracing::warn!(revocations_failed = rev_failed, pwd_versions_failed = ver_failed,
                    "Redis 启动回填未完全成功：失败项会在下次启动重试");
            }
        "#;
        // 前置条件：夹具必须落在本地两支字面量的盲区里，否则它证明不了新腿
        let code = code_only(with_local_blind_fold);
        assert!(
            !code.contains("unwrap_or(1)") && !code.contains("let _: Result<(), _>"),
            "夹具必须打不中本地那两支旧字面量"
        );
        assert!(
            !reports_bootstrap_failures(with_local_blind_fold),
            "`unwrap_or(false)` 把「存储坏了」读成「没抢到」——共用尺必须把这一型判否"
        );
    }

    /// 控制组：注释里提到 `unwrap_or(1)` 不得让判定变红（刀口只落在代码上）。
    #[test]
    fn bootstrap_detector_ignores_comments() {
        let body = function_body("bootstrap_from_db");
        let with_comment = format!("// 历史实现曾是 unwrap_or(1)\n{body}");
        assert!(reports_bootstrap_failures(&with_comment));
    }

    /// b251：revoke_all_for_user 的两次索引读必须 fail-closed（`.await?` 上抛），
    /// 不得"读失败按空集继续"——那会让 Redis 故障时用户被告知"已登出"但令牌仍有效，
    /// 与 local 档 `set_members(...).await?` 及上层 b104 契约相反。
    #[test]
    fn revoke_all_for_user_index_read_is_fail_closed() {
        let body = code_only(&function_body("revoke_all_for_user"));
        // 两处索引读（AT/RT）都必须是 `?` 上抛形态
        let read_calls = body.matches("self.set_members(").count();
        assert_eq!(
            read_calls, 2,
            "AT/RT 两次索引读都应存在（改名/改结构后本锁必须同步）"
        );
        let propagated = body
            .lines()
            .filter(|l| l.contains("self.set_members("))
            .filter(|l| l.contains(".await?"))
            .count();
        assert_eq!(
            propagated, 2,
            "索引读失败必须上抛：revoke_all_for_user 里出现 `set_members(…).await` 不带 `?` 即为 fail-open 回归\n{body}"
        );
        // 反例夹具：退化成"读失败按空集继续"必须被本判据判否
        let regressed = "let hashes: Vec<String> = match self.set_members(&key).await {\n Ok(v) => v,\n Err(e) => { tracing::warn!(error = %e); Vec::new() }\n};";
        let reg_propagated = regressed
            .lines()
            .filter(|l| l.contains("self.set_members("))
            .filter(|l| l.contains(".await?"))
            .count();
        assert_eq!(reg_propagated, 0, "夹具必须打不中本判据（证明不是恒真锁）");
    }
}
