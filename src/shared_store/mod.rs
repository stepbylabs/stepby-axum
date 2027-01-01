// stepby-axum/src/shared_store/mod.rs
//! 共享态存储抽象（SharedStore）——`[cache].mode = local | redis` 双档架构
//!
//! 方案：`docs/optimization/ZERO-DEPENDENCY-DEPLOYMENT-PLAN-2026-10-01.md` v5.1。
//!
//! # 四级安全语义（键的丢失后果决定实现与验收分级）
//!
//! | 级别 | 键族 | 丢失后果 | local 档承载 |
//! |---|---|---|---|
//! | S1 安全态 | `blacklist:{hash}`、`pwd_ver:{uid}`、`tenant:state/exp:{tid}`、历史 `sso:at` 阻断 | **复活/越权**（已吊销/改密/停用/删除/停用租户的令牌复活） | DB 权威层（`sys_token_revocation` + `sys_user.password_version` + `sys_tenant` 求值） |
//! | S2 一次性/短期态 | `captcha:*`、`online:*`、`user_sessions:*`、`sso:code/rt/at:*`、幂等槽、`ws_conn:*`、`login_fail:*` | 失效/重置（无越权后果） | `sys_shared_kv`（TTL=expire_at 列） |
//! | S3 性能缓存 | 权限/配置/字典/菜单/角色/host 等 cache-aside | 仅变慢 | **直通 no-op**（不缓存不算失败） |
//! | S4 观测运维 | health PING / metrics INFO / 缓存监控 scan | 无 | 按档位适配 |
//!
//! # 档位与切换
//!
//! - `auto`（默认）：`[redis].url` 有效 → redis 档；缺省/占位符 → local 档
//! - `local`：纯 SQL 承载（与业务同库），S1/S2 天然持久且多实例可共享
//! - `redis`：现状命令；**S1 写路径双写 DB 权威层** + 启动期幂等回填 → 档位切换无缝
//!
//! # 接口纪律
//!
//! - 按语义建模（`auth_gate_check` / `revoke_session`），不按 Redis 命令建模——
//!   把 Set 索引、SCAN 兜底、Lua CAS 等**实现细节封进实现**，调用点不感知档位；
//! - `consume`（GETDEL）与 `set_nx_ex`（SETNX）是两种不可合并的原子语义；
//! - 新增任何共享态用途必须先归入本 trait 方法集，**禁止直接 `redis.clone()` 裸调用**。
//! - 账号锁定计数（`login_fail:*` / `totp:*_fail:*`）的键派生、读取口径与账号维度清零
//!   统一走 [`lockout`] 模块（b416：解锁口曾自己 `format!` 键，导致「解锁成功但仍锁定」）。

pub mod gc;
pub mod local_store;
pub mod lockout;
pub mod redis_store;

use futures::StreamExt;
use sea_orm::ConnectionTrait;

/// 清理 `sys_token_revocation` 中已过期的吊销行（调度任务 `tokenRevocationCleanup` 用）
///
/// 全链路核查补录（2026-10-04）：该表是登出/强退/SSO 旧版吊销的 **S1 安全态 DB 权威层**，
/// 读路径虽有 `expire_at` 过滤 + 索引兜底保证正确性，但过期行此前无任何删除路径，
/// 会随登出/强退次数无限累积。两档 SharedStore 共用本权威层（redis 档 SETEX 自过期 +
/// DB 双写），清理仅针对 DB 行；redis 键由 TTL 自行过期，无需干预。
///
/// 三方言 `DELETE ... WHERE expire_at <= <epoch>` 语法一致；时间戳为服务端 i64 整数
/// （无注入面），故直接拼接而非参数绑定。
/// 锁定类响应的 `Retry-After` 剩余秒数（失败计数键族共用：TOTP verify / TOTP enable / 登录链）。
///
/// 三条口径都是设计而非巧合：
/// 1. **读提示失败绝不改变结论**。是否锁定由调用方的 `get` 判定，本函数只补一个头，
///    因此 `Err`/`None` 一律回落到窗口上限（保守侧），绝不放行、也绝不发 0。
/// 2. 下限 1 秒：`ttl` 可能返回 0（即将过期），0 会被客户端读成"立即可重试"。
/// 3. 上限 `window_secs`：跨实例时钟偏移让 `expire_at` 落在未来时，宁可多提示也不给出
///    一个比窗口还长的承诺（那会把 5 分钟的窗口说成 500 分钟）。
pub async fn lockout_retry_after_secs(store: &dyn SharedStore, key: &str, window_secs: u64) -> u64 {
    match store.ttl(key).await {
        Ok(Some(secs)) => (secs.max(0) as u64).clamp(1, window_secs.max(1)),
        _ => window_secs.max(1),
    }
}

pub async fn cleanup_expired_token_revocations(
    db: &sea_orm::DatabaseConnection,
) -> Result<u64, sea_orm::DbErr> {
    let now_epoch = chrono::Utc::now().timestamp();
    let res = db
        .execute_raw(sea_orm::Statement::from_string(
            db.get_database_backend(),
            format!("DELETE FROM sys_token_revocation WHERE expire_at <= {now_epoch}"),
        ))
        .await?;
    Ok(res.rows_affected())
}

/// b583：吊销记录落库的**唯一原子 max upsert 出口**（local 档写路径 + redis 档 DB 权威双写）。
///
/// 语义：不存在则插入；已存在时仅当新 `expire_at` 更大才推进 `expire_at/source`。
/// 原实现（SELECT 旧值 → 判断 → 整行 UPDATE/INSERT）在并发下有两个窗口：
/// 1) 两个写者都读到旧 `exp_at`，较小过期时间后提交会覆盖较大值，缩短吊销 TTL；
/// 2) 首插并发时非事务调用方直接报唯一键错误，丢失较大过期时间/来源。
///
/// 现在先做条件更新 `WHERE token_hash=? AND expire_at < ?`（数据库行锁保证 max 单调），
/// 0 行时再判断是否已存在（存在且 >= 新值 = 幂等跳过）；缺失则 INSERT，
/// 并发首插撞唯一键时回退再跑一次条件更新即可收敛。调用方须处于自动提交连接
/// （事务内绝不能吞唯一键错误，`revoke_session` 用事务内带 rollback/retry 的等价分支）。
pub(crate) async fn upsert_revocation_max<C: ConnectionTrait>(
    conn: &C,
    token_hash: &str,
    exp_at: i64,
    source: &str,
) -> Result<(), sea_orm::DbErr> {
    use crate::entity::sys_token_revocation::{
        ActiveModel as RevActive, Column as RevColumn, Entity as RevEntity,
    };
    use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, Set};

    let new_value = || RevActive {
        expire_at: Set(exp_at),
        source: Set(source.to_string()),
        ..Default::default()
    };
    let updated = RevEntity::update_many()
        .set(new_value())
        .filter(RevColumn::TokenHash.eq(token_hash))
        .filter(RevColumn::ExpireAt.lt(exp_at))
        .exec(conn)
        .await?;
    if updated.rows_affected > 0 {
        return Ok(());
    }
    if RevEntity::find_by_id(token_hash.to_string())
        .one(conn)
        .await?
        .is_some()
    {
        return Ok(());
    }
    let insert_am = RevActive {
        token_hash: Set(token_hash.to_string()),
        expire_at: Set(exp_at),
        source: Set(source.to_string()),
    };
    match RevEntity::insert(insert_am).exec(conn).await {
        Ok(_) => Ok(()),
        Err(e) if crate::common::db_error::is_unique_violation(&e) => {
            // 并发首插：另一写者已插入；只在新值更大时推进，仍保持 max 语义。
            RevEntity::update_many()
                .set(new_value())
                .filter(RevColumn::TokenHash.eq(token_hash))
                .filter(RevColumn::ExpireAt.lt(exp_at))
                .exec(conn)
                .await?;
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// b583：`sys_user.password_version` 单调收敛 SQL（redis 档 DB 权威双写用）。
///
/// 原 SQL `WHERE user_id = ? AND password_version < ?` 在 `password_version IS NULL`
/// 的存量行上恒为 UNKNOWN（NULL 比较），DB 列永远落后 Redis；`COALESCE(..., 0)`
/// 将历史 NULL 视为 0 一并收敛，且保持「只抬高不降低」。
pub(crate) const PWD_VER_MONOTONIC_SQL: &str = "UPDATE sys_user SET password_version = ? WHERE user_id = ? AND COALESCE(password_version, 0) < ?";

use async_trait::async_trait;

pub use local_store::LocalStore;
pub use redis_store::RedisStore;

/// 共享态存储错误（实现层统一错误；调用方按既有口径 map 到 `ServiceError`/`AppError`）
///
/// i18n 豁免：Display 串仅进日志（如 `monitor_cache_handler::map_scan_error` 写
/// `tracing::error!` 后返回翻译键 `error.common.cache_failed`；`sys_tenant_service`
/// 的运行时键写入仅 `tracing::warn!`）——本枚举不直达 HTTP 响应体；
/// 且 thiserror `#[error]` 于 Display 上下文运行，无 locale 作用域，不适配 t!。
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// 后端操作失败（Redis 命令错误 / SQL 错误）
    #[error("共享态后端操作失败: {0}")]
    Backend(String),
    /// 序列化/反序列化失败（绑定 JSON 损坏等）
    #[error("共享态数据损坏: {0}")]
    Corrupted(String),
}

impl StoreError {
    pub fn backend<E: std::fmt::Display>(e: &E) -> Self {
        Self::Backend(e.to_string())
    }
}

/// auth 中间件闸门检查快照（每请求一次，语义对齐原 Redis pipe 5 键）
///
/// 判定代码（`middleware/auth.rs`）保持不变，仅取数方式切换：
/// - `blacklisted`：`blacklist:{token_hash}` 命中（登出/踢线/租户停用拉黑）
/// - `sso_at_bound`：`sso:at:{token_hash}` 命中（历史 JWT 型 SSO AT 阻断，v4-F1 第二道）
/// - `pwd_ver`：`pwd_ver:{uid}` 当前值（None = 未设置；判定 `存储值 > claim.pwd_ver` 则拒绝）
/// - `tenant_state` / `tenant_expire`：租户运行时键原值（None = 键缺失 = Active；
///   tid=0 平台租户不查询，两字段恒 None）；local 档由 DB 求值给出等价值
#[derive(Debug, Clone)]
pub struct AuthGate {
    pub blacklisted: bool,
    pub sso_at_bound: bool,
    pub pwd_ver: Option<u64>,
    pub tenant_state: Option<String>,
    pub tenant_expire: Option<i64>,
}

/// 令牌级撤权原因（`None` = 令牌仍然有效）。
///
/// 为什么是类型而不是三个 bool：HTTP 中间件要对三种原因给**不同文案**（已登出 /
/// 历史 SSO 令牌 / 密码已变更），WS 握手与心跳只需要一个布尔。**判定本身只能有一份**——
/// b413 实测：WS 与 HTTP 各写一份内联判定，租户闸门就只加进了 HTTP，WS 漏了半年
/// （停用用户/停用租户的连接继续收推送）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenRevokeReason {
    /// 登出 / 踢线 / 停用撤权后写入的黑名单
    Blacklisted,
    /// 历史 JWT 型 SSO 访问令牌（v4-F1 过渡阻断）
    SsoHistoricalToken,
    /// 改密后旧令牌（版本号机制，P0-R81-007）
    PasswordChanged,
}

impl AuthGate {
    /// **令牌级撤权的单一事实源**：HTTP 中间件与 WS 握手/心跳都必须调这里，
    /// 不得各自比对 `blacklisted` / `sso_at_bound` / `pwd_ver` 字段。
    ///
    /// 判定顺序固定（黑名单 → SSO 历史令牌 → 改密版本）：先命中的原因决定文案，
    /// 与改造前 `middleware/auth.rs` 的 if 顺序逐行等价。
    pub fn token_revoked(&self, claims_pwd_ver: u64) -> Option<TokenRevokeReason> {
        if self.blacklisted {
            return Some(TokenRevokeReason::Blacklisted);
        }
        if self.sso_at_bound {
            return Some(TokenRevokeReason::SsoHistoricalToken);
        }
        if self.pwd_ver.is_some_and(|current| current > claims_pwd_ver) {
            return Some(TokenRevokeReason::PasswordChanged);
        }
        None
    }
}

/// 锁句柄（数据 only；释放/续期经 [`SharedStore`] 方法，供 RAII 守卫在 Drop 中
/// spawn 异步执行——与 `scheduler/mod.rs` 既有守卫范式一致）
#[derive(Debug, Clone)]
pub struct LockHandle {
    /// 锁键（如 `lock:scheduler:{job_id}`）
    pub key: String,
    /// 本实例的 fencing token（UUID v4；CAS 释放/续期必须匹配）
    pub token: String,
}

/// 实时消息总线订阅句柄（b680：跨实例 WebSocket 定向/租户推送）
///
/// 只负责把共享态后端订阅到的消息文本交给调用方；连接断开时 [`Self::recv`] 返回
/// `None`，由调用方（长驻订阅 worker）决定重连与退避。类型不暴露具体后端（Redis
/// Pub/Sub / 未来其它实现），业务层仍经 [`SharedStore`] 拿句柄，不直接触碰原生连接。
pub struct RealtimeSubscription {
    stream: futures::stream::BoxStream<'static, String>,
}

impl RealtimeSubscription {
    /// 由共享态实现包装一条消息流（消息体为 UTF-8 文本；非法编码的帧在实现内丢弃）
    pub fn new(stream: futures::stream::BoxStream<'static, String>) -> Self {
        Self { stream }
    }

    /// 等待下一条消息；连接断开/流结束返回 `None`
    pub async fn recv(&mut self) -> Option<String> {
        self.stream.next().await
    }
}

/// 共享态存储 trait（双实现：[`RedisStore`] / [`LocalStore`]）
#[async_trait]
pub trait SharedStore: Send + Sync {
    /// 档位标识："redis" | "local"
    fn kind(&self) -> &'static str;

    // ══ S1 认证闸门（auth 中间件每请求一次）══

    /// 闸门快照（原 pipe 5 键的语义收敛）。
    /// redis 档：单次 Pipeline（现状等价）；local 档：2-3 条 PK 点查（微秒级）。
    async fn auth_gate_check(
        &self,
        token_hash: &str,
        uid: &str,
        tid: i64,
    ) -> Result<AuthGate, StoreError>;

    /// 登记吊销（blacklist / 历史 SSO AT 阻断）。
    /// redis 档 = SETEX Redis（现状）+ DB 权威层幂等落库（双写）；local 档 = INSERT OR IGNORE DB。
    /// `exp_at`：UTC 秒。
    async fn revocation_add(
        &self,
        token_hash: &str,
        exp_at: i64,
        source: &str,
    ) -> Result<(), StoreError>;

    /// 密码版本号递增（改密/重置/停用/删除）。
    /// redis 档 = INCR Redis + DB 列 max 同步（双写）；local 档 = 事务内 SELECT+UPDATE DB 列。
    /// 返回递增后的新版本号。
    async fn pwd_ver_incr(&self, uid: &str) -> Result<u64, StoreError>;

    /// 读取当前密码版本号——**必须与 [`SharedStore::auth_gate_check`] 读同一事实源**。
    ///
    /// 登录签发 JWT 时写入 claim 的 `pwd_ver` 就是闸门下一请求要比对的版本号；两处若各读
    /// 一个源（b104 前的现实：登录读 DB 列、redis 档闸门读 Redis 键），双写任一侧失败都会
    /// 让新签发的令牌**当场被自己的闸门拒绝**——且 DB 列落后是永久的（`+1` 同步不会追平），
    /// 该账号此后每次登录都 401，只能人工修库。
    ///
    /// 返回口径与闸门一致：`None` = 未设置（按 0 处理）/ 行不存在；损坏值同闸门按 `None`。
    async fn pwd_ver_read(&self, uid: &str) -> Result<Option<u64>, StoreError>;

    /// **凭据撤权的唯一出口**（改密 / 重置 / 停用 / 删除 / 匿名化）：先递增密码版本号，
    /// 再全量吊销该用户的 SSO 访问令牌。
    ///
    /// 两条腿缺一不可、且**任一步失败都必须上抛**：
    /// - `pwd_ver` 不约束不透明 SSO AT（userinfo 只认绑定），只递增版本号等于把 AT 留着；
    /// - 只吊销 SSO AT 而不递增版本号，平台 JWT 会继续通过闸门——而 auth 中间件**不查**
    ///   `sys_user.status`，"已停用"的账号因此仍可全功能访问。
    ///
    /// 调用方**不得**把失败降级成 WARN 后照常返回成功（b104 前四处如此）：那等于对管理员
    /// 宣布"已停用/已改密"而旧会话仍然可用。失败后的重试必须由调用方保证可重放
    /// （停用/重置可重复提交；删除/匿名化须把撤权排在破坏性写入**之前**）。
    async fn revoke_credentials(&self, uid: &str) -> Result<(), StoreError> {
        self.pwd_ver_incr(uid).await?;
        self.revoke_all_for_user(uid).await?;
        Ok(())
    }

    // ══ S2 一次性/短期态 ══

    /// 读取（S2 会话绑定 / S3 cache-aside 通用 GET）
    async fn get(&self, key: &str) -> Result<Option<String>, StoreError>;

    /// 写入并带 TTL（S3 cache-aside 通用 SETEX；S2 短期态写入）
    async fn set_ex(&self, key: &str, val: &str, ttl_secs: u64) -> Result<(), StoreError>;

    /// 写入**不带过期时间**的持久键（b672：SIEM 导出游标）。
    ///
    /// 为什么不复用 [`SharedStore::set_ex`]：游标一旦过期会回到"无游标"状态——
    /// `initial_position=tail` 会把停摆期间的全部事件静默跳过（合规导出漏行），
    /// 长 TTL 只是把事故推迟。local 档写 `sys_shared_kv.expire_at = NULL`
    /// （读/抢锁路径已排除 `expire_at IS NULL` 的永久行），redis 档走裸 `SET`。
    /// 调用方仍需幂等：失败重试/重启后重复导出由事件 `eventId` 去重。
    async fn set_persistent(&self, key: &str, val: &str) -> Result<(), StoreError>;

    /// 原子抢占（SET NX EX；幂等槽位/互提醒窗）。返回 true = 抢占成功（首次）。
    async fn set_nx_ex(&self, key: &str, val: &str, ttl_secs: u64) -> Result<bool, StoreError>;

    /// 原子取删（GETDEL；验证码/SSO 授权码/RT 轮换的防重放消耗）。
    /// redis 档 = GETDEL（需 ≥6.2）；local 档 = 事务内 SELECT+DELETE。
    async fn consume(&self, key: &str) -> Result<Option<String>, StoreError>;

    /// 删除（单/多键统一；返回实际删除条数）
    async fn del(&self, keys: &[String]) -> Result<u64, StoreError>;

    /// 批量读（单次往返/单次锁；覆盖 sso token_refresh 的双键 GET 等）
    async fn get_many(&self, keys: &[String]) -> Result<Vec<Option<String>>, StoreError>;

    /// 原子自增（首次自增时设置 TTL；登录失败锁定/IP 限流计数——原 INCR+EXPIRE Lua 语义）
    async fn incr_with_ttl(&self, key: &str, ttl_secs: u64) -> Result<i64, StoreError>;

    /// 原子增量累加（R6-Q AI 日配额：请求数 +1、token 数加实耗/估算值；同时供同键
    /// 回滚传负 delta）。
    ///
    /// 语义与 [`SharedStore::incr_with_ttl`] 对齐：首次写入时设置 TTL，已有键保留原
    /// TTL；`delta > 0` 时不存在则创建并设 TTL；`delta < 0` 时不存在/已过期返回 0
    /// 且不创建键，已存在则减到 0 为止；`delta == 0` 为读取当前值（不存在返回 0）。
    /// local 档同样使用旧值比对 CAS，并发下不丢失累加（对齐 `incr_with_ttl` 的 CAS 防线）。
    async fn add_with_ttl(&self, key: &str, delta: i64, ttl_secs: u64) -> Result<i64, StoreError>;

    /// 剩余存活秒数（`Retry-After` 的事实源；原 INCR+EXPIRE 语义里"TTL 从首次自增起算"）。
    ///
    /// 返回口径（调用方**必须**按"取不到就回落到配置窗口上限"处理，不得因读不到而放行）：
    /// - `Ok(Some(n))`：键存在且带过期，剩余 `n` 秒（`n` 可能为 0，表示即将过期）；
    /// - `Ok(None)`：键不存在，或键存在但**永不过期**（`expire_at = NULL` / Redis TTL = -1）；
    /// - `Err`：后端读失败。锁定判定本身已由 `get` 完成，这里只补一个提示值，
    ///   因此读失败**不改变**拒绝结论，只是把提示退回窗口上限（保守侧）。
    ///
    /// redis 档 = `TTL` 命令（-1 永不过期 / -2 不存在，两档都归一到 `None`）；
    /// local 档 = 读 `sys_shared_kv.expire_at` 与服务端时钟作差（与 `is_expired` 同一口径）。
    async fn ttl(&self, key: &str) -> Result<Option<i64>, StoreError>;

    /// 原子自减（**连接计数专用**：`ws_conn:{uid}` 连接关闭侧递减，其它键族禁用——
    /// 本方法不携带 TTL 语义，且减到 ≤0 即删键）。
    /// - redis 档 = DECR + 条件 DEL（原 `ws_handler.rs` Lua 语义）；
    /// - local 档 = 事务内 SELECT + UPDATE-1，减到 ≤0 删除行；
    /// - 键不存在（或已过期）返回 -1（对齐 Redis DECR 空键语义，调用方照原逻辑忽略返回值）。
    async fn decr(&self, key: &str) -> Result<i64, StoreError>;

    /// 续期既有键的 TTL（**连接计数专用**：`ws_conn:{uid}` 心跳续期，其它键族禁用）。
    ///
    /// 为什么不做成通用能力：限流/锁定窗口（`incr_with_ttl` 的全部其它调用方）是
    /// **固定窗**语义——TTL 从首次 INCR 起算，"活跃就续期"会把固定窗变成滑动窗
    /// （每小时失败一次的用户永远锁着）。`ws_conn:{uid}` 相反：计数 key 的生命周期
    /// 必须跟随连接存活窗口，否则长连接（常驻大屏）存活超过 24h 后 key 过期、计数
    /// 归零，每用户连接上限可被累积突破（b321 深审 #2）。
    /// - redis 档 = `EXPIRE`（键不存在 = no-op）；
    /// - local 档 = UPDATE `expire_at`（行不存在或已过期 = no-op）。
    /// 返回 `Ok(false)` = 键不存在（没续上）；调用方 best-effort，失败不阻断心跳。
    async fn expire(&self, key: &str, ttl_secs: u64) -> Result<bool, StoreError>;

    /// 分布式锁获取（SETNX + UUID fencing token）。
    /// - redis 档：`SET NX EX`（release/renew 走 Lua CAS，现状等价）
    /// - local 档：`sys_shared_lock` 单语句 CAS
    /// 返回 None = 已被持有（本次跳过）；TTL 到期后其他持有者可抢占。
    async fn lock_acquire(
        &self,
        key: &str,
        ttl_secs: u64,
    ) -> Result<Option<LockHandle>, StoreError>;

    /// 释放锁（CAS：仅当 token 匹配才删除，防误删他实例的锁）
    async fn lock_release(&self, handle: &LockHandle) -> Result<(), StoreError>;

    /// 续期锁（CAS：仅当 token 匹配才延长 TTL；返回 false = 锁已被他人持有/过期）
    async fn lock_renew(&self, handle: &LockHandle, ttl_secs: u64) -> Result<bool, StoreError>;

    // ══ 吊销语义（原三键 Lua / Set 索引 + SCAN 兜底的语义收敛）══

    /// 强退/踢线单会话：blacklist 登记 + online 删除 + sso:at 删除（同生共死）。
    /// redis 档 = 原 Lua 三键（现状等价）；local 档 = 单事务（S1/S2 同库真原子）。
    async fn revoke_session(&self, token_hash: &str, blacklist_ttl: u64) -> Result<(), StoreError>;

    /// 全量吊销某用户的 SSO 令牌（登出/改密/GDPR 匿名化）：
    /// 覆盖 `sso:user_at:{uid}` / `sso:user_rt:{uid}` 集合（EXISTS 悬空自愈语义封进实现）。
    /// 返回吊销的令牌数。
    async fn revoke_all_for_user(&self, uid: &str) -> Result<u64, StoreError>;

    // ══ 集合索引（SSO「用户 → 已签发令牌」吊销索引 / 登录会话索引）══
    // 原实现为裸 Redis SADD/SREM/SMEMBERS + EXPIRE 两段式；迁移后调用点（sso_service）
    // 经本组方法写入/读取，禁止档位感知。

    /// 集合添加成员并刷新 TTL（原 `SADD + EXPIRE ttl` 两段式语义，两段合并）。
    /// - redis 档：SADD + EXPIRE 单次 pipe（与原两段式逐字节等价）；
    /// - local 档：`sys_shared_kv` JSON 数组（读取旧值后以旧值 CAS 条件更新/插入并重试，
    ///   并发不丢成员；`revoke_all_for_user` 仍保留按绑定扫描兜底——见 [`LocalStore::set_add`]）。
    async fn set_add(&self, key: &str, member: &str, ttl_secs: u64) -> Result<(), StoreError>;

    /// 集合移除成员（原 SREM 语义；集合变空时等价 Redis「空集合键自动消失」）。
    /// - redis 档：SREM；local 档：JSON 数组 remove→旧值 CAS 回写/删键（不续期，空集删键）。
    async fn set_rem(&self, key: &str, member: &str) -> Result<(), StoreError>;

    /// 集合全量成员（原 SMEMBERS 语义；键不存在返回空集）。
    /// - redis 档：SMEMBERS；local 档：JSON 数组解析。
    async fn set_members(&self, key: &str) -> Result<Vec<String>, StoreError>;

    // ══ S4 运维 ══

    /// 模式匹配键扫描。
    /// - `max = Some(n)`：**截断版**（只读展示/列表，达到上限即停——`utils::redis::scan_keys` 语义）
    /// - `max = None`：**全量版**（安全吊销必须扫到尾——`scan_keys_all` 语义；禁止用于展示）
    async fn scan(&self, pattern: &str, max: Option<usize>) -> Result<Vec<String>, StoreError>;

    /// 存活探测（health 用；local 档 = 探测 DB 可用性）
    async fn ping(&self) -> Result<(), StoreError>;

    /// 运行摘要（`/metrics` 用）：redis 档 = INFO 精简文本；local 档 = 条目/锁/吊销行计数
    async fn info_summary(&self) -> Result<String, StoreError>;

    // ══ S5 实时消息总线（b680：跨实例 WebSocket 推送）══

    /// 是否支持跨实例实时消息总线（发布/订阅）。
    ///
    /// local 档恒为 `false`（单进程、业务同库承载，无跨实例推送能力）；redis 档仅在
    /// 构造时注入了 Pub/Sub 专用客户端后为 `true`。调用方必须同时尊重该判据，不能
    /// 假定"配置了 redis 就一定能发布"。
    fn supports_realtime_bus(&self) -> bool {
        false
    }

    /// 向实时总线频道发布一条消息文本，返回订阅端接收计数。
    ///
    /// 默认实现为 no-op（local 档 / 未接线的存储替身）：单进程语义下本地直投已覆盖
    /// 全部连接，没有远端实例需要唤醒。实现不得裸用业务连接池；Redis 档走专用
    /// Pub/Sub 客户端与命令级超时。
    async fn publish_realtime(&self, _channel: &str, _payload: &str) -> Result<usize, StoreError> {
        Ok(0)
    }

    /// 订阅实时总线频道，返回消息流句柄。
    ///
    /// 默认实现 fail-closed 返回错误（不支持即明确报错，不得伪装成"订阅成功但永不
    /// 来消息"）；调用方在建连失败时按退避无限重试（bus 故障不应拖垮业务进程）。
    async fn subscribe_realtime(&self, _channel: &str) -> Result<RealtimeSubscription, StoreError> {
        Err(StoreError::Backend(
            "当前共享态存储不支持实时消息总线".to_string(),
        ))
    }
}

/// 从已按首个 `:` 拆分的 Redis INFO 键值对中提取当前选用数据库的键数量。
///
/// INFO 的 `db<N>:keys=<N>,expires=...` 行解析后键名是 `db<N>`（不含冒号），值首段是
/// `keys=<N>`。多库实例中按编号取最小数据库，避免 `HashMap` 遍历顺序导致接口结果漂移；
/// 键名必须为 `db` + 纯数字，`keys` 必须是非负整数，畸形行忽略。
pub fn info_db_size(info: &std::collections::HashMap<String, String>) -> Option<i64> {
    info.iter()
        .filter_map(|(key, value)| {
            let index = key.strip_prefix("db")?;
            if index.is_empty() || !index.chars().all(|c| c.is_ascii_digit()) {
                return None;
            }
            let db_index = index.parse::<u32>().ok()?;
            let keys = value
                .split(',')
                .next()?
                .trim()
                .strip_prefix("keys=")?
                .trim()
                .parse::<i64>()
                .ok()
                .filter(|n| *n >= 0)?;
            Some((db_index, keys))
        })
        .min_by_key(|(index, _)| *index)
        .map(|(_, keys)| keys)
}

/// 模式匹配（local 档 SCAN 用）：仅支持项目实际使用的 `前缀*` / `*后缀` / `前缀*后缀` 形态
/// （Redis 键规范如 `sso:rt:*`、`online:*`、`user_sessions:1:*`）；含多个 `*` 时按段通配。
pub fn glob_match(pattern: &str, key: &str) -> bool {
    let p: Vec<&str> = pattern.split('*').collect();
    if p.len() == 1 {
        return pattern == key;
    }
    // 首段必须前缀匹配，尾段必须后缀匹配，中段按顺序贪心查找
    if !key.starts_with(p[0]) {
        return false;
    }
    let mut rest = &key[p[0].len()..];
    let last = p[p.len() - 1];
    if !rest.ends_with(last) {
        return false;
    }
    rest = &rest[..rest.len() - last.len()];
    for seg in &p[1..p.len() - 1] {
        if seg.is_empty() {
            continue;
        }
        match rest.find(seg) {
            Some(idx) => rest = &rest[idx + seg.len()..],
            None => return false,
        }
    }
    true
}

/// b281：按绑定 JSON 的 `user_id` 从 `sso:at:*` / `sso:rt:*` 全量扫描出归属 uid 的 hash。
///
/// 为什么必须有这条兜底：local 档 `set_add` 曾用 JSON 数组 get→append→set_ex 承载"用户→令牌"
/// 索引，同用户毫秒级并发双签发会后写覆盖前写丢成员；原注释声称"全量吊销有 SCAN 兜底"，
/// 但生产代码里从未实现 ⇒ 丢成员的令牌躲过撤权，`userinfo` 只认绑定仍放行已停用用户。
/// 本函数把该前提做成两档共用的事实源（`user_id` 是全局主键，不涉及租户边界）；
/// 索引退化为加速结构，残缺不再影响吊销全量性。
///
/// 三态不折叠：`scan`/`get` 的 `Err` 一律 `?` 上抛（fail-closed）；键已过期/悬空返回 None
/// 视为不存在；JSON 解析失败跳过——解析不出的绑定同样无法给 `userinfo` 提供身份声明。
pub(crate) async fn binding_hashes_for_user<S: SharedStore + ?Sized>(
    store: &S,
    prefix: &str,
    uid: &str,
) -> Result<Vec<String>, StoreError> {
    let keys = store.scan(&format!("{prefix}*"), None).await?;
    let mut out = Vec::new();
    for key in keys {
        let Some(hash) = key.strip_prefix(prefix).filter(|h| !h.is_empty()) else {
            continue;
        };
        let Some(raw) = store.get(&key).await? else {
            continue; // 悬空/已过期绑定：自愈跳过，与索引成员的 EXISTS 口径一致
        };
        let Ok(binding) = serde_json::from_str::<serde_json::Value>(&raw) else {
            continue;
        };
        let owned = binding.get("user_id").is_some_and(|v| match v {
            serde_json::Value::Number(n) => n.to_string() == uid,
            serde_json::Value::String(s) => s == uid,
            _ => false,
        });
        if owned {
            out.push(hash.to_string());
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// b413：令牌级撤权判据的**单一事实源**——三种原因必须能区分，且判定顺序固定。
    ///
    /// 判据取产出而不是文案：HTTP 侧据 `reason` 选三条不同文案，WS 侧只看 `is_some()`。
    /// 若把任一分支漏掉（例如只判 blacklist），HTTP 与 WS 会同时放过改密旧令牌；
    /// 若顺序反了，"黑名单 + 已改密"的令牌会拿到"密码已变更"的错误指纹。
    #[test]
    fn token_revoke_reasons_are_distinct_and_ordered() {
        let base = AuthGate {
            blacklisted: false,
            sso_at_bound: false,
            pwd_ver: None,
            tenant_state: None,
            tenant_expire: None,
        };
        assert_eq!(base.token_revoked(7), None, "干净闸门必须放行");

        let bl = AuthGate {
            blacklisted: true,
            ..base.clone()
        };
        assert_eq!(
            bl.token_revoked(7),
            Some(TokenRevokeReason::Blacklisted),
            "黑名单必须最先命中"
        );

        let sso = AuthGate {
            sso_at_bound: true,
            ..base.clone()
        };
        assert_eq!(
            sso.token_revoked(7),
            Some(TokenRevokeReason::SsoHistoricalToken)
        );

        let older = AuthGate {
            pwd_ver: Some(9),
            ..base.clone()
        };
        assert_eq!(
            older.token_revoked(8),
            Some(TokenRevokeReason::PasswordChanged),
            "存储版本高于令牌 ⇒ 改密后旧令牌"
        );
        assert_eq!(
            older.token_revoked(9),
            None,
            "同版本必须放行（新签发的令牌 pwd_ver 已是最新）"
        );
        assert_eq!(older.token_revoked(10), None, "更大版本视为更新，放行");

        // 顺序：同时命中黑名单与改密 ⇒ 结论仍是黑名单（与改造前 if 顺序逐行等价）
        let both = AuthGate {
            blacklisted: true,
            pwd_ver: Some(99),
            ..base
        };
        assert_eq!(
            both.token_revoked(1),
            Some(TokenRevokeReason::Blacklisted),
            "多因同时命中时顺序必须稳定（文案随之稳定）"
        );
    }

    const LOCAL_SRC: &str = include_str!("local_store.rs");
    const REDIS_SRC: &str = include_str!("redis_store.rs");

    /// 取 `async fn revoke_all_for_user` 的函数体（花括号配平；注释里的针不得决定判定）。
    fn revoke_body(src: &str) -> String {
        let marker = "async fn revoke_all_for_user";
        let start = src
            .find(marker)
            .unwrap_or_else(|| panic!("撤权函数改名后本锁必须同步"));
        let open = src[start..]
            .find('{')
            .map(|i| start + i)
            .expect("函数体缺失");
        let mut depth = 0usize;
        for (i, ch) in src[open..].char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        return src[open..=open + i].to_string();
                    }
                }
                _ => {}
            }
        }
        panic!("撤权函数花括号不配平");
    }

    fn has_binding_scan_fallback(body: &str) -> bool {
        body.matches("binding_hashes_for_user(").count() == 2
    }

    #[test]
    fn both_stores_scan_bindings_when_revoking_all_user_tokens() {
        for (name, src) in [("local", LOCAL_SRC), ("redis", REDIS_SRC)] {
            let body = revoke_body(src);
            assert!(
                has_binding_scan_fallback(&body),
                "{name} 档撤权缺少按绑定归属的扫描兜底：索引丢成员会让已停用用户的令牌存活"
            );
        }
        // 活性实证：摘掉一支扫描必须判否（不是恒真的形状锁）。
        let mutated = revoke_body(LOCAL_SRC).replacen("binding_hashes_for_user(", "", 1);
        assert!(
            !has_binding_scan_fallback(&mutated),
            "变异：摘掉一支扫描后判据仍绿 ⇒ 锁失效"
        );
    }

    #[test]
    fn info_db_size_reads_keys_segment_and_picks_lowest_database() {
        let mut info = std::collections::HashMap::new();
        info.insert("db0".to_string(), "keys=12,expires=3,avg_ttl=0".to_string());
        info.insert(
            "db10".to_string(),
            "keys=999,expires=0,avg_ttl=0".to_string(),
        );
        info.insert("db2".to_string(), "keys=7,expires=0,avg_ttl=0".to_string());
        // 数字编号取最小（db0），不能按字符串/哈希顺序漂移
        assert_eq!(info_db_size(&info), Some(12));

        // 缺 db0 时按数字编号选 db2，而不是按字典序选 db10
        info.remove("db0");
        assert_eq!(info_db_size(&info), Some(7));
    }

    #[test]
    fn info_db_size_ignores_malformed_keys_and_non_numeric_databases() {
        for (key, value) in [
            ("db", "keys=1"),
            ("db-two", "keys=2"),
            ("database", "keys=3"),
            ("db3", "expires=1"),
            ("db4", "keys=abc"),
            ("db5", "keys=-2"),
        ] {
            let mut info = std::collections::HashMap::new();
            info.insert(key.to_string(), value.to_string());
            assert_eq!(info_db_size(&info), None, "{key}={value} 不应产出键数");
        }
        assert_eq!(info_db_size(&std::collections::HashMap::new()), None);
    }

    #[test]
    fn glob_match_covers_project_patterns() {
        // 项目实际使用的键模式形态
        assert!(glob_match("sso:rt:*", "sso:rt:abc123"));
        assert!(glob_match("online:*", "online:deadbeef"));
        assert!(glob_match(
            "user_sessions:1:*",
            "user_sessions:1:10.0.0.1:chrome"
        ));
        assert!(glob_match("ws_conn:*", "ws_conn:42"));
        assert!(glob_match("blacklist:*", "blacklist:ff00"));
        assert!(glob_match("*", "anything:here"));
        assert!(!glob_match("sso:rt:*", "sso:at:abc123"));
        assert!(!glob_match("online:*", "blacklist:deadbeef"));
        // 精确匹配（无通配符）
        assert!(glob_match("captcha:x:y", "captcha:x:y"));
        assert!(!glob_match("captcha:x:y", "captcha:x:z"));
    }

    /// b583 形状锁：S1 安全权威层写路径不得回退到「SELECT 旧值 + 整行 update」；
    /// 吊销 max 语义统一走条件 UPDATE 原子 upsert，本地档改密走数据库原子递增，
    /// redis 档 DB 密码版本收敛必须 COALESCE 覆盖历史 NULL 行。
    #[test]
    fn b583_s1_revocation_and_pwd_ver_writes_are_atomic() {
        let helper = crate::common::prod_scan::fn_body(
            include_str!("mod.rs"),
            "pub(crate) async fn upsert_revocation_max",
        )
        .expect("upsert_revocation_max 函数体采集失败");
        assert!(helper.contains(".filter(RevColumn::ExpireAt.lt(exp_at))"));
        assert!(helper.contains("is_unique_violation"));
        assert!(PWD_VER_MONOTONIC_SQL.contains("COALESCE(password_version, 0) < ?"));

        let local_rev = crate::common::prod_scan::fn_body(LOCAL_SRC, "async fn revocation_add")
            .expect("local revocation_add 采集失败");
        assert!(local_rev.contains("upsert_revocation_max(&self.db"));
        assert!(
            !local_rev.contains("am.update(&self.db)"),
            "local 吊销登记禁止整行 update"
        );
        let local_session = crate::common::prod_scan::fn_body(LOCAL_SRC, "async fn revoke_session")
            .expect("local revoke_session 采集失败");
        assert!(
            local_session.contains("WHERE token_hash = ? AND expire_at < ?"),
            "revoke_session 必须走带 expire_at 条件的原子 max 更新"
        );
        let local_pwd = crate::common::prod_scan::fn_body(LOCAL_SRC, "async fn pwd_ver_incr")
            .expect("local pwd_ver_incr 采集失败");
        assert!(
            local_pwd.contains("COALESCE(password_version, 0) + 1"),
            "本地改密必须由数据库原子递增，禁止先读后写丢更新"
        );

        let redis_rev =
            crate::common::prod_scan::fn_body(REDIS_SRC, "async fn upsert_revocation_db")
                .expect("redis upsert_revocation_db 采集失败");
        assert!(redis_rev.contains("upsert_revocation_max(&self.db"));
        assert!(
            !redis_rev.contains("am.update(&self.db)"),
            "redis 档 DB 双写吊销禁止整行 update"
        );
        let redis_pwd = crate::common::prod_scan::fn_body(REDIS_SRC, "async fn pwd_ver_incr")
            .expect("redis pwd_ver_incr 采集失败");
        assert!(redis_pwd.contains("PWD_VER_MONOTONIC_SQL"));
    }
}
