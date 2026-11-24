// stepby-axum/src/common/write_guard.rs
//! 「读 → 判断 → 写」的跨方言互斥闸（唯一实现）。
//!
//! 立案（b129）：管理类写路径里有多处「先查计数/查父节点，再插入/更新」的形态，中间没有
//! 事务、没有锁、也没有数据库约束兜底 ⇒ 并发两次调用都基于同一份旧快照做判断。四条实测
//! 路径（PAT 每用户配额、部门移动防环、消息重试、租户导航序号）各自的最坏结局见台账 b129 §1。
//!
//! ## 为什么不用 `SELECT … FOR UPDATE`
//!
//! `lock_exclusive()` 只在 MySQL/PG 生效，SQLite 方言不生成 `FOR UPDATE`；而本仓默认部署档
//! 是 SQLite（单文件零依赖），集成测试也跑在 SQLite 上。只靠行锁的修复在测试环境里
//! **无法证伪**——判据会绿着放过同一个缺陷（AGENTS 前言 ⑬「锁的输入必须实测」同族）。
//! `SharedStore::set_nx_ex` 在 local 档是同库表 + 唯一键、redis 档是 SETNX，两档都提供原子
//! 抢占语义，且可以用「预先占键」在串行测试里构造出「另一个请求正在进行」的断面。
//!
//! ## 三条使用约束（缺一即失去意义）
//!
//! 1. **锁必须覆盖整个「读 → 判断 → 写 → 提交」窗口**：抢锁之后才允许读校验用的那一份数据；
//! 2. **释放必须在事务提交之后**：提交前释放 = 另一个请求读不到未提交数据，照旧竞态；
//! 3. **后端不可用一律 fail-closed**：`set_nx_ex` 出错时拒绝本次操作，不得把「抢不到」与
//!    「后端坏了」都当成「可以继续」——后者等于在存储故障时静默关掉保护。
//!
//! TTL 是租约：持锁进程崩溃时锁会自然过期，不会永久锁死该用户/租户的该操作。TTL 只是
//! **止损**，不是互斥窗口的长度依据——正常路径靠显式释放。

use std::future::Future;
use std::sync::Arc;

use crate::common::error::ServiceError;
use crate::common::idempotency_slot::HeldKeyLease;
use crate::shared_store::SharedStore;

/// 锁键的统一前缀。与 Redis 其他键族（`pat:` / `tenant:` / `session:` 等）分开命名，
/// 避免与业务键撞名——`set_nx_ex` 是同一个键空间，撞名会让业务读到一个 `"1"`。
const LOCK_PREFIX: &str = "lock:";

/// PAT 创建闸：同一用户同时只允许一个「查配额 + 插入」。
pub fn pat_create_key(user_id: i64) -> String {
    format!("{LOCK_PREFIX}pat:create:{user_id}")
}

/// 部门树写闸：按**目标租户**分片（平台代管与租户自管必须落同一条锁，否则两条路径互不互斥）。
pub fn dept_tree_key(tenant_id: i64) -> String {
    format!("{LOCK_PREFIX}dept:tree:{tenant_id}")
}

/// 菜单树写闸（b310）：菜单树是**全局**一棵（无租户维度），键不需要分片。
///
/// 互斥的是「防环校验 → 落库」这个复合决定：`edit_menu` 先查"新父节点不是自己的后代"，
/// 再 UPDATE。两个管理员并发把 A 挂到 B、B 挂到 A 时各自都判无环，提交后成环——
/// 树从根不可达（两个菜单在界面消失），授权/面包屑/可见性全都少一环。
/// 读侧虽有 `MAX_MENU_TREE_DEPTH` 兜底不至于卡死，但"菜单凭空消失"用户无法自查。
pub fn menu_tree_key() -> String {
    format!("{LOCK_PREFIX}menu:tree")
}

/// 录制回放启动闸：按**录制**分片（`recording_id` 是全局主键，平台代管与租户自管
/// 天然落同一条键）。互斥的是「查 running → 建任务 → 落运行行」这个决定，不是执行段——
/// 运行行落库即释放，后续请求由 `find_running_run_of` 的 409 接管（b174 / N-172-A）。
pub fn recording_replay_key(recording_id: i64) -> String {
    format!("{LOCK_PREFIX}recording:replay:{recording_id}")
}

/// 用户匿名化闸：按**目标用户**分片（同一用户的重复/并发 anonymize 必须落同一条键）。
/// 互斥的是"读目标 → 判幂等 → 撤权（含全量 SSO token 吊销出站）→ 字段置换事务提交"
/// 整段——不做互斥时两个并发请求会各自通过 `is_anonymized` 判断，重复执行撤权外部副作用
/// 与审计留痕（结果幂等但副作用有界重复，b204 P2-1）。平台代管场景没有租户维度，
/// 锁键只按全局主键 user_id，天然覆盖所有调用路径。
pub fn erasure_key(user_id: i64) -> String {
    format!("{LOCK_PREFIX}erasure:{user_id}")
}

/// 分片合并闸：按**会话**分片（同一 session 的重复/并发 complete 必须落同一条键）。
/// 互斥的是"读会话 → 拼接 → 整对象扫描 → 落最终存储 → 删会话键"这一整段——
/// 与 PAT/部门树同族「读-判断-写」，只是键的粒度是上传会话（b197）。
/// 平台代管与租户自管天然落不同 tid（会话键本就含 tid），不共享同一会话。
pub fn chunk_complete_key(tenant_id: i64, session_id: &str) -> String {
    format!("{LOCK_PREFIX}chunk:complete:{tenant_id}:{session_id}")
}

/// 报表订阅推送闸：按**订阅**分片（sub_id 是全局主键，手动 `sub_run` 与定时
/// `run_due_subscriptions` 必须落同一条键，否则两路互不互斥）。
/// b232：互斥的是"读 sub → 判到期 → 生成快照 → 邮件/站内信投递（不可回滚外部副作用）
/// → 写 last_run_time"整窗。原实现在 1288 行投递后才裸写 last_run_time，
/// 定时×手动 / 手动×手动并发会用同一旧快照各自完整投递一次 ⇒ 收件人收到两份报表。
/// 用独立锁键而非把 last_run_time 当 CAS 版本号，是为了保留"全部投递失败不推进
/// last_run_time"的既有语义（b98）——版本号 CAS 会把失败轮也记成已执行。
pub fn report_sub_push_key(sub_id: i64) -> String {
    format!("{LOCK_PREFIX}report:sub:push:{sub_id}")
}

/// WebHook 失败日志重试闸：按**日志主键**分片（同一 log 的两次手动重试必须落同一条键）。
/// b232：`retry_logs` 读失败日志后逐条 `deliver_body`（外部 HTTP，不可回滚），
/// 原日志状态始终为 '1'、没有 CAS 认领 ⇒ 两次并发重试各发一次 HTTP，
/// 目标端点收到两份相同签名的重放。锁覆盖"读 → 原样重发 → 写新日志行"整窗。
pub fn webhook_retry_key(log_id: i64) -> String {
    format!("{LOCK_PREFIX}webhook:retry:{log_id}")
}

/// 流程审批写闸的键：按**单据**分片（租户 + 业务键 + 轮次）。
///
/// 为什么按单据而不是按任务行：会签/或签/加权的聚合判定是「读同节点全部行 →
/// 判节点是否完成 → 写单据投影」。两个审批人**各自的 task 行不同**，按行分片等于
/// 没有互斥：两人同时通过时，各自都读不到对方刚写的那行 approved ⇒ 都判"节点未完成"
/// ⇒ 节点永不收敛、单据停在 pending 且无待办（W-9 巡检只告警不回写，不可自愈）。
/// 同一单据的所有审批动作（approve/reject/减签）必须互相串行，不同单据互不影响。
pub fn flow_act_key(tenant_id: i64, biz_type: &str, biz_id: i64, round_no: i64) -> String {
    format!("{LOCK_PREFIX}flow:act:{tenant_id}:{biz_type}:{biz_id}:{round_no}")
}

/// 抢闸 → 执行 → 释放。`on_busy` 在闸已被占用时构造错误（调用方决定 409/429 与文案）。
///
/// `fut` 是惰性的：抢闸失败时它**不会**被执行，所以不要在外面先做有副作用的准备动作。
///
/// **释放的正确性（b184）**：闸用一个 RAII 守卫持有——显式 `release().await` 在业务
/// await 返回后删除闸并 disarm；若 `fut` 的 future 被丢弃（客户端断开 / router 的 120s
/// 止损层 / 进程收尾），Drop 兜底会 spawn 一次后台删除。旧写法在 `fut.await` **之后**才
/// 手写 `store.del(...)`，future 在 await 点被丢弃时那行永不执行 ⇒ 闸挂满 TTL（PAT 30s /
/// 部门树 / 回放启动），期间该用户/租户/录制的所有写操作一律收到假 409，而并没有并发。
/// 这与 `held_lock.rs` / `idempotency_slot.rs` 修的是同一族缺陷（共用 `HeldKeyLease`）。
pub async fn with_write_guard<T, Fut, B>(
    store: &Arc<dyn SharedStore>,
    key: &str,
    ttl_secs: u64,
    on_busy: B,
    fut: Fut,
) -> Result<T, ServiceError>
where
    B: FnOnce() -> ServiceError,
    Fut: Future<Output = Result<T, ServiceError>>,
{
    let acquired = store.set_nx_ex(key, "1", ttl_secs).await.map_err(|e| {
        // fail-closed：存储不可用时拒绝，而不是放行。放行等于在故障期静默关闭保护，
        // 与 AGENTS A.2「限流/信号量不可用时拒绝而非放行」同口径。
        tracing::error!(lock = key, error = %e, "写路径互斥闸不可用（fail-closed 拒绝本次操作）");
        ServiceError::new(503, crate::tr!("error.common.concurrent_guard_unavailable"))
    })?;
    if !acquired {
        tracing::info!(lock = key, "写路径互斥闸已被占用，拒绝并发请求");
        return Err(on_busy());
    }

    // guard 持有 Arc 克隆：显式 release 与 Drop 兜底幂等共存，覆盖整个 await 窗口。
    let mut guard = HeldKeyLease::new(store.clone(), key.to_string());
    let result = fut.await;
    // 显式释放（best-effort：删除失败只告警、TTL 兜底）——disarm 后 Drop 不再重复删除。
    // 写闸无论业务成功/失败都必须释放，因此这里无条件 release（不像幂等槽成功时 keep）。
    guard.release().await;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared_store::local_store::LocalStore;

    async fn test_store() -> std::sync::Arc<dyn SharedStore> {
        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("测试库必须迁移成功");
        std::sync::Arc::new(LocalStore::new(db))
    }

    /// b184：future 在业务 await 点被丢弃（客户端断开 / 120s 止损 / 进程收尾）时，
    /// 闸必须由 Drop 兜底释放——否则该键挂满 TTL，期间所有写操作收到假 409。
    /// 这是本批修复的核心证据：旧写法在 `fut.await` 之后才手写 `del`，被丢弃时永不执行。
    #[tokio::test]
    async fn cancelled_future_releases_guard_via_drop() {
        let store = test_store().await;
        let key = pat_create_key(99);

        // 构造一个"抢到闸后停在 await 点永不返回"的 future，用 select! 在它占闸后主动丢弃。
        // 用一个 oneshot 通知"业务体已进入"确保闸确实已被抢占，再 drop 整个 with_write_guard future。
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
        let (never_tx, never_rx) = tokio::sync::oneshot::channel::<()>();
        let _never_tx_keep = never_tx; // 保持 sender 存活 ⇒ never_rx.await 永不完成
        {
            let guard_future = with_write_guard(
                &store,
                &key,
                30,
                || ServiceError::new(429, "busy"),
                async move {
                    let _ = entered_tx.send(());
                    let _ = never_rx.await; // 永远停在 await 点
                    Ok::<_, ServiceError>(())
                },
            );
            let pin = std::pin::pin!(guard_future);
            // 驱动到"业务体已进入" ⇒ 闸已被抢，此时 drop
            // 两个分支都产出 unit（pin 分支为 !），无需 `let _ =` 包一层——
            // clippy::let_unit_value 在 --all-targets 门禁下会把它判成错误。
            tokio::select! {
                _ = pin => unreachable!("never_rx 不该完成"),
                _ = entered_rx => {},
            }
            // pin 在此离开作用域被 drop ⇒ 内部 guard 的 Drop spawn 后台删除
        }

        // 轮询重抢（不用固定 sleep）：Drop 兜底的后台删除完成后必须能立刻再抢到。
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        let mut reacquired = false;
        while tokio::time::Instant::now() < deadline {
            if store.set_nx_ex(&key, "1", 30).await.unwrap() {
                reacquired = true;
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(
            reacquired,
            "future 被丢弃后闸必须由 Drop 兜底释放，否则该键在 TTL 内被假 409 锁死"
        );
    }

    /// 抢到闸时闭包被执行，且执行后闸被释放（同一键可以再次抢到）。
    #[tokio::test]
    async fn guard_runs_body_and_releases_afterwards() {
        let store = test_store().await;
        let key = pat_create_key(7);
        let value = with_write_guard(
            &store,
            &key,
            30,
            || ServiceError::bad_request("busy"),
            async { Ok::<_, ServiceError>(41) },
        )
        .await
        .expect("首次应抢到闸");
        assert_eq!(value, 41);
        assert!(
            store.set_nx_ex(&key, "1", 30).await.unwrap(),
            "执行结束后闸必须已释放（否则下一次操作会被永久拒绝）"
        );
    }

    /// 闸已被占用时：闭包**一次都不执行**，返回 on_busy 的错误。
    #[tokio::test]
    async fn busy_guard_never_runs_the_body() {
        let store = test_store().await;
        let key = dept_tree_key(3);
        assert!(
            store.set_nx_ex(&key, "1", 30).await.unwrap(),
            "预占必须成功"
        );

        let ran = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ran_in_body = ran.clone();
        let err = with_write_guard(
            &store,
            &key,
            30,
            || ServiceError::new(429, "busy"),
            async move {
                ran_in_body.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok::<_, ServiceError>(())
            },
        )
        .await
        .expect_err("闸已占用时必须拒绝");
        assert_eq!(err.code, 429);
        assert!(
            !ran.load(std::sync::atomic::Ordering::SeqCst),
            "闸已占用时业务闭包不得执行——否则保护等于不存在"
        );
    }

    /// 闸键必须按用户/租户分片：不同用户、不同租户之间不得互相阻塞。
    #[tokio::test]
    async fn keys_are_scoped_by_user_and_tenant() {
        assert_ne!(pat_create_key(1), pat_create_key(2));
        assert_ne!(dept_tree_key(1), dept_tree_key(2));
        assert!(pat_create_key(9).starts_with(LOCK_PREFIX));
        assert!(dept_tree_key(9).starts_with(LOCK_PREFIX));
    }

    /// b197：分片合并闸必须按会话分片——同一会话的重复 complete 落同一把锁（互斥成立），
    /// 不同会话/不同租户互不阻塞（不得用全局单锁把并发上传串行化）。
    #[test]
    fn chunk_complete_key_is_scoped_by_tenant_and_session() {
        assert_eq!(
            chunk_complete_key(3, "sess-A"),
            chunk_complete_key(3, "sess-A"),
            "同一会话必须落同一把锁，否则重复 complete 不互斥"
        );
        assert_ne!(
            chunk_complete_key(3, "sess-A"),
            chunk_complete_key(3, "sess-B")
        );
        assert_ne!(
            chunk_complete_key(3, "sess-A"),
            chunk_complete_key(4, "sess-A")
        );
        assert!(chunk_complete_key(9, "s").starts_with(LOCK_PREFIX));
    }
    /// 业务闭包返回错误时闸也必须释放：否则一次普通校验失败会把该用户锁到 TTL 到期。
    #[tokio::test]
    async fn guard_releases_after_body_error() {
        let store = test_store().await;
        let key = pat_create_key(11);
        let err = with_write_guard(&store, &key, 30, || ServiceError::new(429, "busy"), async {
            Err::<i32, _>(ServiceError::bad_request("body failed"))
        })
        .await
        .expect_err("闭包错误必须原样上抛");
        assert_eq!(err.code, 400, "上抛的必须是业务闭包自己的错误");
        assert!(
            store.set_nx_ex(&key, "1", 30).await.unwrap(),
            "业务失败后闸必须已释放（否则失败一次要等 TTL 才能重试）"
        );
    }

    /// 后端不可用必须 fail-closed（503）且闭包不执行；不得把「存储坏了」当成「可以继续」。
    ///
    /// 用**已关闭的连接池**注入故障：这是真实的 store 失败路径，不是桩。
    #[tokio::test]
    async fn guard_is_fail_closed_when_the_store_is_unavailable() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("测试库必须迁移成功");
        // `DatabaseConnection` 是克隆共享同一连接池：关掉克隆即关掉整池，
        // 后续任何查询都会失败 —— 这就是真实的「存储不可用」断面。
        db.clone().close().await.expect("关闭连接池失败");
        let store: Arc<dyn SharedStore> = std::sync::Arc::new(LocalStore::new(db));

        let ran = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ran_in_body = ran.clone();
        let err = with_write_guard(
            &store,
            "lock:test:store_down",
            30,
            || ServiceError::new(429, "busy"),
            async move {
                ran_in_body.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok::<_, ServiceError>(())
            },
        )
        .await
        .expect_err("存储不可用时必须拒绝本次操作");
        assert_eq!(err.code, 503, "存储故障必须映射成 503，而不是放行或 500");
        assert!(
            !ran.load(std::sync::atomic::Ordering::SeqCst),
            "闸不可用时业务闭包不得执行"
        );
        assert!(
            !err.message.is_empty(),
            "必须带可读文案（error.common.concurrent_guard_unavailable）"
        );
    }

    /// b309：审批闸的键必须按**单据**分片——同一单据的所有动作同键（互斥），
    /// 不同租户/业务键/轮次必须不同键（否则会把无关单据串行掉，审批互相阻塞）。
    #[test]
    fn flow_act_key_is_scoped_by_document_not_by_task() {
        let base = flow_act_key(7, "leave", 100, 1);
        assert_eq!(
            base,
            flow_act_key(7, "leave", 100, 1),
            "同一单据的任意两次审批必须落到同一个键"
        );
        for other in [
            flow_act_key(8, "leave", 100, 1),
            flow_act_key(7, "expense", 100, 1),
            flow_act_key(7, "leave", 101, 1),
            flow_act_key(7, "leave", 100, 2),
        ] {
            assert_ne!(base, other, "不同单据/租户/轮次不得共用一把闸");
        }
        assert!(
            base.contains("leave") && base.contains("100"),
            "键必须可读（排障时要能看出是哪张单据）：{base}"
        );
    }
}
